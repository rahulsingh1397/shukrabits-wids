/*
 * bus.c — the two shared buses, set up once by whichever module asks first.
 *
 *   SPI2 (SCK/MOSI/MISO): NRF24, CC1101 and the display, each with its own CS.
 *   I2C (SDA/SCL):        PN532 (0x24) and the display's touch chip (0x38).
 *
 * Only app_main's start functions call these, one after another, so no lock.
 */
#include "driver/gpio.h"
#include "driver/i2c_master.h"
#include "driver/spi_master.h"
#include "esp_log.h"
#include "esp_rom_sys.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "wids_node.h"

static const char *TAG = "bus";

#if CONFIG_WIDS_RADIO_CHECK || CONFIG_WIDS_DISPLAY

static void drive(int pin, int level)
{
    gpio_reset_pin(pin);
    gpio_set_level(pin, level); /* level first, so the pin never glitches */
    gpio_set_direction(pin, GPIO_MODE_OUTPUT);
}

esp_err_t wids_spi_bus_init(void)
{
    static bool done;
    static esp_err_t result;
    if (done) return result;
    done = true;

    /* Reset the pads first (see gps.c: IDF 6.1 leaves pads as boot set them).
     * The reset also turns on the pull-up, so an unconnected MISO reads FF. */
    gpio_reset_pin(CONFIG_WIDS_SPI_SCK);
    gpio_reset_pin(CONFIG_WIDS_SPI_MOSI);
    gpio_reset_pin(CONFIG_WIDS_SPI_MISO);
    /* Deselect every chip on the bus before any traffic. A CS left floating
     * could let a radio read pixel bytes as commands (0x35 is the CC1101's
     * transmit strobe). The 10 kΩ pull-ups do this in hardware; this covers a
     * board without them, and builds where the radio check is off (the SD
     * card, if any, is mounted later by sdlog.c). CE low keeps the NRF24 in standby. */
    const int cs[] = {
        CONFIG_WIDS_NRF24_CSN,
        CONFIG_WIDS_CC1101_CSN,
#if CONFIG_WIDS_DISPLAY
        CONFIG_WIDS_LCD_CS,
        CONFIG_WIDS_SD_CS,
#endif
    };
    for (size_t i = 0; i < sizeof cs / sizeof cs[0]; i++) drive(cs[i], 1);
    drive(CONFIG_WIDS_NRF24_CE, 0);
    const spi_bus_config_t bus = {
        .sclk_io_num = CONFIG_WIDS_SPI_SCK,
        .mosi_io_num = CONFIG_WIDS_SPI_MOSI,
        .miso_io_num = CONFIG_WIDS_SPI_MISO,
        .quadwp_io_num = -1,
        .quadhd_io_num = -1,
        .max_transfer_sz = WIDS_SPI_MAX_TRANSFER,
    };
    result = spi_bus_initialize(WIDS_SPI_HOST, &bus, SPI_DMA_CH_AUTO);
    if (result == ESP_OK) {
        gpio_set_pull_mode(CONFIG_WIDS_SPI_MISO, GPIO_PULLUP_ONLY);
    } else {
        ESP_LOGE(TAG, "SPI bus setup failed: %s", esp_err_to_name(result));
    }
    return result;
}

#endif

#if CONFIG_WIDS_PN532 || CONFIG_WIDS_DISPLAY

/* Boot-time check of one shared I2C wire, read before the bus driver owns it.
 * A powered PN532 or screen pulls the line up through its resistors, so it
 * stays high even against the C6's weak pull-down. A line that stays low
 * against the pull-up is held down: a short to GND, or a chip on it with no
 * power. A line that just follows whichever pull the C6 applies reaches
 * nothing. */
static const char HELD_LOW[] = "held LOW: a short to GND, or a chip on it has no power";

static const char *i2c_line_state(int pin)
{
    gpio_reset_pin(pin);
    gpio_set_direction(pin, GPIO_MODE_INPUT);
    gpio_set_pull_mode(pin, GPIO_PULLDOWN_ONLY);
    esp_rom_delay_us(50);
    const int with_down = gpio_get_level(pin);
    gpio_set_pull_mode(pin, GPIO_PULLUP_ONLY);
    esp_rom_delay_us(50);
    const int with_up = gpio_get_level(pin);
    gpio_set_pull_mode(pin, GPIO_FLOATING);
    if (with_down) return "pulled up: OK";
    if (!with_up) return HELD_LOW;
    return "reaches nothing: check the wire from the C6 pin to its breadboard column";
}

static bool line_high(int pin)
{
    gpio_reset_pin(pin);
    gpio_set_direction(pin, GPIO_MODE_INPUT);
    gpio_set_pull_mode(pin, GPIO_PULLUP_ONLY);
    esp_rom_delay_us(20);
    return gpio_get_level(pin);
}

/* A flash or reset restarts only the C6. The PN532 and touch chip stay
 * powered, so one can be left mid-byte: holding SDA low while it waits for
 * clocks that never come, or holding SCL low while it is busy. Standard I2C
 * recovery: give a held SCL up to SCL_PATIENCE_MS, then clock SCL up to 9
 * times until SDA is let go, then send a STOP. Returns the clocks used, or -1
 * if SCL stayed low. */
#define SCL_PATIENCE_MS 3000

static int i2c_unstick(int sda, int scl)
{
    for (int ms = 0; !line_high(scl) && ms < SCL_PATIENCE_MS; ms += 10) vTaskDelay(pdMS_TO_TICKS(10));
    if (!line_high(scl)) return -1;
    line_high(sda);
    gpio_set_level(scl, 1);
    gpio_set_direction(scl, GPIO_MODE_INPUT_OUTPUT_OD);
    int clocks = 0;
    for (; !gpio_get_level(sda) && clocks < 9; clocks++) {
        gpio_set_level(scl, 0);
        esp_rom_delay_us(5);
        gpio_set_level(scl, 1);
        esp_rom_delay_us(5);
    }
    gpio_set_level(sda, 1);
    gpio_set_direction(sda, GPIO_MODE_INPUT_OUTPUT_OD);
    gpio_set_level(scl, 0); /* STOP: SDA rises while SCL is high */
    esp_rom_delay_us(5);
    gpio_set_level(sda, 0);
    esp_rom_delay_us(5);
    gpio_set_level(scl, 1);
    esp_rom_delay_us(5);
    gpio_set_level(sda, 1);
    esp_rom_delay_us(5);
    return clocks;
}

i2c_master_bus_handle_t wids_i2c_bus(void)
{
    static bool done;
    static i2c_master_bus_handle_t bus;
    if (done) return bus;
    done = true;

    const char *sda = i2c_line_state(CONFIG_WIDS_PN532_SDA);
    const char *scl = i2c_line_state(CONFIG_WIDS_PN532_SCL);
    if (sda == HELD_LOW || scl == HELD_LOW) {
        const int clocks = i2c_unstick(CONFIG_WIDS_PN532_SDA, CONFIG_WIDS_PN532_SCL);
        if (clocks < 0)
            ESP_LOGW(TAG, "i2c: SCL held LOW at boot and still low after %d ms", SCL_PATIENCE_MS);
        else
            ESP_LOGW(TAG, "i2c: %s was held LOW at boot (a chip left mid-transfer by the reset); freed with %d clocks and a STOP",
                     sda == HELD_LOW ? "SDA" : "SCL", clocks);
        sda = i2c_line_state(CONFIG_WIDS_PN532_SDA);
        scl = i2c_line_state(CONFIG_WIDS_PN532_SCL);
    }
    ESP_LOGI(TAG, "i2c wire probe: SDA (GPIO%d) %s; SCL (GPIO%d) %s", CONFIG_WIDS_PN532_SDA, sda,
             CONFIG_WIDS_PN532_SCL, scl);

    const i2c_master_bus_config_t cfg = {
        .i2c_port = -1,
        .sda_io_num = CONFIG_WIDS_PN532_SDA,
        .scl_io_num = CONFIG_WIDS_PN532_SCL,
        .clk_source = I2C_CLK_SRC_DEFAULT,
        .glitch_ignore_cnt = 7,
        .flags.enable_internal_pullup = true,
    };
    if (i2c_new_master_bus(&cfg, &bus) != ESP_OK) {
        ESP_LOGW(TAG, "could not create I2C bus on SDA=GPIO%d SCL=GPIO%d", CONFIG_WIDS_PN532_SDA,
                 CONFIG_WIDS_PN532_SCL);
        bus = NULL;
    }
    return bus;
}

bool wids_i2c_scl_low(void)
{
    return !gpio_get_level(CONFIG_WIDS_PN532_SCL);
}

/* After a failed transfer. A chip that was mid-transfer when the C6 restarted
 * can grab SCL again on the first new transfer: wait up to SCL_PATIENCE_MS for
 * it to let go, then reset the bus (the driver clocks SDA free and sends a
 * STOP). True if SCL is high afterwards. */
bool wids_i2c_recover(void)
{
    i2c_master_bus_handle_t bus = wids_i2c_bus();
    if (!bus) return false;
    int ms = 0;
    for (; wids_i2c_scl_low() && ms < SCL_PATIENCE_MS; ms += 10) vTaskDelay(pdMS_TO_TICKS(10));
    if (ms) ESP_LOGW(TAG, "i2c: SCL was held LOW for %s%d ms", wids_i2c_scl_low() ? "over " : "", ms);
    if (wids_i2c_scl_low()) return false;
    i2c_master_bus_reset(bus);
    return true;
}

#endif
