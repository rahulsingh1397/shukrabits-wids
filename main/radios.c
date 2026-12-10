/*
 * radios.c — wiring check for an NRF24L01(+PA/LNA) and a CC1101 on one SPI bus.
 *
 * Wiring (DevKitC-1): SCK -> GPIO21, MOSI -> GPIO22, MISO -> GPIO23 shared by
 * both radios; NRF24 CSN -> GPIO11, CE -> GPIO10; CC1101 CSN -> GPIO1.
 * Both radios run on 3.3 V only (AMS1117 OUT), never on 5V.
 *
 * Wiring check: only configuration registers are read and written back, with
 * the NRF24's CE low and no CC1101 strobe. Every stats interval one line says
 * whether each radio answered, and if not, what the bytes suggest is wrong.
 *
 * Listening (only while its screen is open): the NRF24 in receive mode with
 * auto-acknowledge off, sweeping 126 channels with its signal detector; the
 * CC1101 in receive mode, stepping 430-440 MHz and reading signal strength.
 * Receive only: no transmit command, payload or test mode exists in this file.
 */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

#include "driver/gpio.h"
#include "driver/spi_master.h"
#include "esp_log.h"
#include "esp_rom_sys.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "wids_node.h"

#if CONFIG_WIDS_RADIO_CHECK

static const char *TAG = "radios";
#define RADIO_SPI WIDS_SPI_HOST /* shared bus, see bus.c */
#define RADIO_SPI_HZ 1000000 /* slow on purpose: long jumper wires */

/* NRF24L01 commands and registers */
#define NRF_R_REGISTER 0x00
#define NRF_W_REGISTER 0x20
#define NRF_NOP 0xFF
#define NRF_SETUP_AW 0x03 /* address width, 0x03 after power-up */
#define NRF_RF_CH 0x05
#define NRF_CONFIG 0x00
#define NRF_EN_AA 0x01
#define NRF_RF_SETUP 0x06
#define NRF_RPD 0x09            /* bit 0: a signal above -64 dBm was present */
#define NRF_CONFIG_RX 0x03      /* PWR_UP | PRIM_RX: powered, receiver role */
#define NRF_CONFIG_DEFAULT 0x08 /* reset value: powered down */

/* CC1101: header bit 7 = read, bit 6 = burst. Status registers 0x30-0x3D are
 * read only with the burst bit set; without it those addresses are command
 * strobes (0x35 is STX), so they are never sent that way here. */
#define CC_READ 0x80
#define CC_STATUS 0xC0
#define CC_PARTNUM 0x30 /* 0x00 on every CC1101 */
#define CC_VERSION 0x31 /* 0x14, or 0x04 on some batches */
#define CC_CHANNR 0x0A  /* plain config register, safe to write in IDLE */
#define CC_RSSI 0x34    /* status register, read with CC_STATUS */
#define CC_SRES 0x30    /* strobes used here: reset, receive, idle, power down */
#define CC_SRX 0x34
#define CC_SIDLE 0x36
#define CC_SPWD 0x39
#define CC_XOSC_HZ 26000000ull
#define CC_BASE_HZ 430000000ull /* step 0; steps are ~100 kHz (see MDMCFG0/1) */
#define CC_FREQ (uint32_t)((CC_BASE_HZ << 16) / CC_XOSC_HZ)

#define TEST_BYTE 0x2A

static spi_device_handle_t s_nrf, s_cc;

/* Two-byte exchange; returns the byte clocked in with the second one. */
static bool xfer2(spi_device_handle_t dev, uint8_t a, uint8_t b, uint8_t *rx)
{
    spi_transaction_t t = {
        .flags = SPI_TRANS_USE_TXDATA | SPI_TRANS_USE_RXDATA,
        .length = 16,
        .tx_data = {a, b},
    };
    if (spi_device_polling_transmit(dev, &t) != ESP_OK) return false;
    if (rx) *rx = t.rx_data[1];
    return true;
}

/* Shared verdict for "nothing sensible came back". */
static const char *no_answer(uint8_t x, uint8_t y)
{
    if (x == 0x00 && y == 0x00) return "not answering (reads 00): check 3.3 V, GND and the MISO wire";
    if (x == 0xFF && y == 0xFF) return "not answering (reads FF): check 3.3 V, the CSN wire and the MISO wire";
    return NULL;
}

static void check_nrf24(char *out, size_t n)
{
    uint8_t aw = 0, ch = 0, back = 0;
    bool ok = xfer2(s_nrf, NRF_R_REGISTER | NRF_SETUP_AW, NRF_NOP, &aw) &&
              xfer2(s_nrf, NRF_R_REGISTER | NRF_RF_CH, NRF_NOP, &ch) &&
              xfer2(s_nrf, NRF_W_REGISTER | NRF_RF_CH, TEST_BYTE, NULL) &&
              xfer2(s_nrf, NRF_R_REGISTER | NRF_RF_CH, NRF_NOP, &back) &&
              xfer2(s_nrf, NRF_W_REGISTER | NRF_RF_CH, ch & 0x7F, NULL); /* put it back */
    const char *bad = no_answer(aw, back);
    if (!ok) snprintf(out, n, "SPI error");
    else if (bad) snprintf(out, n, "%s", bad);
    else if (aw >= 1 && aw <= 3 && back == TEST_BYTE) snprintf(out, n, "OK (address width %d bytes, write/read-back passed)", aw + 2);
    else snprintf(out, n, "garbled (setup_aw=%02x, wrote %02x read %02x): check SCK and MOSI", aw, TEST_BYTE, back);
}

static void check_cc1101(char *out, size_t n)
{
    uint8_t part = 0, ver = 0, ch = 0, back = 0;
    bool ok = xfer2(s_cc, CC_STATUS | CC_PARTNUM, 0x00, &part) &&
              xfer2(s_cc, CC_STATUS | CC_VERSION, 0x00, &ver) &&
              xfer2(s_cc, CC_READ | CC_CHANNR, 0x00, &ch) &&
              xfer2(s_cc, CC_CHANNR, TEST_BYTE, NULL) &&
              xfer2(s_cc, CC_READ | CC_CHANNR, 0x00, &back) &&
              xfer2(s_cc, CC_CHANNR, ch, NULL); /* put it back */
    const char *bad = no_answer(ver, back);
    if (!ok) snprintf(out, n, "SPI error");
    else if (bad) snprintf(out, n, "%s", bad);
    else if (part == 0x00 && back == TEST_BYTE) snprintf(out, n, "OK (chip version 0x%02x, write/read-back passed)", ver);
    else snprintf(out, n, "garbled (partnum=%02x version=%02x, wrote %02x read %02x): check SCK and MOSI", part, ver,
                  TEST_BYTE, back);
}

/* ------------------------------------------------------------ listening */

static volatile int s_listen = WIDS_BAND_OFF; /* set by the screen */

void wids_radios_listen(int band)
{
    s_listen = band;
}

static void nrf_write(uint8_t reg, uint8_t v)
{
    xfer2(s_nrf, NRF_W_REGISTER | reg, v, NULL);
}

/* Receiver on, auto-acknowledge off (with it on, the chip would answer
 * packets addressed to it), 1 Mbit/s. */
static void nrf_rx_on(void)
{
    gpio_set_level(CONFIG_WIDS_NRF24_CE, 0);
    nrf_write(NRF_EN_AA, 0x00);
    nrf_write(NRF_RF_SETUP, 0x00);
    nrf_write(NRF_CONFIG, NRF_CONFIG_RX);
    vTaskDelay(pdMS_TO_TICKS(3)); /* power-up takes 1.5 ms */
}

static void nrf_off(void)
{
    gpio_set_level(CONFIG_WIDS_NRF24_CE, 0);
    nrf_write(NRF_CONFIG, NRF_CONFIG_DEFAULT);
}

/* 16 sweeps of all 126 channels (~0.5 s): per channel, the % of looks that
 * found a signal. The detector latches when the receiver stops (CE low). */
static void nrf_sweep(int8_t *level)
{
    enum { SWEEPS = 16 };
    uint8_t hits[WIDS_NRF_CHANNELS] = {0};
    for (int s = 0; s < SWEEPS; s++) {
        for (int ch = 0; ch < WIDS_NRF_CHANNELS; ch++) {
            nrf_write(NRF_RF_CH, (uint8_t)ch);
            gpio_set_level(CONFIG_WIDS_NRF24_CE, 1);
            esp_rom_delay_us(170); /* 130 us to settle + 40 us to detect */
            gpio_set_level(CONFIG_WIDS_NRF24_CE, 0);
            uint8_t rpd = 0;
            xfer2(s_nrf, NRF_R_REGISTER | NRF_RPD, NRF_NOP, &rpd);
            hits[ch] += rpd & 1;
        }
        vTaskDelay(1); /* let lower-priority tasks run between sweeps */
    }
    for (int ch = 0; ch < WIDS_NRF_CHANNELS; ch++) level[ch] = (int8_t)(hits[ch] * 100 / SWEEPS);
}

static void cc_strobe(uint8_t s)
{
    spi_transaction_t t = {.flags = SPI_TRANS_USE_TXDATA, .length = 8, .tx_data = {s}};
    spi_device_polling_transmit(s_cc, &t);
}

/* Receive set-up for 430 MHz + CHANNR x ~100 kHz, ~100 kHz wide, no packet
 * sync (only signal strength is read). Values follow TI SmartRF Studio. */
static void cc_rx_on(void)
{
    static const uint8_t regs[][2] = {
        {0x00, 0x2E}, {0x02, 0x2E},                     /* IOCFG2/0: GDO pins idle (high-Z) */
        {0x0B, 0x06}, {0x0C, 0x00},                     /* FSCTRL1/0: IF */
        {0x0D, (uint8_t)(CC_FREQ >> 16)}, {0x0E, (uint8_t)(CC_FREQ >> 8)}, {0x0F, (uint8_t)CC_FREQ},
        {0x10, 0xC8}, {0x11, 0x93},                     /* MDMCFG4/3: ~100 kHz receive width */
        {0x12, 0x30},                                   /* MDMCFG2: OOK, no sync word */
        {0x13, 0x21}, {0x14, 0xF8},                     /* MDMCFG1/0: 100 kHz steps */
        {0x18, 0x18},                                   /* MCSM0: calibrate on IDLE -> RX */
        {0x21, 0x56},                                   /* FREND1: receive front end */
        {0x23, 0xE9}, {0x24, 0x2A}, {0x25, 0x00}, {0x26, 0x1F}, /* FSCAL3-0 */
        {0x2C, 0x81}, {0x2D, 0x35}, {0x2E, 0x09},       /* TEST2-0 */
    };
    cc_strobe(CC_SRES);
    vTaskDelay(pdMS_TO_TICKS(2));
    for (size_t i = 0; i < sizeof regs / sizeof regs[0]; i++) xfer2(s_cc, regs[i][0], regs[i][1], NULL);
}

static void cc_off(void)
{
    cc_strobe(CC_SIDLE);
    cc_strobe(CC_SPWD);
}

/* One sweep, 100 steps (~0.25 s): signal strength in dBm at each step. */
static void cc_sweep(int8_t *level)
{
    for (int i = 0; i < WIDS_SUB_STEPS; i++) {
        cc_strobe(CC_SIDLE);
        xfer2(s_cc, CC_CHANNR, (uint8_t)i, NULL);
        cc_strobe(CC_SRX);
        vTaskDelay(pdMS_TO_TICKS(2)); /* calibration ~0.8 ms, then the reading settles */
        uint8_t raw = 0;
        xfer2(s_cc, CC_STATUS | CC_RSSI, 0x00, &raw);
        const int dbm = (raw >= 128 ? (int)raw - 256 : (int)raw) / 2 - 74; /* datasheet offset */
        level[i] = (int8_t)(dbm < -127 ? -127 : dbm);
    }
    cc_strobe(CC_SIDLE);
}

static void radio_task(void *arg)
{
    (void)arg;
    char nrf[112], cc[112];
    int8_t level[WIDS_NRF_CHANNELS];
    int active = WIDS_BAND_OFF;
    TickType_t next_check = 0;
    for (;;) {
        const int want = s_listen;
        if (want != active) {
            if (active == WIDS_BAND_24) nrf_off();
            if (active == WIDS_BAND_SUB) cc_off();
            if (want == WIDS_BAND_24) nrf_rx_on();
            if (want == WIDS_BAND_SUB) cc_rx_on();
            active = want;
            ESP_LOGI(TAG, "listening: %s", want == WIDS_BAND_24 ? "2.4 GHz (NRF24)" : want == WIDS_BAND_SUB ? "430-440 MHz (CC1101)" : "off");
        }
        if (active == WIDS_BAND_24) {
            nrf_sweep(level);
            wids_ui_listen(WIDS_BAND_24, level, WIDS_NRF_CHANNELS);
            continue;
        }
        if (active == WIDS_BAND_SUB) {
            cc_sweep(level);
            wids_ui_listen(WIDS_BAND_SUB, level, WIDS_SUB_STEPS);
            continue;
        }
        if ((int32_t)(xTaskGetTickCount() - next_check) >= 0) { /* wiring check, only while not listening */
            check_nrf24(nrf, sizeof nrf);
            check_cc1101(cc, sizeof cc);
            ESP_LOGI(TAG, "nrf24: %s", nrf);
            ESP_LOGI(TAG, "cc1101: %s", cc);
            wids_ui_radios(nrf, cc);
            next_check = xTaskGetTickCount() + pdMS_TO_TICKS(CONFIG_WIDS_STATS_INTERVAL_S * 1000);
        }
        vTaskDelay(pdMS_TO_TICKS(100));
    }
}

/* One-time wire-by-wire probe of the NRF24, run before the SPI bus exists, so
 * a beginner gets the name of the faulty wire instead of "reads 00". Pins are
 * driven by hand (slow bit-bang); only NOP is sent and CE stays low, so the
 * chip neither transmits nor receives. */
static int miso_with(gpio_pull_mode_t pull)
{
    gpio_set_pull_mode(CONFIG_WIDS_SPI_MISO, pull);
    esp_rom_delay_us(50);
    return gpio_get_level(CONFIG_WIDS_SPI_MISO);
}

static void probe_nrf24_wires(void)
{
    const int sck = CONFIG_WIDS_SPI_SCK, mosi = CONFIG_WIDS_SPI_MOSI, miso = CONFIG_WIDS_SPI_MISO;
    const int csn = CONFIG_WIDS_NRF24_CSN, cc_csn = CONFIG_WIDS_CC1101_CSN;
    const int outs[][2] = {{csn, 1}, {cc_csn, 1}, {sck, 0}, {mosi, 1}};
    for (size_t i = 0; i < sizeof outs / sizeof outs[0]; i++) {
        gpio_reset_pin(outs[i][0]);
        gpio_set_level(outs[i][0], outs[i][1]);
        gpio_set_direction(outs[i][0], GPIO_MODE_OUTPUT);
    }
    gpio_reset_pin(miso);
    gpio_set_direction(miso, GPIO_MODE_INPUT);
    esp_rom_delay_us(200);

    /* 1. Not selected: a powered chip lets go of MISO, so the pulls win. */
    int idle_up = miso_with(GPIO_PULLUP_ONLY), idle_down = miso_with(GPIO_PULLDOWN_ONLY);

    /* 2. Selected: the chip drives bit 7 of STATUS (always 0) before any clock. */
    gpio_set_level(csn, 0);
    esp_rom_delay_us(20);
    int sel_up = miso_with(GPIO_PULLUP_ONLY);

    /* 3. Clock in STATUS while sending NOP (MOSI high): expect 0x0E after power-up. */
    uint8_t status = 0;
    for (int bit = 0; bit < 8; bit++) {
        esp_rom_delay_us(10);
        status = (uint8_t)(status << 1 | gpio_get_level(miso)); /* mode 0: valid before the rising edge */
        gpio_set_level(sck, 1);
        esp_rom_delay_us(10);
        gpio_set_level(sck, 0);
    }
    gpio_set_level(csn, 1);

    const char *verdict;
    if (!idle_up) verdict = "MISO is held low even when the NRF24 is not selected: the NRF24 has no power "
                            "(check its VCC -> red + line and GND -> blue - line), or the MISO wire touches GND";
    else if (idle_down) verdict = "MISO is pulled high by something: check the purple MISO wire is on MISO, not VCC";
    else if (sel_up) verdict = "the NRF24 does not react to being selected: check the grey CSN wire (NRF24 CSN -> GPIO11), "
                               "then its VCC and GND";
    else if (status == 0x00) verdict = "no clock reaches the NRF24: check the green SCK wire (NRF24 SCK -> GPIO21)";
    else if ((status & 0x80) == 0 && (status & 0x0E) == 0x0E) verdict = "power, CSN, SCK and MISO wires all OK";
    else verdict = "unexpected status byte: check the green SCK and blue MOSI wires";
    ESP_LOGI(TAG, "nrf24 wire probe: idle MISO up=%d down=%d, selected=%d, status=0x%02x -> %s", idle_up, idle_down,
             sel_up, status, verdict);
}

static esp_err_t add_device(int cs, spi_device_handle_t *dev)
{
    const spi_device_interface_config_t cfg = {
        .mode = 0,
        .clock_speed_hz = RADIO_SPI_HZ,
        .spics_io_num = cs,
        .queue_size = 1,
    };
    return spi_bus_add_device(RADIO_SPI, &cfg, dev);
}

void wids_radios_start(void)
{
    /* Reset our pads first (see gps.c: IDF 6.1 leaves pads as boot set them).
     * bus.c does the same for SCK, MOSI and MISO. */
    const int pins[] = {CONFIG_WIDS_NRF24_CSN, CONFIG_WIDS_NRF24_CE, CONFIG_WIDS_CC1101_CSN};
    for (size_t i = 0; i < sizeof pins / sizeof pins[0]; i++) gpio_reset_pin(pins[i]);

    /* CE low keeps the NRF24 in standby: no transmit, no receive. */
    gpio_set_direction(CONFIG_WIDS_NRF24_CE, GPIO_MODE_OUTPUT);
    gpio_set_level(CONFIG_WIDS_NRF24_CE, 0);

    probe_nrf24_wires(); /* must run before the SPI bus owns SCK/MOSI/MISO */
    esp_err_t err = wids_spi_bus_init(); /* shared with the display */
    if (err == ESP_OK) err = add_device(CONFIG_WIDS_NRF24_CSN, &s_nrf);
    if (err == ESP_OK) err = add_device(CONFIG_WIDS_CC1101_CSN, &s_cc);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "SPI setup failed (%s); radio check off", esp_err_to_name(err));
        wids_ui_radios("SPI setup failed", "SPI setup failed");
        return;
    }
    if (xTaskCreate(radio_task, "wids_radio", 4096, NULL, 2, NULL) != pdPASS) {
        ESP_LOGE(TAG, "cannot start the radio check task");
        return;
    }
    ESP_LOGI(TAG, "wiring check: SCK=%d MOSI=%d MISO=%d, NRF24 CSN=%d CE=%d, CC1101 CSN=%d; registers only, nothing is transmitted",
             CONFIG_WIDS_SPI_SCK, CONFIG_WIDS_SPI_MOSI, CONFIG_WIDS_SPI_MISO, CONFIG_WIDS_NRF24_CSN,
             CONFIG_WIDS_NRF24_CE, CONFIG_WIDS_CC1101_CSN);
}

#else

void wids_radios_start(void) {}
void wids_radios_listen(int band) { (void)band; }

#endif
