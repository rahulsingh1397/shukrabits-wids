/*
 * display.c — the MSP2834 module: ILI9341V panel on the shared SPI bus,
 * FT6336G touch on the shared I2C bus, backlight PWM on the LED pin, LVGL.
 *
 * The panel only ever receives pixels. LCD_RST and CTP_RST are wired to
 * 3.3 V, so both chips get a software reset; CTP_INT is not wired, so touch
 * is polled by LVGL.
 */
#include "driver/i2c_master.h"
#include "driver/ledc.h"
#include "esp_lcd_ili9341.h"
#include "esp_lcd_panel_io.h"
#include "esp_lcd_panel_ops.h"
#include "esp_lcd_touch_ft5x06.h"
#include "esp_log.h"
#include "esp_lvgl_port.h"
#include "wids_node.h"

#if CONFIG_WIDS_DISPLAY

static const char *TAG = "display";

#define H_RES 240
#define V_RES 320
#define DRAW_LINES 20 /* LVGL draws 20 lines at a time, twice buffered (19 KB; Bluetooth needs the rest) */

#if CONFIG_WIDS_LCD_BGR
#define RGB_ORDER LCD_RGB_ELEMENT_ORDER_BGR
#else
#define RGB_ORDER LCD_RGB_ELEMENT_ORDER_RGB
#endif
#if CONFIG_WIDS_LCD_INVERT
#define INVERT true
#else
#define INVERT false
#endif
#if CONFIG_WIDS_LCD_FLIP
#define FLIP 1
#else
#define FLIP 0
#endif
#if CONFIG_WIDS_LCD_MIRROR
#define MIRROR 1
#else
#define MIRROR 0
#endif

#if CONFIG_WIDS_UI_SNAPSHOT
#include <stdio.h>
#include "esp_lcd_panel_interface.h"

/* Development screenshots: every pixel row the panel receives while armed is
 * also printed as "SNAP y x0 runs", each run being RRGG (big-endian RGB565)
 * plus "xN" when it repeats. Runs keep it short on the 115200-baud console. */
static esp_err_t (*s_draw)(esp_lcd_panel_t *, int, int, int, int, const void *);
static volatile bool s_snap;

static esp_err_t snap_draw(esp_lcd_panel_t *p, int x0, int y0, int x1, int y1, const void *px)
{
    static char line[16 + 10 * H_RES];
    if (s_snap) {
        const uint8_t *b = px;
        for (int y = y0; y < y1; y++) {
            int n = snprintf(line, sizeof line, "SNAP %d %d", y, x0);
            for (int x = x0; x < x1;) {
                const uint8_t hi = *b++, lo = *b++;
                int run = 1;
                while (x + run < x1 && b[0] == hi && b[1] == lo) {
                    b += 2;
                    run++;
                }
                n += snprintf(line + n, sizeof line - n, run > 1 ? " %02x%02xx%d" : " %02x%02x", hi, lo, run);
                x += run;
            }
            line[n++] = '\n';
            fwrite(line, 1, (size_t)n, stdout);
        }
        if (y1 >= V_RES) {
            s_snap = false;
            fflush(stdout);
        }
    }
    return s_draw(p, x0, y0, x1, y1, px);
}

void wids_display_snapshot(void)
{
    s_snap = true;
}
#endif

void wids_display_backlight(int percent)
{
    ledc_set_duty(LEDC_LOW_SPEED_MODE, LEDC_CHANNEL_0, (uint32_t)(1023 * percent / 100));
    ledc_update_duty(LEDC_LOW_SPEED_MODE, LEDC_CHANNEL_0);
}

static esp_err_t backlight_init(void)
{
    const ledc_timer_config_t timer = {
        .speed_mode = LEDC_LOW_SPEED_MODE,
        .duty_resolution = LEDC_TIMER_10_BIT,
        .timer_num = LEDC_TIMER_0,
        .freq_hz = 5000,
        .clk_cfg = LEDC_AUTO_CLK,
    };
    const ledc_channel_config_t ch = {
        .gpio_num = CONFIG_WIDS_LCD_BL,
        .speed_mode = LEDC_LOW_SPEED_MODE,
        .channel = LEDC_CHANNEL_0,
        .timer_sel = LEDC_TIMER_0,
        .duty = 0, /* dark until the first picture is drawn */
    };
    esp_err_t err = ledc_timer_config(&timer);
    return err == ESP_OK ? ledc_channel_config(&ch) : err;
}

static esp_lcd_touch_handle_t touch_init(void)
{
    i2c_master_bus_handle_t bus = wids_i2c_bus();
    if (!bus) return NULL;
    /* Ask first: with no touch chip the driver would print a page of I2C errors. */
    if (i2c_master_probe(bus, ESP_LCD_TOUCH_IO_I2C_FT5x06_ADDRESS, 50) != ESP_OK) return NULL;
    esp_lcd_panel_io_handle_t io = NULL;
    const esp_lcd_panel_io_i2c_config_t io_cfg = ESP_LCD_TOUCH_IO_I2C_FT5x06_CONFIG();
    const esp_lcd_touch_config_t cfg = {
        .x_max = H_RES,
        .y_max = V_RES,
        .rst_gpio_num = GPIO_NUM_NC,
        .int_gpio_num = GPIO_NUM_NC,
        .flags = {.mirror_x = FLIP, .mirror_y = FLIP},
    };
    esp_lcd_touch_handle_t tp = NULL;
    if (esp_lcd_new_panel_io_i2c(bus, &io_cfg, &io) != ESP_OK) return NULL;
    if (esp_lcd_touch_new_i2c_ft5x06(io, &cfg, &tp) != ESP_OK) {
        esp_lcd_panel_io_del(io);
        return NULL;
    }
    return tp;
}

bool wids_display_init(void)
{
    esp_err_t err = wids_spi_bus_init();
    if (err == ESP_OK) err = backlight_init();
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "SPI or backlight setup failed (%s); display off", esp_err_to_name(err));
        return false;
    }

    esp_lcd_panel_io_handle_t io = NULL;
    const esp_lcd_panel_io_spi_config_t io_cfg = {
        .cs_gpio_num = CONFIG_WIDS_LCD_CS,
        .dc_gpio_num = CONFIG_WIDS_LCD_DC,
        .spi_mode = 0,
        .pclk_hz = CONFIG_WIDS_LCD_SPI_MHZ * 1000 * 1000,
        .trans_queue_depth = 10,
        .lcd_cmd_bits = 8,
        .lcd_param_bits = 8,
    };
    const esp_lcd_panel_dev_config_t panel_cfg = {
        .reset_gpio_num = GPIO_NUM_NC, /* LCD_RST is wired to 3.3 V */
        .rgb_ele_order = RGB_ORDER,
        .bits_per_pixel = 16,
    };
    esp_lcd_panel_handle_t panel = NULL;
    err = esp_lcd_new_panel_io_spi((esp_lcd_spi_bus_handle_t)WIDS_SPI_HOST, &io_cfg, &io);
    if (err == ESP_OK) err = esp_lcd_new_panel_ili9341(io, &panel_cfg, &panel);
    if (err == ESP_OK) err = esp_lcd_panel_reset(panel); /* software reset */
    if (err == ESP_OK) err = esp_lcd_panel_init(panel);
    if (err == ESP_OK) err = esp_lcd_panel_invert_color(panel, INVERT);
    if (err == ESP_OK) err = esp_lcd_panel_disp_on_off(panel, true);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "panel setup failed (%s); display off", esp_err_to_name(err));
        return false;
    }
#if CONFIG_WIDS_UI_SNAPSHOT
    s_draw = panel->draw_bitmap;
    panel->draw_bitmap = snap_draw;
#endif

    /* Priority 4: below the hopper (5) and the detector (10), so drawing
     * never delays capture. */
    lvgl_port_cfg_t lvgl_cfg = ESP_LVGL_PORT_INIT_CONFIG();
    lvgl_cfg.task_priority = 4;
    if (lvgl_port_init(&lvgl_cfg) != ESP_OK) {
        ESP_LOGE(TAG, "LVGL setup failed; display off");
        return false;
    }
    const lvgl_port_display_cfg_t disp_cfg = {
        .io_handle = io,
        .panel_handle = panel,
        .buffer_size = H_RES * DRAW_LINES,
        .double_buffer = true,
        .hres = H_RES,
        .vres = V_RES,
        /* MIRROR fixes the panel's own scan direction; touch is separate glass. */
        .rotation = {.swap_xy = false, .mirror_x = FLIP ^ MIRROR, .mirror_y = FLIP},
        .color_format = LV_COLOR_FORMAT_RGB565,
        .flags = {.buff_dma = true, .swap_bytes = true},
    };
    lv_display_t *disp = lvgl_port_add_disp(&disp_cfg);
    if (!disp) {
        ESP_LOGE(TAG, "LVGL display setup failed; display off");
        return false;
    }

    esp_lcd_touch_handle_t tp = touch_init();
    const lvgl_port_touch_cfg_t touch_cfg = {.disp = disp, .handle = tp};
    if (!tp && wids_i2c_scl_low()) {
        ESP_LOGW(TAG, "no touch: the I2C clock (SCL, GPIO%d) is held LOW by a chip that missed the restart; "
                      "unplug the USB cable for 3 seconds",
                 CONFIG_WIDS_PN532_SCL);
    } else if (!tp) {
        ESP_LOGW(TAG, "no touch chip at I2C 0x%02x: check CTP_SDA -> GPIO%d, CTP_SCL -> GPIO%d, CTP_RST -> 3.3 V",
                 ESP_LCD_TOUCH_IO_I2C_FT5x06_ADDRESS, CONFIG_WIDS_PN532_SDA, CONFIG_WIDS_PN532_SCL);
    } else if (!lvgl_port_add_touch(&touch_cfg)) {
        ESP_LOGW(TAG, "touch chip found, but LVGL could not use it; touch off");
    } else {
        ESP_LOGI(TAG, "touch found at I2C 0x%02x", ESP_LCD_TOUCH_IO_I2C_FT5x06_ADDRESS);
    }
    ESP_LOGI(TAG, "240x320 display on CS=%d DC=%d BL=%d at %d MHz; it only receives pixels", CONFIG_WIDS_LCD_CS,
             CONFIG_WIDS_LCD_DC, CONFIG_WIDS_LCD_BL, CONFIG_WIDS_LCD_SPI_MHZ);
    return true;
}

#endif /* CONFIG_WIDS_DISPLAY */
