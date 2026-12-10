/*
 * gps.c — GPS module (ATGM336H GPS+BDS or any NMEA module) on UART1.
 *
 * Wiring (DevKitC-1): GPS VCC -> 5V, GND -> G, GPS TX -> GPIO20 (ESP RX),
 * GPS RX -> GPIO3 (ESP TX, never driven by us), PPS unused.
 *
 * Only listens: the module is never sent anything. Lines are parsed by
 * wids_core/wids_nmea.c (host-tested); a status line is logged every stats
 * interval so wiring problems and the time to first fix are visible.
 */
#include <inttypes.h>
#include <stdbool.h>

#include "driver/gpio.h"
#include "driver/uart.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "wids_nmea.h"
#include "wids_node.h"

#if CONFIG_WIDS_GPS

static const char *TAG = "gps";
#define GPS_UART UART_NUM_1

static void report(const wids_gps_t *g, uint32_t bytes, uint32_t good)
{
    wids_ui_gps(g, bytes, good);
    if (bytes == 0) {
        ESP_LOGW(TAG, "no data: check GPS TX -> GPIO%d, VCC -> 5V and GND", CONFIG_WIDS_GPS_RX);
    } else if (good == 0) {
        ESP_LOGW(TAG, "%" PRIu32 " bytes but no valid NMEA: wrong baud (%d) or a loose TX wire", bytes,
                 CONFIG_WIDS_GPS_BAUD);
    } else if (!g->fix) {
        ESP_LOGI(TAG, "no fix yet: %d satellites in view, utc=%s (needs a view of the sky)",
                 wids_gps_in_view(g), g->utc[0] ? g->utc : "unknown");
    } else {
        ESP_LOGI(TAG, "fix: %d sats used, %d in view, hdop=%.1f lat=%.5f lon=%.5f alt=%.0fm utc=%s",
                 g->sats_used, wids_gps_in_view(g), (double)g->hdop, g->lat, g->lon, (double)g->alt_m,
                 g->utc);
    }
}

static void gps_task(void *arg)
{
    (void)arg;
    static wids_gps_t g; /* only this task touches it */
    char line[WIDS_NMEA_MAX + 1];
    uint8_t buf[128];
    size_t len = 0;
    bool too_long = false;
    uint32_t bytes = 0, good_before = 0;
    const int64_t interval_us = (int64_t)CONFIG_WIDS_STATS_INTERVAL_S * 1000000;
    int64_t next = esp_timer_get_time() + interval_us;

    for (;;) {
        int n = uart_read_bytes(GPS_UART, buf, sizeof(buf), pdMS_TO_TICKS(100));
        for (int i = 0; i < n; i++) {
            char c = (char)buf[i];
            if (c == '\r' || c == '\n') {
                if (too_long) g.bad++;
                else if (len > 0) {
                    line[len] = '\0';
                    wids_nmea_line(&g, line);
                    wids_sd_gps(&g);
                    wids_ble_gps(&g);
                }
                len = 0;
                too_long = false;
            } else if (len < WIDS_NMEA_MAX) {
                line[len++] = c;
            } else {
                too_long = true;
            }
        }
        if (n > 0) bytes += (uint32_t)n;
        if (esp_timer_get_time() >= next) {
            report(&g, bytes, g.good - good_before);
            bytes = 0;
            good_before = g.good;
            next += interval_us;
        }
    }
}

void wids_gps_start(void)
{
    const uart_config_t cfg = {
        .baud_rate = CONFIG_WIDS_GPS_BAUD,
        .data_bits = UART_DATA_8_BITS,
        .parity = UART_PARITY_DISABLE,
        .stop_bits = UART_STOP_BITS_1,
        .flow_ctrl = UART_HW_FLOWCTRL_DISABLE,
        .source_clk = UART_SCLK_DEFAULT,
    };
    /* uart_set_pin() (IDF 6.1) connects RX through the GPIO matrix but leaves
     * the pad as boot set it. That way GPIO20 delivered no bytes for 2 h while
     * the module was sending; after resetting the pad to plain GPIO it works. */
    esp_err_t err = gpio_reset_pin(CONFIG_WIDS_GPS_RX);
    if (err == ESP_OK) err = uart_driver_install(GPS_UART, 1024, 0, 0, NULL, 0);
    if (err == ESP_OK) err = uart_param_config(GPS_UART, &cfg);
    if (err == ESP_OK)
        err = uart_set_pin(GPS_UART, CONFIG_WIDS_GPS_TX, CONFIG_WIDS_GPS_RX, UART_PIN_NO_CHANGE,
                           UART_PIN_NO_CHANGE);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "UART setup failed (%s); GPS off", esp_err_to_name(err));
        return;
    }
    if (xTaskCreate(gps_task, "wids_gps", 4096, NULL, 3, NULL) != pdPASS) {
        ESP_LOGE(TAG, "cannot start the GPS task; GPS off");
        return;
    }
    ESP_LOGI(TAG, "listening for NMEA on GPIO%d at %d baud; status every %d s", CONFIG_WIDS_GPS_RX,
             CONFIG_WIDS_GPS_BAUD, CONFIG_WIDS_STATS_INTERVAL_S);
}

#else

void wids_gps_start(void) {}

#endif
