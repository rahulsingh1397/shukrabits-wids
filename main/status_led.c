/*
 * status_led.c — the DevKitC-1's addressable RGB LED (WS2812-type, GPIO8).
 *
 * A WS2812 is driven by a single wire with pulse widths: a "1" bit is a long
 * high pulse, a "0" bit a short one, 24 bits per LED in G-R-B order. The RMT
 * peripheral generates those pulses in hardware; the bytes encoder maps each
 * bit of our 3-byte colour to one pulse.
 *
 * GPIO8 is a boot strapping pin. Driving it after boot is fine (that's how the
 * board is designed), but don't hang extra circuitry on it.
 *
 *   dim green = listening, amber = suspicious burst, red = attack in progress
 */
#include "driver/rmt_encoder.h"
#include "driver/rmt_tx.h"
#include "esp_log.h"
#include "wids_node.h"

#if CONFIG_WIDS_LED

static const char *TAG = "led";
static rmt_channel_handle_t s_chan;
static rmt_encoder_handle_t s_enc;
static int s_last = -1;

#define RES_HZ 10000000 /* 10 MHz: 1 tick = 0.1 us */

static void write_grb(uint8_t r, uint8_t g, uint8_t b)
{
    if (!s_chan) return;
    const uint8_t px[3] = {g, r, b};
    const rmt_transmit_config_t tx = {.loop_count = 0};
    if (rmt_transmit(s_chan, s_enc, px, sizeof(px), &tx) == ESP_OK) {
        rmt_tx_wait_all_done(s_chan, 50);
    }
}

void wids_led_init(void)
{
    const rmt_tx_channel_config_t cfg = {
        .gpio_num = CONFIG_WIDS_LED_GPIO,
        .clk_src = RMT_CLK_SRC_DEFAULT,
        .resolution_hz = RES_HZ,
        .mem_block_symbols = 48,
        .trans_queue_depth = 2,
    };
    if (rmt_new_tx_channel(&cfg, &s_chan) != ESP_OK) {
        ESP_LOGW(TAG, "no RMT channel, LED disabled");
        s_chan = NULL;
        return;
    }
    /* WS2812 timing: T0H 0.3 us / T0L 0.9 us, T1H 0.9 us / T1L 0.3 us */
    const rmt_bytes_encoder_config_t enc = {
        .bit0 = {.level0 = 1, .duration0 = 3, .level1 = 0, .duration1 = 9},
        .bit1 = {.level0 = 1, .duration0 = 9, .level1 = 0, .duration1 = 3},
        .flags.msb_first = 1,
    };
    ESP_ERROR_CHECK(rmt_new_bytes_encoder(&enc, &s_enc));
    ESP_ERROR_CHECK(rmt_enable(s_chan));
    wids_led_set_state(0);
}

void wids_led_set_state(int state)
{
    if (state == s_last) return;
    s_last = state;
    switch (state) {
    case 2: write_grb(40, 0, 0); break;  /* red */
    case 1: write_grb(30, 12, 0); break; /* amber */
    default: write_grb(0, 4, 0); break;  /* dim green */
    }
}

#else

void wids_led_init(void) {}
void wids_led_set_state(int state) { (void)state; }

#endif
