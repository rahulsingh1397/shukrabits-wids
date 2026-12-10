/*
 * hopper.c — channel hopping and observation-window ticks.
 *
 * One radio can listen to one channel at a time. Hopping trades depth for
 * breadth: with 11 channels x 250 ms each, any one channel is heard about
 * 9% of the time. A flood (tens to thousands of frames/s) still shows up on
 * every visit; a short burst can fall between visits. Park the radio
 * (WIDS_HOP=n) when you care about one specific network.
 *
 * Every dwell ends with a WINDOW_END message so the detector scores exactly
 * the time it was actually listening on that channel.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esp_log.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "freertos/task.h"
#include "wids_node.h"

static const char *TAG = "hopper";

#define MAX_CH 14

static uint8_t s_channels[MAX_CH];
static int s_nch;
static volatile uint32_t s_window_drops;

static void parse_channels(void)
{
#if CONFIG_WIDS_HOP
    char buf[64];
    strncpy(buf, CONFIG_WIDS_CHANNELS, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = '\0';
    char *save = NULL;
    for (char *tok = strtok_r(buf, ", ", &save); tok && s_nch < MAX_CH; tok = strtok_r(NULL, ", ", &save)) {
        int c = atoi(tok);
        if (c >= 1 && c <= 13) {
            s_channels[s_nch++] = (uint8_t)c;
        } else {
            ESP_LOGW(TAG, "ignoring channel '%s'", tok);
        }
    }
#else
    s_channels[0] = CONFIG_WIDS_FIXED_CHANNEL;
    s_nch = 1;
#endif
    if (s_nch == 0) {
        ESP_LOGW(TAG, "empty channel list, falling back to 1/6/11");
        s_channels[0] = 1;
        s_channels[1] = 6;
        s_channels[2] = 11;
        s_nch = 3;
    }
}

static void post_window_end(uint8_t ch, uint32_t window_us)
{
    wids_msg_t m = {
        .kind = WIDS_MSG_WINDOW_END,
        .channel = ch,
        .window_us = window_us,
        .t_us = (uint64_t)esp_timer_get_time(),
        .caplen = 0,
    };
    /* Normal task context: may wait briefly. Losing a window only delays a
     * verdict by one dwell, so a timeout + counter is acceptable. */
    if (xQueueSend(g_wids_queue, &m, pdMS_TO_TICKS(100)) != pdTRUE) {
        s_window_drops++;
    }
}

static void hopper_task(void *arg)
{
    (void)arg;
    const TickType_t dwell = pdMS_TO_TICKS(CONFIG_WIDS_DWELL_MS);
    int i = 0;
    uint8_t current = 0;
    for (;;) {
        const uint8_t ch = s_channels[i];
        if (ch != current) {
            esp_err_t err = esp_wifi_set_channel(ch, WIFI_SECOND_CHAN_NONE);
            if (err != ESP_OK) {
                ESP_LOGW(TAG, "set_channel(%u) failed: %s", ch, esp_err_to_name(err));
                i = (i + 1) % s_nch;
                vTaskDelay(pdMS_TO_TICKS(10));
                continue;
            }
            current = ch;
        }
        const int64_t start = esp_timer_get_time();
        vTaskDelay(dwell);
        post_window_end(ch, (uint32_t)(esp_timer_get_time() - start));
        i = (i + 1) % s_nch;
    }
}

uint32_t wids_hopper_window_drops(void)
{
    return s_window_drops;
}

void wids_hopper_start(void)
{
    parse_channels();
    char list[3 * MAX_CH + 1] = {0};
    size_t o = 0;
    for (int k = 0; k < s_nch && o + 4 < sizeof(list); k++) {
        o += (size_t)snprintf(list + o, sizeof(list) - o, "%s%u", k ? "," : "", s_channels[k]);
    }
    ESP_LOGI(TAG, "%s on [%s], dwell %d ms", s_nch > 1 ? "hopping" : "parked", list, CONFIG_WIDS_DWELL_MS);
    xTaskCreate(hopper_task, "wids_hop", 3072, NULL, 5, NULL);
}
