/*
 * capture.c — promiscuous-mode receive path.
 *
 * The callback runs inside the Wi-Fi driver's task. Rules for code here:
 * no blocking, no malloc, no logging. Copy what we need, hand it off, return.
 * If the queue is full we drop and count; we never stall the radio.
 */
#include <string.h>

#include "esp_check.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "wids_node.h"

static const char *TAG = "capture";

#define FCS_LEN 4 /* sig_len includes the 4-byte frame check sequence */

static volatile uint32_t s_drops;
static volatile uint32_t s_rx;

/* Only ever touched from the Wi-Fi task, which calls us serially, so one
 * static scratch message is safe and keeps ~280 bytes off its stack. */
static wids_msg_t s_scratch;

static void promisc_cb(void *buf, wifi_promiscuous_pkt_type_t type)
{
    if (type != WIFI_PKT_MGMT) {
        return; /* filter already restricts this; belt and braces */
    }
    const wifi_promiscuous_pkt_t *pkt = (const wifi_promiscuous_pkt_t *)buf;
    if (pkt->rx_ctrl.rx_state != 0) {
        return; /* PHY reported an error for this frame */
    }
    uint32_t len = pkt->rx_ctrl.sig_len;
    len = (len > FCS_LEN) ? len - FCS_LEN : 0;
    if (len < 2) {
        return;
    }
    s_rx++;

    wids_msg_t *m = &s_scratch;
    m->kind = WIDS_MSG_FRAME;
    m->channel = (uint8_t)pkt->rx_ctrl.channel;
    m->rssi = (int8_t)pkt->rx_ctrl.rssi;
    m->len = (uint16_t)(len > 0xffff ? 0xffff : len);
    m->caplen = (uint16_t)(len < CONFIG_WIDS_SNAPLEN ? len : CONFIG_WIDS_SNAPLEN);
    m->window_us = 0;
    /* rx_ctrl.timestamp is 32-bit microseconds and wraps every ~71 min;
     * use the 64-bit system timer instead. */
    m->t_us = (uint64_t)esp_timer_get_time();
    memcpy(m->data, pkt->payload, m->caplen);

    if (xQueueSend(g_wids_queue, m, 0) != pdTRUE) {
        s_drops++;
    }
}

uint32_t wids_capture_drops(void)
{
    return s_drops;
}

uint32_t wids_capture_rx(void)
{
    return s_rx;
}

void wids_capture_start(void)
{
    const wifi_promiscuous_filter_t filt = {
        .filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT,
    };
    ESP_ERROR_CHECK(esp_wifi_set_promiscuous_filter(&filt));
    ESP_ERROR_CHECK(esp_wifi_set_promiscuous_rx_cb(promisc_cb));
    ESP_ERROR_CHECK(esp_wifi_set_promiscuous(true));
    ESP_LOGI(TAG, "promiscuous capture on (management frames, snaplen %d)", CONFIG_WIDS_SNAPLEN);
}
