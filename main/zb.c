/*
 * Zigbee/Thread watcher: the C6's IEEE 802.15.4 radio in promiscuous receive,
 * hopping channels 11-26, only while its screen is open.
 *
 * Receive only. Nothing here calls esp_ieee802154_transmit(), and the
 * driver's automatic acknowledgements are switched off: with them on, the
 * radio would answer frames that ask for an ACK. If they cannot be switched
 * off, the radio is turned off again rather than run.
 */
#include <inttypes.h>
#include <string.h>

#include "esp_attr.h"
#include "esp_coex_i154.h"
#include "esp_coexist.h"
#include "esp_ieee802154.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"
#include "wids_node.h"
#include "wids_zb.h"

#if CONFIG_WIDS_ZB

static const char *TAG = "zb";

#define DWELL_MS 250  /* per channel: a full sweep of 16 takes 4 s */
#define ED_SYMBOLS 8  /* energy reading: 8 symbols of 16 us, as 802.15.4 defines it */

/* ESP-IDF has no public setter for these (they live in its private
 * esp_ieee802154_pib.h). They take effect on the next receive(). */
extern void ieee802154_pib_set_auto_ack_tx(bool enable);
extern void ieee802154_pib_set_enhance_ack_tx(bool enable);
extern bool ieee802154_pib_get_auto_ack_tx(void);
extern bool ieee802154_pib_get_enhance_ack_tx(void);

typedef struct {
    uint8_t channel;
    int8_t rssi;
    uint8_t len;
    uint8_t mpdu[127];
} zb_rx_t;

static QueueHandle_t s_q;
static volatile bool s_want;
static volatile int8_t s_noise = -128;
static volatile bool s_noise_new;
static wids_zb_t s_zb; /* zb task only */

/* ---- driver callbacks (may run in an interrupt): copy and return ---- */

void IRAM_ATTR esp_ieee802154_receive_done(uint8_t *frame, esp_ieee802154_frame_info_t *info)
{
    BaseType_t woken = pdFALSE;
    const uint8_t len = frame[0] & 0x7F; /* PHY length byte: MPDU including its 2-byte FCS */
    if (s_q && len >= 3) {
        zb_rx_t m = {.channel = info->channel, .rssi = info->rssi, .len = len};
        memcpy(m.mpdu, frame + 1, len);
        xQueueSendFromISR(s_q, &m, &woken);
    }
    esp_ieee802154_receive_handle_done(frame);
    if (woken) portYIELD_FROM_ISR();
}

void IRAM_ATTR esp_ieee802154_energy_detect_done(int8_t power)
{
    s_noise = power;
    s_noise_new = true;
}

/* Never used (nothing is transmitted), but the driver links to them. */
void IRAM_ATTR esp_ieee802154_receive_sfd_done(void) {}
void IRAM_ATTR esp_ieee802154_receive_at_done(void) {}
void IRAM_ATTR esp_ieee802154_transmit_done(const uint8_t *frame, const uint8_t *ack, esp_ieee802154_frame_info_t *info)
{
    (void)frame;
    (void)ack;
    (void)info;
}
void IRAM_ATTR esp_ieee802154_transmit_failed(const uint8_t *frame, esp_ieee802154_tx_error_t error)
{
    (void)frame;
    (void)error;
}
void IRAM_ATTR esp_ieee802154_transmit_sfd_done(uint8_t *frame) { (void)frame; }

/* ---- the radio ---- */

static bool radio_on(void)
{
    static bool coex;
    if (!coex) { /* share the antenna with Wi-Fi and Bluetooth */
        esp_coex_wifi_i154_enable();
        coex = true;
    } else {
        esp_coex_ieee802154_status_enable();
    }
    if (esp_ieee802154_enable() != ESP_OK) {
        ESP_LOGE(TAG, "802.15.4 radio did not start");
        return false;
    }
    esp_ieee802154_set_promiscuous(true);
    esp_ieee802154_set_coordinator(false);
    ieee802154_pib_set_auto_ack_tx(false);
    ieee802154_pib_set_enhance_ack_tx(false);
    if (ieee802154_pib_get_auto_ack_tx() || ieee802154_pib_get_enhance_ack_tx()) {
        ESP_LOGE(TAG, "could not switch off automatic acknowledgements; radio stays off");
        esp_ieee802154_disable();
        return false;
    }
    esp_ieee802154_set_rx_when_idle(true);
    wids_zb_init(&s_zb); /* figures count from when the screen was opened */
    xQueueReset(s_q);
    ESP_LOGI(TAG, "listening: channels 11-26, %d ms each; automatic acknowledgements off, nothing is sent; "
                  "Wi-Fi hears nothing until you press Stop or leave the page", DWELL_MS);
    return true;
}

static void radio_off(void)
{
    /* Stop receiving first: disable alone gates the radio's clock while it is
     * still receiving, and it then keeps the shared antenna from Wi-Fi (seen
     * on the board: Wi-Fi heard nothing until power was removed). */
    esp_ieee802154_sleep();
    esp_ieee802154_disable();
    /* Tell the antenna sharing that 802.15.4 is off: otherwise it keeps a
     * share of airtime for it, and Wi-Fi hears about half as much (seen). */
    esp_coex_ieee802154_status_disable();
    int lo = 127, hi = -128; /* the noise range, to check the screen's colour bands */
    for (int i = 0; i < WIDS_ZB_CHANNELS; i++) {
        if (s_zb.noise[i] == -128) continue;
        if (s_zb.noise[i] < lo) lo = s_zb.noise[i];
        if (s_zb.noise[i] > hi) hi = s_zb.noise[i];
    }
    ESP_LOGI(TAG, "stopped: %" PRIu32 " Zigbee, %" PRIu32 " Thread, %" PRIu32 " other frames heard; "
                  "noise %d to %d dBm; Wi-Fi hears again",
             s_zb.zigbee, s_zb.thread, s_zb.unknown, lo, hi);
}

static void zb_task(void *arg)
{
    (void)arg;
    bool on = false;
    uint8_t ch = WIDS_ZB_CH_LAST;
    int64_t next_hop = 0;
    uint32_t last_ui = 0;
    for (;;) {
        if (s_want != on) {
            if (s_want) on = radio_on();
            else {
                radio_off();
                on = false;
            }
            if (!on) s_want = false; /* do not retry in a loop after a failure */
        }
        if (!on) {
            vTaskDelay(pdMS_TO_TICKS(100));
            continue;
        }
        const int64_t now_us = esp_timer_get_time();
        if (now_us >= next_hop) {
            if (s_noise_new) wids_zb_noise(&s_zb, ch, s_noise);
            s_noise_new = false;
            ch = ch >= WIDS_ZB_CH_LAST ? WIDS_ZB_CH_FIRST : (uint8_t)(ch + 1);
            esp_ieee802154_set_channel(ch);
            esp_ieee802154_energy_detect(ED_SYMBOLS);
            vTaskDelay(pdMS_TO_TICKS(2));
            esp_ieee802154_receive();
            next_hop = now_us + DWELL_MS * 1000;
        }
        zb_rx_t m;
        const uint32_t now = (uint32_t)(now_us / 1000000);
        /* At most 16 per pass, so a busy channel can't stop the hopping. */
        for (int i = 0; i < 16 && xQueueReceive(s_q, &m, i ? 0 : pdMS_TO_TICKS(20)) == pdTRUE; i++)
            wids_zb_add(&s_zb, now, m.channel, m.rssi, m.mpdu, m.len);
        if (now != last_ui) {
            last_ui = now;
            wids_ui_zb(&s_zb, ch);
        }
    }
}

void wids_zb_start(void)
{
    /* A restart from the PC (or a crash) does not reset the radio section. If
     * the Zigbee page was open at that moment, its receiver is still claiming
     * the antenna and Wi-Fi hears nothing. Enabling resets the 802.15.4 MAC;
     * sleep then stops it cleanly. */
    if (esp_ieee802154_enable() == ESP_OK) esp_ieee802154_sleep();
    esp_ieee802154_disable();
}

void wids_zb_listen(bool on)
{
    static bool started;
    if (!started) {
        if (!on) return;
        s_q = xQueueCreate(16, sizeof(zb_rx_t));
        if (!s_q || xTaskCreate(zb_task, "zb", 3072, NULL, 3, NULL) != pdPASS) {
            ESP_LOGE(TAG, "out of memory; Zigbee watcher off");
            return;
        }
        started = true;
    }
    s_want = on;
}

bool wids_zb_listening(void)
{
    return s_want; /* cleared by the task if the radio refuses to start */
}

#endif /* CONFIG_WIDS_ZB */
