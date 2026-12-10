/*
 * Bluetooth watcher: a PASSIVE LE scan over raw HCI, with the controller only
 * (no host stack, which saves RAM). Passive means the controller only listens:
 * it sends no scan requests, and nothing here starts advertising or connects.
 * The only commands sent are Reset, Set Event Mask, LE Set Scan Parameters
 * (type 0x00 = passive) and LE Set Scan Enable.
 *
 * Device addresses go into wids_ble (RAM) and nowhere else: not the log, not
 * the screen, not the SD card.
 */
#include <inttypes.h>
#include <string.h>

#include "esp_bt.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "wids_ble.h"
#include "wids_node.h"

#if CONFIG_WIDS_BLE

static const char *TAG = "ble";

#define SCAN_INTERVAL 1600 /* 1 s, in 0.625 ms units */
#define SCAN_WINDOW (SCAN_INTERVAL * CONFIG_WIDS_BLE_SCAN_PCT / 100)

typedef struct {
    uint8_t addr[6];
    int8_t rssi;
    uint8_t len;
    uint8_t ad[31]; /* legacy advertising data is at most 31 bytes */
} adv_t;

static QueueHandle_t s_q;
static SemaphoreHandle_t s_cmd_done; /* a Command Complete arrived */
static volatile uint16_t s_cmd_op;
static volatile uint8_t s_cmd_status;
static SemaphoreHandle_t s_lock; /* s_ble: BLE task + GPS task */
static wids_ble_t s_ble;
static volatile uint32_t s_drops;

static uint32_t now_s(void) { return (uint32_t)(esp_timer_get_time() / 1000000); }

static void on_send_ready(void) {}

/* LE Advertising Report. The spec lays out N reports as arrays, field by
 * field: types[N], addr types[N], addrs[N], lengths[N], data..., rssis[N]. */
static void on_adv_report(const uint8_t *e, uint8_t plen)
{
    const unsigned n = e[1];
    if (n == 0 || 2u + 10u * n > plen) return;
    const uint8_t *addr = e + 2 + 2 * n, *lens = e + 2 + 8 * n, *data = e + 2 + 9 * n;
    unsigned total = 0;
    for (unsigned i = 0; i < n; i++) total += lens[i];
    if (2u + 10u * n + total > plen) return;
    const uint8_t *rssi = data + total;
    for (unsigned i = 0; i < n; i++) {
        adv_t a;
        for (int b = 0; b < 6; b++) a.addr[b] = addr[6 * i + 5 - b]; /* HCI sends it backwards */
        a.rssi = (int8_t)rssi[i];
        a.len = lens[i] > sizeof a.ad ? sizeof a.ad : lens[i];
        memcpy(a.ad, data, a.len);
        data += lens[i];
        if (xQueueSend(s_q, &a, 0) != pdTRUE) s_drops++;
    }
}

/* Controller -> host. Runs in the controller's task: copy and return. */
static int on_packet(uint8_t *p, uint16_t len)
{
    if (len < 3 || p[0] != 0x04) return 0; /* HCI events only */
    const uint8_t code = p[1], plen = p[2];
    if (3u + plen > len) return 0;
    const uint8_t *e = p + 3;
    if (code == 0x0E && plen >= 4) { /* Command Complete */
        s_cmd_op = (uint16_t)(e[1] | e[2] << 8);
        s_cmd_status = e[3];
        xSemaphoreGive(s_cmd_done);
    } else if (code == 0x3E && plen >= 2 && e[0] == 0x02) { /* LE Meta: Advertising Report */
        on_adv_report(e, plen);
    }
    return 0;
}

static const esp_vhci_host_callback_t s_vhci = {on_send_ready, on_packet};

static bool hci_cmd(uint16_t op, const uint8_t *param, uint8_t n)
{
    uint8_t buf[4 + 8];
    if (n > sizeof buf - 4) return false;
    buf[0] = 0x01; /* HCI command */
    buf[1] = (uint8_t)op;
    buf[2] = (uint8_t)(op >> 8);
    buf[3] = n;
    if (n) memcpy(buf + 4, param, n);
    for (int i = 0; i < 100 && !esp_vhci_host_check_send_available(); i++) vTaskDelay(pdMS_TO_TICKS(10));
    xSemaphoreTake(s_cmd_done, 0); /* forget a stale one */
    esp_vhci_host_send_packet(buf, (uint16_t)(4 + n));
    if (xSemaphoreTake(s_cmd_done, pdMS_TO_TICKS(1000)) != pdTRUE) {
        ESP_LOGE(TAG, "HCI command 0x%04x: no answer", op);
        return false;
    }
    if (s_cmd_op != op || s_cmd_status != 0) {
        ESP_LOGE(TAG, "HCI command 0x%04x: status 0x%02x", op, s_cmd_status);
        return false;
    }
    return true;
}

static bool scan_start(void)
{
    /* Event mask: the default plus LE Meta events (bit 61). */
    static const uint8_t mask[8] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x1F, 0x00, 0x20};
    /* 0x00 = PASSIVE: listen only, never send a scan request. */
    static const uint8_t params[7] = {0x00, SCAN_INTERVAL & 0xFF, SCAN_INTERVAL >> 8, SCAN_WINDOW & 0xFF,
                                      SCAN_WINDOW >> 8, 0x00 /* own address type */, 0x00 /* accept all */};
    static const uint8_t enable[2] = {0x01, 0x00}; /* on; repeats kept (spam and "still here" need them) */
    return hci_cmd(0x0C03, NULL, 0)            /* Reset */
           && hci_cmd(0x0C01, mask, 8)         /* Set Event Mask */
           && hci_cmd(0x200B, params, 7)       /* LE Set Scan Parameters */
           && hci_cmd(0x200C, enable, 2);      /* LE Set Scan Enable */
}

void wids_ble_gps(const wids_gps_t *g)
{
    static uint32_t last = UINT32_MAX;
    /* A wild position (few satellites, poor geometry) would look like you
     * moved, and could make a tracker look like it followed you. */
    if (!s_lock || !g->fix || g->sats_used < 4 || g->hdop > 5.0f) return;
    const uint32_t now = now_s();
    if (now == last) return; /* once a second is plenty */
    last = now;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    wids_ble_position(&s_ble, now, g->lat, g->lon);
    xSemaphoreGive(s_lock);
}

static void log_event(const wids_ble_event_t *ev)
{
    if (ev->ev == WIDS_BLE_EV_FOLLOWING)
        ESP_LOGW(TAG, "TRACKER FOLLOWING: %s with you for %u min while you moved %" PRIu32 " m",
                 wids_ble_kind_name(ev->kind), ev->minutes, ev->metres);
    else
        ESP_LOGW(TAG, "BLUETOOTH SPAM: %s pop-ups from %u different addresses in 10 s",
                 wids_ble_kind_name(ev->kind), ev->addrs);
}

static void ble_task(void *arg)
{
    (void)arg;
    uint32_t last_tick = 0, reports = 0, next_log = CONFIG_WIDS_STATS_INTERVAL_S;
    for (;;) {
        adv_t a;
        if (xQueueReceive(s_q, &a, pdMS_TO_TICKS(200)) == pdTRUE) {
            xSemaphoreTake(s_lock, portMAX_DELAY);
            wids_ble_report(&s_ble, now_s(), a.addr, a.rssi, a.ad, a.len);
            xSemaphoreGive(s_lock);
            reports++;
        }
        const uint32_t now = now_s();
        if (now == last_tick) continue;
        last_tick = now;
        wids_ble_event_t ev[4];
        wids_ble_summary_t sum;
        xSemaphoreTake(s_lock, portMAX_DELAY);
        const int n = wids_ble_tick(&s_ble, now, ev, 4);
        wids_ble_summary(&s_ble, now, &sum);
        xSemaphoreGive(s_lock);
        for (int i = 0; i < n; i++) {
            log_event(&ev[i]);
            wids_ui_ble_event(&ev[i]);
        }
        wids_ui_ble(&sum);
        if (now >= next_log) {
            next_log = now + CONFIG_WIDS_STATS_INTERVAL_S;
            unsigned trackers = 0;
            for (int k = 0; k < WIDS_BLE_N_KINDS; k++)
                if (WIDS_BLE_IS_TRACKER(k)) trackers += sum.now[k];
            ESP_LOGI(TAG, "bluetooth: %u devices, %u trackers, %u pop-up addresses; %" PRIu32 " reports, %" PRIu32
                          " dropped", sum.devices, trackers, sum.spam_addrs, reports, s_drops);
            reports = 0;
        }
    }
}

void wids_ble_start(void)
{
    wids_ble_init(&s_ble, NULL);
    s_q = xQueueCreate(32, sizeof(adv_t));
    s_cmd_done = xSemaphoreCreateBinary();
    s_lock = xSemaphoreCreateMutex();
    if (!s_q || !s_cmd_done || !s_lock) {
        ESP_LOGE(TAG, "out of memory; Bluetooth watcher off");
        return;
    }
    esp_bt_controller_config_t cfg = BT_CONTROLLER_INIT_CONFIG_DEFAULT();
    esp_err_t err = esp_bt_controller_init(&cfg);
    if (err == ESP_OK) err = esp_bt_controller_enable(ESP_BT_MODE_BLE);
    if (err == ESP_OK) err = esp_vhci_host_register_callback(&s_vhci);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "controller: %s; Bluetooth watcher off", esp_err_to_name(err));
        return;
    }
    if (!scan_start()) {
        ESP_LOGE(TAG, "scan did not start; Bluetooth watcher off");
        return;
    }
    if (xTaskCreate(ble_task, "ble", 3072, NULL, 3, NULL) != pdPASS) {
        ESP_LOGE(TAG, "no memory for the task; Bluetooth watcher off");
        return;
    }
    ESP_LOGI(TAG, "listening: passive scan %d ms of every 1000 ms; nothing is sent, addresses stay in RAM",
             SCAN_WINDOW * 5 / 8);
}

#endif /* CONFIG_WIDS_BLE */
