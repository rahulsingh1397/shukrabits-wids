/*
 * main.c — C6 WIDS node: passive deauth/disassoc flood detector.
 *
 * Stage 1 of the build: promiscuous capture -> 802.11 subtype classifier ->
 * flood detector + anomaly score -> serial output (human log lines plus one
 * "WIDS {json}" line per event). This firmware never transmits frames of
 * its own: Wi-Fi mode is NULL (no station, no access point), receive only.
 */
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#include "esp_event.h"
#include "esp_system.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "nvs.h"
#include "nvs_flash.h"
#include "wids_detector.h"
#include "wids_json.h"
#include "wids_node.h"

static const char *TAG = "wids";

QueueHandle_t g_wids_queue;

static wids_detector_t s_det; /* ~18 KB, static so it is not on a task stack */
static wids_msg_t s_msg;      /* receive buffer for the detector task */

/* ------------------------------------------------------------ events */

static void on_event(const wids_event_t *ev, void *ctx)
{
    (void)ctx;
    char mac[18], flags[128];
    wids_mac_fmt(ev->bssid, mac);
    wids_flags_str(ev->flags, flags, sizeof(flags));
    wids_ui_event(ev);
    wids_sd_event(ev);

    switch (ev->kind) {
    case WIDS_EV_CHANNEL_FLOOD:
        ESP_LOGW(TAG, "CHANNEL FLOOD ch%u: %" PRIu32 " kills/s from %u different BSSIDs", ev->channel, ev->fps,
                 ev->n_targets);
        break;
    case WIDS_EV_FAKE_AP:
        ESP_LOGW(TAG, "FAKE AP %s \"%s\" ch%u: open (no password), but a protected network uses this name", mac,
                 ev->ssid, ev->channel);
        break;
    case WIDS_EV_CLONED_AP:
        ESP_LOGW(TAG, "CLONED AP %s \"%s\": one address heard on ch%u and ch%u [%s]", mac, ev->ssid, ev->channel,
                 ev->alt_channel, flags);
        break;
    case WIDS_EV_KARMA: /* no name: it would be one a phone asked for */
        ESP_LOGW(TAG, "KARMA %s ch%u: answers phones for %u different names", mac, ev->channel, ev->n_ssids);
        break;
    case WIDS_EV_UNKNOWN_AP:
        ESP_LOGW(TAG, "NOT MINE %s \"%s\" ch%u: uses the name of my network%s", mac, ev->ssid, ev->channel,
                 (ev->flags & WIDS_F_AFTER_DEAUTH) ? ", right after a disconnect attack" : "");
        break;
    case WIDS_EV_ATTACK_END:
        ESP_LOGW(TAG, "attack ended  %s \"%s\" ch%u: %" PRIu32 " frames over %" PRIu32 " ms, peak %" PRIu32 "/s",
                 mac, ev->ssid, ev->channel, ev->episode_frames, ev->duration_ms, ev->peak_fps);
        break;
    default:
        ESP_LOGW(TAG, "%-13s %s \"%s\" ch%u score=%u %" PRIu32 "/s [%s] pmf=%s effective=%s",
                 wids_ev_name(ev->kind), mac, ev->ssid, ev->channel, ev->score, ev->fps, flags,
                 wids_pmf_name(ev->pmf), wids_effective_str(ev->pmf));
        break;
    }
#if CONFIG_WIDS_JSON
    char line[512];
    wids_event_json(ev, line, sizeof(line));
    printf("WIDS %s\n", line);
#endif
}

/* ------------------------------------------------------------ stats */

static const char *reset_reason_name(esp_reset_reason_t r)
{
    switch (r) {
    case ESP_RST_POWERON: return "power-on";
    case ESP_RST_EXT: return "reset pin";
    case ESP_RST_SW: return "software restart";
    case ESP_RST_PANIC: return "crash (panic)";
    case ESP_RST_INT_WDT: return "interrupt watchdog";
    case ESP_RST_TASK_WDT: return "task watchdog";
    case ESP_RST_WDT: return "other watchdog (system hung)";
    case ESP_RST_BROWNOUT: return "brownout (supply voltage dipped)";
    case ESP_RST_USB: return "USB (PC)";
    case ESP_RST_JTAG: return "JTAG";
    case ESP_RST_PWR_GLITCH: return "power glitch";
    case ESP_RST_CPU_LOCKUP: return "CPU lockup";
    default: return "other";
    }
}

static void print_stats(uint32_t *prev, uint32_t secs)
{
    static bool told;
    if (!told) { /* repeated here, 10 s in: a USB link dropped by a reset is back by then */
        const esp_reset_reason_t r = esp_reset_reason();
        ESP_LOGI(TAG, "this start was after: %s (code %d)", reset_reason_name(r), (int)r);
        told = true;
    }
    char buf[256];
    size_t o = 0;
    for (int k = 0; k < WIDS_K_COUNT && o < sizeof(buf); k++) {
        uint32_t d = s_det.kind_count[k] - prev[k];
        prev[k] = s_det.kind_count[k];
        if (d) {
            o += (size_t)snprintf(buf + o, sizeof(buf) - o, " %s=%" PRIu32, wids_kind_name((wids_kind_t)k), d);
        }
    }
    ESP_LOGI(TAG, "last %" PRIu32 "s:%s | aps=%u drops=%" PRIu32 " heap=%" PRIu32 " state=%s", secs,
             o ? buf : " (no frames)", (unsigned)wids_aptable_count(&s_det.aps), wids_capture_drops(),
             esp_get_free_heap_size(), wids_state_name(wids_det_max_state(&s_det)));
}

/* ------------------------------------------------------------ detector task */

/* ------------------------------------------------------------ my networks */

static wids_trusted_t s_mine[WIDS_MAX_TRUSTED];
static size_t s_n_mine;
static bool s_mine_dirty; /* the detector task hands the new list to the detector */
static portMUX_TYPE s_mine_mux = portMUX_INITIALIZER_UNLOCKED;

static int mine_find(const uint8_t bssid[6])
{
    for (size_t i = 0; i < s_n_mine; i++)
        if (wids_mac_eq(s_mine[i].bssid, bssid)) return (int)i;
    return -1;
}

bool wids_mine_has(const uint8_t bssid[6])
{
    portENTER_CRITICAL(&s_mine_mux);
    const bool has = mine_find(bssid) >= 0;
    portEXIT_CRITICAL(&s_mine_mux);
    return has;
}

/* Write the list, then read its size back so a failed save is never silent. */
static esp_err_t mine_save(const wids_trusted_t *list, size_t n)
{
    nvs_handle_t h;
    esp_err_t err = nvs_open("wids", NVS_READWRITE, &h);
    if (err != ESP_OK) return err;
    err = n ? nvs_set_blob(h, "mine", list, n * sizeof list[0]) : nvs_erase_key(h, "mine");
    if (err == ESP_ERR_NVS_NOT_FOUND) err = ESP_OK; /* nothing to erase */
    if (err == ESP_OK) err = nvs_commit(h);
    size_t len = 0;
    const esp_err_t check = nvs_get_blob(h, "mine", NULL, &len);
    nvs_close(h);
    if (err == ESP_OK && (n ? check != ESP_OK || len != n * sizeof list[0] : check != ESP_ERR_NVS_NOT_FOUND))
        err = ESP_ERR_INVALID_SIZE;
    return err;
}

/* Called by the screen when "This is mine" is tapped. Saves before returning. */
int wids_mine_toggle(const uint8_t bssid[6], const char *ssid)
{
    wids_trusted_t copy[WIDS_MAX_TRUSTED];
    bool full = false;
    portENTER_CRITICAL(&s_mine_mux);
    const int i = mine_find(bssid);
    if (i >= 0) {
        s_mine[i] = s_mine[--s_n_mine];
    } else if (s_n_mine < WIDS_MAX_TRUSTED) {
        wids_trusted_t *t = &s_mine[s_n_mine++];
        memset(t, 0, sizeof *t);
        memcpy(t->bssid, bssid, sizeof t->bssid);
        strlcpy(t->ssid, ssid, sizeof t->ssid);
    } else {
        full = true;
    }
    if (!full) s_mine_dirty = true;
    const size_t n = s_n_mine;
    memcpy(copy, s_mine, sizeof copy);
    portEXIT_CRITICAL(&s_mine_mux);
    if (full) return -1;
    const esp_err_t err = mine_save(copy, n);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "my networks: save failed (%s); kept until restart", esp_err_to_name(err));
        return -2;
    }
    ESP_LOGI(TAG, "my networks: %u saved", (unsigned)n);
    return (int)n;
}

static void mine_load(void)
{
    nvs_handle_t h;
    size_t len = sizeof s_mine;
    if (nvs_open("wids", NVS_READONLY, &h) != ESP_OK) return; /* nothing saved yet */
    if (nvs_get_blob(h, "mine", s_mine, &len) == ESP_OK) s_n_mine = len / sizeof s_mine[0];
    nvs_close(h);
    wids_det_set_trusted(&s_det, s_mine, s_n_mine);
    ESP_LOGI(TAG, "my networks: %u saved", (unsigned)s_n_mine);
}

/* Detector task only: hand a changed list to the detector. */
static void mine_apply(void)
{
    wids_trusted_t copy[WIDS_MAX_TRUSTED];
    portENTER_CRITICAL(&s_mine_mux);
    const bool dirty = s_mine_dirty;
    const size_t n = s_n_mine;
    memcpy(copy, s_mine, sizeof copy);
    s_mine_dirty = false;
    portEXIT_CRITICAL(&s_mine_mux);
    if (!dirty) return;
    wids_det_set_trusted(&s_det, copy, n);
}

static void detector_task(void *arg)
{
    (void)arg;
    wids_det_cfg_t cfg;
    wids_det_cfg_default(&cfg);
    cfg.warn_fps = CONFIG_WIDS_WARN_FPS;
    cfg.crit_fps = CONFIG_WIDS_CRIT_FPS;
    cfg.min_frames = CONFIG_WIDS_MIN_FRAMES;
    cfg.suspect_score = CONFIG_WIDS_SUSPECT_SCORE;
    cfg.attack_score = CONFIG_WIDS_ATTACK_SCORE;
    cfg.escalate_windows = CONFIG_WIDS_ESCALATE_WINDOWS;
    cfg.clear_windows = CONFIG_WIDS_CLEAR_WINDOWS;
    cfg.seq_gap = CONFIG_WIDS_SEQ_GAP;
    cfg.rssi_delta_db = CONFIG_WIDS_RSSI_DELTA;
    wids_det_init(&s_det, &cfg, on_event, NULL);
    mine_load();

    static uint32_t prev[WIDS_K_COUNT];
    int64_t last_stats = esp_timer_get_time();

    for (;;) {
        if (xQueueReceive(g_wids_queue, &s_msg, portMAX_DELAY) != pdTRUE) {
            continue;
        }
        if (s_msg.kind == WIDS_MSG_FRAME) {
            const wids_rx_t rx = {
                .t_us = s_msg.t_us,
                .rssi = s_msg.rssi,
                .channel = s_msg.channel,
                .data = s_msg.data,
                .len = s_msg.caplen,
            };
            wids_det_on_frame(&s_det, &rx);
            wids_sd_frame(&s_msg);
            continue;
        }

        /* WINDOW_END: score the channel we just left, then housekeeping */
        wids_det_on_window_end(&s_det, s_msg.channel, s_msg.window_us, s_msg.t_us);
        mine_apply();
        wids_sd_networks(&s_det);
        wids_led_set_state((int)wids_det_max_state(&s_det));
        wids_ui_tick(&s_det, s_msg.channel, wids_capture_rx(), wids_capture_drops());

        const int64_t now = esp_timer_get_time();
        if (now - last_stats >= (int64_t)CONFIG_WIDS_STATS_INTERVAL_S * 1000000) {
            print_stats(prev, (uint32_t)((now - last_stats) / 1000000));
            last_stats = now;
        }
    }
}

/* ------------------------------------------------------------ setup */

static void init_nvs(void)
{
    /* The Wi-Fi driver keeps calibration data in NVS. */
    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        err = nvs_flash_init();
    }
    ESP_ERROR_CHECK(err);
}

static void init_wifi_rx_only(void)
{
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    const wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));
    ESP_ERROR_CHECK(esp_wifi_set_storage(WIFI_STORAGE_RAM));
    ESP_ERROR_CHECK(esp_wifi_set_country_code(CONFIG_WIDS_COUNTRY, false));
    /* NULL mode: radio on, no station and no SoftAP, so we never associate,
     * never beacon, and the hopper is free to change channel. */
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_NULL));
    ESP_ERROR_CHECK(esp_wifi_start());
}

void app_main(void)
{
    ESP_LOGI(TAG, "C6 WIDS node starting (receive-only)");
    init_nvs();
    wids_led_init();

    g_wids_queue = xQueueCreate(CONFIG_WIDS_QUEUE_LEN, sizeof(wids_msg_t));
    configASSERT(g_wids_queue);

    /* Consumer first, so nothing is queued with nobody to read it. Priority
     * sits below the Wi-Fi task (23) and above the hopper (5). */
    xTaskCreate(detector_task, "wids_det", 6144, NULL, 10, NULL);

    init_wifi_rx_only();
    wids_capture_start();
    wids_hopper_start();

    /* Last, so a missing module never delays capture. */
    wids_pn532_start();
    wids_gps_start();
    wids_radios_start();
    wids_sd_start();
    wids_ble_start();
    wids_zb_start();
    wids_ir_start();
    wids_ui_start();
}
