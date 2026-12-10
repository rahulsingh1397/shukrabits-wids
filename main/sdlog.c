/*
 * SD card log: the display module's micro SD slot, on the shared SPI bus.
 * It only writes our own files; nothing is ever transmitted.
 *
 *   /sd/alerts.csv    one row per alert
 *   /sd/networks.csv  WiGLE CSV: each network once per power-on, only with a GPS fix
 *   /sd/alerts.pcap   disconnect frames and beacons while an alert is fresh (30 s);
 *                     open it in Wireshark
 *
 * Privacy: probe requests and responses are never written: they carry the
 * names of networks that nearby phones are looking for.
 *
 * Producers (detector, GPS, events) only copy into a ring buffer; one low-
 * priority task does all card writes. With no card, it tries again every
 * 30 s and the rest of the device runs as normal.
 */
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

#include "esp_log.h"
#include "esp_timer.h"
#include "esp_vfs_fat.h"
#include "freertos/FreeRTOS.h"
#include "freertos/ringbuf.h"
#include "freertos/task.h"
#include "sdmmc_cmd.h"
#include "wids_aptable.h"
#include "wids_json.h"
#include "wids_node.h"

#if CONFIG_WIDS_SD

static const char *TAG = "sd";
#define MOUNT "/sd"
#define RETRY_US 30000000LL
#define PCAP_HOLD_US 30000000LL /* keep frames this long after the last alert */
#define GPS_FRESH_US 3000000LL  /* a position older than this is not used */
#define SEEN_SLOTS 1024         /* networks already in networks.csv this power-on */

enum { F_ALERTS, F_NETS, F_PCAP, N_FILES };
static const char *const PATH[N_FILES] = {MOUNT "/alerts.csv", MOUNT "/networks.csv", MOUNT "/alerts.pcap"};

static RingbufHandle_t s_ring;
static volatile bool s_mounted;
static volatile int64_t s_pcap_until;
static uint32_t s_lost; /* records dropped because the ring was full */

static portMUX_TYPE s_gps_mux = portMUX_INITIALIZER_UNLOCKED;
static wids_gps_t s_gps;
static int64_t s_gps_t;

/* ------------------------------------------------------------ producers (any task) */

static void put(uint8_t file, const void *data, size_t len)
{
    if (!s_mounted || !s_ring) return;
    uint8_t *item;
    if (xRingbufferSendAcquire(s_ring, (void **)&item, len + 1, 0) != pdTRUE) {
        s_lost++;
        return;
    }
    item[0] = file;
    memcpy(item + 1, data, len);
    xRingbufferSendComplete(s_ring, item);
}

void wids_sd_gps(const wids_gps_t *g)
{
    portENTER_CRITICAL(&s_gps_mux);
    s_gps = *g;
    s_gps_t = esp_timer_get_time();
    portEXIT_CRITICAL(&s_gps_mux);
}

/* A fresh fix, or false. */
static bool gps_now(wids_gps_t *g)
{
    portENTER_CRITICAL(&s_gps_mux);
    *g = s_gps;
    const int64_t t = s_gps_t;
    portEXIT_CRITICAL(&s_gps_mux);
    return t && g->fix && esp_timer_get_time() - t < GPS_FRESH_US;
}

/* CSV field: quoted, quotes doubled, control bytes replaced. */
static void csv_text(char *out, size_t n, const char *s)
{
    size_t o = 0;
    out[o++] = '"';
    for (; *s && o + 3 < n; s++) {
        const char c = (unsigned char)*s < 0x20 ? '?' : *s;
        if (c == '"') out[o++] = '"';
        out[o++] = c;
    }
    out[o++] = '"';
    out[o] = '\0';
}

void wids_sd_event(const wids_event_t *ev)
{
    s_pcap_until = esp_timer_get_time() + PCAP_HOLD_US;
    if (!s_mounted) return;
    wids_gps_t g;
    const bool fix = gps_now(&g);
    char mac[18], ssid[72], flags[128], line[384];
    wids_mac_fmt(ev->bssid, mac);
    csv_text(ssid, sizeof ssid, ev->ssid); /* karma events carry no name */
    wids_flags_str(ev->flags, flags, sizeof flags);
    const int n = snprintf(line, sizeof line, "%s,%" PRId64 ",%s,%s,%s,%u,%u,%u,%u,%" PRIu32 ",\"%s\",", g.utc,
                           esp_timer_get_time() / 1000000, wids_ev_name(ev->kind), mac, ssid, ev->channel,
                           ev->alt_channel, ev->n_ssids, ev->score, ev->fps, flags);
    int m = n;
    if (fix && m < (int)sizeof line) m += snprintf(line + m, sizeof line - m, "%.6f,%.6f", g.lat, g.lon);
    else if (m < (int)sizeof line) m += snprintf(line + m, sizeof line - m, ",");
    if (m < (int)sizeof line - 1) {
        line[m++] = '\n';
        put(F_ALERTS, line, (size_t)m);
    }
}

/* Detector task: frames for the pcap, only while an alert is fresh. Only
 * beacons (0x80), disassociation (0xA0) and deauthentication (0xC0). */
void wids_sd_frame(const wids_msg_t *m)
{
    if (!s_mounted || m->caplen < 24 || (int64_t)m->t_us > s_pcap_until) return;
    const uint8_t fc = m->data[0] & 0xFC;
    if (fc != 0x80 && fc != 0xA0 && fc != 0xC0) return;
    uint8_t rec[16 + CONFIG_WIDS_SNAPLEN];
    const uint32_t r[4] = {(uint32_t)(m->t_us / 1000000), (uint32_t)(m->t_us % 1000000), m->caplen, m->len};
    memcpy(rec, r, sizeof r);
    memcpy(rec + 16, m->data, m->caplen);
    put(F_PCAP, rec, 16 + m->caplen);
}

/* Detector task, about once a second: networks not yet in networks.csv. */
void wids_sd_networks(const wids_detector_t *d)
{
    static uint32_t seen[SEEN_SLOTS];
    static int64_t next;
    const int64_t now = esp_timer_get_time();
    if (!s_mounted || now < next) return;
    next = now + 1000000;
    wids_gps_t g;
    if (!gps_now(&g)) return;
    char seen_at[20];
    snprintf(seen_at, sizeof seen_at, "%.10s %.8s", g.utc, g.utc + 11); /* 2026-12-10 01:52:35 */
    for (int i = 0; i < WIDS_MAX_APS; i++) {
        const wids_ap_t *ap = &d->aps.ap[i];
        if (!ap->used || !ap->channel) continue;
        uint32_t h = 2166136261u; /* FNV-1a of the address; 0 marks an empty slot */
        for (int k = 0; k < 6; k++) h = (h ^ ap->bssid[k]) * 16777619u;
        h |= 1;
        int j = (int)(h % SEEN_SLOTS), probes = 0;
        while (seen[j] && seen[j] != h && probes++ < SEEN_SLOTS) j = (j + 1) % SEEN_SLOTS;
        if (seen[j] == h || probes >= SEEN_SLOTS) continue; /* already written, or the table is full */
        seen[j] = h;
        char mac[18], ssid[72], line[256];
        wids_mac_fmt(ap->bssid, mac);
        csv_text(ssid, sizeof ssid, ap->ssid);
        const int n = snprintf(line, sizeof line, "%s,%s,[%s],%s,%u,%d,%.6f,%.6f,%.1f,%.1f,WIFI\n", mac, ssid,
                               wids_security_label(ap), seen_at, ap->channel, wids_ap_rssi(ap), g.lat, g.lon,
                               g.alt_m, g.hdop * 5.0f);
        if (n > 0 && n < (int)sizeof line) put(F_NETS, line, (size_t)n);
    }
}

/* ------------------------------------------------------------ the card (writer task) */

static sdmmc_card_t *s_card;
static FILE *s_f[N_FILES];

static void ui_status(void)
{
    char buf[48];
    uint64_t total = 0, free_b = 0;
    if (!s_mounted) snprintf(buf, sizeof buf, "none");
    else if (esp_vfs_fat_info(MOUNT, &total, &free_b) != ESP_OK) snprintf(buf, sizeof buf, "error");
    else snprintf(buf, sizeof buf, "%.1f GB free", (double)free_b / 1e9);
    wids_ui_sd(buf);
}

static void close_all(void)
{
    for (int i = 0; i < N_FILES; i++) {
        if (s_f[i]) fclose(s_f[i]);
        s_f[i] = NULL;
    }
    if (s_card) esp_vfs_fat_sdcard_unmount(MOUNT, s_card);
    s_card = NULL;
    s_mounted = false;
}

/* Open for appending; a new file gets its header first. */
static FILE *open_log(int i)
{
    static const char *const HEAD[N_FILES] = {
        "utc,uptime_s,event,bssid,ssid,channel,alt_channel,names,score,fps,flags,lat,lon\n",
        "WigleWifi-1.4,appRelease=1,model=shukrabits,release=1,device=c6-wids,display=ILI9341,board=ESP32-C6,"
        "brand=Shukra Labs\n"
        "MAC,SSID,AuthMode,FirstSeen,Channel,RSSI,CurrentLatitude,CurrentLongitude,AltitudeMeters,"
        "AccuracyMeters,Type\n",
        NULL,
    };
    struct stat st;
    const bool fresh = stat(PATH[i], &st) != 0 || st.st_size == 0;
    FILE *f = fopen(PATH[i], i == F_PCAP ? "ab" : "a");
    if (!f || !fresh) return f;
    if (HEAD[i]) {
        fputs(HEAD[i], f);
    } else { /* pcap file header: raw 802.11 frames without FCS (link type 105) */
        const uint32_t h[6] = {0xa1b2c3d4, 0x00040002, 0, 0, CONFIG_WIDS_SNAPLEN, 105};
        fwrite(h, sizeof h, 1, f);
    }
    return f;
}

static bool try_mount(void)
{
    if (wids_spi_bus_init() != ESP_OK) return false;
    sdmmc_host_t host = SDSPI_HOST_DEFAULT();
    host.slot = WIDS_SPI_HOST;
    host.max_freq_khz = 10000; /* the bus is shared and MISO is not buffered */
    sdspi_device_config_t dev = SDSPI_DEVICE_CONFIG_DEFAULT();
    dev.host_id = WIDS_SPI_HOST;
    dev.gpio_cs = CONFIG_WIDS_SD_CS;
    const esp_vfs_fat_sdmmc_mount_config_t mc = {
        .format_if_mount_failed = false, /* never erase someone's card */
        .max_files = N_FILES + 1,
        .allocation_unit_size = 16 * 1024,
    };
    /* bus.c holds SD_CS high from boot so the card stays off the shared bus;
     * the SD driver then takes the same pin, which the GPIO driver reports as
     * a "conflict". That hand-over is intended, so hide the warning here only. */
    const esp_log_level_t gpio_level = esp_log_level_get("gpio");
    esp_log_level_set("gpio", ESP_LOG_ERROR);
    const esp_err_t err = esp_vfs_fat_sdspi_mount(MOUNT, &host, &dev, &mc, &s_card);
    esp_log_level_set("gpio", gpio_level);
    if (err != ESP_OK) {
        s_card = NULL;
        return false;
    }
    for (int i = 0; i < N_FILES; i++) {
        s_f[i] = open_log(i);
        if (!s_f[i]) {
            ESP_LOGW(TAG, "card found but %s could not be opened (read-only or full?)", PATH[i]);
            close_all();
            return false;
        }
    }
    s_mounted = true;
    ESP_LOGI(TAG, "card mounted: %s, %" PRIu64 " MB; logging alerts, networks (with GPS) and alert frames",
             s_card->cid.name, (uint64_t)s_card->csd.capacity * s_card->csd.sector_size / (1024 * 1024));
    return true;
}

static void writer_task(void *arg)
{
    (void)arg;
    int64_t next_mount = 0, next_flush = 0, next_status = 0;
    bool told_none = false;
    for (;;) {
        const int64_t now = esp_timer_get_time();
        if (!s_mounted && now >= next_mount) {
            next_mount = now + RETRY_US;
            if (try_mount()) {
                /* The buffer is made only once a card is in: without one its
                 * RAM is better spent on the screen and Bluetooth. */
                if (!s_ring) s_ring = xRingbufferCreate(8 * 1024, RINGBUF_TYPE_NOSPLIT);
                if (!s_ring) {
                    ESP_LOGE(TAG, "out of memory for the log buffer; card not used");
                    close_all();
                }
            } else if (!told_none) {
                ESP_LOGI(TAG, "no SD card (or not wired to SD_CS GPIO%d); trying every 30 s", CONFIG_WIDS_SD_CS);
                told_none = true;
            }
            next_status = 0;
        }
        if (now >= next_status) {
            ui_status();
            next_status = now + 30000000LL;
        }
        size_t len;
        uint8_t *item = NULL;
        if (s_ring) item = xRingbufferReceive(s_ring, &len, pdMS_TO_TICKS(500));
        else vTaskDelay(pdMS_TO_TICKS(500));
        if (item) {
            const int f = item[0];
            bool ok = s_mounted && f < N_FILES && fwrite(item + 1, 1, len - 1, s_f[f]) == len - 1;
            vRingbufferReturnItem(s_ring, item);
            if (s_mounted && !ok) {
                ESP_LOGW(TAG, "write failed: card removed or full; will look for it again");
                close_all();
                told_none = false;
                next_status = 0;
            }
        }
        if (s_mounted && esp_timer_get_time() >= next_flush) { /* at most 2 s of logs lost on power-off */
            for (int i = 0; i < N_FILES; i++) fflush(s_f[i]);
            next_flush = esp_timer_get_time() + 2000000;
        }
        if (s_lost) {
            ESP_LOGW(TAG, "%" PRIu32 " log records dropped (card too slow)", s_lost);
            s_lost = 0;
        }
    }
}

void wids_sd_start(void)
{
    /* A missing card makes the SD driver log an error on every try. */
    esp_log_level_set("sdmmc_common", ESP_LOG_NONE);
    esp_log_level_set("sdmmc_init", ESP_LOG_NONE);
    esp_log_level_set("sdspi_host", ESP_LOG_NONE);
    esp_log_level_set("vfs_fat_sdmmc", ESP_LOG_NONE);
    if (xTaskCreate(writer_task, "wids_sd", 4096, NULL, 2, NULL) != pdPASS) {
        ESP_LOGE(TAG, "out of memory: no SD logging");
    }
}

#endif
