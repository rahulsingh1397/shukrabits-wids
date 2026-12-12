/*
 * ui.c — the touchscreen UI: a status bar over four tabs.
 *
 *   +--------------------------+
 *   | All clear      o RX ONLY |  worst state of any network
 *   +--------------------------+
 *   |  tab page                |  Alerts, Wi-Fi (+ follow one network), GPS, Radios
 *   +--------------------------+
 *   | Alerts  Wi-Fi  GPS Radios|  tap a tab, or swipe left/right
 *   +--------------------------+
 *
 * Other tasks never touch LVGL. Their hooks copy data into s_model inside a
 * short critical section; an LVGL timer copies it out four times a second and
 * changes only labels whose text changed, so the shared SPI bus stays quiet.
 * Touch switches tabs and picks a network to follow by its beacons; nothing
 * on screen can make a radio transmit. The one thing the screen can send is
 * infrared light, from the Infrared page, and only when its buttons are tapped.
 */
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esp_log.h"
#include "esp_lvgl_port.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "wids_aptable.h"
#include "wids_frame.h"
#include "wids_ir.h"
#include "wids_node.h"

#if CONFIG_WIDS_DISPLAY

static const char *TAG = "ui";

#define N_ALERTS 6 /* alerts kept for the Alerts tab */
#define N_APS 8    /* strongest networks kept for the Wi-Fi tab */
/* Rows built on screen: what fits, plus the edge of the next one. Swiping
 * refills the same rows, so a longer list costs no screen memory. */
#define N_ALERT_ROWS 3
#define N_AP_ROWS 4
#define N_CHANNELS 13 /* 2.4 GHz channels 1-13 in the Wi-Fi tab's chart */
#define N_BT_ROWS 4   /* tracker kinds on the Bluetooth screen */

/* Bluetooth rows on the alert list, next to the Wi-Fi detector's
 * wids_ev_kind_t values (well clear of them). */
enum { UI_BT_FOLLOW = 200, UI_BT_SPAM };

typedef struct {
    uint8_t kind; /* wids_ev_kind_t */
    uint8_t channel;
    uint8_t bssid[6];
    char ssid[33];
    uint32_t rate; /* frames/s now, or the peak once ended */
    int64_t t_us;
    uint8_t alt;   /* cloned: the other channel; karma: names answered */
    bool severe;   /* not mine: right after a disconnect attack */
} ui_alert_t;

typedef struct {
    uint8_t bssid[6];
    char ssid[33];
    char sec[12];
    uint8_t channel;
    int8_t rssi;
} ui_ap_t;

typedef struct {
    int state; /* wids_state_t */
    unsigned n_aps;
    uint32_t rx, drops;
    int n_alerts;
    ui_alert_t alert[N_ALERTS]; /* [0] is the newest */
    int n_top;
    ui_ap_t top[N_APS]; /* strongest first */
    uint8_t ch_count[N_CHANNELS]; /* networks heard per channel; [0] is channel 1 */
    uint8_t listen_ch;            /* channel the hopper last listened to */
    uint32_t seq;                 /* +1 each second, with a fresh pair of rates below */
    uint32_t kills_ps, frames_ps; /* deauth+disassoc frames/s, all frames/s */
    uint32_t probes_pm;           /* phones' network searches in the last minute (count only) */
    int gps_link;       /* -1 not heard yet, 0 no bytes, 1 bytes but no NMEA, 2 NMEA */
    bool fix;
    int sats_used, in_view;
    float hdop;
    double lat, lon;
    char utc[21];
    char nfc[40];
    char card_id[40], card_type[48];
    bool card_random;
    int64_t card_t_us;
    char nrf[112], cc[112];
    char sd[24];            /* "" until checked, "none", "error" or "x.x GB free" */
    bool track_on;          /* set by the screen: follow one network */
    uint8_t track_bssid[6];
    bool track_found;       /* the rest is filled in by the detector task */
    int8_t track_rssi;
    uint8_t track_ch;
    uint32_t track_age_s;   /* since its last beacon */
    int8_t lis[2][WIDS_NRF_CHANNELS]; /* last sweep per band (WIDS_BAND_x - 1) */
    uint32_t lis_seq[2];              /* +1 per sweep */
    wids_ble_summary_t ble;           /* Bluetooth watcher, once a second */
    bool ble_seen;                    /* a summary has arrived */
    wids_zb_t zb;                     /* Zigbee/Thread watcher, while Listen is on */
    uint8_t zb_ch;                    /* the channel it listens on now */
    uint32_t zb_seq;                  /* +1 per update */
    wids_ir_status_t ir;              /* infrared: last result and saved codes */
} ui_model_t;

static ui_model_t s_model = {.gps_link = -1};
static portMUX_TYPE s_mux = portMUX_INITIALIZER_UNLOCKED;

/* ------------------------------------------------------------ hooks (any task) */

static void copy_in(char *dst, size_t n, const char *src) /* caller holds s_mux */
{
    if (!src) src = "";
    const size_t len = strnlen(src, n - 1);
    memcpy(dst, src, len);
    dst[len] = '\0';
}

/* SSIDs come from anyone's radio. Keep printable ASCII only (all the font has),
 * so a network's name can't add lines, rows or icons to the screen. The screen
 * also shows names in quotes, so "(hidden network)" can't be faked. */
static void copy_ssid(char dst[33], const char *src)
{
    size_t i = 0;
    for (; i < 32 && src[i]; i++) {
        const unsigned char c = (unsigned char)src[i];
        dst[i] = (c >= 0x20 && c < 0x7f) ? (char)c : '?';
    }
    dst[i] = '\0';
}

static void push_alert(const ui_alert_t *a);

void wids_ui_event(const wids_event_t *ev)
{
    ui_alert_t a = {
        .kind = (uint8_t)ev->kind,
        .channel = ev->channel,
        .rate = ev->kind == WIDS_EV_ATTACK_END ? ev->peak_fps : ev->fps,
        .t_us = esp_timer_get_time(),
        .alt = ev->kind == WIDS_EV_CLONED_AP ? ev->alt_channel : ev->n_ssids,
        .severe = (ev->flags & WIDS_F_AFTER_DEAUTH) != 0,
    };
    memcpy(a.bssid, ev->bssid, sizeof a.bssid);
    copy_ssid(a.ssid, ev->ssid);
    push_alert(&a);
}

/* One row per network (or per channel, for a flood; per kind, for Bluetooth):
 * news replaces it and moves it to the top. A new row pushes out the oldest. */
static void push_alert(const ui_alert_t *new_alert)
{
    const ui_alert_t a = *new_alert;
    const bool flood = a.kind == WIDS_EV_CHANNEL_FLOOD;
    portENTER_CRITICAL(&s_mux);
    int i = 0;
    for (; i < s_model.n_alerts; i++) {
        const ui_alert_t *o = &s_model.alert[i];
        const bool o_flood = o->kind == WIDS_EV_CHANNEL_FLOOD;
        if (flood ? (o_flood && o->channel == a.channel) : (!o_flood && !memcmp(o->bssid, a.bssid, 6))) break;
    }
    if (i == s_model.n_alerts) {
        if (s_model.n_alerts < N_ALERTS) s_model.n_alerts++;
        i = s_model.n_alerts - 1;
    }
    memmove(&s_model.alert[1], &s_model.alert[0], (size_t)i * sizeof a);
    s_model.alert[0] = a;
    portEXIT_CRITICAL(&s_mux);
}

void wids_ui_tick(const wids_detector_t *det, uint8_t channel, uint32_t rx, uint32_t drops)
{
    static int64_t next, last;
    static uint32_t last_rx, last_kills;
    const int64_t now = esp_timer_get_time();
    portENTER_CRITICAL(&s_mux);
    s_model.listen_ch = channel; /* every hop, for the channel sweep */
    portEXIT_CRITICAL(&s_mux);
    if (now < next) return;
    next = now + 1000000; /* once a second is plenty for a screen */

    portENTER_CRITICAL(&s_mux);
    const bool track = s_model.track_on;
    uint8_t want[6];
    memcpy(want, s_model.track_bssid, sizeof want);
    portEXIT_CRITICAL(&s_mux);
    const wids_ap_t *tracked = NULL;

    /* Rates for the live charts. Ticks land 1.0-1.25 s apart (on hop
     * boundaries), so divide by the real gap. Unsigned subtraction survives
     * counter wrap. */
    const uint32_t kills = det->kind_count[WIDS_K_DEAUTH] + det->kind_count[WIDS_K_DISASSOC];
    const int64_t dt = now - last;
    const bool have_rate = last != 0 && dt > 0;
    const uint32_t kills_ps = have_rate ? (uint32_t)(((int64_t)(kills - last_kills) * 1000000 + dt / 2) / dt) : 0;
    const uint32_t frames_ps = have_rate ? (uint32_t)(((int64_t)(rx - last_rx) * 1000000 + dt / 2) / dt) : 0;
    last = now;
    last_kills = kills;
    last_rx = rx;

    /* Phones' searches in the last minute: one (time, count) sample per tick;
     * 80 ticks cover more than 60 s. Only the count is kept, never a name. */
    static struct { int64_t t; uint32_t n; } ring[80];
    static int head;
    const uint32_t probes = det->kind_count[WIDS_K_PROBE_REQ];
    ring[head].t = now;
    ring[head].n = probes;
    head = (head + 1) % 80;
    uint32_t base = probes;
    int64_t base_t = now;
    for (int i = 0; i < 80; i++) {
        if (ring[i].t && now - ring[i].t <= 60000000 && ring[i].t < base_t) {
            base_t = ring[i].t;
            base = ring[i].n;
        }
    }
    const uint32_t probes_pm = probes - base;

    ui_ap_t top[N_APS];
    uint8_t ch_count[N_CHANNELS] = {0};
    int n = 0;
    for (int i = 0; i < WIDS_MAX_APS; i++) {
        const wids_ap_t *ap = &det->aps.ap[i];
        if (!ap->used) continue;
        if (track && !memcmp(ap->bssid, want, sizeof want)) tracked = ap;
        if (ap->channel >= 1 && ap->channel <= N_CHANNELS && ch_count[ap->channel - 1] < 255) ch_count[ap->channel - 1]++;
        const int rssi = wids_ap_rssi(ap);
        int j = n;
        if (n == N_APS) {
            if (rssi <= top[N_APS - 1].rssi) continue;
            j = N_APS - 1; /* the weakest drops off */
        } else {
            n++;
        }
        for (; j > 0 && top[j - 1].rssi < rssi; j--) top[j] = top[j - 1];
        memcpy(top[j].bssid, ap->bssid, sizeof top[j].bssid);
        copy_ssid(top[j].ssid, ap->ssid);
        copy_in(top[j].sec, sizeof top[j].sec, wids_security_label(ap));
        top[j].channel = ap->channel;
        top[j].rssi = (int8_t)rssi;
    }
    const int state = (int)wids_det_max_state(det);
    const unsigned n_aps = (unsigned)wids_aptable_count(&det->aps);

    portENTER_CRITICAL(&s_mux);
    s_model.state = state;
    s_model.n_aps = n_aps;
    s_model.rx = rx;
    s_model.drops = drops;
    s_model.n_top = n;
    memcpy(s_model.top, top, (size_t)n * sizeof top[0]);
    memcpy(s_model.ch_count, ch_count, sizeof ch_count);
    s_model.probes_pm = probes_pm;
    if (have_rate) {
        s_model.kills_ps = kills_ps;
        s_model.frames_ps = frames_ps;
        s_model.seq++;
    }
    if (!memcmp(s_model.track_bssid, want, sizeof want)) { /* still the network the screen asked for */
        s_model.track_found = tracked != NULL;
        if (tracked) {
            s_model.track_rssi = (int8_t)wids_ap_rssi(tracked);
            s_model.track_ch = tracked->channel;
            s_model.track_age_s = (uint32_t)((now - (int64_t)tracked->last_seen_us) / 1000000);
        }
    }
    portEXIT_CRITICAL(&s_mux);
}

void wids_ui_gps(const wids_gps_t *g, uint32_t bytes, uint32_t good)
{
    const int link = bytes == 0 ? 0 : good == 0 ? 1 : 2;
    const int in_view = wids_gps_in_view(g);
    portENTER_CRITICAL(&s_mux);
    s_model.gps_link = link;
    s_model.fix = g->fix;
    s_model.sats_used = g->sats_used;
    s_model.in_view = in_view;
    s_model.hdop = g->hdop;
    s_model.lat = g->lat;
    s_model.lon = g->lon;
    copy_in(s_model.utc, sizeof s_model.utc, g->utc);
    portEXIT_CRITICAL(&s_mux);
}

void wids_ui_nfc_status(const char *status)
{
    portENTER_CRITICAL(&s_mux);
    copy_in(s_model.nfc, sizeof s_model.nfc, status);
    portEXIT_CRITICAL(&s_mux);
}

void wids_ui_card(const char *id, const char *type, bool random_uid)
{
    const int64_t now = esp_timer_get_time();
    portENTER_CRITICAL(&s_mux);
    copy_in(s_model.card_id, sizeof s_model.card_id, id);
    copy_in(s_model.card_type, sizeof s_model.card_type, type);
    s_model.card_random = random_uid;
    s_model.card_t_us = now;
    portEXIT_CRITICAL(&s_mux);
}

void wids_ui_listen(int band, const int8_t *level, int n)
{
    if (band != WIDS_BAND_24 && band != WIDS_BAND_SUB) return;
    if (n > WIDS_NRF_CHANNELS) n = WIDS_NRF_CHANNELS;
    portENTER_CRITICAL(&s_mux);
    memcpy(s_model.lis[band - 1], level, (size_t)n);
    s_model.lis_seq[band - 1]++;
    portEXIT_CRITICAL(&s_mux);
}

void wids_ui_sd(const char *status)
{
    portENTER_CRITICAL(&s_mux);
    copy_in(s_model.sd, sizeof s_model.sd, status);
    portEXIT_CRITICAL(&s_mux);
}

void wids_ui_ble(const wids_ble_summary_t *sum)
{
    portENTER_CRITICAL(&s_mux);
    s_model.ble = *sum;
    s_model.ble_seen = true;
    portEXIT_CRITICAL(&s_mux);
}

/* Bluetooth alerts carry no device address. The row key is made up from the
 * alert and tracker kinds, so each kind keeps one row. */
void wids_ui_ble_event(const wids_ble_event_t *ev)
{
    const bool follow = ev->ev == WIDS_BLE_EV_FOLLOWING;
    ui_alert_t a = {
        .kind = follow ? UI_BT_FOLLOW : UI_BT_SPAM,
        .channel = (uint8_t)(ev->minutes > 255 ? 255 : ev->minutes),
        .rate = follow ? ev->metres : ev->addrs,
        .t_us = esp_timer_get_time(),
        .alt = (uint8_t)ev->kind,
        .bssid = {0xB7, follow ? 1 : 2, (uint8_t)ev->kind},
    };
    push_alert(&a);
}

void wids_ui_zb(const wids_zb_t *z, uint8_t channel)
{
    portENTER_CRITICAL(&s_mux);
    s_model.zb = *z;
    s_model.zb_ch = channel;
    s_model.zb_seq++;
    portEXIT_CRITICAL(&s_mux);
}

void wids_ui_ir(const wids_ir_status_t *s)
{
    portENTER_CRITICAL(&s_mux);
    s_model.ir = *s;
    portEXIT_CRITICAL(&s_mux);
}

void wids_ui_radios(const char *nrf, const char *cc)
{
    portENTER_CRITICAL(&s_mux);
    copy_in(s_model.nrf, sizeof s_model.nrf, nrf);
    copy_in(s_model.cc, sizeof s_model.cc, cc);
    portEXIT_CRITICAL(&s_mux);
}

/* ------------------------------------------------------------ screen (LVGL task) */

/* GhostESP-style palette (the colours of its web page, tuned for this LCD):
 * black page, near-black cards with a 1 px grey outline, white text, and white
 * for what can be pressed. Colour only carries meaning: green OK, amber
 * warning, red attack. */
#define C_BG 0x000000
#define C_CARD 0x0a0a0a
#define C_PRESS 0x1c1c22 /* a card under a finger */
#define C_LINE 0x26262b  /* outlines: a touch brighter than GhostESP's, or the LCD shows them as black */
#define C_TEXT 0xffffff
#define C_MUTED 0xb3b3b8
#define C_ACCENT 0xffffff
#define C_RAISED 0x111114 /* a filled slot, a step above a card */
#define C_CHAN 0x2a2a30   /* empty bars and icon tiles */
#define C_GREEN 0x34d399
#define C_AMBER 0xf59e0b
#define C_RED 0xf43f5e
#define C_GRAY 0x76767d
#define C_BRAND 0xf28c28 /* shukrabits brand orange */
#define C_GRID 0x2e86ab /* GPS map: error circle */

/* Space Grotesk Medium (GhostESP's and the shukrabits brand font), made by
 * lv_font_conv into main/space_grotesk_*.c. Each falls back to Montserrat of
 * the same size for the LV_SYMBOL_* icons, which Space Grotesk does not have. */
LV_FONT_DECLARE(space_grotesk_12)
LV_FONT_DECLARE(space_grotesk_14)
LV_FONT_DECLARE(space_grotesk_20)
LV_FONT_DECLARE(space_grotesk_28)
#define F12 (&space_grotesk_12)
#define F14 (&space_grotesk_14)
#define F20 (&space_grotesk_20)
#define F28 (&space_grotesk_28)

#define SCR_W 240
#define BAR_H 30                     /* status bar */
#define NAV_H 36                     /* back arrow and the mode's name, under the status bar */
#define PAGE_H (320 - BAR_H - NAV_H) /* 254 px below them */
#define HOME_H (320 - BAR_H)         /* the home screen has no nav header */
#define CHART_H 34                   /* tallest channel bar */
#define BAR_STEP 15                  /* px per channel: 12 bar + 3 gap */
#define HIST 60                      /* points in the live charts */
#define KCHART_H 44                  /* disconnect-frames chart */
#define TCHART_H 46                  /* followed network's signal */
#define MAP_W 176 /* GPS tab: the area around you, from above */
#define MAP_H 112
#define MCX (MAP_W / 2) /* you */
#define MCY (MAP_H / 2)
#define GRID_PX 22          /* one grid square */
#define TRAIL 64            /* places you have been, oldest dropped first */
#define POINTS 120          /* GPS readings drawn as dots: the last 2 minutes */
#define M_PER_DEG 111320.0  /* metres per degree of latitude */

/* Screens in swipe order: swipe left for the next one, right for the one
 * before (so right from Wi-Fi Guard goes home). */
enum { TAB_HOME, TAB_ALERTS, TAB_WIFI, TAB_GPS, TAB_NFC, TAB_SUB, TAB_24, TAB_BT, TAB_ZB, TAB_IR, TAB_RADIOS, N_TABS };
static const char *const TAB_NAME[N_TABS] = {"",         "Wi-Fi Guard",    "Wi-Fi Scan",     "GPS Map",
                                             "NFC Read", "Sub-GHz Listen", "2.4 GHz Listen", "Bluetooth",
                                             "Zigbee/Thread", "Infrared", "Device"};

enum { PART_NFC, PART_NRF, PART_CC, PART_GPS, PART_SD, N_PARTS };
static const char *const PART_NAME[N_PARTS] = {"NFC reader", "NRF24, 2.4 GHz", "CC1101, sub-GHz", "GPS",
                                               "SD card log"};
static const char *const PART_ICON[N_PARTS] = {LV_SYMBOL_SD_CARD, LV_SYMBOL_VOLUME_MAX, LV_SYMBOL_VOLUME_MID,
                                               LV_SYMBOL_GPS, LV_SYMBOL_SAVE};

static lv_obj_t *s_bar, *s_bar_icon, *s_bar_text, *s_beat, *s_brand, *s_netra;
static lv_obj_t *s_page[N_TABS], *s_nav, *s_nav_title, *s_home_mood, *s_home_info, *s_bar_pill;
/* Home: one card per mode, drawn on one object (11 tiles of objects cost
 * screen memory the pool does not have). */
static const struct {
    const char *name, *nick, *code; /* code: the two letters on the tile's icon */
    int tab;
} TILE[] = {
    {"Wi-Fi Guard", "Sentry", "WG", TAB_ALERTS}, {"Wi-Fi Scan", "Glance", "WS", TAB_WIFI},
    {"Signal Hunt", "Focus", "SH", TAB_WIFI},     {"GPS Map", "Territory", "GP", TAB_GPS},
    {"NFC Read", "Blink", "NF", TAB_NFC},         {"Device", "Lens", "DV", TAB_RADIOS},
    {"Sub-GHz", "Murmur", "SG", TAB_SUB},         {"2.4 GHz", "Flicker", "24", TAB_24},
    {"Bluetooth", "Shadow", "BT", TAB_BT},        {"Zigbee", "Hive", "ZB", TAB_ZB},
    {"Infrared", "Beam", "IR", TAB_IR},
};
#define N_TILES ((int)(sizeof TILE / sizeof TILE[0]))
/* Home does not scroll (scrolling looked choppy; the user chose switching
 * over scrolling), so Netra's card and 6 rows of tiles must fit in HOME_H:
 * 6 pad + 66 card + 6 gap + 6 x 31 tiles + 5 x 4 gaps + 4 pad = 288 of 290 px. */
#define HOME_PAD 6 /* a little narrower than other pages, so names fit beside the icon */
#define TILE_GAP 6     /* between the two columns */
#define TILE_ROW_GAP 4 /* between rows */
#define TILE_W ((SCR_W - 2 * HOME_PAD - TILE_GAP) / 2) /* two per row */
#define TILE_H 31      /* two 15 px lines of text */
#define TILE_ICON_W 24 /* the two-letter icon tile */
#define TILE_ICON_H 22
#define TILE_TEXT_X (5 + TILE_ICON_W + 5) /* names start here, 74 px wide */
static lv_obj_t *s_home_grid;
static char s_tile_sub[N_TILES][24]; /* each tile's second line, as last drawn */
static int s_tile_pressed = -1;
static int s_tab;
static lv_obj_t *s_kchart, *s_kval, *s_warn_line, *s_alert_empty;
static lv_obj_t *s_alert_row[N_ALERT_ROWS], *s_alert_t1[N_ALERT_ROWS], *s_alert_t2[N_ALERT_ROWS];
static lv_chart_series_t *s_kser, *s_tser;
static lv_obj_t *s_net_val, *s_fps_val, *s_chan[N_CHANNELS], *s_wifi_empty;
static lv_obj_t *s_ap_row[N_AP_ROWS], *s_ap_icon[N_AP_ROWS], *s_ap_name[N_AP_ROWS], *s_ap_tag[N_AP_ROWS],
    *s_ap_ch[N_AP_ROWS];
static lv_obj_t *s_trk, *s_trk_name, *s_trk_info, *s_trk_arc, *s_trk_val, *s_trk_note, *s_trk_chart;
static lv_obj_t *s_mine_btn, *s_mine_lbl, *s_probe_lbl;
static bool s_trk_open;
/* Lists do not scroll: a swipe up or down switches straight to the next rows,
 * so the screen redraws once instead of every frame of a scroll. */
#define AP_PAGE 3                         /* network rows that fit on the Wi-Fi tab */
static int s_alert_first, s_ap_first;     /* first row shown */
static lv_obj_t *s_alert_count, *s_ap_count; /* "2 of 5" */
static lv_timer_t *s_refresh;
static lv_obj_t *s_map, *s_map_scale, *s_gps_pill, *s_gps_lat, *s_gps_lon, *s_gps_info;
static lv_obj_t *s_part_icon[N_PARTS], *s_part_chip[N_PARTS], *s_part_detail[N_PARTS], *s_card;
static ui_model_t s_view; /* the LVGL task's copy of s_model */
static void show_listen(const ui_model_t *m);
static void show_bt(const ui_model_t *m);
static void show_zb(const ui_model_t *m);
static void show_ir(const ui_model_t *m);
static bool s_zb_listen; /* Listen pressed on the Zigbee page */

/* Calm when all is well (state colour on a dark bar), loud on attack (the
 * whole bar pulses red). */
static const struct {
    const char *icon, *text;
    uint32_t fg;
} STATE[] = {
    {LV_SYMBOL_OK, "All clear", C_GREEN},
    {LV_SYMBOL_WARNING, "Suspicious", C_AMBER},
    {LV_SYMBOL_WARNING, "Attack!", 0xffffff},
};

/* Netra, the eye badge on the Alerts tab: one face per mood, in this order
 * (netra_img.c, drawn by tools/make_netra.py). */
enum { NETRA_CALM, NETRA_WARY, NETRA_ALARM, NETRA_CARD, NETRA_STARS, NETRA_PROUD, N_NETRA };
extern const lv_image_dsc_t netra_mood[N_NETRA], netra_blink[N_NETRA];
static int s_netra_shown = -1; /* the mood on screen, NETRA_* */

static const char *ssid_text(char out[40], const char *ssid)
{
    if (!ssid[0]) return "(hidden network)";
    snprintf(out, 40, "\"%s\"", ssid);
    return out;
}

/* The setters below change an object only when the value differs: every
 * change redraws, and redraws share the SPI bus with the radios. */
static void set_text(lv_obj_t *l, const char *s)
{
    if (strcmp(lv_label_get_text(l), s) != 0) lv_label_set_text(l, s);
}

static void set_shown(lv_obj_t *o, bool shown)
{
    if (lv_obj_is_hidden(o) == shown) lv_obj_set_hidden(o, !shown);
}

static void set_bg(lv_obj_t *o, uint32_t hex)
{
    const lv_color_t c = lv_color_hex(hex);
    if (!lv_color_eq(lv_obj_get_style_bg_color(o, 0), c)) lv_obj_set_style_bg_color(o, c, 0);
}

static void set_fg(lv_obj_t *o, uint32_t hex)
{
    const lv_color_t c = lv_color_hex(hex);
    if (!lv_color_eq(lv_obj_get_style_text_color(o, 0), c)) lv_obj_set_style_text_color(o, c, 0);
}

static void fmt_age(char *out, size_t n, int64_t us)
{
    const int64_t s = us / 1000000;
    if (s < 60) snprintf(out, n, "just now");
    else if (s < 3600) snprintf(out, n, "%d min ago", (int)(s / 60));
    else snprintf(out, n, "%d h ago", (int)(s / 3600));
}

static const char *alert_name(const ui_alert_t *a)
{
    switch (a->kind) {
    case WIDS_EV_BURST: return "Disconnect burst";
    case WIDS_EV_ATTACK_START:
    case WIDS_EV_ATTACK_UPDATE: return "Attack: disconnect flood";
    case WIDS_EV_ATTACK_END: return "Attack ended";
    case WIDS_EV_CHANNEL_FLOOD: return "Channel flood";
    case WIDS_EV_FAKE_AP: return "Fake network: open copy";
    case WIDS_EV_CLONED_AP: return "Copied network address";
    case WIDS_EV_KARMA: return "Fake hotspot: any name";
    case WIDS_EV_UNKNOWN_AP: return a->severe ? "Not yours, after attack" : "Not your network";
    case UI_BT_FOLLOW: return a->alt == WIDS_BLE_GOOGLE_AWAY ? "Google tag following you" : "AirTag following you";
    case UI_BT_SPAM:
        return a->alt == WIDS_BLE_POPUP_APPLE    ? "Pop-up spam: Apple"
               : a->alt == WIDS_BLE_POPUP_GOOGLE ? "Pop-up spam: Android"
                                                 : "Pop-up spam: Windows";
    default: return "Event";
    }
}

static uint32_t alert_color(const ui_alert_t *a)
{
    switch (a->kind) {
    case WIDS_EV_BURST: return C_AMBER;
    case WIDS_EV_UNKNOWN_AP: return a->severe ? C_RED : C_AMBER;
    case WIDS_EV_ATTACK_END: return C_GRAY;
    case UI_BT_SPAM: return C_AMBER;
    default: return C_RED;
    }
}

static uint32_t signal_color(int rssi)
{
    return rssi >= -60 ? C_GREEN : rssi >= -75 ? C_AMBER : C_GRAY;
}

/* Round up to 1, 2 or 5 x 10^n, so a chart's scale changes rarely. */
static int32_t nice_ceil(int32_t v)
{
    for (int32_t p = 1;; p *= 10) {
        if (v <= p) return p;
        if (v <= 2 * p) return 2 * p;
        if (v <= 5 * p) return 5 * p;
    }
}

static int32_t chart_top(const uint32_t hist[HIST], int32_t floor)
{
    uint32_t most = 0;
    for (int i = 0; i < HIST; i++) {
        if (hist[i] > most) most = hist[i];
    }
    const uint32_t top = most + most / 4; /* headroom above the highest point */
    return nice_ceil(top > (uint32_t)floor ? (int32_t)top : floor);
}

/* ------------------------------------------------------------ motion */

/* Animations only ever move small things (a marker, a bar, a dot), so each
 * frame redraws a few hundred pixels instead of the whole screen. */
static void anim_bar_h(void *o, int32_t h)
{
    lv_obj_set_height(o, h);
    lv_obj_set_y(o, CHART_H - h);
}

static void anim_bg_opa(void *o, int32_t v)
{
    lv_obj_set_style_bg_opa(o, (lv_opa_t)v, 0);
}

static void anim_arc(void *o, int32_t v)
{
    lv_arc_set_value(o, v);
}

static void start_anim(lv_obj_t *o, lv_anim_exec_xcb_t cb, int32_t from, int32_t to, uint32_t ms)
{
    lv_anim_t a;
    lv_anim_init(&a);
    lv_anim_set_var(&a, o);
    lv_anim_set_exec_cb(&a, cb);
    lv_anim_set_values(&a, from, to);
    lv_anim_set_duration(&a, ms);
    lv_anim_set_path_cb(&a, lv_anim_path_ease_out);
    lv_anim_start(&a); /* replaces a running one on the same object */
}

/* ------------------------------------------------------------ map */

/* The small area around you, seen from above, drawn into a pixel buffer.
 * North is up and you are in the middle. The grid is fixed to the ground, so
 * it slides past as you walk, and the line behind you is where you have been
 * since power-on (kept in RAM only, never saved). There is no street map:
 * that would need map files. Drawing uses integer maths (the C6 has no
 * floating-point unit); only the step from degrees to metres uses floats. */
static int16_t s_sin[360]; /* sin of each whole degree, x 16384 */
static uint16_t s_map_buf[MAP_W * MAP_H] __attribute__((aligned(4)));
static int s_frame;

static struct {
    bool have_origin;
    double lat0, lon0;          /* the first fix */
    double m_per_deg_lon;       /* shrinks away from the equator */
    int32_t e[TRAIL], n[TRAIL]; /* metres east and north of the first fix, newest last */
    int len;
    int32_t cur_e, cur_n; /* where you are now */
    int32_t pe[POINTS], pn[POINTS]; /* every reading, in a ring; p_head is the next slot */
    int p_head, p_len;
    char p_utc[sizeof ((ui_model_t *)0)->utc]; /* time of the newest reading */
} s_trail;

static int32_t qsin(int d)
{
    d %= 360;
    return s_sin[d < 0 ? d + 360 : d];
}

static int32_t qcos(int d)
{
    return qsin(d + 90);
}

static uint16_t rgb(uint32_t hex)
{
    return lv_color_to_u16(lv_color_hex(hex));
}

static void px(int x, int y, uint16_t c)
{
    if ((unsigned)x < MAP_W && (unsigned)y < MAP_H) s_map_buf[y * MAP_W + x] = c;
}

static void line(int x0, int y0, int x1, int y1, uint16_t c)
{
    if (abs(x0) > 4 * MAP_W || abs(y0) > 4 * MAP_H || abs(x1) > 4 * MAP_W || abs(y1) > 4 * MAP_H) return; /* far off */
    const int dx = abs(x1 - x0), sx = x0 < x1 ? 1 : -1, dy = -abs(y1 - y0), sy = y0 < y1 ? 1 : -1;
    int err = dx + dy;
    for (;;) {
        px(x0, y0, c);
        if (x0 == x1 && y0 == y1) break;
        const int e2 = 2 * err;
        if (e2 >= dy) {
            err += dy;
            x0 += sx;
        }
        if (e2 <= dx) {
            err += dx;
            y0 += sy;
        }
    }
}

static void disc(int cx, int cy, int r, uint16_t c)
{
    for (int dy = -r; dy <= r; dy++) {
        int w = 0;
        while ((w + 1) * (w + 1) + dy * dy <= r * r) w++;
        for (int x = cx - w; x <= cx + w; x++) px(x, cy + dy, c);
    }
}

static void ring(int cx, int cy, int r, uint16_t c)
{
    int x = r, y = 0, err = 1 - r;
    while (x >= y) {
        px(cx + x, cy + y, c);
        px(cx + y, cy + x, c);
        px(cx - y, cy + x, c);
        px(cx - x, cy + y, c);
        px(cx - x, cy - y, c);
        px(cx - y, cy - x, c);
        px(cx + y, cy - x, c);
        px(cx + x, cy - y, c);
        y++;
        if (err < 0) {
            err += 2 * y + 1;
        } else {
            x--;
            err += 2 * (y - x) + 1;
        }
    }
}

/* Rough horizontal error: HDOP times ~5 m, a common rule of thumb for a
 * single-band receiver like this one. */
static int32_t err_m(const ui_model_t *m)
{
    const int32_t e = (int32_t)lroundf(m->hdop * 5.0f);
    return e < 2 ? 2 : e;
}

/* Note where you are. A step is kept only when it is bigger than the GPS
 * error, so standing still does not scribble a knot of jitter. */
static void remember_place(const ui_model_t *m)
{
    if (!m->fix) return;
    if (!s_trail.have_origin) {
        s_trail.have_origin = true;
        s_trail.lat0 = m->lat;
        s_trail.lon0 = m->lon;
        s_trail.m_per_deg_lon = M_PER_DEG * cos(m->lat * M_PI / 180.0);
    }
    s_trail.cur_e = (int32_t)lround((m->lon - s_trail.lon0) * s_trail.m_per_deg_lon);
    s_trail.cur_n = (int32_t)lround((m->lat - s_trail.lat0) * M_PER_DEG);
    if (strcmp(m->utc, s_trail.p_utc)) { /* a new reading (the GPS sends one a second) */
        memcpy(s_trail.p_utc, m->utc, sizeof s_trail.p_utc);
        s_trail.pe[s_trail.p_head] = s_trail.cur_e;
        s_trail.pn[s_trail.p_head] = s_trail.cur_n;
        s_trail.p_head = (s_trail.p_head + 1) % POINTS;
        if (s_trail.p_len < POINTS) s_trail.p_len++;
    }
    if (s_trail.len > 0) {
        const int64_t de = s_trail.cur_e - s_trail.e[s_trail.len - 1], dn = s_trail.cur_n - s_trail.n[s_trail.len - 1];
        const int64_t step = err_m(m);
        if (de * de + dn * dn < step * step) return;
    }
    if (s_trail.len == TRAIL) { /* full: drop the oldest */
        memmove(s_trail.e, s_trail.e + 1, (TRAIL - 1) * sizeof s_trail.e[0]);
        memmove(s_trail.n, s_trail.n + 1, (TRAIL - 1) * sizeof s_trail.n[0]);
        s_trail.len--;
    }
    s_trail.e[s_trail.len] = s_trail.cur_e;
    s_trail.n[s_trail.len] = s_trail.cur_n;
    s_trail.len++;
}

/* The closest zoom that still shows your whole trail and the error circle. */
static int32_t pick_grid(int32_t err)
{
    static const int32_t grid_m[] = {10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000};
    const int n_levels = sizeof grid_m / sizeof grid_m[0];
    int32_t far_e = err, far_n = err;
    for (int k = 0; k < s_trail.len; k++) {
        far_e = LV_MAX(far_e, labs(s_trail.e[k] - s_trail.cur_e));
        far_n = LV_MAX(far_n, labs(s_trail.n[k] - s_trail.cur_n));
    }
    for (int k = 0; k < s_trail.p_len; k++) {
        far_e = LV_MAX(far_e, labs(s_trail.pe[k] - s_trail.cur_e));
        far_n = LV_MAX(far_n, labs(s_trail.pn[k] - s_trail.cur_n));
    }
    for (int i = 0; i < n_levels; i++) {
        const int32_t g = grid_m[i];
        if (far_e * GRID_PX / g <= MCX - 6 && far_n * GRID_PX / g <= MCY - 6) return g;
    }
    return grid_m[n_levels - 1];
}

static int32_t pos_mod(int32_t a, int32_t g)
{
    return ((a % g) + g) % g;
}

/* Dotted grid lines on whole multiples of g metres, so they stay put on the ground. */
static void draw_grid(int32_t g, uint16_t c)
{
    const int ox = MCX - (int)(pos_mod(s_trail.cur_e, g) * GRID_PX / g);
    const int oy = MCY + (int)(pos_mod(s_trail.cur_n, g) * GRID_PX / g);
    for (int x = ox % GRID_PX; x < MAP_W; x += GRID_PX) {
        for (int y = 0; y < MAP_H; y += 2) px(x, y, c);
    }
    for (int y = oy % GRID_PX; y < MAP_H; y += GRID_PX) {
        for (int x = 0; x < MAP_W; x += 2) px(x, y, c);
    }
}

/* Metres from the first fix to a pixel, with you in the middle. */
static void to_px(int32_t e, int32_t n, int32_t g, int *x, int *y)
{
    *x = MCX + (int)((e - s_trail.cur_e) * GRID_PX / g);
    *y = MCY - (int)((n - s_trail.cur_n) * GRID_PX / g);
}

/* While searching for a fix, a radar line sweeps round with a fading tail. */
static void sweep(int a)
{
    static const uint32_t shade[3] = {C_LINE, C_GRID, C_ACCENT};
    for (int k = 0; k < 3; k++) {
        const int d = a - (2 - k) * 8;
        line(MCX, MCY, MCX + (int)((qcos(d) * 60) >> 14), MCY + (int)((qsin(d) * 60) >> 14), rgb(shade[k]));
    }
}

static void draw_map(const ui_model_t *m)
{
    const uint16_t bg = rgb(C_BG);
    for (int i = 0; i < MAP_W * MAP_H; i++) s_map_buf[i] = bg;
    const int32_t err = err_m(m);
    const int32_t g = pick_grid(m->fix ? err : 0);
    draw_grid(g, rgb(C_LINE));

    /* scale bar: one grid square, with its length written beside it */
    const uint16_t mc = rgb(C_MUTED);
    line(6, MAP_H - 6, 6 + GRID_PX, MAP_H - 6, mc);
    line(6, MAP_H - 9, 6, MAP_H - 6, mc);
    line(6 + GRID_PX, MAP_H - 9, 6 + GRID_PX, MAP_H - 6, mc);
    char scale[16];
    if (g >= 1000 && g % 1000) snprintf(scale, sizeof scale, "%d.%d km", (int)(g / 1000), (int)(g % 1000 / 100));
    else if (g >= 1000) snprintf(scale, sizeof scale, "%d km", (int)(g / 1000));
    else snprintf(scale, sizeof scale, "%d m", (int)g);
    set_text(s_map_scale, scale);

    /* where you have been: bright with a fix, gray while it is lost */
    const uint16_t tc = rgb(m->fix ? C_ACCENT : C_GRAY);
    int x0, y0, x1, y1;
    for (int k = 1; k < s_trail.len; k++) {
        to_px(s_trail.e[k - 1], s_trail.n[k - 1], g, &x0, &y0);
        to_px(s_trail.e[k], s_trail.n[k], g, &x1, &y1);
        line(x0, y0, x1, y1, tc);
    }
    if (s_trail.len > 0) {
        to_px(s_trail.e[s_trail.len - 1], s_trail.n[s_trail.len - 1], g, &x0, &y0);
        line(x0, y0, MCX, MCY, tc);
        to_px(s_trail.e[0], s_trail.n[0], g, &x0, &y0);
        ring(x0, y0, 2, tc); /* where the trail starts */
    }

    /* every reading of the last 2 minutes as a 2x2 dot: the newest 30 bright,
     * older ones dim. Standing still, they show how much the GPS wanders. */
    const uint16_t new_c = rgb(m->fix ? C_ACCENT : C_GRAY), old_c = rgb(m->fix ? C_GRID : C_LINE);
    for (int k = s_trail.p_len - 1; k >= 0; k--) { /* oldest first, so the newest land on top */
        const int i = (s_trail.p_head - 1 - k + POINTS) % POINTS;
        const uint16_t c = k < POINTS / 4 ? new_c : old_c;
        to_px(s_trail.pe[i], s_trail.pn[i], g, &x0, &y0);
        px(x0, y0, c);
        px(x0 + 1, y0, c);
        px(x0, y0 + 1, c);
        px(x0 + 1, y0 + 1, c);
    }

    if (m->fix) {
        ring(MCX, MCY, (int)(err * GRID_PX / g), rgb(C_GRID)); /* the GPS error: you are somewhere inside */
        ring(MCX, MCY, 3 + s_frame % 12, rgb(C_AMBER));          /* a ripple spreading from you */
        disc(MCX, MCY, 2, rgb(0xffffff));
    } else {
        sweep(s_frame * 6);
        if (s_trail.have_origin) ring(MCX, MCY, 3, rgb(C_GRAY)); /* the last place we knew */
    }
}

/* ~14 frames a second, drawn only while the GPS tab is open (the trail is
 * kept all the time). */
static void map_tick(lv_timer_t *t)
{
    (void)t;
    remember_place(&s_view);
    if (s_tab != TAB_GPS) return;
    s_frame++;
    draw_map(&s_view);
    lv_obj_invalidate(s_map);
}

/* ------------------------------------------------------------ live values */

/* Each fresh sample: a new chart point, the live numbers, and a heartbeat
 * pulse. The dot pulses only while frames keep arriving. */
static void show_live(const ui_model_t *m, int64_t now)
{
    static uint32_t seen_seq, khist[HIST];
    static int pos;
    static int32_t ktop;
    static int64_t seen_at;
    char num[24];
    if (m->seq == seen_seq) {
        if (now - seen_at > 3000000) {
            lv_anim_delete(s_beat, anim_bg_opa);
            lv_obj_set_style_bg_opa(s_beat, LV_OPA_30, 0);
        }
        return;
    }
    seen_seq = m->seq;
    seen_at = now;
    if (m->frames_ps > 0) start_anim(s_beat, anim_bg_opa, LV_OPA_COVER, LV_OPA_20, 900);

    snprintf(num, sizeof num, "%" PRIu32, m->kills_ps);
    set_text(s_kval, num);
    set_fg(s_kval, m->kills_ps >= CONFIG_WIDS_WARN_FPS ? C_RED : m->kills_ps ? C_AMBER : C_GREEN);
    snprintf(num, sizeof num, "of %" PRIu32 " frames/s", m->frames_ps);
    set_text(s_fps_val, num);

    khist[pos] = m->kills_ps;
    pos = (pos + 1) % HIST;
    const int32_t kt = chart_top(khist, 2 * CONFIG_WIDS_WARN_FPS); /* warning line at half height or lower */
    if (kt != ktop) {
        ktop = kt;
        lv_chart_set_axis_range(s_kchart, LV_CHART_AXIS_PRIMARY_Y, 0, kt);
        lv_obj_set_y(s_warn_line, (KCHART_H - 1) - (KCHART_H - 1) * CONFIG_WIDS_WARN_FPS / kt);
    }
    lv_chart_set_next_value(s_kchart, s_kser, (int32_t)m->kills_ps);
    if (s_trk_open && m->track_found) lv_chart_set_next_value(s_trk_chart, s_tser, m->track_rssi);
}

static void show_bar(const ui_model_t *m)
{
    static int shown = -1;
    const int st = m->state >= 0 && m->state <= 2 ? m->state : 0;
    if (st == shown) return;
    shown = st;
    set_text(s_bar_icon, STATE[st].icon);
    set_text(s_bar_text, STATE[st].text);
    set_fg(s_bar_icon, STATE[st].fg);
    set_fg(s_bar_text, STATE[st].fg);
    set_bg(s_bar_pill, STATE[st].fg); /* the chip's faint wash */
    set_fg(s_brand, st == 2 ? 0xffffff : C_BRAND); /* orange would vanish on the red bar */
    set_bg(s_beat, st == 2 ? 0xffffff : C_ACCENT);
    lv_anim_delete(s_bar, anim_bg_opa);
    if (st == 2) {
        set_bg(s_bar, C_RED);
        lv_anim_t a;
        lv_anim_init(&a);
        lv_anim_set_var(&a, s_bar);
        lv_anim_set_exec_cb(&a, anim_bg_opa);
        lv_anim_set_values(&a, LV_OPA_COVER, LV_OPA_50);
        lv_anim_set_duration(&a, 700);
        lv_anim_set_reverse_duration(&a, 700);
        lv_anim_set_repeat_count(&a, LV_ANIM_REPEAT_INFINITE);
        lv_anim_set_path_cb(&a, lv_anim_path_ease_in_out);
        lv_anim_start(&a);
    } else {
        set_bg(s_bar, C_BG);
        lv_obj_set_style_bg_opa(s_bar, LV_OPA_COVER, 0);
    }
}

/* Netra's face sums up what the device hears; the strongest reason wins. */
static void show_netra(const ui_model_t *m, int64_t now)
{
    static bool had_fix;
    static int64_t fix_at;
    if (m->fix && !had_fix) fix_at = now;
    had_fix = m->fix;
    int mood = NETRA_CALM;                                                     /* all quiet */
    if (m->state == 2) mood = NETRA_ALARM;                                     /* attack */
    else if (m->state == 1) mood = NETRA_WARY;                                 /* suspicious */
    else if (m->card_id[0] && now - m->card_t_us < 5000000) mood = NETRA_CARD; /* card just tapped */
    else if (m->fix && now - fix_at < 10000000) mood = NETRA_PROUD;            /* GPS fix just found */
    else if (m->gps_link == 2 && !m->fix) mood = NETRA_STARS;                  /* GPS still searching */
    if (mood == s_netra_shown) return;
    s_netra_shown = mood;
    static const char *const SAYS[N_NETRA] = {"Netra is calm",      "Netra is wary",       "Netra sees an attack!",
                                              "Netra reads a card", "Netra is stargazing", "Netra is proud"};
    lv_image_set_src(s_netra, &netra_mood[mood]);
    set_text(s_home_mood, SAYS[mood]);
    set_fg(s_home_mood, mood == NETRA_ALARM ? C_RED : C_TEXT);
}

/* Netra blinks every 6 s: the shut-eye face for 150 ms, then open again. One
 * timer does both by switching its own period. A mood that does not blink
 * (alarm keeps staring; card and proud already have the eye shut) has its own
 * face in netra_blink, so nothing changes. */
/* Dim the backlight after CONFIG_WIDS_DIM_S without a touch. A touch, or
 * an attack, brings it straight back. */
static void dim_tick(lv_timer_t *t)
{
    (void)t;
    static bool dim;
    const bool want = CONFIG_WIDS_DIM_S > 0 && s_view.state < WIDS_ST_ATTACK &&
                      lv_display_get_inactive_time(NULL) > CONFIG_WIDS_DIM_S * 1000u;
    if (want == dim) return;
    dim = want;
    wids_display_backlight(dim ? CONFIG_WIDS_DIM_BRIGHTNESS : CONFIG_WIDS_LCD_BRIGHTNESS);
}

static void blink_tick(lv_timer_t *t)
{
    static bool shut;
    if (s_netra_shown < 0) return;
    shut = !shut;
    lv_image_set_src(s_netra, shut ? &netra_blink[s_netra_shown] : &netra_mood[s_netra_shown]);
    lv_timer_set_period(t, shut ? 150 : 6000);
}

/* Home: what Netra sees, in two short lines. */
static void show_home(const ui_model_t *m)
{
    char buf[96], gps[32];
    if (m->fix) snprintf(gps, sizeof gps, "GPS fix, %d satellites", m->sats_used);
    else snprintf(gps, sizeof gps, "%s", m->gps_link == 2 ? "GPS searching" : m->gps_link < 0 ? "Waiting for GPS" : "No GPS data");
    snprintf(buf, sizeof buf, "%d alert%s, %u networks\n%s", m->n_alerts, m->n_alerts == 1 ? "" : "s", m->n_aps, gps);
    set_text(s_home_info, buf);

    /* Tile second lines: a live number where there is one, else the nickname. */
    char sub[N_TILES][24];
    for (int i = 0; i < N_TILES; i++) snprintf(sub[i], sizeof sub[i], "%s", TILE[i].nick);
    snprintf(sub[0], sizeof sub[0], "%d alert%s", m->n_alerts, m->n_alerts == 1 ? "" : "s");
    snprintf(sub[1], sizeof sub[1], "%u found", m->n_aps);
    if (m->fix) snprintf(sub[3], sizeof sub[3], "%d satellites", m->sats_used);
    else snprintf(sub[3], sizeof sub[3], "%s", m->gps_link == 2 ? "searching" : "no GPS");
    int codes = 0;
    for (int i = 0; i < WIDS_IR_SLOTS; i++) codes += m->ir.slot[i][0] != 0;
    snprintf(sub[10], sizeof sub[10], "%d code%s", codes, codes == 1 ? "" : "s");
    lv_area_t a;
    lv_obj_get_coords(s_home_grid, &a);
    for (int i = 0; i < N_TILES; i++) { /* redraw only the tiles that changed */
        if (!strcmp(sub[i], s_tile_sub[i])) continue;
        memcpy(s_tile_sub[i], sub[i], sizeof sub[i]);
        const int32_t x = a.x1 + (i % 2) * (TILE_W + TILE_GAP), y = a.y1 + (i / 2) * (TILE_H + TILE_ROW_GAP);
        lv_area_t r = {x, y, x + TILE_W - 1, y + TILE_H - 1};
        lv_obj_invalidate_area(s_home_grid, &r);
    }
}

static void show_alerts(const ui_model_t *m, int64_t now)
{
    char buf[96], age[24], mac[18], name[40];
    const int n = m->n_alerts;
    if (s_alert_first > n - 1) s_alert_first = n > 0 ? n - 1 : 0;
    if (n > 1) snprintf(buf, sizeof buf, "%d of %d", s_alert_first + 1, n);
    else buf[0] = '\0';
    set_text(s_alert_count, buf);
    set_shown(s_alert_empty, n == 0);
    for (int r = 0; r < N_ALERT_ROWS; r++) {
        const int i = s_alert_first + r;
        set_shown(s_alert_row[r], i < n);
        if (i >= n) continue;
        const ui_alert_t *a = &m->alert[i];
        fmt_age(age, sizeof age, now - a->t_us);
        if (a->kind == WIDS_EV_CHANNEL_FLOOD) {
            snprintf(name, sizeof name, "many networks");
        } else if (a->ssid[0]) {
            ssid_text(name, a->ssid);
        } else { /* no name to show, so the address tells hidden networks apart */
            wids_mac_fmt(a->bssid, mac);
            snprintf(name, sizeof name, "hidden %s", mac);
        }
        set_text(s_alert_t1[r], alert_name(a));
        set_fg(s_alert_t1[r], a->kind == WIDS_EV_ATTACK_END ? C_TEXT : alert_color(a));
        if (a->kind == UI_BT_FOLLOW) /* channel: minutes with you; rate: metres you moved */
            snprintf(buf, sizeof buf, "%u min with you, moved %" PRIu32 " m, %s", a->channel, a->rate, age);
        else if (a->kind == UI_BT_SPAM) /* rate: different addresses in 10 s */
            snprintf(buf, sizeof buf, "%" PRIu32 " fake devices in 10 s, %s", a->rate, age);
        else if (a->kind == WIDS_EV_FAKE_AP) /* a copy has no frame rate: say what's wrong with it */
            snprintf(buf, sizeof buf, "%s, ch %u, no password, %s", name, a->channel, age);
        else if (a->kind == WIDS_EV_CLONED_AP)
            snprintf(buf, sizeof buf, "%s, ch %u and %u, %s", name, a->channel, a->alt, age);
        else if (a->kind == WIDS_EV_KARMA) /* no name: it would be one a phone asked for */
            snprintf(buf, sizeof buf, "Answers %u names, ch %u, %s", a->alt, a->channel, age);
        else if (a->kind == WIDS_EV_UNKNOWN_AP)
            snprintf(buf, sizeof buf, "%s, ch %u, %s", name, a->channel, age);
        else
            snprintf(buf, sizeof buf, "%s, ch %u, %s%" PRIu32 "/s, %s", name, a->channel,
                     a->kind == WIDS_EV_ATTACK_END ? "peak " : "", a->rate, age);
        set_text(s_alert_t2[r], buf);
        const lv_color_t c = lv_color_hex(alert_color(a));
        if (!lv_color_eq(lv_obj_get_style_border_color(s_alert_row[r], 0), c))
            lv_obj_set_style_border_color(s_alert_row[r], c, 0);
    }
}

static void show_wifi(const ui_model_t *m)
{
    static int shown_h[N_CHANNELS];
    char buf[48], name[40];
    snprintf(buf, sizeof buf, "%u", m->n_aps);
    set_text(s_net_val, buf);
    snprintf(buf, sizeof buf, "%" PRIu32 " searches/min", m->probes_pm);
    set_text(s_probe_lbl, buf);

    int most = 0;
    for (int c = 0; c < N_CHANNELS; c++) {
        if (m->ch_count[c] > most) most = m->ch_count[c];
    }
    /* Bars grow smoothly to their new height; the channel being listened to
     * lights up. */
    const int now_c = m->listen_ch >= 1 && m->listen_ch <= N_CHANNELS ? m->listen_ch - 1 : -1;
    for (int c = 0; c < N_CHANNELS; c++) {
        const int h = most ? 3 + (CHART_H - 3) * m->ch_count[c] / most : 3;
        if (h != shown_h[c]) {
            start_anim(s_chan[c], anim_bar_h, shown_h[c] ? shown_h[c] : 3, h, 400);
            shown_h[c] = h;
        }
        set_bg(s_chan[c], c == now_c ? C_ACCENT : C_CHAN);
    }

    const int n = m->n_top;
    if (s_ap_first >= n) s_ap_first = n > 0 ? (n - 1) / AP_PAGE * AP_PAGE : 0;
    if (n > AP_PAGE) snprintf(buf, sizeof buf, "%d-%d of %d", s_ap_first + 1, LV_MIN(s_ap_first + AP_PAGE, n), n);
    else buf[0] = '\0';
    set_text(s_ap_count, buf);
    for (int r = 0; r < N_AP_ROWS; r++) {
        const int i = s_ap_first + r;
        set_shown(s_ap_row[r], i < n);
        if (i >= n) continue;
        const ui_ap_t *a = &m->top[i];
        set_fg(s_ap_icon[r], signal_color(a->rssi));
        set_text(s_ap_name[r], ssid_text(name, a->ssid));
        set_shown(s_ap_tag[r], strcmp(a->sec, "OPEN") == 0); /* no password */
        snprintf(buf, sizeof buf, "ch %u", a->channel);
        set_text(s_ap_ch[r], buf);
    }
    set_shown(s_wifi_empty, m->n_top == 0);
}

static int64_t s_note_until; /* "This is mine" result stays on the note this long */

static void show_tracker(const ui_model_t *m)
{
    static int target = -100;
    char buf[40];
    if (!s_trk_open) return;
    const bool note_free = esp_timer_get_time() >= s_note_until;
    if (!m->track_found) {
        set_text(s_trk_val, "--");
        if (note_free) {
            set_text(s_trk_note, "Waiting for its next beacon");
            set_fg(s_trk_note, C_MUTED);
        }
        return;
    }
    snprintf(buf, sizeof buf, "%d", m->track_rssi);
    set_text(s_trk_val, buf);
    const int v = m->track_rssi < -100 ? -100 : m->track_rssi > -30 ? -30 : m->track_rssi;
    if (v != target) {
        start_anim(s_trk_arc, anim_arc, lv_arc_get_value(s_trk_arc), v, 400);
        target = v;
    }
    const lv_color_t c = lv_color_hex(m->track_rssi >= -75 ? signal_color(m->track_rssi) : C_MUTED);
    if (!lv_color_eq(lv_obj_get_style_arc_color(s_trk_arc, LV_PART_INDICATOR), c))
        lv_obj_set_style_arc_color(s_trk_arc, c, LV_PART_INDICATOR);
    if (!note_free) {
        /* keep the save result readable */
    } else if (m->track_age_s > 5) {
        snprintf(buf, sizeof buf, "Not heard for %" PRIu32 " s", m->track_age_s);
        set_text(s_trk_note, buf);
        set_fg(s_trk_note, C_AMBER);
    } else {
        set_text(s_trk_note, "Closer = higher number");
        set_fg(s_trk_note, C_MUTED);
    }
}

static void show_gps(const ui_model_t *m)
{
    char pill[48], buf[64];
    const char *hint = "";
    uint32_t color = C_GRAY;
    snprintf(pill, sizeof pill, "Waiting for the GPS");
    switch (m->gps_link) {
    case -1: break;
    case 0:
        snprintf(pill, sizeof pill, "No GPS data");
        color = C_RED;
        hint = "Check its TX wire, 5 V and GND";
        break;
    case 1:
        snprintf(pill, sizeof pill, "GPS data unreadable");
        color = C_RED;
        hint = "Check the baud rate or its TX wire";
        break;
    default:
        if (m->fix) {
            snprintf(pill, sizeof pill, LV_SYMBOL_OK " Fix, %d of %d satellites", m->sats_used, m->in_view);
            color = C_GREEN;
        } else {
            snprintf(pill, sizeof pill, "Searching, %d satellites in view", m->in_view);
            color = C_AMBER;
            hint = "Needs a clear view of the sky";
        }
    }
    set_text(s_gps_pill, pill);
    set_fg(s_gps_pill, color);
    set_bg(s_gps_pill, color);

    if (m->fix) {
        snprintf(buf, sizeof buf, "%.5f %c", fabs(m->lat), m->lat < 0 ? 'S' : 'N');
        set_text(s_gps_lat, buf);
        snprintf(buf, sizeof buf, "%.5f %c", fabs(m->lon), m->lon < 0 ? 'W' : 'E');
        set_text(s_gps_lon, buf);
    } else {
        set_text(s_gps_lat, "--");
        set_text(s_gps_lon, "--");
    }
    const char *t = strlen(m->utc) >= 19 ? m->utc + 11 : ""; /* hh:mm:ss of 2026-12-09T06:33:27Z */
    if (hint[0]) snprintf(buf, sizeof buf, "%s", hint);
    else if (m->fix) snprintf(buf, sizeof buf, "Circle: GPS error ~%d m, UTC %.8s", (int)err_m(m), t);
    else snprintf(buf, sizeof buf, " ");
    set_text(s_gps_info, buf);
}

/* One part on the Radios tab: a coloured icon and chip, and the full message
 * underneath only when something is wrong. */
static void show_part(int i, uint32_t color, const char *state, const char *detail)
{
    set_fg(s_part_icon[i], color);
    set_fg(s_part_chip[i], color);
    set_bg(s_part_chip[i], color);
    set_text(s_part_chip[i], state);
    set_text(s_part_detail[i], detail);
    set_shown(s_part_detail[i], detail[0] != '\0');
}

static void show_spi_radio(int i, const char *s)
{
    if (!s[0]) show_part(i, C_GRAY, "checking", "");
    else if (!strncmp(s, "OK", 2)) show_part(i, C_GREEN, "OK", "");
    else show_part(i, C_RED, "problem", s);
}

static void show_radios(const ui_model_t *m, int64_t now)
{
    if (!m->nfc[0]) show_part(PART_NFC, C_GRAY, "checking", "");
    else if (!strncmp(m->nfc, "ready", 5)) show_part(PART_NFC, C_GREEN, "ready", "");
    else if (!strncmp(m->nfc, "found", 5)) show_part(PART_NFC, C_AMBER, "found", m->nfc);
    else show_part(PART_NFC, C_RED, "problem", m->nfc);
    show_spi_radio(PART_NRF, m->nrf);
    show_spi_radio(PART_CC, m->cc);
    switch (m->gps_link) {
    case -1: show_part(PART_GPS, C_GRAY, "waiting", ""); break;
    case 0: show_part(PART_GPS, C_RED, "no data", ""); break;
    case 1: show_part(PART_GPS, C_RED, "unreadable", ""); break;
    default: show_part(PART_GPS, C_GREEN, "data OK", "");
    }
#if CONFIG_WIDS_SD
    if (!m->sd[0]) show_part(PART_SD, C_GRAY, "checking", "");
#else
    if (!m->sd[0]) show_part(PART_SD, C_GRAY, "off", "");
#endif
    else if (!strcmp(m->sd, "none")) show_part(PART_SD, C_GRAY, "no card", "");
    else if (!strcmp(m->sd, "error")) show_part(PART_SD, C_RED, "error", "The card stopped answering.");
    else show_part(PART_SD, C_GREEN, m->sd, "");

    char card[160], age[24];
    if (m->card_id[0]) {
        fmt_age(age, sizeof age, now - m->card_t_us);
        snprintf(card, sizeof card, "ID %s%s\n%s, %s", m->card_id, m->card_random ? " (random UID)" : "",
                 m->card_type, age);
    } else {
        snprintf(card, sizeof card, "Tap your own card on the reader.");
    }
    set_text(s_card, card);
}

/* ------------------------------------------------------------ navigation */

static void show_tab(int i)
{
    s_tab = i;
    for (int k = 0; k < N_TABS; k++) set_shown(s_page[k], k == i && !(k == TAB_WIFI && s_trk_open));
    set_shown(s_trk, i == TAB_WIFI && s_trk_open);
    set_shown(s_nav, i != TAB_HOME);
    wids_radios_listen(i == TAB_24 ? WIDS_BAND_24 : i == TAB_SUB ? WIDS_BAND_SUB : WIDS_BAND_OFF);
    if (i != TAB_ZB && s_zb_listen) { /* leaving the page stops listening */
        ESP_LOGI(TAG, "Zigbee page left for %s: listening stopped", i == TAB_HOME ? "home" : TAB_NAME[i]);
        s_zb_listen = false;
        wids_zb_listen(false);
    }
    set_text(s_nav_title, i == TAB_WIFI && s_trk_open ? "Signal Hunt" : TAB_NAME[i]);
}

/* "This is mine": the tracked network joins "my networks" (or leaves it). */
static uint8_t s_trk_bssid[6];
static char s_trk_ssid[33];

static void show_mine(void)
{
    const bool mine = wids_mine_has(s_trk_bssid);
    set_text(s_mine_lbl, mine ? LV_SYMBOL_OK " Mine" : "This is mine");
    lv_obj_set_style_bg_color(s_mine_btn, lv_color_hex(mine ? C_GREEN : C_CARD), 0);
    set_fg(s_mine_lbl, mine ? C_BG : C_TEXT);
}

static void on_mine(lv_event_t *e)
{
    (void)e;
    const int r = wids_mine_toggle(s_trk_bssid, s_trk_ssid);
    char buf[40];
    if (r == -1) snprintf(buf, sizeof buf, "My networks is full (8)");
    else if (r == -2) snprintf(buf, sizeof buf, "Could not save it!");
    else snprintf(buf, sizeof buf, "Saved: %d marked as mine", r);
    set_text(s_trk_note, buf);
    set_fg(s_trk_note, r < 0 ? C_RED : C_GREEN);
    s_note_until = esp_timer_get_time() + 4000000;
    show_mine();
}

/* Following a network only reads the beacons we already hear: nothing is sent. */
static void open_tracker(const ui_ap_t *a)
{
    char name[40], info[48];
    s_trk_open = true;
    memcpy(s_trk_bssid, a->bssid, sizeof s_trk_bssid);
    memcpy(s_trk_ssid, a->ssid, sizeof s_trk_ssid);
    show_mine();
    set_text(s_trk_name, ssid_text(name, a->ssid));
    snprintf(info, sizeof info, "Channel %u, %s", a->channel, strcmp(a->sec, "OPEN") ? a->sec : "open, no password");
    set_text(s_trk_info, info);
    set_text(s_trk_val, "--");
    lv_chart_set_all_value(s_trk_chart, s_tser, LV_CHART_POINT_NONE);
    portENTER_CRITICAL(&s_mux);
    memcpy(s_model.track_bssid, a->bssid, sizeof s_model.track_bssid);
    s_model.track_on = true;
    s_model.track_found = false;
    portEXIT_CRITICAL(&s_mux);
    show_tab(TAB_WIFI);
}

static void close_tracker(void)
{
    s_trk_open = false;
    portENTER_CRITICAL(&s_mux);
    s_model.track_on = false;
    portEXIT_CRITICAL(&s_mux);
    show_tab(TAB_WIFI);
}

/* A tile on the home screen opens its mode. */
static void on_ap(lv_event_t *e)
{
    const int i = s_ap_first + (int)(intptr_t)lv_event_get_user_data(e); /* row -> network */
    if (i < s_view.n_top) open_tracker(&s_view.top[i]);
}

/* The back arrow: from a followed network back to the list, otherwise home. */
static void on_nav_back(lv_event_t *e)
{
    (void)e;
    if (s_tab == TAB_WIFI && s_trk_open) close_tracker();
    else show_tab(TAB_HOME);
}

/* Swipe left or right anywhere for the next or previous screen; up or down
 * to switch to the next or previous rows of the list on Wi-Fi Guard or Wi-Fi Scan. */
static void on_gesture(lv_event_t *e)
{
    (void)e;
    lv_indev_t *in = lv_indev_active();
    const lv_dir_t d = lv_indev_get_gesture_dir(in);
    const int step = d == LV_DIR_TOP ? 1 : d == LV_DIR_BOTTOM ? -1 : 0;
    if (d == LV_DIR_LEFT && s_tab < N_TABS - 1) show_tab(s_tab + 1);
    else if (d == LV_DIR_RIGHT && s_tab > 0) show_tab(s_tab - 1);
    else if (step && s_tab == TAB_ALERTS) s_alert_first = LV_MAX(s_alert_first + step, 0);
    else if (step && s_tab == TAB_WIFI && !s_trk_open) s_ap_first = LV_MAX(s_ap_first + step * AP_PAGE, 0);
    else return;
    lv_timer_ready(s_refresh); /* show it now, not at the next 250 ms tick */
    lv_indev_wait_release(in);
}

/* ------------------------------------------------------------ demo (screenshots) */

#if CONFIG_WIDS_UI_SNAPSHOT
/* Made-up data only, so screenshots never hold a real network, place or card. */
static bool s_demo_attack;

static void demo_fill(ui_model_t *m, int64_t now)
{
    static const struct {
        const char *ssid, *sec;
        uint8_t ch;
        int8_t rssi;
    } AP[] = {
        {"HomeNet", "WPA2", 6, -41},       {"Cafe-Guest", "OPEN", 1, -57},    {"Office-Main", "WPA2/WPA3", 11, -62},
        {"", "WPA2", 6, -69},              {"Printer-Setup", "OPEN", 11, -73}, {"Corner-Shop", "WPA2", 3, -80},
    };
    static const uint8_t CH[N_CHANNELS] = {5, 1, 2, 0, 1, 7, 2, 0, 1, 0, 6, 0, 0};
    static const uint8_t HOP[] = {1, 6, 11, 2, 7, 3, 8, 4, 9, 5, 10};
    static uint32_t tick;
    tick++;
    memset(m, 0, sizeof *m);
    m->state = s_demo_attack ? 2 : 0;
    m->n_aps = 23;
    m->probes_pm = 14;
    for (int i = 0; i < WIDS_NRF_CHANNELS; i++) { /* Wi-Fi humps at 2412, 2437, 2462 MHz */
        static const int C[3] = {12, 37, 62}, P[3] = {55, 90, 35};
        int v = (int)((tick * 7 + (uint32_t)i * 13) % 5);
        for (int k = 0; k < 3; k++) {
            const int d = abs(i - C[k]);
            if (d <= 10) v += P[k] * (11 - d) / 11;
        }
        m->lis[0][i] = (int8_t)(v > 100 ? 100 : v);
    }
    for (int i = 0; i < WIDS_SUB_STEPS; i++) /* a remote at 433.9 MHz */
        m->lis[1][i] = (int8_t)(-101 + (int)((tick * 5 + (uint32_t)i * 7) % 6) + (i == 39 ? 46 : i == 38 || i == 40 ? 20 : 0));
    m->lis_seq[0] = m->lis_seq[1] = tick;
    m->n_top = 6;
    for (int i = 0; i < 6; i++) {
        copy_ssid(m->top[i].ssid, AP[i].ssid);
        copy_in(m->top[i].sec, sizeof m->top[i].sec, AP[i].sec);
        m->top[i].channel = AP[i].ch;
        m->top[i].rssi = (int8_t)(AP[i].rssi + (int)(tick % 3) - 1);
        m->top[i].bssid[0] = 0x02; /* locally administered: never a real device */
        m->top[i].bssid[5] = (uint8_t)i;
    }
    memcpy(m->ch_count, CH, sizeof CH);
    m->listen_ch = HOP[tick % 11];
    m->seq = tick; /* a point every 250 ms, so the charts fill in 15 s */
    m->kills_ps = s_demo_attack ? 24 + (tick * 7) % 19 : (tick % 23 == 0 ? 3 : 0);
    m->frames_ps = 38 + (tick * 13) % 27;
    m->n_alerts = 2;
    m->alert[0] = (ui_alert_t){.kind = s_demo_attack ? WIDS_EV_ATTACK_START : WIDS_EV_ATTACK_END,
                               .channel = 11,
                               .bssid = {0x02, 0, 0, 0, 0, 2},
                               .ssid = "Office-Main",
                               .rate = 42,
                               .t_us = now - (s_demo_attack ? 20 : 260) * 1000000LL};
    m->alert[1] = (ui_alert_t){
        .kind = WIDS_EV_BURST, .channel = 6, .bssid = {0x02, 0, 0, 0, 0, 3}, .rate = 8, .t_us = now - 720 * 1000000LL};
    m->gps_link = 2;
    m->fix = true;
    m->sats_used = 7;
    m->in_view = 10;
    m->hdop = 0.9f;
    m->lat = 48.85837; /* a landmark, not a real position of yours */
    m->lon = 2.29448;
    copy_in(m->utc, sizeof m->utc, "2026-12-09T12:00:00Z");
    copy_in(m->nfc, sizeof m->nfc, "ready");
    copy_in(m->card_id, sizeof m->card_id, "04 00 00 01");
    copy_in(m->card_type, sizeof m->card_type, "MIFARE Classic 1K");
    m->card_t_us = now - 95 * 1000000LL;
    copy_in(m->nrf, sizeof m->nrf, "OK");
    copy_in(m->cc, sizeof m->cc, "OK");
    m->track_found = s_trk_open;
    m->track_rssi = (int8_t)(-48 - (int)(tick % 9));
    m->track_ch = 6;

    /* Bluetooth: counts and kinds only, as the real watcher hands over. */
    m->ble_seen = true;
    m->ble.devices = 17;
    m->ble.has_fix = true;
    for (int k = 0; k < WIDS_BLE_N_KINDS; k++) m->ble.rssi[k] = -128;
    m->ble.now[WIDS_BLE_APPLE_AWAY] = 1;
    m->ble.minutes[WIDS_BLE_APPLE_AWAY] = 6;
    m->ble.now[WIDS_BLE_SAMSUNG_TAG] = 1;
    m->ble.minutes[WIDS_BLE_SAMSUNG_TAG] = 14;
    m->ble.now[WIDS_BLE_TILE] = 2;
    m->ble.minutes[WIDS_BLE_TILE] = 38;

    /* Zigbee/Thread while listening: noise is highest under Wi-Fi 1, 6 and 11. */
    static const int8_t NOISE[WIDS_ZB_CHANNELS] = {-84, -79, -82, -90, -97, -86, -68, -74,
                                                   -88, -96, -91, -83, -80, -93, -98, -99};
    static const struct {
        uint8_t ch, tech;
        int8_t rssi;
        uint32_t frames;
    } NET[] = {{15, WIDS_ZB_ZIGBEE, -61, 148}, {25, WIDS_ZB_THREAD, -74, 37}, {20, WIDS_ZB_UNKNOWN, -88, 5},
               {11, WIDS_ZB_ZIGBEE, -83, 12}, {26, WIDS_ZB_THREAD, -90, 3}};
    for (int i = 0; i < WIDS_ZB_CHANNELS; i++) {
        m->zb.noise[i] = NOISE[i];
        m->zb.rssi[i] = -128;
    }
    for (int i = 0; i < 5; i++) {
        const int c = NET[i].ch - WIDS_ZB_CH_FIRST;
        m->zb.nets[i] = (wids_zb_net_t){.pan = (uint16_t)(0x1000 + i), .channel = NET[i].ch, .tech = NET[i].tech,
                                        .frames = NET[i].frames, .rssi = NET[i].rssi};
        m->zb.frames[c] = NET[i].frames;
        m->zb.rssi[c] = NET[i].rssi;
    }
    m->zb.n_nets = 5;
    m->zb_ch = (uint8_t)(WIDS_ZB_CH_FIRST + tick % WIDS_ZB_CHANNELS);
    m->zb_seq = tick;
    m->ir = (wids_ir_status_t){.note = "Saved NEC 4/8 in slot 2"};
    static const char *const IR_DEMO[WIDS_IR_SLOTS] = {"Samsung", "NEC", "Sony", "Raw"};
    for (int i = 0; i < WIDS_IR_SLOTS; i++) snprintf(m->ir.slot[i], sizeof m->ir.slot[i], "%s", IR_DEMO[i] ? IR_DEMO[i] : "");
}

static void snap(int n)
{
    printf("SNAPSTART %d\n", n);
    lv_obj_invalidate(lv_screen_active());
    wids_display_snapshot();
}

static void snap_step(lv_timer_t *t)
{
    static int step;
    switch (step++) {
    case 6: show_tab(TAB_HOME); break;
    case 7: snap(1); break;
    case 8: show_tab(TAB_ALERTS); break;
    case 9: snap(2); break;
    case 10: show_tab(TAB_WIFI); break;
    case 11: snap(3); break;
    case 12: open_tracker(&s_view.top[0]); break;
    case 13: snap(4); break;
    case 14:
        close_tracker();
        show_tab(TAB_GPS);
        break;
    case 15: snap(5); break;
    case 16: show_tab(TAB_NFC); break;
    case 17: snap(6); break;
    case 18: show_tab(TAB_24); break;
    case 19: snap(7); break;
    case 20: show_tab(TAB_SUB); break;
    case 21: snap(8); break;
    case 22: show_tab(TAB_RADIOS); break;
    case 23: snap(9); break;
    case 24:
        s_demo_attack = true;
        show_tab(TAB_HOME);
        break;
    case 25: snap(10); break;
    case 26: show_tab(TAB_ALERTS); break;
    case 27: snap(11); break;
    case 28:
        s_demo_attack = false;
        show_tab(TAB_BT);
        break;
    case 29: snap(12); break;
    case 30:
        show_tab(TAB_ZB);
        s_zb_listen = true; /* the look only: the radio stays off in this mode */
        break;
    case 31: snap(13); break;
    case 32: lv_obj_scroll_to_y(s_page[TAB_ZB], LV_COORD_MAX, LV_ANIM_OFF); break;
    case 33: snap(14); break;
    case 34: show_tab(TAB_IR); break;
    case 35: snap(15); break;
    case 36: lv_obj_scroll_to_y(s_page[TAB_IR], LV_COORD_MAX, LV_ANIM_OFF); break;
    case 37: snap(16); break;
    case 38:
        printf("SNAPEND\n");
        lv_timer_delete(t);
        break;
    default: break;
    }
}
#endif

static void refresh(lv_timer_t *t)
{
    (void)t;
#if CONFIG_WIDS_UI_SNAPSHOT
    demo_fill(&s_view, esp_timer_get_time());
#else
    portENTER_CRITICAL(&s_mux);
    memcpy(&s_view, &s_model, sizeof s_view);
    portEXIT_CRITICAL(&s_mux);
#endif
    const int64_t now = esp_timer_get_time();
    show_bar(&s_view);
    show_netra(&s_view, now);
    show_home(&s_view);
    show_listen(&s_view);
    show_bt(&s_view);
    show_zb(&s_view);
    show_ir(&s_view);
    show_live(&s_view, now);
    show_alerts(&s_view, now);
    show_wifi(&s_view);
    show_tracker(&s_view);
    show_gps(&s_view);
    show_radios(&s_view, now);
}

/* ------------------------------------------------------------ building blocks */

static lv_obj_t *add_label(lv_obj_t *parent, const char *text, uint32_t color, const lv_font_t *font)
{
    lv_obj_t *l = lv_label_create(parent);
    lv_label_set_text(l, text);
    lv_obj_set_style_text_color(l, lv_color_hex(color), 0);
    lv_obj_set_style_text_font(l, font, 0);
    return l;
}

/* A one-line label that ends in "..." when it does not fit. */
static lv_obj_t *add_line_label(lv_obj_t *parent, uint32_t color, const lv_font_t *font)
{
    lv_obj_t *l = add_label(parent, "", color, font);
    lv_label_set_long_mode(l, LV_LABEL_LONG_MODE_DOTS);
    lv_obj_set_width(l, LV_PCT(100));
    return l;
}

/* A bare container: no theme style, no scrolling, not clickable. */
static lv_obj_t *add_box(lv_obj_t *parent)
{
    lv_obj_t *o = lv_obj_create(parent);
    lv_obj_remove_style_all(o);
    lv_obj_set_clickable(o, false);
    lv_obj_set_scrollable(o, false);
    return o;
}

static lv_obj_t *add_flex(lv_obj_t *parent, lv_flex_flow_t flow)
{
    lv_obj_t *o = add_box(parent);
    lv_obj_set_size(o, LV_SIZE_CONTENT, LV_SIZE_CONTENT);
    lv_obj_set_flex_flow(o, flow);
    return o;
}

static lv_obj_t *add_card(lv_obj_t *parent)
{
    lv_obj_t *c = add_flex(parent, LV_FLEX_FLOW_COLUMN);
    lv_obj_set_width(c, LV_PCT(100));
    lv_obj_set_style_bg_color(c, lv_color_hex(C_CARD), 0);
    lv_obj_set_style_bg_opa(c, LV_OPA_COVER, 0);
    lv_obj_set_style_radius(c, 12, 0);
    lv_obj_set_style_border_width(c, 1, 0);
    lv_obj_set_style_border_color(c, lv_color_hex(C_LINE), 0);
    lv_obj_set_style_pad_all(c, 8, 0);
    lv_obj_set_style_pad_row(c, 4, 0);
    return c;
}

/* A rounded chip: coloured text on a faint wash of the same colour, inside a
 * grey outline. */
static lv_obj_t *add_pill(lv_obj_t *parent)
{
    lv_obj_t *l = add_label(parent, "", C_GRAY, F12);
    lv_obj_set_style_radius(l, LV_RADIUS_CIRCLE, 0);
    lv_obj_set_style_border_width(l, 1, 0);
    lv_obj_set_style_border_color(l, lv_color_hex(C_LINE), 0);
    lv_obj_set_style_bg_opa(l, LV_OPA_10, 0);
    lv_obj_set_style_bg_color(l, lv_color_hex(C_GRAY), 0);
    lv_obj_set_style_pad_hor(l, 8, 0);
    lv_obj_set_style_pad_ver(l, 2, 0);
    return l;
}

static lv_obj_t *add_chart(lv_obj_t *parent, int32_t h, uint32_t color, lv_chart_series_t **ser)
{
    lv_obj_t *c = lv_chart_create(parent);
    lv_obj_set_size(c, LV_PCT(100), h);
    lv_obj_set_style_bg_opa(c, LV_OPA_TRANSP, 0);
    lv_obj_set_style_border_width(c, 0, 0);
    lv_obj_set_style_pad_all(c, 0, 0);
    lv_obj_set_style_radius(c, 0, 0);
    lv_obj_set_style_line_color(c, lv_color_hex(C_LINE), 0); /* guide lines */
    lv_obj_set_style_line_width(c, 2, LV_PART_ITEMS);
    lv_obj_set_style_size(c, 0, 0, LV_PART_INDICATOR); /* no dots on the points */
    lv_chart_set_div_line_count(c, 3, 0);
    lv_chart_set_point_count(c, HIST);
    lv_chart_set_update_mode(c, LV_CHART_UPDATE_MODE_SHIFT);
    lv_obj_set_clickable(c, false);
    lv_obj_set_scrollable(c, false);
    *ser = lv_chart_add_series(c, lv_color_hex(color), LV_CHART_AXIS_PRIMARY_Y);
    return c;
}

/* A list that fills what is left of its page. It does not scroll (see
 * on_gesture); rows past the bottom are simply cut off. */
static lv_obj_t *add_list(lv_obj_t *parent, int32_t gap)
{
    lv_obj_t *l = add_flex(parent, LV_FLEX_FLOW_COLUMN);
    lv_obj_set_width(l, LV_PCT(100));
    lv_obj_set_flex_grow(l, 1);
    lv_obj_set_style_pad_row(l, gap, 0);
    return l;
}

/* A muted heading with a "2 of 5" counter on its right. */
static lv_obj_t *add_heading(lv_obj_t *parent, const char *text)
{
    lv_obj_t *row = add_flex(parent, LV_FLEX_FLOW_ROW);
    lv_obj_set_width(row, LV_PCT(100));
    lv_obj_set_flex_align(row, LV_FLEX_ALIGN_SPACE_BETWEEN, LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER);
    add_label(row, text, C_MUTED, F12);
    return add_label(row, "", C_MUTED, F12);
}

static lv_obj_t *add_page(lv_obj_t *scr)
{
    lv_obj_t *p = add_flex(scr, LV_FLEX_FLOW_COLUMN);
    lv_obj_set_pos(p, 0, BAR_H + NAV_H);
    lv_obj_set_size(p, SCR_W, PAGE_H);
    lv_obj_set_style_pad_all(p, 8, 0);
    lv_obj_set_style_pad_row(p, 8, 0);
    lv_obj_set_hidden(p, true);
    return p;
}

/* ------------------------------------------------------------ pages */

static void build_alerts(lv_obj_t *p)
{
    lv_obj_t *card = add_card(p);
    lv_obj_t *head = add_flex(card, LV_FLEX_FLOW_ROW);
    lv_obj_set_width(head, LV_PCT(100));
    lv_obj_set_flex_align(head, LV_FLEX_ALIGN_SPACE_BETWEEN, LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER);
    lv_obj_set_style_pad_column(head, 10, 0);
    lv_obj_t *words = add_flex(head, LV_FLEX_FLOW_COLUMN);
    lv_obj_set_width(words, 1); /* whatever the number leaves */
    lv_obj_set_flex_grow(words, 1);
    lv_label_set_text(add_line_label(words, C_TEXT, F14), "Disconnect frames");
    lv_label_set_text(add_line_label(words, C_MUTED, F12), "per second, last minute");
    s_fps_val = add_line_label(words, C_MUTED, F12); /* "of 320 frames/s" */
    s_kval = add_label(head, "0", C_GREEN, F28);
    s_kchart = add_chart(card, KCHART_H, C_RED, &s_kser);
    lv_chart_set_axis_range(s_kchart, LV_CHART_AXIS_PRIMARY_Y, 0, 2 * CONFIG_WIDS_WARN_FPS);
    s_warn_line = add_box(s_kchart); /* the warning level, as a faint amber rule */
    lv_obj_set_size(s_warn_line, LV_PCT(100), 1);
    lv_obj_set_y(s_warn_line, (KCHART_H - 1) / 2);
    lv_obj_set_style_bg_color(s_warn_line, lv_color_hex(C_AMBER), 0);
    lv_obj_set_style_bg_opa(s_warn_line, LV_OPA_60, 0);

    s_alert_count = add_heading(p, "Recent alerts");
    lv_obj_t *list = add_list(p, 6);
    s_alert_empty = add_flex(list, LV_FLEX_FLOW_ROW);
    lv_obj_set_width(s_alert_empty, LV_PCT(100));
    lv_obj_set_flex_align(s_alert_empty, LV_FLEX_ALIGN_START, LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER);
    lv_obj_set_style_pad_all(s_alert_empty, 10, 0);
    lv_obj_set_style_pad_column(s_alert_empty, 12, 0);
    lv_obj_set_style_bg_color(s_alert_empty, lv_color_hex(C_CARD), 0);
    lv_obj_set_style_bg_opa(s_alert_empty, LV_OPA_COVER, 0);
    lv_obj_set_style_radius(s_alert_empty, 12, 0);
    lv_obj_set_style_border_width(s_alert_empty, 1, 0);
    lv_obj_set_style_border_color(s_alert_empty, lv_color_hex(C_LINE), 0);
    add_label(s_alert_empty, LV_SYMBOL_OK, C_GREEN, F20);
    lv_obj_t *words2 = add_flex(s_alert_empty, LV_FLEX_FLOW_COLUMN);
    add_label(words2, "No attacks seen", C_TEXT, F14);
    add_label(words2, "Watching every channel", C_MUTED, F12);

    for (int i = 0; i < N_ALERT_ROWS; i++) {
        lv_obj_t *r = add_card(list);
        lv_obj_set_style_radius(r, 10, 0);
        lv_obj_set_style_pad_row(r, 2, 0);
        lv_obj_set_style_border_side(r, LV_BORDER_SIDE_LEFT, 0);
        lv_obj_set_style_border_width(r, 3, 0);
        s_alert_row[i] = r;
        s_alert_t1[i] = add_line_label(r, C_TEXT, F14);
        s_alert_t2[i] = add_line_label(r, C_MUTED, F12);
        lv_obj_set_hidden(r, true);
    }
}

static void build_wifi(lv_obj_t *p)
{
    lv_obj_t *card = add_card(p);
    lv_obj_set_flex_align(card, LV_FLEX_ALIGN_START, LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER);
    lv_obj_t *head = add_flex(card, LV_FLEX_FLOW_ROW);
    lv_obj_set_width(head, LV_PCT(100));
    lv_obj_set_flex_align(head, LV_FLEX_ALIGN_START, LV_FLEX_ALIGN_END, LV_FLEX_ALIGN_END);
    s_net_val = add_label(head, "0", C_TEXT, F20);
    lv_obj_t *nets = add_label(head, " networks", C_MUTED, F12);
    lv_obj_set_style_pad_bottom(nets, 3, 0);
    lv_obj_set_flex_grow(nets, 1);
    s_probe_lbl = add_label(head, "", C_MUTED, F12); /* phones looking for networks: a count, no names */
    lv_obj_set_style_pad_bottom(s_probe_lbl, 3, 0);

    lv_obj_t *bars = add_box(card);
    lv_obj_set_size(bars, N_CHANNELS * BAR_STEP, CHART_H + 7);
    for (int c = 0; c < N_CHANNELS; c++) {
        s_chan[c] = add_box(bars);
        lv_obj_set_size(s_chan[c], BAR_STEP - 3, 3);
        lv_obj_set_pos(s_chan[c], c * BAR_STEP, CHART_H - 3);
        lv_obj_set_style_radius(s_chan[c], 3, 0);
        lv_obj_set_style_bg_opa(s_chan[c], LV_OPA_COVER, 0);
        lv_obj_set_style_bg_color(s_chan[c], lv_color_hex(C_CHAN), 0);
    }
    lv_obj_t *axis = add_box(card);
    lv_obj_set_size(axis, N_CHANNELS * BAR_STEP, 14);
    static const int marks[] = {1, 6, 11, 13};
    for (size_t i = 0; i < sizeof marks / sizeof marks[0]; i++) {
        char num[4];
        snprintf(num, sizeof num, "%d", marks[i]);
        lv_obj_t *l = add_label(axis, num, C_MUTED, F12);
        lv_obj_set_width(l, 24);
        lv_obj_set_style_text_align(l, LV_TEXT_ALIGN_CENTER, 0);
        lv_obj_set_x(l, (marks[i] - 1) * BAR_STEP + (BAR_STEP - 3) / 2 - 12);
    }

    s_ap_count = add_heading(p, "Tap a network to follow it");
    lv_obj_t *list = add_list(p, 4);
    s_wifi_empty = add_label(list, "Listening for networks...", C_MUTED, F14);
    for (int i = 0; i < N_AP_ROWS; i++) {
        lv_obj_t *r = add_flex(list, LV_FLEX_FLOW_ROW);
        lv_obj_set_size(r, LV_PCT(100), 30);
        lv_obj_set_flex_align(r, LV_FLEX_ALIGN_START, LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER);
        lv_obj_set_style_pad_hor(r, 8, 0);
        lv_obj_set_style_pad_column(r, 6, 0);
        lv_obj_set_style_radius(r, 8, 0);
        lv_obj_set_style_border_width(r, 1, 0);
        lv_obj_set_style_border_color(r, lv_color_hex(C_LINE), 0);
        lv_obj_set_style_bg_opa(r, LV_OPA_COVER, 0);
        lv_obj_set_style_bg_color(r, lv_color_hex(C_CARD), 0);
        lv_obj_set_style_bg_color(r, lv_color_hex(C_PRESS), LV_STATE_PRESSED);
        lv_obj_set_clickable(r, true);
        lv_obj_add_event_cb(r, on_ap, LV_EVENT_CLICKED, (void *)(intptr_t)i);
        s_ap_row[i] = r;
        s_ap_icon[i] = add_label(r, LV_SYMBOL_WIFI, C_GRAY, F14);
        s_ap_name[i] = add_line_label(r, C_TEXT, F14);
        lv_obj_set_width(s_ap_name[i], 1);
        lv_obj_set_flex_grow(s_ap_name[i], 1);
        s_ap_tag[i] = add_label(r, "OPEN", C_AMBER, F12);
        s_ap_ch[i] = add_label(r, "", C_MUTED, F12);
        add_label(r, LV_SYMBOL_RIGHT, C_GRAY, F12);
        lv_obj_set_hidden(r, true);
    }
}

static void build_tracker(lv_obj_t *scr)
{
    s_trk = add_page(scr);
    lv_obj_set_flex_align(s_trk, LV_FLEX_ALIGN_START, LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER);
    lv_obj_set_style_pad_row(s_trk, 4, 0);

    lv_obj_t *top = add_flex(s_trk, LV_FLEX_FLOW_ROW);
    lv_obj_set_width(top, LV_PCT(100));
    lv_obj_set_flex_align(top, LV_FLEX_ALIGN_START, LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER);
    lv_obj_set_style_pad_column(top, 6, 0);
    s_trk_name = add_line_label(top, C_TEXT, F20);
    lv_obj_set_width(s_trk_name, 1);
    lv_obj_set_flex_grow(s_trk_name, 1);
    s_mine_btn = lv_button_create(top);
    lv_obj_set_style_radius(s_mine_btn, 8, 0);
    lv_obj_set_style_pad_hor(s_mine_btn, 8, 0);
    lv_obj_set_style_pad_ver(s_mine_btn, 6, 0);
    lv_obj_set_style_shadow_width(s_mine_btn, 0, 0);
    lv_obj_set_style_border_width(s_mine_btn, 1, 0); /* off: an outlined button, like GhostESP's second button */
    lv_obj_set_style_border_color(s_mine_btn, lv_color_hex(C_LINE), 0);
    lv_obj_add_event_cb(s_mine_btn, on_mine, LV_EVENT_CLICKED, NULL);
    s_mine_lbl = add_label(s_mine_btn, "", C_TEXT, F12);
    s_trk_info = add_label(s_trk, "", C_MUTED, F12);

    lv_obj_t *gauge = add_box(s_trk);
    lv_obj_set_size(gauge, 104, 104);
    s_trk_arc = lv_arc_create(gauge);
    lv_obj_set_size(s_trk_arc, 104, 104);
    lv_arc_set_rotation(s_trk_arc, 135);
    lv_arc_set_bg_angles(s_trk_arc, 0, 270);
    lv_arc_set_range(s_trk_arc, -100, -30);
    lv_arc_set_value(s_trk_arc, -100);
    lv_obj_remove_style(s_trk_arc, NULL, LV_PART_KNOB);
    lv_obj_set_clickable(s_trk_arc, false);
    lv_obj_set_style_pad_all(s_trk_arc, 0, 0);
    lv_obj_set_style_bg_opa(s_trk_arc, LV_OPA_TRANSP, 0);
    lv_obj_set_style_arc_width(s_trk_arc, 9, LV_PART_MAIN);
    lv_obj_set_style_arc_color(s_trk_arc, lv_color_hex(C_LINE), LV_PART_MAIN);
    lv_obj_set_style_arc_width(s_trk_arc, 9, LV_PART_INDICATOR);
    lv_obj_set_style_arc_color(s_trk_arc, lv_color_hex(C_ACCENT), LV_PART_INDICATOR);
    s_trk_val = add_label(gauge, "--", C_TEXT, F28);
    lv_obj_align(s_trk_val, LV_ALIGN_CENTER, 0, -6);
    lv_obj_align(add_label(gauge, "dBm", C_MUTED, F12), LV_ALIGN_CENTER, 0, 18);

    s_trk_note = add_label(s_trk, "", C_MUTED, F12);
    s_trk_chart = add_chart(s_trk, TCHART_H, C_ACCENT, &s_tser);
    lv_chart_set_axis_range(s_trk_chart, LV_CHART_AXIS_PRIMARY_Y, -100, -30);
}

static void build_gps(lv_obj_t *p)
{
    lv_obj_set_flex_align(p, LV_FLEX_ALIGN_START, LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER);
    lv_obj_set_style_pad_row(p, 6, 0);
    s_map = lv_canvas_create(p);
    lv_canvas_set_buffer(s_map, s_map_buf, MAP_W, MAP_H, LV_COLOR_FORMAT_RGB565);
    lv_obj_align(add_label(s_map, "N", C_MUTED, F12), LV_ALIGN_TOP_MID, 0, 0);
    s_map_scale = add_label(s_map, "", C_MUTED, F12);
    lv_obj_align(s_map_scale, LV_ALIGN_BOTTOM_LEFT, 10 + GRID_PX, 0);
    draw_map(&s_view);
    s_gps_pill = add_pill(p);

    lv_obj_t *row = add_flex(p, LV_FLEX_FLOW_ROW);
    lv_obj_set_width(row, LV_PCT(100));
    lv_obj_set_style_pad_column(row, 8, 0);
    static const char *const title[2] = {"LATITUDE", "LONGITUDE"};
    for (int i = 0; i < 2; i++) {
        lv_obj_t *c = add_card(row);
        lv_obj_set_width(c, 1);
        lv_obj_set_flex_grow(c, 1);
        lv_obj_set_style_pad_row(c, 0, 0);
        lv_obj_t *t = add_label(c, title[i], C_MUTED, F12);
        lv_obj_set_style_text_letter_space(t, 1, 0);
        lv_obj_t *v = add_label(c, "--", C_TEXT, F14);
        if (i == 0) s_gps_lat = v;
        else s_gps_lon = v;
    }
    s_gps_info = add_label(p, "", C_MUTED, F12);
    lv_obj_set_width(s_gps_info, LV_PCT(100));
    lv_obj_set_style_text_align(s_gps_info, LV_TEXT_ALIGN_CENTER, 0);
}

static void build_radios(lv_obj_t *p)
{
    lv_obj_set_scrollable(p, true); /* only if a problem message makes it long */
    lv_obj_set_scroll_dir(p, LV_DIR_VER);
    lv_obj_set_clickable(p, true); /* or a drag finds no page to scroll */
    lv_obj_t *card = add_card(p);
    add_label(card, LV_SYMBOL_EYE_OPEN "  Every part here only listens", C_MUTED, F12);
    for (int i = 0; i < N_PARTS; i++) {
        lv_obj_t *r = add_flex(card, LV_FLEX_FLOW_ROW);
        lv_obj_set_size(r, LV_PCT(100), 26);
        lv_obj_set_flex_align(r, LV_FLEX_ALIGN_START, LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER);
        lv_obj_set_style_pad_column(r, 8, 0);
        s_part_icon[i] = add_label(r, PART_ICON[i], C_GRAY, F14);
        lv_obj_set_width(s_part_icon[i], 18);
        lv_obj_t *name = add_label(r, PART_NAME[i], C_TEXT, F14);
        lv_obj_set_flex_grow(name, 1);
        s_part_chip[i] = add_pill(r);
        s_part_detail[i] = add_label(card, "", C_RED, F12);
        lv_obj_set_width(s_part_detail[i], LV_PCT(100));
        lv_obj_set_hidden(s_part_detail[i], true);
    }
}

/* NFC Read: the last card tapped on the reader (its ID only). */
static void build_nfc(lv_obj_t *p)
{
    lv_obj_t *nfc = add_card(p);
    add_label(nfc, LV_SYMBOL_SD_CARD "  Last card", C_MUTED, F12);
    s_card = add_label(nfc, "", C_TEXT, F14);
    lv_obj_set_width(s_card, LV_PCT(100));
}

/* Listen pages: one chart of the last sweep, axis labels, the peak, and a
 * reminder that the radio only listens. Index 0 = 2.4 GHz, 1 = Sub-GHz. */
static lv_obj_t *s_lis_chart[2], *s_lis_peak[2];
static lv_chart_series_t *s_lis_ser[2];

static void build_listen(lv_obj_t *p, int band)
{
    const bool b24 = band == WIDS_BAND_24;
    const int k = band - 1;
    lv_obj_t *card = add_card(p);
    s_lis_peak[k] = add_label(card, "Starting the radio...", C_TEXT, F14);
    s_lis_chart[k] = add_chart(card, 110, b24 ? C_ACCENT : C_BRAND, &s_lis_ser[k]);
    lv_chart_set_point_count(s_lis_chart[k], b24 ? WIDS_NRF_CHANNELS : WIDS_SUB_STEPS);
    lv_chart_set_update_mode(s_lis_chart[k], LV_CHART_UPDATE_MODE_CIRCULAR);
    lv_chart_set_axis_range(s_lis_chart[k], LV_CHART_AXIS_PRIMARY_Y, b24 ? 0 : -110, b24 ? 100 : -40);
    lv_obj_set_style_line_width(s_lis_chart[k], 1, LV_PART_ITEMS);
    lv_obj_t *axis = add_flex(card, LV_FLEX_FLOW_ROW);
    lv_obj_set_width(axis, LV_PCT(100));
    lv_obj_set_flex_align(axis, LV_FLEX_ALIGN_SPACE_BETWEEN, LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER);
    static const char *const AXIS[2][3] = {{"2400", "2462", "2525 MHz"}, {"430", "435", "440 MHz"}};
    for (int i = 0; i < 3; i++) add_label(axis, AXIS[k][i], C_MUTED, F12);
    lv_obj_t *note = add_label(card,
                               b24 ? "Wi-Fi channels 1, 6, 11 sit at 2412, 2437 and 2462 MHz."
                                   : "Remotes, doorbells and sensors often use 433.9 MHz.",
                               C_MUTED, F12);
    lv_obj_set_width(note, LV_PCT(100));
    lv_obj_t *eye = add_label(card, b24 ? LV_SYMBOL_EYE_OPEN "  Listening only, over -64 dBm"
                                        : LV_SYMBOL_EYE_OPEN "  Listening only, 430-440 MHz",
                              C_MUTED, F12);
    lv_obj_set_width(eye, LV_PCT(100));
}

/* The open listen page: draw the newest sweep and name its peak. */
static void show_listen(const ui_model_t *m)
{
    static uint32_t shown[2];
    if (s_tab != TAB_24 && s_tab != TAB_SUB) return;
    const int k = s_tab == TAB_24 ? 0 : 1;
    if (m->lis_seq[k] == shown[k]) return;
    shown[k] = m->lis_seq[k];
    const int n = k == 0 ? WIDS_NRF_CHANNELS : WIDS_SUB_STEPS;
    int32_t v[WIDS_NRF_CHANNELS];
    int best = 0;
    for (int i = 0; i < n; i++) {
        v[i] = m->lis[k][i];
        if (m->lis[k][i] > m->lis[k][best]) best = i;
    }
    lv_chart_set_series_values(s_lis_chart[k], s_lis_ser[k], v, (size_t)n);
    lv_chart_refresh(s_lis_chart[k]);
    char buf[48];
    if (k == 0) snprintf(buf, sizeof buf, "Busiest: %d MHz (%d%%)", 2400 + best, m->lis[0][best]);
    else snprintf(buf, sizeof buf, "Peak: %d.%d MHz, %d dBm", 430 + best / 10, best % 10, m->lis[1][best]);
    set_text(s_lis_peak[k], buf);
}

/* ------------------------------------------------------------ Bluetooth and Zigbee */

static lv_obj_t *s_bt_dev, *s_bt_spam, *s_bt_gps, *s_bt_none;
static lv_obj_t *s_bt_row[N_BT_ROWS]; /* one label per row: few objects, as screen memory is tight */

static void build_bt(lv_obj_t *p)
{
    lv_obj_t *card = add_card(p);
    s_bt_dev = add_line_label(card, C_TEXT, F14);
    set_text(s_bt_dev, "Starting Bluetooth...");
    s_bt_spam = add_line_label(card, C_MUTED, F12);
    s_bt_gps = add_line_label(card, C_MUTED, F12);
    lv_obj_t *eye = add_label(card, LV_SYMBOL_EYE_OPEN "  Listening only, nothing is sent", C_MUTED, F12);
    lv_obj_set_width(eye, LV_PCT(100));

    lv_obj_t *list = add_card(p);
    add_label(list, "Trackers near you", C_MUTED, F12);
    s_bt_none = add_label(list, "None heard", C_TEXT, F14);
    for (int i = 0; i < N_BT_ROWS; i++) {
        s_bt_row[i] = add_line_label(list, C_TEXT, F12);
        lv_obj_set_hidden(s_bt_row[i], true);
    }
}

/* Counts and kinds only: the watcher never hands addresses to the screen. */
static void show_bt(const ui_model_t *m)
{
    if (s_tab != TAB_BT || !m->ble_seen) return;
    const wids_ble_summary_t *b = &m->ble;
    char buf[64];
    snprintf(buf, sizeof buf, "Devices nearby: %u", b->devices);
    set_text(s_bt_dev, buf);
    wids_ble_cfg_t cfg; /* the watcher runs with the defaults */
    wids_ble_cfg_default(&cfg);
    if (b->spam_addrs == 0) snprintf(buf, sizeof buf, "Pop-up spam: none");
    else snprintf(buf, sizeof buf, "Pop-ups: %u devices in 10 s", b->spam_addrs);
    set_text(s_bt_spam, buf);
    set_fg(s_bt_spam, b->spam_addrs >= cfg.spam_addrs ? C_RED : C_MUTED);
    set_text(s_bt_gps, b->has_fix ? "Following check: on (GPS fix)" : "Following check: needs GPS fix");
    set_fg(s_bt_gps, b->has_fix ? C_MUTED : C_AMBER);

    /* Trackers that say they are away from their owner first. */
    static const wids_ble_kind_t ORDER[] = {WIDS_BLE_APPLE_AWAY, WIDS_BLE_GOOGLE_AWAY, WIDS_BLE_SAMSUNG_TAG,
                                            WIDS_BLE_GOOGLE_TAG, WIDS_BLE_TILE};
    int row = 0;
    for (size_t i = 0; i < sizeof ORDER / sizeof ORDER[0] && row < N_BT_ROWS; i++) {
        const wids_ble_kind_t k = ORDER[i];
        if (b->now[k] == 0) continue;
        snprintf(buf, sizeof buf, "%s  x%u, %u min", wids_ble_kind_name(k), b->now[k], b->minutes[k]);
        set_text(s_bt_row[row], buf);
        set_fg(s_bt_row[row], WIDS_BLE_IS_AWAY(k) ? C_AMBER : C_TEXT);
        row++;
    }
    for (int i = 0; i < N_BT_ROWS; i++) set_shown(s_bt_row[i], i < row);
    set_shown(s_bt_none, row == 0);
}

/* Zigbee/Thread: the radio runs only after Listen is pressed, and stops on
 * Stop or when the page is left, because while it runs Wi-Fi hears nothing. */
static lv_obj_t *s_zb_head, *s_zb_btn, *s_zb_btn_lbl, *s_zb_strip, *s_zb_now, *s_zb_note;
static lv_obj_t *s_zb_list;          /* the networks, drawn (see zb_list_draw) */
static uint8_t s_zb_order[WIDS_ZB_NETS]; /* active networks, busiest first */
static int s_zb_rows;
static uint32_t s_zb_seq_at_press; /* no update since then: still starting */
static bool s_zb_failed;           /* the radio refused to start (see the log) */

#define ZB_DOT_H 8  /* row of "messages heard" dots above the bars */
#define ZB_BAR_H 44 /* noise bars */
#define ZB_BAND_H 15

/* Noise colours. Provisional: checked against the "noise" range in the log. */
static uint32_t zb_noise_color(int8_t dbm)
{
    return dbm > -70 ? C_RED : dbm > -85 ? C_AMBER : C_GREEN;
}

/* One drawn strip instead of ~50 objects: noise bar per channel, a dot where
 * messages were heard, an outline on the channel being listened to, and the
 * Wi-Fi channels each group of four overlaps (Zigbee 11-14 = Wi-Fi 1, 16-19
 * = Wi-Fi 6, 21-24 = Wi-Fi 11; 15, 20, 25 and 26 sit between them). */
static void zb_strip_draw(lv_event_t *e)
{
    lv_layer_t *layer = lv_event_get_layer(e);
    lv_area_t a;
    lv_obj_get_coords(lv_event_get_target_obj(e), &a);
    const wids_zb_t *z = &s_view.zb;
    const int32_t col = lv_area_get_width(&a) / WIDS_ZB_CHANNELS;
    const int32_t x0 = a.x1 + (lv_area_get_width(&a) - col * WIDS_ZB_CHANNELS) / 2;
    const int32_t base = a.y1 + ZB_DOT_H + ZB_BAR_H; /* just below the bars */
    lv_draw_rect_dsc_t r;
    for (int i = 0; i < WIDS_ZB_CHANNELS; i++) {
        const int8_t dbm = z->noise[i];
        int32_t h = 2;
        uint32_t c = C_LINE;
        if (dbm > -128) {
            const int32_t v = dbm < -100 ? -100 : dbm > -40 ? -40 : dbm;
            h = 4 + (v + 100) * (ZB_BAR_H - 4) / 60;
            c = zb_noise_color(dbm);
        }
        lv_draw_rect_dsc_init(&r);
        r.bg_color = lv_color_hex(c);
        r.radius = 2;
        const lv_area_t bar = {x0 + i * col + 1, base - h, x0 + (i + 1) * col - 2, base - 1};
        lv_draw_rect(layer, &r, &bar);
        if (z->frames[i]) {
            lv_draw_rect_dsc_init(&r);
            r.bg_color = lv_color_hex(C_ACCENT);
            r.radius = LV_RADIUS_CIRCLE;
            const int32_t cx = x0 + i * col + col / 2;
            const lv_area_t dot = {cx - 2, a.y1 + 1, cx + 2, a.y1 + 5};
            lv_draw_rect(layer, &r, &dot);
        }
    }
    const int ch = s_view.zb_ch - WIDS_ZB_CH_FIRST;
    if (s_zb_listen && ch >= 0 && ch < WIDS_ZB_CHANNELS) {
        lv_draw_rect_dsc_init(&r);
        r.bg_opa = LV_OPA_TRANSP;
        r.border_color = lv_color_hex(C_TEXT);
        r.border_width = 1;
        r.radius = 2;
        const lv_area_t now = {x0 + ch * col, a.y1 + ZB_DOT_H, x0 + (ch + 1) * col - 1, base};
        lv_draw_rect(layer, &r, &now);
    }
    static const struct {
        uint8_t first;
        const char *name;
    } BAND[3] = {{0, "Wi-Fi 1"}, {5, "Wi-Fi 6"}, {10, "Wi-Fi 11"}};
    for (int i = 0; i < 3; i++) {
        const lv_area_t band = {x0 + BAND[i].first * col, base + 3, x0 + (BAND[i].first + 4) * col - 2,
                                base + 3 + ZB_BAND_H - 1};
        lv_draw_rect_dsc_init(&r);
        r.bg_color = lv_color_hex(C_CHAN);
        r.radius = 3;
        lv_draw_rect(layer, &r, &band);
        lv_draw_label_dsc_t t;
        lv_draw_label_dsc_init(&t);
        t.text = BAND[i].name;
        t.font = F12;
        t.color = lv_color_hex(C_MUTED);
        t.align = LV_TEXT_ALIGN_CENTER;
        lv_draw_label(layer, &t, &band);
    }
}

static void on_zb_btn(lv_event_t *e)
{
    (void)e;
    s_zb_listen = !s_zb_listen;
    ESP_LOGI(TAG, "Zigbee page: %s tapped", s_zb_listen ? "Listen" : "Stop");
    s_zb_failed = false;
    s_zb_seq_at_press = s_view.zb_seq;
    wids_zb_listen(s_zb_listen);
    show_zb(&s_view);
}

#define ZB_ROW_H 22     /* one network in the list */
#define ZB_ACTIVE_S 600 /* a network not heard for 10 min drops off the list */
static void zb_list_draw(lv_event_t *e);

static void build_zb(lv_obj_t *p)
{
    lv_obj_set_scrollable(p, true); /* the list grows with every network heard */
    lv_obj_set_scroll_dir(p, LV_DIR_VER);
    lv_obj_set_clickable(p, true); /* or a drag finds no page to scroll */
    lv_obj_t *card = add_card(p);
    lv_obj_t *top = add_flex(card, LV_FLEX_FLOW_ROW);
    lv_obj_set_width(top, LV_PCT(100));
    lv_obj_set_flex_align(top, LV_FLEX_ALIGN_START, LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER);
    lv_obj_set_style_pad_column(top, 6, 0);
    s_zb_head = add_line_label(top, C_TEXT, F14);
    lv_obj_set_width(s_zb_head, 1); /* whatever the button leaves */
    lv_obj_set_flex_grow(s_zb_head, 1);
    s_zb_btn = lv_button_create(top);
    lv_obj_set_style_radius(s_zb_btn, 8, 0);
    lv_obj_set_style_pad_hor(s_zb_btn, 8, 0);
    lv_obj_set_style_pad_ver(s_zb_btn, 6, 0);
    lv_obj_set_style_shadow_width(s_zb_btn, 0, 0);
    lv_obj_add_event_cb(s_zb_btn, on_zb_btn, LV_EVENT_CLICKED, NULL);
    s_zb_btn_lbl = add_label(s_zb_btn, "", C_BG, F12);
    s_zb_note = add_line_label(card, C_MUTED, F12); /* up here, so it never scrolls away */

    s_zb_strip = add_box(card);
    lv_obj_set_size(s_zb_strip, LV_PCT(100), ZB_DOT_H + ZB_BAR_H + 3 + ZB_BAND_H);
    lv_obj_add_event_cb(s_zb_strip, zb_strip_draw, LV_EVENT_DRAW_MAIN, NULL);
    lv_obj_t *axis = add_flex(card, LV_FLEX_FLOW_ROW);
    lv_obj_set_width(axis, LV_PCT(100));
    lv_obj_set_flex_align(axis, LV_FLEX_ALIGN_SPACE_BETWEEN, LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER);
    add_label(axis, "ch 11", C_MUTED, F12);
    s_zb_now = add_label(axis, "", C_TEXT, F12);
    add_label(axis, "26", C_MUTED, F12);
    add_label(card, "Bar = noise, dot = messages", C_MUTED, F12);

    lv_obj_t *list = add_card(p);
    lv_obj_set_style_pad_row(list, 3, 0);
    add_label(list, "Networks heard", C_MUTED, F12);
    s_zb_list = add_box(list);
    lv_obj_set_size(s_zb_list, LV_PCT(100), ZB_ROW_H);
    lv_obj_add_event_cb(s_zb_list, zb_list_draw, LV_EVENT_DRAW_MAIN, NULL);
}

static const char *zb_tech_name(uint8_t t)
{
    return t == WIDS_ZB_ZIGBEE ? "Zigbee" : t == WIDS_ZB_THREAD ? "Thread" : "Other";
}

static uint32_t zb_tech_color(uint8_t t)
{
    return t == WIDS_ZB_ZIGBEE ? C_ACCENT : t == WIDS_ZB_THREAD ? C_GREEN : C_GRAY;
}

/* Drawn, not built from labels: 16 rows of objects would not fit in the
 * screen memory. Each row: a tag pill, then channel, strength and count. */
static void zb_list_draw(lv_event_t *e)
{
    lv_layer_t *layer = lv_event_get_layer(e);
    lv_area_t a;
    lv_obj_get_coords(lv_event_get_target_obj(e), &a);
    const int32_t lh = lv_font_get_line_height(F12);
    const int32_t pad = (ZB_ROW_H - lh - 4) / 2;
    lv_draw_label_dsc_t t;
    if (!s_zb_rows) {
        lv_draw_label_dsc_init(&t);
        t.text = s_zb_listen ? "None heard yet" : "None heard";
        t.font = F12;
        t.color = lv_color_hex(C_MUTED);
        const lv_area_t row = {a.x1, a.y1 + pad + 2, a.x2, a.y1 + pad + 1 + lh};
        lv_draw_label(layer, &t, &row);
        return;
    }
    for (int i = 0; i < s_zb_rows; i++) {
        const wids_zb_net_t *net = &s_view.zb.nets[s_zb_order[i]];
        const char *name = zb_tech_name(net->tech);
        const uint32_t c = zb_tech_color(net->tech);
        lv_point_t sz;
        lv_text_get_size(&sz, name, F12, 0, 0, LV_COORD_MAX, LV_TEXT_FLAG_NONE);
        const int32_t y = a.y1 + i * ZB_ROW_H + pad;
        const lv_area_t pill = {a.x1, y, a.x1 + sz.x + 9, y + lh + 3};
        lv_draw_rect_dsc_t r;
        lv_draw_rect_dsc_init(&r);
        r.bg_color = lv_color_hex(c);
        r.bg_opa = LV_OPA_20;
        r.radius = LV_RADIUS_CIRCLE;
        lv_draw_rect(layer, &r, &pill);
        lv_draw_label_dsc_init(&t);
        t.text = name;
        t.font = F12;
        t.color = lv_color_hex(c);
        t.align = LV_TEXT_ALIGN_CENTER;
        const lv_area_t tag = {pill.x1, y + 2, pill.x2, y + 1 + lh};
        lv_draw_label(layer, &t, &tag);
        char buf[48];
        snprintf(buf, sizeof buf, "ch %u, %d dBm, %" PRIu32 " msgs", net->channel, net->rssi, net->frames);
        lv_draw_label_dsc_init(&t);
        t.text = buf;
        t.text_local = 1; /* buf is gone by the time the row is drawn */
        t.font = F12;
        t.color = lv_color_hex(C_TEXT);
        const lv_area_t info = {pill.x2 + 6, y + 2, a.x2, y + 1 + lh};
        lv_draw_label(layer, &t, &info);
    }
}

static void show_zb(const ui_model_t *m)
{
    static uint32_t shown = UINT32_MAX;
    static bool shown_listen, shown_failed;
    if (s_tab != TAB_ZB) return;
#if !CONFIG_WIDS_UI_SNAPSHOT /* there the radio stays off */
    if (s_zb_listen && !wids_zb_listening()) { /* the radio refused to start */
        s_zb_listen = false;
        s_zb_failed = true;
    }
#endif
    if (m->zb_seq == shown && s_zb_listen == shown_listen && s_zb_failed == shown_failed) return;
    shown = m->zb_seq;
    shown_listen = s_zb_listen;
    shown_failed = s_zb_failed;
    const wids_zb_t *z = &m->zb;

    set_text(s_zb_btn_lbl, s_zb_listen ? "Stop" : "Listen");
    set_bg(s_zb_btn, s_zb_listen ? C_AMBER : C_ACCENT);

    /* Active networks: heard within ZB_ACTIVE_S of the newest message (the
     * list also starts empty at every Listen). Busiest first. */
    const int n_all = z->n_nets < WIDS_ZB_NETS ? z->n_nets : WIDS_ZB_NETS;
    uint32_t newest = 0;
    for (int i = 0; i < n_all; i++) newest = LV_MAX(newest, z->nets[i].last_s);
    int nn = 0;
    for (int i = 0; i < n_all; i++) {
        if (newest - z->nets[i].last_s > ZB_ACTIVE_S) continue;
        int j = nn++; /* insertion sort */
        while (j > 0 && z->nets[s_zb_order[j - 1]].frames < z->nets[i].frames) {
            s_zb_order[j] = s_zb_order[j - 1];
            j--;
        }
        s_zb_order[j] = (uint8_t)i;
    }
    s_zb_rows = nn;
    int known = 0, busy = 0, noisy = 0;
    for (int i = 0; i < WIDS_ZB_CHANNELS; i++) {
        if (z->noise[i] == -128) continue;
        known++;
        if (zb_noise_color(z->noise[i]) == C_RED) noisy++;
        else if (zb_noise_color(z->noise[i]) == C_AMBER) busy++;
    }
    const char *air = noisy >= 4 ? "noisy" : noisy + busy >= 8 ? "busy" : "quiet";

    char buf[48];
    const bool starting = s_zb_listen && m->zb_seq == s_zb_seq_at_press;
    if (s_zb_failed) snprintf(buf, sizeof buf, "Radio did not start");
    else if (starting) snprintf(buf, sizeof buf, "Starting the radio...");
    else if (!m->zb_seq) snprintf(buf, sizeof buf, "Press Listen to scan");
    else if (nn) snprintf(buf, sizeof buf, "%d network%s, %s", nn, nn == 1 ? "" : "s", air);
    else if (known) snprintf(buf, sizeof buf, "No networks, %s", air);
    else snprintf(buf, sizeof buf, s_zb_listen ? "No networks yet" : "No networks heard");
    set_text(s_zb_head, buf);
    set_fg(s_zb_head, s_zb_failed ? C_RED : C_TEXT);

    if (s_zb_listen && !starting) snprintf(buf, sizeof buf, "now: ch %u", m->zb_ch);
    else buf[0] = '\0';
    set_text(s_zb_now, buf);

    static int list_rows = 1;
    if (LV_MAX(nn, 1) != list_rows) {
        list_rows = LV_MAX(nn, 1);
        lv_obj_set_height(s_zb_list, ZB_ROW_H * list_rows);
    }
    lv_obj_invalidate(s_zb_list);
    set_text(s_zb_note, s_zb_listen ? "Wi-Fi watching is paused" : "Listen pauses Wi-Fi watching");
    set_fg(s_zb_note, s_zb_listen ? C_AMBER : C_MUTED);
    lv_obj_invalidate(s_zb_strip);
}

/* Home: Netra and what it sees, then one tile per mode. Planned modes are
 * shown greyed out and do nothing when tapped. */
/* ------------------------------------------------------------ infrared */

#define IR_BTN_H 30
#define IR_SLOT_W ((SCR_W - 16 - 16 - 6) / 2) /* two slots per row */
#define IR_GAP 6
static lv_obj_t *s_ir_learn_lbl, *s_ir_note, *s_ir_grid;
static lv_style_t s_ir_btn; /* shared by both buttons: one style, not one per button */
static char s_ir_drawn[WIDS_IR_SLOTS][12]; /* slot names as last drawn */
static int s_ir_pressed = -1;              /* slot under a finger */

static void on_ir_learn(lv_event_t *e)
{
    (void)e;
    if (s_view.ir.busy) return;
    ESP_LOGI(TAG, "Infrared page: Learn tapped");
    wids_ir_learn();
}

/* The six slots are drawn, not built from buttons: six buttons with labels
 * took about 4 KB of screen memory. Which slot a finger is on comes from
 * where it touched. */
static int ir_slot_at(void)
{
    lv_point_t pt;
    lv_area_t a;
    lv_indev_get_point(lv_indev_active(), &pt);
    lv_obj_get_coords(s_ir_grid, &a);
    const int col = LV_CLAMP(0, (pt.x - a.x1) / (IR_SLOT_W + IR_GAP), 1);
    const int row = LV_CLAMP(0, (pt.y - a.y1) / (IR_BTN_H + IR_GAP), WIDS_IR_SLOTS / 2 - 1);
    return row * 2 + col;
}

/* Tap sends, hold clears. A tap is SHORT_CLICKED, so letting go after a hold
 * does not also send. */
static void on_ir_slot(lv_event_t *e)
{
    const lv_event_code_t code = lv_event_get_code(e);
    if (code == LV_EVENT_PRESSED || code == LV_EVENT_RELEASED || code == LV_EVENT_PRESS_LOST) {
        s_ir_pressed = code == LV_EVENT_PRESSED ? ir_slot_at() : -1;
        lv_obj_invalidate(s_ir_grid);
        return;
    }
    if (code != LV_EVENT_SHORT_CLICKED && code != LV_EVENT_LONG_PRESSED) return;
    const int i = ir_slot_at();
    if (s_view.ir.busy || !s_view.ir.slot[i][0]) return;
    const bool hold = code == LV_EVENT_LONG_PRESSED;
    ESP_LOGI(TAG, "Infrared page: slot %d %s", i + 1, hold ? "held" : "tapped");
    if (hold) wids_ir_clear(i);
    else wids_ir_send(i);
}

static void on_ir_tv(lv_event_t *e)
{
    (void)e;
    if (s_view.ir.busy) return;
    ESP_LOGI(TAG, "Infrared page: TV off tapped");
    wids_ir_tv_off();
}

static void ir_grid_draw(lv_event_t *e)
{
    lv_layer_t *layer = lv_event_get_layer(e);
    lv_area_t a;
    lv_obj_get_coords(lv_event_get_target_obj(e), &a);
    for (int i = 0; i < WIDS_IR_SLOTS; i++) {
        const bool full = s_ir_drawn[i][0] != 0;
        const lv_area_t r = {a.x1 + (i % 2) * (IR_SLOT_W + IR_GAP), a.y1 + (i / 2) * (IR_BTN_H + IR_GAP),
                             a.x1 + (i % 2) * (IR_SLOT_W + IR_GAP) + IR_SLOT_W - 1,
                             a.y1 + (i / 2) * (IR_BTN_H + IR_GAP) + IR_BTN_H - 1};
        lv_draw_rect_dsc_t d;
        lv_draw_rect_dsc_init(&d);
        d.radius = 8;
        d.bg_color = lv_color_hex(i == s_ir_pressed && full ? C_PRESS : full ? C_RAISED : C_BG);
        d.border_color = lv_color_hex(C_LINE);
        d.border_width = 1;
        lv_draw_rect(layer, &d, &r);
        char t[20];
        snprintf(t, sizeof t, "%d  %.11s", i + 1, full ? s_ir_drawn[i] : "empty");
        lv_draw_label_dsc_t l;
        lv_draw_label_dsc_init(&l);
        l.text = t;
        l.text_local = 1; /* t is gone once this returns */
        l.font = F12;
        l.color = lv_color_hex(full ? C_TEXT : C_GRAY);
        l.align = LV_TEXT_ALIGN_CENTER;
        const int32_t pad = (IR_BTN_H - lv_font_get_line_height(F12)) / 2;
        const lv_area_t ta = {r.x1, r.y1 + pad, r.x2, r.y2};
        lv_draw_label(layer, &l, &ta);
    }
}

/* A filled button with dark text, like Listen on the Zigbee page. */
static lv_obj_t *add_button(lv_obj_t *parent, lv_event_cb_t cb, lv_event_code_t code, void *user, lv_obj_t **lbl)
{
    lv_obj_t *b = lv_button_create(parent);
    lv_obj_add_style(b, &s_ir_btn, 0);
    lv_obj_add_event_cb(b, cb, code, user);
    *lbl = lv_label_create(b); /* colour and font come from the button's style */
    lv_label_set_text(*lbl, "");
    lv_obj_center(*lbl);
    return b;
}

static lv_obj_t *add_title_row(lv_obj_t *card, const char *title)
{
    lv_obj_t *row = add_flex(card, LV_FLEX_FLOW_ROW);
    lv_obj_set_width(row, LV_PCT(100));
    lv_obj_set_flex_align(row, LV_FLEX_ALIGN_SPACE_BETWEEN, LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER);
    add_label(row, title, C_TEXT, F14);
    return row;
}

static void build_ir(lv_obj_t *p)
{
    lv_obj_set_scrollable(p, true); /* three cards: a little more than one screen */
    lv_obj_set_scroll_dir(p, LV_DIR_VER);
    lv_obj_set_clickable(p, true); /* or a drag finds no page to scroll */
    lv_style_init(&s_ir_btn);
    lv_style_set_height(&s_ir_btn, IR_BTN_H);
    lv_style_set_radius(&s_ir_btn, 8);
    lv_style_set_pad_hor(&s_ir_btn, 8);
    lv_style_set_pad_ver(&s_ir_btn, 0);
    lv_style_set_shadow_width(&s_ir_btn, 0);
    lv_style_set_text_color(&s_ir_btn, lv_color_hex(C_BG));
    lv_style_set_text_font(&s_ir_btn, F12);

    lv_obj_t *card = add_card(p);
    add_button(add_title_row(card, "Learn a code"), on_ir_learn, LV_EVENT_CLICKED, NULL, &s_ir_learn_lbl);
    s_ir_note = add_label(card, "", C_MUTED, F12);
    lv_obj_set_width(s_ir_note, LV_PCT(100)); /* wraps */

    card = add_card(p);
    add_label(card, "My codes: tap to send, hold to clear", C_MUTED, F12);
    s_ir_grid = add_box(card);
    lv_obj_set_size(s_ir_grid, LV_PCT(100), WIDS_IR_SLOTS / 2 * (IR_BTN_H + IR_GAP) - IR_GAP);
    lv_obj_set_clickable(s_ir_grid, true);
    lv_obj_add_event_cb(s_ir_grid, ir_grid_draw, LV_EVENT_DRAW_MAIN, NULL);
    lv_obj_add_event_cb(s_ir_grid, on_ir_slot, LV_EVENT_ALL, NULL); /* press, tap, hold, release */

    card = add_card(p);
    lv_obj_t *lbl;
    add_button(add_title_row(card, "TV off"), on_ir_tv, LV_EVENT_CLICKED, NULL, &lbl);
    lv_label_set_text(lbl, "Send");
    char brands[96] = "Power code for ";
    for (int i = 0; i < WIDS_IR_TV_OFF_N; i++) {
        strncat(brands, WIDS_IR_TV_BRAND[i], sizeof brands - strlen(brands) - 1);
        strncat(brands, i < WIDS_IR_TV_OFF_N - 2 ? ", " : i == WIDS_IR_TV_OFF_N - 2 ? " and " : ".",
                sizeof brands - strlen(brands) - 1);
    }
    lv_obj_t *l = add_label(card, brands, C_MUTED, F12);
    lv_obj_set_width(l, LV_PCT(100));
    l = add_label(card, "Power is on/off on most sets: a TV that is off turns on.", C_MUTED, F12);
    lv_obj_set_width(l, LV_PCT(100));
}

static void show_ir(const ui_model_t *m)
{
    if (s_tab != TAB_IR) return;
    const wids_ir_status_t *s = &m->ir;
    set_text(s_ir_learn_lbl, s->busy == 1 ? "Waiting..." : "Learn");
    set_text(s_ir_note, s->note[0] ? s->note : "Infrared is switched off in this build");
    if (memcmp(s_ir_drawn, s->slot, sizeof s_ir_drawn) != 0) { /* redraw only on a change */
        memcpy(s_ir_drawn, s->slot, sizeof s_ir_drawn);
        lv_obj_invalidate(s_ir_grid);
    }
}

static int tile_at(void)
{
    lv_point_t pt;
    lv_area_t a;
    lv_indev_get_point(lv_indev_active(), &pt);
    lv_obj_get_coords(s_home_grid, &a);
    const int col = LV_CLAMP(0, (pt.x - a.x1) / (TILE_W + TILE_GAP), 1);
    const int row = (pt.y - a.y1) / (TILE_H + TILE_ROW_GAP);
    const int i = row * 2 + col;
    return row >= 0 && i < N_TILES ? i : -1;
}

static void on_home_grid(lv_event_t *e)
{
    const lv_event_code_t code = lv_event_get_code(e);
    if (code == LV_EVENT_PRESSED || code == LV_EVENT_RELEASED || code == LV_EVENT_PRESS_LOST) {
        s_tile_pressed = code == LV_EVENT_PRESSED ? tile_at() : -1;
        lv_obj_invalidate(s_home_grid);
        return;
    }
    if (code != LV_EVENT_CLICKED) return;
    const int i = tile_at();
    if (i >= 0) show_tab(TILE[i].tab);
}

/* Each tile: outlined card, a two-letter icon tile, the mode's name and one
 * line of what it sees (GhostESP's card menu, sized for this screen). */
static void home_grid_draw(lv_event_t *e)
{
    lv_layer_t *layer = lv_event_get_layer(e);
    lv_area_t a;
    lv_obj_get_coords(lv_event_get_target_obj(e), &a);
    const int32_t lh = lv_font_get_line_height(F12);
    for (int i = 0; i < N_TILES; i++) {
        const int32_t x = a.x1 + (i % 2) * (TILE_W + TILE_GAP), y = a.y1 + (i / 2) * (TILE_H + TILE_ROW_GAP);
        const lv_area_t r = {x, y, x + TILE_W - 1, y + TILE_H - 1};
        lv_draw_rect_dsc_t d;
        lv_draw_rect_dsc_init(&d);
        d.radius = 10;
        d.bg_color = lv_color_hex(i == s_tile_pressed ? C_PRESS : C_CARD);
        d.border_color = lv_color_hex(C_LINE);
        d.border_width = 1;
        lv_draw_rect(layer, &d, &r);
        const int32_t iy = y + (TILE_H - TILE_ICON_H) / 2;
        const lv_area_t ic = {x + 5, iy, x + 5 + TILE_ICON_W - 1, iy + TILE_ICON_H - 1};
        d.radius = 6;
        d.bg_color = lv_color_hex(C_CHAN);
        d.border_width = 0;
        lv_draw_rect(layer, &d, &ic);
        lv_draw_label_dsc_t l;
        lv_draw_label_dsc_init(&l);
        l.font = F12;
        l.flag = LV_TEXT_FLAG_EXPAND; /* one line, never wrapped */
        l.text = TILE[i].code;
        l.color = lv_color_hex(C_TEXT);
        l.align = LV_TEXT_ALIGN_CENTER;
        const lv_area_t ca = {ic.x1, ic.y1 + (TILE_ICON_H - lh) / 2, ic.x2, ic.y1 + (TILE_ICON_H - lh) / 2 + lh};
        lv_draw_label(layer, &l, &ca);
        l.align = LV_TEXT_ALIGN_LEFT;
        l.text = TILE[i].name;
        const lv_area_t na = {x + TILE_TEXT_X, y + 1, r.x2 - 3, y + 1 + lh};
        lv_draw_label(layer, &l, &na);
        l.text = s_tile_sub[i][0] ? s_tile_sub[i] : TILE[i].nick;
        l.color = lv_color_hex(C_GRAY);
        const lv_area_t sa = {x + TILE_TEXT_X, y + 1 + lh, r.x2 - 3, y + 1 + 2 * lh};
        lv_draw_label(layer, &l, &sa);
    }
}

static void build_home(lv_obj_t *p)
{
    lv_obj_set_style_pad_hor(p, HOME_PAD, 0);
    lv_obj_set_style_pad_top(p, HOME_PAD, 0);
    lv_obj_set_style_pad_bottom(p, 4, 0);
    lv_obj_set_style_pad_row(p, 6, 0);
    lv_obj_t *top = add_card(p);
    lv_obj_set_style_pad_all(top, 4, 0); /* Netra fills the card's height */
    lv_obj_set_flex_flow(top, LV_FLEX_FLOW_ROW);
    lv_obj_set_flex_align(top, LV_FLEX_ALIGN_START, LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER);
    lv_obj_set_style_pad_column(top, 10, 0);
    s_netra = lv_image_create(top);
    lv_image_set_src(s_netra, &netra_mood[NETRA_CALM]);
    lv_obj_t *words = add_flex(top, LV_FLEX_FLOW_COLUMN);
    lv_obj_set_width(words, 1); /* whatever Netra leaves */
    lv_obj_set_flex_grow(words, 1);
    s_home_mood = add_line_label(words, C_TEXT, F14);
    s_home_info = add_label(words, "", C_MUTED, F12);

    s_home_grid = add_box(p);
    lv_obj_set_size(s_home_grid, LV_PCT(100), (N_TILES + 1) / 2 * (TILE_H + TILE_ROW_GAP) - TILE_ROW_GAP);
    lv_obj_set_clickable(s_home_grid, true);
    lv_obj_add_event_cb(s_home_grid, home_grid_draw, LV_EVENT_DRAW_MAIN, NULL);
    lv_obj_add_event_cb(s_home_grid, on_home_grid, LV_EVENT_ALL, NULL); /* press, tap, release */
}

static void build_bar(lv_obj_t *scr)
{
    s_bar = add_box(scr);
    lv_obj_set_size(s_bar, SCR_W, BAR_H);
    lv_obj_set_style_bg_opa(s_bar, LV_OPA_COVER, 0);
    lv_obj_set_style_bg_color(s_bar, lv_color_hex(C_BG), 0);
    lv_obj_set_style_border_side(s_bar, LV_BORDER_SIDE_BOTTOM, 0);
    lv_obj_set_style_border_width(s_bar, 1, 0);
    lv_obj_set_style_border_color(s_bar, lv_color_hex(C_LINE), 0);
    s_bar_pill = add_flex(s_bar, LV_FLEX_FLOW_ROW); /* the state as a chip */
    lv_obj_set_flex_align(s_bar_pill, LV_FLEX_ALIGN_START, LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER);
    lv_obj_set_style_radius(s_bar_pill, LV_RADIUS_CIRCLE, 0);
    lv_obj_set_style_border_width(s_bar_pill, 1, 0);
    lv_obj_set_style_border_color(s_bar_pill, lv_color_hex(C_LINE), 0);
    lv_obj_set_style_bg_color(s_bar_pill, lv_color_hex(C_GREEN), 0);
    lv_obj_set_style_bg_opa(s_bar_pill, LV_OPA_10, 0);
    lv_obj_set_style_pad_hor(s_bar_pill, 8, 0);
    lv_obj_set_style_pad_ver(s_bar_pill, 2, 0);
    lv_obj_set_style_pad_column(s_bar_pill, 5, 0);
    lv_obj_align(s_bar_pill, LV_ALIGN_LEFT_MID, 6, 0);
    s_bar_icon = add_label(s_bar_pill, LV_SYMBOL_OK, C_GREEN, F12);
    s_bar_text = add_label(s_bar_pill, "All clear", C_GREEN, F12);
    s_brand = add_label(s_bar, "shukrabits", C_BRAND, F14); /* the device's name */
    lv_obj_align(s_brand, LV_ALIGN_RIGHT_MID, -10, 0);
    s_beat = add_box(s_bar); /* heartbeat: pulses while frames arrive */
    lv_obj_set_size(s_beat, 8, 8);
    lv_obj_set_style_radius(s_beat, LV_RADIUS_CIRCLE, 0);
    lv_obj_set_style_bg_color(s_beat, lv_color_hex(C_ACCENT), 0);
    lv_obj_set_style_bg_opa(s_beat, LV_OPA_30, 0);
    lv_obj_align_to(s_beat, s_brand, LV_ALIGN_OUT_LEFT_MID, -8, 0);
}

/* Under the status bar on every mode: a back arrow and the mode's name. */
static void build_nav(lv_obj_t *scr)
{
    s_nav = add_box(scr);
    lv_obj_set_size(s_nav, SCR_W, NAV_H);
    lv_obj_set_y(s_nav, BAR_H);
    lv_obj_set_style_border_side(s_nav, LV_BORDER_SIDE_BOTTOM, 0);
    lv_obj_set_style_border_width(s_nav, 1, 0);
    lv_obj_set_style_border_color(s_nav, lv_color_hex(C_LINE), 0);
    lv_obj_t *back = add_box(s_nav);
    lv_obj_set_size(back, 48, NAV_H);
    lv_obj_set_style_bg_color(back, lv_color_hex(C_PRESS), LV_STATE_PRESSED);
    lv_obj_set_style_bg_opa(back, LV_OPA_COVER, LV_STATE_PRESSED);
    lv_obj_set_clickable(back, true);
    lv_obj_add_event_cb(back, on_nav_back, LV_EVENT_CLICKED, NULL);
    lv_obj_center(add_label(back, LV_SYMBOL_LEFT, C_ACCENT, F20));
    s_nav_title = add_label(s_nav, "", C_TEXT, F20);
    lv_obj_align(s_nav_title, LV_ALIGN_LEFT_MID, 48, 0);
}

static void build(void)
{
    lv_display_t *disp = lv_display_get_default();
    lv_display_set_theme(disp, lv_theme_default_init(disp, lv_color_hex(C_ACCENT), lv_color_hex(C_RED), true, F14));
    for (int i = 0; i < 360; i++) s_sin[i] = (int16_t)lroundf(sinf((float)i * (float)M_PI / 180.0f) * 16384.0f);

    lv_obj_t *scr = lv_screen_active();
    lv_obj_set_style_bg_color(scr, lv_color_hex(C_BG), 0);
    lv_obj_set_style_text_color(scr, lv_color_hex(C_TEXT), 0);
    lv_obj_set_scrollable(scr, false);
    lv_obj_add_event_cb(scr, on_gesture, LV_EVENT_GESTURE, NULL);

    build_bar(scr);
    for (int i = 0; i < N_TABS; i++) s_page[i] = add_page(scr);
    lv_obj_set_pos(s_page[TAB_HOME], 0, BAR_H); /* no nav header on the home screen */
    lv_obj_set_height(s_page[TAB_HOME], HOME_H);
    build_home(s_page[TAB_HOME]);
    build_alerts(s_page[TAB_ALERTS]);
    build_wifi(s_page[TAB_WIFI]);
    build_gps(s_page[TAB_GPS]);
    build_nfc(s_page[TAB_NFC]);
    build_listen(s_page[TAB_24], WIDS_BAND_24);
    build_listen(s_page[TAB_SUB], WIDS_BAND_SUB);
    build_bt(s_page[TAB_BT]);
    build_zb(s_page[TAB_ZB]);
    build_ir(s_page[TAB_IR]);
    build_radios(s_page[TAB_RADIOS]);
    build_tracker(scr);
    build_nav(scr);
    show_tab(TAB_HOME);
    lv_timer_create(map_tick, 70, NULL);
    lv_timer_create(blink_tick, 6000, NULL);
    lv_timer_create(dim_tick, 500, NULL);
#if CONFIG_WIDS_UI_SNAPSHOT
    lv_timer_create(snap_step, 2500, NULL);
#endif
}

void wids_ui_start(void)
{
    if (!wids_display_init()) return;
    if (!lvgl_port_lock(0)) {
        ESP_LOGE(TAG, "LVGL lock failed; UI off");
        return;
    }
    build();
    s_refresh = lv_timer_create(refresh, 250, NULL); /* 4x a second, so the lit channel bar keeps up with 250 ms hops */
    lv_timer_ready(s_refresh); /* first refresh runs on the LVGL task's 7 KB stack, not app_main's */
    lvgl_port_unlock();
    vTaskDelay(pdMS_TO_TICKS(150)); /* first frame reaches the panel before the light comes on */
    wids_display_backlight(CONFIG_WIDS_LCD_BRIGHTNESS);
    lv_mem_monitor_t mem;
    lv_mem_monitor(&mem);
    ESP_LOGI(TAG, "UI on: home screen and 10 modes; screen memory %u of %u KB used", (unsigned)((mem.total_size - mem.free_size) / 1024),
             (unsigned)(mem.total_size / 1024));
}

#endif /* CONFIG_WIDS_DISPLAY */
