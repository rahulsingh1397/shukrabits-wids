#pragma once

/* Bluetooth LE watcher: item trackers that may be following you, and
 * pop-up spam floods. Pure C (no ESP-IDF) so the PC tests build it too.
 *
 * Feed it the advertising reports a PASSIVE scan hears; it never asks the
 * radio to send anything. Device addresses stay inside this module: events
 * and summaries carry counts and kinds only. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    WIDS_BLE_OTHER = 0,       /* any other advertisement */
    /* trackers that say they are away from their owner: these can raise an alert */
    WIDS_BLE_APPLE_AWAY,      /* Apple Find My, separated (mfr 0x004C, type 0x12, length 0x19) */
    WIDS_BLE_GOOGLE_AWAY,     /* Google Find My Device, separated (service data 0xFEAA, frame 0x41) */
    /* trackers that do not say whether they are away: listed, never alerted */
    WIDS_BLE_GOOGLE_TAG,      /* service data 0xFEAA, frame 0x40 */
    WIDS_BLE_SAMSUNG_TAG,     /* service data 0xFD5A */
    WIDS_BLE_TILE,            /* 16-bit UUID 0xFEED or 0xFEEC (service data or UUID list) */
    /* pairing pop-ups: what spam tools fake, from a new address every time */
    WIDS_BLE_POPUP_APPLE,     /* mfr 0x004C, first Continuity type 0x07 or 0x0F */
    WIDS_BLE_POPUP_GOOGLE,    /* service data 0xFE2C (Fast Pair) */
    WIDS_BLE_POPUP_WINDOWS,   /* mfr 0x0006 followed by 0x03 0x00 (Swift Pair) */
    WIDS_BLE_N_KINDS
} wids_ble_kind_t;

#define WIDS_BLE_IS_TRACKER(k) ((k) >= WIDS_BLE_APPLE_AWAY && (k) <= WIDS_BLE_TILE)
#define WIDS_BLE_IS_AWAY(k)    ((k) == WIDS_BLE_APPLE_AWAY || (k) == WIDS_BLE_GOOGLE_AWAY)
#define WIDS_BLE_IS_POPUP(k)   ((k) >= WIDS_BLE_POPUP_APPLE && (k) <= WIDS_BLE_POPUP_WINDOWS)

/* Classify one advertisement's data (the AD structures: len, type, data...).
 * Malformed or truncated data is never read past `len`; it gives OTHER. */
wids_ble_kind_t wids_ble_classify(const uint8_t *ad, size_t len);

/* Short display name for a kind, e.g. "AirTag (away)", "Tile", "Android pop-up". */
const char *wids_ble_kind_name(wids_ble_kind_t k);

typedef struct {
    uint16_t follow_min;   /* a tracker counts as following after this many minutes (10) */
    uint16_t follow_m;     /* ...and only if you moved at least this far meanwhile, metres (300) */
    uint16_t spam_addrs;   /* pop-ups from at least this many new addresses in 10 s = spam (25) */
} wids_ble_cfg_t;

void wids_ble_cfg_default(wids_ble_cfg_t *cfg);

typedef enum {
    WIDS_BLE_EV_FOLLOWING = 1,  /* an away-from-owner tracker kind stayed with you while you moved */
    WIDS_BLE_EV_SPAM,           /* pairing pop-up flood */
} wids_ble_ev_kind_t;

typedef struct {
    wids_ble_ev_kind_t ev;
    wids_ble_kind_t kind;   /* FOLLOWING: the tracker kind; SPAM: the most common pop-up kind */
    uint16_t minutes;       /* FOLLOWING: minutes it has been with you */
    uint32_t metres;        /* FOLLOWING: how far you moved meanwhile */
    uint16_t addrs;         /* SPAM: different addresses in the last 10 s */
} wids_ble_event_t;

/* What the screen shows. Counts are of different addresses. */
typedef struct {
    uint16_t devices;                    /* everything heard in the last 60 s */
    uint16_t now[WIDS_BLE_N_KINDS];      /* per kind, last 60 s */
    uint16_t minutes[WIDS_BLE_N_KINDS];  /* trackers: minutes in a row this kind was heard (gaps of 2 min allowed) */
    int8_t rssi[WIDS_BLE_N_KINDS];       /* strongest in the last 60 s, dBm; -128 if none */
    uint16_t spam_addrs;                 /* pop-up addresses in the last 10 s */
    bool has_fix;                        /* a GPS position arrived in the last 2 minutes */
} wids_ble_summary_t;

#define WIDS_BLE_ADDRS 128  /* addresses remembered (oldest replaced first) */
#define WIDS_BLE_SLOTS 60   /* minutes of history */

typedef struct {
    uint8_t addr[6];
    uint8_t kind;           /* wids_ble_kind_t */
    int8_t rssi;            /* last heard */
    uint32_t first_s, last_s;
} wids_ble_addr_t;

typedef struct {
    uint32_t minute;        /* now_s / 60 + 1 of the minute this slot holds; 0 = empty */
    uint16_t kinds;         /* bit k set: kind k heard in this minute */
    bool has_pos;
    float lat, lon;         /* last position in this minute */
} wids_ble_slot_t;

/* Times inside are stored as now_s + 1 (0 = never), so second 0 after boot
 * still counts. Read wids_ble_summary(), not these fields. */
typedef struct {
    wids_ble_cfg_t cfg;
    wids_ble_addr_t addrs[WIDS_BLE_ADDRS];
    wids_ble_slot_t slots[WIDS_BLE_SLOTS];
    uint32_t last_pos_s;
    uint32_t follow_alert_s[WIDS_BLE_N_KINDS];  /* last FOLLOWING event per kind (10 min quiet after) */
    uint32_t spam_alert_s;                      /* last SPAM event (30 s quiet after) */
} wids_ble_t;

/* Start from scratch (cfg NULL = defaults). */
void wids_ble_init(wids_ble_t *b, const wids_ble_cfg_t *cfg);

/* One advertising report. now_s: seconds since boot, never going backwards. */
void wids_ble_report(wids_ble_t *b, uint32_t now_s, const uint8_t addr[6], int8_t rssi,
                     const uint8_t *ad, size_t len);

/* A fresh GPS position (call for each fix; once a second is plenty). */
void wids_ble_position(wids_ble_t *b, uint32_t now_s, double lat, double lon);

/* Call about once a second. Writes up to `max` new events; returns how many. */
int wids_ble_tick(wids_ble_t *b, uint32_t now_s, wids_ble_event_t *out, int max);

void wids_ble_summary(const wids_ble_t *b, uint32_t now_s, wids_ble_summary_t *out);

#ifdef __cplusplus
}
#endif
