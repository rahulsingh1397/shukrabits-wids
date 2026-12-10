/*
 * wids_ble.c — Bluetooth LE watcher: item trackers that stay with you while
 * you move, and pairing pop-up floods. Pure C, so test/host runs it on a PC.
 *
 * Input is only what a PASSIVE scan heard; nothing here can make the radio
 * send. Addresses live in the table inside wids_ble_t and are never copied
 * into an event or a summary.
 *
 * Stored times are "stamps" = now_s + 1, because now_s is 0 right after boot
 * and a stored 0 has to mean "unused / never". That applies to
 * addrs[].first_s / last_s, last_pos_s, follow_alert_s[] and spam_alert_s.
 * slots[].minute is likewise (now_s / 60) + 1, 0 = empty.
 */
#include "wids_ble.h"

#include <math.h>
#include <string.h>

#define SPAM_WINDOW_S 10   /* pop-up addresses are counted over this long */
#define SPAM_QUIET_S 30    /* one SPAM event per flood, not one per tick */
#define FOLLOW_QUIET_S 600 /* one FOLLOWING per tracker kind per 10 minutes */
#define NOW_WINDOW_S 60    /* "heard now" on the screen */
#define FIX_WINDOW_S 120   /* an older position is not a current fix */
#define MAX_GAP_MIN 2      /* unheard minutes that do not break a tracker's streak */

#define AD_UUID16_INCOMPLETE 0x02
#define AD_UUID16_COMPLETE 0x03
#define AD_SERVICE_DATA16 0x16
#define AD_MANUFACTURER 0xFF

#define CO_MICROSOFT 0x0006
#define CO_APPLE 0x004C

#define UUID_EDDYSTONE 0xFEAA /* Google Find My Device reuses Eddystone's UUID */
#define UUID_SAMSUNG 0xFD5A
#define UUID_TILE_A 0xFEED
#define UUID_TILE_B 0xFEEC
#define UUID_FAST_PAIR 0xFE2C

#define DEG_TO_RAD 0.017453292519943295
#define EARTH_R_M 6371000.0

static uint16_t rd16(const uint8_t *p)
{
    return (uint16_t)(p[0] | (p[1] << 8));
}

static uint32_t stamp(uint32_t now_s)
{
    return now_s + 1;
}

/* Seconds since a (non-zero) stamp; 0 rather than wrapping if the clock stumbles. */
static uint32_t age(uint32_t st, uint32_t now_s)
{
    uint32_t t = st - 1;
    return now_s > t ? now_s - t : 0;
}

/* ------------------------------------------------------------ classify */

/* When one ad matches several kinds: an away tracker is the only thing that
 * can raise an alarm, so a pop-up or plain tracker UUID in the same ad must
 * never mask it. */
static int rank(wids_ble_kind_t k)
{
    if (WIDS_BLE_IS_AWAY(k)) return 3;
    if (WIDS_BLE_IS_TRACKER(k)) return 2;
    if (WIDS_BLE_IS_POPUP(k)) return 1;
    return 0;
}

/* Apple Continuity: TLVs [type][length][payload]. Only the first is read:
 * it is the message the sender wants acted on (pairing card, offline-finding
 * beacon). A TLV claiming more bytes than were sent is truncated -> OTHER, so
 * five stray bytes "12 19" cannot raise an AirTag alarm. */
static wids_ble_kind_t apple(const uint8_t *d, size_t n)
{
    if (n < 2 || 2u + d[1] > n) return WIDS_BLE_OTHER;
    if (d[0] == 0x12) return d[1] == 0x19 ? WIDS_BLE_APPLE_AWAY : WIDS_BLE_OTHER; /* 0x02: near owner */
    if (d[0] == 0x07 || d[0] == 0x0F) return WIDS_BLE_POPUP_APPLE; /* proximity pairing, nearby action */
    return WIDS_BLE_OTHER; /* nearby info, handoff, ...: every iPhone sends these */
}

/* One AD structure: its type and the n data bytes after the type. */
static wids_ble_kind_t classify_one(uint8_t type, const uint8_t *d, size_t n)
{
    if (type == AD_MANUFACTURER && n >= 2) {
        uint16_t co = rd16(d);
        if (co == CO_APPLE) return apple(d + 2, n - 2);
        if (co == CO_MICROSOFT && n >= 4 && d[2] == 0x03 && d[3] == 0x00) return WIDS_BLE_POPUP_WINDOWS;
        return WIDS_BLE_OTHER;
    }
    if (type == AD_SERVICE_DATA16 && n >= 2) {
        switch (rd16(d)) {
        case UUID_EDDYSTONE:
            /* 0x41 / 0x40 are Find My Device frames (says away / does not
             * say); 0x00 UID, 0x10 URL, 0x20 TLM, 0x30 EID are shop and
             * museum beacons, not trackers. */
            if (n >= 3 && d[2] == 0x41) return WIDS_BLE_GOOGLE_AWAY;
            if (n >= 3 && d[2] == 0x40) return WIDS_BLE_GOOGLE_TAG;
            return WIDS_BLE_OTHER;
        case UUID_SAMSUNG: return WIDS_BLE_SAMSUNG_TAG;
        case UUID_TILE_A:
        case UUID_TILE_B: return WIDS_BLE_TILE;
        case UUID_FAST_PAIR: return WIDS_BLE_POPUP_GOOGLE;
        default: return WIDS_BLE_OTHER;
        }
    }
    if (type == AD_UUID16_INCOMPLETE || type == AD_UUID16_COMPLETE) {
        /* A UUID list only says "I offer this service": phones list Fast Pair
         * and Eddystone there too. Tile is the one tracker that is
         * recognisable from its list alone. An odd trailing byte is ignored. */
        for (size_t i = 0; i + 1 < n; i += 2) {
            uint16_t u = rd16(d + i);
            if (u == UUID_TILE_A || u == UUID_TILE_B) return WIDS_BLE_TILE;
        }
    }
    return WIDS_BLE_OTHER;
}

wids_ble_kind_t wids_ble_classify(const uint8_t *ad, size_t len)
{
    wids_ble_kind_t best = WIDS_BLE_OTHER;
    size_t i = 0;
    while (ad && i < len) {
        size_t l = ad[i];
        /* 0 = end (controllers zero-pad to 31 bytes); a structure running
         * past len is truncated and dropped, earlier complete ones still count. */
        if (l == 0 || l > len - i - 1) break;
        wids_ble_kind_t k = classify_one(ad[i + 1], ad + i + 2, l - 1);
        if (rank(k) > rank(best)) best = k;
        i += 1 + l;
    }
    return best;
}

const char *wids_ble_kind_name(wids_ble_kind_t k)
{
    static const char *const names[WIDS_BLE_N_KINDS] = {
        "Other",       "AirTag (away)", "Google tag (away)", "Google tag",     "Samsung SmartTag",
        "Tile",        "Apple pop-up",  "Android pop-up",    "Windows pop-up",
    };
    return (unsigned)k < (unsigned)WIDS_BLE_N_KINDS ? names[k] : "?";
}

/* ------------------------------------------------------------ state */

void wids_ble_cfg_default(wids_ble_cfg_t *cfg)
{
    cfg->follow_min = 10;
    cfg->follow_m = 300;
    cfg->spam_addrs = 25;
}

void wids_ble_init(wids_ble_t *b, const wids_ble_cfg_t *cfg)
{
    memset(b, 0, sizeof(*b));
    if (cfg) b->cfg = *cfg;
    else wids_ble_cfg_default(&b->cfg);
}

/* The entry for addr; else a fresh one in place of an unused entry
 * (last_s 0) or, when full, the one heard longest ago. A tracker heard every
 * few seconds therefore outlives a crowd of phones passing once. */
static wids_ble_addr_t *addr_entry(wids_ble_t *b, const uint8_t addr[6])
{
    wids_ble_addr_t *oldest = &b->addrs[0];
    for (int i = 0; i < WIDS_BLE_ADDRS; i++) {
        wids_ble_addr_t *e = &b->addrs[i];
        if (e->last_s && memcmp(e->addr, addr, 6) == 0) return e;
        if (e->last_s < oldest->last_s) oldest = e;
    }
    memset(oldest, 0, sizeof(*oldest));
    memcpy(oldest->addr, addr, 6);
    return oldest;
}

/* The slot for the current minute, cleared if it still holds an hour-old one. */
static wids_ble_slot_t *slot_now(wids_ble_t *b, uint32_t now_s)
{
    uint32_t m = now_s / 60;
    wids_ble_slot_t *s = &b->slots[m % WIDS_BLE_SLOTS];
    if (s->minute != m + 1) {
        memset(s, 0, sizeof(*s));
        s->minute = m + 1;
    }
    return s;
}

/* The slot for minute m (now_s / 60), or NULL if that minute is not stored. */
static const wids_ble_slot_t *slot_get(const wids_ble_t *b, uint32_t m)
{
    const wids_ble_slot_t *s = &b->slots[m % WIDS_BLE_SLOTS];
    return s->minute == m + 1 ? s : NULL;
}

static bool heard(const wids_ble_t *b, uint32_t m, int k)
{
    const wids_ble_slot_t *s = slot_get(b, m);
    return s && (s->kinds & (1u << k));
}

void wids_ble_report(wids_ble_t *b, uint32_t now_s, const uint8_t addr[6], int8_t rssi,
                     const uint8_t *ad, size_t len)
{
    wids_ble_kind_t k = wids_ble_classify(ad, len);
    wids_ble_addr_t *e = addr_entry(b, addr);
    if (!e->first_s) e->first_s = stamp(now_s);
    /* A device can send more than one kind of ad; one plain ad must not make
     * a known tracker or pop-up sender forget what it is. */
    if (k != WIDS_BLE_OTHER) e->kind = (uint8_t)k;
    e->last_s = stamp(now_s);
    e->rssi = rssi;
    wids_ble_slot_t *s = slot_now(b, now_s);
    s->kinds = (uint16_t)(s->kinds | (1u << e->kind));
}

void wids_ble_position(wids_ble_t *b, uint32_t now_s, double lat, double lon)
{
    wids_ble_slot_t *s = slot_now(b, now_s);
    s->has_pos = true;
    s->lat = (float)lat; /* float is ~0.5 m here: plenty for a 300 m threshold */
    s->lon = (float)lon;
    b->last_pos_s = stamp(now_s);
}

/* ------------------------------------------------------------ analysis */

/* Minutes in a row kind k was heard up to minute m, allowing gaps of up to
 * MAX_GAP_MIN unheard minutes (a tag in a bag is missed now and then).
 * 0 if it has not been heard for longer than that. */
static uint16_t streak(const wids_ble_t *b, uint32_t m, int k)
{
    uint32_t first = 0, last = 0;
    bool any = false;
    int gap = 0;
    for (uint32_t i = 0; i < WIDS_BLE_SLOTS && i <= m; i++) {
        uint32_t mm = m - i;
        if (heard(b, mm, k)) {
            if (!any) last = mm;
            any = true;
            first = mm;
            gap = 0;
        } else if (++gap > MAX_GAP_MIN) {
            break;
        }
    }
    return any ? (uint16_t)(last - first + 1) : 0;
}

/* Equirectangular distance: over the few km a window covers it is within a
 * fraction of a percent of great-circle, and cheap on a chip with no FPU. */
static double dist_m(float lat1, float lon1, float lat2, float lon2)
{
    double dlon = (double)lon2 - (double)lon1;
    if (dlon > 180.0) dlon -= 360.0;
    if (dlon < -180.0) dlon += 360.0;
    double x = dlon * DEG_TO_RAD * cos(((double)lat1 + (double)lat2) * 0.5 * DEG_TO_RAD);
    double y = ((double)lat2 - (double)lat1) * DEG_TO_RAD;
    return EARTH_R_M * sqrt(x * x + y * y);
}

/* Is away-tracker kind k following you? It must have been heard in nearly
 * every minute of the window (follow_min - 2: a couple of misses allowed),
 * still be here (this or last minute), and you must have moved follow_m
 * metres while it was heard. Without the movement test a neighbour's lost
 * AirTag would "follow" you all evening at home; without GPS we cannot tell,
 * so we stay quiet rather than cry wolf. */
static bool following(const wids_ble_t *b, uint32_t now_s, int k, uint16_t *minutes, uint32_t *metres)
{
    uint32_t m = now_s / 60;
    if (!heard(b, m, k) && !(m > 0 && heard(b, m - 1, k))) return false;

    uint32_t win = b->cfg.follow_min;
    if (win < 1) win = 1;
    if (win > WIDS_BLE_SLOTS) win = WIDS_BLE_SLOTS;
    int need = (int)b->cfg.follow_min - 2;
    if (need < 1) need = 1;

    float lat[WIDS_BLE_SLOTS], lon[WIDS_BLE_SLOTS];
    int n_pos = 0, n_heard = 0;
    for (uint32_t i = 0; i < win && i <= m; i++) {
        const wids_ble_slot_t *s = slot_get(b, m - i);
        if (!s || !(s->kinds & (1u << k))) continue;
        n_heard++;
        if (s->has_pos) {
            lat[n_pos] = s->lat;
            lon[n_pos] = s->lon;
            n_pos++;
        }
    }
    if (n_heard < need) return false;

    double best = 0.0;
    for (int i = 0; i < n_pos; i++)
        for (int j = i + 1; j < n_pos; j++) {
            double d = dist_m(lat[i], lon[i], lat[j], lon[j]);
            if (d > best) best = d;
        }
    if (best < (double)b->cfg.follow_m) return false;

    *minutes = streak(b, m, k);
    *metres = (uint32_t)best;
    return true;
}

/* Different pop-up addresses heard in the last SPAM_WINDOW_S, per kind. */
static int popups(const wids_ble_t *b, uint32_t now_s, int per_kind[WIDS_BLE_N_KINDS])
{
    int total = 0;
    for (int i = 0; i < WIDS_BLE_ADDRS; i++) {
        const wids_ble_addr_t *e = &b->addrs[i];
        if (!e->last_s || !WIDS_BLE_IS_POPUP(e->kind) || age(e->last_s, now_s) >= SPAM_WINDOW_S) continue;
        per_kind[e->kind]++;
        total++;
    }
    return total;
}

static bool quiet_over(uint32_t last_alert, uint32_t now_s, uint32_t quiet_s)
{
    return !last_alert || age(last_alert, now_s) >= quiet_s;
}

int wids_ble_tick(wids_ble_t *b, uint32_t now_s, wids_ble_event_t *out, int max)
{
    static const wids_ble_kind_t away[] = {WIDS_BLE_APPLE_AWAY, WIDS_BLE_GOOGLE_AWAY};
    int n = 0;
    if (!out) return 0;

    for (size_t i = 0; i < sizeof(away) / sizeof(away[0]) && n < max; i++) {
        int k = (int)away[i];
        uint16_t minutes;
        uint32_t metres;
        if (!quiet_over(b->follow_alert_s[k], now_s, FOLLOW_QUIET_S)) continue;
        if (!following(b, now_s, k, &minutes, &metres)) continue;
        b->follow_alert_s[k] = stamp(now_s);
        memset(&out[n], 0, sizeof(out[n]));
        out[n].ev = WIDS_BLE_EV_FOLLOWING;
        out[n].kind = away[i];
        out[n].minutes = minutes;
        out[n].metres = metres;
        n++;
    }

    /* A real headset is one address; spam tools pick a new random address
     * for every pop-up, so many addresses at once is the tell. */
    if (n < max && quiet_over(b->spam_alert_s, now_s, SPAM_QUIET_S)) {
        int per[WIDS_BLE_N_KINDS] = {0};
        int total = popups(b, now_s, per);
        if (total > 0 && total >= (int)b->cfg.spam_addrs) {
            int top = WIDS_BLE_POPUP_APPLE;
            for (int k = WIDS_BLE_POPUP_APPLE; k <= WIDS_BLE_POPUP_WINDOWS; k++)
                if (per[k] > per[top]) top = k;
            b->spam_alert_s = stamp(now_s);
            memset(&out[n], 0, sizeof(out[n]));
            out[n].ev = WIDS_BLE_EV_SPAM;
            out[n].kind = (wids_ble_kind_t)top;
            out[n].addrs = (uint16_t)(total > UINT16_MAX ? UINT16_MAX : total);
            n++;
        }
    }
    return n;
}

void wids_ble_summary(const wids_ble_t *b, uint32_t now_s, wids_ble_summary_t *out)
{
    memset(out, 0, sizeof(*out));
    for (int k = 0; k < WIDS_BLE_N_KINDS; k++) out->rssi[k] = -128;

    for (int i = 0; i < WIDS_BLE_ADDRS; i++) {
        const wids_ble_addr_t *e = &b->addrs[i];
        if (!e->last_s || e->kind >= WIDS_BLE_N_KINDS) continue;
        uint32_t a = age(e->last_s, now_s);
        if (a >= NOW_WINDOW_S) continue;
        out->devices++;
        out->now[e->kind]++;
        if (e->rssi > out->rssi[e->kind]) out->rssi[e->kind] = e->rssi;
        if (WIDS_BLE_IS_POPUP(e->kind) && a < SPAM_WINDOW_S) out->spam_addrs++;
    }
    for (int k = 0; k < WIDS_BLE_N_KINDS; k++)
        if (WIDS_BLE_IS_TRACKER(k)) out->minutes[k] = streak(b, now_s / 60, k);
    out->has_fix = b->last_pos_s && age(b->last_pos_s, now_s) < FIX_WINDOW_S;
}
