/*
 * wids_detector.c — see wids_detector.h for the model.
 */
#include "wids_detector.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Score weights. Kept in one place so tuning is a one-line change. */
#define PTS_RATE_WARN 30
#define PTS_RATE_CRIT 50
#define PTS_BCAST 15
#define PTS_UNPROT_PMF 25
#define PTS_SEQ 15
#define PTS_RSSI 15
#define PTS_PERSIST 10

#define SEQ_FRESH_US 1000000ull /* AP seq baseline must be < 1 s old */
#define CHFLOOD_HOLDOFF_US 10000000ull
#define TWIN_FRESH_US 5000000ull /* a copy counts as present if heard this recently (~2 sweeps) */
#define VER_OPEN 0x100u          /* clone version key: DS channel, plus this bit if open */
#define CLONE_MIN_FLIPS 3        /* A,B,A,B: each version came back after the other */

void wids_det_cfg_default(wids_det_cfg_t *c)
{
    c->warn_fps = 5;
    c->crit_fps = 20;
    c->min_frames = 3;
    c->suspect_score = 40;
    c->attack_score = 70;
    c->escalate_windows = 2;
    c->clear_windows = 3;
    c->seq_gap = 512;
    c->rssi_delta_db = 12;
    c->update_interval_ms = 5000;
    c->chan_flood_min_bssids = 4;
    c->twin_recent_ms = 60000;
    c->twin_hold_ms = 30000;
    c->clone_window_ms = 20000;
    c->clone_hold_ms = 30000;
    c->karma_window_ms = 60000;
    c->karma_min_ssids = 3;
    c->karma_hold_ms = 30000;
    c->unknown_hold_ms = 30000;
    c->unknown_kill_ms = 60000;
}

void wids_det_init(wids_detector_t *d, const wids_det_cfg_t *cfg, wids_event_cb cb, void *ctx)
{
    memset(d, 0, sizeof(*d));
    if (cfg) {
        d->cfg = *cfg;
    } else {
        wids_det_cfg_default(&d->cfg);
    }
    wids_aptable_init(&d->aps);
    d->cb = cb;
    d->cb_ctx = ctx;
}

const char *wids_ev_name(wids_ev_kind_t k)
{
    switch (k) {
    case WIDS_EV_BURST: return "burst";
    case WIDS_EV_ATTACK_START: return "attack_start";
    case WIDS_EV_ATTACK_UPDATE: return "attack_update";
    case WIDS_EV_ATTACK_END: return "attack_end";
    case WIDS_EV_CHANNEL_FLOOD: return "channel_flood";
    case WIDS_EV_FAKE_AP: return "fake_ap";
    case WIDS_EV_CLONED_AP: return "cloned_ap";
    case WIDS_EV_KARMA: return "karma";
    case WIDS_EV_UNKNOWN_AP: return "unknown_ap";
    default: return "?";
    }
}

const char *wids_state_name(wids_state_t s)
{
    switch (s) {
    case WIDS_ST_IDLE: return "idle";
    case WIDS_ST_SUSPECT: return "suspect";
    case WIDS_ST_ATTACK: return "attack";
    default: return "?";
    }
}

const char *wids_effective_str(wids_pmf_t pmf)
{
    switch (pmf) {
    case WIDS_PMF_OFF: return "yes";
    case WIDS_PMF_OPTIONAL: return "depends-on-client";
    case WIDS_PMF_REQUIRED: return "no-pmf";
    default: return "unknown";
    }
}

char *wids_flags_str(uint16_t flags, char *out, size_t n)
{
    static const struct {
        uint16_t bit;
        const char *name;
    } map[] = {
        {WIDS_F_RATE_WARN, "rate_warn"}, {WIDS_F_RATE_CRIT, "rate_crit"},
        {WIDS_F_BCAST, "bcast"},         {WIDS_F_UNPROT_PMF, "unprot_on_pmf"},
        {WIDS_F_SEQ, "seq_anomaly"},     {WIDS_F_RSSI, "rssi_mismatch"},
        {WIDS_F_PERSIST, "persist"},     {WIDS_F_OPEN_TWIN, "open_twin"},
        {WIDS_F_CLONE_CH, "clone_channel"}, {WIDS_F_CLONE_SEC, "clone_security"},
        {WIDS_F_KARMA, "karma"},         {WIDS_F_UNKNOWN_BSSID, "unknown_bssid"},
        {WIDS_F_AFTER_DEAUTH, "after_deauth"},
    };
    size_t o = 0;
    if (n == 0) return out;
    out[0] = '\0';
    for (size_t i = 0; i < sizeof(map) / sizeof(map[0]); i++) {
        if (flags & map[i].bit) {
            int w = snprintf(out + o, n - o, "%s%s", o ? "," : "", map[i].name);
            if (w < 0 || (size_t)w >= n - o) break;
            o += (size_t)w;
        }
    }
    return out;
}

/* ---------------------------------------------------------------- tracks */

static wids_track_t *track_get(wids_detector_t *d, const uint8_t *bssid)
{
    wids_track_t *free_slot = NULL;
    wids_track_t *victim = NULL;
    for (int i = 0; i < WIDS_MAX_TRACKS; i++) {
        wids_track_t *t = &d->tracks[i];
        if (t->used) {
            if (wids_mac_eq(t->bssid, bssid)) {
                return t;
            }
            /* only idle tracks may be recycled; never drop an active alert */
            if (t->state == WIDS_ST_IDLE && (!victim || t->last_frame_us < victim->last_frame_us)) {
                victim = t;
            }
        } else if (!free_slot) {
            free_slot = t;
        }
    }
    wids_track_t *t = free_slot ? free_slot : victim;
    if (t) {
        memset(t, 0, sizeof(*t));
        t->used = true;
        memcpy(t->bssid, bssid, WIDS_MAC_LEN);
    }
    return t;
}

static void add_target(wids_track_t *t, const uint8_t *mac)
{
    for (uint8_t i = 0; i < t->n_targets; i++) {
        if (wids_mac_eq(t->targets[i], mac)) return;
    }
    if (t->n_targets < WIDS_MAX_TARGETS) {
        memcpy(t->targets[t->n_targets++], mac, WIDS_MAC_LEN);
    }
}

static void add_reason(wids_track_t *t, uint16_t reason)
{
    int empty = -1, smallest = 0;
    for (int i = 0; i < WIDS_REASON_SLOTS; i++) {
        if (t->reason_cnt[i] && t->reason_code[i] == reason) {
            t->reason_cnt[i]++;
            return;
        }
        if (!t->reason_cnt[i] && empty < 0) empty = i;
        if (t->reason_cnt[i] < t->reason_cnt[smallest]) smallest = i;
    }
    int s = (empty >= 0) ? empty : smallest; /* space-saving replacement */
    t->reason_code[s] = reason;
    t->reason_cnt[s] = 1;
}

static uint16_t top_reason(const wids_track_t *t)
{
    int best = -1;
    for (int i = 0; i < WIDS_REASON_SLOTS; i++) {
        if (t->reason_cnt[i] && (best < 0 || t->reason_cnt[i] > t->reason_cnt[best])) best = i;
    }
    return best < 0 ? 0 : t->reason_code[best];
}

static void episode_reset(wids_track_t *t)
{
    t->consecutive = 0;
    t->quiet = 0;
    t->ep_start_us = 0;
    t->last_update_us = 0;
    t->ep_frames = 0;
    t->peak_fps = 0;
    t->ep_flags = 0;
    t->ep_bcast = false;
    t->n_targets = 0;
    memset(t->reason_cnt, 0, sizeof(t->reason_cnt));
}

/* ---------------------------------------------------------------- frames */

static void on_kill_frame(wids_detector_t *d, const wids_frame_t *f, const wids_rx_t *rx)
{
    const uint8_t *bssid = f->addr3;
    wids_track_t *t = track_get(d, bssid);
    if (!t) {
        d->track_overflow++;
        return;
    }
    t->channel = rx->channel;
    t->last_frame_us = rx->t_us;
    t->w.frames++;

    const bool group = wids_mac_is_group(f->addr1);
    /* 802.11w: unicast robust mgmt frames are encrypted (Protected bit);
     * group-addressed ones stay in clear but carry an MMIE. */
    const bool unprot = group ? !f->has_mmie : !f->protected_bit;
    if (!unprot) {
        return; /* counted in w.frames, never scored */
    }
    t->w.unprot++;
    if (group) {
        t->w.bcast++;
    }

    const bool from_ap = wids_mac_eq(f->addr2, bssid);
    const uint8_t *victim = from_ap ? f->addr1 : f->addr2;
    if (!wids_mac_is_group(victim)) {
        add_target(t, victim);
    }
    add_reason(t, f->reason);

    wids_ap_t *ap = wids_aptable_find(&d->aps, bssid);
    if (!ap) {
        return;
    }
    if (ap->pmf == WIDS_PMF_REQUIRED) {
        t->w.unprot_pmfreq++;
    }
    if (from_ap) {
        /* Frame claims to come from the AP: compare against the AP's own
         * beacons. A forger has a different seq counter and usually sits
         * somewhere else (different path loss). */
        if (ap->seq_valid && rx->t_us >= ap->last_seq_us && rx->t_us - ap->last_seq_us < SEQ_FRESH_US) {
            uint16_t fwd = (uint16_t)((f->seq - ap->last_seq) & 0x0fff);
            t->w.seq_checked++;
            if (fwd == 0 || fwd > d->cfg.seq_gap) {
                t->w.seq_bad++;
            }
        }
        if (ap->rssi_n > 0) {
            t->w.rssi_sum += rx->rssi;
            t->w.rssi_n++;
        }
    }
}

/* ---------------------------------------------------------------- fake APs */

static bool ap_open(const wids_ap_t *a)
{
    return !a->has_rsn && !a->has_wpa1 && !a->privacy;
}

/* An open network using the name of a protected one is the classic fake
 * access point: devices or people join the copy, which needs no password.
 * Mesh nodes and extenders share a name but are all protected, so they are
 * never compared with each other. */
static void check_open_twin(wids_detector_t *d, wids_ap_t *ap, uint64_t now_us)
{
    if (!ap->ssid[0]) return; /* hidden network: no name to copy */
    const uint64_t recent_us = (uint64_t)d->cfg.twin_recent_ms * 1000;
    const uint64_t hold_us = (uint64_t)d->cfg.twin_hold_ms * 1000;
    for (int i = 0; i < WIDS_MAX_APS; i++) {
        wids_ap_t *o = &d->aps.ap[i];
        if (!o->used || o == ap || ap_open(o) == ap_open(ap)) continue;
        if (strcmp(o->ssid, ap->ssid) != 0 || now_us - o->last_seen_us > recent_us) continue;
        wids_ap_t *fake = ap_open(ap) ? ap : o;
        /* Time everything from when the copy was last heard: the real
         * network's own beacons must not keep a vanished copy alive. */
        const uint64_t until_us = fake->last_seen_us + hold_us;
        if (until_us > d->fake_until_us) d->fake_until_us = until_us;
        if (now_us - fake->last_seen_us > TWIN_FRESH_US) return; /* report only while it is heard */
        if (fake->twin_reported_us && now_us - fake->twin_reported_us < hold_us) return;
        fake->twin_reported_us = now_us;
        wids_event_t ev = {
            .kind = WIDS_EV_FAKE_AP,
            .t_us = now_us,
            .channel = fake->channel,
            .flags = WIDS_F_OPEN_TWIN,
            .pmf = fake->pmf,
        };
        memcpy(ev.bssid, fake->bssid, WIDS_MAC_LEN);
        memcpy(ev.ssid, fake->ssid, sizeof(ev.ssid));
        if (d->cb) d->cb(&ev, d->cb_ctx);
        return;
    }
}

/* t_us (0 = never) is at most span_us before now_us. Slightly in the
 * future counts as now: frames and window ends carry separate timestamps. */
static bool recent(uint64_t now_us, uint64_t t_us, uint64_t span_us)
{
    return t_us && (t_us >= now_us || now_us - t_us <= span_us);
}

static void raise_until(uint64_t *until_us, uint64_t t_us)
{
    if (t_us > *until_us) *until_us = t_us;
}

/* ---------------------------------------------------------------- cloned BSSID */

static uint64_t clone_last(const wids_clone_t *c)
{
    if (!c->used) return 0;
    return c->ver_us[0] > c->ver_us[1] ? c->ver_us[0] : c->ver_us[1];
}

static wids_clone_t *clone_find(wids_detector_t *d, const uint8_t *bssid)
{
    for (int i = 0; i < WIDS_CLONE_SLOTS; i++) {
        if (d->clones[i].used && wids_mac_eq(d->clones[i].bssid, bssid)) return &d->clones[i];
    }
    return NULL;
}

static wids_clone_t *clone_new(wids_detector_t *d, const uint8_t *bssid)
{
    wids_clone_t *c = &d->clones[0];
    for (int i = 1; i < WIDS_CLONE_SLOTS; i++) {
        if (clone_last(&d->clones[i]) < clone_last(c)) c = &d->clones[i]; /* free, else LRU */
    }
    memset(c, 0, sizeof(*c));
    c->used = true;
    memcpy(c->bssid, bssid, WIDS_MAC_LEN);
    return c;
}

/* One BSSID that keeps coming back in two versions (two DS channels, or
 * open and protected) is two radios: someone copied the real AP's address
 * so clients take the copy for the real thing. A real AP changes channel or
 * security once and stays there, so only a back-and-forth counts. The name
 * is not compared: hidden networks beacon an empty one. */
static void check_clone(wids_detector_t *d, wids_ap_t *ap, const wids_frame_t *f, uint64_t now_us)
{
    if (!f->ds_channel) return; /* no channel claim; the rx channel overlaps neighbours */
    const uint16_t ver = (uint16_t)(f->ds_channel | (ap_open(ap) ? VER_OPEN : 0u));
    const uint16_t prev = ap->ds_ver;
    ap->ds_ver = ver;
    wids_clone_t *c = clone_find(d, ap->bssid);
    if (!c) {
        if (!prev || prev == ver) return; /* the usual case: nothing changed */
        c = clone_new(d, ap->bssid);
        c->ver[0] = prev;
        c->ver_us[0] = now_us; /* it was the AP's version until this frame */
    }
    int i = (c->ver[0] == ver) ? 0 : (c->ver[1] == ver) ? 1 : -1;
    if (i < 0) {
        /* A new version replaces the one heard least recently and starts a
         * new pair; [1] always holds the newcomer. */
        if (c->ver[1] && c->ver_us[0] < c->ver_us[1]) {
            c->ver[0] = c->ver[1];
            c->ver_us[0] = c->ver_us[1];
        }
        c->ver[1] = ver;
        c->cur = 0;
        c->flips = 0;
        i = 1;
    }
    const uint64_t window_us = (uint64_t)d->cfg.clone_window_ms * 1000;
    if (!recent(now_us, c->ver_us[1 - i], window_us)) {
        c->flips = 0; /* the other version is gone: a one-time change */
    } else if (c->cur != i && c->flips < UINT8_MAX) {
        c->flips++;
    }
    c->cur = (uint8_t)i;
    c->ver_us[i] = now_us;
    if (c->flips < CLONE_MIN_FLIPS) return;

    /* Time the hold from the version heard least recently: once the copy
     * leaves, the real AP's frames must not keep the alarm alive. */
    const uint64_t seen_us = c->ver_us[0] < c->ver_us[1] ? c->ver_us[0] : c->ver_us[1];
    const uint64_t hold_us = (uint64_t)d->cfg.clone_hold_ms * 1000;
    raise_until(&d->fake_until_us, seen_us + hold_us);
    if (now_us - seen_us > TWIN_FRESH_US) return; /* report only while both are heard */
    if (c->reported_us && now_us - c->reported_us < hold_us) return;
    c->reported_us = now_us;
    wids_event_t ev = {
        .kind = WIDS_EV_CLONED_AP,
        .t_us = now_us,
        .channel = (uint8_t)(c->ver[1] & 0xff),
        .alt_channel = (uint8_t)(c->ver[0] & 0xff),
    };
    if ((c->ver[0] ^ c->ver[1]) & 0xff) ev.flags |= WIDS_F_CLONE_CH;
    if ((c->ver[0] ^ c->ver[1]) & VER_OPEN) ev.flags |= WIDS_F_CLONE_SEC;
    memcpy(ev.bssid, ap->bssid, WIDS_MAC_LEN);
    memcpy(ev.ssid, ap->ssid, sizeof(ev.ssid));
    if (d->cb) d->cb(&ev, d->cb_ctx);
}

/* ---------------------------------------------------------------- karma */

static uint32_t name_hash(const char *s, size_t n) /* FNV-1a */
{
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < n; i++) h = (h ^ (uint8_t)s[i]) * 16777619u;
    return h;
}

static unsigned karma_live(const wids_karma_t *k, uint64_t now_us, uint64_t window_us)
{
    unsigned n = 0;
    for (int i = 0; i < WIDS_KARMA_NAMES; i++) n += recent(now_us, k->name_us[i], window_us) ? 1u : 0u;
    return n;
}

static wids_karma_t *karma_new(wids_detector_t *d, const uint8_t *mac, uint64_t now_us, uint64_t window_us)
{
    wids_karma_t *victim = NULL;
    unsigned victim_live = 0;
    uint64_t victim_last = 0;
    for (int i = 0; i < WIDS_KARMA_SLOTS; i++) {
        wids_karma_t *k = &d->karma[i];
        /* Evict whoever answers for the fewest names, oldest first, so
         * one-off entries can't flush out a suspect. */
        unsigned live = 0;
        uint64_t last = 0;
        if (k->used) {
            live = karma_live(k, now_us, window_us);
            for (int j = 0; j < WIDS_KARMA_NAMES; j++) {
                if (k->name_us[j] > last) last = k->name_us[j];
            }
        }
        if (!victim || live < victim_live || (live == victim_live && last < victim_last)) {
            victim = k;
            victim_live = live;
            victim_last = last;
        }
    }
    memset(victim, 0, sizeof(*victim));
    victim->used = true;
    memcpy(victim->bssid, mac, WIDS_MAC_LEN);
    return victim;
}

/* A transmitter answering probes for many different names is saying "yes,
 * I'm that network" to whatever phones ask for (karma / WiFi Pineapple).
 * A real AP only ever answers for its own name. Call before the AP table
 * update: it needs the transmitter's previous name. */
static void check_karma(wids_detector_t *d, const wids_frame_t *f, const wids_rx_t *rx)
{
    if (!f->ssid[0]) return; /* wildcard or hidden answer: no name */
    const uint64_t now_us = rx->t_us;
    const uint64_t window_us = (uint64_t)d->cfg.karma_window_ms * 1000;
    const uint32_t h = name_hash(f->ssid, f->ssid_len);
    wids_karma_t *k = NULL;
    for (int i = 0; i < WIDS_KARMA_SLOTS && !k; i++) {
        if (d->karma[i].used && wids_mac_eq(d->karma[i].bssid, f->addr2)) k = &d->karma[i];
    }
    if (!k) {
        /* Nearly every AP answers for the name it already uses: only one
         * that switches names needs a slot, so busy areas can't churn the
         * small table. */
        const wids_ap_t *ap = wids_aptable_find(&d->aps, f->addr2);
        if (ap && strcmp(ap->ssid, f->ssid) == 0) return;
        k = karma_new(d, f->addr2, now_us, window_us);
    }
    int slot = 0;
    for (int i = 0; i < WIDS_KARMA_NAMES; i++) {
        if (k->name_us[i] && k->name_hash[i] == h) {
            slot = i;
            break;
        }
        if (k->name_us[i] < k->name_us[slot]) slot = i; /* else the oldest (or empty) */
    }
    k->name_hash[slot] = h;
    k->name_us[slot] = now_us;

    unsigned need = d->cfg.karma_min_ssids;
    if (need < 2) need = 2; /* one name is every AP */
    if (need > WIDS_KARMA_NAMES) need = WIDS_KARMA_NAMES;
    const unsigned live = karma_live(k, now_us, window_us);
    if (live < need) return;
    const uint64_t hold_us = (uint64_t)d->cfg.karma_hold_ms * 1000;
    raise_until(&d->fake_until_us, now_us + hold_us); /* from its own frame only */
    if (k->reported_us && now_us - k->reported_us < hold_us) return;
    k->reported_us = now_us;
    wids_event_t ev = {
        .kind = WIDS_EV_KARMA,
        .t_us = now_us,
        .channel = f->ds_channel ? f->ds_channel : rx->channel,
        .flags = WIDS_F_KARMA,
        .pmf = wids_pmf_from_frame(f),
        .n_ssids = (uint8_t)live,
    };
    memcpy(ev.bssid, f->addr2, WIDS_MAC_LEN); /* no ssid: it is a name some phone asked for */
    if (d->cb) d->cb(&ev, d->cb_ctx);
}

/* ---------------------------------------------------------------- my networks */

static bool mac_is_zero(const uint8_t *m)
{
    static const uint8_t zero[WIDS_MAC_LEN] = {0};
    return wids_mac_eq(m, zero);
}

size_t wids_det_set_trusted(wids_detector_t *d, const wids_trusted_t *list, size_t n)
{
    if (!list) n = 0;
    if (n > WIDS_MAX_TRUSTED) n = WIDS_MAX_TRUSTED;
    memset(d->trusted, 0, sizeof(d->trusted));
    for (size_t i = 0; i < n; i++) {
        d->trusted[i] = list[i];
        d->trusted[i].ssid[sizeof(d->trusted[i].ssid) - 1] = '\0';
    }
    d->n_trusted = (uint8_t)n;
    /* Re-judge every AP from its next frame: one just marked as ours must
     * stop alarming now, not after the hold. */
    d->unknown_until_us = 0;
    d->unknown_attack_until_us = 0;
    memset(d->unknown, 0, sizeof(d->unknown));
    return n;
}

static wids_unknown_t *unknown_get(wids_detector_t *d, const uint8_t *bssid)
{
    wids_unknown_t *victim = &d->unknown[0];
    for (int i = 0; i < WIDS_UNKNOWN_SLOTS; i++) {
        wids_unknown_t *u = &d->unknown[i];
        if (u->reported_us && wids_mac_eq(u->bssid, bssid)) return u;
        if (u->reported_us < victim->reported_us) victim = u; /* free, else LRU */
    }
    memset(victim, 0, sizeof(*victim)); /* evicting only means an earlier repeat */
    memcpy(victim->bssid, bssid, WIDS_MAC_LEN);
    return victim;
}

/* The owner's network name on a BSSID the owner hasn't listed may be a copy
 * (or a new mesh node: listing it silences this). Right after a deauth
 * attack it is the classic pattern -- kick clients off, then offer a copy
 * for them to reconnect to -- so it escalates to ATTACK. */
static void check_unknown(wids_detector_t *d, const wids_ap_t *ap, const wids_frame_t *f, uint64_t now_us)
{
    if (!d->n_trusted || !f->ssid[0]) return; /* hidden: no name to match */
    bool named = false;
    for (uint8_t i = 0; i < d->n_trusted; i++) {
        const wids_trusted_t *t = &d->trusted[i];
        if (!mac_is_zero(t->bssid) && wids_mac_eq(t->bssid, ap->bssid)) return;
        if (t->ssid[0] && strcmp(t->ssid, f->ssid) == 0) named = true;
    }
    if (!named) return;
    const bool after_kill = recent(now_us, d->kill_attack_us, (uint64_t)d->cfg.unknown_kill_ms * 1000);
    const uint64_t hold_us = (uint64_t)d->cfg.unknown_hold_ms * 1000;
    /* timed from this AP's own frame: the real network can't keep it alive */
    raise_until(&d->unknown_until_us, now_us + hold_us);
    if (after_kill) raise_until(&d->unknown_attack_until_us, now_us + hold_us);
    wids_unknown_t *u = unknown_get(d, ap->bssid);
    const bool escalating = after_kill && !u->escalated; /* news: don't wait for the repeat */
    if (u->reported_us && now_us - u->reported_us < hold_us && !escalating) return;
    u->reported_us = now_us;
    u->escalated = after_kill;
    wids_event_t ev = {
        .kind = WIDS_EV_UNKNOWN_AP,
        .t_us = now_us,
        .channel = ap->channel,
        .flags = (uint16_t)(WIDS_F_UNKNOWN_BSSID | (after_kill ? WIDS_F_AFTER_DEAUTH : 0u)),
        .pmf = ap->pmf,
    };
    memcpy(ev.bssid, ap->bssid, WIDS_MAC_LEN);
    memcpy(ev.ssid, f->ssid, sizeof(ev.ssid));
    if (d->cb) d->cb(&ev, d->cb_ctx);
}

void wids_det_on_frame(wids_detector_t *d, const wids_rx_t *rx)
{
    wids_frame_t f;
    d->frames_total++;
    d->last_rx_us = rx->t_us;
    if (!wids_parse(rx->data, rx->len, &f)) {
        d->kind_count[WIDS_K_MALFORMED]++;
        return;
    }
    d->kind_count[f.kind]++;
    switch (f.kind) {
    case WIDS_K_BEACON:
    case WIDS_K_PROBE_RESP: {
        if (f.kind == WIDS_K_PROBE_RESP) check_karma(d, &f, rx); /* first: needs the old name */
        wids_ap_t *ap = wids_aptable_update(&d->aps, &f, rx);
        if (ap) {
            check_open_twin(d, ap, rx->t_us);
            check_clone(d, ap, &f, rx->t_us);
            check_unknown(d, ap, &f, rx->t_us);
        }
        break;
    }
    case WIDS_K_DEAUTH:
    case WIDS_K_DISASSOC:
        on_kill_frame(d, &f, rx);
        break;
    default:
        break;
    }
}

/* ---------------------------------------------------------------- scoring */

static uint8_t score_window(const wids_detector_t *d, const wids_track_t *t, const wids_ap_t *ap,
                            uint32_t fps, uint16_t *flags_out)
{
    const wids_det_cfg_t *c = &d->cfg;
    const wids_win_t *w = &t->w;
    unsigned pts = 0;
    uint16_t flags = 0;

    if (w->unprot >= c->min_frames) {
        if (fps >= c->crit_fps) {
            pts += PTS_RATE_CRIT;
            flags |= WIDS_F_RATE_CRIT;
        } else if (fps >= c->warn_fps) {
            pts += PTS_RATE_WARN;
            flags |= WIDS_F_RATE_WARN;
        }
    }
    if (w->bcast >= 2) {
        pts += PTS_BCAST;
        flags |= WIDS_F_BCAST;
    }
    if (w->unprot_pmfreq >= 2) {
        pts += PTS_UNPROT_PMF;
        flags |= WIDS_F_UNPROT_PMF;
    }
    if (w->seq_checked >= 3 && w->seq_bad * 2 >= w->seq_checked) {
        pts += PTS_SEQ;
        flags |= WIDS_F_SEQ;
    }
    if (ap && w->rssi_n >= 3) {
        int avg = (int)(w->rssi_sum / (int32_t)w->rssi_n);
        if (abs(avg - wids_ap_rssi(ap)) >= c->rssi_delta_db) {
            pts += PTS_RSSI;
            flags |= WIDS_F_RSSI;
        }
    }
    if (t->state != WIDS_ST_IDLE && w->unprot > 0) {
        pts += PTS_PERSIST;
        flags |= WIDS_F_PERSIST;
    }
    *flags_out = flags;
    return (uint8_t)(pts > 100 ? 100 : pts);
}

static void emit(wids_detector_t *d, wids_ev_kind_t kind, const wids_track_t *t, const wids_ap_t *ap,
                 uint8_t score, uint16_t flags, uint32_t fps, uint64_t now_us)
{
    if (!d->cb) return;
    wids_event_t ev;
    memset(&ev, 0, sizeof(ev));
    ev.kind = kind;
    ev.t_us = now_us;
    memcpy(ev.bssid, t->bssid, WIDS_MAC_LEN);
    if (ap) {
        memcpy(ev.ssid, ap->ssid, sizeof(ev.ssid));
        ev.pmf = ap->pmf;
    }
    ev.channel = t->channel;
    ev.score = score;
    ev.flags = flags;
    ev.window_frames = t->w.unprot;
    ev.window_protected = t->w.frames - t->w.unprot;
    ev.fps = fps;
    ev.episode_frames = t->ep_frames;
    ev.peak_fps = t->peak_fps;
    uint64_t end = t->last_frame_us > t->ep_start_us ? t->last_frame_us : t->ep_start_us;
    ev.duration_ms = (uint32_t)((end - t->ep_start_us) / 1000);
    ev.n_targets = t->n_targets;
    ev.broadcast_seen = t->ep_bcast;
    ev.top_reason = top_reason(t);
    d->cb(&ev, d->cb_ctx);
}

static void evaluate(wids_detector_t *d, wids_track_t *t, uint32_t window_us, uint64_t now_us)
{
    const wids_det_cfg_t *c = &d->cfg;
    const wids_ap_t *ap = wids_aptable_find(&d->aps, t->bssid);
    const uint32_t fps = (uint32_t)(((uint64_t)t->w.unprot * 1000000ull) / window_us);
    uint16_t flags = 0;
    const uint8_t score = score_window(d, t, ap, fps, &flags);
    const bool active = t->w.unprot > 0;
    t->last_score = score;

    if (active && t->state != WIDS_ST_IDLE) {
        t->ep_frames += t->w.unprot;
        t->ep_flags |= flags;
        t->ep_bcast |= (t->w.bcast > 0);
        if (fps > t->peak_fps) t->peak_fps = fps;
    }

    switch (t->state) {
    case WIDS_ST_IDLE:
        if (score >= c->suspect_score) {
            uint64_t start = now_us > window_us ? now_us - window_us : 0;
            t->ep_start_us = start;
            t->ep_frames = t->w.unprot;
            t->peak_fps = fps;
            t->ep_flags = flags;
            t->ep_bcast = t->w.bcast > 0;
            t->quiet = 0;
            t->consecutive = 1;
            t->last_update_us = now_us;
            if (score >= c->attack_score) {
                t->state = WIDS_ST_ATTACK;
                emit(d, WIDS_EV_ATTACK_START, t, ap, score, flags, fps, now_us);
            } else {
                t->state = WIDS_ST_SUSPECT;
                emit(d, WIDS_EV_BURST, t, ap, score, flags, fps, now_us);
            }
        } else {
            /* below threshold: no episode, so forget per-episode details */
            t->n_targets = 0;
            memset(t->reason_cnt, 0, sizeof(t->reason_cnt));
        }
        break;

    case WIDS_ST_SUSPECT:
        if (!active) {
            if (++t->quiet >= c->clear_windows) {
                t->state = WIDS_ST_IDLE; /* the burst already reported itself */
                episode_reset(t);
            }
            break;
        }
        t->quiet = 0;
        t->consecutive = (score >= c->suspect_score) ? (uint8_t)(t->consecutive + 1) : 0;
        if (score >= c->attack_score || t->consecutive >= c->escalate_windows) {
            t->state = WIDS_ST_ATTACK;
            t->last_update_us = now_us;
            emit(d, WIDS_EV_ATTACK_START, t, ap, score, t->ep_flags, fps, now_us);
        }
        break;

    case WIDS_ST_ATTACK:
        if (!active) {
            if (++t->quiet >= c->clear_windows) {
                emit(d, WIDS_EV_ATTACK_END, t, ap, score, t->ep_flags, fps, now_us);
                t->state = WIDS_ST_IDLE;
                episode_reset(t);
            }
            break;
        }
        t->quiet = 0;
        if (now_us - t->last_update_us >= (uint64_t)c->update_interval_ms * 1000ull) {
            t->last_update_us = now_us;
            emit(d, WIDS_EV_ATTACK_UPDATE, t, ap, score, t->ep_flags, fps, now_us);
        }
        break;
    }
}

void wids_det_on_window_end(wids_detector_t *d, uint8_t channel, uint32_t window_us, uint64_t now_us)
{
    if (window_us == 0) return;
    d->windows_total++;

    /* channel-level aggregate, computed before per-track windows reset */
    uint32_t ch_unprot = 0, ch_bssids = 0;
    for (int i = 0; i < WIDS_MAX_TRACKS; i++) {
        const wids_track_t *t = &d->tracks[i];
        if (t->used && t->channel == channel && t->w.unprot > 0) {
            ch_unprot += t->w.unprot;
            ch_bssids++;
        }
    }

    for (int i = 0; i < WIDS_MAX_TRACKS; i++) {
        wids_track_t *t = &d->tracks[i];
        if (!t->used || t->channel != channel) continue;
        const bool was_attack = t->state == WIDS_ST_ATTACK;
        evaluate(d, t, window_us, now_us);
        if (was_attack || t->state == WIDS_ST_ATTACK) d->kill_attack_us = now_us; /* for unknown APs */
        memset(&t->w, 0, sizeof(t->w));
    }

    const uint32_t ch_fps = (uint32_t)(((uint64_t)ch_unprot * 1000000ull) / window_us);
    if (channel <= WIDS_MAX_CHANNEL && ch_bssids >= d->cfg.chan_flood_min_bssids &&
        ch_unprot >= d->cfg.min_frames && ch_fps >= d->cfg.crit_fps &&
        (d->last_chflood_us[channel] == 0 || now_us - d->last_chflood_us[channel] >= CHFLOOD_HOLDOFF_US)) {
        d->last_chflood_us[channel] = now_us;
        d->kill_attack_us = now_us; /* rotating BSSIDs is still a deauth attack */
        if (d->cb) {
            wids_event_t ev;
            memset(&ev, 0, sizeof(ev));
            ev.kind = WIDS_EV_CHANNEL_FLOOD;
            ev.t_us = now_us;
            ev.channel = channel;
            ev.score = 100;
            ev.flags = WIDS_F_RATE_CRIT;
            ev.window_frames = ch_unprot;
            ev.fps = ch_fps;
            ev.n_targets = (uint8_t)(ch_bssids > 255 ? 255 : ch_bssids); /* = distinct BSSIDs */
            d->cb(&ev, d->cb_ctx);
        }
    }
}

wids_state_t wids_det_max_state(const wids_detector_t *d)
{
    wids_state_t m = WIDS_ST_IDLE;
    for (int i = 0; i < WIDS_MAX_TRACKS; i++) {
        if (d->tracks[i].used && d->tracks[i].state > m) m = d->tracks[i].state;
    }
    if (d->fake_until_us > d->last_rx_us || d->unknown_attack_until_us > d->last_rx_us) {
        m = WIDS_ST_ATTACK;
    } else if (d->unknown_until_us > d->last_rx_us && m < WIDS_ST_SUSPECT) {
        m = WIDS_ST_SUSPECT;
    }
    return m;
}
