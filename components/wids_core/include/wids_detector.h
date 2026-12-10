/*
 * wids_detector.h — deauth/disassoc flood detector with an anomaly score.
 *
 * Model
 * -----
 * Time is cut into observation windows. A window is one dwell on one channel
 * (the hopper tells us when it ends and how long it lasted). Deauth/disassoc
 * frames are grouped per BSSID ("track"). At the end of each window every
 * track heard on that channel gets a 0-100 score from independent evidence:
 *
 *   rate      unprotected deauth/disassoc per second            (+30 / +50)
 *   bcast     >= 2 unprotected broadcast kills                   (+15)
 *   pmf       >= 2 unprotected kills against a PMF-required BSS  (+25)
 *   seq       most AP-claimed frames break the AP's seq pattern  (+15)
 *   rssi      AP-claimed frames arrive at a different RSSI       (+15)
 *   persist   track already suspicious and still active          (+10)
 *
 * Protected (PMF) deauths are counted but never scored: forging one needs
 * the keys, so a burst of them is the real AP talking.
 *
 * Per-track state machine (events fire on transitions, not per frame):
 *
 *   IDLE --score>=suspect--> SUSPECT   (event: burst)
 *   IDLE --score>=attack---> ATTACK    (event: attack_start)
 *   SUSPECT --score>=attack, or score>=suspect for N windows--> ATTACK
 *   ATTACK --every 5 s while active--> ATTACK (event: attack_update)
 *   SUSPECT/ATTACK --K windows with no frames--> IDLE (event: attack_end)
 *
 * A separate channel-level check catches floods that rotate BSSIDs so no
 * single track crosses the line.
 *
 * Fake access points: an open network (no password) that uses the name of a
 * protected network heard in the last twin_recent_ms is reported as
 * WIDS_EV_FAKE_AP, naming the open one. It holds the state at ATTACK until
 * the copy has been gone for twin_hold_ms, and is reported again every
 * twin_hold_ms while it stays. Hidden networks (no name) are never compared.
 *
 * The AP rules below work the same way: an event names the offender, the
 * state is held for <rule>_hold_ms counted from when the offender was LAST
 * HEARD (so the real network's own frames never keep a vanished threat
 * alive), and the event repeats every <rule>_hold_ms only while the
 * offender is still being heard.
 *
 * Cloned BSSID (WIDS_EV_CLONED_AP, ATTACK): one BSSID keeps showing up in two
 * versions -- two DS Parameter Set channels, or open and protected -- which
 * means two radios, one copying the real AP's address. It needs a
 * back-and-forth (A, B, A, B) with each version heard again within
 * clone_window_ms, so an AP that changes channel or security once stays
 * quiet. Names are not compared: hidden networks beacon no name but answer
 * probes with it. Frames without a DS Parameter Set are not used. The hold
 * counts from the version heard least recently.
 *
 * Karma (WIDS_EV_KARMA, ATTACK): one transmitter answering probes for
 * >= karma_min_ssids different names within karma_window_ms is saying "yes,
 * I'm that network" to whatever phones ask for (WiFi Pineapple style). A
 * real AP answers only for its own name.
 *
 * My networks (WIDS_EV_UNKNOWN_AP): wids_det_set_trusted() lists the owner's
 * BSSIDs and names. A beacon/probe response carrying a trusted name from a
 * BSSID not on the list is SUSPECT (it may be a new mesh node: add it to the
 * list to silence it). If a deauth attack (a track in ATTACK, or a channel
 * flood) was seen in the last unknown_kill_ms it is ATTACK with
 * WIDS_F_AFTER_DEAUTH: kick clients off, then offer a copy to reconnect to.
 * An empty list never fires; hidden (empty) names never match.
 */
#pragma once

#include "wids_aptable.h"
#include "wids_frame.h"

#ifdef __cplusplus
extern "C" {
#endif

#ifndef WIDS_MAX_TRACKS
#define WIDS_MAX_TRACKS 32
#endif
#define WIDS_MAX_TARGETS 8
#define WIDS_REASON_SLOTS 4
#define WIDS_MAX_CHANNEL 14
#define WIDS_MAX_TRUSTED 8   /* "my networks" entries */
#define WIDS_CLONE_SLOTS 8   /* BSSIDs currently seen in two versions */
#define WIDS_KARMA_SLOTS 8   /* transmitters of recent probe responses */
#define WIDS_KARMA_NAMES 4   /* names remembered per transmitter */
#define WIDS_UNKNOWN_SLOTS 8 /* unknown APs recently reported */

typedef struct {
    uint16_t warn_fps;        /* unprotected kills/s for +30 */
    uint16_t crit_fps;        /* unprotected kills/s for +50 */
    uint8_t min_frames;       /* below this per window, no rate points */
    uint8_t suspect_score;    /* IDLE -> SUSPECT */
    uint8_t attack_score;     /* -> ATTACK */
    uint8_t escalate_windows; /* consecutive suspect windows -> ATTACK */
    uint8_t clear_windows;    /* quiet observed windows -> IDLE */
    uint16_t seq_gap;         /* forward seq distance counted as anomalous */
    uint8_t rssi_delta_db;    /* |kill RSSI - beacon RSSI| counted as anomalous */
    uint32_t update_interval_ms;
    uint8_t chan_flood_min_bssids;
    uint32_t twin_recent_ms;  /* protected namesake must be this fresh */
    uint32_t twin_hold_ms;    /* ATTACK hold and repeat interval for a fake AP */
    uint32_t clone_window_ms; /* both versions of a BSSID must reappear within this */
    uint32_t clone_hold_ms;   /* ATTACK hold and repeat interval for a cloned BSSID */
    uint32_t karma_window_ms; /* names answered by one transmitter are counted over this */
    uint8_t karma_min_ssids;  /* this many names = karma (clamped to 2..WIDS_KARMA_NAMES) */
    uint32_t karma_hold_ms;   /* ATTACK hold and repeat interval for karma */
    uint32_t unknown_hold_ms; /* hold and repeat interval for an unknown AP */
    uint32_t unknown_kill_ms; /* a deauth attack this recent escalates it to ATTACK */
} wids_det_cfg_t;

void wids_det_cfg_default(wids_det_cfg_t *c);

typedef enum {
    WIDS_ST_IDLE = 0,
    WIDS_ST_SUSPECT,
    WIDS_ST_ATTACK,
} wids_state_t;

/* Evidence flags reported with every event */
enum {
    WIDS_F_RATE_WARN = 1u << 0,
    WIDS_F_RATE_CRIT = 1u << 1,
    WIDS_F_BCAST = 1u << 2,
    WIDS_F_UNPROT_PMF = 1u << 3,
    WIDS_F_SEQ = 1u << 4,
    WIDS_F_RSSI = 1u << 5,
    WIDS_F_PERSIST = 1u << 6,
    WIDS_F_OPEN_TWIN = 1u << 7, /* open network named like a protected one */
    WIDS_F_CLONE_CH = 1u << 8,  /* one BSSID on two channels */
    WIDS_F_CLONE_SEC = 1u << 9, /* one BSSID both open and protected */
    WIDS_F_KARMA = 1u << 10,    /* answers probes for many names */
    WIDS_F_UNKNOWN_BSSID = 1u << 11, /* trusted name, BSSID not on the list */
    WIDS_F_AFTER_DEAUTH = 1u << 12,  /* follows a deauth attack: escalated */
};

typedef enum {
    WIDS_EV_BURST = 0,       /* one suspicious window; may be benign (AP reboot) */
    WIDS_EV_ATTACK_START,
    WIDS_EV_ATTACK_UPDATE,
    WIDS_EV_ATTACK_END,
    WIDS_EV_CHANNEL_FLOOD,   /* many BSSIDs at once, bssid field is zero */
    WIDS_EV_FAKE_AP,         /* bssid = the suspected copy */
    WIDS_EV_CLONED_AP,       /* bssid = the cloned one; channel/alt_channel = its two versions */
    WIDS_EV_KARMA,           /* bssid = transmitter; ssid left empty: the names are what nearby phones asked for (private) */
    WIDS_EV_UNKNOWN_AP,      /* bssid = not on the trusted list, ssid = the trusted name */
} wids_ev_kind_t;

typedef struct {
    wids_ev_kind_t kind;
    uint64_t t_us;
    uint8_t bssid[WIDS_MAC_LEN];
    char ssid[33];
    uint8_t channel;
    uint8_t score;
    uint16_t flags;
    uint32_t window_frames;   /* unprotected kills in the last window */
    uint32_t window_protected;
    uint32_t fps;             /* last window rate */
    uint32_t episode_frames;
    uint32_t peak_fps;
    uint32_t duration_ms;
    uint8_t n_targets;        /* distinct unicast victims, saturates at 8 */
    bool broadcast_seen;
    uint16_t top_reason;
    wids_pmf_t pmf;
    uint8_t alt_channel;      /* cloned_ap: DS channel of the version heard first */
    uint8_t n_ssids;          /* karma: names answered in karma_window_ms (max WIDS_KARMA_NAMES) */
} wids_event_t;

typedef void (*wids_event_cb)(const wids_event_t *ev, void *ctx);

/* Counters for the window currently being observed (reset every window) */
typedef struct {
    uint32_t frames;       /* all deauth/disassoc */
    uint32_t unprot;       /* without PMF protection */
    uint32_t bcast;        /* unprotected, group-addressed */
    uint32_t unprot_pmfreq;
    uint32_t seq_checked, seq_bad;
    int32_t rssi_sum;
    uint32_t rssi_n;
} wids_win_t;

typedef struct {
    bool used;
    uint8_t bssid[WIDS_MAC_LEN];
    uint8_t channel;
    wids_state_t state;
    wids_win_t w;
    uint8_t consecutive;      /* consecutive windows at/above suspect */
    uint8_t quiet;            /* consecutive observed windows with no kills */
    uint64_t last_frame_us;
    uint64_t ep_start_us;     /* episode = SUSPECT/ATTACK period */
    uint64_t last_update_us;
    uint32_t ep_frames;
    uint32_t peak_fps;
    uint8_t last_score;
    uint16_t ep_flags;
    bool ep_bcast;
    uint8_t n_targets;
    uint8_t targets[WIDS_MAX_TARGETS][WIDS_MAC_LEN];
    uint16_t reason_code[WIDS_REASON_SLOTS];
    uint32_t reason_cnt[WIDS_REASON_SLOTS];
} wids_track_t;

/* "My networks" entry. An all-zero BSSID means name only; an empty name
 * means BSSID only (e.g. an extra mesh node). */
typedef struct {
    uint8_t bssid[WIDS_MAC_LEN];
    char ssid[33];
} wids_trusted_t;

/* A BSSID seen in two versions (DS channel | 0x100 if open). Only BSSIDs
 * whose version changed get one, so 8 is plenty. */
typedef struct {
    bool used;
    uint8_t bssid[WIDS_MAC_LEN];
    uint8_t cur;              /* version slot of the newest frame */
    uint8_t flips;            /* switches between the two versions, saturating */
    uint16_t ver[2];          /* [0] heard first, [1] the newcomer */
    uint64_t ver_us[2];       /* when each version was last heard */
    uint64_t reported_us;
} wids_clone_t;

/* Names (hashed) one transmitter recently answered probes for. */
typedef struct {
    bool used;
    uint8_t bssid[WIDS_MAC_LEN];
    uint32_t name_hash[WIDS_KARMA_NAMES];
    uint64_t name_us[WIDS_KARMA_NAMES]; /* when each was last answered, 0 = empty */
    uint64_t reported_us;
} wids_karma_t;

/* Rate limit for unknown-AP reports (kept out of wids_ap_t to save RAM). */
typedef struct {
    uint8_t bssid[WIDS_MAC_LEN];
    bool escalated;           /* last report carried WIDS_F_AFTER_DEAUTH */
    uint64_t reported_us;     /* 0 = free */
} wids_unknown_t;

typedef struct {
    wids_det_cfg_t cfg;
    wids_aptable_t aps;
    wids_track_t tracks[WIDS_MAX_TRACKS];
    uint64_t last_chflood_us[WIDS_MAX_CHANNEL + 1];
    uint32_t kind_count[WIDS_K_COUNT]; /* cumulative per-subtype counters */
    uint32_t frames_total;
    uint32_t windows_total;
    uint32_t track_overflow;
    uint64_t last_rx_us;     /* time of the newest frame */
    uint64_t fake_until_us;  /* a fake AP (open twin, clone, karma) keeps the state at ATTACK until then */
    uint64_t unknown_until_us;        /* an unknown AP keeps the state at SUSPECT until then */
    uint64_t unknown_attack_until_us; /* ... at ATTACK (it followed a deauth attack) */
    uint64_t kill_attack_us; /* last time a deauth attack was seen (track ATTACK, channel flood) */
    wids_clone_t clones[WIDS_CLONE_SLOTS];
    wids_karma_t karma[WIDS_KARMA_SLOTS];
    wids_unknown_t unknown[WIDS_UNKNOWN_SLOTS];
    wids_trusted_t trusted[WIDS_MAX_TRUSTED];
    uint8_t n_trusted;
    wids_event_cb cb;
    void *cb_ctx;
} wids_detector_t;

void wids_det_init(wids_detector_t *d, const wids_det_cfg_t *cfg, wids_event_cb cb, void *ctx);

/* Feed one received frame (any type). */
void wids_det_on_frame(wids_detector_t *d, const wids_rx_t *rx);

/* Close the observation window for `channel`, which lasted `window_us`. */
void wids_det_on_window_end(wids_detector_t *d, uint8_t channel, uint32_t window_us, uint64_t now_us);

/* "My networks": replace the trusted list with a copy of list[0..n-1]
 * (list may be freed afterwards; n = 0 or list = NULL clears it). Entries
 * past WIDS_MAX_TRUSTED are dropped; returns how many were kept. Clears the
 * unknown-AP holds and report history, so every AP is judged afresh from its
 * next frame: call it when the list changes, not periodically. Not
 * thread-safe: call it from the task that calls wids_det_on_frame. */
size_t wids_det_set_trusted(wids_detector_t *d, const wids_trusted_t *list, size_t n);

/* Highest state across all tracks (drives the status LED). */
wids_state_t wids_det_max_state(const wids_detector_t *d);

const char *wids_ev_name(wids_ev_kind_t k);
const char *wids_state_name(wids_state_t s);
/* Writes "rate_crit,bcast,..." into out; returns out. */
char *wids_flags_str(uint16_t flags, char *out, size_t n);
/* "yes" / "depends-on-client" / "no-pmf" / "unknown" */
const char *wids_effective_str(wids_pmf_t pmf);

#ifdef __cplusplus
}
#endif
