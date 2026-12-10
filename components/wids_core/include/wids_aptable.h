/*
 * wids_aptable.h — table of access points learned from beacons/probe responses.
 *
 * The detector needs a baseline for each BSSID before it can call a deauth
 * "spoofed": does this network require PMF, what RSSI do its real beacons
 * arrive at, and what sequence number did its last real frame carry.
 */
#pragma once

#include "wids_frame.h"

#ifdef __cplusplus
extern "C" {
#endif

#ifndef WIDS_MAX_APS
#define WIDS_MAX_APS 64
#endif

typedef enum {
    WIDS_PMF_UNKNOWN = 0, /* never saw a beacon for this BSSID */
    WIDS_PMF_OFF,         /* open, WEP, WPA1, or RSN without MFPC */
    WIDS_PMF_OPTIONAL,    /* MFPC=1, MFPR=0: depends on each client */
    WIDS_PMF_REQUIRED,    /* MFPR=1 or SAE/OWE-only (WPA3) */
} wids_pmf_t;

typedef struct {
    bool used;
    uint8_t bssid[WIDS_MAC_LEN];
    char ssid[33];
    uint8_t channel;        /* from DS Parameter Set, else rx channel */
    wids_pmf_t pmf;
    uint32_t akm_mask;
    bool has_rsn, has_wpa1, privacy;
    int16_t rssi_q4;        /* EWMA of beacon RSSI, dBm * 16 */
    uint32_t rssi_n;
    uint16_t last_seq;      /* sequence number of the last real beacon */
    uint64_t last_seq_us;
    bool seq_valid;
    uint64_t last_seen_us;
    uint32_t beacons;
    uint16_t ds_ver;        /* clone check: DS channel | 0x100 if open, of the last frame
                               with a DS Parameter Set; 0 = none. Kept by the detector. */
    uint64_t twin_reported_us; /* last fake-AP report naming this BSSID, 0 = never */
} wids_ap_t;

typedef struct {
    wids_ap_t ap[WIDS_MAX_APS];
} wids_aptable_t;

void wids_aptable_init(wids_aptable_t *t);

/* Feed a parsed beacon / probe response. Returns the entry, or NULL. */
wids_ap_t *wids_aptable_update(wids_aptable_t *t, const wids_frame_t *f, const wids_rx_t *rx);

wids_ap_t *wids_aptable_find(wids_aptable_t *t, const uint8_t bssid[WIDS_MAC_LEN]);
size_t wids_aptable_count(const wids_aptable_t *t);

wids_pmf_t wids_pmf_from_frame(const wids_frame_t *f);
const char *wids_pmf_name(wids_pmf_t p);
const char *wids_security_label(const wids_ap_t *ap);

static inline int wids_ap_rssi(const wids_ap_t *ap)
{
    return ap->rssi_q4 / 16;
}

#ifdef __cplusplus
}
#endif
