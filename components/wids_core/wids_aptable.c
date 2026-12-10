/*
 * wids_aptable.c — AP baseline table (LRU replacement when full).
 */
#include "wids_aptable.h"

#include <string.h>

/* AKM suite numbers, IEEE 802.11-2020 Table 9-151 */
#define AKM(n) (1u << (n))
#define AKM_SAE_FAMILY (AKM(8) | AKM(9) | AKM(24) | AKM(25)) /* SAE, FT-SAE, SAE-EXT-KEY, FT-SAE-EXT-KEY */
#define AKM_OWE AKM(18)
#define AKM_PSK_FAMILY (AKM(2) | AKM(4) | AKM(6))          /* PSK, FT-PSK, PSK-SHA256 */
#define AKM_ENT_FAMILY (AKM(1) | AKM(3) | AKM(5) | AKM(11) | AKM(12) | AKM(13))

void wids_aptable_init(wids_aptable_t *t)
{
    memset(t, 0, sizeof(*t));
}

wids_pmf_t wids_pmf_from_frame(const wids_frame_t *f)
{
    if (!f->has_rsn) {
        return WIDS_PMF_OFF; /* PMF only exists inside RSN */
    }
    const bool mfpr = f->rsn_caps_present && (f->rsn_caps & WIDS_RSN_CAP_MFPR);
    const bool mfpc = f->rsn_caps_present && (f->rsn_caps & WIDS_RSN_CAP_MFPC);
    const uint32_t pmf_mandatory_akms = AKM_SAE_FAMILY | AKM_OWE;
    const bool only_mandatory = f->akm_mask && !(f->akm_mask & ~pmf_mandatory_akms);
    if (mfpr || only_mandatory) {
        return WIDS_PMF_REQUIRED;
    }
    if (mfpc) {
        return WIDS_PMF_OPTIONAL;
    }
    return WIDS_PMF_OFF;
}

const char *wids_pmf_name(wids_pmf_t p)
{
    switch (p) {
    case WIDS_PMF_OFF: return "off";
    case WIDS_PMF_OPTIONAL: return "optional";
    case WIDS_PMF_REQUIRED: return "required";
    default: return "unknown";
    }
}

const char *wids_security_label(const wids_ap_t *ap)
{
    if (!ap->has_rsn) {
        if (ap->has_wpa1) return "WPA1";
        return ap->privacy ? "WEP" : "OPEN";
    }
    const uint32_t m = ap->akm_mask;
    if (m & AKM_OWE) return "OWE";
    if ((m & AKM_SAE_FAMILY) && (m & AKM_PSK_FAMILY)) return "WPA2/WPA3";
    if (m & AKM_SAE_FAMILY) return "WPA3-SAE";
    if (m & AKM_ENT_FAMILY) return "ENTERPRISE";
    if (m & AKM_PSK_FAMILY) return "WPA2-PSK";
    return "RSN";
}

wids_ap_t *wids_aptable_find(wids_aptable_t *t, const uint8_t bssid[WIDS_MAC_LEN])
{
    for (int i = 0; i < WIDS_MAX_APS; i++) {
        if (t->ap[i].used && wids_mac_eq(t->ap[i].bssid, bssid)) {
            return &t->ap[i];
        }
    }
    return NULL;
}

size_t wids_aptable_count(const wids_aptable_t *t)
{
    size_t n = 0;
    for (int i = 0; i < WIDS_MAX_APS; i++) {
        n += t->ap[i].used ? 1 : 0;
    }
    return n;
}

static wids_ap_t *slot_for(wids_aptable_t *t, const uint8_t *bssid)
{
    wids_ap_t *free_slot = NULL;
    wids_ap_t *oldest = NULL;
    for (int i = 0; i < WIDS_MAX_APS; i++) {
        wids_ap_t *a = &t->ap[i];
        if (a->used && wids_mac_eq(a->bssid, bssid)) {
            return a;
        }
        if (!a->used) {
            if (!free_slot) free_slot = a;
        } else if (!oldest || a->last_seen_us < oldest->last_seen_us) {
            oldest = a;
        }
    }
    wids_ap_t *a = free_slot ? free_slot : oldest;
    if (a) {
        memset(a, 0, sizeof(*a));
        a->used = true;
        memcpy(a->bssid, bssid, WIDS_MAC_LEN);
    }
    return a;
}

wids_ap_t *wids_aptable_update(wids_aptable_t *t, const wids_frame_t *f, const wids_rx_t *rx)
{
    if (f->kind != WIDS_K_BEACON && f->kind != WIDS_K_PROBE_RESP) {
        return NULL;
    }
    wids_ap_t *a = slot_for(t, f->addr3);
    if (!a) {
        return NULL;
    }
    if (f->has_ssid && f->ssid_len > 0) {
        memcpy(a->ssid, f->ssid, sizeof(a->ssid));
    }
    a->channel = f->ds_channel ? f->ds_channel : rx->channel;
    a->has_rsn = f->has_rsn;
    a->has_wpa1 = f->has_wpa1;
    a->privacy = f->privacy;
    a->akm_mask = f->akm_mask;
    a->pmf = wids_pmf_from_frame(f);
    a->last_seen_us = rx->t_us;

    /* Only frames the AP itself transmitted (addr2 == BSSID) are a valid
     * baseline for RSSI and sequence numbers. */
    if (wids_mac_eq(f->addr2, f->addr3)) {
        if (a->rssi_n == 0) {
            a->rssi_q4 = (int16_t)(rx->rssi * 16);
        } else {
            /* EWMA, alpha = 1/8, in fixed point */
            a->rssi_q4 = (int16_t)(a->rssi_q4 + ((rx->rssi * 16) - a->rssi_q4) / 8);
        }
        a->rssi_n++;
        if (f->kind == WIDS_K_BEACON) {
            a->last_seq = f->seq;
            a->last_seq_us = rx->t_us;
            a->seq_valid = true;
            a->beacons++;
        }
    }
    return a;
}
