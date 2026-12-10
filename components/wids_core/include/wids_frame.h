/*
 * wids_frame.h — 802.11 frame parsing and classification.
 *
 * Pure C, no ESP-IDF dependencies: the same code runs on the ESP32-C6 and on a
 * Linux/macOS host (unit tests, pcap replay). Every parser here is
 * bounds-checked, because the input is radio data from anyone in range.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define WIDS_MAC_LEN 6

/* What the classifier decided a frame is. Management subtypes get their own
 * bucket; control/data frames are only counted. */
typedef enum {
    WIDS_K_ASSOC_REQ = 0,
    WIDS_K_ASSOC_RESP,
    WIDS_K_REASSOC_REQ,
    WIDS_K_REASSOC_RESP,
    WIDS_K_PROBE_REQ,
    WIDS_K_PROBE_RESP,
    WIDS_K_BEACON,
    WIDS_K_AUTH,
    WIDS_K_DEAUTH,
    WIDS_K_DISASSOC,
    WIDS_K_ACTION,
    WIDS_K_OTHER,     /* other mgmt subtypes, extension frames */
    WIDS_K_CTRL,
    WIDS_K_DATA,
    WIDS_K_MALFORMED, /* failed validation (too short, bad version) */
    WIDS_K_COUNT
} wids_kind_t;

/* One received frame as handed over by the radio (or by a pcap file). */
typedef struct {
    uint64_t t_us;        /* monotonic receive time, microseconds */
    int8_t rssi;          /* dBm */
    uint8_t channel;      /* channel the receiver was tuned to */
    const uint8_t *data;  /* starts at the 802.11 Frame Control field, no FCS */
    uint16_t len;         /* bytes available at data (may be a truncated snap) */
} wids_rx_t;

/* Everything the detector needs from one frame. */
typedef struct {
    wids_kind_t kind;
    uint8_t type;         /* 0 mgmt, 1 ctrl, 2 data, 3 extension */
    uint8_t subtype;
    bool protected_bit;   /* FC "Protected Frame" bit (encrypted body) */
    bool to_ds, from_ds, retry, order;
    uint8_t addr1[WIDS_MAC_LEN]; /* receiver / destination */
    uint8_t addr2[WIDS_MAC_LEN]; /* transmitter / source */
    uint8_t addr3[WIDS_MAC_LEN]; /* BSSID for management frames */
    uint16_t seq;         /* 12-bit sequence number */

    /* deauth / disassoc */
    uint16_t reason;      /* 0 if unreadable (encrypted body) */
    bool has_mmie;        /* Management MIC element present (802.11w BIP) */

    /* beacon / probe response / probe request */
    bool has_ssid;
    uint8_t ssid_len;
    char ssid[33];        /* NUL-terminated, raw bytes (may be non-UTF-8) */
    uint8_t ds_channel;   /* DS Parameter Set channel, 0 if absent */
    bool privacy;         /* capability "Privacy" bit */
    bool has_rsn;
    bool rsn_caps_present;
    uint16_t rsn_caps;
    uint32_t akm_mask;    /* bit n set = AKM suite 00-0F-AC:n advertised */
    bool has_wpa1;        /* legacy WPA vendor element */
} wids_frame_t;

/* Parse and classify. Returns false (and kind = WIDS_K_MALFORMED) when the
 * frame cannot be trusted structurally. Never reads past buf[len-1]. */
bool wids_parse(const uint8_t *buf, size_t len, wids_frame_t *out);

const char *wids_kind_name(wids_kind_t k);

bool wids_mac_is_bcast(const uint8_t *m);
bool wids_mac_is_group(const uint8_t *m); /* broadcast or multicast */
bool wids_mac_eq(const uint8_t *a, const uint8_t *b);
void wids_mac_fmt(const uint8_t *m, char out[18]);

/* RSN capability bits (IEEE 802.11-2020 9.4.2.24.4) */
#define WIDS_RSN_CAP_MFPR (1u << 6) /* Management Frame Protection Required */
#define WIDS_RSN_CAP_MFPC (1u << 7) /* Management Frame Protection Capable */

#ifdef __cplusplus
}
#endif
