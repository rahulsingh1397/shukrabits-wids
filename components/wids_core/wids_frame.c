/*
 * wids_frame.c — bounds-checked 802.11 header + information-element parsing.
 */
#include "wids_frame.h"

#include <stdio.h>
#include <string.h>

/* Element IDs we care about */
#define IE_SSID 0
#define IE_DS_PARAMS 3
#define IE_RSN 48
#define IE_MMIE 76
#define IE_VENDOR 221

static inline uint16_t rd16le(const uint8_t *p)
{
    return (uint16_t)(p[0] | ((uint16_t)p[1] << 8));
}

bool wids_mac_is_bcast(const uint8_t *m)
{
    for (int i = 0; i < WIDS_MAC_LEN; i++) {
        if (m[i] != 0xff) {
            return false;
        }
    }
    return true;
}

bool wids_mac_is_group(const uint8_t *m)
{
    return (m[0] & 0x01) != 0; /* I/G bit */
}

bool wids_mac_eq(const uint8_t *a, const uint8_t *b)
{
    return memcmp(a, b, WIDS_MAC_LEN) == 0;
}

void wids_mac_fmt(const uint8_t *m, char out[18])
{
    snprintf(out, 18, "%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5]);
}

const char *wids_kind_name(wids_kind_t k)
{
    static const char *const names[WIDS_K_COUNT] = {
        "assoc_req", "assoc_resp", "reassoc_req", "reassoc_resp", "probe_req",
        "probe_resp", "beacon", "auth", "deauth", "disassoc", "action",
        "other", "ctrl", "data", "malformed",
    };
    return (k < WIDS_K_COUNT) ? names[k] : "?";
}

/* RSN element body: version, group cipher, pairwise list, AKM list, caps.
 * Each step checks that the bytes exist before reading them. */
static void parse_rsn(const uint8_t *v, size_t len, wids_frame_t *f)
{
    size_t o = 0;
    f->has_rsn = true;

    if (len < o + 2) return;          /* version */
    o += 2;
    if (len < o + 4) return;          /* group data cipher suite */
    o += 4;
    if (len < o + 2) return;          /* pairwise suite count */
    uint16_t pc = rd16le(v + o);
    o += 2;
    if (pc > (len - o) / 4) return;   /* overflow-safe length check */
    o += (size_t)pc * 4;
    if (len < o + 2) return;          /* AKM suite count */
    uint16_t ac = rd16le(v + o);
    o += 2;
    if (ac > (len - o) / 4) return;
    for (uint16_t i = 0; i < ac; i++, o += 4) {
        const uint8_t *s = v + o;
        if (s[0] == 0x00 && s[1] == 0x0f && s[2] == 0xac && s[3] < 32) {
            f->akm_mask |= (1u << s[3]);
        }
    }
    if (len < o + 2) return;          /* RSN capabilities are optional */
    f->rsn_caps = rd16le(v + o);
    f->rsn_caps_present = true;
}

static void parse_ies(const uint8_t *p, size_t n, wids_frame_t *f)
{
    size_t o = 0;
    while (o + 2 <= n) {
        uint8_t id = p[o];
        uint8_t l = p[o + 1];
        if (o + 2 + (size_t)l > n) {
            break; /* truncated element: stop, keep what we have */
        }
        const uint8_t *v = p + o + 2;
        switch (id) {
        case IE_SSID:
            if (!f->has_ssid) {
                f->has_ssid = true;
                f->ssid_len = (l > 32) ? 32 : l;
                memcpy(f->ssid, v, f->ssid_len);
                f->ssid[f->ssid_len] = '\0';
            }
            break;
        case IE_DS_PARAMS:
            if (l >= 1) {
                f->ds_channel = v[0];
            }
            break;
        case IE_RSN:
            if (!f->has_rsn) {
                parse_rsn(v, l, f);
            }
            break;
        case IE_MMIE:
            /* BIP-CMAC-128 MMIE is 16 bytes; GMAC/CMAC-256 variants are 24 */
            if (l == 16 || l == 24) {
                f->has_mmie = true;
            }
            break;
        case IE_VENDOR:
            if (l >= 4 && v[0] == 0x00 && v[1] == 0x50 && v[2] == 0xf2 && v[3] == 0x01) {
                f->has_wpa1 = true;
            }
            break;
        default:
            break;
        }
        o += 2 + (size_t)l;
    }
}

bool wids_parse(const uint8_t *b, size_t len, wids_frame_t *f)
{
    memset(f, 0, sizeof(*f));
    f->kind = WIDS_K_MALFORMED;

    if (b == NULL || len < 2) {
        return false;
    }
    const uint8_t fc0 = b[0];
    const uint8_t fc1 = b[1];
    if ((fc0 & 0x03) != 0) {
        return false; /* protocol version must be 0 */
    }
    f->type = (fc0 >> 2) & 0x03;
    f->subtype = (fc0 >> 4) & 0x0f;
    f->to_ds = (fc1 & 0x01) != 0;
    f->from_ds = (fc1 & 0x02) != 0;
    f->retry = (fc1 & 0x08) != 0;
    f->protected_bit = (fc1 & 0x40) != 0;
    f->order = (fc1 & 0x80) != 0;

    if (f->type == 1) {
        f->kind = WIDS_K_CTRL;
        return true;
    }
    if (f->type == 3) {
        f->kind = WIDS_K_OTHER;
        return true;
    }
    if (len < 24) {
        return false; /* mgmt and data both carry a 24-byte base header */
    }
    memcpy(f->addr1, b + 4, WIDS_MAC_LEN);
    memcpy(f->addr2, b + 10, WIDS_MAC_LEN);
    memcpy(f->addr3, b + 16, WIDS_MAC_LEN);
    f->seq = rd16le(b + 22) >> 4;

    if (f->type == 2) {
        f->kind = WIDS_K_DATA;
        return true;
    }

    /* Management frame. With the Order bit set, an HT/HE Control field
     * (+HTC, 4 bytes) follows the sequence control field. */
    const size_t hdr = 24 + (f->order ? 4 : 0);
    if (len < hdr) {
        return false;
    }
    const uint8_t *body = b + hdr;
    const size_t blen = len - hdr;

    switch (f->subtype) {
    case 0:  f->kind = WIDS_K_ASSOC_REQ; break;
    case 1:  f->kind = WIDS_K_ASSOC_RESP; break;
    case 2:  f->kind = WIDS_K_REASSOC_REQ; break;
    case 3:  f->kind = WIDS_K_REASSOC_RESP; break;
    case 4:
        f->kind = WIDS_K_PROBE_REQ;
        parse_ies(body, blen, f);
        break;
    case 5:
    case 8:
        /* fixed fields: timestamp(8) + beacon interval(2) + capability(2) */
        if (blen < 12) {
            f->kind = WIDS_K_MALFORMED;
            return false;
        }
        f->kind = (f->subtype == 8) ? WIDS_K_BEACON : WIDS_K_PROBE_RESP;
        f->privacy = (rd16le(body + 10) & 0x0010) != 0;
        parse_ies(body + 12, blen - 12, f);
        break;
    case 10:
    case 12:
        f->kind = (f->subtype == 12) ? WIDS_K_DEAUTH : WIDS_K_DISASSOC;
        if (!f->protected_bit) {
            /* Unicast + PMF => Protected bit set and body encrypted (CCMP):
             * reason unreadable. Broadcast + PMF => body in clear plus an
             * MMIE carrying the BIP integrity check. */
            if (blen >= 2) {
                f->reason = rd16le(body);
                parse_ies(body + 2, blen - 2, f);
            }
        }
        break;
    case 11: f->kind = WIDS_K_AUTH; break;
    case 13:
    case 14: f->kind = WIDS_K_ACTION; break;
    default: f->kind = WIDS_K_OTHER; break;
    }
    return true;
}
