/*
 * wids_zb.c — IEEE 802.15.4 frame reader and per-channel counters for the
 * Zigbee / Thread watcher. Pure C, so test/host runs it on a PC.
 *
 * Only frames the radio already heard come in; nothing here can transmit.
 * Device addresses are skipped over, never stored: networks are counted by
 * (PAN ID, channel).
 */
#include "wids_zb.h"

#include <string.h>

#define FCF_SECURITY 0x0008
#define FCF_PAN_COMPRESS 0x0040
#define FCF_SEQ_SUPPRESS 0x0100 /* frame version 2 only */

#define TYPE_BEACON 0
#define TYPE_DATA 1
#define TYPE_COMMAND 3

#define PAN_BROADCAST 0xFFFF

static uint16_t rd16(const uint8_t *p)
{
    return (uint16_t)(p[0] | (p[1] << 8));
}

/* Bytes an address of this mode takes; mode 1 is reserved (caller rejects). */
static size_t addr_len(unsigned mode)
{
    return mode == 3 ? 8 : mode == 2 ? 2 : 0;
}

/* 6LoWPAN dispatch bytes (RFC 4944 / 6282): 0x41 uncompressed IPv6, then
 * IPHC 0x60-0x7F, mesh 0x80-0xBF and FRAG1 0xC0-0xC7, which run on without a
 * gap, and FRAGN 0xE0-0xE7. Zigbee NWK frames never start with these. */
static bool lowpan_dispatch(uint8_t d)
{
    return d == 0x41 || (d >= 0x60 && d <= 0xC7) || (d >= 0xE0 && d <= 0xE7);
}

/* MAC beacon payload: superframe spec (2), GTS spec (1) [+ directions (1) +
 * 3 per GTS], pending address spec (1) [+ 2 per short, 8 per extended], then
 * the network layer's beacon payload, whose first byte is its protocol ID.
 * Returns -1 if the MAC fields run past the end. */
static int beacon_tech(const uint8_t *p, size_t n)
{
    size_t o = 2;
    if (o + 1 > n) return -1;
    unsigned gts = p[o++] & 0x07u;
    if (gts) o += 1 + 3u * gts;
    if (o + 1 > n) return -1;
    unsigned pend = p[o++];
    o += 2u * (pend & 0x07u) + 8u * ((pend >> 4) & 0x07u);
    if (o > n) return -1;
    if (o == n) return WIDS_ZB_UNKNOWN; /* a plain 802.15.4 beacon with no payload */
    if (p[o] == 0x00) return WIDS_ZB_ZIGBEE;
    if (p[o] == 0x03) return WIDS_ZB_THREAD;
    return WIDS_ZB_UNKNOWN;
}

bool wids_zb_parse(const uint8_t *mpdu, size_t len, wids_zb_frame_t *out)
{
    memset(out, 0, sizeof(*out));
    if (!mpdu || len < 2 + 2) return false; /* frame control + FCS */
    size_t end = len - 2;                    /* the FCS is not looked at */

    uint16_t fc = rd16(mpdu);
    uint8_t type = (uint8_t)(fc & 0x07u);
    bool secured = (fc & FCF_SECURITY) != 0;
    bool pan_compress = (fc & FCF_PAN_COMPRESS) != 0;
    unsigned dst_mode = (fc >> 10) & 3u;
    unsigned version = (fc >> 12) & 3u;
    unsigned src_mode = (fc >> 14) & 3u;
    if (dst_mode == 1 || src_mode == 1) return false;

    /* Walk the header by offsets first, then check once that it fits. The
     * PAN rule is the 2003/2006 one for every version: good enough to group
     * frames by network, and frame version 2 is rare on Zigbee/Thread. */
    size_t o = 2;
    if (!(version == 2 && (fc & FCF_SEQ_SUPPRESS))) o++; /* sequence number */
    size_t dst_pan_at = 0, src_pan_at = 0;               /* 0 = absent (offsets are >= 2) */
    if (dst_mode) {
        dst_pan_at = o;
        o += 2 + addr_len(dst_mode);
    }
    if (src_mode) {
        if (!pan_compress) {
            src_pan_at = o;
            o += 2;
        }
        o += addr_len(src_mode);
    }
    if (o > end) return false;

    const uint8_t *pl = mpdu + o;
    size_t pn = end - o;
    int tech = WIDS_ZB_UNKNOWN;
    if (type == TYPE_BEACON) {
        if (!secured) {
            tech = beacon_tech(pl, pn);
            if (tech < 0) return false;
        }
    } else if (secured) {
        /* Zigbee leaves MAC security off and encrypts at its own NWK layer;
         * Thread secures data and commands at the MAC. */
        if (type == TYPE_DATA || type == TYPE_COMMAND) tech = WIDS_ZB_THREAD;
    } else if (type == TYPE_DATA) {
        /* 6LoWPAN first: its dispatch bytes are what Thread carries, and they
         * can also happen to look like a NWK frame control. */
        if (pn >= 1 && lowpan_dispatch(pl[0])) tech = WIDS_ZB_THREAD;
        else if (pn >= 2 && ((rd16(pl) >> 2) & 0x0Fu) == 2) tech = WIDS_ZB_ZIGBEE; /* NWK version 2 */
    }

    out->type = type;
    out->secured = secured;
    if (dst_pan_at) {
        out->has_pan = true;
        out->pan = rd16(mpdu + dst_pan_at);
    } else if (src_pan_at) {
        out->has_pan = true;
        out->pan = rd16(mpdu + src_pan_at);
    }
    out->tech = (wids_zb_tech_t)tech;
    return true;
}

void wids_zb_init(wids_zb_t *z)
{
    memset(z, 0, sizeof(*z));
    for (int i = 0; i < WIDS_ZB_CHANNELS; i++) {
        z->rssi[i] = -128;
        z->noise[i] = -128;
    }
}

static bool channel_ok(uint8_t channel)
{
    return channel >= WIDS_ZB_CH_FIRST && channel <= WIDS_ZB_CH_LAST;
}

/* The net for (pan, channel), else a new one; when full, the one heard
 * longest ago makes room. The same PAN on two channels is two networks. */
static wids_zb_net_t *net_entry(wids_zb_t *z, uint16_t pan, uint8_t channel, bool *is_new)
{
    *is_new = false;
    for (int i = 0; i < z->n_nets; i++)
        if (z->nets[i].pan == pan && z->nets[i].channel == channel) return &z->nets[i];
    *is_new = true;
    if (z->n_nets < WIDS_ZB_NETS) return &z->nets[z->n_nets++];
    wids_zb_net_t *oldest = &z->nets[0];
    for (int i = 1; i < WIDS_ZB_NETS; i++)
        if (z->nets[i].last_s < oldest->last_s) oldest = &z->nets[i];
    return oldest;
}

void wids_zb_add(wids_zb_t *z, uint32_t now_s, uint8_t channel, int8_t rssi,
                 const uint8_t *mpdu, size_t len)
{
    if (!channel_ok(channel)) return;
    int c = channel - WIDS_ZB_CH_FIRST;
    /* Counted before parsing: a frame we cannot decode still means the
     * channel is busy. */
    z->frames[c]++;
    if (rssi > z->rssi[c]) z->rssi[c] = rssi;

    wids_zb_frame_t f;
    if (!wids_zb_parse(mpdu, len, &f)) return;
    if (f.tech == WIDS_ZB_ZIGBEE) z->zigbee++;
    else if (f.tech == WIDS_ZB_THREAD) z->thread++;
    else z->unknown++;

    /* 0xFFFF is "every PAN" (a scanning device's beacon request), not a network. */
    if (!f.has_pan || f.pan == PAN_BROADCAST) return;
    bool is_new;
    wids_zb_net_t *n = net_entry(z, f.pan, channel, &is_new);
    if (is_new) {
        memset(n, 0, sizeof(*n));
        n->pan = f.pan;
        n->channel = channel;
        n->rssi = rssi;
    }
    n->frames++;
    if (rssi > n->rssi) n->rssi = rssi;
    n->last_s = now_s;
    /* A sleepy device's data-request poll says nothing about the stack; it
     * must not erase what an earlier beacon or data frame told us. */
    if (f.tech != WIDS_ZB_UNKNOWN) n->tech = (uint8_t)f.tech;
}

void wids_zb_noise(wids_zb_t *z, uint8_t channel, int8_t dbm)
{
    if (!channel_ok(channel)) return;
    z->noise[channel - WIDS_ZB_CH_FIRST] = dbm;
}

void wids_zb_count(const wids_zb_t *z, uint32_t now_s, uint32_t window_s,
                   uint16_t *zigbee, uint16_t *thread, uint16_t *unknown)
{
    uint16_t n[3] = {0, 0, 0};
    for (int i = 0; i < z->n_nets && i < WIDS_ZB_NETS; i++) {
        const wids_zb_net_t *net = &z->nets[i];
        /* age, not now_s - window_s: right after boot now_s < window_s and
         * the subtraction would wrap and hide every network. */
        uint32_t a = now_s > net->last_s ? now_s - net->last_s : 0;
        if (a >= window_s) continue;
        n[net->tech <= WIDS_ZB_THREAD ? net->tech : WIDS_ZB_UNKNOWN]++;
    }
    if (zigbee) *zigbee = n[WIDS_ZB_ZIGBEE];
    if (thread) *thread = n[WIDS_ZB_THREAD];
    if (unknown) *unknown = n[WIDS_ZB_UNKNOWN];
}
