/*
 * pcapio.h — minimal classic-pcap reader/writer (header-only, host only).
 *
 * Supports: microsecond and nanosecond pcap, either byte order.
 * Link types: 105 (raw 802.11) and 127 (802.11 + radiotap).
 * pcapng is not supported: convert with `editcap -F pcap in.pcapng out.pcap`.
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define PCAP_LINKTYPE_80211 105
#define PCAP_LINKTYPE_RADIOTAP 127

typedef struct {
    FILE *fp;
    bool swap;
    bool nanos;
    uint32_t linktype;
} pcap_in_t;

typedef struct {
    uint64_t t_us;
    uint32_t caplen;
    uint32_t origlen;
} pcap_rec_t;

static inline uint32_t pcap_sw32(uint32_t v, bool s)
{
    return s ? ((v >> 24) | ((v >> 8) & 0xff00) | ((v << 8) & 0xff0000) | (v << 24)) : v;
}

/* returns 0 on success, -1 bad file, -2 pcapng, -3 unsupported linktype */
static inline int pcap_open(pcap_in_t *p, const char *path)
{
    memset(p, 0, sizeof(*p));
    p->fp = fopen(path, "rb");
    if (!p->fp) return -1;
    uint32_t h[6];
    if (fread(h, 4, 6, p->fp) != 6) return -1;
    switch (h[0]) {
    case 0xa1b2c3d4: break;
    case 0xd4c3b2a1: p->swap = true; break;
    case 0xa1b23c4d: p->nanos = true; break;
    case 0x4d3cb2a1: p->swap = p->nanos = true; break;
    case 0x0a0d0d0a: return -2;
    default: return -1;
    }
    p->linktype = pcap_sw32(h[5], p->swap) & 0x0fffffff;
    if (p->linktype != PCAP_LINKTYPE_80211 && p->linktype != PCAP_LINKTYPE_RADIOTAP) return -3;
    return 0;
}

/* reads one record into buf (truncating to bufsz); 1 ok, 0 EOF, -1 error */
static inline int pcap_next(pcap_in_t *p, uint8_t *buf, uint32_t bufsz, pcap_rec_t *r)
{
    uint32_t h[4];
    if (fread(h, 4, 4, p->fp) != 4) return 0;
    uint32_t sec = pcap_sw32(h[0], p->swap), frac = pcap_sw32(h[1], p->swap);
    r->caplen = pcap_sw32(h[2], p->swap);
    r->origlen = pcap_sw32(h[3], p->swap);
    r->t_us = (uint64_t)sec * 1000000ull + (p->nanos ? frac / 1000 : frac);
    if (r->caplen > 262144) return -1;
    uint32_t take = r->caplen < bufsz ? r->caplen : bufsz;
    if (fread(buf, 1, take, p->fp) != take) return -1;
    if (r->caplen > take && fseek(p->fp, (long)(r->caplen - take), SEEK_CUR) != 0) return -1;
    r->caplen = take;
    return 1;
}

static inline void pcap_close(pcap_in_t *p)
{
    if (p->fp) fclose(p->fp);
    p->fp = NULL;
}

/* ---- writer (used to build test fixtures) ---- */

static inline FILE *pcap_create(const char *path, uint32_t linktype)
{
    FILE *fp = fopen(path, "wb");
    if (!fp) return NULL;
    uint32_t h[6] = {0xa1b2c3d4, 0x00040002, 0, 0, 65535, linktype};
    fwrite(h, 4, 6, fp);
    return fp;
}

static inline void pcap_write(FILE *fp, uint64_t t_us, const uint8_t *data, uint32_t len)
{
    uint32_t h[4] = {(uint32_t)(t_us / 1000000ull), (uint32_t)(t_us % 1000000ull), len, len};
    fwrite(h, 4, 4, fp);
    fwrite(data, 1, len, fp);
}

/* ---- radiotap: pull flags (FCS present), channel and dBm signal ---- */

typedef struct {
    uint16_t hdr_len;
    bool fcs_at_end;
    bool has_signal;
    int8_t signal_dbm;
    uint16_t freq_mhz;
} radiotap_info_t;

static inline bool radiotap_parse(const uint8_t *b, uint32_t len, radiotap_info_t *ri)
{
    memset(ri, 0, sizeof(*ri));
    if (len < 8 || b[0] != 0) return false;
    ri->hdr_len = (uint16_t)(b[2] | (b[3] << 8));
    if (ri->hdr_len < 8 || ri->hdr_len > len) return false;

    uint32_t present0 = (uint32_t)b[4] | ((uint32_t)b[5] << 8) | ((uint32_t)b[6] << 16) | ((uint32_t)b[7] << 24);
    uint32_t off = 8, word = present0;
    while (word & 0x80000000u) { /* skip extended presence bitmaps */
        if (off + 4 > ri->hdr_len) return false;
        word = (uint32_t)b[off] | ((uint32_t)b[off + 1] << 8) | ((uint32_t)b[off + 2] << 16) | ((uint32_t)b[off + 3] << 24);
        off += 4;
    }
    /* fields of the first namespace, bits 0..5, in order, naturally aligned */
    static const struct { uint8_t align, size; } f[6] = {{8, 8}, {1, 1}, {1, 1}, {2, 4}, {2, 2}, {1, 1}};
    for (int bit = 0; bit < 6; bit++) {
        if (!(present0 & (1u << bit))) continue;
        off = (off + f[bit].align - 1) & ~(uint32_t)(f[bit].align - 1);
        if (off + f[bit].size > ri->hdr_len) return false;
        if (bit == 1) ri->fcs_at_end = (b[off] & 0x10) != 0;
        if (bit == 3) ri->freq_mhz = (uint16_t)(b[off] | (b[off + 1] << 8));
        if (bit == 5) {
            ri->has_signal = true;
            ri->signal_dbm = (int8_t)b[off];
        }
        off += f[bit].size;
    }
    return true;
}

static inline uint8_t freq_to_channel(uint16_t mhz)
{
    if (mhz == 2484) return 14;
    if (mhz >= 2412 && mhz <= 2472) return (uint8_t)((mhz - 2407) / 5);
    if (mhz >= 5000 && mhz <= 5900) return (uint8_t)((mhz - 5000) / 5);
    return 0;
}
