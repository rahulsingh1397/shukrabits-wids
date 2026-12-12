/*
 * wids_ir.c — infrared remote protocols: encode a code to mark/space timings
 * and recognise measured timings. Nothing here touches hardware.
 *
 * NEC, Samsung32 and Kaseikyo are "pulse distance": every bit is the same
 * short mark, and the space after it says 0 (short) or 1 (long). Sony SIRC is
 * "pulse width": the mark length says 0 or 1. Philips RC5 is Manchester: each
 * bit is half dark, half lit, and the order says 0 or 1.
 */
#include "wids_ir.h"

#include <string.h>

typedef struct {
    uint16_t hdr_mark, hdr_space;
    uint16_t one_mark, one_space, zero_mark, zero_space;
    uint16_t stop_mark; /* 0: no stop mark (Sony) */
    uint32_t carrier_hz;
} pulse_fmt_t;

static const pulse_fmt_t NEC_FMT = {9000, 4500, 560, 1690, 560, 560, 560, 38000};
static const pulse_fmt_t SAMSUNG_FMT = {4500, 4500, 560, 1690, 560, 560, 560, 38000};
static const pulse_fmt_t SONY_FMT = {2400, 600, 1200, 600, 600, 600, 0, 40000};
static const pulse_fmt_t KASEIKYO_FMT = {3456, 1728, 432, 1296, 432, 432, 432, 37000};
#define RC5_HALF 889

/* `bits` bits of `v`, low bit first (msb_first: high bit first). */
static size_t pulse_encode(const pulse_fmt_t *f, uint64_t v, int bits, bool msb_first, uint16_t *dur, size_t max)
{
    const size_t need = 2 + 2 * (size_t)bits + (f->stop_mark ? 1 : 0) - (f->stop_mark ? 0 : 1);
    if (need > max) return 0;
    size_t n = 0;
    dur[n++] = f->hdr_mark;
    dur[n++] = f->hdr_space;
    for (int i = 0; i < bits; i++) {
        const int b = msb_first ? bits - 1 - i : i;
        const bool one = (v >> b) & 1;
        dur[n++] = one ? f->one_mark : f->zero_mark;
        if (i < bits - 1 || f->stop_mark) dur[n++] = one ? f->one_space : f->zero_space;
    }
    if (f->stop_mark) dur[n++] = f->stop_mark;
    return n;
}

/* Philips RC5: 14 bits, high bit first, each bit two halves of 889 us. A 1 is
 * dark then lit, a 0 lit then dark. The leading dark half is dropped (it is
 * just idle) and equal neighbouring halves merge into one longer mark/space. */
static size_t rc5_encode(uint16_t addr, uint32_t cmd, uint16_t *dur, size_t max)
{
    const uint32_t frame = (1u << 13) | ((cmd & 0x40) ? 0 : 1u << 12) /* field bit: inverted cmd bit 6 */
                           | ((uint32_t)(addr & 0x1F) << 6) | (cmd & 0x3F); /* toggle bit 11 stays 0 */
    size_t n = 0;
    int level = 0; /* 0 dark, 1 lit; nothing written until the first lit half */
    for (int i = 13; i >= 0; i--) {
        const int one = (frame >> i) & 1;
        const int halves[2] = {one ? 0 : 1, one ? 1 : 0};
        for (int h = 0; h < 2; h++) {
            if (n == 0 && halves[h] == 0) continue;
            if (n > 0 && halves[h] == level) {
                dur[n - 1] = (uint16_t)(dur[n - 1] + RC5_HALF);
            } else {
                if (n >= max) return 0;
                dur[n++] = RC5_HALF;
                level = halves[h];
            }
        }
    }
    if (level == 0) n--; /* end on a mark: a trailing dark half is just idle */
    return n;
}

size_t wids_ir_encode(const wids_ir_code_t *c, uint16_t *dur, size_t max, uint32_t *carrier_hz, uint8_t *frames)
{
    *frames = 1;
    switch (c->proto) {
    case WIDS_IR_NEC: {
        const uint32_t a = c->addr > 0xFF ? c->addr : (uint32_t)(c->addr | ((~c->addr & 0xFFu) << 8));
        const uint32_t cmd = c->cmd & 0xFF;
        *carrier_hz = NEC_FMT.carrier_hz;
        return pulse_encode(&NEC_FMT, a | (cmd << 16) | ((~cmd & 0xFFu) << 24), 32, false, dur, max);
    }
    case WIDS_IR_SAMSUNG: {
        const uint32_t a = c->addr & 0xFF, cmd = c->cmd & 0xFF;
        *carrier_hz = SAMSUNG_FMT.carrier_hz;
        return pulse_encode(&SAMSUNG_FMT, a | (a << 8) | (cmd << 16) | ((~cmd & 0xFFu) << 24), 32, false, dur, max);
    }
    case WIDS_IR_SONY: {
        const int bits = c->bits == 15 || c->bits == 20 ? c->bits : 12;
        *carrier_hz = SONY_FMT.carrier_hz;
        *frames = 3; /* Sony sets act only on a code seen three times */
        return pulse_encode(&SONY_FMT, (c->cmd & 0x7F) | ((uint64_t)c->addr << 7), bits, false, dur, max);
    }
    case WIDS_IR_RC5:
        *carrier_hz = 36000;
        return rc5_encode(c->addr, c->cmd, dur, max);
    case WIDS_IR_KASEIKYO:
        *carrier_hz = KASEIKYO_FMT.carrier_hz;
        return pulse_encode(&KASEIKYO_FMT, ((uint64_t)c->addr << 32) | c->cmd, 48, true, dur, max);
    default:
        return 0;
    }
}

/* Within 25% + 150 us: wide enough for receiver distortion, narrow enough that
 * a 560 us space never passes for a 1690 us one. */
static bool near(uint16_t d, uint16_t ref)
{
    const int margin = ref / 4 + 150;
    return (int)d >= (int)ref - margin && (int)d <= (int)ref + margin;
}

static bool pulse_decode(const pulse_fmt_t *f, const uint16_t *dur, size_t n, int bits, bool msb_first, uint64_t *v)
{
    const size_t want = 2 + 2 * (size_t)bits + (f->stop_mark ? 1 : 0) - (f->stop_mark ? 0 : 1);
    if (n != want || !near(dur[0], f->hdr_mark) || !near(dur[1], f->hdr_space)) return false;
    *v = 0;
    for (int i = 0; i < bits; i++) {
        const uint16_t mark = dur[2 + 2 * i];
        bool one;
        if (f->one_mark != f->zero_mark) { /* pulse width: the mark decides */
            if (near(mark, f->one_mark)) one = true;
            else if (near(mark, f->zero_mark)) one = false;
            else return false;
        } else {
            if (!near(mark, f->one_mark)) return false;
            const uint16_t space = dur[3 + 2 * i];
            if (near(space, f->one_space)) one = true;
            else if (near(space, f->zero_space)) one = false;
            else return false;
        }
        const int b = msb_first ? bits - 1 - i : i;
        if (one) *v |= (uint64_t)1 << b;
    }
    return true;
}

bool wids_ir_decode(const uint16_t *dur, size_t n, wids_ir_code_t *out)
{
    memset(out, 0, sizeof *out);
    uint64_t v;
    if (pulse_decode(&NEC_FMT, dur, n, 32, false, &v)) {
        const uint8_t b0 = v & 0xFF, b1 = (v >> 8) & 0xFF, cmd = (v >> 16) & 0xFF, inv = (v >> 24) & 0xFF;
        if ((uint8_t)~cmd != inv) return false; /* not NEC after all: keep it RAW */
        out->proto = WIDS_IR_NEC;
        out->addr = (uint16_t)((uint8_t)~b0 == b1 ? b0 : (b0 | (b1 << 8))); /* inverted copy: 8-bit address */
        out->cmd = cmd;
        return true;
    }
    if (pulse_decode(&SAMSUNG_FMT, dur, n, 32, false, &v)) {
        const uint8_t a0 = v & 0xFF, a1 = (v >> 8) & 0xFF, cmd = (v >> 16) & 0xFF, inv = (v >> 24) & 0xFF;
        if (a0 != a1 || (uint8_t)~cmd != inv) return false;
        out->proto = WIDS_IR_SAMSUNG;
        out->addr = a0;
        out->cmd = cmd;
        return true;
    }
    static const int SONY_BITS[3] = {12, 15, 20};
    for (int i = 0; i < 3; i++) {
        if (pulse_decode(&SONY_FMT, dur, n, SONY_BITS[i], false, &v)) {
            out->proto = WIDS_IR_SONY;
            out->bits = (uint8_t)SONY_BITS[i];
            out->cmd = (uint32_t)(v & 0x7F);
            out->addr = (uint16_t)(v >> 7);
            return true;
        }
    }
    if (pulse_decode(&KASEIKYO_FMT, dur, n, 48, true, &v)) {
        out->proto = WIDS_IR_KASEIKYO;
        out->addr = (uint16_t)(v >> 32);
        out->cmd = (uint32_t)v;
        return true;
    }
    return false;
}

const char *wids_ir_proto_name(uint8_t proto)
{
    static const char *const NAME[] = {"Raw", "NEC", "Samsung", "Sony", "RC5", "Panasonic"};
    return proto < sizeof NAME / sizeof NAME[0] ? NAME[proto] : "Raw";
}

const wids_ir_code_t WIDS_IR_TV_OFF[WIDS_IR_TV_OFF_N] = {
    {WIDS_IR_NEC, 0, 0x04, 0x08},              /* LG */
    {WIDS_IR_SAMSUNG, 0, 0x07, 0x02},          /* Samsung */
    {WIDS_IR_SONY, 12, 0x01, 0x15},            /* Sony */
    {WIDS_IR_RC5, 0, 0x00, 0x0C},              /* Philips: standby */
    {WIDS_IR_KASEIKYO, 0, 0x4004, 0x0100BCBD}, /* Panasonic */
    {WIDS_IR_NEC, 0, 0x40, 0x12},              /* Toshiba */
};
const char *const WIDS_IR_TV_BRAND[WIDS_IR_TV_OFF_N] = {"LG", "Samsung", "Sony", "Philips", "Panasonic", "Toshiba"};
