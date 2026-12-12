/*
 * test_ir.c — host tests for the infrared code builder and reader.
 *
 * Why these matter: a wrong timing is invisible (IR is dark to the eye), so a
 * mistake here only shows up as "the TV did not react". The checks pin the
 * timings to each protocol's published numbers and prove that a code learned
 * through a real receiver (marks stretched, spaces shortened) is still
 * recognised, so it is resent clean instead of with the receiver's errors.
 *
 * Build & run:  make -C test/host check
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "wids_ir.h"

static int g_fail = 0, g_pass = 0;
#define CHECK(cond)                                                              \
    do {                                                                         \
        if (cond) {                                                              \
            g_pass++;                                                            \
        } else {                                                                 \
            g_fail++;                                                            \
            fprintf(stderr, "  FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond);   \
        }                                                                        \
    } while (0)

static uint16_t g_dur[WIDS_IR_MAX_DUR];

static size_t enc(wids_ir_code_t c, uint32_t *hz, uint8_t *frames)
{
    return wids_ir_encode(&c, g_dur, WIDS_IR_MAX_DUR, hz, frames);
}

/* What a VS1838B-type receiver does to a clean signal: lit parts come out
 * longer, dark parts shorter. */
static void distort(uint16_t *d, size_t n, int by)
{
    for (size_t i = 0; i < n; i++) d[i] = (uint16_t)(d[i] + (i % 2 == 0 ? by : -by));
}

static bool roundtrip(wids_ir_code_t c, int distortion)
{
    uint32_t hz;
    uint8_t frames;
    const size_t n = enc(c, &hz, &frames);
    if (!n) return false;
    distort(g_dur, n, distortion);
    wids_ir_code_t got;
    if (!wids_ir_decode(g_dur, n, &got)) return false;
    return got.proto == c.proto && got.addr == c.addr && got.cmd == c.cmd &&
           (c.proto != WIDS_IR_SONY || got.bits == c.bits);
}

static void test_nec_timings(void)
{
    /* LG power, NEC address 0x04 command 0x08: the code printed as 0x20DF10EF
     * in remote databases (that number is the same 32 bits, high bit first). */
    uint32_t hz;
    uint8_t frames;
    const size_t n = enc((wids_ir_code_t){WIDS_IR_NEC, 0, 0x04, 0x08}, &hz, &frames);
    CHECK(n == 67); /* header 2 + 32 bits x 2 + stop mark */
    CHECK(hz == 38000);
    CHECK(frames == 1);
    CHECK(g_dur[0] == 9000 && g_dur[1] == 4500);
    CHECK(g_dur[66] == 560);
    uint32_t v = 0;
    for (int i = 0; i < 32; i++) {
        CHECK(g_dur[2 + 2 * i] == 560);
        if (g_dur[3 + 2 * i] == 1690) v |= 1u << i;
    }
    CHECK(v == 0xF708FB04u); /* sent low bit first: bytes 04 FB 08 F7 */
}

static void test_sony_and_rc5_shapes(void)
{
    uint32_t hz;
    uint8_t frames;
    size_t n = enc((wids_ir_code_t){WIDS_IR_SONY, 12, 0x01, 0x15}, &hz, &frames);
    CHECK(n == 25);      /* header 2 + 12 marks + 11 spaces: no stop bit */
    CHECK(hz == 40000);
    CHECK(frames == 3);  /* a Sony set ignores a code it saw only once */
    CHECK(g_dur[0] == 2400);
    CHECK(g_dur[2] == 1200 && g_dur[4] == 600); /* cmd 0x15 low bits 1, 0 */

    n = enc((wids_ir_code_t){WIDS_IR_RC5, 0, 0x00, 0x0C}, &hz, &frames);
    CHECK(hz == 36000);
    CHECK(n > 0 && n % 2 == 1); /* starts and ends with a mark */
    unsigned total = 0;
    for (size_t i = 0; i < n; i++) {
        CHECK(g_dur[i] == 889 || g_dur[i] == 1778); /* one or two half-bits, nothing else */
        total += g_dur[i];
    }
    /* 14 bits = 28 half-bits; the first dark half is idle, and a final dark
     * half (cmd ends in 0) is idle too. */
    CHECK(total == 26u * 889u);
}

static void test_roundtrips(void)
{
    const wids_ir_code_t codes[] = {
        {WIDS_IR_NEC, 0, 0x04, 0x08},   {WIDS_IR_NEC, 0, 0x1234, 0x12}, /* 16-bit address */
        {WIDS_IR_SAMSUNG, 0, 0x07, 0x02}, {WIDS_IR_SONY, 12, 0x01, 0x15}, {WIDS_IR_SONY, 15, 0x97, 0x2A},
        {WIDS_IR_SONY, 20, 0x1A3F, 0x7F}, {WIDS_IR_KASEIKYO, 0, 0x4004, 0x0100BCBD},
    };
    for (size_t i = 0; i < sizeof codes / sizeof codes[0]; i++) {
        CHECK(roundtrip(codes[i], 0));
        CHECK(roundtrip(codes[i], 120));  /* a typical receiver */
        CHECK(roundtrip(codes[i], -100)); /* and one that errs the other way */
    }
    /* The 8-bit form comes back as 8-bit, so a learned LG code resends the same. */
    CHECK(roundtrip((wids_ir_code_t){WIDS_IR_NEC, 0, 0x40, 0x12}, 0));
}

static void test_not_recognised(void)
{
    wids_ir_code_t got;
    uint16_t noise[30];
    for (int i = 0; i < 30; i++) noise[i] = (uint16_t)(300 + (i * 397) % 2500);
    CHECK(!wids_ir_decode(noise, 30, &got) && got.proto == WIDS_IR_RAW);

    /* NEC shape but the command check byte is wrong: a different protocol
     * that happens to share NEC timings. It must stay RAW, or resending the
     * "decoded" NEC code would send something else. */
    uint32_t hz;
    uint8_t frames;
    const size_t n = enc((wids_ir_code_t){WIDS_IR_NEC, 0, 0x04, 0x08}, &hz, &frames);
    g_dur[2 * 30 + 3] = g_dur[2 * 30 + 3] == 560 ? 1690 : 560; /* flip bit 30 (inverted cmd) */
    CHECK(!wids_ir_decode(g_dur, n, &got));

    /* Too far off (a 1690 us space read as 1000): not a guess either way. */
    enc((wids_ir_code_t){WIDS_IR_NEC, 0, 0x04, 0x08}, &hz, &frames);
    for (size_t i = 3; i < n; i += 2)
        if (g_dur[i] == 1690) { g_dur[i] = 1000; break; }
    CHECK(!wids_ir_decode(g_dur, n, &got));

    /* A short buffer is refused, never overrun. */
    wids_ir_code_t lg = {WIDS_IR_NEC, 0, 0x04, 0x08};
    CHECK(wids_ir_encode(&lg, g_dur, 66, &hz, &frames) == 0);
    CHECK(wids_ir_encode(&(wids_ir_code_t){WIDS_IR_RAW, 0, 0, 0}, g_dur, WIDS_IR_MAX_DUR, &hz, &frames) == 0);
}

static void test_tv_off_list(void)
{
    for (int i = 0; i < WIDS_IR_TV_OFF_N; i++) {
        uint32_t hz = 0;
        uint8_t frames = 0;
        const size_t n = wids_ir_encode(&WIDS_IR_TV_OFF[i], g_dur, WIDS_IR_MAX_DUR, &hz, &frames);
        CHECK(n > 0 && n % 2 == 1);
        CHECK(hz >= 36000 && hz <= 40000);
        CHECK(WIDS_IR_TV_BRAND[i] && WIDS_IR_TV_BRAND[i][0]);
    }
    /* Toshiba's power code is printed as 0x02FD48B7: NEC 0x40 / 0x12. */
    CHECK(WIDS_IR_TV_OFF[5].proto == WIDS_IR_NEC && WIDS_IR_TV_OFF[5].addr == 0x40 && WIDS_IR_TV_OFF[5].cmd == 0x12);
}

int main(void)
{
    test_nec_timings();
    test_sony_and_rc5_shapes();
    test_roundtrips();
    test_not_recognised();
    test_tv_off_list();
    printf("%d checks passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
