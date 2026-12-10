/*
 * test_zb.c — host tests for the IEEE 802.15.4 (Zigbee / Thread) watcher.
 *
 * Frames here are MPDU byte arrays (frame control first, 2-byte FCS last)
 * shaped like real Zigbee and Thread traffic. Nothing is transmitted; there
 * is no radio on this path.
 *
 * Build & run:  make -C test/host check
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "wids_zb.h"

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

/* ------------------------------------------------------------ fixtures */

/* Zigbee coordinator beacon, PAN 0x1A62. */
static const uint8_t ZIGBEE_BEACON[] = {
    0x00, 0x80,             /* FCF: beacon, src short, version 2003 */
    0x5A,                   /* seq */
    0x62, 0x1A,             /* src PAN */
    0x00, 0x00,             /* src short (coordinator) */
    0xFF, 0xCF,             /* superframe: BO=SO=15, PAN coordinator, association permit */
    0x00,                   /* GTS spec: none */
    0x00,                   /* pending addresses: none */
    0x00,                   /* protocol ID: Zigbee */
    0x22, 0x84,             /* stack profile 2 / protocol version 2, capacity */
    0x0D, 0xE1, 0xA7, 0x3C, 0x00, 0x4B, 0x12, 0x00, /* extended PAN ID */
    0xFF, 0xFF, 0xFF,       /* tx offset */
    0x00,                   /* update ID */
    0xA1, 0x5C};            /* FCS */

/* Zigbee beacon with one GTS and two pending addresses, all full of 0x03
 * bytes: skipping those fields wrong would read a 0x03 = "Thread". */
static const uint8_t BEACON_GTS[] = {
    0x00, 0x80, 0x11, 0x62, 0x1A, 0x00, 0x00,
    0xFF, 0xCF,
    0x81,                   /* GTS spec: 1 descriptor, permit */
    0x03,                   /* GTS directions */
    0x03, 0x03, 0x03,       /* GTS descriptor */
    0x11,                   /* pending: 1 short + 1 extended */
    0x03, 0x03,
    0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03,
    0x00,                   /* protocol ID: Zigbee */
    0x22, 0x84,
    0x12, 0x34};

/* Thread router beacon, PAN 0xFACE. */
static const uint8_t THREAD_BEACON[] = {
    0x00, 0xD0,             /* FCF: beacon, src extended, version 2006 */
    0x7B,
    0xCE, 0xFA,             /* src PAN */
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
    0xFF, 0x0F,             /* superframe */
    0x00, 0x00,             /* GTS, pending */
    0x03,                   /* protocol ID: Thread */
    0x91,                   /* version 1, joinable */
    'O', 'p', 'e', 'n', 'T', 'h', 'r', 'e', 'a', 'd', 0, 0, 0, 0, 0, 0,
    0xDE, 0xAD, 0x00, 0xBE, 0xEF, 0x00, 0xCA, 0xFE, /* extended PAN ID */
    0x3B, 0x7E};

/* Thread data with MAC security (level 5, key id mode 1). */
static const uint8_t SECURED_DATA[] = {
    0x69, 0xD8,             /* data, security, ack req, PAN compression, dst short, 2006, src ext */
    0x8E,
    0xCE, 0xFA,             /* dst PAN */
    0x00, 0x04,             /* dst short */
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
    0x0D, 0x01, 0x00, 0x00, 0x00, 0x01, /* aux security header */
    0x9C, 0x55, 0xE3, 0x10, 0x7A, 0x2B, /* ciphertext */
    0x4D, 0x8F, 0x01, 0xC6, /* MIC */
    0xF2, 0x19};

/* Thread MLE advertisement: MAC-unsecured, 6LoWPAN IPHC (0x7F) payload. */
static const uint8_t LOWPAN_MLE[] = {
    0x41, 0xD8,             /* data, PAN compression, dst short, 2006, src ext */
    0x2C,
    0xCE, 0xFA,
    0xFF, 0xFF,             /* dst broadcast */
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
    0x7F, 0x33, 0xF0, 0x4D, 0x4C, 0x4D, 0x4C, /* IPHC + compressed UDP to MLE port */
    0x00, 0x15, 0x9B, 0xA4, 0x01, 0x02, 0x03,
    0x55, 0xAA};

/* Zigbee NWK broadcast: MAC-unsecured, NWK frame control 0x0208 (data,
 * protocol version 2, NWK security). */
static const uint8_t ZIGBEE_DATA[] = {
    0x41, 0x88,             /* data, PAN compression, dst short, 2003, src short */
    0x63,
    0x62, 0x1A,             /* dst PAN */
    0xFF, 0xFF,             /* dst broadcast */
    0x00, 0x00,             /* src coordinator */
    0x08, 0x02,             /* NWK frame control */
    0xFC, 0xFF, 0x00, 0x00, 0x1E, 0x5D, /* NWK dst, src, radius, seq */
    0x28, 0x01, 0x00, 0x00, 0x00, 0x33, 0x9A,
    0x5E, 0x7A};

/* Immediate ack: frame control, sequence, FCS. */
static const uint8_t ACK[] = {0x02, 0x00, 0x63, 0x4A, 0x91};

/* Zigbee end device polling its parent (MAC data request command): says
 * nothing about Zigbee vs Thread. */
static const uint8_t DATA_REQ[] = {
    0x63, 0x88,             /* command, ack req, PAN compression, dst short, src short */
    0x64,
    0x62, 0x1A,
    0x00, 0x00,
    0x3F, 0x9C,
    0x04,                   /* data request */
    0x8B, 0x21};

/* Beacon request from a scanning device: sent to every PAN (0xFFFF). */
static const uint8_t BEACON_REQ[] = {0x03, 0x08, 0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0x07, 0xAB, 0xCD};

/* Frame version 2 with the sequence number suppressed: the PAN comes
 * straight after the frame control. */
static const uint8_t V2_NO_SEQ[] = {
    0x41, 0xA9,             /* data, PAN compr.; seq suppressed, dst short, version 2, src short */
    0x34, 0x12,             /* dst PAN 0x1234 */
    0x01, 0x00, 0x02, 0x00,
    0x7A, 0x33, 0x3A,       /* IPHC */
    0x00, 0x00};

static const struct {
    const char *name;
    const uint8_t *f;
    size_t len;
} FIXTURES[] = {
#define FX(x) {#x, x, sizeof(x)}
    FX(ZIGBEE_BEACON), FX(BEACON_GTS), FX(THREAD_BEACON), FX(SECURED_DATA), FX(LOWPAN_MLE),
    FX(ZIGBEE_DATA),   FX(ACK),        FX(DATA_REQ),      FX(BEACON_REQ),   FX(V2_NO_SEQ),
#undef FX
};
#define N_FIXTURES (sizeof(FIXTURES) / sizeof(FIXTURES[0]))

/* ------------------------------------------------------------ helpers */

/* Parse from a heap copy of exactly n bytes, so ASan flags any read past n. */
static bool parse_exact(const uint8_t *src, size_t n, wids_zb_frame_t *f)
{
    uint8_t *p = malloc(n ? n : 1);
    if (n) memcpy(p, src, n);
    bool ok = wids_zb_parse(n ? p : NULL, n, f);
    free(p);
    return ok;
}

static wids_zb_t g_z;

#define CH(c) ((c) - WIDS_ZB_CH_FIRST)

/* ------------------------------------------------------------ parse */

/* A beacon's protocol ID is the most reliable tell of the stack; the PAN
 * is how networks are told apart. */
static void test_parse_beacons(void)
{
    wids_zb_frame_t f;
    CHECK(parse_exact(ZIGBEE_BEACON, sizeof(ZIGBEE_BEACON), &f));
    CHECK(f.type == 0 && !f.secured && f.has_pan && f.pan == 0x1A62 && f.tech == WIDS_ZB_ZIGBEE);
    CHECK(parse_exact(THREAD_BEACON, sizeof(THREAD_BEACON), &f));
    CHECK(f.type == 0 && f.has_pan && f.pan == 0xFACE && f.tech == WIDS_ZB_THREAD);
    CHECK(parse_exact(BEACON_GTS, sizeof(BEACON_GTS), &f));
    CHECK(f.tech == WIDS_ZB_ZIGBEE && f.pan == 0x1A62);
}

/* Most traffic is data, not beacons: the stack must be guessed from it too. */
static void test_parse_data(void)
{
    wids_zb_frame_t f;
    /* Zigbee never sets MAC security; Thread always does for data */
    CHECK(parse_exact(SECURED_DATA, sizeof(SECURED_DATA), &f));
    CHECK(f.type == 1 && f.secured && f.has_pan && f.pan == 0xFACE && f.tech == WIDS_ZB_THREAD);
    CHECK(parse_exact(LOWPAN_MLE, sizeof(LOWPAN_MLE), &f));
    CHECK(f.type == 1 && !f.secured && f.pan == 0xFACE && f.tech == WIDS_ZB_THREAD);
    CHECK(parse_exact(ZIGBEE_DATA, sizeof(ZIGBEE_DATA), &f));
    CHECK(f.type == 1 && !f.secured && f.pan == 0x1A62 && f.tech == WIDS_ZB_ZIGBEE);

    /* 6LoWPAN is checked first: a mesh header 0x88 0x02 would also pass as
     * a NWK frame control with protocol version 2. */
    uint8_t mesh[sizeof(ZIGBEE_DATA)];
    memcpy(mesh, ZIGBEE_DATA, sizeof(mesh));
    mesh[9] = 0x88;
    CHECK(parse_exact(mesh, sizeof(mesh), &f) && f.tech == WIDS_ZB_THREAD);

    /* NWK protocol version 1 (Zigbee 2004) is not taken as version 2 */
    uint8_t v1[sizeof(ZIGBEE_DATA)];
    memcpy(v1, ZIGBEE_DATA, sizeof(v1));
    v1[9] = 0x04;
    CHECK(parse_exact(v1, sizeof(v1), &f) && f.tech == WIDS_ZB_UNKNOWN);
}

/* Header layout rules: get one wrong and every PAN after it is garbage. */
static void test_parse_header_layout(void)
{
    wids_zb_frame_t f;
    /* version 2 with sequence suppression: no sequence byte */
    CHECK(parse_exact(V2_NO_SEQ, sizeof(V2_NO_SEQ), &f));
    CHECK(f.has_pan && f.pan == 0x1234 && f.tech == WIDS_ZB_THREAD);
    /* bit 8 means nothing below version 2: the sequence byte is still there */
    uint8_t b[sizeof(ZIGBEE_DATA)];
    memcpy(b, ZIGBEE_DATA, sizeof(b));
    b[1] |= 0x01;
    CHECK(parse_exact(b, sizeof(b), &f) && f.pan == 0x1A62 && f.tech == WIDS_ZB_ZIGBEE);

    /* no PAN compression: both PANs are sent; the destination one names the
     * network, and the source PAN must be skipped to find the payload */
    const uint8_t two_pans[] = {0x01, 0x88, 0x10, 0x11, 0x11, 0x01, 0x00,
                                0x22, 0x22, 0x02, 0x00, 0x7F, 0x33, 0x00, 0x00};
    CHECK(parse_exact(two_pans, sizeof(two_pans), &f));
    CHECK(f.has_pan && f.pan == 0x1111 && f.tech == WIDS_ZB_THREAD);
    CHECK(!parse_exact(two_pans, 12, &f)); /* header needs 11 bytes + FCS */

    /* ack: no addresses, no PAN, nothing to say about the stack */
    CHECK(parse_exact(ACK, sizeof(ACK), &f));
    CHECK(f.type == 2 && !f.has_pan && f.tech == WIDS_ZB_UNKNOWN);
    /* unsecured MAC command: has a PAN, but no stack */
    CHECK(parse_exact(DATA_REQ, sizeof(DATA_REQ), &f));
    CHECK(f.type == 3 && f.has_pan && f.pan == 0x1A62 && f.tech == WIDS_ZB_UNKNOWN);
    CHECK(parse_exact(BEACON_REQ, sizeof(BEACON_REQ), &f));
    CHECK(f.type == 3 && f.has_pan && f.pan == 0xFFFF);

    /* reserved address mode 1 = not a frame we understand */
    memcpy(b, ZIGBEE_DATA, sizeof(b));
    b[1] = 0x84; /* dst mode 1 */
    CHECK(!parse_exact(b, sizeof(b), &f));
    b[1] = 0x48; /* src mode 1 */
    CHECK(!parse_exact(b, sizeof(b), &f));
}

/* Cut-off frames are routine on a busy channel: they must be rejected
 * without reading past the end (ASan watches every exact-size copy). */
static void test_parse_truncated(void)
{
    wids_zb_frame_t f;
    CHECK(!wids_zb_parse(NULL, 0, &f));
    for (size_t n = 0; n < 4; n++) CHECK(!parse_exact(ACK, n, &f));
    /* ZIGBEE_DATA header is 9 bytes, + 2 FCS: anything shorter is rejected */
    for (size_t n = 0; n < 11; n++) CHECK(!parse_exact(ZIGBEE_DATA, n, &f));
    CHECK(parse_exact(ZIGBEE_DATA, 11, &f) && f.pan == 0x1A62 && f.tech == WIDS_ZB_UNKNOWN);
    /* a beacon cut inside superframe / GTS / pending fields is malformed */
    for (size_t n = 9; n < 13; n++) CHECK(!parse_exact(ZIGBEE_BEACON, n, &f));
    CHECK(parse_exact(ZIGBEE_BEACON, 13, &f) && f.tech == WIDS_ZB_UNKNOWN); /* no beacon payload */
    CHECK(parse_exact(ZIGBEE_BEACON, 14, &f) && f.tech == WIDS_ZB_ZIGBEE);
    for (size_t n = 9; n < 27; n++) CHECK(!parse_exact(BEACON_GTS, n, &f));
    /* every prefix of every fixture: no over-read, whatever the verdict */
    for (size_t i = 0; i < N_FIXTURES; i++)
        for (size_t n = 0; n <= FIXTURES[i].len; n++) parse_exact(FIXTURES[i].f, n, &f);
}

static void test_fuzz(void)
{
    srand(4321);
    uint8_t buf[80];
    wids_zb_frame_t f;
    int bad = 0;
    for (int it = 0; it < 50000; it++) {
        size_t n = (size_t)(rand() % 65);
        for (size_t j = 0; j < n; j++) buf[j] = (uint8_t)rand();
        if (parse_exact(buf, n, &f)) bad += f.tech > WIDS_ZB_THREAD;
    }
    for (int it = 0; it < 30000; it++) {
        size_t i = (size_t)rand() % N_FIXTURES;
        size_t n = FIXTURES[i].len;
        memcpy(buf, FIXTURES[i].f, n);
        for (int flips = 1 + rand() % 3; flips > 0; flips--) buf[(size_t)rand() % n] = (uint8_t)rand();
        n = (size_t)rand() % (n + 1);
        if (parse_exact(buf, n, &f)) bad += f.tech > WIDS_ZB_THREAD;
    }
    CHECK(bad == 0);
}

/* ------------------------------------------------------------ add / count */

/* "Nothing heard" must read as -128 dBm, not 0 dBm (which is very loud). */
static void test_init(void)
{
    wids_zb_init(&g_z);
    for (int i = 0; i < WIDS_ZB_CHANNELS; i++) CHECK(g_z.rssi[i] == -128 && g_z.noise[i] == -128);
    CHECK(g_z.n_nets == 0 && g_z.zigbee == 0 && g_z.thread == 0 && g_z.unknown == 0);
}

/* One network = one (PAN, channel): beacons and data from the same network
 * are one entry, the same PAN ID on another channel is another network. */
static void test_nets_dedupe(void)
{
    wids_zb_init(&g_z);
    for (uint32_t t = 0; t < 5; t++) wids_zb_add(&g_z, t, 15, -60, ZIGBEE_BEACON, sizeof(ZIGBEE_BEACON));
    CHECK(g_z.n_nets == 1 && g_z.nets[0].frames == 5 && g_z.nets[0].pan == 0x1A62);
    CHECK(g_z.nets[0].channel == 15 && g_z.nets[0].tech == WIDS_ZB_ZIGBEE);
    wids_zb_add(&g_z, 5, 15, -50, ZIGBEE_DATA, sizeof(ZIGBEE_DATA));
    CHECK(g_z.n_nets == 1 && g_z.nets[0].frames == 6 && g_z.nets[0].rssi == -50 && g_z.nets[0].last_s == 5);
    wids_zb_add(&g_z, 6, 15, -70, ZIGBEE_DATA, sizeof(ZIGBEE_DATA));
    CHECK(g_z.nets[0].rssi == -50); /* strongest is kept */
    wids_zb_add(&g_z, 7, 20, -70, ZIGBEE_BEACON, sizeof(ZIGBEE_BEACON));
    CHECK(g_z.n_nets == 2);
    wids_zb_add(&g_z, 8, 25, -65, THREAD_BEACON, sizeof(THREAD_BEACON));
    CHECK(g_z.n_nets == 3 && g_z.zigbee == 8 && g_z.thread == 1);
    CHECK(g_z.frames[CH(15)] == 7 && g_z.frames[CH(20)] == 1 && g_z.rssi[CH(15)] == -50);
    uint16_t zg = 9, th = 9, un = 9;
    wids_zb_count(&g_z, 8, 60, &zg, &th, &un);
    CHECK(zg == 2 && th == 1 && un == 0);
}

/* A sleepy end device's data-request poll (UNKNOWN) must not make the screen
 * forget that the network is Zigbee; but a later real clue fills an UNKNOWN in. */
static void test_tech_not_downgraded(void)
{
    wids_zb_init(&g_z);
    wids_zb_add(&g_z, 0, 15, -60, ZIGBEE_DATA, sizeof(ZIGBEE_DATA));
    wids_zb_add(&g_z, 1, 15, -60, DATA_REQ, sizeof(DATA_REQ));
    CHECK(g_z.n_nets == 1 && g_z.nets[0].tech == WIDS_ZB_ZIGBEE && g_z.nets[0].frames == 2);
    CHECK(g_z.zigbee == 1 && g_z.unknown == 1);

    wids_zb_init(&g_z);
    wids_zb_add(&g_z, 0, 15, -60, DATA_REQ, sizeof(DATA_REQ));
    CHECK(g_z.n_nets == 1 && g_z.nets[0].tech == WIDS_ZB_UNKNOWN);
    wids_zb_add(&g_z, 1, 15, -60, ZIGBEE_BEACON, sizeof(ZIGBEE_BEACON));
    CHECK(g_z.n_nets == 1 && g_z.nets[0].tech == WIDS_ZB_ZIGBEE);
}

/* A phone scanning for networks sends beacon requests to PAN 0xFFFF; acks
 * carry no PAN. Neither is a network, but both are channel activity. */
static void test_not_networks(void)
{
    wids_zb_init(&g_z);
    wids_zb_add(&g_z, 0, 11, -60, BEACON_REQ, sizeof(BEACON_REQ));
    wids_zb_add(&g_z, 0, 11, -58, ACK, sizeof(ACK));
    CHECK(g_z.n_nets == 0 && g_z.frames[CH(11)] == 2 && g_z.unknown == 2 && g_z.rssi[CH(11)] == -58);
}

/* A frame we cannot decode still means the channel is busy. */
static void test_unparsable_counts_channel(void)
{
    const uint8_t junk[] = {0x41};
    wids_zb_init(&g_z);
    wids_zb_add(&g_z, 0, 15, -30, junk, sizeof(junk));
    CHECK(g_z.frames[CH(15)] == 1 && g_z.rssi[CH(15)] == -30);
    CHECK(g_z.zigbee == 0 && g_z.thread == 0 && g_z.unknown == 0 && g_z.n_nets == 0);
}

/* 802.15.4 at 2.4 GHz is channels 11..26; anything else is a caller bug
 * and must not land in a neighbouring array slot. Edges are accepted. */
static void test_channel_range(void)
{
    wids_zb_init(&g_z);
    wids_zb_add(&g_z, 0, 10, -40, ZIGBEE_BEACON, sizeof(ZIGBEE_BEACON));
    wids_zb_add(&g_z, 0, 27, -40, ZIGBEE_BEACON, sizeof(ZIGBEE_BEACON));
    wids_zb_add(&g_z, 0, 0, -40, ZIGBEE_BEACON, sizeof(ZIGBEE_BEACON));
    wids_zb_noise(&g_z, 10, -90);
    wids_zb_noise(&g_z, 27, -90);
    uint32_t total = 0;
    for (int i = 0; i < WIDS_ZB_CHANNELS; i++) {
        total += g_z.frames[i];
        CHECK(g_z.rssi[i] == -128 && g_z.noise[i] == -128);
    }
    CHECK(total == 0 && g_z.zigbee == 0 && g_z.n_nets == 0);

    wids_zb_add(&g_z, 0, 11, -40, ZIGBEE_BEACON, sizeof(ZIGBEE_BEACON));
    wids_zb_add(&g_z, 0, 26, -41, THREAD_BEACON, sizeof(THREAD_BEACON));
    wids_zb_noise(&g_z, 26, -92);
    CHECK(g_z.frames[CH(11)] == 1 && g_z.frames[CH(26)] == 1 && g_z.noise[CH(26)] == -92);
    CHECK(g_z.n_nets == 2);
}

/* Right after boot now_s < window_s: a naive now_s - window_s would wrap
 * and hide every network for the first minute. */
static void test_count_window_at_boot(void)
{
    uint16_t zg, th, un;
    wids_zb_init(&g_z);
    wids_zb_count(&g_z, 0, 60, &zg, &th, &un);
    CHECK(zg == 0 && th == 0 && un == 0);
    wids_zb_add(&g_z, 0, 15, -60, ZIGBEE_BEACON, sizeof(ZIGBEE_BEACON));
    wids_zb_add(&g_z, 0, 25, -60, THREAD_BEACON, sizeof(THREAD_BEACON));
    wids_zb_add(&g_z, 0, 20, -60, DATA_REQ, sizeof(DATA_REQ));
    wids_zb_count(&g_z, 0, 60, &zg, &th, &un);
    CHECK(zg == 1 && th == 1 && un == 1);
    wids_zb_count(&g_z, 30, 600, &zg, &th, &un);
    CHECK(zg == 1 && th == 1 && un == 1);
    wids_zb_count(&g_z, 59, 60, &zg, &th, &un);
    CHECK(zg == 1);
    wids_zb_count(&g_z, 60, 60, &zg, &th, &un); /* gone quiet for a full window */
    CHECK(zg == 0 && th == 0 && un == 0);
    wids_zb_count(&g_z, 60, 60, NULL, NULL, NULL); /* outputs are optional */
}

/* When the table is full the network heard longest ago makes room; one
 * still talking stays. */
static void test_nets_full(void)
{
    uint8_t b[sizeof(ZIGBEE_BEACON)];
    memcpy(b, ZIGBEE_BEACON, sizeof(b));
    wids_zb_init(&g_z);
    for (uint32_t i = 0; i < WIDS_ZB_NETS; i++) {
        b[3] = (uint8_t)i;
        b[4] = 0x01; /* PAN 0x01ii */
        wids_zb_add(&g_z, i, 15, -60, b, sizeof(b));
    }
    CHECK(g_z.n_nets == WIDS_ZB_NETS);
    b[3] = 0x00; /* PAN 0x0100 talks again */
    wids_zb_add(&g_z, 16, 15, -60, b, sizeof(b));
    b[3] = 0x00;
    b[4] = 0x02; /* new PAN 0x0200 */
    wids_zb_add(&g_z, 17, 15, -60, b, sizeof(b));
    CHECK(g_z.n_nets == WIDS_ZB_NETS);
    bool has100 = false, has101 = false, has200 = false;
    for (int i = 0; i < g_z.n_nets; i++) {
        has100 |= g_z.nets[i].pan == 0x0100;
        has101 |= g_z.nets[i].pan == 0x0101;
        has200 |= g_z.nets[i].pan == 0x0200;
    }
    CHECK(has100 && !has101 && has200);
}

int main(void)
{
    struct {
        const char *name;
        void (*fn)(void);
    } tests[] = {
        {"parse_beacons", test_parse_beacons},
        {"parse_data", test_parse_data},
        {"parse_header_layout", test_parse_header_layout},
        {"parse_truncated", test_parse_truncated},
        {"fuzz", test_fuzz},
        {"init", test_init},
        {"nets_dedupe", test_nets_dedupe},
        {"tech_not_downgraded", test_tech_not_downgraded},
        {"not_networks", test_not_networks},
        {"unparsable_counts_channel", test_unparsable_counts_channel},
        {"channel_range", test_channel_range},
        {"count_window_at_boot", test_count_window_at_boot},
        {"nets_full", test_nets_full},
    };
    for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
        int before = g_fail;
        tests[i].fn();
        printf("%-26s %s\n", tests[i].name, g_fail == before ? "ok" : "FAILED");
    }
    printf("\n%d checks passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
