/*
 * test_core.c — host unit tests for the detection core.
 *
 * Frames here are byte arrays built in memory and fed straight into the
 * parser/detector. Nothing is transmitted; there is no radio on this path.
 *
 * Build & run:  make -C test/host check
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "wids_detector.h"
#include "wids_json.h"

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

static const uint8_t AP[6] = {0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01};
static const uint8_t AP2[6] = {0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x02};
static const uint8_t STA[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
static const uint8_t BCAST[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};

static size_t mk_hdr(uint8_t *b, uint8_t type, uint8_t subtype, uint8_t fc1, const uint8_t *a1,
                     const uint8_t *a2, const uint8_t *a3, uint16_t seq)
{
    b[0] = (uint8_t)((subtype << 4) | (type << 2));
    b[1] = fc1;
    b[2] = b[3] = 0;
    memcpy(b + 4, a1, 6);
    memcpy(b + 10, a2, 6);
    memcpy(b + 16, a3, 6);
    uint16_t sc = (uint16_t)(seq << 4);
    b[22] = (uint8_t)(sc & 0xff);
    b[23] = (uint8_t)(sc >> 8);
    return 24;
}

/* Beacon with SSID, DS channel and an RSN element (akm, caps). akm=0 => open */
static size_t mk_beacon(uint8_t *b, const uint8_t *bssid, const char *ssid, uint8_t ch, uint8_t akm,
                        uint16_t caps, uint16_t seq)
{
    size_t o = mk_hdr(b, 0, 8, 0, BCAST, bssid, bssid, seq);
    memset(b + o, 0, 8);
    o += 8;                          /* timestamp */
    b[o++] = 0x64; b[o++] = 0x00;    /* interval 100 TU */
    b[o++] = akm ? 0x11 : 0x01;      /* ESS (+Privacy) */
    b[o++] = 0x00;
    size_t sl = strlen(ssid);
    b[o++] = 0; b[o++] = (uint8_t)sl;
    memcpy(b + o, ssid, sl);
    o += sl;
    b[o++] = 3; b[o++] = 1; b[o++] = ch;
    if (akm) {
        const uint8_t rsn[] = {48, 20, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4,
                               1, 0, 0x00, 0x0f, 0xac, akm, (uint8_t)(caps & 0xff), (uint8_t)(caps >> 8)};
        memcpy(b + o, rsn, sizeof(rsn));
        o += sizeof(rsn);
    }
    return o;
}

/* Probe response (subtype 5): a beacon's body, sent to the station that asked. */
static size_t mk_probe_resp(uint8_t *b, const uint8_t *bssid, const char *ssid, uint8_t ch, uint8_t akm,
                            uint16_t seq)
{
    size_t n = mk_beacon(b, bssid, ssid, ch, akm, 0, seq);
    b[0] = (uint8_t)(5 << 4);
    memcpy(b + 4, STA, 6); /* addr1 */
    return n;
}

/* Deauth (subtype 12) or disassoc (10). prot => Protected bit set (CCMP body),
 * mmie => append a 16-byte MMIE (protected broadcast). */
static size_t mk_kill(uint8_t *b, uint8_t subtype, const uint8_t *a1, const uint8_t *a2,
                      const uint8_t *a3, uint16_t seq, uint16_t reason, int prot, int mmie)
{
    size_t o = mk_hdr(b, 0, subtype, prot ? 0x40 : 0, a1, a2, a3, seq);
    if (prot) {
        memset(b + o, 0xA5, 8 + 2 + 8); /* CCMP hdr + ciphertext + MIC: opaque */
        return o + 18;
    }
    b[o++] = (uint8_t)(reason & 0xff);
    b[o++] = (uint8_t)(reason >> 8);
    if (mmie) {
        b[o++] = 76; b[o++] = 16;
        memset(b + o, 0x5a, 16);
        o += 16;
    }
    return o;
}

/* ------------------------------------------------------------ event capture */

#define MAX_EV 256
static wids_event_t g_ev[MAX_EV];
static int g_nev;

static void on_event(const wids_event_t *ev, void *ctx)
{
    (void)ctx;
    if (g_nev < MAX_EV) g_ev[g_nev++] = *ev;
}

static int count_ev(wids_ev_kind_t k)
{
    int n = 0;
    for (int i = 0; i < g_nev; i++) n += (g_ev[i].kind == k);
    return n;
}

static const wids_event_t *first_ev(wids_ev_kind_t k)
{
    for (int i = 0; i < g_nev; i++) {
        if (g_ev[i].kind == k) return &g_ev[i];
    }
    return NULL;
}

static wids_detector_t g_det; /* large: keep off the stack */
static uint64_t g_now;

static void reset(void)
{
    wids_det_init(&g_det, NULL, on_event, NULL);
    g_nev = 0;
    g_now = 1000000;
}

static void feed(const uint8_t *b, size_t n, int8_t rssi, uint8_t ch)
{
    wids_rx_t rx = {.t_us = g_now, .rssi = rssi, .channel = ch, .data = b, .len = (uint16_t)n};
    wids_det_on_frame(&g_det, &rx);
}

static void window_end(uint8_t ch, uint32_t us)
{
    g_now += us;
    wids_det_on_window_end(&g_det, ch, us, g_now);
}

/* ------------------------------------------------------------ tests */

static void test_classify(void)
{
    uint8_t b[256];
    wids_frame_t f;
    static const struct { uint8_t sub; wids_kind_t k; } m[] = {
        {0, WIDS_K_ASSOC_REQ}, {1, WIDS_K_ASSOC_RESP}, {2, WIDS_K_REASSOC_REQ},
        {3, WIDS_K_REASSOC_RESP}, {4, WIDS_K_PROBE_REQ}, {11, WIDS_K_AUTH},
        {13, WIDS_K_ACTION}, {14, WIDS_K_ACTION}, {9, WIDS_K_OTHER},
    };
    for (size_t i = 0; i < sizeof(m) / sizeof(m[0]); i++) {
        size_t n = mk_hdr(b, 0, m[i].sub, 0, AP, STA, AP, 1);
        CHECK(wids_parse(b, n, &f) && f.kind == m[i].k);
    }
    size_t n = mk_kill(b, 12, STA, AP, AP, 7, 7, 0, 0);
    CHECK(wids_parse(b, n, &f) && f.kind == WIDS_K_DEAUTH && f.reason == 7 && !f.protected_bit);
    n = mk_kill(b, 10, STA, AP, AP, 7, 8, 0, 0);
    CHECK(wids_parse(b, n, &f) && f.kind == WIDS_K_DISASSOC && f.reason == 8);
    n = mk_kill(b, 12, STA, AP, AP, 7, 0, 1, 0);
    CHECK(wids_parse(b, n, &f) && f.protected_bit && f.reason == 0);
    n = mk_kill(b, 12, BCAST, AP, AP, 7, 3, 0, 1);
    CHECK(wids_parse(b, n, &f) && f.has_mmie && f.reason == 3);

    /* control and data frames: counted, not parsed further */
    b[0] = (uint8_t)((13 << 4) | (1 << 2)); b[1] = 0; /* ACK */
    CHECK(wids_parse(b, 10, &f) && f.kind == WIDS_K_CTRL);
    mk_hdr(b, 2, 8, 0x01, AP, STA, AP, 1);
    CHECK(wids_parse(b, 30, &f) && f.kind == WIDS_K_DATA);

    /* +HTC: order bit shifts the body by 4 bytes */
    size_t o = mk_hdr(b, 0, 12, 0x80, STA, AP, AP, 9);
    memset(b + o, 0, 4);
    b[o + 4] = 4; b[o + 5] = 0;
    CHECK(wids_parse(b, o + 6, &f) && f.kind == WIDS_K_DEAUTH && f.reason == 4);

    /* structurally bad input */
    CHECK(!wids_parse(b, 1, &f) && f.kind == WIDS_K_MALFORMED);
    b[0] = 0x01; /* protocol version 1 */
    CHECK(!wids_parse(b, 24, &f));
    mk_hdr(b, 0, 8, 0, BCAST, AP, AP, 1);
    CHECK(!wids_parse(b, 30, &f)); /* beacon shorter than its fixed fields */
}

static void test_beacon_and_pmf(void)
{
    uint8_t b[256];
    wids_frame_t f;
    size_t n = mk_beacon(b, AP, "HomeNet", 6, 8, 0x00c0, 100); /* SAE, MFPR|MFPC */
    CHECK(wids_parse(b, n, &f) && f.kind == WIDS_K_BEACON);
    CHECK(strcmp(f.ssid, "HomeNet") == 0 && f.ds_channel == 6 && f.privacy);
    CHECK(f.has_rsn && f.rsn_caps_present && (f.akm_mask & (1u << 8)));
    CHECK(wids_pmf_from_frame(&f) == WIDS_PMF_REQUIRED);

    n = mk_beacon(b, AP, "Mixed", 1, 2, 0x0080, 1); /* PSK, MFPC only */
    wids_parse(b, n, &f);
    CHECK(wids_pmf_from_frame(&f) == WIDS_PMF_OPTIONAL);
    n = mk_beacon(b, AP, "Legacy", 1, 2, 0x0000, 1); /* PSK, no PMF */
    wids_parse(b, n, &f);
    CHECK(wids_pmf_from_frame(&f) == WIDS_PMF_OFF);
    n = mk_beacon(b, AP, "Open", 1, 0, 0, 1);
    wids_parse(b, n, &f);
    CHECK(!f.has_rsn && wids_pmf_from_frame(&f) == WIDS_PMF_OFF);

    /* AP table baseline */
    reset();
    n = mk_beacon(b, AP, "HomeNet", 6, 8, 0x00c0, 100);
    for (int i = 0; i < 5; i++) feed(b, n, -60, 6);
    wids_ap_t *ap = wids_aptable_find(&g_det.aps, AP);
    CHECK(ap && ap->pmf == WIDS_PMF_REQUIRED && ap->channel == 6);
    CHECK(ap && wids_ap_rssi(ap) == -60 && ap->seq_valid && ap->last_seq == 100);
    CHECK(ap && strcmp(wids_security_label(ap), "WPA3-SAE") == 0);
}

/* One client leaving: a single deauth must not produce any event. */
static void test_single_legit_deauth(void)
{
    uint8_t b[256];
    reset();
    size_t n = mk_beacon(b, AP, "HomeNet", 6, 2, 0, 10);
    feed(b, n, -55, 6);
    n = mk_kill(b, 12, AP, STA, AP, 300, 3, 0, 0); /* client -> AP, "leaving" */
    feed(b, n, -50, 6);
    for (int i = 0; i < 10; i++) window_end(6, 250000);
    CHECK(g_nev == 0);
    CHECK(wids_det_max_state(&g_det) == WIDS_ST_IDLE);
}

/* Router reboot: the real AP kicks 20 clients at once, then goes quiet.
 * Expected: one "burst" (worth logging), never an "attack". */
static void test_ap_reboot_burst(void)
{
    uint8_t b[256];
    reset();
    uint16_t seq = 1000;
    size_t n = mk_beacon(b, AP, "HomeNet", 6, 2, 0, seq);
    feed(b, n, -55, 6);
    for (int i = 0; i < 20; i++) {
        uint8_t sta[6] = {0x02, 0x11, 0x22, 0x33, 0x44, (uint8_t)i};
        n = mk_kill(b, 12, sta, AP, AP, (uint16_t)(++seq), 3, 0, 0);
        feed(b, n, -55, 6);
    }
    window_end(6, 250000);
    for (int i = 0; i < 6; i++) window_end(6, 250000);
    CHECK(count_ev(WIDS_EV_BURST) == 1);
    CHECK(count_ev(WIDS_EV_ATTACK_START) == 0);
    const wids_event_t *e = first_ev(WIDS_EV_BURST);
    CHECK(e && !(e->flags & WIDS_F_SEQ) && !(e->flags & WIDS_F_RSSI));
    CHECK(e && e->n_targets == WIDS_MAX_TARGETS); /* saturates at 8 */
    CHECK(wids_det_max_state(&g_det) == WIDS_ST_IDLE);
}

/* Spoofed broadcast flood against a no-PMF network: wrong seq, wrong RSSI. */
static void test_spoofed_flood_no_pmf(void)
{
    uint8_t b[256];
    reset();
    srand(42);
    uint16_t ap_seq = 2000;
    for (int win = 0; win < 30; win++) {
        size_t n = mk_beacon(b, AP, "CafeWiFi", 6, 2, 0, ap_seq++);
        feed(b, n, -70, 6);
        for (int k = 0; k < 25; k++) { /* 100 frames/s at 250 ms windows */
            n = mk_kill(b, 12, BCAST, AP, AP, (uint16_t)(rand() & 0xfff), 7, 0, 0);
            feed(b, n, -35, 6);
        }
        window_end(6, 250000);
    }
    for (int i = 0; i < 3; i++) window_end(6, 250000);

    const wids_event_t *s = first_ev(WIDS_EV_ATTACK_START);
    CHECK(s != NULL);
    CHECK(count_ev(WIDS_EV_BURST) == 0); /* went straight to attack */
    CHECK(s && (s->flags & WIDS_F_RATE_CRIT) && (s->flags & WIDS_F_BCAST));
    CHECK(s && (s->flags & WIDS_F_SEQ) && (s->flags & WIDS_F_RSSI));
    CHECK(s && s->score >= 70 && s->pmf == WIDS_PMF_OFF);
    CHECK(s && strcmp(wids_effective_str(s->pmf), "yes") == 0);
    CHECK(s && s->fps == 100 && strcmp(s->ssid, "CafeWiFi") == 0 && s->top_reason == 7);
    CHECK(count_ev(WIDS_EV_ATTACK_UPDATE) >= 1); /* 7.5 s of attack, update every 5 s */
    const wids_event_t *e = first_ev(WIDS_EV_ATTACK_END);
    CHECK(e != NULL);
    CHECK(e && e->episode_frames == 30 * 25);
    CHECK(e && e->duration_ms >= 7000 && e->duration_ms <= 7600);
    CHECK(wids_det_max_state(&g_det) == WIDS_ST_IDLE);
}

/* Same flood against WPA3 (PMF required): detected, flagged as inert. */
static void test_flood_on_pmf_network(void)
{
    uint8_t b[256];
    reset();
    size_t n = mk_beacon(b, AP, "Wpa3Home", 11, 8, 0x00c0, 50);
    feed(b, n, -60, 11);
    for (int k = 0; k < 15; k++) {
        n = mk_kill(b, 12, STA, AP, AP, (uint16_t)(51 + k), 7, 0, 0); /* unprotected unicast */
        feed(b, n, -60, 11);
    }
    window_end(11, 250000);
    const wids_event_t *s = first_ev(WIDS_EV_ATTACK_START);
    CHECK(s && (s->flags & WIDS_F_UNPROT_PMF) && (s->flags & WIDS_F_RATE_CRIT));
    CHECK(s && s->pmf == WIDS_PMF_REQUIRED);
    CHECK(s && strcmp(wids_effective_str(s->pmf), "no-pmf") == 0);
}

/* A PMF AP legitimately kicking clients with protected frames: never scored. */
static void test_protected_kills_ignored(void)
{
    uint8_t b[256];
    reset();
    size_t n = mk_beacon(b, AP, "Wpa3Home", 1, 8, 0x00c0, 50);
    feed(b, n, -60, 1);
    for (int win = 0; win < 5; win++) {
        for (int k = 0; k < 30; k++) {
            n = mk_kill(b, 12, STA, AP, AP, (uint16_t)(100 + k), 0, 1, 0);
            feed(b, n, -60, 1);
        }
        n = mk_kill(b, 12, BCAST, AP, AP, 200, 3, 0, 1); /* broadcast + MMIE */
        feed(b, n, -60, 1);
        window_end(1, 250000);
    }
    CHECK(g_nev == 0);
}

/* Moderate flood with no spoofing evidence: burst first, attack on repeat. */
static void test_escalation(void)
{
    uint8_t b[256];
    reset();
    for (int win = 0; win < 2; win++) {
        for (int k = 0; k < 10; k++) {
            size_t n = mk_kill(b, 12, STA, AP2, AP2, (uint16_t)k, 1, 0, 0); /* unknown AP */
            feed(b, n, -50, 3);
        }
        window_end(3, 250000);
    }
    CHECK(count_ev(WIDS_EV_BURST) == 1);
    CHECK(count_ev(WIDS_EV_ATTACK_START) == 1);
    CHECK(g_nev >= 2 && g_ev[0].kind == WIDS_EV_BURST && g_ev[1].kind == WIDS_EV_ATTACK_START);
    CHECK(g_ev[0].pmf == WIDS_PMF_UNKNOWN);
}

/* Windows on other channels must not age a track on this channel. */
static void test_channel_isolation(void)
{
    uint8_t b[256];
    reset();
    for (int k = 0; k < 10; k++) {
        size_t n = mk_kill(b, 12, STA, AP2, AP2, (uint16_t)k, 1, 0, 0);
        feed(b, n, -50, 3);
    }
    window_end(3, 250000);
    CHECK(count_ev(WIDS_EV_BURST) == 1);
    for (int i = 0; i < 20; i++) window_end(4, 250000); /* other channel */
    CHECK(wids_det_max_state(&g_det) == WIDS_ST_SUSPECT);
    for (int i = 0; i < 3; i++) window_end(3, 250000);
    CHECK(wids_det_max_state(&g_det) == WIDS_ST_IDLE);
}

/* Rotating BSSIDs: each track stays below min_frames, the channel does not. */
static void test_channel_flood(void)
{
    uint8_t b[256];
    reset();
    for (int i = 0; i < 12; i++) {
        uint8_t bssid[6] = {0x06, 0x00, 0x00, 0x00, 0x00, (uint8_t)i};
        for (int k = 0; k < 2; k++) {
            size_t n = mk_kill(b, 12, BCAST, bssid, bssid, (uint16_t)k, 7, 0, 0);
            feed(b, n, -40, 9);
        }
    }
    window_end(9, 250000);
    CHECK(count_ev(WIDS_EV_CHANNEL_FLOOD) == 1);
    const wids_event_t *e = first_ev(WIDS_EV_CHANNEL_FLOOD);
    CHECK(e && e->n_targets == 12 && e->fps == 96 && e->channel == 9);
    CHECK(count_ev(WIDS_EV_ATTACK_START) == 0);
}

/* Random bytes must never crash or read out of bounds (run under ASan). */
static void test_fuzz(void)
{
    uint8_t b[300];
    reset();
    srand(1234);
    for (int i = 0; i < 200000; i++) {
        size_t n = (size_t)(rand() % (int)sizeof(b));
        for (size_t j = 0; j < n; j++) b[j] = (uint8_t)rand();
        if (i & 1) b[0] &= 0xfc; /* bias toward version 0 so parsers run */
        if (i % 3 == 0) b[0] = (uint8_t)((rand() & 0xf0)); /* mgmt subtypes */
        uint8_t *heap = malloc(n ? n : 1); /* exact-size buffer: ASan catches overreads */
        memcpy(heap, b, n);
        wids_rx_t rx = {.t_us = (uint64_t)i * 1000, .rssi = -50, .channel = 1, .data = heap, .len = (uint16_t)n};
        wids_det_on_frame(&g_det, &rx);
        free(heap);
        if (i % 250 == 0) wids_det_on_window_end(&g_det, 1, 250000, (uint64_t)i * 1000);
    }
    CHECK(g_det.frames_total == 200000);
}

static void test_flags_str(void)
{
    char s[128];
    wids_flags_str(WIDS_F_RATE_CRIT | WIDS_F_BCAST | WIDS_F_RSSI, s, sizeof(s));
    CHECK(strcmp(s, "rate_crit,bcast,rssi_mismatch") == 0);
    wids_flags_str(0xffff, s, 10); /* truncation stays NUL-terminated */
    CHECK(strlen(s) < 10);
}

/* An open network (no password) named like a protected one nearby is how
 * people get lured onto a copy: it must be reported, name the copy, hold the
 * state at ATTACK while it stays, repeat only every twin_hold_ms, and clear
 * once the copy is gone. */
static void test_open_twin(void)
{
    uint8_t real[256], copy[256];
    reset();
    const size_t nr = mk_beacon(real, AP, "HomeNet", 6, 2, 0, 10); /* WPA2-PSK */
    const size_t nc = mk_beacon(copy, AP2, "HomeNet", 1, 0, 0, 20); /* open */
    feed(real, nr, -50, 6);
    CHECK(g_nev == 0);
    g_now += 1000000;
    feed(copy, nc, -40, 1);
    CHECK(count_ev(WIDS_EV_FAKE_AP) == 1);
    const wids_event_t *e = first_ev(WIDS_EV_FAKE_AP);
    CHECK(e && wids_mac_eq(e->bssid, AP2) && e->channel == 1 && strcmp(e->ssid, "HomeNet") == 0);
    CHECK(e && (e->flags & WIDS_F_OPEN_TWIN));
    CHECK(wids_det_max_state(&g_det) == WIDS_ST_ATTACK);
    for (int i = 0; i < 20; i++) { /* both keep beaconing: no repeat inside the hold time */
        g_now += 1000000;
        feed(real, nr, -50, 6);
        feed(copy, nc, -40, 1);
    }
    CHECK(count_ev(WIDS_EV_FAKE_AP) == 1);
    for (int i = 0; i < 11; i++) { /* still there after 30 s: reported again */
        g_now += 1000000;
        feed(copy, nc, -40, 1);
    }
    CHECK(count_ev(WIDS_EV_FAKE_AP) == 2);
    for (int i = 0; i < 31; i++) { /* the copy goes away */
        g_now += 1000000;
        feed(real, nr, -50, 6);
    }
    CHECK(wids_det_max_state(&g_det) == WIDS_ST_IDLE);
    CHECK(count_ev(WIDS_EV_FAKE_AP) == 2);
}

/* Look-alikes that are normal must stay quiet, or the alarm stops meaning
 * anything: mesh nodes sharing a protected name, two open hotspots with one
 * name, hidden networks, and an open network whose protected namesake was
 * last heard long ago. */
static void test_twin_benign(void)
{
    uint8_t a[256], b[256];
    size_t na, nb;
    reset();
    na = mk_beacon(a, AP, "HomeNet", 6, 2, 0, 1);
    nb = mk_beacon(b, AP2, "HomeNet", 11, 8, 0xc0, 1); /* mesh node, WPA3 */
    feed(a, na, -50, 6);
    feed(b, nb, -60, 11);
    CHECK(g_nev == 0);
    reset();
    na = mk_beacon(a, AP, "CafeFree", 6, 0, 0, 1);
    nb = mk_beacon(b, AP2, "CafeFree", 1, 0, 0, 1);
    feed(a, na, -50, 6);
    feed(b, nb, -60, 1);
    CHECK(g_nev == 0);
    reset();
    na = mk_beacon(a, AP, "", 6, 2, 0, 1);
    nb = mk_beacon(b, AP2, "", 1, 0, 0, 1);
    feed(a, na, -50, 6);
    feed(b, nb, -60, 1);
    CHECK(g_nev == 0);
    reset();
    na = mk_beacon(a, AP, "OldNet", 6, 2, 0, 1);
    nb = mk_beacon(b, AP2, "OldNet", 1, 0, 0, 1);
    feed(a, na, -50, 6);
    g_now += 120000000; /* 2 minutes later */
    feed(b, nb, -60, 1);
    CHECK(g_nev == 0);
    CHECK(wids_det_max_state(&g_det) == WIDS_ST_IDLE);
}

/* One BSSID that keeps coming back on two channels is two radios: someone
 * copied the real AP's address so clients take the copy for it. It must be
 * reported once both versions have come back (A,B,A,B), name the BSSID and
 * both channels, hold ATTACK, repeat only every clone_hold_ms, and clear
 * once the copy is gone even though the real AP keeps beaconing. One BSSID
 * that is both open and protected is the same trick. */
static void test_cloned_bssid(void)
{
    uint8_t real[256], copy[256];
    char js[512];
    reset();
    const size_t nr = mk_beacon(real, AP, "HomeNet", 1, 2, 0, 10);  /* WPA2, ch 1 */
    const size_t nc = mk_beacon(copy, AP, "HomeNet", 6, 2, 0, 900); /* same BSSID, ch 6 */
    for (int i = 0; i < 5; i++) {
        g_now += 1000000;
        feed(real, nr, -50, 1);
    }
    /* each hop sweep hears the real one near ch 1 and the copy near ch 6 */
    g_now += 1000000;
    feed(copy, nc, -40, 6);
    g_now += 1000000;
    feed(real, nr, -50, 1);
    CHECK(g_nev == 0); /* A,B,A could still be a channel change and back */
    g_now += 1000000;
    feed(copy, nc, -40, 6);
    CHECK(count_ev(WIDS_EV_CLONED_AP) == 1);
    const wids_event_t *e = first_ev(WIDS_EV_CLONED_AP);
    CHECK(e && wids_mac_eq(e->bssid, AP) && e->channel == 6 && e->alt_channel == 1);
    CHECK(e && strcmp(e->ssid, "HomeNet") == 0);
    CHECK(e && (e->flags & WIDS_F_CLONE_CH) && !(e->flags & WIDS_F_CLONE_SEC));
    CHECK(e && wids_event_json(e, js, sizeof(js)) < (int)sizeof(js));
    CHECK(e && strstr(js, "\"ev\":\"cloned_ap\"") && strstr(js, "\"alt_ch\":1") && strstr(js, "clone_channel"));
    CHECK(wids_det_max_state(&g_det) == WIDS_ST_ATTACK);
    for (int i = 0; i < 20; i++) { /* both stay: no repeat inside the hold time */
        g_now += 1000000;
        feed(real, nr, -50, 1);
        feed(copy, nc, -40, 6);
    }
    CHECK(count_ev(WIDS_EV_CLONED_AP) == 1);
    for (int i = 0; i < 11; i++) { /* still there after 30 s: reported again */
        g_now += 1000000;
        feed(real, nr, -50, 1);
        feed(copy, nc, -40, 6);
    }
    CHECK(count_ev(WIDS_EV_CLONED_AP) == 2);
    for (int i = 0; i < 31; i++) { /* the copy goes away */
        g_now += 1000000;
        feed(real, nr, -50, 1);
    }
    CHECK(wids_det_max_state(&g_det) == WIDS_ST_IDLE);
    CHECK(count_ev(WIDS_EV_CLONED_AP) == 2 && g_nev == 2);

    reset(); /* same address and channel, but the copy needs no password */
    const size_t no = mk_beacon(copy, AP, "HomeNet", 1, 0, 0, 900);
    for (int i = 0; i < 4; i++) {
        g_now += 100000;
        feed(real, nr, -50, 1);
        g_now += 100000;
        feed(copy, no, -40, 1);
    }
    CHECK(count_ev(WIDS_EV_CLONED_AP) == 1);
    e = first_ev(WIDS_EV_CLONED_AP);
    CHECK(e && e->channel == 1 && e->alt_channel == 1);
    CHECK(e && (e->flags & WIDS_F_CLONE_SEC) && !(e->flags & WIDS_F_CLONE_CH));
    CHECK(wids_det_max_state(&g_det) == WIDS_ST_ATTACK);
}

/* Normal reasons for one BSSID to look different must stay quiet: an AP
 * that tries another channel and comes back, then later moves for good
 * (auto channel selection); an owner adding a password; a hidden network
 * whose beacons carry no name but whose probe responses do; and one AP heard
 * while tuned to its neighbours (2.4 GHz channels overlap, so the receive
 * channel is not the AP's channel). */
static void test_clone_benign(void)
{
    uint8_t a[256], b[256];
    size_t na, nb;
    reset();
    na = mk_beacon(a, AP, "HomeNet", 1, 2, 0, 1);
    nb = mk_beacon(b, AP, "HomeNet", 6, 2, 0, 2);
    for (int i = 0; i < 10; i++) { g_now += 2750000; feed(a, na, -50, 1); }
    for (int i = 0; i < 3; i++) { g_now += 2750000; feed(b, nb, -50, 6); }  /* tries ch 6 ... */
    for (int i = 0; i < 10; i++) { g_now += 2750000; feed(a, na, -50, 1); } /* ... comes back */
    for (int i = 0; i < 20; i++) { g_now += 2750000; feed(b, nb, -50, 6); } /* later moves */
    CHECK(g_nev == 0);
    reset();
    na = mk_beacon(a, AP, "HomeNet", 6, 0, 0, 1); /* open, then the owner sets a password */
    nb = mk_beacon(b, AP, "HomeNet", 6, 2, 0, 2);
    for (int i = 0; i < 10; i++) { g_now += 1000000; feed(a, na, -50, 6); }
    for (int i = 0; i < 30; i++) { g_now += 1000000; feed(b, nb, -50, 6); }
    CHECK(g_nev == 0);
    reset();
    na = mk_beacon(a, AP, "", 6, 2, 0, 1);
    nb = mk_probe_resp(b, AP, "Hidden", 6, 2, 2);
    for (int i = 0; i < 20; i++) {
        g_now += 1000000;
        feed(a, na, -50, 6);
        feed(b, nb, -50, 6);
    }
    CHECK(g_nev == 0);
    reset();
    na = mk_beacon(a, AP, "HomeNet", 6, 2, 0, 1);
    for (int sweep = 0; sweep < 5; sweep++) {
        for (uint8_t ch = 4; ch <= 8; ch++) { g_now += 250000; feed(a, na, -50, ch); }
    }
    CHECK(g_nev == 0);
    CHECK(wids_det_max_state(&g_det) == WIDS_ST_IDLE);
}

/* A device that answers probes for whatever name a phone asks for (karma /
 * Pineapple) gets phones to join it by themselves. Three names from one
 * transmitter within a minute must be reported once (not before the third),
 * naming it, hold ATTACK, repeat only every karma_hold_ms, and clear once it
 * stops. A busy area -- more normal APs answering probes in between than the
 * table has slots -- must not make the detector forget it. */
static void test_karma(void)
{
    static const char *const names[] = {"CoffeeShop", "HomeNet", "Airport"};
    uint8_t b[256];
    char js[512];
    size_t n;
    reset();
    for (int i = 0; i < 3; i++) {
        for (int j = 0; j < 20; j++) { /* normal APs: beacon, answer for their own name */
            uint8_t other[6] = {0x02, 0x77, 0, 0, 0, (uint8_t)j};
            char nm[16];
            snprintf(nm, sizeof(nm), "Net%d", j);
            g_now += 50000;
            n = mk_beacon(b, other, nm, 11, 2, 0, 1);
            feed(b, n, -70, 11);
            n = mk_probe_resp(b, other, nm, 11, 2, 2);
            feed(b, n, -70, 11);
        }
        g_now += 1000000;
        n = mk_probe_resp(b, AP2, names[i], 3, 0, (uint16_t)i);
        feed(b, n, -45, 3);
        CHECK(count_ev(WIDS_EV_KARMA) == (i == 2 ? 1 : 0));
    }
    const wids_event_t *e = first_ev(WIDS_EV_KARMA);
    CHECK(e && wids_mac_eq(e->bssid, AP2) && e->ssid[0] == 0 && e->channel == 3); /* phones' names never leave the core */
    CHECK(e && e->n_ssids == 3 && (e->flags & WIDS_F_KARMA));
    CHECK(e && wids_event_json(e, js, sizeof(js)) < (int)sizeof(js) && strstr(js, "\"ssids\":3"));
    CHECK(wids_det_max_state(&g_det) == WIDS_ST_ATTACK);
    for (int i = 0; i < 20; i++) { /* keeps answering: no repeat inside the hold time */
        g_now += 1000000;
        n = mk_probe_resp(b, AP2, names[i % 3], 3, 0, 9);
        feed(b, n, -45, 3);
    }
    CHECK(count_ev(WIDS_EV_KARMA) == 1);
    for (int i = 0; i < 11; i++) { /* still at it after 30 s: reported again */
        g_now += 1000000;
        n = mk_probe_resp(b, AP2, names[i % 3], 3, 0, 9);
        feed(b, n, -45, 3);
    }
    CHECK(count_ev(WIDS_EV_KARMA) == 2);
    for (int i = 0; i < 31; i++) { /* it stops; a normal AP carries on */
        g_now += 1000000;
        n = mk_beacon(b, AP, "Neighbour", 6, 2, 0, 1);
        feed(b, n, -50, 6);
        n = mk_probe_resp(b, AP, "Neighbour", 6, 2, 2);
        feed(b, n, -50, 6);
    }
    CHECK(wids_det_max_state(&g_det) == WIDS_ST_IDLE);
    CHECK(count_ev(WIDS_EV_KARMA) == 2 && g_nev == 2);
}

/* Normal probe answers must stay quiet: APs answering for their one name
 * over and over (three names in the air, but one per transmitter), a hidden
 * network answering with its name, and one transmitter whose names are more
 * than a minute apart (an AP renamed now and then). */
static void test_karma_benign(void)
{
    static const uint8_t AP3[6] = {0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x03};
    static const char *const names[] = {"Old", "Newer", "Newest"};
    uint8_t b[256];
    size_t n;
    reset();
    for (int i = 0; i < 30; i++) {
        g_now += 500000;
        n = mk_probe_resp(b, AP, "HomeNet", 6, 2, (uint16_t)i);
        feed(b, n, -50, 6);
        n = mk_probe_resp(b, AP2, "CafeFree", 1, 0, (uint16_t)i);
        feed(b, n, -60, 1);
        n = mk_probe_resp(b, AP3, "Office", 11, 2, (uint16_t)i);
        feed(b, n, -60, 11);
    }
    CHECK(g_nev == 0);
    reset();
    for (int i = 0; i < 10; i++) {
        g_now += 1000000;
        n = mk_beacon(b, AP, "", 6, 2, 0, 1);
        feed(b, n, -50, 6);
        n = mk_probe_resp(b, AP, "Hidden", 6, 2, 2);
        feed(b, n, -50, 6);
    }
    CHECK(g_nev == 0);
    reset();
    for (int i = 0; i < 3; i++) {
        n = mk_probe_resp(b, AP2, names[i], 1, 2, (uint16_t)i);
        feed(b, n, -50, 1);
        g_now += 1000000;
        feed(b, n, -50, 1);
        g_now += 61000000;
    }
    CHECK(g_nev == 0);
    CHECK(wids_det_max_state(&g_det) == WIDS_ST_IDLE);
}

/* "My networks": the owner's name on a BSSID they haven't listed may be a
 * copy waiting for their devices. It must be reported once (SUSPECT, naming
 * the BSSID, channel and name), repeat only every unknown_hold_ms, go to
 * ATTACK at once when a deauth attack shows up (kick clients off, then offer
 * a copy) and stay there after the flood ends, clear once the copy is gone
 * even though the real AP keeps beaconing, and stop as soon as the owner
 * lists it as theirs (e.g. a new mesh node). */
static void test_unknown_ap(void)
{
    uint8_t real[256], copy[256], b[256];
    wids_trusted_t mine[2];
    memset(mine, 0, sizeof(mine));
    memcpy(mine[0].bssid, AP, 6);
    strcpy(mine[0].ssid, "HomeNet");
    reset();
    CHECK(wids_det_set_trusted(&g_det, mine, 1) == 1);
    const size_t nr = mk_beacon(real, AP, "HomeNet", 6, 2, 0, 10);
    const size_t nc = mk_beacon(copy, AP2, "HomeNet", 1, 2, 0, 20); /* protected: not an open twin */
    for (int i = 0; i < 5; i++) {
        g_now += 1000000;
        feed(real, nr, -50, 6);
    }
    CHECK(g_nev == 0);
    g_now += 1000000;
    feed(copy, nc, -40, 1);
    CHECK(count_ev(WIDS_EV_UNKNOWN_AP) == 1);
    const wids_event_t *e = first_ev(WIDS_EV_UNKNOWN_AP);
    CHECK(e && wids_mac_eq(e->bssid, AP2) && e->channel == 1 && strcmp(e->ssid, "HomeNet") == 0);
    CHECK(e && (e->flags & WIDS_F_UNKNOWN_BSSID) && !(e->flags & WIDS_F_AFTER_DEAUTH));
    CHECK(wids_det_max_state(&g_det) == WIDS_ST_SUSPECT);
    for (int i = 0; i < 10; i++) {
        g_now += 1000000;
        feed(real, nr, -50, 6);
        feed(copy, nc, -40, 1);
    }
    CHECK(count_ev(WIDS_EV_UNKNOWN_AP) == 1);

    for (int win = 0; win < 4; win++) { /* someone floods the real network with deauths */
        for (int k = 0; k < 25; k++) {
            size_t n = mk_kill(b, 12, BCAST, AP, AP, (uint16_t)(k * 397), 7, 0, 0);
            feed(b, n, -35, 6);
        }
        window_end(6, 250000);
    }
    CHECK(count_ev(WIDS_EV_ATTACK_START) == 1);
    feed(copy, nc, -40, 1); /* escalation is news: reported now, not after the hold */
    CHECK(count_ev(WIDS_EV_UNKNOWN_AP) == 2);
    e = &g_ev[g_nev - 1];
    CHECK(e->kind == WIDS_EV_UNKNOWN_AP && wids_mac_eq(e->bssid, AP2));
    CHECK((e->flags & WIDS_F_UNKNOWN_BSSID) && (e->flags & WIDS_F_AFTER_DEAUTH));
    for (int i = 0; i < 3; i++) window_end(6, 250000);
    CHECK(count_ev(WIDS_EV_ATTACK_END) == 1);
    for (int i = 0; i < 10; i++) { /* flood over, copy still here: still ATTACK */
        g_now += 1000000;
        feed(real, nr, -50, 6);
        feed(copy, nc, -40, 1);
    }
    CHECK(wids_det_max_state(&g_det) == WIDS_ST_ATTACK);
    CHECK(count_ev(WIDS_EV_UNKNOWN_AP) == 2);
    for (int i = 0; i < 31; i++) { /* the copy goes away */
        g_now += 1000000;
        feed(real, nr, -50, 6);
    }
    CHECK(wids_det_max_state(&g_det) == WIDS_ST_IDLE);

    g_now += 1000000;
    feed(copy, nc, -40, 1); /* back again: reported, then the owner says it's theirs */
    CHECK(count_ev(WIDS_EV_UNKNOWN_AP) == 3);
    CHECK(wids_det_max_state(&g_det) != WIDS_ST_IDLE);
    memcpy(mine[1].bssid, AP2, 6); /* BSSID only, name left empty */
    CHECK(wids_det_set_trusted(&g_det, mine, 2) == 2);
    CHECK(wids_det_max_state(&g_det) == WIDS_ST_IDLE);
    for (int i = 0; i < 10; i++) {
        g_now += 1000000;
        feed(real, nr, -50, 6);
        feed(copy, nc, -40, 1);
    }
    CHECK(count_ev(WIDS_EV_UNKNOWN_AP) == 3);
    CHECK(wids_det_max_state(&g_det) == WIDS_ST_IDLE);
}

/* "My networks" must not cry wolf: with no list nothing fires; the owner's
 * own AP, someone else's network, a hidden network and a listed mesh node
 * stay quiet; and the list is capped at WIDS_MAX_TRUSTED (NULL clears it). */
static void test_unknown_benign(void)
{
    static const uint8_t AP3[6] = {0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x03};
    uint8_t b[256];
    size_t n;
    wids_trusted_t mine[10];
    memset(mine, 0, sizeof(mine));
    memcpy(mine[0].bssid, AP, 6);
    strcpy(mine[0].ssid, "HomeNet");
    reset();
    n = mk_beacon(b, AP2, "HomeNet", 1, 2, 0, 1);
    for (int i = 0; i < 10; i++) { g_now += 1000000; feed(b, n, -50, 1); }
    CHECK(g_nev == 0);
    reset();
    wids_det_set_trusted(&g_det, mine, 1);
    for (int i = 0; i < 10; i++) {
        g_now += 1000000;
        n = mk_beacon(b, AP, "HomeNet", 6, 2, 0, 1);
        feed(b, n, -50, 6);
        n = mk_probe_resp(b, AP, "HomeNet", 6, 2, 2);
        feed(b, n, -50, 6);
        n = mk_beacon(b, AP2, "Neighbour", 1, 2, 0, 1);
        feed(b, n, -60, 1);
        n = mk_beacon(b, AP3, "", 11, 2, 0, 1);
        feed(b, n, -60, 11);
    }
    CHECK(g_nev == 0);
    CHECK(wids_det_max_state(&g_det) == WIDS_ST_IDLE);
    reset();
    memcpy(mine[1].bssid, AP2, 6); /* mesh node, listed by BSSID only */
    CHECK(wids_det_set_trusted(&g_det, mine, 2) == 2);
    n = mk_beacon(b, AP2, "HomeNet", 1, 2, 0, 1);
    for (int i = 0; i < 10; i++) { g_now += 1000000; feed(b, n, -50, 1); }
    CHECK(g_nev == 0);
    CHECK(wids_det_set_trusted(&g_det, mine, 10) == WIDS_MAX_TRUSTED);
    CHECK(wids_det_set_trusted(&g_det, NULL, 3) == 0);
    n = mk_beacon(b, AP3, "HomeNet", 11, 2, 0, 1);
    for (int i = 0; i < 10; i++) { g_now += 1000000; feed(b, n, -50, 11); }
    CHECK(g_nev == 0);
    CHECK(wids_det_max_state(&g_det) == WIDS_ST_IDLE);
}

int main(void)
{
    struct { const char *name; void (*fn)(void); } tests[] = {
        {"classify", test_classify},
        {"beacon_and_pmf", test_beacon_and_pmf},
        {"single_legit_deauth", test_single_legit_deauth},
        {"ap_reboot_burst", test_ap_reboot_burst},
        {"spoofed_flood_no_pmf", test_spoofed_flood_no_pmf},
        {"flood_on_pmf_network", test_flood_on_pmf_network},
        {"protected_kills_ignored", test_protected_kills_ignored},
        {"escalation", test_escalation},
        {"channel_isolation", test_channel_isolation},
        {"channel_flood", test_channel_flood},
        {"fuzz", test_fuzz},
        {"flags_str", test_flags_str},
        {"open_twin", test_open_twin},
        {"twin_benign", test_twin_benign},
        {"cloned_bssid", test_cloned_bssid},
        {"clone_benign", test_clone_benign},
        {"karma", test_karma},
        {"karma_benign", test_karma_benign},
        {"unknown_ap", test_unknown_ap},
        {"unknown_benign", test_unknown_benign},
    };
    for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
        int before = g_fail;
        tests[i].fn();
        printf("%-26s %s\n", tests[i].name, g_fail == before ? "ok" : "FAILED");
    }
    printf("\n%d checks passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
