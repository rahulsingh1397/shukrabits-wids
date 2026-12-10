/*
 * test_ble.c — host tests for the Bluetooth LE tracker / pop-up watcher.
 *
 * Advertisements here are byte arrays shaped like what real devices send,
 * fed straight into the classifier. Nothing is transmitted; there is no
 * radio on this path.
 *
 * Build & run:  make -C test/host check
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "wids_ble.h"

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

/* AirTag separated from its owner: Find My type 0x12, length 0x19
 * (status, 22 public-key bytes, 2 more). Exactly 31 bytes, as sent. */
static const uint8_t AIRTAG_AWAY[] = {
    0x1E, 0xFF, 0x4C, 0x00, 0x12, 0x19, 0x10,
    0x5B, 0x1A, 0x9C, 0x33, 0x81, 0x0E, 0x7D, 0xC2, 0x46, 0x2F, 0xA8,
    0x11, 0x6E, 0xD4, 0x03, 0x97, 0x58, 0xBE, 0x21, 0x6C, 0xF0, 0x4A,
    0x01, 0x00};

/* The same AirTag near its owner: short Find My form, type 0x12 length 0x02. */
static const uint8_t AIRTAG_NEAR[] = {0x07, 0xFF, 0x4C, 0x00, 0x12, 0x02, 0x24, 0x00};

#define EID20 0x3F, 0x91, 0x0C, 0x77, 0xE2, 0x58, 0xA4, 0x16, 0xD9, 0x6B, \
              0x20, 0x8E, 0xF5, 0x43, 0xBA, 0x07, 0x6C, 0x19, 0xD2, 0x85

/* Google Find My Device: flags + service data 0xFEAA, frame 0x41 (separated,
 * unwanted-tracking protection on) or 0x40, 20-byte EID, hashed flags. */
static const uint8_t FMDN_AWAY[] = {0x02, 0x01, 0x06, 0x19, 0x16, 0xAA, 0xFE, 0x41, EID20, 0x8C};
static const uint8_t FMDN_TAG[] = {0x02, 0x01, 0x06, 0x19, 0x16, 0xAA, 0xFE, 0x40, EID20, 0x8C};

/* Eddystone-URL "https://example.com": a shop/museum beacon on the same UUID. */
static const uint8_t EDDYSTONE_URL[] = {0x02, 0x01, 0x06, 0x03, 0x03, 0xAA, 0xFE,
                                        0x0E, 0x16, 0xAA, 0xFE, 0x10, 0xEB, 0x03,
                                        'e',  'x',  'a',  'm',  'p',  'l',  'e',  0x07};

/* Samsung SmartTag: service data 0xFD5A. */
static const uint8_t SMARTTAG[] = {0x02, 0x01, 0x06, 0x0F, 0x16, 0x5A, 0xFD, 0x10, 0x42,
                                   0x8E, 0x31, 0x07, 0xD5, 0x60, 0x00, 0x1B, 0x9A, 0x44, 0x02};

/* Tile announcing itself by service data only, and by UUID list only
 * (battery service 0x180F listed first, then 0xFEEC). */
static const uint8_t TILE_SD[] = {0x02, 0x01, 0x06, 0x0D, 0x16, 0xED, 0xFE, 0x02, 0x00,
                                  0x7A, 0x3C, 0x91, 0x0E, 0x55, 0x28, 0xB3, 0x01};
static const uint8_t TILE_LIST[] = {0x02, 0x01, 0x06, 0x05, 0x03, 0x0F, 0x18, 0xEC, 0xFE};

/* Google Fast Pair: UUID list + service data 0xFE2C with a 3-byte model ID, tx power. */
static const uint8_t FAST_PAIR[] = {0x03, 0x03, 0x2C, 0xFE, 0x06, 0x16, 0x2C,
                                    0xFE, 0x0E, 0x45, 0x91, 0x02, 0x0A, 0xEC};

/* Microsoft Swift Pair (06 00 03 00 80) from a mouse in pairing mode, with its name. */
static const uint8_t SWIFT_PAIR[] = {0x02, 0x01, 0x06, 0x06, 0xFF, 0x06, 0x00, 0x03, 0x00, 0x80,
                                     0x08, 0x09, 'M',  'o',  'u',  's',  'e',  ' ',  '1'};

/* Microsoft CDP beacon (06 00 01 ...): every Windows PC sends these. */
static const uint8_t WINDOWS_CDP[] = {0x0A, 0xFF, 0x06, 0x00, 0x01, 0x09, 0x20, 0x02, 0x5D, 0x11, 0x8A};

/* AirPods case opened: Apple proximity pairing, type 0x07 length 0x19. */
static const uint8_t APPLE_PAIRING[] = {
    0x1E, 0xFF, 0x4C, 0x00, 0x07, 0x19,
    0x07, 0x0E, 0x20, 0x75, 0xAA, 0x30, 0x01, 0x00, 0x00, 0x45,
    0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77};

/* Apple nearby action (type 0x0F), e.g. "set up new iPhone" card. */
static const uint8_t APPLE_ACTION[] = {0x0A, 0xFF, 0x4C, 0x00, 0x0F, 0x05, 0xC0, 0x01, 0x60, 0x4C, 0x95};

/* An ordinary iPhone: flags + Apple nearby info (type 0x10). */
static const uint8_t IPHONE[] = {0x02, 0x01, 0x1A, 0x0A, 0xFF, 0x4C, 0x00, 0x10,
                                 0x05, 0x01, 0x18, 0x5E, 0x3A, 0x77};

static const uint8_t TILE_UUID_ONLY[] = {0x03, 0x03, 0xED, 0xFE};

static const struct {
    const char *name;
    const uint8_t *ad;
    size_t len;
} FIXTURES[] = {
#define FX(x) {#x, x, sizeof(x)}
    FX(AIRTAG_AWAY), FX(AIRTAG_NEAR), FX(FMDN_AWAY),   FX(FMDN_TAG),   FX(EDDYSTONE_URL),
    FX(SMARTTAG),    FX(TILE_SD),     FX(TILE_LIST),   FX(FAST_PAIR),  FX(SWIFT_PAIR),
    FX(WINDOWS_CDP), FX(APPLE_PAIRING), FX(APPLE_ACTION), FX(IPHONE), FX(TILE_UUID_ONLY),
#undef FX
};
#define N_FIXTURES (sizeof(FIXTURES) / sizeof(FIXTURES[0]))

static const uint8_t TAG_A[6] = {0xC4, 0x11, 0x22, 0x33, 0x44, 0x01};
static const uint8_t TAG_B[6] = {0xC4, 0x11, 0x22, 0x33, 0x44, 0x02};
static const uint8_t TAG_C[6] = {0xC4, 0x11, 0x22, 0x33, 0x44, 0x03};
static const uint8_t PHONE[6] = {0x5A, 0x99, 0x88, 0x77, 0x66, 0x55};

/* ------------------------------------------------------------ helpers */

/* AD structures walk exactly to the end: a fixture with a wrong length
 * byte would make an "OTHER" result pass for the wrong reason. */
static bool well_formed(const uint8_t *ad, size_t n)
{
    size_t i = 0;
    while (i < n) {
        if (ad[i] == 0 || i + 1 + ad[i] > n) return false;
        i += 1u + ad[i];
    }
    return i == n;
}

/* Classify from a heap copy of exactly n bytes, so ASan flags any read past n. */
static wids_ble_kind_t classify_exact(const uint8_t *src, size_t n)
{
    uint8_t *p = malloc(n ? n : 1);
    if (n) memcpy(p, src, n);
    wids_ble_kind_t k = wids_ble_classify(n ? p : NULL, n);
    free(p);
    return k;
}

static size_t cat(uint8_t *dst, const uint8_t *a, size_t na, const uint8_t *b, size_t nb)
{
    memcpy(dst, a, na);
    memcpy(dst + na, b, nb);
    return na + nb;
}

static void mk_addr(uint8_t a[6], uint32_t i)
{
    a[0] = 0xD0; /* random static address, as spam tools use */
    a[1] = 0x5E;
    a[2] = (uint8_t)(i >> 24);
    a[3] = (uint8_t)(i >> 16);
    a[4] = (uint8_t)(i >> 8);
    a[5] = (uint8_t)i;
}

#define LAT0 52.2053
#define LON0 0.1218
static double north(double metres)
{
    return LAT0 + metres / 111195.0;
}

static wids_ble_t g_b;
static wids_ble_event_t g_ev[64];
static uint32_t g_ev_t[64];
static int g_nev;

static void start(void)
{
    wids_ble_init(&g_b, NULL);
    g_nev = 0;
}

static void tick(uint32_t t)
{
    wids_ble_event_t ev[4];
    int n = wids_ble_tick(&g_b, t, ev, 4);
    for (int i = 0; i < n && g_nev < 64; i++) {
        g_ev[g_nev] = ev[i];
        g_ev_t[g_nev] = t;
        g_nev++;
    }
}

static int count_ev(wids_ble_ev_kind_t e)
{
    int c = 0;
    for (int i = 0; i < g_nev; i++) c += g_ev[i].ev == e;
    return c;
}

static void report(uint32_t t, const uint8_t addr[6], int8_t rssi, const uint8_t *ad, size_t len)
{
    wids_ble_report(&g_b, t, addr, rssi, ad, len);
}

/* ------------------------------------------------------------ classify */

/* Our own fixtures are valid ads; otherwise the tests below prove nothing. */
static void test_fixtures_well_formed(void)
{
    for (size_t i = 0; i < N_FIXTURES; i++) {
        bool ok = well_formed(FIXTURES[i].ad, FIXTURES[i].len);
        if (!ok) fprintf(stderr, "  fixture %s malformed\n", FIXTURES[i].name);
        CHECK(ok);
    }
    CHECK(sizeof(AIRTAG_AWAY) == 31); /* a full legacy advertisement, as AirTags send */
}

/* Only "away" trackers may raise an alarm, so the separated/near split and
 * Eddystone-vs-Find-My split decide whether the user gets woken up. */
static void test_classify_trackers(void)
{
    CHECK(wids_ble_classify(AIRTAG_AWAY, sizeof(AIRTAG_AWAY)) == WIDS_BLE_APPLE_AWAY);
    /* near its owner = someone walking past with their own AirTag: no alarm */
    CHECK(wids_ble_classify(AIRTAG_NEAR, sizeof(AIRTAG_NEAR)) == WIDS_BLE_OTHER);
    CHECK(wids_ble_classify(FMDN_AWAY, sizeof(FMDN_AWAY)) == WIDS_BLE_GOOGLE_AWAY);
    CHECK(wids_ble_classify(FMDN_TAG, sizeof(FMDN_TAG)) == WIDS_BLE_GOOGLE_TAG);
    /* same UUID as Find My Device, but a museum beacon is not a tracker */
    CHECK(wids_ble_classify(EDDYSTONE_URL, sizeof(EDDYSTONE_URL)) == WIDS_BLE_OTHER);
    CHECK(wids_ble_classify(SMARTTAG, sizeof(SMARTTAG)) == WIDS_BLE_SAMSUNG_TAG);
    CHECK(wids_ble_classify(TILE_SD, sizeof(TILE_SD)) == WIDS_BLE_TILE);
    CHECK(wids_ble_classify(TILE_LIST, sizeof(TILE_LIST)) == WIDS_BLE_TILE);
    CHECK(wids_ble_classify(TILE_UUID_ONLY, sizeof(TILE_UUID_ONLY)) == WIDS_BLE_TILE);
}

/* Pop-ups are what spam tools fake; normal phone and PC chatter is not one,
 * or every café would look like a flood. */
static void test_classify_popups(void)
{
    CHECK(wids_ble_classify(FAST_PAIR, sizeof(FAST_PAIR)) == WIDS_BLE_POPUP_GOOGLE);
    CHECK(wids_ble_classify(SWIFT_PAIR, sizeof(SWIFT_PAIR)) == WIDS_BLE_POPUP_WINDOWS);
    CHECK(wids_ble_classify(APPLE_PAIRING, sizeof(APPLE_PAIRING)) == WIDS_BLE_POPUP_APPLE);
    CHECK(wids_ble_classify(APPLE_ACTION, sizeof(APPLE_ACTION)) == WIDS_BLE_POPUP_APPLE);
    CHECK(wids_ble_classify(IPHONE, sizeof(IPHONE)) == WIDS_BLE_OTHER);
    CHECK(wids_ble_classify(WINDOWS_CDP, sizeof(WINDOWS_CDP)) == WIDS_BLE_OTHER);
}

/* When one ad carries several signals, the one that can alarm must win,
 * whatever order the structures come in. */
static void test_classify_priority(void)
{
    uint8_t buf[80];
    size_t n = cat(buf, TILE_UUID_ONLY, sizeof(TILE_UUID_ONLY), FAST_PAIR, sizeof(FAST_PAIR));
    CHECK(wids_ble_classify(buf, n) == WIDS_BLE_TILE);
    n = cat(buf, FAST_PAIR, sizeof(FAST_PAIR), TILE_UUID_ONLY, sizeof(TILE_UUID_ONLY));
    CHECK(wids_ble_classify(buf, n) == WIDS_BLE_TILE);
    n = cat(buf, TILE_UUID_ONLY, sizeof(TILE_UUID_ONLY), AIRTAG_AWAY, sizeof(AIRTAG_AWAY));
    CHECK(wids_ble_classify(buf, n) == WIDS_BLE_APPLE_AWAY);
    n = cat(buf, AIRTAG_AWAY, sizeof(AIRTAG_AWAY), TILE_UUID_ONLY, sizeof(TILE_UUID_ONLY));
    CHECK(wids_ble_classify(buf, n) == WIDS_BLE_APPLE_AWAY);
    n = cat(buf, FMDN_TAG, sizeof(FMDN_TAG), FMDN_AWAY + 3, sizeof(FMDN_AWAY) - 3);
    CHECK(wids_ble_classify(buf, n) == WIDS_BLE_GOOGLE_AWAY);
    n = cat(buf, IPHONE, sizeof(IPHONE), APPLE_PAIRING, sizeof(APPLE_PAIRING));
    CHECK(wids_ble_classify(buf, n) == WIDS_BLE_POPUP_APPLE);
}

/* A half-received or hostile ad must never read past its end (ASan watches
 * every exact-size copy) and must never raise the one kind that alarms. */
static void test_truncated_and_zero(void)
{
    for (size_t n = 0; n < sizeof(AIRTAG_AWAY); n++)
        CHECK(classify_exact(AIRTAG_AWAY, n) == WIDS_BLE_OTHER);
    for (size_t i = 0; i < N_FIXTURES; i++)
        for (size_t n = 0; n <= FIXTURES[i].len; n++)
            CHECK((unsigned)classify_exact(FIXTURES[i].ad, n) < WIDS_BLE_N_KINDS);

    /* complete AD structure, but the Find My TLV inside claims 25 bytes and has 1 */
    const uint8_t short_tlv[] = {0x06, 0xFF, 0x4C, 0x00, 0x12, 0x19, 0x10};
    CHECK(classify_exact(short_tlv, sizeof(short_tlv)) == WIDS_BLE_OTHER);
    /* odd byte in a UUID list: half of 0xFEED is not 0xFEED */
    const uint8_t odd_list[] = {0x04, 0x03, 0x0F, 0x18, 0xED};
    CHECK(classify_exact(odd_list, sizeof(odd_list)) == WIDS_BLE_OTHER);
    /* length-1 structures (type, no data) of every interesting type */
    const uint8_t empties[] = {0x01, 0xFF, 0x01, 0x16, 0x01, 0x03, 0x01, 0x02};
    CHECK(classify_exact(empties, sizeof(empties)) == WIDS_BLE_OTHER);

    /* length 0 ends the ad: what follows is controller padding, not data */
    uint8_t buf[80];
    const uint8_t zero[] = {0x00};
    size_t n = cat(buf, zero, 1, AIRTAG_AWAY, sizeof(AIRTAG_AWAY));
    CHECK(classify_exact(buf, n) == WIDS_BLE_OTHER);
    const uint8_t flags_then_zero[] = {0x02, 0x01, 0x06, 0x00};
    n = cat(buf, flags_then_zero, sizeof(flags_then_zero), AIRTAG_AWAY, sizeof(AIRTAG_AWAY));
    CHECK(classify_exact(buf, n) == WIDS_BLE_OTHER);
    const uint8_t pad[] = {0x00, 0x00, 0x00};
    n = cat(buf, AIRTAG_AWAY, sizeof(AIRTAG_AWAY), pad, sizeof(pad));
    CHECK(classify_exact(buf, n) == WIDS_BLE_APPLE_AWAY);
    CHECK(wids_ble_classify(NULL, 0) == WIDS_BLE_OTHER);
}

/* Anything the air can deliver: random bytes and mangled real ads. */
static void test_fuzz(void)
{
    srand(1234);
    uint8_t buf[80];
    int bad = 0;
    for (int it = 0; it < 50000; it++) {
        size_t n = (size_t)(rand() % 65);
        for (size_t j = 0; j < n; j++) buf[j] = (uint8_t)rand();
        if (n && it % 2) buf[0] = (uint8_t)(rand() % 8); /* short lengths: more structures */
        bad += (unsigned)classify_exact(buf, n) >= WIDS_BLE_N_KINDS;
    }
    for (int it = 0; it < 30000; it++) {
        size_t f = (size_t)rand() % N_FIXTURES;
        size_t n = FIXTURES[f].len;
        memcpy(buf, FIXTURES[f].ad, n);
        for (int flips = 1 + rand() % 3; flips > 0; flips--) buf[(size_t)rand() % n] = (uint8_t)rand();
        n = (size_t)rand() % (n + 1);
        bad += (unsigned)classify_exact(buf, n) >= WIDS_BLE_N_KINDS;
    }
    CHECK(bad == 0);
}

/* The screen and the JSON log print these; firmware is written against them. */
static void test_names_and_defaults(void)
{
    CHECK(strcmp(wids_ble_kind_name(WIDS_BLE_OTHER), "Other") == 0);
    CHECK(strcmp(wids_ble_kind_name(WIDS_BLE_APPLE_AWAY), "AirTag (away)") == 0);
    CHECK(strcmp(wids_ble_kind_name(WIDS_BLE_GOOGLE_AWAY), "Google tag (away)") == 0);
    CHECK(strcmp(wids_ble_kind_name(WIDS_BLE_GOOGLE_TAG), "Google tag") == 0);
    CHECK(strcmp(wids_ble_kind_name(WIDS_BLE_SAMSUNG_TAG), "Samsung SmartTag") == 0);
    CHECK(strcmp(wids_ble_kind_name(WIDS_BLE_TILE), "Tile") == 0);
    CHECK(strcmp(wids_ble_kind_name(WIDS_BLE_POPUP_APPLE), "Apple pop-up") == 0);
    CHECK(strcmp(wids_ble_kind_name(WIDS_BLE_POPUP_GOOGLE), "Android pop-up") == 0);
    CHECK(strcmp(wids_ble_kind_name(WIDS_BLE_POPUP_WINDOWS), "Windows pop-up") == 0);
    CHECK(strcmp(wids_ble_kind_name(WIDS_BLE_N_KINDS), "?") == 0);
    CHECK(strcmp(wids_ble_kind_name((wids_ble_kind_t)200), "?") == 0);
    wids_ble_cfg_t c;
    wids_ble_cfg_default(&c);
    CHECK(c.follow_min == 10 && c.follow_m == 300 && c.spam_addrs == 25);
    start();
    CHECK(g_b.cfg.follow_min == 10 && g_b.cfg.follow_m == 300 && g_b.cfg.spam_addrs == 25);
}

/* ------------------------------------------------------------ following */

/* The case the feature exists for: an AirTag slipped into your bag stays
 * with you while you walk 500 m in 12 minutes. One alert, then quiet for
 * 10 minutes (the user already knows), then a reminder if it is still there.
 * Starts at now_s = 0 like a fresh boot. */
static void test_follow_walk(void)
{
    start();
    for (uint32_t t = 0; t < 12 * 60; t++) {
        wids_ble_position(&g_b, t, north(500.0 * t / 720.0), LON0);
        if (t % 4 == 0) report(t, TAG_A, -62, AIRTAG_AWAY, sizeof(AIRTAG_AWAY));
        tick(t);
    }
    CHECK(g_nev == 1);
    CHECK(g_ev[0].ev == WIDS_BLE_EV_FOLLOWING && g_ev[0].kind == WIDS_BLE_APPLE_AWAY);
    CHECK(g_ev[0].minutes >= 8 && g_ev[0].minutes <= 12);
    CHECK(g_ev[0].metres >= 300 && g_ev[0].metres <= 500);
    CHECK(g_ev[0].addrs == 0);

    uint32_t first = g_ev_t[0];
    for (uint32_t t = 12 * 60; t < first + 600 + 60; t++) {
        wids_ble_position(&g_b, t, north(500.0 * t / 720.0), LON0);
        if (t % 4 == 0) report(t, TAG_A, -62, AIRTAG_AWAY, sizeof(AIRTAG_AWAY));
        tick(t);
    }
    CHECK(count_ev(WIDS_BLE_EV_FOLLOWING) == 2);
    CHECK(g_nev == 2 && g_ev_t[1] >= first + 600);

    wids_ble_summary_t s;
    wids_ble_summary(&g_b, first + 600 + 59, &s);
    CHECK(s.now[WIDS_BLE_APPLE_AWAY] == 1 && s.minutes[WIDS_BLE_APPLE_AWAY] >= 20 && s.has_fix);
}

/* You found the tag and left it behind at minute 16 (alerted at minute 7).
 * When the 10-minute quiet ends, the window still holds 8 minutes of it,
 * but it is gone: re-alerting on stale minutes would be a false alarm. */
static void test_follow_gone_no_realert(void)
{
    start();
    for (uint32_t t = 0; t < 25 * 60; t++) {
        wids_ble_position(&g_b, t, north(1000.0 * t / 720.0), LON0);
        if (t < 16 * 60 && t % 4 == 0) report(t, TAG_A, -62, AIRTAG_AWAY, sizeof(AIRTAG_AWAY));
        tick(t);
    }
    CHECK(g_nev == 1 && g_ev[0].ev == WIDS_BLE_EV_FOLLOWING && g_ev_t[0] < 16 * 60);
}

/* Google's separated tags are watched the same way as AirTags. */
static void test_follow_google(void)
{
    start();
    for (uint32_t t = 0; t < 15 * 60; t++) {
        wids_ble_position(&g_b, t, LAT0, LON0 + 0.0147 * t / 900.0); /* ~1 km east */
        if (t % 5 == 0) report(t, TAG_B, -70, FMDN_AWAY, sizeof(FMDN_AWAY));
        tick(t);
    }
    CHECK(g_nev == 1 && g_ev[0].ev == WIDS_BLE_EV_FOLLOWING && g_ev[0].kind == WIDS_BLE_GOOGLE_AWAY);
}

/* A neighbour's lost AirTag through the wall: heard all evening, but you
 * never moved (GPS jitters a few metres). Alerting here would teach the user
 * to ignore the alarm. It is still listed on the screen. */
static void test_follow_home_no_alert(void)
{
    start();
    srand(7);
    for (uint32_t t = 0; t < 30 * 60; t++) {
        double jn = (double)(rand() % 11 - 5), je = (double)(rand() % 11 - 5);
        wids_ble_position(&g_b, t, north(jn), LON0 + je / 68000.0);
        if (t % 3 == 0) report(t, TAG_A, -75, AIRTAG_AWAY, sizeof(AIRTAG_AWAY));
        tick(t);
    }
    CHECK(g_nev == 0);
    wids_ble_summary_t s;
    wids_ble_summary(&g_b, 30 * 60 - 1, &s);
    CHECK(s.now[WIDS_BLE_APPLE_AWAY] == 1 && s.minutes[WIDS_BLE_APPLE_AWAY] >= 29);
}

/* No GPS module, or no fix indoors: we cannot tell following from sitting
 * next to a lost tag, so we must stay quiet rather than guess. */
static void test_follow_no_gps_no_alert(void)
{
    start();
    for (uint32_t t = 0; t < 30 * 60; t++) {
        if (t % 4 == 0) report(t, TAG_A, -60, AIRTAG_AWAY, sizeof(AIRTAG_AWAY));
        tick(t);
    }
    CHECK(g_nev == 0);
    wids_ble_summary_t s;
    wids_ble_summary(&g_b, 30 * 60 - 1, &s);
    CHECK(!s.has_fix && s.minutes[WIDS_BLE_APPLE_AWAY] >= 29);
}

/* Tile, SmartTag and Google tags (0x40) do not say whether they are away
 * from their owner: it may be your own keys. Listed, never alerted, even
 * when they travel 2 km with you. */
static void test_follow_unknown_owner_no_alert(void)
{
    start();
    for (uint32_t t = 0; t < 30 * 60; t++) {
        wids_ble_position(&g_b, t, north(2000.0 * t / 1800.0), LON0);
        if (t % 4 == 0) {
            report(t, TAG_A, -60, TILE_SD, sizeof(TILE_SD));
            report(t, TAG_B, -61, SMARTTAG, sizeof(SMARTTAG));
            report(t, TAG_C, -62, FMDN_TAG, sizeof(FMDN_TAG));
        }
        tick(t);
    }
    CHECK(g_nev == 0);
    wids_ble_summary_t s;
    wids_ble_summary(&g_b, 30 * 60 - 1, &s);
    CHECK(s.now[WIDS_BLE_TILE] == 1 && s.minutes[WIDS_BLE_TILE] >= 29);
    CHECK(s.now[WIDS_BLE_SAMSUNG_TAG] == 1 && s.now[WIDS_BLE_GOOGLE_TAG] == 1);
}

/* Heard in only every other minute (5 of every 10) while you move: passing
 * contact, e.g. the same bus stop twice, not a tag riding along. */
static void test_follow_patchy_no_alert(void)
{
    start();
    for (uint32_t t = 0; t < 20 * 60; t++) {
        wids_ble_position(&g_b, t, north(1000.0 * t / 1200.0), LON0);
        if ((t / 60) % 2 == 0 && t % 4 == 0) report(t, TAG_A, -60, AIRTAG_AWAY, sizeof(AIRTAG_AWAY));
        tick(t);
    }
    CHECK(g_nev == 0);
}

/* ------------------------------------------------------------ spam */

/* Your own AirPods: one address showing its pairing card every second.
 * That is a normal device, not a flood. */
static void test_spam_airpods_no_alert(void)
{
    start();
    for (uint32_t t = 0; t < 60; t++) {
        report(t, PHONE, -45, APPLE_PAIRING, sizeof(APPLE_PAIRING));
        tick(t);
    }
    CHECK(g_nev == 0);
    wids_ble_summary_t s;
    wids_ble_summary(&g_b, 59, &s);
    CHECK(s.spam_addrs == 1 && s.now[WIDS_BLE_POPUP_APPLE] == 1);
}

/* A spam tool: a new random address for every pop-up, 3 Fast Pair + 1 Apple
 * a second. One SPAM naming the most common kind, quiet for 30 s, then a
 * reminder if the flood goes on. 160 addresses also overflow the table. */
static void test_spam_flood(void)
{
    start();
    uint32_t next = 0;
    uint8_t a[6];
    for (uint32_t t = 0; t < 10; t++) {
        for (int j = 0; j < 4; j++) {
            mk_addr(a, next++);
            if (j < 3) report(t, a, -50, FAST_PAIR, sizeof(FAST_PAIR));
            else report(t, a, -50, APPLE_PAIRING, sizeof(APPLE_PAIRING));
        }
        tick(t);
    }
    CHECK(g_nev == 1);
    CHECK(g_ev[0].ev == WIDS_BLE_EV_SPAM && g_ev[0].kind == WIDS_BLE_POPUP_GOOGLE);
    CHECK(g_ev[0].addrs >= 25 && g_ev[0].minutes == 0 && g_ev[0].metres == 0);
    wids_ble_summary_t s;
    wids_ble_summary(&g_b, 9, &s);
    CHECK(s.spam_addrs == 40 && s.now[WIDS_BLE_POPUP_GOOGLE] == 30 && s.now[WIDS_BLE_POPUP_APPLE] == 10);

    uint32_t first = g_ev_t[0];
    for (uint32_t t = 10; t < first + 35; t++) {
        for (int j = 0; j < 4; j++) {
            mk_addr(a, next++);
            report(t, a, -50, FAST_PAIR, sizeof(FAST_PAIR));
        }
        tick(t);
    }
    CHECK(g_nev == 2 && g_ev_t[1] >= first + 30);
    wids_ble_summary(&g_b, first + 34, &s);
    CHECK(s.spam_addrs == 40 && s.devices <= WIDS_BLE_ADDRS);
}

/* If the caller's buffer is full, the event waits for the next tick rather
 * than being swallowed by the quiet period. */
static void test_event_not_lost(void)
{
    start();
    uint8_t a[6];
    for (uint32_t i = 0; i < 30; i++) {
        mk_addr(a, i);
        report(5, a, -50, SWIFT_PAIR, sizeof(SWIFT_PAIR));
    }
    wids_ble_event_t ev[2];
    CHECK(wids_ble_tick(&g_b, 5, ev, 0) == 0);
    CHECK(wids_ble_tick(&g_b, 5, NULL, 4) == 0);
    CHECK(wids_ble_tick(&g_b, 6, ev, 2) == 1);
    CHECK(ev[0].ev == WIDS_BLE_EV_SPAM && ev[0].kind == WIDS_BLE_POPUP_WINDOWS && ev[0].addrs == 30);
}

/* ------------------------------------------------------------ summary */

/* What the screen shows, right from boot (now_s = 0 must not look "empty"). */
static void test_summary(void)
{
    wids_ble_summary_t s;
    start();
    wids_ble_summary(&g_b, 0, &s);
    CHECK(s.devices == 0 && !s.has_fix && s.spam_addrs == 0);
    for (int k = 0; k < WIDS_BLE_N_KINDS; k++) CHECK(s.rssi[k] == -128 && s.now[k] == 0);

    report(0, TAG_A, -70, AIRTAG_AWAY, sizeof(AIRTAG_AWAY));
    report(0, TAG_B, -80, TILE_SD, sizeof(TILE_SD));
    report(0, TAG_C, -55, TILE_LIST, sizeof(TILE_LIST));
    report(0, PHONE, -40, IPHONE, sizeof(IPHONE));
    wids_ble_position(&g_b, 0, LAT0, LON0);
    wids_ble_summary(&g_b, 0, &s);
    CHECK(s.devices == 4 && s.now[WIDS_BLE_APPLE_AWAY] == 1 && s.now[WIDS_BLE_TILE] == 2);
    CHECK(s.now[WIDS_BLE_OTHER] == 1 && s.rssi[WIDS_BLE_OTHER] == -40);
    CHECK(s.rssi[WIDS_BLE_TILE] == -55 && s.rssi[WIDS_BLE_APPLE_AWAY] == -70);
    CHECK(s.rssi[WIDS_BLE_SAMSUNG_TAG] == -128);
    CHECK(s.minutes[WIDS_BLE_APPLE_AWAY] == 1 && s.minutes[WIDS_BLE_TILE] == 1);
    CHECK(s.minutes[WIDS_BLE_OTHER] == 0 && s.minutes[WIDS_BLE_POPUP_APPLE] == 0);
    CHECK(s.has_fix);

    /* a Tile that also sends a plain ad is still a Tile */
    report(30, TAG_B, -60, IPHONE, sizeof(IPHONE));
    wids_ble_summary(&g_b, 30, &s);
    CHECK(s.now[WIDS_BLE_TILE] == 2 && s.now[WIDS_BLE_OTHER] == 1);

    wids_ble_summary(&g_b, 59, &s);
    CHECK(s.devices == 4);
    wids_ble_summary(&g_b, 60, &s); /* only the Tile re-heard at 30 s is still "now" */
    CHECK(s.devices == 1 && s.now[WIDS_BLE_TILE] == 1 && s.rssi[WIDS_BLE_TILE] == -60);
    CHECK(s.rssi[WIDS_BLE_APPLE_AWAY] == -128);
    wids_ble_summary(&g_b, 90, &s);
    CHECK(s.devices == 0);

    wids_ble_summary(&g_b, 119, &s);
    CHECK(s.has_fix);
    wids_ble_summary(&g_b, 120, &s);
    CHECK(!s.has_fix);

    /* the AirTag's streak survives two silent minutes, not three */
    wids_ble_summary(&g_b, 2 * 60 + 30, &s);
    CHECK(s.minutes[WIDS_BLE_APPLE_AWAY] == 1);
    wids_ble_summary(&g_b, 3 * 60 + 30, &s);
    CHECK(s.minutes[WIDS_BLE_APPLE_AWAY] == 0);
}

/* A crowd of phones passing once each must not evict the tracker we are
 * watching: it is refreshed every few seconds, so it is never the oldest. */
static void test_table_churn(void)
{
    start();
    uint8_t a[6];
    for (uint32_t t = 0; t < 300; t++) {
        mk_addr(a, 1000 + t);
        report(t, a, -80, IPHONE, sizeof(IPHONE));
        if (t % 10 == 0) report(t, TAG_A, -60, AIRTAG_AWAY, sizeof(AIRTAG_AWAY));
    }
    wids_ble_summary_t s;
    wids_ble_summary(&g_b, 299, &s);
    CHECK(s.now[WIDS_BLE_APPLE_AWAY] == 1 && s.minutes[WIDS_BLE_APPLE_AWAY] == 5);
    CHECK(s.devices == 61 && s.now[WIDS_BLE_OTHER] == 60);
}

int main(void)
{
    struct {
        const char *name;
        void (*fn)(void);
    } tests[] = {
        {"fixtures_well_formed", test_fixtures_well_formed},
        {"classify_trackers", test_classify_trackers},
        {"classify_popups", test_classify_popups},
        {"classify_priority", test_classify_priority},
        {"truncated_and_zero", test_truncated_and_zero},
        {"fuzz", test_fuzz},
        {"names_and_defaults", test_names_and_defaults},
        {"follow_walk", test_follow_walk},
        {"follow_gone_no_realert", test_follow_gone_no_realert},
        {"follow_google", test_follow_google},
        {"follow_home_no_alert", test_follow_home_no_alert},
        {"follow_no_gps_no_alert", test_follow_no_gps_no_alert},
        {"follow_unknown_owner", test_follow_unknown_owner_no_alert},
        {"follow_patchy_no_alert", test_follow_patchy_no_alert},
        {"spam_airpods_no_alert", test_spam_airpods_no_alert},
        {"spam_flood", test_spam_flood},
        {"event_not_lost", test_event_not_lost},
        {"summary", test_summary},
        {"table_churn", test_table_churn},
    };
    for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
        int before = g_fail;
        tests[i].fn();
        printf("%-26s %s\n", tests[i].name, g_fail == before ? "ok" : "FAILED");
    }
    printf("\n%d checks passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
