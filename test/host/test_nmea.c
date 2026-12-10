/*
 * test_nmea.c — host tests for the GPS NMEA reader.
 *
 * Build & run:  make -C test/host check
 */
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "wids_nmea.h"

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

#define NEAR(a, b) (fabs((double)(a) - (double)(b)) < 1e-4)

/* Published reference sentence; its checksum was not made by this code. */
static const char *GGA_REF = "$GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,*47";

/* "$" + body + "*hh" with the checksum filled in, for made-up sentences. */
static const char *with_cs(const char *body)
{
    static char out[200];
    unsigned sum = 0;
    for (const char *p = body; *p; p++) sum ^= (unsigned char)*p;
    snprintf(out, sizeof(out), "$%s*%02X\r\n", body, sum);
    return out;
}

/* A reference fix gives the right position, so geotags will land in the right place. */
static void test_gga_fix(void)
{
    wids_gps_t g = {0};
    CHECK(wids_nmea_line(&g, GGA_REF));
    CHECK(g.fix && g.sats_used == 8 && NEAR(g.hdop, 0.9) && NEAR(g.alt_m, 545.4));
    CHECK(NEAR(g.lat, 48.0 + 7.038 / 60.0) && NEAR(g.lon, 11.0 + 31.0 / 60.0));
}

/* Serial noise must never move the position: a bad checksum changes nothing. */
static void test_bad_checksum_ignored(void)
{
    wids_gps_t g = {0};
    CHECK(wids_nmea_line(&g, GGA_REF));
    wids_gps_t before = g;
    char bad[100];
    strcpy(bad, GGA_REF);
    bad[20] = '9'; /* one digit of the latitude flipped */
    CHECK(!wids_nmea_line(&g, bad));
    CHECK(!wids_nmea_line(&g, "$GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,"));
    CHECK(!wids_nmea_line(&g, "$GPGGA,1*4"));
    CHECK(!wids_nmea_line(&g, "GPGGA,123519*47"));
    CHECK(g.bad == 4 && g.good == before.good);
    CHECK(g.lat == before.lat && g.lon == before.lon && g.fix == before.fix);
}

/* Indoors the module sends blank fields; they must read as "no fix", not shift
 * later fields (the HDOP 25.5 has to stay HDOP), and keep the last good position. */
static void test_no_fix_blank_fields(void)
{
    wids_gps_t g = {0};
    CHECK(wids_nmea_line(&g, GGA_REF));
    CHECK(wids_nmea_line(&g, with_cs("GNGGA,152110.000,,,,,0,00,25.5,,,,,,")));
    CHECK(!g.fix && g.sats_used == 0 && NEAR(g.hdop, 25.5));
    CHECK(NEAR(g.lat, 48.0 + 7.038 / 60.0));
}

/* South and west come out negative, or the map pin lands in the wrong hemisphere. */
static void test_south_west(void)
{
    wids_gps_t g = {0};
    CHECK(wids_nmea_line(&g, with_cs("GNGGA,010203.00,3351.000,S,15112.000,W,1,05,1.2,10.0,M,,M,,")));
    CHECK(NEAR(g.lat, -33.85) && NEAR(g.lon, -151.2));
}

/* RMC carries the date; the time string is what events will be stamped with.
 * NMEA sends a 2-digit year, read as 20yy. */
static void test_rmc_time(void)
{
    wids_gps_t g = {0};
    CHECK(wids_nmea_line(&g, with_cs("GNRMC,152110.000,A,4043.000,N,07400.000,W,0.0,0.0,061226,,,A")));
    CHECK(strcmp(g.utc, "2026-12-06T15:21:10Z") == 0);
    CHECK(wids_nmea_line(&g, with_cs("GNRMC,,V,,,,,,,,,,N")));
    CHECK(strcmp(g.utc, "2026-12-06T15:21:10Z") == 0); /* blank time keeps the last one */
}

/* A GPS+BDS module reports each system separately: the total is the sum, and a
 * newer report for one system replaces its count rather than adding to it. */
static void test_in_view_per_system(void)
{
    wids_gps_t g = {0};
    CHECK(wids_nmea_line(&g, with_cs("GPGSV,3,1,11,01,40,083,46,02,17,308,41,12,07,344,39,14,22,228,45")));
    CHECK(wids_nmea_line(&g, with_cs("BDGSV,2,1,07,01,40,083,,02,17,308,,03,07,344,,04,22,228,")));
    CHECK(wids_gps_in_view(&g) == 18);
    CHECK(wids_nmea_line(&g, with_cs("GPGSV,3,2,12,05,40,083,46")));
    CHECK(wids_nmea_line(&g, with_cs("GBGSV,1,1,02,01,40,083,")));
    CHECK(wids_gps_in_view(&g) == 14);
    CHECK(wids_nmea_line(&g, with_cs("GNGSA,A,3,01,02,,,,,,,,,,,1.5,0.9,1.2")));
    CHECK(wids_gps_in_view(&g) == 14 && g.good == 5);
}

/* Random bytes from a loose wire or wrong baud must not crash (run under ASan). */
static void test_fuzz(void)
{
    wids_gps_t g = {0};
    char line[300];
    srand(1);
    for (int i = 0; i < 20000; i++) {
        size_t n = (size_t)(rand() % (int)sizeof(line)); /* < sizeof(line), room for NUL */
        for (size_t j = 0; j < n; j++) line[j] = (char)(1 + rand() % 255);
        if (n > 0 && i % 2) line[0] = '$';
        line[n] = '\0';
        wids_nmea_line(&g, line);
    }
    CHECK(g.good + g.bad == 20000);
}

int main(void)
{
    struct {
        const char *name;
        void (*fn)(void);
    } tests[] = {
        {"gga_fix", test_gga_fix},
        {"bad_checksum_ignored", test_bad_checksum_ignored},
        {"no_fix_blank_fields", test_no_fix_blank_fields},
        {"south_west", test_south_west},
        {"rmc_time", test_rmc_time},
        {"in_view_per_system", test_in_view_per_system},
        {"fuzz", test_fuzz},
    };
    for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
        int before = g_fail;
        tests[i].fn();
        printf("%-26s %s\n", tests[i].name, g_fail == before ? "ok" : "FAILED");
    }
    printf("\n%d checks passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
