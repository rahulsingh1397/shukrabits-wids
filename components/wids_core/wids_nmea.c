/*
 * wids_nmea.c — minimal NMEA 0183 reader for a GPS module (ATGM336H and
 * similar). Pure C, so test/host runs it on a PC.
 *
 * Understood, from any talker (GP, GN, BD, GB, GL, GA, GQ):
 *   GGA  fix quality, satellites used, HDOP, position, altitude
 *   RMC  UTC date and time
 *   GSV  satellites in view, per system
 * Every other sentence is checksum-checked and ignored.
 */
#include "wids_nmea.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_FIELDS 24

static int hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

/* Copy the part between '$' and '*' into body if the checksum matches. */
static bool unframe(const char *line, char body[WIDS_NMEA_MAX + 1])
{
    if (line[0] != '$') return false;
    const char *star = strchr(line, '*');
    if (!star) return false;
    size_t n = (size_t)(star - line - 1);
    if (n < 6 || n > WIDS_NMEA_MAX) return false;
    int hi = hexval(star[1]);
    int lo = hi < 0 ? -1 : hexval(star[2]);
    if (lo < 0) return false;
    uint8_t sum = 0;
    for (const char *p = line + 1; p < star; p++) sum = (uint8_t)(sum ^ (uint8_t)*p);
    if (sum != ((hi << 4) | lo)) return false;
    memcpy(body, line + 1, n);
    body[n] = '\0';
    return true;
}

/* Split on ',' keeping empty fields: a receiver with no fix sends ",,,," and
 * strtok would merge those, shifting every later field into the wrong slot. */
static int split(char *s, char *f[MAX_FIELDS])
{
    int n = 0;
    f[n++] = s;
    for (; *s; s++) {
        if (*s != ',') continue;
        *s = '\0';
        if (n < MAX_FIELDS) f[n++] = s + 1;
    }
    return n;
}

/* "ddmm.mmmm" (lat) or "dddmm.mmmm" (lon) plus hemisphere -> signed degrees */
static double coord(const char *v, const char *hemi)
{
    double x = strtod(v, NULL);
    double deg = (double)(int)(x / 100.0);
    double d = deg + (x - deg * 100.0) / 60.0;
    return (hemi[0] == 'S' || hemi[0] == 'W') ? -d : d;
}

static int system_slot(const char *talker)
{
    static const char *const k[WIDS_GPS_SYSTEMS] = {"GP", "GL", "GA", "BD", "GQ"};
    if (strncmp(talker, "GB", 2) == 0) return 3; /* BeiDou, newer talker ID */
    for (int i = 0; i < WIDS_GPS_SYSTEMS; i++)
        if (strncmp(talker, k[i], 2) == 0) return i;
    return -1;
}

static void gga(wids_gps_t *g, char **f, int n)
{
    if (n < 10) return;
    g->fix = atoi(f[6]) > 0;
    g->sats_used = atoi(f[7]);
    g->hdop = (float)strtod(f[8], NULL);
    if (g->fix && f[2][0] && f[4][0]) {
        g->lat = coord(f[2], f[3]);
        g->lon = coord(f[4], f[5]);
        g->alt_m = (float)strtod(f[9], NULL);
    }
}

static void rmc(wids_gps_t *g, char **f, int n)
{
    if (n < 10 || strlen(f[1]) < 6 || strlen(f[9]) != 6) return;
    const char *t = f[1], *d = f[9]; /* hhmmss.ss, ddmmyy */
    snprintf(g->utc, sizeof(g->utc), "20%.2s-%.2s-%.2sT%.2s:%.2s:%.2sZ", d + 4, d + 2, d, t, t + 2,
             t + 4);
}

static void gsv(wids_gps_t *g, const char *talker, char **f, int n)
{
    int s = system_slot(talker);
    if (n < 4 || s < 0) return;
    int v = atoi(f[3]);
    g->in_view[s] = (uint8_t)(v < 0 ? 0 : v > 99 ? 99 : v);
}

bool wids_nmea_line(wids_gps_t *g, const char *line)
{
    char body[WIDS_NMEA_MAX + 1];
    char *f[MAX_FIELDS];
    if (!unframe(line, body)) {
        g->bad++;
        return false;
    }
    g->good++;
    int n = split(body, f);
    if (strlen(f[0]) != 5) return true; /* proprietary ($P...) and odd types */
    const char *type = f[0] + 2;
    if (strcmp(type, "GGA") == 0) gga(g, f, n);
    else if (strcmp(type, "RMC") == 0) rmc(g, f, n);
    else if (strcmp(type, "GSV") == 0) gsv(g, f[0], f, n);
    return true;
}

int wids_gps_in_view(const wids_gps_t *g)
{
    int sum = 0;
    for (int i = 0; i < WIDS_GPS_SYSTEMS; i++) sum += g->in_view[i];
    return sum;
}
