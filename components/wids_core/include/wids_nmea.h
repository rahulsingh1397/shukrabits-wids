#pragma once

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define WIDS_NMEA_MAX 120    /* longest line kept (NMEA says 82; some modules run longer) */
#define WIDS_GPS_SYSTEMS 5   /* GPS, GLONASS, Galileo, BeiDou, QZSS */

/* What the GPS module has told us so far. Start from all zeros. */
typedef struct {
    bool fix;                           /* GGA fix quality > 0 */
    int sats_used;                      /* GGA */
    float hdop;                         /* GGA; lower is better, 0 if unknown */
    double lat, lon;                    /* GGA degrees, south/west negative; last fix kept */
    float alt_m;                        /* GGA, above mean sea level */
    char utc[21];                       /* "2026-12-06T15:21:10Z" from RMC, "" until known */
    uint8_t in_view[WIDS_GPS_SYSTEMS];  /* GSV satellites in view, per system */
    uint32_t good;                      /* lines with a valid checksum */
    uint32_t bad;                       /* lines with a bad checksum or framing */
} wids_gps_t;

/* Feed one line ("$GNGGA,...*hh", CR/LF optional). Lines that fail the
 * checksum change nothing but g->bad. Returns true if the checksum was good. */
bool wids_nmea_line(wids_gps_t *g, const char *line);

/* Satellites in view, summed over all systems. */
int wids_gps_in_view(const wids_gps_t *g);

#ifdef __cplusplus
}
#endif
