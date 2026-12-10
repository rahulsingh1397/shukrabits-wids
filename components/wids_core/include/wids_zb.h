#pragma once

/* IEEE 802.15.4 watcher (the radio Zigbee and Thread smart-home gadgets use).
 * Pure C (no ESP-IDF) so the PC tests build it too. It only reads frames the
 * radio already heard; nothing here can transmit. Device addresses are not
 * kept: networks are counted by PAN ID. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define WIDS_ZB_CH_FIRST 11
#define WIDS_ZB_CH_LAST 26
#define WIDS_ZB_CHANNELS 16
#define WIDS_ZB_NETS 16      /* networks remembered (oldest replaced first) */

typedef enum { WIDS_ZB_UNKNOWN = 0, WIDS_ZB_ZIGBEE, WIDS_ZB_THREAD } wids_zb_tech_t;

typedef struct {
    uint8_t type;           /* MAC frame type: 0 beacon, 1 data, 2 ack, 3 command, others as sent */
    bool secured;           /* MAC security bit */
    bool has_pan;
    uint16_t pan;           /* destination PAN ID, else source PAN ID */
    wids_zb_tech_t tech;    /* best guess, see wids_zb_parse */
} wids_zb_frame_t;

/* Parse one MAC frame (MPDU: frame control first, 2-byte FCS last; the PHY
 * length byte NOT included). Never reads past len. Returns false if the
 * header is too short or malformed. Technology guess:
 *   beacon payload protocol ID 0x00 -> Zigbee, 0x03 -> Thread;
 *   MAC-secured data/command -> Thread (Zigbee secures at its own layer);
 *   unsecured payload starting with a 6LoWPAN dispatch (0x41, 0x60-0x7F IPHC,
 *     0x80-0xBF mesh, 0xC0-0xC7 / 0xE0-0xE7 fragment) -> Thread;
 *   unsecured data whose 2-byte Zigbee NWK frame control has protocol
 *     version 2 (bits 2-5) -> Zigbee;
 *   acks and anything else -> UNKNOWN. */
bool wids_zb_parse(const uint8_t *mpdu, size_t len, wids_zb_frame_t *out);

typedef struct {
    uint16_t pan;
    uint8_t channel;        /* 11..26 */
    uint8_t tech;           /* wids_zb_tech_t; a known tech is never overwritten by UNKNOWN */
    uint32_t frames;
    int8_t rssi;            /* strongest, dBm */
    uint32_t last_s;
} wids_zb_net_t;

typedef struct {
    uint32_t frames[WIDS_ZB_CHANNELS];   /* index = channel - 11 */
    int8_t rssi[WIDS_ZB_CHANNELS];       /* strongest frame, dBm; -128 if none */
    int8_t noise[WIDS_ZB_CHANNELS];      /* last energy reading, dBm; -128 if none */
    wids_zb_net_t nets[WIDS_ZB_NETS];
    uint8_t n_nets;
    uint32_t zigbee, thread, unknown;    /* frames per technology */
} wids_zb_t;

void wids_zb_init(wids_zb_t *z);

/* One received frame (same layout as wids_zb_parse). Frames on a channel
 * outside 11..26 are ignored. */
void wids_zb_add(wids_zb_t *z, uint32_t now_s, uint8_t channel, int8_t rssi,
                 const uint8_t *mpdu, size_t len);

/* An energy-detect reading for a channel. */
void wids_zb_noise(wids_zb_t *z, uint8_t channel, int8_t dbm);

/* Networks heard in the last `window_s` seconds, per technology. */
void wids_zb_count(const wids_zb_t *z, uint32_t now_s, uint32_t window_s,
                   uint16_t *zigbee, uint16_t *thread, uint16_t *unknown);

#ifdef __cplusplus
}
#endif
