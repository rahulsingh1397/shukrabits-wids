#pragma once

/* Infrared remote codes: build the on/off timings of a code from its numbers
 * (to send), and read the numbers back out of timings a receiver measured
 * (to learn). Pure C (no ESP-IDF) so the PC tests build it too.
 *
 * Timings are microseconds, alternating "light on" (mark) and "light off"
 * (space), starting and ending with a mark. While a mark is sent the LED
 * flashes at the carrier frequency (36-40 kHz); a receiver module strips that
 * carrier and hands over only the marks and spaces. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define WIDS_IR_MAX_DUR 191 /* marks + spaces in one code (96 receiver slots, last space unused) */

typedef enum {
    WIDS_IR_RAW = 0,   /* not recognised: kept and sent back as measured */
    WIDS_IR_NEC,       /* LG, Toshiba and many others; 8-bit or 16-bit address */
    WIDS_IR_SAMSUNG,   /* Samsung32 */
    WIDS_IR_SONY,      /* SIRC, 12, 15 or 20 bits */
    WIDS_IR_RC5,       /* Philips; sent only, learned codes stay RAW */
    WIDS_IR_KASEIKYO,  /* Panasonic and others, 48 bits */
} wids_ir_proto_t;

typedef struct {
    uint8_t proto;  /* wids_ir_proto_t */
    uint8_t bits;   /* SONY: 12, 15 or 20; otherwise ignored */
    uint16_t addr;  /* NEC above 0xFF: 16-bit "extended" address */
    uint32_t cmd;   /* KASEIKYO: the 32 bits after the 16-bit addr */
} wids_ir_code_t;

/* Timings for one press of `c`. Returns how many marks + spaces were written
 * (0 for RAW or if `max` is too small). *carrier_hz gets the flash rate and
 * *frames how many times a remote sends the frame per press (Sony: 3), with
 * WIDS_IR_FRAME_GAP_US of darkness after each. */
#define WIDS_IR_FRAME_GAP_US 25000
size_t wids_ir_encode(const wids_ir_code_t *c, uint16_t *dur, size_t max, uint32_t *carrier_hz, uint8_t *frames);

/* Recognise measured timings. Receiver modules stretch marks and shorten
 * spaces by up to ~150 us, so every length is matched with a margin. Returns
 * false (and RAW) if no protocol fits; the timings can still be sent as-is. */
bool wids_ir_decode(const uint16_t *dur, size_t n, wids_ir_code_t *out);

const char *wids_ir_proto_name(uint8_t proto); /* "NEC", "Sony", ... "Raw" */

/* "TV off": the power code of each big TV brand, from the brands' published
 * protocol numbers. Power is a toggle on most sets: a TV already off turns on. */
#define WIDS_IR_TV_OFF_N 6
extern const wids_ir_code_t WIDS_IR_TV_OFF[WIDS_IR_TV_OFF_N];
extern const char *const WIDS_IR_TV_BRAND[WIDS_IR_TV_OFF_N];

#ifdef __cplusplus
}
#endif
