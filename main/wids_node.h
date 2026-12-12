/*
 * wids_node.h — glue between the radio, the channel hopper and the detector.
 *
 * Data flow (one queue, one consumer):
 *
 *   Wi-Fi driver task ──promiscuous cb──► [msg queue] ──► detector task
 *   hopper task ───────WINDOW_END──────►      │            (owns wids_detector_t,
 *                                             │             the LED and the logs)
 *
 * Only the detector task touches detector state, so no locks are needed.
 * The queue also keeps ordering: a channel's frames are queued before the
 * WINDOW_END that closes that channel's dwell.
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "driver/i2c_types.h"
#include "esp_err.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "sdkconfig.h"
#include "wids_ble.h"
#include "wids_detector.h"
#include "wids_nmea.h"
#include "wids_zb.h"

typedef enum {
    WIDS_MSG_FRAME = 0,
    WIDS_MSG_WINDOW_END,
} wids_msg_kind_t;

typedef struct {
    uint8_t kind;      /* wids_msg_kind_t */
    uint8_t channel;
    int8_t rssi;
    uint8_t _pad;
    uint16_t len;      /* original frame length (without FCS) */
    uint16_t caplen;   /* bytes stored in data[] */
    uint32_t window_us;
    uint64_t t_us;     /* esp_timer_get_time(): 64-bit, never wraps */
    uint8_t data[CONFIG_WIDS_SNAPLEN];
} wids_msg_t;

extern QueueHandle_t g_wids_queue;

/* capture.c */
void wids_capture_start(void);
uint32_t wids_capture_drops(void);
uint32_t wids_capture_rx(void);

/* hopper.c */
void wids_hopper_start(void);
uint32_t wids_hopper_window_drops(void);

/* status_led.c */
void wids_led_init(void);
void wids_led_set_state(int state); /* 0 idle, 1 suspect, 2 attack */

/* pn532.c */
void wids_pn532_start(void); /* detect a PN532 on I2C; if found, start tap-to-read */

/* gps.c */
void wids_gps_start(void); /* read NMEA on UART1; log fix status every stats interval */

/* radios.c */
void wids_radios_start(void); /* NRF24 + CC1101 SPI wiring check; never transmits */
/* Listen with one radio while its screen is open (receive only), or stop. */
enum { WIDS_BAND_OFF = 0, WIDS_BAND_24, WIDS_BAND_SUB };
#define WIDS_NRF_CHANNELS 126 /* 2400-2525 MHz, 1 MHz each */
#define WIDS_SUB_STEPS 100    /* 430.0-439.9 MHz, 100 kHz each */
void wids_radios_listen(int band);

/* ble.c: Bluetooth watcher. Passive scan only: the radio never sends. */
#if CONFIG_WIDS_BLE
void wids_ble_start(void);
void wids_ble_gps(const wids_gps_t *g); /* GPS task: positions for the "following" check */
#else
static inline void wids_ble_start(void) {}
static inline void wids_ble_gps(const wids_gps_t *g) { (void)g; }
#endif

/* zb.c: Zigbee/Thread (802.15.4) watcher, only while Listen is on (the
 * screen stops it when left). Receive only: automatic acknowledgements are
 * switched off. While it runs, Wi-Fi hears nothing: they share one antenna. */
#if CONFIG_WIDS_ZB
void wids_zb_start(void); /* at boot: make sure the 802.15.4 radio is stopped */
void wids_zb_listen(bool on);
bool wids_zb_listening(void); /* false again if the radio refused to start */
#else
static inline void wids_zb_start(void) {}
static inline void wids_zb_listen(bool on) { (void)on; }
static inline bool wids_zb_listening(void) { return false; }
#endif

/* ir.c: infrared remote. One task runs one command at a time; the calls only
 * queue a command, so the screen can call them. The LED lights only for
 * wids_ir_send / wids_ir_tv_off; the receiver listens only during Learn. */
#define WIDS_IR_SLOTS 6
typedef struct {
    uint8_t busy;                 /* 0 idle, 1 waiting for a remote, 2 sending */
    uint32_t seq;                 /* +1 per change */
    char note[64];                /* the last result, for the screen */
    char slot[WIDS_IR_SLOTS][12]; /* "" empty, else the protocol: "NEC", "Raw" */
} wids_ir_status_t;
#if CONFIG_WIDS_IR
void wids_ir_start(void);
void wids_ir_learn(void);     /* wait up to 10 s for a remote; save its code in a free slot */
void wids_ir_send(int slot);
void wids_ir_tv_off(void);
void wids_ir_clear(int slot);
#else
static inline void wids_ir_start(void) {}
static inline void wids_ir_learn(void) {}
static inline void wids_ir_send(int slot) { (void)slot; }
static inline void wids_ir_tv_off(void) {}
static inline void wids_ir_clear(int slot) { (void)slot; }
#endif

/* bus.c: the shared SPI and I2C buses, set up by whichever module asks first */
#define WIDS_SPI_HOST SPI2_HOST
#if CONFIG_WIDS_DISPLAY
#define WIDS_SPI_MAX_TRANSFER (240 * 40 * 2) /* one display chunk of 40 lines */
#else
#define WIDS_SPI_MAX_TRANSFER 0              /* driver default, 4092 bytes */
#endif
esp_err_t wids_spi_bus_init(void);
i2c_master_bus_handle_t wids_i2c_bus(void); /* NULL if the bus could not be made */
bool wids_i2c_scl_low(void);  /* a chip is holding the I2C clock down */
bool wids_i2c_recover(void);  /* wait for SCL, reset the bus; true if SCL is free */

/* sdlog.c: alerts, networks (WiGLE CSV, with a GPS fix) and alert frames
 * (pcap) on the display's micro SD card. Writes only; no card is fine. */
#if CONFIG_WIDS_SD
void wids_sd_start(void);
void wids_sd_event(const wids_event_t *ev);          /* any task */
void wids_sd_frame(const wids_msg_t *m);             /* detector task */
void wids_sd_networks(const wids_detector_t *d);     /* detector task */
void wids_sd_gps(const wids_gps_t *g);               /* GPS task */
#else
static inline void wids_sd_start(void) {}
static inline void wids_sd_event(const wids_event_t *ev) { (void)ev; }
static inline void wids_sd_frame(const wids_msg_t *m) { (void)m; }
static inline void wids_sd_networks(const wids_detector_t *d) { (void)d; }
static inline void wids_sd_gps(const wids_gps_t *g) { (void)g; }
#endif

/* main.c: "my networks", saved in NVS and handed to the detector. Any task. */
int wids_mine_toggle(const uint8_t bssid[6], const char *ssid); /* saves now: count saved, -1 full, -2 save failed */
bool wids_mine_has(const uint8_t bssid[6]);

/* display.c + ui.c: touchscreen UI. The hooks only copy data into the
 * screen's model, so any task may call them, before or after start. */
#if CONFIG_WIDS_DISPLAY
bool wids_display_init(void); /* panel, touch, backlight, LVGL; false if the panel failed */
void wids_display_backlight(int percent);
void wids_display_snapshot(void); /* CONFIG_WIDS_UI_SNAPSHOT: print the next full frame */
void wids_ui_start(void);
void wids_ui_event(const wids_event_t *ev);
void wids_ui_tick(const wids_detector_t *det, uint8_t channel, uint32_t rx, uint32_t drops); /* detector task only */
void wids_ui_gps(const wids_gps_t *g, uint32_t bytes, uint32_t good);
void wids_ui_nfc_status(const char *status);
void wids_ui_card(const char *id, const char *type, bool random_uid);
void wids_ui_radios(const char *nrf, const char *cc);
void wids_ui_sd(const char *status); /* "none", "error" or "7.4 GB free" */
/* One sweep: 2.4 GHz = % of samples with a signal per channel; Sub-GHz = dBm per step. */
void wids_ui_listen(int band, const int8_t *level, int n);
void wids_ui_ble(const wids_ble_summary_t *s);       /* once a second */
void wids_ui_ble_event(const wids_ble_event_t *ev);
void wids_ui_zb(const wids_zb_t *z, uint8_t channel); /* while the Zigbee screen is open */
void wids_ui_ir(const wids_ir_status_t *s);
#else
static inline void wids_ui_start(void) {}
static inline void wids_ui_event(const wids_event_t *ev) { (void)ev; }
static inline void wids_ui_tick(const wids_detector_t *d, uint8_t c, uint32_t r, uint32_t x) { (void)d; (void)c; (void)r; (void)x; }
static inline void wids_ui_gps(const wids_gps_t *g, uint32_t b, uint32_t n) { (void)g; (void)b; (void)n; }
static inline void wids_ui_nfc_status(const char *s) { (void)s; }
static inline void wids_ui_card(const char *i, const char *t, bool r) { (void)i; (void)t; (void)r; }
static inline void wids_ui_radios(const char *n, const char *c) { (void)n; (void)c; }
static inline void wids_ui_sd(const char *s) { (void)s; }
static inline void wids_ui_listen(int b, const int8_t *l, int n) { (void)b; (void)l; (void)n; }
static inline void wids_ui_ble(const wids_ble_summary_t *s) { (void)s; }
static inline void wids_ui_ble_event(const wids_ble_event_t *ev) { (void)ev; }
static inline void wids_ui_zb(const wids_zb_t *z, uint8_t c) { (void)z; (void)c; }
static inline void wids_ui_ir(const wids_ir_status_t *s) { (void)s; }
#endif
