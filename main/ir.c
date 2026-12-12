/*
 * ir.c — infrared remote: learn a code from one of your remotes, keep it,
 * send it back, and "TV off" (the power code of the big TV brands).
 *
 *   receiver  KY-022 S pin -> CONFIG_WIDS_IR_RX (it pulls low while it sees IR)
 *   sender    CONFIG_WIDS_IR_TX -> 1 kOhm -> NPN base; the transistor switches
 *             the IR LED, so pin high = LED lit
 *
 * The RMT peripheral measures the receiver's pulses and makes the LED's
 * pulses, flashing it at the carrier rate (36-40 kHz) while a mark is sent.
 * One task runs one command at a time, so learning and sending never overlap.
 * The LED lights only when the screen asks; the receiver is on only while
 * Learn waits. Codes are kept in NVS (namespace "ir", keys s0..s5).
 */
#include <inttypes.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#include "driver/gpio.h"
#include "driver/rmt_encoder.h"
#include "driver/rmt_rx.h"
#include "driver/rmt_tx.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"
#include "nvs.h"
#include "wids_ir.h"
#include "wids_node.h"

#if CONFIG_WIDS_IR

static const char *TAG = "ir";

#define RES_HZ 1000000  /* 1 tick = 1 us */
#define RX_SYMBOLS 96   /* two of the RMT's 48-word memory blocks */
#define LEARN_MS 10000
#define MIN_DUR 9       /* fewer marks + spaces: a held button's repeat signal, or a flicker */

typedef struct {
    wids_ir_code_t code;           /* RAW: the timings below are sent as measured */
    uint16_t n;
    uint16_t dur[WIDS_IR_MAX_DUR];
} slot_t;

enum { CMD_LEARN, CMD_SEND, CMD_TV_OFF, CMD_CLEAR };
typedef struct {
    uint8_t cmd;
    int8_t slot;
} cmd_t;

static QueueHandle_t s_cmd, s_rx_done;
static rmt_channel_handle_t s_rx, s_tx;
static rmt_encoder_handle_t s_copy;
static slot_t s_slot[WIDS_IR_SLOTS];
static wids_ir_status_t s_st;
static rmt_symbol_word_t s_rx_buf[RX_SYMBOLS];
static rmt_symbol_word_t s_tx_buf[(WIDS_IR_MAX_DUR + 1) / 2];
static uint16_t s_dur[WIDS_IR_MAX_DUR];

static bool used(int i) { return s_slot[i].code.proto != WIDS_IR_RAW || s_slot[i].n > 0; }

static void publish(uint8_t busy, const char *note)
{
    s_st.busy = busy;
    snprintf(s_st.note, sizeof s_st.note, "%s", note);
    for (int i = 0; i < WIDS_IR_SLOTS; i++)
        snprintf(s_st.slot[i], sizeof s_st.slot[i], "%s", used(i) ? wids_ir_proto_name(s_slot[i].code.proto) : "");
    s_st.seq++;
    wids_ui_ir(&s_st);
    ESP_LOGI(TAG, "%s", note);
}

/* ------------------------------------------------------------ saved codes */

static void slot_key(int i, char key[4]) { snprintf(key, 4, "s%d", i); }

static void load_slots(void)
{
    nvs_handle_t h;
    if (nvs_open("ir", NVS_READONLY, &h) != ESP_OK) return; /* nothing saved yet */
    for (int i = 0; i < WIDS_IR_SLOTS; i++) {
        char key[4];
        slot_key(i, key);
        size_t len = sizeof s_slot[i];
        if (nvs_get_blob(h, key, &s_slot[i], &len) != ESP_OK || len < offsetof(slot_t, dur) ||
            s_slot[i].n > WIDS_IR_MAX_DUR || len != offsetof(slot_t, dur) + s_slot[i].n * sizeof(uint16_t)) {
            memset(&s_slot[i], 0, sizeof s_slot[i]); /* missing or damaged: empty */
        }
    }
    nvs_close(h);
}

static bool save_slot(int i)
{
    nvs_handle_t h;
    if (nvs_open("ir", NVS_READWRITE, &h) != ESP_OK) return false;
    char key[4];
    slot_key(i, key);
    esp_err_t err = used(i) ? nvs_set_blob(h, key, &s_slot[i], offsetof(slot_t, dur) + s_slot[i].n * sizeof(uint16_t))
                            : nvs_erase_key(h, key);
    if (err == ESP_ERR_NVS_NOT_FOUND) err = ESP_OK; /* clearing a slot that was never saved */
    if (err == ESP_OK) err = nvs_commit(h);
    nvs_close(h);
    if (err != ESP_OK) ESP_LOGW(TAG, "saving slot %d failed: %s", i + 1, esp_err_to_name(err));
    return err == ESP_OK;
}

/* ------------------------------------------------------------ learn */

static bool on_rx_done(rmt_channel_handle_t ch, const rmt_rx_done_event_data_t *ev, void *ctx)
{
    (void)ch;
    (void)ctx;
    BaseType_t woke = pdFALSE;
    const size_t n = ev->num_symbols;
    xQueueSendFromISR(s_rx_done, &n, &woke);
    return woke == pdTRUE;
}

/* RMT symbols (two level+length halves each) to alternating mark/space
 * lengths, starting and ending with a mark. A zero length ends the data. */
static size_t to_durations(const rmt_symbol_word_t *s, size_t ns, uint16_t *dur, size_t max)
{
    size_t n = 0;
    int level = 0;
    for (size_t i = 0; i < ns; i++) {
        const uint32_t d[2] = {s[i].duration0, s[i].duration1};
        const int l[2] = {s[i].level0, s[i].level1};
        for (int k = 0; k < 2; k++) {
            if (d[k] == 0) goto done;
            if (n == 0 && l[k] == 0) continue; /* dark before the first mark */
            if (n > 0 && l[k] == level) {      /* same level split over two halves */
                const uint32_t sum = dur[n - 1] + d[k];
                dur[n - 1] = (uint16_t)(sum > 0xFFFF ? 0xFFFF : sum);
                continue;
            }
            if (n == max) goto done;
            dur[n++] = (uint16_t)d[k];
            level = l[k];
        }
    }
done:
    if (n && level == 0) n--;
    return n;
}

static void learn(void)
{
    int free_i = -1;
    for (int i = 0; i < WIDS_IR_SLOTS && free_i < 0; i++)
        if (!used(i)) free_i = i;
    if (free_i < 0) {
        publish(0, "All 6 slots are full. Hold one to clear it.");
        return;
    }
    if (rmt_enable(s_rx) != ESP_OK) {
        publish(0, "Receiver failed to start");
        return;
    }
    publish(1, "Point your remote at the receiver and press a button (10 s)");
    xQueueReset(s_rx_done);
    /* Pulses under 2 us are noise; 12 ms of darkness ends a code. */
    const rmt_receive_config_t rc = {.signal_range_min_ns = 2000, .signal_range_max_ns = 12000000};
    const TickType_t end = xTaskGetTickCount() + pdMS_TO_TICKS(LEARN_MS);
    size_t n = 0, ns = 0;
    for (;;) {
        const TickType_t now = xTaskGetTickCount();
        if ((int32_t)(end - now) <= 0) break;
        if (rmt_receive(s_rx, s_rx_buf, sizeof s_rx_buf, &rc) != ESP_OK) break;
        if (xQueueReceive(s_rx_done, &ns, end - now) != pdTRUE) break;
        n = to_durations(s_rx_buf, ns, s_dur, WIDS_IR_MAX_DUR);
        if (n >= MIN_DUR) break;
        n = 0;
    }
    rmt_disable(s_rx); /* also drops a receive still waiting */
    if (!n) {
        publish(0, "Nothing heard. Is the receiver wired to its pin?");
        return;
    }
    if (ns >= RX_SYMBOLS) {
        publish(0, "Code too long to keep (air conditioners send long ones)");
        return;
    }
    slot_t *s = &s_slot[free_i];
    memset(s, 0, sizeof *s);
    char note[64];
    if (wids_ir_decode(s_dur, n, &s->code)) {
        snprintf(note, sizeof note, "Saved %s %X/%" PRIX32 " in slot %d", wids_ir_proto_name(s->code.proto),
                 s->code.addr, s->code.cmd, free_i + 1);
    } else {
        s->n = (uint16_t)n;
        memcpy(s->dur, s_dur, n * sizeof s_dur[0]);
        snprintf(note, sizeof note, "Saved an unknown code (%u pulses) in slot %d", (unsigned)n, free_i + 1);
    }
    if (!save_slot(free_i)) snprintf(note, sizeof note, "Learned, but saving failed: it is gone after a restart");
    publish(0, note);
}

/* ------------------------------------------------------------ send */

static bool tx_frame(const uint16_t *dur, size_t n, uint32_t carrier_hz)
{
    const rmt_carrier_config_t car = {.frequency_hz = carrier_hz, .duty_cycle = 0.33f};
    if (rmt_apply_carrier(s_tx, &car) != ESP_OK) return false;
    size_t ns = 0;
    for (size_t i = 0; i < n; i += 2) {
        const uint16_t mark = dur[i] > 32767 ? 32767 : dur[i]; /* 15-bit lengths */
        const uint16_t space = i + 1 < n ? (dur[i + 1] > 32767 ? 32767 : dur[i + 1]) : 100;
        s_tx_buf[ns++] = (rmt_symbol_word_t){.level0 = 1, .duration0 = mark, .level1 = 0, .duration1 = space};
    }
    const rmt_transmit_config_t tc = {.loop_count = 0};
    return rmt_transmit(s_tx, s_copy, s_tx_buf, ns * sizeof s_tx_buf[0], &tc) == ESP_OK &&
           rmt_tx_wait_all_done(s_tx, 1000) == ESP_OK;
}

/* A recognised code is rebuilt clean from its numbers; a RAW one goes out as
 * measured, at 38 kHz (the receiver hides the remote's own carrier rate, and
 * 38 kHz suits nearly every set). */
static bool send_code(const wids_ir_code_t *c, const uint16_t *raw, size_t raw_n)
{
    uint32_t hz = 38000;
    uint8_t frames = 1;
    const uint16_t *d = raw;
    size_t n = raw_n;
    if (c->proto != WIDS_IR_RAW) {
        n = wids_ir_encode(c, s_dur, WIDS_IR_MAX_DUR, &hz, &frames);
        d = s_dur;
    }
    if (!n) return false;
    for (int f = 0; f < frames; f++) {
        if (!tx_frame(d, n, hz)) return false;
        vTaskDelay(pdMS_TO_TICKS(WIDS_IR_FRAME_GAP_US / 1000));
    }
    return true;
}

static void send_slot(int i)
{
    char note[64];
    if (i < 0 || i >= WIDS_IR_SLOTS || !used(i)) return;
    snprintf(note, sizeof note, "Sending slot %d", i + 1);
    publish(2, note);
    const bool ok = send_code(&s_slot[i].code, s_slot[i].dur, s_slot[i].n);
    snprintf(note, sizeof note, ok ? "Sent slot %d" : "Sending slot %d failed", i + 1);
    publish(0, note);
}

static void tv_off(void)
{
    char note[64];
    int sent = 0;
    for (int i = 0; i < WIDS_IR_TV_OFF_N; i++) {
        snprintf(note, sizeof note, "TV off: %s", WIDS_IR_TV_BRAND[i]);
        publish(2, note);
        if (send_code(&WIDS_IR_TV_OFF[i], NULL, 0)) sent++;
        vTaskDelay(pdMS_TO_TICKS(150));
    }
    snprintf(note, sizeof note, "TV off sent for %d of %d brands", sent, WIDS_IR_TV_OFF_N);
    publish(0, note);
}

/* ------------------------------------------------------------ task */

static void ir_task(void *arg)
{
    (void)arg;
    cmd_t c;
    for (;;) {
        if (xQueueReceive(s_cmd, &c, portMAX_DELAY) != pdTRUE) continue;
        switch (c.cmd) {
        case CMD_LEARN: learn(); break;
        case CMD_SEND: send_slot(c.slot); break;
        case CMD_TV_OFF: tv_off(); break;
        case CMD_CLEAR:
            if (c.slot >= 0 && c.slot < WIDS_IR_SLOTS && used(c.slot)) {
                memset(&s_slot[c.slot], 0, sizeof s_slot[c.slot]);
                char note[32];
                snprintf(note, sizeof note, save_slot(c.slot) ? "Slot %d cleared" : "Clearing slot %d failed",
                         c.slot + 1);
                publish(0, note);
            }
            break;
        }
    }
}

static void post(uint8_t cmd, int slot)
{
    const cmd_t c = {.cmd = cmd, .slot = (int8_t)slot};
    if (s_cmd) xQueueSend(s_cmd, &c, 0); /* full: busy, and the tap is dropped */
}

void wids_ir_learn(void) { post(CMD_LEARN, -1); }
void wids_ir_send(int slot) { post(CMD_SEND, slot); }
void wids_ir_tv_off(void) { post(CMD_TV_OFF, -1); }
void wids_ir_clear(int slot) { post(CMD_CLEAR, slot); }

void wids_ir_start(void)
{
    load_slots();
    const rmt_tx_channel_config_t txc = {
        .gpio_num = CONFIG_WIDS_IR_TX,
        .clk_src = RMT_CLK_SRC_DEFAULT,
        .resolution_hz = RES_HZ,
        .mem_block_symbols = 48,
        .trans_queue_depth = 1,
    };
    const rmt_rx_channel_config_t rxc = {
        .gpio_num = CONFIG_WIDS_IR_RX,
        .clk_src = RMT_CLK_SRC_DEFAULT,
        .resolution_hz = RES_HZ,
        .mem_block_symbols = RX_SYMBOLS,
        .flags.invert_in = 1, /* the receiver pulls low while it sees IR */
    };
    const rmt_copy_encoder_config_t enc = {};
    const rmt_rx_event_callbacks_t cbs = {.on_recv_done = on_rx_done};
    s_rx_done = xQueueCreate(1, sizeof(size_t));
    s_cmd = xQueueCreate(2, sizeof(cmd_t));
    if (!s_rx_done || !s_cmd || rmt_new_tx_channel(&txc, &s_tx) != ESP_OK || rmt_new_copy_encoder(&enc, &s_copy) != ESP_OK ||
        rmt_enable(s_tx) != ESP_OK || rmt_new_rx_channel(&rxc, &s_rx) != ESP_OK ||
        rmt_rx_register_event_callbacks(s_rx, &cbs, NULL) != ESP_OK) {
        ESP_LOGE(TAG, "no free RMT channel or memory: infrared off");
        s_cmd = NULL;
        snprintf(s_st.note, sizeof s_st.note, "Infrared failed to start");
        wids_ui_ir(&s_st);
        return;
    }
    /* With nothing wired, a floating pin would "hear" noise: hold it at the
     * receiver's idle level. */
    gpio_set_pull_mode(CONFIG_WIDS_IR_RX, GPIO_PULLUP_ONLY);
    xTaskCreate(ir_task, "wids_ir", 4096, NULL, 5, NULL);
    int n = 0;
    for (int i = 0; i < WIDS_IR_SLOTS; i++) n += used(i);
    char note[64];
    snprintf(note, sizeof note, "Ready: receiver GPIO%d, LED GPIO%d, %d codes saved", CONFIG_WIDS_IR_RX,
             CONFIG_WIDS_IR_TX, n);
    publish(0, note);
}

#endif /* CONFIG_WIDS_IR */
