/*
 * pn532.c — PN532 NFC module on I2C: boot-time detection, then tap-to-read.
 *
 * At boot: send GetFirmwareVersion and log whether a PN532 answered.
 * Tap-to-read (WIDS_PN532_READ): a low-priority task polls for ISO 14443A
 * cards (MIFARE, NTAG, DESFire, phones) and logs each new tap with a card ID
 * (a keyed hash of the UID, see card_id()), ATQA, SAK and a best-guess type
 * from SAK. It reads no card memory. The RF
 * field is 13.56 MHz, so it cannot disturb the 2.4 GHz capture, and the task
 * runs below the hopper and the detector.
 *
 * PN532 over I2C (NXP PN532 User Manual, 6.2.4): 7-bit address 0x24. Every
 * read starts with a status byte whose bit 0 (RDY) says a frame follows. For
 * each command the module first returns an ACK frame, then the response:
 *
 *   host:  00 00 FF LEN LCS D4 CMD   ARGS... DCS 00
 *   PN532: 00 00 FF LEN LCS D5 CMD+1 DATA... DCS 00
 *
 * DevKitC-1 wiring: SDA (header TXD) -> GPIO6, SCL (header RXD) -> GPIO7,
 * VCC -> 3V3, GND -> G. Module mode switches set to I2C (1 ON, 2 OFF).
 */
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "driver/i2c_master.h"
#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "nvs.h"
#include "psa/crypto.h"
#include "wids_node.h"

#if CONFIG_WIDS_PN532

static const char *TAG = "pn532";

#define PN532_ADDR 0x24
#define XFER_MS 50
#define MAX_ARGS 8
#define MAX_DATA 48 /* longest response DATA accepted (a type A target with ATS fits) */

enum {
    CMD_GET_FIRMWARE_VERSION = 0x02,
    CMD_SAM_CONFIGURATION = 0x14,
    CMD_RF_CONFIGURATION = 0x32,
    CMD_IN_LIST_PASSIVE_TARGET = 0x4A,
};

static const uint8_t ACK_FRAME[] = {0x00, 0x00, 0xFF, 0x00, 0xFF, 0x00};

static i2c_master_dev_handle_t s_dev;

/* Poll the status byte until RDY is set, for up to timeout_ms. */
static bool wait_ready(int timeout_ms)
{
    for (int t = 0; t < timeout_ms; t += 5) {
        uint8_t status = 0;
        if (i2c_master_receive(s_dev, &status, 1, XFER_MS) == ESP_OK && (status & 0x01)) {
            return true;
        }
        vTaskDelay(pdMS_TO_TICKS(5));
    }
    return false;
}

/* Send one command and copy its response DATA (after D5 CMD+1) to data[].
 * Returns NULL on success, otherwise a short reason for the log. */
static const char *pn532_call(uint8_t cmd, const uint8_t *args, size_t nargs, uint8_t data[MAX_DATA],
                              size_t *data_len, int resp_timeout_ms)
{
    if (nargs > MAX_ARGS) {
        return "too many arguments";
    }
    uint8_t f[9 + MAX_ARGS];
    size_t n = 0;
    const uint8_t len = (uint8_t)(2 + nargs); /* TFI + CMD + ARGS */
    uint8_t sum = (uint8_t)(0xD4 + cmd);
    f[n++] = 0x00;
    f[n++] = 0x00;
    f[n++] = 0xFF;
    f[n++] = len;
    f[n++] = (uint8_t)(0x100 - len);
    f[n++] = 0xD4;
    f[n++] = cmd;
    for (size_t i = 0; i < nargs; i++) {
        f[n++] = args[i];
        sum = (uint8_t)(sum + args[i]);
    }
    f[n++] = (uint8_t)(0x100 - sum);
    f[n++] = 0x00;

    if (i2c_master_transmit(s_dev, f, n, XFER_MS) != ESP_OK) {
        return "nothing acknowledged I2C address 0x24";
    }
    uint8_t b[1 + 7 + MAX_DATA + 2]; /* status + header + DATA + DCS + postamble */
    if (!wait_ready(100)) {
        return "no ACK frame (never ready)";
    }
    if (i2c_master_receive(s_dev, b, 1 + sizeof(ACK_FRAME), XFER_MS) != ESP_OK ||
        memcmp(b + 1, ACK_FRAME, sizeof(ACK_FRAME)) != 0) {
        return "bad ACK frame";
    }
    if (!wait_ready(resp_timeout_ms)) {
        /* Still busy: an ACK frame from the host aborts the running command. */
        i2c_master_transmit(s_dev, ACK_FRAME, sizeof(ACK_FRAME), XFER_MS);
        return "no response (never ready)";
    }
    if (i2c_master_receive(s_dev, b, sizeof(b), XFER_MS) != ESP_OK) {
        return "response read failed";
    }
    const uint8_t *r = b + 1; /* skip the status byte */
    const uint8_t rlen = r[3];
    if (r[0] != 0x00 || r[1] != 0x00 || r[2] != 0xFF || (uint8_t)(rlen + r[4]) != 0 || rlen < 2 ||
        rlen > 2 + MAX_DATA || r[5] != 0xD5 || r[6] != (uint8_t)(cmd + 1)) {
        return "unexpected response frame";
    }
    sum = 0;
    for (size_t i = 0; i <= rlen; i++) { /* TFI, CMD+1, DATA and DCS must sum to 0 */
        sum = (uint8_t)(sum + r[5 + i]);
    }
    if (sum != 0) {
        return "response checksum mismatch";
    }
    *data_len = (size_t)(rlen - 2);
    memcpy(data, r + 7, *data_len);
    return NULL;
}

#if CONFIG_WIDS_PN532_READ

typedef struct {
    uint8_t uid[10];
    uint8_t uid_len;
    uint8_t atqa[2];
    uint8_t sak;
} nfc_card_t;

/* Normal mode, and give up on a missing card after 2 retries instead of the
 * default of waiting forever, so each poll returns within tens of ms. */
static const char *configure(void)
{
    static const uint8_t sam[] = {0x01, 0x14, 0x01};
    static const uint8_t retries[] = {0x05, 0xFF, 0x01, 0x02}; /* MaxRetries: ATR, PSL, passive activation */
    uint8_t d[MAX_DATA];
    size_t n = 0;
    const char *why = pn532_call(CMD_SAM_CONFIGURATION, sam, sizeof(sam), d, &n, 100);
    if (!why) {
        why = pn532_call(CMD_RF_CONFIGURATION, retries, sizeof(retries), d, &n, 100);
    }
    return why;
}

/* One poll for a type A card at 106 kbps. Sets *found; returns NULL or a reason. */
static const char *poll_card(nfc_card_t *c, bool *found)
{
    static const uint8_t args[] = {0x01, 0x00}; /* at most 1 target, 106 kbps type A */
    uint8_t d[MAX_DATA];
    size_t n = 0;
    *found = false;
    const char *why = pn532_call(CMD_IN_LIST_PASSIVE_TARGET, args, sizeof(args), d, &n, 500);
    if (why) {
        return why;
    }
    if (n < 1 || d[0] == 0) {
        return NULL; /* NbTg = 0: no card in the field */
    }
    /* NbTg Tg ATQA(2) SAK UIDlen UID... [ATS] */
    if (n < 6 || (d[5] != 4 && d[5] != 7 && d[5] != 10) || n < (size_t)(6 + d[5])) {
        return "malformed target data";
    }
    c->atqa[0] = d[2];
    c->atqa[1] = d[3];
    c->sak = d[4];
    c->uid_len = d[5];
    memcpy(c->uid, d + 6, c->uid_len);
    *found = true;
    return NULL;
}

/* Best guess from SAK (NXP AN10833). Not a guarantee: clones and emulators lie. */
static const char *card_type(uint8_t sak)
{
    switch (sak) {
    case 0x00: return "MIFARE Ultralight/NTAG";
    case 0x08: return "MIFARE Classic 1K";
    case 0x09: return "MIFARE Mini";
    case 0x10:
    case 0x11: return "MIFARE Plus";
    case 0x18: return "MIFARE Classic 4K";
    case 0x20: return "ISO 14443-4 (DESFire, smart card or phone)";
    case 0x28: return "smart card with Classic 1K emulation";
    case 0x38: return "smart card with Classic 4K emulation";
    default: return "unknown";
    }
}

/* A 4-byte UID starting 0x08 is a random ID (ISO 14443-3): new on every tap. */
static bool uid_is_random(const nfc_card_t *c)
{
    return c->uid_len == 4 && c->uid[0] == 0x08;
}

/* Card IDs. Many door and locker systems accept a card on its UID alone, so a
 * logged UID is enough to make a working copy. The log gets a card ID instead:
 * the first 8 bytes of HMAC-SHA256(key, UID). The 32-byte key is random, made
 * on this board's first boot and kept in NVS; it is never printed. A card keeps
 * its ID across reboots and reflashes; `idf.py erase-flash` makes a new key and
 * so new IDs. */
#define ID_BYTES 8

static psa_key_id_t s_id_key;

static const char *load_id_key(bool *created)
{
    uint8_t key[32];
    size_t len = sizeof(key);
    nvs_handle_t h;
    *created = false;
    if (psa_crypto_init() != PSA_SUCCESS) {
        return "PSA crypto init failed";
    }
    if (nvs_open("wids_nfc", NVS_READWRITE, &h) != ESP_OK) {
        return "cannot open NVS";
    }
    esp_err_t err = nvs_get_blob(h, "id_key", key, &len);
    if (err == ESP_ERR_NVS_NOT_FOUND) {
        esp_fill_random(key, sizeof(key)); /* hardware RNG; Wi-Fi is on, so it is fully seeded */
        len = sizeof(key);
        err = nvs_set_blob(h, "id_key", key, len);
        if (err == ESP_OK) {
            err = nvs_commit(h);
        }
        *created = err == ESP_OK;
    }
    nvs_close(h);
    if (err != ESP_OK || len != sizeof(key)) {
        return "cannot read or store the key in NVS";
    }
    psa_key_attributes_t a = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_usage_flags(&a, PSA_KEY_USAGE_SIGN_MESSAGE);
    psa_set_key_algorithm(&a, PSA_ALG_HMAC(PSA_ALG_SHA_256));
    psa_set_key_type(&a, PSA_KEY_TYPE_HMAC);
    psa_set_key_bits(&a, 8 * sizeof(key));
    return psa_import_key(&a, key, sizeof(key), &s_id_key) == PSA_SUCCESS ? NULL : "PSA key import failed";
}

/* This card's ID as hex. Returns false if the HMAC failed. */
static bool card_id(const nfc_card_t *c, char out[2 * ID_BYTES + 1])
{
    uint8_t mac[PSA_HASH_LENGTH(PSA_ALG_SHA_256)];
    size_t n = 0;
    if (psa_mac_compute(s_id_key, PSA_ALG_HMAC(PSA_ALG_SHA_256), c->uid, c->uid_len, mac, sizeof(mac), &n) !=
            PSA_SUCCESS ||
        n < ID_BYTES) {
        return false;
    }
    for (int i = 0; i < ID_BYTES; i++) {
        snprintf(out + 2 * i, 3, "%02x", mac[i]);
    }
    return true;
}

static void report(const nfc_card_t *c)
{
    char id[2 * ID_BYTES + 1];
    if (!card_id(c, id)) {
        ESP_LOGE(TAG, "card tapped, but its ID could not be computed; not logged");
        return;
    }
#if CONFIG_WIDS_PN532_RAW_UID
    char uid[10 * 3], log_uid[40], json_uid[48];
    size_t o = 0;
    for (uint8_t i = 0; i < c->uid_len; i++) {
        o += (size_t)snprintf(uid + o, sizeof(uid) - o, "%s%02x", i ? ":" : "", c->uid[i]);
    }
    snprintf(log_uid, sizeof(log_uid), " uid=%s", uid);
    snprintf(json_uid, sizeof(json_uid), ",\"uid\":\"%s\"", uid);
#else
    const char *log_uid = "", *json_uid = "";
#endif
    const bool random = uid_is_random(c);
    wids_ui_card(id, card_type(c->sak), random);
    ESP_LOGI(TAG, "card tapped: id=%s%s%s  %s  [atqa=%02x%02x sak=%02x]", id,
             random ? " (random UID, new ID every tap)" : "", log_uid, card_type(c->sak), c->atqa[0], c->atqa[1],
             c->sak);
#if CONFIG_WIDS_JSON
    printf("NFC {\"ev\":\"tap\",\"t_ms\":%llu,\"card_id\":\"%s\"%s,\"uid_len\":%u,\"uid_random\":%s,"
           "\"atqa\":\"%02x%02x\",\"sak\":\"%02x\",\"type\":\"%s\"}\n",
           (unsigned long long)(esp_timer_get_time() / 1000), id, json_uid, (unsigned)c->uid_len,
           random ? "true" : "false", c->atqa[0], c->atqa[1], c->sak, card_type(c->sak));
#endif
}

/* Report a card once per tap: when it shows up after the reader has seen no
 * card for CLEAR_US, or when a different (fixed-UID) card replaces it. A card
 * held by hand drops out for a few polls at the edge of the antenna's range;
 * a poll-count threshold (0.4 s) turned one hold into two taps on real hardware. */
#define CLEAR_US 1000000LL

static void reader_task(void *arg)
{
    (void)arg;
    nfc_card_t c = {0}, last = {0};
    int64_t last_seen_us = -2 * CLEAR_US; /* "long ago": the first card always reports */
    bool failing = false;
    for (;;) {
        if (failing) {
            /* A power-cycled module has lost its settings: redo them first. */
            if (configure() != NULL) {
                vTaskDelay(pdMS_TO_TICKS(2000));
                continue;
            }
            ESP_LOGI(TAG, "PN532 responding again");
            wids_ui_nfc_status("ready: tap a card");
            failing = false;
        }
        bool found = false;
        const char *why = poll_card(&c, &found);
        if (why) {
            ESP_LOGW(TAG, "PN532 stopped responding (%s); retrying every 2 s", why);
            wids_ui_nfc_status("not responding, retrying");
            failing = true;
            vTaskDelay(pdMS_TO_TICKS(2000));
            continue;
        }
        if (found) {
            const int64_t now = esp_timer_get_time();
            const bool same = c.uid_len == last.uid_len && memcmp(c.uid, last.uid, c.uid_len) == 0;
            if (now - last_seen_us > CLEAR_US || (!same && !uid_is_random(&c))) {
                report(&c);
            }
            last = c;
            last_seen_us = now;
        }
        vTaskDelay(pdMS_TO_TICKS(CONFIG_WIDS_PN532_POLL_MS));
    }
}

#endif /* CONFIG_WIDS_PN532_READ */

/* GetFirmwareVersion, up to 3 tries: the first transfer may only wake it. */
static const char *ask_firmware(uint8_t fw[MAX_DATA], size_t *n)
{
    const char *why = NULL;
    for (int attempt = 0; attempt < 3; attempt++) {
        why = pn532_call(CMD_GET_FIRMWARE_VERSION, NULL, 0, fw, n, 500);
        if (!why && *n < 4) {
            why = "short firmware reply";
        }
        if (!why) {
            break;
        }
        vTaskDelay(pdMS_TO_TICKS(100));
    }
    return why;
}

/* Only our device goes: the bus stays for the display's touch chip (bus.c). */
static void release(esp_log_level_t prev)
{
    i2c_master_bus_rm_device(s_dev);
    esp_log_level_set("i2c.master", prev);
}

void wids_pn532_start(void)
{
    i2c_master_bus_handle_t bus = wids_i2c_bus(); /* shared with the display's touch chip */
    if (!bus) {
        wids_ui_nfc_status("I2C bus failed");
        return;
    }
    const i2c_device_config_t dev_cfg = {
        .dev_addr_length = I2C_ADDR_BIT_LEN_7,
        .device_address = PN532_ADDR,
        .scl_speed_hz = 100000,
    };
    if (i2c_master_bus_add_device(bus, &dev_cfg, &s_dev) != ESP_OK) {
        ESP_LOGW(TAG, "could not add I2C device 0x%02x", PN532_ADDR);
        wids_ui_nfc_status("I2C setup failed");
        return;
    }

    /* A missing module NACKs every transfer and the driver logs an error for
     * each one. This file reports PN532 failures itself, so keep the driver
     * quiet (the touch driver logs its own errors). */
    const esp_log_level_t prev = esp_log_level_get("i2c.master");
    esp_log_level_set("i2c.master", ESP_LOG_NONE);

    uint8_t fw[MAX_DATA];
    size_t n = 0;
    const char *why = ask_firmware(fw, &n);
    if (why && wids_i2c_recover()) { /* it may have grabbed the clock after a restart */
        ESP_LOGW(TAG, "PN532 did not answer (%s); I2C bus reset, asking again", why);
        why = ask_firmware(fw, &n);
    }
    if (why && wids_i2c_scl_low()) {
        ESP_LOGW(TAG, "PN532 not found: the I2C clock (SCL, GPIO%d) is held LOW, usually by a chip that was "
                      "mid-transfer when the C6 restarted. Unplug the USB cable for 3 seconds to power it off.",
                 CONFIG_WIDS_PN532_SCL);
        wids_ui_nfc_status("I2C stuck: unplug USB 3 s");
        release(prev);
        return;
    }
    if (why) {
        ESP_LOGW(TAG, "PN532 not found on SDA=GPIO%d SCL=GPIO%d: %s. Check wiring, 3V3 power and the "
                      "I2C mode switches (1 ON, 2 OFF), then power-cycle the module.",
                 CONFIG_WIDS_PN532_SDA, CONFIG_WIDS_PN532_SCL, why);
        wids_ui_nfc_status("not found: check its wiring");
        release(prev);
        return;
    }
    if (fw[0] != 0x32) {
        ESP_LOGW(TAG, "device at I2C 0x%02x answered as IC 0x%02x, not a PN532 (0x32)", PN532_ADDR,
                 (unsigned)fw[0]);
        wids_ui_nfc_status("another chip answered");
        release(prev);
        return;
    }
    ESP_LOGI(TAG, "PN532 found on I2C 0x%02x: firmware v%u.%u, support 0x%02x", PN532_ADDR, (unsigned)fw[1],
             (unsigned)fw[2], (unsigned)fw[3]);

#if CONFIG_WIDS_PN532_READ
    bool created = false;
    why = load_id_key(&created);
    if (why) {
        ESP_LOGW(TAG, "card ID key unavailable (%s); tap-to-read off", why);
        wids_ui_nfc_status("found, tap-to-read off");
        release(prev);
        return;
    }
    if (created) {
        ESP_LOGI(TAG, "created this board's card ID key (kept in NVS until erase-flash)");
    }
    why = configure();
    if (why) {
        ESP_LOGW(TAG, "PN532 setup failed (%s); tap-to-read off", why);
        wids_ui_nfc_status("setup failed");
        release(prev);
        return;
    }
    /* Priority 3: below the hopper (5) and the detector (10). */
    xTaskCreate(reader_task, "wids_nfc", 4096, NULL, 3, NULL);
    wids_ui_nfc_status("ready: tap a card");
#if CONFIG_WIDS_PN532_RAW_UID
    const char *raw_note = " and raw UIDs";
#else
    const char *raw_note = " (raw UIDs off)";
#endif
    ESP_LOGI(TAG, "tap-to-read on: ISO 14443A cards, polling every %d ms, logging card IDs%s",
             CONFIG_WIDS_PN532_POLL_MS, raw_note);
#else
    wids_ui_nfc_status("found, tap-to-read off");
    release(prev);
#endif
}

#else

void wids_pn532_start(void) {}

#endif
