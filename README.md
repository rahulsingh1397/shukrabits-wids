# c6-wids — passive deauth/disassoc flood detector for the ESP32-C6

Receive-only firmware for the ESP32-C6-DevKitC-1 (ESP-IDF v6.1.x). It sniffs
802.11 management frames, classifies every subtype, learns each access
point's baseline from its beacons, and scores deauth/disassoc activity per
BSSID. Wi-Fi mode is NULL: it never associates, never beacons, never transmits.

## Layout

```
components/wids_core/   pure C, no ESP-IDF deps: parser, AP table, detector, JSON
main/                   firmware glue: capture callback, channel hopper, LED, app_main
test/host/              unit tests + synthetic pcap fixtures (run on your PC)
tools/pcap_replay.c     run the same detector over any .pcap on your PC
```

## Receive-only rule

This is not an offensive security project. The firmware only listens, and
features that attack are never written: no sending Wi-Fi frames (disconnects,
beacon spam, Karma, fake access points or login portals), no Bluetooth
advertising or spoofing, no CC1101 replay or jamming, no NRF24 injection or
jamming, no writing, cloning or emulating NFC cards. There is no build-time
check for this; the rule is kept by not writing that code.

## Display UI (optional MSP2834, 2.8" ILI9341V + FT6336G touch)

`menuconfig -> C6 WIDS node -> Display`. A status bar (ALL CLEAR / SUSPICIOUS /
ATTACK) over four tabs: Alerts, Wi-Fi (strongest networks), GPS, Radios (NFC
reader, last card ID, NRF24 and CC1101 checks). Touch only switches tabs.
Wiring: LCD_CS 18, LCD_RS 19, LED 2, SD_CS 0 (held high), SDI/SCK/SDO on the
shared SPI pins 22/21/23, CTP_SDA/SCL on the PN532's I2C pins 6/7, VCC, LCD_RST
and CTP_RST on 3.3 V. With no display wired the firmware runs as before. If
colours look like a negative or red and blue swap, flip `Invert colours` or
`BGR` in the same menu. The app partition is 4 MB (`partitions.csv`).

## Build and flash (board on the "UART" USB-C port)

```
. $IDF_PATH/export.sh            # or the EIM-provided activation script
idf.py set-target esp32c6        # first time only
idf.py build
idf.py -p <PORT> flash monitor   # Ctrl-] to leave the monitor
```

Settings live under `idf.py menuconfig` -> "C6 WIDS node" (country, hop
list, dwell, thresholds, LED).

## Host tests and replay (no board needed)

```
make -C test/host check          # unit tests under ASan/UBSan + replay fixtures
make -C test/host replay         # builds test/host/pcap_replay
test/host/pcap_replay capture.pcap
```

pcap_replay reads classic pcap with linktype 105 (raw 802.11) or 127
(radiotap). Convert pcapng first: `editcap -F pcap in.pcapng out.pcap`.

## Output

Human log lines, plus one machine line per event:

```
WIDS {"ev":"attack_start","bssid":"..","ssid":"..","ch":6,"score":95,
      "flags":"rate_crit,bcast,seq_anomaly,rssi_mismatch","fps":100,...,
      "pmf":"off","effective":"yes"}
```

Events: `burst`, `attack_start`, `attack_update`, `attack_end`, `channel_flood`.
`effective` reads the target network's PMF setting: `no-pmf` means the
frames were forged against a network whose clients will ignore them.

## NFC card taps (optional PN532)

A PN532 on I2C (SDA=GPIO6, SCL=GPIO7, 3V3, GND; module switches 1 ON,
2 OFF) is detected at boot. With `WIDS_PN532_READ` on, each tapped
ISO 14443A card is logged once per tap:

```
NFC {"ev":"tap","card_id":"3f9a1c0b7d2e4a51","uid_len":4,"uid_random":false,
     "atqa":"0004","sak":"08","type":"MIFARE Classic 1K",...}
```

`card_id` stands in for the UID: the first 8 bytes of HMAC-SHA256 over the
UID, keyed with a random 32-byte key the board makes on first boot and keeps
in NVS (never printed). A card keeps its ID on this board across reboots and
reflashes; `idf.py erase-flash` makes a new key, so new IDs. Many door and
locker systems accept a card on its UID alone, so a log of raw UIDs can be
used to copy cards. `WIDS_PN532_RAW_UID` (off by default) logs them too.

`type` is a best guess from SAK. Only what the card announces (UID, ATQA,
SAK) is read, never card memory. 125 kHz proximity cards are invisible to
the PN532. Settings: menuconfig -> "C6 WIDS node".

## GPS (optional ATGM336H or any NMEA module)

Wiring: GPS VCC -> 5V, GND -> G, GPS TX -> GPIO20, GPS RX -> GPIO3, PPS
unused. The board only listens (9600 baud). Every stats interval it logs one
of:

```
gps: no data: check GPS TX -> GPIO20, VCC -> 5V and GND
gps: no fix yet: 2 satellites in view, utc=2026-12-06T18:04:35Z (needs a view of the sky)
gps: fix: 7 sats used, 11 in view, hdop=1.2 lat=.. lon=.. alt=..m utc=..
```

A fix needs the antenna (tan ceramic side up) at a window or outdoors.
Once there is a fix, the log holds your position: keep that in mind before
sharing log files. Settings: menuconfig -> "C6 WIDS node" -> GPS.

## Logging to your PC

`tools/wids_logger.py` reads the serial port, echoes every line, and stores
them under `logs/` (one set of files per local day):

```
python tools/wids_logger.py --port COM3     # Ctrl-C to stop
```

- `logs/wids-YYYY-MM-DD.log`: every line, prefixed with the PC's timestamp
- `logs/events-YYYY-MM-DD.jsonl`: each `WIDS {...}` event plus `host_time`
- `logs/nfc-YYYY-MM-DD.jsonl`: each `NFC {...}` card tap plus `host_time`

It replaces `idf.py monitor` (only one program can hold the port), does not
reset the board, and reconnects if the cable drops. It needs pyserial; the
ESP-IDF Python environment already has it.
