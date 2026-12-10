/*
 * pcap_replay.c — run the node's detection core over a capture file on a PC.
 *
 * Same wids_core sources as the firmware, so what fires here fires on the
 * board. Use it to test against public datasets or your own Wireshark
 * captures without anything ever being transmitted.
 *
 *   pcap_replay [--window-ms N] [--channel N] [--fcs] [--quiet] file.pcap
 *
 *   --window-ms  observation window (default 250, the firmware's dwell)
 *   --channel    channel to assume when the capture has no radiotap
 *   --fcs        raw 802.11 (linktype 105) frames end with a 4-byte FCS
 *   --quiet      events only, no summary
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pcapio.h"
#include "wids_detector.h"
#include "wids_json.h"

static wids_detector_t det;
static unsigned long n_events;

static void on_event(const wids_event_t *ev, void *ctx)
{
    (void)ctx;
    char line[512];
    wids_event_json(ev, line, sizeof(line));
    printf("WIDS %s\n", line);
    n_events++;
}

static void usage(void)
{
    fprintf(stderr, "usage: pcap_replay [--window-ms N] [--channel N] [--fcs] [--quiet] file.pcap\n");
    exit(2);
}

int main(int argc, char **argv)
{
    uint32_t window_ms = 250;
    unsigned default_ch = 1;
    int fcs = 0, quiet = 0;
    const char *path = NULL;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--window-ms") && i + 1 < argc) window_ms = (uint32_t)atoi(argv[++i]);
        else if (!strcmp(argv[i], "--channel") && i + 1 < argc) default_ch = (unsigned)atoi(argv[++i]);
        else if (!strcmp(argv[i], "--fcs")) fcs = 1;
        else if (!strcmp(argv[i], "--quiet")) quiet = 1;
        else if (argv[i][0] == '-') usage();
        else path = argv[i];
    }
    if (!path || window_ms == 0 || default_ch == 0 || default_ch > 255) usage();

    pcap_in_t in;
    int rc = pcap_open(&in, path);
    if (rc == -2) { fprintf(stderr, "pcapng not supported: editcap -F pcap in.pcapng out.pcap\n"); return 1; }
    if (rc == -3) { fprintf(stderr, "linktype %u not supported (need 105 or 127)\n", in.linktype); return 1; }
    if (rc) { fprintf(stderr, "cannot read %s\n", path); return 1; }

    wids_det_init(&det, NULL, on_event, NULL);
    const uint64_t win_us = (uint64_t)window_ms * 1000ull;
    static uint8_t buf[4096];
    pcap_rec_t r;
    uint64_t win_end = 0;
    uint32_t seen_ch[(WIDS_MAX_CHANNEL + 1 + 31) / 32 * 8] = {0}; /* bitmap, room for 5 GHz numbers */
    unsigned long pkts = 0, skipped = 0;

    while ((rc = pcap_next(&in, buf, sizeof(buf), &r)) == 1) {
        pkts++;
        const uint8_t *frame = buf;
        uint32_t flen = r.caplen;
        int8_t rssi = -50;
        uint8_t ch = (uint8_t)default_ch;

        if (in.linktype == PCAP_LINKTYPE_RADIOTAP) {
            radiotap_info_t ri;
            if (!radiotap_parse(buf, r.caplen, &ri)) { skipped++; continue; }
            frame += ri.hdr_len;
            flen -= ri.hdr_len;
            if (ri.fcs_at_end && flen >= 4) flen -= 4;
            if (ri.has_signal) rssi = ri.signal_dbm;
            uint8_t c = freq_to_channel(ri.freq_mhz);
            if (c) ch = c;
        } else if (fcs && flen >= 4) {
            flen -= 4;
        }

        if (win_end == 0) win_end = r.t_us + win_us;
        while (r.t_us >= win_end) { /* close every window the clock passed */
            for (unsigned c = 1; c < sizeof(seen_ch) * 8; c++) {
                if (seen_ch[c / 32] & (1u << (c % 32))) wids_det_on_window_end(&det, (uint8_t)c, (uint32_t)win_us, win_end);
            }
            win_end += win_us;
        }
        seen_ch[ch / 32] |= 1u << (ch % 32);

        wids_rx_t rx = {.t_us = r.t_us, .rssi = rssi, .channel = ch, .data = frame,
                        .len = (uint16_t)(flen > 65535 ? 65535 : flen)};
        wids_det_on_frame(&det, &rx);
    }
    if (rc < 0) fprintf(stderr, "warning: truncated/corrupt record after %lu packets\n", pkts);

    /* drain: enough quiet windows for open episodes to close */
    for (int k = 0; win_end && k <= det.cfg.clear_windows; k++) {
        for (unsigned c = 1; c < sizeof(seen_ch) * 8; c++) {
            if (seen_ch[c / 32] & (1u << (c % 32))) wids_det_on_window_end(&det, (uint8_t)c, (uint32_t)win_us, win_end);
        }
        win_end += win_us;
    }
    pcap_close(&in);

    if (!quiet) {
        printf("\n%lu packets (%lu skipped), %lu events, %u windows\n", pkts, skipped, n_events, det.windows_total);
        printf("by subtype:");
        for (int k = 0; k < WIDS_K_COUNT; k++) {
            if (det.kind_count[k]) printf(" %s=%u", wids_kind_name((wids_kind_t)k), det.kind_count[k]);
        }
        printf("\naccess points: %zu\n", wids_aptable_count(&det.aps));
        for (int i = 0; i < WIDS_MAX_APS; i++) {
            const wids_ap_t *a = &det.aps.ap[i];
            if (!a->used) continue;
            char mac[18];
            wids_mac_fmt(a->bssid, mac);
            printf("  %s ch%-3u %4d dBm  %-10s pmf=%-8s %s\n", mac, a->channel, wids_ap_rssi(a),
                   wids_security_label(a), wids_pmf_name(a->pmf), a->ssid);
        }
    }
    return 0;
}
