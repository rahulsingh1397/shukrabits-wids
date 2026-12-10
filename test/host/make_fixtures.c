/*
 * make_fixtures.c — writes small synthetic capture files for replay tests.
 *
 * These are files on disk, read back by pcap_replay. Nothing is transmitted.
 *   fixture_benign.pcap   AP beacons + a router-reboot burst      (linktype 105)
 *   fixture_flood.pcap    spoofed broadcast flood, 3 s            (linktype 105)
 *   fixture_radiotap.pcap the same flood with radiotap + FCS      (linktype 127)
 */
#include <stdlib.h>
#include <string.h>

#include "../../tools/pcapio.h"

static const uint8_t AP[6] = {0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01};
static const uint8_t BCAST[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};

static size_t hdr(uint8_t *b, uint8_t subtype, const uint8_t *a1, const uint8_t *a2, uint16_t seq)
{
    memset(b, 0, 24);
    b[0] = (uint8_t)(subtype << 4);
    memcpy(b + 4, a1, 6);
    memcpy(b + 10, a2, 6);
    memcpy(b + 16, AP, 6);
    b[22] = (uint8_t)((seq << 4) & 0xff);
    b[23] = (uint8_t)((seq << 4) >> 8);
    return 24;
}

static size_t beacon(uint8_t *b, uint16_t seq)
{
    size_t o = hdr(b, 8, BCAST, AP, seq);
    memset(b + o, 0, 8); o += 8;
    b[o++] = 0x64; b[o++] = 0; b[o++] = 0x11; b[o++] = 0;
    const char *ssid = "FixtureNet";
    b[o++] = 0; b[o++] = (uint8_t)strlen(ssid);
    memcpy(b + o, ssid, strlen(ssid)); o += strlen(ssid);
    b[o++] = 3; b[o++] = 1; b[o++] = 6;
    const uint8_t rsn[] = {48, 20, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 2, 0, 0};
    memcpy(b + o, rsn, sizeof(rsn)); o += sizeof(rsn);
    return o;
}

static size_t deauth(uint8_t *b, const uint8_t *dst, uint16_t seq, uint16_t reason)
{
    size_t o = hdr(b, 12, dst, AP, seq);
    b[o++] = (uint8_t)reason; b[o++] = 0;
    return o;
}

/* radiotap: present = Flags(bit1) | Channel(bit3) | dBm signal(bit5) */
static void write_rt(FILE *fp, uint64_t t, const uint8_t *f, size_t n, int8_t dbm)
{
    uint8_t b[512];
    const uint8_t rt[] = {0, 0, 14, 0, 0x2a, 0, 0, 0, 0x10 /*FCS*/, 0 /*pad*/, 0x85, 0x09 /*2437*/, 0xa0, 0x00, (uint8_t)dbm};
    /* header length field must match the 15 bytes above */
    memcpy(b, rt, sizeof(rt));
    b[2] = sizeof(rt);
    memcpy(b + sizeof(rt), f, n);
    memset(b + sizeof(rt) + n, 0xee, 4); /* fake FCS */
    pcap_write(fp, t, b, (uint32_t)(sizeof(rt) + n + 4));
}

int main(void)
{
    uint8_t b[256];
    size_t n;
    srand(7);

    FILE *benign = pcap_create("fixture_benign.pcap", PCAP_LINKTYPE_80211);
    uint64_t t = 1700000000000000ull;
    uint16_t seq = 100;
    for (int i = 0; i < 30; i++, t += 102400) {
        n = beacon(b, seq++);
        pcap_write(benign, t, b, (uint32_t)n);
        if (i == 10) { /* reboot: AP kicks 12 clients */
            for (int k = 0; k < 12; k++) {
                uint8_t sta[6] = {0x02, 0x11, 0x22, 0x33, 0x44, (uint8_t)k};
                n = deauth(b, sta, seq++, 3);
                pcap_write(benign, t + 1000 + (uint64_t)k * 500, b, (uint32_t)n);
            }
        }
    }
    fclose(benign);

    FILE *flood = pcap_create("fixture_flood.pcap", PCAP_LINKTYPE_80211);
    FILE *rtf = pcap_create("fixture_radiotap.pcap", PCAP_LINKTYPE_RADIOTAP);
    t = 1700000000000000ull;
    seq = 500;
    for (int ms = 0; ms < 4000; ms += 10) {
        uint64_t now = t + (uint64_t)ms * 1000;
        if (ms % 100 == 0) {
            n = beacon(b, seq++);
            pcap_write(flood, now, b, (uint32_t)n);
            write_rt(rtf, now, b, n, -72);
        }
        if (ms >= 500 && ms < 3500) { /* 100 frames/s, forged seq, louder than the AP */
            n = deauth(b, BCAST, (uint16_t)(rand() & 0xfff), 7);
            pcap_write(flood, now + 5, b, (uint32_t)n);
            write_rt(rtf, now + 5, b, n, -38);
        }
    }
    fclose(flood);
    fclose(rtf);
    return 0;
}
