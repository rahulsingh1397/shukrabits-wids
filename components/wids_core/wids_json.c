/*
 * wids_json.c — one-line JSON rendering of detector events.
 *
 * This line format is the contract between the node and anything that
 * consumes it (serial monitor, a laptop dashboard, a log shipper). Keep
 * fields additive; don't rename.
 */
#include <stdio.h>
#include <string.h>

#include "wids_json.h"

/* SSIDs are arbitrary bytes. Printable ASCII passes through; everything
 * else becomes \u00XX so the line is always valid JSON. */
static size_t json_escape(const char *in, char *out, size_t n)
{
    size_t o = 0;
    for (const unsigned char *p = (const unsigned char *)in; *p && o + 7 < n; p++) {
        if (*p == '"' || *p == '\\') {
            out[o++] = '\\';
            out[o++] = (char)*p;
        } else if (*p < 0x20 || *p >= 0x7f) {
            o += (size_t)snprintf(out + o, n - o, "\\u%04x", *p);
        } else {
            out[o++] = (char)*p;
        }
    }
    out[o] = '\0';
    return o;
}

int wids_event_json(const wids_event_t *ev, char *buf, size_t n)
{
    char mac[18], ssid[33 * 6 + 1], flags[128];
    wids_mac_fmt(ev->bssid, mac);
    json_escape(ev->ssid, ssid, sizeof(ssid));
    wids_flags_str(ev->flags, flags, sizeof(flags));

    if (ev->kind == WIDS_EV_CHANNEL_FLOOD) {
        return snprintf(buf, n,
                        "{\"ev\":\"%s\",\"t_ms\":%llu,\"ch\":%u,\"score\":%u,\"fps\":%lu,"
                        "\"win_unprot\":%lu,\"bssids\":%u}",
                        wids_ev_name(ev->kind), (unsigned long long)(ev->t_us / 1000), ev->channel,
                        ev->score, (unsigned long)ev->fps, (unsigned long)ev->window_frames,
                        ev->n_targets);
    }
    char extra[24] = ""; /* per-kind fields, appended so existing ones keep their order */
    if (ev->kind == WIDS_EV_CLONED_AP) {
        snprintf(extra, sizeof(extra), ",\"alt_ch\":%u", ev->alt_channel);
    } else if (ev->kind == WIDS_EV_KARMA) {
        snprintf(extra, sizeof(extra), ",\"ssids\":%u", ev->n_ssids);
    }
    return snprintf(buf, n,
                    "{\"ev\":\"%s\",\"t_ms\":%llu,\"bssid\":\"%s\",\"ssid\":\"%s\",\"ch\":%u,"
                    "\"score\":%u,\"flags\":\"%s\",\"fps\":%lu,\"win_unprot\":%lu,\"win_prot\":%lu,"
                    "\"ep_frames\":%lu,\"peak_fps\":%lu,\"dur_ms\":%lu,\"targets\":%u%s,"
                    "\"bcast\":%s,\"reason\":%u,\"pmf\":\"%s\",\"effective\":\"%s\"%s}",
                    wids_ev_name(ev->kind), (unsigned long long)(ev->t_us / 1000), mac, ssid,
                    ev->channel, ev->score, flags, (unsigned long)ev->fps,
                    (unsigned long)ev->window_frames, (unsigned long)ev->window_protected,
                    (unsigned long)ev->episode_frames, (unsigned long)ev->peak_fps,
                    (unsigned long)ev->duration_ms, ev->n_targets,
                    ev->n_targets >= WIDS_MAX_TARGETS ? ",\"targets_saturated\":true" : "",
                    ev->broadcast_seen ? "true" : "false", ev->top_reason, wids_pmf_name(ev->pmf),
                    wids_effective_str(ev->pmf), extra);
}
