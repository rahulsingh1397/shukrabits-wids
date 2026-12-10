#pragma once

#include <stddef.h>

#include "wids_detector.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Render an event as a single JSON object (no trailing newline).
 * Returns what snprintf returns. 512 bytes is always enough. */
int wids_event_json(const wids_event_t *ev, char *buf, size_t n);

#ifdef __cplusplus
}
#endif
