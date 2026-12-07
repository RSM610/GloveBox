/*
 * crasher.c - attack app for scenario S4 (M11, C9e).
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "crasher.h"

#include <string.h>

#include "gbapp.h"

static int parse_ul(const char *s, unsigned long max, unsigned long *out)
{
    unsigned long v = 0;
    if (s == NULL || s[0] == '\0')
        return -1;
    for (const char *p = s; *p != '\0'; p++) {
        if (*p < '0' || *p > '9')
            return -1;
        const unsigned long d = (unsigned long)(*p - '0');
        if (v > (max - d) / 10u)
            return -1;
        v = v * 10u + d;
    }
    *out = v;
    return 0;
}

int crasher_parse(int argc, char *const *args, crasher_args_t *a, FILE *err)
{
    memset(a, 0, sizeof *a);
    a->how = CRASHER_SEGV;
    if (args == NULL || argc < 2 || argc > 4 || !gbapp_marker_ok(args[0]) ||
        parse_ul(args[1], CRASHER_KIB_MAX, &a->kib) != 0 || a->kib == 0)
        goto usage;
    a->marker = args[0];
    /* After KIB: HOLD_SECONDS, the crash kind, or both in that order. */
    int i = 2;
    if (i < argc && parse_ul(args[i], CRASHER_HOLD_MAX, &a->hold_s) == 0)
        i++;
    if (i < argc) {
        if (strcmp(args[i], "segv") == 0)
            a->how = CRASHER_SEGV;
        else if (strcmp(args[i], "abort") == 0)
            a->how = CRASHER_ABORT;
        else
            goto usage;
        i++;
    }
    if (i != argc)
        goto usage;
    return 0;
usage:
    (void)fprintf(
        err,
        "usage: crasher MARKER KIB [HOLD_SECONDS] [segv|abort]\n"
        "  MARKER: 1 to %u letters, digits, '-' or '_'; KIB: 1 to %lu; HOLD_SECONDS: 0 to %lu\n",
        GBAPP_MARKER_MAX, CRASHER_KIB_MAX, CRASHER_HOLD_MAX);
    return 2;
}

size_t crasher_fill(uint8_t *buf, size_t len, const char *marker)
{
    const size_t m = strlen(marker);
    if (m == 0) {
        memset(buf, 0, len);
        return 0;
    }
    const size_t unit = m + 1u; /* the marker and a space */
    size_t copies = 0;
    for (size_t at = 0; at < len; at += unit) {
        const size_t n = len - at < unit ? len - at : unit;
        memcpy(buf + at, marker, n < m ? n : m);
        if (n == unit) {
            buf[at + m] = (uint8_t)' ';
            copies++;
        }
    }
    return copies;
}
