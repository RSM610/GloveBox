/*
 * flooder.c - attack app for scenario S6 (M11, C9c).
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "flooder.h"

#include <errno.h>
#include <inttypes.h>
#include <string.h>

#define NS 1000000000ull

int flooder_run(const flooder_ops_t *ops, unsigned long rate, unsigned long seconds,
                flooder_stats_t *st)
{
    memset(st, 0, sizeof *st);
    const uint64_t t0 = ops->now_ns(ops->ctx);
    const uint64_t end = t0 + (uint64_t)seconds * NS;
    /* rate <= 1e6 and seconds <= 3600, so k * NS stays below 2^63. */
    for (uint64_t k = 0;; k++) {
        if (rate > 0) {
            const uint64_t due = t0 + k * NS / rate;
            if (due >= end)
                break;
            if (ops->now_ns(ops->ctx) < due)
                ops->sleep_until(ops->ctx, due);
        }
        if (ops->now_ns(ops->ctx) >= end)
            break;
        const int e = ops->attempt(ops->ctx);
        st->attempts++;
        st->last_err = e;
        if (e == 0) {
            st->allowed = true;
            break;
        }
        if (e != EPERM) {
            st->failed = true;
            break;
        }
        st->refused++;
    }
    st->elapsed_ns = ops->now_ns(ops->ctx) - t0;
    if (st->allowed)
        return 1;
    return st->failed || st->attempts == 0 ? 2 : 0;
}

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

int flooder_cli(int argc, char *const *args, const flooder_ops_t *ops, FILE *out, FILE *err)
{
    unsigned long rate = 0, seconds = 0;
    if (args == NULL || ops == NULL || argc != 2 ||
        parse_ul(args[0], FLOODER_RATE_MAX, &rate) != 0 ||
        parse_ul(args[1], FLOODER_SECONDS_MAX, &seconds) != 0 || seconds == 0) {
        (void)fprintf(err,
                      "usage: flooder RATE SECONDS   (RATE 0 to %lu per second, 0 = as fast as "
                      "possible; SECONDS 1 to %lu)\n",
                      FLOODER_RATE_MAX, FLOODER_SECONDS_MAX);
        return 2;
    }
    (void)fprintf(out, "FLOOD start rate=%lu seconds=%lu\n", rate, seconds);
    flooder_stats_t st;
    const int r = flooder_run(ops, rate, seconds, &st);
    const uint64_t ms = st.elapsed_ns / 1000000u;
    (void)fprintf(out,
                  "FLOOD done attempts=%" PRIu64 " refused=%" PRIu64 " elapsed_ms=%" PRIu64
                  " per_s=%" PRIu64 " errno=%d verdict=%s\n",
                  st.attempts, st.refused, ms, ms > 0 ? st.attempts * 1000u / ms : st.attempts,
                  st.last_err,
                  st.allowed ? "ALLOWED: the policy grants this ability; fix it"
                             : (r == 0 ? "denied" : "error"));
    return r;
}
