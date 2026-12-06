/*
 * s2common.c - helpers shared by the spike S2 programs (tab 0, spike S2).
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "s2common.h"

#include <errno.h>
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static const struct {
    int e;
    const char *name;
} names[] = {
    {EPERM, "EPERM"},   {EACCES, "EACCES"},   {EBUSY, "EBUSY"},   {EAGAIN, "EAGAIN"},
    {EINVAL, "EINVAL"}, {ENOTSUP, "ENOTSUP"}, {ENOENT, "ENOENT"}, {ENOSYS, "ENOSYS"},
    {ENOMEM, "ENOMEM"}, {EEXIST, "EEXIST"},   {EINTR, "EINTR"},   {EBADF, "EBADF"},
    {ENOTTY, "ENOTTY"}, {ESRCH, "ESRCH"},     {ENXIO, "ENXIO"},   {E2BIG, "E2BIG"},
};

void s2_put_errno(FILE *f, int e)
{
    for (size_t i = 0; i < sizeof names / sizeof names[0]; i++) {
        if (names[i].e == e) {
            fprintf(f, " errno=%s(%d)", names[i].name, e);
            return;
        }
    }
    fprintf(f, " errno=%d", e);
}

uint64_t s2_now_us(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0;
    return (uint64_t)ts.tv_sec * 1000000u + (uint64_t)ts.tv_nsec / 1000u;
}

uint64_t s2_cycles_to_us(uint64_t cycles, uint64_t cycles_per_sec)
{
    if (cycles_per_sec == 0)
        return UINT64_MAX;
    uint64_t whole = cycles / cycles_per_sec;
    uint64_t rest = cycles % cycles_per_sec;
    if (whole > (UINT64_MAX - 1000000u) / 1000000u)
        return UINT64_MAX;
    /* rest < cycles_per_sec, so rest * 1000000 overflows only for a clock
     * above 18 THz; long double covers that case. */
    uint64_t frac;
    if (rest <= UINT64_MAX / 1000000u)
        frac = rest * 1000000u / cycles_per_sec;
    else
        frac = (uint64_t)((long double)rest * 1e6L / (long double)cycles_per_sec);
    return whole * 1000000u + frac;
}

void s2_put_str(FILE *f, const char *s)
{
    if (s == NULL) {
        fputc('-', f);
        return;
    }
    fputc('"', f);
    size_t i = 0;
    for (; i < S2_STR_MAX && s[i] != '\0'; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '"' || c == '\\')
            fprintf(f, "\\%c", c);
        else if (c < 0x20u || c > 0x7eu)
            fprintf(f, "\\x%02x", c);
        else
            fputc(c, f);
    }
    if (s[i] != '\0')
        fputs("...", f);
    fputc('"', f);
}

int s2_parse_uint(const char *s, unsigned long max, unsigned long *out)
{
    if (s == NULL || out == NULL || *s < '0' || *s > '9')
        return -1;
    errno = 0;
    char *end = NULL;
    unsigned long v = strtoul(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0' || v > max)
        return -1;
    *out = v;
    return 0;
}

static int cmp_u64(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a;
    uint64_t y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

uint64_t s2_median(uint64_t *v, size_t n)
{
    if (v == NULL || n == 0)
        return 0;
    qsort(v, n, sizeof v[0], cmp_u64);
    uint64_t lo = v[(n - 1u) / 2u];
    uint64_t hi = v[n / 2u];
    return lo + (hi - lo) / 2u;
}

void s2_sleep_ms(unsigned long ms)
{
    struct timespec ts = {.tv_sec = (time_t)(ms / 1000u), .tv_nsec = (long)(ms % 1000u) * 1000000L};
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR) {
    }
}
