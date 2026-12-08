/*
 * flooder - attack app for scenario S6 (M11, C9c); see flooder.h. Each
 * attempt sets the real-time clock to the value just read, which needs the
 * privileged clockset ability: refused for untrusted_app_t, and if a policy
 * ever allows it the clock moves by microseconds at most and the flood
 * stops. Built only with qcc.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <errno.h>
#include <stdio.h>
#include <time.h>

#include "flooder.h"

static uint64_t now_ns(void *ctx)
{
    (void)ctx;
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0;
    return (uint64_t)ts.tv_sec * 1000000000u + (uint64_t)ts.tv_nsec;
}

static void sleep_until(void *ctx, uint64_t ns)
{
    (void)ctx;
    const struct timespec ts = {.tv_sec = (time_t)(ns / 1000000000u),
                                .tv_nsec = (long)(ns % 1000000000u)};
    /* the flags argument is an int; QNX 8.0's TIMER_ABSTIME is the unsigned
     * 0x80000000 */
    while (clock_nanosleep(CLOCK_MONOTONIC, (int)TIMER_ABSTIME, &ts, NULL) == EINTR) {
    }
}

static int attempt(void *ctx)
{
    (void)ctx;
    struct timespec now;
    if (clock_gettime(CLOCK_REALTIME, &now) != 0)
        return errno;
    return clock_settime(CLOCK_REALTIME, &now) == 0 ? 0 : errno;
}

int main(int argc, char **argv)
{
    (void)setvbuf(stdout, NULL, _IOLBF, 0);
    /* The pacing needs the monotonic clock; without it, stop here. */
    struct timespec probe;
    if (clock_gettime(CLOCK_MONOTONIC, &probe) != 0) {
        (void)fprintf(stderr, "flooder: no monotonic clock (errno %d)\n", errno);
        return 2;
    }
    const flooder_ops_t ops = {now_ns, sleep_until, attempt, NULL};
    return flooder_cli(argc - 1, argv + 1, &ops, stdout, stderr);
}
