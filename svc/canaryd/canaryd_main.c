/*
 * canaryd_main.c - canaryd's QNX side (M7; tab 4): the timer loop and the
 * SENTRY_CANARY_TICK devctl. Built only with qcc (svc/canaryd/canaryd.mk).
 * The timing is in canaryd_core.c, host-tested (UT-M7-01..03).
 *
 *   canaryd
 *
 * One thread: sleep to canary_deadline() with clock_nanosleep()
 * (CLOCK_MONOTONIC, TIMER_ABSTIME), ask canary_due() what to do, send the
 * tick over a kept connection to /dev/sentry/canary, and give the result to
 * canary_sent(). sentryd's permission check on each tick is the event that
 * proves the trace is alive (spike S2 found such checks are reported), so
 * the deny test is off. canaryd runs at the priority its launcher gives
 * it; it raises nothing. On CANARY_STOP it exits with status 1: the
 * supervisor restarts it, and sentryd sees the silence meanwhile.
 *
 * QNX facts used: clock_nanosleep() (POSIX, QNX 8.0 library reference).
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "gbsvc_qnx.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "canaryd.h"

static gbq_client_t g_sentry = GBQ_CLIENT("/dev/sentry/canary");

int main(int argc, char **argv)
{
    (void)argv;
    gbq_init("canaryd");
    if (argc != 1) {
        (void)fputs("usage: canaryd\n", stderr);
        return 2;
    }
    static canary_t c;
    if (canary_init(&c, GB_PERIOD_NS, false, gbq_now_ns()) != GB_OK)
        gbq_fatal("canary_init", EINVAL);

    for (;;) {
        const uint64_t at = canary_deadline(&c);
        if (at == UINT64_MAX)
            break;
        const struct timespec ts = {.tv_sec = (time_t)(at / 1000000000u),
                                    .tv_nsec = (long)(at % 1000000000u)};
        const int e = clock_nanosleep(CLOCK_MONOTONIC, GBQ_TIMER_ABSTIME, &ts, NULL);
        if (e != 0 && e != EINTR)
            gbq_fatal("clock_nanosleep", e);
        canary_act_t act;
        const enum canary_step step = canary_due(&c, gbq_now_ns(), &act);
        if (step == CANARY_STOP)
            break;
        if (step != CANARY_TICK)
            continue; /* woken early: sleep again */
        gb_msg_t req, rep;
        (void)gbp_init(&req, GB_MT_TICK);
        req.u.tick = act.tick;
        canary_sent(&c, gbq_call(&g_sentry, GB_SUB_SENTRY_CANARY_TICK, &req, &rep));
    }
    (void)fprintf(stderr, "canaryd: stopped (ticks %llu, skipped %llu, failed sends %llu)\n",
                  (unsigned long long)c.ticks, (unsigned long long)c.skipped,
                  (unsigned long long)c.send_failed);
    return 1;
}
