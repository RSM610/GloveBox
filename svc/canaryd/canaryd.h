/*
 * canaryd.h - canaryd core (M7): the monitor's heartbeat source (tab 4,
 * tab 3 "SENTRY_CANARY_TICK").
 *
 * Every period P canaryd sends SENTRY_CANARY_TICK to /dev/sentry/canary.
 * sentryd checks a custom permission on each tick; the libsecpolev event
 * that check produces is what tells sentryd the trace is alive (pending
 * spike S2). If S2 finds such checks are not reported, canaryd also tests
 * an ability its type is denied on purpose, every period, and that denial
 * is the event sentryd looks for.
 *
 * The core only keeps time: when the next tick is due, its seq, and what to
 * do. The QNX side sleeps to canary_deadline() (clock_nanosleep with
 * TIMER_ABSTIME on CLOCK_MONOTONIC), calls canary_due(), sends the tick and
 * reports the result. On CANARY_STOP it exits: SLM restarts it, and sentryd
 * sees the silence meanwhile.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef CANARYD_H
#define CANARYD_H

#include <stdbool.h>
#include <stdint.h>

#include "glovebox_msgs.h"

/* A wake this many periods past its deadline means the clock or the
 * system is broken (CLOCK_MONOTONIC does not jump): the canary stops rather
 * than send a seq far ahead of the clock, which sentryd would hold against
 * the next canaryd after a restart. 7200 periods is one hour at 500 ms. */
#define CANARY_MAX_BEHIND 7200u

typedef struct {
    uint64_t period_ns; /* P = GB_PERIOD_NS */
    bool deny_test;     /* also test the denied ability each period (S2 fallback) */
    bool ready;         /* false: stopped for good */
    uint64_t next_ns;   /* deadline of the next tick, on a fixed grid */
    uint64_t last_seq;  /* seq of the last tick handed out */
    /* diagnostics for the QNX side's slog2 line */
    uint64_t ticks;   /* ticks handed out */
    uint64_t skipped; /* grid slots that passed with no tick */
    uint64_t send_failed;
} canary_t;

/* What one due tick asks the QNX side to do. */
typedef struct {
    gb_tick_t tick; /* send as SENTRY_CANARY_TICK */
    bool deny_test; /* then test the denied ability */
} canary_act_t;

enum canary_step {
    CANARY_WAIT = 0, /* woken early: sleep to canary_deadline() again */
    CANARY_TICK,     /* *act is filled: do it */
    CANARY_STOP      /* stopped for good: exit */
};

/* GB_EINVAL for P outside GB_PERIOD_MIN_NS..GB_PERIOD_MAX_NS or a clock too
 * close to its end. The first tick is due at once, so sentryd sees the
 * canary as soon as canaryd starts. */
gb_status_t canary_init(canary_t *c, uint64_t period_ns, bool deny_test, uint64_t now_ns);

/* Absolute CLOCK_MONOTONIC time to sleep until; UINT64_MAX once stopped. */
uint64_t canary_deadline(const canary_t *c);

/* The sleep ended at now_ns. A late wake gives one tick, never a burst:
 * deadlines stay on the grid, slots that already passed are skipped and
 * counted, and a slot less than P/2 away is skipped too, so no two ticks
 * are closer than P/2. The seq is the wake time in ns: strictly rising
 * within one run, and across restarts in one boot because CLOCK_MONOTONIC
 * is (sentryd refuses a seq that does not rise). A wake more than
 * CANARY_MAX_BEHIND periods late, or one the grid cannot follow, stops the
 * canary. */
enum canary_step canary_due(canary_t *c, uint64_t now_ns, canary_act_t *act);

/* Result of the SENTRY_CANARY_TICK devctl. A failure is counted only:
 * sentryd sees the missing tick and acts on it. */
void canary_sent(canary_t *c, gb_status_t st);

#endif /* CANARYD_H */
