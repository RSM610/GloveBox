/*
 * sentryd_int.h - shared inside sentryd only: the record and response
 * helpers of sentryd_core.c (M8) and the health hooks of sentryd_health.c
 * (M9). Not an interface; nothing outside svc/sentryd includes it.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef SENTRYD_INT_H
#define SENTRYD_INT_H

#include "sentryd.h"

/* ---- sentryd_core.c ---- */

void sentry_rec_init(const sentry_t *s, gb_event_t *e, uint32_t type, uint32_t sev, uint32_t rule,
                     uint64_t t, int32_t pid, const char *proc, const char *sec,
                     const char *detail);

/* Returns the record's audit seq, or 0 when it was queued or refused. */
uint64_t sentry_emit(sentry_t *s, const gb_event_t *e);

/* One alert at `level`: lockdown first for L4, then the record (through the
 * cap of process p when p is not NULL), then the rest of the response. */
void sentry_alert_rec(sentry_t *s, sentry_proc_t *p, const gb_event_t *e, uint32_t level,
                      uint64_t t);

/* L2 or L3 on one process; refused and logged unless it is an app. */
void sentry_act_on(sentry_t *s, uint32_t level, uint32_t sev, uint32_t rule, uint64_t t,
                   int32_t pid, const char *proc, const char *sec, bool locked);

/* Close every R11 bucket of this type that ended by t. */
void sentry_rate_close(sentry_t *s, sentry_rate_t *r, uint64_t t);

/* untrusted_app_t or an app type in the baseline */
bool sentry_is_app(const sentry_t *s, const char *t);

/* Events per whole second: count one at t; sum seconds first..last (at
 * most 4, the ones still held). */
void sentry_sec_count(uint64_t *sec_no, uint32_t *cnt, uint64_t t);
uint64_t sentry_sec_sum(const uint64_t *sec_no, const uint32_t *cnt, uint64_t first, uint64_t last);

/* ---- sentryd_health.c ---- */

void sentry_health_init(sentry_t *s);
void sentry_health_proc(sentry_t *s, const sentry_in_t *in, uint64_t t);
/* ev_ns: the canary event's own time; t: now, as the core keeps it */
void sentry_health_canary(sentry_t *s, uint64_t ev_ns, uint64_t t);
void sentry_health_monitor_down(sentry_t *s, const char *why, uint64_t t);
/* a new gap [from, t] (the core has logged EV_DROP_GAP and sent L4) */
void sentry_health_gap(sentry_t *s, uint64_t from, uint64_t t);
/* the open gap goes on: the counter rose (or went back) from prev */
void sentry_health_gap_more(sentry_t *s, uint64_t prev, uint64_t t);
/* t: the core's time for records; real_ns: the tick's own clock */
void sentry_health_tick(sentry_t *s, uint64_t t, uint64_t real_ns);

#endif /* SENTRYD_INT_H */
