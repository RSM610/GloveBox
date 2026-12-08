/*
 * sentryd_health.c - the monitor's own health (M9; tab 4 "Monitor health
 * state machine", tab 6 R12-R14): canary, libsecpolev outages, drop gaps,
 * recovery, VAULT_HEARTBEAT and the sentryd devctls.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <stdio.h>
#include <string.h>

#include "sentryd_int.h"

/* ---- helpers ---- */

static bool has_nul(const char *s, size_t n)
{
    return memchr(s, '\0', n) != NULL;
}

static uint64_t period(const sentry_t *s)
{
    return s->env.period_ns;
}

static uint64_t grace(const sentry_t *s)
{
    return s->env.period_ns / SENTRY_GRACE_DEN * SENTRY_GRACE_NUM;
}

static uint64_t add_sat(uint64_t a, uint64_t b)
{
    return a > UINT64_MAX - b ? UINT64_MAX : a + b;
}

/* Whole periods missed at `now` when the last canary event (or the start
 * of the wait for one) was at ref: 0 while it is at most P + grace old, 1
 * after that, 2 from 2 P + grace, and so on. */
static uint64_t misses_since(const sentry_t *s, uint64_t ref, uint64_t now)
{
    if (now <= ref)
        return 0;
    const uint64_t age = now - ref;
    if (age <= period(s) + grace(s))
        return 0;
    return (age - grace(s)) / period(s);
}

static bool listed_in(const char *list, uint32_t n, const char *t)
{
    for (uint32_t i = 0; i < n; i++)
        if (strcmp(list + (size_t)i * GB_MAX_NAME, t) == 0)
            return true;
    return false;
}

/* A type the baseline expects: listed later in a gap than one it does not. */
static bool expected(const sentry_t *s, const char *t)
{
    const sentry_baseline_t *b = &s->env.baseline;
    return t[0] != '\0' &&
           (listed_in(&b->start[0][0], b->n_start, t) || listed_in(&b->app[0][0], b->n_app, t) ||
            listed_in(&b->service[0][0], b->n_service, t));
}

/* A record with no response of its own. */
static void note(sentry_t *s, uint32_t type, uint32_t sev, uint32_t rule, uint64_t t,
                 const char *detail)
{
    gb_event_t e;
    sentry_rec_init(s, &e, type, sev, rule, t, 0, "", "", detail);
    (void)sentry_emit(s, &e);
}

/* An alert on the monitor itself: no culprit, the vaults lock. */
static void lockdown_alert(sentry_t *s, uint32_t type, uint32_t rule, uint64_t t,
                           const char *detail)
{
    gb_event_t e;
    sentry_rec_init(s, &e, type, SEV_CRITICAL, rule, t, 0, "", "", detail);
    sentry_alert_rec(s, NULL, &e, SENTRY_L4_LOCKDOWN, t);
}

/* ---- states ---- */

/* R14: libsecpolev is not running (the trace is taken, or monitoring
 * ended). One alert per outage; nothing is seen until it is back. */
static void monitor_lost(sentry_t *s, const char *why, uint64_t t)
{
    s->monitor_up = false;
    s->state = GB_MON_BLIND;
    s->gap_open = false;
    s->good_run = 0;
    s->canary_seen = false;
    s->wait_ns = 0;
    s->silence_alerted = false;
    if (s->monitor_alerted)
        return;
    s->monitor_alerted = true;
    char d[GB_DETAIL_LEN];
    (void)snprintf(d, sizeof d, "monitoring stopped: %s", why);
    lockdown_alert(s, EV_TRACE_BUSY, 14, t, d);
}

/* R13 at BLIND: no canary event for 2 periods, in any state. One alert per
 * silence. */
static void go_blind(sentry_t *s, uint64_t missed, uint64_t t, uint64_t real)
{
    s->state = GB_MON_BLIND;
    s->gap_open = false;
    s->good_run = 0;
    s->silence_alerted = true;
    const uint64_t win = period(s) + grace(s);
    const bool ticking =
        s->tick_at_ns != 0u && (s->tick_at_ns >= real || real - s->tick_at_ns <= win);
    char d[GB_DETAIL_LEN];
    if (!s->canary_seen)
        (void)snprintf(d, sizeof d, "no canary event since libsecpolev started; canaryd %s",
                       ticking ? "is ticking" : "is silent");
    else
        (void)snprintf(d, sizeof d, "%llu periods without the canary event; canaryd %s",
                       (unsigned long long)missed,
                       ticking ? "is ticking, the trace is silent" : "is silent");
    lockdown_alert(s, EV_CANARY_MISS, 13, t, d);
}

/* R13 at SUSPECT. A third SUSPECT within 10 periods is BLIND: a monitor
 * that keeps losing every other canary is not seeing reliably. */
static void go_suspect(sentry_t *s, uint64_t t)
{
    s->suspect_ns[s->suspect_next] = t;
    s->suspect_next = (s->suspect_next + 1u) % SENTRY_SUSPECT_LIMIT;
    if (s->suspect_n < SENTRY_SUSPECT_LIMIT)
        s->suspect_n++;
    const uint64_t oldest = s->suspect_ns[s->suspect_next];
    if (s->suspect_n == SENTRY_SUSPECT_LIMIT &&
        t - oldest <= (uint64_t)SENTRY_SUSPECT_PERIODS * period(s)) {
        s->state = GB_MON_BLIND;
        s->gap_open = false;
        s->good_run = 0;
        s->suspect_n = 0;
        lockdown_alert(s, EV_CANARY_MISS, 13, t, "3 single canary misses within 10 periods");
        return;
    }
    s->state = GB_MON_SUSPECT;
    s->env.monitor_flush(s->env.ctx); /* a late event may only be buffered */
    gb_event_t e;
    sentry_rec_init(s, &e, EV_MONITOR_SUSPECT, SEV_MEDIUM, 13, t, 0, "", "",
                    "1 period without the canary event; libsecpolev flushed");
    sentry_alert_rec(s, NULL, &e, SENTRY_L1_ALERT, t);
}

static void heartbeat(sentry_t *s, uint64_t t)
{
    gb_heartbeat_t hb;
    memset(&hb, 0, sizeof hb);
    hb.h.version = GB_PROTO_VERSION;
    hb.h.type = GB_MT_HEARTBEAT;
    hb.seq = ++s->hb_seq;
    hb.state = s->state;
    hb.drops_total = s->drops_total;
    const bool ok = s->env.heartbeat(s->env.ctx, &hb) == GB_OK;
    if (!ok && !s->hb_failing) {
        s->hb_failing = true;
        note(s, EV_RESPONSE, SEV_HIGH, 0, t,
             "VAULT_HEARTBEAT not accepted; vaultd locks itself after 3 periods");
    } else if (ok && s->hb_failing) {
        s->hb_failing = false;
        note(s, EV_RESPONSE, SEV_INFO, 0, t, "VAULT_HEARTBEAT accepted again");
    }
}

/* ---- the gap list (SR-09) ---- */

enum { FROM_PULSE = 0, FROM_SNAPSHOT };

static bool gap_seen(const sentry_t *s, const sentry_proc_ev_t *e)
{
    for (uint32_t i = 0; i < s->gap_n; i++) {
        const sentry_proc_ev_t *g = &s->gap_seen[i];
        if (g->pid == e->pid && g->create == e->create && strcmp(g->sec_type, e->sec_type) == 0)
            return true;
    }
    return false;
}

/* One HIGH R12 record per process started or ended in the gap; each source
 * has its own budget, so one cannot use up the other's. */
static void gap_list(sentry_t *s, int from, const sentry_proc_ev_t *e, uint64_t t, const char *why)
{
    if (gap_seen(s, e))
        return;
    uint32_t *used = from == FROM_PULSE ? &s->gap_pulse_n : &s->gap_snap_n;
    if (*used == SENTRY_GAP_LIST) {
        s->gap_over++;
        return;
    }
    s->gap_seen[s->gap_n++] = *e;
    (*used)++;
    char d[GB_DETAIL_LEN];
    (void)snprintf(d, sizeof d, "%s %s", e->create ? "started" : "ended", why);
    gb_event_t r;
    sentry_rec_init(s, &r, e->create ? EV_PROC_CREATE : EV_PROC_DEATH, SEV_HIGH, 12,
                    e->time_ns <= t ? e->time_ns : t, e->pid, e->proc_name, e->sec_type, d);
    (void)sentry_emit(s, &r);
}

static void gap_overflow(sentry_t *s, uint64_t t)
{
    if (s->gap_over == 0u)
        return;
    char d[GB_DETAIL_LEN];
    (void)snprintf(d, sizeof d, "%u more processes in the drop gap not listed",
                   (unsigned)s->gap_over);
    s->gap_over = 0;
    note(s, EV_REPORT_DROPPED, SEV_HIGH, 12, t, d);
}

/* List the logged pulses with their own time in [lo, hi]: types the
 * baseline does not expect first, so many short-lived baseline children
 * cannot push an attacker's spawn out of the list. */
static void list_log(sentry_t *s, uint64_t lo, uint64_t hi, uint64_t t)
{
    if (s->plog_lost_ns != 0u && s->plog_lost_ns - 1u >= lo && !s->gap_lost_noted) {
        s->gap_lost_noted = true;
        note(s, EV_REPORT_DROPPED, SEV_HIGH, 12, t,
             "process log overwritten inside the drop gap: the list is incomplete");
    }
    const uint32_t oldest = (s->plog_next + SENTRY_PROC_LOG - s->plog_n) % SENTRY_PROC_LOG;
    for (int pass = 0; pass < 2; pass++)
        for (uint32_t k = 0; k < s->plog_n; k++) {
            const sentry_proc_ev_t *e = &s->plog[(oldest + k) % SENTRY_PROC_LOG];
            if (e->time_ns < lo || e->time_ns > hi || expected(s, e->sec_type) != (pass == 1))
                continue;
            gap_list(s, FROM_PULSE, e, t, "in the drop gap");
        }
    gap_overflow(s, t);
}

/* The flooder (tab 4): every type above F events/s over the whole seconds
 * before `end` (SENTRY_FLOOD_WINDOW of them). Each is named; for an app
 * type, up to SENTRY_FLOOD_TARGETS of its busiest processes in that window
 * get L2. A type below that is not throttled: a busy app is not a flooder. */
static void flooder(sentry_t *s, uint64_t end, uint64_t t)
{
    const uint64_t end_sec = end / SENTRY_SEC_NS;
    if (end_sec == 0u)
        return;
    const uint64_t last = end_sec - 1u;
    const uint64_t first = last + 1u >= SENTRY_FLOOD_WINDOW ? last + 1u - SENTRY_FLOOD_WINDOW : 0u;
    const uint64_t secs = last - first + 1u;
    const uint64_t limit = (uint64_t)s->env.flood_per_sec * secs;

    for (uint32_t i = 0; i < SENTRY_TYPES; i++) {
        const sentry_rate_t *r = &s->rates[i];
        if (!r->used)
            continue;
        const uint64_t total = sentry_sec_sum(r->sec_no, r->sec_cnt, first, last);
        if (total <= limit)
            continue;

        bool picked[SENTRY_PROCS] = {false};
        uint32_t targets[SENTRY_FLOOD_TARGETS];
        uint32_t n = 0;
        for (; n < SENTRY_FLOOD_TARGETS; n++) {
            uint32_t best = SENTRY_PROCS;
            uint64_t best_n = 0;
            for (uint32_t j = 0; j < SENTRY_PROCS; j++) {
                const sentry_proc_t *p = &s->procs[j];
                if (picked[j] || !p->used || strcmp(p->sec_type, r->sec_type) != 0)
                    continue;
                const uint64_t c = sentry_sec_sum(p->sec_no, p->sec_cnt, first, last);
                if (c > best_n) {
                    best = j;
                    best_n = c;
                }
            }
            if (best == SENTRY_PROCS)
                break;
            picked[best] = true;
            targets[n] = best;
        }
        const int32_t top_pid = n > 0u ? s->procs[targets[0]].pid : 0;
        char sec[GB_MAX_NAME];
        memcpy(sec, r->sec_type, sizeof sec);

        char d[GB_DETAIL_LEN];
        (void)snprintf(d, sizeof d, "flooder: %llu events in the %llu s before the gap (F %u/s)",
                       (unsigned long long)total, (unsigned long long)secs,
                       (unsigned)s->env.flood_per_sec);
        gb_event_t e;
        sentry_rec_init(s, &e, EV_FLOOD, SEV_HIGH, 12, t, top_pid, "", sec, d);
        sentry_alert_rec(s, NULL, &e, SENTRY_L1_ALERT, t);
        if (!sentry_is_app(s, sec) || n == 0u) {
            sentry_act_on(s, SENTRY_L2_THROTTLE, SEV_HIGH, 12, t, top_pid, "", sec, true);
            continue;
        }
        for (uint32_t k = 0; k < n; k++)
            sentry_act_on(s, SENTRY_L2_THROTTLE, SEV_HIGH, 12, t, s->procs[targets[k]].pid, "", sec,
                          true);
    }
}

/* ---- hooks from sentryd_core.c ---- */

void sentry_health_init(sentry_t *s)
{
    s->state = GB_MON_BLIND; /* proven by the canary before any login */
    s->monitor_up = s->env.monitor_start(s->env.ctx) == GB_OK;
}

void sentry_health_proc(sentry_t *s, const sentry_in_t *in, uint64_t t)
{
    sentry_proc_ev_t *e = &s->plog[s->plog_next];
    if (s->plog_n == SENTRY_PROC_LOG && e->time_ns + 1u > s->plog_lost_ns)
        s->plog_lost_ns = e->time_ns + 1u; /* kept as time + 1: 0 means none lost */
    memset(e, 0, sizeof *e);
    e->time_ns = in->time_ns <= t ? in->time_ns : t;
    e->pid = in->pid;
    e->create = in->kind == SENTRY_IN_PROC_CREATE;
    memcpy(e->sec_type, in->sec_type, sizeof e->sec_type);
    memcpy(e->proc_name, in->proc_name, sizeof e->proc_name);
    s->plog_next = (s->plog_next + 1u) % SENTRY_PROC_LOG;
    if (s->plog_n < SENTRY_PROC_LOG)
        s->plog_n++;
    /* a pulse that reaches T4 after the gap was listed (T1 and T2 race) */
    if (s->gap_open && e->time_ns >= s->gap_from_ns && e->time_ns <= s->gap_to_ns) {
        gap_list(s, FROM_PULSE, e, t, "in the drop gap (late pulse)");
        gap_overflow(s, t);
    }
}

void sentry_health_canary(sentry_t *s, uint64_t ev_ns, uint64_t t)
{
    if (!s->monitor_up)
        return; /* cannot be a live event: libsecpolev is not running */
    const uint64_t p = period(s);
    const uint64_t g = grace(s);
    /* from beyond the BLIND horizon: a clock fault, never proof of life */
    if (s->tick_ns != 0u && ev_ns > add_sat(s->tick_ns, 2u * p + g)) {
        s->bad_inputs++;
        return;
    }
    const uint64_t ev = ev_ns <= t ? ev_ns : t;
    if (s->canary_seen && ev <= s->canary_ns)
        return; /* replayed or out of order */
    /* stale: buffered from before the last tick, proves nothing about now.
     * Judged against the tick's own clock, which an input's stamp cannot
     * move. */
    if (s->tick_ns != 0u && ev + p + g < s->tick_ns)
        return;
    const bool late = s->canary_seen && ev - s->canary_ns > p + g;
    switch (s->state) {
    case GB_MON_SUSPECT:
        s->state = GB_MON_HEALTHY; /* tab 4: no response */
        break;
    case GB_MON_BLIND:
    case GB_MON_GAP:
        if (!s->canary_seen || late)
            s->good_run = 0;
        /* one per period: events closer together prove no more than one.
         * Judged by the events' own times, so canaryd's jitter counts here
         * and libsecpolev's delivery does not: not the grace. */
        if (s->good_run == 0u || ev - s->canary_count_ns >= p - p / SENTRY_SPACING_DIV) {
            s->good_run++;
            s->canary_count_ns = ev;
        }
        /* recovery also needs a fresh drop reading that found no change */
        if (s->good_run >= SENTRY_RECOVER_TICKS && s->drops_check_ns != 0u &&
            s->drops_check_ns + p >= t) {
            s->state = GB_MON_HEALTHY;
            s->gap_open = false;
            s->good_run = 0;
            note(s, EV_MONITOR_RECOVERED, SEV_LOW, 0, t,
                 "monitor healthy after 10 canary periods; vaults stay locked until a login");
        }
        break;
    default:
        break;
    }
    s->canary_seen = true;
    s->canary_ns = ev;
    s->wait_ns = 0;
    s->silence_alerted = false;
}

void sentry_health_monitor_down(sentry_t *s, const char *why, uint64_t t)
{
    monitor_lost(s, why, t);
}

/* R12 after the core's EV_DROP_GAP and lockdown: GAP, the processes that
 * started or ended in [from, t] (procmgr pulses do not go through the
 * trace, so they survive the drops), and the flooder. */
void sentry_health_gap(sentry_t *s, uint64_t from, uint64_t t)
{
    s->state = GB_MON_GAP;
    s->gap_open = true;
    s->gap_from_ns = from;
    s->gap_to_ns = t;
    s->gap_rec_ns = t;
    s->gap_flood_ns = t;
    s->good_run = 0;
    s->gap_n = 0;
    s->gap_pulse_n = 0;
    s->gap_snap_n = 0;
    s->gap_over = 0;
    s->gap_lost_noted = false;
    list_log(s, from, t, t);
    char d[GB_DETAIL_LEN];
    (void)snprintf(d, sizeof d, "drop gap: %u processes started or ended in it",
                   (unsigned)s->gap_n);
    note(s, EV_RESPONSE, SEV_HIGH, 12, t, d);
    flooder(s, from, t);
    /* the next snapshot is compared with the last one before the gap */
    s->gap_snap_pending = s->snaps > 0u;
}

void sentry_health_gap_more(sentry_t *s, uint64_t prev, uint64_t t)
{
    s->good_run = 0;
    const uint64_t lo = s->gap_to_ns;
    s->gap_to_ns = t;
    list_log(s, lo, t, t);
    if (t - s->gap_rec_ns >= SENTRY_GAP_RECORD_NS) {
        s->gap_rec_ns = t;
        char d[GB_DETAIL_LEN];
        (void)snprintf(d, sizeof d, "drop gap goes on: counter %llu (was %llu)",
                       (unsigned long long)s->drops_total, (unsigned long long)prev);
        gb_event_t e;
        sentry_rec_init(s, &e, EV_DROP_GAP, SEV_HIGH, 12, t, 0, "", "", d);
        e.gap_from_ns = s->gap_from_ns;
        e.gap_to_ns = t;
        e.dropped_total = s->drops_total;
        (void)sentry_emit(s, &e);
    }
    if (t - s->gap_flood_ns >= SENTRY_THROTTLE_NS) {
        s->gap_flood_ns = t;
        flooder(s, t, t); /* a flood that goes on: who is flooding now */
    }
}

void sentry_health_tick(sentry_t *s, uint64_t t, uint64_t real)
{
    if (!s->monitor_up) {
        if (!s->monitor_alerted)
            monitor_lost(s, "libsecpolev is not running", t);
        if (s->env.monitor_start(s->env.ctx) == GB_OK) {
            /* a new session: its drop counter starts again */
            s->monitor_up = true;
            s->monitor_alerted = false;
            s->drops_total = 0;
            s->drops_check_ns = t;
            note(s, EV_RESPONSE, SEV_INFO, 14, t,
                 "libsecpolev running again; healthy after 10 canary periods");
        }
    }
    if (s->monitor_up) {
        if (!s->canary_seen && s->wait_ns == 0u)
            s->wait_ns = real;
        const uint64_t ref = s->canary_seen ? s->canary_ns : s->wait_ns;
        const uint64_t m = misses_since(s, ref, real);
        if (s->state == GB_MON_HEALTHY || s->state == GB_MON_SUSPECT) {
            if (m >= SENTRY_MISSES_BLIND)
                go_blind(s, m, t, real);
            else if (m == 1u && s->state == GB_MON_HEALTHY)
                go_suspect(s, t);
        } else if (m >= 1u) {
            s->good_run = 0; /* recovery needs consecutive good periods */
            if (m >= SENTRY_MISSES_BLIND && !s->silence_alerted)
                go_blind(s, m, t, real);
        }
    }
    heartbeat(s, t);
}

uint64_t sentry_next_wake(const sentry_t *s)
{
    if (s == NULL || !s->ready || s->tick_ns == 0u)
        return 0; /* tick now */
    const uint64_t wake = add_sat(s->tick_ns, period(s));
    if (!s->monitor_up || (!s->canary_seen && s->wait_ns == 0u))
        return wake;
    const uint64_t ref = s->canary_seen ? s->canary_ns : s->wait_ns;
    uint64_t dl = UINT64_MAX;
    if (s->state == GB_MON_HEALTHY)
        dl = add_sat(ref, period(s) + grace(s) + 1u); /* SUSPECT */
    else if (s->state == GB_MON_SUSPECT || !s->silence_alerted)
        dl = add_sat(ref, 2u * period(s) + grace(s)); /* BLIND */
    return dl < wake ? dl : wake;
}

/* ---- snapshots ---- */

static bool snap_has(const sentry_snap_ent_t *list, uint32_t n, const sentry_snap_ent_t *e)
{
    for (uint32_t i = 0; i < n; i++)
        if (list[i].pid == e->pid && strcmp(list[i].sec_type, e->sec_type) == 0)
            return true;
    return false;
}

/* Entries of a not in b, as starts (create) or ends; unexpected types first. */
static void snap_list(sentry_t *s, const sentry_snap_ent_t *a, uint32_t an,
                      const sentry_snap_ent_t *b, uint32_t bn, bool create, uint64_t t)
{
    for (int pass = 0; pass < 2; pass++)
        for (uint32_t i = 0; i < an; i++) {
            if (snap_has(b, bn, &a[i]) || expected(s, a[i].sec_type) != (pass == 1))
                continue;
            sentry_proc_ev_t e;
            memset(&e, 0, sizeof e);
            e.time_ns = t;
            e.pid = a[i].pid;
            e.create = create;
            memcpy(e.sec_type, a[i].sec_type, sizeof e.sec_type);
            memcpy(e.proc_name, a[i].proc_name, sizeof e.proc_name);
            gap_list(s, FROM_SNAPSHOT, &e, t, "around the drop gap (snapshot)");
        }
}

gb_status_t sentry_snapshot(sentry_t *s, const sentry_snap_ent_t *list, uint32_t n, uint64_t now_ns)
{
    if (s == NULL || !s->ready || n > SENTRY_SNAP_MAX || (list == NULL && n != 0u))
        return GB_EINVAL;
    for (uint32_t i = 0; i < n; i++)
        if (list[i].pid < 0 || !has_nul(list[i].sec_type, sizeof list[i].sec_type) ||
            !has_nul(list[i].proc_name, sizeof list[i].proc_name))
            return GB_EINVAL;
    uint64_t t = now_ns;
    if (s->tick_ns != 0u && t > s->tick_ns + SENTRY_FUTURE_NS)
        t = s->tick_ns + SENTRY_FUTURE_NS;
    if (t < s->now_ns)
        t = s->now_ns;
    s->now_ns = t;

    const uint32_t idx = s->snaps == 0u ? 0u : 1u - s->snap_new;
    memset(s->snap[idx], 0, sizeof s->snap[idx]);
    if (n > 0u)
        memcpy(s->snap[idx], list, (size_t)n * sizeof list[0]);
    s->snap_n[idx] = n;
    s->snap_new = idx;
    if (s->snaps < 2u)
        s->snaps++;

    if (s->gap_snap_pending && s->snaps == 2u) {
        s->gap_snap_pending = false;
        const sentry_snap_ent_t *now_l = s->snap[idx];
        const sentry_snap_ent_t *old_l = s->snap[1u - idx];
        const uint32_t now_n = s->snap_n[idx];
        const uint32_t old_n = s->snap_n[1u - idx];
        snap_list(s, now_l, now_n, old_l, old_n, true, t);
        snap_list(s, old_l, old_n, now_l, now_n, false, t);
        gap_overflow(s, t);
    }
    return GB_OK;
}

/* ---- devctls ---- */

void sentry_status(const sentry_t *s, gb_sentry_status_t *st)
{
    memset(st, 0, sizeof *st);
    st->h.version = GB_PROTO_VERSION;
    st->h.type = GB_MT_SENTRY_STATUS;
    st->state = s->state;
    st->drops_total = s->drops_total;
    st->canary_last_seq = s->tick_seq;
    st->alerts_open = s->alerts;
    st->lockdown = (s->lockdowns > 0u || s->lockdown_pending) ? 1u : 0u;
}

static void status_rep(gb_msg_t *rep, gb_status_t st)
{
    memset(&rep->u.status_rep, 0, sizeof rep->u.status_rep);
    rep->u.status_rep.h.version = GB_PROTO_VERSION;
    rep->u.status_rep.h.type = GB_MT_STATUS_REP;
    rep->u.status_rep.st = st;
}

gb_status_t sentry_handle(sentry_t *s, uint8_t sub, const gb_msg_t *req, gb_msg_t *rep,
                          uint64_t now_ns)
{
    if (rep == NULL)
        return GB_EINVAL;
    if (s == NULL || !s->ready || req == NULL || gbp_check(req) != GB_OK) {
        status_rep(rep, GB_EINVAL);
        return GB_EINVAL;
    }
    switch (sub) {
    case GB_SUB_SENTRY_STATUS:
        if (req->u.h.type != GB_MT_EMPTY_REQ)
            break;
        sentry_status(s, &rep->u.sentry_status);
        return GB_OK;
    case GB_SUB_SENTRY_REPORT: {
        if (req->u.h.type != GB_MT_EVENT)
            break;
        sentry_in_t in;
        memset(&in, 0, sizeof in);
        in.kind = SENTRY_IN_REPORT;
        in.time_ns = now_ns;
        in.report = req->u.event;
        const gb_status_t st = sentry_input(s, &in);
        status_rep(rep, st);
        return st;
    }
    case GB_SUB_SENTRY_CANARY_TICK: {
        if (req->u.h.type != GB_MT_TICK)
            break;
        gb_status_t st = GB_EINVAL;
        if (req->u.tick.seq > s->tick_seq) {
            s->tick_seq = req->u.tick.seq;
            s->tick_at_ns = now_ns > s->now_ns ? now_ns : s->now_ns;
            st = GB_OK;
        } else {
            s->bad_inputs++;
        }
        status_rep(rep, st);
        return st;
    }
    default:
        break;
    }
    s->bad_inputs++;
    status_rep(rep, GB_EINVAL);
    return GB_EINVAL;
}
