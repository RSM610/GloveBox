/*
 * sentryd_core.c - sentryd rule engine and response ladder (M8; tab 6).
 * The monitor's own health is in sentryd_health.c (M9).
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "sentryd_int.h"

#include <stdio.h>
#include <string.h>

#include "gbrm.h"

/* ---- small helpers ---- */

static bool has_nul(const char *s, size_t n)
{
    return memchr(s, '\0', n) != NULL;
}

/* dst and src are both GB_MAX_NAME or GB_DETAIL_LEN arrays; src holds a NUL. */
static void copy_str(char *dst, size_t n, const char *src)
{
    memset(dst, 0, n);
    const size_t len = strnlen(src, n - 1u);
    memcpy(dst, src, len);
}

/* list: n names of GB_MAX_NAME bytes each, one after the other */
static bool in_list(const char *list, uint32_t n, const char *t)
{
    for (uint32_t i = 0; i < n; i++)
        if (strcmp(list + (size_t)i * GB_MAX_NAME, t) == 0)
            return true;
    return false;
}

bool sentry_is_app(const sentry_t *s, const char *t)
{
    return strcmp(t, SENTRY_TYPE_UNTRUSTED) == 0 ||
           in_list(&s->env.baseline.app[0][0], s->env.baseline.n_app, t);
}

/* Rule 12 of the project: Glovebox throttles or kills only app processes,
 * never a service, a platform process, an unknown type or itself. */
static bool may_act_on(const sentry_t *s, int32_t pid, const char *t)
{
    return pid > 1 && t[0] != '\0' && strcmp(t, SENTRY_TYPE_SELF) != 0 && sentry_is_app(s, t);
}

/* ---- events per whole second ---- */

void sentry_sec_count(uint64_t *sec_no, uint32_t *cnt, uint64_t t)
{
    const uint64_t sec = t / SENTRY_SEC_NS;
    const uint32_t i = (uint32_t)(sec % 4u);
    if (sec_no[i] != sec + 1u) {
        sec_no[i] = sec + 1u;
        cnt[i] = 0;
    }
    if (cnt[i] < UINT32_MAX)
        cnt[i]++;
}

uint64_t sentry_sec_sum(const uint64_t *sec_no, const uint32_t *cnt, uint64_t first, uint64_t last)
{
    uint64_t n = 0;
    for (uint64_t sec = first; sec <= last && sec - first < 4u; sec++) {
        const uint32_t i = (uint32_t)(sec % 4u);
        if (sec_no[i] == sec + 1u)
            n += cnt[i];
    }
    return n;
}

/* ---- audit records ---- */

void sentry_rec_init(const sentry_t *s, gb_event_t *e, uint32_t type, uint32_t sev, uint32_t rule,
                     uint64_t t, int32_t pid, const char *proc, const char *sec, const char *detail)
{
    memset(e, 0, sizeof *e);
    e->h.version = GB_PROTO_VERSION;
    e->h.type = GB_MT_EVENT;
    e->boot = s->env.boot;
    e->time_ns = t;
    e->type = type;
    e->sev = sev;
    e->source = GB_SRC_SENTRYD;
    e->pid = pid;
    e->rule_id = rule;
    copy_str(e->proc_name, sizeof e->proc_name, proc);
    copy_str(e->sec_type, sizeof e->sec_type, sec);
    copy_str(e->detail, sizeof e->detail, detail);
}

/* The wire field checks, plus the rule auditd applies to AUDIT_APPEND from
 * sentryd: its own records, or a keyd or vaultd report of a report type. */
static bool rec_valid(const gb_event_t *e)
{
    gb_msg_t m;
    memset(&m, 0, sizeof m);
    m.u.event = *e;
    m.u.event.h.type = GB_MT_EVENT;
    m.u.event.h.version = GB_PROTO_VERSION;
    if (gbp_check(&m) != GB_OK)
        return false;
    switch (e->source) {
    case GB_SRC_SENTRYD:
        return e->type != EV_GENESIS && e->type != EV_ERASE_CERT && e->type != EV_ERASE_DONE &&
               e->type != EV_AUDIT_START;
    case GB_SRC_KEYD:
    case GB_SRC_VAULTD:
        return gbrm_report_type_ok(e->type);
    default:
        return false;
    }
}

static void enqueue(sentry_t *s, const gb_event_t *e)
{
    if (s->q_len == SENTRY_QUEUE) {
        s->q_lost++;
        return;
    }
    s->queue[(s->q_head + s->q_len) % SENTRY_QUEUE] = *e;
    s->q_len++;
}

/* auditd answered, but said no: retrying would never help. */
static bool refused(gb_status_t st)
{
    return st == GB_EINVAL || st == GB_EPERM;
}

/* Write one record. Returns its audit seq, or 0 when it was not logged now:
 * queued (auditd unreachable, or older records still waiting, so order is
 * kept) or refused (counted, and reported on the next tick). A record that
 * fails the checks auditd applies is a bug in this file: counted, never
 * sent. */
uint64_t sentry_emit(sentry_t *s, const gb_event_t *e)
{
    if (!rec_valid(e)) {
        s->bad_inputs++;
        return 0;
    }
    if (s->q_len > 0u) {
        enqueue(s, e);
        return 0;
    }
    uint64_t seq = 0;
    const gb_status_t st = s->env.append(s->env.ctx, e, &seq);
    if (st == GB_OK)
        return seq;
    if (refused(st))
        s->refused++;
    else
        enqueue(s, e);
    return 0;
}

/* ---- per-process table ---- */

static void flush_cap(sentry_t *s, sentry_proc_t *p)
{
    if (p->suppressed == 0u)
        return;
    char d[GB_DETAIL_LEN];
    (void)snprintf(d, sizeof d, "%u records of MEDIUM or lower suppressed in 1 s",
                   (unsigned)p->suppressed);
    const uint64_t end = p->cap_start + SENTRY_SEC_NS;
    gb_event_t e;
    sentry_rec_init(s, &e, EV_REPORT_DROPPED, SEV_LOW, 0, end < s->now_ns ? end : s->now_ns, p->pid,
                    "", p->sec_type, d);
    p->suppressed = 0;
    (void)sentry_emit(s, &e);
}

/* History that must not be dropped quietly: denials still inside the R10
 * window. (A count the record cap holds is not: proc_get reports it
 * before the entry is reused, so nothing is lost. Counting it as history
 * made every busy short-lived process pin its entry: results11 and
 * results12 logged 146 and 96 "process table full" records for shell
 * commands.) */
static bool has_history(const sentry_proc_t *p, uint64_t t)
{
    if (p->deny_n == 0u)
        return false;
    const uint64_t newest =
        p->deny_ns[(p->deny_next + SENTRY_PROBE_COUNT - 1u) % SENTRY_PROBE_COUNT];
    /* a denial stamped after t (clock skew between inputs) is recent too */
    return t < newest || t - newest < SENTRY_PROBE_WINDOW_NS;
}

/* The entry for (pid, type). A pid seen with another type is a new process
 * (the pid was reused), so its history is dropped. When the table is full
 * the least recently seen entry with no history is replaced; if every entry
 * has history, the oldest goes and a HIGH record says so, because filling
 * the table is a way to wipe a process's R10 count. */
static sentry_proc_t *proc_get(sentry_t *s, int32_t pid, const char *sec, uint64_t t)
{
    sentry_proc_t *free_slot = NULL;
    sentry_proc_t *idle = NULL;
    sentry_proc_t *oldest = NULL;
    for (uint32_t i = 0; i < SENTRY_PROCS; i++) {
        sentry_proc_t *p = &s->procs[i];
        if (!p->used) {
            if (free_slot == NULL)
                free_slot = p;
            continue;
        }
        if (p->pid == pid) {
            if (strcmp(p->sec_type, sec) == 0) {
                p->last_ns = t;
                return p;
            }
            flush_cap(s, p);
            p->used = false;
            if (free_slot == NULL)
                free_slot = p;
            continue;
        }
        if (oldest == NULL || p->last_ns < oldest->last_ns)
            oldest = p;
        if (!has_history(p, t) && (idle == NULL || p->last_ns < idle->last_ns))
            idle = p;
    }
    sentry_proc_t *p = free_slot != NULL ? free_slot : idle;
    if (p == NULL) {
        p = oldest;
        flush_cap(s, p);
        s->evicted++;
        char d[GB_DETAIL_LEN];
        (void)snprintf(d, sizeof d, "process table full: history of pid %d dropped", (int)p->pid);
        gb_event_t e;
        sentry_rec_init(s, &e, EV_REPORT_DROPPED, SEV_HIGH, 0, t, p->pid, "", p->sec_type, d);
        (void)sentry_emit(s, &e);
    }
    flush_cap(s, p); /* an idle entry's capped count is reported, not lost */
    memset(p, 0, sizeof *p);
    p->used = true;
    p->pid = pid;
    copy_str(p->sec_type, sizeof p->sec_type, sec);
    p->last_ns = t;
    p->cap_start = t;
    return p;
}

/* Records of MEDIUM or lower go through the per-process cap. */
static uint64_t emit_capped(sentry_t *s, sentry_proc_t *p, const gb_event_t *e, uint64_t t)
{
    if (e->sev >= SEV_HIGH)
        return sentry_emit(s, e);
    if (t - p->cap_start >= SENTRY_SEC_NS) {
        flush_cap(s, p);
        p->cap_start = t;
        p->cap_count = 0;
    }
    if (p->cap_count >= SENTRY_LOW_PER_SEC) {
        p->suppressed++;
        return 0;
    }
    p->cap_count++;
    return sentry_emit(s, e);
}

/* ---- response ladder ---- */

static void response_rec(sentry_t *s, uint32_t level, uint32_t sev, uint32_t rule, uint64_t t,
                         int32_t pid, const char *proc, const char *sec, const char *detail)
{
    gb_event_t e;
    sentry_rec_init(s, &e, EV_RESPONSE, sev, rule, t, pid, proc, sec, detail);
    e.aux[SENTRY_AUX_LEVEL] = (uint8_t)level;
    (void)sentry_emit(s, &e);
}

/* VAULT_LOCKDOWN, before anything is logged. On failure the first reason
 * is kept for the retry: it is the one the vaults must answer for. */
static bool send_lockdown(sentry_t *s, uint32_t sev, uint32_t rule)
{
    if (s->env.lockdown(s->env.ctx, rule, 0) == GB_OK) {
        s->lockdowns++;
        return true;
    }
    if (!s->lockdown_pending) {
        s->lockdown_pending = true;
        s->lockdown_reason = rule;
        s->lockdown_sev = sev;
    }
    return false;
}

static void lockdown_rec(sentry_t *s, bool sent, uint32_t sev, uint32_t rule, uint64_t t,
                         uint64_t seq, const char *why)
{
    char d[GB_DETAIL_LEN];
    (void)snprintf(d, sizeof d, "L4 lockdown %s%s (alert seq %llu)",
                   sent ? "sent" : "failed; retried every period", why, (unsigned long long)seq);
    response_rec(s, SENTRY_L4_LOCKDOWN, sev, rule, t, 0, "", "", d);
}

void sentry_act_on(sentry_t *s, uint32_t level, uint32_t sev, uint32_t rule, uint64_t t,
                   int32_t pid, const char *proc, const char *sec, bool locked)
{
    const char *what = level == SENTRY_L2_THROTTLE ? "L2 throttle" : "L3 kill";
    char d[GB_DETAIL_LEN];
    if (!may_act_on(s, pid, sec)) {
        (void)snprintf(d, sizeof d, "%s not taken: not an app process", what);
        response_rec(s, SENTRY_L1_ALERT, sev, rule, t, pid, proc, sec, d);
        return;
    }
    sentry_proc_t *p = NULL;
    for (uint32_t i = 0; i < SENTRY_PROCS && p == NULL; i++)
        if (s->procs[i].used && s->procs[i].pid == pid && strcmp(s->procs[i].sec_type, sec) == 0)
            p = &s->procs[i];
    /* one L2 stop at a time: R11 and R12 can both pick the same process */
    if (level == SENTRY_L2_THROTTLE && p != NULL && p->throttled_ns != 0u &&
        t - p->throttled_ns < SENTRY_THROTTLE_NS)
        return;
    const gb_status_t st = s->env.act(s->env.ctx, level, pid, sec);
    if (level == SENTRY_L2_THROTTLE && p != NULL && st == GB_OK)
        p->throttled_ns = t;
    /* GB_ENOENT: the process exited before the signal (a short-lived
     * attacker, or one the policy already stopped). Nothing is left to
     * act on, so that is not a failure. */
    const bool gone = st == GB_ENOENT;
    (void)snprintf(d, sizeof d, "%s %s", what,
                   st == GB_OK ? "done"
                   : gone      ? "not needed: process already gone"
                               : "failed");
    response_rec(s, level, sev, rule, t, pid, proc, sec, d);
    /* Fail closed: an attacking app that could not be killed is still
     * running, so the vaults lock. */
    if (st != GB_OK && !gone && level == SENTRY_L3_CONTAIN && !locked) {
        const bool sent = send_lockdown(s, sev, rule);
        lockdown_rec(s, sent, sev, rule, t, 0, " after a failed kill");
    }
}

/* One alert at `level`: lockdown first for L4, then the record, then the
 * rest of the response. */
void sentry_alert_rec(sentry_t *s, sentry_proc_t *p, const gb_event_t *e, uint32_t level,
                      uint64_t t)
{
    bool sent = false;
    if (level == SENTRY_L4_LOCKDOWN)
        sent = send_lockdown(s, e->sev, e->rule_id);
    if (e->rule_id != 0u && e->sev >= SEV_HIGH)
        s->alerts++;
    const uint64_t seq = p != NULL ? emit_capped(s, p, e, t) : sentry_emit(s, e);
    switch (level) {
    case SENTRY_L2_THROTTLE:
    case SENTRY_L3_CONTAIN:
        sentry_act_on(s, level, e->sev, e->rule_id, t, e->pid, e->proc_name, e->sec_type, false);
        break;
    case SENTRY_L4_LOCKDOWN:
        /* L4 = VAULT_LOCKDOWN + L3 on the culprit, when there is one */
        lockdown_rec(s, sent, e->sev, e->rule_id, t, seq, "");
        if (e->pid > 0)
            sentry_act_on(s, SENTRY_L3_CONTAIN, e->sev, e->rule_id, t, e->pid, e->proc_name,
                          e->sec_type, true);
        break;
    default:
        break; /* L0 and L1 are the record itself */
    }
}

/* ---- R10: probing burst ---- */

static void probe(sentry_t *s, sentry_proc_t *p, const char *proc, uint64_t t)
{
    p->deny_ns[p->deny_next] = t;
    p->deny_next = (p->deny_next + 1u) % SENTRY_PROBE_COUNT;
    if (p->deny_n < SENTRY_PROBE_COUNT)
        p->deny_n++;
    if (p->deny_n < SENTRY_PROBE_COUNT)
        return;
    const uint64_t oldest = p->deny_ns[p->deny_next];
    if (t - oldest >= SENTRY_PROBE_WINDOW_NS)
        return;
    p->deny_n = 0; /* the next burst counts from scratch */
    gb_event_t e;
    sentry_rec_init(s, &e, EV_SECPOL_DENY, SEV_HIGH, 10, t, p->pid, proc, p->sec_type,
                    "5 or more denials in 10 s");
    sentry_alert_rec(s, NULL, &e, SENTRY_L3_CONTAIN, t);
}

/* ---- R11: event flood ---- */

static sentry_rate_t *rate_get(sentry_t *s, const char *sec, uint64_t t)
{
    sentry_rate_t *free_slot = NULL;
    sentry_rate_t *oldest = NULL;
    for (uint32_t i = 0; i < SENTRY_TYPES; i++) {
        sentry_rate_t *r = &s->rates[i];
        if (!r->used) {
            if (free_slot == NULL)
                free_slot = r;
            continue;
        }
        if (strcmp(r->sec_type, sec) == 0)
            return r;
        if (oldest == NULL || r->last_ns < oldest->last_ns)
            oldest = r;
    }
    sentry_rate_t *r = free_slot != NULL ? free_slot : oldest;
    memset(r, 0, sizeof *r);
    r->used = true;
    copy_str(r->sec_type, sizeof r->sec_type, sec);
    r->start = t;
    return r;
}

/* The process of this type with the most events in the bucket that starts
 * at `start`: the top emitter. NULL when none is known. */
static const sentry_proc_t *top_emitter(const sentry_t *s, const char *sec, uint64_t start)
{
    const sentry_proc_t *top = NULL;
    for (uint32_t i = 0; i < SENTRY_PROCS; i++) {
        const sentry_proc_t *p = &s->procs[i];
        if (!p->used || p->ev_start != start || strcmp(p->sec_type, sec) != 0)
            continue;
        if (top == NULL || p->ev_count > top->ev_count)
            top = p;
    }
    return top;
}

static void flood(sentry_t *s, const sentry_rate_t *r, uint32_t count, uint64_t t)
{
    const sentry_proc_t *top = top_emitter(s, r->sec_type, r->start);
    const int32_t pid = top != NULL ? top->pid : 0;
    char d[GB_DETAIL_LEN];
    (void)snprintf(d, sizeof d, "over %u events/s for %u s (%u in the last second)",
                   (unsigned)s->env.flood_per_sec, (unsigned)SENTRY_FLOOD_SECONDS, (unsigned)count);
    gb_event_t e;
    sentry_rec_init(s, &e, EV_FLOOD, SEV_HIGH, 11, t, pid, "", r->sec_type, d);
    /* as in R12: an app type's top emitter gets L2, any other type is
     * named only (no L2 "not taken" record to follow it) */
    sentry_alert_rec(s, NULL, &e,
                     sentry_is_app(s, r->sec_type) ? SENTRY_L2_THROTTLE : SENTRY_L1_ALERT, t);
}

/* Close every one-second bucket that ended by t. A bucket over F extends
 * the streak, any other ends it; a second with no events at all ends it
 * too. */
void sentry_rate_close(sentry_t *s, sentry_rate_t *r, uint64_t t)
{
    if (t - r->start < SENTRY_SEC_NS)
        return;
    const uint32_t count = r->count;
    r->streak = count > s->env.flood_per_sec ? r->streak + 1u : 0u;
    if (r->streak >= SENTRY_FLOOD_SECONDS) {
        flood(s, r, count, t);
        r->streak = 0;
    }
    const uint64_t next = r->start + SENTRY_SEC_NS;
    if (t - next >= SENTRY_SEC_NS) {
        r->streak = 0;
        r->start = t;
    } else {
        r->start = next;
    }
    r->count = 0;
}

static void rate_count(sentry_t *s, sentry_proc_t *p, const char *sec, uint64_t t)
{
    /* auditd's and sentryd's event rates follow the rate of records being
     * logged (auditd identifies each sender), so they are not counted for
     * R11 or R12's flooder: results12 named auditd_t a HIGH flood in normal
     * running. */
    if (strcmp(sec, SENTRY_TYPE_AUDITD) == 0 || strcmp(sec, SENTRY_TYPE_SELF) == 0)
        return;
    sentry_rate_t *r = rate_get(s, sec, t);
    r->last_ns = t;
    sentry_rate_close(s, r, t);
    r->count++;
    sentry_sec_count(r->sec_no, r->sec_cnt, t);
    sentry_sec_count(p->sec_no, p->sec_cnt, t);
    if (p->ev_start != r->start) {
        p->ev_start = r->start;
        p->ev_count = 0;
    }
    p->ev_count++;
}

/* ---- rules ---- */

/* One alert about the input's process. */
static void alert(sentry_t *s, sentry_proc_t *p, uint32_t type, uint32_t sev, uint32_t rule,
                  uint32_t level, uint64_t t, const sentry_in_t *in, const char *detail)
{
    gb_event_t e;
    sentry_rec_init(s, &e, type, sev, rule, t, in->pid, in->proc_name, in->sec_type, detail);
    sentry_alert_rec(s, p, &e, level, t);
}

static void on_ability(sentry_t *s, const sentry_in_t *in, uint64_t t)
{
    sentry_proc_t *p = proc_get(s, in->pid, in->sec_type, t);
    rate_count(s, p, in->sec_type, t);
    char d[GB_DETAIL_LEN];
    (void)snprintf(d, sizeof d, "ability %s %s", in->what, in->denied ? "denied" : "used");

    if (strcmp(in->what, SENTRY_ABILITY_TRACE) == 0 &&
        strcmp(in->sec_type, SENTRY_TYPE_SELF) != 0) {
        /* R02: the trace is libsecpolev's only source; anyone else asking
         * for it is trying to blind the monitor, denied or not. */
        alert(s, p, EV_SECPOL_ABILITY, SEV_CRITICAL, 2, SENTRY_L4_LOCKDOWN, t, in, d);
    } else if (in->denied && (strcmp(in->what, SENTRY_ABILITY_UEXEC) == 0 ||
                              strcmp(in->what, SENTRY_ABILITY_PEXEC) == 0)) {
        alert(s, p, EV_SECPOL_DENY, SEV_HIGH, 7, SENTRY_L3_CONTAIN, t, in, d); /* R07 */
    } else if (in->denied) {
        alert(s, p, EV_SECPOL_DENY, SEV_MEDIUM, 1, SENTRY_L1_ALERT, t, in, d); /* R01 */
    } else if (strcmp(in->sec_type, SENTRY_TYPE_AUDITD) != 0 &&
               strcmp(in->sec_type, SENTRY_TYPE_SELF) != 0) {
        alert(s, p, EV_SECPOL_ABILITY, SEV_INFO, 0, SENTRY_L0_LOG, t, in, d);
    }
    /* (auditd's and sentryd's own allowed uses are counted, not logged:
     * each record makes auditd identify its sender and sentryd scan, so
     * logging those uses logs itself; results11 saw 2,000 a second.) */
    if (in->denied)
        probe(s, p, in->proc_name, t);
}

static void on_path(sentry_t *s, const sentry_in_t *in, uint64_t t)
{
    sentry_proc_t *p = proc_get(s, in->pid, in->sec_type, t);
    rate_count(s, p, in->sec_type, t);
    char d[GB_DETAIL_LEN];
    (void)snprintf(d, sizeof d, "attach %s %s", in->what, in->denied ? "denied" : "allowed");
    if (in->denied) {
        alert(s, p, EV_PATH_ATTACH, SEV_HIGH, 3, SENTRY_L3_CONTAIN, t, in, d); /* R03 */
        probe(s, p, in->proc_name, t);
    } else {
        alert(s, p, EV_PATH_ATTACH, SEV_INFO, 0, SENTRY_L0_LOG, t, in, d);
    }
}

static void on_create(sentry_t *s, const sentry_in_t *in, uint64_t t)
{
    sentry_proc_t *p = proc_get(s, in->pid, in->sec_type, t);
    const sentry_baseline_t *b = &s->env.baseline;
    const bool expected =
        in->sec_type[0] != '\0' && (in_list(&b->start[0][0], b->n_start, in->sec_type) ||
                                    in_list(&b->app[0][0], b->n_app, in->sec_type) ||
                                    in_list(&b->service[0][0], b->n_service, in->sec_type));
    if (expected)
        alert(s, p, EV_PROC_CREATE, SEV_INFO, 0, SENTRY_L0_LOG, t, in, "started");
    else
        alert(s, p, EV_PROC_CREATE, SEV_MEDIUM, 6, SENTRY_L1_ALERT, t, in,
              "type not in the baseline"); /* R06 */
}

/* R09's restart limit: true when this is the type's SENTRY_RESTART_LIMIT-th
 * death within SENTRY_RESTART_WINDOW_NS. */
static bool restart_limit(sentry_t *s, uint32_t i, uint64_t t)
{
    uint64_t *ring = s->svc_death_ns[i];
    ring[s->svc_death_next[i]] = t;
    s->svc_death_next[i] = (s->svc_death_next[i] + 1u) % SENTRY_RESTART_LIMIT;
    if (s->svc_death_n[i] < SENTRY_RESTART_LIMIT)
        s->svc_death_n[i]++;
    /* the oldest kept death is the slot written next */
    const uint64_t oldest = ring[s->svc_death_next[i]];
    return s->svc_death_n[i] == SENTRY_RESTART_LIMIT && t - oldest < SENTRY_RESTART_WINDOW_NS;
}

static void on_death(sentry_t *s, const sentry_in_t *in, uint64_t t)
{
    sentry_proc_t *p = proc_get(s, in->pid, in->sec_type, t);
    const sentry_baseline_t *b = &s->env.baseline;
    uint32_t i = 0;
    while (in->sec_type[0] != '\0' && i < b->n_service && strcmp(b->service[i], in->sec_type) != 0)
        i++;
    if (in->sec_type[0] != '\0' && i < b->n_service) {
        alert(s, p, EV_PROC_DEATH, SEV_HIGH, 9, SENTRY_L1_ALERT, t, in,
              "Glovebox service died"); /* R09: SLM restarts it */
        if (restart_limit(s, i, t)) {
            /* SLM gives up on the next death: without the service the car
             * must not stay open (only apps are ever killed for it). */
            alert(s, p, EV_RESTART_LIMIT, SEV_CRITICAL, 9, SENTRY_L4_LOCKDOWN, t, in,
                  "5 deaths in a minute: SLM restarts it no more");
            s->svc_death_n[i] = 0; /* once per limit, not on every death after */
        }
    } else
        alert(s, p, EV_PROC_DEATH, SEV_INFO, 0, SENTRY_L0_LOG, t, in, "ended");
    flush_cap(s, p);
    p->used = false; /* the pid may be reused */
}

/* A refused devctl on sentryd's own paths: a permission check said no, as
 * in R01, and it counts toward R10. */
static void on_refused(sentry_t *s, const sentry_in_t *in, uint64_t t)
{
    sentry_proc_t *p = proc_get(s, in->pid, in->sec_type, t);
    alert(s, p, EV_SECPOL_DENY, SEV_MEDIUM, 1, SENTRY_L1_ALERT, t, in, in->what); /* R01 */
    probe(s, p, in->proc_name, t);
}

/* The QNX side's view has a hole: logged HIGH, never silent. */
static void on_degraded(sentry_t *s, const sentry_in_t *in, uint64_t t)
{
    char d[GB_DETAIL_LEN];
    (void)snprintf(d, sizeof d, "monitoring degraded: %s", in->what);
    gb_event_t e;
    sentry_rec_init(s, &e, EV_RESPONSE, SEV_HIGH, 0, t, 0, "", "", d);
    (void)sentry_emit(s, &e);
}

static bool admin_sub(uint8_t sub)
{
    return sub >= GB_SUB_VAULT_CREATE && sub <= GB_SUB_VAULT_HEARTBEAT;
}

static void on_report(sentry_t *s, const sentry_in_t *in, uint64_t t)
{
    gb_event_t e = in->report;
    sentry_proc_t *p = proc_get(s, e.pid, e.sec_type, t);
    uint32_t rule = 0;
    uint32_t level = SENTRY_L0_LOG;
    if (e.type == EV_VAULT_ACCESS_DENIED && e.source == GB_SRC_VAULTD) {
        const bool admin_path = e.aux[SENTRY_AUX_PATH] == (uint8_t)GB_PATH_VAULT_ADMIN &&
                                admin_sub(e.aux[SENTRY_AUX_SUB]);
        const bool admin_caller =
            strcmp(e.sec_type, SENTRY_TYPE_KEYD) == 0 || strcmp(e.sec_type, SENTRY_TYPE_SELF) == 0;
        if (admin_path && !admin_caller) {
            rule = 5; /* R05: only keyd and sentryd may use the admin channel */
            e.sev = SEV_CRITICAL;
            level = SENTRY_L4_LOCKDOWN;
        } else if (!admin_path) {
            rule = 4; /* R04: L1 for an app granted classes, L3 otherwise */
            e.sev = SEV_HIGH;
            level = in_list(&s->env.baseline.app[0][0], s->env.baseline.n_app, e.sec_type)
                        ? SENTRY_L1_ALERT
                        : SENTRY_L3_CONTAIN;
        }
        /* keyd or sentryd refused on the admin path (stale heartbeat,
         * LOCKDOWN, a bad field): logged as vaultd reported it */
    }
    e.rule_id = rule;
    /* Forwarded as the reporter's record (F-10), so it keeps its source. It
     * is never held by the per-process record cap: the cap is for what
     * sentryd sees a process do, and keyd and vaultd bound their own reports
     * (attempt limits, lockout). Capped with the caller's own ability
     * records, every enrolment and login by a new gbctl process was lost
     * (results12). */
    sentry_alert_rec(s, NULL, &e, level, t);
    if (rule != 0u)
        probe(s, p, e.proc_name, t);
}

static void on_drops(sentry_t *s, const sentry_in_t *in, uint64_t t)
{
    if (!s->monitor_up) {
        s->bad_inputs++; /* no session, no counter: a reading now is a fault */
        return;
    }
    if (in->dropped_total == s->drops_total) {
        s->drops_check_ns = t;
        return;
    }
    if (s->gap_open) {
        /* the same gap goes on: no new lockdown, records at most once a second */
        const uint64_t prev = s->drops_total;
        s->drops_total = in->dropped_total;
        s->drops_check_ns = t;
        sentry_health_gap_more(s, prev, t);
        return;
    }
    /* R12. A counter that goes back is as bad as one that rises: within one
     * monitoring session it can only grow. */
    char d[GB_DETAIL_LEN];
    if (in->dropped_total > s->drops_total)
        (void)snprintf(d, sizeof d, "drop counter rose by %llu",
                       (unsigned long long)(in->dropped_total - s->drops_total));
    else
        (void)snprintf(d, sizeof d, "drop counter went back from %llu",
                       (unsigned long long)s->drops_total);
    /* The events were lost after the last reading that found no change. */
    const uint64_t from = s->drops_check_ns;
    gb_event_t e;
    sentry_rec_init(s, &e, EV_DROP_GAP, SEV_HIGH, 12, t, 0, "", "", d);
    e.gap_from_ns = from;
    e.gap_to_ns = t;
    e.dropped_total = in->dropped_total;
    s->drops_total = in->dropped_total;
    s->drops_check_ns = t;
    sentry_alert_rec(s, NULL, &e, SENTRY_L4_LOCKDOWN, t);
    sentry_health_gap(s, from, t); /* M9: GAP, the processes in it, the flooder */
}

/* ---- input checks ---- */

static bool report_ok(const gb_event_t *r)
{
    static const uint8_t zero[64] = {0};
    if (r->source != GB_SRC_KEYD && r->source != GB_SRC_VAULTD)
        return false;
    if (r->seq != 0u || memcmp(r->prev_hash, zero, sizeof r->prev_hash) != 0 ||
        memcmp(r->sig, zero, sizeof r->sig) != 0)
        return false;
    return rec_valid(r) && r->pid >= 0;
}

static bool input_ok(const sentry_in_t *in)
{
    if (in->kind < SENTRY_IN_ABILITY || in->kind > SENTRY_IN_KIND_LAST)
        return false;
    if (in->pid < 0 || !has_nul(in->proc_name, sizeof in->proc_name) ||
        !has_nul(in->sec_type, sizeof in->sec_type) || !has_nul(in->what, sizeof in->what))
        return false;
    switch (in->kind) {
    case SENTRY_IN_ABILITY:
    case SENTRY_IN_PATH:
        return in->what[0] != '\0';
    case SENTRY_IN_REPORT:
        return report_ok(&in->report);
    case SENTRY_IN_CANARY:
        return strcmp(in->sec_type, SENTRY_TYPE_CANARY) == 0;
    case SENTRY_IN_MONITOR_DOWN:
    case SENTRY_IN_REFUSED:
    case SENTRY_IN_DEGRADED:
        return in->what[0] != '\0';
    default:
        return true;
    }
}

static bool list_ok(const char *list, uint32_t n)
{
    if (n > SENTRY_BASE_MAX)
        return false;
    for (uint32_t i = 0; i < n; i++)
        if (!has_nul(list + (size_t)i * GB_MAX_NAME, GB_MAX_NAME))
            return false;
    return true;
}

/* ---- API ---- */

gb_status_t sentry_init(sentry_t *s, const sentry_env_t *env)
{
    if (s == NULL || env == NULL)
        return GB_EINVAL;
    memset(s, 0, sizeof *s);
    const sentry_baseline_t *b = &env->baseline;
    if (env->append == NULL || env->lockdown == NULL || env->act == NULL ||
        env->heartbeat == NULL || env->monitor_start == NULL || env->monitor_flush == NULL ||
        env->period_ns < GB_PERIOD_MIN_NS || env->period_ns > GB_PERIOD_MAX_NS ||
        env->flood_per_sec == 0u || b->n_service == 0u || !list_ok(&b->start[0][0], b->n_start) ||
        !list_ok(&b->app[0][0], b->n_app) || !list_ok(&b->service[0][0], b->n_service))
        return GB_EINVAL;
    s->env = *env;
    s->ready = true;
    sentry_health_init(s);
    return GB_OK;
}

gb_status_t sentry_input(sentry_t *s, const sentry_in_t *in)
{
    if (s == NULL || !s->ready)
        return GB_EINVAL;
    if (in == NULL || !input_ok(in)) {
        s->bad_inputs++;
        return GB_EINVAL;
    }
    uint64_t t = in->time_ns;
    if (s->tick_ns != 0u && t > s->tick_ns + SENTRY_FUTURE_NS)
        t = s->tick_ns + SENTRY_FUTURE_NS;
    if (t < s->now_ns)
        t = s->now_ns;
    s->now_ns = t;
    switch (in->kind) {
    case SENTRY_IN_ABILITY:
        on_ability(s, in, t);
        break;
    case SENTRY_IN_PATH:
        on_path(s, in, t);
        break;
    case SENTRY_IN_PROC_CREATE:
        sentry_health_proc(s, in, t);
        on_create(s, in, t);
        break;
    case SENTRY_IN_PROC_DEATH:
        sentry_health_proc(s, in, t);
        on_death(s, in, t);
        break;
    case SENTRY_IN_REPORT:
        on_report(s, in, t);
        break;
    case SENTRY_IN_DROPS:
        on_drops(s, in, t);
        break;
    case SENTRY_IN_CANARY:
        sentry_health_canary(s, in->time_ns, t);
        break;
    case SENTRY_IN_REFUSED:
        on_refused(s, in, t);
        break;
    case SENTRY_IN_DEGRADED:
        on_degraded(s, in, t);
        break;
    default:
        sentry_health_monitor_down(s, in->what, t);
        break;
    }
    return GB_OK;
}

/* A summary of records that never reached the log. */
static void lost_rec(sentry_t *s, uint64_t t, uint64_t n, const char *why)
{
    char d[GB_DETAIL_LEN];
    (void)snprintf(d, sizeof d, "%llu records %s", (unsigned long long)n, why);
    gb_event_t e;
    sentry_rec_init(s, &e, EV_REPORT_DROPPED, SEV_HIGH, 0, t, 0, "", "", d);
    (void)sentry_emit(s, &e);
}

void sentry_tick(sentry_t *s, uint64_t now_ns)
{
    if (s == NULL || !s->ready)
        return;
    const uint64_t t = now_ns > s->now_ns ? now_ns : s->now_ns;
    s->now_ns = t;
    /* the tick's own clock: an input's stamp moves now_ns, never this */
    if (now_ns > s->tick_ns)
        s->tick_ns = now_ns;

    /* the canary, libsecpolev and the heartbeat first: a lockdown must not
     * wait for the log */
    sentry_health_tick(s, t, now_ns);

    if (s->lockdown_pending && s->env.lockdown(s->env.ctx, s->lockdown_reason, 0) == GB_OK) {
        s->lockdown_pending = false;
        s->lockdowns++;
        response_rec(s, SENTRY_L4_LOCKDOWN, s->lockdown_sev, s->lockdown_reason, t, 0, "", "",
                     "L4 lockdown sent on retry");
    }

    while (s->q_len > 0u) {
        uint64_t seq = 0;
        const gb_status_t st = s->env.append(s->env.ctx, &s->queue[s->q_head], &seq);
        if (st != GB_OK && !refused(st))
            break; /* still unreachable: keep the rest, in order */
        if (st != GB_OK)
            s->refused++;
        s->q_head = (s->q_head + 1u) % SENTRY_QUEUE;
        s->q_len--;
    }
    if (s->q_len == 0u && s->q_lost > 0u) {
        const uint64_t n = s->q_lost;
        s->q_lost = 0;
        lost_rec(s, t, n, "lost while auditd was unreachable");
    }
    if (s->q_len == 0u && s->refused > 0u) {
        /* Reported once; a refusal of this summary is counted for the next
         * tick, never retried in a loop. */
        const uint64_t n = s->refused;
        s->refused = 0;
        lost_rec(s, t, n, "refused by auditd");
    }

    for (uint32_t i = 0; i < SENTRY_PROCS; i++) {
        sentry_proc_t *p = &s->procs[i];
        if (p->used && t - p->cap_start >= SENTRY_SEC_NS) {
            flush_cap(s, p);
            p->cap_start = t;
            p->cap_count = 0;
        }
    }
    for (uint32_t i = 0; i < SENTRY_TYPES; i++)
        if (s->rates[i].used)
            sentry_rate_close(s, &s->rates[i], t);
}

/* ---- baseline file ---- */

static bool type_ok(const char *t, size_t n)
{
    if (n < 3u || n >= GB_MAX_NAME || t[n - 2u] != '_' || t[n - 1u] != 't')
        return false;
    for (size_t i = 0; i < n; i++) {
        const char c = t[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_'))
            return false;
    }
    return true;
}

static bool in_any(const sentry_baseline_t *b, const char *t)
{
    return in_list(&b->start[0][0], b->n_start, t) || in_list(&b->app[0][0], b->n_app, t) ||
           in_list(&b->service[0][0], b->n_service, t);
}

/* One non-empty, non-comment line of length n (no newline). */
static bool parse_line(sentry_baseline_t *b, const char *line, size_t n)
{
    static const char *const kw[] = {"start ", "app ", "service "};
    for (size_t k = 0; k < sizeof kw / sizeof kw[0]; k++) {
        const size_t kl = strlen(kw[k]);
        if (n <= kl || memcmp(line, kw[k], kl) != 0)
            continue;
        const char *t = line + kl;
        const size_t tl = n - kl;
        if (!type_ok(t, tl))
            return false;
        char name[GB_MAX_NAME] = {0};
        memcpy(name, t, tl);
        if (in_any(b, name))
            return false; /* a duplicate, or one type in two lists */
        const bool self = strcmp(name, SENTRY_TYPE_SELF) == 0;
        const bool untrusted = strcmp(name, SENTRY_TYPE_UNTRUSTED) == 0;
        typedef char type_name_buf[GB_MAX_NAME];
        type_name_buf *list;
        uint32_t *count;
        if (k == 0u) {
            if (self || untrusted)
                return false;
            list = b->start;
            count = &b->n_start;
        } else if (k == 1u) {
            if (self || untrusted)
                return false;
            list = b->app;
            count = &b->n_app;
        } else {
            if (untrusted)
                return false;
            list = b->service;
            count = &b->n_service;
        }
        if (*count == SENTRY_BASE_MAX)
            return false;
        memcpy(list[*count], name, sizeof name);
        (*count)++;
        return true;
    }
    return false;
}

gb_status_t sentry_baseline_parse(sentry_baseline_t *b, const char *text, size_t len,
                                  uint32_t *bad_line)
{
    uint32_t ignored;
    if (bad_line == NULL)
        bad_line = &ignored;
    *bad_line = 0;
    if (b == NULL || (text == NULL && len != 0u))
        return GB_EINVAL;
    memset(b, 0, sizeof *b);
    uint32_t line_no = 0;
    size_t pos = 0;
    while (pos < len) {
        line_no++;
        const char *line = text + pos;
        const char *nl = memchr(line, '\n', len - pos);
        const size_t n = nl != NULL ? (size_t)(nl - line) : len - pos;
        pos += n + (nl != NULL ? 1u : 0u);
        if (memchr(line, '\0', n) != NULL || memchr(line, '\r', n) != NULL) {
            *bad_line = line_no;
            memset(b, 0, sizeof *b);
            return GB_EINVAL;
        }
        if (n == 0u || line[0] == '#')
            continue;
        if (!parse_line(b, line, n)) {
            *bad_line = line_no;
            memset(b, 0, sizeof *b);
            return GB_EINVAL;
        }
    }
    if (b->n_service == 0u) {
        *bad_line = line_no;
        memset(b, 0, sizeof *b);
        return GB_EINVAL;
    }
    return GB_OK;
}
