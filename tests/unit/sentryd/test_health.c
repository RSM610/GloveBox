/*
 * test_health.c - sentryd's own health (M9) on synthetic streams.
 * Tab 7: UT-M9-01 (health state machine: misses, drops, EBUSY, recovery;
 * matches tab 4), UT-M9-02 (gap reconstruction: every spawn in the gap
 * listed, the flooder ranked first).
 *
 * Every record is put through gbrm_validate as AUDIT_APPEND from sentryd,
 * and every heartbeat as VAULT_HEARTBEAT from sentryd.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <stdio.h>
#include <string.h>

#include "gbrm.h"
#include "sentryd.h"
#include "unity.h"

#define SEC SENTRY_SEC_NS
#define MS  1000000ull
#define P   (500u * MS)
#define G   (P / SENTRY_GRACE_DEN * SENTRY_GRACE_NUM) /* the grace: 300 ms */

/* ---- fakes ---- */

#define MAX_RECS 4096u
#define MAX_ACTS 64u
#define MAX_HB   512u

static struct {
    gb_event_t recs[MAX_RECS];
    uint32_t nrecs;
    uint64_t seq;
    uint32_t invalid;
    uint32_t lockdowns;
    uint32_t lock_reason[MAX_ACTS];
    uint32_t nacts;
    uint32_t act_level[MAX_ACTS];
    int32_t act_pid[MAX_ACTS];
    gb_heartbeat_t hb[MAX_HB];
    uint32_t nhb;
    bool hb_fail;
    uint32_t starts;
    bool start_fail;
    uint32_t flushes;
} f;

static sentry_t S;

static bool wire_ok(enum gb_path path, uint8_t sub, const gb_msg_t *m)
{
    uint8_t wire[GB_WIRE_MAX];
    size_t n = 0;
    gb_msg_t out;
    enum gbrm_step step;
    return gbp_encode(m, wire, sizeof wire, &n) == GB_OK &&
           gbrm_validate(path, 0, sub, GB_ROLE_SENTRYD, wire, n, &out, &step) == GB_OK;
}

static gb_status_t fake_append(void *ctx, const gb_event_t *e, uint64_t *seq)
{
    (void)ctx;
    gb_msg_t m;
    memset(&m, 0, sizeof m);
    m.u.event = *e;
    m.u.event.h.type = GB_MT_EVENT;
    if (!wire_ok(GB_PATH_AUDIT, GB_SUB_AUDIT_APPEND, &m))
        f.invalid++;
    if (f.nrecs < MAX_RECS)
        f.recs[f.nrecs++] = *e;
    *seq = ++f.seq;
    return GB_OK;
}

static gb_status_t fake_lockdown(void *ctx, uint32_t reason, uint64_t event_seq)
{
    (void)ctx;
    (void)event_seq;
    if (f.lockdowns < MAX_ACTS)
        f.lock_reason[f.lockdowns] = reason;
    f.lockdowns++;
    return GB_OK;
}

static gb_status_t fake_act(void *ctx, uint32_t level, int32_t pid, const char *sec_type)
{
    (void)ctx;
    (void)sec_type;
    if (f.nacts < MAX_ACTS) {
        f.act_level[f.nacts] = level;
        f.act_pid[f.nacts] = pid;
    }
    f.nacts++;
    return GB_OK;
}

static gb_status_t fake_heartbeat(void *ctx, const gb_heartbeat_t *hb)
{
    (void)ctx;
    gb_msg_t m;
    memset(&m, 0, sizeof m);
    m.u.heartbeat = *hb;
    m.u.heartbeat.h.type = GB_MT_HEARTBEAT;
    if (!wire_ok(GB_PATH_VAULT_ADMIN, GB_SUB_VAULT_HEARTBEAT, &m))
        f.invalid++;
    if (f.nhb < MAX_HB)
        f.hb[f.nhb++] = *hb;
    return f.hb_fail ? GB_EBUSY : GB_OK;
}

static gb_status_t fake_monitor_start(void *ctx)
{
    (void)ctx;
    f.starts++;
    return f.start_fail ? GB_EBUSY : GB_OK;
}

static void fake_flush(void *ctx)
{
    (void)ctx;
    f.flushes++;
}

static const char BASELINE[] = "service auditd_t\n"
                               "service vaultd_t\n"
                               "service keyd_t\n"
                               "service sentryd_t\n"
                               "service canaryd_t\n"
                               "start ui_t\n"
                               "app navapp_t\n";

static sentry_env_t env_for(void)
{
    sentry_env_t env;
    memset(&env, 0, sizeof env);
    env.append = fake_append;
    env.lockdown = fake_lockdown;
    env.act = fake_act;
    env.heartbeat = fake_heartbeat;
    env.monitor_start = fake_monitor_start;
    env.monitor_flush = fake_flush;
    env.boot = 1;
    env.flood_per_sec = 100;
    env.period_ns = P;
    uint32_t bad = 0;
    TEST_ASSERT_EQUAL_UINT32(
        GB_OK, sentry_baseline_parse(&env.baseline, BASELINE, strlen(BASELINE), &bad));
    return env;
}

static void start(void)
{
    memset(&f, 0, sizeof f);
    const sentry_env_t env = env_for();
    TEST_ASSERT_EQUAL_UINT32(GB_OK, sentry_init(&S, &env));
}

void setUp(void)
{
    start();
}

void tearDown(void)
{
    TEST_ASSERT_EQUAL_UINT32(0, f.invalid);
    TEST_ASSERT_EQUAL_UINT32(0, S.bad_inputs);
}

/* ---- inputs ---- */

static void input(uint32_t kind, uint64_t t, int32_t pid, const char *type, const char *what)
{
    sentry_in_t in;
    memset(&in, 0, sizeof in);
    in.kind = kind;
    in.time_ns = t;
    in.pid = pid;
    (void)snprintf(in.proc_name, sizeof in.proc_name, "p%d", (int)pid);
    (void)snprintf(in.sec_type, sizeof in.sec_type, "%s", type);
    (void)snprintf(in.what, sizeof in.what, "%s", what);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, sentry_input(&S, &in));
}

static void canary(uint64_t t)
{
    input(SENTRY_IN_CANARY, t, 40, SENTRY_TYPE_CANARY, "");
}

static void drops(uint64_t t, uint64_t total)
{
    sentry_in_t in;
    memset(&in, 0, sizeof in);
    in.kind = SENTRY_IN_DROPS;
    in.time_ns = t;
    in.dropped_total = total;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, sentry_input(&S, &in));
}

/* One good period ending at t: the canary event, the drop reading that
 * follows its batch (no change), then the tick. */
static void good(uint64_t t)
{
    canary(t - P / 10u);
    drops(t - P / 20u, S.drops_total);
    sentry_tick(&S, t);
}

/* From the BLIND start to HEALTHY: 10 good periods from t. Returns the
 * time of the last one. */
static uint64_t to_healthy(uint64_t t)
{
    for (uint32_t i = 0; i < SENTRY_RECOVER_TICKS; i++, t += P)
        good(t);
    TEST_ASSERT_EQUAL_UINT32(GB_MON_HEALTHY, S.state);
    return t - P;
}

static uint32_t count(uint32_t type, uint32_t rule)
{
    uint32_t n = 0;
    for (uint32_t i = 0; i < f.nrecs; i++)
        if (f.recs[i].type == type && f.recs[i].rule_id == rule)
            n++;
    return n;
}

static const gb_event_t *find(uint32_t type, uint32_t rule)
{
    for (uint32_t i = 0; i < f.nrecs; i++)
        if (f.recs[i].type == type && f.recs[i].rule_id == rule)
            return &f.recs[i];
    return NULL;
}

static const gb_event_t *find_pid(uint32_t type, int32_t pid)
{
    for (uint32_t i = 0; i < f.nrecs; i++)
        if (f.recs[i].type == type && f.recs[i].pid == pid && f.recs[i].rule_id == 12u)
            return &f.recs[i];
    return NULL;
}

static bool throttled(int32_t pid)
{
    for (uint32_t i = 0; i < f.nacts && i < MAX_ACTS; i++)
        if (f.act_level[i] == SENTRY_L2_THROTTLE && f.act_pid[i] == pid)
            return true;
    return false;
}

static bool has_detail(uint32_t type, const char *text)
{
    for (uint32_t i = 0; i < f.nrecs; i++)
        if (f.recs[i].type == type && strstr(f.recs[i].detail, text) != NULL)
            return true;
    return false;
}

static uint32_t last_hb_state(void)
{
    TEST_ASSERT_TRUE(f.nhb > 0u);
    return f.hb[f.nhb - 1u].state;
}

/* ================= UT-M9-01: health state machine ================= */

/* The state starts as BLIND with no alert; libsecpolev is
 * started once by init; every tick sends a heartbeat with a rising seq. */
/* UT-M9-01 */
static void test_start_blind_quietly(void)
{
    TEST_ASSERT_EQUAL_UINT32(1, f.starts);
    TEST_ASSERT_EQUAL_UINT32(GB_MON_BLIND, S.state);
    sentry_tick(&S, 1 * SEC);
    sentry_tick(&S, 1 * SEC + P / 2u);
    TEST_ASSERT_EQUAL_UINT32(0, f.nrecs);
    TEST_ASSERT_EQUAL_UINT32(0, f.lockdowns);
    TEST_ASSERT_EQUAL_UINT32(2, f.nhb);
    TEST_ASSERT_EQUAL_UINT64(1, f.hb[0].seq);
    TEST_ASSERT_EQUAL_UINT64(2, f.hb[1].seq);
    TEST_ASSERT_EQUAL_UINT32(GB_MON_BLIND, f.hb[1].state);
}

/* 10 good periods make it HEALTHY, 9 do not; the heartbeat then
 * says HEALTHY. */
/* UT-M9-01 */
static void test_recovery_needs_ten(void)
{
    uint64_t t = 1 * SEC;
    for (uint32_t i = 0; i < SENTRY_RECOVER_TICKS - 1u; i++, t += P)
        good(t);
    TEST_ASSERT_EQUAL_UINT32(GB_MON_BLIND, S.state);
    good(t);
    TEST_ASSERT_EQUAL_UINT32(GB_MON_HEALTHY, S.state);
    TEST_ASSERT_EQUAL_UINT32(1, count(EV_MONITOR_RECOVERED, 0));
    TEST_ASSERT_EQUAL_UINT32(GB_MON_HEALTHY, last_hb_state());
    TEST_ASSERT_EQUAL_UINT32(0, f.lockdowns);
}

/* UT-M9-01: a burst of canary events counts as one period. */
static void test_burst_counts_once(void)
{
    for (uint32_t i = 0; i < 40; i++)
        canary(1 * SEC + i * MS);
    sentry_tick(&S, 1 * SEC + P);
    TEST_ASSERT_EQUAL_UINT32(GB_MON_BLIND, S.state);
    TEST_ASSERT_EQUAL_UINT32(1, S.good_run);
}

/* UT-M9-01: a missed period during recovery starts the count again. */
static void test_recovery_needs_consecutive(void)
{
    uint64_t t = 1 * SEC;
    for (uint32_t i = 0; i < 6; i++, t += P)
        good(t);
    t += 2u * P; /* two periods with no canary */
    sentry_tick(&S, t);
    TEST_ASSERT_EQUAL_UINT32(0, S.good_run);
    for (uint32_t i = 0; i < 5; i++, t += P)
        good(t);
    TEST_ASSERT_EQUAL_UINT32(GB_MON_BLIND, S.state);
}

/* HEALTHY, one missed period: SUSPECT, libsecpolev flushed,
 * MEDIUM, no lockdown; the next canary event: HEALTHY with no record. */
/* UT-M9-01 */
static void test_one_miss_suspect(void)
{
    uint64_t t = to_healthy(1 * SEC);
    const uint32_t before = f.nrecs;
    t += 2u * P; /* the last canary is 2 P + P/10 old: one period missed */
    sentry_tick(&S, t);
    TEST_ASSERT_EQUAL_UINT32(GB_MON_SUSPECT, S.state);
    TEST_ASSERT_EQUAL_UINT32(1, f.flushes);
    const gb_event_t *e = find(EV_MONITOR_SUSPECT, 13);
    TEST_ASSERT_NOT_NULL(e);
    TEST_ASSERT_EQUAL_UINT32(SEV_MEDIUM, e->sev);
    TEST_ASSERT_EQUAL_UINT32(0, f.lockdowns);
    TEST_ASSERT_EQUAL_UINT32(GB_MON_SUSPECT, last_hb_state());
    canary(t + 1u);
    TEST_ASSERT_EQUAL_UINT32(GB_MON_HEALTHY, S.state);
    TEST_ASSERT_EQUAL_UINT32(before + 1u, f.nrecs);
}

/* SUSPECT, a second consecutive miss: BLIND, CRITICAL, lockdown,
 * and the heartbeat says BLIND. */
/* UT-M9-01 */
static void test_two_misses_blind(void)
{
    uint64_t t = to_healthy(1 * SEC);
    t += 2u * P;
    sentry_tick(&S, t);
    TEST_ASSERT_EQUAL_UINT32(GB_MON_SUSPECT, S.state);
    t += P;
    sentry_tick(&S, t);
    TEST_ASSERT_EQUAL_UINT32(GB_MON_BLIND, S.state);
    const gb_event_t *e = find(EV_CANARY_MISS, 13);
    TEST_ASSERT_NOT_NULL(e);
    TEST_ASSERT_EQUAL_UINT32(SEV_CRITICAL, e->sev);
    TEST_ASSERT_EQUAL_UINT32(1, f.lockdowns);
    TEST_ASSERT_EQUAL_UINT32(13, f.lock_reason[0]);
    TEST_ASSERT_EQUAL_UINT32(GB_MON_BLIND, last_hb_state());
    /* still blind: no second alert */
    sentry_tick(&S, t + P);
    TEST_ASSERT_EQUAL_UINT32(1, count(EV_CANARY_MISS, 13));
}

/* UT-M9-01: a stall of two periods at once goes straight to BLIND. */
static void test_stall_straight_to_blind(void)
{
    uint64_t t = to_healthy(1 * SEC);
    sentry_tick(&S, t + 3u * P);
    TEST_ASSERT_EQUAL_UINT32(GB_MON_BLIND, S.state);
    TEST_ASSERT_EQUAL_UINT32(1, f.lockdowns);
    TEST_ASSERT_EQUAL_UINT32(0, count(EV_MONITOR_SUSPECT, 13));
}

/* Canary ticks with +/-10% jitter (UT-M7-01's bound) never make
 * a HEALTHY monitor SUSPECT. */
/* UT-M9-01 */
static void test_jitter_tolerated(void)
{
    uint64_t t = to_healthy(1 * SEC);
    uint64_t c = t;
    for (uint32_t i = 0; i < 200; i++) {
        const uint64_t jitter = (i % 3u == 0u) ? P / 10u : 0u;
        c += (i % 2u == 0u) ? P + jitter : P - jitter;
        canary(c);
        t += P;
        if (t < c)
            t = c;
        sentry_tick(&S, t);
        TEST_ASSERT_EQUAL_UINT32(GB_MON_HEALTHY, S.state);
    }
    TEST_ASSERT_EQUAL_UINT32(0, f.flushes);
}

/* The BLIND record says whether canaryd still ticks (so the
 * trace is what went silent) or not. */
/* UT-M9-01 */
static void test_blind_says_why(void)
{
    uint64_t t = to_healthy(1 * SEC);
    gb_msg_t req, rep;
    (void)gbp_init(&req, GB_MT_TICK);
    for (uint32_t i = 1; i <= 4; i++) {
        req.u.tick.seq = 1000u + i;
        TEST_ASSERT_EQUAL_UINT32(
            GB_OK, sentry_handle(&S, GB_SUB_SENTRY_CANARY_TICK, &req, &rep, t + i * P));
        sentry_tick(&S, t + i * P);
    }
    const gb_event_t *e = find(EV_CANARY_MISS, 13);
    TEST_ASSERT_NOT_NULL(e);
    TEST_ASSERT_NOT_NULL(strstr(e->detail, "the trace is silent"));

    start();
    t = to_healthy(1 * SEC);
    sentry_tick(&S, t + 4u * P);
    e = find(EV_CANARY_MISS, 13);
    TEST_ASSERT_NOT_NULL(e);
    TEST_ASSERT_NOT_NULL(strstr(e->detail, "canaryd is silent"));
}

/* A drop from HEALTHY: GAP (heartbeat GAP); recovery needs 10
 * good periods and no new drop. */
/* UT-M9-01 */
static void test_gap_and_recovery(void)
{
    uint64_t t = to_healthy(1 * SEC);
    drops(t + 1u, 0);
    drops(t + 2u, 7);
    TEST_ASSERT_EQUAL_UINT32(GB_MON_GAP, S.state);
    TEST_ASSERT_EQUAL_UINT32(1, f.lockdowns);
    t += P;
    for (uint32_t i = 0; i < 6; i++, t += P)
        good(t);
    drops(t, 9); /* a new drop: count again */
    TEST_ASSERT_EQUAL_UINT32(0, S.good_run);
    for (uint32_t i = 0; i < 9; i++) {
        t += P;
        good(t);
    }
    TEST_ASSERT_EQUAL_UINT32(GB_MON_GAP, S.state);
    TEST_ASSERT_EQUAL_UINT32(GB_MON_GAP, last_hb_state());
    TEST_ASSERT_EQUAL_UINT64(9, f.hb[f.nhb - 1u].drops_total);
    t += P;
    good(t);
    TEST_ASSERT_EQUAL_UINT32(GB_MON_HEALTHY, S.state);
}

/* UT-M9-01: a drop moves SUSPECT and BLIND to GAP too ("any" in tab 4). */
static void test_gap_from_any_state(void)
{
    uint64_t t = to_healthy(1 * SEC);
    t += 2u * P;
    sentry_tick(&S, t);
    TEST_ASSERT_EQUAL_UINT32(GB_MON_SUSPECT, S.state);
    drops(t + 1u, 1);
    TEST_ASSERT_EQUAL_UINT32(GB_MON_GAP, S.state);
    start();
    drops(1 * SEC, 1); /* from the BLIND start */
    TEST_ASSERT_EQUAL_UINT32(GB_MON_GAP, S.state);
}

/* Monitoring ended (or EBUSY): BLIND, R14 CRITICAL, lockdown, one
 * alert per outage, secpolev_init retried every tick; canary events are
 * ignored while it is down; back up, a new session's drop counter starts
 * at 0 and does not fire R12. */
/* UT-M9-01 */
static void test_monitor_down_and_back(void)
{
    uint64_t t = to_healthy(1 * SEC);
    drops(t, 5);
    f.start_fail = true;
    input(SENTRY_IN_MONITOR_DOWN, t + 1u, 0, "", "SECPOLEV_EVENT_END");
    TEST_ASSERT_EQUAL_UINT32(GB_MON_BLIND, S.state);
    const gb_event_t *e = find(EV_TRACE_BUSY, 14);
    TEST_ASSERT_NOT_NULL(e);
    TEST_ASSERT_EQUAL_UINT32(SEV_CRITICAL, e->sev);
    TEST_ASSERT_NOT_NULL(strstr(e->detail, "SECPOLEV_EVENT_END"));
    const uint32_t locks = f.lockdowns;
    const uint32_t starts = f.starts;
    for (uint32_t i = 1; i <= 3; i++) {
        canary(t + i * P - 1u);
        sentry_tick(&S, t + i * P);
    }
    TEST_ASSERT_EQUAL_UINT32(starts + 3u, f.starts);
    TEST_ASSERT_EQUAL_UINT32(1, count(EV_TRACE_BUSY, 14));
    TEST_ASSERT_EQUAL_UINT32(locks, f.lockdowns);
    TEST_ASSERT_EQUAL_UINT32(0, S.good_run);
    input(SENTRY_IN_MONITOR_DOWN, t + 4u * P, 0, "", "again"); /* same outage */
    TEST_ASSERT_EQUAL_UINT32(1, count(EV_TRACE_BUSY, 14));

    f.start_fail = false;
    t += 5u * P;
    sentry_tick(&S, t);
    TEST_ASSERT_TRUE(S.monitor_up);
    bool again = false;
    for (uint32_t i = 0; i < f.nrecs; i++)
        if (f.recs[i].type == EV_RESPONSE && strstr(f.recs[i].detail, "running again") != NULL)
            again = true;
    TEST_ASSERT_TRUE(again);
    drops(t + 1u, 0);
    TEST_ASSERT_EQUAL_UINT32(1, count(EV_DROP_GAP, 12)); /* only the first */
    t = to_healthy(t + P);
    /* a second outage alerts again */
    input(SENTRY_IN_MONITOR_DOWN, t + 1u, 0, "", "EBUSY");
    TEST_ASSERT_EQUAL_UINT32(2, count(EV_TRACE_BUSY, 14));
}

/* Libsecpolev not running at start (the trace is taken at boot):
 * R14 on the first tick, then retried. */
/* UT-M9-01 */
static void test_monitor_down_at_start(void)
{
    memset(&f, 0, sizeof f);
    f.start_fail = true;
    const sentry_env_t env = env_for();
    TEST_ASSERT_EQUAL_UINT32(GB_OK, sentry_init(&S, &env));
    TEST_ASSERT_FALSE(S.monitor_up);
    sentry_tick(&S, 1 * SEC);
    TEST_ASSERT_EQUAL_UINT32(1, count(EV_TRACE_BUSY, 14));
    TEST_ASSERT_EQUAL_UINT32(1, f.lockdowns);
    TEST_ASSERT_EQUAL_UINT32(2, f.starts);
    f.start_fail = false;
    sentry_tick(&S, 1 * SEC + P);
    TEST_ASSERT_TRUE(S.monitor_up);
}

/* No canary event at all after a start: R13 once, after 2 P +
 * grace. */
/* UT-M9-01 */
static void test_canary_never_comes(void)
{
    sentry_tick(&S, 1 * SEC);
    sentry_tick(&S, 1 * SEC + 2u * P);
    TEST_ASSERT_EQUAL_UINT32(0, count(EV_CANARY_MISS, 13));
    sentry_tick(&S, 1 * SEC + 3u * P);
    TEST_ASSERT_EQUAL_UINT32(1, count(EV_CANARY_MISS, 13));
    TEST_ASSERT_EQUAL_UINT32(1, f.lockdowns);
    sentry_tick(&S, 1 * SEC + 9u * P);
    TEST_ASSERT_EQUAL_UINT32(1, count(EV_CANARY_MISS, 13));
}

/* A heartbeat vaultd does not take is logged once (HIGH), and
 * once more when it is taken again. */
/* UT-M9-01 */
static void test_heartbeat_failure_logged_once(void)
{
    f.hb_fail = true;
    for (uint32_t i = 0; i < 5; i++)
        sentry_tick(&S, 1 * SEC + i * MS);
    f.hb_fail = false;
    sentry_tick(&S, 2 * SEC);
    uint32_t high = 0, info = 0;
    for (uint32_t i = 0; i < f.nrecs; i++)
        if (f.recs[i].type == EV_RESPONSE && strstr(f.recs[i].detail, "VAULT_HEARTBEAT") != NULL) {
            if (f.recs[i].sev == SEV_HIGH)
                high++;
            else
                info++;
        }
    TEST_ASSERT_EQUAL_UINT32(1, high);
    TEST_ASSERT_EQUAL_UINT32(1, info);
}

/* SENTRY_STATUS reports the state, drops, last tick seq, alerts
 * and whether sentryd asked for LOCKDOWN; the reply encodes. */
/* UT-M9-01 */
static void test_status(void)
{
    gb_msg_t req, rep;
    (void)gbp_init(&req, GB_MT_EMPTY_REQ);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, sentry_handle(&S, GB_SUB_SENTRY_STATUS, &req, &rep, SEC));
    TEST_ASSERT_EQUAL_UINT32(GB_MT_SENTRY_STATUS, rep.u.h.type);
    TEST_ASSERT_EQUAL_UINT32(GB_MON_BLIND, rep.u.sentry_status.state);
    TEST_ASSERT_EQUAL_UINT32(0, rep.u.sentry_status.lockdown);

    uint64_t t = to_healthy(1 * SEC);
    gb_msg_t tick;
    (void)gbp_init(&tick, GB_MT_TICK);
    tick.u.tick.seq = 77;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, sentry_handle(&S, GB_SUB_SENTRY_CANARY_TICK, &tick, &rep, t));
    drops(t + 1u, 3);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, sentry_handle(&S, GB_SUB_SENTRY_STATUS, &req, &rep, t + 2u));
    const gb_sentry_status_t *st = &rep.u.sentry_status;
    TEST_ASSERT_EQUAL_UINT32(GB_MON_GAP, st->state);
    TEST_ASSERT_EQUAL_UINT64(3, st->drops_total);
    TEST_ASSERT_EQUAL_UINT64(77, st->canary_last_seq);
    TEST_ASSERT_TRUE(st->alerts_open >= 1u);
    TEST_ASSERT_EQUAL_UINT32(1, st->lockdown);
    uint8_t wire[GB_WIRE_MAX];
    size_t n = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbp_encode(&rep, wire, sizeof wire, &n));
}

/* UT-M9-01: a tick's seq must rise; a replayed or older one is refused. */
static void test_tick_seq_rises(void)
{
    gb_msg_t req, rep;
    (void)gbp_init(&req, GB_MT_TICK);
    req.u.tick.seq = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL,
                             sentry_handle(&S, GB_SUB_SENTRY_CANARY_TICK, &req, &rep, SEC));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, rep.u.status_rep.st);
    req.u.tick.seq = 10;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, sentry_handle(&S, GB_SUB_SENTRY_CANARY_TICK, &req, &rep, SEC));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, rep.u.status_rep.st);
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL,
                             sentry_handle(&S, GB_SUB_SENTRY_CANARY_TICK, &req, &rep, SEC));
    req.u.tick.seq = 9;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL,
                             sentry_handle(&S, GB_SUB_SENTRY_CANARY_TICK, &req, &rep, SEC));
    TEST_ASSERT_EQUAL_UINT64(10, S.tick_seq);
    TEST_ASSERT_EQUAL_UINT32(3, S.bad_inputs);
    S.bad_inputs = 0;
}

/* SENTRY_REPORT goes through the rules, under the reporter's
 * source; wrong commands and message types are refused with a reply. */
/* UT-M9-01 */
static void test_handle_report_and_refusals(void)
{
    gb_msg_t req, rep;
    (void)gbp_init(&req, GB_MT_EVENT);
    req.u.event.type = EV_LOGIN_FAIL;
    req.u.event.sev = SEV_MEDIUM;
    req.u.event.source = GB_SRC_KEYD;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, sentry_handle(&S, GB_SUB_SENTRY_REPORT, &req, &rep, SEC));
    TEST_ASSERT_EQUAL_UINT32(GB_MT_STATUS_REP, rep.u.h.type);
    TEST_ASSERT_EQUAL_UINT32(1, f.nrecs);
    TEST_ASSERT_EQUAL_UINT32(GB_SRC_KEYD, f.recs[0].source);

    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, sentry_handle(&S, GB_SUB_SENTRY_STATUS, &req, &rep, SEC));
    TEST_ASSERT_EQUAL_UINT32(1, S.bad_inputs); /* wrong message type for the command: counted */
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, rep.u.status_rep.st);
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, sentry_handle(&S, GB_SUB_VAULT_LOCK, &req, &rep, SEC));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, sentry_handle(&S, GB_SUB_SENTRY_REPORT, NULL, &rep, SEC));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, sentry_handle(&S, GB_SUB_SENTRY_REPORT, &req, NULL, SEC));
    req.u.event.sev = 99; /* fails the shape check */
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, sentry_handle(&S, GB_SUB_SENTRY_REPORT, &req, &rep, SEC));
    TEST_ASSERT_EQUAL_UINT32(1, f.nrecs);
    TEST_ASSERT_EQUAL_UINT32(2, S.bad_inputs);
    S.bad_inputs = 0;
}

/* A canary input must come from canaryd_t; a monitor-down input
 * needs a reason. */
/* UT-M9-01 */
static void test_health_inputs_checked(void)
{
    sentry_in_t in;
    memset(&in, 0, sizeof in);
    in.kind = SENTRY_IN_CANARY;
    in.time_ns = SEC;
    (void)snprintf(in.sec_type, sizeof in.sec_type, "navapp_t");
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, sentry_input(&S, &in));
    memset(&in, 0, sizeof in);
    in.kind = SENTRY_IN_MONITOR_DOWN;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, sentry_input(&S, &in));
    TEST_ASSERT_EQUAL_UINT32(2, S.bad_inputs);
    S.bad_inputs = 0;
}

/* ================= UT-M9-02: gap reconstruction ================= */

/* `per_proc[i]` ability uses for pid base+i of `type` within second `sec`. */
static void load(uint64_t sec, const char *type, int32_t base, const uint32_t *per_proc,
                 uint32_t nprocs)
{
    for (uint32_t i = 0; i < nprocs; i++)
        for (uint32_t k = 0; k < per_proc[i]; k++) {
            sentry_in_t in;
            memset(&in, 0, sizeof in);
            in.kind = SENTRY_IN_ABILITY;
            in.time_ns = sec * SEC + (uint64_t)k * MS / 4u + i;
            in.pid = base + (int32_t)i;
            (void)snprintf(in.sec_type, sizeof in.sec_type, "%s", type);
            (void)snprintf(in.what, sizeof in.what, "public_channel");
            TEST_ASSERT_EQUAL_UINT32(GB_OK, sentry_input(&S, &in));
        }
}

/* Every process started or ended inside the gap is listed (HIGH,
 * R12), none from before it; the flooder's type is ranked first and its
 * busiest process throttled. */
/* UT-M9-02 */
static void test_gap_lists_spawns_and_flooder(void)
{
    const uint32_t flood[2] = {60, 150};
    const uint32_t quiet[1] = {20};
    for (uint64_t sec = 7; sec <= 9; sec++) {
        load(sec, SENTRY_TYPE_UNTRUSTED, 800, flood, 2);
        load(sec, "navapp_t", 900, quiet, 1);
    }
    input(SENTRY_IN_PROC_CREATE, 9 * SEC + 500 * MS, 500, "navapp_t", ""); /* before the gap */
    drops(9 * SEC + 900 * MS, 0); /* the gap starts here; the window is seconds 7 and 8 */
    load(10, SENTRY_TYPE_UNTRUSTED, 800, flood, 2);
    input(SENTRY_IN_PROC_CREATE, 10 * SEC + 300 * MS, 666, SENTRY_TYPE_UNTRUSTED, "");
    input(SENTRY_IN_PROC_DEATH, 10 * SEC + 400 * MS, 501, "navapp_t", "");
    drops(10 * SEC + 800 * MS, 40);

    TEST_ASSERT_EQUAL_UINT32(GB_MON_GAP, S.state);
    const gb_event_t *spawn = find_pid(EV_PROC_CREATE, 666);
    TEST_ASSERT_NOT_NULL(spawn);
    TEST_ASSERT_EQUAL_UINT32(SEV_HIGH, spawn->sev);
    TEST_ASSERT_NOT_NULL(find_pid(EV_PROC_DEATH, 501));
    TEST_ASSERT_NULL(find_pid(EV_PROC_CREATE, 500));
    const gb_event_t *fl = find(EV_FLOOD, 12);
    TEST_ASSERT_NOT_NULL(fl);
    TEST_ASSERT_EQUAL_STRING(SENTRY_TYPE_UNTRUSTED, fl->sec_type);
    TEST_ASSERT_EQUAL_INT32(801, fl->pid);
    TEST_ASSERT_TRUE(throttled(801));
    TEST_ASSERT_TRUE(throttled(800)); /* both flooding children */
    uint32_t stops = 0;               /* R11 stopped 801 at 9 s: R12 does not again */
    for (uint32_t i = 0; i < f.nacts && i < MAX_ACTS; i++)
        if (f.act_level[i] == SENTRY_L2_THROTTLE && f.act_pid[i] == 801)
            stops++;
    TEST_ASSERT_EQUAL_UINT32(1, stops);
    TEST_ASSERT_FALSE(throttled(666)); /* the spawn sent nothing */
    TEST_ASSERT_FALSE(throttled(900)); /* navapp_t was quiet */
    bool summary = false;
    for (uint32_t i = 0; i < f.nrecs; i++)
        if (f.recs[i].type == EV_RESPONSE && f.recs[i].rule_id == 12u &&
            strstr(f.recs[i].detail, "drop gap: 2 processes") != NULL)
            summary = true;
    TEST_ASSERT_TRUE(summary);
}

/* Nobody above F before the gap: no flooder named, nothing
 * throttled (a busy app is not a flooder). */
/* UT-M9-02 */
static void test_gap_without_flooder(void)
{
    const uint32_t busy[1] = {95}; /* 190 in the window (seconds 2 and 3): not above 2 F */
    load(2, SENTRY_TYPE_UNTRUSTED, 800, busy, 1);
    load(3, SENTRY_TYPE_UNTRUSTED, 800, busy, 1);
    drops(4 * SEC + 950 * MS, 0);
    drops(5 * SEC + 500 * MS, 2);
    TEST_ASSERT_NULL(find(EV_FLOOD, 12));
    TEST_ASSERT_EQUAL_UINT32(0, f.nacts);
}

/* UT-M9-02: a flooder that is not an app is named but not throttled. */
static void test_gap_flooder_not_an_app(void)
{
    const uint32_t flood[1] = {300};
    load(3, "io_sock_t", 70, flood, 1);
    load(4, "io_sock_t", 70, flood, 1);
    drops(4 * SEC + 950 * MS, 0);
    drops(5 * SEC, 2);
    TEST_ASSERT_NOT_NULL(find(EV_FLOOD, 12));
    TEST_ASSERT_EQUAL_UINT32(0, f.nacts);
}

/* The first snapshot after the gap is compared with the one
 * before it; what appeared or went away is listed, without repeating what
 * the procmgr pulses already listed; it happens once per gap. */
/* UT-M9-02 */
static void test_gap_snapshot_diff(void)
{
    static sentry_snap_ent_t before[3], after[3];
    memset(before, 0, sizeof before);
    memset(after, 0, sizeof after);
    before[0].pid = 1;
    (void)snprintf(before[0].sec_type, GB_MAX_NAME, "ui_t");
    before[1].pid = 2;
    (void)snprintf(before[1].sec_type, GB_MAX_NAME, "navapp_t");
    after[0] = before[0];
    after[1].pid = 3; /* appeared, no pulse seen */
    (void)snprintf(after[1].sec_type, GB_MAX_NAME, SENTRY_TYPE_UNTRUSTED);
    after[2].pid = 4; /* appeared, pulse seen in the gap */
    (void)snprintf(after[2].sec_type, GB_MAX_NAME, SENTRY_TYPE_UNTRUSTED);

    TEST_ASSERT_EQUAL_UINT32(GB_OK, sentry_snapshot(&S, before, 2, 1 * SEC));
    drops(2 * SEC, 0);
    input(SENTRY_IN_PROC_CREATE, 2 * SEC + 100 * MS, 4, SENTRY_TYPE_UNTRUSTED, "");
    drops(2 * SEC + 200 * MS, 5);
    TEST_ASSERT_EQUAL_UINT32(1, count(EV_PROC_CREATE, 12));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, sentry_snapshot(&S, after, 3, 3 * SEC));
    TEST_ASSERT_NOT_NULL(find_pid(EV_PROC_CREATE, 3));
    TEST_ASSERT_NOT_NULL(find_pid(EV_PROC_DEATH, 2));
    TEST_ASSERT_EQUAL_UINT32(2, count(EV_PROC_CREATE, 12)); /* pid 4 not twice */
    const uint32_t n = f.nrecs;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, sentry_snapshot(&S, before, 2, 4 * SEC));
    TEST_ASSERT_EQUAL_UINT32(n, f.nrecs); /* no gap pending: no diff */
}

/* UT-M9-02: snapshots without a gap list nothing. */
static void test_snapshot_no_gap(void)
{
    static sentry_snap_ent_t a[1], b[1];
    memset(a, 0, sizeof a);
    memset(b, 0, sizeof b);
    a[0].pid = 1;
    b[0].pid = 2;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, sentry_snapshot(&S, a, 1, 1 * SEC));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, sentry_snapshot(&S, b, 1, 2 * SEC));
    TEST_ASSERT_EQUAL_UINT32(0, f.nrecs);
}

/* At most 64 processes are listed per gap; the rest are counted
 * in one HIGH record. */
/* UT-M9-02 */
static void test_gap_list_bounded(void)
{
    drops(1 * SEC, 0);
    for (uint32_t i = 0; i < 70u; i++)
        input(SENTRY_IN_PROC_CREATE, 1 * SEC + 1u + i, 1000 + (int32_t)i, "ui_t", "");
    drops(2 * SEC, 1);
    TEST_ASSERT_EQUAL_UINT32(SENTRY_GAP_LIST, count(EV_PROC_CREATE, 12));
    const gb_event_t *more = find(EV_REPORT_DROPPED, 12);
    TEST_ASSERT_NOT_NULL(more);
    TEST_ASSERT_NOT_NULL(strstr(more->detail, "6 more"));
}

/* UT-M9-02: the process log keeps the last 256 events, oldest first out. */
static void test_proc_log_wraps(void)
{
    for (uint32_t i = 0; i < 300u; i++)
        input(SENTRY_IN_PROC_CREATE, 1 * SEC + i * MS, 2000 + (int32_t)i, "ui_t", "");
    drops(2 * SEC, 1);                                    /* first reading: the gap runs from 0 */
    TEST_ASSERT_NULL(find_pid(EV_PROC_CREATE, 2043));     /* pushed out of the log */
    TEST_ASSERT_NOT_NULL(find_pid(EV_PROC_CREATE, 2044)); /* the oldest kept */
    TEST_ASSERT_EQUAL_UINT32(SENTRY_PROC_LOG, S.plog_n);
    TEST_ASSERT_TRUE(has_detail(EV_REPORT_DROPPED, "the list is incomplete"));
}

/* UT-M9-02: bad snapshots are refused. */
static void test_snapshot_refusals(void)
{
    static sentry_snap_ent_t s1[1];
    memset(s1, 0, sizeof s1);
    s1[0].pid = -1;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, sentry_snapshot(&S, s1, 1, SEC));
    s1[0].pid = 1;
    memset(s1[0].sec_type, 'x', sizeof s1[0].sec_type);
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, sentry_snapshot(&S, s1, 1, SEC));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, sentry_snapshot(&S, NULL, 1, SEC));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, sentry_snapshot(&S, s1, SENTRY_SNAP_MAX + 1u, SEC));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, sentry_snapshot(NULL, s1, 0, SEC));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, sentry_snapshot(&S, NULL, 0, SEC));
}

/* ================= blind-review findings (CR-12) ================= */

/* Many short-lived baseline children in the gap cannot push the
 * attacker's spawn out of the list: unexpected types are listed first. */
/* UT-M9-02 */
static void test_gap_list_unexpected_first(void)
{
    drops(1 * SEC, 0);
    for (uint32_t i = 0; i < 40u; i++) {
        input(SENTRY_IN_PROC_CREATE, 1 * SEC + (uint64_t)i * 10u + 1u, 3000 + (int32_t)i, "ui_t",
              "");
        input(SENTRY_IN_PROC_DEATH, 1 * SEC + (uint64_t)i * 10u + 2u, 3000 + (int32_t)i, "ui_t",
              "");
    }
    input(SENTRY_IN_PROC_CREATE, 1 * SEC + 900u, 666, SENTRY_TYPE_UNTRUSTED, "");
    drops(1 * SEC + 100 * MS, 3);
    TEST_ASSERT_NOT_NULL(find_pid(EV_PROC_CREATE, 666));
    TEST_ASSERT_TRUE(has_detail(EV_REPORT_DROPPED, "17 more"));
}

/* The snapshot diff has its own budget: a full pulse list does not keep
 * it from naming what it finds. */
/* UT-M9-02 */
static void test_snapshot_budget_separate(void)
{
    static sentry_snap_ent_t before[1], after[2];
    memset(before, 0, sizeof before);
    memset(after, 0, sizeof after);
    before[0].pid = 1;
    after[0].pid = 1;
    after[1].pid = 777;
    (void)snprintf(after[1].sec_type, GB_MAX_NAME, SENTRY_TYPE_UNTRUSTED);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, sentry_snapshot(&S, before, 1, 1 * SEC));
    drops(1 * SEC + 1u, 0);
    for (uint32_t i = 0; i < 70u; i++)
        input(SENTRY_IN_PROC_CREATE, 1 * SEC + 2u + i, 4000 + (int32_t)i, "ui_t", "");
    drops(2 * SEC, 1);
    TEST_ASSERT_EQUAL_UINT32(SENTRY_GAP_LIST, count(EV_PROC_CREATE, 12));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, sentry_snapshot(&S, after, 2, 3 * SEC));
    TEST_ASSERT_NOT_NULL(find_pid(EV_PROC_CREATE, 777));
}

/* A pid reused by another type in the same gap is a different process:
 * both are listed. */
/* UT-M9-02 */
static void test_gap_pid_reuse_listed(void)
{
    drops(1 * SEC, 0);
    input(SENTRY_IN_PROC_CREATE, 1 * SEC + 1u, 50, "ui_t", "");
    input(SENTRY_IN_PROC_DEATH, 1 * SEC + 2u, 50, "ui_t", "");
    input(SENTRY_IN_PROC_CREATE, 1 * SEC + 3u, 50, SENTRY_TYPE_UNTRUSTED, "");
    drops(1 * SEC + 100 * MS, 1);
    uint32_t creates = 0;
    for (uint32_t i = 0; i < f.nrecs; i++)
        if (f.recs[i].type == EV_PROC_CREATE && f.recs[i].rule_id == 12u && f.recs[i].pid == 50)
            creates++;
    TEST_ASSERT_EQUAL_UINT32(2, creates);
}

/* A pulse that reaches the rules thread after the gap was listed is still
 * listed, by its own time. */
/* UT-M9-02 */
static void test_gap_late_pulse(void)
{
    drops(1 * SEC, 0);
    drops(1 * SEC + 400 * MS, 2);
    input(SENTRY_IN_PROC_CREATE, 1 * SEC + 200 * MS, 888, SENTRY_TYPE_UNTRUSTED, "");
    const gb_event_t *e = find_pid(EV_PROC_CREATE, 888);
    TEST_ASSERT_NOT_NULL(e);
    TEST_ASSERT_EQUAL_UINT64(1 * SEC + 200 * MS, e->time_ns); /* its own time */
}

/* The flooder is judged in the window before the gap: an app that was busy
 * earlier is not throttled; a flood split over children throttles them all;
 * a type at 0.9 F is not a flooder. */
/* UT-M9-02 */
static void test_flooder_window(void)
{
    const uint32_t old_burst[1] = {150};
    const uint32_t child[4] = {60, 60, 60, 60}; /* 240/s together */
    const uint32_t busy[1] = {90};
    load(2, SENTRY_TYPE_UNTRUSTED, 900, old_burst, 1);
    for (uint64_t sec = 6; sec <= 7; sec++) {
        load(sec, SENTRY_TYPE_UNTRUSTED, 800, child, 4);
        load(sec, "navapp_t", 950, busy, 1); /* 180 in the window: not above 2 F */
    }
    drops(8 * SEC + 500 * MS, 0); /* the window is seconds 6 and 7 */
    drops(9 * SEC, 4);
    for (int32_t pid = 800; pid < 804; pid++)
        TEST_ASSERT_TRUE(throttled(pid));
    TEST_ASSERT_FALSE(throttled(900));
    TEST_ASSERT_FALSE(throttled(950));
}

/* Every type above the limit is named; the app type among them is
 * throttled even when a non-app type floods harder. */
/* UT-M9-02 */
static void test_flooder_all_types(void)
{
    const uint32_t io[1] = {400};
    const uint32_t app[1] = {300};
    for (uint64_t sec = 3; sec <= 4; sec++) {
        load(sec, "io_sock_t", 70, io, 1);
        load(sec, SENTRY_TYPE_UNTRUSTED, 800, app, 1);
    }
    drops(4 * SEC + 950 * MS, 0);
    drops(5 * SEC, 9);
    TEST_ASSERT_EQUAL_UINT32(2, count(EV_FLOOD, 12));
    TEST_ASSERT_TRUE(throttled(800));
    TEST_ASSERT_FALSE(throttled(70));
}

/* A gap that goes on is one episode: one lockdown, at most one
 * EV_DROP_GAP a second, one flooder pass in 5 s. */
/* UT-M9-02 */
static void test_gap_coalesced(void)
{
    const uint32_t app[1] = {300};
    load(3, SENTRY_TYPE_UNTRUSTED, 800, app, 1);
    load(4, SENTRY_TYPE_UNTRUSTED, 800, app, 1);
    drops(4 * SEC + 950 * MS, 0);
    for (uint32_t i = 1; i <= 200u; i++)
        drops(5 * SEC + i * MS, i);
    TEST_ASSERT_EQUAL_UINT32(1, f.lockdowns);
    TEST_ASSERT_EQUAL_UINT32(1, count(EV_DROP_GAP, 12));
    TEST_ASSERT_EQUAL_UINT32(1, f.nacts);
    drops(6 * SEC + 300 * MS, 300); /* over a second later: one more record */
    TEST_ASSERT_EQUAL_UINT32(2, count(EV_DROP_GAP, 12));
    TEST_ASSERT_EQUAL_UINT32(1, f.lockdowns);
    TEST_ASSERT_EQUAL_UINT64(300, S.drops_total);
}

/* SR-08 as built: with the QNX side sleeping to sentry_next_wake(), SUSPECT
 * comes just after P + G and BLIND exactly at 2 P + G after the last
 * canary event. */
/* UT-M9-01 */
static void test_blind_deadline(void)
{
    const uint64_t t = to_healthy(1 * SEC);
    const uint64_t c = S.canary_ns;
    TEST_ASSERT_EQUAL_UINT64(t + P, sentry_next_wake(&S)); /* the next period comes first */
    sentry_tick(&S, t + P);                                /* no canary: not yet a miss */
    TEST_ASSERT_EQUAL_UINT32(GB_MON_HEALTHY, S.state);
    TEST_ASSERT_EQUAL_UINT64(c + P + G + 1u, sentry_next_wake(&S)); /* the deadline first */
    sentry_tick(&S, sentry_next_wake(&S));
    TEST_ASSERT_EQUAL_UINT32(GB_MON_SUSPECT, S.state);
    TEST_ASSERT_EQUAL_UINT64(c + 2u * P + G, sentry_next_wake(&S));
    sentry_tick(&S, c + 2u * P + G - 1u);
    TEST_ASSERT_EQUAL_UINT32(GB_MON_SUSPECT, S.state);
    sentry_tick(&S, c + 2u * P + G);
    TEST_ASSERT_EQUAL_UINT32(GB_MON_BLIND, S.state);
    /* no deadline once the alert is out: the next period */
    TEST_ASSERT_EQUAL_UINT64(c + 2u * P + G + P, sentry_next_wake(&S));
}

/* A canary event is judged by its own time: a stale one (buffered from
 * before) does not refresh the monitor; one from the future is refused; a
 * future-stamped other input cannot freeze the canary's age. */
/* UT-M9-01 */
static void test_canary_own_time(void)
{
    const uint64_t t = to_healthy(1 * SEC);
    const uint64_t c = S.canary_ns;
    canary(c - 1u); /* older than the last: ignored */
    TEST_ASSERT_EQUAL_UINT64(c, S.canary_ns);
    sentry_tick(&S, t + 2u * P);
    TEST_ASSERT_EQUAL_UINT32(GB_MON_SUSPECT, S.state);
    canary(t + 2u * P - P - G - 1u); /* own time just over P + G before now: stale */
    TEST_ASSERT_EQUAL_UINT32(GB_MON_SUSPECT, S.state);
    sentry_in_t in;
    memset(&in, 0, sizeof in);
    in.kind = SENTRY_IN_CANARY;
    in.time_ns = t + 2u * P + 3u * P; /* beyond the last tick + P */
    (void)snprintf(in.sec_type, sizeof in.sec_type, SENTRY_TYPE_CANARY);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, sentry_input(&S, &in));
    TEST_ASSERT_EQUAL_UINT32(1, S.bad_inputs);
    S.bad_inputs = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_MON_SUSPECT, S.state);

    start();
    uint64_t t2 = to_healthy(1 * SEC);
    input(SENTRY_IN_ABILITY, t2 + 4u * SEC, 500, "navapp_t", "public_channel");
    for (uint32_t i = 0; i < 4u; i++) { /* canaries on time: no false BLIND */
        t2 += P;
        good(t2);
        TEST_ASSERT_EQUAL_UINT32(GB_MON_HEALTHY, S.state);
    }
    sentry_tick(&S, t2 + 3u * P); /* and a real silence is still seen */
    TEST_ASSERT_EQUAL_UINT32(GB_MON_BLIND, S.state);
}

/* R13 is raised in any state when the canary goes silent: in GAP, and in
 * BLIND after a partial recovery. */
/* UT-M9-01 */
static void test_silence_in_gap_and_blind(void)
{
    uint64_t t = to_healthy(1 * SEC);
    drops(t + 1u, 1);
    TEST_ASSERT_EQUAL_UINT32(GB_MON_GAP, S.state);
    sentry_tick(&S, S.canary_ns + 2u * P + G);
    TEST_ASSERT_EQUAL_UINT32(GB_MON_BLIND, S.state);
    TEST_ASSERT_EQUAL_UINT32(1, count(EV_CANARY_MISS, 13));

    start();
    t = 1 * SEC;
    for (uint32_t i = 0; i < 3u; i++, t += P)
        good(t);
    sentry_tick(&S, S.canary_ns + 2u * P + G);
    TEST_ASSERT_EQUAL_UINT32(1, count(EV_CANARY_MISS, 13));
}

/* Recovery needs canary events a period apart (3/4 P with jitter) and a
 * fresh drop reading. */
/* UT-M9-01 */
static void test_recovery_spacing_and_reading(void)
{
    uint64_t t = 1 * SEC;
    for (uint32_t i = 0; i < 12u; i++, t += P / 2u) {
        canary(t);
        drops(t + 1u, 0);
    }
    TEST_ASSERT_EQUAL_UINT32(GB_MON_BLIND, S.state);
    start();
    t = 1 * SEC;
    for (uint32_t i = 0; i < SENTRY_RECOVER_TICKS; i++, t += P) {
        canary(t);
        sentry_tick(&S, t + 1u);
    }
    TEST_ASSERT_EQUAL_UINT32(GB_MON_BLIND, S.state); /* no drop reading yet */
    drops(t, 0);
    canary(t + 1u);
    TEST_ASSERT_EQUAL_UINT32(GB_MON_HEALTHY, S.state);
}

/* A monitor that keeps losing single canaries (3 SUSPECTs in 10 periods)
 * is BLIND. */
/* UT-M9-01 */
static void test_flapping_is_blind(void)
{
    uint64_t t = to_healthy(1 * SEC);
    for (uint32_t k = 0; k < 3u; k++) {
        t += 2u * P;
        sentry_tick(&S, t);
        if (k < 2u) {
            TEST_ASSERT_EQUAL_UINT32(GB_MON_SUSPECT, S.state);
            canary(t + 1u);
            drops(t + 2u, 0);
        }
    }
    TEST_ASSERT_EQUAL_UINT32(GB_MON_BLIND, S.state);
    TEST_ASSERT_TRUE(has_detail(EV_CANARY_MISS, "3 single canary misses"));
    TEST_ASSERT_EQUAL_UINT32(1, f.lockdowns);
}

/* A drop reading while libsecpolev is down is a fault: ignored and
 * counted, the state stays BLIND. */
/* UT-M9-01 */
static void test_drops_while_down(void)
{
    input(SENTRY_IN_MONITOR_DOWN, 1 * SEC, 0, "", "EBUSY");
    drops(1 * SEC + 1u, 5);
    TEST_ASSERT_EQUAL_UINT32(GB_MON_BLIND, S.state);
    TEST_ASSERT_EQUAL_UINT64(0, S.drops_total);
    TEST_ASSERT_EQUAL_UINT32(1, S.bad_inputs);
    S.bad_inputs = 0;
}

/* A tick stamped after the tick clock still counts as canaryd ticking. */
/* UT-M9-01 */
static void test_ticking_ahead_of_clock(void)
{
    const uint64_t t = to_healthy(1 * SEC);
    gb_msg_t req, rep;
    memset(&req, 0, sizeof req);
    req.u.tick.h.version = GB_PROTO_VERSION;
    req.u.tick.h.type = GB_MT_TICK;
    req.u.tick.seq = 5;
    TEST_ASSERT_EQUAL_UINT32(GB_OK,
                             sentry_handle(&S, GB_SUB_SENTRY_CANARY_TICK, &req, &rep, t + 10u * P));
    sentry_tick(&S, t + 3u * P);
    TEST_ASSERT_TRUE(has_detail(EV_CANARY_MISS, "the trace is silent"));
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_start_blind_quietly);
    RUN_TEST(test_recovery_needs_ten);
    RUN_TEST(test_burst_counts_once);
    RUN_TEST(test_recovery_needs_consecutive);
    RUN_TEST(test_one_miss_suspect);
    RUN_TEST(test_two_misses_blind);
    RUN_TEST(test_stall_straight_to_blind);
    RUN_TEST(test_jitter_tolerated);
    RUN_TEST(test_blind_says_why);
    RUN_TEST(test_gap_and_recovery);
    RUN_TEST(test_gap_from_any_state);
    RUN_TEST(test_monitor_down_and_back);
    RUN_TEST(test_monitor_down_at_start);
    RUN_TEST(test_canary_never_comes);
    RUN_TEST(test_heartbeat_failure_logged_once);
    RUN_TEST(test_status);
    RUN_TEST(test_tick_seq_rises);
    RUN_TEST(test_handle_report_and_refusals);
    RUN_TEST(test_health_inputs_checked);
    RUN_TEST(test_gap_lists_spawns_and_flooder);
    RUN_TEST(test_gap_without_flooder);
    RUN_TEST(test_gap_flooder_not_an_app);
    RUN_TEST(test_gap_snapshot_diff);
    RUN_TEST(test_snapshot_no_gap);
    RUN_TEST(test_gap_list_bounded);
    RUN_TEST(test_proc_log_wraps);
    RUN_TEST(test_snapshot_refusals);
    RUN_TEST(test_gap_list_unexpected_first);
    RUN_TEST(test_snapshot_budget_separate);
    RUN_TEST(test_gap_pid_reuse_listed);
    RUN_TEST(test_gap_late_pulse);
    RUN_TEST(test_flooder_window);
    RUN_TEST(test_flooder_all_types);
    RUN_TEST(test_gap_coalesced);
    RUN_TEST(test_blind_deadline);
    RUN_TEST(test_canary_own_time);
    RUN_TEST(test_silence_in_gap_and_blind);
    RUN_TEST(test_recovery_spacing_and_reading);
    RUN_TEST(test_flapping_is_blind);
    RUN_TEST(test_drops_while_down);
    RUN_TEST(test_ticking_ahead_of_clock);
    return UNITY_END();
}
