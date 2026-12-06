/*
 * test_canaryd.c - canaryd tick schedule (M7), alone and driving sentryd.
 * Tab 7: UT-M7-01 (tick schedule under simulated jitter: one tick per
 * period +/- 10%).
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <stdio.h>
#include <string.h>

#include "canaryd.h"
#include "gbproto.h"
#include "gbrm.h"
#include "sentryd.h"
#include "unity.h"

#define MS 1000000ull
#define P  GB_PERIOD_NS

static canary_t C;
static const uint64_t T0 = 1000 * MS;

void setUp(void)
{
    TEST_ASSERT_EQUAL_UINT32(GB_OK, canary_init(&C, P, false, T0));
}

void tearDown(void) {}

/* Deterministic lateness in [0, max). */
static uint64_t lcg = 12345u;
static uint64_t late(uint64_t max)
{
    lcg = lcg * 6364136223846793005ull + 1442695040888963407ull;
    return (lcg >> 33) % max;
}

/* The first tick is due at once. */
/* UT-M7-01 */
static void test_first_tick_at_once(void)
{
    canary_act_t a;
    TEST_ASSERT_EQUAL_UINT64(T0, canary_deadline(&C));
    TEST_ASSERT_EQUAL_UINT32(CANARY_TICK, canary_due(&C, T0, &a));
    TEST_ASSERT_EQUAL_UINT64(T0, a.tick.seq);
    TEST_ASSERT_EQUAL_UINT64(T0 + P, canary_deadline(&C));
}

/* Waking up to 10% late gives one tick per period, P +/- 10% apart by
 * their seq, each at or after its deadline, the deadlines on the grid. */
/* UT-M7-01 */
static void test_jitter_one_tick_per_period(void)
{
    canary_act_t a;
    uint64_t prev_seq = 0;
    for (uint32_t i = 0; i < 2000; i++) {
        const uint64_t deadline = canary_deadline(&C);
        TEST_ASSERT_EQUAL_UINT64(0, (deadline - T0) % P);
        TEST_ASSERT_EQUAL_UINT32(CANARY_TICK, canary_due(&C, deadline + late(P / 10u), &a));
        TEST_ASSERT_TRUE(a.tick.seq >= deadline);
        TEST_ASSERT_EQUAL_UINT64(a.tick.seq, C.last_seq);
        if (i > 0u) {
            TEST_ASSERT_TRUE(a.tick.seq > prev_seq);
            const uint64_t gap = a.tick.seq - prev_seq;
            TEST_ASSERT_TRUE(gap >= P - P / 10u && gap <= P + P / 10u);
        }
        prev_seq = a.tick.seq;
    }
    TEST_ASSERT_EQUAL_UINT64(2000, C.ticks);
    TEST_ASSERT_EQUAL_UINT64(0, C.skipped);
}

/* Waking up to 0.9 P late: ticks are never closer than P/2, never early,
 * and every slot is either ticked or counted as skipped. */
/* UT-M7-01 */
static void test_large_lateness(void)
{
    canary_act_t a;
    uint64_t prev = 0;
    for (uint32_t i = 0; i < 2000; i++) {
        const uint64_t deadline = canary_deadline(&C);
        const uint64_t wake = deadline + late(P - P / 10u);
        TEST_ASSERT_EQUAL_UINT32(CANARY_TICK, canary_due(&C, wake, &a));
        if (i > 0u)
            TEST_ASSERT_TRUE(a.tick.seq - prev >= P / 2u);
        prev = a.tick.seq;
    }
    TEST_ASSERT_EQUAL_UINT64((canary_deadline(&C) - T0) / P, C.ticks + C.skipped);
}

/* An early wake is not a tick. */
/* UT-M7-01 */
static void test_early_wake(void)
{
    canary_act_t a;
    TEST_ASSERT_EQUAL_UINT32(CANARY_TICK, canary_due(&C, T0, &a));
    TEST_ASSERT_EQUAL_UINT32(CANARY_WAIT, canary_due(&C, canary_deadline(&C) - 1u, &a));
    TEST_ASSERT_EQUAL_UINT64(1, C.ticks);
    TEST_ASSERT_EQUAL_UINT32(CANARY_TICK, canary_due(&C, canary_deadline(&C), &a));
}

/* A stall gives one tick, not a burst; passed slots are counted (also a
 * slot less than P/2 away), and the next deadline is back on the grid. */
/* UT-M7-01 */
static void test_stall_no_burst(void)
{
    canary_act_t a;
    TEST_ASSERT_EQUAL_UINT32(CANARY_TICK, canary_due(&C, T0, &a));
    const uint64_t d0 = canary_deadline(&C);
    TEST_ASSERT_EQUAL_UINT32(CANARY_TICK, canary_due(&C, d0 + 3u * P + 7u, &a));
    TEST_ASSERT_EQUAL_UINT64(3, C.skipped);
    TEST_ASSERT_EQUAL_UINT64(d0 + 4u * P, canary_deadline(&C));
    TEST_ASSERT_EQUAL_UINT32(CANARY_WAIT, canary_due(&C, d0 + 3u * P + 8u, &a));
    const uint64_t d1 = canary_deadline(&C);
    TEST_ASSERT_EQUAL_UINT32(CANARY_TICK, canary_due(&C, d1 + P - P / 10u, &a));
    TEST_ASSERT_EQUAL_UINT64(4, C.skipped); /* the slot 0.1 P away was skipped too */
    TEST_ASSERT_EQUAL_UINT64(d1 + 2u * P, canary_deadline(&C));
    TEST_ASSERT_EQUAL_UINT64(3, C.ticks);
}

/* A wake more than an hour of periods late stops the canary for good, so
 * no seq far ahead of the clock is ever sent. */
/* UT-M7-01 */
static void test_far_late_wake_stops(void)
{
    canary_act_t a;
    const uint64_t d = canary_deadline(&C);
    TEST_ASSERT_EQUAL_UINT32(CANARY_STOP,
                             canary_due(&C, d + (uint64_t)(CANARY_MAX_BEHIND + 1u) * P, &a));
    TEST_ASSERT_EQUAL_UINT64(UINT64_MAX, canary_deadline(&C));
    TEST_ASSERT_EQUAL_UINT32(CANARY_STOP, canary_due(&C, d, &a));
    TEST_ASSERT_EQUAL_UINT64(0, C.ticks);

    TEST_ASSERT_EQUAL_UINT32(GB_OK, canary_init(&C, P, false, T0));
    TEST_ASSERT_EQUAL_UINT32(CANARY_TICK, canary_due(&C, T0 + (uint64_t)CANARY_MAX_BEHIND * P, &a));
}

/* Each tick is a well-formed SENTRY_CANARY_TICK that canaryd_t may send
 * on /dev/sentry/canary; the deny test rides along when set. */
/* UT-M7-01 */
static void test_tick_message(void)
{
    canary_act_t a;
    TEST_ASSERT_EQUAL_UINT32(CANARY_TICK, canary_due(&C, T0, &a));
    TEST_ASSERT_FALSE(a.deny_test);
    gb_msg_t m;
    memset(&m, 0, sizeof m);
    m.u.tick = a.tick;
    uint8_t wire[GB_WIRE_MAX];
    size_t n = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbp_encode(&m, wire, sizeof wire, &n));
    gb_msg_t out;
    enum gbrm_step step;
    TEST_ASSERT_EQUAL_UINT32(GB_OK,
                             gbrm_validate(GB_PATH_SENTRY_CANARY, 0, GB_SUB_SENTRY_CANARY_TICK,
                                           GB_ROLE_CANARYD, wire, n, &out, &step));
    TEST_ASSERT_EQUAL_UINT64(a.tick.seq, out.u.tick.seq);
    TEST_ASSERT_EQUAL_UINT32(GB_EPERM,
                             gbrm_validate(GB_PATH_SENTRY_CANARY, 0, GB_SUB_SENTRY_CANARY_TICK,
                                           GB_ROLE_APP, wire, n, &out, &step));

    TEST_ASSERT_EQUAL_UINT32(GB_OK, canary_init(&C, P, true, T0));
    TEST_ASSERT_EQUAL_UINT32(CANARY_TICK, canary_due(&C, T0, &a));
    TEST_ASSERT_TRUE(a.deny_test);
}

/* Failed sends are counted; bad setup is refused; a clock at its end stops
 * the canary (sentryd then sees no ticks). */
/* UT-M7-01 */
static void test_failures_and_limits(void)
{
    canary_sent(&C, GB_EBUSY);
    canary_sent(&C, GB_OK);
    TEST_ASSERT_EQUAL_UINT64(1, C.send_failed);
    canary_t z;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, canary_init(&z, 0, false, 0));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, canary_init(&z, GB_PERIOD_MIN_NS - 1u, false, 0));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, canary_init(&z, GB_PERIOD_MAX_NS + 1u, false, 0));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, canary_init(&z, (1ull << 63) + 1u, false, 1ull << 63));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, canary_init(&z, P, false, UINT64_MAX - P));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, canary_init(NULL, P, false, 0));
    TEST_ASSERT_EQUAL_UINT64(UINT64_MAX, canary_deadline(NULL));
    canary_act_t a;
    TEST_ASSERT_EQUAL_UINT32(CANARY_STOP, canary_due(NULL, 1, &a));
    TEST_ASSERT_EQUAL_UINT32(CANARY_STOP, canary_due(&C, T0, NULL));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, canary_init(&C, P, false, UINT64_MAX - 4u * P));
    TEST_ASSERT_EQUAL_UINT32(CANARY_TICK, canary_due(&C, canary_deadline(&C), &a));
    TEST_ASSERT_EQUAL_UINT32(CANARY_TICK, canary_due(&C, canary_deadline(&C), &a));
    TEST_ASSERT_EQUAL_UINT64(UINT64_MAX - 2u * P, canary_deadline(&C));
    TEST_ASSERT_EQUAL_UINT32(CANARY_STOP, canary_due(&C, canary_deadline(&C), &a));
    TEST_ASSERT_FALSE(C.ready);
}

/* ---- canaryd driving sentryd ---- */

static sentry_t S;
static struct {
    uint32_t r13, suspect, lockdowns;
} sf;

static gb_status_t s_append(void *ctx, const gb_event_t *e, uint64_t *seq)
{
    (void)ctx;
    static uint64_t n;
    if (e->type == EV_CANARY_MISS)
        sf.r13++;
    if (e->type == EV_MONITOR_SUSPECT)
        sf.suspect++;
    *seq = ++n;
    return GB_OK;
}

static gb_status_t s_lockdown(void *ctx, uint32_t reason, uint64_t seq)
{
    (void)ctx;
    (void)reason;
    (void)seq;
    sf.lockdowns++;
    return GB_OK;
}

static gb_status_t s_act(void *ctx, uint32_t level, int32_t pid, const char *t)
{
    (void)ctx;
    (void)level;
    (void)pid;
    (void)t;
    return GB_OK;
}

static gb_status_t s_hb(void *ctx, const gb_heartbeat_t *hb)
{
    (void)ctx;
    (void)hb;
    return GB_OK;
}

static gb_status_t s_start(void *ctx)
{
    (void)ctx;
    return GB_OK;
}

static void s_flush(void *ctx)
{
    (void)ctx;
}

/* sentryd from `t_sentry`, canaryd from `t_canary`, both waking when their
 * cores say, canaryd up to 10% late, each canary event reaching sentryd's
 * rules 5 ms after the tick. Returns sentryd's final state. */
static uint32_t run_both(uint64_t t_sentry, uint64_t t_canary, uint32_t periods)
{
    memset(&sf, 0, sizeof sf);
    sentry_env_t env;
    memset(&env, 0, sizeof env);
    env.append = s_append;
    env.lockdown = s_lockdown;
    env.act = s_act;
    env.heartbeat = s_hb;
    env.monitor_start = s_start;
    env.monitor_flush = s_flush;
    env.flood_per_sec = 100;
    env.period_ns = P;
    const char base[] = "service sentryd_t\nservice canaryd_t\n";
    uint32_t bad = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK,
                             sentry_baseline_parse(&env.baseline, base, sizeof base - 1u, &bad));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, sentry_init(&S, &env));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, canary_init(&C, P, false, t_canary));

    uint64_t s_wake = t_sentry;
    uint64_t c_wake = canary_deadline(&C);
    const uint64_t end = t_sentry + (uint64_t)periods * P;
    while (s_wake < end || c_wake < end) {
        if (c_wake <= s_wake) {
            canary_act_t a;
            if (canary_due(&C, c_wake, &a) == CANARY_TICK) {
                gb_msg_t req, rep;
                memset(&req, 0, sizeof req);
                req.u.tick = a.tick;
                const gb_status_t st =
                    sentry_handle(&S, GB_SUB_SENTRY_CANARY_TICK, &req, &rep, c_wake);
                canary_sent(&C, st);
                sentry_in_t in;
                memset(&in, 0, sizeof in);
                in.kind = SENTRY_IN_CANARY;
                in.time_ns = c_wake + 5u * MS;
                (void)snprintf(in.sec_type, sizeof in.sec_type, SENTRY_TYPE_CANARY);
                TEST_ASSERT_EQUAL_UINT32(GB_OK, sentry_input(&S, &in));
                memset(&in, 0, sizeof in);
                in.kind = SENTRY_IN_DROPS;
                in.time_ns = c_wake + 6u * MS;
                TEST_ASSERT_EQUAL_UINT32(GB_OK, sentry_input(&S, &in));
            }
            c_wake = canary_deadline(&C) + late(P / 10u);
        } else {
            sentry_tick(&S, s_wake);
            s_wake = sentry_next_wake(&S);
        }
    }
    TEST_ASSERT_EQUAL_UINT64(0, C.send_failed);
    TEST_ASSERT_EQUAL_UINT32(0, S.bad_inputs);
    return S.state;
}

/* canaryd keeps sentryd HEALTHY over 2000 periods with 10% lateness, and
 * one that starts 1.4 P after sentryd's first tick raises no false R13. */
/* UT-M7-01 */
static void test_keeps_sentryd_healthy(void)
{
    TEST_ASSERT_EQUAL_UINT32(GB_MON_HEALTHY, run_both(T0, T0 + P + 2u * P / 5u, 2000));
    TEST_ASSERT_EQUAL_UINT32(0, sf.r13);
    TEST_ASSERT_EQUAL_UINT32(0, sf.suspect);
    TEST_ASSERT_EQUAL_UINT32(0, sf.lockdowns);
}

/* A canaryd restart later in the same boot is accepted: its first seq is
 * above everything the last run sent. */
/* UT-M7-01 */
static void test_restart_accepted(void)
{
    TEST_ASSERT_EQUAL_UINT32(GB_MON_HEALTHY, run_both(T0, T0, 40));
    const uint64_t last = S.tick_seq;
    canary_act_t a;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, canary_init(&C, P, false, last + 3u * P));
    TEST_ASSERT_EQUAL_UINT32(CANARY_TICK, canary_due(&C, canary_deadline(&C), &a));
    gb_msg_t req, rep;
    memset(&req, 0, sizeof req);
    req.u.tick = a.tick;
    TEST_ASSERT_EQUAL_UINT32(
        GB_OK, sentry_handle(&S, GB_SUB_SENTRY_CANARY_TICK, &req, &rep, last + 3u * P));
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_first_tick_at_once);
    RUN_TEST(test_jitter_one_tick_per_period);
    RUN_TEST(test_large_lateness);
    RUN_TEST(test_early_wake);
    RUN_TEST(test_stall_no_burst);
    RUN_TEST(test_far_late_wake_stops);
    RUN_TEST(test_tick_message);
    RUN_TEST(test_failures_and_limits);
    RUN_TEST(test_keeps_sentryd_healthy);
    RUN_TEST(test_restart_accepted);
    return UNITY_END();
}
