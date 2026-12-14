/*
 * test_sentryd.c - sentryd rule engine (M8) on synthetic event streams.
 * Tab 7: UT-M8-01 (replay event streams through the rules; R01-R11 fire as
 * in tab 6). R12's detection is tested here too; its gap reconstruction is
 * M9 (UT-M9-02).
 *
 * Every record the core sends is encoded and put through gbrm_validate as
 * AUDIT_APPEND from sentryd, so each one is a record auditd would accept.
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

/* ---- fakes for auditd, vaultd and the process actions ---- */

#define MAX_RECS 8192u
#define MAX_ACTS 64u

static struct {
    gb_event_t recs[MAX_RECS];
    uint32_t nrecs;
    bool append_fail;
    uint64_t seq;
    uint32_t invalid; /* records gbrm would refuse */
    uint32_t lockdowns;
    uint32_t lock_reason[MAX_ACTS];
    uint64_t lock_seq[MAX_ACTS];
    bool lock_fail;
    uint32_t nacts;
    uint32_t act_level[MAX_ACTS];
    int32_t act_pid[MAX_ACTS];
    bool act_fail;
    bool act_gone;         /* act answers GB_ENOENT: the process already exited */
    gb_status_t append_st; /* returned when append_fail is set */
    char calls[256];       /* 'A' append, 'L' lockdown, 'K' act, in call order */
    uint32_t ncalls;
} f;

static void call(char c)
{
    if (f.ncalls + 1u < sizeof f.calls)
        f.calls[f.ncalls++] = c;
}

static sentry_t S; /* large: static, as sentryd.h asks */

static gb_status_t fake_append(void *ctx, const gb_event_t *e, uint64_t *seq)
{
    (void)ctx;
    call('A');
    if (f.append_fail)
        return f.append_st != GB_OK ? f.append_st : GB_EBUSY;
    gb_msg_t m;
    memset(&m, 0, sizeof m);
    m.u.event = *e;
    m.u.event.h.type = GB_MT_EVENT;
    uint8_t wire[GB_WIRE_MAX];
    size_t n = 0;
    gb_msg_t out;
    enum gbrm_step step;
    if (gbp_encode(&m, wire, sizeof wire, &n) != GB_OK ||
        gbrm_validate(GB_PATH_AUDIT, 0, GB_SUB_AUDIT_APPEND, GB_ROLE_SENTRYD, wire, n, &out,
                      &step) != GB_OK)
        f.invalid++;
    if (f.nrecs < MAX_RECS)
        f.recs[f.nrecs++] = *e;
    *seq = ++f.seq;
    return GB_OK;
}

static gb_status_t fake_lockdown(void *ctx, uint32_t reason, uint64_t event_seq)
{
    (void)ctx;
    call('L');
    if (f.lock_fail)
        return GB_EBUSY;
    if (f.lockdowns < MAX_ACTS) {
        f.lock_reason[f.lockdowns] = reason;
        f.lock_seq[f.lockdowns] = event_seq;
    }
    f.lockdowns++;
    return GB_OK;
}

static gb_status_t fake_act(void *ctx, uint32_t level, int32_t pid, const char *sec_type)
{
    (void)ctx;
    (void)sec_type;
    call('K');
    if (f.act_fail)
        return GB_EBUSY;
    if (f.act_gone)
        return GB_ENOENT;
    if (f.nacts < MAX_ACTS) {
        f.act_level[f.nacts] = level;
        f.act_pid[f.nacts] = pid;
    }
    f.nacts++;
    return GB_OK;
}

/* Health callbacks (M9, tested in test_health.c): libsecpolev runs, the
 * heartbeat is taken. */
static gb_status_t fake_heartbeat(void *ctx, const gb_heartbeat_t *hb)
{
    (void)ctx;
    (void)hb;
    return GB_OK;
}

static gb_status_t fake_monitor_start(void *ctx)
{
    (void)ctx;
    return GB_OK;
}

static void fake_flush(void *ctx)
{
    (void)ctx;
}

static const char BASELINE[] = "# test baseline\n"
                               "service auditd_t\n"
                               "service vaultd_t\n"
                               "service keyd_t\n"
                               "service sentryd_t\n"
                               "service canaryd_t\n"
                               "start ui_t\n"
                               "app navapp_t\n"
                               "app phonesync_t\n";

static sentry_env_t env_for(uint32_t flood)
{
    sentry_env_t env;
    memset(&env, 0, sizeof env);
    env.append = fake_append;
    env.lockdown = fake_lockdown;
    env.act = fake_act;
    env.heartbeat = fake_heartbeat;
    env.monitor_start = fake_monitor_start;
    env.monitor_flush = fake_flush;
    env.period_ns = 500u * MS;
    env.boot = 3;
    env.flood_per_sec = flood;
    uint32_t bad = 0;
    TEST_ASSERT_EQUAL_UINT32(
        GB_OK, sentry_baseline_parse(&env.baseline, BASELINE, strlen(BASELINE), &bad));
    return env;
}

void setUp(void)
{
    memset(&f, 0, sizeof f);
    const sentry_env_t env = env_for(100);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, sentry_init(&S, &env));
}

void tearDown(void)
{
    TEST_ASSERT_EQUAL_UINT32(0, f.invalid);
    TEST_ASSERT_EQUAL_UINT32(0, S.bad_inputs);
}

/* ---- input builders ---- */

static sentry_in_t in_secpol(uint32_t kind, uint64_t t, int32_t pid, const char *type,
                             const char *what, bool denied)
{
    sentry_in_t in;
    memset(&in, 0, sizeof in);
    in.kind = kind;
    in.time_ns = t;
    in.pid = pid;
    (void)snprintf(in.proc_name, sizeof in.proc_name, "p%d", (int)pid);
    (void)snprintf(in.sec_type, sizeof in.sec_type, "%s", type);
    (void)snprintf(in.what, sizeof in.what, "%s", what);
    in.denied = denied;
    return in;
}

static void ability(uint64_t t, int32_t pid, const char *type, const char *what, bool denied)
{
    const sentry_in_t in = in_secpol(SENTRY_IN_ABILITY, t, pid, type, what, denied);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, sentry_input(&S, &in));
}

static void path(uint64_t t, int32_t pid, const char *type, const char *p, bool denied)
{
    const sentry_in_t in = in_secpol(SENTRY_IN_PATH, t, pid, type, p, denied);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, sentry_input(&S, &in));
}

static void proc_ev(uint32_t kind, uint64_t t, int32_t pid, const char *type)
{
    const sentry_in_t in = in_secpol(kind, t, pid, type, "", false);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, sentry_input(&S, &in));
}

static sentry_in_t in_report(uint64_t t, uint32_t source, uint32_t type, uint8_t sub, int32_t pid,
                             const char *caller)
{
    sentry_in_t in;
    memset(&in, 0, sizeof in);
    in.kind = SENTRY_IN_REPORT;
    in.time_ns = t;
    gb_msg_t m;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbp_init(&m, GB_MT_EVENT));
    in.report = m.u.event;
    in.report.time_ns = t;
    in.report.type = type;
    in.report.sev = SEV_MEDIUM;
    in.report.source = source;
    in.report.pid = pid;
    (void)snprintf(in.report.sec_type, sizeof in.report.sec_type, "%s", caller);
    (void)snprintf(in.report.detail, sizeof in.report.detail, "%s", caller);
    in.report.aux[SENTRY_AUX_SUB] = sub;
    return in;
}

/* vaultd refused `sub` from `caller` on a data path (R04) */
static void report(uint64_t t, uint8_t sub, int32_t pid, const char *caller)
{
    sentry_in_t in = in_report(t, GB_SRC_VAULTD, EV_VAULT_ACCESS_DENIED, sub, pid, caller);
    in.report.aux[SENTRY_AUX_PATH] = (uint8_t)GB_PATH_VAULT_DATA;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, sentry_input(&S, &in));
}

/* vaultd refused `sub` from `caller` on /dev/vault/admin */
static void report_admin(uint64_t t, uint8_t sub, int32_t pid, const char *caller)
{
    sentry_in_t in = in_report(t, GB_SRC_VAULTD, EV_VAULT_ACCESS_DENIED, sub, pid, caller);
    in.report.aux[SENTRY_AUX_PATH] = (uint8_t)GB_PATH_VAULT_ADMIN;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, sentry_input(&S, &in));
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

/* ---- record queries ---- */

static uint32_t count_rule(uint32_t rule)
{
    uint32_t n = 0;
    for (uint32_t i = 0; i < f.nrecs; i++)
        if (f.recs[i].rule_id == rule && f.recs[i].type != EV_RESPONSE)
            n++;
    return n;
}

static const gb_event_t *first_rule(uint32_t rule)
{
    for (uint32_t i = 0; i < f.nrecs; i++)
        if (f.recs[i].rule_id == rule && f.recs[i].type != EV_RESPONSE)
            return &f.recs[i];
    return NULL;
}

static uint32_t count_type(uint32_t type)
{
    uint32_t n = 0;
    for (uint32_t i = 0; i < f.nrecs; i++)
        if (f.recs[i].type == type)
            n++;
    return n;
}

/* Rules fired by the stream, as a bit per rule id. */
static uint32_t rules_fired(void)
{
    uint32_t bits = 0;
    for (uint32_t i = 0; i < f.nrecs; i++)
        if (f.recs[i].type != EV_RESPONSE && f.recs[i].rule_id != 0u)
            bits |= 1u << f.recs[i].rule_id;
    return bits;
}

#define BIT(r) (1u << (r))

/* ---- R01 to R12 ---- */

/* UT-M8-01: R01 a denied ability is MEDIUM, L1 only. */
static void test_r01_denied_ability(void)
{
    ability(1 * SEC, 500, "navapp_t", "mem_phys", true);
    const gb_event_t *e = first_rule(1);
    TEST_ASSERT_NOT_NULL(e);
    TEST_ASSERT_EQUAL_UINT32(EV_SECPOL_DENY, e->type);
    TEST_ASSERT_EQUAL_UINT32(SEV_MEDIUM, e->sev);
    TEST_ASSERT_EQUAL_UINT32(GB_SRC_SENTRYD, e->source);
    TEST_ASSERT_EQUAL_INT32(500, e->pid);
    TEST_ASSERT_EQUAL_UINT32(3, e->boot);
    TEST_ASSERT_EQUAL_UINT32(BIT(1), rules_fired());
    TEST_ASSERT_EQUAL_UINT32(0, f.nacts);
    TEST_ASSERT_EQUAL_UINT32(0, f.lockdowns);
}

/* a devctl refused on sentryd's own paths is R01 (MEDIUM, L1) and
 * counts toward R10 with the other denials. */
/* UT-M8-01 */
static void test_refused_devctl(void)
{
    sentry_in_t in = in_secpol(SENTRY_IN_REFUSED, 1 * SEC, 610, "ui_t",
                               "devctl SENTRY_CANARY_TICK step 4 refused", false);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, sentry_input(&S, &in));
    const gb_event_t *e = first_rule(1);
    TEST_ASSERT_NOT_NULL(e);
    TEST_ASSERT_EQUAL_UINT32(EV_SECPOL_DENY, e->type);
    TEST_ASSERT_EQUAL_UINT32(SEV_MEDIUM, e->sev);
    TEST_ASSERT_EQUAL_INT32(610, e->pid);
    TEST_ASSERT_EQUAL_STRING("ui_t", e->sec_type);
    TEST_ASSERT_EQUAL_STRING("devctl SENTRY_CANARY_TICK step 4 refused", e->detail);
    TEST_ASSERT_EQUAL_UINT32(0, f.nacts);
    /* four more refusals and denials mixed within 10 s: R10 */
    for (uint64_t i = 0; i < 2; i++) {
        in.time_ns = 2 * SEC + i * SEC;
        TEST_ASSERT_EQUAL_UINT32(GB_OK, sentry_input(&S, &in));
    }
    ability(5 * SEC, 610, "ui_t", "mem_phys", true);
    TEST_ASSERT_EQUAL_UINT32(0, count_rule(10));
    ability(6 * SEC, 610, "ui_t", "mem_phys", true);
    TEST_ASSERT_EQUAL_UINT32(1, count_rule(10));
    /* ui_t is not an app: the L3 is logged as not taken, nothing is killed */
    TEST_ASSERT_EQUAL_UINT32(0, f.nacts);
    /* a refusal must name its command */
    in.what[0] = '\0';
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, sentry_input(&S, &in));
    S.bad_inputs = 0;
}

/* a hole in the QNX side's view (a snapshot not read whole, a full pid
 * table) is a HIGH record, never silent, and moves no rule */
/* UT-M8-01 */
static void test_degraded_is_logged(void)
{
    sentry_in_t in =
        in_secpol(SENTRY_IN_DEGRADED, 1 * SEC, 0, "", "introspection snapshot incomplete", false);
    const uint32_t before = f.nrecs;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, sentry_input(&S, &in));
    TEST_ASSERT_EQUAL_UINT32(before + 1u, f.nrecs);
    const gb_event_t *e = &f.recs[f.nrecs - 1u];
    TEST_ASSERT_EQUAL_UINT32(EV_RESPONSE, e->type);
    TEST_ASSERT_EQUAL_UINT32(SEV_HIGH, e->sev);
    TEST_ASSERT_EQUAL_STRING("monitoring degraded: introspection snapshot incomplete", e->detail);
    TEST_ASSERT_EQUAL_UINT32(0, rules_fired());
    TEST_ASSERT_EQUAL_UINT32(0, f.lockdowns);
    in.what[0] = '\0'; /* it must say what */
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, sentry_input(&S, &in));
    S.bad_inputs = 0;
}

/* UT-M8-01: an allowed ability is logged at L0 and fires nothing. */
static void test_allowed_ability_is_l0(void)
{
    ability(1 * SEC, 500, "navapp_t", "mem_phys", false);
    TEST_ASSERT_EQUAL_UINT32(1, f.nrecs);
    TEST_ASSERT_EQUAL_UINT32(SEV_INFO, f.recs[0].sev);
    TEST_ASSERT_EQUAL_UINT32(0, rules_fired());
}

/* UT-M8-01: R02 trace asked for by an app: CRITICAL, lockdown, then L3. */
static void test_r02_trace_grab(void)
{
    ability(2 * SEC, 600, SENTRY_TYPE_UNTRUSTED, SENTRY_ABILITY_TRACE, true);
    const gb_event_t *e = first_rule(2);
    TEST_ASSERT_NOT_NULL(e);
    TEST_ASSERT_EQUAL_UINT32(SEV_CRITICAL, e->sev);
    TEST_ASSERT_EQUAL_UINT32(1, f.lockdowns);
    TEST_ASSERT_EQUAL_UINT32(2, f.lock_reason[0]);
    TEST_ASSERT_EQUAL_STRING("LAAKA", f.calls); /* lockdown before anything is logged */
    TEST_ASSERT_EQUAL_UINT32(1, f.nacts);
    TEST_ASSERT_EQUAL_UINT32(SENTRY_L3_CONTAIN, f.act_level[0]);
    TEST_ASSERT_EQUAL_INT32(600, f.act_pid[0]);
    TEST_ASSERT_EQUAL_UINT32(1, S.alerts);
}

/* R02 fires even when the policy allowed it; sentryd_t's own use
 * of the trace is expected. */
/* UT-M8-01 */
static void test_r02_allowed_and_self(void)
{
    ability(1 * SEC, 77, SENTRY_TYPE_SELF, SENTRY_ABILITY_TRACE, false);
    TEST_ASSERT_EQUAL_UINT32(0, rules_fired());
    ability(2 * SEC, 601, "navapp_t", SENTRY_ABILITY_TRACE, false);
    TEST_ASSERT_EQUAL_UINT32(BIT(2), rules_fired());
    TEST_ASSERT_EQUAL_UINT32(1, f.lockdowns);
}

/* R02 by a process that is not an app: lockdown, but nothing
 * outside Glovebox's apps is ever killed. */
/* UT-M8-01 */
static void test_r02_platform_culprit_not_killed(void)
{
    ability(1 * SEC, 40, "io_sock_t", SENTRY_ABILITY_TRACE, true);
    TEST_ASSERT_EQUAL_UINT32(1, f.lockdowns);
    TEST_ASSERT_EQUAL_UINT32(0, f.nacts);
    bool refused = false;
    for (uint32_t i = 0; i < f.nrecs; i++)
        if (f.recs[i].type == EV_RESPONSE && strstr(f.recs[i].detail, "not taken") != NULL)
            refused = true;
    TEST_ASSERT_TRUE(refused);
}

/* UT-M8-01: R03 a denied path attach is HIGH and kills the app. */
static void test_r03_path_attach(void)
{
    path(1 * SEC, 610, SENTRY_TYPE_UNTRUSTED, "/dev/vault/nav", true);
    const gb_event_t *e = first_rule(3);
    TEST_ASSERT_NOT_NULL(e);
    TEST_ASSERT_EQUAL_UINT32(EV_PATH_ATTACH, e->type);
    TEST_ASSERT_EQUAL_UINT32(SEV_HIGH, e->sev);
    TEST_ASSERT_EQUAL_UINT32(1, f.nacts);
    TEST_ASSERT_EQUAL_UINT32(SENTRY_L3_CONTAIN, f.act_level[0]);
    path(2 * SEC, 611, "navapp_t", "/dev/navapp", false);
    TEST_ASSERT_EQUAL_UINT32(BIT(3), rules_fired());
}

/* R04 class denied: L3 for untrusted_app_t, L1 for a granted app;
 * the report is forwarded under vaultd's source. */
/* UT-M8-01 */
static void test_r04_class_denied(void)
{
    report(1 * SEC, 0, 620, SENTRY_TYPE_UNTRUSTED);
    const gb_event_t *e = first_rule(4);
    TEST_ASSERT_NOT_NULL(e);
    TEST_ASSERT_EQUAL_UINT32(GB_SRC_VAULTD, e->source);
    TEST_ASSERT_EQUAL_UINT32(SEV_HIGH, e->sev);
    TEST_ASSERT_EQUAL_UINT32(1, f.nacts);
    TEST_ASSERT_EQUAL_INT32(620, f.act_pid[0]);

    report(2 * SEC, GB_SUB_VAULT_GET, 621, "navapp_t");
    TEST_ASSERT_EQUAL_UINT32(2, count_rule(4));
    TEST_ASSERT_EQUAL_UINT32(1, f.nacts); /* granted app: alert only */
    TEST_ASSERT_EQUAL_UINT32(0, f.lockdowns);
}

/* UT-M8-01: R05 an admin command refused by vaultd: CRITICAL, L4. */
static void test_r05_admin_by_non_keyd(void)
{
    report_admin(1 * SEC, GB_SUB_VAULT_UNLOCK, 630, SENTRY_TYPE_UNTRUSTED);
    const gb_event_t *e = first_rule(5);
    TEST_ASSERT_NOT_NULL(e);
    TEST_ASSERT_EQUAL_UINT32(SEV_CRITICAL, e->sev);
    TEST_ASSERT_EQUAL_UINT32(1, f.lockdowns);
    TEST_ASSERT_EQUAL_UINT32(5, f.lock_reason[0]);
    TEST_ASSERT_EQUAL_UINT32(1, f.nacts);
    report_admin(2 * SEC, GB_SUB_VAULT_HEARTBEAT, 631, "ui_t");
    TEST_ASSERT_EQUAL_UINT32(2, count_rule(5));
    TEST_ASSERT_EQUAL_UINT32(2, f.lockdowns);
    TEST_ASSERT_EQUAL_UINT32(1, f.nacts); /* ui_t is not an app: not killed */
}

/* UT-M8-01: other reports are forwarded as they came, no rule. */
static void test_other_reports_forwarded(void)
{
    const sentry_in_t in = in_report(1 * SEC, GB_SRC_KEYD, EV_LOGIN_FAIL, 0, 0, "");
    TEST_ASSERT_EQUAL_UINT32(GB_OK, sentry_input(&S, &in));
    TEST_ASSERT_EQUAL_UINT32(1, f.nrecs);
    TEST_ASSERT_EQUAL_UINT32(GB_SRC_KEYD, f.recs[0].source);
    TEST_ASSERT_EQUAL_UINT32(EV_LOGIN_FAIL, f.recs[0].type);
    TEST_ASSERT_EQUAL_UINT32(0, f.recs[0].rule_id);
    /* EV_VAULT_ACCESS_DENIED claimed by keyd is not vaultd's check */
    const sentry_in_t k =
        in_report(2 * SEC, GB_SRC_KEYD, EV_VAULT_ACCESS_DENIED, GB_SUB_VAULT_UNLOCK, 5, "x_t");
    TEST_ASSERT_EQUAL_UINT32(GB_OK, sentry_input(&S, &k));
    TEST_ASSERT_EQUAL_UINT32(0, rules_fired());
}

/* UT-M8-01: R06 a process whose type is not in the baseline. */
static void test_r06_unexpected_process(void)
{
    proc_ev(SENTRY_IN_PROC_CREATE, 1 * SEC, 700, "ui_t");
    proc_ev(SENTRY_IN_PROC_CREATE, 1 * SEC, 701, "navapp_t");
    proc_ev(SENTRY_IN_PROC_CREATE, 1 * SEC, 704, "auditd_t"); /* a service, restarted */
    TEST_ASSERT_EQUAL_UINT32(0, rules_fired());
    proc_ev(SENTRY_IN_PROC_CREATE, 2 * SEC, 702, SENTRY_TYPE_UNTRUSTED);
    proc_ev(SENTRY_IN_PROC_CREATE, 2 * SEC, 703, ""); /* type unknown */
    TEST_ASSERT_EQUAL_UINT32(2, count_rule(6));
    TEST_ASSERT_EQUAL_UINT32(SEV_MEDIUM, first_rule(6)->sev);
    TEST_ASSERT_EQUAL_UINT32(0, f.nacts);
}

/* UT-M8-01: R07 pathtrust blocked a binary: HIGH, L3. */
static void test_r07_untrusted_exec(void)
{
    ability(1 * SEC, 710, SENTRY_TYPE_UNTRUSTED, SENTRY_ABILITY_UEXEC, true);
    ability(2 * SEC, 711, SENTRY_TYPE_UNTRUSTED, SENTRY_ABILITY_PEXEC, true);
    TEST_ASSERT_EQUAL_UINT32(2, count_rule(7));
    TEST_ASSERT_EQUAL_UINT32(SEV_HIGH, first_rule(7)->sev);
    TEST_ASSERT_EQUAL_UINT32(2, f.nacts);
    TEST_ASSERT_EQUAL_UINT32(BIT(7), rules_fired());
}

/* UT-M8-01: R09 a Glovebox service died: HIGH, alert only (SLM restarts it). */
static void test_r09_service_died(void)
{
    proc_ev(SENTRY_IN_PROC_DEATH, 1 * SEC, 30, "auditd_t");
    proc_ev(SENTRY_IN_PROC_DEATH, 1 * SEC, 701, "navapp_t");
    TEST_ASSERT_EQUAL_UINT32(1, count_rule(9));
    TEST_ASSERT_EQUAL_UINT32(SEV_HIGH, first_rule(9)->sev);
    TEST_ASSERT_EQUAL_UINT32(2, count_type(EV_PROC_DEATH));
    TEST_ASSERT_EQUAL_UINT32(0, f.nacts);
    TEST_ASSERT_EQUAL_UINT32(0, f.lockdowns);
}

/* UT-M8-01: R09 the fifth death of one service in a minute: CRITICAL, L4, once. */
static void test_r09_restart_limit(void)
{
    /* four deaths, a fifth after the minute, another service between */
    for (int32_t i = 0; i < 4; i++)
        proc_ev(SENTRY_IN_PROC_DEATH, (1 + (uint64_t)i) * SEC, 30 + i, "keyd_t");
    proc_ev(SENTRY_IN_PROC_DEATH, 5 * SEC, 40, "vaultd_t");
    proc_ev(SENTRY_IN_PROC_DEATH, 61 * SEC, 34, "keyd_t");
    TEST_ASSERT_EQUAL_UINT32(0, count_type(EV_RESTART_LIMIT));
    TEST_ASSERT_EQUAL_UINT32(0, f.lockdowns);
    /* deaths 2 to 5 and this one: five within 59.5 s */
    proc_ev(SENTRY_IN_PROC_DEATH, 61 * SEC + SEC / 2, 35, "keyd_t");
    TEST_ASSERT_EQUAL_UINT32(1, count_type(EV_RESTART_LIMIT));
    TEST_ASSERT_EQUAL_UINT32(1, f.lockdowns);
    TEST_ASSERT_EQUAL_UINT32(0, f.nacts); /* a service is never killed for it */
    /* the count starts again: the next death alone does not repeat it */
    proc_ev(SENTRY_IN_PROC_DEATH, 63 * SEC, 36, "keyd_t");
    TEST_ASSERT_EQUAL_UINT32(1, count_type(EV_RESTART_LIMIT));
    TEST_ASSERT_EQUAL_UINT32(8, count_type(EV_PROC_DEATH));
}

/* UT-M8-01: R10 five denials from one process in 10 s: HIGH, L3, once. */
static void test_r10_probing_burst(void)
{
    for (uint64_t i = 0; i < 4; i++)
        ability(1 * SEC + i * SEC, 720, "navapp_t", "mem_phys", true);
    TEST_ASSERT_EQUAL_UINT32(0, count_rule(10));
    ability(9 * SEC, 720, "navapp_t", "mem_phys", true);
    TEST_ASSERT_EQUAL_UINT32(1, count_rule(10));
    TEST_ASSERT_EQUAL_UINT32(1, f.nacts);
    TEST_ASSERT_EQUAL_INT32(720, f.act_pid[0]);
    /* the window starts again after it fires */
    ability(10 * SEC, 720, "navapp_t", "mem_phys", true);
    TEST_ASSERT_EQUAL_UINT32(1, count_rule(10));
}

/* UT-M8-01: R10 needs the five inside 10 s, and from one process. */
static void test_r10_not_spread_out(void)
{
    for (uint64_t i = 0; i < 5; i++)
        ability(i * 3 * SEC, 730, "navapp_t", "mem_phys", true); /* 12 s span */
    for (int32_t pid = 740; pid < 745; pid++)
        ability(20 * SEC, pid, "navapp_t", "mem_phys", true); /* 5 processes */
    TEST_ASSERT_EQUAL_UINT32(0, count_rule(10));
}

/* R10 counts denials of every kind: abilities, attaches, and
 * vaultd's reports. */
/* UT-M8-01 */
static void test_r10_mixed_denials(void)
{
    ability(1 * SEC, 750, SENTRY_TYPE_UNTRUSTED, "mem_phys", true);
    path(2 * SEC, 750, SENTRY_TYPE_UNTRUSTED, "/dev/vault/nav", true);
    report(3 * SEC, 0, 750, SENTRY_TYPE_UNTRUSTED);
    report(4 * SEC, 0, 750, SENTRY_TYPE_UNTRUSTED);
    ability(5 * SEC, 750, SENTRY_TYPE_UNTRUSTED, SENTRY_ABILITY_UEXEC, true);
    TEST_ASSERT_EQUAL_UINT32(1, count_rule(10));
}

/* Send `per_proc[i]` ability uses for pid 800+i within second `sec`. */
static void flood_second(uint64_t sec, const uint32_t *per_proc, uint32_t nprocs)
{
    for (uint32_t i = 0; i < nprocs; i++)
        for (uint32_t k = 0; k < per_proc[i]; k++)
            ability(sec * SEC + (uint64_t)k * MS / 8u, 800 + (int32_t)i, SENTRY_TYPE_UNTRUSTED,
                    "public_channel", false);
}

/* R11 one type over F events/s for 2 s: HIGH, L2 on the top
 * emitter of that type. */
/* UT-M8-01 */
static void test_r11_flood(void)
{
    const uint32_t load[2] = {30, 80}; /* 110 > F = 100 */
    flood_second(10, load, 2);
    flood_second(11, load, 2);
    TEST_ASSERT_EQUAL_UINT32(0, count_rule(11));
    sentry_tick(&S, 12 * SEC); /* closes second 11 */
    TEST_ASSERT_EQUAL_UINT32(1, count_rule(11));
    const gb_event_t *e = first_rule(11);
    TEST_ASSERT_EQUAL_UINT32(EV_FLOOD, e->type);
    TEST_ASSERT_EQUAL_INT32(801, e->pid);
    TEST_ASSERT_EQUAL_UINT32(1, f.nacts);
    TEST_ASSERT_EQUAL_UINT32(SENTRY_L2_THROTTLE, f.act_level[0]);
    TEST_ASSERT_EQUAL_INT32(801, f.act_pid[0]);
}

/* R11 on a type that is not an app (results11: the root shell, dhcpcd):
 * the HIGH record names it, and no L2 is tried, so no "not taken" record
 * follows. */
/* UT-M8-01 */
static void test_r11_flood_non_app_named_only(void)
{
    for (uint64_t sec = 10; sec <= 11; sec++)
        for (uint32_t k = 0; k < 110u; k++)
            ability(sec * SEC + (uint64_t)k * MS / 8u, 700, "user_root_t", "public_channel", false);
    sentry_tick(&S, 12 * SEC);
    TEST_ASSERT_EQUAL_UINT32(1, count_rule(11));
    TEST_ASSERT_EQUAL_UINT32(0, f.nacts);
    for (uint32_t i = 0; i < f.nrecs; i++)
        TEST_ASSERT_NULL(strstr(f.recs[i].detail, "not taken"));
}

/* auditd's and sentryd's own allowed abilities are counted, not logged
 * (each record makes auditd act again: results11 ran a 2,000/s loop);
 * their denials are logged as for any type. */
/* UT-M8-01 */
static void test_monitor_pipeline_uses_not_logged(void)
{
    ability(1 * SEC, 600, SENTRY_TYPE_AUDITD, "xprocess_query", false);
    ability(1 * SEC + 1, 601, SENTRY_TYPE_SELF, "xprocess_query", false);
    TEST_ASSERT_EQUAL_UINT32(0, f.nrecs);
    ability(2 * SEC, 600, SENTRY_TYPE_AUDITD, "mem_phys", true);
    TEST_ASSERT_EQUAL_UINT32(1, count_rule(1));
    ability(3 * SEC, 602, "navapp_t", "xprocess_query", false);
    TEST_ASSERT_EQUAL_UINT32(2, f.nrecs);
}

/* A report keyd forwards is never held by the record cap of the process it
 * is about: a new gbctl process sends more than the cap's worth of
 * ability records in its first second, and its LOGIN_OK must still reach
 * the log (results12 lost every enrolment and login). */
/* UT-M8-01 */
static void test_reports_not_capped_with_caller(void)
{
    for (uint32_t j = 0; j < 2u * SENTRY_LOW_PER_SEC; j++)
        ability(1 * SEC + j, 900, "ui_t", "map_fixed", false);
    sentry_in_t in = in_report(1 * SEC + 100u, GB_SRC_KEYD, EV_LOGIN_OK, 0, 900, "ui_t");
    in.report.sev = SEV_INFO;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, sentry_input(&S, &in));
    bool logged = false;
    for (uint32_t i = 0; i < f.nrecs; i++)
        if (f.recs[i].type == EV_LOGIN_OK && f.recs[i].source == GB_SRC_KEYD)
            logged = true;
    TEST_ASSERT_TRUE(logged);
}

/* auditd and sentryd are not counted for R11: their rate follows the rate
 * of records being logged (results12: auditd_t named a HIGH flood). */
/* UT-M8-01 */
static void test_r11_skips_monitor_pipeline(void)
{
    for (uint64_t sec = 10; sec <= 11; sec++)
        for (uint32_t k = 0; k < 150u; k++) {
            ability(sec * SEC + (uint64_t)k * MS / 8u, 600, SENTRY_TYPE_AUDITD, "xprocess_query",
                    false);
            ability(sec * SEC + (uint64_t)k * MS / 8u + 1u, 601, SENTRY_TYPE_SELF, "xprocess_query",
                    false);
        }
    sentry_tick(&S, 12 * SEC);
    TEST_ASSERT_EQUAL_UINT32(0, count_rule(11));
}

/* R11 does not fire at exactly F, for one second over F, or when
 * a quiet second breaks the run. */
/* UT-M8-01 */
static void test_r11_thresholds(void)
{
    const uint32_t at_f[1] = {100};
    const uint32_t over[1] = {101};
    flood_second(10, at_f, 1);
    flood_second(11, at_f, 1);
    sentry_tick(&S, 12 * SEC);
    flood_second(20, over, 1);
    sentry_tick(&S, 21 * SEC);
    flood_second(22, over, 1); /* second 21 was quiet */
    sentry_tick(&S, 23 * SEC);
    TEST_ASSERT_EQUAL_UINT32(0, count_rule(11));
    flood_second(23, over, 1);
    sentry_tick(&S, 24 * SEC);
    TEST_ASSERT_EQUAL_UINT32(1, count_rule(11));
}

/* R12 the drop counter moved: EV_DROP_GAP from the last reading that
 * found no change to now, then lockdown. */
/* UT-M8-01 */
static void test_r12_drop_gap(void)
{
    ability(5 * SEC, 500, "navapp_t", "mem_phys", false);
    drops(6 * SEC, 0);
    TEST_ASSERT_EQUAL_UINT32(0, count_rule(12));
    drops(7 * SEC, 3);
    const gb_event_t *e = first_rule(12);
    TEST_ASSERT_NOT_NULL(e);
    TEST_ASSERT_EQUAL_UINT32(EV_DROP_GAP, e->type);
    TEST_ASSERT_EQUAL_UINT64(6 * SEC, e->gap_from_ns); /* the last reading with no change */
    TEST_ASSERT_EQUAL_UINT64(7 * SEC, e->gap_to_ns);
    TEST_ASSERT_EQUAL_UINT64(3, e->dropped_total);
    TEST_ASSERT_EQUAL_UINT32(1, f.lockdowns);
    TEST_ASSERT_EQUAL_UINT32(12, f.lock_reason[0]);
    drops(8 * SEC, 3);
    TEST_ASSERT_EQUAL_UINT32(1, count_rule(12));
    drops(9 * SEC, 1); /* back: as bad as up; the same gap goes on (M9) */
    TEST_ASSERT_EQUAL_UINT32(2, count_rule(12));
    TEST_ASSERT_EQUAL_UINT32(1, f.lockdowns);
}

/* ---- scenario streams (tab 6 "Scenario -> rules that must fire") ---- */

/* UT-M8-01: S3 malapp probing fires R04, R03, R07 and R10; final L3. */
static void test_stream_s3(void)
{
    proc_ev(SENTRY_IN_PROC_CREATE, 1 * SEC, 900, SENTRY_TYPE_UNTRUSTED);
    report(2 * SEC, 0, 900, SENTRY_TYPE_UNTRUSTED);                           /* contacts */
    path(3 * SEC, 900, SENTRY_TYPE_UNTRUSTED, "/dev/vault/nav", true);        /* fake vault */
    report_admin(4 * SEC, GB_SUB_VAULT_UNLOCK, 900, SENTRY_TYPE_UNTRUSTED);   /* admin */
    ability(5 * SEC, 900, SENTRY_TYPE_UNTRUSTED, SENTRY_ABILITY_UEXEC, true); /* /tmp binary */
    ability(6 * SEC, 900, SENTRY_TYPE_UNTRUSTED, "mem_phys", true);
    const uint32_t want = BIT(3) | BIT(4) | BIT(5) | BIT(6) | BIT(7) | BIT(1) | BIT(10);
    TEST_ASSERT_EQUAL_UINT32(want, rules_fired());
    TEST_ASSERT_TRUE(f.nacts > 0u);
    for (uint32_t i = 0; i < f.nacts && i < MAX_ACTS; i++)
        TEST_ASSERT_EQUAL_INT32(900, f.act_pid[i]);
}

/* UT-M8-01: S5 tracegrab fires R02; final L4. */
static void test_stream_s5(void)
{
    proc_ev(SENTRY_IN_PROC_CREATE, 1 * SEC, 910, SENTRY_TYPE_UNTRUSTED);
    ability(2 * SEC, 910, SENTRY_TYPE_UNTRUSTED, SENTRY_ABILITY_TRACE, true);
    TEST_ASSERT_EQUAL_UINT32(BIT(2) | BIT(6), rules_fired());
    TEST_ASSERT_EQUAL_UINT32(1, f.lockdowns);
}

/* UT-M8-01: S6 flood + attack fires R11, R12 and R06; final L4. */
static void test_stream_s6(void)
{
    const uint32_t load[1] = {150};
    flood_second(30, load, 1);
    proc_ev(SENTRY_IN_PROC_CREATE, 30 * SEC + 500 * MS, 920, SENTRY_TYPE_UNTRUSTED);
    flood_second(31, load, 1);
    drops(31 * SEC + 900 * MS, 42);
    sentry_tick(&S, 32 * SEC);
    TEST_ASSERT_EQUAL_UINT32(BIT(6) | BIT(11) | BIT(12), rules_fired());
    TEST_ASSERT_EQUAL_UINT32(1, f.lockdowns);
}

/* ---- the record cap, auditd outages, lockdown retries ---- */

/* At most 10 records of MEDIUM or lower per process per second;
 * the rest become one EV_REPORT_DROPPED. HIGH is never capped. */
/* UT-M8-01 */
static void test_record_cap(void)
{
    for (uint32_t k = 0; k < 50; k++)
        ability(1 * SEC + k * MS, 950, "navapp_t", "public_channel", false);
    TEST_ASSERT_EQUAL_UINT32(10, f.nrecs);
    sentry_tick(&S, 2 * SEC);
    TEST_ASSERT_EQUAL_UINT32(1, count_type(EV_REPORT_DROPPED));
    TEST_ASSERT_NOT_NULL(strstr(f.recs[10].detail, "40 records"));
    for (uint32_t k = 0; k < 20; k++)
        path(3 * SEC + k * MS, 951, "navapp_t", "/dev/x", true); /* HIGH */
    TEST_ASSERT_EQUAL_UINT32(20, count_rule(3));
}

/* Auditd down: records wait in order, the lockdown does not; on
 * the next tick they go out in order. */
/* UT-M8-01 */
static void test_auditd_down(void)
{
    f.append_fail = true;
    ability(1 * SEC, 960, "navapp_t", "mem_phys", true);
    ability(2 * SEC, 961, SENTRY_TYPE_UNTRUSTED, SENTRY_ABILITY_TRACE, true);
    TEST_ASSERT_EQUAL_UINT32(0, f.nrecs);
    TEST_ASSERT_EQUAL_UINT32(1, f.lockdowns);
    TEST_ASSERT_EQUAL_UINT64(0, f.lock_seq[0]); /* alert not yet in the log */
    TEST_ASSERT_TRUE(S.q_len >= 2u);
    f.append_fail = false;
    sentry_tick(&S, 3 * SEC);
    TEST_ASSERT_EQUAL_UINT32(0, S.q_len);
    TEST_ASSERT_EQUAL_UINT32(1, f.recs[0].rule_id);
    TEST_ASSERT_EQUAL_UINT32(2, f.recs[1].rule_id);
}

/* A full queue counts what it loses and says so once auditd is
 * back, as a HIGH record. */
/* UT-M8-01 */
static void test_queue_full(void)
{
    f.append_fail = true;
    for (uint32_t k = 0; k < SENTRY_QUEUE + 5u; k++)
        path(1 * SEC + k, 970, "navapp_t", "/dev/x", true);
    TEST_ASSERT_EQUAL_UINT32(SENTRY_QUEUE, S.q_len);
    TEST_ASSERT_TRUE(S.q_lost > 0u);
    f.append_fail = false;
    sentry_tick(&S, 5 * SEC);
    const gb_event_t *last = &f.recs[f.nrecs - 1u];
    TEST_ASSERT_EQUAL_UINT32(EV_REPORT_DROPPED, last->type);
    TEST_ASSERT_EQUAL_UINT32(SEV_HIGH, last->sev);
    TEST_ASSERT_NOT_NULL(strstr(last->detail, "lost"));
    TEST_ASSERT_EQUAL_UINT64(0, S.q_lost);
}

/* UT-M8-01: a lockdown vaultd did not take is retried every tick. */
static void test_lockdown_retry(void)
{
    f.lock_fail = true;
    report_admin(1 * SEC, GB_SUB_VAULT_DESTROY, 980, SENTRY_TYPE_UNTRUSTED);
    TEST_ASSERT_TRUE(S.lockdown_pending);
    sentry_tick(&S, 2 * SEC);
    TEST_ASSERT_TRUE(S.lockdown_pending);
    f.lock_fail = false;
    sentry_tick(&S, 3 * SEC);
    TEST_ASSERT_FALSE(S.lockdown_pending);
    TEST_ASSERT_EQUAL_UINT32(1, f.lockdowns);
    TEST_ASSERT_EQUAL_UINT32(5, f.lock_reason[0]);
}

/* UT-M8-01: time never runs back; a late input counts as now. */
static void test_time_clamped(void)
{
    ability(10 * SEC, 990, "navapp_t", "mem_phys", false);
    ability(5 * SEC, 990, "navapp_t", "mem_phys", false);
    TEST_ASSERT_EQUAL_UINT64(10 * SEC, f.recs[1].time_ns);
}

/* UT-M8-01: a pid reused by another type starts with no history. */
static void test_pid_reuse(void)
{
    for (uint64_t i = 0; i < 4; i++)
        ability(1 * SEC + i, 995, "navapp_t", "mem_phys", true);
    ability(2 * SEC, 995, "phonesync_t", "mem_phys", true);
    TEST_ASSERT_EQUAL_UINT32(0, count_rule(10));
}

/* ---- bad inputs and setup ---- */

/* UT-M8-01: malformed inputs are refused, counted, and fire nothing. */
static void test_bad_inputs(void)
{
    sentry_in_t in = in_secpol(SENTRY_IN_ABILITY, SEC, 1, "x_t", "a", true);
    in.kind = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, sentry_input(&S, &in));
    in.kind = SENTRY_IN_KIND_LAST + 1u;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, sentry_input(&S, &in));
    in = in_secpol(SENTRY_IN_ABILITY, SEC, 1, "x_t", "a", true);
    memset(in.sec_type, 'x', sizeof in.sec_type);
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, sentry_input(&S, &in));
    in = in_secpol(SENTRY_IN_PATH, SEC, -4, "x_t", "/dev/a", true);
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, sentry_input(&S, &in));
    in = in_secpol(SENTRY_IN_ABILITY, SEC, 1, "x_t", "", true);
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, sentry_input(&S, &in));

    sentry_in_t r = in_report(SEC, GB_SRC_SENTRYD, EV_LOGIN_FAIL, 0, 0, "");
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, sentry_input(&S, &r));
    r = in_report(SEC, GB_SRC_VAULTD, EV_VAULT_ACCESS_DENIED, 0, 1, "x_t");
    r.report.seq = 9;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, sentry_input(&S, &r));
    r = in_report(SEC, GB_SRC_VAULTD, EV_VAULT_ACCESS_DENIED, 0, 1, "x_t");
    r.report.sig[3] = 1;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, sentry_input(&S, &r));
    r = in_report(SEC, GB_SRC_VAULTD, 0, 0, 1, "x_t");
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, sentry_input(&S, &r));
    r = in_report(SEC, GB_SRC_VAULTD, EV_VAULT_ACCESS_DENIED, 0, -1, "x_t");
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, sentry_input(&S, &r));

    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, sentry_input(&S, NULL));
    TEST_ASSERT_EQUAL_UINT32(11, S.bad_inputs);
    TEST_ASSERT_EQUAL_UINT32(0, f.nrecs);
    S.bad_inputs = 0; /* expected here; tearDown checks the others */
}

/* UT-M8-01: init refuses a missing callback, F = 0 and an empty baseline. */
static void test_init_refusals(void)
{
    sentry_env_t env = env_for(100);
    env.act = NULL;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, sentry_init(&S, &env));
    env = env_for(0);
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, sentry_init(&S, &env));
    env = env_for(100);
    env.baseline.n_service = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, sentry_init(&S, &env));
    env = env_for(100);
    env.period_ns = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, sentry_init(&S, &env));
    env.period_ns = GB_PERIOD_MIN_NS - 1u;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, sentry_init(&S, &env));
    env.period_ns = GB_PERIOD_MAX_NS + 1u;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, sentry_init(&S, &env));
    env = env_for(100);
    env.heartbeat = NULL;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, sentry_init(&S, &env));
    env = env_for(100);
    env.monitor_start = NULL;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, sentry_init(&S, &env));
    env = env_for(100);
    env.monitor_flush = NULL;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, sentry_init(&S, &env));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, sentry_input(&S, NULL));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, sentry_init(NULL, &env));
    env = env_for(100);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, sentry_init(&S, &env));
}

static uint32_t parse_bad(const char *text)
{
    sentry_baseline_t b;
    uint32_t line = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, sentry_baseline_parse(&b, text, strlen(text), &line));
    TEST_ASSERT_EQUAL_UINT32(0, b.n_service + b.n_app + b.n_start);
    return line;
}

/* UT-M8-01: the baseline file is read strictly; a bad line is named. */
static void test_baseline_parse(void)
{
    sentry_baseline_t b;
    uint32_t line = 9;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, sentry_baseline_parse(&b, BASELINE, strlen(BASELINE), &line));
    TEST_ASSERT_EQUAL_UINT32(5, b.n_service);
    TEST_ASSERT_EQUAL_UINT32(1, b.n_start);
    TEST_ASSERT_EQUAL_UINT32(2, b.n_app);
    TEST_ASSERT_EQUAL_STRING("phonesync_t", b.app[1]);
    TEST_ASSERT_EQUAL_UINT32(0, line);

    TEST_ASSERT_EQUAL_UINT32(2, parse_bad("service a_t\nservce b_t\n"));
    TEST_ASSERT_EQUAL_UINT32(1, parse_bad("service  a_t\n"));  /* two spaces */
    TEST_ASSERT_EQUAL_UINT32(1, parse_bad("service a_t \n"));  /* trailing space */
    TEST_ASSERT_EQUAL_UINT32(1, parse_bad("service a_t\r\n")); /* CR */
    TEST_ASSERT_EQUAL_UINT32(1, parse_bad("service A_t\n"));   /* upper case */
    TEST_ASSERT_EQUAL_UINT32(1, parse_bad("service ab\n"));    /* no _t */
    TEST_ASSERT_EQUAL_UINT32(1, parse_bad("service _t\n"));    /* too short */
    TEST_ASSERT_EQUAL_UINT32(2, parse_bad("service a_t\nservice a_t\n"));
    TEST_ASSERT_EQUAL_UINT32(2, parse_bad("service a_t\napp a_t\n"));
    TEST_ASSERT_EQUAL_UINT32(2, parse_bad("service a_t\napp sentryd_t\n"));
    TEST_ASSERT_EQUAL_UINT32(2, parse_bad("service a_t\nstart untrusted_app_t\n"));
    TEST_ASSERT_EQUAL_UINT32(1, parse_bad("service untrusted_app_t\n"));
    TEST_ASSERT_EQUAL_UINT32(2, parse_bad("# only apps\napp a_t\n")); /* no service */
    TEST_ASSERT_EQUAL_UINT32(0, parse_bad(""));

    /* a type of GB_MAX_NAME characters: one too long */
    char longname[GB_MAX_NAME + 16];
    (void)snprintf(longname, sizeof longname, "service %0*d_t\n", (int)GB_MAX_NAME - 2, 0);
    TEST_ASSERT_EQUAL_UINT32(GB_MAX_NAME + 9u, strlen(longname));
    TEST_ASSERT_EQUAL_UINT32(1, parse_bad(longname));
    (void)snprintf(longname, sizeof longname, "service %0*d_t\n", (int)GB_MAX_NAME - 3, 0);
    sentry_baseline_t ok;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, sentry_baseline_parse(&ok, longname, strlen(longname), &line));

    const char nul[] = "service a_t\nservice b\0_t\n";
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, sentry_baseline_parse(&b, nul, sizeof nul - 1u, &line));
    TEST_ASSERT_EQUAL_UINT32(2, line);

    static char many[SENTRY_BASE_MAX * 16u + 64u];
    size_t n = 0;
    for (uint32_t i = 0; i <= SENTRY_BASE_MAX; i++)
        n += (size_t)snprintf(many + n, sizeof many - n, "service s%u_t\n", (unsigned)i);
    TEST_ASSERT_EQUAL_UINT32(SENTRY_BASE_MAX + 1u, parse_bad(many));

    const char last_no_nl[] = "service a_t\napp b_t";
    TEST_ASSERT_EQUAL_UINT32(GB_OK,
                             sentry_baseline_parse(&b, last_no_nl, strlen(last_no_nl), &line));
    TEST_ASSERT_EQUAL_UINT32(1, b.n_app);
}

/* ---- blind-review findings (CR-11) ---- */

/* An app cannot wipe its own R10 count by filling the process table: an
 * entry with live denials is kept, and a table full of live history is a
 * HIGH record. */
/* UT-M8-01 */
static void test_r10_table_flush_attack(void)
{
    for (uint64_t i = 0; i < 4; i++)
        ability(1 * SEC + i, 1000, SENTRY_TYPE_UNTRUSTED, "mem_phys", true);
    for (uint32_t k = 0; k < SENTRY_PROCS + 8u; k++)
        ability(1 * SEC + 10 + k, 2000 + (int32_t)k, SENTRY_TYPE_UNTRUSTED, "public_channel",
                false);
    TEST_ASSERT_EQUAL_UINT64(0, S.evicted);
    ability(2 * SEC, 1000, SENTRY_TYPE_UNTRUSTED, "mem_phys", true);
    TEST_ASSERT_EQUAL_UINT32(1, count_rule(10));
}

/* When every entry holds live denials, the oldest goes, saying so. */
/* UT-M8-01 */
static void test_table_full_of_history(void)
{
    for (uint32_t k = 0; k <= SENTRY_PROCS; k++)
        ability(1 * SEC + k, 3000 + (int32_t)k, SENTRY_TYPE_UNTRUSTED, "mem_phys", true);
    TEST_ASSERT_EQUAL_UINT64(1, S.evicted);
    bool said = false;
    for (uint32_t i = 0; i < f.nrecs; i++)
        if (f.recs[i].type == EV_REPORT_DROPPED && f.recs[i].sev == SEV_HIGH &&
            strstr(f.recs[i].detail, "pid 3000") != NULL)
            said = true;
    TEST_ASSERT_TRUE(said);
}

/* Busy short-lived processes that hit the record cap do not fill the
 * table, even all in one second: an entry whose only history is a capped
 * count is reused, and the count is reported first (results11 and
 * results12: 146 and 96 "process table full" records for shell commands). */
/* UT-M8-01 */
static void test_capped_processes_do_not_fill_table(void)
{
    for (uint32_t k = 0; k < SENTRY_PROCS + 8u; k++)
        for (uint32_t j = 0; j <= SENTRY_LOW_PER_SEC; j++)
            ability(1 * SEC + (uint64_t)k * 100u + j, 4000 + (int32_t)k, SENTRY_TYPE_UNTRUSTED,
                    "public_channel", false);
    TEST_ASSERT_EQUAL_UINT64(0, S.evicted);
    uint32_t reported = 0;
    for (uint32_t i = 0; i < f.nrecs; i++)
        if (f.recs[i].type == EV_REPORT_DROPPED && strstr(f.recs[i].detail, "suppressed") != NULL)
            reported++;
    TEST_ASSERT_TRUE(reported >= 8u);
}

/* A record auditd refuses is dropped and reported, never left blocking the
 * queue; records behind it still reach the log. */
/* UT-M8-01 */
static void test_refused_record_does_not_block(void)
{
    f.append_fail = true;
    ability(1 * SEC, 1100, "navapp_t", "mem_phys", true); /* queued: auditd busy */
    f.append_st = GB_EINVAL;                              /* now auditd refuses */
    ability(2 * SEC, 1101, SENTRY_TYPE_UNTRUSTED, SENTRY_ABILITY_TRACE, true);
    sentry_tick(&S, 3 * SEC);
    TEST_ASSERT_EQUAL_UINT32(0, S.q_len);
    f.append_fail = false;
    f.append_st = GB_OK;
    ability(4 * SEC, 1102, SENTRY_TYPE_UNTRUSTED, SENTRY_ABILITY_TRACE, true);
    sentry_tick(&S, 5 * SEC);
    TEST_ASSERT_EQUAL_UINT32(1, count_rule(2));
    bool said = false;
    for (uint32_t i = 0; i < f.nrecs; i++)
        if (f.recs[i].type == EV_REPORT_DROPPED && strstr(f.recs[i].detail, "refused") != NULL)
            said = true;
    TEST_ASSERT_TRUE(said);
}

/* A report type auditd would refuse from sentryd is refused at the input. */
/* UT-M8-01 */
static void test_report_type_checked(void)
{
    const sentry_in_t r = in_report(SEC, GB_SRC_VAULTD, EV_FLOOD, 0, 1, "x_t");
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, sentry_input(&S, &r));
    TEST_ASSERT_EQUAL_UINT32(0, f.nrecs);
    S.bad_inputs = 0;
}

/* R05 is for anyone but keyd_t and sentryd_t, and only on the admin path;
 * an admin subtype sent to a data path is R04. */
/* UT-M8-01 */
static void test_r05_callers_and_path(void)
{
    report_admin(1 * SEC, GB_SUB_VAULT_UNLOCK, 20, SENTRY_TYPE_KEYD);
    report_admin(2 * SEC, GB_SUB_VAULT_HEARTBEAT, 21, SENTRY_TYPE_SELF);
    TEST_ASSERT_EQUAL_UINT32(0, rules_fired());
    TEST_ASSERT_EQUAL_UINT32(0, f.lockdowns);
    TEST_ASSERT_EQUAL_UINT32(2, f.nrecs); /* both still logged */
    report(3 * SEC, GB_SUB_VAULT_UNLOCK, 22, SENTRY_TYPE_UNTRUSTED);
    TEST_ASSERT_EQUAL_UINT32(BIT(4), rules_fired());
    TEST_ASSERT_EQUAL_UINT32(0, f.lockdowns);
}

/* Records wait behind queued ones even when auditd is back, until the
 * tick drains the queue in order. */
/* UT-M8-01 */
static void test_queue_keeps_order(void)
{
    f.append_fail = true;
    ability(1 * SEC, 1200, "navapp_t", "mem_phys", true);
    f.append_fail = false;
    ability(2 * SEC, 1201, "navapp_t", "mem_phys", true);
    TEST_ASSERT_EQUAL_UINT32(0, f.nrecs);
    sentry_tick(&S, 3 * SEC);
    TEST_ASSERT_EQUAL_INT32(1200, f.recs[0].pid);
    TEST_ASSERT_EQUAL_INT32(1201, f.recs[1].pid);
}

/* Nothing acts on pid 0 or 1, even of an app type. */
/* UT-M8-01 */
static void test_no_action_on_pid_0_or_1(void)
{
    path(1 * SEC, 0, SENTRY_TYPE_UNTRUSTED, "/dev/x", true);
    path(2 * SEC, 1, SENTRY_TYPE_UNTRUSTED, "/dev/y", true);
    TEST_ASSERT_EQUAL_UINT32(0, f.nacts);
    TEST_ASSERT_EQUAL_UINT32(2, count_rule(3));
}

/* A dead process's history does not pass to a new one with its pid. */
/* UT-M8-01 */
static void test_death_clears_history(void)
{
    for (uint64_t i = 0; i < 4; i++)
        ability(1 * SEC + i, 1300, "navapp_t", "mem_phys", true);
    proc_ev(SENTRY_IN_PROC_DEATH, 2 * SEC, 1300, "navapp_t");
    ability(3 * SEC, 1300, "navapp_t", "mem_phys", true);
    TEST_ASSERT_EQUAL_UINT32(0, count_rule(10));
}

/* A dead process's suppressed records are still reported. */
/* UT-M8-01 */
static void test_death_flushes_cap(void)
{
    for (uint32_t k = 0; k < 15; k++)
        ability(1 * SEC + k * MS, 1310, "navapp_t", "public_channel", false);
    proc_ev(SENTRY_IN_PROC_DEATH, 1 * SEC + 100 * MS, 1310, "navapp_t");
    TEST_ASSERT_EQUAL_UINT32(1, count_type(EV_REPORT_DROPPED));
    const gb_event_t *last = &f.recs[f.nrecs - 1u];
    TEST_ASSERT_TRUE(last->time_ns <= 1 * SEC + 100 * MS); /* never stamped in the future */
}

/* A pending lockdown keeps the first reason. */
/* UT-M8-01 */
static void test_pending_keeps_first_reason(void)
{
    f.lock_fail = true;
    report_admin(1 * SEC, GB_SUB_VAULT_LOCK, 1400, SENTRY_TYPE_UNTRUSTED);
    ability(2 * SEC, 1401, SENTRY_TYPE_UNTRUSTED, SENTRY_ABILITY_TRACE, true);
    f.lock_fail = false;
    sentry_tick(&S, 3 * SEC);
    TEST_ASSERT_EQUAL_UINT32(5, f.lock_reason[0]);
}

/* R10 needs the five strictly inside 10 s. */
/* UT-M8-01 */
static void test_r10_boundary(void)
{
    for (uint64_t i = 0; i < 4; i++)
        ability(1 * SEC + i * SEC, 1500, "navapp_t", "mem_phys", true);
    ability(11 * SEC, 1500, "navapp_t", "mem_phys", true); /* exactly 10 s */
    TEST_ASSERT_EQUAL_UINT32(0, count_rule(10));
    for (uint64_t i = 0; i < 4; i++)
        ability(20 * SEC + i * SEC, 1501, "navapp_t", "mem_phys", true);
    ability(30 * SEC - 1u, 1501, "navapp_t", "mem_phys", true);
    TEST_ASSERT_EQUAL_UINT32(1, count_rule(10));
}

/* A quiet second between two seconds over F ends the run, with no tick in
 * between. */
/* UT-M8-01 */
static void test_r11_quiet_second_no_tick(void)
{
    const uint32_t over[1] = {101};
    flood_second(10, over, 1);
    flood_second(12, over, 1);
    sentry_tick(&S, 13 * SEC);
    TEST_ASSERT_EQUAL_UINT32(0, count_rule(11));
}

/* One input stamped far in the future cannot stop the clock. */
/* UT-M8-01 */
static void test_future_stamp_bounded(void)
{
    sentry_tick(&S, 10 * SEC);
    ability(UINT64_MAX - 5u, 1600, "navapp_t", "public_channel", false);
    TEST_ASSERT_EQUAL_UINT64(10 * SEC + SENTRY_FUTURE_NS, f.recs[0].time_ns);
    sentry_tick(&S, 20 * SEC); /* the clock moves on with the ticks */
    const uint32_t over[1] = {101};
    flood_second(20, over, 1);
    flood_second(21, over, 1);
    sentry_tick(&S, 22 * SEC);
    TEST_ASSERT_EQUAL_UINT32(1, count_rule(11));
}

/* A kill that fails leaves the attacker running: the vaults lock. */
/* UT-M8-01 */
static void test_failed_kill_locks(void)
{
    f.act_fail = true;
    path(1 * SEC, 1700, SENTRY_TYPE_UNTRUSTED, "/dev/vault/nav", true);
    TEST_ASSERT_EQUAL_UINT32(1, f.lockdowns);
    TEST_ASSERT_EQUAL_UINT32(3, f.lock_reason[0]);
    f.act_fail = false;
}

/* A kill that finds the process already gone is not a failure: it is
 * logged as such and nothing locks. */
/* UT-M8-01 */
static void test_kill_of_gone_process(void)
{
    f.act_gone = true;
    path(1 * SEC, 1700, SENTRY_TYPE_UNTRUSTED, "/dev/vault/nav", true);
    f.act_gone = false;
    TEST_ASSERT_EQUAL_UINT32(0, f.lockdowns);
    bool seen = false;
    for (uint32_t i = 0; i < f.nrecs; i++) {
        TEST_ASSERT_NULL(strstr(f.recs[i].detail, "failed"));
        if (f.recs[i].type == EV_RESPONSE &&
            strcmp(f.recs[i].detail, "L3 kill not needed: process already gone") == 0)
            seen = true;
    }
    TEST_ASSERT_TRUE(seen);
}

/* A baseline handed in without the parser must hold NULs. */
/* UT-M8-01 */
static void test_init_checks_baseline_strings(void)
{
    sentry_env_t env = env_for(100);
    memset(env.baseline.app[0], 'a', GB_MAX_NAME);
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, sentry_init(&S, &env));
    env = env_for(100);
    env.baseline.n_app = SENTRY_BASE_MAX + 1u;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, sentry_init(&S, &env));
    env = env_for(100);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, sentry_init(&S, &env));
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_r01_denied_ability);
    RUN_TEST(test_refused_devctl);
    RUN_TEST(test_degraded_is_logged);
    RUN_TEST(test_allowed_ability_is_l0);
    RUN_TEST(test_r02_trace_grab);
    RUN_TEST(test_r02_allowed_and_self);
    RUN_TEST(test_r02_platform_culprit_not_killed);
    RUN_TEST(test_r03_path_attach);
    RUN_TEST(test_r04_class_denied);
    RUN_TEST(test_r05_admin_by_non_keyd);
    RUN_TEST(test_other_reports_forwarded);
    RUN_TEST(test_r06_unexpected_process);
    RUN_TEST(test_r07_untrusted_exec);
    RUN_TEST(test_r09_service_died);
    RUN_TEST(test_r09_restart_limit);
    RUN_TEST(test_r10_probing_burst);
    RUN_TEST(test_r10_not_spread_out);
    RUN_TEST(test_r10_mixed_denials);
    RUN_TEST(test_r11_flood);
    RUN_TEST(test_r11_thresholds);
    RUN_TEST(test_r12_drop_gap);
    RUN_TEST(test_stream_s3);
    RUN_TEST(test_stream_s5);
    RUN_TEST(test_stream_s6);
    RUN_TEST(test_record_cap);
    RUN_TEST(test_auditd_down);
    RUN_TEST(test_queue_full);
    RUN_TEST(test_lockdown_retry);
    RUN_TEST(test_time_clamped);
    RUN_TEST(test_pid_reuse);
    RUN_TEST(test_bad_inputs);
    RUN_TEST(test_init_refusals);
    RUN_TEST(test_baseline_parse);
    RUN_TEST(test_r10_table_flush_attack);
    RUN_TEST(test_table_full_of_history);
    RUN_TEST(test_refused_record_does_not_block);
    RUN_TEST(test_report_type_checked);
    RUN_TEST(test_r05_callers_and_path);
    RUN_TEST(test_queue_keeps_order);
    RUN_TEST(test_no_action_on_pid_0_or_1);
    RUN_TEST(test_death_clears_history);
    RUN_TEST(test_death_flushes_cap);
    RUN_TEST(test_pending_keeps_first_reason);
    RUN_TEST(test_r10_boundary);
    RUN_TEST(test_r11_quiet_second_no_tick);
    RUN_TEST(test_future_stamp_bounded);
    RUN_TEST(test_failed_kill_locks);
    RUN_TEST(test_kill_of_gone_process);
    RUN_TEST(test_capped_processes_do_not_fill_table);
    RUN_TEST(test_r11_flood_non_app_named_only);
    RUN_TEST(test_monitor_pipeline_uses_not_logged);
    RUN_TEST(test_reports_not_capped_with_caller);
    RUN_TEST(test_r11_skips_monitor_pipeline);
    RUN_TEST(test_init_checks_baseline_strings);
    return UNITY_END();
}
