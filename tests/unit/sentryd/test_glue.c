/*
 * test_glue.c - sentryd's QNX side, the parts without QNX (sentryd_glue.c).
 * Tab 7: UT-M9-03 (devctl serve path, libsecpolev event mapping, event
 * times, pid table, input queue, stopped processes, boot counter, baseline
 * file, command line).
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "gbrm.h"
#include "sentryd.h"
#include "sentryd_glue.h"
#include "unity.h"

#define SEC SENTRY_SEC_NS
#define MS  1000000ull

/* ---- a core with fakes, as in test_sentryd.c ---- */

#define MAX_RECS 256u

static struct {
    gb_event_t recs[MAX_RECS];
    uint32_t nrecs;
    uint64_t seq;
} f;

static sentry_t S;
static sentry_srv_stats_t ST;

static gb_status_t fake_append(void *ctx, const gb_event_t *e, uint64_t *seq)
{
    (void)ctx;
    if (f.nrecs < MAX_RECS)
        f.recs[f.nrecs++] = *e;
    *seq = ++f.seq;
    return GB_OK;
}

static gb_status_t fake_lockdown(void *ctx, uint32_t reason, uint64_t event_seq)
{
    (void)ctx;
    (void)reason;
    (void)event_seq;
    return GB_OK;
}

static gb_status_t fake_act(void *ctx, uint32_t level, int32_t pid, const char *sec_type)
{
    (void)ctx;
    (void)level;
    (void)pid;
    (void)sec_type;
    return GB_OK;
}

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

static const char BASELINE[] = "service sentryd_t\n"
                               "service canaryd_t\n"
                               "start ui_t\n"
                               "app navapp_t\n";

void setUp(void)
{
    memset(&f, 0, sizeof f);
    memset(&ST, 0, sizeof ST);
    sentry_env_t env;
    memset(&env, 0, sizeof env);
    env.append = fake_append;
    env.lockdown = fake_lockdown;
    env.act = fake_act;
    env.heartbeat = fake_heartbeat;
    env.monitor_start = fake_monitor_start;
    env.monitor_flush = fake_flush;
    env.period_ns = GB_PERIOD_NS;
    env.boot = 1;
    env.flood_per_sec = 100;
    uint32_t bad = 0;
    TEST_ASSERT_EQUAL_UINT32(
        GB_OK, sentry_baseline_parse(&env.baseline, BASELINE, strlen(BASELINE), &bad));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, sentry_init(&S, &env));
}

void tearDown(void) {}

/* ---- helpers ---- */

static uint8_t IN[GB_WIRE_MAX];
static uint8_t OUT[GB_WIRE_MAX];

/* The client's devctl buffer: the message, then zeros up to GB_WIRE_MAX. */
static void wire_of(const gb_msg_t *m)
{
    memset(IN, 0, sizeof IN);
    size_t n = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbp_encode(m, IN, sizeof IN, &n));
}

static void wire_empty(void)
{
    gb_msg_t m;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbp_init(&m, GB_MT_EMPTY_REQ));
    wire_of(&m);
}

static void wire_tick(uint64_t seq)
{
    gb_msg_t m;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbp_init(&m, GB_MT_TICK));
    m.u.tick.seq = seq;
    wire_of(&m);
}

static void wire_report(uint32_t source, const char *caller)
{
    gb_msg_t m;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbp_init(&m, GB_MT_EVENT));
    m.u.event.type = EV_LOGIN_FAIL;
    m.u.event.sev = SEV_MEDIUM;
    m.u.event.source = source;
    m.u.event.pid = 77;
    (void)snprintf(m.u.event.sec_type, sizeof m.u.event.sec_type, "%s", caller);
    wire_of(&m);
}

static sentry_call_t call_of(enum gb_path path, uint8_t sub, const char *type, int32_t pid)
{
    sentry_call_t c;
    memset(&c, 0, sizeof c);
    c.path = path;
    c.sub = sub;
    c.role = gbrm_role_from_type(type);
    c.pid = pid;
    c.sec_type = type;
    c.proc_name = "client";
    return c;
}

static int serve(const sentry_call_t *c, size_t nbytes, size_t *out_len, uint64_t now)
{
    return sentry_serve(&S, c, IN, nbytes, OUT, sizeof OUT, out_len, now, &ST);
}

static const gb_event_t *last_rule(uint32_t rule)
{
    for (uint32_t i = f.nrecs; i > 0u; i--)
        if (f.recs[i - 1u].rule_id == rule && f.recs[i - 1u].type != EV_RESPONSE)
            return &f.recs[i - 1u];
    return NULL;
}

static gb_status_t gate_no(void *ctx, uint8_t sub)
{
    (void)ctx;
    (void)sub;
    return GB_EPERM;
}

static gb_status_t gate_yes(void *ctx, uint8_t sub)
{
    int *calls = ctx;
    (*calls)++;
    TEST_ASSERT_EQUAL_UINT8(GB_SUB_SENTRY_CANARY_TICK, sub);
    return GB_OK;
}

/* ---- serve path ---- */

/* UT-M9-03: every status goes back as tab 3's errno */
static void test_errno_table(void)
{
    TEST_ASSERT_EQUAL_INT(0, sentry_errno_of(GB_OK));
    TEST_ASSERT_EQUAL_INT(EINVAL, sentry_errno_of(GB_EINVAL));
    TEST_ASSERT_EQUAL_INT(EPERM, sentry_errno_of(GB_EPERM));
    TEST_ASSERT_EQUAL_INT(EACCES, sentry_errno_of(GB_ELOCKED));
    TEST_ASSERT_EQUAL_INT(ENOENT, sentry_errno_of(GB_ENOENT));
    TEST_ASSERT_EQUAL_INT(ENOSPC, sentry_errno_of(GB_EFULL));
    TEST_ASSERT_EQUAL_INT(EIO, sentry_errno_of(GB_ECRYPTO));
    TEST_ASSERT_EQUAL_INT(EBUSY, sentry_errno_of(GB_EBUSY));
    TEST_ASSERT_EQUAL_INT(EPROTO, sentry_errno_of(GB_EVERSION));
    TEST_ASSERT_EQUAL_INT(EAGAIN, sentry_errno_of(GB_ELOCKOUT));
    TEST_ASSERT_EQUAL_INT(EINVAL, sentry_errno_of(GB_STATUS_COUNT));
}

/* a call that never reached the server keeps the record queued; a
 * server's answer is taken as it came */
/* UT-M9-03 */
static void test_client_status(void)
{
    TEST_ASSERT_EQUAL_UINT32(GB_OK, sentry_client_status(GB_OK, 0, true, false));
    TEST_ASSERT_EQUAL_UINT32(GB_EPERM, sentry_client_status(GB_EPERM, EPERM, true, false));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, sentry_client_status(GB_EINVAL, EINVAL, true, false));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, sentry_client_status(GB_EINVAL, 0, true, false));
    TEST_ASSERT_EQUAL_UINT32(GB_ELOCKED, sentry_client_status(GB_ELOCKED, EACCES, true, false));
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, sentry_client_status(GB_ENOENT, ENOENT, false, false));
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, sentry_client_status(GB_EPERM, EACCES, false, false));
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, sentry_client_status(GB_EINVAL, 0, true, true));
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, sentry_client_status(GB_EINVAL, EBADF, true, false));
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, sentry_client_status(GB_EINVAL, ESRCH, true, false));
    static const int listed[] = {ENOSPC, EIO, EBUSY, EPROTO, EAGAIN, ENOENT};
    for (size_t i = 0; i < sizeof listed / sizeof listed[0]; i++)
        TEST_ASSERT_EQUAL_UINT32(GB_EFULL, sentry_client_status(GB_EFULL, listed[i], true, false));
}

/* UT-M9-03: SENTRY_STATUS from ui_t is answered with the monitor's state */
static void test_status_served(void)
{
    wire_empty();
    const sentry_call_t c = call_of(GB_PATH_SENTRY_STATUS, GB_SUB_SENTRY_STATUS, "ui_t", 40);
    size_t n = 0;
    TEST_ASSERT_EQUAL_INT(0, serve(&c, sizeof IN, &n, 1 * SEC));
    gb_msg_t rep;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbp_decode(OUT, n, &rep));
    TEST_ASSERT_EQUAL_UINT16(GB_MT_SENTRY_STATUS, rep.u.h.type);
    TEST_ASSERT_EQUAL_UINT32(GB_MON_BLIND, rep.u.sentry_status.state); /* not proven yet */
    TEST_ASSERT_EQUAL_UINT64(1, ST.served);
    TEST_ASSERT_EQUAL_UINT32(0, f.nrecs);
}

/* a caller with no role is refused at step 4 and the refusal
 * reaches the rules (R01) with the caller's pid and type */
/* UT-M9-03 */
static void test_wrong_caller_refused_and_reported(void)
{
    wire_empty();
    const sentry_call_t c = call_of(GB_PATH_SENTRY_STATUS, GB_SUB_SENTRY_STATUS, "navapp_t", 41);
    size_t n = 99;
    TEST_ASSERT_EQUAL_INT(EPERM, serve(&c, sizeof IN, &n, 1 * SEC));
    TEST_ASSERT_EQUAL_size_t(0, n);
    TEST_ASSERT_EQUAL_UINT64(1, ST.refused);
    const gb_event_t *e = last_rule(1);
    TEST_ASSERT_NOT_NULL(e);
    TEST_ASSERT_EQUAL_INT32(41, e->pid);
    TEST_ASSERT_EQUAL_STRING("navapp_t", e->sec_type);
    TEST_ASSERT_EQUAL_STRING("client", e->proc_name);
    TEST_ASSERT_EQUAL_STRING("devctl SENTRY_STATUS step 4 refused", e->detail);
}

/* UT-M9-03: a command on the wrong path is step 3, and is reported */
static void test_wrong_path_reported(void)
{
    wire_tick(5);
    const sentry_call_t c =
        call_of(GB_PATH_SENTRY_STATUS, GB_SUB_SENTRY_CANARY_TICK, "canaryd_t", 42);
    size_t n = 0;
    TEST_ASSERT_EQUAL_INT(EINVAL, serve(&c, sizeof IN, &n, 1 * SEC));
    TEST_ASSERT_EQUAL_UINT64(1, ST.refused);
    TEST_ASSERT_EQUAL_STRING("devctl SENTRY_CANARY_TICK step 3 refused", last_rule(1)->detail);
}

/* UT-M9-03: steps 1 and 2 are only counted: no record */
static void test_malformed_only_counted(void)
{
    const sentry_call_t c = call_of(GB_PATH_SENTRY_STATUS, GB_SUB_SENTRY_STATUS, "ui_t", 43);
    size_t n = 0;
    wire_empty();
    TEST_ASSERT_EQUAL_INT(EINVAL, serve(&c, 4, &n, 1 * SEC)); /* shorter than a header */
    wire_empty();
    IN[0] = 9; /* version */
    TEST_ASSERT_EQUAL_INT(EPROTO, serve(&c, sizeof IN, &n, 1 * SEC));
    wire_empty();
    IN[4] = 0xFF; /* a length beyond what arrived */
    IN[5] = 0xFF;
    TEST_ASSERT_EQUAL_INT(EINVAL, serve(&c, sizeof IN, &n, 1 * SEC));
    TEST_ASSERT_EQUAL_UINT64(3, ST.malformed);
    TEST_ASSERT_EQUAL_UINT64(0, ST.refused);
    TEST_ASSERT_EQUAL_UINT32(0, f.nrecs);
    /* a buffer longer than any Glovebox devctl is read only that far */
    wire_empty();
    TEST_ASSERT_EQUAL_INT(
        0, sentry_serve(&S, &c, IN, (size_t)GB_WIRE_MAX + 100u, OUT, sizeof OUT, &n, 1 * SEC, &ST));
}

/* SENTRY_REPORT from keyd goes to the rules; speaking as vaultd
 * is step 5 */
/* UT-M9-03 */
static void test_report_served(void)
{
    const sentry_call_t c = call_of(GB_PATH_SENTRY_REPORT, GB_SUB_SENTRY_REPORT, "keyd_t", 44);
    size_t n = 0;
    wire_report(GB_SRC_KEYD, "ui_t");
    TEST_ASSERT_EQUAL_INT(0, serve(&c, sizeof IN, &n, 1 * SEC));
    gb_msg_t rep;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbp_decode(OUT, n, &rep));
    TEST_ASSERT_EQUAL_UINT16(GB_MT_STATUS_REP, rep.u.h.type);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, rep.u.status_rep.st);
    TEST_ASSERT_EQUAL_UINT32(1, f.nrecs);
    TEST_ASSERT_EQUAL_UINT32(EV_LOGIN_FAIL, f.recs[0].type);
    TEST_ASSERT_EQUAL_UINT32(GB_SRC_KEYD, f.recs[0].source);

    wire_report(GB_SRC_VAULTD, "ui_t");
    TEST_ASSERT_EQUAL_INT(EINVAL, serve(&c, sizeof IN, &n, 2 * SEC));
    TEST_ASSERT_EQUAL_STRING("devctl SENTRY_REPORT step 5 refused", last_rule(1)->detail);
}

/* a canary tick passes the gate (the policy check) before the
 * core; a gate that says no is a refusal; a stale seq is the core's no */
/* UT-M9-03 */
static void test_canary_gate(void)
{
    sentry_call_t c = call_of(GB_PATH_SENTRY_CANARY, GB_SUB_SENTRY_CANARY_TICK, "canaryd_t", 45);
    size_t n = 0;
    int calls = 0;
    c.gate = gate_yes;
    c.gate_ctx = &calls;
    wire_tick(10);
    TEST_ASSERT_EQUAL_INT(0, serve(&c, sizeof IN, &n, 1 * SEC));
    TEST_ASSERT_EQUAL_INT(1, calls);
    TEST_ASSERT_EQUAL_UINT64(10, S.tick_seq);
    /* the same seq again: the core refuses it, no rule */
    TEST_ASSERT_EQUAL_INT(EINVAL, serve(&c, sizeof IN, &n, 2 * SEC));
    TEST_ASSERT_EQUAL_UINT64(1, ST.failed);
    TEST_ASSERT_NULL(last_rule(1));
    S.bad_inputs = 0;
    /* the policy says no */
    c.gate = gate_no;
    wire_tick(11);
    TEST_ASSERT_EQUAL_INT(EPERM, serve(&c, sizeof IN, &n, 3 * SEC));
    TEST_ASSERT_EQUAL_STRING("devctl SENTRY_CANARY_TICK permission refused", last_rule(1)->detail);
    TEST_ASSERT_EQUAL_UINT64(10, S.tick_seq);
    /* a refused caller never reaches the gate */
    calls = 0;
    c = call_of(GB_PATH_SENTRY_CANARY, GB_SUB_SENTRY_CANARY_TICK, "ui_t", 46);
    c.gate = gate_yes;
    c.gate_ctx = &calls;
    TEST_ASSERT_EQUAL_INT(EPERM, serve(&c, sizeof IN, &n, 4 * SEC));
    TEST_ASSERT_EQUAL_INT(0, calls);
}

/* UT-M9-03: unknown subtypes and missing arguments */
static void test_serve_edges(void)
{
    wire_empty();
    sentry_call_t c = call_of(GB_PATH_SENTRY_STATUS, 0x42, "ui_t", 0);
    c.sec_type = NULL;
    c.proc_name = NULL;
    size_t n = 0;
    TEST_ASSERT_EQUAL_INT(EINVAL, serve(&c, sizeof IN, &n, 1 * SEC));
    TEST_ASSERT_EQUAL_STRING("devctl 0x42 step 3 refused", last_rule(1)->detail);
    TEST_ASSERT_EQUAL_STRING("", last_rule(1)->sec_type);
    TEST_ASSERT_EQUAL_INT(EINVAL, sentry_serve(NULL, &c, IN, 8, OUT, sizeof OUT, &n, 0, &ST));
    TEST_ASSERT_EQUAL_INT(EINVAL, sentry_serve(&S, NULL, IN, 8, OUT, sizeof OUT, &n, 0, &ST));
    TEST_ASSERT_EQUAL_INT(EINVAL, sentry_serve(&S, &c, NULL, 8, OUT, sizeof OUT, &n, 0, &ST));
    TEST_ASSERT_EQUAL_INT(EINVAL, sentry_serve(&S, &c, IN, 8, NULL, sizeof OUT, &n, 0, &ST));
    TEST_ASSERT_EQUAL_INT(EINVAL, sentry_serve(&S, &c, IN, 8, OUT, sizeof OUT, NULL, 0, &ST));
    TEST_ASSERT_EQUAL_INT(EINVAL, sentry_serve(&S, &c, IN, 8, OUT, sizeof OUT, &n, 0, NULL));
    /* a reply that does not fit is not sent */
    c = call_of(GB_PATH_SENTRY_STATUS, GB_SUB_SENTRY_STATUS, "ui_t", 47);
    TEST_ASSERT_EQUAL_INT(EINVAL, sentry_serve(&S, &c, IN, sizeof IN, OUT, 8, &n, 2 * SEC, &ST));
    TEST_ASSERT_EQUAL_size_t(0, n);
}

/* ---- libsecpolev events ---- */

static sentry_raw_t raw(uint32_t kind, const char *ptype, const char *name, bool denied)
{
    sentry_raw_t r;
    memset(&r, 0, sizeof r);
    r.kind = kind;
    r.pid = 300;
    r.ptype = ptype;
    r.pname = "proc";
    r.name = name;
    r.denied = denied;
    r.time_ns = 7 * SEC;
    return r;
}

/* UT-M9-03: abilities, attaches and links become rule inputs as they came */
static void test_map_ability_and_paths(void)
{
    sentry_in_t in;
    sentry_raw_t r = raw(SENTRY_RAW_ABILITY, "navapp_t", "trace", true);
    TEST_ASSERT_TRUE(sentry_map_event(&r, &in));
    TEST_ASSERT_EQUAL_UINT32(SENTRY_IN_ABILITY, in.kind);
    TEST_ASSERT_EQUAL_STRING("trace", in.what);
    TEST_ASSERT_EQUAL_STRING("navapp_t", in.sec_type);
    TEST_ASSERT_EQUAL_STRING("proc", in.proc_name);
    TEST_ASSERT_EQUAL_INT32(300, in.pid);
    TEST_ASSERT_TRUE(in.denied);
    TEST_ASSERT_EQUAL_UINT64(7 * SEC, in.time_ns);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, sentry_input(&S, &in));

    r = raw(SENTRY_RAW_ATTACH, "navapp_t", "/dev/vault/admin", true);
    TEST_ASSERT_TRUE(sentry_map_event(&r, &in));
    TEST_ASSERT_EQUAL_UINT32(SENTRY_IN_PATH, in.kind);
    TEST_ASSERT_EQUAL_STRING("/dev/vault/admin", in.what);
    r.kind = SENTRY_RAW_LINK;
    TEST_ASSERT_TRUE(sentry_map_event(&r, &in));
    TEST_ASSERT_EQUAL_UINT32(SENTRY_IN_PATH, in.kind);

    /* an event with no name is no input */
    r = raw(SENTRY_RAW_ABILITY, "navapp_t", NULL, true);
    TEST_ASSERT_FALSE(sentry_map_event(&r, &in));
    r = raw(SENTRY_RAW_ATTACH, "navapp_t", "", true);
    TEST_ASSERT_FALSE(sentry_map_event(&r, &in));
    r = raw(SENTRY_RAW_OTHER, "navapp_t", "x", true);
    TEST_ASSERT_FALSE(sentry_map_event(&r, &in));
    TEST_ASSERT_FALSE(sentry_map_event(NULL, &in));
    TEST_ASSERT_FALSE(sentry_map_event(&r, NULL));
}

/* only canaryd's allowed check on sentryd's own type is the canary, whatever
 * class and permission libsecpolev names (QNX 8.0 misnames them); a denied
 * one or anyone else's on sentryd's type is R01; checks on other object
 * types are the servers' to report */
/* UT-M9-03 */
static void test_map_custom(void)
{
    sentry_in_t in;
    sentry_raw_t r = raw(SENTRY_RAW_CUSTOM, "canaryd_t", NULL, false);
    r.cls = "glovebox_canary";
    r.perm = "tick";
    r.otype = "sentryd_t";
    TEST_ASSERT_TRUE(sentry_map_event(&r, &in));
    TEST_ASSERT_EQUAL_UINT32(SENTRY_IN_CANARY, in.kind);
    TEST_ASSERT_EQUAL_STRING("canaryd_t", in.sec_type);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, sentry_input(&S, &in));

    /* the names seen on the target for a tick, and none at all */
    static const char *const names[][2] = {{"audit", "append"}, {NULL, NULL}};
    for (size_t i = 0; i < sizeof names / sizeof names[0]; i++) {
        r = raw(SENTRY_RAW_CUSTOM, "canaryd_t", NULL, false);
        r.cls = names[i][0];
        r.perm = names[i][1];
        r.otype = "sentryd_t";
        TEST_ASSERT_TRUE(sentry_map_event(&r, &in));
        TEST_ASSERT_EQUAL_UINT32(SENTRY_IN_CANARY, in.kind);
    }

    static const struct {
        const char *ptype, *otype;
        bool denied;
        const char *detail;
    } bad[] = {{"canaryd_t", "sentryd_t", true, "canary tick check denied"},
               {"navapp_t", "sentryd_t", false, "canary tick from another type"},
               {"navapp_t", "sentryd_t", true, "canary tick check denied"}};
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        r = raw(SENTRY_RAW_CUSTOM, bad[i].ptype, NULL, bad[i].denied);
        r.cls = "glovebox_canary";
        r.perm = "tick";
        r.otype = bad[i].otype;
        TEST_ASSERT_TRUE(sentry_map_event(&r, &in));
        TEST_ASSERT_EQUAL_UINT32(SENTRY_IN_REFUSED, in.kind);
        TEST_ASSERT_EQUAL_STRING(bad[i].detail, in.what);
        /* it reaches R01 with that detail */
        TEST_ASSERT_EQUAL_UINT32(GB_OK, sentry_input(&S, &in));
        const gb_event_t *e = last_rule(1);
        TEST_ASSERT_NOT_NULL(e);
        TEST_ASSERT_EQUAL_STRING(bad[i].detail, e->detail);
        TEST_ASSERT_EQUAL_STRING(bad[i].ptype, e->sec_type);
    }
    /* another server's check, or none named: not for sentryd, even when
     * libsecpolev names it as a canary tick */
    static const struct {
        const char *ptype, *otype, *cls, *perm;
    } other[] = {{"navapp_t", "vaultd_t", "vault", "nav_read"},
                 {"navapp_t", "vaultd_t", "glovebox_canary", "tick"},
                 {"canaryd_t", "vaultd_t", "glovebox_canary", "tick"},
                 {"canaryd_t", "navapp_t", "glovebox_canary", "tick"},
                 {"canaryd_t", NULL, "glovebox_canary", "tick"}};
    for (size_t i = 0; i < sizeof other / sizeof other[0]; i++) {
        r = raw(SENTRY_RAW_CUSTOM, other[i].ptype, NULL, false);
        r.cls = other[i].cls;
        r.perm = other[i].perm;
        r.otype = other[i].otype;
        TEST_ASSERT_FALSE(sentry_map_event(&r, &in));
    }
}

/* a type that does not fit is unknown, never cut into another
 * type; names are cut; a bad pid is 0 */
/* UT-M9-03 */
static void test_map_long_strings(void)
{
    char longtype[GB_MAX_NAME + 8];
    memset(longtype, 'a', sizeof longtype - 3u);
    memcpy(longtype + sizeof longtype - 3u, "_t", 3);
    char longname[200];
    memset(longname, 'n', sizeof longname - 1u);
    longname[sizeof longname - 1u] = '\0';
    sentry_raw_t r = raw(SENTRY_RAW_CUSTOM, longtype, NULL, false);
    r.cls = "glovebox_canary";
    r.perm = "tick";
    r.pname = longname;
    r.pid = -5;
    sentry_in_t in;
    r.otype = "sentryd_t";
    TEST_ASSERT_TRUE(sentry_map_event(&r, &in));
    TEST_ASSERT_EQUAL_UINT32(SENTRY_IN_REFUSED, in.kind); /* not the canary */
    TEST_ASSERT_EQUAL_STRING("", in.sec_type);
    TEST_ASSERT_EQUAL_size_t(GB_MAX_NAME - 1u, strlen(in.proc_name));
    TEST_ASSERT_EQUAL_INT32(0, in.pid);
    r = raw(SENTRY_RAW_ATTACH, NULL, longname, true);
    r.pname = NULL;
    TEST_ASSERT_TRUE(sentry_map_event(&r, &in));
    TEST_ASSERT_EQUAL_size_t(GB_MAX_NAME - 1u, strlen(in.what));
    TEST_ASSERT_EQUAL_STRING("", in.sec_type);
    TEST_ASSERT_EQUAL_STRING("", in.proc_name);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, sentry_input(&S, &in));
}

/* UT-M9-03: an event's time is now minus its age in cycles */
static void test_event_time(void)
{
    const uint64_t cps = 2500000000ull; /* 2.5 GHz */
    /* 250 ms old */
    TEST_ASSERT_EQUAL_UINT64(10 * SEC - 250 * MS,
                             sentry_event_time(10 * SEC, 100 * cps, 100 * cps - cps / 4u, cps));
    /* 3.5 s old */
    TEST_ASSERT_EQUAL_UINT64(
        10 * SEC - 3500 * MS,
        sentry_event_time(10 * SEC, 100 * cps, 100 * cps - 3u * cps - cps / 2u, cps));
    /* no stamp, a stamp from the future, no clock rate: now */
    TEST_ASSERT_EQUAL_UINT64(10 * SEC, sentry_event_time(10 * SEC, 5, UINT64_MAX, cps));
    TEST_ASSERT_EQUAL_UINT64(10 * SEC, sentry_event_time(10 * SEC, 5, 6, cps));
    TEST_ASSERT_EQUAL_UINT64(10 * SEC, sentry_event_time(10 * SEC, 5, 1, 0));
    /* older than the clock: 0 */
    TEST_ASSERT_EQUAL_UINT64(0, sentry_event_time(1 * SEC, 100 * cps, 50 * cps, cps));
    TEST_ASSERT_EQUAL_UINT64(0, sentry_event_time(1 * SEC, 100 * cps, 100 * cps - cps - 1u, cps));
    /* a clock rate too large to multiply: still right to the nanosecond scale */
    const uint64_t big = 40000000000ull; /* 40 G cycles/s */
    TEST_ASSERT_EQUAL_UINT64(10 * SEC - 500 * MS,
                             sentry_event_time(10 * SEC, 100 * big, 100 * big - big / 2u, big));
}

/* ---- pid table, queue, stop list ---- */

/* UT-M9-03: the pid table keeps type and name until the death takes them */
static void test_pidmap(void)
{
    static sentry_pidmap_t m;
    sentry_pidmap_init(&m);
    sentry_pident_t e;
    sentry_pidmap_put(&m, 10, "navapp_t", "navapp");
    sentry_pidmap_put(&m, 11, NULL, NULL);
    sentry_pidmap_put(&m, 0, "x_t", "zero"); /* ignored */
    sentry_pidmap_put(&m, -3, "x_t", "neg"); /* ignored */
    sentry_pidmap_put(NULL, 12, "x_t", "x"); /* ignored */
    TEST_ASSERT_EQUAL_UINT32(2, m.n);
    TEST_ASSERT_TRUE(sentry_pidmap_get(&m, 10, &e));
    TEST_ASSERT_EQUAL_STRING("navapp_t", e.sec_type);
    TEST_ASSERT_EQUAL_STRING("navapp", e.proc_name);
    TEST_ASSERT_TRUE(sentry_pidmap_get(&m, 11, &e));
    TEST_ASSERT_EQUAL_STRING("", e.sec_type);
    sentry_pidmap_put(&m, 10, "phonesync_t", "phonesync"); /* pid reused */
    TEST_ASSERT_EQUAL_UINT32(2, m.n);
    TEST_ASSERT_TRUE(sentry_pidmap_take(&m, 10, &e));
    TEST_ASSERT_EQUAL_STRING("phonesync_t", e.sec_type);
    TEST_ASSERT_FALSE(sentry_pidmap_get(&m, 10, &e));
    TEST_ASSERT_FALSE(sentry_pidmap_take(&m, 10, &e));
    TEST_ASSERT_TRUE(sentry_pidmap_get(&m, 11, &e));
    TEST_ASSERT_FALSE(sentry_pidmap_get(NULL, 11, &e));
    TEST_ASSERT_FALSE(sentry_pidmap_get(&m, 11, NULL));

    /* full: the oldest goes, and it is counted */
    sentry_pidmap_init(&m);
    for (int32_t p = 1; p <= (int32_t)SENTRY_PIDMAP; p++)
        sentry_pidmap_put(&m, p, "a_t", "a");
    sentry_pidmap_put(&m, 1, "a_t", "a"); /* refreshed: no longer the oldest */
    sentry_pidmap_put(&m, 5000, "b_t", "b");
    TEST_ASSERT_EQUAL_UINT64(1, m.evicted);
    TEST_ASSERT_TRUE(sentry_pidmap_get(&m, 1, &e));
    TEST_ASSERT_FALSE(sentry_pidmap_get(&m, 2, &e));
    TEST_ASSERT_TRUE(sentry_pidmap_get(&m, 5000, &e));
}

/* UT-M9-03: the input queue keeps order and counts what it could not hold */
static void test_input_queue(void)
{
    static sentry_inq_t q;
    sentry_inq_init(&q);
    sentry_in_t in;
    memset(&in, 0, sizeof in);
    for (uint32_t i = 0; i < SENTRY_INQ; i++) {
        in.pid = (int32_t)i;
        TEST_ASSERT_TRUE(sentry_inq_push(&q, &in));
    }
    TEST_ASSERT_FALSE(sentry_inq_push(&q, &in));
    TEST_ASSERT_FALSE(sentry_inq_push(&q, &in));
    TEST_ASSERT_EQUAL_UINT64(2, q.overflow);
    sentry_in_t out;
    TEST_ASSERT_TRUE(sentry_inq_pop(&q, &out));
    TEST_ASSERT_EQUAL_INT32(0, out.pid);
    in.pid = 99999;
    TEST_ASSERT_TRUE(sentry_inq_push(&q, &in)); /* wraps */
    for (uint32_t i = 1; i < SENTRY_INQ; i++) {
        TEST_ASSERT_TRUE(sentry_inq_pop(&q, &out));
        TEST_ASSERT_EQUAL_INT32((int32_t)i, out.pid);
    }
    TEST_ASSERT_TRUE(sentry_inq_pop(&q, &out));
    TEST_ASSERT_EQUAL_INT32(99999, out.pid);
    TEST_ASSERT_FALSE(sentry_inq_pop(&q, &out));
}

/* review S5: a snapshot read before a death or a create pulse never
 * overrides them: a dead process is not put back, a new one keeps the type
 * its pulse gave. */
/* UT-M9-03 */
static void test_pidmap_snapshot_after_death(void)
{
    static sentry_pidmap_t m;
    sentry_pidmap_init(&m);
    sentry_pident_t e;
    sentry_pidmap_put(&m, 20, "navapp_t", "navapp");
    sentry_pidmap_put(&m, 21, "navapp_t", "navapp");
    const uint64_t mark = sentry_pidmap_mark(&m);          /* the snapshot begins */
    TEST_ASSERT_TRUE(sentry_pidmap_take(&m, 20, &e));      /* 20 dies meanwhile */
    TEST_ASSERT_FALSE(sentry_pidmap_take(&m, 30, &e));     /* 30 too, never seen */
    sentry_pidmap_put(&m, 22, "phonesync_t", "phonesync"); /* 22 is created */
    sentry_pidmap_put_since(&m, mark, 20, "navapp_t", "navapp");
    sentry_pidmap_put_since(&m, mark, 30, "x_t", "x");
    sentry_pidmap_put_since(&m, mark, 22, "old_t", "old");
    sentry_pidmap_put_since(&m, mark, 21, "navapp_t", "navapp2"); /* nothing newer */
    sentry_pidmap_put_since(&m, mark, 23, "y_t", "y");            /* a new entry */
    TEST_ASSERT_FALSE(sentry_pidmap_get(&m, 20, &e));
    TEST_ASSERT_FALSE(sentry_pidmap_get(&m, 30, &e));
    TEST_ASSERT_TRUE(sentry_pidmap_get(&m, 22, &e));
    TEST_ASSERT_EQUAL_STRING("phonesync_t", e.sec_type);
    TEST_ASSERT_TRUE(sentry_pidmap_get(&m, 21, &e));
    TEST_ASSERT_EQUAL_STRING("navapp2", e.proc_name);
    TEST_ASSERT_TRUE(sentry_pidmap_get(&m, 23, &e));
    /* the pid comes back with a create pulse: it is known again */
    sentry_pidmap_put(&m, 20, "navapp_t", "navapp");
    TEST_ASSERT_TRUE(sentry_pidmap_get(&m, 20, &e));
    /* the next snapshot, begun after the death, may put it */
    TEST_ASSERT_TRUE(sentry_pidmap_take(&m, 30, &e) == false);
    const uint64_t mark2 = sentry_pidmap_mark(&m);
    sentry_pidmap_put_since(&m, mark2, 30, "x_t", "x");
    TEST_ASSERT_TRUE(sentry_pidmap_get(&m, 30, &e));
    sentry_pidmap_put_since(NULL, mark2, 31, "x_t", "x"); /* ignored */
}

/* UT-M9-03: an L2 stop is listed until its time; a full list refuses */
static void test_stop_list(void)
{
    static sentry_stoplist_t l;
    memset(&l, 0, sizeof l);
    sentry_stop_t out[SENTRY_STOPPED];
    TEST_ASSERT_TRUE(sentry_stop_add(&l, 50, "navapp_t", 5 * SEC));
    TEST_ASSERT_TRUE(sentry_stop_add(&l, 51, "navapp_t", 6 * SEC));
    TEST_ASSERT_TRUE(sentry_stop_add(&l, 50, "navapp_t", 4 * SEC)); /* keeps the later time */
    TEST_ASSERT_FALSE(sentry_stop_add(&l, 0, "navapp_t", 4 * SEC));
    TEST_ASSERT_FALSE(sentry_stop_add(NULL, 52, "navapp_t", 4 * SEC));
    TEST_ASSERT_EQUAL_UINT32(0, sentry_stop_due(&l, 4 * SEC, out, SENTRY_STOPPED));
    TEST_ASSERT_EQUAL_UINT32(1, sentry_stop_due(&l, 5 * SEC, out, SENTRY_STOPPED));
    TEST_ASSERT_EQUAL_INT32(50, out[0].pid);
    TEST_ASSERT_EQUAL_STRING("navapp_t", out[0].sec_type);
    TEST_ASSERT_EQUAL_UINT32(0, sentry_stop_due(&l, 5 * SEC, out, SENTRY_STOPPED));
    TEST_ASSERT_TRUE(sentry_stop_add(&l, 50, "navapp_t", 30 * SEC)); /* reused slot */
    TEST_ASSERT_TRUE(sentry_stop_add(&l, 50, "navapp_t", 40 * SEC)); /* later still */
    TEST_ASSERT_EQUAL_UINT32(1, sentry_stop_due(&l, 10 * SEC, out, SENTRY_STOPPED)); /* 51 */
    TEST_ASSERT_EQUAL_UINT32(0, sentry_stop_due(&l, 39 * SEC, out, SENTRY_STOPPED));
    TEST_ASSERT_EQUAL_UINT32(1, sentry_stop_due(&l, 40 * SEC, out, SENTRY_STOPPED));
    for (int32_t p = 100; p < 100 + (int32_t)SENTRY_STOPPED; p++)
        TEST_ASSERT_TRUE(sentry_stop_add(&l, p, "navapp_t", 50 * SEC));
    TEST_ASSERT_FALSE(sentry_stop_add(&l, 999, "navapp_t", 50 * SEC));
    TEST_ASSERT_EQUAL_UINT32(3, sentry_stop_due(&l, 50 * SEC, out, 3)); /* at most max */
    TEST_ASSERT_EQUAL_UINT32(SENTRY_STOPPED - 3u,
                             sentry_stop_due(&l, 50 * SEC, out, SENTRY_STOPPED));
    /* a stop that was not made is taken off; at shutdown every one is due */
    TEST_ASSERT_TRUE(sentry_stop_add(&l, 60, "navapp_t", 90 * SEC));
    TEST_ASSERT_TRUE(sentry_stop_add(&l, 61, "navapp_t", 95 * SEC));
    sentry_stop_remove(&l, 60);
    sentry_stop_remove(&l, 777); /* not listed: nothing */
    TEST_ASSERT_EQUAL_UINT32(1, sentry_stop_due(&l, UINT64_MAX, out, SENTRY_STOPPED));
    TEST_ASSERT_EQUAL_INT32(61, out[0].pid);
}

/* review S1: the drop total of a session counts from its start and never
 * runs backwards: the queue's count only grows, a retry is no loss, and a
 * library count that starts again from 0 counts from 0. */
/* UT-M9-03 */
static void test_drop_total(void)
{
    static sentry_inq_t q;
    sentry_inq_init(&q);
    sentry_in_t in;
    memset(&in, 0, sizeof in);
    sentry_drops_t d;
    sentry_drops_start(&d, 0, q.overflow);
    for (uint32_t i = 0; i < SENTRY_INQ; i++)
        TEST_ASSERT_TRUE(sentry_inq_push(&q, &in));
    TEST_ASSERT_FALSE(sentry_inq_push(&q, &in));       /* one input lost */
    TEST_ASSERT_FALSE(sentry_inq_push_retry(&q, &in)); /* a retry: no loss */
    TEST_ASSERT_EQUAL_UINT64(1, q.overflow);
    TEST_ASSERT_EQUAL_UINT64(1 + 5, sentry_drops_total(&d, 5, q.overflow));
    /* monitoring starts again: the new session starts from 0, the old
     * losses stay counted where they were */
    sentry_drops_start(&d, 9, q.overflow);
    TEST_ASSERT_EQUAL_UINT64(0, sentry_drops_total(&d, 9, q.overflow));
    TEST_ASSERT_FALSE(sentry_inq_push(&q, &in));
    TEST_ASSERT_EQUAL_UINT64(1 + 3, sentry_drops_total(&d, 12, q.overflow));
    /* a library that restarted its count anyway */
    TEST_ASSERT_EQUAL_UINT64(1 + 2, sentry_drops_total(&d, 2, q.overflow));
    TEST_ASSERT_EQUAL_UINT64(UINT64_MAX, sentry_drops_total(&d, UINT64_MAX, q.overflow + 20));
}

/* ---- files ---- */

static char DIR_[64];

static void make_dir(mode_t mode)
{
    (void)snprintf(DIR_, sizeof DIR_, "/tmp/gbsentryXXXXXX");
    TEST_ASSERT_NOT_NULL(mkdtemp(DIR_));
    TEST_ASSERT_EQUAL_INT(0, chmod(DIR_, mode));
}

static void put_file(const char *name, const char *text, size_t n)
{
    char p[128];
    (void)snprintf(p, sizeof p, "%s/%s", DIR_, name);
    FILE *fp = fopen(p, "wb");
    TEST_ASSERT_NOT_NULL(fp);
    TEST_ASSERT_EQUAL_size_t(n, fwrite(text, 1, n, fp));
    TEST_ASSERT_EQUAL_INT(0, fclose(fp));
}

static void read_file(const char *name, char *buf, size_t cap)
{
    char p[128];
    (void)snprintf(p, sizeof p, "%s/%s", DIR_, name);
    FILE *fp = fopen(p, "rb");
    TEST_ASSERT_NOT_NULL(fp);
    const size_t n = fread(buf, 1, cap - 1u, fp);
    buf[n] = '\0';
    TEST_ASSERT_EQUAL_INT(0, fclose(fp));
}

static void remove_dir(void)
{
    static const char *const names[] = {"boot", "boot.new", "base", "link", "sub"};
    char p[128];
    for (size_t i = 0; i < sizeof names / sizeof names[0]; i++) {
        (void)snprintf(p, sizeof p, "%s/%s", DIR_, names[i]);
        if (unlink(p) != 0)
            (void)rmdir(p);
    }
    TEST_ASSERT_EQUAL_INT(0, rmdir(DIR_));
}

/* UT-M9-03: the boot counter counts up across starts and is replaced whole */
static void test_boot_counter(void)
{
    make_dir(0700);
    uint32_t boot = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, sentry_boot_next(DIR_, &boot));
    TEST_ASSERT_EQUAL_UINT32(1, boot);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, sentry_boot_next(DIR_, &boot));
    TEST_ASSERT_EQUAL_UINT32(2, boot);
    char buf[32];
    read_file("boot", buf, sizeof buf);
    TEST_ASSERT_EQUAL_STRING("2\n", buf);
    /* a crash left boot.new behind: replaced, not followed */
    put_file("boot.new", "junk", 4);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, sentry_boot_next(DIR_, &boot));
    TEST_ASSERT_EQUAL_UINT32(3, boot);
    /* review S9: boot.new a link to a file elsewhere: removed, the file
     * it points at untouched */
    char lk[128], target[128];
    (void)snprintf(lk, sizeof lk, "%s/boot.new", DIR_);
    (void)snprintf(target, sizeof target, "%s/link", DIR_);
    put_file("link", "keep", 4);
    TEST_ASSERT_EQUAL_INT(0, symlink(target, lk));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, sentry_boot_next(DIR_, &boot));
    TEST_ASSERT_EQUAL_UINT32(4, boot);
    read_file("link", buf, sizeof buf);
    TEST_ASSERT_EQUAL_STRING("keep", buf);
    read_file("boot", buf, sizeof buf);
    TEST_ASSERT_EQUAL_STRING("4\n", buf);
    put_file("boot", "4294967293\n", 11);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, sentry_boot_next(DIR_, &boot));
    TEST_ASSERT_EQUAL_UINT32(4294967294u, boot);
    TEST_ASSERT_EQUAL_UINT32(GB_EFULL, sentry_boot_next(DIR_, &boot));
    remove_dir();
}

/* UT-M9-03: a damaged counter or a shared directory stops sentryd */
static void test_boot_counter_refusals(void)
{
    static const char *const bad[] = {"",
                                      "\n",
                                      "7",
                                      "07\n",
                                      "-1\n",
                                      "1 \n",
                                      "x\n",
                                      "4294967295\n",
                                      "12345678901\n",
                                      "99999999999999\n"};
    make_dir(0700);
    uint32_t boot = 77;
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        put_file("boot", bad[i], strlen(bad[i]));
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(GB_EINVAL, sentry_boot_next(DIR_, &boot), bad[i]);
    }
    TEST_ASSERT_EQUAL_UINT32(77, boot);
    /* a link in place of the file is not followed */
    char p[128], q[128];
    (void)snprintf(p, sizeof p, "%s/boot", DIR_);
    (void)snprintf(q, sizeof q, "%s/link", DIR_);
    TEST_ASSERT_EQUAL_INT(0, unlink(p));
    put_file("link", "5\n", 2);
    TEST_ASSERT_EQUAL_INT(0, symlink(q, p));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, sentry_boot_next(DIR_, &boot));
    TEST_ASSERT_EQUAL_INT(0, unlink(p));
    /* a directory in place of the file */
    TEST_ASSERT_EQUAL_INT(0, mkdir(p, 0700));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, sentry_boot_next(DIR_, &boot));
    TEST_ASSERT_EQUAL_INT(0, rmdir(p));
    /* group or other access to the directory */
    TEST_ASSERT_EQUAL_INT(0, chmod(DIR_, 0750));
    TEST_ASSERT_EQUAL_UINT32(GB_EPERM, sentry_boot_next(DIR_, &boot));
    TEST_ASSERT_EQUAL_INT(0, chmod(DIR_, 0700));
    /* review S7: the directory itself a link to a private directory */
    char dl[128];
    (void)snprintf(dl, sizeof dl, "%s/sub", DIR_);
    TEST_ASSERT_EQUAL_INT(0, symlink(DIR_, dl));
    TEST_ASSERT_EQUAL_UINT32(GB_EPERM, sentry_boot_next(dl, &boot));
    TEST_ASSERT_EQUAL_INT(0, unlink(dl));
    /* not a directory, or not there */
    put_file("base", "x", 1);
    char f2[128];
    (void)snprintf(f2, sizeof f2, "%s/base", DIR_);
    TEST_ASSERT_EQUAL_UINT32(GB_EPERM, sentry_boot_next(f2, &boot));
    (void)snprintf(f2, sizeof f2, "%s/sub", DIR_);
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, sentry_boot_next(f2, &boot));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, sentry_boot_next(NULL, &boot));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, sentry_boot_next(DIR_, NULL));
    TEST_ASSERT_EQUAL_UINT32(77, boot);
    remove_dir();
}

/* UT-M9-03: the baseline file is read whole and parsed strictly */
static void test_baseline_file(void)
{
    make_dir(0700);
    char p[128];
    (void)snprintf(p, sizeof p, "%s/base", DIR_);
    static sentry_baseline_t b;
    uint32_t bad = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_ENOENT, sentry_baseline_load(p, &b, &bad));
    put_file("base", BASELINE, strlen(BASELINE));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, sentry_baseline_load(p, &b, &bad));
    TEST_ASSERT_EQUAL_UINT32(2, b.n_service);
    TEST_ASSERT_EQUAL_UINT32(1, b.n_app);
    put_file("base", "service sentryd_t\nfoo bar_t\n", 28);
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, sentry_baseline_load(p, &b, &bad));
    TEST_ASSERT_EQUAL_UINT32(2, bad);
    /* one byte over the limit */
    static char big[SENTRY_BASE_FILE_MAX + 1u];
    memset(big, '#', sizeof big);
    put_file("base", big, sizeof big);
    TEST_ASSERT_EQUAL_UINT32(GB_EFULL, sentry_baseline_load(p, &b, &bad));
    TEST_ASSERT_EQUAL_INT(0, unlink(p));
    TEST_ASSERT_EQUAL_INT(0, mkdir(p, 0700));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, sentry_baseline_load(p, &b, &bad));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, sentry_baseline_load(NULL, &b, &bad));
    remove_dir();
}

/* the command line takes -b, -s and -f once each, and F from the
 * benchmark only (no built-in value) */
/* UT-M9-03 */
static void test_args(void)
{
    sentry_args_t a;
    char *ok[] = {"sentryd", "-b", "/etc/base", "-s", "/var/sentryd", "-f", "1200", NULL};
    TEST_ASSERT_EQUAL_INT(0, sentry_args_parse(7, ok, &a));
    TEST_ASSERT_EQUAL_STRING("/etc/base", a.baseline);
    TEST_ASSERT_EQUAL_STRING("/var/sentryd", a.state_dir);
    TEST_ASSERT_EQUAL_UINT32(1200, a.flood_per_sec);
    TEST_ASSERT_EQUAL_UINT32(0, a.buffers); /* the default */
    char *buf2[] = {"sentryd", "-b", "/b", "-B", "2", "-s", "/s", "-f", "5", NULL};
    TEST_ASSERT_EQUAL_INT(0, sentry_args_parse(9, buf2, &a));
    TEST_ASSERT_EQUAL_UINT32(2, a.buffers);
    static const char *const bad_b[] = {"0", "17", "-1", "02", "x"};
    for (size_t i = 0; i < sizeof bad_b / sizeof bad_b[0]; i++) {
        char *v[] = {
            "sentryd", "-b", "/b", "-s", "/s", "-f", "5", "-B", (char *)(uintptr_t)bad_b[i], NULL};
        TEST_ASSERT_EQUAL_INT_MESSAGE(-1, sentry_args_parse(9, v, &a), bad_b[i]);
    }
    char *twice_b[] = {"sentryd", "-b", "/b", "-s", "/s", "-f", "5", "-B", "1", "-B", "2", NULL};
    TEST_ASSERT_EQUAL_INT(-1, sentry_args_parse(11, twice_b, &a));
    char *order[] = {"sentryd", "-f", "1", "-s", "/s", "-b", "/b", NULL};
    TEST_ASSERT_EQUAL_INT(0, sentry_args_parse(7, order, &a));
    char *missing_f[] = {"sentryd", "-b", "/b", "-s", "/s", NULL};
    TEST_ASSERT_EQUAL_INT(-1, sentry_args_parse(5, missing_f, &a));
    char *twice[] = {"sentryd", "-b", "/b", "-b", "/c", "-s", "/s", "-f", "5", NULL};
    TEST_ASSERT_EQUAL_INT(-1, sentry_args_parse(9, twice, &a));
    char *twice_f[] = {"sentryd", "-b", "/b", "-s", "/s", "-f", "5", "-f", "6", NULL};
    TEST_ASSERT_EQUAL_INT(-1, sentry_args_parse(9, twice_f, &a));
    static const char *const bad_f[] = {"0", "1000001", "-5", "05", "5x", "", "99999999999"};
    for (size_t i = 0; i < sizeof bad_f / sizeof bad_f[0]; i++) {
        char *v[] = {"sentryd", "-b", "/b", "-s", "/s", "-f", (char *)(uintptr_t)bad_f[i], NULL};
        TEST_ASSERT_EQUAL_INT_MESSAGE(-1, sentry_args_parse(7, v, &a), bad_f[i]);
    }
    char *odd[] = {"sentryd", "-b", "/b", "-s", "/s", "-f", NULL};
    TEST_ASSERT_EQUAL_INT(-1, sentry_args_parse(6, odd, &a));
    char *unknown[] = {"sentryd", "-x", "1", "-b", "/b", "-s", "/s", "-f", "5", NULL};
    TEST_ASSERT_EQUAL_INT(-1, sentry_args_parse(9, unknown, &a));
    char *empty[] = {"sentryd", "-b", "", "-s", "/s", "-f", "5", NULL};
    TEST_ASSERT_EQUAL_INT(-1, sentry_args_parse(7, empty, &a));
    TEST_ASSERT_EQUAL_INT(-1, sentry_args_parse(1, ok, &a));
    TEST_ASSERT_EQUAL_INT(-1, sentry_args_parse(0, ok, &a));
    TEST_ASSERT_EQUAL_INT(-1, sentry_args_parse(7, NULL, &a));
    TEST_ASSERT_EQUAL_INT(-1, sentry_args_parse(7, ok, NULL));
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_errno_table);
    RUN_TEST(test_client_status);
    RUN_TEST(test_status_served);
    RUN_TEST(test_wrong_caller_refused_and_reported);
    RUN_TEST(test_wrong_path_reported);
    RUN_TEST(test_malformed_only_counted);
    RUN_TEST(test_report_served);
    RUN_TEST(test_canary_gate);
    RUN_TEST(test_serve_edges);
    RUN_TEST(test_map_ability_and_paths);
    RUN_TEST(test_map_custom);
    RUN_TEST(test_map_long_strings);
    RUN_TEST(test_event_time);
    RUN_TEST(test_pidmap);
    RUN_TEST(test_input_queue);
    RUN_TEST(test_stop_list);
    RUN_TEST(test_drop_total);
    RUN_TEST(test_pidmap_snapshot_after_death);
    RUN_TEST(test_boot_counter);
    RUN_TEST(test_boot_counter_refusals);
    RUN_TEST(test_baseline_file);
    RUN_TEST(test_args);
    return UNITY_END();
}
