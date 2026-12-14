/*
 * test_gbconsole.c - gbconsole (H3): the console's model and screen. Tab 7:
 * UT-H3-02 (vault and monitor state from records, routine records hidden,
 * alerts, sentryd's status line, record text escaped, a log written by the
 * real auditd verified and a changed one shown as a fault).
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "auditd.h"
#include "gbconsole.h"
#include "gbsvc.h"
#include "sentryd.h"
#include "unity.h"

static gbcon_t con; /* large: not on the stack */
static uint64_t next_seq;

static char dir[64], log_path[96], key_path[96], anchor_path[96];
static auditd_t ad;
static auditd_env_t env;
static uint64_t clock_ns;
static gb_msg_t req, rep;
static uint8_t fp[GBC_SHA256_LEN];

static uint64_t now_ns(void *ctx)
{
    (void)ctx;
    return clock_ns += 1000u;
}

void setUp(void)
{
    gbcon_init(&con, NULL);
    next_seq = 1;
    dir[0] = '\0';
}

void tearDown(void)
{
    if (dir[0] == '\0')
        return;
    auditd_shutdown(&ad);
    (void)unlink(log_path);
    (void)unlink(key_path);
    (void)unlink(anchor_path);
    (void)rmdir(dir);
}

static gb_event_t ev(uint32_t type, uint32_t sev, uint32_t src, uint32_t driver, const char *detail)
{
    gb_event_t e;
    memset(&e, 0, sizeof e);
    e.seq = next_seq++;
    e.boot = 1;
    e.time_ns = e.seq * 1000000000ull;
    e.type = type;
    e.sev = sev;
    e.source = src;
    e.aux[GBSVC_AUX_DRIVER] = (uint8_t)driver;
    (void)snprintf(e.detail, sizeof e.detail, "%s", detail);
    return e;
}

static void feed(uint32_t type, uint32_t sev, uint32_t src, uint32_t driver, const char *detail)
{
    const gb_event_t e = ev(type, sev, src, driver, detail);
    gbcon_feed(&con, &e);
}

/* The screen as plain text, or with colour. */
static char screen[65536];

static const char *draw(unsigned rows, unsigned cols, bool all, time_t now, unsigned style)
{
    FILE *f = tmpfile(); /* not fmemopen: QNX has none */
    TEST_ASSERT_NOT_NULL(f);
    gbcon_render(&con, f, rows, cols, all, now, style);
    TEST_ASSERT_EQUAL_INT(0, fseek(f, 0L, SEEK_SET));
    const size_t n = fread(screen, 1, sizeof screen - 1u, f);
    screen[n] = '\0';
    TEST_ASSERT_EQUAL_INT(0, fclose(f));
    return screen;
}

static const char *line_of(const gbcon_ring_t *r, uint32_t k)
{
    return r->line[(r->head + k) % r->cap].text;
}

/* UT-H3-02: the vault pane follows keyd's, vaultd's and gbmaint's records */
static void test_vault_state(void)
{
    feed(EV_AUDIT_START, SEV_INFO, GB_SRC_AUDITD, 0, "start: boot 1");
    feed(EV_SELF_LOCK, SEV_INFO, GB_SRC_VAULTD, 0, "start: every vault locked");
    feed(EV_ENROL, SEV_LOW, GB_SRC_KEYD, 1, "owner");
    feed(EV_ENROL, SEV_LOW, GB_SRC_KEYD, 2, "driver");
    TEST_ASSERT_TRUE(con.enrolled[1] && con.enrolled[2]);
    TEST_ASSERT_EQUAL_UINT32(1, con.owner);
    feed(EV_LOGIN_OK, SEV_INFO, GB_SRC_KEYD, 2, "phone");
    TEST_ASSERT_EQUAL_UINT32(2, con.active);
    TEST_ASSERT_NOT_NULL(strstr(draw(24, 100, false, 0, 0u), "OPEN for driver 2"));
    feed(EV_DRIVER_SWITCH, SEV_INFO, GB_SRC_KEYD, 1, "switched");
    TEST_ASSERT_EQUAL_UINT32(1, con.active);
    feed(EV_DRIVER_SWITCH, SEV_HIGH, GB_SRC_KEYD, 2, "lock of previous driver failed");
    TEST_ASSERT_EQUAL_UINT32(1, con.active);
    feed(EV_LOGIN_FAIL, SEV_MEDIUM, GB_SRC_KEYD, 2, "wrong PIN");
    feed(EV_LOGIN_FAIL, SEV_HIGH, GB_SRC_KEYD, 2, "wrong PIN");
    TEST_ASSERT_EQUAL_UINT64(2, con.log.fails);
    TEST_ASSERT_NOT_NULL(strstr(draw(24, 100, false, 0, 0u), "Enrolled  2 drivers (1 2)"));
    TEST_ASSERT_NOT_NULL(strstr(draw(24, 100, false, 0, 0u), "Failed    2 logins this boot (2 in"));

    feed(EV_LOCKDOWN, SEV_HIGH, GB_SRC_VAULTD, 0, "ordered by sentryd: reason 4, event 9");
    TEST_ASSERT_TRUE(con.lockdown);
    TEST_ASSERT_EQUAL_UINT32(0, con.active);
    const char *s = draw(24, 100, false, 0, 0u);
    TEST_ASSERT_NOT_NULL(strstr(s, "LOCKDOWN"));
    TEST_ASSERT_NOT_NULL(strstr(s, "vaultd: ordered by sentryd"));
    feed(EV_LOCKDOWN, SEV_INFO, GB_SRC_VAULTD, 1, "cleared by a fresh login");
    TEST_ASSERT_FALSE(con.lockdown);
    feed(EV_LOGIN_OK, SEV_INFO, GB_SRC_KEYD, 1, "recovery code");
    feed(EV_LOCKDOWN, SEV_MEDIUM, GB_SRC_KEYD, 1, "session ended: vault no longer open");
    TEST_ASSERT_FALSE(con.lockdown); /* keyd's: the session, not a lockdown */
    TEST_ASSERT_EQUAL_UINT32(0, con.active);
    feed(EV_LOGIN_OK, SEV_INFO, GB_SRC_KEYD, 1, "phone");
    feed(EV_IGNITION_OFF, SEV_INFO, GB_SRC_KEYD, 1, "every vault locked");
    TEST_ASSERT_EQUAL_UINT32(0, con.active);

    /* sentryd's L4 order, then vaultd's start lock: plain locked again */
    gb_event_t e =
        ev(EV_RESPONSE, SEV_CRITICAL, GB_SRC_SENTRYD, 0, "L4 lockdown sent (alert seq 9)");
    e.aux[SENTRY_AUX_LEVEL] = SENTRY_L4_LOCKDOWN;
    e.rule_id = 13;
    gbcon_feed(&con, &e);
    TEST_ASSERT_TRUE(con.lockdown);
    TEST_ASSERT_EQUAL_UINT64(1, con.log.l4);
    feed(EV_SELF_LOCK, SEV_INFO, GB_SRC_VAULTD, 0, "start: every vault locked");
    TEST_ASSERT_FALSE(con.lockdown);
    TEST_ASSERT_NOT_NULL(strstr(draw(24, 100, false, 0, 0u), "locked, no driver logged in"));
    feed(EV_SELF_LOCK, SEV_HIGH, GB_SRC_VAULTD, 0, "sentryd heartbeat missing");
    TEST_ASSERT_TRUE(con.lockdown);

    feed(EV_DRIVER_REMOVED, SEV_MEDIUM, GB_SRC_KEYD, 2, "wrappers erased by owner");
    TEST_ASSERT_FALSE(con.enrolled[2]);
    feed(EV_ENROL, SEV_LOW, GB_SRC_KEYD, 200, "driver"); /* not a driver id */
    feed(EV_HANDOVER, SEV_HIGH, GB_SRC_KEYD, 0, "erase pending reboot");
    TEST_ASSERT_TRUE(con.erase_pending);
    TEST_ASSERT_NOT_NULL(strstr(draw(24, 100, false, 0, 0u), "erase pending"));
    /* ERASE_DONE from anyone but gbmaint is ignored: a client cannot forge
     * proof of erase (it would clear erase_pending and the enrolled list). */
    feed(EV_ERASE_DONE, SEV_HIGH, GB_SRC_VAULTD, 0,
         "boot-time erase done: epoch 9, vault 268435456 bytes, keystore 1048576 bytes zeroed");
    TEST_ASSERT_TRUE(con.erase_pending);
    TEST_ASSERT_EQUAL_UINT32(0, con.epoch);
    feed(EV_ERASE_CERT, SEV_HIGH, GB_SRC_VAULTD, 1, "erase certificate");
    feed(EV_ERASE_DONE, SEV_HIGH, GB_SRC_GBMAINT, 0,
         "boot-time erase done: epoch 2, vault 268435456 bytes, keystore 1048576 bytes zeroed");
    TEST_ASSERT_FALSE(con.erase_pending);
    TEST_ASSERT_EQUAL_UINT32(2, con.epoch);
    TEST_ASSERT_EQUAL_UINT32(1, con.erase_certs);
    TEST_ASSERT_EQUAL_UINT32(0, con.owner);
    for (uint32_t d = 0; d <= GB_MAX_DRIVERS; d++)
        TEST_ASSERT_FALSE(con.enrolled[d]);
    TEST_ASSERT_NOT_NULL(strstr(draw(24, 100, false, 0, 0u), "now epoch 2; 1 certificates"));
}

/* UT-H3-02: routine records hidden unless asked for; alerts; text escaped */
static void test_timeline_and_alerts(void)
{
    feed(EV_SECPOL_ABILITY, SEV_INFO, GB_SRC_SENTRYD, 0, "ability map_fixed used");
    feed(EV_PROC_CREATE, SEV_INFO, GB_SRC_SENTRYD, 0, "started");
    feed(EV_REPORT_DROPPED, SEV_LOW, GB_SRC_SENTRYD, 0, "17 records suppressed");
    feed(EV_PROC_CREATE, SEV_HIGH, GB_SRC_SENTRYD, 0, "started in a drop gap");
    feed(EV_REPORT_DROPPED, SEV_HIGH, GB_SRC_SENTRYD, 0, "table full");
    TEST_ASSERT_EQUAL_UINT64(3, con.routine);
    TEST_ASSERT_EQUAL_UINT32(2, con.events.n);
    TEST_ASSERT_EQUAL_UINT32(5, con.all.n);
    const char *s = draw(30, 120, false, 0, 0u);
    TEST_ASSERT_NULL(strstr(s, "map_fixed"));
    TEST_ASSERT_NOT_NULL(strstr(s, "3 routine records hidden"));
    TEST_ASSERT_NOT_NULL(strstr(draw(30, 120, true, 0, 0u), "map_fixed"));

    /* alerts: a rule at HIGH, a response at HIGH, anything CRITICAL */
    gb_event_t e = ev(EV_SECPOL_DENY, SEV_HIGH, GB_SRC_SENTRYD, 0, "abilities refused");
    e.rule_id = 10;
    e.pid = 77;
    (void)snprintf(e.proc_name, sizeof e.proc_name, "malapp");
    (void)snprintf(e.sec_type, sizeof e.sec_type, "untrusted_app_t");
    gbcon_feed(&con, &e);
    e = ev(EV_RESPONSE, SEV_HIGH, GB_SRC_SENTRYD, 0, "L3 kill done");
    e.aux[SENTRY_AUX_LEVEL] = SENTRY_L3_CONTAIN;
    e.rule_id = 4;
    gbcon_feed(&con, &e);
    feed(EV_CANARY_MISS, SEV_CRITICAL, GB_SRC_SENTRYD, 0, "canaryd is silent");
    feed(EV_SECPOL_DENY, SEV_MEDIUM, GB_SRC_SENTRYD, 0, "one denial"); /* no rule */
    feed(EV_LOCKDOWN, SEV_HIGH, GB_SRC_VAULTD, 0, "sentryd blind");    /* no rule */
    TEST_ASSERT_EQUAL_UINT64(3, con.log.alerts);
    TEST_ASSERT_EQUAL_STRING("6 HIGH SECPOL_DENY R10 malapp[untrusted_app_t]: abilities refused",
                             line_of(&con.alerts, 0));
    TEST_ASSERT_EQUAL_UINT64(1, con.log.l3);
    s = draw(30, 200, false, 0, 0u);
    TEST_ASSERT_NOT_NULL(strstr(s, "Alerts (3 this boot, 3 in the log)"));
    TEST_ASSERT_NOT_NULL(strstr(s, "malapp[untrusted_app_t] pid 77: abilities refused (R10)"));

    /* an L3 that was not made (the app had already gone) is not a kill */
    e = ev(EV_RESPONSE, SEV_CRITICAL, GB_SRC_SENTRYD, 0,
           "L3 kill not needed: process already gone");
    e.aux[SENTRY_AUX_LEVEL] = SENTRY_L3_CONTAIN;
    gbcon_feed(&con, &e);
    TEST_ASSERT_EQUAL_UINT64(1, con.log.l3);

    /* the car may be compromised: its strings never reach the terminal raw */
    e = ev(EV_SECPOL_DENY, SEV_CRITICAL, GB_SRC_SENTRYD, 0, "x\x1b[2J\x07y\\z");
    (void)snprintf(e.proc_name, sizeof e.proc_name, "a\nb");
    gbcon_feed(&con, &e);
    TEST_ASSERT_NOT_NULL(
        strstr(line_of(&con.events, con.events.n - 1u), "a\\x0ab: x\\x1b[2J\\x07y\\x5cz"));
    s = draw(30, 140, false, 0, GBCON_COLOR);
    TEST_ASSERT_NULL(strstr(s, "\x1b[2J"));
    TEST_ASSERT_NULL(strchr(s, '\x07'));
    TEST_ASSERT_NULL(strchr(s, '\n')); /* colour mode places each row */

    /* the rings keep the newest */
    for (unsigned i = 0; i < GBCON_TL_MAX + 10u; i++) {
        e = ev(EV_FLOOD, SEV_HIGH, GB_SRC_SENTRYD, 0, "over 200 events/s");
        e.rule_id = 11;
        gbcon_feed(&con, &e);
    }
    TEST_ASSERT_EQUAL_UINT32(GBCON_TL_MAX, con.events.n);
    TEST_ASSERT_EQUAL_UINT32(GBCON_TL_MAX, con.all.n);
    TEST_ASSERT_EQUAL_UINT32(GBCON_AL_MAX, con.alerts.n);
    char want[32];
    (void)snprintf(want, sizeof want, "%6llu ", (unsigned long long)(next_seq - 1u));
    TEST_ASSERT_EQUAL_INT(0, strncmp(line_of(&con.events, GBCON_TL_MAX - 1u), want, strlen(want)));
    (void)snprintf(want, sizeof want, "%llu HIGH FLOOD", (unsigned long long)(next_seq - 1u));
    TEST_ASSERT_EQUAL_INT(0, strncmp(line_of(&con.alerts, GBCON_AL_MAX - 1u), want, strlen(want)));
}

/* UT-H3-02: the monitor pane, from records and from SENTRY_STATUS */
static void test_monitor_and_status(void)
{
    const char *s = draw(24, 100, false, 100, 0u);
    TEST_ASSERT_NOT_NULL(strstr(s, "no sentry-status yet"));
    TEST_ASSERT_NOT_NULL(strstr(s, "From log  UNKNOWN"));
    feed(EV_AUDIT_START, SEV_INFO, GB_SRC_AUDITD, 0, "start: boot 1");
    TEST_ASSERT_EQUAL_INT(GBCON_MON_HEALTHY, con.mon);
    feed(EV_MONITOR_SUSPECT, SEV_MEDIUM, GB_SRC_SENTRYD, 0, "1 period without the canary");
    TEST_ASSERT_EQUAL_INT(GBCON_MON_SUSPECT, con.mon);
    feed(EV_MONITOR_RECOVERED, SEV_LOW, GB_SRC_SENTRYD, 0, "monitor healthy");
    TEST_ASSERT_EQUAL_INT(GBCON_MON_HEALTHY, con.mon);
    gb_event_t e = ev(EV_DROP_GAP, SEV_HIGH, GB_SRC_SENTRYD, 0, "drop counter rose by 8");
    e.dropped_total = 8;
    gbcon_feed(&con, &e);
    TEST_ASSERT_EQUAL_INT(GBCON_MON_GAP, con.mon);
    TEST_ASSERT_EQUAL_UINT64(8, con.now.dropped);
    feed(EV_CANARY_MISS, SEV_CRITICAL, GB_SRC_SENTRYD, 0, "canaryd is silent");
    TEST_ASSERT_EQUAL_INT(GBCON_MON_BLIND, con.mon);
    feed(EV_RESTART_LIMIT, SEV_HIGH, GB_SRC_SENTRYD, 0, "keyd");
    s = draw(24, 100, false, 100, 0u);
    TEST_ASSERT_NOT_NULL(strstr(s, "From log  BLIND"));
    TEST_ASSERT_NOT_NULL(strstr(s, "Lost/gaps               8/1        8/1"));
    TEST_ASSERT_NOT_NULL(strstr(s, "Canary misses             1          1"));
    TEST_ASSERT_NOT_NULL(strstr(s, "Restart limits            1          1"));

    TEST_ASSERT_TRUE(
        gbcon_status(&con,
                     "SENTRY_STATUS result=ok state=suspect drops=3 canary_seq=137076134887 "
                     "alerts_open=2 lockdown=1\n",
                     100));
    TEST_ASSERT_EQUAL_INT(GBCON_MON_SUSPECT, con.st_mon);
    TEST_ASSERT_EQUAL_UINT64(137076134887ull, con.st_canary);
    s = draw(24, 140, false, 102, 0u);
    TEST_ASSERT_NOT_NULL(strstr(s, "Live      SUSPECT, 2 s ago"));
    TEST_ASSERT_NOT_NULL(strstr(s, "lockdown ON  alerts 2  canary 137.0s  drops 3"));
    s = draw(24, 120, false, 100 + GBCON_STALE_S + 1, 0u);
    TEST_ASSERT_NOT_NULL(strstr(s, "STALE: last status 6s ago (was SUSPECT)"));

    static const char *const bad[] = {
        "SENTRY_STATUS result=eperm",
        "SENTRY_STATUS result=ok state=healthy drops=1 canary_seq=2 alerts_open=3",
        "SENTRY_STATUS result=ok state=odd drops=1 canary_seq=2 alerts_open=3 lockdown=0",
        "SENTRY_STATUS result=ok state=gap drops=-1 canary_seq=2 alerts_open=3 lockdown=0",
        "SENTRY_STATUS result=ok state=gap drops=1 canary_seq=2 alerts_open=3 lockdown=2",
        "SENTRY_STATUS result=ok state=gap drops=1x canary_seq=2 alerts_open=3 lockdown=0",
        "usage: gbctl enrol",
        "",
    };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++)
        TEST_ASSERT_FALSE(gbcon_status(&con, bad[i], 103));
    TEST_ASSERT_EQUAL_UINT64(137076134887ull, con.st_canary); /* the last good one stays */
    TEST_ASSERT_NOT_NULL(strstr(draw(24, 100, false, 103, 0u), "not a status: \"\""));
    TEST_ASSERT_TRUE(gbcon_status(
        &con, "SENTRY_STATUS result=ok state=healthy drops=0 canary_seq=9 alerts_open=0 lockdown=0",
        104));
    TEST_ASSERT_NOT_NULL(strstr(draw(24, 100, false, 104, 0u), "Live      HEALTHY, 0 s ago"));
}

/* UT-H3-02: a boot starts the counts again; what came before is dimmed */
static void test_boots(void)
{
    feed(EV_AUDIT_START, SEV_INFO, GB_SRC_AUDITD, 0, "start: boot 1");
    gb_event_t e = ev(EV_DROP_GAP, SEV_HIGH, GB_SRC_SENTRYD, 0, "drop counter rose by 8");
    e.dropped_total = 8;
    e.rule_id = 12;
    gbcon_feed(&con, &e);
    feed(EV_LOGIN_FAIL, SEV_MEDIUM, GB_SRC_KEYD, 1, "wrong PIN");
    feed(EV_CANARY_MISS, SEV_CRITICAL, GB_SRC_SENTRYD, 0, "canaryd is silent");
    TEST_ASSERT_EQUAL_UINT64(2, con.now.alerts);

    e = ev(EV_AUDIT_START, SEV_INFO, GB_SRC_AUDITD, 0, "start: boot 2");
    e.boot = 2;
    gbcon_feed(&con, &e);
    TEST_ASSERT_EQUAL_UINT32(2, con.boot);
    TEST_ASSERT_EQUAL_UINT64(0, con.now.alerts);
    TEST_ASSERT_EQUAL_UINT64(0, con.now.gaps);
    TEST_ASSERT_EQUAL_UINT64(0, con.now.fails);
    TEST_ASSERT_EQUAL_UINT64(2, con.log.alerts);
    TEST_ASSERT_EQUAL_UINT64(1, con.log.misses);
    e = ev(EV_REPORT_DROPPED, SEV_HIGH, GB_SRC_SENTRYD, 0, "table full");
    e.dropped_total = 3; /* sentryd's count starts again with it */
    gbcon_feed(&con, &e);
    TEST_ASSERT_EQUAL_UINT64(3, con.now.dropped);
    TEST_ASSERT_EQUAL_UINT64(11, con.log.dropped);

    const char *s = draw(30, 140, false, 0, 0u);
    TEST_ASSERT_NOT_NULL(strstr(s, "Alerts (0 this boot, 2 in the log)"));
    TEST_ASSERT_NOT_NULL(strstr(s, "Lost/gaps               3/0       11/1"));
    TEST_ASSERT_NOT_NULL(strstr(s, "Canary misses             0          1"));
    TEST_ASSERT_NOT_NULL(strstr(s, "Failed    0 logins this boot (1 in the log)"));
    TEST_ASSERT_NOT_NULL(strstr(s, "---- boot 1 ----"));
    TEST_ASSERT_NOT_NULL(strstr(s, "---- boot 2 ----"));
    TEST_ASSERT_NULL(strchr(s, '\x01')); /* border codes are drawn, never sent raw */
    for (const char *p = s; *p != '\0'; p++)
        TEST_ASSERT_TRUE((unsigned char)*p < 0x80u); /* plain: ASCII only */

    /* colour: boot 1's CRITICAL alert is dimmed, not white on red */
    s = draw(30, 140, false, 0, GBCON_COLOR);
    TEST_ASSERT_NOT_NULL(strstr(s, "\x1b[0;2m4 CRITICAL CANARY_MISS"));
    TEST_ASSERT_NULL(strstr(s, "\x1b[0;1;37;41m4 CRITICAL"));
    feed(EV_CANARY_MISS, SEV_CRITICAL, GB_SRC_SENTRYD, 0, "canaryd is silent again");
    s = draw(30, 140, false, 0, GBCON_COLOR);
    TEST_ASSERT_NOT_NULL(strstr(s, "\x1b[0;1;37;41m7 CRITICAL CANARY_MISS"));

    /* UTF-8: line-drawing borders */
    s = draw(30, 140, false, 0, GBCON_COLOR | GBCON_UTF8);
    TEST_ASSERT_NOT_NULL(strstr(s, "\xe2\x94\x8c")); /* U+250C */
    TEST_ASSERT_NOT_NULL(strstr(s, "\xe2\x94\x82")); /* U+2502 */
    TEST_ASSERT_NULL(strchr(s, '\x01'));
}

/* ---- logs written by the real auditd ---- */

static void real_log(int n)
{
    (void)snprintf(dir, sizeof dir, "/tmp/gb_console_XXXXXX");
    TEST_ASSERT_NOT_NULL(mkdtemp(dir));
    (void)snprintf(log_path, sizeof log_path, "%s/audit.log", dir);
    (void)snprintf(key_path, sizeof key_path, "%s/audit.key", dir);
    (void)snprintf(anchor_path, sizeof anchor_path, "%s/audit.anchor", dir);
    clock_ns = 1000000000ull;
    memset(&env, 0, sizeof env);
    env.log_path = log_path;
    env.key_path = key_path;
    env.anchor_path = anchor_path;
    env.now_ns = now_ns;
    env.boot = 1;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, auditd_init(&ad, &env));
    (void)gbp_init(&req, GB_MT_EMPTY_REQ);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, auditd_handle(&ad, GB_SUB_AUDIT_KEY_INFO, 0, &req, &rep));
    memcpy(fp, rep.u.keyinfo.fingerprint, sizeof fp);
    for (int i = 0; i < n; i++) {
        (void)gbp_init(&req, GB_MT_EVENT);
        req.u.event.type = i == 0 ? EV_ENROL : EV_SECPOL_DENY;
        req.u.event.sev = i == 0 ? SEV_LOW : SEV_MEDIUM;
        req.u.event.source = i == 0 ? GB_SRC_KEYD : GB_SRC_SENTRYD;
        req.u.event.aux[GBSVC_AUX_DRIVER] = i == 0 ? 1u : 0u;
        (void)snprintf(req.u.event.detail, GB_DETAIL_LEN, i == 0 ? "owner" : "denial %d", i);
        TEST_ASSERT_EQUAL_UINT32(GB_OK, auditd_handle(&ad, GB_SUB_AUDIT_APPEND, 0, &req, &rep));
    }
    clock_ns += AUDITD_SYNC_NS;
    auditd_tick(&ad);
}

static void each(void *ctx, const gb_event_t *e)
{
    gbcon_feed(ctx, e);
}

/* Verify the log at log_path into con, pinned to key (or unpinned). */
static bool verify(const uint8_t *key)
{
    gbv_opts_t o;
    memset(&o, 0, sizeof o);
    o.log = log_path;
    o.have_fp = key != NULL;
    if (key != NULL)
        memcpy(o.fp, key, sizeof o.fp);
    o.unpinned = key == NULL;
    gbcon_opts_t co;
    memset(&co, 0, sizeof co);
    co.unpinned = key == NULL;
    gbcon_init(&con, &co);
    gbv_t g;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbv_begin(&g, &o));
    const int fd = open(log_path, O_RDONLY);
    TEST_ASSERT_TRUE(fd >= 0);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbv_step(&g, fd, false, each, &con));
    (void)close(fd);
    gbv_end(&g);
    gbcon_verdict(&con, &g);
    return gbv_clean(&g);
}

static void skip(void *ctx, const gb_event_t *e)
{
    (void)ctx;
    (void)e;
}

static char said[256], said_err[256];

static int finish(const gbv_t *g, bool read_failed)
{
    FILE *out = tmpfile(), *err = tmpfile();
    TEST_ASSERT_NOT_NULL(out);
    TEST_ASSERT_NOT_NULL(err);
    const int rc = gbcon_finish(&con, g, read_failed, "the.log", out, err);
    TEST_ASSERT_EQUAL_INT(0, fseek(out, 0L, SEEK_SET));
    TEST_ASSERT_EQUAL_INT(0, fseek(err, 0L, SEEK_SET));
    said[fread(said, 1, sizeof said - 1u, out)] = '\0';
    said_err[fread(said_err, 1, sizeof said_err - 1u, err)] = '\0';
    TEST_ASSERT_EQUAL_INT(0, fclose(out));
    TEST_ASSERT_EQUAL_INT(0, fclose(err));
    return rc;
}

/* UT-H3-02: the exit status is the whole log's verdict, even if quit early */
static void test_exit_status(void)
{
    real_log(6);
    gbv_opts_t o;
    memset(&o, 0, sizeof o);
    o.log = log_path;
    o.have_fp = true;
    memcpy(o.fp, fp, sizeof o.fp);
    gbv_t g;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbv_begin(&g, &o));
    const int fd = open(log_path, O_RDONLY);
    TEST_ASSERT_TRUE(fd >= 0);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbv_step(&g, fd, false, skip, NULL)); /* replay: held */
    (void)close(fd);
    gbv_end(&g);

    gbcon_init(&con, NULL); /* quit before any record was shown */
    TEST_ASSERT_EQUAL_INT(GBV_OK, finish(&g, false));
    TEST_ASSERT_EQUAL_STRING("gbconsole: OK 8 records verified\n", said);

    g.problem = GBV_REPLACED; /* a fault the replay never reached */
    gbcon_init(&con, NULL);
    TEST_ASSERT_EQUAL_INT(GBV_FAULT, finish(&g, false));
    TEST_ASSERT_NOT_NULL(strstr(said, "gbconsole: FAULT "));

    gbcon_init(&con, NULL); /* following, and the log could not be read */
    TEST_ASSERT_EQUAL_INT(GBV_USAGE, finish(&g, true));
    TEST_ASSERT_EQUAL_STRING("", said);
    TEST_ASSERT_EQUAL_STRING("gbconsole: read error on the.log\n", said_err);
}

/* UT-H3-02: every record shown was verified; a change shows as a fault */
static void test_real_log(void)
{
    real_log(6); /* GENESIS, AUDIT_START, 6 events */
    TEST_ASSERT_TRUE(verify(fp));
    TEST_ASSERT_FALSE(con.fault);
    TEST_ASSERT_EQUAL_UINT64(8, con.records);
    TEST_ASSERT_EQUAL_UINT32(1, con.owner);
    char hex[GBC_SHA256_LEN * 2u + 1u];
    for (size_t i = 0; i < sizeof fp; i++)
        (void)snprintf(hex + 2u * i, 3u, "%02x", fp[i]);
    TEST_ASSERT_EQUAL_STRING(hex, con.key_hex);
    const char *s = draw(24, 120, false, 0, 0u);
    TEST_ASSERT_NOT_NULL(strstr(s, "VERIFIED 8 records, seq 1-8"));
    TEST_ASSERT_NOT_NULL(strstr(s, "pinned"));
    TEST_ASSERT_NULL(strstr(s, "UNPINNED"));

    TEST_ASSERT_TRUE(verify(NULL));
    TEST_ASSERT_NOT_NULL(strstr(draw(24, 120, false, 0, 0u), "UNPINNED"));

    uint8_t other[GBC_SHA256_LEN];
    memcpy(other, fp, sizeof other);
    other[0] ^= 1u;
    TEST_ASSERT_FALSE(verify(other));
    TEST_ASSERT_EQUAL_UINT64(0, con.records);
    TEST_ASSERT_NOT_NULL(strstr(con.fault_text, "record 1:"));

    /* one bit of record 5 changed: records 1-4 shown, then the fault */
    FILE *f = fopen(log_path, "r+b");
    TEST_ASSERT_NOT_NULL(f);
    const long at = (long)(GBA_HDR_LEN + 4u * gba_rec_len() + 60u);
    TEST_ASSERT_EQUAL_INT(0, fseek(f, at, SEEK_SET));
    const int ch = fgetc(f);
    TEST_ASSERT_EQUAL_INT(0, fseek(f, at, SEEK_SET));
    TEST_ASSERT_EQUAL_INT(ch ^ 1, fputc(ch ^ 1, f));
    TEST_ASSERT_EQUAL_INT(0, fclose(f));
    TEST_ASSERT_FALSE(verify(fp));
    TEST_ASSERT_TRUE(con.fault);
    TEST_ASSERT_EQUAL_UINT64(4, con.records);
    TEST_ASSERT_NOT_NULL(strstr(con.fault_text, "record 5:"));
    s = draw(24, 120, false, 0, 0u);
    TEST_ASSERT_NOT_NULL(strstr(s, "LOG FAILED VERIFICATION at record 5"));
    TEST_ASSERT_NOT_NULL(strstr(s, "TAMPERED OR BROKEN"));
    TEST_ASSERT_NULL(strstr(s, "VERIFIED"));
}

/* -1 on the log at log_path, pinned to fp: true if it verified. */
static bool verify_once(bool live)
{
    gbv_opts_t o;
    memset(&o, 0, sizeof o);
    o.log = log_path;
    o.have_fp = true;
    memcpy(o.fp, fp, sizeof o.fp);
    gbcon_init(&con, NULL);
    gbv_t g;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbv_begin(&g, &o));
    const int fd = open(log_path, O_RDONLY);
    TEST_ASSERT_TRUE(fd >= 0);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbcon_once(&con, &g, fd, live));
    (void)close(fd);
    TEST_ASSERT_EQUAL(gbv_clean(&g), !con.fault);
    return gbv_clean(&g);
}

/* UT-H3-02: -1 fails a partial record at the end, as gbverify does; -l skips it */
static void test_once_trailing_bytes(void)
{
    real_log(6);
    TEST_ASSERT_TRUE(verify_once(false));
    TEST_ASSERT_TRUE(verify_once(true));

    FILE *f = fopen(log_path, "ab"); /* up to one byte short of a record */
    TEST_ASSERT_NOT_NULL(f);
    for (size_t i = 0; i + 1u < gba_rec_len(); i++)
        TEST_ASSERT_EQUAL_INT('G', fputc('G', f));
    TEST_ASSERT_EQUAL_INT(0, fclose(f));

    TEST_ASSERT_FALSE(verify_once(false));
    TEST_ASSERT_EQUAL_UINT64(8, con.records);
    TEST_ASSERT_NOT_NULL(strstr(con.fault_text, "record 9:"));
    const char *s = draw(24, 120, false, 0, 0u);
    TEST_ASSERT_NULL(strstr(s, "VERIFIED"));
    TEST_ASSERT_NOT_NULL(strstr(s, "TAMPERED OR BROKEN"));

    TEST_ASSERT_TRUE(verify_once(true));
    TEST_ASSERT_EQUAL_UINT64(8, con.records);
}

/* UT-H3-02: arguments, and a terminal too small to draw in */
static void test_arguments_and_size(void)
{
    gbcon_opts_t o;
    FILE *err = fopen("/dev/null", "w");
    TEST_ASSERT_NOT_NULL(err);
    char fphex[65];
    memset(fphex, 'a', 64);
    fphex[64] = '\0';
    char *good[] = {"gbconsole", "-f", fphex, "-S", "st", "-p", "100", "log"};
    TEST_ASSERT_EQUAL_INT(0, gbcon_parse(8, good, &o, err));
    TEST_ASSERT_TRUE(o.have_fp);
    TEST_ASSERT_EQUAL_UINT8(0xaa, o.fp[31]);
    TEST_ASSERT_EQUAL_STRING("st", o.status);
    TEST_ASSERT_EQUAL_UINT(100, o.poll_ms);
    char *once[] = {"gbconsole", "-u", "-1", "-g", "30x90", "log"};
    TEST_ASSERT_EQUAL_INT(0, gbcon_parse(6, once, &o, err));
    TEST_ASSERT_TRUE(o.once && o.unpinned && !o.live);
    TEST_ASSERT_EQUAL_UINT(30, o.rows);
    TEST_ASSERT_EQUAL_UINT(90, o.cols);
    char *live[] = {"gbconsole", "-u", "-1", "-l", "log"};
    TEST_ASSERT_EQUAL_INT(0, gbcon_parse(5, live, &o, err));
    TEST_ASSERT_TRUE(o.once && o.live);
    char *replay[] = {"gbconsole", "-u", "-r", "10", "log"};
    TEST_ASSERT_EQUAL_INT(0, gbcon_parse(5, replay, &o, err));
    TEST_ASSERT_EQUAL_UINT(10, o.speed);

    char *bad[][6] = {
        {"gbconsole", "log", NULL, NULL, NULL, NULL},    /* no key */
        {"gbconsole", "-u", "-f", fphex, "log", NULL},   /* both */
        {"gbconsole", "-u", NULL, NULL, NULL, NULL},     /* no log */
        {"gbconsole", "-u", "-r", "0", "log", NULL},     /* speed */
        {"gbconsole", "-u", "-p", "10", "log", NULL},    /* poll */
        {"gbconsole", "-u", "-1", "-g", "10x80", "log"}, /* too small */
        {"gbconsole", "-u", "-g", "30x90", "log", NULL}, /* -g without -1 */
        {"gbconsole", "-u", "-1", "-r", "2", "log"},     /* -1 with -r */
        {"gbconsole", "-u", "-x", "log", NULL, NULL},    /* unknown */
        {"gbconsole", "-u", "a", "b", NULL, NULL},       /* two logs */
        {"gbconsole", "-f", "abc", "log", NULL, NULL},   /* short key */
        {"gbconsole", "-u", "-S", NULL, NULL, NULL},     /* no value */
        {"gbconsole", "-u", "-l", "log", NULL, NULL},    /* -l without -1 */
    };
    const int n[] = {2, 5, 2, 5, 5, 6, 5, 6, 4, 4, 4, 3, 4};
    for (size_t i = 0; i < sizeof n / sizeof n[0]; i++)
        TEST_ASSERT_EQUAL_INT(GBV_USAGE, gbcon_parse(n[i], bad[i], &o, err));
    TEST_ASSERT_EQUAL_INT(0, fclose(err));

    TEST_ASSERT_NOT_NULL(strstr(draw(19, 80, false, 0, 0u), "needs at least 80x20"));
    TEST_ASSERT_NOT_NULL(strstr(draw(20, 79, false, 0, 0u), "needs at least 80x20"));
    const char *s = draw(20, 80, false, 0, 0u);
    TEST_ASSERT_NOT_NULL(strstr(s, "waiting for the log's first record"));
    size_t rows = 0;
    for (const char *p = s; *p != '\0'; p++)
        rows += *p == '\n';
    TEST_ASSERT_EQUAL_size_t(20, rows);
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_vault_state);
    RUN_TEST(test_timeline_and_alerts);
    RUN_TEST(test_monitor_and_status);
    RUN_TEST(test_boots);
    RUN_TEST(test_real_log);
    RUN_TEST(test_exit_status);
    RUN_TEST(test_once_trailing_bytes);
    RUN_TEST(test_arguments_and_size);
    return UNITY_END();
}
