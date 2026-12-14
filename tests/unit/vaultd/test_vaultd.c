/*
 * test_vaultd.c - vaultd core tests on a real directory under /tmp.
 * Tab 7: UT-M5-01 (state machine, every state x event), UT-M5-02 (permission
 * matrix, type x class x read/write, against tab 5), UT-M5-03 (fail closed:
 * crypto error, missing key, LOCKDOWN flag).
 *
 * The permission callback below holds the tab 5 grants; on QNX the same
 * question goes to secpol_check_permission().
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <dirent.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../ossl_fail.h"
#include "fake_domain.h"
#include "tree.h"
#include "unity.h"
#include "vault_store.h"
#include "vaultd.h"

/* ---- tab 5 "vault" class grants ---- */

static const char *const NAV_GRANTS[] = {"nav_read",    "nav_write",  "prefs_read",
                                         "prefs_write", "tokens_own", NULL};
static const char *const SYNC_GRANTS[] = {
    "contacts_read", "contacts_write", "devices_read", "devices_write",
    "prefs_read",    "prefs_write",    "tokens_own",   NULL};

static char asked[32]; /* the last permission vaultd asked about */
static bool grant_all; /* a policy that grants everything to everyone */

static bool perm(void *ctx, const vaultd_caller_t *c, const char *p)
{
    (void)ctx;
    (void)snprintf(asked, sizeof asked, "%s", p);
    if (grant_all)
        return true;
    const char *const *g = NULL;
    if (strcmp(c->type, "navapp_t") == 0)
        g = NAV_GRANTS;
    else if (strcmp(c->type, "phonesync_t") == 0)
        g = SYNC_GRANTS;
    for (; g != NULL && *g != NULL; g++)
        if (strcmp(*g, p) == 0)
            return true;
    return false; /* untrusted_app_t and anything else: nothing */
}

static const vaultd_caller_t NAV = {"navapp_t", NULL};
static const vaultd_caller_t SYNC = {"phonesync_t", NULL};
static const vaultd_caller_t UNTRUSTED = {"untrusted_app_t", NULL};

/* ---- auditd certificate signing, reporter, clock ---- */

static gb_erase_cert_t certs[128];
static size_t ncerts;
static bool sign_fails;
static int sign_fail_call; /* fail only the n-th call (1-based), 0 = never */
static int sign_calls;
static bool jam_run_on_sign; /* the next run-file save fails (run.tmp a directory) */
static char root[64];
static uint64_t audit_seq;

static gb_status_t sign(void *ctx, gb_erase_cert_t *c)
{
    (void)ctx;
    sign_calls++;
    if (sign_fails || sign_calls == sign_fail_call)
        return GB_EBUSY;
    if (jam_run_on_sign) {
        char p[96];
        (void)snprintf(p, sizeof p, "%s/run.tmp", root);
        TEST_ASSERT_EQUAL_INT(0, mkdir(p, 0700));
    }
    c->seq = ++audit_seq;
    memset(c->sig, 0xA5, sizeof c->sig); /* auditd's signature is checked in its own tests */
    if (ncerts < 128)
        certs[ncerts++] = *c;
    return GB_OK;
}

static uint32_t events[256];
static size_t nevents;

static void rec_event(void *ctx, uint32_t type, uint32_t sev, gb_driver_id_t d, const char *s)
{
    (void)ctx;
    (void)sev;
    (void)d;
    (void)s;
    if (nevents < 256)
        events[nevents++] = type;
}

static size_t count_events(uint32_t type)
{
    size_t n = 0;
    for (size_t i = 0; i < nevents; i++)
        n += events[i] == type;
    return n;
}

static uint64_t clock_ms;

static uint64_t now_ms(void *ctx)
{
    (void)ctx;
    return clock_ms;
}

/* ---- fixture ---- */

#define P 500u /* heartbeat period in ms */

static vaultd_t vd;
static vaultd_env_t env;
static gb_msg_t req, rep;

static void key_for(gb_driver_id_t d, uint8_t salt, uint8_t out[32])
{
    for (int i = 0; i < 32; i++)
        out[i] = (uint8_t)(d * 31u + (unsigned)i * 7u + salt);
}

void setUp(void)
{
    ncerts = 0;
    grant_all = false;
    sign_fails = false;
    sign_fail_call = 0;
    jam_run_on_sign = false;
    sign_calls = 0;
    audit_seq = 100;
    nevents = 0;
    clock_ms = 1000000;
    (void)snprintf(root, sizeof root, "/tmp/gb_vault_XXXXXX");
    TEST_ASSERT_NOT_NULL(mkdtemp(root));
    memset(&env, 0, sizeof env);
    env.root = root;
    env.domain = fdom_reset();
    env.perm = (vaultd_perm_ops_t){perm, NULL};
    env.audit = (vaultd_audit_ops_t){sign, NULL};
    env.events = (vaultd_report_ops_t){rec_event, NULL};
    env.now_ms = now_ms;
    env.hb_period_ms = P;
    memset(env.device_id, 0x3C, sizeof env.device_id);
    env.epoch = 7;
    env.boot = 42;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, vaultd_init(&vd, &env));
}

void tearDown(void)
{
    vaultd_shutdown(&vd);
    TEST_ASSERT_EQUAL_INT(0, tree_remove(root));
}

static void assert_reply_valid(void)
{
    uint8_t wire[GB_WIRE_MAX];
    size_t n = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbp_encode(&rep, wire, sizeof wire, &n));
}

static gb_status_t vkey_cmd(uint8_t sub, gb_driver_id_t d, uint8_t salt, uint32_t flags)
{
    (void)gbp_init(&req, GB_MT_VKEY_REQ);
    req.u.vkey_req.driver = d;
    req.u.vkey_req.flags = flags;
    req.u.vkey_req.key_len = 32;
    key_for(d, salt, req.u.vkey_req.vkey);
    return vaultd_handle(&vd, sub, NULL, &req, &rep);
}

static gb_status_t create(gb_driver_id_t d)
{
    return vkey_cmd(GB_SUB_VAULT_CREATE, d, 0, 0);
}

static gb_status_t unlock(gb_driver_id_t d)
{
    return vkey_cmd(GB_SUB_VAULT_UNLOCK, d, 0, GB_F_REAUTH);
}

static gb_status_t driver_cmd(uint8_t sub, gb_driver_id_t d)
{
    (void)gbp_init(&req, GB_MT_DRIVER_REQ);
    req.u.driver_req.driver = d;
    return vaultd_handle(&vd, sub, NULL, &req, &rep);
}

static gb_status_t heartbeat(uint32_t state)
{
    (void)gbp_init(&req, GB_MT_HEARTBEAT);
    req.u.heartbeat.seq = clock_ms;
    req.u.heartbeat.state = state;
    return vaultd_handle(&vd, GB_SUB_VAULT_HEARTBEAT, NULL, &req, &rep);
}

static gb_status_t lockdown(void)
{
    (void)gbp_init(&req, GB_MT_LOCKDOWN_REQ);
    req.u.lockdown_req.reason = 1;
    return vaultd_handle(&vd, GB_SUB_VAULT_LOCKDOWN, NULL, &req, &rep);
}

static gb_status_t put(const vaultd_caller_t *c, uint32_t cls, const char *key, const char *val)
{
    (void)gbp_init(&req, GB_MT_REC_REQ);
    req.u.rec_req.cls = cls;
    (void)snprintf(req.u.rec_req.key, GB_MAX_NAME, "%s", key);
    req.u.rec_req.val_len = (uint32_t)strlen(val);
    memcpy(req.u.rec_req.val, val, strlen(val));
    return vaultd_handle(&vd, GB_SUB_VAULT_PUT, c, &req, &rep);
}

static gb_status_t rec_cmd(uint8_t sub, const vaultd_caller_t *c, uint32_t cls, const char *key)
{
    (void)gbp_init(&req, GB_MT_REC_REQ);
    req.u.rec_req.cls = cls;
    (void)snprintf(req.u.rec_req.key, GB_MAX_NAME, "%s", key);
    return vaultd_handle(&vd, sub, c, &req, &rep);
}

static gb_status_t list(const vaultd_caller_t *c, uint32_t cls, uint32_t cursor)
{
    (void)gbp_init(&req, GB_MT_LIST_REQ);
    req.u.list_req.cls = cls;
    req.u.list_req.cursor = cursor;
    return vaultd_handle(&vd, GB_SUB_VAULT_LIST, c, &req, &rep);
}

/* Healthy monitor, then d unlocked with a fresh login: the normal state. */
static void open_vault(gb_driver_id_t d)
{
    TEST_ASSERT_EQUAL_UINT32(GB_OK, heartbeat(GB_MON_HEALTHY));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, unlock(d));
}

static gb_status_t restart(void)
{
    vaultd_shutdown(&vd);
    return vaultd_init(&vd, &env);
}

static void path_in_vault(char *out, size_t n, gb_driver_id_t d, const char *rest)
{
    (void)snprintf(out, n, "%s/%03u%s", root, (unsigned)d, rest);
}

/* The LOCKDOWN flag as written in the state file: 1, 0, or -1 if the file
 * is missing or not what vaultd writes. */
static int state_flag(void)
{
    char p[128];
    (void)snprintf(p, sizeof p, "%s/state", root);
    FILE *f = fopen(p, "rb");
    if (f == NULL)
        return -1;
    unsigned char b[6];
    const size_t n = fread(b, 1, sizeof b, f);
    (void)fclose(f);
    if (n != 5u || memcmp(b, "GBVS", 4) != 0 || b[4] > 1u)
        return -1;
    return b[4];
}

/* The one record file in a class directory (fails if not exactly one). */
static void only_record(gb_driver_id_t d, uint32_t cls, char *out, size_t n)
{
    char dir[160];
    (void)snprintf(dir, sizeof dir, "%s/%03u/%u", root, (unsigned)d, (unsigned)cls);
    TEST_ASSERT_TRUE(tree_only_file(dir, out, n));
}

static void flip_byte(const char *path, long off)
{
    const int fd = open(path, O_RDWR);
    TEST_ASSERT_TRUE(fd >= 0);
    uint8_t b = 0;
    TEST_ASSERT_EQUAL_INT(1, (int)pread(fd, &b, 1, off));
    b ^= 1u;
    TEST_ASSERT_EQUAL_INT(1, (int)pwrite(fd, &b, 1, off));
    (void)close(fd);
}

/* The driver's state as seen from outside: 0 none, 1 locked, 2 unlocked. */
static int probe(gb_driver_id_t d)
{
    if (!vd.exists[d])
        return 0;
    return vd.active == d && !vd.lockdown ? 2 : 1;
}

/* Tab 4 table, including the pairs it does not allow. */
/* UT-M5-01: every (state, event) pair of the vault state machine */
static void test_state_machine(void)
{
    enum { S_NONE, S_LOCKED, S_UNLOCKED };
    enum { E_CREATE, E_UNLOCK, E_UNLOCK_BAD, E_LOCK, E_DESTROY, E_LOCKDOWN, E_COUNT };
    static const struct {
        gb_status_t st;
        int next;
    } want[3][E_COUNT] = {
        /* NONE */
        {{GB_OK, S_LOCKED},
         {GB_ENOENT, S_NONE},
         {GB_ENOENT, S_NONE},
         {GB_ENOENT, S_NONE},
         {GB_ENOENT, S_NONE},
         {GB_OK, S_NONE}},
        /* LOCKED */
        {{GB_EBUSY, S_LOCKED},
         {GB_OK, S_UNLOCKED},
         {GB_ECRYPTO, S_LOCKED},
         {GB_OK, S_LOCKED},
         {GB_OK, S_NONE},
         {GB_OK, S_LOCKED}},
        /* UNLOCKED */
        {{GB_EBUSY, S_UNLOCKED},
         {GB_OK, S_UNLOCKED},
         {GB_ECRYPTO, S_LOCKED},
         {GB_OK, S_LOCKED},
         {GB_OK, S_NONE},
         {GB_OK, S_LOCKED}},
    };
    for (int s = S_NONE; s <= S_UNLOCKED; s++) {
        for (int e = 0; e < E_COUNT; e++) {
            tearDown();
            setUp();
            const gb_driver_id_t d = 5;
            if (s >= S_LOCKED)
                TEST_ASSERT_EQUAL_UINT32(GB_OK, create(d));
            TEST_ASSERT_EQUAL_UINT32(GB_OK, heartbeat(GB_MON_HEALTHY));
            if (s == S_UNLOCKED)
                TEST_ASSERT_EQUAL_UINT32(GB_OK, unlock(d));
            TEST_ASSERT_EQUAL_INT(s, probe(d));
            gb_status_t st = GB_EINVAL;
            switch (e) {
            case E_CREATE:
                st = create(d);
                break;
            case E_UNLOCK:
                st = unlock(d);
                break;
            case E_UNLOCK_BAD:
                st = vkey_cmd(GB_SUB_VAULT_UNLOCK, d, 9, GB_F_REAUTH);
                break;
            case E_LOCK:
                st = driver_cmd(GB_SUB_VAULT_LOCK, d);
                break;
            case E_DESTROY:
                st = driver_cmd(GB_SUB_VAULT_DESTROY, d);
                break;
            default:
                st = lockdown();
                break;
            }
            char msg[48]; /* room for two ints at any value: gcc checks it */
            (void)snprintf(msg, sizeof msg, "state %d event %d", s, e);
            TEST_ASSERT_EQUAL_UINT32_MESSAGE(want[s][e].st, st, msg);
            TEST_ASSERT_EQUAL_INT_MESSAGE(want[s][e].next, probe(d), msg);
            assert_reply_valid();
        }
    }
}

/* UT-M5-01: LOCKDOWN is left only by a fresh login after a HEALTHY heartbeat */
static void test_lockdown_exit_rules(void)
{
    TEST_ASSERT_TRUE(vd.lockdown); /* every start */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, create(1));
    TEST_ASSERT_EQUAL_UINT32(GB_ELOCKED, unlock(1)); /* no heartbeat yet */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, heartbeat(GB_MON_SUSPECT));
    TEST_ASSERT_EQUAL_UINT32(GB_ELOCKED, unlock(1)); /* not HEALTHY */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, heartbeat(GB_MON_HEALTHY));
    TEST_ASSERT_EQUAL_UINT32(GB_ELOCKED, vkey_cmd(GB_SUB_VAULT_UNLOCK, 1, 0, 0)); /* no REAUTH */
    clock_ms += 3ull * P + 1u;
    TEST_ASSERT_EQUAL_UINT32(GB_ELOCKED, unlock(1)); /* heartbeat too old */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, heartbeat(GB_MON_HEALTHY));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, unlock(1));
    TEST_ASSERT_FALSE(vd.lockdown);
    TEST_ASSERT_EQUAL_INT(0, state_flag()); /* cleared on disk too */
    /* outside LOCKDOWN an unlock without REAUTH is fine (a driver switch) */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, driver_cmd(GB_SUB_VAULT_LOCK, 1));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, vkey_cmd(GB_SUB_VAULT_UNLOCK, 1, 0, 0));
}

/* UT-M5-01: outside LOCKDOWN an unlock still needs a fresh heartbeat */
static void test_unlock_checks_monitor(void)
{
    TEST_ASSERT_EQUAL_UINT32(GB_OK, create(1));
    open_vault(1);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, driver_cmd(GB_SUB_VAULT_LOCK, 1)); /* logout */
    clock_ms += 3ull * P + 1u; /* sentryd stalls; no tick has run yet */
    TEST_ASSERT_EQUAL_UINT32(GB_ELOCKED, unlock(1));
    TEST_ASSERT_EQUAL_INT(1, state_flag()); /* the stall put vaultd in LOCKDOWN */
    open_vault(1);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, put(&NAV, GB_CLASS_NAV, "home", "x"));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, heartbeat(GB_MON_SUSPECT));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, put(&NAV, GB_CLASS_NAV, "home", "y")); /* stays open */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, driver_cmd(GB_SUB_VAULT_LOCK, 1));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, unlock(1)); /* SUSPECT: the driver logs back in */
    TEST_ASSERT_EQUAL_INT(0, state_flag());
    TEST_ASSERT_EQUAL_UINT32(GB_OK, driver_cmd(GB_SUB_VAULT_LOCK, 1));
    clock_ms += 3ull * P + 1u; /* but a SUSPECT heartbeat that goes stale is LOCKDOWN */
    TEST_ASSERT_EQUAL_UINT32(GB_ELOCKED, unlock(1));
    TEST_ASSERT_EQUAL_INT(1, state_flag());
}

/* Called directly, without the resource manager's checks: driver and class
 * out of range are refused before anything is indexed by them */
static void test_handle_rechecks_ranges(void)
{
    TEST_ASSERT_EQUAL_UINT32(GB_OK, create(1));
    open_vault(1);
    const gb_driver_id_t bad_d[] = {0u, GB_MAX_DRIVERS + 1u, 0xFFFFFFFFu};
    for (size_t i = 0; i < 3; i++) {
        TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, driver_cmd(GB_SUB_VAULT_LOCK, bad_d[i]));
        TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, driver_cmd(GB_SUB_VAULT_DESTROY, bad_d[i]));
        TEST_ASSERT_EQUAL_UINT32(GB_EINVAL,
                                 vkey_cmd(GB_SUB_VAULT_UNLOCK, bad_d[i], 0, GB_F_REAUTH));
        TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, vkey_cmd(GB_SUB_VAULT_CREATE, bad_d[i], 0, 0));
    }
    const uint32_t bad_c[] = {0u, GB_CLASS_COUNT + 1u, 0xFFFFFFFFu};
    for (size_t i = 0; i < 3; i++) {
        TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, rec_cmd(GB_SUB_VAULT_GET, &NAV, bad_c[i], "home"));
        TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, rec_cmd(GB_SUB_VAULT_DEL, &NAV, bad_c[i], "home"));
        TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, list(&NAV, bad_c[i], 0));
    }
    TEST_ASSERT_EQUAL_UINT32(GB_OK, put(&NAV, GB_CLASS_NAV, "home", "x")); /* still open */
}

/* UT-M5-01: one vault open at a time; keyd must lock the old one first */
static void test_one_vault_open(void)
{
    TEST_ASSERT_EQUAL_UINT32(GB_OK, create(1));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, create(2));
    open_vault(1);
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, unlock(2));
    TEST_ASSERT_EQUAL_INT(2, probe(1));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, driver_cmd(GB_SUB_VAULT_LOCK, 1));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, unlock(2));
    TEST_ASSERT_EQUAL_INT(1, probe(1));
    TEST_ASSERT_EQUAL_INT(2, probe(2));
}

/* vaultd asks for exactly the permission the tab 5 policy names. */
/* UT-M5-02: every app type x class x read/write against the tab 5 grants */
static void test_permission_matrix(void)
{
    static const char *const CLS[GB_CLASS_COUNT + 1] = {NULL,      "contacts", "nav",
                                                        "devices", "tokens",   "prefs"};
    const vaultd_caller_t *types[] = {&NAV, &SYNC, &UNTRUSTED};
    TEST_ASSERT_EQUAL_UINT32(GB_OK, create(1));
    open_vault(1);
    for (size_t t = 0; t < 3; t++) {
        for (uint32_t cls = GB_CLASS_CONTACTS; cls <= GB_CLASS_COUNT; cls++) {
            for (int write = 0; write <= 1; write++) {
                char want_perm[32];
                if (cls == GB_CLASS_TOKENS)
                    (void)snprintf(want_perm, sizeof want_perm, "tokens_own");
                else
                    (void)snprintf(want_perm, sizeof want_perm, "%s_%s", CLS[cls],
                                   write ? "write" : "read");
                const bool granted = perm(NULL, types[t], want_perm);
                const size_t denied_before = count_events(EV_VAULT_ACCESS_DENIED);
                char msg[64];
                (void)snprintf(msg, sizeof msg, "%s %s", types[t]->type, want_perm);
                if (write) {
                    const gb_status_t st = put(types[t], cls, "k", "v");
                    TEST_ASSERT_EQUAL_STRING_MESSAGE(want_perm, asked, msg);
                    TEST_ASSERT_EQUAL_UINT32_MESSAGE(granted ? GB_OK : GB_EPERM, st, msg);
                    const gb_status_t ds = rec_cmd(GB_SUB_VAULT_DEL, types[t], cls, "k");
                    TEST_ASSERT_EQUAL_UINT32_MESSAGE(granted ? GB_OK : GB_EPERM, ds, msg);
                } else {
                    const gb_status_t st = rec_cmd(GB_SUB_VAULT_GET, types[t], cls, "k");
                    TEST_ASSERT_EQUAL_STRING_MESSAGE(want_perm, asked, msg);
                    TEST_ASSERT_EQUAL_UINT32_MESSAGE(granted ? GB_ENOENT : GB_EPERM, st, msg);
                    assert_reply_valid();
                    const gb_status_t ls = list(types[t], cls, 0);
                    TEST_ASSERT_EQUAL_UINT32_MESSAGE(granted ? GB_OK : GB_EPERM, ls, msg);
                    assert_reply_valid();
                }
                /* every denial is visible to sentryd */
                TEST_ASSERT_EQUAL_size_t_MESSAGE(denied_before + (granted ? 0u : 2u),
                                                 count_events(EV_VAULT_ACCESS_DENIED), msg);
            }
        }
    }
}

/* UT-M5-02: tokens_own means each app type sees only its own tokens */
static void test_tokens_are_per_app(void)
{
    TEST_ASSERT_EQUAL_UINT32(GB_OK, create(1));
    open_vault(1);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, put(&NAV, GB_CLASS_TOKENS, "oauth", "nav-secret"));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, put(&SYNC, GB_CLASS_TOKENS, "oauth", "sync-secret"));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, rec_cmd(GB_SUB_VAULT_GET, &NAV, GB_CLASS_TOKENS, "oauth"));
    TEST_ASSERT_EQUAL_MEMORY("nav-secret", rep.u.rec_rep.val, 10);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, rec_cmd(GB_SUB_VAULT_GET, &SYNC, GB_CLASS_TOKENS, "oauth"));
    TEST_ASSERT_EQUAL_MEMORY("sync-secret", rep.u.rec_rep.val, 11);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, put(&NAV, GB_CLASS_TOKENS, "nav-only", "x"));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, list(&SYNC, GB_CLASS_TOKENS, 0));
    TEST_ASSERT_EQUAL_UINT32(1, rep.u.list_rep.count);
    TEST_ASSERT_EQUAL_STRING("oauth", rep.u.list_rep.names[0]);
    TEST_ASSERT_EQUAL_UINT32(GB_ENOENT,
                             rec_cmd(GB_SUB_VAULT_GET, &SYNC, GB_CLASS_TOKENS, "nav-only"));
    TEST_ASSERT_EQUAL_UINT32(GB_ENOENT,
                             rec_cmd(GB_SUB_VAULT_DEL, &SYNC, GB_CLASS_TOKENS, "nav-only"));
}

/* UT-M5-01: a re-login after VAULT_LOCKDOWN needs a heartbeat sent after it */
static void test_lockdown_needs_new_heartbeat(void)
{
    TEST_ASSERT_EQUAL_UINT32(GB_OK, create(1));
    open_vault(1);
    clock_ms += 10u;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, lockdown());
    clock_ms += 10u;
    TEST_ASSERT_EQUAL_UINT32(GB_ELOCKED, unlock(1)); /* last heartbeat predates it */
    TEST_ASSERT_TRUE(vd.lockdown);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, heartbeat(GB_MON_HEALTHY));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, unlock(1));
    /* a BLIND heartbeat is not "a heartbeat after" either */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, lockdown());
    TEST_ASSERT_EQUAL_UINT32(GB_OK, heartbeat(GB_MON_BLIND));
    TEST_ASSERT_EQUAL_UINT32(GB_ELOCKED, unlock(1));
}

/* A destroy cut off by a crash after its first step: the restart removes the
 * records at once and the tick gets the certificate */
static void test_destroy_survives_crash(void)
{
    TEST_ASSERT_EQUAL_UINT32(GB_OK, create(1));
    open_vault(1);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, put(&NAV, GB_CLASS_NAV, "home", "x"));
    char live[160], dead[180];
    path_in_vault(live, sizeof live, 1, "");
    (void)snprintf(dead, sizeof dead, "%s.dead", live);
    TEST_ASSERT_EQUAL_INT(0, rename(live, dead)); /* the crash */
    sign_fails = true;                            /* and auditd is not up yet */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, restart());
    TEST_ASSERT_EQUAL_INT(0, probe(1));
    TEST_ASSERT_TRUE(vd.cert_owed[1]);
    char cls[192];
    (void)snprintf(cls, sizeof cls, "%s/%u", dead, (unsigned)GB_CLASS_NAV);
    TEST_ASSERT_NOT_EQUAL_INT(0, access(cls, F_OK)); /* records gone at start */
    vaultd_tick(&vd);
    TEST_ASSERT_EQUAL_size_t(0, ncerts); /* auditd still down */
    sign_fails = false;
    vaultd_tick(&vd);
    TEST_ASSERT_EQUAL_size_t(1, ncerts);
    TEST_ASSERT_EQUAL_UINT32(1, certs[0].body.driver);
    TEST_ASSERT_FALSE(vd.cert_owed[1]);
    TEST_ASSERT_NOT_EQUAL_INT(0, access(dead, F_OK)); /* marker gone */
    TEST_ASSERT_EQUAL_UINT32(GB_ENOENT, driver_cmd(GB_SUB_VAULT_DESTROY, 1));
}

/* A crash after the records are gone but before the certificate: the
 * caller's retry gets it, counted once */
static void test_destroy_retry_after_restart(void)
{
    TEST_ASSERT_EQUAL_UINT32(GB_OK, create(3));
    sign_fails = true;
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, driver_cmd(GB_SUB_VAULT_DESTROY, 3));
    sign_fails = false;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, restart());
    TEST_ASSERT_TRUE(vd.cert_owed[3]);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, driver_cmd(GB_SUB_VAULT_DESTROY, 3));
    TEST_ASSERT_EQUAL_UINT32(1, rep.u.erase_rep.count);
    TEST_ASSERT_EQUAL_size_t(1, ncerts);
}

/* An id reused while its old erase still owes a certificate: two erases,
 * two certificates */
static void test_reused_id_gets_own_certificate(void)
{
    TEST_ASSERT_EQUAL_UINT32(GB_OK, create(4));
    sign_fails = true;
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, driver_cmd(GB_SUB_VAULT_DESTROY, 4));
    sign_fails = false;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, create(4)); /* keyd enrols a new driver 4 */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, driver_cmd(GB_SUB_VAULT_DESTROY, 4));
    TEST_ASSERT_EQUAL_size_t(2, ncerts);
    TEST_ASSERT_EQUAL_UINT64(102, rep.u.erase_rep.first_seq); /* this erase's own */
}

/* DESTROY_ALL failing part-way: the reply of the retry that finishes counts
 * every vault of the run and the first certificate */
static void test_destroy_all_partial_failure(void)
{
    const gb_driver_id_t ids[] = {2, 5, 9};
    for (size_t i = 0; i < 3; i++)
        TEST_ASSERT_EQUAL_UINT32(GB_OK, create(ids[i]));
    sign_fail_call = 2;
    (void)gbp_init(&req, GB_MT_EMPTY_REQ);
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY,
                             vaultd_handle(&vd, GB_SUB_VAULT_DESTROY_ALL, NULL, &req, &rep));
    assert_reply_valid();
    vaultd_tick(&vd); /* must not take the owed certificate from the run */
    TEST_ASSERT_EQUAL_size_t(1, ncerts);
    (void)gbp_init(&req, GB_MT_EMPTY_REQ);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, vaultd_handle(&vd, GB_SUB_VAULT_DESTROY_ALL, NULL, &req, &rep));
    TEST_ASSERT_EQUAL_UINT32(3, rep.u.erase_rep.count);
    TEST_ASSERT_EQUAL_UINT64(101, rep.u.erase_rep.first_seq);
    TEST_ASSERT_EQUAL_size_t(3, ncerts);
    /* the next run starts from zero */
    (void)gbp_init(&req, GB_MT_EMPTY_REQ);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, vaultd_handle(&vd, GB_SUB_VAULT_DESTROY_ALL, NULL, &req, &rep));
    TEST_ASSERT_EQUAL_UINT32(0, rep.u.erase_rep.count);
}

/* review R1: DESTROY_ALL closes the open vault before it erases anything,
 * so a run that stops part way leaves no vault open. */
/* UT-M5-03 */
static void test_destroy_all_locks_first(void)
{
    const gb_driver_id_t ids[] = {2, 5, 9};
    for (size_t i = 0; i < 3; i++)
        TEST_ASSERT_EQUAL_UINT32(GB_OK, create(ids[i]));
    open_vault(9);
    TEST_ASSERT_EQUAL_UINT32(9, vd.active);
    sign_fail_call = 1; /* stops at vault 2, before 9 is reached */
    (void)gbp_init(&req, GB_MT_EMPTY_REQ);
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY,
                             vaultd_handle(&vd, GB_SUB_VAULT_DESTROY_ALL, NULL, &req, &rep));
    TEST_ASSERT_EQUAL_UINT32(0, vd.active);
    TEST_ASSERT_EQUAL_size_t(0, vd.rkey.len);
}

/* review R8: an unlock that runs out of memory inside OpenSSL is GB_EBUSY,
 * and the vault that is open stays open: it is not a wrong key. */
/* UT-M5-03 */
static void test_memory_failure_is_not_a_wrong_key(void)
{
    TEST_ASSERT_EQUAL_UINT32(GB_OK, create(4));
    open_vault(4);
    ossl_fail_over = 0;
    const gb_status_t st = unlock(4);
    ossl_fail_over = SIZE_MAX;
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, st);
    TEST_ASSERT_EQUAL_UINT32(4, vd.active);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, unlock(4));
}

/* review nit: a start whose state-file write fails still starts, in
 * LOCKDOWN, and the tick writes the file once it can */
/* UT-M5-03 */
static void test_start_state_write_owed(void)
{
    char tmp[96];
    (void)snprintf(tmp, sizeof tmp, "%s/state.tmp", root);
    TEST_ASSERT_EQUAL_INT(0, mkdir(tmp, 0700)); /* the state file cannot be written */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, restart());
    TEST_ASSERT_TRUE(vd.lockdown);
    TEST_ASSERT_TRUE(vd.state_owed);
    TEST_ASSERT_EQUAL_INT(0, rmdir(tmp));
    vaultd_tick(&vd);
    TEST_ASSERT_FALSE(vd.state_owed);
    TEST_ASSERT_EQUAL_INT(1, state_flag());
}

/* S1: a vault is an encryption domain. Create makes domain d under a key
 * derived from the vault key (never the vault key itself, never the record
 * key, never another driver's), gives it the vault directory and leaves it
 * locked; unlock opens it only with the right key; lock locks it. */
/* UT-M5-04 */
static void test_domain_lifecycle(void)
{
    TEST_ASSERT_EQUAL_UINT32(GB_OK, create(4));
    TEST_ASSERT_TRUE(fdom.exists[4]);
    TEST_ASSERT_FALSE(fdom.unlocked[4]); /* created locked */
    char dir[128];
    path_in_vault(dir, sizeof dir, 4, "");
    TEST_ASSERT_EQUAL_STRING(dir, fdom.dir[4]);
    TEST_ASSERT_EQUAL_size_t(64, fdom.key[4].len);
    uint8_t vkey[32];
    key_for(4, 0, vkey);
    TEST_ASSERT_TRUE(memcmp(fdom.key[4].b, vkey, 32) != 0);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, create(5));
    TEST_ASSERT_TRUE(memcmp(fdom.key[4].b, fdom.key[5].b, 64) != 0);

    open_vault(4);
    TEST_ASSERT_TRUE(fdom.unlocked[4]);
    TEST_ASSERT_EQUAL_size_t(32, vd.rkey.len);
    TEST_ASSERT_TRUE(memcmp(vd.rkey.b, vkey, 32) != 0);
    TEST_ASSERT_TRUE(memcmp(vd.rkey.b, fdom.key[4].b, 32) != 0);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, driver_cmd(GB_SUB_VAULT_LOCK, 4));
    TEST_ASSERT_FALSE(fdom.unlocked[4]);
    TEST_ASSERT_EQUAL_size_t(0, vd.rkey.len);

    /* a wrong key leaves it locked */
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, vkey_cmd(GB_SUB_VAULT_UNLOCK, 4, 9, GB_F_REAUTH));
    TEST_ASSERT_FALSE(fdom.unlocked[4]);
    TEST_ASSERT_EQUAL_UINT32(0, vd.active);
    /* the domain opens but the check file does not: locked again */
    char chk[128];
    path_in_vault(chk, sizeof chk, 4, "/check");
    FILE *f = fopen(chk, "r+b");
    TEST_ASSERT_NOT_NULL(f);
    TEST_ASSERT_EQUAL_INT(0, fseek(f, 20, SEEK_SET));
    const int c = fgetc(f);
    TEST_ASSERT_EQUAL_INT(0, fseek(f, 20, SEEK_SET));
    TEST_ASSERT_EQUAL_INT(c ^ 1, fputc(c ^ 1, f));
    TEST_ASSERT_EQUAL_INT(0, fclose(f));
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, unlock(4));
    TEST_ASSERT_FALSE(fdom.unlocked[4]);
    /* a vault whose domain is gone opens nothing */
    fdom.exists[5] = false;
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, unlock(5));
    /* lock of a vault that is not open still locks its domain */
    fdom.unlocked[5] = true;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, driver_cmd(GB_SUB_VAULT_LOCK, 5));
    TEST_ASSERT_FALSE(fdom.unlocked[5]);
}

/* S1, no silent downgrade: a vault partition that cannot encrypt, or a
 * master key size vaultd cannot give, stops vaultd; a restart locks every
 * domain, whatever was left open. */
/* UT-M5-04 */
static void test_domain_start(void)
{
    TEST_ASSERT_EQUAL_UINT32(GB_OK, create(3));
    fdom.unlocked[3] = true; /* left open by a vaultd that died */
    fdom.nops = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, restart());
    TEST_ASSERT_EQUAL_size_t(0, fdom_unlocked_count());
    size_t locks = 0;
    for (size_t i = 0; i < fdom.nops; i++)
        locks += fdom.ops[i] == FD_LOCK;
    TEST_ASSERT_EQUAL_size_t(GB_MAX_DRIVERS, locks);
    /* at a start, a failed lock matters only for a vault's domain */
    fdom.fail_lock = 50; /* no vault 50 */
    nevents = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, restart());
    TEST_ASSERT_FALSE(vd.lock_owed[50]);
    TEST_ASSERT_EQUAL_size_t(1, count_events(EV_SELF_LOCK)); /* the start record only */
    fdom.fail_lock = 3;
    fdom.unlocked[3] = true;
    nevents = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, restart());
    TEST_ASSERT_TRUE(vd.lock_owed[3]);
    TEST_ASSERT_EQUAL_size_t(2, count_events(EV_SELF_LOCK));
    fdom.fail_lock = 0;
    vaultd_tick(&vd);
    TEST_ASSERT_FALSE(fdom.unlocked[3]);

    fdom.no_crypto = true;
    fdom.unlocked[3] = true; /* a refused start still locks every domain first */
    nevents = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, restart());
    TEST_ASSERT_TRUE(vd.broken);
    TEST_ASSERT_EQUAL_size_t(0, fdom_unlocked_count());
    TEST_ASSERT_EQUAL_size_t(1, count_events(EV_SELF_LOCK));
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, unlock(3));
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, create(8));
    fdom.no_crypto = false;
    fdom.key_size = 0;
    fdom.unlocked[3] = true;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, restart());
    TEST_ASSERT_EQUAL_size_t(0, fdom_unlocked_count());
    fdom.key_size = GBC_KEY_MAX + 1u;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, restart());
    fdom.key_size = 32; /* another size the filesystem might take */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, restart());
    vaultd_env_t bad = env;
    bad.domain.lock = NULL;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, vaultd_init(&vd, &bad));
    fdom.key_size = 64;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, restart());
}

/* A domain that does not lock is said once (HIGH), retried by the tick, and
 * never stops the record key being wiped. The lock answers GB_EBUSY, and no
 * other domain opens while it is owed, so two are never open at once. */
/* UT-M5-04 */
static void test_domain_lock_owed(void)
{
    TEST_ASSERT_EQUAL_UINT32(GB_OK, create(6));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, create(9));
    open_vault(6);
    fdom.fail_lock = 6;
    nevents = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, driver_cmd(GB_SUB_VAULT_LOCK, 6));
    TEST_ASSERT_EQUAL_size_t(0, vd.rkey.len);
    TEST_ASSERT_TRUE(fdom.unlocked[6]);
    TEST_ASSERT_TRUE(vd.lock_owed[6]);
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, driver_cmd(GB_SUB_VAULT_LOCK, 6)); /* still owed */
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, unlock(9));
    TEST_ASSERT_FALSE(fdom.unlocked[9]);
    vaultd_tick(&vd);
    TEST_ASSERT_TRUE(fdom.unlocked[6]);
    TEST_ASSERT_EQUAL_size_t(1, count_events(EV_SELF_LOCK)); /* said once */
    fdom.fail_lock = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, unlock(9)); /* the owed lock is tried first */
    TEST_ASSERT_FALSE(fdom.unlocked[6]);
    TEST_ASSERT_FALSE(vd.lock_owed[6]);
    TEST_ASSERT_EQUAL_size_t(1, fdom_unlocked_count());
    TEST_ASSERT_EQUAL_UINT32(GB_OK, driver_cmd(GB_SUB_VAULT_LOCK, 9));
    /* the tick also clears an owed lock; shutdown tries once more */
    open_vault(6);
    fdom.fail_lock = 6;
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, driver_cmd(GB_SUB_VAULT_LOCK, 6));
    fdom.fail_lock = 0;
    vaultd_tick(&vd);
    TEST_ASSERT_FALSE(vd.lock_owed[6]);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, unlock(6));
    fdom.fail_lock = 6;
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, driver_cmd(GB_SUB_VAULT_LOCK, 6));
    fdom.fail_lock = 0;
    vaultd_shutdown(&vd);
    TEST_ASSERT_EQUAL_size_t(0, fdom_unlocked_count());
}

/* Destroy removes the domain (its keys) before the files: crypto-erase
 * first. A remove that fails leaves the vault, so the caller's retry
 * finishes it. A domain with no vault (a create cut short) is cleared by
 * the next create; a create whose directory cannot take the domain leaves
 * neither. */
/* UT-M5-04 */
static void test_domain_destroy_and_leftovers(void)
{
    TEST_ASSERT_EQUAL_UINT32(GB_OK, create(7));
    open_vault(7);
    fdom.fail_remove = 7;
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, driver_cmd(GB_SUB_VAULT_DESTROY, 7));
    TEST_ASSERT_TRUE(vd.exists[7]);
    TEST_ASSERT_FALSE(fdom.unlocked[7]); /* locked first */
    fdom.fail_remove = 0;
    fdom.nops = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, driver_cmd(GB_SUB_VAULT_DESTROY, 7));
    TEST_ASSERT_FALSE(fdom.exists[7]);
    TEST_ASSERT_EQUAL_INT(FD_REMOVE, fdom.ops[0]);
    char p[128];
    path_in_vault(p, sizeof p, 7, "");
    struct stat sb;
    TEST_ASSERT_NOT_EQUAL_INT(0, lstat(p, &sb));

    /* a domain left by a create cut short */
    gb_key_t junk;
    memset(&junk, 0x11, sizeof junk);
    junk.len = 64;
    fdom.exists[9] = true;
    fdom.key[9] = junk;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, create(9));
    TEST_ASSERT_TRUE(memcmp(fdom.key[9].b, junk.b, 64) != 0);
    open_vault(9);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, driver_cmd(GB_SUB_VAULT_LOCK, 9));
    /* the directory cannot take the domain */
    fdom.fail_assign = true;
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, create(10));
    TEST_ASSERT_FALSE(fdom.exists[10]);
    TEST_ASSERT_FALSE(vd.exists[10]);
    path_in_vault(p, sizeof p, 10, "");
    TEST_ASSERT_NOT_EQUAL_INT(0, lstat(p, &sb));
    fdom.fail_assign = false;
    fdom.fail_add = true;
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, create(10));
    TEST_ASSERT_NOT_EQUAL_INT(0, lstat(p, &sb));
    fdom.fail_add = false;
    /* a create cut short whose domain will not go either: it is locked */
    fdom.fail_assign = true;
    fdom.fail_remove = 10;
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, create(10));
    TEST_ASSERT_TRUE(fdom.exists[10]);
    TEST_ASSERT_FALSE(fdom.unlocked[10]);
    fdom.fail_assign = false;
    fdom.fail_remove = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, create(10));
    /* a vault on disk that the table does not know is never erased by a
     * create: the disk is asked before the domain is removed */
    vd.exists[10] = false;
    fdom.nops = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, create(10));
    TEST_ASSERT_EQUAL_size_t(0, fdom.nops);
    TEST_ASSERT_TRUE(fdom.exists[10]);
    vd.exists[10] = true;
}

/* DESTROY_ALL cut off by a restart: the run file keeps the totals, tick
 * leaves the owed certificates to keyd's retry, and the retry's reply
 * counts the whole run, whether the cut came before or after the first
 * certificate */
static void test_destroy_all_survives_restart(void)
{
    const gb_driver_id_t ids[] = {2, 5, 9};
    for (unsigned first_fail = 1; first_fail <= 2; first_fail++) {
        for (size_t i = 0; i < 3; i++)
            TEST_ASSERT_EQUAL_UINT32(GB_OK, create(ids[i]));
        const size_t before = ncerts;
        sign_fail_call = sign_calls + (int)first_fail;
        (void)gbp_init(&req, GB_MT_EMPTY_REQ);
        TEST_ASSERT_EQUAL_UINT32(GB_EBUSY,
                                 vaultd_handle(&vd, GB_SUB_VAULT_DESTROY_ALL, NULL, &req, &rep));
        TEST_ASSERT_EQUAL_size_t(before + first_fail - 1u, ncerts);
        const uint64_t first = first_fail == 1u ? 0u : certs[before].seq;
        TEST_ASSERT_EQUAL_UINT32(GB_OK, restart());
        vaultd_tick(&vd); /* the run is keyd's: no certificate taken */
        TEST_ASSERT_EQUAL_size_t(before + first_fail - 1u, ncerts);
        (void)gbp_init(&req, GB_MT_EMPTY_REQ);
        TEST_ASSERT_EQUAL_UINT32(GB_OK,
                                 vaultd_handle(&vd, GB_SUB_VAULT_DESTROY_ALL, NULL, &req, &rep));
        TEST_ASSERT_EQUAL_UINT32(3, rep.u.erase_rep.count);
        TEST_ASSERT_EQUAL_size_t(before + 3u, ncerts);
        TEST_ASSERT_EQUAL_UINT64(first_fail == 1u ? certs[before].seq : first,
                                 rep.u.erase_rep.first_seq);
        TEST_ASSERT_EQUAL_UINT32(GB_OK, restart()); /* the finished run is gone */
        (void)gbp_init(&req, GB_MT_EMPTY_REQ);
        TEST_ASSERT_EQUAL_UINT32(GB_OK,
                                 vaultd_handle(&vd, GB_SUB_VAULT_DESTROY_ALL, NULL, &req, &rep));
        TEST_ASSERT_EQUAL_UINT32(0, rep.u.erase_rep.count);
    }
}

static void write_run(const uint8_t *b, size_t n)
{
    char p[128];
    (void)snprintf(p, sizeof p, "%s/run", root);
    FILE *f = fopen(p, "wb");
    TEST_ASSERT_NOT_NULL(f);
    TEST_ASSERT_EQUAL_size_t(n, fwrite(b, 1, n, f));
    TEST_ASSERT_EQUAL_INT(0, fclose(f));
}

static const uint8_t RUN_MAGIC[4] = {'G', 'B', 'V', 'R'};

/* UT-M5-03: a run file vaultd did not write stops the start */
static void test_bad_run_file(void)
{
    /* magic, count, first_seq, then a bit per driver id */
    uint8_t b[16 + VS_RUN_DONE_BYTES];
    const struct {
        uint8_t count, seq, byte, bit;
    } bad[] = {
        {2, 7, 0, 2},  /* count 2, one driver marked */
        {1, 0, 0, 2},  /* a count with no first seq */
        {1, 7, 0, 0},  /* driver 0 marked */
        {1, 7, 12, 5}, /* driver 101 marked */
        {0, 7, 0, 0},  /* a first seq with nothing counted */
    };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        memset(b, 0, sizeof b);
        memcpy(b, RUN_MAGIC, sizeof RUN_MAGIC);
        b[4] = bad[i].count;
        b[8] = bad[i].seq;
        if (bad[i].count != 0u || bad[i].bit != 0u)
            b[16 + bad[i].byte] = (uint8_t)(1u << bad[i].bit);
        write_run(b, sizeof b);
        TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, restart());
    }
    write_run(b, sizeof b - 1u); /* short */
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, restart());
    memset(b, 0, sizeof b); /* a valid run: driver 2 counted, seq 7 */
    memcpy(b, RUN_MAGIC, sizeof RUN_MAGIC);
    b[4] = 1;
    b[8] = 7;
    b[16] = 1u << 2;
    write_run(b, sizeof b);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, restart());
    (void)gbp_init(&req, GB_MT_EMPTY_REQ);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, vaultd_handle(&vd, GB_SUB_VAULT_DESTROY_ALL, NULL, &req, &rep));
    TEST_ASSERT_EQUAL_UINT32(1, rep.u.erase_rep.count);
    TEST_ASSERT_EQUAL_UINT64(7, rep.u.erase_rep.first_seq);
}

/* A restart after a vault's certificate was counted in the run file but
 * before its <ddd>.dead marker went: the start clears the marker, and the
 * retry neither signs that vault again nor counts it twice */
static void test_destroy_all_counted_marker_left(void)
{
    const gb_driver_id_t ids[] = {2, 5, 9};
    for (size_t i = 0; i < 3; i++)
        TEST_ASSERT_EQUAL_UINT32(GB_OK, create(ids[i]));
    sign_fail_call = sign_calls + 2; /* vault 2 done and counted, vault 5 fails */
    (void)gbp_init(&req, GB_MT_EMPTY_REQ);
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY,
                             vaultd_handle(&vd, GB_SUB_VAULT_DESTROY_ALL, NULL, &req, &rep));
    TEST_ASSERT_EQUAL_size_t(1, ncerts);
    const uint64_t first = certs[0].seq;
    char p[128];
    (void)snprintf(p, sizeof p, "%s/002.dead", root);
    TEST_ASSERT_EQUAL_INT(0, mkdir(p, 0700)); /* as if the crash came before the rmdir */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, restart());
    struct stat sb;
    TEST_ASSERT_EQUAL_INT(-1, lstat(p, &sb)); /* the start cleared it */
    vaultd_tick(&vd);
    TEST_ASSERT_EQUAL_size_t(1, ncerts);
    (void)gbp_init(&req, GB_MT_EMPTY_REQ);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, vaultd_handle(&vd, GB_SUB_VAULT_DESTROY_ALL, NULL, &req, &rep));
    TEST_ASSERT_EQUAL_UINT32(3, rep.u.erase_rep.count);
    TEST_ASSERT_EQUAL_UINT64(first, rep.u.erase_rep.first_seq);
    TEST_ASSERT_EQUAL_size_t(3, ncerts); /* one certificate per vault */
}

/* The run-file save fails right after a certificate (no restart): the
 * retry does not sign or count that vault again */
static void test_destroy_all_save_fails_after_cert(void)
{
    const gb_driver_id_t ids[] = {2, 5};
    for (size_t i = 0; i < 2; i++)
        TEST_ASSERT_EQUAL_UINT32(GB_OK, create(ids[i]));
    jam_run_on_sign = true;
    (void)gbp_init(&req, GB_MT_EMPTY_REQ);
    TEST_ASSERT_NOT_EQUAL_UINT32(GB_OK,
                                 vaultd_handle(&vd, GB_SUB_VAULT_DESTROY_ALL, NULL, &req, &rep));
    jam_run_on_sign = false;
    TEST_ASSERT_EQUAL_size_t(1, ncerts);
    char p[96];
    (void)snprintf(p, sizeof p, "%s/run.tmp", root);
    TEST_ASSERT_EQUAL_INT(0, rmdir(p));
    (void)gbp_init(&req, GB_MT_EMPTY_REQ);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, vaultd_handle(&vd, GB_SUB_VAULT_DESTROY_ALL, NULL, &req, &rep));
    TEST_ASSERT_EQUAL_UINT32(2, rep.u.erase_rep.count);
    TEST_ASSERT_EQUAL_size_t(2, ncerts); /* vault 2 was not signed twice */
    TEST_ASSERT_EQUAL_UINT64(certs[0].seq, rep.u.erase_rep.first_seq);
}

/* UT-M5-02: one app cannot fill the tokens class for the others */
static void test_token_quota_per_app(void)
{
    TEST_ASSERT_EQUAL_UINT32(GB_OK, create(1));
    open_vault(1);
    for (uint32_t i = 0; i < VAULTD_MAX_TOKENS_PER_APP; i++) {
        char k[16];
        (void)snprintf(k, sizeof k, "t%03u", (unsigned)i);
        TEST_ASSERT_EQUAL_UINT32(GB_OK, put(&SYNC, GB_CLASS_TOKENS, k, "x"));
    }
    TEST_ASSERT_EQUAL_UINT32(GB_EFULL, put(&SYNC, GB_CLASS_TOKENS, "extra", "x"));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, put(&SYNC, GB_CLASS_TOKENS, "t000", "y")); /* overwrite */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, put(&NAV, GB_CLASS_TOKENS, "mine", "x"));
}

/* One token record that will not open (a torn write) must not block
 * other apps' new tokens: the per-app count skips it rather than failing. */
/* UT-M5-02 */
static void test_token_quota_skips_unreadable(void)
{
    TEST_ASSERT_EQUAL_UINT32(GB_OK, create(1));
    open_vault(1);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, put(&SYNC, GB_CLASS_TOKENS, "a", "x"));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, put(&SYNC, GB_CLASS_TOKENS, "b", "x"));
    /* Scribble over one of SYNC's token record files so open_record fails. */
    char tdir[256];
    (void)snprintf(tdir, sizeof tdir, "%s/%03u/%u", root, 1u, (unsigned)GB_CLASS_TOKENS);
    DIR *dp = opendir(tdir);
    TEST_ASSERT_NOT_NULL(dp);
    int corrupted = 0;
    const struct dirent *e;
    while ((e = readdir(dp)) != NULL) {
        if (e->d_name[0] == '.')
            continue;
        char p[512];
        (void)snprintf(p, sizeof p, "%s/%s", tdir, e->d_name);
        FILE *f = fopen(p, "wb");
        if (f != NULL) {
            (void)fputs("garbage", f);
            (void)fclose(f);
            corrupted = 1;
            break;
        }
    }
    (void)closedir(dp);
    TEST_ASSERT_EQUAL_INT(1, corrupted);
    /* NAV's room check iterates SYNC's tokens too: the corrupt one is skipped,
     * not fatal, so NAV can still store a token. */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, put(&NAV, GB_CLASS_TOKENS, "mine", "x"));
}

/* UT-M5-02: a caller type that could alias another type's tokens is refused */
static void test_caller_type_checked(void)
{
    TEST_ASSERT_EQUAL_UINT32(GB_OK, create(1));
    open_vault(1);
    const vaultd_caller_t slash = {"navapp_t/x", NULL};
    const vaultd_caller_t empty = {"", NULL};
    const vaultd_caller_t none = {NULL, NULL};
    grant_all = true; /* the refusal must come from vaultd, not the policy */
    const size_t before = count_events(EV_VAULT_ACCESS_DENIED);
    TEST_ASSERT_EQUAL_UINT32(GB_EPERM, put(&slash, GB_CLASS_TOKENS, "k", "x"));
    TEST_ASSERT_EQUAL_UINT32(GB_EPERM, rec_cmd(GB_SUB_VAULT_GET, &empty, GB_CLASS_TOKENS, "k"));
    TEST_ASSERT_EQUAL_UINT32(GB_EPERM, list(&none, GB_CLASS_TOKENS, 0));
    TEST_ASSERT_EQUAL_UINT32(GB_EPERM, rec_cmd(GB_SUB_VAULT_DEL, NULL, GB_CLASS_NAV, "k"));
    TEST_ASSERT_EQUAL_size_t(before + 4u, count_events(EV_VAULT_ACCESS_DENIED));
}

/* Records: put, overwrite, get, delete, sorted paged list */
static void test_records_round_trip(void)
{
    TEST_ASSERT_EQUAL_UINT32(GB_OK, create(3));
    open_vault(3);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, put(&NAV, GB_CLASS_NAV, "home", "33.6844,73.0479"));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, put(&NAV, GB_CLASS_NAV, "home", "33.7000,73.1000"));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, rec_cmd(GB_SUB_VAULT_GET, &NAV, GB_CLASS_NAV, "home"));
    TEST_ASSERT_EQUAL_UINT32(15, rep.u.rec_rep.val_len);
    TEST_ASSERT_EQUAL_MEMORY("33.7000,73.1000", rep.u.rec_rep.val, 15);
    assert_reply_valid();
    /* a record of the maximum size */
    (void)gbp_init(&req, GB_MT_REC_REQ);
    req.u.rec_req.cls = GB_CLASS_NAV;
    (void)snprintf(req.u.rec_req.key, GB_MAX_NAME, "big");
    req.u.rec_req.val_len = GB_MAX_REC;
    memset(req.u.rec_req.val, 0x5A, GB_MAX_REC);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, vaultd_handle(&vd, GB_SUB_VAULT_PUT, &NAV, &req, &rep));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, rec_cmd(GB_SUB_VAULT_GET, &NAV, GB_CLASS_NAV, "big"));
    TEST_ASSERT_EQUAL_UINT32(GB_MAX_REC, rep.u.rec_rep.val_len);
    TEST_ASSERT_EACH_EQUAL_UINT8(0x5A, rep.u.rec_rep.val, GB_MAX_REC);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, rec_cmd(GB_SUB_VAULT_DEL, &NAV, GB_CLASS_NAV, "big"));
    TEST_ASSERT_EQUAL_UINT32(GB_ENOENT, rec_cmd(GB_SUB_VAULT_GET, &NAV, GB_CLASS_NAV, "big"));
    TEST_ASSERT_EQUAL_UINT32(GB_ENOENT, rec_cmd(GB_SUB_VAULT_DEL, &NAV, GB_CLASS_NAV, "big"));
    /* 20 names in random order come back sorted, 16 then 4 */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, rec_cmd(GB_SUB_VAULT_DEL, &NAV, GB_CLASS_NAV, "home"));
    for (int i = 0; i < 20; i++) {
        char k[8];
        (void)snprintf(k, sizeof k, "p%02d", (i * 7) % 20);
        TEST_ASSERT_EQUAL_UINT32(GB_OK, put(&NAV, GB_CLASS_NAV, k, "x"));
    }
    TEST_ASSERT_EQUAL_UINT32(GB_OK, list(&NAV, GB_CLASS_NAV, 0));
    TEST_ASSERT_EQUAL_UINT32(GB_LIST_PAGE, rep.u.list_rep.count);
    TEST_ASSERT_EQUAL_UINT32(16, rep.u.list_rep.next_cursor);
    TEST_ASSERT_EQUAL_STRING("p00", rep.u.list_rep.names[0]);
    TEST_ASSERT_EQUAL_STRING("p15", rep.u.list_rep.names[15]);
    assert_reply_valid();
    TEST_ASSERT_EQUAL_UINT32(GB_OK, list(&NAV, GB_CLASS_NAV, 16));
    TEST_ASSERT_EQUAL_UINT32(4, rep.u.list_rep.count);
    TEST_ASSERT_EQUAL_UINT32(0, rep.u.list_rep.next_cursor);
    TEST_ASSERT_EQUAL_STRING("p19", rep.u.list_rep.names[3]);
    assert_reply_valid();
    TEST_ASSERT_EQUAL_UINT32(GB_OK, list(&NAV, GB_CLASS_NAV, 99));
    TEST_ASSERT_EQUAL_UINT32(0, rep.u.list_rep.count);
}

/* Nothing on disk gives away a name or a value */
static void test_disk_holds_no_plaintext(void)
{
    TEST_ASSERT_EQUAL_UINT32(GB_OK, create(4));
    open_vault(4);
    TEST_ASSERT_EQUAL_UINT32(GB_OK,
                             put(&SYNC, GB_CLASS_CONTACTS, "alice-mobile", "+92-300-0000000"));
    TEST_ASSERT_TRUE(tree_contains(root, "GBVS")); /* the search works: state file magic */
    TEST_ASSERT_FALSE(tree_contains(root, "alice"));
    TEST_ASSERT_FALSE(tree_contains(root, "+92-300"));
    char rec[256];
    only_record(4, GB_CLASS_CONTACTS, rec, sizeof rec);
    struct stat sb;
    TEST_ASSERT_EQUAL_INT(0, stat(rec, &sb));
    TEST_ASSERT_EQUAL_UINT32(0600, sb.st_mode & 0777u);
    char dir[160];
    path_in_vault(dir, sizeof dir, 4, "");
    TEST_ASSERT_EQUAL_INT(0, stat(dir, &sb));
    TEST_ASSERT_EQUAL_UINT32(0700, sb.st_mode & 0777u);
}

/* A changed record, a record moved to another driver or class, a changed check file. */
/* UT-M5-03: tampered vault files fail closed: an error, never data */
static void test_tampering_fails_closed(void)
{
    TEST_ASSERT_EQUAL_UINT32(GB_OK, create(1));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, create(2));
    open_vault(1);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, put(&NAV, GB_CLASS_NAV, "home", "secret-place"));
    char rec[256];
    only_record(1, GB_CLASS_NAV, rec, sizeof rec);

    /* one flipped bit */
    flip_byte(rec, 20);
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, rec_cmd(GB_SUB_VAULT_GET, &NAV, GB_CLASS_NAV, "home"));
    TEST_ASSERT_EQUAL_UINT32(0, rep.u.rec_rep.val_len);
    assert_reply_valid();
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, list(&NAV, GB_CLASS_NAV, 0));
    TEST_ASSERT_EQUAL_UINT32(0, rep.u.list_rep.count);
    flip_byte(rec, 20);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, rec_cmd(GB_SUB_VAULT_GET, &NAV, GB_CLASS_NAV, "home"));

    /* the same file under the prefs class: bound to its class */
    char moved[256], base[128];
    (void)snprintf(base, sizeof base, "%s", strrchr(rec, '/') + 1);
    (void)snprintf(moved, sizeof moved, "%s/001/%u/%s", root, (unsigned)GB_CLASS_PREFS, base);
    TEST_ASSERT_EQUAL_INT(0, link(rec, moved));
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, list(&NAV, GB_CLASS_PREFS, 0));
    TEST_ASSERT_EQUAL_INT(0, unlink(moved));

    /* the same file in driver 2's vault, opened with driver 2's key: bound
     * to its driver (and to driver 1's key) */
    (void)snprintf(moved, sizeof moved, "%s/002/%u/%s", root, (unsigned)GB_CLASS_NAV, base);
    TEST_ASSERT_EQUAL_INT(0, link(rec, moved));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, driver_cmd(GB_SUB_VAULT_LOCK, 1));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, unlock(2));
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, list(&NAV, GB_CLASS_NAV, 0));

    /* two records of one class with their files swapped: bound to name */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, driver_cmd(GB_SUB_VAULT_LOCK, 2));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, unlock(1));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, put(&NAV, GB_CLASS_NAV, "work", "other-place"));
    char a[256], b[256], t[272];
    (void)snprintf(a, sizeof a, "%s", rec);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, rec_cmd(GB_SUB_VAULT_DEL, &NAV, GB_CLASS_NAV, "home"));
    only_record(1, GB_CLASS_NAV, b, sizeof b); /* "work" */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, put(&NAV, GB_CLASS_NAV, "home", "secret-place"));
    (void)snprintf(t, sizeof t, "%s.swap", a);
    TEST_ASSERT_EQUAL_INT(0, rename(a, t));
    TEST_ASSERT_EQUAL_INT(0, rename(b, a));
    TEST_ASSERT_EQUAL_INT(0, rename(t, b));
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, rec_cmd(GB_SUB_VAULT_GET, &NAV, GB_CLASS_NAV, "home"));
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, rec_cmd(GB_SUB_VAULT_GET, &NAV, GB_CLASS_NAV, "work"));

    /* a changed check file: no key opens the vault */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, driver_cmd(GB_SUB_VAULT_LOCK, 1));
    char chk[160];
    path_in_vault(chk, sizeof chk, 1, "/check");
    flip_byte(chk, 13);
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, unlock(1));
    TEST_ASSERT_EQUAL_INT(1, probe(1));
}

/* Two drivers with the same key: a record copied across is still refused,
 * because the driver id is bound into every record. */
/* UT-M5-03: same key, other driver: never data */
static void test_driver_binding_same_key(void)
{
    const gb_driver_id_t ds[] = {1, 2};
    for (int i = 0; i < 2; i++) {
        (void)gbp_init(&req, GB_MT_VKEY_REQ);
        req.u.vkey_req.driver = ds[i];
        req.u.vkey_req.key_len = 32;
        memset(req.u.vkey_req.vkey, 0x42, 32);
        TEST_ASSERT_EQUAL_UINT32(GB_OK, vaultd_handle(&vd, GB_SUB_VAULT_CREATE, NULL, &req, &rep));
    }
    TEST_ASSERT_EQUAL_UINT32(GB_OK, heartbeat(GB_MON_HEALTHY));
    (void)gbp_init(&req, GB_MT_VKEY_REQ);
    req.u.vkey_req.driver = 1;
    req.u.vkey_req.flags = GB_F_REAUTH;
    req.u.vkey_req.key_len = 32;
    memset(req.u.vkey_req.vkey, 0x42, 32);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, vaultd_handle(&vd, GB_SUB_VAULT_UNLOCK, NULL, &req, &rep));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, put(&NAV, GB_CLASS_NAV, "home", "x"));
    char rec[256], copy[256];
    only_record(1, GB_CLASS_NAV, rec, sizeof rec);
    (void)snprintf(copy, sizeof copy, "%s/002/%u/%s", root, (unsigned)GB_CLASS_NAV,
                   strrchr(rec, '/') + 1);
    TEST_ASSERT_EQUAL_INT(0, link(rec, copy));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, driver_cmd(GB_SUB_VAULT_LOCK, 1));
    (void)gbp_init(&req, GB_MT_VKEY_REQ);
    req.u.vkey_req.driver = 2;
    req.u.vkey_req.key_len = 32;
    memset(req.u.vkey_req.vkey, 0x42, 32);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, vaultd_handle(&vd, GB_SUB_VAULT_UNLOCK, NULL, &req, &rep));
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, list(&NAV, GB_CLASS_NAV, 0));
}

/* Every vault locked, or a 64-byte key the fallback does not use. */
/* UT-M5-03: no usable key: never data */
static void test_missing_key_fails_closed(void)
{
    TEST_ASSERT_EQUAL_UINT32(GB_OK, create(1));
    open_vault(1);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, put(&NAV, GB_CLASS_NAV, "home", "x"));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, driver_cmd(GB_SUB_VAULT_LOCK, 1));
    TEST_ASSERT_EQUAL_UINT32(GB_ELOCKED, rec_cmd(GB_SUB_VAULT_GET, &NAV, GB_CLASS_NAV, "home"));
    TEST_ASSERT_EQUAL_UINT32(GB_ELOCKED, put(&NAV, GB_CLASS_NAV, "home", "y"));
    TEST_ASSERT_EQUAL_UINT32(GB_ELOCKED, list(&NAV, GB_CLASS_NAV, 0));
    TEST_ASSERT_EQUAL_UINT32(GB_ELOCKED, rec_cmd(GB_SUB_VAULT_DEL, &NAV, GB_CLASS_NAV, "home"));
    (void)gbp_init(&req, GB_MT_VKEY_REQ);
    req.u.vkey_req.driver = 1;
    req.u.vkey_req.flags = GB_F_REAUTH;
    req.u.vkey_req.key_len = GB_MAX_VKEY;
    memset(req.u.vkey_req.vkey, 7, GB_MAX_VKEY);
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, vaultd_handle(&vd, GB_SUB_VAULT_UNLOCK, NULL, &req, &rep));
    TEST_ASSERT_EQUAL_INT(1, probe(1));
    /* a data request with no caller identity is refused */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, unlock(1));
    TEST_ASSERT_EQUAL_UINT32(GB_EPERM, rec_cmd(GB_SUB_VAULT_GET, NULL, GB_CLASS_NAV, "home"));
}

/* Ordered by sentryd, on BLIND or GAP, on a stale heartbeat, after a restart. */
/* UT-M5-03: the LOCKDOWN flag keeps every vault locked */
static void test_lockdown_flag_fails_closed(void)
{
    TEST_ASSERT_EQUAL_UINT32(GB_OK, create(1));
    open_vault(1);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, lockdown());
    TEST_ASSERT_EQUAL_UINT32(GB_ELOCKED, rec_cmd(GB_SUB_VAULT_GET, &NAV, GB_CLASS_NAV, "x"));
    TEST_ASSERT_EQUAL_size_t(2, count_events(EV_LOCKDOWN)); /* cleared at login, entered */
    TEST_ASSERT_EQUAL_INT(1, state_flag());

    const uint32_t bad[] = {GB_MON_BLIND, GB_MON_GAP};
    for (int i = 0; i < 2; i++) {
        open_vault(1);
        TEST_ASSERT_EQUAL_UINT32(GB_OK, heartbeat(bad[i]));
        TEST_ASSERT_EQUAL_INT(1, probe(1));
        TEST_ASSERT_EQUAL_UINT32(GB_ELOCKED, unlock(1)); /* not HEALTHY */
    }

    /* the watchdog: a tick after 3P without a heartbeat */
    open_vault(1);
    clock_ms += 3ull * P;
    vaultd_tick(&vd);
    TEST_ASSERT_EQUAL_INT(2, probe(1)); /* exactly 3P is still fresh */
    clock_ms += 1u;
    vaultd_tick(&vd);
    TEST_ASSERT_EQUAL_INT(1, probe(1));
    TEST_ASSERT_TRUE(count_events(EV_SELF_LOCK) >= 2u); /* start + watchdog */

    /* a data request checks freshness itself, between ticks */
    open_vault(1);
    clock_ms += 3ull * P + 1u;
    TEST_ASSERT_EQUAL_UINT32(GB_ELOCKED, rec_cmd(GB_SUB_VAULT_GET, &NAV, GB_CLASS_NAV, "x"));
    TEST_ASSERT_TRUE(vd.lockdown);

    /* a clock that runs backwards is stale too */
    open_vault(1);
    clock_ms -= 1u;
    vaultd_tick(&vd);
    TEST_ASSERT_TRUE(vd.lockdown);

    /* a restart always starts in LOCKDOWN, with every vault locked */
    clock_ms += 10u;
    open_vault(1);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, restart());
    TEST_ASSERT_TRUE(vd.lockdown);
    TEST_ASSERT_EQUAL_INT(1, probe(1));
    TEST_ASSERT_EQUAL_INT(1, state_flag());
}

/* audit #10: a monitor that stays BLIND does not rewrite the state file on
 * every heartbeat (flash wear); a LOCKDOWN write that failed is retried by
 * the tick until it lands */
/* UT-M5-03 */
static void test_lockdown_written_once_and_retried(void)
{
    TEST_ASSERT_EQUAL_UINT32(GB_OK, create(1));
    open_vault(1);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, heartbeat(GB_MON_BLIND));
    TEST_ASSERT_TRUE(vd.lockdown);
    TEST_ASSERT_EQUAL_INT(1, state_flag());
    char p[128];
    (void)snprintf(p, sizeof p, "%s/state", root);
    struct stat a, b;
    TEST_ASSERT_EQUAL_INT(0, stat(p, &a));
    for (int i = 0; i < 5; i++) {
        clock_ms += 500u;
        TEST_ASSERT_EQUAL_UINT32(GB_OK, heartbeat(GB_MON_BLIND));
        vaultd_tick(&vd);
    }
    TEST_ASSERT_EQUAL_INT(0, stat(p, &b));
    TEST_ASSERT_EQUAL_UINT64((uint64_t)a.st_ino, (uint64_t)b.st_ino); /* never replaced */
    /* out of LOCKDOWN again, then a LOCKDOWN whose write fails */
    clock_ms += 500u;
    open_vault(1);
    TEST_ASSERT_FALSE(vd.lockdown);
    TEST_ASSERT_EQUAL_INT(0, unlink(p));
    char sub[160];
    (void)snprintf(sub, sizeof sub, "%s/x", p);
    TEST_ASSERT_EQUAL_INT(0, mkdir(p, 0700)); /* a directory where the file goes */
    TEST_ASSERT_EQUAL_INT(0, mkdir(sub, 0700));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, heartbeat(GB_MON_GAP));
    TEST_ASSERT_TRUE(vd.lockdown); /* memory is in LOCKDOWN at once */
    TEST_ASSERT_TRUE(vd.state_owed);
    vaultd_tick(&vd);
    TEST_ASSERT_TRUE(vd.state_owed);
    TEST_ASSERT_EQUAL_INT(0, rmdir(sub));
    TEST_ASSERT_EQUAL_INT(0, rmdir(p));
    vaultd_tick(&vd);
    TEST_ASSERT_FALSE(vd.state_owed);
    TEST_ASSERT_EQUAL_INT(1, state_flag());
}

/* Whatever the state file says, a start is LOCKDOWN and rewrites it */
static void test_state_file_rewritten(void)
{
    char p[128];
    (void)snprintf(p, sizeof p, "%s/state", root);
    FILE *f = fopen(p, "wb");
    TEST_ASSERT_NOT_NULL(f);
    (void)fwrite("junk!!", 1, 6, f);
    (void)fclose(f);
    TEST_ASSERT_EQUAL_INT(-1, state_flag());
    TEST_ASSERT_EQUAL_UINT32(GB_OK, restart());
    TEST_ASSERT_TRUE(vd.lockdown);
    TEST_ASSERT_EQUAL_INT(1, state_flag());
}

/* Destroy: data gone, certificate signed with this vault's details */
static void test_destroy_and_certificate(void)
{
    TEST_ASSERT_EQUAL_UINT32(GB_OK, create(9));
    open_vault(9);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, put(&NAV, GB_CLASS_NAV, "home", "x"));
    clock_ms = 1234567;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, driver_cmd(GB_SUB_VAULT_DESTROY, 9));
    TEST_ASSERT_EQUAL_UINT32(1, rep.u.erase_rep.count);
    TEST_ASSERT_EQUAL_UINT64(101, rep.u.erase_rep.first_seq);
    assert_reply_valid();
    TEST_ASSERT_EQUAL_size_t(1, ncerts);
    TEST_ASSERT_EQUAL_UINT32(9, certs[0].body.driver);
    TEST_ASSERT_EQUAL_UINT32(9, certs[0].body.domain);
    TEST_ASSERT_EQUAL_UINT32(7, certs[0].body.epoch);
    TEST_ASSERT_EQUAL_UINT32(42, certs[0].body.boot);
    TEST_ASSERT_EQUAL_UINT64(1234567ull * 1000000ull, certs[0].body.time_ns);
    TEST_ASSERT_EACH_EQUAL_UINT8(0x3C, certs[0].body.device_id, 16);
    char dir[160];
    path_in_vault(dir, sizeof dir, 9, "");
    TEST_ASSERT_NOT_EQUAL_INT(0, access(dir, F_OK));
    TEST_ASSERT_EQUAL_INT(0, probe(9));
    TEST_ASSERT_EQUAL_UINT32(GB_ELOCKED, rec_cmd(GB_SUB_VAULT_GET, &NAV, GB_CLASS_NAV, "home"));
    TEST_ASSERT_EQUAL_UINT32(GB_ENOENT, driver_cmd(GB_SUB_VAULT_DESTROY, 9));
    /* the id can hold a new vault afterwards */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, create(9));
}

/* auditd unavailable: the vault is still destroyed; a retry gets only the
 * certificate */
static void test_certificate_retry(void)
{
    TEST_ASSERT_EQUAL_UINT32(GB_OK, create(2));
    sign_fails = true;
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, driver_cmd(GB_SUB_VAULT_DESTROY, 2));
    assert_reply_valid();
    TEST_ASSERT_EQUAL_INT(0, probe(2)); /* data gone even so */
    sign_fails = false;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, driver_cmd(GB_SUB_VAULT_DESTROY, 2));
    TEST_ASSERT_EQUAL_size_t(1, ncerts);
    TEST_ASSERT_EQUAL_UINT32(GB_ENOENT, driver_cmd(GB_SUB_VAULT_DESTROY, 2));
}

/* Handover step 3: every vault destroyed, one certificate each */
static void test_destroy_all(void)
{
    const gb_driver_id_t ids[] = {1, 4, 100};
    for (size_t i = 0; i < 3; i++)
        TEST_ASSERT_EQUAL_UINT32(GB_OK, create(ids[i]));
    open_vault(4);
    (void)gbp_init(&req, GB_MT_EMPTY_REQ);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, vaultd_handle(&vd, GB_SUB_VAULT_DESTROY_ALL, NULL, &req, &rep));
    TEST_ASSERT_EQUAL_UINT32(3, rep.u.erase_rep.count);
    TEST_ASSERT_EQUAL_UINT64(101, rep.u.erase_rep.first_seq);
    assert_reply_valid();
    TEST_ASSERT_EQUAL_size_t(3, ncerts);
    for (size_t i = 0; i < 3; i++)
        TEST_ASSERT_EQUAL_INT(0, probe(ids[i]));
    TEST_ASSERT_EQUAL_UINT32(0, vd.active);
    /* nothing left: an empty run */
    (void)gbp_init(&req, GB_MT_EMPTY_REQ);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, vaultd_handle(&vd, GB_SUB_VAULT_DESTROY_ALL, NULL, &req, &rep));
    TEST_ASSERT_EQUAL_UINT32(0, rep.u.erase_rep.count);
}

/* Vaults survive a restart; the same key opens them, a new key does not */
static void test_restart_keeps_vaults(void)
{
    TEST_ASSERT_EQUAL_UINT32(GB_OK, create(6));
    open_vault(6);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, put(&SYNC, GB_CLASS_DEVICES, "car-kit", "AA:BB"));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, restart());
    TEST_ASSERT_EQUAL_INT(1, probe(6));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, heartbeat(GB_MON_HEALTHY));
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, vkey_cmd(GB_SUB_VAULT_UNLOCK, 6, 1, GB_F_REAUTH));
    open_vault(6);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, rec_cmd(GB_SUB_VAULT_GET, &SYNC, GB_CLASS_DEVICES, "car-kit"));
    TEST_ASSERT_EQUAL_MEMORY("AA:BB", rep.u.rec_rep.val, 5);
}

/* A create cut off before its check file is cleared and redone */
static void test_interrupted_create(void)
{
    char dir[160];
    path_in_vault(dir, sizeof dir, 8, "");
    TEST_ASSERT_EQUAL_INT(0, mkdir(dir, 0700));
    path_in_vault(dir, sizeof dir, 8, "/1");
    TEST_ASSERT_EQUAL_INT(0, mkdir(dir, 0700));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, restart());
    TEST_ASSERT_EQUAL_INT(0, probe(8));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, create(8));
    open_vault(8);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, put(&SYNC, GB_CLASS_CONTACTS, "a", "b"));
}

/* Each class holds at most VAULTD_MAX_RECORDS records */
static void test_class_limit(void)
{
    TEST_ASSERT_EQUAL_UINT32(GB_OK, create(1));
    open_vault(1);
    for (uint32_t i = 0; i < VAULTD_MAX_RECORDS; i++) {
        char k[16];
        (void)snprintf(k, sizeof k, "r%04u", (unsigned)i);
        TEST_ASSERT_EQUAL_UINT32(GB_OK, put(&NAV, GB_CLASS_PREFS, k, "1"));
    }
    TEST_ASSERT_EQUAL_UINT32(GB_EFULL, put(&NAV, GB_CLASS_PREFS, "one-more", "1"));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, put(&NAV, GB_CLASS_PREFS, "r0000", "2")); /* overwrite fits */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, put(&NAV, GB_CLASS_NAV, "other-class", "1"));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, list(&NAV, GB_CLASS_PREFS, VAULTD_MAX_RECORDS - 1u));
    TEST_ASSERT_EQUAL_UINT32(1, rep.u.list_rep.count);
}

/* vaultd wipes every request: vault keys and record values end with it */
static void test_request_wiped(void)
{
    TEST_ASSERT_EQUAL_UINT32(GB_OK, create(1));
    TEST_ASSERT_EACH_EQUAL_UINT8(0, (const uint8_t *)&req, sizeof req);
    open_vault(1);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, put(&NAV, GB_CLASS_NAV, "k", "value"));
    TEST_ASSERT_EACH_EQUAL_UINT8(0, (const uint8_t *)&req, sizeof req);
    (void)gbp_init(&req, GB_MT_EMPTY_REQ);
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, vaultd_handle(&vd, GB_SUB_VAULT_GET, &NAV, &req, &rep));
    TEST_ASSERT_EACH_EQUAL_UINT8(0, (const uint8_t *)&req, sizeof req);
    (void)gbp_init(&req, GB_MT_EMPTY_REQ);
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, vaultd_handle(&vd, GB_SUB_KEYD_LIST, NULL, &req, &rep));
    TEST_ASSERT_EACH_EQUAL_UINT8(0, (const uint8_t *)&req, sizeof req);
}

/* Start refuses an environment it cannot work with */
static void test_init_checks(void)
{
    vaultd_t v2;
    vaultd_env_t e = env;
    e.root = "relative/path";
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, vaultd_init(&v2, &e));
    TEST_ASSERT_TRUE(v2.broken);
    e = env;
    e.hb_period_ms = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, vaultd_init(&v2, &e));
    e = env;
    e.perm.perm = NULL;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, vaultd_init(&v2, &e));
    /* a broken store refuses every command */
    e = env;
    e.root = "relative/path";
    (void)vaultd_init(&v2, &e);
    (void)gbp_init(&req, GB_MT_HEARTBEAT);
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO,
                             vaultd_handle(&v2, GB_SUB_VAULT_HEARTBEAT, NULL, &req, &rep));
}

int main(void)
{
    if (ossl_fail_install() != 1)
        return 1;
    UNITY_BEGIN();
    RUN_TEST(test_state_machine);
    RUN_TEST(test_lockdown_exit_rules);
    RUN_TEST(test_unlock_checks_monitor);
    RUN_TEST(test_handle_rechecks_ranges);
    RUN_TEST(test_lockdown_needs_new_heartbeat);
    RUN_TEST(test_one_vault_open);
    RUN_TEST(test_permission_matrix);
    RUN_TEST(test_tokens_are_per_app);
    RUN_TEST(test_token_quota_per_app);
    RUN_TEST(test_token_quota_skips_unreadable);
    RUN_TEST(test_caller_type_checked);
    RUN_TEST(test_records_round_trip);
    RUN_TEST(test_disk_holds_no_plaintext);
    RUN_TEST(test_tampering_fails_closed);
    RUN_TEST(test_driver_binding_same_key);
    RUN_TEST(test_missing_key_fails_closed);
    RUN_TEST(test_lockdown_flag_fails_closed);
    RUN_TEST(test_state_file_rewritten);
    RUN_TEST(test_lockdown_written_once_and_retried);
    RUN_TEST(test_destroy_and_certificate);
    RUN_TEST(test_certificate_retry);
    RUN_TEST(test_destroy_all);
    RUN_TEST(test_destroy_all_partial_failure);
    RUN_TEST(test_destroy_all_survives_restart);
    RUN_TEST(test_bad_run_file);
    RUN_TEST(test_destroy_all_counted_marker_left);
    RUN_TEST(test_destroy_all_save_fails_after_cert);
    RUN_TEST(test_destroy_survives_crash);
    RUN_TEST(test_destroy_retry_after_restart);
    RUN_TEST(test_reused_id_gets_own_certificate);
    RUN_TEST(test_restart_keeps_vaults);
    RUN_TEST(test_interrupted_create);
    RUN_TEST(test_class_limit);
    RUN_TEST(test_request_wiped);
    RUN_TEST(test_init_checks);
    RUN_TEST(test_destroy_all_locks_first);
    RUN_TEST(test_memory_failure_is_not_a_wrong_key);
    RUN_TEST(test_start_state_write_owed);
    RUN_TEST(test_domain_lifecycle);
    RUN_TEST(test_domain_start);
    RUN_TEST(test_domain_lock_owed);
    RUN_TEST(test_domain_destroy_and_leftovers);
    return UNITY_END();
}
