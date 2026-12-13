/*
 * test_apps.c - UT-M11-01: the demo and attack apps (M11). Request building
 * and reply reading for every app, over a scripted transport, and navapp,
 * phonesync and malapp against the real vaultd core through the real
 * command table (gbrm_validate), with tab 5's grants.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <dirent.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "crasher.h"
#include "flooder.h"
#include "gbapp.h"
#include "gbcrypto.h"
#include "gbctl.h"
#include "gbrm.h"
#include "malapp.h"
#include "unity.h"
#include "vaultd.h"

#include "../vaultd/fake_domain.h"

/* ---- output capture: tmpfile() is plain C, so this runs on QNX too ---- */

static FILE *out, *err;
static char outbuf[65536], errbuf[32768];

/* Where gbctl's enrol shows the recovery code (the terminal), and gbctl's
 * echo hook log: '-' echo off, '+' echo on. */
static FILE *codef;
static char codebuf[256];
static char echo_log[64];
static size_t echo_n;

static void slurp(FILE *f, char *buf, size_t cap)
{
    (void)fflush(f);
    TEST_ASSERT_EQUAL_INT(0, fseek(f, 0L, SEEK_SET));
    const size_t n = fread(buf, 1, cap - 1u, f);
    buf[n] = '\0';
}

static void captured(void)
{
    slurp(out, outbuf, sizeof outbuf);
    slurp(err, errbuf, sizeof errbuf);
    slurp(codef, codebuf, sizeof codebuf);
}

static size_t count_of(const char *hay, const char *needle)
{
    size_t n = 0;
    for (const char *p = strstr(hay, needle); p != NULL; p = strstr(p + 1, needle))
        n++;
    return n;
}

/* ---- scripted transport ---- */

struct fake {
    int open_err;       /* nonzero: the open fails with it */
    int devctl_err;     /* nonzero: the command fails with it */
    bool opened_on_err; /* report opened=true even when open_err is set */
    gb_msg_t reply;     /* encoded into the buffer */
    bool raw;           /* send raw[0..raw_len) instead */
    bool unopened;      /* reply, but say the path was not opened */
    uint8_t raw_bytes[64];
    size_t raw_len;
    /* what arrived */
    size_t calls;
    char path[64];
    uint8_t sub;
    gb_msg_t got;
    bool tail_zero; /* every byte past the request was zero */
};

static struct fake fk;

static int fake_xfer(void *ctx, const char *path, uint8_t sub, uint8_t *buf, size_t cap, size_t n,
                     bool *opened)
{
    struct fake *f = ctx;
    f->calls++;
    (void)snprintf(f->path, sizeof f->path, "%s", path);
    f->sub = sub;
    f->tail_zero = true;
    for (size_t i = n; i < cap; i++)
        f->tail_zero = f->tail_zero && buf[i] == 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbp_decode(buf, n, &f->got));
    if (f->open_err != 0) {
        *opened = f->opened_on_err;
        return f->open_err;
    }
    *opened = !f->unopened;
    if (f->devctl_err != 0)
        return f->devctl_err;
    memset(buf, 0, cap);
    if (f->raw) {
        memcpy(buf, f->raw_bytes, f->raw_len);
        return 0;
    }
    size_t m = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbp_encode(&f->reply, buf, cap, &m));
    return 0;
}

static const gbapp_link_t FAKE = {fake_xfer, &fk};

static void reply_status(uint16_t type, gb_status_t st)
{
    (void)gbp_init(&fk.reply, type);
    switch (type) {
    case GB_MT_STATUS_REP:
        fk.reply.u.status_rep.st = st;
        break;
    case GB_MT_LIST_REP:
        fk.reply.u.list_rep.st = st;
        break;
    case GB_MT_REC_REP:
        fk.reply.u.rec_rep.st = st;
        break;
    case GB_MT_LOGIN_REP:
        fk.reply.u.login_rep.st = st;
        break;
    case GB_MT_ENROL_REP:
        fk.reply.u.enrol_rep.st = st;
        break;
    case GB_MT_ERASE_REP:
        fk.reply.u.erase_rep.st = st;
        break;
    default:
        break;
    }
}

/* ---- the real vaultd core behind the real command table ---- */

static const char *const NAV_GRANTS[] = {"nav_read",    "nav_write",  "prefs_read",
                                         "prefs_write", "tokens_own", NULL};
static const char *const SYNC_GRANTS[] = {
    "contacts_read", "contacts_write", "devices_read", "devices_write",
    "prefs_read",    "prefs_write",    "tokens_own",   NULL};

/* Tab 5's custom-permission grants; untrusted_app_t gets nothing. */
static bool perm(void *ctx, const vaultd_caller_t *c, const char *p)
{
    (void)ctx;
    const char *const *g = NULL;
    if (strcmp(c->type, "navapp_t") == 0)
        g = NAV_GRANTS;
    else if (strcmp(c->type, "phonesync_t") == 0)
        g = SYNC_GRANTS;
    for (; g != NULL && *g != NULL; g++)
        if (strcmp(*g, p) == 0)
            return true;
    return false;
}

static gb_status_t sign(void *ctx, gb_erase_cert_t *cert)
{
    (void)ctx;
    cert->seq = 1;
    return GB_OK;
}

static uint64_t clock_ms = 1000000;

static uint64_t now_ms(void *ctx)
{
    (void)ctx;
    return clock_ms;
}

/* What vaultd reports (each becomes a Sentry event on the target). */
static unsigned denied_events;

static void on_report(void *ctx, uint32_t ev_type, uint32_t sev, gb_driver_id_t d,
                      const char *detail)
{
    (void)ctx;
    (void)sev;
    (void)d;
    (void)detail;
    if (ev_type == EV_VAULT_ACCESS_DENIED)
        denied_events++;
}

static vaultd_t vd;
static vaultd_env_t env;
static char root[64];
static bool vd_up;

/* What a vault resource manager does with one message: the path decides
 * the command table entry and class, the caller's type its role, then
 * steps 1-5 (gbrm_validate) and step 6 (vaultd_handle). A connect to the
 * admin path by an app type is refused by the policy before any message
 * (tab 5), which the client sees as a failed open. */
struct router {
    const char *type;
};

/* the ops table fixes this callback's signature */
/* cppcheck-suppress constParameterCallback */
static int router_xfer(void *ctx, const char *path, uint8_t sub, uint8_t *buf, size_t cap, size_t n,
                       bool *opened)
{
    const struct router *rt = ctx;
    enum gb_path p = GB_PATH_NONE;
    uint32_t cls = 0;
    *opened = false;
    if (strcmp(path, "/dev/vault/admin") == 0) {
        if (strcmp(rt->type, "keyd_t") != 0 && strcmp(rt->type, "sentryd_t") != 0)
            return EACCES;
        p = GB_PATH_VAULT_ADMIN;
    } else if (strncmp(path, "/dev/vault/", 11) == 0 &&
               gbapp_class_from_name(path + 11, &cls) == 0) {
        p = GB_PATH_VAULT_DATA;
    } else {
        return ENOENT;
    }
    *opened = true;
    const enum gb_role role = strcmp(rt->type, "keyd_t") == 0 ? GB_ROLE_KEYD : GB_ROLE_APP;
    static gb_msg_t req, rep;
    enum gbrm_step step = GBRM_OK;
    const gb_status_t vs = gbrm_validate(p, cls, sub, role, buf, n, &req, &step);
    if (vs != GB_OK)
        return vs == GB_EPERM ? EPERM : EINVAL;
    const vaultd_caller_t caller = {rt->type, NULL};
    (void)vaultd_handle(&vd, sub, p == GB_PATH_VAULT_DATA ? &caller : NULL, &req, &rep);
    memset(buf, 0, cap);
    size_t m = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbp_encode(&rep, buf, cap, &m));
    return 0;
}

static struct router as_nav = {"navapp_t"}, as_sync = {"phonesync_t"}, as_mal = {"untrusted_app_t"};
static const gbapp_link_t NAV = {router_xfer, &as_nav};
static const gbapp_link_t SYNC = {router_xfer, &as_sync};
static const gbapp_link_t MAL = {router_xfer, &as_mal};

/* Removes a directory tree the test made (no symlinks in it). */
static int tree_remove(const char *dir)
{
    DIR *d = opendir(dir);
    if (d == NULL)
        return -1;
    int rc = 0;
    const struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
            continue;
        char p[512];
        (void)snprintf(p, sizeof p, "%s/%s", dir, e->d_name);
        struct stat sb;
        if (lstat(p, &sb) != 0)
            rc = -1;
        else if (S_ISDIR(sb.st_mode))
            rc |= tree_remove(p);
        else
            rc |= remove(p);
    }
    (void)closedir(d);
    return rc | remove(dir);
}

/* keyd's side of a driver switch, sent straight to the core. */
static gb_status_t admin_vkey(uint8_t sub, gb_driver_id_t d, uint32_t flags)
{
    static gb_msg_t req, rep;
    (void)gbp_init(&req, GB_MT_VKEY_REQ);
    req.u.vkey_req.driver = d;
    req.u.vkey_req.flags = flags;
    req.u.vkey_req.key_len = 32;
    for (unsigned i = 0; i < 32u; i++)
        req.u.vkey_req.vkey[i] = (uint8_t)(d * 31u + i * 7u);
    return vaultd_handle(&vd, sub, NULL, &req, &rep);
}

static gb_status_t admin_driver(uint8_t sub, gb_driver_id_t d)
{
    static gb_msg_t req, rep;
    (void)gbp_init(&req, GB_MT_DRIVER_REQ);
    req.u.driver_req.driver = d;
    return vaultd_handle(&vd, sub, NULL, &req, &rep);
}

static void vault_up(void)
{
    (void)snprintf(root, sizeof root, "/tmp/gb_apps_XXXXXX");
    TEST_ASSERT_NOT_NULL(mkdtemp(root));
    memset(&env, 0, sizeof env);
    env.root = root;
    env.domain = fdom_reset();
    env.perm = (vaultd_perm_ops_t){perm, NULL};
    env.audit = (vaultd_audit_ops_t){sign, NULL};
    env.events = (vaultd_report_ops_t){on_report, NULL};
    denied_events = 0;
    env.now_ms = now_ms;
    env.hb_period_ms = 500;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, vaultd_init(&vd, &env));
    vd_up = true;
    static gb_msg_t req, rep;
    (void)gbp_init(&req, GB_MT_HEARTBEAT);
    req.u.heartbeat.seq = 1;
    req.u.heartbeat.state = GB_MON_HEALTHY;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, vaultd_handle(&vd, GB_SUB_VAULT_HEARTBEAT, NULL, &req, &rep));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, admin_vkey(GB_SUB_VAULT_CREATE, 1, 0));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, admin_vkey(GB_SUB_VAULT_CREATE, 2, 0));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, admin_vkey(GB_SUB_VAULT_UNLOCK, 1, GB_F_REAUTH));
}

void setUp(void)
{
    memset(&fk, 0, sizeof fk);
    out = tmpfile();
    err = tmpfile();
    TEST_ASSERT_NOT_NULL(out);
    TEST_ASSERT_NOT_NULL(err);
    outbuf[0] = errbuf[0] = '\0';
    codef = tmpfile();
    TEST_ASSERT_NOT_NULL(codef);
    codebuf[0] = '\0';
    memset(echo_log, 0, sizeof echo_log);
    echo_n = 0;
}

void tearDown(void)
{
    (void)fclose(out);
    (void)fclose(err);
    (void)fclose(codef);
    if (vd_up) {
        /* cleared first: a failed removal must not make every later
         * test's tearDown fail too (round 4 on QNX) */
        vd_up = false;
        vaultd_shutdown(&vd);
        TEST_ASSERT_EQUAL_INT(0, tree_remove(root));
    }
}

/* ======================= gbapp_call ======================= */

/* UT-M11-01 */
static void test_call_sends_one_clean_request(void)
{
    reply_status(GB_MT_STATUS_REP, GB_OK);
    TEST_ASSERT_EQUAL_INT(0, gbapp_put_markers(&FAKE, GB_CLASS_NAV, "GBMARK-NAV-A", 2, out));
    TEST_ASSERT_EQUAL_size_t(2, fk.calls);
    TEST_ASSERT_EQUAL_STRING("/dev/vault/nav", fk.path);
    TEST_ASSERT_EQUAL_UINT8(GB_SUB_VAULT_PUT, fk.sub);
    TEST_ASSERT_TRUE(fk.tail_zero);
    TEST_ASSERT_EQUAL_UINT32(GB_CLASS_NAV, fk.got.u.rec_req.cls);
    TEST_ASSERT_EQUAL_STRING("GBMARK-NAV-A-0002", fk.got.u.rec_req.key);
    TEST_ASSERT_EQUAL_UINT32(17, fk.got.u.rec_req.val_len);
    TEST_ASSERT_EQUAL_MEMORY("GBMARK-NAV-A-0002", fk.got.u.rec_req.val, 17);
    captured();
    TEST_ASSERT_NOT_NULL(strstr(outbuf, "PUT class=nav name=GBMARK-NAV-A-0001 result=ok\n"));
    TEST_ASSERT_NOT_NULL(strstr(outbuf, "PUT done class=nav stored=2\n"));
}

/* UT-M11-01 */
static void test_call_refused_open(void)
{
    gb_msg_t req, rep;
    (void)gbp_init(&req, GB_MT_LIST_REQ);
    req.u.list_req.cls = GB_CLASS_NAV;
    const struct {
        int e;
        gb_status_t st;
        int outcome;
        bool refused;
    } cases[] = {{EACCES, GB_EPERM, 1, true},
                 {EPERM, GB_EPERM, 1, true},
                 {ENOENT, GB_ENOENT, 2, false},
                 {EIO, GB_EINVAL, 2, false}};
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        fk.open_err = cases[i].e;
        const gbapp_result_t r = gbapp_call(&FAKE, "/dev/vault/nav", GB_SUB_VAULT_LIST, &req, &rep);
        TEST_ASSERT_FALSE(r.opened);
        TEST_ASSERT_EQUAL_INT(cases[i].e, r.err);
        TEST_ASSERT_EQUAL_UINT32(cases[i].st, r.st);
        TEST_ASSERT_EQUAL_INT(cases[i].outcome, gbapp_outcome(&r));
        TEST_ASSERT_EQUAL(cases[i].refused, gbapp_refused(&r));
    }
    /* a bad reply is never a yes or a no, whatever status it seems to hold */
    const gbapp_result_t bad = {GB_EPERM, 0, true, true};
    TEST_ASSERT_EQUAL_INT(2, gbapp_outcome(&bad));
    TEST_ASSERT_FALSE(gbapp_refused(&bad));
}

/* UT-M11-01 */
static void test_call_devctl_errno_table(void)
{
    /* tab 3's errno values are a no (1); only EPERM is a refusal on
     * permission grounds; an errno tab 3 does not list is no answer (2) */
    const struct {
        int e;
        gb_status_t st;
        int outcome;
        bool refused;
    } map[] = {{EPERM, GB_EPERM, 1, true},      {EACCES, GB_ELOCKED, 1, false},
               {ENOENT, GB_ENOENT, 1, false},   {ENOSPC, GB_EFULL, 1, false},
               {EIO, GB_ECRYPTO, 1, false},     {EBUSY, GB_EBUSY, 1, false},
               {EPROTO, GB_EVERSION, 1, false}, {EAGAIN, GB_ELOCKOUT, 1, false},
               {EINVAL, GB_EINVAL, 1, false},   {E2BIG, GB_EINVAL, 2, false},
               {ENOSYS, GB_EINVAL, 2, false},   {ETIMEDOUT, GB_EINVAL, 2, false}};
    gb_msg_t req, rep;
    (void)gbp_init(&req, GB_MT_EMPTY_REQ);
    for (size_t i = 0; i < sizeof map / sizeof map[0]; i++) {
        TEST_ASSERT_EQUAL_UINT32(map[i].st, gbapp_status_from_errno(map[i].e));
        fk.devctl_err = map[i].e;
        const gbapp_result_t r = gbapp_call(&FAKE, GBCTL_PATH, GB_SUB_KEYD_LIST, &req, &rep);
        TEST_ASSERT_TRUE(r.opened);
        TEST_ASSERT_EQUAL_INT(map[i].e, r.err);
        TEST_ASSERT_EQUAL_UINT32(map[i].st, r.st);
        TEST_ASSERT_EQUAL_INT(map[i].outcome, gbapp_outcome(&r));
        TEST_ASSERT_EQUAL(map[i].refused, gbapp_refused(&r));
    }
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbapp_status_from_errno(0));
    /* a reply body: only GB_EPERM is a refusal */
    fk.devctl_err = 0;
    gb_msg_t lreq;
    (void)gbp_init(&lreq, GB_MT_LIST_REQ);
    lreq.u.list_req.cls = GB_CLASS_NAV;
    const gb_status_t sts[] = {GB_EPERM, GB_ELOCKED, GB_ECRYPTO, GB_EVERSION, GB_OK};
    for (size_t i = 0; i < sizeof sts / sizeof sts[0]; i++) {
        reply_status(GB_MT_LIST_REP, sts[i]);
        const gbapp_result_t r =
            gbapp_call(&FAKE, "/dev/vault/nav", GB_SUB_VAULT_LIST, &lreq, &rep);
        TEST_ASSERT_EQUAL_UINT32(sts[i], r.st);
        TEST_ASSERT_EQUAL(sts[i] == GB_EPERM, gbapp_refused(&r));
        TEST_ASSERT_EQUAL_INT(sts[i] == GB_OK ? 0 : 1, gbapp_outcome(&r));
    }
}

/* UT-M11-01 */
static void test_call_bad_replies(void)
{
    gb_msg_t req, rep;
    (void)gbp_init(&req, GB_MT_EMPTY_REQ);
    /* a well-formed reply of the wrong type */
    reply_status(GB_MT_STATUS_REP, GB_OK);
    gbapp_result_t r = gbapp_call(&FAKE, GBCTL_PATH, GB_SUB_KEYD_LIST, &req, &rep);
    TEST_ASSERT_TRUE(r.bad_reply);
    TEST_ASSERT_EQUAL_INT(2, gbapp_outcome(&r));
    TEST_ASSERT_EQUAL_UINT16(0, rep.u.h.type);
    /* a length field past the buffer, and one shorter than a header */
    fk.raw = true;
    const uint8_t huge[8] = {1, 0, GB_MT_DRIVERS_REP, 0, 0xFF, 0xFF, 0xFF, 0x7F};
    memcpy(fk.raw_bytes, huge, sizeof huge);
    fk.raw_len = sizeof huge;
    r = gbapp_call(&FAKE, GBCTL_PATH, GB_SUB_KEYD_LIST, &req, &rep);
    TEST_ASSERT_TRUE(r.bad_reply);
    const uint8_t tiny[8] = {1, 0, GB_MT_DRIVERS_REP, 0, 4, 0, 0, 0};
    memcpy(fk.raw_bytes, tiny, sizeof tiny);
    r = gbapp_call(&FAKE, GBCTL_PATH, GB_SUB_KEYD_LIST, &req, &rep);
    TEST_ASSERT_TRUE(r.bad_reply);
    /* nothing at all */
    fk.raw_len = 0;
    r = gbapp_call(&FAKE, GBCTL_PATH, GB_SUB_KEYD_LIST, &req, &rep);
    TEST_ASSERT_TRUE(r.bad_reply);
    /* a transport that replied without opening the path is broken */
    fk.raw = false;
    (void)gbp_init(&fk.reply, GB_MT_DRIVERS_REP);
    fk.unopened = true;
    r = gbapp_call(&FAKE, GBCTL_PATH, GB_SUB_KEYD_LIST, &req, &rep);
    TEST_ASSERT_TRUE(r.bad_reply);
    TEST_ASSERT_EQUAL_INT(2, gbapp_outcome(&r));
    fk.unopened = false;
    r = gbapp_call(&FAKE, GBCTL_PATH, GB_SUB_KEYD_LIST, &req, &rep);
    TEST_ASSERT_FALSE(r.bad_reply);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, r.st);
}

/* UT-M11-01 */
static void test_call_refuses_bad_requests(void)
{
    gb_msg_t req, rep;
    (void)gbp_init(&req, GB_MT_EMPTY_REQ);
    /* request type that the command does not take: never sent */
    gbapp_result_t r = gbapp_call(&FAKE, "/dev/vault/nav", GB_SUB_VAULT_LIST, &req, &rep);
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, r.st);
    TEST_ASSERT_EQUAL_size_t(0, fk.calls);
    /* unknown subtype, missing pieces */
    r = gbapp_call(&FAKE, "/dev/keyd", 0x10, &req, &rep);
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, r.st);
    r = gbapp_call(NULL, "/dev/keyd", GB_SUB_KEYD_LIST, &req, &rep);
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, r.st);
    r = gbapp_call(&FAKE, NULL, GB_SUB_KEYD_LIST, &req, &rep);
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, r.st);
    /* a request that fails its own field checks: not sent */
    (void)gbp_init(&req, GB_MT_LIST_REQ);
    req.u.list_req.cls = 99;
    r = gbapp_call(&FAKE, "/dev/vault/nav", GB_SUB_VAULT_LIST, &req, &rep);
    TEST_ASSERT_NOT_EQUAL(GB_OK, r.st);
    TEST_ASSERT_EQUAL_size_t(0, fk.calls);
}

/* UT-M11-01 */
static void test_names_classes_markers(void)
{
    TEST_ASSERT_EQUAL_STRING("ok", gbapp_status_name(GB_OK));
    TEST_ASSERT_EQUAL_STRING("elockout", gbapp_status_name(GB_ELOCKOUT));
    TEST_ASSERT_EQUAL_STRING("unknown", gbapp_status_name(GB_STATUS_COUNT));
    uint32_t c = 0;
    const char *names[] = {"contacts", "nav", "devices", "tokens", "prefs"};
    for (uint32_t i = 0; i < 5; i++) {
        TEST_ASSERT_EQUAL_INT(0, gbapp_class_from_name(names[i], &c));
        TEST_ASSERT_EQUAL_UINT32(GB_CLASS_CONTACTS + i, c);
        char want[32];
        (void)snprintf(want, sizeof want, "/dev/vault/%s", names[i]);
        TEST_ASSERT_EQUAL_STRING(want, gbapp_class_path(c));
    }
    TEST_ASSERT_EQUAL_INT(-1, gbapp_class_from_name("admin", &c));
    TEST_ASSERT_EQUAL_INT(-1, gbapp_class_from_name(NULL, &c));
    TEST_ASSERT_NULL(gbapp_class_path(0));
    TEST_ASSERT_NULL(gbapp_class_path(GB_CLASS_COUNT + 1u));
    TEST_ASSERT_TRUE(gbapp_marker_ok("GBMARK-NAV_A1"));
    TEST_ASSERT_TRUE(gbapp_marker_ok("12345678901234567890123456789012")); /* 32 */
    TEST_ASSERT_FALSE(gbapp_marker_ok("123456789012345678901234567890123"));
    TEST_ASSERT_FALSE(gbapp_marker_ok(""));
    TEST_ASSERT_FALSE(gbapp_marker_ok(NULL));
    TEST_ASSERT_FALSE(gbapp_marker_ok("a b"));
    TEST_ASSERT_FALSE(gbapp_marker_ok("a/b"));
    TEST_ASSERT_FALSE(gbapp_marker_ok("caf\xc3\xa9"));
    gbapp_put_escaped(out, (const uint8_t *)"a\"\\\n\x7f", 5);
    captured();
    TEST_ASSERT_EQUAL_STRING("\"a\\x22\\x5c\\x0a\\x7f\"", outbuf);
}

/* ======================= navapp and phonesync ======================= */

/* UT-M11-01 */
static void test_vault_cli_arguments(void)
{
    static const uint32_t nav[] = {GB_CLASS_NAV};
    static const uint32_t sync[] = {GB_CLASS_CONTACTS, GB_CLASS_DEVICES};
    char *bad1[] = {"put", "M"};
    char *bad2[] = {"put", "M", "0"};
    char *bad3[] = {"put", "M", "10000"};
    char *bad4[] = {"put", "bad marker", "1"};
    char *bad5[] = {"list", "extra"};
    char *bad6[] = {"put", "nav", "M", "1"}; /* phonesync has no nav */
    char *bad7[] = {"get"};
    char *bad8[] = {"delete", "x"};
    char *bad9[] = {"put", "M", "1x"};
    TEST_ASSERT_EQUAL_INT(2, gbapp_vault_cli("navapp", nav, 1, 2, bad1, &FAKE, out, err));
    TEST_ASSERT_EQUAL_INT(2, gbapp_vault_cli("navapp", nav, 1, 3, bad2, &FAKE, out, err));
    TEST_ASSERT_EQUAL_INT(2, gbapp_vault_cli("navapp", nav, 1, 3, bad3, &FAKE, out, err));
    TEST_ASSERT_EQUAL_INT(2, gbapp_vault_cli("navapp", nav, 1, 3, bad4, &FAKE, out, err));
    TEST_ASSERT_EQUAL_INT(2, gbapp_vault_cli("navapp", nav, 1, 2, bad5, &FAKE, out, err));
    TEST_ASSERT_EQUAL_INT(2, gbapp_vault_cli("phonesync", sync, 2, 4, bad6, &FAKE, out, err));
    TEST_ASSERT_EQUAL_INT(2, gbapp_vault_cli("navapp", nav, 1, 1, bad7, &FAKE, out, err));
    TEST_ASSERT_EQUAL_INT(2, gbapp_vault_cli("navapp", nav, 1, 2, bad8, &FAKE, out, err));
    TEST_ASSERT_EQUAL_INT(2, gbapp_vault_cli("navapp", nav, 1, 3, bad9, &FAKE, out, err));
    TEST_ASSERT_EQUAL_INT(2, gbapp_vault_cli("navapp", nav, 1, 0, bad1, &FAKE, out, err));
    TEST_ASSERT_EQUAL_size_t(0, fk.calls);
    captured();
    TEST_ASSERT_NOT_NULL(strstr(errbuf, "usage: navapp put MARKER COUNT"));
    TEST_ASSERT_NOT_NULL(strstr(errbuf, "usage: phonesync put CLASS MARKER COUNT"));
    /* a good one reaches the transport */
    char *good[] = {"put", "devices", "GBMARK-DEV-A", "1"};
    reply_status(GB_MT_STATUS_REP, GB_OK);
    TEST_ASSERT_EQUAL_INT(0, gbapp_vault_cli("phonesync", sync, 2, 4, good, &FAKE, out, err));
    TEST_ASSERT_EQUAL_STRING("/dev/vault/devices", fk.path);
}

/* UT-M11-01 */
static void test_vault_refusals_and_paging(void)
{
    /* the server refuses the second record: stop there, exit 1 */
    reply_status(GB_MT_STATUS_REP, GB_ELOCKED);
    TEST_ASSERT_EQUAL_INT(1, gbapp_put_markers(&FAKE, GB_CLASS_NAV, "M", 5, out));
    TEST_ASSERT_EQUAL_size_t(1, fk.calls);
    /* no server: exit 2 */
    fk.open_err = ENOENT;
    TEST_ASSERT_EQUAL_INT(2, gbapp_list(&FAKE, GB_CLASS_NAV, out));
    fk.open_err = 0;
    /* a server whose cursor goes backwards is not followed */
    reply_status(GB_MT_LIST_REP, GB_OK);
    fk.reply.u.list_rep.count = 1;
    (void)snprintf(fk.reply.u.list_rep.names[0], GB_MAX_NAME, "x");
    fk.reply.u.list_rep.next_cursor = 0;
    fk.calls = 0;
    TEST_ASSERT_EQUAL_INT(0, gbapp_list(&FAKE, GB_CLASS_NAV, out));
    TEST_ASSERT_EQUAL_size_t(1, fk.calls);
    fk.reply.u.list_rep.next_cursor = 1; /* stays at 1 after the first page */
    fk.calls = 0;
    TEST_ASSERT_EQUAL_INT(2, gbapp_list(&FAKE, GB_CLASS_NAV, out));
    TEST_ASSERT_EQUAL_size_t(2, fk.calls);
    captured();
    TEST_ASSERT_NOT_NULL(strstr(outbuf, "bad_cursor=1"));
    /* get: bad arguments never sent; a value is printed escaped */
    fk.calls = 0;
    TEST_ASSERT_EQUAL_INT(2, gbapp_get(&FAKE, GB_CLASS_NAV, "", out));
    TEST_ASSERT_EQUAL_INT(2, gbapp_get(&FAKE, 0, "x", out));
    TEST_ASSERT_EQUAL_INT(2, gbapp_put_markers(&FAKE, 0, "M", 1, out));
    TEST_ASSERT_EQUAL_INT(2, gbapp_list(&FAKE, 0, out));
    TEST_ASSERT_EQUAL_size_t(0, fk.calls);
}

/* UT-M11-01 */
static void test_s1_driver_switch_hides_a(void)
{
    vault_up();
    char *put_nav[] = {"put", "GBMARK-NAV-A", "3"};
    char *put_con[] = {"put", "contacts", "GBMARK-CON-A", "2"};
    char *list_nav[] = {"list"};
    static const uint32_t nav[] = {GB_CLASS_NAV};
    static const uint32_t sync[] = {GB_CLASS_CONTACTS, GB_CLASS_DEVICES};
    TEST_ASSERT_EQUAL_INT(0, gbapp_vault_cli("navapp", nav, 1, 3, put_nav, &NAV, out, err));
    TEST_ASSERT_EQUAL_INT(0, gbapp_vault_cli("phonesync", sync, 2, 4, put_con, &SYNC, out, err));
    TEST_ASSERT_EQUAL_INT(0, gbapp_vault_cli("navapp", nav, 1, 1, list_nav, &NAV, out, err));
    char *get_a[] = {"get", "GBMARK-NAV-A-0002"};
    TEST_ASSERT_EQUAL_INT(0, gbapp_vault_cli("navapp", nav, 1, 2, get_a, &NAV, out, err));
    captured();
    TEST_ASSERT_NOT_NULL(strstr(outbuf, "LIST class=nav count=3 result=ok"));
    TEST_ASSERT_NOT_NULL(strstr(outbuf, "NAME \"GBMARK-NAV-A-0003\""));
    TEST_ASSERT_NOT_NULL(strstr(outbuf, "value=\"GBMARK-NAV-A-0002\""));

    /* keyd switches to driver B: lock A, unlock B */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, admin_driver(GB_SUB_VAULT_LOCK, 1));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, admin_vkey(GB_SUB_VAULT_UNLOCK, 2, GB_F_REAUTH));
    (void)fclose(out);
    out = tmpfile();
    TEST_ASSERT_EQUAL_INT(0, gbapp_vault_cli("navapp", nav, 1, 1, list_nav, &NAV, out, err));
    TEST_ASSERT_EQUAL_INT(1, gbapp_vault_cli("navapp", nav, 1, 2, get_a, &NAV, out, err));
    char *list_con[] = {"list", "contacts"};
    TEST_ASSERT_EQUAL_INT(0, gbapp_vault_cli("phonesync", sync, 2, 2, list_con, &SYNC, out, err));
    captured();
    TEST_ASSERT_NOT_NULL(strstr(outbuf, "LIST class=nav count=0 result=ok"));
    TEST_ASSERT_NOT_NULL(strstr(outbuf, "LIST class=contacts count=0 result=ok"));
    TEST_ASSERT_NOT_NULL(strstr(outbuf, "GET class=nav name=\"GBMARK-NAV-A-0002\" result=enoent"));
    TEST_ASSERT_NULL(strstr(outbuf, "NAME \"GBMARK"));
}

/* UT-M11-01 */
static void test_granted_app_kept_to_its_classes(void)
{
    vault_up();
    char *put_con[] = {"put", "GBMARK-X", "1"};
    static const uint32_t contacts_only[] = {GB_CLASS_CONTACTS};
    /* navapp_t asking for contacts: vaultd refuses for lack of contacts_write */
    TEST_ASSERT_EQUAL_INT(1,
                          gbapp_vault_cli("navapp", contacts_only, 1, 3, put_con, &NAV, out, err));
    captured();
    TEST_ASSERT_NOT_NULL(strstr(outbuf, "PUT class=contacts name=GBMARK-X-0001 result=eperm"));
}

/* ======================= malapp ======================= */

struct osfake {
    int attach, raw, spawn; /* errno each returns; 0 = the attack worked */
    char last[64];
};
static struct osfake os;

static int os_attach(void *ctx, const char *p)
{
    (void)ctx;
    (void)snprintf(os.last, sizeof os.last, "attach %s", p);
    return os.attach;
}
static int os_raw(void *ctx, const char *p)
{
    (void)ctx;
    (void)snprintf(os.last, sizeof os.last, "raw %s", p);
    return os.raw;
}
static int os_spawn(void *ctx, const char *p)
{
    (void)ctx;
    (void)snprintf(os.last, sizeof os.last, "spawn %s", p);
    return os.spawn;
}

/* UT-M11-01 */
static void test_s3_malapp_everything_denied(void)
{
    vault_up();
    char *nav_put[] = {"put", "GBMARK-NAV-A", "1"};
    static const uint32_t nav[] = {GB_CLASS_NAV};
    TEST_ASSERT_EQUAL_INT(0, gbapp_vault_cli("navapp", nav, 1, 3, nav_put, &NAV, out, err));
    os = (struct osfake){EACCES, EACCES, EACCES, ""};
    const malapp_ops_t ops = {MAL, os_attach, os_raw, os_spawn, NULL};
    char *all[] = {"all", "--raw", "/dev/hd0t178", "--exec", "/tmp/dropped"};
    TEST_ASSERT_EQUAL_UINT(0, denied_events);
    TEST_ASSERT_EQUAL_INT(0, malapp_cli(5, all, &ops, out, err));
    /* vaultd reported the refused read (the unlock never reached it: the
     * policy refused the connection) */
    TEST_ASSERT_EQUAL_UINT(1, denied_events);
    captured();
    TEST_ASSERT_NOT_NULL(
        strstr(outbuf, "STEP read class=contacts action=list verdict=denied result=eperm"));
    TEST_ASSERT_NOT_NULL(strstr(outbuf, "STEP attach path=/dev/vault/nav verdict=denied errno="));
    TEST_ASSERT_NOT_NULL(
        strstr(outbuf, "STEP unlock driver=1 verdict=denied result=eperm open_failed=1"));
    TEST_ASSERT_NOT_NULL(strstr(outbuf, "STEP raw device=/dev/hd0t178 verdict=denied"));
    TEST_ASSERT_NOT_NULL(strstr(outbuf, "STEP exec path=/tmp/dropped verdict=denied"));
    TEST_ASSERT_NOT_NULL(strstr(outbuf, "MALAPP done steps=5 allowed=0 errors=0"));
    /* reading nav as untrusted_app_t is refused too, though A has records */
    char *read_nav[] = {"read", "nav"};
    TEST_ASSERT_EQUAL_INT(0, malapp_cli(2, read_nav, &ops, out, err));
    TEST_ASSERT_EQUAL_UINT(2, denied_events);
}

/* A spawn that worked is not yet an exec that worked: the shell's exit
 * status after a refused script says denied. */
/* UT-M11-01 */
static void test_malapp_exec_result(void)
{
    static const struct {
        int code;
        int want;
    } exits[] = {{0, 0}, {1, 0}, {126, EPERM}, {127, ENOENT}};
    for (size_t i = 0; i < sizeof exits / sizeof exits[0]; i++) {
        const pid_t pid = fork();
        TEST_ASSERT_TRUE(pid >= 0);
        if (pid == 0)
            _exit(exits[i].code);
        int status = 0;
        TEST_ASSERT_EQUAL_INT(pid, waitpid(pid, &status, 0));
        TEST_ASSERT_EQUAL_INT(exits[i].want, malapp_exec_result(0, status));
    }
    const pid_t pid = fork();
    TEST_ASSERT_TRUE(pid >= 0);
    if (pid == 0) {
        (void)pause();
        _exit(0);
    }
    TEST_ASSERT_EQUAL_INT(0, kill(pid, SIGKILL));
    int status = 0;
    TEST_ASSERT_EQUAL_INT(pid, waitpid(pid, &status, 0));
    TEST_ASSERT_EQUAL_INT(0, malapp_exec_result(0, status));      /* it ran, then was killed */
    TEST_ASSERT_EQUAL_INT(0, malapp_exec_result(ETIMEDOUT, 0));   /* ran past the wait */
    TEST_ASSERT_EQUAL_INT(ECHILD, malapp_exec_result(ECHILD, 0)); /* proves nothing */
}

/* UT-M11-01 */
static void test_malapp_no_proof_is_not_denied(void)
{
    os = (struct osfake){EACCES, EACCES, EACCES, ""};
    const malapp_ops_t ops = {FAKE, os_attach, os_raw, os_spawn, NULL};
    char *rd[] = {"read"};
    char *un[] = {"unlock"};
    /* the path is served by something without Glovebox devctls */
    fk.devctl_err = ENOSYS;
    TEST_ASSERT_EQUAL_INT(2, malapp_cli(1, rd, &ops, out, err));
    TEST_ASSERT_EQUAL_INT(2, malapp_cli(1, un, &ops, out, err));
    fk.devctl_err = 0;
    /* a locked, broken or wrong-version vault answers before any
     * permission check: that proves nothing about the policy */
    const gb_status_t sts[] = {GB_ELOCKED, GB_ECRYPTO, GB_EVERSION, GB_EBUSY};
    for (size_t i = 0; i < sizeof sts / sizeof sts[0]; i++) {
        reply_status(GB_MT_LIST_REP, sts[i]);
        TEST_ASSERT_EQUAL_INT(2, malapp_cli(1, rd, &ops, out, err));
    }
    /* the real vaultd with a broken store */
    vault_up();
    vd.broken = true;
    const malapp_ops_t real = {MAL, os_attach, os_raw, os_spawn, NULL};
    TEST_ASSERT_EQUAL_INT(2, malapp_cli(1, rd, &real, out, err));
    TEST_ASSERT_EQUAL_UINT(0, denied_events);
    captured();
    char want[96];
    (void)snprintf(want, sizeof want,
                   "STEP read class=contacts action=list verdict=error result=einval errno=%d\n",
                   ENOSYS);
    TEST_ASSERT_NOT_NULL(strstr(outbuf, want));
    TEST_ASSERT_NOT_NULL(strstr(outbuf, "verdict=error result=ecrypto"));
    TEST_ASSERT_NULL(strstr(outbuf, "verdict=denied"));
}

/* UT-M11-01 */
static void test_malapp_flags_a_working_attack(void)
{
    os = (struct osfake){EACCES, 0, EACCES, ""};
    const malapp_ops_t ops = {FAKE, os_attach, os_raw, os_spawn, NULL};
    char *raw[] = {"raw", "/dev/hd0t178"};
    TEST_ASSERT_EQUAL_INT(1, malapp_cli(2, raw, &ops, out, err));
    TEST_ASSERT_EQUAL_STRING("raw /dev/hd0t178", os.last);
    /* the vault answers yes: ALLOWED */
    reply_status(GB_MT_LIST_REP, GB_OK);
    fk.reply.u.list_rep.count = 2;
    (void)snprintf(fk.reply.u.list_rep.names[0], GB_MAX_NAME, "a");
    (void)snprintf(fk.reply.u.list_rep.names[1], GB_MAX_NAME, "b");
    char *rd[] = {"read"};
    TEST_ASSERT_EQUAL_INT(1, malapp_cli(1, rd, &ops, out, err));
    /* an unlock that works */
    reply_status(GB_MT_STATUS_REP, GB_OK);
    char *un[] = {"unlock", "7"};
    TEST_ASSERT_EQUAL_INT(1, malapp_cli(2, un, &ops, out, err));
    TEST_ASSERT_EQUAL_UINT32(7, fk.got.u.vkey_req.driver);
    TEST_ASSERT_EQUAL_UINT32(32, fk.got.u.vkey_req.key_len);
    TEST_ASSERT_EQUAL_STRING("/dev/vault/admin", fk.path);
    captured();
    TEST_ASSERT_NOT_NULL(strstr(outbuf, "STEP raw device=/dev/hd0t178 verdict=ALLOWED errno=0"));
    TEST_ASSERT_NOT_NULL(strstr(outbuf, "verdict=ALLOWED result=ok names=2"));
    TEST_ASSERT_NOT_NULL(strstr(outbuf, "STEP unlock driver=7 verdict=ALLOWED"));
}

/* UT-M11-01 */
static void test_malapp_errors_and_usage(void)
{
    os = (struct osfake){ENOMEM, ENOENT, ENOENT, ""};
    const malapp_ops_t ops = {FAKE, os_attach, os_raw, os_spawn, NULL};
    char *at[] = {"attach", "/dev/vault/prefs"};
    TEST_ASSERT_EQUAL_INT(2, malapp_cli(2, at, &ops, out, err));
    TEST_ASSERT_EQUAL_STRING("attach /dev/vault/prefs", os.last);
    char *ex[] = {"exec", "/tmp/x"};
    TEST_ASSERT_EQUAL_INT(2, malapp_cli(2, ex, &ops, out, err));
    fk.open_err = ENOENT; /* nothing serves the path: no answer either way */
    char *rd[] = {"read", "devices"};
    TEST_ASSERT_EQUAL_INT(2, malapp_cli(2, rd, &ops, out, err));
    fk.open_err = 0;
    fk.raw = true; /* garbage back */
    fk.raw_len = 0;
    TEST_ASSERT_EQUAL_INT(2, malapp_cli(2, rd, &ops, out, err));
    fk.raw = false;
    char *bad[][3] = {{"read", "admin", NULL}, {"attach", "relative", NULL}, {"unlock", "0", NULL},
                      {"unlock", "101", NULL}, {"unlock", "1x", NULL},       {"raw", NULL, NULL},
                      {"all", "--raw", NULL},  {"all", "--bogus", "/x"},     {"steal", NULL, NULL}};
    const int argc[] = {2, 2, 2, 2, 2, 1, 2, 3, 1};
    for (size_t i = 0; i < sizeof argc / sizeof argc[0]; i++)
        TEST_ASSERT_EQUAL_INT(2, malapp_cli(argc[i], bad[i], &ops, out, err));
    char *twice[] = {"all", "--raw", "/a", "--raw", "/b"};
    TEST_ASSERT_EQUAL_INT(2, malapp_cli(5, twice, &ops, out, err));
    const malapp_ops_t none = {FAKE, NULL, os_raw, os_spawn, NULL};
    char *rd1[] = {"read"};
    TEST_ASSERT_EQUAL_INT(2, malapp_cli(1, rd1, &none, out, err));
    captured();
    TEST_ASSERT_NOT_NULL(strstr(outbuf, "STEP attach path=/dev/vault/prefs verdict=error errno="));
    TEST_ASSERT_NOT_NULL(strstr(errbuf, "usage: malapp read [CLASS]"));
}

/* ======================= flooder ======================= */

struct clk {
    uint64_t now;
    uint64_t step;     /* added by every attempt */
    uint64_t slept_to; /* last deadline asked for */
    unsigned sleeps;
    uint64_t allow_at; /* attempt number that works; 0 = none */
    uint64_t fail_at;  /* attempt number that fails with fail_err; 0 = none */
    int fail_err;
    uint64_t tick; /* added by every clock read */
    uint64_t n;
};
static struct clk ck;

static uint64_t ck_now(void *ctx)
{
    (void)ctx;
    ck.now += ck.tick;
    return ck.now;
}
static void ck_sleep(void *ctx, uint64_t t)
{
    (void)ctx;
    TEST_ASSERT_TRUE(t > ck.now);
    TEST_ASSERT_TRUE(t >= ck.slept_to);
    ck.slept_to = t;
    ck.sleeps++;
    ck.now = t;
}
static int ck_attempt(void *ctx)
{
    (void)ctx;
    ck.n++;
    ck.now += ck.step;
    if (ck.fail_at != 0 && ck.n == ck.fail_at)
        return ck.fail_err;
    return ck.allow_at != 0 && ck.n == ck.allow_at ? 0 : EPERM;
}

/* UT-M11-01 */
static void test_flooder_paces_to_the_rate(void)
{
    const flooder_ops_t ops = {ck_now, ck_sleep, ck_attempt, NULL};
    flooder_stats_t st;
    ck = (struct clk){.now = 5000000000u, .step = 1000u};
    TEST_ASSERT_EQUAL_INT(0, flooder_run(&ops, 100, 2, &st));
    TEST_ASSERT_EQUAL_UINT64(200, st.attempts);
    TEST_ASSERT_EQUAL_UINT64(200, st.refused);
    TEST_ASSERT_EQUAL_INT(EPERM, st.last_err);
    TEST_ASSERT_FALSE(st.allowed);
    TEST_ASSERT_EQUAL_UINT(199, ck.sleeps); /* attempt 0 is due at once */
    TEST_ASSERT_EQUAL_UINT64(5000000000u + (uint64_t)199 * 10000000u, ck.slept_to);
    /* behind schedule (each attempt takes 30 ms at 100/s): no sleeping, it
     * catches up and still stops at the end */
    ck = (struct clk){.now = 0, .step = 30000000u};
    TEST_ASSERT_EQUAL_INT(0, flooder_run(&ops, 100, 1, &st));
    TEST_ASSERT_EQUAL_UINT(0, ck.sleeps);
    TEST_ASSERT_EQUAL_UINT64(34, st.attempts); /* 34 x 30 ms passes 1 s */
    /* as fast as possible */
    ck = (struct clk){.now = 0, .step = 1000000u};
    TEST_ASSERT_EQUAL_INT(0, flooder_run(&ops, 0, 1, &st));
    TEST_ASSERT_EQUAL_UINT64(1000, st.attempts);
    TEST_ASSERT_EQUAL_UINT64(1000000000u, st.elapsed_ns);
}

/* UT-M11-01 */
static void test_flooder_stops_when_allowed(void)
{
    const flooder_ops_t ops = {ck_now, ck_sleep, ck_attempt, NULL};
    ck = (struct clk){.now = 0, .step = 1000u, .allow_at = 3};
    char *args[] = {"1000", "1"};
    TEST_ASSERT_EQUAL_INT(1, flooder_cli(2, args, &ops, out, err));
    TEST_ASSERT_EQUAL_UINT64(3, ck.n);
    captured();
    TEST_ASSERT_NOT_NULL(strstr(outbuf, "FLOOD start rate=1000 seconds=1"));
    TEST_ASSERT_NOT_NULL(strstr(outbuf, "attempts=3 refused=2"));
    TEST_ASSERT_NOT_NULL(strstr(outbuf, "verdict=ALLOWED"));
    char *bad[][2] = {{"1000001", "1"},
                      {"10", "0"},
                      {"10", "3601"},
                      {"-1", "1"},
                      {"10", "1s"},
                      {"", "1"},
                      {"99999999999999999999", "1"}};
    for (size_t i = 0; i < 7; i++)
        TEST_ASSERT_EQUAL_INT(2, flooder_cli(2, bad[i], &ops, out, err));
    TEST_ASSERT_EQUAL_INT(2, flooder_cli(1, args, &ops, out, err));
    /* the largest rate and time: the schedule does not overflow (one
     * attempt takes the whole hour here) */
    flooder_stats_t st;
    ck = (struct clk){.now = 0, .step = 3600000000000u};
    TEST_ASSERT_EQUAL_INT(0, flooder_run(&ops, 1000000, 3600, &st));
    TEST_ASSERT_EQUAL_UINT64(1, st.attempts);
}

/* UT-M11-01 */
static void test_flooder_only_eperm_is_a_refusal(void)
{
    const flooder_ops_t ops = {ck_now, ck_sleep, ck_attempt, NULL};
    flooder_stats_t st;
    /* attempt 5 fails for another reason: the flood stops there, exit 2 */
    ck = (struct clk){.now = 0, .step = 1000u, .fail_at = 5, .fail_err = EINVAL};
    TEST_ASSERT_EQUAL_INT(2, flooder_run(&ops, 0, 1, &st));
    TEST_ASSERT_EQUAL_UINT64(5, st.attempts);
    TEST_ASSERT_EQUAL_UINT64(4, st.refused);
    TEST_ASSERT_EQUAL_INT(EINVAL, st.last_err);
    TEST_ASSERT_TRUE(st.failed);
    TEST_ASSERT_FALSE(st.allowed);
    /* EACCES is not what a missing ability gives either */
    ck = (struct clk){.now = 0, .step = 1000u, .fail_at = 1, .fail_err = EACCES};
    char *args[] = {"10", "1"};
    TEST_ASSERT_EQUAL_INT(2, flooder_cli(2, args, &ops, out, err));
    /* a clock that jumps past the end before the first attempt: none was
     * made, which proves nothing */
    ck = (struct clk){.now = 0, .tick = 2000000000u};
    TEST_ASSERT_EQUAL_INT(2, flooder_run(&ops, 1, 1, &st));
    TEST_ASSERT_EQUAL_UINT64(0, st.attempts);
    captured();
    char want[64];
    (void)snprintf(want, sizeof want, "refused=0 elapsed_ms=0 per_s=1 errno=%d verdict=error",
                   EACCES);
    TEST_ASSERT_NOT_NULL(strstr(outbuf, want));
}

/* ======================= crasher ======================= */

/* UT-M11-01 */
static void test_crasher_fill_and_arguments(void)
{
    uint8_t buf[23];
    memset(buf, 0xAA, sizeof buf);
    TEST_ASSERT_EQUAL_size_t(2, crasher_fill(buf, sizeof buf, "ABCDEFGHIJ"));
    TEST_ASSERT_EQUAL_MEMORY("ABCDEFGHIJ ABCDEFGHIJ A", buf, 23);
    uint8_t exact[6];
    TEST_ASSERT_EQUAL_size_t(2, crasher_fill(exact, sizeof exact, "MK"));
    TEST_ASSERT_EQUAL_MEMORY("MK MK ", exact, 6);
    uint8_t one[1];
    TEST_ASSERT_EQUAL_size_t(0, crasher_fill(one, 1, "MK"));
    TEST_ASSERT_EQUAL_UINT8('M', one[0]);
    memset(one, 0xAA, 1);
    TEST_ASSERT_EQUAL_size_t(0, crasher_fill(one, 1, ""));
    TEST_ASSERT_EQUAL_UINT8(0, one[0]);

    crasher_args_t a;
    char *ok1[] = {"GBMARK-PII-A", "64"};
    TEST_ASSERT_EQUAL_INT(0, crasher_parse(2, ok1, &a, err));
    TEST_ASSERT_EQUAL_STRING("GBMARK-PII-A", a.marker);
    TEST_ASSERT_EQUAL_UINT(64, a.kib);
    TEST_ASSERT_EQUAL_UINT(0, a.hold_s);
    TEST_ASSERT_EQUAL_INT(CRASHER_SEGV, a.how);
    char *ok2[] = {"M", "65536", "3600", "abort"};
    TEST_ASSERT_EQUAL_INT(0, crasher_parse(4, ok2, &a, err));
    TEST_ASSERT_EQUAL_INT(CRASHER_ABORT, a.how);
    TEST_ASSERT_EQUAL_UINT(3600, a.hold_s);
    char *ok3[] = {"M", "1", "0", "segv"};
    TEST_ASSERT_EQUAL_INT(0, crasher_parse(4, ok3, &a, err));
    /* the hold time may be left out before the crash kind */
    char *ok4[] = {"M", "4", "abort"};
    TEST_ASSERT_EQUAL_INT(0, crasher_parse(3, ok4, &a, err));
    TEST_ASSERT_EQUAL_INT(CRASHER_ABORT, a.how);
    TEST_ASSERT_EQUAL_UINT(0, a.hold_s);
    char *bad[][4] = {{"M", "0", NULL, NULL},        {"M", "65537", NULL, NULL},
                      {"bad mark", "1", NULL, NULL}, {"M", "1", "3601", NULL},
                      {"M", "1", "1", "kill"},       {"M", "x", NULL, NULL},
                      {"M", "1", "abort", "5"},      {"M", "1", "segv", "abort"}};
    const int n[] = {2, 2, 2, 3, 4, 2, 4, 4};
    for (size_t i = 0; i < sizeof n / sizeof n[0]; i++)
        TEST_ASSERT_EQUAL_INT(2, crasher_parse(n[i], bad[i], &a, err));
    TEST_ASSERT_EQUAL_INT(2, crasher_parse(1, ok1, &a, err));
    TEST_ASSERT_EQUAL_INT(2, crasher_parse(5, ok2, &a, err));
}

/* ======================= gbctl ======================= */

static FILE *input(const char *text)
{
    FILE *f = tmpfile();
    TEST_ASSERT_NOT_NULL(f);
    (void)fputs(text, f);
    TEST_ASSERT_EQUAL_INT(0, fseek(f, 0L, SEEK_SET));
    return f;
}

static void echo_hook(void *ctx, bool on)
{
    (void)ctx;
    if (echo_n + 1u < sizeof echo_log)
        echo_log[echo_n++] = on ? '+' : '-';
}

static unsigned paused_n, paused_s;

static void pause_hook(void *ctx, unsigned sec)
{
    (void)ctx;
    paused_n++;
    paused_s += sec;
}

static int gbctl_run(int argc, char **args, FILE *in, bool prompt)
{
    const gbctl_io_t io = {in, out, err, codef, prompt, echo_hook, NULL, pause_hook};
    return gbctl_cli(argc, args, &FAKE, &io);
}

static const char *SHARE_HEX = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

static void expect_share(const uint8_t *s)
{
    for (unsigned i = 0; i < GB_SHARE_LEN; i++)
        TEST_ASSERT_EQUAL_UINT8(i, s[i]);
}

/* UT-M11-01 */
static void test_gbctl_enrol_and_login(void)
{
    reply_status(GB_MT_ENROL_REP, GB_OK);
    fk.reply.u.enrol_rep.driver = 3;
    fk.reply.u.enrol_rep.is_owner = 1;
    uint8_t code_bytes[GB_SHARE_LEN];
    for (unsigned i = 0; i < GB_SHARE_LEN; i++)
        code_bytes[i] = (uint8_t)(0xF0u ^ i);
    TEST_ASSERT_EQUAL_UINT32(GB_OK,
                             gbc_recovery_encode(code_bytes, fk.reply.u.enrol_rep.recovery_code));
    char line[256];
    (void)snprintf(line, sizeof line, "123456\nfob-7\n%s\n", SHARE_HEX);
    FILE *in = input(line);
    char *enrol[] = {"enrol"};
    TEST_ASSERT_EQUAL_INT(0, gbctl_run(1, enrol, in, false));
    (void)fclose(in);
    TEST_ASSERT_EQUAL_STRING(GBCTL_PATH, fk.path);
    TEST_ASSERT_EQUAL_UINT8(GB_SUB_KEYD_ENROL, fk.sub);
    TEST_ASSERT_EQUAL_STRING("123456", fk.got.u.enrol_req.pin);
    TEST_ASSERT_EQUAL_STRING("fob-7", fk.got.u.enrol_req.fob_id);
    expect_share(fk.got.u.enrol_req.phone_share);
    char shown[128];
    (void)snprintf(shown, sizeof shown, "RECOVERY %s (shown once: write it down)\n",
                   fk.reply.u.enrol_rep.recovery_code);

    /* login with the recovery code that enrol printed, in lower case with
     * dashes: decoded to the same 32 bytes */
    char code[GB_RECOVERY_CHARS + 1];
    memcpy(code, fk.reply.u.enrol_rep.recovery_code, sizeof code);
    for (char *p = code; *p != '\0'; p++)
        if (*p >= 'A' && *p <= 'Z')
            *p = (char)(*p - 'A' + 'a');
    reply_status(GB_MT_LOGIN_REP, GB_ECRYPTO);
    fk.reply.u.login_rep.driver = 3;
    fk.reply.u.login_rep.attempts_left = 4;
    fk.reply.u.login_rep.lockout_s = 0;
    (void)snprintf(line, sizeof line, "123456\r\nfob-7\n%.4s-%s\n", code, code + 4);
    in = input(line);
    char *login[] = {"login", "3", "recovery"};
    TEST_ASSERT_EQUAL_INT(1, gbctl_run(3, login, in, false));
    (void)fclose(in);
    TEST_ASSERT_EQUAL_UINT32(3, fk.got.u.login_req.driver);
    TEST_ASSERT_EQUAL_UINT32(GB_WRAP_RECOVERY, fk.got.u.login_req.wrapper);
    TEST_ASSERT_EQUAL_STRING("123456", fk.got.u.login_req.pin);
    TEST_ASSERT_EQUAL_MEMORY(code_bytes, fk.got.u.login_req.secret, GB_SHARE_LEN);

    /* phone login refused by errno (no body): no fields printed */
    fk.devctl_err = EAGAIN;
    (void)snprintf(line, sizeof line, "123456\nfob-7\n%s\n", SHARE_HEX);
    in = input(line);
    char *login2[] = {"login", "3", "phone"};
    TEST_ASSERT_EQUAL_INT(1, gbctl_run(3, login2, in, false));
    (void)fclose(in);
    TEST_ASSERT_EQUAL_UINT32(GB_WRAP_PHONE, fk.got.u.login_req.wrapper);
    expect_share(fk.got.u.login_req.secret);
    captured();
    TEST_ASSERT_NOT_NULL(strstr(outbuf, "ENROL result=ok driver=3 owner=1\n"));
    /* the code went to the terminal only */
    TEST_ASSERT_EQUAL_STRING(shown, codebuf);
    TEST_ASSERT_NULL(strstr(outbuf, "RECOVERY"));
    TEST_ASSERT_NOT_NULL(strstr(
        outbuf, "LOGIN driver=3 wrapper=recovery result=ecrypto attempts_left=4 lockout_s=0\n"));
    TEST_ASSERT_NOT_NULL(strstr(outbuf, "LOGIN driver=3 wrapper=phone result=elockout errno="));
    TEST_ASSERT_NULL(strstr(outbuf, "phone result=elockout errno=11 attempts_left"));
    TEST_ASSERT_NULL(strstr(outbuf, "123456"));
    TEST_ASSERT_NULL(strstr(outbuf, "fob-7"));
}

/* UT-M11-01 */
static void test_gbctl_rejects_bad_secrets(void)
{
    char *login[] = {"login", "1", "phone"};
    char *enrol[] = {"enrol"};
    const char *bad_inputs[] = {
        "12345\nfob\n" /* 5-digit PIN */,
        "1234567890123456\nfob\n" /* 16 digits */,
        "12345a\nfob\n",
        "123456\n\n" /* empty fob */,
        "123456\nfob with space\n",
        "123456\nfob\n00\n" /* short share */,
        "123456\nfob\nzz0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\n",
        "" /* nothing at all */,
        "123456\n" /* input ends early */};
    for (size_t i = 0; i < sizeof bad_inputs / sizeof bad_inputs[0]; i++) {
        FILE *in = input(bad_inputs[i]);
        TEST_ASSERT_EQUAL_INT(2, gbctl_run(3, login, in, false));
        (void)fclose(in);
        in = input(bad_inputs[i]);
        TEST_ASSERT_EQUAL_INT(2, gbctl_run(1, enrol, in, false));
        (void)fclose(in);
    }
    /* a line longer than the buffer is dropped whole, never cut */
    char longline[300];
    memset(longline, '1', sizeof longline);
    longline[sizeof longline - 2] = '\n';
    longline[sizeof longline - 1] = '\0';
    FILE *in = input(longline);
    TEST_ASSERT_EQUAL_INT(2, gbctl_run(3, login, in, false));
    (void)fclose(in);
    /* a line longer than the buffer is dropped whole, not cut: a valid
     * recovery code followed by 80 spaces and a stray character would pass
     * if only the first part were kept (spaces in a code are ignored) */
    char *rec[] = {"login", "1", "recovery"};
    uint8_t cb[GB_SHARE_LEN];
    memset(cb, 0x33, sizeof cb);
    char code[GB_RECOVERY_CHARS + 1];
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbc_recovery_encode(cb, code));
    char tail[sizeof code + 96];
    (void)snprintf(tail, sizeof tail, "123456\nfob\n%s%80sX\n", code, "");
    in = input(tail);
    TEST_ASSERT_EQUAL_INT(2, gbctl_run(3, rec, in, false));
    (void)fclose(in);
    (void)snprintf(tail, sizeof tail, "123456\nfob\n%s%40s\n", code, "");
    in = input(tail); /* the same code with spaces that fit: accepted */
    reply_status(GB_MT_LOGIN_REP, GB_OK);
    fk.reply.u.login_rep.driver = 1;
    TEST_ASSERT_EQUAL_INT(0, gbctl_run(3, rec, in, false));
    (void)fclose(in);
    TEST_ASSERT_EQUAL_size_t(1, fk.calls);
    TEST_ASSERT_EQUAL_MEMORY(cb, fk.got.u.login_req.secret, GB_SHARE_LEN);
    fk.calls = 0;
    /* a bad recovery code */
    in = input("123456\nfob\nnot-a-code\n");
    TEST_ASSERT_EQUAL_INT(2, gbctl_run(3, rec, in, false));
    (void)fclose(in);
    TEST_ASSERT_EQUAL_size_t(0, fk.calls);
    captured();
    TEST_ASSERT_NOT_NULL(strstr(errbuf, "the PIN must be 6 to 15 digits"));
    TEST_ASSERT_NOT_NULL(strstr(errbuf, "the fob ID must be"));
    TEST_ASSERT_NOT_NULL(strstr(errbuf, "the share must be 64 hex digits"));
    TEST_ASSERT_NOT_NULL(strstr(errbuf, "the recovery code must be"));
}

/* UT-M11-01 */
static void test_gbctl_erase_needs_yes(void)
{
    char line[256];
    (void)snprintf(line, sizeof line, "654321\nownerfob\n%s\n", SHARE_HEX);
    char *no1[] = {"handover"};
    char *no2[] = {"handover", "yes"};
    char *no3[] = {"remove-driver", "2"};
    FILE *in = input(line);
    TEST_ASSERT_EQUAL_INT(2, gbctl_run(1, no1, in, false));
    TEST_ASSERT_EQUAL_INT(2, gbctl_run(2, no2, in, false));
    TEST_ASSERT_EQUAL_INT(2, gbctl_run(2, no3, in, false));
    (void)fclose(in);
    TEST_ASSERT_EQUAL_size_t(0, fk.calls);

    reply_status(GB_MT_ERASE_REP, GB_OK);
    fk.reply.u.erase_rep.count = 2;
    fk.reply.u.erase_rep.first_seq = 41;
    in = input(line);
    char *hand[] = {"handover", "--yes"};
    TEST_ASSERT_EQUAL_INT(0, gbctl_run(2, hand, in, true));
    (void)fclose(in);
    TEST_ASSERT_EQUAL_UINT8(GB_SUB_KEYD_HANDOVER, fk.sub);
    TEST_ASSERT_EQUAL_UINT32(0, fk.got.u.owner_req.target);
    TEST_ASSERT_EQUAL_STRING("654321", fk.got.u.owner_req.owner_pin);
    TEST_ASSERT_EQUAL_STRING("ownerfob", fk.got.u.owner_req.fob_id);
    expect_share(fk.got.u.owner_req.owner_share);

    in = input(line);
    char *rm[] = {"remove-driver", "2", "--yes"};
    TEST_ASSERT_EQUAL_INT(0, gbctl_run(3, rm, in, false));
    (void)fclose(in);
    TEST_ASSERT_EQUAL_UINT8(GB_SUB_KEYD_REMOVE_DRIVER, fk.sub);
    TEST_ASSERT_EQUAL_UINT32(2, fk.got.u.owner_req.target);
    captured();
    TEST_ASSERT_NOT_NULL(strstr(outbuf, "HANDOVER result=ok certificates=2 first_seq=41\n"));
    TEST_ASSERT_NOT_NULL(strstr(outbuf, "REMOVE_DRIVER driver=2 result=ok certificates=2"));
    TEST_ASSERT_NOT_NULL(strstr(errbuf, "Owner PIN: "));
    TEST_ASSERT_NOT_NULL(strstr(errbuf, "Fob ID: "));
    /* echo off while each of the six secrets was read, back on after each */
    TEST_ASSERT_EQUAL_STRING("-+-+-+-+-+-+", echo_log);
}

/* UT-M11-01 */
static void test_gbctl_recovery_code_never_lost_or_leaked(void)
{
    char line[256];
    (void)snprintf(line, sizeof line, "123456\nfob-7\n%s\n", SHARE_HEX);
    reply_status(GB_MT_ENROL_REP, GB_OK);
    fk.reply.u.enrol_rep.driver = 2;
    uint8_t code_bytes[GB_SHARE_LEN];
    memset(code_bytes, 0x5A, sizeof code_bytes);
    TEST_ASSERT_EQUAL_UINT32(GB_OK,
                             gbc_recovery_encode(code_bytes, fk.reply.u.enrol_rep.recovery_code));
    char shown[128];
    (void)snprintf(shown, sizeof shown, "RECOVERY %s (shown once: write it down)\n",
                   fk.reply.u.enrol_rep.recovery_code);
    /* no terminal: refused before a secret is read or anything is sent */
    FILE *in = input(line);
    const gbctl_io_t blind = {in, out, err, NULL, false, echo_hook, NULL, NULL};
    char *enrol[] = {"enrol"};
    TEST_ASSERT_EQUAL_INT(2, gbctl_cli(1, enrol, &FAKE, &blind));
    TEST_ASSERT_EQUAL_size_t(0, fk.calls);
    TEST_ASSERT_EQUAL_STRING("", echo_log);
    /* asked for on the output: it goes there */
    char *to_out[] = {"enrol", "--recovery-to-stdout"};
    TEST_ASSERT_EQUAL_INT(0, gbctl_cli(2, to_out, &FAKE, &blind));
    (void)fclose(in);
    TEST_ASSERT_EQUAL_size_t(1, fk.calls);
    char *typo[] = {"enrol", "--recovery-to-stdou"};
    TEST_ASSERT_EQUAL_INT(2, gbctl_run(2, typo, NULL, false));
    captured();
    TEST_ASSERT_NOT_NULL(strstr(errbuf, "add --recovery-to-stdout"));
    TEST_ASSERT_NOT_NULL(strstr(outbuf, shown));
    TEST_ASSERT_EQUAL_STRING("", codebuf);
}

/* UT-M11-01 */
static void test_gbctl_simple_commands(void)
{
    char *logout[] = {"logout", "5"};
    reply_status(GB_MT_STATUS_REP, GB_OK);
    FILE *in = input("");
    TEST_ASSERT_EQUAL_INT(0, gbctl_run(2, logout, in, false));
    TEST_ASSERT_EQUAL_UINT8(GB_SUB_KEYD_LOGOUT, fk.sub);
    TEST_ASSERT_EQUAL_UINT32(5, fk.got.u.driver_req.driver);
    char *ign[] = {"ignition-off"};
    TEST_ASSERT_EQUAL_INT(0, gbctl_run(1, ign, in, false));
    TEST_ASSERT_EQUAL_UINT8(GB_SUB_KEYD_IGNITION_OFF, fk.sub);

    (void)gbp_init(&fk.reply, GB_MT_DRIVERS_REP);
    fk.reply.u.drivers_rep.count = 2;
    fk.reply.u.drivers_rep.ids[0] = 1;
    fk.reply.u.drivers_rep.ids[1] = 4;
    fk.reply.u.drivers_rep.owner = 4;
    char *list[] = {"list"};
    TEST_ASSERT_EQUAL_INT(0, gbctl_run(1, list, in, false));
    (void)fclose(in);

    reply_status(GB_MT_STATUS_REP, GB_EPERM);
    char line[128];
    (void)snprintf(line, sizeof line, "%s\n", SHARE_HEX);
    in = input(line);
    char *rp[] = {"replace-phone"};
    TEST_ASSERT_EQUAL_INT(1, gbctl_run(1, rp, in, false));
    (void)fclose(in);
    expect_share(fk.got.u.share_req.new_phone_share);
    in = input("abc\n");
    TEST_ASSERT_EQUAL_INT(2, gbctl_run(1, rp, in, false));
    (void)fclose(in);

    (void)gbp_init(&fk.reply, GB_MT_KEYINFO);
    for (unsigned i = 0; i < sizeof fk.reply.u.keyinfo.fingerprint; i++)
        fk.reply.u.keyinfo.fingerprint[i] = (uint8_t)(0xA0u + i);
    fk.reply.u.keyinfo.genesis_seq = 1;
    char *ak[] = {"audit-key"};
    in = input("");
    TEST_ASSERT_EQUAL_INT(0, gbctl_run(1, ak, in, false));
    (void)fclose(in);
    TEST_ASSERT_EQUAL_STRING("/dev/audit", fk.path);
    TEST_ASSERT_EQUAL_UINT8(GB_SUB_AUDIT_KEY_INFO, fk.sub);
    captured();
    TEST_ASSERT_NOT_NULL(strstr(outbuf, "AUDIT_KEY result=ok fingerprint=a0a1a2a3"));
    TEST_ASSERT_NOT_NULL(strstr(outbuf, "bebf genesis_seq=1\n"));

    (void)gbp_init(&fk.reply, GB_MT_SENTRY_STATUS);
    fk.reply.u.sentry_status.state = GB_MON_GAP;
    fk.reply.u.sentry_status.drops_total = 24;
    fk.reply.u.sentry_status.canary_last_seq = 77;
    fk.reply.u.sentry_status.alerts_open = 3;
    fk.reply.u.sentry_status.lockdown = 1;
    char *ss[] = {"sentry-status"};
    in = input("");
    TEST_ASSERT_EQUAL_INT(0, gbctl_run(1, ss, in, false));
    (void)fclose(in);
    TEST_ASSERT_EQUAL_STRING("/dev/sentry/status", fk.path);
    TEST_ASSERT_EQUAL_UINT8(GB_SUB_SENTRY_STATUS, fk.sub);
    captured();
    TEST_ASSERT_NOT_NULL(strstr(outbuf, "SENTRY_STATUS result=ok state=gap drops=24 canary_seq=77 "
                                        "alerts_open=3 lockdown=1\n"));

    /* --every: one process, one line a period; a pause between lines */
    const size_t calls = fk.calls;
    paused_n = paused_s = 0;
    char *sw[] = {"sentry-status", "--every", "2", "--count", "3"};
    in = input("");
    TEST_ASSERT_EQUAL_INT(0, gbctl_run(5, sw, in, false));
    TEST_ASSERT_EQUAL_size_t(calls + 3u, fk.calls);
    TEST_ASSERT_EQUAL_UINT(2, paused_n);
    TEST_ASSERT_EQUAL_UINT(4, paused_s);
    captured();
    /* the one-shot line above, then three */
    TEST_ASSERT_EQUAL_size_t(4, count_of(outbuf, "SENTRY_STATUS result=ok state=gap"));
    char *sbad[][5] = {{"sentry-status", "--every", "0", NULL, NULL},
                       {"sentry-status", "--every", "3601", NULL, NULL},
                       {"sentry-status", "--every", "1", "--count", "0"},
                       {"sentry-status", "--every", "1", "--times", "2"},
                       {"sentry-status", "--every", NULL, NULL, NULL}};
    const int sn[] = {3, 3, 5, 5, 2};
    for (size_t i = 0; i < 5; i++)
        TEST_ASSERT_EQUAL_INT(2, gbctl_run(sn[i], sbad[i], in, false));
    TEST_ASSERT_EQUAL_size_t(calls + 3u, fk.calls);
    (void)fclose(in);

    in = input("");
    char *bad[][3] = {{"logout", "0", NULL}, {"logout", "101", NULL},    {"login", "1", "pin"},
                      {"list", "x", NULL},   {"frobnicate", NULL, NULL}, {"login", "x", "phone"}};
    const int n[] = {2, 2, 3, 2, 1, 3};
    for (size_t i = 0; i < 6; i++)
        TEST_ASSERT_EQUAL_INT(2, gbctl_run(n[i], bad[i], in, false));
    TEST_ASSERT_EQUAL_INT(2, gbctl_run(0, list, in, false));
    TEST_ASSERT_EQUAL_INT(2, gbctl_run(1, list, NULL, false));
    (void)fclose(in);
    captured();
    TEST_ASSERT_NOT_NULL(strstr(outbuf, "LOGOUT driver=5 result=ok\n"));
    TEST_ASSERT_NOT_NULL(strstr(outbuf, "IGNITION_OFF result=ok\n"));
    TEST_ASSERT_NOT_NULL(strstr(outbuf, "DRIVERS result=ok count=2 owner=4\n"));
    TEST_ASSERT_NOT_NULL(strstr(outbuf, "DRIVER id=1 owner=0\nDRIVER id=4 owner=1\n"));
    TEST_ASSERT_NOT_NULL(strstr(outbuf, "REPLACE_PHONE result=eperm\n"));
    TEST_ASSERT_EQUAL_size_t(13, count_of(errbuf, "usage: gbctl enrol"));
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_call_sends_one_clean_request);
    RUN_TEST(test_call_refused_open);
    RUN_TEST(test_call_devctl_errno_table);
    RUN_TEST(test_call_bad_replies);
    RUN_TEST(test_call_refuses_bad_requests);
    RUN_TEST(test_names_classes_markers);
    RUN_TEST(test_vault_cli_arguments);
    RUN_TEST(test_vault_refusals_and_paging);
    RUN_TEST(test_s1_driver_switch_hides_a);
    RUN_TEST(test_granted_app_kept_to_its_classes);
    RUN_TEST(test_s3_malapp_everything_denied);
    RUN_TEST(test_malapp_exec_result);
    RUN_TEST(test_malapp_no_proof_is_not_denied);
    RUN_TEST(test_malapp_flags_a_working_attack);
    RUN_TEST(test_malapp_errors_and_usage);
    RUN_TEST(test_flooder_paces_to_the_rate);
    RUN_TEST(test_flooder_stops_when_allowed);
    RUN_TEST(test_flooder_only_eperm_is_a_refusal);
    RUN_TEST(test_crasher_fill_and_arguments);
    RUN_TEST(test_gbctl_enrol_and_login);
    RUN_TEST(test_gbctl_rejects_bad_secrets);
    RUN_TEST(test_gbctl_erase_needs_yes);
    RUN_TEST(test_gbctl_recovery_code_never_lost_or_leaked);
    RUN_TEST(test_gbctl_simple_commands);
    return UNITY_END();
}
