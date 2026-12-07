/*
 * test_gbsvc.c - libgbsvc, the parts every server's QNX side shares: the
 * devctl serve path, client results, reports and their queue, the start
 * counter and number arguments.
 *
 * Tab 7: UT-M3-03.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "gbsvc.h"
#include "unity.h"

void setUp(void) {}

void tearDown(void) {}

/* ---- serve path ---- */

static int handled;
static gb_status_t handle_status;
static int nrefused;
static char refused_what[GB_MAX_NAME];
static gbsvc_call_t refused_call;
static char seen_pin[GB_PIN_MAX];

static gb_status_t handle(void *ctx, const gbsvc_call_t *c, gb_msg_t *req, gb_msg_t *rep)
{
    TEST_ASSERT_EQUAL_PTR(&handled, ctx);
    handled++;
    const struct gbrm_cmd *cmd = gbrm_lookup(c->sub);
    TEST_ASSERT_NOT_NULL(cmd);
    if (req->u.h.type == GB_MT_LOGIN_REQ)
        (void)snprintf(seen_pin, sizeof seen_pin, "%s", req->u.login_req.pin);
    (void)gbp_init(rep, cmd->rep_type);
    if (cmd->rep_type == GB_MT_LOGIN_REP) {
        rep->u.login_rep.st = handle_status;
        rep->u.login_rep.attempts_left = 3;
        rep->u.login_rep.driver = req->u.login_req.driver;
    }
    if (cmd->rep_type == GB_MT_DRIVERS_REP && handle_status == GB_OK)
        rep->u.drivers_rep.count = 0;
    return handle_status;
}

static void on_refused(void *ctx, const gbsvc_call_t *c, const char *what)
{
    TEST_ASSERT_EQUAL_PTR(&handled, ctx);
    nrefused++;
    refused_call = *c;
    (void)snprintf(refused_what, sizeof refused_what, "%s", what);
}

static gbsvc_stats_t ST;
static uint8_t in[GB_WIRE_MAX], out[GB_WIRE_MAX];

static size_t encode(const gb_msg_t *m)
{
    memset(in, 0, sizeof in);
    size_t n = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbp_encode(m, in, sizeof in, &n));
    return n;
}

static gbsvc_call_t call(enum gb_path path, uint8_t sub, enum gb_role role)
{
    gbsvc_call_t c;
    memset(&c, 0, sizeof c);
    c.path = path;
    c.sub = sub;
    c.role = role;
    c.pid = 77;
    c.sec_type = "ui_t";
    c.proc_name = "gbctl";
    return c;
}

static void login_req(gb_msg_t *m)
{
    (void)gbp_init(m, GB_MT_LOGIN_REQ);
    m->u.login_req.driver = 2;
    m->u.login_req.wrapper = GB_WRAP_PHONE;
    (void)snprintf(m->u.login_req.pin, sizeof m->u.login_req.pin, "123456");
    (void)snprintf(m->u.login_req.fob_id, sizeof m->u.login_req.fob_id, "FOB-1");
    memset(m->u.login_req.secret, 0x5A, sizeof m->u.login_req.secret);
}

/* A reply with its own status goes back whole with EOK, even on failure
 * (the client still learns attempts_left); the client's buffer is wiped. */
/* UT-M3-03 */
static void test_serve_status_reply(void)
{
    memset(&ST, 0, sizeof ST);
    gb_msg_t m;
    login_req(&m);
    const size_t n = encode(&m);
    gbsvc_call_t c = call(GB_PATH_KEYD, GB_SUB_KEYD_LOGIN, GB_ROLE_UI);
    handled = 0;
    handle_status = GB_ECRYPTO;
    size_t len = 0;
    TEST_ASSERT_EQUAL_INT(0, gbsvc_serve(&c, in, sizeof in, out, sizeof out, &len, handle,
                                         on_refused, &handled, &ST));
    TEST_ASSERT_EQUAL_INT(1, handled);
    TEST_ASSERT_EQUAL_STRING("123456", seen_pin);
    TEST_ASSERT_EACH_EQUAL_UINT8(0, in, n); /* the PIN is gone from the buffer */
    gb_msg_t r;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbp_decode(out, len, &r));
    TEST_ASSERT_EQUAL_UINT32(GB_MT_LOGIN_REP, r.u.h.type);
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, r.u.login_rep.st);
    TEST_ASSERT_EQUAL_UINT32(3, r.u.login_rep.attempts_left);
    TEST_ASSERT_EQUAL_UINT64(1, ST.failed);
    TEST_ASSERT_EQUAL_UINT64(0, ST.served);

    handle_status = GB_OK;
    (void)encode(&m);
    TEST_ASSERT_EQUAL_INT(0, gbsvc_serve(&c, in, sizeof in, out, sizeof out, &len, handle,
                                         on_refused, &handled, &ST));
    TEST_ASSERT_EQUAL_UINT64(1, ST.served);
}

/* A reply without a status field goes back only on success; a failure is
 * the errno alone, with nothing sent. */
/* UT-M3-03 */
static void test_serve_plain_reply(void)
{
    memset(&ST, 0, sizeof ST);
    gb_msg_t m;
    (void)gbp_init(&m, GB_MT_EMPTY_REQ);
    gbsvc_call_t c = call(GB_PATH_KEYD, GB_SUB_KEYD_LIST, GB_ROLE_UI);
    handle_status = GB_EBUSY;
    size_t len = 99;
    (void)encode(&m);
    TEST_ASSERT_EQUAL_INT(EBUSY, gbsvc_serve(&c, in, sizeof in, out, sizeof out, &len, handle,
                                             on_refused, &handled, &ST));
    TEST_ASSERT_EQUAL_size_t(0, len);
    TEST_ASSERT_EQUAL_UINT64(1, ST.failed);
    handle_status = GB_OK;
    (void)encode(&m);
    TEST_ASSERT_EQUAL_INT(0, gbsvc_serve(&c, in, sizeof in, out, sizeof out, &len, handle,
                                         on_refused, &handled, &ST));
    TEST_ASSERT_TRUE(len >= GBP_HDR_LEN);
    /* a reply that does not encode into the space given is EINVAL */
    (void)encode(&m);
    TEST_ASSERT_EQUAL_INT(
        EINVAL, gbsvc_serve(&c, in, sizeof in, out, 4, &len, handle, on_refused, &handled, &ST));
}

/* Steps 1 and 2 are only counted; step 3 and later are refused and
 * reported with what was refused; the core never sees either. */
/* UT-M3-03 */
static void test_serve_refusals(void)
{
    memset(&ST, 0, sizeof ST);
    handled = 0;
    nrefused = 0;
    size_t len = 0;
    gb_msg_t m;
    login_req(&m);
    /* step 1: too short */
    gbsvc_call_t c = call(GB_PATH_KEYD, GB_SUB_KEYD_LOGIN, GB_ROLE_UI);
    memset(in, 0, sizeof in);
    TEST_ASSERT_EQUAL_INT(
        EINVAL, gbsvc_serve(&c, in, 3, out, sizeof out, &len, handle, on_refused, &handled, &ST));
    TEST_ASSERT_EQUAL_UINT64(1, ST.malformed);
    /* step 2: wrong version */
    (void)encode(&m);
    in[0] ^= 0x7Fu;
    TEST_ASSERT_EQUAL_INT(EPROTO, gbsvc_serve(&c, in, sizeof in, out, sizeof out, &len, handle,
                                              on_refused, &handled, &ST));
    TEST_ASSERT_EQUAL_UINT64(2, ST.malformed);
    TEST_ASSERT_EQUAL_INT(0, nrefused);
    /* step 4: a caller that may not */
    (void)encode(&m);
    c.role = GB_ROLE_APP;
    c.sec_type = "malapp_t";
    TEST_ASSERT_EQUAL_INT(EPERM, gbsvc_serve(&c, in, sizeof in, out, sizeof out, &len, handle,
                                             on_refused, &handled, &ST));
    TEST_ASSERT_EQUAL_INT(1, nrefused);
    TEST_ASSERT_EQUAL_STRING("devctl KEYD_LOGIN step 4 refused", refused_what);
    TEST_ASSERT_EQUAL_STRING("malapp_t", refused_call.sec_type);
    TEST_ASSERT_EACH_EQUAL_UINT8(0, in, sizeof in); /* wiped on refusal too */
    /* step 3: a command that does not exist */
    c.sub = 0x10;
    (void)encode(&m);
    TEST_ASSERT_EQUAL_INT(EINVAL, gbsvc_serve(&c, in, sizeof in, out, sizeof out, &len, handle,
                                              on_refused, &handled, &ST));
    TEST_ASSERT_EQUAL_STRING("devctl 0x10 step 3 refused", refused_what);
    TEST_ASSERT_EQUAL_UINT64(2, ST.refused);
    TEST_ASSERT_EQUAL_INT(0, handled);
    /* no refusal hook: still counted */
    (void)encode(&m);
    TEST_ASSERT_EQUAL_INT(
        EINVAL, gbsvc_serve(&c, in, sizeof in, out, sizeof out, &len, handle, NULL, &handled, &ST));
    TEST_ASSERT_EQUAL_UINT64(3, ST.refused);
    /* bad arguments */
    TEST_ASSERT_EQUAL_INT(EINVAL, gbsvc_serve(NULL, in, sizeof in, out, sizeof out, &len, handle,
                                              NULL, &handled, &ST));
    (void)encode(&m);
    TEST_ASSERT_EQUAL_INT(
        EINVAL, gbsvc_serve(&c, in, sizeof in, out, sizeof out, &len, NULL, NULL, &handled, &ST));
    TEST_ASSERT_EACH_EQUAL_UINT8(0, in, sizeof in); /* a bad call still wipes the PIN */
    TEST_ASSERT_EQUAL_INT(
        EINVAL, gbsvc_serve(&c, NULL, 0, out, sizeof out, &len, handle, NULL, &handled, &ST));
}

/* tab 3's errnos, and what a client call's result means */
/* UT-M3-03 */
static void test_errnos_and_client_status(void)
{
    TEST_ASSERT_EQUAL_INT(0, gbsvc_errno_of(GB_OK));
    TEST_ASSERT_EQUAL_INT(EPERM, gbsvc_errno_of(GB_EPERM));
    TEST_ASSERT_EQUAL_INT(EACCES, gbsvc_errno_of(GB_ELOCKED));
    TEST_ASSERT_EQUAL_INT(ENOENT, gbsvc_errno_of(GB_ENOENT));
    TEST_ASSERT_EQUAL_INT(ENOSPC, gbsvc_errno_of(GB_EFULL));
    TEST_ASSERT_EQUAL_INT(EIO, gbsvc_errno_of(GB_ECRYPTO));
    TEST_ASSERT_EQUAL_INT(EBUSY, gbsvc_errno_of(GB_EBUSY));
    TEST_ASSERT_EQUAL_INT(EPROTO, gbsvc_errno_of(GB_EVERSION));
    TEST_ASSERT_EQUAL_INT(EAGAIN, gbsvc_errno_of(GB_ELOCKOUT));
    TEST_ASSERT_EQUAL_INT(EINVAL, gbsvc_errno_of(GB_EINVAL));
    TEST_ASSERT_EQUAL_INT(EINVAL, gbsvc_errno_of(9999));
    TEST_ASSERT_EQUAL_UINT32(GB_EPERM, gbsvc_client_status(GB_EPERM, EPERM, true, false));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbsvc_client_status(GB_OK, 0, true, false));
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, gbsvc_client_status(GB_EPERM, EPERM, false, false));
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, gbsvc_client_status(GB_OK, 0, true, true));
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, gbsvc_client_status(GB_EINVAL, EBADF, true, false));
    TEST_ASSERT_FALSE(gbsvc_reply_has_status(GB_MT_KEYINFO));
    TEST_ASSERT_TRUE(gbsvc_reply_has_status(GB_MT_SEQ_REP));
}

/* ---- reports ---- */

/* a report carries the caller it is about, the devctl and the
 * driver, and passes the checks SENTRY_REPORT and AUDIT_SELF make */
/* UT-M3-03 */
static void test_event(void)
{
    gbsvc_call_t c = call(GB_PATH_VAULT_ADMIN, GB_SUB_VAULT_UNLOCK, GB_ROLE_APP);
    c.sec_type = "malapp_t";
    c.proc_name = "malapp";
    gb_event_t e;
    gbsvc_event(&e, GB_SRC_VAULTD, EV_VAULT_ACCESS_DENIED, SEV_MEDIUM, 4, 99, &c, 5,
                "devctl VAULT_UNLOCK step 4 refused");
    TEST_ASSERT_EQUAL_UINT32(GB_MT_EVENT, e.h.type);
    TEST_ASSERT_EQUAL_INT32(77, e.pid);
    TEST_ASSERT_EQUAL_STRING("malapp_t", e.sec_type);
    TEST_ASSERT_EQUAL_STRING("malapp", e.proc_name);
    TEST_ASSERT_EQUAL_UINT8(GB_SUB_VAULT_UNLOCK, e.aux[GBSVC_AUX_SUB]);
    TEST_ASSERT_EQUAL_UINT8(GB_PATH_VAULT_ADMIN, e.aux[GBSVC_AUX_PATH]);
    TEST_ASSERT_EQUAL_UINT8(5, e.aux[GBSVC_AUX_DRIVER]);
    TEST_ASSERT_EQUAL_UINT32(4, e.boot);
    gb_msg_t m, out_m;
    (void)gbp_init(&m, GB_MT_EVENT);
    m.u.event = e;
    uint8_t wire[GB_WIRE_MAX];
    size_t n = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbp_encode(&m, wire, sizeof wire, &n));
    enum gbrm_step step;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbrm_validate(GB_PATH_SENTRY_REPORT, 0, GB_SUB_SENTRY_REPORT,
                                                  GB_ROLE_VAULTD, wire, n, &out_m, &step));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbrm_validate(GB_PATH_AUDIT, 0, GB_SUB_AUDIT_SELF,
                                                  GB_ROLE_VAULTD, wire, n, &out_m, &step));
    /* a type too long is unknown, never cut; detail and names are cut */
    char longtype[GB_MAX_NAME + 4];
    memset(longtype, 'a', sizeof longtype - 1u);
    longtype[sizeof longtype - 1u] = '\0';
    char longdetail[300];
    memset(longdetail, 'd', sizeof longdetail - 1u);
    longdetail[sizeof longdetail - 1u] = '\0';
    c.sec_type = longtype;
    c.proc_name = longdetail;
    c.pid = -4;
    gbsvc_event(&e, GB_SRC_KEYD, EV_LOGIN_FAIL, SEV_LOW, 1, 1, &c, GB_MAX_DRIVERS + 1u, longdetail);
    TEST_ASSERT_EQUAL_STRING("", e.sec_type);
    TEST_ASSERT_EQUAL_size_t(GB_MAX_NAME - 1u, strlen(e.proc_name));
    TEST_ASSERT_EQUAL_size_t(GB_DETAIL_LEN - 1u, strlen(e.detail));
    TEST_ASSERT_EQUAL_INT32(0, e.pid);
    TEST_ASSERT_EQUAL_UINT8(0, e.aux[GBSVC_AUX_DRIVER]);
    gbsvc_event(&e, GB_SRC_KEYD, EV_SELF_LOCK, SEV_LOW, 1, 1, NULL, 0, NULL);
    TEST_ASSERT_EQUAL_STRING("", e.detail);
    TEST_ASSERT_EQUAL_INT32(0, e.pid);
}

static gb_status_t sentry_says, audit_says;
static uint8_t sent_sub[GBSVC_REPQ * 4];
static uint64_t sent_lost[GBSVC_REPQ * 4];
static uint32_t sent_type[GBSVC_REPQ * 4];
static size_t nsent;

static gb_status_t send_fn(void *ctx, uint8_t sub, const gb_event_t *e)
{
    (void)ctx;
    if (nsent < sizeof sent_sub) {
        sent_sub[nsent] = sub;
        sent_lost[nsent] = e->dropped_total;
        sent_type[nsent++] = e->type;
    }
    return sub == GB_SUB_SENTRY_REPORT ? sentry_says : audit_says;
}

static gb_event_t ev(uint32_t type)
{
    gb_event_t e;
    gbsvc_event(&e, GB_SRC_KEYD, type, SEV_LOW, 1, 1, NULL, 0, "x");
    return e;
}

/* reports go to sentryd, else auditd; one neither can be reached
 * for waits in order; one both refuse, or one a full queue cannot hold, is
 * counted, and every later report carries the count */
/* UT-M3-03 */
static void test_report_queue(void)
{
    static gbsvc_repq_t q;
    gbsvc_repq_init(&q);
    nsent = 0;
    sentry_says = GB_OK;
    audit_says = GB_OK;
    gb_event_t a = ev(EV_LOGIN_OK), b = ev(EV_LOGIN_FAIL), c = ev(EV_ENROL);
    gbsvc_repq_push(&q, &a);
    TEST_ASSERT_EQUAL_UINT32(1, gbsvc_repq_flush(&q, send_fn, NULL));
    TEST_ASSERT_EQUAL_UINT8(GB_SUB_SENTRY_REPORT, sent_sub[0]);
    TEST_ASSERT_EQUAL_UINT32(0, q.len);
    /* sentryd down: auditd takes it */
    sentry_says = GB_EBUSY;
    gbsvc_repq_push(&q, &b);
    TEST_ASSERT_EQUAL_UINT32(1, gbsvc_repq_flush(&q, send_fn, NULL));
    TEST_ASSERT_EQUAL_UINT8(GB_SUB_AUDIT_SELF, sent_sub[2]);
    /* both down: kept, in order */
    audit_says = GB_EBUSY;
    gbsvc_repq_push(&q, &a);
    gbsvc_repq_push(&q, &c);
    TEST_ASSERT_EQUAL_UINT32(0, gbsvc_repq_flush(&q, send_fn, NULL));
    TEST_ASSERT_EQUAL_UINT32(2, q.len);
    /* both refuse the first: dropped and counted; the next carries it */
    sentry_says = GB_EINVAL;
    audit_says = GB_EINVAL;
    nsent = 0;
    (void)gbsvc_repq_flush(&q, send_fn, NULL);
    TEST_ASSERT_EQUAL_UINT32(0, q.len);
    TEST_ASSERT_EQUAL_UINT64(2, q.lost);
    TEST_ASSERT_EQUAL_UINT64(0, sent_lost[0]);
    TEST_ASSERT_EQUAL_UINT64(1, sent_lost[2]);
    TEST_ASSERT_EQUAL_UINT32(EV_ENROL, sent_type[2]);
    /* sentryd refuses, auditd takes it */
    audit_says = GB_OK;
    gbsvc_repq_push(&q, &a);
    TEST_ASSERT_EQUAL_UINT32(1, gbsvc_repq_flush(&q, send_fn, NULL));
    TEST_ASSERT_EQUAL_UINT64(2, q.lost);
    /* sentryd refuses, auditd unreachable: kept */
    audit_says = GB_EBUSY;
    gbsvc_repq_push(&q, &a);
    TEST_ASSERT_EQUAL_UINT32(0, gbsvc_repq_flush(&q, send_fn, NULL));
    TEST_ASSERT_EQUAL_UINT32(1, q.len);
    /* a full queue counts what it cannot hold */
    for (uint32_t i = 1; i < GBSVC_REPQ; i++)
        gbsvc_repq_push(&q, &a);
    TEST_ASSERT_EQUAL_UINT32(GBSVC_REPQ, q.len);
    gbsvc_repq_push(&q, &a);
    TEST_ASSERT_EQUAL_UINT64(3, q.lost);
    sentry_says = GB_OK;
    nsent = 0;
    TEST_ASSERT_EQUAL_UINT32(GBSVC_REPQ, gbsvc_repq_flush(&q, send_fn, NULL));
    TEST_ASSERT_EQUAL_UINT64(3, sent_lost[0]);
}

/* the steps a sender uses when it may not hold the queue's lock
 * while it sends */
/* UT-M3-03 */
static void test_report_steps(void)
{
    static gbsvc_repq_t q;
    gbsvc_repq_init(&q);
    gb_event_t a = ev(EV_LOGIN_OK), b = ev(EV_LOGIN_FAIL), out_e;
    TEST_ASSERT_FALSE(gbsvc_repq_front(&q, &out_e));
    gbsvc_repq_done(&q, GBSVC_REFUSED); /* nothing queued: nothing counted */
    TEST_ASSERT_EQUAL_UINT64(0, q.lost);
    gbsvc_repq_push(&q, &a);
    gbsvc_repq_push(&q, &b);
    TEST_ASSERT_TRUE(gbsvc_repq_front(&q, &out_e));
    TEST_ASSERT_EQUAL_UINT32(EV_LOGIN_OK, out_e.type);
    gbsvc_repq_done(&q, GBSVC_KEEP);
    TEST_ASSERT_EQUAL_UINT32(2, q.len);
    gbsvc_repq_done(&q, GBSVC_REFUSED);
    TEST_ASSERT_TRUE(gbsvc_repq_front(&q, &out_e));
    TEST_ASSERT_EQUAL_UINT32(EV_LOGIN_FAIL, out_e.type);
    TEST_ASSERT_EQUAL_UINT64(1, out_e.dropped_total);
    gbsvc_repq_done(&q, GBSVC_SENT);
    TEST_ASSERT_EQUAL_UINT32(0, q.len);
    TEST_ASSERT_EQUAL_UINT64(1, q.lost);
    sentry_says = GB_EPERM;
    audit_says = GB_OK;
    TEST_ASSERT_EQUAL_INT(GBSVC_SENT, gbsvc_report_send(&a, send_fn, NULL));
    audit_says = GB_EBUSY;
    TEST_ASSERT_EQUAL_INT(GBSVC_KEEP, gbsvc_report_send(&a, send_fn, NULL));
    audit_says = GB_EPERM;
    TEST_ASSERT_EQUAL_INT(GBSVC_REFUSED, gbsvc_report_send(&a, send_fn, NULL));
    sentry_says = GB_OK;
    TEST_ASSERT_EQUAL_INT(GBSVC_SENT, gbsvc_report_send(&a, send_fn, NULL));
}

/* ---- counter and arguments ---- */

static char DIR_[64];

static void put_file(const char *name, const char *s)
{
    char p[128];
    (void)snprintf(p, sizeof p, "%s/%s", DIR_, name);
    FILE *f = fopen(p, "wb");
    TEST_ASSERT_NOT_NULL(f);
    TEST_ASSERT_EQUAL_size_t(strlen(s), fwrite(s, 1, strlen(s), f));
    TEST_ASSERT_EQUAL_INT(0, fclose(f));
}

/* each server's start counter counts up in its own private
 * directory, refuses a damaged file, a shared or linked directory and a
 * name that is not a plain file name */
/* UT-M3-03 */
static void test_count_next(void)
{
    (void)snprintf(DIR_, sizeof DIR_, "/tmp/gbsvcXXXXXX");
    TEST_ASSERT_NOT_NULL(mkdtemp(DIR_));
    TEST_ASSERT_EQUAL_INT(0, chmod(DIR_, 0700));
    uint32_t n = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbsvc_count_next(DIR_, "starts", &n));
    TEST_ASSERT_EQUAL_UINT32(1, n);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbsvc_count_next(DIR_, "starts", &n));
    TEST_ASSERT_EQUAL_UINT32(2, n);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbsvc_count_next(DIR_, "other", &n));
    TEST_ASSERT_EQUAL_UINT32(1, n); /* each name its own count */
    put_file("starts", "x\n");
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbsvc_count_next(DIR_, "starts", &n));
    put_file("starts", "4294967293\n");
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbsvc_count_next(DIR_, "starts", &n));
    TEST_ASSERT_EQUAL_UINT32(GB_EFULL, gbsvc_count_next(DIR_, "starts", &n));
    static const char *const bad[] = {"", ".", "..", "a/b"};
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++)
        TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbsvc_count_next(DIR_, bad[i], &n));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbsvc_count_next(DIR_, NULL, &n));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbsvc_count_next(NULL, "starts", &n));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbsvc_count_next(DIR_, "starts", NULL));
    TEST_ASSERT_EQUAL_INT(0, chmod(DIR_, 0750));
    TEST_ASSERT_EQUAL_UINT32(GB_EPERM, gbsvc_count_next(DIR_, "other", &n));
    TEST_ASSERT_EQUAL_INT(0, chmod(DIR_, 0700));
    char lk[96];
    (void)snprintf(lk, sizeof lk, "%s.lnk", DIR_);
    TEST_ASSERT_EQUAL_INT(0, symlink(DIR_, lk));
    TEST_ASSERT_EQUAL_UINT32(GB_EPERM, gbsvc_count_next(lk, "other", &n));
    TEST_ASSERT_EQUAL_INT(0, unlink(lk));
    char p[128];
    static const char *const names[] = {"starts", "other"};
    for (size_t i = 0; i < 2; i++) {
        (void)snprintf(p, sizeof p, "%s/%s", DIR_, names[i]);
        TEST_ASSERT_EQUAL_INT(0, unlink(p));
    }
    TEST_ASSERT_EQUAL_INT(0, rmdir(DIR_));
}

/* the device identity file is read only in its exact form */
/* UT-M3-03 */
static void test_identity(void)
{
    (void)snprintf(DIR_, sizeof DIR_, "/tmp/gbsvcXXXXXX");
    TEST_ASSERT_NOT_NULL(mkdtemp(DIR_));
    char p[128];
    (void)snprintf(p, sizeof p, "%s/identity", DIR_);
    uint8_t id[GBSVC_DEVICE_ID_LEN];
    uint32_t epoch = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_ENOENT, gbsvc_identity_load(p, id, &epoch));
    put_file("identity", "00112233445566778899aabbccddeeff\n7\n");
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbsvc_identity_load(p, id, &epoch));
    TEST_ASSERT_EQUAL_UINT8(0x00, id[0]);
    TEST_ASSERT_EQUAL_UINT8(0x11, id[1]);
    TEST_ASSERT_EQUAL_UINT8(0xFF, id[15]);
    TEST_ASSERT_EQUAL_UINT32(7, epoch);
    static const char *const bad[] = {
        "00112233445566778899AABBCCDDEEFF\n7\n",  /* upper case */
        "00112233445566778899aabbccddeeff\n7",    /* no newline */
        "00112233445566778899aabbccddee\n7\n",    /* short id */
        "00000000000000000000000000000000\n7\n",  /* zero id */
        "00112233445566778899aabbccddeeff\n0\n",  /* epoch 0 */
        "00112233445566778899aabbccddeeff\n07\n", /* leading zero */
        "00112233445566778899aabbccddeeff\n4294967295\n",
        "00112233445566778899aabbccddeeff\n7\n\n",
        "00112233445566778899aabbccddeeff 7\n",
        "00112233445566778899aabbccddeeff\n12345678901\n",
    };
    /* a NUL inside the file is not the form either */
    static const char nul_form[] = "00112233445566778899aabbccddeeff\n7\0x\n";
    {
        char np[128];
        (void)snprintf(np, sizeof np, "%s/identity", DIR_);
        FILE *f = fopen(np, "wb");
        TEST_ASSERT_NOT_NULL(f);
        TEST_ASSERT_EQUAL_size_t(sizeof nul_form - 1u,
                                 fwrite(nul_form, 1, sizeof nul_form - 1u, f));
        TEST_ASSERT_EQUAL_INT(0, fclose(f));
        TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbsvc_identity_load(np, id, &epoch));
    }
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        put_file("identity", bad[i]);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(GB_EINVAL, gbsvc_identity_load(p, id, &epoch), bad[i]);
    }
    TEST_ASSERT_EQUAL_UINT32(7, epoch); /* untouched by a refusal */
    put_file("identity", "00112233445566778899aabbccddeeff\n7\n");
    char lk[160];
    (void)snprintf(lk, sizeof lk, "%s/link", DIR_);
    TEST_ASSERT_EQUAL_INT(0, symlink(p, lk));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbsvc_identity_load(lk, id, &epoch));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbsvc_identity_load(DIR_, id, &epoch));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbsvc_identity_load(NULL, id, &epoch));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbsvc_identity_load(p, NULL, &epoch));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbsvc_identity_load(p, id, NULL));
    TEST_ASSERT_EQUAL_INT(0, unlink(lk));
    TEST_ASSERT_EQUAL_INT(0, unlink(p));
    TEST_ASSERT_EQUAL_INT(0, rmdir(DIR_));
}

/* UT-M3-03 */
static void test_parse_u32(void)
{
    uint32_t v = 0;
    TEST_ASSERT_TRUE(gbsvc_parse_u32("0", 0, 5, &v));
    TEST_ASSERT_EQUAL_UINT32(0, v);
    TEST_ASSERT_TRUE(gbsvc_parse_u32("4294967295", 0, UINT32_MAX, &v));
    TEST_ASSERT_EQUAL_UINT32(UINT32_MAX, v);
    static const char *const bad[] = {"",   "01", "-1",          "+1",        " 1",
                                      "1 ", "x",  "42949672950", "4294967296"};
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++)
        TEST_ASSERT_FALSE_MESSAGE(gbsvc_parse_u32(bad[i], 0, UINT32_MAX, &v), bad[i]);
    TEST_ASSERT_FALSE(gbsvc_parse_u32("6", 0, 5, &v));
    TEST_ASSERT_FALSE(gbsvc_parse_u32("0", 1, 5, &v));
    TEST_ASSERT_FALSE(gbsvc_parse_u32(NULL, 0, 5, &v));
    TEST_ASSERT_FALSE(gbsvc_parse_u32("1", 0, 5, NULL));
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_serve_status_reply);
    RUN_TEST(test_serve_plain_reply);
    RUN_TEST(test_serve_refusals);
    RUN_TEST(test_errnos_and_client_status);
    RUN_TEST(test_event);
    RUN_TEST(test_report_queue);
    RUN_TEST(test_report_steps);
    RUN_TEST(test_count_next);
    RUN_TEST(test_identity);
    RUN_TEST(test_parse_u32);
    return UNITY_END();
}
