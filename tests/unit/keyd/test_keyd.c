/*
 * test_keyd.c - keyd core tests with a real keystore file and a fake vaultd.
 * Tab 7: UT-M4-01 (same inputs, same key; any change, no key), UT-M4-02
 * (5 wrong PINs lock out; back-off doubles), UT-M4-03 (switch: lock-old
 * fails, unlock-new never sent). Tab 10: UT-SR30-01 (wrappers).
 *
 * SPDX-License-Identifier: Apache-2.0
 */
/* mknod and S_IFBLK (a block-device keystore) are XSI; a feature-test macro
 * is how a program asks for them */
#define _XOPEN_SOURCE 700 // NOLINT(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp)
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#include "keyd.h"
#include "unity.h"

/* ---- fake vaultd: remembers each vault's key and every call ---- */

enum { OP_CREATE = 1, OP_UNLOCK, OP_LOCK, OP_DESTROY, OP_DESTROY_ALL };

static struct {
    gb_key_t keys[GB_MAX_DRIVERS + 1];
    bool exists[GB_MAX_DRIVERS + 1];
    int ops[256];
    gb_driver_id_t op_driver[256];
    size_t nops;
    bool fail_lock;
    bool fail_destroy;
    bool fail_destroy_all;
    uint64_t seq;
} fv;

static void op(int what, gb_driver_id_t d)
{
    if (fv.nops < 256) {
        fv.ops[fv.nops] = what;
        fv.op_driver[fv.nops] = d;
        fv.nops++;
    }
}

static gb_status_t fv_create(void *ctx, gb_driver_id_t d, const gb_key_t *vkey)
{
    (void)ctx;
    op(OP_CREATE, d);
    if (fv.exists[d])
        return GB_EBUSY; /* as vaultd: a vault already exists */
    fv.keys[d] = *vkey;
    fv.exists[d] = true;
    return GB_OK;
}

static gb_status_t fv_unlock(void *ctx, gb_driver_id_t d, const gb_key_t *vkey, uint32_t flags)
{
    (void)ctx;
    (void)flags;
    op(OP_UNLOCK, d);
    if (!fv.exists[d] || vkey->len != fv.keys[d].len ||
        memcmp(vkey->b, fv.keys[d].b, vkey->len) != 0)
        return GB_ECRYPTO; /* keyd sent the wrong key */
    return GB_OK;
}

static gb_status_t fv_lock(void *ctx, gb_driver_id_t d)
{
    (void)ctx;
    op(OP_LOCK, d);
    return fv.fail_lock ? GB_EBUSY : GB_OK;
}

static gb_status_t fv_destroy(void *ctx, gb_driver_id_t d, gb_erase_rep_t *rep)
{
    (void)ctx;
    op(OP_DESTROY, d);
    if (fv.fail_destroy)
        return GB_EBUSY;
    if (!fv.exists[d])
        return GB_ENOENT;
    fv.exists[d] = false;
    gb_key_wipe(&fv.keys[d]);
    rep->count = 1;
    rep->first_seq = ++fv.seq;
    return GB_OK;
}

static gb_status_t fv_destroy_all(void *ctx, gb_erase_rep_t *rep)
{
    (void)ctx;
    op(OP_DESTROY_ALL, 0);
    if (fv.fail_destroy_all)
        return GB_EBUSY;
    uint32_t n = 0;
    for (gb_driver_id_t d = 1; d <= GB_MAX_DRIVERS; d++)
        if (fv.exists[d]) {
            fv.exists[d] = false;
            gb_key_wipe(&fv.keys[d]);
            n++;
        }
    rep->count = n;
    rep->first_seq = fv.seq + 1;
    fv.seq += n;
    return GB_OK;
}

/* ---- fake reporter and clock ---- */

static uint32_t events[256];
static size_t nevents;
static uint64_t clock_s;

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

static uint64_t fake_now(void *ctx)
{
    (void)ctx;
    return clock_s;
}

/* ---- keystore wrapper: makes chosen slot writes fail ---- */

static ks_backend_t inner;
static struct {
    int slot;      /* -1: no failures */
    unsigned skip; /* copy writes to `slot` let through before failing */
    bool tear;     /* the failing write leaves half a slot behind, as power loss can */
} fw = {-1, 0, false};

static gb_status_t fw_read(void *ctx, uint32_t slot, uint8_t out[KS_SLOT_SIZE])
{
    (void)ctx;
    return inner.read(inner.ctx, slot, out);
}

static gb_status_t fw_write(void *ctx, uint32_t slot, const uint8_t in[KS_SLOT_SIZE])
{
    (void)ctx;
    if (fw.slot >= 0 && slot % KS_SLOTS == (uint32_t)fw.slot) { /* either copy */
        if (fw.skip == 0u) {
            if (fw.tear) {
                uint8_t half[KS_SLOT_SIZE];
                memcpy(half, in, KS_SLOT_SIZE / 2u);
                memset(half + KS_SLOT_SIZE / 2u, 0xEE, KS_SLOT_SIZE / 2u);
                (void)inner.write(inner.ctx, slot, half);
            }
            return GB_EFULL;
        }
        fw.skip--;
    }
    return inner.write(inner.ctx, slot, in);
}

/* Writes to logical slot `slot` fail after `skip` whole slot stores (each
 * store writes both copies). */
static void fail_writes(int slot, unsigned skip)
{
    fw.slot = slot;
    fw.skip = 2u * skip;
    fw.tear = false;
}

/* ---- fixture ---- */

static char path[64];
static ks_file_t ksf;
static keyd_t kd;
static keyd_env_t env;
static gb_msg_t req, rep;

static const uint8_t SHARE_A[32] = {0xA1, 0xA2, 0xA3};
static const uint8_t SHARE_B[32] = {0xB1, 0xB2, 0xB3};

static void start_keyd(void)
{
    ks_file_close(&ksf);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, ks_file_open(&ksf, path, true));
    inner = ks_file_backend(&ksf);
    env.ks = (ks_backend_t){fw_read, fw_write, NULL};
    TEST_ASSERT_EQUAL_UINT32(GB_OK, keyd_init(&kd, &env));
}

void setUp(void)
{
    memset(&fv, 0, sizeof fv);
    fail_writes(-1, 0);
    nevents = 0;
    clock_s = 1000;
    (void)snprintf(path, sizeof path, "/tmp/gb_keystore_XXXXXX");
    const int fd = mkstemp(path);
    TEST_ASSERT_TRUE(fd >= 0);
    (void)close(fd);
    ksf.fd = -1;
    memset(&env, 0, sizeof env);
    env.vault = (keyd_vault_ops_t){fv_create, fv_unlock, fv_lock, fv_destroy, fv_destroy_all, NULL};
    env.events = (keyd_report_ops_t){rec_event, NULL};
    env.now_s = fake_now;
    env.scrypt = GBC_SCRYPT_DEFAULT;
    env.vkey_len = 32;
    start_keyd();
}

void tearDown(void)
{
    keyd_shutdown(&kd);
    ks_file_close(&ksf);
    (void)unlink(path);
}

static gb_status_t enrol(const char *pin, const uint8_t share[32], gb_driver_id_t *d, char *code)
{
    (void)gbp_init(&req, GB_MT_ENROL_REQ);
    (void)snprintf(req.u.enrol_req.pin, GB_PIN_MAX, "%s", pin);
    (void)snprintf(req.u.enrol_req.fob_id, GB_FOB_MAX, "FOB-1");
    memcpy(req.u.enrol_req.phone_share, share, 32);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbp_check(&req)); /* what the resource manager passes on */
    const gb_status_t st = keyd_handle(&kd, GB_SUB_KEYD_ENROL, &req, &rep);
    if (st == GB_OK) {
        *d = rep.u.enrol_rep.driver;
        if (code != NULL)
            memcpy(code, rep.u.enrol_rep.recovery_code, GB_RECOVERY_CHARS + 1u);
    }
    return st;
}

static gb_status_t login(gb_driver_id_t d, uint32_t kind, const char *pin, const char *fob,
                         const uint8_t secret[32])
{
    (void)gbp_init(&req, GB_MT_LOGIN_REQ);
    req.u.login_req.driver = d;
    req.u.login_req.wrapper = kind;
    (void)snprintf(req.u.login_req.pin, GB_PIN_MAX, "%s", pin);
    (void)snprintf(req.u.login_req.fob_id, GB_FOB_MAX, "%s", fob);
    memcpy(req.u.login_req.secret, secret, 32);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbp_check(&req)); /* what the resource manager passes on */
    return keyd_handle(&kd, GB_SUB_KEYD_LOGIN, &req, &rep);
}

static gb_status_t login_code(gb_driver_id_t d, const char *pin, const char *code)
{
    uint8_t secret[32];
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbc_recovery_decode(code, secret));
    return login(d, GB_WRAP_RECOVERY, pin, "FOB-1", secret);
}

static gb_status_t owner_cmd(uint8_t sub, gb_driver_id_t target, const char *pin,
                             const uint8_t share[32])
{
    (void)gbp_init(&req, GB_MT_OWNER_REQ);
    req.u.owner_req.target = target;
    (void)snprintf(req.u.owner_req.owner_pin, GB_PIN_MAX, "%s", pin);
    (void)snprintf(req.u.owner_req.fob_id, GB_FOB_MAX, "FOB-1");
    memcpy(req.u.owner_req.owner_share, share, 32);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbp_check(&req)); /* what the resource manager passes on */
    return keyd_handle(&kd, sub, &req, &rep);
}

static gb_status_t replace_phone(const uint8_t share[32])
{
    (void)gbp_init(&req, GB_MT_SHARE_REQ);
    memcpy(req.u.share_req.new_phone_share, share, 32);
    return keyd_handle(&kd, GB_SUB_KEYD_REPLACE_PHONE, &req, &rep);
}

static gb_status_t simple(uint8_t sub, gb_driver_id_t d)
{
    if (sub == GB_SUB_KEYD_LOGOUT) {
        (void)gbp_init(&req, GB_MT_DRIVER_REQ);
        req.u.driver_req.driver = d;
    } else {
        (void)gbp_init(&req, GB_MT_EMPTY_REQ);
    }
    return keyd_handle(&kd, sub, &req, &rep);
}

/* Every reply keyd builds must itself be a valid, encodable message. */
static void assert_reply_valid(void)
{
    uint8_t wire[GB_WIRE_MAX];
    size_t n = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbp_encode(&rep, wire, sizeof wire, &n));
}

/* UT-M4-01: the right PIN, fob and share always open; changing any one never does */
static void test_login_inputs(void)
{
    gb_driver_id_t d = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, enrol("482913", SHARE_A, &d, NULL));
    TEST_ASSERT_EQUAL_UINT32(1, d);
    for (int i = 0; i < 2; i++) { /* same inputs, same key, twice */
        TEST_ASSERT_EQUAL_UINT32(GB_OK, login(d, GB_WRAP_PHONE, "482913", "FOB-1", SHARE_A));
        assert_reply_valid();
    }
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, login(d, GB_WRAP_PHONE, "482914", "FOB-1", SHARE_A));
    assert_reply_valid();
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, login(d, GB_WRAP_PHONE, "482913", "FOB-2", SHARE_A));
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, login(d, GB_WRAP_PHONE, "482913", "FOB-1", SHARE_B));
    TEST_ASSERT_EQUAL_UINT32(2, rep.u.login_rep.attempts_left); /* 3 failures so far */
    TEST_ASSERT_EQUAL_UINT32(GB_ENOENT, login(2, GB_WRAP_PHONE, "482913", "FOB-1", SHARE_A));
    TEST_ASSERT_EQUAL_size_t(3, count_events(EV_LOGIN_FAIL));
}

/* UT-M4-02: 5 wrong PINs lock the driver out; the next step doubles; restart keeps it */
static void test_backoff_doubles_and_persists(void)
{
    gb_driver_id_t d = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, enrol("111111", SHARE_A, &d, NULL));
    for (int i = 0; i < 4; i++)
        TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, login(d, GB_WRAP_PHONE, "000000", "FOB-1", SHARE_A));
    TEST_ASSERT_EQUAL_UINT32(GB_ELOCKOUT, login(d, GB_WRAP_PHONE, "000000", "FOB-1", SHARE_A));
    TEST_ASSERT_EQUAL_UINT32(30, rep.u.login_rep.lockout_s);
    assert_reply_valid();
    /* locked: even the right PIN is refused, and nothing is tried */
    TEST_ASSERT_EQUAL_UINT32(GB_ELOCKOUT, login(d, GB_WRAP_PHONE, "111111", "FOB-1", SHARE_A));
    /* a restart does not shorten the lockout */
    clock_s += 20;
    keyd_shutdown(&kd);
    start_keyd();
    TEST_ASSERT_EQUAL_UINT32(GB_ELOCKOUT, login(d, GB_WRAP_PHONE, "111111", "FOB-1", SHARE_A));
    TEST_ASSERT_EQUAL_UINT32(30, rep.u.login_rep.lockout_s);
    /* after it, five more wrong ones double it */
    clock_s += 31;
    for (int i = 0; i < 4; i++)
        TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, login(d, GB_WRAP_PHONE, "000000", "FOB-1", SHARE_A));
    TEST_ASSERT_EQUAL_UINT32(GB_ELOCKOUT, login(d, GB_WRAP_PHONE, "000000", "FOB-1", SHARE_A));
    TEST_ASSERT_EQUAL_UINT32(60, rep.u.login_rep.lockout_s);
    /* and the right PIN, once it ends, clears the counter */
    clock_s += 61;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, login(d, GB_WRAP_PHONE, "111111", "FOB-1", SHARE_A));
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, login(d, GB_WRAP_PHONE, "000000", "FOB-1", SHARE_A));
    TEST_ASSERT_EQUAL_UINT32(4, rep.u.login_rep.attempts_left);
}

/* UT-M4-03: if locking the old driver fails, the new driver's vault is never unlocked */
static void test_switch_lock_first(void)
{
    gb_driver_id_t owner = 0, second = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, enrol("111111", SHARE_A, &owner, NULL));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, login(owner, GB_WRAP_PHONE, "111111", "FOB-1", SHARE_A));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, enrol("222222", SHARE_B, &second, NULL));
    fv.nops = 0;
    fv.fail_lock = true;
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, login(second, GB_WRAP_PHONE, "222222", "FOB-1", SHARE_B));
    for (size_t i = 0; i < fv.nops; i++)
        TEST_ASSERT_FALSE(fv.ops[i] == OP_UNLOCK);
    /* when the lock works, the order is lock(old) then unlock(new) */
    fv.nops = 0;
    fv.fail_lock = false;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, login(second, GB_WRAP_PHONE, "222222", "FOB-1", SHARE_B));
    TEST_ASSERT_EQUAL_size_t(2, fv.nops);
    TEST_ASSERT_EQUAL_INT(OP_LOCK, fv.ops[0]);
    TEST_ASSERT_EQUAL_UINT32(owner, fv.op_driver[0]);
    TEST_ASSERT_EQUAL_INT(OP_UNLOCK, fv.ops[1]);
    TEST_ASSERT_EQUAL_UINT32(second, fv.op_driver[1]);
}

/* UT-SR30-01: both wrappers open the same vault key */
static void test_both_wrappers_open(void)
{
    gb_driver_id_t d = 0;
    char code[GB_RECOVERY_CHARS + 1u];
    TEST_ASSERT_EQUAL_UINT32(GB_OK, enrol("123456", SHARE_A, &d, code));
    TEST_ASSERT_EQUAL_size_t(GB_RECOVERY_CHARS, strlen(code));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, login(d, GB_WRAP_PHONE, "123456", "FOB-1", SHARE_A));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, login_code(d, "123456", code)); /* fake vaultd checks the key */
    /* the recovery code still needs the PIN */
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, login_code(d, "999999", code));
}

/* UT-SR30-01: after a recovery login the phone can be replaced; the old share stops working */
static void test_replace_phone(void)
{
    gb_driver_id_t d = 0;
    char code[GB_RECOVERY_CHARS + 1u];
    TEST_ASSERT_EQUAL_UINT32(GB_OK, enrol("123456", SHARE_A, &d, code));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, login_code(d, "123456", code));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, replace_phone(SHARE_B));
    TEST_ASSERT_EQUAL_size_t(1, count_events(EV_WRAPPER_REPLACED));
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, login(d, GB_WRAP_PHONE, "123456", "FOB-1", SHARE_A));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, login(d, GB_WRAP_PHONE, "123456", "FOB-1", SHARE_B));
}

/* UT-SR30-01: a wrapper cannot be added without first opening an existing one */
static void test_replace_needs_recovery_login(void)
{
    gb_driver_id_t d = 0;
    char code[GB_RECOVERY_CHARS + 1u];
    TEST_ASSERT_EQUAL_UINT32(GB_OK, enrol("123456", SHARE_A, &d, code));
    TEST_ASSERT_EQUAL_UINT32(GB_EPERM, replace_phone(SHARE_B));
    /* a phone login is not enough either */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, login(d, GB_WRAP_PHONE, "123456", "FOB-1", SHARE_A));
    TEST_ASSERT_EQUAL_UINT32(GB_EPERM, replace_phone(SHARE_B));
    /* and a recovery login allows exactly one replacement */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, login_code(d, "123456", code));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, replace_phone(SHARE_B));
    TEST_ASSERT_EQUAL_UINT32(GB_EPERM, replace_phone(SHARE_B));
    /* the new phone wrapper works, so it was written with the same vault key */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, login(d, GB_WRAP_PHONE, "123456", "FOB-1", SHARE_B));
}

/* Only the logged-in owner can enrol a second driver; the list reflects it. */
static void test_enrol_rules_and_list(void)
{
    gb_driver_id_t owner = 0, second = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, enrol("111111", SHARE_A, &owner, NULL));
    TEST_ASSERT_EQUAL_UINT32(1, rep.u.enrol_rep.is_owner);
    assert_reply_valid();
    TEST_ASSERT_EQUAL_UINT32(GB_EPERM, enrol("222222", SHARE_B, &second, NULL));
    assert_reply_valid();
    TEST_ASSERT_EQUAL_UINT32(GB_OK, login(owner, GB_WRAP_PHONE, "111111", "FOB-1", SHARE_A));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, enrol("222222", SHARE_B, &second, NULL));
    TEST_ASSERT_EQUAL_UINT32(0, rep.u.enrol_rep.is_owner);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, simple(GB_SUB_KEYD_LIST, 0));
    TEST_ASSERT_EQUAL_UINT32(2, rep.u.drivers_rep.count);
    TEST_ASSERT_EQUAL_UINT32(owner, rep.u.drivers_rep.owner);
    assert_reply_valid();
}

/* SR-15: ignition-off and logout lock the vault and end the session */
static void test_ignition_off_and_logout(void)
{
    gb_driver_id_t d = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, enrol("111111", SHARE_A, &d, NULL));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, login(d, GB_WRAP_PHONE, "111111", "FOB-1", SHARE_A));
    fv.nops = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, simple(GB_SUB_KEYD_IGNITION_OFF, 0));
    TEST_ASSERT_EQUAL_INT(OP_LOCK, fv.ops[0]);
    TEST_ASSERT_EQUAL_size_t(1, count_events(EV_IGNITION_OFF));
    TEST_ASSERT_EQUAL_UINT32(GB_ENOENT, simple(GB_SUB_KEYD_LOGOUT, d)); /* nobody active now */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, login(d, GB_WRAP_PHONE, "111111", "FOB-1", SHARE_A));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, simple(GB_SUB_KEYD_LOGOUT, d));
    /* a failed lock is reported back, not hidden */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, login(d, GB_WRAP_PHONE, "111111", "FOB-1", SHARE_A));
    fv.fail_lock = true;
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, simple(GB_SUB_KEYD_IGNITION_OFF, 0));
}

/* The owner removes a driver: vault destroyed, both wrappers overwritten. */
static void test_remove_driver(void)
{
    gb_driver_id_t owner = 0, second = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, enrol("111111", SHARE_A, &owner, NULL));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, login(owner, GB_WRAP_PHONE, "111111", "FOB-1", SHARE_A));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, enrol("222222", SHARE_B, &second, NULL));
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO,
                             owner_cmd(GB_SUB_KEYD_REMOVE_DRIVER, second, "000000", SHARE_A));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL,
                             owner_cmd(GB_SUB_KEYD_REMOVE_DRIVER, owner, "111111", SHARE_A));
    TEST_ASSERT_EQUAL_UINT32(GB_OK,
                             owner_cmd(GB_SUB_KEYD_REMOVE_DRIVER, second, "111111", SHARE_A));
    TEST_ASSERT_EQUAL_UINT32(1, rep.u.erase_rep.count);
    assert_reply_valid();
    TEST_ASSERT_FALSE(fv.exists[second]);
    ks_driver_t s;
    TEST_ASSERT_EQUAL_UINT32(GB_ENOENT, ks_load_driver(&env.ks, second, &s)); /* all zeros */
    TEST_ASSERT_EQUAL_UINT32(GB_ENOENT, login(second, GB_WRAP_PHONE, "222222", "FOB-1", SHARE_B));
}

/* Restart keyd on the same keystore file; returns keyd_init's status. */
static gb_status_t restart(void)
{
    keyd_shutdown(&kd);
    ks_file_close(&ksf);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, ks_file_open(&ksf, path, false));
    inner = ks_file_backend(&ksf);
    return keyd_init(&kd, &env);
}

static void assert_all_slots_empty(void)
{
    for (gb_driver_id_t d = 1; d <= GB_MAX_DRIVERS; d++) {
        ks_driver_t s;
        TEST_ASSERT_EQUAL_UINT32(GB_ENOENT, ks_load_driver(&env.ks, d, &s));
    }
}

/* Every command but HANDOVER, with plausible credentials, must give `want`. */
static void assert_all_refused(gb_status_t want)
{
    gb_driver_id_t d = 0;
    TEST_ASSERT_EQUAL_UINT32(want, login(1, GB_WRAP_PHONE, "111111", "FOB-1", SHARE_A));
    TEST_ASSERT_EQUAL_UINT32(want, enrol("111111", SHARE_A, &d, NULL));
    TEST_ASSERT_EQUAL_UINT32(want, replace_phone(SHARE_B));
    TEST_ASSERT_EQUAL_UINT32(want, owner_cmd(GB_SUB_KEYD_REMOVE_DRIVER, 2, "111111", SHARE_A));
    TEST_ASSERT_EQUAL_UINT32(want, simple(GB_SUB_KEYD_LIST, 0));
    assert_reply_valid();
    TEST_ASSERT_EQUAL_UINT32(want, simple(GB_SUB_KEYD_IGNITION_OFF, 0));
}

/* Handover (SR-33 steps 1-4): every vault destroyed, every slot and the device
 * secret zeroed, then everything refused, also after a restart. */
static void test_handover(void)
{
    gb_driver_id_t owner = 0, second = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, enrol("111111", SHARE_A, &owner, NULL));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, login(owner, GB_WRAP_PHONE, "111111", "FOB-1", SHARE_A));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, enrol("222222", SHARE_B, &second, NULL));
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, owner_cmd(GB_SUB_KEYD_HANDOVER, 0, "222222", SHARE_B));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, owner_cmd(GB_SUB_KEYD_HANDOVER, 0, "111111", SHARE_A));
    TEST_ASSERT_EQUAL_UINT32(2, rep.u.erase_rep.count);
    assert_reply_valid();
    TEST_ASSERT_FALSE(fv.exists[owner] || fv.exists[second]);
    assert_all_slots_empty();
    ks_header_t h;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, ks_load_header(&env.ks, &h));
    TEST_ASSERT_EQUAL_UINT32(KS_ERASE_PENDING, h.state);
    TEST_ASSERT_EQUAL_UINT32(0, h.owner);
    const uint8_t zero[GBC_SECRET_LEN] = {0};
    TEST_ASSERT_EQUAL_MEMORY(zero, h.device_secret, GBC_SECRET_LEN); /* old secret gone */
    assert_all_refused(GB_EBUSY);
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, owner_cmd(GB_SUB_KEYD_HANDOVER, 0, "111111", SHARE_A));
    /* still refused after a restart, until the boot-time erase step runs */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, restart());
    assert_all_refused(GB_EBUSY);
}

/* Handover cut off in step 3 (vaultd down): refuse everything at once; a
 * retry, or the next start, finishes it. */
static void test_handover_failure_refuses_until_finished(void)
{
    gb_driver_id_t owner = 0, second = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, enrol("111111", SHARE_A, &owner, NULL));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, login(owner, GB_WRAP_PHONE, "111111", "FOB-1", SHARE_A));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, enrol("222222", SHARE_B, &second, NULL));
    fv.fail_destroy_all = true;
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, owner_cmd(GB_SUB_KEYD_HANDOVER, 0, "111111", SHARE_A));
    assert_reply_valid();
    ks_header_t h;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, ks_load_header(&env.ks, &h));
    TEST_ASSERT_EQUAL_UINT32(KS_HANDOVER_STARTED, h.state);
    assert_all_refused(GB_EBUSY);
    /* restart while vaultd is still down: keyd stays closed */
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, restart());
    assert_all_refused(GB_EBUSY);
    /* vaultd back: the retry is a well-formed request, but its credentials
     * are not checked (the owner slot may be gone): a wrong PIN and share */
    fv.fail_destroy_all = false;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, owner_cmd(GB_SUB_KEYD_HANDOVER, 0, "000000", SHARE_B));
    assert_reply_valid();
    assert_all_slots_empty();
    TEST_ASSERT_FALSE(fv.exists[owner] || fv.exists[second]);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, ks_load_header(&env.ks, &h));
    TEST_ASSERT_EQUAL_UINT32(KS_ERASE_PENDING, h.state);
}

/* Handover cut off part-way through the slot erase: finished at restart. */
static void test_handover_resumes_after_restart(void)
{
    gb_driver_id_t owner = 0, second = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, enrol("111111", SHARE_A, &owner, NULL));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, login(owner, GB_WRAP_PHONE, "111111", "FOB-1", SHARE_A));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, enrol("222222", SHARE_B, &second, NULL));
    fail_writes((int)second, 0); /* the erase of the second slot fails */
    TEST_ASSERT_EQUAL_UINT32(GB_EFULL, owner_cmd(GB_SUB_KEYD_HANDOVER, 0, "111111", SHARE_A));
    assert_reply_valid();
    assert_all_refused(GB_EBUSY);
    fail_writes(-1, 0);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, restart());
    ks_header_t h;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, ks_load_header(&env.ks, &h));
    TEST_ASSERT_EQUAL_UINT32(KS_ERASE_PENDING, h.state);
    assert_all_slots_empty();
    assert_all_refused(GB_EBUSY);
}

/* The last handover write (the header) fails: the owner is already cleared in
 * memory, but no unauthenticated enrolment may slip through. */
static void test_handover_header_write_fails(void)
{
    gb_driver_id_t owner = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, enrol("111111", SHARE_A, &owner, NULL));
    fail_writes(0, 1); /* HANDOVER_STARTED is written, ERASE_PENDING is not */
    TEST_ASSERT_EQUAL_UINT32(GB_EFULL, owner_cmd(GB_SUB_KEYD_HANDOVER, 0, "111111", SHARE_A));
    assert_all_refused(GB_EBUSY);
    fail_writes(-1, 0);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, restart());
    ks_header_t h;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, ks_load_header(&env.ks, &h));
    TEST_ASSERT_EQUAL_UINT32(KS_ERASE_PENDING, h.state);
}

/* The same failure, retried without a restart: keyd still holds
 * HANDOVER_STARTED (what the disk says), so the retry finishes the erase */
static void test_handover_header_write_fails_live_retry(void)
{
    gb_driver_id_t owner = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, enrol("111111", SHARE_A, &owner, NULL));
    fail_writes(0, 1);
    TEST_ASSERT_EQUAL_UINT32(GB_EFULL, owner_cmd(GB_SUB_KEYD_HANDOVER, 0, "111111", SHARE_A));
    TEST_ASSERT_EQUAL_UINT32(KS_HANDOVER_STARTED, kd.hdr.state);
    fail_writes(-1, 0);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, owner_cmd(GB_SUB_KEYD_HANDOVER, 0, "000000", SHARE_B));
    ks_header_t h;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, ks_load_header(&env.ks, &h));
    TEST_ASSERT_EQUAL_UINT32(KS_ERASE_PENDING, h.state);
    TEST_ASSERT_EQUAL_UINT32(KS_ERASE_PENDING, kd.hdr.state);
    assert_all_refused(GB_EBUSY);
}

/* A failing keystore gives no free guesses: the count is written before the test. */
/* UT-M4-02: while the failure count cannot be written, no guess is tested at all */
static void test_write_failure_gives_no_guess(void)
{
    gb_driver_id_t d = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, enrol("111111", SHARE_A, &d, NULL));
    fail_writes((int)d, 0);
    fv.nops = 0;
    for (int i = 0; i < 12; i++)
        TEST_ASSERT_EQUAL_UINT32(GB_EFULL, login(d, GB_WRAP_PHONE, "000000", "FOB-1", SHARE_A));
    TEST_ASSERT_EQUAL_UINT32(GB_EFULL, login(d, GB_WRAP_PHONE, "111111", "FOB-1", SHARE_A));
    TEST_ASSERT_EQUAL_size_t(0, fv.nops); /* nothing unlocked */
    TEST_ASSERT_EQUAL_size_t(0, count_events(EV_LOGIN_FAIL));
    /* the reset after a right guess cannot be written either: fail closed */
    fail_writes((int)d, 1);
    TEST_ASSERT_EQUAL_UINT32(GB_EFULL, login(d, GB_WRAP_PHONE, "111111", "FOB-1", SHARE_A));
    TEST_ASSERT_EQUAL_size_t(0, fv.nops);
    fail_writes(-1, 0);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, login(d, GB_WRAP_PHONE, "111111", "FOB-1", SHARE_A));
    /* the attempt counted before the failed reset is cleared by this login */
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, login(d, GB_WRAP_PHONE, "000000", "FOB-1", SHARE_A));
    TEST_ASSERT_EQUAL_UINT32(4, rep.u.login_rep.attempts_left);
}

/* Phone wrapper, recovery code and owner commands all count against the driver. */
/* UT-M4-02: one failure counter per driver, whatever path the guess comes in on */
static void test_lockout_shared_across_paths(void)
{
    gb_driver_id_t d = 0;
    char code[GB_RECOVERY_CHARS + 1u];
    TEST_ASSERT_EQUAL_UINT32(GB_OK, enrol("111111", SHARE_A, &d, code));
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, login(d, GB_WRAP_PHONE, "000000", "FOB-1", SHARE_A));
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, login(d, GB_WRAP_PHONE, "000000", "FOB-1", SHARE_A));
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, login_code(d, "000000", code));
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, login_code(d, "000000", code));
    TEST_ASSERT_EQUAL_UINT32(GB_ELOCKOUT, owner_cmd(GB_SUB_KEYD_HANDOVER, 0, "000000", SHARE_A));
    TEST_ASSERT_EQUAL_UINT32(GB_ELOCKOUT, login_code(d, "111111", code));
    TEST_ASSERT_EQUAL_UINT32(GB_ELOCKOUT, owner_cmd(GB_SUB_KEYD_HANDOVER, 0, "111111", SHARE_A));
    ks_header_t h;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, ks_load_header(&env.ks, &h));
    TEST_ASSERT_EQUAL_UINT32(KS_NORMAL, h.state); /* the locked-out handover did nothing */
}

/* UT-M4-02: the back-off stops doubling at 24 hours. */
static void test_lockout_cap(void)
{
    gb_driver_id_t d = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, enrol("111111", SHARE_A, &d, NULL));
    ks_driver_t s;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, ks_load_driver(&env.ks, d, &s));
    s.fail_count = KEYD_FAILS_PER_STEP * 40u - 1u; /* the next failure is step 40 */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, ks_store_driver(&env.ks, d, &s));
    ks_driver_wipe(&s);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, restart()); /* 199 failures: step 39 lockout on start */
    TEST_ASSERT_EQUAL_UINT32(GB_ELOCKOUT, login(d, GB_WRAP_PHONE, "111111", "FOB-1", SHARE_A));
    TEST_ASSERT_EQUAL_UINT32(KEYD_LOCKOUT_MAX_S, rep.u.login_rep.lockout_s);
    clock_s += KEYD_LOCKOUT_MAX_S + 1u;
    TEST_ASSERT_EQUAL_UINT32(GB_ELOCKOUT, login(d, GB_WRAP_PHONE, "000000", "FOB-1", SHARE_A));
    TEST_ASSERT_EQUAL_UINT32(KEYD_LOCKOUT_MAX_S, rep.u.login_rep.lockout_s);
    assert_reply_valid();
}

/* A first enrolment whose header write fails is undone completely, so the
 * next enrolment is again the owner and no orphan vault is left. */
static void test_first_enrol_rolls_back(void)
{
    gb_driver_id_t d = 0;
    fail_writes(0, 0);
    TEST_ASSERT_EQUAL_UINT32(GB_EFULL, enrol("111111", SHARE_A, &d, NULL));
    assert_reply_valid();
    TEST_ASSERT_EACH_EQUAL_CHAR(0, rep.u.enrol_rep.recovery_code, GB_RECOVERY_CHARS + 1u);
    TEST_ASSERT_FALSE(fv.exists[1]);
    assert_all_slots_empty();
    TEST_ASSERT_EQUAL_UINT32(GB_OK, simple(GB_SUB_KEYD_LIST, 0));
    TEST_ASSERT_EQUAL_UINT32(0, rep.u.drivers_rep.count);
    fail_writes(-1, 0);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, enrol("222222", SHARE_B, &d, NULL));
    TEST_ASSERT_EQUAL_UINT32(1, d);
    TEST_ASSERT_EQUAL_UINT32(1, rep.u.enrol_rep.is_owner);
}

/* The rollback itself cut short (vaultd gone when the vault is destroyed):
 * the vault left behind has an empty keystore slot, so no wrapper can ever
 * open it. The next enrolment destroys it and makes the slot fresh. */
static void test_orphan_vault_cleared_on_enrol(void)
{
    gb_driver_id_t d = 0;
    fail_writes(0, 0);
    fv.fail_destroy = true;
    TEST_ASSERT_EQUAL_UINT32(GB_EFULL, enrol("111111", SHARE_A, &d, NULL));
    TEST_ASSERT_TRUE(fv.exists[1]); /* the orphan */
    assert_all_slots_empty();
    fail_writes(-1, 0);
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, enrol("222222", SHARE_B, &d, NULL)); /* still down */
    assert_all_slots_empty();
    fv.fail_destroy = false;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, enrol("222222", SHARE_B, &d, NULL));
    TEST_ASSERT_EQUAL_UINT32(1, d);
    TEST_ASSERT_EQUAL_UINT32(1, rep.u.enrol_rep.is_owner);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, login(d, GB_WRAP_PHONE, "222222", "FOB-1", SHARE_B));
}

/* A first enrolment cut off between its slot write and its header write (a
 * crash) is undone at the next start; it never becomes a driver nobody owns. */
static void test_interrupted_first_enrol_undone_at_start(void)
{
    gb_driver_id_t d = 0, other = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, enrol("111111", SHARE_A, &d, NULL));
    ks_header_t h;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, ks_load_header(&env.ks, &h));
    h.owner = 0; /* as if the header write never happened */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, ks_store_header(&env.ks, &h));
    ks_header_wipe(&h);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, restart());
    TEST_ASSERT_FALSE(fv.exists[d]);
    assert_all_slots_empty();
    TEST_ASSERT_EQUAL_UINT32(GB_OK, simple(GB_SUB_KEYD_LIST, 0));
    assert_reply_valid();
    /* two drivers and no owner cannot come from a crash: fail closed */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, enrol("111111", SHARE_A, &d, NULL));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, login(d, GB_WRAP_PHONE, "111111", "FOB-1", SHARE_A));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, enrol("222222", SHARE_B, &other, NULL));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, ks_load_header(&env.ks, &h));
    h.owner = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, ks_store_header(&env.ks, &h));
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, restart());
    assert_all_refused(GB_ECRYPTO);
    /* and an owner record naming an empty slot is damage too */
    h.owner = 7;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, ks_store_header(&env.ks, &h));
    ks_header_wipe(&h);
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, restart());
    assert_all_refused(GB_ECRYPTO);
}

/* Flip one bit of both copies of a logical slot. */
static void flip_both(uint32_t logical, size_t at)
{
    for (uint32_t c = 0; c < 2u; c++) {
        uint8_t slot[KS_SLOT_SIZE];
        TEST_ASSERT_EQUAL_UINT32(GB_OK, inner.read(inner.ctx, logical + c * KS_SLOTS, slot));
        slot[at] ^= 1u;
        TEST_ASSERT_EQUAL_UINT32(GB_OK, inner.write(inner.ctx, logical + c * KS_SLOTS, slot));
    }
}

static void assert_copies_equal(uint32_t logical)
{
    uint8_t a[KS_SLOT_SIZE], b[KS_SLOT_SIZE];
    TEST_ASSERT_EQUAL_UINT32(GB_OK, inner.read(inner.ctx, logical, a));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, inner.read(inner.ctx, logical + KS_SLOTS, b));
    TEST_ASSERT_EQUAL_MEMORY(a, b, sizeof a);
}

/* A slot write cut off by power loss cannot brick keyd: one damaged copy
 * (header or owner) is survived and repaired by the next store; a store cut
 * off after its first copy leaves the new version; a finished store leaves
 * both copies equal, so no older wrapper stays on the medium; a copy moved
 * in from another slot is not taken. */
static void test_torn_slot_write_survived(void)
{
    gb_driver_id_t d = 0, other = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, enrol("111111", SHARE_A, &d, NULL));
    assert_copies_equal(0);
    assert_copies_equal(d);
    /* the header is written rarely: one damaged copy (B) stays until the
     * next header store, and the other carries it meanwhile */
    for (uint32_t c = 0; c < 2u; c++) { /* either copy of the owner slot */
        const uint32_t phys[] = {d + c * KS_SLOTS, KS_SLOTS};
        for (size_t i = 0; i < 2; i++) {
            uint8_t slot[KS_SLOT_SIZE];
            TEST_ASSERT_EQUAL_UINT32(GB_OK, inner.read(inner.ctx, phys[i], slot));
            memset(slot + 100, 0x5A, 200); /* a torn write */
            TEST_ASSERT_EQUAL_UINT32(GB_OK, inner.write(inner.ctx, phys[i], slot));
        }
        TEST_ASSERT_EQUAL_UINT32(GB_OK, restart());
        TEST_ASSERT_EQUAL_UINT32(GB_OK, login(d, GB_WRAP_PHONE, "111111", "FOB-1", SHARE_A));
        assert_copies_equal(d); /* the login's counter store repaired the owner slot */
        TEST_ASSERT_EQUAL_UINT32(GB_OK, simple(GB_SUB_KEYD_LOGOUT, d));
    }
    /* a store cut off after its first copy: the new version is the one read */
    ks_driver_t s;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, ks_load_driver(&env.ks, d, &s));
    const uint32_t before = s.fail_count;
    fw.slot = (int)d;
    fw.skip = 1u; /* the first copy is written, the second fails */
    TEST_ASSERT_EQUAL_UINT32(GB_EFULL, login(d, GB_WRAP_PHONE, "000000", "FOB-1", SHARE_A));
    fail_writes(-1, 0);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, ks_load_driver(&env.ks, d, &s));
    TEST_ASSERT_EQUAL_UINT32(before + 1u, s.fail_count); /* the attempt stays counted */
    /* the copies now differ; the next store tears its first copy: that must
     * be the older one, or the count would roll back (free guesses) */
    fw.slot = (int)d;
    fw.skip = 0u;
    fw.tear = true;
    TEST_ASSERT_EQUAL_UINT32(GB_EFULL, login(d, GB_WRAP_PHONE, "000000", "FOB-1", SHARE_A));
    fail_writes(-1, 0);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, ks_load_driver(&env.ks, d, &s));
    TEST_ASSERT_EQUAL_UINT32(before + 1u, s.fail_count);
    ks_driver_wipe(&s);
    /* a valid copy of another slot moved in is not taken for this one */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, login(d, GB_WRAP_PHONE, "111111", "FOB-1", SHARE_A));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, enrol("222222", SHARE_B, &other, NULL));
    uint8_t moved[KS_SLOT_SIZE];
    TEST_ASSERT_EQUAL_UINT32(GB_OK, inner.read(inner.ctx, d, moved));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, inner.write(inner.ctx, other + KS_SLOTS, moved));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, ks_load_driver(&env.ks, other, &s));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, login(other, GB_WRAP_PHONE, "222222", "FOB-1", SHARE_B));
    ks_driver_wipe(&s);
    /* erasing clears both copies */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, ks_erase_slot(&env.ks, other));
    uint8_t z[KS_SLOT_SIZE];
    for (uint32_t c = 0; c < 2u; c++) {
        TEST_ASSERT_EQUAL_UINT32(GB_OK, inner.read(inner.ctx, other + c * KS_SLOTS, z));
        TEST_ASSERT_EACH_EQUAL_UINT8(0, z, sizeof z);
    }
}

/* A corrupt keystore header makes keyd refuse everything (fail closed). */
static void test_corrupt_keystore_fails_closed(void)
{
    gb_driver_id_t d = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, enrol("111111", SHARE_A, &d, NULL));
    flip_both(0, 30); /* one bit of the device secret, in both copies */
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, restart());
    fv.nops = 0;
    assert_all_refused(GB_ECRYPTO);
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, owner_cmd(GB_SUB_KEYD_HANDOVER, 0, "111111", SHARE_A));
    TEST_ASSERT_EQUAL_size_t(0, fv.nops); /* vaultd never asked for anything */
}

/* An all-zero header beside enrolled drivers is not a first boot: keyd must
 * not mint a new device secret and hand ownership to the next enrolment. */
static void test_zero_header_with_drivers_fails_closed(void)
{
    gb_driver_id_t d = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, enrol("111111", SHARE_A, &d, NULL));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, ks_erase_slot(&env.ks, 0)); /* both copies zero */
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, restart());
    assert_all_refused(GB_ECRYPTO);
    TEST_ASSERT_TRUE(fv.exists[d]); /* nothing destroyed either */
}

/* A corrupt driver slot: left out of the list, and the owner can remove it.
 * Removal erases the wrappers before the vault, and can be retried. */
static void test_remove_corrupt_slot_and_retry(void)
{
    gb_driver_id_t owner = 0, second = 0, third = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, enrol("111111", SHARE_A, &owner, NULL));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, login(owner, GB_WRAP_PHONE, "111111", "FOB-1", SHARE_A));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, enrol("222222", SHARE_B, &second, NULL));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, enrol("333333", SHARE_B, &third, NULL));
    flip_both(second, 40);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, simple(GB_SUB_KEYD_LIST, 0));
    TEST_ASSERT_EQUAL_UINT32(2, rep.u.drivers_rep.count);
    assert_reply_valid();
    TEST_ASSERT_EQUAL_UINT32(GB_OK,
                             owner_cmd(GB_SUB_KEYD_REMOVE_DRIVER, second, "111111", SHARE_A));
    TEST_ASSERT_FALSE(fv.exists[second]);
    ks_driver_t s;
    TEST_ASSERT_EQUAL_UINT32(GB_ENOENT, ks_load_driver(&env.ks, second, &s)); /* erased */
    /* vaultd fails the destroy: the wrappers are already gone, a retry finishes */
    fv.fail_destroy = true;
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY,
                             owner_cmd(GB_SUB_KEYD_REMOVE_DRIVER, third, "111111", SHARE_A));
    TEST_ASSERT_EQUAL_UINT32(GB_ENOENT, ks_load_driver(&env.ks, third, &s));
    TEST_ASSERT_TRUE(fv.exists[third]);
    fv.fail_destroy = false;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, owner_cmd(GB_SUB_KEYD_REMOVE_DRIVER, third, "111111", SHARE_A));
    TEST_ASSERT_FALSE(fv.exists[third]);
    TEST_ASSERT_EQUAL_UINT32(GB_ENOENT,
                             owner_cmd(GB_SUB_KEYD_REMOVE_DRIVER, third, "111111", SHARE_A));
    /* a corrupt owner slot: no honest list exists, so refuse with an empty one */
    flip_both(owner, 40);
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, simple(GB_SUB_KEYD_LIST, 0));
    TEST_ASSERT_EQUAL_UINT32(0, rep.u.drivers_rep.count);
    assert_reply_valid();
}

/* The keystore file is opened only if it is a regular file with one link,
 * owned by us, with no group or other access, and not through a symlink;
 * a slot that would load as corrupt is never written. */
static void test_keystore_file_rules(void)
{
    ks_file_t f;
    char other[sizeof path + 8];
    (void)snprintf(other, sizeof other, "%s.alt", path);
    TEST_ASSERT_EQUAL_INT(0, symlink(path, other));
    TEST_ASSERT_EQUAL_UINT32(GB_EPERM, ks_file_open(&f, other, false));
    TEST_ASSERT_EQUAL_UINT32(GB_EPERM, ks_file_open(&f, other, true));
    TEST_ASSERT_EQUAL_INT(0, unlink(other));
    TEST_ASSERT_EQUAL_INT(0, link(path, other));
    TEST_ASSERT_EQUAL_UINT32(GB_EPERM, ks_file_open(&f, path, false));
    TEST_ASSERT_EQUAL_INT(0, unlink(other));
    TEST_ASSERT_EQUAL_INT(0, chmod(path, 0640));
    TEST_ASSERT_EQUAL_UINT32(GB_EPERM, ks_file_open(&f, path, false));
    TEST_ASSERT_EQUAL_INT(0, chmod(path, 0602));
    TEST_ASSERT_EQUAL_UINT32(GB_EPERM, ks_file_open(&f, path, false));
    TEST_ASSERT_EQUAL_INT(0, chmod(path, 0600));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, ks_file_open(&f, path, false));
    ks_file_close(&f);
    TEST_ASSERT_EQUAL_UINT32(GB_EPERM, ks_file_open(&f, "/tmp", false)); /* a directory */
    TEST_ASSERT_EQUAL_INT(-1, f.fd);
    /* a block device (the raw partition) gets the same owner and mode rule.
     * This part needs privilege to make the node and a device that opens
     * (loop 0): where either is missing it is not run. It is host only:
     * QNX's mknod() makes only directories and FIFOs, and its makedev()
     * takes three arguments, so on QNX the block-device case is not
     * covered here */
#ifndef __QNX__
    char blk[sizeof path + 8];
    (void)snprintf(blk, sizeof blk, "%s.blk", path);
    if (mknod(blk, S_IFBLK | 0600, makedev(7, 0)) == 0) {
        const bool opens = ks_file_open(&f, blk, false) == GB_OK;
        ks_file_close(&f);
        if (opens) {
            TEST_ASSERT_EQUAL_INT(0, chmod(blk, 0660));
            TEST_ASSERT_EQUAL_UINT32(GB_EPERM, ks_file_open(&f, blk, false));
            TEST_ASSERT_EQUAL_INT(0, chmod(blk, 0604));
            TEST_ASSERT_EQUAL_UINT32(GB_EPERM, ks_file_open(&f, blk, false));
        }
        TEST_ASSERT_EQUAL_INT(0, unlink(blk));
    }
#endif

    gb_driver_id_t d = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, enrol("111111", SHARE_A, &d, NULL));
    ks_driver_t s;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, ks_load_driver(&env.ks, d, &s));
    const ks_driver_t good = s;
    s.enrolled = 2;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, ks_store_driver(&env.ks, d, &s));
    s = good;
    s.vkey_len = 48;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, ks_store_driver(&env.ks, d, &s));
    s = good;
    s.vkey_len = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, ks_store_driver(&env.ks, d, &s));
    s = good;
    s.phone_len = 5;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, ks_store_driver(&env.ks, d, &s));
    s = good;
    s.vkey_len = GB_MAX_VKEY; /* wrappers still hold a 32-byte key */
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, ks_store_driver(&env.ks, d, &s));
    s = good;
    s.recovery_len = 0; /* a wrapper may be absent */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, ks_store_driver(&env.ks, d, &s));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, ks_store_driver(&env.ks, d, &good));
    ks_driver_wipe(&s);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, login(d, GB_WRAP_PHONE, "111111", "FOB-1", SHARE_A));
}

/* Called directly, without the resource manager's checks: a request that
 * fails the shape check is refused (and wiped) before keyd uses it */
static void test_handle_rechecks_shape(void)
{
    (void)gbp_init(&req, GB_MT_LOGIN_REQ);
    req.u.login_req.driver = GB_MAX_DRIVERS + 1u;
    req.u.login_req.wrapper = GB_WRAP_PHONE;
    (void)snprintf(req.u.login_req.pin, GB_PIN_MAX, "111111");
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, keyd_handle(&kd, GB_SUB_KEYD_LOGIN, &req, &rep));
    const gb_msg_t zero = {0};
    TEST_ASSERT_EQUAL_MEMORY(&zero, &req, sizeof req);
    (void)gbp_init(&req, GB_MT_ENROL_REQ);
    (void)snprintf(req.u.enrol_req.pin, GB_PIN_MAX, "1234"); /* too short */
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, keyd_handle(&kd, GB_SUB_KEYD_ENROL, &req, &rep));
    TEST_ASSERT_EQUAL_UINT32(0, nevents); /* nothing reached the logic */
}

/* keyd wipes the request (PIN, fob, share) before returning. */
static void test_request_wiped(void)
{
    gb_driver_id_t d = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, enrol("111111", SHARE_A, &d, NULL));
    TEST_ASSERT_EACH_EQUAL_UINT8(0, (const uint8_t *)&req, sizeof req);
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, login(d, GB_WRAP_PHONE, "000000", "FOB-1", SHARE_A));
    TEST_ASSERT_EACH_EQUAL_UINT8(0, (const uint8_t *)&req, sizeof req);
    (void)gbp_init(&req, GB_MT_EMPTY_REQ);
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, keyd_handle(&kd, GB_SUB_KEYD_LOGIN, &req, &rep));
    TEST_ASSERT_EACH_EQUAL_UINT8(0, (const uint8_t *)&req, sizeof req);
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_login_inputs);
    RUN_TEST(test_backoff_doubles_and_persists);
    RUN_TEST(test_write_failure_gives_no_guess);
    RUN_TEST(test_lockout_shared_across_paths);
    RUN_TEST(test_lockout_cap);
    RUN_TEST(test_switch_lock_first);
    RUN_TEST(test_both_wrappers_open);
    RUN_TEST(test_replace_phone);
    RUN_TEST(test_replace_needs_recovery_login);
    RUN_TEST(test_enrol_rules_and_list);
    RUN_TEST(test_first_enrol_rolls_back);
    RUN_TEST(test_orphan_vault_cleared_on_enrol);
    RUN_TEST(test_interrupted_first_enrol_undone_at_start);
    RUN_TEST(test_ignition_off_and_logout);
    RUN_TEST(test_remove_driver);
    RUN_TEST(test_remove_corrupt_slot_and_retry);
    RUN_TEST(test_handover);
    RUN_TEST(test_handover_failure_refuses_until_finished);
    RUN_TEST(test_handover_resumes_after_restart);
    RUN_TEST(test_handover_header_write_fails);
    RUN_TEST(test_handover_header_write_fails_live_retry);
    RUN_TEST(test_torn_slot_write_survived);
    RUN_TEST(test_corrupt_keystore_fails_closed);
    RUN_TEST(test_zero_header_with_drivers_fails_closed);
    RUN_TEST(test_keystore_file_rules);
    RUN_TEST(test_handle_rechecks_shape);
    RUN_TEST(test_request_wiped);
    return UNITY_END();
}
