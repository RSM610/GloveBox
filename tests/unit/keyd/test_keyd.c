/*
 * test_keyd.c - keyd core tests with a real keystore file and a fake vaultd.
 * Tab 7: UT-M4-01 (same inputs, same key; any change, no key), UT-M4-02
 * (5 wrong PINs lock out; back-off doubles), UT-M4-03 (switch: lock-old
 * fails, unlock-new never sent), UT-M4-04 (restarts and failed writes: no
 * vault left open, memory always as the disk says, no lost driver, no
 * session past a LOCKDOWN, wrappers keep their scrypt cost, I/O and memory
 * errors said as they are). Tab 10: UT-SR30-01 (wrappers).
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

#include "../ossl_fail.h"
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
    gb_driver_id_t fail_lock_of; /* this driver's lock alone fails */
    bool create_busy;            /* vaultd busy: create answers GB_EBUSY, nothing made */
    bool unlock_lost;            /* the vault opens, but keyd hears GB_EBUSY */
    bool fail_destroy;
    bool fail_destroy_all;
    uint64_t seq;
    gb_driver_id_t open; /* the vault vaultd has open */
    bool lockdown;       /* as vaultd: only a GB_F_REAUTH unlock clears it */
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
    if (fv.create_busy)
        return GB_EBUSY;
    if (fv.exists[d])
        return GB_EBUSY; /* as vaultd: a vault already exists */
    fv.keys[d] = *vkey;
    fv.exists[d] = true;
    return GB_OK;
}

static gb_status_t fv_unlock(void *ctx, gb_driver_id_t d, const gb_key_t *vkey, uint32_t flags)
{
    (void)ctx;
    op(OP_UNLOCK, d);
    if (!fv.exists[d])
        return GB_ENOENT;
    if (fv.lockdown && (flags & GB_F_REAUTH) == 0u)
        return GB_ELOCKED;
    if (fv.open != 0u && fv.open != d)
        return GB_EBUSY; /* keyd must lock the old one first */
    if (vkey->len != fv.keys[d].len || memcmp(vkey->b, fv.keys[d].b, vkey->len) != 0)
        return GB_ECRYPTO; /* keyd sent the wrong key */
    fv.lockdown = false;
    fv.open = d;
    return fv.unlock_lost ? GB_EBUSY : GB_OK;
}

static gb_status_t fv_lock(void *ctx, gb_driver_id_t d)
{
    (void)ctx;
    op(OP_LOCK, d);
    if (fv.fail_lock || (fv.fail_lock_of != 0u && fv.fail_lock_of == d))
        return GB_EBUSY;
    if (!fv.exists[d])
        return GB_ENOENT;
    if (fv.open == d)
        fv.open = 0;
    return GB_OK;
}

static gb_status_t fv_destroy(void *ctx, gb_driver_id_t d, gb_erase_rep_t *out)
{
    (void)ctx;
    op(OP_DESTROY, d);
    if (fv.fail_destroy)
        return GB_EBUSY;
    if (!fv.exists[d])
        return GB_ENOENT;
    if (fv.open == d)
        fv.open = 0;
    fv.exists[d] = false;
    gb_key_wipe(&fv.keys[d]);
    out->count = 1;
    out->first_seq = ++fv.seq;
    return GB_OK;
}

static gb_status_t fv_destroy_all(void *ctx, gb_erase_rep_t *out)
{
    (void)ctx;
    op(OP_DESTROY_ALL, 0);
    if (fv.fail_destroy_all)
        return GB_EBUSY;
    uint32_t n = 0;
    fv.open = 0;
    for (gb_driver_id_t d = 1; d <= GB_MAX_DRIVERS; d++)
        if (fv.exists[d]) {
            fv.exists[d] = false;
            gb_key_wipe(&fv.keys[d]);
            n++;
        }
    out->count = n;
    out->first_seq = fv.seq + 1;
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
    int slot;       /* -1: no failures */
    unsigned skip;  /* copy writes to `slot` let through before failing */
    bool tear;      /* the failing write leaves half a slot behind, as power loss can */
    bool once;      /* only the first failing write fails; later ones work */
    int read_slot;  /* -1: reads work; else reads of this logical slot give an I/O error */
    bool read_once; /* only the first such read fails */
} fw = {-1, 0, false, false, -1, false};

static gb_status_t fw_read(void *ctx, uint32_t slot, uint8_t out[KS_SLOT_SIZE])
{
    (void)ctx;
    if (fw.read_slot >= 0 && slot % KS_SLOTS == (uint32_t)fw.read_slot) {
        if (fw.read_once)
            fw.read_slot = -1;
        return GB_EBUSY;
    }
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
            if (fw.once)
                fw.slot = -1;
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
    fw.once = false;
    fw.read_slot = -1;
    fw.read_once = false;
}

/* Writes to logical slot `slot` fail after `copies` single copy writes:
 * copies = 1 is a store whose first copy landed and whose second failed. */
static void fail_copy_writes(int slot, unsigned copies)
{
    fail_writes(slot, 0);
    fw.skip = copies;
}

/* As fail_copy_writes, but only that one copy write fails: the disk works
 * again for the next store (a rollback). */
static void fail_one_copy_write(int slot, unsigned copies)
{
    fail_copy_writes(slot, copies);
    fw.once = true;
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
    /* nobody active: locked anyway */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, simple(GB_SUB_KEYD_LOGOUT, d));
    TEST_ASSERT_EQUAL_UINT32(GB_ENOENT, simple(GB_SUB_KEYD_LOGOUT, d + 1u)); /* no such vault */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, login(d, GB_WRAP_PHONE, "111111", "FOB-1", SHARE_A));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, simple(GB_SUB_KEYD_LOGOUT, d));
    /* a failed lock is reported back, not hidden */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, login(d, GB_WRAP_PHONE, "111111", "FOB-1", SHARE_A));
    fv.fail_lock = true;
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, simple(GB_SUB_KEYD_IGNITION_OFF, 0));
}

/* SR-15: one vault's lock failing does not leave another open */
static void test_lock_all_tries_every_vault(void)
{
    gb_driver_id_t owner = 0, second = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, enrol("111111", SHARE_A, &owner, NULL));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, login(owner, GB_WRAP_PHONE, "111111", "FOB-1", SHARE_A));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, enrol("222222", SHARE_B, &second, NULL));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, login(second, GB_WRAP_PHONE, "222222", "FOB-1", SHARE_B));
    TEST_ASSERT_EQUAL_UINT32(second, fv.open);

    fv.fail_lock_of = owner; /* driver 1's lock fails: driver 2's still happens */
    fv.nops = 0;
    const size_t before = count_events(EV_IGNITION_OFF);
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, simple(GB_SUB_KEYD_IGNITION_OFF, 0));
    TEST_ASSERT_EQUAL_UINT32(0, fv.open);
    TEST_ASSERT_EQUAL_INT(OP_LOCK, fv.ops[0]); /* the open vault first */
    TEST_ASSERT_EQUAL_UINT32(second, fv.op_driver[0]);
    size_t locks = 0;
    for (size_t i = 0; i < fv.nops; i++)
        locks += fv.ops[i] == OP_LOCK;
    TEST_ASSERT_EQUAL_size_t(GB_MAX_DRIVERS, locks);                 /* every driver tried */
    TEST_ASSERT_EQUAL_size_t(before, count_events(EV_IGNITION_OFF)); /* not claimed */

    /* still owed: the next command locks every vault before anything else */
    fv.fail_lock_of = 0;
    fv.nops = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, simple(GB_SUB_KEYD_LIST, 0));
    TEST_ASSERT_EQUAL_INT(OP_LOCK, fv.ops[0]);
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

/* `sub` succeeds and asks vaultd to lock every driver's vault, in order.
 * Clears the fake vaultd's call log. */
static void assert_locks_all(uint8_t sub, gb_driver_id_t d)
{
    fv.nops = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, simple(sub, d));
    TEST_ASSERT_EQUAL_size_t(GB_MAX_DRIVERS, fv.nops);
    for (size_t i = 0; i < fv.nops; i++) {
        TEST_ASSERT_EQUAL_INT(OP_LOCK, fv.ops[i]);
        TEST_ASSERT_EQUAL_UINT32(i + 1u, fv.op_driver[i]);
    }
}

/* Every command but HANDOVER, LOGOUT and IGNITION_OFF, with plausible
 * credentials, must give `want`. Those two only lock, which is never
 * refused: they lock every vault. */
static void assert_all_refused(gb_status_t want)
{
    gb_driver_id_t d = 0;
    TEST_ASSERT_EQUAL_UINT32(want, login(1, GB_WRAP_PHONE, "111111", "FOB-1", SHARE_A));
    TEST_ASSERT_EQUAL_UINT32(want, enrol("111111", SHARE_A, &d, NULL));
    TEST_ASSERT_EQUAL_UINT32(want, replace_phone(SHARE_B));
    TEST_ASSERT_EQUAL_UINT32(want, owner_cmd(GB_SUB_KEYD_REMOVE_DRIVER, 2, "111111", SHARE_A));
    TEST_ASSERT_EQUAL_UINT32(want, simple(GB_SUB_KEYD_LIST, 0));
    assert_reply_valid();
    assert_locks_all(GB_SUB_KEYD_IGNITION_OFF, 0);
    assert_locks_all(GB_SUB_KEYD_LOGOUT, 1);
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

/* vaultd busy at an enrolment with no vault there: GB_EBUSY, and no
 * "vault destroyed" record or erase certificate for a vault never made */
static void test_enrol_busy_vaultd_is_not_an_orphan(void)
{
    gb_driver_id_t d = 0;
    fv.create_busy = true;
    nevents = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, enrol("111111", SHARE_A, &d, NULL));
    TEST_ASSERT_EQUAL_size_t(0, count_events(EV_ENROL));
    TEST_ASSERT_EQUAL_UINT64(0, fv.seq); /* no erase certificate */
    assert_all_slots_empty();
    fv.create_busy = false;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, enrol("111111", SHARE_A, &d, NULL));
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
    assert_all_refused(GB_ECRYPTO); /* locking still works */
    fv.nops = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, owner_cmd(GB_SUB_KEYD_HANDOVER, 0, "111111", SHARE_A));
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, login(d, GB_WRAP_PHONE, "111111", "FOB-1", SHARE_A));
    TEST_ASSERT_EQUAL_size_t(0, fv.nops); /* vaultd never asked for anything else */
}

/* UT-M4-04: a keystore keyd cannot read still has every vault locked first */
static void test_corrupt_keystore_locks_every_vault(void)
{
    gb_driver_id_t d = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, enrol("111111", SHARE_A, &d, NULL));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, login(d, GB_WRAP_PHONE, "111111", "FOB-1", SHARE_A));
    TEST_ASSERT_EQUAL_UINT32(d, fv.open);
    flip_both(0, 30);
    fv.nops = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, restart());
    TEST_ASSERT_EQUAL_UINT32(0, fv.open); /* the vault left open is shut */
    bool locked[GB_MAX_DRIVERS + 1] = {false};
    for (size_t i = 0; i < fv.nops; i++)
        if (fv.ops[i] == OP_LOCK)
            locked[fv.op_driver[i]] = true;
    for (gb_driver_id_t x = 1; x <= GB_MAX_DRIVERS; x++)
        TEST_ASSERT_TRUE(locked[x]);
}

/* UT-M4-04: a keystore of another epoch than the identity's: nothing is written */
static void test_epoch_mismatch_writes_nothing(void)
{
    gb_driver_id_t owner = 0, second = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, enrol("111111", SHARE_A, &owner, NULL));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, login(owner, GB_WRAP_PHONE, "111111", "FOB-1", SHARE_A));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, enrol("222222", SHARE_B, &second, NULL));
    fail_writes((int)second, 0); /* the handover stops at HANDOVER_STARTED */
    TEST_ASSERT_EQUAL_UINT32(GB_EFULL, owner_cmd(GB_SUB_KEYD_HANDOVER, 0, "111111", SHARE_A));
    fail_writes(-1, 0);
    env.epoch = 2; /* the keystore is epoch 1 */
    TEST_ASSERT_EQUAL_UINT32(GB_EVERSION, restart());
    TEST_ASSERT_TRUE(kd.broken);
    ks_header_t h;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, ks_load_header(&env.ks, &h));
    TEST_ASSERT_EQUAL_UINT32(KS_HANDOVER_STARTED, h.state); /* not resumed */
    ks_driver_t r;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, ks_load_driver(&env.ks, second, &r));
    TEST_ASSERT_TRUE(r.enrolled); /* not erased */
    ks_driver_wipe(&r);
    /* the right epoch resumes it */
    env.epoch = 1;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, restart());
    TEST_ASSERT_EQUAL_UINT32(GB_OK, ks_load_header(&env.ks, &h));
    TEST_ASSERT_EQUAL_UINT32(KS_ERASE_PENDING, h.state);
    /* a blank keystore beside an identity past epoch 1: no new header */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, ks_erase_slot(&env.ks, 0));
    for (gb_driver_id_t x = 1; x <= GB_MAX_DRIVERS; x++)
        TEST_ASSERT_EQUAL_UINT32(GB_OK, ks_erase_slot(&env.ks, x));
    env.epoch = 2;
    TEST_ASSERT_EQUAL_UINT32(GB_EVERSION, restart());
    TEST_ASSERT_EQUAL_UINT32(GB_ENOENT, ks_load_header(&env.ks, &h));
    env.epoch = 0;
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
    /* audit #12: a retry of a removal that went through (its reply lost)
     * is a success with no new certificate, not "no such driver" */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, owner_cmd(GB_SUB_KEYD_REMOVE_DRIVER, third, "111111", SHARE_A));
    TEST_ASSERT_EQUAL_UINT32(0, rep.u.erase_rep.count);
    TEST_ASSERT_EQUAL_UINT64(0, rep.u.erase_rep.first_seq);
    assert_reply_valid();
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
    s.phone_kdf.n = 3; /* a scrypt cost scrypt itself would refuse */
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, ks_store_driver(&env.ks, d, &s));
    s = good;
    s.recovery_kdf.r = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, ks_store_driver(&env.ks, d, &s));
    s = good;
    s.recovery_len = 0; /* an absent wrapper has no cost either */
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, ks_store_driver(&env.ks, d, &s));
    memset(&s.recovery_kdf, 0, sizeof s.recovery_kdf); /* a wrapper may be absent */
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

/* audit #1: keyd restarted while a vault was open. The new keyd cannot know
 * which vault vaultd holds open, so it locks every vault before anything
 * else; while vaultd cannot be reached, nothing but LIST goes through. */
/* UT-M4-04 */
static void test_restart_locks_every_vault(void)
{
    gb_driver_id_t d = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, enrol("111111", SHARE_A, &d, NULL));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, login(d, GB_WRAP_PHONE, "111111", "FOB-1", SHARE_A));
    TEST_ASSERT_EQUAL_UINT32(d, fv.open);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, restart());
    TEST_ASSERT_EQUAL_UINT32(0, fv.open); /* closed by the start itself */
    TEST_ASSERT_FALSE(kd.lock_owed);
    /* the same, with vaultd unreachable during the start */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, login(d, GB_WRAP_PHONE, "111111", "FOB-1", SHARE_A));
    fv.fail_lock = true;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, restart());
    TEST_ASSERT_TRUE(kd.lock_owed);
    TEST_ASSERT_EQUAL_UINT32(d, fv.open);
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, login(d, GB_WRAP_PHONE, "111111", "FOB-1", SHARE_A));
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, simple(GB_SUB_KEYD_IGNITION_OFF, 0));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, simple(GB_SUB_KEYD_LIST, 0)); /* reads only */
    TEST_ASSERT_EQUAL_UINT32(1, rep.u.drivers_rep.count);
    fv.fail_lock = false;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, simple(GB_SUB_KEYD_IGNITION_OFF, 0)); /* locks all first */
    TEST_ASSERT_EQUAL_UINT32(0, fv.open);
    TEST_ASSERT_FALSE(kd.lock_owed);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, login(d, GB_WRAP_PHONE, "111111", "FOB-1", SHARE_A));
}

/* audit round 4, C1: vaultd opens the vault but keyd never hears so. keyd
 * owes a lock from then on: ignition-off, a logout of that driver, or the
 * next command closes it; the log never says "locked" while it is open. */
/* UT-M4-04 */
static void test_lost_unlock_reply_still_locks(void)
{
    gb_driver_id_t d = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, enrol("111111", SHARE_A, &d, NULL));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, simple(GB_SUB_KEYD_IGNITION_OFF, 0)); /* enrol opened it */
    nevents = 0;

    fv.unlock_lost = true; /* ignition-off */
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, login(d, GB_WRAP_PHONE, "111111", "FOB-1", SHARE_A));
    fv.unlock_lost = false;
    TEST_ASSERT_EQUAL_UINT32(d, fv.open);
    TEST_ASSERT_EQUAL_UINT32(0, kd.active);
    TEST_ASSERT_TRUE(kd.lock_owed);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, simple(GB_SUB_KEYD_IGNITION_OFF, 0));
    TEST_ASSERT_EQUAL_UINT32(0, fv.open);
    TEST_ASSERT_FALSE(kd.lock_owed);
    TEST_ASSERT_EQUAL_size_t(1, count_events(EV_IGNITION_OFF));

    fv.unlock_lost = true; /* logout of that driver */
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, login(d, GB_WRAP_PHONE, "111111", "FOB-1", SHARE_A));
    fv.unlock_lost = false;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, simple(GB_SUB_KEYD_LOGOUT, d));
    TEST_ASSERT_EQUAL_UINT32(0, fv.open);

    fv.unlock_lost = true; /* any next command, even one that only reads */
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, login(d, GB_WRAP_PHONE, "111111", "FOB-1", SHARE_A));
    fv.unlock_lost = false;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, simple(GB_SUB_KEYD_LIST, 0));
    TEST_ASSERT_EQUAL_UINT32(0, fv.open);
    TEST_ASSERT_FALSE(kd.lock_owed);

    fv.unlock_lost = true; /* and a retried login simply works */
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, login(d, GB_WRAP_PHONE, "111111", "FOB-1", SHARE_A));
    fv.unlock_lost = false;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, login(d, GB_WRAP_PHONE, "111111", "FOB-1", SHARE_A));
    TEST_ASSERT_EQUAL_UINT32(d, fv.open);
    TEST_ASSERT_EQUAL_UINT32(d, kd.active);

    /* ignition-off with vaultd refusing to lock: an error, no record */
    fv.fail_lock = true;
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, simple(GB_SUB_KEYD_IGNITION_OFF, 0));
    TEST_ASSERT_EQUAL_size_t(1, count_events(EV_IGNITION_OFF));
}

/* audit #3, review R7: the HANDOVER_STARTED header lands in one copy and
 * the second copy fails. keyd stores the old header again, so the disk and
 * memory both say NORMAL and the owner is told it failed: no erase at the
 * next start that nobody expects. If that rollback fails too, the disk may
 * say either, so keyd takes the handover as begun and a retry finishes it. */
/* UT-M4-04 */
static void test_handover_half_written_marker(void)
{
    gb_driver_id_t owner = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, enrol("111111", SHARE_A, &owner, NULL));
    ks_header_t h;
    /* one copy landed, the rollback worked: NORMAL everywhere */
    fail_one_copy_write(0, 1);
    TEST_ASSERT_EQUAL_UINT32(GB_EFULL, owner_cmd(GB_SUB_KEYD_HANDOVER, 0, "111111", SHARE_A));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, ks_load_header(&env.ks, &h));
    TEST_ASSERT_EQUAL_UINT32(KS_NORMAL, h.state);
    TEST_ASSERT_EQUAL_UINT32(KS_NORMAL, kd.hdr.state);
    TEST_ASSERT_TRUE(fv.exists[owner]);
    fail_writes(-1, 0);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, restart());
    TEST_ASSERT_TRUE(fv.exists[owner]);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, login(owner, GB_WRAP_PHONE, "111111", "FOB-1", SHARE_A));
    /* one copy landed and the rollback failed: begun, as far as keyd knows */
    fail_copy_writes(0, 1);
    TEST_ASSERT_EQUAL_UINT32(GB_EFULL, owner_cmd(GB_SUB_KEYD_HANDOVER, 0, "111111", SHARE_A));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, ks_load_header(&env.ks, &h));
    TEST_ASSERT_EQUAL_UINT32(KS_HANDOVER_STARTED, h.state);
    TEST_ASSERT_EQUAL_UINT32(KS_HANDOVER_STARTED, kd.hdr.state);
    assert_all_refused(GB_EBUSY);
    fail_writes(-1, 0);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, owner_cmd(GB_SUB_KEYD_HANDOVER, 0, "000000", SHARE_B));
    TEST_ASSERT_FALSE(fv.exists[owner]);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, ks_load_header(&env.ks, &h));
    TEST_ASSERT_EQUAL_UINT32(KS_ERASE_PENDING, h.state);
    ks_header_wipe(&h);
}

/* audit #4, review R7: the first enrolment's owner record lands in one copy
 * and the second copy fails. The old header is stored again and the
 * enrolment is undone, so keyd keeps working. If the rollback fails too,
 * the disk may name an owner whose slot is now empty: the next start clears
 * that owner instead of failing closed for good. A phone replacement that
 * fails the same way is rolled back: the old phone still works. */
/* UT-M4-04 */
static void test_half_written_enrolment_and_replacement(void)
{
    gb_driver_id_t d = 0;
    char code[GB_RECOVERY_CHARS + 1];
    fail_one_copy_write(0, 1);
    TEST_ASSERT_EQUAL_UINT32(GB_EFULL, enrol("111111", SHARE_A, &d, code));
    TEST_ASSERT_EQUAL_UINT32(0, kd.hdr.owner);
    TEST_ASSERT_FALSE(kd.broken);
    assert_all_slots_empty();
    TEST_ASSERT_EQUAL_UINT32(GB_OK, restart());
    TEST_ASSERT_EQUAL_UINT32(0, kd.hdr.owner);
    /* the rollback fails too: the disk names owner 1 with an empty slot */
    fail_copy_writes(0, 1);
    TEST_ASSERT_EQUAL_UINT32(GB_EFULL, enrol("111111", SHARE_A, &d, code));
    fail_writes(-1, 0);
    ks_header_t h;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, ks_load_header(&env.ks, &h));
    TEST_ASSERT_EQUAL_UINT32(1, h.owner);
    ks_header_wipe(&h);
    nevents = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, restart());
    TEST_ASSERT_FALSE(kd.broken);
    TEST_ASSERT_EQUAL_UINT32(0, kd.hdr.owner);
    TEST_ASSERT_EQUAL_size_t(1, count_events(EV_ENROL));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, ks_load_header(&env.ks, &h));
    TEST_ASSERT_EQUAL_UINT32(0, h.owner);
    ks_header_wipe(&h);
    /* the next enrolment is the owner again */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, enrol("111111", SHARE_A, &d, code));
    TEST_ASSERT_EQUAL_UINT32(1, rep.u.enrol_rep.is_owner);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, login(d, GB_WRAP_PHONE, "111111", "FOB-1", SHARE_A));
    /* phone replacement: one copy lands, the rollback restores the old one */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, login_code(d, "111111", code));
    fail_one_copy_write((int)d, 1);
    TEST_ASSERT_EQUAL_UINT32(GB_EFULL, replace_phone(SHARE_B));
    fail_writes(-1, 0);
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, login(d, GB_WRAP_PHONE, "111111", "FOB-1", SHARE_B));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, login(d, GB_WRAP_PHONE, "111111", "FOB-1", SHARE_A));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, restart());
    TEST_ASSERT_EQUAL_UINT32(GB_OK, login(d, GB_WRAP_PHONE, "111111", "FOB-1", SHARE_A));
}

/* audit #7: vaultd went into LOCKDOWN after the owner logged in. keyd learns
 * it the next time the login matters (ENROL, REPLACE_PHONE) and the session
 * ends; a fresh login is needed. */
/* UT-M4-04 */
static void test_session_ends_at_lockdown(void)
{
    gb_driver_id_t owner = 0, other = 0;
    char code[GB_RECOVERY_CHARS + 1];
    TEST_ASSERT_EQUAL_UINT32(GB_OK, enrol("111111", SHARE_A, &owner, code));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, login(owner, GB_WRAP_PHONE, "111111", "FOB-1", SHARE_A));
    fv.lockdown = true; /* R02 or R05: every vault locked */
    fv.open = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_ELOCKED, enrol("222222", SHARE_B, &other, NULL));
    TEST_ASSERT_EQUAL_UINT32(0, kd.active);
    TEST_ASSERT_EQUAL_UINT32(GB_EPERM, enrol("222222", SHARE_B, &other, NULL));
    TEST_ASSERT_FALSE(fv.exists[2]);
    /* the same for a phone replacement after a recovery login */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, login_code(owner, "111111", code)); /* clears LOCKDOWN */
    fv.lockdown = true;
    fv.open = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_ELOCKED, replace_phone(SHARE_B));
    TEST_ASSERT_EQUAL_UINT32(GB_EPERM, replace_phone(SHARE_B));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, login(owner, GB_WRAP_PHONE, "111111", "FOB-1", SHARE_A));
    /* with the login standing, enrolment works */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, enrol("222222", SHARE_B, &other, NULL));
}

/* audit #8: the scrypt cost rose after the wrappers were made. A right PIN
 * still opens (the stored cost is used), and the wrapper is made again at
 * the new cost; a wrong PIN still counts. */
/* UT-M4-04 */
static void test_wrapper_keeps_its_cost(void)
{
    gb_driver_id_t d = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, enrol("111111", SHARE_A, &d, NULL));
    const gbc_scrypt_params_t higher = {1u << 17, 9u, 1u};
    env.scrypt = higher;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, restart());
    ks_driver_t s;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, ks_load_driver(&env.ks, d, &s));
    TEST_ASSERT_EQUAL_UINT64(8, s.phone_kdf.r);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, login(d, GB_WRAP_PHONE, "111111", "FOB-1", SHARE_A));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, ks_load_driver(&env.ks, d, &s));
    TEST_ASSERT_EQUAL_UINT64(9, s.phone_kdf.r);    /* made again */
    TEST_ASSERT_EQUAL_UINT64(8, s.recovery_kdf.r); /* untouched until it is used */
    TEST_ASSERT_EQUAL_UINT32(0, s.fail_count);
    ks_driver_wipe(&s);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, login(d, GB_WRAP_PHONE, "111111", "FOB-1", SHARE_A));
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, login(d, GB_WRAP_PHONE, "999999", "FOB-1", SHARE_A));
    TEST_ASSERT_EQUAL_UINT32(KEYD_FAILS_PER_STEP - 1u, rep.u.login_rep.attempts_left);
}

/* audit #13: an I/O error reading a driver's slot is said as one (GB_EBUSY),
 * not as "no such driver"; an empty slot is still GB_ENOENT. */
/* UT-M4-04 */
static void test_io_errors_said_as_they_are(void)
{
    gb_driver_id_t d = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, enrol("111111", SHARE_A, &d, NULL));
    fw.read_slot = (int)d;
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, login(d, GB_WRAP_PHONE, "111111", "FOB-1", SHARE_A));
    fw.read_slot = -1;
    TEST_ASSERT_EQUAL_UINT32(GB_ENOENT, login(9, GB_WRAP_PHONE, "111111", "FOB-1", SHARE_A));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, login(d, GB_WRAP_PHONE, "111111", "FOB-1", SHARE_A));
}

/* nit N1: power lost in the middle of erasing a driver's slot never brings
 * the driver back: an empty version goes to both copies before either is
 * zeroed. */
/* UT-M4-04 */
static void test_erase_cut_short_keeps_driver_gone(void)
{
    gb_driver_id_t owner = 0, second = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, enrol("111111", SHARE_A, &owner, NULL));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, login(owner, GB_WRAP_PHONE, "111111", "FOB-1", SHARE_A));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, enrol("222222", SHARE_B, &second, NULL));
    /* landed 1: the empty version in one copy; 2: in both; 3: one copy zeroed */
    for (unsigned landed = 1; landed <= 3u; landed++) {
        if (landed > 1u) {
            /* make the driver again in the same slot */
            fail_writes(-1, 0);
            TEST_ASSERT_EQUAL_UINT32(GB_OK,
                                     login(owner, GB_WRAP_PHONE, "111111", "FOB-1", SHARE_A));
            TEST_ASSERT_EQUAL_UINT32(GB_OK, enrol("222222", SHARE_B, &second, NULL));
        }
        fail_copy_writes((int)second, landed);
        TEST_ASSERT_NOT_EQUAL(GB_OK, ks_erase_slot(&env.ks, second));
        fail_writes(-1, 0);
        ks_driver_t s;
        const gb_status_t ls = ks_load_driver(&env.ks, second, &s);
        TEST_ASSERT_TRUE(ls == GB_ENOENT || (ls == GB_OK && !s.enrolled));
        ks_driver_wipe(&s);
        TEST_ASSERT_EQUAL_UINT32(GB_OK, restart());
        TEST_ASSERT_EQUAL_UINT32(GB_ENOENT,
                                 login(second, GB_WRAP_PHONE, "222222", "FOB-1", SHARE_B));
        TEST_ASSERT_EQUAL_UINT32(GB_OK, simple(GB_SUB_KEYD_LIST, 0));
        TEST_ASSERT_EQUAL_UINT32(1, rep.u.drivers_rep.count);
        fv.exists[second] = false; /* as REMOVE_DRIVER's destroy would */
    }
}

/* review R1: a handover locks every vault before it erases anything, so an
 * erase that stops part way leaves no vault open, and a start that resumes
 * one does the same. */
/* UT-M4-04 */
static void test_handover_locks_vaults_first(void)
{
    gb_driver_id_t owner = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, enrol("111111", SHARE_A, &owner, NULL));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, login(owner, GB_WRAP_PHONE, "111111", "FOB-1", SHARE_A));
    TEST_ASSERT_EQUAL_UINT32(owner, fv.open);
    fv.fail_destroy_all = true; /* the erase stops part way */
    fv.nops = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, owner_cmd(GB_SUB_KEYD_HANDOVER, 0, "111111", SHARE_A));
    TEST_ASSERT_EQUAL_UINT32(0, fv.open);
    TEST_ASSERT_EQUAL_UINT32(0, kd.active);
    TEST_ASSERT_EQUAL_INT(OP_LOCK, fv.ops[0]);
    TEST_ASSERT_EQUAL_INT(OP_DESTROY_ALL, fv.ops[GB_MAX_DRIVERS]);
    /* a start that resumes it: every vault locked before the erase */
    fv.open = owner;
    fv.nops = 0;
    (void)restart();
    TEST_ASSERT_EQUAL_UINT32(0, fv.open);
    TEST_ASSERT_EQUAL_INT(OP_LOCK, fv.ops[0]);
    fv.fail_destroy_all = false;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, owner_cmd(GB_SUB_KEYD_HANDOVER, 0, "000000", SHARE_B));
    TEST_ASSERT_FALSE(fv.exists[owner]);
}

/* review R5, R6: REMOVE_DRIVER says an I/O error reading the slot as one
 * and changes nothing. An erase cut short (the empty version in one copy,
 * the wrappers still in the other) is erased again: both copies end zero. */
/* UT-M4-04 */
static void test_remove_io_error_and_cut_short_erase(void)
{
    gb_driver_id_t owner = 0, second = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, enrol("111111", SHARE_A, &owner, NULL));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, login(owner, GB_WRAP_PHONE, "111111", "FOB-1", SHARE_A));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, enrol("222222", SHARE_B, &second, NULL));
    fw.read_slot = (int)second;
    fw.read_once = true; /* a passing fault: the erase that follows would work */
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY,
                             owner_cmd(GB_SUB_KEYD_REMOVE_DRIVER, second, "111111", SHARE_A));
    fw.read_slot = -1;
    fw.read_once = false;
    TEST_ASSERT_TRUE(fv.exists[second]);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, login(second, GB_WRAP_PHONE, "222222", "FOB-1", SHARE_B));
    fail_copy_writes((int)second, 1); /* the empty version lands in one copy */
    TEST_ASSERT_NOT_EQUAL(GB_OK, ks_erase_slot(&env.ks, second));
    fail_writes(-1, 0);
    TEST_ASSERT_EQUAL_UINT32(GB_OK,
                             owner_cmd(GB_SUB_KEYD_REMOVE_DRIVER, second, "111111", SHARE_A));
    uint8_t raw[KS_SLOT_SIZE];
    for (uint32_t c = 0; c < 2u; c++) {
        TEST_ASSERT_EQUAL_UINT32(GB_OK, inner.read(inner.ctx, second + c * KS_SLOTS, raw));
        TEST_ASSERT_EACH_EQUAL_UINT8(0, raw, sizeof raw);
    }
}

/* review R8: a login whose scrypt cannot get its memory is GB_EBUSY and
 * costs no attempt, right PIN or wrong; once memory is back it works. */
/* UT-M4-04 */
static void test_memory_failure_costs_no_attempt(void)
{
    gb_driver_id_t d = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, enrol("111111", SHARE_A, &d, NULL));
    nevents = 0;
    ossl_fail_over = (size_t)64u * 1024u; /* scrypt's working memory fails */
    for (int i = 0; i < 12; i++)
        TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, login(d, GB_WRAP_PHONE, "000000", "FOB-1", SHARE_A));
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, login(d, GB_WRAP_PHONE, "111111", "FOB-1", SHARE_A));
    ossl_fail_over = SIZE_MAX;
    ks_driver_t s;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, ks_load_driver(&env.ks, d, &s));
    TEST_ASSERT_EQUAL_UINT32(0, s.fail_count);
    ks_driver_wipe(&s);
    TEST_ASSERT_EQUAL_size_t(0, count_events(EV_LOGIN_FAIL));
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, login(d, GB_WRAP_PHONE, "000000", "FOB-1", SHARE_A));
    TEST_ASSERT_EQUAL_UINT32(KEYD_FAILS_PER_STEP - 1u, rep.u.login_rep.attempts_left);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, login(d, GB_WRAP_PHONE, "111111", "FOB-1", SHARE_A));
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
    if (ossl_fail_install() != 1)
        return 1;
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
    RUN_TEST(test_enrol_busy_vaultd_is_not_an_orphan);
    RUN_TEST(test_interrupted_first_enrol_undone_at_start);
    RUN_TEST(test_ignition_off_and_logout);
    RUN_TEST(test_lock_all_tries_every_vault);
    RUN_TEST(test_remove_driver);
    RUN_TEST(test_remove_corrupt_slot_and_retry);
    RUN_TEST(test_handover);
    RUN_TEST(test_handover_failure_refuses_until_finished);
    RUN_TEST(test_handover_resumes_after_restart);
    RUN_TEST(test_handover_header_write_fails);
    RUN_TEST(test_handover_header_write_fails_live_retry);
    RUN_TEST(test_torn_slot_write_survived);
    RUN_TEST(test_corrupt_keystore_fails_closed);
    RUN_TEST(test_corrupt_keystore_locks_every_vault);
    RUN_TEST(test_epoch_mismatch_writes_nothing);
    RUN_TEST(test_zero_header_with_drivers_fails_closed);
    RUN_TEST(test_keystore_file_rules);
    RUN_TEST(test_restart_locks_every_vault);
    RUN_TEST(test_lost_unlock_reply_still_locks);
    RUN_TEST(test_handover_half_written_marker);
    RUN_TEST(test_half_written_enrolment_and_replacement);
    RUN_TEST(test_session_ends_at_lockdown);
    RUN_TEST(test_wrapper_keeps_its_cost);
    RUN_TEST(test_io_errors_said_as_they_are);
    RUN_TEST(test_erase_cut_short_keeps_driver_gone);
    RUN_TEST(test_handle_rechecks_shape);
    RUN_TEST(test_request_wiped);
    RUN_TEST(test_handover_locks_vaults_first);
    RUN_TEST(test_remove_io_error_and_cut_short_erase);
    RUN_TEST(test_memory_failure_costs_no_attempt);
    return UNITY_END();
}
