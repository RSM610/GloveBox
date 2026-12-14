/*
 * keyd_core.c - keyd logic (M4; SR-15, SR-16, SR-30, SR-33 steps 1-4).
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "keyd.h"

#include <string.h>

#include <openssl/crypto.h>

#include "gbrm.h"

static uint64_t now(const keyd_t *k)
{
    return k->env.now_s(k->env.clock_ctx);
}

static void report(const keyd_t *k, uint32_t type, uint32_t sev, gb_driver_id_t d,
                   const char *detail)
{
    if (k->env.events.report != NULL)
        k->env.events.report(k->env.events.ctx, type, sev, d, detail);
}

static void session_end(keyd_t *k)
{
    OPENSSL_cleanse(&k->session, sizeof k->session);
    k->session.via_recovery = false;
}

/* The open vault is closed: forget it, its key and the session. */
static void vault_closed(keyd_t *k)
{
    k->active = 0;
    gb_key_wipe(&k->active_key);
    session_end(k);
}

/* Store a new header. A store that fails may have put the new version in
 * one copy, and what a read-back shows after a failed sync cannot be
 * trusted (it may come from a cache), so keyd never decides from it.
 * Instead the old header is stored again: once that store has finished,
 * the disk holds the old version, newer than any half-written new one,
 * and memory (still the old header) agrees.
 * If the rollback fails too, the disk may hold either version. The caller
 * says which one memory takes then: the one whose outcome is safe either
 * way. take_new: a handover that may have begun on disk is treated as
 * begun (a restart would finish it). Otherwise memory keeps the old one;
 * the callers that do so leave nothing a restart cannot sort out. */
static gb_status_t commit_header(keyd_t *k, const ks_header_t *next, bool take_new)
{
    const gb_status_t st = ks_store_header(&k->env.ks, next);
    if (st == GB_OK) {
        k->hdr = *next;
        return GB_OK;
    }
    if (ks_store_header(&k->env.ks, &k->hdr) != GB_OK && take_new)
        k->hdr = *next;
    return st;
}

/* The same for a driver slot: on a failed store the old version is stored
 * again. A failed rollback leaves that one slot unknown (the caller's
 * error says so); keyd itself goes on. */
static gb_status_t commit_driver(keyd_t *k, gb_driver_id_t d, const ks_driver_t *old,
                                 const ks_driver_t *next)
{
    const gb_status_t st = ks_store_driver(&k->env.ks, d, next);
    if (st != GB_OK)
        (void)ks_store_driver(&k->env.ks, d, old);
    return st;
}

/* Lock every vault: after a start keyd cannot know which one vaultd has
 * open, since it may have restarted in the middle of a session. vaultd
 * answers GB_ENOENT for a driver with no vault. */
static gb_status_t lock_all(keyd_t *k)
{
    /* the vault keyd thinks open first, then every one: a lock that fails
     * does not stop the others being tried; the first failure is returned
     * and the lock stays owed */
    gb_status_t first = GB_OK;
    for (gb_driver_id_t i = 0; i <= GB_MAX_DRIVERS; i++) {
        const gb_driver_id_t d = i == 0u ? k->active : i;
        if (d == 0u || (i != 0u && d == k->active))
            continue;
        const gb_status_t st = k->env.vault.lock(k->env.vault.ctx, d);
        if (st != GB_OK && st != GB_ENOENT && first == GB_OK)
            first = st;
    }
    if (first != GB_OK) {
        k->lock_owed = true;
        return first;
    }
    k->lock_owed = false;
    return GB_OK;
}

/* A lock keyd owes (after a start, or a login whose answer was lost): every
 * vault locked, and keyd forgets the one it thought open. */
static gb_status_t settle_lock(keyd_t *k)
{
    if (!k->lock_owed)
        return GB_OK;
    const gb_status_t st = lock_all(k);
    if (st == GB_OK)
        vault_closed(k);
    return st;
}

/* Lockout after every KEYD_FAILS_PER_STEP failures: 30 s, 60 s, 120 s ... */
static uint64_t lockout_for(uint32_t fail_count)
{
    const uint32_t steps = fail_count / KEYD_FAILS_PER_STEP;
    if (steps == 0u)
        return 0;
    uint64_t s = KEYD_LOCKOUT_BASE_S;
    for (uint32_t i = 1; i < steps && s < KEYD_LOCKOUT_MAX_S; i++)
        s *= 2u;
    return s < KEYD_LOCKOUT_MAX_S ? s : KEYD_LOCKOUT_MAX_S;
}

static gb_status_t store_header(keyd_t *k)
{
    return ks_store_header(&k->env.ks, &k->hdr);
}

/* Handover steps 3 and 4 (tab 3): destroy every vault, overwrite every
 * driver slot, zero the device secret and mark the erase as pending. Safe to
 * repeat: it is also how a restart resumes an interrupted handover. */
static gb_status_t finish_handover(keyd_t *k, gb_erase_rep_t *rep)
{
    gb_erase_rep_t local;
    if (rep == NULL) {
        memset(&local, 0, sizeof local);
        rep = &local;
    }
    rep->count = 0; /* fields only: the header belongs to keyd_handle */
    rep->first_seq = 0;
    /* Every vault locked first: an erase that stops part way (auditd down
     * for a certificate) must not leave a driver's vault open meanwhile. */
    gb_status_t st = lock_all(k);
    if (st != GB_OK)
        return st;
    vault_closed(k);
    st = k->env.vault.destroy_all(k->env.vault.ctx, rep);
    if (st != GB_OK)
        return st; /* marker stays HANDOVER_STARTED: retried at restart */
    for (gb_driver_id_t d = 1; d <= GB_MAX_DRIVERS; d++) {
        st = ks_erase_slot(&k->env.ks, d);
        if (st != GB_OK)
            return st;
        k->lockout_until[d] = 0;
    }
    /* Memory follows the disk: only once ERASE_PENDING is written does keyd
     * act on it, so a failed write leaves HANDOVER_STARTED for a retry. */
    ks_header_t next = k->hdr;
    next.state = KS_ERASE_PENDING;
    next.owner = 0;
    OPENSSL_cleanse(next.device_secret, sizeof next.device_secret);
    /* old = HANDOVER_STARTED: a retry or a restart finishes either way */
    st = commit_header(k, &next, false);
    ks_header_wipe(&next);
    if (st != GB_OK)
        return st;
    k->active = 0;
    session_end(k);
    k->erase_pending = true;
    report(k, EV_HANDOVER, SEV_HIGH, 0, "erase pending reboot");
    return GB_OK;
}

gb_status_t keyd_init(keyd_t *k, const keyd_env_t *env)
{
    if (k == NULL || env == NULL || env->now_s == NULL || env->ks.read == NULL ||
        env->ks.write == NULL || env->vault.create == NULL || env->vault.unlock == NULL ||
        env->vault.lock == NULL || env->vault.destroy == NULL || env->vault.destroy_all == NULL ||
        (env->vkey_len != 32u && env->vkey_len != GB_MAX_VKEY))
        return GB_EINVAL;
    memset(k, 0, sizeof *k);
    k->env = *env;

    /* vaultd may still have a vault open from before this start. Locked
     * before anything else, so even a keystore keyd cannot read leaves no
     * vault open; if vaultd cannot be reached now, keyd_handle retries
     * before every command. */
    k->lock_owed = true;
    (void)lock_all(k);

    gb_status_t st = ks_load_header(&k->env.ks, &k->hdr);
    if (st == GB_ENOENT) { /* first boot, or first start after the erase step */
        /* Both leave every driver slot zero. A zero header beside a used
         * slot is damage or tampering, not a first boot. */
        for (gb_driver_id_t d = 1; d <= GB_MAX_DRIVERS && st == GB_ENOENT; d++) {
            ks_driver_t r;
            const gb_status_t ls = ks_load_driver(&k->env.ks, d, &r);
            /* an empty version is an erase cut short before its zeroing */
            if (ls != GB_ENOENT && !(ls == GB_OK && !r.enrolled))
                st = ls == GB_OK || ls == GB_ECRYPTO ? GB_ECRYPTO : ls;
            ks_driver_wipe(&r);
        }
    }
    /* A new keystore is epoch 1, as a newly provisioned identity is. Any
     * other identity epoch means the erase step did not finish: nothing
     * is written (keyd_main stops). */
    if (st == GB_ENOENT && k->env.epoch > 1u)
        st = GB_EVERSION;
    if (st == GB_ENOENT) {
        k->hdr.epoch = 1;
        k->hdr.state = KS_NORMAL;
        k->hdr.owner = 0;
        st = gbc_random(k->hdr.device_secret, sizeof k->hdr.device_secret);
        if (st == GB_OK)
            st = store_header(k);
    }
    /* The keystore must be the identity file's epoch (vaultd puts that one
     * in erase certificates), checked before a handover is resumed or an
     * enrolment cleaned up, which write the keystore. */
    if (st == GB_OK && k->env.epoch != 0u && k->hdr.epoch != k->env.epoch)
        st = GB_EVERSION;
    if (st != GB_OK) {
        k->broken = true; /* fail closed: no logins on an unreadable keystore */
        ks_header_wipe(&k->hdr);
        return st;
    }

    if (k->hdr.state == KS_HANDOVER_STARTED) {
        st = finish_handover(k, NULL);
        if (st != GB_OK)
            return st; /* state stays HANDOVER_STARTED: all refused but a retry */
    }
    if (k->hdr.state == KS_ERASE_PENDING) {
        k->erase_pending = true;
        return GB_OK;
    }

    /* Restore lockouts (a restart restarts the clock, never shortens it) and
     * check the owner record against the slots. */
    uint32_t enrolled = 0;
    gb_driver_id_t only = 0;
    bool owner_ok = false;
    for (gb_driver_id_t d = 1; d <= GB_MAX_DRIVERS; d++) {
        ks_driver_t r;
        if (ks_load_driver(&k->env.ks, d, &r) == GB_OK && r.enrolled) {
            k->lockout_until[d] =
                r.fail_count >= KEYD_FAILS_PER_STEP ? now(k) + lockout_for(r.fail_count) : 0;
            enrolled++;
            only = d;
            owner_ok = owner_ok || d == k->hdr.owner;
        }
        ks_driver_wipe(&r);
    }
    if (k->hdr.owner != 0u && !owner_ok) {
        /* A first enrolment undone after its header store failed (and its
         * rollback too) leaves an owner whose slot was erased and no other
         * driver: no enrolment stands, so the owner record is cleared. Any
         * other owner with no driver is damage: fail closed. */
        ks_driver_t r;
        const gb_status_t os = ks_load_driver(&k->env.ks, k->hdr.owner, &r);
        ks_driver_wipe(&r);
        if (enrolled > 0u || os != GB_ENOENT) {
            k->broken = true;
            return GB_ECRYPTO;
        }
        ks_header_t next = k->hdr;
        next.owner = 0;
        st = ks_store_header(&k->env.ks, &next);
        ks_header_wipe(&next);
        if (st != GB_OK) {
            ks_header_wipe(&k->hdr);
            return st; /* the next start tries again */
        }
        report(k, EV_ENROL, SEV_MEDIUM, k->hdr.owner,
               "owner record of an undone enrolment cleared");
        k->hdr.owner = 0;
    }
    if (k->hdr.owner == 0u && enrolled > 0u) {
        /* Only a first enrolment cut off between its two writes leaves one
         * driver and no owner; its reply never went out, so undo it.
         * Anything else is damage: fail closed. */
        gb_erase_rep_t er;
        if (enrolled > 1u || ks_erase_slot(&k->env.ks, only) != GB_OK) {
            k->broken = true;
            return GB_ECRYPTO;
        }
        (void)k->env.vault.destroy(k->env.vault.ctx, only, &er); /* key already gone */
        k->lockout_until[only] = 0;
    }
    return GB_OK;
}

void keyd_shutdown(keyd_t *k)
{
    if (k == NULL)
        return;
    vault_closed(k);
    ks_header_wipe(&k->hdr);
}

static gb_status_t wrap_with(const keyd_t *k, gb_driver_id_t d, uint32_t kind, const char *pin,
                             const char *fob, const uint8_t secret[GB_SHARE_LEN],
                             const gb_key_t *vkey, uint8_t *out, uint32_t *out_len)
{
    gb_key_t kek;
    size_t n = 0;
    gb_status_t st =
        gbc_derive_kek(pin, fob, secret, k->hdr.device_secret, d, kind, &k->env.scrypt, &kek);
    if (st == GB_OK) {
        const gbc_wrap_ctx_t ctx = {d, kind, k->hdr.epoch};
        st = gbc_wrap(&kek, &ctx, vkey, out, GBC_WRAPPED_MAX, &n);
    }
    gb_key_wipe(&kek);
    *out_len = st == GB_OK ? (uint32_t)n : 0u;
    return st;
}

/* Check one credential set against one wrapper. Counts failures, persists
 * them, starts lockouts and reports. On success *vkey holds the vault key. */
static gb_status_t authenticate(keyd_t *k, gb_driver_id_t d, uint32_t kind, const char *pin,
                                const char *fob, const uint8_t secret[GB_SHARE_LEN], gb_key_t *vkey,
                                uint32_t *attempts_left, uint32_t *lockout_s)
{
    gb_key_wipe(vkey);
    *attempts_left = 0;
    *lockout_s = 0;
    const uint64_t t = now(k);
    if (k->lockout_until[d] > t) {
        *lockout_s = (uint32_t)(k->lockout_until[d] - t);
        return GB_ELOCKOUT;
    }

    ks_driver_t r;
    gb_status_t st = ks_load_driver(&k->env.ks, d, &r);
    if (st != GB_OK || !r.enrolled) {
        ks_driver_wipe(&r);
        /* no such driver only when the slot is empty; a damaged slot or a
         * failing disk is said as it is */
        return st == GB_OK || st == GB_ENOENT ? GB_ENOENT : st;
    }
    const bool phone = kind == GB_WRAP_PHONE;
    const uint8_t *blob = phone ? r.phone : r.recovery;
    const uint32_t blob_len = phone ? r.phone_len : r.recovery_len;
    const gbc_scrypt_params_t made_with = phone ? r.phone_kdf : r.recovery_kdf;
    if (blob_len == 0u) {
        ks_driver_wipe(&r);
        return GB_ECRYPTO;
    }

    /* Count the attempt on disk before testing it. If the count cannot be
     * written, nothing is tested, so a failing keystore gives no free guesses. */
    const uint32_t before = r.fail_count;
    r.fail_count = before == UINT32_MAX ? before : before + 1u;
    st = ks_store_driver(&k->env.ks, d, &r);
    if (st != GB_OK) {
        ks_driver_wipe(&r);
        return st;
    }

    /* The cost the wrapper was made with, not today's: a raised cost must
     * not turn a right PIN into a counted failure. */
    gb_key_t kek;
    st = gbc_derive_kek(pin, fob, secret, k->hdr.device_secret, d, kind, &made_with, &kek);
    if (st == GB_OK) {
        const gbc_wrap_ctx_t ctx = {d, kind, k->hdr.epoch};
        st = gbc_unwrap(&kek, &ctx, blob, blob_len, vkey);
    }
    gb_key_wipe(&kek);

    if (st == GB_OK && memcmp(&made_with, &k->env.scrypt, sizeof made_with) != 0) {
        /* Made with another cost: wrap again at today's, stored with the
         * counter below. If that fails the old wrapper stays and still works. */
        uint8_t again[GBC_WRAPPED_MAX];
        uint32_t again_len = 0;
        if (wrap_with(k, d, kind, pin, fob, secret, vkey, again, &again_len) == GB_OK) {
            memcpy(phone ? r.phone : r.recovery, again, sizeof again);
            if (phone) {
                r.phone_len = again_len;
                r.phone_kdf = k->env.scrypt;
            } else {
                r.recovery_len = again_len;
                r.recovery_kdf = k->env.scrypt;
            }
        }
        OPENSSL_cleanse(again, sizeof again);
    }
    if (st == GB_OK || st == GB_EINVAL || st == GB_EBUSY) {
        /* Right credentials, malformed ones that were never a guess, or a
         * test that could not run (memory, library): put the counter back
         * (to 0 on success). */
        r.fail_count = st == GB_OK ? 0u : before;
        const gb_status_t ws = ks_store_driver(&k->env.ks, d, &r);
        ks_driver_wipe(&r);
        if (st != GB_OK)
            return st; /* the stored count stays higher if ws failed: safe side */
        if (ws != GB_OK) {
            gb_key_wipe(vkey); /* cannot reset the counter: fail closed */
            return ws;
        }
        k->lockout_until[d] = 0;
        return GB_OK;
    }

    /* A wrong PIN, fob, share or code. The failure is already on disk. */
    const uint32_t fails = r.fail_count;
    ks_driver_wipe(&r);
    report(k, EV_LOGIN_FAIL, fails >= KEYD_FAILS_PER_STEP ? SEV_HIGH : SEV_MEDIUM, d,
           kind == GB_WRAP_PHONE ? "phone wrapper" : "recovery wrapper");
    if (fails % KEYD_FAILS_PER_STEP == 0u) {
        const uint64_t lock = lockout_for(fails);
        k->lockout_until[d] = t + lock;
        *lockout_s = (uint32_t)lock;
        return GB_ELOCKOUT;
    }
    *attempts_left = KEYD_FAILS_PER_STEP - fails % KEYD_FAILS_PER_STEP;
    return GB_ECRYPTO;
}

/* Lock the active vault (logout, ignition-off, switch). */
static gb_status_t lock_active(keyd_t *k)
{
    if (k->active == 0u)
        return GB_OK;
    const gb_status_t st = k->env.vault.lock(k->env.vault.ctx, k->active);
    if (st == GB_OK)
        vault_closed(k);
    return st;
}

/* Present the open vault's key to vaultd again, without GB_F_REAUTH. A
 * vaultd that went into LOCKDOWN since the login answers GB_ELOCKED (and a
 * vault that is gone, GB_ENOENT): the session is over, whatever keyd
 * thought. Used before anything that relies on the login still standing. */
static gb_status_t confirm_session(keyd_t *k)
{
    if (k->active == 0u || k->active_key.len == 0u)
        return GB_EPERM;
    const gb_status_t st = k->env.vault.unlock(k->env.vault.ctx, k->active, &k->active_key, 0u);
    if (st == GB_ELOCKED || st == GB_ENOENT || st == GB_ECRYPTO) {
        report(k, EV_LOCKDOWN, SEV_MEDIUM, k->active, "session ended: vault no longer open");
        vault_closed(k);
    }
    return st;
}

static gb_status_t do_login(keyd_t *k, const gb_login_req_t *q, gb_login_rep_t *r)
{
    gb_key_t vkey;
    session_end(k);
    gb_status_t st = authenticate(k, q->driver, q->wrapper, q->pin, q->fob_id, q->secret, &vkey,
                                  &r->attempts_left, &r->lockout_s);
    if (st != GB_OK) {
        gb_key_wipe(&vkey);
        return st;
    }
    /* Driver switch: the old vault must be locked before the new one opens. */
    const gb_driver_id_t old = k->active;
    if (old != 0u && old != q->driver) {
        st = lock_active(k);
        if (st != GB_OK) {
            gb_key_wipe(&vkey);
            report(k, EV_DRIVER_SWITCH, SEV_HIGH, old, "lock of previous driver failed");
            return GB_EBUSY;
        }
    }
    /* A fresh login is a re-authentication, so it may clear LOCKDOWN. */
    st = k->env.vault.unlock(k->env.vault.ctx, q->driver, &vkey, GB_F_REAUTH);
    if (st != GB_OK) {
        gb_key_wipe(&vkey);
        if (st == GB_ECRYPTO || st == GB_ELOCKED || st == GB_ENOENT) {
            if (k->active == q->driver)
                vault_closed(k); /* vaultd closed it (LOCKDOWN or a wrong key) */
        } else {
            /* No definite answer (busy, or the reply was lost): vaultd may
             * have opened the vault. Every vault is locked before the next
             * command, and ignition-off locks every vault anyway. */
            k->lock_owed = true;
        }
        return st;
    }
    k->active = q->driver;
    gb_key_wipe(&k->active_key);
    k->active_key = vkey;
    if (q->wrapper == GB_WRAP_RECOVERY) { /* allows KEYD_REPLACE_PHONE */
        k->session.via_recovery = true;
        memcpy(k->session.pin, q->pin, sizeof k->session.pin);
        memcpy(k->session.fob, q->fob_id, sizeof k->session.fob);
    }
    gb_key_wipe(&vkey);
    if (old != 0u && old != q->driver)
        report(k, EV_DRIVER_SWITCH, SEV_INFO, q->driver, "switched");
    report(k, EV_LOGIN_OK, SEV_INFO, q->driver,
           q->wrapper == GB_WRAP_PHONE ? "phone" : "recovery code");
    r->driver = q->driver;
    r->attempts_left = KEYD_FAILS_PER_STEP;
    return GB_OK;
}

static gb_status_t do_enrol(keyd_t *k, const gb_enrol_req_t *q, gb_enrol_rep_t *r)
{
    const bool first = k->hdr.owner == 0u;
    if (!first) {
        if (k->active != k->hdr.owner)
            return GB_EPERM;                       /* later drivers need the owner logged in */
        const gb_status_t cs = confirm_session(k); /* and still logged in */
        if (cs != GB_OK)
            return cs;
    }

    gb_driver_id_t d = 0;
    for (gb_driver_id_t i = 1; i <= GB_MAX_DRIVERS && d == 0u; i++) {
        ks_driver_t s;
        const gb_status_t ls = ks_load_driver(&k->env.ks, i, &s);
        if (ls == GB_ENOENT || (ls == GB_OK && !s.enrolled))
            d = i;
        ks_driver_wipe(&s);
    }
    if (d == 0u)
        return GB_EFULL;

    gb_key_t vkey;
    uint8_t rec[GB_SHARE_LEN];
    ks_driver_t s;
    memset(&s, 0, sizeof s);
    gb_status_t st = gbc_key_random(&vkey, k->env.vkey_len);
    if (st == GB_OK)
        st = gbc_random(rec, sizeof rec);
    if (st == GB_OK)
        st = wrap_with(k, d, GB_WRAP_PHONE, q->pin, q->fob_id, q->phone_share, &vkey, s.phone,
                       &s.phone_len);
    if (st == GB_OK)
        st = wrap_with(k, d, GB_WRAP_RECOVERY, q->pin, q->fob_id, rec, &vkey, s.recovery,
                       &s.recovery_len);
    s.phone_kdf = k->env.scrypt;
    s.recovery_kdf = k->env.scrypt;
    if (st == GB_OK)
        st = gbc_recovery_encode(rec, r->recovery_code);
    if (st == GB_OK)
        st = k->env.vault.create(k->env.vault.ctx, d, &vkey);
    if (st == GB_EBUSY) {
        /* GB_EBUSY is a vault already there, or vaultd busy or not
         * answering. A vault for a slot the keystore holds no wrapper for
         * (an undone enrolment whose destroy failed, or this create's own
         * lost answer) can never be opened: it is destroyed (with its
         * certificate) and made fresh. If there is none to destroy, vaultd
         * was only busy: the enrolment fails with GB_EBUSY. */
        gb_erase_rep_t er;
        st = k->env.vault.destroy(k->env.vault.ctx, d, &er);
        if (st == GB_ENOENT)
            st = GB_EBUSY;
        else if (st == GB_OK) {
            report(k, EV_ENROL, SEV_MEDIUM, d, "vault with no wrapper destroyed");
            st = k->env.vault.create(k->env.vault.ctx, d, &vkey);
        }
    }
    bool created = false;
    if (st == GB_OK) {
        created = true;
        s.enrolled = 1;
        s.vkey_len = (uint32_t)vkey.len;
        st = ks_store_driver(&k->env.ks, d, &s);
    }
    if (st == GB_OK && first) {
        /* If this store fails, commit_header has stored the old header
         * (no owner) again, and the enrolment is undone below. If even
         * that failed, the disk may name an owner whose slot is erased
         * below: keyd_init clears such an owner. */
        ks_header_t next = k->hdr;
        next.owner = d;
        st = commit_header(k, &next, false);
        ks_header_wipe(&next);
    }
    if (st != GB_OK && created) {
        /* Undo all of it: the caller never gets the recovery code, so a
         * half-made driver could only ever be a locked-out orphan. */
        gb_erase_rep_t er;
        const gb_status_t es = ks_erase_slot(&k->env.ks, d);
        (void)k->env.vault.destroy(k->env.vault.ctx, d, &er);
        if (es != GB_OK)
            k->broken = true; /* slot state unknown: refuse until restart checks it */
    }
    gb_key_wipe(&vkey);
    OPENSSL_cleanse(rec, sizeof rec);
    ks_driver_wipe(&s);
    if (st != GB_OK) {
        OPENSSL_cleanse(r->recovery_code, sizeof r->recovery_code);
        return st;
    }
    report(k, EV_ENROL, SEV_LOW, d, first ? "owner" : "driver");
    r->driver = d;
    r->is_owner = first ? 1u : 0u;
    return GB_OK;
}

static gb_status_t do_replace_phone(keyd_t *k, const gb_share_req_t *q)
{
    if (!k->session.via_recovery || k->active == 0u)
        return GB_EPERM;                 /* only right after a recovery-code login */
    gb_status_t st = confirm_session(k); /* and that login still stands */
    if (st != GB_OK)
        return st;
    const gb_driver_id_t d = k->active;
    ks_driver_t s, old;
    st = ks_load_driver(&k->env.ks, d, &s);
    old = s;
    if (st == GB_OK)
        st = wrap_with(k, d, GB_WRAP_PHONE, k->session.pin, k->session.fob, q->new_phone_share,
                       &k->active_key, s.phone, &s.phone_len);
    s.phone_kdf = k->env.scrypt;
    if (st == GB_OK)
        st = commit_driver(k, d, &old, &s); /* overwrites the old phone wrapper */
    ks_driver_wipe(&s);
    ks_driver_wipe(&old);
    session_end(k); /* one replacement per recovery login */
    if (st == GB_OK)
        report(k, EV_WRAPPER_REPLACED, SEV_MEDIUM, d, "phone wrapper replaced");
    return st;
}

/* The owner's PIN, fob and phone share authorise removal and handover. */
static gb_status_t check_owner(keyd_t *k, const gb_owner_req_t *q)
{
    if (k->hdr.owner == 0u)
        return GB_ENOENT;
    gb_key_t vkey;
    uint32_t left = 0, lock_s = 0;
    const gb_status_t st = authenticate(k, k->hdr.owner, GB_WRAP_PHONE, q->owner_pin, q->fob_id,
                                        q->owner_share, &vkey, &left, &lock_s);
    gb_key_wipe(&vkey);
    return st;
}

static gb_status_t do_remove(keyd_t *k, const gb_owner_req_t *q, gb_erase_rep_t *r)
{
    gb_status_t st = check_owner(k, q);
    if (st != GB_OK)
        return st;
    if (q->target == k->hdr.owner)
        return GB_EINVAL; /* the owner leaves only through handover */
    ks_driver_t s;
    const gb_status_t ls = ks_load_driver(&k->env.ks, q->target, &s);
    const bool enrolled = ls == GB_OK && s.enrolled;
    ks_driver_wipe(&s);
    if (ls != GB_OK && ls != GB_ENOENT && ls != GB_ECRYPTO)
        return ls; /* the slot could not be read: say so, never "removed" */
    if (k->active == q->target) {
        st = lock_active(k);
        if (st != GB_OK)
            return GB_EBUSY;
    }
    /* Erase the wrappers first: once they are gone the vault key is gone,
     * so a vault left behind by a failed destroy is unreadable. A corrupt
     * slot is erased the same way, and so is the empty version an erase cut
     * short leaves (its other copy may still hold the wrappers); erasing is
     * safe to repeat. Only a slot that is all zero is skipped. */
    if (ls != GB_ENOENT) {
        st = ks_erase_slot(&k->env.ks, q->target);
        if (st != GB_OK)
            return st;
        k->lockout_until[q->target] = 0;
        if (enrolled || ls == GB_ECRYPTO)
            report(k, EV_DRIVER_REMOVED, SEV_MEDIUM, q->target, "wrappers erased by owner");
    }
    /* Also the retry path after a failed destroy: the slot is empty by then
     * and vaultd answers GB_ENOENT if there is nothing left to destroy. The
     * wrappers are gone and so is the vault, so the removal stands: GB_OK
     * with no new certificate (the first try's is in the audit log). A
     * driver that never existed is just as removed. */
    st = k->env.vault.destroy(k->env.vault.ctx, q->target, r);
    if (st == GB_ENOENT) {
        r->count = 0;
        r->first_seq = 0;
        st = GB_OK;
    }
    return st;
}

static gb_status_t do_handover(keyd_t *k, const gb_owner_req_t *q, gb_erase_rep_t *r)
{
    gb_status_t st = check_owner(k, q); /* step 1 */
    if (st != GB_OK)
        return st;
    /* step 2: from here a restart resumes. A failed store is rolled back;
     * if the rollback fails too, the handover may have begun on disk, so
     * memory takes it as begun: never NORMAL while the disk may say
     * otherwise. Everything is then refused until a retry finishes it. */
    ks_header_t next = k->hdr;
    next.state = KS_HANDOVER_STARTED;
    st = commit_header(k, &next, true);
    ks_header_wipe(&next);
    if (st != GB_OK)
        return st;
    return finish_handover(k, r); /* steps 3 and 4 */
}

static gb_status_t do_list(const keyd_t *k, gb_drivers_rep_t *r)
{
    bool owner_seen = false;
    for (gb_driver_id_t d = 1; d <= GB_MAX_DRIVERS; d++) {
        ks_driver_t s;
        const gb_status_t st = ks_load_driver(&k->env.ks, d, &s);
        const bool enrolled = st == GB_OK && s.enrolled;
        ks_driver_wipe(&s);
        if (enrolled) { /* a corrupt slot is left out; the owner can remove it */
            r->ids[r->count++] = d;
            owner_seen = owner_seen || d == k->hdr.owner;
        }
    }
    if (k->hdr.owner != 0u && !owner_seen) {
        memset(r, 0, sizeof *r); /* owner slot unreadable: no list is honest */
        return GB_ECRYPTO;
    }
    r->owner = r->count > 0u ? k->hdr.owner : 0u;
    return GB_OK;
}

gb_status_t keyd_handle(keyd_t *k, uint8_t sub, gb_msg_t *req, gb_msg_t *rep)
{
    if (req == NULL)
        return GB_EINVAL;
    const struct gbrm_cmd *c = gbrm_lookup(sub);
    if (k == NULL || rep == NULL || c == NULL || c->path != GB_PATH_KEYD ||
        req->u.h.type != c->req_type || gbp_check(req) != GB_OK) {
        /* the shape check again: nothing below uses an unchecked field */
        OPENSSL_cleanse(req, sizeof *req);
        return GB_EINVAL;
    }
    (void)gbp_init(rep, c->rep_type);
    const gb_hdr_t hdr = rep->u.h;

    gb_status_t st;
    const bool lock_only = sub == GB_SUB_KEYD_LOGOUT || sub == GB_SUB_KEYD_IGNITION_OFF;
    if (lock_only && (k->broken || k->erase_pending || k->hdr.state != KS_NORMAL)) {
        /* Locking is always allowed: whatever else keyd refuses, it never
         * refuses to close a vault. */
        st = lock_all(k);
        if (st == GB_OK)
            vault_closed(k);
    } else if (k->broken)
        st = GB_ECRYPTO;
    else if (k->hdr.state == KS_HANDOVER_STARTED && sub == GB_SUB_KEYD_HANDOVER)
        /* The owner already authorised it and the owner slot may be gone:
         * a retry only finishes the erase. */
        st = finish_handover(k, &rep->u.erase_rep);
    else if (k->erase_pending || k->hdr.state != KS_NORMAL ||
             /* a vault may still be open from before this start */
             (settle_lock(k) != GB_OK && sub != GB_SUB_KEYD_LIST))
        st = GB_EBUSY; /* mid-handover or erase pending: refuse everything */
    else {
        switch (sub) {
        case GB_SUB_KEYD_LOGIN:
            st = do_login(k, &req->u.login_req, &rep->u.login_rep);
            break;
        case GB_SUB_KEYD_LOGOUT:
            /* That driver's vault, even if keyd does not think it open */
            if (req->u.driver_req.driver == k->active)
                st = lock_active(k);
            else
                st = k->env.vault.lock(k->env.vault.ctx, req->u.driver_req.driver);
            break;
        case GB_SUB_KEYD_ENROL:
            st = do_enrol(k, &req->u.enrol_req, &rep->u.enrol_rep);
            break;
        case GB_SUB_KEYD_REPLACE_PHONE:
            st = do_replace_phone(k, &req->u.share_req);
            break;
        case GB_SUB_KEYD_REMOVE_DRIVER:
            st = do_remove(k, &req->u.owner_req, &rep->u.erase_rep);
            break;
        case GB_SUB_KEYD_HANDOVER:
            st = do_handover(k, &req->u.owner_req, &rep->u.erase_rep);
            break;
        case GB_SUB_KEYD_IGNITION_OFF: {
            /* Every vault, not only the one keyd knows is open; reported
             * only once vaultd has said so for each. */
            const gb_driver_id_t was = k->active;
            st = lock_all(k);
            if (st == GB_OK) {
                vault_closed(k);
                report(k, EV_IGNITION_OFF, SEV_INFO, was, "every vault locked");
            }
            break;
        }
        case GB_SUB_KEYD_LIST:
            st = do_list(k, &rep->u.drivers_rep);
            break;
        default:
            st = GB_EINVAL;
            break;
        }
    }

    rep->u.h = hdr; /* no handler or vault client may change the reply type */
    /* An error reply carries nothing but its status (and login counters). */
    if (st != GB_OK) {
        gb_login_rep_t keep = rep->u.login_rep;
        (void)gbp_init(rep, c->rep_type);
        if (c->rep_type == GB_MT_LOGIN_REP) {
            rep->u.login_rep.attempts_left = keep.attempts_left;
            rep->u.login_rep.lockout_s = st == GB_ELOCKOUT ? keep.lockout_s : 0u;
        }
    }
    switch (c->rep_type) {
    case GB_MT_STATUS_REP:
        rep->u.status_rep.st = st;
        break;
    case GB_MT_LOGIN_REP:
        rep->u.login_rep.st = st;
        break;
    case GB_MT_ENROL_REP:
        rep->u.enrol_rep.st = st;
        break;
    case GB_MT_ERASE_REP:
        rep->u.erase_rep.st = st;
        break;
    default: /* GB_MT_DRIVERS_REP has no status field; an error reply is an empty list */
        break;
    }
    OPENSSL_cleanse(req, sizeof *req); /* PINs, shares and fob IDs end here */
    return st;
}
