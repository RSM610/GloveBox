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
    gb_status_t st = k->env.vault.destroy_all(k->env.vault.ctx, rep);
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
    st = ks_store_header(&k->env.ks, &next);
    if (st == GB_OK)
        k->hdr = next;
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

    gb_status_t st = ks_load_header(&k->env.ks, &k->hdr);
    if (st == GB_ENOENT) { /* first boot, or first start after the erase step */
        /* Both leave every driver slot zero. A zero header beside a used
         * slot is damage or tampering, not a first boot. */
        for (gb_driver_id_t d = 1; d <= GB_MAX_DRIVERS && st == GB_ENOENT; d++) {
            ks_driver_t r;
            if (ks_load_driver(&k->env.ks, d, &r) != GB_ENOENT)
                st = GB_ECRYPTO;
            ks_driver_wipe(&r);
        }
    }
    if (st == GB_ENOENT) {
        k->hdr.epoch = 1;
        k->hdr.state = KS_NORMAL;
        k->hdr.owner = 0;
        st = gbc_random(k->hdr.device_secret, sizeof k->hdr.device_secret);
        if (st == GB_OK)
            st = store_header(k);
    }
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
        k->broken = true; /* owner record points at no driver */
        return GB_ECRYPTO;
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
    session_end(k);
    ks_header_wipe(&k->hdr);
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
        return st == GB_ECRYPTO ? GB_ECRYPTO : GB_ENOENT;
    }
    const uint8_t *blob = kind == GB_WRAP_PHONE ? r.phone : r.recovery;
    const uint32_t blob_len = kind == GB_WRAP_PHONE ? r.phone_len : r.recovery_len;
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

    gb_key_t kek;
    st = gbc_derive_kek(pin, fob, secret, k->hdr.device_secret, d, kind, &k->env.scrypt, &kek);
    if (st == GB_OK) {
        const gbc_wrap_ctx_t ctx = {d, kind, k->hdr.epoch};
        st = gbc_unwrap(&kek, &ctx, blob, blob_len, vkey);
    }
    gb_key_wipe(&kek);

    if (st == GB_OK || st == GB_EINVAL) {
        /* Right credentials, or malformed ones that were never a guess:
         * put the counter back (to 0 on success). */
        r.fail_count = st == GB_OK ? 0u : before;
        const gb_status_t ws = ks_store_driver(&k->env.ks, d, &r);
        ks_driver_wipe(&r);
        if (st == GB_EINVAL)
            return GB_EINVAL; /* the stored count stays higher if ws failed: safe side */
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
    if (st == GB_OK) {
        k->active = 0;
        session_end(k);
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
        return st;
    }
    k->active = q->driver;
    if (q->wrapper == GB_WRAP_RECOVERY) { /* allows KEYD_REPLACE_PHONE */
        k->session.via_recovery = true;
        memcpy(k->session.pin, q->pin, sizeof k->session.pin);
        memcpy(k->session.fob, q->fob_id, sizeof k->session.fob);
        k->session.vkey = vkey;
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

static gb_status_t do_enrol(keyd_t *k, const gb_enrol_req_t *q, gb_enrol_rep_t *r)
{
    const bool first = k->hdr.owner == 0u;
    if (!first && k->active != k->hdr.owner)
        return GB_EPERM; /* later drivers need the owner logged in */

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
    if (st == GB_OK)
        st = gbc_recovery_encode(rec, r->recovery_code);
    if (st == GB_OK)
        st = k->env.vault.create(k->env.vault.ctx, d, &vkey);
    if (st == GB_EBUSY) {
        /* A vault for a slot the keystore holds no wrapper for: left by an
         * undone enrolment whose destroy failed. No key can ever open it,
         * so it is destroyed (with its certificate) and made fresh. */
        gb_erase_rep_t er;
        st = k->env.vault.destroy(k->env.vault.ctx, d, &er);
        if (st == GB_OK) {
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
        k->hdr.owner = d;
        st = store_header(k);
    }
    if (st != GB_OK && created) {
        /* Undo all of it: the caller never gets the recovery code, so a
         * half-made driver could only ever be a locked-out orphan. */
        if (first)
            k->hdr.owner = 0;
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
        return GB_EPERM; /* only right after a recovery-code login */
    const gb_driver_id_t d = k->active;
    ks_driver_t s;
    gb_status_t st = ks_load_driver(&k->env.ks, d, &s);
    if (st == GB_OK)
        st = wrap_with(k, d, GB_WRAP_PHONE, k->session.pin, k->session.fob, q->new_phone_share,
                       &k->session.vkey, s.phone, &s.phone_len);
    if (st == GB_OK)
        st = ks_store_driver(&k->env.ks, d, &s); /* overwrites the old phone wrapper */
    ks_driver_wipe(&s);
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
    if (k->active == q->target) {
        st = lock_active(k);
        if (st != GB_OK)
            return GB_EBUSY;
    }
    /* Erase the wrappers first: once they are gone the vault key is gone,
     * so a vault left behind by a failed destroy is unreadable. A corrupt
     * slot is erased the same way. */
    if (enrolled || ls == GB_ECRYPTO) {
        st = ks_erase_slot(&k->env.ks, q->target);
        if (st != GB_OK)
            return st;
        k->lockout_until[q->target] = 0;
        report(k, EV_DRIVER_REMOVED, SEV_MEDIUM, q->target, "wrappers erased by owner");
    }
    /* Also the retry path after a failed destroy: the slot is empty by then
     * and vaultd answers GB_ENOENT if there is nothing left to destroy. */
    return k->env.vault.destroy(k->env.vault.ctx, q->target, r);
}

static gb_status_t do_handover(keyd_t *k, const gb_owner_req_t *q, gb_erase_rep_t *r)
{
    gb_status_t st = check_owner(k, q); /* step 1 */
    if (st != GB_OK)
        return st;
    k->hdr.state = KS_HANDOVER_STARTED; /* step 2: from here a restart resumes */
    st = store_header(k);
    if (st != GB_OK) {
        k->hdr.state = KS_NORMAL;
        return st;
    }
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
    if (k->broken)
        st = GB_ECRYPTO;
    else if (k->hdr.state == KS_HANDOVER_STARTED && sub == GB_SUB_KEYD_HANDOVER)
        /* The owner already authorised it and the owner slot may be gone:
         * a retry only finishes the erase. */
        st = finish_handover(k, &rep->u.erase_rep);
    else if (k->erase_pending || k->hdr.state != KS_NORMAL)
        st = GB_EBUSY; /* mid-handover or erase pending: refuse everything */
    else {
        switch (sub) {
        case GB_SUB_KEYD_LOGIN:
            st = do_login(k, &req->u.login_req, &rep->u.login_rep);
            break;
        case GB_SUB_KEYD_LOGOUT:
            st = req->u.driver_req.driver == k->active ? lock_active(k) : GB_ENOENT;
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
            const gb_driver_id_t was = k->active;
            st = lock_active(k);
            if (st == GB_OK)
                report(k, EV_IGNITION_OFF, SEV_INFO, was, "vault locked");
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
