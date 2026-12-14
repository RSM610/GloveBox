/*
 * vaultd_core.c - vaultd logic (M5; tab 3 B0-BB, tab 4 state machine, tab 5
 * vault permissions). Each vault is an encryption domain; inside it records
 * are sealed with AES-256-GCM under the driver's record key, held only in
 * memory while the vault is open (vaultd.h).
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "vaultd.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/crypto.h>

#include "vault_store.h"

/* Domain-separation labels for everything sealed or hashed here. */
static const char LABEL_CHECK[] = "GBX-VCHK-v1";
static const char LABEL_RNAME[] = "GBX-RNAME-v1";
static const char LABEL_REC[] = "GBX-REC-v1";
/* HKDF info strings: the two jobs of a vault key */
static const char INFO_DOMAIN[] = "GBX-DOMAIN-MASTER-v1";
static const char INFO_RECORD[] = "GBX-RECORD-KEY-v1";

#define VKEY_LEN   GBC_KEY_LEN /* keyd's vault keys are 32 bytes (S1) */
#define CHECK_PT   4u          /* the driver id */
#define CHECK_MAX  (CHECK_PT + GBC_NONCE_LEN + GBC_TAG_LEN)
#define STORED_MAX (GB_MAX_NAME + GB_MAX_NAME) /* "<type>/<key>" for tokens */
#define REC_PT_MAX (4u + STORED_MAX + GB_MAX_REC)
#define REC_MAX    (REC_PT_MAX + GBC_NONCE_LEN + GBC_TAG_LEN)

static const char *const CLASS_NAME[GB_CLASS_COUNT + 1u] = {NULL,      "contacts", "nav",
                                                            "devices", "tokens",   "prefs"};

static void put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static uint32_t get32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static uint64_t now(const vaultd_t *v)
{
    return v->env.now_ms(v->env.clock_ctx);
}

static void report(const vaultd_t *v, uint32_t type, uint32_t sev, gb_driver_id_t d,
                   const char *detail)
{
    if (v->env.events.report != NULL)
        v->env.events.report(v->env.events.ctx, type, sev, d, detail);
}

/* Hard-lock domain d. A lock that fails is owed and retried by the tick,
 * and said once: the record key is gone either way, but the files stay
 * readable by vaultd's user until the domain locks. */
static void domain_lock(vaultd_t *v, gb_driver_id_t d)
{
    const gb_status_t st = v->env.domain.lock(v->env.domain.ctx, d);
    if (st == GB_OK) {
        v->lock_owed[d] = false;
        return;
    }
    if (!v->lock_owed[d])
        report(v, EV_SELF_LOCK, SEV_HIGH, d, "encryption domain did not lock: retrying");
    v->lock_owed[d] = true;
}

/* Try every owed lock but `except`'s again; true when one still fails. */
static bool others_owed(vaultd_t *v, gb_driver_id_t except)
{
    bool owed = false;
    for (gb_driver_id_t d = 1; d <= GB_MAX_DRIVERS; d++) {
        if (d == except || !v->lock_owed[d])
            continue;
        domain_lock(v, d);
        owed = owed || v->lock_owed[d];
    }
    return owed;
}

static void lock_active(vaultd_t *v)
{
    gb_key_wipe(&v->rkey);
    if (v->active != 0u)
        domain_lock(v, v->active);
    v->active = 0;
}

/* The vault key's two jobs (tab 4, S1): the domain's master key, as long as
 * the filesystem wants it, and the record key. Salted with the device id
 * and bound to the driver, so no two vaults share a key. */
static gb_status_t split_key(const vaultd_t *v, gb_driver_id_t d, const gb_key_t *vkey,
                             gb_key_t *master, gb_key_t *rkey)
{
    uint8_t info[sizeof INFO_DOMAIN + sizeof INFO_RECORD + 4u];
    const size_t ms = v->env.domain.key_size(v->env.domain.ctx);
    memcpy(info, INFO_DOMAIN, sizeof INFO_DOMAIN - 1u);
    put32(info + sizeof INFO_DOMAIN - 1u, d);
    gb_status_t st = gbc_hkdf_sha256(vkey, v->env.device_id, sizeof v->env.device_id, info,
                                     sizeof INFO_DOMAIN - 1u + 4u, master, ms);
    memcpy(info, INFO_RECORD, sizeof INFO_RECORD - 1u);
    put32(info + sizeof INFO_RECORD - 1u, d);
    if (st == GB_OK)
        st = gbc_hkdf_sha256(vkey, v->env.device_id, sizeof v->env.device_id, info,
                             sizeof INFO_RECORD - 1u + 4u, rkey, GBC_KEY_LEN);
    if (st != GB_OK) {
        gb_key_wipe(master);
        gb_key_wipe(rkey);
    }
    return st;
}

static gb_status_t assign_dir(void *ctx, const char *dir);

/* LOCKDOWN: every vault locked, the flag written to the state file. A failed
 * write still leaves LOCKDOWN on in memory. */
/* The state file is written on the way into LOCKDOWN only, or again while
 * an earlier write is still owed (audit #10: not on every BLIND or GAP
 * heartbeat, which would rewrite it twice a second for as long as the
 * monitor stays blind). A failed write is retried from vaultd_tick. Memory
 * is in LOCKDOWN either way, and every start is LOCKDOWN anyway. */
static gb_status_t enter_lockdown(vaultd_t *v, uint32_t ev, const char *why)
{
    lock_active(v);
    const bool was = v->lockdown;
    v->lockdown = true;
    v->hb_since_lockdown = false; /* heartbeats from before do not count */
    gb_status_t st = GB_OK;
    if (!was || v->state_owed) {
        st = vs_state_write(v->env.root, true);
        v->state_owed = st != GB_OK;
    }
    if (!was)
        report(v, ev, SEV_HIGH, 0, why);
    return st;
}

/* Heartbeat fresh and HEALTHY or SUSPECT. A clock that went backwards counts
 * as stale. */
static bool heartbeat_fresh(const vaultd_t *v)
{
    if (!v->have_hb || v->hb_state == GB_MON_BLIND || v->hb_state == GB_MON_GAP)
        return false;
    const uint64_t t = now(v);
    const uint64_t limit = (uint64_t)VAULTD_HB_MISSES * v->env.hb_period_ms;
    return t >= v->hb_at_ms && t - v->hb_at_ms <= limit;
}

static gb_status_t sign_erase_cert(vaultd_t *v, gb_driver_id_t d, uint64_t *seq, bool clear);

void vaultd_tick(vaultd_t *v)
{
    if (v == NULL || v->broken)
        return;
    if (!v->lockdown && !heartbeat_fresh(v))
        (void)enter_lockdown(v, EV_SELF_LOCK, "sentryd heartbeat missing");
    if (v->lockdown && v->state_owed)
        v->state_owed = vs_state_write(v->env.root, true) != GB_OK;
    for (gb_driver_id_t d = 1; d <= GB_MAX_DRIVERS; d++)
        if (v->lock_owed[d] && d != v->active)
            domain_lock(v, d);
    /* Certificates owed by a destroy that no caller will retry (cut off by
     * a restart). A DESTROY_ALL run in progress, even one begun before a
     * restart, is left to keyd's retry, whose reply must count them. */
    if (v->run_active)
        return;
    for (gb_driver_id_t d = 1; d <= GB_MAX_DRIVERS; d++) {
        uint64_t seq = 0;
        if (v->cert_owed[d] && sign_erase_cert(v, d, &seq, true) != GB_OK)
            break; /* auditd down: try again next tick */
    }
}

/* ---- check value: proves a key belongs to a vault ---- */

static void check_aad(uint8_t aad[sizeof LABEL_CHECK + 3u], gb_driver_id_t d)
{
    memcpy(aad, LABEL_CHECK, sizeof LABEL_CHECK - 1u);
    put32(aad + sizeof LABEL_CHECK - 1u, d);
}

static gb_status_t key_from_req(const gb_vkey_req_t *q, gb_key_t *k)
{
    if (q->key_len != VKEY_LEN)
        return GB_EINVAL; /* 64-byte XTS keys belong to the native path */
    memcpy(k->b, q->vkey, VKEY_LEN);
    k->len = VKEY_LEN;
    return GB_OK;
}

static gb_status_t key_opens_vault(const vaultd_t *v, gb_driver_id_t d, const gb_key_t *k)
{
    uint8_t blob[CHECK_MAX + 1u], pt[CHECK_MAX], aad[sizeof LABEL_CHECK + 3u];
    size_t n = 0, m = 0;
    gb_status_t st = vs_read_check(v->env.root, d, blob, sizeof blob, &n);
    if (st == GB_ENOENT)
        return GB_ENOENT;
    if (st != GB_OK)
        return st;
    check_aad(aad, d);
    st = gbc_open(k, aad, sizeof aad, blob, n, pt, sizeof pt, &m);
    if (st == GB_OK && (m != CHECK_PT || get32(pt) != d))
        st = GB_ECRYPTO;
    OPENSSL_cleanse(pt, sizeof pt);
    /* a resource failure (GB_EBUSY) is not a wrong key: it must not close
     * the open vault */
    return st == GB_OK || st == GB_EBUSY ? st : GB_ECRYPTO;
}

/* ---- admin commands (keyd, sentryd) ---- */

typedef struct {
    vaultd_t *v;
    gb_driver_id_t d;
} assign_ctx_t;

/* the ops table fixes this callback's signature */
/* cppcheck-suppress constParameterCallback */
static gb_status_t assign_dir(void *ctx, const char *dir)
{
    const assign_ctx_t *a = ctx;
    return a->v->env.domain.assign(a->v->env.domain.ctx, a->d, dir);
}

static gb_status_t do_create(vaultd_t *v, const gb_vkey_req_t *q)
{
    const gb_driver_id_t d = q->driver;
    if (v->exists[d])
        return GB_EBUSY;
    gb_key_t k, master, rkey;
    memset(&master, 0, sizeof master);
    memset(&rkey, 0, sizeof rkey);
    gb_status_t st = key_from_req(q, &k);
    if (st == GB_OK)
        st = split_key(v, d, &k, &master, &rkey);
    gb_key_wipe(&k);
    uint8_t pt[CHECK_PT], aad[sizeof LABEL_CHECK + 3u], blob[CHECK_MAX];
    size_t n = 0;
    put32(pt, d);
    check_aad(aad, d);
    if (st == GB_OK)
        st = gbc_seal(&rkey, aad, sizeof aad, pt, sizeof pt, blob, sizeof blob, &n);
    gb_key_wipe(&rkey);
    /* A domain with this number and no vault is what a create cut off
     * part way leaves: it never held anything usable. The disk is asked
     * first, so a vault the table missed is never crypto-erased here. */
    if (st == GB_OK) {
        bool ex[GB_MAX_DRIVERS + 1u], dead[GB_MAX_DRIVERS + 1u];
        st = vs_scan(v->env.root, ex, dead);
        if (st == GB_OK && ex[d])
            st = GB_EBUSY; /* a <ddd>.dead marker is an erase done, its domain gone */
    }
    if (st == GB_OK) {
        st = v->env.domain.remove(v->env.domain.ctx, d);
        if (st == GB_ENOENT)
            st = GB_OK;
    }
    if (st == GB_OK)
        st = v->env.domain.add(v->env.domain.ctx, d, &master);
    gb_key_wipe(&master);
    if (st != GB_OK)
        return st;
    assign_ctx_t a = {v, d};
    st = vs_create_in(v->env.root, d, blob, n, assign_dir, &a);
    if (st != GB_OK) {
        /* nothing in it; a domain that will not go is at least locked */
        if (v->env.domain.remove(v->env.domain.ctx, d) != GB_OK)
            domain_lock(v, d);
        return st;
    }
    v->exists[d] = true;
    domain_lock(v, d); /* created locked: the keys are not kept */
    return GB_OK;
}

static gb_status_t do_unlock(vaultd_t *v, const gb_vkey_req_t *q)
{
    if (!v->exists[q->driver])
        return GB_ENOENT;
    /* the watchdog first: a stalled monitor means LOCKDOWN, whatever the
     * last tick saw */
    if (!v->lockdown && !heartbeat_fresh(v))
        (void)enter_lockdown(v, EV_SELF_LOCK, "sentryd heartbeat missing");
    if (v->lockdown) {
        /* Leaving LOCKDOWN needs a fresh login and a HEALTHY monitor. */
        if ((q->flags & GB_F_REAUTH) == 0u || !v->hb_since_lockdown || !heartbeat_fresh(v) ||
            v->hb_state != GB_MON_HEALTHY)
            return GB_ELOCKED;
    }
    /* Outside LOCKDOWN a fresh SUSPECT monitor still lets drivers log in:
     * SUSPECT is "watch closely", not an attack, and refusing logins on it
     * would let whoever can make the monitor look SUSPECT lock every driver
     * out (TS13, SR-18). BLIND, GAP and a stale heartbeat are LOCKDOWN. */
    if (v->active != 0u && v->active != q->driver)
        return GB_EBUSY; /* keyd locks the old driver first */
    /* At most one domain open: a lock still owed for another driver is
     * tried again, and while it fails no other domain is opened. */
    if (others_owed(v, q->driver))
        return GB_EBUSY;

    gb_key_t k, master, rkey;
    memset(&master, 0, sizeof master);
    memset(&rkey, 0, sizeof rkey);
    gb_status_t st = key_from_req(q, &k);
    if (st == GB_OK)
        st = split_key(v, q->driver, &k, &master, &rkey);
    gb_key_wipe(&k);
    bool opened = false; /* this call unlocked the domain */
    if (st == GB_OK) {
        st = v->env.domain.unlock(v->env.domain.ctx, q->driver, &master);
        if (st == GB_ENOENT)
            st = GB_ECRYPTO; /* a vault without its domain: nothing to open */
        opened = st == GB_OK && v->active != q->driver;
    }
    gb_key_wipe(&master);
    if (st == GB_OK)
        st = key_opens_vault(v, q->driver, &rkey);
    if (st == GB_OK && v->lockdown) {
        st = vs_state_write(v->env.root, false);
        if (st == GB_OK) {
            v->lockdown = false;
            v->state_owed = false;
            report(v, EV_LOCKDOWN, SEV_INFO, q->driver, "cleared by a fresh login");
        }
    }
    if (st != GB_OK) {
        gb_key_wipe(&rkey);
        if (st == GB_ECRYPTO && v->active == q->driver)
            lock_active(v); /* a wrong key for the open vault closes it */
        else if (opened)
            domain_lock(v, q->driver); /* never left open by a failed unlock */
        return st;
    }
    gb_key_wipe(&v->rkey);
    v->rkey = rkey;
    gb_key_wipe(&rkey);
    v->active = q->driver;
    v->lock_owed[q->driver] = false;
    return GB_OK;
}

/* A lock that did not take is no lock: keyd must not go on to open
 * another vault (the tick keeps trying; GB_EBUSY until it works). */
static gb_status_t do_lock(vaultd_t *v, gb_driver_id_t d)
{
    if (!v->exists[d])
        return GB_ENOENT;
    if (v->active == d)
        lock_active(v);
    else
        domain_lock(v, d); /* whatever state it is in, locked from here */
    return v->lock_owed[d] ? GB_EBUSY : GB_OK;
}

/* Ask auditd to sign the erase certificate for d. Once signed, the
 * <ddd>.dead marker goes; if removing it fails, the next start signs a
 * second certificate for the same erase, never none. */
/* Sign d's erase certificate. clear: drop the <ddd>.dead marker at once;
 * a DESTROY_ALL run clears it only after its run file counts d. */
static gb_status_t sign_erase_cert(vaultd_t *v, gb_driver_id_t d, uint64_t *seq, bool clear)
{
    gb_msg_t m;
    (void)gbp_init(&m, GB_MT_ERASE_CERT);
    gb_erase_cert_t c = m.u.erase_cert;
    memcpy(c.body.device_id, v->env.device_id, sizeof c.body.device_id);
    c.body.epoch = v->env.epoch;
    c.body.driver = d;
    c.body.domain = d; /* tab 4: encryption domain N = driver id */
    c.body.boot = v->env.boot;
    c.body.time_ns = now(v) * 1000000u;
    gb_status_t st = gbc_random(c.body.nonce, sizeof c.body.nonce);
    if (st == GB_OK)
        st = v->env.audit.sign_cert(v->env.audit.ctx, &c);
    if (st == GB_OK && c.seq == 0u)
        st = GB_EBUSY; /* auditd did not log it */
    if (st != GB_OK)
        return st;
    *seq = c.seq;
    if (clear) {
        v->cert_owed[d] = false;
        (void)vs_dead_clear(v->env.root, d);
    }
    return GB_OK;
}

/* Destroy one vault and get its certificate. A retry finishes whatever an
 * earlier call, or a crash, left: files to remove or a certificate. */
static gb_status_t destroy_one(vaultd_t *v, gb_driver_id_t d, uint64_t *seq, bool clear)
{
    if (!v->exists[d] && !v->cert_owed[d])
        return GB_ENOENT; /* nothing to destroy */
    if (v->exists[d] && v->cert_owed[d]) {
        /* An earlier erase of this id still owes its certificate: sign it
         * first, so two erases never share one certificate. */
        uint64_t earlier = 0;
        const gb_status_t es = sign_erase_cert(v, d, &earlier, true);
        if (es != GB_OK)
            return es;
    }
    if (v->active == d)
        lock_active(v);
    /* The domain first: once its keys are gone, nothing left on the medium
     * can be read, whatever happens to the files (crypto-erase). */
    gb_status_t rs = v->env.domain.remove(v->env.domain.ctx, d);
    if (rs != GB_OK && rs != GB_ENOENT)
        return rs;
    v->lock_owed[d] = false;
    const gb_status_t st = vs_destroy(v->env.root, d);
    if (st != GB_OK && st != GB_ENOENT) {
        bool ex[GB_MAX_DRIVERS + 1u], dead[GB_MAX_DRIVERS + 1u];
        if (vs_scan(v->env.root, ex, dead) == GB_OK) {
            v->exists[d] = ex[d];
            v->cert_owed[d] = dead[d];
        }
        return st;
    }
    v->exists[d] = false;
    v->cert_owed[d] = true;
    return sign_erase_cert(v, d, seq, clear);
}

static gb_status_t do_destroy(vaultd_t *v, gb_driver_id_t d, gb_erase_rep_t *r)
{
    uint64_t seq = 0;
    const gb_status_t st = destroy_one(v, d, &seq, true);
    if (st == GB_OK) {
        r->count = 1;
        r->first_seq = seq;
    }
    return st;
}

static gb_status_t save_run(const vaultd_t *v)
{
    return vs_run_write(v->env.root, &v->run);
}

/* Handover step 3. keyd retries a failed call; the totals cover the whole
 * run, across retries and restarts (the run file), so the reply that
 * finally succeeds reports every vault erased. */
static gb_status_t do_destroy_all(vaultd_t *v, gb_erase_rep_t *r)
{
    lock_active(v); /* nothing stays open while the run goes on, or after it stops part way */
    gb_status_t st;
    if (!v->run_active) {
        st = save_run(v); /* before the first erase: tick keeps its hands off */
        if (st != GB_OK)
            return st;
        v->run_active = true;
    }
    for (gb_driver_id_t d = 1; d <= GB_MAX_DRIVERS; d++) {
        if (!v->exists[d] && !v->cert_owed[d])
            continue;
        if (((unsigned)v->run.done[d / 8u] >> (d % 8u) & 1u) != 0u) {
            /* counted and signed already; its run-file save failed last
             * time: save again, then the marker goes */
            st = save_run(v);
            if (st != GB_OK)
                return st;
            v->cert_owed[d] = false;
            (void)vs_dead_clear(v->env.root, d);
            continue;
        }
        uint64_t seq = 0;
        st = destroy_one(v, d, &seq, false); /* the marker stays for now */
        if (st != GB_OK)
            return st;
        if (v->run.count == 0u)
            v->run.first_seq = seq;
        v->run.count++;
        v->run.done[d / 8u] |= (uint8_t)(1u << (d % 8u));
        /* counted on disk first, then the marker goes: a restart in between
         * finds d counted and only clears its marker (vaultd_init) */
        st = save_run(v);
        if (st != GB_OK)
            return st; /* the retry still has the count in memory */
        v->cert_owed[d] = false;
        (void)vs_dead_clear(v->env.root, d);
    }
    st = vs_run_clear(v->env.root);
    if (st != GB_OK)
        return st;
    r->count = v->run.count;
    r->first_seq = v->run.first_seq;
    v->run_active = false;
    memset(&v->run, 0, sizeof v->run);
    return GB_OK;
}

static gb_status_t do_heartbeat(vaultd_t *v, const gb_heartbeat_t *q)
{
    v->have_hb = true;
    v->hb_state = q->state;
    v->hb_at_ms = now(v);
    if (q->state == GB_MON_BLIND || q->state == GB_MON_GAP)
        (void)enter_lockdown(v, EV_LOCKDOWN,
                             q->state == GB_MON_BLIND ? "sentryd blind" : "sentryd event gap");
    else
        v->hb_since_lockdown = true;
    return GB_OK;
}

static gb_status_t do_lockdown(vaultd_t *v, const gb_lockdown_req_t *q)
{
    char why[80];
    (void)snprintf(why, sizeof why, "ordered by sentryd: reason %u, event %llu",
                   (unsigned)q->reason, (unsigned long long)q->event_seq);
    return enter_lockdown(v, EV_LOCKDOWN, why);
}

/* ---- data commands (apps) ---- */

/* The record's name as stored: tokens are kept per app type. */
static gb_status_t stored_name(const vaultd_caller_t *c, uint32_t cls, const char *key,
                               char out[STORED_MAX])
{
    const int n = cls == GB_CLASS_TOKENS ? snprintf(out, STORED_MAX, "%s/%s", c->type, key)
                                         : snprintf(out, STORED_MAX, "%s", key);
    return (n < 0 || (size_t)n >= STORED_MAX) ? GB_EINVAL : GB_OK;
}

/* File name = hex SHA-256(label || record key || driver || class || name): it
 * says nothing about the name without the key. */
static gb_status_t file_name(const vaultd_t *v, uint32_t cls, const char *name,
                             char out[VS_NAME_LEN + 1u])
{
    uint8_t buf[sizeof LABEL_RNAME + GBC_KEY_MAX + 8u + STORED_MAX], h[GBC_SHA256_LEN];
    const size_t nl = strlen(name);
    size_t p = 0;
    memcpy(buf, LABEL_RNAME, sizeof LABEL_RNAME - 1u);
    p += sizeof LABEL_RNAME - 1u;
    memcpy(buf + p, v->rkey.b, v->rkey.len);
    p += v->rkey.len;
    put32(buf + p, v->active);
    put32(buf + p + 4u, cls);
    p += 8u;
    /* binary buffer: the name is hashed by length, not by its NUL */
    memcpy(buf + p, name, nl); // NOLINT(bugprone-not-null-terminated-result)
    p += nl;
    const gb_status_t st = gbc_sha256(buf, p, h);
    OPENSSL_cleanse(buf, sizeof buf);
    if (st != GB_OK)
        return st;
    static const char HEX[] = "0123456789abcdef";
    for (size_t i = 0; i < sizeof h; i++) {
        out[2u * i] = HEX[h[i] >> 4];
        out[2u * i + 1u] = HEX[h[i] & 15u];
    }
    out[VS_NAME_LEN] = '\0';
    return GB_OK;
}

static void rec_aad(uint8_t aad[sizeof LABEL_REC - 1u + 8u + VS_NAME_LEN], gb_driver_id_t d,
                    uint32_t cls, const char *fname)
{
    memcpy(aad, LABEL_REC, sizeof LABEL_REC - 1u);
    put32(aad + sizeof LABEL_REC - 1u, d);
    put32(aad + sizeof LABEL_REC - 1u + 4u, cls);
    memcpy(aad + sizeof LABEL_REC - 1u + 8u, fname, VS_NAME_LEN);
}

#define REC_AAD_LEN (sizeof LABEL_REC - 1u + 8u + VS_NAME_LEN)

/* Open one record file into pt; check the name inside matches `want` (when
 * not NULL). pt = u32 name_len || name || value. */
static gb_status_t open_record(const vaultd_t *v, uint32_t cls, const char *fname,
                               uint8_t pt[REC_PT_MAX], size_t *pt_len)
{
    uint8_t blob[REC_MAX + 1u], aad[REC_AAD_LEN];
    size_t n = 0;
    gb_status_t st = vs_get(v->env.root, v->active, cls, fname, blob, sizeof blob, &n);
    if (st != GB_OK)
        return st;
    rec_aad(aad, v->active, cls, fname);
    st = gbc_open(&v->rkey, aad, sizeof aad, blob, n, pt, REC_PT_MAX, pt_len);
    if (st != GB_OK)
        return GB_ECRYPTO;
    if (*pt_len < 4u || get32(pt) == 0u || get32(pt) >= STORED_MAX || 4u + get32(pt) > *pt_len) {
        OPENSSL_cleanse(pt, REC_PT_MAX);
        return GB_ECRYPTO;
    }
    return GB_OK;
}

static bool may(const vaultd_t *v, const vaultd_caller_t *c, uint32_t cls, bool write)
{
    char perm[32];
    const int n = cls == GB_CLASS_TOKENS ? snprintf(perm, sizeof perm, "tokens_own")
                                         : snprintf(perm, sizeof perm, "%s_%s", CLASS_NAME[cls],
                                                    write ? "write" : "read");
    if (n < 0 || (size_t)n >= sizeof perm)
        return false;
    return v->env.perm.perm(v->env.perm.ctx, c, perm);
}

/* Shared gate for every data command: watchdog, permission, lock state. */
static gb_status_t data_gate(vaultd_t *v, const vaultd_caller_t *c, uint32_t cls, bool write)
{
    if (c == NULL || c->type == NULL || c->type[0] == '\0' || strchr(c->type, '/') != NULL) {
        report(v, EV_VAULT_ACCESS_DENIED, SEV_MEDIUM, v->active, "caller without a usable type");
        return GB_EPERM; /* '/' would let one type's tokens alias another's */
    }
    if (!v->lockdown && !heartbeat_fresh(v))
        (void)enter_lockdown(v, EV_SELF_LOCK, "sentryd heartbeat missing");
    if (!may(v, c, cls, write)) {
        report(v, EV_VAULT_ACCESS_DENIED, SEV_MEDIUM, v->active, c->type);
        return GB_EPERM;
    }
    if (v->lockdown || v->active == 0u)
        return GB_ELOCKED;
    return GB_OK;
}

static gb_status_t do_get(vaultd_t *v, const vaultd_caller_t *c, const gb_rec_req_t *q,
                          gb_rec_rep_t *r)
{
    char name[STORED_MAX], fname[VS_NAME_LEN + 1u];
    uint8_t pt[REC_PT_MAX];
    size_t n = 0;
    gb_status_t st = data_gate(v, c, q->cls, false);
    if (st == GB_OK)
        st = stored_name(c, q->cls, q->key, name);
    if (st == GB_OK)
        st = file_name(v, q->cls, name, fname);
    if (st == GB_OK)
        st = open_record(v, q->cls, fname, pt, &n);
    if (st == GB_OK) {
        const uint32_t nl = get32(pt);
        const size_t vl = n - 4u - nl;
        if (nl != strlen(name) || memcmp(pt + 4u, name, nl) != 0 || vl > GB_MAX_REC)
            st = GB_ECRYPTO;
        else {
            memcpy(r->val, pt + 4u + nl, vl);
            r->val_len = (uint32_t)vl;
        }
    }
    OPENSSL_cleanse(pt, sizeof pt);
    OPENSSL_cleanse(name, sizeof name);
    return st;
}

/* Count the tokens one app type holds (names start with "<type>/"). */
struct own_ctx {
    const vaultd_t *v;
    const char *prefix;
    size_t prefix_len;
    uint32_t count;
};

static gb_status_t count_owned(void *vctx, const char *fname)
{
    struct own_ctx *oc = vctx;
    uint8_t pt[REC_PT_MAX];
    size_t n = 0;
    const gb_status_t st = open_record(oc->v, GB_CLASS_TOKENS, fname, pt, &n);
    /* A record that will not open (torn write, bad sector) is skipped, not
     * fatal: one such record must not block every app's new tokens. Only a
     * cleanly opened record this app owns is counted toward its limit. */
    if (st == GB_OK && get32(pt) > oc->prefix_len &&
        memcmp(pt + 4u, oc->prefix, oc->prefix_len) == 0)
        oc->count++;
    OPENSSL_cleanse(pt, sizeof pt);
    return GB_OK;
}

/* A new record must fit under the per-class limit and, for tokens, the
 * per-app limit. Overwriting an existing record always fits. */
static gb_status_t room_for(const vaultd_t *v, const vaultd_caller_t *c, uint32_t cls,
                            const char *fname)
{
    uint8_t blob[REC_MAX + 1u];
    size_t n = 0;
    gb_status_t st = vs_get(v->env.root, v->active, cls, fname, blob, sizeof blob, &n);
    if (st != GB_ENOENT)
        return st;
    uint32_t count = 0;
    st = vs_count(v->env.root, v->active, cls, &count);
    if (st == GB_OK && count >= VAULTD_MAX_RECORDS)
        return GB_EFULL;
    if (st != GB_OK || cls != GB_CLASS_TOKENS)
        return st;
    char prefix[STORED_MAX];
    const int w = snprintf(prefix, sizeof prefix, "%s/", c->type);
    if (w < 0 || (size_t)w >= sizeof prefix)
        return GB_EINVAL;
    struct own_ctx oc = {v, prefix, (size_t)w, 0};
    st = vs_each(v->env.root, v->active, cls, count_owned, &oc);
    if (st == GB_OK && oc.count >= VAULTD_MAX_TOKENS_PER_APP)
        st = GB_EFULL;
    return st;
}

static gb_status_t do_put(vaultd_t *v, const vaultd_caller_t *c, const gb_rec_req_t *q)
{
    char name[STORED_MAX], fname[VS_NAME_LEN + 1u];
    uint8_t pt[REC_PT_MAX], blob[REC_MAX];
    size_t n = 0;
    gb_status_t st = data_gate(v, c, q->cls, true);
    if (st == GB_OK)
        st = stored_name(c, q->cls, q->key, name);
    if (st == GB_OK)
        st = file_name(v, q->cls, name, fname);
    if (st == GB_OK)
        st = room_for(v, c, q->cls, fname);
    if (st == GB_OK) {
        const uint32_t nl = (uint32_t)strlen(name);
        uint8_t aad[REC_AAD_LEN];
        put32(pt, nl);
        /* length-prefixed, not a C string */
        memcpy(pt + 4u, name, nl); // NOLINT(bugprone-not-null-terminated-result)
        memcpy(pt + 4u + nl, q->val, q->val_len);
        rec_aad(aad, v->active, q->cls, fname);
        st = gbc_seal(&v->rkey, aad, sizeof aad, pt, 4u + nl + q->val_len, blob, sizeof blob, &n);
    }
    if (st == GB_OK)
        st = vs_put(v->env.root, v->active, q->cls, fname, blob, n);
    OPENSSL_cleanse(pt, sizeof pt);
    OPENSSL_cleanse(name, sizeof name);
    return st;
}

static gb_status_t do_del(vaultd_t *v, const vaultd_caller_t *c, const gb_rec_req_t *q)
{
    char name[STORED_MAX], fname[VS_NAME_LEN + 1u];
    gb_status_t st = data_gate(v, c, q->cls, true);
    if (st == GB_OK)
        st = stored_name(c, q->cls, q->key, name);
    if (st == GB_OK)
        st = file_name(v, q->cls, name, fname);
    if (st == GB_OK)
        st = vs_del(v->env.root, v->active, q->cls, fname);
    OPENSSL_cleanse(name, sizeof name);
    return st;
}

/* VAULT_LIST collects every visible name, sorts them and returns one page. */
struct list_ctx {
    const vaultd_t *v;
    uint32_t cls;
    char prefix[STORED_MAX]; /* "<type>/" for tokens, "" otherwise */
    size_t prefix_len;
    char (*names)[GB_MAX_NAME];
    uint32_t count;
};

static gb_status_t list_one(void *vctx, const char *fname)
{
    struct list_ctx *lc = vctx;
    uint8_t pt[REC_PT_MAX];
    size_t n = 0;
    gb_status_t st = open_record(lc->v, lc->cls, fname, pt, &n);
    if (st != GB_OK)
        return st; /* a record that does not open: fail, never guess */
    const uint32_t nl = get32(pt);
    const char *name = (const char *)pt + 4u;
    if (nl >= lc->prefix_len && memcmp(name, lc->prefix, lc->prefix_len) == 0) {
        const size_t kl = nl - lc->prefix_len;
        if (kl == 0u || kl >= GB_MAX_NAME || lc->count >= VAULTD_MAX_RECORDS)
            st = GB_ECRYPTO;
        else {
            memcpy(lc->names[lc->count], name + lc->prefix_len, kl);
            lc->names[lc->count][kl] = '\0';
            lc->count++;
        }
    }
    OPENSSL_cleanse(pt, sizeof pt);
    return st;
}

static int cmp_name(const void *a, const void *b)
{
    return strcmp((const char *)a, (const char *)b);
}

static gb_status_t do_list(vaultd_t *v, const vaultd_caller_t *c, const gb_list_req_t *q,
                           gb_list_rep_t *r)
{
    gb_status_t st = data_gate(v, c, q->cls, false);
    if (st != GB_OK)
        return st;
    struct list_ctx lc;
    memset(&lc, 0, sizeof lc);
    lc.v = v;
    lc.cls = q->cls;
    if (q->cls == GB_CLASS_TOKENS) {
        const int n = snprintf(lc.prefix, sizeof lc.prefix, "%s/", c->type);
        if (n < 0 || (size_t)n >= sizeof lc.prefix)
            return GB_EINVAL;
        lc.prefix_len = (size_t)n;
    }
    lc.names = calloc(VAULTD_MAX_RECORDS, GB_MAX_NAME);
    if (lc.names == NULL)
        return GB_EBUSY;
    st = vs_each(v->env.root, v->active, q->cls, list_one, &lc);
    if (st == GB_OK) {
        qsort(lc.names, lc.count, GB_MAX_NAME, cmp_name);
        const uint32_t from = q->cursor < lc.count ? q->cursor : lc.count;
        const uint32_t left = lc.count - from;
        r->count = left < GB_LIST_PAGE ? left : GB_LIST_PAGE;
        for (uint32_t i = 0; i < r->count; i++)
            memcpy(r->names[i], lc.names[from + i], GB_MAX_NAME);
        r->next_cursor = from + r->count < lc.count ? from + r->count : 0u;
    }
    OPENSSL_cleanse(lc.names, (size_t)VAULTD_MAX_RECORDS * GB_MAX_NAME);
    free(lc.names);
    return st;
}

/* ---- entry points ---- */

gb_status_t vaultd_init(vaultd_t *v, const vaultd_env_t *env)
{
    if (v == NULL || env == NULL || env->root == NULL || env->perm.perm == NULL ||
        env->audit.sign_cert == NULL || env->now_ms == NULL || env->hb_period_ms == 0u ||
        env->domain.check == NULL || env->domain.key_size == NULL || env->domain.add == NULL ||
        env->domain.assign == NULL || env->domain.unlock == NULL || env->domain.lock == NULL ||
        env->domain.remove == NULL)
        return GB_EINVAL;
    memset(v, 0, sizeof *v);
    v->env = *env;
    v->lockdown = true; /* every start: all locked, drivers log in again */

    /* vaultd may have been restarted with a domain left unlocked: lock
     * them all, before anything else can stop the start (a refused
     * partition below still leaves every domain locked). A failure counts
     * only for a vault's domain (below): one with no vault holds nothing. */
    bool lock_failed[GB_MAX_DRIVERS + 1u];
    for (gb_driver_id_t d = 1; d <= GB_MAX_DRIVERS; d++)
        lock_failed[d] = env->domain.lock(env->domain.ctx, d) != GB_OK;

    /* No silent downgrade: a vault partition that cannot encrypt, or a
     * master key size this code cannot give, stops vaultd. */
    const size_t ks = env->domain.key_size(env->domain.ctx);
    gb_status_t st = env->domain.check(env->domain.ctx);
    if (st == GB_OK && (ks == 0u || ks > GBC_KEY_MAX))
        st = GB_EINVAL;
    if (st != GB_OK) {
        v->broken = true;
        report(v, EV_SELF_LOCK, SEV_CRITICAL, 0, "vault partition without encryption: refused");
        return st;
    }

    st = vs_init(env->root);
    if (st == GB_OK)
        st = vs_scan(env->root, v->exists, v->cert_owed); /* <ddd>.dead: owed */
    if (st == GB_OK)
        st = vs_run_load(env->root, &v->run, &v->run_active); /* a run cut off by a crash */
    /* A destroy cut off by a crash: remove what it left now; the
     * certificate follows (vaultd_tick or the caller's retry). A vault the
     * run already counted had its certificate: only its marker is left. */
    for (gb_driver_id_t d = 1; st == GB_OK && d <= GB_MAX_DRIVERS; d++) {
        if (!v->cert_owed[d])
            continue;
        st = vs_dead_empty(env->root, d);
        if (st == GB_OK && v->run_active &&
            ((unsigned)v->run.done[d / 8u] >> (d % 8u) & 1u) != 0u) {
            st = vs_dead_clear(env->root, d);
            v->cert_owed[d] = false;
        }
    }
    /* A vault whose domain did not lock is owed and said (and retried by
     * the tick); with no readable store, every one that failed is. */
    for (gb_driver_id_t d = 1; d <= GB_MAX_DRIVERS; d++)
        if (lock_failed[d] && (st != GB_OK || v->exists[d]))
            domain_lock(v, d);
    if (st != GB_OK) {
        v->broken = true;
        return st;
    }
    report(v, EV_SELF_LOCK, SEV_INFO, 0, "start: every vault locked until the next login");
    /* Every start is LOCKDOWN in memory whatever the file says, so a failed
     * write does not stop the start: it is owed, and the tick retries it. */
    v->state_owed = vs_state_write(env->root, true) != GB_OK;
    return GB_OK;
}

void vaultd_shutdown(vaultd_t *v)
{
    if (v == NULL)
        return;
    lock_active(v);
    (void)others_owed(v, 0); /* one more try at every owed lock */
}

gb_status_t vaultd_handle(vaultd_t *v, uint8_t sub, const vaultd_caller_t *caller, gb_msg_t *req,
                          gb_msg_t *rep)
{
    if (req == NULL)
        return GB_EINVAL;
    const struct gbrm_cmd *c = gbrm_lookup(sub);
    if (v == NULL || rep == NULL || c == NULL ||
        (c->path != GB_PATH_VAULT_ADMIN && c->path != GB_PATH_VAULT_DATA) ||
        req->u.h.type != c->req_type || gbp_check(req) != GB_OK) {
        /* the shape check again (driver and class ranges, lengths): nothing
         * below indexes by a field that was not checked here */
        OPENSSL_cleanse(req, sizeof *req);
        return GB_EINVAL;
    }
    (void)gbp_init(rep, c->rep_type);
    const gb_hdr_t hdr = rep->u.h;

    gb_status_t st;
    if (v->broken)
        st = GB_ECRYPTO;
    else {
        switch (sub) {
        case GB_SUB_VAULT_CREATE:
            st = do_create(v, &req->u.vkey_req);
            break;
        case GB_SUB_VAULT_UNLOCK:
            st = do_unlock(v, &req->u.vkey_req);
            break;
        case GB_SUB_VAULT_LOCK:
            st = do_lock(v, req->u.driver_req.driver);
            break;
        case GB_SUB_VAULT_DESTROY:
            st = do_destroy(v, req->u.driver_req.driver, &rep->u.erase_rep);
            break;
        case GB_SUB_VAULT_DESTROY_ALL:
            st = do_destroy_all(v, &rep->u.erase_rep);
            break;
        case GB_SUB_VAULT_LOCKDOWN:
            st = do_lockdown(v, &req->u.lockdown_req);
            break;
        case GB_SUB_VAULT_HEARTBEAT:
            st = do_heartbeat(v, &req->u.heartbeat);
            break;
        case GB_SUB_VAULT_GET:
            st = do_get(v, caller, &req->u.rec_req, &rep->u.rec_rep);
            break;
        case GB_SUB_VAULT_PUT:
            st = do_put(v, caller, &req->u.rec_req);
            break;
        case GB_SUB_VAULT_DEL:
            st = do_del(v, caller, &req->u.rec_req);
            break;
        case GB_SUB_VAULT_LIST:
            st = do_list(v, caller, &req->u.list_req, &rep->u.list_rep);
            break;
        default:
            st = GB_EINVAL;
            break;
        }
    }

    rep->u.h = hdr;
    if (st != GB_OK) /* an error reply carries nothing but its status */
        (void)gbp_init(rep, c->rep_type);
    switch (c->rep_type) {
    case GB_MT_STATUS_REP:
        rep->u.status_rep.st = st;
        break;
    case GB_MT_ERASE_REP:
        rep->u.erase_rep.st = st;
        break;
    case GB_MT_REC_REP:
        rep->u.rec_rep.st = st;
        break;
    default: /* GB_MT_LIST_REP */
        rep->u.list_rep.st = st;
        break;
    }
    OPENSSL_cleanse(req, sizeof *req); /* vault keys and record values end here */
    return st;
}
