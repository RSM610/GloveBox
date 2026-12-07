/*
 * vaultd.h - vaultd core (M5): per-driver vault state, LOCKDOWN, the sentryd
 * heartbeat watchdog, per-class permissions and the record store.
 *
 * Messages reach vaultd_handle() only after gbrm_validate() (steps 1-5);
 * vaultd_handle() is step 6 (state). The caller's identity, the permission
 * check (secpol_check_permission on QNX), auditd's certificate signing, the
 * event reporter and the clock are passed in, so the same core runs in the
 * unit tests and in the QNX resource manager.
 *
 * Encryption path (S1, decided Dec 7, tab 4): each driver's vault is a
 * Power-Safe encryption domain (AES-256-XTS, domain number = driver id), and
 * inside it each record stays AES-256-GCM sealed. The 32-byte vault key from
 * keyd is split with HKDF-SHA256 into the domain's master key and the record
 * key, so no key does two jobs. Unlock = the domain unlocked with its master
 * key, then the record key proven on the check file. Lock = the domain
 * hard-locked and the record key wiped. Destroy = the domain removed (its
 * keys destroyed by the filesystem), then the files. The domain calls are
 * passed in (vaultd_domain_ops_t): fs_crypto_* on QNX, a fake in the tests.
 * A vault partition without encryption keeps vaultd from starting: there is
 * no silent downgrade.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef VAULTD_H
#define VAULTD_H

#include <stdbool.h>
#include <stdint.h>

#include "gbcrypto.h"
#include "gbproto.h"
#include "gbrm.h"
#include "vault_store.h"

/* Watchdog: LOCKDOWN when sentryd's last heartbeat is older than this many
 * periods (tab 3 "Monitor health": 3P). */
#define VAULTD_HB_MISSES 3u

/* Records per class per driver. Bounds memory and time for VAULT_LIST, which
 * opens every record of a class to read its name. */
#define VAULTD_MAX_RECORDS 512u

/* Tokens one app type may keep, so no app can fill the class for the
 * others. VAULTD_MAX_RECORDS / VAULTD_MAX_TOKENS_PER_APP app types fit. */
#define VAULTD_MAX_TOKENS_PER_APP 64u

/* Who sent a data request, as the resource manager learned it from the
 * client's connection. */
typedef struct {
    const char *type; /* security type name, e.g. "navapp_t"; no '/' */
    void *handle;     /* passed through to perm(): the connection on QNX */
} vaultd_caller_t;

typedef struct {
    /* true when the caller holds permission `perm` of class "vault" */
    bool (*perm)(void *ctx, const vaultd_caller_t *caller, const char *perm);
    void *ctx;
} vaultd_perm_ops_t;

typedef struct {
    /* AUDIT_SIGN_CERT: auditd fills cert->seq and cert->sig */
    gb_status_t (*sign_cert)(void *ctx, gb_erase_cert_t *cert);
    void *ctx;
} vaultd_audit_ops_t;

typedef struct {
    void (*report)(void *ctx, uint32_t ev_type, uint32_t sev, gb_driver_id_t d, const char *detail);
    void *ctx;
} vaultd_report_ops_t;

/* The filesystem's encryption domains (S1). Domain d is driver d's. */
typedef struct {
    /* GB_OK when the vault partition can encrypt; anything else stops
     * vaultd (no silent downgrade). */
    gb_status_t (*check)(void *ctx);
    /* Bytes of master key a domain takes: 1..GBC_KEY_MAX. */
    size_t (*key_size)(void *ctx);
    /* Create domain d, unlocked, under this master key. GB_EBUSY: it exists. */
    gb_status_t (*add)(void *ctx, gb_driver_id_t d, const gb_key_t *master);
    /* Put the empty directory dir in domain d. */
    gb_status_t (*assign)(void *ctx, gb_driver_id_t d, const char *dir);
    /* GB_OK (also when already unlocked), GB_ECRYPTO for a wrong key,
     * GB_ENOENT when there is no such domain. */
    gb_status_t (*unlock)(void *ctx, gb_driver_id_t d, const gb_key_t *master);
    /* Hard lock, enforced for every client. GB_OK also when it was locked
     * already or does not exist. */
    gb_status_t (*lock)(void *ctx, gb_driver_id_t d);
    /* Destroy domain d and its keys. GB_ENOENT: there is none. */
    gb_status_t (*remove)(void *ctx, gb_driver_id_t d);
    void *ctx;
} vaultd_domain_ops_t;

typedef struct {
    const char *root;           /* vault directory, e.g. /var/glovebox/vault */
    vaultd_domain_ops_t domain; /* required */
    vaultd_perm_ops_t perm;     /* required */
    vaultd_audit_ops_t audit;   /* required */
    vaultd_report_ops_t events; /* optional */
    uint64_t (*now_ms)(void *ctx);
    void *clock_ctx;
    uint32_t hb_period_ms; /* P; > 0 */
    uint8_t device_id[16]; /* for erase certificates */
    uint32_t epoch;        /* keystore epoch */
    uint32_t boot;         /* boot counter */
} vaultd_env_t;

/* Not thread-safe: the resource manager serializes every call on one
 * instance (one mutex around init, handle, tick and shutdown). */
typedef struct {
    vaultd_env_t env;
    bool broken;     /* store unreadable: refuse everything */
    bool lockdown;   /* also in the state file */
    bool state_owed; /* LOCKDOWN not yet written to the state file: tick retries */
    bool exists[GB_MAX_DRIVERS + 1u];
    bool cert_owed[GB_MAX_DRIVERS + 1u]; /* destroyed, certificate not yet signed;
                                            on disk as <ddd>.dead */
    gb_driver_id_t active;               /* 0 = every vault locked */
    gb_key_t rkey;                       /* the active driver's record key */
    /* Domains whose lock failed: retried by the tick until they lock. */
    bool lock_owed[GB_MAX_DRIVERS + 1u];
    bool have_hb;
    bool hb_since_lockdown; /* a heartbeat arrived after LOCKDOWN began */
    uint32_t hb_state;      /* GB_MON_* */
    uint64_t hb_at_ms;
    bool run_active; /* a DESTROY_ALL run is unfinished (run file) */
    vs_run_t run;    /* its totals and the vaults it counted, kept
                        across retries and restarts */
} vaultd_t;

/* Start: check the partition encrypts, lock every domain, read which
 * vaults exist, enter LOCKDOWN and write it to the state file (every vault
 * starts locked; drivers must log in again). */
gb_status_t vaultd_init(vaultd_t *v, const vaultd_env_t *env);

/* Step 6 for every vault command. caller is the client of a data path
 * (GB_PATH_VAULT_DATA) and may be NULL for admin commands. req is wiped
 * before return. */
gb_status_t vaultd_handle(vaultd_t *v, uint8_t sub, const vaultd_caller_t *caller, gb_msg_t *req,
                          gb_msg_t *rep);

/* Called by the main loop at least once per period: enters LOCKDOWN when the
 * heartbeat is stale, retries owed domain locks, state writes and erase
 * certificates. */
void vaultd_tick(vaultd_t *v);

/* Lock the open domain and wipe the key held in memory. */
void vaultd_shutdown(vaultd_t *v);

#endif /* VAULTD_H */
