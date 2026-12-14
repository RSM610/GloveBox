/*
 * keyd.h - keyd core (M4): driver authentication and the vault key wrappers.
 *
 * The core holds all of keyd's logic and is portable C. It talks to the
 * outside only through the interfaces below, so the same code runs in host
 * unit tests (fakes) and on QNX (keystore partition, devctl to vaultd,
 * SENTRY_REPORT / AUDIT_SELF to sentryd and auditd).
 *
 * Messages reach keyd_handle() only after gbrm_validate() (steps 1-5);
 * keyd_handle() is step 6 (state).
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef KEYD_H
#define KEYD_H

#include <stdbool.h>
#include <stdint.h>

#include "gbcrypto.h"
#include "gbproto.h"
#include "keystore.h"

#define KEYD_FAILS_PER_STEP 5u  /* failures before each lockout (tab 4) */
#define KEYD_LOCKOUT_BASE_S 30u /* first lockout; doubles each step */
#define KEYD_LOCKOUT_MAX_S  86400u

/* vaultd's admin channel (tab 3 rows B0-B4). */
typedef struct {
    gb_status_t (*create)(void *ctx, gb_driver_id_t d, const gb_key_t *vkey);
    gb_status_t (*unlock)(void *ctx, gb_driver_id_t d, const gb_key_t *vkey, uint32_t flags);
    gb_status_t (*lock)(void *ctx, gb_driver_id_t d);
    /* GB_ENOENT when driver d has no vault: keyd relies on it to retry. */
    gb_status_t (*destroy)(void *ctx, gb_driver_id_t d, gb_erase_rep_t *rep);
    gb_status_t (*destroy_all)(void *ctx, gb_erase_rep_t *rep);
    void *ctx;
} keyd_vault_ops_t;

/* Security events (SENTRY_REPORT, or AUDIT_SELF when sentryd is down). */
typedef struct {
    void (*report)(void *ctx, uint32_t ev_type, uint32_t sev, gb_driver_id_t d, const char *detail);
    void *ctx;
} keyd_report_ops_t;

typedef struct {
    ks_backend_t ks;
    keyd_vault_ops_t vault;
    keyd_report_ops_t events;
    uint64_t (*now_s)(void *ctx); /* monotonic seconds */
    void *clock_ctx;
    gbc_scrypt_params_t scrypt;
    uint32_t vkey_len; /* 32 (S1, Dec 7): vaultd derives the domain and record keys from it */
    uint32_t epoch;    /* the identity file's epoch; 0: not checked */
} keyd_env_t;

/* Not thread-safe: the resource manager serializes every call on one
 * instance (one mutex around init, handle, tick and shutdown). */
typedef struct {
    keyd_env_t env;
    ks_header_t hdr;
    bool broken;        /* keystore header corrupt: refuse everything */
    bool erase_pending; /* handover done, waiting for the boot-time erase */
    /* A start does not know which vault vaultd has open (keyd may have
     * restarted mid-session), so every vault is locked first. Until that
     * has worked, every command but KEYD_LIST is refused with GB_EBUSY. */
    bool lock_owed;
    gb_driver_id_t active;
    /* The open vault's key, kept while it is open: ENROL and REPLACE_PHONE
     * present it to vaultd again first, so a LOCKDOWN keyd did not see
     * (vaultd answers GB_ELOCKED) ends the session instead of being
     * ignored. Wiped whenever the vault is locked. */
    gb_key_t active_key;
    uint64_t lockout_until[GB_MAX_DRIVERS + 1u];
    /* Kept only after a recovery-code login, for KEYD_REPLACE_PHONE; wiped at
     * logout, ignition-off, replacement or any other login. */
    struct {
        bool via_recovery;
        char pin[GB_PIN_MAX];
        char fob[GB_FOB_MAX];
    } session;
} keyd_t;

/* Lock every vault first (lock_owed until vaultd has confirmed it), then
 * load or create the keystore header, check it is env->epoch (GB_EVERSION,
 * nothing written, if not), resume an interrupted handover and restore
 * lockouts (a restart never shortens one). */
gb_status_t keyd_init(keyd_t *k, const keyd_env_t *env);

/* Step 6 for every keyd command. req is a validated request for `sub`; rep
 * is filled with the matching reply type. Returns the reply's status.
 * req is wiped before return (it holds PINs and shares); the caller still
 * wipes its own receive buffer. While a handover is unfinished every command
 * is refused except HANDOVER, which then only completes the erase. */
gb_status_t keyd_handle(keyd_t *k, uint8_t sub, gb_msg_t *req, gb_msg_t *rep);

/* Wipe every secret keyd holds in memory. */
void keyd_shutdown(keyd_t *k);

#endif /* KEYD_H */
