/*
 * auditd.h - auditd core (M6): the append-only, hash-chained, Ed25519-signed
 * security log (format: gbaudit.h).
 *
 * Messages reach auditd_handle() only after gbrm_validate() (steps 1-5):
 * AUDIT_APPEND (sentryd), AUDIT_SELF (keyd, vaultd), AUDIT_SIGN_CERT
 * (vaultd), AUDIT_KEY_INFO (test harness, UI). auditd_handle() is step 6.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef AUDITD_H
#define AUDITD_H

#include <stdbool.h>
#include <stdint.h>

#include "gbaudit.h"
#include "gbrm.h"

/* AU-72: AUDIT_SELF is accepted at most this many times in any one-second
 * window from one client; the rest are counted and logged as one
 * EV_REPORT_DROPPED. */
#define AUDITD_SELF_PER_SEC 10u
#define AUDITD_CLIENTS      8u /* AUDIT_SELF clients tracked at once */
#define AUDITD_SEC_NS       1000000000ull

/* fsync at least this often when records are waiting (tab 3 "Audit key"). */
#define AUDITD_SYNC_NS 1000000000ull

typedef struct {
    /* one-line summary of each record written (slog2 on QNX); optional */
    void (*mirror)(void *ctx, const gb_event_t *e);
    void *ctx;
} auditd_mirror_ops_t;

typedef struct {
    const char *log_path;          /* e.g. /var/glovebox/audit.log */
    const char *key_path;          /* private key: auditd's user, 0600, in a 0700 directory */
    const char *anchor_path;       /* last durable seq and hash, signed; same directory */
    uint64_t (*now_ns)(void *ctx); /* CLOCK_MONOTONIC */
    void *clock_ctx;
    uint32_t boot; /* boot counter, for auditd's own records */
    auditd_mirror_ops_t mirror;
} auditd_env_t;

typedef struct {
    uint32_t client; /* the resource manager's id for the connection (pid on QNX) */
    uint32_t source; /* GB_SRC_* of its last AUDIT_SELF */
    uint64_t accepted[AUDITD_SELF_PER_SEC]; /* times of the last accepted ones */
    uint32_t next;                          /* oldest entry of accepted[] */
    uint64_t last_ns;                       /* last call, for reusing slots */
    uint32_t dropped;
    uint64_t drop_since_ns;
    bool used;
} auditd_rate_t;

/* Not thread-safe: the resource manager serializes every call on one
 * instance (one mutex around init, handle, tick and shutdown). */
typedef struct {
    auditd_env_t env;
    bool broken; /* log unusable: refuse appends */
    bool key_ok; /* the key signs this log: KEY_INFO may give it out */
    int fd;
    gb_key_t key;
    uint8_t pub[GBC_ED25519_PUB];
    uint64_t end;      /* file offset where the next record goes */
    uint64_t next_seq; /* seq of the next record */
    uint8_t prev[GBC_SHA256_LEN];
    bool dirty; /* written since the last fsync */
    uint64_t synced_ns;
    auditd_rate_t rate[AUDITD_CLIENTS];
} auditd_t;

/* Start: load or create the key; create the log with its GENESIS record, or
 * verify the whole existing log against the key and the anchor and continue
 * its chain. A record cut short by a crash after the anchor is removed; a log
 * that ends at or before the anchor, or any other fault, leaves auditd
 * refusing appends (GB_ECRYPTO) and the log untouched. Every successful start
 * writes an EV_AUDIT_START record. */
gb_status_t auditd_init(auditd_t *a, const auditd_env_t *env);

/* client identifies the connection for the AUDIT_SELF rate limit. The
 * return value is the command's status (the devctl return); ERASE_CERT and
 * KEYINFO replies have no status field and carry data only on GB_OK. */
gb_status_t auditd_handle(auditd_t *a, uint8_t sub, uint32_t client, gb_msg_t *req, gb_msg_t *rep);

/* Main loop, at least once a second: fsync waiting records (and move the
 * anchor), log drop counts that are a second old. */
void auditd_tick(auditd_t *a);

/* fsync, close, wipe the key. */
void auditd_shutdown(auditd_t *a);

#endif /* AUDITD_H */
