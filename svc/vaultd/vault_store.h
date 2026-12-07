/*
 * vault_store.h - vaultd's on-disk layout.
 *
 *   <root>/state                       LOCKDOWN flag, survives restarts
 *   <root>/sync                        empty, made by vs_init; on QNX Power-Safe,
 *                                      fsynced in place of a directory (gbfsync.h)
 *   <root>/<ddd>.dead/                 a destroyed vault whose erase certificate
 *                                      is not signed yet (empty once finished)
 *   <root>/<ddd>/check                 sealed check value: proves a vault key
 *   <root>/<ddd>/<c>/<64 hex chars>    one sealed record; the name is a keyed
 *                                      hash, the record's own name is inside
 *
 * <ddd> is the driver id in three digits, <c> the class number. Directories
 * are 0700 and files 0600, owned by vaultd's user. Every write goes to a
 * temporary file, is fsynced, then renamed over the target, and the
 * directory is fsynced (on QNX Power-Safe, which refuses that, a file of
 * vaultd's on the same filesystem is fsynced instead, which makes a snapshot
 * that includes the directory), so a crash leaves the old or the new content.
 * Symlinks, and files where a directory belongs, are refused (GB_EBUSY).
 * This layer only moves bytes; vaultd_core.c does all the cryptography.
 *
 * On QNX each <ddd> directory is given driver d's encryption domain the
 * moment it is made, before anything is created in it, so every class
 * directory, the check file and every record inherit the domain (S1, tab
 * 4). <root> itself, with state, sync and run, stays in no domain.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef VAULT_STORE_H
#define VAULT_STORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "glovebox_msgs.h"

#define VS_NAME_LEN 64u /* hex characters in a record file name */

/* Create <root> if missing, and <root>/sync. GB_EINVAL if root is not an
 * absolute path or not a directory, GB_EPERM if it is not vaultd's alone,
 * GB_EBUSY if something other than vaultd's own empty file is at sync. */
gb_status_t vs_init(const char *root);

/* exists[d]: driver d's vault has a check file. dead[d]: a destroy of d
 * started and its certificate is not signed yet. */
gb_status_t vs_scan(const char *root, bool exists[GB_MAX_DRIVERS + 1u],
                    bool dead[GB_MAX_DRIVERS + 1u]);

/* Make <root>/<ddd>, every class directory and the check file.
 * GB_EBUSY if the driver's directory already exists. */
gb_status_t vs_create(const char *root, gb_driver_id_t d, const uint8_t *check, size_t len);

/* As vs_create, and assign(ctx, dir) runs on the new, empty <root>/<ddd>
 * before anything is made in it (vaultd gives it the driver's encryption
 * domain). If assign fails, the directory is removed and its status
 * returned. */
gb_status_t vs_create_in(const char *root, gb_driver_id_t d, const uint8_t *check, size_t len,
                         gb_status_t (*assign)(void *ctx, const char *dir), void *ctx);

gb_status_t vs_read_check(const char *root, gb_driver_id_t d, uint8_t *buf, size_t cap,
                          size_t *len);

/* Destroy: rename <root>/<ddd> to <root>/<ddd>.dead (atomic; the vault is
 * gone from then on), then empty the .dead directory. Also finishes an
 * earlier destroy cut off part-way. GB_ENOENT if neither exists. */
gb_status_t vs_destroy(const char *root, gb_driver_id_t d);

/* Empty <root>/<ddd>.dead (what a crash left of a destroy) without touching
 * a live <root>/<ddd>. GB_ENOENT if there is no marker. */
gb_status_t vs_dead_empty(const char *root, gb_driver_id_t d);

/* Remove the empty <root>/<ddd>.dead once the certificate is signed. */
gb_status_t vs_dead_clear(const char *root, gb_driver_id_t d);

/* Records. name is VS_NAME_LEN hex characters. */
gb_status_t vs_put(const char *root, gb_driver_id_t d, uint32_t cls, const char *name,
                   const uint8_t *blob, size_t len);
gb_status_t vs_get(const char *root, gb_driver_id_t d, uint32_t cls, const char *name, uint8_t *buf,
                   size_t cap, size_t *len);
gb_status_t vs_del(const char *root, gb_driver_id_t d, uint32_t cls, const char *name);

/* Calls fn once per record file in the class, in no particular order; stops
 * and returns fn's status if it is not GB_OK. */
gb_status_t vs_each(const char *root, gb_driver_id_t d, uint32_t cls,
                    gb_status_t (*fn)(void *ctx, const char *name), void *ctx);

/* Count of record files in the class. */
gb_status_t vs_count(const char *root, gb_driver_id_t d, uint32_t cls, uint32_t *n);

/* LOCKDOWN flag: 'G' 'B' 'V' 'S' then 1 (on) or 0 (off). */
gb_status_t vs_state_write(const char *root, bool lockdown);

/* A DESTROY_ALL run in progress, so a restart part-way through still
 * reports the whole run: 'G' 'B' 'V' 'R', count (u32 LE), first_seq (u64
 * LE), then one bit per driver id (bit d of byte d/8) for the vaults the run
 * has counted. Present from the run's first step until the reply that
 * reports it. count is the number of bits set. */
#define VS_RUN_DONE_BYTES ((GB_MAX_DRIVERS + 8u) / 8u)
typedef struct {
    uint32_t count;     /* vaults erased so far in the run */
    uint64_t first_seq; /* the first certificate's seq; 0 while count is 0 */
    uint8_t done[VS_RUN_DONE_BYTES];
} vs_run_t;

gb_status_t vs_run_write(const char *root, const vs_run_t *r);
/* GB_OK with *active false when no run file exists; GB_ECRYPTO if the file
 * is not one vaultd wrote. */
gb_status_t vs_run_load(const char *root, vs_run_t *r, bool *active);
/* Remove the run file (missing is fine) and fsync the directory. */
gb_status_t vs_run_clear(const char *root);

#endif /* VAULT_STORE_H */
