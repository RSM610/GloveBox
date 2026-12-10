/*
 * gbmaint.h - the boot-time erase step (SR-33, tab 3 "Handover and erase
 * sequence", tab 9 "How erasure works").
 *
 * After a handover, keyd leaves the keystore header at KS_ERASE_PENDING:
 * every vault is crypto-erased, every wrapper slot zeroed, and the old
 * device secret gone. gbmaint runs once at boot, before the vault
 * partition is mounted and before any service starts, and finishes the
 * job at block level, where Power-Safe's copy-on-write cannot keep old
 * blocks:
 *
 *   1. note STARTED with the new epoch (old + 1); nothing overwritten yet
 *   2. overwrite the whole raw vault partition with zeros
 *   3. overwrite the whole raw keystore partition with zeros
 *   4. make a fresh, empty filesystem on the vault partition (mkqnx6fs;
 *      encryption is turned on when it is mounted with crypto=enable)
 *   5. write a new keystore header: the new epoch, state NORMAL, no owner,
 *      a fresh 32-byte device secret from the system RNG
 *   6. write the identity file at the new epoch (keyd starts only when the
 *      two agree), then note DONE
 *
 * The note is replaced whole after every step, so a power cut resumes the
 * erase where it stopped; until it is DONE, keyd finds no header or an
 * epoch that disagrees with the identity file, and refuses everything
 * (fail closed). auditd logs EV_ERASE_DONE from the DONE note at its next
 * start.
 *
 * Nothing is overwritten unless the keystore header says ERASE_PENDING or
 * an unfinished note says the erase began: a damaged or missing header is
 * never a reason to erase. The vault partition is never overwritten while
 * a filesystem is mounted on the vault mountpoint.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef GBMAINT_H
#define GBMAINT_H

#include <stdbool.h>
#include <stdint.h>

#include "gbsvc.h"
#include "glovebox_msgs.h"

typedef struct {
    /* Make a fresh filesystem on dev (mkqnx6fs on QNX). */
    gb_status_t (*mkfs)(void *ctx, const char *dev);
    void *ctx;
} gbmaint_ops_t;

typedef struct {
    const char *keystore;   /* raw keystore partition (keyd -k) */
    const char *vault;      /* raw vault partition */
    const char *mountpoint; /* where the vault partition is mounted; checked unmounted */
    const char *identity;   /* device identity file (keyd -i, vaultd -i) */
    const char *note;       /* gbmaint's step note (auditd -e) */
    gbmaint_ops_t ops;
} gbmaint_env_t;

typedef enum {
    GBMAINT_NOTHING = 0, /* no erase pending */
    GBMAINT_ERASED       /* an erase ran to DONE (begun now or resumed) */
} gbmaint_outcome_t;

typedef struct {
    gbmaint_outcome_t outcome;
    uint32_t resumed_from;   /* the note's step when a cut-off erase was resumed, else 0 */
    gbsvc_erase_note_t note; /* the final note, when ERASED */
} gbmaint_result_t;

/* Runs the step. GB_OK with the outcome; on any error the note keeps the
 * last finished step, and the next run resumes from it.
 *   GB_EBUSY  an I/O error, or the vault is still mounted
 *   GB_EINVAL bad arguments, or an identity file or note not in its form
 *   GB_EFULL  the new epoch would pass the identity file's limit
 * A keystore header that does not load (damaged) is GB_OK with NOTHING: it
 * is keyd's to refuse, never a reason to erase. */
gb_status_t gbmaint_run(const gbmaint_env_t *env, gbmaint_result_t *out);

/* Overwrites every byte of dev (a block device, or a regular file on a
 * host) with zeros, then syncs it. A regular file keeps its size; a block
 * device is written to its end. *bytes is the count written. */
gb_status_t gbmaint_zero(const char *dev, uint64_t *bytes);

#endif /* GBMAINT_H */
