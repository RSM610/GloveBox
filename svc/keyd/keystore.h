/*
 * keystore.h - keyd's raw keystore partition (M4, SR-16, SR-30, SR-33).
 *
 * The keystore is a raw partition (or, on a host, a plain file) of fixed
 * 512-byte slots, two copies of each (KS_PHYS_SLOTS x 512 bytes in all), owned by keyd's user with
 * mode 0600 (tab 4). It is not a filesystem, so overwriting a slot really replaces the old bytes on
 * the medium (tab 9, "How erasure works").
 *
 *   slot 0               header: epoch, state marker, owner, device secret
 *   slot d (1..100)      driver d: wrappers and back-off counters
 *
 * The epoch is bound into every wrapper and every erase certificate. keyd
 * starts a blank keystore at epoch 1; the boot-time erase step (gbmaint)
 * must not leave a blank header behind but write a fresh one with the old
 * epoch + 1, so certificates and wrappers from before the handover can
 * never be confused with later ones.
 *
 * The file backend opens only a block device, or a regular file with one
 * link, owned by keyd's user, with no group or other access, never through
 * a symlink. A slot that would load as corrupt is never written.
 *
 * Every slot ends with a SHA-256 of the rest. A slot whose checksum fails is
 * treated as corrupt and keyd fails closed. Slots are serialized field by
 * field (little-endian), never as raw struct memory.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef KEYSTORE_H
#define KEYSTORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "gbcrypto.h"
#include "glovebox_msgs.h"

#define KS_SLOT_SIZE  512u
#define KS_SLOTS      (1u + GB_MAX_DRIVERS) /* logical slots */
#define KS_PHYS_SLOTS (2u * KS_SLOTS)       /* copy A at slot s, copy B at KS_SLOTS + s */

/* Header state markers for the handover sequence (tab 3, SR-33). */
enum ks_state {
    KS_NORMAL = 0,
    KS_HANDOVER_STARTED = 1, /* step 2: resume destroy-all on restart */
    KS_ERASE_PENDING = 2     /* step 4: waiting for the boot-time overwrite */
};

typedef struct {
    uint32_t epoch;
    uint32_t state; /* enum ks_state */
    gb_driver_id_t owner;
    uint8_t device_secret[GBC_SECRET_LEN];
} ks_header_t;

typedef struct {
    uint32_t enrolled; /* 0 = empty slot */
    uint32_t fail_count;
    uint32_t vkey_len;
    uint32_t phone_len; /* 0 = no phone wrapper */
    uint8_t phone[GBC_WRAPPED_MAX];
    uint32_t recovery_len;
    uint8_t recovery[GBC_WRAPPED_MAX];
    /* The scrypt cost each wrapper was made with, so a later rise in the
     * cost never turns a right PIN into a failed guess. All zero when the
     * wrapper is absent. */
    gbc_scrypt_params_t phone_kdf;
    gbc_scrypt_params_t recovery_kdf;
} ks_driver_t;

/* Backend: whole-slot reads and durable writes, by physical slot
 * (0 .. KS_PHYS_SLOTS-1). */
typedef struct {
    gb_status_t (*read)(void *ctx, uint32_t slot, uint8_t out[KS_SLOT_SIZE]);
    gb_status_t (*write)(void *ctx, uint32_t slot, const uint8_t in[KS_SLOT_SIZE]);
    void *ctx;
} ks_backend_t;

/* POSIX file or raw-partition backend (pread/pwrite/fsync). */
typedef struct {
    int fd;
} ks_file_t;

gb_status_t ks_file_open(ks_file_t *f, const char *path, bool create);
void ks_file_close(ks_file_t *f);
ks_backend_t ks_file_backend(ks_file_t *f);

/* Slot codec. Every logical slot has two copies, each with its own
 * checksum and a generation number. A store writes the copy that does not
 * hold the newest valid version first, then the other, so a write cut off
 * by power loss leaves the old or the new version whole, and a finished
 * store leaves both copies equal (no older wrapper stays on the medium).
 * Load takes the newest valid copy: GB_ENOENT when no copy holds a valid
 * version and at least one is all zero (never written, erased, or a first
 * write cut off), GB_ECRYPTO when both copies are damaged. A failed store
 * may still have written the new version to one copy, so a caller that must
 * know reads the slot back. Read errors are GB_EBUSY, a full medium
 * GB_EFULL, any other write or sync error GB_EBUSY. */
gb_status_t ks_load_header(const ks_backend_t *b, ks_header_t *h);
gb_status_t ks_store_header(const ks_backend_t *b, const ks_header_t *h);
gb_status_t ks_load_driver(const ks_backend_t *b, gb_driver_id_t d, ks_driver_t *r);
gb_status_t ks_store_driver(const ks_backend_t *b, gb_driver_id_t d, const ks_driver_t *r);

/* Overwrite both copies of a slot with zeros (driver removal, handover
 * step 4). A driver slot first gets an empty version newer than any wrapper
 * it held, written to both copies, so power lost part way can never bring
 * the removed driver back; then both copies are zeroed. */
gb_status_t ks_erase_slot(const ks_backend_t *b, uint32_t slot);

/* Wipe in-memory copies. */
void ks_header_wipe(ks_header_t *h);
void ks_driver_wipe(ks_driver_t *r);

#endif /* KEYSTORE_H */
