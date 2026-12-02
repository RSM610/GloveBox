/*
 * keystore.h - keyd's raw keystore partition (M4, SR-16, SR-30, SR-33).
 *
 * The keystore is a raw partition (or, on a host, a plain file) of fixed
 * 512-byte slots, owned by keyd's user with mode 0600 (tab 4). It is not a
 * filesystem, so overwriting a slot really replaces the old bytes on the
 * medium (tab 9, "How erasure works").
 *
 *   slot 0               header: epoch, state marker, owner, device secret
 *   slot d (1..100)      driver d: wrappers and back-off counters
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

#define KS_SLOT_SIZE 512u
#define KS_SLOTS     (1u + GB_MAX_DRIVERS)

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
} ks_driver_t;

/* Backend: whole-slot reads and durable writes. */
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

/* Slot codec. Load returns GB_ENOENT for an all-zero (never written or
 * erased) slot and GB_ECRYPTO for a checksum failure. */
gb_status_t ks_load_header(const ks_backend_t *b, ks_header_t *h);
gb_status_t ks_store_header(const ks_backend_t *b, const ks_header_t *h);
gb_status_t ks_load_driver(const ks_backend_t *b, gb_driver_id_t d, ks_driver_t *r);
gb_status_t ks_store_driver(const ks_backend_t *b, gb_driver_id_t d, const ks_driver_t *r);

/* Overwrite a slot with zeros (driver removal, handover step 4). */
gb_status_t ks_erase_slot(const ks_backend_t *b, uint32_t slot);

/* Wipe in-memory copies. */
void ks_header_wipe(ks_header_t *h);
void ks_driver_wipe(ks_driver_t *r);

#endif /* KEYSTORE_H */
