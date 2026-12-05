/*
 * gbaudit.h - the audit log format: how records are sealed (hash chain +
 * Ed25519) and how a log is verified. Used by auditd (M6) to write the log
 * and by gbverify (H2) to check a copy of it.
 *
 * File: 12-byte header ("GBLOG1\0\0" + uint32 LE format version), then
 * records. A record is the canonical wire encoding of a gb_event_t
 * (gbp_encode), so every record has the same length, gba_rec_len().
 *
 *   prev_hash(record 1) = SHA-256(file header)
 *   prev_hash(record n) = SHA-256(wire bytes of record n-1, signature included)
 *   sig = Ed25519(key, "GBX-AUDIT-v1" || wire bytes with sig all zero)
 *
 * Record 1 is EV_GENESIS from GB_SRC_AUDITD; its aux[0..31] is the public
 * key every later record is signed with. seq starts at 1 and goes up by
 * exactly 1. After record 1, GB_SRC_AUDITD appears only on EV_AUDIT_START
 * (one per auditd start) and EV_AUDIT_START only with it.
 *
 * An erase certificate (AUDIT_SIGN_CERT) is signed on its own as well:
 *   cert.sig = Ed25519(key, "GBX-CERT-v1" || cert body || seq), all LE.
 *
 * Whole records cut off the end leave a valid shorter log, so the hash
 * chain alone cannot show them. An anchor closes that: the seq of a record
 * known to exist and the SHA-256 of that record. auditd keeps its own anchor
 * (signed: "GBX-ANCHOR-v1" || seq || hash) and the host keeps the last one it
 * saw; a log that ends before its anchor fails.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef GBAUDIT_H
#define GBAUDIT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "gbcrypto.h"
#include "gbproto.h"

#define GBA_HDR_LEN   12u
#define GBA_VERSION   1u
#define GBA_CERT_BODY 56u /* serialized gb_cert_body_t */
/* Anchor file: "GBAN", seq (uint64 LE), the record's SHA-256, signature */
#define GBA_ANCHOR_LEN (4u + 8u + GBC_SHA256_LEN + GBC_ED25519_SIG)

/* Length of one record on disk. */
size_t gba_rec_len(void);

void gba_header(uint8_t out[GBA_HDR_LEN]);

/* The prev_hash of record 1. */
gb_status_t gba_genesis_prev(uint8_t out[GBC_SHA256_LEN]);

/* Seal e: set prev_hash, sign, and write its wire bytes to out (cap at least
 * gba_rec_len()). e->seq must already be set. next_prev receives the
 * prev_hash for the record after this one. */
gb_status_t gba_seal(const gb_key_t *priv, gb_event_t *e, const uint8_t prev[GBC_SHA256_LEN],
                     uint8_t *out, size_t cap, uint8_t next_prev[GBC_SHA256_LEN]);

/* Erase certificates. */
void gba_cert_body(const gb_cert_body_t *b, uint8_t out[GBA_CERT_BODY]);
gb_status_t gba_cert_sign(const gb_key_t *priv, gb_erase_cert_t *c);
bool gba_cert_verify(const uint8_t pub[GBC_ED25519_PUB], const gb_erase_cert_t *c);

/* Why verification stopped. */
enum gba_fault {
    GBA_OK = 0,
    GBA_BAD_HEADER,    /* magic or version wrong, or file shorter than the header */
    GBA_TRUNCATED,     /* the last record is cut short */
    GBA_BAD_RECORD,    /* does not decode as a valid event */
    GBA_BAD_GENESIS,   /* record 1 is not a GENESIS from auditd */
    GBA_KEY_MISMATCH,  /* GENESIS key is not the pinned key */
    GBA_BAD_SEQ,       /* seq is not the previous seq + 1 */
    GBA_BAD_CHAIN,     /* prev_hash does not match the previous record */
    GBA_BAD_SIGNATURE, /* signature does not verify */
    GBA_EMPTY,         /* no records at all */
    GBA_ENDS_EARLY,    /* the log ends before the anchor's record */
};

/* Incremental verifier: feed the header, then each record in order. Stops
 * at the first fault and keeps it. */
typedef struct {
    bool pinned;
    uint8_t pin[GBC_ED25519_PUB];
    bool fp_pinned;
    uint8_t fp[GBC_SHA256_LEN]; /* SHA-256 of the key, as AUDIT_KEY_INFO gives it */
    bool have_key;
    uint8_t pub[GBC_ED25519_PUB];
    uint8_t prev[GBC_SHA256_LEN];
    bool anchored;
    uint64_t anchor_seq;
    uint8_t anchor_hash[GBC_SHA256_LEN];
    uint64_t records; /* records accepted */
    uint64_t last_seq;
    enum gba_fault fault;
    uint64_t fault_index; /* 0-based record index of the fault */
} gba_verifier_t;

/* pin may be NULL: then any GENESIS key is accepted and reported in v->pub. */
void gba_verify_begin(gba_verifier_t *v, const uint8_t *pin);
/* Optional: the GENESIS key must hash (SHA-256) to fp. Faults as
 * GBA_KEY_MISMATCH, like a pinned key. */
void gba_verify_fingerprint(gba_verifier_t *v, const uint8_t fp[GBC_SHA256_LEN]);
/* Optional: the record with this seq must exist and hash to hash. */
void gba_verify_anchor(gba_verifier_t *v, uint64_t seq, const uint8_t hash[GBC_SHA256_LEN]);
enum gba_fault gba_verify_header(gba_verifier_t *v, const uint8_t *hdr, size_t n);
/* n shorter than gba_rec_len() means the file ended inside this record. */
enum gba_fault gba_verify_record(gba_verifier_t *v, const uint8_t *rec, size_t n, gb_event_t *out);

/* After the last record: an empty log, or one ending before the anchor, fails. */
enum gba_fault gba_verify_end(gba_verifier_t *v);

/* Whole log in memory: header, every record, end. */
enum gba_fault gba_verify_buffer(gba_verifier_t *v, const uint8_t *log, size_t n);

/* The anchor's signature. */
gb_status_t gba_anchor_sign(const gb_key_t *priv, uint64_t seq, const uint8_t hash[GBC_SHA256_LEN],
                            uint8_t sig[GBC_ED25519_SIG]);
bool gba_anchor_verify(const uint8_t pub[GBC_ED25519_PUB], uint64_t seq,
                       const uint8_t hash[GBC_SHA256_LEN], const uint8_t sig[GBC_ED25519_SIG]);
/* The anchor file's bytes. decode checks the layout only (the signature
 * needs the key: gba_anchor_verify). */
void gba_anchor_encode(uint64_t seq, const uint8_t hash[GBC_SHA256_LEN],
                       const uint8_t sig[GBC_ED25519_SIG], uint8_t out[GBA_ANCHOR_LEN]);
bool gba_anchor_decode(const uint8_t *buf, size_t n, uint64_t *seq, uint8_t hash[GBC_SHA256_LEN],
                       uint8_t sig[GBC_ED25519_SIG]);

const char *gba_fault_name(enum gba_fault f);

#endif /* GBAUDIT_H */
