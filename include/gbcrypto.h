/*
 * gbcrypto.h - libgbcrypto: every cryptographic operation Glovebox uses (M2).
 *
 * Thin wrappers over OpenSSL 3 (rule: no home-made crypto). Callers never
 * touch OpenSSL directly, so the primitives and their parameters are fixed
 * in one place:
 *   - driver key-encryption key: scrypt over PIN, fob ID and a 256-bit share
 *     or recovery code, salted with the device secret and driver ID (SR-16);
 *   - vault key wrappers: AES-256-GCM, random 96-bit nonce, bound to the
 *     driver, wrapper kind and epoch through the associated data (SR-30);
 *   - audit signatures: Ed25519; audit chain and key fingerprint: SHA-256;
 *   - recovery code: 32 random bytes shown as 52 Crockford base32 characters.
 *
 * Keys live in gb_key_t, a fixed-size value that gb_key_wipe() clears with
 * OPENSSL_cleanse. Nothing calls mlockall: QNX does not page memory out to
 * disk, and the policy keeps the dumper away from the services (S4).
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef GBCRYPTO_H
#define GBCRYPTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "glovebox_msgs.h"

#define GBC_KEY_MAX      64u /* largest key held (a domain master key is at most this) */
#define GBC_KEY_LEN      32u /* AES-256 and scrypt output */
#define GBC_NONCE_LEN    12u /* AES-GCM nonce */
#define GBC_TAG_LEN      16u /* AES-GCM tag */
#define GBC_SECRET_LEN   32u /* device secret */
#define GBC_SHA256_LEN   32u
#define GBC_ED25519_PUB  32u
#define GBC_ED25519_PRIV 32u
#define GBC_ED25519_SIG  64u
#define GBC_KDF_MAX_MEM  (256ull << 20) /* cap on one scrypt derivation: 256 MiB */

/* A wrapped vault key: nonce || ciphertext || tag. */
#define GBC_WRAPPED_MAX (GBC_NONCE_LEN + GB_MAX_VKEY + GBC_TAG_LEN)

typedef struct {
    uint8_t b[GBC_KEY_MAX];
    size_t len; /* bytes in use; 0 = empty */
} gb_key_t;

/* scrypt cost. Defaults follow OWASP's scrypt minimum (N=2^17, r=8, p=1,
 * 128 MiB). Measured on the target in spike S1; may only go up. */
typedef struct {
    uint64_t n;
    uint64_t r;
    uint64_t p;
} gbc_scrypt_params_t;

extern const gbc_scrypt_params_t GBC_SCRYPT_DEFAULT;

/* Associated data that binds a wrapper to where it belongs. */
typedef struct {
    gb_driver_id_t driver;
    uint32_t kind; /* GB_WRAP_PHONE or GB_WRAP_RECOVERY */
    uint32_t epoch;
} gbc_wrap_ctx_t;

/* Clear a key (OPENSSL_cleanse) and mark it empty. Safe on NULL. */
void gb_key_wipe(gb_key_t *k);

/* Fill buf with n bytes from the private DRBG. GB_EBUSY on failure. */
gb_status_t gbc_random(uint8_t *buf, size_t n);

/* A fresh random key of len bytes (len <= GBC_KEY_MAX). */
gb_status_t gbc_key_random(gb_key_t *k, size_t len);

/* Raw scrypt (RFC 7914) with parameter checks: N a power of two from 2
 * to 2^24, 1 <= r <= 64, 1 <= p <= 16, out_len <= GBC_KEY_MAX. Used by
 * gbc_derive_kek and by the known-answer tests. */
gb_status_t gbc_scrypt(const uint8_t *pass, size_t pass_len, const uint8_t *salt, size_t salt_len,
                       const gbc_scrypt_params_t *params, gb_key_t *out, size_t out_len);

/* HKDF-SHA256 (RFC 5869) through OpenSSL 3's EVP_KDF: one key of out_len
 * bytes (1..GBC_KEY_MAX) from ikm, with an optional salt and an info string
 * that names what the key is for, so no key does two jobs. vaultd splits a
 * driver's vault key into its domain master key and its record key with
 * it. On any failure *out is empty: GB_EINVAL for bad arguments, GB_EBUSY
 * for a library or memory failure. */
gb_status_t gbc_hkdf_sha256(const gb_key_t *ikm, const uint8_t *salt, size_t salt_len,
                            const uint8_t *info, size_t info_len, gb_key_t *out, size_t out_len);

/* Driver key-encryption key (SR-16): needs the PIN, the 256-bit secret
 * (phone share or decoded recovery code) and the device secret. The fob ID
 * is mixed in when there is one; it may be empty (the demo has no fob).
 * Cost is at least GBC_SCRYPT_DEFAULT and at most GBC_KDF_MAX_MEM bytes;
 * callers run one derivation at a time. Inputs are
 * length-prefixed before hashing so no two input sets collide. kind goes
 * into the salt, so the phone and recovery wrappers get different keys. */
gb_status_t gbc_derive_kek(const char *pin, const char *fob_id, const uint8_t secret[GB_SHARE_LEN],
                           const uint8_t device_secret[GBC_SECRET_LEN], gb_driver_id_t driver,
                           uint32_t kind, const gbc_scrypt_params_t *params, gb_key_t *kek);

/* Wrap a vault key (32 or 64 bytes) under a 32-byte KEK. out must hold
 * GBC_NONCE_LEN + vkey->len + GBC_TAG_LEN bytes; *out_len is set. */
gb_status_t gbc_wrap(const gb_key_t *kek, const gbc_wrap_ctx_t *ctx, const gb_key_t *vkey,
                     uint8_t *out, size_t cap, size_t *out_len);

/* Unwrap. Any wrong input (KEK, context, nonce, ciphertext, tag) gives
 * GB_ECRYPTO with *vkey wiped: a wrong PIN looks like any other failure.
 * Memory or library failures here, in gbc_open and in the scrypt behind
 * gbc_derive_kek are GB_EBUSY: never taken for a wrong credential. */
gb_status_t gbc_unwrap(const gb_key_t *kek, const gbc_wrap_ctx_t *ctx, const uint8_t *in,
                       size_t in_len, gb_key_t *vkey);

/* General AES-256-GCM, for the fallback record encryption. out gets
 * nonce || ciphertext || tag (pt_len + 28 bytes). pt and out must not
 * overlap (GB_EINVAL), because the nonce is written to out first. */
gb_status_t gbc_seal(const gb_key_t *key, const uint8_t *aad, size_t aad_len, const uint8_t *pt,
                     size_t pt_len, uint8_t *out, size_t cap, size_t *out_len);
gb_status_t gbc_open(const gb_key_t *key, const uint8_t *aad, size_t aad_len, const uint8_t *in,
                     size_t in_len, uint8_t *pt, size_t cap, size_t *pt_len);

/* Ed25519 for the audit log. The private key is a 32-byte seed in a gb_key_t. */
gb_status_t gbc_ed25519_keygen(gb_key_t *priv, uint8_t pub[GBC_ED25519_PUB]);
gb_status_t gbc_ed25519_public(const gb_key_t *priv, uint8_t pub[GBC_ED25519_PUB]);
gb_status_t gbc_ed25519_sign(const gb_key_t *priv, const uint8_t *msg, size_t len,
                             uint8_t sig[GBC_ED25519_SIG]);
bool gbc_ed25519_verify(const uint8_t pub[GBC_ED25519_PUB], const uint8_t *msg, size_t len,
                        const uint8_t sig[GBC_ED25519_SIG]);

gb_status_t gbc_sha256(const uint8_t *data, size_t len, uint8_t out[GBC_SHA256_LEN]);

/* Constant-time comparison. */
bool gbc_equal(const void *a, const void *b, size_t len);

/* Recovery code: 32 bytes <-> 52 Crockford base32 characters (tab 3).
 * encode writes GB_RECOVERY_CHARS + 1 bytes including the NUL.
 * decode accepts lower case, ignores '-' and ' ', reads I and L as 1 and O
 * as 0 (Crockford), and rejects anything else or nonzero padding bits. */
gb_status_t gbc_recovery_encode(const uint8_t in[GB_SHARE_LEN], char out[GB_RECOVERY_CHARS + 1u]);
gb_status_t gbc_recovery_decode(const char *in, uint8_t out[GB_SHARE_LEN]);

#endif /* GBCRYPTO_H */
