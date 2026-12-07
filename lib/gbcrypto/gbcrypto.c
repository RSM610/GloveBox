/*
 * gbcrypto.c - OpenSSL 3 wrappers (M2). See gbcrypto.h for the design.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "gbcrypto.h"

#include <string.h>

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/rand.h>

const gbc_scrypt_params_t GBC_SCRYPT_DEFAULT = {1u << 17, 8u, 1u};

/* Domain-separation labels: every derived key and every AAD starts with
 * one, so a value made for one purpose is never valid for another. */
static const char LABEL_KEK[] = "GBX-KEK-v1";
static const char LABEL_WRAP[] = "GBX-WRAP-v1";

static void put32(uint8_t *p, uint32_t v)
{
    for (unsigned i = 0; i < 4; i++)
        p[i] = (uint8_t)(v >> (8u * i));
}

void gb_key_wipe(gb_key_t *k)
{
    if (k == NULL)
        return;
    OPENSSL_cleanse(k->b, sizeof k->b);
    k->len = 0;
}

gb_status_t gbc_random(uint8_t *buf, size_t n)
{
    if (buf == NULL || n == 0u || n > (size_t)INT32_MAX)
        return GB_EINVAL;
    return RAND_priv_bytes(buf, (int)n) == 1 ? GB_OK : GB_EBUSY; /* the DRBG failed */
}

gb_status_t gbc_key_random(gb_key_t *k, size_t len)
{
    if (k == NULL)
        return GB_EINVAL;
    gb_key_wipe(k);
    if (len == 0u || len > GBC_KEY_MAX)
        return GB_EINVAL;
    gb_status_t st = gbc_random(k->b, len);
    if (st != GB_OK)
        return st;
    k->len = len;
    return GB_OK;
}

bool gbc_equal(const void *a, const void *b, size_t len)
{
    if (a == NULL || b == NULL)
        return false;
    return CRYPTO_memcmp(a, b, len) == 0;
}

/* Bounded strlen: returns max when there is no NUL in the first max bytes. */
static size_t bounded_len(const char *s, size_t max)
{
    const char *nul = memchr(s, '\0', max);
    return nul == NULL ? max : (size_t)(nul - s);
}

static bool driver_ok(gb_driver_id_t d)
{
    return d >= 1u && d <= GB_MAX_DRIVERS;
}

static bool kind_ok(uint32_t kind)
{
    return kind == GB_WRAP_PHONE || kind == GB_WRAP_RECOVERY;
}

static bool scrypt_params_ok(const gbc_scrypt_params_t *q)
{
    const uint64_t n = q->n;
    return n >= 2u && n <= (1ull << 24) && (n & (n - 1u)) == 0u && q->r >= 1u && q->r <= 64u &&
           q->p >= 1u && q->p <= 16u;
}

/* The memory one derivation may use: scrypt needs about 128 * r * (N + p)
 * bytes; this allows that plus headroom, and is both the limit handed to
 * OpenSSL and what GBC_KDF_MAX_MEM is checked against. Within
 * scrypt_params_ok it stays below 2^41, far from overflow. */
static uint64_t scrypt_mem(const gbc_scrypt_params_t *q)
{
    return 129u * (uint64_t)q->r * ((uint64_t)q->n + q->p + 2u);
}

gb_status_t gbc_derive_kek(const char *pin, const char *fob_id, const uint8_t secret[GB_SHARE_LEN],
                           const uint8_t device_secret[GBC_SECRET_LEN], gb_driver_id_t driver,
                           uint32_t kind, const gbc_scrypt_params_t *params, gb_key_t *kek)
{
    if (kek == NULL)
        return GB_EINVAL;
    gb_key_wipe(kek);
    if (pin == NULL || fob_id == NULL || secret == NULL || device_secret == NULL ||
        params == NULL || !driver_ok(driver) || !kind_ok(kind))
        return GB_EINVAL;

    const size_t pin_len = bounded_len(pin, GB_PIN_MAX);
    const size_t fob_len = bounded_len(fob_id, GB_FOB_MAX);
    if (pin_len == 0u || pin_len >= GB_PIN_MAX || fob_len >= GB_FOB_MAX)
        return GB_EINVAL;
    /* never weaker than the default cost, and never more than GBC_KDF_MAX_MEM
     * of (locked) memory, so a bad parameter cannot exhaust RAM */
    if (!scrypt_params_ok(params) || params->n < GBC_SCRYPT_DEFAULT.n ||
        params->r < GBC_SCRYPT_DEFAULT.r || params->p < GBC_SCRYPT_DEFAULT.p ||
        scrypt_mem(params) > GBC_KDF_MAX_MEM)
        return GB_EINVAL;

    /* password = len(pin) || pin || len(fob) || fob || secret */
    uint8_t pass[4 + GB_PIN_MAX + 4 + GB_FOB_MAX + GB_SHARE_LEN];
    size_t pl = 0;
    put32(pass + pl, (uint32_t)pin_len);
    pl += 4;
    memcpy(pass + pl, pin, pin_len);
    pl += pin_len;
    put32(pass + pl, (uint32_t)fob_len);
    pl += 4;
    memcpy(pass + pl, fob_id, fob_len);
    pl += fob_len;
    memcpy(pass + pl, secret, GB_SHARE_LEN);
    pl += GB_SHARE_LEN;

    /* salt = label || device secret || driver || kind */
    uint8_t salt[sizeof LABEL_KEK - 1u + GBC_SECRET_LEN + 8u];
    size_t sl = 0;
    memcpy(salt, LABEL_KEK, sizeof LABEL_KEK - 1u);
    sl += sizeof LABEL_KEK - 1u;
    memcpy(salt + sl, device_secret, GBC_SECRET_LEN);
    sl += GBC_SECRET_LEN;
    put32(salt + sl, driver);
    sl += 4;
    put32(salt + sl, kind);
    sl += 4;

    const gb_status_t st = gbc_scrypt(pass, pl, salt, sl, params, kek, GBC_KEY_LEN);
    OPENSSL_cleanse(pass, sizeof pass);
    OPENSSL_cleanse(salt, sizeof salt);
    return st;
}

gb_status_t gbc_hkdf_sha256(const gb_key_t *ikm, const uint8_t *salt, size_t salt_len,
                            const uint8_t *info, size_t info_len, gb_key_t *out, size_t out_len)
{
    if (out == NULL)
        return GB_EINVAL;
    gb_key_wipe(out);
    if (ikm == NULL || ikm->len == 0u || ikm->len > GBC_KEY_MAX || out_len == 0u ||
        out_len > GBC_KEY_MAX || (salt == NULL && salt_len != 0u) ||
        (info == NULL && info_len != 0u))
        return GB_EINVAL;
    EVP_KDF *kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    EVP_KDF_CTX *kctx = kdf != NULL ? EVP_KDF_CTX_new(kdf) : NULL;
    EVP_KDF_free(kdf);
    if (kctx == NULL)
        return GB_EBUSY;
    /* OSSL_PARAM takes non-const pointers; nothing here is written */
    static char digest[] = "SHA256";
    static uint8_t empty;
    OSSL_PARAM params[5];
    size_t n = 0;
    params[n++] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest, 0);
    params[n++] =
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, (void *)(uintptr_t)ikm->b, ikm->len);
    if (salt_len > 0u)
        params[n++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT,
                                                        (void *)(uintptr_t)salt, salt_len);
    params[n++] = OSSL_PARAM_construct_octet_string(
        OSSL_KDF_PARAM_INFO, info_len > 0u ? (void *)(uintptr_t)info : &empty, info_len);
    params[n] = OSSL_PARAM_construct_end();
    const int ok = EVP_KDF_derive(kctx, out->b, out_len, params);
    EVP_KDF_CTX_free(kctx);
    if (ok != 1) {
        gb_key_wipe(out);
        return GB_EBUSY; /* the inputs were checked: memory or the library */
    }
    out->len = out_len;
    return GB_OK;
}

gb_status_t gbc_scrypt(const uint8_t *pass, size_t pass_len, const uint8_t *salt, size_t salt_len,
                       const gbc_scrypt_params_t *params, gb_key_t *out, size_t out_len)
{
    if (out == NULL)
        return GB_EINVAL;
    gb_key_wipe(out);
    if (pass == NULL || salt == NULL || params == NULL || out_len == 0u || out_len > GBC_KEY_MAX)
        return GB_EINVAL;
    if (!scrypt_params_ok(params))
        return GB_EINVAL;
    if (EVP_PBE_scrypt((const char *)pass, pass_len, salt, salt_len, params->n, params->r,
                       params->p, scrypt_mem(params), out->b, out_len) != 1) {
        /* the inputs were checked, so this is memory or the library: a
         * resource failure, never a wrong credential */
        gb_key_wipe(out);
        return GB_EBUSY;
    }
    out->len = out_len;
    return GB_OK;
}

/* AES-256-GCM in one place. enc: encrypt pt -> ct + tag; else decrypt. */
static gb_status_t gcm(bool enc, const gb_key_t *key, const uint8_t nonce[GBC_NONCE_LEN],
                       const uint8_t *aad, size_t aad_len, const uint8_t *in, size_t in_len,
                       uint8_t *out, uint8_t tag[GBC_TAG_LEN])
{
    if (key == NULL || key->len != GBC_KEY_LEN || in_len > (size_t)INT32_MAX ||
        aad_len > (size_t)INT32_MAX)
        return GB_EINVAL;
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    if (c == NULL)
        return GB_EBUSY; /* out of memory: not a bad key or tag */

    /* Only a tag that does not match is GB_ECRYPTO; any other failure is
     * the library or memory (GB_EBUSY), so a caller never takes it for a
     * wrong key and counts it against a driver. */
    gb_status_t st = GB_EBUSY;
    int n = 0;
    if (EVP_CipherInit_ex(c, EVP_aes_256_gcm(), NULL, NULL, NULL, enc ? 1 : 0) != 1 ||
        EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_IVLEN, (int)GBC_NONCE_LEN, NULL) != 1 ||
        EVP_CipherInit_ex(c, NULL, NULL, key->b, nonce, enc ? 1 : 0) != 1)
        goto out;
    if (aad_len > 0u && EVP_CipherUpdate(c, NULL, &n, aad, (int)aad_len) != 1)
        goto out;
    if (in_len > 0u && EVP_CipherUpdate(c, out, &n, in, (int)in_len) != 1)
        goto out;
    if (!enc && EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, (int)GBC_TAG_LEN, tag) != 1)
        goto out;
    if (EVP_CipherFinal_ex(c, out + in_len, &n) != 1) {
        if (!enc)
            st = GB_ECRYPTO; /* tag mismatch */
        goto out;
    }
    if (enc && EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, (int)GBC_TAG_LEN, tag) != 1)
        goto out;
    st = GB_OK;
out:
    EVP_CIPHER_CTX_free(c);
    return st;
}

gb_status_t gbc_seal(const gb_key_t *key, const uint8_t *aad, size_t aad_len, const uint8_t *pt,
                     size_t pt_len, uint8_t *out, size_t cap, size_t *out_len)
{
    if (out_len == NULL)
        return GB_EINVAL;
    *out_len = 0;
    if (out == NULL || (pt == NULL && pt_len != 0u) || (aad == NULL && aad_len != 0u))
        return GB_EINVAL;
    if (pt_len > SIZE_MAX - GBC_NONCE_LEN - GBC_TAG_LEN)
        return GB_EINVAL;
    const size_t total = GBC_NONCE_LEN + pt_len + GBC_TAG_LEN;
    /* the nonce is written to out first, so pt must not overlap out */
    if (pt_len != 0u && (uintptr_t)pt < (uintptr_t)out + total &&
        (uintptr_t)out < (uintptr_t)pt + pt_len)
        return GB_EINVAL;
    if (cap < total)
        return GB_EFULL;

    /* A fresh random 96-bit nonce per message. Keys here encrypt far fewer
     * than 2^32 messages, so random nonces stay well inside the GCM limit. */
    gb_status_t st = gbc_random(out, GBC_NONCE_LEN);
    if (st != GB_OK)
        return st;
    st = gcm(true, key, out, aad, aad_len, pt, pt_len, out + GBC_NONCE_LEN,
             out + GBC_NONCE_LEN + pt_len);
    if (st != GB_OK) {
        OPENSSL_cleanse(out, total);
        return st;
    }
    *out_len = total;
    return GB_OK;
}

gb_status_t gbc_open(const gb_key_t *key, const uint8_t *aad, size_t aad_len, const uint8_t *in,
                     size_t in_len, uint8_t *pt, size_t cap, size_t *pt_len)
{
    if (pt_len == NULL)
        return GB_EINVAL;
    *pt_len = 0;
    if (in == NULL || pt == NULL || (aad == NULL && aad_len != 0u))
        return GB_EINVAL;
    if (in_len < GBC_NONCE_LEN + GBC_TAG_LEN)
        return GB_ECRYPTO; /* too short to be ours: same answer as a bad tag */
    const size_t ct_len = in_len - GBC_NONCE_LEN - GBC_TAG_LEN;
    if (cap < ct_len)
        return GB_EFULL;
    /* pt is written (and wiped on a bad tag) while in is still read: they
     * must not overlap, as in gbc_seal */
    if (ct_len != 0u && (uintptr_t)pt < (uintptr_t)in + in_len &&
        (uintptr_t)in < (uintptr_t)pt + ct_len)
        return GB_EINVAL;

    uint8_t tag[GBC_TAG_LEN];
    memcpy(tag, in + GBC_NONCE_LEN + ct_len, GBC_TAG_LEN);
    gb_status_t st = gcm(false, key, in, aad, aad_len, in + GBC_NONCE_LEN, ct_len, pt, tag);
    if (st != GB_OK) {
        OPENSSL_cleanse(pt, ct_len); /* never release unauthenticated plaintext */
        return st == GB_EINVAL || st == GB_EBUSY ? st : GB_ECRYPTO;
    }
    *pt_len = ct_len;
    return GB_OK;
}

/* AAD = label || driver || kind || epoch || vault key length */
static size_t wrap_aad(const gbc_wrap_ctx_t *ctx, size_t vkey_len, uint8_t *aad)
{
    size_t n = sizeof LABEL_WRAP - 1u;
    memcpy(aad, LABEL_WRAP, n);
    put32(aad + n, ctx->driver);
    put32(aad + n + 4u, ctx->kind);
    put32(aad + n + 8u, ctx->epoch);
    put32(aad + n + 12u, (uint32_t)vkey_len);
    return n + 16u;
}

static bool vkey_len_ok(size_t len)
{
    return len == 32u || len == GB_MAX_VKEY;
}

gb_status_t gbc_wrap(const gb_key_t *kek, const gbc_wrap_ctx_t *ctx, const gb_key_t *vkey,
                     uint8_t *out, size_t cap, size_t *out_len)
{
    if (out_len == NULL)
        return GB_EINVAL;
    *out_len = 0;
    if (kek == NULL || ctx == NULL || vkey == NULL || !vkey_len_ok(vkey->len) ||
        !driver_ok(ctx->driver) || !kind_ok(ctx->kind))
        return GB_EINVAL;
    uint8_t aad[sizeof LABEL_WRAP - 1u + 16u];
    const size_t aad_len = wrap_aad(ctx, vkey->len, aad);
    return gbc_seal(kek, aad, aad_len, vkey->b, vkey->len, out, cap, out_len);
}

gb_status_t gbc_unwrap(const gb_key_t *kek, const gbc_wrap_ctx_t *ctx, const uint8_t *in,
                       size_t in_len, gb_key_t *vkey)
{
    if (vkey == NULL)
        return GB_EINVAL;
    gb_key_wipe(vkey);
    if (kek == NULL || ctx == NULL || in == NULL || !driver_ok(ctx->driver) || !kind_ok(ctx->kind))
        return GB_EINVAL;
    if (in_len < GBC_NONCE_LEN + GBC_TAG_LEN)
        return GB_ECRYPTO;
    const size_t klen = in_len - GBC_NONCE_LEN - GBC_TAG_LEN;
    if (!vkey_len_ok(klen))
        return GB_ECRYPTO;

    uint8_t aad[sizeof LABEL_WRAP - 1u + 16u];
    const size_t aad_len = wrap_aad(ctx, klen, aad);
    size_t got = 0;
    gb_status_t st = gbc_open(kek, aad, aad_len, in, in_len, vkey->b, sizeof vkey->b, &got);
    if (st != GB_OK || got != klen) {
        gb_key_wipe(vkey);
        return st == GB_EINVAL || st == GB_EBUSY ? st : GB_ECRYPTO;
    }
    vkey->len = got;
    return GB_OK;
}

/* ---- Ed25519 ---- */

static EVP_PKEY *ed_priv(const gb_key_t *priv)
{
    if (priv == NULL || priv->len != GBC_ED25519_PRIV)
        return NULL;
    return EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, priv->b, GBC_ED25519_PRIV);
}

gb_status_t gbc_ed25519_public(const gb_key_t *priv, uint8_t pub[GBC_ED25519_PUB])
{
    if (pub == NULL)
        return GB_EINVAL;
    EVP_PKEY *k = ed_priv(priv);
    if (k == NULL)
        return priv == NULL || priv->len != GBC_ED25519_PRIV ? GB_EINVAL : GB_EBUSY;
    size_t n = GBC_ED25519_PUB;
    gb_status_t st =
        (EVP_PKEY_get_raw_public_key(k, pub, &n) == 1 && n == GBC_ED25519_PUB) ? GB_OK : GB_EBUSY;
    EVP_PKEY_free(k);
    return st;
}

gb_status_t gbc_ed25519_keygen(gb_key_t *priv, uint8_t pub[GBC_ED25519_PUB])
{
    if (priv == NULL || pub == NULL)
        return GB_EINVAL;
    gb_status_t st = gbc_key_random(priv, GBC_ED25519_PRIV);
    if (st == GB_OK)
        st = gbc_ed25519_public(priv, pub);
    if (st != GB_OK)
        gb_key_wipe(priv);
    return st;
}

gb_status_t gbc_ed25519_sign(const gb_key_t *priv, const uint8_t *msg, size_t len,
                             uint8_t sig[GBC_ED25519_SIG])
{
    if (sig == NULL || (msg == NULL && len != 0u))
        return GB_EINVAL;
    EVP_PKEY *k = ed_priv(priv);
    if (k == NULL)
        return priv == NULL || priv->len != GBC_ED25519_PRIV ? GB_EINVAL : GB_EBUSY;
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    gb_status_t st = GB_EBUSY;
    size_t n = GBC_ED25519_SIG;
    static const uint8_t empty = 0;
    if (c != NULL && EVP_DigestSignInit(c, NULL, NULL, NULL, k) == 1 &&
        EVP_DigestSign(c, sig, &n, len ? msg : &empty, len) == 1 && n == GBC_ED25519_SIG)
        st = GB_OK;
    EVP_MD_CTX_free(c);
    EVP_PKEY_free(k);
    if (st != GB_OK)
        OPENSSL_cleanse(sig, GBC_ED25519_SIG);
    return st;
}

bool gbc_ed25519_verify(const uint8_t pub[GBC_ED25519_PUB], const uint8_t *msg, size_t len,
                        const uint8_t sig[GBC_ED25519_SIG])
{
    if (pub == NULL || sig == NULL || (msg == NULL && len != 0u))
        return false;
    EVP_PKEY *k = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, pub, GBC_ED25519_PUB);
    if (k == NULL)
        return false;
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    static const uint8_t empty = 0;
    const bool ok = c != NULL && EVP_DigestVerifyInit(c, NULL, NULL, NULL, k) == 1 &&
                    EVP_DigestVerify(c, sig, GBC_ED25519_SIG, len ? msg : &empty, len) == 1;
    EVP_MD_CTX_free(c);
    EVP_PKEY_free(k);
    return ok;
}

gb_status_t gbc_sha256(const uint8_t *data, size_t len, uint8_t out[GBC_SHA256_LEN])
{
    if (out == NULL || (data == NULL && len != 0u))
        return GB_EINVAL;
    unsigned int n = 0;
    static const uint8_t empty = 0;
    if (EVP_Digest(len ? data : &empty, len, out, &n, EVP_sha256(), NULL) != 1 ||
        n != GBC_SHA256_LEN)
        return GB_EBUSY; /* memory or library: never "this data is bad" */
    return GB_OK;
}

/* ---- recovery code: Crockford base32, big-endian bit order ---- */

static const char B32[] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
static const size_t SHARE_BITS = (size_t)GB_SHARE_LEN * 8u;

gb_status_t gbc_recovery_encode(const uint8_t in[GB_SHARE_LEN], char out[GB_RECOVERY_CHARS + 1u])
{
    if (in == NULL || out == NULL)
        return GB_EINVAL;
    for (size_t i = 0; i < GB_RECOVERY_CHARS; i++) {
        unsigned v = 0;
        for (size_t b = 0; b < 5u; b++) {
            const size_t bit = i * 5u + b; /* bits past 255 are zero padding */
            unsigned x = 0;
            if (bit < SHARE_BITS)
                x = (in[bit / 8u] >> (7u - bit % 8u)) & 1u;
            v = (v << 1) | x;
        }
        out[i] = B32[v];
    }
    out[GB_RECOVERY_CHARS] = '\0';
    return GB_OK;
}

static int b32_value(char c)
{
    if (c >= 'a' && c <= 'z')
        c = (char)(c - 'a' + 'A');
    if (c == 'I' || c == 'L')
        c = '1';
    if (c == 'O')
        c = '0';
    const char *p = c ? strchr(B32, c) : NULL;
    return p == NULL ? -1 : (int)(p - B32);
}

gb_status_t gbc_recovery_decode(const char *in, uint8_t out[GB_SHARE_LEN])
{
    if (in == NULL || out == NULL)
        return GB_EINVAL;
    uint8_t buf[GB_SHARE_LEN];
    memset(buf, 0, sizeof buf);
    size_t nch = 0;
    gb_status_t st = GB_OK;

    for (const char *p = in; *p != '\0'; p++) {
        if (*p == '-' || *p == ' ')
            continue;
        const int v = b32_value(*p);
        if (v < 0 || nch >= GB_RECOVERY_CHARS) {
            st = GB_EINVAL;
            break;
        }
        for (size_t b = 0; b < 5u; b++) {
            const size_t bit = nch * 5u + b;
            const unsigned x = ((unsigned)v >> (4u - b)) & 1u;
            if (bit < SHARE_BITS)
                buf[bit / 8u] = (uint8_t)(buf[bit / 8u] | (x << (7u - bit % 8u)));
            else if (x != 0u)
                st = GB_EINVAL; /* padding bits must be zero: one spelling per code */
        }
        nch++;
    }
    if (st == GB_OK && nch != GB_RECOVERY_CHARS)
        st = GB_EINVAL;
    if (st == GB_OK)
        memcpy(out, buf, sizeof buf);
    OPENSSL_cleanse(buf, sizeof buf);
    return st;
}
