/*
 * test_crypto.c - libgbcrypto tests.
 * Tab 7: UT-M2-01 (known-answer vectors), UT-M2-02 (one flipped bit fails),
 * UT-M2-03 (keys are wiped), UT-M2-04 (a memory failure is never a bad key).
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/evp.h>

#include "../ossl_fail.h"
#include "gbcrypto.h"
#include "unity.h"

void setUp(void) {}
void tearDown(void) {}

/* Parse a hex string into out; returns the byte count. */
static size_t unhex(const char *s, uint8_t *out, size_t cap)
{
    size_t n = 0;
    for (; s[0] != '\0' && s[1] != '\0' && n < cap; s += 2) {
        const char pair[3] = {s[0], s[1], '\0'};
        char *end = NULL;
        const unsigned long v = strtoul(pair, &end, 16);
        TEST_ASSERT_TRUE(end == pair + 2);
        out[n++] = (uint8_t)v;
    }
    return n;
}

static void seq(uint8_t *p, size_t n, uint8_t start)
{
    for (size_t i = 0; i < n; i++)
        p[i] = (uint8_t)(start + i);
}

static const gbc_wrap_ctx_t CTX = {7u, GB_WRAP_PHONE, 1u};

/* UT-M2-01: SHA-256 of "abc" (FIPS 180-2) and of the empty string */
static void test_kat_sha256(void)
{
    uint8_t want[32], got[32];
    unhex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", want, 32);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbc_sha256((const uint8_t *)"abc", 3, got));
    TEST_ASSERT_EQUAL_MEMORY(want, got, 32);
    unhex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", want, 32);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbc_sha256(NULL, 0, got));
    TEST_ASSERT_EQUAL_MEMORY(want, got, 32);
}

/* UT-M2-01: scrypt, RFC 7914 section 12 vector 2 */
static void test_kat_scrypt_rfc7914(void)
{
    uint8_t want[64];
    unhex("fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b373162"
          "2eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640",
          want, 64);
    const gbc_scrypt_params_t p = {1024u, 8u, 16u};
    gb_key_t k;
    TEST_ASSERT_EQUAL_UINT32(
        GB_OK, gbc_scrypt((const uint8_t *)"password", 8, (const uint8_t *)"NaCl", 4, &p, &k, 64));
    TEST_ASSERT_EQUAL_size_t(64, k.len);
    TEST_ASSERT_EQUAL_MEMORY(want, k.b, 64);
    gb_key_wipe(&k);
}

/* Vector computed with `openssl kdf` on a hand-built password and salt; see README.md. */
/* UT-M2-01: the driver KEK's exact input layout */
static void test_kat_driver_kek_layout(void)
{
    uint8_t secret[32], dev[32], want[32];
    seq(secret, 32, 0x00);
    seq(dev, 32, 0x20);
    unhex("31b7d9de2ae03574e146883deaaa8c53632e3a648f5f132a53d8eb6a530ee8b6", want, 32);
    gb_key_t kek;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbc_derive_kek("482913", "FOB-0001", secret, dev, 7u,
                                                   GB_WRAP_PHONE, &GBC_SCRYPT_DEFAULT, &kek));
    TEST_ASSERT_EQUAL_size_t(32, kek.len);
    TEST_ASSERT_EQUAL_MEMORY(want, kek.b, 32);
    gb_key_wipe(&kek);
}

/* UT-M2-01: AES-256-GCM, McGrew-Viega test cases 13 and 14 (zero key and nonce) */
static void test_kat_aes256_gcm(void)
{
    gb_key_t key = {{0}, 32};
    uint8_t in[12 + 16 + 16], pt[32];
    size_t n = 0;

    memset(in, 0, sizeof in); /* case 13: empty plaintext */
    unhex("530f8afbc74536b9a963b4f1c4cb738b", in + 12, 16);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbc_open(&key, NULL, 0, in, 28, pt, sizeof pt, &n));
    TEST_ASSERT_EQUAL_size_t(0, n);

    memset(in, 0, sizeof in); /* case 14: 16 zero bytes */
    unhex("cea7403d4d606b6e074ec5d3baf39d18", in + 12, 16);
    unhex("d0d1c8a799996bf0265b98b5d48ab919", in + 28, 16);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbc_open(&key, NULL, 0, in, 44, pt, sizeof pt, &n));
    TEST_ASSERT_EQUAL_size_t(16, n);
    const uint8_t zero[16] = {0};
    TEST_ASSERT_EQUAL_MEMORY(zero, pt, 16);
}

/* UT-M2-01: Ed25519, RFC 8032 section 7.1 tests 1 and 2 */
static void test_kat_ed25519(void)
{
    const struct {
        const char *sk, *pk, *msg, *sig;
    } v[] = {
        {"9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
         "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
         "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
         "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"},
        {"4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
         "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
         "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
         "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"},
    };
    for (size_t i = 0; i < 2; i++) {
        gb_key_t sk = {{0}, 32};
        uint8_t pk[32], want_pk[32], msg[4], sig[64], want_sig[64];
        unhex(v[i].sk, sk.b, 32);
        unhex(v[i].pk, want_pk, 32);
        const size_t mlen = unhex(v[i].msg, msg, sizeof msg);
        unhex(v[i].sig, want_sig, 64);
        TEST_ASSERT_EQUAL_UINT32(GB_OK, gbc_ed25519_public(&sk, pk));
        TEST_ASSERT_EQUAL_MEMORY(want_pk, pk, 32);
        TEST_ASSERT_EQUAL_UINT32(GB_OK, gbc_ed25519_sign(&sk, mlen ? msg : NULL, mlen, sig));
        TEST_ASSERT_EQUAL_MEMORY(want_sig, sig, 64);
        TEST_ASSERT_TRUE(gbc_ed25519_verify(pk, mlen ? msg : NULL, mlen, sig));
    }
}

static gb_key_t test_kek(void)
{
    gb_key_t k = {{0}, 32};
    seq(k.b, 32, 0x40);
    return k;
}

/* UT-M2-02: flipping any single bit of a wrapped key makes unwrap fail */
static void test_wrap_any_bit_flip_fails(void)
{
    gb_key_t kek = test_kek(), vkey, back;
    uint8_t blob[GBC_WRAPPED_MAX];
    size_t n = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbc_key_random(&vkey, 64));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbc_wrap(&kek, &CTX, &vkey, blob, sizeof blob, &n));
    TEST_ASSERT_EQUAL_size_t(12 + 64 + 16, n);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbc_unwrap(&kek, &CTX, blob, n, &back));
    TEST_ASSERT_EQUAL_MEMORY(vkey.b, back.b, 64);
    for (size_t bit = 0; bit < n * 8u; bit++) {
        blob[bit / 8u] ^= (uint8_t)(1u << (bit % 8u));
        TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, gbc_unwrap(&kek, &CTX, blob, n, &back));
        TEST_ASSERT_EQUAL_size_t(0, back.len);
        blob[bit / 8u] ^= (uint8_t)(1u << (bit % 8u));
    }
    gb_key_wipe(&vkey);
}

/* UT-M2-02: a wrapper only opens for its own driver, kind and epoch, and KEK */
static void test_wrap_bound_to_context(void)
{
    gb_key_t kek = test_kek(), vkey, back;
    uint8_t blob[GBC_WRAPPED_MAX];
    size_t n = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbc_key_random(&vkey, 32));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbc_wrap(&kek, &CTX, &vkey, blob, sizeof blob, &n));
    const gbc_wrap_ctx_t other[] = {
        {8u, GB_WRAP_PHONE, 1u}, {7u, GB_WRAP_RECOVERY, 1u}, {7u, GB_WRAP_PHONE, 2u}};
    for (size_t i = 0; i < 3; i++)
        TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, gbc_unwrap(&kek, &other[i], blob, n, &back));
    kek.b[0] ^= 1u;
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, gbc_unwrap(&kek, &CTX, blob, n, &back));
    /* truncated or padded blobs */
    kek.b[0] ^= 1u;
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, gbc_unwrap(&kek, &CTX, blob, n - 1u, &back));
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, gbc_unwrap(&kek, &CTX, blob, 27, &back));
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, gbc_unwrap(&kek, &CTX, blob, 3, &back));
    gb_key_wipe(&vkey);
}

/* UT-M2-02: two wraps of the same key use different nonces */
static void test_wrap_nonce_is_fresh(void)
{
    gb_key_t kek = test_kek(), vkey;
    uint8_t a[GBC_WRAPPED_MAX], b[GBC_WRAPPED_MAX];
    size_t na = 0, nb = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbc_key_random(&vkey, 32));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbc_wrap(&kek, &CTX, &vkey, a, sizeof a, &na));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbc_wrap(&kek, &CTX, &vkey, b, sizeof b, &nb));
    TEST_ASSERT_FALSE(gbc_equal(a, b, GBC_NONCE_LEN));
    TEST_ASSERT_FALSE(gbc_equal(a, b, na));
    gb_key_wipe(&vkey);
}

/* UT-M2-02: seal/open reject a flipped AAD, nonce, ciphertext or tag bit */
static void test_seal_open_tamper(void)
{
    gb_key_t key = test_kek();
    const uint8_t aad[] = "record nav/home";
    const uint8_t msg[] = "51.5072,-0.1276";
    uint8_t box[64], pt[64];
    size_t n = 0, m = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK,
                             gbc_seal(&key, aad, sizeof aad, msg, sizeof msg, box, sizeof box, &n));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbc_open(&key, aad, sizeof aad, box, n, pt, sizeof pt, &m));
    TEST_ASSERT_EQUAL_MEMORY(msg, pt, sizeof msg);
    const size_t where[] = {0, 11, 12, 12 + sizeof msg - 1u, n - 1u};
    for (size_t i = 0; i < 5; i++) {
        box[where[i]] ^= 0x80u;
        memset(pt, 0xAA, sizeof pt);
        TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO,
                                 gbc_open(&key, aad, sizeof aad, box, n, pt, sizeof pt, &m));
        TEST_ASSERT_EQUAL_size_t(0, m);
        TEST_ASSERT_EQUAL_UINT8(0, pt[0]); /* no unauthenticated plaintext left behind */
        box[where[i]] ^= 0x80u;
    }
    uint8_t aad2[sizeof aad];
    memcpy(aad2, aad, sizeof aad);
    aad2[0] ^= 1u;
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO,
                             gbc_open(&key, aad2, sizeof aad2, box, n, pt, sizeof pt, &m));
}

/* UT-M2-02: a flipped bit in signature, message or public key fails verification */
static void test_ed25519_tamper(void)
{
    gb_key_t sk;
    uint8_t pk[32], sig[64];
    uint8_t msg[] = "seq=42 EV_LOCKDOWN";
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbc_ed25519_keygen(&sk, pk));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbc_ed25519_sign(&sk, msg, sizeof msg, sig));
    TEST_ASSERT_TRUE(gbc_ed25519_verify(pk, msg, sizeof msg, sig));
    for (size_t bit = 0; bit < (size_t)GBC_ED25519_SIG * 8u; bit += 7u) {
        sig[bit / 8u] ^= (uint8_t)(1u << (bit % 8u));
        TEST_ASSERT_FALSE(gbc_ed25519_verify(pk, msg, sizeof msg, sig));
        sig[bit / 8u] ^= (uint8_t)(1u << (bit % 8u));
    }
    msg[0] ^= 1u;
    TEST_ASSERT_FALSE(gbc_ed25519_verify(pk, msg, sizeof msg, sig));
    msg[0] ^= 1u;
    pk[5] ^= 1u;
    TEST_ASSERT_FALSE(gbc_ed25519_verify(pk, msg, sizeof msg, sig));
    TEST_ASSERT_FALSE(gbc_ed25519_verify(NULL, msg, sizeof msg, sig));
    gb_key_wipe(&sk);
}

/* UT-M2-03: gb_key_wipe leaves every byte zero and the key empty */
static void test_key_wipe(void)
{
    gb_key_t k;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbc_key_random(&k, GBC_KEY_MAX));
    uint8_t zero[GBC_KEY_MAX] = {0};
    TEST_ASSERT_FALSE(gbc_equal(k.b, zero, GBC_KEY_MAX));
    gb_key_wipe(&k);
    TEST_ASSERT_EQUAL_MEMORY(zero, k.b, GBC_KEY_MAX);
    TEST_ASSERT_EQUAL_size_t(0, k.len);
    gb_key_wipe(NULL); /* harmless */
}

/* UT-M2-03: every failure path leaves the output key wiped */
static void test_failures_leave_no_key(void)
{
    uint8_t secret[32] = {1}, dev[32] = {2};
    uint8_t zero[GBC_KEY_MAX] = {0};
    gb_key_t out;
    memset(&out, 0x5A, sizeof out);
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbc_derive_kek("", "fob", secret, dev, 7u, GB_WRAP_PHONE,
                                                       &GBC_SCRYPT_DEFAULT, &out));
    TEST_ASSERT_EQUAL_MEMORY(zero, out.b, GBC_KEY_MAX);
    TEST_ASSERT_EQUAL_size_t(0, out.len);

    gb_key_t kek = test_kek();
    uint8_t junk[12 + 32 + 16] = {0};
    memset(&out, 0x5A, sizeof out);
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, gbc_unwrap(&kek, &CTX, junk, sizeof junk, &out));
    TEST_ASSERT_EQUAL_MEMORY(zero, out.b, GBC_KEY_MAX);

    memset(&out, 0x5A, sizeof out);
    const gbc_scrypt_params_t bad = {1000u, 8u, 1u}; /* not a power of two */
    TEST_ASSERT_EQUAL_UINT32(
        GB_EINVAL, gbc_scrypt((const uint8_t *)"p", 1, (const uint8_t *)"s", 1, &bad, &out, 32));
    TEST_ASSERT_EQUAL_MEMORY(zero, out.b, GBC_KEY_MAX);
}

/* UT-M2-01: every KEK input matters (SR-16: PIN, phone share and device secret all needed) */
static void test_kek_depends_on_every_input(void)
{
    uint8_t secret[32], dev[32];
    seq(secret, 32, 0x00);
    seq(dev, 32, 0x20);
    gb_key_t base, k;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbc_derive_kek("482913", "FOB-0001", secret, dev, 7u,
                                                   GB_WRAP_PHONE, &GBC_SCRYPT_DEFAULT, &base));
    struct {
        const char *pin, *fob;
        int flip_secret, flip_dev;
        uint32_t driver, kind;
    } c[] = {
        {"482914", "FOB-0001", 0, 0, 7u, GB_WRAP_PHONE},
        {"482913", "FOB-0002", 0, 0, 7u, GB_WRAP_PHONE},
        {"482913", "FOB-0001", 1, 0, 7u, GB_WRAP_PHONE},
        {"482913", "FOB-0001", 0, 1, 7u, GB_WRAP_PHONE},
        {"482913", "FOB-0001", 0, 0, 8u, GB_WRAP_PHONE},
        {"482913", "FOB-0001", 0, 0, 7u, GB_WRAP_RECOVERY},
        /* moving a byte between PIN and fob ID must not collide (length prefixes) */
        {"48291", "3FOB-0001", 0, 0, 7u, GB_WRAP_PHONE},
    };
    for (size_t i = 0; i < sizeof c / sizeof c[0]; i++) {
        secret[31] ^= (uint8_t)c[i].flip_secret;
        dev[0] ^= (uint8_t)c[i].flip_dev;
        TEST_ASSERT_EQUAL_UINT32(GB_OK, gbc_derive_kek(c[i].pin, c[i].fob, secret, dev, c[i].driver,
                                                       c[i].kind, &GBC_SCRYPT_DEFAULT, &k));
        TEST_ASSERT_FALSE(gbc_equal(base.b, k.b, 32));
        secret[31] ^= (uint8_t)c[i].flip_secret;
        dev[0] ^= (uint8_t)c[i].flip_dev;
    }
    gb_key_wipe(&base);
    gb_key_wipe(&k);
}

/* UT-M2-01: weak or malformed inputs are refused before any work */
static void test_kek_refuses_bad_input(void)
{
    uint8_t s[32] = {0}, d[32] = {0};
    gb_key_t k;
    const gbc_scrypt_params_t weak = {1u << 14, 8u, 1u};
    char long_pin[GB_PIN_MAX + 4];
    memset(long_pin, '1', sizeof long_pin);
    long_pin[sizeof long_pin - 1u] = '\0';
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL,
                             gbc_derive_kek("1234", "", s, d, 7u, GB_WRAP_PHONE, &weak, &k));
    TEST_ASSERT_EQUAL_UINT32(
        GB_EINVAL, gbc_derive_kek(long_pin, "", s, d, 7u, GB_WRAP_PHONE, &GBC_SCRYPT_DEFAULT, &k));
    TEST_ASSERT_EQUAL_UINT32(
        GB_EINVAL, gbc_derive_kek("1234", "", s, d, 0u, GB_WRAP_PHONE, &GBC_SCRYPT_DEFAULT, &k));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbc_derive_kek("1234", "", s, d, GB_MAX_DRIVERS + 1u,
                                                       GB_WRAP_PHONE, &GBC_SCRYPT_DEFAULT, &k));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL,
                             gbc_derive_kek("1234", "", s, d, 7u, 3u, &GBC_SCRYPT_DEFAULT, &k));
    TEST_ASSERT_EQUAL_UINT32(
        GB_EINVAL, gbc_derive_kek(NULL, "", s, d, 7u, GB_WRAP_PHONE, &GBC_SCRYPT_DEFAULT, &k));
}

/* UT-M2-01: recovery codes round-trip and accept the forgiving spellings */
static void test_recovery_code(void)
{
    uint8_t in[32], out[32];
    char code[GB_RECOVERY_CHARS + 1u];
    for (int round = 0; round < 50; round++) {
        TEST_ASSERT_EQUAL_UINT32(GB_OK, gbc_random(in, 32));
        TEST_ASSERT_EQUAL_UINT32(GB_OK, gbc_recovery_encode(in, code));
        TEST_ASSERT_EQUAL_size_t(GB_RECOVERY_CHARS, strlen(code));
        TEST_ASSERT_EQUAL_UINT32(GB_OK, gbc_recovery_decode(code, out));
        TEST_ASSERT_EQUAL_MEMORY(in, out, 32);
    }
    /* all-0xFF: last character carries 1 data bit and 4 zero padding bits */
    memset(in, 0xFF, 32);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbc_recovery_encode(in, code));
    TEST_ASSERT_EQUAL_CHAR('G', code[GB_RECOVERY_CHARS - 1u]);
    /* lower case, dashes, spaces, and I/L/O read as 1/1/0 */
    memset(in, 0, 32);
    in[0] = 0x08; /* first char = 1 */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbc_recovery_encode(in, code));
    TEST_ASSERT_EQUAL_CHAR('1', code[0]);
    char messy[80];
    (void)snprintf(messy, sizeof messy, "l%.3s-%s", code + 1, code + 4);
    for (char *p = messy; *p; p++)
        if (*p == '0')
            *p = 'o';
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbc_recovery_decode(messy, out));
    TEST_ASSERT_EQUAL_MEMORY(in, out, 32);
}

/* UT-M2-02: malformed recovery codes are refused */
static void test_recovery_code_rejects(void)
{
    uint8_t in[32] = {0}, out[32];
    char code[GB_RECOVERY_CHARS + 1u];
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbc_recovery_encode(in, code));
    code[GB_RECOVERY_CHARS - 1u] = '1'; /* nonzero padding bit */
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbc_recovery_decode(code, out));
    code[GB_RECOVERY_CHARS - 1u] = '0';
    code[10] = 'U'; /* not in the alphabet */
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbc_recovery_decode(code, out));
    code[10] = '0';
    code[GB_RECOVERY_CHARS - 1u] = '\0'; /* one character short */
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbc_recovery_decode(code, out));
    char longer[GB_RECOVERY_CHARS + 2u];
    memset(longer, '0', sizeof longer);
    longer[sizeof longer - 1u] = '\0'; /* one character long */
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbc_recovery_decode(longer, out));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbc_recovery_decode(NULL, out));
}

/* UT-M2-02: argument and buffer checks */
static void test_argument_checks(void)
{
    gb_key_t key = test_kek(), small = {{0}, 16}, vk;
    uint8_t buf[80] = {0}, pt[8];
    size_t n = 1;
    TEST_ASSERT_EQUAL_UINT32(
        GB_EFULL,
        gbc_seal(&key, NULL, 0, (const uint8_t *)"01234567890123456789", 20, buf, 40, &n));
    TEST_ASSERT_EQUAL_size_t(0, n);
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL,
                             gbc_seal(&small, NULL, 0, (const uint8_t *)"abcd", 4, buf, 80, &n));
    TEST_ASSERT_EQUAL_UINT32(
        GB_OK, gbc_seal(&key, NULL, 0, (const uint8_t *)"0123456789", 10, buf, sizeof buf, &n));
    TEST_ASSERT_EQUAL_UINT32(GB_EFULL, gbc_open(&key, NULL, 0, buf, n, pt, sizeof pt, &n));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbc_key_random(&vk, GBC_KEY_MAX + 1u));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbc_key_random(&vk, 0));
    vk.len = 48; /* vault keys are 32 or 64 bytes */
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbc_wrap(&key, &CTX, &vk, buf, sizeof buf, &n));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbc_random(NULL, 4));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbc_ed25519_sign(&small, buf, 4, buf));
    TEST_ASSERT_FALSE(gbc_equal(NULL, buf, 4));
}

/* Encrypt with OpenSSL directly (not through gbcrypto), given a nonce and AAD. */
static size_t raw_gcm(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad,
                      size_t aad_len, const uint8_t *pt, size_t pt_len, uint8_t *out)
{
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    int n = 0;
    TEST_ASSERT_NOT_NULL(c);
    TEST_ASSERT_EQUAL_INT(1, EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), NULL, key, nonce));
    TEST_ASSERT_EQUAL_INT(1, EVP_EncryptUpdate(c, NULL, &n, aad, (int)aad_len));
    memcpy(out, nonce, 12);
    TEST_ASSERT_EQUAL_INT(1, EVP_EncryptUpdate(c, out + 12, &n, pt, (int)pt_len));
    TEST_ASSERT_EQUAL_INT(1, EVP_EncryptFinal_ex(c, out + 12 + pt_len, &n));
    TEST_ASSERT_EQUAL_INT(1, EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, 16, out + 12 + pt_len));
    EVP_CIPHER_CTX_free(c);
    return 12 + pt_len + 16;
}

/* UT-M2-01: the stored wrapper format is fixed: label, driver, kind, epoch, key length */
static void test_kat_wrap_format(void)
{
    gb_key_t kek = test_kek(), back;
    uint8_t vkey[64], nonce[12], blob[GBC_WRAPPED_MAX];
    seq(vkey, 64, 0x80);
    seq(nonce, 12, 0xA0);
    /* AAD written out byte by byte: "GBX-WRAP-v1" || 7 || phone (1) || epoch 3 || 64 */
    const uint8_t aad[] = {'G', 'B', 'X', '-', 'W', 'R', 'A', 'P', '-', 'v', '1', 7, 0, 0,
                           0,   1,   0,   0,   0,   3,   0,   0,   0,   64,  0,   0, 0};
    const size_t n = raw_gcm(kek.b, nonce, aad, sizeof aad, vkey, 64, blob);
    const gbc_wrap_ctx_t ctx = {7u, GB_WRAP_PHONE, 3u};
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbc_unwrap(&kek, &ctx, blob, n, &back));
    TEST_ASSERT_EQUAL_size_t(64, back.len);
    TEST_ASSERT_EQUAL_MEMORY(vkey, back.b, 64);
    gb_key_wipe(&back);
}

/* UT-M2-02: cost floors and ceilings, oversize inputs and bad contexts are refused */
static void test_guards(void)
{
    uint8_t s[32] = {0}, d[32] = {0};
    gb_key_t k = test_kek(), vk, out;
    const gbc_scrypt_params_t low_r = {1u << 17, 1u, 1u};
    const gbc_scrypt_params_t too_big = {1u << 20, 8u, 1u}; /* 1 GiB > GBC_KDF_MAX_MEM */
    /* 128 * r * N is exactly the cap, but scrypt also needs its p and
     * working blocks on top: over the cap */
    const gbc_scrypt_params_t at_cap = {1u << 18, 8u, 1u};
    const gbc_scrypt_params_t p_zero = {1u << 17, 8u, 0u};
    const gbc_scrypt_params_t huge_n = {1ull << 25, 8u, 1u};
    const gbc_scrypt_params_t big_p = {1024u, 8u, 17u};
    const gbc_scrypt_params_t big_r = {1024u, 65u, 1u};
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL,
                             gbc_derive_kek("1234", "", s, d, 7u, GB_WRAP_PHONE, &low_r, &out));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL,
                             gbc_derive_kek("1234", "", s, d, 7u, GB_WRAP_PHONE, &too_big, &out));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL,
                             gbc_derive_kek("1234", "", s, d, 7u, GB_WRAP_PHONE, &at_cap, &out));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL,
                             gbc_derive_kek("1234", "", s, d, 7u, GB_WRAP_PHONE, &p_zero, &out));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL,
                             gbc_derive_kek("1234", "", s, d, 7u, GB_WRAP_PHONE, &huge_n, &out));
    TEST_ASSERT_EQUAL_UINT32(
        GB_EINVAL, gbc_scrypt((const uint8_t *)"p", 1, (const uint8_t *)"s", 1, &huge_n, &out, 32));
    TEST_ASSERT_EQUAL_UINT32(
        GB_EINVAL, gbc_scrypt((const uint8_t *)"p", 1, (const uint8_t *)"s", 1, &big_p, &out, 32));
    TEST_ASSERT_EQUAL_UINT32(
        GB_EINVAL, gbc_scrypt((const uint8_t *)"p", 1, (const uint8_t *)"s", 1, &big_r, &out, 32));
    char fob[GB_FOB_MAX]; /* 32 characters with no NUL */
    memset(fob, 'F', sizeof fob);
    TEST_ASSERT_EQUAL_UINT32(
        GB_EINVAL, gbc_derive_kek("1234", fob, s, d, 7u, GB_WRAP_PHONE, &GBC_SCRYPT_DEFAULT, &out));

    uint8_t blob[GBC_WRAPPED_MAX];
    size_t n = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbc_key_random(&vk, 32));
    const gbc_wrap_ctx_t bad[] = {
        {0u, GB_WRAP_PHONE, 1u}, {GB_MAX_DRIVERS + 1u, GB_WRAP_PHONE, 1u}, {7u, 3u, 1u}};
    for (size_t i = 0; i < 3; i++) {
        TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbc_wrap(&k, &bad[i], &vk, blob, sizeof blob, &n));
        TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbc_unwrap(&k, &bad[i], blob, 60, &out));
    }

    /* seal wipes its output on failure, and refuses overlapping buffers */
    gb_key_t short_key = {{0}, 16};
    memset(blob, 0x77, sizeof blob);
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL,
                             gbc_seal(&short_key, NULL, 0, vk.b, 32, blob, sizeof blob, &n));
    const uint8_t zero[12 + 32 + 16] = {0};
    TEST_ASSERT_EQUAL_MEMORY(zero, blob, sizeof zero);
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbc_seal(&k, NULL, 0, blob + 4, 16, blob, sizeof blob, &n));

    /* open refuses overlapping buffers too, and leaves the input untouched */
    uint8_t sealed[12 + 32 + 16], copy[sizeof sealed], pt[64];
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbc_seal(&k, NULL, 0, vk.b, 32, sealed, sizeof sealed, &n));
    memcpy(copy, sealed, sizeof sealed);
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbc_open(&k, NULL, 0, sealed, n, sealed + 4, 40, &n));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbc_open(&k, NULL, 0, sealed + 8, 60 - 8, sealed, 60, &n));
    TEST_ASSERT_EQUAL_MEMORY(copy, sealed, sizeof sealed);
    TEST_ASSERT_EQUAL_UINT32(GB_OK,
                             gbc_open(&k, NULL, 0, sealed, sizeof sealed, pt, sizeof pt, &n));
    TEST_ASSERT_EQUAL_size_t(32, n);
    TEST_ASSERT_EQUAL_MEMORY(vk.b, pt, 32);
    gb_key_wipe(&vk);
}

/* RFC 5869 test cases 1 and 3 (SHA-256): the split vaultd makes of a
 * vault key is plain HKDF; different info gives an unrelated key; bad
 * arguments leave nothing behind. */
/* UT-M2-01 */
static void test_hkdf_vectors(void)
{
    gb_key_t ikm, out;
    memset(&ikm, 0, sizeof ikm);
    memset(ikm.b, 0x0b, 22);
    ikm.len = 22;
    uint8_t salt[13], info[10];
    for (uint8_t i = 0; i < 13u; i++)
        salt[i] = i;
    for (uint8_t i = 0; i < 10u; i++)
        info[i] = (uint8_t)(0xf0u + i);
    static const uint8_t okm1[42] = {
        0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a, 0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36,
        0x2f, 0x2a, 0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c, 0x5d, 0xb0, 0x2d, 0x56,
        0xec, 0xc4, 0xc5, 0xbf, 0x34, 0x00, 0x72, 0x08, 0xd5, 0xb8, 0x87, 0x18, 0x58, 0x65};
    TEST_ASSERT_EQUAL_UINT32(GB_OK,
                             gbc_hkdf_sha256(&ikm, salt, sizeof salt, info, sizeof info, &out, 42));
    TEST_ASSERT_EQUAL_size_t(42, out.len);
    TEST_ASSERT_EQUAL_MEMORY(okm1, out.b, 42);
    static const uint8_t okm3[42] = {
        0x8d, 0xa4, 0xe7, 0x75, 0xa5, 0x63, 0xc1, 0x8f, 0x71, 0x5f, 0x80, 0x2a, 0x06, 0x3c,
        0x5a, 0x31, 0xb8, 0xa1, 0x1f, 0x5c, 0x5e, 0xe1, 0x87, 0x9e, 0xc3, 0x45, 0x4e, 0x5f,
        0x3c, 0x73, 0x8d, 0x2d, 0x9d, 0x20, 0x13, 0x95, 0xfa, 0xa4, 0xb6, 0x1a, 0x96, 0xc8};
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbc_hkdf_sha256(&ikm, NULL, 0, NULL, 0, &out, 42));
    TEST_ASSERT_EQUAL_MEMORY(okm3, out.b, 42);
    gb_key_t other;
    info[0] ^= 1u;
    TEST_ASSERT_EQUAL_UINT32(
        GB_OK, gbc_hkdf_sha256(&ikm, salt, sizeof salt, info, sizeof info, &other, 42));
    TEST_ASSERT_TRUE(memcmp(okm1, other.b, 42) != 0);
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbc_hkdf_sha256(&ikm, NULL, 0, NULL, 0, &out, 0));
    TEST_ASSERT_EQUAL_size_t(0, out.len);
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL,
                             gbc_hkdf_sha256(&ikm, NULL, 0, NULL, 0, &out, GBC_KEY_MAX + 1u));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbc_hkdf_sha256(&ikm, NULL, 3, NULL, 0, &out, 32));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbc_hkdf_sha256(&ikm, NULL, 0, NULL, 3, &out, 32));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbc_hkdf_sha256(NULL, NULL, 0, NULL, 0, &out, 32));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbc_hkdf_sha256(&ikm, NULL, 0, NULL, 0, NULL, 32));
    gb_key_t empty_ikm;
    memset(&empty_ikm, 0, sizeof empty_ikm);
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbc_hkdf_sha256(&empty_ikm, NULL, 0, NULL, 0, &out, 32));
    /* out of memory inside OpenSSL is GB_EBUSY, never a key */
    ossl_fail_over = 0;
    const gb_status_t st = gbc_hkdf_sha256(&ikm, NULL, 0, NULL, 0, &out, 32);
    ossl_fail_over = SIZE_MAX;
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, st);
    TEST_ASSERT_EQUAL_size_t(0, out.len);
    gb_key_wipe(&ikm);
    gb_key_wipe(&out);
    gb_key_wipe(&other);
}

/* Inside OpenSSL, out of memory is GB_EBUSY: a caller must never take it for
 * a wrong key or a forged tag (keyd would count a guess, vaultd would close
 * the open vault, the keystore would call a good slot corrupt). Afterwards
 * the same calls work again. */
/* UT-M2-04 */
static void test_resource_failure_is_busy(void)
{
    gb_key_t k, kek, vk, back, sk;
    uint8_t sealed[64], blob[GBC_NONCE_LEN + 32u + GBC_TAG_LEN], pt[64], sum[GBC_SHA256_LEN];
    uint8_t pub[GBC_ED25519_PUB], sig[GBC_ED25519_SIG];
    /* 16 bytes, no terminating NUL: a byte list, not a string literal */
    static const uint8_t msg[16] = {'s', 'i', 'x', 't', 'e', 'e', 'n', ' ',
                                    'b', 'y', 't', 'e', ' ', 'm', 's', 'g'};
    const gbc_wrap_ctx_t ctx = {3u, GB_WRAP_PHONE, 1u};
    size_t n = 0, bn = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbc_key_random(&k, 32));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbc_key_random(&kek, 32));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbc_key_random(&vk, 32));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbc_ed25519_keygen(&sk, pub));
    TEST_ASSERT_EQUAL_UINT32(GB_OK,
                             gbc_seal(&k, NULL, 0, msg, sizeof msg, sealed, sizeof sealed, &n));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbc_wrap(&kek, &ctx, &vk, blob, sizeof blob, &bn));

    ossl_fail_over = 0; /* every OpenSSL allocation fails */
    size_t m = 1;
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, gbc_seal(&k, NULL, 0, msg, sizeof msg, pt, sizeof pt, &m));
    TEST_ASSERT_EQUAL_size_t(0, m);
    memset(pt, 0xAA, sizeof pt);
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, gbc_open(&k, NULL, 0, sealed, n, pt, sizeof pt, &m));
    TEST_ASSERT_EACH_EQUAL_UINT8(0, pt, sizeof msg);
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, gbc_unwrap(&kek, &ctx, blob, bn, &back));
    TEST_ASSERT_EQUAL_size_t(0, back.len);
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, gbc_sha256(msg, sizeof msg, sum));
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, gbc_ed25519_sign(&sk, msg, sizeof msg, sig));
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, gbc_ed25519_public(&sk, pub));
    /* only scrypt's large working memory fails */
    ossl_fail_over = (size_t)64u * 1024u;
    const gbc_scrypt_params_t p = {1u << 14, 8u, 1u}; /* 16 MiB */
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, gbc_scrypt(msg, sizeof msg, msg, sizeof msg, &p, &back, 32));
    TEST_ASSERT_EQUAL_size_t(0, back.len);

    ossl_fail_over = SIZE_MAX;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbc_open(&k, NULL, 0, sealed, n, pt, sizeof pt, &m));
    TEST_ASSERT_EQUAL_MEMORY(msg, pt, sizeof msg);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbc_unwrap(&kek, &ctx, blob, bn, &back));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbc_scrypt(msg, sizeof msg, msg, sizeof msg, &p, &back, 32));
    blob[GBC_NONCE_LEN] ^= 1u; /* and a real forgery is still GB_ECRYPTO */
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, gbc_unwrap(&kek, &ctx, blob, bn, &back));
    gb_key_wipe(&k);
    gb_key_wipe(&kek);
    gb_key_wipe(&vk);
    gb_key_wipe(&sk);
    gb_key_wipe(&back);
}

int main(void)
{
    if (ossl_fail_install() != 1)
        return 1;
    UNITY_BEGIN();
    RUN_TEST(test_kat_sha256);
    RUN_TEST(test_kat_scrypt_rfc7914);
    RUN_TEST(test_kat_driver_kek_layout);
    RUN_TEST(test_kat_aes256_gcm);
    RUN_TEST(test_kat_ed25519);
    RUN_TEST(test_wrap_any_bit_flip_fails);
    RUN_TEST(test_wrap_bound_to_context);
    RUN_TEST(test_wrap_nonce_is_fresh);
    RUN_TEST(test_seal_open_tamper);
    RUN_TEST(test_ed25519_tamper);
    RUN_TEST(test_key_wipe);
    RUN_TEST(test_failures_leave_no_key);
    RUN_TEST(test_kek_depends_on_every_input);
    RUN_TEST(test_kek_refuses_bad_input);
    RUN_TEST(test_recovery_code);
    RUN_TEST(test_recovery_code_rejects);
    RUN_TEST(test_argument_checks);
    RUN_TEST(test_kat_wrap_format);
    RUN_TEST(test_guards);
    RUN_TEST(test_resource_failure_is_busy);
    RUN_TEST(test_hkdf_vectors);
    return UNITY_END();
}
