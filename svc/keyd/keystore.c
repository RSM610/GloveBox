/*
 * keystore.c - keystore slot codec and POSIX backend (M4).
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "keystore.h"

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <openssl/crypto.h>

static const uint8_t MAGIC_HDR[4] = {'G', 'B', 'K', 'H'};
static const uint8_t MAGIC_DRV[4] = {'G', 'B', 'K', 'D'};
#define KS_VERSION                                                                                 \
    3u /* 2: two copies per slot, with a generation number; 3: scrypt cost per wrapper */
#define KS_SUM_AT (KS_SLOT_SIZE - GBC_SHA256_LEN)
#define KS_GEN_AT (KS_SUM_AT - 8u)
/* magic, version, slot; four counts; two wrappers and a length; two scrypt costs */
_Static_assert(12u + 16u + 2u * GBC_WRAPPED_MAX + 4u + 24u <= KS_GEN_AT,
               "a driver slot fits its 512 bytes");

/* ---- POSIX backend ---- */

/* Only we can read or write it: a block device (the raw partition on the
 * target) or a regular file with one link; never followed through a
 * symlink. */
static bool keystore_node_ok(int fd)
{
    struct stat sb;
    if (fstat(fd, &sb) != 0)
        return false;
    const bool node = S_ISBLK(sb.st_mode) || (S_ISREG(sb.st_mode) && sb.st_nlink == 1);
    return node && sb.st_uid == geteuid() && (sb.st_mode & (S_IRWXG | S_IRWXO)) == 0;
}

gb_status_t ks_file_open(ks_file_t *f, const char *path, bool create)
{
    if (f == NULL || path == NULL)
        return GB_EINVAL;
    f->fd = -1;
    int flags = O_RDWR | O_NOFOLLOW;
#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif
    if (create)
        flags |= O_CREAT;
    int fd;
    do
        fd = open(path, flags, S_IRUSR | S_IWUSR); /* 0600 */
    while (fd < 0 && errno == EINTR);
    if (fd < 0) {
        if (errno == ENOENT)
            return GB_ENOENT;
        return errno == EACCES || errno == EPERM || errno == ELOOP || errno == EISDIR ? GB_EPERM
                                                                                      : GB_EBUSY;
    }
    if (!keystore_node_ok(fd)) {
        (void)close(fd);
        return GB_EPERM;
    }
    f->fd = fd;
    return GB_OK;
}

void ks_file_close(ks_file_t *f)
{
    if (f != NULL && f->fd >= 0) {
        (void)close(f->fd);
        f->fd = -1;
    }
}

/* the ops table fixes this callback's signature */
/* cppcheck-suppress constParameterCallback */
static gb_status_t file_read(void *ctx, uint32_t slot, uint8_t out[KS_SLOT_SIZE])
{
    const ks_file_t *f = ctx;
    if (f == NULL || f->fd < 0 || slot >= KS_PHYS_SLOTS)
        return GB_EINVAL;
    const off_t at = (off_t)slot * (off_t)KS_SLOT_SIZE;
    size_t got = 0;
    while (got < KS_SLOT_SIZE) {
        const ssize_t n = pread(f->fd, out + got, KS_SLOT_SIZE - got, at + (off_t)got);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0)
            return GB_EBUSY; /* an I/O error, not a bad request */
        if (n == 0)
            break; /* past the end of a new file: a never-written slot */
        got += (size_t)n;
    }
    memset(out + got, 0, KS_SLOT_SIZE - got);
    return GB_OK;
}

/* the ops table fixes this callback's signature */
/* cppcheck-suppress constParameterCallback */
static gb_status_t file_write(void *ctx, uint32_t slot, const uint8_t in[KS_SLOT_SIZE])
{
    const ks_file_t *f = ctx;
    if (f == NULL || f->fd < 0 || slot >= KS_PHYS_SLOTS)
        return GB_EINVAL;
    const off_t at = (off_t)slot * (off_t)KS_SLOT_SIZE;
    size_t put = 0;
    while (put < KS_SLOT_SIZE) {
        const ssize_t n = pwrite(f->fd, in + put, KS_SLOT_SIZE - put, at + (off_t)put);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0)
            return errno == ENOSPC ? GB_EFULL : GB_EBUSY;
        if (n == 0)
            return GB_EFULL; /* past the end of the partition */
        put += (size_t)n;
    }
    return fsync(f->fd) == 0 ? GB_OK : GB_EBUSY; /* durable before we answer */
}

ks_backend_t ks_file_backend(ks_file_t *f)
{
    ks_backend_t b = {file_read, file_write, f};
    return b;
}

/* ---- little-endian helpers ---- */

static void put32(uint8_t *p, uint32_t v)
{
    for (unsigned i = 0; i < 4; i++)
        p[i] = (uint8_t)(v >> (8u * i));
}

static uint32_t get32(const uint8_t *p)
{
    uint32_t v = 0;
    for (unsigned i = 0; i < 4; i++)
        v |= (uint32_t)p[i] << (8u * i);
    return v;
}

static void put64(uint8_t *p, uint64_t v)
{
    for (unsigned i = 0; i < 8u; i++)
        p[i] = (uint8_t)(v >> (8u * i));
}

static uint64_t get64(const uint8_t *p)
{
    uint64_t v = 0;
    for (unsigned i = 0; i < 8u; i++)
        v |= (uint64_t)p[i] << (8u * i);
    return v;
}

static bool all_zero(const uint8_t *p, size_t n)
{
    uint8_t acc = 0;
    for (size_t i = 0; i < n; i++)
        acc |= p[i];
    return acc == 0;
}

/* One copy of logical slot `slot`: GB_OK (and its generation), GB_ENOENT
 * if all zero, GB_ECRYPTO if damaged, foreign or moved; or an I/O error. */
static gb_status_t read_copy(const ks_backend_t *b, uint32_t phys, uint32_t slot,
                             const uint8_t magic[4], uint8_t buf[KS_SLOT_SIZE], uint64_t *gen)
{
    *gen = 0;
    gb_status_t st = b->read(b->ctx, phys, buf);
    if (st != GB_OK)
        return st;
    if (all_zero(buf, KS_SLOT_SIZE))
        return GB_ENOENT;
    uint8_t sum[GBC_SHA256_LEN];
    st = gbc_sha256(buf, KS_SUM_AT, sum);
    if (st != GB_OK)
        return st;
    if (!gbc_equal(sum, buf + KS_SUM_AT, sizeof sum) || memcmp(buf, magic, 4) != 0 ||
        get32(buf + 4) != KS_VERSION || get32(buf + 8) != slot)
        return GB_ECRYPTO; /* corrupt, foreign or moved copy */
    *gen = get64(buf + KS_GEN_AT);
    return GB_OK;
}

static bool usable(gb_status_t st)
{
    return st == GB_OK || st == GB_ENOENT || st == GB_ECRYPTO;
}

/* Both copies of a slot: which holds the newest valid version (0 = A,
 * 1 = B, -1 = neither), and its generation. buf gets that copy. */
static gb_status_t newest(const ks_backend_t *b, uint32_t slot, const uint8_t magic[4],
                          uint8_t buf[KS_SLOT_SIZE], int *which, uint64_t *gen,
                          gb_status_t *why_none)
{
    uint8_t other[KS_SLOT_SIZE];
    uint64_t ga = 0, gb = 0;
    const gb_status_t sa = read_copy(b, slot, slot, magic, buf, &ga);
    const gb_status_t sb = read_copy(b, KS_SLOTS + slot, slot, magic, other, &gb);
    *which = -1;
    *gen = 0;
    *why_none = (sa == GB_ECRYPTO && sb == GB_ECRYPTO) ? GB_ECRYPTO : GB_ENOENT;
    gb_status_t st = !usable(sa) ? sa : (!usable(sb) ? sb : GB_OK);
    if (st == GB_OK) {
        if (sa == GB_OK && (sb != GB_OK || ga >= gb)) {
            *which = 0;
            *gen = ga;
        } else if (sb == GB_OK) {
            *which = 1;
            *gen = gb;
            memcpy(buf, other, KS_SLOT_SIZE);
        }
    }
    OPENSSL_cleanse(other, sizeof other);
    return st;
}

/* Read the newest valid version of a slot: GB_ENOENT, GB_ECRYPTO as in
 * keystore.h. */
static gb_status_t read_checked(const ks_backend_t *b, uint32_t slot, const uint8_t magic[4],
                                uint8_t buf[KS_SLOT_SIZE])
{
    if (b == NULL || b->read == NULL || slot >= KS_SLOTS)
        return GB_EINVAL;
    int which = -1;
    uint64_t gen = 0;
    gb_status_t none = GB_ENOENT;
    const gb_status_t st = newest(b, slot, magic, buf, &which, &gen, &none);
    if (st != GB_OK)
        return st;
    if (which < 0) {
        OPENSSL_cleanse(buf, KS_SLOT_SIZE);
        return none;
    }
    return GB_OK;
}

/* Seal buf (generation after the newest valid copy, then the checksum) and
 * write it to the older copy first, then the other. */
static gb_status_t seal_and_write(const ks_backend_t *b, uint32_t slot, const uint8_t magic[4],
                                  uint8_t buf[KS_SLOT_SIZE])
{
    uint8_t cur[KS_SLOT_SIZE];
    int which = -1;
    uint64_t gen = 0;
    gb_status_t none = GB_ENOENT;
    gb_status_t st = newest(b, slot, magic, cur, &which, &gen, &none);
    OPENSSL_cleanse(cur, sizeof cur);
    if (st == GB_OK && gen == UINT64_MAX)
        st = GB_EFULL;
    if (st == GB_OK) {
        put64(buf + KS_GEN_AT, gen + 1u);
        st = gbc_sha256(buf, KS_SUM_AT, buf + KS_SUM_AT);
    }
    const uint32_t first = which == 0 ? KS_SLOTS + slot : slot; /* keep the newest until last */
    const uint32_t second = first == slot ? KS_SLOTS + slot : slot;
    if (st == GB_OK)
        st = b->write(b->ctx, first, buf);
    if (st == GB_OK)
        st = b->write(b->ctx, second, buf);
    OPENSSL_cleanse(buf, KS_SLOT_SIZE);
    return st;
}

/* ---- header (slot 0) ---- */

gb_status_t ks_store_header(const ks_backend_t *b, const ks_header_t *h)
{
    if (b == NULL || b->read == NULL || b->write == NULL || h == NULL ||
        h->state > KS_ERASE_PENDING)
        return GB_EINVAL;
    uint8_t buf[KS_SLOT_SIZE];
    memset(buf, 0, sizeof buf);
    memcpy(buf, MAGIC_HDR, 4);
    put32(buf + 4, KS_VERSION);
    put32(buf + 8, 0u);
    put32(buf + 12, h->epoch);
    put32(buf + 16, h->state);
    put32(buf + 20, h->owner);
    memcpy(buf + 24, h->device_secret, GBC_SECRET_LEN);
    return seal_and_write(b, 0u, MAGIC_HDR, buf);
}

gb_status_t ks_load_header(const ks_backend_t *b, ks_header_t *h)
{
    if (h == NULL)
        return GB_EINVAL;
    memset(h, 0, sizeof *h);
    uint8_t buf[KS_SLOT_SIZE];
    gb_status_t st = read_checked(b, 0u, MAGIC_HDR, buf);
    if (st == GB_OK) {
        h->epoch = get32(buf + 12);
        h->state = get32(buf + 16);
        h->owner = get32(buf + 20);
        memcpy(h->device_secret, buf + 24, GBC_SECRET_LEN);
        if (h->state > KS_ERASE_PENDING || h->owner > GB_MAX_DRIVERS) {
            ks_header_wipe(h);
            st = GB_ECRYPTO;
        }
    }
    OPENSSL_cleanse(buf, sizeof buf);
    return st;
}

/* ---- driver slots (1..100) ---- */

/* A wrapper is absent, or holds this slot's vault key: nonce, key, tag. */
static bool wrapped_len_ok(uint32_t len, uint32_t vkey_len)
{
    return len == 0u || len == GBC_NONCE_LEN + vkey_len + GBC_TAG_LEN;
}

/* A wrapper's scrypt cost: all zero with no wrapper, else in scrypt's
 * range (gbc_derive_kek still applies its own floor and memory cap). */
static bool kdf_ok(const gbc_scrypt_params_t *q, uint32_t len)
{
    if (len == 0u)
        return q->n == 0u && q->r == 0u && q->p == 0u;
    return q->n >= 2u && q->n <= (1ull << 24) && (q->n & (q->n - 1u)) == 0u && q->r >= 1u &&
           q->r <= 64u && q->p >= 1u && q->p <= 16u;
}

/* The same rules on store and on load. */
static bool driver_fields_ok(const ks_driver_t *r)
{
    return r->enrolled <= 1u && (r->vkey_len == 32u || r->vkey_len == GB_MAX_VKEY) &&
           wrapped_len_ok(r->phone_len, r->vkey_len) &&
           wrapped_len_ok(r->recovery_len, r->vkey_len) && kdf_ok(&r->phone_kdf, r->phone_len) &&
           kdf_ok(&r->recovery_kdf, r->recovery_len);
}

static void put_kdf(uint8_t *p, const gbc_scrypt_params_t *q)
{
    put32(p, (uint32_t)q->n);
    put32(p + 4, (uint32_t)q->r);
    put32(p + 8, (uint32_t)q->p);
}

static void get_kdf(const uint8_t *p, gbc_scrypt_params_t *q)
{
    q->n = get32(p);
    q->r = get32(p + 4);
    q->p = get32(p + 8);
}

gb_status_t ks_store_driver(const ks_backend_t *b, gb_driver_id_t d, const ks_driver_t *r)
{
    if (b == NULL || b->read == NULL || b->write == NULL || r == NULL || d < 1u ||
        d > GB_MAX_DRIVERS || !driver_fields_ok(r))
        return GB_EINVAL; /* never write a slot that would load as corrupt */
    uint8_t buf[KS_SLOT_SIZE];
    memset(buf, 0, sizeof buf);
    size_t p = 0;
    memcpy(buf, MAGIC_DRV, 4);
    put32(buf + 4, KS_VERSION);
    put32(buf + 8, d);
    p = 12;
    put32(buf + p, r->enrolled);
    put32(buf + p + 4, r->fail_count);
    put32(buf + p + 8, r->vkey_len);
    put32(buf + p + 12, r->phone_len);
    p += 16;
    memcpy(buf + p, r->phone, GBC_WRAPPED_MAX);
    p += GBC_WRAPPED_MAX;
    put32(buf + p, r->recovery_len);
    p += 4;
    memcpy(buf + p, r->recovery, GBC_WRAPPED_MAX);
    p += GBC_WRAPPED_MAX;
    put_kdf(buf + p, &r->phone_kdf);
    put_kdf(buf + p + 12, &r->recovery_kdf);
    return seal_and_write(b, d, MAGIC_DRV, buf);
}

gb_status_t ks_load_driver(const ks_backend_t *b, gb_driver_id_t d, ks_driver_t *r)
{
    if (r == NULL)
        return GB_EINVAL;
    memset(r, 0, sizeof *r);
    if (d < 1u || d > GB_MAX_DRIVERS)
        return GB_EINVAL;
    uint8_t buf[KS_SLOT_SIZE];
    gb_status_t st = read_checked(b, d, MAGIC_DRV, buf);
    if (st == GB_OK) {
        size_t p = 12;
        r->enrolled = get32(buf + p);
        r->fail_count = get32(buf + p + 4);
        r->vkey_len = get32(buf + p + 8);
        r->phone_len = get32(buf + p + 12);
        p += 16;
        memcpy(r->phone, buf + p, GBC_WRAPPED_MAX);
        p += GBC_WRAPPED_MAX;
        r->recovery_len = get32(buf + p);
        p += 4;
        memcpy(r->recovery, buf + p, GBC_WRAPPED_MAX);
        p += GBC_WRAPPED_MAX;
        get_kdf(buf + p, &r->phone_kdf);
        get_kdf(buf + p + 12, &r->recovery_kdf);
        if (!driver_fields_ok(r)) {
            ks_driver_wipe(r);
            st = GB_ECRYPTO;
        }
    }
    OPENSSL_cleanse(buf, sizeof buf);
    return st;
}

gb_status_t ks_erase_slot(const ks_backend_t *b, uint32_t slot)
{
    if (b == NULL || b->read == NULL || b->write == NULL || slot >= KS_SLOTS)
        return GB_EINVAL;
    gb_status_t st = GB_OK;
    if (slot != 0u) {
        /* An empty version, newer than whatever either copy holds, goes to
         * both copies first: zeroing one copy and losing power would
         * otherwise leave the other copy's wrappers as the newest valid. */
        ks_driver_t empty;
        memset(&empty, 0, sizeof empty);
        empty.vkey_len = 32u;
        st = ks_store_driver(b, slot, &empty);
    }
    uint8_t zero[KS_SLOT_SIZE];
    memset(zero, 0, sizeof zero);
    if (st == GB_OK)
        st = b->write(b->ctx, slot, zero);
    return st == GB_OK ? b->write(b->ctx, KS_SLOTS + slot, zero) : st;
}

void ks_header_wipe(ks_header_t *h)
{
    if (h != NULL)
        OPENSSL_cleanse(h, sizeof *h);
}

void ks_driver_wipe(ks_driver_t *r)
{
    if (r != NULL)
        OPENSSL_cleanse(r, sizeof *r);
}
