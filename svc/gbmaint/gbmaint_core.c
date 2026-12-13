/*
 * gbmaint_core.c - the boot-time erase step (SR-33); see gbmaint.h.
 * Everything here runs on a host too (UT-SR33-01); the QNX side adds only
 * the command line and mkqnx6fs.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "gbmaint.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "gbcrypto.h"
#include "keystore.h"

#define ZERO_CHUNK ((size_t)64u * 1024u)

static const uint8_t ZEROS[ZERO_CHUNK];

/* ---- block-level overwrite ---- */

gb_status_t gbmaint_zero(const char *dev, uint64_t *bytes)
{
    if (dev == NULL || bytes == NULL)
        return GB_EINVAL;
    *bytes = 0;
    int fd;
    do
        fd = open(dev, O_WRONLY | O_NOFOLLOW | O_CLOEXEC);
    while (fd < 0 && errno == EINTR);
    if (fd < 0)
        return errno == ENOENT || errno == ELOOP ? GB_EINVAL : GB_EBUSY;
    struct stat sb;
    if (fstat(fd, &sb) != 0) {
        (void)close(fd);
        return GB_EBUSY;
    }
    /* A regular file (host tests) keeps its size. A block device is written
     * to the end its size says, or, if it gives none, until it takes no
     * more. Anything else is not a partition. */
    uint64_t size = UINT64_MAX;
    if (S_ISREG(sb.st_mode)) {
        size = (uint64_t)sb.st_size;
    } else if (S_ISBLK(sb.st_mode)) {
        const off_t end = lseek(fd, 0, SEEK_END);
        if (end > 0)
            size = (uint64_t)end;
    } else {
        (void)close(fd);
        return GB_EINVAL;
    }
    gb_status_t st = GB_OK;
    uint64_t at = 0;
    while (at < size) {
        const uint64_t left = size - at;
        const size_t want = left < ZERO_CHUNK ? (size_t)left : ZERO_CHUNK;
        const ssize_t n = pwrite(fd, ZEROS, want, (off_t)at);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0 && errno == ENOSPC && size == UINT64_MAX)
            break; /* the end of a device that gave no size */
        if (n < 0) {
            st = GB_EBUSY;
            break;
        }
        if (n == 0) {
            if (size != UINT64_MAX)
                st = GB_EBUSY; /* shorter than its size says */
            break;
        }
        at += (uint64_t)n;
    }
    if (st == GB_OK && fsync(fd) != 0)
        st = GB_EBUSY;
    if (close(fd) != 0 && st == GB_OK)
        st = GB_EBUSY;
    if (st == GB_OK && at == 0u)
        st = GB_EBUSY; /* an empty partition is not one we know */
    *bytes = at;
    return st;
}

/* ---- the keystore ---- */

static gb_status_t ks_open(const char *path, ks_file_t *f)
{
    f->fd = -1;
    int fd;
    do
        fd = open(path, O_RDWR | O_NOFOLLOW | O_CLOEXEC);
    while (fd < 0 && errno == EINTR);
    if (fd < 0)
        return errno == ENOENT || errno == ELOOP ? GB_EINVAL : GB_EBUSY;
    struct stat sb;
    if (fstat(fd, &sb) != 0 || !(S_ISBLK(sb.st_mode) || S_ISREG(sb.st_mode))) {
        (void)close(fd);
        return GB_EINVAL;
    }
    f->fd = fd;
    return GB_OK;
}

/* The header's epoch when it says an erase is pending. GB_ENOENT: no erase
 * pending (no header, a normal one, or one that does not load). */
static gb_status_t pending_epoch(const char *keystore, uint32_t *epoch)
{
    ks_file_t f;
    gb_status_t st = ks_open(keystore, &f);
    if (st != GB_OK)
        return st;
    const ks_backend_t b = ks_file_backend(&f);
    ks_header_t h;
    st = ks_load_header(&b, &h);
    ks_file_close(&f);
    const bool pending = st == GB_OK && h.state == KS_ERASE_PENDING;
    *epoch = h.epoch;
    ks_header_wipe(&h);
    if (st == GB_EBUSY)
        return GB_EBUSY; /* could not read it: try again next boot */
    return pending ? GB_OK : GB_ENOENT;
}

static gb_status_t write_header(const char *keystore, uint32_t epoch)
{
    ks_file_t f;
    gb_status_t st = ks_open(keystore, &f);
    if (st != GB_OK)
        return st;
    const ks_backend_t b = ks_file_backend(&f);
    ks_header_t h;
    memset(&h, 0, sizeof h);
    h.epoch = epoch;
    h.state = KS_NORMAL;
    h.owner = 0;
    st = gbc_random(h.device_secret, sizeof h.device_secret);
    if (st == GB_OK)
        st = ks_store_header(&b, &h);
    ks_header_wipe(&h);
    ks_file_close(&f);
    return st;
}

/* ---- the vault mountpoint ---- */

/* A filesystem is mounted on mp when mp is on another device than the
 * directory holding it. A mountpoint that does not exist has nothing on it. */
static gb_status_t unmounted(const char *mp)
{
    if (mp == NULL)
        return GB_OK;
    struct stat m, p;
    if (stat(mp, &m) != 0)
        return errno == ENOENT ? GB_OK : GB_EBUSY;
    char parent[1024];
    const int w = snprintf(parent, sizeof parent, "%s", mp);
    if (w <= 0 || (size_t)w >= sizeof parent)
        return GB_EINVAL;
    size_t n = (size_t)w;
    while (n > 1u && parent[n - 1u] == '/')
        parent[--n] = '\0';
    char *slash = strrchr(parent, '/');
    if (slash == NULL)
        (void)snprintf(parent, sizeof parent, ".");
    else if (slash == parent)
        parent[1] = '\0';
    else
        *slash = '\0';
    if (stat(parent, &p) != 0)
        return GB_EBUSY;
    return m.st_dev == p.st_dev ? GB_OK : GB_EBUSY;
}

/* ---- the step ---- */

static gb_status_t next_step(const gbmaint_env_t *env, gbsvc_erase_note_t *n,
                             const uint8_t id[GBSVC_DEVICE_ID_LEN])
{
    gb_status_t st = GB_OK;
    uint64_t bytes = 0;
    switch (n->step) {
    case GBSVC_ERASE_STARTED:
        st = unmounted(env->mountpoint);
        if (st == GB_OK)
            st = gbmaint_zero(env->vault, &bytes);
        n->vault_bytes = bytes;
        break;
    case GBSVC_ERASE_VAULT_ZEROED:
        st = gbmaint_zero(env->keystore, &bytes);
        n->keystore_bytes = bytes;
        break;
    case GBSVC_ERASE_KEYSTORE_ZEROED:
        st = unmounted(env->mountpoint);
        if (st == GB_OK)
            st = env->ops.mkfs(env->ops.ctx, env->vault);
        break;
    case GBSVC_ERASE_VAULT_REBUILT:
        st = write_header(env->keystore, n->epoch);
        break;
    case GBSVC_ERASE_HEADER_WRITTEN:
        st = gbsvc_identity_store(env->identity, id, n->epoch);
        break;
    default:
        return GB_EINVAL;
    }
    if (st != GB_OK)
        return st;
    n->step++;
    return gbsvc_erase_note_store(env->note, n); /* the step counts once noted */
}

gb_status_t gbmaint_run(const gbmaint_env_t *env, gbmaint_result_t *out)
{
    if (env == NULL || out == NULL || env->keystore == NULL || env->vault == NULL ||
        env->identity == NULL || env->note == NULL || env->ops.mkfs == NULL)
        return GB_EINVAL;
    memset(out, 0, sizeof *out);

    gbsvc_erase_note_t n;
    gb_status_t st = gbsvc_erase_note_load(env->note, &n);
    if (st == GB_EBUSY)
        return st;
    /* An erase cut off part-way is resumed from its note; the keystore can
     * no longer say so once it has been overwritten. A damaged note is
     * not guessed at: the keystore decides, as for no note. */
    const bool resuming = st == GB_OK && n.step < GBSVC_ERASE_DONE;
    if (!resuming) {
        uint32_t old = 0;
        st = pending_epoch(env->keystore, &old);
        if (st == GB_ENOENT)
            return GB_OK; /* nothing pending: NOTHING */
        if (st != GB_OK)
            return st;
        if (old >= UINT32_MAX - 1u)
            return GB_EFULL;
        memset(&n, 0, sizeof n);
        n.step = GBSVC_ERASE_STARTED;
        n.epoch = old + 1u;
    } else {
        out->resumed_from = n.step;
    }

    /* The device id goes into the new identity file; read it before
     * anything is overwritten, so a missing or bad file stops the erase
     * while nothing is lost. */
    uint8_t id[GBSVC_DEVICE_ID_LEN];
    uint32_t cur = 0;
    st = gbsvc_identity_load(env->identity, id, &cur);
    if (st != GB_OK)
        return st == GB_ENOENT ? GB_EINVAL : st;

    if (!resuming) {
        st = gbsvc_erase_note_store(env->note, &n);
        if (st != GB_OK)
            return st;
    }
    while (n.step < GBSVC_ERASE_DONE) {
        st = next_step(env, &n, id);
        if (st != GB_OK)
            return st;
    }
    out->outcome = GBMAINT_ERASED;
    out->note = n;
    return GB_OK;
}
