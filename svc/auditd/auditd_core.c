/*
 * auditd_core.c - auditd logic (M6; tab 3 C0-C3 and "Audit key and log
 * file", tab 4 auditd).
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "auditd.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "gbfsync.h"
#include "gbsvc.h"

static uint64_t now(const auditd_t *a)
{
    return a->env.now_ns(a->env.clock_ctx);
}

/* Stop taking records, and keep the reason: an I/O failure is said as one
 * (GB_EBUSY, GB_EFULL), never as a forged log (GB_ECRYPTO). */
static void stop(auditd_t *a, gb_status_t why)
{
    if (!a->broken)
        a->broken_st = why == GB_OK ? GB_EBUSY : why;
    a->broken = true;
}

static gb_status_t io_status(int e)
{
#ifdef EDQUOT
    if (e == EDQUOT)
        return GB_EFULL;
#endif
    return e == ENOSPC ? GB_EFULL : GB_EBUSY;
}

typedef ssize_t (*pwrite_fn)(int fd, const void *buf, size_t n, off_t off);

static gb_status_t write_with(pwrite_fn wr, int fd, const uint8_t *p, size_t n, uint64_t off)
{
    while (n > 0u) {
        const ssize_t w = wr(fd, p, n, (off_t)off);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            return io_status(errno);
        }
        p += (size_t)w;
        n -= (size_t)w;
        off += (uint64_t)w;
    }
    return GB_OK;
}

static gb_status_t write_all_at(int fd, const uint8_t *p, size_t n, uint64_t off)
{
    return write_with(pwrite, fd, p, n, off);
}

/* Writes to the log go through env.log_pwrite when the caller gave one. */
static gb_status_t log_write_at(const auditd_t *a, const uint8_t *p, size_t n, uint64_t off)
{
    return write_with(a->env.log_pwrite != NULL ? a->env.log_pwrite : pwrite, a->fd, p, n, off);
}

static gb_status_t read_all_at(int fd, uint8_t *p, size_t n, uint64_t off, size_t *got)
{
    *got = 0;
    while (*got < n) {
        const ssize_t r = pread(fd, p + *got, n - *got, (off_t)(off + *got));
        if (r < 0) {
            if (errno == EINTR)
                continue;
            return GB_EBUSY;
        }
        if (r == 0)
            break;
        *got += (size_t)r;
    }
    return GB_OK;
}

/* fsync the directory holding path, so a create or rename survives power
 * loss. path itself (a file auditd just made) is the anchor where fsync of a
 * directory is refused (QNX Power-Safe; gbfsync.h). */
/* The directory part of path ("." or "/" when there is none). */
static gb_status_t dir_of(const char *path, char dir[512])
{
    const char *slash = strrchr(path, '/');
    size_t n = 1;
    if (slash == NULL)
        dir[0] = '.';
    else if (slash == path)
        dir[0] = '/';
    else {
        n = (size_t)(slash - path);
        if (n >= 512u)
            return GB_EINVAL;
        memcpy(dir, path, n);
    }
    dir[n] = '\0';
    return GB_OK;
}

static gb_status_t sync_dir_of(const char *path)
{
    char dir[512];
    const gb_status_t st = dir_of(path, dir);
    if (st != GB_OK)
        return st;
    const int e = gb_fsync_dir(dir, path);
    return e == 0 ? GB_OK : io_status(e);
}

/* The directory holding path: auditd's own, with no group or other access,
 * as vaultd checks its root (audit #9). Anyone else able to write there
 * could remove or replace the files, or race the .tmp and rename steps. */
static gb_status_t dir_private(const char *path)
{
    char dir[512];
    gb_status_t st = dir_of(path, dir);
    if (st != GB_OK)
        return st;
    struct stat sb;
    if (lstat(dir, &sb) != 0)
        return errno == ENOENT ? GB_ENOENT : GB_EBUSY;
    return S_ISDIR(sb.st_mode) && sb.st_uid == geteuid() && (sb.st_mode & 077u) == 0u ? GB_OK
                                                                                      : GB_EPERM;
}

/* A file auditd keeps: regular, one link, owned by auditd's user, and not
 * writable (or, with `secret`, readable) by anyone else. */
static bool own_file(const struct stat *sb, bool secret)
{
    const mode_t others = secret ? 077u : 022u;
    return S_ISREG(sb->st_mode) && sb->st_nlink == 1 && sb->st_uid == geteuid() &&
           (sb->st_mode & others) == 0u;
}

/* path := data, through path.tmp (created fresh, 0600), fsync, rename,
 * fsync of the directory. */
static gb_status_t store_file(const char *path, const uint8_t *data, size_t n)
{
    char tmp[512];
    const int w = snprintf(tmp, sizeof tmp, "%s.tmp", path);
    if (w < 0 || (size_t)w >= sizeof tmp)
        return GB_EINVAL;
    if (unlink(tmp) != 0 && errno != ENOENT)
        return io_status(errno);
    const int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0)
        return io_status(errno);
    gb_status_t st = fchmod(fd, 0600) == 0 ? write_all_at(fd, data, n, 0) : io_status(errno);
    if (st == GB_OK && fsync(fd) != 0)
        st = io_status(errno);
    if (close(fd) != 0 && st == GB_OK)
        st = io_status(errno);
    if (st == GB_OK && rename(tmp, path) != 0)
        st = io_status(errno);
    if (st != GB_OK) {
        (void)unlink(tmp);
        return st;
    }
    return sync_dir_of(path);
}

/* Read a whole small file of exactly n bytes. GB_ENOENT if it is missing;
 * GB_ECRYPTO if it is not a file auditd would have written. */
static gb_status_t load_file(const char *path, uint8_t *buf, size_t n, bool secret)
{
    const int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return errno == ENOENT ? GB_ENOENT : GB_EBUSY;
    struct stat sb;
    gb_status_t st = GB_OK;
    if (fstat(fd, &sb) != 0)
        st = GB_EBUSY;
    else if (!own_file(&sb, secret) || sb.st_size != (off_t)n)
        st = GB_ECRYPTO;
    size_t got = 0;
    if (st == GB_OK)
        st = read_all_at(fd, buf, n, 0, &got);
    (void)close(fd);
    return st == GB_OK && got != n ? GB_ECRYPTO : st;
}

/* ---- the anchor: last durable seq and the hash of that record ---- */

static gb_status_t store_anchor(auditd_t *a)
{
    uint8_t sig[GBC_ED25519_SIG];
    const uint64_t seq = a->next_seq - 1u;
    gb_status_t st = gba_anchor_sign(&a->key, seq, a->prev, sig);
    if (st == GB_OK) {
        uint8_t buf[GBA_ANCHOR_LEN];
        gba_anchor_encode(seq, a->prev, sig, buf);
        st = store_file(a->env.anchor_path, buf, sizeof buf);
    }
    return st;
}

/* seq = 0 when there is no anchor yet. */
static gb_status_t load_anchor(const auditd_t *a, uint64_t *seq, uint8_t hash[GBC_SHA256_LEN])
{
    uint8_t buf[GBA_ANCHOR_LEN], sig[GBC_ED25519_SIG];
    *seq = 0;
    const gb_status_t st = load_file(a->env.anchor_path, buf, sizeof buf, false);
    if (st == GB_ENOENT)
        return GB_OK;
    if (st != GB_OK)
        return st;
    uint64_t s = 0;
    if (!gba_anchor_decode(buf, sizeof buf, &s, hash, sig) ||
        !gba_anchor_verify(a->pub, s, hash, sig))
        return GB_ECRYPTO;
    *seq = s;
    return GB_OK;
}

/* fsync the log, then move the anchor to its end. An fsync failure stops
 * auditd: the kernel may have dropped the unwritten pages, and writing on
 * would leave a hole in the chain. A failed anchor update leaves the anchor
 * behind and owed (anchor_owed): no record that must be durable is taken
 * until it has moved. */
static gb_status_t sync_log(auditd_t *a)
{
    if (fsync(a->fd) != 0) {
        const gb_status_t st = io_status(errno);
        stop(a, st);
        return st;
    }
    a->dirty = false;
    a->synced_ns = now(a);
    a->anchor_owed = store_anchor(a) != GB_OK;
    return GB_OK;
}

/* ---- appending ---- */

static void fill_own(gb_event_t *e, uint32_t type, uint32_t sev, uint32_t source, uint32_t boot,
                     uint64_t time_ns, const char *detail)
{
    memset(e, 0, sizeof *e);
    e->type = type;
    e->sev = sev;
    e->source = source;
    e->boot = boot;
    e->time_ns = time_ns;
    (void)snprintf(e->proc_name, sizeof e->proc_name, "auditd");
    (void)snprintf(e->sec_type, sizeof e->sec_type, "auditd_t");
    (void)snprintf(e->detail, sizeof e->detail, "%s", detail);
}

/* Seal e as the next record and write it. On a failed write the file is
 * cut back to where it was, so the chain on disk stays whole. */
static gb_status_t append(auditd_t *a, gb_event_t *e, bool sync_now)
{
    if (a->broken)
        return a->broken_st;
    const bool durable = sync_now || e->sev >= SEV_HIGH;
    if (durable && a->anchor_owed) {
        /* a record that must be durable is taken only once the anchor
         * covers what is already on disk: refused before anything is
         * written, so the caller's retry adds nothing twice */
        if (a->dirty) {
            const gb_status_t st = sync_log(a);
            if (st != GB_OK)
                return st;
        } else
            a->anchor_owed = store_anchor(a) != GB_OK;
        if (a->anchor_owed)
            return GB_EBUSY;
    }
    const size_t len = gba_rec_len();
    uint8_t wire[GB_WIRE_MAX], next[GBC_SHA256_LEN];
    e->seq = a->next_seq;
    gb_status_t st = gba_seal(&a->key, e, a->prev, wire, sizeof wire, next);
    if (st != GB_OK)
        return st;
    st = log_write_at(a, wire, len, a->end);
    if (st != GB_OK) {
        if (ftruncate(a->fd, (off_t)a->end) != 0)
            stop(a, st); /* a partial record may be on disk: stop here */
        return st;
    }
    a->end += len;
    a->next_seq++;
    memcpy(a->prev, next, sizeof next);
    a->dirty = true;
    if (durable) {
        st = sync_log(a);
        /* on disk but not covered by the anchor: not yet durable as the
         * caller needs it. It may retry: a second copy of the record is the
         * worst that follows (gbverify shows both). */
        if (st == GB_OK && a->anchor_owed)
            st = GB_EBUSY;
    }
    /* the mirror shows only what the log holds: after the fsync, if any */
    if (st == GB_OK && a->env.mirror.mirror != NULL)
        a->env.mirror.mirror(a->env.mirror.ctx, e);
    return st;
}

static gb_status_t write_genesis(auditd_t *a)
{
    gb_event_t e;
    fill_own(&e, EV_GENESIS, SEV_INFO, GB_SRC_AUDITD, a->env.boot, now(a), "audit signing key");
    memcpy(e.aux, a->pub, sizeof a->pub);
    return append(a, &e, true);
}

static gb_status_t write_start(auditd_t *a, uint64_t resumed_after, uint64_t torn_bytes)
{
    gb_event_t e;
    char d[GB_DETAIL_LEN];
    (void)snprintf(d, sizeof d,
                   "start: boot %u, after seq %llu, %llu unverified bytes after the anchor dropped",
                   (unsigned)a->env.boot, (unsigned long long)resumed_after,
                   (unsigned long long)torn_bytes);
    const uint32_t sev = torn_bytes >= gba_rec_len() ? SEV_HIGH
                         : torn_bytes > 0u           ? SEV_MEDIUM
                                                     : SEV_INFO;
    fill_own(&e, EV_AUDIT_START, sev, GB_SRC_AUDITD, a->env.boot, now(a), d);
    e.dropped_total = torn_bytes;
    return append(a, &e, true);
}

/* ---- start ---- */

/* <log>.torn: the bytes dropped after the anchor, kept on disk from before
 * the log is cut back until an EV_AUDIT_START record that reports them is
 * durable. A crash in between cannot lose the fact that bytes were
 * dropped: the next start reports them (with any it drops itself). */
static gb_status_t torn_path(const auditd_t *a, char out[512])
{
    const int w = snprintf(out, 512, "%s.torn", a->env.log_path);
    return w < 0 || w >= 512 ? GB_EINVAL : GB_OK;
}

static gb_status_t torn_load(const auditd_t *a, uint64_t *bytes)
{
    char p[512];
    uint8_t b[8];
    *bytes = 0;
    gb_status_t st = torn_path(a, p);
    if (st == GB_OK)
        st = load_file(p, b, sizeof b, false);
    if (st == GB_ENOENT)
        return GB_OK;
    if (st != GB_OK)
        return st;
    for (size_t i = 0; i < sizeof b; i++)
        *bytes = *bytes << 8 | b[i];
    return GB_OK;
}

static gb_status_t torn_store(const auditd_t *a, uint64_t bytes)
{
    char p[512];
    uint8_t b[8];
    for (size_t i = 0; i < sizeof b; i++)
        b[i] = (uint8_t)(bytes >> (56u - 8u * i));
    const gb_status_t st = torn_path(a, p);
    return st == GB_OK ? store_file(p, b, sizeof b) : st;
}

static void torn_clear(const auditd_t *a)
{
    char p[512];
    if (torn_path(a, p) == GB_OK && unlink(p) == 0)
        (void)sync_dir_of(p); /* if this fails, a later start reports them again */
}

/* Verify the log on disk against the key and the anchor, record by record,
 * and continue its chain. *torn comes in as the bytes an earlier start
 * dropped and did not get to report, and goes out with this start's added. */
static gb_status_t resume_log(auditd_t *a, uint64_t size, uint64_t anchor_seq,
                              const uint8_t anchor_hash[GBC_SHA256_LEN], uint64_t *torn)
{
    const size_t len = gba_rec_len();
    uint8_t hdr[GBA_HDR_LEN], rec[GB_WIRE_MAX];
    size_t got = 0;
    gb_status_t st = read_all_at(a->fd, hdr, sizeof hdr, 0, &got);
    if (st != GB_OK)
        return st;
    gba_verifier_t v;
    gba_verify_begin(&v, a->pub);
    gba_verify_anchor(&v, anchor_seq, anchor_hash);
    if (gba_verify_header(&v, hdr, got) != GBA_OK)
        return GB_ECRYPTO;
    uint64_t off = GBA_HDR_LEN;
    while (off < size) {
        st = read_all_at(a->fd, rec, len, off, &got);
        if (st != GB_OK)
            return st;
        gb_event_t e;
        if (gba_verify_record(&v, rec, got, &e) != GBA_OK)
            break;
        if (e.type == EV_ERASE_DONE && e.source == GB_SRC_GBMAINT) {
            const uint32_t ep = (uint32_t)e.aux[0] | (uint32_t)e.aux[1] << 8 |
                                (uint32_t)e.aux[2] << 16 | (uint32_t)e.aux[3] << 24;
            if (ep > a->erase_epoch)
                a->erase_epoch = ep;
        }
        off += len;
    }
    if (v.fault != GBA_OK && v.records >= anchor_seq && anchor_seq != 0u) {
        /* Everything up to the anchor verified, so whatever follows was
         * never known durable: a record cut short, or a whole one left
         * half-written on a filesystem without ordered writes. It is
         * removed and its size logged in the start record (as HIGH when it
         * was a whole record or more). At or before the anchor, any fault
         * is tampering or damage. */
        *torn += size - off;
        st = torn_store(a, *torn); /* first, so a crash cannot lose it */
        if (st != GB_OK)
            return st;
        if (ftruncate(a->fd, (off_t)off) != 0 || fsync(a->fd) != 0)
            return GB_EBUSY;
        v.fault = GBA_OK;
    }
    if (v.fault != GBA_OK)
        return GB_ECRYPTO; /* tampering or damage: never write over it */
    a->end = off;
    a->next_seq = v.last_seq + 1u;
    memcpy(a->prev, v.prev, sizeof a->prev);
    if (v.records == 0u || gba_verify_end(&v) != GBA_OK)
        return GB_ECRYPTO; /* records the anchor vouches for are gone */
    return GB_OK;
}

/* New log: header, then GENESIS. */
static gb_status_t create_log(auditd_t *a)
{
    uint8_t hdr[GBA_HDR_LEN];
    gba_header(hdr);
    gb_status_t st = ftruncate(a->fd, 0) == 0 ? log_write_at(a, hdr, sizeof hdr, 0) : GB_EBUSY;
    a->end = GBA_HDR_LEN;
    a->next_seq = 1;
    if (st == GB_OK)
        st = gba_genesis_prev(a->prev);
    if (st == GB_OK)
        st = sync_dir_of(a->env.log_path);
    /* GENESIS is durable only with the anchor moved over it (append says
     * GB_EBUSY otherwise). Without an anchor, a log with more than GENESIS
     * is refused at the next start, so record 2 waits for it. */
    return st == GB_OK ? write_genesis(a) : st;
}

/* The EV_AUDIT_START record, durable with the anchor over it, before
 * anything else is logged. append answers GB_EBUSY when only the anchor
 * failed: it is tried once more here, since the record is already on disk. */
static gb_status_t start_record(auditd_t *a, uint64_t torn)
{
    gb_status_t st = write_start(a, a->next_seq - 1u, torn);
    if (st == GB_EBUSY && a->anchor_owed && !a->broken) {
        st = store_anchor(a);
        a->anchor_owed = st != GB_OK;
    }
    return st;
}

/* gbmaint's DONE note, logged once per epoch (tab 3, SR-33). Records cut off
 * after the anchor were dropped before this, so an EV_ERASE_DONE that never
 * became durable is written again, never lost. */
static void erase_done(auditd_t *a)
{
    gbsvc_erase_note_t n;
    if (a->env.erase_note_path == NULL ||
        gbsvc_erase_note_load(a->env.erase_note_path, &n) != GB_OK || n.step != GBSVC_ERASE_DONE ||
        n.epoch <= a->erase_epoch)
        return;
    gb_event_t e;
    char d[GB_DETAIL_LEN];
    (void)snprintf(d, sizeof d,
                   "boot-time erase done: epoch %lu, vault %llu bytes, keystore %llu bytes zeroed",
                   (unsigned long)n.epoch, (unsigned long long)n.vault_bytes,
                   (unsigned long long)n.keystore_bytes);
    fill_own(&e, EV_ERASE_DONE, SEV_HIGH, GB_SRC_GBMAINT, a->env.boot, now(a), d);
    (void)snprintf(e.proc_name, sizeof e.proc_name, "gbmaint");
    (void)snprintf(e.sec_type, sizeof e.sec_type, "gbmaint_t");
    for (unsigned i = 0; i < 4u; i++)
        e.aux[i] = (uint8_t)(n.epoch >> (8u * i));
    for (unsigned i = 0; i < 8u; i++) {
        e.aux[4u + i] = (uint8_t)(n.vault_bytes >> (8u * i));
        e.aux[12u + i] = (uint8_t)(n.keystore_bytes >> (8u * i));
    }
    if (append(a, &e, true) == GB_OK)
        a->erase_epoch = n.epoch;
}

/* A first start: there is no key file. A log holding anything past GENESIS
 * is evidence and is never written over (GB_ECRYPTO). The key is made in
 * memory; the log, its GENESIS and its anchor are written; the key file goes
 * last. So a key file on disk always has an anchor beside it, and a start
 * that finds a key without one knows the anchor was removed (audit #2). A
 * first start cut short before the key file is simply made again. */
static gb_status_t provision(auditd_t *a)
{
    const auditd_env_t *env = &a->env;
    struct stat sb;
    if (lstat(env->log_path, &sb) == 0) {
        if (!S_ISREG(sb.st_mode) || (uint64_t)sb.st_size > GBA_HDR_LEN + gba_rec_len())
            return GB_ECRYPTO; /* records signed by a key that is gone */
    } else if (errno != ENOENT) {
        return GB_EBUSY;
    }
    gb_status_t st = gbc_ed25519_keygen(&a->key, a->pub);
    if (st != GB_OK)
        return st;
    a->fd = open(env->log_path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (a->fd < 0 || fstat(a->fd, &sb) != 0 || !own_file(&sb, false))
        return GB_ECRYPTO;
    st = create_log(a); /* header, GENESIS, anchor */
    if (st == GB_OK)
        st = store_file(env->key_path, a->key.b, a->key.len);
    if (st != GB_OK)
        return st;
    a->key_ok = true;
    st = start_record(a, 0);
    if (st == GB_OK)
        erase_done(a);
    return st;
}

static gb_status_t start(auditd_t *a)
{
    const auditd_env_t *env = &a->env;
    gb_status_t st = dir_private(env->log_path);
    if (st == GB_OK)
        st = dir_private(env->key_path);
    if (st == GB_OK)
        st = dir_private(env->anchor_path);
    if (st != GB_OK)
        return st;

    st = load_file(env->key_path, a->key.b, GBC_ED25519_PRIV, true);
    if (st == GB_ENOENT)
        return provision(a);
    if (st != GB_OK)
        return st;
    a->key.len = GBC_ED25519_PRIV;
    st = gbc_ed25519_public(&a->key, a->pub);
    uint64_t anchor_seq = 0;
    uint8_t anchor_hash[GBC_SHA256_LEN] = {0};
    if (st == GB_OK)
        st = load_anchor(a, &anchor_seq, anchor_hash);
    if (st != GB_OK)
        return st;
    if (anchor_seq == 0u)
        return GB_ECRYPTO; /* a key with no anchor: the anchor was removed */

    /* The log must already exist: never create it here. */
    struct stat sb;
    a->fd = open(env->log_path, O_RDWR | O_NOFOLLOW | O_CLOEXEC);
    if (a->fd < 0 || fstat(a->fd, &sb) != 0 || !own_file(&sb, false) ||
        (uint64_t)sb.st_size < GBA_HDR_LEN)
        return GB_ECRYPTO;
    uint64_t torn = 0;
    st = torn_load(a, &torn);
    if (st == GB_OK)
        st = resume_log(a, (uint64_t)sb.st_size, anchor_seq, anchor_hash, &torn);
    if (st != GB_OK)
        return st;
    a->key_ok = true;
    st = start_record(a, torn);
    if (st == GB_OK) {
        torn_clear(a); /* reported and durable */
        erase_done(a);
    }
    return st;
}

gb_status_t auditd_init(auditd_t *a, const auditd_env_t *env)
{
    if (a == NULL || env == NULL || env->log_path == NULL || env->key_path == NULL ||
        env->anchor_path == NULL || env->now_ns == NULL)
        return GB_EINVAL;
    memset(a, 0, sizeof *a);
    a->env = *env;
    a->fd = -1;
    const gb_status_t st = start(a);
    if (st != GB_OK) {
        /* refuse appends, never write over what is there, and keep neither
         * the descriptor nor the signing key */
        if (a->fd >= 0)
            (void)close(a->fd);
        a->fd = -1;
        gb_key_wipe(&a->key);
        stop(a, st);
        a->key_ok = false;
        return st;
    }
    a->synced_ns = now(a);
    return GB_OK;
}

static void flush_drops(auditd_t *a, uint64_t t, bool all);

void auditd_shutdown(auditd_t *a)
{
    if (a == NULL)
        return;
    if (a->fd >= 0) {
        if (!a->broken)
            flush_drops(a, now(a), true); /* no count is lost to a stop */
        if (a->dirty && !a->broken)
            (void)sync_log(a);
        (void)close(a->fd);
        a->fd = -1;
    }
    gb_key_wipe(&a->key);
    a->key_ok = false;
}

/* ---- AUDIT_SELF rate limit (AU-72): at most AUDITD_SELF_PER_SEC in any
 * window of one second, per client ---- */

static gb_status_t log_drops(auditd_t *a, auditd_rate_t *r)
{
    gb_event_t e;
    fill_own(&e, EV_REPORT_DROPPED, SEV_MEDIUM, r->source, a->env.boot, now(a),
             "AUDIT_SELF over the per-second limit");
    e.dropped_total = r->dropped;
    const gb_status_t st = append(a, &e, false);
    if (st == GB_OK)
        r->dropped = 0;
    return st;
}

static auditd_rate_t *rate_slot(auditd_t *a, uint32_t client)
{
    auditd_rate_t *free_slot = NULL, *oldest = &a->rate[0];
    for (size_t i = 0; i < AUDITD_CLIENTS; i++) {
        auditd_rate_t *r = &a->rate[i];
        if (r->used && r->client == client)
            return r;
        if (!r->used && free_slot == NULL)
            free_slot = r;
        if (r->last_ns < oldest->last_ns)
            oldest = r;
    }
    auditd_rate_t *r = free_slot != NULL ? free_slot : oldest;
    if (r->used && r->dropped > 0u && log_drops(a, r) != GB_OK && r->source <= GB_SRC_LAST)
        a->orphan_drops[r->source] += r->dropped; /* the slot is reused: its count is kept */
    memset(r, 0, sizeof *r);
    r->used = true;
    r->client = client;
    return r;
}

static gb_status_t do_self(auditd_t *a, uint32_t client, gb_event_t *e, uint64_t *seq)
{
    auditd_rate_t *r = rate_slot(a, client);
    const uint64_t t = now(a);
    r->last_ns = t;
    if (r->dropped > 0u && r->source != e->source && log_drops(a, r) != GB_OK) {
        if (r->source <= GB_SRC_LAST) /* drops are logged under the source that made them */
            a->orphan_drops[r->source] += r->dropped;
        r->dropped = 0;
    }
    r->source = e->source;
    /* accepted[next] is the oldest of the last AUDITD_SELF_PER_SEC accepted:
     * room only if it is a full second old (a clock that went back: no room). */
    const uint64_t oldest = r->accepted[r->next];
    if (oldest != 0u && (t < oldest || t - oldest < AUDITD_SEC_NS)) {
        if (r->dropped++ == 0u)
            r->drop_since_ns = t;
        return GB_EBUSY;
    }
    if (r->dropped > 0u)
        (void)log_drops(a, r);
    r->accepted[r->next] = t == 0u ? 1u : t;
    r->next = (r->next + 1u) % AUDITD_SELF_PER_SEC;
    const gb_status_t st = append(a, e, false);
    if (st == GB_OK)
        *seq = e->seq;
    return st;
}

/* Log the drop counts: those a second old (all = every one, at shutdown),
 * then the counts of reused slots whose log write failed (nit N4). */
static void flush_drops(auditd_t *a, uint64_t t, bool all)
{
    for (size_t i = 0; i < AUDITD_CLIENTS && !a->broken; i++) {
        auditd_rate_t *r = &a->rate[i];
        if (r->used && r->dropped > 0u &&
            (all || (t >= r->drop_since_ns && t - r->drop_since_ns >= AUDITD_SEC_NS)))
            (void)log_drops(a, r);
    }
    for (uint32_t src = 0; src <= GB_SRC_LAST && !a->broken; src++) {
        if (a->orphan_drops[src] == 0u)
            continue;
        gb_event_t e;
        fill_own(&e, EV_REPORT_DROPPED, SEV_MEDIUM, src, a->env.boot, t,
                 "AUDIT_SELF over the per-second limit");
        e.dropped_total = a->orphan_drops[src];
        if (append(a, &e, false) == GB_OK)
            a->orphan_drops[src] = 0;
    }
}

void auditd_tick(auditd_t *a)
{
    if (a == NULL || a->broken)
        return;
    const uint64_t t = now(a);
    flush_drops(a, t, false);
    if (!a->broken && a->dirty && (t < a->synced_ns || t - a->synced_ns >= AUDITD_SYNC_NS))
        (void)sync_log(a);
    else if (!a->broken && !a->dirty && a->anchor_owed)
        a->anchor_owed = store_anchor(a) != GB_OK;
}

/* ---- commands ---- */

static gb_status_t do_sign_cert(auditd_t *a, gb_erase_cert_t *c)
{
    gb_event_t e;
    fill_own(&e, EV_ERASE_CERT, SEV_HIGH, GB_SRC_VAULTD, c->body.boot, c->body.time_ns,
             "erase certificate");
    gba_cert_body(&c->body, e.aux);
    gb_status_t st = append(a, &e, true); /* durable before the reply */
    if (st != GB_OK)
        return st;
    c->seq = e.seq;
    st = gba_cert_sign(&a->key, c);
    if (st != GB_OK) {
        c->seq = 0;
        memset(c->sig, 0, sizeof c->sig);
    }
    return st;
}

static gb_status_t do_key_info(const auditd_t *a, gb_keyinfo_t *k)
{
    if (!a->key_ok)
        return GB_ECRYPTO; /* never a key that does not sign this log */
    memcpy(k->pubkey, a->pub, sizeof k->pubkey);
    k->genesis_seq = 1;
    return gbc_sha256(a->pub, sizeof a->pub, k->fingerprint);
}

/* Records only auditd writes, whatever a client sends (gbrm refuses them too).
 * EV_ERASE_DONE is written from gbmaint's erase note at start, never sent. */
static bool reserved(const gb_event_t *e)
{
    return e->source == GB_SRC_AUDITD || e->type == EV_GENESIS || e->type == EV_ERASE_CERT ||
           e->type == EV_ERASE_DONE || e->type == EV_AUDIT_START;
}

gb_status_t auditd_handle(auditd_t *a, uint8_t sub, uint32_t client, gb_msg_t *req, gb_msg_t *rep)
{
    if (req == NULL)
        return GB_EINVAL;
    const struct gbrm_cmd *c = gbrm_lookup(sub);
    if (a == NULL || rep == NULL || c == NULL || c->path != GB_PATH_AUDIT ||
        req->u.h.type != c->req_type || gbp_check(req) != GB_OK)
        return GB_EINVAL; /* the shape check again: nothing below uses an unchecked field */
    (void)gbp_init(rep, c->rep_type);
    const gb_hdr_t hdr = rep->u.h;

    gb_status_t st;
    uint64_t seq = 0;
    switch (sub) {
    case GB_SUB_AUDIT_APPEND:
        if (reserved(&req->u.event)) {
            st = GB_EINVAL;
            break;
        }
        st = append(a, &req->u.event, false);
        seq = req->u.event.seq;
        break;
    case GB_SUB_AUDIT_SELF:
        if (reserved(&req->u.event))
            st = GB_EINVAL;
        else
            st = a->broken ? a->broken_st : do_self(a, client, &req->u.event, &seq);
        break;
    case GB_SUB_AUDIT_SIGN_CERT:
        st = a->broken ? a->broken_st : do_sign_cert(a, &req->u.erase_cert);
        if (st == GB_OK)
            rep->u.erase_cert = req->u.erase_cert;
        break;
    default: /* GB_SUB_AUDIT_KEY_INFO: the only other command on this path */
        st = do_key_info(a, &rep->u.keyinfo);
        break;
    }

    if (st != GB_OK) /* an error reply carries nothing but its status */
        (void)gbp_init(rep, c->rep_type);
    rep->u.h = hdr;
    if (c->rep_type == GB_MT_SEQ_REP) {
        rep->u.seq_rep.st = st;
        rep->u.seq_rep.seq = st == GB_OK ? seq : 0u;
    }
    return st;
}
