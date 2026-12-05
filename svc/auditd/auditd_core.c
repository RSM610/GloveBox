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

static const uint8_t ANCHOR_MAGIC[4] = {'G', 'B', 'A', 'N'};
#define ANCHOR_LEN (4u + 8u + GBC_SHA256_LEN + GBC_ED25519_SIG)

static uint64_t now(const auditd_t *a)
{
    return a->env.now_ns(a->env.clock_ctx);
}

static gb_status_t io_status(int e)
{
#ifdef EDQUOT
    if (e == EDQUOT)
        return GB_EFULL;
#endif
    return e == ENOSPC ? GB_EFULL : GB_EBUSY;
}

static void put64(uint8_t *p, uint64_t v)
{
    for (int i = 0; i < 8; i++)
        p[i] = (uint8_t)(v >> (8 * i));
}

static uint64_t get64(const uint8_t *p)
{
    uint64_t v = 0;
    for (int i = 7; i >= 0; i--)
        v = v << 8 | p[i];
    return v;
}

static gb_status_t write_all_at(int fd, const uint8_t *p, size_t n, uint64_t off)
{
    while (n > 0u) {
        const ssize_t w = pwrite(fd, p, n, (off_t)off);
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

/* fsync the directory holding path, so a create or rename survives power loss. */
static gb_status_t sync_dir_of(const char *path)
{
    char dir[512];
    const char *slash = strrchr(path, '/');
    size_t n = 1;
    if (slash == NULL)
        dir[0] = '.';
    else if (slash == path)
        dir[0] = '/';
    else {
        n = (size_t)(slash - path);
        if (n >= sizeof dir)
            return GB_EINVAL;
        memcpy(dir, path, n);
    }
    dir[n] = '\0';
    const int fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0)
        return io_status(errno);
    const int r = fsync(fd);
    const int e = errno;
    (void)close(fd);
    return r == 0 ? GB_OK : io_status(e);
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
    uint8_t buf[ANCHOR_LEN];
    const uint64_t seq = a->next_seq - 1u;
    memcpy(buf, ANCHOR_MAGIC, sizeof ANCHOR_MAGIC);
    put64(buf + 4, seq);
    memcpy(buf + 12, a->prev, GBC_SHA256_LEN);
    gb_status_t st = gba_anchor_sign(&a->key, seq, a->prev, buf + 12 + GBC_SHA256_LEN);
    if (st == GB_OK)
        st = store_file(a->env.anchor_path, buf, sizeof buf);
    return st;
}

/* seq = 0 when there is no anchor yet. */
static gb_status_t load_anchor(const auditd_t *a, uint64_t *seq, uint8_t hash[GBC_SHA256_LEN])
{
    uint8_t buf[ANCHOR_LEN];
    *seq = 0;
    const gb_status_t st = load_file(a->env.anchor_path, buf, sizeof buf, false);
    if (st == GB_ENOENT)
        return GB_OK;
    if (st != GB_OK)
        return st;
    const uint64_t s = get64(buf + 4);
    if (memcmp(buf, ANCHOR_MAGIC, sizeof ANCHOR_MAGIC) != 0 ||
        !gba_anchor_verify(a->pub, s, buf + 12, buf + 12 + GBC_SHA256_LEN))
        return GB_ECRYPTO;
    *seq = s;
    memcpy(hash, buf + 12, GBC_SHA256_LEN);
    return GB_OK;
}

/* fsync the log, then move the anchor to its end. An fsync failure stops
 * auditd: the kernel may have dropped the unwritten pages, and writing on
 * would leave a hole in the chain. A failed anchor update only leaves the
 * anchor behind, which is safe. */
static gb_status_t sync_log(auditd_t *a)
{
    if (fsync(a->fd) != 0) {
        a->broken = true;
        return io_status(errno);
    }
    a->dirty = false;
    a->synced_ns = now(a);
    (void)store_anchor(a);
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
        return GB_ECRYPTO;
    const size_t len = gba_rec_len();
    uint8_t wire[GB_WIRE_MAX], next[GBC_SHA256_LEN];
    e->seq = a->next_seq;
    gb_status_t st = gba_seal(&a->key, e, a->prev, wire, sizeof wire, next);
    if (st != GB_OK)
        return st;
    st = write_all_at(a->fd, wire, len, a->end);
    if (st != GB_OK) {
        if (ftruncate(a->fd, (off_t)a->end) != 0)
            a->broken = true; /* a partial record may be on disk: stop here */
        return st;
    }
    a->end += len;
    a->next_seq++;
    memcpy(a->prev, next, sizeof next);
    a->dirty = true;
    if (sync_now || e->sev >= SEV_HIGH)
        st = sync_log(a);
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
    (void)snprintf(
        d, sizeof d, "start: boot %u, after seq %llu, %llu bytes of a torn record dropped",
        (unsigned)a->env.boot, (unsigned long long)resumed_after, (unsigned long long)torn_bytes);
    fill_own(&e, EV_AUDIT_START, torn_bytes > 0u ? SEV_MEDIUM : SEV_INFO, GB_SRC_AUDITD,
             a->env.boot, now(a), d);
    e.dropped_total = torn_bytes;
    return append(a, &e, true);
}

/* ---- start ---- */

/* Verify the log on disk against the key and the anchor, record by record,
 * and continue its chain. *torn = bytes of a cut-short last record removed. */
static gb_status_t resume_log(auditd_t *a, uint64_t size, uint64_t anchor_seq,
                              const uint8_t anchor_hash[GBC_SHA256_LEN], uint64_t *torn)
{
    const size_t len = gba_rec_len();
    uint8_t hdr[GBA_HDR_LEN], rec[GB_WIRE_MAX];
    size_t got = 0;
    *torn = 0;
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
        if (gba_verify_record(&v, rec, got, NULL) != GBA_OK)
            break;
        off += len;
    }
    if (v.fault == GBA_TRUNCATED) {
        /* A record cut short is a crash during its write only if it came
         * after the last durable record; at or before the anchor it is a cut. */
        if (anchor_seq != 0u && v.records + 1u <= anchor_seq)
            return GB_ECRYPTO;
        *torn = size - off;
        if (ftruncate(a->fd, (off_t)off) != 0 || fsync(a->fd) != 0)
            return GB_EBUSY;
        v.fault = GBA_OK;
    }
    if (v.fault != GBA_OK)
        return GB_ECRYPTO; /* tampering or damage: never write over it */
    a->end = off;
    a->next_seq = v.last_seq + 1u;
    memcpy(a->prev, v.prev, sizeof a->prev);
    if (v.records == 0u)
        return anchor_seq != 0u ? GB_ECRYPTO : write_genesis(a);
    if (gba_verify_end(&v) != GBA_OK)
        return GB_ECRYPTO; /* whole records cut off the end */
    /* The first anchor is written as soon as GENESIS is durable, before
     * anything else is appended: no anchor with more records means it was
     * removed. */
    return (anchor_seq == 0u && v.records > 1u) ? GB_ECRYPTO : GB_OK;
}

/* New log: header, then GENESIS. */
static gb_status_t create_log(auditd_t *a)
{
    uint8_t hdr[GBA_HDR_LEN];
    gba_header(hdr);
    gb_status_t st = ftruncate(a->fd, 0) == 0 ? write_all_at(a->fd, hdr, sizeof hdr, 0) : GB_EBUSY;
    a->end = GBA_HDR_LEN;
    a->next_seq = 1;
    if (st == GB_OK)
        st = gba_genesis_prev(a->prev);
    if (st == GB_OK)
        st = sync_dir_of(a->env.log_path);
    if (st == GB_OK)
        st = write_genesis(a);
    /* sync_log only tries to move the anchor. Without one, a log with more
     * than GENESIS is refused at the next start, so record 2 waits for it. */
    return st == GB_OK ? store_anchor(a) : st;
}

static gb_status_t load_or_make_key(auditd_t *a, bool log_has_records)
{
    const size_t priv_len = GBC_ED25519_PRIV;
    gb_status_t st = load_file(a->env.key_path, a->key.b, priv_len, true);
    if (st == GB_OK) {
        a->key.len = priv_len;
        return gbc_ed25519_public(&a->key, a->pub);
    }
    if (st != GB_ENOENT)
        return st;
    if (log_has_records)
        return GB_ECRYPTO; /* records signed by a key that is gone */
    st = gbc_ed25519_keygen(&a->key, a->pub);
    if (st == GB_OK)
        st = store_file(a->env.key_path, a->key.b, a->key.len);
    return st;
}

static gb_status_t start(auditd_t *a)
{
    const auditd_env_t *env = &a->env;
    struct stat sb;
    const bool log_has_records = lstat(env->log_path, &sb) == 0 && S_ISREG(sb.st_mode) &&
                                 (uint64_t)sb.st_size >= GBA_HDR_LEN + gba_rec_len();
    gb_status_t st = load_or_make_key(a, log_has_records);
    uint64_t anchor_seq = 0;
    uint8_t anchor_hash[GBC_SHA256_LEN] = {0};
    if (st == GB_OK)
        st = load_anchor(a, &anchor_seq, anchor_hash);
    if (st != GB_OK)
        return st;

    /* With an anchor, the log must already exist: never create it then. */
    const int create = anchor_seq == 0u ? O_CREAT : 0;
    a->fd = open(env->log_path, O_RDWR | create | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (a->fd < 0 || fstat(a->fd, &sb) != 0 || !own_file(&sb, false))
        return GB_ECRYPTO;
    uint64_t torn = 0;
    if ((uint64_t)sb.st_size < GBA_HDR_LEN) {
        /* A new log, or a header cut short before any record: only
         * acceptable while there is no anchor. */
        st = anchor_seq != 0u ? GB_ECRYPTO : create_log(a);
    } else {
        st = resume_log(a, (uint64_t)sb.st_size, anchor_seq, anchor_hash, &torn);
    }
    if (st != GB_OK)
        return st;
    a->key_ok = true;
    st = write_start(a, a->next_seq - 1u, torn);
    /* The anchor must exist before anything else is logged; sync_log only
     * tries to move it, so check that this start's anchor was written. */
    return st == GB_OK ? store_anchor(a) : st;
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
        a->broken = true;
        a->key_ok = false;
        return st;
    }
    a->synced_ns = now(a);
    return GB_OK;
}

void auditd_shutdown(auditd_t *a)
{
    if (a == NULL)
        return;
    if (a->fd >= 0) {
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
    if (r->used && r->dropped > 0u)
        (void)log_drops(a, r); /* the slot is reused: its count goes in the log first */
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
    if (r->dropped > 0u && r->source != e->source)
        (void)log_drops(a, r); /* drops are logged under the source that made them */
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

void auditd_tick(auditd_t *a)
{
    if (a == NULL || a->broken)
        return;
    const uint64_t t = now(a);
    for (size_t i = 0; i < AUDITD_CLIENTS; i++) {
        auditd_rate_t *r = &a->rate[i];
        if (r->used && r->dropped > 0u && t >= r->drop_since_ns &&
            t - r->drop_since_ns >= AUDITD_SEC_NS)
            (void)log_drops(a, r);
    }
    if (!a->broken && a->dirty && (t < a->synced_ns || t - a->synced_ns >= AUDITD_SYNC_NS))
        (void)sync_log(a);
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

/* Records only auditd writes, whatever a client sends (gbrm refuses them too). */
static bool reserved(const gb_event_t *e)
{
    return e->source == GB_SRC_AUDITD || e->type == EV_GENESIS || e->type == EV_ERASE_CERT ||
           e->type == EV_AUDIT_START;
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
            st = a->broken ? GB_ECRYPTO : do_self(a, client, &req->u.event, &seq);
        break;
    case GB_SUB_AUDIT_SIGN_CERT:
        st = a->broken ? GB_ECRYPTO : do_sign_cert(a, &req->u.erase_cert);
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
