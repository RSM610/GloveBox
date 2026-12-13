/*
 * gbsvc.c - the parts every server's QNX side shares that need no QNX (see
 * gbsvc.h). Tested on the host (UT-M3-03).
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "gbsvc.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <openssl/crypto.h>

#include "gbfsync.h"

/* Longest path built here. POSIX leaves PATH_MAX undefined where the limit
 * is not fixed, and QNX 8.0 hides it under _POSIX_C_SOURCE, so the bound is
 * our own; a longer path is refused. */
#define GBSVC_PATH_CAP 1024u

static uint32_t get32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

/* A type name: exactly as given when it fits, else "" (unknown, never cut
 * into another type). */
static void copy_type(char dst[GB_MAX_NAME], const char *src)
{
    memset(dst, 0, GB_MAX_NAME);
    if (src == NULL)
        return;
    const size_t n = strnlen(src, GB_MAX_NAME);
    if (n < GB_MAX_NAME)
        memcpy(dst, src, n);
}

/* A name: cut to fit. */
static void copy_cut(char *dst, size_t cap, const char *src)
{
    memset(dst, 0, cap);
    if (src == NULL)
        return;
    const size_t n = strnlen(src, cap - 1u);
    memcpy(dst, src, n);
}

/* ---- serving a devctl ---- */

int gbsvc_errno_of(gb_status_t st)
{
    switch (st) {
    case GB_OK:
        return 0;
    case GB_EPERM:
        return EPERM;
    case GB_ELOCKED:
        return EACCES;
    case GB_ENOENT:
        return ENOENT;
    case GB_EFULL:
        return ENOSPC;
    case GB_ECRYPTO:
        return EIO;
    case GB_EBUSY:
        return EBUSY;
    case GB_EVERSION:
        return EPROTO;
    case GB_ELOCKOUT:
        return EAGAIN;
    default:
        return EINVAL;
    }
}

bool gbsvc_reply_has_status(uint16_t rep_type)
{
    switch (rep_type) {
    case GB_MT_STATUS_REP:
    case GB_MT_SEQ_REP:
    case GB_MT_LOGIN_REP:
    case GB_MT_ENROL_REP:
    case GB_MT_REC_REP:
    case GB_MT_LIST_REP:
    case GB_MT_ERASE_REP:
        return true;
    default:
        return false;
    }
}

int gbsvc_serve(const gbsvc_call_t *c, uint8_t *in, size_t nbytes, uint8_t *out, size_t cap,
                size_t *out_len, gbsvc_handle_fn handle, gbsvc_refused_fn refused, void *ctx,
                gbsvc_stats_t *st)
{
    if (out_len != NULL)
        *out_len = 0;
    if (c == NULL || in == NULL || out == NULL || out_len == NULL || handle == NULL || st == NULL) {
        if (in != NULL)
            OPENSSL_cleanse(in, nbytes);
        return EINVAL;
    }
    if (nbytes > GB_WIRE_MAX)
        nbytes = GB_WIRE_MAX; /* the payload of every Glovebox devctl is at most this */
    /* The message's length is in its own header; the rest of the buffer is
     * padding. A header that claims more than arrived is step 1's to refuse. */
    size_t n = nbytes;
    if (nbytes >= GBP_HDR_LEN) {
        const uint32_t len = get32(in + 4);
        if (len >= GBP_HDR_LEN && len <= nbytes)
            n = len;
    }
    static _Thread_local gb_msg_t req, rep; /* large: off the stack */
    enum gbrm_step step = GBRM_OK;
    gb_status_t r = gbrm_validate(c->path, c->path_cls, c->sub, c->role, in, n, &req, &step);
    OPENSSL_cleanse(in, nbytes);
    if (r != GB_OK) {
        if (gbrm_should_report(step)) {
            char what[GB_MAX_NAME];
            const struct gbrm_cmd *cmd = gbrm_lookup(c->sub);
            if (cmd != NULL)
                (void)snprintf(what, sizeof what, "devctl %s step %u refused", cmd->name,
                               (unsigned)step);
            else
                (void)snprintf(what, sizeof what, "devctl 0x%02x step %u refused", (unsigned)c->sub,
                               (unsigned)step);
            if (refused != NULL)
                refused(ctx, c, what);
            st->refused++;
        } else {
            st->malformed++;
        }
        OPENSSL_cleanse(&req, sizeof req);
        return gbsvc_errno_of(r);
    }
    /* gbrm_validate found the command, so the lookup cannot fail */
    const struct gbrm_cmd *cmd = gbrm_lookup(c->sub);
    memset(&rep, 0, sizeof rep);
    r = handle(ctx, c, &req, &rep);
    OPENSSL_cleanse(&req, sizeof req);
    int e = 0;
    if (r != GB_OK && (cmd == NULL || !gbsvc_reply_has_status(cmd->rep_type))) {
        e = gbsvc_errno_of(r); /* no status field: the errno alone says it */
    } else {
        size_t m = 0;
        if (cmd == NULL || rep.u.h.type != cmd->rep_type || gbp_encode(&rep, out, cap, &m) != GB_OK)
            e = EINVAL;
        else
            *out_len = m;
    }
    OPENSSL_cleanse(&rep, sizeof rep);
    if (e != 0 || r != GB_OK)
        st->failed++;
    else
        st->served++;
    return e;
}

/* ---- calling another server ---- */

gb_status_t gbsvc_client_status(gb_status_t st, int err, bool opened, bool bad_reply)
{
    if (!opened || bad_reply)
        return GB_EBUSY;
    /* 0, or an errno tab 3 lists, is the server's answer */
    static const int listed[] = {0,      EINVAL, EPERM, EACCES, ENOENT,
                                 ENOSPC, EIO,    EBUSY, EPROTO, EAGAIN};
    for (size_t i = 0; i < sizeof listed / sizeof listed[0]; i++)
        if (err == listed[i])
            return st;
    return GB_EBUSY;
}

/* ---- security events ---- */

void gbsvc_event(gb_event_t *e, uint32_t source, uint32_t type, uint32_t sev, uint32_t boot,
                 uint64_t time_ns, const gbsvc_call_t *about, gb_driver_id_t d, const char *detail)
{
    gb_msg_t m;
    (void)gbp_init(&m, GB_MT_EVENT);
    *e = m.u.event;
    e->boot = boot;
    e->time_ns = time_ns;
    e->type = type;
    e->sev = sev;
    e->source = source;
    if (about != NULL) {
        e->pid = about->pid > 0 ? about->pid : 0;
        copy_type(e->sec_type, about->sec_type);
        copy_cut(e->proc_name, sizeof e->proc_name, about->proc_name);
        e->aux[GBSVC_AUX_SUB] = about->sub;
        e->aux[GBSVC_AUX_PATH] = (uint8_t)about->path;
    }
    e->aux[GBSVC_AUX_DRIVER] = d <= GB_MAX_DRIVERS ? (uint8_t)d : 0u;
    copy_cut(e->detail, sizeof e->detail, detail);
}

void gbsvc_repq_init(gbsvc_repq_t *q)
{
    memset(q, 0, sizeof *q);
}

void gbsvc_repq_push(gbsvc_repq_t *q, const gb_event_t *e)
{
    if (q->len == GBSVC_REPQ) {
        q->lost++;
        return;
    }
    q->q[(q->head + q->len) % GBSVC_REPQ] = *e;
    q->len++;
}

gbsvc_outcome_t gbsvc_report_send(const gb_event_t *e, gbsvc_send_fn send, void *ctx)
{
    if (send(ctx, GB_SUB_SENTRY_REPORT, e) == GB_OK)
        return GBSVC_SENT;
    const gb_status_t st = send(ctx, GB_SUB_AUDIT_SELF, e);
    if (st == GB_OK)
        return GBSVC_SENT;
    return st == GB_EBUSY ? GBSVC_KEEP : GBSVC_REFUSED;
}

bool gbsvc_repq_front(const gbsvc_repq_t *q, gb_event_t *e)
{
    if (q->len == 0u)
        return false;
    *e = q->q[q->head];
    e->dropped_total = q->lost; /* every report says what was lost before it */
    return true;
}

void gbsvc_repq_done(gbsvc_repq_t *q, gbsvc_outcome_t o)
{
    if (o == GBSVC_KEEP || q->len == 0u)
        return;
    if (o == GBSVC_REFUSED)
        q->lost++;
    memset(&q->q[q->head], 0, sizeof q->q[0]);
    q->head = (q->head + 1u) % GBSVC_REPQ;
    q->len--;
}

uint32_t gbsvc_repq_flush(gbsvc_repq_t *q, gbsvc_send_fn send, void *ctx)
{
    uint32_t sent = 0;
    gb_event_t e;
    while (gbsvc_repq_front(q, &e)) {
        const gbsvc_outcome_t o = gbsvc_report_send(&e, send, ctx);
        if (o == GBSVC_KEEP)
            break; /* auditd not reachable either: keep it, keep the order */
        gbsvc_repq_done(q, o);
        if (o == GBSVC_SENT)
            sent++;
    }
    return sent;
}

/* ---- start counter and arguments ---- */

/* "<digits>\n", no sign, no leading zero (except "0"), below UINT32_MAX */
static bool parse_count(const char *b, size_t n, uint32_t *v)
{
    if (n < 2u || n > 11u || b[n - 1u] != '\n' || (b[0] == '0' && n != 2u))
        return false;
    uint64_t x = 0;
    for (size_t i = 0; i + 1u < n; i++) {
        if (b[i] < '0' || b[i] > '9')
            return false;
        x = x * 10u + (uint64_t)(b[i] - '0');
    }
    if (x >= UINT32_MAX)
        return false;
    *v = (uint32_t)x;
    return true;
}

static gb_status_t write_all(int fd, const char *b, size_t n)
{
    while (n > 0u) {
        const ssize_t w = write(fd, b, n);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            return GB_EBUSY;
        }
        b += w;
        n -= (size_t)w;
    }
    return GB_OK;
}

/* Reads a whole small regular file at dirfd/name, never through a link.
 * 0, or an errno value; EFBIG when it has more than cap bytes. */
static int read_small_at(int dirfd, const char *name, char *buf, size_t cap, size_t *len)
{
    *len = 0;
    const int fd = openat(dirfd, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd == -1)
        return errno;
    struct stat sb;
    if (fstat(fd, &sb) != 0 || !S_ISREG(sb.st_mode)) {
        (void)close(fd);
        return EINVAL;
    }
    int err = 0;
    for (;;) {
        if (*len == cap) {
            char extra;
            const ssize_t r = read(fd, &extra, 1);
            if (r != 0)
                err = r > 0 ? EFBIG : errno;
            break;
        }
        const ssize_t r = read(fd, buf + *len, cap - *len);
        if (r == 0)
            break;
        if (r < 0) {
            if (errno == EINTR)
                continue;
            err = errno;
            break;
        }
        *len += (size_t)r;
    }
    (void)close(fd);
    return err;
}

static bool plain_name(const char *name)
{
    if (name == NULL || name[0] == '\0' || strcmp(name, ".") == 0 || strcmp(name, "..") == 0)
        return false;
    const size_t n = strnlen(name, 64u);
    return n < 64u && memchr(name, '/', n) == NULL;
}

gb_status_t gbsvc_count_next(const char *dir, const char *name, uint32_t *count)
{
    if (dir == NULL || count == NULL || !plain_name(name))
        return GB_EINVAL;
    char path[GBSVC_PATH_CAP], tmp[80];
    const int a = snprintf(path, sizeof path, "%s/%s", dir, name);
    const int b = snprintf(tmp, sizeof tmp, "%s.new", name);
    if (a < 0 || (size_t)a >= sizeof path || b < 0 || (size_t)b >= sizeof tmp)
        return GB_EINVAL;
    /* the directory is opened once, never through a link, and checked on
     * the handle that is then used for every file in it */
    const int dfd = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd == -1)
        return errno == ENOTDIR || errno == ELOOP ? GB_EPERM : GB_EBUSY;
    struct stat sb;
    if (fstat(dfd, &sb) != 0) {
        (void)close(dfd);
        return GB_EBUSY;
    }
    if (!S_ISDIR(sb.st_mode) || sb.st_uid != geteuid() || (sb.st_mode & 077) != 0) {
        (void)close(dfd);
        return GB_EPERM;
    }

    char buf[16];
    size_t n = 0;
    uint32_t cur = 0;
    gb_status_t st = GB_OK;
    const int e = read_small_at(dfd, name, buf, sizeof buf, &n);
    if (e == 0) {
        if (!parse_count(buf, n, &cur))
            st = GB_EINVAL;
    } else if (e != ENOENT) {
        st = e == EFBIG || e == EINVAL || e == ELOOP ? GB_EINVAL : GB_EBUSY;
    }
    if (st == GB_OK && cur == UINT32_MAX - 1u)
        st = GB_EFULL;
    const uint32_t next = cur + 1u;
    char out[16];
    const int len = snprintf(out, sizeof out, "%lu\n", (unsigned long)next);
    if (st == GB_OK && (len < 0 || (size_t)len >= sizeof out))
        st = GB_EINVAL;
    /* A <name>.new left by a crash is ours to replace; a link there is
     * removed, never followed. */
    if (st == GB_OK && unlinkat(dfd, tmp, 0) != 0 && errno != ENOENT)
        st = GB_EBUSY;
    int fd = -1;
    if (st == GB_OK) {
        fd = openat(dfd, tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd == -1)
            st = GB_EBUSY;
    }
    if (fd != -1) {
        st = write_all(fd, out, (size_t)len);
        if (st == GB_OK && fsync(fd) != 0)
            st = GB_EBUSY;
        if (close(fd) != 0 && st == GB_OK)
            st = GB_EBUSY;
        if (st == GB_OK && renameat(dfd, tmp, dfd, name) != 0)
            st = GB_EBUSY;
        if (st == GB_OK && gb_fsync_dir(dir, path) != 0)
            st = GB_EBUSY;
        if (st != GB_OK)
            (void)unlinkat(dfd, tmp, 0);
    }
    (void)close(dfd);
    if (st == GB_OK)
        *count = next;
    return st;
}

bool gbsvc_parse_u32(const char *s, uint32_t lo, uint32_t hi, uint32_t *out)
{
    if (s == NULL || out == NULL || s[0] == '\0' || strlen(s) > 10u)
        return false;
    uint64_t x = 0;
    for (const char *p = s; *p != '\0'; p++) {
        if (*p < '0' || *p > '9')
            return false;
        x = x * 10u + (uint64_t)(*p - '0');
    }
    if ((s[0] == '0' && s[1] != '\0') || x < lo || x > hi)
        return false;
    *out = (uint32_t)x;
    return true;
}

static int hex_val(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    return -1;
}

gb_status_t gbsvc_identity_load(const char *path, uint8_t id[GBSVC_DEVICE_ID_LEN], uint32_t *epoch)
{
    if (path == NULL || id == NULL || epoch == NULL)
        return GB_EINVAL;
    char b[2u * GBSVC_DEVICE_ID_LEN + 1u + 11u + 1u];
    size_t n = 0;
    const int e = read_small_at(AT_FDCWD, path, b, sizeof b - 1u, &n);
    if (e == ENOENT)
        return GB_ENOENT;
    if (e == EFBIG || e == EINVAL || e == ELOOP)
        return GB_EINVAL; /* too long, not a regular file, or a link */
    if (e != 0)
        return GB_EBUSY;
    const size_t hex = (size_t)2u * GBSVC_DEVICE_ID_LEN;
    if (n < hex + 3u || memchr(b, '\0', n) != NULL || b[hex] != '\n' || b[n - 1u] != '\n')
        return GB_EINVAL;
    uint8_t v[GBSVC_DEVICE_ID_LEN];
    uint8_t any = 0;
    for (size_t i = 0; i < GBSVC_DEVICE_ID_LEN; i++) {
        const int hi = hex_val(b[2u * i]), lo = hex_val(b[2u * i + 1u]);
        if (hi < 0 || lo < 0)
            return GB_EINVAL;
        v[i] = (uint8_t)(hi << 4 | lo);
        any |= v[i];
    }
    b[n - 1u] = '\0';
    uint32_t ep = 0;
    if (any == 0u || !gbsvc_parse_u32(b + hex + 1u, 1u, UINT32_MAX - 1u, &ep))
        return GB_EINVAL;
    memcpy(id, v, sizeof v);
    *epoch = ep;
    return GB_OK;
}

/* ---- small files replaced whole: the identity file and the erase note ---- */

/* path is replaced by n bytes of data with the given mode: written to
 * <path>.new (a leftover one is removed, never followed), synced, renamed
 * over path, and the directory synced, so a crash leaves the old file or
 * the new one, never a mix. */
static gb_status_t replace_file(const char *path, const char *data, size_t n, mode_t mode)
{
    char dir[GBSVC_PATH_CAP], tmp[GBSVC_PATH_CAP];
    const int a = snprintf(dir, sizeof dir, "%s", path);
    const int b = snprintf(tmp, sizeof tmp, "%s.new", path);
    if (a <= 0 || (size_t)a >= sizeof dir || b <= 0 || (size_t)b >= sizeof tmp)
        return GB_EINVAL;
    char *slash = strrchr(dir, '/');
    if (slash == NULL)
        (void)snprintf(dir, sizeof dir, ".");
    else if (slash == dir)
        dir[1] = '\0';
    else
        *slash = '\0';
    if (unlink(tmp) != 0 && errno != ENOENT)
        return GB_EBUSY;
    const int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode);
    if (fd == -1)
        return GB_EBUSY;
    gb_status_t st =
        fchmod(fd, mode) == 0 ? write_all(fd, data, n) : GB_EBUSY; /* not the umask's */
    if (st == GB_OK && fsync(fd) != 0)
        st = GB_EBUSY;
    if (close(fd) != 0 && st == GB_OK)
        st = GB_EBUSY;
    if (st == GB_OK && rename(tmp, path) != 0)
        st = GB_EBUSY;
    if (st == GB_OK && gb_fsync_dir(dir, path) != 0)
        st = GB_EBUSY;
    if (st != GB_OK)
        (void)unlink(tmp);
    return st;
}

gb_status_t gbsvc_identity_store(const char *path, const uint8_t id[GBSVC_DEVICE_ID_LEN],
                                 uint32_t epoch)
{
    if (path == NULL || id == NULL || epoch == 0u || epoch == UINT32_MAX)
        return GB_EINVAL;
    static const char HEX[] = "0123456789abcdef";
    char b[2u * GBSVC_DEVICE_ID_LEN + 1u + 11u + 1u];
    uint8_t any = 0;
    for (size_t i = 0; i < GBSVC_DEVICE_ID_LEN; i++) {
        b[2u * i] = HEX[id[i] >> 4];
        b[2u * i + 1u] = HEX[id[i] & 0xfu];
        any |= id[i];
    }
    if (any == 0u)
        return GB_EINVAL; /* the load refuses an all-zero id */
    const size_t hex = (size_t)2u * GBSVC_DEVICE_ID_LEN;
    const int w = snprintf(b + hex, sizeof b - hex, "\n%lu\n", (unsigned long)epoch);
    if (w <= 0 || (size_t)w >= sizeof b - hex)
        return GB_EINVAL;
    return replace_file(path, b, hex + (size_t)w, 0644);
}

/* "<digits>" with no leading zero, within lo..hi; *end set past it */
static bool take_ch(const char **p, char c)
{
    if (**p != c)
        return false;
    (*p)++;
    return true;
}

static bool take_u64(const char **p, uint64_t lo, uint64_t hi, uint64_t *out)
{
    const char *s = *p;
    if (*s < '0' || *s > '9' || (s[0] == '0' && s[1] >= '0' && s[1] <= '9'))
        return false;
    uint64_t x = 0;
    for (; *s >= '0' && *s <= '9'; s++) {
        const uint64_t d = (uint64_t)(*s - '0');
        if (x > (UINT64_MAX - d) / 10u)
            return false;
        x = x * 10u + d;
    }
    if (x < lo || x > hi)
        return false;
    *out = x;
    *p = s;
    return true;
}

#define ERASE_MAGIC "GBMAINT1 "

gb_status_t gbsvc_erase_note_load(const char *path, gbsvc_erase_note_t *n)
{
    if (path == NULL || n == NULL)
        return GB_EINVAL;
    char b[96];
    size_t len = 0;
    const int e = read_small_at(AT_FDCWD, path, b, sizeof b - 1u, &len);
    if (e == ENOENT)
        return GB_ENOENT;
    if (e == EFBIG || e == EINVAL || e == ELOOP)
        return GB_EINVAL;
    if (e != 0)
        return GB_EBUSY;
    b[len] = '\0';
    const size_t m = sizeof ERASE_MAGIC - 1u;
    if (len < m + 2u || memcmp(b, ERASE_MAGIC, m) != 0 || memchr(b, '\0', len) != NULL ||
        b[len - 1u] != '\n')
        return GB_EINVAL;
    const char *p = b + m;
    uint64_t step = 0, epoch = 0, vb = 0, kb = 0;
    if (!take_u64(&p, GBSVC_ERASE_STARTED, GBSVC_ERASE_DONE, &step) || !take_ch(&p, ' ') ||
        !take_u64(&p, 1u, UINT32_MAX - 1u, &epoch) || !take_ch(&p, ' ') ||
        !take_u64(&p, 0u, UINT64_MAX, &vb) || !take_ch(&p, ' ') ||
        !take_u64(&p, 0u, UINT64_MAX, &kb) || !take_ch(&p, '\n') || *p != '\0')
        return GB_EINVAL;
    n->step = (uint32_t)step;
    n->epoch = (uint32_t)epoch;
    n->vault_bytes = vb;
    n->keystore_bytes = kb;
    return GB_OK;
}

gb_status_t gbsvc_erase_note_store(const char *path, const gbsvc_erase_note_t *n)
{
    if (path == NULL || n == NULL || n->step < GBSVC_ERASE_STARTED || n->step > GBSVC_ERASE_DONE ||
        n->epoch == 0u || n->epoch == UINT32_MAX)
        return GB_EINVAL;
    char b[96];
    const int w = snprintf(b, sizeof b, ERASE_MAGIC "%lu %lu %llu %llu\n", (unsigned long)n->step,
                           (unsigned long)n->epoch, (unsigned long long)n->vault_bytes,
                           (unsigned long long)n->keystore_bytes);
    if (w <= 0 || (size_t)w >= sizeof b)
        return GB_EINVAL;
    return replace_file(path, b, (size_t)w, 0644);
}
