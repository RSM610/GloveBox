/*
 * sentryd_glue.c - sentryd's QNX side, the parts that need no QNX (see
 * sentryd_glue.h). Tested on the host (UT-M9-03).
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "sentryd_glue.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "gbfsync.h"

/* ---- strings ---- */

/* A type name: exactly as given when it fits, else "" (unknown). */
static void copy_type(char dst[GB_MAX_NAME], const char *src)
{
    memset(dst, 0, GB_MAX_NAME);
    if (src == NULL)
        return;
    const size_t n = strnlen(src, GB_MAX_NAME);
    if (n < GB_MAX_NAME)
        memcpy(dst, src, n);
}

/* A name or path: cut to fit. */
static void copy_cut(char dst[GB_MAX_NAME], const char *src)
{
    memset(dst, 0, GB_MAX_NAME);
    if (src == NULL)
        return;
    const size_t n = strnlen(src, GB_MAX_NAME - 1u);
    memcpy(dst, src, n);
}

static uint32_t get32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

/* ---- devctl serve path ---- */

int sentry_errno_of(gb_status_t st)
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

gb_status_t sentry_client_status(gb_status_t st, int err, bool opened, bool bad_reply)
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

static void refused(sentry_t *s, const sentry_call_t *c, const char *why, uint64_t now_ns)
{
    sentry_in_t in;
    memset(&in, 0, sizeof in);
    in.kind = SENTRY_IN_REFUSED;
    in.time_ns = now_ns;
    in.pid = c->pid > 0 ? c->pid : 0;
    copy_type(in.sec_type, c->sec_type);
    copy_cut(in.proc_name, c->proc_name);
    const struct gbrm_cmd *cmd = gbrm_lookup(c->sub);
    if (cmd != NULL)
        (void)snprintf(in.what, sizeof in.what, "devctl %s %s refused", cmd->name, why);
    else
        (void)snprintf(in.what, sizeof in.what, "devctl 0x%02x %s refused", (unsigned)c->sub, why);
    (void)sentry_input(s, &in);
}

int sentry_serve(sentry_t *s, const sentry_call_t *c, const uint8_t *in, size_t nbytes,
                 uint8_t *out, size_t cap, size_t *out_len, uint64_t now_ns, sentry_srv_stats_t *st)
{
    if (s == NULL || c == NULL || in == NULL || out == NULL || out_len == NULL || st == NULL)
        return EINVAL;
    *out_len = 0;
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
    gb_msg_t req;
    enum gbrm_step step = GBRM_OK;
    gb_status_t r = gbrm_validate(c->path, 0, c->sub, c->role, in, n, &req, &step);
    if (r != GB_OK) {
        if (gbrm_should_report(step)) {
            char why[16];
            (void)snprintf(why, sizeof why, "step %u", (unsigned)step);
            refused(s, c, why, now_ns);
            st->refused++;
        } else {
            st->malformed++;
        }
        return sentry_errno_of(r);
    }
    if (c->gate != NULL) {
        r = c->gate(c->gate_ctx, c->sub);
        if (r != GB_OK) {
            refused(s, c, "permission", now_ns);
            st->refused++;
            return sentry_errno_of(r);
        }
    }
    gb_msg_t rep;
    memset(&rep, 0, sizeof rep);
    r = sentry_handle(s, c->sub, &req, &rep, now_ns);
    if (r != GB_OK) {
        st->failed++;
        return sentry_errno_of(r);
    }
    /* gbrm_validate found the command, so the lookup cannot fail */
    const struct gbrm_cmd *cmd = gbrm_lookup(c->sub);
    size_t m = 0;
    if (cmd == NULL || rep.u.h.type != cmd->rep_type || gbp_encode(&rep, out, cap, &m) != GB_OK) {
        st->failed++;
        return EINVAL;
    }
    *out_len = m;
    st->served++;
    return 0;
}

/* ---- libsecpolev events ---- */

static bool str_is(const char *a, const char *b)
{
    return a != NULL && strcmp(a, b) == 0;
}

bool sentry_map_event(const sentry_raw_t *r, sentry_in_t *in)
{
    if (r == NULL || in == NULL)
        return false;
    memset(in, 0, sizeof *in);
    in->time_ns = r->time_ns;
    in->pid = r->pid > 0 ? r->pid : 0;
    copy_type(in->sec_type, r->ptype);
    copy_cut(in->proc_name, r->pname);
    in->denied = r->denied;
    switch (r->kind) {
    case SENTRY_RAW_ABILITY:
        in->kind = SENTRY_IN_ABILITY;
        copy_cut(in->what, r->name);
        return in->what[0] != '\0';
    case SENTRY_RAW_ATTACH:
    case SENTRY_RAW_LINK:
        in->kind = SENTRY_IN_PATH;
        copy_cut(in->what, r->name);
        return in->what[0] != '\0';
    case SENTRY_RAW_CUSTOM: {
        if (!str_is(r->cls, SENTRY_CANARY_CLASS) || !str_is(r->perm, SENTRY_CANARY_PERM))
            return false;
        const bool from_canary = strcmp(in->sec_type, SENTRY_TYPE_CANARY) == 0;
        const bool on_self = str_is(r->otype, SENTRY_TYPE_SELF);
        if (!r->denied && from_canary && on_self) {
            in->kind = SENTRY_IN_CANARY;
            return true;
        }
        /* anything else is a forged or misdirected tick: R01, as a
         * refused devctl on sentryd's own paths */
        in->kind = SENTRY_IN_REFUSED;
        (void)snprintf(in->what, sizeof in->what, "%s",
                       r->denied      ? "canary tick check denied"
                       : !from_canary ? "canary tick from another type"
                                      : "canary tick on another object type");
        return true;
    }
    default:
        return false;
    }
}

uint64_t sentry_event_time(uint64_t now_ns, uint64_t now_cycles, uint64_t ev_cycles, uint64_t cps)
{
    if (cps == 0u || ev_cycles == UINT64_MAX || ev_cycles > now_cycles)
        return now_ns;
    const uint64_t d = now_cycles - ev_cycles;
    const uint64_t sec = d / cps;
    const uint64_t rem = d % cps;
    if (sec > now_ns / SENTRY_SEC_NS)
        return 0;
    /* rem < cps, so rem * 1e9 fits while cps does; beyond that, scale cps */
    const uint64_t frac =
        cps <= UINT64_MAX / SENTRY_SEC_NS ? rem * SENTRY_SEC_NS / cps : rem / (cps / SENTRY_SEC_NS);
    const uint64_t age = sec * SENTRY_SEC_NS + frac;
    return age > now_ns ? 0 : now_ns - age;
}

/* ---- pid table ---- */

void sentry_pidmap_init(sentry_pidmap_t *m)
{
    memset(m, 0, sizeof *m);
}

static int pid_index(const sentry_pidmap_t *m, int32_t pid)
{
    for (uint32_t i = 0; i < m->n; i++)
        if (m->e[i].pid == pid)
            return (int)i;
    return -1;
}

void sentry_pidmap_put(sentry_pidmap_t *m, int32_t pid, const char *sec_type, const char *proc_name)
{
    if (m == NULL || pid <= 0)
        return;
    int i = pid_index(m, pid);
    if (i < 0) {
        if (m->n < SENTRY_PIDMAP) {
            i = (int)m->n++;
        } else {
            uint32_t old = 0;
            for (uint32_t k = 1; k < m->n; k++)
                if (m->e[k].stamp < m->e[old].stamp)
                    old = k;
            i = (int)old;
            m->evicted++;
        }
    }
    sentry_pident_t *e = &m->e[i];
    e->pid = pid;
    e->stamp = ++m->clock;
    copy_type(e->sec_type, sec_type);
    copy_cut(e->proc_name, proc_name);
}

bool sentry_pidmap_get(const sentry_pidmap_t *m, int32_t pid, sentry_pident_t *out)
{
    if (m == NULL || out == NULL)
        return false;
    const int i = pid_index(m, pid);
    if (i < 0)
        return false;
    *out = m->e[i];
    return true;
}

bool sentry_pidmap_take(sentry_pidmap_t *m, int32_t pid, sentry_pident_t *out)
{
    if (m == NULL || out == NULL)
        return false;
    if (pid > 0) { /* remembered even when it was never in the table */
        m->dead[m->dead_next].pid = pid;
        m->dead[m->dead_next].stamp = ++m->clock;
        m->dead_next = (m->dead_next + 1u) % SENTRY_PIDMAP_DEAD;
    }
    if (!sentry_pidmap_get(m, pid, out))
        return false;
    const int i = pid_index(m, pid);
    m->e[i] = m->e[m->n - 1u];
    memset(&m->e[m->n - 1u], 0, sizeof m->e[0]);
    m->n--;
    return true;
}

uint64_t sentry_pidmap_mark(const sentry_pidmap_t *m)
{
    return m == NULL ? 0 : m->clock;
}

void sentry_pidmap_put_since(sentry_pidmap_t *m, uint64_t mark, int32_t pid, const char *sec_type,
                             const char *proc_name)
{
    if (m == NULL || pid <= 0)
        return;
    for (uint32_t k = 0; k < SENTRY_PIDMAP_DEAD; k++)
        if (m->dead[k].pid == pid && m->dead[k].stamp > mark)
            return; /* died after the snapshot began */
    const int i = pid_index(m, pid);
    if (i >= 0 && m->e[i].stamp > mark)
        return; /* a create pulse since: newer than the snapshot */
    sentry_pidmap_put(m, pid, sec_type, proc_name);
}

/* ---- input queue ---- */

void sentry_inq_init(sentry_inq_t *q)
{
    memset(q, 0, sizeof *q);
}

bool sentry_inq_push_retry(sentry_inq_t *q, const sentry_in_t *in)
{
    if (q->len == SENTRY_INQ)
        return false;
    q->q[(q->head + q->len) % SENTRY_INQ] = *in;
    q->len++;
    return true;
}

bool sentry_inq_push(sentry_inq_t *q, const sentry_in_t *in)
{
    if (sentry_inq_push_retry(q, in))
        return true;
    q->overflow++;
    return false;
}

/* ---- drop total ---- */

void sentry_drops_start(sentry_drops_t *d, uint64_t lib_now, uint64_t q_overflow_now)
{
    d->lib_base = lib_now;
    d->q_base = q_overflow_now;
}

uint64_t sentry_drops_total(const sentry_drops_t *d, uint64_t lib_now, uint64_t q_overflow_now)
{
    const uint64_t lib = lib_now >= d->lib_base ? lib_now - d->lib_base : lib_now;
    const uint64_t q = q_overflow_now >= d->q_base ? q_overflow_now - d->q_base : 0u;
    return lib > UINT64_MAX - q ? UINT64_MAX : lib + q;
}

bool sentry_inq_pop(sentry_inq_t *q, sentry_in_t *out)
{
    if (q->len == 0u)
        return false;
    *out = q->q[q->head];
    q->head = (q->head + 1u) % SENTRY_INQ;
    q->len--;
    return true;
}

/* ---- stopped processes ---- */

bool sentry_stop_add(sentry_stoplist_t *l, int32_t pid, const char *sec_type, uint64_t until_ns)
{
    if (l == NULL || pid <= 0)
        return false;
    sentry_stop_t *free_slot = NULL;
    for (uint32_t i = 0; i < SENTRY_STOPPED; i++) {
        sentry_stop_t *e = &l->e[i];
        if (e->used && e->pid == pid) {
            if (until_ns > e->until_ns)
                e->until_ns = until_ns;
            copy_type(e->sec_type, sec_type);
            return true;
        }
        if (!e->used && free_slot == NULL)
            free_slot = e;
    }
    if (free_slot == NULL)
        return false;
    free_slot->used = true;
    free_slot->pid = pid;
    free_slot->until_ns = until_ns;
    copy_type(free_slot->sec_type, sec_type);
    return true;
}

void sentry_stop_remove(sentry_stoplist_t *l, int32_t pid)
{
    for (uint32_t i = 0; l != NULL && i < SENTRY_STOPPED; i++)
        if (l->e[i].used && l->e[i].pid == pid)
            memset(&l->e[i], 0, sizeof l->e[i]);
}

uint32_t sentry_stop_due(sentry_stoplist_t *l, uint64_t now_ns, sentry_stop_t *out, uint32_t max)
{
    uint32_t n = 0;
    for (uint32_t i = 0; i < SENTRY_STOPPED && n < max; i++) {
        sentry_stop_t *e = &l->e[i];
        if (e->used && e->until_ns <= now_ns) {
            out[n++] = *e;
            memset(e, 0, sizeof *e);
        }
    }
    return n;
}

/* ---- files ---- */

/* Reads a whole small regular file at dirfd/name (dirfd AT_FDCWD: a
 * path), never following a link. 0, or an errno value; EFBIG when it has
 * more than cap bytes. */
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

static int read_small(const char *path, char *buf, size_t cap, size_t *len)
{
    return read_small_at(AT_FDCWD, path, buf, cap, len);
}

/* "<digits>\n", no sign, no leading zero (except "0"), below UINT32_MAX */
static bool parse_boot(const char *b, size_t n, uint32_t *v)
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

gb_status_t sentry_boot_next(const char *dir, uint32_t *boot)
{
    if (dir == NULL || boot == NULL)
        return GB_EINVAL;
    char path[PATH_MAX];
    const int a = snprintf(path, sizeof path, "%s/boot", dir);
    if (a < 0 || (size_t)a >= sizeof path)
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
    const int e = read_small_at(dfd, "boot", buf, sizeof buf, &n);
    if (e == 0) {
        if (!parse_boot(buf, n, &cur))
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
    /* A boot.new left by a crash is ours to replace; a link there is
     * removed, never followed. */
    if (st == GB_OK && unlinkat(dfd, "boot.new", 0) != 0 && errno != ENOENT)
        st = GB_EBUSY;
    int fd = -1;
    if (st == GB_OK) {
        fd = openat(dfd, "boot.new", O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd == -1)
            st = GB_EBUSY;
    }
    if (fd != -1) {
        st = write_all(fd, out, (size_t)len);
        if (st == GB_OK && fsync(fd) != 0)
            st = GB_EBUSY;
        if (close(fd) != 0 && st == GB_OK)
            st = GB_EBUSY;
        if (st == GB_OK && renameat(dfd, "boot.new", dfd, "boot") != 0)
            st = GB_EBUSY;
        if (st == GB_OK && gb_fsync_dir(dir, path) != 0)
            st = GB_EBUSY;
        if (st != GB_OK)
            (void)unlinkat(dfd, "boot.new", 0);
    }
    (void)close(dfd);
    if (st == GB_OK)
        *boot = next;
    return st;
}

gb_status_t sentry_baseline_load(const char *path, sentry_baseline_t *b, uint32_t *bad_line)
{
    if (path == NULL || b == NULL || bad_line == NULL)
        return GB_EINVAL;
    *bad_line = 0;
    static char buf[SENTRY_BASE_FILE_MAX]; /* one load, at start */
    size_t n = 0;
    const int e = read_small(path, buf, sizeof buf, &n);
    if (e == EFBIG)
        return GB_EFULL;
    if (e == ENOENT)
        return GB_ENOENT;
    if (e != 0)
        return GB_EINVAL;
    return sentry_baseline_parse(b, buf, n, bad_line);
}

/* ---- command line ---- */

static bool parse_u32(const char *s, uint32_t lo, uint32_t hi, uint32_t *v)
{
    if (s == NULL || s[0] == '\0' || strlen(s) > 10u)
        return false;
    uint64_t x = 0;
    for (const char *p = s; *p != '\0'; p++) {
        if (*p < '0' || *p > '9')
            return false;
        x = x * 10u + (uint64_t)(*p - '0');
    }
    if (s[0] == '0' || x < lo || x > hi)
        return false;
    *v = (uint32_t)x;
    return true;
}

int sentry_args_parse(int argc, char *const *argv, sentry_args_t *a)
{
    if (argv == NULL || a == NULL || argc < 1)
        return -1;
    memset(a, 0, sizeof *a);
    for (int i = 1; i < argc; i += 2) {
        const char *opt = argv[i];
        const char *val = i + 1 < argc ? argv[i + 1] : NULL;
        if (opt == NULL || val == NULL || val[0] == '\0')
            return -1;
        if (strcmp(opt, "-b") == 0 && a->baseline == NULL) {
            a->baseline = val;
        } else if (strcmp(opt, "-s") == 0 && a->state_dir == NULL) {
            a->state_dir = val;
        } else if (strcmp(opt, "-f") == 0 && a->flood_per_sec == 0u) {
            if (!parse_u32(val, 1u, 1000000u, &a->flood_per_sec))
                return -1;
        } else {
            return -1;
        }
    }
    return a->baseline != NULL && a->state_dir != NULL && a->flood_per_sec != 0u ? 0 : -1;
}
