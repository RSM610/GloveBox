/*
 * gbverify.c - audit log check on the host (H2). See gbverify.h.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "gbverify.h"

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static const uint8_t STATE_MAGIC[4] = {'G', 'B', 'H', 'S'};

/* ---- names for the report ---- */

static const char *const EV_NAME[EV_TYPE_LAST + 1] = {
    [EV_SECPOL_DENY] = "SECPOL_DENY",
    [EV_SECPOL_ABILITY] = "SECPOL_ABILITY",
    [EV_PATH_ATTACH] = "PATH_ATTACH",
    [EV_CUSTOM_PERM] = "CUSTOM_PERM",
    [EV_PROC_CREATE] = "PROC_CREATE",
    [EV_PROC_DEATH] = "PROC_DEATH",
    [EV_CANARY_TICK] = "CANARY_TICK",
    [EV_CANARY_MISS] = "CANARY_MISS",
    [EV_DROP_GAP] = "DROP_GAP",
    [EV_TRACE_BUSY] = "TRACE_BUSY",
    [EV_FLOOD] = "FLOOD",
    [EV_VAULT_ACCESS_DENIED] = "VAULT_ACCESS_DENIED",
    [EV_LOCKDOWN] = "LOCKDOWN",
    [EV_DRIVER_SWITCH] = "DRIVER_SWITCH",
    [EV_HANDOVER] = "HANDOVER",
    [EV_RESPONSE] = "RESPONSE",
    [EV_GENESIS] = "GENESIS",
    [EV_LOGIN_OK] = "LOGIN_OK",
    [EV_LOGIN_FAIL] = "LOGIN_FAIL",
    [EV_ENROL] = "ENROL",
    [EV_WRAPPER_REPLACED] = "WRAPPER_REPLACED",
    [EV_DRIVER_REMOVED] = "DRIVER_REMOVED",
    [EV_ERASE_CERT] = "ERASE_CERT",
    [EV_ERASE_DONE] = "ERASE_DONE",
    [EV_SELF_LOCK] = "SELF_LOCK",
    [EV_MONITOR_SUSPECT] = "MONITOR_SUSPECT",
    [EV_MONITOR_RECOVERED] = "MONITOR_RECOVERED",
    [EV_RESTART_LIMIT] = "RESTART_LIMIT",
    [EV_IGNITION_OFF] = "IGNITION_OFF",
    [EV_REPORT_DROPPED] = "REPORT_DROPPED",
    [EV_AUDIT_START] = "AUDIT_START",
};
static const char *const SEV_NAME[] = {"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"};
static const char *const SRC_NAME[GB_SRC_LAST + 1] = {
    [GB_SRC_SENTRYD] = "sentryd", [GB_SRC_KEYD] = "keyd",     [GB_SRC_VAULTD] = "vaultd",
    [GB_SRC_GBMAINT] = "gbmaint", [GB_SRC_AUDITD] = "auditd",
};

static const char *name_of(const char *const *t, size_t n, uint32_t i)
{
    return i < n && t[i] != NULL ? t[i] : "?";
}

const char *gbv_event_name(uint32_t type)
{
    return name_of(EV_NAME, sizeof EV_NAME / sizeof EV_NAME[0], type);
}

const char *gbv_sev_name(uint32_t sev)
{
    return name_of(SEV_NAME, sizeof SEV_NAME / sizeof SEV_NAME[0], sev);
}

/* Stable codes for scripts; gba_fault_name gives the words. */
static const char *fault_code(enum gba_fault f)
{
    switch (f) {
    case GBA_OK:
        return "OK";
    case GBA_BAD_HEADER:
        return "BAD_HEADER";
    case GBA_TRUNCATED:
        return "TRUNCATED";
    case GBA_BAD_RECORD:
        return "BAD_RECORD";
    case GBA_BAD_GENESIS:
        return "BAD_GENESIS";
    case GBA_KEY_MISMATCH:
        return "KEY_MISMATCH";
    case GBA_BAD_SEQ:
        return "BAD_SEQ";
    case GBA_BAD_CHAIN:
        return "BAD_CHAIN";
    case GBA_BAD_SIGNATURE:
        return "BAD_SIGNATURE";
    case GBA_EMPTY:
        return "EMPTY";
    case GBA_ENDS_EARLY:
        return "ENDS_EARLY";
    }
    return "UNKNOWN";
}

static const char *problem_name(enum gbv_problem p)
{
    switch (p) {
    case GBV_SHRANK:
        return "FILE_SHRANK";
    case GBV_REPLACED:
        return "FILE_REPLACED";
    case GBV_BAD_ANCHOR:
        return "BAD_ANCHOR_FILE";
    case GBV_STATE_OTHER:
        return "STATE_OTHER_KEY";
    default:
        return "NONE";
    }
}

/* A string field as printable ASCII; anything else as \xHH. */
static void put_escaped(FILE *out, const char *s, size_t cap)
{
    for (size_t i = 0; i < cap && s[i] != '\0'; i++) {
        const unsigned char c = (unsigned char)s[i];
        if (c >= 0x20u && c < 0x7fu && c != '\\' && c != '"')
            (void)fputc(c, out);
        else
            (void)fprintf(out, "\\x%02x", c);
    }
}

void gbv_print_event(FILE *out, const gb_event_t *e)
{
    (void)fprintf(out, "seq=%llu boot=%u t=%llu.%09llu %s %s src=%s pid=%d proc=\"",
                  (unsigned long long)e->seq, (unsigned)e->boot,
                  (unsigned long long)(e->time_ns / 1000000000u),
                  (unsigned long long)(e->time_ns % 1000000000u),
                  name_of(SEV_NAME, sizeof SEV_NAME / sizeof SEV_NAME[0], e->sev),
                  name_of(EV_NAME, sizeof EV_NAME / sizeof EV_NAME[0], e->type),
                  name_of(SRC_NAME, sizeof SRC_NAME / sizeof SRC_NAME[0], e->source), (int)e->pid);
    put_escaped(out, e->proc_name, sizeof e->proc_name);
    (void)fputs("\" type=\"", out);
    put_escaped(out, e->sec_type, sizeof e->sec_type);
    (void)fputs("\" detail=\"", out);
    put_escaped(out, e->detail, sizeof e->detail);
    (void)fputc('"', out);
    if (e->rule_id != 0u)
        (void)fprintf(out, " rule=R%02u", (unsigned)e->rule_id);
    if (e->dropped_total != 0u)
        (void)fprintf(out, " dropped=%llu", (unsigned long long)e->dropped_total);
    if (e->gap_to_ns != 0u)
        (void)fprintf(out, " gap=%llu..%llu", (unsigned long long)e->gap_from_ns,
                      (unsigned long long)e->gap_to_ns);
    (void)fputc('\n', out);
}

static void put_hex(FILE *out, const uint8_t *p, size_t n)
{
    for (size_t i = 0; i < n; i++)
        (void)fprintf(out, "%02x", p[i]);
}

/* ---- arguments ---- */

static int hexval(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

static bool parse_fp(const char *s, uint8_t out[GBC_SHA256_LEN])
{
    if (strlen(s) != (size_t)2 * GBC_SHA256_LEN)
        return false;
    for (size_t i = 0; i < GBC_SHA256_LEN; i++) {
        const int hi = hexval(s[(size_t)2 * i]), lo = hexval(s[(size_t)2 * i + 1u]);
        if (hi < 0 || lo < 0)
            return false;
        out[i] = (uint8_t)(hi << 4 | lo);
    }
    return true;
}

static int usage(FILE *err, const char *why)
{
    if (why != NULL)
        (void)fprintf(err, "gbverify: %s\n", why);
    (void)fputs("usage: gbverify (-f FINGERPRINT | -u) [-a ANCHOR] [-s STATE] [-F] [-v] LOG\n"
                "  -f  SHA-256 fingerprint of the audit key, 64 hex digits (AUDIT_KEY_INFO)\n"
                "  -u  unpinned: take the key from GENESIS and print its fingerprint\n"
                "  -a  auditd's anchor file: the log must reach the record it names\n"
                "  -s  this host's state file: the log must reach the record the last\n"
                "      clean run saw; moved forward after a clean run\n"
                "  -F  follow: verify records as they are appended until stopped\n"
                "  -v  print every record\n"
                "exit: 0 verified, 1 tampered or broken, 2 usage or I/O error\n",
                err);
    return GBV_USAGE;
}

int gbv_parse(int argc, char *const argv[], gbv_opts_t *o, FILE *err)
{
    memset(o, 0, sizeof *o);
    o->poll_ms = 200u;
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        const bool takes_value =
            strcmp(a, "-f") == 0 || strcmp(a, "-a") == 0 || strcmp(a, "-s") == 0;
        if (takes_value && i + 1 >= argc)
            return usage(err, "option needs a value");
        if (strcmp(a, "-f") == 0) {
            if (o->have_fp || !parse_fp(argv[++i], o->fp))
                return usage(err, "-f takes one fingerprint of 64 hex digits");
            o->have_fp = true;
        } else if (strcmp(a, "-a") == 0) {
            o->anchor = argv[++i];
        } else if (strcmp(a, "-s") == 0) {
            o->state = argv[++i];
        } else if (strcmp(a, "-u") == 0) {
            o->unpinned = true;
        } else if (strcmp(a, "-F") == 0) {
            o->follow = true;
        } else if (strcmp(a, "-v") == 0) {
            o->verbose = true;
        } else if (strcmp(a, "-h") == 0) {
            return usage(err, NULL);
        } else if (a[0] == '-' || o->log != NULL) {
            return usage(err, a[0] == '-' ? "unknown option" : "one log file only");
        } else {
            o->log = a;
        }
    }
    if (o->log == NULL)
        return usage(err, "no log file");
    if (o->have_fp && o->unpinned)
        return usage(err, "give the key fingerprint (-f) or -u, not both");
    if (!o->have_fp && !o->unpinned)
        return usage(err, "give the key fingerprint (-f), or -u to check without one");
    return 0;
}

/* ---- files ---- */

static gb_status_t io_status(int e)
{
    return e == ENOENT ? GB_ENOENT : GB_EPERM;
}

static gb_status_t read_at(int fd, uint8_t *p, size_t n, uint64_t off)
{
    size_t got = 0;
    while (got < n) {
        const ssize_t r = pread(fd, p + got, n - got, (off_t)(off + got));
        if (r < 0 && errno == EINTR)
            continue;
        if (r < 0)
            return io_status(errno);
        if (r == 0)
            return GB_EINVAL; /* shorter than fstat said a moment ago */
        got += (size_t)r;
    }
    return GB_OK;
}

/* A small file read whole; *n is its exact length (at most cap). */
static gb_status_t read_small(const char *path, uint8_t *buf, size_t cap, size_t *n)
{
    *n = 0;
    /* O_NONBLOCK: a FIFO put in its place opens at once and is refused */
    const int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0)
        return io_status(errno);
    struct stat sb;
    gb_status_t st = GB_OK;
    if (fstat(fd, &sb) != 0)
        st = io_status(errno);
    else if (!S_ISREG(sb.st_mode) || sb.st_size < 0 || (uint64_t)sb.st_size > cap)
        st = GB_EINVAL;
    if (st == GB_OK) {
        st = read_at(fd, buf, (size_t)sb.st_size, 0);
        *n = (size_t)sb.st_size;
    }
    (void)close(fd);
    return st;
}

static gb_status_t write_all(int fd, const uint8_t *p, size_t n)
{
    while (n > 0u) {
        const ssize_t w = write(fd, p, n);
        if (w < 0 && errno == EINTR)
            continue;
        if (w <= 0)
            return GB_EFULL;
        p += w;
        n -= (size_t)w;
    }
    return GB_OK;
}

/* state := buf, through state.tmp, fsync, rename, fsync of the directory */
static gb_status_t store_state(const char *path, const uint8_t buf[GBV_STATE_LEN])
{
    char tmp[4096], dir[4096];
    const int n = snprintf(tmp, sizeof tmp, "%s.tmp", path);
    if (n < 0 || (size_t)n >= sizeof tmp || strlen(path) >= sizeof dir)
        return GB_EINVAL;
    (void)unlink(tmp);
    const int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0)
        return io_status(errno);
    gb_status_t st = write_all(fd, buf, GBV_STATE_LEN);
    if (st == GB_OK && fsync(fd) != 0)
        st = GB_EFULL;
    if (close(fd) != 0 && st == GB_OK)
        st = GB_EFULL;
    if (st == GB_OK && rename(tmp, path) != 0)
        st = io_status(errno);
    if (st != GB_OK) {
        (void)unlink(tmp);
        return st;
    }
    (void)snprintf(dir, sizeof dir, "%s", path);
    char *slash = strrchr(dir, '/');
    if (slash == NULL)
        (void)snprintf(dir, sizeof dir, ".");
    else if (slash == dir)
        dir[1] = '\0'; /* the root directory */
    else
        *slash = '\0';
    const int dfd = open(dir, O_RDONLY | O_CLOEXEC);
    if (dfd < 0)
        return io_status(errno);
    st = fsync(dfd) == 0 ? GB_OK : GB_EFULL;
    (void)close(dfd);
    return st;
}

static uint64_t get64(const uint8_t *p)
{
    uint64_t v = 0;
    for (unsigned i = 0; i < 8u; i++)
        v |= (uint64_t)p[i] << (8u * i);
    return v;
}

static void put64(uint8_t *p, uint64_t v)
{
    for (unsigned i = 0; i < 8u; i++)
        p[i] = (uint8_t)(v >> (8u * i));
}

/* ---- verification ---- */

/* The fault, recorded against record index i (0-based). */
static void fault_at(gbv_t *g, enum gba_fault f, uint64_t i)
{
    g->v.fault = f;
    g->v.fault_index = i;
}

gb_status_t gbv_begin(gbv_t *g, const gbv_opts_t *o)
{
    memset(g, 0, sizeof *g);
    gba_verify_begin(&g->v, NULL);
    if (o->have_fp)
        gba_verify_fingerprint(&g->v, o->fp);
    uint8_t buf[GBA_ANCHOR_LEN > GBV_STATE_LEN ? GBA_ANCHOR_LEN : GBV_STATE_LEN];
    size_t n = 0;
    if (o->anchor != NULL) {
        gb_status_t st = read_small(o->anchor, buf, sizeof buf, &n);
        if (st == GB_EINVAL || st == GB_ENOENT) {
            /* not a file auditd writes, or gone: an anchor that was removed
             * is what a log cut back would need, so it is a fault */
            g->problem = GBV_BAD_ANCHOR;
            return GB_OK;
        }
        if (st != GB_OK)
            return st;
        if (!gba_anchor_decode(buf, n, &g->anchor_seq, g->anchor_hash, g->anchor_sig)) {
            g->problem = GBV_BAD_ANCHOR;
            return GB_OK;
        }
        g->have_anchor = true;
    }
    if (o->state != NULL) {
        const gb_status_t st = read_small(o->state, buf, sizeof buf, &n);
        if (st == GB_ENOENT)
            return GB_OK; /* first run with this state file */
        if (st != GB_OK && st != GB_EINVAL)
            return st;
        if (st == GB_EINVAL || n != GBV_STATE_LEN ||
            memcmp(buf, STATE_MAGIC, sizeof STATE_MAGIC) != 0 ||
            get64(buf + 4u + GBC_SHA256_LEN) == 0u)
            return GB_EINVAL; /* our own file, damaged: the operator must look */
        memcpy(g->state_fp, buf + 4u, GBC_SHA256_LEN);
        g->have_state = true;
        /* the verifier holds the host's anchor; auditd's is checked here */
        gba_verify_anchor(&g->v, get64(buf + 4u + GBC_SHA256_LEN), buf + 4u + GBC_SHA256_LEN + 8u);
    }
    return GB_OK;
}

/* Checks on an accepted record beyond the log's own rules. */
static void after_record(gbv_t *g, const gb_event_t *e)
{
    const uint64_t i = g->v.records - 1u; /* this record's index */
    if (g->v.records == 1u && g->have_anchor &&
        !gba_anchor_verify(g->v.pub, g->anchor_seq, g->anchor_hash, g->anchor_sig)) {
        g->problem = GBV_BAD_ANCHOR; /* not signed by this log's key */
        return;
    }
    if (g->v.records == 1u && g->have_state) {
        uint8_t fp[GBC_SHA256_LEN];
        if (gbc_sha256(g->v.pub, sizeof g->v.pub, fp) != GB_OK ||
            !gbc_equal(fp, g->state_fp, sizeof fp)) {
            g->problem = GBV_STATE_OTHER;
            return;
        }
    }
    if (g->have_anchor && e->seq == g->anchor_seq &&
        !gbc_equal(g->v.prev, g->anchor_hash, GBC_SHA256_LEN))
        fault_at(g, GBA_BAD_CHAIN, i); /* not the record auditd anchored */
}

/* read_at's GB_EINVAL = the file ended before what fstat reported: it got
 * shorter while being read, which is a fault, not an I/O error. */
static gb_status_t shrank_or(gbv_t *g, gb_status_t st)
{
    if (st != GB_EINVAL)
        return st;
    g->problem = GBV_SHRANK;
    return GB_OK;
}

gb_status_t gbv_step(gbv_t *g, int fd, bool tail_ok, void (*each)(void *ctx, const gb_event_t *e),
                     void *ctx)
{
    if (g->problem != GBV_NONE || (g->header_done && g->v.fault != GBA_OK))
        return GB_OK; /* stopped at a fault already */
    struct stat sb;
    if (fstat(fd, &sb) != 0)
        return io_status(errno);
    const uint64_t size = sb.st_size < 0 ? 0u : (uint64_t)sb.st_size;
    if (size < g->off) {
        g->problem = GBV_SHRANK;
        return GB_OK;
    }
    if (!g->header_done) {
        if (size < GBA_HDR_LEN && tail_ok)
            return GB_OK; /* header not written yet */
        uint8_t hdr[GBA_HDR_LEN];
        const size_t n = size < GBA_HDR_LEN ? (size_t)size : GBA_HDR_LEN;
        const gb_status_t st = read_at(fd, hdr, n, 0);
        if (st != GB_OK)
            return shrank_or(g, st);
        g->header_done = true;
        if (gba_verify_header(&g->v, hdr, n) != GBA_OK)
            return GB_OK;
        g->off = GBA_HDR_LEN;
    }
    const size_t len = gba_rec_len();
    uint8_t rec[GB_WIRE_MAX];
    while (size - g->off >= len) {
        const gb_status_t st = read_at(fd, rec, len, g->off);
        if (st != GB_OK)
            return shrank_or(g, st);
        gb_event_t e;
        if (gba_verify_record(&g->v, rec, len, &e) != GBA_OK)
            return GB_OK;
        after_record(g, &e);
        if (!gbv_clean(g))
            return GB_OK;
        g->off += len;
        g->last = e;
        if (each != NULL)
            each(ctx, &e);
    }
    if (size > g->off && !tail_ok) {
        const size_t part = (size_t)(size - g->off);
        const gb_status_t st = read_at(fd, rec, part, g->off);
        if (st != GB_OK)
            return shrank_or(g, st);
        (void)gba_verify_record(&g->v, rec, part, NULL); /* GBA_TRUNCATED */
    }
    return GB_OK;
}

void gbv_end(gbv_t *g)
{
    if (g->problem != GBV_NONE || gba_verify_end(&g->v) != GBA_OK)
        return;
    /* the anchor's signature was checked with record 1 */
    if (g->have_anchor && g->v.last_seq < g->anchor_seq)
        fault_at(g, GBA_ENDS_EARLY, g->v.records);
}

bool gbv_clean(const gbv_t *g)
{
    return g->v.fault == GBA_OK && g->problem == GBV_NONE;
}

/* ---- the tool ---- */

static void print_each(void *ctx, const gb_event_t *e)
{
    gbv_print_event((FILE *)ctx, e);
    (void)fflush((FILE *)ctx);
}

static int report(const gbv_t *g, const gbv_opts_t *o, FILE *out)
{
    if (g->problem != GBV_NONE) {
        (void)fprintf(out, "FAULT %s after record %llu\n", problem_name(g->problem),
                      (unsigned long long)g->v.records);
        return GBV_FAULT;
    }
    if (g->v.fault == GBA_BAD_HEADER || g->v.fault == GBA_EMPTY) {
        (void)fprintf(out, "FAULT %s at byte offset %u: %s\n", fault_code(g->v.fault),
                      g->v.fault == GBA_BAD_HEADER ? 0u : (unsigned)GBA_HDR_LEN,
                      gba_fault_name(g->v.fault));
        return GBV_FAULT;
    }
    if (g->v.fault != GBA_OK) {
        const uint64_t i = g->v.fault_index;
        const uint64_t nr = i + 1u; /* records are counted from 1 */
        const uint64_t at = GBA_HDR_LEN + i * (uint64_t)gba_rec_len();
        /* a chain break is found at the record after a change: say so */
        const char *what = g->v.fault == GBA_BAD_CHAIN
                               ? "does not follow the record before it, or is not the record an "
                                 "anchor saw (this record or the one before was changed)"
                               : gba_fault_name(g->v.fault);
        (void)fprintf(out, "FAULT %s at record %llu (byte offset %llu): %s\n",
                      fault_code(g->v.fault), (unsigned long long)nr, (unsigned long long)at, what);
        return GBV_FAULT;
    }
    uint8_t fp[GBC_SHA256_LEN];
    if (gbc_sha256(g->v.pub, sizeof g->v.pub, fp) != GB_OK)
        return GBV_USAGE;
    (void)fprintf(out, "OK %llu records, seq 1 to %llu, key ", (unsigned long long)g->v.records,
                  (unsigned long long)g->v.last_seq);
    put_hex(out, fp, sizeof fp);
    (void)fputs(o->unpinned ? " (unpinned: compare it with the car's AUDIT_KEY_INFO)\n" : "\n",
                out);
    return GBV_OK;
}

static gb_status_t save_state(const gbv_t *g, const char *path)
{
    uint8_t buf[GBV_STATE_LEN];
    memcpy(buf, STATE_MAGIC, sizeof STATE_MAGIC);
    if (gbc_sha256(g->v.pub, sizeof g->v.pub, buf + 4u) != GB_OK)
        return GB_ECRYPTO;
    put64(buf + 4u + GBC_SHA256_LEN, g->v.last_seq);
    memcpy(buf + 4u + GBC_SHA256_LEN + 8u, g->v.prev, GBC_SHA256_LEN);
    return store_state(path, buf);
}

/* lstat: a symlink put in the log's place is a replacement, even one that
 * points at the same file for now */
static bool same_file(const char *path, dev_t dev, ino_t ino)
{
    struct stat sb;
    return lstat(path, &sb) == 0 && sb.st_dev == dev && sb.st_ino == ino;
}

int gbv_run(const gbv_opts_t *o, FILE *out, FILE *err, const volatile sig_atomic_t *stop)
{
    gbv_t g;
    gb_status_t st = gbv_begin(&g, o);
    if (st != GB_OK) {
        (void)fprintf(err, "gbverify: cannot use %s\n",
                      st == GB_EINVAL
                          ? "the state file (not a regular file, or damaged: check it by hand)"
                          : "the anchor or state file");
        return GBV_USAGE;
    }
    const int fd = open(o->log, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    struct stat sb;
    if (fd < 0 || fstat(fd, &sb) != 0 || !S_ISREG(sb.st_mode)) {
        (void)fprintf(err, "gbverify: cannot read %s as a regular file\n", o->log);
        if (fd >= 0)
            (void)close(fd);
        return GBV_USAGE;
    }
    g.dev = sb.st_dev;
    g.ino = sb.st_ino;
    void (*each)(void *, const gb_event_t *) = (o->verbose || o->follow) ? print_each : NULL;
    if (g.problem == GBV_NONE) {
        if (!o->follow) {
            st = gbv_step(&g, fd, false, each, out);
        } else {
            const struct timespec pause = {(time_t)(o->poll_ms / 1000u),
                                           (long)(o->poll_ms % 1000u) * 1000000L};
            for (;;) {
                st = gbv_step(&g, fd, true, each, out);
                if (st != GB_OK || g.problem != GBV_NONE || (g.header_done && g.v.fault != GBA_OK))
                    break;
                if (stop != NULL && *stop != 0) {
                    /* Stopped: the result is about the file as it stands
                     * now, so a partial record at its end is TRUNCATED, not
                     * left out of an OK (nit N5). */
                    st = gbv_step(&g, fd, false, each, out);
                    break;
                }
                if (!same_file(o->log, g.dev, g.ino)) {
                    g.problem = GBV_REPLACED;
                    break;
                }
                (void)nanosleep(&pause, NULL);
            }
        }
    }
    (void)close(fd);
    if (st != GB_OK) {
        (void)fprintf(err, "gbverify: read error on %s\n", o->log);
        return GBV_USAGE;
    }
    gbv_end(&g);
    const int rc = report(&g, o, out);
    if (fflush(out) != 0 || ferror(out)) {
        (void)fprintf(err, "gbverify: cannot write the report\n");
        return GBV_USAGE; /* a result nobody saw is no result */
    }
    if (rc == GBV_OK && o->state != NULL && save_state(&g, o->state) != GB_OK) {
        (void)fprintf(err, "gbverify: verified, but could not update %s\n", o->state);
        return GBV_USAGE;
    }
    return rc;
}
