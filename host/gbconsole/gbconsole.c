/*
 * gbconsole.c - the console's model and screen (H3). The terminal is in
 * main.c.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "gbconsole.h"

#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

#include "gbsvc.h"
#include "sentryd.h"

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

/* A whole decimal number in [lo, hi]. */
static bool parse_uint(const char *s, unsigned lo, unsigned hi, unsigned *out)
{
    unsigned long v = 0;
    if (*s == '\0')
        return false;
    for (; *s != '\0'; s++) {
        if (*s < '0' || *s > '9')
            return false;
        v = v * 10u + (unsigned long)(*s - '0');
        if (v > hi)
            return false;
    }
    if (v < lo)
        return false;
    *out = (unsigned)v;
    return true;
}

static bool parse_geom(const char *s, unsigned *rows, unsigned *cols)
{
    char buf[16];
    const char *x = strchr(s, 'x');
    if (x == NULL || (size_t)(x - s) >= sizeof buf)
        return false;
    memcpy(buf, s, (size_t)(x - s));
    buf[x - s] = '\0';
    return parse_uint(buf, GBCON_MIN_ROWS, GBCON_MAX_ROWS, rows) &&
           parse_uint(x + 1, GBCON_MIN_COLS, GBCON_MAX_COLS, cols);
}

static int usage(FILE *err, const char *why)
{
    if (why != NULL)
        (void)fprintf(err, "gbconsole: %s\n", why);
    (void)fputs(
        "usage: gbconsole (-f FINGERPRINT | -u) [-S STATUS] [-r SPEED] [-p MS] [-1 [-l] [-g RxC]] "
        "LOG\n"
        "  -f  SHA-256 fingerprint of the audit key, 64 hex digits (gbctl audit-key)\n"
        "  -u  unpinned: take the key from GENESIS (shown in yellow)\n"
        "  -S  file holding the last line of \"gbctl sentry-status\" (feed.sh writes it)\n"
        "  -r  replay the log at SPEED times real time (1-1000) instead of following it\n"
        "  -p  follow: wait between reads, in ms (50-5000, default 500)\n"
        "  -1  verify the log as it is, print one plain frame and exit; bytes after the\n"
        "      last whole record fail it, as in gbverify\n"
        "  -l  with -1: a copy of a live log; a record still being written at the end\n"
        "      is left out\n"
        "  -g  the frame's size for -1, rows x columns (default 40x132)\n"
        "keys: q quit, a every record or only the ones worth reading\n"
        "exit: 0 verified, 1 tampered or broken, 2 usage or I/O error\n",
        err);
    return GBV_USAGE;
}

int gbcon_parse(int argc, char *const argv[], gbcon_opts_t *o, FILE *err)
{
    memset(o, 0, sizeof *o);
    o->poll_ms = 500u;
    o->rows = 40u;
    o->cols = 132u;
    bool geom = false;
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        const bool takes_value = strcmp(a, "-f") == 0 || strcmp(a, "-S") == 0 ||
                                 strcmp(a, "-r") == 0 || strcmp(a, "-p") == 0 ||
                                 strcmp(a, "-g") == 0;
        if (takes_value && i + 1 >= argc)
            return usage(err, "option needs a value");
        if (strcmp(a, "-f") == 0) {
            if (o->have_fp || !parse_fp(argv[++i], o->fp))
                return usage(err, "-f takes one fingerprint of 64 hex digits");
            o->have_fp = true;
        } else if (strcmp(a, "-u") == 0) {
            o->unpinned = true;
        } else if (strcmp(a, "-S") == 0) {
            o->status = argv[++i];
        } else if (strcmp(a, "-r") == 0) {
            if (!parse_uint(argv[++i], 1u, 1000u, &o->speed))
                return usage(err, "-r takes a speed from 1 to 1000");
        } else if (strcmp(a, "-p") == 0) {
            if (!parse_uint(argv[++i], 50u, 5000u, &o->poll_ms))
                return usage(err, "-p takes 50 to 5000 ms");
        } else if (strcmp(a, "-g") == 0) {
            if (!parse_geom(argv[++i], &o->rows, &o->cols))
                return usage(err, "-g takes ROWSxCOLS, at least 20x80, at most 200x400");
            geom = true;
        } else if (strcmp(a, "-1") == 0) {
            o->once = true;
        } else if (strcmp(a, "-l") == 0) {
            o->live = true;
        } else if (a[0] == '-' || o->log != NULL) {
            return usage(err, a[0] == '-' ? "unknown option" : "one log file only");
        } else {
            o->log = a;
        }
    }
    if (o->log == NULL)
        return usage(err, "no log file");
    if (o->have_fp == o->unpinned)
        return usage(err, "give the key fingerprint (-f), or -u to check without one");
    if (o->once && o->speed != 0u)
        return usage(err, "-1 and -r do not go together");
    if (geom && !o->once)
        return usage(err, "-g is for -1; the live console uses the terminal's size");
    if (o->live && !o->once)
        return usage(err, "-l is for -1 (the live console always waits for a partial record)");
    return 0;
}

/* ---- the model ---- */

static void ring_init(gbcon_ring_t *r, uint32_t cap)
{
    r->head = r->n = 0u;
    r->cap = cap;
}

static void ring_push(gbcon_ring_t *r, uint32_t sev, uint32_t boot, const char *text)
{
    const uint32_t i = (r->head + r->n) % r->cap;
    if (r->n < r->cap)
        r->n++;
    else
        r->head = (r->head + 1u) % r->cap;
    r->line[i].sev = sev;
    r->line[i].boot = boot;
    (void)snprintf(r->line[i].text, sizeof r->line[i].text, "%s", text);
}

/* The k-th line, oldest first. */
static const gbcon_line_t *ring_at(const gbcon_ring_t *r, uint32_t k)
{
    return &r->line[(r->head + k) % r->cap];
}

void gbcon_init(gbcon_t *c, const gbcon_opts_t *o)
{
    memset(c, 0, sizeof *c);
    ring_init(&c->events, GBCON_TL_MAX);
    ring_init(&c->all, GBCON_TL_MAX);
    ring_init(&c->alerts, GBCON_AL_MAX);
    c->pinned = o == NULL || !o->unpinned;
}

/* Appends to a fixed buffer, cut at its end. */
typedef struct {
    char *p;
    size_t n, cap;
} sbuf_t;

static void sb_printf(sbuf_t *b, const char *fmt, ...) __attribute__((format(printf, 2, 3)));

static void sb_printf(sbuf_t *b, const char *fmt, ...)
{
    if (b->n + 1u >= b->cap)
        return;
    va_list ap;
    va_start(ap, fmt);
    const int w = vsnprintf(b->p + b->n, b->cap - b->n, fmt, ap);
    va_end(ap);
    if (w > 0)
        b->n += (size_t)w < b->cap - b->n ? (size_t)w : b->cap - b->n - 1u;
}

/* A string field as printable ASCII; anything else as \xHH (the log is
 * evidence from a car that may be compromised: no control bytes reach the
 * terminal). */
static void sb_escaped(sbuf_t *b, const char *s, size_t cap)
{
    for (size_t i = 0; i < cap && s[i] != '\0'; i++) {
        const unsigned char ch = (unsigned char)s[i];
        if (ch >= 0x20u && ch < 0x7fu && ch != '\\')
            sb_printf(b, "%c", ch);
        else
            sb_printf(b, "\\x%02x", ch);
    }
}

static const char *const SRC_NAME[] = {"?", "sentryd", "keyd", "vaultd", "gbmaint", "auditd"};

static const char *src_name(uint32_t s)
{
    return s < sizeof SRC_NAME / sizeof SRC_NAME[0] ? SRC_NAME[s] : "?";
}

/* The process a record is about: name[type] pid N, then ": ". */
static void who(sbuf_t *b, const gb_event_t *e, bool pid)
{
    if (e->proc_name[0] == '\0' && e->sec_type[0] == '\0' && e->pid == 0)
        return;
    sb_escaped(b, e->proc_name, sizeof e->proc_name);
    if (e->sec_type[0] != '\0') {
        sb_printf(b, "[");
        sb_escaped(b, e->sec_type, sizeof e->sec_type);
        sb_printf(b, "]");
    }
    if (pid && e->pid != 0)
        sb_printf(b, " pid %d", (int)e->pid);
    sb_printf(b, ": ");
}

/* The same, short, for the alerts pane: seq, severity, type, who, what. */
static void alert_line(const gb_event_t *e, char *out, size_t cap)
{
    sbuf_t b = {out, 0, cap};
    out[0] = '\0';
    sb_printf(&b, "%llu %s %s", (unsigned long long)e->seq, gbv_sev_name(e->sev),
              gbv_event_name(e->type));
    if (e->rule_id != 0u)
        sb_printf(&b, " R%02u", (unsigned)e->rule_id);
    sb_printf(&b, " ");
    who(&b, e, false);
    sb_escaped(&b, e->detail, sizeof e->detail);
}

/* One record as a line: seq, time, severity, type, source, who, what. */
static void event_line(const gb_event_t *e, char *out, size_t cap)
{
    sbuf_t b = {out, 0, cap};
    out[0] = '\0';
    /* time_ns is each service's own CLOCK_MONOTONIC: it restarts at a
     * boot, which AUDIT_START marks */
    sb_printf(&b, "%6llu %5llu.%01llus %-8s %-17s %-7s ", (unsigned long long)e->seq,
              (unsigned long long)(e->time_ns / 1000000000u),
              (unsigned long long)(e->time_ns % 1000000000u / 100000000u), gbv_sev_name(e->sev),
              gbv_event_name(e->type), src_name(e->source));
    who(&b, e, true);
    sb_escaped(&b, e->detail, sizeof e->detail);
    if (e->rule_id != 0u)
        sb_printf(&b, " (R%02u)", (unsigned)e->rule_id);
}

bool gbcon_routine(const gb_event_t *e)
{
    if (e->sev == SEV_INFO)
        return e->type == EV_SECPOL_ABILITY || e->type == EV_PROC_CREATE ||
               e->type == EV_PROC_DEATH || e->type == EV_PATH_ATTACH || e->type == EV_CANARY_TICK;
    return e->sev == SEV_LOW && e->type == EV_REPORT_DROPPED;
}

static bool is_alert(const gb_event_t *e)
{
    if (e->sev == SEV_CRITICAL)
        return true;
    return e->sev >= SEV_HIGH && (e->rule_id != 0u || e->type == EV_RESPONSE);
}

static bool starts(const gb_event_t *e, const char *prefix)
{
    return strncmp(e->detail, prefix, strlen(prefix)) == 0;
}

static uint32_t driver_of(const gb_event_t *e)
{
    const uint32_t d = e->aux[GBSVC_AUX_DRIVER];
    return d <= GB_MAX_DRIVERS ? d : 0u;
}

static void set_reason(gbcon_t *c, const gb_event_t *e)
{
    sbuf_t b = {c->lock_reason, 0, sizeof c->lock_reason};
    c->lock_reason[0] = '\0';
    sb_printf(&b, "seq %llu %s: ", (unsigned long long)e->seq, src_name(e->source));
    sb_escaped(&b, e->detail, sizeof e->detail);
}

/* Counted for this boot and for the whole log. */
#define BUMP(c, f) ((c)->now.f++, (c)->log.f++)

/* What a record says about the vaults. True if it was about them. */
static bool vault_state(gbcon_t *c, const gb_event_t *e)
{
    const uint32_t d = driver_of(e);
    switch (e->type) {
    case EV_ENROL:
        if (d != 0u && (strcmp(e->detail, "owner") == 0 || strcmp(e->detail, "driver") == 0)) {
            c->enrolled[d] = true;
            if (strcmp(e->detail, "owner") == 0)
                c->owner = d;
        } else if (d != 0u && starts(e, "vault with no wrapper destroyed")) {
            c->enrolled[d] = false;
        } else if (starts(e, "owner record of an undone enrolment")) {
            c->owner = 0u;
        }
        return true;
    case EV_DRIVER_REMOVED:
        if (d != 0u) {
            c->enrolled[d] = false;
            if (c->active == d)
                c->active = 0u;
        }
        return true;
    case EV_LOGIN_OK:
    case EV_DRIVER_SWITCH:
        if (d != 0u && e->sev == SEV_INFO)
            c->active = d;
        return true;
    case EV_LOGIN_FAIL:
        BUMP(c, fails);
        return true;
    case EV_IGNITION_OFF:
        c->active = 0u;
        return true;
    case EV_LOCKDOWN:
        if (e->source == GB_SRC_KEYD) {
            c->active = 0u; /* "session ended: vault no longer open" */
        } else if (starts(e, "cleared")) {
            c->lockdown = false;
            c->lock_reason[0] = '\0';
        } else {
            c->lockdown = true;
            c->active = 0u;
            set_reason(c, e);
        }
        return true;
    case EV_SELF_LOCK:
        c->active = 0u;
        if (e->sev >= SEV_HIGH) {
            c->lockdown = true;
            set_reason(c, e);
        } else {
            /* vaultd started: every vault locked and a fresh login needed,
             * which is what a lockdown asks too; shown as plain locked */
            c->lockdown = false;
            c->lock_reason[0] = '\0';
        }
        return true;
    case EV_HANDOVER:
        c->erase_pending = true;
        return true;
    case EV_ERASE_CERT:
        c->erase_certs++;
        return true;
    case EV_ERASE_DONE: {
        /* Proof of erase only from auditd's own gbmaint record; a client
         * cannot forge "erase done" (the ACL also bars it: gbrm_acl.c). */
        if (e->source != GB_SRC_GBMAINT)
            return false;
        const char *p = strstr(e->detail, "epoch ");
        if (p != NULL)
            c->epoch = (uint32_t)strtoul(p + 6, NULL, 10);
        c->erase_pending = false;
        c->owner = c->active = 0u;
        memset(c->enrolled, 0, sizeof c->enrolled);
        return true;
    }
    case EV_WRAPPER_REPLACED:
    case EV_VAULT_ACCESS_DENIED:
        return true;
    default:
        return false;
    }
}

/* What a record says about the monitor. */
static void monitor_state(gbcon_t *c, const gb_event_t *e)
{
    if (e->dropped_total > c->now.dropped) {
        c->now.dropped = e->dropped_total; /* sentryd's count since it started */
        c->log.dropped = c->dropped_before + c->now.dropped;
    }
    switch (e->type) {
    case EV_AUDIT_START:
        c->mon = GBCON_MON_HEALTHY; /* until sentryd says otherwise */
        break;
    case EV_MONITOR_SUSPECT:
        c->mon = GBCON_MON_SUSPECT;
        break;
    case EV_MONITOR_RECOVERED:
        c->mon = GBCON_MON_HEALTHY;
        break;
    case EV_CANARY_MISS:
        BUMP(c, misses);
        if (e->sev >= SEV_HIGH)
            c->mon = GBCON_MON_BLIND;
        break;
    case EV_TRACE_BUSY:
        c->mon = GBCON_MON_BLIND;
        break;
    case EV_DROP_GAP:
        BUMP(c, gaps);
        c->mon = GBCON_MON_GAP;
        break;
    case EV_RESTART_LIMIT:
        BUMP(c, restarts);
        break;
    case EV_RESPONSE:
        if (e->source == GB_SRC_SENTRYD && e->aux[SENTRY_AUX_LEVEL] == SENTRY_L3_CONTAIN &&
            e->sev >= SEV_HIGH && starts(e, "L3 kill done"))
            BUMP(c, l3); /* not "not needed" or "not taken": only kills made */
        else if (e->source == GB_SRC_SENTRYD && starts(e, "L4 lockdown sent")) {
            BUMP(c, l4);
            c->lockdown = true; /* vaultd's own LOCKDOWN record follows, if it is up */
            c->active = 0u;
            set_reason(c, e);
        }
        break;
    default:
        break;
    }
}

/* auditd started: a boot (or auditd's restart). Counts start again; the
 * timeline gets a separator, and what came before is shown dimmed. */
static void new_boot(gbcon_t *c, const gb_event_t *e)
{
    c->boot = e->boot;
    c->dropped_before += c->now.dropped;
    memset(&c->now, 0, sizeof c->now);
    char sep[GBCON_LINE];
    (void)snprintf(sep, sizeof sep, " boot %u ", (unsigned)e->boot);
    ring_push(&c->events, GBCON_SEP, c->boot, sep);
    ring_push(&c->all, GBCON_SEP, c->boot, sep);
}

void gbcon_feed(gbcon_t *c, const gb_event_t *e)
{
    if (c->records == 0u)
        c->first_seq = e->seq;
    c->records++;
    c->last_seq = e->seq;
    if (e->type == EV_AUDIT_START)
        new_boot(c, e);

    char line[GBCON_LINE];
    event_line(e, line, sizeof line);
    ring_push(&c->all, e->sev, c->boot, line);
    if (gbcon_routine(e))
        c->routine++;
    else
        ring_push(&c->events, e->sev, c->boot, line);
    char al[GBCON_LINE];
    alert_line(e, al, sizeof al); /* the short form */
    if (is_alert(e)) {
        ring_push(&c->alerts, e->sev, c->boot, al);
        BUMP(c, alerts);
    }
    if (vault_state(c, e))
        (void)snprintf(c->last_vault, sizeof c->last_vault, "%s", al);
    monitor_state(c, e);
}

static const char *problem_text(enum gbv_problem p)
{
    switch (p) {
    case GBV_SHRANK:
        return "the log file got shorter than what was verified";
    case GBV_REPLACED:
        return "the log file was replaced by another file";
    case GBV_BAD_ANCHOR:
        return "the anchor is not one this log's key signed";
    case GBV_STATE_OTHER:
        return "the state file belongs to another key";
    default:
        return "unknown problem";
    }
}

void gbcon_verdict(gbcon_t *c, const gbv_t *g)
{
    if (g->v.have_key && c->key_hex[0] == '\0') {
        uint8_t fp[GBC_SHA256_LEN];
        if (gbc_sha256(g->v.pub, sizeof g->v.pub, fp) == GB_OK)
            for (size_t i = 0; i < sizeof fp; i++)
                (void)snprintf(c->key_hex + 2u * i, 3u, "%02x", fp[i]);
    }
    if (c->fault)
        return; /* the first fault stays */
    if (g->problem != GBV_NONE) {
        c->fault = true;
        (void)snprintf(c->fault_text, sizeof c->fault_text, "after record %llu: %s",
                       (unsigned long long)g->v.records, problem_text(g->problem));
    } else if (g->v.fault != GBA_OK) {
        c->fault = true;
        if (g->v.fault == GBA_BAD_HEADER || g->v.fault == GBA_EMPTY)
            (void)snprintf(c->fault_text, sizeof c->fault_text, "%s", gba_fault_name(g->v.fault));
        else
            (void)snprintf(c->fault_text, sizeof c->fault_text, "record %llu: %s",
                           (unsigned long long)g->v.fault_index + 1u, gba_fault_name(g->v.fault));
    }
}

int gbcon_finish(gbcon_t *c, const gbv_t *g, bool read_failed, const char *log, FILE *out,
                 FILE *err)
{
    if (read_failed) {
        (void)fprintf(err, "gbconsole: read error on %s\n", log);
        return GBV_USAGE;
    }
    gbcon_verdict(c, g);
    if (c->fault) {
        (void)fprintf(out, "gbconsole: FAULT %s\n", c->fault_text);
        return GBV_FAULT;
    }
    (void)fprintf(out, "gbconsole: OK %llu records verified\n", (unsigned long long)g->v.records);
    return GBV_OK;
}

static void once_feed(void *ctx, const gb_event_t *e)
{
    gbcon_feed(ctx, e);
}

gb_status_t gbcon_once(gbcon_t *c, gbv_t *g, int fd, bool live)
{
    const gb_status_t st = gbv_step(g, fd, live, once_feed, c);
    if (st != GB_OK)
        return st;
    gbv_end(g);
    gbcon_verdict(c, g);
    return GB_OK;
}

static bool mon_name(const char *s, enum gbcon_mon *m)
{
    static const struct {
        const char *name;
        enum gbcon_mon m;
    } T[] = {{"healthy", GBCON_MON_HEALTHY},
             {"suspect", GBCON_MON_SUSPECT},
             {"blind", GBCON_MON_BLIND},
             {"gap", GBCON_MON_GAP}};
    for (size_t i = 0; i < sizeof T / sizeof T[0]; i++)
        if (strcmp(s, T[i].name) == 0) {
            *m = T[i].m;
            return true;
        }
    return false;
}

static bool get_u64(const char *s, uint64_t *v)
{
    if (*s < '0' || *s > '9')
        return false;
    char *end = NULL;
    const unsigned long long x = strtoull(s, &end, 10);
    if (*end != '\0')
        return false;
    *v = (uint64_t)x;
    return true;
}

bool gbcon_status(gbcon_t *c, const char *line, time_t now)
{
    char buf[256];
    (void)snprintf(buf, sizeof buf, "%s", line);
    buf[strcspn(buf, "\r\n")] = '\0';
    enum gbcon_mon m = GBCON_MON_UNKNOWN;
    uint64_t drops = 0, canary = 0, alerts = 0, lock = 0;
    unsigned seen = 0;
    bool ok = false, head = false;
    char *save = NULL;
    for (char *t = strtok_r(buf, " ", &save); t != NULL; t = strtok_r(NULL, " ", &save)) {
        if (!head) {
            head = strcmp(t, "SENTRY_STATUS") == 0;
            if (!head)
                break;
            continue;
        }
        const size_t eq = strcspn(t, "=");
        if (t[eq] == '\0')
            continue;
        t[eq] = '\0';
        const char *v = t + eq + 1;
        if (strcmp(t, "result") == 0)
            ok = strcmp(v, "ok") == 0;
        else if (strcmp(t, "state") == 0 && mon_name(v, &m))
            seen |= 1u;
        else if (strcmp(t, "drops") == 0 && get_u64(v, &drops))
            seen |= 2u;
        else if (strcmp(t, "canary_seq") == 0 && get_u64(v, &canary))
            seen |= 4u;
        else if (strcmp(t, "alerts_open") == 0 && get_u64(v, &alerts) && alerts <= UINT32_MAX)
            seen |= 8u;
        else if (strcmp(t, "lockdown") == 0 && get_u64(v, &lock) && lock <= 1u)
            seen |= 16u;
    }
    if (!head || !ok || seen != 31u) {
        sbuf_t b = {c->status_err, 0, sizeof c->status_err};
        c->status_err[0] = '\0';
        sb_printf(&b, "not a status: \"");
        sb_escaped(&b, line, 48u);
        sb_printf(&b, "\"");
        return false;
    }
    c->have_status = true;
    c->status_err[0] = '\0';
    c->st_mon = m;
    c->st_drops = drops;
    c->st_canary = canary;
    c->st_alerts = (uint32_t)alerts;
    c->st_lockdown = (uint32_t)lock;
    c->status_at = now;
    return true;
}

/* ---- the screen ---- */

enum attr {
    A_NONE = 0,
    A_DIM,
    A_CYAN,
    A_YELLOW,
    A_RED,
    A_CRIT,   /* white on red, bold */
    A_OK_BAR, /* black on green */
    A_BAD_BAR,
    A_WARN_BAR, /* black on yellow */
    A_BOLD,
    A_GREEN,
};

static const char *const SGR[] = {
    "\x1b[0m",       "\x1b[0;2m",       "\x1b[0;36m",    "\x1b[0;33m",
    "\x1b[0;31m",    "\x1b[0;1;37;41m", "\x1b[0;30;42m", "\x1b[0;1;37;41m",
    "\x1b[0;30;43m", "\x1b[0;1m",       "\x1b[0;32m",
};

/* Border cells hold these codes (record text, escaped, never has bytes
 * below 0x20); emit draws them as UTF-8 line drawing or as ASCII. */
enum glyph { G_H = 1, G_V, G_TL, G_TR, G_BL, G_BR };
#define G_LAST G_BR

/* U+2500, U+2502, U+250C, U+2510, U+2514, U+2518 */
static const char *const GLYPH_UTF8[] = {"",
                                         "\xe2\x94\x80",
                                         "\xe2\x94\x82",
                                         "\xe2\x94\x8c",
                                         "\xe2\x94\x90",
                                         "\xe2\x94\x94",
                                         "\xe2\x94\x98"};
static const char GLYPH_ASCII[] = {' ', '-', '|', '+', '+', '+', '+'};

typedef struct {
    unsigned rows, cols;
    char *ch;
    uint8_t *at;
} grid_t;

static void put(grid_t *g, unsigned r, unsigned c, const char *s, unsigned width, enum attr a)
{
    if (r >= g->rows)
        return;
    for (unsigned i = 0; i < width && c + i < g->cols && s[i] != '\0'; i++) {
        g->ch[r * g->cols + c + i] = s[i];
        g->at[r * g->cols + c + i] = (uint8_t)a;
    }
}

static void fill(grid_t *g, unsigned r, unsigned c, unsigned width, char ch, enum attr a)
{
    for (unsigned i = 0; i < width && c + i < g->cols && r < g->rows; i++) {
        g->ch[r * g->cols + c + i] = ch;
        g->at[r * g->cols + c + i] = (uint8_t)a;
    }
}

static void putf(grid_t *g, unsigned r, unsigned c, unsigned width, enum attr a, const char *fmt,
                 ...) __attribute__((format(printf, 6, 7)));

static void putf(grid_t *g, unsigned r, unsigned c, unsigned width, enum attr a, const char *fmt,
                 ...)
{
    char buf[GBCON_MAX_COLS + 1u];
    va_list ap;
    va_start(ap, fmt);
    (void)vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    put(g, r, c, buf, width, a);
}

/* A box with a title; its inside is rows r+1..r+h-2, columns c+2..c+w-3. */
static void box(grid_t *g, unsigned r, unsigned c, unsigned h, unsigned w, const char *title)
{
    fill(g, r, c, w, G_H, A_DIM);
    fill(g, r + h - 1u, c, w, G_H, A_DIM);
    for (unsigned i = r + 1u; i < r + h - 1u; i++) {
        fill(g, i, c, 1u, G_V, A_DIM);
        fill(g, i, c + w - 1u, 1u, G_V, A_DIM);
    }
    fill(g, r, c, 1u, G_TL, A_DIM);
    fill(g, r, c + w - 1u, 1u, G_TR, A_DIM);
    fill(g, r + h - 1u, c, 1u, G_BL, A_DIM);
    fill(g, r + h - 1u, c + w - 1u, 1u, G_BR, A_DIM);
    putf(g, r, c + 2u, w - 4u, A_BOLD, " %s ", title);
}

static enum attr sev_attr(uint32_t sev)
{
    switch (sev) {
    case SEV_INFO:
        return A_DIM;
    case SEV_LOW:
        return A_CYAN;
    case SEV_MEDIUM:
        return A_YELLOW;
    case SEV_HIGH:
        return A_RED;
    default:
        return A_CRIT;
    }
}

/* The newest lines of a ring that fit in h rows. Lines from before this
 * boot are dimmed: history, not what is happening now. */
static void lines(const gbcon_t *cn, grid_t *g, const gbcon_ring_t *rg, unsigned r, unsigned c,
                  unsigned h, unsigned w, const char *none)
{
    if (rg->n == 0u) {
        put(g, r, c, none, w, A_DIM);
        return;
    }
    const uint32_t shown = rg->n < h ? rg->n : h;
    for (uint32_t k = 0; k < shown; k++) {
        const gbcon_line_t *l = ring_at(rg, rg->n - shown + k);
        const bool old = l->boot != cn->boot;
        if (l->sev == GBCON_SEP) {
            fill(g, r + k, c, w, G_H, old ? A_DIM : A_BOLD);
            put(g, r + k, c + 4u, l->text, w > 4u ? w - 4u : 0u, old ? A_DIM : A_BOLD);
        } else {
            put(g, r + k, c, l->text, w, old ? A_DIM : sev_attr(l->sev));
        }
    }
}

static const char *mon_text(enum gbcon_mon m)
{
    static const char *const T[] = {"UNKNOWN", "HEALTHY", "SUSPECT", "BLIND", "EVENT GAP"};
    return T[m];
}

static enum attr mon_attr(enum gbcon_mon m)
{
    return m == GBCON_MON_HEALTHY   ? A_GREEN
           : m == GBCON_MON_SUSPECT ? A_YELLOW
           : m == GBCON_MON_UNKNOWN ? A_DIM
                                    : A_CRIT;
}

static void header(const gbcon_t *c, grid_t *g, bool all)
{
    char key[24];
    if (c->key_hex[0] != '\0')
        (void)snprintf(key, sizeof key, "%.16s", c->key_hex);
    else
        (void)snprintf(key, sizeof key, "(no GENESIS yet)");
    if (c->fault) {
        fill(g, 0, 0, g->cols, ' ', A_BAD_BAR);
        putf(g, 0, 0, g->cols, A_BAD_BAR,
             " GLOVEBOX  LOG FAILED VERIFICATION at %s -- nothing after it is shown",
             c->fault_text);
    } else {
        const enum attr a = c->pinned ? A_OK_BAR : A_WARN_BAR;
        fill(g, 0, 0, g->cols, ' ', a);
        if (c->records == 0u)
            putf(g, 0, 0, g->cols, a, " GLOVEBOX  waiting for the log's first record");
        else
            putf(g, 0, 0, g->cols, a,
                 " GLOVEBOX  VERIFIED %llu records, seq %llu-%llu, auditd boot %u   key %s... %s",
                 (unsigned long long)c->records, (unsigned long long)c->first_seq,
                 (unsigned long long)c->last_seq, (unsigned)c->boot, key,
                 c->pinned ? "pinned" : "UNPINNED: compare with gbctl audit-key");
    }
    fill(g, g->rows - 1u, 0, g->cols, ' ', A_DIM);
    putf(g, g->rows - 1u, 0, g->cols, A_DIM, " q quit   a %s   timeline: %llu routine records %s",
         all ? "hide routine records" : "show every record", (unsigned long long)c->routine,
         all ? "shown" : "hidden");
}

static void vault_pane(const gbcon_t *c, grid_t *g, unsigned r, unsigned col, unsigned h,
                       unsigned w)
{
    box(g, r, col, h, w, "Vaults");
    const unsigned x = col + 2u, iw = w - 4u;
    unsigned y = r + 1u;
    if (c->lockdown)
        putf(g, y++, x, iw, A_CRIT, "State     LOCKDOWN");
    else if (c->active != 0u)
        putf(g, y++, x, iw, A_GREEN, "State     OPEN for driver %u", (unsigned)c->active);
    else
        putf(g, y++, x, iw, A_NONE, "State     locked, no driver logged in");
    if (c->lockdown)
        putf(g, y++, x, iw, A_RED, "Why       %s", c->lock_reason);
    char list[128];
    sbuf_t b = {list, 0, sizeof list};
    list[0] = '\0';
    unsigned n = 0;
    for (uint32_t d = 1; d <= GB_MAX_DRIVERS; d++)
        if (c->enrolled[d]) {
            sb_printf(&b, "%s%u", n == 0u ? "" : " ", (unsigned)d);
            n++;
        }
    if (c->owner != 0u)
        putf(g, y++, x, iw, A_NONE, "Owner     driver %u", (unsigned)c->owner);
    else
        putf(g, y++, x, iw, A_DIM, "Owner     none seen in this log");
    if (n == 0u)
        putf(g, y++, x, iw, A_DIM, "Enrolled  none");
    else
        putf(g, y++, x, iw, A_NONE, "Enrolled  %u driver%s (%s)", n, n == 1u ? "" : "s", list);
    putf(g, y++, x, iw, c->now.fails == 0u ? A_DIM : A_YELLOW,
         "Failed    %llu logins this boot (%llu in the log)", (unsigned long long)c->now.fails,
         (unsigned long long)c->log.fails);
    if (c->erase_pending)
        putf(g, y++, x, iw, A_YELLOW, "Erase     handover: erase pending the next boot");
    else if (c->epoch != 0u)
        putf(g, y++, x, iw, A_CYAN, "Erase     done, now epoch %u; %u certificates",
             (unsigned)c->epoch, (unsigned)c->erase_certs);
    else
        putf(g, y++, x, iw, A_DIM, "Erase     none in this log");
    if (y < r + h - 1u && c->last_vault[0] != '\0')
        putf(g, y, x, iw, A_DIM, "Last      %s", c->last_vault);
}

/* One counter row: its name and this boot's count in `hot`, the log's in grey. */
static void counter(grid_t *g, unsigned y, unsigned x, unsigned w, const char *name,
                    const char *now, const char *log, enum attr hot)
{
    putf(g, y, x, w, hot, "%-16s%11s", name, now);
    if (w > 27u)
        putf(g, y, x + 27u, w - 27u, A_DIM, "%11s", log);
}

static void monitor_pane(const gbcon_t *c, grid_t *g, unsigned r, unsigned col, unsigned h,
                         unsigned w, time_t now)
{
    box(g, r, col, h, w, "Monitor (sentryd)");
    const unsigned x = col + 2u, iw = w - 4u;
    unsigned y = r + 1u;
    const long age = c->have_status ? (long)(now - c->status_at) : 0L;
    if (c->status_err[0] != '\0') {
        putf(g, y++, x, iw, A_YELLOW, "Live      %s", c->status_err);
    } else if (!c->have_status) {
        putf(g, y++, x, iw, A_DIM, "Live      no sentry-status yet (feed.sh writes it)");
    } else if (age > GBCON_STALE_S) {
        putf(g, y++, x, iw, A_YELLOW, "Live      STALE: last status %lds ago (was %s)", age,
             mon_text(c->st_mon));
    } else {
        putf(g, y++, x, iw, mon_attr(c->st_mon), "Live      %s, %ld s ago", mon_text(c->st_mon),
             age);
        putf(g, y++, x, iw, c->st_lockdown != 0u ? A_CRIT : A_DIM,
             "          lockdown %s  alerts %u  canary %llu.%01llus  drops %llu",
             c->st_lockdown != 0u ? "ON" : "off", (unsigned)c->st_alerts,
             (unsigned long long)(c->st_canary / 1000000000u),
             (unsigned long long)(c->st_canary % 1000000000u / 100000000u),
             (unsigned long long)c->st_drops);
    }
    putf(g, y++, x, iw, mon_attr(c->mon), "From log  %s", mon_text(c->mon));
    /* this boot in colour, the whole log beside it in grey */
    putf(g, y++, x, iw, A_DIM, "%-16s%11s%11s", "", "this boot", "whole log");
    char a[24], b[24];
    (void)snprintf(a, sizeof a, "%llu/%llu", (unsigned long long)c->now.dropped,
                   (unsigned long long)c->now.gaps);
    (void)snprintf(b, sizeof b, "%llu/%llu", (unsigned long long)c->log.dropped,
                   (unsigned long long)c->log.gaps);
    counter(g, y++, x, iw, "Lost/gaps", a, b,
            c->now.gaps != 0u      ? A_RED
            : c->now.dropped != 0u ? A_YELLOW
                                   : A_DIM);
    const struct {
        const char *name;
        uint64_t now, log;
        enum attr hot;
    } rows[] = {{"Canary misses", c->now.misses, c->log.misses, A_RED},
                {"L3 kills", c->now.l3, c->log.l3, A_RED},
                {"L4 lockdowns", c->now.l4, c->log.l4, A_RED},
                {"Restart limits", c->now.restarts, c->log.restarts, A_YELLOW}};
    for (size_t i = 0; i < sizeof rows / sizeof rows[0] && y < r + h - 1u; i++) {
        (void)snprintf(a, sizeof a, "%llu", (unsigned long long)rows[i].now);
        (void)snprintf(b, sizeof b, "%llu", (unsigned long long)rows[i].log);
        counter(g, y++, x, iw, rows[i].name, a, b, rows[i].now != 0u ? rows[i].hot : A_DIM);
    }
}

static void emit_cell(FILE *out, char ch, bool utf8)
{
    const unsigned char u = (unsigned char)ch;
    if (u == 0u || u > G_LAST)
        (void)fputc(ch, out);
    else if (utf8)
        (void)fputs(GLYPH_UTF8[u], out);
    else
        (void)fputc(GLYPH_ASCII[u], out);
}

static void emit(const grid_t *g, FILE *out, unsigned style)
{
    const bool utf8 = (style & GBCON_UTF8) != 0u;
    if ((style & GBCON_COLOR) == 0u) {
        for (unsigned r = 0; r < g->rows; r++) {
            unsigned end = g->cols;
            while (end > 0u && g->ch[r * g->cols + end - 1u] == ' ')
                end--;
            for (unsigned k = 0; k < end; k++)
                emit_cell(out, g->ch[r * g->cols + k], utf8);
            (void)fputc('\n', out);
        }
        return;
    }
    for (unsigned r = 0; r < g->rows; r++) {
        (void)fprintf(out, "\x1b[%u;1H", r + 1u);
        int cur = -1;
        for (unsigned k = 0; k < g->cols; k++) {
            const uint8_t a = g->at[r * g->cols + k];
            if (a != cur) {
                (void)fputs(SGR[a], out);
                cur = a;
            }
            emit_cell(out, g->ch[r * g->cols + k], utf8);
        }
    }
    (void)fputs(SGR[A_NONE], out);
}

void gbcon_render(const gbcon_t *c, FILE *out, unsigned rows, unsigned cols, bool all, time_t now,
                  unsigned style)
{
    if (rows < GBCON_MIN_ROWS || cols < GBCON_MIN_COLS) {
        if ((style & GBCON_COLOR) != 0u)
            (void)fputs("\x1b[H\x1b[2J", out);
        (void)fprintf(out, "gbconsole: the terminal is %ux%u; it needs at least %ux%u\n", cols,
                      rows, GBCON_MIN_COLS, GBCON_MIN_ROWS);
        return;
    }
    if (rows > GBCON_MAX_ROWS)
        rows = GBCON_MAX_ROWS;
    if (cols > GBCON_MAX_COLS)
        cols = GBCON_MAX_COLS;
    grid_t g = {rows, cols, malloc((size_t)rows * cols), malloc((size_t)rows * cols)};
    if (g.ch == NULL || g.at == NULL) {
        free(g.ch);
        free(g.at);
        return;
    }
    memset(g.ch, ' ', (size_t)rows * cols);
    memset(g.at, A_NONE, (size_t)rows * cols);

    header(c, &g, all);
    const unsigned top = 1u, top_h = 11u;
    const unsigned left_w = cols / 2u;
    vault_pane(c, &g, top, 0u, top_h, left_w);
    monitor_pane(c, &g, top, left_w, top_h, cols - left_w, now);

    const unsigned bot = top + top_h, bot_h = rows - 1u - bot;
    const unsigned tl_w = cols * 3u / 5u;
    char title[64];
    (void)snprintf(title, sizeof title, "Timeline (%s)", all ? "every record" : "worth reading");
    box(&g, bot, 0u, bot_h, tl_w, title);
    lines(c, &g, all ? &c->all : &c->events, bot + 1u, 2u, bot_h - 2u, tl_w - 4u, "no records yet");
    (void)snprintf(title, sizeof title, "Alerts (%llu this boot, %llu in the log)",
                   (unsigned long long)c->now.alerts, (unsigned long long)c->log.alerts);
    box(&g, bot, tl_w, bot_h, cols - tl_w, title);
    lines(c, &g, &c->alerts, bot + 1u, tl_w + 2u, bot_h - 2u, cols - tl_w - 4u, "no alerts");

    if (c->fault) {
        /* the fault again, where the eye is: across the timeline */
        char msg[GBCON_REASON + 32u];
        (void)snprintf(msg, sizeof msg, " TAMPERED OR BROKEN: %s ", c->fault_text);
        const size_t len = strlen(msg);
        const unsigned w = len < tl_w - 4u ? (unsigned)len : tl_w - 4u;
        put(&g, bot + bot_h - 2u, 2u, msg, w, A_CRIT);
    }
    emit(&g, out, style);
    free(g.ch);
    free(g.at);
}
