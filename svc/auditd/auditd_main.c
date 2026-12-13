/*
 * auditd_main.c - auditd's QNX side (M6; tab 4): the resource manager for
 * /dev/audit, the fsync tick and the slog2 mirror. Built only with qcc
 * (svc/auditd/auditd.mk). The logic is in auditd_core.c and the log format
 * in libgbaudit, host-tested (UT-M6-01..03); the shared serve path is
 * libgbsvc (UT-M3-03).
 *
 *   auditd -l <log file> -k <key file> -a <anchor file> -s <state dir> [-e <gbmaint note>]
 *
 * The directory of the log, key and anchor files must be auditd's own with
 * no group or other access (auditd_init checks).
 *
 * Threads:
 *   S1  audit_ch_t  /dev/audit (sentryd, keyd, vaultd, the UI, tests)
 *   T1  tick        auditd_tick() every period P: fsync and anchor, drop
 *                   counts, the refusal count
 * Every call into the core holds g_core_lock. auditd calls no other
 * server, so nothing here can wait in a circle.
 *
 * Refusals (tab 3 step 3 or later): auditd is the log, and the log holds
 * only what its clients send plus its own GENESIS, AUDIT_START and
 * certificate records (gbverify refuses any other record from auditd), so
 * a devctl auditd refuses is not a record. It goes to slog2 instead, at
 * most AUDITD_SELF_PER_SEC lines a second; the rest are counted and the
 * count goes to slog2 by the tick (stderr when slog2 could not be set up). Only Glovebox's own
 * types may connect to audit_ch_t at all (tab 5).
 *
 * QNX facts used (8.0 library reference): slog2_register() with one
 * buffer set; slog2f(). libslog2.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "gbsvc_qnx.h"

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <sys/slog2.h>

#include "auditd.h"

static auditd_t g_core; /* g_core_lock */
static pthread_mutex_t g_core_lock = PTHREAD_MUTEX_INITIALIZER;
static gbsvc_stats_t g_stats; /* g_core_lock */

static slog2_buffer_t g_slog;
static bool g_slog_ok;
static bool
    g_started_ok; /* init verified the log: a later break is runtime, exit so SLM restarts */

/* refusals shown this second, and those not shown: g_core_lock */
static uint64_t g_ref_window_ns;
static uint32_t g_ref_shown;
static uint64_t g_ref_hidden;

/* ---- slog2 ---- */

static void slog_start(void)
{
    static slog2_buffer_set_config_t cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.num_buffers = 1;
    cfg.buffer_set_name = "auditd";
    cfg.verbosity_level = SLOG2_INFO;
    cfg.buffer_config[0].buffer_name = "audit";
    cfg.buffer_config[0].num_pages = 8;
    g_slog_ok = slog2_register(&cfg, &g_slog, 0) == 0;
    if (!g_slog_ok) /* the mirror is a convenience: the log is the record */
        (void)fprintf(stderr, "auditd: slog2_register: %s\n", strerror(errno));
}

/* One line per record written, after it is in the log (auditd_core). */
static void mirror(void *ctx, const gb_event_t *e)
{
    (void)ctx;
    if (!g_slog_ok)
        return;
    const uint8_t sev = e->sev >= SEV_HIGH ? SLOG2_WARNING : SLOG2_INFO;
    (void)slog2f(g_slog, 0, sev, "seq %" PRIu64 " type %u sev %u src %u pid %d %.*s %.*s: %.*s",
                 e->seq, (unsigned)e->type, (unsigned)e->sev, (unsigned)e->source, (int)e->pid,
                 (int)sizeof e->sec_type, e->sec_type, (int)sizeof e->proc_name, e->proc_name,
                 (int)sizeof e->detail, e->detail);
}

static void refused(void *ctx, const gbsvc_call_t *c, const char *what)
{
    (void)ctx;
    const uint64_t t = gbq_now_ns();
    if (t < g_ref_window_ns || t - g_ref_window_ns >= AUDITD_SEC_NS) {
        g_ref_window_ns = t;
        g_ref_shown = 0;
    }
    if (g_ref_shown >= AUDITD_SELF_PER_SEC) {
        g_ref_hidden++;
        return;
    }
    g_ref_shown++;
    if (!g_slog_ok) {
        (void)fprintf(stderr, "auditd: refused: %s from pid %d type %s\n", what, (int)c->pid,
                      c->sec_type[0] != '\0' ? c->sec_type : "?");
        return;
    }
    (void)slog2f(g_slog, 0, SLOG2_WARNING, "refused: %s from pid %d type %s (%s)", what,
                 (int)c->pid, c->sec_type[0] != '\0' ? c->sec_type : "?",
                 c->proc_name[0] != '\0' ? c->proc_name : "?");
}

static void refusals_tick(void)
{
    if (g_ref_hidden == 0u)
        return;
    if (g_slog_ok)
        (void)slog2f(g_slog, 0, SLOG2_WARNING, "refused: %" PRIu64 " more devctls not shown",
                     g_ref_hidden);
    else
        (void)fprintf(stderr, "auditd: refused: %" PRIu64 " more devctls not shown\n",
                      g_ref_hidden);
    g_ref_hidden = 0;
}

/* ---- the resource manager ---- */

static gb_status_t handle(void *ctx, const gbsvc_call_t *c, gb_msg_t *req, gb_msg_t *rep)
{
    (void)ctx;
    /* the AUDIT_SELF rate limit is per client: the pid on QNX */
    return auditd_handle(&g_core, c->sub, (uint32_t)c->pid, req, rep);
}

static iofunc_attr_t g_attr;
static gbq_route_t g_route;

static int io_devctl(resmgr_context_t *ctp, io_devctl_t *msg, iofunc_ocb_t *ocb)
{
    if (ocb->attr != &g_attr)
        return ENOTTY;
    return gbq_devctl(ctp, msg, ocb, &g_route);
}

static uint64_t now_ns(void *ctx)
{
    (void)ctx;
    return gbq_now_ns();
}

static void *tick_thread(void *arg)
{
    (void)arg;
    const struct timespec period = {.tv_sec = (time_t)(GB_PERIOD_NS / 1000000000u),
                                    .tv_nsec = (long)(GB_PERIOD_NS % 1000000000u)};
    for (;;) {
        (void)nanosleep(&period, NULL);
        gbq_lock(&g_core_lock);
        auditd_tick(&g_core);
        refusals_tick();
        const bool broke = g_core.broken;
        gbq_unlock(&g_core_lock);
        /* A break AFTER a good start is a runtime I/O failure (an fsync that
         * failed), not a bad log. Exit so SLM restarts auditd; its resume
         * path re-verifies and truncates a torn tail. A start that failed
         * leaves g_started_ok false and keeps serving, to report via
         * KEY_INFO. */
        if (broke && g_started_ok) {
            if (g_slog_ok)
                (void)slog2f(g_slog, 0, SLOG2_CRITICAL,
                             "log broken at runtime, exiting for restart");
            (void)fputs("auditd: log broken at runtime, exiting for restart\n", stderr);
            _exit(1);
        }
    }
    return NULL;
}

/* ---- start ---- */

typedef struct {
    const char *log, *key, *anchor, *state, *erase_note;
} args_t;

static bool parse_args(int argc, char **argv, args_t *a)
{
    memset(a, 0, sizeof *a);
    int o;
    while ((o = getopt(argc, argv, "l:k:a:s:e:")) != -1) {
        switch (o) {
        case 'l':
            a->log = optarg;
            break;
        case 'k':
            a->key = optarg;
            break;
        case 'a':
            a->anchor = optarg;
            break;
        case 's':
            a->state = optarg;
            break;
        case 'e':
            a->erase_note = optarg;
            break;
        default:
            return false;
        }
    }
    return optind == argc && a->log != NULL && a->key != NULL && a->anchor != NULL &&
           a->state != NULL;
}

int main(int argc, char **argv)
{
    gbq_init("auditd");
    args_t args;
    if (!parse_args(argc, argv, &args)) {
        (void)fputs("usage: auditd -l <log file> -k <key file> -a <anchor file> -s <state dir> "
                    "[-e <gbmaint note>]\n",
                    stderr);
        return 2;
    }
    uint32_t boot = 0;
    gb_status_t st = gbsvc_count_next(args.state, "boot", &boot);
    if (st != GB_OK) {
        (void)fprintf(stderr, "auditd: boot counter in %s refused (status %u)\n", args.state,
                      (unsigned)st);
        return 1;
    }
    const sigset_t sigs = gbq_block_signals();
    slog_start();

    auditd_env_t env;
    memset(&env, 0, sizeof env);
    env.log_path = args.log;
    env.key_path = args.key;
    env.anchor_path = args.anchor;
    env.now_ns = now_ns;
    env.boot = boot;
    env.mirror = (auditd_mirror_ops_t){mirror, NULL};
    env.erase_note_path = args.erase_note;
    gbq_lock(&g_core_lock);
    st = auditd_init(&g_core, &env);
    g_started_ok = st == GB_OK;
    gbq_unlock(&g_core_lock);
    /* A start that fails (a log that does not verify, a missing anchor)
     * leaves auditd refusing appends but still serving: the refusals and
     * KEY_INFO tell the UI and the tests why. */
    if (st != GB_OK) {
        (void)fprintf(stderr, "auditd: start: status %u%s\n", (unsigned)st,
                      g_core.broken ? " (appends refused)" : "");
        if (g_slog_ok)
            (void)slog2f(g_slog, 0, SLOG2_CRITICAL, "start: status %u, appends refused",
                         (unsigned)st);
    }

    static resmgr_connect_funcs_t cf;
    static resmgr_io_funcs_t iof;
    iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &cf, _RESMGR_IO_NFUNCS, &iof);
    iof.devctl = io_devctl;
    dispatch_t *dpp = dispatch_create();
    if (dpp == NULL)
        gbq_fatal("dispatch_create", errno);
    g_route.path = GB_PATH_AUDIT;
    g_route.handle = handle;
    g_route.refused = refused;
    g_route.lock = &g_core_lock;
    g_route.stats = &g_stats;
    const int e = gbq_attach(dpp, "/dev/audit", &g_attr, &cf, &iof);
    if (e != 0)
        gbq_fatal("secpol_resmgr_attach", e);
    gbq_start_thread(tick_thread, NULL, SCHED_OTHER, 0, "T1 tick");
    gbq_start_thread(gbq_serve_thread, dpp, SCHED_OTHER, 0, "S1 audit_ch_t");

    (void)gbq_wait_signal(&sigs);
    gbq_lock(&g_core_lock);
    auditd_shutdown(&g_core); /* fsync, close, key wiped */
    _exit(0);
}
