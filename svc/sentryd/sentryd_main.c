/*
 * sentryd_main.c - sentryd's QNX side (M8, M9; tab 4): libsecpolev, the
 * procmgr pulses, introspection snapshots, the resource manager for
 * /dev/sentry/{status,report,canary}, and the calls to auditd, vaultd and
 * the processes the ladder acts on. Built only with qcc
 * (svc/sentryd/sentryd.mk). Everything that needs no QNX is in
 * sentryd_glue.c and the core, and is host-tested (UT-M8-01, UT-M9-01..03).
 *
 *   sentryd -b <baseline file> -s <state dir> -f <F events/s>
 *
 * Threads (tab 4):
 *   T1 reader   SCHED_FIFO 40  secpolev_wait_event() -> input queue
 *   T2 process  SCHED_FIFO 35  procmgr create/death pulses -> input queue
 *   T3 timer    SCHED_FIFO 30  sentry_tick() at sentry_next_wake(), L2
 *                              resumes, a snapshot every 5 P
 *   T4 rules    SCHED_RR   20  input queue -> sentry_input(), drop readings
 *   S1, S2      inherited      resource manager: sentry_ch_t (status,
 *                              report) and canary_ch_t (canary), one channel
 *                              each because a channel has one type
 * T1 and T2 only queue, so a slow auditd never stops the reader draining
 * libsecpolev. Every call into the core holds g_core_lock (the core is not
 * thread-safe). The calls the core makes back (auditd, vaultd, kill) run
 * under that lock: if auditd or vaultd blocks, heartbeats stop and vaultd
 * locks itself after 3 P (tab 3), which fails safe.
 *
 * Lock order, outermost first: core, mon, inq, pid, secpol. No thread takes
 * an outer lock while it holds an inner one.
 *
 * QNX facts used, all from the QNX 8.0 docs unless marked:
 *  - libsecpolev calls, event fields and secpolev_flush() from another
 *    thread: spike S2 (s2reader.c, run on QNX 8.0).
 *  - resource manager setup and secpol_check_permission() on &ctp->info:
 *    spike S2 (s2probe.c); secpol_resmgr_attach() and resmgr_msgget():
 *    library reference.
 *  - procmgr_event_notify_add() with SIGEV_MAKE_UPDATEABLE: the pid of the
 *    new or dead process arrives in the pulse's sigev_value; the event must
 *    be registered with MsgRegisterEvent(&ev, SYSMGR_COID) first.
 *  - ConnectClientInfoExt(_NTO_CLIENTINFO_GETTYPEID): the type id follows
 *    the last supplementary group when _NTO_CI_TYPE_ID is set; the exact
 *    index (grouplist[ngroups]) is verify in spike.
 *  - DCMD_PROC_INFO's type_id: documented for QNX 7.1 (debug_process_t);
 *    verify in spike for 8.0. /proc/<pid>/exefile: 8.0 Programmer's Guide.
 *  - abilities: trace, public_channel (S2), xprocess_query (other /proc
 *    files), signal (kill other UIDs).
 *  - re-running secpolev_init() after SECPOLEV_EVENT_END: verify in spike.
 *  - secpolev_shutdown(): IMMEDIATE only from the thread in
 *    secpolev_wait_event(); from any other thread NOWAIT.
 *  - the type of a process read at its create pulse may still be its
 *    parent's if the pulse comes before its exec: verify in spike. The
 *    snapshot every 5 P puts the type it has then.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

/* <sys/iofunc.h> before anything that may bring in <sys/resmgr.h>
 * (<secpol/secpol.h> declares secpol_resmgr_attach()), so the OCB type is
 * iofunc_ocb_t (resmgr_attach() reference page; spike S2). */
#include <sys/iofunc.h>

#include <devctl.h>
#include <secpol/secpol.h>
#include <secpol/secpolev.h>
#include <sys/neutrino.h>
#include <sys/procfs.h>
#include <sys/procmgr.h>
#include <sys/syspage.h>

#include <sys/dispatch.h>
#include <sys/resmgr.h>

#include "gbrm.h"
#include "gbsvc_qnx.h"
#include "sentryd.h"
#include "sentryd_glue.h"
#include "sentryd_int.h" /* sentry_is_app, for the startup resume */

#define STACK_SIZE   (256u * 1024u) /* records put a gb_msg_t (4 KB) on the stack */
#define RULES_BATCH  64u
#define PULSE_CREATE (_PULSE_CODE_MINAVAIL + 1)
#define PULSE_DEATH  (_PULSE_CODE_MINAVAIL + 2)
#define SNAP_EVERY   5u /* introspection snapshot every 5 P (tab 4) */

/* ---- state, with the lock that guards it ---- */

static sentry_t g_core; /* g_core_lock */
static pthread_mutex_t g_core_lock = PTHREAD_MUTEX_INITIALIZER;
static sentry_stoplist_t g_stops; /* g_core_lock */
static sentry_srv_stats_t g_srv;  /* g_core_lock */
static sentry_drops_t g_drops;    /* g_core_lock: where this session's drop count starts */
static bool g_snap_bad;           /* T3 only: the last snapshot was incomplete */
static uint64_t g_evict_seen;     /* T3 only: pid table evictions already reported */

static pthread_mutex_t g_mon_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_mon_cond = PTHREAD_COND_INITIALIZER;
static unsigned g_buffers = SENTRY_SECPOLEV_BUFFERS; /* set once, before any thread */
static bool g_mon_up;                                /* g_mon_lock: libsecpolev is running */
static _Atomic uint64_t g_lib_drops;                 /* secpolev_get_dropped_count(), set by T1 */

static sentry_inq_t g_inq; /* g_inq_lock */
static pthread_mutex_t g_inq_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_inq_cond = PTHREAD_COND_INITIALIZER;
static bool g_inq_kick; /* g_inq_lock: T3 asks T4 for a drop reading */

static sentry_pidmap_t g_pids; /* g_pid_lock */
static pthread_mutex_t g_pid_lock = PTHREAD_MUTEX_INITIALIZER;

/* libsecpol's lookups and the canary's permission check: called from
 * several threads, and the docs do not say they are thread-safe, so they
 * are serialized. A leaf lock: nothing else is taken while it is held. */
static pthread_mutex_t g_secpol_lock = PTHREAD_MUTEX_INITIALIZER;

static uint64_t g_cps;    /* ClockCycles() per second */
static uint64_t g_period; /* P */
static int g_pulse_chid = -1;
static const secpol_permission_t *g_tick_perm;
static uint32_t g_self_type;

static void fatal(const char *what, int e)
{
    (void)fprintf(stderr, "sentryd: %s: %s\n", what, strerror(e));
    /* vaultd sees no heartbeat and locks itself; SLM restarts sentryd */
    _exit(1);
}

static void lock(pthread_mutex_t *m)
{
    const int e = pthread_mutex_lock(m);
    if (e != 0)
        fatal("mutex lock", e);
}

static void unlock(pthread_mutex_t *m)
{
    const int e = pthread_mutex_unlock(m);
    if (e != 0)
        fatal("mutex unlock", e);
}

static uint64_t now_ns(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        fatal("clock_gettime", errno);
    return (uint64_t)ts.tv_sec * SENTRY_SEC_NS + (uint64_t)ts.tv_nsec;
}

static void copy_fit(char dst[GB_MAX_NAME], const char *src)
{
    memset(dst, 0, GB_MAX_NAME);
    if (src == NULL)
        return;
    const size_t n = strnlen(src, GB_MAX_NAME);
    if (n < GB_MAX_NAME) /* a name that does not fit stays unknown, never cut */
        memcpy(dst, src, n);
}

/* ---- processes ---- */

static void type_name(uint32_t id, char out[GB_MAX_NAME])
{
    lock(&g_secpol_lock);
    copy_fit(out, secpol_get_type_name(NULL, id));
    unlock(&g_secpol_lock);
}

/* Type and name of a running process. false when it cannot be read (gone,
 * or no xprocess_query); then both are "". */
static bool proc_info(pid_t pid, char type[GB_MAX_NAME], char name[GB_MAX_NAME])
{
    memset(type, 0, GB_MAX_NAME);
    memset(name, 0, GB_MAX_NAME);
    char p[64];
    (void)snprintf(p, sizeof p, "/proc/%d/ctl", (int)pid);
    int fd = open(p, O_RDONLY | O_CLOEXEC);
    if (fd == -1)
        return false;
    procfs_info info;
    memset(&info, 0, sizeof info);
    const int r = devctl(fd, DCMD_PROC_INFO, &info, sizeof info, NULL);
    (void)close(fd);
    if (r != EOK)
        return false;
    type_name(info.type_id, type);

    (void)snprintf(p, sizeof p, "/proc/%d/exefile", (int)pid);
    fd = open(p, O_RDONLY | O_CLOEXEC);
    if (fd != -1) {
        char path[256];
        const ssize_t n = read(fd, path, sizeof path - 1u);
        (void)close(fd);
        if (n > 0) {
            path[n] = '\0';
            const char *base = strrchr(path, '/');
            base = base != NULL ? base + 1 : path;
            /* a name that does not fit is cut (the name is a hint; the type decides) */
            const size_t keep = strnlen(base, GB_MAX_NAME - 1u);
            memcpy(name, base, keep);
            name[keep] = '\0';
        }
    }
    return true;
}

/* The caller's security type, from the message info. "" when unknown.
 * QNX 8.0 never sets _NTO_CI_TYPE_ID in ConnectClientInfoExt(), so the type
 * is not taken from there (checked on the target, Dec 9). */
static void caller_type(const resmgr_context_t *ctp, char type[GB_MAX_NAME])
{
    memset(type, 0, GB_MAX_NAME);
    type_name(ctp->info.type_id, type);
}

/* ---- input queue ---- */

/* T1, T2 and T3. A full queue counts the input as lost (g_inq.overflow):
 * T4 adds that to the drop total, so it is a drop gap (R12), never silent. */
static void queue_input(const sentry_in_t *in)
{
    lock(&g_inq_lock);
    (void)sentry_inq_push(&g_inq, in);
    (void)pthread_cond_signal(&g_inq_cond);
    unlock(&g_inq_lock);
}

/* MONITOR_DOWN must not be lost: the core restarts libsecpolev only after
 * it. T4 always drains, so a slot comes free. */
static void queue_input_must(const sentry_in_t *in)
{
    const struct timespec ms = {.tv_sec = 0, .tv_nsec = 1000000L};
    for (;;) {
        lock(&g_inq_lock);
        const bool ok = sentry_inq_push_retry(&g_inq, in); /* not lost: retried */
        (void)pthread_cond_signal(&g_inq_cond);
        unlock(&g_inq_lock);
        if (ok)
            return;
        (void)nanosleep(&ms, NULL);
    }
}

/* ---- calls to auditd and vaultd (run under g_core_lock) ----
 * Kept connections with a bounded wait (gbq_call, svc/common): a hung
 * auditd or vaultd costs one call, never sentryd's lock for good. */

static gbq_client_t g_audit = GBQ_CLIENT("/dev/audit");
static gbq_client_t g_vault = GBQ_CLIENT("/dev/vault/admin");

static gb_status_t cb_append(void *ctx, const gb_event_t *e, uint64_t *seq)
{
    (void)ctx;
    gb_msg_t req, rep;
    (void)gbp_init(&req, GB_MT_EVENT);
    req.u.event = *e;
    req.u.event.h.version = GB_PROTO_VERSION;
    req.u.event.h.type = GB_MT_EVENT;
    const gb_status_t st = gbq_call(&g_audit, GB_SUB_AUDIT_APPEND, &req, &rep);
    if (st == GB_OK)
        *seq = rep.u.seq_rep.seq;
    return st;
}

static gb_status_t cb_lockdown(void *ctx, uint32_t reason, uint64_t event_seq)
{
    (void)ctx;
    gb_msg_t req, rep;
    (void)gbp_init(&req, GB_MT_LOCKDOWN_REQ);
    req.u.lockdown_req.reason = reason;
    req.u.lockdown_req.event_seq = event_seq;
    return gbq_call(&g_vault, GB_SUB_VAULT_LOCKDOWN, &req, &rep);
}

static gb_status_t cb_heartbeat(void *ctx, const gb_heartbeat_t *hb)
{
    (void)ctx;
    gb_msg_t req, rep;
    (void)gbp_init(&req, GB_MT_HEARTBEAT);
    req.u.heartbeat.seq = hb->seq;
    req.u.heartbeat.state = hb->state;
    req.u.heartbeat.drops_total = hb->drops_total;
    return gbq_call(&g_vault, GB_SUB_VAULT_HEARTBEAT, &req, &rep);
}

/* L2 and L3. The core asks only for app types; this checks again that the
 * pid still has that type (it may have died and been reused) and is never
 * sentryd or the process manager. */
static gb_status_t cb_act(void *ctx, uint32_t level, int32_t pid, const char *sec_type)
{
    (void)ctx;
    if (pid <= 1 || pid == (int32_t)getpid() || sec_type == NULL || sec_type[0] == '\0')
        return GB_EPERM;
    char type[GB_MAX_NAME], name[GB_MAX_NAME];
    if (!proc_info((pid_t)pid, type, name)) {
        /* Only a pid that no longer exists is "gone" (no lockdown); /proc
         * refusing sentryd (no ability over that process) is a failure,
         * so an L3 that cannot be checked still locks the vaults. */
        if (kill((pid_t)pid, 0) == -1 && errno == ESRCH)
            return GB_ENOENT;
        return GB_EPERM;
    }
    if (strcmp(type, sec_type) != 0)
        return GB_EPERM;
    if (level == SENTRY_L3_CONTAIN) {
        if (kill((pid_t)pid, SIGKILL) == 0)
            return GB_OK;
        return errno == ESRCH ? GB_ENOENT : GB_EPERM;
    }
    if (level == SENTRY_L2_THROTTLE) {
        /* listed first, so the resume is never forgotten */
        if (!sentry_stop_add(&g_stops, pid, sec_type, now_ns() + SENTRY_THROTTLE_NS))
            return GB_EFULL;
        if (kill((pid_t)pid, SIGSTOP) == 0)
            return GB_OK;
        const int e = errno;
        sentry_stop_remove(&g_stops, pid); /* not stopped: nothing to resume */
        return e == ESRCH ? GB_ENOENT : GB_EPERM;
    }
    return GB_EINVAL;
}

/* Under g_core_lock, from the core (init, and every tick while down). */
static gb_status_t cb_monitor_start(void *ctx)
{
    (void)ctx;
    lock(&g_mon_lock);
    if (g_mon_up) {
        unlock(&g_mon_lock);
        return GB_OK;
    }
    if (secpolev_init(0, g_buffers, SENTRY_SECPOLEV_FLUSH_MS) != 0) {
        const int e = errno;
        unlock(&g_mon_lock);
        return e == EBUSY ? GB_EBUSY : GB_EINVAL;
    }
    /* A new session counts its drops from here (the core starts its own
     * count again too); the counts themselves are never reset. */
    const uint64_t lib = secpolev_get_dropped_count();
    atomic_store(&g_lib_drops, lib);
    lock(&g_inq_lock);
    sentry_drops_start(&g_drops, lib, g_inq.overflow);
    unlock(&g_inq_lock);
    g_mon_up = true;
    (void)pthread_cond_broadcast(&g_mon_cond);
    unlock(&g_mon_lock);
    return GB_OK;
}

/* Under g_core_lock. Only while libsecpolev runs: T1 shuts it down under
 * g_mon_lock, so a flush never meets a shutdown. */
static void cb_monitor_flush(void *ctx)
{
    (void)ctx;
    lock(&g_mon_lock);
    if (g_mon_up)
        (void)secpolev_flush(); /* from another thread than the reader: S2 did this */
    unlock(&g_mon_lock);
}

/* ---- T1: libsecpolev reader ---- */

static void *reader_thread(void *arg)
{
    (void)arg;
    for (;;) {
        lock(&g_mon_lock);
        while (!g_mon_up)
            (void)pthread_cond_wait(&g_mon_cond, &g_mon_lock);
        unlock(&g_mon_lock);

        for (;;) {
            unsigned flags = 0;
            const secpolev_event_type_t t = secpolev_wait_event(&flags);
            if (t == SECPOLEV_EVENT_END || t == SECPOLEV_EVENT_ERROR) {
                lock(&g_mon_lock);
                if (t == SECPOLEV_EVENT_ERROR) /* this is the waiting thread */
                    (void)secpolev_shutdown(SECPOLEV_SHUTDOWN_IMMEDIATE);
                g_mon_up = false;
                unlock(&g_mon_lock);
                sentry_in_t in;
                memset(&in, 0, sizeof in);
                in.kind = SENTRY_IN_MONITOR_DOWN;
                in.time_ns = now_ns();
                (void)snprintf(in.what, sizeof in.what, "%s",
                               t == SECPOLEV_EVENT_END ? "monitoring ended" : "monitoring error");
                queue_input_must(&in);
                break;
            }
            const uint64_t recv = ClockCycles();
            const uint64_t now = now_ns();
            sentry_raw_t r;
            memset(&r, 0, sizeof r);
            r.denied = (flags & SECPOL_EVENT_FLAG_DENIED) != 0;
            r.pid = (int32_t)secpolev_get_pid();
            r.ptype = secpolev_get_process_type();
            r.pname = secpolev_get_process_name();
            if (t == SECPOLEV_EVENT_ABILITY_TEST) {
                unsigned id = 0, aflags = 0;
                uint64_t start = 0, end = 0;
                const char *name = NULL;
                r.kind = SENTRY_RAW_ABILITY;
                if (secpolev_get_ability_info(&id, &name, &aflags, &start, &end) == 0)
                    r.name = name;
            } else if (t == SECPOLEV_EVENT_PATH_ATTACH || t == SECPOLEV_EVENT_PATH_LINK) {
                const char *path = NULL;
                secpolev_path_event_status_t pst = SECPOLEV_PATH_EVENT_UNKNOWN;
                r.kind = t == SECPOLEV_EVENT_PATH_ATTACH ? SENTRY_RAW_ATTACH : SENTRY_RAW_LINK;
                if (secpolev_get_path_info(&path, &pst) == 0)
                    r.name = path;
            } else if (t == SECPOLEV_EVENT_CUSTOM_PERM) {
                const char *cls = NULL, *perm = NULL, *otype = NULL;
                r.kind = SENTRY_RAW_CUSTOM;
                if (secpolev_get_custom_perm_info(&cls, &perm, &otype) == 0) {
                    r.cls = cls;
                    r.perm = perm;
                    r.otype = otype;
                }
            } else {
                r.kind = SENTRY_RAW_OTHER;
            }
            r.time_ns = sentry_event_time(now, recv, secpolev_get_timestamp(), g_cps);
            sentry_in_t in;
            if (sentry_map_event(&r, &in))
                queue_input(&in);
            atomic_store(&g_lib_drops, secpolev_get_dropped_count());
        }
    }
    return NULL;
}

/* ---- T2: process create and death pulses ---- */

static void *process_thread(void *arg)
{
    (void)arg;
    for (;;) {
        struct _pulse pulse;
        if (MsgReceivePulse(g_pulse_chid, &pulse, sizeof pulse, NULL) == -1) {
            if (errno == EINTR)
                continue;
            fatal("MsgReceivePulse", errno);
        }
        if (pulse.code != PULSE_CREATE && pulse.code != PULSE_DEATH)
            continue;
        const int32_t pid = (int32_t)pulse.value.sival_int;
        sentry_in_t in;
        memset(&in, 0, sizeof in);
        in.time_ns = now_ns();
        in.pid = pid > 0 ? pid : 0;
        if (pulse.code == PULSE_CREATE) {
            in.kind = SENTRY_IN_PROC_CREATE;
            /* read now, while it runs; a process gone already stays "" */
            if (proc_info((pid_t)pid, in.sec_type, in.proc_name)) {
                lock(&g_pid_lock);
                sentry_pidmap_put(&g_pids, pid, in.sec_type, in.proc_name);
                unlock(&g_pid_lock);
            }
        } else {
            in.kind = SENTRY_IN_PROC_DEATH;
            sentry_pident_t e;
            lock(&g_pid_lock);
            const bool known = sentry_pidmap_take(&g_pids, pid, &e);
            unlock(&g_pid_lock);
            if (known) {
                (void)memcpy(in.sec_type, e.sec_type, sizeof in.sec_type);
                (void)memcpy(in.proc_name, e.proc_name, sizeof in.proc_name);
            }
        }
        queue_input(&in);
    }
    return NULL;
}

static int pulses_setup(void)
{
    g_pulse_chid = ChannelCreate(_NTO_CHF_PRIVATE);
    if (g_pulse_chid == -1)
        return errno;
    const int coid = ConnectAttach(0, 0, g_pulse_chid, _NTO_SIDE_CHANNEL, 0);
    if (coid == -1)
        return errno;
    /* a pulse's code and priority are short in struct sigevent */
    static const struct {
        unsigned flag;
        short code;
    } want[] = {{PROCMGR_EVENT_PROCESS_CREATE, PULSE_CREATE},
                {PROCMGR_EVENT_PROCESS_DEATH, PULSE_DEATH}};
    static struct sigevent ev[sizeof want / sizeof want[0]];
    for (size_t i = 0; i < sizeof want / sizeof want[0]; i++) {
        SIGEV_PULSE_INIT(&ev[i], coid, (short)SIGEV_PULSE_PRIO_INHERIT, want[i].code, 0);
        SIGEV_MAKE_UPDATEABLE(&ev[i]); /* the pid arrives in sigev_value */
        if (MsgRegisterEvent(&ev[i], SYSMGR_COID) != 0)
            return errno;
        if (procmgr_event_notify_add(want[i].flag, &ev[i]) == -1)
            return errno;
    }
    return 0;
}

/* After a crash or SIGKILL a predecessor sentryd may have left an app
 * process SIGSTOP'd by L2, with no one to resume it: the stop list lived
 * only in memory. At startup, SIGCONT every app-type process. SIGCONT to a
 * process that is not stopped is a no-op (POSIX), so this only undoes a
 * stuck L2; it never changes a healthy process. Needs signal:25 (SIGCONT)
 * in the policy. Run once, before the threads start. */
static void resume_orphaned_stops(void)
{
    DIR *d = opendir("/proc");
    if (d == NULL)
        return;
    const struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        char *end = NULL;
        errno = 0;
        const long pid = strtol(de->d_name, &end, 10);
        if (errno != 0 || end == de->d_name || *end != '\0' || pid <= 1 || pid > INT32_MAX)
            continue;
        if ((pid_t)pid == getpid())
            continue;
        char type[GB_MAX_NAME], name[GB_MAX_NAME];
        if (!proc_info((pid_t)pid, type, name))
            continue;
        if (sentry_is_app(&g_core, type))
            (void)kill((pid_t)pid, SIGCONT);
    }
    (void)closedir(d);
}

/* ---- T3: timer, snapshots, L2 resumes ---- */

static sentry_snap_ent_t g_snap[SENTRY_SNAP_MAX]; /* T3 only (and main before the threads) */

/* Every process under /proc. false when the list is incomplete: more than
 * SENTRY_SNAP_MAX, or none readable (no xprocess_query); a partial list
 * would make processes seem to vanish. */
static bool snapshot(uint32_t *n)
{
    *n = 0;
    lock(&g_pid_lock);
    const uint64_t mark = sentry_pidmap_mark(&g_pids); /* deaths from here on win */
    unlock(&g_pid_lock);
    DIR *d = opendir("/proc");
    if (d == NULL)
        return false;
    bool ok = true;
    const struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        char *end = NULL;
        errno = 0;
        const long pid = strtol(de->d_name, &end, 10);
        if (errno != 0 || end == de->d_name || *end != '\0' || pid <= 0 || pid > INT32_MAX)
            continue;
        if (*n == SENTRY_SNAP_MAX) {
            ok = false;
            break;
        }
        sentry_snap_ent_t *e = &g_snap[*n];
        if (!proc_info((pid_t)pid, e->sec_type, e->proc_name))
            continue; /* ended while listed */
        e->pid = (int32_t)pid;
        lock(&g_pid_lock);
        sentry_pidmap_put_since(&g_pids, mark, e->pid, e->sec_type, e->proc_name);
        unlock(&g_pid_lock);
        (*n)++;
    }
    (void)closedir(d);
    return ok && *n > 0u;
}

/* T3: a hole in what sentryd can see goes to the core as a HIGH record. */
static void degraded(const char *what)
{
    sentry_in_t in;
    memset(&in, 0, sizeof in);
    in.kind = SENTRY_IN_DEGRADED;
    in.time_ns = now_ns();
    (void)snprintf(in.what, sizeof in.what, "%s", what);
    queue_input(&in);
}

/* Under g_core_lock. */
static void resume_stopped(uint64_t now)
{
    sentry_stop_t due[SENTRY_STOPPED];
    const uint32_t n = sentry_stop_due(&g_stops, now, due, SENTRY_STOPPED);
    for (uint32_t i = 0; i < n; i++) {
        char type[GB_MAX_NAME], name[GB_MAX_NAME];
        /* the same process only: a reused pid is not ours to touch */
        if (proc_info((pid_t)due[i].pid, type, name) && strcmp(type, due[i].sec_type) == 0)
            (void)kill((pid_t)due[i].pid, SIGCONT);
    }
}

static void *timer_thread(void *arg)
{
    (void)arg;
    uint64_t next_snap = 0;
    for (;;) {
        lock(&g_core_lock);
        const uint64_t wake = sentry_next_wake(&g_core);
        unlock(&g_core_lock);
        const struct timespec ts = {.tv_sec = (time_t)(wake / SENTRY_SEC_NS),
                                    .tv_nsec = (long)(wake % SENTRY_SEC_NS)};
        int e;
        while ((e = clock_nanosleep(CLOCK_MONOTONIC, GBQ_TIMER_ABSTIME, &ts, NULL)) == EINTR) {
        }
        if (e != 0)
            fatal("clock_nanosleep", e);

        const uint64_t now = now_ns();
        lock(&g_core_lock);
        sentry_tick(&g_core, now);
        resume_stopped(now);
        unlock(&g_core_lock);

        lock(&g_inq_lock); /* a drop reading at least once a period */
        g_inq_kick = true;
        (void)pthread_cond_signal(&g_inq_cond);
        unlock(&g_inq_lock);

        if (now >= next_snap) {
            next_snap = now + SNAP_EVERY * g_period;
            uint32_t n = 0;
            if (snapshot(&n)) {
                lock(&g_core_lock);
                (void)sentry_snapshot(&g_core, g_snap, n, now_ns());
                unlock(&g_core_lock);
                g_snap_bad = false;
            } else if (!g_snap_bad) { /* once per run of failures */
                g_snap_bad = true;
                degraded("introspection snapshot incomplete");
            }
        }
        lock(&g_pid_lock);
        const uint64_t evicted = g_pids.evicted;
        unlock(&g_pid_lock);
        if (evicted != g_evict_seen) { /* at most once a period */
            g_evict_seen = evicted;
            degraded("pid table full: oldest entries dropped");
        }
    }
    return NULL;
}

/* ---- T4: rules ---- */

static void *rules_thread(void *arg)
{
    (void)arg;
    static sentry_in_t batch[RULES_BATCH]; /* T4 only */
    for (;;) {
        lock(&g_inq_lock);
        while (g_inq.len == 0u && !g_inq_kick)
            (void)pthread_cond_wait(&g_inq_cond, &g_inq_lock);
        uint32_t n = 0;
        while (n < RULES_BATCH && sentry_inq_pop(&g_inq, &batch[n]))
            n++;
        g_inq_kick = false;
        unlock(&g_inq_lock);

        lock(&g_core_lock);
        for (uint32_t i = 0; i < n; i++)
            (void)sentry_input(&g_core, &batch[i]);
        /* The drop reading: libsecpolev's count plus inputs the queue lost,
         * read together under the core lock, which cb_monitor_start (the
         * only place both reset) also holds. */
        lock(&g_mon_lock);
        const bool up = g_mon_up;
        unlock(&g_mon_lock);
        if (up) {
            lock(&g_inq_lock);
            const uint64_t lost = g_inq.overflow;
            unlock(&g_inq_lock);
            sentry_in_t d;
            memset(&d, 0, sizeof d);
            d.kind = SENTRY_IN_DROPS;
            d.time_ns = now_ns();
            d.dropped_total = sentry_drops_total(&g_drops, atomic_load(&g_lib_drops), lost);
            (void)sentry_input(&g_core, &d);
        }
        unlock(&g_core_lock);
    }
    return NULL;
}

/* ---- resource manager ---- */

static iofunc_attr_t g_attr_status, g_attr_report, g_attr_canary;

/* The canary's permission check (tab 5): it is also what makes the canary
 * event that libsecpolev reports (spike S2). The object type is sentryd's
 * own, as in S2's check: the policy grants
 * `allow canaryd_t sentryd_t:glovebox_canary tick;`. Called under
 * g_core_lock, as cb_monitor_flush() must be. */
static gb_status_t canary_gate(void *ctx, uint8_t sub)
{
    (void)sub;
    resmgr_context_t *ctp = ctx;
    lock(&g_secpol_lock); /* libsecpol is serialized, as in type_name() */
    const int r = secpol_check_permission(&ctp->info, g_self_type, g_tick_perm);
    unlock(&g_secpol_lock);
    /* The check just made the canary event: flush now, so it reaches T1
     * at once instead of at libsecpolev's next periodic flush (S2 round 3
     * measured up to 277 ms under load with a 50 ms flush). */
    cb_monitor_flush(NULL);
    return r == 0 ? GB_OK : GB_EPERM;
}

/* The reply header is struct _io_devctl_reply, the `o` half of io_devctl_t
 * (<sys/iomsg.h>); QNX 8.0 has no io_devctl_reply_t typedef (round 4). */
typedef struct {
    struct _io_devctl_reply o;
    uint8_t data[GB_WIRE_MAX];
} devctl_reply_t;

static int io_devctl(resmgr_context_t *ctp, io_devctl_t *msg, iofunc_ocb_t *ocb)
{
    /* one server thread per channel: these outlive the handler, as the
     * reply is sent after it returns */
    static _Thread_local uint8_t in[GB_WIRE_MAX];
    static _Thread_local devctl_reply_t rep;

    const int def = iofunc_devctl_default(ctp, msg, ocb);
    if (def != _RESMGR_DEFAULT)
        return def;

    sentry_call_t c;
    memset(&c, 0, sizeof c);
    if (ocb->attr == &g_attr_status)
        c.path = GB_PATH_SENTRY_STATUS;
    else if (ocb->attr == &g_attr_report)
        c.path = GB_PATH_SENTRY_REPORT;
    else if (ocb->attr == &g_attr_canary)
        c.path = GB_PATH_SENTRY_CANARY;
    else
        return ENOTTY;
    const unsigned dcmd = (unsigned)msg->i.dcmd;
    c.sub = (uint8_t)(dcmd & 0xFFu);
    if (dcmd != (unsigned)GB_DCMD(c.sub))
        return ENOTTY; /* not a Glovebox devctl at all */

    size_t want = msg->i.nbytes;
    if (want > sizeof in)
        want = sizeof in;
    memset(in, 0, sizeof in);
    const ssize_t got = resmgr_msgget(ctp, in, want, sizeof msg->i);
    if (got < 0)
        return errno;

    char type[GB_MAX_NAME], tname[GB_MAX_NAME], name[GB_MAX_NAME];
    caller_type(ctp, type);
    (void)proc_info(ctp->info.pid, tname, name);
    c.role = gbrm_role_from_type(type);
    c.pid = (int32_t)ctp->info.pid;
    c.sec_type = type;
    c.proc_name = name;
    if (c.path == GB_PATH_SENTRY_CANARY) {
        c.gate = canary_gate;
        c.gate_ctx = ctp;
    }

    size_t len = 0;
    lock(&g_core_lock);
    const int r = sentry_serve(&g_core, &c, in, (size_t)got, rep.data, sizeof rep.data, &len,
                               now_ns(), &g_srv);
    unlock(&g_core_lock);
    if (r != 0)
        return r;
    memset(&rep.o, 0, sizeof rep.o);
    /* nbytes is a 32-bit count; copied so its signedness does not matter */
    const uint32_t nb = (uint32_t)len;
    _Static_assert(sizeof rep.o.nbytes == sizeof nb, "devctl reply nbytes is 32 bits");
    memcpy(&rep.o.nbytes, &nb, sizeof nb);
    SETIOV(ctp->iov, &rep, sizeof rep.o + len);
    return _RESMGR_NPARTS(1);
}

static resmgr_connect_funcs_t g_connect_funcs;
static resmgr_io_funcs_t g_io_funcs;

static int attach(dispatch_t *dpp, const char *path, iofunc_attr_t *attr)
{
    resmgr_attr_t ra;
    memset(&ra, 0, sizeof ra);
    ra.nparts_max = 1;
    ra.msg_max_size = sizeof(io_devctl_t) + GB_WIRE_MAX;
    iofunc_attr_init(attr, S_IFNAM | 0666, NULL, NULL);
    bool set = false;
    /* who may connect is the channel type's policy rule (tab 5), then
     * libgbrm (tab 3 step 4); the policy may also set the node's mode */
    if (secpol_resmgr_attach(NULL, dpp, &ra, path, _FTYPE_ANY, 0, &g_connect_funcs, &g_io_funcs,
                             attr, &set) == -1)
        return errno;
    return 0;
}

static void *serve_thread(void *arg)
{
    dispatch_t *dpp = arg;
    resmgr_context_t *ctp = resmgr_context_alloc(dpp);
    if (ctp == NULL)
        fatal("resmgr_context_alloc", errno);
    for (;;) {
        ctp = resmgr_block(ctp);
        if (ctp == NULL)
            fatal("resmgr_block", errno);
        (void)resmgr_handler(ctp);
    }
    return NULL;
}

/* ---- start ---- */

static void start_thread(void *(*fn)(void *), void *arg, int policy, int prio, const char *what)
{
    pthread_attr_t a;
    int e = pthread_attr_init(&a);
    if (e == 0)
        e = pthread_attr_setstacksize(&a, STACK_SIZE);
    if (e == 0 && prio > 0) {
        struct sched_param sp;
        memset(&sp, 0, sizeof sp);
        sp.sched_priority = prio;
        e = pthread_attr_setinheritsched(&a, PTHREAD_EXPLICIT_SCHED);
        if (e == 0)
            e = pthread_attr_setschedpolicy(&a, policy);
        if (e == 0)
            e = pthread_attr_setschedparam(&a, &sp);
    }
    pthread_t t;
    if (e == 0)
        e = pthread_create(&t, &a, fn, arg);
    if (e != 0)
        fatal(what, e);
    (void)pthread_attr_destroy(&a);
}

static void usage(void)
{
    (void)fputs("usage: sentryd -b <baseline file> -s <state dir> -f <F events/s> "
                "[-B <libsecpolev buffers, testing only>]\n",
                stderr);
}

int main(int argc, char **argv)
{
    sentry_args_t args;
    if (sentry_args_parse(argc, argv, &args) != 0) {
        usage();
        return 2;
    }
    /* With the real libsecpol, a NULL handle resolves type names only once
     * the default policy is opened (QNX 8.0). Without the names no event or
     * caller has a type, so stop rather than run blind. */
    if (secpol_open(NULL, SECPOL_USE_AS_DEFAULT) == NULL)
        fatal("secpol_open", errno != 0 ? errno : ENOENT);
    /* -B is a test option (S6: too few buffers on purpose). Only a test
     * image's policy has the test type (policy/glovebox-test-launch.secpol),
     * so on a release image -B is refused rather than taken. */
    if (args.buffers != 0u && secpol_get_type_id(NULL, SENTRY_TEST_TYPE) == SECPOL_INVALID_TYPE) {
        (void)fputs("sentryd: -B is for test images only (the policy has no " SENTRY_TEST_TYPE
                    ")\n",
                    stderr);
        return 2;
    }
    if (args.buffers != 0u) {
        g_buffers = args.buffers;
        (void)fprintf(stderr,
                      "sentryd: TESTING: libsecpolev with %u buffers, not %u (-B); expect drops\n",
                      g_buffers, (unsigned)SENTRY_SECPOLEV_BUFFERS);
    }
    g_cps = SYSPAGE_ENTRY(qtime)->cycles_per_sec;
    g_period = GB_PERIOD_NS;

    static sentry_env_t env; /* holds the baseline: large */
    memset(&env, 0, sizeof env);
    uint32_t bad_line = 0;
    gb_status_t st = sentry_baseline_load(args.baseline, &env.baseline, &bad_line);
    if (st != GB_OK) {
        (void)fprintf(stderr, "sentryd: baseline %s refused (status %u, line %u)\n", args.baseline,
                      (unsigned)st, (unsigned)bad_line);
        return 1;
    }
    st = sentry_boot_next(args.state_dir, &env.boot);
    if (st != GB_OK) {
        (void)fprintf(stderr, "sentryd: boot counter in %s refused (status %u)\n", args.state_dir,
                      (unsigned)st);
        return 1;
    }

    /* Signals go to main only, which ends monitoring and exits. */
    sigset_t set;
    (void)sigemptyset(&set);
    (void)sigaddset(&set, SIGTERM);
    (void)sigaddset(&set, SIGINT);
    (void)sigaddset(&set, SIGHUP);
    int e = pthread_sigmask(SIG_BLOCK, &set, NULL);
    if (e != 0)
        fatal("pthread_sigmask", e);

    sentry_inq_init(&g_inq);
    sentry_pidmap_init(&g_pids);
    memset(&g_stops, 0, sizeof g_stops);

    /* Strict: without the policy's glovebox_canary class no tick could be
     * checked, so the monitor could never prove itself. Stop instead. */
    g_tick_perm =
        secpol_get_permission(NULL, SENTRY_CANARY_CLASS, SENTRY_CANARY_PERM, SECPOL_PERM_STRICT);
    if (g_tick_perm == NULL)
        fatal("secpol_get_permission glovebox_canary tick", errno);
    g_self_type = secpol_type_id();

    e = pulses_setup();
    if (e != 0)
        fatal("procmgr pulses", e);

    env.append = cb_append;
    env.lockdown = cb_lockdown;
    env.act = cb_act;
    env.heartbeat = cb_heartbeat;
    env.monitor_start = cb_monitor_start;
    env.monitor_flush = cb_monitor_flush;
    env.ctx = NULL;
    env.flood_per_sec = args.flood_per_sec;
    env.period_ns = g_period;
    lock(&g_core_lock);
    st = sentry_init(&g_core, &env); /* starts libsecpolev; BLIND until proven */
    unlock(&g_core_lock);
    if (st != GB_OK)
        fatal("sentry_init", EINVAL);

    /* Undo any L2 stop a crashed predecessor left behind (before the
     * threads, so no new stop can race this). */
    resume_orphaned_stops();

    iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &g_connect_funcs, _RESMGR_IO_NFUNCS, &g_io_funcs);
    g_io_funcs.devctl = io_devctl;
    dispatch_t *dpp_sentry = dispatch_create();
    dispatch_t *dpp_canary = dispatch_create();
    if (dpp_sentry == NULL || dpp_canary == NULL)
        fatal("dispatch_create", errno);
    if ((e = attach(dpp_sentry, "/dev/sentry/status", &g_attr_status)) != 0 ||
        (e = attach(dpp_sentry, "/dev/sentry/report", &g_attr_report)) != 0 ||
        (e = attach(dpp_canary, "/dev/sentry/canary", &g_attr_canary)) != 0)
        fatal("secpol_resmgr_attach", e);

    start_thread(rules_thread, NULL, SCHED_RR, 20, "T4 rules");
    start_thread(reader_thread, NULL, SCHED_FIFO, 40, "T1 reader");
    start_thread(process_thread, NULL, SCHED_FIFO, 35, "T2 process");
    start_thread(timer_thread, NULL, SCHED_FIFO, 30, "T3 timer");
    start_thread(serve_thread, dpp_sentry, SCHED_OTHER, 0, "S1 sentry_ch_t");
    start_thread(serve_thread, dpp_canary, SCHED_OTHER, 0, "S2 canary_ch_t");

    int sig = 0;
    while (sigwait(&set, &sig) != 0) {
    }
    /* Every process L2 stopped goes on again: sentryd must not leave one
     * stopped for good (the same process only, as in resume_stopped). */
    lock(&g_core_lock);
    resume_stopped(UINT64_MAX);
    unlock(&g_core_lock);
    /* Give the trace back (NOWAIT: this is not the waiting thread); vaultd
     * sees the heartbeat stop and locks. */
    lock(&g_mon_lock);
    if (g_mon_up)
        (void)secpolev_shutdown(SECPOLEV_SHUTDOWN_NOWAIT);
    g_mon_up = false;
    unlock(&g_mon_lock);
    _exit(0);
}
