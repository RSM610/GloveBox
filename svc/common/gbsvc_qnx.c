/*
 * gbsvc_qnx.c - the QNX half every Glovebox server shares (see
 * gbsvc_qnx.h). QNX only.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "gbsvc_qnx.h"

#include <devctl.h>
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <openssl/crypto.h>

#include "gbapp.h"

#define STACK_SIZE (256u * 1024u) /* a gb_msg_t is about 4 KB; handlers keep several */

static const char *g_prog = "glovebox";

/* libsecpol's name lookups are called from several threads, and the docs
 * do not say they are thread-safe, so they are serialized. */
static pthread_mutex_t g_secpol_lock = PTHREAD_MUTEX_INITIALIZER;

void gbq_init(const char *prog)
{
    if (prog != NULL)
        g_prog = prog;
    /* With the real libsecpol, a NULL handle resolves type names only once
     * the default policy is opened (QNX 8.0; open mode hid this, because
     * secpolgenerate's library stands in for libsecpol there). Without the
     * names no caller has a role, so stop rather than refuse everyone. */
    if (secpol_open(NULL, SECPOL_USE_AS_DEFAULT) == NULL)
        gbq_fatal("secpol_open", errno != 0 ? errno : ENOENT);
}

_Noreturn void gbq_fatal(const char *what, int e)
{
    (void)fprintf(stderr, "%s: %s: %s\n", g_prog, what, strerror(e));
    _exit(1);
}

void gbq_lock(pthread_mutex_t *m)
{
    const int e = pthread_mutex_lock(m);
    if (e != 0)
        gbq_fatal("mutex lock", e);
}

void gbq_unlock(pthread_mutex_t *m)
{
    const int e = pthread_mutex_unlock(m);
    if (e != 0)
        gbq_fatal("mutex unlock", e);
}

uint64_t gbq_now_ns(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        gbq_fatal("clock_gettime", errno);
    return (uint64_t)ts.tv_sec * 1000000000u + (uint64_t)ts.tv_nsec;
}

/* ---- the caller ---- */

static void copy_fit(char dst[GB_MAX_NAME], const char *src)
{
    memset(dst, 0, GB_MAX_NAME);
    if (src == NULL)
        return;
    const size_t n = strnlen(src, GB_MAX_NAME);
    if (n < GB_MAX_NAME) /* a type that does not fit stays unknown, never cut */
        memcpy(dst, src, n);
}

/* The program name from /proc/<pid>/exefile (8.0 Programmer's Guide). */
static void proc_name(pid_t pid, char name[GB_MAX_NAME])
{
    memset(name, 0, GB_MAX_NAME);
    char p[64];
    (void)snprintf(p, sizeof p, "/proc/%d/exefile", (int)pid);
    const int fd = open(p, O_RDONLY | O_CLOEXEC);
    if (fd == -1)
        return;
    char path[256];
    const ssize_t n = read(fd, path, sizeof path - 1u);
    (void)close(fd);
    if (n <= 0)
        return;
    path[n] = '\0';
    const char *base = strrchr(path, '/');
    base = base != NULL ? base + 1 : path;
    /* a name that does not fit is cut (the name is a hint; the type decides) */
    const size_t keep = strnlen(base, GB_MAX_NAME - 1u);
    memcpy(name, base, keep);
    name[keep] = '\0';
}

void gbq_caller(resmgr_context_t *ctp, gbq_caller_t *who)
{
    memset(who, 0, sizeof *who);
    who->pid = (int32_t)ctp->info.pid;
    /* The client's type comes with every message. QNX 8.0 never sets
     * _NTO_CI_TYPE_ID in ConnectClientInfoExt(), so the type is not taken
     * from there (checked on the target, Dec 9). An unknown id gives no
     * name, so no role. */
    gbq_lock(&g_secpol_lock);
    copy_fit(who->type, secpol_get_type_name(NULL, ctp->info.type_id));
    gbq_unlock(&g_secpol_lock);
    proc_name(ctp->info.pid, who->name);
}

bool gbq_permitted(resmgr_context_t *ctp, uint32_t obj_type, const secpol_permission_t *perm)
{
    if (ctp == NULL || perm == NULL)
        return false;
    gbq_lock(&g_secpol_lock);
    const bool ok = secpol_check_permission(&ctp->info, obj_type, perm) == 0;
    gbq_unlock(&g_secpol_lock);
    return ok;
}

/* ---- calls to other servers ---- */

static bool tab3_errno(int e)
{
    return e == EOK || e == EINVAL || e == EPERM || e == EACCES || e == ENOENT || e == ENOSPC ||
           e == EIO || e == EBUSY || e == EPROTO || e == EAGAIN;
}

static int client_xfer(void *ctx, const char *path, uint8_t sub, uint8_t *buf, size_t cap,
                       size_t req_len, bool *opened)
{
    gbq_client_t *c = ctx;
    *opened = false;
    if (buf == NULL || cap < GB_WIRE_MAX || req_len > cap)
        return EINVAL;
    if (c->fd == -1) {
        c->fd = open(path, O_RDWR | O_CLOEXEC);
        if (c->fd == -1)
            return errno;
    }
    *opened = true;
    /* A bounded wait: a server that hangs (a stopped process, a disk that
     * does not answer) costs this call, never the caller's lock for good.
     * The timeout covers the next kernel call only; devctl() making
     * MsgSendv() its first one is verify in spike. ETIMEDOUT is not in
     * tab 3, so the connection is dropped: a late reply cannot be taken
     * for the next call's. */
    struct sigevent unblock;
    SIGEV_UNBLOCK_INIT(&unblock);
    const uint64_t limit = GBQ_CALL_TIMEOUT_NS;
    int r = ETIMEDOUT;
    if (TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY, &unblock, &limit,
                     NULL) != -1)
        r = devctl(c->fd, (int)GB_DCMD(sub), buf, GB_WIRE_MAX, NULL);
    if (!tab3_errno(r)) {
        (void)close(c->fd);
        c->fd = -1;
    }
    return r;
}

gb_status_t gbq_call(gbq_client_t *c, uint8_t sub, const gb_msg_t *req, gb_msg_t *rep)
{
    const gbapp_link_t l = {client_xfer, c};
    const gbapp_result_t r = gbapp_call(&l, c->path, sub, req, rep);
    return gbsvc_client_status(r.st, r.err, r.opened, r.bad_reply);
}

/* gbsvc_send_fn: one report over the kept connections */
static gb_status_t send_report(void *ctx, uint8_t sub, const gb_event_t *e)
{
    gbq_reports_t *r = ctx;
    gb_msg_t req, rep;
    (void)gbp_init(&req, GB_MT_EVENT);
    req.u.event = *e; /* gbsvc_event gave it the event's own header */
    return gbq_call(sub == GB_SUB_SENTRY_REPORT ? &r->sentry : &r->audit, sub, &req, &rep);
}

static void *report_thread(void *arg)
{
    gbq_reports_t *r = arg;
    const struct timespec period = {.tv_sec = (time_t)(GB_PERIOD_NS / 1000000000u),
                                    .tv_nsec = (long)(GB_PERIOD_NS % 1000000000u)};
    gb_event_t e;
    for (;;) {
        gbq_lock(&r->lock);
        while (!gbsvc_repq_front(&r->q, &e)) {
            const int w = pthread_cond_wait(&r->more, &r->lock);
            if (w != 0)
                gbq_fatal("pthread_cond_wait", w);
        }
        gbq_unlock(&r->lock);
        /* sent without the lock: the server may be waiting on this one */
        const gbsvc_outcome_t o = gbsvc_report_send(&e, send_report, r);
        gbq_lock(&r->lock);
        gbsvc_repq_done(&r->q, o);
        gbq_unlock(&r->lock);
        if (o == GBSVC_KEEP)
            (void)nanosleep(&period, NULL); /* neither reachable: try again next period */
    }
    return NULL;
}

void gbq_reports_start(gbq_reports_t *r, uint32_t source, uint32_t boot)
{
    int e = pthread_mutex_init(&r->lock, NULL);
    if (e == 0)
        e = pthread_cond_init(&r->more, NULL);
    if (e != 0)
        gbq_fatal("report queue", e);
    gbsvc_repq_init(&r->q);
    r->sentry = (gbq_client_t)GBQ_CLIENT("/dev/sentry/report");
    r->audit = (gbq_client_t)GBQ_CLIENT("/dev/audit");
    r->source = source;
    r->boot = boot;
    gbq_start_thread(report_thread, r, SCHED_OTHER, 0, "report sender");
}

void gbq_reports_drain(gbq_reports_t *r, uint64_t wait_ns)
{
    const uint64_t until = gbq_now_ns() + wait_ns;
    const struct timespec step = {.tv_sec = 0, .tv_nsec = 50000000L};
    uint32_t left;
    uint64_t lost;
    for (;;) {
        gbq_lock(&r->lock);
        left = r->q.len;
        lost = r->q.lost;
        gbq_unlock(&r->lock);
        if (left == 0u || gbq_now_ns() >= until)
            break;
        (void)nanosleep(&step, NULL);
    }
    if (left != 0u || lost != 0u)
        (void)fprintf(stderr, "%s: %u reports not sent, %llu lost before them\n", g_prog,
                      (unsigned)left, (unsigned long long)lost);
}

void gbq_report(gbq_reports_t *r, uint32_t type, uint32_t sev, const gbsvc_call_t *about,
                gb_driver_id_t d, const char *detail)
{
    gb_event_t e;
    gbsvc_event(&e, r->source, type, sev, r->boot, gbq_now_ns(), about, d, detail);
    gbq_lock(&r->lock);
    gbsvc_repq_push(&r->q, &e);
    const int w = pthread_cond_signal(&r->more);
    gbq_unlock(&r->lock);
    if (w != 0)
        gbq_fatal("pthread_cond_signal", w);
}

/* ---- resource manager ---- */

int gbq_attach(dispatch_t *dpp, const char *path, iofunc_attr_t *attr,
               const resmgr_connect_funcs_t *cf, const resmgr_io_funcs_t *iof)
{
    resmgr_attr_t ra;
    memset(&ra, 0, sizeof ra);
    ra.nparts_max = 1;
    ra.msg_max_size = sizeof(io_devctl_t) + GB_WIRE_MAX;
    iofunc_attr_init(attr, S_IFNAM | 0666, NULL, NULL);
    bool set = false;
    /* who may connect is the channel type's policy rule (tab 5), then
     * libgbrm (tab 3 step 4); the policy may also set the node's mode */
    if (secpol_resmgr_attach(NULL, dpp, &ra, path, _FTYPE_ANY, 0, cf, iof, attr, &set) == -1)
        return errno;
    return 0;
}

void *gbq_serve_thread(void *arg)
{
    dispatch_t *dpp = arg;
    resmgr_context_t *ctp = resmgr_context_alloc(dpp);
    if (ctp == NULL)
        gbq_fatal("resmgr_context_alloc", errno);
    for (;;) {
        ctp = resmgr_block(ctp);
        if (ctp == NULL)
            gbq_fatal("resmgr_block", errno);
        (void)resmgr_handler(ctp);
    }
    return NULL;
}

static _Thread_local resmgr_context_t *g_ctp;

resmgr_context_t *gbq_current_ctp(void)
{
    return g_ctp;
}

/* The reply header is struct _io_devctl_reply, the `o` half of io_devctl_t
 * (<sys/iomsg.h>); QNX 8.0 has no io_devctl_reply_t typedef (round 4). */
typedef struct {
    struct _io_devctl_reply o;
    uint8_t data[GB_WIRE_MAX];
} devctl_reply_t;

int gbq_devctl(resmgr_context_t *ctp, io_devctl_t *msg, iofunc_ocb_t *ocb, const gbq_route_t *route)
{
    /* one server thread per channel: these outlive the handler, as the
     * reply is sent after it returns */
    static _Thread_local uint8_t in[GB_WIRE_MAX];
    static _Thread_local devctl_reply_t rep;

    const int def = iofunc_devctl_default(ctp, msg, ocb);
    if (def != _RESMGR_DEFAULT)
        return def;
    const unsigned dcmd = (unsigned)msg->i.dcmd;
    const uint8_t sub = (uint8_t)(dcmd & 0xFFu);
    if (dcmd != (unsigned)GB_DCMD(sub))
        return ENOTTY; /* not a Glovebox devctl at all */

    size_t want = msg->i.nbytes;
    if (want > sizeof in)
        want = sizeof in;
    memset(in, 0, sizeof in);
    const ssize_t got = resmgr_msgget(ctp, in, want, sizeof msg->i);
    const int get_err = errno;
    /* The payload (a PIN, a share, a vault key) also sits in the receive
     * buffer after the header: wiped now that it is copied out. The
     * buffer's size field is verify in spike. */
    size_t held = ctp->info.msglen > 0 ? (size_t)ctp->info.msglen : 0u; /* signed on 8.0 */
    if (held > (size_t)ctp->msg_max_size)
        held = (size_t)ctp->msg_max_size;
    if (held > sizeof msg->i)
        OPENSSL_cleanse((uint8_t *)msg + sizeof msg->i, held - sizeof msg->i);
    if (got < 0)
        return get_err;

    gbq_caller_t who;
    gbq_caller(ctp, &who);
    gbsvc_call_t c;
    memset(&c, 0, sizeof c);
    c.path = route->path;
    c.path_cls = route->path_cls;
    c.sub = sub;
    c.role =
        route->role != NULL ? route->role(who.type, route->path) : gbrm_role_from_type(who.type);
    c.pid = who.pid;
    c.sec_type = who.type;
    c.proc_name = who.name;

    size_t len = 0;
    gbq_lock(route->lock);
    g_ctp = ctp;
    const int r = gbsvc_serve(&c, in, (size_t)got, rep.data, sizeof rep.data, &len, route->handle,
                              route->refused, route->ctx, route->stats);
    g_ctp = NULL;
    gbq_unlock(route->lock);
    if (r != 0)
        return r;
    memset(&rep.o, 0, sizeof rep.o);
    /* nbytes is a 32-bit count; copied so its signedness does not matter */
    const uint32_t nb = (uint32_t)len;
    _Static_assert(sizeof rep.o.nbytes == sizeof nb, "devctl reply nbytes is 32 bits");
    memcpy(&rep.o.nbytes, &nb, sizeof nb);
    /* Replied here, not by the library after return, so the reply (a
     * recovery code, a record) can be wiped at once. A client that left
     * has nothing to receive. */
    iov_t iov;
    SETIOV(&iov, &rep, sizeof rep.o + len);
    (void)MsgReplyv(ctp->rcvid, EOK, &iov, 1);
    OPENSSL_cleanse(&rep, sizeof rep);
    return _RESMGR_NOREPLY;
}

/* ---- threads and signals ---- */

void gbq_start_thread(void *(*fn)(void *), void *arg, int policy, int prio, const char *what)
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
        gbq_fatal(what, e);
    (void)pthread_attr_destroy(&a);
}

sigset_t gbq_block_signals(void)
{
    sigset_t set;
    (void)sigemptyset(&set);
    (void)sigaddset(&set, SIGTERM);
    (void)sigaddset(&set, SIGINT);
    (void)sigaddset(&set, SIGHUP);
    const int e = pthread_sigmask(SIG_BLOCK, &set, NULL);
    if (e != 0)
        gbq_fatal("pthread_sigmask", e);
    return set;
}

int gbq_wait_signal(const sigset_t *set)
{
    int sig = 0;
    while (sigwait(set, &sig) != 0) {
    }
    return sig;
}
