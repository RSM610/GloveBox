/*
 * gbsvc_qnx.h - the QNX half every Glovebox server shares (QNX only): the
 * caller's identity from its connection, calls to other servers over a kept
 * connection, the report sender, the resource-manager plumbing, threads and
 * the clock. The portable half is gbsvc.h (host-tested, UT-M3-03).
 *
 * QNX facts used are the ones sentryd_main.c lists (resource manager,
 * ConnectClientInfoExt, /proc), with the same "verify in spike" marks.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef GBSVC_QNX_H
#define GBSVC_QNX_H

/* <sys/iofunc.h> before anything that may bring in <sys/resmgr.h>, so the
 * OCB type is iofunc_ocb_t (resmgr_attach() reference page; spike S2). */
#include <sys/iofunc.h>

#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <time.h>

#include <secpol/secpol.h> /* declares secpol_resmgr_attach() */
#include <sys/neutrino.h>

#include <sys/dispatch.h>
#include <sys/resmgr.h>

#include "gbsvc.h"

/* Program name for messages; set once at start. */
void gbq_init(const char *prog);

/* Prints "<prog>: <what>: <error>" and exits 1. The supervisor restarts the
 * server; every server is built so that a restart fails safe. */
_Noreturn void gbq_fatal(const char *what, int e);

void gbq_lock(pthread_mutex_t *m);
void gbq_unlock(pthread_mutex_t *m);

/* CLOCK_MONOTONIC in ns. */
uint64_t gbq_now_ns(void);

/* clock_nanosleep()'s flags argument is an int, but QNX 8.0 defines
 * TIMER_ABSTIME as the unsigned 0x80000000 (round 4 build), so it is
 * converted here, once. */
#define GBQ_TIMER_ABSTIME ((int)TIMER_ABSTIME)

/* The caller of a message: pid, security type and program name. A type
 * that cannot be read, or does not fit, is ""; so is a name. */
typedef struct {
    int32_t pid;
    char type[GB_MAX_NAME];
    char name[GB_MAX_NAME];
} gbq_caller_t;

void gbq_caller(resmgr_context_t *ctp, gbq_caller_t *who);

/* secpol_check_permission() on the caller of ctp against object type
 * obj_type, serialized with the other libsecpol calls (the docs do not say
 * they are thread-safe). false for NULL arguments. */
bool gbq_permitted(resmgr_context_t *ctp, uint32_t obj_type, const secpol_permission_t *perm);

/* A kept connection to another server's path: opened at the first call,
 * dropped after any errno tab 3 does not list (the server restarted), so
 * the next call opens it again. */
typedef struct {
    const char *path;
    int fd;
} gbq_client_t;

/* one line: clang-format 18 (CI) and 20 or later disagree on its layout */
/* clang-format off */
#define GBQ_CLIENT(p) {(p), -1}
/* clang-format on */

/* How long one call to another server may wait to be received and
 * answered: two periods. Longer, and the caller's own lock (sentryd's,
 * vaultd's) would hold up its heartbeat and watchdog. */
#define GBQ_CALL_TIMEOUT_NS (2u * GB_PERIOD_NS)

/* One request and its reply (gbapp_call over the connection), waiting at
 * most GBQ_CALL_TIMEOUT_NS. The result as gbsvc_client_status gives it:
 * GB_EBUSY when the server was not reached or did not answer in time. */
gb_status_t gbq_call(gbq_client_t *c, uint8_t sub, const gb_msg_t *req, gb_msg_t *rep);

/* This server's reports (keyd, vaultd): a queue, and one thread that sends
 * them to sentryd (SENTRY_REPORT) or, when sentryd cannot take one, auditd
 * (AUDIT_SELF). A report is queued under the queue's own lock and never
 * sent by the thread that made it: sentryd calls vaultd while it holds its
 * own lock, so a vaultd thread that sent while holding vaultd's lock could
 * wait on sentryd forever. One neither server can be reached for is kept,
 * in order, and tried again each period; one a full queue cannot hold, or
 * both refuse, is counted, and every later report carries the count. */
typedef struct {
    pthread_mutex_t lock;
    pthread_cond_t more;
    gbsvc_repq_t q;             /* lock */
    gbq_client_t sentry, audit; /* the sending thread only */
    uint32_t source;            /* GB_SRC_* */
    uint32_t boot;
} gbq_reports_t;

/* Set up r for this source and start its sending thread. */
void gbq_reports_start(gbq_reports_t *r, uint32_t source, uint32_t boot);

/* Queue one report (gbsvc_event's fields). Never blocks on another server. */
void gbq_report(gbq_reports_t *r, uint32_t type, uint32_t sev, const gbsvc_call_t *about,
                gb_driver_id_t d, const char *detail);

/* Before an exit: give the sender up to wait_ns to empty the queue, then
 * print to stderr how many reports were not sent and how many were lost
 * before them, so an exit never drops one silently. */
void gbq_reports_drain(gbq_reports_t *r, uint64_t wait_ns);

/* ---- resource manager ---- */

/* Attach path on dpp with these funcs; the policy's channel type and
 * `allow_attach` rules decide who may connect (tab 5). 0 or an errno. */
int gbq_attach(dispatch_t *dpp, const char *path, iofunc_attr_t *attr,
               const resmgr_connect_funcs_t *cf, const resmgr_io_funcs_t *iof);

/* One server thread per channel: resmgr_block / resmgr_handler forever. */
void *gbq_serve_thread(void *dpp);

/* What a server's io_devctl hands to gbq_devctl. */
typedef struct {
    enum gb_path path;
    uint32_t path_cls; /* GB_CLASS_* on a vault data path, else 0 */
    /* the caller's role from its type; NULL: gbrm_role_from_type */
    enum gb_role (*role)(const char *type, enum gb_path path);
    gbsvc_handle_fn handle;
    gbsvc_refused_fn refused;
    void *ctx;
    pthread_mutex_t *lock; /* held around gbsvc_serve */
    gbsvc_stats_t *stats;  /* guarded by lock */
} gbq_route_t;

/* The whole devctl: the dcmd must be a Glovebox one, the message is read
 * and wiped from the receive buffer, the caller identified, then
 * gbsvc_serve under the lock; the reply is sent here and wiped (the
 * return is then _RESMGR_NOREPLY), or the errno is returned. ctx->handle gets the gbsvc_call_t; the
 * caller's resmgr_context_t is reachable through gbq_current_ctp() during it. */
int gbq_devctl(resmgr_context_t *ctp, io_devctl_t *msg, iofunc_ocb_t *ocb,
               const gbq_route_t *route);

/* The context of the devctl being served on this thread (for a permission
 * check inside the handler); NULL outside gbq_devctl. */
resmgr_context_t *gbq_current_ctp(void);

/* ---- threads and signals ---- */

/* A thread with this policy and priority (prio 0: inherited), 256 KB of
 * stack; exits the program if it cannot start. */
void gbq_start_thread(void *(*fn)(void *), void *arg, int policy, int prio, const char *what);

/* Blocks SIGTERM, SIGINT and SIGHUP in every thread made after it and
 * returns the set, for gbq_wait_signal in main. */
sigset_t gbq_block_signals(void);
int gbq_wait_signal(const sigset_t *set);

#endif /* GBSVC_QNX_H */
