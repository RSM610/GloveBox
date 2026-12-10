/*
 * sentryd_glue.h - the parts of sentryd's QNX side that need no QNX: the
 * devctl serve path, turning libsecpolev events into core inputs, event
 * times, the pid table, the input queue, the list of stopped processes,
 * the boot counter, the baseline file and the command line. sentryd_main.c
 * (QNX only) does the system calls and calls these; the unit tests
 * (UT-M9-03) call them on the host.
 *
 * Nothing here locks. sentryd_main.c says which lock guards each object.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef SENTRYD_GLUE_H
#define SENTRYD_GLUE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "gbrm.h"
#include "sentryd.h"

/* ---- devctl serve path ---- */

/* The errno a status goes back as (tab 3 "Error codes"). */
int sentry_errno_of(gb_status_t st);

/* What a call sentryd made to auditd or vaultd means for the core (the
 * sentry_env_t callbacks): the server's own status, except that a path that
 * would not open, a reply that did not decode, or an errno tab 3 does not
 * list means the server was not reachable (GB_EBUSY), never that it refused
 * the request. So a record is kept queued, not dropped, while auditd is
 * down or restarting. err is the errno of the call, 0 when it replied. */
gb_status_t sentry_client_status(gb_status_t st, int err, bool opened, bool bad_reply);

/* An extra check after libgbrm, before the core: the canary path runs the
 * glovebox_canary tick permission check here (tab 5). GB_OK lets the call
 * through; anything else refuses it with that status. */
typedef gb_status_t (*sentry_gate_fn)(void *ctx, uint8_t sub);

typedef struct {
    enum gb_path path;     /* GB_PATH_SENTRY_STATUS, _REPORT or _CANARY */
    uint8_t sub;           /* the devctl subtype */
    enum gb_role role;     /* from the caller's type (gbrm_role_from_type) */
    int32_t pid;           /* the caller */
    const char *sec_type;  /* the caller's type; "" or NULL when unknown */
    const char *proc_name; /* the caller's name; "" or NULL when unknown */
    sentry_gate_fn gate;   /* NULL: none */
    void *gate_ctx;
} sentry_call_t;

typedef struct {
    uint64_t malformed; /* steps 1 and 2: counted only (tab 3) */
    uint64_t refused;   /* step 3 or later, or the gate: sent to the rules */
    uint64_t failed;    /* the core said no (a stale tick, a bad report) */
    uint64_t served;
} sentry_srv_stats_t;

/* One devctl. in holds nbytes of the client's buffer (the wire message,
 * zero padded); its own header says how long the message is. On 0 (EOK),
 * out[0..*out_len) is the encoded reply. Otherwise the return value is the
 * errno to reply with and nothing is sent back. A refusal at step 3 or
 * later, or by the gate, goes to the core as SENTRY_IN_REFUSED. Call with
 * the core lock held. */
int sentry_serve(sentry_t *s, const sentry_call_t *c, const uint8_t *in, size_t nbytes,
                 uint8_t *out, size_t cap, size_t *out_len, uint64_t now_ns,
                 sentry_srv_stats_t *st);

/* ---- libsecpolev events ---- */

enum sentry_raw_kind {
    SENTRY_RAW_ABILITY = 1, /* SECPOLEV_EVENT_ABILITY_TEST */
    SENTRY_RAW_ATTACH,      /* SECPOLEV_EVENT_PATH_ATTACH */
    SENTRY_RAW_LINK,        /* SECPOLEV_EVENT_PATH_LINK */
    SENTRY_RAW_CUSTOM,      /* SECPOLEV_EVENT_CUSTOM_PERM */
    SENTRY_RAW_OTHER
};

/* One event as libsecpolev gave it. The strings are libsecpolev's and are
 * valid until its next wait; NULL when it had none. */
typedef struct {
    uint32_t kind; /* enum sentry_raw_kind */
    bool denied;   /* SECPOL_EVENT_FLAG_DENIED */
    int32_t pid;
    const char *ptype; /* secpolev_get_process_type() */
    const char *pname; /* secpolev_get_process_name() */
    const char *name;  /* ABILITY: ability; ATTACH and LINK: path */
    const char *cls;   /* CUSTOM: class */
    const char *perm;  /* CUSTOM: permission */
    const char *otype; /* CUSTOM: the object's type the check was made on */
    uint64_t time_ns;  /* the event's own time (sentry_event_time) */
} sentry_raw_t;

#define SENTRY_CANARY_CLASS "glovebox_canary"
#define SENTRY_CANARY_PERM  "tick"

/* Fills *in and returns true when the event is a rule input:
 *  - an ability test: SENTRY_IN_ABILITY;
 *  - a path attach or link: SENTRY_IN_PATH;
 *  - glovebox_canary/tick allowed for canaryd_t on sentryd_t: SENTRY_IN_CANARY
 *    (the canary proving the trace alive); denied, from any other type, or
 *    on any other object type: SENTRY_IN_REFUSED, so R01 sees it.
 * Other custom-permission checks are run by servers on behalf of a client,
 * and the server reports its own refusals (vaultd, tab 3); taking them here
 * too would count each denial twice toward R10. They and unknown kinds
 * return false. A type name that does not fit GB_MAX_NAME becomes ""
 * (unknown): a cut type could otherwise match another. Names and paths are
 * cut to fit. A negative pid becomes 0. */
bool sentry_map_event(const sentry_raw_t *r, sentry_in_t *in);

/* An event's time on CLOCK_MONOTONIC from its ClockCycles() stamp: now
 * minus its age. ev_cycles UINT64_MAX (no stamp), ev_cycles after
 * now_cycles, or cps 0 give now_ns; an age beyond now_ns gives 0. */
uint64_t sentry_event_time(uint64_t now_ns, uint64_t now_cycles, uint64_t ev_cycles, uint64_t cps);

/* ---- pid table: type and name of live processes ----
 * Filled at each create pulse and snapshot; a death pulse takes the entry,
 * because the process is gone when its death is reported. The last
 * SENTRY_PIDMAP_DEAD deaths are remembered, so a snapshot read before a
 * death cannot put the dead process back. */
#define SENTRY_PIDMAP      1024u
#define SENTRY_PIDMAP_DEAD 256u

typedef struct {
    int32_t pid;
    uint64_t stamp; /* insertion order, for eviction */
    char sec_type[GB_MAX_NAME];
    char proc_name[GB_MAX_NAME];
} sentry_pident_t;

typedef struct {
    sentry_pident_t e[SENTRY_PIDMAP];
    uint32_t n;
    uint64_t clock;
    uint64_t evicted; /* entries pushed out of a full table */
    struct {
        int32_t pid;
        uint64_t stamp;
    } dead[SENTRY_PIDMAP_DEAD]; /* recent deaths, a ring */
    uint32_t dead_next;
} sentry_pidmap_t;

void sentry_pidmap_init(sentry_pidmap_t *m);
/* Adds or replaces (a create pulse: the newest word on that pid). A full
 * table drops its oldest entry (counted). pid <= 0 is ignored. NULL strings
 * are "". */
void sentry_pidmap_put(sentry_pidmap_t *m, int32_t pid, const char *sec_type,
                       const char *proc_name);
/* The table's clock now: take it before reading a snapshot. */
uint64_t sentry_pidmap_mark(const sentry_pidmap_t *m);
/* A snapshot entry read after mark: put only if the table has heard
 * nothing newer about that pid since (no death, no create pulse). */
void sentry_pidmap_put_since(sentry_pidmap_t *m, uint64_t mark, int32_t pid, const char *sec_type,
                             const char *proc_name);
bool sentry_pidmap_get(const sentry_pidmap_t *m, int32_t pid, sentry_pident_t *out);
bool sentry_pidmap_take(sentry_pidmap_t *m, int32_t pid, sentry_pident_t *out);

/* ---- input queue: T1 and T2 push, T4 pops ---- */
#define SENTRY_INQ 4096u

typedef struct {
    sentry_in_t q[SENTRY_INQ];
    uint32_t head, len;
    uint64_t overflow; /* inputs lost to a full queue since start: only grows */
} sentry_inq_t;

void sentry_inq_init(sentry_inq_t *q);
/* false, and overflow counted, when the queue is full */
bool sentry_inq_push(sentry_inq_t *q, const sentry_in_t *in);
bool sentry_inq_pop(sentry_inq_t *q, sentry_in_t *out);
/* As push, but a full queue is not a loss: false and nothing counted, so
 * the caller can wait and try again (MONITOR_DOWN must not be lost). */
bool sentry_inq_push_retry(sentry_inq_t *q, const sentry_in_t *in);

/* ---- the drop total of one monitoring session ----
 * What the core's R12 reads: events libsecpolev lost plus inputs the queue
 * lost, counted from the start of the current session (the core starts its
 * own count again at each start). Both counts are taken as they stand at
 * the start and never reset, so a loss is never dropped from the sum or
 * counted twice. */
typedef struct {
    uint64_t lib_base; /* secpolev_get_dropped_count() just after secpolev_init() */
    uint64_t q_base;   /* the queue's overflow then */
} sentry_drops_t;

void sentry_drops_start(sentry_drops_t *d, uint64_t lib_now, uint64_t q_overflow_now);
/* A library count below its base (it started again from 0 though the base
 * was read after the start) counts from 0. */
uint64_t sentry_drops_total(const sentry_drops_t *d, uint64_t lib_now, uint64_t q_overflow_now);

/* ---- processes stopped by L2 ---- */
#define SENTRY_STOPPED 64u

typedef struct {
    bool used;
    int32_t pid;
    uint64_t until_ns;
    char sec_type[GB_MAX_NAME];
} sentry_stop_t;

typedef struct {
    sentry_stop_t e[SENTRY_STOPPED];
} sentry_stoplist_t;

/* Records a stop until until_ns; a pid already listed gets the later time.
 * false when the list is full (the stop must not be made). */
bool sentry_stop_add(sentry_stoplist_t *l, int32_t pid, const char *sec_type, uint64_t until_ns);
/* Moves up to max entries whose time has come into out; returns how many.
 * now_ns UINT64_MAX takes them all (at shutdown, every stop is undone). */
uint32_t sentry_stop_due(sentry_stoplist_t *l, uint64_t now_ns, sentry_stop_t *out, uint32_t max);
/* Takes pid off the list: its stop was not made. */
void sentry_stop_remove(sentry_stoplist_t *l, int32_t pid);

/* ---- files ---- */

/* The boot counter in dir/boot: one decimal number and a newline. dir must
 * be a directory of this user with no group or other access; it is opened
 * once and every file is reached through that handle, so the directory
 * cannot be swapped after the check. A missing file is boot 0. The file is
 * replaced with the next number (written, synced, renamed, directory
 * synced) and *boot is that number. GB_EPERM: dir is not
 * private; GB_EINVAL: the file is not a number as written (sentryd will not
 * start: a damaged counter is not guessed at); GB_EFULL: the counter is at
 * its end; GB_EBUSY: an I/O error. */
gb_status_t sentry_boot_next(const char *dir, uint32_t *boot);

/* The baseline file: a regular file, at most SENTRY_BASE_FILE_MAX bytes,
 * through sentry_baseline_parse. GB_EFULL when larger. */
#define SENTRY_BASE_FILE_MAX 16384u
gb_status_t sentry_baseline_load(const char *path, sentry_baseline_t *b, uint32_t *bad_line);

/* ---- command line ----
 *   sentryd -b <baseline file> -s <state dir> -f <F events/s> [-B <buffers>]
 * -b, -s and -f are required and given once; F is 1..1000000 (tab 6: set
 * from the benchmark, never a built-in value). -B is for testing only
 * (scenario S6): it starts libsecpolev with fewer buffers than
 * SENTRY_SECPOLEV_BUFFERS, so a flood makes it drop events. It can only
 * lower the count (1..SENTRY_SECPOLEV_BUFFERS); 0 means the default. */
typedef struct {
    const char *baseline;
    const char *state_dir;
    uint32_t flood_per_sec;
    uint32_t buffers; /* 0: SENTRY_SECPOLEV_BUFFERS */
} sentry_args_t;

/* 0, or -1 for a usage error */
int sentry_args_parse(int argc, char *const *argv, sentry_args_t *a);

#endif /* SENTRYD_GLUE_H */
