/*
 * sentryd.h - sentryd core: rule engine and response ladder (M8, tab 6) and
 * the monitor's own health (M9, tab 4).
 *
 * The core sees only normalized inputs (sentry_in_t) and the devctls of
 * tab 3 (sentry_handle). The QNX side turns libsecpolev events, procmgr
 * create and death pulses, the libsecpolev drop counter and introspection
 * snapshots into these inputs (spike S2 showed libsecpolev reports custom
 * checks, channel-connect and POSIX denials). The core decides which rule fires, writes the audit
 * records and asks the QNX side to act.
 *
 * M8: rules R01-R07 and R09-R12 (R08 dropped with the dumper).
 * M9: the health states HEALTHY, SUSPECT, BLIND and GAP; R13 (canary
 * missed), R14 (trace busy or monitoring ended); recovery; for R12 the list
 * of processes started or ended in the gap and L2 on the suspected flooder;
 * VAULT_HEARTBEAT every period; SENTRY_STATUS.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef SENTRYD_H
#define SENTRYD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "gbproto.h"

/* ---- tab 6 parameters ---- */
#define SENTRY_SEC_NS          1000000000ull
#define SENTRY_PROBE_COUNT     5u                    /* R10: denials from one process ... */
#define SENTRY_PROBE_WINDOW_NS (10u * SENTRY_SEC_NS) /* ... within 10 s */
#define SENTRY_FLOOD_SECONDS   2u                    /* R11: above F for 2 s in a row */
#define SENTRY_MISSES_BLIND    2u                    /* R13: consecutive misses to BLIND (SR-08) */
#define SENTRY_RECOVER_TICKS   10u                   /* good periods, no new drops, to HEALTHY */

/* Flapping: this many single misses (SUSPECT) within this many periods is
 * BLIND too, so a monitor that loses every other canary cannot stay up. */
#define SENTRY_SUSPECT_LIMIT   3u
#define SENTRY_SUSPECT_PERIODS 10u

/* A canary event may come this fraction of P late before the period counts
 * as missed: canaryd's jitter (UT-M7-01 allows 10%) plus libsecpolev's
 * delivery. A period is missed once the last canary event is more than
 * P + grace old; BLIND comes at 2 P + grace, when the QNX side sleeps to
 * sentry_next_wake(). grace = 3 P / 5: 300 ms at P = 500 ms. S2 round 3
 * measured libsecpolev's delivery at up to 277 ms under load, past the
 * earlier P / 4 (125 ms). */
#define SENTRY_GRACE_NUM 3u
#define SENTRY_GRACE_DEN 5u
_Static_assert(SENTRY_GRACE_NUM < SENTRY_GRACE_DEN, "the grace must stay under one period");

/* Recovery counts canary events at least P - P / 4 apart by their own
 * times (canaryd's jitter; UT-M7-01 allows 10%). */
#define SENTRY_SPACING_DIV 4u

/* What the QNX side passes to secpolev_init() (tab 6, decided Dec 7 from
 * spike S2). An event must reach sentryd within the grace, 300 ms at
 * P = 500 ms. Round 2 measured 224 ms with a 100 ms flush, and lost events
 * with 4 buffers and a 20 ms flush; S2 round 3 measured 92 to 277 ms with
 * these values. */
#define SENTRY_SECPOLEV_BUFFERS  16u
#define SENTRY_SECPOLEV_FLUSH_MS 50u
_Static_assert((uint64_t)SENTRY_SECPOLEV_FLUSH_MS * 1000000u <
                   GB_PERIOD_NS * SENTRY_GRACE_NUM / SENTRY_GRACE_DEN,
               "libsecpolev must flush well inside the canary grace");

/* Records of severity MEDIUM or lower are capped per process per second, so
 * a flood of denials cannot flood the audit log. The rest are counted and
 * logged as one EV_REPORT_DROPPED. HIGH and CRITICAL are never capped. */
#define SENTRY_LOW_PER_SEC 10u

#define SENTRY_PROCS    64u   /* processes tracked at once (R10, record cap, R11 target) */
#define SENTRY_TYPES    32u   /* security types tracked at once (R11, flooder ranking) */
#define SENTRY_QUEUE    4096u /* records held while auditd is unreachable (tab 4) */
#define SENTRY_PROC_LOG 256u  /* recent process creates and deaths (gap listing) */
#define SENTRY_GAP_LIST 64u   /* listed per gap from pulses; as many again from snapshots */
#define SENTRY_SNAP_MAX 512u  /* processes per introspection snapshot */

/* Drop gaps (R12). While a gap is open, further rises of the counter extend
 * it: no new lockdown, at most one EV_DROP_GAP record per second. The
 * flooder is the app type above F events/s over the 2 whole seconds before
 * the gap; up to 8 of its busiest processes get L2, none more than once in
 * 5 s (the length of an L2 stop). */
#define SENTRY_GAP_RECORD_NS SENTRY_SEC_NS
#define SENTRY_FLOOD_WINDOW  2u
#define SENTRY_FLOOD_TARGETS 8u
#define SENTRY_THROTTLE_NS   (5u * SENTRY_SEC_NS)

/* An input stamped more than this after the last tick is taken as stamped
 * at last tick + this, so one bad timestamp cannot stop the clock. */
#define SENTRY_FUTURE_NS (5u * SENTRY_SEC_NS)

/* Baseline (tab 6 "Expected behaviour"): policy/sentry_baseline.conf. */
#define SENTRY_BASE_MAX 32u
/* R09: SLM restarts a dead service at most 5 times a minute (-R 5/min,
 * image/snippets/ifs_start.~30.builtin). The fifth death of one service
 * type within a minute raises EV_RESTART_LIMIT: one more and SLM leaves it
 * stopped. */
#define SENTRY_RESTART_LIMIT     5u
#define SENTRY_RESTART_WINDOW_NS (60u * SENTRY_SEC_NS)

/* Security types the rules name (tab 5). Ability names as libsecpolev
 * reports them: spike S2 saw "trace" and "prot_exec"; "untrusted_exec" is
 * as tab 6 writes it and is not yet seen (no pathtrust in the S2 image). */
#define SENTRY_TYPE_SELF      "sentryd_t"
#define SENTRY_TYPE_KEYD      "keyd_t"
#define SENTRY_TYPE_AUDITD    "auditd_t"
#define SENTRY_TYPE_CANARY    "canaryd_t"
#define SENTRY_TYPE_UNTRUSTED "untrusted_app_t"
#define SENTRY_TEST_TYPE      "test_t" /* only in a test image's policy */
#define SENTRY_ABILITY_TRACE  "trace"
#define SENTRY_ABILITY_UEXEC  "untrusted_exec"
#define SENTRY_ABILITY_PEXEC  "prot_exec"

/* Response ladder (tab 6). */
enum sentry_level {
    SENTRY_L0_LOG = 0,
    SENTRY_L1_ALERT,
    SENTRY_L2_THROTTLE,
    SENTRY_L3_CONTAIN,
    SENTRY_L4_LOCKDOWN
};

/* Normalized input kinds. */
enum sentry_in_kind {
    SENTRY_IN_ABILITY = 1, /* libsecpolev ability event: what = ability name */
    SENTRY_IN_PATH,        /* libsecpolev path attach event: what = path */
    SENTRY_IN_PROC_CREATE, /* procmgr create pulse */
    SENTRY_IN_PROC_DEATH,  /* procmgr death pulse */
    SENTRY_IN_REPORT,      /* SENTRY_REPORT from keyd or vaultd, already through gbrm_validate */
    SENTRY_IN_DROPS,       /* secpolev_get_dropped_count() after a batch */
    /* The canary's event as libsecpolev delivered it (sec_type canaryd_t):
     * the check sentryd runs on each SENTRY_CANARY_TICK, which spike S2
     * showed is reported (an ability canaryd is denied on purpose would do
     * too). Only this proves the trace is alive. */
    SENTRY_IN_CANARY,
    SENTRY_IN_MONITOR_DOWN, /* SECPOLEV_EVENT_END while running: what = reason */
    /* A devctl on sentryd's own paths that libgbrm refused at step 3 or
     * later, or that failed the canary's permission check, or a canary
     * tick check from the wrong type or on the wrong object: what = what
     * was refused, as the record says it. Tab 3 has keyd and vaultd report
     * such refusals to sentryd; sentryd's own go straight to its rules
     * (R01, R10). */
    SENTRY_IN_REFUSED,
    /* The QNX side lost part of its view: an introspection snapshot that
     * could not be read whole, or a full pid table that pushed entries out.
     * what = which. A HIGH record, so the gap in what sentryd knows is
     * never silent. */
    SENTRY_IN_DEGRADED,
    SENTRY_IN_KIND_LAST = SENTRY_IN_DEGRADED
};

/* A vaultd report of EV_VAULT_ACCESS_DENIED carries the refused devctl
 * subtype in aux[SENTRY_AUX_SUB] (0 when a data request was refused by the
 * class permission) and the path it came on (enum gb_path) in
 * aux[SENTRY_AUX_PATH]. An admin subtype on GB_PATH_VAULT_ADMIN from anyone
 * but keyd_t or sentryd_t fires R05. Proposed for tab 3; vaultd's resource
 * manager must fill these, with the caller's pid and security type. */
#define SENTRY_AUX_SUB   0u
#define SENTRY_AUX_PATH  1u
#define SENTRY_AUX_LEVEL 0u /* EV_RESPONSE records: the ladder level in aux[0] */

typedef struct {
    uint32_t kind;    /* enum sentry_in_kind */
    uint64_t time_ns; /* CLOCK_MONOTONIC */
    int32_t pid;      /* the process the event is about; 0 when unknown */
    char proc_name[GB_MAX_NAME];
    char sec_type[GB_MAX_NAME]; /* "" when unknown */
    char what[GB_MAX_NAME];     /* ABILITY: ability; PATH: path; MONITOR_DOWN, DEGRADED: reason;
                                 * REFUSED: what was refused */
    bool denied;                /* ABILITY and PATH */
    uint64_t dropped_total;     /* DROPS */
    gb_event_t report;          /* REPORT: pid and sec_type are the caller keyd or vaultd saw */
} sentry_in_t;

/* One process in an introspection snapshot (tab 4: every 5 P). */
typedef struct {
    int32_t pid;
    char sec_type[GB_MAX_NAME];
    char proc_name[GB_MAX_NAME];
} sentry_snap_ent_t;

typedef struct {
    char start[SENTRY_BASE_MAX][GB_MAX_NAME]; /* types started at boot */
    uint32_t n_start;
    char app[SENTRY_BASE_MAX][GB_MAX_NAME]; /* app types with vault grants */
    uint32_t n_app;
    char service[SENTRY_BASE_MAX][GB_MAX_NAME]; /* Glovebox service types */
    uint32_t n_service;
} sentry_baseline_t;

/* Strict parser for policy/sentry_baseline.conf. One entry per line:
 *   start <type> | app <type> | service <type>
 * with exactly one space; '#' starts a comment line; blank lines are
 * allowed. A type is [a-z0-9_]+ ending in "_t", shorter than GB_MAX_NAME.
 * Refused, with the 1-based line in *bad_line: an unknown keyword, a bad
 * type, a type listed twice (in one list or in two), too many entries, a
 * NUL or CR byte, sentryd_t or untrusted_app_t as an app or start type,
 * untrusted_app_t as a service, or no service at all. */
gb_status_t sentry_baseline_parse(sentry_baseline_t *b, const char *text, size_t len,
                                  uint32_t *bad_line);

typedef struct {
    /* AUDIT_APPEND. On GB_OK *seq is the record's audit seq. GB_EINVAL and
     * GB_EPERM mean auditd refused the record: it is dropped and counted.
     * Anything else means auditd was not reachable: it is queued and
     * retried. */
    gb_status_t (*append)(void *ctx, const gb_event_t *e, uint64_t *seq);
    /* VAULT_LOCKDOWN with the rule id as reason, sent before the alert is
     * logged (event_seq 0). Retried on every tick until it succeeds. */
    gb_status_t (*lockdown)(void *ctx, uint32_t reason, uint64_t event_seq);
    /* L2 (throttle) or L3 (kill) one process. Called only for app types.
     * GB_ENOENT: the process no longer exists (logged as already gone, no
     * lockdown); any other failure of an L3 locks the vaults. */
    gb_status_t (*act)(void *ctx, uint32_t level, int32_t pid, const char *sec_type);
    /* VAULT_HEARTBEAT, once per tick. */
    gb_status_t (*heartbeat)(void *ctx, const gb_heartbeat_t *hb);
    /* secpolev_init(): GB_OK once libsecpolev is running; anything else
     * (GB_EBUSY: the trace is taken) means it is not. Called by sentry_init
     * and on every tick while the monitor is not running. */
    gb_status_t (*monitor_start)(void *ctx);
    /* SUSPECT: flush libsecpolev's buffers so a late event comes out. */
    void (*monitor_flush)(void *ctx);
    void *ctx;
    uint32_t boot;          /* boot counter for records */
    uint32_t flood_per_sec; /* F (tab 6), set from the benchmark; > 0 */
    uint64_t period_ns;     /* P: GB_PERIOD_NS (within GB_PERIOD_MIN_NS..MAX_NS) */
    sentry_baseline_t baseline;
} sentry_env_t;

typedef struct {
    bool used;
    int32_t pid;
    char sec_type[GB_MAX_NAME];
    uint64_t last_ns;
    uint64_t deny_ns[SENTRY_PROBE_COUNT]; /* R10: last denials, ring */
    uint32_t deny_next, deny_n;
    uint64_t cap_start; /* record cap: start of this process's current second */
    uint32_t cap_count;
    uint32_t suppressed;
    uint64_t ev_start; /* R11: this process's events in its current second */
    uint32_t ev_count;
    uint64_t sec_no[4]; /* events per whole second (second number + 1; 0 = empty) */
    uint32_t sec_cnt[4];
    uint64_t throttled_ns; /* last L2 on it (0 = never) */
} sentry_proc_t;

typedef struct {
    bool used;
    char sec_type[GB_MAX_NAME];
    uint64_t last_ns;
    uint64_t start; /* current one-second bucket */
    uint32_t count;
    uint32_t streak;    /* consecutive full seconds above F */
    uint64_t sec_no[4]; /* events per whole second, as in sentry_proc_t (flooder ranking) */
    uint32_t sec_cnt[4];
} sentry_rate_t;

typedef struct {
    uint64_t time_ns; /* the pulse's own time */
    int32_t pid;
    bool create; /* false: death */
    char sec_type[GB_MAX_NAME];
    char proc_name[GB_MAX_NAME];
} sentry_proc_ev_t;

/* Not thread-safe: sentryd's rules thread (T4) owns one instance and makes
 * every call on it. Large: keep it static, never on the stack. */
typedef struct {
    sentry_env_t env;
    bool ready;
    uint64_t now_ns;         /* latest time seen; inputs never move it back */
    uint64_t drops_total;    /* last drop counter seen */
    uint64_t drops_check_ns; /* time of the last drop counter reading */
    uint64_t tick_ns;        /* time of the last tick (0 before the first) */
    sentry_proc_t procs[SENTRY_PROCS];
    sentry_rate_t rates[SENTRY_TYPES];
    gb_event_t queue[SENTRY_QUEUE];
    uint32_t q_head, q_len;
    uint64_t q_lost;  /* records dropped because the queue was full */
    uint64_t refused; /* records auditd refused (not busy: refused) */
    uint64_t evicted; /* process histories dropped from a full table */
    bool lockdown_pending;
    uint32_t lockdown_reason;
    uint32_t lockdown_sev;
    uint32_t lockdowns; /* VAULT_LOCKDOWN calls that succeeded */
    uint32_t alerts;    /* HIGH and CRITICAL alerts raised */
    uint32_t bad_inputs;
    /* R09: own times of each baseline service type's last deaths, ring */
    uint64_t svc_death_ns[SENTRY_BASE_MAX][SENTRY_RESTART_LIMIT];
    uint32_t svc_death_next[SENTRY_BASE_MAX], svc_death_n[SENTRY_BASE_MAX];

    /* ---- M9: monitor health ---- */
    uint32_t state;           /* GB_MON_*; BLIND until the canary is seen 10 times */
    bool monitor_up;          /* libsecpolev running */
    bool monitor_alerted;     /* R14 raised for the current outage */
    bool canary_seen;         /* a canary event since the last start or outage */
    uint64_t canary_ns;       /* own time of the last canary event */
    uint64_t canary_count_ns; /* own time of the last one counted toward recovery */
    uint64_t wait_ns;         /* waiting for the first canary event since this time */
    bool silence_alerted;     /* R13 raised for the current silence */
    uint32_t good_run;        /* consecutive good periods (recovery) */
    uint64_t suspect_ns[SENTRY_SUSPECT_LIMIT]; /* last SUSPECT entries, ring */
    uint32_t suspect_next, suspect_n;
    uint64_t tick_seq;   /* last SENTRY_CANARY_TICK seq accepted */
    uint64_t tick_at_ns; /* when it arrived */
    uint64_t hb_seq;
    bool hb_failing;
    sentry_proc_ev_t plog[SENTRY_PROC_LOG];
    uint32_t plog_next, plog_n;
    uint64_t plog_lost_ns; /* own time of the newest event pushed out of the log */
    /* the open drop gap (state GAP) */
    bool gap_open;
    uint64_t gap_from_ns, gap_to_ns;
    uint64_t gap_rec_ns;   /* last EV_DROP_GAP record of this gap */
    uint64_t gap_flood_ns; /* last flooder check of this gap */
    bool gap_lost_noted;
    sentry_proc_ev_t gap_seen[2u * SENTRY_GAP_LIST]; /* listed for this gap */
    uint32_t gap_n;
    uint32_t gap_pulse_n, gap_snap_n; /* listed from each source (budget each) */
    uint32_t gap_over;
    bool gap_snap_pending; /* diff the next snapshot with the one before the gap */
    sentry_snap_ent_t snap[2][SENTRY_SNAP_MAX];
    uint32_t snap_n[2];
    uint32_t snap_new; /* index of the newest snapshot */
    uint32_t snaps;    /* snapshots taken (0, 1, 2+) */
} sentry_t;

/* GB_EINVAL when a callback is missing, F is 0, P is out of range, or the baseline lists
 * no service or holds an entry that is not NUL-terminated. Starts
 * libsecpolev through monitor_start. The state starts as BLIND (no alert):
 * the monitor proves itself before any login (10 good periods). */
gb_status_t sentry_init(sentry_t *s, const sentry_env_t *env);

/* One normalized input. GB_EINVAL (counted, nothing else done) for an input
 * that is not well formed. */
gb_status_t sentry_input(sentry_t *s, const sentry_in_t *in);

/* When the QNX side should next call sentry_tick: the next period, or
 * sooner if a canary deadline (SUSPECT, BLIND) falls before it. Sleeping to
 * this time is what keeps BLIND at 2 P + grace after the last canary. */
uint64_t sentry_next_wake(const sentry_t *s);

/* Every period P (T3), or at sentry_next_wake(): judge the canary, restart libsecpolev if it is
 * down, send VAULT_HEARTBEAT, retry a pending lockdown and queued records, log record-cap summaries
 * that are a second old, and close R11 buckets. */
void sentry_tick(sentry_t *s, uint64_t now_ns);

/* An introspection snapshot (every 5 P). After a drop gap, the first new
 * snapshot is compared with the one before it, and processes that appeared
 * or went away are listed with the gap. GB_EINVAL for more than
 * SENTRY_SNAP_MAX entries, a negative pid or a string without a NUL. */
gb_status_t sentry_snapshot(sentry_t *s, const sentry_snap_ent_t *list, uint32_t n,
                            uint64_t now_ns);

/* What SENTRY_STATUS reports. alerts_open counts HIGH and CRITICAL alerts
 * raised since sentryd started (it cannot see when one is dealt with).
 * lockdown is 1 once sentryd has asked for LOCKDOWN (sent or still pending)
 * since it started. */
void sentry_status(const sentry_t *s, gb_sentry_status_t *st);

/* Step 6 for SENTRY_STATUS, SENTRY_REPORT and SENTRY_CANARY_TICK, after
 * gbrm_validate. A tick's seq must be above the last one accepted (canaryd
 * derives it from CLOCK_MONOTONIC, so it keeps rising across restarts). The
 * return value is the command's status; rep is filled for every command. */
gb_status_t sentry_handle(sentry_t *s, uint8_t sub, const gb_msg_t *req, gb_msg_t *rep,
                          uint64_t now_ns);

#endif /* SENTRYD_H */
