/*
 * s2reader.c - spike S2 test reader. Starts libsecpolev and prints every
 * security-policy event with all of its fields, how long it took to arrive
 * and the drop counter, so the S2 rows of the testing doc can be answered.
 *
 * Needs the trace ability (type s2reader_t in s2.policy).
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "s2common.h"

#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <secpol/secpolev.h>
#include <sys/neutrino.h>
#include <sys/syspage.h>

#define MAX_SAMPLES 1000u
/* the first events after start-up, reported apart in the STEADY line */
#define STARTUP_EVENTS 3u

enum kind_bit {
    K_ABILITY = 1u << 0,
    K_ATTACH = 1u << 1,
    K_LINK = 1u << 2,
    K_CUSTOM = 1u << 3,
};

struct opts {
    unsigned long buffers;     /* -b: 16 KB kernel buffers per CPU, at least 2 */
    unsigned long flush_ms;    /* -f: libsecpolev's own flush interval, 0 = off */
    unsigned long force_ms;    /* -F: call secpolev_flush() this often, 0 = off */
    unsigned long max_events;  /* -n: stop after this many shown events */
    unsigned long seconds;     /* -d: stop after this many seconds */
    unsigned long lat_samples; /* -l: stop after this many delays of shown, denied events */
    const char *type;          /* -t: show only events of processes of this type */
    const char *ability;       /* -a: show only ability events with this name */
    long pid;                  /* -p: show only events of this process; -1 = all */
    unsigned kinds;            /* -k: show only these kinds; 0 = all */
    bool denied_only;          /* -D: show only denied events */
    bool quiet;                /* -q: no per-event lines */
    bool flush_on_signal;      /* -S: call secpolev_flush() on each SIGUSR1 (sentryd flushes after each canary check) */
};

static struct opts g_opt = {.buffers = 4, .flush_ms = 100, .pid = -1};
static atomic_bool g_stop;
static atomic_bool g_stop_asked;
static pthread_t g_flusher;
static bool g_flusher_on;

static void usage(void)
{
    fputs("usage: s2reader [-b buffers] [-f flush_ms] [-F force_flush_ms] [-n events]\n"
          "                [-d seconds] [-l latency_samples] [-t type] [-p pid]\n"
          "                [-a ability] [-k kind]... [-D] [-q] [-S]\n"
          "  kind: ability, attach, link or custom\n",
          stderr);
}

static int parse(int argc, char **argv)
{
    int c;
    unsigned long v;
    while ((c = getopt(argc, argv, "b:f:F:n:d:l:t:a:p:k:DqS")) != -1) {
        switch (c) {
        case 'b':
            if (s2_parse_uint(optarg, 4096, &v) != 0 || v < 2)
                return -1;
            g_opt.buffers = v;
            break;
        case 'f':
            if (s2_parse_uint(optarg, 60000, &g_opt.flush_ms) != 0)
                return -1;
            break;
        case 'F':
            if (s2_parse_uint(optarg, 60000, &g_opt.force_ms) != 0)
                return -1;
            break;
        case 'n':
            if (s2_parse_uint(optarg, 100000000, &g_opt.max_events) != 0)
                return -1;
            break;
        case 'd':
            if (s2_parse_uint(optarg, 86400, &g_opt.seconds) != 0)
                return -1;
            break;
        case 'l':
            if (s2_parse_uint(optarg, MAX_SAMPLES, &g_opt.lat_samples) != 0)
                return -1;
            break;
        case 't':
            g_opt.type = optarg;
            break;
        case 'a':
            g_opt.ability = optarg;
            break;
        case 'p':
            if (s2_parse_uint(optarg, INT_MAX, &v) != 0)
                return -1;
            g_opt.pid = (long)v;
            break;
        case 'D':
            g_opt.denied_only = true;
            break;
        case 'k':
            if (strcmp(optarg, "ability") == 0)
                g_opt.kinds |= K_ABILITY;
            else if (strcmp(optarg, "attach") == 0)
                g_opt.kinds |= K_ATTACH;
            else if (strcmp(optarg, "link") == 0)
                g_opt.kinds |= K_LINK;
            else if (strcmp(optarg, "custom") == 0)
                g_opt.kinds |= K_CUSTOM;
            else
                return -1;
            break;
        case 'q':
            g_opt.quiet = true;
            break;
        case 'S':
            g_opt.flush_on_signal = true;
            break;
        default:
            return -1;
        }
    }
    return optind == argc ? 0 : -1;
}

/* Asks the stopper thread to end monitoring. Safe to call more than once. */
static void ask_stop(void)
{
    if (!atomic_exchange(&g_stop_asked, true))
        (void)kill(getpid(), SIGTERM);
}

/* Calls secpolev_flush() every -F ms, as sentryd could on each tick. */
static void *flusher(void *arg)
{
    (void)arg;
    while (!atomic_load(&g_stop)) {
        s2_sleep_ms(g_opt.force_ms);
        if (atomic_load(&g_stop))
            break;
        (void)secpolev_flush();
    }
    return NULL;
}

/* -S: flushes as soon as SIGUSR1 comes, as sentryd does right after the
 * permission check that makes each canary event. */
static sigset_t g_usr1;
static pthread_t g_sigflusher;
static bool g_sigflusher_on;

static void *sigflusher(void *arg)
{
    (void)arg;
    while (!atomic_load(&g_stop)) {
        int sig = 0;
        struct timespec ts = {.tv_sec = 0, .tv_nsec = 200000000L};
        sig = sigtimedwait(&g_usr1, NULL, &ts);
        if (sig == SIGUSR1 && !atomic_load(&g_stop))
            (void)secpolev_flush();
    }
    return NULL;
}

/* Waits for Ctrl-C, SIGTERM or the -d time, then shuts libsecpolev down
 * from this thread, so the main thread's secpolev_wait_event() returns
 * SECPOLEV_EVENT_END. */
static void *stopper(void *arg)
{
    sigset_t *set = arg;
    if (g_opt.seconds > 0) {
        uint64_t end = s2_now_us() + g_opt.seconds * 1000000u;
        for (;;) {
            uint64_t now = s2_now_us();
            if (now >= end)
                break;
            uint64_t left = end - now;
            struct timespec ts = {.tv_sec = (time_t)(left / 1000000u),
                                  .tv_nsec = (long)(left % 1000000u) * 1000L};
            if (sigtimedwait(set, NULL, &ts) != -1 || errno == EAGAIN)
                break;
        }
    } else {
        int sig;
        while (sigwait(set, &sig) != 0) {
        }
    }
    atomic_store(&g_stop, true);
    if (g_flusher_on)
        (void)pthread_join(g_flusher, NULL);
    if (g_sigflusher_on)
        (void)pthread_join(g_sigflusher, NULL);
    if (secpolev_shutdown(SECPOLEV_SHUTDOWN_NOWAIT) != 0) {
        int e = errno;
        printf("SHUTDOWN result=fail");
        s2_put_errno(stdout, e);
        putchar('\n');
    }
    return NULL;
}

static const char *kind_name(secpolev_event_type_t t, unsigned *bit)
{
    switch (t) {
    case SECPOLEV_EVENT_ABILITY_TEST:
        *bit = K_ABILITY;
        return "ability";
    case SECPOLEV_EVENT_PATH_ATTACH:
        *bit = K_ATTACH;
        return "attach";
    case SECPOLEV_EVENT_PATH_LINK:
        *bit = K_LINK;
        return "link";
    case SECPOLEV_EVENT_CUSTOM_PERM:
        *bit = K_CUSTOM;
        return "custom";
    default:
        *bit = 0;
        return "other";
    }
}

static const char *path_status(secpolev_path_event_status_t s)
{
    switch (s) {
    case SECPOLEV_PATH_EVENT_OK:
        return "ok";
    case SECPOLEV_PATH_EVENT_CONFLICT:
        return "conflict";
    case SECPOLEV_PATH_EVENT_BAD_OP:
        return "bad_op";
    case SECPOLEV_PATH_EVENT_NO_RULE:
        return "no_rule";
    default:
        return "unknown";
    }
}

/* An ability event's details, read once so the -a filter and the printed
 * line use the same values. The name is valid until the next
 * secpolev_wait_event(). */
struct ability {
    bool ok;
    int err;
    unsigned id, flags;
    const char *name;
    uint64_t start, end;
};

static void put_ability(const struct ability *ab)
{
    if (!ab->ok) {
        fputs(" ability_err=1", stdout);
        s2_put_errno(stdout, ab->err);
        return;
    }
    printf(" ability_id=%u ability=", ab->id);
    s2_put_str(stdout, ab->name);
    printf(" ability_flags=0x%x%s%s%s start=0x%" PRIx64 " end=0x%" PRIx64, ab->flags,
           (ab->flags & SECPOLEV_ABILITY_STATIC) != 0 ? ",static" : "",
           (ab->flags & SECPOLEV_ABILITY_RANGED) != 0 ? ",ranged" : "",
           (ab->flags & SECPOLEV_ABILITY_ROOT) != 0 ? ",root" : ",nonroot", ab->start, ab->end);
}

/* The fields only one kind of event has; strings are valid until the next
 * secpolev_wait_event(), so they are printed here and not kept. */
static void put_kind_fields(secpolev_event_type_t t, const struct ability *ab)
{
    if (t == SECPOLEV_EVENT_ABILITY_TEST) {
        put_ability(ab);
    } else if (t == SECPOLEV_EVENT_PATH_ATTACH || t == SECPOLEV_EVENT_PATH_LINK) {
        const char *path = NULL;
        secpolev_path_event_status_t st = SECPOLEV_PATH_EVENT_UNKNOWN;
        if (secpolev_get_path_info(&path, &st) != 0) {
            int e = errno;
            fputs(" path_err=1", stdout);
            s2_put_errno(stdout, e);
            return;
        }
        fputs(" path=", stdout);
        s2_put_str(stdout, path);
        printf(" path_status=%s", path_status(st));
    } else if (t == SECPOLEV_EVENT_CUSTOM_PERM) {
        const char *cls = NULL, *perm = NULL, *otype = NULL;
        if (secpolev_get_custom_perm_info(&cls, &perm, &otype) != 0) {
            int e = errno;
            fputs(" custom_err=1", stdout);
            s2_put_errno(stdout, e);
            return;
        }
        fputs(" class=", stdout);
        s2_put_str(stdout, cls);
        fputs(" perm=", stdout);
        s2_put_str(stdout, perm);
        fputs(" otype=", stdout);
        s2_put_str(stdout, otype);
    } else {
        printf(" raw_type=%d", (int)t);
    }
}

struct counts {
    uint64_t events, ability, attach, link, custom, other, denied, shown;
    uint64_t dropped_init, dropped_last;
};

static void put_ms(const char *label, uint64_t us)
{
    printf(" %s=%" PRIu64 ".%03" PRIu64, label, us / 1000u, us % 1000u);
}

static void put_summary(const struct counts *n, const uint64_t *lat, size_t nlat)
{
    printf("SUM events=%" PRIu64 " ability=%" PRIu64 " attach=%" PRIu64 " link=%" PRIu64
           " custom=%" PRIu64 " other=%" PRIu64 " denied=%" PRIu64 " shown=%" PRIu64
           " dropped_at_init=%" PRIu64 " dropped_last=%" PRIu64 "\n",
           n->events, n->ability, n->attach, n->link, n->custom, n->other, n->denied, n->shown,
           n->dropped_init, n->dropped_last);
    if (g_opt.lat_samples > 0) {
        uint64_t sorted[MAX_SAMPLES];
        memcpy(sorted, lat, nlat * sizeof lat[0]);
        uint64_t med = s2_median(sorted, nlat);
        printf("LAT n=%zu wanted=%lu", nlat, g_opt.lat_samples);
        put_ms("min_ms", nlat > 0 ? sorted[0] : 0);
        put_ms("median_ms", med);
        put_ms("max_ms", nlat > 0 ? sorted[nlat - 1u] : 0);
        putchar('\n');
        /* the five slowest, with their place in the run (1 = first) */
        bool taken[MAX_SAMPLES] = {false};
        printf("WORST");
        for (int w = 0; w < 5 && (size_t)w < nlat; w++) {
            size_t bi = 0;
            bool any = false;
            for (size_t i = 0; i < nlat; i++)
                if (!taken[i] && (!any || lat[i] > lat[bi])) {
                    bi = i;
                    any = true;
                }
            taken[bi] = true;
            printf(" #%zu=%" PRIu64 ".%03" PRIu64, bi + 1u, lat[bi] / 1000u, lat[bi] % 1000u);
        }
        size_t over = 0;
        for (size_t i = 0; i < nlat; i++)
            over += lat[i] > 150000u;
        printf(" over_150ms=%zu\n", over);
        /* after start-up: sentryd starts BLIND, so its first events only have to
         * meet the start-up deadline; the rest must meet the canary grace */
        uint64_t smax = 0, steady_max = 0;
        for (size_t i = 0; i < nlat; i++) {
            if (i < STARTUP_EVENTS) {
                if (lat[i] > smax)
                    smax = lat[i];
            } else if (lat[i] > steady_max) {
                steady_max = lat[i];
            }
        }
        printf("STEADY from=#%zu n=%zu", (size_t)STARTUP_EVENTS + 1u,
               nlat > STARTUP_EVENTS ? nlat - STARTUP_EVENTS : 0u);
        put_ms("max_ms", steady_max);
        put_ms("startup_max_ms", smax);
        putchar('\n');
    }
}

static bool shown(unsigned bit, bool denied, pid_t pid, const char *ptype, const struct ability *ab)
{
    if (g_opt.kinds != 0 && (g_opt.kinds & bit) == 0)
        return false;
    if (g_opt.denied_only && !denied)
        return false;
    if (g_opt.pid >= 0 && (long)pid != g_opt.pid)
        return false;
    if (g_opt.type != NULL && (ptype == NULL || strcmp(ptype, g_opt.type) != 0))
        return false;
    if (g_opt.ability != NULL &&
        (bit != K_ABILITY || !ab->ok || ab->name == NULL || strcmp(ab->name, g_opt.ability) != 0))
        return false;
    return true;
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (parse(argc, argv) != 0) {
        usage();
        return 1;
    }

    /* Ctrl-C and SIGTERM go to the stopper thread only. */
    static sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGINT);
    sigaddset(&set, SIGTERM);
    if (pthread_sigmask(SIG_BLOCK, &set, NULL) != 0) {
        puts("INIT result=fail step=sigmask");
        return 2;
    }
    sigemptyset(&g_usr1);
    sigaddset(&g_usr1, SIGUSR1);
    if (pthread_sigmask(SIG_BLOCK, &g_usr1, NULL) != 0) {
        puts("INIT result=fail step=sigmask_usr1");
        return 2;
    }

    uint64_t cps = SYSPAGE_ENTRY(qtime)->cycles_per_sec;
    if (secpolev_init(0, (unsigned)g_opt.buffers, (unsigned)g_opt.flush_ms) != 0) {
        int e = errno;
        printf("INIT result=fail step=secpolev_init");
        s2_put_errno(stdout, e);
        putchar('\n');
        return 2;
    }
    struct counts n = {0};
    n.dropped_init = secpolev_get_dropped_count();
    n.dropped_last = n.dropped_init;
    printf("INIT result=ok pid=%d mono_us=%" PRIu64 " buffers=%lu flush_ms=%lu force_flush_ms=%lu"
           " cycles_per_sec=%" PRIu64 " dropped=%" PRIu64 " flush_on_signal=%d\n",
           (int)getpid(), s2_now_us(), g_opt.buffers, g_opt.flush_ms, g_opt.force_ms, cps,
           n.dropped_init, g_opt.flush_on_signal ? 1 : 0);
    if (g_opt.flush_on_signal) {
        if (pthread_create(&g_sigflusher, NULL, sigflusher, NULL) != 0) {
            puts("INIT result=fail step=sigflusher_thread");
            (void)secpolev_shutdown(SECPOLEV_SHUTDOWN_IMMEDIATE);
            return 2;
        }
        g_sigflusher_on = true;
    }

    if (g_opt.force_ms > 0) {
        if (pthread_create(&g_flusher, NULL, flusher, NULL) != 0) {
            puts("INIT result=fail step=flusher_thread");
            (void)secpolev_shutdown(SECPOLEV_SHUTDOWN_IMMEDIATE);
            return 2;
        }
        g_flusher_on = true;
    }
    pthread_t stop_thread;
    if (pthread_create(&stop_thread, NULL, stopper, &set) != 0) {
        puts("INIT result=fail step=stopper_thread");
        atomic_store(&g_stop, true);
        if (g_flusher_on)
            (void)pthread_join(g_flusher, NULL);
        (void)secpolev_shutdown(SECPOLEV_SHUTDOWN_IMMEDIATE);
        return 2;
    }

    static uint64_t lat[MAX_SAMPLES];
    size_t nlat = 0;
    int rc = 0;
    for (;;) {
        unsigned flags = 0;
        secpolev_event_type_t t = secpolev_wait_event(&flags);
        uint64_t recv = ClockCycles();
        uint64_t mono = s2_now_us();
        if (t == SECPOLEV_EVENT_END) {
            printf("END expected=%d\n", atomic_load(&g_stop) ? 1 : 0);
            break;
        }
        if (t == SECPOLEV_EVENT_ERROR) {
            puts("ERROR monitoring is not active");
            rc = 3;
            break;
        }

        unsigned bit = 0;
        const char *kind = kind_name(t, &bit);
        bool denied = (flags & SECPOL_EVENT_FLAG_DENIED) != 0;
        n.events++;
        n.denied += denied ? 1u : 0u;
        n.ability += bit == K_ABILITY ? 1u : 0u;
        n.attach += bit == K_ATTACH ? 1u : 0u;
        n.link += bit == K_LINK ? 1u : 0u;
        n.custom += bit == K_CUSTOM ? 1u : 0u;
        n.other += bit == 0 ? 1u : 0u;

        uint64_t dropped = secpolev_get_dropped_count();
        if (dropped != n.dropped_last) {
            printf("DROPS count=%" PRIu64 " was=%" PRIu64 " at_event=%" PRIu64 "\n", dropped,
                   n.dropped_last, n.events);
            n.dropped_last = dropped;
        }

        struct ability ab = {0};
        if (bit == K_ABILITY) {
            if (secpolev_get_ability_info(&ab.id, &ab.name, &ab.flags, &ab.start, &ab.end) == 0)
                ab.ok = true;
            else
                ab.err = errno;
        }
        pid_t pid = secpolev_get_pid();
        const char *ptype = secpolev_get_process_type();
        if (!shown(bit, denied, pid, ptype, &ab))
            continue;
        n.shown++;

        uint64_t stamp = secpolev_get_timestamp();
        uint64_t delay =
            stamp != UINT64_MAX && recv >= stamp ? s2_cycles_to_us(recv - stamp, cps) : UINT64_MAX;
        if (!g_opt.quiet) {
            printf("EV n=%" PRIu64 " mono_us=%" PRIu64 " kind=%s denied=%d flags=0x%x pid=%d proc=",
                   n.events, mono, kind, denied ? 1 : 0, flags, (int)pid);
            s2_put_str(stdout, secpolev_get_process_name());
            fputs(" ptype=", stdout);
            s2_put_str(stdout, ptype);
            if (stamp == UINT64_MAX)
                fputs(" ts_cycles=na", stdout);
            else
                printf(" ts_cycles=%" PRIu64, stamp);
            if (delay == UINT64_MAX)
                fputs(" delay_us=na", stdout);
            else
                printf(" delay_us=%" PRIu64, delay);
            put_kind_fields(t, &ab);
            printf(" dropped=%" PRIu64 "\n", dropped);
        }

        if (denied && delay != UINT64_MAX && nlat < g_opt.lat_samples) {
            lat[nlat++] = delay;
            if (nlat == g_opt.lat_samples)
                ask_stop();
        }
        if (g_opt.max_events > 0 && n.shown >= g_opt.max_events)
            ask_stop();
    }

    put_summary(&n, lat, nlat);
    if (atomic_load(&g_stop))
        (void)pthread_join(stop_thread, NULL);
    return rc;
}
