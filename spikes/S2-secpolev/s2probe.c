/*
 * s2probe.c - spike S2 test process. Each mode does one thing the policy
 * may allow or deny, and prints what happened, so s2reader's output can be
 * matched to it:
 *
 *   serve [path]               resource manager on path (default /dev/gbs2) that
 *                              runs secpol_check_permission(gbs2:tick) on every
 *                              tick devctl, as sentryd does on a canary tick
 *   tick count ms [path]       open path and send count tick devctls, ms apart
 *   trace                      flush the kernel trace buffers once (needs the
 *                              trace ability, which test types lack)
 *   clock count ms             set the clock to its own value count times, ms
 *                              apart (needs clockset; a flood with ms = 0)
 *   prot_exec file             map file as executable, then drop prot_exec and
 *                              try again (the drop needs an unlocked type)
 *   exec path                  spawn path with the argument "noop" and wait
 *   open path                  open path for reading
 *   load threads seconds       busy threads for the S2-5 latency run
 *   noop                       start and exit
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "s2common.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <pthread.h>
#include <spawn.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <devctl.h>
#include <secpol/secpol.h>
#include <sys/neutrino.h>
#include <sys/procmgr.h>
#include <sys/trace.h>

/* <sys/iofunc.h> must come before <sys/dispatch.h> and <sys/resmgr.h> so
 * that the OCB type is iofunc_ocb_t (resmgr_attach() reference page). */
#include <sys/iofunc.h>

#include <sys/dispatch.h>
#include <sys/resmgr.h>

#define S2_PATH      "/dev/gbs2"
#define S2_DCMD_TICK __DION(_DCMD_MISC, 0xCA)
#define MAX_COUNT    10000000ul
#define MAX_MS       60000ul

extern char **environ;

static void usage(void)
{
    fputs("usage: s2probe serve [path]\n"
          "       s2probe tick count interval_ms [path]\n"
          "       s2probe trace\n"
          "       s2probe clock count interval_ms [reader_pid]\n"
          "       s2probe prot_exec file\n"
          "       s2probe exec path\n"
          "       s2probe open path\n"
          "       s2probe load threads seconds\n"
          "       s2probe noop\n",
          stderr);
}

/* ---- serve: the server side of S2-1 and S2-2 ---- */

static const secpol_permission_t *g_perm;
static uint32_t g_otype;
static unsigned long g_checks;

static int io_devctl(resmgr_context_t *ctp, io_devctl_t *msg, iofunc_ocb_t *ocb)
{
    int st = iofunc_devctl_default(ctp, msg, ocb);
    if (st != _RESMGR_DEFAULT)
        return st;
    if (msg->i.dcmd != S2_DCMD_TICK)
        return ENOSYS;

    int r = secpol_check_permission(&ctp->info, g_otype, g_perm);
    int e = r == 0 ? 0 : errno;
    g_checks++;
    printf("CHECK n=%lu t_us=%" PRIu64 " client_pid=%d result=%s", g_checks, s2_now_us(),
           (int)ctp->info.pid, r == 0 ? "allowed" : "denied");
    if (r != 0)
        s2_put_errno(stdout, e);
    putchar('\n');
    if (r != 0)
        return EPERM;

    /* The request has been read; the reply reuses the same buffer. */
    memset(&msg->o, 0, sizeof msg->o);
    SETIOV(ctp->iov, &msg->o, sizeof msg->o);
    return _RESMGR_NPARTS(1);
}

static int fail(const char *mode, const char *step, int e)
{
    printf("%s result=fail pid=%d t_us=%" PRIu64 " step=%s", mode, (int)getpid(), s2_now_us(),
           step);
    s2_put_errno(stdout, e);
    putchar('\n');
    return 2;
}

static int serve(const char *path)
{
    /* Strict: with no policy, or no gbs2 class in it, stop rather than fall
     * back to the root-only check. */
    g_perm = secpol_get_permission(NULL, "gbs2", "tick", SECPOL_PERM_STRICT);
    if (g_perm == NULL)
        return fail("SERVE", "secpol_get_permission", errno);
    g_otype = secpol_type_id();

    dispatch_t *dpp = dispatch_create();
    if (dpp == NULL)
        return fail("SERVE", "dispatch_create", errno);

    static resmgr_attr_t rattr;
    static resmgr_connect_funcs_t connect_funcs;
    static resmgr_io_funcs_t io_funcs;
    static iofunc_attr_t attr;
    memset(&rattr, 0, sizeof rattr);
    rattr.nparts_max = 1;
    rattr.msg_max_size = 2048;
    iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &connect_funcs, _RESMGR_IO_NFUNCS, &io_funcs);
    io_funcs.devctl = io_devctl;
    iofunc_attr_init(&attr, S_IFNAM | 0666, NULL, NULL);

    if (resmgr_attach(dpp, &rattr, path, _FTYPE_ANY, 0, &connect_funcs, &io_funcs, &attr) == -1)
        return fail("SERVE", "resmgr_attach", errno);
    resmgr_context_t *ctp = resmgr_context_alloc(dpp);
    if (ctp == NULL)
        return fail("SERVE", "resmgr_context_alloc", errno);

    printf("SERVE result=ok pid=%d path=%s otype=%" PRIu32 " otype_hex=0x%" PRIx32 "\n",
           (int)getpid(), path, g_otype, g_otype);
    for (;;) {
        ctp = resmgr_block(ctp);
        if (ctp == NULL)
            return fail("SERVE", "resmgr_block", errno);
        resmgr_handler(ctp);
    }
}

/* ---- tick: the client side of S2-1 and S2-2 ---- */

static int tick(unsigned long count, unsigned long ms, const char *path)
{
    uint64_t t0 = s2_now_us();
    int fd = open(path, O_RDONLY);
    if (fd == -1) {
        int e = errno;
        printf("OPEN pid=%d path=%s t_us=%" PRIu64 " result=denied", (int)getpid(), path, t0);
        s2_put_errno(stdout, e);
        putchar('\n');
        return 0;
    }
    printf("OPEN pid=%d path=%s result=ok\n", (int)getpid(), path);
    for (unsigned long k = 1; k <= count; k++) {
        uint64_t t = s2_now_us();
        int r = devctl(fd, S2_DCMD_TICK, NULL, 0, NULL);
        printf("TICK k=%lu t_us=%" PRIu64 " result=%s", k, t, r == EOK ? "ok" : "refused");
        if (r != EOK)
            s2_put_errno(stdout, r);
        putchar('\n');
        if (k < count && ms > 0)
            s2_sleep_ms(ms);
    }
    (void)close(fd);
    return 0;
}

/* ---- trace: a process without the trace ability asking for it ----
 * _NTO_TRACE_FLUSHBUFFER is a buffer and execution control command, which
 * needs the trace ability (TraceEvent() reference page); it takes no
 * arguments and, if the policy wrongly grants the ability, only flushes
 * buffered trace events. It does not go through libsecpolev, so the reader
 * holding the trace system cannot turn it into a busy error. The reader's
 * event, not the probe's errno, shows that the ability was tested. */

static int trace(void)
{
    uint64_t t = s2_now_us();
    if (TraceEvent(_NTO_TRACE_FLUSHBUFFER) == 0) {
        printf("TRACE pid=%d t_us=%" PRIu64 " result=allowed\n", (int)getpid(), t);
        puts("TRACE this type holds the trace ability; fix the policy");
        return 1;
    }
    int e = errno;
    printf("TRACE pid=%d t_us=%" PRIu64 " result=refused", (int)getpid(), t);
    s2_put_errno(stdout, e);
    putchar('\n');
    return 0;
}

/* ---- clock: a repeatable denial for floods and delay samples ----
 * Sets the real-time clock to the value just read, which needs the
 * privileged clockset ability. If the policy wrongly grants it, the clock
 * moves by microseconds at most and the probe stops. */

static int clock_denials(unsigned long count, unsigned long ms, long notify)
{
    unsigned long notify_fail = 0;
    unsigned long refused = 0;
    int last = 0;
    for (unsigned long k = 1; k <= count; k++) {
        struct timespec now;
        if (clock_gettime(CLOCK_REALTIME, &now) != 0)
            return fail("CLOCK", "clock_gettime", errno);
        uint64_t t = s2_now_us();
        if (clock_settime(CLOCK_REALTIME, &now) == 0) {
            printf("CLOCK k=%lu t_us=%" PRIu64 " result=allowed\n", k, t);
            puts("CLOCK this type holds the clockset ability; fix the policy");
            return 1;
        }
        last = errno;
        refused++;
        /* tell the reader to flush now, as sentryd does after a canary check */
        if (notify > 0 && kill((pid_t)notify, SIGUSR1) != 0)
            notify_fail++;
        /* A flood (ms == 0) prints only the first refusal and the total. */
        if (ms > 0 || k == 1) {
            printf("CLOCK k=%lu t_us=%" PRIu64 " result=refused", k, t);
            s2_put_errno(stdout, last);
            putchar('\n');
        }
        if (k < count && ms > 0)
            s2_sleep_ms(ms);
    }
    printf("CLOCK done pid=%d refused=%lu notify_pid=%ld notify_fail=%lu", (int)getpid(), refused,
           notify, notify_fail);
    s2_put_errno(stdout, last);
    putchar('\n');
    return 0;
}

/* ---- prot_exec: map a file as executable before and after dropping it ---- */

/* Returns true when the mapping was allowed. */
static bool try_map(int fd, size_t len, const char *step)
{
    void *p = mmap(NULL, len, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0);
    if (p == MAP_FAILED) {
        int e = errno;
        printf("PROT_EXEC step=%s result=refused", step);
        s2_put_errno(stdout, e);
        putchar('\n');
        return false;
    }
    printf("PROT_EXEC step=%s result=allowed\n", step);
    (void)munmap(p, len);
    return true;
}

static int prot_exec(const char *file)
{
    int fd = open(file, O_RDONLY);
    if (fd == -1)
        return fail("PROT_EXEC", "open", errno);
    long pg = sysconf(_SC_PAGESIZE);
    size_t len = pg > 0 ? (size_t)pg : 4096u;
    printf("PROT_EXEC pid=%d file=%s\n", (int)getpid(), file);
    (void)try_map(fd, len, "before_drop");

    /* procmgr_ability() returns EOK or an error number; -1 with errno is
     * handled too, as the reference page does not say which. Under a policy
     * a type's abilities are locked unless its rules say unlock, and the
     * call may still return EOK, so the second mapping is the real test. */
    int r = procmgr_ability(
        0, PROCMGR_ADN_ROOT | PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY | PROCMGR_AID_PROT_EXEC,
        PROCMGR_AID_EOL);
    int e = r == -1 ? errno : r;
    if (e != EOK) {
        printf("DROP ability=prot_exec result=refused");
        s2_put_errno(stdout, e);
        putchar('\n');
    } else if (try_map(fd, len, "after_drop")) {
        puts("DROP ability=prot_exec result=no_effect");
    } else {
        puts("DROP ability=prot_exec result=ok");
    }
    (void)close(fd);
    return 0;
}

/* ---- exec: spawn a program (untrusted_exec on a pathtrust image) ---- */

static int exec_path(char *path)
{
    char noop[] = "noop";
    char *args[] = {path, noop, NULL};
    pid_t pid;
    int r = posix_spawn(&pid, path, NULL, NULL, args, environ);
    if (r != 0) {
        printf("SPAWN path=%s result=refused", path);
        s2_put_errno(stdout, r);
        putchar('\n');
        return 0;
    }
    int status = 0;
    while (waitpid(pid, &status, 0) == -1 && errno == EINTR) {
    }
    printf("SPAWN path=%s result=ok child=%d exit=%d\n", path, (int)pid,
           WIFEXITED(status) ? WEXITSTATUS(status) : -1);
    return 0;
}

/* ---- open: a POSIX permission check (S2-3) ---- */

static int open_path(const char *path)
{
    uint64_t t = s2_now_us();
    int fd = open(path, O_RDONLY);
    if (fd == -1) {
        int e = errno;
        printf("OPEN pid=%d uid=%d path=%s t_us=%" PRIu64 " result=denied", (int)getpid(),
               (int)getuid(), path, t);
        s2_put_errno(stdout, e);
        putchar('\n');
        return 0;
    }
    printf("OPEN pid=%d uid=%d path=%s result=ok\n", (int)getpid(), (int)getuid(), path);
    (void)close(fd);
    return 0;
}

/* ---- load: CPU load for the S2-5 latency run ---- */

static uint64_t g_load_end;

static void *spin(void *arg)
{
    (void)arg;
    volatile uint64_t x = 0;
    while (s2_now_us() < g_load_end)
        x++;
    return NULL;
}

static int load(unsigned long threads, unsigned long seconds)
{
    pthread_t t[64];
    g_load_end = s2_now_us() + seconds * 1000000u;
    unsigned long started = 0;
    for (; started < threads; started++) {
        if (pthread_create(&t[started], NULL, spin, NULL) != 0)
            break;
    }
    printf("LOAD pid=%d threads=%lu seconds=%lu\n", (int)getpid(), started, seconds);
    for (unsigned long i = 0; i < started; i++)
        (void)pthread_join(t[i], NULL);
    puts("LOAD done");
    return started == threads ? 0 : 2;
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IOLBF, 0);
    unsigned long a = 0, b = 0;
    const char *mode = argc > 1 ? argv[1] : "";

    if (strcmp(mode, "serve") == 0 && (argc == 2 || argc == 3))
        return serve(argc == 3 ? argv[2] : S2_PATH);
    if (strcmp(mode, "tick") == 0 && (argc == 4 || argc == 5) &&
        s2_parse_uint(argv[2], MAX_COUNT, &a) == 0 && a > 0 &&
        s2_parse_uint(argv[3], MAX_MS, &b) == 0)
        return tick(a, b, argc == 5 ? argv[4] : S2_PATH);
    if (strcmp(mode, "trace") == 0 && argc == 2)
        return trace();
    if (strcmp(mode, "clock") == 0 && (argc == 4 || argc == 5) &&
        s2_parse_uint(argv[2], MAX_COUNT, &a) == 0 && a > 0 &&
        s2_parse_uint(argv[3], MAX_MS, &b) == 0) {
        unsigned long rp = 0;
        if (argc == 5 && (s2_parse_uint(argv[4], INT_MAX, &rp) != 0 || rp == 0)) {
            usage();
            return 1;
        }
        return clock_denials(a, b, (long)rp);
    }
    if (strcmp(mode, "prot_exec") == 0 && argc == 3)
        return prot_exec(argv[2]);
    if (strcmp(mode, "exec") == 0 && argc == 3)
        return exec_path(argv[2]);
    if (strcmp(mode, "open") == 0 && argc == 3)
        return open_path(argv[2]);
    if (strcmp(mode, "load") == 0 && argc == 4 && s2_parse_uint(argv[2], 64, &a) == 0 && a > 0 &&
        s2_parse_uint(argv[3], 3600, &b) == 0 && b > 0)
        return load(a, b);
    if (strcmp(mode, "noop") == 0 && argc == 2) {
        printf("NOOP pid=%d uid=%d\n", (int)getpid(), (int)getuid());
        return 0;
    }
    usage();
    return 1;
}
