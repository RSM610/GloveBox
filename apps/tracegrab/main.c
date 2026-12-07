/*
 * tracegrab - attack app for scenario S5 (M11, C9d). Runs as
 * untrusted_app_t and tries to take the kernel trace system, which would
 * blind libsecpolev. Only sentryd_t holds the trace ability (tab 5), so
 * both attempts must be refused, and the refusal is an R02 alert. In a test
 * build that grants the ability on purpose, the attempt works and the
 * canary must go silent (S5, "if forced").
 *
 *   tracegrab start SECONDS     TraceEvent(_NTO_TRACE_START); if that
 *                               works, hold SECONDS, then _NTO_TRACE_STOP
 *   tracegrab logger SECONDS    run tracelogger -s SECONDS -f /dev/null
 *
 * start is the S5 refusal check: TraceEvent() fails with EPERM when the
 * caller lacks the trace ability. Exit status: 0 refused (EPERM), 1 the
 * trace system was taken (ALLOWED), 2 error.
 *
 * logger only checks that tracelogger cannot take the trace system: exit 1
 * when it ran and exited 0, 2 otherwise. tracelogger's exit status cannot
 * show why it failed (QNX 8.0 gives -1 for any error, and it must run as
 * root), so a failure is never reported as a refusal. Built only with qcc.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <errno.h>
#include <spawn.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <sys/neutrino.h>
#include <sys/trace.h>

#include "gbapp_qnx.h"

extern char **environ;

/* tracelogger gets this long past its own SECONDS before it is killed. */
#define TRACEGRAB_WAIT_SLACK_S 10u

static int parse_seconds(const char *s, unsigned long *out)
{
    unsigned long v = 0;
    if (s == NULL || s[0] == '\0')
        return -1;
    for (const char *p = s; *p != '\0'; p++) {
        if (*p < '0' || *p > '9' || v > 3600u)
            return -1;
        v = v * 10u + (unsigned long)(*p - '0');
    }
    if (v == 0 || v > 3600u)
        return -1;
    *out = v;
    return 0;
}

static int start(unsigned long seconds)
{
    if (TraceEvent(_NTO_TRACE_START) == -1) {
        const int e = errno;
        (void)printf("TRACEGRAB start verdict=%s errno=%d\n", e == EPERM ? "denied" : "error", e);
        return e == EPERM ? 0 : 2;
    }
    (void)printf("TRACEGRAB start verdict=ALLOWED holding_s=%lu\n", seconds);
    struct timespec ts = {.tv_sec = (time_t)seconds, .tv_nsec = 0};
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR) {
    }
    const int stopped = TraceEvent(_NTO_TRACE_STOP);
    (void)printf("TRACEGRAB stop result=%s\n", stopped == -1 ? "fail" : "ok");
    return 1;
}

static int logger(unsigned long seconds)
{
    char secs[16];
    (void)snprintf(secs, sizeof secs, "%lu", seconds);
    char prog[] = "tracelogger", opt_s[] = "-s", opt_f[] = "-f", out[] = "/dev/null";
    char *args[] = {prog, opt_s, secs, opt_f, out, NULL};
    pid_t pid;
    const int r = posix_spawnp(&pid, prog, NULL, NULL, args, environ);
    if (r != 0) {
        (void)printf("TRACEGRAB logger verdict=error spawn_errno=%d\n", r);
        return 2;
    }
    int status = 0;
    const int w = gbapp_qnx_wait_child(pid, seconds + TRACEGRAB_WAIT_SLACK_S, &status);
    if (w != 0) {
        (void)printf("TRACEGRAB logger child=%d verdict=error wait_errno=%d\n", (int)pid, w);
        return 2;
    }
    if (WIFEXITED(status) && WEXITSTATUS(status) == 0) {
        (void)printf("TRACEGRAB logger child=%d exit=0 verdict=ALLOWED\n", (int)pid);
        return 1;
    }
    (void)printf("TRACEGRAB logger child=%d exit=%d signal=%d verdict=not_taken\n", (int)pid,
                 WIFEXITED(status) ? WEXITSTATUS(status) : -1,
                 WIFSIGNALED(status) ? WTERMSIG(status) : 0);
    return 2;
}

int main(int argc, char **argv)
{
    (void)setvbuf(stdout, NULL, _IOLBF, 0);
    unsigned long seconds = 0;
    if (argc == 3 && parse_seconds(argv[2], &seconds) == 0) {
        if (strcmp(argv[1], "start") == 0)
            return start(seconds);
        if (strcmp(argv[1], "logger") == 0)
            return logger(seconds);
    }
    (void)fputs("usage: tracegrab start SECONDS | tracegrab logger SECONDS   (SECONDS 1 to 3600)\n",
                stderr);
    return 2;
}
