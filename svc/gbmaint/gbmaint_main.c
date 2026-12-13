/*
 * gbmaint_main.c - the boot-time erase step's QNX side (SR-33; gbmaint.h).
 * Built only with qcc (svc/gbmaint/gbmaint.mk). The steps are in
 * gbmaint_core.c, host-tested (UT-SR33-01).
 *
 *   gbmaint -k <keystore partition> -V <vault partition> -m <vault mountpoint>
 *           -i <identity file> -n <note file> [-M <mkqnx6fs>]
 *
 * SLM runs it once, first (component gb-gbmaint, type gbmaint_t), before
 * any service and before the vault partition is mounted. It exits 0 when no
 * erase is pending or one ran to the end, and 1 when one could not finish:
 * the note keeps the last finished step, the next boot resumes it, and
 * keyd refuses everything meanwhile (fail closed). SLM starts the other
 * components only once it has exited 0 (slm.custom), so a failed erase
 * also stops the start-up (fail closed).
 *
 * QNX facts used: mkqnx6fs -q (target.fs.qnx6fs, /system/bin in our image,
 * S1-10: it works on the raw partition before it is mounted).
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <errno.h>
#include <spawn.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "gbmaint.h"

extern char **environ;

#define MKQNX6FS_DEFAULT "/system/bin/mkqnx6fs"

/* the ops table fixes this callback's signature */
/* cppcheck-suppress constParameterCallback */
static gb_status_t mkfs(void *ctx, const char *dev)
{
    const char *prog = ctx;
    char name[] = "mkqnx6fs", quiet[] = "-q", target[256];
    const int w = snprintf(target, sizeof target, "%s", dev);
    if (w <= 0 || (size_t)w >= sizeof target)
        return GB_EINVAL;
    char *const args[] = {name, quiet, target, NULL};
    pid_t pid;
    const int r = posix_spawn(&pid, prog, NULL, NULL, args, environ);
    if (r != 0) {
        (void)fprintf(stderr, "gbmaint: %s: %s\n", prog, strerror(r));
        return GB_EBUSY;
    }
    int status = 0;
    pid_t got;
    do
        got = waitpid(pid, &status, 0);
    while (got < 0 && errno == EINTR);
    if (got != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        (void)fprintf(stderr, "gbmaint: %s -q %s failed (status 0x%x)\n", prog, dev,
                      (unsigned)status);
        return GB_EBUSY;
    }
    return GB_OK;
}

static const char *const STEP[] = {
    "none",          "started",        "vault zeroed", "keystore zeroed",
    "vault rebuilt", "header written", "done"};

int main(int argc, char **argv)
{
    gbmaint_env_t env;
    memset(&env, 0, sizeof env);
    const char *mkfs_prog = MKQNX6FS_DEFAULT;
    int o;
    while ((o = getopt(argc, argv, "k:V:m:i:n:M:")) != -1) {
        switch (o) {
        case 'k':
            env.keystore = optarg;
            break;
        case 'V':
            env.vault = optarg;
            break;
        case 'm':
            env.mountpoint = optarg;
            break;
        case 'i':
            env.identity = optarg;
            break;
        case 'n':
            env.note = optarg;
            break;
        case 'M':
            mkfs_prog = optarg;
            break;
        default:
            env.keystore = NULL;
            break;
        }
    }
    if (optind != argc || env.keystore == NULL || env.vault == NULL || env.mountpoint == NULL ||
        env.identity == NULL || env.note == NULL) {
        (void)fputs("usage: gbmaint -k <keystore partition> -V <vault partition> "
                    "-m <vault mountpoint> -i <identity file> -n <note file> [-M <mkqnx6fs>]\n",
                    stderr);
        return 2;
    }
    env.ops.mkfs = mkfs;
    env.ops.ctx = (void *)(uintptr_t)mkfs_prog;

    gbmaint_result_t res;
    const gb_status_t st = gbmaint_run(&env, &res);
    if (st != GB_OK) {
        gbsvc_erase_note_t n;
        const bool noted = gbsvc_erase_note_load(env.note, &n) == GB_OK;
        (void)fprintf(stderr, "gbmaint: erase stopped (status %u) after step: %s\n", (unsigned)st,
                      noted && n.step < sizeof STEP / sizeof STEP[0] ? STEP[n.step] : "none");
        return 1;
    }
    if (res.outcome == GBMAINT_NOTHING) {
        (void)puts("gbmaint: no erase pending");
        return 0;
    }
    (void)printf("gbmaint: erase done%s: epoch %lu, vault %llu bytes, keystore %llu bytes zeroed\n",
                 res.resumed_from != 0u ? " (resumed)" : "", (unsigned long)res.note.epoch,
                 (unsigned long long)res.note.vault_bytes,
                 (unsigned long long)res.note.keystore_bytes);
    return 0;
}
