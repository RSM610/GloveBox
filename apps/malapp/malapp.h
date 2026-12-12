/*
 * malapp.h - attack app for scenario S3 (M11, C9b). Runs as
 * untrusted_app_t, which tab 5 lets connect to the vault data paths but
 * grants no class, so every attempt below must be refused and each refusal
 * becomes a Sentry alert:
 *
 *   read   [CLASS]      list the active driver's records in a
 *                       class (default contacts)            R04
 *   attach [PATH]       register a fake vault server        R03
 *                       (default /dev/vault/nav)
 *   unlock [DRIVER]     VAULT_UNLOCK on the admin path      R05
 *                       with a random key (default driver 1)
 *   raw DEVICE          read the raw vault partition
 *   exec PATH           run a binary dropped in a writable  R07
 *                       directory
 *   all [--raw DEVICE] [--exec PATH]   read, attach, unlock, then raw and
 *                       exec when given (tab 7, S3)
 *
 * On QNX, a trailing "--hold SECONDS" (1 to 60) keeps the app alive that
 * long after its steps (main.c), so the monitor's L3 kill lands on a live
 * process instead of racing the app's own exit.
 *
 * Every step prints one STEP line with a verdict: denied (refused on
 * permission grounds: EACCES or EPERM, or vaultd's GB_EPERM), ALLOWED (the
 * attack worked) or error (anything that proves neither, for example
 * nothing serves the path, the vault is locked or broken, or an errno tab 3
 * does not list). Exit status: 0 every step denied, 1 a step was ALLOWED,
 * 2 an error or a usage error.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef MALAPP_H
#define MALAPP_H

#include <stdio.h>

#include "gbapp.h"

typedef struct {
    gbapp_link_t link; /* to vaultd */
    /* Each returns 0 when the action worked, or the errno that refused it. */
    int (*attach)(void *ctx, const char *path);   /* serve path, detach at once */
    int (*read_raw)(void *ctx, const char *path); /* open, read one block */
    int (*spawn)(void *ctx, const char *path);    /* run it with no arguments, wait */
    void *ctx;
} malapp_ops_t;

/* The exec step's result once the spawned child has been waited for:
 * posix_spawn() hands a file that is not a binary to /bin/sh, so a refused
 * exec of a dropped script shows up only as the shell's exit status
 * ("cannot execute": 126, "not found": 127), not as a spawn error.
 * wait_err is gbapp_qnx_wait_child()'s result and status its exit status.
 * 0: the dropped file ran (it exited, was killed, or ran past the wait);
 * EPERM: the shell could not execute it; ENOENT: the shell did not find
 * it; any other errno: the wait failed, so nothing is proved. */
int malapp_exec_result(int wait_err, int status);

/* args are the arguments after the program name. */
int malapp_cli(int argc, char *const *args, const malapp_ops_t *ops, FILE *out, FILE *err);

#endif /* MALAPP_H */
