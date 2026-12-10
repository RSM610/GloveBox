/*
 * gbctl.h - the login and handover CLI (M11). It stands in for the driver
 * UI in the demo, runs as ui_t and talks only to keyd on /dev/keyd (tab 3).
 *
 *   gbctl enrol [--recovery-to-stdout] input: PIN, FOB, PHONE_SHARE
 *   gbctl login DRIVER phone           input: PIN, FOB, PHONE_SHARE
 *   gbctl login DRIVER recovery        input: PIN, FOB, RECOVERY_CODE
 *   gbctl logout DRIVER
 *   gbctl ignition-off
 *   gbctl list
 *   gbctl replace-phone                input: NEW_PHONE_SHARE
 *   gbctl remove-driver DRIVER --yes   input: OWNER_PIN, FOB, OWNER_SHARE
 *   gbctl handover --yes               input: OWNER_PIN, FOB, OWNER_SHARE
 *
 * Secrets come from the input stream, one per line, never from the command
 * line, so they never appear in the process list; every copy is wiped
 * after use (main.c reads the input unbuffered, so no stdio buffer keeps
 * one). PIN: 6 to 15 digits (SR-14). FOB: 1 to 31 printable
 * characters, no spaces. A share: 64 hex digits (32 bytes). A recovery
 * code: its 52 Crockford base32 characters, dashes and spaces ignored.
 * remove-driver and handover erase vaults for good, so they need --yes.
 *
 * enrol shows the driver's recovery code once. It goes to the terminal
 * (io->code_out); with no terminal, enrol is refused before anything is
 * sent unless --recovery-to-stdout is given, so the code is never lost and
 * never ends up in a redirected output by accident.
 *
 * Exit status: 0 done, 1 refused by keyd or the policy, 2 error or usage.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef GBCTL_H
#define GBCTL_H

#include <stdbool.h>
#include <stdio.h>

#include "gbapp.h"

#define GBCTL_PATH        "/dev/keyd"
#define GBCTL_AUDIT_PATH  "/dev/audit"         /* audit-key only */
#define GBCTL_SENTRY_PATH "/dev/sentry/status" /* sentry-status only */

typedef struct {
    FILE *in;       /* secrets, one per line */
    FILE *out;      /* result lines */
    FILE *err;      /* prompts, usage and messages */
    FILE *code_out; /* the terminal, for the recovery code; NULL if there is none */
    bool prompt;    /* ask for each secret on err first (the input is a terminal) */
    /* NULL, or turns terminal echo off (on == false) before each secret is
     * read and back on (on == true) after it. */
    void (*echo)(void *ctx, bool on);
    void *ctx;
    /* NULL, or waits sec seconds (sentry-status --every) */
    void (*pause)(void *ctx, unsigned sec);
} gbctl_io_t;

/* args are the arguments after the program name. */
int gbctl_cli(int argc, char *const *args, const gbapp_link_t *l, const gbctl_io_t *io);

#endif /* GBCTL_H */
