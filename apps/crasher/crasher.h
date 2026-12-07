/*
 * crasher.h - attack app for scenario S4 (M11, C9e). Runs as
 * untrusted_app_t, fills memory with the marker the scenario chose (the
 * stand-in for a driver's PII), holds it, then crashes. The image has no
 * dumper (tab 0), so S4 checks that no dump file appears anywhere and that
 * gbcarve finds no marker on the disk.
 *
 *   crasher MARKER KIB [HOLD_SECONDS] [segv|abort]
 *
 * KIB is 1 to 65536; HOLD_SECONDS 0 to 3600 (default 0); the crash is a
 * SIGSEGV by default. Either optional argument may be left out, so
 * "crasher M 4 abort" holds for 0 seconds. The marker is not printed, so
 * saved output never puts it on the disk the S4 search looks at.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef CRASHER_H
#define CRASHER_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#define CRASHER_KIB_MAX  65536ul
#define CRASHER_HOLD_MAX 3600ul

enum crasher_how { CRASHER_SEGV = 0, CRASHER_ABORT };

typedef struct {
    const char *marker;
    unsigned long kib;
    unsigned long hold_s;
    enum crasher_how how;
} crasher_args_t;

/* args are the arguments after the program name. Returns 0, or 2 after
 * printing usage. */
int crasher_parse(int argc, char *const *args, crasher_args_t *a, FILE *err);

/* Fills buf[0..len) with "<marker> " repeated; a last partial copy is
 * written as far as it fits. Returns the number of whole copies. */
size_t crasher_fill(uint8_t *buf, size_t len, const char *marker);

#endif /* CRASHER_H */
