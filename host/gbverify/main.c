/*
 * main.c - gbverify command line (H2). The work is in gbverify.c.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <signal.h>
#include <stdio.h>
#include <string.h>

#include "gbverify.h"

static volatile sig_atomic_t stop_now;

static void on_signal(int sig)
{
    (void)sig;
    stop_now = 1; /* follow mode finishes its current read and reports */
}

int main(int argc, char *argv[])
{
    gbv_opts_t o;
    const int rc = gbv_parse(argc, argv, &o, stderr);
    if (rc != 0)
        return rc;
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_signal;
    (void)sigemptyset(&sa.sa_mask);
    if (sigaction(SIGINT, &sa, NULL) != 0 || sigaction(SIGTERM, &sa, NULL) != 0) {
        (void)fputs("gbverify: cannot set signal handlers\n", stderr);
        return GBV_USAGE;
    }
    return gbv_run(&o, stdout, stderr, &stop_now);
}
