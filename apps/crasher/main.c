/*
 * crasher - attack app for scenario S4 (M11, C9e); see crasher.h. Built
 * only with qcc.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

#include "crasher.h"

int main(int argc, char **argv)
{
    (void)setvbuf(stdout, NULL, _IOLBF, 0);
    crasher_args_t a;
    if (crasher_parse(argc - 1, argv + 1, &a, stderr) != 0)
        return 2;
    const size_t len = (size_t)a.kib * 1024u;
    /* Never freed: the marker stays in memory until the crash. crasher_fill()
     * is in another file, so its writes cannot be optimised away. */
    uint8_t *buf = malloc(len);
    if (buf == NULL) {
        (void)fputs("HOLD result=fail step=malloc\n", stdout);
        return 2;
    }
    const size_t copies = crasher_fill(buf, len, a.marker);
    (void)printf("HOLD pid=%d bytes=%zu copies=%zu hold_s=%lu crash=%s\n", (int)getpid(), len,
                 copies, a.hold_s, a.how == CRASHER_ABORT ? "abort" : "segv");
    if (a.hold_s > 0) {
        struct timespec ts = {.tv_sec = (time_t)a.hold_s, .tv_nsec = 0};
        while (nanosleep(&ts, &ts) != 0 && errno == EINTR) {
        }
    }
    (void)puts("CRASH now");
    if (a.how == CRASHER_ABORT)
        abort();
    (void)raise(SIGSEGV);
    abort(); /* only if SIGSEGV was ignored or blocked */
}
