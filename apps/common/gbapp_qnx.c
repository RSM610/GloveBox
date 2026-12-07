/*
 * gbapp_qnx.c - the QNX transport for gbapp, and the bounded child wait
 * (M11). Built only with qcc.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "gbapp_qnx.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <devctl.h>

int gbapp_qnx_xfer(void *ctx, const char *path, uint8_t sub, uint8_t *buf, size_t cap,
                   size_t req_len, bool *opened)
{
    (void)ctx;
    *opened = false;
    if (buf == NULL || cap < GB_WIRE_MAX || req_len > cap)
        return EINVAL;
    const int fd = open(path, O_RDWR | O_CLOEXEC);
    if (fd == -1)
        return errno;
    *opened = true;
    /* devctl() returns EOK or an errno value; the whole buffer goes both
     * ways (GB_DCMD is __DIOTF over uint8_t[GB_WIRE_MAX]), and bytes past
     * req_len are zero because gbapp_call() cleared them. */
    const int r = devctl(fd, (int)GB_DCMD(sub), buf, GB_WIRE_MAX, NULL);
    (void)close(fd);
    return r;
}

int gbapp_qnx_wait_child(pid_t pid, unsigned long limit_s, int *status)
{
    const struct timespec step = {.tv_sec = 0, .tv_nsec = 50000000L}; /* 50 ms */
    const unsigned long polls = limit_s * 20u;
    for (unsigned long i = 0; i <= polls; i++) {
        const pid_t r = waitpid(pid, status, WNOHANG);
        if (r == pid)
            return 0;
        if (r == -1 && errno != EINTR)
            return errno;
        (void)nanosleep(&step, NULL);
    }
    (void)kill(pid, SIGKILL);
    while (waitpid(pid, status, 0) == -1 && errno == EINTR) {
    }
    return ETIMEDOUT;
}
