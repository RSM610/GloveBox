/*
 * gbapp_qnx.h - the QNX transport for gbapp (M11): open() the path, then one
 * devctl() that carries the wire buffer to the server and back (tab 3,
 * GB_DCMD), and a bounded wait for a child an app started. Built only with
 * qcc.
 *
 * devctl() has no timeout: a server that never replies blocks the app.
 * QNX documents TimerTimeout() only for the kernel call that follows it, not
 * for devctl(), so no timeout is set here; scenario scripts bound each app's
 * run time themselves.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef GBAPP_QNX_H
#define GBAPP_QNX_H

#include <sys/types.h>

#include "gbapp.h"

int gbapp_qnx_xfer(void *ctx, const char *path, uint8_t sub, uint8_t *buf, size_t cap,
                   size_t req_len, bool *opened);

/* Waits for a child this app started, at most limit_s seconds. After that
 * the child is killed (the app launched it) and reaped. Returns 0 with
 * *status set, ETIMEDOUT after a kill, or the errno from waitpid(). */
int gbapp_qnx_wait_child(pid_t pid, unsigned long limit_s, int *status);

static inline gbapp_link_t gbapp_qnx_link(void)
{
    return (gbapp_link_t){gbapp_qnx_xfer, NULL};
}

#endif /* GBAPP_QNX_H */
