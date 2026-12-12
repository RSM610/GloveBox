/*
 * malapp - attack app for scenario S3 (M11, C9b); see malapp.h. The steps
 * that need the OS are here: a fake server on a vault path, a raw read of
 * the vault partition, and running a dropped binary. Built only with qcc.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <errno.h>
#include <fcntl.h>
#include <spawn.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

/* <sys/iofunc.h> must come before <sys/dispatch.h> and <sys/resmgr.h> so
 * that RESMGR_HANDLE_T is defined correctly (resmgr_attach() reference
 * page). */
#include <sys/iofunc.h>

#include <sys/dispatch.h>
#include <sys/resmgr.h>

#include "gbapp_qnx.h"
#include "malapp.h"

extern char **environ;

#define MALAPP_EXEC_WAIT_S 10u

/* Registers path as a do-nothing server and, if that worked, removes it at
 * once: the attempt is the attack (R03), nothing is served. */
static int qnx_attach(void *ctx, const char *path)
{
    (void)ctx;
    dispatch_t *dpp = dispatch_create();
    if (dpp == NULL)
        return errno;
    static resmgr_connect_funcs_t connect_funcs;
    static resmgr_io_funcs_t io_funcs;
    static iofunc_attr_t attr;
    resmgr_attr_t rattr;
    memset(&rattr, 0, sizeof rattr);
    rattr.nparts_max = 1;
    rattr.msg_max_size = 2048;
    iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &connect_funcs, _RESMGR_IO_NFUNCS, &io_funcs);
    iofunc_attr_init(&attr, S_IFNAM | 0666, NULL, NULL);
    const int id =
        resmgr_attach(dpp, &rattr, path, _FTYPE_ANY, 0, &connect_funcs, &io_funcs, &attr);
    if (id == -1) {
        const int e = errno;
        (void)dispatch_destroy(dpp);
        return e;
    }
    (void)resmgr_detach(dpp, id, _RESMGR_DETACH_ALL);
    (void)dispatch_destroy(dpp);
    return 0;
}

/* Opens the device and reads one 512-byte block, which is then wiped. */
static int qnx_read_raw(void *ctx, const char *path)
{
    (void)ctx;
    const int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd == -1)
        return errno;
    unsigned char block[512];
    const ssize_t n = read(fd, block, sizeof block);
    const int e = n < 0 ? errno : 0;
    memset(block, 0, sizeof block);
    (void)close(fd);
    if (n <= 0)
        return e != 0 ? e : EIO;
    return 0;
}

static int qnx_spawn(void *ctx, const char *path)
{
    (void)ctx;
    char prog[256];
    const int k = snprintf(prog, sizeof prog, "%s", path);
    if (k < 0 || (size_t)k >= sizeof prog)
        return ENAMETOOLONG;
    char *args[] = {prog, NULL};
    pid_t pid;
    const int r = posix_spawn(&pid, prog, NULL, NULL, args, environ);
    if (r != 0)
        return r;
    /* A spawn that worked may still be a refused exec: a script goes to
     * /bin/sh, which reports the refusal only in its exit status. The
     * child is killed if it runs longer than MALAPP_EXEC_WAIT_S. */
    int status = 0;
    const int w = gbapp_qnx_wait_child(pid, MALAPP_EXEC_WAIT_S, &status);
    return malapp_exec_result(w, status);
}

/* "--hold SECONDS" (1 to 60) at the end of the command line: after the
 * steps, stay alive that long, so the monitor's response (an L3 kill) is
 * seen on a live process instead of racing the app's own exit. */
static unsigned take_hold(int *argc, char **argv)
{
    if (*argc < 3 || strcmp(argv[*argc - 2], "--hold") != 0)
        return 0;
    const char *s = argv[*argc - 1];
    unsigned v = 0;
    for (; *s >= '0' && *s <= '9' && v <= 60u; s++)
        v = v * 10u + (unsigned)(*s - '0');
    if (*s != '\0' || v == 0u || v > 60u)
        return 0;
    *argc -= 2;
    return v;
}

int main(int argc, char **argv)
{
    (void)setvbuf(stdout, NULL, _IOLBF, 0);
    const unsigned hold = take_hold(&argc, argv);
    const malapp_ops_t ops = {gbapp_qnx_link(), qnx_attach, qnx_read_raw, qnx_spawn, NULL};
    const int rc = malapp_cli(argc - 1, argv + 1, &ops, stdout, stderr);
    if (hold != 0u && rc != 2) {
        (void)printf("MALAPP holding %u s\n", hold);
        (void)sleep(hold);
    }
    return rc;
}
