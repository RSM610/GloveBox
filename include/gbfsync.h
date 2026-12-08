/*
 * gbfsync.h - make a directory change (a create, rename or unlink) durable.
 *
 * POSIX does this with fsync() on the directory. QNX's Power-Safe
 * filesystem (fs-qnx6) refuses that with EINVAL (round 2 test run, QNX 8.0,
 * /data and /tmp). It makes a snapshot of the whole filesystem, directory
 * changes included, when fsync() is called for any file in it (QNX 8.0
 * User's Guide, "Snapshots"). So on QNX, and only on a Power-Safe
 * filesystem, the change is made durable by fsync() of `anchor` instead: an
 * existing regular file the caller owns, with one link, on the same
 * filesystem. Anywhere else an EINVAL stays an error, so the caller fails
 * closed.
 *
 * Two fs-qnx6 mount options can stop a snapshot (fs-qnx6.so, QNX 8.0):
 * while snapshots are held, an fsync() fails with EAGAIN (the default,
 * hold-eagain=0: this code fails closed), but returns success without a
 * snapshot under hold-eagain=1; and sync=none never asks the disk to
 * write. The partitions vaultd and auditd write to must use neither; the
 * image build sets their mount options.
 *
 * Used by vaultd's store, auditd and sentryd's boot counter. Header-only,
 * so no new library.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef GBFSYNC_H
#define GBFSYNC_H

#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef __QNX__
#include <string.h>
#include <sys/statvfs.h>
#ifndef _QNX_SOURCE
#error "gbfsync.h needs _QNX_SOURCE on QNX: fstatvfs() and f_basetype are declared only under it"
#endif
#endif

/* fsync() of anchor, which must already exist as a regular file owned by
 * this process's user, with one link, on device dev. Never creates it, and
 * never blocks on a FIFO put in its place. Returns 0 or an errno value.
 * Portable, so the host tests cover it. */
static inline int gb_fsync_anchor(const char *anchor, dev_t dev)
{
    if (anchor == NULL)
        return EINVAL;
    const int fd = open(anchor, O_WRONLY | O_NONBLOCK | O_NOCTTY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return errno;
    struct stat sb;
    int e;
    if (fstat(fd, &sb) != 0)
        e = errno;
    else if (!S_ISREG(sb.st_mode) || sb.st_uid != geteuid() || sb.st_nlink != 1)
        e = EBUSY; /* not a file of ours */
    else if (sb.st_dev != dev)
        e = EXDEV; /* a snapshot of another filesystem would prove nothing */
    else
        e = fsync(fd) == 0 ? 0 : errno;
    (void)close(fd);
    return e;
}

/* Returns 0 when the change in `dir` is durable, else an errno value. */
static inline int gb_fsync_dir(const char *dir, const char *anchor)
{
    /* Opened without O_DIRECTORY: on QNX 8.0, fstatvfs() of a descriptor
     * opened with O_DIRECTORY fails with ENOSYS (round 4 target probe),
     * which hid the Power-Safe case below. That it is a directory is
     * checked on the descriptor instead; O_NONBLOCK keeps a FIFO put in
     * its place from blocking the open. */
    const int fd = open(dir, O_RDONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
    if (fd < 0)
        return errno;
    struct stat sb;
    int e;
    if (fstat(fd, &sb) != 0) {
        e = errno;
    } else if (!S_ISDIR(sb.st_mode)) {
        e = ENOTDIR;
    } else {
        e = fsync(fd) == 0 ? 0 : errno;
#ifdef __QNX__
        /* Only an EINVAL from fsync() itself, on the directory checked
         * above. f_basetype names the filesystem type: exactly "qnx6" for
         * Power-Safe (round 4, QNX 8.0: /tmp, /data). Anything else stays
         * EINVAL, and every store write fails closed. */
        if (e == EINVAL) {
            struct statvfs sv;
            if (fstatvfs(fd, &sv) == 0 && strncmp(sv.f_basetype, "qnx6", sizeof sv.f_basetype) == 0)
                e = gb_fsync_anchor(anchor, sb.st_dev);
        }
#endif
    }
#ifndef __QNX__
    (void)anchor;
#endif
    (void)close(fd);
    return e;
}

#endif /* GBFSYNC_H */
