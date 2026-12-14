/*
 * vault_store.c - vaultd's on-disk layout (see vault_store.h).
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "vault_store.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "gbfsync.h"

#define VS_PATH_MAX 1024u
#define VS_CHECK    "check"
#define VS_STATE    "state"
#define VS_RUN      "run"
#define VS_TMP      ".tmp"
/* fsync()ed for directory changes on QNX (gbfsync.h); vs_init makes it */
#define VS_SYNC "sync"

static const uint8_t STATE_MAGIC[4] = {'G', 'B', 'V', 'S'};
static const uint8_t RUN_MAGIC[4] = {'G', 'B', 'V', 'R'};

static gb_status_t from_errno(int e)
{
    switch (e) {
    case ENOENT:
        return GB_ENOENT;
    case ELOOP: /* O_NOFOLLOW met a symlink: not ours, and no retry makes it so */
        return GB_ECRYPTO;
    case ENOSPC:
#ifdef EDQUOT
    case EDQUOT:
#endif
        return GB_EFULL;
    default:
        return GB_EBUSY; /* EEXIST, or an I/O error the caller may retry */
    }
}

/* Every path is built here; a path that does not fit is refused. */
static gb_status_t path_of(char out[VS_PATH_MAX], const char *root, gb_driver_id_t d, uint32_t cls,
                           const char *leaf)
{
    int n;
    if (d == 0u)
        n = snprintf(out, VS_PATH_MAX, "%s/%s", root, leaf != NULL ? leaf : "");
    else if (cls == 0u)
        n = snprintf(out, VS_PATH_MAX, "%s/%03u%s%s", root, (unsigned)d, leaf != NULL ? "/" : "",
                     leaf != NULL ? leaf : "");
    else
        n = snprintf(out, VS_PATH_MAX, "%s/%03u/%u%s%s", root, (unsigned)d, (unsigned)cls,
                     leaf != NULL ? "/" : "", leaf != NULL ? leaf : "");
    return (n < 0 || (size_t)n >= VS_PATH_MAX) ? GB_EINVAL : GB_OK;
}

static bool driver_ok(gb_driver_id_t d)
{
    return d >= 1u && d <= GB_MAX_DRIVERS;
}

static bool class_ok(uint32_t cls)
{
    return cls >= GB_CLASS_CONTACTS && cls <= GB_CLASS_COUNT;
}

static bool name_ok(const char *name)
{
    if (name == NULL)
        return false;
    for (size_t i = 0; i < VS_NAME_LEN; i++) {
        const char c = name[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
            return false;
    }
    return name[VS_NAME_LEN] == '\0';
}

/* Makes a change in dir durable. anchor is a file of ours on the same
 * filesystem, used only where fsync() of a directory is refused (QNX
 * Power-Safe; gbfsync.h). */
static gb_status_t sync_dir_with(const char *dir, const char *anchor)
{
    const int e = gb_fsync_dir(dir, anchor);
    return e == 0 ? GB_OK : from_errno(e);
}

/* The same, with the store's own sync file in root as the anchor. */
static gb_status_t fsync_dir(const char *root, const char *dir)
{
    char anchor[VS_PATH_MAX];
    const int n = snprintf(anchor, sizeof anchor, "%s/%s", root, VS_SYNC);
    if (n < 0 || (size_t)n >= sizeof anchor)
        return GB_EINVAL;
    return sync_dir_with(dir, anchor);
}

static gb_status_t write_all(int fd, const uint8_t *p, size_t len)
{
    while (len > 0u) {
        const ssize_t w = write(fd, p, len);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            return from_errno(errno);
        }
        p += (size_t)w;
        len -= (size_t)w;
    }
    return GB_OK;
}

/* dir/leaf := data, through dir/leaf.tmp, fsync, rename, fsync dir (with
 * the new file as the anchor where that is refused). */
static gb_status_t write_atomic(const char *dir, const char *leaf, const uint8_t *data, size_t len)
{
    char tmp[VS_PATH_MAX], dst[VS_PATH_MAX];
    int n = snprintf(tmp, sizeof tmp, "%s/%s%s", dir, leaf, VS_TMP);
    if (n < 0 || (size_t)n >= sizeof tmp)
        return GB_EINVAL;
    n = snprintf(dst, sizeof dst, "%s/%s", dir, leaf);
    if (n < 0 || (size_t)n >= sizeof dst)
        return GB_EINVAL;

    /* a fresh file every time: a leftover at the temporary name (a hard
     * link to another file, say) is removed, never written through */
    if (unlink(tmp) != 0 && errno != ENOENT)
        return from_errno(errno);
    const int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0)
        return from_errno(errno);
    gb_status_t st = write_all(fd, data, len);
    if (st == GB_OK && fsync(fd) != 0)
        st = from_errno(errno);
    if (close(fd) != 0 && st == GB_OK)
        st = from_errno(errno);
    if (st == GB_OK && rename(tmp, dst) != 0)
        st = from_errno(errno);
    if (st != GB_OK) {
        (void)unlink(tmp);
        return st;
    }
    return sync_dir_with(dir, dst);
}

static gb_status_t read_file(const char *path, uint8_t *buf, size_t cap, size_t *len)
{
    *len = 0;
    const int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return from_errno(errno);
    struct stat sb;
    gb_status_t st = GB_OK;
    if (fstat(fd, &sb) != 0)
        st = from_errno(errno);
    else if (!S_ISREG(sb.st_mode) || sb.st_size < 0 || (uint64_t)sb.st_size > cap)
        st = GB_ECRYPTO; /* not something vaultd wrote */
    size_t got = 0;
    const size_t want = st == GB_OK ? (size_t)sb.st_size : 0u;
    while (st == GB_OK && got < want) {
        const ssize_t r = read(fd, buf + got, want - got);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            st = from_errno(errno);
        } else if (r == 0) {
            st = GB_ECRYPTO; /* shorter than fstat said */
        } else {
            got += (size_t)r;
        }
    }
    (void)close(fd);
    if (st == GB_OK)
        *len = got;
    return st;
}

static gb_status_t make_dir(const char *path)
{
    if (mkdir(path, 0700) == 0)
        return GB_OK;
    return from_errno(errno);
}

/* ENOENT, a real directory (GB_OK), or anything else: a symlink or a file
 * where vaultd keeps a directory is not ours (GB_EBUSY). */
static gb_status_t real_dir(const char *path)
{
    struct stat sb;
    if (lstat(path, &sb) != 0)
        return from_errno(errno);
    return S_ISDIR(sb.st_mode) ? GB_OK : GB_EBUSY;
}

/* Unlink every regular file in dir; then remove dir too when asked. A
 * subdirectory, symlink or any other entry type is not ours: refuse.
 * Whether readdir() still returns every entry while entries are being
 * unlinked is unspecified (POSIX), so the directory is read again from the
 * start until a pass finds nothing left (nit N3); each pass removes at least
 * one file or stops, so the passes end. */
static gb_status_t remove_files(const char *dir, bool and_dir)
{
    gb_status_t st = real_dir(dir);
    if (st != GB_OK)
        return st;
    DIR *dp = opendir(dir);
    if (dp == NULL)
        return from_errno(errno);
    for (bool removed = true; st == GB_OK && removed;) {
        removed = false;
        rewinddir(dp);
        const struct dirent *e;
        errno = 0;
        while (st == GB_OK && (e = readdir(dp)) != NULL) {
            if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
                continue;
            char p[VS_PATH_MAX];
            const int n = snprintf(p, sizeof p, "%s/%s", dir, e->d_name);
            if (n < 0 || (size_t)n >= sizeof p) {
                st = GB_EINVAL;
                break;
            }
            struct stat sb;
            const bool seen = lstat(p, &sb) == 0;
            if (!seen && errno == ENOENT) {
                /* already gone: a stale entry from before an unlink */
            } else if (seen && !S_ISREG(sb.st_mode)) {
                st = GB_EBUSY; /* not ours: leave it */
            } else if (!seen || unlink(p) != 0) {
                st = from_errno(errno);
            } else {
                removed = true;
            }
            errno = 0;
        }
        if (st == GB_OK && errno != 0)
            st = from_errno(errno);
    }
    (void)closedir(dp);
    if (st == GB_OK && and_dir && rmdir(dir) != 0)
        st = from_errno(errno);
    return st;
}

/* Empty a vault directory (class directories, check file, leftovers) and
 * keep the directory itself. */
static gb_status_t empty_vault_dir(const char *dir)
{
    gb_status_t st = GB_OK;
    for (uint32_t c = GB_CLASS_CONTACTS; st == GB_OK && c <= GB_CLASS_COUNT; c++) {
        char cdir[VS_PATH_MAX];
        const int n = snprintf(cdir, sizeof cdir, "%s/%u", dir, (unsigned)c);
        if (n < 0 || (size_t)n >= sizeof cdir)
            return GB_EINVAL;
        st = remove_files(cdir, true);
        if (st == GB_ENOENT)
            st = GB_OK;
    }
    return st == GB_OK ? remove_files(dir, false) : st;
}

static gb_status_t dead_path(char out[VS_PATH_MAX], const char *root, gb_driver_id_t d)
{
    const int n = snprintf(out, VS_PATH_MAX, "%s/%03u.dead", root, (unsigned)d);
    return (n < 0 || (size_t)n >= VS_PATH_MAX) ? GB_EINVAL : GB_OK;
}

gb_status_t vs_init(const char *root)
{
    if (root == NULL || root[0] != '/' || strlen(root) > VS_PATH_MAX - 32u)
        return GB_EINVAL;
    if (mkdir(root, 0700) != 0 && errno != EEXIST)
        return from_errno(errno);
    struct stat sb;
    if (lstat(root, &sb) != 0)
        return from_errno(errno);
    if (!S_ISDIR(sb.st_mode))
        return GB_EINVAL;
    /* vaultd's own directory, closed to everyone else: anyone who could add
     * or rename entries here could plant or move vaults */
    if (sb.st_uid != geteuid() || (sb.st_mode & (S_IRWXG | S_IRWXO)) != 0)
        return GB_EPERM;
    /* The sync file (gbfsync.h): made here, once, so it is never created in
     * the middle of a delete; anything else in its place is refused. */
    char p[VS_PATH_MAX];
    const int n = snprintf(p, sizeof p, "%s/%s", root, VS_SYNC);
    if (n < 0 || (size_t)n >= sizeof p)
        return GB_EINVAL;
    const int fd = open(p, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    /* Something already in its place is judged by the lstat below. With
     * O_EXCL and O_NOFOLLOW, Linux reports a symlink there as EEXIST and
     * QNX 8.0 as ELOOP (round 4); both end as GB_EBUSY. */
    if (fd >= 0)
        (void)close(fd);
    else if (errno != EEXIST && errno != ELOOP)
        return from_errno(errno);
    if (lstat(p, &sb) != 0)
        return from_errno(errno);
    return S_ISREG(sb.st_mode) && sb.st_uid == geteuid() && sb.st_nlink == 1 &&
                   (sb.st_mode & (S_IRWXG | S_IRWXO)) == 0
               ? GB_OK
               : GB_EBUSY;
}

gb_status_t vs_scan(const char *root, bool exists[GB_MAX_DRIVERS + 1u],
                    bool dead[GB_MAX_DRIVERS + 1u])
{
    exists[0] = false;
    dead[0] = false;
    for (gb_driver_id_t d = 1; d <= GB_MAX_DRIVERS; d++) {
        char p[VS_PATH_MAX], q[VS_PATH_MAX];
        gb_status_t st = path_of(p, root, d, 0, VS_CHECK);
        if (st == GB_OK)
            st = dead_path(q, root, d);
        if (st != GB_OK)
            return st;
        /* <ddd> itself first: lstat of <ddd>/check would follow a
         * symlinked <ddd> to a vault that is not ours */
        char dir[VS_PATH_MAX];
        st = path_of(dir, root, d, 0, NULL);
        if (st == GB_OK)
            st = real_dir(dir);
        if (st == GB_ENOENT) {
            exists[d] = false;
        } else if (st != GB_OK) {
            return st;
        } else {
            struct stat sb;
            if (lstat(p, &sb) == 0)
                exists[d] = S_ISREG(sb.st_mode);
            else if (errno == ENOENT)
                exists[d] = false;
            else
                return from_errno(errno);
        }
        st = real_dir(q);
        if (st == GB_ENOENT)
            dead[d] = false;
        else if (st == GB_OK)
            dead[d] = true;
        else
            return st;
    }
    return GB_OK;
}

gb_status_t vs_create(const char *root, gb_driver_id_t d, const uint8_t *check, size_t len)
{
    return vs_create_in(root, d, check, len, NULL, NULL);
}

gb_status_t vs_create_in(const char *root, gb_driver_id_t d, const uint8_t *check, size_t len,
                         gb_status_t (*assign)(void *ctx, const char *dir), void *ctx)
{
    if (!driver_ok(d) || check == NULL)
        return GB_EINVAL;
    char dir[VS_PATH_MAX], chk[VS_PATH_MAX];
    gb_status_t st = path_of(dir, root, d, 0, NULL);
    if (st == GB_OK)
        st = path_of(chk, root, d, 0, VS_CHECK);
    if (st != GB_OK)
        return st;
    struct stat sb;
    if (lstat(chk, &sb) == 0)
        return GB_EBUSY; /* a vault already exists */
    st = real_dir(dir);
    if (st == GB_OK) {
        /* A directory without a check file is a create cut off by a crash:
         * nothing in it was ever usable. Clear it and start again. */
        st = empty_vault_dir(dir);
        if (st == GB_OK && rmdir(dir) != 0)
            st = from_errno(errno);
    } else if (st == GB_ENOENT) {
        st = GB_OK;
    }
    if (st == GB_OK)
        st = make_dir(dir);
    /* the domain before any content: everything made below inherits it */
    if (st == GB_OK && assign != NULL)
        st = assign(ctx, dir);
    for (uint32_t c = GB_CLASS_CONTACTS; st == GB_OK && c <= GB_CLASS_COUNT; c++) {
        char cdir[VS_PATH_MAX];
        st = path_of(cdir, root, d, c, NULL);
        if (st == GB_OK)
            st = make_dir(cdir);
    }
    /* The check file is written last: its presence means the vault exists. */
    if (st == GB_OK)
        st = write_atomic(dir, VS_CHECK, check, len);
    if (st == GB_OK)
        st = fsync_dir(root, root);
    if (st != GB_OK && real_dir(dir) == GB_OK && empty_vault_dir(dir) == GB_OK)
        (void)rmdir(dir);
    return st;
}

gb_status_t vs_read_check(const char *root, gb_driver_id_t d, uint8_t *buf, size_t cap, size_t *len)
{
    if (!driver_ok(d))
        return GB_EINVAL;
    char dir[VS_PATH_MAX], p[VS_PATH_MAX];
    gb_status_t st = path_of(dir, root, d, 0, NULL);
    if (st == GB_OK)
        st = path_of(p, root, d, 0, VS_CHECK);
    if (st == GB_OK)
        st = real_dir(dir);
    return st == GB_OK ? read_file(p, buf, cap, len) : st;
}

gb_status_t vs_destroy(const char *root, gb_driver_id_t d)
{
    if (!driver_ok(d))
        return GB_EINVAL;
    char dir[VS_PATH_MAX], dead[VS_PATH_MAX];
    gb_status_t st = path_of(dir, root, d, 0, NULL);
    if (st == GB_OK)
        st = dead_path(dead, root, d);
    if (st != GB_OK)
        return st;
    const gb_status_t live = real_dir(dir);
    const gb_status_t gone = real_dir(dead);
    if (live == GB_ENOENT && gone == GB_ENOENT)
        return GB_ENOENT;
    if ((live != GB_OK && live != GB_ENOENT) || (gone != GB_OK && gone != GB_ENOENT))
        return GB_EBUSY; /* a symlink or file where a vault should be */
    if (live == GB_OK) {
        /* Step 1, atomic: <ddd> becomes <ddd>.dead. From here the vault no
         * longer exists, and a restart finds the marker and finishes. An
         * earlier marker is removed first: QNX6 refuses, with ENOTEMPTY, to
         * rename a directory that holds directories onto an existing one,
         * even an empty one. vaultd gets here only once the earlier marker's
         * certificate is signed; a crash before the rename leaves the vault
         * as it was, and a retry starts again. */
        if (gone == GB_OK) {
            st = empty_vault_dir(dead);
            if (st == GB_OK && rmdir(dead) != 0)
                st = from_errno(errno);
            if (st == GB_OK)
                st = fsync_dir(root, root);
        }
        if (st == GB_OK && rename(dir, dead) != 0)
            st = from_errno(errno);
        if (st == GB_OK)
            st = fsync_dir(root, root);
        if (st != GB_OK)
            return st;
    }
    /* Step 2: empty the marker. It stays until the certificate is signed. */
    st = empty_vault_dir(dead);
    return st == GB_OK ? fsync_dir(root, dead) : st;
}

gb_status_t vs_dead_empty(const char *root, gb_driver_id_t d)
{
    if (!driver_ok(d))
        return GB_EINVAL;
    char dead[VS_PATH_MAX];
    gb_status_t st = dead_path(dead, root, d);
    if (st == GB_OK)
        st = empty_vault_dir(dead);
    return st == GB_OK ? fsync_dir(root, dead) : st;
}

gb_status_t vs_dead_clear(const char *root, gb_driver_id_t d)
{
    if (!driver_ok(d))
        return GB_EINVAL;
    char dead[VS_PATH_MAX];
    const gb_status_t st = dead_path(dead, root, d);
    if (st != GB_OK)
        return st;
    if (rmdir(dead) != 0)
        return from_errno(errno);
    return fsync_dir(root, root);
}

/* The class directory of a record, checked to be real directories. */
static gb_status_t class_dir(char out[VS_PATH_MAX], const char *root, gb_driver_id_t d,
                             uint32_t cls)
{
    char dir[VS_PATH_MAX];
    gb_status_t st = path_of(dir, root, d, 0, NULL);
    if (st == GB_OK)
        st = path_of(out, root, d, cls, NULL);
    if (st == GB_OK)
        st = real_dir(dir);
    if (st == GB_OK)
        st = real_dir(out);
    return st;
}

gb_status_t vs_put(const char *root, gb_driver_id_t d, uint32_t cls, const char *name,
                   const uint8_t *blob, size_t len)
{
    if (!driver_ok(d) || !class_ok(cls) || !name_ok(name) || blob == NULL)
        return GB_EINVAL;
    char cdir[VS_PATH_MAX];
    const gb_status_t st = class_dir(cdir, root, d, cls);
    return st == GB_OK ? write_atomic(cdir, name, blob, len) : st;
}

gb_status_t vs_get(const char *root, gb_driver_id_t d, uint32_t cls, const char *name, uint8_t *buf,
                   size_t cap, size_t *len)
{
    if (!driver_ok(d) || !class_ok(cls) || !name_ok(name))
        return GB_EINVAL;
    char p[VS_PATH_MAX], cdir[VS_PATH_MAX];
    gb_status_t st = class_dir(cdir, root, d, cls);
    if (st == GB_OK)
        st = path_of(p, root, d, cls, name);
    return st == GB_OK ? read_file(p, buf, cap, len) : st;
}

gb_status_t vs_del(const char *root, gb_driver_id_t d, uint32_t cls, const char *name)
{
    if (!driver_ok(d) || !class_ok(cls) || !name_ok(name))
        return GB_EINVAL;
    char p[VS_PATH_MAX], cdir[VS_PATH_MAX];
    gb_status_t st = class_dir(cdir, root, d, cls);
    if (st == GB_OK)
        st = path_of(p, root, d, cls, name);
    if (st != GB_OK)
        return st;
    if (unlink(p) != 0)
        return from_errno(errno);
    return fsync_dir(root, cdir);
}

gb_status_t vs_each(const char *root, gb_driver_id_t d, uint32_t cls,
                    gb_status_t (*fn)(void *ctx, const char *name), void *ctx)
{
    if (!driver_ok(d) || !class_ok(cls) || fn == NULL)
        return GB_EINVAL;
    char cdir[VS_PATH_MAX];
    gb_status_t st = class_dir(cdir, root, d, cls);
    if (st != GB_OK)
        return st;
    DIR *dp = opendir(cdir);
    if (dp == NULL)
        return from_errno(errno);
    const struct dirent *e;
    errno = 0;
    while (st == GB_OK && (e = readdir(dp)) != NULL) {
        if (name_ok(e->d_name)) /* skips ".", "..", and *.tmp left by a crash */
            st = fn(ctx, e->d_name);
        errno = 0;
    }
    if (st == GB_OK && errno != 0)
        st = from_errno(errno);
    (void)closedir(dp);
    return st;
}

static gb_status_t count_one(void *ctx, const char *name)
{
    (void)name;
    (*(uint32_t *)ctx)++;
    return GB_OK;
}

gb_status_t vs_count(const char *root, gb_driver_id_t d, uint32_t cls, uint32_t *n)
{
    *n = 0;
    return vs_each(root, d, cls, count_one, n);
}

gb_status_t vs_state_write(const char *root, bool lockdown)
{
    uint8_t buf[5];
    memcpy(buf, STATE_MAGIC, sizeof STATE_MAGIC);
    buf[4] = lockdown ? 1u : 0u;
    return write_atomic(root, VS_STATE, buf, sizeof buf);
}

#define VS_RUN_LEN (16u + VS_RUN_DONE_BYTES)

/* The rules a run file keeps: the count matches the drivers marked, only
 * ids 1..GB_MAX_DRIVERS are marked, and first_seq is set once count is. */
static bool run_ok(const vs_run_t *r)
{
    uint32_t bits = 0;
    for (uint32_t d = 0; d < 8u * VS_RUN_DONE_BYTES; d++) {
        if (((unsigned)r->done[d / 8u] >> (d % 8u) & 1u) == 0u)
            continue;
        if (d == 0u || d > GB_MAX_DRIVERS)
            return false;
        bits++;
    }
    return r->count == bits && (r->count == 0u) == (r->first_seq == 0u);
}

gb_status_t vs_run_write(const char *root, const vs_run_t *r)
{
    if (root == NULL || r == NULL || !run_ok(r))
        return GB_EINVAL;
    uint8_t buf[VS_RUN_LEN];
    memcpy(buf, RUN_MAGIC, sizeof RUN_MAGIC);
    for (unsigned i = 0; i < 4u; i++)
        buf[4u + i] = (uint8_t)(r->count >> (8u * i));
    for (unsigned i = 0; i < 8u; i++)
        buf[8u + i] = (uint8_t)(r->first_seq >> (8u * i));
    memcpy(buf + 16u, r->done, VS_RUN_DONE_BYTES);
    return write_atomic(root, VS_RUN, buf, sizeof buf);
}

gb_status_t vs_run_load(const char *root, vs_run_t *r, bool *active)
{
    if (root == NULL || r == NULL || active == NULL)
        return GB_EINVAL;
    memset(r, 0, sizeof *r);
    *active = false;
    char p[VS_PATH_MAX];
    const int n = snprintf(p, sizeof p, "%s/%s", root, VS_RUN);
    if (n < 0 || (size_t)n >= sizeof p)
        return GB_EINVAL;
    uint8_t buf[VS_RUN_LEN];
    size_t len = 0;
    const gb_status_t st = read_file(p, buf, sizeof buf, &len);
    if (st == GB_ENOENT)
        return GB_OK;
    if (st != GB_OK)
        return st;
    if (len != VS_RUN_LEN || memcmp(buf, RUN_MAGIC, sizeof RUN_MAGIC) != 0)
        return GB_ECRYPTO;
    for (unsigned i = 0; i < 4u; i++)
        r->count |= (uint32_t)buf[4u + i] << (8u * i);
    for (unsigned i = 0; i < 8u; i++)
        r->first_seq |= (uint64_t)buf[8u + i] << (8u * i);
    memcpy(r->done, buf + 16u, VS_RUN_DONE_BYTES);
    if (!run_ok(r)) {
        memset(r, 0, sizeof *r);
        return GB_ECRYPTO;
    }
    *active = true;
    return GB_OK;
}

gb_status_t vs_run_clear(const char *root)
{
    if (root == NULL)
        return GB_EINVAL;
    char p[VS_PATH_MAX];
    const int n = snprintf(p, sizeof p, "%s/%s", root, VS_RUN);
    if (n < 0 || (size_t)n >= sizeof p)
        return GB_EINVAL;
    if (unlink(p) != 0 && errno != ENOENT)
        return from_errno(errno);
    return fsync_dir(root, root);
}
