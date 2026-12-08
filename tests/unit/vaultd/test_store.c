/*
 * test_store.c - vault_store.c on a real directory: argument checks, files
 * that vaultd did not write, and missing directories.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "gbfsync.h"
#include "tree.h"
#include "unity.h"
#include "vault_store.h"

static char root[64];
static const char NAME[] = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
static const uint8_t CHECK[32] = {1, 2, 3};

void setUp(void)
{
    (void)snprintf(root, sizeof root, "/tmp/gb_store_XXXXXX");
    TEST_ASSERT_NOT_NULL(mkdtemp(root));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, vs_init(root));
}

void tearDown(void)
{
    TEST_ASSERT_EQUAL_INT(0, tree_remove(root));
}

static void sub(char *out, size_t n, const char *rest)
{
    (void)snprintf(out, n, "%s/%s", root, rest);
}

static void write_bytes(const char *path, size_t len)
{
    FILE *f = fopen(path, "wb");
    TEST_ASSERT_NOT_NULL(f);
    for (size_t i = 0; i < len; i++)
        TEST_ASSERT_EQUAL_INT('x', fputc('x', f));
    TEST_ASSERT_EQUAL_INT(0, fclose(f));
}

/* Bad arguments are refused before anything touches the disk */
static void test_arguments(void)
{
    uint8_t buf[8];
    size_t n = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, vs_init(NULL));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, vs_init("relative"));
    char longroot[1100];
    memset(longroot, 'a', sizeof longroot - 1u);
    longroot[0] = '/';
    longroot[sizeof longroot - 1u] = '\0';
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, vs_init(longroot));

    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, vs_create(root, 0, CHECK, sizeof CHECK));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, vs_create(root, GB_MAX_DRIVERS + 1u, CHECK, 4));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, vs_create(root, 1, NULL, 4));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, vs_read_check(root, 0, buf, sizeof buf, &n));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, vs_destroy(root, 0));

    TEST_ASSERT_EQUAL_UINT32(GB_OK, vs_create(root, 1, CHECK, sizeof CHECK));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, vs_put(root, 1, 0, NAME, buf, 1));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, vs_put(root, 1, GB_CLASS_COUNT + 1u, NAME, buf, 1));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, vs_put(root, 1, 1, NAME, NULL, 1));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, vs_put(root, 1, 1, "short", buf, 1));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, vs_put(root, 1, 1, NULL, buf, 1));
    char upper[sizeof NAME];
    memcpy(upper, NAME, sizeof NAME);
    upper[0] = 'A'; /* hex names are lower case only */
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, vs_get(root, 1, 1, upper, buf, sizeof buf, &n));
    char longer[sizeof NAME + 1u];
    memcpy(longer, NAME, sizeof NAME - 1u);
    longer[sizeof NAME - 1u] = 'a';
    longer[sizeof NAME] = '\0';
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, vs_del(root, 1, 1, longer));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, vs_get(root, 0, 1, NAME, buf, sizeof buf, &n));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, vs_del(root, 1, 0, NAME));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, vs_each(root, 1, 1, NULL, NULL));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, vs_each(root, 0, 1, NULL, NULL));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, vs_dead_clear(root, 0));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, vs_dead_empty(root, GB_MAX_DRIVERS + 1u));
}

/* A root that is a file, or a directory others can use, is refused */
static void test_root_must_be_directory(void)
{
    char p[96];
    sub(p, sizeof p, "file");
    write_bytes(p, 1);
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, vs_init(p));
    /* a root others can enter or change is not vaultd's */
    TEST_ASSERT_EQUAL_INT(0, chmod(root, 0750));
    TEST_ASSERT_EQUAL_UINT32(GB_EPERM, vs_init(root));
    TEST_ASSERT_EQUAL_INT(0, chmod(root, 0701));
    TEST_ASSERT_EQUAL_UINT32(GB_EPERM, vs_init(root));
    TEST_ASSERT_EQUAL_INT(0, chmod(root, 0700));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, vs_init(root));
}

/* Files vaultd did not write: too big, not a regular file */
static void test_foreign_files(void)
{
    uint8_t buf[64];
    size_t n = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, vs_create(root, 2, CHECK, sizeof CHECK));
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, vs_create(root, 2, CHECK, sizeof CHECK)); /* exists */
    char p[160];
    sub(p, sizeof p, "002/check");
    write_bytes(p, sizeof buf + 1u);
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, vs_read_check(root, 2, buf, sizeof buf, &n));
    TEST_ASSERT_EQUAL_size_t(0, n);
    (void)snprintf(p, sizeof p, "%s/002/1/%s", root, NAME);
    TEST_ASSERT_EQUAL_INT(0, mkdir(p, 0700)); /* a directory where a record should be */
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, vs_get(root, 2, 1, NAME, buf, sizeof buf, &n));
    /* destroy refuses to delete a directory tree it did not make: the vault
     * is gone (renamed), the foreign entry is left for a person to look at */
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, vs_destroy(root, 2));
    (void)snprintf(p, sizeof p, "%s/002.dead/1/%s", root, NAME);
    TEST_ASSERT_EQUAL_INT(0, rmdir(p));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, vs_destroy(root, 2)); /* finishes */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, vs_dead_clear(root, 2));
    TEST_ASSERT_EQUAL_UINT32(GB_ENOENT, vs_destroy(root, 2));
    /* a file where a vault directory should be */
    sub(p, sizeof p, "003");
    write_bytes(p, 1);
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, vs_destroy(root, 3));
    bool seen[GB_MAX_DRIVERS + 1u], dead[GB_MAX_DRIVERS + 1u];
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, vs_scan(root, seen, dead)); /* start fails closed */
    TEST_ASSERT_EQUAL_INT(0, unlink(p));
    /* a check "file" that is a directory: that vault does not exist */
    sub(p, sizeof p, "004");
    TEST_ASSERT_EQUAL_INT(0, mkdir(p, 0700));
    sub(p, sizeof p, "004/check");
    TEST_ASSERT_EQUAL_INT(0, mkdir(p, 0700));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, vs_scan(root, seen, dead));
    TEST_ASSERT_FALSE(seen[4]);
    /* a symlinked vault directory, even one leading to a real vault, is
     * not ours: start fails closed rather than counting it */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, vs_create(root, 6, CHECK, sizeof CHECK));
    char target[160];
    sub(target, sizeof target, "006");
    sub(p, sizeof p, "005");
    TEST_ASSERT_EQUAL_INT(0, symlink(target, p));
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, vs_scan(root, seen, dead));
    TEST_ASSERT_EQUAL_INT(0, unlink(p));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, vs_scan(root, seen, dead));
    TEST_ASSERT_FALSE(seen[5]);
    TEST_ASSERT_TRUE(seen[6]);
}

/* A missing class or vault directory: an error, nothing created elsewhere */
static void test_missing_directories(void)
{
    uint8_t buf[8] = {0};
    uint32_t count = 7;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, vs_create(root, 5, CHECK, sizeof CHECK));
    char p[160];
    sub(p, sizeof p, "005/2");
    TEST_ASSERT_EQUAL_INT(0, rmdir(p));
    TEST_ASSERT_EQUAL_UINT32(GB_ENOENT, vs_put(root, 5, 2, NAME, buf, sizeof buf));
    TEST_ASSERT_EQUAL_UINT32(GB_ENOENT, vs_count(root, 5, 2, &count));
    TEST_ASSERT_EQUAL_UINT32(0, count);
    TEST_ASSERT_EQUAL_UINT32(GB_ENOENT, vs_del(root, 5, 1, NAME));
    /* destroy copes with the class directory already gone */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, vs_destroy(root, 5));
    /* creating under a root that has gone away fails and leaves nothing */
    char gone[96];
    sub(gone, sizeof gone, "gone");
    TEST_ASSERT_EQUAL_UINT32(GB_OK, vs_init(gone));
    char gone_sync[128];
    (void)snprintf(gone_sync, sizeof gone_sync, "%s/sync", gone);
    TEST_ASSERT_EQUAL_INT(0, unlink(gone_sync));
    TEST_ASSERT_EQUAL_INT(0, rmdir(gone));
    TEST_ASSERT_EQUAL_UINT32(GB_ENOENT, vs_create(gone, 1, CHECK, sizeof CHECK));
    TEST_ASSERT_NOT_EQUAL_INT(0, access(gone, F_OK));
    TEST_ASSERT_EQUAL_UINT32(GB_ENOENT, vs_state_write(gone, true));
}

/* Records: write replaces, leftovers of a crashed write are ignored */
static void test_records(void)
{
    uint8_t buf[16];
    size_t n = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, vs_create(root, 6, CHECK, sizeof CHECK));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, vs_put(root, 6, 3, NAME, (const uint8_t *)"first", 5));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, vs_put(root, 6, 3, NAME, (const uint8_t *)"second", 6));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, vs_get(root, 6, 3, NAME, buf, sizeof buf, &n));
    TEST_ASSERT_EQUAL_size_t(6, n);
    TEST_ASSERT_EQUAL_MEMORY("second", buf, 6);
    char p[200];
    (void)snprintf(p, sizeof p, "%s/006/3/%s.tmp", root, NAME);
    write_bytes(p, 3); /* a write cut off before its rename */
    uint32_t count = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, vs_count(root, 6, 3, &count));
    TEST_ASSERT_EQUAL_UINT32(1, count);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, vs_destroy(root, 6)); /* removes the leftover too */
}

/* Destroy is a rename to <ddd>.dead, then the marker is emptied; the marker
 * stays until vs_dead_clear */
static void test_destroy_marker(void)
{
    bool ex[GB_MAX_DRIVERS + 1u], dead[GB_MAX_DRIVERS + 1u];
    TEST_ASSERT_EQUAL_UINT32(GB_OK, vs_create(root, 7, CHECK, sizeof CHECK));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, vs_put(root, 7, 1, NAME, CHECK, 4));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, vs_destroy(root, 7));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, vs_scan(root, ex, dead));
    TEST_ASSERT_FALSE(ex[7]);
    TEST_ASSERT_TRUE(dead[7]);
    char p[160];
    sub(p, sizeof p, "007.dead");
    TEST_ASSERT_EQUAL_INT(0, rmdir(p)); /* empty, so rmdir works */
    TEST_ASSERT_EQUAL_INT(0, mkdir(p, 0700));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, vs_dead_clear(root, 7));
    TEST_ASSERT_EQUAL_UINT32(GB_ENOENT, vs_dead_clear(root, 7));
    TEST_ASSERT_EQUAL_UINT32(GB_ENOENT, vs_dead_empty(root, 7));
    TEST_ASSERT_EQUAL_UINT32(GB_ENOENT, vs_destroy(root, 7));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, vs_scan(root, ex, dead));
    TEST_ASSERT_FALSE(dead[7]);
}

/* A destroy cut off after its rename: the next call empties the marker;
 * a later vault with the same id replaces an emptied marker */
static void test_destroy_resumes(void)
{
    char live[160], dead[160], rec[300];
    sub(live, sizeof live, "008");
    sub(dead, sizeof dead, "008.dead");
    TEST_ASSERT_EQUAL_UINT32(GB_OK, vs_create(root, 8, CHECK, sizeof CHECK));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, vs_put(root, 8, 2, NAME, CHECK, 4));
    TEST_ASSERT_EQUAL_INT(0, rename(live, dead)); /* crash right after step 1 */
    (void)snprintf(rec, sizeof rec, "%s/2/%s", dead, NAME);
    TEST_ASSERT_EQUAL_INT(0, access(rec, F_OK));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, vs_dead_empty(root, 8));
    TEST_ASSERT_NOT_EQUAL_INT(0, access(rec, F_OK));
    /* a new vault 8 while the old marker is still there */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, vs_create(root, 8, CHECK, sizeof CHECK));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, vs_put(root, 8, 2, NAME, CHECK, 4));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, vs_destroy(root, 8));
    TEST_ASSERT_NOT_EQUAL_INT(0, access(live, F_OK));
    TEST_ASSERT_NOT_EQUAL_INT(0, access(rec, F_OK));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, vs_dead_clear(root, 8));
}

/* Symlinks where vaultd keeps directories are refused, and destroy never
 * deletes outside the vault */
static void test_symlinks_refused(void)
{
    char outside[96], victim[200], cls[160];
    sub(outside, sizeof outside, "outside");
    TEST_ASSERT_EQUAL_INT(0, mkdir(outside, 0700));
    (void)snprintf(victim, sizeof victim, "%s/%s", outside, NAME);
    write_bytes(victim, 4);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, vs_create(root, 9, CHECK, sizeof CHECK));
    sub(cls, sizeof cls, "009/3");
    TEST_ASSERT_EQUAL_INT(0, rmdir(cls));
    TEST_ASSERT_EQUAL_INT(0, symlink(outside, cls));
    uint8_t buf[8];
    size_t n = 0;
    uint32_t count = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, vs_get(root, 9, 3, NAME, buf, sizeof buf, &n));
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, vs_put(root, 9, 3, NAME, buf, 4));
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, vs_del(root, 9, 3, NAME));
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, vs_count(root, 9, 3, &count));
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, vs_destroy(root, 9));
    TEST_ASSERT_EQUAL_INT(0, access(victim, F_OK)); /* untouched */
    /* the vault directory itself as a symlink */
    char d10[96];
    sub(d10, sizeof d10, "010");
    TEST_ASSERT_EQUAL_INT(0, symlink(outside, d10));
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, vs_read_check(root, 10, buf, sizeof buf, &n));
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, vs_get(root, 10, 1, NAME, buf, sizeof buf, &n));
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, vs_destroy(root, 10));
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, vs_create(root, 10, CHECK, sizeof CHECK));
    TEST_ASSERT_EQUAL_INT(0, access(victim, F_OK));
    /* nit N2: a record file that is a symlink is not vaultd's: an error,
     * never data, and not "busy, retry" */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, vs_create(root, 11, CHECK, sizeof CHECK));
    char rec[200];
    sub(rec, sizeof rec, "011/3/");
    (void)strncat(rec, NAME, sizeof rec - strlen(rec) - 1u);
    TEST_ASSERT_EQUAL_INT(0, symlink(victim, rec));
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, vs_get(root, 11, 3, NAME, buf, sizeof buf, &n));
    TEST_ASSERT_EQUAL_INT(0, unlink(rec));
}

/* vs_init makes <root>/sync, vaultd's own empty file, and refuses anything
 * else in its place */
/* UT-M5-03 */
static void test_sync_file(void)
{
    char p[160], other[160];
    sub(p, sizeof p, "sync");
    struct stat sb;
    TEST_ASSERT_EQUAL_INT(0, lstat(p, &sb));
    TEST_ASSERT_TRUE(S_ISREG(sb.st_mode));
    TEST_ASSERT_EQUAL_UINT32(0600u, sb.st_mode & 0777u);
    TEST_ASSERT_EQUAL_INT64(0, sb.st_size);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, vs_init(root)); /* a second start keeps it */
    TEST_ASSERT_EQUAL_INT(0, chmod(p, 0640));
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, vs_init(root));
    TEST_ASSERT_EQUAL_INT(0, chmod(p, 0600));
    sub(other, sizeof other, "sync2");
    TEST_ASSERT_EQUAL_INT(0, link(p, other)); /* two links */
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, vs_init(root));
    TEST_ASSERT_EQUAL_INT(0, unlink(other));
    TEST_ASSERT_EQUAL_INT(0, unlink(p));
    TEST_ASSERT_EQUAL_INT(0, symlink("/tmp", p));
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, vs_init(root));
    TEST_ASSERT_EQUAL_INT(0, unlink(p));
    TEST_ASSERT_EQUAL_INT(0, mkfifo(p, 0600));
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, vs_init(root));
    TEST_ASSERT_EQUAL_INT(0, unlink(p));
    TEST_ASSERT_EQUAL_INT(0, mkdir(p, 0700));
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, vs_init(root));
    TEST_ASSERT_EQUAL_INT(0, rmdir(p));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, vs_init(root)); /* made again */
}

/* The anchor fsynced in place of a directory on QNX (gbfsync.h): only an
 * existing regular file of ours, with one link, on the same device; never
 * created, never a FIFO that would block */
/* UT-M5-03 */
static void test_fsync_anchor(void)
{
    char p[160], q[160];
    sub(p, sizeof p, "sync");
    struct stat sb;
    TEST_ASSERT_EQUAL_INT(0, stat(root, &sb));
    const dev_t dev = sb.st_dev;
    TEST_ASSERT_EQUAL_INT(0, gb_fsync_anchor(p, dev));
    TEST_ASSERT_EQUAL_INT(EXDEV, gb_fsync_anchor(p, dev + 1u));
    TEST_ASSERT_EQUAL_INT(EINVAL, gb_fsync_anchor(NULL, dev));
    sub(q, sizeof q, "missing");
    TEST_ASSERT_EQUAL_INT(ENOENT, gb_fsync_anchor(q, dev));
    TEST_ASSERT_EQUAL_INT(-1, access(q, F_OK)); /* not created */
    TEST_ASSERT_EQUAL_INT(0, mkfifo(q, 0600));
    TEST_ASSERT_NOT_EQUAL(0, gb_fsync_anchor(q, dev)); /* returns: ENXIO, no reader */
    TEST_ASSERT_EQUAL_INT(0, unlink(q));
    TEST_ASSERT_EQUAL_INT(0, symlink(p, q));
    TEST_ASSERT_EQUAL_INT(ELOOP, gb_fsync_anchor(q, dev));
    TEST_ASSERT_EQUAL_INT(0, unlink(q));
    TEST_ASSERT_EQUAL_INT(0, link(p, q));
    TEST_ASSERT_EQUAL_INT(EBUSY, gb_fsync_anchor(p, dev)); /* two links */
    TEST_ASSERT_EQUAL_INT(0, unlink(q));
    TEST_ASSERT_EQUAL_INT(0, gb_fsync_dir(root, p));
    TEST_ASSERT_EQUAL_INT(ENOENT, gb_fsync_dir(q, p));
    /* only a directory: a file or a FIFO in its place is refused, and the
     * FIFO does not block the open */
    TEST_ASSERT_EQUAL_INT(ENOTDIR, gb_fsync_dir(p, p));
    TEST_ASSERT_EQUAL_INT(0, mkfifo(q, 0600));
    TEST_ASSERT_EQUAL_INT(ENOTDIR, gb_fsync_dir(q, p));
    TEST_ASSERT_EQUAL_INT(0, unlink(q));
}

/* review nit: a file left at a temporary name (here a hard link to a file
 * outside the vault) is replaced, never written through */
/* UT-M5-03 */
static void test_tmp_never_written_through(void)
{
    char outside[96], tmp[96];
    (void)snprintf(outside, sizeof outside, "%s.outside", root);
    write_bytes(outside, 5);
    sub(tmp, sizeof tmp, "state.tmp");
    TEST_ASSERT_EQUAL_INT(0, link(outside, tmp));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, vs_state_write(root, true));
    FILE *f = fopen(outside, "rb");
    TEST_ASSERT_NOT_NULL(f);
    char got[6] = {0};
    TEST_ASSERT_EQUAL_size_t(5, fread(got, 1, 5, f));
    (void)fclose(f);
    TEST_ASSERT_EQUAL_STRING("xxxxx", got);
    TEST_ASSERT_EQUAL_INT(0, unlink(outside));
}

/* the assign hook sees the new directory empty, before anything is made in
 * it (on QNX: the domain goes on first, so everything inherits it); a hook
 * that fails leaves no directory */
static int assign_calls;
static bool assign_saw_empty;
static gb_status_t assign_status;
static gb_status_t assign_probe(void *ctx, const char *dir)
{
    assign_calls++;
    TEST_ASSERT_EQUAL_PTR(&assign_calls, ctx);
    DIR *d = opendir(dir);
    TEST_ASSERT_NOT_NULL(d);
    int n = 0;
    const struct dirent *e;
    while ((e = readdir(d)) != NULL)
        if (strcmp(e->d_name, ".") != 0 && strcmp(e->d_name, "..") != 0)
            n++;
    (void)closedir(d);
    assign_saw_empty = n == 0;
    return assign_status;
}

/* UT-M5-03 */
static void test_create_assigns_first(void)
{
    assign_calls = 0;
    assign_status = GB_OK;
    TEST_ASSERT_EQUAL_UINT32(
        GB_OK, vs_create_in(root, 12, CHECK, sizeof CHECK, assign_probe, &assign_calls));
    TEST_ASSERT_EQUAL_INT(1, assign_calls);
    TEST_ASSERT_TRUE(assign_saw_empty);
    uint8_t buf[64];
    size_t n = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, vs_read_check(root, 12, buf, sizeof buf, &n));
    assign_status = GB_EBUSY;
    TEST_ASSERT_EQUAL_UINT32(
        GB_EBUSY, vs_create_in(root, 13, CHECK, sizeof CHECK, assign_probe, &assign_calls));
    char p[96];
    sub(p, sizeof p, "013");
    struct stat sb;
    TEST_ASSERT_NOT_EQUAL_INT(0, lstat(p, &sb)); /* nothing left behind */
    TEST_ASSERT_EQUAL_UINT32(GB_ENOENT, vs_read_check(root, 13, buf, sizeof buf, &n));
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_arguments);
    RUN_TEST(test_root_must_be_directory);
    RUN_TEST(test_foreign_files);
    RUN_TEST(test_missing_directories);
    RUN_TEST(test_records);
    RUN_TEST(test_destroy_marker);
    RUN_TEST(test_destroy_resumes);
    RUN_TEST(test_symlinks_refused);
    RUN_TEST(test_sync_file);
    RUN_TEST(test_fsync_anchor);
    RUN_TEST(test_tmp_never_written_through);
    RUN_TEST(test_create_assigns_first);
    return UNITY_END();
}
