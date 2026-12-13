/*
 * test_gbmaint.c - the boot-time erase (SR-33, tab 3 step 5) on real files
 * under /tmp, with a fake mkfs that marks the vault "partition".
 *
 * Tab 7: UT-SR33-01 (an erase runs only when the keystore says it is
 * pending; it zeroes the vault and keystore, rebuilds the vault, writes a
 * fresh header at epoch + 1 and the identity file at that epoch; a cut-off
 * erase resumes from its note; it refuses while the vault is mounted and
 * before overwriting anything when the identity file is missing).
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "gbmaint.h"
#include "gbsvc.h"
#include "keystore.h"
#include "unity.h"

#define VAULT_BYTES (200u * 1024u + 123u) /* not a whole number of chunks */
#define KS_BYTES    ((size_t)KS_PHYS_SLOTS * KS_SLOT_SIZE)
#define MKFS_MARK   "QNX6FS-FAKE"

static char dir[64], ks_path[96], vault_path[96], id_path[96], note_path[96];
static gbmaint_env_t env;
static int mkfs_calls;
static gb_status_t mkfs_status;
static const uint8_t ID[GBSVC_DEVICE_ID_LEN] = {1, 2,  3,  4,  5,  6,  7,  8,
                                                9, 10, 11, 12, 13, 14, 15, 16};

static gb_status_t fake_mkfs(void *ctx, const char *dev)
{
    (void)ctx;
    mkfs_calls++;
    if (mkfs_status != GB_OK)
        return mkfs_status;
    const int fd = open(dev, O_WRONLY);
    if (fd < 0)
        return GB_EBUSY;
    const ssize_t n = pwrite(fd, MKFS_MARK, strlen(MKFS_MARK), 0);
    (void)close(fd);
    return n == (ssize_t)strlen(MKFS_MARK) ? GB_OK : GB_EBUSY;
}

static void fill_file(const char *path, size_t len, uint8_t byte, mode_t mode)
{
    const int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, mode);
    TEST_ASSERT_TRUE(fd >= 0);
    uint8_t buf[4096];
    memset(buf, byte, sizeof buf);
    size_t at = 0;
    while (at < len) {
        const size_t w = len - at < sizeof buf ? len - at : sizeof buf;
        TEST_ASSERT_EQUAL_INT((int)w, (int)pwrite(fd, buf, w, (off_t)at));
        at += w;
    }
    TEST_ASSERT_EQUAL_INT(0, close(fd));
}

/* A keystore with a header in the given state and a driver slot full of
 * bytes that must not survive an erase. */
static void make_keystore(uint32_t state, uint32_t epoch)
{
    fill_file(ks_path, KS_BYTES, 0, S_IRUSR | S_IWUSR);
    ks_file_t f;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, ks_file_open(&f, ks_path, false));
    const ks_backend_t b = ks_file_backend(&f);
    ks_header_t h;
    memset(&h, 0, sizeof h);
    h.epoch = epoch;
    h.state = state;
    h.owner = 0;
    memset(h.device_secret, 0x5A, sizeof h.device_secret);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, ks_store_header(&b, &h));
    ks_file_close(&f);
    const int fd = open(ks_path, O_WRONLY);
    TEST_ASSERT_TRUE(fd >= 0);
    uint8_t junk[KS_SLOT_SIZE];
    memset(junk, 0xA5, sizeof junk);
    TEST_ASSERT_EQUAL_INT((int)sizeof junk, (int)pwrite(fd, junk, sizeof junk, KS_SLOT_SIZE));
    TEST_ASSERT_EQUAL_INT((int)sizeof junk, (int)pwrite(fd, junk, sizeof junk,
                                                        (off_t)(KS_SLOTS + 1u) * KS_SLOT_SIZE));
    TEST_ASSERT_EQUAL_INT(0, close(fd));
}

static ks_header_t load_header(void)
{
    ks_file_t f;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, ks_file_open(&f, ks_path, false));
    const ks_backend_t b = ks_file_backend(&f);
    ks_header_t h;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, ks_load_header(&b, &h));
    ks_driver_t r;
    TEST_ASSERT_EQUAL_UINT32(GB_ENOENT, ks_load_driver(&b, 1, &r)); /* no driver left */
    ks_file_close(&f);
    return h;
}

/* The vault file: zero except the fake mkfs mark (when rebuilt). */
static void assert_vault_erased(bool rebuilt)
{
    FILE *f = fopen(vault_path, "rb");
    TEST_ASSERT_NOT_NULL(f);
    size_t at = 0;
    int c;
    const size_t mark = strlen(MKFS_MARK);
    while ((c = fgetc(f)) != EOF) {
        if (rebuilt && at < mark)
            TEST_ASSERT_EQUAL_INT(MKFS_MARK[at], c);
        else
            TEST_ASSERT_EQUAL_INT(0, c);
        at++;
    }
    TEST_ASSERT_EQUAL_INT(0, fclose(f));
    TEST_ASSERT_EQUAL_size_t(VAULT_BYTES, at);
}

static void assert_vault_untouched(void)
{
    FILE *f = fopen(vault_path, "rb");
    TEST_ASSERT_NOT_NULL(f);
    int c;
    size_t at = 0;
    while ((c = fgetc(f)) != EOF) {
        TEST_ASSERT_EQUAL_INT(0xEE, c);
        at++;
    }
    TEST_ASSERT_EQUAL_INT(0, fclose(f));
    TEST_ASSERT_EQUAL_size_t(VAULT_BYTES, at);
}

void setUp(void)
{
    (void)snprintf(dir, sizeof dir, "/tmp/gb_maint_XXXXXX");
    TEST_ASSERT_NOT_NULL(mkdtemp(dir));
    (void)snprintf(ks_path, sizeof ks_path, "%s/keystore", dir);
    (void)snprintf(vault_path, sizeof vault_path, "%s/vault", dir);
    (void)snprintf(id_path, sizeof id_path, "%s/identity", dir);
    (void)snprintf(note_path, sizeof note_path, "%s/erase.note", dir);
    fill_file(vault_path, VAULT_BYTES, 0xEE, S_IRUSR | S_IWUSR);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbsvc_identity_store(id_path, ID, 7));
    mkfs_calls = 0;
    mkfs_status = GB_OK;
    memset(&env, 0, sizeof env);
    env.keystore = ks_path;
    env.vault = vault_path;
    env.mountpoint = NULL;
    env.identity = id_path;
    env.note = note_path;
    env.ops = (gbmaint_ops_t){fake_mkfs, NULL};
}

void tearDown(void)
{
    (void)unlink(ks_path);
    (void)unlink(vault_path);
    (void)unlink(id_path);
    (void)unlink(note_path);
    (void)rmdir(dir);
}

static void assert_erased_at(uint32_t epoch)
{
    gbsvc_erase_note_t n;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbsvc_erase_note_load(note_path, &n));
    TEST_ASSERT_EQUAL_UINT32(GBSVC_ERASE_DONE, n.step);
    TEST_ASSERT_EQUAL_UINT32(epoch, n.epoch);
    TEST_ASSERT_EQUAL_UINT64(VAULT_BYTES, n.vault_bytes);
    TEST_ASSERT_EQUAL_UINT64(KS_BYTES, n.keystore_bytes);
    assert_vault_erased(true);
    ks_header_t h = load_header();
    TEST_ASSERT_EQUAL_UINT32(epoch, h.epoch);
    TEST_ASSERT_EQUAL_UINT32(KS_NORMAL, h.state);
    TEST_ASSERT_EQUAL_UINT32(0, h.owner);
    uint8_t old[GBC_SECRET_LEN], zero[GBC_SECRET_LEN];
    memset(old, 0x5A, sizeof old);
    memset(zero, 0, sizeof zero);
    TEST_ASSERT_TRUE(memcmp(h.device_secret, old, sizeof old) != 0);
    TEST_ASSERT_TRUE(memcmp(h.device_secret, zero, sizeof zero) != 0);
    ks_header_wipe(&h);
    uint8_t id[GBSVC_DEVICE_ID_LEN];
    uint32_t e = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbsvc_identity_load(id_path, id, &e));
    TEST_ASSERT_EQUAL_UINT32(epoch, e);
    TEST_ASSERT_EQUAL_MEMORY(ID, id, sizeof id);
}

/* No pending erase (a normal header, a handover not yet at
 * step 4, an empty or damaged keystore): nothing is touched */
/* UT-SR33-01 */
static void test_nothing_pending(void)
{
    gbmaint_result_t r;
    const uint32_t states[] = {KS_NORMAL, KS_HANDOVER_STARTED};
    for (size_t i = 0; i < sizeof states / sizeof states[0]; i++) {
        make_keystore(states[i], 7);
        TEST_ASSERT_EQUAL_UINT32(GB_OK, gbmaint_run(&env, &r));
        TEST_ASSERT_EQUAL_INT(GBMAINT_NOTHING, r.outcome);
    }
    fill_file(ks_path, KS_BYTES, 0, S_IRUSR | S_IWUSR); /* never written */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbmaint_run(&env, &r));
    TEST_ASSERT_EQUAL_INT(GBMAINT_NOTHING, r.outcome);
    fill_file(ks_path, KS_BYTES, 0x33, S_IRUSR | S_IWUSR); /* damaged: never guessed at */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbmaint_run(&env, &r));
    TEST_ASSERT_EQUAL_INT(GBMAINT_NOTHING, r.outcome);
    TEST_ASSERT_EQUAL_INT(0, mkfs_calls);
    assert_vault_untouched();
    TEST_ASSERT_EQUAL_INT(-1, access(note_path, F_OK));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbmaint_run(NULL, &r));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbmaint_run(&env, NULL));
}

/* A pending erase runs every step once; a second run finds
 * nothing to do */
/* UT-SR33-01 */
static void test_full_erase(void)
{
    make_keystore(KS_ERASE_PENDING, 7);
    gbmaint_result_t r;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbmaint_run(&env, &r));
    TEST_ASSERT_EQUAL_INT(GBMAINT_ERASED, r.outcome);
    TEST_ASSERT_EQUAL_UINT32(0, r.resumed_from);
    TEST_ASSERT_EQUAL_UINT32(GBSVC_ERASE_DONE, r.note.step);
    TEST_ASSERT_EQUAL_UINT32(8, r.note.epoch);
    TEST_ASSERT_EQUAL_INT(1, mkfs_calls);
    assert_erased_at(8);

    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbmaint_run(&env, &r));
    TEST_ASSERT_EQUAL_INT(GBMAINT_NOTHING, r.outcome);
    TEST_ASSERT_EQUAL_INT(1, mkfs_calls);
    assert_erased_at(8);
}

/* Mkfs fails after both overwrites; the next boot resumes at
 * the rebuild (the keystore no longer says anything is pending) */
/* UT-SR33-01 */
static void test_resume_after_mkfs_failure(void)
{
    make_keystore(KS_ERASE_PENDING, 7);
    mkfs_status = GB_EBUSY;
    gbmaint_result_t r;
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, gbmaint_run(&env, &r));
    gbsvc_erase_note_t n;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbsvc_erase_note_load(note_path, &n));
    TEST_ASSERT_EQUAL_UINT32(GBSVC_ERASE_KEYSTORE_ZEROED, n.step);
    TEST_ASSERT_EQUAL_UINT32(8, n.epoch);
    assert_vault_erased(false);

    mkfs_status = GB_OK;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbmaint_run(&env, &r));
    TEST_ASSERT_EQUAL_INT(GBMAINT_ERASED, r.outcome);
    TEST_ASSERT_EQUAL_UINT32(GBSVC_ERASE_KEYSTORE_ZEROED, r.resumed_from);
    assert_erased_at(8);
}

/* A note from any step before DONE resumes there and ends at
 * the same result */
/* UT-SR33-01 */
static void test_resume_each_step(void)
{
    for (uint32_t step = GBSVC_ERASE_STARTED; step < GBSVC_ERASE_DONE; step++) {
        make_keystore(KS_ERASE_PENDING, 7);
        fill_file(vault_path, VAULT_BYTES, 0xEE, S_IRUSR | S_IWUSR);
        if (step > GBSVC_ERASE_STARTED)
            fill_file(vault_path, VAULT_BYTES, 0, S_IRUSR | S_IWUSR);
        if (step > GBSVC_ERASE_VAULT_ZEROED)
            fill_file(ks_path, KS_BYTES, 0, S_IRUSR | S_IWUSR);
        if (step > GBSVC_ERASE_KEYSTORE_ZEROED)
            TEST_ASSERT_EQUAL_UINT32(GB_OK, fake_mkfs(NULL, vault_path));
        if (step > GBSVC_ERASE_VAULT_REBUILT) {
            make_keystore(KS_NORMAL, 8);
            fill_file(ks_path, KS_BYTES, 0, S_IRUSR | S_IWUSR);
            ks_file_t f;
            TEST_ASSERT_EQUAL_UINT32(GB_OK, ks_file_open(&f, ks_path, false));
            const ks_backend_t b = ks_file_backend(&f);
            ks_header_t h = {8, KS_NORMAL, 0, {0}};
            memset(h.device_secret, 0x77, sizeof h.device_secret);
            TEST_ASSERT_EQUAL_UINT32(GB_OK, ks_store_header(&b, &h));
            ks_file_close(&f);
        }
        gbsvc_erase_note_t n = {step, 8, step > GBSVC_ERASE_STARTED ? VAULT_BYTES : 0,
                                step > GBSVC_ERASE_VAULT_ZEROED ? KS_BYTES : 0};
        TEST_ASSERT_EQUAL_UINT32(GB_OK, gbsvc_erase_note_store(note_path, &n));
        gbmaint_result_t r;
        TEST_ASSERT_EQUAL_UINT32(GB_OK, gbmaint_run(&env, &r));
        TEST_ASSERT_EQUAL_INT(GBMAINT_ERASED, r.outcome);
        TEST_ASSERT_EQUAL_UINT32(step, r.resumed_from);
        assert_erased_at(8);
        (void)unlink(note_path);
    }
}

/* UT-SR33-01: a mounted vault is never overwritten or rebuilt */
static void test_refuses_while_mounted(void)
{
    struct stat a, b;
    if (stat("/proc", &a) != 0 || stat("/", &b) != 0 || a.st_dev == b.st_dev)
        TEST_IGNORE_MESSAGE("no /proc mount to stand in for a mounted vault");
    make_keystore(KS_ERASE_PENDING, 7);
    env.mountpoint = "/proc";
    gbmaint_result_t r;
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, gbmaint_run(&env, &r));
    assert_vault_untouched();
    TEST_ASSERT_EQUAL_INT(0, mkfs_calls);

    env.mountpoint = dir; /* a plain directory: nothing mounted on it */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbmaint_run(&env, &r));
    TEST_ASSERT_EQUAL_INT(GBMAINT_ERASED, r.outcome);
    assert_erased_at(8);
}

/* UT-SR33-01: without the identity file nothing is overwritten */
static void test_identity_needed_first(void)
{
    make_keystore(KS_ERASE_PENDING, 7);
    TEST_ASSERT_EQUAL_INT(0, unlink(id_path));
    gbmaint_result_t r;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbmaint_run(&env, &r));
    assert_vault_untouched();
    TEST_ASSERT_EQUAL_INT(-1, access(note_path, F_OK));
    ks_file_t f;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, ks_file_open(&f, ks_path, false));
    const ks_backend_t b = ks_file_backend(&f);
    ks_header_t h;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, ks_load_header(&b, &h));
    TEST_ASSERT_EQUAL_UINT32(KS_ERASE_PENDING, h.state);
    ks_file_close(&f);
}

/* UT-SR33-01: an epoch that cannot go up stops the erase */
static void test_epoch_limit(void)
{
    make_keystore(KS_ERASE_PENDING, UINT32_MAX - 1u);
    gbmaint_result_t r;
    TEST_ASSERT_EQUAL_UINT32(GB_EFULL, gbmaint_run(&env, &r));
    assert_vault_untouched();
}

/* UT-SR33-01: the note and identity codecs and the overwrite itself */
static void test_codecs_and_zero(void)
{
    gbsvc_erase_note_t n = {GBSVC_ERASE_DONE, 9, 123456789012ull, 52224}, m;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbsvc_erase_note_store(note_path, &n));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbsvc_erase_note_load(note_path, &m));
    TEST_ASSERT_EQUAL_MEMORY(&n, &m, sizeof n);
    TEST_ASSERT_EQUAL_UINT32(GB_ENOENT, gbsvc_erase_note_load("/nonexistent/x", &m));

    const char *bad[] = {"",
                         "GBMAINT1 6 9 1\n",
                         "GBMAINT1 6 09 1 1\n",
                         "GBMAINT2 6 9 1 1\n",
                         "GBMAINT1 6 9 1 1",
                         "GBMAINT1 6 9 1 1 \n",
                         "GBMAINT1 x 9 1 1\n"};
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        FILE *f = fopen(note_path, "w");
        TEST_ASSERT_NOT_NULL(f);
        (void)fputs(bad[i], f);
        TEST_ASSERT_EQUAL_INT(0, fclose(f));
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(GB_EINVAL, gbsvc_erase_note_load(note_path, &m), bad[i]);
    }

    const uint8_t zero_id[GBSVC_DEVICE_ID_LEN] = {0};
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbsvc_identity_store(id_path, zero_id, 3));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbsvc_identity_store(id_path, ID, 0));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbsvc_identity_store(id_path, ID, UINT32_MAX));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbsvc_identity_store(id_path, ID, 12));
    uint8_t id[GBSVC_DEVICE_ID_LEN];
    uint32_t e = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbsvc_identity_load(id_path, id, &e));
    TEST_ASSERT_EQUAL_UINT32(12, e);
    TEST_ASSERT_EQUAL_MEMORY(ID, id, sizeof id);

    uint64_t bytes = 1;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbmaint_zero(vault_path, &bytes));
    TEST_ASSERT_EQUAL_UINT64(VAULT_BYTES, bytes);
    assert_vault_erased(false);
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbmaint_zero("/nonexistent/x", &bytes));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbmaint_zero(NULL, &bytes));
    fill_file(vault_path, 0, 0, S_IRUSR | S_IWUSR);
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, gbmaint_zero(vault_path, &bytes)); /* empty */
    char link_path[128];
    (void)snprintf(link_path, sizeof link_path, "%s/link", dir);
    TEST_ASSERT_EQUAL_INT(0, symlink(ks_path, link_path));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbmaint_zero(link_path, &bytes)); /* never followed */
    (void)unlink(link_path);
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_nothing_pending);
    RUN_TEST(test_full_erase);
    RUN_TEST(test_resume_after_mkfs_failure);
    RUN_TEST(test_resume_each_step);
    RUN_TEST(test_refuses_while_mounted);
    RUN_TEST(test_identity_needed_first);
    RUN_TEST(test_epoch_limit);
    RUN_TEST(test_codecs_and_zero);
    return UNITY_END();
}
