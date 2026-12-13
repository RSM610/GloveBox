/*
 * test_export.c - keyd's S2 debug export (keyd_export.h, test builds only)
 * against a keystore file, checked with gbcarve's own search.
 *
 * Tab 7: UT-SR33-03 (the export lists the device secret and every wrapper;
 * gbcarve finds them in the keystore before the erase and none after;
 * patterns survive the handover; a file the export did not write is never
 * overwritten; an all-zero value, such as a wiped header's secret, is
 * never listed).
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "gbcarve.h"
#include "keyd_export.h"
#include "unity.h"

#define KS_BYTES ((off_t)KS_PHYS_SLOTS * KS_SLOT_SIZE)
#define WRAP_LEN (GBC_NONCE_LEN + 32u + GBC_TAG_LEN)

static char dir[64], ks_path[96], list_path[96];
static ks_file_t f;
static ks_backend_t b;

void setUp(void)
{
    (void)snprintf(dir, sizeof dir, "/tmp/gb_export_XXXXXX");
    TEST_ASSERT_NOT_NULL(mkdtemp(dir));
    (void)snprintf(ks_path, sizeof ks_path, "%s/keystore", dir);
    (void)snprintf(list_path, sizeof list_path, "%s/export.list", dir);
    const int fd = open(ks_path, O_WRONLY | O_CREAT | O_EXCL, S_IRUSR | S_IWUSR);
    TEST_ASSERT_TRUE(fd >= 0);
    TEST_ASSERT_EQUAL_INT(0, ftruncate(fd, KS_BYTES));
    TEST_ASSERT_EQUAL_INT(0, close(fd));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, ks_file_open(&f, ks_path, false));
    b = ks_file_backend(&f);
}

void tearDown(void)
{
    ks_file_close(&f);
    (void)unlink(ks_path);
    (void)unlink(list_path);
    (void)rmdir(dir);
}

static void store_header(uint32_t state, uint8_t fill)
{
    ks_header_t h;
    memset(&h, 0, sizeof h);
    h.epoch = 3;
    h.state = state;
    memset(h.device_secret, fill, sizeof h.device_secret);
    h.device_secret[0] = 0x01; /* not all one byte, as a real secret */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, ks_store_header(&b, &h));
}

static void store_driver(gb_driver_id_t d, uint8_t fill, bool recovery)
{
    ks_driver_t r;
    memset(&r, 0, sizeof r);
    r.enrolled = 1;
    r.vkey_len = 32;
    r.phone_len = WRAP_LEN;
    memset(r.phone, fill, WRAP_LEN);
    r.phone_kdf = (gbc_scrypt_params_t){1024, 8, 1};
    if (recovery) {
        r.recovery_len = WRAP_LEN;
        memset(r.recovery, (uint8_t)(fill + 1u), WRAP_LEN);
        r.recovery_kdf = (gbc_scrypt_params_t){1024, 8, 1};
    }
    TEST_ASSERT_EQUAL_UINT32(GB_OK, ks_store_driver(&b, d, &r));
}

/* Lines of the list that are patterns. */
static size_t patterns(void)
{
    FILE *l = fopen(list_path, "r");
    TEST_ASSERT_NOT_NULL(l);
    char line[512];
    size_t n = 0;
    TEST_ASSERT_NOT_NULL(fgets(line, sizeof line, l));
    TEST_ASSERT_EQUAL_STRING(KEYD_EXPORT_BANNER "\n", line);
    while (fgets(line, sizeof line, l) != NULL)
        if (strncmp(line, "hex:", 4) == 0)
            n++;
    TEST_ASSERT_EQUAL_INT(0, fclose(l));
    return n;
}

static int carve(void)
{
    char *argv[] = {"gbcarve", "-l", list_path, ks_path, NULL};
    gbc_opts_t o;
    FILE *sink = fopen("/dev/null", "w");
    TEST_ASSERT_NOT_NULL(sink);
    TEST_ASSERT_EQUAL_INT(0, gbc_parse(4, argv, &o, sink));
    const int rc = gbc_run(&o, sink, sink);
    TEST_ASSERT_EQUAL_INT(0, fclose(sink));
    return rc;
}

/* UT-SR33-03 */
static void test_export_found_before_and_gone_after(void)
{
    store_header(KS_NORMAL, 0x5A);
    store_driver(1, 0x11, true);
    store_driver(7, 0x21, false);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, keyd_export(&b, list_path));
    TEST_ASSERT_EQUAL_size_t(4, patterns()); /* secret, 1 phone, 1 recovery, 7 phone */
    struct stat sb;
    TEST_ASSERT_EQUAL_INT(0, stat(list_path, &sb));
    TEST_ASSERT_EQUAL_UINT32(0600, sb.st_mode & 0777u);
    TEST_ASSERT_EQUAL_INT(GBC_FOUND, carve());

    /* Again: nothing new, nothing doubled. */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, keyd_export(&b, list_path));
    TEST_ASSERT_EQUAL_size_t(4, patterns());

    /* The handover wipes the secret and the slots: the list keeps them. */
    store_header(KS_ERASE_PENDING, 0x00);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, ks_erase_slot(&b, 1));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, ks_erase_slot(&b, 7));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, keyd_export(&b, list_path));
    TEST_ASSERT_EQUAL_size_t(5, patterns()); /* + the pending header's secret */

    /* The boot-time erase zeroes the partition: gbcarve finds nothing. */
    const int fd = open(ks_path, O_WRONLY | O_TRUNC);
    TEST_ASSERT_TRUE(fd >= 0);
    TEST_ASSERT_EQUAL_INT(0, ftruncate(fd, KS_BYTES));
    TEST_ASSERT_EQUAL_INT(0, close(fd));
    TEST_ASSERT_EQUAL_INT(GBC_NONE, carve());
}

/* UT-SR33-03 */
static void test_export_refuses_foreign_file(void)
{
    store_header(KS_NORMAL, 0x5A);
    FILE *l = fopen(list_path, "w");
    TEST_ASSERT_NOT_NULL(l);
    (void)fputs("GLOVEBOX-MARKER-A1\n", l);
    TEST_ASSERT_EQUAL_INT(0, fclose(l));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, keyd_export(&b, list_path));
    l = fopen(list_path, "r");
    TEST_ASSERT_NOT_NULL(l);
    char line[64];
    TEST_ASSERT_NOT_NULL(fgets(line, sizeof line, l));
    TEST_ASSERT_EQUAL_STRING("GLOVEBOX-MARKER-A1\n", line); /* untouched */
    TEST_ASSERT_EQUAL_INT(0, fclose(l));

    l = fopen(list_path, "w"); /* ours, with a damaged line */
    TEST_ASSERT_NOT_NULL(l);
    (void)fprintf(l, "%s\nhex:abc\n", KEYD_EXPORT_BANNER);
    TEST_ASSERT_EQUAL_INT(0, fclose(l));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, keyd_export(&b, list_path));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, keyd_export(NULL, list_path));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, keyd_export(&b, NULL));
}

/* UT-SR33-03 */
static void test_export_empty_keystore(void)
{
    TEST_ASSERT_EQUAL_UINT32(GB_OK, keyd_export(&b, list_path)); /* nothing to list yet */
    TEST_ASSERT_EQUAL_size_t(0, patterns());
}

/* UT-SR33-03 */
static void test_export_skips_blank_secret(void)
{
    ks_header_t h;
    memset(&h, 0, sizeof h); /* a wiped header: the secret is all zero */
    h.epoch = 3;
    h.state = KS_ERASE_PENDING;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, ks_store_header(&b, &h));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, keyd_export(&b, list_path));
    TEST_ASSERT_EQUAL_size_t(0, patterns());
    FILE *l = fopen(list_path, "r");
    TEST_ASSERT_NOT_NULL(l);
    char line[512];
    while (fgets(line, sizeof line, l) != NULL)
        TEST_ASSERT_TRUE(strncmp(line, "hex:00", 6) != 0);
    TEST_ASSERT_EQUAL_INT(0, fclose(l));

    store_header(KS_NORMAL, 0x5A); /* a real one is still listed */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, keyd_export(&b, list_path));
    TEST_ASSERT_EQUAL_size_t(1, patterns());
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_export_found_before_and_gone_after);
    RUN_TEST(test_export_refuses_foreign_file);
    RUN_TEST(test_export_empty_keystore);
    RUN_TEST(test_export_skips_blank_secret);
    return UNITY_END();
}
