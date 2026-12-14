/*
 * test_gbcarve.c - gbcarve (H1) on images with data at known offsets.
 * Tab 7: UT-H1-01 (markers at known offsets, ASCII and UTF-16: all found,
 * offsets right).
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
#include "unity.h"

static char dir[64], img_path[96], list_path[96];
static uint8_t img[8192];

void setUp(void)
{
    (void)snprintf(dir, sizeof dir, "/tmp/gb_carve_XXXXXX");
    TEST_ASSERT_NOT_NULL(mkdtemp(dir));
    (void)snprintf(img_path, sizeof img_path, "%s/disk.img", dir);
    (void)snprintf(list_path, sizeof list_path, "%s/markers.txt", dir);
    memset(img, 0, sizeof img);
}

void tearDown(void)
{
    (void)unlink(img_path);
    (void)unlink(list_path);
    (void)rmdir(dir);
}

static void spit(const char *path, const void *buf, size_t n)
{
    FILE *f = fopen(path, "wb");
    TEST_ASSERT_NOT_NULL(f);
    TEST_ASSERT_EQUAL_size_t(n, fwrite(buf, 1, n, f));
    TEST_ASSERT_EQUAL_INT(0, fclose(f));
}

static void list(const char *text)
{
    spit(list_path, text, strlen(text));
}

static void put(size_t at, const void *p, size_t n)
{
    TEST_ASSERT_TRUE(at + n <= sizeof img);
    memcpy(img + at, p, n);
}

/* text as UTF-16, little or big endian */
static size_t utf16(const char *t, bool le, uint8_t *out)
{
    const size_t n = strlen(t);
    for (size_t i = 0; i < n; i++) {
        out[2u * i + (le ? 0u : 1u)] = (uint8_t)t[i];
        out[2u * i + (le ? 1u : 0u)] = 0u;
    }
    return 2u * n;
}

static gbc_opts_t opts(size_t chunk)
{
    gbc_opts_t o;
    memset(&o, 0, sizeof o);
    o.image = img_path;
    o.list = list_path;
    o.max_offsets = 20u;
    o.chunk = chunk;
    return o;
}

static gbc_t c;

static void scan(const gbc_opts_t *o)
{
    TEST_ASSERT_EQUAL_INT(0, gbc_load_list(&c, o, stderr));
    TEST_ASSERT_EQUAL_INT(0, gbc_scan(&c, o, stderr));
}

static void assert_at(size_t pat, const uint64_t *want, size_t n)
{
    TEST_ASSERT_EQUAL_UINT64(n, c.pat[pat].count);
    for (size_t i = 0; i < n; i++)
        TEST_ASSERT_EQUAL_UINT64(want[i], c.pat[pat].at[i]);
}

static char out_text[8192];

static int run(const char *const *args, size_t nargs)
{
    static const char prog[] = "gbcarve";
    char *argv[12];
    argv[0] = (char *)(uintptr_t)prog;
    for (size_t i = 0; i < nargs; i++)
        argv[i + 1u] = (char *)(uintptr_t)args[i];
    gbc_opts_t o;
    FILE *out = tmpfile();
    TEST_ASSERT_NOT_NULL(out);
    int rc = gbc_parse((int)nargs + 1, argv, &o, out);
    if (rc == 0) {
        o.chunk = 64u;
        rc = gbc_run(&o, out, out);
    }
    memset(out_text, 0, sizeof out_text);
    TEST_ASSERT_EQUAL_INT(0, fseek(out, 0, SEEK_SET));
    const size_t n = fread(out_text, 1, sizeof out_text - 1u, out);
    out_text[n] = '\0';
    (void)fclose(out);
    return rc;
}

static void assert_says(const char *want)
{
    if (strstr(out_text, want) == NULL)
        TEST_FAIL_MESSAGE(out_text);
}

/* The S2 marker list: every form at its offset, including matches that
 * cross a chunk boundary (chunks of 64 bytes) and overlapping ones. */
/* UT-H1-01: markers at known offsets, ASCII and UTF-16, all found */
static void test_markers_at_known_offsets(void)
{
    uint8_t w[64];
    put(10, "GBMARK-NAV", 10);
    put(60, "GBMARK-NAV", 10); /* across the first chunk boundary */
    put(1000, "x", 1);         /* keeps the UTF-16 forms below one byte apart */
    size_t wn = utf16("GBMARK-NAV", true, w);
    put(1001, w, wn);
    put(3001, "x", 1);
    wn = utf16("GBMARK-NAV", false, w);
    put(3002, w, wn);
    put(3022, "y", 1); /* else the LE form would match from 3003 */
    const uint8_t secret[] = {0x9a, 0x00, 0x00, 0x41, 0xff};
    put(5000, secret, sizeof secret);
    put(8187, secret, sizeof secret); /* the very end of the image */
    put(7000, "AAAAA", 5);
    spit(img_path, img, sizeof img);
    list("# S2 markers\n\nGBMARK-NAV\r\nhex:9A000041ff\nAAA\n");
    const gbc_opts_t o = opts(64u);
    scan(&o);
    TEST_ASSERT_EQUAL_size_t(7, c.npat); /* 3 + 1 + 3 */
    TEST_ASSERT_EQUAL_INT(GBC_ASCII, c.pat[0].form);
    const uint64_t ascii[] = {10, 60};
    assert_at(0, ascii, 2);
    const uint64_t le[] = {1001};
    assert_at(1, le, 1);
    TEST_ASSERT_EQUAL_INT(GBC_UTF16BE, c.pat[2].form);
    const uint64_t be[] = {3002};
    assert_at(2, be, 1);
    TEST_ASSERT_EQUAL_INT(GBC_BYTES, c.pat[3].form);
    TEST_ASSERT_EQUAL_UINT(4, c.pat[3].line);
    const uint64_t bytes[] = {5000, 8187};
    assert_at(3, bytes, 2);
    const uint64_t overlap[] = {7000, 7001, 7002}; /* AAA in AAAAA */
    assert_at(4, overlap, 3);
    gbc_free(&c);
}

/* The longest byte pattern (1024 bytes, a stretch of zeros inside it) is
 * found whole, and its bytes never appear in any output; one byte more is
 * refused */
static void test_longest_pattern(void)
{
    static uint8_t big[16384];
    uint8_t pat[GBC_MAX_BYTES];
    for (size_t i = 0; i < sizeof pat; i++)
        pat[i] = (uint8_t)(i * 7u + 1u);
    memset(pat + 519, 0, 32);
    memcpy(big + 100, pat, sizeof pat);
    memcpy(big + 9000, pat, sizeof pat - 1u); /* one byte short: not a match */
    spit(img_path, big, sizeof big);
    static char text[8 + 2u * GBC_MAX_BYTES];
    size_t n = (size_t)snprintf(text, sizeof text, "hex:");
    for (size_t i = 0; i < sizeof pat; i++)
        n += (size_t)snprintf(text + n, sizeof text - n, "%02x", pat[i]);
    text[n++] = '\n';
    text[n] = '\0';
    list(text);
    const char *args[] = {"-l", list_path, img_path};
    TEST_ASSERT_EQUAL_INT(GBC_FOUND, run(args, 3));
    assert_says("FOUND hex pattern on list line 1 (1024 bytes): 1 at 100\n");
    char probe[17];
    memcpy(probe, text + 4, 16); /* the first 8 bytes, as hex */
    probe[16] = '\0';
    TEST_ASSERT_NULL(strstr(out_text, probe));
    text[n - 1u] = '0';
    text[n] = '0'; /* 1025 bytes */
    text[n + 1u] = '\n';
    text[n + 2u] = '\0';
    list(text);
    TEST_ASSERT_EQUAL_INT(GBC_USAGE, run(args, 3));
    assert_says("line 1: hex: takes 1 to 1024 bytes");
    TEST_ASSERT_NULL(strstr(out_text, probe));
}

/* Every position against small chunks: each copy found once, at its offset */
static void test_every_position_across_chunks(void)
{
    list("hex:0102030405060708090a\n");
    const uint8_t pat[] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10};
    const size_t chunks[] = {1u, 7u, 16u, 64u};
    for (size_t k = 0; k < 4; k++) {
        for (size_t at = 0; at + sizeof pat <= 200u; at++) {
            memset(img, 0, sizeof img);
            put(at, pat, sizeof pat);
            spit(img_path, img, 200);
            const gbc_opts_t o = opts(chunks[k]);
            scan(&o);
            TEST_ASSERT_EQUAL_UINT64(1, c.pat[0].count);
            TEST_ASSERT_EQUAL_UINT64(at, c.pat[0].at[0]);
            gbc_free(&c);
        }
    }
}

/* A byte range (a partition): offsets stay absolute; a match only partly
 * inside the range is not reported */
static void test_range(void)
{
    put(100, "GBMARK", 6);
    put(509, "GBMARK", 6); /* straddles the range start */
    put(600, "GBMARK", 6);
    put(1019, "GBMARK", 6); /* straddles the range end */
    spit(img_path, img, 2048);
    list("GBMARK\n");
    gbc_opts_t o = opts(32u);
    o.from = 512;
    o.length = 512;
    scan(&o);
    const uint64_t want[] = {600};
    assert_at(0, want, 1);
    TEST_ASSERT_EQUAL_UINT64(512, c.start);
    TEST_ASSERT_EQUAL_UINT64(1024, c.end);
    gbc_free(&c);
    /* a range past the end of the image is an error, not a clean result */
    const char *past[] = {"-l", list_path, "-r", "2000:100", img_path};
    TEST_ASSERT_EQUAL_INT(GBC_USAGE, run(past, 5));
    assert_says("the range is not inside the image");
}

/* Offsets past 4 GiB (a sparse image; only the range is read) */
static void test_large_offsets(void)
{
    const int fd = open(img_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    TEST_ASSERT_TRUE(fd >= 0);
    const uint64_t at = (5ull << 30) + 12345u;
    TEST_ASSERT_EQUAL_INT(0, ftruncate(fd, (off_t)(6ull << 30)));
    TEST_ASSERT_EQUAL_INT(6, (int)pwrite(fd, "GBMARK", 6, (off_t)at));
    TEST_ASSERT_EQUAL_INT(0, close(fd));
    list("GBMARK\n");
    gbc_opts_t o = opts(4096u);
    o.from = 5ull << 30;
    o.length = 1u << 20;
    o.zero_block = 4096u;
    scan(&o);
    const uint64_t want[] = {at};
    assert_at(0, want, 1);
    TEST_ASSERT_EQUAL_UINT64(1, c.nonzero);
    TEST_ASSERT_EQUAL_UINT64((5ull << 30) + 12288u, c.run[0][0]);
    gbc_free(&c);
}

/* Blocks that are not all zero, as runs; a short last block counts */
static void test_nonzero_blocks(void)
{
    put(0, "a", 1);               /* block 0 */
    put(1023, "b", 1);            /* block 1, its last byte */
    put((size_t)3 * 512, "c", 1); /* block 3 */
    put(8191, "d", 1);            /* the last byte of a short block of the range */
    spit(img_path, img, sizeof img);
    list("hex:ffffffff\n");
    gbc_opts_t o = opts(1024u);
    o.zero_block = 512u;
    scan(&o);
    TEST_ASSERT_EQUAL_UINT64(4, c.nonzero);
    TEST_ASSERT_EQUAL_UINT64(3, c.runs);
    TEST_ASSERT_EQUAL_UINT64(0, c.run[0][0]);
    TEST_ASSERT_EQUAL_UINT64(1024, c.run[0][1]);
    TEST_ASSERT_EQUAL_UINT64(1536, c.run[1][0]);
    TEST_ASSERT_EQUAL_UINT64(2048, c.run[1][1]);
    TEST_ASSERT_EQUAL_UINT64(7680, c.run[2][0]);
    gbc_free(&c);
    /* the same range, ending inside a block: "d" is outside, and data in
     * the short last block counts */
    o.length = 8000;
    o.from = 0;
    scan(&o);
    TEST_ASSERT_EQUAL_UINT64(3, c.nonzero);
    TEST_ASSERT_EQUAL_UINT64(8000, c.end);
    gbc_free(&c);
    put(7990, "e", 1); /* in the 320-byte last block of [0, 8000) */
    spit(img_path, img, sizeof img);
    scan(&o);
    TEST_ASSERT_EQUAL_UINT64(4, c.nonzero);
    TEST_ASSERT_EQUAL_UINT64(7680, c.run[2][0]);
    TEST_ASSERT_EQUAL_UINT64(8000, c.run[2][1]);
    gbc_free(&c);
    /* an all-zero range: nothing */
    memset(img, 0, sizeof img);
    spit(img_path, img, sizeof img);
    o.length = 0;
    scan(&o);
    TEST_ASSERT_EQUAL_UINT64(0, c.nonzero);
    TEST_ASSERT_EQUAL_INT(GBC_NONE, gbc_report(&c, &o, stderr));
    gbc_free(&c);
}

/* The command line end to end: the report and the exit status */
static void test_report_and_exit(void)
{
    put(100, "GBMARK", 6);
    put(300, "GBMARK", 6);
    put(500, "GBMARK", 6);
    spit(img_path, img, 1024);
    list("GBMARK\nhex:00ff00ff\nGB\"MA\\RK\n");
    const char *args[] = {"-l", list_path, "-n", "2", "-z", "512", img_path};
    TEST_ASSERT_EQUAL_INT(GBC_FOUND, run(args, 7));
    assert_says("bytes 0 to 1024 (1024 bytes)");
    assert_says("FOUND \"GBMARK\" ascii: 3 at 100, 300, and 1 more\n");
    assert_says("none  \"GBMARK\" utf-16le\n");
    assert_says("none  hex pattern on list line 2 (4 bytes)\n");
    assert_says("none  \"GB\\x22MA\\x5cRK\" ascii\n"); /* printed escaped */
    assert_says("nonzero 512-byte blocks: 1 in 1 runs: 0-511\n");
    assert_says("RESULT FOUND: 3 matches, 1 nonzero blocks\n");
    memset(img, 0, sizeof img);
    spit(img_path, img, 1024);
    TEST_ASSERT_EQUAL_INT(GBC_NONE, run(args, 7));
    assert_says("nonzero 512-byte blocks: none\n");
    assert_says("RESULT NONE: nothing found\n");
    const char *nolist[] = {"-l", list_path, "-n", "0", img_path};
    put(7, "GBMARK", 6);
    spit(img_path, img, 1024);
    TEST_ASSERT_EQUAL_INT(GBC_FOUND, run(nolist, 5));
    assert_says("FOUND \"GBMARK\" ascii: 1\n"); /* -n 0: counts only */
}

/* Lists the tool refuses, each naming its line */
static void test_bad_lists(void)
{
    spit(img_path, img, 64);
    const struct {
        const char *text, *says;
    } bad[] = {
        {"hex:abc\n", "line 1: hex: takes"},
        {"ok\nhex:zz\n", "line 2: not a hex digit"},
        {"hex:\n", "line 1: hex: takes"},
        {"caf\xc3\xa9\n", "line 1: a text marker is printable ASCII"},
        {"tab\there\n", "line 1: a text marker is printable ASCII"},
        {"# only comments\n\n", "no patterns"},
        {"HEX:47424d\n", "line 1: write the hex: prefix in lower case"},
        {"Hex:47\n", "line 1: write the hex: prefix in lower case"},
        {"ok\nGBMARK \n", "line 2: leading or trailing space"},
        {" GBMARK\n", "line 1: leading or trailing space"},
    };
    const char *args[] = {"-l", list_path, img_path};
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        list(bad[i].text);
        TEST_ASSERT_EQUAL_INT(GBC_USAGE, run(args, 3));
        assert_says(bad[i].says);
    }
    spit(list_path, "GBM\0ARK\n", 8); /* a NUL byte inside a line */
    TEST_ASSERT_EQUAL_INT(GBC_USAGE, run(args, 3));
    assert_says("line 1: a NUL byte in the line");
    char *big = malloc(5000);
    TEST_ASSERT_NOT_NULL(big);
    big[0] = '#'; /* a comment of exactly 4096 characters is fine, 4097 is not */
    memset(big + 1, 'A', 4095);
    memcpy(big + 4096, "\nGBMARK\n", 9);
    list(big);
    TEST_ASSERT_EQUAL_INT(GBC_NONE, run(args, 3));
    memset(big + 1, 'A', 4096);
    memcpy(big + 4097, "\nGBMARK\n", 9);
    list(big);
    TEST_ASSERT_EQUAL_INT(GBC_USAGE, run(args, 3));
    assert_says("line 1: line too long");
    memset(big, 'A', 4999);
    big[4999] = '\0';
    list(big);
    TEST_ASSERT_EQUAL_INT(GBC_USAGE, run(args, 3));
    assert_says("line 1: line too long");
    memset(big, 'A', 257);
    big[257] = '\n';
    big[258] = '\0';
    list(big);
    TEST_ASSERT_EQUAL_INT(GBC_USAGE, run(args, 3));
    assert_says("at most 256 characters");
    size_t n = 0;
    for (int i = 0; i < 86; i++) /* 86 x 3 forms > 256 patterns */
        n += (size_t)snprintf(big + n, 5000 - n, "M%d\n", i);
    list(big);
    TEST_ASSERT_EQUAL_INT(GBC_USAGE, run(args, 3));
    assert_says("more than 256 patterns");
    free(big);
}

/* Images and lists that are not regular files, or are missing; an empty
 * image is an error, never a clean result */
static void test_bad_inputs(void)
{
    list("GBMARK\n");
    const char *args[] = {"-l", list_path, img_path};
    spit(img_path, img, 0);
    TEST_ASSERT_EQUAL_INT(GBC_USAGE, run(args, 3));
    assert_says("empty: nothing to search");
    TEST_ASSERT_EQUAL_INT(0, unlink(img_path));
    TEST_ASSERT_EQUAL_INT(GBC_USAGE, run(args, 3)); /* no image */
    assert_says("cannot read the image");
    TEST_ASSERT_EQUAL_INT(0, mkfifo(img_path, 0600));
    TEST_ASSERT_EQUAL_INT(GBC_USAGE, run(args, 3)); /* refused at once, not waited on */
    assert_says("cannot read the image as a regular file or block device");
    TEST_ASSERT_EQUAL_INT(0, unlink(img_path));
    spit(img_path, img, 16);
    TEST_ASSERT_EQUAL_INT(0, unlink(list_path));
    TEST_ASSERT_EQUAL_INT(0, mkfifo(list_path, 0600));
    TEST_ASSERT_EQUAL_INT(GBC_USAGE, run(args, 3));
    assert_says("cannot read the list");
}

/* Command line rules */
static void test_arguments(void)
{
    const char *const bad[][4] = {
        {"img", NULL},
        {"-l", "L", NULL},
        {"-l", "L", "-r", "5"},
        {"-l", "L", "-r", "5:0"},
        {"-l", "L", "-r", "0x10:-1"},
        {"-l", "L", "-z", "1000"},
        {"-l", "L", "-z", "256"},
        {"-l", "L", "-x", "img"},
    };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        size_t k = 0;
        while (k < 4u && bad[i][k] != NULL)
            k++;
        TEST_ASSERT_EQUAL_INT(GBC_USAGE, run(bad[i], k));
        assert_says("usage: gbcarve");
    }
    const char *signs[][4] = {
        {"-l", "L", "-r", "+5:5"}, {"-l", "L", "-r", "0x:5"}, {"-l", "L", "-n", " 5"}};
    for (size_t i = 0; i < 3; i++)
        TEST_ASSERT_EQUAL_INT(GBC_USAGE, run(signs[i], 4));
    /* the message names the real problem */
    const char *range[] = {"-l", "L", "-r", "-1:5", "img"};
    TEST_ASSERT_EQUAL_INT(GBC_USAGE, run(range, 5));
    assert_says("FROM + LENGTH within 64 bits");
    const char *help[] = {"-h"};
    TEST_ASSERT_EQUAL_INT(GBC_USAGE, run(help, 1));
    assert_says("usage: gbcarve");
    TEST_ASSERT_NULL(strstr(out_text, "unknown option"));
    const char *misaligned[] = {"-l", "L", "-r", "100:512", "-z", "512", "img"};
    TEST_ASSERT_EQUAL_INT(GBC_USAGE, run(misaligned, 7));
    assert_says("FROM must be a multiple of the block size");
    gbc_opts_t o;
    const char *good[] = {"gbcarve", "-l", "L", "-r", "0x200:4096", "-z", "512", "-n", "5", "I"};
    TEST_ASSERT_EQUAL_INT(0, gbc_parse(10, (char *const *)(uintptr_t)good, &o, stderr));
    TEST_ASSERT_EQUAL_UINT64(512, o.from);
    TEST_ASSERT_EQUAL_UINT64(4096, o.length);
    TEST_ASSERT_EQUAL_UINT32(512, o.zero_block);
    TEST_ASSERT_EQUAL_size_t(5, o.max_offsets);
    TEST_ASSERT_EQUAL_STRING("I", o.image);
    /* a zero-padded number is decimal, never octal */
    const char *padded[] = {"gbcarve", "-l", "L", "-r", "01024:0006", "I"};
    TEST_ASSERT_EQUAL_INT(0, gbc_parse(6, (char *const *)(uintptr_t)padded, &o, stderr));
    TEST_ASSERT_EQUAL_UINT64(1024, o.from);
    TEST_ASSERT_EQUAL_UINT64(6, o.length);
}

/* A report that cannot be written is an error, not a clean exit */
static void test_unwritable_report(void)
{
    FILE *full = fopen("/dev/full", "w");
    if (full == NULL)
        return; /* no /dev/full on this system: nothing to check here */
    spit(img_path, img, 1024);
    list("GBMARK\n");
    const gbc_opts_t o = opts(64u);
    TEST_ASSERT_EQUAL_INT(GBC_USAGE, gbc_run(&o, full, stderr));
    (void)fclose(full);
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_markers_at_known_offsets);
    RUN_TEST(test_longest_pattern);
    RUN_TEST(test_every_position_across_chunks);
    RUN_TEST(test_range);
    RUN_TEST(test_large_offsets);
    RUN_TEST(test_nonzero_blocks);
    RUN_TEST(test_report_and_exit);
    RUN_TEST(test_bad_lists);
    RUN_TEST(test_bad_inputs);
    RUN_TEST(test_arguments);
    RUN_TEST(test_unwritable_report);
    return UNITY_END();
}
