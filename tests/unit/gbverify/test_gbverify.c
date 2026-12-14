/*
 * test_gbverify.c - gbverify (H2) against logs written by the real auditd
 * code. Tab 7: UT-H2-01 (the UT-M6-02 tamper set is detected), UT-H3-01
 * (a copy of the log and follow mode, a broken record, a GENESIS key that
 * does not match the pinned fingerprint).
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "auditd.h"
#include "gbverify.h"
#include "unity.h"

static char dir[64], log_path[96], key_path[96], anchor_path[96], copy_path[96], state_path[96];
static auditd_t ad;
static auditd_env_t env;
static uint64_t clock_ns;
static gb_msg_t req, rep;
static uint8_t fp[GBC_SHA256_LEN];

static uint64_t now_ns(void *ctx)
{
    (void)ctx;
    return clock_ns += 1000u;
}

/* A log written by auditd: GENESIS, AUDIT_START, then n events. */
static void make_log(int n)
{
    for (int i = 0; i < n; i++) {
        (void)gbp_init(&req, GB_MT_EVENT);
        req.u.event.type = EV_SECPOL_DENY;
        req.u.event.sev = SEV_MEDIUM;
        req.u.event.source = GB_SRC_SENTRYD;
        req.u.event.pid = 100 + i;
        (void)snprintf(req.u.event.proc_name, GB_MAX_NAME, "malapp");
        (void)snprintf(req.u.event.detail, GB_DETAIL_LEN, "denial %d", i);
        TEST_ASSERT_EQUAL_UINT32(GB_OK, auditd_handle(&ad, GB_SUB_AUDIT_APPEND, 0, &req, &rep));
    }
    clock_ns += AUDITD_SYNC_NS;
    auditd_tick(&ad); /* fsync: auditd's anchor moves to the last record */
}

void setUp(void)
{
    (void)snprintf(dir, sizeof dir, "/tmp/gb_verify_XXXXXX");
    TEST_ASSERT_NOT_NULL(mkdtemp(dir));
    (void)snprintf(log_path, sizeof log_path, "%s/audit.log", dir);
    (void)snprintf(key_path, sizeof key_path, "%s/audit.key", dir);
    (void)snprintf(anchor_path, sizeof anchor_path, "%s/audit.anchor", dir);
    (void)snprintf(copy_path, sizeof copy_path, "%s/copy.log", dir);
    (void)snprintf(state_path, sizeof state_path, "%s/host.state", dir);
    clock_ns = 1000000000ull;
    memset(&env, 0, sizeof env);
    env.log_path = log_path;
    env.key_path = key_path;
    env.anchor_path = anchor_path;
    env.now_ns = now_ns;
    env.boot = 1;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, auditd_init(&ad, &env));
    (void)gbp_init(&req, GB_MT_EMPTY_REQ);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, auditd_handle(&ad, GB_SUB_AUDIT_KEY_INFO, 0, &req, &rep));
    memcpy(fp, rep.u.keyinfo.fingerprint, sizeof fp);
    make_log(8); /* 10 records */
}

void tearDown(void)
{
    auditd_shutdown(&ad);
    const char *const files[] = {log_path, key_path, anchor_path, copy_path, state_path};
    for (size_t i = 0; i < 5; i++)
        (void)unlink(files[i]);
    (void)rmdir(dir);
}

/* ---- files ---- */

static uint8_t *slurp(const char *path, size_t *n)
{
    FILE *f = fopen(path, "rb");
    TEST_ASSERT_NOT_NULL(f);
    TEST_ASSERT_EQUAL_INT(0, fseek(f, 0, SEEK_END));
    const long len = ftell(f);
    TEST_ASSERT_TRUE(len >= 0);
    TEST_ASSERT_EQUAL_INT(0, fseek(f, 0, SEEK_SET));
    uint8_t *buf = malloc((size_t)len + 1u);
    TEST_ASSERT_NOT_NULL(buf);
    TEST_ASSERT_EQUAL_size_t((size_t)len, fread(buf, 1, (size_t)len, f));
    (void)fclose(f);
    *n = (size_t)len;
    return buf;
}

static void spit(const char *path, const uint8_t *buf, size_t n, const char *mode)
{
    FILE *f = fopen(path, mode);
    TEST_ASSERT_NOT_NULL(f);
    TEST_ASSERT_EQUAL_size_t(n, fwrite(buf, 1, n, f));
    TEST_ASSERT_EQUAL_INT(0, fclose(f));
}

/* Replace record r of a log with another record r, signed with the log's
 * real key and chained to record r-1: only what comes after it, or an
 * anchor, can show the change. */
static void fork_record(uint8_t *log, uint64_t r)
{
    const size_t len = gba_rec_len();
    size_t kn = 0;
    uint8_t *priv = slurp(key_path, &kn);
    gb_key_t k;
    memset(&k, 0, sizeof k);
    memcpy(k.b, priv, kn);
    k.len = kn;
    free(priv);
    uint8_t prev[GBC_SHA256_LEN], next[GBC_SHA256_LEN];
    uint8_t *at = log + GBA_HDR_LEN + (size_t)(r - 1u) * len;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbc_sha256(at - len, len, prev));
    gb_event_t e;
    memset(&e, 0, sizeof e);
    e.seq = r;
    e.type = EV_SECPOL_DENY;
    e.source = GB_SRC_SENTRYD;
    (void)snprintf(e.detail, sizeof e.detail, "a different record");
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gba_seal(&k, &e, prev, at, len, next));
    gb_key_wipe(&k);
}

/* ---- running the tool ---- */

static char out_text[16384];

/* What was written to f, appended to out_text (and closes f). */
static void collect(FILE *f)
{
    const size_t used = strlen(out_text);
    TEST_ASSERT_EQUAL_INT(0, fseek(f, 0, SEEK_SET));
    const size_t n = fread(out_text + used, 1, sizeof out_text - 1u - used, f);
    out_text[used + n] = '\0';
    (void)fclose(f);
}

static int run(const char *const *args, size_t nargs)
{
    static const char prog[] = "gbverify";
    char *argv[16];
    argv[0] = (char *)(uintptr_t)prog;
    for (size_t i = 0; i < nargs; i++)
        argv[i + 1u] = (char *)(uintptr_t)args[i];
    gbv_opts_t o;
    FILE *out = tmpfile(), *err = tmpfile();
    TEST_ASSERT_NOT_NULL(out);
    TEST_ASSERT_NOT_NULL(err);
    int rc = gbv_parse((int)nargs + 1, argv, &o, err);
    if (rc == 0) {
        o.poll_ms = 5u;
        rc = gbv_run(&o, out, err, NULL);
    }
    memset(out_text, 0, sizeof out_text);
    collect(out);
    collect(err);
    return rc;
}

static char fp_hex[2u * GBC_SHA256_LEN + 1u];

static const char *fp_arg(void)
{
    for (size_t i = 0; i < GBC_SHA256_LEN; i++)
        (void)snprintf(fp_hex + 2u * i, 3, "%02x", fp[i]);
    return fp_hex;
}

static int verify_copy(void)
{
    const char *args[] = {"-f", fp_arg(), copy_path};
    return run(args, 3);
}

static void assert_says(const char *want)
{
    if (strstr(out_text, want) == NULL)
        TEST_FAIL_MESSAGE(out_text);
}

/* ---- tests ---- */

/* The UT-M6-02 tamper set: edit, delete, reorder, truncate one record; each
 * is named at the right record. */
/* UT-H2-01: the tamper set is detected */
static void test_tamper_set_detected(void)
{
    size_t n = 0;
    uint8_t *log = slurp(log_path, &n);
    const size_t len = gba_rec_len();
    TEST_ASSERT_EQUAL_size_t(GBA_HDR_LEN + 10u * len, n);
    spit(copy_path, log, n, "wb");
    TEST_ASSERT_EQUAL_INT(GBV_OK, verify_copy());
    assert_says("OK 10 records, seq 1 to 10, key ");
    assert_says(fp_arg());

    uint8_t *t = malloc(n);
    TEST_ASSERT_NOT_NULL(t);
    /* edit: record 5's detail "denial 2" made to read "denial 9" */
    memcpy(t, log, n);
    uint8_t *r5 = t + GBA_HDR_LEN + 4u * len, *at = NULL;
    for (size_t i = 0; i + 8u <= len && at == NULL; i++)
        if (memcmp(r5 + i, "denial 2", 8) == 0)
            at = r5 + i + 7u;
    TEST_ASSERT_NOT_NULL(at);
    *at = '9';
    spit(copy_path, t, n, "wb");
    TEST_ASSERT_EQUAL_INT(GBV_FAULT, verify_copy());
    assert_says("FAULT BAD_SIGNATURE at record 5 (byte offset 1708): ");
    /* delete: record 4 taken out */
    memcpy(t, log, GBA_HDR_LEN + 3u * len);
    memcpy(t + GBA_HDR_LEN + 3u * len, log + GBA_HDR_LEN + 4u * len, 6u * len);
    spit(copy_path, t, n - len, "wb");
    TEST_ASSERT_EQUAL_INT(GBV_FAULT, verify_copy());
    assert_says("FAULT BAD_SEQ at record 4 (byte offset 1284): ");
    /* reorder: records 6 and 7 swapped */
    memcpy(t, log, n);
    memcpy(t + GBA_HDR_LEN + 5u * len, log + GBA_HDR_LEN + 6u * len, len);
    memcpy(t + GBA_HDR_LEN + 6u * len, log + GBA_HDR_LEN + 5u * len, len);
    spit(copy_path, t, n, "wb");
    TEST_ASSERT_EQUAL_INT(GBV_FAULT, verify_copy());
    assert_says("FAULT BAD_SEQ at record 6 ");
    /* truncate: the last record cut short */
    spit(copy_path, log, n - 10u, "wb");
    TEST_ASSERT_EQUAL_INT(GBV_FAULT, verify_copy());
    assert_says("FAULT TRUNCATED at record 10 ");
    /* truncate: the last record cut off whole; only an anchor shows it */
    spit(copy_path, log, n - len, "wb");
    TEST_ASSERT_EQUAL_INT(GBV_OK, verify_copy());
    const char *args[] = {"-f", fp_arg(), "-a", anchor_path, copy_path};
    TEST_ASSERT_EQUAL_INT(GBV_FAULT, run(args, 5));
    assert_says("FAULT ENDS_EARLY at record 10 ");
    /* replace: record 5 swapped for another, validly signed record 5; the
     * break shows at record 6 and the line says either may be the change */
    memcpy(t, log, n);
    fork_record(t, 5);
    spit(copy_path, t, n, "wb");
    TEST_ASSERT_EQUAL_INT(GBV_FAULT, verify_copy());
    assert_says("FAULT BAD_CHAIN at record 6 (byte offset 2132): does not follow the record before "
                "it");
    assert_says("this record or the one before was changed");
    free(t);
    free(log);
}

/* UT-H3-01: a GENESIS key that does not match the pinned fingerprint */
static void test_wrong_fingerprint(void)
{
    size_t n = 0;
    uint8_t *log = slurp(log_path, &n);
    spit(copy_path, log, n, "wb");
    fp[0] ^= 0x80u;
    TEST_ASSERT_EQUAL_INT(GBV_FAULT, verify_copy());
    assert_says("FAULT KEY_MISMATCH at record 1 ");
    /* unpinned: verified, and the key is printed for the operator to compare */
    fp[0] ^= 0x80u;
    const char *args[] = {"-u", copy_path};
    TEST_ASSERT_EQUAL_INT(GBV_OK, run(args, 2));
    assert_says(fp_arg());
    assert_says("unpinned");
    free(log);
}

/* Follow mode on a log that grows record by record, a record still being
 * written, then a broken record. */
/* UT-H3-01: follow mode flags the broken record */
static void test_follow_growing_log(void)
{
    size_t n = 0;
    uint8_t *log = slurp(log_path, &n);
    const size_t len = gba_rec_len();
    spit(copy_path, log, 5u, "wb"); /* not even the header yet */
    gbv_opts_t o;
    memset(&o, 0, sizeof o);
    o.have_fp = true;
    memcpy(o.fp, fp, sizeof fp);
    gbv_t g;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbv_begin(&g, &o));
    const int fd = open(copy_path, O_RDONLY);
    TEST_ASSERT_TRUE(fd >= 0);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbv_step(&g, fd, true, NULL, NULL));
    TEST_ASSERT_FALSE(g.header_done); /* waiting, not a fault */
    spit(copy_path, log + 5u, GBA_HDR_LEN - 5u + 3u * len, "ab");
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbv_step(&g, fd, true, NULL, NULL));
    TEST_ASSERT_TRUE(gbv_clean(&g));
    TEST_ASSERT_EQUAL_UINT64(3, g.v.records);
    spit(copy_path, log + GBA_HDR_LEN + 3u * len, len / 2u, "ab"); /* half a record */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbv_step(&g, fd, true, NULL, NULL));
    TEST_ASSERT_TRUE(gbv_clean(&g));
    TEST_ASSERT_EQUAL_UINT64(3, g.v.records);
    spit(copy_path, log + GBA_HDR_LEN + 3u * len + len / 2u, len - len / 2u + 2u * len, "ab");
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbv_step(&g, fd, true, NULL, NULL));
    TEST_ASSERT_EQUAL_UINT64(6, g.v.records);
    TEST_ASSERT_EQUAL_UINT64(6, g.last.seq);
    uint8_t broken[GB_WIRE_MAX];
    memcpy(broken, log + GBA_HDR_LEN + 6u * len, len);
    broken[300] ^= 0x10u;
    spit(copy_path, broken, len, "ab");
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbv_step(&g, fd, true, NULL, NULL));
    TEST_ASSERT_FALSE(gbv_clean(&g));
    TEST_ASSERT_EQUAL_INT(GBA_BAD_SIGNATURE, g.v.fault);
    TEST_ASSERT_EQUAL_UINT64(6, g.v.fault_index); /* record 7 */
    (void)close(fd);
    free(log);
}

/* Follow mode: a file that gets shorter than what was verified */
static void test_follow_file_shrinks(void)
{
    size_t n = 0;
    uint8_t *log = slurp(log_path, &n);
    spit(copy_path, log, n, "wb");
    gbv_opts_t o;
    memset(&o, 0, sizeof o);
    o.have_fp = true;
    memcpy(o.fp, fp, sizeof fp);
    gbv_t g;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbv_begin(&g, &o));
    const int fd = open(copy_path, O_RDONLY);
    TEST_ASSERT_TRUE(fd >= 0);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbv_step(&g, fd, true, NULL, NULL));
    TEST_ASSERT_EQUAL_UINT64(10, g.v.records);
    TEST_ASSERT_EQUAL_INT(0, truncate(copy_path, (off_t)(n - gba_rec_len())));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbv_step(&g, fd, true, NULL, NULL));
    TEST_ASSERT_EQUAL_INT(GBV_SHRANK, g.problem);
    (void)close(fd);
    free(log);
}

/* Follow mode through the tool: records are printed as they are verified;
 * a file put in place of the one being followed is a fault */
static volatile sig_atomic_t stop_flag, run_over;
static bool swap_symlink; /* false: a new file; true: a symlink to the same file */
static void *replace_later(void *arg)
{
    (void)arg;
    const struct timespec t = {0, 10000000L};
    for (int i = 0; i < 5; i++)
        (void)nanosleep(&t, NULL);
    char other[128];
    (void)snprintf(other, sizeof other, "%s.new", copy_path);
    if (swap_symlink) {
        if (rename(copy_path, other) == 0 && symlink(other, copy_path) != 0)
            stop_flag = 1; /* could not swap: the run ends without the fault */
    } else {
        FILE *f = fopen(other, "wb");
        if (f != NULL) {
            (void)fclose(f);
            (void)rename(other, copy_path);
        }
    }
    /* if gbverify misses the swap, stop it after 2 s so the test fails
     * instead of hanging */
    for (int i = 0; i < 200 && run_over == 0; i++)
        (void)nanosleep(&t, NULL);
    stop_flag = 1;
    return NULL;
}

static void test_follow_run(void)
{
    size_t n = 0;
    uint8_t *log = slurp(log_path, &n);
    spit(copy_path, log, n, "wb");
    gbv_opts_t o;
    const char *args[] = {"gbverify", "-F", "-f", fp_arg(), copy_path};
    TEST_ASSERT_EQUAL_INT(0, gbv_parse(5, (char *const *)(uintptr_t)args, &o, stderr));
    o.poll_ms = 5u;
    FILE *out = tmpfile();
    TEST_ASSERT_NOT_NULL(out);
    stop_flag = 1; /* one pass, then stop as on SIGINT */
    TEST_ASSERT_EQUAL_INT(GBV_OK, gbv_run(&o, out, stderr, &stop_flag));
    memset(out_text, 0, sizeof out_text);
    collect(out);
    assert_says("seq=1 ");
    assert_says("GENESIS src=auditd");
    assert_says("seq=10 ");
    assert_says("detail=\"denial 7\"");
    assert_says("OK 10 records");

    /* nit N5: stopped while the last record is still partial: TRUNCATED,
     * not OK */
    spit(copy_path, log, n - 7u, "wb");
    out = tmpfile();
    TEST_ASSERT_NOT_NULL(out);
    stop_flag = 1;
    TEST_ASSERT_EQUAL_INT(GBV_FAULT, gbv_run(&o, out, stderr, &stop_flag));
    memset(out_text, 0, sizeof out_text);
    collect(out);
    assert_says("TRUNCATED");
    spit(copy_path, log, n, "wb");

    stop_flag = 0;
    run_over = 0;
    pthread_t th;
    TEST_ASSERT_EQUAL_INT(0, pthread_create(&th, NULL, replace_later, NULL));
    out = tmpfile();
    TEST_ASSERT_NOT_NULL(out);
    const int rc = gbv_run(&o, out, stderr, &stop_flag);
    run_over = 1;
    TEST_ASSERT_EQUAL_INT(0, pthread_join(th, NULL));
    TEST_ASSERT_EQUAL_INT(GBV_FAULT, rc);
    memset(out_text, 0, sizeof out_text);
    collect(out);
    assert_says("FAULT FILE_REPLACED after record 10");

    /* a symlink to the very same file is a replacement too */
    spit(copy_path, log, n, "wb");
    swap_symlink = true;
    stop_flag = 0;
    run_over = 0;
    TEST_ASSERT_EQUAL_INT(0, pthread_create(&th, NULL, replace_later, NULL));
    out = tmpfile();
    TEST_ASSERT_NOT_NULL(out);
    const int rc2 = gbv_run(&o, out, stderr, &stop_flag);
    run_over = 1;
    TEST_ASSERT_EQUAL_INT(0, pthread_join(th, NULL));
    swap_symlink = false;
    char other[128];
    (void)snprintf(other, sizeof other, "%s.new", copy_path);
    (void)unlink(copy_path);
    (void)unlink(other);
    TEST_ASSERT_EQUAL_INT(GBV_FAULT, rc2);
    memset(out_text, 0, sizeof out_text);
    collect(out);
    assert_says("FAULT FILE_REPLACED after record 10");
    free(log);
}

/* auditd's anchor file: it must be signed by this log's key and the log
 * must reach its record */
static void test_anchor_file(void)
{
    size_t n = 0, an = 0;
    uint8_t *log = slurp(log_path, &n);
    uint8_t *anchor = slurp(anchor_path, &an);
    TEST_ASSERT_EQUAL_size_t(GBA_ANCHOR_LEN, an);
    spit(copy_path, log, n, "wb");
    const char *args[] = {"-f", fp_arg(), "-a", anchor_path, copy_path};
    TEST_ASSERT_EQUAL_INT(GBV_OK, run(args, 5));
    /* a forked record 10, validly signed: not the record auditd anchored */
    uint8_t *t = malloc(n);
    TEST_ASSERT_NOT_NULL(t);
    memcpy(t, log, n);
    fork_record(t, 10);
    spit(copy_path, t, n, "wb");
    TEST_ASSERT_EQUAL_INT(GBV_FAULT, run(args, 5));
    assert_says("FAULT BAD_CHAIN at record 10 ");
    free(t);
    spit(copy_path, log, n, "wb");
    /* a changed hash: the anchor no longer verifies */
    anchor[20] ^= 1u;
    spit(anchor_path, anchor, an, "wb");
    TEST_ASSERT_EQUAL_INT(GBV_FAULT, run(args, 5));
    assert_says("FAULT BAD_ANCHOR_FILE");
    /* an anchor naming seq 0 names no record, even signed with the real key */
    uint8_t zero_seq[GBA_ANCHOR_LEN], zsig[GBC_ED25519_SIG];
    size_t kn = 0;
    uint8_t *priv = slurp(key_path, &kn);
    gb_key_t k;
    memset(&k, 0, sizeof k);
    memcpy(k.b, priv, kn);
    k.len = kn;
    free(priv);
    TEST_ASSERT_NOT_EQUAL_UINT32(GB_OK, gba_anchor_sign(&k, 0, anchor + 12, zsig));
    /* signed by hand, as the format defines it: label, seq (LE), hash */
    static const uint8_t label[13] = {'G', 'B', 'X', '-', 'A', 'N', 'C',
                                      'H', 'O', 'R', '-', 'v', '1'};
    uint8_t tbs[sizeof label + 8 + GBC_SHA256_LEN] = {0};
    memcpy(tbs, label, sizeof label);
    memcpy(tbs + sizeof label + 8, anchor + 12, GBC_SHA256_LEN);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbc_ed25519_sign(&k, tbs, sizeof tbs, zsig));
    gb_key_wipe(&k);
    gba_anchor_encode(0, anchor + 12, zsig, zero_seq);
    uint64_t dseq = 1;
    uint8_t dhash[GBC_SHA256_LEN], dsig[GBC_ED25519_SIG];
    TEST_ASSERT_FALSE(gba_anchor_decode(zero_seq, sizeof zero_seq, &dseq, dhash, dsig));
    TEST_ASSERT_FALSE(gba_anchor_verify(ad.pub, 0, anchor + 12, zsig));
    spit(anchor_path, zero_seq, an, "wb");
    TEST_ASSERT_EQUAL_INT(GBV_FAULT, run(args, 5));
    assert_says("FAULT BAD_ANCHOR_FILE");
    /* not an anchor file at all */
    spit(anchor_path, anchor, an - 1u, "wb");
    TEST_ASSERT_EQUAL_INT(GBV_FAULT, run(args, 5));
    assert_says("FAULT BAD_ANCHOR_FILE");
    /* missing: removing it is what cutting the log back would need, so it
     * is a fault, never a usage error */
    TEST_ASSERT_EQUAL_INT(0, unlink(anchor_path));
    TEST_ASSERT_EQUAL_INT(GBV_FAULT, run(args, 5));
    assert_says("FAULT BAD_ANCHOR_FILE");
    free(anchor);
    free(log);
}

/* This host's state file: written after a clean run, then the log must
 * reach that record; a state file for another key, or a damaged one, stops
 * the check */
static void test_state_file(void)
{
    size_t n = 0;
    uint8_t *log = slurp(log_path, &n);
    const size_t len = gba_rec_len();
    spit(copy_path, log, n - 2u * len, "wb"); /* first look: 8 records */
    const char *args[] = {"-f", fp_arg(), "-s", state_path, copy_path};
    TEST_ASSERT_EQUAL_INT(GBV_OK, run(args, 5));
    struct stat sb;
    TEST_ASSERT_EQUAL_INT(0, stat(state_path, &sb));
    TEST_ASSERT_EQUAL_INT64(GBV_STATE_LEN, (int64_t)sb.st_size);
    TEST_ASSERT_EQUAL_INT(0600, (int)(sb.st_mode & 0777));
    spit(copy_path, log, n, "wb"); /* later: 10 records, state moves to 10 */
    TEST_ASSERT_EQUAL_INT(GBV_OK, run(args, 5));
    size_t sn = 0;
    uint8_t *saved = slurp(state_path, &sn);
    spit(copy_path, log, n - len, "wb"); /* a record cut off since */
    TEST_ASSERT_EQUAL_INT(GBV_FAULT, run(args, 5));
    assert_says("FAULT ENDS_EARLY at record 10 ");
    size_t sn2 = 0;
    uint8_t *after = slurp(state_path, &sn2); /* a failed run moves nothing */
    TEST_ASSERT_EQUAL_size_t(sn, sn2);
    TEST_ASSERT_EQUAL_MEMORY(saved, after, sn);
    free(after);
    /* follow mode keeps the state too: one pass, then stopped */
    spit(copy_path, log, n, "wb");
    gbv_opts_t fo;
    const char *fargs[] = {"gbverify", "-F", "-f", fp_arg(), "-s", state_path, copy_path};
    TEST_ASSERT_EQUAL_INT(0, gbv_parse(7, (char *const *)(uintptr_t)fargs, &fo, stderr));
    fo.poll_ms = 5u;
    FILE *fout = tmpfile();
    TEST_ASSERT_NOT_NULL(fout);
    stop_flag = 1;
    TEST_ASSERT_EQUAL_INT(GBV_OK, gbv_run(&fo, fout, stderr, &stop_flag));
    (void)fclose(fout);
    spit(copy_path, log, n - len, "wb");
    TEST_ASSERT_EQUAL_INT(GBV_FAULT, run(args, 5)); /* still holds record 10 */
    free(saved);
    /* the same seq, other bytes, validly signed: not the record the host saw */
    /* n is the size of the log this test just wrote */
    uint8_t *t = malloc(n); /* NOLINT(clang-analyzer-optin.taint.TaintedAlloc) */
    TEST_ASSERT_NOT_NULL(t);
    memcpy(t, log, n);
    fork_record(t, 10);
    spit(copy_path, t, n, "wb");
    TEST_ASSERT_EQUAL_INT(GBV_OK, verify_copy()); /* the log alone looks fine */
    TEST_ASSERT_EQUAL_INT(GBV_FAULT, run(args, 5));
    assert_says("FAULT BAD_CHAIN at record 10 ");
    /* a log with another key against this state */
    auditd_shutdown(&ad);
    TEST_ASSERT_EQUAL_INT(0, unlink(log_path));
    TEST_ASSERT_EQUAL_INT(0, unlink(key_path));
    TEST_ASSERT_EQUAL_INT(0, unlink(anchor_path));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, auditd_init(&ad, &env));
    make_log(10);
    size_t n2 = 0;
    uint8_t *other = slurp(log_path, &n2);
    spit(copy_path, other, n2, "wb");
    const char *uargs[] = {"-u", "-s", state_path, copy_path};
    TEST_ASSERT_EQUAL_INT(GBV_FAULT, run(uargs, 4));
    assert_says("FAULT STATE_OTHER_KEY after record 1");
    /* damaged state file */
    spit(state_path, (const uint8_t *)"GBHS", 4, "wb");
    TEST_ASSERT_EQUAL_INT(GBV_USAGE, run(uargs, 4));
    assert_says("damaged");
    free(other);
    free(t);
    free(log);
}

/* Empty, header-only and not-a-log files */
static void test_not_logs(void)
{
    spit(copy_path, (const uint8_t *)"", 0, "wb");
    TEST_ASSERT_EQUAL_INT(GBV_FAULT, verify_copy());
    assert_says("FAULT BAD_HEADER at byte offset 0: ");
    uint8_t hdr[GBA_HDR_LEN];
    gba_header(hdr);
    spit(copy_path, hdr, sizeof hdr, "wb");
    TEST_ASSERT_EQUAL_INT(GBV_FAULT, verify_copy());
    assert_says("FAULT EMPTY at byte offset 12: ");
    TEST_ASSERT_EQUAL_INT(0, unlink(copy_path));
    TEST_ASSERT_EQUAL_INT(0, mkdir(copy_path, 0700));
    TEST_ASSERT_EQUAL_INT(GBV_USAGE, verify_copy());
    TEST_ASSERT_EQUAL_INT(0, rmdir(copy_path));
    TEST_ASSERT_EQUAL_INT(0, symlink(log_path, copy_path));
    TEST_ASSERT_EQUAL_INT(GBV_USAGE, verify_copy()); /* never through a symlink */
    TEST_ASSERT_EQUAL_INT(0, unlink(copy_path));
    TEST_ASSERT_EQUAL_INT(0, mkfifo(copy_path, 0600));
    TEST_ASSERT_EQUAL_INT(GBV_USAGE, verify_copy()); /* refused at once, not waited on */
    const char *aargs[] = {"-u", "-a", copy_path, log_path};
    TEST_ASSERT_EQUAL_INT(GBV_FAULT, run(aargs, 4)); /* a FIFO as the anchor file */
    assert_says("BAD_ANCHOR_FILE");
}

/* A report that cannot be written is an error, and the state stays put */
static void test_unwritable_report(void)
{
    FILE *full = fopen("/dev/full", "w");
    if (full == NULL)
        return; /* no /dev/full on this system: nothing to check here */
    size_t n = 0;
    uint8_t *log = slurp(log_path, &n);
    spit(copy_path, log, n, "wb");
    gbv_opts_t o;
    const char *args[] = {"gbverify", "-f", fp_arg(), "-s", state_path, copy_path};
    TEST_ASSERT_EQUAL_INT(0, gbv_parse(6, (char *const *)(uintptr_t)args, &o, stderr));
    TEST_ASSERT_EQUAL_INT(GBV_USAGE, gbv_run(&o, full, stderr, NULL));
    (void)fclose(full);
    struct stat sb;
    TEST_ASSERT_EQUAL_INT(-1, stat(state_path, &sb)); /* not written */
    free(log);
}

/* Command line: one log, exactly one of -f and -u, a 64-digit fingerprint */
static void test_arguments(void)
{
    const char *const bad[][4] = {
        {copy_path, NULL},
        {"-u", NULL},
        {"-u", "-f", fp_arg(), copy_path},
        {"-f", "abcd", copy_path, NULL},
        {"-f", "zz00000000000000000000000000000000000000000000000000000000000000", copy_path, NULL},
        {"-u", "-x", copy_path, NULL},
        {"-u", copy_path, copy_path, NULL},
        {"-u", copy_path, "-s", NULL},
    };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        size_t k = 0;
        while (k < 4u && bad[i][k] != NULL)
            k++;
        TEST_ASSERT_EQUAL_INT(GBV_USAGE, run(bad[i], k));
        assert_says("usage: gbverify");
    }
    /* the message names the real problem */
    const char *both[] = {"-u", "-f", fp_arg(), copy_path};
    TEST_ASSERT_EQUAL_INT(GBV_USAGE, run(both, 4));
    assert_says("(-f) or -u, not both");
    const char *help[] = {"-h"};
    TEST_ASSERT_EQUAL_INT(GBV_USAGE, run(help, 1));
    assert_says("usage: gbverify");
    TEST_ASSERT_NULL(strstr(out_text, "unknown option"));
    gbv_opts_t o;
    const char *good[] = {"gbverify", "-v", "-F", "-a", "A", "-s", "S", "-u", "L"};
    TEST_ASSERT_EQUAL_INT(0, gbv_parse(9, (char *const *)(uintptr_t)good, &o, stderr));
    TEST_ASSERT_TRUE(o.verbose && o.follow && o.unpinned && !o.have_fp);
    TEST_ASSERT_EQUAL_STRING("A", o.anchor);
    TEST_ASSERT_EQUAL_STRING("S", o.state);
    TEST_ASSERT_EQUAL_STRING("L", o.log);
}

/* Strings from the car are evidence, perhaps hostile: printed escaped */
static void test_print_escapes(void)
{
    gb_event_t e;
    memset(&e, 0, sizeof e);
    e.seq = 4;
    e.type = EV_PROC_CREATE;
    e.source = GB_SRC_SENTRYD;
    e.sev = SEV_HIGH;
    e.time_ns = 3000000001ull;
    (void)snprintf(e.proc_name, sizeof e.proc_name, "a\x1b[2Jb");
    (void)snprintf(e.detail, sizeof e.detail, "x\"y\\z\nw\xff");
    e.rule_id = 7;
    FILE *out = tmpfile();
    TEST_ASSERT_NOT_NULL(out);
    gbv_print_event(out, &e);
    memset(out_text, 0, sizeof out_text);
    collect(out);
    const size_t n = strlen(out_text);
    TEST_ASSERT_NULL(memchr(out_text, 0x1b, n));
    TEST_ASSERT_EQUAL_PTR(out_text + n - 1u, strchr(out_text, '\n')); /* one line */
    assert_says("seq=4 boot=0 t=3.000000001 HIGH PROC_CREATE src=sentryd");
    assert_says("proc=\"a\\x1b[2Jb\"");
    assert_says("detail=\"x\\x22y\\x5cz\\x0aw\\xff\"");
    assert_says("rule=R07");
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_tamper_set_detected);
    RUN_TEST(test_wrong_fingerprint);
    RUN_TEST(test_follow_growing_log);
    RUN_TEST(test_follow_file_shrinks);
    RUN_TEST(test_follow_run);
    RUN_TEST(test_anchor_file);
    RUN_TEST(test_state_file);
    RUN_TEST(test_not_logs);
    RUN_TEST(test_arguments);
    RUN_TEST(test_print_escapes);
    RUN_TEST(test_unwritable_report);
    return UNITY_END();
}
