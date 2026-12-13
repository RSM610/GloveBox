/*
 * test_auditd.c - auditd core and the log format, on real files under /tmp.
 * Tab 7: UT-M6-01 (chain and sign 1,000 records, all verify), UT-M6-02 (edit,
 * delete, reorder, truncate one record: the verifier names the first bad one),
 * UT-M6-03 (start-up integrity: a key never re-signs a log whose anchor was
 * removed, the directory must be private, unverified bytes after the anchor
 * are dropped and logged even across a crash, drop counts of reused rate
 * slots and of a stop are kept, an anchor that cannot move holds back
 * records that must be durable, refusals say why auditd stopped).
 *
 * Every start writes GENESIS (first start only) and EV_AUDIT_START, so a new
 * log holds 2 records before any client writes.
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

#include "auditd.h"
#include "gbsvc.h"
#include "unity.h"

static char dir[64], log_path[96], key_path[96], anchor_path[96];
static auditd_t ad;
static auditd_env_t env;
static gb_msg_t req, rep;
static uint64_t clock_ns;
static size_t mirrored;

static uint64_t now_ns(void *ctx)
{
    (void)ctx;
    return clock_ns;
}

static void mirror(void *ctx, const gb_event_t *e)
{
    (void)ctx;
    (void)e;
    mirrored++;
}

/* Stands in for RLIMIT_FSIZE, which QNX 8.0 refuses (EINVAL): a log write
 * that starts at or past fsize_limit fails with EFBIG, and one that crosses
 * it is cut short there, as a full disk or a file size limit does. */
static off_t fsize_limit = -1; /* < 0: no limit */

static ssize_t limited_pwrite(int fd, const void *buf, size_t n, off_t off)
{
    if (fsize_limit >= 0 && (off_t)n > fsize_limit - off) {
        if (off >= fsize_limit) {
            errno = EFBIG;
            return -1;
        }
        n = (size_t)(fsize_limit - off);
    }
    return pwrite(fd, buf, n, off);
}

void setUp(void)
{
    (void)snprintf(dir, sizeof dir, "/tmp/gb_audit_XXXXXX");
    TEST_ASSERT_NOT_NULL(mkdtemp(dir));
    (void)snprintf(log_path, sizeof log_path, "%s/audit.log", dir);
    (void)snprintf(key_path, sizeof key_path, "%s/audit.key", dir);
    (void)snprintf(anchor_path, sizeof anchor_path, "%s/audit.anchor", dir);
    clock_ns = 5000000000ull;
    mirrored = 0;
    memset(&env, 0, sizeof env);
    env.log_path = log_path;
    env.key_path = key_path;
    env.anchor_path = anchor_path;
    env.now_ns = now_ns;
    env.boot = 3;
    env.mirror = (auditd_mirror_ops_t){mirror, NULL};
    fsize_limit = -1;
    env.log_pwrite = limited_pwrite;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, auditd_init(&ad, &env));
}

void tearDown(void)
{
    auditd_shutdown(&ad);
    (void)unlink(log_path);
    (void)unlink(key_path);
    (void)unlink(anchor_path);
    (void)rmdir(dir);
}

static gb_status_t restart(void)
{
    auditd_shutdown(&ad);
    return auditd_init(&ad, &env);
}

static void assert_reply_valid(void)
{
    uint8_t wire[GB_WIRE_MAX];
    size_t n = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbp_encode(&rep, wire, sizeof wire, &n));
}

static void event_req(uint32_t type, uint32_t source, const char *detail)
{
    (void)gbp_init(&req, GB_MT_EVENT);
    req.u.event.type = type;
    req.u.event.sev = SEV_MEDIUM;
    req.u.event.source = source;
    req.u.event.boot = 3;
    req.u.event.time_ns = clock_ns;
    req.u.event.pid = 1234;
    (void)snprintf(req.u.event.proc_name, GB_MAX_NAME, "sentryd");
    (void)snprintf(req.u.event.sec_type, GB_MAX_NAME, "sentryd_t");
    (void)snprintf(req.u.event.detail, GB_DETAIL_LEN, "%s", detail);
}

static gb_status_t append_one(const char *detail)
{
    event_req(EV_SECPOL_DENY, GB_SRC_SENTRYD, detail);
    return auditd_handle(&ad, GB_SUB_AUDIT_APPEND, 0, &req, &rep);
}

static gb_status_t self_one(uint32_t client, uint32_t source)
{
    event_req(EV_SELF_LOCK, source, "self lock");
    return auditd_handle(&ad, GB_SUB_AUDIT_SELF, client, &req, &rep);
}

/* The whole log file in memory. */
static uint8_t *read_log(size_t *n)
{
    FILE *f = fopen(log_path, "rb");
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

static void write_log(const uint8_t *buf, size_t n)
{
    FILE *f = fopen(log_path, "wb");
    TEST_ASSERT_NOT_NULL(f);
    TEST_ASSERT_EQUAL_size_t(n, fwrite(buf, 1, n, f));
    TEST_ASSERT_EQUAL_INT(0, fclose(f));
}

static void key_info(uint8_t pub[32])
{
    (void)gbp_init(&req, GB_MT_EMPTY_REQ);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, auditd_handle(&ad, GB_SUB_AUDIT_KEY_INFO, 0, &req, &rep));
    memcpy(pub, rep.u.keyinfo.pubkey, 32);
}

static gb_status_t key_info_status(void)
{
    (void)gbp_init(&req, GB_MT_EMPTY_REQ);
    return auditd_handle(&ad, GB_SUB_AUDIT_KEY_INFO, 0, &req, &rep);
}

/* Verify the log on disk against the pinned key. */
static enum gba_fault verify_file(const uint8_t *pin, gba_verifier_t *v)
{
    size_t n = 0;
    uint8_t *buf = read_log(&n);
    gba_verify_begin(v, pin);
    const enum gba_fault f = gba_verify_buffer(v, buf, n);
    free(buf);
    return f;
}

/* Count records of one type in the log on disk (after verifying each). */
static size_t count_type(const uint8_t *pub, uint32_t type, gb_event_t *last)
{
    size_t n = 0, hits = 0;
    uint8_t *buf = read_log(&n);
    gba_verifier_t v;
    gba_verify_begin(&v, pub);
    TEST_ASSERT_EQUAL_INT(GBA_OK, gba_verify_header(&v, buf, n));
    const size_t len = gba_rec_len();
    for (size_t off = GBA_HDR_LEN; off < n; off += len) {
        gb_event_t e;
        TEST_ASSERT_EQUAL_INT(GBA_OK, gba_verify_record(&v, buf + off, len, &e));
        if (e.type == type) {
            hits++;
            if (last != NULL)
                *last = e;
        }
    }
    free(buf);
    return hits;
}

/* The record layout the format relies on: fixed length, sig last. */
static void test_record_layout(void)
{
    const size_t len = gba_rec_len();
    TEST_ASSERT_TRUE(len > 64u);
    gb_msg_t m;
    (void)gbp_init(&m, GB_MT_EVENT);
    m.u.event.type = EV_DROP_GAP;
    m.u.event.source = GB_SRC_SENTRYD;
    m.u.event.gap_to_ns = 9;
    memset(m.u.event.sig, 0xC3, 64);
    memset(m.u.event.prev_hash, 0x5A, 32);
    uint8_t wire[GB_WIRE_MAX];
    size_t n = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbp_encode(&m, wire, sizeof wire, &n));
    TEST_ASSERT_EQUAL_size_t(len, n);
    TEST_ASSERT_EACH_EQUAL_UINT8(0xC3, wire + len - 64u, 64);
    TEST_ASSERT_EACH_EQUAL_UINT8(0x5A, wire + len - 96u, 32);
}

/* UT-M6-01: 1,000 records chained and signed; all verify against the pinned key */
static void test_thousand_records_verify(void)
{
    for (int i = 0; i < 1000; i++) {
        char d[32];
        (void)snprintf(d, sizeof d, "denial %d", i);
        TEST_ASSERT_EQUAL_UINT32(GB_OK, append_one(d));
        TEST_ASSERT_EQUAL_UINT64((uint64_t)i + 3u, rep.u.seq_rep.seq); /* after GENESIS, START */
    }
    assert_reply_valid();
    uint8_t pub[32];
    key_info(pub);
    uint8_t fp[32];
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbc_sha256(pub, 32, fp));
    TEST_ASSERT_EQUAL_MEMORY(fp, rep.u.keyinfo.fingerprint, 32);
    TEST_ASSERT_EQUAL_UINT64(1, rep.u.keyinfo.genesis_seq);
    assert_reply_valid();
    gba_verifier_t v;
    TEST_ASSERT_EQUAL_INT(GBA_OK, verify_file(pub, &v));
    TEST_ASSERT_EQUAL_UINT64(1002, v.records);
    TEST_ASSERT_EQUAL_UINT64(1002, v.last_seq);
    TEST_ASSERT_EQUAL_size_t(1002, mirrored);
}

/* UT-M6-02: one edited, deleted, reordered or truncated record is named */
static void test_tamper_named(void)
{
    for (int i = 0; i < 9; i++)
        TEST_ASSERT_EQUAL_UINT32(GB_OK, append_one("x"));
    uint8_t pub[32];
    key_info(pub);
    auditd_shutdown(&ad);
    size_t n = 0;
    uint8_t *good = read_log(&n);
    uint8_t *bad = malloc(n);
    TEST_ASSERT_NOT_NULL(bad);
    const size_t len = gba_rec_len();
    TEST_ASSERT_EQUAL_size_t(GBA_HDR_LEN + 11u * len, n);
#define REC(i) (GBA_HDR_LEN + (size_t)(i) * len)
    gba_verifier_t v;
    uint8_t hash10[32]; /* what a host that saw the whole log would keep */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbc_sha256(good + REC(10), len, hash10));

    /* edit one byte of record index 4 */
    memcpy(bad, good, n);
    bad[REC(4) + 120u] ^= 1u;
    gba_verify_begin(&v, pub);
    TEST_ASSERT_NOT_EQUAL_INT(GBA_OK, gba_verify_buffer(&v, bad, n));
    TEST_ASSERT_EQUAL_UINT64(4, v.fault_index);

    /* change the detail text ("x" to "y"): still a valid event, so only the
     * signature can catch it */
    memcpy(bad, good, n);
    const uint8_t *hit = memchr(bad + REC(4), 'x', len);
    TEST_ASSERT_NOT_NULL(hit);
    bad[(size_t)(hit - bad)] = 'y';
    gba_verify_begin(&v, pub);
    TEST_ASSERT_EQUAL_INT(GBA_BAD_SIGNATURE, gba_verify_buffer(&v, bad, n));
    TEST_ASSERT_EQUAL_UINT64(4, v.fault_index);

    /* delete record 4 */
    memcpy(bad, good, REC(4));
    memcpy(bad + REC(4), good + REC(5), n - REC(5));
    gba_verify_begin(&v, pub);
    TEST_ASSERT_EQUAL_INT(GBA_BAD_SEQ, gba_verify_buffer(&v, bad, n - len));
    TEST_ASSERT_EQUAL_UINT64(4, v.fault_index);

    /* swap records 4 and 5 */
    memcpy(bad, good, n);
    memcpy(bad + REC(4), good + REC(5), len);
    memcpy(bad + REC(5), good + REC(4), len);
    gba_verify_begin(&v, pub);
    TEST_ASSERT_EQUAL_INT(GBA_BAD_SEQ, gba_verify_buffer(&v, bad, n));
    TEST_ASSERT_EQUAL_UINT64(4, v.fault_index);

    /* cut record 7 short */
    gba_verify_begin(&v, pub);
    TEST_ASSERT_EQUAL_INT(GBA_TRUNCATED, gba_verify_buffer(&v, good, REC(7) + 10u));
    TEST_ASSERT_EQUAL_UINT64(7, v.fault_index);
    TEST_ASSERT_EQUAL_UINT64(7, v.records);

    /* cut on a record boundary after record 7: the anchor names where the
     * log should have gone on */
    gba_verify_begin(&v, pub);
    gba_verify_anchor(&v, 11, hash10);
    TEST_ASSERT_EQUAL_INT(GBA_ENDS_EARLY, gba_verify_buffer(&v, good, REC(7)));
    TEST_ASSERT_EQUAL_UINT64(7, v.fault_index);

    /* a delete with the next record's seq rewritten to close the gap: the
     * hash chain names it */
    memcpy(bad, good, REC(4));
    memcpy(bad + REC(4), good + REC(5), n - REC(5));
    memset(bad + REC(4) + 8u, 0, 8);
    bad[REC(4) + 8u] = 5; /* seq is the first field after the 8-byte header */
    gba_verify_begin(&v, NULL);
    TEST_ASSERT_EQUAL_INT(GBA_BAD_CHAIN, gba_verify_buffer(&v, bad, n - len));
    TEST_ASSERT_EQUAL_UINT64(4, v.fault_index);

    /* a whole log signed by another key: the pin catches it at GENESIS */
    uint8_t other[32];
    memset(other, 0x11, sizeof other);
    gba_verify_begin(&v, other);
    TEST_ASSERT_EQUAL_INT(GBA_KEY_MISMATCH, gba_verify_buffer(&v, good, n));
    TEST_ASSERT_EQUAL_UINT64(0, v.fault_index);

    /* a damaged header; a log with no records */
    memcpy(bad, good, n);
    bad[3] ^= 1u;
    gba_verify_begin(&v, pub);
    TEST_ASSERT_EQUAL_INT(GBA_BAD_HEADER, gba_verify_buffer(&v, bad, n));
    gba_verify_begin(&v, pub);
    TEST_ASSERT_EQUAL_INT(GBA_EMPTY, gba_verify_buffer(&v, good, GBA_HDR_LEN));

    /* the untouched log verifies, also against the anchor */
    gba_verify_begin(&v, pub);
    gba_verify_anchor(&v, 11, hash10);
    TEST_ASSERT_EQUAL_INT(GBA_OK, gba_verify_buffer(&v, good, n));
    /* an anchor whose hash is not this log's record 11 */
    hash10[0] ^= 1u;
    gba_verify_begin(&v, pub);
    gba_verify_anchor(&v, 11, hash10);
    TEST_ASSERT_EQUAL_INT(GBA_BAD_CHAIN, gba_verify_buffer(&v, good, n));
    TEST_ASSERT_EQUAL_UINT64(10, v.fault_index);
#undef REC
    free(bad);
    free(good);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, auditd_init(&ad, &env));
}

/* UT-M6-02: a record spliced in from another log breaks the chain where it is */
static void test_splice_from_other_log(void)
{
    TEST_ASSERT_EQUAL_UINT32(GB_OK, append_one("a"));
    size_t n1 = 0;
    auditd_shutdown(&ad);
    uint8_t *one = read_log(&n1);
    /* a second, independent install in the same place */
    TEST_ASSERT_EQUAL_INT(0, unlink(log_path));
    TEST_ASSERT_EQUAL_INT(0, unlink(key_path));
    TEST_ASSERT_EQUAL_INT(0, unlink(anchor_path));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, auditd_init(&ad, &env));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, append_one("b"));
    uint8_t pub2[32];
    key_info(pub2);
    auditd_shutdown(&ad);
    size_t n2 = 0;
    uint8_t *two = read_log(&n2);
    const size_t len = gba_rec_len();
    memcpy(two + GBA_HDR_LEN + 2u * len, one + GBA_HDR_LEN + 2u * len, len); /* seq 3 */
    gba_verifier_t v;
    gba_verify_begin(&v, pub2);
    TEST_ASSERT_EQUAL_INT(GBA_BAD_CHAIN, gba_verify_buffer(&v, two, n2));
    TEST_ASSERT_EQUAL_UINT64(2, v.fault_index);
    free(one);
    free(two);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, auditd_init(&ad, &env));
}

/* A restart continues the same chain with the same key, and is logged */
static void test_restart_continues(void)
{
    TEST_ASSERT_EQUAL_UINT32(GB_OK, append_one("before"));
    uint8_t pub[32];
    key_info(pub);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, restart());
    TEST_ASSERT_EQUAL_UINT32(GB_OK, append_one("after"));
    TEST_ASSERT_EQUAL_UINT64(5, rep.u.seq_rep.seq); /* GENESIS, START, before, START */
    uint8_t pub2[32];
    key_info(pub2);
    TEST_ASSERT_EQUAL_MEMORY(pub, pub2, 32);
    gb_event_t start;
    TEST_ASSERT_EQUAL_size_t(2, count_type(pub, EV_AUDIT_START, &start));
    TEST_ASSERT_EQUAL_UINT64(4, start.seq);
    TEST_ASSERT_NOT_NULL(strstr(start.detail, "after seq 3"));
    gba_verifier_t v;
    TEST_ASSERT_EQUAL_INT(GBA_OK, verify_file(pub, &v));
    TEST_ASSERT_EQUAL_UINT64(5, v.records);
    struct stat sb;
    TEST_ASSERT_EQUAL_INT(0, stat(key_path, &sb));
    TEST_ASSERT_EQUAL_UINT32(0600, sb.st_mode & 0777u);
    TEST_ASSERT_EQUAL_INT(0, stat(log_path, &sb));
    TEST_ASSERT_EQUAL_UINT32(0600, sb.st_mode & 0777u);
}

/* A record cut short by a crash after the last durable record is dropped,
 * and the drop is logged */
static void test_torn_tail_dropped(void)
{
    TEST_ASSERT_EQUAL_UINT32(GB_OK, append_one("kept"));
    auditd_shutdown(&ad); /* fsyncs: the anchor is at seq 3 */
    size_t n = 0;
    uint8_t *buf = read_log(&n);
    uint8_t *longer = malloc(n + 40u);
    TEST_ASSERT_NOT_NULL(longer);
    memcpy(longer, buf, n);
    memset(longer + n, 0x77, 40); /* seq 4, cut short while being written */
    write_log(longer, n + 40u);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, auditd_init(&ad, &env));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, append_one("next"));
    TEST_ASSERT_EQUAL_UINT64(5, rep.u.seq_rep.seq);
    uint8_t pub[32];
    key_info(pub);
    gb_event_t start;
    TEST_ASSERT_EQUAL_size_t(2, count_type(pub, EV_AUDIT_START, &start));
    TEST_ASSERT_EQUAL_UINT64(40, start.dropped_total);
    TEST_ASSERT_EQUAL_UINT32(SEV_MEDIUM, start.sev);
    free(buf);
    free(longer);
}

/* Cuts at or before the anchor are tampering: auditd refuses to start and
 * never writes over the log */
static void test_cuts_before_anchor_refused(void)
{
    TEST_ASSERT_EQUAL_UINT32(GB_OK, append_one("a"));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, append_one("b"));
    auditd_shutdown(&ad); /* anchor at seq 4 */
    size_t n = 0;
    uint8_t *good = read_log(&n);
    const size_t len = gba_rec_len();
    const size_t cuts[] = {n - 1u, n - len, GBA_HDR_LEN, 5u};
    for (size_t i = 0; i < 4; i++) {
        write_log(good, cuts[i]);
        TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, auditd_init(&ad, &env));
        TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, append_one("after the cut"));
        TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, key_info_status());
        auditd_shutdown(&ad);
        size_t m = 0;
        uint8_t *on_disk = read_log(&m);
        TEST_ASSERT_EQUAL_size_t(cuts[i], m); /* left as found */
        free(on_disk);
    }
    write_log(good, n);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, auditd_init(&ad, &env));
    free(good);
}

/* A missing or changed anchor is tampering too */
static void test_anchor_tampering(void)
{
    TEST_ASSERT_EQUAL_UINT32(GB_OK, append_one("a"));
    auditd_shutdown(&ad);
    TEST_ASSERT_EQUAL_INT(0, unlink(anchor_path));
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, auditd_init(&ad, &env)); /* records, no anchor */
    auditd_shutdown(&ad);
    TEST_ASSERT_EQUAL_INT(0, unlink(log_path)); /* a fresh log with the same key */
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, auditd_init(&ad, &env)); /* audit #2 */
    auditd_shutdown(&ad);
    /* only a new key (a new fingerprint, which a pinned verifier rejects)
     * starts a new log */
    TEST_ASSERT_EQUAL_INT(0, unlink(key_path));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, auditd_init(&ad, &env));
    auditd_shutdown(&ad);
    /* one changed byte of the anchor's seq: its signature fails */
    const int fd = open(anchor_path, O_RDWR);
    TEST_ASSERT_TRUE(fd >= 0);
    uint8_t b = 0;
    TEST_ASSERT_EQUAL_INT(1, (int)pread(fd, &b, 1, 4));
    b ^= 1u;
    TEST_ASSERT_EQUAL_INT(1, (int)pwrite(fd, &b, 1, 4));
    (void)close(fd);
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, auditd_init(&ad, &env));
}

/* audit #2: whoever can delete files in auditd's directory removes the
 * anchor and the log, or cuts the log back to GENESIS. With the key still
 * there, auditd must not start a fresh log signed by the same key (which a
 * verifier pinned to that key would call OK): every such start is refused
 * and the files are left as found. */
/* UT-M6-03 */
static void test_key_without_anchor_refused(void)
{
    TEST_ASSERT_EQUAL_UINT32(GB_OK, append_one("evidence"));
    auditd_shutdown(&ad);
    size_t n = 0;
    uint8_t *good = read_log(&n);
    /* anchor and log both gone */
    TEST_ASSERT_EQUAL_INT(0, unlink(anchor_path));
    TEST_ASSERT_EQUAL_INT(0, unlink(log_path));
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, auditd_init(&ad, &env));
    auditd_shutdown(&ad);
    TEST_ASSERT_EQUAL_INT(-1, access(log_path, F_OK)); /* nothing made */
    /* the log cut back to GENESIS, the anchor gone */
    write_log(good, GBA_HDR_LEN + gba_rec_len());
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, auditd_init(&ad, &env));
    auditd_shutdown(&ad);
    size_t m = 0;
    uint8_t *after = read_log(&m);
    TEST_ASSERT_EQUAL_size_t(GBA_HDR_LEN + gba_rec_len(), m);
    free(after);
    free(good);
}

/* A first start cut short before the key file was written leaves a log of
 * GENESIS (and maybe its anchor) and no key: made again, cleanly. A log with
 * more than GENESIS and no key is evidence: refused, untouched. */
/* UT-M6-03 */
static void test_first_start_cut_before_key(void)
{
    auditd_shutdown(&ad);
    size_t n = 0;
    uint8_t *full = read_log(&n); /* GENESIS and one START */
    TEST_ASSERT_EQUAL_INT(0, unlink(key_path));
    write_log(full, GBA_HDR_LEN + gba_rec_len());
    TEST_ASSERT_EQUAL_UINT32(GB_OK, auditd_init(&ad, &env));
    uint8_t pub[32];
    key_info(pub);
    gba_verifier_t v;
    TEST_ASSERT_EQUAL_INT(GBA_OK, verify_file(pub, &v));
    TEST_ASSERT_EQUAL_UINT64(2, v.records);
    auditd_shutdown(&ad);
    TEST_ASSERT_EQUAL_INT(0, unlink(key_path));
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, auditd_init(&ad, &env)); /* 2 records, no key */
    free(full);
}

/* audit #9: the directory must be auditd's own with no group or other
 * access, as vaultd's root must be */
/* UT-M6-03 */
static void test_directory_must_be_private(void)
{
    auditd_shutdown(&ad);
    TEST_ASSERT_EQUAL_INT(0, chmod(dir, 0750));
    TEST_ASSERT_EQUAL_UINT32(GB_EPERM, auditd_init(&ad, &env));
    TEST_ASSERT_EQUAL_UINT32(GB_EPERM, append_one("refused")); /* the reason, every time */
    auditd_shutdown(&ad);
    TEST_ASSERT_EQUAL_INT(0, chmod(dir, 0702));
    TEST_ASSERT_EQUAL_UINT32(GB_EPERM, auditd_init(&ad, &env));
    auditd_shutdown(&ad);
    TEST_ASSERT_EQUAL_INT(0, chmod(dir, 0700));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, auditd_init(&ad, &env));
}

/* audit #11: a whole record of garbage after the anchor (a write left
 * half-done where writes are not ordered) is dropped like a short tail, and
 * logged as HIGH, instead of closing the log for good */
/* UT-M6-03 */
static void test_garbage_after_anchor_dropped(void)
{
    TEST_ASSERT_EQUAL_UINT32(GB_OK, append_one("kept"));
    auditd_shutdown(&ad); /* anchor at seq 3 */
    size_t n = 0;
    uint8_t *buf = read_log(&n);
    const size_t len = gba_rec_len();
    uint8_t *longer = malloc(n + 2u * len);
    TEST_ASSERT_NOT_NULL(longer);
    memcpy(longer, buf, n);
    memset(longer + n, 0x5A, 2u * len);
    write_log(longer, n + 2u * len);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, auditd_init(&ad, &env));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, append_one("next"));
    TEST_ASSERT_EQUAL_UINT64(5, rep.u.seq_rep.seq);
    uint8_t pub[32];
    key_info(pub);
    gb_event_t start;
    TEST_ASSERT_EQUAL_size_t(2, count_type(pub, EV_AUDIT_START, &start));
    TEST_ASSERT_EQUAL_UINT64(2u * len, start.dropped_total);
    TEST_ASSERT_EQUAL_UINT32(SEV_HIGH, start.sev);
    /* the same garbage before the anchor is tampering */
    auditd_shutdown(&ad);
    size_t m = 0;
    uint8_t *now = read_log(&m);
    memset(now + GBA_HDR_LEN + len + 10u, 0x5A, 20);
    write_log(now, m);
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, auditd_init(&ad, &env));
    free(now);
    free(buf);
    free(longer);
}

/* nit N4: a rate slot reused while the log cannot take its drop count
 * keeps the count, and a later tick logs it */
/* UT-M6-03 */
static void test_reused_slot_drops_kept(void)
{
    for (int i = 0; i < 11; i++)
        (void)self_one(100, GB_SRC_KEYD); /* one dropped */
    for (uint32_t c = 0; c + 1u < AUDITD_CLIENTS; c++)
        TEST_ASSERT_EQUAL_UINT32(GB_OK, self_one(200u + c, GB_SRC_VAULTD));
    /* the next new client reuses client 100's slot while writes fail */
    struct stat sb;
    TEST_ASSERT_EQUAL_INT(0, stat(log_path, &sb));
    fsize_limit = (off_t)sb.st_size; /* no record fits */
    (void)self_one(999, GB_SRC_VAULTD);
    fsize_limit = -1;
    TEST_ASSERT_EQUAL_UINT64(1, ad.orphan_drops[GB_SRC_KEYD]);
    auditd_tick(&ad);
    TEST_ASSERT_EQUAL_UINT64(0, ad.orphan_drops[GB_SRC_KEYD]);
    uint8_t pub[32];
    key_info(pub);
    gb_event_t drop;
    TEST_ASSERT_EQUAL_size_t(1, count_type(pub, EV_REPORT_DROPPED, &drop));
    TEST_ASSERT_EQUAL_UINT64(1, drop.dropped_total);
    TEST_ASSERT_EQUAL_UINT32(GB_SRC_KEYD, drop.source); /* under the source that made it */
}

/* A tampered log is never written over: auditd refuses appends and does
 * not give out its key */
static void test_tampered_log_left_alone(void)
{
    TEST_ASSERT_EQUAL_UINT32(GB_OK, append_one("a"));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, append_one("b"));
    auditd_shutdown(&ad);
    size_t n = 0;
    uint8_t *buf = read_log(&n);
    buf[GBA_HDR_LEN + 2u * gba_rec_len() + 150u] ^= 1u;
    write_log(buf, n);
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, auditd_init(&ad, &env));
    /* a failed start keeps neither the log open nor the signing key */
    TEST_ASSERT_EQUAL_INT(-1, ad.fd);
    TEST_ASSERT_EQUAL_size_t(0, ad.key.len);
    const uint8_t zero[sizeof ad.key.b] = {0};
    TEST_ASSERT_EQUAL_MEMORY(zero, ad.key.b, sizeof zero);
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, append_one("c"));
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, self_one(1, GB_SRC_KEYD));
    (void)gbp_init(&req, GB_MT_ERASE_CERT);
    req.u.erase_cert.body.driver = 1;
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, auditd_handle(&ad, GB_SUB_AUDIT_SIGN_CERT, 0, &req, &rep));
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, key_info_status());
    size_t n2 = 0;
    uint8_t *after = read_log(&n2);
    TEST_ASSERT_EQUAL_size_t(n, n2);
    TEST_ASSERT_EQUAL_MEMORY(buf, after, n);
    free(buf);
    free(after);
}

static void write_key_file(const uint8_t key[32], mode_t mode)
{
    FILE *f = fopen(key_path, "wb");
    TEST_ASSERT_NOT_NULL(f);
    TEST_ASSERT_EQUAL_size_t(32, fwrite(key, 1, 32, f));
    TEST_ASSERT_EQUAL_INT(0, fclose(f));
    TEST_ASSERT_EQUAL_INT(0, chmod(key_path, mode));
}

/* Key handling: a lost key with an existing log, a key that does not sign
 * the log, a key others can read, extra links, a log others can write */
static void test_key_rules(void)
{
    TEST_ASSERT_EQUAL_UINT32(GB_OK, append_one("a"));
    auditd_shutdown(&ad);
    uint8_t key_copy[32];
    FILE *f = fopen(key_path, "rb");
    TEST_ASSERT_NOT_NULL(f);
    TEST_ASSERT_EQUAL_size_t(32, fread(key_copy, 1, 32, f));
    (void)fclose(f);

    TEST_ASSERT_EQUAL_INT(0, unlink(key_path));
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, auditd_init(&ad, &env)); /* chain cannot go on */
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, key_info_status());
    TEST_ASSERT_NOT_EQUAL_INT(0, access(key_path, F_OK)); /* no new key made */
    auditd_shutdown(&ad);

    /* another valid key in its place: KEY_INFO does not give it out */
    gb_key_t other;
    uint8_t other_pub[32];
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbc_ed25519_keygen(&other, other_pub));
    write_key_file(other.b, 0600);
    gb_key_wipe(&other);
    TEST_ASSERT_NOT_EQUAL_UINT32(GB_OK, auditd_init(&ad, &env));
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, key_info_status());
    auditd_shutdown(&ad);

    /* the right key, readable by others: refused */
    write_key_file(key_copy, 0640);
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, auditd_init(&ad, &env));
    auditd_shutdown(&ad);
    TEST_ASSERT_EQUAL_INT(0, chmod(key_path, 0600));
    /* a second hard link to the key: refused */
    char second[128];
    (void)snprintf(second, sizeof second, "%s/key.link", dir);
    TEST_ASSERT_EQUAL_INT(0, link(key_path, second));
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, auditd_init(&ad, &env));
    auditd_shutdown(&ad);
    TEST_ASSERT_EQUAL_INT(0, unlink(second));
    /* a log others can write: refused */
    TEST_ASSERT_EQUAL_INT(0, chmod(log_path, 0622));
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, auditd_init(&ad, &env));
    auditd_shutdown(&ad);
    TEST_ASSERT_EQUAL_INT(0, chmod(log_path, 0600));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, auditd_init(&ad, &env));
}

/* A stale key.tmp with loose permissions does not leak into the new key */
static void test_stale_tmp_key(void)
{
    auditd_shutdown(&ad);
    TEST_ASSERT_EQUAL_INT(0, unlink(log_path));
    TEST_ASSERT_EQUAL_INT(0, unlink(key_path));
    TEST_ASSERT_EQUAL_INT(0, unlink(anchor_path));
    char tmp[128];
    (void)snprintf(tmp, sizeof tmp, "%s.tmp", key_path);
    FILE *f = fopen(tmp, "wb");
    TEST_ASSERT_NOT_NULL(f);
    (void)fclose(f);
    TEST_ASSERT_EQUAL_INT(0, chmod(tmp, 0644));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, auditd_init(&ad, &env));
    struct stat sb;
    TEST_ASSERT_EQUAL_INT(0, stat(key_path, &sb));
    TEST_ASSERT_EQUAL_UINT32(0600, sb.st_mode & 0777u);
    TEST_ASSERT_NOT_EQUAL_INT(0, access(tmp, F_OK));
}

/* A first start cut short inside the header or inside GENESIS starts over */
static void test_first_start_crash(void)
{
    uint8_t hdr[GBA_HDR_LEN + 10u];
    gba_header(hdr);
    memset(hdr + GBA_HDR_LEN, 0x33, 10); /* a torn GENESIS */
    const size_t lens[] = {5u, sizeof hdr};
    for (size_t i = 0; i < 2; i++) {
        auditd_shutdown(&ad);
        TEST_ASSERT_EQUAL_INT(0, unlink(log_path));
        TEST_ASSERT_EQUAL_INT(0, unlink(key_path));
        TEST_ASSERT_EQUAL_INT(0, unlink(anchor_path));
        write_log(hdr, lens[i]); /* no key or anchor was written yet */
        TEST_ASSERT_EQUAL_UINT32(GB_OK, auditd_init(&ad, &env));
        uint8_t pub[32];
        key_info(pub);
        gba_verifier_t v;
        TEST_ASSERT_EQUAL_INT(GBA_OK, verify_file(pub, &v));
        TEST_ASSERT_EQUAL_UINT64(2, v.records);
    }
}

/* With an anchor on disk the log must exist: a deleted log is refused and
 * not recreated */
static void test_deleted_log_not_recreated(void)
{
    TEST_ASSERT_EQUAL_UINT32(GB_OK, append_one("a"));
    auditd_shutdown(&ad);
    TEST_ASSERT_EQUAL_INT(0, unlink(log_path));
    TEST_ASSERT_EQUAL_UINT32(GB_ECRYPTO, auditd_init(&ad, &env));
    struct stat sb;
    TEST_ASSERT_EQUAL_INT(-1, lstat(log_path, &sb));
    TEST_ASSERT_EQUAL_INT(ENOENT, errno);
}

/* First starts: while the anchor cannot be written, nothing past GENESIS
 * is logged, so the next start (anchor writable again) is not refused as a
 * log with records but no anchor */
static void test_first_anchor_fails(void)
{
    auditd_shutdown(&ad);
    TEST_ASSERT_EQUAL_INT(0, unlink(log_path));
    TEST_ASSERT_EQUAL_INT(0, unlink(key_path));
    TEST_ASSERT_EQUAL_INT(0, unlink(anchor_path));
    char missing[sizeof anchor_path + 16];
    (void)snprintf(missing, sizeof missing, "%s/none/audit.anchor", dir);
    env.anchor_path = missing; /* its directory does not exist */
    TEST_ASSERT_NOT_EQUAL_UINT32(GB_OK, auditd_init(&ad, &env));
    TEST_ASSERT_NOT_EQUAL_UINT32(GB_OK, auditd_init(&ad, &env)); /* and again, resuming */
    TEST_ASSERT_NOT_EQUAL_UINT32(GB_OK, auditd_init(&ad, &env));
    env.anchor_path = anchor_path;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, auditd_init(&ad, &env));
    uint8_t pub[32];
    key_info(pub);
    gba_verifier_t v;
    TEST_ASSERT_EQUAL_INT(GBA_OK, verify_file(pub, &v));
    TEST_ASSERT_EQUAL_UINT64(2, v.records); /* GENESIS, then this start */
}

/* A write that fails part-way is cut back; the chain on disk stays whole */
static void test_failed_write_rolled_back(void)
{
    TEST_ASSERT_EQUAL_UINT32(GB_OK, append_one("before"));
    struct stat sb;
    TEST_ASSERT_EQUAL_INT(0, stat(log_path, &sb));
    fsize_limit = (off_t)sb.st_size + 100; /* the next record gets 100 bytes in */
    const gb_status_t st = append_one("cut");
    fsize_limit = -1;
    TEST_ASSERT_NOT_EQUAL_UINT32(GB_OK, st);
    struct stat sb2;
    TEST_ASSERT_EQUAL_INT(0, stat(log_path, &sb2));
    TEST_ASSERT_EQUAL_INT64((int64_t)sb.st_size, (int64_t)sb2.st_size);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, append_one("after"));
    TEST_ASSERT_EQUAL_UINT64(4, rep.u.seq_rep.seq); /* the failed one used no seq */
    uint8_t pub[32];
    key_info(pub);
    gba_verifier_t v;
    TEST_ASSERT_EQUAL_INT(GBA_OK, verify_file(pub, &v));
}

/* AU-72: AUDIT_SELF at most 10 a second per client; the rest are counted
 * into one EV_REPORT_DROPPED */
static void test_self_rate_limit(void)
{
    for (int i = 0; i < 10; i++)
        TEST_ASSERT_EQUAL_UINT32(GB_OK, self_one(7, GB_SRC_VAULTD));
    for (int i = 0; i < 5; i++)
        TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, self_one(7, GB_SRC_VAULTD));
    assert_reply_valid();
    TEST_ASSERT_EQUAL_UINT32(GB_OK, self_one(8, GB_SRC_KEYD)); /* other client: own budget */
    clock_ns += AUDITD_SEC_NS;
    auditd_tick(&ad); /* a second after the first drop: the count goes in the log */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, self_one(7, GB_SRC_VAULTD));
    uint8_t pub[32];
    key_info(pub);
    gb_event_t drop;
    TEST_ASSERT_EQUAL_size_t(1, count_type(pub, EV_REPORT_DROPPED, &drop));
    TEST_ASSERT_EQUAL_UINT64(5, drop.dropped_total);
    TEST_ASSERT_EQUAL_UINT32(GB_SRC_VAULTD, drop.source);
    gba_verifier_t v;
    TEST_ASSERT_EQUAL_INT(GBA_OK, verify_file(pub, &v));
    TEST_ASSERT_EQUAL_UINT64(2u + 10u + 1u + 1u + 1u, v.records);
}

/* AU-72: the limit holds in any one-second window, not per calendar second */
static void test_rate_limit_sliding(void)
{
    clock_ns = 9ull * AUDITD_SEC_NS + 999000000ull; /* x.999 s */
    for (int i = 0; i < 10; i++)
        TEST_ASSERT_EQUAL_UINT32(GB_OK, self_one(5, GB_SRC_KEYD));
    clock_ns = 10ull * AUDITD_SEC_NS; /* 1 ms later, a new calendar second */
    for (int i = 0; i < 10; i++)
        TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, self_one(5, GB_SRC_KEYD));
    clock_ns = 10ull * AUDITD_SEC_NS + 999000000ull; /* a full second after the first */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, self_one(5, GB_SRC_KEYD));
    clock_ns -= 2u; /* a clock that went back: no room */
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, self_one(5, GB_SRC_KEYD));
}

/* Drops are logged under the source that made them, even when the same
 * client goes on as another source before the count was logged */
static void test_drops_keep_their_source(void)
{
    for (int i = 0; i < 12; i++)
        (void)self_one(9, GB_SRC_VAULTD);                         /* 2 dropped */
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, self_one(9, GB_SRC_KEYD)); /* 1 dropped */
    clock_ns += AUDITD_SEC_NS;
    auditd_tick(&ad);
    uint8_t pub[32];
    key_info(pub);
    size_t n = 0;
    uint8_t *buf = read_log(&n);
    gba_verifier_t v;
    gba_verify_begin(&v, pub);
    TEST_ASSERT_EQUAL_INT(GBA_OK, gba_verify_header(&v, buf, n));
    uint64_t by_vaultd = 0, by_keyd = 0;
    for (size_t off = GBA_HDR_LEN; off < n; off += gba_rec_len()) {
        gb_event_t e;
        TEST_ASSERT_EQUAL_INT(GBA_OK, gba_verify_record(&v, buf + off, gba_rec_len(), &e));
        if (e.type == EV_REPORT_DROPPED && e.source == GB_SRC_VAULTD)
            by_vaultd += e.dropped_total;
        if (e.type == EV_REPORT_DROPPED && e.source == GB_SRC_KEYD)
            by_keyd += e.dropped_total;
    }
    free(buf);
    TEST_ASSERT_EQUAL_UINT64(2, by_vaultd);
    TEST_ASSERT_EQUAL_UINT64(1, by_keyd);
}

/* More clients than slots: a reused slot's drop count is logged first */
static void test_rate_slots_reused(void)
{
    for (int i = 0; i < 11; i++)
        (void)self_one(100, GB_SRC_KEYD); /* one dropped */
    for (uint32_t c = 0; c < AUDITD_CLIENTS; c++)
        TEST_ASSERT_EQUAL_UINT32(GB_OK, self_one(200u + c, GB_SRC_VAULTD));
    uint8_t pub[32];
    key_info(pub);
    gb_event_t drop;
    TEST_ASSERT_EQUAL_size_t(1, count_type(pub, EV_REPORT_DROPPED, &drop));
    TEST_ASSERT_EQUAL_UINT64(1, drop.dropped_total);
    TEST_ASSERT_EQUAL_UINT32(GB_SRC_KEYD, drop.source);
    gba_verifier_t v;
    TEST_ASSERT_EQUAL_INT(GBA_OK, verify_file(pub, &v));
    TEST_ASSERT_EQUAL_UINT64(2u + 10u + 1u + AUDITD_CLIENTS, v.records);
}

/* AUDIT_SIGN_CERT: the record is logged, the certificate verifies, and any
 * change to it does not; record, certificate and anchor signatures never
 * stand in for each other */
static void test_sign_cert(void)
{
    (void)gbp_init(&req, GB_MT_ERASE_CERT);
    memset(req.u.erase_cert.body.device_id, 0x3C, 16);
    req.u.erase_cert.body.epoch = 7;
    req.u.erase_cert.body.driver = 9;
    req.u.erase_cert.body.domain = 9;
    req.u.erase_cert.body.boot = 3;
    req.u.erase_cert.body.time_ns = 77;
    memset(req.u.erase_cert.body.nonce, 0x42, 16);
    const gb_cert_body_t body = req.u.erase_cert.body;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, auditd_handle(&ad, GB_SUB_AUDIT_SIGN_CERT, 0, &req, &rep));
    assert_reply_valid();
    TEST_ASSERT_EQUAL_UINT64(3, rep.u.erase_cert.seq);
    uint8_t pub[32];
    const gb_erase_cert_t cert = rep.u.erase_cert;
    key_info(pub);
    TEST_ASSERT_TRUE(gba_cert_verify(pub, &cert));
    gb_erase_cert_t forged = cert;
    forged.body.driver = 8;
    TEST_ASSERT_FALSE(gba_cert_verify(pub, &forged));
    forged = cert;
    forged.seq = 4;
    TEST_ASSERT_FALSE(gba_cert_verify(pub, &forged));
    TEST_ASSERT_FALSE(gba_cert_verify(pub, NULL));
    gb_event_t e = {0};
    TEST_ASSERT_EQUAL_size_t(1, count_type(pub, EV_ERASE_CERT, &e));
    TEST_ASSERT_EQUAL_UINT64(3, e.seq);
    uint8_t want[GBA_CERT_BODY];
    gba_cert_body(&body, want);
    TEST_ASSERT_EQUAL_MEMORY(want, e.aux, GBA_CERT_BODY);
    forged = cert;
    memcpy(forged.sig, e.sig, sizeof forged.sig);
    TEST_ASSERT_FALSE(gba_cert_verify(pub, &forged)); /* a record signature */
    TEST_ASSERT_FALSE(gba_anchor_verify(pub, cert.seq, e.prev_hash, cert.sig));
}

static gb_status_t sign_cert_req(uint32_t driver)
{
    (void)gbp_init(&req, GB_MT_ERASE_CERT);
    memset(req.u.erase_cert.body.device_id, 0x3C, 16);
    req.u.erase_cert.body.epoch = 7;
    req.u.erase_cert.body.driver = driver;
    req.u.erase_cert.body.domain = driver;
    req.u.erase_cert.body.boot = 3;
    req.u.erase_cert.body.time_ns = 77;
    memset(req.u.erase_cert.body.nonce, 0x42, 16);
    return auditd_handle(&ad, GB_SUB_AUDIT_SIGN_CERT, 0, &req, &rep);
}

static gb_status_t append_high(const char *detail)
{
    event_req(EV_SECPOL_DENY, GB_SRC_SENTRYD, detail);
    req.u.event.sev = SEV_HIGH;
    return auditd_handle(&ad, GB_SUB_AUDIT_APPEND, 0, &req, &rep);
}

static int64_t log_size(void)
{
    struct stat sb;
    TEST_ASSERT_EQUAL_INT(0, stat(log_path, &sb));
    return (int64_t)sb.st_size;
}

/* review R3: an fsync worked but the anchor could not move. Records past
 * the anchor could be cut off unseen, so nothing that must be durable (a
 * certificate, HIGH) is taken until it has moved: refused before anything is
 * written. Ordinary records still are. The tick moves the anchor. */
/* UT-M6-03 */
static void test_anchor_owed(void)
{
    char tmp[sizeof anchor_path + 8];
    (void)snprintf(tmp, sizeof tmp, "%s.tmp", anchor_path);
    TEST_ASSERT_EQUAL_INT(0, mkdir(tmp, 0700)); /* the anchor cannot be written */
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, append_high("on disk, anchor behind"));
    const int64_t size = log_size();
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, sign_cert_req(9));
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, append_high("refused before writing"));
    TEST_ASSERT_EQUAL_INT64(size, log_size());
    TEST_ASSERT_EQUAL_INT(0, rmdir(tmp));
    auditd_tick(&ad); /* moves the anchor */
    TEST_ASSERT_FALSE(ad.anchor_owed);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, sign_cert_req(9));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, append_high("taken"));
    /* ordinary records do not wait for the anchor */
    TEST_ASSERT_EQUAL_INT(0, mkdir(tmp, 0700));
    TEST_ASSERT_EQUAL_UINT32(GB_EBUSY, append_high("anchor behind again"));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, append_one("ordinary"));
    TEST_ASSERT_EQUAL_INT(0, rmdir(tmp));
    clock_ns += 2000000000ull;
    auditd_tick(&ad); /* fsyncs the ordinary one and moves the anchor */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, append_high("taken again"));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, restart()); /* the anchor covers it all */
    uint8_t pub[32];
    key_info(pub);
    gba_verifier_t v;
    TEST_ASSERT_EQUAL_INT(GBA_OK, verify_file(pub, &v));
}

/* review R4: bytes dropped after the anchor are reported even when the
 * start that dropped them is cut short before its START record is durable:
 * the count waits on disk for the next start. */
/* UT-M6-03 */
static void test_torn_count_survives_crash(void)
{
    TEST_ASSERT_EQUAL_UINT32(GB_OK, append_one("kept"));
    auditd_shutdown(&ad);
    size_t n = 0;
    uint8_t *buf = read_log(&n);
    /* n is the size of the log this test just wrote */
    uint8_t *longer = malloc(n + 40u); /* NOLINT(clang-analyzer-optin.taint.TaintedAlloc) */
    TEST_ASSERT_NOT_NULL(longer);
    memcpy(longer, buf, n);
    memset(longer + n, 0x77, 40);
    write_log(longer, n + 40u);
    char tmp[sizeof anchor_path + 8], torn[sizeof log_path + 8];
    (void)snprintf(tmp, sizeof tmp, "%s.tmp", anchor_path);
    (void)snprintf(torn, sizeof torn, "%s.torn", log_path);
    TEST_ASSERT_EQUAL_INT(0, mkdir(tmp, 0700)); /* this start cannot finish */
    TEST_ASSERT_NOT_EQUAL_UINT32(GB_OK, auditd_init(&ad, &env));
    TEST_ASSERT_EQUAL_INT(0, access(torn, F_OK)); /* the count waits on disk */
    auditd_shutdown(&ad);
    TEST_ASSERT_EQUAL_INT(0, rmdir(tmp));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, auditd_init(&ad, &env));
    TEST_ASSERT_NOT_EQUAL_INT(0, access(torn, F_OK)); /* reported: gone */
    uint8_t pub[32];
    key_info(pub);
    gb_event_t start = {0};
    TEST_ASSERT_EQUAL_size_t(3, count_type(pub, EV_AUDIT_START, &start));
    TEST_ASSERT_EQUAL_UINT64(40, start.dropped_total); /* the last start says so too */
    free(buf);
    free(longer);
}

/* AUDIT_SELF drops still counting at a stop are logged before it */
/* UT-M6-03 */
static void test_drops_logged_at_stop(void)
{
    for (int i = 0; i < 13; i++)
        (void)self_one(7, GB_SRC_KEYD);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, restart());
    uint8_t pub[32];
    key_info(pub);
    gb_event_t e = {0};
    TEST_ASSERT_EQUAL_size_t(1, count_type(pub, EV_REPORT_DROPPED, &e));
    TEST_ASSERT_EQUAL_UINT64(3, e.dropped_total);
    TEST_ASSERT_EQUAL_UINT32(GB_SRC_KEYD, e.source);
}

/* Only auditd writes GENESIS, ERASE_CERT, ERASE_DONE and AUDIT_START
 * records, whatever a client sends */
static void test_reserved_types_refused(void)
{
    const uint32_t types[] = {EV_GENESIS, EV_ERASE_CERT, EV_ERASE_DONE, EV_AUDIT_START};
    for (size_t i = 0; i < sizeof types / sizeof types[0]; i++) {
        event_req(types[i], GB_SRC_SENTRYD, "fake");
        TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, auditd_handle(&ad, GB_SUB_AUDIT_APPEND, 0, &req, &rep));
        event_req(types[i], GB_SRC_KEYD, "fake");
        TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, auditd_handle(&ad, GB_SUB_AUDIT_SELF, 1, &req, &rep));
    }
    event_req(EV_SECPOL_DENY, GB_SRC_AUDITD, "posing as auditd");
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, auditd_handle(&ad, GB_SUB_AUDIT_SELF, 1, &req, &rep));
    assert_reply_valid();
    (void)gbp_init(&req, GB_MT_EMPTY_REQ);
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, auditd_handle(&ad, GB_SUB_KEYD_LIST, 0, &req, &rep));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, auditd_handle(&ad, GB_SUB_AUDIT_APPEND, 0, &req, &rep));
    /* EV_ERASE_DONE comes only from gbmaint's erase note, read at start */
    event_req(EV_ERASE_DONE, GB_SRC_GBMAINT, "erase done");
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, auditd_handle(&ad, GB_SUB_AUDIT_SELF, 1, &req, &rep));
    uint8_t pub[32];
    key_info(pub);
    gba_verifier_t v;
    TEST_ASSERT_EQUAL_INT(GBA_OK, verify_file(pub, &v));
    TEST_ASSERT_EQUAL_UINT64(2, v.records); /* GENESIS and AUDIT_START only */
}

/* fsync: HIGH records at once, others within a second via the tick */
static void test_sync_policy(void)
{
    TEST_ASSERT_EQUAL_UINT32(GB_OK, append_one("medium"));
    TEST_ASSERT_TRUE(ad.dirty);
    clock_ns += AUDITD_SYNC_NS - 1u;
    auditd_tick(&ad);
    TEST_ASSERT_TRUE(ad.dirty);
    clock_ns += 1u;
    auditd_tick(&ad);
    TEST_ASSERT_FALSE(ad.dirty);
    event_req(EV_LOCKDOWN, GB_SRC_SENTRYD, "high");
    req.u.event.sev = SEV_HIGH;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, auditd_handle(&ad, GB_SUB_AUDIT_APPEND, 0, &req, &rep));
    TEST_ASSERT_FALSE(ad.dirty);
}

/* Library argument checks and fault names (gbverify prints them) */
static void test_library_edges(void)
{
    gb_key_t k = {{1, 2, 3}, 32};
    gb_event_t e;
    memset(&e, 0, sizeof e);
    uint8_t prev[32] = {0}, out[GB_WIRE_MAX], next[32];
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gba_seal(NULL, &e, prev, out, sizeof out, next));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gba_seal(&k, &e, prev, out, 10, next));
    e.type = 999; /* not an event type: does not encode */
    e.source = GB_SRC_SENTRYD;
    TEST_ASSERT_NOT_EQUAL_UINT32(GB_OK, gba_seal(&k, &e, prev, out, sizeof out, next));
    gb_erase_cert_t c;
    memset(&c, 0, sizeof c);
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gba_cert_sign(&k, &c)); /* seq 0: not logged */
    TEST_ASSERT_FALSE(gba_cert_verify(prev, &c));
    uint8_t sig[64] = {0};
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gba_anchor_sign(&k, 0, prev, sig));
    TEST_ASSERT_FALSE(gba_anchor_verify(prev, 0, prev, sig));
    gba_verifier_t v;
    gba_verify_begin(&v, NULL);
    TEST_ASSERT_EQUAL_INT(GBA_BAD_HEADER, gba_verify_record(&v, out, sizeof out, NULL));
    TEST_ASSERT_EQUAL_INT(GBA_BAD_HEADER, gba_verify_header(&v, out, 3));
    uint8_t hdr[GBA_HDR_LEN];
    gba_header(hdr);
    TEST_ASSERT_EQUAL_INT(GBA_OK, gba_verify_header(&v, hdr, sizeof hdr));
    memset(out, 0xFF, sizeof out);
    TEST_ASSERT_EQUAL_INT(GBA_BAD_RECORD, gba_verify_record(&v, out, gba_rec_len(), NULL));
    TEST_ASSERT_EQUAL_UINT64(0, v.fault_index);
    TEST_ASSERT_EQUAL_INT(GBA_BAD_RECORD, gba_verify_end(&v)); /* a fault stays */
    const char *names[] = {"ok",
                           "bad header",
                           "truncated record",
                           "record does not decode",
                           "bad GENESIS record",
                           "GENESIS key is not the pinned key",
                           "sequence break",
                           "hash chain break",
                           "bad signature",
                           "no records",
                           "log ends before the anchor"};
    for (int f = GBA_OK; f <= GBA_ENDS_EARLY; f++)
        TEST_ASSERT_EQUAL_STRING(names[f], gba_fault_name((enum gba_fault)f));
    TEST_ASSERT_EQUAL_STRING("unknown", gba_fault_name((enum gba_fault)99));
}

/* A second GENESIS is a splice; only auditd's start records use its source */
static void test_second_genesis_refused(void)
{
    gb_key_t k;
    uint8_t pub[32], prev[32], buf[GBA_HDR_LEN + 2u * GB_WIRE_MAX];
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbc_ed25519_keygen(&k, pub));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gba_genesis_prev(prev));
    gba_header(buf);
    const size_t len = gba_rec_len();
    for (uint64_t i = 1; i <= 2u; i++) {
        gb_event_t e;
        memset(&e, 0, sizeof e);
        e.seq = i;
        e.type = EV_GENESIS;
        e.source = GB_SRC_AUDITD;
        memcpy(e.aux, pub, 32);
        TEST_ASSERT_EQUAL_UINT32(
            GB_OK, gba_seal(&k, &e, prev, buf + GBA_HDR_LEN + (i - 1u) * len, len, prev));
    }
    gba_verifier_t v;
    gba_verify_begin(&v, pub);
    TEST_ASSERT_EQUAL_INT(GBA_BAD_GENESIS, gba_verify_buffer(&v, buf, GBA_HDR_LEN + 2u * len));
    TEST_ASSERT_EQUAL_UINT64(1, v.fault_index);

    /* record 2 signed with the right key, but claiming auditd for a type
     * auditd never writes, or a start record from someone else */
    const struct {
        uint32_t type, source;
    } odd[] = {{EV_SECPOL_DENY, GB_SRC_AUDITD}, {EV_AUDIT_START, GB_SRC_SENTRYD}};
    for (size_t i = 0; i < 2; i++) {
        uint8_t p2[32];
        TEST_ASSERT_EQUAL_UINT32(GB_OK, gbc_sha256(buf + GBA_HDR_LEN, len, p2));
        gb_event_t e;
        memset(&e, 0, sizeof e);
        e.seq = 2;
        e.type = odd[i].type;
        e.source = odd[i].source;
        TEST_ASSERT_EQUAL_UINT32(GB_OK, gba_seal(&k, &e, p2, buf + GBA_HDR_LEN + len, len, p2));
        gba_verify_begin(&v, pub);
        TEST_ASSERT_EQUAL_INT(GBA_BAD_RECORD, gba_verify_buffer(&v, buf, GBA_HDR_LEN + 2u * len));
        TEST_ASSERT_EQUAL_UINT64(1, v.fault_index);
    }
    gb_key_wipe(&k);
}

/* Called directly, without the resource manager's checks: an event that
 * fails the shape check is refused, nothing is logged and nothing signed */
static void test_handle_rechecks_shape(void)
{
    struct stat before, after;
    TEST_ASSERT_EQUAL_INT(0, stat(log_path, &before));
    event_req(EV_TYPE_LAST + 1u, GB_SRC_SENTRYD, "x");
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, auditd_handle(&ad, GB_SUB_AUDIT_APPEND, 0, &req, &rep));
    event_req(EV_SECPOL_DENY, GB_SRC_LAST + 1u, "x");
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, auditd_handle(&ad, GB_SUB_AUDIT_SELF, 1, &req, &rep));
    /* a certificate for a driver that cannot exist is never signed */
    const gb_driver_id_t bad[] = {0u, GB_MAX_DRIVERS + 1u};
    for (size_t i = 0; i < 2; i++) {
        (void)gbp_init(&req, GB_MT_ERASE_CERT);
        req.u.erase_cert.body.driver = bad[i];
        req.u.erase_cert.body.domain = bad[i];
        TEST_ASSERT_EQUAL_UINT32(GB_EINVAL,
                                 auditd_handle(&ad, GB_SUB_AUDIT_SIGN_CERT, 0, &req, &rep));
        TEST_ASSERT_EACH_EQUAL_UINT8(0, rep.u.erase_cert.sig, sizeof rep.u.erase_cert.sig);
    }
    TEST_ASSERT_EQUAL_INT(0, stat(log_path, &after));
    TEST_ASSERT_EQUAL_INT64((int64_t)before.st_size, (int64_t)after.st_size);
}

/* Start refuses what it cannot work with */
static void test_init_checks(void)
{
    auditd_t a2;
    auditd_env_t e = env;
    e.now_ns = NULL;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, auditd_init(&a2, &e));
    e = env;
    e.anchor_path = NULL;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, auditd_init(&a2, &e));
    e = env;
    char sym[128];
    (void)snprintf(sym, sizeof sym, "%s/link.log", dir);
    TEST_ASSERT_EQUAL_INT(0, symlink(log_path, sym));
    e.log_path = sym;
    TEST_ASSERT_NOT_EQUAL_UINT32(GB_OK, auditd_init(&a2, &e)); /* never through a symlink */
    TEST_ASSERT_TRUE(a2.broken);
    auditd_shutdown(&a2);
    TEST_ASSERT_EQUAL_INT(0, unlink(sym));
}

/* Gbmaint's DONE note is logged once per epoch as EV_ERASE_DONE
 * (source gbmaint, HIGH, epoch and bytes in aux), on a first start too; an
 * unfinished note, a damaged one or no note logs nothing */
/* UT-SR33-02 */
static void test_erase_done_logged_once(void)
{
    char note[128];
    (void)snprintf(note, sizeof note, "%s/erase.note", dir);
    uint8_t pub[32];
    key_info(pub);
    env.erase_note_path = note;

    TEST_ASSERT_EQUAL_UINT32(GB_OK, restart()); /* no note */
    TEST_ASSERT_EQUAL_size_t(0, count_type(pub, EV_ERASE_DONE, NULL));

    gbsvc_erase_note_t n = {GBSVC_ERASE_VAULT_REBUILT, 4, 4096, 512};
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbsvc_erase_note_store(note, &n));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, restart()); /* not finished */
    TEST_ASSERT_EQUAL_size_t(0, count_type(pub, EV_ERASE_DONE, NULL));

    n.step = GBSVC_ERASE_DONE;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbsvc_erase_note_store(note, &n));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, restart());
    gb_event_t e;
    memset(&e, 0, sizeof e);
    TEST_ASSERT_EQUAL_size_t(1, count_type(pub, EV_ERASE_DONE, &e));
    TEST_ASSERT_EQUAL_UINT32(GB_SRC_GBMAINT, e.source);
    TEST_ASSERT_EQUAL_UINT32(SEV_HIGH, e.sev);
    TEST_ASSERT_EQUAL_STRING("gbmaint_t", e.sec_type);
    TEST_ASSERT_EQUAL_UINT8(4, e.aux[0]);
    TEST_ASSERT_EQUAL_UINT8(0, e.aux[1]);
    TEST_ASSERT_EQUAL_UINT8(0x10, e.aux[5]);  /* 4096 = 0x1000 */
    TEST_ASSERT_EQUAL_UINT8(0x02, e.aux[13]); /* 512 = 0x200 */
    TEST_ASSERT_NOT_NULL(strstr(e.detail, "epoch 4"));

    TEST_ASSERT_EQUAL_UINT32(GB_OK, restart()); /* the same epoch: once only */
    TEST_ASSERT_EQUAL_size_t(1, count_type(pub, EV_ERASE_DONE, NULL));

    n.epoch = 5; /* the next handover */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbsvc_erase_note_store(note, &n));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, restart());
    TEST_ASSERT_EQUAL_size_t(2, count_type(pub, EV_ERASE_DONE, NULL));

    FILE *f = fopen(note, "w"); /* damaged: left alone, the start goes on */
    TEST_ASSERT_NOT_NULL(f);
    (void)fputs("GBMAINT1 6 06 1 1\n", f);
    TEST_ASSERT_EQUAL_INT(0, fclose(f));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, restart());
    TEST_ASSERT_EQUAL_size_t(2, count_type(pub, EV_ERASE_DONE, NULL));

    /* a first start (new log) logs a DONE note it finds */
    n.epoch = 6;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbsvc_erase_note_store(note, &n));
    auditd_shutdown(&ad);
    (void)unlink(log_path);
    (void)unlink(key_path);
    (void)unlink(anchor_path);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, auditd_init(&ad, &env));
    key_info(pub);
    TEST_ASSERT_EQUAL_size_t(1, count_type(pub, EV_ERASE_DONE, NULL));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, verify_file(pub, &(gba_verifier_t){0}));
    (void)unlink(note);
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_record_layout);
    RUN_TEST(test_thousand_records_verify);
    RUN_TEST(test_tamper_named);
    RUN_TEST(test_splice_from_other_log);
    RUN_TEST(test_restart_continues);
    RUN_TEST(test_torn_tail_dropped);
    RUN_TEST(test_cuts_before_anchor_refused);
    RUN_TEST(test_anchor_tampering);
    RUN_TEST(test_key_without_anchor_refused);
    RUN_TEST(test_first_start_cut_before_key);
    RUN_TEST(test_directory_must_be_private);
    RUN_TEST(test_garbage_after_anchor_dropped);
    RUN_TEST(test_reused_slot_drops_kept);
    RUN_TEST(test_tampered_log_left_alone);
    RUN_TEST(test_key_rules);
    RUN_TEST(test_stale_tmp_key);
    RUN_TEST(test_first_start_crash);
    RUN_TEST(test_deleted_log_not_recreated);
    RUN_TEST(test_first_anchor_fails);
    RUN_TEST(test_failed_write_rolled_back);
    RUN_TEST(test_self_rate_limit);
    RUN_TEST(test_rate_limit_sliding);
    RUN_TEST(test_drops_keep_their_source);
    RUN_TEST(test_rate_slots_reused);
    RUN_TEST(test_sign_cert);
    RUN_TEST(test_reserved_types_refused);
    RUN_TEST(test_sync_policy);
    RUN_TEST(test_library_edges);
    RUN_TEST(test_second_genesis_refused);
    RUN_TEST(test_handle_rechecks_shape);
    RUN_TEST(test_init_checks);
    RUN_TEST(test_anchor_owed);
    RUN_TEST(test_torn_count_survives_crash);
    RUN_TEST(test_drops_logged_at_stop);
    RUN_TEST(test_erase_done_logged_once);
    return UNITY_END();
}
