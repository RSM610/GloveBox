/*
 * test_codec.c - libgbproto round-trip and malformed-input tests.
 * Tab 7: UT-M1-01 (round-trip, byte-identical) and UT-M1-02 (malformed input).
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <string.h>

#include "gbproto.h"
#include "samples.h"
#include "unity.h"

static uint8_t buf[GB_WIRE_MAX + 64];
static uint8_t buf2[GB_WIRE_MAX + 64];
static gb_msg_t msg, back;

void setUp(void)
{
    memset(buf, 0, sizeof buf);
    memset(buf2, 0, sizeof buf2);
    memset(&msg, 0, sizeof msg);
    memset(&back, 0, sizeof back);
}

void tearDown(void) {}

/* Encode a sample, return its length. */
static size_t encode_sample(uint16_t type, uint32_t val_len)
{
    size_t n = 0;
    TEST_ASSERT_EQUAL_INT(0, sample_msg(&msg, type, val_len));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbp_encode(&msg, buf, sizeof buf, &n));
    TEST_ASSERT_EQUAL_size_t(gbp_wire_size(type, val_len), n);
    return n;
}

static void roundtrip(uint16_t type, uint32_t val_len)
{
    size_t n = encode_sample(type, val_len), n2 = 0;
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(GB_OK, gbp_decode(buf, n, &back), gbp_type_name(type));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbp_encode(&back, buf2, sizeof buf2, &n2));
    TEST_ASSERT_EQUAL_size_t(n, n2);
    TEST_ASSERT_EQUAL_MEMORY_MESSAGE(buf, buf2, n, gbp_type_name(type));
    /* the decoded header describes what was on the wire */
    TEST_ASSERT_EQUAL_UINT16(GB_PROTO_VERSION, back.u.h.version);
    TEST_ASSERT_EQUAL_UINT16(type, back.u.h.type);
    TEST_ASSERT_EQUAL_UINT32(n, back.u.h.len);
}

/* UT-M1-01: every message type survives encode -> decode -> encode byte for byte */
static void test_roundtrip_every_type(void)
{
    for (unsigned t = 1; t < GB_MT_COUNT; t++)
        roundtrip((uint16_t)t, 0);
}

/* UT-M1-01: record values of length 0, 1 and the maximum round-trip */
static void test_roundtrip_record_sizes(void)
{
    const uint32_t sizes[] = {0u, 1u, 255u, GB_MAX_REC};
    for (size_t i = 0; i < sizeof sizes / sizeof sizes[0]; i++) {
        roundtrip(GB_MT_REC_REQ, sizes[i]);
        if (sizes[i] > 0u)
            TEST_ASSERT_EQUAL_MEMORY(msg.u.rec_req.val, back.u.rec_req.val, sizes[i]);
        roundtrip(GB_MT_REC_REP, sizes[i]);
    }
}

/* UT-M1-01: gb_event_t keeps every field, including the negative pid */
static void test_roundtrip_event_fields(void)
{
    roundtrip(GB_MT_EVENT, 0);
    TEST_ASSERT_EQUAL_INT32(-1, back.u.event.pid);
    TEST_ASSERT_EQUAL_UINT64(0xFFFFFFFFFFull, back.u.event.time_ns);
    TEST_ASSERT_EQUAL_STRING("untrusted_app_t", back.u.event.sec_type);
    TEST_ASSERT_EQUAL_MEMORY(msg.u.event.sig, back.u.event.sig, 64);
}

/* UT-M1-01: the wire layout is little-endian and packed (header + first field) */
static void test_wire_layout_is_little_endian(void)
{
    size_t n = encode_sample(GB_MT_SEQ_REP, 0);
    const uint8_t expect[] = {0x01, 0x00, (uint8_t)GB_MT_SEQ_REP,
                              0x00, 20,   0,
                              0,    0,    0x00,
                              0x00, 0x00, 0x00,
                              0x08, 0x07, 0x06,
                              0x05, 0x04, 0x03,
                              0x02, 0x01};
    TEST_ASSERT_EQUAL_size_t(sizeof expect, n);
    TEST_ASSERT_EQUAL_MEMORY(expect, buf, sizeof expect);
}

/* UT-M1-01: garbage after a string's NUL in native memory never reaches the wire */
static void test_encode_normalises_string_padding(void)
{
    size_t n1 = encode_sample(GB_MT_LOGIN_REQ, 0), n2 = 0;
    memcpy(buf2, buf, n1);
    msg.u.login_req.pin[10] = 'X'; /* after the NUL of "482913" */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbp_encode(&msg, buf, sizeof buf, &n2));
    TEST_ASSERT_EQUAL_MEMORY(buf2, buf, n1);
}

/* UT-M1-02: wrong version */
static void test_reject_wrong_version(void)
{
    size_t n = encode_sample(GB_MT_TICK, 0);
    buf[0] = 2;
    TEST_ASSERT_EQUAL_UINT32(GB_EVERSION, gbp_decode(buf, n, &back));
}

/* UT-M1-02: header length differs from the bytes received, both ways */
static void test_reject_length_mismatch(void)
{
    size_t n = encode_sample(GB_MT_TICK, 0);
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_decode(buf, n - 1u, &back));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_decode(buf, n + 1u, &back));
    buf[4] = (uint8_t)(n + 1u);
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_decode(buf, n, &back));
}

/* UT-M1-02: shorter than a header, NULL input, unknown type */
static void test_reject_short_and_unknown(void)
{
    size_t n = encode_sample(GB_MT_TICK, 0);
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_decode(buf, 7, &back));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_decode(NULL, n, &back));
    buf[2] = (uint8_t)GB_MT_COUNT;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_decode(buf, n, &back));
    buf[2] = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_decode(buf, n, &back));
}

/* UT-M1-02: right header length but wrong size for the type (oversize and undersize) */
static void test_reject_size_for_type(void)
{
    size_t n = encode_sample(GB_MT_TICK, 0);
    buf[n] = 0;
    buf[4] = (uint8_t)(n + 1u);
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_decode(buf, n + 1u, &back));
    buf[4] = (uint8_t)(n - 1u);
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_decode(buf, n - 1u, &back));
}

/* UT-M1-02: record val_len above the maximum, or not matching the bytes sent */
static void test_reject_bad_record_length(void)
{
    size_t n = encode_sample(GB_MT_REC_REQ, 10);
    const size_t len_at = GBP_HDR_LEN + 4u + GB_MAX_NAME;
    buf[len_at] = 11; /* claims 11, carries 10 */
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_decode(buf, n, &back));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_check_size(buf, n));
    buf[len_at] = 0x01;
    buf[len_at + 1u] = 0x10; /* 4097 */
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_decode(buf, n, &back));
    TEST_ASSERT_EQUAL_size_t(0, gbp_wire_size(GB_MT_REC_REQ, GB_MAX_REC + 1u));
}

/* UT-M1-02: string without a NUL, and junk after the NUL */
static void test_reject_bad_strings(void)
{
    size_t n = encode_sample(GB_MT_LOGIN_REQ, 0);
    const size_t pin_at = GBP_HDR_LEN + 8u;
    memcpy(buf2, buf, n);
    memset(buf + pin_at, 'A', GB_PIN_MAX);
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_decode(buf, n, &back));
    memcpy(buf, buf2, n);
    buf[pin_at + GB_PIN_MAX - 1u] = 'Z'; /* after the NUL */
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_decode(buf, n, &back));
    /* native string with no NUL is refused by the encoder too */
    memset(msg.u.login_req.pin, '7', GB_PIN_MAX);
    size_t m = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_encode(&msg, buf, sizeof buf, &m));
}

/* UT-M1-02: enum and range checks */
static void test_reject_bad_enums(void)
{
    sample_msg(&msg, GB_MT_LOGIN_REQ, 0);
    msg.u.login_req.wrapper = 3;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_check(&msg));
    sample_msg(&msg, GB_MT_LOGIN_REQ, 0);
    msg.u.login_req.driver = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_check(&msg));
    msg.u.login_req.driver = GB_MAX_DRIVERS + 1u;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_check(&msg));

    sample_msg(&msg, GB_MT_REC_REQ, 0);
    msg.u.rec_req.cls = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_check(&msg));
    msg.u.rec_req.cls = GB_CLASS_COUNT + 1u;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_check(&msg));

    sample_msg(&msg, GB_MT_HEARTBEAT, 0);
    msg.u.heartbeat.state = GB_MON_GAP + 1u;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_check(&msg));

    sample_msg(&msg, GB_MT_STATUS_REP, 0);
    msg.u.status_rep.st = GB_STATUS_COUNT;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_check(&msg));

    sample_msg(&msg, GB_MT_EVENT, 0);
    msg.u.event.type = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_check(&msg));
    msg.u.event.type = EV_TYPE_LAST + 1u;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_check(&msg));
    sample_msg(&msg, GB_MT_EVENT, 0);
    msg.u.event.sev = SEV_CRITICAL + 1u;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_check(&msg));
    sample_msg(&msg, GB_MT_EVENT, 0);
    msg.u.event.source = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_check(&msg));
    sample_msg(&msg, GB_MT_EVENT, 0);
    msg.u.event.source = GB_SRC_LAST + 1u;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_check(&msg));
}

/* UT-M1-02: a bad enum that arrives on the wire is rejected by decode */
static void test_reject_bad_enum_on_wire(void)
{
    size_t n = encode_sample(GB_MT_HEARTBEAT, 0);
    buf[GBP_HDR_LEN + 8u] = 9; /* state */
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_decode(buf, n, &back));
    /* and decode leaves nothing behind */
    gb_msg_t zero;
    memset(&zero, 0, sizeof zero);
    TEST_ASSERT_EQUAL_MEMORY(&zero, &back, sizeof zero);
}

/* UT-M1-02: counts, unused slots, key lengths and flags */
static void test_reject_bad_counts_and_padding(void)
{
    sample_msg(&msg, GB_MT_DRIVERS_REP, 0);
    msg.u.drivers_rep.count = GB_MAX_DRIVERS + 1u;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_check(&msg));
    sample_msg(&msg, GB_MT_DRIVERS_REP, 0);
    msg.u.drivers_rep.ids[50] = 9; /* beyond count */
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_check(&msg));

    sample_msg(&msg, GB_MT_LIST_REP, 0);
    msg.u.list_rep.count = GB_LIST_PAGE + 1u;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_check(&msg));
    sample_msg(&msg, GB_MT_LIST_REP, 0);
    msg.u.list_rep.names[5][0] = 'x'; /* beyond count */
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_check(&msg));

    sample_msg(&msg, GB_MT_VKEY_REQ, 0);
    msg.u.vkey_req.key_len = 48;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_check(&msg));
    sample_msg(&msg, GB_MT_VKEY_REQ, 0);
    msg.u.vkey_req.key_len = 32; /* bytes 32..63 still set */
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_check(&msg));
    sample_msg(&msg, GB_MT_VKEY_REQ, 0);
    msg.u.vkey_req.flags = 0x80;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_check(&msg));

    sample_msg(&msg, GB_MT_REC_REP, 3);
    msg.u.rec_rep.st = GB_ELOCKED; /* an error reply with data */
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_check(&msg));
}

/* UT-M1-02: recovery codes outside Crockford base32, or the wrong length */
static void test_reject_bad_recovery_code(void)
{
    sample_msg(&msg, GB_MT_ENROL_REP, 0);
    msg.u.enrol_rep.recovery_code[3] = 'I';
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_check(&msg));
    sample_msg(&msg, GB_MT_ENROL_REP, 0);
    msg.u.enrol_rep.recovery_code[GB_RECOVERY_CHARS - 1u] = '\0';
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_check(&msg));
    sample_msg(&msg, GB_MT_ENROL_REP, 0);
    msg.u.enrol_rep.st = GB_EPERM; /* failed enrolment must not carry a code */
    msg.u.enrol_rep.driver = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_check(&msg));
}

/* UT-M1-02: the encoder refuses invalid messages and small buffers */
static void test_encode_refuses(void)
{
    size_t n = 1;
    sample_msg(&msg, GB_MT_LOGIN_REQ, 0);
    TEST_ASSERT_EQUAL_UINT32(GB_EFULL, gbp_encode(&msg, buf, 20, &n));
    TEST_ASSERT_EQUAL_size_t(0, n);
    msg.u.login_req.wrapper = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_encode(&msg, buf, sizeof buf, &n));
    msg.u.h.type = GB_MT_COUNT;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_encode(&msg, buf, sizeof buf, &n));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_encode(NULL, buf, sizeof buf, &n));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_init(&msg, GB_MT_NONE));
    TEST_ASSERT_EQUAL_STRING("UNKNOWN", gbp_type_name(999));
}

/* UT-M1-01: the largest message fits GB_WIRE_MAX, which the devctl buffer uses */
static void test_wire_max_is_the_largest(void)
{
    size_t largest = 0;
    for (unsigned t = 1; t < GB_MT_COUNT; t++) {
        size_t s = gbp_wire_size((uint16_t)t, GB_MAX_REC);
        if (s > largest)
            largest = s;
    }
    TEST_ASSERT_EQUAL_size_t(GB_WIRE_MAX, largest);
    TEST_ASSERT_TRUE(GB_WIRE_MAX < 16u * 1024u); /* devctl data limit, tab 3 */
}

/* Write a header for `type` with total length n at the start of buf. */
static void put_header(uint16_t type, size_t n)
{
    buf[0] = 1;
    buf[1] = 0;
    buf[2] = (uint8_t)(type & 0xFFu);
    buf[3] = (uint8_t)(type >> 8);
    buf[4] = (uint8_t)(n & 0xFFu);
    buf[5] = (uint8_t)((n >> 8) & 0xFFu);
    buf[6] = (uint8_t)((n >> 16) & 0xFFu);
    buf[7] = (uint8_t)(n >> 24);
}

/* UT-M1-02: val_len above GB_MAX_REC is refused even when every length agrees */
static void test_reject_val_len_over_max_consistent(void)
{
    const size_t fixed = gbp_wire_size(GB_MT_REC_REQ, 0);
    const size_t n = fixed + GB_MAX_REC + 1u; /* 4097 bytes of value */
    TEST_ASSERT_TRUE(n <= sizeof buf);
    memset(buf, 0, sizeof buf);
    put_header(GB_MT_REC_REQ, n);
    buf[GBP_HDR_LEN] = GB_CLASS_NAV;
    buf[GBP_HDR_LEN + 4u] = 'k';
    const size_t len_at = GBP_HDR_LEN + 4u + GB_MAX_NAME;
    buf[len_at] = 0x01;
    buf[len_at + 1u] = 0x10; /* 4097 */
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_check_size(buf, n));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_decode(buf, n, &back));
    /* exactly the maximum is accepted */
    const size_t ok = fixed + GB_MAX_REC;
    put_header(GB_MT_REC_REQ, ok);
    buf[len_at] = 0x00;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbp_check_size(buf, ok));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbp_decode(buf, ok, &back));
    TEST_ASSERT_EQUAL_UINT32(GB_MAX_REC, back.u.rec_req.val_len);
}

/* UT-M1-02: gbp_check_size refuses short, unknown and truncated input */
static void test_check_size_failures(void)
{
    size_t n = encode_sample(GB_MT_REC_REP, 4);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbp_check_size(buf, n));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_check_size(buf, 3));
    put_header(GB_MT_REC_REP, GBP_HDR_LEN + 2u); /* shorter than the fixed part */
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_check_size(buf, GBP_HDR_LEN + 2u));
    put_header(GB_MT_COUNT, n);
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_check_size(buf, n));
    n = encode_sample(GB_MT_TICK, 0);
    put_header(GB_MT_TICK, n - 1u);
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_check_size(buf, n - 1u));
}

/* UT-M1-01: every message descriptor is well formed */
static void test_descriptors_well_formed(void)
{
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbp_selfcheck());
}

/* UT-M1-02: event gap fields only on EV_DROP_GAP, and never backwards */
static void test_reject_bad_event_gap(void)
{
    sample_msg(&msg, GB_MT_EVENT, 0);
    msg.u.event.type = EV_FLOOD; /* gap set on a non-gap event */
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_check(&msg));
    sample_msg(&msg, GB_MT_EVENT, 0);
    msg.u.event.gap_from_ns = 30; /* after gap_to_ns */
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_check(&msg));
    sample_msg(&msg, GB_MT_EVENT, 0);
    msg.u.event.detail[GB_DETAIL_LEN - 1u] = 'x';
    memset(msg.u.event.detail, 'x', GB_DETAIL_LEN);
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_check(&msg));
}

/* UT-M1-02: login replies: OK names a driver; lockout time only with GB_ELOCKOUT */
static void test_reject_bad_login_rep(void)
{
    sample_msg(&msg, GB_MT_LOGIN_REP, 0);
    msg.u.login_rep.st = GB_OK;
    msg.u.login_rep.lockout_s = 0;
    msg.u.login_rep.driver = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_check(&msg));
    msg.u.login_rep.driver = 3;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbp_check(&msg));
    msg.u.login_rep.st = GB_ECRYPTO;
    msg.u.login_rep.lockout_s = 5;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_check(&msg));
    msg.u.login_rep.st = GB_STATUS_COUNT;
    msg.u.login_rep.lockout_s = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_check(&msg));
}

/* UT-M1-02: owner requests: target in range, owner PIN present */
static void test_reject_bad_owner_req(void)
{
    sample_msg(&msg, GB_MT_OWNER_REQ, 0);
    msg.u.owner_req.target = GB_MAX_DRIVERS + 1u;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_check(&msg));
    sample_msg(&msg, GB_MT_OWNER_REQ, 0);
    msg.u.owner_req.owner_pin[0] = '\0';
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_check(&msg));
    sample_msg(&msg, GB_MT_ENROL_REQ, 0);
    msg.u.enrol_req.pin[0] = '\0';
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_check(&msg));
}

static void set_pin(uint16_t type, const char *pin)
{
    sample_msg(&msg, type, 0);
    char *p = type == GB_MT_ENROL_REQ   ? msg.u.enrol_req.pin
              : type == GB_MT_LOGIN_REQ ? msg.u.login_req.pin
                                        : msg.u.owner_req.owner_pin;
    memset(p, 0, GB_PIN_MAX);
    (void)snprintf(p, GB_PIN_MAX, "%s", pin);
}

/* UT-M1-02: every PIN (enrol, login, owner) is 6 to 15 decimal digits (SR-14) */
static void test_pin_rule(void)
{
    const uint16_t types[] = {GB_MT_ENROL_REQ, GB_MT_LOGIN_REQ, GB_MT_OWNER_REQ};
    const char *good[] = {"000000", "482913", "123456789012345"};
    const char *bad[] = {"", "12345", "12345a", "1234 6", "-12345", "12345\x80", "abcdef"};
    for (size_t t = 0; t < 3; t++) {
        for (size_t i = 0; i < sizeof good / sizeof good[0]; i++) {
            set_pin(types[t], good[i]);
            TEST_ASSERT_EQUAL_UINT32(GB_OK, gbp_check(&msg));
        }
        for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
            set_pin(types[t], bad[i]);
            TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_check(&msg));
            size_t n = 0;
            TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_encode(&msg, buf, sizeof buf, &n));
        }
    }
}

/* UT-M1-02: driver lists are strictly ascending, owner listed, none means no owner */
static void test_reject_bad_driver_list(void)
{
    sample_msg(&msg, GB_MT_DRIVERS_REP, 0); /* 1, 2, 100; owner 1 */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbp_check(&msg));
    msg.u.drivers_rep.ids[1] = 1; /* duplicate */
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_check(&msg));
    sample_msg(&msg, GB_MT_DRIVERS_REP, 0);
    msg.u.drivers_rep.ids[0] = 50; /* 50, 2, 100: unsorted */
    msg.u.drivers_rep.owner = 50;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_check(&msg));
    sample_msg(&msg, GB_MT_DRIVERS_REP, 0);
    msg.u.drivers_rep.owner = 7; /* not in the list */
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_check(&msg));
    sample_msg(&msg, GB_MT_DRIVERS_REP, 0);
    msg.u.drivers_rep.owner = 0; /* drivers but no owner */
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_check(&msg));
    gbp_init(&msg, GB_MT_DRIVERS_REP); /* empty list, no owner */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbp_check(&msg));
    msg.u.drivers_rep.owner = 1;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_check(&msg));
    sample_msg(&msg, GB_MT_DRIVERS_REP, 0);
    msg.u.drivers_rep.ids[1] = GB_MAX_DRIVERS + 1u;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_check(&msg));
}

/* UT-M1-02: remaining flags and counts */
static void test_reject_other_ranges(void)
{
    sample_msg(&msg, GB_MT_ENROL_REP, 0);
    msg.u.enrol_rep.is_owner = 2;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_check(&msg));
    sample_msg(&msg, GB_MT_SENTRY_STATUS, 0);
    msg.u.sentry_status.lockdown = 2;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_check(&msg));
    sample_msg(&msg, GB_MT_SENTRY_STATUS, 0);
    msg.u.sentry_status.state = GB_MON_GAP + 1u;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_check(&msg));
    sample_msg(&msg, GB_MT_ERASE_REP, 0);
    msg.u.erase_rep.count = GB_MAX_DRIVERS + 1u;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_check(&msg));
    sample_msg(&msg, GB_MT_ERASE_CERT, 0);
    msg.u.erase_cert.body.driver = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_check(&msg));
    sample_msg(&msg, GB_MT_LIST_REQ, 0);
    msg.u.list_req.cls = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_check(&msg));
    sample_msg(&msg, GB_MT_DRIVER_REQ, 0);
    msg.u.driver_req.driver = 0;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_check(&msg));
    sample_msg(&msg, GB_MT_SEQ_REP, 0);
    msg.u.seq_rep.st = GB_STATUS_COUNT;
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_check(&msg));
    sample_msg(&msg, GB_MT_REC_REQ, 0);
    msg.u.rec_req.key[0] = '\0';
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_check(&msg));
    sample_msg(&msg, GB_MT_LIST_REP, 0);
    msg.u.list_rep.names[1][0] = '\0'; /* empty name inside count */
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbp_check(&msg));
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_roundtrip_every_type);
    RUN_TEST(test_roundtrip_record_sizes);
    RUN_TEST(test_roundtrip_event_fields);
    RUN_TEST(test_wire_layout_is_little_endian);
    RUN_TEST(test_encode_normalises_string_padding);
    RUN_TEST(test_reject_wrong_version);
    RUN_TEST(test_reject_length_mismatch);
    RUN_TEST(test_reject_short_and_unknown);
    RUN_TEST(test_reject_size_for_type);
    RUN_TEST(test_reject_bad_record_length);
    RUN_TEST(test_reject_bad_strings);
    RUN_TEST(test_reject_bad_enums);
    RUN_TEST(test_reject_bad_enum_on_wire);
    RUN_TEST(test_reject_bad_counts_and_padding);
    RUN_TEST(test_reject_bad_recovery_code);
    RUN_TEST(test_encode_refuses);
    RUN_TEST(test_wire_max_is_the_largest);
    RUN_TEST(test_reject_val_len_over_max_consistent);
    RUN_TEST(test_check_size_failures);
    RUN_TEST(test_descriptors_well_formed);
    RUN_TEST(test_reject_bad_event_gap);
    RUN_TEST(test_reject_bad_login_rep);
    RUN_TEST(test_reject_bad_owner_req);
    RUN_TEST(test_pin_rule);
    RUN_TEST(test_reject_bad_driver_list);
    RUN_TEST(test_reject_other_ranges);
    return UNITY_END();
}
