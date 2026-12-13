/*
 * test_acl.c - libgbrm command table and validation steps.
 * Tab 7: UT-M3-01 (path, devctl, client type -> allowed/denied).
 *
 * The expected table below is typed again by hand from tab 3 v1, on
 * purpose, so a slip in gbrm_acl.c cannot also hide in the test.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <stdio.h>
#include <string.h>

#include "../gbproto/samples.h"
#include "gbrm.h"
#include "unity.h"

struct expect {
    uint8_t sub;
    enum gb_path path;
    uint32_t roles;
};

#define B(x) GB_ROLE_BIT(GB_ROLE_##x)

static const struct expect tab3[] = {
    {0xA0, GB_PATH_KEYD, B(UI)},
    {0xA1, GB_PATH_KEYD, B(UI)},
    {0xA2, GB_PATH_KEYD, B(UI)},
    {0xA3, GB_PATH_KEYD, B(UI)},
    {0xA4, GB_PATH_KEYD, B(UI)},
    {0xA5, GB_PATH_KEYD, B(UI)},
    {0xA6, GB_PATH_KEYD, B(UI)},
    {0xA7, GB_PATH_KEYD, B(UI)},
    {0xB0, GB_PATH_VAULT_ADMIN, B(KEYD)},
    {0xB1, GB_PATH_VAULT_ADMIN, B(KEYD)},
    {0xB2, GB_PATH_VAULT_ADMIN, B(KEYD)},
    {0xB3, GB_PATH_VAULT_ADMIN, B(KEYD)},
    {0xB4, GB_PATH_VAULT_ADMIN, B(KEYD)},
    {0xB5, GB_PATH_VAULT_ADMIN, B(SENTRYD)},
    {0xB6, GB_PATH_VAULT_ADMIN, B(SENTRYD)},
    {0xB8, GB_PATH_VAULT_DATA, B(APP)},
    {0xB9, GB_PATH_VAULT_DATA, B(APP)},
    {0xBA, GB_PATH_VAULT_DATA, B(APP)},
    {0xBB, GB_PATH_VAULT_DATA, B(APP)},
    {0xC0, GB_PATH_AUDIT, B(SENTRYD)},
    {0xC1, GB_PATH_AUDIT, B(KEYD) | B(VAULTD)},
    {0xC2, GB_PATH_AUDIT, B(VAULTD)},
    {0xC3, GB_PATH_AUDIT, B(TEST) | B(UI)},
    {0xC8, GB_PATH_SENTRY_STATUS, B(UI) | B(TEST)},
    {0xC9, GB_PATH_SENTRY_REPORT, B(KEYD) | B(VAULTD)},
    {0xCA, GB_PATH_SENTRY_CANARY, B(CANARYD)},
};

static uint8_t wire[GB_WIRE_MAX];
static gb_msg_t msg, out;

void setUp(void)
{
    memset(&msg, 0, sizeof msg);
    memset(&out, 0, sizeof out);
}

void tearDown(void) {}

static uint32_t expected_roles(uint8_t sub, enum gb_path path)
{
    for (size_t i = 0; i < sizeof tab3 / sizeof tab3[0]; i++)
        if (tab3[i].sub == sub && tab3[i].path == path)
            return tab3[i].roles;
    return 0;
}

/* UT-M3-01: every (path, subtype 0..255, role) triple matches tab 3, nothing more */
static void test_full_matrix_matches_tab3(void)
{
    unsigned allowed = 0;
    for (int p = GB_PATH_NONE; p <= GB_PATH_COUNT; p++)
        for (unsigned sub = 0; sub <= 0xFFu; sub++)
            for (int r = GB_ROLE_NONE; r <= GB_ROLE_COUNT; r++) {
                const bool want =
                    (expected_roles((uint8_t)sub, (enum gb_path)p) & GB_ROLE_BIT(r)) != 0u &&
                    r != GB_ROLE_NONE && r != GB_ROLE_COUNT;
                const bool got = gbrm_allowed((enum gb_path)p, (uint8_t)sub, (enum gb_role)r);
                if (want != got) {
                    char what[64];
                    (void)snprintf(what, sizeof what, "path %d sub 0x%02X role %d", p, sub, r);
                    TEST_FAIL_MESSAGE(what);
                }
                allowed += got ? 1u : 0u;
            }
    TEST_ASSERT_EQUAL_UINT(30u, allowed); /* 26 rows, four of them with two roles */
}

/* UT-M3-01: every command in the table has a request type the codec knows */
static void test_every_command_has_known_types(void)
{
    for (size_t i = 0; i < sizeof tab3 / sizeof tab3[0]; i++) {
        const struct gbrm_cmd *c = gbrm_lookup(tab3[i].sub);
        TEST_ASSERT_NOT_NULL(c);
        TEST_ASSERT_TRUE(gbp_wire_size(c->req_type, 0) > 0u);
        TEST_ASSERT_TRUE(gbp_wire_size(c->rep_type, 0) > 0u);
    }
    TEST_ASSERT_NULL(gbrm_lookup(0xB7)); /* gap in the table */
    TEST_ASSERT_NULL(gbrm_lookup(0x00));
}

static size_t make(uint16_t type)
{
    size_t n = 0;
    TEST_ASSERT_EQUAL_INT(0, sample_msg(&msg, type, 0));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbp_encode(&msg, wire, sizeof wire, &n));
    return n;
}

static size_t make_event(uint32_t type, uint32_t source)
{
    size_t n = 0;
    sample_msg(&msg, GB_MT_EVENT, 0);
    msg.u.event.type = type;
    msg.u.event.source = source;
    msg.u.event.gap_from_ns = 0;
    msg.u.event.gap_to_ns = 0;
    msg.u.event.seq = 0;
    memset(msg.u.event.prev_hash, 0, sizeof msg.u.event.prev_hash);
    memset(msg.u.event.sig, 0, sizeof msg.u.event.sig);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbp_encode(&msg, wire, sizeof wire, &n));
    return n;
}

/* UT-M3-01: an allowed caller with a valid message passes all five steps */
static void test_accepts_valid_request(void)
{
    enum gbrm_step step = GBRM_STEP_FIELDS;
    size_t n = make(GB_MT_LOGIN_REQ);
    TEST_ASSERT_EQUAL_UINT32(
        GB_OK, gbrm_validate(GB_PATH_KEYD, 0, GB_SUB_KEYD_LOGIN, GB_ROLE_UI, wire, n, &out, &step));
    TEST_ASSERT_EQUAL_INT(GBRM_OK, step);
    TEST_ASSERT_EQUAL_UINT32(7, out.u.login_req.driver);
}

/* UT-M3-01: steps 1 and 2 fail first and are only counted */
static void test_length_and_version_fail_first(void)
{
    enum gbrm_step step;
    size_t n = make(GB_MT_LOGIN_REQ);
    /* wrong caller AND short message: the length check wins */
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbrm_validate(GB_PATH_KEYD, 0, GB_SUB_KEYD_LOGIN,
                                                      GB_ROLE_APP, wire, 4, &out, &step));
    TEST_ASSERT_EQUAL_INT(GBRM_STEP_LENGTH, step);
    TEST_ASSERT_FALSE(gbrm_should_report(step));
    wire[0] = 9;
    TEST_ASSERT_EQUAL_UINT32(GB_EVERSION, gbrm_validate(GB_PATH_KEYD, 0, GB_SUB_KEYD_LOGIN,
                                                        GB_ROLE_UI, wire, n, &out, &step));
    TEST_ASSERT_EQUAL_INT(GBRM_STEP_VERSION, step);
    TEST_ASSERT_FALSE(gbrm_should_report(step));
}

/* UT-M3-01: a command sent to the wrong path is step 3, and is reported */
static void test_wrong_path_is_step3(void)
{
    enum gbrm_step step;
    size_t n = make(GB_MT_VKEY_REQ);
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL,
                             gbrm_validate(GB_PATH_VAULT_DATA, GB_CLASS_NAV, GB_SUB_VAULT_UNLOCK,
                                           GB_ROLE_KEYD, wire, n, &out, &step));
    TEST_ASSERT_EQUAL_INT(GBRM_STEP_COMMAND, step);
    TEST_ASSERT_TRUE(gbrm_should_report(step));
    /* an unknown subtype */
    TEST_ASSERT_EQUAL_UINT32(
        GB_EINVAL, gbrm_validate(GB_PATH_VAULT_ADMIN, 0, 0xB7, GB_ROLE_KEYD, wire, n, &out, &step));
    TEST_ASSERT_EQUAL_INT(GBRM_STEP_COMMAND, step);
}

/* UT-M3-01: an app trying vault admin is step 4 with EPERM (rule R05) */
static void test_app_on_admin_is_step4(void)
{
    enum gbrm_step step;
    size_t n = make(GB_MT_VKEY_REQ);
    TEST_ASSERT_EQUAL_UINT32(GB_EPERM, gbrm_validate(GB_PATH_VAULT_ADMIN, 0, GB_SUB_VAULT_UNLOCK,
                                                     GB_ROLE_APP, wire, n, &out, &step));
    TEST_ASSERT_EQUAL_INT(GBRM_STEP_CALLER, step);
    TEST_ASSERT_TRUE(gbrm_should_report(step));
    /* sentryd may lock down but never unlock */
    TEST_ASSERT_EQUAL_UINT32(GB_EPERM, gbrm_validate(GB_PATH_VAULT_ADMIN, 0, GB_SUB_VAULT_UNLOCK,
                                                     GB_ROLE_SENTRYD, wire, n, &out, &step));
    TEST_ASSERT_EQUAL_UINT32(GB_EPERM, gbrm_validate(GB_PATH_VAULT_ADMIN, 0, GB_SUB_VAULT_UNLOCK,
                                                     GB_ROLE_NONE, wire, n, &out, &step));
}

/* UT-M3-01: a well-formed message of the wrong type for the command is a field failure */
static void test_wrong_message_type(void)
{
    enum gbrm_step step;
    size_t n = make(GB_MT_DRIVER_REQ);
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbrm_validate(GB_PATH_VAULT_ADMIN, 0, GB_SUB_VAULT_UNLOCK,
                                                      GB_ROLE_KEYD, wire, n, &out, &step));
    TEST_ASSERT_EQUAL_INT(GBRM_STEP_FIELDS, step);
}

/* UT-M3-01: record class must match the class in the path */
static void test_class_must_match_path(void)
{
    enum gbrm_step step;
    size_t n = make(GB_MT_REC_REQ); /* cls = NAV */
    TEST_ASSERT_EQUAL_UINT32(GB_OK,
                             gbrm_validate(GB_PATH_VAULT_DATA, GB_CLASS_NAV, GB_SUB_VAULT_GET,
                                           GB_ROLE_APP, wire, n, &out, &step));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL,
                             gbrm_validate(GB_PATH_VAULT_DATA, GB_CLASS_CONTACTS, GB_SUB_VAULT_GET,
                                           GB_ROLE_APP, wire, n, &out, &step));
    TEST_ASSERT_EQUAL_INT(GBRM_STEP_FIELDS, step);
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbrm_validate(GB_PATH_VAULT_DATA, 0, GB_SUB_VAULT_GET,
                                                      GB_ROLE_APP, wire, n, &out, &step));
    TEST_ASSERT_EQUAL_INT(GBRM_STEP_COMMAND, step);
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbrm_validate(GB_PATH_KEYD, GB_CLASS_NAV, GB_SUB_KEYD_LOGIN,
                                                      GB_ROLE_UI, wire, n, &out, &step));
    TEST_ASSERT_EQUAL_INT(GBRM_STEP_COMMAND, step);
}

/* UT-M3-01: GET carries no value; PUT may */
static void test_get_carries_no_value(void)
{
    enum gbrm_step step;
    size_t n = 0;
    sample_msg(&msg, GB_MT_REC_REQ, 5);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbp_encode(&msg, wire, sizeof wire, &n));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL,
                             gbrm_validate(GB_PATH_VAULT_DATA, GB_CLASS_NAV, GB_SUB_VAULT_GET,
                                           GB_ROLE_APP, wire, n, &out, &step));
    TEST_ASSERT_EQUAL_UINT32(GB_OK,
                             gbrm_validate(GB_PATH_VAULT_DATA, GB_CLASS_NAV, GB_SUB_VAULT_PUT,
                                           GB_ROLE_APP, wire, n, &out, &step));
}

/* UT-M3-01: step 4 starts from the caller's type: only the fixed types have a role */
static void test_role_from_type(void)
{
    TEST_ASSERT_EQUAL_INT(GB_ROLE_UI, gbrm_role_from_type("ui_t"));
    TEST_ASSERT_EQUAL_INT(GB_ROLE_KEYD, gbrm_role_from_type("keyd_t"));
    TEST_ASSERT_EQUAL_INT(GB_ROLE_VAULTD, gbrm_role_from_type("vaultd_t"));
    TEST_ASSERT_EQUAL_INT(GB_ROLE_SENTRYD, gbrm_role_from_type("sentryd_t"));
    TEST_ASSERT_EQUAL_INT(GB_ROLE_CANARYD, gbrm_role_from_type("canaryd_t"));
    TEST_ASSERT_EQUAL_INT(GB_ROLE_TEST, gbrm_role_from_type("test_t"));
    /* apps, unknown types, near misses and nothing at all have no role */
    TEST_ASSERT_EQUAL_INT(GB_ROLE_NONE, gbrm_role_from_type("untrusted_app_t"));
    TEST_ASSERT_EQUAL_INT(GB_ROLE_NONE, gbrm_role_from_type("navapp_t"));
    TEST_ASSERT_EQUAL_INT(GB_ROLE_NONE, gbrm_role_from_type("keyd_t "));
    TEST_ASSERT_EQUAL_INT(GB_ROLE_NONE, gbrm_role_from_type("keyd"));
    TEST_ASSERT_EQUAL_INT(GB_ROLE_NONE, gbrm_role_from_type("KEYD_T"));
    TEST_ASSERT_EQUAL_INT(GB_ROLE_NONE, gbrm_role_from_type(""));
    TEST_ASSERT_EQUAL_INT(GB_ROLE_NONE, gbrm_role_from_type(NULL));
}

/* UT-M3-01: handover names no driver; removal must name one */
static void test_handover_and_removal_targets(void)
{
    enum gbrm_step step;
    size_t n = make(GB_MT_OWNER_REQ); /* target 0 */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbrm_validate(GB_PATH_KEYD, 0, GB_SUB_KEYD_HANDOVER, GB_ROLE_UI,
                                                  wire, n, &out, &step));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbrm_validate(GB_PATH_KEYD, 0, GB_SUB_KEYD_REMOVE_DRIVER,
                                                      GB_ROLE_UI, wire, n, &out, &step));
    msg.u.owner_req.target = 2;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbp_encode(&msg, wire, sizeof wire, &n));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbrm_validate(GB_PATH_KEYD, 0, GB_SUB_KEYD_REMOVE_DRIVER,
                                                  GB_ROLE_UI, wire, n, &out, &step));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbrm_validate(GB_PATH_KEYD, 0, GB_SUB_KEYD_HANDOVER,
                                                      GB_ROLE_UI, wire, n, &out, &step));
}

/* AUDIT_SELF takes keyd's and vaultd's own event types, from the caller's
 * own source */
/* UT-M3-01 */
static void test_audit_self_rules(void)
{
    enum gbrm_step step;
    size_t n = make_event(EV_SELF_LOCK, GB_SRC_VAULTD);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbrm_validate(GB_PATH_AUDIT, 0, GB_SUB_AUDIT_SELF,
                                                  GB_ROLE_VAULTD, wire, n, &out, &step));
    /* keyd may not speak as vaultd */
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbrm_validate(GB_PATH_AUDIT, 0, GB_SUB_AUDIT_SELF,
                                                      GB_ROLE_KEYD, wire, n, &out, &step));
    /* audit #6: with sentryd down, enrolment, removal, handover and phone
     * replacement are still logged */
    static const uint32_t keyd_types[] = {
        EV_ENROL,    EV_DRIVER_REMOVED, EV_HANDOVER,     EV_WRAPPER_REPLACED,
        EV_LOGIN_OK, EV_LOGIN_FAIL,     EV_IGNITION_OFF, EV_DRIVER_SWITCH};
    for (size_t i = 0; i < sizeof keyd_types / sizeof keyd_types[0]; i++) {
        n = make_event(keyd_types[i], GB_SRC_KEYD);
        TEST_ASSERT_EQUAL_UINT32(GB_OK, gbrm_validate(GB_PATH_AUDIT, 0, GB_SUB_AUDIT_SELF,
                                                      GB_ROLE_KEYD, wire, n, &out, &step));
    }
    /* ERASE_DONE is auditd's own gbmaint record, never a client's: AUDIT_SELF
     * must refuse it so a compromised keyd or vaultd cannot forge "erase
     * done" (gbconsole also checks the source). */
    n = make_event(EV_ERASE_DONE, GB_SRC_KEYD);
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbrm_validate(GB_PATH_AUDIT, 0, GB_SUB_AUDIT_SELF,
                                                      GB_ROLE_KEYD, wire, n, &out, &step));
    n = make_event(EV_ERASE_DONE, GB_SRC_VAULTD);
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbrm_validate(GB_PATH_AUDIT, 0, GB_SUB_AUDIT_SELF,
                                                      GB_ROLE_VAULTD, wire, n, &out, &step));
    n = make_event(EV_LOCKDOWN, GB_SRC_VAULTD);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbrm_validate(GB_PATH_AUDIT, 0, GB_SUB_AUDIT_SELF,
                                                  GB_ROLE_VAULTD, wire, n, &out, &step));
    /* but never a monitor's record */
    n = make_event(EV_CANARY_MISS, GB_SRC_VAULTD);
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbrm_validate(GB_PATH_AUDIT, 0, GB_SUB_AUDIT_SELF,
                                                      GB_ROLE_VAULTD, wire, n, &out, &step));
    TEST_ASSERT_EQUAL_INT(GBRM_STEP_FIELDS, step);
}

/* UT-M3-01: clients may not pre-fill seq, prev_hash or sig */
static void test_sealed_fields_must_be_empty(void)
{
    enum gbrm_step step;
    size_t n = make_event(EV_LOGIN_FAIL, GB_SRC_KEYD);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbrm_validate(GB_PATH_SENTRY_REPORT, 0, GB_SUB_SENTRY_REPORT,
                                                  GB_ROLE_KEYD, wire, n, &out, &step));
    msg.u.event.seq = 1;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbp_encode(&msg, wire, sizeof wire, &n));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL,
                             gbrm_validate(GB_PATH_SENTRY_REPORT, 0, GB_SUB_SENTRY_REPORT,
                                           GB_ROLE_KEYD, wire, n, &out, &step));
    n = make(GB_MT_ERASE_CERT); /* sample has seq and sig set */
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbrm_validate(GB_PATH_AUDIT, 0, GB_SUB_AUDIT_SIGN_CERT,
                                                      GB_ROLE_VAULTD, wire, n, &out, &step));
    msg.u.erase_cert.seq = 0;
    memset(msg.u.erase_cert.sig, 0, sizeof msg.u.erase_cert.sig);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbp_encode(&msg, wire, sizeof wire, &n));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbrm_validate(GB_PATH_AUDIT, 0, GB_SUB_AUDIT_SIGN_CERT,
                                                  GB_ROLE_VAULTD, wire, n, &out, &step));
}

/* A compromised client cannot pre-fill the chain link (prev_hash)
 * or the signature (sig): those are auditd's to set, so a forged one is
 * refused at the field step, whether sent as a self-report or forwarded by
 * sentryd. (test_sealed_fields_must_be_empty covers seq.) */
/* UT-M3-02 */
static void test_forged_seal_fields_rejected(void)
{
    enum gbrm_step step;
    size_t n;

    n = make_event(EV_LOGIN_FAIL, GB_SRC_KEYD);
    msg.u.event.prev_hash[0] = 0xAB;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbp_encode(&msg, wire, sizeof wire, &n));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbrm_validate(GB_PATH_AUDIT, 0, GB_SUB_AUDIT_SELF,
                                                      GB_ROLE_KEYD, wire, n, &out, &step));
    TEST_ASSERT_EQUAL_INT(GBRM_STEP_FIELDS, step);

    n = make_event(EV_LOGIN_FAIL, GB_SRC_KEYD);
    msg.u.event.sig[0] = 0xCD;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbp_encode(&msg, wire, sizeof wire, &n));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbrm_validate(GB_PATH_AUDIT, 0, GB_SUB_AUDIT_SELF,
                                                      GB_ROLE_KEYD, wire, n, &out, &step));
    TEST_ASSERT_EQUAL_INT(GBRM_STEP_FIELDS, step);

    n = make_event(EV_CANARY_MISS, GB_SRC_SENTRYD);
    msg.u.event.prev_hash[31] = 0x01;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbp_encode(&msg, wire, sizeof wire, &n));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbrm_validate(GB_PATH_AUDIT, 0, GB_SUB_AUDIT_APPEND,
                                                      GB_ROLE_SENTRYD, wire, n, &out, &step));
    TEST_ASSERT_EQUAL_INT(GBRM_STEP_FIELDS, step);

    n = make_event(EV_CANARY_MISS, GB_SRC_SENTRYD);
    msg.u.event.sig[63] = 0xFF;
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbp_encode(&msg, wire, sizeof wire, &n));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbrm_validate(GB_PATH_AUDIT, 0, GB_SUB_AUDIT_APPEND,
                                                      GB_ROLE_SENTRYD, wire, n, &out, &step));
    TEST_ASSERT_EQUAL_INT(GBRM_STEP_FIELDS, step);
}

/* The record source must match the caller's role (source_of): a
 * compromised keyd or vaultd cannot stamp another service's source onto a
 * record it self-reports or reports to sentryd. (Forwarding by sentryd on
 * AUDIT_APPEND is covered in test_audit_append_rules.) */
/* UT-M3-02 */
static void test_forged_source_rejected(void)
{
    enum gbrm_step step;
    size_t n;

    /* keyd self-report wearing the monitor's source */
    n = make_event(EV_LOGIN_FAIL, GB_SRC_SENTRYD);
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbrm_validate(GB_PATH_AUDIT, 0, GB_SUB_AUDIT_SELF,
                                                      GB_ROLE_KEYD, wire, n, &out, &step));
    TEST_ASSERT_EQUAL_INT(GBRM_STEP_FIELDS, step);

    /* vaultd self-report wearing keyd's source */
    n = make_event(EV_LOGIN_FAIL, GB_SRC_KEYD);
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbrm_validate(GB_PATH_AUDIT, 0, GB_SUB_AUDIT_SELF,
                                                      GB_ROLE_VAULTD, wire, n, &out, &step));

    /* keyd report to sentryd wearing vaultd's source */
    n = make_event(EV_VAULT_ACCESS_DENIED, GB_SRC_VAULTD);
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL,
                             gbrm_validate(GB_PATH_SENTRY_REPORT, 0, GB_SUB_SENTRY_REPORT,
                                           GB_ROLE_KEYD, wire, n, &out, &step));
    TEST_ASSERT_EQUAL_INT(GBRM_STEP_FIELDS, step);
}

/* UT-M3-01: REAUTH is only meaningful on UNLOCK */
static void test_create_takes_no_flags(void)
{
    enum gbrm_step step;
    size_t n = make(GB_MT_VKEY_REQ); /* flags = REAUTH */
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbrm_validate(GB_PATH_VAULT_ADMIN, 0, GB_SUB_VAULT_CREATE,
                                                      GB_ROLE_KEYD, wire, n, &out, &step));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbrm_validate(GB_PATH_VAULT_ADMIN, 0, GB_SUB_VAULT_UNLOCK,
                                                  GB_ROLE_KEYD, wire, n, &out, &step));
}

/* UT-M3-01: a header-only message is a length failure whoever sends it, so it is not reported */
static void test_short_message_is_counted_not_reported(void)
{
    enum gbrm_step step;
    size_t n = make(GB_MT_LOGIN_REQ);
    (void)n;
    wire[4] = 8; /* header says 8 bytes, and 8 bytes are sent */
    wire[5] = wire[6] = wire[7] = 0;
    const enum gb_role roles[] = {GB_ROLE_UI, GB_ROLE_APP, GB_ROLE_NONE};
    for (size_t i = 0; i < sizeof roles / sizeof roles[0]; i++) {
        TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbrm_validate(GB_PATH_KEYD, 0, GB_SUB_KEYD_LOGIN,
                                                          roles[i], wire, 8, &out, &step));
        TEST_ASSERT_EQUAL_INT(GBRM_STEP_LENGTH, step);
        TEST_ASSERT_FALSE(gbrm_should_report(step));
    }
    /* also with a subtype that does not exist */
    TEST_ASSERT_EQUAL_UINT32(
        GB_EINVAL, gbrm_validate(GB_PATH_KEYD, 0, 0x01, GB_ROLE_APP, wire, 8, &out, &step));
    TEST_ASSERT_EQUAL_INT(GBRM_STEP_LENGTH, step);
}

/* UT-M3-01: out-of-range paths are never allowed (no truncation to 8 bits) */
static void test_path_out_of_range(void)
{
    enum gbrm_step step;
    /* Deliberately out-of-range enum values: the code under test must refuse them. */
    // NOLINTNEXTLINE(clang-analyzer-optin.core.EnumCastOutOfRange)
    const enum gb_path bad_path = (enum gb_path)(GB_PATH_KEYD + 256);
    // NOLINTNEXTLINE(clang-analyzer-optin.core.EnumCastOutOfRange)
    const enum gb_role bad_role = (enum gb_role)99;
    TEST_ASSERT_TRUE(gbrm_allowed(GB_PATH_KEYD, GB_SUB_KEYD_LOGIN, GB_ROLE_UI));
    TEST_ASSERT_FALSE(gbrm_allowed(bad_path, GB_SUB_KEYD_LOGIN, GB_ROLE_UI));
    TEST_ASSERT_FALSE(gbrm_allowed(GB_PATH_COUNT, GB_SUB_KEYD_LOGIN, GB_ROLE_UI));
    size_t n = make(GB_MT_LOGIN_REQ);
    TEST_ASSERT_EQUAL_UINT32(
        GB_EINVAL, gbrm_validate(bad_path, 0, GB_SUB_KEYD_LOGIN, GB_ROLE_UI, wire, n, &out, &step));
    TEST_ASSERT_EQUAL_INT(GBRM_STEP_COMMAND, step);
    TEST_ASSERT_FALSE(gbrm_allowed(GB_PATH_KEYD, GB_SUB_KEYD_LOGIN, bad_role));
}

/* UT-M3-01: AUDIT_APPEND takes sentryd's own events and forwarded keyd/vaultd reports only */
static void test_audit_append_rules(void)
{
    enum gbrm_step step;
    size_t n = make_event(EV_CANARY_MISS, GB_SRC_SENTRYD);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbrm_validate(GB_PATH_AUDIT, 0, GB_SUB_AUDIT_APPEND,
                                                  GB_ROLE_SENTRYD, wire, n, &out, &step));
    n = make_event(EV_LOGIN_FAIL, GB_SRC_KEYD); /* forwarded report */
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbrm_validate(GB_PATH_AUDIT, 0, GB_SUB_AUDIT_APPEND,
                                                  GB_ROLE_SENTRYD, wire, n, &out, &step));
    const uint32_t auditd_only[] = {EV_GENESIS, EV_ERASE_CERT, EV_ERASE_DONE};
    for (size_t i = 0; i < 3; i++) {
        n = make_event(auditd_only[i], GB_SRC_SENTRYD);
        TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbrm_validate(GB_PATH_AUDIT, 0, GB_SUB_AUDIT_APPEND,
                                                          GB_ROLE_SENTRYD, wire, n, &out, &step));
        TEST_ASSERT_EQUAL_INT(GBRM_STEP_FIELDS, step);
    }
    n = make_event(EV_CANARY_MISS, GB_SRC_KEYD); /* not a keyd event */
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbrm_validate(GB_PATH_AUDIT, 0, GB_SUB_AUDIT_APPEND,
                                                      GB_ROLE_SENTRYD, wire, n, &out, &step));
    n = make_event(EV_SELF_LOCK, GB_SRC_GBMAINT);
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbrm_validate(GB_PATH_AUDIT, 0, GB_SUB_AUDIT_APPEND,
                                                      GB_ROLE_SENTRYD, wire, n, &out, &step));
    /* no client may send a record as auditd, on any path: refused at the
     * field step, before any handler sees it */
    n = make_event(EV_CANARY_MISS, GB_SRC_AUDITD);
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbrm_validate(GB_PATH_AUDIT, 0, GB_SUB_AUDIT_APPEND,
                                                      GB_ROLE_SENTRYD, wire, n, &out, &step));
    TEST_ASSERT_EQUAL_INT(GBRM_STEP_FIELDS, step);
    n = make_event(EV_SELF_LOCK, GB_SRC_AUDITD);
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbrm_validate(GB_PATH_AUDIT, 0, GB_SUB_AUDIT_SELF,
                                                      GB_ROLE_KEYD, wire, n, &out, &step));
    TEST_ASSERT_EQUAL_INT(GBRM_STEP_FIELDS, step);
    n = make_event(EV_LOGIN_FAIL, GB_SRC_AUDITD);
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL,
                             gbrm_validate(GB_PATH_SENTRY_REPORT, 0, GB_SUB_SENTRY_REPORT,
                                           GB_ROLE_KEYD, wire, n, &out, &step));
    TEST_ASSERT_EQUAL_INT(GBRM_STEP_FIELDS, step);
    /* nor append auditd's own start record */
    n = make_event(EV_AUDIT_START, GB_SRC_SENTRYD);
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbrm_validate(GB_PATH_AUDIT, 0, GB_SUB_AUDIT_APPEND,
                                                      GB_ROLE_SENTRYD, wire, n, &out, &step));
    TEST_ASSERT_EQUAL_INT(GBRM_STEP_FIELDS, step);
    /* and no one else may append */
    n = make_event(EV_CANARY_MISS, GB_SRC_SENTRYD);
    TEST_ASSERT_EQUAL_UINT32(GB_EPERM, gbrm_validate(GB_PATH_AUDIT, 0, GB_SUB_AUDIT_APPEND,
                                                     GB_ROLE_KEYD, wire, n, &out, &step));
}

/* UT-M3-01: SENTRY_REPORT takes only report event types */
static void test_sentry_report_types(void)
{
    enum gbrm_step step;
    size_t n = make_event(EV_VAULT_ACCESS_DENIED, GB_SRC_VAULTD);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbrm_validate(GB_PATH_SENTRY_REPORT, 0, GB_SUB_SENTRY_REPORT,
                                                  GB_ROLE_VAULTD, wire, n, &out, &step));
    n = make_event(EV_CANARY_MISS, GB_SRC_VAULTD);
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL,
                             gbrm_validate(GB_PATH_SENTRY_REPORT, 0, GB_SUB_SENTRY_REPORT,
                                           GB_ROLE_VAULTD, wire, n, &out, &step));
    /* keyd reports a devctl it refused at step 3 or later */
    n = make_event(EV_SECPOL_DENY, GB_SRC_KEYD);
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbrm_validate(GB_PATH_SENTRY_REPORT, 0, GB_SUB_SENTRY_REPORT,
                                                  GB_ROLE_KEYD, wire, n, &out, &step));
    TEST_ASSERT_EQUAL_UINT32(GB_OK, gbrm_validate(GB_PATH_AUDIT, 0, GB_SUB_AUDIT_SELF, GB_ROLE_KEYD,
                                                  wire, n, &out, &step));
    n = make_event(EV_GENESIS, GB_SRC_KEYD);
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL,
                             gbrm_validate(GB_PATH_SENTRY_REPORT, 0, GB_SUB_SENTRY_REPORT,
                                           GB_ROLE_KEYD, wire, n, &out, &step));
}

/* UT-M3-01: VAULT_LIST class must match the path */
static void test_list_class_must_match(void)
{
    enum gbrm_step step;
    size_t n = make(GB_MT_LIST_REQ); /* cls = CONTACTS */
    TEST_ASSERT_EQUAL_UINT32(GB_OK,
                             gbrm_validate(GB_PATH_VAULT_DATA, GB_CLASS_CONTACTS, GB_SUB_VAULT_LIST,
                                           GB_ROLE_APP, wire, n, &out, &step));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL,
                             gbrm_validate(GB_PATH_VAULT_DATA, GB_CLASS_PREFS, GB_SUB_VAULT_LIST,
                                           GB_ROLE_APP, wire, n, &out, &step));
    TEST_ASSERT_EQUAL_INT(GBRM_STEP_FIELDS, step);
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL,
                             gbrm_validate(GB_PATH_VAULT_DATA, GB_CLASS_COUNT + 1u,
                                           GB_SUB_VAULT_LIST, GB_ROLE_APP, wire, n, &out, &step));
    TEST_ASSERT_EQUAL_INT(GBRM_STEP_COMMAND, step);
}

/* UT-M3-01: NULL output or NULL step pointer is handled */
static void test_null_arguments(void)
{
    size_t n = make(GB_MT_LOGIN_REQ);
    TEST_ASSERT_EQUAL_UINT32(
        GB_OK, gbrm_validate(GB_PATH_KEYD, 0, GB_SUB_KEYD_LOGIN, GB_ROLE_UI, wire, n, &out, NULL));
    TEST_ASSERT_EQUAL_UINT32(GB_EINVAL, gbrm_validate(GB_PATH_KEYD, 0, GB_SUB_KEYD_LOGIN,
                                                      GB_ROLE_UI, wire, n, NULL, NULL));
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_full_matrix_matches_tab3);
    RUN_TEST(test_every_command_has_known_types);
    RUN_TEST(test_accepts_valid_request);
    RUN_TEST(test_length_and_version_fail_first);
    RUN_TEST(test_wrong_path_is_step3);
    RUN_TEST(test_app_on_admin_is_step4);
    RUN_TEST(test_wrong_message_type);
    RUN_TEST(test_class_must_match_path);
    RUN_TEST(test_get_carries_no_value);
    RUN_TEST(test_handover_and_removal_targets);
    RUN_TEST(test_audit_self_rules);
    RUN_TEST(test_sealed_fields_must_be_empty);
    RUN_TEST(test_forged_seal_fields_rejected);
    RUN_TEST(test_forged_source_rejected);
    RUN_TEST(test_create_takes_no_flags);
    RUN_TEST(test_short_message_is_counted_not_reported);
    RUN_TEST(test_path_out_of_range);
    RUN_TEST(test_audit_append_rules);
    RUN_TEST(test_sentry_report_types);
    RUN_TEST(test_list_class_must_match);
    RUN_TEST(test_null_arguments);
    RUN_TEST(test_role_from_type);
    return UNITY_END();
}
