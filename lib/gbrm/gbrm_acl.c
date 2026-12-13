/*
 * gbrm_acl.c - tab 3 devctl table and validation steps 1-5 (M3).
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <string.h>

#include "gbrm.h"

#define R(x) GB_ROLE_BIT(GB_ROLE_##x)

/* Tab 3 "devctl commands", row for row. */
static const struct gbrm_cmd cmds[] = {
    {GB_SUB_KEYD_LOGIN, GB_PATH_KEYD, GB_MT_LOGIN_REQ, GB_MT_LOGIN_REP, R(UI), "KEYD_LOGIN"},
    {GB_SUB_KEYD_LOGOUT, GB_PATH_KEYD, GB_MT_DRIVER_REQ, GB_MT_STATUS_REP, R(UI), "KEYD_LOGOUT"},
    {GB_SUB_KEYD_ENROL, GB_PATH_KEYD, GB_MT_ENROL_REQ, GB_MT_ENROL_REP, R(UI), "KEYD_ENROL"},
    {GB_SUB_KEYD_REPLACE_PHONE, GB_PATH_KEYD, GB_MT_SHARE_REQ, GB_MT_STATUS_REP, R(UI),
     "KEYD_REPLACE_PHONE"},
    {GB_SUB_KEYD_REMOVE_DRIVER, GB_PATH_KEYD, GB_MT_OWNER_REQ, GB_MT_ERASE_REP, R(UI),
     "KEYD_REMOVE_DRIVER"},
    {GB_SUB_KEYD_HANDOVER, GB_PATH_KEYD, GB_MT_OWNER_REQ, GB_MT_ERASE_REP, R(UI), "KEYD_HANDOVER"},
    {GB_SUB_KEYD_IGNITION_OFF, GB_PATH_KEYD, GB_MT_EMPTY_REQ, GB_MT_STATUS_REP, R(UI),
     "KEYD_IGNITION_OFF"},
    {GB_SUB_KEYD_LIST, GB_PATH_KEYD, GB_MT_EMPTY_REQ, GB_MT_DRIVERS_REP, R(UI), "KEYD_LIST"},

    {GB_SUB_VAULT_CREATE, GB_PATH_VAULT_ADMIN, GB_MT_VKEY_REQ, GB_MT_STATUS_REP, R(KEYD),
     "VAULT_CREATE"},
    {GB_SUB_VAULT_UNLOCK, GB_PATH_VAULT_ADMIN, GB_MT_VKEY_REQ, GB_MT_STATUS_REP, R(KEYD),
     "VAULT_UNLOCK"},
    {GB_SUB_VAULT_LOCK, GB_PATH_VAULT_ADMIN, GB_MT_DRIVER_REQ, GB_MT_STATUS_REP, R(KEYD),
     "VAULT_LOCK"},
    {GB_SUB_VAULT_DESTROY, GB_PATH_VAULT_ADMIN, GB_MT_DRIVER_REQ, GB_MT_ERASE_REP, R(KEYD),
     "VAULT_DESTROY"},
    {GB_SUB_VAULT_DESTROY_ALL, GB_PATH_VAULT_ADMIN, GB_MT_EMPTY_REQ, GB_MT_ERASE_REP, R(KEYD),
     "VAULT_DESTROY_ALL"},
    {GB_SUB_VAULT_LOCKDOWN, GB_PATH_VAULT_ADMIN, GB_MT_LOCKDOWN_REQ, GB_MT_STATUS_REP, R(SENTRYD),
     "VAULT_LOCKDOWN"},
    {GB_SUB_VAULT_HEARTBEAT, GB_PATH_VAULT_ADMIN, GB_MT_HEARTBEAT, GB_MT_STATUS_REP, R(SENTRYD),
     "VAULT_HEARTBEAT"},

    {GB_SUB_VAULT_GET, GB_PATH_VAULT_DATA, GB_MT_REC_REQ, GB_MT_REC_REP, R(APP), "VAULT_GET"},
    {GB_SUB_VAULT_PUT, GB_PATH_VAULT_DATA, GB_MT_REC_REQ, GB_MT_STATUS_REP, R(APP), "VAULT_PUT"},
    {GB_SUB_VAULT_DEL, GB_PATH_VAULT_DATA, GB_MT_REC_REQ, GB_MT_STATUS_REP, R(APP), "VAULT_DEL"},
    {GB_SUB_VAULT_LIST, GB_PATH_VAULT_DATA, GB_MT_LIST_REQ, GB_MT_LIST_REP, R(APP), "VAULT_LIST"},

    {GB_SUB_AUDIT_APPEND, GB_PATH_AUDIT, GB_MT_EVENT, GB_MT_SEQ_REP, R(SENTRYD), "AUDIT_APPEND"},
    {GB_SUB_AUDIT_SELF, GB_PATH_AUDIT, GB_MT_EVENT, GB_MT_SEQ_REP, R(KEYD) | R(VAULTD),
     "AUDIT_SELF"},
    {GB_SUB_AUDIT_SIGN_CERT, GB_PATH_AUDIT, GB_MT_ERASE_CERT, GB_MT_ERASE_CERT, R(VAULTD),
     "AUDIT_SIGN_CERT"},
    {GB_SUB_AUDIT_KEY_INFO, GB_PATH_AUDIT, GB_MT_EMPTY_REQ, GB_MT_KEYINFO, R(TEST) | R(UI),
     "AUDIT_KEY_INFO"},

    {GB_SUB_SENTRY_STATUS, GB_PATH_SENTRY_STATUS, GB_MT_EMPTY_REQ, GB_MT_SENTRY_STATUS,
     R(UI) | R(TEST), "SENTRY_STATUS"},
    {GB_SUB_SENTRY_REPORT, GB_PATH_SENTRY_REPORT, GB_MT_EVENT, GB_MT_STATUS_REP,
     R(KEYD) | R(VAULTD), "SENTRY_REPORT"},
    {GB_SUB_SENTRY_CANARY_TICK, GB_PATH_SENTRY_CANARY, GB_MT_TICK, GB_MT_STATUS_REP, R(CANARYD),
     "SENTRY_CANARY_TICK"},
};

const struct gbrm_cmd *gbrm_lookup(uint8_t sub)
{
    for (size_t i = 0; i < sizeof cmds / sizeof cmds[0]; i++)
        if (cmds[i].sub == sub)
            return &cmds[i];
    return NULL;
}

static bool role_valid(enum gb_role role)
{
    return role > GB_ROLE_NONE && role < GB_ROLE_COUNT;
}

static bool path_valid(enum gb_path path)
{
    return path > GB_PATH_NONE && path < GB_PATH_COUNT;
}

/* The command exists and lives on this path (no truncation of path). */
static bool on_path(const struct gbrm_cmd *c, enum gb_path path)
{
    return c != NULL && path_valid(path) && (enum gb_path)c->path == path;
}

bool gbrm_allowed(enum gb_path path, uint8_t sub, enum gb_role role)
{
    const struct gbrm_cmd *c = gbrm_lookup(sub);
    if (!on_path(c, path) || !role_valid(role))
        return false;
    return (c->roles & GB_ROLE_BIT(role)) != 0u;
}

bool gbrm_should_report(enum gbrm_step step)
{
    return step >= GBRM_STEP_COMMAND;
}

static bool all_zero(const uint8_t *p, size_t n)
{
    for (size_t i = 0; i < n; i++)
        if (p[i] != 0)
            return false;
    return true;
}

/* Fields auditd fills in must arrive empty. */
static bool event_unsealed(const gb_event_t *e)
{
    return e->seq == 0u && all_zero(e->prev_hash, sizeof e->prev_hash) &&
           all_zero(e->sig, sizeof e->sig);
}

enum gb_role gbrm_role_from_type(const char *type)
{
    static const struct {
        const char *name;
        enum gb_role role;
    } fixed[] = {
        {"ui_t", GB_ROLE_UI},           {"keyd_t", GB_ROLE_KEYD},
        {"vaultd_t", GB_ROLE_VAULTD},   {"sentryd_t", GB_ROLE_SENTRYD},
        {"canaryd_t", GB_ROLE_CANARYD}, {"test_t", GB_ROLE_TEST},
    };
    if (type == NULL)
        return GB_ROLE_NONE;
    for (size_t i = 0; i < sizeof fixed / sizeof fixed[0]; i++)
        if (strcmp(type, fixed[i].name) == 0)
            return fixed[i].role;
    return GB_ROLE_NONE;
}

static uint32_t source_of(enum gb_role role)
{
    switch (role) {
    case GB_ROLE_KEYD:
        return GB_SRC_KEYD;
    case GB_ROLE_VAULTD:
        return GB_SRC_VAULTD;
    case GB_ROLE_SENTRYD:
        return GB_SRC_SENTRYD;
    default:
        return 0;
    }
}

/* Tab 3: AUDIT_SELF is how keyd and vaultd log while sentryd is down, so it
 * takes everything they would report to sentryd (enrolment, removal,
 * handover and phone replacement included: nothing they do goes unlogged
 * for want of a monitor). ERASE_DONE is NOT in this set: it is auditd's own
 * record of gbmaint's boot-time erase (GB_SRC_GBMAINT), never sent by a
 * client, so gbconsole treats ERASE_DONE as proof of erase only from that
 * source. */
static bool self_event_type(uint32_t type)
{
    return gbrm_report_type_ok(type);
}

/* Event types keyd and vaultd may report to sentryd (tab 3: "login failures,
 * denials, enrolment", plus the other keyd and vaultd lifecycle events).
 * EV_SECPOL_DENY is keyd refusing a devctl at step 3 or later. */
bool gbrm_report_type_ok(uint32_t type)
{
    switch (type) {
    case EV_SECPOL_DENY:
    case EV_VAULT_ACCESS_DENIED:
    case EV_LOCKDOWN:
    case EV_DRIVER_SWITCH:
    case EV_HANDOVER:
    case EV_LOGIN_OK:
    case EV_LOGIN_FAIL:
    case EV_ENROL:
    case EV_WRAPPER_REPLACED:
    case EV_DRIVER_REMOVED:
    case EV_SELF_LOCK:
    case EV_IGNITION_OFF:
        return true;
    default:
        return false;
    }
}

/* Records sentryd may never append. auditd writes GENESIS, ERASE_CERT (via
 * AUDIT_SIGN_CERT) and AUDIT_START itself; ERASE_DONE auditd writes itself
 * after gbmaint's boot-time step (GB_SRC_GBMAINT), never from a client. */
static bool auditd_only_type(uint32_t type)
{
    return type == EV_GENESIS || type == EV_ERASE_CERT || type == EV_ERASE_DONE ||
           type == EV_AUDIT_START;
}

/* AUDIT_APPEND from sentryd: its own events, or a keyd/vaultd report it is
 * forwarding (which must then be a report type). Never an auditd-only record,
 * never gbmaint. */
static bool append_ok(const gb_event_t *e)
{
    switch (e->source) {
    case GB_SRC_SENTRYD:
        return !auditd_only_type(e->type);
    case GB_SRC_KEYD:
    case GB_SRC_VAULTD:
        return gbrm_report_type_ok(e->type);
    default:
        return false;
    }
}

/* Command-specific field rules (still step 5). */
static gb_status_t check_command(const struct gbrm_cmd *c, uint32_t path_cls, enum gb_role role,
                                 const gb_msg_t *m)
{
    switch (c->sub) {
    case GB_SUB_KEYD_REMOVE_DRIVER:
        return m->u.owner_req.target != 0u ? GB_OK : GB_EINVAL;
    case GB_SUB_KEYD_HANDOVER:
        return m->u.owner_req.target == 0u ? GB_OK : GB_EINVAL;
    case GB_SUB_VAULT_CREATE:
        /* REAUTH only means something on UNLOCK */
        return m->u.vkey_req.flags == 0u ? GB_OK : GB_EINVAL;
    case GB_SUB_VAULT_GET:
    case GB_SUB_VAULT_DEL:
        if (m->u.rec_req.val_len != 0u)
            return GB_EINVAL;
        return m->u.rec_req.cls == path_cls ? GB_OK : GB_EINVAL;
    case GB_SUB_VAULT_PUT:
        return m->u.rec_req.cls == path_cls ? GB_OK : GB_EINVAL;
    case GB_SUB_VAULT_LIST:
        return m->u.list_req.cls == path_cls ? GB_OK : GB_EINVAL;
    case GB_SUB_AUDIT_APPEND:
        return (event_unsealed(&m->u.event) && append_ok(&m->u.event)) ? GB_OK : GB_EINVAL;
    case GB_SUB_AUDIT_SELF:
        if (!event_unsealed(&m->u.event) || !self_event_type(m->u.event.type))
            return GB_EINVAL;
        return m->u.event.source == source_of(role) ? GB_OK : GB_EINVAL;
    case GB_SUB_SENTRY_REPORT:
        if (!event_unsealed(&m->u.event) || !gbrm_report_type_ok(m->u.event.type))
            return GB_EINVAL;
        return m->u.event.source == source_of(role) ? GB_OK : GB_EINVAL;
    case GB_SUB_AUDIT_SIGN_CERT:
        return (m->u.erase_cert.seq == 0u &&
                all_zero(m->u.erase_cert.sig, sizeof m->u.erase_cert.sig))
                   ? GB_OK
                   : GB_EINVAL;
    default:
        return GB_OK;
    }
}

gb_status_t gbrm_validate(enum gb_path path, uint32_t path_cls, uint8_t sub, enum gb_role role,
                          const uint8_t *in, size_t n, gb_msg_t *out, enum gbrm_step *step)
{
    enum gbrm_step ignored;
    if (step == NULL)
        step = &ignored;
    *step = GBRM_STEP_LENGTH;
    if (out == NULL)
        return GB_EINVAL;
    memset(out, 0, sizeof *out);

    /* Steps 1 and 2: length (header, header len, size for the type) and
     * version. These come first, so malformed floods are only counted. */
    gb_hdr_t h;
    gb_status_t st = gbp_peek(in, n, &h);
    if (st == GB_OK)
        st = gbp_check_size(in, n);
    if (st != GB_OK) {
        *step = st == GB_EVERSION ? GBRM_STEP_VERSION : GBRM_STEP_LENGTH;
        return st;
    }

    /* Step 3: the command exists on this path (and the path class is sane). */
    const struct gbrm_cmd *c = gbrm_lookup(sub);
    const bool cls_ok = path == GB_PATH_VAULT_DATA
                            ? (path_cls >= GB_CLASS_CONTACTS && path_cls <= GB_CLASS_COUNT)
                            : path_cls == 0u;
    if (!on_path(c, path) || !cls_ok) {
        *step = GBRM_STEP_COMMAND;
        return GB_EINVAL;
    }

    /* Step 4: the caller's role may send it. */
    if (!role_valid(role) || (c->roles & GB_ROLE_BIT(role)) == 0u) {
        *step = GBRM_STEP_CALLER;
        return GB_EPERM;
    }

    /* The well-formed message must be the type this command takes. */
    if (h.type != c->req_type) {
        *step = GBRM_STEP_FIELDS;
        return GB_EINVAL;
    }

    /* Step 5: full decode (NULs, enums, ranges) and command rules. */
    st = gbp_decode(in, n, out);
    if (st != GB_OK) {
        *step = GBRM_STEP_FIELDS;
        return st;
    }
    st = check_command(c, path_cls, role, out);
    if (st != GB_OK) {
        memset(out, 0, sizeof *out);
        *step = GBRM_STEP_FIELDS;
        return st;
    }
    *step = GBRM_OK;
    return GB_OK;
}
