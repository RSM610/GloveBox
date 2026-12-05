/*
 * gbproto_check.c - semantic field checks (tab 3 "Validation", step 5).
 *
 * Structural checks (sizes, NULs, canonical padding) live in the codec.
 * Here: enums in range, driver ids in range, counts within arrays, unused
 * array slots zero, and nothing set that the type does not define.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <stdbool.h>
#include <string.h>

#include "gbproto.h"

static bool status_ok(gb_status_t st)
{
    return st < GB_STATUS_COUNT;
}

/* 1..GB_MAX_DRIVERS */
static bool driver_ok(gb_driver_id_t d)
{
    return d >= 1u && d <= GB_MAX_DRIVERS;
}

static bool class_ok(uint32_t cls)
{
    return cls >= GB_CLASS_CONTACTS && cls <= GB_CLASS_COUNT;
}

static bool mon_ok(uint32_t s)
{
    return s <= GB_MON_GAP;
}

static bool has_nul(const char *s, size_t size)
{
    return memchr(s, '\0', size) != NULL;
}

static bool nonempty_str(const char *s, size_t size)
{
    return has_nul(s, size) && s[0] != '\0';
}

/* SR-14: GB_PIN_MIN to GB_PIN_MAX - 1 decimal digits */
static bool pin_ok(const char *pin)
{
    if (!has_nul(pin, GB_PIN_MAX))
        return false;
    size_t n = 0;
    while (pin[n] != '\0') {
        if (pin[n] < '0' || pin[n] > '9')
            return false;
        n++;
    }
    return n >= GB_PIN_MIN;
}

static bool all_zero(const uint8_t *p, size_t n)
{
    for (size_t i = 0; i < n; i++)
        if (p[i] != 0)
            return false;
    return true;
}

/* Crockford base32 alphabet, upper case: 0-9 A-Z without I L O U. */
static bool crockford_char(char c)
{
    if (c >= '0' && c <= '9')
        return true;
    if (c >= 'A' && c <= 'Z')
        return c != 'I' && c != 'L' && c != 'O' && c != 'U';
    return false;
}

static bool recovery_code_ok(const char *code)
{
    if (!has_nul(code, GB_RECOVERY_CHARS + 1u))
        return false;
    if (strlen(code) != GB_RECOVERY_CHARS)
        return false;
    for (size_t i = 0; i < GB_RECOVERY_CHARS; i++)
        if (!crockford_char(code[i]))
            return false;
    return true;
}

static gb_status_t check_login_req(const gb_login_req_t *r)
{
    if (!driver_ok(r->driver))
        return GB_EINVAL;
    if (r->wrapper != GB_WRAP_PHONE && r->wrapper != GB_WRAP_RECOVERY)
        return GB_EINVAL;
    if (!pin_ok(r->pin) || !has_nul(r->fob_id, sizeof r->fob_id))
        return GB_EINVAL;
    return GB_OK;
}

static gb_status_t check_enrol_rep(const gb_enrol_rep_t *r)
{
    if (!status_ok(r->st) || r->is_owner > 1u)
        return GB_EINVAL;
    if (r->st == GB_OK) {
        if (!driver_ok(r->driver) || !recovery_code_ok(r->recovery_code))
            return GB_EINVAL;
    } else if (r->driver != 0u || !has_nul(r->recovery_code, sizeof r->recovery_code) ||
               r->recovery_code[0] != '\0') {
        return GB_EINVAL; /* a failed enrolment carries no code */
    }
    return GB_OK;
}

static gb_status_t check_drivers_rep(const gb_drivers_rep_t *r)
{
    if (r->count > GB_MAX_DRIVERS)
        return GB_EINVAL;
    bool owner_listed = false;
    for (uint32_t i = 0; i < GB_MAX_DRIVERS; i++) {
        if (i >= r->count) {
            if (r->ids[i] != 0u)
                return GB_EINVAL; /* unused slots are zero */
            continue;
        }
        if (!driver_ok(r->ids[i]))
            return GB_EINVAL;
        if (i > 0u && r->ids[i] <= r->ids[i - 1u])
            return GB_EINVAL; /* strictly ascending: one way to say each list */
        owner_listed = owner_listed || r->ids[i] == r->owner;
    }
    /* no drivers means no owner; otherwise the owner is one of them */
    if (r->count == 0u ? r->owner != 0u : !owner_listed)
        return GB_EINVAL;
    return GB_OK;
}

static gb_status_t check_vkey_req(const gb_vkey_req_t *r)
{
    if (!driver_ok(r->driver) || (r->flags & ~GB_F_KNOWN) != 0u)
        return GB_EINVAL;
    if (r->key_len != 32u && r->key_len != GB_MAX_VKEY)
        return GB_EINVAL;
    if (!all_zero(r->vkey + r->key_len, GB_MAX_VKEY - r->key_len))
        return GB_EINVAL;
    return GB_OK;
}

static gb_status_t check_list_rep(const gb_list_rep_t *r)
{
    if (!status_ok(r->st) || r->count > GB_LIST_PAGE)
        return GB_EINVAL;
    for (uint32_t i = 0; i < GB_LIST_PAGE; i++) {
        const char *name = r->names[i];
        if (!has_nul(name, GB_MAX_NAME))
            return GB_EINVAL;
        if (i < r->count ? name[0] == '\0' : !all_zero((const uint8_t *)name, GB_MAX_NAME))
            return GB_EINVAL;
    }
    return GB_OK;
}

static gb_status_t check_event(const gb_event_t *e)
{
    if (e->type < EV_SECPOL_DENY || e->type > EV_TYPE_LAST)
        return GB_EINVAL;
    if (e->sev > SEV_CRITICAL)
        return GB_EINVAL;
    if (e->source < GB_SRC_SENTRYD || e->source > GB_SRC_LAST)
        return GB_EINVAL;
    if (!has_nul(e->proc_name, sizeof e->proc_name) || !has_nul(e->sec_type, sizeof e->sec_type) ||
        !has_nul(e->detail, sizeof e->detail))
        return GB_EINVAL;
    if (e->type != EV_DROP_GAP && (e->gap_from_ns != 0u || e->gap_to_ns != 0u))
        return GB_EINVAL;
    if (e->gap_from_ns > e->gap_to_ns)
        return GB_EINVAL;
    return GB_OK;
}

gb_status_t gbp_check(const gb_msg_t *m)
{
    if (m == NULL)
        return GB_EINVAL;

    switch (m->u.h.type) {
    case GB_MT_STATUS_REP:
        return status_ok(m->u.status_rep.st) ? GB_OK : GB_EINVAL;
    case GB_MT_SEQ_REP:
        return status_ok(m->u.seq_rep.st) ? GB_OK : GB_EINVAL;
    case GB_MT_EMPTY_REQ:
        return GB_OK;
    case GB_MT_LOGIN_REQ:
        return check_login_req(&m->u.login_req);
    case GB_MT_LOGIN_REP: {
        const gb_login_rep_t *r = &m->u.login_rep;
        if (!status_ok(r->st))
            return GB_EINVAL;
        if (r->st == GB_OK && !driver_ok(r->driver))
            return GB_EINVAL;
        if (r->st != GB_ELOCKOUT && r->lockout_s != 0u)
            return GB_EINVAL;
        return GB_OK;
    }
    case GB_MT_DRIVER_REQ:
        return driver_ok(m->u.driver_req.driver) ? GB_OK : GB_EINVAL;
    case GB_MT_ENROL_REQ: {
        const gb_enrol_req_t *r = &m->u.enrol_req;
        if (!pin_ok(r->pin) || !has_nul(r->fob_id, sizeof r->fob_id))
            return GB_EINVAL;
        return GB_OK;
    }
    case GB_MT_ENROL_REP:
        return check_enrol_rep(&m->u.enrol_rep);
    case GB_MT_SHARE_REQ:
        return GB_OK;
    case GB_MT_OWNER_REQ: {
        const gb_owner_req_t *r = &m->u.owner_req;
        if (r->target != 0u && !driver_ok(r->target))
            return GB_EINVAL;
        if (!pin_ok(r->owner_pin) || !has_nul(r->fob_id, sizeof r->fob_id))
            return GB_EINVAL;
        return GB_OK;
    }
    case GB_MT_DRIVERS_REP:
        return check_drivers_rep(&m->u.drivers_rep);
    case GB_MT_VKEY_REQ:
        return check_vkey_req(&m->u.vkey_req);
    case GB_MT_LOCKDOWN_REQ:
        return GB_OK;
    case GB_MT_HEARTBEAT:
        return mon_ok(m->u.heartbeat.state) ? GB_OK : GB_EINVAL;
    case GB_MT_TICK:
        return GB_OK;
    case GB_MT_REC_REQ: {
        const gb_rec_req_t *r = &m->u.rec_req;
        if (!class_ok(r->cls) || !nonempty_str(r->key, sizeof r->key) || r->val_len > GB_MAX_REC)
            return GB_EINVAL;
        return GB_OK;
    }
    case GB_MT_REC_REP: {
        const gb_rec_rep_t *r = &m->u.rec_rep;
        if (!status_ok(r->st) || r->val_len > GB_MAX_REC)
            return GB_EINVAL;
        if (r->st != GB_OK && r->val_len != 0u)
            return GB_EINVAL; /* an error reply carries no data */
        return GB_OK;
    }
    case GB_MT_LIST_REQ:
        return class_ok(m->u.list_req.cls) ? GB_OK : GB_EINVAL;
    case GB_MT_LIST_REP:
        return check_list_rep(&m->u.list_rep);
    case GB_MT_ERASE_CERT:
        return driver_ok(m->u.erase_cert.body.driver) ? GB_OK : GB_EINVAL;
    case GB_MT_ERASE_REP: {
        const gb_erase_rep_t *r = &m->u.erase_rep;
        if (!status_ok(r->st) || r->count > GB_MAX_DRIVERS)
            return GB_EINVAL;
        return GB_OK;
    }
    case GB_MT_KEYINFO:
        return GB_OK;
    case GB_MT_SENTRY_STATUS: {
        const gb_sentry_status_t *s = &m->u.sentry_status;
        if (!mon_ok(s->state) || s->lockdown > 1u)
            return GB_EINVAL;
        return GB_OK;
    }
    case GB_MT_EVENT:
        return check_event(&m->u.event);
    default:
        return GB_EINVAL;
    }
}
