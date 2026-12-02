/*
 * gbproto.c - table-driven canonical codec for Glovebox messages (M1).
 *
 * Each message type is described once, as a list of fields. Encoding,
 * decoding and size calculation all walk the same list, so the wire layout
 * cannot drift between them.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "gbproto.h"

#include <stdbool.h>
#include <stddef.h>
#include <string.h>

enum fkind {
    F_U16,
    F_U32,
    F_I32,
    F_U64,
    F_BYTES,    /* raw bytes, size per element */
    F_STR,      /* char array, size per element, NUL required, zero padding */
    F_FLEXLEN,  /* uint32_t length of the following F_FLEXDATA */
    F_FLEXDATA, /* up to size bytes; only FLEXLEN bytes on the wire; must be last */
};

struct field {
    enum fkind kind;
    size_t off;   /* offset in the native struct */
    size_t size;  /* bytes per element on the wire (and in memory) */
    size_t count; /* number of elements */
};

struct desc {
    const char *name;
    const struct field *fields;
    size_t nfields;
};

#define MEMBER_SIZE(T, f) sizeof(((T *)0)->f)
#define U16(T, f)                                                                                  \
    {                                                                                              \
        F_U16, offsetof(T, f), 2, 1                                                                \
    }
#define U32(T, f)                                                                                  \
    {                                                                                              \
        F_U32, offsetof(T, f), 4, 1                                                                \
    }
#define I32(T, f)                                                                                  \
    {                                                                                              \
        F_I32, offsetof(T, f), 4, 1                                                                \
    }
#define U64(T, f)                                                                                  \
    {                                                                                              \
        F_U64, offsetof(T, f), 8, 1                                                                \
    }
#define U32A(T, f, n)                                                                              \
    {                                                                                              \
        F_U32, offsetof(T, f), 4, (n)                                                              \
    }
#define BYTES(T, f)                                                                                \
    {                                                                                              \
        F_BYTES, offsetof(T, f), MEMBER_SIZE(T, f), 1                                              \
    }
#define STR(T, f)                                                                                  \
    {                                                                                              \
        F_STR, offsetof(T, f), MEMBER_SIZE(T, f), 1                                                \
    }
#define STRA(T, f, len, n)                                                                         \
    {                                                                                              \
        F_STR, offsetof(T, f), (len), (n)                                                          \
    }
#define FLEXLEN(T, f)                                                                              \
    {                                                                                              \
        F_FLEXLEN, offsetof(T, f), 4, 1                                                            \
    }
#define FLEXDATA(T, f)                                                                             \
    {                                                                                              \
        F_FLEXDATA, offsetof(T, f), MEMBER_SIZE(T, f), 1                                           \
    }

#define NFIELDS(a)         (sizeof(a) / sizeof((a)[0]))
#define DESC(name, T, arr) /* T documents the struct; layout comes from arr */                     \
    {                                                                                              \
        name, arr, NFIELDS(arr)                                                                    \
    }

static const struct field f_status_rep[] = {U32(gb_status_rep_t, st)};
static const struct field f_seq_rep[] = {U32(gb_seq_rep_t, st), U64(gb_seq_rep_t, seq)};
static const struct field f_login_req[] = {
    U32(gb_login_req_t, driver), U32(gb_login_req_t, wrapper), STR(gb_login_req_t, pin),
    STR(gb_login_req_t, fob_id), BYTES(gb_login_req_t, secret)};
static const struct field f_login_rep[] = {U32(gb_login_rep_t, st), U32(gb_login_rep_t, driver),
                                           U32(gb_login_rep_t, attempts_left),
                                           U32(gb_login_rep_t, lockout_s)};
static const struct field f_driver_req[] = {U32(gb_driver_req_t, driver)};
static const struct field f_enrol_req[] = {STR(gb_enrol_req_t, pin), STR(gb_enrol_req_t, fob_id),
                                           BYTES(gb_enrol_req_t, phone_share)};
static const struct field f_enrol_rep[] = {U32(gb_enrol_rep_t, st), U32(gb_enrol_rep_t, driver),
                                           U32(gb_enrol_rep_t, is_owner),
                                           STR(gb_enrol_rep_t, recovery_code)};
static const struct field f_share_req[] = {BYTES(gb_share_req_t, new_phone_share)};
static const struct field f_owner_req[] = {
    U32(gb_owner_req_t, target), STR(gb_owner_req_t, owner_pin), STR(gb_owner_req_t, fob_id),
    BYTES(gb_owner_req_t, owner_share)};
static const struct field f_drivers_rep[] = {U32(gb_drivers_rep_t, count),
                                             U32A(gb_drivers_rep_t, ids, GB_MAX_DRIVERS),
                                             U32(gb_drivers_rep_t, owner)};
static const struct field f_vkey_req[] = {U32(gb_vkey_req_t, driver), U32(gb_vkey_req_t, flags),
                                          U32(gb_vkey_req_t, key_len), BYTES(gb_vkey_req_t, vkey)};
static const struct field f_lockdown_req[] = {U32(gb_lockdown_req_t, reason),
                                              U64(gb_lockdown_req_t, event_seq)};
static const struct field f_heartbeat[] = {U64(gb_heartbeat_t, seq), U32(gb_heartbeat_t, state),
                                           U64(gb_heartbeat_t, drops_total)};
static const struct field f_tick[] = {U64(gb_tick_t, seq)};
static const struct field f_rec_req[] = {U32(gb_rec_req_t, cls), STR(gb_rec_req_t, key),
                                         FLEXLEN(gb_rec_req_t, val_len),
                                         FLEXDATA(gb_rec_req_t, val)};
static const struct field f_rec_rep[] = {U32(gb_rec_rep_t, st), FLEXLEN(gb_rec_rep_t, val_len),
                                         FLEXDATA(gb_rec_rep_t, val)};
static const struct field f_list_req[] = {U32(gb_list_req_t, cls), U32(gb_list_req_t, cursor)};
static const struct field f_list_rep[] = {U32(gb_list_rep_t, st), U32(gb_list_rep_t, count),
                                          U32(gb_list_rep_t, next_cursor),
                                          STRA(gb_list_rep_t, names, GB_MAX_NAME, GB_LIST_PAGE)};
static const struct field f_erase_cert[] = {BYTES(gb_erase_cert_t, body.device_id),
                                            U32(gb_erase_cert_t, body.epoch),
                                            U32(gb_erase_cert_t, body.driver),
                                            U32(gb_erase_cert_t, body.domain),
                                            U32(gb_erase_cert_t, body.boot),
                                            U64(gb_erase_cert_t, body.time_ns),
                                            BYTES(gb_erase_cert_t, body.nonce),
                                            U64(gb_erase_cert_t, seq),
                                            BYTES(gb_erase_cert_t, sig)};
static const struct field f_erase_rep[] = {U32(gb_erase_rep_t, st), U32(gb_erase_rep_t, count),
                                           U64(gb_erase_rep_t, first_seq)};
static const struct field f_keyinfo[] = {
    BYTES(gb_keyinfo_t, pubkey), BYTES(gb_keyinfo_t, fingerprint), U64(gb_keyinfo_t, genesis_seq)};
static const struct field f_sentry_status[] = {
    U32(gb_sentry_status_t, state), U64(gb_sentry_status_t, drops_total),
    U64(gb_sentry_status_t, canary_last_seq), U32(gb_sentry_status_t, alerts_open),
    U32(gb_sentry_status_t, lockdown)};
static const struct field f_event[] = {
    U64(gb_event_t, seq),           U32(gb_event_t, boot),        U64(gb_event_t, time_ns),
    U32(gb_event_t, type),          U32(gb_event_t, sev),         U32(gb_event_t, source),
    I32(gb_event_t, pid),           STR(gb_event_t, proc_name),   STR(gb_event_t, sec_type),
    STR(gb_event_t, detail),        U64(gb_event_t, gap_from_ns), U64(gb_event_t, gap_to_ns),
    U64(gb_event_t, dropped_total), U32(gb_event_t, rule_id),     BYTES(gb_event_t, aux),
    BYTES(gb_event_t, prev_hash),   BYTES(gb_event_t, sig)};

static const struct desc descs[GB_MT_COUNT] = {
    [GB_MT_STATUS_REP] = DESC("STATUS_REP", gb_status_rep_t, f_status_rep),
    [GB_MT_SEQ_REP] = DESC("SEQ_REP", gb_seq_rep_t, f_seq_rep),
    [GB_MT_EMPTY_REQ] = {"EMPTY_REQ", NULL, 0},
    [GB_MT_LOGIN_REQ] = DESC("LOGIN_REQ", gb_login_req_t, f_login_req),
    [GB_MT_LOGIN_REP] = DESC("LOGIN_REP", gb_login_rep_t, f_login_rep),
    [GB_MT_DRIVER_REQ] = DESC("DRIVER_REQ", gb_driver_req_t, f_driver_req),
    [GB_MT_ENROL_REQ] = DESC("ENROL_REQ", gb_enrol_req_t, f_enrol_req),
    [GB_MT_ENROL_REP] = DESC("ENROL_REP", gb_enrol_rep_t, f_enrol_rep),
    [GB_MT_SHARE_REQ] = DESC("SHARE_REQ", gb_share_req_t, f_share_req),
    [GB_MT_OWNER_REQ] = DESC("OWNER_REQ", gb_owner_req_t, f_owner_req),
    [GB_MT_DRIVERS_REP] = DESC("DRIVERS_REP", gb_drivers_rep_t, f_drivers_rep),
    [GB_MT_VKEY_REQ] = DESC("VKEY_REQ", gb_vkey_req_t, f_vkey_req),
    [GB_MT_LOCKDOWN_REQ] = DESC("LOCKDOWN_REQ", gb_lockdown_req_t, f_lockdown_req),
    [GB_MT_HEARTBEAT] = DESC("HEARTBEAT", gb_heartbeat_t, f_heartbeat),
    [GB_MT_TICK] = DESC("TICK", gb_tick_t, f_tick),
    [GB_MT_REC_REQ] = DESC("REC_REQ", gb_rec_req_t, f_rec_req),
    [GB_MT_REC_REP] = DESC("REC_REP", gb_rec_rep_t, f_rec_rep),
    [GB_MT_LIST_REQ] = DESC("LIST_REQ", gb_list_req_t, f_list_req),
    [GB_MT_LIST_REP] = DESC("LIST_REP", gb_list_rep_t, f_list_rep),
    [GB_MT_ERASE_CERT] = DESC("ERASE_CERT", gb_erase_cert_t, f_erase_cert),
    [GB_MT_ERASE_REP] = DESC("ERASE_REP", gb_erase_rep_t, f_erase_rep),
    [GB_MT_KEYINFO] = DESC("KEYINFO", gb_keyinfo_t, f_keyinfo),
    [GB_MT_SENTRY_STATUS] = DESC("SENTRY_STATUS", gb_sentry_status_t, f_sentry_status),
    [GB_MT_EVENT] = DESC("EVENT", gb_event_t, f_event),
};

static const struct desc *desc_for(uint16_t type)
{
    if (type == GB_MT_NONE || type >= GB_MT_COUNT)
        return NULL;
    return &descs[type];
}

/* Fixed wire bytes after the header (flex data excluded). */
static size_t fixed_body_size(const struct desc *d, bool *has_flex)
{
    size_t total = 0;
    *has_flex = false;
    for (size_t i = 0; i < d->nfields; i++) {
        if (d->fields[i].kind == F_FLEXDATA)
            *has_flex = true;
        else
            total += d->fields[i].size * d->fields[i].count;
    }
    return total;
}

size_t gbp_wire_size(uint16_t type, uint32_t val_len)
{
    const struct desc *d = desc_for(type);
    bool flex;
    if (d == NULL)
        return 0;
    size_t n = GBP_HDR_LEN + fixed_body_size(d, &flex);
    if (flex) {
        if (val_len > GB_MAX_REC)
            return 0;
        n += val_len;
    }
    return n;
}

const char *gbp_type_name(uint16_t type)
{
    const struct desc *d = desc_for(type);
    return d ? d->name : "UNKNOWN";
}

gb_status_t gbp_init(gb_msg_t *m, uint16_t type)
{
    if (m == NULL)
        return GB_EINVAL;
    memset(m, 0, sizeof *m);
    if (desc_for(type) == NULL)
        return GB_EINVAL;
    m->u.h.version = (uint16_t)GB_PROTO_VERSION;
    m->u.h.type = type;
    return GB_OK;
}

/* ---- little-endian primitives ---- */

static void put16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)(v >> 8);
}

static void put32(uint8_t *p, uint32_t v)
{
    for (unsigned i = 0; i < 4; i++)
        p[i] = (uint8_t)(v >> (8u * i));
}

static void put64(uint8_t *p, uint64_t v)
{
    for (unsigned i = 0; i < 8; i++)
        p[i] = (uint8_t)(v >> (8u * i));
}

static uint16_t get16(const uint8_t *p)
{
    return (uint16_t)((unsigned)p[0] | ((unsigned)p[1] << 8));
}

static uint32_t get32(const uint8_t *p)
{
    uint32_t v = 0;
    for (unsigned i = 0; i < 4; i++)
        v |= (uint32_t)p[i] << (8u * i);
    return v;
}

static uint64_t get64(const uint8_t *p)
{
    uint64_t v = 0;
    for (unsigned i = 0; i < 8; i++)
        v |= (uint64_t)p[i] << (8u * i);
    return v;
}

/* On the wire a string must hold a NUL and be zero after it (canonical form). */
static bool wire_str_canonical(const uint8_t *p, size_t size)
{
    const uint8_t *nul = memchr(p, 0, size);
    if (nul == NULL)
        return false;
    for (const uint8_t *q = nul; q < p + size; q++)
        if (*q != 0)
            return false;
    return true;
}

/* ---- encode ---- */

gb_status_t gbp_encode(const gb_msg_t *m, uint8_t *out, size_t cap, size_t *n)
{
    if (m == NULL || out == NULL || n == NULL)
        return GB_EINVAL;
    *n = 0;

    const uint16_t type = m->u.h.type;
    const struct desc *d = desc_for(type);
    if (d == NULL)
        return GB_EINVAL;

    gb_status_t st = gbp_check(m);
    if (st != GB_OK)
        return st;

    const uint8_t *base = (const uint8_t *)&m->u;
    uint32_t flex_len = 0;
    for (size_t i = 0; i < d->nfields; i++)
        if (d->fields[i].kind == F_FLEXLEN)
            memcpy(&flex_len, base + d->fields[i].off, sizeof flex_len);

    const size_t total = gbp_wire_size(type, flex_len);
    if (total == 0 || total > UINT32_MAX)
        return GB_EINVAL;
    if (total > cap)
        return GB_EFULL;

    put16(out, (uint16_t)GB_PROTO_VERSION);
    put16(out + 2, type);
    put32(out + 4, (uint32_t)total);
    size_t pos = GBP_HDR_LEN;

    for (size_t i = 0; i < d->nfields; i++) {
        const struct field *f = &d->fields[i];
        for (size_t k = 0; k < f->count; k++) {
            const uint8_t *src = base + f->off + k * f->size;
            switch (f->kind) {
            case F_U16: {
                uint16_t v;
                memcpy(&v, src, sizeof v);
                put16(out + pos, v);
                pos += 2;
                break;
            }
            case F_U32:
            case F_I32:
            case F_FLEXLEN: {
                uint32_t v; /* int32_t is encoded as its two's-complement bits */
                memcpy(&v, src, sizeof v);
                put32(out + pos, v);
                pos += 4;
                break;
            }
            case F_U64: {
                uint64_t v;
                memcpy(&v, src, sizeof v);
                put64(out + pos, v);
                pos += 8;
                break;
            }
            case F_BYTES:
                memcpy(out + pos, src, f->size);
                pos += f->size;
                break;
            case F_STR: {
                const uint8_t *nul = memchr(src, 0, f->size);
                if (nul == NULL)
                    return GB_EINVAL;
                const size_t len = (size_t)(nul - src);
                memcpy(out + pos, src, len);
                memset(out + pos + len, 0, f->size - len); /* canonical padding */
                pos += f->size;
                break;
            }
            case F_FLEXDATA:
                memcpy(out + pos, src, flex_len);
                pos += flex_len;
                break;
            default:
                return GB_EINVAL;
            }
        }
    }
    *n = pos;
    return GB_OK;
}

/* ---- decode ---- */

gb_status_t gbp_peek(const uint8_t *in, size_t n, gb_hdr_t *h)
{
    if (in == NULL || h == NULL)
        return GB_EINVAL;
    memset(h, 0, sizeof *h);
    if (n < GBP_HDR_LEN)
        return GB_EINVAL; /* step 1 */
    h->version = get16(in);
    h->type = get16(in + 2);
    h->len = get32(in + 4);
    if ((size_t)h->len != n)
        return GB_EINVAL; /* step 1 */
    if (h->version != GB_PROTO_VERSION)
        return GB_EVERSION; /* step 2 */
    return GB_OK;
}

gb_status_t gbp_check_size(const uint8_t *in, size_t n)
{
    gb_hdr_t h;
    gb_status_t st = gbp_peek(in, n, &h);
    if (st != GB_OK)
        return st;
    const struct desc *d = desc_for(h.type);
    if (d == NULL)
        return GB_EINVAL;
    bool flex;
    const size_t fixed = GBP_HDR_LEN + fixed_body_size(d, &flex);
    if (!flex)
        return n == fixed ? GB_OK : GB_EINVAL;
    if (n < fixed)
        return GB_EINVAL;
    /* find the wire offset of the FLEXLEN field by walking the descriptor */
    size_t pos = GBP_HDR_LEN;
    for (size_t i = 0; i < d->nfields; i++) {
        const struct field *f = &d->fields[i];
        if (f->kind == F_FLEXLEN) {
            const uint32_t val_len = get32(in + pos);
            return (val_len <= GB_MAX_REC && n == fixed + val_len) ? GB_OK : GB_EINVAL;
        }
        if (f->kind != F_FLEXDATA)
            pos += f->size * f->count;
    }
    return GB_EINVAL; /* flex data without a length field: broken descriptor */
}

static gb_status_t decode_body(const struct desc *d, const uint8_t *in, size_t n, uint8_t *base)
{
    bool flex;
    const size_t fixed = GBP_HDR_LEN + fixed_body_size(d, &flex);
    if (flex ? n < fixed : n != fixed)
        return GB_EINVAL; /* step 1: size for this type */

    size_t pos = GBP_HDR_LEN;
    uint32_t flex_len = 0;
    for (size_t i = 0; i < d->nfields; i++) {
        const struct field *f = &d->fields[i];
        for (size_t k = 0; k < f->count; k++) {
            uint8_t *dst = base + f->off + k * f->size;
            switch (f->kind) {
            case F_U16: {
                uint16_t v = get16(in + pos);
                memcpy(dst, &v, sizeof v);
                pos += 2;
                break;
            }
            case F_U32:
            case F_I32: {
                uint32_t v = get32(in + pos);
                memcpy(dst, &v, sizeof v);
                pos += 4;
                break;
            }
            case F_FLEXLEN:
                flex_len = get32(in + pos);
                if (flex_len > GB_MAX_REC || n != fixed + flex_len)
                    return GB_EINVAL;
                memcpy(dst, &flex_len, sizeof flex_len);
                pos += 4;
                break;
            case F_U64: {
                uint64_t v = get64(in + pos);
                memcpy(dst, &v, sizeof v);
                pos += 8;
                break;
            }
            case F_BYTES:
                memcpy(dst, in + pos, f->size);
                pos += f->size;
                break;
            case F_STR:
                if (!wire_str_canonical(in + pos, f->size))
                    return GB_EINVAL; /* step 5: missing NUL or junk after it */
                memcpy(dst, in + pos, f->size);
                pos += f->size;
                break;
            case F_FLEXDATA:
                memcpy(dst, in + pos, flex_len);
                pos += flex_len;
                break;
            default:
                return GB_EINVAL;
            }
        }
    }
    return pos == n ? GB_OK : GB_EINVAL;
}

gb_status_t gbp_decode(const uint8_t *in, size_t n, gb_msg_t *m)
{
    if (m == NULL)
        return GB_EINVAL;
    memset(m, 0, sizeof *m);

    gb_hdr_t h;
    gb_status_t st = gbp_peek(in, n, &h);
    if (st != GB_OK)
        return st;

    const struct desc *d = desc_for(h.type);
    if (d == NULL)
        return GB_EINVAL;

    m->u.h = h;
    st = decode_body(d, in, n, (uint8_t *)&m->u);
    if (st == GB_OK)
        st = gbp_check(m);
    if (st != GB_OK)
        memset(m, 0, sizeof *m);
    return st;
}

gb_status_t gbp_selfcheck(void)
{
    for (unsigned t = 1; t < GB_MT_COUNT; t++) {
        const struct desc *d = &descs[t];
        bool seen_len = false;
        if (d->name == NULL)
            return GB_EINVAL; /* a type id with no descriptor */
        for (size_t i = 0; i < d->nfields; i++) {
            const struct field *f = &d->fields[i];
            if (f->size == 0u || f->count == 0u)
                return GB_EINVAL;
            if (f->kind == F_FLEXLEN) {
                if (seen_len || f->count != 1u)
                    return GB_EINVAL;
                seen_len = true;
            }
            /* flex data must be last and follow its length */
            if (f->kind == F_FLEXDATA && (!seen_len || i + 1u != d->nfields || f->count != 1u))
                return GB_EINVAL;
        }
        if (seen_len && (d->nfields == 0u || d->fields[d->nfields - 1u].kind != F_FLEXDATA))
            return GB_EINVAL;
    }
    return GB_OK;
}
