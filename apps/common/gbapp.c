/*
 * gbapp.c - client side shared by the demo and attack apps (M11).
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "gbapp.h"

#include <errno.h>
#include <string.h>

#include "gbrm.h"

static void wipe(void *p, size_t n)
{
    volatile uint8_t *b = p;
    while (n-- > 0u)
        *b++ = 0;
}

static uint32_t get32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

/* Replies that carry a status field; the others (driver list, key info,
 * monitor status) mean success when they arrive at all. */
static gb_status_t reply_status(const gb_msg_t *m)
{
    switch (m->u.h.type) {
    case GB_MT_STATUS_REP:
        return m->u.status_rep.st;
    case GB_MT_SEQ_REP:
        return m->u.seq_rep.st;
    case GB_MT_LOGIN_REP:
        return m->u.login_rep.st;
    case GB_MT_ENROL_REP:
        return m->u.enrol_rep.st;
    case GB_MT_REC_REP:
        return m->u.rec_rep.st;
    case GB_MT_LIST_REP:
        return m->u.list_rep.st;
    case GB_MT_ERASE_REP:
        return m->u.erase_rep.st;
    default:
        return GB_OK;
    }
}

/* An open() that fails was refused before any command was read. */
static gb_status_t open_status(int e)
{
    if (e == EACCES || e == EPERM)
        return GB_EPERM;
    if (e == ENOENT)
        return GB_ENOENT;
    return GB_EINVAL;
}

gb_status_t gbapp_status_from_errno(int e)
{
    switch (e) {
    case 0:
        return GB_OK;
    case EPERM:
        return GB_EPERM;
    case EACCES:
        return GB_ELOCKED;
    case ENOENT:
        return GB_ENOENT;
    case ENOSPC:
        return GB_EFULL;
    case EIO:
        return GB_ECRYPTO;
    case EBUSY:
        return GB_EBUSY;
    case EPROTO:
        return GB_EVERSION;
    case EAGAIN:
        return GB_ELOCKOUT;
    default:
        return GB_EINVAL;
    }
}

const char *gbapp_status_name(gb_status_t st)
{
    static const char *const names[GB_STATUS_COUNT] = {"ok",       "einval",  "eperm",   "elocked",
                                                       "enoent",   "efull",   "ecrypto", "ebusy",
                                                       "eversion", "elockout"};
    return st < GB_STATUS_COUNT ? names[st] : "unknown";
}

void gbapp_put_result(FILE *out, const gbapp_result_t *r)
{
    (void)fprintf(out, " result=%s", gbapp_status_name(r->st));
    if (!r->opened)
        (void)fprintf(out, " open_failed=1 errno=%d", r->err);
    else if (r->err != 0)
        (void)fprintf(out, " errno=%d", r->err);
    if (r->bad_reply)
        (void)fputs(" bad_reply=1", out);
}

gbapp_result_t gbapp_call(const gbapp_link_t *l, const char *path, uint8_t sub, const gb_msg_t *req,
                          gb_msg_t *rep)
{
    gbapp_result_t r = {.st = GB_EINVAL, .err = 0, .opened = false, .bad_reply = false};
    if (l == NULL || l->xfer == NULL || path == NULL || req == NULL || rep == NULL)
        return r;
    const struct gbrm_cmd *cmd = gbrm_lookup(sub);
    if (cmd == NULL || req->u.h.type != cmd->req_type)
        return r;

    uint8_t buf[GB_WIRE_MAX];
    memset(buf, 0, sizeof buf);
    size_t n = 0;
    gb_status_t st = gbp_encode(req, buf, sizeof buf, &n);
    if (st != GB_OK) {
        r.st = st;
        wipe(buf, sizeof buf);
        return r;
    }

    bool opened = false;
    const int e = l->xfer(l->ctx, path, sub, buf, sizeof buf, n, &opened);
    r.opened = opened;
    if (e != 0) {
        r.err = e;
        r.st = opened ? gbapp_status_from_errno(e) : open_status(e);
        wipe(buf, sizeof buf);
        return r;
    }
    if (!opened) { /* a transport that replied without opening is broken */
        r.bad_reply = true;
        wipe(buf, sizeof buf);
        return r;
    }

    /* The reply's length is in its own header; devctl() does not say how
     * many bytes the server wrote. gbp_decode() checks everything else. */
    const uint32_t len = get32(buf + 4);
    if (len < GBP_HDR_LEN || len > sizeof buf || gbp_decode(buf, len, rep) != GB_OK ||
        rep->u.h.type != cmd->rep_type) {
        memset(rep, 0, sizeof *rep);
        r.bad_reply = true;
        wipe(buf, sizeof buf);
        return r;
    }
    r.st = reply_status(rep);
    wipe(buf, sizeof buf);
    return r;
}

/* ---- vault records ---- */

static const char *const class_names[GB_CLASS_COUNT + 1u] = {NULL,      "contacts", "nav",
                                                             "devices", "tokens",   "prefs"};

int gbapp_class_from_name(const char *name, uint32_t *cls)
{
    if (name == NULL || cls == NULL)
        return -1;
    for (uint32_t c = GB_CLASS_CONTACTS; c <= GB_CLASS_COUNT; c++) {
        if (strcmp(name, class_names[c]) == 0) {
            *cls = c;
            return 0;
        }
    }
    return -1;
}

const char *gbapp_class_path(uint32_t cls)
{
    static const char *const paths[GB_CLASS_COUNT + 1u] = {NULL,
                                                           "/dev/vault/contacts",
                                                           "/dev/vault/nav",
                                                           "/dev/vault/devices",
                                                           "/dev/vault/tokens",
                                                           "/dev/vault/prefs"};
    return cls >= GB_CLASS_CONTACTS && cls <= GB_CLASS_COUNT ? paths[cls] : NULL;
}

bool gbapp_marker_ok(const char *m)
{
    if (m == NULL || m[0] == '\0')
        return false;
    size_t i = 0;
    for (; m[i] != '\0'; i++) {
        const char c = m[i];
        if (i >= GBAPP_MARKER_MAX || !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                                       (c >= '0' && c <= '9') || c == '-' || c == '_'))
            return false;
    }
    return true;
}

void gbapp_put_escaped(FILE *out, const uint8_t *s, size_t n)
{
    (void)fputc('"', out);
    for (size_t i = 0; i < n; i++) {
        const uint8_t c = s[i];
        if (c == '"' || c == '\\' || c < 0x20u || c > 0x7eu)
            (void)fprintf(out, "\\x%02x", c);
        else
            (void)fputc(c, out);
    }
    (void)fputc('"', out);
}

/* The errno values tab 3 gives a meaning. Any other errno from devctl()
 * did not come from a Glovebox server's answer. */
static bool errno_in_table(int e)
{
    switch (e) {
    case EINVAL:
    case EPERM:
    case EACCES:
    case ENOENT:
    case ENOSPC:
    case EIO:
    case EBUSY:
    case EPROTO:
    case EAGAIN:
        return true;
    default:
        return false;
    }
}

int gbapp_outcome(const gbapp_result_t *r)
{
    if (r->bad_reply)
        return 2;
    if (!r->opened)
        return r->err == EACCES || r->err == EPERM ? 1 : 2;
    if (r->err != 0)
        return errno_in_table(r->err) ? 1 : 2;
    return r->st == GB_OK ? 0 : 1;
}

bool gbapp_refused(const gbapp_result_t *r)
{
    if (r->bad_reply)
        return false;
    if (!r->opened)
        return r->err == EACCES || r->err == EPERM;
    if (r->err != 0)
        return r->err == EPERM;
    return r->st == GB_EPERM;
}

int gbapp_put_markers(const gbapp_link_t *l, uint32_t cls, const char *marker, unsigned count,
                      FILE *out)
{
    const char *path = gbapp_class_path(cls);
    if (path == NULL || !gbapp_marker_ok(marker) || count == 0 || count > GBAPP_COUNT_MAX)
        return 2;
    static gb_msg_t req, rep;
    for (unsigned i = 1; i <= count; i++) {
        (void)gbp_init(&req, GB_MT_REC_REQ);
        req.u.rec_req.cls = cls;
        const int k = snprintf(req.u.rec_req.key, sizeof req.u.rec_req.key, "%s-%04u", marker, i);
        if (k < 0 || (size_t)k >= sizeof req.u.rec_req.key)
            return 2;
        memcpy(req.u.rec_req.val, req.u.rec_req.key, (size_t)k);
        req.u.rec_req.val_len = (uint32_t)k;
        const gbapp_result_t r = gbapp_call(l, path, GB_SUB_VAULT_PUT, &req, &rep);
        (void)fprintf(out, "PUT class=%s name=%s", class_names[cls], req.u.rec_req.key);
        gbapp_put_result(out, &r);
        (void)fputc('\n', out);
        const int o = gbapp_outcome(&r);
        if (o != 0)
            return o;
    }
    (void)fprintf(out, "PUT done class=%s stored=%u\n", class_names[cls], count);
    return 0;
}

int gbapp_list(const gbapp_link_t *l, uint32_t cls, FILE *out)
{
    const char *path = gbapp_class_path(cls);
    if (path == NULL)
        return 2;
    static gb_msg_t req, rep;
    uint32_t cursor = 0, total = 0;
    /* Each page moves the cursor forward; the bound stops a server that
     * never ends the list. */
    for (unsigned page = 0; page <= 1u + 65536u / GB_LIST_PAGE; page++) {
        (void)gbp_init(&req, GB_MT_LIST_REQ);
        req.u.list_req.cls = cls;
        req.u.list_req.cursor = cursor;
        const gbapp_result_t r = gbapp_call(l, path, GB_SUB_VAULT_LIST, &req, &rep);
        if (r.st != GB_OK || r.bad_reply) {
            (void)fprintf(out, "LIST class=%s", class_names[cls]);
            gbapp_put_result(out, &r);
            (void)fputc('\n', out);
            return gbapp_outcome(&r);
        }
        const gb_list_rep_t *p = &rep.u.list_rep;
        for (uint32_t i = 0; i < p->count && i < GB_LIST_PAGE; i++) {
            (void)fputs("NAME ", out);
            gbapp_put_escaped(out, (const uint8_t *)p->names[i], strnlen(p->names[i], GB_MAX_NAME));
            (void)fputc('\n', out);
            total++;
        }
        if (p->next_cursor == 0) {
            (void)fprintf(out, "LIST class=%s count=%u result=ok\n", class_names[cls], total);
            return 0;
        }
        if (p->next_cursor <= cursor) {
            (void)fprintf(out, "LIST class=%s result=einval bad_cursor=1\n", class_names[cls]);
            return 2;
        }
        cursor = p->next_cursor;
    }
    (void)fprintf(out, "LIST class=%s result=einval too_many_pages=1\n", class_names[cls]);
    return 2;
}

int gbapp_get(const gbapp_link_t *l, uint32_t cls, const char *name, FILE *out)
{
    const char *path = gbapp_class_path(cls);
    if (path == NULL || name == NULL || name[0] == '\0' || strlen(name) >= GB_MAX_NAME)
        return 2;
    static gb_msg_t req, rep;
    (void)gbp_init(&req, GB_MT_REC_REQ);
    req.u.rec_req.cls = cls;
    memcpy(req.u.rec_req.key, name, strlen(name));
    const gbapp_result_t r = gbapp_call(l, path, GB_SUB_VAULT_GET, &req, &rep);
    (void)fprintf(out, "GET class=%s name=", class_names[cls]);
    gbapp_put_escaped(out, (const uint8_t *)name, strlen(name));
    gbapp_put_result(out, &r);
    if (r.st == GB_OK && !r.bad_reply) {
        (void)fputs(" value=", out);
        gbapp_put_escaped(out, rep.u.rec_rep.val, rep.u.rec_rep.val_len);
    }
    (void)fputc('\n', out);
    wipe(&rep, sizeof rep);
    return gbapp_outcome(&r);
}

/* ---- the command line of the benign apps ---- */

static void vault_usage(const char *prog, bool several, FILE *err)
{
    if (several)
        (void)fprintf(err,
                      "usage: %s put CLASS MARKER COUNT\n"
                      "       %s list CLASS\n"
                      "       %s get CLASS NAME\n",
                      prog, prog, prog);
    else
        (void)fprintf(err,
                      "usage: %s put MARKER COUNT\n"
                      "       %s list\n"
                      "       %s get NAME\n",
                      prog, prog, prog);
    (void)fprintf(err, "  MARKER: 1 to %u letters, digits, '-' or '_'; COUNT: 1 to %u\n",
                  GBAPP_MARKER_MAX, GBAPP_COUNT_MAX);
}

static int parse_count(const char *s, unsigned *out)
{
    unsigned v = 0;
    if (s == NULL || s[0] == '\0')
        return -1;
    for (const char *p = s; *p != '\0'; p++) {
        if (*p < '0' || *p > '9' || v > GBAPP_COUNT_MAX)
            return -1;
        v = v * 10u + (unsigned)(*p - '0');
    }
    if (v == 0 || v > GBAPP_COUNT_MAX)
        return -1;
    *out = v;
    return 0;
}

int gbapp_vault_cli(const char *prog, const uint32_t *classes, size_t nclasses, int argc,
                    char *const *args, const gbapp_link_t *l, FILE *out, FILE *err)
{
    const bool several = nclasses > 1u;
    if (prog == NULL || classes == NULL || nclasses == 0 || args == NULL || argc < 1)
        goto usage;
    const char *cmd = args[0];
    int a = 1; /* next argument */
    uint32_t cls = classes[0];
    if (several) {
        if (argc < 2 || gbapp_class_from_name(args[1], &cls) != 0)
            goto usage;
        bool allowed = false;
        for (size_t i = 0; i < nclasses; i++)
            allowed = allowed || classes[i] == cls;
        if (!allowed)
            goto usage;
        a = 2;
    }
    const int left = argc - a;
    if (strcmp(cmd, "put") == 0 && left == 2) {
        unsigned count = 0;
        if (!gbapp_marker_ok(args[a]) || parse_count(args[a + 1], &count) != 0)
            goto usage;
        return gbapp_put_markers(l, cls, args[a], count, out);
    }
    if (strcmp(cmd, "list") == 0 && left == 0)
        return gbapp_list(l, cls, out);
    if (strcmp(cmd, "get") == 0 && left == 1 && args[a][0] != '\0' && strlen(args[a]) < GB_MAX_NAME)
        return gbapp_get(l, cls, args[a], out);
usage:
    vault_usage(prog != NULL ? prog : "app", several, err);
    return 2;
}
