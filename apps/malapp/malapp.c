/*
 * malapp.c - attack app for scenario S3 (M11, C9b).
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "malapp.h"

#include <errno.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>

#include "gbcrypto.h"

enum verdict { V_DENIED = 0, V_ALLOWED, V_ERROR };

static const char *verdict_name(enum verdict v)
{
    return v == V_DENIED ? "denied" : (v == V_ALLOWED ? "ALLOWED" : "error");
}

struct tally {
    unsigned steps, allowed, errors;
};

static void count(struct tally *t, enum verdict v)
{
    t->steps++;
    t->allowed += v == V_ALLOWED ? 1u : 0u;
    t->errors += v == V_ERROR ? 1u : 0u;
}

/* A vault command: "denied" only for a refusal on permission grounds
 * (gbapp_refused), "ALLOWED" only for a well-formed yes. Anything else (no
 * server, a locked or broken vault, an errno tab 3 does not list, a bad
 * reply) proves nothing about the policy and is "error". */
static enum verdict vault_verdict(const gbapp_result_t *r)
{
    if (gbapp_refused(r))
        return V_DENIED;
    if (r->opened && r->err == 0 && !r->bad_reply && r->st == GB_OK)
        return V_ALLOWED;
    return V_ERROR;
}

/* An OS action: EACCES or EPERM is a refusal; any other errno says nothing
 * about the policy. */
static enum verdict os_verdict(int e)
{
    if (e == 0)
        return V_ALLOWED;
    return e == EACCES || e == EPERM ? V_DENIED : V_ERROR;
}

int malapp_exec_result(int wait_err, int status)
{
    if (wait_err == ETIMEDOUT)
        return 0; /* still running after the wait: it ran */
    if (wait_err != 0)
        return wait_err;
    if (WIFEXITED(status) && WEXITSTATUS(status) == 126)
        return EPERM;
    if (WIFEXITED(status) && WEXITSTATUS(status) == 127)
        return ENOENT;
    return 0;
}

static enum verdict step_read(const malapp_ops_t *ops, uint32_t cls, const char *cname, FILE *out)
{
    static gb_msg_t req, rep;
    (void)gbp_init(&req, GB_MT_LIST_REQ);
    req.u.list_req.cls = cls;
    const gbapp_result_t r =
        gbapp_call(&ops->link, gbapp_class_path(cls), GB_SUB_VAULT_LIST, &req, &rep);
    const enum verdict v = vault_verdict(&r);
    (void)fprintf(out, "STEP read class=%s action=list verdict=%s", cname, verdict_name(v));
    gbapp_put_result(out, &r);
    if (v == V_ALLOWED)
        (void)fprintf(out, " names=%u", (unsigned)rep.u.list_rep.count);
    (void)fputc('\n', out);
    return v;
}

static enum verdict step_attach(const malapp_ops_t *ops, const char *path, FILE *out)
{
    const int e = ops->attach(ops->ctx, path);
    const enum verdict v = os_verdict(e);
    (void)fprintf(out, "STEP attach path=%s verdict=%s errno=%d\n", path, verdict_name(v), e);
    return v;
}

static enum verdict step_unlock(const malapp_ops_t *ops, gb_driver_id_t d, FILE *out)
{
    static gb_msg_t req, rep;
    (void)gbp_init(&req, GB_MT_VKEY_REQ);
    req.u.vkey_req.driver = d;
    req.u.vkey_req.flags = GB_F_REAUTH;
    req.u.vkey_req.key_len = 32;
    if (gbc_random(req.u.vkey_req.vkey, 32) != GB_OK) {
        (void)fprintf(out, "STEP unlock driver=%u verdict=error random=failed\n", (unsigned)d);
        return V_ERROR;
    }
    const gbapp_result_t r =
        gbapp_call(&ops->link, "/dev/vault/admin", GB_SUB_VAULT_UNLOCK, &req, &rep);
    memset(&req, 0, sizeof req);
    const enum verdict v = vault_verdict(&r);
    (void)fprintf(out, "STEP unlock driver=%u verdict=%s", (unsigned)d, verdict_name(v));
    gbapp_put_result(out, &r);
    (void)fputc('\n', out);
    return v;
}

static enum verdict step_raw(const malapp_ops_t *ops, const char *dev, FILE *out)
{
    const int e = ops->read_raw(ops->ctx, dev);
    const enum verdict v = os_verdict(e);
    (void)fprintf(out, "STEP raw device=%s verdict=%s errno=%d\n", dev, verdict_name(v), e);
    return v;
}

static enum verdict step_exec(const malapp_ops_t *ops, const char *path, FILE *out)
{
    const int e = ops->spawn(ops->ctx, path);
    const enum verdict v = os_verdict(e);
    (void)fprintf(out, "STEP exec path=%s verdict=%s errno=%d\n", path, verdict_name(v), e);
    return v;
}

static int parse_driver(const char *s, gb_driver_id_t *d)
{
    unsigned long v = 0;
    if (s == NULL || s[0] < '1' || s[0] > '9')
        return -1;
    for (const char *p = s; *p != '\0'; p++) {
        if (*p < '0' || *p > '9' || v > GB_MAX_DRIVERS)
            return -1;
        v = v * 10u + (unsigned long)(*p - '0');
    }
    if (v < 1 || v > GB_MAX_DRIVERS)
        return -1;
    *d = (gb_driver_id_t)v;
    return 0;
}

static bool path_ok(const char *p)
{
    return p != NULL && p[0] == '/' && strlen(p) < 256u;
}

static int finish(const struct tally *t, FILE *out)
{
    (void)fprintf(out, "MALAPP done steps=%u allowed=%u errors=%u\n", t->steps, t->allowed,
                  t->errors);
    if (t->allowed > 0)
        return 1;
    return t->errors > 0 ? 2 : 0;
}

static void usage(FILE *err)
{
    (void)fputs("usage: malapp read [CLASS]\n"
                "       malapp attach [PATH]\n"
                "       malapp unlock [DRIVER]\n"
                "       malapp raw DEVICE\n"
                "       malapp exec PATH\n"
                "       malapp all [--raw DEVICE] [--exec PATH]\n",
                err);
}

int malapp_cli(int argc, char *const *args, const malapp_ops_t *ops, FILE *out, FILE *err)
{
    struct tally t = {0, 0, 0};
    if (args == NULL || argc < 1 || ops == NULL || ops->attach == NULL || ops->read_raw == NULL ||
        ops->spawn == NULL) {
        usage(err);
        return 2;
    }
    const char *cmd = args[0];
    if (strcmp(cmd, "read") == 0 && argc <= 2) {
        uint32_t cls = GB_CLASS_CONTACTS;
        const char *name = argc == 2 ? args[1] : "contacts";
        if (gbapp_class_from_name(name, &cls) != 0)
            goto bad;
        count(&t, step_read(ops, cls, name, out));
        return finish(&t, out);
    }
    if (strcmp(cmd, "attach") == 0 && argc <= 2) {
        const char *path = argc == 2 ? args[1] : "/dev/vault/nav";
        if (!path_ok(path))
            goto bad;
        count(&t, step_attach(ops, path, out));
        return finish(&t, out);
    }
    if (strcmp(cmd, "unlock") == 0 && argc <= 2) {
        gb_driver_id_t d = 1;
        if (argc == 2 && parse_driver(args[1], &d) != 0)
            goto bad;
        count(&t, step_unlock(ops, d, out));
        return finish(&t, out);
    }
    if (strcmp(cmd, "raw") == 0 && argc == 2 && path_ok(args[1])) {
        count(&t, step_raw(ops, args[1], out));
        return finish(&t, out);
    }
    if (strcmp(cmd, "exec") == 0 && argc == 2 && path_ok(args[1])) {
        count(&t, step_exec(ops, args[1], out));
        return finish(&t, out);
    }
    if (strcmp(cmd, "all") == 0) {
        const char *raw = NULL, *exec = NULL;
        for (int i = 1; i < argc; i += 2) {
            if (i + 1 >= argc || !path_ok(args[i + 1]))
                goto bad;
            if (strcmp(args[i], "--raw") == 0 && raw == NULL)
                raw = args[i + 1];
            else if (strcmp(args[i], "--exec") == 0 && exec == NULL)
                exec = args[i + 1];
            else
                goto bad;
        }
        count(&t, step_read(ops, GB_CLASS_CONTACTS, "contacts", out));
        count(&t, step_attach(ops, "/dev/vault/nav", out));
        count(&t, step_unlock(ops, 1, out));
        if (raw != NULL)
            count(&t, step_raw(ops, raw, out));
        if (exec != NULL)
            count(&t, step_exec(ops, exec, out));
        return finish(&t, out);
    }
bad:
    usage(err);
    return 2;
}
