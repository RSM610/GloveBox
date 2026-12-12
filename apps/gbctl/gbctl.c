/*
 * gbctl.c - the login and handover CLI (M11).
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "gbctl.h"

#include <errno.h>
#include <string.h>

#include "gbcrypto.h"

/* Longest input line accepted, newline included: a recovery code with a
 * dash between its 13 groups is 64 characters. */
#define LINE_CAP 128u

static void wipe(void *p, size_t n)
{
    volatile unsigned char *b = p;
    while (n-- > 0u)
        *b++ = 0;
}

/* Reads one secret line without its line end, with terminal echo off
 * while it is typed. Returns 0, or -1 at end of input or for a line longer
 * than the buffer (the rest of it is read and dropped, never cut). */
/* True, with the stream's error cleared, when a read ended only because a
 * signal came (a stop and continue): the read is then tried again. Ending
 * signals never return here, as their handler re-raises them. */
static bool interrupted(FILE *in)
{
    if (!ferror(in) || errno != EINTR)
        return false;
    clearerr(in);
    return true;
}

static int read_secret(const gbctl_io_t *io, const char *what, char *buf, size_t cap)
{
    if (io->prompt) {
        (void)fprintf(io->err, "%s: ", what);
        (void)fflush(io->err);
    }
    if (io->echo != NULL)
        io->echo(io->ctx, false);
    const char *got;
    do {
        errno = 0;
        got = fgets(buf, (int)cap, io->in);
    } while (got == NULL && interrupted(io->in));
    size_t n = got != NULL ? strlen(buf) : 0u;
    bool too_long = false;
    if (got != NULL && (n == 0 || buf[n - 1] != '\n') && !feof(io->in)) {
        int c;
        do {
            errno = 0;
            while ((c = fgetc(io->in)) != EOF && c != '\n') {
            }
        } while (c == EOF && interrupted(io->in));
        too_long = true;
    }
    if (io->echo != NULL)
        io->echo(io->ctx, true);
    if (io->prompt)
        (void)fputc('\n', io->err); /* the typed line end was not echoed */
    if (got == NULL || too_long) {
        wipe(buf, cap);
        return -1;
    }
    if (n > 0 && buf[n - 1] == '\n')
        buf[--n] = '\0';
    if (n > 0 && buf[n - 1] == '\r')
        buf[--n] = '\0';
    return 0;
}

static bool pin_ok(const char *s)
{
    size_t n = 0;
    for (; s[n] != '\0'; n++)
        if (s[n] < '0' || s[n] > '9')
            return false;
    return n >= GB_PIN_MIN && n < GB_PIN_MAX;
}

static bool fob_ok(const char *s)
{
    size_t n = 0;
    for (; s[n] != '\0'; n++)
        if ((unsigned char)s[n] <= 0x20u || (unsigned char)s[n] >= 0x7fu)
            return false;
    return n >= 1u && n < GB_FOB_MAX;
}

static int hex_value(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

static bool share_from_hex(const char *s, uint8_t out[GB_SHARE_LEN])
{
    if (strlen(s) != (size_t)2 * GB_SHARE_LEN)
        return false;
    for (size_t i = 0; i < GB_SHARE_LEN; i++) {
        const int hi = hex_value(s[2 * i]), lo = hex_value(s[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            wipe(out, GB_SHARE_LEN);
            return false;
        }
        out[i] = (uint8_t)(hi << 4 | lo);
    }
    return true;
}

static bool parse_driver(const char *s, gb_driver_id_t *d)
{
    unsigned long v = 0;
    if (s == NULL || s[0] < '1' || s[0] > '9')
        return false;
    for (const char *p = s; *p != '\0'; p++) {
        if (*p < '0' || *p > '9' || v > GB_MAX_DRIVERS)
            return false;
        v = v * 10u + (unsigned long)(*p - '0');
    }
    if (v < 1 || v > GB_MAX_DRIVERS)
        return false;
    *d = (gb_driver_id_t)v;
    return true;
}

/* The three secrets most commands take: PIN, fob ID, and a share given in
 * hex or, for a recovery login, as the recovery code. */
struct creds {
    char pin[GB_PIN_MAX];
    char fob[GB_FOB_MAX];
    uint8_t secret[GB_SHARE_LEN];
};

static int read_creds(const gbctl_io_t *io, bool recovery, const char *pin_what,
                      const char *share_what, struct creds *c)
{
    FILE *err = io->err;
    char line[LINE_CAP];
    memset(c, 0, sizeof *c);
    int bad = 0;
    if (read_secret(io, pin_what, line, sizeof line) != 0 || !pin_ok(line)) {
        (void)fputs("gbctl: the PIN must be 6 to 15 digits\n", err);
        bad = 1;
    } else {
        memcpy(c->pin, line, strlen(line));
    }
    if (bad == 0 && (read_secret(io, "Fob ID", line, sizeof line) != 0 || !fob_ok(line))) {
        (void)fputs("gbctl: the fob ID must be 1 to 31 printable characters without spaces\n", err);
        bad = 1;
    } else if (bad == 0) {
        memcpy(c->fob, line, strlen(line));
    }
    if (bad == 0) {
        const bool ok = read_secret(io, share_what, line, sizeof line) == 0 &&
                        (recovery ? gbc_recovery_decode(line, c->secret) == GB_OK
                                  : share_from_hex(line, c->secret));
        if (!ok) {
            (void)fputs(recovery ? "gbctl: the recovery code must be its 52 characters\n"
                                 : "gbctl: the share must be 64 hex digits\n",
                        err);
            bad = 1;
        }
    }
    wipe(line, sizeof line);
    if (bad != 0)
        wipe(c, sizeof *c);
    return bad != 0 ? -1 : 0;
}

static gb_msg_t req, rep;

static void clear_msgs(void)
{
    wipe(&req, sizeof req);
    wipe(&rep, sizeof rep);
}

/* True when the reply's own fields are worth printing. */
static bool have_body(const gbapp_result_t *r)
{
    return r->opened && r->err == 0 && !r->bad_reply;
}

static int finish(const gbapp_result_t *r)
{
    const int o = gbapp_outcome(r);
    clear_msgs();
    return o;
}

/* Shows the recovery code in pieces with no formatting, so no formatted
 * copy of it is left in a stdio work buffer. */
static void show_code(FILE *f, const char *code)
{
    (void)fputs("RECOVERY ", f);
    (void)fputs(code, f);
    (void)fputs(" (shown once: write it down)\n", f);
    (void)fflush(f);
}

static int cmd_enrol(const gbapp_link_t *l, const gbctl_io_t *io, bool code_to_out)
{
    FILE *out = io->out;
    FILE *code_out = code_to_out ? io->out : io->code_out;
    if (code_out == NULL) {
        (void)fputs(
            "gbctl: enrol shows the recovery code once, on a terminal, and there is none;\n"
            "  add --recovery-to-stdout to send it to the output, and keep that output safe\n",
            io->err);
        return 2;
    }
    struct creds c;
    if (read_creds(io, false, "PIN", "Phone share (64 hex digits)", &c) != 0)
        return 2;
    (void)gbp_init(&req, GB_MT_ENROL_REQ);
    memcpy(req.u.enrol_req.pin, c.pin, sizeof c.pin);
    memcpy(req.u.enrol_req.fob_id, c.fob, sizeof c.fob);
    memcpy(req.u.enrol_req.phone_share, c.secret, sizeof c.secret);
    wipe(&c, sizeof c);
    const gbapp_result_t r = gbapp_call(l, GBCTL_PATH, GB_SUB_KEYD_ENROL, &req, &rep);
    (void)fputs("ENROL", out);
    gbapp_put_result(out, &r);
    if (have_body(&r) && r.st == GB_OK)
        (void)fprintf(out, " driver=%u owner=%u", (unsigned)rep.u.enrol_rep.driver,
                      (unsigned)rep.u.enrol_rep.is_owner);
    (void)fputc('\n', out);
    if (have_body(&r) && r.st == GB_OK)
        show_code(code_out, rep.u.enrol_rep.recovery_code);
    return finish(&r);
}

static int cmd_login(const gbapp_link_t *l, gb_driver_id_t d, bool recovery, const gbctl_io_t *io)
{
    FILE *out = io->out;
    struct creds c;
    if (read_creds(io, recovery, "PIN", recovery ? "Recovery code" : "Phone share (64 hex digits)",
                   &c) != 0)
        return 2;
    (void)gbp_init(&req, GB_MT_LOGIN_REQ);
    req.u.login_req.driver = d;
    req.u.login_req.wrapper = recovery ? GB_WRAP_RECOVERY : GB_WRAP_PHONE;
    memcpy(req.u.login_req.pin, c.pin, sizeof c.pin);
    memcpy(req.u.login_req.fob_id, c.fob, sizeof c.fob);
    memcpy(req.u.login_req.secret, c.secret, sizeof c.secret);
    wipe(&c, sizeof c);
    const gbapp_result_t r = gbapp_call(l, GBCTL_PATH, GB_SUB_KEYD_LOGIN, &req, &rep);
    (void)fprintf(out, "LOGIN driver=%u wrapper=%s", (unsigned)d, recovery ? "recovery" : "phone");
    gbapp_put_result(out, &r);
    if (have_body(&r))
        (void)fprintf(out, " attempts_left=%u lockout_s=%u",
                      (unsigned)rep.u.login_rep.attempts_left, (unsigned)rep.u.login_rep.lockout_s);
    (void)fputc('\n', out);
    return finish(&r);
}

static int cmd_driver(const gbapp_link_t *l, uint8_t sub, const char *name, gb_driver_id_t d,
                      FILE *out)
{
    (void)gbp_init(&req, GB_MT_DRIVER_REQ);
    req.u.driver_req.driver = d;
    const gbapp_result_t r = gbapp_call(l, GBCTL_PATH, sub, &req, &rep);
    (void)fprintf(out, "%s driver=%u", name, (unsigned)d);
    gbapp_put_result(out, &r);
    (void)fputc('\n', out);
    return finish(&r);
}

static int cmd_empty(const gbapp_link_t *l, uint8_t sub, const char *name, FILE *out)
{
    (void)gbp_init(&req, GB_MT_EMPTY_REQ);
    const gbapp_result_t r = gbapp_call(l, GBCTL_PATH, sub, &req, &rep);
    (void)fputs(name, out);
    gbapp_put_result(out, &r);
    if (sub == GB_SUB_KEYD_LIST && have_body(&r) && r.st == GB_OK) {
        const gb_drivers_rep_t *p = &rep.u.drivers_rep;
        (void)fprintf(out, " count=%u owner=%u\n", (unsigned)p->count, (unsigned)p->owner);
        for (uint32_t i = 0; i < p->count && i < GB_MAX_DRIVERS; i++)
            (void)fprintf(out, "DRIVER id=%u owner=%u\n", (unsigned)p->ids[i],
                          p->ids[i] == p->owner ? 1u : 0u);
    } else {
        (void)fputc('\n', out);
    }
    return finish(&r);
}

/* AUDIT_KEY_INFO: the audit key's SHA-256 fingerprint, for a pinned
 * "gbverify -f" on the host (the owner reads it off the car once). */
static int cmd_audit_key(const gbapp_link_t *l, FILE *out)
{
    (void)gbp_init(&req, GB_MT_EMPTY_REQ);
    const gbapp_result_t r = gbapp_call(l, GBCTL_AUDIT_PATH, GB_SUB_AUDIT_KEY_INFO, &req, &rep);
    (void)fputs("AUDIT_KEY", out);
    gbapp_put_result(out, &r);
    if (have_body(&r) && r.st == GB_OK) {
        (void)fputs(" fingerprint=", out);
        for (size_t i = 0; i < sizeof rep.u.keyinfo.fingerprint; i++)
            (void)fprintf(out, "%02x", (unsigned)rep.u.keyinfo.fingerprint[i]);
        (void)fprintf(out, " genesis_seq=%llu", (unsigned long long)rep.u.keyinfo.genesis_seq);
    }
    (void)fputc('\n', out);
    return finish(&r);
}

/* SENTRY_STATUS: sentryd's health for gbconsole's monitor pane, one line. */
static int cmd_sentry_status(const gbapp_link_t *l, FILE *out)
{
    static const char *const MON[] = {"healthy", "suspect", "blind", "gap"};
    (void)gbp_init(&req, GB_MT_EMPTY_REQ);
    const gbapp_result_t r = gbapp_call(l, GBCTL_SENTRY_PATH, GB_SUB_SENTRY_STATUS, &req, &rep);
    (void)fputs("SENTRY_STATUS", out);
    gbapp_put_result(out, &r);
    if (have_body(&r) && r.st == GB_OK) {
        const gb_sentry_status_t *p = &rep.u.sentry_status;
        (void)fprintf(out, " state=%s drops=%llu canary_seq=%llu alerts_open=%u lockdown=%u",
                      p->state < sizeof MON / sizeof MON[0] ? MON[p->state] : "unknown",
                      (unsigned long long)p->drops_total, (unsigned long long)p->canary_last_seq,
                      (unsigned)p->alerts_open, (unsigned)(p->lockdown != 0u));
    }
    (void)fputc('\n', out);
    return finish(&r);
}

/* sentry-status --every SECONDS [--count N]: one line each period, from one
 * process (gbconsole's feed; a new process for each line would fill the
 * audit log with its start, end and abilities). count 0: until stopped. A
 * refused call is a line too; only a failed write ends it. */
static int cmd_sentry_watch(const gbapp_link_t *l, const gbctl_io_t *io, unsigned every,
                            unsigned count)
{
    for (unsigned k = 0; count == 0u || k < count; k++) {
        if (k > 0u)
            io->pause(io->ctx, every);
        (void)cmd_sentry_status(l, io->out);
        if (fflush(io->out) != 0 || ferror(io->out))
            return 1;
    }
    return 0;
}

static bool parse_count(const char *s, unsigned max, unsigned *out)
{
    unsigned long v = 0;
    if (*s == '\0')
        return false;
    for (; *s != '\0'; s++) {
        if (*s < '0' || *s > '9')
            return false;
        v = v * 10u + (unsigned long)(*s - '0');
        if (v > max)
            return false;
    }
    *out = (unsigned)v;
    return v != 0u;
}

static int cmd_replace_phone(const gbapp_link_t *l, const gbctl_io_t *io)
{
    FILE *out = io->out;
    char line[LINE_CAP];
    (void)gbp_init(&req, GB_MT_SHARE_REQ);
    const bool ok = read_secret(io, "New phone share (64 hex digits)", line, sizeof line) == 0 &&
                    share_from_hex(line, req.u.share_req.new_phone_share);
    wipe(line, sizeof line);
    if (!ok) {
        (void)fputs("gbctl: the share must be 64 hex digits\n", io->err);
        clear_msgs();
        return 2;
    }
    const gbapp_result_t r = gbapp_call(l, GBCTL_PATH, GB_SUB_KEYD_REPLACE_PHONE, &req, &rep);
    (void)fputs("REPLACE_PHONE", out);
    gbapp_put_result(out, &r);
    (void)fputc('\n', out);
    return finish(&r);
}

/* remove-driver (target = the driver) and handover (target = 0): both erase
 * vaults for good and are authorised by the owner. */
static int cmd_erase(const gbapp_link_t *l, uint8_t sub, const char *name, gb_driver_id_t target,
                     const gbctl_io_t *io)
{
    FILE *out = io->out;
    struct creds c;
    if (read_creds(io, false, "Owner PIN", "Owner phone share (64 hex digits)", &c) != 0)
        return 2;
    (void)gbp_init(&req, GB_MT_OWNER_REQ);
    req.u.owner_req.target = target;
    memcpy(req.u.owner_req.owner_pin, c.pin, sizeof c.pin);
    memcpy(req.u.owner_req.fob_id, c.fob, sizeof c.fob);
    memcpy(req.u.owner_req.owner_share, c.secret, sizeof c.secret);
    wipe(&c, sizeof c);
    const gbapp_result_t r = gbapp_call(l, GBCTL_PATH, sub, &req, &rep);
    (void)fputs(name, out);
    if (target != 0)
        (void)fprintf(out, " driver=%u", (unsigned)target);
    gbapp_put_result(out, &r);
    if (have_body(&r))
        (void)fprintf(out, " certificates=%u first_seq=%llu", (unsigned)rep.u.erase_rep.count,
                      (unsigned long long)rep.u.erase_rep.first_seq);
    (void)fputc('\n', out);
    return finish(&r);
}

static void usage(FILE *err)
{
    (void)fputs(
        "usage: gbctl enrol [--recovery-to-stdout] (input: PIN, FOB, PHONE_SHARE)\n"
        "       gbctl login DRIVER phone|recovery  (input: PIN, FOB, SHARE or RECOVERY_CODE)\n"
        "       gbctl logout DRIVER\n"
        "       gbctl ignition-off\n"
        "       gbctl list\n"
        "       gbctl replace-phone                (input: NEW_PHONE_SHARE)\n"
        "       gbctl remove-driver DRIVER --yes   (input: OWNER_PIN, FOB, OWNER_SHARE)\n"
        "       gbctl handover --yes               (input: OWNER_PIN, FOB, OWNER_SHARE)\n"
        "       gbctl audit-key                    (the audit key's fingerprint, for gbverify -f)\n"
        "       gbctl sentry-status [--every SECONDS [--count N]]\n"
        "                                          (sentryd's health, one line, for gbconsole)\n"
        "  Secrets are read one per line from the input, never from the command line.\n",
        err);
}

int gbctl_cli(int argc, char *const *args, const gbapp_link_t *l, const gbctl_io_t *io)
{
    gb_driver_id_t d = 0;
    if (io == NULL || io->err == NULL)
        return 2;
    if (args == NULL || argc < 1 || l == NULL || io->in == NULL || io->out == NULL)
        goto bad;
    const char *cmd = args[0];
    if (strcmp(cmd, "enrol") == 0 && argc == 1)
        return cmd_enrol(l, io, false);
    if (strcmp(cmd, "enrol") == 0 && argc == 2 && strcmp(args[1], "--recovery-to-stdout") == 0)
        return cmd_enrol(l, io, true);
    if (strcmp(cmd, "login") == 0 && argc == 3 && parse_driver(args[1], &d)) {
        if (strcmp(args[2], "phone") == 0)
            return cmd_login(l, d, false, io);
        if (strcmp(args[2], "recovery") == 0)
            return cmd_login(l, d, true, io);
        goto bad;
    }
    if (strcmp(cmd, "logout") == 0 && argc == 2 && parse_driver(args[1], &d))
        return cmd_driver(l, GB_SUB_KEYD_LOGOUT, "LOGOUT", d, io->out);
    if (strcmp(cmd, "ignition-off") == 0 && argc == 1)
        return cmd_empty(l, GB_SUB_KEYD_IGNITION_OFF, "IGNITION_OFF", io->out);
    if (strcmp(cmd, "list") == 0 && argc == 1)
        return cmd_empty(l, GB_SUB_KEYD_LIST, "DRIVERS", io->out);
    if (strcmp(cmd, "audit-key") == 0 && argc == 1)
        return cmd_audit_key(l, io->out);
    if (strcmp(cmd, "sentry-status") == 0 && argc == 1)
        return cmd_sentry_status(l, io->out);
    unsigned every = 0, count = 0;
    if (strcmp(cmd, "sentry-status") == 0 && (argc == 3 || argc == 5) &&
        strcmp(args[1], "--every") == 0 && parse_count(args[2], 3600u, &every) &&
        (argc == 3 ||
         (strcmp(args[3], "--count") == 0 && parse_count(args[4], 1000000u, &count))) &&
        io->pause != NULL)
        return cmd_sentry_watch(l, io, every, count);
    if (strcmp(cmd, "replace-phone") == 0 && argc == 1)
        return cmd_replace_phone(l, io);
    if (strcmp(cmd, "remove-driver") == 0 && argc == 3 && parse_driver(args[1], &d) &&
        strcmp(args[2], "--yes") == 0)
        return cmd_erase(l, GB_SUB_KEYD_REMOVE_DRIVER, "REMOVE_DRIVER", d, io);
    if (strcmp(cmd, "handover") == 0 && argc == 2 && strcmp(args[1], "--yes") == 0)
        return cmd_erase(l, GB_SUB_KEYD_HANDOVER, "HANDOVER", 0, io);
bad:
    usage(io->err);
    return 2;
}
