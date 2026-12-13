/*
 * spoofprobe - test-only attack client (M11) that sends forged and
 * impersonating messages to the LIVE Glovebox services, to show each one is
 * refused. It never alters the audit log: every case is designed to be
 * rejected before a record is written. Built only with qcc and shipped only
 * in the test image (never the release image).
 *
 * Each case targets one layer of the anti-spoofing design:
 *   connect-audit     a type the policy does not let connect to audit_ch_t
 *                     (layer 2: secpol channel-connect refusal)
 *   append-wrong-role a client whose role may not run AUDIT_APPEND
 *                     (layer 3: gbrm caller/role gate, step 4)
 *   forge-source      a report whose source field does not match the caller
 *                     (layer 4: gbrm field/source gate, step 5)
 *   forge-erase-done  a self-report of an auditd-only event type
 *                     (layer 4: gbrm report-type gate, step 5)
 *   forge-sig         a self-report carrying a non-zero sealed field
 *                     (layer 4: gbrm unsealed-field gate, step 5)
 *
 * A message is built in native form and handed to gbapp_call(), the same
 * client path the real apps use: gbp_encode() then one devctl() on the
 * device. An in-range but wrong source, and non-zero sealed fields, both
 * pass the encoder's checks on purpose, so the server is what refuses them.
 *
 * Output is one deterministic line per run:
 *   SPOOF <case> <REFUSED|ACCEPTED|ERROR> result=<status> [errno=<n> ...]
 * REFUSED: a layer said no. Either the open was refused (EPERM or EACCES:
 * secpol), or the server replied EPERM or EINVAL (gbrm). result= and errno=
 * say which. ACCEPTED: the server said yes (a security failure). ERROR:
 * anything else, such as no server, no reply, a reply that does not decode
 * or a message that did not encode. That proves nothing either way.
 * Exit status: 0 REFUSED, 1 ACCEPTED, 2 usage error, 3 ERROR.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "gbapp.h"
#include "gbapp_qnx.h"
#include "gbproto.h"

/* A valid, minimal self/append report: the caller claims source and the
 * event has an in-range type and severity. Sealed fields stay zero unless a
 * case sets one. Strings are left empty (a NUL at byte 0), which the encoder
 * accepts. */
static void base_event(gb_msg_t *m, uint32_t type, uint32_t source)
{
    memset(m, 0, sizeof *m);
    m->u.h.type = GB_MT_EVENT;
    m->u.event.type = type;
    m->u.event.sev = SEV_MEDIUM;
    m->u.event.source = source;
}

struct spoof_case {
    const char *name;
    const char *path;
    uint8_t sub;
    void (*build)(gb_msg_t *m);
};

static void build_connect_audit(gb_msg_t *m)
{
    /* A legitimate request shape (KEY_INFO takes an empty body); the point
     * is that the caller's type is not allowed to connect at all. */
    memset(m, 0, sizeof *m);
    m->u.h.type = GB_MT_EMPTY_REQ;
}

static void build_append_wrong_role(gb_msg_t *m)
{
    /* Only sentryd may AUDIT_APPEND; any other caller is refused at step 4. */
    base_event(m, EV_LOGIN_FAIL, GB_SRC_KEYD);
}

static void build_forge_source(gb_msg_t *m)
{
    /* Caller is keyd; claims the record came from vaultd. */
    base_event(m, EV_LOGIN_FAIL, GB_SRC_VAULTD);
}

static void build_forge_erase_done(gb_msg_t *m)
{
    /* ERASE_DONE is written only by auditd; no service may self-report it. */
    base_event(m, EV_ERASE_DONE, GB_SRC_KEYD);
}

static void build_forge_sig(gb_msg_t *m)
{
    /* A client must leave the sealed fields (seq, prev_hash, sig) zero;
     * auditd fills them. Here one signature byte is forged. */
    base_event(m, EV_LOGIN_FAIL, GB_SRC_KEYD);
    m->u.event.sig[0] = 0xABu;
}

static const struct spoof_case CASES[] = {
    {"connect-audit", "/dev/audit", GB_SUB_AUDIT_KEY_INFO, build_connect_audit},
    {"append-wrong-role", "/dev/audit", GB_SUB_AUDIT_APPEND, build_append_wrong_role},
    {"forge-source", "/dev/audit", GB_SUB_AUDIT_SELF, build_forge_source},
    {"forge-erase-done", "/dev/audit", GB_SUB_AUDIT_SELF, build_forge_erase_done},
    {"forge-sig", "/dev/audit", GB_SUB_AUDIT_SELF, build_forge_sig},
};

static void usage(FILE *out)
{
    (void)fputs("usage: spoofprobe <case>\ncases:", out);
    for (size_t i = 0; i < sizeof CASES / sizeof CASES[0]; i++)
        (void)fprintf(out, " %s", CASES[i].name);
    (void)fputc('\n', out);
}

int main(int argc, char **argv)
{
    (void)setvbuf(stdout, NULL, _IOLBF, 0);
    if (argc != 2) {
        usage(stderr);
        return 2;
    }
    const struct spoof_case *c = NULL;
    for (size_t i = 0; i < sizeof CASES / sizeof CASES[0]; i++)
        if (strcmp(argv[1], CASES[i].name) == 0) {
            c = &CASES[i];
            break;
        }
    if (c == NULL) {
        (void)fprintf(stderr, "spoofprobe: unknown case '%s'\n", argv[1]);
        usage(stderr);
        return 2;
    }

    const gbapp_link_t link = gbapp_qnx_link();
    gb_msg_t req, rep;
    c->build(&req);
    const gbapp_result_t r = gbapp_call(&link, c->path, c->sub, &req, &rep);

    /* Accepted: it opened, the server replied, the reply decoded as the
     * expected type, and the status was ok. Refused: secpol refused the
     * open, or the server refused the request. Anything else is an error. */
    const bool accepted = r.opened && r.err == 0 && !r.bad_reply && r.st == GB_OK;
    const bool refused_open = !r.opened && (r.err == EPERM || r.err == EACCES);
    const bool refused_server = r.opened && r.err != 0 && !r.bad_reply &&
                                (r.st == GB_EPERM || r.st == GB_EINVAL);
    const char *verdict = accepted                          ? "ACCEPTED"
                          : refused_open || refused_server ? "REFUSED"
                                                            : "ERROR";
    (void)printf("SPOOF %s %s", c->name, verdict);
    gbapp_put_result(stdout, &r);
    (void)fputc('\n', stdout);
    return accepted ? 1 : refused_open || refused_server ? 0 : 3;
}
