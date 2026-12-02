/*
 * make_seeds.c - writes one valid encoded sample of every message type as
 * fuzz seeds, so the fuzzers start past the header checks.
 *
 *   build/fuzz/make_seeds <dir for fuzz_gbproto> <dir for fuzz_gbrm>
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <stdio.h>
#include <string.h>

#include "../unit/gbproto/samples.h"
#include "gbrm.h"

static int write_file(const char *dir, const char *name, const uint8_t *p, size_t n)
{
    char path[512];
    if (snprintf(path, sizeof path, "%s/%s", dir, name) >= (int)sizeof path)
        return -1;
    FILE *f = fopen(path, "wb");
    if (f == NULL)
        return -1;
    const size_t w = fwrite(p, 1, n, f);
    return (fclose(f) == 0 && w == n) ? 0 : -1;
}

/* The role a command's first allowed caller maps to. */
static uint8_t first_role(uint32_t roles)
{
    for (unsigned r = 1; r < GB_ROLE_COUNT; r++)
        if (roles & GB_ROLE_BIT(r))
            return (uint8_t)r;
    return 0;
}

int main(int argc, char **argv)
{
    static gb_msg_t m;
    static uint8_t wire[4 + GB_WIRE_MAX];
    char name[64];
    size_t n;

    if (argc != 3) {
        (void)fprintf(stderr, "usage: %s <gbproto seed dir> <gbrm seed dir>\n", argv[0]);
        return 2;
    }
    for (unsigned t = 1; t < GB_MT_COUNT; t++) {
        if (sample_msg(&m, (uint16_t)t, 8) != 0 || gbp_encode(&m, wire, GB_WIRE_MAX, &n) != GB_OK)
            return 1;
        (void)snprintf(name, sizeof name, "%s.bin", gbp_type_name((uint16_t)t));
        if (write_file(argv[1], name, wire, n) != 0)
            return 1;
    }
    /* largest record, so the fuzzer starts at the GB_MAX_REC boundary */
    if (sample_msg(&m, GB_MT_REC_REQ, GB_MAX_REC) != 0 ||
        gbp_encode(&m, wire, GB_WIRE_MAX, &n) != GB_OK ||
        write_file(argv[1], "REC_REQ_MAX.bin", wire, n) != 0)
        return 1;
    /* gbrm seeds: 4-byte prefix (path, class, subtype, role) + the request */
    for (unsigned sub = 0; sub <= 0xFFu; sub++) {
        const struct gbrm_cmd *c = gbrm_lookup((uint8_t)sub);
        if (c == NULL)
            continue;
        if (sample_msg(&m, c->req_type, 0) != 0)
            return 1;
        if (c->req_type == GB_MT_EVENT) { /* clients send unsealed events */
            m.u.event.seq = 0;
            memset(m.u.event.prev_hash, 0, sizeof m.u.event.prev_hash);
            memset(m.u.event.sig, 0, sizeof m.u.event.sig);
            if (c->sub != GB_SUB_AUDIT_APPEND) { /* a keyd self-event or report */
                m.u.event.type = EV_LOGIN_FAIL;
                m.u.event.source = GB_SRC_KEYD;
                m.u.event.gap_from_ns = m.u.event.gap_to_ns = 0;
            }
        }
        if (c->req_type == GB_MT_ERASE_CERT) { /* auditd fills seq and sig */
            m.u.erase_cert.seq = 0;
            memset(m.u.erase_cert.sig, 0, sizeof m.u.erase_cert.sig);
        }
        if (c->req_type == GB_MT_VKEY_REQ && c->sub == GB_SUB_VAULT_CREATE)
            m.u.vkey_req.flags = 0;
        if (gbp_encode(&m, wire + 4, GB_WIRE_MAX, &n) != GB_OK)
            return 1;
        wire[0] = c->path;
        wire[1] = c->path == GB_PATH_VAULT_DATA ? (uint8_t)GB_CLASS_NAV : 0;
        wire[2] = c->sub;
        wire[3] = first_role(c->roles);
        (void)snprintf(name, sizeof name, "%s.bin", c->name);
        if (write_file(argv[2], name, wire, n + 4) != 0)
            return 1;
    }
    return 0;
}
