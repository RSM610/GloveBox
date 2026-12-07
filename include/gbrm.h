/*
 * gbrm.h - libgbrm: who may send which command on which path (M3).
 *
 * The table in gbrm_acl.c is tab 3's devctl table in code form. Each server
 * calls gbrm_validate() before doing anything else; it runs tab 3
 * validation steps 1 to 5 in order. Step 6 (state) is the server's own.
 *
 * Channel types and `channel connect` rules in the security policy are the
 * first layer; this check is the second (tab 3 "Paths and who may connect").
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef GBRM_H
#define GBRM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "gbproto.h"

/* Server paths (tab 3 "Paths and who may connect"). */
enum gb_path {
    GB_PATH_NONE = 0,
    GB_PATH_KEYD,          /* /dev/keyd            keyd_ch_t */
    GB_PATH_VAULT_ADMIN,   /* /dev/vault/admin     vault_admin_ch_t */
    GB_PATH_VAULT_DATA,    /* /dev/vault/<class>   vault_data_ch_t */
    GB_PATH_AUDIT,         /* /dev/audit           audit_ch_t */
    GB_PATH_SENTRY_STATUS, /* /dev/sentry/status   sentry_ch_t */
    GB_PATH_SENTRY_REPORT, /* /dev/sentry/report   sentry_ch_t */
    GB_PATH_SENTRY_CANARY, /* /dev/sentry/canary   canary_ch_t */
    GB_PATH_COUNT
};

/* Caller roles. The server maps the caller's security type to a role; any
 * type it does not know maps to GB_ROLE_NONE, which nothing allows. */
enum gb_role {
    GB_ROLE_NONE = 0,
    GB_ROLE_UI,      /* ui_t */
    GB_ROLE_KEYD,    /* keyd_t */
    GB_ROLE_VAULTD,  /* vaultd_t */
    GB_ROLE_SENTRYD, /* sentryd_t */
    GB_ROLE_CANARYD, /* canaryd_t */
    GB_ROLE_TEST,    /* test_t, test images only */
    GB_ROLE_APP,     /* any app type; per-class grants are checked by vaultd */
    GB_ROLE_COUNT
};

#define GB_ROLE_BIT(r) (1u << (unsigned)(r))

struct gbrm_cmd {
    uint8_t sub;       /* enum gb_sub */
    uint8_t path;      /* enum gb_path */
    uint16_t req_type; /* enum gb_msg_type of the request */
    uint16_t rep_type; /* enum gb_msg_type of the reply */
    uint32_t roles;    /* GB_ROLE_BIT mask of allowed callers */
    const char *name;
};

/* Which tab 3 step rejected a message; 0 when accepted. */
enum gbrm_step {
    GBRM_OK = 0,
    GBRM_STEP_LENGTH = 1,
    GBRM_STEP_VERSION = 2,
    GBRM_STEP_COMMAND = 3,
    GBRM_STEP_CALLER = 4,
    GBRM_STEP_FIELDS = 5
};

/* The role of a fixed Glovebox type (tab 5): ui_t, keyd_t, vaultd_t,
 * sentryd_t, canaryd_t, test_t. Anything else, NULL and "" are GB_ROLE_NONE:
 * app types are known only to vaultd, from its class grants, so a server
 * that serves apps maps them itself. Exact match only. */
enum gb_role gbrm_role_from_type(const char *type);

/* NULL when sub is not a Glovebox command. */
const struct gbrm_cmd *gbrm_lookup(uint8_t sub);

/* True when this role may send this command on this path. */
bool gbrm_allowed(enum gb_path path, uint8_t sub, enum gb_role role);

/* Steps 1-5. path_cls is the class in the path for GB_PATH_VAULT_DATA
 * (GB_CLASS_*) and 0 for every other path. On success *out holds the decoded
 * request. *step says which step failed. Steps 1 and 2 should only be
 * counted by the caller; steps 3 and later should be reported to sentryd
 * (gbrm_should_report). */
gb_status_t gbrm_validate(enum gb_path path, uint32_t path_cls, uint8_t sub, enum gb_role role,
                          const uint8_t *in, size_t n, gb_msg_t *out, enum gbrm_step *step);

/* Tab 3: rejections at step 3 or later are reported, steps 1-2 only counted,
 * so malformed floods cannot fill the log. */
bool gbrm_should_report(enum gbrm_step step);

/* Event types keyd and vaultd may send in SENTRY_REPORT, and sentryd may
 * forward to auditd under their source (tab 3). */
bool gbrm_report_type_ok(uint32_t type);

#endif /* GBRM_H */
