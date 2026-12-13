/*
 * glovebox_msgs.h - Glovebox interface contract, v1.
 *
 * Source of truth: master plan tab 3 "Interface specification" v1. Change
 * only by a reviewed PR.
 *
 * These are the NATIVE structs that services fill in. They never cross a
 * process boundary as raw memory: libgbproto (gbproto.h) serializes them
 * field by field into the fixed-width little-endian wire format, and
 * signatures and hashes cover only those serialized bytes (AU-53).
 *
 * Record values are fixed GB_MAX_REC arrays here so a native struct can sit
 * on the stack or in a union; on the wire only val_len bytes are sent.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef GLOVEBOX_MSGS_H
#define GLOVEBOX_MSGS_H

#include <stdint.h>

#define GB_PROTO_VERSION  1u
#define GB_MAX_VKEY       64u   /* vault key field; keys are 32 B (S1, Dec 7) */
#define GB_MAX_REC        4096u /* bytes per vault record value */
#define GB_MAX_NAME       48u
#define GB_PIN_MAX        16u
#define GB_PIN_MIN        6u /* SR-14: a PIN is 6 to 15 decimal digits */
#define GB_FOB_MAX        32u
#define GB_SHARE_LEN      32u  /* phone share; also the recovery code's 32 bytes */
#define GB_RECOVERY_CHARS 52u  /* 32 bytes as Crockford base32 (13 groups of 4) */
#define GB_MAX_DRIVERS    100u /* driver id = encryption domain 1..100 (S1, Dec 7) */
#define GB_LIST_PAGE      16u  /* record names per VAULT_LIST reply */
#define GB_DETAIL_LEN     96u
#define GB_AUX_LEN        64u

/* The canary and heartbeat period P (tab 3, "Monitor heartbeat"; spike S2
 * may change it). canaryd, sentryd and vaultd must all be given this value;
 * their cores refuse a P outside GB_PERIOD_MIN_NS..GB_PERIOD_MAX_NS. */
#define GB_PERIOD_NS     500000000ull
#define GB_PERIOD_MIN_NS 10000000ull    /* 10 ms */
#define GB_PERIOD_MAX_NS 10000000000ull /* 10 s */

/* ---- devctl subtypes, class _DCMD_MISC (tab 3 "devctl commands") ---- */
enum gb_sub {
    GB_SUB_KEYD_LOGIN = 0xA0,
    GB_SUB_KEYD_LOGOUT = 0xA1,
    GB_SUB_KEYD_ENROL = 0xA2,
    GB_SUB_KEYD_REPLACE_PHONE = 0xA3,
    GB_SUB_KEYD_REMOVE_DRIVER = 0xA4,
    GB_SUB_KEYD_HANDOVER = 0xA5,
    GB_SUB_KEYD_IGNITION_OFF = 0xA6,
    GB_SUB_KEYD_LIST = 0xA7,
    GB_SUB_VAULT_CREATE = 0xB0,
    GB_SUB_VAULT_UNLOCK = 0xB1,
    GB_SUB_VAULT_LOCK = 0xB2,
    GB_SUB_VAULT_DESTROY = 0xB3,
    GB_SUB_VAULT_DESTROY_ALL = 0xB4,
    GB_SUB_VAULT_LOCKDOWN = 0xB5,
    GB_SUB_VAULT_HEARTBEAT = 0xB6,
    GB_SUB_VAULT_GET = 0xB8,
    GB_SUB_VAULT_PUT = 0xB9,
    GB_SUB_VAULT_DEL = 0xBA,
    GB_SUB_VAULT_LIST = 0xBB,
    GB_SUB_AUDIT_APPEND = 0xC0,
    GB_SUB_AUDIT_SELF = 0xC1,
    GB_SUB_AUDIT_SIGN_CERT = 0xC2,
    GB_SUB_AUDIT_KEY_INFO = 0xC3,
    GB_SUB_SENTRY_STATUS = 0xC8,
    GB_SUB_SENTRY_REPORT = 0xC9,
    GB_SUB_SENTRY_CANARY_TICK = 0xCA
};
_Static_assert(GB_SUB_SENTRY_CANARY_TICK <= 0xFF, "devctl subtype is 8 bits");
_Static_assert(GB_SUB_KEYD_LOGIN >= 0xA0, "Glovebox subtypes start at 0xA0");

#ifdef __QNX__
/* qcc builds may need _QNX_SOURCE (not only _POSIX_C_SOURCE) for <devctl.h>;
 * spike S1 checks this. Host builds never include it. */
#include <devctl.h>
/* One DCMD per devctl table row. The payload is the serialized wire buffer,
 * so every command is "to and from" a byte buffer of at most GB_WIRE_MAX. */
#define GB_DCMD(sub) __DIOTF(_DCMD_MISC, (sub), uint8_t[GB_WIRE_MAX])
#endif

/* ---- status codes (tab 3 "Error codes") ---- */
typedef uint32_t gb_status_t;
enum {
    GB_OK = 0,
    GB_EINVAL,
    GB_EPERM,
    GB_ELOCKED,
    GB_ENOENT,
    GB_EFULL,
    GB_ECRYPTO,
    GB_EBUSY,
    GB_EVERSION,
    GB_ELOCKOUT,
    GB_STATUS_COUNT /* not a status; one past the last */
};

typedef uint32_t gb_driver_id_t;
enum { GB_WRAP_PHONE = 1, GB_WRAP_RECOVERY = 2 };
enum { GB_MON_HEALTHY = 0, GB_MON_SUSPECT, GB_MON_BLIND, GB_MON_GAP };
#define GB_F_REAUTH 0x1u
#define GB_F_KNOWN  (GB_F_REAUTH)

enum {
    GB_CLASS_CONTACTS = 1,
    GB_CLASS_NAV,
    GB_CLASS_DEVICES,
    GB_CLASS_TOKENS,
    GB_CLASS_PREFS
};
#define GB_CLASS_COUNT GB_CLASS_PREFS

/* ---- message type ids carried in gb_hdr_t.type ----
 * Part of the wire format: never renumber, append only. */
enum gb_msg_type {
    GB_MT_NONE = 0,
    GB_MT_STATUS_REP,     /* = 1, plain status reply */
    GB_MT_SEQ_REP,        /* status + audit sequence number (AUDIT_APPEND/SELF) */
    GB_MT_EMPTY_REQ,      /* request with no body (IGNITION_OFF, LIST, ...) */
    GB_MT_LOGIN_REQ,
    GB_MT_LOGIN_REP,
    GB_MT_DRIVER_REQ,
    GB_MT_ENROL_REQ,
    GB_MT_ENROL_REP,
    GB_MT_SHARE_REQ,
    GB_MT_OWNER_REQ,
    GB_MT_DRIVERS_REP,
    GB_MT_VKEY_REQ,
    GB_MT_LOCKDOWN_REQ,
    GB_MT_HEARTBEAT,
    GB_MT_TICK,
    GB_MT_REC_REQ,
    GB_MT_REC_REP,
    GB_MT_LIST_REQ,
    GB_MT_LIST_REP,
    GB_MT_ERASE_CERT,
    GB_MT_ERASE_REP,
    GB_MT_KEYINFO,
    GB_MT_SENTRY_STATUS,
    GB_MT_EVENT,
    GB_MT_COUNT /* one past the last */
};
_Static_assert(GB_MT_STATUS_REP == 1, "wire format: message type ids never move");

/* First field of every message. On the wire: 8 bytes. */
typedef struct {
    uint16_t version;
    uint16_t type; /* enum gb_msg_type */
    uint32_t len;  /* total wire length, header included */
} gb_hdr_t;

typedef struct {
    gb_hdr_t h;
    gb_status_t st;
} gb_status_rep_t;

typedef struct {
    gb_hdr_t h;
    gb_status_t st;
    uint64_t seq;
} gb_seq_rep_t;

typedef struct {
    gb_hdr_t h;
} gb_empty_req_t;

typedef struct {
    gb_hdr_t h;
    gb_driver_id_t driver;
    uint32_t wrapper; /* GB_WRAP_* */
    char pin[GB_PIN_MAX];
    char fob_id[GB_FOB_MAX];
    uint8_t secret[GB_SHARE_LEN]; /* phone share or decoded recovery code */
} gb_login_req_t;

typedef struct {
    gb_hdr_t h;
    gb_status_t st;
    gb_driver_id_t driver;
    uint32_t attempts_left;
    uint32_t lockout_s;
} gb_login_rep_t;

typedef struct {
    gb_hdr_t h;
    gb_driver_id_t driver;
} gb_driver_req_t;

typedef struct {
    gb_hdr_t h;
    char pin[GB_PIN_MAX];
    char fob_id[GB_FOB_MAX];
    uint8_t phone_share[GB_SHARE_LEN];
} gb_enrol_req_t;

typedef struct {
    gb_hdr_t h;
    gb_status_t st;
    gb_driver_id_t driver;
    uint32_t is_owner;
    char recovery_code[GB_RECOVERY_CHARS + 1]; /* shown once, never stored */
} gb_enrol_rep_t;

typedef struct {
    gb_hdr_t h;
    uint8_t new_phone_share[GB_SHARE_LEN];
} gb_share_req_t;

typedef struct {
    gb_hdr_t h;
    gb_driver_id_t target; /* 0 for handover (all drivers) */
    char owner_pin[GB_PIN_MAX];
    char fob_id[GB_FOB_MAX];
    uint8_t owner_share[GB_SHARE_LEN];
} gb_owner_req_t;

typedef struct {
    gb_hdr_t h;
    uint32_t count;
    gb_driver_id_t ids[GB_MAX_DRIVERS];
    gb_driver_id_t owner;
} gb_drivers_rep_t;

typedef struct {
    gb_hdr_t h;
    gb_driver_id_t driver;
    uint32_t flags; /* GB_F_* */
    uint32_t key_len;
    uint8_t vkey[GB_MAX_VKEY];
} gb_vkey_req_t;

typedef struct {
    gb_hdr_t h;
    uint32_t reason;
    uint64_t event_seq;
} gb_lockdown_req_t;

typedef struct {
    gb_hdr_t h;
    uint64_t seq;
    uint32_t state; /* GB_MON_* */
    uint64_t drops_total;
} gb_heartbeat_t;

typedef struct {
    gb_hdr_t h;
    uint64_t seq;
} gb_tick_t;

typedef struct {
    gb_hdr_t h;
    uint32_t cls; /* GB_CLASS_* */
    char key[GB_MAX_NAME];
    uint32_t val_len; /* <= GB_MAX_REC */
    uint8_t val[GB_MAX_REC];
} gb_rec_req_t;

typedef struct {
    gb_hdr_t h;
    gb_status_t st;
    uint32_t val_len; /* <= GB_MAX_REC */
    uint8_t val[GB_MAX_REC];
} gb_rec_rep_t;

typedef struct {
    gb_hdr_t h;
    uint32_t cls;
    uint32_t cursor;
} gb_list_req_t;

typedef struct {
    gb_hdr_t h;
    gb_status_t st;
    uint32_t count; /* <= GB_LIST_PAGE */
    uint32_t next_cursor;
    char names[GB_LIST_PAGE][GB_MAX_NAME];
} gb_list_rep_t;

/* Erase certificate = the body of an EV_ERASE_CERT audit record. */
typedef struct {
    uint8_t device_id[16];
    uint32_t epoch;
    gb_driver_id_t driver;
    uint32_t domain;
    uint32_t boot;
    uint64_t time_ns;
    uint8_t nonce[16];
} gb_cert_body_t;

typedef struct {
    gb_hdr_t h;
    gb_cert_body_t body;
    uint64_t seq;
    uint8_t sig[64];
} gb_erase_cert_t;

typedef struct {
    gb_hdr_t h;
    gb_status_t st;
    uint32_t count;
    uint64_t first_seq; /* certificates live in the audit log */
} gb_erase_rep_t;

typedef struct {
    gb_hdr_t h;
    uint8_t pubkey[32];
    uint8_t fingerprint[32];
    uint64_t genesis_seq;
} gb_keyinfo_t;

typedef struct {
    gb_hdr_t h;
    uint32_t state; /* GB_MON_* */
    uint64_t drops_total;
    uint64_t canary_last_seq;
    uint32_t alerts_open;
    uint32_t lockdown; /* 0 or 1 */
} gb_sentry_status_t;

/* ---- security event record (tab 3 "Security event record") ---- */
enum gb_ev_type {
    EV_SECPOL_DENY = 1,
    EV_SECPOL_ABILITY,
    EV_PATH_ATTACH,
    EV_CUSTOM_PERM,
    EV_PROC_CREATE,
    EV_PROC_DEATH,
    EV_CANARY_TICK,
    EV_CANARY_MISS,
    EV_DROP_GAP,
    EV_TRACE_BUSY,
    EV_FLOOD,
    EV_VAULT_ACCESS_DENIED,
    EV_LOCKDOWN,
    EV_DRIVER_SWITCH,
    EV_HANDOVER,
    EV_RESPONSE,
    EV_GENESIS,
    EV_LOGIN_OK,
    EV_LOGIN_FAIL,
    EV_ENROL,
    EV_WRAPPER_REPLACED,
    EV_DRIVER_REMOVED,
    EV_ERASE_CERT,
    EV_ERASE_DONE,
    EV_SELF_LOCK,
    EV_MONITOR_SUSPECT,
    EV_MONITOR_RECOVERED,
    EV_RESTART_LIMIT,
    EV_IGNITION_OFF,
    EV_REPORT_DROPPED,
    EV_AUDIT_START /* auditd started or recovered; written only by auditd */
}; /* EV_CRASH removed: no dumper, R08 dropped */
#define EV_TYPE_LAST EV_AUDIT_START

enum { SEV_INFO = 0, SEV_LOW, SEV_MEDIUM, SEV_HIGH, SEV_CRITICAL };
enum {
    GB_SRC_SENTRYD = 1,
    GB_SRC_KEYD,
    GB_SRC_VAULTD,
    GB_SRC_GBMAINT,
    GB_SRC_AUDITD /* auditd's own records (GENESIS); never accepted from a client */
};
#define GB_SRC_LAST GB_SRC_AUDITD

typedef struct {
    gb_hdr_t h;
    uint64_t seq; /* assigned by auditd, strictly increasing */
    uint32_t boot;
    uint64_t time_ns; /* CLOCK_MONOTONIC */
    uint32_t type, sev, source;
    int32_t pid;
    char proc_name[GB_MAX_NAME];
    char sec_type[GB_MAX_NAME];
    char detail[GB_DETAIL_LEN]; /* never driver data */
    uint64_t gap_from_ns, gap_to_ns;
    uint64_t dropped_total;
    uint32_t rule_id;
    uint8_t aux[GB_AUX_LEN];
    uint8_t prev_hash[32];
    uint8_t sig[64];
} gb_event_t;

/* Largest serialized message: a record request with a full value. */
#define GB_WIRE_MAX (8u + 4u + GB_MAX_NAME + 4u + GB_MAX_REC)

#endif /* GLOVEBOX_MSGS_H */
