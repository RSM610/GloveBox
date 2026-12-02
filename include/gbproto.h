/*
 * gbproto.h - libgbproto: canonical wire encoding of Glovebox messages (M1).
 *
 * Wire format (tab 3 "Core types"): every field fixed-width, little-endian,
 * packed; enums as uint32_t; strings are fixed arrays that must hold a NUL,
 * and every byte after the first NUL must be zero, so each value has exactly
 * one encoding (needed because signatures cover the bytes). Record values
 * are sent as val_len followed by exactly val_len bytes.
 *
 * gbp_decode() runs validation steps 1, 2 and 5 of tab 3 "Validation":
 * length, version and field checks. Steps 3, 4 and 6 (command on path,
 * caller type, state) belong to libgbrm and the servers.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef GBPROTO_H
#define GBPROTO_H

#include <stddef.h>
#include <stdint.h>

#include "glovebox_msgs.h"

/* Any one message, in native form. Every member starts with gb_hdr_t, so
 * u.h.type is always readable (C11 6.5.2.3 common initial sequence). */
typedef struct {
    union {
        gb_hdr_t h;
        gb_status_rep_t status_rep;
        gb_seq_rep_t seq_rep;
        gb_empty_req_t empty_req;
        gb_login_req_t login_req;
        gb_login_rep_t login_rep;
        gb_driver_req_t driver_req;
        gb_enrol_req_t enrol_req;
        gb_enrol_rep_t enrol_rep;
        gb_share_req_t share_req;
        gb_owner_req_t owner_req;
        gb_drivers_rep_t drivers_rep;
        gb_vkey_req_t vkey_req;
        gb_lockdown_req_t lockdown_req;
        gb_heartbeat_t heartbeat;
        gb_tick_t tick;
        gb_rec_req_t rec_req;
        gb_rec_rep_t rec_rep;
        gb_list_req_t list_req;
        gb_list_rep_t list_rep;
        gb_erase_cert_t erase_cert;
        gb_erase_rep_t erase_rep;
        gb_keyinfo_t keyinfo;
        gb_sentry_status_t sentry_status;
        gb_event_t event;
    } u;
} gb_msg_t;

#define GBP_HDR_LEN 8u

/* Zero *m and set version and type. Returns GB_EINVAL for an unknown type. */
gb_status_t gbp_init(gb_msg_t *m, uint16_t type);

/* Serialize *m (type taken from m->u.h.type) into out[0..cap). The header's
 * version and len are written by the encoder; the caller's values are
 * ignored. The message is validated first, so an invalid message is never
 * sent. On success *n is the number of bytes written. */
gb_status_t gbp_encode(const gb_msg_t *m, uint8_t *out, size_t cap, size_t *n);

/* Parse and validate n bytes into *m. On any failure *m is zeroed. */
gb_status_t gbp_decode(const uint8_t *in, size_t n, gb_msg_t *m);

/* Read only the header (steps 1 and 2: length and version). */
gb_status_t gbp_peek(const uint8_t *in, size_t n, gb_hdr_t *h);

/* Header plus size checks only (step 1 in full): known type, and n matches
 * that type's size, including val_len for record types. */
gb_status_t gbp_check_size(const uint8_t *in, size_t n);

/* Wire size of a message of this type; val_len is used only for the two
 * record types. Returns 0 for an unknown type. */
size_t gbp_wire_size(uint16_t type, uint32_t val_len);

/* Semantic field checks on a native message (step 5). */
gb_status_t gbp_check(const gb_msg_t *m);

/* Checks every message descriptor is well formed (flex length before flex
 * data, data last, no empty fields). Unit tests call it. */
gb_status_t gbp_selfcheck(void);

/* Human-readable name of a message type, for logs. Never NULL. */
const char *gbp_type_name(uint16_t type);

#endif /* GBPROTO_H */
