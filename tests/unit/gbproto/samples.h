/*
 * samples.h - one valid, fully populated sample of every message type,
 * shared by the gbproto and gbrm unit tests.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef GB_TEST_SAMPLES_H
#define GB_TEST_SAMPLES_H

#include <string.h>

#include "gbproto.h"

static void fill_bytes(uint8_t *p, size_t n, uint8_t seed)
{
    for (size_t i = 0; i < n; i++)
        p[i] = (uint8_t)(seed + (uint8_t)(i * 7u));
}

static void set_str(char *dst, size_t size, const char *src)
{
    memset(dst, 0, size);
    strncpy(dst, src, size - 1u);
}

/* Fills *m with a valid sample of `type`. Returns 0 on success. */
static int sample_msg(gb_msg_t *m, uint16_t type, uint32_t val_len)
{
    if (gbp_init(m, type) != GB_OK)
        return -1;
    switch (type) {
    case GB_MT_STATUS_REP:
        m->u.status_rep.st = GB_ELOCKED;
        break;
    case GB_MT_SEQ_REP:
        m->u.seq_rep.st = GB_OK;
        m->u.seq_rep.seq = 0x0102030405060708ull;
        break;
    case GB_MT_EMPTY_REQ:
        break;
    case GB_MT_LOGIN_REQ:
        m->u.login_req.driver = 7;
        m->u.login_req.wrapper = GB_WRAP_RECOVERY;
        set_str(m->u.login_req.pin, sizeof m->u.login_req.pin, "482913");
        set_str(m->u.login_req.fob_id, sizeof m->u.login_req.fob_id, "FOB-0001");
        fill_bytes(m->u.login_req.secret, sizeof m->u.login_req.secret, 0x11);
        break;
    case GB_MT_LOGIN_REP:
        m->u.login_rep.st = GB_ELOCKOUT;
        m->u.login_rep.attempts_left = 0;
        m->u.login_rep.lockout_s = 60;
        break;
    case GB_MT_DRIVER_REQ:
        m->u.driver_req.driver = GB_MAX_DRIVERS;
        break;
    case GB_MT_ENROL_REQ:
        set_str(m->u.enrol_req.pin, sizeof m->u.enrol_req.pin, "123456");
        set_str(m->u.enrol_req.fob_id, sizeof m->u.enrol_req.fob_id, "");
        fill_bytes(m->u.enrol_req.phone_share, sizeof m->u.enrol_req.phone_share, 0x22);
        break;
    case GB_MT_ENROL_REP:
        m->u.enrol_rep.st = GB_OK;
        m->u.enrol_rep.driver = 1;
        m->u.enrol_rep.is_owner = 1;
        set_str(m->u.enrol_rep.recovery_code, sizeof m->u.enrol_rep.recovery_code,
                "0123456789ABCDEFGHJKMNPQRSTVWXYZ0123456789ABCDEFGHJK");
        break;
    case GB_MT_SHARE_REQ:
        fill_bytes(m->u.share_req.new_phone_share, sizeof m->u.share_req.new_phone_share, 0x33);
        break;
    case GB_MT_OWNER_REQ:
        m->u.owner_req.target = 0;
        set_str(m->u.owner_req.owner_pin, sizeof m->u.owner_req.owner_pin, "999999");
        set_str(m->u.owner_req.fob_id, sizeof m->u.owner_req.fob_id, "FOB-OWNER");
        fill_bytes(m->u.owner_req.owner_share, sizeof m->u.owner_req.owner_share, 0x44);
        break;
    case GB_MT_DRIVERS_REP:
        m->u.drivers_rep.count = 3;
        m->u.drivers_rep.ids[0] = 1;
        m->u.drivers_rep.ids[1] = 2;
        m->u.drivers_rep.ids[2] = 100;
        m->u.drivers_rep.owner = 1;
        break;
    case GB_MT_VKEY_REQ:
        m->u.vkey_req.driver = 3;
        m->u.vkey_req.flags = GB_F_REAUTH;
        m->u.vkey_req.key_len = GB_MAX_VKEY;
        fill_bytes(m->u.vkey_req.vkey, GB_MAX_VKEY, 0x55);
        break;
    case GB_MT_LOCKDOWN_REQ:
        m->u.lockdown_req.reason = 13;
        m->u.lockdown_req.event_seq = 991;
        break;
    case GB_MT_HEARTBEAT:
        m->u.heartbeat.seq = 42;
        m->u.heartbeat.state = GB_MON_SUSPECT;
        m->u.heartbeat.drops_total = 5;
        break;
    case GB_MT_TICK:
        m->u.tick.seq = 77;
        break;
    case GB_MT_REC_REQ:
        m->u.rec_req.cls = GB_CLASS_NAV;
        set_str(m->u.rec_req.key, sizeof m->u.rec_req.key, "home");
        m->u.rec_req.val_len = val_len;
        fill_bytes(m->u.rec_req.val, val_len, 0x66);
        break;
    case GB_MT_REC_REP:
        m->u.rec_rep.st = GB_OK;
        m->u.rec_rep.val_len = val_len;
        fill_bytes(m->u.rec_rep.val, val_len, 0x77);
        break;
    case GB_MT_LIST_REQ:
        m->u.list_req.cls = GB_CLASS_CONTACTS;
        m->u.list_req.cursor = 16;
        break;
    case GB_MT_LIST_REP:
        m->u.list_rep.st = GB_OK;
        m->u.list_rep.count = 2;
        m->u.list_rep.next_cursor = 0;
        set_str(m->u.list_rep.names[0], GB_MAX_NAME, "alice");
        set_str(m->u.list_rep.names[1], GB_MAX_NAME, "bob");
        break;
    case GB_MT_ERASE_CERT:
        fill_bytes(m->u.erase_cert.body.device_id, 16, 0x88);
        m->u.erase_cert.body.epoch = 2;
        m->u.erase_cert.body.driver = 4;
        m->u.erase_cert.body.domain = 4;
        m->u.erase_cert.body.boot = 9;
        m->u.erase_cert.body.time_ns = 123456789ull;
        fill_bytes(m->u.erase_cert.body.nonce, 16, 0x99);
        m->u.erase_cert.seq = 1000;
        fill_bytes(m->u.erase_cert.sig, 64, 0xAA);
        break;
    case GB_MT_ERASE_REP:
        m->u.erase_rep.st = GB_OK;
        m->u.erase_rep.count = 3;
        m->u.erase_rep.first_seq = 1000;
        break;
    case GB_MT_KEYINFO:
        fill_bytes(m->u.keyinfo.pubkey, 32, 0xBB);
        fill_bytes(m->u.keyinfo.fingerprint, 32, 0xCC);
        m->u.keyinfo.genesis_seq = 1;
        break;
    case GB_MT_SENTRY_STATUS:
        m->u.sentry_status.state = GB_MON_HEALTHY;
        m->u.sentry_status.drops_total = 0;
        m->u.sentry_status.canary_last_seq = 1234;
        m->u.sentry_status.alerts_open = 2;
        m->u.sentry_status.lockdown = 0;
        break;
    case GB_MT_EVENT:
        m->u.event.seq = 5;
        m->u.event.boot = 3;
        m->u.event.time_ns = 0xFFFFFFFFFFull;
        m->u.event.type = EV_DROP_GAP;
        m->u.event.sev = SEV_HIGH;
        m->u.event.source = GB_SRC_SENTRYD;
        m->u.event.pid = -1;
        set_str(m->u.event.proc_name, GB_MAX_NAME, "flooder");
        set_str(m->u.event.sec_type, GB_MAX_NAME, "untrusted_app_t");
        set_str(m->u.event.detail, GB_DETAIL_LEN, "dropped 12");
        m->u.event.gap_from_ns = 10;
        m->u.event.gap_to_ns = 20;
        m->u.event.dropped_total = 12;
        m->u.event.rule_id = 12;
        fill_bytes(m->u.event.aux, GB_AUX_LEN, 0xDD);
        fill_bytes(m->u.event.prev_hash, 32, 0xEE);
        fill_bytes(m->u.event.sig, 64, 0xF0);
        break;
    default:
        return -1;
    }
    return 0;
}

#endif /* GB_TEST_SAMPLES_H */
