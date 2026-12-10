/*
 * gbsvc.h - what every Glovebox server's QNX side shares that needs no QNX
 * (keyd, vaultd, auditd; canaryd uses the client half): the devctl serve
 * path, the errno a status goes back as, what a client call's result means,
 * the security event a server reports, the queue that keeps a report until
 * sentryd or auditd takes it, a start counter and number arguments. The QNX
 * halves (svc/common/gbsvc_qnx.c) do the system calls and call these; the
 * unit tests (UT-M3-03) call them on the host.
 *
 * Nothing here locks: each server holds one mutex around its core and these.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef GBSVC_H
#define GBSVC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "gbrm.h"

/* ---- serving a devctl ---- */

/* The errno a status goes back as (tab 3 "Error codes"). */
int gbsvc_errno_of(gb_status_t st);

/* True when the reply type carries its own status field. Such replies go
 * back whole, with EOK, whatever the status (a login failure still says how
 * many attempts are left); others go back only on GB_OK, and a failure is
 * the errno alone. */
bool gbsvc_reply_has_status(uint16_t rep_type);

/* One devctl as the resource manager saw it. */
typedef struct {
    enum gb_path path;     /* which path the client opened */
    uint32_t path_cls;     /* GB_CLASS_* for a vault data path, else 0 */
    uint8_t sub;           /* the devctl subtype */
    enum gb_role role;     /* from the caller's type */
    int32_t pid;           /* the caller; 0 when unknown */
    const char *sec_type;  /* the caller's type; "" or NULL when unknown */
    const char *proc_name; /* the caller's name; "" or NULL when unknown */
} gbsvc_call_t;

typedef struct {
    uint64_t malformed; /* steps 1 and 2: counted only (tab 3) */
    uint64_t refused;   /* step 3 or later: reported */
    uint64_t failed;    /* the server answered with a failure */
    uint64_t served;
} gbsvc_stats_t;

/* Step 6: the server's core. req is a validated request for c->sub; rep
 * gets the reply type's fields. Returns the command's status. */
typedef gb_status_t (*gbsvc_handle_fn)(void *ctx, const gbsvc_call_t *c, gb_msg_t *req,
                                       gb_msg_t *rep);

/* A refusal at step 3 or later. what says what, as a record can carry it:
 * "devctl <NAME> step <n> refused". */
typedef void (*gbsvc_refused_fn)(void *ctx, const gbsvc_call_t *c, const char *what);

/* One devctl. in holds nbytes of the client's buffer (the wire message,
 * zero padded); its own header says how long the message is. The whole
 * buffer is wiped before return (it can hold a PIN or a key). On 0 (EOK),
 * out[0..*out_len) is the encoded reply. Otherwise the return value is the
 * errno to reply with and nothing is sent back. */
int gbsvc_serve(const gbsvc_call_t *c, uint8_t *in, size_t nbytes, uint8_t *out, size_t cap,
                size_t *out_len, gbsvc_handle_fn handle, gbsvc_refused_fn refused, void *ctx,
                gbsvc_stats_t *st);

/* ---- calling another server ---- */

/* What a call to another server means: the server's own status, except
 * that a path that would not open, a reply that did not decode, or an errno
 * tab 3 does not list means the server was not reachable (GB_EBUSY), never
 * that it refused. err is the errno of the call, 0 when it replied. */
gb_status_t gbsvc_client_status(gb_status_t st, int err, bool opened, bool bad_reply);

/* ---- security events a server reports ---- */

/* aux[] slots of a report (tab 3): the refused devctl subtype and the path
 * it came on (sentryd's R04 and R05 read these), and the driver it is about
 * (0 when none). */
#define GBSVC_AUX_SUB    0u
#define GBSVC_AUX_PATH   1u
#define GBSVC_AUX_DRIVER 2u

/* A report as SENTRY_REPORT and AUDIT_SELF take it: source, type, severity,
 * the caller it is about (pid, type and name; empty when none), the driver,
 * and detail (cut to fit; never driver data). sub and path: the devctl it is
 * about (0 when none). */
void gbsvc_event(gb_event_t *e, uint32_t source, uint32_t type, uint32_t sev, uint32_t boot,
                 uint64_t time_ns, const gbsvc_call_t *about, gb_driver_id_t d, const char *detail);

/* Reports waiting for sentryd (SENTRY_REPORT) or, when it cannot be
 * reached, auditd (AUDIT_SELF). A report neither can take waits; a full
 * queue counts the report as lost. Every report sent carries in
 * dropped_total the reports this server has lost so far (full queue, or
 * refused by both), so a loss is never silent. */
#define GBSVC_REPQ 256u

typedef struct {
    gb_event_t q[GBSVC_REPQ];
    uint32_t head, len;
    uint64_t lost; /* full queue, or refused: only grows */
} gbsvc_repq_t;

void gbsvc_repq_init(gbsvc_repq_t *q);
void gbsvc_repq_push(gbsvc_repq_t *q, const gb_event_t *e);

/* Sends one report with this devctl subtype (GB_SUB_SENTRY_REPORT or
 * GB_SUB_AUDIT_SELF); the result as gbsvc_client_status gives it. */
typedef gb_status_t (*gbsvc_send_fn)(void *ctx, uint8_t sub, const gb_event_t *e);

/* What became of one report. */
typedef enum {
    GBSVC_SENT = 0, /* sentryd or auditd took it */
    GBSVC_KEEP,     /* neither could be reached: it waits, in order */
    GBSVC_REFUSED   /* both refused it: dropped and counted as lost */
} gbsvc_outcome_t;

/* One report: to sentryd, else (sentryd refused it or could not be
 * reached) to auditd. GBSVC_KEEP only when auditd could not be reached
 * (GB_EBUSY). */
gbsvc_outcome_t gbsvc_report_send(const gb_event_t *e, gbsvc_send_fn send, void *ctx);

/* The oldest queued report, as it is to be sent (dropped_total set);
 * false when the queue is empty. */
bool gbsvc_repq_front(const gbsvc_repq_t *q, gb_event_t *e);

/* The front report's outcome: SENT and REFUSED remove it (REFUSED counts
 * it as lost); KEEP leaves it. A sender that must not hold the queue's
 * lock while it sends (it may wait on a server that waits on this one)
 * takes the front under the lock, sends without it, then reports the
 * outcome under the lock again. Only one thread may send. */
void gbsvc_repq_done(gbsvc_repq_t *q, gbsvc_outcome_t o);

/* Sends what is queued, oldest first, until one must wait. Returns how
 * many were sent. */
uint32_t gbsvc_repq_flush(gbsvc_repq_t *q, gbsvc_send_fn send, void *ctx);

/* ---- start counter and arguments ---- */

/* The start counter in dir/<name>: one decimal number and a newline. dir
 * must be a directory of this user with no group or other access; it is
 * opened once, never through a link, and every file is read and written
 * through that handle (only the final directory sync opens dir by path
 * again, and it changes nothing). A missing file is 0. The file is replaced with the next number
 * (written, synced, renamed, directory synced) and *count is that number.
 * GB_EPERM: dir is not private; GB_EINVAL: the file is not a number as
 * written (a damaged counter is not guessed at) or name is not a plain file
 * name; GB_EFULL: the counter is at its end; GB_EBUSY: an I/O error. */
gb_status_t gbsvc_count_next(const char *dir, const char *name, uint32_t *count);

/* The device identity file both keyd and vaultd read at start: 32
 * lowercase hex digits of device id, a newline, the keystore epoch in
 * decimal (1..UINT32_MAX-1, no leading zero), a newline, nothing else.
 * Written when the device is provisioned and by the boot-time erase step
 * when it starts a new epoch; read-only to every server. Read only from
 * a regular file that is not itself a link. vaultd salts its key split
 * with the id and puts both in erase certificates; keyd refuses to start
 * when its keystore's epoch is not this one. GB_EINVAL: not in this form,
 * or an all-zero id; GB_ENOENT: no file; GB_EBUSY: an I/O error. */
#define GBSVC_DEVICE_ID_LEN 16u
gb_status_t gbsvc_identity_load(const char *path, uint8_t id[GBSVC_DEVICE_ID_LEN], uint32_t *epoch);

/* A decimal number lo..hi, nothing else: no sign, no space, no leading
 * zero. */
bool gbsvc_parse_u32(const char *s, uint32_t lo, uint32_t hi, uint32_t *out);

/* Writes the device identity file (format above) for a new epoch: the
 * same device id, epoch 1..UINT32_MAX-1. Replaced whole (written, synced,
 * renamed, directory synced) with mode 0644, so a crash leaves the old
 * file or the new one. Only the boot-time erase step calls it.
 * GB_EINVAL: bad arguments; GB_EBUSY: an I/O error. */
gb_status_t gbsvc_identity_store(const char *path, const uint8_t id[GBSVC_DEVICE_ID_LEN],
                                 uint32_t epoch);

/* ---- the boot-time erase step's note (SR-33, tab 3) ----
 *
 * gbmaint records how far it got in one small file, replaced whole after
 * every step, so a power cut resumes the erase where it stopped. Once the
 * step is GBSVC_ERASE_DONE, auditd logs EV_ERASE_DONE from it at its next
 * start, once per epoch (tab 3, "How events reach the log").
 *
 * One line: "GBMAINT1 <step> <epoch> <vault bytes> <keystore bytes>\n",
 * every number decimal with no leading zero; epoch is the new keystore
 * epoch. */
enum gbsvc_erase_step {
    GBSVC_ERASE_STARTED = 1, /* new epoch chosen; nothing overwritten yet */
    GBSVC_ERASE_VAULT_ZEROED,
    GBSVC_ERASE_KEYSTORE_ZEROED,
    GBSVC_ERASE_VAULT_REBUILT,  /* mkqnx6fs done */
    GBSVC_ERASE_HEADER_WRITTEN, /* new keystore header at the new epoch */
    GBSVC_ERASE_DONE            /* identity file at the new epoch */
};

typedef struct {
    uint32_t step; /* enum gbsvc_erase_step */
    uint32_t epoch;
    uint64_t vault_bytes, keystore_bytes;
} gbsvc_erase_note_t;

/* GB_ENOENT: no note (no erase ever started); GB_EINVAL: not in the form
 * above, not a regular file, or a link; GB_EBUSY: an I/O error. */
gb_status_t gbsvc_erase_note_load(const char *path, gbsvc_erase_note_t *n);
/* Replaced whole, mode 0644 (auditd reads it). GB_EINVAL: a step or epoch
 * out of range. */
gb_status_t gbsvc_erase_note_store(const char *path, const gbsvc_erase_note_t *n);

#endif /* GBSVC_H */
