/*
 * gbverify.h - check a copy of the car's audit log on the host (H2).
 *
 * Reads audit.log, checks the header, then every record's signature,
 * hash chain and seq (lib/gbaudit), and names the first bad record and the
 * kind of break. The key is the one in GENESIS; it must match the SHA-256
 * fingerprint the car reported with AUDIT_KEY_INFO (-f), unless the
 * operator asks for an unpinned check (-u), which only proves the log is
 * consistent with itself.
 *
 * Whole records cut off the end leave a valid, shorter log. Two anchors
 * catch that: auditd's own anchor file (-a, signed by the log's key) and
 * this host's state file (-s), which holds the last record a clean run saw
 * and is moved forward after each clean run.
 *
 * Follow mode (-F) keeps the file open and verifies records as they are
 * appended, until it is stopped or finds a fault. A file that gets shorter
 * than what was verified, or is replaced, is a fault.
 *
 * Exit status: 0 verified, 1 the log (or an anchor) failed, 2 usage or I/O.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef GBVERIFY_H
#define GBVERIFY_H

#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/types.h>

#include "gbaudit.h"

#define GBV_OK    0
#define GBV_FAULT 1
#define GBV_USAGE 2

#define GBV_STATE_LEN (4u + GBC_SHA256_LEN + 8u + GBC_SHA256_LEN)

typedef struct {
    const char *log;
    bool have_fp;
    uint8_t fp[GBC_SHA256_LEN];
    bool unpinned;
    const char *anchor; /* auditd's anchor file, or NULL */
    const char *state;  /* this host's state file, or NULL */
    bool follow;
    bool verbose;     /* print every record */
    unsigned poll_ms; /* follow: wait between reads */
} gbv_opts_t;

/* A problem that is not a break in the log itself. */
enum gbv_problem {
    GBV_NONE = 0,
    GBV_SHRANK,      /* follow: the file is shorter than what was verified */
    GBV_REPLACED,    /* follow: the path now names another file */
    GBV_BAD_ANCHOR,  /* the anchor file is not one auditd wrote for this key */
    GBV_STATE_OTHER, /* the state file belongs to another key */
};

typedef struct {
    gba_verifier_t v;
    bool header_done; /* the header was read and checked (good or bad) */
    uint64_t off;     /* bytes verified: header and whole records */
    gb_event_t last;
    enum gbv_problem problem;
    bool have_anchor; /* auditd's anchor, checked once the key is known */
    uint64_t anchor_seq;
    uint8_t anchor_hash[GBC_SHA256_LEN];
    uint8_t anchor_sig[GBC_ED25519_SIG];
    bool have_state;
    uint8_t state_fp[GBC_SHA256_LEN];
    dev_t dev;
    ino_t ino;
} gbv_t;

/* argv as given to main. 0 on success; GBV_USAGE (message on err) if not. */
int gbv_parse(int argc, char *const argv[], gbv_opts_t *o, FILE *err);

/* Load the anchor and state files named in o into g. GB_ENOENT for a state
 * file that does not exist yet is fine (first run); anything else unusable
 * is a fault (g->problem) or an I/O error (the status). */
gb_status_t gbv_begin(gbv_t *g, const gbv_opts_t *o);

/* Verify every whole record past g->off. tail_ok: a record still being
 * written at the end is left for the next call (follow) rather than a
 * fault. each, if not NULL, is called for every record accepted. Returns an
 * I/O status; a fault in the log is in g->v.fault or g->problem. */
gb_status_t gbv_step(gbv_t *g, int fd, bool tail_ok, void (*each)(void *ctx, const gb_event_t *e),
                     void *ctx);

/* After the last step: an empty log, or one ending before an anchor, fails;
 * auditd's anchor signature is checked with the log's key. */
void gbv_end(gbv_t *g);

/* True if g has no fault and no problem. */
bool gbv_clean(const gbv_t *g);

/* The whole tool: verify (and follow) as o says, report on out, errors on
 * err. stop, if not NULL, ends follow mode when it becomes nonzero. */
int gbv_run(const gbv_opts_t *o, FILE *out, FILE *err, const volatile sig_atomic_t *stop);

/* One line for a record, every string field escaped (the log is evidence
 * from a car that may be compromised: no control bytes reach a terminal). */
void gbv_print_event(FILE *out, const gb_event_t *e);

/* The names gbv_print_event uses ("?" for an unknown value); gbconsole
 * shows records with the same names. */
const char *gbv_event_name(uint32_t type);
const char *gbv_sev_name(uint32_t sev);

#endif /* GBVERIFY_H */
