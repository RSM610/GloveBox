/*
 * gbconsole.h - the live Glovebox console on the host (H3, tab 4).
 *
 * Four panes over the car's audit log: the timeline, the alerts, the vault
 * state and the monitor's health. Every record is verified before it is
 * shown (gbverify's code: signature, hash chain, seq, and the key pinned to
 * the fingerprint the car reports with AUDIT_KEY_INFO). A log that fails
 * turns the console red at the record that broke; nothing after it is
 * shown. The monitor pane also shows sentryd's own SENTRY_STATUS, as the
 * feed script writes it ("gbctl sentry-status").
 *
 * This file is the model and the screen; main.c is the terminal. The
 * model is fed whole verified records; the screen is drawn from the model
 * alone, so both are tested without a terminal.
 *
 * Exit status of the tool: 0 the log verified, 1 it failed, 2 usage or I/O.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef GBCONSOLE_H
#define GBCONSOLE_H

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>

#include "gbverify.h"
#include "glovebox_msgs.h"

#define GBCON_LINE    192u /* one timeline or alert line, as shown */
#define GBCON_TL_MAX  512u /* timeline lines kept (each list) */
#define GBCON_AL_MAX  64u  /* alert lines kept */
#define GBCON_REASON  96u
#define GBCON_STALE_S 5 /* a SENTRY_STATUS older than this is shown as stale */

#define GBCON_MIN_ROWS 20u
#define GBCON_MIN_COLS 80u
#define GBCON_MAX_ROWS 200u
#define GBCON_MAX_COLS 400u

/* gbcon_render's style: ANSI colours, and line-drawing borders in UTF-8.
 * With neither, the frame is plain ASCII text, one line per row. */
#define GBCON_COLOR 1u
#define GBCON_UTF8  2u

typedef struct {
    const char *log;
    bool have_fp;
    uint8_t fp[GBC_SHA256_LEN];
    bool unpinned;
    const char *status;  /* the feed's SENTRY_STATUS file, or NULL */
    unsigned speed;      /* replay at this many times real time; 0: follow the log */
    unsigned poll_ms;    /* follow: wait between reads */
    bool once;           /* verify the log as it is, print one plain frame, exit */
    bool live;           /* once: a live copy; a partial record at its end is left out */
    unsigned rows, cols; /* once: the frame size */
} gbcon_opts_t;

#define GBCON_SEP 0xffu /* a line's sev: the separator a boot starts with */

typedef struct {
    uint32_t sev;
    uint32_t boot; /* auditd's boot when the record came: older boots are dimmed */
    char text[GBCON_LINE];
} gbcon_line_t;

/* A ring of shown lines, oldest first from `head`. */
typedef struct {
    gbcon_line_t line[GBCON_TL_MAX];
    uint32_t head, n, cap;
} gbcon_ring_t;

enum gbcon_mon {
    GBCON_MON_UNKNOWN = 0,
    GBCON_MON_HEALTHY,
    GBCON_MON_SUSPECT,
    GBCON_MON_BLIND,
    GBCON_MON_GAP
};

/* What the monitor and the vaults counted. */
typedef struct {
    uint64_t dropped; /* events lost to the trace: sentryd's dropped_total */
    uint64_t gaps, misses, l3, l4, restarts, alerts, fails;
} gbcon_counts_t;

typedef struct {
    /* the log */
    uint64_t records, first_seq, last_seq;
    uint32_t boot; /* auditd's boot counter in the last AUDIT_START */
    bool pinned;
    char key_hex[GBC_SHA256_LEN * 2u + 1u]; /* the pinned fingerprint */
    bool fault;
    char fault_text[GBCON_REASON];

    /* timeline: the records worth reading, and every record */
    gbcon_ring_t events, all;
    uint64_t routine; /* records left out of `events` */
    gbcon_ring_t alerts;

    /* counts since auditd's last start (this boot), and over the whole log;
     * the log's drops are the sum of each boot's highest dropped_total */
    gbcon_counts_t now, log;
    uint64_t dropped_before; /* drops of the boots before this one */

    /* vault state, from keyd's, vaultd's, gbmaint's and auditd's records */
    bool enrolled[GB_MAX_DRIVERS + 1u];
    uint32_t owner;  /* 0: none seen */
    uint32_t active; /* the logged-in driver, 0: none */
    bool lockdown;
    char lock_reason[GBCON_REASON];
    bool erase_pending;
    uint32_t epoch; /* 0: not seen */
    uint32_t erase_certs;
    char last_vault[GBCON_LINE];

    /* the monitor, from sentryd's records */
    enum gbcon_mon mon;

    /* the monitor, from SENTRY_STATUS */
    bool have_status;
    enum gbcon_mon st_mon;
    uint64_t st_drops, st_canary; /* st_canary: canaryd's last tick, its CLOCK_MONOTONIC ns */
    uint32_t st_alerts, st_lockdown;
    time_t status_at;
    char status_err[GBCON_REASON];
} gbcon_t;

/* argv as given to main. 0 on success; GBV_USAGE (message on err) if not. */
int gbcon_parse(int argc, char *const argv[], gbcon_opts_t *o, FILE *err);

void gbcon_init(gbcon_t *c, const gbcon_opts_t *o);

/* One verified record. */
void gbcon_feed(gbcon_t *c, const gb_event_t *e);

/* The verifier's verdict so far: a fault or problem turns the console red. */
void gbcon_verdict(gbcon_t *c, const gbv_t *g);

/* The interactive console's exit: the verdict on everything g verified (a
 * replay quit early still reports a fault it has not shown yet), one line on
 * out, and the exit status: GBV_OK, GBV_FAULT, or GBV_USAGE (message on err)
 * if reading the log failed. */
int gbcon_finish(gbcon_t *c, const gbv_t *g, bool read_failed, const char *log, FILE *out,
                 FILE *err);

/* -1: verify everything in fd now, feeding c, and take the verdict. Bytes
 * after the last whole record are a fault (TRUNCATED, as gbverify says)
 * unless live: then they are a record still being written and are left out.
 * Returns the I/O status; the verdict is gbv_clean(g) and c->fault. */
gb_status_t gbcon_once(gbcon_t *c, gbv_t *g, int fd, bool live);

/* One line from "gbctl sentry-status", read at `now`. False if it is not
 * one (the pane then says what it was). */
bool gbcon_status(gbcon_t *c, const char *line, time_t now);

/* Draw the whole screen into out: rows x cols cells, from the top left.
 * all: show every record in the timeline. style: GBCON_COLOR and
 * GBCON_UTF8, or 0 for plain text (one line per row). */
void gbcon_render(const gbcon_t *c, FILE *out, unsigned rows, unsigned cols, bool all, time_t now,
                  unsigned style);

/* True if a record of this kind is routine (hidden from the timeline by
 * default): allowed abilities, attaches, process starts and ends, canary
 * ticks, and the record cap's counts. */
bool gbcon_routine(const gb_event_t *e);

#endif /* GBCONSOLE_H */
