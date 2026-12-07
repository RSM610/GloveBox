/*
 * gbapp.h - client side shared by the demo and attack apps (M11): one
 * request and its reply over a Glovebox path, the vault record helpers the
 * benign apps use, and the names printed in the apps' output.
 *
 * The transport is passed in, so the same code runs over open() + devctl()
 * on QNX (gbapp_qnx.c) and over a fake in the unit tests.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef GBAPP_H
#define GBAPP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "gbproto.h"

/* Longest marker an app accepts: record names are "<marker>-<nnnn>" and must
 * fit GB_MAX_NAME with room to spare. */
#define GBAPP_MARKER_MAX 32u
#define GBAPP_COUNT_MAX  9999u

/* Sends req_len bytes of buf on path with devctl subtype sub; the reply
 * comes back in buf[0..cap). Returns 0 when the server replied, or an errno
 * value. *opened is false when the path itself could not be opened (the
 * connection was refused, or nothing serves the path). */
typedef int (*gbapp_xfer_fn)(void *ctx, const char *path, uint8_t sub, uint8_t *buf, size_t cap,
                             size_t req_len, bool *opened);

typedef struct {
    gbapp_xfer_fn xfer;
    void *ctx;
} gbapp_link_t;

typedef struct {
    gb_status_t st; /* the server's status, or the one the errno maps to */
    int err;        /* errno from open() or devctl(); 0 when the server replied */
    bool opened;    /* false: open() of the path failed */
    bool bad_reply; /* the reply did not decode, or had the wrong type */
} gbapp_result_t;

/* One request. req must already hold the request type the command takes
 * (gbrm table); rep receives the reply. The wire buffer is wiped before
 * return, because a request can carry a PIN or a share. */
gbapp_result_t gbapp_call(const gbapp_link_t *l, const char *path, uint8_t sub, const gb_msg_t *req,
                          gb_msg_t *rep);

/* The status a devctl() errno stands for (tab 3 "Error codes"); GB_EINVAL
 * for an errno the table does not list. */
gb_status_t gbapp_status_from_errno(int e);

/* The exit status a result stands for: 0 the server said yes; 1 the server
 * or the policy said no (a refused open, or a status or errno that tab 3
 * lists); 2 nothing usable came back (no server, an unexpected open error,
 * an errno tab 3 does not list, a bad reply). */
int gbapp_outcome(const gbapp_result_t *r);

/* True only for a refusal on permission grounds: the open failed with
 * EACCES or EPERM (the policy refused the connection), the command failed
 * with EPERM, or the reply's status is GB_EPERM. Anything else (a locked
 * vault, a crypto error, an unknown errno) is not proof that a permission
 * check said no. The attack apps use this for "denied". */
bool gbapp_refused(const gbapp_result_t *r);

/* "ok", "einval", ... ; "unknown" for anything else. Never NULL. */
const char *gbapp_status_name(gb_status_t st);

/* Prints " result=<status>" and, when an errno is involved, " errno=<n>"
 * and whether the open or the command failed. */
void gbapp_put_result(FILE *out, const gbapp_result_t *r);

/* Class names as they appear in the paths: contacts, nav, devices, tokens,
 * prefs. Returns 0 and sets *cls, or -1. */
int gbapp_class_from_name(const char *name, uint32_t *cls);

/* The class's path, e.g. "/dev/vault/nav"; NULL for an unknown class. */
const char *gbapp_class_path(uint32_t cls);

/* 1 to GBAPP_MARKER_MAX characters, each a letter, digit, '-' or '_'. */
bool gbapp_marker_ok(const char *marker);

/* Stores records "<marker>-0001" .. "<marker>-<count>" in cls, each holding
 * its own name as its value, so a scenario knows exactly which strings to
 * search for. Prints one PUT line per record and stops at the first
 * refusal. Returns 0 when all were stored, 1 when the server refused one,
 * 2 on a transport error or bad arguments. */
int gbapp_put_markers(const gbapp_link_t *l, uint32_t cls, const char *marker, unsigned count,
                      FILE *out);

/* Prints every record name of cls, page by page. Returns 0, 1 or 2 as
 * above. */
int gbapp_list(const gbapp_link_t *l, uint32_t cls, FILE *out);

/* Prints one record's value (escaped). Returns 0, 1 or 2 as above. */
int gbapp_get(const gbapp_link_t *l, uint32_t cls, const char *name, FILE *out);

/* Prints bytes as a double-quoted string: quote, backslash and anything
 * outside printable ASCII as \xHH. */
void gbapp_put_escaped(FILE *out, const uint8_t *s, size_t n);

/* The command line of navapp and phonesync. classes lists the classes the app
 * works on; with one class the commands are
 *     put MARKER COUNT | list | get NAME
 * and with several the class name comes first:
 *     put CLASS MARKER COUNT | list CLASS | get CLASS NAME
 * args are the arguments after the program name. Returns the exit status:
 * 0, 1 or 2 as above (2 also for a usage error, after printing usage). */
int gbapp_vault_cli(const char *prog, const uint32_t *classes, size_t nclasses, int argc,
                    char *const *args, const gbapp_link_t *l, FILE *out, FILE *err);

#endif /* GBAPP_H */
