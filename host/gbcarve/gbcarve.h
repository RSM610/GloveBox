/*
 * gbcarve.h - search a raw disk image for data that must be gone (H1).
 *
 * Streams the image (or one byte range of it, such as a partition) and
 * looks for every pattern in a list file: text markers, each in ASCII,
 * UTF-16LE and UTF-16BE, and byte patterns written in hex (the device
 * secret and wrappers a debug build exports, scenario S2). It can also
 * report the blocks of the range that are not all zero (S2: after the
 * boot-time erase, the vault and keystore partitions hold nothing else).
 *
 * List file, one pattern per line; blank lines and lines starting with #
 * are skipped:
 *   GLOVEBOX-MARKER-A1      text, searched in all three encodings
 *   hex:00112233aabbccdd    bytes
 *
 * The image is read in chunks, so it is never held in memory whole; a
 * match that spans two chunks is found once. Overlapping matches all
 * count. Byte patterns are reported by their list line, never printed.
 *
 * Exit status: 0 nothing found, 1 something found, 2 usage or I/O error.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef GBCARVE_H
#define GBCARVE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "glovebox_msgs.h"

#define GBC_NONE  0
#define GBC_FOUND 1
#define GBC_USAGE 2

#define GBC_MAX_PATTERNS 256u
#define GBC_MAX_TEXT     256u  /* characters in a text marker */
#define GBC_MAX_BYTES    1024u /* bytes in a hex pattern */
/* room for the longest pattern: a hex one, or a text marker as UTF-16 */
#define GBC_PATTERN_BYTES (GBC_MAX_BYTES > 2u * GBC_MAX_TEXT ? GBC_MAX_BYTES : 2u * GBC_MAX_TEXT)

enum gbc_form { GBC_ASCII, GBC_UTF16LE, GBC_UTF16BE, GBC_BYTES };

typedef struct {
    enum gbc_form form;
    unsigned line;                    /* in the list file */
    char text[GBC_MAX_TEXT + 1u];     /* the marker as written; empty for bytes */
    uint8_t bytes[GBC_PATTERN_BYTES]; /* what is searched for */
    size_t len;
    uint64_t count;
    uint64_t *at; /* the first `kept` offsets */
    size_t kept;
} gbc_pattern_t;

typedef struct {
    const char *image;
    const char *list;
    uint64_t from;       /* range start */
    uint64_t length;     /* 0 = to the end */
    uint32_t zero_block; /* 0 = no block report; else the block size */
    size_t max_offsets;  /* offsets listed per pattern (and nonzero runs) */
    size_t chunk;        /* read size; a multiple of zero_block when that is set */
} gbc_opts_t;

typedef struct {
    gbc_pattern_t *pat;
    size_t npat;
    size_t maxlen;
    uint64_t start, end; /* the range searched */
    /* nonzero blocks */
    uint64_t nonzero;   /* blocks */
    uint64_t runs;      /* runs of adjacent nonzero blocks */
    uint64_t (*run)[2]; /* the first max_offsets runs: [first byte, end byte) */
    bool in_run;
} gbc_t;

/* argv as given to main. 0 on success; GBC_USAGE (message on err) if not. */
int gbc_parse(int argc, char *const argv[], gbc_opts_t *o, FILE *err);

/* Read and check the list file into c (zeroed first): 0, or GBC_USAGE
 * with a message naming the bad line on err. */
int gbc_load_list(gbc_t *c, const gbc_opts_t *o, FILE *err);

/* Search the image as o says; c must hold the loaded list. 0, or
 * GBC_USAGE with a message on err (unreadable image, bad range). */
int gbc_scan(gbc_t *c, const gbc_opts_t *o, FILE *err);

/* The report, and the exit status: GBC_NONE or GBC_FOUND. */
int gbc_report(const gbc_t *c, const gbc_opts_t *o, FILE *out);

void gbc_free(gbc_t *c);

/* The whole tool: list, scan, report. */
int gbc_run(const gbc_opts_t *o, FILE *out, FILE *err);

#endif /* GBCARVE_H */
