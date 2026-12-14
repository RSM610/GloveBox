/*
 * gbcarve.c - raw image search on the host (H1). See gbcarve.h.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "gbcarve.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define LINE_MAX_LEN 4096u
#define LIST_MAX     (16u << 20) /* bytes in a list file */

_Static_assert(GBC_PATTERN_BYTES >= GBC_MAX_BYTES, "hex patterns fit");
_Static_assert(GBC_PATTERN_BYTES >= 2u * GBC_MAX_TEXT, "UTF-16 markers fit");
_Static_assert(4u + 2u * GBC_MAX_BYTES <= LINE_MAX_LEN, "a full hex line fits a line");

static const char *const FORM_NAME[] = {"ascii", "utf-16le", "utf-16be", "bytes"};

/* ---- output ---- */

/* Printable ASCII as is; anything else, and " and \, as \xHH. */
static void put_escaped(FILE *out, const char *s)
{
    for (size_t i = 0; s[i] != '\0'; i++) {
        const unsigned char c = (unsigned char)s[i];
        if (c >= 0x20u && c < 0x7fu && c != '\\' && c != '"')
            (void)fputc(c, out);
        else
            (void)fprintf(out, "\\x%02x", c);
    }
}

/* ---- arguments ---- */

static int usage(FILE *err, const char *why)
{
    if (why != NULL)
        (void)fprintf(err, "gbcarve: %s\n", why);
    (void)fputs("usage: gbcarve -l LIST [-r FROM:LENGTH] [-z BLOCK] [-n MAX] IMAGE\n"
                "  -l  patterns, one per line: text (searched as ASCII, UTF-16LE and\n"
                "      UTF-16BE) or hex:<bytes>; # starts a comment line\n"
                "  -r  search only LENGTH bytes from byte FROM (a partition)\n"
                "  -z  also report BLOCK-byte blocks that are not all zero (512 to 1048576,\n"
                "      a power of two; FROM must be a multiple of it)\n"
                "  -n  offsets listed per pattern, and nonzero runs listed (default 20)\n"
                "exit: 0 nothing found, 1 something found, 2 usage or I/O error\n",
                err);
    return GBC_USAGE;
}

static int hexval(char c);

/* A whole number: decimal, or hex after 0x. Never octal: a zero-padded
 * offset means what it says. */
static bool parse_u64(const char *s, uint64_t *v)
{
    if (s == NULL)
        return false;
    int base = 10;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        base = 16;
        s += 2;
    }
    if (base == 16 ? hexval(*s) < 0 : (*s < '0' || *s > '9'))
        return false; /* also refuses an empty number, a sign, a space */
    errno = 0;
    char *end = NULL;
    const unsigned long long x = strtoull(s, &end, base);
    if (errno != 0 || end == s || *end != '\0')
        return false;
    *v = (uint64_t)x;
    return true;
}

static bool parse_range(const char *s, uint64_t *from, uint64_t *len)
{
    const char *colon = strchr(s, ':');
    char a[64];
    if (colon == NULL || (size_t)(colon - s) >= sizeof a)
        return false;
    memcpy(a, s, (size_t)(colon - s));
    a[colon - s] = '\0';
    return parse_u64(a, from) && parse_u64(colon + 1, len) && *len != 0u &&
           *from <= UINT64_MAX - *len;
}

int gbc_parse(int argc, char *const argv[], gbc_opts_t *o, FILE *err)
{
    memset(o, 0, sizeof *o);
    o->max_offsets = 20u;
    o->chunk = (size_t)1 << 20;
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        const bool takes_value = strcmp(a, "-l") == 0 || strcmp(a, "-r") == 0 ||
                                 strcmp(a, "-z") == 0 || strcmp(a, "-n") == 0;
        if (takes_value && i + 1 >= argc)
            return usage(err, "option needs a value");
        if (strcmp(a, "-l") == 0) {
            o->list = argv[++i];
        } else if (strcmp(a, "-r") == 0) {
            if (!parse_range(argv[++i], &o->from, &o->length))
                return usage(err, "-r takes FROM:LENGTH, two whole numbers with LENGTH not 0 and "
                                  "FROM + LENGTH within 64 bits");
        } else if (strcmp(a, "-z") == 0) {
            uint64_t b = 0;
            if (!parse_u64(argv[++i], &b) || b < 512u || b > (1u << 20) || (b & (b - 1u)) != 0u)
                return usage(err, "-z takes a power of two from 512 to 1048576");
            o->zero_block = (uint32_t)b;
        } else if (strcmp(a, "-n") == 0) {
            uint64_t n = 0;
            if (!parse_u64(argv[++i], &n) || n > 100000u)
                return usage(err, "-n takes 0 to 100000");
            o->max_offsets = (size_t)n;
        } else if (strcmp(a, "-h") == 0) {
            return usage(err, NULL);
        } else if (a[0] == '-' || o->image != NULL) {
            return usage(err, a[0] == '-' ? "unknown option" : "one image only");
        } else {
            o->image = a;
        }
    }
    if (o->image == NULL || o->list == NULL)
        return usage(err, "give a list (-l) and an image");
    if (o->zero_block != 0u && o->from % o->zero_block != 0u)
        return usage(err, "with -z, FROM must be a multiple of the block size");
    return 0;
}

/* ---- the list ---- */

static int hexval(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

static int bad_line(FILE *err, const char *list, unsigned line, const char *why)
{
    (void)fputs("gbcarve: ", err);
    put_escaped(err, list);
    (void)fprintf(err, " line %u: %s\n", line, why);
    return GBC_USAGE;
}

static gbc_pattern_t *add(gbc_t *c)
{
    if (c->npat >= GBC_MAX_PATTERNS)
        return NULL;
    gbc_pattern_t *p = &c->pat[c->npat++];
    memset(p, 0, sizeof *p);
    return p;
}

int gbc_load_list(gbc_t *c, const gbc_opts_t *o, FILE *err)
{
    memset(c, 0, sizeof *c);
    c->pat = calloc(GBC_MAX_PATTERNS, sizeof *c->pat);
    if (c->pat == NULL)
        return usage(err, "out of memory");
    const int fd = open(o->list, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    struct stat sb;
    if (fd < 0 || fstat(fd, &sb) != 0 || !S_ISREG(sb.st_mode) || sb.st_size > (off_t)LIST_MAX) {
        if (fd >= 0)
            (void)close(fd);
        return usage(err, "cannot read the list as a regular file");
    }
    FILE *f = fdopen(fd, "r");
    if (f == NULL) {
        (void)close(fd);
        return usage(err, "cannot read the list");
    }
    char *line = NULL;
    size_t cap = 0;
    ssize_t got;
    unsigned n = 0;
    int rc = 0;
    while (rc == 0 && (got = getline(&line, &cap, f)) >= 0) {
        n++;
        size_t len = (size_t)got;
        if (memchr(line, '\0', len) != NULL) {
            rc = bad_line(err, o->list, n, "a NUL byte in the line");
            break;
        }
        while (len > 0u && (line[len - 1u] == '\n' || line[len - 1u] == '\r'))
            line[--len] = '\0';
        if (len > LINE_MAX_LEN) {
            rc = bad_line(err, o->list, n, "line too long");
            break;
        }
        if (len == 0u || line[0] == '#')
            continue;
        bool hex_prefix = len >= 4u;
        for (size_t i = 0; hex_prefix && i < 4u; i++)
            hex_prefix = (line[i] | 0x20) == "hex:"[i];
        if (hex_prefix && strncmp(line, "hex:", 4) != 0) {
            rc = bad_line(err, o->list, n, "write the hex: prefix in lower case");
            break;
        }
        if (strncmp(line, "hex:", 4) == 0) {
            const char *h = line + 4;
            const size_t hl = len - 4u;
            gbc_pattern_t *p = add(c);
            if (p == NULL) {
                rc = bad_line(err, o->list, n, "more than 256 patterns");
                break;
            }
            if (hl == 0u || hl % 2u != 0u || hl / 2u > GBC_MAX_BYTES) {
                rc = bad_line(err, o->list, n, "hex: takes 1 to 1024 bytes as pairs of digits");
                break;
            }
            for (size_t i = 0; i < hl / 2u && rc == 0; i++) {
                const int hi = hexval(h[2u * i]), lo = hexval(h[2u * i + 1u]);
                if (hi < 0 || lo < 0)
                    rc = bad_line(err, o->list, n, "not a hex digit");
                else
                    p->bytes[i] = (uint8_t)(hi << 4 | lo);
            }
            p->len = hl / 2u;
            p->form = GBC_BYTES;
            p->line = n;
            continue;
        }
        if (len > GBC_MAX_TEXT) {
            rc = bad_line(err, o->list, n, "a text marker is at most 256 characters");
            break;
        }
        if (line[0] == ' ' || line[len - 1u] == ' ') {
            rc = bad_line(err, o->list, n,
                          "leading or trailing space (search for spaces with hex:20...)");
            break;
        }
        for (size_t i = 0; i < len && rc == 0; i++)
            if ((unsigned char)line[i] < 0x20u || (unsigned char)line[i] > 0x7eu)
                rc = bad_line(err, o->list, n, "a text marker is printable ASCII");
        for (unsigned form = GBC_ASCII; rc == 0 && form <= GBC_UTF16BE; form++) {
            gbc_pattern_t *p = add(c);
            if (p == NULL) {
                rc = bad_line(err, o->list, n, "more than 256 patterns");
                break;
            }
            p->form = (enum gbc_form)form;
            p->line = n;
            memcpy(p->text, line, len + 1u);
            for (size_t i = 0; i < len; i++) {
                const uint8_t ch = (uint8_t)line[i];
                if (form == GBC_ASCII) {
                    p->bytes[i] = ch;
                } else {
                    p->bytes[2u * i + (form == GBC_UTF16LE ? 0u : 1u)] = ch;
                    p->bytes[2u * i + (form == GBC_UTF16LE ? 1u : 0u)] = 0u;
                }
            }
            p->len = form == GBC_ASCII ? len : 2u * len;
        }
    }
    if (rc == 0 && ferror(f))
        rc = usage(err, "read error on the list");
    free(line);
    (void)fclose(f);
    if (rc == 0 && c->npat == 0u)
        rc = usage(err, "the list holds no patterns");
    for (size_t i = 0; rc == 0 && i < c->npat; i++) {
        if (c->pat[i].len > c->maxlen)
            c->maxlen = c->pat[i].len;
        if (o->max_offsets != 0u) {
            c->pat[i].at = calloc(o->max_offsets, sizeof *c->pat[i].at);
            if (c->pat[i].at == NULL)
                rc = usage(err, "out of memory");
        }
    }
    if (rc == 0 && o->zero_block != 0u && o->max_offsets != 0u) {
        c->run = calloc(o->max_offsets, sizeof *c->run);
        if (c->run == NULL)
            rc = usage(err, "out of memory");
    }
    return rc;
}

void gbc_free(gbc_t *c)
{
    if (c->pat != NULL)
        for (size_t i = 0; i < c->npat; i++)
            free(c->pat[i].at);
    free(c->pat);
    free(c->run);
    memset(c, 0, sizeof *c);
}

/* ---- the scan ---- */

static gb_status_t read_at(int fd, uint8_t *p, size_t n, uint64_t off)
{
    size_t got = 0;
    while (got < n) {
        const ssize_t r = pread(fd, p + got, n - got, (off_t)(off + got));
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0)
            return GB_EINVAL;
        got += (size_t)r;
    }
    return GB_OK;
}

static void found(gbc_pattern_t *p, uint64_t at, size_t keep)
{
    if (p->kept < keep)
        p->at[p->kept++] = at;
    p->count++;
}

/* Matches of p in buf[0..n) that end past `fresh_from` (those wholly in the
 * carried-over tail were counted with the chunk before). */
static void search(gbc_pattern_t *p, const uint8_t *buf, size_t n, size_t fresh_from, uint64_t base,
                   size_t keep)
{
    if (p->len > n)
        return;
    const size_t last = n - p->len;
    size_t i = fresh_from + 1u > p->len ? fresh_from + 1u - p->len : 0u;
    while (i <= last) {
        const uint8_t *hit = memchr(buf + i, p->bytes[0], last - i + 1u);
        if (hit == NULL)
            break;
        i = (size_t)(hit - buf);
        if (memcmp(hit, p->bytes, p->len) == 0)
            found(p, base + i, keep);
        i++;
    }
}

static bool all_zero(const uint8_t *p, size_t n)
{
    uint8_t acc = 0;
    for (size_t i = 0; i < n; i++)
        acc |= p[i];
    return acc == 0u;
}

static void block(gbc_t *c, uint64_t at, size_t len, bool zero, size_t keep)
{
    if (zero) {
        c->in_run = false;
        return;
    }
    c->nonzero++;
    if (c->in_run) {
        if (c->runs <= keep)
            c->run[c->runs - 1u][1] = at + len;
        return;
    }
    c->in_run = true;
    c->runs++;
    if (c->runs <= keep) {
        c->run[c->runs - 1u][0] = at;
        c->run[c->runs - 1u][1] = at + len;
    }
}

/* The image's size: a regular file's length, or a block device's. */
static bool image_size(int fd, uint64_t *size)
{
    struct stat sb;
    if (fstat(fd, &sb) != 0)
        return false;
    if (S_ISREG(sb.st_mode)) {
        *size = sb.st_size < 0 ? 0u : (uint64_t)sb.st_size;
        return true;
    }
    if (!S_ISBLK(sb.st_mode))
        return false;
    const off_t end = lseek(fd, 0, SEEK_END);
    if (end < 0)
        return false;
    *size = (uint64_t)end;
    return true;
}

int gbc_scan(gbc_t *c, const gbc_opts_t *o, FILE *err)
{
    const int fd = open(o->image, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    uint64_t size = 0;
    if (fd < 0 || !image_size(fd, &size)) {
        if (fd >= 0)
            (void)close(fd);
        return usage(err, "cannot read the image as a regular file or block device");
    }
    c->start = o->from;
    c->end = o->length == 0u ? size : o->from + o->length;
    if (c->start > size || c->end > size || c->start > c->end) {
        (void)close(fd);
        return usage(err, "the range is not inside the image");
    }
    if (c->end == c->start) {
        (void)close(fd);
        return usage(err, "the image (or the range) is empty: nothing to search");
    }
    size_t chunk = o->chunk == 0u ? (size_t)1 << 20 : o->chunk;
    if (o->zero_block != 0u && chunk % o->zero_block != 0u)
        chunk += o->zero_block - chunk % o->zero_block;
    const size_t tail_cap = c->maxlen > 0u ? c->maxlen - 1u : 0u;
    uint8_t *buf = malloc(tail_cap + chunk);
    if (buf == NULL) {
        (void)close(fd);
        return usage(err, "out of memory");
    }
    size_t tail = 0;
    int rc = 0;
    for (uint64_t pos = c->start; pos < c->end;) {
        const size_t want = c->end - pos < chunk ? (size_t)(c->end - pos) : chunk;
        if (read_at(fd, buf + tail, want, pos) != GB_OK) {
            rc = usage(err, "read error, or the image got shorter while being read");
            break;
        }
        const size_t n = tail + want;
        const uint64_t base = pos - tail;
        for (size_t i = 0; i < c->npat; i++)
            search(&c->pat[i], buf, n, tail, base, o->max_offsets);
        for (size_t k = 0; o->zero_block != 0u && k < want; k += o->zero_block) {
            const size_t bl = want - k < o->zero_block ? want - k : o->zero_block;
            block(c, pos + k, bl, all_zero(buf + tail + k, bl), o->max_offsets);
        }
        const size_t keep = n < tail_cap ? n : tail_cap;
        memmove(buf, buf + n - keep, keep);
        tail = keep;
        pos += want;
    }
    free(buf);
    (void)close(fd);
    return rc;
}

/* ---- the report ---- */

int gbc_report(const gbc_t *c, const gbc_opts_t *o, FILE *out)
{
    (void)fputs("image \"", out);
    put_escaped(out, o->image);
    (void)fprintf(out, "\", bytes %llu to %llu (%llu bytes)\n", (unsigned long long)c->start,
                  (unsigned long long)c->end, (unsigned long long)(c->end - c->start));
    uint64_t matches = 0;
    for (size_t i = 0; i < c->npat; i++) {
        const gbc_pattern_t *p = &c->pat[i];
        matches += p->count;
        (void)fputs(p->count != 0u ? "FOUND " : "none  ", out);
        if (p->form == GBC_BYTES) {
            (void)fprintf(out, "hex pattern on list line %u (%zu bytes)", p->line, p->len);
        } else {
            (void)fputc('"', out);
            put_escaped(out, p->text);
            (void)fprintf(out, "\" %s", FORM_NAME[p->form]);
        }
        if (p->count == 0u) {
            (void)fputc('\n', out);
            continue;
        }
        (void)fprintf(out, ": %llu", (unsigned long long)p->count);
        for (size_t k = 0; k < p->kept; k++)
            (void)fprintf(out, "%s %llu", k == 0u ? " at" : ",", (unsigned long long)p->at[k]);
        if (p->kept != 0u && p->count > p->kept)
            (void)fprintf(out, ", and %llu more", (unsigned long long)(p->count - p->kept));
        (void)fputc('\n', out);
    }
    if (o->zero_block != 0u) {
        (void)fprintf(out, "nonzero %u-byte blocks: ", (unsigned)o->zero_block);
        if (c->nonzero == 0u) {
            (void)fputs("none\n", out);
        } else {
            (void)fprintf(out, "%llu in %llu runs", (unsigned long long)c->nonzero,
                          (unsigned long long)c->runs);
            const uint64_t shown = c->runs < o->max_offsets ? c->runs : o->max_offsets;
            const uint64_t more = c->runs - shown;
            for (uint64_t k = 0; k < shown; k++)
                (void)fprintf(out, "%s %llu-%llu", k == 0u ? ":" : ",",
                              (unsigned long long)c->run[k][0],
                              (unsigned long long)(c->run[k][1] - 1u));
            if (shown != 0u && more != 0u)
                (void)fprintf(out, ", and %llu more", (unsigned long long)more);
            (void)fputc('\n', out);
        }
    }
    if (matches == 0u && c->nonzero == 0u) {
        (void)fputs("RESULT NONE: nothing found\n", out);
        return GBC_NONE;
    }
    (void)fprintf(out, "RESULT FOUND: %llu matches", (unsigned long long)matches);
    if (o->zero_block != 0u)
        (void)fprintf(out, ", %llu nonzero blocks", (unsigned long long)c->nonzero);
    (void)fputc('\n', out);
    return GBC_FOUND;
}

int gbc_run(const gbc_opts_t *o, FILE *out, FILE *err)
{
    gbc_t c;
    int rc = gbc_load_list(&c, o, err);
    if (rc == 0)
        rc = gbc_scan(&c, o, err);
    if (rc == 0)
        rc = gbc_report(&c, o, out);
    gbc_free(&c);
    /* a report that was not written is no result: never exit 0 on it */
    if (rc != GBC_USAGE && (fflush(out) != 0 || ferror(out))) {
        (void)fputs("gbcarve: cannot write the report\n", err);
        return GBC_USAGE;
    }
    return rc;
}
