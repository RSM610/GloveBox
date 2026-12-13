/*
 * keyd_export.c - the S2 debug export (test builds only); see keyd_export.h.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "keyd_export.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <openssl/crypto.h>

#define LINE_MAX_HEX ((size_t)2u * GBC_WRAPPED_MAX)
#define LINE_CAP     (LINE_MAX_HEX + 8u) /* "hex:" + hex + "\n" + NUL */

typedef struct {
    char line[KEYD_EXPORT_MAX][LINE_CAP]; /* "hex:..." without the newline */
    size_t n;
    unsigned long dropped;
} export_set_t;

/* An all-zero value is a blank field (the secret of a wiped header), never
 * a secret: as a pattern it would match every zeroed block. */
static bool blank(const uint8_t *b, size_t len)
{
    uint8_t any = 0;
    for (size_t i = 0; i < len; i++)
        any |= b[i];
    return any == 0u;
}

static void add(export_set_t *s, const uint8_t *b, size_t len)
{
    if (len == 0u || 2u * len > LINE_MAX_HEX || blank(b, len))
        return;
    char l[LINE_CAP];
    memcpy(l, "hex:", 4);
    static const char HEX[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        l[4u + 2u * i] = HEX[b[i] >> 4];
        l[5u + 2u * i] = HEX[b[i] & 15u];
    }
    l[4u + 2u * len] = '\0';
    for (size_t i = 0; i < s->n; i++)
        if (strcmp(s->line[i], l) == 0)
            return;
    if (s->n == KEYD_EXPORT_MAX)
        s->dropped++;
    else
        memcpy(s->line[s->n++], l, sizeof l);
    OPENSSL_cleanse(l, sizeof l);
}

/* The list as it stands: ENOENT is an empty one. */
static gb_status_t load(export_set_t *s, const char *path)
{
    FILE *f = fopen(path, "r");
    if (f == NULL)
        return errno == ENOENT ? GB_OK : GB_EBUSY;
    char l[LINE_CAP + 64u];
    bool first = true;
    gb_status_t st = GB_OK;
    while (st == GB_OK && fgets(l, sizeof l, f) != NULL) {
        const size_t n = strlen(l);
        if (n == 0u || l[n - 1u] != '\n') {
            st = GB_EINVAL; /* too long, or cut off */
            break;
        }
        l[n - 1u] = '\0';
        if (first && strcmp(l, KEYD_EXPORT_BANNER) != 0)
            st = GB_EINVAL; /* not ours: never overwritten */
        first = false;
        if (st != GB_OK || l[0] == '#')
            continue;
        if (strncmp(l, "hex:", 4) != 0 || n - 1u <= 4u || n - 1u > 4u + LINE_MAX_HEX ||
            (n - 5u) % 2u != 0u || strspn(l + 4, "0123456789abcdef") != n - 5u) {
            st = GB_EINVAL;
            break;
        }
        if (s->n < KEYD_EXPORT_MAX)
            memcpy(s->line[s->n++], l, n);
    }
    if (st == GB_OK && ferror(f))
        st = GB_EBUSY;
    (void)fclose(f);
    OPENSSL_cleanse(l, sizeof l);
    return st;
}

static gb_status_t store(const export_set_t *s, const char *path)
{
    char tmp[1024];
    const int w = snprintf(tmp, sizeof tmp, "%s.new", path);
    if (w <= 0 || (size_t)w >= sizeof tmp)
        return GB_EINVAL;
    (void)unlink(tmp);
    const int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, S_IRUSR | S_IWUSR);
    if (fd < 0)
        return GB_EBUSY;
    FILE *f = fdopen(fd, "w");
    if (f == NULL) {
        (void)close(fd);
        (void)unlink(tmp);
        return GB_EBUSY;
    }
    (void)fprintf(f, "%s\n# device secret and wrappers (gbcarve list, scenario S2)\n",
                  KEYD_EXPORT_BANNER);
    for (size_t i = 0; i < s->n; i++)
        (void)fprintf(f, "%s\n", s->line[i]);
    if (s->dropped != 0u)
        (void)fprintf(f, "# %lu more not kept (limit %u)\n", s->dropped, KEYD_EXPORT_MAX);
    const bool ok = fflush(f) == 0 && fsync(fd) == 0 && !ferror(f);
    if (fclose(f) != 0 || !ok || rename(tmp, path) != 0) {
        (void)unlink(tmp);
        return GB_EBUSY;
    }
    return GB_OK;
}

gb_status_t keyd_export(const ks_backend_t *ks, const char *path)
{
    if (ks == NULL || path == NULL)
        return GB_EINVAL;
    export_set_t *s = calloc(1, sizeof *s);
    if (s == NULL)
        return GB_EBUSY;
    gb_status_t st = load(s, path);
    if (st == GB_OK) {
        ks_header_t h;
        if (ks_load_header(ks, &h) == GB_OK)
            add(s, h.device_secret, sizeof h.device_secret);
        ks_header_wipe(&h);
        for (gb_driver_id_t d = 1; d <= GB_MAX_DRIVERS; d++) {
            ks_driver_t r;
            if (ks_load_driver(ks, d, &r) == GB_OK && r.enrolled != 0u) {
                add(s, r.phone, r.phone_len);
                add(s, r.recovery, r.recovery_len);
            }
            ks_driver_wipe(&r);
        }
        st = store(s, path);
    }
    OPENSSL_cleanse(s, sizeof *s);
    free(s);
    return st;
}
