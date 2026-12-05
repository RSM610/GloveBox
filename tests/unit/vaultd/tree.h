/*
 * tree.h - directory helpers for the vaultd tests, in plain POSIX C (no
 * shell): remove a tree, find the files under a directory, search their
 * bytes.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef TEST_TREE_H
#define TEST_TREE_H

#include <dirent.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* rm -r path. Returns 0 on success. */
static inline int tree_remove(const char *path)
{
    struct stat sb;
    if (lstat(path, &sb) != 0)
        return -1;
    if (!S_ISDIR(sb.st_mode))
        return unlink(path);
    DIR *dp = opendir(path);
    if (dp == NULL)
        return -1;
    int rc = 0;
    const struct dirent *e;
    while (rc == 0 && (e = readdir(dp)) != NULL) {
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
            continue;
        char p[512];
        const int n = snprintf(p, sizeof p, "%s/%s", path, e->d_name);
        rc = (n < 0 || (size_t)n >= sizeof p) ? -1 : tree_remove(p);
    }
    (void)closedir(dp);
    return rc == 0 ? rmdir(path) : rc;
}

/* true when any regular file under path contains needle. */
static inline bool tree_contains(const char *path, const char *needle)
{
    struct stat sb;
    if (lstat(path, &sb) != 0)
        return false;
    if (S_ISDIR(sb.st_mode)) {
        DIR *dp = opendir(path);
        if (dp == NULL)
            return false;
        bool found = false;
        const struct dirent *e;
        while (!found && (e = readdir(dp)) != NULL) {
            if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
                continue;
            char p[512];
            const int n = snprintf(p, sizeof p, "%s/%s", path, e->d_name);
            found = n > 0 && (size_t)n < sizeof p && tree_contains(p, needle);
        }
        (void)closedir(dp);
        return found;
    }
    FILE *f = fopen(path, "rb");
    if (f == NULL)
        return false;
    static unsigned char buf[16384];
    const size_t len = fread(buf, 1, sizeof buf, f);
    (void)fclose(f);
    const size_t nl = strlen(needle);
    for (size_t i = 0; nl > 0u && i + nl <= len; i++)
        if (memcmp(buf + i, needle, nl) == 0)
            return true;
    return false;
}

/* The path of the only regular file in dir whose name does not end in
 * ".tmp". Returns false if there is not exactly one. */
static inline bool tree_only_file(const char *dir, char *out, size_t cap)
{
    DIR *dp = opendir(dir);
    if (dp == NULL)
        return false;
    int seen = 0;
    const struct dirent *e;
    while ((e = readdir(dp)) != NULL) {
        const size_t n = strlen(e->d_name);
        if (e->d_name[0] == '.' || (n > 4u && strcmp(e->d_name + n - 4u, ".tmp") == 0))
            continue;
        if (++seen == 1) {
            const int w = snprintf(out, cap, "%s/%s", dir, e->d_name);
            if (w < 0 || (size_t)w >= cap)
                seen = 2;
        }
    }
    (void)closedir(dp);
    return seen == 1;
}

#endif /* TEST_TREE_H */
