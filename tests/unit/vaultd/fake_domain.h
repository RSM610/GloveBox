/*
 * fake_domain.h - the filesystem's encryption domains (vaultd_domain_ops_t)
 * as a model, for the vaultd and app tests: which domains exist, which are
 * unlocked, under which master key, and which directory each was given.
 * A wrong key does not unlock; a remove forgets the key.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef GB_TEST_FAKE_DOMAIN_H
#define GB_TEST_FAKE_DOMAIN_H

#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "vaultd.h"

enum { FD_ADD = 1, FD_ASSIGN, FD_UNLOCK, FD_LOCK, FD_REMOVE };

static struct {
    bool exists[GB_MAX_DRIVERS + 1u];
    bool unlocked[GB_MAX_DRIVERS + 1u];
    gb_key_t key[GB_MAX_DRIVERS + 1u];
    char dir[GB_MAX_DRIVERS + 1u][128];
    size_t key_size;  /* what key_size() says */
    bool no_crypto;   /* check() fails */
    int fail_lock;    /* lock of this domain fails; 0 = none */
    int fail_remove;  /* remove of this domain, if it exists, fails; 0 = none */
    bool fail_add;    /* add fails */
    bool fail_assign; /* assign fails */
    int ops[1024], op_d[1024];
    size_t nops;
} fdom;

static inline void fdom_log(int op, gb_driver_id_t d)
{
    if (fdom.nops < sizeof fdom.ops / sizeof fdom.ops[0]) {
        fdom.ops[fdom.nops] = op;
        fdom.op_d[fdom.nops++] = (int)d;
    }
}

static inline gb_status_t fdom_check(void *ctx)
{
    (void)ctx;
    return fdom.no_crypto ? GB_ECRYPTO : GB_OK;
}

static inline size_t fdom_key_size(void *ctx)
{
    (void)ctx;
    return fdom.key_size;
}

static inline gb_status_t fdom_add(void *ctx, gb_driver_id_t d, const gb_key_t *master)
{
    (void)ctx;
    fdom_log(FD_ADD, d);
    if (fdom.fail_add)
        return GB_EBUSY;
    if (fdom.exists[d])
        return GB_EBUSY;
    if (master->len != fdom.key_size)
        return GB_EINVAL;
    fdom.exists[d] = true;
    fdom.unlocked[d] = true;
    fdom.key[d] = *master;
    return GB_OK;
}

static inline gb_status_t fdom_assign(void *ctx, gb_driver_id_t d, const char *dir)
{
    (void)ctx;
    fdom_log(FD_ASSIGN, d);
    if (fdom.fail_assign || !fdom.exists[d] || !fdom.unlocked[d])
        return GB_EBUSY;
    (void)snprintf(fdom.dir[d], sizeof fdom.dir[d], "%s", dir);
    return GB_OK;
}

static inline gb_status_t fdom_unlock(void *ctx, gb_driver_id_t d, const gb_key_t *master)
{
    (void)ctx;
    fdom_log(FD_UNLOCK, d);
    if (!fdom.exists[d])
        return GB_ENOENT;
    if (master->len != fdom.key[d].len || memcmp(master->b, fdom.key[d].b, master->len) != 0)
        return GB_ECRYPTO;
    fdom.unlocked[d] = true;
    return GB_OK;
}

static inline gb_status_t fdom_lock(void *ctx, gb_driver_id_t d)
{
    (void)ctx;
    fdom_log(FD_LOCK, d);
    if (fdom.fail_lock == (int)d)
        return GB_EBUSY;
    fdom.unlocked[d] = false;
    return GB_OK;
}

static inline gb_status_t fdom_remove(void *ctx, gb_driver_id_t d)
{
    (void)ctx;
    fdom_log(FD_REMOVE, d);
    if (!fdom.exists[d])
        return GB_ENOENT;
    if (fdom.fail_remove == (int)d)
        return GB_EBUSY;
    fdom.exists[d] = false;
    fdom.unlocked[d] = false;
    gb_key_wipe(&fdom.key[d]);
    fdom.dir[d][0] = '\0';
    return GB_OK;
}

/* A clean model (every domain gone, 64-byte keys) and its ops table. */
static inline vaultd_domain_ops_t fdom_reset(void)
{
    memset(&fdom, 0, sizeof fdom);
    fdom.key_size = 64;
    return (vaultd_domain_ops_t){fdom_check,  fdom_key_size, fdom_add,    fdom_assign,
                                 fdom_unlock, fdom_lock,     fdom_remove, NULL};
}

/* How many unlocked domains there are. */
static inline size_t fdom_unlocked_count(void)
{
    size_t n = 0;
    for (gb_driver_id_t d = 1; d <= GB_MAX_DRIVERS; d++)
        n += fdom.unlocked[d];
    return n;
}

#endif
