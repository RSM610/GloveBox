/*
 * ossl_fail.h - make OpenSSL's own allocations fail on demand, so a test can
 * show that a memory failure inside a crypto call is reported as one
 * (GB_EBUSY) and never as a bad key or tag (GB_ECRYPTO).
 * ossl_fail_install() must run before anything else uses OpenSSL: OpenSSL
 * refuses new allocators once it has allocated.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef GB_TEST_OSSL_FAIL_H
#define GB_TEST_OSSL_FAIL_H

#include <stdint.h>
#include <stdlib.h>

#include <openssl/crypto.h>

/* OpenSSL allocations larger than this many bytes fail. SIZE_MAX: none. */
static size_t ossl_fail_over = SIZE_MAX;

static void *ossl_fail_malloc(size_t n, const char *file, int line)
{
    (void)file;
    (void)line;
    return n > ossl_fail_over ? NULL : malloc(n);
}

static void *ossl_fail_realloc(void *p, size_t n, const char *file, int line)
{
    (void)file;
    (void)line;
    return n > ossl_fail_over ? NULL : realloc(p, n);
}

static void ossl_fail_free(void *p, const char *file, int line)
{
    (void)file;
    (void)line;
    free(p);
}

/* 1 if installed, 0 if OpenSSL had already allocated. */
static int ossl_fail_install(void)
{
    return CRYPTO_set_mem_functions(ossl_fail_malloc, ossl_fail_realloc, ossl_fail_free);
}

#endif
