/*
 * fuzz_gbcrypto.c - libFuzzer target for the gbcrypto decoders that take
 * untrusted input: recovery codes typed by a person, and wrapped keys read
 * from the keystore partition.
 *
 * Properties: no crash; a recovery code that decodes re-encodes to the
 * canonical spelling and decodes again to the same bytes; random bytes
 * never unwrap.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "gbcrypto.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static char text[256];
    uint8_t bytes[GB_SHARE_LEN];

    /* recovery code path */
    const size_t n = size < sizeof text - 1u ? size : sizeof text - 1u;
    memcpy(text, data, n);
    text[n] = '\0';
    if (gbc_recovery_decode(text, bytes) == GB_OK) {
        uint8_t again[GB_SHARE_LEN];
        char code[GB_RECOVERY_CHARS + 1u];
        if (gbc_recovery_encode(bytes, code) != GB_OK ||
            gbc_recovery_decode(code, again) != GB_OK || memcmp(bytes, again, sizeof bytes) != 0)
            __builtin_trap();
    }

    /* unwrap path: a fixed key and context; forged blobs must never open */
    const gb_key_t kek = {{1,  2,  3,  4,  5,  6,  7,  8,  9,  10, 11, 12, 13, 14, 15, 16,
                           17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32},
                          32};
    const gbc_wrap_ctx_t ctx = {1u, GB_WRAP_PHONE, 1u};
    gb_key_t vkey;
    if (gbc_unwrap(&kek, &ctx, data, size, &vkey) == GB_OK)
        __builtin_trap(); /* a 2^-128 event: treat as a bug */
    if (vkey.len != 0u)
        __builtin_trap();
    return 0;
}
