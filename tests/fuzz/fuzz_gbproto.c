/*
 * fuzz_gbproto.c - libFuzzer target for the libgbproto decoder (UT-M1-03).
 *
 * Properties: no input crashes the decoder, and anything the decoder
 * accepts re-encodes to exactly the same bytes (one encoding per value).
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "gbproto.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static gb_msg_t msg;
    static uint8_t out[GB_WIRE_MAX];
    size_t n = 0;

    if (gbp_decode(data, size, &msg) != GB_OK)
        return 0; /* rejected input is fine */
    if (gbp_encode(&msg, out, sizeof out, &n) != GB_OK)
        __builtin_trap(); /* accepted but not re-encodable: bug */
    if (n != size || memcmp(out, data, size) != 0)
        __builtin_trap(); /* two encodings of one value: bug */
    return 0;
}
