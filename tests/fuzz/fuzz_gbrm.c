/*
 * fuzz_gbrm.c - libFuzzer target for the message handler entry (UT-M3-02).
 *
 * The first four bytes choose path, class, subtype and caller role; the
 * rest is the message. Properties: no crash, and an accepted request is
 * always allowed by the table and always re-encodes cleanly.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "gbrm.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static gb_msg_t msg;
    static uint8_t out[GB_WIRE_MAX];
    enum gbrm_step step;
    size_t n = 0;

    if (size < 4)
        return 0;
    const enum gb_path path = (enum gb_path)(data[0] % (GB_PATH_COUNT + 1));
    const uint32_t cls = data[1] % 8u;
    const uint8_t sub = data[2];
    const enum gb_role role = (enum gb_role)(data[3] % (GB_ROLE_COUNT + 1));

    gb_status_t st = gbrm_validate(path, cls, sub, role, data + 4, size - 4, &msg, &step);
    if (st != GB_OK) {
        if (step == GBRM_OK)
            __builtin_trap(); /* a rejection must name its step */
        return 0;
    }
    if (step != GBRM_OK || !gbrm_allowed(path, sub, role))
        __builtin_trap(); /* accepted something the table forbids */
    if (gbp_encode(&msg, out, sizeof out, &n) != GB_OK)
        __builtin_trap();
    if (n != size - 4 || memcmp(out, data + 4, n) != 0)
        __builtin_trap();
    return 0;
}
