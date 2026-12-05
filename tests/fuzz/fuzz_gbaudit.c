/*
 * fuzz_gbaudit.c - libFuzzer target for the audit log verifier, which reads
 * log files that may have been edited by an attacker (gbverify reads copies).
 *
 * Properties: no crash; a log that verifies is exactly a header plus whole
 * records; the incremental and whole-buffer verifiers agree. Inputs whose
 * last byte is odd are checked against a pinned key (the first 32 bytes).
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "gbaudit.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    gba_verifier_t whole, step;
    const uint8_t *pin = (size >= 32u && (data[size - 1u] & 1u) != 0u) ? data : NULL;
    gba_verify_begin(&whole, pin);
    const enum gba_fault f = gba_verify_buffer(&whole, data, size);
    const size_t len = gba_rec_len();
    if (f == GBA_OK && (size < GBA_HDR_LEN || (size - GBA_HDR_LEN) % len != 0u ||
                        whole.records != (size - GBA_HDR_LEN) / len))
        abort();

    gba_verify_begin(&step, pin);
    if (gba_verify_header(&step, data, size) == GBA_OK) {
        for (size_t off = GBA_HDR_LEN; off < size; off += len) {
            const size_t left = size - off;
            gb_event_t e;
            if (gba_verify_record(&step, data + off, left < len ? left : len, &e) != GBA_OK)
                break;
            if (e.seq != step.last_seq)
                abort();
        }
        (void)gba_verify_end(&step);
    }
    if (step.fault != whole.fault || step.records != whole.records)
        abort();
    return 0;
}
