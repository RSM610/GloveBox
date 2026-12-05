/*
 * fuzz_gbaudit.c - libFuzzer target for the audit log verifier, which reads
 * log files that may have been edited by an attacker (gbverify reads copies).
 *
 * Properties: no crash; a log that verifies is exactly a header plus whole
 * records; the incremental and whole-buffer verifiers agree. Inputs whose
 * last byte is odd are checked against a pinned key (the first 32 bytes),
 * and those whose last byte has bit 1 set against a pinned fingerprint (the
 * first 32 bytes too). The anchor-file decoder takes the first
 * GBA_ANCHOR_LEN bytes: what it accepts encodes back to the same bytes.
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
    const uint8_t *fp = (size >= 32u && (data[size - 1u] & 2u) != 0u) ? data : NULL;
    gba_verify_begin(&whole, pin);
    gba_verify_fingerprint(&whole, fp);
    const enum gba_fault f = gba_verify_buffer(&whole, data, size);
    const size_t len = gba_rec_len();
    if (f == GBA_OK && (size < GBA_HDR_LEN || (size - GBA_HDR_LEN) % len != 0u ||
                        whole.records != (size - GBA_HDR_LEN) / len))
        abort();

    gba_verify_begin(&step, pin);
    gba_verify_fingerprint(&step, fp);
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

    uint64_t seq = 0;
    uint8_t hash[GBC_SHA256_LEN], sig[GBC_ED25519_SIG];
    const size_t an = size < GBA_ANCHOR_LEN ? size : GBA_ANCHOR_LEN;
    if (gba_anchor_decode(data, an, &seq, hash, sig)) {
        uint8_t back[GBA_ANCHOR_LEN];
        gba_anchor_encode(seq, hash, sig, back);
        if (an != GBA_ANCHOR_LEN || seq == 0u || memcmp(back, data, an) != 0)
            abort();
    }
    return 0;
}
