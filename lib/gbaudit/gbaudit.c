/*
 * gbaudit.c - audit log sealing and verification (see gbaudit.h).
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "gbaudit.h"

#include <string.h>

static const uint8_t MAGIC[8] = {'G', 'B', 'L', 'O', 'G', '1', 0, 0};
static const char LABEL_REC[] = "GBX-AUDIT-v1";
static const char LABEL_CERT[] = "GBX-CERT-v1";
static const char LABEL_ANCHOR[] = "GBX-ANCHOR-v1";

#define LABEL_REC_LEN (sizeof LABEL_REC - 1u)
/* signing buffers hold the longest label and a whole wire message */
#define LABEL_MAX (sizeof LABEL_ANCHOR - 1u)
_Static_assert(sizeof LABEL_REC - 1u <= LABEL_MAX, "label longer than LABEL_MAX");
_Static_assert(sizeof LABEL_CERT - 1u <= LABEL_MAX, "label longer than LABEL_MAX");
#define SIG_OFF_FROM_END GBC_ED25519_SIG /* sig is the last field of a record */

static void put32(uint8_t *p, uint32_t v)
{
    for (int i = 0; i < 4; i++)
        p[i] = (uint8_t)(v >> (8 * i));
}

static void put64(uint8_t *p, uint64_t v)
{
    for (int i = 0; i < 8; i++)
        p[i] = (uint8_t)(v >> (8 * i));
}

/* Every event encodes to the same length: all its fields are fixed-width. */
size_t gba_rec_len(void)
{
    return gbp_wire_size(GB_MT_EVENT, 0u); /* events are fixed length */
}

void gba_header(uint8_t out[GBA_HDR_LEN])
{
    memcpy(out, MAGIC, sizeof MAGIC);
    put32(out + sizeof MAGIC, GBA_VERSION);
}

gb_status_t gba_genesis_prev(uint8_t out[GBC_SHA256_LEN])
{
    uint8_t h[GBA_HDR_LEN];
    gba_header(h);
    return gbc_sha256(h, sizeof h, out);
}

/* Ed25519 over label || data. */
static gb_status_t sign_labelled(const gb_key_t *priv, const char *label, size_t llen,
                                 const uint8_t *data, size_t n, uint8_t sig[GBC_ED25519_SIG])
{
    uint8_t buf[LABEL_MAX + GB_WIRE_MAX];
    if (llen + n > sizeof buf)
        return GB_EINVAL;
    memcpy(buf, label, llen);
    memcpy(buf + llen, data, n);
    return gbc_ed25519_sign(priv, buf, llen + n, sig);
}

static bool verify_labelled(const uint8_t pub[GBC_ED25519_PUB], const char *label, size_t llen,
                            const uint8_t *data, size_t n, const uint8_t sig[GBC_ED25519_SIG])
{
    uint8_t buf[LABEL_MAX + GB_WIRE_MAX];
    if (llen + n > sizeof buf)
        return false;
    memcpy(buf, label, llen);
    memcpy(buf + llen, data, n);
    return gbc_ed25519_verify(pub, buf, llen + n, sig);
}

gb_status_t gba_seal(const gb_key_t *priv, gb_event_t *e, const uint8_t prev[GBC_SHA256_LEN],
                     uint8_t *out, size_t cap, uint8_t next_prev[GBC_SHA256_LEN])
{
    const size_t len = gba_rec_len();
    if (priv == NULL || e == NULL || prev == NULL || out == NULL || next_prev == NULL ||
        len == 0u || cap < len)
        return GB_EINVAL;
    memcpy(e->prev_hash, prev, GBC_SHA256_LEN);
    memset(e->sig, 0, sizeof e->sig);
    gb_msg_t m;
    (void)gbp_init(&m, GB_MT_EVENT);
    const gb_hdr_t h = m.u.h;
    m.u.event = *e;
    m.u.h = h;
    size_t n = 0;
    gb_status_t st = gbp_encode(&m, out, cap, &n);
    if (st == GB_OK && n != len)
        st = GB_EINVAL;
    if (st == GB_OK)
        st = sign_labelled(priv, LABEL_REC, LABEL_REC_LEN, out, len, e->sig);
    if (st == GB_OK) {
        memcpy(out + len - SIG_OFF_FROM_END, e->sig, GBC_ED25519_SIG);
        st = gbc_sha256(out, len, next_prev);
    }
    return st;
}

void gba_cert_body(const gb_cert_body_t *b, uint8_t out[GBA_CERT_BODY])
{
    memcpy(out, b->device_id, 16);
    put32(out + 16, b->epoch);
    put32(out + 20, b->driver);
    put32(out + 24, b->domain);
    put32(out + 28, b->boot);
    put64(out + 32, b->time_ns);
    memcpy(out + 40, b->nonce, 16);
}

static void cert_tbs(const gb_erase_cert_t *c, uint8_t out[GBA_CERT_BODY + 8u])
{
    gba_cert_body(&c->body, out);
    put64(out + GBA_CERT_BODY, c->seq);
}

gb_status_t gba_cert_sign(const gb_key_t *priv, gb_erase_cert_t *c)
{
    if (priv == NULL || c == NULL || c->seq == 0u)
        return GB_EINVAL;
    uint8_t tbs[GBA_CERT_BODY + 8u];
    cert_tbs(c, tbs);
    return sign_labelled(priv, LABEL_CERT, sizeof LABEL_CERT - 1u, tbs, sizeof tbs, c->sig);
}

bool gba_cert_verify(const uint8_t pub[GBC_ED25519_PUB], const gb_erase_cert_t *c)
{
    if (pub == NULL || c == NULL || c->seq == 0u)
        return false;
    uint8_t tbs[GBA_CERT_BODY + 8u];
    cert_tbs(c, tbs);
    return verify_labelled(pub, LABEL_CERT, sizeof LABEL_CERT - 1u, tbs, sizeof tbs, c->sig);
}

static void anchor_tbs(uint64_t seq, const uint8_t hash[GBC_SHA256_LEN],
                       uint8_t out[8u + GBC_SHA256_LEN])
{
    put64(out, seq);
    memcpy(out + 8, hash, GBC_SHA256_LEN);
}

gb_status_t gba_anchor_sign(const gb_key_t *priv, uint64_t seq, const uint8_t hash[GBC_SHA256_LEN],
                            uint8_t sig[GBC_ED25519_SIG])
{
    if (priv == NULL || hash == NULL || sig == NULL || seq == 0u)
        return GB_EINVAL;
    uint8_t tbs[8u + GBC_SHA256_LEN];
    anchor_tbs(seq, hash, tbs);
    return sign_labelled(priv, LABEL_ANCHOR, sizeof LABEL_ANCHOR - 1u, tbs, sizeof tbs, sig);
}

bool gba_anchor_verify(const uint8_t pub[GBC_ED25519_PUB], uint64_t seq,
                       const uint8_t hash[GBC_SHA256_LEN], const uint8_t sig[GBC_ED25519_SIG])
{
    if (pub == NULL || hash == NULL || sig == NULL || seq == 0u)
        return false;
    uint8_t tbs[8u + GBC_SHA256_LEN];
    anchor_tbs(seq, hash, tbs);
    return verify_labelled(pub, LABEL_ANCHOR, sizeof LABEL_ANCHOR - 1u, tbs, sizeof tbs, sig);
}

static const uint8_t ANCHOR_MAGIC[4] = {'G', 'B', 'A', 'N'};

void gba_anchor_encode(uint64_t seq, const uint8_t hash[GBC_SHA256_LEN],
                       const uint8_t sig[GBC_ED25519_SIG], uint8_t out[GBA_ANCHOR_LEN])
{
    memcpy(out, ANCHOR_MAGIC, sizeof ANCHOR_MAGIC);
    for (unsigned i = 0; i < 8u; i++)
        out[4u + i] = (uint8_t)(seq >> (8u * i));
    memcpy(out + 12u, hash, GBC_SHA256_LEN);
    memcpy(out + 12u + GBC_SHA256_LEN, sig, GBC_ED25519_SIG);
}

bool gba_anchor_decode(const uint8_t *buf, size_t n, uint64_t *seq, uint8_t hash[GBC_SHA256_LEN],
                       uint8_t sig[GBC_ED25519_SIG])
{
    if (buf == NULL || n != GBA_ANCHOR_LEN || memcmp(buf, ANCHOR_MAGIC, sizeof ANCHOR_MAGIC) != 0)
        return false;
    uint64_t s = 0;
    for (unsigned i = 0; i < 8u; i++)
        s |= (uint64_t)buf[4u + i] << (8u * i);
    if (s == 0u)
        return false; /* an anchor names a record; seq 0 is none */
    *seq = s;
    memcpy(hash, buf + 12u, GBC_SHA256_LEN);
    memcpy(sig, buf + 12u + GBC_SHA256_LEN, GBC_ED25519_SIG);
    return true;
}

/* ---- verification ---- */

void gba_verify_begin(gba_verifier_t *v, const uint8_t *pin)
{
    memset(v, 0, sizeof *v);
    if (pin != NULL) {
        v->pinned = true;
        memcpy(v->pin, pin, GBC_ED25519_PUB);
    }
    v->fault = GBA_BAD_HEADER; /* until a good header is fed */
}

void gba_verify_fingerprint(gba_verifier_t *v, const uint8_t fp[GBC_SHA256_LEN])
{
    v->fp_pinned = fp != NULL;
    if (v->fp_pinned)
        memcpy(v->fp, fp, GBC_SHA256_LEN);
}

void gba_verify_anchor(gba_verifier_t *v, uint64_t seq, const uint8_t hash[GBC_SHA256_LEN])
{
    v->anchored = seq != 0u && hash != NULL;
    v->anchor_seq = seq;
    if (v->anchored)
        memcpy(v->anchor_hash, hash, GBC_SHA256_LEN);
}

static enum gba_fault stop(gba_verifier_t *v, enum gba_fault f)
{
    v->fault = f;
    v->fault_index = v->records;
    return f;
}

enum gba_fault gba_verify_header(gba_verifier_t *v, const uint8_t *hdr, size_t n)
{
    uint8_t want[GBA_HDR_LEN];
    gba_header(want);
    v->records = 0;
    if (hdr == NULL || n < GBA_HDR_LEN || memcmp(hdr, want, GBA_HDR_LEN) != 0 ||
        gba_genesis_prev(v->prev) != GB_OK)
        return stop(v, GBA_BAD_HEADER);
    v->fault = GBA_OK;
    return GBA_OK;
}

enum gba_fault gba_verify_record(gba_verifier_t *v, const uint8_t *rec, size_t n, gb_event_t *out)
{
    if (v->fault != GBA_OK)
        return v->fault;
    const size_t len = gba_rec_len();
    if (rec == NULL || n < len)
        return stop(v, GBA_TRUNCATED);
    gb_msg_t m;
    if (gbp_decode(rec, len, &m) != GB_OK || m.u.h.type != GB_MT_EVENT)
        return stop(v, GBA_BAD_RECORD);
    const gb_event_t *e = &m.u.event;

    if (v->records == 0u) {
        if (e->type != EV_GENESIS || e->source != GB_SRC_AUDITD || e->seq != 1u)
            return stop(v, GBA_BAD_GENESIS);
        if (v->pinned && !gbc_equal(e->aux, v->pin, GBC_ED25519_PUB))
            return stop(v, GBA_KEY_MISMATCH);
        if (v->fp_pinned) {
            uint8_t fp[GBC_SHA256_LEN];
            if (gbc_sha256(e->aux, GBC_ED25519_PUB, fp) != GB_OK ||
                !gbc_equal(fp, v->fp, GBC_SHA256_LEN))
                return stop(v, GBA_KEY_MISMATCH);
        }
        memcpy(v->pub, e->aux, GBC_ED25519_PUB);
        v->have_key = true;
    } else {
        if (e->type == EV_GENESIS)
            return stop(v, GBA_BAD_GENESIS); /* a second GENESIS is a splice */
        /* auditd's own records after GENESIS are its start records, and
         * nothing else claims to come from auditd */
        if ((e->source == GB_SRC_AUDITD) != (e->type == EV_AUDIT_START))
            return stop(v, GBA_BAD_RECORD);
        if (e->seq != v->last_seq + 1u)
            return stop(v, GBA_BAD_SEQ);
    }
    if (!gbc_equal(e->prev_hash, v->prev, GBC_SHA256_LEN))
        return stop(v, GBA_BAD_CHAIN);

    /* signature over the record with its sig field zeroed */
    uint8_t tbs[GB_WIRE_MAX];
    memcpy(tbs, rec, len);
    memset(tbs + len - SIG_OFF_FROM_END, 0, GBC_ED25519_SIG);
    if (!verify_labelled(v->pub, LABEL_REC, LABEL_REC_LEN, tbs, len, e->sig))
        return stop(v, GBA_BAD_SIGNATURE);

    if (gbc_sha256(rec, len, v->prev) != GB_OK)
        return stop(v, GBA_BAD_RECORD);
    if (v->anchored && e->seq == v->anchor_seq &&
        !gbc_equal(v->prev, v->anchor_hash, GBC_SHA256_LEN))
        return stop(v, GBA_BAD_CHAIN); /* not the record the anchor saw */
    v->last_seq = e->seq;
    v->records++;
    if (out != NULL)
        *out = *e;
    return GBA_OK;
}

enum gba_fault gba_verify_end(gba_verifier_t *v)
{
    if (v->fault != GBA_OK)
        return v->fault;
    if (v->records == 0u)
        return stop(v, GBA_EMPTY);
    if (v->anchored && v->last_seq < v->anchor_seq)
        return stop(v, GBA_ENDS_EARLY);
    return GBA_OK;
}

enum gba_fault gba_verify_buffer(gba_verifier_t *v, const uint8_t *log, size_t n)
{
    if (gba_verify_header(v, log, n) != GBA_OK)
        return v->fault;
    const size_t len = gba_rec_len();
    for (size_t off = GBA_HDR_LEN; off < n; off += len) {
        const size_t left = n - off;
        if (gba_verify_record(v, log + off, left < len ? left : len, NULL) != GBA_OK)
            return v->fault;
    }
    return gba_verify_end(v);
}

const char *gba_fault_name(enum gba_fault f)
{
    switch (f) {
    case GBA_OK:
        return "ok";
    case GBA_BAD_HEADER:
        return "bad header";
    case GBA_TRUNCATED:
        return "truncated record";
    case GBA_BAD_RECORD:
        return "record does not decode";
    case GBA_BAD_GENESIS:
        return "bad GENESIS record";
    case GBA_KEY_MISMATCH:
        return "GENESIS key is not the pinned key";
    case GBA_BAD_SEQ:
        return "sequence break";
    case GBA_BAD_CHAIN:
        return "hash chain break";
    case GBA_BAD_SIGNATURE:
        return "bad signature";
    case GBA_EMPTY:
        return "no records";
    case GBA_ENDS_EARLY:
        return "log ends before the anchor";
    }
    return "unknown";
}
