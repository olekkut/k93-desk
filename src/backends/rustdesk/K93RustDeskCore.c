/*
 * K93RustDeskCore.c
 * K93Desk v1.0.0 - Pure C99 Self-Hosted RustDesk / SubnetDesk H.264 Client Engine
 *
 * Implements:
 * - Zero-bloat Protobuf wire encoder & decoder
 * - RustDesk BytesCodec variable-length (1..4 byte LE) TCP framing
 * - Pure-C99 RFC 8439 ChaCha20-Poly1305 AEAD & NaCl XSalsa20-Poly1305 secretbox
 * - rendezvous.proto (hbbs UDP/TCP PunchHoleRequest/Response/RequestRelay + hbbr TCP RelayResponse)
 * - Direct LAN IP TCP 21118 mode (SubnetDesk / LAN direct)
 * - message.proto H.264-only session negotiation (VideoFrame.h264s = 10),
 *   explicitly rejecting VP9/AV1/H.265/VP8/RGB/YUV on Apple A5
 */

#ifndef __APPLE__
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif

#include "backends/rustdesk/K93RustDeskCore.h"
#include "core/K93Crypto.h"
#include "video/K93H264Parser.h"

#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

/* =========================================================================
 * Internal Utilities
 * ========================================================================= */

static void k93_rd_secure_zero(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len-- > 0u) {
        *p++ = 0u;
    }
}

static uint64_t k93_rd_now_us(void) {
    struct timeval tv;
    if (gettimeofday(&tv, NULL) != 0) {
        return 0u;
    }
    return (uint64_t)tv.tv_sec * 1000000u + (uint64_t)tv.tv_usec;
}

static uint32_t k93_rd_load_le32(const uint8_t p[4]) {
    return ((uint32_t)p[0])       |
           ((uint32_t)p[1] << 8)  |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static void k93_rd_store_le32(uint8_t p[4], uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void k93_rd_store_le64(uint8_t p[8], uint64_t v) {
    k93_rd_store_le32(p, (uint32_t)(v & 0xFFFFFFFFu));
    k93_rd_store_le32(p + 4u, (uint32_t)(v >> 32));
}

static uint32_t k93_rd_rotl32(uint32_t x, unsigned n) {
    return (x << n) | (x >> (32u - n));
}

/* =========================================================================
 * Minimal Pure-C99 Protobuf Wire Encoder / Decoder
 * ========================================================================= */

void k93_pb_writer_init(K93PBWriter *w, uint8_t *buf, size_t cap) {
    if (!w) {
        return;
    }
    w->buf = buf;
    w->cap = cap;
    w->pos = 0u;
    w->err = 0;
}

int k93_pb_write_varint(K93PBWriter *w, uint64_t val) {
    if (!w || w->err != 0) {
        return K93_RD_ERR_PROTOBUF;
    }
    do {
        if (w->pos >= w->cap) {
            w->err = K93_RD_ERR_BOUNDS;
            return K93_RD_ERR_BOUNDS;
        }
        uint8_t byte = (uint8_t)(val & 0x7Fu);
        val >>= 7;
        if (val != 0u) {
            byte |= 0x80u;
        }
        w->buf[w->pos++] = byte;
    } while (val != 0u);
    return K93_RD_OK;
}

int k93_pb_write_tag(K93PBWriter *w, uint32_t field_num, K93PBWireType wt) {
    if (field_num == 0u) {
        if (w) {
            w->err = K93_RD_ERR_INVALID;
        }
        return K93_RD_ERR_INVALID;
    }
    uint64_t key = ((uint64_t)field_num << 3) | ((uint64_t)wt & 0x07u);
    return k93_pb_write_varint(w, key);
}

uint32_t k93_pb_zigzag_encode32(int32_t v) {
    uint32_t uv = (uint32_t)v;
    return (uv << 1) ^ (uint32_t)(-(int32_t)(uv >> 31));
}

int32_t k93_pb_zigzag_decode32(uint32_t v) {
    return (int32_t)((v >> 1) ^ (uint32_t)(-(int32_t)(v & 1u)));
}

int k93_pb_write_uint64(K93PBWriter *w, uint32_t field_num, uint64_t val) {
    int rc = k93_pb_write_tag(w, field_num, K93_PB_WIRE_VARINT);
    if (rc != K93_RD_OK) {
        return rc;
    }
    return k93_pb_write_varint(w, val);
}

int k93_pb_write_int32(K93PBWriter *w, uint32_t field_num, int32_t val) {
    return k93_pb_write_uint64(w, field_num, (uint64_t)(int64_t)val);
}

int k93_pb_write_sint32(K93PBWriter *w, uint32_t field_num, int32_t val) {
    return k93_pb_write_uint64(w, field_num, (uint64_t)k93_pb_zigzag_encode32(val));
}

int k93_pb_write_int64(K93PBWriter *w, uint32_t field_num, int64_t val) {
    return k93_pb_write_uint64(w, field_num, (uint64_t)val);
}

int k93_pb_write_bool(K93PBWriter *w, uint32_t field_num, bool val) {
    return k93_pb_write_uint64(w, field_num, val ? 1u : 0u);
}

int k93_pb_write_bytes(K93PBWriter *w, uint32_t field_num, const void *data, size_t len) {
    if (!w || w->err != 0) {
        return K93_RD_ERR_PROTOBUF;
    }
    if (len > 0u && !data) {
        w->err = K93_RD_ERR_INVALID;
        return K93_RD_ERR_INVALID;
    }
    int rc = k93_pb_write_tag(w, field_num, K93_PB_WIRE_BYTES);
    if (rc != K93_RD_OK) {
        return rc;
    }
    rc = k93_pb_write_varint(w, (uint64_t)len);
    if (rc != K93_RD_OK) {
        return rc;
    }
    if (len > w->cap - w->pos) {
        w->err = K93_RD_ERR_BOUNDS;
        return K93_RD_ERR_BOUNDS;
    }
    if (len > 0u) {
        memcpy(w->buf + w->pos, data, len);
        w->pos += len;
    }
    return K93_RD_OK;
}

int k93_pb_write_string(K93PBWriter *w, uint32_t field_num, const char *str) {
    if (!str) {
        return k93_pb_write_bytes(w, field_num, "", 0u);
    }
    return k93_pb_write_bytes(w, field_num, str, strlen(str));
}

void k93_pb_reader_init(K93PBReader *r, const uint8_t *buf, size_t len) {
    if (!r) {
        return;
    }
    r->buf = buf;
    r->len = len;
    r->pos = 0u;
}

bool k93_pb_reader_eof(const K93PBReader *r) {
    return (!r || r->pos >= r->len);
}

int k93_pb_read_varint(K93PBReader *r, uint64_t *out_val) {
    if (!r || !out_val) {
        return K93_RD_ERR_INVALID;
    }
    uint64_t result = 0u;
    unsigned shift = 0u;
    for (int i = 0; i < 10; i++) {
        if (r->pos >= r->len) {
            return K93_RD_ERR_PROTOBUF;
        }
        uint8_t b = r->buf[r->pos++];
        if (i == 9 && b > 1u) {
            return K93_RD_ERR_PROTOBUF;
        }
        result |= (uint64_t)(b & 0x7Fu) << shift;
        if ((b & 0x80u) == 0u) {
            *out_val = result;
            return K93_RD_OK;
        }
        shift += 7u;
    }
    return K93_RD_ERR_PROTOBUF;
}

int k93_pb_read_tag(K93PBReader *r, uint32_t *out_field, uint8_t *out_wt) {
    if (!r || !out_field || !out_wt) {
        return K93_RD_ERR_INVALID;
    }
    uint64_t key = 0u;
    int rc = k93_pb_read_varint(r, &key);
    if (rc != K93_RD_OK) {
        return rc;
    }
    uint8_t wt = (uint8_t)(key & 0x07u);
    uint64_t fn = key >> 3;
    if (fn == 0u || fn > 0x1FFFFFFFu) {
        return K93_RD_ERR_PROTOBUF;
    }
    if (wt != K93_PB_WIRE_VARINT && wt != K93_PB_WIRE_64BIT &&
        wt != K93_PB_WIRE_BYTES && wt != K93_PB_WIRE_32BIT) {
        return K93_RD_ERR_PROTOBUF;
    }
    *out_field = (uint32_t)fn;
    *out_wt = wt;
    return K93_RD_OK;
}

int k93_pb_read_bytes(K93PBReader *r, const uint8_t **out_ptr, size_t *out_len) {
    if (!r || !out_ptr || !out_len) {
        return K93_RD_ERR_INVALID;
    }
    uint64_t blen = 0u;
    int rc = k93_pb_read_varint(r, &blen);
    if (rc != K93_RD_OK) {
        return rc;
    }
    if (blen > (uint64_t)(r->len - r->pos)) {
        return K93_RD_ERR_BOUNDS;
    }
    *out_ptr = r->buf + r->pos;
    *out_len = (size_t)blen;
    r->pos += (size_t)blen;
    return K93_RD_OK;
}

int k93_pb_read_string(K93PBReader *r, char *out_str, size_t out_cap) {
    const uint8_t *p = NULL;
    size_t n = 0u;
    int rc = k93_pb_read_bytes(r, &p, &n);
    if (rc != K93_RD_OK) {
        return rc;
    }
    if (out_str && out_cap > 0u) {
        size_t copy = (n < out_cap - 1u) ? n : (out_cap - 1u);
        if (copy > 0u) {
            memcpy(out_str, p, copy);
        }
        out_str[copy] = '\0';
    }
    return K93_RD_OK;
}

int k93_pb_skip_field(K93PBReader *r, uint8_t wire_type) {
    if (!r) {
        return K93_RD_ERR_INVALID;
    }
    switch (wire_type) {
        case K93_PB_WIRE_VARINT: {
            uint64_t dummy = 0u;
            return k93_pb_read_varint(r, &dummy);
        }
        case K93_PB_WIRE_64BIT:
            if (r->len - r->pos < 8u) {
                return K93_RD_ERR_BOUNDS;
            }
            r->pos += 8u;
            return K93_RD_OK;
        case K93_PB_WIRE_BYTES: {
            const uint8_t *p = NULL;
            size_t n = 0u;
            return k93_pb_read_bytes(r, &p, &n);
        }
        case K93_PB_WIRE_32BIT:
            if (r->len - r->pos < 4u) {
                return K93_RD_ERR_BOUNDS;
            }
            r->pos += 4u;
            return K93_RD_OK;
        default:
            return K93_RD_ERR_PROTOBUF;
    }
}

/* =========================================================================
 * RustDesk BytesCodec Variable-Length TCP Frame Header (1..4 bytes LE)
 * ========================================================================= */

int k93_rd_frame_encode_header(size_t payload_len, uint8_t out_hdr[4], size_t *out_hdr_len) {
    if (!out_hdr || !out_hdr_len || payload_len > K93_RD_MAX_PACKET_BYTES) {
        return K93_RD_ERR_BOUNDS;
    }
    if (payload_len <= 0x3Fu) {
        out_hdr[0] = (uint8_t)(payload_len << 2);
        *out_hdr_len = 1u;
    } else if (payload_len <= 0x3FFFu) {
        uint16_t v = (uint16_t)((payload_len << 2) | 1u);
        out_hdr[0] = (uint8_t)(v & 0xFFu);
        out_hdr[1] = (uint8_t)(v >> 8);
        *out_hdr_len = 2u;
    } else if (payload_len <= 0x3FFFFFu) {
        uint32_t v = (uint32_t)((payload_len << 2) | 2u);
        out_hdr[0] = (uint8_t)(v & 0xFFu);
        out_hdr[1] = (uint8_t)((v >> 8) & 0xFFu);
        out_hdr[2] = (uint8_t)((v >> 16) & 0xFFu);
        *out_hdr_len = 3u;
    } else {
        uint32_t v = (uint32_t)((payload_len << 2) | 3u);
        k93_rd_store_le32(out_hdr, v);
        *out_hdr_len = 4u;
    }
    return K93_RD_OK;
}

int k93_rd_frame_decode_header(const uint8_t *buf,
                               size_t buf_len,
                               size_t *out_payload_len,
                               size_t *out_hdr_len) {
    if (!buf || buf_len == 0u || !out_payload_len || !out_hdr_len) {
        return K93_RD_ERR_INVALID;
    }
    size_t hdr_len = (size_t)(buf[0] & 0x03u) + 1u;
    if (buf_len < hdr_len) {
        return K93_RD_ERR_BOUNDS;
    }
    uint32_t v = 0u;
    for (size_t i = 0u; i < hdr_len; i++) {
        v |= ((uint32_t)buf[i]) << (i * 8u);
    }
    size_t plen = (size_t)(v >> 2);
    if (plen > K93_RD_MAX_PACKET_BYTES) {
        return K93_RD_ERR_BOUNDS;
    }
    *out_payload_len = plen;
    *out_hdr_len = hdr_len;
    return K93_RD_OK;
}

/* =========================================================================
 * Pure-C99 Poly1305 (RFC 8439, 5x26-bit limbs, zero __int128)
 * ========================================================================= */

typedef struct K93Poly1305State {
    uint32_t r[5];
    uint32_t h[5];
    uint32_t pad[4];
    uint8_t  buf[16];
    size_t   leftover;
} K93Poly1305State;

static void k93_poly1305_init(K93Poly1305State *st, const uint8_t key[32]) {
    memset(st, 0, sizeof(*st));
    /* Clamp r per RFC 8439 and split into 5 x 26-bit limbs */
    uint32_t t0 = k93_rd_load_le32(key + 0u)  & 0x0FFFFFFFu;
    uint32_t t1 = k93_rd_load_le32(key + 4u)  & 0x0FFFFFFCu;
    uint32_t t2 = k93_rd_load_le32(key + 8u)  & 0x0FFFFFFCu;
    uint32_t t3 = k93_rd_load_le32(key + 12u) & 0x0FFFFFFCu;

    st->r[0] = (t0) & 0x03FFFFFFu;
    st->r[1] = ((t0 >> 26) | (t1 << 6)) & 0x03FFFFFFu;
    st->r[2] = ((t1 >> 20) | (t2 << 12)) & 0x03FFFFFFu;
    st->r[3] = ((t2 >> 14) | (t3 << 18)) & 0x03FFFFFFu;
    st->r[4] = (t3 >> 8) & 0x00FFFFFFu;

    st->pad[0] = k93_rd_load_le32(key + 16u);
    st->pad[1] = k93_rd_load_le32(key + 20u);
    st->pad[2] = k93_rd_load_le32(key + 24u);
    st->pad[3] = k93_rd_load_le32(key + 28u);
}

static void k93_poly1305_block(K93Poly1305State *st, const uint8_t blk[16], uint32_t hibit) {
    uint32_t r0 = st->r[0], r1 = st->r[1], r2 = st->r[2], r3 = st->r[3], r4 = st->r[4];
    uint32_t s1 = r1 * 5u, s2 = r2 * 5u, s3 = r3 * 5u, s4 = r4 * 5u;

    uint32_t t0 = k93_rd_load_le32(blk + 0u);
    uint32_t t1 = k93_rd_load_le32(blk + 4u);
    uint32_t t2 = k93_rd_load_le32(blk + 8u);
    uint32_t t3 = k93_rd_load_le32(blk + 12u);

    uint32_t h0 = st->h[0] + (t0 & 0x03FFFFFFu);
    uint32_t h1 = st->h[1] + (((t0 >> 26) | (t1 << 6)) & 0x03FFFFFFu);
    uint32_t h2 = st->h[2] + (((t1 >> 20) | (t2 << 12)) & 0x03FFFFFFu);
    uint32_t h3 = st->h[3] + (((t2 >> 14) | (t3 << 18)) & 0x03FFFFFFu);
    uint32_t h4 = st->h[4] + ((t3 >> 8) | hibit);

    uint64_t d0 = (uint64_t)h0 * r0 + (uint64_t)h1 * s4 + (uint64_t)h2 * s3 +
                  (uint64_t)h3 * s2 + (uint64_t)h4 * s1;
    uint64_t d1 = (uint64_t)h0 * r1 + (uint64_t)h1 * r0 + (uint64_t)h2 * s4 +
                  (uint64_t)h3 * s3 + (uint64_t)h4 * s2;
    uint64_t d2 = (uint64_t)h0 * r2 + (uint64_t)h1 * r1 + (uint64_t)h2 * r0 +
                  (uint64_t)h3 * s4 + (uint64_t)h4 * s3;
    uint64_t d3 = (uint64_t)h0 * r3 + (uint64_t)h1 * r2 + (uint64_t)h2 * r1 +
                  (uint64_t)h3 * r0 + (uint64_t)h4 * s4;
    uint64_t d4 = (uint64_t)h0 * r4 + (uint64_t)h1 * r3 + (uint64_t)h2 * r2 +
                  (uint64_t)h3 * r1 + (uint64_t)h4 * r0;

    uint64_t c;
    c = d0 >> 26; h0 = (uint32_t)d0 & 0x03FFFFFFu; d1 += c;
    c = d1 >> 26; h1 = (uint32_t)d1 & 0x03FFFFFFu; d2 += c;
    c = d2 >> 26; h2 = (uint32_t)d2 & 0x03FFFFFFu; d3 += c;
    c = d3 >> 26; h3 = (uint32_t)d3 & 0x03FFFFFFu; d4 += c;
    c = d4 >> 26; h4 = (uint32_t)d4 & 0x03FFFFFFu;
    h0 += (uint32_t)(c * 5u);
    uint32_t c0 = h0 >> 26;
    h0 &= 0x03FFFFFFu;
    h1 += c0;

    st->h[0] = h0; st->h[1] = h1; st->h[2] = h2; st->h[3] = h3; st->h[4] = h4;
}

static void k93_poly1305_update(K93Poly1305State *st, const uint8_t *data, size_t len) {
    if (st->leftover > 0u) {
        size_t want = 16u - st->leftover;
        if (want > len) {
            want = len;
        }
        memcpy(st->buf + st->leftover, data, want);
        st->leftover += want;
        data += want;
        len -= want;
        if (st->leftover == 16u) {
            k93_poly1305_block(st, st->buf, (1u << 24));
            st->leftover = 0u;
        }
    }
    while (len >= 16u) {
        k93_poly1305_block(st, data, (1u << 24));
        data += 16u;
        len -= 16u;
    }
    if (len > 0u) {
        memcpy(st->buf, data, len);
        st->leftover = len;
    }
}

static void k93_poly1305_finish(K93Poly1305State *st, uint8_t tag[16]) {
    if (st->leftover > 0u) {
        st->buf[st->leftover] = 1u;
        for (size_t i = st->leftover + 1u; i < 16u; i++) {
            st->buf[i] = 0u;
        }
        k93_poly1305_block(st, st->buf, 0u);
    }

    uint32_t h0 = st->h[0], h1 = st->h[1], h2 = st->h[2], h3 = st->h[3], h4 = st->h[4];
    uint32_t c;
    c = h1 >> 26; h1 &= 0x03FFFFFFu; h2 += c;
    c = h2 >> 26; h2 &= 0x03FFFFFFu; h3 += c;
    c = h3 >> 26; h3 &= 0x03FFFFFFu; h4 += c;
    c = h4 >> 26; h4 &= 0x03FFFFFFu; h0 += c * 5u;
    c = h0 >> 26; h0 &= 0x03FFFFFFu; h1 += c;

    /* Compute h + 5 and select h - (2^130 - 5) if h >= 2^130 - 5 */
    uint32_t g0 = h0 + 5u; c = g0 >> 26; g0 &= 0x03FFFFFFu;
    uint32_t g1 = h1 + c;  c = g1 >> 26; g1 &= 0x03FFFFFFu;
    uint32_t g2 = h2 + c;  c = g2 >> 26; g2 &= 0x03FFFFFFu;
    uint32_t g3 = h3 + c;  c = g3 >> 26; g3 &= 0x03FFFFFFu;
    uint32_t g4 = h4 + c - (1u << 26);

    uint32_t mask = (g4 >> 31) - 1u; /* 0xFFFFFFFF if g4 >= 0 else 0 */
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
    mask = ~mask;
    h0 = (h0 & mask) | g0;
    h1 = (h1 & mask) | g1;
    h2 = (h2 & mask) | g2;
    h3 = (h3 & mask) | g3;
    h4 = (h4 & mask) | g4;

    /* Pack limbs into 4 x 32-bit words and add pad s mod 2^128 */
    uint32_t f0 = (h0)       | (h1 << 26);
    uint32_t f1 = (h1 >> 6)  | (h2 << 20);
    uint32_t f2 = (h2 >> 12) | (h3 << 14);
    uint32_t f3 = (h3 >> 18) | (h4 << 8);

    uint64_t acc = (uint64_t)f0 + st->pad[0];
    f0 = (uint32_t)acc; acc >>= 32;
    acc += (uint64_t)f1 + st->pad[1];
    f1 = (uint32_t)acc; acc >>= 32;
    acc += (uint64_t)f2 + st->pad[2];
    f2 = (uint32_t)acc; acc >>= 32;
    acc += (uint64_t)f3 + st->pad[3];
    f3 = (uint32_t)acc;

    k93_rd_store_le32(tag + 0u, f0);
    k93_rd_store_le32(tag + 4u, f1);
    k93_rd_store_le32(tag + 8u, f2);
    k93_rd_store_le32(tag + 12u, f3);
    k93_rd_secure_zero(st, sizeof(*st));
}

/* =========================================================================
 * Pure-C99 RFC 8439 ChaCha20-Poly1305 AEAD
 * ========================================================================= */

#define K93_CHACHA_QR(x, a, b, c, d) do { \
    (x)[a] += (x)[b]; (x)[d] ^= (x)[a]; (x)[d] = k93_rd_rotl32((x)[d], 16u); \
    (x)[c] += (x)[d]; (x)[b] ^= (x)[c]; (x)[b] = k93_rd_rotl32((x)[b], 12u); \
    (x)[a] += (x)[b]; (x)[d] ^= (x)[a]; (x)[d] = k93_rd_rotl32((x)[d], 8u);  \
    (x)[c] += (x)[d]; (x)[b] ^= (x)[c]; (x)[b] = k93_rd_rotl32((x)[b], 7u);  \
} while (0)

static void k93_chacha20_block(const uint8_t key[32],
                               const uint8_t nonce[12],
                               uint32_t counter,
                               uint8_t out[64]) {
    uint32_t state[16];
    state[0] = 0x61707865u;
    state[1] = 0x3320646eu;
    state[2] = 0x79622d32u;
    state[3] = 0x6b206574u;
    for (int i = 0; i < 8; i++) {
        state[4 + i] = k93_rd_load_le32(key + (size_t)i * 4u);
    }
    state[12] = counter;
    state[13] = k93_rd_load_le32(nonce + 0u);
    state[14] = k93_rd_load_le32(nonce + 4u);
    state[15] = k93_rd_load_le32(nonce + 8u);

    uint32_t w[16];
    memcpy(w, state, sizeof(w));
    for (int i = 0; i < 10; i++) {
        K93_CHACHA_QR(w, 0, 4, 8,  12);
        K93_CHACHA_QR(w, 1, 5, 9,  13);
        K93_CHACHA_QR(w, 2, 6, 10, 14);
        K93_CHACHA_QR(w, 3, 7, 11, 15);
        K93_CHACHA_QR(w, 0, 5, 10, 15);
        K93_CHACHA_QR(w, 1, 6, 11, 12);
        K93_CHACHA_QR(w, 2, 7, 8,  13);
        K93_CHACHA_QR(w, 3, 4, 9,  14);
    }
    for (int i = 0; i < 16; i++) {
        k93_rd_store_le32(out + (size_t)i * 4u, w[i] + state[i]);
    }
    k93_rd_secure_zero(state, sizeof(state));
    k93_rd_secure_zero(w, sizeof(w));
}

static void k93_chacha20_xor(const uint8_t key[32],
                             const uint8_t nonce[12],
                             uint32_t counter,
                             const uint8_t *in,
                             uint8_t *out,
                             size_t len) {
    uint8_t block[64];
    size_t pos = 0u;
    while (pos < len) {
        k93_chacha20_block(key, nonce, counter++, block);
        size_t take = len - pos;
        if (take > 64u) {
            take = 64u;
        }
        for (size_t i = 0u; i < take; i++) {
            out[pos + i] = (uint8_t)(in[pos + i] ^ block[i]);
        }
        pos += take;
    }
    k93_rd_secure_zero(block, sizeof(block));
}

static void k93_chacha20_poly1305_mac(const uint8_t otk[32],
                                      const uint8_t *aad,
                                      size_t aad_len,
                                      const uint8_t *ct,
                                      size_t ct_len,
                                      uint8_t tag[16]) {
    static const uint8_t zeros[16] = { 0 };
    K93Poly1305State st;
    k93_poly1305_init(&st, otk);
    if (aad_len > 0u) {
        k93_poly1305_update(&st, aad, aad_len);
        size_t pad = (16u - (aad_len % 16u)) % 16u;
        if (pad > 0u) {
            k93_poly1305_update(&st, zeros, pad);
        }
    }
    if (ct_len > 0u) {
        k93_poly1305_update(&st, ct, ct_len);
        size_t pad = (16u - (ct_len % 16u)) % 16u;
        if (pad > 0u) {
            k93_poly1305_update(&st, zeros, pad);
        }
    }
    uint8_t lens[16];
    k93_rd_store_le64(lens, (uint64_t)aad_len);
    k93_rd_store_le64(lens + 8u, (uint64_t)ct_len);
    k93_poly1305_update(&st, lens, sizeof(lens));
    k93_poly1305_finish(&st, tag);
}

int k93_rd_chacha20_poly1305_seal(const uint8_t key[K93_RD_KEY_LEN],
                                  const uint8_t nonce[K93_RD_CHACHA_NONCE_LEN],
                                  const uint8_t *aad,
                                  size_t aad_len,
                                  const uint8_t *plaintext,
                                  size_t pt_len,
                                  uint8_t *ciphertext,
                                  uint8_t tag[K93_RD_TAG_LEN]) {
    if (!key || !nonce || !tag || (pt_len > 0u && (!plaintext || !ciphertext)) ||
        (aad_len > 0u && !aad)) {
        return K93_RD_ERR_INVALID;
    }
    uint8_t blk0[64];
    k93_chacha20_block(key, nonce, 0u, blk0);
    if (pt_len > 0u) {
        k93_chacha20_xor(key, nonce, 1u, plaintext, ciphertext, pt_len);
    }
    k93_chacha20_poly1305_mac(blk0, aad, aad_len, ciphertext, pt_len, tag);
    k93_rd_secure_zero(blk0, sizeof(blk0));
    return K93_RD_OK;
}

int k93_rd_chacha20_poly1305_open(const uint8_t key[K93_RD_KEY_LEN],
                                  const uint8_t nonce[K93_RD_CHACHA_NONCE_LEN],
                                  const uint8_t *aad,
                                  size_t aad_len,
                                  const uint8_t *ciphertext,
                                  size_t ct_len,
                                  const uint8_t tag[K93_RD_TAG_LEN],
                                  uint8_t *plaintext) {
    if (!key || !nonce || !tag || (ct_len > 0u && (!ciphertext || !plaintext)) ||
        (aad_len > 0u && !aad)) {
        return K93_RD_ERR_INVALID;
    }
    uint8_t blk0[64];
    uint8_t expected[16];
    k93_chacha20_block(key, nonce, 0u, blk0);
    k93_chacha20_poly1305_mac(blk0, aad, aad_len, ciphertext, ct_len, expected);
    k93_rd_secure_zero(blk0, sizeof(blk0));

    int mismatch = k93_ct_memcmp(expected, tag, 16u);
    k93_rd_secure_zero(expected, sizeof(expected));
    if (mismatch != 0) {
        if (plaintext && ct_len > 0u) {
            k93_rd_secure_zero(plaintext, ct_len);
        }
        return K93_RD_ERR_CRYPTO;
    }
    if (ct_len > 0u) {
        k93_chacha20_xor(key, nonce, 1u, ciphertext, plaintext, ct_len);
    }
    return K93_RD_OK;
}

/* =========================================================================
 * Pure-C99 NaCl crypto_secretbox_xsalsa20poly1305 (HSalsa20 + Salsa20 + Poly1305)
 * ========================================================================= */

#define K93_SALSA_QR(x, a, b, c, d) do { \
    (x)[b] ^= k93_rd_rotl32((x)[a] + (x)[d], 7u);  \
    (x)[c] ^= k93_rd_rotl32((x)[b] + (x)[a], 9u);  \
    (x)[d] ^= k93_rd_rotl32((x)[c] + (x)[b], 13u); \
    (x)[a] ^= k93_rd_rotl32((x)[d] + (x)[c], 18u); \
} while (0)

static void k93_salsa20_core(uint32_t out[16], const uint32_t in[16], bool add_input) {
    uint32_t x[16];
    memcpy(x, in, sizeof(x));
    for (int i = 0; i < 10; i++) {
        K93_SALSA_QR(x,  0,  4,  8, 12);
        K93_SALSA_QR(x,  5,  9, 13,  1);
        K93_SALSA_QR(x, 10, 14,  2,  6);
        K93_SALSA_QR(x, 15,  3,  7, 11);
        K93_SALSA_QR(x,  0,  1,  2,  3);
        K93_SALSA_QR(x,  5,  6,  7,  4);
        K93_SALSA_QR(x, 10, 11,  8,  9);
        K93_SALSA_QR(x, 15, 12, 13, 14);
    }
    for (int i = 0; i < 16; i++) {
        out[i] = add_input ? (x[i] + in[i]) : x[i];
    }
    k93_rd_secure_zero(x, sizeof(x));
}

static void k93_hsalsa20(const uint8_t key[32], const uint8_t nonce16[16], uint8_t subkey[32]) {
    uint32_t in[16];
    uint32_t out[16];
    in[0]  = 0x61707865u;
    in[1]  = k93_rd_load_le32(key + 0u);
    in[2]  = k93_rd_load_le32(key + 4u);
    in[3]  = k93_rd_load_le32(key + 8u);
    in[4]  = k93_rd_load_le32(key + 12u);
    in[5]  = 0x3320646eu;
    in[6]  = k93_rd_load_le32(nonce16 + 0u);
    in[7]  = k93_rd_load_le32(nonce16 + 4u);
    in[8]  = k93_rd_load_le32(nonce16 + 8u);
    in[9]  = k93_rd_load_le32(nonce16 + 12u);
    in[10] = 0x79622d32u;
    in[11] = k93_rd_load_le32(key + 16u);
    in[12] = k93_rd_load_le32(key + 20u);
    in[13] = k93_rd_load_le32(key + 24u);
    in[14] = k93_rd_load_le32(key + 28u);
    in[15] = 0x6b206574u;

    k93_salsa20_core(out, in, false);
    k93_rd_store_le32(subkey + 0u,  out[0]);
    k93_rd_store_le32(subkey + 4u,  out[5]);
    k93_rd_store_le32(subkey + 8u,  out[10]);
    k93_rd_store_le32(subkey + 12u, out[15]);
    k93_rd_store_le32(subkey + 16u, out[6]);
    k93_rd_store_le32(subkey + 20u, out[7]);
    k93_rd_store_le32(subkey + 24u, out[8]);
    k93_rd_store_le32(subkey + 28u, out[9]);
    k93_rd_secure_zero(in, sizeof(in));
    k93_rd_secure_zero(out, sizeof(out));
}

static void k93_salsa20_block(const uint8_t key[32],
                              const uint8_t nonce8[8],
                              uint64_t counter,
                              uint8_t out[64]) {
    uint32_t in[16];
    uint32_t words[16];
    in[0]  = 0x61707865u;
    in[1]  = k93_rd_load_le32(key + 0u);
    in[2]  = k93_rd_load_le32(key + 4u);
    in[3]  = k93_rd_load_le32(key + 8u);
    in[4]  = k93_rd_load_le32(key + 12u);
    in[5]  = 0x3320646eu;
    in[6]  = k93_rd_load_le32(nonce8 + 0u);
    in[7]  = k93_rd_load_le32(nonce8 + 4u);
    in[8]  = (uint32_t)(counter & 0xFFFFFFFFu);
    in[9]  = (uint32_t)(counter >> 32);
    in[10] = 0x79622d32u;
    in[11] = k93_rd_load_le32(key + 16u);
    in[12] = k93_rd_load_le32(key + 20u);
    in[13] = k93_rd_load_le32(key + 24u);
    in[14] = k93_rd_load_le32(key + 28u);
    in[15] = 0x6b206574u;

    k93_salsa20_core(words, in, true);
    for (int i = 0; i < 16; i++) {
        k93_rd_store_le32(out + (size_t)i * 4u, words[i]);
    }
    k93_rd_secure_zero(in, sizeof(in));
    k93_rd_secure_zero(words, sizeof(words));
}

int k93_rd_nacl_secretbox_seal(const uint8_t key[K93_RD_KEY_LEN],
                               const uint8_t nonce[K93_RD_NACL_NONCE_LEN],
                               const uint8_t *plaintext,
                               size_t pt_len,
                               uint8_t *out_box) {
    if (!key || !nonce || !out_box || (pt_len > 0u && !plaintext)) {
        return K93_RD_ERR_INVALID;
    }
    uint8_t subkey[32];
    uint8_t blk[64];
    k93_hsalsa20(key, nonce, subkey);
    k93_salsa20_block(subkey, nonce + 16u, 0u, blk);

    uint8_t *ct = out_box + K93_RD_TAG_LEN;
    size_t pos = 0u;
    /* First 32 bytes of blk0 are Poly1305 OTK; bytes 32..63 encrypt first <=32 bytes */
    size_t first = (pt_len < 32u) ? pt_len : 32u;
    for (size_t i = 0u; i < first; i++) {
        ct[i] = (uint8_t)(plaintext[i] ^ blk[32u + i]);
    }
    pos = first;

    uint64_t ctr = 1u;
    uint8_t ks[64];
    while (pos < pt_len) {
        k93_salsa20_block(subkey, nonce + 16u, ctr++, ks);
        size_t take = pt_len - pos;
        if (take > 64u) {
            take = 64u;
        }
        for (size_t i = 0u; i < take; i++) {
            ct[pos + i] = (uint8_t)(plaintext[pos + i] ^ ks[i]);
        }
        pos += take;
    }

    K93Poly1305State pst;
    k93_poly1305_init(&pst, blk);
    if (pt_len > 0u) {
        k93_poly1305_update(&pst, ct, pt_len);
    }
    k93_poly1305_finish(&pst, out_box);

    k93_rd_secure_zero(subkey, sizeof(subkey));
    k93_rd_secure_zero(blk, sizeof(blk));
    k93_rd_secure_zero(ks, sizeof(ks));
    return K93_RD_OK;
}

int k93_rd_nacl_secretbox_open(const uint8_t key[K93_RD_KEY_LEN],
                               const uint8_t nonce[K93_RD_NACL_NONCE_LEN],
                               const uint8_t *box,
                               size_t box_len,
                               uint8_t *plaintext) {
    if (!key || !nonce || !box || box_len < K93_RD_TAG_LEN) {
        return K93_RD_ERR_INVALID;
    }
    size_t pt_len = box_len - K93_RD_TAG_LEN;
    if (pt_len > 0u && !plaintext) {
        return K93_RD_ERR_INVALID;
    }
    const uint8_t *ct = box + K93_RD_TAG_LEN;

    uint8_t subkey[32];
    uint8_t blk0[64];
    uint8_t expected[16];
    k93_hsalsa20(key, nonce, subkey);
    k93_salsa20_block(subkey, nonce + 16u, 0u, blk0);

    K93Poly1305State pst;
    k93_poly1305_init(&pst, blk0);
    if (pt_len > 0u) {
        k93_poly1305_update(&pst, ct, pt_len);
    }
    k93_poly1305_finish(&pst, expected);

    int mismatch = k93_ct_memcmp(expected, box, K93_RD_TAG_LEN);
    k93_rd_secure_zero(expected, sizeof(expected));
    if (mismatch != 0) {
        k93_rd_secure_zero(subkey, sizeof(subkey));
        k93_rd_secure_zero(blk0, sizeof(blk0));
        if (plaintext && pt_len > 0u) {
            k93_rd_secure_zero(plaintext, pt_len);
        }
        return K93_RD_ERR_CRYPTO;
    }

    size_t first = (pt_len < 32u) ? pt_len : 32u;
    for (size_t i = 0u; i < first; i++) {
        plaintext[i] = (uint8_t)(ct[i] ^ blk0[32u + i]);
    }
    size_t pos = first;
    uint64_t ctr = 1u;
    uint8_t ks[64];
    while (pos < pt_len) {
        k93_salsa20_block(subkey, nonce + 16u, ctr++, ks);
        size_t take = pt_len - pos;
        if (take > 64u) {
            take = 64u;
        }
        for (size_t i = 0u; i < take; i++) {
            plaintext[pos + i] = (uint8_t)(ct[pos + i] ^ ks[i]);
        }
        pos += take;
    }

    k93_rd_secure_zero(subkey, sizeof(subkey));
    k93_rd_secure_zero(blk0, sizeof(blk0));
    k93_rd_secure_zero(ks, sizeof(ks));
    return K93_RD_OK;
}

void k93_rd_compute_password_hash(const char *password,
                                  const char *salt,
                                  const char *challenge,
                                  uint8_t out_hash[32]) {
    if (!out_hash) {
        return;
    }
    const char *pw = password ? password : "";
    const char *sl = salt ? salt : "";
    const char *ch = challenge ? challenge : "";

    size_t pw_len = strlen(pw);
    size_t sl_len = strlen(sl);
    size_t ch_len = strlen(ch);

    uint8_t h1[32];
    uint8_t buf1[512];
    memset(buf1, 0, sizeof(buf1));
    if (pw_len <= sizeof(buf1) && sl_len <= sizeof(buf1) - pw_len) {
        if (pw_len > 0u) {
            memcpy(buf1, pw, pw_len);
        }
        if (sl_len > 0u) {
            memcpy(buf1 + pw_len, sl, sl_len);
        }
        k93_sha256(buf1, pw_len + sl_len, h1);
        k93_rd_secure_zero(buf1, sizeof(buf1));
    } else {
        size_t cap_pw = (pw_len > 2048u) ? 2048u : pw_len;
        size_t cap_sl = (sl_len > 2048u) ? 2048u : sl_len;
        size_t total = cap_pw + cap_sl;
        uint8_t *dyn = (total > 0u) ? (uint8_t *)malloc(total) : NULL;
        if (dyn) {
            if (cap_pw > 0u) memcpy(dyn, pw, cap_pw);
            if (cap_sl > 0u) memcpy(dyn + cap_pw, sl, cap_sl);
            k93_sha256(dyn, total, h1);
            k93_rd_secure_zero(dyn, total);
            free(dyn);
        } else {
            k93_sha256(pw, cap_pw, h1);
        }
    }

    uint8_t buf2[32u + 512u];
    size_t copy_ch = (ch_len > 512u) ? 512u : ch_len;
    memcpy(buf2, h1, 32u);
    if (copy_ch > 0u) {
        memcpy(buf2 + 32u, ch, copy_ch);
    }
    k93_sha256(buf2, 32u + copy_ch, out_hash);
    k93_rd_secure_zero(h1, sizeof(h1));
    k93_rd_secure_zero(buf2, sizeof(buf2));
}

/* =========================================================================
 * rendezvous.proto & message.proto Encoders / Decoders
 * ========================================================================= */

int k93_rd_parse_socket_addr(const uint8_t *raw,
                             size_t len,
                             char *out_ip,
                             size_t ip_cap,
                             uint16_t *out_port) {
    if (!raw || len == 0u || !out_ip || ip_cap < 16u || !out_port) {
        return K93_RD_ERR_INVALID;
    }
    out_ip[0] = '\0';
    *out_port = 0u;

    /* Format 1: Compact 6-byte IPv4 + BE16 port */
    if (len == 6u) {
        snprintf(out_ip, ip_cap, "%u.%u.%u.%u",
                 (unsigned)raw[0], (unsigned)raw[1], (unsigned)raw[2], (unsigned)raw[3]);
        *out_port = (uint16_t)(((uint16_t)raw[4] << 8) | (uint16_t)raw[5]);
        return K93_RD_OK;
    }

    /* Format 2: Rust bincode SocketAddr::V4 = [0,0,0,0, ip0..ip3, port_lo, port_hi] (10 bytes) */
    if (len == 10u && raw[0] == 0u && raw[1] == 0u && raw[2] == 0u && raw[3] == 0u) {
        snprintf(out_ip, ip_cap, "%u.%u.%u.%u",
                 (unsigned)raw[4], (unsigned)raw[5], (unsigned)raw[6], (unsigned)raw[7]);
        *out_port = (uint16_t)(((uint16_t)raw[9] << 8) | (uint16_t)raw[8]);
        return K93_RD_OK;
    }

    /* Format 3: Printable ASCII "host:port" (checked before 18-byte binary IPv6
     * so valid 18-char IPv4 strings like "198.51.100.2:21118" are not mangled
     * into binary IPv6 addresses). */
    if (len < 64u) {
        bool all_printable = true;
        bool has_colon = false;
        for (size_t i = 0u; i < len; i++) {
            unsigned char ch = raw[i];
            if (ch <= 0x20u || ch >= 0x7Fu) {
                all_printable = false;
                break;
            }
            if (ch == ':') {
                has_colon = true;
            }
        }
        if (all_printable && has_colon) {
            char tmp[64];
            memcpy(tmp, raw, len);
            tmp[len] = '\0';
            char *colon = strrchr(tmp, ':');
            if (colon && colon > tmp && colon[1] != '\0') {
                *colon = '\0';
                char *endptr = NULL;
                long p = strtol(colon + 1, &endptr, 10);
                if (endptr && endptr != colon + 1 && *endptr == '\0' && p > 0 && p <= 65535) {
                    snprintf(out_ip, ip_cap, "%s", tmp);
                    *out_port = (uint16_t)p;
                    return K93_RD_OK;
                }
            }
            /* Printable ASCII containing ':' with invalid host/port is malformed text, not binary IPv6 */
            return K93_RD_ERR_PROTOBUF;
        }
    }

    /* Format 4: Compact 18-byte binary IPv6 + BE16 port */
    if (len == 18u) {
        if (inet_ntop(AF_INET6, raw, out_ip, (socklen_t)ip_cap) != NULL) {
            *out_port = (uint16_t)(((uint16_t)raw[16] << 8) | (uint16_t)raw[17]);
            return K93_RD_OK;
        }
    }

    return K93_RD_ERR_PROTOBUF;
}

int k93_rd_encode_punch_hole_request(const char *peer_id,
                                     const char *licence_key,
                                     const char *token,
                                     bool force_relay,
                                     uint8_t *out_buf,
                                     size_t out_cap,
                                     size_t *out_len) {
    if (!peer_id || !out_buf || !out_len) {
        return K93_RD_ERR_INVALID;
    }
    uint8_t inner[512];
    K93PBWriter iw;
    k93_pb_writer_init(&iw, inner, sizeof(inner));
    (void)k93_pb_write_string(&iw, 1u, peer_id); /* id */
    (void)k93_pb_write_int32(&iw, 2u, 1);        /* nat_type = SYMMETRIC / UNKNOWN */
    if (licence_key && licence_key[0] != '\0') {
        (void)k93_pb_write_string(&iw, 3u, licence_key);
    }
    (void)k93_pb_write_int32(&iw, 4u, 0); /* conn_type = DEFAULT_CONN */
    if (token && token[0] != '\0') {
        (void)k93_pb_write_string(&iw, 5u, token);
    }
    (void)k93_pb_write_string(&iw, 6u, "1.5.0-k93");
    if (force_relay) {
        (void)k93_pb_write_bool(&iw, 8u, true);
    }
    if (iw.err != 0) {
        return iw.err;
    }

    K93PBWriter ow;
    k93_pb_writer_init(&ow, out_buf, out_cap);
    int rc = k93_pb_write_bytes(&ow, K93_RD_RV_PUNCH_HOLE_REQUEST, inner, iw.pos);
    if (rc != K93_RD_OK) {
        return rc;
    }
    *out_len = ow.pos;
    return K93_RD_OK;
}

int k93_rd_decode_punch_hole_response(const uint8_t *buf,
                                      size_t len,
                                      K93RDPunchHoleResponse *out_resp) {
    if (!buf || !out_resp) {
        return K93_RD_ERR_INVALID;
    }
    memset(out_resp, 0, sizeof(*out_resp));

    K93PBReader outer;
    k93_pb_reader_init(&outer, buf, len);
    const uint8_t *sub = NULL;
    size_t sub_len = 0u;
    while (!k93_pb_reader_eof(&outer)) {
        uint32_t fn = 0u;
        uint8_t wt = 0u;
        int rc = k93_pb_read_tag(&outer, &fn, &wt);
        if (rc != K93_RD_OK) {
            return rc;
        }
        if (fn == K93_RD_RV_PUNCH_HOLE_RESPONSE && wt == K93_PB_WIRE_BYTES) {
            rc = k93_pb_read_bytes(&outer, &sub, &sub_len);
            if (rc != K93_RD_OK) {
                return rc;
            }
            break;
        }
        rc = k93_pb_skip_field(&outer, wt);
        if (rc != K93_RD_OK) {
            return rc;
        }
    }
    if (!sub) {
        return K93_RD_ERR_PROTOBUF;
    }

    K93PBReader r;
    k93_pb_reader_init(&r, sub, sub_len);
    while (!k93_pb_reader_eof(&r)) {
        uint32_t fn = 0u;
        uint8_t wt = 0u;
        int rc = k93_pb_read_tag(&r, &fn, &wt);
        if (rc != K93_RD_OK) {
            return rc;
        }
        if (fn == 1u && wt == K93_PB_WIRE_BYTES) {
            const uint8_t *sa = NULL;
            size_t sa_len = 0u;
            rc = k93_pb_read_bytes(&r, &sa, &sa_len);
            if (rc != K93_RD_OK) return rc;
            if (k93_rd_parse_socket_addr(sa, sa_len, out_resp->peer_ip,
                                         sizeof(out_resp->peer_ip), &out_resp->peer_port) == K93_RD_OK) {
                out_resp->has_socket_addr = true;
            }
        } else if (fn == 2u && wt == K93_PB_WIRE_BYTES) {
            const uint8_t *pk = NULL;
            size_t pk_len = 0u;
            rc = k93_pb_read_bytes(&r, &pk, &pk_len);
            if (rc != K93_RD_OK) return rc;
            size_t copy = (pk_len > sizeof(out_resp->peer_pk)) ? sizeof(out_resp->peer_pk) : pk_len;
            memcpy(out_resp->peer_pk, pk, copy);
            out_resp->peer_pk_len = copy;
        } else if (fn == 3u && wt == K93_PB_WIRE_VARINT) {
            uint64_t v = 0u;
            rc = k93_pb_read_varint(&r, &v);
            if (rc != K93_RD_OK) return rc;
            out_resp->failure = (int32_t)v;
        } else if (fn == 4u && wt == K93_PB_WIRE_BYTES) {
            rc = k93_pb_read_string(&r, out_resp->relay_server, sizeof(out_resp->relay_server));
            if (rc != K93_RD_OK) return rc;
        } else if (fn == 6u && wt == K93_PB_WIRE_VARINT) {
            uint64_t v = 0u;
            rc = k93_pb_read_varint(&r, &v);
            if (rc != K93_RD_OK) return rc;
            out_resp->is_local = (v != 0u);
        } else if (fn == 7u && wt == K93_PB_WIRE_BYTES) {
            rc = k93_pb_read_string(&r, out_resp->other_failure, sizeof(out_resp->other_failure));
            if (rc != K93_RD_OK) return rc;
        } else {
            rc = k93_pb_skip_field(&r, wt);
            if (rc != K93_RD_OK) return rc;
        }
    }
    return K93_RD_OK;
}

int k93_rd_encode_request_relay(const char *peer_id,
                                const char *uuid,
                                const char *relay_server,
                                const char *licence_key,
                                bool secure,
                                uint8_t *out_buf,
                                size_t out_cap,
                                size_t *out_len) {
    if (!peer_id || !uuid || !out_buf || !out_len) {
        return K93_RD_ERR_INVALID;
    }
    uint8_t inner[512];
    K93PBWriter iw;
    k93_pb_writer_init(&iw, inner, sizeof(inner));
    (void)k93_pb_write_string(&iw, 1u, peer_id);
    (void)k93_pb_write_string(&iw, 2u, uuid);
    if (relay_server && relay_server[0] != '\0') {
        (void)k93_pb_write_string(&iw, 4u, relay_server);
    }
    (void)k93_pb_write_bool(&iw, 5u, secure);
    if (licence_key && licence_key[0] != '\0') {
        (void)k93_pb_write_string(&iw, 6u, licence_key);
    }
    (void)k93_pb_write_int32(&iw, 7u, 0); /* conn_type = DEFAULT_CONN */
    if (iw.err != 0) {
        return iw.err;
    }

    K93PBWriter ow;
    k93_pb_writer_init(&ow, out_buf, out_cap);
    int rc = k93_pb_write_bytes(&ow, K93_RD_RV_REQUEST_RELAY, inner, iw.pos);
    if (rc != K93_RD_OK) {
        return rc;
    }
    *out_len = ow.pos;
    return K93_RD_OK;
}

int k93_rd_encode_relay_response(const char *uuid,
                                 const char *relay_server,
                                 const char *peer_id,
                                 uint8_t *out_buf,
                                 size_t out_cap,
                                 size_t *out_len) {
    if (!uuid || !out_buf || !out_len) {
        return K93_RD_ERR_INVALID;
    }
    uint8_t inner[512];
    K93PBWriter iw;
    k93_pb_writer_init(&iw, inner, sizeof(inner));
    (void)k93_pb_write_string(&iw, 2u, uuid);
    if (relay_server && relay_server[0] != '\0') {
        (void)k93_pb_write_string(&iw, 3u, relay_server);
    }
    if (peer_id && peer_id[0] != '\0') {
        (void)k93_pb_write_string(&iw, 4u, peer_id);
    }
    (void)k93_pb_write_string(&iw, 7u, "1.5.0-k93");
    if (iw.err != 0) {
        return iw.err;
    }

    K93PBWriter ow;
    k93_pb_writer_init(&ow, out_buf, out_cap);
    int rc = k93_pb_write_bytes(&ow, K93_RD_RV_RELAY_RESPONSE, inner, iw.pos);
    if (rc != K93_RD_OK) {
        return rc;
    }
    *out_len = ow.pos;
    return K93_RD_OK;
}

int k93_rd_decode_relay_response(const uint8_t *buf,
                                 size_t len,
                                 K93RDRelayResponse *out_resp) {
    if (!buf || !out_resp) {
        return K93_RD_ERR_INVALID;
    }
    memset(out_resp, 0, sizeof(*out_resp));

    K93PBReader outer;
    k93_pb_reader_init(&outer, buf, len);
    const uint8_t *sub = NULL;
    size_t sub_len = 0u;
    while (!k93_pb_reader_eof(&outer)) {
        uint32_t fn = 0u;
        uint8_t wt = 0u;
        int rc = k93_pb_read_tag(&outer, &fn, &wt);
        if (rc != K93_RD_OK) return rc;
        if (fn == K93_RD_RV_RELAY_RESPONSE && wt == K93_PB_WIRE_BYTES) {
            rc = k93_pb_read_bytes(&outer, &sub, &sub_len);
            if (rc != K93_RD_OK) return rc;
            break;
        }
        rc = k93_pb_skip_field(&outer, wt);
        if (rc != K93_RD_OK) return rc;
    }
    if (!sub) {
        return K93_RD_ERR_PROTOBUF;
    }

    K93PBReader r;
    k93_pb_reader_init(&r, sub, sub_len);
    while (!k93_pb_reader_eof(&r)) {
        uint32_t fn = 0u;
        uint8_t wt = 0u;
        int rc = k93_pb_read_tag(&r, &fn, &wt);
        if (rc != K93_RD_OK) return rc;
        if (fn == 1u && wt == K93_PB_WIRE_BYTES) {
            const uint8_t *sa = NULL;
            size_t sa_len = 0u;
            rc = k93_pb_read_bytes(&r, &sa, &sa_len);
            if (rc != K93_RD_OK) return rc;
            if (k93_rd_parse_socket_addr(sa, sa_len, out_resp->peer_ip,
                                         sizeof(out_resp->peer_ip), &out_resp->peer_port) == K93_RD_OK) {
                out_resp->has_socket_addr = true;
            }
        } else if (fn == 2u && wt == K93_PB_WIRE_BYTES) {
            rc = k93_pb_read_string(&r, out_resp->uuid, sizeof(out_resp->uuid));
            if (rc != K93_RD_OK) return rc;
        } else if (fn == 3u && wt == K93_PB_WIRE_BYTES) {
            rc = k93_pb_read_string(&r, out_resp->relay_server, sizeof(out_resp->relay_server));
            if (rc != K93_RD_OK) return rc;
        } else if (fn == 4u && wt == K93_PB_WIRE_BYTES) {
            rc = k93_pb_read_string(&r, out_resp->peer_id, sizeof(out_resp->peer_id));
            if (rc != K93_RD_OK) return rc;
        } else if (fn == 5u && wt == K93_PB_WIRE_BYTES) {
            const uint8_t *pk = NULL;
            size_t pk_len = 0u;
            rc = k93_pb_read_bytes(&r, &pk, &pk_len);
            if (rc != K93_RD_OK) return rc;
            size_t copy = (pk_len > sizeof(out_resp->peer_pk)) ? sizeof(out_resp->peer_pk) : pk_len;
            memcpy(out_resp->peer_pk, pk, copy);
            out_resp->peer_pk_len = copy;
        } else if (fn == 6u && wt == K93_PB_WIRE_BYTES) {
            rc = k93_pb_read_string(&r, out_resp->refuse_reason, sizeof(out_resp->refuse_reason));
            if (rc != K93_RD_OK) return rc;
        } else if (fn == 7u && wt == K93_PB_WIRE_BYTES) {
            rc = k93_pb_read_string(&r, out_resp->version, sizeof(out_resp->version));
            if (rc != K93_RD_OK) return rc;
        } else {
            rc = k93_pb_skip_field(&r, wt);
            if (rc != K93_RD_OK) return rc;
        }
    }
    return K93_RD_OK;
}

static int k93_rd_build_h264_option(bool disable_audio, uint8_t *out, size_t cap, size_t *out_len) {
    /*
     * SupportedDecoding (OptionMessage field 15):
     *   ability_vp9  (1) = 0  (REJECTED)
     *   ability_h264 (2) = 1  (ONLY ENABLED CODEC for Apple A5 HW decoder)
     *   ability_h265 (3) = 0  (REJECTED)
     *   prefer       (4) = 0  (Chroma 4:2:0)
     *   ability_av1  (5) = 0  (REJECTED)
     */
    uint8_t dec[64];
    K93PBWriter dw;
    k93_pb_writer_init(&dw, dec, sizeof(dec));
    (void)k93_pb_write_int32(&dw, 1u, 0); /* ability_vp9 = 0 */
    (void)k93_pb_write_int32(&dw, 2u, 1); /* ability_h264 = 1 */
    (void)k93_pb_write_int32(&dw, 3u, 0); /* ability_h265 = 0 */
    (void)k93_pb_write_int32(&dw, 4u, 0); /* prefer = I420 */
    (void)k93_pb_write_int32(&dw, 5u, 0); /* ability_av1 = 0 */
    if (dw.err != 0) {
        return dw.err;
    }

    K93PBWriter ow;
    k93_pb_writer_init(&ow, out, cap);
    (void)k93_pb_write_int32(&ow, 1u, 3); /* image_quality = Balanced */
    (void)k93_pb_write_int32(&ow, 5u, disable_audio ? 2 : 1); /* disable_audio BoolOption */
    (void)k93_pb_write_bytes(&ow, 15u, dec, dw.pos); /* supported_decoding */
    if (ow.err != 0) {
        return ow.err;
    }
    *out_len = ow.pos;
    return K93_RD_OK;
}

int k93_rd_encode_login_request(const char *username,
                                const uint8_t *password_hash,
                                size_t password_hash_len,
                                const char *my_id,
                                const char *my_name,
                                bool disable_audio,
                                uint8_t *out_buf,
                                size_t out_cap,
                                size_t *out_len) {
    if (!out_buf || !out_len) {
        return K93_RD_ERR_INVALID;
    }
    uint8_t opt[128];
    size_t opt_len = 0u;
    int rc = k93_rd_build_h264_option(disable_audio, opt, sizeof(opt), &opt_len);
    if (rc != K93_RD_OK) {
        return rc;
    }

    uint8_t lr[512];
    K93PBWriter lw;
    k93_pb_writer_init(&lw, lr, sizeof(lr));
    if (username && username[0] != '\0') {
        (void)k93_pb_write_string(&lw, 1u, username);
    }
    if (password_hash && password_hash_len > 0u) {
        (void)k93_pb_write_bytes(&lw, 2u, password_hash, password_hash_len);
    }
    if (my_id && my_id[0] != '\0') {
        (void)k93_pb_write_string(&lw, 3u, my_id);
    }
    if (my_name && my_name[0] != '\0') {
        (void)k93_pb_write_string(&lw, 4u, my_name);
    }
    (void)k93_pb_write_bytes(&lw, 5u, opt, opt_len);
    (void)k93_pb_write_string(&lw, 10u, "1.5.0-k93");
    if (lw.err != 0) {
        k93_rd_secure_zero(lr, sizeof(lr));
        return lw.err;
    }

    K93PBWriter mw;
    k93_pb_writer_init(&mw, out_buf, out_cap);
    rc = k93_pb_write_bytes(&mw, K93_RD_MSG_LOGIN_REQUEST, lr, lw.pos);
    k93_rd_secure_zero(lr, sizeof(lr));
    if (rc != K93_RD_OK) {
        return rc;
    }
    *out_len = mw.pos;
    return K93_RD_OK;
}

int k93_rd_decode_video_frame(const uint8_t *vf_bytes,
                              size_t vf_len,
                              k93_rd_h264_frame_cb cb,
                              void *user_ctx,
                              uint32_t *out_rejected_field) {
    if (out_rejected_field) {
        *out_rejected_field = 0u;
    }
    if (!vf_bytes || vf_len == 0u) {
        return K93_RD_ERR_INVALID;
    }

    K93PBReader r;
    k93_pb_reader_init(&r, vf_bytes, vf_len);
    bool saw_h264 = false;

    while (!k93_pb_reader_eof(&r)) {
        uint32_t fn = 0u;
        uint8_t wt = 0u;
        int rc = k93_pb_read_tag(&r, &fn, &wt);
        if (rc != K93_RD_OK) {
            return rc;
        }
        if (fn == K93_RD_VF_H264S && wt == K93_PB_WIRE_BYTES) {
            const uint8_t *frames_buf = NULL;
            size_t frames_len = 0u;
            rc = k93_pb_read_bytes(&r, &frames_buf, &frames_len);
            if (rc != K93_RD_OK) {
                return rc;
            }
            saw_h264 = true;

            K93PBReader fr;
            k93_pb_reader_init(&fr, frames_buf, frames_len);
            while (!k93_pb_reader_eof(&fr)) {
                uint32_t ffn = 0u;
                uint8_t fwt = 0u;
                rc = k93_pb_read_tag(&fr, &ffn, &fwt);
                if (rc != K93_RD_OK) {
                    return rc;
                }
                if (ffn == 1u && fwt == K93_PB_WIRE_BYTES) {
                    const uint8_t *ef_buf = NULL;
                    size_t ef_len = 0u;
                    rc = k93_pb_read_bytes(&fr, &ef_buf, &ef_len);
                    if (rc != K93_RD_OK) {
                        return rc;
                    }
                    K93RDEncodedVideoFrame ef;
                    memset(&ef, 0, sizeof(ef));
                    K93PBReader er;
                    k93_pb_reader_init(&er, ef_buf, ef_len);
                    while (!k93_pb_reader_eof(&er)) {
                        uint32_t efn = 0u;
                        uint8_t ewt = 0u;
                        rc = k93_pb_read_tag(&er, &efn, &ewt);
                        if (rc != K93_RD_OK) {
                            return rc;
                        }
                        if (efn == 1u && ewt == K93_PB_WIRE_BYTES) {
                            rc = k93_pb_read_bytes(&er, &ef.data, &ef.len);
                            if (rc != K93_RD_OK) return rc;
                        } else if (efn == 2u && ewt == K93_PB_WIRE_VARINT) {
                            uint64_t kv = 0u;
                            rc = k93_pb_read_varint(&er, &kv);
                            if (rc != K93_RD_OK) return rc;
                            ef.is_keyframe = (kv != 0u);
                        } else if (efn == 3u && ewt == K93_PB_WIRE_VARINT) {
                            uint64_t pv = 0u;
                            rc = k93_pb_read_varint(&er, &pv);
                            if (rc != K93_RD_OK) return rc;
                            ef.pts = (int64_t)pv;
                        } else {
                            rc = k93_pb_skip_field(&er, ewt);
                            if (rc != K93_RD_OK) return rc;
                        }
                    }
                    if (ef.data && ef.len > 0u && cb) {
                        cb(&ef, user_ctx);
                    }
                } else {
                    rc = k93_pb_skip_field(&fr, fwt);
                    if (rc != K93_RD_OK) return rc;
                }
            }
        } else if (fn == K93_RD_VF_VP9 || fn == K93_RD_VF_VP9S ||
                   fn == K93_RD_VF_RGB || fn == K93_RD_VF_YUV ||
                   fn == K93_RD_VF_H265S || fn == K93_RD_VF_VP8S ||
                   fn == K93_RD_VF_AV1S) {
            /* Explicitly reject non-H.264 codecs on Apple A5 */
            if (out_rejected_field) {
                *out_rejected_field = fn;
            }
            return K93_RD_ERR_UNSUPPORTED_CODEC;
        } else {
            rc = k93_pb_skip_field(&r, wt);
            if (rc != K93_RD_OK) {
                return rc;
            }
        }
    }

    return saw_h264 ? K93_RD_OK : K93_RD_ERR_PROTOBUF;
}

int k93_rd_encode_mouse_event(int32_t mask,
                              int32_t x,
                              int32_t y,
                              uint8_t *out_buf,
                              size_t out_cap,
                              size_t *out_len) {
    if (!out_buf || !out_len) {
        return K93_RD_ERR_INVALID;
    }
    uint8_t inner[64];
    K93PBWriter iw;
    k93_pb_writer_init(&iw, inner, sizeof(inner));
    (void)k93_pb_write_int32(&iw, 1u, mask);
    (void)k93_pb_write_sint32(&iw, 2u, x);
    (void)k93_pb_write_sint32(&iw, 3u, y);
    if (iw.err != 0) {
        return iw.err;
    }

    K93PBWriter ow;
    k93_pb_writer_init(&ow, out_buf, out_cap);
    int rc = k93_pb_write_bytes(&ow, K93_RD_MSG_MOUSE_EVENT, inner, iw.pos);
    if (rc != K93_RD_OK) {
        return rc;
    }
    *out_len = ow.pos;
    return K93_RD_OK;
}

int k93_rd_encode_key_event(bool down,
                            bool press,
                            uint32_t unicode_or_chr,
                            int32_t control_key,
                            uint8_t modifiers,
                            uint8_t *out_buf,
                            size_t out_cap,
                            size_t *out_len) {
    if (!out_buf || !out_len) {
        return K93_RD_ERR_INVALID;
    }
    uint8_t inner[96];
    K93PBWriter iw;
    k93_pb_writer_init(&iw, inner, sizeof(inner));
    if (down) {
        (void)k93_pb_write_bool(&iw, 1u, true);
    }
    if (press) {
        (void)k93_pb_write_bool(&iw, 2u, true);
    }
    (void)k93_pb_write_int32(&iw, 3u, 0); /* KeyboardMode Legacy */
    if (control_key > 0) {
        (void)k93_pb_write_int32(&iw, 5u, control_key);
    } else if (unicode_or_chr > 0u) {
        if (unicode_or_chr <= 0x7Fu) {
            (void)k93_pb_write_uint64(&iw, 4u, unicode_or_chr); /* chr */
        } else {
            (void)k93_pb_write_uint64(&iw, 6u, unicode_or_chr); /* unicode */
        }
    }
    if ((modifiers & K93_DESK_MOD_CTRL) != 0u) {
        (void)k93_pb_write_int32(&iw, 8u, 11); /* ControlKey::Control */
    }
    if ((modifiers & K93_DESK_MOD_ALT) != 0u) {
        (void)k93_pb_write_int32(&iw, 8u, 1);  /* ControlKey::Alt */
    }
    if ((modifiers & K93_DESK_MOD_SHIFT) != 0u) {
        (void)k93_pb_write_int32(&iw, 8u, 45); /* ControlKey::Shift */
    }
    if ((modifiers & K93_DESK_MOD_SUPER) != 0u) {
        (void)k93_pb_write_int32(&iw, 8u, 29); /* ControlKey::Meta */
    }
    if (iw.err != 0) {
        return iw.err;
    }

    K93PBWriter ow;
    k93_pb_writer_init(&ow, out_buf, out_cap);
    int rc = k93_pb_write_bytes(&ow, K93_RD_MSG_KEY_EVENT, inner, iw.pos);
    if (rc != K93_RD_OK) {
        return rc;
    }
    *out_len = ow.pos;
    return K93_RD_OK;
}

int k93_rd_encode_refresh_video(uint8_t *out_buf, size_t out_cap, size_t *out_len) {
    if (!out_buf || !out_len) {
        return K93_RD_ERR_INVALID;
    }
    uint8_t misc[16];
    K93PBWriter mw;
    k93_pb_writer_init(&mw, misc, sizeof(misc));
    (void)k93_pb_write_bool(&mw, 4u, true); /* Misc.refresh_video = 4 */
    if (mw.err != 0) {
        return mw.err;
    }

    K93PBWriter ow;
    k93_pb_writer_init(&ow, out_buf, out_cap);
    int rc = k93_pb_write_bytes(&ow, K93_RD_MSG_MISC, misc, mw.pos);
    if (rc != K93_RD_OK) {
        return rc;
    }
    *out_len = ow.pos;
    return K93_RD_OK;
}

int k93_rd_encode_h264_only_option(uint8_t *out_buf, size_t out_cap, size_t *out_len) {
    if (!out_buf || !out_len) {
        return K93_RD_ERR_INVALID;
    }
    uint8_t opt[128];
    size_t opt_len = 0u;
    int rc = k93_rd_build_h264_option(false, opt, sizeof(opt), &opt_len);
    if (rc != K93_RD_OK) {
        return rc;
    }
    uint8_t misc[160];
    K93PBWriter mw;
    k93_pb_writer_init(&mw, misc, sizeof(misc));
    (void)k93_pb_write_bytes(&mw, 5u, opt, opt_len); /* Misc.option = 5 */
    if (mw.err != 0) {
        return mw.err;
    }

    K93PBWriter ow;
    k93_pb_writer_init(&ow, out_buf, out_cap);
    rc = k93_pb_write_bytes(&ow, K93_RD_MSG_MISC, misc, mw.pos);
    if (rc != K93_RD_OK) {
        return rc;
    }
    *out_len = ow.pos;
    return K93_RD_OK;
}

int k93_rd_encode_test_delay(int64_t time_us,
                             bool from_client,
                             uint8_t *out_buf,
                             size_t out_cap,
                             size_t *out_len) {
    if (!out_buf || !out_len) {
        return K93_RD_ERR_INVALID;
    }
    uint8_t td[32];
    K93PBWriter tw;
    k93_pb_writer_init(&tw, td, sizeof(td));
    (void)k93_pb_write_int64(&tw, 1u, time_us);
    (void)k93_pb_write_bool(&tw, 2u, from_client);
    if (tw.err != 0) {
        return tw.err;
    }

    K93PBWriter ow;
    k93_pb_writer_init(&ow, out_buf, out_cap);
    int rc = k93_pb_write_bytes(&ow, K93_RD_MSG_TEST_DELAY, td, tw.pos);
    if (rc != K93_RD_OK) {
        return rc;
    }
    *out_len = ow.pos;
    return K93_RD_OK;
}

int k93_rd_encode_clipboard(const char *utf8_text,
                            size_t text_len,
                            uint8_t *out_buf,
                            size_t out_cap,
                            size_t *out_len) {
    if (!out_buf || !out_len || (text_len > 0u && !utf8_text)) {
        return K93_RD_ERR_INVALID;
    }
    if (text_len > K93_RD_MAX_CLIPBOARD_BYTES) {
        text_len = K93_RD_MAX_CLIPBOARD_BYTES;
    }
    size_t inner_cap = text_len + 16u;
    uint8_t *inner = (uint8_t *)malloc(inner_cap);
    if (!inner) {
        return K93_RD_ERR_OOM;
    }
    K93PBWriter iw;
    k93_pb_writer_init(&iw, inner, inner_cap);
    (void)k93_pb_write_bool(&iw, 1u, false); /* compress = false */
    (void)k93_pb_write_bytes(&iw, 2u, utf8_text, text_len);
    int err = iw.err;
    if (err != 0) {
        free(inner);
        return err;
    }

    K93PBWriter ow;
    k93_pb_writer_init(&ow, out_buf, out_cap);
    int rc = k93_pb_write_bytes(&ow, K93_RD_MSG_CLIPBOARD, inner, iw.pos);
    free(inner);
    if (rc != K93_RD_OK) {
        return rc;
    }
    *out_len = ow.pos;
    return K93_RD_OK;
}

/* =========================================================================
 * RustDesk Session Client
 * ========================================================================= */

struct K93RDClient {
    K93RDConfig     cfg;
    pthread_mutex_t fd_mu;
    K93TLSStream   *stream;
    int             raw_fd;
    int             wake_fd;
    volatile int    interrupted;
    bool            connected;
    bool            relayed;

    /* Session encryption state */
    K93RDCipherMode cipher_mode;
    bool            cipher_active;
    uint8_t         session_key[K93_RD_KEY_LEN];
    uint64_t        tx_seq;
    uint64_t        rx_seq;

    /* Peer metadata */
    K93RDPeerInfo   peer_info;
    uint32_t        frame_index;

    /* Reusable bounded scratch buffers (zero per-frame malloc/free in steady state) */
    uint8_t        *rx_wire_buf;
    size_t          rx_wire_cap;
    uint8_t        *rx_plain_buf;
    size_t          rx_plain_cap;
    uint8_t        *tx_enc_buf;
    size_t          tx_enc_cap;

    /* Telemetry */
    uint64_t        frames_received;
    uint64_t        rejected_non_h264;
    uint64_t        bytes_received;
    uint64_t        bytes_sent;
    uint64_t        connect_start_us;
    uint64_t        login_req_sent_us;
    uint64_t        last_fps_us;
    uint64_t        fps_frame_accum;
    float           current_fps;
    float           rtt_ms;
    char            last_error[K93_DESK_STATUS_MSG_MAX];
};

static int k93_rd_ensure_buf(uint8_t **buf, size_t *cap, size_t need, size_t hard_max) {
    if (need > hard_max) {
        return K93_RD_ERR_BOUNDS;
    }
    size_t eff_need = (need > 0u) ? need : 1u;
    if (*buf && *cap >= eff_need) {
        return K93_RD_OK;
    }
    size_t new_cap = (*cap > 0u) ? *cap : 4096u;
    while (new_cap < eff_need) {
        if (new_cap > hard_max / 2u) {
            new_cap = hard_max;
            break;
        }
        new_cap *= 2u;
    }
    if (new_cap < eff_need) {
        new_cap = eff_need;
    }
    uint8_t *nb = (uint8_t *)realloc(*buf, new_cap);
    if (!nb) {
        return K93_RD_ERR_OOM;
    }
    *buf = nb;
    *cap = new_cap;
    return K93_RD_OK;
}

static bool k93_rd_is_interrupted(K93RDClient *c) {
    if (!c) {
        return true;
    }
    return (__sync_fetch_and_or(&c->interrupted, 0) != 0);
}

static void k93_rd_set_err(K93RDClient *c, const char *msg) {
    if (!c || !msg) {
        return;
    }
    snprintf(c->last_error, sizeof(c->last_error), "%s", msg);
}

static int k93_rd_read_exact(K93RDClient *c, void *buf, size_t len) {
    if (!c || !c->stream) {
        return K93_RD_ERR_CLOSED;
    }
    uint8_t *dst = (uint8_t *)buf;
    size_t got = 0u;
    while (got < len) {
        if (k93_rd_is_interrupted(c)) {
            return K93_RD_ERR_CLOSED;
        }
        ssize_t n = k93_stream_read(c->stream, dst + got, len - got);
        if (n == 0) {
            return K93_RD_ERR_CLOSED;
        }
        if (n < 0) {
            return (n == K93_STREAM_ERR_TIMEOUT) ? K93_RD_ERR_TIMEOUT : K93_RD_ERR_IO;
        }
        got += (size_t)n;
        c->bytes_received += (uint64_t)n;
    }
    return K93_RD_OK;
}

static int k93_rd_write_raw_frame(K93RDClient *c, const uint8_t *payload, size_t len) {
    uint8_t hdr[4];
    size_t hdr_len = 0u;
    int rc = k93_rd_frame_encode_header(len, hdr, &hdr_len);
    if (rc != K93_RD_OK) {
        return rc;
    }
    int wrc = k93_stream_write_all(c->stream, hdr, hdr_len);
    if (wrc != K93_STREAM_OK) {
        return (wrc == K93_STREAM_ERR_TIMEOUT) ? K93_RD_ERR_TIMEOUT : K93_RD_ERR_IO;
    }
    c->bytes_sent += (uint64_t)hdr_len;
    if (len > 0u) {
        wrc = k93_stream_write_all(c->stream, payload, len);
        if (wrc != K93_STREAM_OK) {
            return (wrc == K93_STREAM_ERR_TIMEOUT) ? K93_RD_ERR_TIMEOUT : K93_RD_ERR_IO;
        }
        c->bytes_sent += (uint64_t)len;
    }
    return K93_RD_OK;
}

static int k93_rd_read_raw_frame(K93RDClient *c, uint8_t **out_buf, size_t *out_len) {
    *out_buf = NULL;
    *out_len = 0u;

    uint8_t hdr[4] = { 0u, 0u, 0u, 0u };
    int rc = k93_rd_read_exact(c, &hdr[0], 1u);
    if (rc != K93_RD_OK) {
        return rc;
    }
    size_t need = (size_t)(hdr[0] & 0x03u) + 1u;
    if (need > 1u) {
        rc = k93_rd_read_exact(c, hdr + 1u, need - 1u);
        if (rc != K93_RD_OK) {
            return rc;
        }
    }
    size_t plen = 0u;
    size_t hlen = 0u;
    rc = k93_rd_frame_decode_header(hdr, need, &plen, &hlen);
    if (rc != K93_RD_OK) {
        k93_rd_set_err(c, "RustDesk frame length exceeds 4 MB bound");
        return rc;
    }

    rc = k93_rd_ensure_buf(&c->rx_wire_buf, &c->rx_wire_cap, plen, K93_RD_MAX_PACKET_BYTES);
    if (rc != K93_RD_OK) {
        return rc;
    }
    if (plen > 0u) {
        rc = k93_rd_read_exact(c, c->rx_wire_buf, plen);
        if (rc != K93_RD_OK) {
            return rc;
        }
    }
    *out_buf = c->rx_wire_buf;
    *out_len = plen;
    return K93_RD_OK;
}

static int k93_rd_send_message(K93RDClient *c, const uint8_t *msg, size_t len) {
    if (!c || !c->stream) {
        return K93_RD_ERR_CLOSED;
    }
    if (!c->cipher_active || c->cipher_mode == K93_RD_CIPHER_NONE) {
        return k93_rd_write_raw_frame(c, msg, len);
    }

    if (len > K93_RD_MAX_PACKET_BYTES - K93_RD_TAG_LEN) {
        return K93_RD_ERR_BOUNDS;
    }
    size_t enc_len = len + K93_RD_TAG_LEN;
    int brc = k93_rd_ensure_buf(&c->tx_enc_buf, &c->tx_enc_cap, enc_len, K93_RD_MAX_PACKET_BYTES);
    if (brc != K93_RD_OK) {
        return brc;
    }
    uint8_t *enc = c->tx_enc_buf;

    if (c->tx_seq == UINT64_MAX) {
        return K93_RD_ERR_CRYPTO;
    }
    c->tx_seq++;
    int rc = K93_RD_ERR_CRYPTO;
    if (c->cipher_mode == K93_RD_CIPHER_CHACHA20_POLY1305) {
        uint8_t nonce[K93_RD_CHACHA_NONCE_LEN];
        memset(nonce, 0, sizeof(nonce));
        /* Direction domain separation: 0x01 client->server, 0x02 server->client */
        nonce[0] = 0x01u;
        k93_rd_store_le64(nonce + 4u, c->tx_seq);
        rc = k93_rd_chacha20_poly1305_seal(c->session_key, nonce, NULL, 0u,
                                           msg, len, enc, enc + len);
    } else if (c->cipher_mode == K93_RD_CIPHER_NACL_SECRETBOX) {
        uint8_t nonce[K93_RD_NACL_NONCE_LEN];
        memset(nonce, 0, sizeof(nonce));
        k93_rd_store_le64(nonce, c->tx_seq);
        nonce[8] = 0x01u;
        rc = k93_rd_nacl_secretbox_seal(c->session_key, nonce, msg, len, enc);
    }

    if (rc == K93_RD_OK) {
        rc = k93_rd_write_raw_frame(c, enc, enc_len);
    }
    k93_rd_secure_zero(enc, enc_len);
    return rc;
}

static int k93_rd_recv_message(K93RDClient *c, uint8_t **out_msg, size_t *out_len) {
    *out_msg = NULL;
    *out_len = 0u;

    uint8_t *wire = NULL;
    size_t wire_len = 0u;
    int rc = k93_rd_read_raw_frame(c, &wire, &wire_len);
    if (rc != K93_RD_OK) {
        return rc;
    }

    if (!c->cipher_active || c->cipher_mode == K93_RD_CIPHER_NONE) {
        *out_msg = wire;
        *out_len = wire_len;
        return K93_RD_OK;
    }

    if (wire_len < K93_RD_TAG_LEN) {
        k93_rd_set_err(c, "Encrypted RustDesk packet truncated");
        return K93_RD_ERR_CRYPTO;
    }

    size_t pt_len = wire_len - K93_RD_TAG_LEN;
    rc = k93_rd_ensure_buf(&c->rx_plain_buf, &c->rx_plain_cap, pt_len, K93_RD_MAX_PACKET_BYTES);
    if (rc != K93_RD_OK) {
        return rc;
    }
    uint8_t *pt = c->rx_plain_buf;

    if (c->rx_seq == UINT64_MAX) {
        return K93_RD_ERR_CRYPTO;
    }
    c->rx_seq++;
    if (c->cipher_mode == K93_RD_CIPHER_CHACHA20_POLY1305) {
        uint8_t nonce[K93_RD_CHACHA_NONCE_LEN];
        memset(nonce, 0, sizeof(nonce));
        /* Direction domain separation: 0x02 server->client prevents reflection & nonce reuse */
        nonce[0] = 0x02u;
        k93_rd_store_le64(nonce + 4u, c->rx_seq);
        rc = k93_rd_chacha20_poly1305_open(c->session_key, nonce, NULL, 0u,
                                           wire, pt_len, wire + pt_len, pt);
    } else if (c->cipher_mode == K93_RD_CIPHER_NACL_SECRETBOX) {
        uint8_t nonce[K93_RD_NACL_NONCE_LEN];
        memset(nonce, 0, sizeof(nonce));
        k93_rd_store_le64(nonce, c->rx_seq);
        nonce[8] = 0x02u;
        rc = k93_rd_nacl_secretbox_open(c->session_key, nonce, wire, wire_len, pt);
    } else {
        rc = K93_RD_ERR_CRYPTO;
    }

    if (rc != K93_RD_OK) {
        if (pt_len > 0u) {
            k93_rd_secure_zero(pt, pt_len);
        }
        k93_rd_set_err(c, "RustDesk packet authentication failed");
        return rc;
    }
    *out_msg = pt;
    *out_len = pt_len;
    return K93_RD_OK;
}

/* =========================================================================
 * PeerInfo, LoginResponse & Incoming Message Dispatch
 * ========================================================================= */

static void k93_rd_parse_display_info(const uint8_t *buf, size_t len, K93RDPeerInfo *info) {
    K93PBReader r;
    k93_pb_reader_init(&r, buf, len);
    uint16_t w = 0u;
    uint16_t h = 0u;
    while (!k93_pb_reader_eof(&r)) {
        uint32_t fn = 0u;
        uint8_t wt = 0u;
        if (k93_pb_read_tag(&r, &fn, &wt) != K93_RD_OK) return;
        if (fn == 3u && wt == K93_PB_WIRE_VARINT) {
            uint64_t v = 0u;
            if (k93_pb_read_varint(&r, &v) != K93_RD_OK) return;
            if (v > 0u && v <= K93_DESK_MAX_FRAME_WIDTH) w = (uint16_t)v;
        } else if (fn == 4u && wt == K93_PB_WIRE_VARINT) {
            uint64_t v = 0u;
            if (k93_pb_read_varint(&r, &v) != K93_RD_OK) return;
            if (v > 0u && v <= K93_DESK_MAX_FRAME_HEIGHT) h = (uint16_t)v;
        } else {
            if (k93_pb_skip_field(&r, wt) != K93_RD_OK) return;
        }
    }
    if (w > 0u && h > 0u && info->width == 0u) {
        info->width = w;
        info->height = h;
    }
}

static void k93_rd_parse_peer_info(const uint8_t *buf, size_t len, K93RDPeerInfo *info) {
    K93PBReader r;
    k93_pb_reader_init(&r, buf, len);
    while (!k93_pb_reader_eof(&r)) {
        uint32_t fn = 0u;
        uint8_t wt = 0u;
        if (k93_pb_read_tag(&r, &fn, &wt) != K93_RD_OK) return;
        if (fn == 1u && wt == K93_PB_WIRE_BYTES) {
            (void)k93_pb_read_string(&r, info->username, sizeof(info->username));
        } else if (fn == 2u && wt == K93_PB_WIRE_BYTES) {
            (void)k93_pb_read_string(&r, info->hostname, sizeof(info->hostname));
        } else if (fn == 3u && wt == K93_PB_WIRE_BYTES) {
            (void)k93_pb_read_string(&r, info->platform, sizeof(info->platform));
        } else if (fn == 4u && wt == K93_PB_WIRE_BYTES) {
            const uint8_t *dbuf = NULL;
            size_t dlen = 0u;
            if (k93_pb_read_bytes(&r, &dbuf, &dlen) == K93_RD_OK) {
                k93_rd_parse_display_info(dbuf, dlen, info);
            }
        } else if (fn == 5u && wt == K93_PB_WIRE_VARINT) {
            uint64_t v = 0u;
            if (k93_pb_read_varint(&r, &v) == K93_RD_OK) {
                info->current_display = (int32_t)v;
            }
        } else if (fn == 7u && wt == K93_PB_WIRE_BYTES) {
            (void)k93_pb_read_string(&r, info->version, sizeof(info->version));
        } else {
            if (k93_pb_skip_field(&r, wt) != K93_RD_OK) return;
        }
    }
}

static void k93_rd_on_h264_decoded(const K93RDEncodedVideoFrame *ef, void *ctx) {
    K93RDClient *c = (K93RDClient *)ctx;
    if (!c || !ef || !ef->data || ef->len == 0u) {
        return;
    }

    /* Inspect H.264 NAL units to classify Annex-B vs AVCC and keyframe/SPS/PPS */
    bool is_annexb = (ef->len >= 4u &&
                      ((ef->data[0] == 0u && ef->data[1] == 0u && ef->data[2] == 1u) ||
                       (ef->data[0] == 0u && ef->data[1] == 0u && ef->data[2] == 0u && ef->data[3] == 1u)));
    const uint8_t *sps = NULL;
    size_t sps_len = 0u;
    const uint8_t *pps = NULL;
    size_t pps_len = 0u;
    if (is_annexb) {
        (void)k93_h264_extract_sps_pps_annexb(ef->data, ef->len, &sps, &sps_len, &pps, &pps_len);
    } else {
        (void)k93_h264_extract_sps_pps_avcc(ef->data, ef->len, &sps, &sps_len, &pps, &pps_len);
    }

    K93DeskVideoFrame vf;
    memset(&vf, 0, sizeof(vf));
    vf.data = ef->data;
    vf.length = ef->len;
    vf.format = is_annexb ? K93_DESK_VIDEO_H264_ANNEXB : K93_DESK_VIDEO_H264_AVCC;
    vf.pts_us = (ef->pts > 0) ? (uint64_t)ef->pts : k93_rd_now_us();
    vf.frame_index = ++c->frame_index;
    vf.width = (c->peer_info.width > 0u) ? c->peer_info.width : K93_DESK_DEFAULT_WIDTH;
    vf.height = (c->peer_info.height > 0u) ? c->peer_info.height : K93_DESK_DEFAULT_HEIGHT;
    vf.is_keyframe = ef->is_keyframe || (sps != NULL);
    vf.flags = K93_DESK_VIDEO_FLAG_NONE;
    if (vf.is_keyframe) {
        vf.flags |= K93_DESK_VIDEO_FLAG_KEYFRAME;
    }
    if (sps != NULL || pps != NULL) {
        vf.flags |= K93_DESK_VIDEO_FLAG_HAS_SPSPPS;
    }

    c->frames_received++;
    c->fps_frame_accum++;
    uint64_t now = k93_rd_now_us();
    if (now > c->last_fps_us && (now - c->last_fps_us) >= 1000000u) {
        double dt = (double)(now - c->last_fps_us) / 1000000.0;
        c->current_fps = (float)((double)c->fps_frame_accum / dt);
        c->fps_frame_accum = 0u;
        c->last_fps_us = now;
    }

    if (c->cfg.callbacks.on_video_frame) {
        c->cfg.callbacks.on_video_frame(&vf, c->cfg.callbacks.user_ctx);
    }
}

static int k93_rd_dispatch_message(K93RDClient *c,
                                   const uint8_t *msg,
                                   size_t len,
                                   bool *out_login_done) {
    K93PBReader r;
    k93_pb_reader_init(&r, msg, len);

    while (!k93_pb_reader_eof(&r)) {
        uint32_t fn = 0u;
        uint8_t wt = 0u;
        int rc = k93_pb_read_tag(&r, &fn, &wt);
        if (rc != K93_RD_OK) {
            return rc;
        }
        if (wt != K93_PB_WIRE_BYTES) {
            rc = k93_pb_skip_field(&r, wt);
            if (rc != K93_RD_OK) return rc;
            continue;
        }

        const uint8_t *sub = NULL;
        size_t sub_len = 0u;
        rc = k93_pb_read_bytes(&r, &sub, &sub_len);
        if (rc != K93_RD_OK) {
            return rc;
        }

        switch (fn) {
            case K93_RD_MSG_SIGNED_ID: {
                /* Peer identified itself; if encryption requested without PSK, send ephemeral key */
                if (!c->cipher_active && c->cfg.cipher_mode != K93_RD_CIPHER_NONE) {
                    if (c->cfg.has_preshared_key) {
                        memcpy(c->session_key, c->cfg.preshared_key, K93_RD_KEY_LEN);
                    } else if (k93_random_bytes(c->session_key, K93_RD_KEY_LEN) != 0) {
                        return K93_RD_ERR_CRYPTO;
                    }
                    uint8_t pk_inner[64];
                    K93PBWriter pw;
                    k93_pb_writer_init(&pw, pk_inner, sizeof(pk_inner));
                    (void)k93_pb_write_bytes(&pw, 2u, c->session_key, K93_RD_KEY_LEN);
                    uint8_t pk_msg[96];
                    K93PBWriter mw;
                    k93_pb_writer_init(&mw, pk_msg, sizeof(pk_msg));
                    (void)k93_pb_write_bytes(&mw, K93_RD_MSG_PUBLIC_KEY, pk_inner, pw.pos);
                    rc = k93_rd_send_message(c, pk_msg, mw.pos);
                    k93_rd_secure_zero(pk_inner, sizeof(pk_inner));
                    k93_rd_secure_zero(pk_msg, sizeof(pk_msg));
                    if (rc != K93_RD_OK) {
                        return rc;
                    }
                    c->cipher_mode = c->cfg.cipher_mode;
                    c->cipher_active = true;
                    c->tx_seq = 0u;
                    c->rx_seq = 0u;
                }
                break;
            }

            case K93_RD_MSG_PUBLIC_KEY: {
                K93PBReader pr;
                k93_pb_reader_init(&pr, sub, sub_len);
                while (!k93_pb_reader_eof(&pr)) {
                    uint32_t pfn = 0u;
                    uint8_t pwt = 0u;
                    if (k93_pb_read_tag(&pr, &pfn, &pwt) != K93_RD_OK) break;
                    if (pfn == 2u && pwt == K93_PB_WIRE_BYTES) {
                        const uint8_t *sym = NULL;
                        size_t sym_len = 0u;
                        if (k93_pb_read_bytes(&pr, &sym, &sym_len) == K93_RD_OK &&
                            sym_len == K93_RD_KEY_LEN && !c->cipher_active) {
                            memcpy(c->session_key, sym, K93_RD_KEY_LEN);
                            c->cipher_mode = (c->cfg.cipher_mode != K93_RD_CIPHER_NONE)
                                                 ? c->cfg.cipher_mode
                                                 : K93_RD_CIPHER_CHACHA20_POLY1305;
                            c->cipher_active = true;
                            c->tx_seq = 0u;
                            c->rx_seq = 0u;
                        }
                    } else {
                        if (k93_pb_skip_field(&pr, pwt) != K93_RD_OK) break;
                    }
                }
                break;
            }

            case K93_RD_MSG_HASH: {
                if (c->cfg.cipher_mode != K93_RD_CIPHER_NONE && !c->cipher_active) {
                    k93_rd_set_err(c, "RustDesk refused plaintext login downgrade");
                    return K93_RD_ERR_CRYPTO;
                }
                char salt[128] = { 0 };
                char challenge[128] = { 0 };
                K93PBReader hr;
                k93_pb_reader_init(&hr, sub, sub_len);
                while (!k93_pb_reader_eof(&hr)) {
                    uint32_t hfn = 0u;
                    uint8_t hwt = 0u;
                    if (k93_pb_read_tag(&hr, &hfn, &hwt) != K93_RD_OK) break;
                    if (hfn == 1u && hwt == K93_PB_WIRE_BYTES) {
                        (void)k93_pb_read_string(&hr, salt, sizeof(salt));
                    } else if (hfn == 2u && hwt == K93_PB_WIRE_BYTES) {
                        (void)k93_pb_read_string(&hr, challenge, sizeof(challenge));
                    } else {
                        if (k93_pb_skip_field(&hr, hwt) != K93_RD_OK) break;
                    }
                }
                uint8_t pwhash[32];
                k93_rd_compute_password_hash(c->cfg.password, salt, challenge, pwhash);
                uint8_t lr_msg[640];
                size_t lr_len = 0u;
                rc = k93_rd_encode_login_request(c->cfg.username,
                                                 pwhash, sizeof(pwhash),
                                                 c->cfg.my_id,
                                                 c->cfg.my_name,
                                                 c->cfg.disable_audio,
                                                 lr_msg, sizeof(lr_msg), &lr_len);
                k93_rd_secure_zero(pwhash, sizeof(pwhash));
                if (rc != K93_RD_OK) {
                    return rc;
                }
                c->login_req_sent_us = k93_rd_now_us();
                rc = k93_rd_send_message(c, lr_msg, lr_len);
                k93_rd_secure_zero(lr_msg, sizeof(lr_msg));
                if (rc != K93_RD_OK) {
                    return rc;
                }
                break;
            }

            case K93_RD_MSG_LOGIN_RESPONSE: {
                if (c->cfg.cipher_mode != K93_RD_CIPHER_NONE && !c->cipher_active) {
                    k93_rd_set_err(c, "RustDesk refused unencrypted login response");
                    return K93_RD_ERR_CRYPTO;
                }
                if (c->login_req_sent_us > 0u) {
                    uint64_t now_lr = k93_rd_now_us();
                    if (now_lr >= c->login_req_sent_us) {
                        uint64_t diff_us = now_lr - c->login_req_sent_us;
                        float sample_ms = (diff_us > 0u) ? (float)((double)diff_us / 1000.0) : 0.5f;
                        if (sample_ms < 0.1f) sample_ms = 0.1f;
                        if (sample_ms <= 15000.0f) {
                            c->rtt_ms = (c->rtt_ms <= 0.0f)
                                ? sample_ms
                                : (0.75f * c->rtt_ms + 0.25f * sample_ms);
                        }
                    }
                    c->login_req_sent_us = 0u;
                }
                char err_str[128] = { 0 };
                K93PBReader lr;
                k93_pb_reader_init(&lr, sub, sub_len);
                while (!k93_pb_reader_eof(&lr)) {
                    uint32_t lfn = 0u;
                    uint8_t lwt = 0u;
                    if (k93_pb_read_tag(&lr, &lfn, &lwt) != K93_RD_OK) break;
                    if (lfn == 1u && lwt == K93_PB_WIRE_BYTES) {
                        (void)k93_pb_read_string(&lr, err_str, sizeof(err_str));
                    } else if (lfn == 2u && lwt == K93_PB_WIRE_BYTES) {
                        const uint8_t *pi = NULL;
                        size_t pi_len = 0u;
                        if (k93_pb_read_bytes(&lr, &pi, &pi_len) == K93_RD_OK) {
                            k93_rd_parse_peer_info(pi, pi_len, &c->peer_info);
                        }
                    } else {
                        if (k93_pb_skip_field(&lr, lwt) != K93_RD_OK) break;
                    }
                }
                if (err_str[0] != '\0') {
                    k93_rd_set_err(c, err_str);
                    return K93_RD_ERR_AUTH;
                }
                if (c->cfg.callbacks.on_peer_info) {
                    c->cfg.callbacks.on_peer_info(&c->peer_info, c->cfg.callbacks.user_ctx);
                }
                if (out_login_done) {
                    *out_login_done = true;
                }
                break;
            }

            case K93_RD_MSG_PEER_INFO:
                k93_rd_parse_peer_info(sub, sub_len, &c->peer_info);
                if (c->cfg.callbacks.on_peer_info) {
                    c->cfg.callbacks.on_peer_info(&c->peer_info, c->cfg.callbacks.user_ctx);
                }
                break;

            case K93_RD_MSG_VIDEO_FRAME: {
                uint32_t rejected = 0u;
                rc = k93_rd_decode_video_frame(sub, sub_len, k93_rd_on_h264_decoded, c, &rejected);
                if (rc == K93_RD_ERR_UNSUPPORTED_CODEC) {
                    c->rejected_non_h264++;
                    k93_rd_set_err(c, "Rejected non-H.264 codec; requesting H.264-only");
                    if (c->cfg.callbacks.on_codec_rejected) {
                        c->cfg.callbacks.on_codec_rejected(rejected, c->cfg.callbacks.user_ctx);
                    }
                    /* Re-assert H.264-only capability and ask for an H.264 IDR frame */
                    uint8_t opt_msg[192];
                    size_t opt_len = 0u;
                    if (k93_rd_encode_h264_only_option(opt_msg, sizeof(opt_msg), &opt_len) == K93_RD_OK) {
                        (void)k93_rd_send_message(c, opt_msg, opt_len);
                    }
                    (void)k93_rd_request_keyframe(c);
                    return K93_RD_ERR_UNSUPPORTED_CODEC;
                }
                if (rc != K93_RD_OK) {
                    return rc;
                }
                break;
            }

            case K93_RD_MSG_TEST_DELAY: {
                int64_t ts = 0;
                bool from_client = false;
                K93PBReader tr;
                k93_pb_reader_init(&tr, sub, sub_len);
                while (!k93_pb_reader_eof(&tr)) {
                    uint32_t tfn = 0u;
                    uint8_t twt = 0u;
                    if (k93_pb_read_tag(&tr, &tfn, &twt) != K93_RD_OK) break;
                    if (tfn == 1u && twt == K93_PB_WIRE_VARINT) {
                        uint64_t v = 0u;
                        if (k93_pb_read_varint(&tr, &v) == K93_RD_OK) ts = (int64_t)v;
                    } else if (tfn == 2u && twt == K93_PB_WIRE_VARINT) {
                        uint64_t v = 0u;
                        if (k93_pb_read_varint(&tr, &v) == K93_RD_OK) from_client = (v != 0u);
                    } else {
                        if (k93_pb_skip_field(&tr, twt) != K93_RD_OK) break;
                    }
                }
                if (from_client && ts > 0) {
                    uint64_t now = k93_rd_now_us();
                    if (now > (uint64_t)ts) {
                        float sample_ms = (float)((double)(now - (uint64_t)ts) / 1000.0);
                        if (sample_ms >= 0.05f && sample_ms <= 30000.0f) {
                            c->rtt_ms = (c->rtt_ms <= 0.0f)
                                ? sample_ms
                                : (0.75f * c->rtt_ms + 0.25f * sample_ms);
                        }
                    }
                } else {
                    /* Echo server ping back */
                    uint8_t echo[48];
                    size_t echo_len = 0u;
                    if (k93_rd_encode_test_delay(ts, false, echo, sizeof(echo), &echo_len) == K93_RD_OK) {
                        (void)k93_rd_send_message(c, echo, echo_len);
                    }
                }
                break;
            }

            case K93_RD_MSG_CLIPBOARD: {
                bool compressed = false;
                const uint8_t *content = NULL;
                size_t content_len = 0u;
                K93PBReader cr;
                k93_pb_reader_init(&cr, sub, sub_len);
                while (!k93_pb_reader_eof(&cr)) {
                    uint32_t cfn = 0u;
                    uint8_t cwt = 0u;
                    if (k93_pb_read_tag(&cr, &cfn, &cwt) != K93_RD_OK) break;
                    if (cfn == 1u && cwt == K93_PB_WIRE_VARINT) {
                        uint64_t v = 0u;
                        if (k93_pb_read_varint(&cr, &v) == K93_RD_OK) compressed = (v != 0u);
                    } else if (cfn == 2u && cwt == K93_PB_WIRE_BYTES) {
                        (void)k93_pb_read_bytes(&cr, &content, &content_len);
                    } else {
                        if (k93_pb_skip_field(&cr, cwt) != K93_RD_OK) break;
                    }
                }
                if (!compressed && content && content_len > 0u &&
                    content_len <= K93_RD_MAX_CLIPBOARD_BYTES && c->cfg.callbacks.on_clipboard) {
                    char *copy = (char *)malloc(content_len + 1u);
                    if (copy) {
                        memcpy(copy, content, content_len);
                        copy[content_len] = '\0';
                        c->cfg.callbacks.on_clipboard(copy, content_len, c->cfg.callbacks.user_ctx);
                        free(copy);
                    }
                }
                break;
            }

            case K93_RD_MSG_MISC: {
                char close_reason[128] = { 0 };
                K93PBReader mr;
                k93_pb_reader_init(&mr, sub, sub_len);
                while (!k93_pb_reader_eof(&mr)) {
                    uint32_t mfn = 0u;
                    uint8_t mwt = 0u;
                    if (k93_pb_read_tag(&mr, &mfn, &mwt) != K93_RD_OK) break;
                    if (mfn == 3u && mwt == K93_PB_WIRE_BYTES) {
                        (void)k93_pb_read_string(&mr, close_reason, sizeof(close_reason));
                    } else {
                        if (k93_pb_skip_field(&mr, mwt) != K93_RD_OK) break;
                    }
                }
                if (close_reason[0] != '\0') {
                    k93_rd_set_err(c, close_reason);
                    return K93_RD_ERR_CLOSED;
                }
                break;
            }

            default:
                break;
        }
    }
    return K93_RD_OK;
}

/* =========================================================================
 * hbbs UDP / TCP Rendezvous & hbbr Relay Helpers
 * ========================================================================= */

static int k93_rd_udp_exchange(const char *host,
                               uint16_t port,
                               uint32_t timeout_ms,
                               const uint8_t *req,
                               size_t req_len,
                               uint8_t *resp,
                               size_t resp_cap,
                               size_t *out_resp_len) {
    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%u", (unsigned)port);
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_protocol = IPPROTO_UDP;

    struct addrinfo *res = NULL;
    if (getaddrinfo(host, port_str, &hints, &res) != 0 || !res) {
        return K93_RD_ERR_RENDEZVOUS;
    }

    /* Iterate all resolved addrinfo entries so dual-stack Tailscale .ts.net (AAAA+A) works reliably. */
    int fd = -1;
    int last_rc = K93_RD_ERR_IO;
    for (struct addrinfo *ai = res; ai != NULL; ai = ai->ai_next) {
        int cand = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (cand < 0) {
            continue;
        }
        ssize_t sn = sendto(cand, req, req_len, 0, ai->ai_addr, ai->ai_addrlen);
        if (sn < 0 || (size_t)sn != req_len) {
            close(cand);
            last_rc = K93_RD_ERR_IO;
            continue;
        }
        fd = cand;
        break;
    }
    freeaddrinfo(res);
    if (fd < 0) {
        return last_rc;
    }

    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    int wait_ms = (timeout_ms == 0u || timeout_ms > 10000u) ? 5000 : (int)timeout_ms;
    int pr = poll(&pfd, 1, wait_ms);
    if (pr <= 0) {
        close(fd);
        return (pr == 0) ? K93_RD_ERR_TIMEOUT : K93_RD_ERR_IO;
    }

    ssize_t rn = recv(fd, resp, resp_cap, 0);
    close(fd);
    if (rn <= 0) {
        return K93_RD_ERR_RENDEZVOUS;
    }
    *out_resp_len = (size_t)rn;
    return K93_RD_OK;
}

static int k93_rd_tcp_rendezvous_exchange(const char *host,
                                          uint16_t port,
                                          uint32_t timeout_ms,
                                          const uint8_t *req,
                                          size_t req_len,
                                          uint8_t *resp,
                                          size_t resp_cap,
                                          size_t *out_resp_len) {
    K93TLSStreamConfig scfg;
    k93_tls_config_init(&scfg, false);
    scfg.timeout_ms = timeout_ms;
    K93TLSStream *s = NULL;
    int rc = k93_stream_connect(host, port, &scfg, &s);
    if (rc != K93_STREAM_OK) {
        return (rc == K93_STREAM_ERR_TIMEOUT) ? K93_RD_ERR_TIMEOUT : K93_RD_ERR_RENDEZVOUS;
    }

    uint8_t hdr[4];
    size_t hdr_len = 0u;
    if (k93_rd_frame_encode_header(req_len, hdr, &hdr_len) != K93_RD_OK ||
        k93_stream_write_all(s, hdr, hdr_len) != K93_STREAM_OK ||
        k93_stream_write_all(s, req, req_len) != K93_STREAM_OK) {
        k93_stream_close(s);
        return K93_RD_ERR_IO;
    }

    uint8_t rhdr[4] = { 0u, 0u, 0u, 0u };
    if (k93_stream_read(s, &rhdr[0], 1u) != 1) {
        k93_stream_close(s);
        return K93_RD_ERR_RENDEZVOUS;
    }
    size_t need = (size_t)(rhdr[0] & 0x03u) + 1u;
    size_t got = 1u;
    while (got < need) {
        ssize_t n = k93_stream_read(s, rhdr + got, need - got);
        if (n <= 0) {
            k93_stream_close(s);
            return K93_RD_ERR_RENDEZVOUS;
        }
        got += (size_t)n;
    }
    size_t plen = 0u;
    size_t hlen = 0u;
    if (k93_rd_frame_decode_header(rhdr, need, &plen, &hlen) != K93_RD_OK || plen > resp_cap) {
        k93_stream_close(s);
        return K93_RD_ERR_BOUNDS;
    }

    size_t read_total = 0u;
    while (read_total < plen) {
        ssize_t n = k93_stream_read(s, resp + read_total, plen - read_total);
        if (n <= 0) {
            k93_stream_close(s);
            return K93_RD_ERR_RENDEZVOUS;
        }
        read_total += (size_t)n;
    }
    k93_stream_close(s);
    *out_resp_len = plen;
    return K93_RD_OK;
}

static int k93_rd_connect_hbbr_relay(K93RDClient *c,
                                     const char *relay_host,
                                     uint16_t relay_port,
                                     const char *uuid,
                                     const char *peer_id) {
    if (!relay_host || relay_host[0] == '\0') {
        k93_rd_set_err(c, "No hbbr relay server specified");
        return K93_RD_ERR_RELAY;
    }
    /* Parse optional "host:port" inside relay_server string */
    char host_buf[K93_DESK_HOST_RELAY_MAX];
    snprintf(host_buf, sizeof(host_buf), "%s", relay_host);
    uint16_t eff_port = (relay_port != 0u) ? relay_port : K93_RD_PORT_HBBR_RELAY;
    char *colon = strrchr(host_buf, ':');
    if (colon && colon > host_buf && colon[1] != '\0') {
        char *endptr = NULL;
        long p = strtol(colon + 1, &endptr, 10);
        if (endptr && endptr != colon + 1 && *endptr == '\0' && p > 0 && p <= 65535) {
            *colon = '\0';
            eff_port = (uint16_t)p;
        }
    }

    K93TLSStreamConfig scfg;
    k93_tls_config_init(&scfg, false);
    scfg.timeout_ms = c->cfg.timeout_ms;
    K93TLSStream *relay_stream = NULL;
    int rc = k93_stream_connect(host_buf, eff_port, &scfg, &relay_stream);
    if (rc != K93_STREAM_OK || !relay_stream) {
        k93_rd_set_err(c, "Failed to connect to hbbr relay server");
        return (rc == K93_STREAM_ERR_TIMEOUT) ? K93_RD_ERR_TIMEOUT : K93_RD_ERR_RELAY;
    }
    pthread_mutex_lock(&c->fd_mu);
    c->stream = relay_stream;
    c->raw_fd = k93_stream_get_fd(relay_stream);
    pthread_mutex_unlock(&c->fd_mu);
    if (k93_rd_is_interrupted(c)) {
        return K93_RD_ERR_CLOSED;
    }

    uint8_t rr_buf[512];
    size_t rr_len = 0u;
    rc = k93_rd_encode_relay_response(uuid, relay_host, peer_id, rr_buf, sizeof(rr_buf), &rr_len);
    if (rc != K93_RD_OK) {
        return rc;
    }
    rc = k93_rd_write_raw_frame(c, rr_buf, rr_len);
    if (rc != K93_RD_OK) {
        k93_rd_set_err(c, "Failed to send RelayResponse to hbbr");
        return rc;
    }
    c->relayed = true;
    return K93_RD_OK;
}

static int k93_rd_session_handshake(K93RDClient *c) {
    if (c->cfg.has_preshared_key && c->cfg.cipher_mode != K93_RD_CIPHER_NONE) {
        memcpy(c->session_key, c->cfg.preshared_key, K93_RD_KEY_LEN);
        c->cipher_mode = c->cfg.cipher_mode;
        c->cipher_active = true;
        c->tx_seq = 0u;
        c->rx_seq = 0u;
    }

    bool login_done = false;
    for (int step = 0; step < 12 && !login_done; step++) {
        uint8_t *msg = NULL;
        size_t len = 0u;
        int rc = k93_rd_recv_message(c, &msg, &len);
        if (rc != K93_RD_OK) {
            return rc;
        }
        rc = k93_rd_dispatch_message(c, msg, len, &login_done);
        if (len > 0u && msg) {
            k93_rd_secure_zero(msg, len);
        }
        if (rc != K93_RD_OK) {
            return rc;
        }
    }

    if (!login_done) {
        k93_rd_set_err(c, "RustDesk login handshake did not complete");
        return K93_RD_ERR_AUTH;
    }
    if (c->cfg.cipher_mode != K93_RD_CIPHER_NONE && !c->cipher_active) {
        k93_rd_set_err(c, "RustDesk encryption was not activated during handshake");
        return K93_RD_ERR_CRYPTO;
    }

    c->connected = true;
    c->connect_start_us = k93_rd_now_us();
    c->last_fps_us = c->connect_start_us;
    return K93_RD_OK;
}

/* =========================================================================
 * Public Client Lifecycle & Session Operations
 * ========================================================================= */

void k93_rd_config_init(K93RDConfig *cfg) {
    if (!cfg) {
        return;
    }
    memset(cfg, 0, sizeof(*cfg));
    cfg->mode = K93_RD_MODE_DIRECT_LAN;
    cfg->port = K93_RD_PORT_DIRECT_TCP;
    cfg->rendezvous_port = K93_RD_PORT_HBBS_TCP;
    cfg->relay_port = K93_RD_PORT_HBBR_RELAY;
    cfg->cipher_mode = K93_RD_CIPHER_CHACHA20_POLY1305;
    cfg->timeout_ms = K93_RD_DEFAULT_TIMEOUT_MS;
    snprintf(cfg->my_id, sizeof(cfg->my_id), "k93desk-ipad2");
    snprintf(cfg->my_name, sizeof(cfg->my_name), "K93Desk iPad 2");
}

K93RDClient *k93_rd_client_create(const K93RDConfig *cfg) {
    if (!cfg) {
        return NULL;
    }
    K93RDClient *c = (K93RDClient *)calloc(1u, sizeof(K93RDClient));
    if (!c) {
        return NULL;
    }
    if (pthread_mutex_init(&c->fd_mu, NULL) != 0) {
        free(c);
        return NULL;
    }
    c->cfg = *cfg;
    c->raw_fd = -1;
    c->wake_fd = -1;
    if (c->cfg.timeout_ms == 0u) {
        c->cfg.timeout_ms = K93_RD_DEFAULT_TIMEOUT_MS;
    }
    return c;
}

static void k93_rd_reset_transport(K93RDClient *client) {
    if (!client) {
        return;
    }
    client->connected = false;
    client->relayed = false;
    client->cipher_active = false;
    k93_rd_secure_zero(client->session_key, sizeof(client->session_key));
    pthread_mutex_lock(&client->fd_mu);
    client->raw_fd = -1;
    if (client->stream) {
        k93_stream_close(client->stream);
        client->stream = NULL;
    }
    pthread_mutex_unlock(&client->fd_mu);
}

void k93_rd_disconnect(K93RDClient *client) {
    if (!client) {
        return;
    }
    (void)__sync_lock_test_and_set(&client->interrupted, 1);
    k93_rd_reset_transport(client);
}

void k93_rd_client_destroy(K93RDClient *client) {
    if (!client) {
        return;
    }
    k93_rd_disconnect(client);
    if (client->rx_wire_buf) {
        k93_rd_secure_zero(client->rx_wire_buf, client->rx_wire_cap);
        free(client->rx_wire_buf);
        client->rx_wire_buf = NULL;
        client->rx_wire_cap = 0u;
    }
    if (client->rx_plain_buf) {
        k93_rd_secure_zero(client->rx_plain_buf, client->rx_plain_cap);
        free(client->rx_plain_buf);
        client->rx_plain_buf = NULL;
        client->rx_plain_cap = 0u;
    }
    if (client->tx_enc_buf) {
        k93_rd_secure_zero(client->tx_enc_buf, client->tx_enc_cap);
        free(client->tx_enc_buf);
        client->tx_enc_buf = NULL;
        client->tx_enc_cap = 0u;
    }
    k93_rd_secure_zero(client->cfg.password, sizeof(client->cfg.password));
    k93_rd_secure_zero(client->cfg.preshared_key, sizeof(client->cfg.preshared_key));
    k93_rd_secure_zero(client->cfg.licence_key, sizeof(client->cfg.licence_key));
    pthread_mutex_destroy(&client->fd_mu);
    free(client);
}

void k93_rd_interrupt(K93RDClient *client) {
    if (!client) {
        return;
    }
    (void)__sync_lock_test_and_set(&client->interrupted, 1);
    pthread_mutex_lock(&client->fd_mu);
    int fd = client->raw_fd;
    if (fd >= 0) {
        (void)shutdown(fd, SHUT_RDWR);
    }
    pthread_mutex_unlock(&client->fd_mu);
}

void k93_rd_set_wake_fd(K93RDClient *client, int wake_fd) {
    if (!client) {
        return;
    }
    client->wake_fd = wake_fd;
}

int k93_rd_connect(K93RDClient *client) {
    if (!client) {
        return K93_RD_ERR_INVALID;
    }
    if (k93_rd_is_interrupted(client)) {
        k93_rd_set_err(client, "RustDesk connection cancelled");
        return K93_RD_ERR_CLOSED;
    }
    k93_rd_reset_transport(client);

    if (client->cfg.mode == K93_RD_MODE_DIRECT_LAN) {
        if (client->cfg.host[0] == '\0') {
            k93_rd_set_err(client, "Direct LAN host address is empty");
            return K93_RD_ERR_INVALID;
        }
        uint16_t port = (client->cfg.port != 0u) ? client->cfg.port : K93_RD_PORT_DIRECT_TCP;
        K93TLSStreamConfig scfg;
        k93_tls_config_init(&scfg, false);
        scfg.timeout_ms = client->cfg.timeout_ms;
        K93TLSStream *stream = NULL;
        int rc = k93_stream_connect(client->cfg.host, port, &scfg, &stream);
        if (rc != K93_STREAM_OK || !stream) {
            k93_rd_set_err(client, "Direct TCP connection to RustDesk/SubnetDesk host failed");
            return (rc == K93_STREAM_ERR_TIMEOUT) ? K93_RD_ERR_TIMEOUT : K93_RD_ERR_IO;
        }
        pthread_mutex_lock(&client->fd_mu);
        client->stream = stream;
        client->raw_fd = k93_stream_get_fd(stream);
        pthread_mutex_unlock(&client->fd_mu);
        if (k93_rd_is_interrupted(client)) {
            k93_rd_reset_transport(client);
            return K93_RD_ERR_CLOSED;
        }
    } else {
        /* hbbs rendezvous + direct or hbbr relay */
        const char *hbbs = (client->cfg.rendezvous_host[0] != '\0')
                               ? client->cfg.rendezvous_host
                               : client->cfg.host;
        uint16_t hbbs_port = (client->cfg.rendezvous_port != 0u)
                                 ? client->cfg.rendezvous_port
                                 : K93_RD_PORT_HBBS_TCP;
        const char *peer_id = (client->cfg.peer_id[0] != '\0')
                                  ? client->cfg.peer_id
                                  : client->cfg.host;
        if (!hbbs || hbbs[0] == '\0' || !peer_id || peer_id[0] == '\0') {
            k93_rd_set_err(client, "hbbs server or peer ID is missing");
            return K93_RD_ERR_INVALID;
        }

        bool use_udp = (client->cfg.mode == K93_RD_MODE_RENDEZVOUS_UDP);
        bool force_relay = (client->cfg.mode == K93_RD_MODE_FORCE_RELAY);

        uint8_t req_buf[512];
        size_t req_len = 0u;
        uint8_t resp_buf[1024];
        size_t resp_len = 0u;

        int rc = k93_rd_encode_punch_hole_request(peer_id,
                                                  client->cfg.licence_key,
                                                  NULL,
                                                  force_relay,
                                                  req_buf, sizeof(req_buf), &req_len);
        if (rc != K93_RD_OK) {
            return rc;
        }

        if (use_udp) {
            rc = k93_rd_udp_exchange(hbbs, hbbs_port, client->cfg.timeout_ms,
                                     req_buf, req_len, resp_buf, sizeof(resp_buf), &resp_len);
        } else {
            rc = k93_rd_tcp_rendezvous_exchange(hbbs, hbbs_port, client->cfg.timeout_ms,
                                                req_buf, req_len, resp_buf, sizeof(resp_buf), &resp_len);
        }
        if (rc != K93_RD_OK) {
            k93_rd_set_err(client, "hbbs rendezvous PunchHoleRequest failed");
            return rc;
        }

        K93RDPunchHoleResponse phr;
        rc = k93_rd_decode_punch_hole_response(resp_buf, resp_len, &phr);
        if (rc != K93_RD_OK) {
            k93_rd_set_err(client, "Invalid PunchHoleResponse from hbbs");
            return rc;
        }
        if (phr.failure != 0) {
            k93_rd_set_err(client, phr.other_failure[0] ? phr.other_failure : "Remote RustDesk peer offline");
            return K93_RD_ERR_PEER_OFFLINE;
        }

        bool direct_ok = false;
        if (!force_relay && phr.has_socket_addr && phr.peer_port != 0u) {
            K93TLSStreamConfig scfg;
            k93_tls_config_init(&scfg, false);
            scfg.timeout_ms = (client->cfg.timeout_ms > 3000u) ? 3000u : client->cfg.timeout_ms;
            K93TLSStream *direct_stream = NULL;
            if (k93_stream_connect(phr.peer_ip, phr.peer_port, &scfg, &direct_stream) == K93_STREAM_OK &&
                direct_stream != NULL) {
                pthread_mutex_lock(&client->fd_mu);
                client->stream = direct_stream;
                client->raw_fd = k93_stream_get_fd(direct_stream);
                pthread_mutex_unlock(&client->fd_mu);
                if (k93_rd_is_interrupted(client)) {
                    k93_rd_reset_transport(client);
                    return K93_RD_ERR_CLOSED;
                }
                direct_ok = true;
            }
        }

        if (!direct_ok) {
            /* RequestRelay via hbbs then connect TCP to hbbr */
            uint8_t rnd[16];
            char uuid[64];
            memset(uuid, 0, sizeof(uuid));
            if (k93_random_bytes(rnd, sizeof(rnd)) != 0 ||
                k93_hex_encode(rnd, sizeof(rnd), uuid, sizeof(uuid)) != 0) {
                return K93_RD_ERR_CRYPTO;
            }
            const char *rhost = (client->cfg.relay_host[0] != '\0')
                                    ? client->cfg.relay_host
                                    : (phr.relay_server[0] != '\0' ? phr.relay_server : hbbs);
            rc = k93_rd_encode_request_relay(peer_id, uuid, rhost, client->cfg.licence_key,
                                             true, req_buf, sizeof(req_buf), &req_len);
            if (rc != K93_RD_OK) {
                return rc;
            }
            rc = k93_rd_tcp_rendezvous_exchange(hbbs, hbbs_port, client->cfg.timeout_ms,
                                                req_buf, req_len, resp_buf, sizeof(resp_buf), &resp_len);
            if (rc == K93_RD_OK) {
                K93RDRelayResponse rresp;
                if (k93_rd_decode_relay_response(resp_buf, resp_len, &rresp) == K93_RD_OK) {
                    if (rresp.refuse_reason[0] != '\0') {
                        k93_rd_set_err(client, rresp.refuse_reason);
                        return K93_RD_ERR_RELAY;
                    }
                    if (rresp.relay_server[0] != '\0') {
                        rhost = rresp.relay_server;
                    }
                    if (rresp.uuid[0] != '\0') {
                        snprintf(uuid, sizeof(uuid), "%s", rresp.uuid);
                    }
                }
            }
            rc = k93_rd_connect_hbbr_relay(client, rhost, client->cfg.relay_port, uuid, peer_id);
            if (rc != K93_RD_OK) {
                return rc;
            }
        }
    }

    int hrc = k93_rd_session_handshake(client);
    if (hrc != K93_RD_OK) {
        k93_rd_reset_transport(client);
        return hrc;
    }
    return K93_RD_OK;
}

int k93_rd_attach_fd_and_handshake(K93RDClient *client, int fd, bool take_ownership) {
    if (!client || fd < 0) {
        return K93_RD_ERR_INVALID;
    }
    if (k93_rd_is_interrupted(client)) {
        k93_rd_set_err(client, "RustDesk connection cancelled");
        return K93_RD_ERR_CLOSED;
    }
    k93_rd_reset_transport(client);

    K93TLSStream *stream = NULL;
    int rc = k93_stream_attach_fd(fd, take_ownership, client->cfg.timeout_ms, &stream);
    if (rc != K93_STREAM_OK || !stream) {
        return K93_RD_ERR_IO;
    }
    pthread_mutex_lock(&client->fd_mu);
    client->stream = stream;
    client->raw_fd = fd;
    pthread_mutex_unlock(&client->fd_mu);
    if (k93_rd_is_interrupted(client)) {
        k93_rd_reset_transport(client);
        return K93_RD_ERR_CLOSED;
    }

    rc = k93_rd_session_handshake(client);
    if (rc != K93_RD_OK) {
        k93_rd_reset_transport(client);
        return rc;
    }
    return K93_RD_OK;
}

int k93_rd_poll_message(K93RDClient *client, uint32_t timeout_ms) {
    if (!client || !client->connected || !client->stream) {
        return K93_RD_ERR_CLOSED;
    }
    if (k93_rd_is_interrupted(client)) {
        return K93_RD_ERR_CLOSED;
    }

    struct pollfd pfds[2];
    nfds_t nfds = 1u;
    pfds[0].fd = client->raw_fd;
    pfds[0].events = POLLIN;
    pfds[0].revents = 0;
    if (client->wake_fd >= 0) {
        pfds[1].fd = client->wake_fd;
        pfds[1].events = POLLIN;
        pfds[1].revents = 0;
        nfds = 2u;
    }

    int wait_ms = (timeout_ms > (uint32_t)INT_MAX) ? INT_MAX : (int)timeout_ms;
    int pr = poll(pfds, nfds, wait_ms);
    if (pr == 0) {
        return 0;
    }
    if (pr < 0) {
        return (errno == EINTR) ? 0 : K93_RD_ERR_IO;
    }
    if (nfds == 2u && (pfds[1].revents & POLLIN) != 0 && (pfds[0].revents & POLLIN) == 0) {
        return 0;
    }
    if ((pfds[0].revents & (POLLERR | POLLNVAL)) != 0) {
        return K93_RD_ERR_IO;
    }
    if ((pfds[0].revents & POLLIN) == 0 && (pfds[0].revents & POLLHUP) != 0) {
        return K93_RD_ERR_CLOSED;
    }
    if ((pfds[0].revents & POLLIN) == 0) {
        return 0;
    }

    uint8_t *msg = NULL;
    size_t len = 0u;
    int rc = k93_rd_recv_message(client, &msg, &len);
    if (rc != K93_RD_OK) {
        return rc;
    }
    rc = k93_rd_dispatch_message(client, msg, len, NULL);
    return (rc == K93_RD_OK) ? 1 : rc;
}

int k93_rd_request_keyframe(K93RDClient *client) {
    if (!client || !client->stream) {
        return K93_RD_ERR_CLOSED;
    }
    uint8_t msg[32];
    size_t len = 0u;
    int rc = k93_rd_encode_refresh_video(msg, sizeof(msg), &len);
    if (rc != K93_RD_OK) {
        return rc;
    }
    return k93_rd_send_message(client, msg, len);
}

int k93_rd_send_ping(K93RDClient *client) {
    if (!client || !client->connected) {
        return K93_RD_ERR_CLOSED;
    }
    uint8_t msg[48];
    size_t len = 0u;
    int rc = k93_rd_encode_test_delay((int64_t)k93_rd_now_us(), true, msg, sizeof(msg), &len);
    if (rc != K93_RD_OK) {
        return rc;
    }
    return k93_rd_send_message(client, msg, len);
}

int k93_rd_send_clipboard(K93RDClient *client, const char *utf8_text, size_t len) {
    if (!client || !client->connected) {
        return K93_RD_ERR_CLOSED;
    }
    if (len > K93_RD_MAX_CLIPBOARD_BYTES) {
        len = K93_RD_MAX_CLIPBOARD_BYTES;
    }
    size_t cap = len + 32u;
    uint8_t *buf = (uint8_t *)malloc(cap);
    if (!buf) {
        return K93_RD_ERR_OOM;
    }
    size_t out_len = 0u;
    int rc = k93_rd_encode_clipboard(utf8_text, len, buf, cap, &out_len);
    if (rc == K93_RD_OK) {
        rc = k93_rd_send_message(client, buf, out_len);
    }
    free(buf);
    return rc;
}

static int32_t k93_rd_map_mouse_btn(uint8_t btn) {
    if ((btn & K93_DESK_BTN_LEFT) != 0u)   return 1;
    if ((btn & K93_DESK_BTN_RIGHT) != 0u)  return 2;
    if ((btn & K93_DESK_BTN_MIDDLE) != 0u) return 4;
    if ((btn & K93_DESK_BTN_BACK) != 0u)   return 8;
    if ((btn & K93_DESK_BTN_FWD) != 0u)    return 16;
    return 0;
}

static int32_t k93_rd_keysym_to_control_key(uint32_t keysym) {
    switch (keysym) {
        case 0xFF08u: return 2;  /* Backspace */
        case 0xFF09u: return 48; /* Tab */
        case 0xFF0Du: return 43; /* Return */
        case 0xFF1Bu: return 15; /* Escape */
        case 0xFFFFu: return 12; /* Delete */
        case 0xFF51u: return 28; /* LeftArrow */
        case 0xFF52u: return 50; /* UpArrow */
        case 0xFF53u: return 44; /* RightArrow */
        case 0xFF54u: return 13; /* DownArrow */
        case 0xFF50u: return 27; /* Home */
        case 0xFF57u: return 14; /* End */
        case 0xFF55u: return 42; /* PageUp */
        case 0xFF56u: return 41; /* PageDown */
        case 0xFFE3u: return 11; /* Control */
        case 0xFFE9u: return 1;  /* Alt */
        case 0xFFE1u: return 45; /* Shift */
        case 0xFFEBu: return 29; /* Meta / Super */
        case 0xFF61u: return 67; /* Snapshot / PrintScreen */
        default:
            if (keysym >= 0xFFBEu && keysym <= 0xFFC9u) {
                return (int32_t)(16u + (keysym - 0xFFBEu)); /* F1..F12 */
            }
            return 0;
    }
}

int k93_rd_send_input_event(K93RDClient *client, const K93DeskInputEvent *ev) {
    if (!client || !ev) {
        return K93_RD_ERR_INVALID;
    }
    if (!client->connected) {
        return K93_RD_ERR_CLOSED;
    }

    uint8_t msg[128];
    size_t len = 0u;

    switch (ev->kind) {
        case K93_DESK_INPUT_POINTER_ABS: {
            int rc = k93_rd_encode_mouse_event(0, ev->x, ev->y, msg, sizeof(msg), &len);
            return (rc == K93_RD_OK) ? k93_rd_send_message(client, msg, len) : rc;
        }
        case K93_DESK_INPUT_POINTER_REL: {
            int32_t mask = 5; /* MoveRelative */
            int rc = k93_rd_encode_mouse_event(mask, ev->dx, ev->dy, msg, sizeof(msg), &len);
            return (rc == K93_RD_OK) ? k93_rd_send_message(client, msg, len) : rc;
        }
        case K93_DESK_INPUT_POINTER_BUTTON: {
            int32_t b = k93_rd_map_mouse_btn(ev->button_changed ? ev->button_changed : ev->button_mask);
            int32_t mask = (b << 3) | (ev->pressed ? 1 : 2); /* 1=Down, 2=Up */
            int rc = k93_rd_encode_mouse_event(mask, ev->x, ev->y, msg, sizeof(msg), &len);
            return (rc == K93_RD_OK) ? k93_rd_send_message(client, msg, len) : rc;
        }
        case K93_DESK_INPUT_POINTER_WHEEL: {
            int32_t mask = 3; /* Wheel */
            int rc = k93_rd_encode_mouse_event(mask, (int32_t)ev->wheel_x, (int32_t)ev->wheel_y,
                                               msg, sizeof(msg), &len);
            return (rc == K93_RD_OK) ? k93_rd_send_message(client, msg, len) : rc;
        }
        case K93_DESK_INPUT_KEY: {
            int32_t ck = k93_rd_keysym_to_control_key(ev->keysym);
            uint32_t ch = (ck == 0) ? (ev->keysym ? ev->keysym : (uint32_t)ev->vk_code) : 0u;
            int rc = k93_rd_encode_key_event(ev->pressed, false, ch, ck, ev->modifiers,
                                             msg, sizeof(msg), &len);
            return (rc == K93_RD_OK) ? k93_rd_send_message(client, msg, len) : rc;
        }
        case K93_DESK_INPUT_TEXT_UTF8: {
            size_t n = ev->utf8_len;
            if (n > K93_DESK_MAX_UTF8_TEXT) n = K93_DESK_MAX_UTF8_TEXT;
            const uint8_t *s = (const uint8_t *)ev->utf8_text;
            size_t i = 0u;
            while (i < n) {
                uint32_t cp = 0xFFFDu;
                uint8_t c0 = s[i];
                if (c0 < 0x80u) {
                    cp = c0;
                    i += 1u;
                } else if ((c0 & 0xE0u) == 0xC0u && i + 1u < n &&
                           (s[i + 1u] & 0xC0u) == 0x80u) {
                    cp = ((uint32_t)(c0 & 0x1Fu) << 6) | (uint32_t)(s[i + 1u] & 0x3Fu);
                    if (cp < 0x80u) cp = 0xFFFDu;
                    i += 2u;
                } else if ((c0 & 0xF0u) == 0xE0u && i + 2u < n &&
                           (s[i + 1u] & 0xC0u) == 0x80u && (s[i + 2u] & 0xC0u) == 0x80u) {
                    cp = ((uint32_t)(c0 & 0x0Fu) << 12) |
                         ((uint32_t)(s[i + 1u] & 0x3Fu) << 6) |
                         (uint32_t)(s[i + 2u] & 0x3Fu);
                    if (cp < 0x800u || (cp >= 0xD800u && cp <= 0xDFFFu)) cp = 0xFFFDu;
                    i += 3u;
                } else if ((c0 & 0xF8u) == 0xF0u && i + 3u < n &&
                           (s[i + 1u] & 0xC0u) == 0x80u && (s[i + 2u] & 0xC0u) == 0x80u &&
                           (s[i + 3u] & 0xC0u) == 0x80u) {
                    cp = ((uint32_t)(c0 & 0x07u) << 18) |
                         ((uint32_t)(s[i + 1u] & 0x3Fu) << 12) |
                         ((uint32_t)(s[i + 2u] & 0x3Fu) << 6) |
                         (uint32_t)(s[i + 3u] & 0x3Fu);
                    if (cp < 0x10000u || cp > 0x10FFFFu) cp = 0xFFFDu;
                    i += 4u;
                } else {
                    i += 1u;
                }
                int rc = k93_rd_encode_key_event(false, true, cp, 0, 0u, msg, sizeof(msg), &len);
                if (rc != K93_RD_OK) return rc;
                rc = k93_rd_send_message(client, msg, len);
                if (rc != K93_RD_OK) return rc;
            }
            return K93_RD_OK;
        }
        case K93_DESK_INPUT_SPECIAL_COMBO: {
            int32_t ck = 0;
            uint32_t ch = 0u;
            uint8_t mods = 0u;
            switch (ev->combo) {
                case K93_DESK_COMBO_CTRL_ALT_DEL:
                    ck = 12; mods = K93_DESK_MOD_CTRL | K93_DESK_MOD_ALT; break;
                case K93_DESK_COMBO_ALT_TAB:
                    ck = 48; mods = K93_DESK_MOD_ALT; break;
                case K93_DESK_COMBO_WIN_KEY:
                    ck = 29; break;
                case K93_DESK_COMBO_ESC:
                    ck = 15; break;
                case K93_DESK_COMBO_PRINT_SCREEN:
                    ck = 67; break;
                case K93_DESK_COMBO_CTRL_C:
                    ch = 'c'; mods = K93_DESK_MOD_CTRL; break;
                case K93_DESK_COMBO_CTRL_V:
                    ch = 'v'; mods = K93_DESK_MOD_CTRL; break;
                default:
                    return K93_RD_OK;
            }
            int rc = k93_rd_encode_key_event(false, true, ch, ck, mods, msg, sizeof(msg), &len);
            return (rc == K93_RD_OK) ? k93_rd_send_message(client, msg, len) : rc;
        }
        case K93_DESK_INPUT_CLIPBOARD: {
            size_t clen = ev->utf8_len;
            if (clen > K93_DESK_MAX_UTF8_TEXT) clen = K93_DESK_MAX_UTF8_TEXT;
            return k93_rd_send_clipboard(client, ev->utf8_text, clen);
        }
        default:
            return K93_RD_ERR_INVALID;
    }
}

/* =========================================================================
 * Telemetry & Inspection
 * ========================================================================= */

bool k93_rd_is_connected(const K93RDClient *client) {
    return client ? client->connected : false;
}

bool k93_rd_is_encrypted(const K93RDClient *client) {
    return client ? client->cipher_active : false;
}

bool k93_rd_is_relayed(const K93RDClient *client) {
    return client ? client->relayed : false;
}

uint64_t k93_rd_rejected_non_h264_count(const K93RDClient *client) {
    return client ? client->rejected_non_h264 : 0u;
}

const char *k93_rd_last_error(const K93RDClient *client) {
    return client ? client->last_error : "";
}

void k93_rd_get_peer_info(const K93RDClient *client, K93RDPeerInfo *out_info) {
    if (!out_info) {
        return;
    }
    memset(out_info, 0, sizeof(*out_info));
    if (client) {
        *out_info = client->peer_info;
    }
}

void k93_rd_get_stats(const K93RDClient *client, K93DeskSessionStats *out_stats) {
    if (!out_stats) {
        return;
    }
    memset(out_stats, 0, sizeof(*out_stats));
    out_stats->protocol = K93_DESK_PROTO_RUSTDESK;
    if (!client) {
        out_stats->state = K93_DESK_STATE_DISCONNECTED;
        return;
    }
    out_stats->state = client->connected ? K93_DESK_STATE_STREAMING : K93_DESK_STATE_DISCONNECTED;
    out_stats->fps = client->current_fps;
    out_stats->rtt_ms = client->rtt_ms;
    out_stats->frames_received = client->frames_received;
    out_stats->frames_decoded = client->frames_received;
    out_stats->dropped_frames = client->rejected_non_h264;
    out_stats->bytes_received = client->bytes_received;
    out_stats->bytes_sent = client->bytes_sent;
    out_stats->video_width = (client->peer_info.width > 0u)
                                 ? client->peer_info.width
                                 : K93_DESK_DEFAULT_WIDTH;
    out_stats->video_height = (client->peer_info.height > 0u)
                                  ? client->peer_info.height
                                  : K93_DESK_DEFAULT_HEIGHT;
    out_stats->is_still_444 = false;
    out_stats->using_h264 = true;
    out_stats->is_tls_encrypted = client->cipher_active;

    uint64_t now = k93_rd_now_us();
    if (client->connect_start_us > 0u && now > client->connect_start_us) {
        double secs = (double)(now - client->connect_start_us) / 1000000.0;
        if (secs >= 0.25) {
            out_stats->bitrate_kbps = (uint32_t)(((double)client->bytes_received * 8.0 / 1000.0) / secs);
        }
    }

    snprintf(out_stats->mode_name, sizeof(out_stats->mode_name), "%s",
             client->relayed ? "RustDesk H.264 (Relay)" : "RustDesk H.264 (Direct)");
    snprintf(out_stats->status_message, sizeof(out_stats->status_message), "%s",
             client->connected
                 ? (client->peer_info.hostname[0] ? client->peer_info.hostname : "RustDesk H.264 Streaming")
                 : (client->last_error[0] ? client->last_error : "Disconnected"));
}
