#ifndef __APPLE__
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif

#include "backends/rdp/K93RDPCore.h"
#include "core/K93Crypto.h"
#include "net/K93CABundle.h"
#include "video/K93H264Parser.h"

#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#if defined(HAVE_MBEDTLS) && HAVE_MBEDTLS
#include <pthread.h>
#include <psa/crypto.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/entropy.h>
#include <mbedtls/error.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>
#endif

/* =========================================================================
 * Internal Constants & Limits
 * ========================================================================= */

#define K93_RDP_TPKT_VERSION       0x03u
#define K93_RDP_X224_CR            0xE0u
#define K93_RDP_X224_CC            0xD0u
#define K93_RDP_X224_DT            0xF0u

#define K93_RDP_NEG_TYPE_REQ       0x01u
#define K93_RDP_NEG_TYPE_RSP       0x02u
#define K93_RDP_NEG_TYPE_FAILURE   0x03u

#define K93_RDP_CS_CORE            0xC001u
#define K93_RDP_CS_SECURITY        0xC002u
#define K93_RDP_CS_NET             0xC003u
#define K93_RDP_SC_CORE            0x0C01u
#define K93_RDP_SC_SECURITY        0x0C02u
#define K93_RDP_SC_NET             0x0C03u

#define K93_RDP_MCS_ERECT_DOMAIN   0x04u
#define K93_RDP_MCS_ATTACH_REQ     0x28u
#define K93_RDP_MCS_ATTACH_CONF    0x2Eu
#define K93_RDP_MCS_JOIN_REQ       0x38u
#define K93_RDP_MCS_JOIN_CONF_BASE 0x3Cu
#define K93_RDP_MCS_SEND_DATA_REQ  0x64u
#define K93_RDP_MCS_SEND_DATA_IND  0x68u
#define K93_RDP_MCS_DISCONNECT     0x20u

#define K93_RDP_SEC_INFO_PKT       0x0040u
#define K93_RDP_SEC_LICENSE_PKT    0x0080u

#define K93_RDP_PDUTYPE_DEMANDACTIVE  0x0011u
#define K93_RDP_PDUTYPE_CONFIRMACTIVE 0x0013u
#define K93_RDP_PDUTYPE_DEACTIVATEALL 0x0016u
#define K93_RDP_PDUTYPE_DATAPDU       0x0017u

#define K93_RDP_PDUTYPE2_UPDATE       0x02u
#define K93_RDP_PDUTYPE2_CONTROL      0x14u
#define K93_RDP_PDUTYPE2_SYNCHRONIZE  0x1Fu
#define K93_RDP_PDUTYPE2_REFRESH_RECT 0x21u
#define K93_RDP_PDUTYPE2_FONTLIST     0x27u
#define K93_RDP_PDUTYPE2_FONTMAP      0x28u

#define K93_RDP_CHAN_FLAG_FIRST         0x00000001u
#define K93_RDP_CHAN_FLAG_LAST          0x00000002u
#define K93_RDP_CHAN_FLAG_SHOW_PROTOCOL 0x00000010u
#define K93_RDP_CHAN_FLAG_COMPRESSED    0x00200000u

#define K93_RDP_CLIPRDR_CB_MONITOR_READY  0x0001u
#define K93_RDP_CLIPRDR_CB_FORMAT_LIST    0x0002u
#define K93_RDP_CLIPRDR_CB_FORMAT_LIST_RSP 0x0003u
#define K93_RDP_CLIPRDR_CB_FORMAT_DATA_REQ 0x0004u
#define K93_RDP_CLIPRDR_CB_FORMAT_DATA_RSP 0x0005u
#define K93_RDP_CLIPRDR_CF_UNICODETEXT    13u

#define K93_RDP_ZGFX_HIST_SIZE     65536u
#define K93_RDP_DEFAULT_TIMEOUT_MS 15000u

/* =========================================================================
 * Overflow-Safe & Secret-Zeroing Primitives
 * ========================================================================= */

void k93_rdp_secure_zero(void *ptr, size_t len) {
    if (!ptr || len == 0u) {
        return;
    }
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len-- > 0u) {
        *p++ = 0u;
    }
}

bool k93_rdp_mul_size(size_t a, size_t b, size_t *out) {
    if (!out) {
        return false;
    }
    if (a != 0u && b > SIZE_MAX / a) {
        *out = 0u;
        return false;
    }
    *out = a * b;
    return true;
}

bool k93_rdp_add_size(size_t a, size_t b, size_t *out) {
    if (!out) {
        return false;
    }
    if (b > SIZE_MAX - a) {
        *out = 0u;
        return false;
    }
    *out = a + b;
    return true;
}

static uint64_t rdp_now_us(void) {
    struct timeval tv;
    if (gettimeofday(&tv, NULL) != 0) {
        return 0u;
    }
    return (uint64_t)tv.tv_sec * 1000000u + (uint64_t)tv.tv_usec;
}

static uint64_t rdp_now_filetime(void) {
    struct timeval tv;
    if (gettimeofday(&tv, NULL) != 0) {
        return 116444736000000000ULL;
    }
    uint64_t secs = (uint64_t)tv.tv_sec + 11644473600ULL;
    return secs * 10000000ULL + (uint64_t)tv.tv_usec * 10ULL;
}

static uint16_t rdp_clamp_dim(uint16_t v, uint16_t def_val) {
    if (v == 0u) {
        return def_val;
    }
    if (v < K93_DESK_MIN_FRAME_WIDTH && def_val == K93_DESK_DEFAULT_WIDTH) {
        return K93_DESK_MIN_FRAME_WIDTH;
    }
    if (v < K93_DESK_MIN_FRAME_HEIGHT && def_val == K93_DESK_DEFAULT_HEIGHT) {
        return K93_DESK_MIN_FRAME_HEIGHT;
    }
    if (v > K93_RDP_MAX_FRAME_W) {
        return K93_RDP_MAX_FRAME_W;
    }
    return v;
}

/* =========================================================================
 * Strict Bounds-Checked Reader / Writer Helpers
 * ========================================================================= */

typedef struct RDPReader {
    const uint8_t *buf;
    size_t         len;
    size_t         pos;
} RDPReader;

typedef struct RDPWriter {
    uint8_t *buf;
    size_t   cap;
    size_t   pos;
    bool     overflow;
} RDPWriter;

static void r_init(RDPReader *r, const uint8_t *buf, size_t len) {
    r->buf = buf;
    r->len = buf ? len : 0u;
    r->pos = 0u;
}

static size_t r_rem(const RDPReader *r) {
    return (r->pos <= r->len) ? (r->len - r->pos) : 0u;
}

static bool r_u8(RDPReader *r, uint8_t *out) {
    if (r_rem(r) < 1u) {
        return false;
    }
    *out = r->buf[r->pos++];
    return true;
}

static bool r_u16_le(RDPReader *r, uint16_t *out) {
    if (r_rem(r) < 2u) {
        return false;
    }
    *out = (uint16_t)((uint16_t)r->buf[r->pos] | ((uint16_t)r->buf[r->pos + 1u] << 8));
    r->pos += 2u;
    return true;
}

static bool r_u16_be(RDPReader *r, uint16_t *out) {
    if (r_rem(r) < 2u) {
        return false;
    }
    *out = (uint16_t)(((uint16_t)r->buf[r->pos] << 8) | (uint16_t)r->buf[r->pos + 1u]);
    r->pos += 2u;
    return true;
}

static bool r_u32_le(RDPReader *r, uint32_t *out) {
    if (r_rem(r) < 4u) {
        return false;
    }
    const uint8_t *p = r->buf + r->pos;
    *out = (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
    r->pos += 4u;
    return true;
}

static bool r_skip(RDPReader *r, size_t n) {
    if (r_rem(r) < n) {
        return false;
    }
    r->pos += n;
    return true;
}

static bool r_bytes(RDPReader *r, uint8_t *dst, size_t n) {
    if (r_rem(r) < n) {
        return false;
    }
    if (n > 0u) {
        memcpy(dst, r->buf + r->pos, n);
        r->pos += n;
    }
    return true;
}

static bool r_slice(RDPReader *r, size_t n, const uint8_t **out_ptr) {
    if (r_rem(r) < n) {
        return false;
    }
    *out_ptr = r->buf + r->pos;
    r->pos += n;
    return true;
}

static void w_init(RDPWriter *w, uint8_t *buf, size_t cap) {
    w->buf = buf;
    w->cap = buf ? cap : 0u;
    w->pos = 0u;
    w->overflow = false;
}

static void w_u8(RDPWriter *w, uint8_t v) {
    if (w->overflow || w->pos >= w->cap) {
        w->overflow = true;
        return;
    }
    w->buf[w->pos++] = v;
}

static void w_u16_le(RDPWriter *w, uint16_t v) {
    w_u8(w, (uint8_t)(v & 0xFFu));
    w_u8(w, (uint8_t)((v >> 8) & 0xFFu));
}

static void w_u16_be(RDPWriter *w, uint16_t v) {
    w_u8(w, (uint8_t)((v >> 8) & 0xFFu));
    w_u8(w, (uint8_t)(v & 0xFFu));
}

static void w_u32_le(RDPWriter *w, uint32_t v) {
    w_u8(w, (uint8_t)(v & 0xFFu));
    w_u8(w, (uint8_t)((v >> 8) & 0xFFu));
    w_u8(w, (uint8_t)((v >> 16) & 0xFFu));
    w_u8(w, (uint8_t)((v >> 24) & 0xFFu));
}

static void w_u64_le(RDPWriter *w, uint64_t v) {
    w_u32_le(w, (uint32_t)(v & 0xFFFFFFFFu));
    w_u32_le(w, (uint32_t)(v >> 32));
}

static void w_bytes(RDPWriter *w, const void *src, size_t n) {
    if (n == 0u) {
        return;
    }
    if (w->overflow || !src || n > w->cap - w->pos) {
        w->overflow = true;
        return;
    }
    memcpy(w->buf + w->pos, src, n);
    w->pos += n;
}

static void w_zeros(RDPWriter *w, size_t n) {
    if (n == 0u) {
        return;
    }
    if (w->overflow || n > w->cap - w->pos) {
        w->overflow = true;
        return;
    }
    memset(w->buf + w->pos, 0, n);
    w->pos += n;
}

static void w_per_len(RDPWriter *w, size_t len) {
    if (len < 0x80u) {
        w_u8(w, (uint8_t)len);
    } else if (len < 0x4000u) {
        w_u8(w, (uint8_t)(0x80u | ((len >> 8) & 0x3Fu)));
        w_u8(w, (uint8_t)(len & 0xFFu));
    } else {
        w->overflow = true;
    }
}

static bool r_per_len(RDPReader *r, size_t *out_len) {
    uint8_t b0 = 0u;
    if (!r_u8(r, &b0)) {
        return false;
    }
    if ((b0 & 0x80u) == 0u) {
        *out_len = (size_t)b0;
        return true;
    }
    if ((b0 & 0x40u) != 0u) {
        return false;
    }
    uint8_t b1 = 0u;
    if (!r_u8(r, &b1)) {
        return false;
    }
    *out_len = (((size_t)(b0 & 0x3Fu)) << 8) | (size_t)b1;
    return true;
}

/* =========================================================================
 * Pure-C99 MD4 (RFC 1320), HMAC-MD5 (RFC 2104), RC4 & UTF-16LE
 * ========================================================================= */

static uint32_t rdp_rotl32(uint32_t x, unsigned n) {
    return (x << n) | (x >> (32u - n));
}

static uint32_t rdp_load_le32(const uint8_t p[4]) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static void rdp_store_le32(uint8_t p[4], uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void rdp_md4_transform(uint32_t state[4], const uint8_t block[64]) {
    uint32_t x[16];
    for (int i = 0; i < 16; i++) {
        x[i] = rdp_load_le32(block + (size_t)i * 4u);
    }

    uint32_t a = state[0];
    uint32_t b = state[1];
    uint32_t c = state[2];
    uint32_t d = state[3];

    static const uint8_t r1_s[4] = { 3, 7, 11, 19 };
    for (int i = 0; i < 16; i++) {
        uint32_t f = (b & c) | ((~b) & d);
        uint32_t t = rdp_rotl32(a + f + x[i], r1_s[i & 3]);
        a = d; d = c; c = b; b = t;
    }

    static const uint8_t r2_idx[16] = {
        0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15
    };
    static const uint8_t r2_s[4] = { 3, 5, 9, 13 };
    for (int i = 0; i < 16; i++) {
        uint32_t g = (b & c) | (b & d) | (c & d);
        uint32_t t = rdp_rotl32(a + g + x[r2_idx[i]] + 0x5A827999u, r2_s[i & 3]);
        a = d; d = c; c = b; b = t;
    }

    static const uint8_t r3_idx[16] = {
        0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15
    };
    static const uint8_t r3_s[4] = { 3, 9, 11, 15 };
    for (int i = 0; i < 16; i++) {
        uint32_t h = b ^ c ^ d;
        uint32_t t = rdp_rotl32(a + h + x[r3_idx[i]] + 0x6ED9EBA1u, r3_s[i & 3]);
        a = d; d = c; c = b; b = t;
    }

    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    k93_rdp_secure_zero(x, sizeof(x));
}

void k93_rdp_md4(const void *data, size_t len, uint8_t out[16]) {
    if (!out) {
        return;
    }
    const uint8_t *in = (const uint8_t *)(data ? data : "");
    if (!data) {
        len = 0u;
    }

    uint32_t state[4] = {
        0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u
    };
    uint64_t bit_len = (uint64_t)len * 8u;

    size_t pos = 0u;
    while (len - pos >= 64u) {
        rdp_md4_transform(state, in + pos);
        pos += 64u;
    }

    uint8_t tail[64];
    memset(tail, 0, sizeof(tail));
    size_t rem = len - pos;
    if (rem > 0u) {
        memcpy(tail, in + pos, rem);
    }
    tail[rem] = 0x80u;
    if (rem >= 56u) {
        rdp_md4_transform(state, tail);
        memset(tail, 0, sizeof(tail));
    }
    rdp_store_le32(tail + 56u, (uint32_t)(bit_len & 0xFFFFFFFFu));
    rdp_store_le32(tail + 60u, (uint32_t)(bit_len >> 32));
    rdp_md4_transform(state, tail);

    for (int i = 0; i < 4; i++) {
        rdp_store_le32(out + (size_t)i * 4u, state[i]);
    }

    k93_rdp_secure_zero(state, sizeof(state));
    k93_rdp_secure_zero(tail, sizeof(tail));
}

void k93_rdp_hmac_md5(const void *key,
                      size_t key_len,
                      const void *data,
                      size_t data_len,
                      uint8_t out[16]) {
    if (!out) {
        return;
    }
    const uint8_t *k = (const uint8_t *)(key ? key : "");
    const uint8_t *d = (const uint8_t *)(data ? data : "");
    if (!key) {
        key_len = 0u;
    }
    if (!data) {
        data_len = 0u;
    }

    uint8_t k_block[64];
    memset(k_block, 0, sizeof(k_block));
    if (key_len > 64u) {
        k93_md5(k, key_len, k_block);
    } else if (key_len > 0u) {
        memcpy(k_block, k, key_len);
    }

    uint8_t ipad[64];
    uint8_t opad[64];
    for (size_t i = 0u; i < 64u; i++) {
        ipad[i] = (uint8_t)(k_block[i] ^ 0x36u);
        opad[i] = (uint8_t)(k_block[i] ^ 0x5Cu);
    }

    uint8_t inner_hash[16];
    memset(inner_hash, 0, sizeof(inner_hash));

    size_t inner_len = 0u;
    if (k93_rdp_add_size(64u, data_len, &inner_len) && inner_len <= K93_RDP_MAX_DYNVC_PDU) {
        uint8_t stack_buf[512];
        uint8_t *buf = (inner_len <= sizeof(stack_buf))
                           ? stack_buf
                           : (uint8_t *)malloc(inner_len);
        if (buf) {
            memcpy(buf, ipad, 64u);
            if (data_len > 0u) {
                memcpy(buf + 64u, d, data_len);
            }
            k93_md5(buf, inner_len, inner_hash);
            k93_rdp_secure_zero(buf, inner_len);
            if (buf != stack_buf) {
                free(buf);
            }
        } else {
            memset(out, 0, 16u);
            k93_rdp_secure_zero(k_block, sizeof(k_block));
            k93_rdp_secure_zero(ipad, sizeof(ipad));
            k93_rdp_secure_zero(opad, sizeof(opad));
            return;
        }
    } else {
        memset(out, 0, 16u);
        k93_rdp_secure_zero(k_block, sizeof(k_block));
        k93_rdp_secure_zero(ipad, sizeof(ipad));
        k93_rdp_secure_zero(opad, sizeof(opad));
        return;
    }

    uint8_t outer_buf[64u + 16u];
    memcpy(outer_buf, opad, 64u);
    memcpy(outer_buf + 64u, inner_hash, 16u);
    k93_md5(outer_buf, sizeof(outer_buf), out);

    k93_rdp_secure_zero(k_block, sizeof(k_block));
    k93_rdp_secure_zero(ipad, sizeof(ipad));
    k93_rdp_secure_zero(opad, sizeof(opad));
    k93_rdp_secure_zero(inner_hash, sizeof(inner_hash));
    k93_rdp_secure_zero(outer_buf, sizeof(outer_buf));
}

void k93_rdp_rc4_init(K93RDPRC4State *rc4, const uint8_t *key, size_t key_len) {
    if (!rc4 || !key || key_len == 0u) {
        return;
    }
    for (unsigned i = 0u; i < 256u; i++) {
        rc4->s[i] = (uint8_t)i;
    }
    uint8_t j = 0u;
    for (unsigned i = 0u; i < 256u; i++) {
        j = (uint8_t)(j + rc4->s[i] + key[i % key_len]);
        uint8_t tmp = rc4->s[i];
        rc4->s[i] = rc4->s[j];
        rc4->s[j] = tmp;
    }
    rc4->i = 0u;
    rc4->j = 0u;
}

void k93_rdp_rc4_crypt(K93RDPRC4State *rc4,
                       const uint8_t *in,
                       uint8_t *out,
                       size_t len) {
    if (!rc4 || (!in && len > 0u) || (!out && len > 0u)) {
        return;
    }
    uint8_t i = rc4->i;
    uint8_t j = rc4->j;
    for (size_t k = 0u; k < len; k++) {
        i = (uint8_t)(i + 1u);
        j = (uint8_t)(j + rc4->s[i]);
        uint8_t tmp = rc4->s[i];
        rc4->s[i] = rc4->s[j];
        rc4->s[j] = tmp;
        uint8_t ks = rc4->s[(uint8_t)(rc4->s[i] + rc4->s[j])];
        out[k] = (uint8_t)(in[k] ^ ks);
    }
    rc4->i = i;
    rc4->j = j;
}

int k93_rdp_utf8_to_utf16le(const char *utf8,
                            size_t utf8_len,
                            bool uppercase_ascii,
                            uint8_t *out,
                            size_t out_cap,
                            size_t *out_bytes) {
    if (!out_bytes) {
        return K93_RDP_ERR_INVALID_ARG;
    }
    *out_bytes = 0u;
    if (!utf8 && utf8_len > 0u) {
        return K93_RDP_ERR_INVALID_ARG;
    }

    size_t pos = 0u;
    size_t written = 0u;
    while (pos < utf8_len) {
        uint8_t c0 = (uint8_t)utf8[pos];
        uint32_t cp = 0u;
        size_t adv = 1u;

        if (c0 < 0x80u) {
            cp = c0;
            if (uppercase_ascii && cp >= 'a' && cp <= 'z') {
                cp -= 32u;
            }
        } else if ((c0 & 0xE0u) == 0xC0u && pos + 1u < utf8_len) {
            uint8_t c1 = (uint8_t)utf8[pos + 1u];
            if ((c1 & 0xC0u) == 0x80u) {
                cp = ((uint32_t)(c0 & 0x1Fu) << 6) | (uint32_t)(c1 & 0x3Fu);
                adv = 2u;
            } else {
                cp = 0xFFFDu;
            }
        } else if ((c0 & 0xF0u) == 0xE0u && pos + 2u < utf8_len) {
            uint8_t c1 = (uint8_t)utf8[pos + 1u];
            uint8_t c2 = (uint8_t)utf8[pos + 2u];
            if ((c1 & 0xC0u) == 0x80u && (c2 & 0xC0u) == 0x80u) {
                cp = ((uint32_t)(c0 & 0x0Fu) << 12) |
                     ((uint32_t)(c1 & 0x3Fu) << 6) |
                     (uint32_t)(c2 & 0x3Fu);
                adv = 3u;
            } else {
                cp = 0xFFFDu;
            }
        } else if ((c0 & 0xF8u) == 0xF0u && pos + 3u < utf8_len) {
            uint8_t c1 = (uint8_t)utf8[pos + 1u];
            uint8_t c2 = (uint8_t)utf8[pos + 2u];
            uint8_t c3 = (uint8_t)utf8[pos + 3u];
            if ((c1 & 0xC0u) == 0x80u && (c2 & 0xC0u) == 0x80u && (c3 & 0xC0u) == 0x80u) {
                cp = ((uint32_t)(c0 & 0x07u) << 18) |
                     ((uint32_t)(c1 & 0x3Fu) << 12) |
                     ((uint32_t)(c2 & 0x3Fu) << 6) |
                     (uint32_t)(c3 & 0x3Fu);
                adv = 4u;
            } else {
                cp = 0xFFFDu;
            }
        } else {
            cp = 0xFFFDu;
        }
        pos += adv;

        if (cp <= 0xFFFFu) {
            if (out) {
                if (written + 2u > out_cap) {
                    return K93_RDP_ERR_BUFFER_TOO_SMALL;
                }
                out[written] = (uint8_t)(cp & 0xFFu);
                out[written + 1u] = (uint8_t)((cp >> 8) & 0xFFu);
            }
            written += 2u;
        } else if (cp <= 0x10FFFFu) {
            uint32_t v = cp - 0x10000u;
            uint16_t hi = (uint16_t)(0xD800u + (v >> 10));
            uint16_t lo = (uint16_t)(0xDC00u + (v & 0x3FFu));
            if (out) {
                if (written + 4u > out_cap) {
                    return K93_RDP_ERR_BUFFER_TOO_SMALL;
                }
                out[written] = (uint8_t)(hi & 0xFFu);
                out[written + 1u] = (uint8_t)((hi >> 8) & 0xFFu);
                out[written + 2u] = (uint8_t)(lo & 0xFFu);
                out[written + 3u] = (uint8_t)((lo >> 8) & 0xFFu);
            }
            written += 4u;
        }
    }

    *out_bytes = written;
    return K93_RDP_OK;
}

/* =========================================================================
 * NTLMv2 (MS-NLMP) Implementation
 * ========================================================================= */

#define NTLM_FLAG_UNICODE            0x00000001u
#define NTLM_FLAG_REQUEST_TARGET     0x00000004u
#define NTLM_FLAG_SIGN               0x00000010u
#define NTLM_FLAG_SEAL               0x00000020u
#define NTLM_FLAG_NTLM               0x00000200u
#define NTLM_FLAG_ALWAYS_SIGN        0x00008000u
#define NTLM_FLAG_EXT_SESSIONSEC     0x00080000u
#define NTLM_FLAG_TARGET_INFO        0x00800000u
#define NTLM_FLAG_VERSION            0x02000000u
#define NTLM_FLAG_128                0x20000000u
#define NTLM_FLAG_KEY_EXCH           0x40000000u
#define NTLM_FLAG_56                 0x80000000u

static const uint8_t k_ntlm_sig[8] = { 'N', 'T', 'L', 'M', 'S', 'S', 'P', 0 };

void k93_rdp_ntlm_ctx_init(K93RDPNTLMContext *ctx) {
    if (!ctx) {
        return;
    }
    memset(ctx, 0, sizeof(*ctx));
}

void k93_rdp_ntlm_ctx_clear(K93RDPNTLMContext *ctx) {
    if (!ctx) {
        return;
    }
    k93_rdp_secure_zero(ctx, sizeof(*ctx));
}

int k93_rdp_ntlm_build_negotiate(K93RDPNTLMContext *ctx,
                                 uint8_t *out,
                                 size_t out_cap,
                                 size_t *out_len) {
    if (!out || !out_len) {
        return K93_RDP_ERR_INVALID_ARG;
    }
    if (out_cap < 40u) {
        return K93_RDP_ERR_BUFFER_TOO_SMALL;
    }

    uint32_t flags = NTLM_FLAG_UNICODE |
                     NTLM_FLAG_REQUEST_TARGET |
                     NTLM_FLAG_SIGN |
                     NTLM_FLAG_SEAL |
                     NTLM_FLAG_NTLM |
                     NTLM_FLAG_ALWAYS_SIGN |
                     NTLM_FLAG_EXT_SESSIONSEC |
                     NTLM_FLAG_TARGET_INFO |
                     NTLM_FLAG_VERSION |
                     NTLM_FLAG_128 |
                     NTLM_FLAG_KEY_EXCH |
                     NTLM_FLAG_56;

    RDPWriter w;
    w_init(&w, out, out_cap);
    w_bytes(&w, k_ntlm_sig, 8u);
    w_u32_le(&w, 1u);       /* NtLmNegotiate */
    w_u32_le(&w, flags);
    w_zeros(&w, 8u);        /* DomainNameFields */
    w_zeros(&w, 8u);        /* WorkstationFields */
    /* VERSION: Windows 6.1 build 7601, NTLMSSP rev 15 */
    w_u8(&w, 6u);
    w_u8(&w, 1u);
    w_u16_le(&w, 7601u);
    w_zeros(&w, 3u);
    w_u8(&w, 15u);

    if (w.overflow) {
        return K93_RDP_ERR_BUFFER_TOO_SMALL;
    }

    if (ctx && w.pos <= sizeof(ctx->negotiate_msg)) {
        memcpy(ctx->negotiate_msg, out, w.pos);
        ctx->negotiate_msg_len = w.pos;
    }
    *out_len = w.pos;
    return K93_RDP_OK;
}

int k93_rdp_ntlm_parse_challenge(K93RDPNTLMContext *ctx,
                                 const uint8_t *msg,
                                 size_t msg_len,
                                 K93RDPNTLMChallenge *out_chal) {
    if (!msg || !out_chal) {
        return K93_RDP_ERR_INVALID_ARG;
    }
    if (msg_len < 32u) {
        return K93_RDP_ERR_TRUNCATED;
    }
    if (memcmp(msg, k_ntlm_sig, 8u) != 0) {
        return K93_RDP_ERR_PROTOCOL;
    }

    memset(out_chal, 0, sizeof(*out_chal));
    RDPReader r;
    r_init(&r, msg, msg_len);
    (void)r_skip(&r, 8u);

    uint32_t msg_type = 0u;
    uint16_t tn_len = 0u, tn_max = 0u;
    uint32_t tn_off = 0u;
    uint32_t flags = 0u;
    if (!r_u32_le(&r, &msg_type) || msg_type != 2u ||
        !r_u16_le(&r, &tn_len) || !r_u16_le(&r, &tn_max) || !r_u32_le(&r, &tn_off) ||
        !r_u32_le(&r, &flags) ||
        !r_bytes(&r, out_chal->server_challenge, 8u)) {
        return K93_RDP_ERR_TRUNCATED;
    }
    if (tn_len > 0u && ((size_t)tn_off > msg_len || (size_t)tn_len > msg_len - (size_t)tn_off)) {
        return K93_RDP_ERR_BOUNDS;
    }
    out_chal->negotiate_flags = flags;

    /* Reserved (8) + TargetInfoFields (8) if present */
    if (r_rem(&r) >= 16u) {
        (void)r_skip(&r, 8u);
        uint16_t ti_len = 0u, ti_max = 0u;
        uint32_t ti_off = 0u;
        if (r_u16_le(&r, &ti_len) && r_u16_le(&r, &ti_max) && r_u32_le(&r, &ti_off)) {
            if (ti_len > 0u) {
                if ((size_t)ti_off > msg_len || (size_t)ti_len > msg_len - (size_t)ti_off) {
                    return K93_RDP_ERR_BOUNDS;
                }
                if (ti_len > K93_RDP_NTLM_MAX_TARGET_INFO) {
                    return K93_RDP_ERR_BOUNDS;
                }
                memcpy(out_chal->target_info, msg + ti_off, ti_len);
                out_chal->target_info_len = ti_len;

                /* Strictly validate AV_PAIRs and extract MsvAvTimestamp (0x0007) */
                RDPReader ar;
                r_init(&ar, out_chal->target_info, out_chal->target_info_len);
                while (r_rem(&ar) >= 4u) {
                    uint16_t av_id = 0u, av_len = 0u;
                    if (!r_u16_le(&ar, &av_id) || !r_u16_le(&ar, &av_len)) {
                        return K93_RDP_ERR_BOUNDS;
                    }
                    if (r_rem(&ar) < av_len) {
                        return K93_RDP_ERR_BOUNDS;
                    }
                    if (av_id == 0u) {
                        break;
                    }
                    if (av_id == 7u && av_len == 8u) {
                        memcpy(out_chal->timestamp, ar.buf + ar.pos, 8u);
                        out_chal->has_timestamp = true;
                    }
                    (void)r_skip(&ar, av_len);
                }
            }
        }
    }

    if (ctx && msg_len <= sizeof(ctx->challenge_msg)) {
        memcpy(ctx->challenge_msg, msg, msg_len);
        ctx->challenge_msg_len = msg_len;
    }
    return K93_RDP_OK;
}

static void rdp_ntlm_derive_subkey(const uint8_t exported_key[16],
                                   const char *magic_cstr,
                                   uint8_t out_key[16]) {
    uint8_t buf[128];
    size_t mlen = strlen(magic_cstr) + 1u; /* include NUL terminator per MS-NLMP 3.4.5.2 */
    if (16u + mlen > sizeof(buf)) {
        memset(out_key, 0, 16u);
        return;
    }
    memcpy(buf, exported_key, 16u);
    memcpy(buf + 16u, magic_cstr, mlen);
    k93_md5(buf, 16u + mlen, out_key);
    k93_rdp_secure_zero(buf, sizeof(buf));
}

int k93_rdp_ntlm_build_authenticate(K93RDPNTLMContext *ctx,
                                    const K93RDPNTLMChallenge *chal,
                                    const char *domain,
                                    const char *username,
                                    const char *password,
                                    const char *workstation,
                                    const uint8_t client_challenge[8],
                                    const uint8_t exported_key_opt[16],
                                    uint8_t *out,
                                    size_t out_cap,
                                    size_t *out_len) {
    if (!chal || !out || !out_len) {
        return K93_RDP_ERR_INVALID_ARG;
    }
    const char *dom = domain ? domain : "";
    const char *usr = username ? username : "";
    const char *pwd = password ? password : "";
    const char *wks = (workstation && workstation[0] != '\0') ? workstation : "K93DESK";

    uint8_t cchal[8];
    if (client_challenge) {
        memcpy(cchal, client_challenge, 8u);
    } else if (k93_random_bytes(cchal, 8u) != 0) {
        return K93_RDP_ERR_AUTH;
    }

    uint8_t pass_u16[256];
    uint8_t user_dom_u16[512];
    uint8_t dom_u16[128];
    uint8_t user_u16[128];
    uint8_t wks_u16[128];
    size_t pass_u16_len = 0u, user_up_len = 0u, dom_u16_len = 0u;
    size_t user_u16_len = 0u, wks_u16_len = 0u;

    int rc = k93_rdp_utf8_to_utf16le(pwd, strlen(pwd), false,
                                     pass_u16, sizeof(pass_u16), &pass_u16_len);
    if (rc != K93_RDP_OK) {
        k93_rdp_secure_zero(pass_u16, sizeof(pass_u16));
        return rc;
    }

    /* NTOWFv2 = HMAC-MD5(MD4(UTF-16LE(password)), UTF-16LE(UPPER(user) + domain)) */
    uint8_t nt_hash[16];
    k93_rdp_md4(pass_u16, pass_u16_len, nt_hash);
    k93_rdp_secure_zero(pass_u16, sizeof(pass_u16));

    rc = k93_rdp_utf8_to_utf16le(usr, strlen(usr), true,
                                 user_dom_u16, sizeof(user_dom_u16), &user_up_len);
    if (rc == K93_RDP_OK) {
        rc = k93_rdp_utf8_to_utf16le(dom, strlen(dom), false,
                                     dom_u16, sizeof(dom_u16), &dom_u16_len);
    }
    if (rc == K93_RDP_OK) {
        rc = k93_rdp_utf8_to_utf16le(usr, strlen(usr), false,
                                     user_u16, sizeof(user_u16), &user_u16_len);
    }
    if (rc == K93_RDP_OK) {
        rc = k93_rdp_utf8_to_utf16le(wks, strlen(wks), false,
                                     wks_u16, sizeof(wks_u16), &wks_u16_len);
    }
    if (rc != K93_RDP_OK || user_up_len + dom_u16_len > sizeof(user_dom_u16)) {
        k93_rdp_secure_zero(nt_hash, sizeof(nt_hash));
        return K93_RDP_ERR_BUFFER_TOO_SMALL;
    }
    if (dom_u16_len > 0u) {
        memcpy(user_dom_u16 + user_up_len, dom_u16, dom_u16_len);
    }

    uint8_t ntowfv2[16];
    k93_rdp_hmac_md5(nt_hash, 16u, user_dom_u16, user_up_len + dom_u16_len, ntowfv2);
    k93_rdp_secure_zero(nt_hash, sizeof(nt_hash));
    k93_rdp_secure_zero(user_dom_u16, sizeof(user_dom_u16));

    /* Build NTLMv2 client blob: server_challenge(8) || temp */
    uint8_t blob[8u + 28u + K93_RDP_NTLM_MAX_TARGET_INFO + 16u];
    RDPWriter bw;
    w_init(&bw, blob, sizeof(blob));
    w_bytes(&bw, chal->server_challenge, 8u);
    w_u8(&bw, 0x01u); /* RespType */
    w_u8(&bw, 0x01u); /* HiRespType */
    w_u16_le(&bw, 0u);
    w_u32_le(&bw, 0u);
    if (chal->has_timestamp) {
        w_bytes(&bw, chal->timestamp, 8u);
    } else {
        w_u64_le(&bw, rdp_now_filetime());
    }
    w_bytes(&bw, cchal, 8u);
    w_u32_le(&bw, 0u);

    bool compute_mic = (ctx && chal->has_timestamp &&
                        ctx->negotiate_msg_len > 0u && ctx->challenge_msg_len > 0u);

    /* Copy TargetInfo AV_PAIRs, injecting MsvAvFlags(MIC=0x02) before EOL if computing MIC */
    if (chal->target_info_len > 0u) {
        size_t copy_len = chal->target_info_len;
        if (copy_len >= 4u &&
            chal->target_info[copy_len - 4u] == 0u &&
            chal->target_info[copy_len - 3u] == 0u &&
            chal->target_info[copy_len - 2u] == 0u &&
            chal->target_info[copy_len - 1u] == 0u) {
            copy_len -= 4u;
        }
        w_bytes(&bw, chal->target_info, copy_len);
    }
    if (compute_mic) {
        w_u16_le(&bw, 0x0006u); /* MsvAvFlags */
        w_u16_le(&bw, 4u);
        w_u32_le(&bw, 0x00000002u); /* MIC present */
    }
    w_u32_le(&bw, 0u); /* MsvAvEOL */
    w_u32_le(&bw, 0u); /* Trailing reserved */

    if (bw.overflow || bw.pos < 8u) {
        k93_rdp_secure_zero(ntowfv2, sizeof(ntowfv2));
        return K93_RDP_ERR_BUFFER_TOO_SMALL;
    }

    uint8_t nt_proof[16];
    k93_rdp_hmac_md5(ntowfv2, 16u, blob, bw.pos, nt_proof);
    size_t temp_len = bw.pos - 8u;
    size_t nt_resp_len = 16u + temp_len;

    uint8_t lm_resp[24];
    if (chal->has_timestamp) {
        memset(lm_resp, 0, sizeof(lm_resp));
    } else {
        uint8_t chal_pair[16];
        memcpy(chal_pair, chal->server_challenge, 8u);
        memcpy(chal_pair + 8u, cchal, 8u);
        k93_rdp_hmac_md5(ntowfv2, 16u, chal_pair, 16u, lm_resp);
        memcpy(lm_resp + 16u, cchal, 8u);
    }

    uint8_t session_base_key[16];
    k93_rdp_hmac_md5(ntowfv2, 16u, nt_proof, 16u, session_base_key);
    k93_rdp_secure_zero(ntowfv2, sizeof(ntowfv2));

    uint8_t exported_key[16];
    uint8_t enc_session_key[16];
    bool use_key_exch = ((chal->negotiate_flags & NTLM_FLAG_KEY_EXCH) != 0u);
    if (use_key_exch) {
        if (exported_key_opt) {
            memcpy(exported_key, exported_key_opt, 16u);
        } else if (k93_random_bytes(exported_key, 16u) != 0) {
            k93_rdp_secure_zero(session_base_key, sizeof(session_base_key));
            return K93_RDP_ERR_AUTH;
        }
        K93RDPRC4State kx_rc4;
        k93_rdp_rc4_init(&kx_rc4, session_base_key, 16u);
        k93_rdp_rc4_crypt(&kx_rc4, exported_key, enc_session_key, 16u);
        k93_rdp_secure_zero(&kx_rc4, sizeof(kx_rc4));
    } else {
        memcpy(exported_key, session_base_key, 16u);
        memset(enc_session_key, 0, 16u);
    }
    k93_rdp_secure_zero(session_base_key, sizeof(session_base_key));

    size_t enc_key_len = use_key_exch ? 16u : 0u;
    size_t hdr_len = 88u; /* 64 base + 8 Version + 16 MIC */
    size_t off_dom = hdr_len;
    size_t off_usr = off_dom + dom_u16_len;
    size_t off_wks = off_usr + user_u16_len;
    size_t off_lm  = off_wks + wks_u16_len;
    size_t off_nt  = off_lm + 24u;
    size_t off_key = off_nt + nt_resp_len;
    size_t total   = off_key + enc_key_len;

    if (total > out_cap) {
        k93_rdp_secure_zero(exported_key, sizeof(exported_key));
        return K93_RDP_ERR_BUFFER_TOO_SMALL;
    }

    uint32_t auth_flags = NTLM_FLAG_UNICODE |
                          NTLM_FLAG_REQUEST_TARGET |
                          NTLM_FLAG_SIGN |
                          NTLM_FLAG_SEAL |
                          NTLM_FLAG_NTLM |
                          NTLM_FLAG_ALWAYS_SIGN |
                          NTLM_FLAG_EXT_SESSIONSEC |
                          NTLM_FLAG_TARGET_INFO |
                          NTLM_FLAG_VERSION |
                          NTLM_FLAG_128 |
                          NTLM_FLAG_56;
    if (use_key_exch) {
        auth_flags |= NTLM_FLAG_KEY_EXCH;
    }

    RDPWriter w;
    w_init(&w, out, out_cap);
    w_bytes(&w, k_ntlm_sig, 8u);
    w_u32_le(&w, 3u); /* NtLmAuthenticate */
    w_u16_le(&w, 24u); w_u16_le(&w, 24u); w_u32_le(&w, (uint32_t)off_lm);
    w_u16_le(&w, (uint16_t)nt_resp_len); w_u16_le(&w, (uint16_t)nt_resp_len); w_u32_le(&w, (uint32_t)off_nt);
    w_u16_le(&w, (uint16_t)dom_u16_len); w_u16_le(&w, (uint16_t)dom_u16_len); w_u32_le(&w, (uint32_t)off_dom);
    w_u16_le(&w, (uint16_t)user_u16_len); w_u16_le(&w, (uint16_t)user_u16_len); w_u32_le(&w, (uint32_t)off_usr);
    w_u16_le(&w, (uint16_t)wks_u16_len); w_u16_le(&w, (uint16_t)wks_u16_len); w_u32_le(&w, (uint32_t)off_wks);
    w_u16_le(&w, (uint16_t)enc_key_len); w_u16_le(&w, (uint16_t)enc_key_len); w_u32_le(&w, (uint32_t)off_key);
    w_u32_le(&w, auth_flags);
    /* Version (8 bytes) */
    w_u8(&w, 6u); w_u8(&w, 1u); w_u16_le(&w, 7601u); w_zeros(&w, 3u); w_u8(&w, 15u);
    /* MIC placeholder (16 zero bytes at offset 72) */
    w_zeros(&w, 16u);

    w_bytes(&w, dom_u16, dom_u16_len);
    w_bytes(&w, user_u16, user_u16_len);
    w_bytes(&w, wks_u16, wks_u16_len);
    w_bytes(&w, lm_resp, 24u);
    w_bytes(&w, nt_proof, 16u);
    w_bytes(&w, blob + 8u, temp_len);
    if (enc_key_len > 0u) {
        w_bytes(&w, enc_session_key, enc_key_len);
    }

    if (w.overflow) {
        k93_rdp_secure_zero(exported_key, sizeof(exported_key));
        return K93_RDP_ERR_BUFFER_TOO_SMALL;
    }

    if (compute_mic) {
        size_t mic_in_len = ctx->negotiate_msg_len + ctx->challenge_msg_len + w.pos;
        uint8_t *mic_buf = (uint8_t *)malloc(mic_in_len);
        if (!mic_buf) {
            k93_rdp_secure_zero(exported_key, sizeof(exported_key));
            k93_rdp_secure_zero(out, w.pos);
            return K93_RDP_ERR_OOM;
        }
        memcpy(mic_buf, ctx->negotiate_msg, ctx->negotiate_msg_len);
        memcpy(mic_buf + ctx->negotiate_msg_len, ctx->challenge_msg, ctx->challenge_msg_len);
        memcpy(mic_buf + ctx->negotiate_msg_len + ctx->challenge_msg_len, out, w.pos);
        k93_rdp_hmac_md5(exported_key, 16u, mic_buf, mic_in_len, out + 72u);
        k93_rdp_secure_zero(mic_buf, mic_in_len);
        free(mic_buf);
    }

    if (ctx) {
        memcpy(ctx->exported_session_key, exported_key, 16u);
        rdp_ntlm_derive_subkey(exported_key,
                               "session key to client-to-server signing key magic constant",
                               ctx->client_sign_key);
        rdp_ntlm_derive_subkey(exported_key,
                               "session key to server-to-client signing key magic constant",
                               ctx->server_sign_key);
        rdp_ntlm_derive_subkey(exported_key,
                               "session key to client-to-server sealing key magic constant",
                               ctx->client_seal_key);
        rdp_ntlm_derive_subkey(exported_key,
                               "session key to server-to-client sealing key magic constant",
                               ctx->server_seal_key);
        k93_rdp_rc4_init(&ctx->client_seal_rc4, ctx->client_seal_key, 16u);
        k93_rdp_rc4_init(&ctx->server_seal_rc4, ctx->server_seal_key, 16u);
        ctx->client_seq = 0u;
        ctx->server_seq = 0u;
        ctx->keys_ready = true;
    }

    k93_rdp_secure_zero(exported_key, sizeof(exported_key));
    k93_rdp_secure_zero(enc_session_key, sizeof(enc_session_key));
    k93_rdp_secure_zero(nt_proof, sizeof(nt_proof));
    k93_rdp_secure_zero(blob, sizeof(blob));

    *out_len = w.pos;
    return K93_RDP_OK;
}

int k93_rdp_ntlm_seal(K93RDPNTLMContext *ctx,
                      const uint8_t *plaintext,
                      size_t pt_len,
                      uint8_t *out,
                      size_t out_cap,
                      size_t *out_len) {
    if (!ctx || !ctx->keys_ready || (!plaintext && pt_len > 0u) || !out || !out_len) {
        return K93_RDP_ERR_INVALID_ARG;
    }
    size_t needed = 0u;
    if (!k93_rdp_add_size(16u, pt_len, &needed) || needed > out_cap || needed > K93_RDP_MAX_DYNVC_PDU) {
        return K93_RDP_ERR_BUFFER_TOO_SMALL;
    }

    /* Compute HMAC-MD5(ClientSignKey, SeqNum_LE32 || plaintext) */
    uint8_t stack_mac[512];
    size_t mac_len = 4u + pt_len;
    uint8_t *mac_in = (mac_len <= sizeof(stack_mac)) ? stack_mac : (uint8_t *)malloc(mac_len);
    if (!mac_in) {
        return K93_RDP_ERR_OOM;
    }
    rdp_store_le32(mac_in, ctx->client_seq);
    if (pt_len > 0u) {
        memcpy(mac_in + 4u, plaintext, pt_len);
    }
    uint8_t digest[16];
    k93_rdp_hmac_md5(ctx->client_sign_key, 16u, mac_in, mac_len, digest);
    k93_rdp_secure_zero(mac_in, mac_len);
    if (mac_in != stack_mac) {
        free(mac_in);
    }

    /* MS-NLMP 3.4.3: seal payload first, then encrypt 8-byte checksum with continuous RC4 */
    if (pt_len > 0u) {
        k93_rdp_rc4_crypt(&ctx->client_seal_rc4, plaintext, out + 16u, pt_len);
    }
    uint8_t enc_chk[8];
    k93_rdp_rc4_crypt(&ctx->client_seal_rc4, digest, enc_chk, 8u);

    rdp_store_le32(out, 1u);
    memcpy(out + 4u, enc_chk, 8u);
    rdp_store_le32(out + 12u, ctx->client_seq);
    ctx->client_seq++;

    k93_rdp_secure_zero(digest, sizeof(digest));
    k93_rdp_secure_zero(enc_chk, sizeof(enc_chk));
    *out_len = needed;
    return K93_RDP_OK;
}

int k93_rdp_ntlm_unseal(K93RDPNTLMContext *ctx,
                        const uint8_t *sealed,
                        size_t sealed_len,
                        uint8_t *out_plaintext,
                        size_t out_cap,
                        size_t *out_len) {
    if (!ctx || !ctx->keys_ready || !sealed || !out_plaintext || !out_len) {
        return K93_RDP_ERR_INVALID_ARG;
    }
    if (sealed_len < 16u) {
        return K93_RDP_ERR_TRUNCATED;
    }
    size_t pt_len = sealed_len - 16u;
    if (pt_len > out_cap || pt_len > K93_RDP_MAX_DYNVC_PDU) {
        return K93_RDP_ERR_BUFFER_TOO_SMALL;
    }

    uint32_t ver = rdp_load_le32(sealed);
    uint32_t seq = rdp_load_le32(sealed + 12u);
    if (ver != 1u || seq != ctx->server_seq) {
        return K93_RDP_ERR_AUTH;
    }

    if (pt_len > 0u) {
        k93_rdp_rc4_crypt(&ctx->server_seal_rc4, sealed + 16u, out_plaintext, pt_len);
    }

    uint8_t stack_mac[512];
    size_t mac_len = 4u + pt_len;
    uint8_t *mac_in = (mac_len <= sizeof(stack_mac)) ? stack_mac : (uint8_t *)malloc(mac_len);
    if (!mac_in) {
        k93_rdp_secure_zero(out_plaintext, pt_len);
        return K93_RDP_ERR_OOM;
    }
    rdp_store_le32(mac_in, seq);
    if (pt_len > 0u) {
        memcpy(mac_in + 4u, out_plaintext, pt_len);
    }
    uint8_t digest[16];
    k93_rdp_hmac_md5(ctx->server_sign_key, 16u, mac_in, mac_len, digest);
    k93_rdp_secure_zero(mac_in, mac_len);
    if (mac_in != stack_mac) {
        free(mac_in);
    }

    uint8_t expected_chk[8];
    k93_rdp_rc4_crypt(&ctx->server_seal_rc4, digest, expected_chk, 8u);
    int cmp = k93_ct_memcmp(expected_chk, sealed + 4u, 8u);
    k93_rdp_secure_zero(digest, sizeof(digest));
    k93_rdp_secure_zero(expected_chk, sizeof(expected_chk));

    if (cmp != 0) {
        k93_rdp_secure_zero(out_plaintext, pt_len);
        return K93_RDP_ERR_AUTH;
    }

    ctx->server_seq++;
    *out_len = pt_len;
    return K93_RDP_OK;
}

/* =========================================================================
 * ASN.1 DER Helpers & CredSSP (MS-CSSP) TSRequest / TSCredentials
 * ========================================================================= */

static size_t der_len_size(size_t len) {
    if (len < 0x80u) return 1u;
    if (len <= 0xFFu) return 2u;
    if (len <= 0xFFFFu) return 3u;
    if (len <= 0xFFFFFFu) return 4u;
    return 5u;
}

static size_t der_tlv_size(size_t val_len) {
    return 1u + der_len_size(val_len) + val_len;
}

static void w_der_tag_len(RDPWriter *w, uint8_t tag, size_t len) {
    w_u8(w, tag);
    if (len < 0x80u) {
        w_u8(w, (uint8_t)len);
    } else if (len <= 0xFFu) {
        w_u8(w, 0x81u);
        w_u8(w, (uint8_t)len);
    } else if (len <= 0xFFFFu) {
        w_u8(w, 0x82u);
        w_u8(w, (uint8_t)(len >> 8));
        w_u8(w, (uint8_t)(len & 0xFFu));
    } else if (len <= 0xFFFFFFu) {
        w_u8(w, 0x83u);
        w_u8(w, (uint8_t)(len >> 16));
        w_u8(w, (uint8_t)((len >> 8) & 0xFFu));
        w_u8(w, (uint8_t)(len & 0xFFu));
    } else {
        w_u8(w, 0x84u);
        w_u8(w, (uint8_t)(len >> 24));
        w_u8(w, (uint8_t)((len >> 16) & 0xFFu));
        w_u8(w, (uint8_t)((len >> 8) & 0xFFu));
        w_u8(w, (uint8_t)(len & 0xFFu));
    }
}

static size_t der_u32_val_len(uint32_t v) {
    if (v < 0x80u) return 1u;
    if (v < 0x8000u) return 2u;
    if (v < 0x800000u) return 3u;
    if (v < 0x80000000u) return 4u;
    return 5u;
}

static void w_der_u32(RDPWriter *w, uint32_t v) {
    size_t n = der_u32_val_len(v);
    w_der_tag_len(w, 0x02u, n);
    if (n == 5u) {
        w_u8(w, 0x00u);
        n = 4u;
    }
    for (size_t i = n; i > 0u; i--) {
        w_u8(w, (uint8_t)((v >> ((i - 1u) * 8u)) & 0xFFu));
    }
}

static bool r_der_tlv(RDPReader *r,
                      uint8_t *out_tag,
                      const uint8_t **out_val,
                      size_t *out_len) {
    uint8_t tag = 0u, lb = 0u;
    if (!r_u8(r, &tag) || !r_u8(r, &lb)) {
        return false;
    }
    size_t len = 0u;
    if ((lb & 0x80u) == 0u) {
        len = lb;
    } else {
        uint8_t nbytes = (uint8_t)(lb & 0x7Fu);
        if (nbytes == 0u || nbytes > 4u || r_rem(r) < nbytes) {
            return false;
        }
        for (uint8_t i = 0u; i < nbytes; i++) {
            uint8_t b = 0u;
            if (!r_u8(r, &b)) {
                return false;
            }
            len = (len << 8) | b;
        }
    }
    if (r_rem(r) < len) {
        return false;
    }
    *out_tag = tag;
    *out_val = r->buf + r->pos;
    *out_len = len;
    r->pos += len;
    return true;
}

static bool r_der_u32(const uint8_t *val, size_t len, uint32_t *out_v) {
    if (!val || len == 0u || len > 5u) {
        return false;
    }
    uint32_t acc = 0u;
    size_t start = 0u;
    if (len == 5u) {
        if (val[0] != 0x00u) {
            return false;
        }
        start = 1u;
    }
    for (size_t i = start; i < len; i++) {
        acc = (acc << 8) | val[i];
    }
    *out_v = acc;
    return true;
}

int k93_rdp_credssp_build_ts_request(const K93RDPCredSSPRequest *req,
                                     uint8_t *out,
                                     size_t out_cap,
                                     size_t *out_len) {
    if (!req || !out || !out_len) {
        return K93_RDP_ERR_INVALID_ARG;
    }

    if (req->nego_token_len > K93_RDP_MAX_DYNVC_PDU ||
        req->auth_info_len > K93_RDP_MAX_DYNVC_PDU ||
        req->pub_key_auth_len > K93_RDP_MAX_DYNVC_PDU ||
        req->client_nonce_len > K93_RDP_MAX_DYNVC_PDU) {
        return K93_RDP_ERR_OVERFLOW;
    }

    uint32_t ver = (req->version == 0u) ? 6u : req->version;
    size_t ver_tlv = der_tlv_size(der_u32_val_len(ver));
    size_t f0_len = der_tlv_size(ver_tlv);

    size_t f1_len = 0u, nego_seq_inner = 0u, nego_item_inner = 0u, nego_oct_tlv = 0u;
    if (req->nego_token && req->nego_token_len > 0u) {
        nego_oct_tlv = der_tlv_size(req->nego_token_len);       /* OCTET STRING */
        nego_item_inner = der_tlv_size(nego_oct_tlv);           /* [0] EXPLICIT */
        nego_seq_inner = der_tlv_size(nego_item_inner);         /* SEQUENCE (NegoDataItem) */
        size_t nego_data_seq = der_tlv_size(nego_seq_inner);    /* SEQUENCE OF */
        f1_len = der_tlv_size(nego_data_seq);                   /* [1] EXPLICIT */
    }

    size_t f2_len = 0u, f2_oct = 0u;
    if (req->auth_info && req->auth_info_len > 0u) {
        f2_oct = der_tlv_size(req->auth_info_len);
        f2_len = der_tlv_size(f2_oct);
    }

    size_t f3_len = 0u, f3_oct = 0u;
    if (req->pub_key_auth && req->pub_key_auth_len > 0u) {
        f3_oct = der_tlv_size(req->pub_key_auth_len);
        f3_len = der_tlv_size(f3_oct);
    }

    size_t f4_len = 0u, f4_int = 0u;
    if (req->has_error_code) {
        f4_int = der_tlv_size(der_u32_val_len(req->error_code));
        f4_len = der_tlv_size(f4_int);
    }

    size_t f5_len = 0u, f5_oct = 0u;
    if (req->client_nonce && req->client_nonce_len > 0u) {
        f5_oct = der_tlv_size(req->client_nonce_len);
        f5_len = der_tlv_size(f5_oct);
    }

    size_t body_len = f0_len;
    if (!k93_rdp_add_size(body_len, f1_len, &body_len) ||
        !k93_rdp_add_size(body_len, f2_len, &body_len) ||
        !k93_rdp_add_size(body_len, f3_len, &body_len) ||
        !k93_rdp_add_size(body_len, f4_len, &body_len) ||
        !k93_rdp_add_size(body_len, f5_len, &body_len) ||
        body_len > K93_RDP_MAX_DYNVC_PDU) {
        return K93_RDP_ERR_OVERFLOW;
    }
    size_t total = der_tlv_size(body_len);
    if (total > out_cap) {
        return K93_RDP_ERR_BUFFER_TOO_SMALL;
    }

    RDPWriter w;
    w_init(&w, out, out_cap);
    w_der_tag_len(&w, 0x30u, body_len);

    /* [0] version */
    w_der_tag_len(&w, 0xA0u, ver_tlv);
    w_der_u32(&w, ver);

    /* [1] negoTokens */
    if (f1_len > 0u) {
        w_der_tag_len(&w, 0xA1u, der_tlv_size(nego_seq_inner));
        w_der_tag_len(&w, 0x30u, nego_seq_inner);
        w_der_tag_len(&w, 0x30u, nego_item_inner);
        w_der_tag_len(&w, 0xA0u, nego_oct_tlv);
        w_der_tag_len(&w, 0x04u, req->nego_token_len);
        w_bytes(&w, req->nego_token, req->nego_token_len);
    }

    /* [2] authInfo */
    if (f2_len > 0u) {
        w_der_tag_len(&w, 0xA2u, f2_oct);
        w_der_tag_len(&w, 0x04u, req->auth_info_len);
        w_bytes(&w, req->auth_info, req->auth_info_len);
    }

    /* [3] pubKeyAuth */
    if (f3_len > 0u) {
        w_der_tag_len(&w, 0xA3u, f3_oct);
        w_der_tag_len(&w, 0x04u, req->pub_key_auth_len);
        w_bytes(&w, req->pub_key_auth, req->pub_key_auth_len);
    }

    /* [4] errorCode */
    if (f4_len > 0u) {
        w_der_tag_len(&w, 0xA4u, f4_int);
        w_der_u32(&w, req->error_code);
    }

    /* [5] clientNonce */
    if (f5_len > 0u) {
        w_der_tag_len(&w, 0xA5u, f5_oct);
        w_der_tag_len(&w, 0x04u, req->client_nonce_len);
        w_bytes(&w, req->client_nonce, req->client_nonce_len);
    }

    if (w.overflow) {
        return K93_RDP_ERR_BUFFER_TOO_SMALL;
    }
    *out_len = w.pos;
    return K93_RDP_OK;
}

int k93_rdp_credssp_parse_ts_request(const uint8_t *der,
                                     size_t der_len,
                                     K93RDPCredSSPRequest *out_req) {
    if (!der || !out_req) {
        return K93_RDP_ERR_INVALID_ARG;
    }
    memset(out_req, 0, sizeof(*out_req));

    RDPReader r;
    r_init(&r, der, der_len);
    uint8_t top_tag = 0u;
    const uint8_t *seq_val = NULL;
    size_t seq_len = 0u;
    if (!r_der_tlv(&r, &top_tag, &seq_val, &seq_len) || top_tag != 0x30u) {
        return K93_RDP_ERR_PROTOCOL;
    }

    RDPReader sr;
    r_init(&sr, seq_val, seq_len);
    while (r_rem(&sr) > 0u) {
        uint8_t ftag = 0u;
        const uint8_t *fval = NULL;
        size_t flen = 0u;
        if (!r_der_tlv(&sr, &ftag, &fval, &flen)) {
            return K93_RDP_ERR_PROTOCOL;
        }
        RDPReader fr;
        r_init(&fr, fval, flen);
        uint8_t itag = 0u;
        const uint8_t *ival = NULL;
        size_t ilen = 0u;
        if (!r_der_tlv(&fr, &itag, &ival, &ilen)) {
            return K93_RDP_ERR_PROTOCOL;
        }

        if (ftag == 0xA0u && itag == 0x02u) {
            if (!r_der_u32(ival, ilen, &out_req->version)) {
                return K93_RDP_ERR_PROTOCOL;
            }
        } else if (ftag == 0xA1u && itag == 0x30u) {
            /* SEQUENCE OF SEQUENCE { [0] OCTET STRING } */
            RDPReader nr;
            r_init(&nr, ival, ilen);
            uint8_t t1 = 0u, t2 = 0u, t3 = 0u;
            const uint8_t *v1 = NULL, *v2 = NULL, *v3 = NULL;
            size_t l1 = 0u, l2 = 0u, l3 = 0u;
            if (r_der_tlv(&nr, &t1, &v1, &l1) && t1 == 0x30u) {
                RDPReader r1;
                r_init(&r1, v1, l1);
                if (r_der_tlv(&r1, &t2, &v2, &l2) && t2 == 0xA0u) {
                    RDPReader r2;
                    r_init(&r2, v2, l2);
                    if (r_der_tlv(&r2, &t3, &v3, &l3) && t3 == 0x04u) {
                        out_req->nego_token = v3;
                        out_req->nego_token_len = l3;
                    }
                }
            }
        } else if (ftag == 0xA2u && itag == 0x04u) {
            out_req->auth_info = ival;
            out_req->auth_info_len = ilen;
        } else if (ftag == 0xA3u && itag == 0x04u) {
            out_req->pub_key_auth = ival;
            out_req->pub_key_auth_len = ilen;
        } else if (ftag == 0xA4u && itag == 0x02u) {
            out_req->has_error_code = true;
            (void)r_der_u32(ival, ilen, &out_req->error_code);
        } else if (ftag == 0xA5u && itag == 0x04u) {
            out_req->client_nonce = ival;
            out_req->client_nonce_len = ilen;
        }
    }
    return K93_RDP_OK;
}

int k93_rdp_credssp_build_ts_credentials(const char *domain,
                                         const char *username,
                                         const char *password,
                                         uint8_t *out,
                                         size_t out_cap,
                                         size_t *out_len) {
    if (!out || !out_len) {
        return K93_RDP_ERR_INVALID_ARG;
    }
    const char *dom = domain ? domain : "";
    const char *usr = username ? username : "";
    const char *pwd = password ? password : "";

    uint8_t dom_u16[128], usr_u16[128], pwd_u16[256];
    size_t dom_len = 0u, usr_len = 0u, pwd_len = 0u;
    int rc = k93_rdp_utf8_to_utf16le(dom, strlen(dom), false, dom_u16, sizeof(dom_u16), &dom_len);
    if (rc == K93_RDP_OK) {
        rc = k93_rdp_utf8_to_utf16le(usr, strlen(usr), false, usr_u16, sizeof(usr_u16), &usr_len);
    }
    if (rc == K93_RDP_OK) {
        rc = k93_rdp_utf8_to_utf16le(pwd, strlen(pwd), false, pwd_u16, sizeof(pwd_u16), &pwd_len);
    }
    if (rc != K93_RDP_OK) {
        k93_rdp_secure_zero(pwd_u16, sizeof(pwd_u16));
        return rc;
    }

    /* Inner TSPasswordCreds ::= SEQUENCE { domainName [0], userName [1], password [2] } */
    size_t d_oct = der_tlv_size(dom_len);
    size_t u_oct = der_tlv_size(usr_len);
    size_t p_oct = der_tlv_size(pwd_len);
    size_t inner_body = der_tlv_size(d_oct) + der_tlv_size(u_oct) + der_tlv_size(p_oct);
    size_t inner_seq = der_tlv_size(inner_body);

    /* Outer TSCredentials ::= SEQUENCE { credType [0] INTEGER (1), credentials [1] OCTET STRING } */
    size_t ct_int = der_tlv_size(1u);
    size_t ct_f0 = der_tlv_size(ct_int);
    size_t cred_oct = der_tlv_size(inner_seq);
    size_t cred_f1 = der_tlv_size(cred_oct);
    size_t outer_body = ct_f0 + cred_f1;
    size_t total = der_tlv_size(outer_body);

    if (total > out_cap) {
        k93_rdp_secure_zero(pwd_u16, sizeof(pwd_u16));
        return K93_RDP_ERR_BUFFER_TOO_SMALL;
    }

    RDPWriter w;
    w_init(&w, out, out_cap);
    w_der_tag_len(&w, 0x30u, outer_body);
    w_der_tag_len(&w, 0xA0u, ct_int);
    w_der_u32(&w, 1u); /* TSPasswordCreds */
    w_der_tag_len(&w, 0xA1u, cred_oct);
    w_der_tag_len(&w, 0x04u, inner_seq);
    w_der_tag_len(&w, 0x30u, inner_body);

    w_der_tag_len(&w, 0xA0u, d_oct);
    w_der_tag_len(&w, 0x04u, dom_len);
    w_bytes(&w, dom_u16, dom_len);

    w_der_tag_len(&w, 0xA1u, u_oct);
    w_der_tag_len(&w, 0x04u, usr_len);
    w_bytes(&w, usr_u16, usr_len);

    w_der_tag_len(&w, 0xA2u, p_oct);
    w_der_tag_len(&w, 0x04u, pwd_len);
    w_bytes(&w, pwd_u16, pwd_len);

    k93_rdp_secure_zero(pwd_u16, sizeof(pwd_u16));
    if (w.overflow) {
        k93_rdp_secure_zero(out, out_cap);
        return K93_RDP_ERR_BUFFER_TOO_SMALL;
    }
    *out_len = w.pos;
    return K93_RDP_OK;
}

int k93_rdp_credssp_compute_pubkey_hash(const uint8_t *pubkey_bits,
                                        size_t pubkey_len,
                                        const uint8_t client_nonce[32],
                                        bool client_to_server,
                                        uint8_t out_hash[32]) {
    if (!pubkey_bits || pubkey_len == 0u || pubkey_len > 4096u || !client_nonce || !out_hash) {
        return K93_RDP_ERR_INVALID_ARG;
    }
    const char *magic = client_to_server
                            ? "CredSSP Client-To-Server Binding Hash"
                            : "CredSSP Server-To-Client Binding Hash";
    size_t magic_len = strlen(magic) + 1u; /* NUL-terminated per MS-CSSP 3.1.5 */
    size_t total = magic_len + 32u + pubkey_len;
    uint8_t *buf = (uint8_t *)malloc(total);
    if (!buf) {
        return K93_RDP_ERR_OOM;
    }
    memcpy(buf, magic, magic_len);
    memcpy(buf + magic_len, client_nonce, 32u);
    memcpy(buf + magic_len + 32u, pubkey_bits, pubkey_len);
    k93_sha256(buf, total, out_hash);
    k93_rdp_secure_zero(buf, total);
    free(buf);
    return K93_RDP_OK;
}

int k93_rdp_x509_extract_pubkey_bits(const uint8_t *spki_der,
                                     size_t spki_len,
                                     const uint8_t **out_bits,
                                     size_t *out_bits_len) {
    if (!spki_der || spki_len == 0u || !out_bits || !out_bits_len) {
        return K93_RDP_ERR_INVALID_ARG;
    }
    RDPReader r;
    r_init(&r, spki_der, spki_len);
    uint8_t tag = 0u;
    const uint8_t *seq = NULL;
    size_t seq_len = 0u;
    if (!r_der_tlv(&r, &tag, &seq, &seq_len) || tag != 0x30u) {
        return K93_RDP_ERR_PROTOCOL;
    }
    RDPReader sr;
    r_init(&sr, seq, seq_len);
    /* Skip AlgorithmIdentifier SEQUENCE */
    const uint8_t *alg = NULL;
    size_t alg_len = 0u;
    if (!r_der_tlv(&sr, &tag, &alg, &alg_len) || tag != 0x30u) {
        return K93_RDP_ERR_PROTOCOL;
    }
    /* Read subjectPublicKey BIT STRING */
    const uint8_t *bs = NULL;
    size_t bs_len = 0u;
    if (!r_der_tlv(&sr, &tag, &bs, &bs_len) || tag != 0x03u || bs_len < 2u || bs[0] != 0x00u) {
        return K93_RDP_ERR_PROTOCOL;
    }
    *out_bits = bs + 1u;
    *out_bits_len = bs_len - 1u;
    return K93_RDP_OK;
}

/* =========================================================================
 * TPKT (RFC 1006) & X.224 (ISO 8073) Framing
 * ========================================================================= */

int k93_rdp_tpkt_encode(const uint8_t *payload,
                        size_t payload_len,
                        uint8_t *out,
                        size_t out_cap,
                        size_t *out_len) {
    if ((!payload && payload_len > 0u) || !out || !out_len) {
        return K93_RDP_ERR_INVALID_ARG;
    }
    size_t total = 0u;
    if (!k93_rdp_add_size(4u, payload_len, &total) || total > K93_RDP_MAX_TPKT_LEN) {
        return K93_RDP_ERR_OVERFLOW;
    }
    if (total > out_cap) {
        return K93_RDP_ERR_BUFFER_TOO_SMALL;
    }
    out[0] = K93_RDP_TPKT_VERSION;
    out[1] = 0x00u;
    out[2] = (uint8_t)((total >> 8) & 0xFFu);
    out[3] = (uint8_t)(total & 0xFFu);
    if (payload_len > 0u) {
        memcpy(out + 4u, payload, payload_len);
    }
    *out_len = total;
    return K93_RDP_OK;
}

int k93_rdp_tpkt_parse(const uint8_t *buf,
                       size_t buf_len,
                       const uint8_t **out_payload,
                       size_t *out_payload_len,
                       size_t *out_total_len) {
    if (!buf || !out_payload || !out_payload_len) {
        return K93_RDP_ERR_INVALID_ARG;
    }
    if (buf_len < 4u) {
        return K93_RDP_ERR_TRUNCATED;
    }
    if (buf[0] != K93_RDP_TPKT_VERSION) {
        return K93_RDP_ERR_PROTOCOL;
    }
    size_t total = ((size_t)buf[2] << 8) | (size_t)buf[3];
    if (total < 4u) {
        return K93_RDP_ERR_PROTOCOL;
    }
    if (total > buf_len) {
        return K93_RDP_ERR_TRUNCATED;
    }
    *out_payload = buf + 4u;
    *out_payload_len = total - 4u;
    if (out_total_len) {
        *out_total_len = total;
    }
    return K93_RDP_OK;
}

int k93_rdp_x224_build_conn_req(const char *cookie_user,
                                uint32_t requested_protocols,
                                uint8_t *out,
                                size_t out_cap,
                                size_t *out_len) {
    if (!out || !out_len) {
        return K93_RDP_ERR_INVALID_ARG;
    }
    char cookie[48];
    size_t cookie_len = 0u;
    if (cookie_user && cookie_user[0] != '\0') {
        /* Sanitize cookie username (max 9 ASCII printable non-CR/LF chars per MS-RDPBCGR) */
        char safe_user[12];
        size_t su = 0u;
        for (size_t i = 0u; cookie_user[i] != '\0' && su < 9u; i++) {
            unsigned char ch = (unsigned char)cookie_user[i];
            if (ch >= 0x21u && ch <= 0x7Eu) {
                safe_user[su++] = (char)ch;
            }
        }
        safe_user[su] = '\0';
        if (su > 0u) {
            int n = snprintf(cookie, sizeof(cookie), "Cookie: mstshash=%s\r\n", safe_user);
            if (n > 0 && (size_t)n < sizeof(cookie)) {
                cookie_len = (size_t)n;
            }
        }
    }

    size_t x224_li = 6u + cookie_len + 8u; /* 6 fixed + cookie + 8-byte RDP_NEG_REQ */
    if (x224_li > 254u) {
        return K93_RDP_ERR_BOUNDS;
    }
    size_t total = 4u + 1u + x224_li;
    if (total > out_cap) {
        return K93_RDP_ERR_BUFFER_TOO_SMALL;
    }

    RDPWriter w;
    w_init(&w, out, out_cap);
    /* TPKT */
    w_u8(&w, K93_RDP_TPKT_VERSION);
    w_u8(&w, 0x00u);
    w_u16_be(&w, (uint16_t)total);
    /* X.224 CR */
    w_u8(&w, (uint8_t)x224_li);
    w_u8(&w, K93_RDP_X224_CR);
    w_u16_be(&w, 0x0000u); /* dst_ref */
    w_u16_be(&w, 0x0000u); /* src_ref */
    w_u8(&w, 0x00u);       /* class */
    if (cookie_len > 0u) {
        w_bytes(&w, cookie, cookie_len);
    }
    /* RDP_NEG_REQ */
    w_u8(&w, K93_RDP_NEG_TYPE_REQ);
    w_u8(&w, 0x00u);
    w_u16_le(&w, 8u);
    w_u32_le(&w, requested_protocols);

    if (w.overflow) {
        return K93_RDP_ERR_BUFFER_TOO_SMALL;
    }
    *out_len = w.pos;
    return K93_RDP_OK;
}

int k93_rdp_x224_parse_conn_confirm(const uint8_t *tpkt,
                                    size_t tpkt_len,
                                    K93RDPX224Confirm *out_confirm) {
    if (!tpkt || !out_confirm) {
        return K93_RDP_ERR_INVALID_ARG;
    }
    memset(out_confirm, 0, sizeof(*out_confirm));

    const uint8_t *payload = NULL;
    size_t payload_len = 0u;
    int rc = k93_rdp_tpkt_parse(tpkt, tpkt_len, &payload, &payload_len, NULL);
    if (rc != K93_RDP_OK) {
        return rc;
    }
    if (payload_len < 7u) {
        return K93_RDP_ERR_TRUNCATED;
    }

    uint8_t li = payload[0];
    uint8_t code = payload[1];
    if ((code & 0xF0u) != K93_RDP_X224_CC || (size_t)li + 1u > payload_len || li < 6u) {
        return K93_RDP_ERR_PROTOCOL;
    }

    if (payload_len >= 15u) {
        RDPReader r;
        r_init(&r, payload + 7u, payload_len - 7u);
        uint8_t neg_type = 0u, neg_flags = 0u;
        uint16_t neg_len = 0u;
        uint32_t neg_val = 0u;
        if (!r_u8(&r, &neg_type) || !r_u8(&r, &neg_flags) ||
            !r_u16_le(&r, &neg_len) || !r_u32_le(&r, &neg_val)) {
            return K93_RDP_ERR_TRUNCATED;
        }
        if (neg_len != 8u) {
            return K93_RDP_ERR_PROTOCOL;
        }
        out_confirm->has_neg_rsp = true;
        out_confirm->flags = neg_flags;
        if (neg_type == K93_RDP_NEG_TYPE_RSP) {
            out_confirm->selected_protocol = neg_val;
        } else if (neg_type == K93_RDP_NEG_TYPE_FAILURE) {
            out_confirm->is_failure = true;
            out_confirm->failure_code = neg_val;
            return K93_RDP_ERR_NEG_FAILURE;
        } else {
            return K93_RDP_ERR_PROTOCOL;
        }
    }
    return K93_RDP_OK;
}

int k93_rdp_x224_wrap_data(const uint8_t *payload,
                           size_t payload_len,
                           uint8_t *out,
                           size_t out_cap,
                           size_t *out_len) {
    if ((!payload && payload_len > 0u) || !out || !out_len) {
        return K93_RDP_ERR_INVALID_ARG;
    }
    size_t total = 0u;
    if (!k93_rdp_add_size(7u, payload_len, &total) || total > K93_RDP_MAX_TPKT_LEN) {
        return K93_RDP_ERR_OVERFLOW;
    }
    if (total > out_cap) {
        return K93_RDP_ERR_BUFFER_TOO_SMALL;
    }
    out[0] = K93_RDP_TPKT_VERSION;
    out[1] = 0x00u;
    out[2] = (uint8_t)((total >> 8) & 0xFFu);
    out[3] = (uint8_t)(total & 0xFFu);
    out[4] = 0x02u;
    out[5] = K93_RDP_X224_DT;
    out[6] = 0x80u;
    if (payload_len > 0u) {
        memcpy(out + 7u, payload, payload_len);
    }
    *out_len = total;
    return K93_RDP_OK;
}

int k93_rdp_x224_unwrap_data(const uint8_t *tpkt,
                             size_t tpkt_len,
                             const uint8_t **out_payload,
                             size_t *out_payload_len) {
    if (!tpkt || !out_payload || !out_payload_len) {
        return K93_RDP_ERR_INVALID_ARG;
    }
    const uint8_t *p = NULL;
    size_t plen = 0u;
    int rc = k93_rdp_tpkt_parse(tpkt, tpkt_len, &p, &plen, NULL);
    if (rc != K93_RDP_OK) {
        return rc;
    }
    if (plen < 3u) {
        return K93_RDP_ERR_TRUNCATED;
    }
    uint8_t li = p[0];
    if (p[1] != K93_RDP_X224_DT || (size_t)li + 1u > plen) {
        return K93_RDP_ERR_PROTOCOL;
    }
    *out_payload = p + (size_t)li + 1u;
    *out_payload_len = plen - ((size_t)li + 1u);
    return K93_RDP_OK;
}

/* =========================================================================
 * MCS (T.125) Connect-Initial / Response / Erect / Attach / Join / SendData
 * ========================================================================= */

static void w_ber_domain_params(RDPWriter *w,
                                uint32_t max_ch, uint32_t max_usr,
                                uint32_t max_tok, uint32_t max_pdu) {
    uint8_t tmp[64];
    RDPWriter tw;
    w_init(&tw, tmp, sizeof(tmp));
    w_der_u32(&tw, max_ch);
    w_der_u32(&tw, max_usr);
    w_der_u32(&tw, max_tok);
    w_der_u32(&tw, 1u); /* numPriorities */
    w_der_u32(&tw, 0u); /* minThroughput */
    w_der_u32(&tw, 1u); /* maxHeight */
    w_der_u32(&tw, max_pdu);
    w_der_u32(&tw, 2u); /* protocolVersion */

    w_der_tag_len(w, 0x30u, tw.pos);
    w_bytes(w, tmp, tw.pos);
}

int k93_rdp_mcs_build_connect_initial(uint16_t width,
                                      uint16_t height,
                                      uint32_t selected_protocol,
                                      const char *client_name,
                                      uint8_t *out,
                                      size_t out_cap,
                                      size_t *out_len) {
    if (!out || !out_len) {
        return K93_RDP_ERR_INVALID_ARG;
    }
    width = rdp_clamp_dim(width, K93_DESK_DEFAULT_WIDTH);
    height = rdp_clamp_dim(height, K93_DESK_DEFAULT_HEIGHT);
    const char *cname = (client_name && client_name[0] != '\0') ? client_name : "K93Desk";

    /* 1. Build GCC Client User Data Blocks: CS_CORE + CS_SECURITY + CS_NET */
    uint8_t udata[512];
    RDPWriter uw;
    w_init(&uw, udata, sizeof(udata));

    /* CS_CORE (0xC001) - 234 bytes including scale factors for exact 1x 1024x768 */
    uint8_t cname_u16[32];
    memset(cname_u16, 0, sizeof(cname_u16));
    size_t cn_bytes = 0u;
    (void)k93_rdp_utf8_to_utf16le(cname, strlen(cname) < 15u ? strlen(cname) : 15u,
                                  false, cname_u16, 30u, &cn_bytes);

    w_u16_le(&uw, K93_RDP_CS_CORE);
    w_u16_le(&uw, 234u);
    w_u32_le(&uw, 0x00080004u); /* RDP 5.0+ */
    w_u16_le(&uw, width);
    w_u16_le(&uw, height);
    w_u16_le(&uw, 0xCA01u);     /* RNS_UD_COLOR_8BPP */
    w_u16_le(&uw, 0xAA03u);     /* SASSequence */
    w_u32_le(&uw, 0x00000409u); /* US keyboard layout */
    w_u32_le(&uw, 2600u);       /* clientBuild */
    w_bytes(&uw, cname_u16, 32u);
    w_u32_le(&uw, 4u);          /* keyboardType */
    w_u32_le(&uw, 0u);          /* keyboardSubType */
    w_u32_le(&uw, 12u);         /* keyboardFunctionKey */
    w_zeros(&uw, 64u);          /* imeFileName */
    w_u16_le(&uw, 0xCA01u);     /* postBeta2ColorDepth */
    w_u16_le(&uw, 1u);          /* clientProductId */
    w_u32_le(&uw, 0u);          /* serialNumber */
    w_u16_le(&uw, 24u);         /* highColorDepth */
    w_u16_le(&uw, 0x000Fu);     /* supportedColorDepths (15|16|24|32) */
    /* ERRINFO | WANT_32BPP | STATUSINFO | VALID_CONN_TYPE | SUPPORT_DYNVC_GFX_PROTOCOL */
    w_u16_le(&uw, 0x0127u);
    w_zeros(&uw, 64u);          /* clientDigProductId */
    w_u8(&uw, 0x06u);           /* CONNECTION_TYPE_LAN */
    w_u8(&uw, 0x00u);           /* pad1octet */
    w_u32_le(&uw, selected_protocol);
    w_u32_le(&uw, 197u);        /* desktopPhysicalWidth (mm, iPad 2 9.7") */
    w_u32_le(&uw, 148u);        /* desktopPhysicalHeight (mm, iPad 2 9.7") */
    w_u16_le(&uw, 0u);          /* desktopOrientation (landscape) */
    w_u32_le(&uw, 100u);        /* desktopScaleFactor = 100% (1x) */
    w_u32_le(&uw, 100u);        /* deviceScaleFactor = 100% (1x) */

    /* CS_SECURITY (0xC002) - 12 bytes */
    w_u16_le(&uw, K93_RDP_CS_SECURITY);
    w_u16_le(&uw, 12u);
    w_u32_le(&uw, 0u); /* encryptionMethods (TLS handles encryption) */
    w_u32_le(&uw, 0u); /* extEncryptionMethods */

    /* CS_NET (0xC003) - 3 static virtual channels: rdpdr, cliprdr, drdynvc */
    w_u16_le(&uw, K93_RDP_CS_NET);
    w_u16_le(&uw, (uint16_t)(8u + 3u * 12u));
    w_u32_le(&uw, 3u);
    w_bytes(&uw, "rdpdr\0\0\0", 8u);   w_u32_le(&uw, 0x80800000u);
    w_bytes(&uw, "cliprdr\0", 8u);     w_u32_le(&uw, 0xC0A00000u);
    w_bytes(&uw, "drdynvc\0", 8u);     w_u32_le(&uw, 0xC0800000u);

    if (uw.overflow) {
        return K93_RDP_ERR_BUFFER_TOO_SMALL;
    }

    /* 2. Wrap Client User Data inside GCC Conference Create Request */
    uint8_t gcc_body[600];
    RDPWriter gw;
    w_init(&gw, gcc_body, sizeof(gcc_body));
    static const uint8_t gcc_hdr[12] = {
        0x00u, 0x08u, 0x00u, 0x10u, 0x00u, 0x01u, 0xC0u, 0x00u,
        0x44u, 0x75u, 0x63u, 0x61u /* "Duca" */
    };
    w_bytes(&gw, gcc_hdr, sizeof(gcc_hdr));
    w_per_len(&gw, uw.pos);
    w_bytes(&gw, udata, uw.pos);

    uint8_t gcc_full[640];
    RDPWriter fw;
    w_init(&fw, gcc_full, sizeof(gcc_full));
    static const uint8_t t124_key[7] = {
        0x00u, 0x05u, 0x00u, 0x14u, 0x7Cu, 0x00u, 0x01u
    };
    w_bytes(&fw, t124_key, sizeof(t124_key));
    w_per_len(&fw, gw.pos);
    w_bytes(&fw, gcc_body, gw.pos);

    if (gw.overflow || fw.overflow) {
        return K93_RDP_ERR_BUFFER_TOO_SMALL;
    }

    /* 3. Build MCS Connect-Initial BER APPLICATION 101 (0x7F 0x65) */
    uint8_t mcs_inner[900];
    RDPWriter mw;
    w_init(&mw, mcs_inner, sizeof(mcs_inner));
    /* callingDomainSelector */
    w_u8(&mw, 0x04u); w_u8(&mw, 0x01u); w_u8(&mw, 0x01u);
    /* calledDomainSelector */
    w_u8(&mw, 0x04u); w_u8(&mw, 0x01u); w_u8(&mw, 0x01u);
    /* upwardFlag = TRUE */
    w_u8(&mw, 0x01u); w_u8(&mw, 0x01u); w_u8(&mw, 0xFFu);
    /* target / minimum / maximum DomainParameters */
    w_ber_domain_params(&mw, 34u, 2u, 0u, 65535u);
    w_ber_domain_params(&mw, 1u, 1u, 1u, 1056u);
    w_ber_domain_params(&mw, 65535u, 64535u, 65535u, 65535u);
    /* userData OCTET STRING */
    w_der_tag_len(&mw, 0x04u, fw.pos);
    w_bytes(&mw, gcc_full, fw.pos);

    if (mw.overflow) {
        return K93_RDP_ERR_BUFFER_TOO_SMALL;
    }

    uint8_t mcs_full[960];
    RDPWriter ow;
    w_init(&ow, mcs_full, sizeof(mcs_full));
    w_u8(&ow, 0x7Fu);
    w_der_tag_len(&ow, 0x65u, mw.pos);
    w_bytes(&ow, mcs_inner, mw.pos);
    if (ow.overflow) {
        return K93_RDP_ERR_BUFFER_TOO_SMALL;
    }

    return k93_rdp_x224_wrap_data(mcs_full, ow.pos, out, out_cap, out_len);
}

int k93_rdp_mcs_parse_connect_response(const uint8_t *mcs_payload,
                                       size_t mcs_len,
                                       K93RDPMCSConnectInfo *out_info) {
    if (!mcs_payload || !out_info) {
        return K93_RDP_ERR_INVALID_ARG;
    }
    memset(out_info, 0, sizeof(*out_info));
    out_info->io_channel_id = 1003u;

    if (mcs_len < 6u || mcs_payload[0] != 0x7Fu || mcs_payload[1] != 0x66u) {
        return K93_RDP_ERR_PROTOCOL;
    }

    RDPReader r;
    r_init(&r, mcs_payload + 1u, mcs_len - 1u);
    uint8_t tag = 0u;
    const uint8_t *body = NULL;
    size_t body_len = 0u;
    if (!r_der_tlv(&r, &tag, &body, &body_len) || tag != 0x66u) {
        return K93_RDP_ERR_PROTOCOL;
    }

    RDPReader br;
    r_init(&br, body, body_len);

    /* result (ENUMERATED 0x0A) */
    const uint8_t *val = NULL;
    size_t vlen = 0u;
    if (!r_der_tlv(&br, &tag, &val, &vlen) || tag != 0x0Au || vlen != 1u || val[0] != 0x00u) {
        return K93_RDP_ERR_PROTOCOL;
    }
    /* calledConnectId (INTEGER 0x02) */
    if (!r_der_tlv(&br, &tag, &val, &vlen) || tag != 0x02u) {
        return K93_RDP_ERR_PROTOCOL;
    }
    /* domainParameters (SEQUENCE 0x30) */
    if (!r_der_tlv(&br, &tag, &val, &vlen) || tag != 0x30u) {
        return K93_RDP_ERR_PROTOCOL;
    }
    /* userData (OCTET STRING 0x04) */
    const uint8_t *ud = NULL;
    size_t ud_len = 0u;
    if (!r_der_tlv(&br, &tag, &ud, &ud_len) || tag != 0x04u) {
        return K93_RDP_ERR_PROTOCOL;
    }

    /* Locate "McDn" (0x4D 0x63 0x44 0x6E) GCC Conference Create Response marker */
    size_t mcdn_pos = SIZE_MAX;
    for (size_t i = 0u; i + 4u <= ud_len; i++) {
        if (ud[i] == 0x4Du && ud[i + 1u] == 0x63u &&
            ud[i + 2u] == 0x44u && ud[i + 3u] == 0x6Eu) {
            mcdn_pos = i + 4u;
            break;
        }
    }
    if (mcdn_pos == SIZE_MAX || mcdn_pos >= ud_len) {
        return K93_RDP_ERR_PROTOCOL;
    }

    RDPReader gr;
    r_init(&gr, ud + mcdn_pos, ud_len - mcdn_pos);
    size_t blocks_len = 0u;
    if (!r_per_len(&gr, &blocks_len) || blocks_len > r_rem(&gr)) {
        return K93_RDP_ERR_BOUNDS;
    }

    const uint8_t *bptr = NULL;
    if (!r_slice(&gr, blocks_len, &bptr)) {
        return K93_RDP_ERR_BOUNDS;
    }

    RDPReader sr;
    r_init(&sr, bptr, blocks_len);
    while (r_rem(&sr) >= 4u) {
        uint16_t btype = 0u, blen = 0u;
        if (!r_u16_le(&sr, &btype) || !r_u16_le(&sr, &blen)) {
            return K93_RDP_ERR_TRUNCATED;
        }
        if (blen < 4u || (size_t)(blen - 4u) > r_rem(&sr)) {
            return K93_RDP_ERR_BOUNDS;
        }
        const uint8_t *bdata = NULL;
        (void)r_slice(&sr, (size_t)(blen - 4u), &bdata);
        RDPReader dr;
        r_init(&dr, bdata, (size_t)(blen - 4u));

        if (btype == K93_RDP_SC_CORE) {
            (void)r_u32_le(&dr, &out_info->server_rdp_version);
            if (r_rem(&dr) >= 4u) {
                (void)r_u32_le(&dr, &out_info->server_selected_protocol);
            }
        } else if (btype == K93_RDP_SC_SECURITY) {
            (void)r_u32_le(&dr, &out_info->encryption_method);
            (void)r_u32_le(&dr, &out_info->encryption_level);
        } else if (btype == K93_RDP_SC_NET) {
            uint16_t io_id = 0u, ch_cnt = 0u;
            if (!r_u16_le(&dr, &io_id) || !r_u16_le(&dr, &ch_cnt)) {
                return K93_RDP_ERR_TRUNCATED;
            }
            out_info->io_channel_id = io_id;
            if (ch_cnt > K93_RDP_MAX_STATIC_CHANNELS) {
                ch_cnt = K93_RDP_MAX_STATIC_CHANNELS;
            }
            out_info->channel_count = 0u;
            for (uint16_t i = 0u; i < ch_cnt && r_rem(&dr) >= 2u; i++) {
                uint16_t cid = 0u;
                (void)r_u16_le(&dr, &cid);
                out_info->channel_ids[out_info->channel_count++] = cid;
            }
        }
    }

    return K93_RDP_OK;
}

int k93_rdp_mcs_build_erect_domain(uint8_t *out, size_t out_cap, size_t *out_len) {
    static const uint8_t pdu[5] = { K93_RDP_MCS_ERECT_DOMAIN, 0x01u, 0x00u, 0x01u, 0x00u };
    return k93_rdp_x224_wrap_data(pdu, sizeof(pdu), out, out_cap, out_len);
}

int k93_rdp_mcs_build_attach_user(uint8_t *out, size_t out_cap, size_t *out_len) {
    static const uint8_t pdu[1] = { K93_RDP_MCS_ATTACH_REQ };
    return k93_rdp_x224_wrap_data(pdu, sizeof(pdu), out, out_cap, out_len);
}

int k93_rdp_mcs_parse_attach_user_confirm(const uint8_t *mcs_payload,
                                          size_t mcs_len,
                                          uint16_t *out_user_id) {
    if (!mcs_payload || !out_user_id) {
        return K93_RDP_ERR_INVALID_ARG;
    }
    if (mcs_len < 4u) {
        return K93_RDP_ERR_TRUNCATED;
    }
    if ((mcs_payload[0] & 0xFCu) != 0x2Cu) { /* DomainMCSPDU choice 11 = AttachUserConfirm */
        return K93_RDP_ERR_PROTOCOL;
    }
    if (mcs_payload[1] != 0x00u) {
        return K93_RDP_ERR_PROTOCOL;
    }
    uint16_t init_id = (uint16_t)(((uint16_t)mcs_payload[2] << 8) | mcs_payload[3]);
    if (init_id > 65535u - 1001u) {
        return K93_RDP_ERR_OVERFLOW;
    }
    *out_user_id = (uint16_t)(init_id + 1001u);
    return K93_RDP_OK;
}

int k93_rdp_mcs_build_channel_join(uint16_t user_id,
                                   uint16_t channel_id,
                                   uint8_t *out,
                                   size_t out_cap,
                                   size_t *out_len) {
    if (user_id < 1001u) {
        return K93_RDP_ERR_INVALID_ARG;
    }
    uint16_t rel_user = (uint16_t)(user_id - 1001u);
    uint8_t pdu[5];
    pdu[0] = K93_RDP_MCS_JOIN_REQ;
    pdu[1] = (uint8_t)(rel_user >> 8);
    pdu[2] = (uint8_t)(rel_user & 0xFFu);
    pdu[3] = (uint8_t)(channel_id >> 8);
    pdu[4] = (uint8_t)(channel_id & 0xFFu);
    return k93_rdp_x224_wrap_data(pdu, sizeof(pdu), out, out_cap, out_len);
}

int k93_rdp_mcs_parse_channel_join_confirm(const uint8_t *mcs_payload,
                                           size_t mcs_len,
                                           uint16_t *out_channel_id) {
    if (!mcs_payload || !out_channel_id) {
        return K93_RDP_ERR_INVALID_ARG;
    }
    if (mcs_len < 6u) {
        return K93_RDP_ERR_TRUNCATED;
    }
    if ((mcs_payload[0] & 0xFCu) != K93_RDP_MCS_JOIN_CONF_BASE) {
        return K93_RDP_ERR_PROTOCOL;
    }
    if (mcs_payload[1] != 0x00u) {
        return K93_RDP_ERR_PROTOCOL;
    }
    if ((mcs_payload[0] & 0x02u) != 0u && mcs_len >= 8u) {
        *out_channel_id = (uint16_t)(((uint16_t)mcs_payload[6] << 8) | mcs_payload[7]);
    } else {
        *out_channel_id = (uint16_t)(((uint16_t)mcs_payload[4] << 8) | mcs_payload[5]);
    }
    return K93_RDP_OK;
}

int k93_rdp_mcs_wrap_send_data(uint16_t user_id,
                               uint16_t channel_id,
                               const uint8_t *data,
                               size_t data_len,
                               uint8_t *out,
                               size_t out_cap,
                               size_t *out_len) {
    if (user_id < 1001u || (!data && data_len > 0u) || !out || !out_len) {
        return K93_RDP_ERR_INVALID_ARG;
    }
    if (data_len >= 0x4000u) {
        return K93_RDP_ERR_OVERFLOW;
    }
    size_t per_len_bytes = (data_len < 0x80u) ? 1u : 2u;
    size_t mcs_hdr_len = 6u + per_len_bytes;
    size_t total = 0u;
    if (!k93_rdp_add_size(7u + mcs_hdr_len, data_len, &total) || total > K93_RDP_MAX_TPKT_LEN) {
        return K93_RDP_ERR_OVERFLOW;
    }
    if (total > out_cap) {
        return K93_RDP_ERR_BUFFER_TOO_SMALL;
    }

    uint16_t rel_user = (uint16_t)(user_id - 1001u);
    RDPWriter w;
    w_init(&w, out, out_cap);
    /* TPKT + X.224 DT */
    w_u8(&w, K93_RDP_TPKT_VERSION);
    w_u8(&w, 0x00u);
    w_u16_be(&w, (uint16_t)total);
    w_u8(&w, 0x02u);
    w_u8(&w, K93_RDP_X224_DT);
    w_u8(&w, 0x80u);
    /* MCS SendDataRequest */
    w_u8(&w, K93_RDP_MCS_SEND_DATA_REQ);
    w_u16_be(&w, rel_user);
    w_u16_be(&w, channel_id);
    w_u8(&w, 0x70u); /* high priority, begin|end */
    w_per_len(&w, data_len);
    w_bytes(&w, data, data_len);

    if (w.overflow) {
        return K93_RDP_ERR_BUFFER_TOO_SMALL;
    }
    *out_len = w.pos;
    return K93_RDP_OK;
}

int k93_rdp_mcs_parse_send_data_ind(const uint8_t *mcs_payload,
                                    size_t mcs_len,
                                    uint16_t *out_initiator,
                                    uint16_t *out_channel_id,
                                    const uint8_t **out_data,
                                    size_t *out_data_len) {
    if (!mcs_payload || !out_data || !out_data_len) {
        return K93_RDP_ERR_INVALID_ARG;
    }
    RDPReader r;
    r_init(&r, mcs_payload, mcs_len);
    uint8_t opcode = 0u, flags = 0u;
    uint16_t init_rel = 0u, ch_id = 0u;
    if (!r_u8(&r, &opcode)) {
        return K93_RDP_ERR_TRUNCATED;
    }
    if ((opcode & 0xFCu) == K93_RDP_MCS_DISCONNECT) {
        return K93_RDP_ERR_CLOSED;
    }
    if ((opcode & 0xFCu) != K93_RDP_MCS_SEND_DATA_IND) {
        return K93_RDP_ERR_PROTOCOL;
    }
    if (!r_u16_be(&r, &init_rel) || !r_u16_be(&r, &ch_id) || !r_u8(&r, &flags)) {
        return K93_RDP_ERR_TRUNCATED;
    }
    size_t dlen = 0u;
    if (!r_per_len(&r, &dlen) || dlen > r_rem(&r)) {
        return K93_RDP_ERR_BOUNDS;
    }
    if (out_initiator) {
        *out_initiator = (uint16_t)(init_rel + 1001u);
    }
    if (out_channel_id) {
        *out_channel_id = ch_id;
    }
    *out_data = r.buf + r.pos;
    *out_data_len = dlen;
    return K93_RDP_OK;
}

/* =========================================================================
 * Client Info, DemandActive & ConfirmActive Capability PDUs
 * ========================================================================= */

int k93_rdp_build_client_info_pdu(const char *domain,
                                  const char *username,
                                  const char *password,
                                  bool include_credentials,
                                  uint8_t *out,
                                  size_t out_cap,
                                  size_t *out_len) {
    if (!out || !out_len) {
        return K93_RDP_ERR_INVALID_ARG;
    }
    const char *dom = (include_credentials && domain) ? domain : "";
    const char *usr = (include_credentials && username) ? username : "";
    const char *pwd = (include_credentials && password) ? password : "";

    uint8_t dom_u16[128], usr_u16[128], pwd_u16[256];
    size_t dom_len = 0u, usr_len = 0u, pwd_len = 0u;
    int rc = k93_rdp_utf8_to_utf16le(dom, strlen(dom), false, dom_u16, sizeof(dom_u16), &dom_len);
    if (rc == K93_RDP_OK) {
        rc = k93_rdp_utf8_to_utf16le(usr, strlen(usr), false, usr_u16, sizeof(usr_u16), &usr_len);
    }
    if (rc == K93_RDP_OK) {
        rc = k93_rdp_utf8_to_utf16le(pwd, strlen(pwd), false, pwd_u16, sizeof(pwd_u16), &pwd_len);
    }
    if (rc != K93_RDP_OK) {
        k93_rdp_secure_zero(pwd_u16, sizeof(pwd_u16));
        return rc;
    }

    uint32_t info_flags = 0x00000001u /* INFO_MOUSE */ |
                          0x00000002u /* INFO_DISABLECTRLALTDEL */ |
                          0x00000010u /* INFO_UNICODE */ |
                          0x00000020u /* INFO_MAXIMIZESHELL */ |
                          0x00000040u /* INFO_LOGONNOTIFY */;
    if (include_credentials && pwd_len > 0u) {
        info_flags |= 0x00000008u; /* INFO_AUTOLOGON */
    }

    RDPWriter w;
    w_init(&w, out, out_cap);
    /* TS_SECURITY_HEADER (4 bytes) */
    w_u16_le(&w, K93_RDP_SEC_INFO_PKT);
    w_u16_le(&w, 0u);
    /* TS_INFO_PACKET */
    w_u32_le(&w, 0u); /* CodePage */
    w_u32_le(&w, info_flags);
    w_u16_le(&w, (uint16_t)dom_len);
    w_u16_le(&w, (uint16_t)usr_len);
    w_u16_le(&w, (uint16_t)pwd_len);
    w_u16_le(&w, 0u); /* cbAlternateShell */
    w_u16_le(&w, 0u); /* cbWorkingDir */
    w_bytes(&w, dom_u16, dom_len); w_u16_le(&w, 0u);
    w_bytes(&w, usr_u16, usr_len); w_u16_le(&w, 0u);
    w_bytes(&w, pwd_u16, pwd_len); w_u16_le(&w, 0u);
    w_u16_le(&w, 0u); /* AlternateShell NUL */
    w_u16_le(&w, 0u); /* WorkingDir NUL */
    /* TS_EXTENDED_INFO_PACKET (minimal) */
    w_u16_le(&w, 2u); /* AF_INET */
    w_u16_le(&w, 2u); /* cbClientAddress = NUL */
    w_u16_le(&w, 0u);
    w_u16_le(&w, 2u); /* cbClientDir = NUL */
    w_u16_le(&w, 0u);
    w_zeros(&w, 172u); /* clientTimeZone */
    w_u32_le(&w, 0u);  /* clientSessionId */
    w_u32_le(&w, 0x00000001u | 0x00000080u); /* DISABLE_WALLPAPER | ALLOW_FONT_SMOOTHING */

    k93_rdp_secure_zero(pwd_u16, sizeof(pwd_u16));
    if (w.overflow) {
        k93_rdp_secure_zero(out, out_cap);
        return K93_RDP_ERR_BUFFER_TOO_SMALL;
    }
    *out_len = w.pos;
    return K93_RDP_OK;
}

int k93_rdp_parse_demand_active_pdu(const uint8_t *pdu,
                                    size_t pdu_len,
                                    uint32_t *out_share_id) {
    if (!pdu || !out_share_id) {
        return K93_RDP_ERR_INVALID_ARG;
    }
    RDPReader r;
    r_init(&r, pdu, pdu_len);
    uint16_t total_len = 0u, pdu_type = 0u, pdu_src = 0u;
    uint32_t share_id = 0u;
    uint16_t len_src_desc = 0u, len_comb_caps = 0u;
    if (!r_u16_le(&r, &total_len) || !r_u16_le(&r, &pdu_type) || !r_u16_le(&r, &pdu_src)) {
        return K93_RDP_ERR_TRUNCATED;
    }
    if ((pdu_type & 0x000Fu) != (K93_RDP_PDUTYPE_DEMANDACTIVE & 0x000Fu)) {
        return K93_RDP_ERR_PROTOCOL;
    }
    if (!r_u32_le(&r, &share_id) || !r_u16_le(&r, &len_src_desc) || !r_u16_le(&r, &len_comb_caps)) {
        return K93_RDP_ERR_TRUNCATED;
    }
    if (!r_skip(&r, len_src_desc) || r_rem(&r) < len_comb_caps) {
        return K93_RDP_ERR_BOUNDS;
    }
    *out_share_id = share_id;
    return K93_RDP_OK;
}

int k93_rdp_build_confirm_active_pdu(uint32_t share_id,
                                     uint16_t user_id,
                                     uint16_t width,
                                     uint16_t height,
                                     uint8_t *out,
                                     size_t out_cap,
                                     size_t *out_len) {
    if (!out || !out_len) {
        return K93_RDP_ERR_INVALID_ARG;
    }
    width = rdp_clamp_dim(width, K93_DESK_DEFAULT_WIDTH);
    height = rdp_clamp_dim(height, K93_DESK_DEFAULT_HEIGHT);

    uint8_t caps[512];
    RDPWriter cw;
    w_init(&cw, caps, sizeof(caps));

    uint16_t cap_count = 8u;
    w_u16_le(&cw, cap_count);
    w_u16_le(&cw, 0u); /* pad2Octets */

    /* 1. CAPSTYPE_GENERAL (0x0001, 24 bytes) */
    w_u16_le(&cw, 0x0001u); w_u16_le(&cw, 24u);
    w_u16_le(&cw, 0x0002u); /* OSMAJORTYPE_MACINTOSH / UNIX */
    w_u16_le(&cw, 0x0000u);
    w_u16_le(&cw, 0x0200u); /* protocolVersion */
    w_u16_le(&cw, 0u);      /* pad */
    w_u16_le(&cw, 0u);      /* generalCompressionTypes */
    /* FASTPATH_OUTPUT_SUPPORTED (0x0001) | LONG_CREDENTIALS (0x0004) | NO_BITMAP_COMP_HDR (0x0400) */
    w_u16_le(&cw, 0x0405u);
    w_u16_le(&cw, 0u);      /* updateCapabilityFlag */
    w_u16_le(&cw, 0u);      /* remoteUnshareFlag */
    w_u16_le(&cw, 0u);      /* generalCompressionLevel */
    w_u8(&cw, 1u);          /* refreshRectSupport */
    w_u8(&cw, 1u);          /* suppressOutputSupport */

    /* 2. CAPSTYPE_BITMAP (0x0002, 28 bytes) - exact 1024x768 1x */
    w_u16_le(&cw, 0x0002u); w_u16_le(&cw, 28u);
    w_u16_le(&cw, 32u);     /* preferredBitsPerPixel */
    w_u16_le(&cw, 1u);      /* receive1BitPerPixel */
    w_u16_le(&cw, 1u);      /* receive4BitsPerPixel */
    w_u16_le(&cw, 1u);      /* receive8BitsPerPixel */
    w_u16_le(&cw, width);
    w_u16_le(&cw, height);
    w_u16_le(&cw, 0u);      /* pad */
    w_u16_le(&cw, 1u);      /* desktopResizeFlag */
    w_u16_le(&cw, 1u);      /* bitmapCompressionFlag */
    w_u8(&cw, 0u);          /* highColorFlags */
    w_u8(&cw, 0x02u);       /* drawingFlags: DYNAMIC_DST_COLOR_FIDELITY */
    w_u16_le(&cw, 1u);      /* multipleRectangleSupport */
    w_u16_le(&cw, 0u);      /* pad */

    /* 3. CAPSTYPE_ORDER (0x0003, 88 bytes) */
    w_u16_le(&cw, 0x0003u); w_u16_le(&cw, 88u);
    w_zeros(&cw, 16u);      /* terminalDescriptor */
    w_u32_le(&cw, 0u);      /* pad */
    w_u16_le(&cw, 1u);      /* desktopSaveXGranularity */
    w_u16_le(&cw, 20u);     /* desktopSaveYGranularity */
    w_u16_le(&cw, 0u);      /* pad */
    w_u16_le(&cw, 1u);      /* maximumOrderLevel */
    w_u16_le(&cw, 0u);      /* numberFonts */
    w_u16_le(&cw, 0x0022u); /* NEGOTIATEORDERSUPPORT | ZEROBOUNDSDELTASSUPPORT */
    w_zeros(&cw, 32u);      /* orderSupport (all primary orders off -> clean bitmap/GFX path) */
    w_u16_le(&cw, 0u);      /* textFlags */
    w_u16_le(&cw, 0u);      /* orderSupportExFlags */
    w_u32_le(&cw, 0u);      /* pad */
    w_u32_le(&cw, 0u);      /* desktopSaveSize */
    w_u16_le(&cw, 0u);      /* pad */
    w_u16_le(&cw, 0u);      /* pad */
    w_u16_le(&cw, 1252u);   /* textANSICodePage */
    w_u16_le(&cw, 0u);      /* pad */

    /* 4. CAPSTYPE_POINTER (0x0008, 10 bytes) */
    w_u16_le(&cw, 0x0008u); w_u16_le(&cw, 10u);
    w_u16_le(&cw, 1u);      /* colorPointerFlag */
    w_u16_le(&cw, 20u);     /* colorPointerCacheSize */
    w_u16_le(&cw, 20u);     /* pointerCacheSize */

    /* 5. CAPSTYPE_SHARE (0x0009, 8 bytes) */
    w_u16_le(&cw, 0x0009u); w_u16_le(&cw, 8u);
    w_u16_le(&cw, 0u);
    w_u16_le(&cw, 0u);

    /* 6. CAPSTYPE_INPUT (0x000D, 88 bytes) */
    w_u16_le(&cw, 0x000Du); w_u16_le(&cw, 88u);
    /* SCANCODES | MOUSEX | FASTPATH_INPUT | UNICODE | FASTPATH_INPUT2 */
    w_u16_le(&cw, 0x003Du);
    w_u16_le(&cw, 0u);      /* pad */
    w_u32_le(&cw, 0x00000409u);
    w_u32_le(&cw, 4u);
    w_u32_le(&cw, 0u);
    w_u32_le(&cw, 12u);
    w_zeros(&cw, 64u);

    /* 7. CAPSTYPE_VIRTUALCHANNEL (0x0014, 8 bytes) */
    w_u16_le(&cw, 0x0014u); w_u16_le(&cw, 8u);
    w_u32_le(&cw, 0u);      /* VCCAPS_NO_COMPR */

    /* 8. CAPSTYPE_SURFACE_COMMANDS (0x001C, 12 bytes) */
    w_u16_le(&cw, 0x001Cu); w_u16_le(&cw, 12u);
    w_u32_le(&cw, 0x00000052u); /* SETSURFACEBITS | FRAMEMARKER | STREAMSURFACEBITS */
    w_u32_le(&cw, 0u);

    if (cw.overflow) {
        return K93_RDP_ERR_BUFFER_TOO_SMALL;
    }

    static const char src_desc[] = "MSTSC";
    uint16_t src_desc_len = (uint16_t)(sizeof(src_desc)); /* includes NUL */
    size_t total = 6u + 4u + 2u + 2u + 2u + src_desc_len + cw.pos;
    if (total > out_cap || total > 65535u) {
        return K93_RDP_ERR_BUFFER_TOO_SMALL;
    }

    RDPWriter w;
    w_init(&w, out, out_cap);
    /* ShareControlHeader */
    w_u16_le(&w, (uint16_t)total);
    w_u16_le(&w, K93_RDP_PDUTYPE_CONFIRMACTIVE);
    w_u16_le(&w, user_id);
    /* ConfirmActivePduData */
    w_u32_le(&w, share_id);
    w_u16_le(&w, 0x03EAu); /* originatorId */
    w_u16_le(&w, src_desc_len);
    w_u16_le(&w, (uint16_t)cw.pos);
    w_bytes(&w, src_desc, src_desc_len);
    w_bytes(&w, caps, cw.pos);

    if (w.overflow) {
        return K93_RDP_ERR_BUFFER_TOO_SMALL;
    }
    *out_len = w.pos;
    return K93_RDP_OK;
}

static int rdp_build_share_data_pdu(uint32_t share_id,
                                    uint16_t user_id,
                                    uint8_t pdu_type2,
                                    const uint8_t *body,
                                    size_t body_len,
                                    uint8_t *out,
                                    size_t out_cap,
                                    size_t *out_len) {
    size_t total = 0u;
    if (!k93_rdp_add_size(18u, body_len, &total) || total > 65535u) {
        return K93_RDP_ERR_OVERFLOW;
    }
    if (total > out_cap) {
        return K93_RDP_ERR_BUFFER_TOO_SMALL;
    }
    RDPWriter w;
    w_init(&w, out, out_cap);
    w_u16_le(&w, (uint16_t)total);
    w_u16_le(&w, K93_RDP_PDUTYPE_DATAPDU);
    w_u16_le(&w, user_id);
    w_u32_le(&w, share_id);
    w_u8(&w, 0u);  /* pad1 */
    w_u8(&w, 1u);  /* STREAM_LOW */
    w_u16_le(&w, (uint16_t)body_len);
    w_u8(&w, pdu_type2);
    w_u8(&w, 0u);  /* compressedType */
    w_u16_le(&w, 0u); /* compressedLength */
    if (body_len > 0u && body) {
        w_bytes(&w, body, body_len);
    }
    if (w.overflow) {
        return K93_RDP_ERR_BUFFER_TOO_SMALL;
    }
    *out_len = w.pos;
    return K93_RDP_OK;
}

/* =========================================================================
 * Fast-Path Output Header & Bitmap (Uncompressed + Interleaved RLE)
 * ========================================================================= */

int k93_rdp_fastpath_parse_header(const uint8_t *buf,
                                  size_t buf_len,
                                  K93RDPFastPathHeader *out_hdr) {
    if (!buf || !out_hdr) {
        return K93_RDP_ERR_INVALID_ARG;
    }
    memset(out_hdr, 0, sizeof(*out_hdr));
    if (buf_len < 2u) {
        return K93_RDP_ERR_TRUNCATED;
    }

    uint8_t hdr = buf[0];
    uint8_t action = (uint8_t)(hdr & 0x03u);
    if (action != 0x00u) {
        return K93_RDP_ERR_PROTOCOL;
    }
    uint8_t flags = (uint8_t)((hdr >> 6) & 0x03u);

    size_t hdr_len = 2u;
    size_t total_len = 0u;
    if ((buf[1] & 0x80u) != 0u) {
        if (buf_len < 3u) {
            return K93_RDP_ERR_TRUNCATED;
        }
        hdr_len = 3u;
        total_len = (((size_t)(buf[1] & 0x7Fu)) << 8) | (size_t)buf[2];
    } else {
        total_len = (size_t)buf[1];
    }

    if (total_len < hdr_len) {
        return K93_RDP_ERR_PROTOCOL;
    }
    if (total_len > buf_len) {
        return K93_RDP_ERR_TRUNCATED;
    }

    out_hdr->action = action;
    out_hdr->flags = flags;
    out_hdr->header_len = hdr_len;
    out_hdr->total_len = total_len;
    out_hdr->payload = buf + hdr_len;
    out_hdr->payload_len = total_len - hdr_len;
    return K93_RDP_OK;
}

static void rdp_pixel_to_bgra(uint32_t raw_pel, uint16_t bpp, uint8_t out_bgra[4]) {
    if (bpp == 15u) {
        uint8_t r = (uint8_t)(((raw_pel >> 10) & 0x1Fu) * 255u / 31u);
        uint8_t g = (uint8_t)(((raw_pel >> 5) & 0x1Fu) * 255u / 31u);
        uint8_t b = (uint8_t)((raw_pel & 0x1Fu) * 255u / 31u);
        out_bgra[0] = b; out_bgra[1] = g; out_bgra[2] = r; out_bgra[3] = 0xFFu;
    } else if (bpp == 16u) {
        uint8_t r = (uint8_t)(((raw_pel >> 11) & 0x1Fu) * 255u / 31u);
        uint8_t g = (uint8_t)(((raw_pel >> 5) & 0x3Fu) * 255u / 63u);
        uint8_t b = (uint8_t)((raw_pel & 0x1Fu) * 255u / 31u);
        out_bgra[0] = b; out_bgra[1] = g; out_bgra[2] = r; out_bgra[3] = 0xFFu;
    } else if (bpp == 24u) {
        out_bgra[0] = (uint8_t)(raw_pel & 0xFFu);         /* B */
        out_bgra[1] = (uint8_t)((raw_pel >> 8) & 0xFFu);  /* G */
        out_bgra[2] = (uint8_t)((raw_pel >> 16) & 0xFFu); /* R */
        out_bgra[3] = 0xFFu;
    } else {
        out_bgra[0] = (uint8_t)(raw_pel & 0xFFu);
        out_bgra[1] = (uint8_t)((raw_pel >> 8) & 0xFFu);
        out_bgra[2] = (uint8_t)((raw_pel >> 16) & 0xFFu);
        out_bgra[3] = 0xFFu;
    }
}

static bool rdp_read_pixel(RDPReader *r, uint16_t bpp, uint32_t *out_pel) {
    if (bpp == 15u || bpp == 16u) {
        uint16_t v = 0u;
        if (!r_u16_le(r, &v)) return false;
        *out_pel = (uint32_t)v;
        return true;
    }
    if (bpp == 24u) {
        uint8_t b = 0u, g = 0u, red = 0u;
        if (!r_u8(r, &b) || !r_u8(r, &g) || !r_u8(r, &red)) return false;
        *out_pel = (uint32_t)b | ((uint32_t)g << 8) | ((uint32_t)red << 16);
        return true;
    }
    if (bpp == 32u) {
        return r_u32_le(r, out_pel);
    }
    return false;
}

int k93_rdp_bitmap_raw_to_bgra(const uint8_t *src,
                               size_t src_len,
                               uint16_t width,
                               uint16_t height,
                               uint16_t bpp,
                               uint8_t *dst_bgra,
                               size_t dst_cap) {
    if (!src || !dst_bgra || width == 0u || height == 0u ||
        width > K93_RDP_MAX_FRAME_W || height > K93_RDP_MAX_FRAME_H) {
        return K93_RDP_ERR_INVALID_ARG;
    }
    size_t src_bpp_bytes = 0u;
    if (bpp == 15u || bpp == 16u) src_bpp_bytes = 2u;
    else if (bpp == 24u) src_bpp_bytes = 3u;
    else if (bpp == 32u) src_bpp_bytes = 4u;
    else return K93_RDP_ERR_UNSUPPORTED;

    size_t pixels = 0u, dst_need = 0u, src_need = 0u;
    if (!k93_rdp_mul_size(width, height, &pixels) ||
        !k93_rdp_mul_size(pixels, 4u, &dst_need) ||
        !k93_rdp_mul_size(pixels, src_bpp_bytes, &src_need)) {
        return K93_RDP_ERR_OVERFLOW;
    }
    if (dst_need > dst_cap) {
        return K93_RDP_ERR_BUFFER_TOO_SMALL;
    }
    if (src_need > src_len) {
        return K93_RDP_ERR_TRUNCATED;
    }

    size_t src_stride = (size_t)width * src_bpp_bytes;
    size_t dst_stride = (size_t)width * 4u;

    /* RDP uncompressed bitmaps are stored bottom-up -> flip to top-down BGRA8888 */
    for (uint16_t row = 0u; row < height; row++) {
        const uint8_t *srow = src + (size_t)row * src_stride;
        uint8_t *drow = dst_bgra + (size_t)(height - 1u - row) * dst_stride;
        RDPReader rr;
        r_init(&rr, srow, src_stride);
        for (uint16_t col = 0u; col < width; col++) {
            uint32_t pel = 0u;
            if (!rdp_read_pixel(&rr, bpp, &pel)) {
                return K93_RDP_ERR_TRUNCATED;
            }
            rdp_pixel_to_bgra(pel, bpp, drow + (size_t)col * 4u);
        }
    }
    return K93_RDP_OK;
}

typedef struct RDPRLEState {
    uint16_t width;
    uint16_t height;
    uint16_t bpp;
    uint32_t row;
    uint32_t col;
    uint32_t *prev_row;
    uint32_t *cur_row;
    uint8_t  *dst_bgra;
} RDPRLEState;

static bool rle_emit_pixel(RDPRLEState *st, uint32_t raw_pel) {
    if (st->row >= st->height) {
        return false;
    }
    st->cur_row[st->col] = raw_pel;
    size_t dst_row = (size_t)(st->height - 1u - st->row);
    uint8_t *out = st->dst_bgra + (dst_row * (size_t)st->width + (size_t)st->col) * 4u;
    rdp_pixel_to_bgra(raw_pel, st->bpp, out);

    st->col++;
    if (st->col >= st->width) {
        st->col = 0u;
        st->row++;
        uint32_t *tmp = st->prev_row;
        st->prev_row = st->cur_row;
        st->cur_row = tmp;
    }
    return true;
}

static uint32_t rle_prev_pixel(const RDPRLEState *st) {
    if (st->row == 0u || st->col >= st->width) {
        return 0u;
    }
    return st->prev_row[st->col];
}

int k93_rdp_rle_decompress_bgra(const uint8_t *src,
                                size_t src_len,
                                uint16_t width,
                                uint16_t height,
                                uint16_t bpp,
                                bool has_comp_hdr,
                                uint8_t *dst_bgra,
                                size_t dst_cap) {
    if (!src || !dst_bgra || width == 0u || height == 0u ||
        width > K93_RDP_MAX_FRAME_W || height > K93_RDP_MAX_FRAME_H) {
        return K93_RDP_ERR_INVALID_ARG;
    }
    if (bpp != 15u && bpp != 16u && bpp != 24u && bpp != 32u) {
        return K93_RDP_ERR_UNSUPPORTED;
    }

    size_t total_pixels = 0u, dst_need = 0u;
    if (!k93_rdp_mul_size(width, height, &total_pixels) ||
        !k93_rdp_mul_size(total_pixels, 4u, &dst_need)) {
        return K93_RDP_ERR_OVERFLOW;
    }
    if (dst_need > dst_cap) {
        return K93_RDP_ERR_BUFFER_TOO_SMALL;
    }

    RDPReader r;
    r_init(&r, src, src_len);

    if (has_comp_hdr) {
        uint16_t cb_first = 0u, cb_main = 0u, cb_scan = 0u, cb_uncomp = 0u;
        if (!r_u16_le(&r, &cb_first) || !r_u16_le(&r, &cb_main) ||
            !r_u16_le(&r, &cb_scan) || !r_u16_le(&r, &cb_uncomp)) {
            return K93_RDP_ERR_TRUNCATED;
        }
        if ((size_t)cb_main > r_rem(&r)) {
            return K93_RDP_ERR_BOUNDS;
        }
        r.len = r.pos + (size_t)cb_main;
    }

    uint32_t row_buf_a[K93_RDP_MAX_FRAME_W];
    uint32_t row_buf_b[K93_RDP_MAX_FRAME_W];
    memset(row_buf_a, 0, (size_t)width * sizeof(uint32_t));
    memset(row_buf_b, 0, (size_t)width * sizeof(uint32_t));

    RDPRLEState st;
    st.width = width;
    st.height = height;
    st.bpp = bpp;
    st.row = 0u;
    st.col = 0u;
    st.prev_row = row_buf_a;
    st.cur_row = row_buf_b;
    st.dst_bgra = dst_bgra;

    uint32_t white_pel = (bpp == 15u) ? 0x7FFFu
                       : (bpp == 16u) ? 0xFFFFu
                       : (bpp == 24u) ? 0x00FFFFFFu
                                      : 0xFFFFFFFFu;
    uint32_t fg_pel = white_pel;
    bool insert_fg_pel = false;

    while (r_rem(&r) > 0u && st.row < height) {
        uint8_t code = 0u;
        if (!r_u8(&r, &code)) {
            return K93_RDP_ERR_TRUNCATED;
        }

        uint8_t hi3 = (uint8_t)(code >> 5);
        uint8_t hi4 = (uint8_t)(code >> 4);
        uint32_t run = 0u;

        if (hi3 == 0x00u || code == 0xF0u) {
            /* REGULAR_BG_RUN / MEGA_MEGA_BG_RUN */
            if (code == 0xF0u) {
                uint16_t r16 = 0u;
                if (!r_u16_le(&r, &r16)) return K93_RDP_ERR_TRUNCATED;
                run = r16;
            } else {
                run = (uint32_t)(code & 0x1Fu);
                if (run == 0u) {
                    uint8_t ext = 0u;
                    if (!r_u8(&r, &ext)) return K93_RDP_ERR_TRUNCATED;
                    run = (uint32_t)ext + 32u;
                }
            }
            if (run > 0u && insert_fg_pel) {
                uint32_t pel = rle_prev_pixel(&st) ^ fg_pel;
                if (!rle_emit_pixel(&st, pel)) return K93_RDP_ERR_BOUNDS;
                run--;
            }
            while (run-- > 0u) {
                uint32_t pel = rle_prev_pixel(&st);
                if (!rle_emit_pixel(&st, pel)) return K93_RDP_ERR_BOUNDS;
            }
            insert_fg_pel = true;
            continue;
        }

        insert_fg_pel = false;

        if (hi3 == 0x01u || hi4 == 0x0Cu || code == 0xF1u || code == 0xF6u) {
            /* FG_RUN / LITE_SET_FG_FG_RUN / MEGA_MEGA_FG_RUN / MEGA_MEGA_SET_FG_RUN */
            bool set_fg = (hi4 == 0x0Cu || code == 0xF6u);
            if (code == 0xF1u || code == 0xF6u) {
                uint16_t r16 = 0u;
                if (!r_u16_le(&r, &r16)) return K93_RDP_ERR_TRUNCATED;
                run = r16;
            } else if (hi4 == 0x0Cu) {
                run = (uint32_t)(code & 0x0Fu);
                if (run == 0u) {
                    uint8_t ext = 0u;
                    if (!r_u8(&r, &ext)) return K93_RDP_ERR_TRUNCATED;
                    run = (uint32_t)ext + 16u;
                }
            } else {
                run = (uint32_t)(code & 0x1Fu);
                if (run == 0u) {
                    uint8_t ext = 0u;
                    if (!r_u8(&r, &ext)) return K93_RDP_ERR_TRUNCATED;
                    run = (uint32_t)ext + 32u;
                }
            }
            if (set_fg) {
                if (!rdp_read_pixel(&r, bpp, &fg_pel)) return K93_RDP_ERR_TRUNCATED;
            }
            while (run-- > 0u) {
                uint32_t pel = rle_prev_pixel(&st) ^ fg_pel;
                if (!rle_emit_pixel(&st, pel)) return K93_RDP_ERR_BOUNDS;
            }
        } else if (hi3 == 0x02u || hi4 == 0x0Du || code == 0xF2u || code == 0xF7u) {
            /* FGBG_IMAGE / LITE_SET_FG_FGBG_IMAGE / MEGA variants */
            bool set_fg = (hi4 == 0x0Du || code == 0xF7u);
            if (code == 0xF2u || code == 0xF7u) {
                uint16_t r16 = 0u;
                if (!r_u16_le(&r, &r16)) return K93_RDP_ERR_TRUNCATED;
                run = r16;
            } else if (hi4 == 0x0Du) {
                run = (uint32_t)(code & 0x0Fu);
                if (run == 0u) {
                    uint8_t ext = 0u;
                    if (!r_u8(&r, &ext)) return K93_RDP_ERR_TRUNCATED;
                    run = (uint32_t)ext + 1u;
                } else {
                    run *= 8u;
                }
            } else {
                run = (uint32_t)(code & 0x1Fu);
                if (run == 0u) {
                    uint8_t ext = 0u;
                    if (!r_u8(&r, &ext)) return K93_RDP_ERR_TRUNCATED;
                    run = (uint32_t)ext + 1u;
                } else {
                    run *= 8u;
                }
            }
            if (set_fg) {
                if (!rdp_read_pixel(&r, bpp, &fg_pel)) return K93_RDP_ERR_TRUNCATED;
            }
            while (run > 0u) {
                uint8_t mask = 0u;
                if (!r_u8(&r, &mask)) return K93_RDP_ERR_TRUNCATED;
                for (unsigned bit = 0u; bit < 8u && run > 0u; bit++, run--) {
                    uint32_t base = rle_prev_pixel(&st);
                    uint32_t pel = ((mask & (1u << bit)) != 0u) ? (base ^ fg_pel) : base;
                    if (!rle_emit_pixel(&st, pel)) return K93_RDP_ERR_BOUNDS;
                }
            }
        } else if (hi3 == 0x03u || code == 0xF3u) {
            /* REGULAR_COLOR_RUN / MEGA_MEGA_COLOR_RUN */
            if (code == 0xF3u) {
                uint16_t r16 = 0u;
                if (!r_u16_le(&r, &r16)) return K93_RDP_ERR_TRUNCATED;
                run = r16;
            } else {
                run = (uint32_t)(code & 0x1Fu);
                if (run == 0u) {
                    uint8_t ext = 0u;
                    if (!r_u8(&r, &ext)) return K93_RDP_ERR_TRUNCATED;
                    run = (uint32_t)ext + 32u;
                }
            }
            uint32_t color = 0u;
            if (!rdp_read_pixel(&r, bpp, &color)) return K93_RDP_ERR_TRUNCATED;
            while (run-- > 0u) {
                if (!rle_emit_pixel(&st, color)) return K93_RDP_ERR_BOUNDS;
            }
        } else if (hi3 == 0x04u || code == 0xF4u) {
            /* REGULAR_COLOR_IMAGE / MEGA_MEGA_COLOR_IMAGE */
            if (code == 0xF4u) {
                uint16_t r16 = 0u;
                if (!r_u16_le(&r, &r16)) return K93_RDP_ERR_TRUNCATED;
                run = r16;
            } else {
                run = (uint32_t)(code & 0x1Fu);
                if (run == 0u) {
                    uint8_t ext = 0u;
                    if (!r_u8(&r, &ext)) return K93_RDP_ERR_TRUNCATED;
                    run = (uint32_t)ext + 32u;
                }
            }
            while (run-- > 0u) {
                uint32_t color = 0u;
                if (!rdp_read_pixel(&r, bpp, &color)) return K93_RDP_ERR_TRUNCATED;
                if (!rle_emit_pixel(&st, color)) return K93_RDP_ERR_BOUNDS;
            }
        } else if (hi4 == 0x0Eu || code == 0xF8u) {
            /* LITE_DITHERED_RUN / MEGA_MEGA_DITHERED_RUN */
            if (code == 0xF8u) {
                uint8_t pairs = 0u;
                if (!r_u8(&r, &pairs)) return K93_RDP_ERR_TRUNCATED;
                run = pairs;
            } else {
                run = (uint32_t)(code & 0x0Fu);
                if (run == 0u) {
                    uint8_t ext = 0u;
                    if (!r_u8(&r, &ext)) return K93_RDP_ERR_TRUNCATED;
                    run = (uint32_t)ext + 16u;
                }
            }
            uint32_t pel_a = 0u, pel_b = 0u;
            if (!rdp_read_pixel(&r, bpp, &pel_a) || !rdp_read_pixel(&r, bpp, &pel_b)) {
                return K93_RDP_ERR_TRUNCATED;
            }
            while (run-- > 0u) {
                if (!rle_emit_pixel(&st, pel_a) || !rle_emit_pixel(&st, pel_b)) {
                    return K93_RDP_ERR_BOUNDS;
                }
            }
        } else if (code == 0xF9u || code == 0xFAu) {
            /* SPECIAL_FGBG_1 (0x03) / SPECIAL_FGBG_2 (0x05) */
            uint8_t mask = (code == 0xF9u) ? 0x03u : 0x05u;
            for (unsigned bit = 0u; bit < 8u && st.row < height; bit++) {
                uint32_t base = rle_prev_pixel(&st);
                uint32_t pel = ((mask & (1u << bit)) != 0u) ? (base ^ fg_pel) : base;
                if (!rle_emit_pixel(&st, pel)) return K93_RDP_ERR_BOUNDS;
            }
        } else if (code == 0xFDu) {
            if (!rle_emit_pixel(&st, white_pel)) return K93_RDP_ERR_BOUNDS;
        } else if (code == 0xFEu) {
            if (!rle_emit_pixel(&st, 0u)) return K93_RDP_ERR_BOUNDS;
        } else {
            return K93_RDP_ERR_PROTOCOL;
        }
    }

    if (st.row != height || st.col != 0u) {
        return K93_RDP_ERR_TRUNCATED;
    }
    return K93_RDP_OK;
}

/* =========================================================================
 * MS-RDPEGFX ZGFX Segmented Decompressor (0xE0 SINGLE / 0xE1 MULTIPART)
 * ========================================================================= */

typedef struct ZGFXToken {
    uint8_t  prefix_len;
    uint16_t prefix_val;
    uint8_t  value_bits;
    uint8_t  token_type; /* 0 = literal, 1 = match */
    uint32_t base_val;
} ZGFXToken;

/* MS-RDPEGFX 2.2.1.1.1 Token Table */
static const ZGFXToken k_zgfx_tokens[40] = {
    { 1, 0x000, 8, 0, 0x00 },
    { 5, 0x011, 0, 0, 0x00 }, { 5, 0x012, 0, 0, 0x01 }, { 5, 0x013, 0, 0, 0xFF },
    { 6, 0x028, 0, 0, 0x02 }, { 6, 0x029, 0, 0, 0x03 }, { 6, 0x02A, 0, 0, 0x04 },
    { 6, 0x02B, 0, 0, 0x05 }, { 6, 0x02C, 0, 0, 0x06 }, { 6, 0x02D, 0, 0, 0x07 },
    { 6, 0x02E, 0, 0, 0x08 }, { 6, 0x02F, 0, 0, 0x09 }, { 6, 0x030, 0, 0, 0x0A },
    { 6, 0x031, 0, 0, 0x0B }, { 6, 0x032, 0, 0, 0x3A }, { 6, 0x033, 0, 0, 0x3B },
    { 6, 0x034, 0, 0, 0x3C }, { 6, 0x035, 0, 0, 0x3D }, { 6, 0x036, 0, 0, 0x3E },
    { 6, 0x037, 0, 0, 0x3F }, { 6, 0x038, 0, 0, 0x40 }, { 6, 0x039, 0, 0, 0x80 },
    { 7, 0x074, 0, 0, 0x0C }, { 7, 0x075, 0, 0, 0x38 }, { 7, 0x076, 0, 0, 0x39 },
    { 7, 0x077, 0, 0, 0x66 },
    /* Match tokens (distance) */
    { 5, 0x01E, 5,  1, 0 },
    { 7, 0x07C, 7,  1, 32 },
    { 9, 0x1F4, 9,  1, 160 },
    { 10, 0x3EA, 10, 1, 672 },
    { 12, 0xFAC, 12, 1, 1696 },
    { 12, 0xFAD, 14, 1, 5792 },
    { 12, 0xFAE, 15, 1, 22176 },
    { 12, 0xFAF, 18, 1, 54944 },
    { 12, 0xFB0, 20, 1, 317088 },
    { 12, 0xFB1, 21, 1, 1365664 },
    { 12, 0xFB2, 4,  1, 0 }, /* unused filler, overridden below */
    { 5, 0x01F, 0,  0, 0 },  /* sentinel */
    { 0, 0, 0, 0, 0 },
    { 0, 0, 0, 0, 0 }
};

typedef struct BitReader {
    const uint8_t *buf;
    size_t         bit_len;
    size_t         bit_pos;
} BitReader;

static bool br_read_bits(BitReader *br, unsigned count, uint32_t *out) {
    if (count > 24u || (size_t)count > br->bit_len - br->bit_pos) {
        return false;
    }
    uint32_t v = 0u;
    for (unsigned i = 0u; i < count; i++) {
        size_t byte_idx = br->bit_pos >> 3;
        unsigned shift = 7u - (unsigned)(br->bit_pos & 7u);
        v = (v << 1) | ((br->buf[byte_idx] >> shift) & 1u);
        br->bit_pos++;
    }
    *out = v;
    return true;
}

static int zgfx_decompress_segment(const uint8_t *seg,
                                   size_t seg_len,
                                   uint8_t *dst,
                                   size_t dst_cap,
                                   size_t *inout_pos) {
    if (seg_len < 1u) {
        return K93_RDP_ERR_TRUNCATED;
    }
    uint8_t flags = seg[0];
    const uint8_t *data = seg + 1u;
    size_t data_len = seg_len - 1u;

    if ((flags & 0x20u) == 0u) {
        /* Uncompressed segment */
        if (data_len > dst_cap - *inout_pos) {
            return K93_RDP_ERR_BUFFER_TOO_SMALL;
        }
        if (data_len > 0u) {
            memcpy(dst + *inout_pos, data, data_len);
            *inout_pos += data_len;
        }
        return K93_RDP_OK;
    }

    /* Compressed segment: last byte specifies unused trailing bits (0..7) */
    if (data_len < 2u) {
        return K93_RDP_ERR_TRUNCATED;
    }
    uint8_t pad_bits = data[data_len - 1u];
    if (pad_bits > 7u) {
        return K93_RDP_ERR_PROTOCOL;
    }
    size_t payload_bytes = data_len - 1u;
    if (payload_bytes > SIZE_MAX / 8u) {
        return K93_RDP_ERR_OVERFLOW;
    }
    size_t total_bits = payload_bytes * 8u;
    if (pad_bits > total_bits) {
        return K93_RDP_ERR_PROTOCOL;
    }
    BitReader br;
    br.buf = data;
    br.bit_len = total_bits - pad_bits;
    br.bit_pos = 0u;

    while (br.bit_pos < br.bit_len) {
        uint32_t acc = 0u;
        const ZGFXToken *matched = NULL;
        for (unsigned blen = 1u; blen <= 12u; blen++) {
            uint32_t bit = 0u;
            if (!br_read_bits(&br, 1u, &bit)) {
                return K93_RDP_ERR_TRUNCATED;
            }
            acc = (acc << 1) | bit;
            for (size_t i = 0u; i < 36u; i++) {
                if (k_zgfx_tokens[i].prefix_len == blen &&
                    k_zgfx_tokens[i].prefix_val == acc) {
                    matched = &k_zgfx_tokens[i];
                    break;
                }
            }
            if (matched) {
                break;
            }
        }
        if (!matched) {
            return K93_RDP_ERR_PROTOCOL;
        }

        if (matched->token_type == 0u) {
            uint32_t lit = matched->base_val;
            if (matched->value_bits > 0u) {
                if (!br_read_bits(&br, matched->value_bits, &lit)) {
                    return K93_RDP_ERR_TRUNCATED;
                }
            }
            if (*inout_pos >= dst_cap) {
                return K93_RDP_ERR_BUFFER_TOO_SMALL;
            }
            dst[(*inout_pos)++] = (uint8_t)(lit & 0xFFu);
        } else {
            uint32_t extra = 0u;
            if (!br_read_bits(&br, matched->value_bits, &extra)) {
                return K93_RDP_ERR_TRUNCATED;
            }
            uint32_t dist = matched->base_val + extra;
            if (dist == 0u) {
                /* Unencoded byte string: 15-bit length after aligning to byte boundary */
                uint32_t raw_len = 0u;
                if (!br_read_bits(&br, 15u, &raw_len)) {
                    return K93_RDP_ERR_TRUNCATED;
                }
                size_t rem_bits = br.bit_pos & 7u;
                if (rem_bits != 0u) {
                    uint32_t skip_v = 0u;
                    if (!br_read_bits(&br, (unsigned)(8u - rem_bits), &skip_v)) {
                        return K93_RDP_ERR_TRUNCATED;
                    }
                }
                size_t byte_off = br.bit_pos >> 3;
                size_t valid_bytes = br.bit_len >> 3;
                if (byte_off > valid_bytes || raw_len > valid_bytes - byte_off ||
                    raw_len > dst_cap - *inout_pos) {
                    return K93_RDP_ERR_BOUNDS;
                }
                memcpy(dst + *inout_pos, data + byte_off, raw_len);
                *inout_pos += raw_len;
                br.bit_pos += (size_t)raw_len * 8u;
            } else {
                /* Match length: 0 -> 3; else leading 1s count + trailing bits */
                uint32_t first_bit = 0u;
                if (!br_read_bits(&br, 1u, &first_bit)) {
                    return K93_RDP_ERR_TRUNCATED;
                }
                uint32_t mlen = 3u;
                if (first_bit != 0u) {
                    unsigned ones = 1u;
                    while (ones < 16u) {
                        uint32_t b = 0u;
                        if (!br_read_bits(&br, 1u, &b)) {
                            return K93_RDP_ERR_TRUNCATED;
                        }
                        if (b == 0u) {
                            break;
                        }
                        ones++;
                    }
                    if (ones >= 16u) {
                        return K93_RDP_ERR_PROTOCOL;
                    }
                    uint32_t tail = 0u;
                    if (!br_read_bits(&br, ones + 1u, &tail)) {
                        return K93_RDP_ERR_TRUNCATED;
                    }
                    mlen = (1u << (ones + 1u)) + tail;
                }
                if (dist > *inout_pos || mlen > dst_cap - *inout_pos) {
                    return K93_RDP_ERR_BOUNDS;
                }
                for (uint32_t k = 0u; k < mlen; k++) {
                    dst[*inout_pos] = dst[*inout_pos - dist];
                    (*inout_pos)++;
                }
            }
        }
    }
    return K93_RDP_OK;
}

int k93_rdp_zgfx_decompress(const uint8_t *src,
                            size_t src_len,
                            uint8_t *dst,
                            size_t dst_cap,
                            size_t *out_len) {
    if (!src || !dst || !out_len || src_len < 2u) {
        return K93_RDP_ERR_INVALID_ARG;
    }
    *out_len = 0u;

    RDPReader r;
    r_init(&r, src, src_len);
    uint8_t desc = 0u;
    if (!r_u8(&r, &desc)) {
        return K93_RDP_ERR_TRUNCATED;
    }

    size_t out_pos = 0u;
    if (desc == 0xE0u) {
        int rc = zgfx_decompress_segment(r.buf + r.pos, r_rem(&r), dst, dst_cap, &out_pos);
        if (rc != K93_RDP_OK) {
            return rc;
        }
        *out_len = out_pos;
        return K93_RDP_OK;
    }

    if (desc == 0xE1u) {
        uint16_t seg_count = 0u;
        uint32_t uncomp_size = 0u;
        if (!r_u16_le(&r, &seg_count) || !r_u32_le(&r, &uncomp_size)) {
            return K93_RDP_ERR_TRUNCATED;
        }
        if (seg_count == 0u || seg_count > 64u || uncomp_size > dst_cap ||
            uncomp_size > K93_RDP_MAX_DYNVC_PDU) {
            return K93_RDP_ERR_BOUNDS;
        }
        for (uint16_t i = 0u; i < seg_count; i++) {
            uint32_t seg_size = 0u;
            if (!r_u32_le(&r, &seg_size) || seg_size == 0u || seg_size > r_rem(&r)) {
                return K93_RDP_ERR_BOUNDS;
            }
            const uint8_t *seg_ptr = NULL;
            (void)r_slice(&r, seg_size, &seg_ptr);
            int rc = zgfx_decompress_segment(seg_ptr, seg_size, dst, (size_t)uncomp_size, &out_pos);
            if (rc != K93_RDP_OK) {
                return rc;
            }
        }
        if (out_pos != (size_t)uncomp_size) {
            return K93_RDP_ERR_BOUNDS;
        }
        *out_len = out_pos;
        return K93_RDP_OK;
    }

    return K93_RDP_ERR_PROTOCOL;
}

/* =========================================================================
 * RDPGFX (MS-RDPEGFX) & DISP (MS-RDPEDISP) PDU Builders & Parsers
 * ========================================================================= */

int k93_rdp_gfx_build_caps_advertise(uint8_t *out, size_t out_cap, size_t *out_len) {
    if (!out || !out_len) {
        return K93_RDP_ERR_INVALID_ARG;
    }
    /*
     * Advertise TWO capability sets (single-pass AVC420 H.264 ONLY, NEVER AVC444):
     *   1. CAPVERSION_10 (0x000A0000): SMALL_CACHE | AVC_THINCLIENT (0x00000042)
     *      Per MS-RDPEGFX 2.2.3.3, AVC_THINCLIENT explicitly restricts server to
     *      single-pass AVC420 and forbids dual-pass AVC444 chroma streams!
     *   2. CAPVERSION_81 (0x00080105): SMALL_CACHE | AVC420_ENABLED (0x00000012)
     */
    size_t total = 8u + 2u + 2u * 12u; /* 34 bytes */
    if (total > out_cap) {
        return K93_RDP_ERR_BUFFER_TOO_SMALL;
    }

    RDPWriter w;
    w_init(&w, out, out_cap);
    w_u16_le(&w, K93_RDPGFX_CMDID_CAPSADVERTISE);
    w_u16_le(&w, 0u);
    w_u32_le(&w, (uint32_t)total);
    w_u16_le(&w, 2u); /* capsSetCount */

    /* CapSet 1: CAPVERSION_10 (AVC420-only thin client) */
    w_u32_le(&w, K93_RDPGFX_CAPVERSION_10);
    w_u32_le(&w, 4u);
    w_u32_le(&w, K93_RDPGFX_CAPS_FLAG_SMALL_CACHE | K93_RDPGFX_CAPS_FLAG_AVC_THINCLIENT);

    /* CapSet 2: CAPVERSION_81 (AVC420 enabled) */
    w_u32_le(&w, K93_RDPGFX_CAPVERSION_81);
    w_u32_le(&w, 4u);
    w_u32_le(&w, K93_RDPGFX_CAPS_FLAG_SMALL_CACHE | K93_RDPGFX_CAPS_FLAG_AVC420_ENABLED);

    if (w.overflow) {
        return K93_RDP_ERR_BUFFER_TOO_SMALL;
    }
    *out_len = w.pos;
    return K93_RDP_OK;
}

int k93_rdp_gfx_build_frame_ack(uint32_t queue_depth,
                                uint32_t frame_id,
                                uint32_t total_decoded,
                                uint8_t *out,
                                size_t out_cap,
                                size_t *out_len) {
    if (!out || !out_len) {
        return K93_RDP_ERR_INVALID_ARG;
    }
    if (out_cap < 20u) {
        return K93_RDP_ERR_BUFFER_TOO_SMALL;
    }
    RDPWriter w;
    w_init(&w, out, out_cap);
    w_u16_le(&w, K93_RDPGFX_CMDID_FRAMEACKNOWLEDGE);
    w_u16_le(&w, 0u);
    w_u32_le(&w, 20u);
    w_u32_le(&w, queue_depth);
    w_u32_le(&w, frame_id);
    w_u32_le(&w, total_decoded);
    *out_len = w.pos;
    return K93_RDP_OK;
}

int k93_rdp_gfx_parse_avc420_stream(const uint8_t *stream,
                                    size_t stream_len,
                                    const uint8_t **out_h264,
                                    size_t *out_h264_len,
                                    uint32_t *out_region_count) {
    if (!stream || !out_h264 || !out_h264_len) {
        return K93_RDP_ERR_INVALID_ARG;
    }
    *out_h264 = NULL;
    *out_h264_len = 0u;
    if (out_region_count) {
        *out_region_count = 0u;
    }
    if (stream_len < 4u || stream_len > K93_RDP_MAX_H264_BYTES + 65536u) {
        return K93_RDP_ERR_TRUNCATED;
    }

    /*
     * MS-RDPEGFX 2.2.4.4.1 RDPGFX_AVC420_BITMAP_STREAM:
     *   meta (RDPGFX_AVC420_METABLOCK):
     *     numRegionRects (u32 LE)
     *     regionRects[numRegionRects] (each 8 bytes: left, top, right, bottom u16 LE)
     *     quantQualityVals[numRegionRects] (each 2 bytes: qpVal, qualityVal u8)
     *   bitstream (Annex-B H.264 NAL units)
     *
     * Note: If the first 4 bytes are an Annex-B start code (0x00 0x00 0x00 0x01),
     * some minimal servers omit the metablock; support raw Annex-B safely when
     * numRegionRects would decode to 0x01000000.
     */
    if (stream[0] == 0x00u && stream[1] == 0x00u &&
        ((stream[2] == 0x00u && stream[3] == 0x01u) || stream[2] == 0x01u)) {
        *out_h264 = stream;
        *out_h264_len = stream_len;
        return K93_RDP_OK;
    }

    RDPReader r;
    r_init(&r, stream, stream_len);
    uint32_t num_rects = 0u;
    if (!r_u32_le(&r, &num_rects)) {
        return K93_RDP_ERR_TRUNCATED;
    }
    if (num_rects > 4096u) {
        return K93_RDP_ERR_BOUNDS;
    }

    size_t meta_bytes = 0u;
    if (!k93_rdp_mul_size((size_t)num_rects, 10u, &meta_bytes)) {
        return K93_RDP_ERR_OVERFLOW;
    }
    if (meta_bytes > r_rem(&r)) {
        return K93_RDP_ERR_BOUNDS;
    }
    (void)r_skip(&r, meta_bytes);

    size_t nal_len = r_rem(&r);
    if (nal_len == 0u || nal_len > K93_RDP_MAX_H264_BYTES) {
        return K93_RDP_ERR_BOUNDS;
    }
    if (out_region_count) {
        *out_region_count = num_rects;
    }
    *out_h264 = r.buf + r.pos;
    *out_h264_len = nal_len;
    return K93_RDP_OK;
}

int k93_rdp_disp_build_monitor_layout(uint16_t width,
                                      uint16_t height,
                                      uint8_t *out,
                                      size_t out_cap,
                                      size_t *out_len) {
    if (!out || !out_len) {
        return K93_RDP_ERR_INVALID_ARG;
    }
    /* MS-RDPEDISP requires even width/height >= 200 and <= 8192 (we clamp <= 2048 for iPad 2) */
    width = rdp_clamp_dim(width, K93_DESK_DEFAULT_WIDTH);
    height = rdp_clamp_dim(height, K93_DESK_DEFAULT_HEIGHT);
    width = (uint16_t)(width & ~1u);
    height = (uint16_t)(height & ~1u);

    /* DISPLAYCONTROL_HEADER (8) + LayoutHeader (8) + 1 MonitorLayout (40) = 56 bytes */
    if (out_cap < 56u) {
        return K93_RDP_ERR_BUFFER_TOO_SMALL;
    }

    RDPWriter w;
    w_init(&w, out, out_cap);
    /* DISPLAYCONTROL_HEADER */
    w_u32_le(&w, K93_RDP_DISP_TYPE_MONITOR_LAYOUT);
    w_u32_le(&w, 56u);
    /* DISPLAYCONTROL_MONITOR_LAYOUT_PDU */
    w_u32_le(&w, 40u); /* MonitorLayoutSize */
    w_u32_le(&w, 1u);  /* NumMonitors */
    /* DISPLAYCONTROL_MONITOR_LAYOUT (40 bytes) */
    w_u32_le(&w, 0x00000001u); /* DISPLAYCONTROL_MONITOR_PRIMARY */
    w_u32_le(&w, 0u);          /* Left */
    w_u32_le(&w, 0u);          /* Top */
    w_u32_le(&w, (uint32_t)width);
    w_u32_le(&w, (uint32_t)height);
    w_u32_le(&w, 197u);        /* PhysicalWidth (mm) */
    w_u32_le(&w, 148u);        /* PhysicalHeight (mm) */
    w_u32_le(&w, 0u);          /* Orientation (landscape) */
    w_u32_le(&w, 100u);        /* DesktopScaleFactor (100% 1x) */
    w_u32_le(&w, 100u);        /* DeviceScaleFactor (100% 1x) */

    if (w.overflow) {
        return K93_RDP_ERR_BUFFER_TOO_SMALL;
    }
    *out_len = w.pos;
    return K93_RDP_OK;
}

/* =========================================================================
 * Fast-Path Input PDU Encoders (MS-RDPBCGR 2.2.8.1.2)
 * ========================================================================= */

static int rdp_fp_input_wrap_single(uint8_t event_header,
                                    const uint8_t *body,
                                    size_t body_len,
                                    uint8_t *out,
                                    size_t out_cap,
                                    size_t *out_len) {
    size_t total = 2u + 1u + body_len; /* fpHeader(1) + len(1) + eventHdr(1) + body */
    if (total >= 0x80u || total > out_cap) {
        return K93_RDP_ERR_BUFFER_TOO_SMALL;
    }
    /* action=0 (FASTPATH_INPUT_ACTION_FASTPATH), numEvents=1 -> (1 << 2) = 0x04 */
    out[0] = 0x04u;
    out[1] = (uint8_t)total;
    out[2] = event_header;
    if (body_len > 0u) {
        memcpy(out + 3u, body, body_len);
    }
    *out_len = total;
    return K93_RDP_OK;
}

int k93_rdp_fastpath_encode_key(uint8_t scancode,
                                bool pressed,
                                bool extended,
                                uint8_t *out,
                                size_t out_cap,
                                size_t *out_len) {
    if (!out || !out_len) {
        return K93_RDP_ERR_INVALID_ARG;
    }
    uint8_t kflags = 0u;
    if (!pressed) kflags |= K93_RDP_KBD_FLAG_RELEASE;
    if (extended) kflags |= K93_RDP_KBD_FLAG_EXTENDED;
    uint8_t ev_hdr = (uint8_t)((K93_RDP_FP_INPUT_SCANCODE << 5) | (kflags & 0x1Fu));
    return rdp_fp_input_wrap_single(ev_hdr, &scancode, 1u, out, out_cap, out_len);
}

int k93_rdp_fastpath_encode_unicode(uint16_t utf16_code_unit,
                                    bool pressed,
                                    uint8_t *out,
                                    size_t out_cap,
                                    size_t *out_len) {
    if (!out || !out_len) {
        return K93_RDP_ERR_INVALID_ARG;
    }
    uint8_t kflags = pressed ? 0u : K93_RDP_KBD_FLAG_RELEASE;
    uint8_t ev_hdr = (uint8_t)((K93_RDP_FP_INPUT_UNICODE << 5) | (kflags & 0x1Fu));
    uint8_t body[2];
    body[0] = (uint8_t)(utf16_code_unit & 0xFFu);
    body[1] = (uint8_t)((utf16_code_unit >> 8) & 0xFFu);
    return rdp_fp_input_wrap_single(ev_hdr, body, sizeof(body), out, out_cap, out_len);
}

int k93_rdp_fastpath_encode_mouse(uint16_t ptr_flags,
                                  uint16_t x,
                                  uint16_t y,
                                  uint8_t *out,
                                  size_t out_cap,
                                  size_t *out_len) {
    if (!out || !out_len) {
        return K93_RDP_ERR_INVALID_ARG;
    }
    uint8_t ev_hdr = (uint8_t)(K93_RDP_FP_INPUT_MOUSE << 5);
    uint8_t body[6];
    body[0] = (uint8_t)(ptr_flags & 0xFFu);
    body[1] = (uint8_t)((ptr_flags >> 8) & 0xFFu);
    body[2] = (uint8_t)(x & 0xFFu);
    body[3] = (uint8_t)((x >> 8) & 0xFFu);
    body[4] = (uint8_t)(y & 0xFFu);
    body[5] = (uint8_t)((y >> 8) & 0xFFu);
    return rdp_fp_input_wrap_single(ev_hdr, body, sizeof(body), out, out_cap, out_len);
}

int k93_rdp_fastpath_encode_sync(uint8_t toggle_flags,
                                 uint8_t *out,
                                 size_t out_cap,
                                 size_t *out_len) {
    if (!out || !out_len) {
        return K93_RDP_ERR_INVALID_ARG;
    }
    uint8_t ev_hdr = (uint8_t)((K93_RDP_FP_INPUT_SYNC << 5) | (toggle_flags & 0x1Fu));
    return rdp_fp_input_wrap_single(ev_hdr, NULL, 0u, out, out_cap, out_len);
}

static uint16_t rdp_clamp_coord(int32_t v, uint16_t max_dim) {
    if (v <= 0) return 0u;
    if (max_dim == 0u) return 0u;
    if ((uint32_t)v >= (uint32_t)max_dim) return (uint16_t)(max_dim - 1u);
    return (uint16_t)v;
}

static uint8_t rdp_vk_to_scancode(uint16_t vk, bool *out_ext) {
    *out_ext = false;
    switch (vk) {
        case 0x1Bu: return 0x01u; /* ESC */
        case 0x08u: return 0x0Eu; /* Backspace */
        case 0x09u: return 0x0Fu; /* Tab */
        case 0x0Du: return 0x1Cu; /* Enter */
        case 0x10u: return 0x2Au; /* Shift */
        case 0x11u: return 0x1Du; /* Ctrl */
        case 0x12u: return 0x38u; /* Alt */
        case 0x20u: return 0x39u; /* Space */
        case 0x25u: *out_ext = true; return 0x4Bu; /* Left */
        case 0x26u: *out_ext = true; return 0x48u; /* Up */
        case 0x27u: *out_ext = true; return 0x4Du; /* Right */
        case 0x28u: *out_ext = true; return 0x50u; /* Down */
        case 0x2Eu: *out_ext = true; return 0x53u; /* Delete */
        case 0x5Bu: *out_ext = true; return 0x5Bu; /* LWin */
        default: break;
    }
    if (vk >= 0x70u && vk <= 0x79u) {
        return (uint8_t)(0x3Bu + (vk - 0x70u)); /* F1..F10 */
    }
    if (vk == 0x7Au) return 0x57u; /* F11 */
    if (vk == 0x7Bu) return 0x58u; /* F12 */
    return 0u;
}

static int rdp_append_key(uint8_t sc, bool pressed, bool ext,
                          uint8_t *out, size_t out_cap, size_t *pos) {
    size_t n = 0u;
    int rc = k93_rdp_fastpath_encode_key(sc, pressed, ext,
                                         out + *pos, out_cap - *pos, &n);
    if (rc == K93_RDP_OK) {
        *pos += n;
    }
    return rc;
}

int k93_rdp_encode_input_event(const K93DeskInputEvent *ev,
                               uint16_t cur_x,
                               uint16_t cur_y,
                               uint16_t fb_width,
                               uint16_t fb_height,
                               uint8_t *out,
                               size_t out_cap,
                               size_t *out_len) {
    if (!ev || !out || !out_len) {
        return K93_RDP_ERR_INVALID_ARG;
    }
    *out_len = 0u;
    uint16_t w = (fb_width > 0u) ? fb_width : K93_DESK_DEFAULT_WIDTH;
    uint16_t h = (fb_height > 0u) ? fb_height : K93_DESK_DEFAULT_HEIGHT;
    size_t pos = 0u;

    switch (ev->kind) {
        case K93_DESK_INPUT_POINTER_ABS: {
            uint16_t x = rdp_clamp_coord(ev->x, w);
            uint16_t y = rdp_clamp_coord(ev->y, h);
            return k93_rdp_fastpath_encode_mouse(K93_RDP_PTR_FLAG_MOVE, x, y,
                                                 out, out_cap, out_len);
        }
        case K93_DESK_INPUT_POINTER_REL: {
            int32_t nx = (int32_t)cur_x + ev->dx;
            int32_t ny = (int32_t)cur_y + ev->dy;
            uint16_t x = rdp_clamp_coord(nx, w);
            uint16_t y = rdp_clamp_coord(ny, h);
            return k93_rdp_fastpath_encode_mouse(K93_RDP_PTR_FLAG_MOVE, x, y,
                                                 out, out_cap, out_len);
        }
        case K93_DESK_INPUT_POINTER_BUTTON: {
            uint16_t x = (ev->x >= 0) ? rdp_clamp_coord(ev->x, w) : cur_x;
            uint16_t y = (ev->y >= 0) ? rdp_clamp_coord(ev->y, h) : cur_y;
            uint16_t pflags = ev->pressed ? K93_RDP_PTR_FLAG_DOWN : 0u;
            uint8_t btn = ev->button_changed ? ev->button_changed : ev->button_mask;
            if (btn & K93_DESK_BTN_LEFT)        pflags |= K93_RDP_PTR_FLAG_BUTTON1;
            else if (btn & K93_DESK_BTN_RIGHT)  pflags |= K93_RDP_PTR_FLAG_BUTTON2;
            else if (btn & K93_DESK_BTN_MIDDLE) pflags |= K93_RDP_PTR_FLAG_BUTTON3;
            else if (btn & (K93_DESK_BTN_BACK | K93_DESK_BTN_FWD)) {
                /* Extended mouse button event (MOUSEX) */
                uint8_t ev_hdr = (uint8_t)(K93_RDP_FP_INPUT_MOUSEX << 5);
                uint16_t xflags = ev->pressed ? 0x8000u : 0x0000u;
                xflags |= (btn & K93_DESK_BTN_BACK) ? 0x0001u : 0x0002u;
                uint8_t body[6];
                body[0] = (uint8_t)(xflags & 0xFFu);
                body[1] = (uint8_t)((xflags >> 8) & 0xFFu);
                body[2] = (uint8_t)(x & 0xFFu);
                body[3] = (uint8_t)((x >> 8) & 0xFFu);
                body[4] = (uint8_t)(y & 0xFFu);
                body[5] = (uint8_t)((y >> 8) & 0xFFu);
                return rdp_fp_input_wrap_single(ev_hdr, body, sizeof(body),
                                                out, out_cap, out_len);
            } else {
                pflags = K93_RDP_PTR_FLAG_MOVE;
            }
            return k93_rdp_fastpath_encode_mouse(pflags, x, y, out, out_cap, out_len);
        }
        case K93_DESK_INPUT_POINTER_WHEEL: {
            uint16_t x = (ev->x >= 0) ? rdp_clamp_coord(ev->x, w) : cur_x;
            uint16_t y = (ev->y >= 0) ? rdp_clamp_coord(ev->y, h) : cur_y;
            bool horiz = (ev->wheel_y == 0 && ev->wheel_x != 0);
            int32_t delta = horiz ? (int32_t)ev->wheel_x : (int32_t)ev->wheel_y;
            if (delta == 0) {
                return K93_RDP_OK;
            }
            int32_t units = delta * 120;
            if (units > 255) units = 255;
            if (units < -255) units = -255;
            uint16_t pflags = horiz ? K93_RDP_PTR_FLAG_HWHEEL : K93_RDP_PTR_FLAG_WHEEL;
            if (units < 0) {
                pflags |= (uint16_t)(K93_RDP_PTR_FLAG_WHEEL_NEG | ((uint16_t)units & 0x00FFu));
            } else {
                pflags |= (uint16_t)((uint16_t)units & 0x00FFu);
            }
            return k93_rdp_fastpath_encode_mouse(pflags, x, y, out, out_cap, out_len);
        }
        case K93_DESK_INPUT_KEY: {
            uint8_t sc = (uint8_t)(ev->scancode & 0xFFu);
            bool ext = ev->key_extended;
            if (sc == 0u && ev->vk_code != 0u) {
                sc = rdp_vk_to_scancode(ev->vk_code, &ext);
            }
            if (sc == 0u && ev->keysym >= 0x20u && ev->keysym <= 0xFFFFu) {
                return k93_rdp_fastpath_encode_unicode((uint16_t)ev->keysym, ev->pressed,
                                                       out, out_cap, out_len);
            }
            if (sc == 0u) {
                return K93_RDP_ERR_INVALID_ARG;
            }
            return k93_rdp_fastpath_encode_key(sc, ev->pressed, ext, out, out_cap, out_len);
        }
        case K93_DESK_INPUT_TEXT_UTF8: {
            size_t len = ev->utf8_len;
            if (len > K93_DESK_MAX_UTF8_TEXT) {
                len = K93_DESK_MAX_UTF8_TEXT;
            }
            uint8_t u16[K93_DESK_MAX_UTF8_TEXT * 2u];
            size_t u16_len = 0u;
            int rc = k93_rdp_utf8_to_utf16le(ev->utf8_text, len, false, u16, sizeof(u16), &u16_len);
            if (rc != K93_RDP_OK) {
                return rc;
            }
            for (size_t i = 0u; i + 1u < u16_len; i += 2u) {
                uint16_t cu = (uint16_t)((uint16_t)u16[i] | ((uint16_t)u16[i + 1u] << 8));
                size_t n = 0u;
                rc = k93_rdp_fastpath_encode_unicode(cu, true, out + pos, out_cap - pos, &n);
                if (rc != K93_RDP_OK) return rc;
                pos += n;
                rc = k93_rdp_fastpath_encode_unicode(cu, false, out + pos, out_cap - pos, &n);
                if (rc != K93_RDP_OK) return rc;
                pos += n;
            }
            *out_len = pos;
            return K93_RDP_OK;
        }
        case K93_DESK_INPUT_SPECIAL_COMBO: {
            int rc = K93_RDP_OK;
            switch (ev->combo) {
                case K93_DESK_COMBO_CTRL_ALT_DEL:
                    rc = rdp_append_key(0x1Du, true, false, out, out_cap, &pos);
                    if (rc == K93_RDP_OK) rc = rdp_append_key(0x38u, true, false, out, out_cap, &pos);
                    if (rc == K93_RDP_OK) rc = rdp_append_key(0x53u, true, true, out, out_cap, &pos);
                    if (rc == K93_RDP_OK) rc = rdp_append_key(0x53u, false, true, out, out_cap, &pos);
                    if (rc == K93_RDP_OK) rc = rdp_append_key(0x38u, false, false, out, out_cap, &pos);
                    if (rc == K93_RDP_OK) rc = rdp_append_key(0x1Du, false, false, out, out_cap, &pos);
                    break;
                case K93_DESK_COMBO_ALT_TAB:
                    rc = rdp_append_key(0x38u, true, false, out, out_cap, &pos);
                    if (rc == K93_RDP_OK) rc = rdp_append_key(0x0Fu, true, false, out, out_cap, &pos);
                    if (rc == K93_RDP_OK) rc = rdp_append_key(0x0Fu, false, false, out, out_cap, &pos);
                    if (rc == K93_RDP_OK) rc = rdp_append_key(0x38u, false, false, out, out_cap, &pos);
                    break;
                case K93_DESK_COMBO_WIN_KEY:
                    rc = rdp_append_key(0x5Bu, true, true, out, out_cap, &pos);
                    if (rc == K93_RDP_OK) rc = rdp_append_key(0x5Bu, false, true, out, out_cap, &pos);
                    break;
                case K93_DESK_COMBO_ESC:
                    rc = rdp_append_key(0x01u, true, false, out, out_cap, &pos);
                    if (rc == K93_RDP_OK) rc = rdp_append_key(0x01u, false, false, out, out_cap, &pos);
                    break;
                case K93_DESK_COMBO_PRINT_SCREEN:
                    rc = rdp_append_key(0x37u, true, true, out, out_cap, &pos);
                    if (rc == K93_RDP_OK) rc = rdp_append_key(0x37u, false, true, out, out_cap, &pos);
                    break;
                case K93_DESK_COMBO_CTRL_C:
                    rc = rdp_append_key(0x1Du, true, false, out, out_cap, &pos);
                    if (rc == K93_RDP_OK) rc = rdp_append_key(0x2Eu, true, false, out, out_cap, &pos);
                    if (rc == K93_RDP_OK) rc = rdp_append_key(0x2Eu, false, false, out, out_cap, &pos);
                    if (rc == K93_RDP_OK) rc = rdp_append_key(0x1Du, false, false, out, out_cap, &pos);
                    break;
                case K93_DESK_COMBO_CTRL_V:
                    rc = rdp_append_key(0x1Du, true, false, out, out_cap, &pos);
                    if (rc == K93_RDP_OK) rc = rdp_append_key(0x2Fu, true, false, out, out_cap, &pos);
                    if (rc == K93_RDP_OK) rc = rdp_append_key(0x2Fu, false, false, out, out_cap, &pos);
                    if (rc == K93_RDP_OK) rc = rdp_append_key(0x1Du, false, false, out, out_cap, &pos);
                    break;
                default:
                    return K93_RDP_ERR_INVALID_ARG;
            }
            if (rc != K93_RDP_OK) return rc;
            *out_len = pos;
            return K93_RDP_OK;
        }
        default:
            return K93_RDP_ERR_UNSUPPORTED;
    }
}

/* =========================================================================
 * Stateful RDP Client Structure & Transport Layer
 * ========================================================================= */

typedef struct RDPGFXSurface {
    bool     active;
    uint16_t surface_id;
    uint16_t width;
    uint16_t height;
    uint8_t  pixel_format;
    uint32_t output_x;
    uint32_t output_y;
} RDPGFXSurface;

typedef struct RDPDynVCChannel {
    bool     active;
    uint32_t channel_id;
    char     name[64];
    uint8_t *reasm_buf;
    size_t   reasm_cap;
    size_t   reasm_len;
    size_t   reasm_expected;
} RDPDynVCChannel;

struct K93RDPClient {
    K93RDPClientConfig    cfg;
    K93RDPClientCallbacks cb;
    K93TLSStream         *stream;

#if defined(HAVE_MBEDTLS) && HAVE_MBEDTLS
    mbedtls_entropy_context  entropy;
    mbedtls_ctr_drbg_context ctr_drbg;
    mbedtls_ssl_context      ssl;
    mbedtls_ssl_config       conf;
    mbedtls_x509_crt         ca_crt;
    bool                     tls_ctx_init;
#endif
    bool     tls_active;
    uint8_t  peer_pubkey_bits[1024];
    size_t   peer_pubkey_len;

    K93DeskConnectionState state;
    uint32_t selected_protocol;
    uint16_t width;
    uint16_t height;
    uint16_t user_id;
    uint16_t io_channel_id;
    uint16_t ch_rdpdr;
    uint16_t ch_cliprdr;
    uint16_t ch_drdynvc;
    uint32_t share_id;

    uint16_t cur_mouse_x;
    uint16_t cur_mouse_y;

    /* Static virtual channel reassembly for drdynvc */
    uint8_t *svc_reasm_buf;
    size_t   svc_reasm_cap;
    size_t   svc_reasm_len;
    size_t   svc_reasm_expected;

    /* Dynamic virtual channels (RDPGFX + DISP) */
    RDPDynVCChannel dvc[K93_RDP_MAX_DYNVC_CHANNELS];
    bool     gfx_open;
    uint32_t gfx_channel_id;
    uint32_t gfx_cap_version;
    uint32_t gfx_current_frame_id;
    uint32_t gfx_frames_decoded;
    bool     disp_open;
    uint32_t disp_channel_id;
    RDPGFXSurface surfaces[K93_RDP_MAX_GFX_SURFACES];

    /* Reusable bounded scratch buffers (zero unbounded allocations) */
    uint8_t *rect_buf;
    size_t   rect_cap;
    uint8_t *zgfx_buf;
    size_t   zgfx_cap;
    uint8_t *pdu_buf;
    size_t   pdu_cap;

    /* Telemetry */
    uint64_t frames_received;
    uint64_t dirty_rects_received;
    uint64_t bytes_received;
    uint64_t bytes_sent;
    bool     using_h264;
    char     last_error[160];
};

static void rdp_set_err(K93RDPClient *c, const char *msg) {
    if (!c || !msg) {
        return;
    }
    snprintf(c->last_error, sizeof(c->last_error), "%s", msg);
}

static void rdp_set_state(K93RDPClient *c, K93DeskConnectionState st, const char *msg) {
    if (!c) {
        return;
    }
    c->state = st;
    if (c->cb.on_state_change) {
        c->cb.on_state_change(st, msg ? msg : k93_desk_state_name(st), c->cb.user_ctx);
    }
}

static int rdp_ensure_buf(uint8_t **buf, size_t *cap, size_t need, size_t hard_max) {
    if (need > hard_max) {
        return K93_RDP_ERR_BOUNDS;
    }
    if (*buf && *cap >= need) {
        return K93_RDP_OK;
    }
    size_t new_cap = (need < 4096u) ? 4096u : need;
    if (new_cap > hard_max) {
        new_cap = hard_max;
    }
    uint8_t *p = (uint8_t *)realloc(*buf, new_cap);
    if (!p) {
        return K93_RDP_ERR_OOM;
    }
    *buf = p;
    *cap = new_cap;
    return K93_RDP_OK;
}

#if defined(HAVE_MBEDTLS) && HAVE_MBEDTLS
static pthread_once_t g_rdp_psa_once = PTHREAD_ONCE_INIT;
static psa_status_t   g_rdp_psa_rc = PSA_ERROR_GENERIC_ERROR;

static void rdp_psa_init_once(void) {
    g_rdp_psa_rc = psa_crypto_init();
}

static int rdp_mbedtls_bio_send(void *ctx, const unsigned char *buf, size_t len) {
    K93RDPClient *c = (K93RDPClient *)ctx;
    if (!c || !c->stream) {
        return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
    }
    ssize_t n = k93_stream_write(c->stream, buf, len);
    if (n >= 0) {
        return (int)n;
    }
    if (n == K93_STREAM_ERR_TIMEOUT) {
        return MBEDTLS_ERR_SSL_TIMEOUT;
    }
    return MBEDTLS_ERR_SSL_CONN_EOF;
}

static int rdp_mbedtls_bio_recv(void *ctx, unsigned char *buf, size_t len) {
    K93RDPClient *c = (K93RDPClient *)ctx;
    if (!c || !c->stream) {
        return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
    }
    ssize_t n = k93_stream_read(c->stream, buf, len);
    if (n > 0) {
        return (int)n;
    }
    if (n == 0) {
        return MBEDTLS_ERR_SSL_CONN_EOF;
    }
    if (n == K93_STREAM_ERR_TIMEOUT) {
        return MBEDTLS_ERR_SSL_TIMEOUT;
    }
    return MBEDTLS_ERR_SSL_CONN_EOF;
}

static int rdp_ca_load_cb(const char *pem, size_t pem_len, void *user_ctx) {
    mbedtls_x509_crt *crt = (mbedtls_x509_crt *)user_ctx;
    if (crt && pem && pem_len > 0u) {
        (void)mbedtls_x509_crt_parse(crt, (const unsigned char *)pem, pem_len + 1u);
    }
    return 0;
}

static void rdp_tls_teardown(K93RDPClient *c) {
    if (!c) {
        return;
    }
    if (c->tls_ctx_init) {
        if (c->tls_active && c->stream) {
            (void)mbedtls_ssl_close_notify(&c->ssl);
        }
        mbedtls_x509_crt_free(&c->ca_crt);
        mbedtls_ssl_free(&c->ssl);
        mbedtls_ssl_config_free(&c->conf);
        mbedtls_ctr_drbg_free(&c->ctr_drbg);
        mbedtls_entropy_free(&c->entropy);
        c->tls_ctx_init = false;
    }
    c->tls_active = false;
    k93_rdp_secure_zero(c->peer_pubkey_bits, sizeof(c->peer_pubkey_bits));
    c->peer_pubkey_len = 0u;
}

static int rdp_tls_upgrade(K93RDPClient *c) {
    if (!c || !c->stream) {
        return K93_RDP_ERR_INVALID_ARG;
    }
    pthread_once(&g_rdp_psa_once, rdp_psa_init_once);
    if (g_rdp_psa_rc != PSA_SUCCESS) {
        rdp_set_err(c, "TLS PSA crypto init failed");
        return K93_RDP_ERR_TLS;
    }

    rdp_tls_teardown(c);
    mbedtls_entropy_init(&c->entropy);
    mbedtls_ctr_drbg_init(&c->ctr_drbg);
    mbedtls_ssl_init(&c->ssl);
    mbedtls_ssl_config_init(&c->conf);
    mbedtls_x509_crt_init(&c->ca_crt);
    c->tls_ctx_init = true;

    const char *pers = "k93desk_rdp_tls";
    int mret = mbedtls_ctr_drbg_seed(&c->ctr_drbg, mbedtls_entropy_func, &c->entropy,
                                     (const unsigned char *)pers, strlen(pers));
    if (mret == 0) {
        mret = mbedtls_ssl_config_defaults(&c->conf,
                                           MBEDTLS_SSL_IS_CLIENT,
                                           MBEDTLS_SSL_TRANSPORT_STREAM,
                                           MBEDTLS_SSL_PRESET_DEFAULT);
    }
    if (mret != 0) {
        rdp_set_err(c, "TLS config init failed");
        rdp_tls_teardown(c);
        return K93_RDP_ERR_TLS;
    }

    mbedtls_ssl_conf_authmode(&c->conf,
                              c->cfg.allow_self_signed
                                  ? MBEDTLS_SSL_VERIFY_OPTIONAL
                                  : MBEDTLS_SSL_VERIFY_REQUIRED);
    mbedtls_ssl_conf_rng(&c->conf, mbedtls_ctr_drbg_random, &c->ctr_drbg);

    (void)k93_ca_foreach_effective_cert(c->cfg.certs_dir, rdp_ca_load_cb, &c->ca_crt, NULL);
    mbedtls_ssl_conf_ca_chain(&c->conf, &c->ca_crt, NULL);

    mret = mbedtls_ssl_setup(&c->ssl, &c->conf);
    if (mret == 0 && c->cfg.host[0] != '\0') {
        mret = mbedtls_ssl_set_hostname(&c->ssl, c->cfg.host);
    }
    if (mret != 0) {
        rdp_set_err(c, "TLS setup failed");
        rdp_tls_teardown(c);
        return K93_RDP_ERR_TLS;
    }

    mbedtls_ssl_set_bio(&c->ssl, c, rdp_mbedtls_bio_send, rdp_mbedtls_bio_recv, NULL);

    while ((mret = mbedtls_ssl_handshake(&c->ssl)) != 0) {
        if (mret != MBEDTLS_ERR_SSL_WANT_READ && mret != MBEDTLS_ERR_SSL_WANT_WRITE) {
            rdp_set_err(c, (mret == MBEDTLS_ERR_X509_CERT_VERIFY_FAILED)
                               ? "TLS certificate verification failed"
                               : "TLS handshake failed");
            rdp_tls_teardown(c);
            return K93_RDP_ERR_TLS;
        }
    }

    if (!c->cfg.allow_self_signed && mbedtls_ssl_get_verify_result(&c->ssl) != 0u) {
        rdp_set_err(c, "TLS certificate verify result non-zero");
        rdp_tls_teardown(c);
        return K93_RDP_ERR_TLS;
    }

    const mbedtls_x509_crt *peer = mbedtls_ssl_get_peer_cert(&c->ssl);
    if (!peer || !peer->raw.p || peer->raw.len == 0u) {
        rdp_set_err(c, "Missing peer TLS certificate");
        rdp_tls_teardown(c);
        return K93_RDP_ERR_TLS;
    }

    uint8_t sha256[32];
    char sha256_hex[65];
    k93_sha256(peer->raw.p, peer->raw.len, sha256);
    if (k93_hex_encode(sha256, 32u, sha256_hex, sizeof(sha256_hex)) != 0) {
        rdp_tls_teardown(c);
        return K93_RDP_ERR_TLS;
    }

    if (c->cfg.pinned_cert_sha256[0] != '\0') {
        uint8_t expected[32];
        size_t exp_len = 0u;
        if (k93_hex_decode(c->cfg.pinned_cert_sha256,
                           strlen(c->cfg.pinned_cert_sha256),
                           expected, sizeof(expected), &exp_len) != 0 ||
            exp_len != 32u ||
            k93_ct_memcmp(sha256, expected, 32u) != 0) {
            rdp_set_err(c, "Peer certificate SHA-256 pin mismatch");
            rdp_tls_teardown(c);
            return K93_RDP_ERR_TLS_PIN;
        }
    }

    if (c->cb.on_tls_fingerprint) {
        if (c->cb.on_tls_fingerprint(sha256, sha256_hex, c->cb.user_ctx) != 0) {
            rdp_set_err(c, "Peer certificate rejected by TOFU callback");
            rdp_tls_teardown(c);
            return K93_RDP_ERR_TLS_PIN;
        }
    }

    /* Extract peer SubjectPublicKeyInfo BIT STRING for CredSSP NLA binding */
    if (peer->pk_raw.p && peer->pk_raw.len > 0u) {
        const uint8_t *bits = NULL;
        size_t bits_len = 0u;
        if (k93_rdp_x509_extract_pubkey_bits(peer->pk_raw.p, peer->pk_raw.len,
                                             &bits, &bits_len) == K93_RDP_OK &&
            bits_len <= sizeof(c->peer_pubkey_bits)) {
            memcpy(c->peer_pubkey_bits, bits, bits_len);
            c->peer_pubkey_len = bits_len;
        }
    }

    c->tls_active = true;
    return K93_RDP_OK;
}
#else
static void rdp_tls_teardown(K93RDPClient *c) {
    if (!c) {
        return;
    }
    c->tls_active = false;
    k93_rdp_secure_zero(c->peer_pubkey_bits, sizeof(c->peer_pubkey_bits));
    c->peer_pubkey_len = 0u;
}

static int rdp_tls_upgrade(K93RDPClient *c) {
    rdp_set_err(c, "TLS requested but Mbed TLS is not enabled in this build");
    return K93_RDP_ERR_UNSUPPORTED;
}
#endif

static int rdp_io_write_all(K93RDPClient *c, const uint8_t *buf, size_t len) {
    if (!c || !c->stream) {
        return K93_RDP_ERR_CLOSED;
    }
    if (len == 0u) {
        return K93_RDP_OK;
    }
    if (!c->tls_active) {
        int rc = k93_stream_write_all(c->stream, buf, len);
        if (rc == K93_STREAM_OK) {
            c->bytes_sent += len;
            return K93_RDP_OK;
        }
        return (rc == K93_STREAM_ERR_TIMEOUT) ? K93_RDP_ERR_TIMEOUT : K93_RDP_ERR_IO;
    }

#if defined(HAVE_MBEDTLS) && HAVE_MBEDTLS
    size_t sent = 0u;
    while (sent < len) {
        int n = mbedtls_ssl_write(&c->ssl, buf + sent, len - sent);
        if (n > 0) {
            sent += (size_t)n;
            continue;
        }
        if (n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_WANT_WRITE) {
            continue;
        }
        return (n == MBEDTLS_ERR_SSL_TIMEOUT) ? K93_RDP_ERR_TIMEOUT : K93_RDP_ERR_IO;
    }
    c->bytes_sent += len;
    return K93_RDP_OK;
#else
    return K93_RDP_ERR_UNSUPPORTED;
#endif
}

static int rdp_io_read_exact(K93RDPClient *c, uint8_t *buf, size_t len) {
    if (!c || !c->stream) {
        return K93_RDP_ERR_CLOSED;
    }
    size_t got = 0u;
    while (got < len) {
        if (!c->tls_active) {
            ssize_t n = k93_stream_read(c->stream, buf + got, len - got);
            if (n > 0) {
                got += (size_t)n;
                continue;
            }
            if (n == 0) return K93_RDP_ERR_CLOSED;
            return (n == K93_STREAM_ERR_TIMEOUT) ? K93_RDP_ERR_TIMEOUT : K93_RDP_ERR_IO;
        }
#if defined(HAVE_MBEDTLS) && HAVE_MBEDTLS
        int n = mbedtls_ssl_read(&c->ssl, buf + got, len - got);
        if (n > 0) {
            got += (size_t)n;
            continue;
        }
        if (n == 0 || n == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) {
            return K93_RDP_ERR_CLOSED;
        }
        if (n == MBEDTLS_ERR_SSL_WANT_READ ||
            n == MBEDTLS_ERR_SSL_WANT_WRITE ||
            n == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET) {
            continue;
        }
        return (n == MBEDTLS_ERR_SSL_TIMEOUT) ? K93_RDP_ERR_TIMEOUT : K93_RDP_ERR_IO;
#else
        return K93_RDP_ERR_UNSUPPORTED;
#endif
    }
    c->bytes_received += len;
    return K93_RDP_OK;
}

static bool rdp_io_has_buffered(const K93RDPClient *c) {
    if (!c || !c->stream) {
        return false;
    }
#if defined(HAVE_MBEDTLS) && HAVE_MBEDTLS
    if (c->tls_active && mbedtls_ssl_get_bytes_avail(&c->ssl) > 0u) {
        return true;
    }
#endif
    return k93_stream_has_pending(c->stream);
}

/* Reads one ASN.1 DER SEQUENCE PDU (for CredSSP NLA exchange) */
static int rdp_io_read_der_pdu(K93RDPClient *c, uint8_t *buf, size_t cap, size_t *out_len) {
    if (cap < 6u) {
        return K93_RDP_ERR_BUFFER_TOO_SMALL;
    }
    int rc = rdp_io_read_exact(c, buf, 2u);
    if (rc != K93_RDP_OK) return rc;
    if (buf[0] != 0x30u) return K93_RDP_ERR_PROTOCOL;

    size_t hdr_len = 2u;
    size_t body_len = 0u;
    if ((buf[1] & 0x80u) == 0u) {
        body_len = buf[1];
    } else {
        uint8_t nbytes = (uint8_t)(buf[1] & 0x7Fu);
        if (nbytes == 0u || nbytes > 4u || 2u + nbytes > cap) {
            return K93_RDP_ERR_PROTOCOL;
        }
        rc = rdp_io_read_exact(c, buf + 2u, nbytes);
        if (rc != K93_RDP_OK) return rc;
        hdr_len = 2u + nbytes;
        for (uint8_t i = 0u; i < nbytes; i++) {
            body_len = (body_len << 8) | buf[2u + i];
        }
    }

    size_t total = 0u;
    if (!k93_rdp_add_size(hdr_len, body_len, &total) || total > cap) {
        return K93_RDP_ERR_BOUNDS;
    }
    if (body_len > 0u) {
        rc = rdp_io_read_exact(c, buf + hdr_len, body_len);
        if (rc != K93_RDP_OK) return rc;
    }
    *out_len = total;
    return K93_RDP_OK;
}

/* Reads one complete TPKT OR Fast-Path Output PDU into c->pdu_buf */
static int rdp_io_read_pdu(K93RDPClient *c, bool *out_is_fastpath, size_t *out_len) {
    int rc = rdp_ensure_buf(&c->pdu_buf, &c->pdu_cap, K93_RDP_MAX_TPKT_LEN, K93_RDP_MAX_TPKT_LEN);
    if (rc != K93_RDP_OK) {
        return rc;
    }

    uint8_t hdr[4];
    rc = rdp_io_read_exact(c, hdr, 2u);
    if (rc != K93_RDP_OK) {
        return rc;
    }

    if (hdr[0] == K93_RDP_TPKT_VERSION) {
        /* Standard TPKT framing */
        rc = rdp_io_read_exact(c, hdr + 2u, 2u);
        if (rc != K93_RDP_OK) return rc;
        size_t total = ((size_t)hdr[2] << 8) | (size_t)hdr[3];
        if (total < 4u || total > c->pdu_cap) {
            return K93_RDP_ERR_PROTOCOL;
        }
        memcpy(c->pdu_buf, hdr, 4u);
        if (total > 4u) {
            rc = rdp_io_read_exact(c, c->pdu_buf + 4u, total - 4u);
            if (rc != K93_RDP_OK) return rc;
        }
        *out_is_fastpath = false;
        *out_len = total;
        return K93_RDP_OK;
    }

    if ((hdr[0] & 0x03u) == 0x00u) {
        /* Fast-Path Output PDU */
        size_t hdr_len = 2u;
        size_t total = 0u;
        if ((hdr[1] & 0x80u) != 0u) {
            rc = rdp_io_read_exact(c, hdr + 2u, 1u);
            if (rc != K93_RDP_OK) return rc;
            hdr_len = 3u;
            total = (((size_t)(hdr[1] & 0x7Fu)) << 8) | (size_t)hdr[2];
        } else {
            total = (size_t)hdr[1];
        }
        if (total < hdr_len || total > c->pdu_cap) {
            return K93_RDP_ERR_PROTOCOL;
        }
        memcpy(c->pdu_buf, hdr, hdr_len);
        if (total > hdr_len) {
            rc = rdp_io_read_exact(c, c->pdu_buf + hdr_len, total - hdr_len);
            if (rc != K93_RDP_OK) return rc;
        }
        *out_is_fastpath = true;
        *out_len = total;
        return K93_RDP_OK;
    }

    return K93_RDP_ERR_PROTOCOL;
}

/* =========================================================================
 * CredSSP / NTLMv2 NLA Handshake over Upgraded TLS Stream
 * ========================================================================= */

static int rdp_perform_credssp_nla(K93RDPClient *c) {
    if (!c || !c->tls_active || c->peer_pubkey_len == 0u) {
        rdp_set_err(c, "CredSSP requires active TLS and peer public key");
        return K93_RDP_ERR_AUTH;
    }

    K93RDPNTLMContext ntlm;
    k93_rdp_ntlm_ctx_init(&ntlm);

    uint8_t nego[64];
    uint8_t client_nonce[32];
    uint8_t ts_buf[4096];
    uint8_t resp_buf[4096];
    uint8_t auth_msg[2048];
    uint8_t pub_sealed[1088];
    uint8_t srv_pub_plain[1088];
    uint8_t cred_der[1024];
    uint8_t auth_sealed[1088];
    memset(nego, 0, sizeof(nego));
    memset(client_nonce, 0, sizeof(client_nonce));
    memset(ts_buf, 0, sizeof(ts_buf));
    memset(resp_buf, 0, sizeof(resp_buf));
    memset(auth_msg, 0, sizeof(auth_msg));
    memset(pub_sealed, 0, sizeof(pub_sealed));
    memset(srv_pub_plain, 0, sizeof(srv_pub_plain));
    memset(cred_der, 0, sizeof(cred_der));
    memset(auth_sealed, 0, sizeof(auth_sealed));

    size_t nego_len = 0u;
    int rc = k93_rdp_ntlm_build_negotiate(&ntlm, nego, sizeof(nego), &nego_len);
    if (rc != K93_RDP_OK) {
        goto cleanup;
    }

    if (k93_random_bytes(client_nonce, sizeof(client_nonce)) != 0) {
        rc = K93_RDP_ERR_AUTH;
        goto cleanup;
    }

    size_t ts_len = 0u;
    K93RDPCredSSPRequest req;
    memset(&req, 0, sizeof(req));
    req.version = 6u;
    req.nego_token = nego;
    req.nego_token_len = nego_len;

    rc = k93_rdp_credssp_build_ts_request(&req, ts_buf, sizeof(ts_buf), &ts_len);
    if (rc == K93_RDP_OK) {
        rc = rdp_io_write_all(c, ts_buf, ts_len);
    }
    if (rc != K93_RDP_OK) {
        goto cleanup;
    }

    /* Receive server TSRequest containing NTLM Challenge */
    size_t resp_len = 0u;
    rc = rdp_io_read_der_pdu(c, resp_buf, sizeof(resp_buf), &resp_len);
    if (rc != K93_RDP_OK) {
        goto cleanup;
    }

    K93RDPCredSSPRequest srv_req;
    rc = k93_rdp_credssp_parse_ts_request(resp_buf, resp_len, &srv_req);
    if (rc != K93_RDP_OK || !srv_req.nego_token || srv_req.nego_token_len == 0u) {
        rdp_set_err(c, "CredSSP server challenge missing NTLM token");
        rc = K93_RDP_ERR_AUTH;
        goto cleanup;
    }

    uint32_t eff_ver = (srv_req.version >= 2u && srv_req.version < 6u) ? srv_req.version : 6u;

    K93RDPNTLMChallenge chal;
    rc = k93_rdp_ntlm_parse_challenge(&ntlm, srv_req.nego_token, srv_req.nego_token_len, &chal);
    if (rc != K93_RDP_OK) {
        rdp_set_err(c, "CredSSP invalid NTLM challenge");
        goto cleanup;
    }

    size_t auth_len = 0u;
    rc = k93_rdp_ntlm_build_authenticate(&ntlm, &chal,
                                         c->cfg.domain, c->cfg.username, c->cfg.password,
                                         "K93DESK", NULL, NULL,
                                         auth_msg, sizeof(auth_msg), &auth_len);
    if (rc != K93_RDP_OK) {
        goto cleanup;
    }

    /* Seal pubKeyAuth (SHA-256 binding hash for v5/v6, raw pubkey for v2..v4) */
    size_t pub_sealed_len = 0u;
    if (eff_ver >= 5u) {
        uint8_t c2s_hash[32];
        rc = k93_rdp_credssp_compute_pubkey_hash(c->peer_pubkey_bits, c->peer_pubkey_len,
                                                 client_nonce, true, c2s_hash);
        if (rc == K93_RDP_OK) {
            rc = k93_rdp_ntlm_seal(&ntlm, c2s_hash, 32u, pub_sealed, sizeof(pub_sealed), &pub_sealed_len);
        }
        k93_rdp_secure_zero(c2s_hash, sizeof(c2s_hash));
    } else {
        rc = k93_rdp_ntlm_seal(&ntlm, c->peer_pubkey_bits, c->peer_pubkey_len,
                               pub_sealed, sizeof(pub_sealed), &pub_sealed_len);
    }
    if (rc != K93_RDP_OK) {
        goto cleanup;
    }

    memset(&req, 0, sizeof(req));
    req.version = eff_ver;
    req.nego_token = auth_msg;
    req.nego_token_len = auth_len;
    req.pub_key_auth = pub_sealed;
    req.pub_key_auth_len = pub_sealed_len;
    if (eff_ver >= 5u) {
        req.client_nonce = client_nonce;
        req.client_nonce_len = sizeof(client_nonce);
    }

    rc = k93_rdp_credssp_build_ts_request(&req, ts_buf, sizeof(ts_buf), &ts_len);
    if (rc == K93_RDP_OK) {
        rc = rdp_io_write_all(c, ts_buf, ts_len);
    }
    k93_rdp_secure_zero(auth_msg, sizeof(auth_msg));
    if (rc != K93_RDP_OK) {
        goto cleanup;
    }

    /* Receive server pubKeyAuth verification response */
    rc = rdp_io_read_der_pdu(c, resp_buf, sizeof(resp_buf), &resp_len);
    if (rc != K93_RDP_OK) {
        goto cleanup;
    }
    rc = k93_rdp_credssp_parse_ts_request(resp_buf, resp_len, &srv_req);
    if (rc != K93_RDP_OK || srv_req.has_error_code ||
        !srv_req.pub_key_auth || srv_req.pub_key_auth_len == 0u) {
        rdp_set_err(c, "CredSSP authentication rejected by server");
        rc = K93_RDP_ERR_AUTH;
        goto cleanup;
    }

    size_t srv_pub_len = 0u;
    rc = k93_rdp_ntlm_unseal(&ntlm, srv_req.pub_key_auth, srv_req.pub_key_auth_len,
                             srv_pub_plain, sizeof(srv_pub_plain), &srv_pub_len);
    if (rc != K93_RDP_OK) {
        rdp_set_err(c, "CredSSP server pubKeyAuth unseal failed");
        rc = K93_RDP_ERR_AUTH;
        goto cleanup;
    }

    if (eff_ver >= 5u) {
        uint8_t s2c_hash[32];
        rc = k93_rdp_credssp_compute_pubkey_hash(c->peer_pubkey_bits, c->peer_pubkey_len,
                                                 client_nonce, false, s2c_hash);
        if (rc != K93_RDP_OK || srv_pub_len != 32u ||
            k93_ct_memcmp(srv_pub_plain, s2c_hash, 32u) != 0) {
            k93_rdp_secure_zero(s2c_hash, sizeof(s2c_hash));
            rdp_set_err(c, "CredSSP server binding hash mismatch");
            rc = K93_RDP_ERR_AUTH;
            goto cleanup;
        }
        k93_rdp_secure_zero(s2c_hash, sizeof(s2c_hash));
    } else {
        if (srv_pub_len != c->peer_pubkey_len || srv_pub_len == 0u) {
            rdp_set_err(c, "CredSSP server pubkey length mismatch");
            rc = K93_RDP_ERR_AUTH;
            goto cleanup;
        }
        uint8_t expected_first = (uint8_t)(c->peer_pubkey_bits[0] + 1u);
        if (srv_pub_plain[0] != expected_first ||
            (srv_pub_len > 1u &&
             k93_ct_memcmp(srv_pub_plain + 1u, c->peer_pubkey_bits + 1u, srv_pub_len - 1u) != 0)) {
            rdp_set_err(c, "CredSSP server pubkey echo mismatch");
            rc = K93_RDP_ERR_AUTH;
            goto cleanup;
        }
    }

    /* Send final TSRequest with sealed TSCredentials in authInfo */
    size_t cred_len = 0u;
    rc = k93_rdp_credssp_build_ts_credentials(c->cfg.domain, c->cfg.username, c->cfg.password,
                                              cred_der, sizeof(cred_der), &cred_len);
    size_t auth_sealed_len = 0u;
    if (rc == K93_RDP_OK) {
        rc = k93_rdp_ntlm_seal(&ntlm, cred_der, cred_len,
                               auth_sealed, sizeof(auth_sealed), &auth_sealed_len);
    }
    k93_rdp_secure_zero(cred_der, sizeof(cred_der));

    if (rc == K93_RDP_OK) {
        memset(&req, 0, sizeof(req));
        req.version = eff_ver;
        req.auth_info = auth_sealed;
        req.auth_info_len = auth_sealed_len;
        rc = k93_rdp_credssp_build_ts_request(&req, ts_buf, sizeof(ts_buf), &ts_len);
    }
    if (rc == K93_RDP_OK) {
        rc = rdp_io_write_all(c, ts_buf, ts_len);
    }

cleanup:
    k93_rdp_secure_zero(nego, sizeof(nego));
    k93_rdp_secure_zero(client_nonce, sizeof(client_nonce));
    k93_rdp_secure_zero(ts_buf, sizeof(ts_buf));
    k93_rdp_secure_zero(resp_buf, sizeof(resp_buf));
    k93_rdp_secure_zero(auth_msg, sizeof(auth_msg));
    k93_rdp_secure_zero(pub_sealed, sizeof(pub_sealed));
    k93_rdp_secure_zero(srv_pub_plain, sizeof(srv_pub_plain));
    k93_rdp_secure_zero(cred_der, sizeof(cred_der));
    k93_rdp_secure_zero(auth_sealed, sizeof(auth_sealed));
    k93_rdp_ntlm_ctx_clear(&ntlm);
    return rc;
}

/* =========================================================================
 * Outbound Channel & DYNVC / RDPGFX / DISP Senders
 * ========================================================================= */

static int rdp_send_mcs_channel(K93RDPClient *c,
                                uint16_t channel_id,
                                const uint8_t *payload,
                                size_t payload_len) {
    if (!c || !c->stream || channel_id == 0u || c->user_id < 1001u) {
        return K93_RDP_ERR_CLOSED;
    }
    if (payload_len >= 0x4000u) {
        return K93_RDP_ERR_OVERFLOW;
    }
    uint8_t stack_buf[2048];
    size_t cap = payload_len + 32u;
    uint8_t *buf = (cap <= sizeof(stack_buf)) ? stack_buf : (uint8_t *)malloc(cap);
    if (!buf) {
        return K93_RDP_ERR_OOM;
    }
    size_t out_len = 0u;
    int rc = k93_rdp_mcs_wrap_send_data(c->user_id, channel_id, payload, payload_len,
                                        buf, cap, &out_len);
    if (rc == K93_RDP_OK) {
        rc = rdp_io_write_all(c, buf, out_len);
    }
    if (buf != stack_buf) {
        free(buf);
    }
    return rc;
}

static int rdp_send_static_vc(K93RDPClient *c,
                              uint16_t channel_id,
                              const uint8_t *data,
                              size_t data_len) {
    if (!c || channel_id == 0u || data_len > 1592u) {
        return K93_RDP_ERR_INVALID_ARG;
    }
    uint8_t buf[1608];
    RDPWriter w;
    w_init(&w, buf, sizeof(buf));
    w_u32_le(&w, (uint32_t)data_len);
    w_u32_le(&w, K93_RDP_CHAN_FLAG_FIRST | K93_RDP_CHAN_FLAG_LAST);
    w_bytes(&w, data, data_len);
    if (w.overflow) {
        return K93_RDP_ERR_BUFFER_TOO_SMALL;
    }
    return rdp_send_mcs_channel(c, channel_id, buf, w.pos);
}

static uint8_t rdp_dynvc_cbid(uint32_t ch_id) {
    if (ch_id <= 0xFFu) return 0u;
    if (ch_id <= 0xFFFFu) return 1u;
    return 2u;
}

static void rdp_dynvc_write_id(RDPWriter *w, uint32_t ch_id, uint8_t cbid) {
    if (cbid == 0u) w_u8(w, (uint8_t)ch_id);
    else if (cbid == 1u) w_u16_le(w, (uint16_t)ch_id);
    else w_u32_le(w, ch_id);
}

static int rdp_send_dynvc_data(K93RDPClient *c,
                               uint32_t dyn_ch_id,
                               const uint8_t *payload,
                               size_t payload_len) {
    if (!c || c->ch_drdynvc == 0u || payload_len > 1580u) {
        return K93_RDP_ERR_INVALID_ARG;
    }
    uint8_t buf[1592];
    RDPWriter w;
    w_init(&w, buf, sizeof(buf));
    uint8_t cbid = rdp_dynvc_cbid(dyn_ch_id);
    w_u8(&w, (uint8_t)((K93_RDP_DYNVC_CMD_DATA << 4) | cbid));
    rdp_dynvc_write_id(&w, dyn_ch_id, cbid);
    w_bytes(&w, payload, payload_len);
    if (w.overflow) {
        return K93_RDP_ERR_BUFFER_TOO_SMALL;
    }
    return rdp_send_static_vc(c, c->ch_drdynvc, buf, w.pos);
}

/* =========================================================================
 * Bitmap Update & RDPGFX Dispatchers
 * ========================================================================= */

static int rdp_dispatch_bitmap_update(K93RDPClient *c, const uint8_t *data, size_t len) {
    RDPReader r;
    r_init(&r, data, len);
    uint16_t update_type = 0u, num_rects = 0u;
    if (!r_u16_le(&r, &update_type) || !r_u16_le(&r, &num_rects)) {
        return K93_RDP_ERR_TRUNCATED;
    }
    if (update_type != 0x0001u || num_rects > 1024u) {
        return K93_RDP_ERR_PROTOCOL;
    }

    for (uint16_t i = 0u; i < num_rects; i++) {
        uint16_t left = 0u, top = 0u, right = 0u, bottom = 0u;
        uint16_t width = 0u, height = 0u, bpp = 0u, flags = 0u, bmp_len = 0u;
        if (!r_u16_le(&r, &left) || !r_u16_le(&r, &top) ||
            !r_u16_le(&r, &right) || !r_u16_le(&r, &bottom) ||
            !r_u16_le(&r, &width) || !r_u16_le(&r, &height) ||
            !r_u16_le(&r, &bpp) || !r_u16_le(&r, &flags) ||
            !r_u16_le(&r, &bmp_len)) {
            return K93_RDP_ERR_TRUNCATED;
        }
        if (bmp_len > r_rem(&r)) {
            return K93_RDP_ERR_BOUNDS;
        }
        const uint8_t *bmp_ptr = NULL;
        (void)r_slice(&r, bmp_len, &bmp_ptr);

        if (width == 0u || height == 0u ||
            width > K93_RDP_MAX_FRAME_W || height > K93_RDP_MAX_FRAME_H ||
            right < left || bottom < top ||
            left >= c->width || top >= c->height) {
            return K93_RDP_ERR_BOUNDS;
        }
        /* Clamp visible rect dimensions strictly inside desktop bounds */
        uint16_t vis_w = (uint16_t)(right - left + 1u);
        uint16_t vis_h = (uint16_t)(bottom - top + 1u);
        if (vis_w > width) vis_w = width;
        if (vis_h > height) vis_h = height;
        if (vis_w > (uint16_t)(c->width - left)) vis_w = (uint16_t)(c->width - left);
        if (vis_h > (uint16_t)(c->height - top)) vis_h = (uint16_t)(c->height - top);

        size_t px_count = 0u, need_bytes = 0u;
        if (!k93_rdp_mul_size(width, height, &px_count) ||
            !k93_rdp_mul_size(px_count, 4u, &need_bytes) ||
            need_bytes > K93_RDP_MAX_RECT_BYTES) {
            return K93_RDP_ERR_OVERFLOW;
        }

        int rc = rdp_ensure_buf(&c->rect_buf, &c->rect_cap, need_bytes, K93_RDP_MAX_RECT_BYTES);
        if (rc != K93_RDP_OK) {
            return rc;
        }

        if ((flags & K93_RDP_BITMAP_COMPRESSION) != 0u) {
            bool has_hdr = ((flags & K93_RDP_NO_BITMAP_COMP_HDR) == 0u);
            rc = k93_rdp_rle_decompress_bgra(bmp_ptr, bmp_len, width, height, bpp,
                                             has_hdr, c->rect_buf, c->rect_cap);
        } else {
            rc = k93_rdp_bitmap_raw_to_bgra(bmp_ptr, bmp_len, width, height, bpp,
                                            c->rect_buf, c->rect_cap);
        }
        if (rc != K93_RDP_OK) {
            return rc;
        }

        c->dirty_rects_received++;
        if (c->cb.on_dirty_rect) {
            K93DeskDirtyRect rect;
            memset(&rect, 0, sizeof(rect));
            rect.x = left;
            rect.y = top;
            rect.width = vis_w;
            rect.height = vis_h;
            rect.fb_width = c->width;
            rect.fb_height = c->height;
            rect.pixels = c->rect_buf;
            rect.stride_bytes = (size_t)width * 4u;
            rect.data_len = need_bytes;
            rect.pixel_format = K93_DESK_PIXFMT_BGRA8;
            rect.is_full_frame = (left == 0u && top == 0u && vis_w >= c->width && vis_h >= c->height);
            rect.is_still_refinement = true;
            c->cb.on_dirty_rect(&rect, c->cb.user_ctx);
        }
    }
    return K93_RDP_OK;
}

static void rdp_emit_h264_frame(K93RDPClient *c, const uint8_t *h264, size_t h264_len) {
    if (!c || !h264 || h264_len == 0u || h264_len > K93_RDP_MAX_H264_BYTES) {
        return;
    }
    bool is_idr = false;
    bool has_sps_pps = false;
    K93H264AnnexBIter it;
    k93_h264_annexb_iter_init(&it, h264, h264_len);
    K93H264NALUnit nal;
    while (k93_h264_annexb_next(&it, &nal)) {
        if (k93_h264_is_idr(nal.nal_type)) is_idr = true;
        if (k93_h264_is_sps(nal.nal_type) || k93_h264_is_pps(nal.nal_type)) has_sps_pps = true;
    }

    c->frames_received++;
    c->using_h264 = true;

    if (c->cb.on_video_frame) {
        K93DeskVideoFrame vf;
        memset(&vf, 0, sizeof(vf));
        vf.data = h264;
        vf.length = h264_len;
        vf.format = K93_DESK_VIDEO_H264_ANNEXB;
        vf.pts_us = rdp_now_us();
        vf.frame_index = (uint32_t)c->frames_received;
        vf.width = c->width;
        vf.height = c->height;
        vf.is_keyframe = is_idr;
        vf.flags = (is_idr ? K93_DESK_VIDEO_FLAG_KEYFRAME : 0u) |
                   (has_sps_pps ? K93_DESK_VIDEO_FLAG_HAS_SPSPPS : 0u);
        c->cb.on_video_frame(&vf, c->cb.user_ctx);
    }
}

static RDPGFXSurface *rdp_find_surface(K93RDPClient *c, uint16_t sid) {
    for (size_t i = 0u; i < K93_RDP_MAX_GFX_SURFACES; i++) {
        if (c->surfaces[i].active && c->surfaces[i].surface_id == sid) {
            return &c->surfaces[i];
        }
    }
    return NULL;
}

static int rdp_process_rdpgfx_uncompressed(K93RDPClient *c, const uint8_t *buf, size_t len) {
    RDPReader r;
    r_init(&r, buf, len);
    while (r_rem(&r) >= 8u) {
        uint16_t cmd_id = 0u, flags = 0u;
        uint32_t pdu_len = 0u;
        if (!r_u16_le(&r, &cmd_id) || !r_u16_le(&r, &flags) || !r_u32_le(&r, &pdu_len)) {
            return K93_RDP_ERR_TRUNCATED;
        }
        if (pdu_len < 8u || (size_t)(pdu_len - 8u) > r_rem(&r)) {
            return K93_RDP_ERR_BOUNDS;
        }
        const uint8_t *body = NULL;
        size_t body_len = (size_t)(pdu_len - 8u);
        (void)r_slice(&r, body_len, &body);

        RDPReader br;
        r_init(&br, body, body_len);

        switch (cmd_id) {
            case K93_RDPGFX_CMDID_CAPSCONFIRM: {
                uint32_t ver = 0u, dlen = 0u;
                if (r_u32_le(&br, &ver) && r_u32_le(&br, &dlen)) {
                    c->gfx_cap_version = ver;
                }
                break;
            }
            case K93_RDPGFX_CMDID_RESETGRAPHICS: {
                uint32_t gw = 0u, gh = 0u, mon_cnt = 0u;
                if (!r_u32_le(&br, &gw) || !r_u32_le(&br, &gh) || !r_u32_le(&br, &mon_cnt)) {
                    return K93_RDP_ERR_TRUNCATED;
                }
                if (gw >= K93_DESK_MIN_FRAME_WIDTH && gw <= K93_RDP_MAX_FRAME_W &&
                    gh >= K93_DESK_MIN_FRAME_HEIGHT && gh <= K93_RDP_MAX_FRAME_H) {
                    c->width = (uint16_t)gw;
                    c->height = (uint16_t)gh;
                    if (c->cb.on_desktop_resize) {
                        c->cb.on_desktop_resize(c->width, c->height, c->cb.user_ctx);
                    }
                }
                break;
            }
            case K93_RDPGFX_CMDID_CREATESURFACE: {
                uint16_t sid = 0u, sw = 0u, sh = 0u;
                uint8_t pfmt = 0u;
                if (!r_u16_le(&br, &sid) || !r_u16_le(&br, &sw) ||
                    !r_u16_le(&br, &sh) || !r_u8(&br, &pfmt)) {
                    return K93_RDP_ERR_TRUNCATED;
                }
                RDPGFXSurface *slot = rdp_find_surface(c, sid);
                if (!slot) {
                    for (size_t i = 0u; i < K93_RDP_MAX_GFX_SURFACES; i++) {
                        if (!c->surfaces[i].active) {
                            slot = &c->surfaces[i];
                            break;
                        }
                    }
                }
                if (slot) {
                    slot->active = true;
                    slot->surface_id = sid;
                    slot->width = sw;
                    slot->height = sh;
                    slot->pixel_format = pfmt;
                    slot->output_x = 0u;
                    slot->output_y = 0u;
                }
                break;
            }
            case K93_RDPGFX_CMDID_DELETESURFACE: {
                uint16_t sid = 0u;
                if (r_u16_le(&br, &sid)) {
                    RDPGFXSurface *slot = rdp_find_surface(c, sid);
                    if (slot) {
                        memset(slot, 0, sizeof(*slot));
                    }
                }
                break;
            }
            case K93_RDPGFX_CMDID_MAPSURFACETOOUTPUT: {
                uint16_t sid = 0u, res = 0u;
                uint32_t ox = 0u, oy = 0u;
                if (r_u16_le(&br, &sid) && r_u16_le(&br, &res) &&
                    r_u32_le(&br, &ox) && r_u32_le(&br, &oy)) {
                    RDPGFXSurface *slot = rdp_find_surface(c, sid);
                    if (slot) {
                        slot->output_x = ox;
                        slot->output_y = oy;
                    }
                }
                break;
            }
            case K93_RDPGFX_CMDID_STARTFRAME: {
                uint32_t ts = 0u, fid = 0u;
                if (r_u32_le(&br, &ts) && r_u32_le(&br, &fid)) {
                    c->gfx_current_frame_id = fid;
                }
                break;
            }
            case K93_RDPGFX_CMDID_ENDFRAME: {
                uint32_t fid = 0u;
                if (r_u32_le(&br, &fid)) {
                    c->gfx_frames_decoded++;
                    if (c->stream && c->gfx_open) {
                        uint8_t ack[24];
                        size_t ack_len = 0u;
                        if (k93_rdp_gfx_build_frame_ack(0u, fid, c->gfx_frames_decoded,
                                                        ack, sizeof(ack), &ack_len) == K93_RDP_OK) {
                            (void)rdp_send_dynvc_data(c, c->gfx_channel_id, ack, ack_len);
                        }
                    }
                }
                break;
            }
            case K93_RDPGFX_CMDID_WIRETOSURFACE_1: {
                uint16_t sid = 0u, codec_id = 0u;
                uint8_t pfmt = 0u;
                uint16_t left = 0u, top = 0u, right = 0u, bottom = 0u;
                uint32_t bmp_len = 0u;
                if (!r_u16_le(&br, &sid) || !r_u16_le(&br, &codec_id) || !r_u8(&br, &pfmt) ||
                    !r_u16_le(&br, &left) || !r_u16_le(&br, &top) ||
                    !r_u16_le(&br, &right) || !r_u16_le(&br, &bottom) ||
                    !r_u32_le(&br, &bmp_len)) {
                    return K93_RDP_ERR_TRUNCATED;
                }
                if (bmp_len > r_rem(&br)) {
                    return K93_RDP_ERR_BOUNDS;
                }
                const uint8_t *bmp = NULL;
                (void)r_slice(&br, bmp_len, &bmp);

                if (codec_id == K93_RDPGFX_CODECID_AVC420) {
                    const uint8_t *h264 = NULL;
                    size_t h264_len = 0u;
                    int rc = k93_rdp_gfx_parse_avc420_stream(bmp, bmp_len, &h264, &h264_len, NULL);
                    if (rc != K93_RDP_OK) return rc;
                    rdp_emit_h264_frame(c, h264, h264_len);
                } else if (codec_id == K93_RDPGFX_CODECID_AVC444 ||
                           codec_id == K93_RDPGFX_CODECID_AVC444V2) {
                    /* Explicitly reject dual-pass AVC444 on Apple A5 */
                    return K93_RDP_ERR_UNSUPPORTED;
                } else if (codec_id == K93_RDPGFX_CODECID_UNCOMPRESSED) {
                    if (right <= left || bottom <= top ||
                        left >= c->width || top >= c->height ||
                        right > c->width || bottom > c->height) {
                        return K93_RDP_ERR_BOUNDS;
                    }
                    uint16_t rw = (uint16_t)(right - left);
                    uint16_t rh = (uint16_t)(bottom - top);
                    size_t px = 0u, need = 0u;
                    if (rw > K93_RDP_MAX_FRAME_W || rh > K93_RDP_MAX_FRAME_H ||
                        !k93_rdp_mul_size(rw, rh, &px) ||
                        !k93_rdp_mul_size(px, 4u, &need) ||
                        need > bmp_len) {
                        return K93_RDP_ERR_BOUNDS;
                    }
                    c->dirty_rects_received++;
                    if (c->cb.on_dirty_rect) {
                        K93DeskDirtyRect rect;
                        memset(&rect, 0, sizeof(rect));
                        rect.x = left;
                        rect.y = top;
                        rect.width = rw;
                        rect.height = rh;
                        rect.fb_width = c->width;
                        rect.fb_height = c->height;
                        rect.pixels = bmp;
                        rect.stride_bytes = (size_t)rw * 4u;
                        rect.data_len = need;
                        rect.pixel_format = K93_DESK_PIXFMT_BGRA8;
                        rect.is_still_refinement = true;
                        c->cb.on_dirty_rect(&rect, c->cb.user_ctx);
                    }
                }
                break;
            }
            case K93_RDPGFX_CMDID_WIRETOSURFACE_2: {
                uint16_t sid = 0u, codec_id = 0u;
                uint32_t codec_ctx = 0u;
                uint8_t pfmt = 0u;
                uint32_t bmp_len = 0u;
                if (!r_u16_le(&br, &sid) || !r_u16_le(&br, &codec_id) ||
                    !r_u32_le(&br, &codec_ctx) || !r_u8(&br, &pfmt) ||
                    !r_u32_le(&br, &bmp_len)) {
                    return K93_RDP_ERR_TRUNCATED;
                }
                if (bmp_len > r_rem(&br)) {
                    return K93_RDP_ERR_BOUNDS;
                }
                const uint8_t *bmp = NULL;
                (void)r_slice(&br, bmp_len, &bmp);

                if (codec_id == K93_RDPGFX_CODECID_AVC420) {
                    const uint8_t *h264 = NULL;
                    size_t h264_len = 0u;
                    int rc = k93_rdp_gfx_parse_avc420_stream(bmp, bmp_len, &h264, &h264_len, NULL);
                    if (rc != K93_RDP_OK) return rc;
                    rdp_emit_h264_frame(c, h264, h264_len);
                } else if (codec_id == K93_RDPGFX_CODECID_AVC444 ||
                           codec_id == K93_RDPGFX_CODECID_AVC444V2) {
                    return K93_RDP_ERR_UNSUPPORTED;
                }
                break;
            }
            case K93_RDPGFX_CMDID_SOLIDFILL: {
                uint16_t sid = 0u;
                uint8_t b = 0u, g = 0u, red = 0u, a = 0u;
                uint16_t rcnt = 0u;
                if (!r_u16_le(&br, &sid) || !r_u8(&br, &b) || !r_u8(&br, &g) ||
                    !r_u8(&br, &red) || !r_u8(&br, &a) || !r_u16_le(&br, &rcnt)) {
                    return K93_RDP_ERR_TRUNCATED;
                }
                if (rcnt > 256u) return K93_RDP_ERR_BOUNDS;
                for (uint16_t i = 0u; i < rcnt; i++) {
                    uint16_t l = 0u, t = 0u, ri = 0u, bo = 0u;
                    if (!r_u16_le(&br, &l) || !r_u16_le(&br, &t) ||
                        !r_u16_le(&br, &ri) || !r_u16_le(&br, &bo)) {
                        return K93_RDP_ERR_TRUNCATED;
                    }
                    if (ri <= l || bo <= t) continue;
                    if (l >= c->width || t >= c->height ||
                        ri > c->width || bo > c->height) {
                        return K93_RDP_ERR_BOUNDS;
                    }
                    uint16_t rw = (uint16_t)(ri - l);
                    uint16_t rh = (uint16_t)(bo - t);
                    size_t px = 0u, need = 0u;
                    if (rw > K93_RDP_MAX_FRAME_W || rh > K93_RDP_MAX_FRAME_H ||
                        !k93_rdp_mul_size(rw, rh, &px) ||
                        !k93_rdp_mul_size(px, 4u, &need) ||
                        need > K93_RDP_MAX_RECT_BYTES) {
                        return K93_RDP_ERR_BOUNDS;
                    }
                    int rc = rdp_ensure_buf(&c->rect_buf, &c->rect_cap, need, K93_RDP_MAX_RECT_BYTES);
                    if (rc != K93_RDP_OK) return rc;
                    for (size_t k = 0u; k < px; k++) {
                        c->rect_buf[k * 4u + 0u] = b;
                        c->rect_buf[k * 4u + 1u] = g;
                        c->rect_buf[k * 4u + 2u] = red;
                        c->rect_buf[k * 4u + 3u] = 0xFFu;
                    }
                    c->dirty_rects_received++;
                    if (c->cb.on_dirty_rect) {
                        K93DeskDirtyRect rect;
                        memset(&rect, 0, sizeof(rect));
                        rect.x = l; rect.y = t; rect.width = rw; rect.height = rh;
                        rect.fb_width = c->width; rect.fb_height = c->height;
                        rect.pixels = c->rect_buf;
                        rect.stride_bytes = (size_t)rw * 4u;
                        rect.data_len = need;
                        rect.pixel_format = K93_DESK_PIXFMT_BGRA8;
                        c->cb.on_dirty_rect(&rect, c->cb.user_ctx);
                    }
                }
                break;
            }
            default:
                break;
        }
    }
    return K93_RDP_OK;
}

int k93_rdp_client_feed_rdpgfx(K93RDPClient *c, const uint8_t *pdu, size_t len) {
    if (!c || !pdu || len < 2u) {
        return K93_RDP_ERR_INVALID_ARG;
    }
    if (len > K93_RDP_MAX_DYNVC_PDU) {
        return K93_RDP_ERR_BOUNDS;
    }
    if (pdu[0] == 0xE0u || pdu[0] == 0xE1u) {
        size_t cap = (len > 65536u) ? ((len > K93_RDP_MAX_DYNVC_PDU / 2u) ? K93_RDP_MAX_DYNVC_PDU : (len * 2u)) : 131072u;
        if (cap > K93_RDP_MAX_DYNVC_PDU) cap = K93_RDP_MAX_DYNVC_PDU;
        int rc = rdp_ensure_buf(&c->zgfx_buf, &c->zgfx_cap, cap, K93_RDP_MAX_DYNVC_PDU);
        if (rc != K93_RDP_OK) return rc;
        size_t out_len = 0u;
        rc = k93_rdp_zgfx_decompress(pdu, len, c->zgfx_buf, c->zgfx_cap, &out_len);
        if (rc != K93_RDP_OK) return rc;
        return rdp_process_rdpgfx_uncompressed(c, c->zgfx_buf, out_len);
    }
    return rdp_process_rdpgfx_uncompressed(c, pdu, len);
}

static bool rdp_dynvc_read_var(RDPReader *r, uint8_t code, uint32_t *out) {
    if (code == 0u) {
        uint8_t v = 0u;
        if (!r_u8(r, &v)) return false;
        *out = v;
        return true;
    }
    if (code == 1u) {
        uint16_t v = 0u;
        if (!r_u16_le(r, &v)) return false;
        *out = v;
        return true;
    }
    if (code == 2u) {
        return r_u32_le(r, out);
    }
    return false;
}

static RDPDynVCChannel *rdp_find_dvc(K93RDPClient *c, uint32_t ch_id) {
    for (size_t i = 0u; i < K93_RDP_MAX_DYNVC_CHANNELS; i++) {
        if (c->dvc[i].active && c->dvc[i].channel_id == ch_id) {
            return &c->dvc[i];
        }
    }
    return NULL;
}

static void rdp_free_dvc(RDPDynVCChannel *ch) {
    if (!ch) return;
    free(ch->reasm_buf);
    memset(ch, 0, sizeof(*ch));
}

static int rdp_dispatch_dvc_complete(K93RDPClient *c, RDPDynVCChannel *ch,
                                     const uint8_t *data, size_t len) {
    if (strcmp(ch->name, K93_RDP_DVC_NAME_GFX) == 0) {
        return k93_rdp_client_feed_rdpgfx(c, data, len);
    }
    if (strcmp(ch->name, K93_RDP_DVC_NAME_DISP) == 0) {
        /* DISPLAYCONTROL_CAPS_PDU (type = 5) -> nothing to reply until resize requested */
        return K93_RDP_OK;
    }
    return K93_RDP_OK;
}

int k93_rdp_client_feed_drdynvc(K93RDPClient *c, const uint8_t *pdu, size_t len) {
    if (!c || !pdu || len < 1u) {
        return K93_RDP_ERR_INVALID_ARG;
    }
    RDPReader r;
    r_init(&r, pdu, len);
    uint8_t hdr = 0u;
    if (!r_u8(&r, &hdr)) {
        return K93_RDP_ERR_TRUNCATED;
    }

    uint8_t cmd = (uint8_t)((hdr >> 4) & 0x0Fu);
    uint8_t sp = (uint8_t)((hdr >> 2) & 0x03u);
    uint8_t cbid = (uint8_t)(hdr & 0x03u);

    if (cmd == K93_RDP_DYNVC_CMD_CAPS) {
        uint8_t pad = 0u;
        uint16_t ver = 0u;
        if (!r_u8(&r, &pad) || !r_u16_le(&r, &ver)) {
            return K93_RDP_ERR_TRUNCATED;
        }
        if (c->stream && c->ch_drdynvc != 0u) {
            uint8_t rsp[4] = { 0x50u, 0x00u, 0x02u, 0x00u }; /* DYNVC_CAPS_VERSION2 */
            (void)rdp_send_static_vc(c, c->ch_drdynvc, rsp, sizeof(rsp));
        }
        return K93_RDP_OK;
    }

    if (cmd == K93_RDP_DYNVC_CMD_CREATE) {
        uint32_t ch_id = 0u;
        if (!rdp_dynvc_read_var(&r, cbid, &ch_id)) {
            return K93_RDP_ERR_TRUNCATED;
        }
        size_t rem = r_rem(&r);
        if (rem == 0u || rem > 128u) {
            return K93_RDP_ERR_BOUNDS;
        }
        char name[64];
        size_t nlen = (rem < sizeof(name) - 1u) ? rem : (sizeof(name) - 1u);
        memcpy(name, r.buf + r.pos, nlen);
        name[nlen] = '\0';

        bool accept = (strcmp(name, K93_RDP_DVC_NAME_GFX) == 0 && c->cfg.prefer_avc420) ||
                      (strcmp(name, K93_RDP_DVC_NAME_DISP) == 0);
        uint32_t status = accept ? 0x00000000u : 0xC000000Eu; /* STATUS_NO_SUCH_DEVICE */

        if (accept) {
            RDPDynVCChannel *slot = rdp_find_dvc(c, ch_id);
            if (!slot) {
                for (size_t i = 0u; i < K93_RDP_MAX_DYNVC_CHANNELS; i++) {
                    if (!c->dvc[i].active) {
                        slot = &c->dvc[i];
                        break;
                    }
                }
            }
            if (!slot) {
                status = 0xC000009Au; /* STATUS_INSUFFICIENT_RESOURCES */
                accept = false;
            } else {
                rdp_free_dvc(slot);
                slot->active = true;
                slot->channel_id = ch_id;
                snprintf(slot->name, sizeof(slot->name), "%s", name);
                if (strcmp(name, K93_RDP_DVC_NAME_GFX) == 0) {
                    c->gfx_open = true;
                    c->gfx_channel_id = ch_id;
                } else if (strcmp(name, K93_RDP_DVC_NAME_DISP) == 0) {
                    c->disp_open = true;
                    c->disp_channel_id = ch_id;
                }
            }
        }

        if (c->stream && c->ch_drdynvc != 0u) {
            uint8_t rsp[12];
            RDPWriter w;
            w_init(&w, rsp, sizeof(rsp));
            uint8_t out_cbid = rdp_dynvc_cbid(ch_id);
            w_u8(&w, (uint8_t)((K93_RDP_DYNVC_CMD_CREATE << 4) | out_cbid));
            rdp_dynvc_write_id(&w, ch_id, out_cbid);
            w_u32_le(&w, status);
            (void)rdp_send_static_vc(c, c->ch_drdynvc, rsp, w.pos);

            if (accept && strcmp(name, K93_RDP_DVC_NAME_GFX) == 0) {
                uint8_t caps[64];
                size_t caps_len = 0u;
                if (k93_rdp_gfx_build_caps_advertise(caps, sizeof(caps), &caps_len) == K93_RDP_OK) {
                    (void)rdp_send_dynvc_data(c, ch_id, caps, caps_len);
                }
            }
        }
        return K93_RDP_OK;
    }

    if (cmd == K93_RDP_DYNVC_CMD_DATA_FIRST) {
        uint32_t ch_id = 0u, total_len = 0u;
        if (!rdp_dynvc_read_var(&r, cbid, &ch_id) || !rdp_dynvc_read_var(&r, sp, &total_len)) {
            return K93_RDP_ERR_TRUNCATED;
        }
        if (total_len == 0u || total_len > K93_RDP_MAX_DYNVC_PDU) {
            return K93_RDP_ERR_BOUNDS;
        }
        RDPDynVCChannel *ch = rdp_find_dvc(c, ch_id);
        if (!ch) {
            return K93_RDP_OK;
        }
        size_t chunk_len = r_rem(&r);
        if (chunk_len > total_len) {
            return K93_RDP_ERR_BOUNDS;
        }
        if (chunk_len == total_len) {
            ch->reasm_len = 0u;
            ch->reasm_expected = 0u;
            return rdp_dispatch_dvc_complete(c, ch, r.buf + r.pos, chunk_len);
        }
        int rc = rdp_ensure_buf(&ch->reasm_buf, &ch->reasm_cap, total_len, K93_RDP_MAX_DYNVC_PDU);
        if (rc != K93_RDP_OK) return rc;
        memcpy(ch->reasm_buf, r.buf + r.pos, chunk_len);
        ch->reasm_len = chunk_len;
        ch->reasm_expected = total_len;
        return K93_RDP_OK;
    }

    if (cmd == K93_RDP_DYNVC_CMD_DATA) {
        uint32_t ch_id = 0u;
        if (!rdp_dynvc_read_var(&r, cbid, &ch_id)) {
            return K93_RDP_ERR_TRUNCATED;
        }
        RDPDynVCChannel *ch = rdp_find_dvc(c, ch_id);
        if (!ch) {
            return K93_RDP_OK;
        }
        size_t chunk_len = r_rem(&r);
        if (ch->reasm_expected == 0u) {
            return rdp_dispatch_dvc_complete(c, ch, r.buf + r.pos, chunk_len);
        }
        size_t next_len = 0u;
        if (!k93_rdp_add_size(ch->reasm_len, chunk_len, &next_len) ||
            next_len > ch->reasm_expected) {
            ch->reasm_len = 0u;
            ch->reasm_expected = 0u;
            return K93_RDP_ERR_BOUNDS;
        }
        memcpy(ch->reasm_buf + ch->reasm_len, r.buf + r.pos, chunk_len);
        ch->reasm_len = next_len;
        if (ch->reasm_len == ch->reasm_expected) {
            size_t complete_len = ch->reasm_len;
            ch->reasm_len = 0u;
            ch->reasm_expected = 0u;
            return rdp_dispatch_dvc_complete(c, ch, ch->reasm_buf, complete_len);
        }
        return K93_RDP_OK;
    }

    if (cmd == K93_RDP_DYNVC_CMD_CLOSE) {
        uint32_t ch_id = 0u;
        if (!rdp_dynvc_read_var(&r, cbid, &ch_id)) {
            return K93_RDP_ERR_TRUNCATED;
        }
        RDPDynVCChannel *ch = rdp_find_dvc(c, ch_id);
        if (ch) {
            if (c->gfx_open && c->gfx_channel_id == ch_id) c->gfx_open = false;
            if (c->disp_open && c->disp_channel_id == ch_id) c->disp_open = false;
            rdp_free_dvc(ch);
        }
        return K93_RDP_OK;
    }

    return K93_RDP_OK;
}

int k93_rdp_client_feed_fastpath(K93RDPClient *c, const uint8_t *pdu, size_t len) {
    if (!c || !pdu || len < 2u) {
        return K93_RDP_ERR_INVALID_ARG;
    }
    K93RDPFastPathHeader hdr;
    int rc = k93_rdp_fastpath_parse_header(pdu, len, &hdr);
    if (rc != K93_RDP_OK) {
        return rc;
    }

    RDPReader r;
    r_init(&r, hdr.payload, hdr.payload_len);
    while (r_rem(&r) >= 3u) {
        uint8_t uhdr = 0u;
        uint16_t usize = 0u;
        if (!r_u8(&r, &uhdr)) {
            return K93_RDP_ERR_TRUNCATED;
        }
        uint8_t ucode = (uint8_t)(uhdr & 0x0Fu);
        uint8_t comp = (uint8_t)((uhdr >> 6) & 0x03u);
        if ((comp & 0x02u) != 0u) {
            /* Skip optional compressionFlags byte */
            uint8_t cflags = 0u;
            if (!r_u8(&r, &cflags)) return K93_RDP_ERR_TRUNCATED;
        }
        if (!r_u16_le(&r, &usize) || usize > r_rem(&r)) {
            return K93_RDP_ERR_BOUNDS;
        }
        const uint8_t *udata = NULL;
        (void)r_slice(&r, usize, &udata);

        if (ucode == K93_RDP_FP_UPDATE_BITMAP) {
            rc = rdp_dispatch_bitmap_update(c, udata, usize);
            if (rc != K93_RDP_OK) {
                return rc;
            }
        } else if (ucode == K93_RDP_FP_UPDATE_SURFCMDS) {
            RDPReader sr;
            r_init(&sr, udata, usize);
            while (r_rem(&sr) >= 2u) {
                uint16_t scmd = 0u;
                if (!r_u16_le(&sr, &scmd)) break;
                if (scmd == 0x0001u || scmd == 0x0006u) {
                    /* SET_SURFACE_BITS / STREAM_SURFACE_BITS */
                    uint16_t dl = 0u, dt = 0u, dr = 0u, db = 0u;
                    uint8_t bpp = 0u, flags_b = 0u, res = 0u;
                    uint8_t codec = 0u;
                    uint16_t bw = 0u, bh = 0u;
                    uint32_t blen = 0u;
                    if (!r_u16_le(&sr, &dl) || !r_u16_le(&sr, &dt) ||
                        !r_u16_le(&sr, &dr) || !r_u16_le(&sr, &db) ||
                        !r_u8(&sr, &bpp) || !r_u8(&sr, &flags_b) || !r_u8(&sr, &res) ||
                        !r_u8(&sr, &codec) || !r_u16_le(&sr, &bw) || !r_u16_le(&sr, &bh) ||
                        !r_u32_le(&sr, &blen) || blen > r_rem(&sr)) {
                        return K93_RDP_ERR_BOUNDS;
                    }
                    const uint8_t *bptr = NULL;
                    (void)r_slice(&sr, blen, &bptr);
                    if (codec == 0u && bw > 0u && bh > 0u &&
                        bw <= K93_RDP_MAX_FRAME_W && bh <= K93_RDP_MAX_FRAME_H &&
                        dl < c->width && dt < c->height &&
                        (uint32_t)dl + (uint32_t)bw <= (uint32_t)c->width &&
                        (uint32_t)dt + (uint32_t)bh <= (uint32_t)c->height) {
                        size_t px = 0u, need = 0u;
                        if (k93_rdp_mul_size(bw, bh, &px) &&
                            k93_rdp_mul_size(px, 4u, &need) &&
                            need <= K93_RDP_MAX_RECT_BYTES &&
                            rdp_ensure_buf(&c->rect_buf, &c->rect_cap, need, K93_RDP_MAX_RECT_BYTES) == K93_RDP_OK &&
                            k93_rdp_bitmap_raw_to_bgra(bptr, blen, bw, bh, bpp, c->rect_buf, c->rect_cap) == K93_RDP_OK) {
                            c->dirty_rects_received++;
                            if (c->cb.on_dirty_rect) {
                                K93DeskDirtyRect rect;
                                memset(&rect, 0, sizeof(rect));
                                rect.x = dl; rect.y = dt; rect.width = bw; rect.height = bh;
                                rect.fb_width = c->width; rect.fb_height = c->height;
                                rect.pixels = c->rect_buf;
                                rect.stride_bytes = (size_t)bw * 4u;
                                rect.data_len = need;
                                rect.pixel_format = K93_DESK_PIXFMT_BGRA8;
                                c->cb.on_dirty_rect(&rect, c->cb.user_ctx);
                            }
                        }
                    }
                } else if (scmd == 0x0004u) {
                    /* FRAME_MARKER (6 bytes: action u16 + frameId u32) */
                    if (!r_skip(&sr, 6u)) break;
                } else {
                    break;
                }
            }
        }
    }
    return K93_RDP_OK;
}

static int rdp_handle_static_vc_packet(K93RDPClient *c,
                                       uint16_t channel_id,
                                       const uint8_t *data,
                                       size_t len) {
    if (len < 8u) {
        return K93_RDP_ERR_TRUNCATED;
    }
    uint32_t total_len = rdp_load_le32(data);
    uint32_t flags = rdp_load_le32(data + 4u);
    const uint8_t *chunk = data + 8u;
    size_t chunk_len = len - 8u;

    if ((flags & K93_RDP_CHAN_FLAG_COMPRESSED) != 0u) {
        return K93_RDP_OK; /* We advertise VCCAPS_NO_COMPR */
    }

    if (channel_id == c->ch_drdynvc) {
        bool is_first = ((flags & K93_RDP_CHAN_FLAG_FIRST) != 0u);
        bool is_last = ((flags & K93_RDP_CHAN_FLAG_LAST) != 0u);
        if (is_first && is_last) {
            c->svc_reasm_len = 0u;
            c->svc_reasm_expected = 0u;
            return k93_rdp_client_feed_drdynvc(c, chunk, chunk_len);
        }
        if (is_first) {
            if (total_len == 0u || total_len > K93_RDP_MAX_DYNVC_PDU || chunk_len > total_len) {
                return K93_RDP_ERR_BOUNDS;
            }
            int rc = rdp_ensure_buf(&c->svc_reasm_buf, &c->svc_reasm_cap, total_len, K93_RDP_MAX_DYNVC_PDU);
            if (rc != K93_RDP_OK) return rc;
            memcpy(c->svc_reasm_buf, chunk, chunk_len);
            c->svc_reasm_len = chunk_len;
            c->svc_reasm_expected = total_len;
            return K93_RDP_OK;
        }
        if (c->svc_reasm_expected == 0u) {
            return K93_RDP_OK;
        }
        size_t next_len = 0u;
        if (!k93_rdp_add_size(c->svc_reasm_len, chunk_len, &next_len) ||
            next_len > c->svc_reasm_expected) {
            c->svc_reasm_len = 0u;
            c->svc_reasm_expected = 0u;
            return K93_RDP_ERR_BOUNDS;
        }
        memcpy(c->svc_reasm_buf + c->svc_reasm_len, chunk, chunk_len);
        c->svc_reasm_len = next_len;
        if (is_last || c->svc_reasm_len == c->svc_reasm_expected) {
            size_t complete_len = c->svc_reasm_len;
            c->svc_reasm_len = 0u;
            c->svc_reasm_expected = 0u;
            return k93_rdp_client_feed_drdynvc(c, c->svc_reasm_buf, complete_len);
        }
        return K93_RDP_OK;
    }

    if (channel_id == c->ch_cliprdr && chunk_len >= 8u) {
        uint16_t msg_type = (uint16_t)((uint16_t)chunk[0] | ((uint16_t)chunk[1] << 8));
        uint32_t data_len = rdp_load_le32(chunk + 4u);
        if (msg_type == K93_RDP_CLIPRDR_CB_FORMAT_DATA_RSP &&
            data_len <= chunk_len - 8u && data_len <= K93_RDP_MAX_CLIPBOARD_BYTES) {
            /* Decode UTF-16LE clipboard text (including surrogate pairs) to valid UTF-8 */
            const uint8_t *u16 = chunk + 8u;
            char utf8[1024];
            size_t upos = 0u;
            for (size_t i = 0u; i + 1u < data_len && upos + 4u < sizeof(utf8); i += 2u) {
                uint16_t cu = (uint16_t)((uint16_t)u16[i] | ((uint16_t)u16[i + 1u] << 8));
                if (cu == 0u) break;
                uint32_t cp = cu;
                if (cu >= 0xD800u && cu <= 0xDBFFu) {
                    if (i + 3u < data_len) {
                        uint16_t lo = (uint16_t)((uint16_t)u16[i + 2u] | ((uint16_t)u16[i + 3u] << 8));
                        if (lo >= 0xDC00u && lo <= 0xDFFFu) {
                            cp = 0x10000u + (((uint32_t)(cu - 0xD800u) << 10) | (uint32_t)(lo - 0xDC00u));
                            i += 2u;
                        } else {
                            cp = 0xFFFDu;
                        }
                    } else {
                        cp = 0xFFFDu;
                    }
                } else if (cu >= 0xDC00u && cu <= 0xDFFFu) {
                    cp = 0xFFFDu;
                }
                if (cp < 0x80u) {
                    utf8[upos++] = (char)cp;
                } else if (cp < 0x800u) {
                    utf8[upos++] = (char)(0xC0u | (cp >> 6));
                    utf8[upos++] = (char)(0x80u | (cp & 0x3Fu));
                } else if (cp < 0x10000u) {
                    utf8[upos++] = (char)(0xE0u | (cp >> 12));
                    utf8[upos++] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
                    utf8[upos++] = (char)(0x80u | (cp & 0x3Fu));
                } else {
                    utf8[upos++] = (char)(0xF0u | (cp >> 18));
                    utf8[upos++] = (char)(0x80u | ((cp >> 12) & 0x3Fu));
                    utf8[upos++] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
                    utf8[upos++] = (char)(0x80u | (cp & 0x3Fu));
                }
            }
            utf8[upos] = '\0';
            if (upos > 0u && c->cb.on_clipboard_text) {
                c->cb.on_clipboard_text(utf8, upos, c->cb.user_ctx);
            }
        }
    }
    return K93_RDP_OK;
}

static int rdp_handle_slowpath_pdu(K93RDPClient *c, const uint8_t *tpkt, size_t len) {
    const uint8_t *mcs = NULL;
    size_t mcs_len = 0u;
    int rc = k93_rdp_x224_unwrap_data(tpkt, len, &mcs, &mcs_len);
    if (rc != K93_RDP_OK) return rc;

    uint16_t init_id = 0u, ch_id = 0u;
    const uint8_t *payload = NULL;
    size_t payload_len = 0u;
    rc = k93_rdp_mcs_parse_send_data_ind(mcs, mcs_len, &init_id, &ch_id, &payload, &payload_len);
    if (rc != K93_RDP_OK) return rc;

    if (ch_id != c->io_channel_id) {
        return rdp_handle_static_vc_packet(c, ch_id, payload, payload_len);
    }

    if (payload_len < 6u) {
        return K93_RDP_OK;
    }
    uint16_t pdu_type = (uint16_t)((uint16_t)payload[2] | ((uint16_t)payload[3] << 8));
    uint16_t type_low = (uint16_t)(pdu_type & 0x000Fu);

    if (type_low == (K93_RDP_PDUTYPE_DEACTIVATEALL & 0x000Fu)) {
        return K93_RDP_OK;
    }
    if (type_low == (K93_RDP_PDUTYPE_DEMANDACTIVE & 0x000Fu)) {
        /* Server initiated capability reactivation (e.g. after resize) */
        uint32_t sid = 0u;
        if (k93_rdp_parse_demand_active_pdu(payload, payload_len, &sid) == K93_RDP_OK) {
            c->share_id = sid;
            uint8_t confirm[1024];
            size_t clen = 0u;
            if (k93_rdp_build_confirm_active_pdu(c->share_id, c->user_id, c->width, c->height,
                                                 confirm, sizeof(confirm), &clen) == K93_RDP_OK) {
                (void)rdp_send_mcs_channel(c, c->io_channel_id, confirm, clen);
            }
        }
        return K93_RDP_OK;
    }
    if (type_low == (K93_RDP_PDUTYPE_DATAPDU & 0x000Fu) && payload_len >= 20u) {
        uint8_t pdu_type2 = payload[14];
        if (pdu_type2 == K93_RDP_PDUTYPE2_UPDATE) {
            uint16_t utype = (uint16_t)((uint16_t)payload[18] | ((uint16_t)payload[19] << 8));
            if (utype == 0x0001u) {
                return rdp_dispatch_bitmap_update(c, payload + 18u, payload_len - 18u);
            }
        }
    }
    return K93_RDP_OK;
}

/* =========================================================================
 * Client Lifecycle, Handshake Sequence, Polling & Outbound Controls
 * ========================================================================= */

void k93_rdp_client_config_init(K93RDPClientConfig *cfg) {
    if (!cfg) {
        return;
    }
    memset(cfg, 0, sizeof(*cfg));
    cfg->port = K93_DESK_PORT_RDP;
    cfg->width = K93_DESK_DEFAULT_WIDTH;
    cfg->height = K93_DESK_DEFAULT_HEIGHT;
    cfg->tls_enabled = true;
    cfg->allow_nla = true;
    cfg->allow_self_signed = false; /* Fail-closed default */
    cfg->prefer_avc420 = true;
    cfg->timeout_ms = K93_RDP_DEFAULT_TIMEOUT_MS;
}

void k93_rdp_client_config_from_profile(K93RDPClientConfig *cfg,
                                        const K93DeskHostProfile *profile) {
    if (!cfg) {
        return;
    }
    k93_rdp_client_config_init(cfg);
    if (!profile) {
        return;
    }
    const char *addr = k93_desk_effective_host_address(profile);
    snprintf(cfg->host, sizeof(cfg->host), "%s", addr ? addr : "");
    cfg->port = k93_desk_effective_host_port(profile);
    if (cfg->port == 0u) cfg->port = K93_DESK_PORT_RDP;
    cfg->width = rdp_clamp_dim(profile->width, K93_DESK_DEFAULT_WIDTH);
    cfg->height = rdp_clamp_dim(profile->height, K93_DESK_DEFAULT_HEIGHT);
    snprintf(cfg->username, sizeof(cfg->username), "%s", profile->username);
    snprintf(cfg->domain, sizeof(cfg->domain), "%s", profile->domain);
    snprintf(cfg->password, sizeof(cfg->password), "%s", profile->credential_key);
    snprintf(cfg->pinned_cert_sha256, sizeof(cfg->pinned_cert_sha256), "%s",
             profile->cert_fingerprint_sha256);
    cfg->tls_enabled = profile->tls_enabled;
    cfg->allow_nla = profile->tls_enabled && (profile->username[0] != '\0');
    cfg->allow_self_signed = profile->tls_allow_tofu;
    cfg->prefer_avc420 = true;
}

K93RDPClient *k93_rdp_client_create(const K93RDPClientConfig *cfg,
                                    const K93RDPClientCallbacks *callbacks) {
    K93RDPClient *c = (K93RDPClient *)calloc(1u, sizeof(K93RDPClient));
    if (!c) {
        return NULL;
    }
    if (cfg) {
        c->cfg = *cfg;
    } else {
        k93_rdp_client_config_init(&c->cfg);
    }
    if (callbacks) {
        c->cb = *callbacks;
    }
    c->width = rdp_clamp_dim(c->cfg.width, K93_DESK_DEFAULT_WIDTH);
    c->height = rdp_clamp_dim(c->cfg.height, K93_DESK_DEFAULT_HEIGHT);
    c->io_channel_id = 1003u;
    c->state = K93_DESK_STATE_DISCONNECTED;
    return c;
}

int k93_rdp_validate_selected_protocol(uint32_t requested_protocols,
                                       const K93RDPX224Confirm *confirm) {
    if (!confirm || confirm->is_failure) {
        return K93_RDP_ERR_NEG_FAILURE;
    }
    if (requested_protocols == K93_RDP_SEC_PROTOCOL_RDP) {
        return (confirm->selected_protocol == K93_RDP_SEC_PROTOCOL_RDP)
            ? K93_RDP_OK : K93_RDP_ERR_TLS;
    }
    uint32_t sel = confirm->selected_protocol;
    if (!confirm->has_neg_rsp || sel == K93_RDP_SEC_PROTOCOL_RDP ||
        (sel & (sel - 1u)) != 0u || (sel & requested_protocols) != sel) {
        return K93_RDP_ERR_TLS;
    }
    return K93_RDP_OK;
}

static int rdp_handshake_on_stream(K93RDPClient *c) {
    uint8_t buf[2048];
    size_t out_len = 0u;
    bool is_fp = false;
    size_t in_len = 0u;

    /* 1. X.224 Connection Request / Confirm */
    uint32_t req_proto = K93_RDP_SEC_PROTOCOL_RDP;
    if (c->cfg.tls_enabled) {
        if (!k93_tls_is_available()) {
            rdp_set_err(c, "TLS required by RDP profile but Mbed TLS is unavailable");
            return K93_RDP_ERR_TLS;
        }
        req_proto = K93_RDP_SEC_PROTOCOL_SSL;
        if (c->cfg.allow_nla) {
            req_proto |= K93_RDP_SEC_PROTOCOL_HYBRID;
        }
    }

    int rc = k93_rdp_x224_build_conn_req(c->cfg.username, req_proto, buf, sizeof(buf), &out_len);
    if (rc != K93_RDP_OK) return rc;
    rc = rdp_io_write_all(c, buf, out_len);
    if (rc != K93_RDP_OK) return rc;

    rc = rdp_io_read_pdu(c, &is_fp, &in_len);
    if (rc != K93_RDP_OK || is_fp) {
        rdp_set_err(c, "Failed reading X.224 Connection Confirm");
        return (rc != K93_RDP_OK) ? rc : K93_RDP_ERR_PROTOCOL;
    }

    K93RDPX224Confirm conf;
    rc = k93_rdp_x224_parse_conn_confirm(c->pdu_buf, in_len, &conf);
    if (rc != K93_RDP_OK) {
        rdp_set_err(c, conf.is_failure ? "RDP security negotiation rejected by host"
                                       : "Invalid X.224 Connection Confirm");
        return rc;
    }
    rc = k93_rdp_validate_selected_protocol(req_proto, &conf);
    if (rc != K93_RDP_OK) {
        rdp_set_err(c, "RDP security downgrade or invalid protocol selection rejected");
        return rc;
    }
    c->selected_protocol = conf.selected_protocol;

    /* 2. Upgrade to TLS 1.2/1.3 (+ CredSSP NLA if HYBRID selected) */
    if (c->selected_protocol == K93_RDP_SEC_PROTOCOL_SSL ||
        c->selected_protocol == K93_RDP_SEC_PROTOCOL_HYBRID ||
        c->selected_protocol == K93_RDP_SEC_PROTOCOL_HYBRID_EX) {
        rc = rdp_tls_upgrade(c);
        if (rc != K93_RDP_OK) {
            return rc;
        }
        if (c->selected_protocol == K93_RDP_SEC_PROTOCOL_HYBRID ||
            c->selected_protocol == K93_RDP_SEC_PROTOCOL_HYBRID_EX) {
            rc = rdp_perform_credssp_nla(c);
            if (rc != K93_RDP_OK) {
                return rc;
            }
        }
    }

    /* 3. MCS Connect-Initial / Connect-Response */
    rc = k93_rdp_mcs_build_connect_initial(c->width, c->height, c->selected_protocol,
                                           "K93Desk", buf, sizeof(buf), &out_len);
    if (rc != K93_RDP_OK) return rc;
    rc = rdp_io_write_all(c, buf, out_len);
    if (rc != K93_RDP_OK) return rc;

    rc = rdp_io_read_pdu(c, &is_fp, &in_len);
    if (rc != K93_RDP_OK || is_fp) return (rc != K93_RDP_OK) ? rc : K93_RDP_ERR_PROTOCOL;

    const uint8_t *mcs = NULL;
    size_t mcs_len = 0u;
    rc = k93_rdp_x224_unwrap_data(c->pdu_buf, in_len, &mcs, &mcs_len);
    if (rc != K93_RDP_OK) return rc;

    K93RDPMCSConnectInfo mcs_info;
    rc = k93_rdp_mcs_parse_connect_response(mcs, mcs_len, &mcs_info);
    if (rc != K93_RDP_OK) {
        rdp_set_err(c, "Invalid MCS Connect-Response");
        return rc;
    }
    c->io_channel_id = mcs_info.io_channel_id;
    c->ch_rdpdr = (mcs_info.channel_count > 0u) ? mcs_info.channel_ids[0] : 0u;
    c->ch_cliprdr = (mcs_info.channel_count > 1u) ? mcs_info.channel_ids[1] : 0u;
    c->ch_drdynvc = (mcs_info.channel_count > 2u) ? mcs_info.channel_ids[2] : 0u;

    /* 4. MCS ErectDomain + AttachUser */
    rc = k93_rdp_mcs_build_erect_domain(buf, sizeof(buf), &out_len);
    if (rc == K93_RDP_OK) rc = rdp_io_write_all(c, buf, out_len);
    if (rc == K93_RDP_OK) rc = k93_rdp_mcs_build_attach_user(buf, sizeof(buf), &out_len);
    if (rc == K93_RDP_OK) rc = rdp_io_write_all(c, buf, out_len);
    if (rc != K93_RDP_OK) return rc;

    rc = rdp_io_read_pdu(c, &is_fp, &in_len);
    if (rc != K93_RDP_OK || is_fp) return (rc != K93_RDP_OK) ? rc : K93_RDP_ERR_PROTOCOL;
    rc = k93_rdp_x224_unwrap_data(c->pdu_buf, in_len, &mcs, &mcs_len);
    if (rc == K93_RDP_OK) rc = k93_rdp_mcs_parse_attach_user_confirm(mcs, mcs_len, &c->user_id);
    if (rc != K93_RDP_OK) return rc;

    /* 5. MCS ChannelJoin: user_id, io_channel_id, rdpdr, cliprdr, drdynvc */
    uint16_t join_list[5] = {
        c->user_id, c->io_channel_id, c->ch_rdpdr, c->ch_cliprdr, c->ch_drdynvc
    };
    for (size_t i = 0u; i < 5u; i++) {
        if (join_list[i] == 0u) continue;
        rc = k93_rdp_mcs_build_channel_join(c->user_id, join_list[i], buf, sizeof(buf), &out_len);
        if (rc == K93_RDP_OK) rc = rdp_io_write_all(c, buf, out_len);
        if (rc != K93_RDP_OK) return rc;

        rc = rdp_io_read_pdu(c, &is_fp, &in_len);
        if (rc != K93_RDP_OK || is_fp) return (rc != K93_RDP_OK) ? rc : K93_RDP_ERR_PROTOCOL;
        rc = k93_rdp_x224_unwrap_data(c->pdu_buf, in_len, &mcs, &mcs_len);
        uint16_t joined = 0u;
        if (rc == K93_RDP_OK) rc = k93_rdp_mcs_parse_channel_join_confirm(mcs, mcs_len, &joined);
        if (rc != K93_RDP_OK) return rc;
    }

    /* 6. Client Info PDU */
    bool include_creds = (c->selected_protocol == K93_RDP_SEC_PROTOCOL_SSL);
    rc = k93_rdp_build_client_info_pdu(c->cfg.domain, c->cfg.username, c->cfg.password,
                                       include_creds, buf, sizeof(buf), &out_len);
    if (rc == K93_RDP_OK) {
        rc = rdp_send_mcs_channel(c, c->io_channel_id, buf, out_len);
    }
    k93_rdp_secure_zero(buf, sizeof(buf));
    if (rc != K93_RDP_OK) return rc;

    /* 7. Read License PDU(s) until Demand Active PDU arrives */
    bool got_demand_active = false;
    for (int attempt = 0; attempt < 8 && !got_demand_active; attempt++) {
        rc = rdp_io_read_pdu(c, &is_fp, &in_len);
        if (rc != K93_RDP_OK) return rc;
        if (is_fp) continue;
        rc = k93_rdp_x224_unwrap_data(c->pdu_buf, in_len, &mcs, &mcs_len);
        if (rc != K93_RDP_OK) return rc;
        uint16_t init_id = 0u, ch_id = 0u;
        const uint8_t *payload = NULL;
        size_t payload_len = 0u;
        rc = k93_rdp_mcs_parse_send_data_ind(mcs, mcs_len, &init_id, &ch_id, &payload, &payload_len);
        if (rc != K93_RDP_OK) return rc;

        if (ch_id != c->io_channel_id) {
            (void)rdp_handle_static_vc_packet(c, ch_id, payload, payload_len);
            continue;
        }
        /* Check if Server License Packet (SEC_LICENSE_PKT = 0x0080, flagsHi == 0) */
        if (payload_len >= 4u) {
            uint16_t sec_flags = (uint16_t)((uint16_t)payload[0] | ((uint16_t)payload[1] << 8));
            uint16_t sec_flags_hi = (uint16_t)((uint16_t)payload[2] | ((uint16_t)payload[3] << 8));
            if (sec_flags_hi == 0u && (sec_flags & K93_RDP_SEC_LICENSE_PKT) != 0u) {
                continue;
            }
        }
        if (k93_rdp_parse_demand_active_pdu(payload, payload_len, &c->share_id) == K93_RDP_OK) {
            got_demand_active = true;
        }
    }
    if (!got_demand_active) {
        rdp_set_err(c, "Did not receive RDP Demand Active PDU");
        return K93_RDP_ERR_PROTOCOL;
    }

    /* 8. Send Confirm Active + Synchronize + Control Cooperate + Request Control + Font List */
    rc = k93_rdp_build_confirm_active_pdu(c->share_id, c->user_id, c->width, c->height,
                                          buf, sizeof(buf), &out_len);
    if (rc == K93_RDP_OK) rc = rdp_send_mcs_channel(c, c->io_channel_id, buf, out_len);
    if (rc != K93_RDP_OK) return rc;

    /* Synchronize (messageType = 1, targetUser = user_id) */
    uint8_t sync_body[4] = { 0x01u, 0x00u, (uint8_t)(c->user_id & 0xFFu), (uint8_t)(c->user_id >> 8) };
    rc = rdp_build_share_data_pdu(c->share_id, c->user_id, K93_RDP_PDUTYPE2_SYNCHRONIZE,
                                  sync_body, sizeof(sync_body), buf, sizeof(buf), &out_len);
    if (rc == K93_RDP_OK) rc = rdp_send_mcs_channel(c, c->io_channel_id, buf, out_len);

    /* Control Cooperate (action = 4) */
    uint8_t coop_body[8] = { 0x04u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u };
    if (rc == K93_RDP_OK) {
        rc = rdp_build_share_data_pdu(c->share_id, c->user_id, K93_RDP_PDUTYPE2_CONTROL,
                                      coop_body, sizeof(coop_body), buf, sizeof(buf), &out_len);
    }
    if (rc == K93_RDP_OK) rc = rdp_send_mcs_channel(c, c->io_channel_id, buf, out_len);

    /* Control Request Control (action = 1) */
    uint8_t reqc_body[8] = { 0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u };
    if (rc == K93_RDP_OK) {
        rc = rdp_build_share_data_pdu(c->share_id, c->user_id, K93_RDP_PDUTYPE2_CONTROL,
                                      reqc_body, sizeof(reqc_body), buf, sizeof(buf), &out_len);
    }
    if (rc == K93_RDP_OK) rc = rdp_send_mcs_channel(c, c->io_channel_id, buf, out_len);

    /* Font List (numberFonts=0, totalNumFonts=0, listFlags=3, entrySize=50) */
    uint8_t font_body[8] = { 0x00u, 0x00u, 0x00u, 0x00u, 0x03u, 0x00u, 0x32u, 0x00u };
    if (rc == K93_RDP_OK) {
        rc = rdp_build_share_data_pdu(c->share_id, c->user_id, K93_RDP_PDUTYPE2_FONTLIST,
                                      font_body, sizeof(font_body), buf, sizeof(buf), &out_len);
    }
    if (rc == K93_RDP_OK) rc = rdp_send_mcs_channel(c, c->io_channel_id, buf, out_len);

    if (rc == K93_RDP_OK) {
        rdp_set_state(c, K93_DESK_STATE_STREAMING, "RDP session active");
    }
    return rc;
}

int k93_rdp_client_connect(K93RDPClient *c) {
    if (!c || c->cfg.host[0] == '\0' || c->cfg.port == 0u) {
        return K93_RDP_ERR_INVALID_ARG;
    }
    k93_rdp_client_disconnect(c);
    rdp_set_state(c, K93_DESK_STATE_CONNECTING, "Connecting TCP...");

    K93TLSStreamConfig scfg;
    k93_tls_config_init(&scfg, false); /* Always start plain TCP for X.224 negotiation */
    scfg.timeout_ms = (c->cfg.timeout_ms > 0u) ? c->cfg.timeout_ms : K93_RDP_DEFAULT_TIMEOUT_MS;

    K93TLSStream *stream = NULL;
    int src = k93_stream_connect(c->cfg.host, c->cfg.port, &scfg, &stream);
    if (src != K93_STREAM_OK || !stream) {
        rdp_set_err(c, "TCP connection failed");
        rdp_set_state(c, K93_DESK_STATE_ERROR, "TCP connection failed");
        return (src == K93_STREAM_ERR_TIMEOUT) ? K93_RDP_ERR_TIMEOUT : K93_RDP_ERR_IO;
    }
    return k93_rdp_client_connect_stream(c, stream);
}

int k93_rdp_client_connect_stream(K93RDPClient *c, K93TLSStream *stream) {
    if (!c || !stream) {
        return K93_RDP_ERR_INVALID_ARG;
    }
    if (c->stream && c->stream != stream) {
        k93_rdp_client_disconnect(c);
    }
    c->stream = stream;
    rdp_set_state(c, K93_DESK_STATE_CONNECTING, "Negotiating RDP session...");

    int rc = rdp_handshake_on_stream(c);
    if (rc != K93_RDP_OK) {
        if (c->last_error[0] == '\0') {
            rdp_set_err(c, "RDP handshake failed");
        }
        rdp_set_state(c, K93_DESK_STATE_ERROR, c->last_error);
        rdp_tls_teardown(c);
        k93_stream_close(c->stream);
        c->stream = NULL;
        return rc;
    }
    return K93_RDP_OK;
}

int k93_rdp_client_poll(K93RDPClient *c, int timeout_ms) {
    if (!c || !c->stream) {
        return K93_RDP_ERR_CLOSED;
    }

    if (!rdp_io_has_buffered(c)) {
        int fd = k93_stream_get_fd(c->stream);
        if (fd < 0) {
            return K93_RDP_ERR_CLOSED;
        }
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int pr = poll(&pfd, 1, timeout_ms);
        if (pr == 0) {
            return 0;
        }
        if (pr < 0) {
            if (errno == EINTR) return 0;
            return K93_RDP_ERR_IO;
        }
        if ((pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0 &&
            (pfd.revents & POLLIN) == 0) {
            return K93_RDP_ERR_CLOSED;
        }
    }

    bool is_fp = false;
    size_t pdu_len = 0u;
    int rc = rdp_io_read_pdu(c, &is_fp, &pdu_len);
    if (rc != K93_RDP_OK) {
        return rc;
    }

    if (is_fp) {
        rc = k93_rdp_client_feed_fastpath(c, c->pdu_buf, pdu_len);
    } else {
        rc = rdp_handle_slowpath_pdu(c, c->pdu_buf, pdu_len);
    }
    return (rc == K93_RDP_OK) ? 1 : rc;
}

int k93_rdp_client_send_input(K93RDPClient *c, const K93DeskInputEvent *ev) {
    if (!c || !ev || !c->stream) {
        return K93_RDP_ERR_INVALID_ARG;
    }
    if (ev->kind == K93_DESK_INPUT_POINTER_ABS) {
        c->cur_mouse_x = rdp_clamp_coord(ev->x, c->width);
        c->cur_mouse_y = rdp_clamp_coord(ev->y, c->height);
    } else if (ev->kind == K93_DESK_INPUT_POINTER_REL) {
        c->cur_mouse_x = rdp_clamp_coord((int32_t)c->cur_mouse_x + ev->dx, c->width);
        c->cur_mouse_y = rdp_clamp_coord((int32_t)c->cur_mouse_y + ev->dy, c->height);
    }

    uint8_t buf[1024];
    size_t len = 0u;
    int rc = k93_rdp_encode_input_event(ev, c->cur_mouse_x, c->cur_mouse_y,
                                        c->width, c->height,
                                        buf, sizeof(buf), &len);
    if (rc != K93_RDP_OK || len == 0u) {
        return rc;
    }
    return rdp_io_write_all(c, buf, len);
}

int k93_rdp_client_send_display_resize(K93RDPClient *c, uint16_t width, uint16_t height) {
    if (!c || !c->stream) {
        return K93_RDP_ERR_CLOSED;
    }
    if (!c->disp_open || c->ch_drdynvc == 0u) {
        return K93_RDP_ERR_UNSUPPORTED;
    }
    uint8_t disp_pdu[64];
    size_t disp_len = 0u;
    int rc = k93_rdp_disp_build_monitor_layout(width, height, disp_pdu, sizeof(disp_pdu), &disp_len);
    if (rc != K93_RDP_OK) {
        return rc;
    }
    return rdp_send_dynvc_data(c, c->disp_channel_id, disp_pdu, disp_len);
}

int k93_rdp_client_send_refresh_rect(K93RDPClient *c) {
    if (!c || !c->stream || c->io_channel_id == 0u) {
        return K93_RDP_ERR_CLOSED;
    }
    /* TS_REFRESH_RECT_PDU: numberOfAreas(1), pad3Octets(3), InclusiveRect(8) */
    uint8_t body[12];
    RDPWriter w;
    w_init(&w, body, sizeof(body));
    w_u8(&w, 1u);
    w_zeros(&w, 3u);
    w_u16_le(&w, 0u);
    w_u16_le(&w, 0u);
    w_u16_le(&w, (c->width > 0u) ? (uint16_t)(c->width - 1u) : 0u);
    w_u16_le(&w, (c->height > 0u) ? (uint16_t)(c->height - 1u) : 0u);

    uint8_t pdu[64];
    size_t pdu_len = 0u;
    int rc = rdp_build_share_data_pdu(c->share_id, c->user_id, K93_RDP_PDUTYPE2_REFRESH_RECT,
                                      body, sizeof(body), pdu, sizeof(pdu), &pdu_len);
    if (rc != K93_RDP_OK) {
        return rc;
    }
    return rdp_send_mcs_channel(c, c->io_channel_id, pdu, pdu_len);
}

void k93_rdp_client_shutdown_socket(K93RDPClient *c) {
    if (!c || !c->stream) {
        return;
    }
    int fd = k93_stream_get_fd(c->stream);
    if (fd >= 0) {
        (void)shutdown(fd, SHUT_RDWR);
    }
}

void k93_rdp_client_disconnect(K93RDPClient *c) {
    if (!c) {
        return;
    }
    rdp_tls_teardown(c);
    if (c->stream) {
        k93_stream_close(c->stream);
        c->stream = NULL;
    }
    for (size_t i = 0u; i < K93_RDP_MAX_DYNVC_CHANNELS; i++) {
        rdp_free_dvc(&c->dvc[i]);
    }
    free(c->svc_reasm_buf);
    c->svc_reasm_buf = NULL;
    c->svc_reasm_cap = 0u;
    c->svc_reasm_len = 0u;
    c->svc_reasm_expected = 0u;

    memset(c->surfaces, 0, sizeof(c->surfaces));
    c->gfx_open = false;
    c->disp_open = false;
    c->using_h264 = false;
    k93_rdp_secure_zero(c->cfg.password, sizeof(c->cfg.password));
    c->state = K93_DESK_STATE_DISCONNECTED;
}

void k93_rdp_client_destroy(K93RDPClient *c) {
    if (!c) {
        return;
    }
    k93_rdp_client_disconnect(c);
    free(c->rect_buf);
    free(c->zgfx_buf);
    free(c->pdu_buf);
    k93_rdp_secure_zero(c, sizeof(*c));
    free(c);
}

void k93_rdp_client_get_stats(const K93RDPClient *c, K93DeskSessionStats *out_stats) {
    if (!out_stats) {
        return;
    }
    memset(out_stats, 0, sizeof(*out_stats));
    out_stats->protocol = K93_DESK_PROTO_RDP;
    if (!c) {
        out_stats->state = K93_DESK_STATE_DISCONNECTED;
        return;
    }
    out_stats->state = c->state;
    out_stats->frames_received = c->frames_received;
    out_stats->dirty_rects_received = c->dirty_rects_received;
    out_stats->bytes_received = c->bytes_received;
    out_stats->bytes_sent = c->bytes_sent;
    out_stats->video_width = c->width;
    out_stats->video_height = c->height;
    out_stats->using_h264 = c->using_h264;
    out_stats->is_still_444 = !c->using_h264;
    out_stats->is_tls_encrypted = c->tls_active;
    snprintf(out_stats->mode_name, sizeof(out_stats->mode_name), "%s",
             c->using_h264 ? "RDP AVC420 H.264" : "RDP Bitmap 4:4:4");
    snprintf(out_stats->status_message, sizeof(out_stats->status_message), "%s",
             c->last_error[0] ? c->last_error : k93_desk_state_name(c->state));
}

const char *k93_rdp_client_last_error(const K93RDPClient *c) {
    return c ? c->last_error : "";
}

uint32_t k93_rdp_client_selected_protocol(const K93RDPClient *c) {
    return c ? c->selected_protocol : 0u;
}

uint16_t k93_rdp_client_width(const K93RDPClient *c) {
    return c ? c->width : 0u;
}

uint16_t k93_rdp_client_height(const K93RDPClient *c) {
    return c ? c->height : 0u;
}

bool k93_rdp_client_is_gfx_active(const K93RDPClient *c) {
    return c ? c->gfx_open : false;
}

bool k93_rdp_client_is_disp_active(const K93RDPClient *c) {
    return c ? c->disp_open : false;
}

bool k93_rdp_client_is_tls_active(const K93RDPClient *c) {
    return c ? c->tls_active : false;
}
