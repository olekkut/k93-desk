/*
 * k93beam_wire.h
 * K93Desk v1.3.0 - Self-contained K93BM1 Wire Protocol, HMAC-SHA256,
 * AVCC->Annex-B Converter, Zlib Still-4:4:4 Tile Codec & macOS Input Mapper
 *
 * Byte-for-byte compatible with src/backends/beam/K93BeamProto.{h,c} and
 * host/k93beam-host/k93beam_host.py.
 *
 * Zero third-party dependencies:
 *   - macOS (__APPLE__): uses system <CommonCrypto/CommonHMAC.h> and <zlib.h>
 *   - Portable C99 host tests: built-in RFC 6234 SHA-256 / RFC 2104 HMAC-SHA256 + <zlib.h>
 */

#ifndef K93BEAM_WIRE_H
#define K93BEAM_WIRE_H

#ifndef __APPLE__
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif

#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <unistd.h>
#include <zlib.h>

#ifdef __APPLE__
#include <CommonCrypto/CommonHMAC.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * K93BM1 Wire Constants (Exact Match with K93BeamProto.h)
 * ========================================================================= */

#define K93W_HOST_VERSION           "1.3.0"
#define K93W_BONJOUR_SERVICE_TYPE   "_k93beam._tcp."
#define K93W_MAGIC_STR              "K93BM1"
#define K93W_MAGIC_LEN              6u
#define K93W_PROTO_VERSION          1u
#define K93W_DEFAULT_PORT           49300u

#define K93W_HEADER_SIZE            24u
#define K93W_HELLO_BODY_SIZE        40u
#define K93W_HELLO_PAYLOAD_SIZE     72u
#define K93W_WELCOME_BODY_SIZE      44u
#define K93W_WELCOME_PAYLOAD_SIZE   76u
#define K93W_VIDEO_SUBHDR_SIZE      16u
#define K93W_TILE_SUBHDR_SIZE       24u
#define K93W_AUDIO_SUBHDR_SIZE      16u
#define K93W_INPUT_PAYLOAD_SIZE     16u
#define K93W_INPUT_ACK_PAYLOAD_SIZE 12u
#define K93W_PING_PAYLOAD_SIZE      16u
#define K93W_KEYFRAME_REQ_SIZE      8u
#define K93W_MODE_CTRL_SIZE         16u
#define K93W_BYE_PAYLOAD_SIZE       4u

#define K93W_NONCE_LEN              16u
#define K93W_HMAC_LEN               32u
#define K93W_MAX_TOKEN_LEN          128u

#define K93W_HELLO_DOMAIN           "K93BM1-HELLO"
#define K93W_HELLO_DOMAIN_LEN       12u
#define K93W_WELCOME_DOMAIN         "K93BM1-WELCOME"
#define K93W_WELCOME_DOMAIN_LEN     14u

/* Bounds */
#define K93W_MIN_DIM                64u
#define K93W_MAX_DIM                2048u
#define K93W_DEFAULT_WIDTH          1024u
#define K93W_DEFAULT_HEIGHT         768u
#define K93W_DEFAULT_FPS            60u
#define K93W_DEFAULT_IDLE_FPS       3u
#define K93W_DEFAULT_STILL_DELAY_MS 250u
#define K93W_DEFAULT_BITRATE_KBPS   8000u
#define K93W_MIN_BITRATE_KBPS       500u
#define K93W_MAX_BITRATE_KBPS       25000u

#define K93W_MAX_PAYLOAD_SIZE        (4u * 1024u * 1024u)
#define K93W_MAX_VIDEO_PAYLOAD_SIZE  (2u * 1024u * 1024u)
#define K93W_MAX_TILE_RAW_BYTES      (4u * 1024u * 1024u)
#define K93W_STILL_BAND_TARGET_BYTES (512u * 1024u)
#define K93W_MAX_CTRL_PAYLOAD_SIZE   4096u

/* BYE Reason Codes */
#define K93W_BYE_REASON_NORMAL       0u
#define K93W_BYE_REASON_SERVER_STOP  1u
#define K93W_BYE_REASON_TLS_MISMATCH 0x544C5330u /* "TLS0": plaintext host received TLS ClientHello */

/* Message Types */
#define K93W_MSG_HELLO              0x01u
#define K93W_MSG_WELCOME            0x02u
#define K93W_MSG_VIDEO_H264         0x10u
#define K93W_MSG_STILL_444          0x11u
#define K93W_MSG_AUDIO_PCM          0x12u
#define K93W_MSG_INPUT              0x20u
#define K93W_MSG_INPUT_ACK          0x21u
#define K93W_MSG_PING               0x30u
#define K93W_MSG_PONG               0x31u
#define K93W_MSG_KEYFRAME_REQ       0x40u
#define K93W_MSG_MODE_CTRL          0x41u
#define K93W_MSG_BYE                0xFFu

/* Header Flags */
#define K93W_HDR_FLAG_NONE          0x0000u
#define K93W_HDR_FLAG_KEYFRAME      0x0001u
#define K93W_HDR_FLAG_SPS_PPS       0x0002u
#define K93W_HDR_FLAG_AVCC          0x0004u
#define K93W_HDR_FLAG_ZLIB          0x0008u
#define K93W_HDR_FLAG_FULL_FRAME    0x0010u
#define K93W_HDR_FLAG_IDLE_DROP     0x0020u
#define K93W_HDR_FLAG_ENCRYPTED     0x0040u
#define K93W_HDR_FLAG_FRAGMENTED    0x0080u

/* Capability Flags */
#define K93W_CAP_H264_ANNEXB        0x0001u
#define K93W_CAP_H264_AVCC          0x0002u
#define K93W_CAP_STILL_444          0x0004u
#define K93W_CAP_AUDIO_PCM          0x0008u
#define K93W_CAP_ADAPTIVE_IDLE      0x0010u
#define K93W_CAP_UDP_VIDEO          0x0020u
#define K93W_CAP_TLS                0x0040u
#define K93W_CAP_INPUT_ACK          0x0080u

/* WELCOME Status Codes */
#define K93W_WELCOME_OK              0u
#define K93W_WELCOME_AUTH_FAILED     1u
#define K93W_WELCOME_UNSUPPORTED_VER 2u
#define K93W_WELCOME_BUSY            3u
#define K93W_WELCOME_INVALID_PARAMS  4u

/* Server Feature Bits (WELCOME.server_features) */
#define K93W_SRV_FEAT_TEST_PATTERN   0x0001u
#define K93W_SRV_FEAT_FFMPEG         0x0002u
#define K93W_SRV_FEAT_HW_ENCODER     0x0004u
#define K93W_SRV_FEAT_INPUT_ACTIVE   0x0008u

/* Still Tile Formats & Flags */
#define K93W_PIXFMT_BGRA8888         0u
#define K93W_PIXFMT_RGBA8888         1u
#define K93W_COMP_RAW                0u
#define K93W_COMP_ZLIB               1u
#define K93W_TILE_FLAG_FINAL         0x0001u
#define K93W_TILE_FLAG_FULL_FRAME    0x0002u

/* Input Kinds, Actions, Buttons, Modifiers, Specials */
#define K93W_INPUT_MOUSE_ABS         1u
#define K93W_INPUT_MOUSE_REL         2u
#define K93W_INPUT_MOUSE_BUTTON      3u
#define K93W_INPUT_SCROLL            4u
#define K93W_INPUT_KEY               5u
#define K93W_INPUT_UTF32             6u
#define K93W_INPUT_SPECIAL           7u

#define K93W_ACTION_NONE             0u
#define K93W_ACTION_DOWN             1u
#define K93W_ACTION_UP               2u
#define K93W_ACTION_REPEAT           3u

#define K93W_BTN_LEFT                0x01u
#define K93W_BTN_RIGHT               0x02u
#define K93W_BTN_MIDDLE              0x04u
#define K93W_BTN_BACK                0x08u
#define K93W_BTN_FORWARD             0x10u

#define K93W_MOD_SHIFT               0x01u
#define K93W_MOD_CTRL                0x02u
#define K93W_MOD_ALT                 0x04u
#define K93W_MOD_SUPER               0x08u
#define K93W_MOD_CAPS                0x10u

#define K93W_SPECIAL_CAD             1u
#define K93W_SPECIAL_ALTTAB          2u
#define K93W_SPECIAL_WINKEY          3u
#define K93W_SPECIAL_ESC             4u
#define K93W_SPECIAL_PRINTSCREEN     5u
#define K93W_SPECIAL_CTRL_C          6u
#define K93W_SPECIAL_CTRL_V          7u
#define K93W_SPECIAL_LOCK            8u

#define K93W_STILL_CTRL_OFF          0u
#define K93W_STILL_CTRL_AUTO         1u
#define K93W_STILL_CTRL_FORCE_NOW    2u
#define K93W_STILL_CTRL_UNCHANGED    0xFFu

/* =========================================================================
 * Wire Structs
 * ========================================================================= */

typedef struct K93WHeader {
    uint8_t  version;
    uint8_t  msg_type;
    uint16_t flags;
    uint8_t  frag_idx;
    uint8_t  frag_count;
    uint32_t seq;
    uint32_t payload_len;
    uint32_t session_id;
} K93WHeader;

typedef struct K93WHello {
    uint16_t width;
    uint16_t height;
    uint8_t  fps;
    uint8_t  idle_fps;
    uint16_t cap_flags;
    uint32_t bitrate_kbps;
    uint16_t still_delay_ms;
    uint16_t udp_port;
    uint64_t client_ts_us;
    uint8_t  client_nonce[K93W_NONCE_LEN];
    uint8_t  auth_mac[K93W_HMAC_LEN];
} K93WHello;

typedef struct K93WWelcome {
    uint8_t  status;
    uint8_t  fps;
    uint8_t  idle_fps;
    uint8_t  reserved;
    uint16_t width;
    uint16_t height;
    uint16_t cap_flags;
    uint16_t still_delay_ms;
    uint32_t bitrate_kbps;
    uint32_t session_id;
    uint16_t udp_port;
    uint16_t max_tile_dim;
    uint8_t  server_nonce[K93W_NONCE_LEN];
    uint32_t server_features;
    uint8_t  auth_mac[K93W_HMAC_LEN];
} K93WWelcome;

typedef struct K93WInputEvent {
    uint8_t  kind;
    uint8_t  action;
    uint8_t  buttons;
    uint8_t  modifiers;
    int16_t  x_or_dx;
    int16_t  y_or_dy;
    uint32_t code;
    uint32_t client_ts_ms;
} K93WInputEvent;

typedef struct K93WPingPong {
    uint64_t client_ts_us;
    uint64_t server_ts_us;
} K93WPingPong;

typedef struct K93WKeyframeReq {
    uint32_t reason;
    uint32_t last_good_seq;
} K93WKeyframeReq;

typedef struct K93WModeCtrl {
    uint8_t  still_444_mode;
    uint8_t  target_fps;
    uint8_t  idle_fps;
    uint8_t  audio_enabled;
    uint16_t still_delay_ms;
    uint16_t req_width;
    uint16_t req_height;
    uint16_t reserved;
    uint32_t bitrate_kbps;
} K93WModeCtrl;

/* =========================================================================
 * Inline Helpers (Big-Endian, Time, Constant-Time Compare, Secure Zero)
 * ========================================================================= */

#if defined(__GNUC__) || defined(__clang__)
#define K93W_INLINE static inline __attribute__((unused))
#else
#define K93W_INLINE static inline
#endif

K93W_INLINE void k93w_wr_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)((v >> 8) & 0xFFu);
    p[1] = (uint8_t)(v & 0xFFu);
}

K93W_INLINE void k93w_wr_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFFu);
    p[1] = (uint8_t)((v >> 16) & 0xFFu);
    p[2] = (uint8_t)((v >> 8) & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

K93W_INLINE void k93w_wr_be64(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)((v >> 56) & 0xFFu);
    p[1] = (uint8_t)((v >> 48) & 0xFFu);
    p[2] = (uint8_t)((v >> 40) & 0xFFu);
    p[3] = (uint8_t)((v >> 32) & 0xFFu);
    p[4] = (uint8_t)((v >> 24) & 0xFFu);
    p[5] = (uint8_t)((v >> 16) & 0xFFu);
    p[6] = (uint8_t)((v >> 8) & 0xFFu);
    p[7] = (uint8_t)(v & 0xFFu);
}

K93W_INLINE uint16_t k93w_rd_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

K93W_INLINE uint32_t k93w_rd_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |
           (uint32_t)p[3];
}

K93W_INLINE uint64_t k93w_rd_be64(const uint8_t *p) {
    return ((uint64_t)p[0] << 56) |
           ((uint64_t)p[1] << 48) |
           ((uint64_t)p[2] << 40) |
           ((uint64_t)p[3] << 32) |
           ((uint64_t)p[4] << 24) |
           ((uint64_t)p[5] << 16) |
           ((uint64_t)p[6] << 8)  |
           (uint64_t)p[7];
}

K93W_INLINE int16_t k93w_u16_to_i16(uint16_t u) {
    return (u <= 32767u) ? (int16_t)u : (int16_t)((int32_t)u - 65536);
}

K93W_INLINE uint16_t k93w_i16_to_u16(int16_t s) {
    return (s >= 0) ? (uint16_t)s : (uint16_t)((int32_t)s + 65536);
}

K93W_INLINE void k93w_secure_zero(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len-- > 0u) {
        *p++ = 0u;
    }
}

K93W_INLINE int k93w_ct_memcmp(const void *a, const void *b, size_t len) {
    const volatile uint8_t *pa = (const volatile uint8_t *)a;
    const volatile uint8_t *pb = (const volatile uint8_t *)b;
    uint8_t diff = 0u;
    for (size_t i = 0u; i < len; i++) {
        diff |= (uint8_t)(pa[i] ^ pb[i]);
    }
    return (diff == 0u) ? 0 : 1;
}

K93W_INLINE uint64_t k93w_now_us(void) {
    struct timeval tv;
    if (gettimeofday(&tv, NULL) != 0 || tv.tv_sec < 0 || tv.tv_usec < 0) {
        return 0u;
    }
    return (uint64_t)tv.tv_sec * 1000000ull + (uint64_t)tv.tv_usec;
}

/* =========================================================================
 * HMAC-SHA256 (CommonCrypto on macOS; Portable RFC 6234/2104 Fallback Elsewhere)
 * ========================================================================= */

#ifndef __APPLE__

typedef struct K93WSha256Ctx {
    uint32_t state[8];
    uint64_t bitcount;
    uint8_t  buf[64];
    size_t   buf_len;
} K93WSha256Ctx;

K93W_INLINE uint32_t k93w_rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32u - n));
}

K93W_INLINE void k93w_sha256_transform(uint32_t st[8], const uint8_t blk[64]) {
    static const uint32_t k[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
        0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
        0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
        0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
        0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
        0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
        0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
        0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
        0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
    };
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = k93w_rd_be32(blk + (size_t)i * 4u);
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = k93w_rotr32(w[i - 15], 7u) ^ k93w_rotr32(w[i - 15], 18u) ^ (w[i - 15] >> 3);
        uint32_t s1 = k93w_rotr32(w[i - 2], 17u) ^ k93w_rotr32(w[i - 2], 19u) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = st[0], b = st[1], c = st[2], d = st[3];
    uint32_t e = st[4], f = st[5], g = st[6], h = st[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = k93w_rotr32(e, 6u) ^ k93w_rotr32(e, 11u) ^ k93w_rotr32(e, 25u);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + k[i] + w[i];
        uint32_t S0 = k93w_rotr32(a, 2u) ^ k93w_rotr32(a, 13u) ^ k93w_rotr32(a, 22u);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    st[0] += a; st[1] += b; st[2] += c; st[3] += d;
    st[4] += e; st[5] += f; st[6] += g; st[7] += h;
}

K93W_INLINE void k93w_sha256_init(K93WSha256Ctx *ctx) {
    ctx->state[0] = 0x6a09e667u; ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u; ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu; ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu; ctx->state[7] = 0x5be0cd19u;
    ctx->bitcount = 0u;
    ctx->buf_len  = 0u;
}

K93W_INLINE void k93w_sha256_update(K93WSha256Ctx *ctx, const uint8_t *data, size_t len) {
    if (!data || len == 0u) return;
    ctx->bitcount += (uint64_t)len * 8ull;
    while (len > 0u) {
        size_t take = 64u - ctx->buf_len;
        if (take > len) take = len;
        memcpy(ctx->buf + ctx->buf_len, data, take);
        ctx->buf_len += take;
        data += take;
        len -= take;
        if (ctx->buf_len == 64u) {
            k93w_sha256_transform(ctx->state, ctx->buf);
            ctx->buf_len = 0u;
        }
    }
}

K93W_INLINE void k93w_sha256_final(K93WSha256Ctx *ctx, uint8_t out[32]) {
    uint64_t bits = ctx->bitcount;
    ctx->buf[ctx->buf_len++] = 0x80u;
    if (ctx->buf_len > 56u) {
        memset(ctx->buf + ctx->buf_len, 0, 64u - ctx->buf_len);
        k93w_sha256_transform(ctx->state, ctx->buf);
        ctx->buf_len = 0u;
    }
    memset(ctx->buf + ctx->buf_len, 0, 56u - ctx->buf_len);
    k93w_wr_be64(ctx->buf + 56u, bits);
    k93w_sha256_transform(ctx->state, ctx->buf);
    for (int i = 0; i < 8; i++) {
        k93w_wr_be32(out + (size_t)i * 4u, ctx->state[i]);
    }
    k93w_secure_zero(ctx, sizeof(*ctx));
}

K93W_INLINE void k93w_hmac_sha256(const void *key, size_t key_len,
                                  const void *msg, size_t msg_len,
                                  uint8_t out[K93W_HMAC_LEN]) {
    uint8_t kblock[64];
    memset(kblock, 0, sizeof(kblock));
    if (key && key_len > 0u) {
        if (key_len > 64u) {
            K93WSha256Ctx kh;
            k93w_sha256_init(&kh);
            k93w_sha256_update(&kh, (const uint8_t *)key, key_len);
            k93w_sha256_final(&kh, kblock);
        } else {
            memcpy(kblock, key, key_len);
        }
    }

    uint8_t ipad[64], opad[64];
    for (size_t i = 0u; i < 64u; i++) {
        ipad[i] = (uint8_t)(kblock[i] ^ 0x36u);
        opad[i] = (uint8_t)(kblock[i] ^ 0x5cu);
    }

    uint8_t inner[32];
    K93WSha256Ctx ictx;
    k93w_sha256_init(&ictx);
    k93w_sha256_update(&ictx, ipad, 64u);
    if (msg && msg_len > 0u) {
        k93w_sha256_update(&ictx, (const uint8_t *)msg, msg_len);
    }
    k93w_sha256_final(&ictx, inner);

    K93WSha256Ctx octx;
    k93w_sha256_init(&octx);
    k93w_sha256_update(&octx, opad, 64u);
    k93w_sha256_update(&octx, inner, 32u);
    k93w_sha256_final(&octx, out);

    k93w_secure_zero(kblock, sizeof(kblock));
    k93w_secure_zero(ipad, sizeof(ipad));
    k93w_secure_zero(opad, sizeof(opad));
    k93w_secure_zero(inner, sizeof(inner));
}

#else /* __APPLE__ */

K93W_INLINE void k93w_hmac_sha256(const void *key, size_t key_len,
                                  const void *msg, size_t msg_len,
                                  uint8_t out[K93W_HMAC_LEN]) {
    const void *safe_key = (key && key_len > 0u) ? key : "";
    const void *safe_msg = (msg && msg_len > 0u) ? msg : "";
    CCHmac(kCCHmacAlgSHA256, safe_key, key_len, safe_msg, msg_len, out);
}

#endif /* __APPLE__ */

/* =========================================================================
 * K93BM1 Wire Framing Codecs
 * ========================================================================= */

K93W_INLINE int k93w_header_encode(const K93WHeader *hdr, uint8_t out[K93W_HEADER_SIZE]) {
    if (!hdr || !out) return -1;
    if (hdr->version != K93W_PROTO_VERSION || hdr->payload_len > K93W_MAX_PAYLOAD_SIZE) return -2;
    memcpy(out, K93W_MAGIC_STR, K93W_MAGIC_LEN);
    out[6] = hdr->version;
    out[7] = hdr->msg_type;
    k93w_wr_be16(out + 8, hdr->flags);
    out[10] = hdr->frag_idx;
    out[11] = hdr->frag_count;
    k93w_wr_be32(out + 12, hdr->seq);
    k93w_wr_be32(out + 16, hdr->payload_len);
    k93w_wr_be32(out + 20, hdr->session_id);
    return 0;
}

K93W_INLINE int k93w_header_decode(const uint8_t in[K93W_HEADER_SIZE], K93WHeader *out) {
    if (!in || !out) return -1;
    if (memcmp(in, K93W_MAGIC_STR, K93W_MAGIC_LEN) != 0) return -2;
    if (in[6] != K93W_PROTO_VERSION) return -3;
    K93WHeader h;
    h.version     = in[6];
    h.msg_type    = in[7];
    h.flags       = k93w_rd_be16(in + 8);
    h.frag_idx    = in[10];
    h.frag_count  = in[11];
    h.seq         = k93w_rd_be32(in + 12);
    h.payload_len = k93w_rd_be32(in + 16);
    h.session_id  = k93w_rd_be32(in + 20);
    if (h.payload_len > K93W_MAX_PAYLOAD_SIZE) return -4;
    *out = h;
    return 0;
}

K93W_INLINE void k93w_compute_hello_mac(const uint8_t body[K93W_HELLO_BODY_SIZE],
                                        const char *token, size_t token_len,
                                        uint8_t out_mac[K93W_HMAC_LEN]) {
    uint8_t mac_in[K93W_HELLO_DOMAIN_LEN + K93W_HELLO_BODY_SIZE];
    memcpy(mac_in, K93W_HELLO_DOMAIN, K93W_HELLO_DOMAIN_LEN);
    memcpy(mac_in + K93W_HELLO_DOMAIN_LEN, body, K93W_HELLO_BODY_SIZE);
    k93w_hmac_sha256(token, token ? token_len : 0u, mac_in, sizeof(mac_in), out_mac);
    k93w_secure_zero(mac_in, sizeof(mac_in));
}

K93W_INLINE void k93w_compute_welcome_mac(const uint8_t client_nonce[K93W_NONCE_LEN],
                                          const uint8_t body[K93W_WELCOME_BODY_SIZE],
                                          const char *token, size_t token_len,
                                          uint8_t out_mac[K93W_HMAC_LEN]) {
    uint8_t mac_in[K93W_WELCOME_DOMAIN_LEN + K93W_NONCE_LEN + K93W_WELCOME_BODY_SIZE];
    memcpy(mac_in, K93W_WELCOME_DOMAIN, K93W_WELCOME_DOMAIN_LEN);
    memcpy(mac_in + K93W_WELCOME_DOMAIN_LEN, client_nonce, K93W_NONCE_LEN);
    memcpy(mac_in + K93W_WELCOME_DOMAIN_LEN + K93W_NONCE_LEN, body, K93W_WELCOME_BODY_SIZE);
    k93w_hmac_sha256(token, token ? token_len : 0u, mac_in, sizeof(mac_in), out_mac);
    k93w_secure_zero(mac_in, sizeof(mac_in));
}

K93W_INLINE int k93w_hello_encode(const K93WHello *h,
                                  const char *token, size_t token_len,
                                  uint8_t out[K93W_HELLO_PAYLOAD_SIZE]) {
    if (!h || !out || token_len > K93W_MAX_TOKEN_LEN) return -1;
    k93w_wr_be16(out + 0, h->width);
    k93w_wr_be16(out + 2, h->height);
    out[4] = h->fps;
    out[5] = h->idle_fps;
    k93w_wr_be16(out + 6, h->cap_flags);
    k93w_wr_be32(out + 8, h->bitrate_kbps);
    k93w_wr_be16(out + 12, h->still_delay_ms);
    k93w_wr_be16(out + 14, h->udp_port);
    k93w_wr_be64(out + 16, h->client_ts_us);
    memcpy(out + 24, h->client_nonce, K93W_NONCE_LEN);
    k93w_compute_hello_mac(out, token, token_len, out + K93W_HELLO_BODY_SIZE);
    return 0;
}

K93W_INLINE int k93w_hello_decode_raw(const uint8_t *in, size_t len, K93WHello *out) {
    if (!in || !out || len != K93W_HELLO_PAYLOAD_SIZE) return -1;
    out->width          = k93w_rd_be16(in + 0);
    out->height         = k93w_rd_be16(in + 2);
    out->fps            = in[4];
    out->idle_fps       = in[5];
    out->cap_flags      = k93w_rd_be16(in + 6);
    out->bitrate_kbps   = k93w_rd_be32(in + 8);
    out->still_delay_ms = k93w_rd_be16(in + 12);
    out->udp_port       = k93w_rd_be16(in + 14);
    out->client_ts_us   = k93w_rd_be64(in + 16);
    memcpy(out->client_nonce, in + 24, K93W_NONCE_LEN);
    memcpy(out->auth_mac, in + 40, K93W_HMAC_LEN);
    return 0;
}

K93W_INLINE int k93w_hello_verify(const uint8_t *raw_payload, size_t len,
                                  const char *token, size_t token_len) {
    if (!raw_payload || len != K93W_HELLO_PAYLOAD_SIZE || token_len > K93W_MAX_TOKEN_LEN) {
        return -1;
    }
    uint8_t expected[K93W_HMAC_LEN];
    k93w_compute_hello_mac(raw_payload, token, token_len, expected);
    int diff = k93w_ct_memcmp(expected, raw_payload + K93W_HELLO_BODY_SIZE, K93W_HMAC_LEN);
    k93w_secure_zero(expected, sizeof(expected));
    return (diff == 0) ? 0 : -2;
}

K93W_INLINE int k93w_welcome_encode(const K93WWelcome *w,
                                    const uint8_t client_nonce[K93W_NONCE_LEN],
                                    const char *token, size_t token_len,
                                    uint8_t out[K93W_WELCOME_PAYLOAD_SIZE]) {
    if (!w || !client_nonce || !out || token_len > K93W_MAX_TOKEN_LEN) return -1;
    out[0] = w->status;
    out[1] = w->fps;
    out[2] = w->idle_fps;
    out[3] = w->reserved;
    k93w_wr_be16(out + 4, w->width);
    k93w_wr_be16(out + 6, w->height);
    k93w_wr_be16(out + 8, w->cap_flags);
    k93w_wr_be16(out + 10, w->still_delay_ms);
    k93w_wr_be32(out + 12, w->bitrate_kbps);
    k93w_wr_be32(out + 16, w->session_id);
    k93w_wr_be16(out + 20, w->udp_port);
    k93w_wr_be16(out + 22, w->max_tile_dim);
    memcpy(out + 24, w->server_nonce, K93W_NONCE_LEN);
    k93w_wr_be32(out + 40, w->server_features);
    k93w_compute_welcome_mac(client_nonce, out, token, token_len, out + K93W_WELCOME_BODY_SIZE);
    return 0;
}

K93W_INLINE int k93w_welcome_decode_and_verify(const uint8_t *in, size_t len,
                                               const uint8_t client_nonce[K93W_NONCE_LEN],
                                               const char *token, size_t token_len,
                                               K93WWelcome *out) {
    if (!in || !client_nonce || !out || len != K93W_WELCOME_PAYLOAD_SIZE) return -1;
    uint8_t expected[K93W_HMAC_LEN];
    k93w_compute_welcome_mac(client_nonce, in, token, token_len, expected);
    int diff = k93w_ct_memcmp(expected, in + K93W_WELCOME_BODY_SIZE, K93W_HMAC_LEN);
    k93w_secure_zero(expected, sizeof(expected));
    if (diff != 0) return -2;

    out->status          = in[0];
    out->fps             = in[1];
    out->idle_fps        = in[2];
    out->reserved        = in[3];
    out->width           = k93w_rd_be16(in + 4);
    out->height          = k93w_rd_be16(in + 6);
    out->cap_flags       = k93w_rd_be16(in + 8);
    out->still_delay_ms  = k93w_rd_be16(in + 10);
    out->bitrate_kbps    = k93w_rd_be32(in + 12);
    out->session_id      = k93w_rd_be32(in + 16);
    out->udp_port        = k93w_rd_be16(in + 20);
    out->max_tile_dim    = k93w_rd_be16(in + 22);
    memcpy(out->server_nonce, in + 24, K93W_NONCE_LEN);
    out->server_features = k93w_rd_be32(in + 40);
    memcpy(out->auth_mac, in + 44, K93W_HMAC_LEN);
    return 0;
}

K93W_INLINE void k93w_video_write_subhdr(uint8_t out[K93W_VIDEO_SUBHDR_SIZE],
                                         uint64_t pts_us, uint32_t frame_id,
                                         uint16_t width, uint16_t height) {
    k93w_wr_be64(out + 0, pts_us);
    k93w_wr_be32(out + 8, frame_id);
    k93w_wr_be16(out + 12, width);
    k93w_wr_be16(out + 14, height);
}

K93W_INLINE int k93w_tile_encode_zlib(uint64_t pts_us,
                                      uint16_t x, uint16_t y,
                                      uint16_t w, uint16_t h,
                                      uint8_t pixel_format,
                                      uint16_t tile_flags,
                                      const uint8_t *packed_pixels,
                                      size_t raw_len,
                                      int zlib_level,
                                      uint8_t *out, size_t out_cap,
                                      size_t *out_len) {
    if (!packed_pixels || !out || !out_len || w == 0u || h == 0u) return -1;
    uint64_t expected = (uint64_t)w * (uint64_t)h * 4ull;
    if (expected != (uint64_t)raw_len || expected > (uint64_t)K93W_MAX_TILE_RAW_BYTES) return -2;
    if (out_cap <= K93W_TILE_SUBHDR_SIZE) return -3;

    uLongf dest_len = (uLongf)(out_cap - K93W_TILE_SUBHDR_SIZE);
    int zrc = compress2(out + K93W_TILE_SUBHDR_SIZE, &dest_len,
                        packed_pixels, (uLong)raw_len, zlib_level);
    if (zrc != Z_OK) return -4;

    if ((size_t)dest_len > K93W_MAX_PAYLOAD_SIZE - K93W_TILE_SUBHDR_SIZE) return -5;

    k93w_wr_be64(out + 0, pts_us);
    k93w_wr_be16(out + 8, x);
    k93w_wr_be16(out + 10, y);
    k93w_wr_be16(out + 12, w);
    k93w_wr_be16(out + 14, h);
    k93w_wr_be32(out + 16, (uint32_t)expected);
    out[20] = pixel_format;
    out[21] = K93W_COMP_ZLIB;
    k93w_wr_be16(out + 22, tile_flags);

    *out_len = K93W_TILE_SUBHDR_SIZE + (size_t)dest_len;
    return 0;
}

K93W_INLINE int k93w_input_encode(const K93WInputEvent *ev, uint8_t out[K93W_INPUT_PAYLOAD_SIZE]) {
    if (!ev || !out) return -1;
    out[0] = ev->kind;
    out[1] = ev->action;
    out[2] = ev->buttons;
    out[3] = ev->modifiers;
    k93w_wr_be16(out + 4, k93w_i16_to_u16(ev->x_or_dx));
    k93w_wr_be16(out + 6, k93w_i16_to_u16(ev->y_or_dy));
    k93w_wr_be32(out + 8, ev->code);
    k93w_wr_be32(out + 12, ev->client_ts_ms);
    return 0;
}

K93W_INLINE int k93w_input_decode(const uint8_t *in, size_t len, K93WInputEvent *out) {
    if (!in || !out || len != K93W_INPUT_PAYLOAD_SIZE) return -1;
    if (in[0] < K93W_INPUT_MOUSE_ABS || in[0] > K93W_INPUT_SPECIAL) return -2;
    out->kind         = in[0];
    out->action       = in[1];
    out->buttons      = in[2];
    out->modifiers    = in[3];
    out->x_or_dx      = k93w_u16_to_i16(k93w_rd_be16(in + 4));
    out->y_or_dy      = k93w_u16_to_i16(k93w_rd_be16(in + 6));
    out->code         = k93w_rd_be32(in + 8);
    out->client_ts_ms = k93w_rd_be32(in + 12);
    return 0;
}

K93W_INLINE void k93w_input_ack_encode(uint32_t acked_seq, uint32_t echo_ts_ms, uint32_t host_flags,
                                       uint8_t out[K93W_INPUT_ACK_PAYLOAD_SIZE]) {
    k93w_wr_be32(out + 0, acked_seq);
    k93w_wr_be32(out + 4, echo_ts_ms);
    k93w_wr_be32(out + 8, host_flags);
}

K93W_INLINE int k93w_ping_decode(const uint8_t *in, size_t len, K93WPingPong *out) {
    if (!in || !out || len != K93W_PING_PAYLOAD_SIZE) return -1;
    out->client_ts_us = k93w_rd_be64(in + 0);
    out->server_ts_us = k93w_rd_be64(in + 8);
    return 0;
}

K93W_INLINE void k93w_ping_encode(uint64_t client_ts_us, uint64_t server_ts_us,
                                  uint8_t out[K93W_PING_PAYLOAD_SIZE]) {
    k93w_wr_be64(out + 0, client_ts_us);
    k93w_wr_be64(out + 8, server_ts_us);
}

K93W_INLINE int k93w_keyframe_req_decode(const uint8_t *in, size_t len, K93WKeyframeReq *out) {
    if (!in || !out || len != K93W_KEYFRAME_REQ_SIZE) return -1;
    out->reason        = k93w_rd_be32(in + 0);
    out->last_good_seq = k93w_rd_be32(in + 4);
    return 0;
}

K93W_INLINE int k93w_mode_ctrl_decode(const uint8_t *in, size_t len, K93WModeCtrl *out) {
    if (!in || !out || len != K93W_MODE_CTRL_SIZE) return -1;
    uint16_t rw = k93w_rd_be16(in + 6);
    uint16_t rh = k93w_rd_be16(in + 8);
    if ((rw != 0u && (rw < K93W_MIN_DIM || rw > K93W_MAX_DIM)) ||
        (rh != 0u && (rh < K93W_MIN_DIM || rh > K93W_MAX_DIM))) {
        return -2;
    }
    out->still_444_mode = in[0];
    out->target_fps     = in[1];
    out->idle_fps       = in[2];
    out->audio_enabled  = in[3];
    out->still_delay_ms = k93w_rd_be16(in + 4);
    out->req_width      = rw;
    out->req_height     = rh;
    out->reserved       = k93w_rd_be16(in + 10);
    out->bitrate_kbps   = k93w_rd_be32(in + 12);
    return 0;
}

/* =========================================================================
 * AVCC -> Annex-B Start-Code Converter (With Immediate SPS/PPS on IDR)
 * ========================================================================= */

/*
 * Converts an AVCC length-prefixed NALU buffer (as produced by VideoToolbox
 * CMSampleBuffer / CMBlockBuffer) into Annex-B (00 00 00 01 start codes),
 * prepending parameter sets (SPS, PPS, ...) whenever `prepend_param_sets` is true.
 *
 * Returns 0 on success, <0 on invalid input or buffer overflow.
 */
K93W_INLINE int k93w_avcc_to_annexb(const uint8_t *const *param_sets,
                                    const size_t *param_lens,
                                    size_t param_count,
                                    bool prepend_param_sets,
                                    const uint8_t *avcc_data,
                                    size_t avcc_len,
                                    int nal_len_size,
                                    uint8_t *out,
                                    size_t out_cap,
                                    size_t *out_len,
                                    uint16_t *out_hdr_flags) {
    static const uint8_t kStartCode[4] = { 0x00u, 0x00u, 0x00u, 0x01u };
    if (!avcc_data || avcc_len == 0u || !out || !out_len) return -1;
    if (nal_len_size != 1 && nal_len_size != 2 && nal_len_size != 4) return -2;

    size_t pos = 0u;
    uint16_t flags = K93W_HDR_FLAG_NONE;
    bool emitted_param_sets = false;

    if (prepend_param_sets && param_sets && param_lens && param_count > 0u) {
        for (size_t i = 0u; i < param_count; i++) {
            const uint8_t *ps = param_sets[i];
            size_t plen = param_lens[i];
            if (!ps || plen == 0u) continue;
            if (plen > out_cap || pos > out_cap - plen || (pos + plen) > out_cap - 4u) {
                return -3;
            }
            memcpy(out + pos, kStartCode, 4u);
            pos += 4u;
            memcpy(out + pos, ps, plen);
            pos += plen;
            uint8_t nt = (uint8_t)(ps[0] & 0x1Fu);
            if (nt == 7u || nt == 8u) {
                flags |= K93W_HDR_FLAG_SPS_PPS;
                emitted_param_sets = true;
            }
        }
    }

    size_t off = 0u;
    size_t nl = (size_t)nal_len_size;
    while (off + nl <= avcc_len) {
        uint32_t nalu_len = 0u;
        if (nal_len_size == 4) {
            nalu_len = k93w_rd_be32(avcc_data + off);
        } else if (nal_len_size == 2) {
            nalu_len = k93w_rd_be16(avcc_data + off);
        } else {
            nalu_len = avcc_data[off];
        }
        off += nl;
        if (nalu_len == 0u) {
            continue;
        }
        if (nalu_len > avcc_len - off) {
            return -4; /* Truncated AVCC length prefix */
        }

        const uint8_t *nalu = avcc_data + off;
        uint8_t nal_type = (uint8_t)(nalu[0] & 0x1Fu);
        off += (size_t)nalu_len;

        /* Skip filler data (type 12) and duplicate inline SPS/PPS already prepended */
        if (nal_type == 12u) {
            continue;
        }
        if (emitted_param_sets && (nal_type == 7u || nal_type == 8u)) {
            continue;
        }

        if ((size_t)nalu_len > out_cap || pos > out_cap - (size_t)nalu_len ||
            (pos + (size_t)nalu_len) > out_cap - 4u) {
            return -3;
        }
        memcpy(out + pos, kStartCode, 4u);
        pos += 4u;
        memcpy(out + pos, nalu, (size_t)nalu_len);
        pos += (size_t)nalu_len;

        if (nal_type == 5u) {
            flags |= K93W_HDR_FLAG_KEYFRAME;
        } else if (nal_type == 7u || nal_type == 8u) {
            flags |= K93W_HDR_FLAG_SPS_PPS;
        }
    }

    if (pos == 0u) {
        return -5;
    }
    *out_len = pos;
    if (out_hdr_flags) {
        *out_hdr_flags = flags;
    }
    return 0;
}

/* =========================================================================
 * Fast Row-Wise BGRA Diff & Tight Copy (For Adaptive Idle & Still-4:4:4)
 * ========================================================================= */

K93W_INLINE bool k93w_bgra_diff_and_copy(uint8_t *dst_packed,
                                         const uint8_t *src_surface,
                                         uint16_t width,
                                         uint16_t height,
                                         size_t src_stride,
                                         bool has_prev_frame) {
    size_t row_bytes = (size_t)width * 4u;
    if (!dst_packed || !src_surface || width == 0u || height == 0u || src_stride < row_bytes) {
        return false;
    }
    bool changed = !has_prev_frame;
    for (uint16_t y = 0u; y < height; y++) {
        uint8_t *drow = dst_packed + (size_t)y * row_bytes;
        const uint8_t *srow = src_surface + (size_t)y * src_stride;
        if (!has_prev_frame) {
            memcpy(drow, srow, row_bytes);
        } else if (memcmp(drow, srow, row_bytes) != 0) {
            memcpy(drow, srow, row_bytes);
            changed = true;
        }
    }
    return changed;
}

/* =========================================================================
 * Aspect-Fit Stream Coordinate -> macOS Display Point Mapping
 * ========================================================================= */

K93W_INLINE void k93w_map_stream_to_display(double sx, double sy,
                                            uint16_t stream_w, uint16_t stream_h,
                                            double disp_x, double disp_y,
                                            double disp_w, double disp_h,
                                            bool preserve_aspect,
                                            double *out_x, double *out_y) {
    double sw = (stream_w > 0u) ? (double)stream_w : 1024.0;
    double sh = (stream_h > 0u) ? (double)stream_h : 768.0;
    if (disp_w <= 0.0) disp_w = sw;
    if (disp_h <= 0.0) disp_h = sh;

    double fit_x = 0.0, fit_y = 0.0, fit_w = sw, fit_h = sh;
    if (preserve_aspect) {
        double scale_x = sw / disp_w;
        double scale_y = sh / disp_h;
        double scale = (scale_x < scale_y) ? scale_x : scale_y;
        fit_w = disp_w * scale;
        fit_h = disp_h * scale;
        fit_x = (sw - fit_w) * 0.5;
        fit_y = (sh - fit_h) * 0.5;
    }

    double nx = (fit_w > 0.0) ? ((sx - fit_x) / fit_w) : 0.0;
    double ny = (fit_h > 0.0) ? ((sy - fit_y) / fit_h) : 0.0;
    if (nx < 0.0) nx = 0.0;
    if (nx > 1.0) nx = 1.0;
    if (ny < 0.0) ny = 0.0;
    if (ny > 1.0) ny = 1.0;

    if (out_x) *out_x = disp_x + nx * disp_w;
    if (out_y) *out_y = disp_y + ny * disp_h;
}

/* =========================================================================
 * X11 Keysym / Windows VK -> Apple HIToolbox ANSI Virtual Keycode Mapper
 * ========================================================================= */

/* Returns true if mapped to a macOS CGKeyCode (0..127). Sets *out_shift if shifted ASCII. */
K93W_INLINE bool k93w_map_key_to_macos(uint32_t keysym, uint16_t vk_code,
                                       uint16_t *out_keycode, bool *out_shift) {
    if (!out_keycode) return false;
    if (out_shift) *out_shift = false;

    /* 1. X11 special / function / modifier keysyms */
    switch (keysym) {
        case 0xFF08u: *out_keycode = 0x33u; return true; /* BackSpace -> kVK_Delete */
        case 0xFF09u: *out_keycode = 0x30u; return true; /* Tab */
        case 0xFF0Du: *out_keycode = 0x24u; return true; /* Return */
        case 0xFF1Bu: *out_keycode = 0x35u; return true; /* Escape */
        case 0xFFFFu: *out_keycode = 0x75u; return true; /* Delete -> kVK_ForwardDelete */
        case 0xFF50u: *out_keycode = 0x73u; return true; /* Home */
        case 0xFF51u: *out_keycode = 0x7Bu; return true; /* Left */
        case 0xFF52u: *out_keycode = 0x7Eu; return true; /* Up */
        case 0xFF53u: *out_keycode = 0x7Cu; return true; /* Right */
        case 0xFF54u: *out_keycode = 0x7Du; return true; /* Down */
        case 0xFF55u: *out_keycode = 0x74u; return true; /* Page_Up */
        case 0xFF56u: *out_keycode = 0x79u; return true; /* Page_Down */
        case 0xFF57u: *out_keycode = 0x77u; return true; /* End */
        case 0xFFBEu: *out_keycode = 0x7Au; return true; /* F1 */
        case 0xFFBFu: *out_keycode = 0x78u; return true; /* F2 */
        case 0xFFC0u: *out_keycode = 0x63u; return true; /* F3 */
        case 0xFFC1u: *out_keycode = 0x76u; return true; /* F4 */
        case 0xFFC2u: *out_keycode = 0x60u; return true; /* F5 */
        case 0xFFC3u: *out_keycode = 0x61u; return true; /* F6 */
        case 0xFFC4u: *out_keycode = 0x62u; return true; /* F7 */
        case 0xFFC5u: *out_keycode = 0x64u; return true; /* F8 */
        case 0xFFC6u: *out_keycode = 0x65u; return true; /* F9 */
        case 0xFFC7u: *out_keycode = 0x6Du; return true; /* F10 */
        case 0xFFC8u: *out_keycode = 0x67u; return true; /* F11 */
        case 0xFFC9u: *out_keycode = 0x6Fu; return true; /* F12 */
        case 0xFFE1u: *out_keycode = 0x38u; return true; /* Shift_L */
        case 0xFFE2u: *out_keycode = 0x3Cu; return true; /* Shift_R */
        case 0xFFE3u: *out_keycode = 0x3Bu; return true; /* Control_L */
        case 0xFFE4u: *out_keycode = 0x3Eu; return true; /* Control_R */
        case 0xFFE5u: *out_keycode = 0x39u; return true; /* Caps_Lock */
        case 0xFFE7u: *out_keycode = 0x37u; return true; /* Meta_L -> Command */
        case 0xFFE8u: *out_keycode = 0x36u; return true; /* Meta_R -> RightCommand */
        case 0xFFE9u: *out_keycode = 0x3Au; return true; /* Alt_L -> Option */
        case 0xFFEAu: *out_keycode = 0x3Du; return true; /* Alt_R -> RightOption */
        case 0xFFEBu: *out_keycode = 0x37u; return true; /* Super_L -> Command */
        case 0xFFECu: *out_keycode = 0x36u; return true; /* Super_R -> RightCommand */
        default: break;
    }

    /* 2. ASCII printable characters (0x20..0x7E) */
    if (keysym >= 0x20u && keysym <= 0x7Eu) {
        uint32_t c = keysym;
        bool sh = false;
        if (c >= 'A' && c <= 'Z') {
            c = c - 'A' + 'a';
            sh = true;
        }
        uint16_t kc = 0xFFFFu;
        switch (c) {
            case 'a': kc = 0x00u; break; case 'b': kc = 0x0Bu; break;
            case 'c': kc = 0x08u; break; case 'd': kc = 0x02u; break;
            case 'e': kc = 0x0Eu; break; case 'f': kc = 0x03u; break;
            case 'g': kc = 0x05u; break; case 'h': kc = 0x04u; break;
            case 'i': kc = 0x22u; break; case 'j': kc = 0x26u; break;
            case 'k': kc = 0x28u; break; case 'l': kc = 0x25u; break;
            case 'm': kc = 0x2Eu; break; case 'n': kc = 0x2Du; break;
            case 'o': kc = 0x1Fu; break; case 'p': kc = 0x23u; break;
            case 'q': kc = 0x0Cu; break; case 'r': kc = 0x0Fu; break;
            case 's': kc = 0x01u; break; case 't': kc = 0x11u; break;
            case 'u': kc = 0x20u; break; case 'v': kc = 0x09u; break;
            case 'w': kc = 0x0Du; break; case 'x': kc = 0x07u; break;
            case 'y': kc = 0x10u; break; case 'z': kc = 0x06u; break;
            case '0': kc = 0x1Du; break; case ')': kc = 0x1Du; sh = true; break;
            case '1': kc = 0x12u; break; case '!': kc = 0x12u; sh = true; break;
            case '2': kc = 0x13u; break; case '@': kc = 0x13u; sh = true; break;
            case '3': kc = 0x14u; break; case '#': kc = 0x14u; sh = true; break;
            case '4': kc = 0x15u; break; case '$': kc = 0x15u; sh = true; break;
            case '5': kc = 0x17u; break; case '%': kc = 0x17u; sh = true; break;
            case '6': kc = 0x16u; break; case '^': kc = 0x16u; sh = true; break;
            case '7': kc = 0x1Au; break; case '&': kc = 0x1Au; sh = true; break;
            case '8': kc = 0x1Cu; break; case '*': kc = 0x1Cu; sh = true; break;
            case '9': kc = 0x19u; break; case '(': kc = 0x19u; sh = true; break;
            case ' ': kc = 0x31u; break;
            case '-': kc = 0x1Bu; break; case '_': kc = 0x1Bu; sh = true; break;
            case '=': kc = 0x18u; break; case '+': kc = 0x18u; sh = true; break;
            case '[': kc = 0x21u; break; case '{': kc = 0x21u; sh = true; break;
            case ']': kc = 0x1Eu; break; case '}': kc = 0x1Eu; sh = true; break;
            case '\\': kc = 0x2Au; break; case '|': kc = 0x2Au; sh = true; break;
            case ';': kc = 0x29u; break; case ':': kc = 0x29u; sh = true; break;
            case '\'': kc = 0x27u; break; case '"': kc = 0x27u; sh = true; break;
            case ',': kc = 0x2Bu; break; case '<': kc = 0x2Bu; sh = true; break;
            case '.': kc = 0x2Fu; break; case '>': kc = 0x2Fu; sh = true; break;
            case '/': kc = 0x2Cu; break; case '?': kc = 0x2Cu; sh = true; break;
            case '`': kc = 0x32u; break; case '~': kc = 0x32u; sh = true; break;
            default: break;
        }
        if (kc != 0xFFFFu) {
            *out_keycode = kc;
            if (out_shift) *out_shift = sh;
            return true;
        }
    }

    /* 3. Fallback: Windows Virtual-Key code */
    switch (vk_code) {
        case 0x08u: *out_keycode = 0x33u; return true; /* VK_BACK */
        case 0x09u: *out_keycode = 0x30u; return true; /* VK_TAB */
        case 0x0Du: *out_keycode = 0x24u; return true; /* VK_RETURN */
        case 0x1Bu: *out_keycode = 0x35u; return true; /* VK_ESCAPE */
        case 0x20u: *out_keycode = 0x31u; return true; /* VK_SPACE */
        case 0x21u: *out_keycode = 0x74u; return true; /* VK_PRIOR (PgUp) */
        case 0x22u: *out_keycode = 0x79u; return true; /* VK_NEXT (PgDn) */
        case 0x23u: *out_keycode = 0x77u; return true; /* VK_END */
        case 0x24u: *out_keycode = 0x73u; return true; /* VK_HOME */
        case 0x25u: *out_keycode = 0x7Bu; return true; /* VK_LEFT */
        case 0x26u: *out_keycode = 0x7Eu; return true; /* VK_UP */
        case 0x27u: *out_keycode = 0x7Cu; return true; /* VK_RIGHT */
        case 0x28u: *out_keycode = 0x7Du; return true; /* VK_DOWN */
        case 0x2Eu: *out_keycode = 0x75u; return true; /* VK_DELETE */
        case 0x70u: *out_keycode = 0x7Au; return true; /* VK_F1 */
        case 0x71u: *out_keycode = 0x78u; return true; /* VK_F2 */
        case 0x72u: *out_keycode = 0x63u; return true; /* VK_F3 */
        case 0x73u: *out_keycode = 0x76u; return true; /* VK_F4 */
        case 0x74u: *out_keycode = 0x60u; return true; /* VK_F5 */
        case 0x75u: *out_keycode = 0x61u; return true; /* VK_F6 */
        case 0x76u: *out_keycode = 0x62u; return true; /* VK_F7 */
        case 0x77u: *out_keycode = 0x64u; return true; /* VK_F8 */
        case 0x78u: *out_keycode = 0x65u; return true; /* VK_F9 */
        case 0x79u: *out_keycode = 0x6Du; return true; /* VK_F10 */
        case 0x7Au: *out_keycode = 0x67u; return true; /* VK_F11 */
        case 0x7Bu: *out_keycode = 0x6Fu; return true; /* VK_F12 */
        default: break;
    }
    if (vk_code >= 0x41u && vk_code <= 0x5Au) {
        return k93w_map_key_to_macos((uint32_t)('a' + (vk_code - 0x41u)), 0u, out_keycode, out_shift);
    }
    if (vk_code >= 0x30u && vk_code <= 0x39u) {
        return k93w_map_key_to_macos((uint32_t)vk_code, 0u, out_keycode, out_shift);
    }
    return false;
}

K93W_INLINE bool k93w_is_tls_record_header(const uint8_t *buf, size_t len) {
    if (!buf || len < 5u) return false;
    return (buf[0] >= 0x14u && buf[0] <= 0x17u) &&
           (buf[1] == 0x03u && buf[2] <= 0x04u);
}

K93W_INLINE bool k93w_is_tls_client_hello(const uint8_t *buf, size_t len) {
    if (!buf || len < 5u) return false;
    if (buf[0] != 0x16u || buf[1] != 0x03u || buf[2] > 0x04u) return false;
    if (len >= 6u && buf[5] != 0x01u) return false;
    return true;
}

K93W_INLINE uint16_t k93w_compute_still_band_height(uint16_t width,
                                                    uint16_t height,
                                                    size_t target_band_bytes) {
    if (width == 0u || height == 0u) return 0u;
    size_t row_bytes = (size_t)width * 4u;
    if (row_bytes == 0u) return 0u;
    if (target_band_bytes < row_bytes) target_band_bytes = row_bytes;
    if (target_band_bytes > K93W_MAX_TILE_RAW_BYTES) {
        target_band_bytes = K93W_MAX_TILE_RAW_BYTES;
    }
    size_t rows = target_band_bytes / row_bytes;
    if (rows == 0u) rows = 1u;
    if (rows > (size_t)height) rows = (size_t)height;
    return (uint16_t)rows;
}

/* =========================================================================
 * Bounded Blocking Socket I/O Helpers
 * ========================================================================= */

K93W_INLINE void k93w_tune_client_socket(int fd, int sndbuf_bytes, int snd_timeout_sec) {
    if (fd < 0) return;
    int one = 1;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, (socklen_t)sizeof(one));
    (void)setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, (socklen_t)sizeof(one));
#if defined(__APPLE__) && defined(SO_NOSIGPIPE)
    (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, (socklen_t)sizeof(one));
#endif
    if (sndbuf_bytes > 0) {
        (void)setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sndbuf_bytes, (socklen_t)sizeof(sndbuf_bytes));
    }
    if (snd_timeout_sec > 0) {
        struct timeval snd_to;
        snd_to.tv_sec = snd_timeout_sec;
        snd_to.tv_usec = 0;
        (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &snd_to, (socklen_t)sizeof(snd_to));
    }
}

K93W_INLINE int k93w_send_all(int fd, const uint8_t *buf, size_t len) {
    size_t sent = 0u;
    while (sent < len) {
        int send_flags = 0;
#if !defined(__APPLE__) && defined(MSG_NOSIGNAL)
        send_flags = MSG_NOSIGNAL;
#endif
        ssize_t n = send(fd, buf + sent, len - sent, send_flags);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        sent += (size_t)n;
    }
    return 0;
}

/*
 * Sends a 24-byte K93BM1 header + payload in a single TCP segment / scatter-gather
 * syscall so TCP_NODELAY never splits headers into separate 24-byte packets.
 */
K93W_INLINE int k93w_send_packet_fd(int fd,
                                    const uint8_t hdr[K93W_HEADER_SIZE],
                                    const uint8_t *payload,
                                    size_t payload_len) {
    if (fd < 0 || !hdr || (payload_len > 0u && !payload)) return -1;
    if (payload_len <= 1400u) {
        uint8_t pkt[K93W_HEADER_SIZE + 1400u];
        memcpy(pkt, hdr, K93W_HEADER_SIZE);
        if (payload_len > 0u) {
            memcpy(pkt + K93W_HEADER_SIZE, payload, payload_len);
        }
        return k93w_send_all(fd, pkt, K93W_HEADER_SIZE + payload_len);
    }

    size_t hdr_off = 0u;
    size_t pay_off = 0u;
    int send_flags = 0;
#if !defined(__APPLE__) && defined(MSG_NOSIGNAL)
    send_flags = MSG_NOSIGNAL;
#endif

    while (hdr_off < K93W_HEADER_SIZE || pay_off < payload_len) {
        struct iovec iov[2];
        int iovcnt = 0;
        if (hdr_off < K93W_HEADER_SIZE) {
            iov[iovcnt].iov_base = (void *)(uintptr_t)(hdr + hdr_off);
            iov[iovcnt].iov_len  = K93W_HEADER_SIZE - hdr_off;
            iovcnt++;
        }
        if (pay_off < payload_len) {
            iov[iovcnt].iov_base = (void *)(uintptr_t)(payload + pay_off);
            iov[iovcnt].iov_len  = payload_len - pay_off;
            iovcnt++;
        }
        struct msghdr msg;
        memset(&msg, 0, sizeof(msg));
        msg.msg_iov = iov;
        msg.msg_iovlen = (size_t)iovcnt;

        ssize_t n = sendmsg(fd, &msg, send_flags);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        size_t adv = (size_t)n;
        if (hdr_off < K93W_HEADER_SIZE) {
            size_t rem = K93W_HEADER_SIZE - hdr_off;
            if (adv >= rem) {
                hdr_off = K93W_HEADER_SIZE;
                adv -= rem;
            } else {
                hdr_off += adv;
                adv = 0u;
            }
        }
        if (adv > 0u) {
            pay_off += adv;
        }
    }
    return 0;
}

/*
 * Reads exact `len` bytes with overall timeout_ms (if > 0).
 * Returns: 0 on success, 1 on timeout before byte 0 (when allow_idle_timeout=true), -1 on EOF/err.
 */
K93W_INLINE int k93w_recv_exact(int fd, uint8_t *buf, size_t len,
                                int timeout_ms, bool allow_idle_timeout) {
    size_t got = 0u;
    while (got < len) {
        if (timeout_ms >= 0) {
            struct pollfd pfd;
            pfd.fd = fd;
            pfd.events = POLLIN;
            pfd.revents = 0;
            int prc = poll(&pfd, 1, timeout_ms);
            if (prc == 0) {
                return (got == 0u && allow_idle_timeout) ? 1 : -1;
            }
            if (prc < 0) {
                if (errno == EINTR) {
                    if (got == 0u && allow_idle_timeout) return 1;
                    continue;
                }
                return -1;
            }
            if ((pfd.revents & (POLLERR | POLLNVAL)) != 0) {
                return -1;
            }
        }
        ssize_t n = recv(fd, buf + got, len - got, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        got += (size_t)n;
    }
    return 0;
}

/* =========================================================================
 * Built-In Portable Wire & Loopback Self-Check (--self-check)
 * ========================================================================= */

K93W_INLINE int k93w_run_self_check(void) {
    const char *token = "k93-macos-self-check-token";
    size_t tok_len = strlen(token);

    /* 1. Header encode/decode round-trip + magic check */
    K93WHeader hdr = { K93W_PROTO_VERSION, K93W_MSG_VIDEO_H264,
                       (uint16_t)(K93W_HDR_FLAG_KEYFRAME | K93W_HDR_FLAG_SPS_PPS),
                       0u, 1u, 42u, 128u, 0x12345678u };
    uint8_t hwire[K93W_HEADER_SIZE];
    K93WHeader hdec;
    if (k93w_header_encode(&hdr, hwire) != 0 ||
        memcmp(hwire, "K93BM1", 6) != 0 ||
        k93w_header_decode(hwire, &hdec) != 0 ||
        hdec.seq != 42u || hdec.session_id != 0x12345678u || hdec.flags != hdr.flags) {
        fprintf(stderr, "[FAIL] header round-trip\n");
        return 1;
    }

    /* 2. HELLO & WELCOME mutual HMAC-SHA256 verification (good + tampered) */
    K93WHello hello;
    memset(&hello, 0, sizeof(hello));
    hello.width = 1024u; hello.height = 768u;
    hello.fps = 60u; hello.idle_fps = 3u;
    hello.cap_flags = K93W_CAP_H264_ANNEXB | K93W_CAP_STILL_444 | K93W_CAP_ADAPTIVE_IDLE;
    hello.bitrate_kbps = 8000u;
    hello.still_delay_ms = 250u;
    hello.client_ts_us = 123456789ull;
    for (size_t i = 0u; i < K93W_NONCE_LEN; i++) hello.client_nonce[i] = (uint8_t)(0xA0u + i);

    uint8_t hello_wire[K93W_HELLO_PAYLOAD_SIZE];
    if (k93w_hello_encode(&hello, token, tok_len, hello_wire) != 0 ||
        k93w_hello_verify(hello_wire, sizeof(hello_wire), token, tok_len) != 0 ||
        k93w_hello_verify(hello_wire, sizeof(hello_wire), "wrong", 5u) == 0) {
        fprintf(stderr, "[FAIL] hello HMAC verify\n");
        return 1;
    }
    K93WWelcome wel;
    memset(&wel, 0, sizeof(wel));
    wel.status = K93W_WELCOME_OK;
    wel.fps = 60u; wel.idle_fps = 3u;
    wel.width = 1024u; wel.height = 768u;
    wel.cap_flags = hello.cap_flags;
    wel.still_delay_ms = 250u;
    wel.bitrate_kbps = 8000u;
    wel.session_id = 0xCAFEBABEu;
    wel.max_tile_dim = 1024u;
    wel.server_features = K93W_SRV_FEAT_HW_ENCODER | K93W_SRV_FEAT_INPUT_ACTIVE;
    for (size_t i = 0u; i < K93W_NONCE_LEN; i++) wel.server_nonce[i] = (uint8_t)(0x30u + i);

    uint8_t wel_wire[K93W_WELCOME_PAYLOAD_SIZE];
    K93WWelcome wel_dec;
    if (k93w_welcome_encode(&wel, hello.client_nonce, token, tok_len, wel_wire) != 0 ||
        k93w_welcome_decode_and_verify(wel_wire, sizeof(wel_wire), hello.client_nonce, token, tok_len, &wel_dec) != 0 ||
        k93w_welcome_decode_and_verify(wel_wire, sizeof(wel_wire), hello.client_nonce, "wrong", 5u, &wel_dec) == 0 ||
        wel_dec.session_id != 0xCAFEBABEu) {
        fprintf(stderr, "[FAIL] welcome HMAC verify\n");
        return 1;
    }

    /* 3. AVCC -> Annex-B conversion with immediate SPS/PPS on IDR */
    const uint8_t sps[] = { 0x67u, 0x42u, 0xC0u, 0x1Fu, 0xDAu };
    const uint8_t pps[] = { 0x68u, 0xCEu, 0x3Cu, 0x80u };
    const uint8_t *ps_ptrs[2] = { sps, pps };
    const size_t ps_lens[2] = { sizeof(sps), sizeof(pps) };
    /* AVCC buffer: 4-byte length (5) + IDR NAL (0x65 ...) + 4-byte length (2) + filler (0x0C 0xFF) */
    const uint8_t avcc_idr[] = {
        0x00u, 0x00u, 0x00u, 0x05u, 0x65u, 0x88u, 0x84u, 0x00u, 0x10u,
        0x00u, 0x00u, 0x00u, 0x02u, 0x0Cu, 0xFFu
    };
    uint8_t annexb[128];
    size_t annexb_len = 0u;
    uint16_t nal_flags = 0u;
    if (k93w_avcc_to_annexb(ps_ptrs, ps_lens, 2u, true,
                            avcc_idr, sizeof(avcc_idr), 4,
                            annexb, sizeof(annexb), &annexb_len, &nal_flags) != 0) {
        fprintf(stderr, "[FAIL] avcc_to_annexb conversion\n");
        return 1;
    }
    const uint8_t expected_annexb[] = {
        0x00u, 0x00u, 0x00u, 0x01u, 0x67u, 0x42u, 0xC0u, 0x1Fu, 0xDAu,
        0x00u, 0x00u, 0x00u, 0x01u, 0x68u, 0xCEu, 0x3Cu, 0x80u,
        0x00u, 0x00u, 0x00u, 0x01u, 0x65u, 0x88u, 0x84u, 0x00u, 0x10u
    };
    if (annexb_len != sizeof(expected_annexb) ||
        memcmp(annexb, expected_annexb, sizeof(expected_annexb)) != 0 ||
        (nal_flags & (K93W_HDR_FLAG_KEYFRAME | K93W_HDR_FLAG_SPS_PPS)) !=
            (K93W_HDR_FLAG_KEYFRAME | K93W_HDR_FLAG_SPS_PPS)) {
        fprintf(stderr, "[FAIL] annexb bytes/flags mismatch\n");
        return 1;
    }

    /* 4. BGRA stride diff-and-copy + Zlib STILL_444_TILE round-trip */
    const uint16_t tw = 32u, th = 24u;
    const size_t src_stride = (size_t)tw * 4u + 16u; /* padded IOSurface stride */
    uint8_t src_surf[24u * (32u * 4u + 16u)];
    uint8_t packed[32u * 24u * 4u];
    memset(src_surf, 0xEE, sizeof(src_surf));
    for (uint16_t y = 0u; y < th; y++) {
        for (uint16_t x = 0u; x < tw * 4u; x++) {
            src_surf[(size_t)y * src_stride + x] = (uint8_t)((x + y * 7u) & 0xFFu);
        }
    }
    if (!k93w_bgra_diff_and_copy(packed, src_surf, tw, th, src_stride, false) ||
        k93w_bgra_diff_and_copy(packed, src_surf, tw, th, src_stride, true)) {
        fprintf(stderr, "[FAIL] bgra_diff_and_copy static detection\n");
        return 1;
    }
    src_surf[3u * src_stride + 8u] ^= 0xFFu;
    if (!k93w_bgra_diff_and_copy(packed, src_surf, tw, th, src_stride, true)) {
        fprintf(stderr, "[FAIL] bgra_diff_and_copy motion detection\n");
        return 1;
    }

    uint8_t tile_wire[4096];
    size_t tile_wire_len = 0u;
    if (k93w_tile_encode_zlib(123456ull, 0u, 0u, tw, th, K93W_PIXFMT_BGRA8888,
                              K93W_TILE_FLAG_FINAL | K93W_TILE_FLAG_FULL_FRAME,
                              packed, sizeof(packed), Z_BEST_SPEED,
                              tile_wire, sizeof(tile_wire), &tile_wire_len) != 0) {
        fprintf(stderr, "[FAIL] tile_encode_zlib\n");
        return 1;
    }
    uint8_t uncomp[32u * 24u * 4u];
    uLongf uncomp_len = (uLongf)sizeof(uncomp);
    if (uncompress(uncomp, &uncomp_len,
                   tile_wire + K93W_TILE_SUBHDR_SIZE,
                   (uLong)(tile_wire_len - K93W_TILE_SUBHDR_SIZE)) != Z_OK ||
        uncomp_len != sizeof(packed) ||
        memcmp(uncomp, packed, sizeof(packed)) != 0) {
        fprintf(stderr, "[FAIL] tile zlib decompress round-trip\n");
        return 1;
    }

    /* 5. Aspect-fit coordinate mapping (1440x900 letterboxed in 1024x768) + macOS keymap */
    double mx = 0.0, my = 0.0;
    k93w_map_stream_to_display(512.0, 384.0, 1024u, 768u, 0.0, 0.0, 1440.0, 900.0, true, &mx, &my);
    if (mx < 719.0 || mx > 721.0 || my < 449.0 || my > 451.0) {
        fprintf(stderr, "[FAIL] aspect-fit center mapping (%.1f, %.1f)\n", mx, my);
        return 1;
    }
    /* Top edge of 1440x900 letterboxed in 1024x768 is y = (768 - 640)/2 = 64.0 -> disp y = 0 */
    k93w_map_stream_to_display(0.0, 64.0, 1024u, 768u, 0.0, 0.0, 1440.0, 900.0, true, &mx, &my);
    if (mx > 0.5 || my > 0.5) {
        fprintf(stderr, "[FAIL] aspect-fit top-left mapping (%.1f, %.1f)\n", mx, my);
        return 1;
    }
    uint16_t kc = 0u;
    bool sh = false;
    if (!k93w_map_key_to_macos(0xFF1Bu, 0u, &kc, &sh) || kc != 0x35u ||
        !k93w_map_key_to_macos((uint32_t)'A', 0u, &kc, &sh) || kc != 0x00u || !sh ||
        !k93w_map_key_to_macos(0xFF52u, 0u, &kc, &sh) || kc != 0x7Eu) {
        fprintf(stderr, "[FAIL] macOS keymap\n");
        return 1;
    }

    /* 6. Socketpair loopback wire packet framing round-trip (small + scatter/gather) */
    int sp[2] = { -1, -1 };
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp) != 0) {
        fprintf(stderr, "[FAIL] socketpair\n");
        return 1;
    }
    K93WHeader shdr = { K93W_PROTO_VERSION, K93W_MSG_HELLO, 0u, 0u, 1u, 1u,
                        K93W_HELLO_PAYLOAD_SIZE, 0u };
    uint8_t shdr_raw[K93W_HEADER_SIZE];
    k93w_header_encode(&shdr, shdr_raw);
    if (k93w_send_packet_fd(sp[0], shdr_raw, hello_wire, K93W_HELLO_PAYLOAD_SIZE) != 0) {
        close(sp[0]); close(sp[1]);
        fprintf(stderr, "[FAIL] socketpair send\n");
        return 1;
    }
    uint8_t rhdr_raw[K93W_HEADER_SIZE];
    uint8_t rpay[K93W_HELLO_PAYLOAD_SIZE];
    K93WHeader rhdr;
    if (k93w_recv_exact(sp[1], rhdr_raw, sizeof(rhdr_raw), 1000, false) != 0 ||
        k93w_header_decode(rhdr_raw, &rhdr) != 0 ||
        rhdr.msg_type != K93W_MSG_HELLO || rhdr.payload_len != K93W_HELLO_PAYLOAD_SIZE ||
        k93w_recv_exact(sp[1], rpay, sizeof(rpay), 1000, false) != 0 ||
        k93w_hello_verify(rpay, sizeof(rpay), token, tok_len) != 0) {
        close(sp[0]); close(sp[1]);
        fprintf(stderr, "[FAIL] socketpair recv/verify\n");
        return 1;
    }

    /* 7. TLS ClientHello detection & 512 KiB still-4:4:4 band height calculation */
    const uint8_t tls_ch[6] = { 0x16u, 0x03u, 0x01u, 0x00u, 0xF1u, 0x01u };
    if (!k93w_is_tls_client_hello(tls_ch, sizeof(tls_ch)) ||
        k93w_is_tls_client_hello(shdr_raw, sizeof(shdr_raw)) ||
        k93w_compute_still_band_height(1024u, 768u, K93W_STILL_BAND_TARGET_BYTES) != 128u) {
        close(sp[0]); close(sp[1]);
        fprintf(stderr, "[FAIL] tls_detect or band_height\n");
        return 1;
    }
    close(sp[0]);
    close(sp[1]);

    printf("[PASS] k93beam_macos v%s wire self-check OK (hmac=ok, avcc2annexb=%zuB, tile_zlib=%zuB, band1024=%u, keymap=ok, loopback=ok)\n",
           K93W_HOST_VERSION,
           annexb_len,
           tile_wire_len,
           (unsigned)k93w_compute_still_band_height(1024u, 768u, K93W_STILL_BAND_TARGET_BYTES));
    return 0;
}

#ifdef __cplusplus
}
#endif

#endif /* K93BEAM_WIRE_H */
