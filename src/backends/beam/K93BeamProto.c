/*
 * K93BeamProto.c
 * K93Desk v1.3.0 - K93BM1 Ultra-Lean Wireless Monitor Binary Wire Protocol
 *
 * Pure C99 implementation: zero ObjC/UIKit, zero iOS 9+ APIs, strict bounds
 * checks, 32-bit armv7 integer overflow safety, constant-time HMAC-SHA256
 * verification, zip-bomb-hardened miniz Zlib decompression, bounded scratch
 * buffer auto-reclamation, TLS-vs-plaintext mismatch diagnostics, and zero
 * logged authentication tokens.
 */

#ifndef __APPLE__
#define _POSIX_C_SOURCE 200809L
#endif

#include "backends/beam/K93BeamProto.h"
#include "core/K93Crypto.h"
#include "video/K93H264Parser.h"

#define MINIZ_NO_ZLIB_COMPATIBLE_NAMES
#include "miniz.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

/* ---- Internal Domain Separators for HMAC-SHA256 ---- */
static const char kK93BeamHelloDomain[]   = "K93BM1-HELLO";   /* 12 bytes */
static const char kK93BeamWelcomeDomain[] = "K93BM1-WELCOME"; /* 14 bytes */

#define K93_BEAM_HELLO_DOMAIN_LEN   12u
#define K93_BEAM_WELCOME_DOMAIN_LEN 14u
#define K93_BEAM_HELLO_BODY_LEN     40u
#define K93_BEAM_WELCOME_BODY_LEN   44u

/* ---- Portable Big-Endian Helpers ---- */
static void wr_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)((v >> 8) & 0xFFu);
    p[1] = (uint8_t)(v & 0xFFu);
}

static void wr_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFFu);
    p[1] = (uint8_t)((v >> 16) & 0xFFu);
    p[2] = (uint8_t)((v >> 8) & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

static void wr_be64(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)((v >> 56) & 0xFFu);
    p[1] = (uint8_t)((v >> 48) & 0xFFu);
    p[2] = (uint8_t)((v >> 40) & 0xFFu);
    p[3] = (uint8_t)((v >> 32) & 0xFFu);
    p[4] = (uint8_t)((v >> 24) & 0xFFu);
    p[5] = (uint8_t)((v >> 16) & 0xFFu);
    p[6] = (uint8_t)((v >> 8) & 0xFFu);
    p[7] = (uint8_t)(v & 0xFFu);
}

static uint16_t rd_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint32_t rd_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |
           (uint32_t)p[3];
}

static uint64_t rd_be64(const uint8_t *p) {
    return ((uint64_t)p[0] << 56) |
           ((uint64_t)p[1] << 48) |
           ((uint64_t)p[2] << 40) |
           ((uint64_t)p[3] << 32) |
           ((uint64_t)p[4] << 24) |
           ((uint64_t)p[5] << 16) |
           ((uint64_t)p[6] << 8)  |
           (uint64_t)p[7];
}

static int16_t k93_u16_to_i16(uint16_t u) {
    if (u <= 32767u) {
        return (int16_t)u;
    }
    return (int16_t)((int32_t)u - 65536);
}

static uint16_t k93_i16_to_u16(int16_t s) {
    if (s >= 0) {
        return (uint16_t)s;
    }
    return (uint16_t)((int32_t)s + 65536);
}

static void k93_beam_secure_zero(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len-- > 0u) {
        *p++ = 0u;
    }
}

/* ---- Utility ---- */
uint64_t k93_beam_now_us(void) {
    struct timeval tv;
    if (gettimeofday(&tv, NULL) != 0) {
        return 0u;
    }
    if (tv.tv_sec < 0 || tv.tv_usec < 0) {
        return 0u;
    }
    return (uint64_t)tv.tv_sec * 1000000u + (uint64_t)tv.tv_usec;
}

const char *k93_beam_status_str(int status) {
    switch (status) {
        case K93_BEAM_OK:                  return "ok";
        case K93_BEAM_ERR_INVALID_ARG:     return "invalid_arg";
        case K93_BEAM_ERR_BAD_MAGIC:       return "bad_magic";
        case K93_BEAM_ERR_UNSUPPORTED_VER: return "unsupported_version";
        case K93_BEAM_ERR_BOUNDS:          return "bounds_error";
        case K93_BEAM_ERR_OVERFLOW:        return "integer_overflow";
        case K93_BEAM_ERR_AUTH:            return "auth_failed";
        case K93_BEAM_ERR_DECOMPRESS:      return "decompress_failed";
        case K93_BEAM_ERR_COMPRESS:        return "compress_failed";
        case K93_BEAM_ERR_OOM:             return "out_of_memory";
        case K93_BEAM_ERR_IO:              return "io_error";
        case K93_BEAM_ERR_TIMEOUT:         return "timeout";
        case K93_BEAM_ERR_CLOSED:          return "closed";
        case K93_BEAM_ERR_REJECTED:        return "rejected";
        case K93_BEAM_ERR_INCOMPLETE:      return "incomplete";
        case K93_BEAM_ERR_FRAGMENT:         return "fragment_error";
        case K93_BEAM_ERR_TLS:              return "tls_error";
        case K93_BEAM_ERR_TLS_MISMATCH:     return "tls_mismatch";
        case K93_BEAM_ERR_SERVER_NEEDS_TLS: return "server_needs_tls";
        default:                            return "unknown_error";
    }
}

bool k93_beam_bytes_look_like_tls_record(const uint8_t *buf, size_t len) {
    if (!buf || len < 5u) {
        return false;
    }
    /* TLS record content types: ChangeCipherSpec(20), Alert(21), Handshake(22), AppData(23)
     * Protocol major version 0x03, minor version 0x00..0x04 (SSL3..TLS1.3). */
    return (buf[0] >= 0x14u && buf[0] <= 0x17u) &&
           (buf[1] == 0x03u && buf[2] <= 0x04u);
}

const char *k93_beam_msg_type_str(uint8_t msg_type) {
    switch (msg_type) {
        case K93_BEAM_MSG_HELLO:        return "HELLO";
        case K93_BEAM_MSG_WELCOME:      return "WELCOME";
        case K93_BEAM_MSG_VIDEO_H264:   return "VIDEO_H264";
        case K93_BEAM_MSG_STILL_444:    return "STILL_444_TILE";
        case K93_BEAM_MSG_AUDIO_PCM:    return "AUDIO_PCM";
        case K93_BEAM_MSG_INPUT:        return "INPUT";
        case K93_BEAM_MSG_INPUT_ACK:    return "INPUT_ACK";
        case K93_BEAM_MSG_PING:         return "PING";
        case K93_BEAM_MSG_PONG:         return "PONG";
        case K93_BEAM_MSG_KEYFRAME_REQ: return "KEYFRAME_REQ";
        case K93_BEAM_MSG_MODE_CTRL:    return "MODE_CTRL";
        case K93_BEAM_MSG_BYE:          return "BYE";
        default:                        return "UNKNOWN";
    }
}

/* ---- 24-Byte Header Codec ---- */
int k93_beam_header_encode(const K93BeamHeader *hdr, uint8_t out[K93_BEAM_HEADER_SIZE]) {
    if (!hdr || !out) {
        return K93_BEAM_ERR_INVALID_ARG;
    }
    if (hdr->version != K93_BEAM_PROTO_VERSION) {
        return K93_BEAM_ERR_UNSUPPORTED_VER;
    }
    if (hdr->payload_len > K93_BEAM_MAX_PAYLOAD_SIZE) {
        return K93_BEAM_ERR_BOUNDS;
    }
    if ((hdr->flags & K93_BEAM_HDR_FLAG_FRAGMENTED) != 0u) {
        if (hdr->frag_count < 2u || hdr->frag_idx >= hdr->frag_count) {
            return K93_BEAM_ERR_FRAGMENT;
        }
    }

    memcpy(out, K93_BEAM_MAGIC_STR, K93_BEAM_MAGIC_LEN);
    out[6] = hdr->version;
    out[7] = hdr->msg_type;
    wr_be16(out + 8, hdr->flags);
    out[10] = hdr->frag_idx;
    out[11] = hdr->frag_count;
    wr_be32(out + 12, hdr->seq);
    wr_be32(out + 16, hdr->payload_len);
    wr_be32(out + 20, hdr->session_id);
    return K93_BEAM_OK;
}

int k93_beam_header_decode(const uint8_t in[K93_BEAM_HEADER_SIZE], K93BeamHeader *out_hdr) {
    if (!in || !out_hdr) {
        return K93_BEAM_ERR_INVALID_ARG;
    }
    if (memcmp(in, K93_BEAM_MAGIC_STR, K93_BEAM_MAGIC_LEN) != 0) {
        return K93_BEAM_ERR_BAD_MAGIC;
    }
    if (in[6] != K93_BEAM_PROTO_VERSION) {
        return K93_BEAM_ERR_UNSUPPORTED_VER;
    }

    K93BeamHeader h;
    h.version     = in[6];
    h.msg_type    = in[7];
    h.flags       = rd_be16(in + 8);
    h.frag_idx    = in[10];
    h.frag_count  = in[11];
    h.seq         = rd_be32(in + 12);
    h.payload_len = rd_be32(in + 16);
    h.session_id  = rd_be32(in + 20);

    if (h.payload_len > K93_BEAM_MAX_PAYLOAD_SIZE) {
        return K93_BEAM_ERR_BOUNDS;
    }
    if ((h.flags & K93_BEAM_HDR_FLAG_FRAGMENTED) != 0u) {
        if (h.frag_count < 2u || h.frag_idx >= h.frag_count ||
            h.payload_len < K93_BEAM_FRAG_SUBHDR_SIZE) {
            return K93_BEAM_ERR_FRAGMENT;
        }
    }

    *out_hdr = h;
    return K93_BEAM_OK;
}

/* ---- HELLO / WELCOME + Constant-Time HMAC-SHA256 Auth ---- */
static void k93_beam_compute_hello_mac(const uint8_t body[K93_BEAM_HELLO_BODY_LEN],
                                       const char *auth_token,
                                       size_t token_len,
                                       uint8_t out_mac[K93_BEAM_HMAC_LEN]) {
    uint8_t mac_input[K93_BEAM_HELLO_DOMAIN_LEN + K93_BEAM_HELLO_BODY_LEN];
    memcpy(mac_input, kK93BeamHelloDomain, K93_BEAM_HELLO_DOMAIN_LEN);
    memcpy(mac_input + K93_BEAM_HELLO_DOMAIN_LEN, body, K93_BEAM_HELLO_BODY_LEN);
    k93_hmac_sha256(auth_token ? (const void *)auth_token : (const void *)"",
                    auth_token ? token_len : 0u,
                    mac_input,
                    sizeof(mac_input),
                    out_mac);
    k93_beam_secure_zero(mac_input, sizeof(mac_input));
}

static void k93_beam_compute_welcome_mac(const uint8_t client_nonce[K93_BEAM_NONCE_LEN],
                                         const uint8_t body[K93_BEAM_WELCOME_BODY_LEN],
                                         const char *auth_token,
                                         size_t token_len,
                                         uint8_t out_mac[K93_BEAM_HMAC_LEN]) {
    uint8_t mac_input[K93_BEAM_WELCOME_DOMAIN_LEN + K93_BEAM_NONCE_LEN + K93_BEAM_WELCOME_BODY_LEN];
    size_t off = 0u;
    memcpy(mac_input + off, kK93BeamWelcomeDomain, K93_BEAM_WELCOME_DOMAIN_LEN);
    off += K93_BEAM_WELCOME_DOMAIN_LEN;
    memcpy(mac_input + off, client_nonce, K93_BEAM_NONCE_LEN);
    off += K93_BEAM_NONCE_LEN;
    memcpy(mac_input + off, body, K93_BEAM_WELCOME_BODY_LEN);
    k93_hmac_sha256(auth_token ? (const void *)auth_token : (const void *)"",
                    auth_token ? token_len : 0u,
                    mac_input,
                    sizeof(mac_input),
                    out_mac);
    k93_beam_secure_zero(mac_input, sizeof(mac_input));
}

void k93_beam_hello_init_defaults(K93BeamHello *hello) {
    if (!hello) {
        return;
    }
    memset(hello, 0, sizeof(*hello));
    hello->width          = K93_BEAM_DEFAULT_WIDTH;
    hello->height         = K93_BEAM_DEFAULT_HEIGHT;
    hello->fps            = K93_BEAM_DEFAULT_FPS;
    hello->idle_fps       = K93_BEAM_DEFAULT_IDLE_FPS;
    hello->cap_flags      = (uint16_t)(K93_BEAM_CAP_H264_ANNEXB |
                                       K93_BEAM_CAP_H264_AVCC |
                                       K93_BEAM_CAP_STILL_444 |
                                       K93_BEAM_CAP_AUDIO_PCM |
                                       K93_BEAM_CAP_ADAPTIVE_IDLE);
    hello->bitrate_kbps   = K93_BEAM_DEFAULT_BITRATE_KBPS;
    hello->still_delay_ms = K93_BEAM_DEFAULT_STILL_DELAY_MS;
    hello->udp_port       = 0u;
    hello->client_ts_us   = k93_beam_now_us();
}

int k93_beam_hello_encode(const K93BeamHello *hello,
                          const char *auth_token,
                          size_t token_len,
                          uint8_t out[K93_BEAM_HELLO_PAYLOAD_SIZE]) {
    if (!hello || !out) {
        return K93_BEAM_ERR_INVALID_ARG;
    }
    if (token_len > K93_BEAM_MAX_TOKEN_LEN) {
        return K93_BEAM_ERR_BOUNDS;
    }
    if (hello->width < K93_BEAM_MIN_DIM || hello->width > K93_BEAM_MAX_DIM ||
        hello->height < K93_BEAM_MIN_DIM || hello->height > K93_BEAM_MAX_DIM) {
        return K93_BEAM_ERR_BOUNDS;
    }
    if (hello->fps == 0u || hello->fps > 60u || hello->idle_fps > hello->fps) {
        return K93_BEAM_ERR_BOUNDS;
    }

    wr_be16(out + 0, hello->width);
    wr_be16(out + 2, hello->height);
    out[4] = hello->fps;
    out[5] = hello->idle_fps;
    wr_be16(out + 6, hello->cap_flags);
    wr_be32(out + 8, hello->bitrate_kbps);
    wr_be16(out + 12, hello->still_delay_ms);
    wr_be16(out + 14, hello->udp_port);
    wr_be64(out + 16, hello->client_ts_us);
    memcpy(out + 24, hello->client_nonce, K93_BEAM_NONCE_LEN);

    k93_beam_compute_hello_mac(out, auth_token, token_len, out + K93_BEAM_HELLO_BODY_LEN);
    return K93_BEAM_OK;
}

int k93_beam_hello_decode(const uint8_t *in,
                          size_t in_len,
                          K93BeamHello *out_hello) {
    if (!in || !out_hello) {
        return K93_BEAM_ERR_INVALID_ARG;
    }
    if (in_len != K93_BEAM_HELLO_PAYLOAD_SIZE) {
        return K93_BEAM_ERR_BOUNDS;
    }

    K93BeamHello h;
    h.width          = rd_be16(in + 0);
    h.height         = rd_be16(in + 2);
    h.fps            = in[4];
    h.idle_fps       = in[5];
    h.cap_flags      = rd_be16(in + 6);
    h.bitrate_kbps   = rd_be32(in + 8);
    h.still_delay_ms = rd_be16(in + 12);
    h.udp_port       = rd_be16(in + 14);
    h.client_ts_us   = rd_be64(in + 16);
    memcpy(h.client_nonce, in + 24, K93_BEAM_NONCE_LEN);
    memcpy(h.auth_mac, in + 40, K93_BEAM_HMAC_LEN);

    if (h.width < K93_BEAM_MIN_DIM || h.width > K93_BEAM_MAX_DIM ||
        h.height < K93_BEAM_MIN_DIM || h.height > K93_BEAM_MAX_DIM ||
        h.fps == 0u || h.fps > 60u) {
        return K93_BEAM_ERR_BOUNDS;
    }

    *out_hello = h;
    return K93_BEAM_OK;
}

int k93_beam_hello_verify(const uint8_t *raw_payload,
                          size_t payload_len,
                          const char *auth_token,
                          size_t token_len) {
    if (!raw_payload || payload_len != K93_BEAM_HELLO_PAYLOAD_SIZE) {
        return K93_BEAM_ERR_BOUNDS;
    }
    if (token_len > K93_BEAM_MAX_TOKEN_LEN) {
        return K93_BEAM_ERR_BOUNDS;
    }

    uint8_t expected[K93_BEAM_HMAC_LEN];
    k93_beam_compute_hello_mac(raw_payload, auth_token, token_len, expected);
    int diff = k93_ct_memcmp(expected, raw_payload + K93_BEAM_HELLO_BODY_LEN, K93_BEAM_HMAC_LEN);
    k93_beam_secure_zero(expected, sizeof(expected));
    return (diff == 0) ? K93_BEAM_OK : K93_BEAM_ERR_AUTH;
}

int k93_beam_welcome_encode(const K93BeamWelcome *welcome,
                            const uint8_t client_nonce[K93_BEAM_NONCE_LEN],
                            const char *auth_token,
                            size_t token_len,
                            uint8_t out[K93_BEAM_WELCOME_PAYLOAD_SIZE]) {
    if (!welcome || !client_nonce || !out) {
        return K93_BEAM_ERR_INVALID_ARG;
    }
    if (token_len > K93_BEAM_MAX_TOKEN_LEN) {
        return K93_BEAM_ERR_BOUNDS;
    }

    out[0] = welcome->status;
    out[1] = welcome->fps;
    out[2] = welcome->idle_fps;
    out[3] = welcome->reserved;
    wr_be16(out + 4, welcome->width);
    wr_be16(out + 6, welcome->height);
    wr_be16(out + 8, welcome->cap_flags);
    wr_be16(out + 10, welcome->still_delay_ms);
    wr_be32(out + 12, welcome->bitrate_kbps);
    wr_be32(out + 16, welcome->session_id);
    wr_be16(out + 20, welcome->udp_port);
    wr_be16(out + 22, welcome->max_tile_dim);
    memcpy(out + 24, welcome->server_nonce, K93_BEAM_NONCE_LEN);
    wr_be32(out + 40, welcome->server_features);

    k93_beam_compute_welcome_mac(client_nonce,
                                 out,
                                 auth_token,
                                 token_len,
                                 out + K93_BEAM_WELCOME_BODY_LEN);
    return K93_BEAM_OK;
}

int k93_beam_welcome_decode(const uint8_t *in,
                            size_t in_len,
                            K93BeamWelcome *out_welcome) {
    if (!in || !out_welcome) {
        return K93_BEAM_ERR_INVALID_ARG;
    }
    if (in_len != K93_BEAM_WELCOME_PAYLOAD_SIZE) {
        return K93_BEAM_ERR_BOUNDS;
    }

    K93BeamWelcome w;
    w.status          = in[0];
    w.fps             = in[1];
    w.idle_fps        = in[2];
    w.reserved        = in[3];
    w.width           = rd_be16(in + 4);
    w.height          = rd_be16(in + 6);
    w.cap_flags       = rd_be16(in + 8);
    w.still_delay_ms  = rd_be16(in + 10);
    w.bitrate_kbps    = rd_be32(in + 12);
    w.session_id      = rd_be32(in + 16);
    w.udp_port        = rd_be16(in + 20);
    w.max_tile_dim    = rd_be16(in + 22);
    memcpy(w.server_nonce, in + 24, K93_BEAM_NONCE_LEN);
    w.server_features = rd_be32(in + 40);
    memcpy(w.auth_mac, in + 44, K93_BEAM_HMAC_LEN);

    if (w.status == K93_BEAM_WELCOME_OK) {
        if (w.width < K93_BEAM_MIN_DIM || w.width > K93_BEAM_MAX_DIM ||
            w.height < K93_BEAM_MIN_DIM || w.height > K93_BEAM_MAX_DIM ||
            w.fps == 0u || w.fps > 60u) {
            return K93_BEAM_ERR_BOUNDS;
        }
    }

    *out_welcome = w;
    return K93_BEAM_OK;
}

int k93_beam_welcome_verify(const uint8_t *raw_payload,
                            size_t payload_len,
                            const uint8_t client_nonce[K93_BEAM_NONCE_LEN],
                            const char *auth_token,
                            size_t token_len) {
    if (!raw_payload || !client_nonce || payload_len != K93_BEAM_WELCOME_PAYLOAD_SIZE) {
        return K93_BEAM_ERR_BOUNDS;
    }
    if (token_len > K93_BEAM_MAX_TOKEN_LEN) {
        return K93_BEAM_ERR_BOUNDS;
    }

    uint8_t expected[K93_BEAM_HMAC_LEN];
    k93_beam_compute_welcome_mac(client_nonce, raw_payload, auth_token, token_len, expected);
    int diff = k93_ct_memcmp(expected, raw_payload + K93_BEAM_WELCOME_BODY_LEN, K93_BEAM_HMAC_LEN);
    k93_beam_secure_zero(expected, sizeof(expected));
    return (diff == 0) ? K93_BEAM_OK : K93_BEAM_ERR_AUTH;
}

/* ---- VIDEO_H264 Codec ---- */
uint16_t k93_beam_video_inspect_nal_flags(const uint8_t *nal_data,
                                          size_t nal_len,
                                          bool is_avcc) {
    if (!nal_data || nal_len == 0u) {
        return 0u;
    }
    uint16_t flags = is_avcc ? K93_BEAM_HDR_FLAG_AVCC : 0u;
    K93H264NALUnit nal;

    if (is_avcc) {
        K93H264AVCCIter it;
        k93_h264_avcc_iter_init(&it, nal_data, nal_len);
        while (k93_h264_avcc_next(&it, &nal)) {
            if (k93_h264_is_idr(nal.nal_type)) {
                flags |= K93_BEAM_HDR_FLAG_KEYFRAME;
            }
            if (k93_h264_is_sps(nal.nal_type) || k93_h264_is_pps(nal.nal_type)) {
                flags |= K93_BEAM_HDR_FLAG_SPS_PPS;
            }
        }
    } else {
        K93H264AnnexBIter it;
        k93_h264_annexb_iter_init(&it, nal_data, nal_len);
        while (k93_h264_annexb_next(&it, &nal)) {
            if (k93_h264_is_idr(nal.nal_type)) {
                flags |= K93_BEAM_HDR_FLAG_KEYFRAME;
            }
            if (k93_h264_is_sps(nal.nal_type) || k93_h264_is_pps(nal.nal_type)) {
                flags |= K93_BEAM_HDR_FLAG_SPS_PPS;
            }
        }
    }
    return flags;
}

int k93_beam_video_encode(const K93BeamVideoFrame *frame,
                          uint8_t *out,
                          size_t out_cap,
                          size_t *out_len) {
    if (!frame || !out_len) {
        return K93_BEAM_ERR_INVALID_ARG;
    }
    if (!frame->nal_data || frame->nal_len == 0u) {
        return K93_BEAM_ERR_INVALID_ARG;
    }
    if (frame->width < K93_BEAM_MIN_DIM || frame->width > K93_BEAM_MAX_DIM ||
        frame->height < K93_BEAM_MIN_DIM || frame->height > K93_BEAM_MAX_DIM) {
        return K93_BEAM_ERR_BOUNDS;
    }
    if (frame->nal_len > K93_BEAM_MAX_VIDEO_PAYLOAD_SIZE - K93_BEAM_VIDEO_SUBHDR_SIZE) {
        return K93_BEAM_ERR_BOUNDS;
    }

    size_t total = K93_BEAM_VIDEO_SUBHDR_SIZE + frame->nal_len;
    *out_len = total;
    if (!out) {
        return K93_BEAM_OK;
    }
    if (out_cap < total) {
        return K93_BEAM_ERR_BOUNDS;
    }

    wr_be64(out + 0, frame->pts_us);
    wr_be32(out + 8, frame->frame_id);
    wr_be16(out + 12, frame->width);
    wr_be16(out + 14, frame->height);
    memcpy(out + K93_BEAM_VIDEO_SUBHDR_SIZE, frame->nal_data, frame->nal_len);
    return K93_BEAM_OK;
}

int k93_beam_video_decode(const uint8_t *in,
                          size_t in_len,
                          uint16_t hdr_flags,
                          K93BeamVideoFrame *out_frame) {
    if (!in || !out_frame) {
        return K93_BEAM_ERR_INVALID_ARG;
    }
    if (in_len <= K93_BEAM_VIDEO_SUBHDR_SIZE || in_len > K93_BEAM_MAX_VIDEO_PAYLOAD_SIZE) {
        return K93_BEAM_ERR_BOUNDS;
    }

    uint16_t w = rd_be16(in + 12);
    uint16_t h = rd_be16(in + 14);
    if (w < K93_BEAM_MIN_DIM || w > K93_BEAM_MAX_DIM ||
        h < K93_BEAM_MIN_DIM || h > K93_BEAM_MAX_DIM) {
        return K93_BEAM_ERR_BOUNDS;
    }

    out_frame->pts_us   = rd_be64(in + 0);
    out_frame->frame_id = rd_be32(in + 8);
    out_frame->width    = w;
    out_frame->height   = h;
    out_frame->nal_data = in + K93_BEAM_VIDEO_SUBHDR_SIZE;
    out_frame->nal_len  = in_len - K93_BEAM_VIDEO_SUBHDR_SIZE;
    out_frame->flags    = (uint16_t)(hdr_flags |
        k93_beam_video_inspect_nal_flags(out_frame->nal_data,
                                         out_frame->nal_len,
                                         (hdr_flags & K93_BEAM_HDR_FLAG_AVCC) != 0u));
    return K93_BEAM_OK;
}

/* ---- STILL_444_TILE Codec (Zlib via miniz) ---- */
static int k93_beam_validate_tile_dims(const K93BeamStillTile *tile,
                                       uint16_t max_fb_width,
                                       uint16_t max_fb_height,
                                       uint32_t *out_expected_bytes) {
    if (!tile || !out_expected_bytes) {
        return K93_BEAM_ERR_INVALID_ARG;
    }
    if (tile->width == 0u || tile->height == 0u) {
        return K93_BEAM_ERR_BOUNDS;
    }
    uint16_t lim_w = (max_fb_width > 0u && max_fb_width <= K93_BEAM_MAX_DIM)
                         ? max_fb_width : K93_BEAM_MAX_DIM;
    uint16_t lim_h = (max_fb_height > 0u && max_fb_height <= K93_BEAM_MAX_DIM)
                         ? max_fb_height : K93_BEAM_MAX_DIM;

    uint32_t x_end = (uint32_t)tile->x + (uint32_t)tile->width;
    uint32_t y_end = (uint32_t)tile->y + (uint32_t)tile->height;
    if (x_end > (uint32_t)lim_w || y_end > (uint32_t)lim_h) {
        return K93_BEAM_ERR_BOUNDS;
    }
    if (tile->pixel_format != K93_BEAM_PIXFMT_BGRA8888 &&
        tile->pixel_format != K93_BEAM_PIXFMT_RGBA8888) {
        return K93_BEAM_ERR_BOUNDS;
    }
    if (tile->compression != K93_BEAM_COMP_RAW &&
        tile->compression != K93_BEAM_COMP_ZLIB) {
        return K93_BEAM_ERR_BOUNDS;
    }

    uint64_t expected = (uint64_t)tile->width * (uint64_t)tile->height * 4u;
    if (expected == 0u || expected > (uint64_t)K93_BEAM_MAX_TILE_RAW_BYTES) {
        return K93_BEAM_ERR_OVERFLOW;
    }
    *out_expected_bytes = (uint32_t)expected;
    return K93_BEAM_OK;
}

int k93_beam_tile_encode(const K93BeamStillTile *tile,
                         const uint8_t *raw_pixels,
                         size_t raw_len,
                         bool use_zlib,
                         int zlib_level,
                         uint8_t *out,
                         size_t out_cap,
                         size_t *out_len) {
    if (!tile || !raw_pixels || !out || !out_len) {
        return K93_BEAM_ERR_INVALID_ARG;
    }
    K93BeamStillTile t = *tile;
    t.compression = use_zlib ? K93_BEAM_COMP_ZLIB : K93_BEAM_COMP_RAW;

    uint32_t expected = 0u;
    int vr = k93_beam_validate_tile_dims(&t, K93_BEAM_MAX_DIM, K93_BEAM_MAX_DIM, &expected);
    if (vr != K93_BEAM_OK) {
        return vr;
    }
    if (raw_len != (size_t)expected) {
        return K93_BEAM_ERR_BOUNDS;
    }
    if (out_cap <= K93_BEAM_TILE_SUBHDR_SIZE) {
        return K93_BEAM_ERR_BOUNDS;
    }

    size_t body_cap = out_cap - K93_BEAM_TILE_SUBHDR_SIZE;
    size_t body_len = 0u;

    if (use_zlib) {
        if (zlib_level < 0 || zlib_level > 9) {
            zlib_level = MZ_BEST_SPEED;
        }
        mz_ulong dest_len = (body_cap > (size_t)ULONG_MAX) ? (mz_ulong)ULONG_MAX : (mz_ulong)body_cap;
        int mz_rc = mz_compress2(out + K93_BEAM_TILE_SUBHDR_SIZE,
                                 &dest_len,
                                 raw_pixels,
                                 (mz_ulong)raw_len,
                                 zlib_level);
        if (mz_rc != MZ_OK) {
            return (mz_rc == MZ_BUF_ERROR) ? K93_BEAM_ERR_BOUNDS : K93_BEAM_ERR_COMPRESS;
        }
        body_len = (size_t)dest_len;
    } else {
        if (body_cap < raw_len) {
            return K93_BEAM_ERR_BOUNDS;
        }
        memcpy(out + K93_BEAM_TILE_SUBHDR_SIZE, raw_pixels, raw_len);
        body_len = raw_len;
    }

    if (body_len > K93_BEAM_MAX_PAYLOAD_SIZE - K93_BEAM_TILE_SUBHDR_SIZE) {
        return K93_BEAM_ERR_BOUNDS;
    }

    wr_be64(out + 0, t.pts_us);
    wr_be16(out + 8, t.x);
    wr_be16(out + 10, t.y);
    wr_be16(out + 12, t.width);
    wr_be16(out + 14, t.height);
    wr_be32(out + 16, expected);
    out[20] = t.pixel_format;
    out[21] = t.compression;
    wr_be16(out + 22, t.tile_flags);

    *out_len = K93_BEAM_TILE_SUBHDR_SIZE + body_len;
    return K93_BEAM_OK;
}

int k93_beam_tile_decode_header(const uint8_t *in,
                                size_t in_len,
                                uint16_t max_fb_width,
                                uint16_t max_fb_height,
                                K93BeamStillTile *out_tile,
                                const uint8_t **out_data,
                                size_t *out_data_len) {
    if (!in || !out_tile || !out_data || !out_data_len) {
        return K93_BEAM_ERR_INVALID_ARG;
    }
    if (in_len <= K93_BEAM_TILE_SUBHDR_SIZE || in_len > K93_BEAM_MAX_PAYLOAD_SIZE) {
        return K93_BEAM_ERR_BOUNDS;
    }

    K93BeamStillTile t;
    t.pts_us            = rd_be64(in + 0);
    t.x                 = rd_be16(in + 8);
    t.y                 = rd_be16(in + 10);
    t.width             = rd_be16(in + 12);
    t.height            = rd_be16(in + 14);
    t.uncompressed_size = rd_be32(in + 16);
    t.pixel_format      = in[20];
    t.compression       = in[21];
    t.tile_flags        = rd_be16(in + 22);

    uint32_t expected = 0u;
    int vr = k93_beam_validate_tile_dims(&t, max_fb_width, max_fb_height, &expected);
    if (vr != K93_BEAM_OK) {
        return vr;
    }
    if (t.uncompressed_size != expected) {
        return K93_BEAM_ERR_BOUNDS;
    }

    size_t data_len = in_len - K93_BEAM_TILE_SUBHDR_SIZE;
    if (t.compression == K93_BEAM_COMP_RAW && data_len != (size_t)expected) {
        return K93_BEAM_ERR_BOUNDS;
    }

    *out_tile     = t;
    *out_data     = in + K93_BEAM_TILE_SUBHDR_SIZE;
    *out_data_len = data_len;
    return K93_BEAM_OK;
}

typedef struct K93BeamTileInflateCtx {
    uint8_t *dst;
    size_t   expected;
    size_t   written;
    bool     overflow;
} K93BeamTileInflateCtx;

static int k93_beam_tile_inflate_cb(const void *pBuf, int len, void *pUser) {
    K93BeamTileInflateCtx *ctx = (K93BeamTileInflateCtx *)pUser;
    if (!ctx || len < 0) {
        return 0;
    }
    if (len == 0) {
        return 1;
    }
    size_t ulen = (size_t)len;
    if (ulen > ctx->expected || ctx->written > ctx->expected - ulen) {
        ctx->overflow = true;
        return 0; /* Hard zip-bomb abort */
    }
    memcpy(ctx->dst + ctx->written, pBuf, ulen);
    ctx->written += ulen;
    return 1;
}

int k93_beam_tile_decompress(const K93BeamStillTile *tile,
                             const uint8_t *comp_data,
                             size_t comp_len,
                             uint8_t *out_pixels,
                             size_t out_cap,
                             size_t *out_len) {
    if (!tile || !comp_data || comp_len == 0u || !out_pixels || !out_len) {
        return K93_BEAM_ERR_INVALID_ARG;
    }
    uint32_t expected = 0u;
    int vr = k93_beam_validate_tile_dims(tile, K93_BEAM_MAX_DIM, K93_BEAM_MAX_DIM, &expected);
    if (vr != K93_BEAM_OK) {
        return vr;
    }
    if (tile->uncompressed_size != expected || out_cap < (size_t)expected) {
        return K93_BEAM_ERR_BOUNDS;
    }

    if (tile->compression == K93_BEAM_COMP_RAW) {
        if (comp_len != (size_t)expected) {
            return K93_BEAM_ERR_BOUNDS;
        }
        memcpy(out_pixels, comp_data, (size_t)expected);
        *out_len = (size_t)expected;
        return K93_BEAM_OK;
    }

    K93BeamTileInflateCtx ctx;
    ctx.dst      = out_pixels;
    ctx.expected = (size_t)expected;
    ctx.written  = 0u;
    ctx.overflow = false;

    size_t consumed = comp_len;
    int flags = TINFL_FLAG_PARSE_ZLIB_HEADER | TINFL_FLAG_COMPUTE_ADLER32;
    int ok = tinfl_decompress_mem_to_callback(comp_data,
                                              &consumed,
                                              k93_beam_tile_inflate_cb,
                                              &ctx,
                                              flags);
    if (ok != 1 || ctx.overflow || ctx.written != (size_t)expected) {
        *out_len = 0u;
        return ctx.overflow ? K93_BEAM_ERR_OVERFLOW : K93_BEAM_ERR_DECOMPRESS;
    }

    *out_len = ctx.written;
    return K93_BEAM_OK;
}

/* ---- AUDIO_PCM Codec ---- */
int k93_beam_audio_encode(const K93BeamAudioChunk *chunk,
                          uint8_t *out,
                          size_t out_cap,
                          size_t *out_len) {
    if (!chunk || !chunk->pcm_data || !out_len) {
        return K93_BEAM_ERR_INVALID_ARG;
    }
    if (chunk->sample_rate < 8000u || chunk->sample_rate > 96000u ||
        (chunk->channels != 1u && chunk->channels != 2u) ||
        chunk->bits_per_sample != 16u ||
        chunk->frame_count == 0u) {
        return K93_BEAM_ERR_BOUNDS;
    }

    uint32_t expected_pcm = (uint32_t)chunk->frame_count * (uint32_t)chunk->channels * 2u;
    if (chunk->pcm_len != (size_t)expected_pcm ||
        expected_pcm > K93_BEAM_MAX_AUDIO_PAYLOAD_SIZE - K93_BEAM_AUDIO_SUBHDR_SIZE) {
        return K93_BEAM_ERR_BOUNDS;
    }

    size_t total = K93_BEAM_AUDIO_SUBHDR_SIZE + (size_t)expected_pcm;
    *out_len = total;
    if (!out) {
        return K93_BEAM_OK;
    }
    if (out_cap < total) {
        return K93_BEAM_ERR_BOUNDS;
    }

    wr_be64(out + 0, chunk->pts_us);
    wr_be32(out + 8, chunk->sample_rate);
    out[12] = chunk->channels;
    out[13] = chunk->bits_per_sample;
    wr_be16(out + 14, chunk->frame_count);
    memcpy(out + K93_BEAM_AUDIO_SUBHDR_SIZE, chunk->pcm_data, (size_t)expected_pcm);
    return K93_BEAM_OK;
}

int k93_beam_audio_decode(const uint8_t *in,
                          size_t in_len,
                          K93BeamAudioChunk *out_chunk) {
    if (!in || !out_chunk) {
        return K93_BEAM_ERR_INVALID_ARG;
    }
    if (in_len <= K93_BEAM_AUDIO_SUBHDR_SIZE || in_len > K93_BEAM_MAX_AUDIO_PAYLOAD_SIZE) {
        return K93_BEAM_ERR_BOUNDS;
    }

    uint32_t sample_rate = rd_be32(in + 8);
    uint8_t channels     = in[12];
    uint8_t bps          = in[13];
    uint16_t frames      = rd_be16(in + 14);

    if (sample_rate < 8000u || sample_rate > 96000u ||
        (channels != 1u && channels != 2u) ||
        bps != 16u || frames == 0u) {
        return K93_BEAM_ERR_BOUNDS;
    }

    uint32_t expected_pcm = (uint32_t)frames * (uint32_t)channels * 2u;
    if (in_len - K93_BEAM_AUDIO_SUBHDR_SIZE != (size_t)expected_pcm) {
        return K93_BEAM_ERR_BOUNDS;
    }

    out_chunk->pts_us          = rd_be64(in + 0);
    out_chunk->sample_rate     = sample_rate;
    out_chunk->channels        = channels;
    out_chunk->bits_per_sample = bps;
    out_chunk->frame_count     = frames;
    out_chunk->pcm_data        = in + K93_BEAM_AUDIO_SUBHDR_SIZE;
    out_chunk->pcm_len         = (size_t)expected_pcm;
    return K93_BEAM_OK;
}

/* ---- INPUT / INPUT_ACK / PING / PONG / KEYFRAME_REQ / MODE_CTRL / BYE ---- */
int k93_beam_input_encode(const K93BeamInputEvent *ev,
                          uint8_t out[K93_BEAM_INPUT_PAYLOAD_SIZE]) {
    if (!ev || !out) {
        return K93_BEAM_ERR_INVALID_ARG;
    }
    if (ev->kind < K93_BEAM_INPUT_MOUSE_ABS || ev->kind > K93_BEAM_INPUT_SPECIAL) {
        return K93_BEAM_ERR_BOUNDS;
    }

    out[0] = ev->kind;
    out[1] = ev->action;
    out[2] = ev->buttons;
    out[3] = ev->modifiers;
    wr_be16(out + 4, k93_i16_to_u16(ev->x_or_dx));
    wr_be16(out + 6, k93_i16_to_u16(ev->y_or_dy));
    wr_be32(out + 8, ev->code);
    wr_be32(out + 12, ev->client_ts_ms);
    return K93_BEAM_OK;
}

int k93_beam_input_decode(const uint8_t *in,
                          size_t in_len,
                          K93BeamInputEvent *out_ev) {
    if (!in || !out_ev) {
        return K93_BEAM_ERR_INVALID_ARG;
    }
    if (in_len != K93_BEAM_INPUT_PAYLOAD_SIZE) {
        return K93_BEAM_ERR_BOUNDS;
    }
    if (in[0] < K93_BEAM_INPUT_MOUSE_ABS || in[0] > K93_BEAM_INPUT_SPECIAL) {
        return K93_BEAM_ERR_BOUNDS;
    }

    out_ev->kind         = in[0];
    out_ev->action       = in[1];
    out_ev->buttons      = in[2];
    out_ev->modifiers    = in[3];
    out_ev->x_or_dx      = k93_u16_to_i16(rd_be16(in + 4));
    out_ev->y_or_dy      = k93_u16_to_i16(rd_be16(in + 6));
    out_ev->code         = rd_be32(in + 8);
    out_ev->client_ts_ms = rd_be32(in + 12);
    return K93_BEAM_OK;
}

int k93_beam_input_ack_encode(const K93BeamInputAck *ack,
                              uint8_t out[K93_BEAM_INPUT_ACK_PAYLOAD_SIZE]) {
    if (!ack || !out) {
        return K93_BEAM_ERR_INVALID_ARG;
    }
    wr_be32(out + 0, ack->acked_seq);
    wr_be32(out + 4, ack->echo_ts_ms);
    wr_be32(out + 8, ack->host_flags);
    return K93_BEAM_OK;
}

int k93_beam_input_ack_decode(const uint8_t *in,
                              size_t in_len,
                              K93BeamInputAck *out_ack) {
    if (!in || !out_ack) {
        return K93_BEAM_ERR_INVALID_ARG;
    }
    if (in_len != K93_BEAM_INPUT_ACK_PAYLOAD_SIZE) {
        return K93_BEAM_ERR_BOUNDS;
    }
    out_ack->acked_seq  = rd_be32(in + 0);
    out_ack->echo_ts_ms = rd_be32(in + 4);
    out_ack->host_flags = rd_be32(in + 8);
    return K93_BEAM_OK;
}

int k93_beam_ping_encode(const K93BeamPingPong *pp,
                         uint8_t out[K93_BEAM_PING_PAYLOAD_SIZE]) {
    if (!pp || !out) {
        return K93_BEAM_ERR_INVALID_ARG;
    }
    wr_be64(out + 0, pp->client_ts_us);
    wr_be64(out + 8, pp->server_ts_us);
    return K93_BEAM_OK;
}

int k93_beam_ping_decode(const uint8_t *in,
                         size_t in_len,
                         K93BeamPingPong *out_pp) {
    if (!in || !out_pp) {
        return K93_BEAM_ERR_INVALID_ARG;
    }
    if (in_len != K93_BEAM_PING_PAYLOAD_SIZE) {
        return K93_BEAM_ERR_BOUNDS;
    }
    out_pp->client_ts_us = rd_be64(in + 0);
    out_pp->server_ts_us = rd_be64(in + 8);
    return K93_BEAM_OK;
}

uint64_t k93_beam_rtt_us(uint64_t sent_ts_us, uint64_t now_ts_us) {
    if (now_ts_us < sent_ts_us) {
        return 0u;
    }
    return now_ts_us - sent_ts_us;
}

int k93_beam_keyframe_req_encode(const K93BeamKeyframeReq *req,
                                 uint8_t out[K93_BEAM_KEYFRAME_REQ_SIZE]) {
    if (!req || !out) {
        return K93_BEAM_ERR_INVALID_ARG;
    }
    wr_be32(out + 0, req->reason);
    wr_be32(out + 4, req->last_good_seq);
    return K93_BEAM_OK;
}

int k93_beam_keyframe_req_decode(const uint8_t *in,
                                 size_t in_len,
                                 K93BeamKeyframeReq *out_req) {
    if (!in || !out_req) {
        return K93_BEAM_ERR_INVALID_ARG;
    }
    if (in_len != K93_BEAM_KEYFRAME_REQ_SIZE) {
        return K93_BEAM_ERR_BOUNDS;
    }
    out_req->reason        = rd_be32(in + 0);
    out_req->last_good_seq = rd_be32(in + 4);
    return K93_BEAM_OK;
}

int k93_beam_mode_ctrl_encode(const K93BeamModeCtrl *ctrl,
                              uint8_t out[K93_BEAM_MODE_CTRL_SIZE]) {
    if (!ctrl || !out) {
        return K93_BEAM_ERR_INVALID_ARG;
    }
    if ((ctrl->req_width != 0u &&
         (ctrl->req_width < K93_BEAM_MIN_DIM || ctrl->req_width > K93_BEAM_MAX_DIM)) ||
        (ctrl->req_height != 0u &&
         (ctrl->req_height < K93_BEAM_MIN_DIM || ctrl->req_height > K93_BEAM_MAX_DIM))) {
        return K93_BEAM_ERR_BOUNDS;
    }
    out[0] = ctrl->still_444_mode;
    out[1] = ctrl->target_fps;
    out[2] = ctrl->idle_fps;
    out[3] = ctrl->audio_enabled;
    wr_be16(out + 4, ctrl->still_delay_ms);
    wr_be16(out + 6, ctrl->req_width);
    wr_be16(out + 8, ctrl->req_height);
    wr_be16(out + 10, ctrl->reserved);
    wr_be32(out + 12, ctrl->bitrate_kbps);
    return K93_BEAM_OK;
}

int k93_beam_mode_ctrl_decode(const uint8_t *in,
                              size_t in_len,
                              K93BeamModeCtrl *out_ctrl) {
    if (!in || !out_ctrl) {
        return K93_BEAM_ERR_INVALID_ARG;
    }
    if (in_len != K93_BEAM_MODE_CTRL_SIZE) {
        return K93_BEAM_ERR_BOUNDS;
    }
    uint16_t rw = rd_be16(in + 6);
    uint16_t rh = rd_be16(in + 8);
    if ((rw != 0u && (rw < K93_BEAM_MIN_DIM || rw > K93_BEAM_MAX_DIM)) ||
        (rh != 0u && (rh < K93_BEAM_MIN_DIM || rh > K93_BEAM_MAX_DIM))) {
        return K93_BEAM_ERR_BOUNDS;
    }
    out_ctrl->still_444_mode = in[0];
    out_ctrl->target_fps     = in[1];
    out_ctrl->idle_fps       = in[2];
    out_ctrl->audio_enabled  = in[3];
    out_ctrl->still_delay_ms = rd_be16(in + 4);
    out_ctrl->req_width      = rw;
    out_ctrl->req_height     = rh;
    out_ctrl->reserved       = rd_be16(in + 10);
    out_ctrl->bitrate_kbps   = rd_be32(in + 12);
    return K93_BEAM_OK;
}

int k93_beam_bye_encode(uint32_t reason, uint8_t out[K93_BEAM_BYE_PAYLOAD_SIZE]) {
    if (!out) {
        return K93_BEAM_ERR_INVALID_ARG;
    }
    wr_be32(out, reason);
    return K93_BEAM_OK;
}

int k93_beam_bye_decode(const uint8_t *in, size_t in_len, uint32_t *out_reason) {
    if (!in || !out_reason) {
        return K93_BEAM_ERR_INVALID_ARG;
    }
    if (in_len != K93_BEAM_BYE_PAYLOAD_SIZE) {
        return K93_BEAM_ERR_BOUNDS;
    }
    *out_reason = rd_be32(in);
    return K93_BEAM_OK;
}

/* ---- UDP Fragmentation & Bounded Reassembly ---- */
int k93_beam_fragment_packet(const K93BeamHeader *base_hdr,
                             const uint8_t *payload,
                             size_t payload_len,
                             size_t mtu,
                             k93_beam_emit_dgram_cb emit_cb,
                             void *ctx) {
    if (!base_hdr || (!payload && payload_len > 0u) || !emit_cb) {
        return K93_BEAM_ERR_INVALID_ARG;
    }
    if (mtu < K93_BEAM_MIN_UDP_MTU || mtu > K93_BEAM_MAX_UDP_MTU) {
        return K93_BEAM_ERR_BOUNDS;
    }
    if (payload_len > K93_BEAM_MAX_REASM_BYTES) {
        return K93_BEAM_ERR_BOUNDS;
    }

    uint8_t dgram_stack[K93_BEAM_DEFAULT_UDP_MTU + 64u];
    uint8_t *dgram_buf = dgram_stack;
    bool heap_dgram = false;
    if (mtu > sizeof(dgram_stack)) {
        dgram_buf = (uint8_t *)malloc(mtu);
        if (!dgram_buf) {
            return K93_BEAM_ERR_OOM;
        }
        heap_dgram = true;
    }

    int rc = K93_BEAM_OK;

    /* Single unfragmented datagram fast path */
    if (K93_BEAM_HEADER_SIZE + payload_len <= mtu) {
        K93BeamHeader h = *base_hdr;
        h.version     = K93_BEAM_PROTO_VERSION;
        h.flags       = (uint16_t)(h.flags & (uint16_t)(~K93_BEAM_HDR_FLAG_FRAGMENTED));
        h.frag_idx    = 0u;
        h.frag_count  = 1u;
        h.payload_len = (uint32_t)payload_len;

        rc = k93_beam_header_encode(&h, dgram_buf);
        if (rc == K93_BEAM_OK) {
            if (payload_len > 0u) {
                memcpy(dgram_buf + K93_BEAM_HEADER_SIZE, payload, payload_len);
            }
            rc = emit_cb(dgram_buf, K93_BEAM_HEADER_SIZE + payload_len, ctx);
        }
        if (heap_dgram) {
            free(dgram_buf);
        }
        return rc;
    }

    size_t max_chunk = mtu - (K93_BEAM_HEADER_SIZE + K93_BEAM_FRAG_SUBHDR_SIZE);
    if (max_chunk == 0u) {
        if (heap_dgram) {
            free(dgram_buf);
        }
        return K93_BEAM_ERR_BOUNDS;
    }

    size_t frag_count = (payload_len + max_chunk - 1u) / max_chunk;
    if (frag_count < 2u || frag_count > K93_BEAM_MAX_FRAGS) {
        if (heap_dgram) {
            free(dgram_buf);
        }
        return K93_BEAM_ERR_FRAGMENT;
    }

    size_t offset = 0u;
    for (size_t i = 0u; i < frag_count; i++) {
        size_t remain = payload_len - offset;
        size_t chunk = (remain < max_chunk) ? remain : max_chunk;

        K93BeamHeader h = *base_hdr;
        h.version     = K93_BEAM_PROTO_VERSION;
        h.flags       = (uint16_t)(h.flags | K93_BEAM_HDR_FLAG_FRAGMENTED);
        h.frag_idx    = (uint8_t)i;
        h.frag_count  = (uint8_t)frag_count;
        h.payload_len = (uint32_t)(K93_BEAM_FRAG_SUBHDR_SIZE + chunk);

        rc = k93_beam_header_encode(&h, dgram_buf);
        if (rc != K93_BEAM_OK) {
            break;
        }
        wr_be32(dgram_buf + K93_BEAM_HEADER_SIZE + 0u, (uint32_t)payload_len);
        wr_be32(dgram_buf + K93_BEAM_HEADER_SIZE + 4u, (uint32_t)offset);
        memcpy(dgram_buf + K93_BEAM_HEADER_SIZE + K93_BEAM_FRAG_SUBHDR_SIZE,
               payload + offset,
               chunk);

        rc = emit_cb(dgram_buf, K93_BEAM_HEADER_SIZE + K93_BEAM_FRAG_SUBHDR_SIZE + chunk, ctx);
        if (rc != K93_BEAM_OK) {
            break;
        }
        offset += chunk;
    }

    if (heap_dgram) {
        free(dgram_buf);
    }
    return rc;
}

int k93_beam_reasm_init(K93BeamReassembler *r, size_t max_payload_cap) {
    if (!r || max_payload_cap == 0u || max_payload_cap > K93_BEAM_MAX_REASM_BYTES) {
        return K93_BEAM_ERR_INVALID_ARG;
    }
    memset(r, 0, sizeof(*r));
    r->buf = (uint8_t *)malloc(max_payload_cap);
    if (!r->buf) {
        return K93_BEAM_ERR_OOM;
    }
    r->cap = max_payload_cap;
    return K93_BEAM_OK;
}

static void k93_beam_reasm_clear_active(K93BeamReassembler *r) {
    if (!r) {
        return;
    }
    r->active            = false;
    r->active_seq        = 0u;
    r->active_session_id = 0u;
    r->active_msg_type   = 0u;
    r->active_flags      = 0u;
    r->frag_count        = 0u;
    r->received_count    = 0u;
    r->total_len         = 0u;
    r->bytes_received    = 0u;
    memset(r->received_bitmap, 0, sizeof(r->received_bitmap));
}

void k93_beam_reasm_reset(K93BeamReassembler *r) {
    if (!r) {
        return;
    }
    k93_beam_reasm_clear_active(r);
    r->last_completed_seq = 0u;
    r->has_completed      = false;
}

void k93_beam_reasm_free(K93BeamReassembler *r) {
    if (!r) {
        return;
    }
    free(r->buf);
    memset(r, 0, sizeof(*r));
}

static bool k93_beam_seq_is_newer(uint32_t candidate, uint32_t current) {
    return (int32_t)(candidate - current) > 0;
}

int k93_beam_reasm_push(K93BeamReassembler *r,
                        const uint8_t *dgram,
                        size_t dgram_len,
                        K93BeamHeader *out_hdr,
                        const uint8_t **out_payload,
                        size_t *out_payload_len,
                        bool *out_gap_detected) {
    if (out_gap_detected) {
        *out_gap_detected = false;
    }
    if (!r || !r->buf || !dgram || !out_hdr || !out_payload || !out_payload_len) {
        return K93_BEAM_ERR_INVALID_ARG;
    }
    if (dgram_len < K93_BEAM_HEADER_SIZE) {
        return K93_BEAM_ERR_BOUNDS;
    }

    K93BeamHeader h;
    int rc = k93_beam_header_decode(dgram, &h);
    if (rc != K93_BEAM_OK) {
        return rc;
    }
    if (dgram_len - K93_BEAM_HEADER_SIZE != (size_t)h.payload_len) {
        return K93_BEAM_ERR_BOUNDS;
    }

    /* Fast path: unfragmented packet */
    if ((h.flags & K93_BEAM_HDR_FLAG_FRAGMENTED) == 0u) {
        if ((size_t)h.payload_len > r->cap) {
            return K93_BEAM_ERR_BOUNDS;
        }
        if (r->active && k93_beam_seq_is_newer(h.seq, r->active_seq)) {
            if (out_gap_detected) {
                *out_gap_detected = true;
            }
            k93_beam_reasm_clear_active(r);
        }
        if (r->has_completed && h.seq != r->last_completed_seq + 1u) {
            if (out_gap_detected) {
                *out_gap_detected = true;
            }
        }
        if (h.payload_len > 0u) {
            memcpy(r->buf, dgram + K93_BEAM_HEADER_SIZE, (size_t)h.payload_len);
        }
        r->last_completed_seq = h.seq;
        r->has_completed      = true;
        *out_hdr              = h;
        *out_payload          = r->buf;
        *out_payload_len      = (size_t)h.payload_len;
        return 1;
    }

    /* Fragmented datagram validation */
    if (h.frag_count < 2u || h.frag_idx >= h.frag_count ||
        h.payload_len <= K93_BEAM_FRAG_SUBHDR_SIZE) {
        return K93_BEAM_ERR_FRAGMENT;
    }

    const uint8_t *frag_hdr = dgram + K93_BEAM_HEADER_SIZE;
    uint32_t total_len   = rd_be32(frag_hdr + 0u);
    uint32_t frag_offset = rd_be32(frag_hdr + 4u);
    uint32_t chunk_len   = h.payload_len - K93_BEAM_FRAG_SUBHDR_SIZE;

    if (total_len == 0u || (size_t)total_len > r->cap || chunk_len == 0u || chunk_len > 65535u) {
        return K93_BEAM_ERR_BOUNDS;
    }
    if (frag_offset > total_len || chunk_len > total_len - frag_offset) {
        return K93_BEAM_ERR_OVERFLOW;
    }

    /* Drop stale fragments belonging to already-passed sequences */
    if (r->has_completed && !k93_beam_seq_is_newer(h.seq, r->last_completed_seq)) {
        return 0;
    }

    if (r->active && h.seq != r->active_seq) {
        if (!k93_beam_seq_is_newer(h.seq, r->active_seq)) {
            return 0; /* Stale fragment */
        }
        /* Newer packet started before old one finished -> gap detected */
        if (out_gap_detected) {
            *out_gap_detected = true;
        }
        k93_beam_reasm_clear_active(r);
    }

    if (!r->active) {
        r->active            = true;
        r->active_seq        = h.seq;
        r->active_session_id = h.session_id;
        r->active_msg_type   = h.msg_type;
        r->active_flags      = (uint16_t)(h.flags & (uint16_t)(~K93_BEAM_HDR_FLAG_FRAGMENTED));
        r->frag_count        = h.frag_count;
        r->received_count    = 0u;
        r->total_len         = total_len;
        r->bytes_received    = 0u;
        memset(r->received_bitmap, 0, sizeof(r->received_bitmap));
    } else {
        /* Reject inconsistent metadata across fragments of the same seq */
        if (h.frag_count != r->frag_count ||
            total_len != r->total_len ||
            h.msg_type != r->active_msg_type ||
            h.session_id != r->active_session_id) {
            return K93_BEAM_ERR_FRAGMENT;
        }
    }

    uint8_t bit_byte = (uint8_t)(h.frag_idx >> 3);
    uint8_t bit_mask = (uint8_t)(1u << (h.frag_idx & 7u));
    if ((r->received_bitmap[bit_byte] & bit_mask) != 0u) {
        return 0; /* Duplicate fragment, ignore idempotently */
    }

    memcpy(r->buf + frag_offset, frag_hdr + K93_BEAM_FRAG_SUBHDR_SIZE, chunk_len);
    r->received_bitmap[bit_byte] |= bit_mask;
    r->frag_offsets[h.frag_idx]   = frag_offset;
    r->frag_lens[h.frag_idx]      = (uint16_t)chunk_len;
    r->received_count++;
    r->bytes_received += chunk_len;

    if (r->received_count < r->frag_count) {
        return 0;
    }

    /* Airtight contiguous coverage verification: zero gaps, zero overlaps */
    uint32_t cursor = 0u;
    for (uint8_t i = 0u; i < r->frag_count; i++) {
        if (r->frag_offsets[i] != cursor) {
            k93_beam_reasm_clear_active(r);
            return K93_BEAM_ERR_FRAGMENT;
        }
        cursor += (uint32_t)r->frag_lens[i];
    }
    if (cursor != r->total_len) {
        k93_beam_reasm_clear_active(r);
        return K93_BEAM_ERR_FRAGMENT;
    }

    if (r->has_completed && r->active_seq != r->last_completed_seq + 1u) {
        if (out_gap_detected) {
            *out_gap_detected = true;
        }
    }

    K93BeamHeader out_h;
    out_h.version     = K93_BEAM_PROTO_VERSION;
    out_h.msg_type    = r->active_msg_type;
    out_h.flags       = r->active_flags;
    out_h.frag_idx    = 0u;
    out_h.frag_count  = 1u;
    out_h.seq         = r->active_seq;
    out_h.payload_len = r->total_len;
    out_h.session_id  = r->active_session_id;

    uint32_t final_len = r->total_len;
    r->last_completed_seq = r->active_seq;
    r->has_completed      = true;
    k93_beam_reasm_clear_active(r);

    *out_hdr         = out_h;
    *out_payload     = r->buf;
    *out_payload_len = (size_t)final_len;
    return 1;
}

/* ---- Framed Stream Helpers (K93TLSStream) ---- */
static int k93_beam_stream_read_exact(K93TLSStream *stream, uint8_t *dst, size_t len) {
    size_t got = 0u;
    while (got < len) {
        ssize_t n = k93_stream_read(stream, dst + got, len - got);
        if (n == 0) {
            return K93_BEAM_ERR_CLOSED;
        }
        if (n < 0) {
            if (n == K93_STREAM_ERR_TIMEOUT) {
                return K93_BEAM_ERR_TIMEOUT;
            }
            if (n == K93_STREAM_ERR_CLOSED) {
                return K93_BEAM_ERR_CLOSED;
            }
            return K93_BEAM_ERR_IO;
        }
        got += (size_t)n;
    }
    return K93_BEAM_OK;
}

int k93_beam_stream_write_packet(K93TLSStream *stream,
                                 const K93BeamHeader *hdr,
                                 const uint8_t *payload,
                                 size_t payload_len) {
    if (!stream || !hdr || (!payload && payload_len > 0u)) {
        return K93_BEAM_ERR_INVALID_ARG;
    }
    if (payload_len > K93_BEAM_MAX_PAYLOAD_SIZE) {
        return K93_BEAM_ERR_BOUNDS;
    }

    K93BeamHeader h = *hdr;
    h.version     = K93_BEAM_PROTO_VERSION;
    h.payload_len = (uint32_t)payload_len;

    uint8_t raw_hdr[K93_BEAM_HEADER_SIZE];
    int rc = k93_beam_header_encode(&h, raw_hdr);
    if (rc != K93_BEAM_OK) {
        return rc;
    }

    /* Coalesce control and small packets into one write to minimize TCP segments */
    if (payload_len <= 1400u) {
        uint8_t small_pkt[K93_BEAM_HEADER_SIZE + 1400u];
        memcpy(small_pkt, raw_hdr, K93_BEAM_HEADER_SIZE);
        if (payload_len > 0u) {
            memcpy(small_pkt + K93_BEAM_HEADER_SIZE, payload, payload_len);
        }
        int wrc = k93_stream_write_all(stream, small_pkt, K93_BEAM_HEADER_SIZE + payload_len);
        return (wrc == K93_STREAM_OK) ? K93_BEAM_OK : K93_BEAM_ERR_IO;
    }

    int wrc = k93_stream_write_all(stream, raw_hdr, K93_BEAM_HEADER_SIZE);
    if (wrc != K93_STREAM_OK) {
        return K93_BEAM_ERR_IO;
    }
    if (payload_len > 0u) {
        wrc = k93_stream_write_all(stream, payload, payload_len);
        if (wrc != K93_STREAM_OK) {
            return K93_BEAM_ERR_IO;
        }
    }
    return K93_BEAM_OK;
}

int k93_beam_stream_read_packet(K93TLSStream *stream,
                                K93BeamHeader *out_hdr,
                                uint8_t *payload_buf,
                                size_t payload_cap,
                                size_t *out_payload_len) {
    if (!stream || !out_hdr || !out_payload_len) {
        return K93_BEAM_ERR_INVALID_ARG;
    }
    uint8_t raw_hdr[K93_BEAM_HEADER_SIZE];
    int rc = k93_beam_stream_read_exact(stream, raw_hdr, K93_BEAM_HEADER_SIZE);
    if (rc != K93_BEAM_OK) {
        return rc;
    }

    K93BeamHeader h;
    rc = k93_beam_header_decode(raw_hdr, &h);
    if (rc != K93_BEAM_OK) {
        return rc;
    }
    if (h.payload_len > 0u) {
        if (!payload_buf || (size_t)h.payload_len > payload_cap) {
            return K93_BEAM_ERR_BOUNDS;
        }
        rc = k93_beam_stream_read_exact(stream, payload_buf, (size_t)h.payload_len);
        if (rc != K93_BEAM_OK) {
            return rc;
        }
    }

    *out_hdr         = h;
    *out_payload_len = (size_t)h.payload_len;
    return K93_BEAM_OK;
}

/* ---- High-Level Bounded K93Beam Client Engine ---- */
struct K93BeamClient {
    K93BeamClientConfig cfg;
    char     auth_token[K93_BEAM_MAX_TOKEN_LEN + 1u];
    size_t   auth_token_len;
    char     sni_hostname[256];

    K93TLSStream *stream;
    int      udp_fd;
    uint16_t local_udp_port;
    bool     connected;
    uint32_t tx_seq;
    uint32_t session_id;

    K93BeamWelcome            welcome;
    K93BeamStats              stats;
    K93BeamConnectDiagnostics diag;
    K93BeamReassembler        reasm;
    bool                      reasm_ready;
    bool                      has_pong_rtt;

    /* Lazy-allocated strictly bounded scratch buffers (auto-trimmed above 512 KiB) */
    uint8_t *rx_buf;
    size_t   rx_cap;
    uint8_t *tile_buf;
    size_t   tile_cap;

    /* Rolling 1-second FPS & bitrate window */
    uint64_t rate_window_start_us;
    uint64_t rate_window_bytes;
    uint32_t rate_window_frames;

    /* Interruptible active socket FDs guarded by stats_mu (never blocks on io_mu) */
    int      active_tcp_fd;
    int      active_udp_fd;
    bool     interrupted;

    pthread_mutex_t io_mu;
    pthread_mutex_t stats_mu;
};

static void k93_beam_enable_tcp_nodelay(K93TLSStream *stream) {
    if (!stream) {
        return;
    }
    int fd = k93_stream_get_fd(stream);
    if (fd >= 0) {
        int one = 1;
        (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, (socklen_t)sizeof(one));
#if defined(__APPLE__) && defined(SO_NOSIGPIPE)
        (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, (socklen_t)sizeof(one));
#endif
    }
}

static int k93_beam_ensure_buf(uint8_t **buf, size_t *cap, size_t need, size_t hard_max) {
    if (need == 0u) {
        return K93_BEAM_OK;
    }
    if (need > hard_max) {
        return K93_BEAM_ERR_BOUNDS;
    }
    if (*buf && *cap >= need) {
        return K93_BEAM_OK;
    }
    size_t new_cap = need;
    if (need <= K93_BEAM_TILE_BUF_KEEP_MAX) {
        new_cap = (*cap == 0u) ? 65536u : *cap;
        while (new_cap < need) {
            if (new_cap >= K93_BEAM_TILE_BUF_KEEP_MAX / 2u) {
                new_cap = K93_BEAM_TILE_BUF_KEEP_MAX;
                break;
            }
            new_cap *= 2u;
        }
        if (new_cap < need) {
            new_cap = need;
        }
    }
    uint8_t *nb = (uint8_t *)realloc(*buf, new_cap);
    if (!nb) {
        return K93_BEAM_ERR_OOM;
    }
    *buf = nb;
    *cap = new_cap;
    return K93_BEAM_OK;
}

static void k93_beam_trim_oversized_buffers_locked(K93BeamClient *c, bool force_all) {
    if (!c) {
        return;
    }
    if (c->tile_buf != NULL && (force_all || c->tile_cap > K93_BEAM_TILE_BUF_KEEP_MAX)) {
        free(c->tile_buf);
        c->tile_buf = NULL;
        c->tile_cap = 0u;
    }
    if (c->rx_buf != NULL && (force_all || c->rx_cap > K93_BEAM_RX_BUF_KEEP_MAX)) {
        free(c->rx_buf);
        c->rx_buf = NULL;
        c->rx_cap = 0u;
    }
}

static int k93_beam_open_udp_rx(uint16_t *out_port) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        return -1;
    }
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) {
        (void)fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    }
    int rcvbuf = 262144;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, (socklen_t)sizeof(rcvbuf));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family      = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port        = 0u;
    if (bind(fd, (struct sockaddr *)&addr, (socklen_t)sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }

    socklen_t alen = (socklen_t)sizeof(addr);
    if (getsockname(fd, (struct sockaddr *)&addr, &alen) != 0) {
        close(fd);
        return -1;
    }
    *out_port = ntohs(addr.sin_port);
    return fd;
}

void k93_beam_client_config_init(K93BeamClientConfig *cfg) {
    if (!cfg) {
        return;
    }
    memset(cfg, 0, sizeof(*cfg));
    cfg->width                = K93_BEAM_DEFAULT_WIDTH;
    cfg->height               = K93_BEAM_DEFAULT_HEIGHT;
    cfg->fps                  = K93_BEAM_DEFAULT_FPS;
    cfg->idle_fps             = K93_BEAM_DEFAULT_IDLE_FPS;
    cfg->still_delay_ms       = K93_BEAM_DEFAULT_STILL_DELAY_MS;
    cfg->bitrate_kbps         = K93_BEAM_DEFAULT_BITRATE_KBPS;
    cfg->use_tls              = false;
    cfg->allow_self_signed    = false;
    cfg->use_udp_video        = false;
    cfg->enable_still_444     = true;
    cfg->enable_audio_pcm     = true;
    cfg->enable_adaptive_idle = true;
    cfg->request_input_ack    = false;
    cfg->timeout_ms           = 5000u;
}

K93BeamClient *k93_beam_client_create(const K93BeamClientConfig *cfg) {
    K93BeamClient *c = (K93BeamClient *)calloc(1u, sizeof(K93BeamClient));
    if (!c) {
        return NULL;
    }
    if (cfg) {
        c->cfg = *cfg;
    } else {
        k93_beam_client_config_init(&c->cfg);
    }

    /* Sanitize config fields */
    if (c->cfg.width < K93_BEAM_MIN_DIM || c->cfg.width > K93_BEAM_MAX_DIM) {
        c->cfg.width = K93_BEAM_DEFAULT_WIDTH;
    }
    if (c->cfg.height < K93_BEAM_MIN_DIM || c->cfg.height > K93_BEAM_MAX_DIM) {
        c->cfg.height = K93_BEAM_DEFAULT_HEIGHT;
    }
    if (c->cfg.fps == 0u || c->cfg.fps > 60u) {
        c->cfg.fps = K93_BEAM_DEFAULT_FPS;
    }
    if (c->cfg.idle_fps == 0u || c->cfg.idle_fps > c->cfg.fps) {
        c->cfg.idle_fps = (c->cfg.fps < K93_BEAM_DEFAULT_IDLE_FPS)
                              ? c->cfg.fps : K93_BEAM_DEFAULT_IDLE_FPS;
    }
    if (c->cfg.bitrate_kbps < K93_BEAM_MIN_BITRATE_KBPS ||
        c->cfg.bitrate_kbps > K93_BEAM_MAX_BITRATE_KBPS) {
        c->cfg.bitrate_kbps = K93_BEAM_DEFAULT_BITRATE_KBPS;
    }
    if (c->cfg.timeout_ms == 0u) {
        c->cfg.timeout_ms = 5000u;
    }

    if (c->cfg.auth_token && c->cfg.auth_token_len > 0u) {
        size_t copy_len = c->cfg.auth_token_len;
        if (copy_len > K93_BEAM_MAX_TOKEN_LEN) {
            copy_len = K93_BEAM_MAX_TOKEN_LEN;
        }
        memcpy(c->auth_token, c->cfg.auth_token, copy_len);
        c->auth_token[copy_len] = '\0';
        c->auth_token_len = copy_len;
    }
    c->cfg.auth_token = NULL; /* Never retain caller pointer */

    if (c->cfg.sni_hostname && c->cfg.sni_hostname[0] != '\0') {
        size_t slen = strlen(c->cfg.sni_hostname);
        if (slen >= sizeof(c->sni_hostname)) {
            slen = sizeof(c->sni_hostname) - 1u;
        }
        memcpy(c->sni_hostname, c->cfg.sni_hostname, slen);
        c->sni_hostname[slen] = '\0';
    }
    c->cfg.sni_hostname = NULL;

    c->udp_fd = -1;
    c->active_tcp_fd = -1;
    c->active_udp_fd = -1;
    c->interrupted = false;
    pthread_mutex_init(&c->io_mu, NULL);
    pthread_mutex_init(&c->stats_mu, NULL);
    return c;
}

static void k93_beam_client_cleanup_locked(K93BeamClient *c) {
    pthread_mutex_lock(&c->stats_mu);
    c->active_tcp_fd = -1;
    c->active_udp_fd = -1;
    c->connected = false;
    memset(&c->welcome, 0, sizeof(c->welcome));
    pthread_mutex_unlock(&c->stats_mu);

    if (c->stream) {
        k93_stream_close(c->stream);
        c->stream = NULL;
    }
    if (c->udp_fd >= 0) {
        close(c->udp_fd);
        c->udp_fd = -1;
    }
    c->local_udp_port = 0u;
    if (c->reasm_ready) {
        k93_beam_reasm_free(&c->reasm);
        c->reasm_ready = false;
    }
    free(c->rx_buf);
    c->rx_buf = NULL;
    c->rx_cap = 0u;
    free(c->tile_buf);
    c->tile_buf = NULL;
    c->tile_cap = 0u;
    c->session_id = 0u;
}

static int k93_beam_client_handshake_locked(K93BeamClient *c) {
    k93_beam_enable_tcp_nodelay(c->stream);

    /* Never open plaintext UDP video lane when TLS transport encryption is active */
    if (c->cfg.use_udp_video && !k93_stream_is_tls(c->stream)) {
        uint16_t port = 0u;
        int ufd = k93_beam_open_udp_rx(&port);
        if (ufd >= 0) {
            if (k93_beam_reasm_init(&c->reasm, K93_BEAM_MAX_REASM_BYTES) == K93_BEAM_OK) {
                c->udp_fd         = ufd;
                c->local_udp_port = port;
                c->reasm_ready    = true;
                pthread_mutex_lock(&c->stats_mu);
                c->active_udp_fd  = ufd;
                pthread_mutex_unlock(&c->stats_mu);
            } else {
                close(ufd);
            }
        }
    }

    K93BeamHello hello;
    k93_beam_hello_init_defaults(&hello);
    hello.width          = c->cfg.width;
    hello.height         = c->cfg.height;
    hello.fps            = c->cfg.fps;
    hello.idle_fps       = c->cfg.idle_fps;
    hello.bitrate_kbps   = c->cfg.bitrate_kbps;
    hello.still_delay_ms = c->cfg.still_delay_ms;
    hello.udp_port       = c->local_udp_port;
    hello.client_ts_us   = k93_beam_now_us();

    uint16_t caps = (uint16_t)(K93_BEAM_CAP_H264_ANNEXB | K93_BEAM_CAP_H264_AVCC);
    if (c->cfg.enable_still_444)     caps |= K93_BEAM_CAP_STILL_444;
    if (c->cfg.enable_audio_pcm)     caps |= K93_BEAM_CAP_AUDIO_PCM;
    if (c->cfg.enable_adaptive_idle) caps |= K93_BEAM_CAP_ADAPTIVE_IDLE;
    if (c->udp_fd >= 0)              caps |= K93_BEAM_CAP_UDP_VIDEO;
    if (k93_stream_is_tls(c->stream)) caps |= K93_BEAM_CAP_TLS;
    if (c->cfg.request_input_ack)    caps |= K93_BEAM_CAP_INPUT_ACK;
    hello.cap_flags = caps;

    if (k93_random_bytes(hello.client_nonce, K93_BEAM_NONCE_LEN) != 0) {
        return K93_BEAM_ERR_IO;
    }

    uint8_t hello_payload[K93_BEAM_HELLO_PAYLOAD_SIZE];
    int rc = k93_beam_hello_encode(&hello, c->auth_token, c->auth_token_len, hello_payload);
    if (rc != K93_BEAM_OK) {
        return rc;
    }

    K93BeamHeader hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.version     = K93_BEAM_PROTO_VERSION;
    hdr.msg_type    = K93_BEAM_MSG_HELLO;
    hdr.flags       = k93_stream_is_tls(c->stream) ? K93_BEAM_HDR_FLAG_ENCRYPTED : 0u;
    hdr.frag_idx    = 0u;
    hdr.frag_count  = 1u;
    hdr.seq         = ++c->tx_seq;
    hdr.payload_len = K93_BEAM_HELLO_PAYLOAD_SIZE;
    hdr.session_id  = 0u;

    uint64_t hello_sent_us = k93_beam_now_us();
    rc = k93_beam_stream_write_packet(c->stream, &hdr, hello_payload, sizeof(hello_payload));
    if (rc != K93_BEAM_OK) {
        pthread_mutex_lock(&c->stats_mu);
        snprintf(c->diag.error_stage, sizeof(c->diag.error_stage), "handshake");
        snprintf(c->diag.error_detail, sizeof(c->diag.error_detail), "HELLO send failed");
        c->diag.last_os_errno = errno;
        pthread_mutex_unlock(&c->stats_mu);
        return rc;
    }

    uint8_t raw_welcome_hdr[K93_BEAM_HEADER_SIZE];
    memset(raw_welcome_hdr, 0, sizeof(raw_welcome_hdr));
    uint8_t welcome_payload[K93_BEAM_WELCOME_PAYLOAD_SIZE];
    K93BeamHeader rx_hdr;
    size_t rx_len = 0u;
    rc = k93_beam_stream_read_exact(c->stream, raw_welcome_hdr, K93_BEAM_HEADER_SIZE);
    if (rc != K93_BEAM_OK) {
        /* Detect plaintext client -> TLS server mismatch (TLS fatal Alert precedes EOF) */
        if (!k93_stream_is_tls(c->stream) &&
            k93_beam_bytes_look_like_tls_record(raw_welcome_hdr, sizeof(raw_welcome_hdr))) {
            pthread_mutex_lock(&c->stats_mu);
            c->diag.server_requires_tls = true;
            snprintf(c->diag.error_stage, sizeof(c->diag.error_stage), "handshake");
            snprintf(c->diag.error_detail, sizeof(c->diag.error_detail),
                     "Peer returned TLS alert/record on plaintext K93Beam handshake");
            pthread_mutex_unlock(&c->stats_mu);
            return K93_BEAM_ERR_SERVER_NEEDS_TLS;
        }
        pthread_mutex_lock(&c->stats_mu);
        snprintf(c->diag.error_stage, sizeof(c->diag.error_stage), "handshake");
        snprintf(c->diag.error_detail, sizeof(c->diag.error_detail),
                 "WELCOME header read failed (%s)", k93_beam_status_str(rc));
        c->diag.last_os_errno = errno;
        pthread_mutex_unlock(&c->stats_mu);
        return rc;
    }
    rc = k93_beam_header_decode(raw_welcome_hdr, &rx_hdr);
    if (rc != K93_BEAM_OK) {
        if (!k93_stream_is_tls(c->stream) &&
            k93_beam_bytes_look_like_tls_record(raw_welcome_hdr, sizeof(raw_welcome_hdr))) {
            pthread_mutex_lock(&c->stats_mu);
            c->diag.server_requires_tls = true;
            snprintf(c->diag.error_stage, sizeof(c->diag.error_stage), "handshake");
            snprintf(c->diag.error_detail, sizeof(c->diag.error_detail),
                     "Peer returned TLS record on plaintext K93Beam handshake");
            pthread_mutex_unlock(&c->stats_mu);
            return K93_BEAM_ERR_SERVER_NEEDS_TLS;
        }
        pthread_mutex_lock(&c->stats_mu);
        snprintf(c->diag.error_stage, sizeof(c->diag.error_stage), "handshake");
        snprintf(c->diag.error_detail, sizeof(c->diag.error_detail),
                 "WELCOME header decode failed (%s)", k93_beam_status_str(rc));
        pthread_mutex_unlock(&c->stats_mu);
        return rc;
    }
    if (rx_hdr.msg_type != K93_BEAM_MSG_WELCOME ||
        rx_hdr.payload_len != K93_BEAM_WELCOME_PAYLOAD_SIZE ||
        (rx_hdr.flags & K93_BEAM_HDR_FLAG_FRAGMENTED) != 0u) {
        pthread_mutex_lock(&c->stats_mu);
        snprintf(c->diag.error_stage, sizeof(c->diag.error_stage), "handshake");
        snprintf(c->diag.error_detail, sizeof(c->diag.error_detail),
                 "Unexpected packet type 0x%02x during handshake", (unsigned)rx_hdr.msg_type);
        pthread_mutex_unlock(&c->stats_mu);
        return K93_BEAM_ERR_BOUNDS;
    }
    rc = k93_beam_stream_read_exact(c->stream, welcome_payload, K93_BEAM_WELCOME_PAYLOAD_SIZE);
    uint64_t welcome_recv_us = k93_beam_now_us();
    if (rc != K93_BEAM_OK) {
        pthread_mutex_lock(&c->stats_mu);
        snprintf(c->diag.error_stage, sizeof(c->diag.error_stage), "handshake");
        snprintf(c->diag.error_detail, sizeof(c->diag.error_detail),
                 "WELCOME payload read failed (%s)", k93_beam_status_str(rc));
        pthread_mutex_unlock(&c->stats_mu);
        return rc;
    }
    rx_len = K93_BEAM_WELCOME_PAYLOAD_SIZE;

    uint32_t hs_ms = (welcome_recv_us > hello_sent_us)
                         ? (uint32_t)((welcome_recv_us - hello_sent_us) / 1000u)
                         : 0u;

    K93BeamWelcome welcome;
    rc = k93_beam_welcome_decode(welcome_payload, rx_len, &welcome);
    if (rc != K93_BEAM_OK) {
        pthread_mutex_lock(&c->stats_mu);
        c->diag.handshake_ms = hs_ms;
        snprintf(c->diag.error_stage, sizeof(c->diag.error_stage), "handshake");
        snprintf(c->diag.error_detail, sizeof(c->diag.error_detail), "WELCOME decode failed");
        pthread_mutex_unlock(&c->stats_mu);
        return rc;
    }
    if (welcome.status == K93_BEAM_WELCOME_AUTH_FAILED) {
        pthread_mutex_lock(&c->stats_mu);
        c->diag.handshake_ms = hs_ms;
        c->diag.welcome_status = welcome.status;
        snprintf(c->diag.error_stage, sizeof(c->diag.error_stage), "auth");
        snprintf(c->diag.error_detail, sizeof(c->diag.error_detail), "Server returned WELCOME_AUTH_FAILED");
        pthread_mutex_unlock(&c->stats_mu);
        return K93_BEAM_ERR_AUTH;
    }
    if (welcome.status != K93_BEAM_WELCOME_OK) {
        pthread_mutex_lock(&c->stats_mu);
        c->diag.handshake_ms = hs_ms;
        c->diag.welcome_status = welcome.status;
        snprintf(c->diag.error_stage, sizeof(c->diag.error_stage), "auth");
        snprintf(c->diag.error_detail, sizeof(c->diag.error_detail),
                 "Server rejected session (welcome_status=%u)", (unsigned)welcome.status);
        pthread_mutex_unlock(&c->stats_mu);
        return K93_BEAM_ERR_REJECTED;
    }

    /* Constant-time mutual authentication check bound to our fresh client_nonce */
    rc = k93_beam_welcome_verify(welcome_payload,
                                 rx_len,
                                 hello.client_nonce,
                                 c->auth_token,
                                 c->auth_token_len);
    if (rc != K93_BEAM_OK) {
        pthread_mutex_lock(&c->stats_mu);
        c->diag.handshake_ms = hs_ms;
        c->diag.welcome_status = welcome.status;
        snprintf(c->diag.error_stage, sizeof(c->diag.error_stage), "auth");
        snprintf(c->diag.error_detail, sizeof(c->diag.error_detail), "WELCOME mutual HMAC verification failed");
        pthread_mutex_unlock(&c->stats_mu);
        return K93_BEAM_ERR_AUTH;
    }

    c->session_id = welcome.session_id;

    /* Disable UDP listener if server declined UDP video or TLS is active */
    if (((welcome.cap_flags & K93_BEAM_CAP_UDP_VIDEO) == 0u || k93_stream_is_tls(c->stream)) &&
        c->udp_fd >= 0) {
        pthread_mutex_lock(&c->stats_mu);
        c->active_udp_fd = -1;
        pthread_mutex_unlock(&c->stats_mu);
        close(c->udp_fd);
        c->udp_fd = -1;
        c->local_udp_port = 0u;
        if (c->reasm_ready) {
            k93_beam_reasm_free(&c->reasm);
            c->reasm_ready = false;
        }
    }

    pthread_mutex_lock(&c->stats_mu);
    c->welcome   = welcome;
    c->connected = true;
    c->has_pong_rtt = false;
    c->diag.handshake_ms = hs_ms;
    c->diag.welcome_status = welcome.status;
    c->diag.server_features = welcome.server_features;
    c->diag.tls_active = k93_stream_is_tls(c->stream);
    memset(&c->stats, 0, sizeof(c->stats));
    c->stats.is_encrypted = k93_stream_is_tls(c->stream);
    c->stats.udp_active   = (c->udp_fd >= 0);
    c->stats.packets_tx   = 1u;
    c->stats.packets_rx   = 1u;
    c->stats.bytes_tx     = K93_BEAM_HEADER_SIZE + sizeof(hello_payload);
    c->stats.bytes_rx     = K93_BEAM_HEADER_SIZE + sizeof(welcome_payload);
    /* Do NOT seed smoothed_rtt_us with HELLO->WELCOME duration because the host
     * initializes VideoToolbox/FFmpeg between HELLO and WELCOME (~150-250 ms).
     * True wire RTT is populated immediately by the first PING/PONG exchange. */
    c->stats.last_rtt_us     = 0u;
    c->stats.smoothed_rtt_us = 0u;
    c->rate_window_start_us  = k93_beam_now_us();
    c->rate_window_bytes     = 0u;
    c->rate_window_frames    = 0u;
    pthread_mutex_unlock(&c->stats_mu);

    return K93_BEAM_OK;
}

int k93_beam_client_connect_stream(K93BeamClient *client, K93TLSStream *stream) {
    if (!client || !stream) {
        return K93_BEAM_ERR_INVALID_ARG;
    }
    pthread_mutex_lock(&client->io_mu);
    k93_beam_client_cleanup_locked(client);
    client->stream = stream;
    client->tx_seq = 0u;

    int tcp_fd = k93_stream_get_fd(stream);
    pthread_mutex_lock(&client->stats_mu);
    bool was_interrupted = client->interrupted;
    client->active_tcp_fd = was_interrupted ? -1 : tcp_fd;
    pthread_mutex_unlock(&client->stats_mu);
    if (was_interrupted) {
        k93_beam_client_cleanup_locked(client);
        pthread_mutex_unlock(&client->io_mu);
        return K93_BEAM_ERR_CLOSED;
    }

    int rc = k93_beam_client_handshake_locked(client);
    if (rc != K93_BEAM_OK) {
        k93_beam_client_cleanup_locked(client);
    }
    pthread_mutex_unlock(&client->io_mu);
    return rc;
}

static void k93_beam_stream_telemetry_cb(const K93StreamTelemetryEvent *ev, void *ctx) {
    K93BeamConnectDiagnostics *d = (K93BeamConnectDiagnostics *)ctx;
    if (!ev || !d) {
        return;
    }
    if (ev->dns_ms > 0u) d->dns_ms = ev->dns_ms;
    if (ev->tcp_ms > 0u) d->tcp_ms = ev->tcp_ms;
    if (ev->tls_ms > 0u) d->tls_ms = ev->tls_ms;
    if (ev->os_errno != 0) d->last_os_errno = ev->os_errno;
    if (ev->mbedtls_err != 0) d->last_mbedtls_err = ev->mbedtls_err;
    if (ev->status != K93_STREAM_OK) {
        d->last_stream_status = ev->status;
        if (ev->error_detail[0] != '\0') {
            snprintf(d->error_detail, sizeof(d->error_detail), "%s", ev->error_detail);
        }
    }
    if (ev->tls_version[0] != '\0') {
        snprintf(d->tls_version, sizeof(d->tls_version), "%s", ev->tls_version);
    }
    if (ev->tls_cipher[0] != '\0') {
        snprintf(d->tls_cipher, sizeof(d->tls_cipher), "%s", ev->tls_cipher);
    }
}

int k93_beam_client_connect(K93BeamClient *client, const char *host, uint16_t port) {
    if (!client || !host || host[0] == '\0' || port == 0u) {
        return K93_BEAM_ERR_INVALID_ARG;
    }

    K93BeamConnectDiagnostics diag;
    memset(&diag, 0, sizeof(diag));

    pthread_mutex_lock(&client->stats_mu);
    memset(&client->diag, 0, sizeof(client->diag));
    if (client->interrupted) {
        pthread_mutex_unlock(&client->stats_mu);
        return K93_BEAM_ERR_CLOSED;
    }
    pthread_mutex_unlock(&client->stats_mu);

    if (client->cfg.use_tls && !k93_tls_is_available()) {
        snprintf(diag.error_stage, sizeof(diag.error_stage), "tls");
        snprintf(diag.error_detail, sizeof(diag.error_detail), "Mbed TLS unavailable");
        pthread_mutex_lock(&client->stats_mu);
        client->diag = diag;
        pthread_mutex_unlock(&client->stats_mu);
        return K93_BEAM_ERR_TLS;
    }

    /* Step 1: Plain TCP connect first for exact DNS/TCP telemetry & interruptible TLS upgrade */
    K93TLSStreamConfig tcp_cfg;
    k93_tls_config_init(&tcp_cfg, false);
    tcp_cfg.timeout_ms    = client->cfg.timeout_ms;
    tcp_cfg.telemetry_cb  = k93_beam_stream_telemetry_cb;
    tcp_cfg.telemetry_ctx = &diag;

    errno = 0;
    K93TLSStream *stream = NULL;
    int s_rc = k93_stream_connect(host, port, &tcp_cfg, &stream);
    int saved_errno = errno;
    if (s_rc != K93_STREAM_OK || !stream) {
        diag.last_stream_status = s_rc;
        if (diag.last_os_errno == 0 && saved_errno != 0) {
            diag.last_os_errno = saved_errno;
        }
        snprintf(diag.error_stage, sizeof(diag.error_stage),
                 (s_rc == K93_STREAM_ERR_RESOLVE) ? "dns" : "tcp");
        if (diag.error_detail[0] == '\0') {
            snprintf(diag.error_detail, sizeof(diag.error_detail),
                     (s_rc == K93_STREAM_ERR_TIMEOUT) ? "TCP connect timeout" :
                     (s_rc == K93_STREAM_ERR_RESOLVE) ? "DNS resolution failed" :
                     "TCP connect failed");
        }
        pthread_mutex_lock(&client->stats_mu);
        client->diag = diag;
        pthread_mutex_unlock(&client->stats_mu);
        if (s_rc == K93_STREAM_ERR_TIMEOUT) {
            return K93_BEAM_ERR_TIMEOUT;
        }
        return K93_BEAM_ERR_IO;
    }

    k93_beam_enable_tcp_nodelay(stream);

    K93StreamMetrics sm;
    if (k93_stream_get_metrics(stream, &sm)) {
        diag.dns_ms = sm.dns_ms;
        diag.tcp_ms = sm.tcp_ms;
    }

    /* Register active TCP fd immediately so k93_beam_client_interrupt() unblocks TLS upgrade too */
    int tcp_fd = k93_stream_get_fd(stream);
    pthread_mutex_lock(&client->stats_mu);
    bool was_interrupted = client->interrupted;
    client->active_tcp_fd = was_interrupted ? -1 : tcp_fd;
    pthread_mutex_unlock(&client->stats_mu);
    if (was_interrupted) {
        k93_stream_close(stream);
        return K93_BEAM_ERR_CLOSED;
    }

    /* Step 2: Optional TLS upgrade via k93_stream_upgrade_tls (preserves inspectable error state) */
    if (client->cfg.use_tls) {
        K93TLSStreamConfig tls_cfg;
        k93_tls_config_init(&tls_cfg, true);
        tls_cfg.allow_self_signed = client->cfg.allow_self_signed;
        tls_cfg.timeout_ms        = client->cfg.timeout_ms;
        tls_cfg.sni_hostname      = (client->sni_hostname[0] != '\0') ? client->sni_hostname : host;
        tls_cfg.fingerprint_cb    = client->cfg.fingerprint_cb;
        tls_cfg.fingerprint_ctx   = client->cfg.fingerprint_ctx;
        tls_cfg.telemetry_cb      = k93_beam_stream_telemetry_cb;
        tls_cfg.telemetry_ctx     = &diag;

        int u_rc = k93_stream_upgrade_tls(stream, tls_cfg.sni_hostname, &tls_cfg);
        if (k93_stream_get_metrics(stream, &sm)) {
            diag.tls_ms = sm.tls_ms;
            if (sm.mbedtls_err != 0) diag.last_mbedtls_err = sm.mbedtls_err;
            if (sm.os_errno != 0) diag.last_os_errno = sm.os_errno;
            if (sm.tls_version[0] != '\0') {
                snprintf(diag.tls_version, sizeof(diag.tls_version), "%s", sm.tls_version);
            }
            if (sm.tls_cipher[0] != '\0') {
                snprintf(diag.tls_cipher, sizeof(diag.tls_cipher), "%s", sm.tls_cipher);
            }
        }
        int mbed_err = k93_stream_last_mbedtls_error(stream);
        if (mbed_err != 0) diag.last_mbedtls_err = mbed_err;
        int st_errno = k93_stream_last_errno(stream);
        if (st_errno != 0) diag.last_os_errno = st_errno;
        const char *lerr = k93_stream_last_error(stream);
        if (lerr && lerr[0] != '\0') {
            snprintf(diag.error_detail, sizeof(diag.error_detail), "%s", lerr);
        }

        if (u_rc != K93_STREAM_OK) {
            diag.last_stream_status = u_rc;
            snprintf(diag.error_stage, sizeof(diag.error_stage), "tls");
            bool is_mismatch = (u_rc == K93_STREAM_ERR_TLS_MISMATCH) ||
                               k93_tls_error_is_plaintext_mismatch(diag.last_mbedtls_err);
            diag.tls_mismatch = is_mismatch;

            pthread_mutex_lock(&client->stats_mu);
            client->active_tcp_fd = -1;
            client->diag = diag;
            pthread_mutex_unlock(&client->stats_mu);

            k93_stream_close(stream);
            if (is_mismatch) {
                return K93_BEAM_ERR_TLS_MISMATCH;
            }
            if (u_rc == K93_STREAM_ERR_TIMEOUT) {
                return K93_BEAM_ERR_TIMEOUT;
            }
            return K93_BEAM_ERR_TLS;
        }
        diag.tls_active = true;
    }

    pthread_mutex_lock(&client->stats_mu);
    client->diag = diag;
    pthread_mutex_unlock(&client->stats_mu);

    return k93_beam_client_connect_stream(client, stream);
}

void k93_beam_client_interrupt(K93BeamClient *client) {
    if (!client) {
        return;
    }
    int tcp_fd = -1;
    int udp_fd = -1;
    pthread_mutex_lock(&client->stats_mu);
    client->interrupted = true;
    tcp_fd = client->active_tcp_fd;
    udp_fd = client->active_udp_fd;
    pthread_mutex_unlock(&client->stats_mu);

    if (tcp_fd >= 0) {
        (void)shutdown(tcp_fd, SHUT_RDWR);
    }
    if (udp_fd >= 0) {
        (void)shutdown(udp_fd, SHUT_RDWR);
    }
}

void k93_beam_client_disconnect(K93BeamClient *client, uint32_t reason) {
    if (!client) {
        return;
    }
    pthread_mutex_lock(&client->io_mu);
    if (client->connected && client->stream) {
        uint8_t bye_buf[K93_BEAM_BYE_PAYLOAD_SIZE];
        (void)k93_beam_bye_encode(reason, bye_buf);

        K93BeamHeader hdr;
        memset(&hdr, 0, sizeof(hdr));
        hdr.version     = K93_BEAM_PROTO_VERSION;
        hdr.msg_type    = K93_BEAM_MSG_BYE;
        hdr.flags       = k93_stream_is_tls(client->stream) ? K93_BEAM_HDR_FLAG_ENCRYPTED : 0u;
        hdr.frag_idx    = 0u;
        hdr.frag_count  = 1u;
        hdr.seq         = ++client->tx_seq;
        hdr.payload_len = K93_BEAM_BYE_PAYLOAD_SIZE;
        hdr.session_id  = client->session_id;
        (void)k93_beam_stream_write_packet(client->stream, &hdr, bye_buf, sizeof(bye_buf));
    }
    k93_beam_client_cleanup_locked(client);
    pthread_mutex_unlock(&client->io_mu);
}

void k93_beam_client_destroy(K93BeamClient *client) {
    if (!client) {
        return;
    }
    k93_beam_client_disconnect(client, 0u);
    k93_beam_secure_zero(client->auth_token, sizeof(client->auth_token));
    pthread_mutex_destroy(&client->io_mu);
    pthread_mutex_destroy(&client->stats_mu);
    free(client);
}

bool k93_beam_client_is_connected(const K93BeamClient *client) {
    if (!client) {
        return false;
    }
    K93BeamClient *mut = (K93BeamClient *)client;
    pthread_mutex_lock(&mut->stats_mu);
    bool conn = client->connected;
    pthread_mutex_unlock(&mut->stats_mu);
    return conn;
}

void k93_beam_client_get_welcome(const K93BeamClient *client, K93BeamWelcome *out_welcome) {
    if (!client || !out_welcome) {
        return;
    }
    K93BeamClient *mut = (K93BeamClient *)client;
    pthread_mutex_lock(&mut->stats_mu);
    *out_welcome = client->welcome;
    pthread_mutex_unlock(&mut->stats_mu);
}

void k93_beam_client_get_stats(const K93BeamClient *client, K93BeamStats *out_stats) {
    if (!client || !out_stats) {
        return;
    }
    K93BeamClient *mut = (K93BeamClient *)client;
    pthread_mutex_lock(&mut->stats_mu);
    *out_stats = client->stats;
    pthread_mutex_unlock(&mut->stats_mu);
}

void k93_beam_client_get_diagnostics(const K93BeamClient *client,
                                     K93BeamConnectDiagnostics *out_diag) {
    if (!client || !out_diag) {
        return;
    }
    K93BeamClient *mut = (K93BeamClient *)client;
    pthread_mutex_lock(&mut->stats_mu);
    *out_diag = client->diag;
    pthread_mutex_unlock(&mut->stats_mu);
}

void k93_beam_client_trim_buffers(K93BeamClient *client) {
    if (!client) {
        return;
    }
    pthread_mutex_lock(&client->io_mu);
    k93_beam_trim_oversized_buffers_locked(client, true);
    pthread_mutex_unlock(&client->io_mu);
}

static void k93_beam_update_rate_stats(K93BeamClient *c, size_t wire_bytes, bool count_frame) {
    uint64_t now = k93_beam_now_us();
    pthread_mutex_lock(&c->stats_mu);
    c->stats.packets_rx++;
    c->stats.bytes_rx += (uint64_t)wire_bytes;
    c->rate_window_bytes += (uint64_t)wire_bytes;
    if (count_frame) {
        c->rate_window_frames++;
    }
    if (c->rate_window_start_us == 0u) {
        c->rate_window_start_us = now;
    } else if (now > c->rate_window_start_us) {
        uint64_t elapsed = now - c->rate_window_start_us;
        if (elapsed >= 500000u) {
            double secs = (double)elapsed / 1000000.0;
            c->stats.current_fps = (float)((double)c->rate_window_frames / secs);
            double kbps = ((double)c->rate_window_bytes * 8.0) / (secs * 1000.0);
            c->stats.current_bitrate_kbps = (uint32_t)kbps;
            c->rate_window_start_us = now;
            c->rate_window_bytes    = 0u;
            c->rate_window_frames   = 0u;
        }
    }
    pthread_mutex_unlock(&c->stats_mu);
}

static int k93_beam_send_control_locked(K93BeamClient *c,
                                        uint8_t msg_type,
                                        const uint8_t *payload,
                                        size_t payload_len) {
    if (!c->connected || !c->stream) {
        return K93_BEAM_ERR_CLOSED;
    }
    K93BeamHeader hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.version     = K93_BEAM_PROTO_VERSION;
    hdr.msg_type    = msg_type;
    hdr.flags       = k93_stream_is_tls(c->stream) ? K93_BEAM_HDR_FLAG_ENCRYPTED : 0u;
    hdr.frag_idx    = 0u;
    hdr.frag_count  = 1u;
    hdr.seq         = ++c->tx_seq;
    hdr.payload_len = (uint32_t)payload_len;
    hdr.session_id  = c->session_id;

    int rc = k93_beam_stream_write_packet(c->stream, &hdr, payload, payload_len);
    if (rc == K93_BEAM_OK) {
        pthread_mutex_lock(&c->stats_mu);
        c->stats.packets_tx++;
        c->stats.bytes_tx += (uint64_t)(K93_BEAM_HEADER_SIZE + payload_len);
        pthread_mutex_unlock(&c->stats_mu);
    }
    return rc;
}

static int k93_beam_decode_complete_locked(K93BeamClient *c,
                                           const K93BeamHeader *hdr,
                                           const uint8_t *payload,
                                           size_t payload_len,
                                           bool gap_detected,
                                           K93BeamPacketView *out_pkt) {
    memset(out_pkt, 0, sizeof(*out_pkt));
    out_pkt->header         = *hdr;
    out_pkt->needs_keyframe = gap_detected;

    uint64_t now = k93_beam_now_us();
    size_t wire_bytes = K93_BEAM_HEADER_SIZE + payload_len;

    switch (hdr->msg_type) {
        case K93_BEAM_MSG_VIDEO_H264: {
            int rc = k93_beam_video_decode(payload, payload_len, hdr->flags, &out_pkt->body.video);
            if (rc != K93_BEAM_OK) {
                return rc;
            }
            k93_beam_update_rate_stats(c, wire_bytes, true);
            pthread_mutex_lock(&c->stats_mu);
            if (c->stats.frames_video > 0u && hdr->seq != c->stats.last_video_seq + 1u) {
                if (k93_beam_seq_is_newer(hdr->seq, c->stats.last_video_seq)) {
                    c->stats.dropped_frames += (uint64_t)(hdr->seq - c->stats.last_video_seq - 1u);
                }
                out_pkt->needs_keyframe = true;
            }
            c->stats.frames_video++;
            c->stats.last_video_seq = hdr->seq;
            c->stats.last_motion_us = now;
            if ((hdr->flags & K93_BEAM_HDR_FLAG_IDLE_DROP) == 0u) {
                c->stats.in_still_444_mode = false;
            }
            pthread_mutex_unlock(&c->stats_mu);
            return 1;
        }

        case K93_BEAM_MSG_STILL_444: {
            K93BeamStillTile tile;
            const uint8_t *comp = NULL;
            size_t comp_len = 0u;
            int rc = k93_beam_tile_decode_header(payload,
                                                 payload_len,
                                                 c->welcome.width,
                                                 c->welcome.height,
                                                 &tile,
                                                 &comp,
                                                 &comp_len);
            if (rc != K93_BEAM_OK) {
                return rc;
            }
            rc = k93_beam_ensure_buf(&c->tile_buf,
                                     &c->tile_cap,
                                     (size_t)tile.uncompressed_size,
                                     K93_BEAM_MAX_TILE_RAW_BYTES);
            if (rc != K93_BEAM_OK) {
                return rc;
            }
            size_t raw_len = 0u;
            rc = k93_beam_tile_decompress(&tile,
                                          comp,
                                          comp_len,
                                          c->tile_buf,
                                          c->tile_cap,
                                          &raw_len);
            if (rc != K93_BEAM_OK) {
                return rc;
            }
            out_pkt->body.tile.info      = tile;
            out_pkt->body.tile.pixels    = c->tile_buf;
            out_pkt->body.tile.pixel_len = raw_len;

            k93_beam_update_rate_stats(c, wire_bytes, false);
            pthread_mutex_lock(&c->stats_mu);
            c->stats.frames_still_tiles++;
            c->stats.last_still_us     = now;
            c->stats.in_still_444_mode = true;
            pthread_mutex_unlock(&c->stats_mu);
            return 1;
        }

        case K93_BEAM_MSG_AUDIO_PCM: {
            int rc = k93_beam_audio_decode(payload, payload_len, &out_pkt->body.audio);
            if (rc != K93_BEAM_OK) {
                return rc;
            }
            k93_beam_update_rate_stats(c, wire_bytes, false);
            pthread_mutex_lock(&c->stats_mu);
            c->stats.frames_audio++;
            pthread_mutex_unlock(&c->stats_mu);
            return 1;
        }

        case K93_BEAM_MSG_INPUT_ACK: {
            int rc = k93_beam_input_ack_decode(payload, payload_len, &out_pkt->body.input_ack);
            if (rc != K93_BEAM_OK) {
                return rc;
            }
            k93_beam_update_rate_stats(c, wire_bytes, false);
            return 1;
        }

        case K93_BEAM_MSG_PING: {
            int rc = k93_beam_ping_decode(payload, payload_len, &out_pkt->body.ping_pong);
            if (rc != K93_BEAM_OK) {
                return rc;
            }
            k93_beam_update_rate_stats(c, wire_bytes, false);
            /* Auto-reply PONG */
            K93BeamPingPong pong = out_pkt->body.ping_pong;
            pong.server_ts_us = now;
            uint8_t pong_buf[K93_BEAM_PING_PAYLOAD_SIZE];
            if (k93_beam_ping_encode(&pong, pong_buf) == K93_BEAM_OK) {
                (void)k93_beam_send_control_locked(c, K93_BEAM_MSG_PONG, pong_buf, sizeof(pong_buf));
            }
            return 1;
        }

        case K93_BEAM_MSG_PONG: {
            int rc = k93_beam_ping_decode(payload, payload_len, &out_pkt->body.ping_pong);
            if (rc != K93_BEAM_OK) {
                return rc;
            }
            uint64_t rtt = k93_beam_rtt_us(out_pkt->body.ping_pong.client_ts_us, now);
            if (rtt == 0u) {
                rtt = 1u; /* Keep sub-microsecond loopback RTT distinguishable from unmeasured 0 */
            }
            k93_beam_update_rate_stats(c, wire_bytes, false);
            pthread_mutex_lock(&c->stats_mu);
            c->stats.last_rtt_us = rtt;
            if (!c->has_pong_rtt || c->stats.smoothed_rtt_us == 0u) {
                c->stats.smoothed_rtt_us = rtt;
                c->has_pong_rtt = true;
            } else {
                c->stats.smoothed_rtt_us = (c->stats.smoothed_rtt_us * 3u + rtt) / 4u;
            }
            pthread_mutex_unlock(&c->stats_mu);
            return 1;
        }

        case K93_BEAM_MSG_BYE: {
            uint32_t reason = 0u;
            if (payload_len == K93_BEAM_BYE_PAYLOAD_SIZE) {
                (void)k93_beam_bye_decode(payload, payload_len, &reason);
            }
            out_pkt->body.bye_reason = reason;
            pthread_mutex_lock(&c->stats_mu);
            c->connected = false;
            pthread_mutex_unlock(&c->stats_mu);
            return K93_BEAM_ERR_CLOSED;
        }

        default:
            k93_beam_update_rate_stats(c, wire_bytes, false);
            return 1;
    }
}

int k93_beam_client_poll(K93BeamClient *client,
                         uint32_t timeout_ms,
                         K93BeamPacketView *out_pkt) {
    if (!client || !out_pkt) {
        return K93_BEAM_ERR_INVALID_ARG;
    }

    int tcp_fd = -1;
    int udp_fd = -1;
    bool tls_pending = false;

    pthread_mutex_lock(&client->stats_mu);
    bool was_interrupted = client->interrupted;
    pthread_mutex_unlock(&client->stats_mu);
    if (was_interrupted) {
        return K93_BEAM_ERR_CLOSED;
    }

    pthread_mutex_lock(&client->io_mu);
    if (!client->connected || !client->stream) {
        pthread_mutex_unlock(&client->io_mu);
        return K93_BEAM_ERR_CLOSED;
    }
    /* Prior packet view pointers are invalidated on the next poll; reclaim any >512 KiB
     * transient tile/rx buffers immediately so RSS never stays inflated on 512 MB iPad 2. */
    k93_beam_trim_oversized_buffers_locked(client, false);
    tcp_fd      = k93_stream_get_fd(client->stream);
    udp_fd      = client->udp_fd;
    tls_pending = k93_stream_has_pending(client->stream);
    pthread_mutex_unlock(&client->io_mu);

    bool tcp_ready = tls_pending;
    bool udp_ready = false;

    if (!tls_pending) {
        struct pollfd pfds[2];
        nfds_t nfds = 0u;
        int tcp_idx = -1;
        int udp_idx = -1;

        if (tcp_fd >= 0) {
            tcp_idx = (int)nfds;
            pfds[nfds].fd      = tcp_fd;
            pfds[nfds].events  = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }
        if (udp_fd >= 0) {
            udp_idx = (int)nfds;
            pfds[nfds].fd      = udp_fd;
            pfds[nfds].events  = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }
        if (nfds == 0u) {
            return K93_BEAM_ERR_CLOSED;
        }

        int wait_ms = (timeout_ms > (uint32_t)INT_MAX) ? INT_MAX : (int)timeout_ms;
        int prc = poll(pfds, nfds, wait_ms);
        if (prc == 0) {
            return 0;
        }
        if (prc < 0) {
            if (errno == EINTR) {
                return 0;
            }
            return K93_BEAM_ERR_IO;
        }

        if (udp_idx >= 0 && (pfds[udp_idx].revents & POLLIN) != 0) {
            udp_ready = true;
        }
        if (tcp_idx >= 0 && (pfds[tcp_idx].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
            tcp_ready = true;
        }
    }

    pthread_mutex_lock(&client->io_mu);
    if (!client->connected || !client->stream) {
        pthread_mutex_unlock(&client->io_mu);
        return K93_BEAM_ERR_CLOSED;
    }

    /* Check UDP datagrams first for lowest-latency video delivery */
    if (udp_ready && client->udp_fd >= 0 && client->reasm_ready) {
        uint8_t dgram[2048];
        ssize_t n = recv(client->udp_fd, dgram, sizeof(dgram), 0);
        /* Validate session_id before feeding reassembler to block off-path UDP disruption */
        if (n >= (ssize_t)K93_BEAM_HEADER_SIZE && rd_be32(dgram + 20u) == client->session_id) {
            K93BeamHeader uh;
            const uint8_t *upayload = NULL;
            size_t upayload_len = 0u;
            bool gap = false;
            int rrc = k93_beam_reasm_push(&client->reasm,
                                          dgram,
                                          (size_t)n,
                                          &uh,
                                          &upayload,
                                          &upayload_len,
                                          &gap);
            if (rrc == 1 && uh.session_id == client->session_id) {
                int dec = k93_beam_decode_complete_locked(client,
                                                          &uh,
                                                          upayload,
                                                          upayload_len,
                                                          gap,
                                                          out_pkt);
                pthread_mutex_unlock(&client->io_mu);
                return dec;
            }
        }
        if (!tcp_ready) {
            pthread_mutex_unlock(&client->io_mu);
            return 0;
        }
    }

    if (!tcp_ready) {
        pthread_mutex_unlock(&client->io_mu);
        return 0;
    }

    /* Read header then bounded payload from TCP/TLS stream */
    uint8_t raw_hdr[K93_BEAM_HEADER_SIZE];
    int rc = k93_beam_stream_read_exact(client->stream, raw_hdr, K93_BEAM_HEADER_SIZE);
    if (rc != K93_BEAM_OK) {
        if (rc == K93_BEAM_ERR_CLOSED) {
            pthread_mutex_lock(&client->stats_mu);
            client->connected = false;
            pthread_mutex_unlock(&client->stats_mu);
        }
        pthread_mutex_unlock(&client->io_mu);
        return rc;
    }

    K93BeamHeader hdr;
    rc = k93_beam_header_decode(raw_hdr, &hdr);
    if (rc != K93_BEAM_OK) {
        pthread_mutex_unlock(&client->io_mu);
        return rc;
    }
    if ((hdr.flags & K93_BEAM_HDR_FLAG_FRAGMENTED) != 0u) {
        pthread_mutex_unlock(&client->io_mu);
        return K93_BEAM_ERR_FRAGMENT;
    }

    if (hdr.payload_len > 0u) {
        rc = k93_beam_ensure_buf(&client->rx_buf,
                                 &client->rx_cap,
                                 (size_t)hdr.payload_len,
                                 K93_BEAM_MAX_PAYLOAD_SIZE);
        if (rc != K93_BEAM_OK) {
            pthread_mutex_unlock(&client->io_mu);
            return rc;
        }
        rc = k93_beam_stream_read_exact(client->stream, client->rx_buf, (size_t)hdr.payload_len);
        if (rc != K93_BEAM_OK) {
            if (rc == K93_BEAM_ERR_CLOSED) {
                pthread_mutex_lock(&client->stats_mu);
                client->connected = false;
                pthread_mutex_unlock(&client->stats_mu);
            }
            pthread_mutex_unlock(&client->io_mu);
            return rc;
        }
    }

    int dec_rc = k93_beam_decode_complete_locked(client,
                                                 &hdr,
                                                 client->rx_buf,
                                                 (size_t)hdr.payload_len,
                                                 false,
                                                 out_pkt);
    pthread_mutex_unlock(&client->io_mu);
    return dec_rc;
}

int k93_beam_client_send_input(K93BeamClient *client, const K93BeamInputEvent *ev) {
    if (!client || !ev) {
        return K93_BEAM_ERR_INVALID_ARG;
    }
    uint8_t payload[K93_BEAM_INPUT_PAYLOAD_SIZE];
    int rc = k93_beam_input_encode(ev, payload);
    if (rc != K93_BEAM_OK) {
        return rc;
    }
    pthread_mutex_lock(&client->io_mu);
    rc = k93_beam_send_control_locked(client, K93_BEAM_MSG_INPUT, payload, sizeof(payload));
    pthread_mutex_unlock(&client->io_mu);
    return rc;
}

int k93_beam_client_send_ping(K93BeamClient *client, uint64_t now_us) {
    if (!client) {
        return K93_BEAM_ERR_INVALID_ARG;
    }
    K93BeamPingPong pp;
    pp.client_ts_us = (now_us != 0u) ? now_us : k93_beam_now_us();
    pp.server_ts_us = 0u;

    uint8_t payload[K93_BEAM_PING_PAYLOAD_SIZE];
    int rc = k93_beam_ping_encode(&pp, payload);
    if (rc != K93_BEAM_OK) {
        return rc;
    }
    pthread_mutex_lock(&client->io_mu);
    rc = k93_beam_send_control_locked(client, K93_BEAM_MSG_PING, payload, sizeof(payload));
    pthread_mutex_unlock(&client->io_mu);
    return rc;
}

int k93_beam_client_send_keyframe_req(K93BeamClient *client, uint32_t reason) {
    if (!client) {
        return K93_BEAM_ERR_INVALID_ARG;
    }
    K93BeamKeyframeReq req;
    req.reason = reason;
    pthread_mutex_lock(&client->stats_mu);
    req.last_good_seq = client->stats.last_video_seq;
    pthread_mutex_unlock(&client->stats_mu);

    uint8_t payload[K93_BEAM_KEYFRAME_REQ_SIZE];
    int rc = k93_beam_keyframe_req_encode(&req, payload);
    if (rc != K93_BEAM_OK) {
        return rc;
    }
    pthread_mutex_lock(&client->io_mu);
    rc = k93_beam_send_control_locked(client, K93_BEAM_MSG_KEYFRAME_REQ, payload, sizeof(payload));
    pthread_mutex_unlock(&client->io_mu);
    return rc;
}

int k93_beam_client_send_mode_ctrl(K93BeamClient *client, const K93BeamModeCtrl *ctrl) {
    if (!client || !ctrl) {
        return K93_BEAM_ERR_INVALID_ARG;
    }
    uint8_t payload[K93_BEAM_MODE_CTRL_SIZE];
    int rc = k93_beam_mode_ctrl_encode(ctrl, payload);
    if (rc != K93_BEAM_OK) {
        return rc;
    }
    pthread_mutex_lock(&client->io_mu);
    rc = k93_beam_send_control_locked(client, K93_BEAM_MSG_MODE_CTRL, payload, sizeof(payload));
    pthread_mutex_unlock(&client->io_mu);
    return rc;
}

int k93_beam_client_set_still_444(K93BeamClient *client,
                                  bool enabled,
                                  bool force_refresh_now) {
    if (!client) {
        return K93_BEAM_ERR_INVALID_ARG;
    }
    K93BeamModeCtrl ctrl;
    memset(&ctrl, 0, sizeof(ctrl));
    if (!enabled) {
        ctrl.still_444_mode = K93_BEAM_STILL_CTRL_OFF;
    } else if (force_refresh_now) {
        ctrl.still_444_mode = K93_BEAM_STILL_CTRL_FORCE_NOW;
    } else {
        ctrl.still_444_mode = K93_BEAM_STILL_CTRL_AUTO;
    }
    ctrl.audio_enabled = 0xFFu;
    return k93_beam_client_send_mode_ctrl(client, &ctrl);
}

int k93_beam_client_request_resolution(K93BeamClient *client,
                                       uint16_t width,
                                       uint16_t height) {
    if (!client) {
        return K93_BEAM_ERR_INVALID_ARG;
    }
    if (width < K93_BEAM_MIN_DIM || width > K93_BEAM_MAX_DIM ||
        height < K93_BEAM_MIN_DIM || height > K93_BEAM_MAX_DIM) {
        return K93_BEAM_ERR_BOUNDS;
    }
    K93BeamModeCtrl ctrl;
    memset(&ctrl, 0, sizeof(ctrl));
    ctrl.still_444_mode = K93_BEAM_STILL_CTRL_UNCHANGED;
    ctrl.audio_enabled  = 0xFFu;
    ctrl.req_width      = width;
    ctrl.req_height     = height;
    return k93_beam_client_send_mode_ctrl(client, &ctrl);
}
