/*
 * K93MoonlightCore.c
 * K93Desk v1.0.0 - Clean-Room Pure-C99 Moonlight / GameStream Protocol Engine
 *
 * Implements:
 *   - Endpoint resolution & Foundation-Sunshine Wired USB 127.0.0.1 loopback mode
 *   - Pure-C99 AES-128-ECB/CBC/GCM (Mbed TLS 3.6.8 when HAVE_MBEDTLS=1, C99 fallback when 0)
 *   - GameStream/Sunshine/Apollo/Vibepollo/Wolf PIN pairing & SHA-256 identity
 *   - HTTP/HTTPS control plane over K93TLSStream + K93HTTPParser + bounded XML parsers
 *   - RTSP OPTIONS/DESCRIBE/SETUP/ANNOUNCE/PLAY enforcing H.264 8-bit SDR (no HEVC/AV1)
 *   - UDP RTP H.264 depacketizer (RFC 6184 + NV_VIDEO_PACKET) + reorder ring + XOR FEC + K93FrameRing
 *   - UDP/ENet-compatible input encoder, AES-128-GCM input crypto & heartbeat/RTT estimator
 */

#ifndef __APPLE__
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif

#include "backends/moonlight/K93MoonlightCore.h"

#include "core/K93Crypto.h"
#include "net/K93HTTPParser.h"
#include "net/K93TLSStream.h"
#include "video/K93H264Parser.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#if defined(HAVE_MBEDTLS) && HAVE_MBEDTLS
#include <mbedtls/aes.h>
#include <mbedtls/gcm.h>
#endif

/* =========================================================================
 * Internal Constants & Helpers
 * ========================================================================= */

#define K93_ML_DEFAULT_CONNECT_TIMEOUT_MS  5000u
#define K93_ML_DEFAULT_IO_TIMEOUT_MS       5000u
#define K93_ML_HEARTBEAT_INTERVAL_US       1000000ULL
#define K93_ML_STATS_WINDOW_US             1000000ULL
#define K93_ML_FEC_HISTORY_SLOTS           16u
#define K93_ML_RTP_PT_FEC_XOR              127u
#define K93_ML_RTP_PT_NV_VIDEO             98u
#define K93_ML_ENET_HEADER_SIZE            12u
#define K93_ML_CTRL_HEADER_SIZE            4u
#define K93_ML_INPUT_ENC_HEADER_SIZE       28u /* magic(4) + rikeyid(4) + seq(4) + tag(16) */
#define K93_ML_INPUT_ENC_MAGIC             0x4B393345u

static void k93_ml_secure_zero(void *ptr, size_t len) {
    if (!ptr || len == 0u) {
        return;
    }
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len-- > 0u) {
        *p++ = 0u;
    }
}

static bool k93_ml_add_overflow(size_t a, size_t b, size_t *out) {
    if (b > SIZE_MAX - a) {
        return true;
    }
    *out = a + b;
    return false;
}

static int k93_ml_ascii_tolower(int c) {
    if (c >= 'A' && c <= 'Z') {
        return c - 'A' + 'a';
    }
    return c;
}

static int k93_ml_strncasecmp(const char *a, const char *b, size_t n) {
    for (size_t i = 0u; i < n; i++) {
        int ca = k93_ml_ascii_tolower((unsigned char)a[i]);
        int cb = k93_ml_ascii_tolower((unsigned char)b[i]);
        if (ca != cb || ca == 0 || cb == 0) {
            return ca - cb;
        }
    }
    return 0;
}

static bool k93_ml_str_contains_ci(const char *hay, size_t hay_len, const char *needle) {
    if (!hay || !needle || needle[0] == '\0') {
        return false;
    }
    size_t nlen = strlen(needle);
    if (nlen > hay_len) {
        return false;
    }
    for (size_t i = 0u; i <= hay_len - nlen; i++) {
        if (k93_ml_strncasecmp(hay + i, needle, nlen) == 0) {
            return true;
        }
    }
    return false;
}

static bool k93_ml_has_ctl_chars(const char *s) {
    if (!s) {
        return true;
    }
    for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; p++) {
        if (*p < 0x20u || *p == 0x7Fu) {
            return true;
        }
    }
    return false;
}

static bool k93_ml_copy_cstr(char *dst, size_t dst_cap, const char *src) {
    if (!dst || dst_cap == 0u) {
        return false;
    }
    if (!src) {
        dst[0] = '\0';
        return true;
    }
    size_t slen = strlen(src);
    if (slen >= dst_cap) {
        memcpy(dst, src, dst_cap - 1u);
        dst[dst_cap - 1u] = '\0';
        return false;
    }
    memcpy(dst, src, slen + 1u);
    return true;
}

static uint16_t k93_ml_load_be16(const uint8_t p[2]) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint32_t k93_ml_load_be32(const uint8_t p[4]) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |
           ((uint32_t)p[3]);
}

static uint64_t k93_ml_load_be64(const uint8_t p[8]) {
    return ((uint64_t)k93_ml_load_be32(p) << 32) | (uint64_t)k93_ml_load_be32(p + 4);
}

static uint16_t k93_ml_load_le16(const uint8_t p[2]) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t k93_ml_load_le32(const uint8_t p[4]) {
    return ((uint32_t)p[0])       |
           ((uint32_t)p[1] << 8)  |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static void k93_ml_store_be16(uint8_t p[2], uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xFFu);
}

static void k93_ml_store_be32(uint8_t p[4], uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v & 0xFFu);
}

static void k93_ml_store_be64(uint8_t p[8], uint64_t v) {
    k93_ml_store_be32(p, (uint32_t)(v >> 32));
    k93_ml_store_be32(p + 4, (uint32_t)(v & 0xFFFFFFFFu));
}

static void k93_ml_store_le16(uint8_t p[2], uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)(v >> 8);
}

static void k93_ml_store_le32(uint8_t p[4], uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static uint16_t k93_ml_port_offset(uint16_t base, int32_t delta, uint16_t fallback) {
    int32_t v = (int32_t)base + delta;
    if (v < 1 || v > 65535) {
        return fallback;
    }
    return (uint16_t)v;
}

static int k93_ml_parse_u32(const char *s, uint32_t *out) {
    if (!s || !out || s[0] == '\0') {
        return K93_ML_ERR_INVALID_ARG;
    }
    while (*s == ' ' || *s == '\t') {
        s++;
    }
    if (*s < '0' || *s > '9') {
        return K93_ML_ERR_PROTOCOL;
    }
    uint64_t val = 0u;
    while (*s >= '0' && *s <= '9') {
        val = val * 10u + (uint64_t)(*s - '0');
        if (val > 0xFFFFFFFFULL) {
            return K93_ML_ERR_OVERFLOW;
        }
        s++;
    }
    *out = (uint32_t)val;
    return K93_ML_OK;
}

uint64_t k93_ml_now_us(void) {
    struct timeval tv;
    if (gettimeofday(&tv, NULL) != 0) {
        return 0u;
    }
    if (tv.tv_sec < 0 || tv.tv_usec < 0) {
        return 0u;
    }
    return ((uint64_t)tv.tv_sec * 1000000ULL) + (uint64_t)tv.tv_usec;
}

/* =========================================================================
 * Endpoint Resolution, Config & Identity
 * ========================================================================= */

int k93_ml_resolve_endpoint(const K93DeskHostProfile *profile,
                            K93MoonlightEndpoint *out_ep) {
    if (!profile || !out_ep) {
        return K93_ML_ERR_INVALID_ARG;
    }
    memset(out_ep, 0, sizeof(*out_ep));

    const char *addr = k93_desk_effective_host_address(profile);
    if (!addr || addr[0] == '\0' || k93_ml_has_ctl_chars(addr)) {
        return K93_ML_ERR_INVALID_ARG;
    }
    if (!k93_ml_copy_cstr(out_ep->host, sizeof(out_ep->host), addr)) {
        return K93_ML_ERR_BUFFER_TOO_SMALL;
    }

    uint16_t base_http = k93_desk_effective_host_port(profile);
    if (base_http == 0u) {
        base_http = K93_ML_DEFAULT_HTTP_PORT;
    }

    out_ep->is_wired_usb = profile->wired_usb_loopback;
    out_ep->http_port    = base_http;
    out_ep->https_port   = k93_ml_port_offset(base_http, -5, K93_ML_DEFAULT_HTTPS_PORT);
    out_ep->rtsp_port    = k93_ml_port_offset(base_http, 21, K93_ML_DEFAULT_RTSP_PORT);
    out_ep->video_port   = k93_ml_port_offset(base_http, 9, K93_ML_DEFAULT_VIDEO_PORT);
    out_ep->control_port = k93_ml_port_offset(base_http, 10, K93_ML_DEFAULT_CONTROL_PORT);
    out_ep->audio_port   = k93_ml_port_offset(base_http, 11, K93_ML_DEFAULT_AUDIO_PORT);
    out_ep->tls_enabled  = profile->tls_enabled;
    out_ep->tls_allow_tofu = profile->tls_allow_tofu;
    (void)k93_ml_copy_cstr(out_ep->cert_fingerprint_sha256,
                           sizeof(out_ep->cert_fingerprint_sha256),
                           profile->cert_fingerprint_sha256);
    return K93_ML_OK;
}

void k93_ml_config_from_profile(const K93DeskHostProfile *profile,
                                K93MoonlightConfig *out_cfg) {
    if (!out_cfg) {
        return;
    }
    memset(out_cfg, 0, sizeof(*out_cfg));
    out_cfg->width = K93_DESK_DEFAULT_WIDTH;
    out_cfg->height = K93_DESK_DEFAULT_HEIGHT;
    out_cfg->fps = K93_DESK_MAX_FPS;
    out_cfg->bitrate_kbps = 10000u;
    out_cfg->packet_size = K93_ML_DEFAULT_PACKET_SIZE;
    out_cfg->request_virtual_display = true;
    out_cfg->audio_enabled = true;
    out_cfg->encrypt_input = true;
    out_cfg->output_format = K93_DESK_VIDEO_H264_ANNEXB;
    out_cfg->connect_timeout_ms = K93_ML_DEFAULT_CONNECT_TIMEOUT_MS;
    out_cfg->io_timeout_ms = K93_ML_DEFAULT_IO_TIMEOUT_MS;

    if (!profile) {
        return;
    }

    (void)k93_ml_resolve_endpoint(profile, &out_cfg->endpoint);
    out_cfg->preset = profile->preset;

    uint16_t w = profile->width;
    uint16_t h = profile->height;
    if (w < K93_DESK_MIN_FRAME_WIDTH || w > K93_DESK_MAX_FRAME_WIDTH) {
        w = K93_DESK_DEFAULT_WIDTH;
    }
    if (h < K93_DESK_MIN_FRAME_HEIGHT || h > K93_DESK_MAX_FRAME_HEIGHT) {
        h = K93_DESK_DEFAULT_HEIGHT;
    }
    /* Ensure even dimensions required by H.264 4:2:0 hardware decoder */
    out_cfg->width = (uint16_t)(w & (uint16_t)~1u);
    out_cfg->height = (uint16_t)(h & (uint16_t)~1u);

    /* Moonlight / Sunshine target 30 or 60 FPS for Apple A5 */
    out_cfg->fps = (profile->fps >= 45u) ? 60u : 30u;

    uint32_t br = profile->bitrate_kbps;
    if (br < K93_DESK_MIN_BITRATE_KBPS) {
        br = K93_DESK_DEFAULT_BITRATE_KBPS;
    } else if (br > K93_DESK_MAX_BITRATE_KBPS) {
        br = K93_DESK_MAX_BITRATE_KBPS;
    }
    out_cfg->bitrate_kbps = br;
    out_cfg->audio_enabled = profile->audio_enabled;
    out_cfg->request_virtual_display =
        (profile->preset == K93_DESK_PRESET_VIBEPOLLO ||
         profile->preset == K93_DESK_PRESET_FOUNDATION_SUNSHINE ||
         profile->preset == K93_DESK_PRESET_SUNSHINE_APOLLO ||
         profile->preset == K93_DESK_PRESET_WOLF);
}

int k93_ml_identity_init(K93MoonlightIdentity *id, const char *optional_unique_id) {
    if (!id) {
        return K93_ML_ERR_INVALID_ARG;
    }
    memset(id, 0, sizeof(*id));

    if (optional_unique_id && optional_unique_id[0] != '\0') {
        size_t ulen = strlen(optional_unique_id);
        if (ulen >= sizeof(id->unique_id) || k93_ml_has_ctl_chars(optional_unique_id)) {
            return K93_ML_ERR_INVALID_ARG;
        }
        memcpy(id->unique_id, optional_unique_id, ulen + 1u);
    } else {
        uint8_t uid_raw[8];
        if (k93_random_bytes(uid_raw, sizeof(uid_raw)) != 0) {
            return K93_ML_ERR_CRYPTO;
        }
        if (k93_hex_encode(uid_raw, sizeof(uid_raw), id->unique_id, sizeof(id->unique_id)) != 0) {
            k93_ml_secure_zero(uid_raw, sizeof(uid_raw));
            return K93_ML_ERR_CRYPTO;
        }
        k93_ml_secure_zero(uid_raw, sizeof(uid_raw));
    }

    if (k93_random_bytes(id->rikey, sizeof(id->rikey)) != 0) {
        k93_ml_identity_wipe(id);
        return K93_ML_ERR_CRYPTO;
    }
    uint8_t rid_bytes[4];
    if (k93_random_bytes(rid_bytes, sizeof(rid_bytes)) != 0) {
        k93_ml_identity_wipe(id);
        return K93_ML_ERR_CRYPTO;
    }
    id->rikeyid = k93_ml_load_be32(rid_bytes);
    if (id->rikeyid == 0u) {
        id->rikeyid = 1u;
    }
    k93_ml_secure_zero(rid_bytes, sizeof(rid_bytes));

    /* Deterministic self-identifying client certificate blob bound to unique_id */
    uint8_t cert_seed[32];
    k93_sha256(id->unique_id, strlen(id->unique_id), cert_seed);
    char b64_body[64];
    size_t b64_len = 0u;
    if (k93_base64_encode(cert_seed, sizeof(cert_seed), b64_body, sizeof(b64_body), &b64_len) != 0) {
        k93_ml_secure_zero(cert_seed, sizeof(cert_seed));
        k93_ml_identity_wipe(id);
        return K93_ML_ERR_CRYPTO;
    }
    k93_ml_secure_zero(cert_seed, sizeof(cert_seed));

    int n = snprintf((char *)id->client_cert_pem,
                     sizeof(id->client_cert_pem),
                     "-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----\n",
                     b64_body);
    if (n <= 0 || (size_t)n >= sizeof(id->client_cert_pem)) {
        k93_ml_identity_wipe(id);
        return K93_ML_ERR_BUFFER_TOO_SMALL;
    }
    id->client_cert_pem_len = (size_t)n;

    k93_sha256(id->client_cert_pem, id->client_cert_pem_len, id->client_cert_sha256);
    if (k93_hex_encode(id->client_cert_sha256,
                       sizeof(id->client_cert_sha256),
                       id->client_cert_fp_hex,
                       sizeof(id->client_cert_fp_hex)) != 0) {
        k93_ml_identity_wipe(id);
        return K93_ML_ERR_CRYPTO;
    }
    return K93_ML_OK;
}

void k93_ml_identity_wipe(K93MoonlightIdentity *id) {
    if (!id) {
        return;
    }
    k93_ml_secure_zero(id, sizeof(*id));
}

/* =========================================================================
 * Pure-C99 AES-128 & AES-128-GCM (Mbed TLS 3.6.8 when HAVE_MBEDTLS=1)
 * ========================================================================= */

#if !(defined(HAVE_MBEDTLS) && HAVE_MBEDTLS)

static const uint8_t k93_ml_aes_sbox[256] = {
    0x63u,0x7cu,0x77u,0x7bu,0xf2u,0x6bu,0x6fu,0xc5u,0x30u,0x01u,0x67u,0x2bu,0xfeu,0xd7u,0xabu,0x76u,
    0xcau,0x82u,0xc9u,0x7du,0xfau,0x59u,0x47u,0xf0u,0xadu,0xd4u,0xa2u,0xafu,0x9cu,0xa4u,0x72u,0xc0u,
    0xb7u,0xfdu,0x93u,0x26u,0x36u,0x3fu,0xf7u,0xccu,0x34u,0xa5u,0xe5u,0xf1u,0x71u,0xd8u,0x31u,0x15u,
    0x04u,0xc7u,0x23u,0xc3u,0x18u,0x96u,0x05u,0x9au,0x07u,0x12u,0x80u,0xe2u,0xebu,0x27u,0xb2u,0x75u,
    0x09u,0x83u,0x2cu,0x1au,0x1bu,0x6eu,0x5au,0xa0u,0x52u,0x3bu,0xd6u,0xb3u,0x29u,0xe3u,0x2fu,0x84u,
    0x53u,0xd1u,0x00u,0xedu,0x20u,0xfcu,0xb1u,0x5bu,0x6au,0xcbu,0xbeu,0x39u,0x4au,0x4cu,0x58u,0xcfu,
    0xd0u,0xefu,0xaau,0xfbu,0x43u,0x4du,0x33u,0x85u,0x45u,0xf9u,0x02u,0x7fu,0x50u,0x3cu,0x9fu,0xa8u,
    0x51u,0xa3u,0x40u,0x8fu,0x92u,0x9du,0x38u,0xf5u,0xbcu,0xb6u,0xdau,0x21u,0x10u,0xffu,0xf3u,0xd2u,
    0xcdu,0x0cu,0x13u,0xecu,0x5fu,0x97u,0x44u,0x17u,0xc4u,0xa7u,0x7eu,0x3du,0x64u,0x5du,0x19u,0x73u,
    0x60u,0x81u,0x4fu,0xdcu,0x22u,0x2au,0x90u,0x88u,0x46u,0xeeu,0xb8u,0x14u,0xdeu,0x5eu,0x0bu,0xdbu,
    0xe0u,0x32u,0x3au,0x0au,0x49u,0x06u,0x24u,0x5cu,0xc2u,0xd3u,0xacu,0x62u,0x91u,0x95u,0xe4u,0x79u,
    0xe7u,0xc8u,0x37u,0x6du,0x8du,0xd5u,0x4eu,0xa9u,0x6cu,0x56u,0xf4u,0xeau,0x65u,0x7au,0xaeu,0x08u,
    0xbau,0x78u,0x25u,0x2eu,0x1cu,0xa6u,0xb4u,0xc6u,0xe8u,0xddu,0x74u,0x1fu,0x4bu,0xbdu,0x8bu,0x8au,
    0x70u,0x3eu,0xb5u,0x66u,0x48u,0x03u,0xf6u,0x0eu,0x61u,0x35u,0x57u,0xb9u,0x86u,0xc1u,0x1du,0x9eu,
    0xe1u,0xf8u,0x98u,0x11u,0x69u,0xd9u,0x8eu,0x94u,0x9bu,0x1eu,0x87u,0xe9u,0xceu,0x55u,0x28u,0xdfu,
    0x8cu,0xa1u,0x89u,0x0du,0xbfu,0xe6u,0x42u,0x68u,0x41u,0x99u,0x2du,0x0fu,0xb0u,0x54u,0xbbu,0x16u
};

static const uint8_t k93_ml_aes_inv_sbox[256] = {
    0x52u,0x09u,0x6au,0xd5u,0x30u,0x36u,0xa5u,0x38u,0xbfu,0x40u,0xa3u,0x9eu,0x81u,0xf3u,0xd7u,0xfbu,
    0x7cu,0xe3u,0x39u,0x82u,0x9bu,0x2fu,0xffu,0x87u,0x34u,0x8eu,0x43u,0x44u,0xc4u,0xdeu,0xe9u,0xcbu,
    0x54u,0x7bu,0x94u,0x32u,0xa6u,0xc2u,0x23u,0x3du,0xeeu,0x4cu,0x95u,0x0bu,0x42u,0xfau,0xc3u,0x4eu,
    0x08u,0x2eu,0xa1u,0x66u,0x28u,0xd9u,0x24u,0xb2u,0x76u,0x5bu,0xa2u,0x49u,0x6du,0x8bu,0xd1u,0x25u,
    0x72u,0xf8u,0xf6u,0x64u,0x86u,0x68u,0x98u,0x16u,0xd4u,0xa4u,0x5cu,0xccu,0x5du,0x65u,0xb6u,0x92u,
    0x6cu,0x70u,0x48u,0x50u,0xfdu,0xedu,0xb9u,0xdau,0x5eu,0x15u,0x46u,0x57u,0xa7u,0x8du,0x9du,0x84u,
    0x90u,0xd8u,0xabu,0x00u,0x8cu,0xbcu,0xd3u,0x0au,0xf7u,0xe4u,0x58u,0x05u,0xb8u,0xb3u,0x45u,0x06u,
    0xd0u,0x2cu,0x1eu,0x8fu,0xcau,0x3fu,0x0fu,0x02u,0xc1u,0xafu,0xbdu,0x03u,0x01u,0x13u,0x8au,0x6bu,
    0x3au,0x91u,0x11u,0x41u,0x4fu,0x67u,0xdcu,0xeau,0x97u,0xf2u,0xcfu,0xceu,0xf0u,0xb4u,0xe6u,0x73u,
    0x96u,0xacu,0x74u,0x22u,0xe7u,0xadu,0x35u,0x85u,0xe2u,0xf9u,0x37u,0xe8u,0x1cu,0x75u,0xdfu,0x6eu,
    0x47u,0xf1u,0x1au,0x71u,0x1du,0x29u,0xc5u,0x89u,0x6fu,0xb7u,0x62u,0x0eu,0xaau,0x18u,0xbeu,0x1bu,
    0xfcu,0x56u,0x3eu,0x4bu,0xc6u,0xd2u,0x79u,0x20u,0x9au,0xdbu,0xc0u,0xfeu,0x78u,0xcdu,0x5au,0xf4u,
    0x1fu,0xddu,0xa8u,0x33u,0x88u,0x07u,0xc7u,0x31u,0xb1u,0x12u,0x10u,0x59u,0x27u,0x80u,0xecu,0x5fu,
    0x60u,0x51u,0x7fu,0xa9u,0x19u,0xb5u,0x4au,0x0du,0x2du,0xe5u,0x7au,0x9fu,0x93u,0xc9u,0x9cu,0xefu,
    0xa0u,0xe0u,0x3bu,0x4du,0xaeu,0x2au,0xf5u,0xb0u,0xc8u,0xebu,0xbbu,0x3cu,0x83u,0x53u,0x99u,0x61u,
    0x17u,0x2bu,0x04u,0x7eu,0xbau,0x77u,0xd6u,0x26u,0xe1u,0x69u,0x14u,0x63u,0x55u,0x21u,0x0cu,0x7du
};

static const uint8_t k93_ml_aes_rcon[11] = {
    0x00u, 0x01u, 0x02u, 0x04u, 0x08u, 0x10u, 0x20u, 0x40u, 0x80u, 0x1bu, 0x36u
};

typedef struct K93MLAES128Key {
    uint8_t rk[176]; /* 11 round keys * 16 bytes */
} K93MLAES128Key;

static uint8_t k93_ml_gf_xtime(uint8_t x) {
    return (uint8_t)((x << 1) ^ ((x & 0x80u) ? 0x1bu : 0x00u));
}

static uint8_t k93_ml_gf_mul(uint8_t a, uint8_t b) {
    uint8_t res = 0u;
    for (int i = 0; i < 8; i++) {
        if (b & 1u) {
            res ^= a;
        }
        a = k93_ml_gf_xtime(a);
        b >>= 1;
    }
    return res;
}

static void k93_ml_aes128_expand(K93MLAES128Key *ks, const uint8_t key[16]) {
    memcpy(ks->rk, key, 16u);
    for (size_t i = 4u; i < 44u; i++) {
        uint8_t t[4];
        memcpy(t, ks->rk + (i - 1u) * 4u, 4u);
        if ((i & 3u) == 0u) {
            uint8_t tmp = t[0];
            t[0] = (uint8_t)(k93_ml_aes_sbox[t[1]] ^ k93_ml_aes_rcon[i / 4u]);
            t[1] = k93_ml_aes_sbox[t[2]];
            t[2] = k93_ml_aes_sbox[t[3]];
            t[3] = k93_ml_aes_sbox[tmp];
        }
        for (size_t j = 0u; j < 4u; j++) {
            ks->rk[i * 4u + j] = (uint8_t)(ks->rk[(i - 4u) * 4u + j] ^ t[j]);
        }
    }
}

static void k93_ml_aes128_add_rk(uint8_t st[16], const uint8_t rk[16]) {
    for (size_t i = 0u; i < 16u; i++) {
        st[i] ^= rk[i];
    }
}

static void k93_ml_aes128_encrypt_block(const K93MLAES128Key *ks,
                                        const uint8_t in[16],
                                        uint8_t out[16]) {
    uint8_t s[16];
    memcpy(s, in, 16u);
    k93_ml_aes128_add_rk(s, ks->rk);

    for (size_t r = 1u; r <= 10u; r++) {
        for (size_t i = 0u; i < 16u; i++) {
            s[i] = k93_ml_aes_sbox[s[i]];
        }
        /* ShiftRows */
        uint8_t t = s[1]; s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t;
        t = s[2]; s[2] = s[10]; s[10] = t;
        t = s[6]; s[6] = s[14]; s[14] = t;
        t = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t;

        if (r < 10u) {
            /* MixColumns */
            for (size_t c = 0u; c < 4u; c++) {
                size_t o = c * 4u;
                uint8_t a0 = s[o], a1 = s[o + 1u], a2 = s[o + 2u], a3 = s[o + 3u];
                uint8_t x = (uint8_t)(a0 ^ a1 ^ a2 ^ a3);
                s[o + 0u] = (uint8_t)(a0 ^ x ^ k93_ml_gf_xtime((uint8_t)(a0 ^ a1)));
                s[o + 1u] = (uint8_t)(a1 ^ x ^ k93_ml_gf_xtime((uint8_t)(a1 ^ a2)));
                s[o + 2u] = (uint8_t)(a2 ^ x ^ k93_ml_gf_xtime((uint8_t)(a2 ^ a3)));
                s[o + 3u] = (uint8_t)(a3 ^ x ^ k93_ml_gf_xtime((uint8_t)(a3 ^ a0)));
            }
        }
        k93_ml_aes128_add_rk(s, ks->rk + r * 16u);
    }
    memcpy(out, s, 16u);
    k93_ml_secure_zero(s, sizeof(s));
}

static void k93_ml_aes128_decrypt_block(const K93MLAES128Key *ks,
                                        const uint8_t in[16],
                                        uint8_t out[16]) {
    uint8_t s[16];
    memcpy(s, in, 16u);
    k93_ml_aes128_add_rk(s, ks->rk + 10u * 16u);

    for (size_t r = 9u; ; r--) {
        /* InvShiftRows */
        uint8_t t = s[13]; s[13] = s[9]; s[9] = s[5]; s[5] = s[1]; s[1] = t;
        t = s[2]; s[2] = s[10]; s[10] = t;
        t = s[6]; s[6] = s[14]; s[14] = t;
        t = s[3]; s[3] = s[7]; s[7] = s[11]; s[11] = s[15]; s[15] = t;

        for (size_t i = 0u; i < 16u; i++) {
            s[i] = k93_ml_aes_inv_sbox[s[i]];
        }
        k93_ml_aes128_add_rk(s, ks->rk + r * 16u);

        if (r == 0u) {
            break;
        }
        /* InvMixColumns */
        for (size_t c = 0u; c < 4u; c++) {
            size_t o = c * 4u;
            uint8_t a0 = s[o], a1 = s[o + 1u], a2 = s[o + 2u], a3 = s[o + 3u];
            s[o + 0u] = (uint8_t)(k93_ml_gf_mul(a0, 14u) ^ k93_ml_gf_mul(a1, 11u) ^
                                  k93_ml_gf_mul(a2, 13u) ^ k93_ml_gf_mul(a3, 9u));
            s[o + 1u] = (uint8_t)(k93_ml_gf_mul(a0, 9u)  ^ k93_ml_gf_mul(a1, 14u) ^
                                  k93_ml_gf_mul(a2, 11u) ^ k93_ml_gf_mul(a3, 13u));
            s[o + 2u] = (uint8_t)(k93_ml_gf_mul(a0, 13u) ^ k93_ml_gf_mul(a1, 9u)  ^
                                  k93_ml_gf_mul(a2, 14u) ^ k93_ml_gf_mul(a3, 11u));
            s[o + 3u] = (uint8_t)(k93_ml_gf_mul(a0, 11u) ^ k93_ml_gf_mul(a1, 13u) ^
                                  k93_ml_gf_mul(a2, 9u)  ^ k93_ml_gf_mul(a3, 14u));
        }
    }
    memcpy(out, s, 16u);
    k93_ml_secure_zero(s, sizeof(s));
}

static void k93_ml_gcm_mul_gf128(const uint8_t x[16], const uint8_t y[16], uint8_t out[16]) {
    uint8_t z[16];
    uint8_t v[16];
    memset(z, 0, sizeof(z));
    memcpy(v, y, sizeof(v));

    for (size_t i = 0u; i < 16u; i++) {
        for (int bit = 7; bit >= 0; bit--) {
            if ((x[i] >> bit) & 1u) {
                for (size_t k = 0u; k < 16u; k++) {
                    z[k] ^= v[k];
                }
            }
            uint8_t lsb = (uint8_t)(v[15] & 1u);
            for (size_t k = 15u; k > 0u; k--) {
                v[k] = (uint8_t)((v[k] >> 1) | ((v[k - 1u] & 1u) << 7));
            }
            v[0] >>= 1;
            if (lsb) {
                v[0] ^= 0xE1u;
            }
        }
    }
    memcpy(out, z, 16u);
}

static void k93_ml_gcm_ghash_update(const uint8_t h[16],
                                    uint8_t y[16],
                                    const uint8_t *data,
                                    size_t len) {
    size_t pos = 0u;
    while (pos < len) {
        uint8_t blk[16];
        memset(blk, 0, sizeof(blk));
        size_t take = len - pos;
        if (take > 16u) {
            take = 16u;
        }
        memcpy(blk, data + pos, take);
        for (size_t i = 0u; i < 16u; i++) {
            y[i] ^= blk[i];
        }
        k93_ml_gcm_mul_gf128(y, h, y);
        pos += take;
    }
}

static void k93_ml_gcm_inc32(uint8_t ctr[16]) {
    uint32_t c = k93_ml_load_be32(ctr + 12);
    c = (uint32_t)(c + 1u);
    k93_ml_store_be32(ctr + 12, c);
}

static void k93_ml_gcm_j0(const uint8_t h[16],
                          const uint8_t *iv,
                          size_t iv_len,
                          uint8_t j0[16]) {
    memset(j0, 0, 16u);
    if (iv_len == 12u) {
        memcpy(j0, iv, 12u);
        j0[15] = 1u;
    } else {
        k93_ml_gcm_ghash_update(h, j0, iv, iv_len);
        uint8_t len_blk[16];
        memset(len_blk, 0, sizeof(len_blk));
        k93_ml_store_be64(len_blk + 8, (uint64_t)iv_len * 8ULL);
        k93_ml_gcm_ghash_update(h, j0, len_blk, 16u);
    }
}

static void k93_ml_gcm_gctr(const K93MLAES128Key *ks,
                            const uint8_t icb[16],
                            const uint8_t *in,
                            uint8_t *out,
                            size_t len) {
    uint8_t cb[16];
    uint8_t stream[16];
    memcpy(cb, icb, 16u);
    size_t pos = 0u;
    while (pos < len) {
        k93_ml_aes128_encrypt_block(ks, cb, stream);
        size_t take = len - pos;
        if (take > 16u) {
            take = 16u;
        }
        for (size_t i = 0u; i < take; i++) {
            out[pos + i] = (uint8_t)(in[pos + i] ^ stream[i]);
        }
        k93_ml_gcm_inc32(cb);
        pos += take;
    }
    k93_ml_secure_zero(cb, sizeof(cb));
    k93_ml_secure_zero(stream, sizeof(stream));
}

static void k93_ml_gcm_tag(const K93MLAES128Key *ks,
                           const uint8_t h[16],
                           const uint8_t j0[16],
                           const uint8_t *aad,
                           size_t aad_len,
                           const uint8_t *ct,
                           size_t ct_len,
                           uint8_t tag[16]) {
    uint8_t s[16];
    uint8_t len_blk[16];
    uint8_t e_j0[16];
    memset(s, 0, sizeof(s));
    if (aad_len > 0u) {
        k93_ml_gcm_ghash_update(h, s, aad, aad_len);
    }
    if (ct_len > 0u) {
        k93_ml_gcm_ghash_update(h, s, ct, ct_len);
    }
    k93_ml_store_be64(len_blk, (uint64_t)aad_len * 8ULL);
    k93_ml_store_be64(len_blk + 8, (uint64_t)ct_len * 8ULL);
    k93_ml_gcm_ghash_update(h, s, len_blk, 16u);
    k93_ml_aes128_encrypt_block(ks, j0, e_j0);
    for (size_t i = 0u; i < 16u; i++) {
        tag[i] = (uint8_t)(s[i] ^ e_j0[i]);
    }
    k93_ml_secure_zero(s, sizeof(s));
    k93_ml_secure_zero(e_j0, sizeof(e_j0));
}

#endif /* !HAVE_MBEDTLS */

int k93_ml_validate_pin(const char *pin) {
    if (!pin) {
        return K93_ML_ERR_INVALID_ARG;
    }
    for (size_t i = 0u; i < K93_ML_PIN_LEN; i++) {
        if (pin[i] < '0' || pin[i] > '9') {
            return K93_ML_ERR_AUTH_PAIRING;
        }
    }
    if (pin[K93_ML_PIN_LEN] != '\0') {
        return K93_ML_ERR_AUTH_PAIRING;
    }
    return K93_ML_OK;
}

int k93_ml_derive_pin_aes_key(const uint8_t salt[16],
                              const char *pin,
                              uint8_t server_gen,
                              uint8_t out_key[16]) {
    if (!salt || !out_key) {
        return K93_ML_ERR_INVALID_ARG;
    }
    if (k93_ml_validate_pin(pin) != K93_ML_OK) {
        return K93_ML_ERR_AUTH_PAIRING;
    }
    uint8_t salted[20];
    memcpy(salted, salt, 16u);
    memcpy(salted + 16, pin, K93_ML_PIN_LEN);

    if (server_gen >= 7u || server_gen == 0u) {
        uint8_t digest[K93_SHA256_DIGEST_LEN];
        k93_sha256(salted, sizeof(salted), digest);
        memcpy(out_key, digest, 16u);
        k93_ml_secure_zero(digest, sizeof(digest));
    } else {
        uint8_t digest[K93_SHA1_DIGEST_LEN];
        k93_sha1(salted, sizeof(salted), digest);
        memcpy(out_key, digest, 16u);
        k93_ml_secure_zero(digest, sizeof(digest));
    }
    k93_ml_secure_zero(salted, sizeof(salted));
    return K93_ML_OK;
}

int k93_ml_aes128_ecb_encrypt(const uint8_t key[16],
                              const uint8_t *in,
                              uint8_t *out,
                              size_t len) {
    if (!key || !in || !out || len == 0u || (len % 16u) != 0u) {
        return K93_ML_ERR_INVALID_ARG;
    }
#if defined(HAVE_MBEDTLS) && HAVE_MBEDTLS
    mbedtls_aes_context ctx;
    mbedtls_aes_init(&ctx);
    int rc = mbedtls_aes_setkey_enc(&ctx, key, 128u);
    for (size_t off = 0u; rc == 0 && off < len; off += 16u) {
        rc = mbedtls_aes_crypt_ecb(&ctx, MBEDTLS_AES_ENCRYPT, in + off, out + off);
    }
    mbedtls_aes_free(&ctx);
    return (rc == 0) ? K93_ML_OK : K93_ML_ERR_CRYPTO;
#else
    K93MLAES128Key ks;
    k93_ml_aes128_expand(&ks, key);
    for (size_t off = 0u; off < len; off += 16u) {
        k93_ml_aes128_encrypt_block(&ks, in + off, out + off);
    }
    k93_ml_secure_zero(&ks, sizeof(ks));
    return K93_ML_OK;
#endif
}

int k93_ml_aes128_ecb_decrypt(const uint8_t key[16],
                              const uint8_t *in,
                              uint8_t *out,
                              size_t len) {
    if (!key || !in || !out || len == 0u || (len % 16u) != 0u) {
        return K93_ML_ERR_INVALID_ARG;
    }
#if defined(HAVE_MBEDTLS) && HAVE_MBEDTLS
    mbedtls_aes_context ctx;
    mbedtls_aes_init(&ctx);
    int rc = mbedtls_aes_setkey_dec(&ctx, key, 128u);
    for (size_t off = 0u; rc == 0 && off < len; off += 16u) {
        rc = mbedtls_aes_crypt_ecb(&ctx, MBEDTLS_AES_DECRYPT, in + off, out + off);
    }
    mbedtls_aes_free(&ctx);
    return (rc == 0) ? K93_ML_OK : K93_ML_ERR_CRYPTO;
#else
    K93MLAES128Key ks;
    k93_ml_aes128_expand(&ks, key);
    for (size_t off = 0u; off < len; off += 16u) {
        k93_ml_aes128_decrypt_block(&ks, in + off, out + off);
    }
    k93_ml_secure_zero(&ks, sizeof(ks));
    return K93_ML_OK;
#endif
}

int k93_ml_aes128_cbc_encrypt(const uint8_t key[16],
                              const uint8_t iv[16],
                              const uint8_t *in,
                              uint8_t *out,
                              size_t len) {
    if (!key || !iv || !in || !out || len == 0u || (len % 16u) != 0u) {
        return K93_ML_ERR_INVALID_ARG;
    }
    uint8_t iv_copy[16];
    memcpy(iv_copy, iv, 16u);
#if defined(HAVE_MBEDTLS) && HAVE_MBEDTLS
    mbedtls_aes_context ctx;
    mbedtls_aes_init(&ctx);
    int rc = mbedtls_aes_setkey_enc(&ctx, key, 128u);
    if (rc == 0) {
        rc = mbedtls_aes_crypt_cbc(&ctx, MBEDTLS_AES_ENCRYPT, len, iv_copy, in, out);
    }
    mbedtls_aes_free(&ctx);
    k93_ml_secure_zero(iv_copy, sizeof(iv_copy));
    return (rc == 0) ? K93_ML_OK : K93_ML_ERR_CRYPTO;
#else
    K93MLAES128Key ks;
    k93_ml_aes128_expand(&ks, key);
    for (size_t off = 0u; off < len; off += 16u) {
        uint8_t xored[16];
        for (size_t i = 0u; i < 16u; i++) {
            xored[i] = (uint8_t)(in[off + i] ^ iv_copy[i]);
        }
        k93_ml_aes128_encrypt_block(&ks, xored, out + off);
        memcpy(iv_copy, out + off, 16u);
        k93_ml_secure_zero(xored, sizeof(xored));
    }
    k93_ml_secure_zero(&ks, sizeof(ks));
    k93_ml_secure_zero(iv_copy, sizeof(iv_copy));
    return K93_ML_OK;
#endif
}

int k93_ml_aes128_cbc_decrypt(const uint8_t key[16],
                              const uint8_t iv[16],
                              const uint8_t *in,
                              uint8_t *out,
                              size_t len) {
    if (!key || !iv || !in || !out || len == 0u || (len % 16u) != 0u) {
        return K93_ML_ERR_INVALID_ARG;
    }
    uint8_t iv_copy[16];
    memcpy(iv_copy, iv, 16u);
#if defined(HAVE_MBEDTLS) && HAVE_MBEDTLS
    mbedtls_aes_context ctx;
    mbedtls_aes_init(&ctx);
    int rc = mbedtls_aes_setkey_dec(&ctx, key, 128u);
    if (rc == 0) {
        rc = mbedtls_aes_crypt_cbc(&ctx, MBEDTLS_AES_DECRYPT, len, iv_copy, in, out);
    }
    mbedtls_aes_free(&ctx);
    k93_ml_secure_zero(iv_copy, sizeof(iv_copy));
    return (rc == 0) ? K93_ML_OK : K93_ML_ERR_CRYPTO;
#else
    K93MLAES128Key ks;
    k93_ml_aes128_expand(&ks, key);
    for (size_t off = 0u; off < len; off += 16u) {
        uint8_t ct_blk[16];
        uint8_t dec[16];
        memcpy(ct_blk, in + off, 16u);
        k93_ml_aes128_decrypt_block(&ks, ct_blk, dec);
        for (size_t i = 0u; i < 16u; i++) {
            out[off + i] = (uint8_t)(dec[i] ^ iv_copy[i]);
        }
        memcpy(iv_copy, ct_blk, 16u);
        k93_ml_secure_zero(dec, sizeof(dec));
    }
    k93_ml_secure_zero(&ks, sizeof(ks));
    k93_ml_secure_zero(iv_copy, sizeof(iv_copy));
    return K93_ML_OK;
#endif
}

int k93_ml_aes128_gcm_encrypt(const uint8_t key[16],
                              const uint8_t *iv,
                              size_t iv_len,
                              const uint8_t *aad,
                              size_t aad_len,
                              const uint8_t *plaintext,
                              size_t pt_len,
                              uint8_t *ciphertext,
                              uint8_t tag[16]) {
    if (!key || !iv || iv_len == 0u || !tag) {
        return K93_ML_ERR_INVALID_ARG;
    }
    if (aad_len > 0u && !aad) {
        return K93_ML_ERR_INVALID_ARG;
    }
    if (pt_len > 0u && (!plaintext || !ciphertext)) {
        return K93_ML_ERR_INVALID_ARG;
    }
#if defined(HAVE_MBEDTLS) && HAVE_MBEDTLS
    mbedtls_gcm_context gcm;
    mbedtls_gcm_init(&gcm);
    int rc = mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, key, 128u);
    if (rc == 0) {
        rc = mbedtls_gcm_crypt_and_tag(&gcm,
                                       MBEDTLS_GCM_ENCRYPT,
                                       pt_len,
                                       iv,
                                       iv_len,
                                       aad,
                                       aad_len,
                                       plaintext,
                                       ciphertext,
                                       16u,
                                       tag);
    }
    mbedtls_gcm_free(&gcm);
    return (rc == 0) ? K93_ML_OK : K93_ML_ERR_CRYPTO;
#else
    K93MLAES128Key ks;
    k93_ml_aes128_expand(&ks, key);
    uint8_t zero[16];
    uint8_t h[16];
    uint8_t j0[16];
    uint8_t icb[16];
    memset(zero, 0, sizeof(zero));
    k93_ml_aes128_encrypt_block(&ks, zero, h);
    k93_ml_gcm_j0(h, iv, iv_len, j0);
    memcpy(icb, j0, 16u);
    k93_ml_gcm_inc32(icb);
    if (pt_len > 0u) {
        k93_ml_gcm_gctr(&ks, icb, plaintext, ciphertext, pt_len);
    }
    k93_ml_gcm_tag(&ks, h, j0, aad, aad_len, ciphertext, pt_len, tag);
    k93_ml_secure_zero(&ks, sizeof(ks));
    k93_ml_secure_zero(h, sizeof(h));
    k93_ml_secure_zero(j0, sizeof(j0));
    k93_ml_secure_zero(icb, sizeof(icb));
    return K93_ML_OK;
#endif
}

int k93_ml_aes128_gcm_decrypt(const uint8_t key[16],
                              const uint8_t *iv,
                              size_t iv_len,
                              const uint8_t *aad,
                              size_t aad_len,
                              const uint8_t *ciphertext,
                              size_t ct_len,
                              const uint8_t tag[16],
                              uint8_t *plaintext) {
    if (!key || !iv || iv_len == 0u || !tag) {
        return K93_ML_ERR_INVALID_ARG;
    }
    if (aad_len > 0u && !aad) {
        return K93_ML_ERR_INVALID_ARG;
    }
    if (ct_len > 0u && (!ciphertext || !plaintext)) {
        return K93_ML_ERR_INVALID_ARG;
    }
#if defined(HAVE_MBEDTLS) && HAVE_MBEDTLS
    mbedtls_gcm_context gcm;
    mbedtls_gcm_init(&gcm);
    int rc = mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, key, 128u);
    if (rc == 0) {
        rc = mbedtls_gcm_auth_decrypt(&gcm,
                                      ct_len,
                                      iv,
                                      iv_len,
                                      aad,
                                      aad_len,
                                      tag,
                                      16u,
                                      ciphertext,
                                      plaintext);
    }
    mbedtls_gcm_free(&gcm);
    if (rc != 0) {
        if (ct_len > 0u && plaintext) {
            k93_ml_secure_zero(plaintext, ct_len);
        }
        return K93_ML_ERR_CRYPTO;
    }
    return K93_ML_OK;
#else
    K93MLAES128Key ks;
    k93_ml_aes128_expand(&ks, key);
    uint8_t zero[16];
    uint8_t h[16];
    uint8_t j0[16];
    uint8_t expected[16];
    memset(zero, 0, sizeof(zero));
    k93_ml_aes128_encrypt_block(&ks, zero, h);
    k93_ml_gcm_j0(h, iv, iv_len, j0);
    k93_ml_gcm_tag(&ks, h, j0, aad, aad_len, ciphertext, ct_len, expected);
    int ok = (k93_ct_memcmp(expected, tag, 16u) == 0);
    if (ok) {
        if (ct_len > 0u) {
            uint8_t icb[16];
            memcpy(icb, j0, 16u);
            k93_ml_gcm_inc32(icb);
            k93_ml_gcm_gctr(&ks, icb, ciphertext, plaintext, ct_len);
            k93_ml_secure_zero(icb, sizeof(icb));
        }
    } else if (ct_len > 0u && plaintext) {
        k93_ml_secure_zero(plaintext, ct_len);
    }
    k93_ml_secure_zero(&ks, sizeof(ks));
    k93_ml_secure_zero(h, sizeof(h));
    k93_ml_secure_zero(j0, sizeof(j0));
    k93_ml_secure_zero(expected, sizeof(expected));
    return ok ? K93_ML_OK : K93_ML_ERR_CRYPTO;
#endif
}

/* =========================================================================
 * Bounded Clean-Room XML Parser (Zero Recursion, Zero Heap Allocation)
 * ========================================================================= */

static void k93_ml_xml_unescape_copy(const char *src,
                                     size_t src_len,
                                     char *out,
                                     size_t out_cap) {
    if (!out || out_cap == 0u) {
        return;
    }
    size_t wi = 0u;
    size_t i = 0u;
    while (i < src_len && wi + 1u < out_cap) {
        if (src[i] == '&') {
            if (i + 5u <= src_len && memcmp(src + i, "&amp;", 5u) == 0) {
                out[wi++] = '&';
                i += 5u;
                continue;
            }
            if (i + 4u <= src_len && memcmp(src + i, "&lt;", 4u) == 0) {
                out[wi++] = '<';
                i += 4u;
                continue;
            }
            if (i + 4u <= src_len && memcmp(src + i, "&gt;", 4u) == 0) {
                out[wi++] = '>';
                i += 4u;
                continue;
            }
            if (i + 6u <= src_len && memcmp(src + i, "&quot;", 6u) == 0) {
                out[wi++] = '"';
                i += 6u;
                continue;
            }
            if (i + 6u <= src_len && memcmp(src + i, "&apos;", 6u) == 0) {
                out[wi++] = '\'';
                i += 6u;
                continue;
            }
        }
        out[wi++] = src[i++];
    }
    out[wi] = '\0';
}

static bool k93_ml_xml_find_open_tag(const char *xml,
                                     size_t xml_len,
                                     size_t from,
                                     const char *tag,
                                     size_t *out_tag_start,
                                     size_t *out_gt_pos) {
    size_t tlen = strlen(tag);
    if (tlen == 0u || from >= xml_len) {
        return false;
    }
    for (size_t i = from; i < xml_len; i++) {
        if (xml[i] != '<') {
            continue;
        }
        if (i + 1u + tlen >= xml_len) {
            return false;
        }
        if (memcmp(xml + i + 1u, tag, tlen) != 0) {
            continue;
        }
        char after = xml[i + 1u + tlen];
        if (after != '>' && after != ' ' && after != '\t' && after != '\r' && after != '\n' && after != '/') {
            continue;
        }
        for (size_t j = i + 1u + tlen; j < xml_len; j++) {
            if (xml[j] == '>') {
                *out_tag_start = i;
                *out_gt_pos = j;
                return true;
            }
        }
        return false;
    }
    return false;
}

int k93_ml_xml_extract_tag(const char *xml,
                           size_t xml_len,
                           const char *tag,
                           char *out,
                           size_t out_cap) {
    if (!xml || !tag || tag[0] == '\0' || !out || out_cap == 0u) {
        return K93_ML_ERR_INVALID_ARG;
    }
    out[0] = '\0';
    size_t tag_start = 0u;
    size_t gt_pos = 0u;
    if (!k93_ml_xml_find_open_tag(xml, xml_len, 0u, tag, &tag_start, &gt_pos)) {
        return K93_ML_ERR_PROTOCOL;
    }
    /* Self-closing tag <tag/> */
    if (gt_pos > tag_start && xml[gt_pos - 1u] == '/') {
        out[0] = '\0';
        return K93_ML_OK;
    }
    size_t val_start = gt_pos + 1u;
    size_t tlen = strlen(tag);
    /* Look for </tag> */
    if (val_start > xml_len || tlen + 3u > xml_len - val_start) {
        return K93_ML_ERR_PROTOCOL;
    }
    for (size_t i = val_start; i + tlen + 3u <= xml_len; i++) {
        if (xml[i] == '<' && xml[i + 1u] == '/' &&
            memcmp(xml + i + 2u, tag, tlen) == 0 &&
            xml[i + 2u + tlen] == '>') {
            k93_ml_xml_unescape_copy(xml + val_start, i - val_start, out, out_cap);
            return K93_ML_OK;
        }
    }
    return K93_ML_ERR_PROTOCOL;
}

int k93_ml_xml_extract_attr(const char *xml,
                            size_t xml_len,
                            const char *tag,
                            const char *attr,
                            char *out,
                            size_t out_cap) {
    if (!xml || !tag || tag[0] == '\0' || !attr || attr[0] == '\0' || !out || out_cap == 0u) {
        return K93_ML_ERR_INVALID_ARG;
    }
    out[0] = '\0';
    size_t tag_start = 0u;
    size_t gt_pos = 0u;
    if (!k93_ml_xml_find_open_tag(xml, xml_len, 0u, tag, &tag_start, &gt_pos)) {
        return K93_ML_ERR_PROTOCOL;
    }
    size_t alen = strlen(attr);
    size_t pos = tag_start + 1u + strlen(tag);
    while (pos < gt_pos) {
        while (pos < gt_pos && (xml[pos] == ' ' || xml[pos] == '\t' || xml[pos] == '\r' || xml[pos] == '\n')) {
            pos++;
        }
        if (pos + alen + 1u >= gt_pos) {
            break;
        }
        size_t name_start = pos;
        while (pos < gt_pos && xml[pos] != '=' && xml[pos] != ' ' && xml[pos] != '\t' && xml[pos] != '/') {
            pos++;
        }
        size_t name_len = pos - name_start;
        while (pos < gt_pos && (xml[pos] == ' ' || xml[pos] == '\t')) {
            pos++;
        }
        if (pos >= gt_pos || xml[pos] != '=') {
            pos++;
            continue;
        }
        pos++; /* skip '=' */
        while (pos < gt_pos && (xml[pos] == ' ' || xml[pos] == '\t')) {
            pos++;
        }
        if (pos >= gt_pos || (xml[pos] != '"' && xml[pos] != '\'')) {
            break;
        }
        char quote = xml[pos++];
        size_t val_start = pos;
        while (pos < gt_pos && xml[pos] != quote) {
            pos++;
        }
        size_t val_len = pos - val_start;
        if (pos < gt_pos && xml[pos] == quote) {
            pos++;
        }
        if (name_len == alen && memcmp(xml + name_start, attr, alen) == 0) {
            k93_ml_xml_unescape_copy(xml + val_start, val_len, out, out_cap);
            return K93_ML_OK;
        }
    }
    return K93_ML_ERR_PROTOCOL;
}

int k93_ml_parse_serverinfo_xml(const char *xml,
                                size_t xml_len,
                                K93MoonlightServerInfo *out_info) {
    if (!xml || xml_len == 0u || !out_info) {
        return K93_ML_ERR_INVALID_ARG;
    }
    memset(out_info, 0, sizeof(*out_info));

    char tmp[64];
    if (k93_ml_xml_extract_attr(xml, xml_len, "root", "status_code", tmp, sizeof(tmp)) != K93_ML_OK) {
        return K93_ML_ERR_PROTOCOL;
    }
    uint32_t sc = 0u;
    if (k93_ml_parse_u32(tmp, &sc) != K93_ML_OK) {
        return K93_ML_ERR_PROTOCOL;
    }
    out_info->status_code = (int)sc;
    (void)k93_ml_xml_extract_attr(xml, xml_len, "root", "status_message",
                                  out_info->status_message, sizeof(out_info->status_message));

    (void)k93_ml_xml_extract_tag(xml, xml_len, "hostname", out_info->hostname, sizeof(out_info->hostname));
    (void)k93_ml_xml_extract_tag(xml, xml_len, "appversion", out_info->app_version, sizeof(out_info->app_version));
    (void)k93_ml_xml_extract_tag(xml, xml_len, "GfeVersion", out_info->gfe_version, sizeof(out_info->gfe_version));
    (void)k93_ml_xml_extract_tag(xml, xml_len, "uniqueid", out_info->unique_id, sizeof(out_info->unique_id));
    (void)k93_ml_xml_extract_tag(xml, xml_len, "state", out_info->state, sizeof(out_info->state));

    if (k93_ml_xml_extract_tag(xml, xml_len, "HttpsPort", tmp, sizeof(tmp)) == K93_ML_OK) {
        uint32_t v = 0u;
        if (k93_ml_parse_u32(tmp, &v) == K93_ML_OK && v >= 1u && v <= 65535u) {
            out_info->https_port = (uint16_t)v;
        }
    }
    if (k93_ml_xml_extract_tag(xml, xml_len, "ExternalPort", tmp, sizeof(tmp)) == K93_ML_OK) {
        uint32_t v = 0u;
        if (k93_ml_parse_u32(tmp, &v) == K93_ML_OK && v >= 1u && v <= 65535u) {
            out_info->external_port = (uint16_t)v;
        }
    }
    if (k93_ml_xml_extract_tag(xml, xml_len, "currentgame", tmp, sizeof(tmp)) == K93_ML_OK) {
        uint32_t v = 0u;
        if (k93_ml_parse_u32(tmp, &v) == K93_ML_OK) {
            out_info->current_game = v;
        }
    }
    if (k93_ml_xml_extract_tag(xml, xml_len, "PairStatus", tmp, sizeof(tmp)) == K93_ML_OK) {
        out_info->pair_status = (tmp[0] == '1');
    }
    if (k93_ml_xml_extract_tag(xml, xml_len, "ServerCodecModeSupport", tmp, sizeof(tmp)) == K93_ML_OK) {
        uint32_t v = 0u;
        if (k93_ml_parse_u32(tmp, &v) == K93_ML_OK) {
            out_info->server_codec_mode_support = v;
        }
    }
    if (k93_ml_xml_extract_tag(xml, xml_len, "MaxLumaPixelsHEVC", tmp, sizeof(tmp)) == K93_ML_OK) {
        uint32_t v = 0u;
        if (k93_ml_parse_u32(tmp, &v) == K93_ML_OK) {
            out_info->max_luma_pixels_hevc = v;
        }
    }

    /* Derive server generation from appversion major digit (default Gen 7 for Sunshine/Apollo/Vibepollo) */
    uint32_t major = 7u;
    if (out_info->app_version[0] >= '0' && out_info->app_version[0] <= '9') {
        uint32_t parsed = 0u;
        if (k93_ml_parse_u32(out_info->app_version, &parsed) == K93_ML_OK && parsed <= 255u) {
            major = parsed;
        }
    }
    out_info->server_generation = (uint8_t)major;

    /* Detect Vibepollo / Apollo / Foundation-Sunshine virtual display markers */
    if (k93_ml_xml_extract_tag(xml, xml_len, "VirtualDisplay", tmp, sizeof(tmp)) == K93_ML_OK) {
        out_info->supports_virtual_display = (tmp[0] == '1' || tmp[0] == 't' || tmp[0] == 'T');
    } else if (k93_ml_str_contains_ci(xml, xml_len, "vibepollo") ||
               k93_ml_str_contains_ci(xml, xml_len, "apollo") ||
               k93_ml_str_contains_ci(xml, xml_len, "foundation-sunshine")) {
        out_info->supports_virtual_display = true;
    }

    return (out_info->status_code == 200) ? K93_ML_OK : K93_ML_ERR_PROTOCOL;
}

int k93_ml_parse_applist_xml(const char *xml,
                             size_t xml_len,
                             K93MoonlightAppEntry *out_apps,
                             size_t max_apps,
                             size_t *out_count) {
    if (!xml || xml_len == 0u || !out_count) {
        return K93_ML_ERR_INVALID_ARG;
    }
    *out_count = 0u;
    if (max_apps > 0u && !out_apps) {
        return K93_ML_ERR_INVALID_ARG;
    }
    if (max_apps > K93_ML_MAX_APPS) {
        max_apps = K93_ML_MAX_APPS;
    }

    char sc_buf[32];
    if (k93_ml_xml_extract_attr(xml, xml_len, "root", "status_code", sc_buf, sizeof(sc_buf)) != K93_ML_OK) {
        return K93_ML_ERR_PROTOCOL;
    }
    uint32_t sc = 0u;
    if (k93_ml_parse_u32(sc_buf, &sc) != K93_ML_OK || sc != 200u) {
        return K93_ML_ERR_PROTOCOL;
    }

    size_t pos = 0u;
    size_t count = 0u;
    while (pos < xml_len && count < max_apps) {
        size_t open_start = 0u;
        size_t gt_pos = 0u;
        if (!k93_ml_xml_find_open_tag(xml, xml_len, pos, "App", &open_start, &gt_pos)) {
            break;
        }
        size_t inner_start = gt_pos + 1u;
        size_t close_pos = xml_len;
        for (size_t i = inner_start; i + 6u <= xml_len; i++) {
            if (memcmp(xml + i, "</App>", 6u) == 0) {
                close_pos = i;
                break;
            }
        }
        if (close_pos == xml_len) {
            break;
        }
        const char *chunk = xml + inner_start;
        size_t chunk_len = close_pos - inner_start;

        K93MoonlightAppEntry entry;
        memset(&entry, 0, sizeof(entry));
        char id_buf[32];
        char hdr_buf[16];
        if (k93_ml_xml_extract_tag(chunk, chunk_len, "ID", id_buf, sizeof(id_buf)) == K93_ML_OK) {
            uint32_t app_id = 0u;
            if (k93_ml_parse_u32(id_buf, &app_id) == K93_ML_OK) {
                entry.id = app_id;
                (void)k93_ml_xml_extract_tag(chunk, chunk_len, "AppTitle",
                                             entry.title, sizeof(entry.title));
                if (k93_ml_xml_extract_tag(chunk, chunk_len, "IsHdrSupported",
                                           hdr_buf, sizeof(hdr_buf)) == K93_ML_OK) {
                    entry.is_hdr_supported = (hdr_buf[0] == '1');
                }
                out_apps[count++] = entry;
            }
        }
        pos = close_pos + 6u;
    }

    *out_count = count;
    return K93_ML_OK;
}

static void k93_ml_parse_rtsp_session_url(const char *url,
                                          char *out_host,
                                          size_t host_cap,
                                          uint16_t *out_port,
                                          bool *out_encrypted) {
    if (!url || !out_host || host_cap == 0u || !out_port || !out_encrypted) {
        return;
    }
    out_host[0] = '\0';
    *out_port = K93_ML_DEFAULT_RTSP_PORT;
    *out_encrypted = false;

    const char *p = url;
    if (k93_ml_strncasecmp(p, "rtspenc://", 10u) == 0) {
        *out_encrypted = true;
        p += 10u;
    } else if (k93_ml_strncasecmp(p, "rtsp://", 7u) == 0) {
        p += 7u;
    }

    const char *host_start = p;
    const char *host_end = p;
    if (*p == '[') {
        host_start = p + 1;
        host_end = strchr(host_start, ']');
        if (!host_end) {
            return;
        }
        p = host_end + 1;
    } else {
        while (*p != '\0' && *p != ':' && *p != '/') {
            p++;
        }
        host_end = p;
    }

    size_t hlen = (size_t)(host_end - host_start);
    if (hlen > 0u && hlen < host_cap) {
        memcpy(out_host, host_start, hlen);
        out_host[hlen] = '\0';
    }
    if (*p == ':') {
        uint32_t port_val = 0u;
        if (k93_ml_parse_u32(p + 1, &port_val) == K93_ML_OK && port_val >= 1u && port_val <= 65535u) {
            *out_port = (uint16_t)port_val;
        }
    }
}

int k93_ml_parse_launch_xml(const char *xml,
                            size_t xml_len,
                            K93MoonlightLaunchResult *out_res) {
    if (!xml || xml_len == 0u || !out_res) {
        return K93_ML_ERR_INVALID_ARG;
    }
    memset(out_res, 0, sizeof(*out_res));
    out_res->rtsp_port = K93_ML_DEFAULT_RTSP_PORT;

    char tmp[32];
    if (k93_ml_xml_extract_attr(xml, xml_len, "root", "status_code", tmp, sizeof(tmp)) != K93_ML_OK) {
        return K93_ML_ERR_PROTOCOL;
    }
    uint32_t sc = 0u;
    if (k93_ml_parse_u32(tmp, &sc) != K93_ML_OK) {
        return K93_ML_ERR_PROTOCOL;
    }
    out_res->status_code = (int)sc;

    if (k93_ml_xml_extract_tag(xml, xml_len, "gamesession", tmp, sizeof(tmp)) == K93_ML_OK) {
        out_res->game_session = (tmp[0] == '1');
    }
    if (k93_ml_xml_extract_tag(xml, xml_len, "resume", tmp, sizeof(tmp)) == K93_ML_OK) {
        out_res->resume_ok = (tmp[0] == '1');
    }
    if (k93_ml_xml_extract_tag(xml, xml_len, "sessionUrl0",
                               out_res->session_url, sizeof(out_res->session_url)) == K93_ML_OK &&
        out_res->session_url[0] != '\0') {
        k93_ml_parse_rtsp_session_url(out_res->session_url,
                                      out_res->rtsp_host,
                                      sizeof(out_res->rtsp_host),
                                      &out_res->rtsp_port,
                                      &out_res->rtsp_encrypted);
    }

    if (out_res->status_code != 200) {
        return K93_ML_ERR_PROTOCOL;
    }
    if (!out_res->game_session && !out_res->resume_ok) {
        return K93_ML_ERR_PROTOCOL;
    }
    return K93_ML_OK;
}

int k93_ml_parse_pair_xml(const char *xml,
                          size_t xml_len,
                          K93MoonlightPairResponse *out_res) {
    if (!xml || xml_len == 0u || !out_res) {
        return K93_ML_ERR_INVALID_ARG;
    }
    memset(out_res, 0, sizeof(*out_res));

    char tmp[32];
    if (k93_ml_xml_extract_attr(xml, xml_len, "root", "status_code", tmp, sizeof(tmp)) != K93_ML_OK) {
        return K93_ML_ERR_PROTOCOL;
    }
    uint32_t sc = 0u;
    if (k93_ml_parse_u32(tmp, &sc) != K93_ML_OK) {
        return K93_ML_ERR_PROTOCOL;
    }
    out_res->status_code = (int)sc;
    if (k93_ml_xml_extract_tag(xml, xml_len, "paired", tmp, sizeof(tmp)) == K93_ML_OK) {
        out_res->paired = (tmp[0] == '1');
    }
    (void)k93_ml_xml_extract_tag(xml, xml_len, "plaincert",
                                 out_res->plaincert_hex, sizeof(out_res->plaincert_hex));
    (void)k93_ml_xml_extract_tag(xml, xml_len, "challengeresponse",
                                 out_res->challenge_resp_hex, sizeof(out_res->challenge_resp_hex));
    (void)k93_ml_xml_extract_tag(xml, xml_len, "pairingsecret",
                                 out_res->pairing_secret_hex, sizeof(out_res->pairing_secret_hex));

    return (out_res->status_code == 200) ? K93_ML_OK : K93_ML_ERR_AUTH_PAIRING;
}

/* =========================================================================
 * HTTP/HTTPS Path & Request Builders + K93TLSStream/K93HTTPParser Client
 * ========================================================================= */

static void k93_ml_make_uuid(char out[37]) {
    uint8_t b[16];
    if (k93_random_bytes(b, sizeof(b)) != 0) {
        memset(b, 0x42, sizeof(b));
    }
    b[6] = (uint8_t)((b[6] & 0x0Fu) | 0x40u);
    b[8] = (uint8_t)((b[8] & 0x3Fu) | 0x80u);
    (void)snprintf(out, 37u,
                   "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
                   b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
                   b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
}

int k93_ml_build_serverinfo_path(const K93MoonlightIdentity *id,
                                 char *out,
                                 size_t out_cap) {
    if (!id || !out || out_cap == 0u || id->unique_id[0] == '\0') {
        return K93_ML_ERR_INVALID_ARG;
    }
    char uuid[37];
    k93_ml_make_uuid(uuid);
    int n = snprintf(out, out_cap, "/serverinfo?uniqueid=%s&uuid=%s", id->unique_id, uuid);
    if (n < 0 || (size_t)n >= out_cap) {
        return K93_ML_ERR_BUFFER_TOO_SMALL;
    }
    return K93_ML_OK;
}

int k93_ml_build_applist_path(const K93MoonlightIdentity *id,
                              char *out,
                              size_t out_cap) {
    if (!id || !out || out_cap == 0u || id->unique_id[0] == '\0') {
        return K93_ML_ERR_INVALID_ARG;
    }
    char uuid[37];
    k93_ml_make_uuid(uuid);
    int n = snprintf(out, out_cap, "/applist?uniqueid=%s&uuid=%s", id->unique_id, uuid);
    if (n < 0 || (size_t)n >= out_cap) {
        return K93_ML_ERR_BUFFER_TOO_SMALL;
    }
    return K93_ML_OK;
}

int k93_ml_build_launch_path(const K93MoonlightIdentity *id,
                             const K93MoonlightConfig *cfg,
                             uint32_t app_id,
                             bool is_resume,
                             char *out,
                             size_t out_cap) {
    if (!id || !cfg || !out || out_cap == 0u || id->unique_id[0] == '\0') {
        return K93_ML_ERR_INVALID_ARG;
    }
    uint16_t w = (cfg->width >= K93_DESK_MIN_FRAME_WIDTH && cfg->width <= K93_DESK_MAX_FRAME_WIDTH)
                 ? (uint16_t)(cfg->width & (uint16_t)~1u) : K93_DESK_DEFAULT_WIDTH;
    uint16_t h = (cfg->height >= K93_DESK_MIN_FRAME_HEIGHT && cfg->height <= K93_DESK_MAX_FRAME_HEIGHT)
                 ? (uint16_t)(cfg->height & (uint16_t)~1u) : K93_DESK_DEFAULT_HEIGHT;
    uint8_t fps = (cfg->fps >= 45u) ? 60u : 30u;
    uint32_t br = cfg->bitrate_kbps;
    if (br < K93_DESK_MIN_BITRATE_KBPS) {
        br = K93_DESK_DEFAULT_BITRATE_KBPS;
    } else if (br > K93_DESK_MAX_BITRATE_KBPS) {
        br = K93_DESK_MAX_BITRATE_KBPS;
    }

    char rikey_hex[33];
    if (k93_hex_encode(id->rikey, sizeof(id->rikey), rikey_hex, sizeof(rikey_hex)) != 0) {
        return K93_ML_ERR_CRYPTO;
    }
    char uuid[37];
    k93_ml_make_uuid(uuid);

    /*
     * Explicitly specifies width=1024&height=768&fps=30|60&bitrate=...&codec=h264&hdr=0
     * plus virtualDisplay=1 so Vibepollo, Apollo, Foundation-Sunshine, and Wolf spawn
     * a 1:1 1024x768 8-bit SDR H.264 virtual display for the iPad 2 Apple A5 decoder.
     */
    int n = snprintf(out,
                     out_cap,
                     "/%s?uniqueid=%s&uuid=%s&appid=%u"
                     "&mode=%ux%ux%u"
                     "&width=%u&height=%u&fps=%u&bitrate=%u"
                     "&codec=h264&hdr=0&sops=0"
                     "&virtualDisplay=%u&vdd=%u"
                     "&rikey=%s&rikeyid=%u"
                     "&localAudioPlayMode=0&surroundAudioInfo=196610"
                     "&gcmap=0&gcpersist=0&corever=1",
                     is_resume ? "resume" : "launch",
                     id->unique_id,
                     uuid,
                     (unsigned)app_id,
                     (unsigned)w,
                     (unsigned)h,
                     (unsigned)fps,
                     (unsigned)w,
                     (unsigned)h,
                     (unsigned)fps,
                     (unsigned)br,
                     cfg->request_virtual_display ? 1u : 0u,
                     cfg->request_virtual_display ? 1u : 0u,
                     rikey_hex,
                     (unsigned)id->rikeyid);
    k93_ml_secure_zero(rikey_hex, sizeof(rikey_hex));
    if (n < 0 || (size_t)n >= out_cap) {
        return K93_ML_ERR_BUFFER_TOO_SMALL;
    }
    return K93_ML_OK;
}

int k93_ml_build_cancel_path(const K93MoonlightIdentity *id,
                             char *out,
                             size_t out_cap) {
    if (!id || !out || out_cap == 0u || id->unique_id[0] == '\0') {
        return K93_ML_ERR_INVALID_ARG;
    }
    char uuid[37];
    k93_ml_make_uuid(uuid);
    int n = snprintf(out, out_cap, "/cancel?uniqueid=%s&uuid=%s", id->unique_id, uuid);
    if (n < 0 || (size_t)n >= out_cap) {
        return K93_ML_ERR_BUFFER_TOO_SMALL;
    }
    return K93_ML_OK;
}

int k93_ml_build_pair_stage_path(const K93MoonlightIdentity *id,
                                 const char *extra_query,
                                 char *out,
                                 size_t out_cap) {
    if (!id || !extra_query || !out || out_cap == 0u || id->unique_id[0] == '\0') {
        return K93_ML_ERR_INVALID_ARG;
    }
    if (k93_ml_has_ctl_chars(extra_query)) {
        return K93_ML_ERR_INVALID_ARG;
    }
    char uuid[37];
    k93_ml_make_uuid(uuid);
    int n = snprintf(out,
                     out_cap,
                     "/pair?uniqueid=%s&uuid=%s&devicename=K93Desk&updateState=1&%s",
                     id->unique_id,
                     uuid,
                     extra_query);
    if (n < 0 || (size_t)n >= out_cap) {
        return K93_ML_ERR_BUFFER_TOO_SMALL;
    }
    return K93_ML_OK;
}

int k93_ml_build_http_get_request(const char *host,
                                  uint16_t port,
                                  const char *path_and_query,
                                  char *out,
                                  size_t out_cap,
                                  size_t *out_len) {
    if (!host || host[0] == '\0' || !path_and_query || path_and_query[0] != '/' ||
        !out || out_cap == 0u) {
        return K93_ML_ERR_INVALID_ARG;
    }
    if (k93_ml_has_ctl_chars(host) || k93_ml_has_ctl_chars(path_and_query)) {
        return K93_ML_ERR_INVALID_ARG;
    }
    int n = snprintf(out,
                     out_cap,
                     "GET %s HTTP/1.1\r\n"
                     "Host: %s:%u\r\n"
                     "User-Agent: K93Desk/1.0\r\n"
                     "Accept: application/xml, text/xml, */*\r\n"
                     "Connection: close\r\n\r\n",
                     path_and_query,
                     host,
                     (unsigned)port);
    if (n < 0 || (size_t)n >= out_cap) {
        return K93_ML_ERR_BUFFER_TOO_SMALL;
    }
    if (out_len) {
        *out_len = (size_t)n;
    }
    return K93_ML_OK;
}

typedef struct K93MLHTTPBodyCollector {
    char  *buf;
    size_t cap;
    size_t len;
    bool   overflowed;
} K93MLHTTPBodyCollector;

static int k93_ml_http_on_body(const uint8_t *data, size_t len, void *ctx) {
    K93MLHTTPBodyCollector *c = (K93MLHTTPBodyCollector *)ctx;
    if (!c) {
        return -1;
    }
    if (len == 0u) {
        return 0;
    }
    size_t new_len = 0u;
    if (k93_ml_add_overflow(c->len, len, &new_len) || new_len >= c->cap) {
        c->overflowed = true;
        return -1;
    }
    memcpy(c->buf + c->len, data, len);
    c->len = new_len;
    c->buf[c->len] = '\0';
    return 0;
}

typedef struct K93MLTLSFPContext {
    const char *expected_fp;
    bool        allow_tofu;
    bool        ca_verified;
    char       *out_fp_hex;
} K93MLTLSFPContext;

int k93_ml_check_tls_pin_policy(const char *expected_fp,
                                bool allow_tofu,
                                bool ca_verified,
                                const char *peer_fp_hex) {
    if (!peer_fp_hex) {
        return -1;
    }
    if (expected_fp && expected_fp[0] != '\0') {
        size_t elen = strlen(expected_fp);
        if (elen != 64u) {
            return -1;
        }
        uint8_t want_raw[32];
        uint8_t got_raw[32];
        size_t wlen = 0u;
        size_t glen = 0u;
        if (k93_hex_decode(expected_fp, elen, want_raw, sizeof(want_raw), &wlen) != 0 ||
            k93_hex_decode(peer_fp_hex, 64u, got_raw, sizeof(got_raw), &glen) != 0 ||
            wlen != 32u || glen != 32u) {
            return -1;
        }
        return (k93_ct_memcmp(want_raw, got_raw, 32u) == 0) ? 0 : -1;
    }
    return (allow_tofu || ca_verified) ? 0 : -1;
}

static int k93_ml_tls_fp_callback(const uint8_t sha256[32],
                                  const char sha256_hex[65],
                                  void *user_ctx) {
    (void)sha256;
    K93MLTLSFPContext *fctx = (K93MLTLSFPContext *)user_ctx;
    if (!fctx || !sha256_hex) {
        return -1;
    }
    if (fctx->out_fp_hex) {
        memcpy(fctx->out_fp_hex, sha256_hex, 65u);
    }
    return k93_ml_check_tls_pin_policy(fctx->expected_fp,
                                       fctx->allow_tofu,
                                       fctx->ca_verified,
                                       sha256_hex);
}

int k93_ml_http_get(const K93MoonlightEndpoint *ep,
                    bool use_https,
                    const char *path_and_query,
                    uint32_t timeout_ms,
                    int *out_http_status,
                    char *out_body,
                    size_t out_body_cap,
                    size_t *out_body_len,
                    char out_peer_fp_hex[65]) {
    if (!ep || ep->host[0] == '\0' || !path_and_query || !out_body || out_body_cap < 2u) {
        return K93_ML_ERR_INVALID_ARG;
    }
    out_body[0] = '\0';
    if (out_body_len) {
        *out_body_len = 0u;
    }
    if (out_http_status) {
        *out_http_status = 0;
    }
    if (out_peer_fp_hex) {
        out_peer_fp_hex[0] = '\0';
    }

    uint16_t port = use_https ? ep->https_port : ep->http_port;
    if (port == 0u) {
        port = use_https ? K93_ML_DEFAULT_HTTPS_PORT : K93_ML_DEFAULT_HTTP_PORT;
    }

    size_t req_cap = strlen(path_and_query) + strlen(ep->host) + 256u;
    if (req_cap > 8192u) {
        return K93_ML_ERR_BUFFER_TOO_SMALL;
    }
    char *req_buf = (char *)malloc(req_cap);
    if (!req_buf) {
        return K93_ML_ERR_OOM;
    }
    size_t req_len = 0u;
    int rc = k93_ml_build_http_get_request(ep->host, port, path_and_query, req_buf, req_cap, &req_len);
    if (rc != K93_ML_OK) {
        k93_ml_secure_zero(req_buf, req_cap);
        free(req_buf);
        return rc;
    }

    K93TLSStreamConfig tcfg;
    k93_tls_config_init(&tcfg, use_https);
    tcfg.timeout_ms = (timeout_ms > 0u) ? timeout_ms : K93_ML_DEFAULT_IO_TIMEOUT_MS;
    K93MLTLSFPContext fp_ctx;
    fp_ctx.expected_fp = ep->cert_fingerprint_sha256;
    fp_ctx.allow_tofu = ep->tls_allow_tofu;
    fp_ctx.ca_verified = false;
    fp_ctx.out_fp_hex = out_peer_fp_hex;
    if (use_https) {
        /* Sunshine/Apollo/Vibepollo use self-signed host certs pinned via TOFU or explicit SHA-256 */
        tcfg.allow_self_signed = (ep->tls_allow_tofu || ep->cert_fingerprint_sha256[0] != '\0');
        fp_ctx.ca_verified = !tcfg.allow_self_signed;
        tcfg.fingerprint_cb = k93_ml_tls_fp_callback;
        tcfg.fingerprint_ctx = &fp_ctx;
    }

    K93TLSStream *stream = NULL;
    int s_rc = k93_stream_connect(ep->host, port, &tcfg, &stream);
    if (s_rc != K93_STREAM_OK || !stream) {
        k93_ml_secure_zero(req_buf, req_cap);
        free(req_buf);
        if (s_rc == K93_STREAM_ERR_TLS_PIN || s_rc == K93_STREAM_ERR_TLS_VERIFY ||
            s_rc == K93_STREAM_ERR_TLS_HANDSHAKE || s_rc == K93_STREAM_ERR_TLS_INIT) {
            return K93_ML_ERR_TLS;
        }
        if (s_rc == K93_STREAM_ERR_TIMEOUT) {
            return K93_ML_ERR_TIMEOUT;
        }
        return K93_ML_ERR_NETWORK;
    }

    s_rc = k93_stream_write_all(stream, req_buf, req_len);
    k93_ml_secure_zero(req_buf, req_cap);
    free(req_buf);
    if (s_rc != K93_STREAM_OK) {
        k93_stream_close(stream);
        return (s_rc == K93_STREAM_ERR_TIMEOUT) ? K93_ML_ERR_TIMEOUT : K93_ML_ERR_NETWORK;
    }

    K93MLHTTPBodyCollector collector;
    collector.buf = out_body;
    collector.cap = (out_body_cap > K93_ML_MAX_HTTP_BODY_BYTES)
                    ? K93_ML_MAX_HTTP_BODY_BYTES : out_body_cap;
    collector.len = 0u;
    collector.overflowed = false;

    K93HTTPParser parser;
    k93_http_parser_init(&parser, false, k93_ml_http_on_body, &collector);
    k93_http_parser_set_limits(&parser, K93_HTTP_DEFAULT_MAX_HDR_BYTES, collector.cap);

    uint8_t io_buf[2048];
    int status = K93_ML_ERR_PROTOCOL;
    for (;;) {
        ssize_t nread = k93_stream_read(stream, io_buf, sizeof(io_buf));
        if (nread < 0) {
            status = (nread == K93_STREAM_ERR_TIMEOUT) ? K93_ML_ERR_TIMEOUT : K93_ML_ERR_NETWORK;
            break;
        }
        if (nread == 0) {
            int fin = k93_http_parser_finish_eof(&parser);
            status = (fin == K93_HTTP_OK) ? K93_ML_OK : K93_ML_ERR_PROTOCOL;
            break;
        }
        size_t consumed = 0u;
        int prc = k93_http_parser_feed(&parser, io_buf, (size_t)nread, &consumed);
        if (prc == K93_HTTP_OK) {
            status = K93_ML_OK;
            break;
        }
        if (prc != K93_HTTP_INCOMPLETE) {
            status = collector.overflowed ? K93_ML_ERR_BUFFER_TOO_SMALL : K93_ML_ERR_PROTOCOL;
            break;
        }
    }

    if (out_http_status) {
        *out_http_status = parser.msg.status_code;
    }
    if (out_body_len) {
        *out_body_len = collector.len;
    }

    k93_ml_secure_zero(io_buf, sizeof(io_buf));
    k93_http_parser_free(&parser);
    k93_stream_close(stream);
    return status;
}

/* =========================================================================
 * RTSP Session Negotiation (H.264 8-bit SDR Forced, HEVC/AV1 Disabled)
 * ========================================================================= */

int k93_ml_rtsp_build_options(const char *host,
                              uint16_t port,
                              uint32_t cseq,
                              char *out,
                              size_t out_cap,
                              size_t *out_len) {
    if (!host || host[0] == '\0' || !out || out_cap == 0u || k93_ml_has_ctl_chars(host)) {
        return K93_ML_ERR_INVALID_ARG;
    }
    int n = snprintf(out,
                     out_cap,
                     "OPTIONS rtsp://%s:%u RTSP/1.0\r\n"
                     "CSeq: %u\r\n"
                     "X-GS-ClientVersion: 14\r\n"
                     "Host: %s\r\n\r\n",
                     host,
                     (unsigned)port,
                     (unsigned)cseq,
                     host);
    if (n < 0 || (size_t)n >= out_cap) {
        return K93_ML_ERR_BUFFER_TOO_SMALL;
    }
    if (out_len) {
        *out_len = (size_t)n;
    }
    return K93_ML_OK;
}

int k93_ml_rtsp_build_describe(const char *host,
                               uint16_t port,
                               uint32_t cseq,
                               char *out,
                               size_t out_cap,
                               size_t *out_len) {
    if (!host || host[0] == '\0' || !out || out_cap == 0u || k93_ml_has_ctl_chars(host)) {
        return K93_ML_ERR_INVALID_ARG;
    }
    int n = snprintf(out,
                     out_cap,
                     "DESCRIBE rtsp://%s:%u RTSP/1.0\r\n"
                     "CSeq: %u\r\n"
                     "X-GS-ClientVersion: 14\r\n"
                     "Host: %s\r\n"
                     "Accept: application/sdp\r\n"
                     "If-Modified-Since: Thu, 01 Jan 1970 00:00:00 GMT\r\n\r\n",
                     host,
                     (unsigned)port,
                     (unsigned)cseq,
                     host);
    if (n < 0 || (size_t)n >= out_cap) {
        return K93_ML_ERR_BUFFER_TOO_SMALL;
    }
    if (out_len) {
        *out_len = (size_t)n;
    }
    return K93_ML_OK;
}

int k93_ml_rtsp_build_setup(const char *stream_id,
                            uint32_t cseq,
                            const char *session_id,
                            uint16_t client_port,
                            char *out,
                            size_t out_cap,
                            size_t *out_len) {
    if (!stream_id || stream_id[0] == '\0' || !out || out_cap == 0u ||
        k93_ml_has_ctl_chars(stream_id)) {
        return K93_ML_ERR_INVALID_ARG;
    }
    if (session_id && k93_ml_has_ctl_chars(session_id)) {
        return K93_ML_ERR_INVALID_ARG;
    }
    uint16_t port_hi = (client_port < 65535u) ? (uint16_t)(client_port + 1u) : client_port;
    int n;
    if (session_id && session_id[0] != '\0') {
        n = snprintf(out,
                     out_cap,
                     "SETUP streamid=%s RTSP/1.0\r\n"
                     "CSeq: %u\r\n"
                     "X-GS-ClientVersion: 14\r\n"
                     "Session: %s\r\n"
                     "Transport: unicast;X-GS-ClientPort=%u-%u\r\n"
                     "If-Modified-Since: Thu, 01 Jan 1970 00:00:00 GMT\r\n\r\n",
                     stream_id,
                     (unsigned)cseq,
                     session_id,
                     (unsigned)client_port,
                     (unsigned)port_hi);
    } else {
        n = snprintf(out,
                     out_cap,
                     "SETUP streamid=%s RTSP/1.0\r\n"
                     "CSeq: %u\r\n"
                     "X-GS-ClientVersion: 14\r\n"
                     "Transport: unicast;X-GS-ClientPort=%u-%u\r\n"
                     "If-Modified-Since: Thu, 01 Jan 1970 00:00:00 GMT\r\n\r\n",
                     stream_id,
                     (unsigned)cseq,
                     (unsigned)client_port,
                     (unsigned)port_hi);
    }
    if (n < 0 || (size_t)n >= out_cap) {
        return K93_ML_ERR_BUFFER_TOO_SMALL;
    }
    if (out_len) {
        *out_len = (size_t)n;
    }
    return K93_ML_OK;
}

int k93_ml_rtsp_build_announce_sdp(const K93MoonlightConfig *cfg,
                                   char *out,
                                   size_t out_cap,
                                   size_t *out_len) {
    if (!cfg || !out || out_cap == 0u) {
        return K93_ML_ERR_INVALID_ARG;
    }
    uint16_t w = (cfg->width >= K93_DESK_MIN_FRAME_WIDTH && cfg->width <= K93_DESK_MAX_FRAME_WIDTH)
                 ? (uint16_t)(cfg->width & (uint16_t)~1u) : K93_DESK_DEFAULT_WIDTH;
    uint16_t h = (cfg->height >= K93_DESK_MIN_FRAME_HEIGHT && cfg->height <= K93_DESK_MAX_FRAME_HEIGHT)
                 ? (uint16_t)(cfg->height & (uint16_t)~1u) : K93_DESK_DEFAULT_HEIGHT;
    uint8_t fps = (cfg->fps >= 45u) ? 60u : 30u;
    uint32_t br = cfg->bitrate_kbps;
    if (br < K93_DESK_MIN_BITRATE_KBPS) {
        br = K93_DESK_DEFAULT_BITRATE_KBPS;
    } else if (br > K93_DESK_MAX_BITRATE_KBPS) {
        br = K93_DESK_MAX_BITRATE_KBPS;
    }
    uint16_t pkt_sz = cfg->packet_size;
    if (pkt_sz < K93_ML_MIN_PACKET_SIZE || pkt_sz > K93_ML_MAX_PACKET_SIZE) {
        pkt_sz = K93_ML_DEFAULT_PACKET_SIZE;
    }

    /*
     * Strictly enforces H.264 8-bit SDR 4:2:0 for Apple A5 VideoToolbox:
     *   bitStreamFormat:0      (H.264; never 1=HEVC or 2=AV1)
     *   dynamicRangeMode:0     (8-bit SDR; HDR disabled)
     *   chromaSamplingType:0   (4:2:0)
     *   clientSupportHevc:0    (HEVC explicitly disabled)
     *   clientSupportAv1:0     (AV1 explicitly disabled)
     */
    int n = snprintf(out,
                     out_cap,
                     "v=0\r\n"
                     "o=android 0 14 IN IPv4 0.0.0.0\r\n"
                     "s=NVIDIA Streaming Client\r\n"
                     "a=x-nv-video[0].clientViewportWd:%u\r\n"
                     "a=x-nv-video[0].clientViewportHt:%u\r\n"
                     "a=x-nv-video[0].maxFPS:%u\r\n"
                     "a=x-nv-video[0].packetSize:%u\r\n"
                     "a=x-nv-video[0].rateControlMode:4\r\n"
                     "a=x-nv-video[0].timeoutLengthMs:7000\r\n"
                     "a=x-nv-video[0].framesWithInvalidRefThreshold:0\r\n"
                     "a=x-nv-video[0].initialBitrateKbps:%u\r\n"
                     "a=x-nv-video[0].initialPeakBitrateKbps:%u\r\n"
                     "a=x-nv-vqos[0].bw.minimumBitrateKbps:%u\r\n"
                     "a=x-nv-vqos[0].bw.maximumBitrateKbps:%u\r\n"
                     "a=x-nv-vqos[0].fec.enable:1\r\n"
                     "a=x-nv-vqos[0].fec.minRequiredFecPackets:2\r\n"
                     "a=x-nv-vqos[0].videoQualityScoreUpdateTime:5000\r\n"
                     "a=x-nv-vqos[0].qosTrafficType:5\r\n"
                     "a=x-nv-aqos.qosTrafficType:4\r\n"
                     "a=x-nv-video[0].videoEncoderSlicesPerFrame:1\r\n"
                     "a=x-nv-vqos[0].bitStreamFormat:0\r\n"
                     "a=x-nv-video[0].dynamicRangeMode:0\r\n"
                     "a=x-nv-video[0].chromaSamplingType:0\r\n"
                     "a=x-nv-video[0].encoderCscMode:0\r\n"
                     "a=x-nv-clientSupportHevc:0\r\n"
                     "a=x-nv-clientSupportAv1:0\r\n"
                     "a=x-ml-video.configuredBitrateKbps:%u\r\n"
                     "a=x-ml-general.featureFlags:135\r\n"
                     "a=x-nv-audio.surround.numChannels:2\r\n"
                     "a=x-nv-audio.surround.channelMask:3\r\n"
                     "a=x-nv-audio.surround.enable:0\r\n"
                     "a=x-nv-audio.surround.AudioQuality:0\r\n"
                     "a=x-nv-audio.surround.packetDuration:5\r\n"
                     "t=0 0\r\n"
                     "m=video 47996  \r\n",
                     (unsigned)w,
                     (unsigned)h,
                     (unsigned)fps,
                     (unsigned)pkt_sz,
                     (unsigned)br,
                     (unsigned)br,
                     (unsigned)K93_DESK_MIN_BITRATE_KBPS,
                     (unsigned)br,
                     (unsigned)br);
    if (n < 0 || (size_t)n >= out_cap) {
        return K93_ML_ERR_BUFFER_TOO_SMALL;
    }
    if (out_len) {
        *out_len = (size_t)n;
    }
    return K93_ML_OK;
}

int k93_ml_rtsp_build_announce(const K93MoonlightConfig *cfg,
                               uint32_t cseq,
                               const char *session_id,
                               char *out,
                               size_t out_cap,
                               size_t *out_len) {
    if (!cfg || !out || out_cap == 0u) {
        return K93_ML_ERR_INVALID_ARG;
    }
    if (session_id && k93_ml_has_ctl_chars(session_id)) {
        return K93_ML_ERR_INVALID_ARG;
    }
    char sdp[2048];
    size_t sdp_len = 0u;
    int rc = k93_ml_rtsp_build_announce_sdp(cfg, sdp, sizeof(sdp), &sdp_len);
    if (rc != K93_ML_OK) {
        return rc;
    }
    int n;
    if (session_id && session_id[0] != '\0') {
        n = snprintf(out,
                     out_cap,
                     "ANNOUNCE streamid=control/13/0 RTSP/1.0\r\n"
                     "CSeq: %u\r\n"
                     "X-GS-ClientVersion: 14\r\n"
                     "Session: %s\r\n"
                     "Content-Type: application/sdp\r\n"
                     "Content-Length: %u\r\n\r\n%s",
                     (unsigned)cseq,
                     session_id,
                     (unsigned)sdp_len,
                     sdp);
    } else {
        n = snprintf(out,
                     out_cap,
                     "ANNOUNCE streamid=control/13/0 RTSP/1.0\r\n"
                     "CSeq: %u\r\n"
                     "X-GS-ClientVersion: 14\r\n"
                     "Content-Type: application/sdp\r\n"
                     "Content-Length: %u\r\n\r\n%s",
                     (unsigned)cseq,
                     (unsigned)sdp_len,
                     sdp);
    }
    if (n < 0 || (size_t)n >= out_cap) {
        return K93_ML_ERR_BUFFER_TOO_SMALL;
    }
    if (out_len) {
        *out_len = (size_t)n;
    }
    return K93_ML_OK;
}

int k93_ml_rtsp_build_play(uint32_t cseq,
                           const char *session_id,
                           char *out,
                           size_t out_cap,
                           size_t *out_len) {
    if (!out || out_cap == 0u) {
        return K93_ML_ERR_INVALID_ARG;
    }
    if (session_id && k93_ml_has_ctl_chars(session_id)) {
        return K93_ML_ERR_INVALID_ARG;
    }
    int n;
    if (session_id && session_id[0] != '\0') {
        n = snprintf(out,
                     out_cap,
                     "PLAY / RTSP/1.0\r\n"
                     "CSeq: %u\r\n"
                     "X-GS-ClientVersion: 14\r\n"
                     "Session: %s\r\n\r\n",
                     (unsigned)cseq,
                     session_id);
    } else {
        n = snprintf(out,
                     out_cap,
                     "PLAY / RTSP/1.0\r\n"
                     "CSeq: %u\r\n"
                     "X-GS-ClientVersion: 14\r\n\r\n",
                     (unsigned)cseq);
    }
    if (n < 0 || (size_t)n >= out_cap) {
        return K93_ML_ERR_BUFFER_TOO_SMALL;
    }
    if (out_len) {
        *out_len = (size_t)n;
    }
    return K93_ML_OK;
}

static void k93_ml_rtsp_parse_sdp_body(K93MoonlightRTSPResponse *resp) {
    const char *p = resp->body;
    const char *end = resp->body + resp->body_len;
    while (p < end) {
        const char *line_end = p;
        while (line_end < end && *line_end != '\r' && *line_end != '\n') {
            line_end++;
        }
        size_t llen = (size_t)(line_end - p);
        if (llen > 0u) {
            if (llen > 8u && memcmp(p, "m=video ", 8u) == 0) {
                uint32_t v = 0u;
                if (k93_ml_parse_u32(p + 8, &v) == K93_ML_OK && v >= 1u && v <= 65535u) {
                    resp->video_port = (uint16_t)v;
                }
            } else if (llen > 8u && memcmp(p, "m=audio ", 8u) == 0) {
                uint32_t v = 0u;
                if (k93_ml_parse_u32(p + 8, &v) == K93_ML_OK && v >= 1u && v <= 65535u) {
                    resp->audio_port = (uint16_t)v;
                }
            } else if (llen > 27u && k93_ml_strncasecmp(p, "a=x-ss-general.featureFlags:", 28u) == 0) {
                uint32_t v = 0u;
                if (k93_ml_parse_u32(p + 28, &v) == K93_ML_OK) {
                    resp->server_feature_flags = v;
                }
            } else if (k93_ml_str_contains_ci(p, llen, "bitStreamFormat:1") ||
                       k93_ml_str_contains_ci(p, llen, "bitStreamFormat:2") ||
                       k93_ml_str_contains_ci(p, llen, "codec:hevc") ||
                       k93_ml_str_contains_ci(p, llen, "codec:av1")) {
                resp->server_forces_non_h264 = true;
            }
        }
        p = line_end;
        while (p < end && (*p == '\r' || *p == '\n')) {
            p++;
        }
    }
}

int k93_ml_rtsp_parse_response(const uint8_t *buf,
                               size_t len,
                               K93MoonlightRTSPResponse *out_resp,
                               size_t *out_consumed) {
    if (!buf || len == 0u || !out_resp) {
        return K93_ML_ERR_INVALID_ARG;
    }
    if (len > K93_ML_MAX_RTSP_MSG_BYTES) {
        return K93_ML_ERR_OVERFLOW;
    }
    memset(out_resp, 0, sizeof(*out_resp));

    /* Find header terminator "\r\n\r\n" */
    size_t hdr_end = 0u;
    bool found_end = false;
    for (size_t i = 0u; i + 4u <= len; i++) {
        if (buf[i] == '\r' && buf[i + 1u] == '\n' &&
            buf[i + 2u] == '\r' && buf[i + 3u] == '\n') {
            hdr_end = i;
            found_end = true;
            break;
        }
    }
    if (!found_end) {
        return K93_ML_ERR_TIMEOUT; /* incomplete */
    }
    size_t body_start = hdr_end + 4u;

    /* Status line: "RTSP/1.0 <3-digit code> ..." */
    if (hdr_end < 12u || k93_ml_strncasecmp((const char *)buf, "RTSP/1.", 7u) != 0) {
        return K93_ML_ERR_PROTOCOL;
    }
    size_t sp = 0u;
    while (sp < hdr_end && buf[sp] != ' ' && buf[sp] != '\r') {
        sp++;
    }
    while (sp < hdr_end && buf[sp] == ' ') {
        sp++;
    }
    if (sp + 3u > hdr_end) {
        return K93_ML_ERR_PROTOCOL;
    }
    char code_str[4] = { (char)buf[sp], (char)buf[sp + 1u], (char)buf[sp + 2u], '\0' };
    uint32_t sc = 0u;
    if (k93_ml_parse_u32(code_str, &sc) != K93_ML_OK || sc < 100u || sc > 599u) {
        return K93_ML_ERR_PROTOCOL;
    }
    out_resp->status_code = (int)sc;

    /* Advance past status line */
    size_t pos = 0u;
    while (pos < hdr_end && buf[pos] != '\n') {
        pos++;
    }
    if (pos < hdr_end && buf[pos] == '\n') {
        pos++;
    }

    /* Parse header lines */
    while (pos < hdr_end) {
        size_t line_start = pos;
        while (pos < hdr_end && buf[pos] != '\r' && buf[pos] != '\n') {
            pos++;
        }
        size_t line_len = pos - line_start;
        while (pos < hdr_end && (buf[pos] == '\r' || buf[pos] == '\n')) {
            pos++;
        }
        if (line_len == 0u) {
            continue;
        }
        const char *line = (const char *)(buf + line_start);
        const char *colon = (const char *)memchr(line, ':', line_len);
        if (!colon) {
            continue;
        }
        size_t nlen = (size_t)(colon - line);
        const char *val = colon + 1;
        size_t vlen = line_len - nlen - 1u;
        while (vlen > 0u && (*val == ' ' || *val == '\t')) {
            val++;
            vlen--;
        }
        while (vlen > 0u && (val[vlen - 1u] == ' ' || val[vlen - 1u] == '\t')) {
            vlen--;
        }

        char vbuf[256];
        size_t copy_len = (vlen >= sizeof(vbuf)) ? (sizeof(vbuf) - 1u) : vlen;
        memcpy(vbuf, val, copy_len);
        vbuf[copy_len] = '\0';

        if (nlen == 4u && k93_ml_strncasecmp(line, "CSeq", 4u) == 0) {
            uint32_t v = 0u;
            if (k93_ml_parse_u32(vbuf, &v) == K93_ML_OK) {
                out_resp->cseq = v;
            }
        } else if (nlen == 14u && k93_ml_strncasecmp(line, "Content-Length", 14u) == 0) {
            uint32_t v = 0u;
            if (k93_ml_parse_u32(vbuf, &v) != K93_ML_OK || v > sizeof(out_resp->body) - 1u) {
                return K93_ML_ERR_OVERFLOW;
            }
            out_resp->content_length = (size_t)v;
        } else if (nlen == 7u && k93_ml_strncasecmp(line, "Session", 7u) == 0) {
            /* Strip optional ";timeout=..." suffix */
            char *semi = strchr(vbuf, ';');
            if (semi) {
                *semi = '\0';
            }
            (void)k93_ml_copy_cstr(out_resp->session_id, sizeof(out_resp->session_id), vbuf);
        } else if (nlen == 17u && k93_ml_strncasecmp(line, "X-SS-Ping-Payload", 17u) == 0) {
            (void)k93_ml_copy_cstr(out_resp->ping_payload, sizeof(out_resp->ping_payload), vbuf);
        } else if (nlen == 9u && k93_ml_strncasecmp(line, "Transport", 9u) == 0) {
            const char *sp_tok = strstr(vbuf, "server_port=");
            if (sp_tok) {
                uint32_t port_v = 0u;
                if (k93_ml_parse_u32(sp_tok + 12, &port_v) == K93_ML_OK &&
                    port_v >= 1u && port_v <= 65535u) {
                    out_resp->server_port = (uint16_t)port_v;
                }
            }
        }
    }

    size_t total_needed = 0u;
    if (k93_ml_add_overflow(body_start, out_resp->content_length, &total_needed)) {
        return K93_ML_ERR_OVERFLOW;
    }
    if (total_needed > len) {
        return K93_ML_ERR_TIMEOUT; /* wait for remaining body bytes */
    }
    if (out_resp->content_length > 0u) {
        memcpy(out_resp->body, buf + body_start, out_resp->content_length);
        out_resp->body[out_resp->content_length] = '\0';
        out_resp->body_len = out_resp->content_length;
        k93_ml_rtsp_parse_sdp_body(out_resp);
    }
    if (out_consumed) {
        *out_consumed = total_needed;
    }
    return K93_ML_OK;
}

/* =========================================================================
 * UDP RTP H.264 Depacketizer + Reorder Ring + XOR FEC + K93FrameRing
 * ========================================================================= */

struct K93MoonlightReorderSlot {
    bool     occupied;
    bool     is_nv_packet;
    uint16_t seq;
    uint16_t len;
    uint64_t recv_time_us;
    uint8_t  data[K93_ML_MAX_RTP_PACKET_BYTES];
};

typedef struct K93MLFECHistorySlot {
    bool     valid;
    bool     is_nv_packet;
    uint16_t seq;
    uint16_t len;
    uint8_t  data[K93_ML_MAX_RTP_PACKET_BYTES];
} K93MLFECHistorySlot;

struct K93MoonlightFECBlock {
    K93MLFECHistorySlot history[K93_ML_FEC_HISTORY_SLOTS];
};

static int16_t k93_ml_seq_diff(uint16_t a, uint16_t b) {
    return (int16_t)(a - b);
}

static int k93_ml_frame_append(K93MoonlightDepacketizer *dp,
                               const uint8_t *src,
                               size_t len) {
    if (len == 0u) {
        return K93_ML_OK;
    }
    size_t new_len = 0u;
    if (k93_ml_add_overflow(dp->frame_len, len, &new_len) || new_len > dp->frame_cap) {
        dp->frame_corrupted = true;
        return K93_ML_ERR_OVERFLOW;
    }
    memcpy(dp->frame_buf + dp->frame_len, src, len);
    dp->frame_len = new_len;
    return K93_ML_OK;
}

static int k93_ml_frame_append_start_code(K93MoonlightDepacketizer *dp) {
    static const uint8_t sc[4] = { 0x00u, 0x00u, 0x00u, 0x01u };
    return k93_ml_frame_append(dp, sc, sizeof(sc));
}

static void k93_ml_mark_loss_and_trigger_idr(K93MoonlightDepacketizer *dp) {
    dp->frame_corrupted = true;
    dp->in_fu_a = false;
    dp->frame_len = 0u;
    dp->frame_has_vcl = false;
    dp->frame_is_keyframe = false;
    if (!dp->awaiting_idr) {
        dp->awaiting_idr = true;
        dp->idr_request_needed = true;
        dp->idr_recovery_triggers++;
    } else {
        dp->idr_request_needed = true;
    }
}

static void k93_ml_finalize_frame(K93MoonlightDepacketizer *dp, uint64_t pts_us) {
    if (dp->frame_len == 0u || dp->frame_corrupted) {
        if (dp->frame_corrupted) {
            dp->packets_dropped++;
        }
        dp->frame_len = 0u;
        dp->frame_has_vcl = false;
        dp->frame_is_keyframe = false;
        dp->frame_corrupted = false;
        dp->in_fu_a = false;
        return;
    }

    /* Scan Annex-B NALUs to cache SPS/PPS and detect IDR keyframes */
    K93H264AnnexBIter it;
    K93H264NALUnit nal;
    bool has_sps = false;
    bool has_pps = false;
    bool has_idr = false;
    bool has_vcl = false;

    k93_h264_annexb_iter_init(&it, dp->frame_buf, dp->frame_len);
    while (k93_h264_annexb_next(&it, &nal)) {
        if (k93_h264_is_sps(nal.nal_type)) {
            has_sps = true;
            if (nal.size <= sizeof(dp->sps)) {
                memcpy(dp->sps, nal.data, nal.size);
                dp->sps_len = nal.size;
            }
        } else if (k93_h264_is_pps(nal.nal_type)) {
            has_pps = true;
            if (nal.size <= sizeof(dp->pps)) {
                memcpy(dp->pps, nal.data, nal.size);
                dp->pps_len = nal.size;
            }
        } else if (k93_h264_is_idr(nal.nal_type)) {
            has_idr = true;
            has_vcl = true;
        } else if (k93_h264_is_vcl(nal.nal_type)) {
            has_vcl = true;
        }
    }

    /* While awaiting IDR after packet loss, drop non-IDR P-frames to protect A5 VideoToolbox */
    if (dp->awaiting_idr) {
        if (!has_idr) {
            dp->packets_dropped++;
            dp->frame_len = 0u;
            dp->frame_has_vcl = false;
            dp->frame_is_keyframe = false;
            dp->in_fu_a = false;
            return;
        }
        dp->awaiting_idr = false;
    }

    /* Only emit frames that carry VCL video data or SPS+PPS configuration */
    if (!has_vcl && !(has_sps && has_pps)) {
        dp->frame_len = 0u;
        dp->in_fu_a = false;
        return;
    }

    /* Prepend cached SPS+PPS before IDR frames if omitted by host */
    const uint8_t *emit_annexb = dp->frame_buf;
    size_t emit_annexb_len = dp->frame_len;
    bool prepend_spsp = (has_idr && (!has_sps || !has_pps) &&
                         dp->sps_len > 0u && dp->pps_len > 0u);
    if (prepend_spsp) {
        size_t prefix_len = 4u + dp->sps_len + 4u + dp->pps_len;
        size_t combined = 0u;
        if (!k93_ml_add_overflow(prefix_len, dp->frame_len, &combined) &&
            combined <= dp->avcc_scratch_cap) {
            static const uint8_t sc[4] = { 0x00u, 0x00u, 0x00u, 0x01u };
            size_t off = 0u;
            memcpy(dp->avcc_scratch + off, sc, 4u); off += 4u;
            memcpy(dp->avcc_scratch + off, dp->sps, dp->sps_len); off += dp->sps_len;
            memcpy(dp->avcc_scratch + off, sc, 4u); off += 4u;
            memcpy(dp->avcc_scratch + off, dp->pps, dp->pps_len); off += dp->pps_len;
            memcpy(dp->avcc_scratch + off, dp->frame_buf, dp->frame_len); off += dp->frame_len;
            emit_annexb = dp->avcc_scratch;
            emit_annexb_len = off;
            has_sps = true;
            has_pps = true;
        }
    }

    uint32_t ring_flags = K93_FRAME_FLAG_NONE;
    if (has_idr) {
        ring_flags |= K93_FRAME_FLAG_KEYFRAME;
    }
    if (has_sps || has_pps) {
        ring_flags |= K93_FRAME_FLAG_SPS_PPS;
    }

    const uint8_t *push_ptr = emit_annexb;
    size_t push_len = emit_annexb_len;

    if (dp->output_format == K93_DESK_VIDEO_H264_AVCC) {
        /* Convert Annex-B to 4-byte length-prefixed AVCC */
        if (emit_annexb == dp->avcc_scratch) {
            /* Copy back into frame_buf if fits so avcc_scratch can be output destination */
            if (emit_annexb_len <= dp->frame_cap) {
                memcpy(dp->frame_buf, dp->avcc_scratch, emit_annexb_len);
                emit_annexb = dp->frame_buf;
            }
        }
        size_t avcc_len = 0u;
        if (emit_annexb != dp->avcc_scratch &&
            k93_h264_annexb_to_avcc(emit_annexb,
                                    emit_annexb_len,
                                    dp->avcc_scratch,
                                    dp->avcc_scratch_cap,
                                    &avcc_len) == 0 &&
            avcc_len > 0u) {
            push_ptr = dp->avcc_scratch;
            push_len = avcc_len;
        } else {
            dp->frame_len = 0u;
            dp->in_fu_a = false;
            return;
        }
    }

    uint64_t seq_out = 0u;
    if (k93_frame_ring_push(&dp->frame_ring,
                            push_ptr,
                            push_len,
                            pts_us,
                            ring_flags,
                            &seq_out) == 0) {
        dp->frame_index++;
        dp->frames_assembled++;
        if (has_idr) {
            dp->keyframes_assembled++;
        }
    }

    dp->frame_len = 0u;
    dp->frame_has_vcl = false;
    dp->frame_is_keyframe = false;
    dp->frame_corrupted = false;
    dp->in_fu_a = false;
}

static int k93_ml_parse_rtp_header(const uint8_t *pkt,
                                   size_t len,
                                   uint16_t *out_seq,
                                   uint32_t *out_ts,
                                   bool *out_marker,
                                   uint8_t *out_pt,
                                   size_t *out_payload_off,
                                   size_t *out_payload_len) {
    if (!pkt || len < K93_RTP_HEADER_SIZE) {
        return K93_ML_ERR_PROTOCOL;
    }
    uint8_t v = (uint8_t)(pkt[0] >> 6);
    if (v != 2u) {
        return K93_ML_ERR_PROTOCOL;
    }
    bool has_padding = ((pkt[0] & 0x20u) != 0u);
    bool has_ext     = ((pkt[0] & 0x10u) != 0u);
    uint8_t cc       = (uint8_t)(pkt[0] & 0x0Fu);

    size_t off = K93_RTP_HEADER_SIZE + (size_t)cc * 4u;
    if (off > len) {
        return K93_ML_ERR_PROTOCOL;
    }
    if (has_ext) {
        if (len - off < 4u) {
            return K93_ML_ERR_PROTOCOL;
        }
        uint16_t ext_words = k93_ml_load_be16(pkt + off + 2u);
        off += 4u;
        size_t ext_bytes = (size_t)ext_words * 4u;
        if (ext_bytes > len - off) {
            return K93_ML_ERR_PROTOCOL;
        }
        off += ext_bytes;
    }
    size_t payload_end = len;
    if (has_padding) {
        if (payload_end <= off) {
            return K93_ML_ERR_PROTOCOL;
        }
        uint8_t pad = pkt[payload_end - 1u];
        if (pad == 0u || (size_t)pad > payload_end - off) {
            return K93_ML_ERR_PROTOCOL;
        }
        payload_end -= (size_t)pad;
    }
    if (payload_end <= off) {
        return K93_ML_ERR_PROTOCOL;
    }

    *out_marker      = ((pkt[1] & 0x80u) != 0u);
    *out_pt          = (uint8_t)(pkt[1] & 0x7Fu);
    *out_seq         = k93_ml_load_be16(pkt + 2u);
    *out_ts          = k93_ml_load_be32(pkt + 4u);
    *out_payload_off = off;
    *out_payload_len = payload_end - off;
    return K93_ML_OK;
}

static void k93_ml_process_rfc6184_in_order(K93MoonlightDepacketizer *dp,
                                            const uint8_t *pkt,
                                            size_t len,
                                            uint64_t recv_time_us) {
    uint16_t seq = 0u;
    uint32_t ts = 0u;
    bool marker = false;
    uint8_t pt = 0u;
    size_t poff = 0u;
    size_t plen = 0u;
    if (k93_ml_parse_rtp_header(pkt, len, &seq, &ts, &marker, &pt, &poff, &plen) != K93_ML_OK) {
        return;
    }
    (void)seq;
    (void)pt;

    /* Flush previous access unit if RTP timestamp advanced */
    if (dp->frame_len > 0u && ts != dp->current_rtp_ts) {
        k93_ml_finalize_frame(dp, dp->last_recv_us);
    }
    dp->current_rtp_ts = ts;
    dp->last_recv_us = recv_time_us;

    const uint8_t *p = pkt + poff;
    uint8_t nal_hdr = p[0];
    uint8_t nal_type = (uint8_t)(nal_hdr & 0x1Fu);

    if (nal_type >= 1u && nal_type <= 23u) {
        /* Single NAL Unit Packet (RFC 6184 Section 5.6) */
        dp->in_fu_a = false;
        if (k93_ml_frame_append_start_code(dp) == K93_ML_OK) {
            (void)k93_ml_frame_append(dp, p, plen);
        }
    } else if (nal_type == 24u) {
        /* STAP-A Single-Time Aggregation Packet (RFC 6184 Section 5.7.1) */
        dp->in_fu_a = false;
        size_t pos = 1u;
        while (pos + 2u <= plen) {
            uint16_t sub_len = k93_ml_load_be16(p + pos);
            pos += 2u;
            if (sub_len == 0u || (size_t)sub_len > plen - pos) {
                dp->frame_corrupted = true;
                break;
            }
            if (k93_ml_frame_append_start_code(dp) != K93_ML_OK ||
                k93_ml_frame_append(dp, p + pos, sub_len) != K93_ML_OK) {
                break;
            }
            pos += sub_len;
        }
    } else if (nal_type == K93_RTP_FU_A_TYPE) {
        /* FU-A Fragmentation Unit (RFC 6184 Section 5.8) */
        if (plen < 2u) {
            dp->frame_corrupted = true;
            return;
        }
        uint8_t fu_hdr = p[1];
        bool is_start = ((fu_hdr & 0x80u) != 0u);
        bool is_end   = ((fu_hdr & 0x40u) != 0u);
        uint8_t orig_type = (uint8_t)(fu_hdr & 0x1Fu);
        if (is_start && is_end) {
            /* Invalid FU-A fragment (both S and E set simultaneously) */
            dp->frame_corrupted = true;
            dp->in_fu_a = false;
            return;
        }
        if (is_start) {
            uint8_t reconstructed = (uint8_t)((nal_hdr & 0xE0u) | orig_type);
            dp->in_fu_a = true;
            dp->fu_a_nal_header = reconstructed;
            if (k93_ml_frame_append_start_code(dp) == K93_ML_OK &&
                k93_ml_frame_append(dp, &reconstructed, 1u) == K93_ML_OK) {
                if (plen > 2u) {
                    (void)k93_ml_frame_append(dp, p + 2u, plen - 2u);
                }
            }
        } else {
            if (!dp->in_fu_a) {
                dp->frame_corrupted = true;
                return;
            }
            if (plen > 2u) {
                (void)k93_ml_frame_append(dp, p + 2u, plen - 2u);
            }
            if (is_end) {
                dp->in_fu_a = false;
            }
        }
    } else {
        /* Unsupported RTP NAL type */
        dp->frame_corrupted = true;
    }

    if (marker) {
        k93_ml_finalize_frame(dp, recv_time_us);
    }
}

static void k93_ml_process_nv_in_order(K93MoonlightDepacketizer *dp,
                                       const uint8_t *pkt,
                                       size_t len,
                                       uint64_t recv_time_us) {
    uint16_t seq = 0u;
    uint32_t ts = 0u;
    bool marker = false;
    uint8_t pt = 0u;
    size_t poff = 0u;
    size_t plen = 0u;
    if (k93_ml_parse_rtp_header(pkt, len, &seq, &ts, &marker, &pt, &poff, &plen) != K93_ML_OK) {
        return;
    }
    (void)seq;
    (void)pt;
    if (plen <= 16u) {
        return;
    }
    const uint8_t *nv = pkt + poff;
    uint32_t nv_pkt_idx = k93_ml_load_le32(nv + 0u);
    uint32_t nv_frame_idx = k93_ml_load_le32(nv + 4u);
    uint8_t flags = nv[8];
    const uint8_t *bs = nv + 16u;
    size_t bs_len = plen - 16u;
    (void)nv_pkt_idx;

    if ((flags & K93_ML_NV_FLAG_SOF) != 0u) {
        if (dp->frame_len > 0u) {
            /* Previous frame never saw EOF -> drop incomplete */
            k93_ml_mark_loss_and_trigger_idr(dp);
        }
        dp->frame_len = 0u;
        dp->frame_corrupted = false;
        dp->current_rtp_ts = (nv_frame_idx != 0u) ? nv_frame_idx : ts;
    } else if (dp->frame_len > 0u && nv_frame_idx != 0u &&
               dp->current_rtp_ts != 0u && nv_frame_idx != dp->current_rtp_ts) {
        /* Mid-frame discontinuity across different NV frame indices */
        k93_ml_mark_loss_and_trigger_idr(dp);
        return;
    }
    dp->last_recv_us = recv_time_us;

    if ((flags & K93_ML_NV_FLAG_CONTAINS_PIC_DATA) != 0u ||
        (flags & K93_ML_NV_FLAG_SOF) != 0u ||
        (flags & K93_ML_NV_FLAG_EOF) != 0u) {
        (void)k93_ml_frame_append(dp, bs, bs_len);
    }

    if ((flags & K93_ML_NV_FLAG_EOF) != 0u || marker) {
        k93_ml_finalize_frame(dp, recv_time_us);
    }
}

static void k93_ml_drain_reorder_ring(K93MoonlightDepacketizer *dp) {
    for (;;) {
        size_t idx = (size_t)(dp->next_expected_seq % K93_ML_REORDER_WINDOW);
        K93MoonlightReorderSlot *slot = &dp->reorder_slots[idx];
        if (!slot->occupied || slot->seq != dp->next_expected_seq) {
            break;
        }
        slot->occupied = false;
        dp->next_expected_seq = (uint16_t)(dp->next_expected_seq + 1u);
        if (slot->is_nv_packet) {
            k93_ml_process_nv_in_order(dp, slot->data, slot->len, slot->recv_time_us);
        } else {
            k93_ml_process_rfc6184_in_order(dp, slot->data, slot->len, slot->recv_time_us);
        }
    }
}

static int k93_ml_feed_common(K93MoonlightDepacketizer *dp,
                              const uint8_t *pkt,
                              size_t len,
                              uint64_t recv_time_us,
                              bool is_nv_packet) {
    if (!dp || !dp->reorder_slots || !dp->frame_buf || !dp->fec_block || !pkt) {
        return K93_ML_ERR_INVALID_ARG;
    }
    if (len < K93_RTP_HEADER_SIZE || len > K93_ML_MAX_RTP_PACKET_BYTES) {
        return K93_ML_ERR_PROTOCOL;
    }

    uint16_t seq = 0u;
    uint32_t ts = 0u;
    bool marker = false;
    uint8_t pt = 0u;
    size_t poff = 0u;
    size_t plen = 0u;
    int rc = k93_ml_parse_rtp_header(pkt, len, &seq, &ts, &marker, &pt, &poff, &plen);
    if (rc != K93_ML_OK) {
        return rc;
    }
    if (is_nv_packet && plen <= 16u) {
        return K93_ML_ERR_PROTOCOL;
    }
    (void)ts;
    (void)marker;
    (void)pt;

    dp->packets_received++;

    /* Store copy in bounded XOR FEC history ring */
    K93MLFECHistorySlot *hist = &dp->fec_block->history[seq & (K93_ML_FEC_HISTORY_SLOTS - 1u)];
    hist->valid = true;
    hist->is_nv_packet = is_nv_packet;
    hist->seq = seq;
    hist->len = (uint16_t)len;
    memcpy(hist->data, pkt, len);

    if (!dp->seq_initialized) {
        dp->seq_initialized = true;
        dp->next_expected_seq = seq;
    }

    int16_t delta = k93_ml_seq_diff(seq, dp->next_expected_seq);
    if (delta < 0) {
        /* Late duplicate or already-passed sequence */
        dp->packets_dropped++;
        return K93_ML_OK;
    }

    if (delta == 0) {
        dp->next_expected_seq = (uint16_t)(dp->next_expected_seq + 1u);
        if (is_nv_packet) {
            k93_ml_process_nv_in_order(dp, pkt, len, recv_time_us);
        } else {
            k93_ml_process_rfc6184_in_order(dp, pkt, len, recv_time_us);
        }
        k93_ml_drain_reorder_ring(dp);
        return K93_ML_OK;
    }

    /* Out-of-order packet ahead of next_expected_seq */
    if ((uint16_t)delta >= K93_ML_REORDER_WINDOW) {
        /* Unrecoverable gap beyond reorder window: advance window and trigger IDR recovery */
        k93_ml_mark_loss_and_trigger_idr(dp);
        uint16_t new_base = (uint16_t)(seq - (K93_ML_REORDER_WINDOW - 1u));
        while (k93_ml_seq_diff(new_base, dp->next_expected_seq) > 0) {
            size_t idx = (size_t)(dp->next_expected_seq % K93_ML_REORDER_WINDOW);
            if (dp->reorder_slots[idx].occupied &&
                dp->reorder_slots[idx].seq == dp->next_expected_seq) {
                dp->reorder_slots[idx].occupied = false;
            }
            dp->packets_dropped++;
            dp->next_expected_seq = (uint16_t)(dp->next_expected_seq + 1u);
        }
        /* Skip leading empty gap slots up to first buffered packet or `seq` itself */
        while (k93_ml_seq_diff(seq, dp->next_expected_seq) > 0) {
            size_t idx = (size_t)(dp->next_expected_seq % K93_ML_REORDER_WINDOW);
            if (dp->reorder_slots[idx].occupied &&
                dp->reorder_slots[idx].seq == dp->next_expected_seq) {
                k93_ml_drain_reorder_ring(dp);
                break;
            }
            dp->packets_dropped++;
            dp->next_expected_seq = (uint16_t)(dp->next_expected_seq + 1u);
        }
        if (dp->next_expected_seq == seq) {
            dp->next_expected_seq = (uint16_t)(dp->next_expected_seq + 1u);
            if (is_nv_packet) {
                k93_ml_process_nv_in_order(dp, pkt, len, recv_time_us);
            } else {
                k93_ml_process_rfc6184_in_order(dp, pkt, len, recv_time_us);
            }
            k93_ml_drain_reorder_ring(dp);
            return K93_ML_OK;
        }
    }

    dp->packets_reordered++;
    size_t slot_idx = (size_t)(seq % K93_ML_REORDER_WINDOW);
    K93MoonlightReorderSlot *slot = &dp->reorder_slots[slot_idx];
    slot->occupied = true;
    slot->is_nv_packet = is_nv_packet;
    slot->seq = seq;
    slot->len = (uint16_t)len;
    slot->recv_time_us = recv_time_us;
    memcpy(slot->data, pkt, len);

    /* If we filled next_expected_seq after window advance, drain immediately */
    k93_ml_drain_reorder_ring(dp);
    return K93_ML_OK;
}

int k93_ml_depacketizer_init(K93MoonlightDepacketizer *dp,
                             K93DeskVideoFormat output_format) {
    if (!dp) {
        return K93_ML_ERR_INVALID_ARG;
    }
    memset(dp, 0, sizeof(*dp));
    dp->output_format = output_format;

    if (k93_frame_ring_init(&dp->frame_ring, K93_ML_FRAME_RING_BYTES, K93_ML_FRAME_RING_SLOTS) != 0) {
        return K93_ML_ERR_OOM;
    }
    k93_frame_cursor_init(&dp->frame_cursor, &dp->frame_ring, 0);

    dp->reorder_slots = (K93MoonlightReorderSlot *)calloc(K93_ML_REORDER_WINDOW,
                                                          sizeof(K93MoonlightReorderSlot));
    dp->fec_block = (K93MoonlightFECBlock *)calloc(1u, sizeof(K93MoonlightFECBlock));
    dp->frame_cap = K93_ML_MAX_FRAME_BYTES;
    dp->frame_buf = (uint8_t *)malloc(dp->frame_cap);
    dp->avcc_scratch_cap = K93_ML_MAX_FRAME_BYTES;
    dp->avcc_scratch = (uint8_t *)malloc(dp->avcc_scratch_cap);

    if (!dp->reorder_slots || !dp->fec_block || !dp->frame_buf || !dp->avcc_scratch) {
        k93_ml_depacketizer_free(dp);
        return K93_ML_ERR_OOM;
    }
    return K93_ML_OK;
}

void k93_ml_depacketizer_reset(K93MoonlightDepacketizer *dp) {
    if (!dp) {
        return;
    }
    k93_frame_ring_reset(&dp->frame_ring);
    k93_frame_cursor_seek_live(&dp->frame_cursor, &dp->frame_ring);
    if (dp->reorder_slots) {
        memset(dp->reorder_slots, 0, K93_ML_REORDER_WINDOW * sizeof(K93MoonlightReorderSlot));
    }
    if (dp->fec_block) {
        memset(dp->fec_block, 0, sizeof(K93MoonlightFECBlock));
    }
    dp->frame_len = 0u;
    dp->seq_initialized = false;
    dp->next_expected_seq = 0u;
    dp->in_fu_a = false;
    dp->fu_a_nal_header = 0u;
    dp->frame_has_vcl = false;
    dp->frame_is_keyframe = false;
    dp->frame_corrupted = false;
    dp->current_rtp_ts = 0u;
    dp->awaiting_idr = false;
    dp->idr_request_needed = false;
}

void k93_ml_depacketizer_free(K93MoonlightDepacketizer *dp) {
    if (!dp) {
        return;
    }
    k93_frame_ring_free(&dp->frame_ring);
    free(dp->reorder_slots);
    free(dp->fec_block);
    free(dp->frame_buf);
    free(dp->avcc_scratch);
    memset(dp, 0, sizeof(*dp));
}

int k93_ml_depacketizer_feed_rtp(K93MoonlightDepacketizer *dp,
                                 const uint8_t *pkt,
                                 size_t len,
                                 uint64_t recv_time_us) {
    return k93_ml_feed_common(dp, pkt, len, recv_time_us, false);
}

int k93_ml_depacketizer_feed_nv_packet(K93MoonlightDepacketizer *dp,
                                       const uint8_t *pkt,
                                       size_t len,
                                       uint64_t recv_time_us) {
    return k93_ml_feed_common(dp, pkt, len, recv_time_us, true);
}

int k93_ml_depacketizer_feed_fec_xor(K93MoonlightDepacketizer *dp,
                                     uint16_t base_seq,
                                     uint8_t data_count,
                                     const uint8_t *parity,
                                     size_t parity_len,
                                     uint64_t recv_time_us) {
    if (!dp || !dp->fec_block || !parity) {
        return K93_ML_ERR_INVALID_ARG;
    }
    if (data_count == 0u || data_count > K93_ML_FEC_MAX_DATA_SHARDS) {
        return K93_ML_ERR_INVALID_ARG;
    }
    if (parity_len < K93_RTP_HEADER_SIZE || parity_len > K93_ML_MAX_RTP_PACKET_BYTES) {
        return K93_ML_ERR_PROTOCOL;
    }

    uint8_t missing_count = 0u;
    uint16_t missing_seq = 0u;
    bool sibling_is_nv = false;

    for (uint8_t i = 0u; i < data_count; i++) {
        uint16_t s = (uint16_t)(base_seq + i);
        const K93MLFECHistorySlot *h = &dp->fec_block->history[s & (K93_ML_FEC_HISTORY_SLOTS - 1u)];
        if (!h->valid || h->seq != s) {
            missing_count++;
            missing_seq = s;
        } else {
            sibling_is_nv = h->is_nv_packet;
        }
    }

    if (missing_count == 0u) {
        return K93_ML_OK;
    }
    if (missing_count > 1u) {
        /* Multi-packet erasure exceeds single-parity XOR FEC capacity -> request IDR */
        k93_ml_mark_loss_and_trigger_idr(dp);
        return K93_ML_OK;
    }

    /* Reconstruct the single missing shard via XOR across parity and present shards */
    uint8_t recovered[K93_ML_MAX_RTP_PACKET_BYTES];
    memcpy(recovered, parity, parity_len);

    for (uint8_t i = 0u; i < data_count; i++) {
        uint16_t s = (uint16_t)(base_seq + i);
        if (s == missing_seq) {
            continue;
        }
        const K93MLFECHistorySlot *h = &dp->fec_block->history[s & (K93_ML_FEC_HISTORY_SLOTS - 1u)];
        size_t xlen = (h->len < parity_len) ? (size_t)h->len : parity_len;
        for (size_t b = 0u; b < xlen; b++) {
            recovered[b] ^= h->data[b];
        }
    }

    /* Structural validation of reconstructed RTP packet */
    if ((recovered[0] >> 6) != 2u || k93_ml_load_be16(recovered + 2u) != missing_seq) {
        return K93_ML_ERR_PROTOCOL;
    }

    dp->fec_recovered++;
    return k93_ml_feed_common(dp, recovered, parity_len, recv_time_us, sibling_is_nv);
}

int k93_ml_depacketizer_pop_frame(K93MoonlightDepacketizer *dp,
                                  uint8_t *out_buf,
                                  size_t out_cap,
                                  K93DeskVideoFrame *out_frame) {
    if (!dp || !out_buf || !out_frame) {
        return K93_ML_ERR_INVALID_ARG;
    }
    K93FrameMeta meta;
    memset(&meta, 0, sizeof(meta));
    int rc = k93_frame_cursor_read(&dp->frame_cursor, &dp->frame_ring, out_buf, out_cap, &meta);
    if (rc == 0) {
        return 0;
    }
    if (rc == -1) {
        return K93_ML_ERR_BUFFER_TOO_SMALL;
    }
    if (rc < 0) {
        return K93_ML_ERR_PROTOCOL;
    }

    memset(out_frame, 0, sizeof(*out_frame));
    out_frame->data = out_buf;
    out_frame->length = (size_t)meta.size;
    out_frame->format = dp->output_format;
    out_frame->pts_us = meta.pts_us;
    out_frame->frame_index = (uint32_t)(meta.seq & 0xFFFFFFFFu);
    out_frame->is_keyframe = ((meta.flags & K93_FRAME_FLAG_KEYFRAME) != 0u);
    if (out_frame->is_keyframe) {
        out_frame->flags |= K93_DESK_VIDEO_FLAG_KEYFRAME;
    }
    if ((meta.flags & K93_FRAME_FLAG_SPS_PPS) != 0u) {
        out_frame->flags |= K93_DESK_VIDEO_FLAG_HAS_SPSPPS;
    }
    return 1;
}

bool k93_ml_depacketizer_take_idr_request(K93MoonlightDepacketizer *dp) {
    if (!dp) {
        return false;
    }
    bool needed = dp->idr_request_needed;
    dp->idr_request_needed = false;
    return needed;
}

/* =========================================================================
 * UDP / ENet-Compatible Framer & Input Encoders
 * ========================================================================= */

int k93_ml_enet_wrap(uint16_t peer_id,
                     K93MoonlightENetCommand cmd,
                     uint8_t channel_id,
                     uint16_t seq,
                     uint16_t sent_time_ms,
                     const uint8_t *payload,
                     size_t payload_len,
                     uint8_t *out,
                     size_t out_cap,
                     size_t *out_len) {
    if (!out || payload_len > 65535u) {
        return K93_ML_ERR_INVALID_ARG;
    }
    if (payload_len > 0u && !payload) {
        return K93_ML_ERR_INVALID_ARG;
    }
    size_t total = 0u;
    if (k93_ml_add_overflow(K93_ML_ENET_HEADER_SIZE, payload_len, &total)) {
        return K93_ML_ERR_OVERFLOW;
    }
    if (total > out_cap) {
        return K93_ML_ERR_BUFFER_TOO_SMALL;
    }

    /*
     * Compact 12-byte ENet-compatible UDP header:
     *   [0..1]  peer_id | 0x8000 (sent-time flag)
     *   [2..3]  sent_time_ms (be16)
     *   [4]     command (low 4 bits) | 0x80 if reliable
     *   [5]     channel_id
     *   [6..7]  reliable_seq (be16)
     *   [8..9]  payload_len (be16)
     *   [10..11] reserved (0)
     */
    uint16_t peer_word = (uint16_t)((peer_id & 0x0FFFu) | 0x8000u);
    k93_ml_store_be16(out + 0u, peer_word);
    k93_ml_store_be16(out + 2u, sent_time_ms);
    uint8_t cmd_byte = (uint8_t)((uint8_t)cmd & 0x0Fu);
    if (cmd == K93_ML_ENET_CMD_SEND_RELIABLE || cmd == K93_ML_ENET_CMD_CONNECT) {
        cmd_byte |= 0x80u;
    }
    out[4] = cmd_byte;
    out[5] = channel_id;
    k93_ml_store_be16(out + 6u, seq);
    k93_ml_store_be16(out + 8u, (uint16_t)payload_len);
    out[10] = 0u;
    out[11] = 0u;

    if (payload_len > 0u) {
        memcpy(out + K93_ML_ENET_HEADER_SIZE, payload, payload_len);
    }
    if (out_len) {
        *out_len = total;
    }
    return K93_ML_OK;
}

int k93_ml_enet_unwrap(const uint8_t *pkt,
                       size_t pkt_len,
                       uint16_t *out_peer_id,
                       K93MoonlightENetCommand *out_cmd,
                       uint8_t *out_channel_id,
                       uint16_t *out_seq,
                       uint16_t *out_sent_time_ms,
                       const uint8_t **out_payload,
                       size_t *out_payload_len) {
    if (!pkt || pkt_len < K93_ML_ENET_HEADER_SIZE) {
        return K93_ML_ERR_PROTOCOL;
    }
    uint16_t peer_word = k93_ml_load_be16(pkt + 0u);
    uint16_t sent_time = k93_ml_load_be16(pkt + 2u);
    uint8_t cmd_raw    = (uint8_t)(pkt[4] & 0x0Fu);
    uint8_t channel_id = pkt[5];
    uint16_t seq       = k93_ml_load_be16(pkt + 6u);
    uint16_t plen      = k93_ml_load_be16(pkt + 8u);

    if (cmd_raw > (uint8_t)K93_ML_ENET_CMD_PONG) {
        return K93_ML_ERR_PROTOCOL;
    }
    if ((size_t)plen > pkt_len - K93_ML_ENET_HEADER_SIZE) {
        return K93_ML_ERR_PROTOCOL;
    }

    if (out_peer_id)      *out_peer_id = (uint16_t)(peer_word & 0x0FFFu);
    if (out_cmd)          *out_cmd = (K93MoonlightENetCommand)cmd_raw;
    if (out_channel_id)   *out_channel_id = channel_id;
    if (out_seq)          *out_seq = seq;
    if (out_sent_time_ms) *out_sent_time_ms = sent_time;
    if (out_payload)      *out_payload = (plen > 0u) ? (pkt + K93_ML_ENET_HEADER_SIZE) : NULL;
    if (out_payload_len)  *out_payload_len = (size_t)plen;
    return K93_ML_OK;
}

int k93_ml_encode_mouse_move_abs(int16_t x,
                                 int16_t y,
                                 int16_t ref_width,
                                 int16_t ref_height,
                                 uint8_t *out,
                                 size_t out_cap,
                                 size_t *out_len) {
    if (!out || out_cap < 18u) {
        return K93_ML_ERR_BUFFER_TOO_SMALL;
    }
    if (ref_width <= 0) {
        ref_width = (int16_t)K93_DESK_DEFAULT_WIDTH;
    }
    if (ref_height <= 0) {
        ref_height = (int16_t)K93_DESK_DEFAULT_HEIGHT;
    }
    /* Size(4 BE=14) + Magic(4 LE=0x05) + x(2 BE) + y(2 BE) + unused(2) + w(2 BE) + h(2 BE) */
    k93_ml_store_be32(out + 0u, 14u);
    k93_ml_store_le32(out + 4u, K93_ML_INPUT_MAGIC_MOUSE_ABS);
    k93_ml_store_be16(out + 8u, (uint16_t)x);
    k93_ml_store_be16(out + 10u, (uint16_t)y);
    k93_ml_store_be16(out + 12u, 0u);
    k93_ml_store_be16(out + 14u, (uint16_t)ref_width);
    k93_ml_store_be16(out + 16u, (uint16_t)ref_height);
    if (out_len) {
        *out_len = 18u;
    }
    return K93_ML_OK;
}

int k93_ml_encode_mouse_move_rel(int16_t dx,
                                 int16_t dy,
                                 uint8_t *out,
                                 size_t out_cap,
                                 size_t *out_len) {
    if (!out || out_cap < 12u) {
        return K93_ML_ERR_BUFFER_TOO_SMALL;
    }
    /* Size(4 BE=8) + Magic(4 LE=0x07) + dx(2 BE) + dy(2 BE) */
    k93_ml_store_be32(out + 0u, 8u);
    k93_ml_store_le32(out + 4u, K93_ML_INPUT_MAGIC_MOUSE_REL);
    k93_ml_store_be16(out + 8u, (uint16_t)dx);
    k93_ml_store_be16(out + 10u, (uint16_t)dy);
    if (out_len) {
        *out_len = 12u;
    }
    return K93_ML_OK;
}

int k93_ml_encode_mouse_button(bool pressed,
                               uint8_t ml_button,
                               uint8_t *out,
                               size_t out_cap,
                               size_t *out_len) {
    if (!out || out_cap < 9u) {
        return K93_ML_ERR_BUFFER_TOO_SMALL;
    }
    if (ml_button < K93_ML_MOUSE_BTN_LEFT || ml_button > K93_ML_MOUSE_BTN_X2) {
        return K93_ML_ERR_INVALID_ARG;
    }
    /* Size(4 BE=5) + Magic(4 LE=0x08/0x09) + button(1) */
    k93_ml_store_be32(out + 0u, 5u);
    k93_ml_store_le32(out + 4u, pressed ? K93_ML_INPUT_MAGIC_MOUSE_BTN_DOWN
                                        : K93_ML_INPUT_MAGIC_MOUSE_BTN_UP);
    out[8] = ml_button;
    if (out_len) {
        *out_len = 9u;
    }
    return K93_ML_OK;
}

int k93_ml_encode_mouse_scroll(int16_t vertical_clicks,
                               int16_t horizontal_clicks,
                               uint8_t *out,
                               size_t out_cap,
                               size_t *out_len) {
    if (!out || out_cap < 14u) {
        return K93_ML_ERR_BUFFER_TOO_SMALL;
    }
    if (horizontal_clicks != 0 && vertical_clicks == 0) {
        int32_t scaled = (int32_t)horizontal_clicks * 120;
        if (scaled > 32767) scaled = 32767;
        if (scaled < -32768) scaled = -32768;
        k93_ml_store_be32(out + 0u, 6u);
        k93_ml_store_le32(out + 4u, K93_ML_INPUT_MAGIC_SCROLL_HORIZ);
        k93_ml_store_be16(out + 8u, (uint16_t)(int16_t)scaled);
        if (out_len) {
            *out_len = 10u;
        }
        return K93_ML_OK;
    }
    int32_t vscaled = (int32_t)vertical_clicks * 120;
    if (vscaled > 32767) vscaled = 32767;
    if (vscaled < -32768) vscaled = -32768;
    /* High-res vertical scroll: Size(4 BE=10) + Magic(4 LE=0x0A) + amount(2 BE) + amount(2 BE) + zero(2) */
    k93_ml_store_be32(out + 0u, 10u);
    k93_ml_store_le32(out + 4u, K93_ML_INPUT_MAGIC_SCROLL_VERT);
    k93_ml_store_be16(out + 8u, (uint16_t)(int16_t)vscaled);
    k93_ml_store_be16(out + 10u, (uint16_t)(int16_t)vscaled);
    k93_ml_store_be16(out + 12u, 0u);
    if (out_len) {
        *out_len = 14u;
    }
    return K93_ML_OK;
}

int k93_ml_encode_keyboard(bool pressed,
                           uint16_t vk_code,
                           uint8_t ml_modifiers,
                           uint8_t *out,
                           size_t out_cap,
                           size_t *out_len) {
    if (!out || out_cap < 14u) {
        return K93_ML_ERR_BUFFER_TOO_SMALL;
    }
    /* Size(4 BE=10) + Magic(4 LE=0x03/0x04) + flags(1) + keyCode(2 LE with 0x8000) + modifiers(1) + zero(2) */
    uint16_t wire_key = (uint16_t)(0x8000u | (vk_code & 0x00FFu));
    k93_ml_store_be32(out + 0u, 10u);
    k93_ml_store_le32(out + 4u, pressed ? K93_ML_INPUT_MAGIC_KEY_DOWN : K93_ML_INPUT_MAGIC_KEY_UP);
    out[8] = 0u;
    k93_ml_store_le16(out + 9u, wire_key);
    out[11] = (uint8_t)(ml_modifiers & 0x0Fu);
    out[12] = 0u;
    out[13] = 0u;
    if (out_len) {
        *out_len = 14u;
    }
    return K93_ML_OK;
}

int k93_ml_encode_utf8_text(const char *utf8,
                            size_t utf8_len,
                            uint8_t *out,
                            size_t out_cap,
                            size_t *out_len) {
    if (!utf8 || utf8_len == 0u || utf8_len > K93_DESK_MAX_UTF8_TEXT || !out) {
        return K93_ML_ERR_INVALID_ARG;
    }
    size_t total = 8u + utf8_len;
    if (total > out_cap) {
        return K93_ML_ERR_BUFFER_TOO_SMALL;
    }
    k93_ml_store_be32(out + 0u, (uint32_t)(4u + utf8_len));
    k93_ml_store_le32(out + 4u, K93_ML_INPUT_MAGIC_UTF8_TEXT);
    memcpy(out + 8u, utf8, utf8_len);
    if (out_len) {
        *out_len = total;
    }
    return K93_ML_OK;
}

int k93_ml_encode_gamepad(const K93MoonlightGamepadState *gp,
                          uint8_t *out,
                          size_t out_cap,
                          size_t *out_len) {
    if (!gp || !out) {
        return K93_ML_ERR_INVALID_ARG;
    }
    if (out_cap < 38u) {
        return K93_ML_ERR_BUFFER_TOO_SMALL;
    }
    /* Moonlight NV_MULTI_CONTROLLER_PACKET (38 bytes) */
    k93_ml_store_be32(out + 0u, 34u);
    k93_ml_store_le32(out + 4u, K93_ML_INPUT_MAGIC_MULTI_GAMEPAD);
    k93_ml_store_le16(out + 8u, 0x001Au); /* headerB */
    k93_ml_store_le16(out + 10u, gp->controller_number);
    k93_ml_store_le16(out + 12u, gp->active_gamepad_mask);
    k93_ml_store_le16(out + 14u, 0x0014u); /* midB */
    k93_ml_store_le16(out + 16u, (uint16_t)(gp->button_flags & 0xFFFFu));
    out[18] = gp->left_trigger;
    out[19] = gp->right_trigger;
    k93_ml_store_le16(out + 20u, (uint16_t)gp->left_stick_x);
    k93_ml_store_le16(out + 22u, (uint16_t)gp->left_stick_y);
    k93_ml_store_le16(out + 24u, (uint16_t)gp->right_stick_x);
    k93_ml_store_le16(out + 26u, (uint16_t)gp->right_stick_y);
    k93_ml_store_le16(out + 28u, 0x009Cu); /* tailA */
    k93_ml_store_le16(out + 30u, (uint16_t)((gp->button_flags >> 16) & 0xFFFFu));
    k93_ml_store_le16(out + 32u, 0x0055u); /* tailB */
    k93_ml_store_le32(out + 34u, 0u);
    if (out_len) {
        *out_len = 38u;
    }
    return K93_ML_OK;
}

static uint8_t k93_ml_map_desk_mods(uint8_t desk_mods) {
    uint8_t m = 0u;
    if (desk_mods & K93_DESK_MOD_SHIFT) m |= K93_ML_MOD_SHIFT;
    if (desk_mods & K93_DESK_MOD_CTRL)  m |= K93_ML_MOD_CTRL;
    if (desk_mods & K93_DESK_MOD_ALT)   m |= K93_ML_MOD_ALT;
    if (desk_mods & K93_DESK_MOD_SUPER) m |= K93_ML_MOD_META;
    return m;
}

static uint8_t k93_ml_map_desk_btn(uint8_t desk_btn) {
    if (desk_btn & K93_DESK_BTN_LEFT)   return K93_ML_MOUSE_BTN_LEFT;
    if (desk_btn & K93_DESK_BTN_RIGHT)  return K93_ML_MOUSE_BTN_RIGHT;
    if (desk_btn & K93_DESK_BTN_MIDDLE) return K93_ML_MOUSE_BTN_MIDDLE;
    if (desk_btn & K93_DESK_BTN_BACK)   return K93_ML_MOUSE_BTN_X1;
    if (desk_btn & K93_DESK_BTN_FWD)    return K93_ML_MOUSE_BTN_X2;
    return K93_ML_MOUSE_BTN_LEFT;
}

static uint16_t k93_ml_clamp_i16(int32_t v) {
    if (v > 32767) return (uint16_t)32767;
    if (v < -32768) return (uint16_t)(int16_t)-32768;
    return (uint16_t)(int16_t)v;
}

int k93_ml_encode_desk_input_event(const K93DeskInputEvent *ev,
                                   uint8_t *out,
                                   size_t out_cap,
                                   size_t *out_len) {
    if (!ev || !out) {
        return K93_ML_ERR_INVALID_ARG;
    }
    switch (ev->kind) {
        case K93_DESK_INPUT_POINTER_ABS: {
            uint16_t raw_w = (ev->desktop_width > 0u) ? ev->desktop_width : (uint16_t)K93_DESK_DEFAULT_WIDTH;
            uint16_t raw_h = (ev->desktop_height > 0u) ? ev->desktop_height : (uint16_t)K93_DESK_DEFAULT_HEIGHT;
            int16_t w = (raw_w > 32767u) ? 32767 : (int16_t)raw_w;
            int16_t h = (raw_h > 32767u) ? 32767 : (int16_t)raw_h;
            return k93_ml_encode_mouse_move_abs((int16_t)k93_ml_clamp_i16(ev->x),
                                                (int16_t)k93_ml_clamp_i16(ev->y),
                                                w, h, out, out_cap, out_len);
        }
        case K93_DESK_INPUT_POINTER_REL:
            return k93_ml_encode_mouse_move_rel((int16_t)k93_ml_clamp_i16(ev->dx),
                                                (int16_t)k93_ml_clamp_i16(ev->dy),
                                                out, out_cap, out_len);

        case K93_DESK_INPUT_POINTER_BUTTON:
            return k93_ml_encode_mouse_button(ev->pressed,
                                              k93_ml_map_desk_btn(ev->button_changed ? ev->button_changed : ev->button_mask),
                                              out, out_cap, out_len);

        case K93_DESK_INPUT_POINTER_WHEEL:
            return k93_ml_encode_mouse_scroll(ev->wheel_y, ev->wheel_x, out, out_cap, out_len);

        case K93_DESK_INPUT_KEY: {
            uint16_t vk = ev->vk_code;
            if (vk == 0u && ev->scancode != 0u) {
                vk = ev->scancode;
            }
            return k93_ml_encode_keyboard(ev->pressed, vk, k93_ml_map_desk_mods(ev->modifiers),
                                          out, out_cap, out_len);
        }

        case K93_DESK_INPUT_TEXT_UTF8: {
            size_t tlen = ev->utf8_len;
            if (tlen == 0u) {
                tlen = strnlen(ev->utf8_text, sizeof(ev->utf8_text));
            }
            if (tlen > sizeof(ev->utf8_text)) {
                tlen = sizeof(ev->utf8_text);
            }
            return k93_ml_encode_utf8_text(ev->utf8_text, tlen, out, out_cap, out_len);
        }

        case K93_DESK_INPUT_SPECIAL_COMBO: {
            switch (ev->combo) {
                case K93_DESK_COMBO_CTRL_ALT_DEL:
                    return k93_ml_encode_keyboard(true, 0x2Eu /* VK_DELETE */,
                                                  (uint8_t)(K93_ML_MOD_CTRL | K93_ML_MOD_ALT),
                                                  out, out_cap, out_len);
                case K93_DESK_COMBO_ALT_TAB:
                    return k93_ml_encode_keyboard(true, 0x09u /* VK_TAB */,
                                                  K93_ML_MOD_ALT, out, out_cap, out_len);
                case K93_DESK_COMBO_WIN_KEY:
                    return k93_ml_encode_keyboard(true, 0x5Bu /* VK_LWIN */,
                                                  K93_ML_MOD_META, out, out_cap, out_len);
                case K93_DESK_COMBO_ESC:
                    return k93_ml_encode_keyboard(true, 0x1Bu /* VK_ESCAPE */,
                                                  0u, out, out_cap, out_len);
                case K93_DESK_COMBO_PRINT_SCREEN:
                    return k93_ml_encode_keyboard(true, 0x2Cu /* VK_SNAPSHOT */,
                                                  0u, out, out_cap, out_len);
                case K93_DESK_COMBO_CTRL_C:
                    return k93_ml_encode_keyboard(true, 'C',
                                                  K93_ML_MOD_CTRL, out, out_cap, out_len);
                case K93_DESK_COMBO_CTRL_V:
                    return k93_ml_encode_keyboard(true, 'V',
                                                  K93_ML_MOD_CTRL, out, out_cap, out_len);
                default:
                    return K93_ML_ERR_INVALID_ARG;
            }
        }

        default:
            return K93_ML_ERR_INVALID_ARG;
    }
}

/* =========================================================================
 * AES-128-GCM Input Packet Encryption / Decryption
 * ========================================================================= */

int k93_ml_encrypt_input_packet(const uint8_t rikey[16],
                                uint32_t rikeyid,
                                uint32_t seq,
                                const uint8_t *plain,
                                size_t plain_len,
                                uint8_t *out,
                                size_t out_cap,
                                size_t *out_len) {
    if (!rikey || !plain || plain_len == 0u || plain_len > K93_ML_MAX_INPUT_PKT_BYTES || !out) {
        return K93_ML_ERR_INVALID_ARG;
    }
    size_t total = 0u;
    if (k93_ml_add_overflow(K93_ML_INPUT_ENC_HEADER_SIZE, plain_len, &total)) {
        return K93_ML_ERR_OVERFLOW;
    }
    if (total > out_cap) {
        return K93_ML_ERR_BUFFER_TOO_SMALL;
    }

    uint8_t iv[12];
    k93_ml_store_be32(iv + 0u, seq);
    k93_ml_store_be32(iv + 4u, rikeyid);
    k93_ml_store_be32(iv + 8u, 0x4D4C494Eu); /* "MLIN" */

    uint8_t aad[12];
    k93_ml_store_be32(aad + 0u, K93_ML_INPUT_ENC_MAGIC);
    k93_ml_store_be32(aad + 4u, rikeyid);
    k93_ml_store_be32(aad + 8u, seq);

    memcpy(out, aad, 12u);
    uint8_t *tag = out + 12u;
    uint8_t *ct  = out + K93_ML_INPUT_ENC_HEADER_SIZE;

    int rc = k93_ml_aes128_gcm_encrypt(rikey, iv, sizeof(iv), aad, sizeof(aad),
                                       plain, plain_len, ct, tag);
    k93_ml_secure_zero(iv, sizeof(iv));
    if (rc != K93_ML_OK) {
        return rc;
    }
    if (out_len) {
        *out_len = total;
    }
    return K93_ML_OK;
}

int k93_ml_decrypt_input_packet(const uint8_t rikey[16],
                                uint32_t expected_rikeyid,
                                const uint8_t *pkt,
                                size_t pkt_len,
                                uint32_t *out_seq,
                                uint8_t *out_plain,
                                size_t out_plain_cap,
                                size_t *out_plain_len) {
    if (!rikey || !pkt || !out_plain) {
        return K93_ML_ERR_INVALID_ARG;
    }
    if (pkt_len <= K93_ML_INPUT_ENC_HEADER_SIZE) {
        return K93_ML_ERR_PROTOCOL;
    }
    uint32_t magic = k93_ml_load_be32(pkt + 0u);
    uint32_t keyid = k93_ml_load_be32(pkt + 4u);
    uint32_t seq   = k93_ml_load_be32(pkt + 8u);
    if (magic != K93_ML_INPUT_ENC_MAGIC || keyid != expected_rikeyid) {
        return K93_ML_ERR_CRYPTO;
    }
    size_t ct_len = pkt_len - K93_ML_INPUT_ENC_HEADER_SIZE;
    if (ct_len > out_plain_cap) {
        return K93_ML_ERR_BUFFER_TOO_SMALL;
    }

    uint8_t iv[12];
    k93_ml_store_be32(iv + 0u, seq);
    k93_ml_store_be32(iv + 4u, keyid);
    k93_ml_store_be32(iv + 8u, 0x4D4C494Eu);

    int rc = k93_ml_aes128_gcm_decrypt(rikey,
                                       iv,
                                       sizeof(iv),
                                       pkt,
                                       12u,
                                       pkt + K93_ML_INPUT_ENC_HEADER_SIZE,
                                       ct_len,
                                       pkt + 12u,
                                       out_plain);
    k93_ml_secure_zero(iv, sizeof(iv));
    if (rc != K93_ML_OK) {
        return rc;
    }
    if (out_seq) {
        *out_seq = seq;
    }
    if (out_plain_len) {
        *out_plain_len = ct_len;
    }
    return K93_ML_OK;
}

/* =========================================================================
 * Control Channel Framing & Heartbeat / RTT Estimator
 * ========================================================================= */

int k93_ml_ctrl_build_packet(K93MoonlightCtrlType type,
                             const uint8_t *payload,
                             size_t payload_len,
                             uint8_t *out,
                             size_t out_cap,
                             size_t *out_len) {
    if (!out || payload_len > 65535u) {
        return K93_ML_ERR_INVALID_ARG;
    }
    if (payload_len > 0u && !payload) {
        return K93_ML_ERR_INVALID_ARG;
    }
    size_t total = 0u;
    if (k93_ml_add_overflow(K93_ML_CTRL_HEADER_SIZE, payload_len, &total)) {
        return K93_ML_ERR_OVERFLOW;
    }
    if (total > out_cap) {
        return K93_ML_ERR_BUFFER_TOO_SMALL;
    }
    k93_ml_store_le16(out + 0u, (uint16_t)type);
    k93_ml_store_le16(out + 2u, (uint16_t)payload_len);
    if (payload_len > 0u) {
        memcpy(out + K93_ML_CTRL_HEADER_SIZE, payload, payload_len);
    }
    if (out_len) {
        *out_len = total;
    }
    return K93_ML_OK;
}

int k93_ml_ctrl_parse_packet(const uint8_t *pkt,
                             size_t pkt_len,
                             K93MoonlightCtrlType *out_type,
                             const uint8_t **out_payload,
                             size_t *out_payload_len) {
    if (!pkt || pkt_len < K93_ML_CTRL_HEADER_SIZE) {
        return K93_ML_ERR_PROTOCOL;
    }
    uint16_t type = k93_ml_load_le16(pkt + 0u);
    uint16_t plen = k93_ml_load_le16(pkt + 2u);
    if ((size_t)plen > pkt_len - K93_ML_CTRL_HEADER_SIZE) {
        return K93_ML_ERR_PROTOCOL;
    }
    if (out_type)        *out_type = (K93MoonlightCtrlType)type;
    if (out_payload)     *out_payload = (plen > 0u) ? (pkt + K93_ML_CTRL_HEADER_SIZE) : NULL;
    if (out_payload_len) *out_payload_len = (size_t)plen;
    return K93_ML_OK;
}

void k93_ml_rtt_init(K93MoonlightRTT *rtt) {
    if (!rtt) {
        return;
    }
    memset(rtt, 0, sizeof(*rtt));
    rtt->next_seq = 1u;
}

uint32_t k93_ml_rtt_record_ping(K93MoonlightRTT *rtt, uint64_t now_us) {
    if (!rtt) {
        return 0u;
    }
    uint32_t seq = rtt->next_seq++;
    if (seq == 0u) {
        seq = rtt->next_seq++;
    }
    rtt->last_ping_seq = seq;
    rtt->last_ping_sent_us = now_us;
    rtt->pings_sent++;
    return seq;
}

int k93_ml_rtt_record_pong(K93MoonlightRTT *rtt,
                           uint32_t seq,
                           uint64_t echoed_ts_us,
                           uint64_t now_us) {
    if (!rtt || seq == 0u) {
        return K93_ML_ERR_INVALID_ARG;
    }
    if (now_us < echoed_ts_us) {
        return K93_ML_ERR_PROTOCOL;
    }
    uint64_t diff_us = now_us - echoed_ts_us;
    /* Reject absurdly stale/spoofed samples (> 30 seconds) */
    if (diff_us > 30000000ULL) {
        return K93_ML_ERR_PROTOCOL;
    }
    float sample_ms = (float)diff_us / 1000.0f;
    rtt->last_rtt_ms = sample_ms;
    rtt->last_pong_recv_us = now_us;
    rtt->pongs_received++;

    if (!rtt->has_sample) {
        rtt->has_sample = true;
        rtt->srtt_ms = sample_ms;
        rtt->rttvar_ms = sample_ms * 0.5f;
        rtt->min_rtt_ms = sample_ms;
        rtt->max_rtt_ms = sample_ms;
    } else {
        float diff = sample_ms - rtt->srtt_ms;
        if (diff < 0.0f) {
            diff = -diff;
        }
        /* RFC 6298 EWMA smoothed RTT estimator */
        rtt->rttvar_ms = 0.75f * rtt->rttvar_ms + 0.25f * diff;
        rtt->srtt_ms = 0.875f * rtt->srtt_ms + 0.125f * sample_ms;
        if (sample_ms < rtt->min_rtt_ms) rtt->min_rtt_ms = sample_ms;
        if (sample_ms > rtt->max_rtt_ms) rtt->max_rtt_ms = sample_ms;
    }
    return K93_ML_OK;
}

int k93_ml_build_ping_packet(K93MoonlightRTT *rtt,
                             uint64_t now_us,
                             uint8_t *out,
                             size_t out_cap,
                             size_t *out_len) {
    if (!rtt || !out) {
        return K93_ML_ERR_INVALID_ARG;
    }
    uint32_t seq = k93_ml_rtt_record_ping(rtt, now_us);
    uint8_t body[12];
    k93_ml_store_be32(body + 0u, seq);
    k93_ml_store_be64(body + 4u, now_us);
    return k93_ml_ctrl_build_packet(K93_ML_CTRL_PERIODIC_PING, body, sizeof(body),
                                    out, out_cap, out_len);
}

int k93_ml_parse_pong_packet(const uint8_t *pkt,
                             size_t pkt_len,
                             uint32_t *out_seq,
                             uint64_t *out_echoed_ts_us) {
    K93MoonlightCtrlType type = K93_ML_CTRL_TERMINATION;
    const uint8_t *payload = NULL;
    size_t plen = 0u;
    int rc = k93_ml_ctrl_parse_packet(pkt, pkt_len, &type, &payload, &plen);
    if (rc != K93_ML_OK) {
        return rc;
    }
    if (type != K93_ML_CTRL_PERIODIC_PONG || !payload || plen < 12u) {
        return K93_ML_ERR_PROTOCOL;
    }
    if (out_seq)          *out_seq = k93_ml_load_be32(payload + 0u);
    if (out_echoed_ts_us) *out_echoed_ts_us = k93_ml_load_be64(payload + 4u);
    return K93_ML_OK;
}

/* =========================================================================
 * Full Live Session Lifecycle (HTTP/HTTPS + RTSP + UDP Video/Audio/Control)
 * ========================================================================= */

struct K93MoonlightSession {
    K93MoonlightConfig       cfg;
    K93MoonlightIdentity     identity;
    K93MoonlightServerInfo   server_info;
    K93MoonlightDepacketizer depacketizer;
    K93MoonlightRTT          rtt;
    K93DeskConnectionState   state;

    /* Negotiated stream metadata */
    char                     rtsp_host[K93_DESK_HOST_ADDR_MAX];
    uint16_t                 rtsp_port;
    char                     rtsp_session_id[64];
    char                     ping_payload[32];
    uint16_t                 video_port;
    uint16_t                 audio_port;
    uint16_t                 control_port;
    bool                     use_nv_framing;
    bool                     stream_active;

    /* Non-blocking UDP sockets */
    int                      video_fd;
    int                      audio_fd;
    int                      control_fd;
    uint16_t                 enet_seq;
    uint32_t                 input_seq;

    /* Popped frame buffer (bounded, reused across poll cycles) */
    uint8_t                 *emit_frame_buf;
    size_t                   emit_frame_cap;

    /* Rolling telemetry */
    uint64_t                 bytes_received;
    uint64_t                 bytes_sent;
    uint64_t                 window_start_us;
    uint64_t                 window_bytes;
    uint32_t                 window_frames;
    float                    current_fps;
    uint32_t                 current_bitrate_kbps;
    uint64_t                 last_heartbeat_us;
    char                     status_msg[K93_DESK_STATUS_MSG_MAX];
};

static bool k93_ml_is_tailscale_host(const char *host) {
    if (!host || host[0] == '\0') {
        return false;
    }
    /* Tailscale CGNAT IPv4 range: 100.64.0.0/10 (100.64.x.y .. 100.127.x.y) */
    if (strncmp(host, "100.", 4u) == 0) {
        const char *p = host + 4u;
        unsigned oct2 = 0u;
        size_t digits = 0u;
        while (*p >= '0' && *p <= '9' && digits < 4u) {
            oct2 = oct2 * 10u + (unsigned)(*p - '0');
            p++;
            digits++;
        }
        if (digits > 0u && *p == '.' && oct2 >= 64u && oct2 <= 127u) {
            return true;
        }
    }
    /* Tailscale MagicDNS suffix: .ts.net (optional trailing dot) */
    size_t len = strlen(host);
    if (len > 0u && host[len - 1u] == '.') {
        len--;
    }
    static const char kTsNet[] = ".ts.net";
    const size_t slen = sizeof(kTsNet) - 1u;
    if (len > slen) {
        const char *tail = host + (len - slen);
        bool match = true;
        for (size_t i = 0u; i < slen; i++) {
            if (tolower((unsigned char)tail[i]) != (unsigned char)kTsNet[i]) {
                match = false;
                break;
            }
        }
        if (match) {
            return true;
        }
    }
    return false;
}

static void k93_ml_set_status(K93MoonlightSession *sess, const char *msg) {
    if (!sess || !msg) {
        return;
    }
    (void)k93_ml_copy_cstr(sess->status_msg, sizeof(sess->status_msg), msg);
}

static int k93_ml_open_udp_connected(const char *host, uint16_t port, uint16_t *out_local_port) {
    if (!host || host[0] == '\0' || port == 0u) {
        return -1;
    }
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;

    char port_str[16];
    (void)snprintf(port_str, sizeof(port_str), "%u", (unsigned)port);

    struct addrinfo *res = NULL;
    if (getaddrinfo(host, port_str, &hints, &res) != 0 || !res) {
        return -1;
    }

    int fd = -1;
    for (struct addrinfo *ai = res; ai != NULL; ai = ai->ai_next) {
        int s = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (s < 0) {
            continue;
        }
        int flags = fcntl(s, F_GETFL, 0);
        if (flags >= 0) {
            (void)fcntl(s, F_SETFL, flags | O_NONBLOCK);
        }
        int rcvbuf = 262144;
        (void)setsockopt(s, SOL_SOCKET, SO_RCVBUF, &rcvbuf, (socklen_t)sizeof(rcvbuf));

        if (connect(s, ai->ai_addr, ai->ai_addrlen) == 0) {
            fd = s;
            if (out_local_port) {
                struct sockaddr_storage ss;
                socklen_t slen = (socklen_t)sizeof(ss);
                if (getsockname(s, (struct sockaddr *)&ss, &slen) == 0) {
                    if (ss.ss_family == AF_INET) {
                        *out_local_port = ntohs(((struct sockaddr_in *)&ss)->sin_port);
                    } else if (ss.ss_family == AF_INET6) {
                        *out_local_port = ntohs(((struct sockaddr_in6 *)&ss)->sin6_port);
                    }
                }
            }
            break;
        }
        (void)close(s);
    }
    freeaddrinfo(res);
    return fd;
}

static int k93_ml_rtsp_exchange(K93TLSStream *stream,
                                const char *req,
                                size_t req_len,
                                K93MoonlightRTSPResponse *out_resp) {
    if (k93_stream_write_all(stream, req, req_len) != K93_STREAM_OK) {
        return K93_ML_ERR_NETWORK;
    }
    uint8_t rx[8192];
    size_t rx_len = 0u;
    for (;;) {
        if (rx_len >= sizeof(rx)) {
            return K93_ML_ERR_OVERFLOW;
        }
        ssize_t n = k93_stream_read(stream, rx + rx_len, sizeof(rx) - rx_len);
        if (n < 0) {
            return (n == K93_STREAM_ERR_TIMEOUT) ? K93_ML_ERR_TIMEOUT : K93_ML_ERR_NETWORK;
        }
        if (n == 0) {
            return K93_ML_ERR_CLOSED;
        }
        rx_len += (size_t)n;
        size_t consumed = 0u;
        int rc = k93_ml_rtsp_parse_response(rx, rx_len, out_resp, &consumed);
        if (rc == K93_ML_OK) {
            return K93_ML_OK;
        }
        if (rc != K93_ML_ERR_TIMEOUT) {
            return rc;
        }
    }
}

K93MoonlightSession *k93_ml_session_create(const K93MoonlightConfig *cfg) {
    if (!cfg) {
        return NULL;
    }
    K93MoonlightSession *sess = (K93MoonlightSession *)calloc(1u, sizeof(K93MoonlightSession));
    if (!sess) {
        return NULL;
    }
    sess->cfg = *cfg;
    sess->video_fd = -1;
    sess->audio_fd = -1;
    sess->control_fd = -1;
    sess->state = K93_DESK_STATE_DISCONNECTED;
    sess->video_port = cfg->endpoint.video_port;
    sess->audio_port = cfg->endpoint.audio_port;
    sess->control_port = cfg->endpoint.control_port;
    sess->rtsp_port = cfg->endpoint.rtsp_port;
    (void)k93_ml_copy_cstr(sess->rtsp_host, sizeof(sess->rtsp_host), cfg->endpoint.host);

    if (k93_ml_identity_init(&sess->identity, NULL) != K93_ML_OK) {
        k93_ml_session_destroy(sess);
        return NULL;
    }
    if (k93_ml_depacketizer_init(&sess->depacketizer, cfg->output_format) != K93_ML_OK) {
        k93_ml_session_destroy(sess);
        return NULL;
    }
    sess->emit_frame_cap = K93_ML_MAX_FRAME_BYTES;
    sess->emit_frame_buf = (uint8_t *)malloc(sess->emit_frame_cap);
    if (!sess->emit_frame_buf) {
        k93_ml_session_destroy(sess);
        return NULL;
    }

    k93_ml_rtt_init(&sess->rtt);
    k93_ml_set_status(sess, "Ready");
    return sess;
}

void k93_ml_session_stop(K93MoonlightSession *sess) {
    if (!sess) {
        return;
    }
    if (sess->control_fd >= 0 && sess->stream_active) {
        uint8_t ctrl[16];
        size_t clen = 0u;
        uint8_t reason[4] = { 0u, 0u, 0u, 0u };
        if (k93_ml_ctrl_build_packet(K93_ML_CTRL_TERMINATION, reason, sizeof(reason),
                                     ctrl, sizeof(ctrl), &clen) == K93_ML_OK) {
            uint8_t pkt[32];
            size_t plen = 0u;
            if (k93_ml_enet_wrap(0u, K93_ML_ENET_CMD_DISCONNECT, 0u, ++sess->enet_seq,
                                 0u, ctrl, clen, pkt, sizeof(pkt), &plen) == K93_ML_OK) {
                (void)send(sess->control_fd, pkt, plen, 0);
            }
        }
    }
    if (sess->video_fd >= 0) {
        (void)close(sess->video_fd);
        sess->video_fd = -1;
    }
    if (sess->audio_fd >= 0) {
        (void)close(sess->audio_fd);
        sess->audio_fd = -1;
    }
    if (sess->control_fd >= 0) {
        (void)close(sess->control_fd);
        sess->control_fd = -1;
    }
    sess->stream_active = false;
    sess->state = K93_DESK_STATE_DISCONNECTED;
    k93_ml_depacketizer_reset(&sess->depacketizer);
    k93_ml_set_status(sess, "Disconnected");
}

void k93_ml_session_destroy(K93MoonlightSession *sess) {
    if (!sess) {
        return;
    }
    k93_ml_session_stop(sess);
    k93_ml_depacketizer_free(&sess->depacketizer);
    k93_ml_identity_wipe(&sess->identity);
    free(sess->emit_frame_buf);
    k93_ml_secure_zero(sess, sizeof(*sess));
    free(sess);
}

int k93_ml_session_query_serverinfo(K93MoonlightSession *sess,
                                    K93MoonlightServerInfo *out_info) {
    if (!sess) {
        return K93_ML_ERR_INVALID_ARG;
    }
    sess->state = K93_DESK_STATE_CONNECTING;
    k93_ml_set_status(sess, "Querying serverinfo");

    char path[256];
    int rc = k93_ml_build_serverinfo_path(&sess->identity, path, sizeof(path));
    if (rc != K93_ML_OK) {
        return rc;
    }
    char *body = (char *)malloc(65536u);
    if (!body) {
        return K93_ML_ERR_OOM;
    }
    int http_status = 0;
    size_t body_len = 0u;
    uint64_t t_req0 = k93_ml_now_us();
    rc = k93_ml_http_get(&sess->cfg.endpoint,
                         false,
                         path,
                         sess->cfg.connect_timeout_ms,
                         &http_status,
                         body,
                         65536u,
                         &body_len,
                         NULL);
    uint64_t t_req1 = k93_ml_now_us();
    if (rc != K93_ML_OK || http_status != 200) {
        free(body);
        sess->state = K93_DESK_STATE_ERROR;
        k93_ml_set_status(sess, "Serverinfo request failed");
        return (rc != K93_ML_OK) ? rc : K93_ML_ERR_PROTOCOL;
    }
    /* Seed real RTT immediately from /serverinfo round-trip (refined by UDP control pings). */
    (void)k93_ml_rtt_record_pong(&sess->rtt, 1u, t_req0, (t_req1 > t_req0) ? t_req1 : (t_req0 + 1000ULL));

    K93MoonlightServerInfo info;
    rc = k93_ml_parse_serverinfo_xml(body, body_len, &info);
    free(body);
    if (rc != K93_ML_OK) {
        sess->state = K93_DESK_STATE_ERROR;
        k93_ml_set_status(sess, "Invalid serverinfo XML");
        return rc;
    }

    sess->server_info = info;
    if (info.https_port != 0u && !sess->cfg.endpoint.is_wired_usb) {
        sess->cfg.endpoint.https_port = info.https_port;
    }
    if (out_info) {
        *out_info = info;
    }
    k93_ml_set_status(sess, info.pair_status ? "Paired host ready" : "Pairing required");
    return K93_ML_OK;
}

int k93_ml_session_pair_with_pin(K93MoonlightSession *sess, const char *pin) {
    if (!sess) {
        return K93_ML_ERR_INVALID_ARG;
    }
    if (k93_ml_validate_pin(pin) != K93_ML_OK) {
        return K93_ML_ERR_AUTH_PAIRING;
    }

    sess->state = K93_DESK_STATE_PAIRING;
    k93_ml_set_status(sess, "Pairing with host");

    uint8_t salt[16];
    uint8_t aes_key[16];
    uint8_t client_challenge[16];
    uint8_t enc_challenge[16];
    uint8_t client_secret[16];
    uint8_t server_challenge[16];
    char *cert_hex = NULL;
    char *query = NULL;
    char *path = NULL;
    char *body = NULL;
    int rc = K93_ML_ERR_AUTH_PAIRING;

    memset(salt, 0, sizeof(salt));
    memset(aes_key, 0, sizeof(aes_key));
    memset(client_challenge, 0, sizeof(client_challenge));
    memset(enc_challenge, 0, sizeof(enc_challenge));
    memset(client_secret, 0, sizeof(client_secret));
    memset(server_challenge, 0, sizeof(server_challenge));

    if (k93_random_bytes(salt, sizeof(salt)) != 0 ||
        k93_random_bytes(client_challenge, sizeof(client_challenge)) != 0 ||
        k93_random_bytes(client_secret, sizeof(client_secret)) != 0) {
        rc = K93_ML_ERR_CRYPTO;
        goto cleanup;
    }

    uint8_t gen = sess->server_info.server_generation ? sess->server_info.server_generation : 7u;
    rc = k93_ml_derive_pin_aes_key(salt, pin, gen, aes_key);
    if (rc != K93_ML_OK) {
        goto cleanup;
    }

    cert_hex = (char *)malloc(K93_ML_MAX_CERT_PEM_BYTES * 2u + 2u);
    query = (char *)malloc(K93_ML_MAX_CERT_PEM_BYTES * 2u + 256u);
    path = (char *)malloc(K93_ML_MAX_CERT_PEM_BYTES * 2u + 512u);
    body = (char *)malloc(32768u);
    if (!cert_hex || !query || !path || !body) {
        rc = K93_ML_ERR_OOM;
        goto cleanup;
    }

    /* Stage 1: getservercert */
    char salt_hex[33];
    if (k93_hex_encode(salt, sizeof(salt), salt_hex, sizeof(salt_hex)) != 0 ||
        k93_hex_encode(sess->identity.client_cert_pem,
                       sess->identity.client_cert_pem_len,
                       cert_hex,
                       K93_ML_MAX_CERT_PEM_BYTES * 2u + 2u) != 0) {
        rc = K93_ML_ERR_CRYPTO;
        goto cleanup;
    }
    int qn = snprintf(query, K93_ML_MAX_CERT_PEM_BYTES * 2u + 256u,
                      "phrase=getservercert&salt=%s&clientcert=%s", salt_hex, cert_hex);
    k93_ml_secure_zero(salt_hex, sizeof(salt_hex));
    if (qn < 0 || (size_t)qn >= K93_ML_MAX_CERT_PEM_BYTES * 2u + 256u) {
        rc = K93_ML_ERR_BUFFER_TOO_SMALL;
        goto cleanup;
    }
    K93MoonlightPairResponse presp;
    memset(&presp, 0, sizeof(presp));
    uint8_t chal_resp_enc[128];
    memset(chal_resp_enc, 0, sizeof(chal_resp_enc));
    uint8_t chal_resp_plain[128];
    memset(chal_resp_plain, 0, sizeof(chal_resp_plain));

    rc = k93_ml_build_pair_stage_path(&sess->identity, query, path,
                                      K93_ML_MAX_CERT_PEM_BYTES * 2u + 512u);
    if (rc != K93_ML_OK) {
        goto cleanup;
    }
    int http_status = 0;
    size_t body_len = 0u;
    rc = k93_ml_http_get(&sess->cfg.endpoint, false, path, sess->cfg.io_timeout_ms,
                         &http_status, body, 32768u, &body_len, NULL);
    if (rc != K93_ML_OK || http_status != 200) {
        rc = (rc != K93_ML_OK) ? rc : K93_ML_ERR_AUTH_PAIRING;
        goto cleanup;
    }
    rc = k93_ml_parse_pair_xml(body, body_len, &presp);
    if (rc != K93_ML_OK || !presp.paired) {
        rc = K93_ML_ERR_AUTH_PAIRING;
        goto cleanup;
    }

    /* Stage 2: clientchallenge */
    rc = k93_ml_aes128_ecb_encrypt(aes_key, client_challenge, enc_challenge, 16u);
    if (rc != K93_ML_OK) {
        goto cleanup;
    }
    char chal_hex[33];
    if (k93_hex_encode(enc_challenge, 16u, chal_hex, sizeof(chal_hex)) != 0) {
        rc = K93_ML_ERR_CRYPTO;
        goto cleanup;
    }
    (void)snprintf(query, 256u, "clientchallenge=%s", chal_hex);
    k93_ml_secure_zero(chal_hex, sizeof(chal_hex));
    rc = k93_ml_build_pair_stage_path(&sess->identity, query, path, 1024u);
    if (rc != K93_ML_OK) {
        goto cleanup;
    }
    rc = k93_ml_http_get(&sess->cfg.endpoint, false, path, sess->cfg.io_timeout_ms,
                         &http_status, body, 32768u, &body_len, NULL);
    if (rc != K93_ML_OK || http_status != 200) {
        rc = (rc != K93_ML_OK) ? rc : K93_ML_ERR_AUTH_PAIRING;
        goto cleanup;
    }
    rc = k93_ml_parse_pair_xml(body, body_len, &presp);
    if (rc != K93_ML_OK || !presp.paired || presp.challenge_resp_hex[0] == '\0') {
        rc = K93_ML_ERR_AUTH_PAIRING;
        goto cleanup;
    }

    size_t chal_resp_len = 0u;
    if (k93_hex_decode(presp.challenge_resp_hex,
                       strlen(presp.challenge_resp_hex),
                       chal_resp_enc,
                       sizeof(chal_resp_enc),
                       &chal_resp_len) != 0 ||
        chal_resp_len < 32u || (chal_resp_len % 16u) != 0u) {
        rc = K93_ML_ERR_AUTH_PAIRING;
        goto cleanup;
    }
    rc = k93_ml_aes128_ecb_decrypt(aes_key, chal_resp_enc, chal_resp_plain, chal_resp_len);
    if (rc != K93_ML_OK) {
        goto cleanup;
    }
    /* Last 16 bytes carry the server challenge */
    memcpy(server_challenge, chal_resp_plain + (chal_resp_len - 16u), 16u);
    k93_ml_secure_zero(chal_resp_plain, sizeof(chal_resp_plain));

    /* Stage 3: serverchallengeresp = AES128-ECB(aes_key, SHA256(server_challenge || cert_fp || client_secret)) */
    uint8_t hash_in[64];
    memcpy(hash_in, server_challenge, 16u);
    memcpy(hash_in + 16u, sess->identity.client_cert_sha256, 32u);
    memcpy(hash_in + 48u, client_secret, 16u);
    uint8_t resp_hash[32];
    k93_sha256(hash_in, sizeof(hash_in), resp_hash);
    k93_ml_secure_zero(hash_in, sizeof(hash_in));

    uint8_t resp_enc[32];
    rc = k93_ml_aes128_ecb_encrypt(aes_key, resp_hash, resp_enc, 32u);
    k93_ml_secure_zero(resp_hash, sizeof(resp_hash));
    if (rc != K93_ML_OK) {
        goto cleanup;
    }
    char resp_hex[65];
    if (k93_hex_encode(resp_enc, 32u, resp_hex, sizeof(resp_hex)) != 0) {
        rc = K93_ML_ERR_CRYPTO;
        goto cleanup;
    }
    k93_ml_secure_zero(resp_enc, sizeof(resp_enc));
    (void)snprintf(query, 256u, "serverchallengeresp=%s", resp_hex);
    k93_ml_secure_zero(resp_hex, sizeof(resp_hex));
    rc = k93_ml_build_pair_stage_path(&sess->identity, query, path, 1024u);
    if (rc != K93_ML_OK) {
        goto cleanup;
    }
    rc = k93_ml_http_get(&sess->cfg.endpoint, false, path, sess->cfg.io_timeout_ms,
                         &http_status, body, 32768u, &body_len, NULL);
    if (rc != K93_ML_OK || http_status != 200) {
        rc = (rc != K93_ML_OK) ? rc : K93_ML_ERR_AUTH_PAIRING;
        goto cleanup;
    }
    rc = k93_ml_parse_pair_xml(body, body_len, &presp);
    if (rc != K93_ML_OK || !presp.paired) {
        rc = K93_ML_ERR_AUTH_PAIRING;
        goto cleanup;
    }

    /* Stage 4: clientpairingsecret */
    uint8_t cpair[48];
    memcpy(cpair, client_secret, 16u);
    memcpy(cpair + 16u, sess->identity.client_cert_sha256, 32u);
    char cpair_hex[97];
    if (k93_hex_encode(cpair, sizeof(cpair), cpair_hex, sizeof(cpair_hex)) != 0) {
        k93_ml_secure_zero(cpair, sizeof(cpair));
        rc = K93_ML_ERR_CRYPTO;
        goto cleanup;
    }
    k93_ml_secure_zero(cpair, sizeof(cpair));
    (void)snprintf(query, 256u, "clientpairingsecret=%s", cpair_hex);
    k93_ml_secure_zero(cpair_hex, sizeof(cpair_hex));
    rc = k93_ml_build_pair_stage_path(&sess->identity, query, path, 1024u);
    if (rc != K93_ML_OK) {
        goto cleanup;
    }
    rc = k93_ml_http_get(&sess->cfg.endpoint, false, path, sess->cfg.io_timeout_ms,
                         &http_status, body, 32768u, &body_len, NULL);
    if (rc != K93_ML_OK || http_status != 200) {
        rc = (rc != K93_ML_OK) ? rc : K93_ML_ERR_AUTH_PAIRING;
        goto cleanup;
    }
    rc = k93_ml_parse_pair_xml(body, body_len, &presp);
    if (rc != K93_ML_OK || !presp.paired) {
        rc = K93_ML_ERR_AUTH_PAIRING;
        goto cleanup;
    }

    /* Stage 5: pairchallenge over HTTPS (or HTTP when TLS disabled on loopback test) */
    rc = k93_ml_build_pair_stage_path(&sess->identity, "phrase=pairchallenge", path, 1024u);
    if (rc != K93_ML_OK) {
        goto cleanup;
    }
    bool use_https = (sess->cfg.endpoint.tls_enabled && k93_tls_is_available());
    char peer_fp[65];
    peer_fp[0] = '\0';
    rc = k93_ml_http_get(&sess->cfg.endpoint, use_https, path, sess->cfg.io_timeout_ms,
                         &http_status, body, 32768u, &body_len, peer_fp);
    if (rc != K93_ML_OK || http_status != 200) {
        rc = (rc != K93_ML_OK) ? rc : K93_ML_ERR_AUTH_PAIRING;
        goto cleanup;
    }
    rc = k93_ml_parse_pair_xml(body, body_len, &presp);
    if (rc != K93_ML_OK || !presp.paired) {
        rc = K93_ML_ERR_AUTH_PAIRING;
        goto cleanup;
    }
    if (peer_fp[0] != '\0' && sess->cfg.endpoint.cert_fingerprint_sha256[0] == '\0') {
        (void)k93_ml_copy_cstr(sess->cfg.endpoint.cert_fingerprint_sha256,
                               sizeof(sess->cfg.endpoint.cert_fingerprint_sha256),
                               peer_fp);
    }

    sess->server_info.pair_status = true;
    k93_ml_set_status(sess, "Paired successfully");
    rc = K93_ML_OK;

cleanup:
    k93_ml_secure_zero(&presp, sizeof(presp));
    k93_ml_secure_zero(chal_resp_enc, sizeof(chal_resp_enc));
    k93_ml_secure_zero(chal_resp_plain, sizeof(chal_resp_plain));
    k93_ml_secure_zero(salt, sizeof(salt));
    k93_ml_secure_zero(aes_key, sizeof(aes_key));
    k93_ml_secure_zero(client_challenge, sizeof(client_challenge));
    k93_ml_secure_zero(enc_challenge, sizeof(enc_challenge));
    k93_ml_secure_zero(client_secret, sizeof(client_secret));
    k93_ml_secure_zero(server_challenge, sizeof(server_challenge));
    if (cert_hex) {
        k93_ml_secure_zero(cert_hex, K93_ML_MAX_CERT_PEM_BYTES * 2u + 2u);
        free(cert_hex);
    }
    if (query) {
        k93_ml_secure_zero(query, K93_ML_MAX_CERT_PEM_BYTES * 2u + 256u);
        free(query);
    }
    if (path) {
        k93_ml_secure_zero(path, K93_ML_MAX_CERT_PEM_BYTES * 2u + 512u);
        free(path);
    }
    if (body) {
        k93_ml_secure_zero(body, 32768u);
        free(body);
    }
    if (rc != K93_ML_OK) {
        sess->state = K93_DESK_STATE_ERROR;
        k93_ml_set_status(sess, "Pairing failed");
    }
    return rc;
}

int k93_ml_session_fetch_applist(K93MoonlightSession *sess,
                                 K93MoonlightAppEntry *out_apps,
                                 size_t max_apps,
                                 size_t *out_count) {
    if (!sess || !out_count) {
        return K93_ML_ERR_INVALID_ARG;
    }
    *out_count = 0u;
    char path[256];
    int rc = k93_ml_build_applist_path(&sess->identity, path, sizeof(path));
    if (rc != K93_ML_OK) {
        return rc;
    }
    char *body = (char *)malloc(65536u);
    if (!body) {
        return K93_ML_ERR_OOM;
    }
    bool use_https = (sess->cfg.endpoint.tls_enabled && k93_tls_is_available());
    int http_status = 0;
    size_t body_len = 0u;
    rc = k93_ml_http_get(&sess->cfg.endpoint, use_https, path, sess->cfg.io_timeout_ms,
                         &http_status, body, 65536u, &body_len, NULL);
    if (rc != K93_ML_OK || http_status != 200) {
        free(body);
        return (rc != K93_ML_OK) ? rc : K93_ML_ERR_PROTOCOL;
    }
    rc = k93_ml_parse_applist_xml(body, body_len, out_apps, max_apps, out_count);
    free(body);
    return rc;
}

int k93_ml_session_start_stream(K93MoonlightSession *sess,
                                uint32_t app_id,
                                bool use_https_launch) {
    if (!sess) {
        return K93_ML_ERR_INVALID_ARG;
    }
    k93_ml_session_stop(sess);
    sess->state = K93_DESK_STATE_CONNECTING;
    k93_ml_set_status(sess, "Launching remote session");

    /* 1. HTTP/HTTPS /launch or /resume */
    bool is_resume = (sess->server_info.current_game != 0u &&
                      sess->server_info.current_game == app_id);
    char launch_path[1024];
    int rc = k93_ml_build_launch_path(&sess->identity, &sess->cfg, app_id, is_resume,
                                      launch_path, sizeof(launch_path));
    if (rc != K93_ML_OK) {
        return rc;
    }
    char *body = (char *)malloc(32768u);
    if (!body) {
        return K93_ML_ERR_OOM;
    }
    bool do_https = (use_https_launch && sess->cfg.endpoint.tls_enabled && k93_tls_is_available());
    int http_status = 0;
    size_t body_len = 0u;
    rc = k93_ml_http_get(&sess->cfg.endpoint, do_https, launch_path, sess->cfg.connect_timeout_ms,
                         &http_status, body, 32768u, &body_len, NULL);
    k93_ml_secure_zero(launch_path, sizeof(launch_path));
    if (rc != K93_ML_OK || http_status != 200) {
        free(body);
        sess->state = K93_DESK_STATE_ERROR;
        k93_ml_set_status(sess, "Launch request failed");
        return (rc != K93_ML_OK) ? rc : K93_ML_ERR_PROTOCOL;
    }

    K93MoonlightLaunchResult lres;
    rc = k93_ml_parse_launch_xml(body, body_len, &lres);
    free(body);
    if (rc != K93_ML_OK) {
        sess->state = K93_DESK_STATE_ERROR;
        k93_ml_set_status(sess, "Launch rejected by host");
        return rc;
    }

    /* Enforce Wired USB 127.0.0.1 loopback or Tailscale/MagicDNS endpoint even if sessionUrl0 advertises LAN IP */
    bool prefer_endpoint_host = (sess->cfg.endpoint.is_wired_usb ||
                                 k93_ml_is_tailscale_host(sess->cfg.endpoint.host) ||
                                 lres.rtsp_host[0] == '\0' ||
                                 strcmp(lres.rtsp_host, "0.0.0.0") == 0 ||
                                 strcmp(lres.rtsp_host, "::") == 0);
    if (sess->cfg.endpoint.is_wired_usb) {
        (void)k93_ml_copy_cstr(sess->rtsp_host, sizeof(sess->rtsp_host), "127.0.0.1");
    } else if (prefer_endpoint_host) {
        (void)k93_ml_copy_cstr(sess->rtsp_host, sizeof(sess->rtsp_host), sess->cfg.endpoint.host);
    } else {
        (void)k93_ml_copy_cstr(sess->rtsp_host, sizeof(sess->rtsp_host), lres.rtsp_host);
    }
    sess->rtsp_port = (lres.rtsp_port != 0u) ? lres.rtsp_port : sess->cfg.endpoint.rtsp_port;

    /* 2. TCP RTSP OPTIONS -> DESCRIBE -> SETUP -> ANNOUNCE -> PLAY */
    k93_ml_set_status(sess, "Negotiating RTSP H.264 SDR");
    K93TLSStreamConfig rtsp_tcfg;
    k93_tls_config_init(&rtsp_tcfg, false);
    rtsp_tcfg.timeout_ms = sess->cfg.connect_timeout_ms;

    K93TLSStream *rtsp = NULL;
    int rtsp_src = k93_stream_connect(sess->rtsp_host, sess->rtsp_port, &rtsp_tcfg, &rtsp);
    if ((rtsp_src != K93_STREAM_OK || !rtsp) &&
        !prefer_endpoint_host &&
        sess->cfg.endpoint.host[0] != '\0' &&
        strcmp(sess->rtsp_host, sess->cfg.endpoint.host) != 0) {
        /* Fallback to configured endpoint host (NAT / VPN / Tailscale port-forward). */
        (void)k93_ml_copy_cstr(sess->rtsp_host, sizeof(sess->rtsp_host), sess->cfg.endpoint.host);
        rtsp_src = k93_stream_connect(sess->rtsp_host, sess->rtsp_port, &rtsp_tcfg, &rtsp);
    }
    if (rtsp_src != K93_STREAM_OK || !rtsp) {
        sess->state = K93_DESK_STATE_ERROR;
        k93_ml_set_status(sess, (rtsp_src == K93_STREAM_ERR_TIMEOUT)
                                    ? "RTSP TCP connect timed out"
                                    : "RTSP TCP connect failed");
        return (rtsp_src == K93_STREAM_ERR_TIMEOUT) ? K93_ML_ERR_TIMEOUT : K93_ML_ERR_NETWORK;
    }

    char rtsp_req[4096];
    size_t rtsp_req_len = 0u;
    K93MoonlightRTSPResponse resp;
    uint32_t cseq = 1u;
    sess->rtsp_session_id[0] = '\0';
    sess->ping_payload[0] = '\0';

    /* OPTIONS */
    uint64_t t_opt0 = k93_ml_now_us();
    rc = k93_ml_rtsp_build_options(sess->rtsp_host, sess->rtsp_port, cseq++,
                                   rtsp_req, sizeof(rtsp_req), &rtsp_req_len);
    if (rc == K93_ML_OK) {
        rc = k93_ml_rtsp_exchange(rtsp, rtsp_req, rtsp_req_len, &resp);
    }
    uint64_t t_opt1 = k93_ml_now_us();
    if (rc != K93_ML_OK || resp.status_code != 200) {
        k93_stream_close(rtsp);
        sess->state = K93_DESK_STATE_ERROR;
        k93_ml_set_status(sess, "RTSP OPTIONS failed");
        return (rc != K93_ML_OK) ? rc : K93_ML_ERR_PROTOCOL;
    }
    (void)k93_ml_rtt_record_pong(&sess->rtt, 1u, t_opt0, (t_opt1 > t_opt0) ? t_opt1 : (t_opt0 + 1000ULL));

    /* DESCRIBE */
    rc = k93_ml_rtsp_build_describe(sess->rtsp_host, sess->rtsp_port, cseq++,
                                    rtsp_req, sizeof(rtsp_req), &rtsp_req_len);
    if (rc == K93_ML_OK) {
        rc = k93_ml_rtsp_exchange(rtsp, rtsp_req, rtsp_req_len, &resp);
    }
    if (rc != K93_ML_OK || resp.status_code != 200) {
        k93_stream_close(rtsp);
        sess->state = K93_DESK_STATE_ERROR;
        k93_ml_set_status(sess, "RTSP DESCRIBE failed");
        return (rc != K93_ML_OK) ? rc : K93_ML_ERR_PROTOCOL;
    }
    if (resp.server_forces_non_h264) {
        k93_stream_close(rtsp);
        sess->state = K93_DESK_STATE_ERROR;
        k93_ml_set_status(sess, "Host forced unsupported HEVC/AV1 codec");
        return K93_ML_ERR_UNSUPPORTED_CODEC;
    }
    if (resp.video_port != 0u) sess->video_port = resp.video_port;
    if (resp.audio_port != 0u) sess->audio_port = resp.audio_port;

    /* SETUP audio (optional) */
    if (sess->cfg.audio_enabled) {
        rc = k93_ml_rtsp_build_setup("audio/0/0", cseq++, sess->rtsp_session_id,
                                     sess->audio_port, rtsp_req, sizeof(rtsp_req), &rtsp_req_len);
        if (rc == K93_ML_OK) {
            rc = k93_ml_rtsp_exchange(rtsp, rtsp_req, rtsp_req_len, &resp);
        }
        if (rc != K93_ML_OK || resp.status_code != 200) {
            k93_stream_close(rtsp);
            sess->state = K93_DESK_STATE_ERROR;
            k93_ml_set_status(sess, "RTSP SETUP audio failed");
            return (rc != K93_ML_OK) ? rc : K93_ML_ERR_PROTOCOL;
        }
        if (resp.session_id[0] != '\0') {
            (void)k93_ml_copy_cstr(sess->rtsp_session_id, sizeof(sess->rtsp_session_id), resp.session_id);
        }
        if (resp.server_port != 0u) {
            sess->audio_port = resp.server_port;
        }
    }

    /* SETUP video */
    rc = k93_ml_rtsp_build_setup("video/0/0", cseq++, sess->rtsp_session_id,
                                 sess->video_port, rtsp_req, sizeof(rtsp_req), &rtsp_req_len);
    if (rc == K93_ML_OK) {
        rc = k93_ml_rtsp_exchange(rtsp, rtsp_req, rtsp_req_len, &resp);
    }
    if (rc != K93_ML_OK || resp.status_code != 200) {
        k93_stream_close(rtsp);
        sess->state = K93_DESK_STATE_ERROR;
        k93_ml_set_status(sess, "RTSP SETUP video failed");
        return (rc != K93_ML_OK) ? rc : K93_ML_ERR_PROTOCOL;
    }
    if (resp.session_id[0] != '\0') {
        (void)k93_ml_copy_cstr(sess->rtsp_session_id, sizeof(sess->rtsp_session_id), resp.session_id);
    }
    if (resp.server_port != 0u) {
        sess->video_port = resp.server_port;
    }
    if (resp.ping_payload[0] != '\0') {
        (void)k93_ml_copy_cstr(sess->ping_payload, sizeof(sess->ping_payload), resp.ping_payload);
    }

    /* SETUP control */
    rc = k93_ml_rtsp_build_setup("control/13/0", cseq++, sess->rtsp_session_id,
                                 sess->control_port, rtsp_req, sizeof(rtsp_req), &rtsp_req_len);
    if (rc == K93_ML_OK) {
        rc = k93_ml_rtsp_exchange(rtsp, rtsp_req, rtsp_req_len, &resp);
    }
    if (rc != K93_ML_OK || resp.status_code != 200) {
        k93_stream_close(rtsp);
        sess->state = K93_DESK_STATE_ERROR;
        k93_ml_set_status(sess, "RTSP SETUP control failed");
        return (rc != K93_ML_OK) ? rc : K93_ML_ERR_PROTOCOL;
    }
    if (resp.server_port != 0u) {
        sess->control_port = resp.server_port;
    }

    /* ANNOUNCE (H.264 8-bit SDR SDP) */
    rc = k93_ml_rtsp_build_announce(&sess->cfg, cseq++, sess->rtsp_session_id,
                                    rtsp_req, sizeof(rtsp_req), &rtsp_req_len);
    if (rc == K93_ML_OK) {
        rc = k93_ml_rtsp_exchange(rtsp, rtsp_req, rtsp_req_len, &resp);
    }
    if (rc != K93_ML_OK || resp.status_code != 200) {
        k93_stream_close(rtsp);
        sess->state = K93_DESK_STATE_ERROR;
        k93_ml_set_status(sess, "RTSP ANNOUNCE failed");
        return (rc != K93_ML_OK) ? rc : K93_ML_ERR_PROTOCOL;
    }

    /* PLAY */
    rc = k93_ml_rtsp_build_play(cseq++, sess->rtsp_session_id,
                                rtsp_req, sizeof(rtsp_req), &rtsp_req_len);
    if (rc == K93_ML_OK) {
        rc = k93_ml_rtsp_exchange(rtsp, rtsp_req, rtsp_req_len, &resp);
    }
    k93_stream_close(rtsp);
    if (rc != K93_ML_OK || resp.status_code != 200) {
        sess->state = K93_DESK_STATE_ERROR;
        k93_ml_set_status(sess, "RTSP PLAY failed");
        return (rc != K93_ML_OK) ? rc : K93_ML_ERR_PROTOCOL;
    }

    /* 3. Open non-blocking UDP Video / Control / Audio sockets */
    sess->video_fd = k93_ml_open_udp_connected(sess->rtsp_host, sess->video_port, NULL);
    sess->control_fd = k93_ml_open_udp_connected(sess->rtsp_host, sess->control_port, NULL);
    if (sess->cfg.audio_enabled && sess->audio_port != 0u) {
        sess->audio_fd = k93_ml_open_udp_connected(sess->rtsp_host, sess->audio_port, NULL);
    }
    if (sess->video_fd < 0 || sess->control_fd < 0) {
        k93_ml_session_stop(sess);
        sess->state = K93_DESK_STATE_ERROR;
        k93_ml_set_status(sess, "Failed to open UDP media sockets");
        return K93_ML_ERR_NETWORK;
    }

    /* Send UDP video punch/ping packet (Sunshine/Moonlight association) */
    uint8_t vping[20];
    if (sess->ping_payload[0] != '\0') {
        size_t plen = strlen(sess->ping_payload);
        if (plen > 16u) plen = 16u;
        memcpy(vping, sess->ping_payload, plen);
        k93_ml_store_be32(vping + plen, 0u);
        (void)send(sess->video_fd, vping, plen + 4u, 0);
        if (sess->audio_fd >= 0) {
            (void)send(sess->audio_fd, vping, plen + 4u, 0);
        }
    } else {
        static const uint8_t legacy_ping[4] = { 0x50u, 0x49u, 0x4Eu, 0x47u };
        (void)send(sess->video_fd, legacy_ping, sizeof(legacy_ping), 0);
        if (sess->audio_fd >= 0) {
            (void)send(sess->audio_fd, legacy_ping, sizeof(legacy_ping), 0);
        }
    }

    /* Send ENet CONNECT + Control START_B */
    uint8_t ctrl_start[16];
    size_t ctrl_len = 0u;
    static const uint8_t start_payload[1] = { 0u };
    if (k93_ml_ctrl_build_packet(K93_ML_CTRL_START_B, start_payload, sizeof(start_payload),
                                 ctrl_start, sizeof(ctrl_start), &ctrl_len) == K93_ML_OK) {
        uint8_t enet_pkt[48];
        size_t enet_len = 0u;
        if (k93_ml_enet_wrap(0u, K93_ML_ENET_CMD_SEND_RELIABLE, 0u, ++sess->enet_seq,
                             (uint16_t)(k93_ml_now_us() / 1000ULL),
                             ctrl_start, ctrl_len, enet_pkt, sizeof(enet_pkt), &enet_len) == K93_ML_OK) {
            ssize_t sent = send(sess->control_fd, enet_pkt, enet_len, 0);
            if (sent > 0) {
                sess->bytes_sent += (uint64_t)sent;
            }
        }
    }

    uint64_t now = k93_ml_now_us();
    sess->stream_active = true;
    sess->use_nv_framing = false;
    sess->state = K93_DESK_STATE_STREAMING;
    sess->window_start_us = now;
    sess->window_bytes = 0u;
    sess->window_frames = 0u;
    sess->last_heartbeat_us = now;
    k93_ml_set_status(sess, sess->cfg.endpoint.is_wired_usb
                            ? "Streaming H.264 (Wired USB)"
                            : "Streaming H.264 8-bit SDR");
    return K93_ML_OK;
}

static int k93_ml_send_control_framed(K93MoonlightSession *sess,
                                      K93MoonlightENetCommand cmd,
                                      uint8_t channel_id,
                                      const uint8_t *ctrl_pkt,
                                      size_t ctrl_len) {
    if (!sess || sess->control_fd < 0 || !ctrl_pkt || ctrl_len == 0u) {
        return K93_ML_ERR_STATE;
    }
    uint8_t wire[K93_ML_MAX_INPUT_PKT_BYTES + 64u];
    size_t wire_len = 0u;
    int rc = k93_ml_enet_wrap(0u,
                              cmd,
                              channel_id,
                              ++sess->enet_seq,
                              (uint16_t)(k93_ml_now_us() / 1000ULL),
                              ctrl_pkt,
                              ctrl_len,
                              wire,
                              sizeof(wire),
                              &wire_len);
    if (rc != K93_ML_OK) {
        return rc;
    }
    ssize_t sent = send(sess->control_fd, wire, wire_len, 0);
    if (sent < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return K93_ML_ERR_TIMEOUT;
        }
        return K93_ML_ERR_NETWORK;
    }
    sess->bytes_sent += (uint64_t)sent;
    return K93_ML_OK;
}

int k93_ml_session_request_idr(K93MoonlightSession *sess) {
    if (!sess || !sess->stream_active || sess->control_fd < 0) {
        return K93_ML_ERR_STATE;
    }
    uint8_t body[12];
    memset(body, 0, sizeof(body));
    uint8_t ctrl[32];
    size_t clen = 0u;
    int rc = k93_ml_ctrl_build_packet(K93_ML_CTRL_IDR_FRAME, body, sizeof(body),
                                      ctrl, sizeof(ctrl), &clen);
    if (rc != K93_ML_OK) {
        return rc;
    }
    return k93_ml_send_control_framed(sess, K93_ML_ENET_CMD_SEND_RELIABLE, 1u, ctrl, clen);
}

int k93_ml_session_send_heartbeat(K93MoonlightSession *sess) {
    if (!sess || !sess->stream_active || sess->control_fd < 0) {
        return K93_ML_ERR_STATE;
    }
    uint64_t now = k93_ml_now_us();
    uint8_t ctrl[32];
    size_t clen = 0u;
    int rc = k93_ml_build_ping_packet(&sess->rtt, now, ctrl, sizeof(ctrl), &clen);
    if (rc != K93_ML_OK) {
        return rc;
    }
    sess->last_heartbeat_us = now;
    return k93_ml_send_control_framed(sess, K93_ML_ENET_CMD_PING, 0u, ctrl, clen);
}

static int k93_ml_send_input_payload(K93MoonlightSession *sess,
                                     const uint8_t *plain,
                                     size_t plain_len) {
    uint8_t enc_buf[K93_ML_MAX_INPUT_PKT_BYTES + K93_ML_INPUT_ENC_HEADER_SIZE];
    const uint8_t *send_payload = plain;
    size_t send_len = plain_len;

    if (sess->cfg.encrypt_input) {
        size_t elen = 0u;
        int rc = k93_ml_encrypt_input_packet(sess->identity.rikey,
                                             sess->identity.rikeyid,
                                             ++sess->input_seq,
                                             plain,
                                             plain_len,
                                             enc_buf,
                                             sizeof(enc_buf),
                                             &elen);
        if (rc != K93_ML_OK) {
            return rc;
        }
        send_payload = enc_buf;
        send_len = elen;
    }

    uint8_t ctrl[K93_ML_MAX_INPUT_PKT_BYTES + K93_ML_INPUT_ENC_HEADER_SIZE + 8u];
    size_t clen = 0u;
    int rc = k93_ml_ctrl_build_packet(K93_ML_CTRL_INPUT_DATA, send_payload, send_len,
                                      ctrl, sizeof(ctrl), &clen);
    if (rc != K93_ML_OK) {
        return rc;
    }
    return k93_ml_send_control_framed(sess, K93_ML_ENET_CMD_SEND_UNRELIABLE, 2u, ctrl, clen);
}

int k93_ml_session_send_input(K93MoonlightSession *sess, const K93DeskInputEvent *ev) {
    if (!sess || !ev) {
        return K93_ML_ERR_INVALID_ARG;
    }
    if (!sess->stream_active || sess->control_fd < 0) {
        return K93_ML_ERR_STATE;
    }
    uint8_t raw[128];
    size_t raw_len = 0u;
    int rc = k93_ml_encode_desk_input_event(ev, raw, sizeof(raw), &raw_len);
    if (rc != K93_ML_OK) {
        return rc;
    }
    rc = k93_ml_send_input_payload(sess, raw, raw_len);
    if (rc == K93_ML_OK && ev->kind == K93_DESK_INPUT_SPECIAL_COMBO) {
        /* Automatically follow special combo press with matching key release */
        K93DeskInputEvent up_ev = *ev;
        up_ev.kind = K93_DESK_INPUT_KEY;
        up_ev.pressed = false;
        switch (ev->combo) {
            case K93_DESK_COMBO_CTRL_ALT_DEL:
                up_ev.vk_code = 0x2Eu;
                up_ev.modifiers = (uint8_t)(K93_DESK_MOD_CTRL | K93_DESK_MOD_ALT);
                break;
            case K93_DESK_COMBO_ALT_TAB:
                up_ev.vk_code = 0x09u;
                up_ev.modifiers = K93_DESK_MOD_ALT;
                break;
            case K93_DESK_COMBO_WIN_KEY:
                up_ev.vk_code = 0x5Bu;
                up_ev.modifiers = K93_DESK_MOD_SUPER;
                break;
            case K93_DESK_COMBO_ESC:
                up_ev.vk_code = 0x1Bu;
                up_ev.modifiers = 0u;
                break;
            case K93_DESK_COMBO_PRINT_SCREEN:
                up_ev.vk_code = 0x2Cu;
                up_ev.modifiers = 0u;
                break;
            case K93_DESK_COMBO_CTRL_C:
                up_ev.vk_code = 'C';
                up_ev.modifiers = K93_DESK_MOD_CTRL;
                break;
            case K93_DESK_COMBO_CTRL_V:
                up_ev.vk_code = 'V';
                up_ev.modifiers = K93_DESK_MOD_CTRL;
                break;
            default:
                return rc;
        }
        if (k93_ml_encode_desk_input_event(&up_ev, raw, sizeof(raw), &raw_len) == K93_ML_OK) {
            (void)k93_ml_send_input_payload(sess, raw, raw_len);
        }
    }
    return rc;
}

int k93_ml_session_send_gamepad(K93MoonlightSession *sess, const K93MoonlightGamepadState *gp) {
    if (!sess || !gp) {
        return K93_ML_ERR_INVALID_ARG;
    }
    if (!sess->stream_active || sess->control_fd < 0) {
        return K93_ML_ERR_STATE;
    }
    uint8_t raw[64];
    size_t raw_len = 0u;
    int rc = k93_ml_encode_gamepad(gp, raw, sizeof(raw), &raw_len);
    if (rc != K93_ML_OK) {
        return rc;
    }
    return k93_ml_send_input_payload(sess, raw, raw_len);
}

static void k93_ml_handle_video_datagram(K93MoonlightSession *sess,
                                         const uint8_t *buf,
                                         size_t len,
                                         uint64_t now_us) {
    if (len < K93_RTP_HEADER_SIZE || (buf[0] >> 6) != 2u) {
        return;
    }
    uint8_t pt = (uint8_t)(buf[1] & 0x7Fu);
    if (pt == K93_ML_RTP_PT_FEC_XOR) {
        /* Compact XOR FEC packet: RTP(12) + base_seq(2 BE) + count(1) + rsv(1) + parity */
        if (len > K93_RTP_HEADER_SIZE + 4u) {
            uint16_t base_seq = k93_ml_load_be16(buf + K93_RTP_HEADER_SIZE);
            uint8_t count = buf[K93_RTP_HEADER_SIZE + 2u];
            (void)k93_ml_depacketizer_feed_fec_xor(&sess->depacketizer,
                                                   base_seq,
                                                   count,
                                                   buf + K93_RTP_HEADER_SIZE + 4u,
                                                   len - (K93_RTP_HEADER_SIZE + 4u),
                                                   now_us);
        }
        return;
    }

    bool is_nv = sess->use_nv_framing || (pt == K93_ML_RTP_PT_NV_VIDEO);
    if (!is_nv && len >= K93_RTP_HEADER_SIZE + 20u) {
        /* Auto-detect NV_VIDEO_PACKET when SOF payload starts with Annex-B start code at +16 */
        const uint8_t *nv = buf + K93_RTP_HEADER_SIZE;
        if ((nv[8] & K93_ML_NV_FLAG_SOF) != 0u && nv[9] == 0u &&
            nv[16] == 0x00u && nv[17] == 0x00u &&
            (nv[18] == 0x01u || (nv[18] == 0x00u && nv[19] == 0x01u))) {
            is_nv = true;
            sess->use_nv_framing = true;
        }
    }

    if (is_nv) {
        (void)k93_ml_depacketizer_feed_nv_packet(&sess->depacketizer, buf, len, now_us);
    } else {
        (void)k93_ml_depacketizer_feed_rtp(&sess->depacketizer, buf, len, now_us);
    }
}

int k93_ml_session_poll(K93MoonlightSession *sess,
                        uint32_t timeout_ms,
                        const K93MoonlightPollCallbacks *cbs) {
    if (!sess) {
        return K93_ML_ERR_INVALID_ARG;
    }
    if (!sess->stream_active || sess->video_fd < 0 || sess->control_fd < 0) {
        return K93_ML_ERR_STATE;
    }

    struct pollfd pfds[3];
    nfds_t nfds = 0u;
    int video_idx = -1;
    int control_idx = -1;
    int audio_idx = -1;

    video_idx = (int)nfds;
    pfds[nfds].fd = sess->video_fd;
    pfds[nfds].events = POLLIN;
    pfds[nfds].revents = 0;
    nfds++;

    control_idx = (int)nfds;
    pfds[nfds].fd = sess->control_fd;
    pfds[nfds].events = POLLIN;
    pfds[nfds].revents = 0;
    nfds++;

    if (sess->audio_fd >= 0) {
        audio_idx = (int)nfds;
        pfds[nfds].fd = sess->audio_fd;
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        nfds++;
    }

    int p_timeout = (timeout_ms > (uint32_t)INT_MAX) ? INT_MAX : (int)timeout_ms;
    int prc = poll(pfds, nfds, p_timeout);
    if (prc < 0) {
        if (errno == EINTR) {
            return K93_ML_OK;
        }
        return K93_ML_ERR_NETWORK;
    }

    uint64_t now_us = k93_ml_now_us();
    uint8_t rx[2048];

    /* 1. Drain UDP video packets (capped per poll to stay responsive) */
    if (video_idx >= 0 && (pfds[video_idx].revents & POLLIN)) {
        for (int burst = 0; burst < 64; burst++) {
            ssize_t n = recv(sess->video_fd, rx, sizeof(rx), 0);
            if (n <= 0) {
                break;
            }
            sess->bytes_received += (uint64_t)n;
            sess->window_bytes += (uint64_t)n;
            k93_ml_handle_video_datagram(sess, rx, (size_t)n, now_us);
        }
    }

    /* Emit completed H.264 frames from K93FrameRing */
    K93DeskVideoFrame frame;
    while (k93_ml_depacketizer_pop_frame(&sess->depacketizer,
                                         sess->emit_frame_buf,
                                         sess->emit_frame_cap,
                                         &frame) == 1) {
        frame.width = sess->cfg.width;
        frame.height = sess->cfg.height;
        sess->window_frames++;
        if (cbs && cbs->on_video_frame) {
            cbs->on_video_frame(&frame, cbs->user_ctx);
        }
    }

    if (k93_ml_depacketizer_take_idr_request(&sess->depacketizer)) {
        (void)k93_ml_session_request_idr(sess);
    }

    /* 2. Drain UDP audio packets */
    if (audio_idx >= 0 && (pfds[audio_idx].revents & POLLIN)) {
        for (int burst = 0; burst < 16; burst++) {
            ssize_t n = recv(sess->audio_fd, rx, sizeof(rx), 0);
            if (n <= 0) {
                break;
            }
            sess->bytes_received += (uint64_t)n;
            sess->window_bytes += (uint64_t)n;
            const uint8_t *pcm = rx;
            size_t pcm_len = (size_t)n;
            if (pcm_len >= K93_RTP_HEADER_SIZE && (rx[0] >> 6) == 2u) {
                uint16_t aseq = 0u;
                uint32_t ats = 0u;
                bool amarker = false;
                uint8_t apt = 0u;
                size_t aoff = 0u;
                size_t alen = 0u;
                if (k93_ml_parse_rtp_header(rx, (size_t)n, &aseq, &ats, &amarker, &apt, &aoff, &alen) == K93_ML_OK) {
                    pcm = rx + aoff;
                    pcm_len = alen;
                } else {
                    continue;
                }
            }
            if (pcm_len >= 4u && cbs && cbs->on_audio_pcm) {
                K93DeskAudioPacket apkt;
                apkt.pcm_bytes = pcm;
                apkt.byte_length = pcm_len & ~(size_t)3u;
                apkt.sample_rate = 48000u;
                apkt.channels = 2u;
                apkt.pts_us = now_us;
                cbs->on_audio_pcm(&apkt, cbs->user_ctx);
            }
        }
    }

    /* 3. Drain UDP control packets (PONG RTT & TERMINATION) */
    if (control_idx >= 0 && (pfds[control_idx].revents & POLLIN)) {
        for (int burst = 0; burst < 16; burst++) {
            ssize_t n = recv(sess->control_fd, rx, sizeof(rx), 0);
            if (n <= 0) {
                break;
            }
            sess->bytes_received += (uint64_t)n;
            const uint8_t *ctrl_ptr = rx;
            size_t ctrl_len = (size_t)n;

            K93MoonlightENetCommand ecmd = K93_ML_ENET_CMD_NONE;
            const uint8_t *epay = NULL;
            size_t eplen = 0u;
            if (k93_ml_enet_unwrap(rx, (size_t)n, NULL, &ecmd, NULL, NULL, NULL, &epay, &eplen) == K93_ML_OK) {
                if (ecmd == K93_ML_ENET_CMD_DISCONNECT) {
                    if (cbs && cbs->on_termination) {
                        cbs->on_termination(0u, cbs->user_ctx);
                    }
                    k93_ml_session_stop(sess);
                    return K93_ML_ERR_CLOSED;
                }
                if (ecmd == K93_ML_ENET_CMD_PONG && sess->last_heartbeat_us > 0u &&
                    now_us >= sess->last_heartbeat_us) {
                    (void)k93_ml_rtt_record_pong(&sess->rtt,
                                                 (sess->rtt.next_seq > 0u) ? sess->rtt.next_seq : 1u,
                                                 sess->last_heartbeat_us,
                                                 now_us);
                }
                if (epay && eplen >= K93_ML_CTRL_HEADER_SIZE) {
                    ctrl_ptr = epay;
                    ctrl_len = eplen;
                } else {
                    continue;
                }
            }

            K93MoonlightCtrlType ctype = K93_ML_CTRL_TERMINATION;
            const uint8_t *cpay = NULL;
            size_t cplen = 0u;
            if (k93_ml_ctrl_parse_packet(ctrl_ptr, ctrl_len, &ctype, &cpay, &cplen) != K93_ML_OK) {
                continue;
            }
            if (ctype == K93_ML_CTRL_PERIODIC_PONG) {
                uint32_t seq = 0u;
                uint64_t ts = 0u;
                if (k93_ml_parse_pong_packet(ctrl_ptr, ctrl_len, &seq, &ts) == K93_ML_OK) {
                    (void)k93_ml_rtt_record_pong(&sess->rtt, seq, ts, now_us);
                }
            } else if (ctype == K93_ML_CTRL_TERMINATION) {
                uint32_t reason = (cpay && cplen >= 4u) ? k93_ml_load_be32(cpay) : 0u;
                if (cbs && cbs->on_termination) {
                    cbs->on_termination(reason, cbs->user_ctx);
                }
                k93_ml_session_stop(sess);
                return K93_ML_ERR_CLOSED;
            }
        }
    }

    /* 4. Periodic heartbeat & rolling FPS/bitrate stats update */
    if (now_us > sess->last_heartbeat_us &&
        (now_us - sess->last_heartbeat_us) >= K93_ML_HEARTBEAT_INTERVAL_US) {
        (void)k93_ml_session_send_heartbeat(sess);
    }

    if (now_us > sess->window_start_us &&
        (now_us - sess->window_start_us) >= K93_ML_STATS_WINDOW_US) {
        double secs = (double)(now_us - sess->window_start_us) / 1000000.0;
        if (secs > 0.0) {
            sess->current_fps = (float)((double)sess->window_frames / secs);
            double kbps = ((double)sess->window_bytes * 8.0) / (secs * 1000.0);
            sess->current_bitrate_kbps = (kbps > 4294967295.0) ? 4294967295u : (uint32_t)kbps;
        }
        sess->window_start_us = now_us;
        sess->window_bytes = 0u;
        sess->window_frames = 0u;
    }

    return K93_ML_OK;
}

void k93_ml_session_get_stats(const K93MoonlightSession *sess,
                              K93DeskSessionStats *out_stats) {
    if (!out_stats) {
        return;
    }
    memset(out_stats, 0, sizeof(*out_stats));
    out_stats->protocol = K93_DESK_PROTO_MOONLIGHT;
    if (!sess) {
        out_stats->state = K93_DESK_STATE_DISCONNECTED;
        (void)k93_ml_copy_cstr(out_stats->mode_name, sizeof(out_stats->mode_name), "Moonlight H.264");
        return;
    }
    out_stats->state            = sess->state;
    out_stats->fps              = sess->current_fps;
    out_stats->bitrate_kbps     = sess->current_bitrate_kbps;
    out_stats->rtt_ms           = sess->rtt.has_sample ? sess->rtt.srtt_ms : 0.0f;
    out_stats->dropped_frames   = sess->depacketizer.packets_dropped;
    out_stats->frames_received  = sess->depacketizer.frames_assembled;
    out_stats->bytes_received   = sess->bytes_received;
    out_stats->bytes_sent       = sess->bytes_sent;
    out_stats->video_width      = sess->cfg.width;
    out_stats->video_height     = sess->cfg.height;
    out_stats->is_still_444     = false;
    out_stats->using_h264       = true;
    out_stats->is_wired_usb     = sess->cfg.endpoint.is_wired_usb;
    out_stats->is_tls_encrypted = sess->cfg.endpoint.tls_enabled;
    (void)k93_ml_copy_cstr(out_stats->mode_name,
                           sizeof(out_stats->mode_name),
                           sess->cfg.endpoint.is_wired_usb ? "Moonlight USB H.264" : "Moonlight H.264");
    (void)k93_ml_copy_cstr(out_stats->status_message,
                           sizeof(out_stats->status_message),
                           sess->status_msg);
}

const K93MoonlightServerInfo *k93_ml_session_server_info(const K93MoonlightSession *sess) {
    return sess ? &sess->server_info : NULL;
}

const K93MoonlightIdentity *k93_ml_session_identity(const K93MoonlightSession *sess) {
    return sess ? &sess->identity : NULL;
}

void k93_ml_session_reset_depacketizer(K93MoonlightSession *sess) {
    if (!sess) {
        return;
    }
    k93_ml_depacketizer_reset(&sess->depacketizer);
}
