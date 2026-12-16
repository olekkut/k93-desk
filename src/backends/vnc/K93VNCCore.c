/*
 * K93VNCCore.c
 * K93Desk v1.0.0 - Pure C99 RFB 3.8 (VNC) Client Engine (MIT License)
 *
 * Implements:
 * - FIPS 46-3 DES + RFB bit-reversed VNCAuth challenge-response
 * - RFB 3.3 / 3.7 / 3.8 handshake & security negotiation (None, VNCAuth, VeNCrypt 0.2)
 * - Optional Mbed TLS 3.6.8 STARTTLS upgrade for VeNCrypt TLS/X509 subtypes
 * - Streaming bounded-memory decoders for Raw, CopyRect, RRE, Zlib, ZRLE, Tight,
 *   DesktopSize, ExtendedDesktopSize, and UTF-8 ServerCutText/ClientCutText
 */

#ifndef __APPLE__
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif

#define MINIZ_NO_ZLIB_COMPATIBLE_NAMES
#include "miniz.h"

#include "backends/vnc/K93VNCCore.h"
#include "core/K93Crypto.h"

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
#include "net/K93CABundle.h"
#include <pthread.h>
#include <psa/crypto.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/entropy.h>
#include <mbedtls/error.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>
#endif

/* =========================================================================
 * Internal Constants & Utility Helpers
 * ========================================================================= */

#define K93_VNC_ZBUF_IN_CAP    4096u
#define K93_VNC_ZBUF_OUT_CAP   8192u
#define K93_VNC_TIGHT_STREAMS  4u

static void k93_vnc_secure_zero(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len-- > 0u) {
        *p++ = 0u;
    }
}

static uint64_t k93_vnc_now_us(void) {
    struct timeval tv;
    if (gettimeofday(&tv, NULL) != 0) {
        return 0u;
    }
    return (uint64_t)tv.tv_sec * 1000000u + (uint64_t)tv.tv_usec;
}

static uint16_t k93_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint32_t k93_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |
           ((uint32_t)p[3]);
}

static uint16_t k93_le16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[1] << 8) | (uint16_t)p[0]);
}

static uint32_t k93_le32(const uint8_t *p) {
    return ((uint32_t)p[3] << 24) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[1] << 8)  |
           ((uint32_t)p[0]);
}

static void k93_put_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xFFu);
}

static void k93_put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)((v >> 16) & 0xFFu);
    p[2] = (uint8_t)((v >> 8) & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

static bool k93_vnc_mul_overflow_size(size_t a, size_t b, size_t *out) {
    if (a != 0u && b > SIZE_MAX / a) {
        return true;
    }
    *out = a * b;
    return false;
}

/* =========================================================================
 * Pure C99 FIPS 46-3 DES + RFB Bit-Reversed VNCAuth
 * ========================================================================= */

static const uint8_t k93_des_ip[64] = {
    58, 50, 42, 34, 26, 18, 10,  2, 60, 52, 44, 36, 28, 20, 12,  4,
    62, 54, 46, 38, 30, 22, 14,  6, 64, 56, 48, 40, 32, 24, 16,  8,
    57, 49, 41, 33, 25, 17,  9,  1, 59, 51, 43, 35, 27, 19, 11,  3,
    61, 53, 45, 37, 29, 21, 13,  5, 63, 55, 47, 39, 31, 23, 15,  7
};

static const uint8_t k93_des_fp[64] = {
    40,  8, 48, 16, 56, 24, 64, 32, 39,  7, 47, 15, 55, 23, 63, 31,
    38,  6, 46, 14, 54, 22, 62, 30, 37,  5, 45, 13, 53, 21, 61, 29,
    36,  4, 44, 12, 52, 20, 60, 28, 35,  3, 43, 11, 51, 19, 59, 27,
    34,  2, 42, 10, 50, 18, 58, 26, 33,  1, 41,  9, 49, 17, 57, 25
};

static const uint8_t k93_des_pc1[56] = {
    57, 49, 41, 33, 25, 17,  9,  1, 58, 50, 42, 34, 26, 18,
    10,  2, 59, 51, 43, 35, 27, 19, 11,  3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15,  7, 62, 54, 46, 38, 30, 22,
    14,  6, 61, 53, 45, 37, 29, 21, 13,  5, 28, 20, 12,  4
};

static const uint8_t k93_des_pc2[48] = {
    14, 17, 11, 24,  1,  5,  3, 28, 15,  6, 21, 10,
    23, 19, 12,  4, 26,  8, 16,  7, 27, 20, 13,  2,
    41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48,
    44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32
};

static const uint8_t k93_des_shifts[16] = {
    1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1
};

static const uint8_t k93_des_e[48] = {
    32,  1,  2,  3,  4,  5,  4,  5,  6,  7,  8,  9,
     8,  9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17,
    16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25,
    24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32,  1
};

static const uint8_t k93_des_p[32] = {
    16,  7, 20, 21, 29, 12, 28, 17,  1, 15, 23, 26,  5, 18, 31, 10,
     2,  8, 24, 14, 32, 27,  3,  9, 19, 13, 30,  6, 22, 11,  4, 25
};

static const uint8_t k93_des_sbox[8][64] = {
    {
        14,  4, 13,  1,  2, 15, 11,  8,  3, 10,  6, 12,  5,  9,  0,  7,
         0, 15,  7,  4, 14,  2, 13,  1, 10,  6, 12, 11,  9,  5,  3,  8,
         4,  1, 14,  8, 13,  6,  2, 11, 15, 12,  9,  7,  3, 10,  5,  0,
        15, 12,  8,  2,  4,  9,  1,  7,  5, 11,  3, 14, 10,  0,  6, 13
    },
    {
        15,  1,  8, 14,  6, 11,  3,  4,  9,  7,  2, 13, 12,  0,  5, 10,
         3, 13,  4,  7, 15,  2,  8, 14, 12,  0,  1, 10,  6,  9, 11,  5,
         0, 14,  7, 11, 10,  4, 13,  1,  5,  8, 12,  6,  9,  3,  2, 15,
        13,  8, 10,  1,  3, 15,  4,  2, 11,  6,  7, 12,  0,  5, 14,  9
    },
    {
        10,  0,  9, 14,  6,  3, 15,  5,  1, 13, 12,  7, 11,  4,  2,  8,
        13,  7,  0,  9,  3,  4,  6, 10,  2,  8,  5, 14, 12, 11, 15,  1,
        13,  6,  4,  9,  8, 15,  3,  0, 11,  1,  2, 12,  5, 10, 14,  7,
         1, 10, 13,  0,  6,  9,  8,  7,  4, 15, 14,  3, 11,  5,  2, 12
    },
    {
         7, 13, 14,  3,  0,  6,  9, 10,  1,  2,  8,  5, 11, 12,  4, 15,
        13,  8, 11,  5,  6, 15,  0,  3,  4,  7,  2, 12,  1, 10, 14,  9,
        10,  6,  9,  0, 12, 11,  7, 13, 15,  1,  3, 14,  5,  2,  8,  4,
         3, 15,  0,  6, 10,  1, 13,  8,  9,  4,  5, 11, 12,  7,  2, 14
    },
    {
         2, 12,  4,  1,  7, 10, 11,  6,  8,  5,  3, 15, 13,  0, 14,  9,
        14, 11,  2, 12,  4,  7, 13,  1,  5,  0, 15, 10,  3,  9,  8,  6,
         4,  2,  1, 11, 10, 13,  7,  8, 15,  9, 12,  5,  6,  3,  0, 14,
        11,  8, 12,  7,  1, 14,  2, 13,  6, 15,  0,  9, 10,  4,  5,  3
    },
    {
        12,  1, 10, 15,  9,  2,  6,  8,  0, 13,  3,  4, 14,  7,  5, 11,
        10, 15,  4,  2,  7, 12,  9,  5,  6,  1, 13, 14,  0, 11,  3,  8,
         9, 14, 15,  5,  2,  8, 12,  3,  7,  0,  4, 10,  1, 13, 11,  6,
         4,  3,  2, 12,  9,  5, 15, 10, 11, 14,  1,  7,  6,  0,  8, 13
    },
    {
         4, 11,  2, 14, 15,  0,  8, 13,  3, 12,  9,  7,  5, 10,  6,  1,
        13,  0, 11,  7,  4,  9,  1, 10, 14,  3,  5, 12,  2, 15,  8,  6,
         1,  4, 11, 13, 12,  3,  7, 14, 10, 15,  6,  8,  0,  5,  9,  2,
         6, 11, 13,  8,  1,  4, 10,  7,  9,  5,  0, 15, 14,  2,  3, 12
    },
    {
        13,  2,  8,  4,  6, 15, 11,  1, 10,  9,  3, 14,  5,  0, 12,  7,
         1, 15, 13,  8, 10,  3,  7,  4, 12,  5,  6, 11,  0, 14,  9,  2,
         7, 11,  4,  1,  9, 12, 14,  2,  0,  6, 10, 13, 15,  3,  5,  8,
         2,  1, 14,  7,  4, 10,  8, 13, 15, 12,  9,  0,  3,  5,  6, 11
    }
};

uint8_t k93_vnc_reverse_bits8(uint8_t b) {
    uint8_t r = 0u;
    for (int i = 0; i < 8; i++) {
        r = (uint8_t)((r << 1) | (b & 1u));
        b >>= 1;
    }
    return r;
}

static uint64_t k93_des_permute(uint64_t src,
                                const uint8_t *table,
                                int out_bits,
                                int src_bits) {
    uint64_t dst = 0u;
    for (int i = 0; i < out_bits; i++) {
        int shift = src_bits - (int)table[i];
        dst = (dst << 1) | ((src >> shift) & 1u);
    }
    return dst;
}

static uint32_t k93_des_rotl28(uint32_t v, int shift) {
    return ((v << shift) | (v >> (28 - shift))) & 0x0FFFFFFFu;
}

void k93_vnc_des_encrypt_block(const uint8_t key8[8],
                               const uint8_t in8[8],
                               uint8_t out8[8]) {
    uint64_t key64 = 0u;
    uint64_t blk64 = 0u;
    for (int i = 0; i < 8; i++) {
        key64 = (key64 << 8) | (uint64_t)key8[i];
        blk64 = (blk64 << 8) | (uint64_t)in8[i];
    }

    uint64_t key56 = k93_des_permute(key64, k93_des_pc1, 56, 64);
    uint32_t c = (uint32_t)((key56 >> 28) & 0x0FFFFFFFu);
    uint32_t d = (uint32_t)(key56 & 0x0FFFFFFFu);

    uint64_t subkeys[16];
    for (int r = 0; r < 16; r++) {
        c = k93_des_rotl28(c, k93_des_shifts[r]);
        d = k93_des_rotl28(d, k93_des_shifts[r]);
        uint64_t cd = (((uint64_t)c) << 28) | (uint64_t)d;
        subkeys[r] = k93_des_permute(cd, k93_des_pc2, 48, 56);
    }

    uint64_t ip = k93_des_permute(blk64, k93_des_ip, 64, 64);
    uint32_t left = (uint32_t)(ip >> 32);
    uint32_t right = (uint32_t)(ip & 0xFFFFFFFFu);

    for (int r = 0; r < 16; r++) {
        uint64_t exp_r = k93_des_permute((uint64_t)right, k93_des_e, 48, 32);
        uint64_t x = exp_r ^ subkeys[r];
        uint32_t s_out = 0u;
        for (int s = 0; s < 8; s++) {
            uint8_t six = (uint8_t)((x >> (42 - s * 6)) & 0x3Fu);
            uint8_t row = (uint8_t)(((six & 0x20u) >> 4) | (six & 0x01u));
            uint8_t col = (uint8_t)((six >> 1) & 0x0Fu);
            uint8_t nib = k93_des_sbox[s][(row << 4) | col];
            s_out = (s_out << 4) | (uint32_t)nib;
        }
        uint32_t f = (uint32_t)k93_des_permute((uint64_t)s_out, k93_des_p, 32, 32);
        uint32_t next_r = left ^ f;
        left = right;
        right = next_r;
    }

    uint64_t pre_out = (((uint64_t)right) << 32) | (uint64_t)left;
    uint64_t final_blk = k93_des_permute(pre_out, k93_des_fp, 64, 64);

    for (int i = 7; i >= 0; i--) {
        out8[i] = (uint8_t)(final_blk & 0xFFu);
        final_blk >>= 8;
    }

    k93_vnc_secure_zero(subkeys, sizeof(subkeys));
    key64 = 0u;
    key56 = 0u;
    c = 0u;
    d = 0u;
}

void k93_vnc_auth_response(const char *password,
                           const uint8_t challenge[16],
                           uint8_t response[16]) {
    if (!challenge || !response) {
        return;
    }
    uint8_t key[8];
    memset(key, 0, sizeof(key));
    if (password) {
        size_t plen = strlen(password);
        if (plen > 8u) {
            plen = 8u;
        }
        for (size_t i = 0; i < plen; i++) {
            key[i] = k93_vnc_reverse_bits8((uint8_t)password[i]);
        }
    }
    k93_vnc_des_encrypt_block(key, challenge, response);
    k93_vnc_des_encrypt_block(key, challenge + 8u, response + 8u);
    k93_vnc_secure_zero(key, sizeof(key));
}

/* =========================================================================
 * Pure-C99 Protocol & Pixel Helpers
 * ========================================================================= */

int k93_vnc_parse_protocol_version(const uint8_t raw12[12],
                                   int *out_major,
                                   int *out_minor) {
    if (!raw12 || !out_major || !out_minor) {
        return K93_VNC_ERR_INVALID;
    }
    if (raw12[0] != 'R' || raw12[1] != 'F' || raw12[2] != 'B' || raw12[3] != ' ' ||
        raw12[7] != '.' || raw12[11] != '\n') {
        return K93_VNC_ERR_PROTOCOL;
    }
    for (int i = 4; i <= 6; i++) {
        if (raw12[i] < '0' || raw12[i] > '9') {
            return K93_VNC_ERR_PROTOCOL;
        }
    }
    for (int i = 8; i <= 10; i++) {
        if (raw12[i] < '0' || raw12[i] > '9') {
            return K93_VNC_ERR_PROTOCOL;
        }
    }
    *out_major = (raw12[4] - '0') * 100 + (raw12[5] - '0') * 10 + (raw12[6] - '0');
    *out_minor = (raw12[8] - '0') * 100 + (raw12[9] - '0') * 10 + (raw12[10] - '0');
    return K93_VNC_OK;
}

void k93_vnc_format_protocol_version(int server_major,
                                     int server_minor,
                                     uint8_t out12[12]) {
    if (!out12) {
        return;
    }
    const char *ver = "RFB 003.008\n";
    if (server_major < 3 || (server_major == 3 && server_minor < 7)) {
        ver = "RFB 003.003\n";
    } else if (server_major == 3 && server_minor == 7) {
        ver = "RFB 003.007\n";
    }
    memcpy(out12, ver, 12u);
}

static uint8_t k93_vnc_scale_channel(uint32_t val, uint16_t max_val) {
    if (max_val == 255u) {
        return (uint8_t)(val & 0xFFu);
    }
    if (max_val == 0u) {
        return 0u;
    }
    uint32_t clamped = val & (uint32_t)max_val;
    return (uint8_t)((clamped * 255u + (uint32_t)(max_val / 2u)) / (uint32_t)max_val);
}

void k93_vnc_convert_pixel_to_rgba(const uint8_t *px,
                                   const K93VNCPixelFormat *pf,
                                   uint8_t out_rgba[4]) {
    if (!px || !pf || !out_rgba) {
        return;
    }
    /* Fast path for our negotiated 32-bpp little-endian RGBX format */
    if (pf->bits_per_pixel == 32u && pf->true_colour_flag != 0u &&
        pf->big_endian_flag == 0u &&
        pf->red_max == 255u && pf->green_max == 255u && pf->blue_max == 255u &&
        pf->red_shift == 0u && pf->green_shift == 8u && pf->blue_shift == 16u) {
        out_rgba[0] = px[0];
        out_rgba[1] = px[1];
        out_rgba[2] = px[2];
        out_rgba[3] = 0xFFu;
        return;
    }

    uint32_t raw = 0u;
    if (pf->bits_per_pixel == 32u) {
        raw = pf->big_endian_flag ? k93_be32(px) : k93_le32(px);
    } else if (pf->bits_per_pixel == 16u) {
        raw = pf->big_endian_flag ? (uint32_t)k93_be16(px) : (uint32_t)k93_le16(px);
    } else {
        raw = (uint32_t)px[0];
    }

    if (!pf->true_colour_flag) {
        uint8_t gray = (uint8_t)(raw & 0xFFu);
        out_rgba[0] = gray;
        out_rgba[1] = gray;
        out_rgba[2] = gray;
        out_rgba[3] = 0xFFu;
        return;
    }

    uint32_t r = (pf->red_shift < 32u) ? (raw >> pf->red_shift) : 0u;
    uint32_t g = (pf->green_shift < 32u) ? (raw >> pf->green_shift) : 0u;
    uint32_t b = (pf->blue_shift < 32u) ? (raw >> pf->blue_shift) : 0u;

    out_rgba[0] = k93_vnc_scale_channel(r, pf->red_max);
    out_rgba[1] = k93_vnc_scale_channel(g, pf->green_max);
    out_rgba[2] = k93_vnc_scale_channel(b, pf->blue_max);
    out_rgba[3] = 0xFFu;
}

int k93_vnc_decode_tight_length(const uint8_t *buf,
                                size_t buf_len,
                                size_t *out_val,
                                size_t *out_consumed) {
    if (!buf || buf_len == 0u || !out_val || !out_consumed) {
        return K93_VNC_ERR_INVALID;
    }
    size_t val = (size_t)(buf[0] & 0x7Fu);
    size_t consumed = 1u;
    if ((buf[0] & 0x80u) != 0u) {
        if (buf_len < 2u) {
            return K93_VNC_ERR_PROTOCOL;
        }
        val |= (size_t)(buf[1] & 0x7Fu) << 7;
        consumed = 2u;
        if ((buf[1] & 0x80u) != 0u) {
            if (buf_len < 3u) {
                return K93_VNC_ERR_PROTOCOL;
            }
            val |= (size_t)buf[2] << 14;
            consumed = 3u;
        }
    }
    *out_val = val;
    *out_consumed = consumed;
    return K93_VNC_OK;
}

size_t k93_vnc_encode_key_event(uint32_t keysym, bool down, uint8_t out[8]) {
    if (!out) {
        return 0u;
    }
    out[0] = (uint8_t)K93_VNC_C2S_KEY_EVENT;
    out[1] = down ? 1u : 0u;
    out[2] = 0u;
    out[3] = 0u;
    k93_put_be32(out + 4u, keysym);
    return 8u;
}

size_t k93_vnc_encode_pointer_event(uint8_t rfb_button_mask,
                                    uint16_t x,
                                    uint16_t y,
                                    uint8_t out[6]) {
    if (!out) {
        return 0u;
    }
    out[0] = (uint8_t)K93_VNC_C2S_POINTER_EVENT;
    out[1] = rfb_button_mask;
    k93_put_be16(out + 2u, x);
    k93_put_be16(out + 4u, y);
    return 6u;
}

uint8_t k93_vnc_map_mouse_buttons(uint8_t desk_button_mask) {
    uint8_t rfb = 0u;
    if ((desk_button_mask & K93_DESK_BTN_LEFT) != 0u) {
        rfb |= (1u << 0);
    }
    if ((desk_button_mask & K93_DESK_BTN_MIDDLE) != 0u) {
        rfb |= (1u << 1);
    }
    if ((desk_button_mask & K93_DESK_BTN_RIGHT) != 0u) {
        rfb |= (1u << 2);
    }
    return rfb;
}

uint32_t k93_vnc_unicode_to_keysym(uint32_t codepoint) {
    if (codepoint >= 0x20u && codepoint <= 0x7Eu) {
        return codepoint;
    }
    if (codepoint == '\n' || codepoint == '\r') {
        return 0xFF0Du; /* XK_Return */
    }
    if (codepoint == '\t') {
        return 0xFF09u; /* XK_Tab */
    }
    if (codepoint == 0x08u) {
        return 0xFF08u; /* XK_BackSpace */
    }
    if (codepoint == 0x1Bu) {
        return 0xFF1Bu; /* XK_Escape */
    }
    if (codepoint >= 0xA0u && codepoint <= 0xFFu) {
        return codepoint;
    }
    if (codepoint >= 0x100u && codepoint <= 0x10FFFFu) {
        return 0x01000000u | codepoint;
    }
    return 0u;
}

/* =========================================================================
 * Client Struct & Transport Layer (Plain TCP + Mbed TLS VeNCrypt STARTTLS)
 * ========================================================================= */

struct K93VNCClient {
    K93VNCConfig      cfg;
    K93TLSStream     *stream;
    int               raw_fd;
    int               wake_fd;
    volatile int      interrupted;
    bool              connected;
    bool              tls_active;
    int               rfb_major;
    int               rfb_minor;
    uint32_t          negotiated_sec;
    uint32_t          negotiated_vencrypt;

    /* Framebuffer (persistent RGBA8888 backing store) */
    uint16_t          fb_width;
    uint16_t          fb_height;
    uint8_t          *fb_rgba;
    size_t            fb_bytes;
    K93VNCPixelFormat pf;
    char              desktop_name[K93_VNC_MAX_DESKTOP_NAME];

    /* ExtendedDesktopSize tracking */
    bool              supports_ext_desktop_size;
    uint8_t           screen_count;
    K93VNCScreen      screens[K93_VNC_MAX_EXT_SCREENS];

    /* Persistent miniz inflate states (RFB Zlib, ZRLE, Tight 0..3) */
    mz_stream         z_zlib;
    bool              z_zlib_init;
    mz_stream         z_zrle;
    bool              z_zrle_init;
    mz_stream         z_tight[K93_VNC_TIGHT_STREAMS];
    bool              z_tight_init[K93_VNC_TIGHT_STREAMS];

    /* Last pointer state for relative/wheel events */
    uint16_t          cursor_x;
    uint16_t          cursor_y;
    uint8_t           cursor_rfb_buttons;

    /* Telemetry */
    uint64_t          frames_received;
    uint64_t          dirty_rects_received;
    uint64_t          bytes_received;
    uint64_t          bytes_sent;
    uint64_t          connect_start_us;
    uint64_t          last_fps_us;
    uint64_t          fps_frame_accum;
    float             current_fps;
    char              last_error[K93_DESK_STATUS_MSG_MAX];

#if defined(HAVE_MBEDTLS) && HAVE_MBEDTLS
    mbedtls_entropy_context  tls_entropy;
    mbedtls_ctr_drbg_context tls_ctr_drbg;
    mbedtls_ssl_context      tls_ssl;
    mbedtls_ssl_config       tls_conf;
    mbedtls_x509_crt         tls_ca;
    bool                     tls_mbed_init;
    bool                     tls_handshake_done;
#endif
};

static void k93_vnc_set_err(K93VNCClient *c, const char *msg) {
    if (!c || !msg) {
        return;
    }
    snprintf(c->last_error, sizeof(c->last_error), "%s", msg);
}

#if defined(HAVE_MBEDTLS) && HAVE_MBEDTLS
static pthread_once_t g_k93_vnc_psa_once = PTHREAD_ONCE_INIT;
static psa_status_t g_k93_vnc_psa_status = PSA_ERROR_GENERIC_ERROR;

static void k93_vnc_psa_init_once(void) {
    g_k93_vnc_psa_status = psa_crypto_init();
}

static int k93_vnc_mbed_bio_send(void *ctx, const unsigned char *buf, size_t len) {
    K93VNCClient *c = (K93VNCClient *)ctx;
    if (!c || !c->stream) {
        return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
    }
    ssize_t n = k93_stream_write(c->stream, buf, len);
    if (n > 0) {
        return (int)n;
    }
    if (n == K93_STREAM_ERR_TIMEOUT) {
        return MBEDTLS_ERR_SSL_TIMEOUT;
    }
    return MBEDTLS_ERR_SSL_CONN_EOF;
}

static int k93_vnc_mbed_bio_recv(void *ctx, unsigned char *buf, size_t len) {
    K93VNCClient *c = (K93VNCClient *)ctx;
    if (!c || !c->stream) {
        return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
    }
    ssize_t n = k93_stream_read(c->stream, buf, len);
    if (n > 0) {
        return (int)n;
    }
    if (n == 0) {
        return 0;
    }
    if (n == K93_STREAM_ERR_TIMEOUT) {
        return MBEDTLS_ERR_SSL_TIMEOUT;
    }
    return MBEDTLS_ERR_SSL_CONN_EOF;
}

static int k93_vnc_ca_parse_cb(const char *pem_cert, size_t pem_len, void *user_ctx) {
    mbedtls_x509_crt *ca = (mbedtls_x509_crt *)user_ctx;
    if (!ca || !pem_cert || pem_len == 0u) {
        return 0;
    }
    (void)mbedtls_x509_crt_parse(ca, (const unsigned char *)pem_cert, pem_len + 1u);
    return 0;
}

static void k93_vnc_tls_cleanup(K93VNCClient *c) {
    if (!c || !c->tls_mbed_init) {
        return;
    }
    if (c->tls_handshake_done) {
        (void)mbedtls_ssl_close_notify(&c->tls_ssl);
    }
    mbedtls_x509_crt_free(&c->tls_ca);
    mbedtls_ssl_free(&c->tls_ssl);
    mbedtls_ssl_config_free(&c->tls_conf);
    mbedtls_ctr_drbg_free(&c->tls_ctr_drbg);
    mbedtls_entropy_free(&c->tls_entropy);
    c->tls_mbed_init = false;
    c->tls_handshake_done = false;
    c->tls_active = false;
}

static int k93_vnc_starttls_mbedtls(K93VNCClient *c, uint32_t subtype) {
    pthread_once(&g_k93_vnc_psa_once, k93_vnc_psa_init_once);
    if (g_k93_vnc_psa_status != PSA_SUCCESS) {
        k93_vnc_set_err(c, "PSA crypto init failed");
        return K93_VNC_ERR_TLS;
    }

    mbedtls_entropy_init(&c->tls_entropy);
    mbedtls_ctr_drbg_init(&c->tls_ctr_drbg);
    mbedtls_ssl_init(&c->tls_ssl);
    mbedtls_ssl_config_init(&c->tls_conf);
    mbedtls_x509_crt_init(&c->tls_ca);
    c->tls_mbed_init = true;

    const char *pers = "k93desk_vnc_starttls";
    int mret = mbedtls_ctr_drbg_seed(&c->tls_ctr_drbg,
                                     mbedtls_entropy_func,
                                     &c->tls_entropy,
                                     (const unsigned char *)pers,
                                     strlen(pers));
    if (mret == 0) {
        mret = mbedtls_ssl_config_defaults(&c->tls_conf,
                                           MBEDTLS_SSL_IS_CLIENT,
                                           MBEDTLS_SSL_TRANSPORT_STREAM,
                                           MBEDTLS_SSL_PRESET_DEFAULT);
    }
    if (mret != 0) {
        k93_vnc_tls_cleanup(c);
        k93_vnc_set_err(c, "VeNCrypt TLS config failed");
        return K93_VNC_ERR_TLS;
    }

    bool require_x509 = (subtype == K93_VNC_VENCRYPT_X509_NONE ||
                         subtype == K93_VNC_VENCRYPT_X509_VNC ||
                         subtype == K93_VNC_VENCRYPT_X509_PLAIN);
    bool verify_strict = require_x509 && !c->cfg.allow_self_signed;
    mbedtls_ssl_conf_authmode(&c->tls_conf,
                              verify_strict ? MBEDTLS_SSL_VERIFY_REQUIRED
                                            : MBEDTLS_SSL_VERIFY_OPTIONAL);
    mbedtls_ssl_conf_rng(&c->tls_conf, mbedtls_ctr_drbg_random, &c->tls_ctr_drbg);

    (void)k93_ca_foreach_effective_cert(NULL, k93_vnc_ca_parse_cb, &c->tls_ca, NULL);
    mbedtls_ssl_conf_ca_chain(&c->tls_conf, &c->tls_ca, NULL);

    mret = mbedtls_ssl_setup(&c->tls_ssl, &c->tls_conf);
    if (mret == 0 && c->cfg.host[0] != '\0') {
        mret = mbedtls_ssl_set_hostname(&c->tls_ssl, c->cfg.host);
    }
    if (mret != 0) {
        k93_vnc_tls_cleanup(c);
        k93_vnc_set_err(c, "VeNCrypt TLS setup failed");
        return K93_VNC_ERR_TLS;
    }

    mbedtls_ssl_set_bio(&c->tls_ssl, c, k93_vnc_mbed_bio_send, k93_vnc_mbed_bio_recv, NULL);
    while ((mret = mbedtls_ssl_handshake(&c->tls_ssl)) != 0) {
        if (mret != MBEDTLS_ERR_SSL_WANT_READ && mret != MBEDTLS_ERR_SSL_WANT_WRITE) {
            k93_vnc_tls_cleanup(c);
            k93_vnc_set_err(c, "VeNCrypt TLS handshake failed");
            return K93_VNC_ERR_TLS;
        }
    }

    if (verify_strict && mbedtls_ssl_get_verify_result(&c->tls_ssl) != 0u) {
        k93_vnc_tls_cleanup(c);
        k93_vnc_set_err(c, "VeNCrypt X.509 certificate verification failed");
        return K93_VNC_ERR_TLS;
    }

    const mbedtls_x509_crt *peer = mbedtls_ssl_get_peer_cert(&c->tls_ssl);
    bool need_peer_cert = require_x509 ||
                          (c->cfg.pinned_cert_sha256_hex[0] != '\0') ||
                          (c->cfg.fingerprint_cb != NULL);
    if (!peer || !peer->raw.p || peer->raw.len == 0u) {
        if (need_peer_cert) {
            k93_vnc_tls_cleanup(c);
            k93_vnc_set_err(c, "VeNCrypt TLS peer presented no certificate");
            return K93_VNC_ERR_TLS;
        }
    } else {
        uint8_t fp[32];
        char fp_hex[65];
        k93_sha256(peer->raw.p, peer->raw.len, fp);
        if (k93_hex_encode(fp, 32u, fp_hex, sizeof(fp_hex)) != 0) {
            k93_vnc_tls_cleanup(c);
            return K93_VNC_ERR_TLS;
        }
        if (c->cfg.pinned_cert_sha256_hex[0] != '\0') {
            uint8_t want_fp[32];
            size_t want_len = 0u;
            if (strlen(c->cfg.pinned_cert_sha256_hex) != 64u ||
                k93_hex_decode(c->cfg.pinned_cert_sha256_hex, 64u,
                               want_fp, sizeof(want_fp), &want_len) != 0 ||
                want_len != 32u ||
                k93_ct_memcmp(fp, want_fp, 32u) != 0) {
                k93_vnc_tls_cleanup(c);
                k93_vnc_set_err(c, "VeNCrypt TLS certificate pin mismatch");
                return K93_VNC_ERR_TLS;
            }
        }
        if (c->cfg.fingerprint_cb &&
            c->cfg.fingerprint_cb(fp, fp_hex, c->cfg.fingerprint_ctx) != 0) {
            k93_vnc_tls_cleanup(c);
            k93_vnc_set_err(c, "VeNCrypt TLS certificate rejected by TOFU callback");
            return K93_VNC_ERR_TLS;
        }
    }

    c->tls_handshake_done = true;
    c->tls_active = true;
    return K93_VNC_OK;
}
#endif

static int k93_vnc_io_read_exact(K93VNCClient *c, void *buf, size_t len) {
    if (!c || !c->stream) {
        return K93_VNC_ERR_CLOSED;
    }
    uint8_t *dst = (uint8_t *)buf;
    size_t got = 0u;
    while (got < len) {
        if (c->interrupted) {
            return K93_VNC_ERR_CLOSED;
        }
        ssize_t n = 0;
#if defined(HAVE_MBEDTLS) && HAVE_MBEDTLS
        if (c->tls_active && c->tls_mbed_init) {
            size_t want = len - got;
            if (want > 16384u) {
                want = 16384u;
            }
            int rc = mbedtls_ssl_read(&c->tls_ssl, dst + got, want);
            if (rc > 0) {
                n = (ssize_t)rc;
            } else if (rc == 0 || rc == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) {
                return K93_VNC_ERR_CLOSED;
            } else if (rc == MBEDTLS_ERR_SSL_WANT_READ ||
                       rc == MBEDTLS_ERR_SSL_WANT_WRITE ||
                       rc == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET) {
                continue;
            } else if (rc == MBEDTLS_ERR_SSL_TIMEOUT) {
                return K93_VNC_ERR_TIMEOUT;
            } else {
                return K93_VNC_ERR_IO;
            }
        } else
#endif
        {
            n = k93_stream_read(c->stream, dst + got, len - got);
            if (n == 0) {
                return K93_VNC_ERR_CLOSED;
            }
            if (n < 0) {
                return (n == K93_STREAM_ERR_TIMEOUT) ? K93_VNC_ERR_TIMEOUT : K93_VNC_ERR_IO;
            }
        }
        got += (size_t)n;
        c->bytes_received += (uint64_t)n;
    }
    return K93_VNC_OK;
}

static int k93_vnc_io_skip_exact(K93VNCClient *c, size_t len) {
    uint8_t sink[256];
    while (len > 0u) {
        size_t chunk = (len > sizeof(sink)) ? sizeof(sink) : len;
        int rc = k93_vnc_io_read_exact(c, sink, chunk);
        if (rc != K93_VNC_OK) {
            return rc;
        }
        len -= chunk;
    }
    return K93_VNC_OK;
}

static int k93_vnc_io_write_all(K93VNCClient *c, const void *buf, size_t len) {
    if (!c || !c->stream) {
        return K93_VNC_ERR_CLOSED;
    }
    if (len == 0u) {
        return K93_VNC_OK;
    }
    const uint8_t *src = (const uint8_t *)buf;
    size_t sent = 0u;
    while (sent < len) {
        if (c->interrupted) {
            return K93_VNC_ERR_CLOSED;
        }
#if defined(HAVE_MBEDTLS) && HAVE_MBEDTLS
        if (c->tls_active && c->tls_mbed_init) {
            size_t chunk = len - sent;
            if (chunk > 16384u) {
                chunk = 16384u;
            }
            int rc = mbedtls_ssl_write(&c->tls_ssl, src + sent, chunk);
            if (rc > 0) {
                sent += (size_t)rc;
                c->bytes_sent += (uint64_t)rc;
                continue;
            }
            if (rc == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE) {
                continue;
            }
            if (rc == MBEDTLS_ERR_SSL_TIMEOUT) {
                return K93_VNC_ERR_TIMEOUT;
            }
            return K93_VNC_ERR_IO;
        } else
#endif
        {
            int rc = k93_stream_write_all(c->stream, src + sent, len - sent);
            if (rc != K93_STREAM_OK) {
                return (rc == K93_STREAM_ERR_TIMEOUT) ? K93_VNC_ERR_TIMEOUT : K93_VNC_ERR_IO;
            }
            c->bytes_sent += (uint64_t)(len - sent);
            return K93_VNC_OK;
        }
    }
    return K93_VNC_OK;
}

static bool k93_vnc_has_buffered_tls_bytes(const K93VNCClient *c) {
#if defined(HAVE_MBEDTLS) && HAVE_MBEDTLS
    if (c && c->tls_active && c->tls_mbed_init) {
        return mbedtls_ssl_get_bytes_avail(&c->tls_ssl) > 0u;
    }
#endif
    return (c && c->stream && k93_stream_has_pending(c->stream));
}

/* =========================================================================
 * Bounded-Memory Streaming Zlib Puller (for Zlib, ZRLE, Tight)
 * ========================================================================= */

typedef struct K93VNCZlibPuller {
    K93VNCClient *client;
    mz_stream    *zs;
    size_t        comp_remaining;
    uint8_t       in_buf[K93_VNC_ZBUF_IN_CAP];
    uint8_t       out_buf[K93_VNC_ZBUF_OUT_CAP];
    size_t        out_pos;
    size_t        out_len;
} K93VNCZlibPuller;

static void k93_vnc_zpull_init(K93VNCZlibPuller *zp,
                               K93VNCClient *client,
                               mz_stream *zs,
                               size_t comp_len) {
    memset(zp, 0, sizeof(*zp));
    zp->client = client;
    zp->zs = zs;
    zp->comp_remaining = comp_len;
    zs->next_in = NULL;
    zs->avail_in = 0u;
}

static int k93_vnc_zpull_read(K93VNCZlibPuller *zp, uint8_t *dst, size_t len) {
    size_t copied = 0u;
    while (copied < len) {
        if (zp->out_pos < zp->out_len) {
            size_t avail = zp->out_len - zp->out_pos;
            size_t take = (avail < (len - copied)) ? avail : (len - copied);
            memcpy(dst + copied, zp->out_buf + zp->out_pos, take);
            zp->out_pos += take;
            copied += take;
            continue;
        }

        if (zp->zs->avail_in == 0u && zp->comp_remaining > 0u) {
            size_t to_read = (zp->comp_remaining > sizeof(zp->in_buf))
                                 ? sizeof(zp->in_buf)
                                 : zp->comp_remaining;
            int rc = k93_vnc_io_read_exact(zp->client, zp->in_buf, to_read);
            if (rc != K93_VNC_OK) {
                return rc;
            }
            zp->comp_remaining -= to_read;
            zp->zs->next_in = zp->in_buf;
            zp->zs->avail_in = (unsigned int)to_read;
        }

        zp->zs->next_out = zp->out_buf;
        zp->zs->avail_out = (unsigned int)sizeof(zp->out_buf);
        unsigned int prev_in = zp->zs->avail_in;

        int mz_rc = mz_inflate(zp->zs, MZ_SYNC_FLUSH);
        size_t produced = sizeof(zp->out_buf) - (size_t)zp->zs->avail_out;
        zp->out_pos = 0u;
        zp->out_len = produced;

        if (produced > 0u) {
            continue;
        }
        if (mz_rc == MZ_OK || mz_rc == MZ_BUF_ERROR) {
            if (zp->comp_remaining == 0u && zp->zs->avail_in == prev_in) {
                return K93_VNC_ERR_DECOMPRESS;
            }
            continue;
        }
        if (mz_rc == MZ_STREAM_END) {
            return K93_VNC_ERR_DECOMPRESS;
        }
        return K93_VNC_ERR_DECOMPRESS;
    }
    return K93_VNC_OK;
}

static int k93_vnc_zpull_finish(K93VNCZlibPuller *zp) {
    /*
     * Feed only trailing sync-flush / Adler-32 bytes so the persistent zlib
     * stream stays synchronized. Hard-abort immediately if any unconsumed
     * inflated bytes remain in out_buf OR if inflation emits ANY excess
     * uncompressed bytes (blocks 1x1-rect zip-bomb CPU DoS).
     */
    if (zp->out_pos < zp->out_len) {
        return K93_VNC_ERR_DECOMPRESS;
    }
    uint8_t drain[256];
    unsigned int iters = 0u;
    while (zp->comp_remaining > 0u || zp->zs->avail_in > 0u) {
        if (++iters > 256u) {
            return K93_VNC_ERR_DECOMPRESS;
        }
        if (zp->zs->avail_in == 0u && zp->comp_remaining > 0u) {
            size_t to_read = (zp->comp_remaining > sizeof(zp->in_buf))
                                 ? sizeof(zp->in_buf)
                                 : zp->comp_remaining;
            int rc = k93_vnc_io_read_exact(zp->client, zp->in_buf, to_read);
            if (rc != K93_VNC_OK) {
                return rc;
            }
            zp->comp_remaining -= to_read;
            zp->zs->next_in = zp->in_buf;
            zp->zs->avail_in = (unsigned int)to_read;
        }
        zp->zs->next_out = drain;
        zp->zs->avail_out = (unsigned int)sizeof(drain);
        unsigned int before_in = zp->zs->avail_in;
        int mz_rc = mz_inflate(zp->zs, MZ_SYNC_FLUSH);
        if (mz_rc != MZ_OK && mz_rc != MZ_BUF_ERROR && mz_rc != MZ_STREAM_END) {
            return K93_VNC_ERR_DECOMPRESS;
        }
        if (zp->zs->avail_out < (unsigned int)sizeof(drain)) {
            return K93_VNC_ERR_DECOMPRESS;
        }
        if (zp->zs->avail_in == before_in && zp->comp_remaining == 0u) {
            break;
        }
    }
    return K93_VNC_OK;
}

static int k93_vnc_ensure_zstream(mz_stream *zs, bool *inited) {
    if (*inited) {
        return K93_VNC_OK;
    }
    memset(zs, 0, sizeof(*zs));
    if (mz_inflateInit(zs) != MZ_OK) {
        return K93_VNC_ERR_OOM;
    }
    *inited = true;
    return K93_VNC_OK;
}

static void k93_vnc_free_zstreams(K93VNCClient *c) {
    if (!c) {
        return;
    }
    if (c->z_zlib_init) {
        (void)mz_inflateEnd(&c->z_zlib);
        c->z_zlib_init = false;
    }
    if (c->z_zrle_init) {
        (void)mz_inflateEnd(&c->z_zrle);
        c->z_zrle_init = false;
    }
    for (size_t i = 0u; i < K93_VNC_TIGHT_STREAMS; i++) {
        if (c->z_tight_init[i]) {
            (void)mz_inflateEnd(&c->z_tight[i]);
            c->z_tight_init[i] = false;
        }
    }
}

/* =========================================================================
 * Framebuffer Allocation & Dirty-Rect Emission
 * ========================================================================= */

static int k93_vnc_resize_fb(K93VNCClient *c, uint16_t width, uint16_t height) {
    if (!c || width == 0u || height == 0u ||
        width > K93_VNC_MAX_FB_WIDTH || height > K93_VNC_MAX_FB_HEIGHT) {
        k93_vnc_set_err(c, "Invalid VNC framebuffer dimensions");
        return K93_VNC_ERR_BOUNDS;
    }
    size_t pixels = 0u;
    size_t bytes = 0u;
    if (k93_vnc_mul_overflow_size((size_t)width, (size_t)height, &pixels) ||
        k93_vnc_mul_overflow_size(pixels, 4u, &bytes)) {
        return K93_VNC_ERR_BOUNDS;
    }

    if (c->fb_rgba && c->fb_width == width && c->fb_height == height && c->fb_bytes == bytes) {
        return K93_VNC_OK;
    }

    uint8_t *new_fb = (uint8_t *)calloc(1u, bytes);
    if (!new_fb) {
        k93_vnc_set_err(c, "Out of memory allocating VNC framebuffer");
        return K93_VNC_ERR_OOM;
    }
    /* Set opaque alpha channel */
    for (size_t i = 3u; i < bytes; i += 4u) {
        new_fb[i] = 0xFFu;
    }

    free(c->fb_rgba);
    c->fb_rgba = new_fb;
    c->fb_width = width;
    c->fb_height = height;
    c->fb_bytes = bytes;
    return K93_VNC_OK;
}

static bool k93_vnc_rect_in_bounds(const K93VNCClient *c,
                                   uint16_t rx,
                                   uint16_t ry,
                                   uint16_t rw,
                                   uint16_t rh) {
    if (!c || !c->fb_rgba || rw == 0u || rh == 0u) {
        return false;
    }
    if ((uint32_t)rx + (uint32_t)rw > (uint32_t)c->fb_width) {
        return false;
    }
    if ((uint32_t)ry + (uint32_t)rh > (uint32_t)c->fb_height) {
        return false;
    }
    return true;
}

static void k93_vnc_fill_rect_rgba(K93VNCClient *c,
                                   uint16_t rx,
                                   uint16_t ry,
                                   uint16_t rw,
                                   uint16_t rh,
                                   const uint8_t rgba[4]) {
    size_t fb_stride = (size_t)c->fb_width * 4u;
    uint8_t *row0 = c->fb_rgba + (size_t)ry * fb_stride + (size_t)rx * 4u;
    for (uint16_t x = 0u; x < rw; x++) {
        memcpy(row0 + (size_t)x * 4u, rgba, 4u);
    }
    size_t row_bytes = (size_t)rw * 4u;
    for (uint16_t y = 1u; y < rh; y++) {
        memcpy(row0 + (size_t)y * fb_stride, row0, row_bytes);
    }
}

static void k93_vnc_emit_dirty_rect(K93VNCClient *c,
                                    uint16_t rx,
                                    uint16_t ry,
                                    uint16_t rw,
                                    uint16_t rh) {
    if (!c || !c->fb_rgba || !k93_vnc_rect_in_bounds(c, rx, ry, rw, rh)) {
        return;
    }
    c->dirty_rects_received++;
    if (!c->cfg.callbacks.on_dirty_rect) {
        return;
    }
    size_t stride = (size_t)c->fb_width * 4u;
    const uint8_t *origin = c->fb_rgba + (size_t)ry * stride + (size_t)rx * 4u;

    K93DeskDirtyRect rect;
    memset(&rect, 0, sizeof(rect));
    rect.x = rx;
    rect.y = ry;
    rect.width = rw;
    rect.height = rh;
    rect.fb_width = c->fb_width;
    rect.fb_height = c->fb_height;
    rect.pixels = origin;
    rect.stride_bytes = stride;
    rect.data_len = (size_t)(rh - 1u) * stride + (size_t)rw * 4u;
    rect.pixel_format = K93_DESK_PIXFMT_RGBA8;
    rect.is_full_frame = (rx == 0u && ry == 0u && rw == c->fb_width && rh == c->fb_height);
    rect.is_still_refinement = c->cfg.lossless_444;

    c->cfg.callbacks.on_dirty_rect(&rect, c->cfg.callbacks.user_ctx);
}

static uint8_t k93_vnc_bpp_bytes(const K93VNCPixelFormat *pf) {
    if (pf->bits_per_pixel == 32u) {
        return 4u;
    }
    if (pf->bits_per_pixel == 16u) {
        return 2u;
    }
    return 1u;
}

/* =========================================================================
 * RFB Security & Handshake
 * ========================================================================= */

static int k93_vnc_read_security_result(K93VNCClient *c) {
    uint8_t buf[4];
    int rc = k93_vnc_io_read_exact(c, buf, 4u);
    if (rc != K93_VNC_OK) {
        return rc;
    }
    uint32_t status = k93_be32(buf);
    if (status == 0u) {
        return K93_VNC_OK;
    }
    if (c->rfb_major > 3 || (c->rfb_major == 3 && c->rfb_minor >= 8)) {
        uint8_t rlen_buf[4];
        if (k93_vnc_io_read_exact(c, rlen_buf, 4u) == K93_VNC_OK) {
            uint32_t rlen = k93_be32(rlen_buf);
            size_t cap = sizeof(c->last_error) - 1u;
            size_t to_copy = (rlen < cap) ? (size_t)rlen : cap;
            if (to_copy > 0u && k93_vnc_io_read_exact(c, c->last_error, to_copy) == K93_VNC_OK) {
                c->last_error[to_copy] = '\0';
            }
            /* Connection is failing auth immediately; never drain unbounded rlen. */
        }
    }
    if (c->last_error[0] == '\0') {
        k93_vnc_set_err(c, "VNC authentication rejected by server");
    }
    return K93_VNC_ERR_AUTH;
}

static int k93_vnc_do_vncauth(K93VNCClient *c) {
    uint8_t challenge[16];
    uint8_t response[16];
    int rc = k93_vnc_io_read_exact(c, challenge, 16u);
    if (rc != K93_VNC_OK) {
        return rc;
    }
    k93_vnc_auth_response(c->cfg.password, challenge, response);
    rc = k93_vnc_io_write_all(c, response, 16u);
    k93_vnc_secure_zero(challenge, sizeof(challenge));
    k93_vnc_secure_zero(response, sizeof(response));
    if (rc != K93_VNC_OK) {
        return rc;
    }
    return k93_vnc_read_security_result(c);
}

static int k93_vnc_do_plain_auth(K93VNCClient *c) {
    size_t ulen = strlen(c->cfg.username);
    size_t plen = strlen(c->cfg.password);
    uint8_t hdr[8];
    k93_put_be32(hdr, (uint32_t)ulen);
    k93_put_be32(hdr + 4u, (uint32_t)plen);
    int rc = k93_vnc_io_write_all(c, hdr, 8u);
    if (rc == K93_VNC_OK && ulen > 0u) {
        rc = k93_vnc_io_write_all(c, c->cfg.username, ulen);
    }
    if (rc == K93_VNC_OK && plen > 0u) {
        rc = k93_vnc_io_write_all(c, c->cfg.password, plen);
    }
    if (rc != K93_VNC_OK) {
        return rc;
    }
    return k93_vnc_read_security_result(c);
}

static int k93_vnc_subtype_rank(uint32_t subtype, bool prefer_tls, bool allow_plain) {
    switch (subtype) {
        case K93_VNC_VENCRYPT_X509_PLAIN: return prefer_tls ? 100 : 40;
        case K93_VNC_VENCRYPT_X509_VNC:   return prefer_tls ? 95  : 35;
        case K93_VNC_VENCRYPT_X509_NONE:  return prefer_tls ? 90  : 30;
        case K93_VNC_VENCRYPT_TLS_PLAIN:  return prefer_tls ? 85  : 25;
        case K93_VNC_VENCRYPT_TLS_VNC:    return prefer_tls ? 80  : 20;
        case K93_VNC_VENCRYPT_TLS_NONE:   return prefer_tls ? 75  : 15;
        case K93_VNC_VENCRYPT_PLAIN:      return allow_plain ? 10 : -1;
        default:                          return -1;
    }
}

static int k93_vnc_do_vencrypt(K93VNCClient *c) {
    uint8_t srv_ver[2];
    int rc = k93_vnc_io_read_exact(c, srv_ver, 2u);
    if (rc != K93_VNC_OK) {
        return rc;
    }
    if (srv_ver[0] != 0u || srv_ver[1] < 2u) {
        k93_vnc_set_err(c, "Unsupported VeNCrypt server version");
        return K93_VNC_ERR_UNSUPPORTED;
    }

    uint8_t cli_ver[2] = { 0u, 2u };
    rc = k93_vnc_io_write_all(c, cli_ver, 2u);
    if (rc != K93_VNC_OK) {
        return rc;
    }

    uint8_t ver_status = 1u;
    rc = k93_vnc_io_read_exact(c, &ver_status, 1u);
    if (rc != K93_VNC_OK) {
        return rc;
    }
    if (ver_status != 0u) {
        k93_vnc_set_err(c, "Server rejected VeNCrypt 0.2");
        return K93_VNC_ERR_UNSUPPORTED;
    }

    uint8_t count = 0u;
    rc = k93_vnc_io_read_exact(c, &count, 1u);
    if (rc != K93_VNC_OK) {
        return rc;
    }
    if (count == 0u) {
        k93_vnc_set_err(c, "Server offered zero VeNCrypt subtypes");
        return K93_VNC_ERR_AUTH;
    }

    uint32_t chosen = K93_VNC_VENCRYPT_NONE;
    int best_rank = -1;
    for (uint8_t i = 0u; i < count; i++) {
        uint8_t sbuf[4];
        rc = k93_vnc_io_read_exact(c, sbuf, 4u);
        if (rc != K93_VNC_OK) {
            return rc;
        }
        uint32_t st = k93_be32(sbuf);
        bool needs_tls = (st != K93_VNC_VENCRYPT_PLAIN);
        bool can_tls = (c->cfg.callbacks.on_tls_upgrade != NULL) || k93_tls_is_available();
        if (needs_tls && !can_tls) {
            continue;
        }
        int rank = k93_vnc_subtype_rank(st, c->cfg.prefer_tls, c->cfg.allow_plain_fallback);
        if (rank > best_rank) {
            best_rank = rank;
            chosen = st;
        }
    }

    if (chosen == K93_VNC_VENCRYPT_NONE) {
        k93_vnc_set_err(c, "No compatible VeNCrypt subtype available");
        return K93_VNC_ERR_UNSUPPORTED;
    }

    uint8_t chosen_buf[4];
    k93_put_be32(chosen_buf, chosen);
    rc = k93_vnc_io_write_all(c, chosen_buf, 4u);
    if (rc != K93_VNC_OK) {
        return rc;
    }

    uint8_t ack = 0u;
    rc = k93_vnc_io_read_exact(c, &ack, 1u);
    if (rc != K93_VNC_OK) {
        return rc;
    }
    if (ack == 0u) {
        k93_vnc_set_err(c, "Server rejected chosen VeNCrypt subtype");
        return K93_VNC_ERR_AUTH;
    }

    c->negotiated_vencrypt = chosen;

    if (chosen != K93_VNC_VENCRYPT_PLAIN) {
        if (c->cfg.callbacks.on_tls_upgrade) {
            rc = c->cfg.callbacks.on_tls_upgrade(c, chosen, c->cfg.callbacks.user_ctx);
            if (rc != K93_VNC_OK) {
                k93_vnc_set_err(c, "Custom VeNCrypt TLS upgrade failed");
                return rc;
            }
            c->tls_active = true;
        } else {
#if defined(HAVE_MBEDTLS) && HAVE_MBEDTLS
            rc = k93_vnc_starttls_mbedtls(c, chosen);
            if (rc != K93_VNC_OK) {
                return rc;
            }
#else
            k93_vnc_set_err(c, "Mbed TLS not compiled in for VeNCrypt STARTTLS");
            return K93_VNC_ERR_UNSUPPORTED;
#endif
        }
    }

    switch (chosen) {
        case K93_VNC_VENCRYPT_TLS_NONE:
        case K93_VNC_VENCRYPT_X509_NONE:
            return k93_vnc_read_security_result(c);
        case K93_VNC_VENCRYPT_TLS_VNC:
        case K93_VNC_VENCRYPT_X509_VNC:
            return k93_vnc_do_vncauth(c);
        case K93_VNC_VENCRYPT_PLAIN:
        case K93_VNC_VENCRYPT_TLS_PLAIN:
        case K93_VNC_VENCRYPT_X509_PLAIN:
            return k93_vnc_do_plain_auth(c);
        default:
            return K93_VNC_ERR_UNSUPPORTED;
    }
}

static int k93_vnc_negotiate_security(K93VNCClient *c) {
    if (c->rfb_major == 3 && c->rfb_minor < 7) {
        /* RFB 3.3: server picks security type (u32) */
        uint8_t sbuf[4];
        int rc = k93_vnc_io_read_exact(c, sbuf, 4u);
        if (rc != K93_VNC_OK) {
            return rc;
        }
        uint32_t sec = k93_be32(sbuf);
        c->negotiated_sec = sec;
        if (sec == K93_VNC_SEC_NONE) {
            return K93_VNC_OK;
        }
        if (sec == K93_VNC_SEC_VNCAUTH) {
            return k93_vnc_do_vncauth(c);
        }
        k93_vnc_set_err(c, "Unsupported RFB 3.3 security type");
        return K93_VNC_ERR_UNSUPPORTED;
    }

    /* RFB 3.7 / 3.8: server sends count + list of security types */
    uint8_t count = 0u;
    int rc = k93_vnc_io_read_exact(c, &count, 1u);
    if (rc != K93_VNC_OK) {
        return rc;
    }
    if (count == 0u) {
        uint8_t rlen_buf[4];
        if (k93_vnc_io_read_exact(c, rlen_buf, 4u) == K93_VNC_OK) {
            uint32_t rlen = k93_be32(rlen_buf);
            size_t cap = sizeof(c->last_error) - 1u;
            size_t take = (rlen < cap) ? (size_t)rlen : cap;
            if (take > 0u && k93_vnc_io_read_exact(c, c->last_error, take) == K93_VNC_OK) {
                c->last_error[take] = '\0';
            }
            /* Connection is closing immediately; never drain unbounded rlen. */
        }
        if (c->last_error[0] == '\0') {
            k93_vnc_set_err(c, "Server closed connection during security negotiation");
        }
        return K93_VNC_ERR_AUTH;
    }

    uint8_t types[255];
    rc = k93_vnc_io_read_exact(c, types, (size_t)count);
    if (rc != K93_VNC_OK) {
        return rc;
    }

    bool has_none = false;
    bool has_vncauth = false;
    bool has_vencrypt = false;
    for (uint8_t i = 0u; i < count; i++) {
        if (types[i] == K93_VNC_SEC_NONE) {
            has_none = true;
        } else if (types[i] == K93_VNC_SEC_VNCAUTH) {
            has_vncauth = true;
        } else if (types[i] == K93_VNC_SEC_VENCRYPT) {
            has_vencrypt = true;
        }
    }

    bool can_tls = (c->cfg.callbacks.on_tls_upgrade != NULL) || k93_tls_is_available();
    uint8_t chosen = K93_VNC_SEC_INVALID;
    if (has_vencrypt && c->cfg.prefer_tls && can_tls) {
        chosen = K93_VNC_SEC_VENCRYPT;
    } else if (has_vncauth && c->cfg.password[0] != '\0' && c->cfg.allow_plain_fallback) {
        chosen = K93_VNC_SEC_VNCAUTH;
    } else if (has_none && c->cfg.allow_plain_fallback) {
        chosen = K93_VNC_SEC_NONE;
    } else if (has_vncauth && c->cfg.allow_plain_fallback) {
        chosen = K93_VNC_SEC_VNCAUTH;
    } else if (has_vencrypt && (can_tls || c->cfg.allow_plain_fallback)) {
        chosen = K93_VNC_SEC_VENCRYPT;
    }

    if (chosen == K93_VNC_SEC_INVALID) {
        k93_vnc_set_err(c, "No mutually supported VNC security type");
        return K93_VNC_ERR_UNSUPPORTED;
    }

    rc = k93_vnc_io_write_all(c, &chosen, 1u);
    if (rc != K93_VNC_OK) {
        return rc;
    }
    c->negotiated_sec = (uint32_t)chosen;

    if (chosen == K93_VNC_SEC_NONE) {
        if (c->rfb_major > 3 || (c->rfb_major == 3 && c->rfb_minor >= 8)) {
            return k93_vnc_read_security_result(c);
        }
        return K93_VNC_OK;
    }
    if (chosen == K93_VNC_SEC_VNCAUTH) {
        return k93_vnc_do_vncauth(c);
    }
    if (chosen == K93_VNC_SEC_VENCRYPT) {
        return k93_vnc_do_vencrypt(c);
    }
    return K93_VNC_ERR_UNSUPPORTED;
}

static int k93_vnc_send_set_pixel_format_rgba32(K93VNCClient *c) {
    uint8_t msg[20];
    memset(msg, 0, sizeof(msg));
    msg[0] = (uint8_t)K93_VNC_C2S_SET_PIXEL_FORMAT;
    msg[4] = 32u;  /* bits-per-pixel */
    msg[5] = 24u;  /* depth */
    msg[6] = 0u;   /* little-endian */
    msg[7] = 1u;   /* true-colour */
    k93_put_be16(msg + 8u, 255u);  /* red-max */
    k93_put_be16(msg + 10u, 255u); /* green-max */
    k93_put_be16(msg + 12u, 255u); /* blue-max */
    msg[14] = 0u;  /* red-shift */
    msg[15] = 8u;  /* green-shift */
    msg[16] = 16u; /* blue-shift */

    int rc = k93_vnc_io_write_all(c, msg, sizeof(msg));
    if (rc == K93_VNC_OK) {
        c->pf.bits_per_pixel = 32u;
        c->pf.depth = 24u;
        c->pf.big_endian_flag = 0u;
        c->pf.true_colour_flag = 1u;
        c->pf.red_max = 255u;
        c->pf.green_max = 255u;
        c->pf.blue_max = 255u;
        c->pf.red_shift = 0u;
        c->pf.green_shift = 8u;
        c->pf.blue_shift = 16u;
    }
    return rc;
}

static int k93_vnc_send_set_encodings(K93VNCClient *c) {
    int32_t encs[12];
    size_t n = 0u;

    encs[n++] = K93_VNC_ENC_COPYRECT;
    if (c->cfg.lossless_444) {
        /* Crisp 4:4:4 text priority: ZRLE -> Tight (no JPEG) -> Zlib -> RRE -> Raw */
        encs[n++] = K93_VNC_ENC_ZRLE;
        encs[n++] = K93_VNC_ENC_TIGHT;
    } else {
        /* Interactive priority: Tight (with JPEG) -> ZRLE -> Zlib -> RRE -> Raw */
        encs[n++] = K93_VNC_ENC_TIGHT;
        encs[n++] = K93_VNC_ENC_ZRLE;
    }
    encs[n++] = K93_VNC_ENC_ZLIB;
    encs[n++] = K93_VNC_ENC_RRE;
    encs[n++] = K93_VNC_ENC_RAW;
    encs[n++] = K93_VNC_ENC_EXTENDED_DESKTOP_SIZE;
    encs[n++] = K93_VNC_ENC_DESKTOP_SIZE;

    uint8_t cl = (c->cfg.compress_level > 9u) ? 6u : c->cfg.compress_level;
    encs[n++] = (int32_t)(K93_VNC_ENC_COMPRESS_LEVEL_0 + (int32_t)cl);

    if (!c->cfg.lossless_444) {
        uint8_t jq = (c->cfg.jpeg_quality > 9u) ? 8u : c->cfg.jpeg_quality;
        encs[n++] = (int32_t)(K93_VNC_ENC_JPEG_QUALITY_0 + (int32_t)jq);
    }

    uint8_t msg[4 + 12 * 4];
    msg[0] = (uint8_t)K93_VNC_C2S_SET_ENCODINGS;
    msg[1] = 0u;
    k93_put_be16(msg + 2u, (uint16_t)n);
    for (size_t i = 0u; i < n; i++) {
        k93_put_be32(msg + 4u + i * 4u, (uint32_t)encs[i]);
    }
    return k93_vnc_io_write_all(c, msg, 4u + n * 4u);
}

static int k93_vnc_handshake_on_stream(K93VNCClient *c) {
    uint8_t srv_banner[12];
    int rc = k93_vnc_io_read_exact(c, srv_banner, 12u);
    if (rc != K93_VNC_OK) {
        k93_vnc_set_err(c, "Failed to read RFB protocol banner");
        return rc;
    }
    int maj = 0;
    int min = 0;
    rc = k93_vnc_parse_protocol_version(srv_banner, &maj, &min);
    if (rc != K93_VNC_OK) {
        k93_vnc_set_err(c, "Invalid RFB protocol banner");
        return rc;
    }
    c->rfb_major = (maj >= 3) ? 3 : maj;
    if (maj > 3 || (maj == 3 && min >= 8)) {
        c->rfb_minor = 8;
    } else if (maj == 3 && min == 7) {
        c->rfb_minor = 7;
    } else {
        c->rfb_minor = 3;
    }

    uint8_t cli_banner[12];
    k93_vnc_format_protocol_version(maj, min, cli_banner);
    rc = k93_vnc_io_write_all(c, cli_banner, 12u);
    if (rc != K93_VNC_OK) {
        return rc;
    }

    rc = k93_vnc_negotiate_security(c);
    if (rc != K93_VNC_OK) {
        return rc;
    }

    /* ClientInit */
    uint8_t shared = c->cfg.shared_desktop ? 1u : 0u;
    rc = k93_vnc_io_write_all(c, &shared, 1u);
    if (rc != K93_VNC_OK) {
        return rc;
    }

    /* ServerInit (24 fixed bytes + desktop name) */
    uint8_t init_hdr[24];
    rc = k93_vnc_io_read_exact(c, init_hdr, 24u);
    if (rc != K93_VNC_OK) {
        k93_vnc_set_err(c, "Failed to read VNC ServerInit");
        return rc;
    }
    uint16_t fb_w = k93_be16(init_hdr);
    uint16_t fb_h = k93_be16(init_hdr + 2u);
    c->pf.bits_per_pixel = init_hdr[4];
    c->pf.depth = init_hdr[5];
    c->pf.big_endian_flag = init_hdr[6];
    c->pf.true_colour_flag = init_hdr[7];
    c->pf.red_max = k93_be16(init_hdr + 8u);
    c->pf.green_max = k93_be16(init_hdr + 10u);
    c->pf.blue_max = k93_be16(init_hdr + 12u);
    c->pf.red_shift = init_hdr[14];
    c->pf.green_shift = init_hdr[15];
    c->pf.blue_shift = init_hdr[16];
    uint32_t name_len = k93_be32(init_hdr + 20u);

    if (name_len > 65536u) {
        k93_vnc_set_err(c, "ServerInit desktop name length exceeds limit");
        return K93_VNC_ERR_BOUNDS;
    }
    size_t copy_name = (name_len < sizeof(c->desktop_name) - 1u)
                           ? (size_t)name_len
                           : (sizeof(c->desktop_name) - 1u);
    if (copy_name > 0u) {
        rc = k93_vnc_io_read_exact(c, c->desktop_name, copy_name);
        if (rc != K93_VNC_OK) {
            return rc;
        }
    }
    c->desktop_name[copy_name] = '\0';
    if (name_len > copy_name) {
        rc = k93_vnc_io_skip_exact(c, (size_t)name_len - copy_name);
        if (rc != K93_VNC_OK) {
            return rc;
        }
    }

    rc = k93_vnc_resize_fb(c, fb_w, fb_h);
    if (rc != K93_VNC_OK) {
        return rc;
    }

    rc = k93_vnc_send_set_pixel_format_rgba32(c);
    if (rc != K93_VNC_OK) {
        return rc;
    }

    rc = k93_vnc_send_set_encodings(c);
    if (rc != K93_VNC_OK) {
        return rc;
    }

    c->connected = true;
    c->connect_start_us = k93_vnc_now_us();
    c->last_fps_us = c->connect_start_us;
    if (c->cfg.callbacks.on_desktop_resize) {
        c->cfg.callbacks.on_desktop_resize(c->fb_width, c->fb_height, c->cfg.callbacks.user_ctx);
    }
    return K93_VNC_OK;
}

/* =========================================================================
 * Pixel Encoding Decoders (Raw, CopyRect, RRE, Zlib, ZRLE, Tight, Resize)
 * ========================================================================= */

static int k93_vnc_decode_raw(K93VNCClient *c,
                              uint16_t rx,
                              uint16_t ry,
                              uint16_t rw,
                              uint16_t rh) {
    if (!k93_vnc_rect_in_bounds(c, rx, ry, rw, rh)) {
        return K93_VNC_ERR_BOUNDS;
    }
    uint8_t bpp = k93_vnc_bpp_bytes(&c->pf);
    size_t row_in_bytes = (size_t)rw * (size_t)bpp;
    uint8_t row_buf[K93_VNC_MAX_FB_WIDTH * 4u];
    if (row_in_bytes > sizeof(row_buf)) {
        return K93_VNC_ERR_BOUNDS;
    }

    size_t fb_stride = (size_t)c->fb_width * 4u;
    for (uint16_t y = 0u; y < rh; y++) {
        int rc = k93_vnc_io_read_exact(c, row_buf, row_in_bytes);
        if (rc != K93_VNC_OK) {
            return rc;
        }
        uint8_t *dst = c->fb_rgba + (size_t)(ry + y) * fb_stride + (size_t)rx * 4u;
        for (uint16_t x = 0u; x < rw; x++) {
            k93_vnc_convert_pixel_to_rgba(row_buf + (size_t)x * bpp, &c->pf, dst + (size_t)x * 4u);
        }
    }
    k93_vnc_emit_dirty_rect(c, rx, ry, rw, rh);
    return K93_VNC_OK;
}

static int k93_vnc_decode_copyrect(K93VNCClient *c,
                                   uint16_t rx,
                                   uint16_t ry,
                                   uint16_t rw,
                                   uint16_t rh) {
    uint8_t buf[4];
    int rc = k93_vnc_io_read_exact(c, buf, 4u);
    if (rc != K93_VNC_OK) {
        return rc;
    }
    uint16_t sx = k93_be16(buf);
    uint16_t sy = k93_be16(buf + 2u);
    if (!k93_vnc_rect_in_bounds(c, rx, ry, rw, rh) ||
        !k93_vnc_rect_in_bounds(c, sx, sy, rw, rh)) {
        return K93_VNC_ERR_BOUNDS;
    }

    size_t fb_stride = (size_t)c->fb_width * 4u;
    size_t row_bytes = (size_t)rw * 4u;
    if (ry <= sy) {
        for (uint16_t y = 0u; y < rh; y++) {
            uint8_t *dst = c->fb_rgba + (size_t)(ry + y) * fb_stride + (size_t)rx * 4u;
            const uint8_t *src = c->fb_rgba + (size_t)(sy + y) * fb_stride + (size_t)sx * 4u;
            memmove(dst, src, row_bytes);
        }
    } else {
        for (uint16_t y = rh; y > 0u; y--) {
            uint16_t row = (uint16_t)(y - 1u);
            uint8_t *dst = c->fb_rgba + (size_t)(ry + row) * fb_stride + (size_t)rx * 4u;
            const uint8_t *src = c->fb_rgba + (size_t)(sy + row) * fb_stride + (size_t)sx * 4u;
            memmove(dst, src, row_bytes);
        }
    }
    k93_vnc_emit_dirty_rect(c, rx, ry, rw, rh);
    return K93_VNC_OK;
}

static int k93_vnc_decode_rre(K93VNCClient *c,
                              uint16_t rx,
                              uint16_t ry,
                              uint16_t rw,
                              uint16_t rh) {
    if (!k93_vnc_rect_in_bounds(c, rx, ry, rw, rh)) {
        return K93_VNC_ERR_BOUNDS;
    }
    uint8_t hdr[4];
    int rc = k93_vnc_io_read_exact(c, hdr, 4u);
    if (rc != K93_VNC_OK) {
        return rc;
    }
    uint32_t num_sub = k93_be32(hdr);
    if (num_sub > K93_VNC_MAX_RRE_SUBRECTS) {
        return K93_VNC_ERR_BOUNDS;
    }

    uint8_t bpp = k93_vnc_bpp_bytes(&c->pf);
    uint8_t px_raw[4];
    uint8_t rgba[4];
    rc = k93_vnc_io_read_exact(c, px_raw, bpp);
    if (rc != K93_VNC_OK) {
        return rc;
    }
    k93_vnc_convert_pixel_to_rgba(px_raw, &c->pf, rgba);
    k93_vnc_fill_rect_rgba(c, rx, ry, rw, rh, rgba);

    for (uint32_t i = 0u; i < num_sub; i++) {
        uint8_t sub_hdr[8];
        rc = k93_vnc_io_read_exact(c, px_raw, bpp);
        if (rc != K93_VNC_OK) {
            return rc;
        }
        rc = k93_vnc_io_read_exact(c, sub_hdr, 8u);
        if (rc != K93_VNC_OK) {
            return rc;
        }
        uint16_t sx = k93_be16(sub_hdr);
        uint16_t sy = k93_be16(sub_hdr + 2u);
        uint16_t sw = k93_be16(sub_hdr + 4u);
        uint16_t sh = k93_be16(sub_hdr + 6u);
        if (sw == 0u || sh == 0u ||
            (uint32_t)sx + (uint32_t)sw > (uint32_t)rw ||
            (uint32_t)sy + (uint32_t)sh > (uint32_t)rh) {
            return K93_VNC_ERR_BOUNDS;
        }
        k93_vnc_convert_pixel_to_rgba(px_raw, &c->pf, rgba);
        k93_vnc_fill_rect_rgba(c, (uint16_t)(rx + sx), (uint16_t)(ry + sy), sw, sh, rgba);
    }

    k93_vnc_emit_dirty_rect(c, rx, ry, rw, rh);
    return K93_VNC_OK;
}

static int k93_vnc_decode_zlib(K93VNCClient *c,
                               uint16_t rx,
                               uint16_t ry,
                               uint16_t rw,
                               uint16_t rh) {
    if (!k93_vnc_rect_in_bounds(c, rx, ry, rw, rh)) {
        return K93_VNC_ERR_BOUNDS;
    }
    uint8_t len_buf[4];
    int rc = k93_vnc_io_read_exact(c, len_buf, 4u);
    if (rc != K93_VNC_OK) {
        return rc;
    }
    uint32_t zlen = k93_be32(len_buf);
    if (zlen == 0u || zlen > K93_VNC_MAX_COMPRESSED_BYTES) {
        return K93_VNC_ERR_BOUNDS;
    }

    rc = k93_vnc_ensure_zstream(&c->z_zlib, &c->z_zlib_init);
    if (rc != K93_VNC_OK) {
        return rc;
    }

    uint8_t bpp = k93_vnc_bpp_bytes(&c->pf);
    size_t row_in_bytes = (size_t)rw * (size_t)bpp;
    uint8_t row_buf[K93_VNC_MAX_FB_WIDTH * 4u];
    if (row_in_bytes > sizeof(row_buf)) {
        return K93_VNC_ERR_BOUNDS;
    }

    K93VNCZlibPuller zp;
    k93_vnc_zpull_init(&zp, c, &c->z_zlib, (size_t)zlen);

    size_t fb_stride = (size_t)c->fb_width * 4u;
    for (uint16_t y = 0u; y < rh; y++) {
        rc = k93_vnc_zpull_read(&zp, row_buf, row_in_bytes);
        if (rc != K93_VNC_OK) {
            return rc;
        }
        uint8_t *dst = c->fb_rgba + (size_t)(ry + y) * fb_stride + (size_t)rx * 4u;
        for (uint16_t x = 0u; x < rw; x++) {
            k93_vnc_convert_pixel_to_rgba(row_buf + (size_t)x * bpp, &c->pf, dst + (size_t)x * 4u);
        }
    }

    rc = k93_vnc_zpull_finish(&zp);
    if (rc != K93_VNC_OK) {
        return rc;
    }
    k93_vnc_emit_dirty_rect(c, rx, ry, rw, rh);
    return K93_VNC_OK;
}

/* ZRLE helper: determine cpixel layout per RFC 6143 Section 7.7.6 */
static void k93_vnc_zrle_cpixel_info(const K93VNCPixelFormat *pf,
                                     uint8_t *out_len,
                                     bool *out_shift_high) {
    *out_shift_high = false;
    if (pf->true_colour_flag != 0u && pf->bits_per_pixel == 32u && pf->depth <= 24u) {
        uint32_t mask = 0u;
        if (pf->red_shift < 32u) {
            mask |= (uint32_t)pf->red_max << pf->red_shift;
        }
        if (pf->green_shift < 32u) {
            mask |= (uint32_t)pf->green_max << pf->green_shift;
        }
        if (pf->blue_shift < 32u) {
            mask |= (uint32_t)pf->blue_max << pf->blue_shift;
        }
        if ((mask & 0xFF000000u) == 0u) {
            *out_len = 3u;
            *out_shift_high = false;
            return;
        }
        if ((mask & 0x000000FFu) == 0u) {
            *out_len = 3u;
            *out_shift_high = true;
            return;
        }
    }
    *out_len = k93_vnc_bpp_bytes(pf);
}

static int k93_vnc_zrle_read_cpixel(K93VNCZlibPuller *zp,
                                    const K93VNCPixelFormat *pf,
                                    uint8_t cpix_len,
                                    bool shift_high,
                                    uint8_t out_rgba[4]) {
    uint8_t raw[4] = { 0u, 0u, 0u, 0u };
    int rc = k93_vnc_zpull_read(zp, raw, cpix_len);
    if (rc != K93_VNC_OK) {
        return rc;
    }
    if (cpix_len == 3u) {
        uint8_t expanded[4] = { 0u, 0u, 0u, 0u };
        if (pf->big_endian_flag) {
            if (shift_high) {
                expanded[0] = raw[0];
                expanded[1] = raw[1];
                expanded[2] = raw[2];
            } else {
                expanded[1] = raw[0];
                expanded[2] = raw[1];
                expanded[3] = raw[2];
            }
        } else {
            if (shift_high) {
                expanded[1] = raw[0];
                expanded[2] = raw[1];
                expanded[3] = raw[2];
            } else {
                expanded[0] = raw[0];
                expanded[1] = raw[1];
                expanded[2] = raw[2];
            }
        }
        k93_vnc_convert_pixel_to_rgba(expanded, pf, out_rgba);
        return K93_VNC_OK;
    }
    k93_vnc_convert_pixel_to_rgba(raw, pf, out_rgba);
    return K93_VNC_OK;
}

static int k93_vnc_zrle_read_run_len(K93VNCZlibPuller *zp, uint32_t max_rem, uint32_t *out_run) {
    uint32_t run = 1u;
    uint8_t b = 0u;
    do {
        int rc = k93_vnc_zpull_read(zp, &b, 1u);
        if (rc != K93_VNC_OK) {
            return rc;
        }
        if (run > max_rem || (uint32_t)b > max_rem - run) {
            return K93_VNC_ERR_BOUNDS;
        }
        run += (uint32_t)b;
    } while (b == 255u);
    *out_run = run;
    return K93_VNC_OK;
}

static int k93_vnc_decode_zrle(K93VNCClient *c,
                               uint16_t rx,
                               uint16_t ry,
                               uint16_t rw,
                               uint16_t rh) {
    if (!k93_vnc_rect_in_bounds(c, rx, ry, rw, rh)) {
        return K93_VNC_ERR_BOUNDS;
    }
    uint8_t len_buf[4];
    int rc = k93_vnc_io_read_exact(c, len_buf, 4u);
    if (rc != K93_VNC_OK) {
        return rc;
    }
    uint32_t zlen = k93_be32(len_buf);
    if (zlen == 0u || zlen > K93_VNC_MAX_COMPRESSED_BYTES) {
        return K93_VNC_ERR_BOUNDS;
    }

    rc = k93_vnc_ensure_zstream(&c->z_zrle, &c->z_zrle_init);
    if (rc != K93_VNC_OK) {
        return rc;
    }

    uint8_t cpix_len = 3u;
    bool shift_high = false;
    k93_vnc_zrle_cpixel_info(&c->pf, &cpix_len, &shift_high);

    K93VNCZlibPuller zp;
    k93_vnc_zpull_init(&zp, c, &c->z_zrle, (size_t)zlen);

    size_t fb_stride = (size_t)c->fb_width * 4u;
    uint8_t palette[128][4];

    for (uint16_t ty = 0u; ty < rh; ty = (uint16_t)(ty + 64u)) {
        uint32_t rem_y = (uint32_t)rh - (uint32_t)ty;
        uint16_t th = (uint16_t)((rem_y > 64u) ? 64u : rem_y);
        for (uint16_t tx = 0u; tx < rw; tx = (uint16_t)(tx + 64u)) {
            uint32_t rem_x = (uint32_t)rw - (uint32_t)tx;
            uint16_t tw = (uint16_t)((rem_x > 64u) ? 64u : rem_x);
            uint32_t tile_px = (uint32_t)tw * (uint32_t)th;

            uint8_t subenc = 0u;
            rc = k93_vnc_zpull_read(&zp, &subenc, 1u);
            if (rc != K93_VNC_OK) {
                return rc;
            }

            if (subenc == 0u) {
                /* Raw tile */
                for (uint16_t y = 0u; y < th; y++) {
                    uint8_t *dst = c->fb_rgba + (size_t)(ry + ty + y) * fb_stride +
                                   (size_t)(rx + tx) * 4u;
                    for (uint16_t x = 0u; x < tw; x++) {
                        rc = k93_vnc_zrle_read_cpixel(&zp, &c->pf, cpix_len, shift_high,
                                                      dst + (size_t)x * 4u);
                        if (rc != K93_VNC_OK) {
                            return rc;
                        }
                    }
                }
            } else if (subenc == 1u) {
                /* Solid tile */
                uint8_t rgba[4];
                rc = k93_vnc_zrle_read_cpixel(&zp, &c->pf, cpix_len, shift_high, rgba);
                if (rc != K93_VNC_OK) {
                    return rc;
                }
                k93_vnc_fill_rect_rgba(c, (uint16_t)(rx + tx), (uint16_t)(ry + ty), tw, th, rgba);
            } else if (subenc >= 2u && subenc <= 16u) {
                /* Packed palette tile */
                uint8_t pal_size = subenc;
                for (uint8_t i = 0u; i < pal_size; i++) {
                    rc = k93_vnc_zrle_read_cpixel(&zp, &c->pf, cpix_len, shift_high, palette[i]);
                    if (rc != K93_VNC_OK) {
                        return rc;
                    }
                }
                uint8_t bpp_idx = (pal_size == 2u) ? 1u : ((pal_size <= 4u) ? 2u : 4u);
                uint8_t mask = (uint8_t)((1u << bpp_idx) - 1u);
                for (uint16_t y = 0u; y < th; y++) {
                    uint8_t *dst = c->fb_rgba + (size_t)(ry + ty + y) * fb_stride +
                                   (size_t)(rx + tx) * 4u;
                    uint8_t cur_byte = 0u;
                    uint8_t bits_left = 0u;
                    for (uint16_t x = 0u; x < tw; x++) {
                        if (bits_left == 0u) {
                            rc = k93_vnc_zpull_read(&zp, &cur_byte, 1u);
                            if (rc != K93_VNC_OK) {
                                return rc;
                            }
                            bits_left = 8u;
                        }
                        bits_left = (uint8_t)(bits_left - bpp_idx);
                        uint8_t idx = (uint8_t)((cur_byte >> bits_left) & mask);
                        if (idx >= pal_size) {
                            return K93_VNC_ERR_BOUNDS;
                        }
                        memcpy(dst + (size_t)x * 4u, palette[idx], 4u);
                    }
                }
            } else if (subenc == 128u) {
                /* Plain RLE tile */
                uint32_t written = 0u;
                while (written < tile_px) {
                    uint8_t rgba[4];
                    rc = k93_vnc_zrle_read_cpixel(&zp, &c->pf, cpix_len, shift_high, rgba);
                    if (rc != K93_VNC_OK) {
                        return rc;
                    }
                    uint32_t run = 0u;
                    rc = k93_vnc_zrle_read_run_len(&zp, tile_px - written, &run);
                    if (rc != K93_VNC_OK) {
                        return rc;
                    }
                    for (uint32_t k = 0u; k < run; k++) {
                        uint32_t idx = written + k;
                        uint16_t py = (uint16_t)(idx / tw);
                        uint16_t px = (uint16_t)(idx % tw);
                        uint8_t *dst = c->fb_rgba + (size_t)(ry + ty + py) * fb_stride +
                                       (size_t)(rx + tx + px) * 4u;
                        memcpy(dst, rgba, 4u);
                    }
                    written += run;
                }
            } else if (subenc >= 130u) {
                /* Palette RLE tile */
                uint8_t pal_size = (uint8_t)(subenc - 128u);
                for (uint8_t i = 0u; i < pal_size; i++) {
                    rc = k93_vnc_zrle_read_cpixel(&zp, &c->pf, cpix_len, shift_high, palette[i]);
                    if (rc != K93_VNC_OK) {
                        return rc;
                    }
                }
                uint32_t written = 0u;
                while (written < tile_px) {
                    uint8_t b = 0u;
                    rc = k93_vnc_zpull_read(&zp, &b, 1u);
                    if (rc != K93_VNC_OK) {
                        return rc;
                    }
                    uint8_t p_idx = (uint8_t)(b & 0x7Fu);
                    if (p_idx >= pal_size) {
                        return K93_VNC_ERR_BOUNDS;
                    }
                    uint32_t run = 1u;
                    if ((b & 0x80u) != 0u) {
                        rc = k93_vnc_zrle_read_run_len(&zp, tile_px - written, &run);
                        if (rc != K93_VNC_OK) {
                            return rc;
                        }
                    }
                    if (run > tile_px - written) {
                        return K93_VNC_ERR_BOUNDS;
                    }
                    for (uint32_t k = 0u; k < run; k++) {
                        uint32_t idx = written + k;
                        uint16_t py = (uint16_t)(idx / tw);
                        uint16_t px = (uint16_t)(idx % tw);
                        uint8_t *dst = c->fb_rgba + (size_t)(ry + ty + py) * fb_stride +
                                       (size_t)(rx + tx + px) * 4u;
                        memcpy(dst, palette[p_idx], 4u);
                    }
                    written += run;
                }
            } else {
                /* Unused subencoding 17..127 or 129 */
                return K93_VNC_ERR_PROTOCOL;
            }
        }
    }

    rc = k93_vnc_zpull_finish(&zp);
    if (rc != K93_VNC_OK) {
        return rc;
    }
    k93_vnc_emit_dirty_rect(c, rx, ry, rw, rh);
    return K93_VNC_OK;
}

/* Tight helpers */
static bool k93_vnc_tight_uses_rgb24(const K93VNCPixelFormat *pf) {
    return (pf->true_colour_flag != 0u && pf->bits_per_pixel == 32u &&
            pf->depth == 24u && pf->red_max == 255u &&
            pf->green_max == 255u && pf->blue_max == 255u);
}

static void k93_vnc_tight_tpixel_to_rgba(const uint8_t *tp,
                                         const K93VNCPixelFormat *pf,
                                         bool rgb24,
                                         uint8_t out_rgba[4]) {
    if (rgb24) {
        out_rgba[0] = tp[0];
        out_rgba[1] = tp[1];
        out_rgba[2] = tp[2];
        out_rgba[3] = 0xFFu;
        return;
    }
    k93_vnc_convert_pixel_to_rgba(tp, pf, out_rgba);
}

static int k93_vnc_read_tight_compact_len(K93VNCClient *c, size_t *out_len) {
    uint8_t b[3] = { 0u, 0u, 0u };
    int rc = k93_vnc_io_read_exact(c, &b[0], 1u);
    if (rc != K93_VNC_OK) {
        return rc;
    }
    size_t n = 1u;
    if ((b[0] & 0x80u) != 0u) {
        rc = k93_vnc_io_read_exact(c, &b[1], 1u);
        if (rc != K93_VNC_OK) {
            return rc;
        }
        n = 2u;
        if ((b[1] & 0x80u) != 0u) {
            rc = k93_vnc_io_read_exact(c, &b[2], 1u);
            if (rc != K93_VNC_OK) {
                return rc;
            }
            n = 3u;
        }
    }
    size_t consumed = 0u;
    return k93_vnc_decode_tight_length(b, n, out_len, &consumed);
}

typedef struct K93VNCTightSource {
    K93VNCClient     *client;
    bool              compressed;
    K93VNCZlibPuller  zp;
} K93VNCTightSource;

static int k93_vnc_tight_src_read(K93VNCTightSource *ts, uint8_t *dst, size_t len) {
    if (ts->compressed) {
        return k93_vnc_zpull_read(&ts->zp, dst, len);
    }
    return k93_vnc_io_read_exact(ts->client, dst, len);
}

static int k93_vnc_decode_tight(K93VNCClient *c,
                                uint16_t rx,
                                uint16_t ry,
                                uint16_t rw,
                                uint16_t rh) {
    if (!k93_vnc_rect_in_bounds(c, rx, ry, rw, rh)) {
        return K93_VNC_ERR_BOUNDS;
    }

    uint8_t comp_ctl = 0u;
    int rc = k93_vnc_io_read_exact(c, &comp_ctl, 1u);
    if (rc != K93_VNC_OK) {
        return rc;
    }

    for (size_t i = 0u; i < K93_VNC_TIGHT_STREAMS; i++) {
        if ((comp_ctl & (1u << i)) != 0u && c->z_tight_init[i]) {
            (void)mz_inflateReset(&c->z_tight[i]);
        }
    }

    bool rgb24 = k93_vnc_tight_uses_rgb24(&c->pf);
    uint8_t tpix_len = rgb24 ? 3u : k93_vnc_bpp_bytes(&c->pf);
    uint8_t mode = (uint8_t)(comp_ctl >> 4);

    if (mode == 0x08u) {
        /* Tight Fill (Solid) */
        uint8_t tp[4];
        uint8_t rgba[4];
        rc = k93_vnc_io_read_exact(c, tp, tpix_len);
        if (rc != K93_VNC_OK) {
            return rc;
        }
        k93_vnc_tight_tpixel_to_rgba(tp, &c->pf, rgb24, rgba);
        k93_vnc_fill_rect_rgba(c, rx, ry, rw, rh, rgba);
        k93_vnc_emit_dirty_rect(c, rx, ry, rw, rh);
        return K93_VNC_OK;
    }

    if (mode == 0x09u) {
        /* Tight JPEG */
        size_t jlen = 0u;
        rc = k93_vnc_read_tight_compact_len(c, &jlen);
        if (rc != K93_VNC_OK) {
            return rc;
        }
        if (jlen == 0u || jlen > K93_VNC_MAX_JPEG_BYTES) {
            return K93_VNC_ERR_BOUNDS;
        }
        uint8_t *jbuf = (uint8_t *)malloc(jlen);
        if (!jbuf) {
            return K93_VNC_ERR_OOM;
        }
        rc = k93_vnc_io_read_exact(c, jbuf, jlen);
        if (rc != K93_VNC_OK) {
            free(jbuf);
            return rc;
        }
        if (c->cfg.callbacks.on_decode_jpeg) {
            size_t fb_stride = (size_t)c->fb_width * 4u;
            uint8_t *origin = c->fb_rgba + (size_t)ry * fb_stride + (size_t)rx * 4u;
            int jrc = c->cfg.callbacks.on_decode_jpeg(jbuf, jlen, rw, rh, origin, fb_stride,
                                                      c->cfg.callbacks.user_ctx);
            free(jbuf);
            if (jrc != 0) {
                return K93_VNC_ERR_JPEG;
            }
            k93_vnc_emit_dirty_rect(c, rx, ry, rw, rh);
            return K93_VNC_OK;
        }
        free(jbuf);
        return K93_VNC_ERR_JPEG;
    }

    if (mode > 0x07u) {
        return K93_VNC_ERR_PROTOCOL;
    }

    /* Tight Basic (Copy / Palette / Gradient) */
    uint8_t stream_id = (uint8_t)(mode & 0x03u);
    uint8_t filter_id = 0u;
    if ((mode & 0x04u) != 0u) {
        rc = k93_vnc_io_read_exact(c, &filter_id, 1u);
        if (rc != K93_VNC_OK) {
            return rc;
        }
    }

    uint8_t palette[256][4];
    uint16_t num_colors = 0u;
    size_t uncomp_len = 0u;

    if (filter_id == 0u) {
        /* Copy filter */
        size_t npx = (size_t)rw * (size_t)rh;
        if (k93_vnc_mul_overflow_size(npx, (size_t)tpix_len, &uncomp_len)) {
            return K93_VNC_ERR_BOUNDS;
        }
    } else if (filter_id == 1u) {
        /* Palette filter */
        uint8_t pal_m1 = 0u;
        rc = k93_vnc_io_read_exact(c, &pal_m1, 1u);
        if (rc != K93_VNC_OK) {
            return rc;
        }
        num_colors = (uint16_t)pal_m1 + 1u;
        for (uint16_t i = 0u; i < num_colors; i++) {
            uint8_t tp[4];
            rc = k93_vnc_io_read_exact(c, tp, tpix_len);
            if (rc != K93_VNC_OK) {
                return rc;
            }
            k93_vnc_tight_tpixel_to_rgba(tp, &c->pf, rgb24, palette[i]);
        }
        size_t row_bytes = (num_colors <= 2u) ? (((size_t)rw + 7u) / 8u) : (size_t)rw;
        if (k93_vnc_mul_overflow_size(row_bytes, (size_t)rh, &uncomp_len)) {
            return K93_VNC_ERR_BOUNDS;
        }
    } else if (filter_id == 2u) {
        /* Gradient filter (3-channel RGB24 differential predictor) */
        if (!rgb24) {
            return K93_VNC_ERR_UNSUPPORTED;
        }
        size_t npx = (size_t)rw * (size_t)rh;
        if (k93_vnc_mul_overflow_size(npx, 3u, &uncomp_len)) {
            return K93_VNC_ERR_BOUNDS;
        }
    } else {
        return K93_VNC_ERR_PROTOCOL;
    }

    K93VNCTightSource ts;
    memset(&ts, 0, sizeof(ts));
    ts.client = c;
    if (uncomp_len >= 12u) {
        size_t zlen = 0u;
        rc = k93_vnc_read_tight_compact_len(c, &zlen);
        if (rc != K93_VNC_OK) {
            return rc;
        }
        if (zlen == 0u || zlen > K93_VNC_MAX_COMPRESSED_BYTES) {
            return K93_VNC_ERR_BOUNDS;
        }
        rc = k93_vnc_ensure_zstream(&c->z_tight[stream_id], &c->z_tight_init[stream_id]);
        if (rc != K93_VNC_OK) {
            return rc;
        }
        ts.compressed = true;
        k93_vnc_zpull_init(&ts.zp, c, &c->z_tight[stream_id], zlen);
    }

    size_t fb_stride = (size_t)c->fb_width * 4u;

    if (filter_id == 0u) {
        uint8_t row_buf[K93_VNC_MAX_FB_WIDTH * 4u];
        size_t row_in_bytes = (size_t)rw * (size_t)tpix_len;
        if (row_in_bytes > sizeof(row_buf)) {
            return K93_VNC_ERR_BOUNDS;
        }
        for (uint16_t y = 0u; y < rh; y++) {
            rc = k93_vnc_tight_src_read(&ts, row_buf, row_in_bytes);
            if (rc != K93_VNC_OK) {
                return rc;
            }
            uint8_t *dst = c->fb_rgba + (size_t)(ry + y) * fb_stride + (size_t)rx * 4u;
            for (uint16_t x = 0u; x < rw; x++) {
                k93_vnc_tight_tpixel_to_rgba(row_buf + (size_t)x * tpix_len,
                                             &c->pf, rgb24, dst + (size_t)x * 4u);
            }
        }
    } else if (filter_id == 1u) {
        uint8_t row_idx[K93_VNC_MAX_FB_WIDTH];
        if (num_colors <= 2u) {
            size_t row_bytes = ((size_t)rw + 7u) / 8u;
            for (uint16_t y = 0u; y < rh; y++) {
                rc = k93_vnc_tight_src_read(&ts, row_idx, row_bytes);
                if (rc != K93_VNC_OK) {
                    return rc;
                }
                uint8_t *dst = c->fb_rgba + (size_t)(ry + y) * fb_stride + (size_t)rx * 4u;
                for (uint16_t x = 0u; x < rw; x++) {
                    uint8_t bit = (uint8_t)((row_idx[x >> 3] >> (7u - (x & 7u))) & 1u);
                    if (bit >= num_colors) {
                        return K93_VNC_ERR_BOUNDS;
                    }
                    memcpy(dst + (size_t)x * 4u, palette[bit], 4u);
                }
            }
        } else {
            for (uint16_t y = 0u; y < rh; y++) {
                rc = k93_vnc_tight_src_read(&ts, row_idx, (size_t)rw);
                if (rc != K93_VNC_OK) {
                    return rc;
                }
                uint8_t *dst = c->fb_rgba + (size_t)(ry + y) * fb_stride + (size_t)rx * 4u;
                for (uint16_t x = 0u; x < rw; x++) {
                    uint8_t idx = row_idx[x];
                    if (idx >= num_colors) {
                        return K93_VNC_ERR_BOUNDS;
                    }
                    memcpy(dst + (size_t)x * 4u, palette[idx], 4u);
                }
            }
        }
    } else {
        /* Gradient filter */
        uint8_t prev_row[K93_VNC_MAX_FB_WIDTH * 3u];
        uint8_t cur_row[K93_VNC_MAX_FB_WIDTH * 3u];
        uint8_t diff_row[K93_VNC_MAX_FB_WIDTH * 3u];
        size_t row_bytes = (size_t)rw * 3u;
        memset(prev_row, 0, row_bytes);

        for (uint16_t y = 0u; y < rh; y++) {
            rc = k93_vnc_tight_src_read(&ts, diff_row, row_bytes);
            if (rc != K93_VNC_OK) {
                return rc;
            }
            uint8_t *dst = c->fb_rgba + (size_t)(ry + y) * fb_stride + (size_t)rx * 4u;
            for (uint16_t x = 0u; x < rw; x++) {
                for (int ch = 0; ch < 3; ch++) {
                    int left = (x > 0u) ? (int)cur_row[(size_t)(x - 1u) * 3u + (size_t)ch] : 0;
                    int top = (y > 0u) ? (int)prev_row[(size_t)x * 3u + (size_t)ch] : 0;
                    int tl = (x > 0u && y > 0u)
                                 ? (int)prev_row[(size_t)(x - 1u) * 3u + (size_t)ch]
                                 : 0;
                    int est = left + top - tl;
                    if (est < 0) {
                        est = 0;
                    } else if (est > 255) {
                        est = 255;
                    }
                    uint8_t val = (uint8_t)((est + (int)diff_row[(size_t)x * 3u + (size_t)ch]) & 0xFF);
                    cur_row[(size_t)x * 3u + (size_t)ch] = val;
                    dst[(size_t)x * 4u + (size_t)ch] = val;
                }
                dst[(size_t)x * 4u + 3u] = 0xFFu;
            }
            memcpy(prev_row, cur_row, row_bytes);
        }
    }

    if (ts.compressed) {
        rc = k93_vnc_zpull_finish(&ts.zp);
        if (rc != K93_VNC_OK) {
            return rc;
        }
    }

    k93_vnc_emit_dirty_rect(c, rx, ry, rw, rh);
    return K93_VNC_OK;
}

static int k93_vnc_decode_extended_desktop_size(K93VNCClient *c,
                                                uint16_t rw,
                                                uint16_t rh) {
    uint8_t hdr[4];
    int rc = k93_vnc_io_read_exact(c, hdr, 4u);
    if (rc != K93_VNC_OK) {
        return rc;
    }
    uint8_t num_screens = hdr[0];
    c->supports_ext_desktop_size = true;
    c->screen_count = 0u;

    for (uint8_t i = 0u; i < num_screens; i++) {
        uint8_t sbuf[16];
        rc = k93_vnc_io_read_exact(c, sbuf, 16u);
        if (rc != K93_VNC_OK) {
            return rc;
        }
        if (c->screen_count < K93_VNC_MAX_EXT_SCREENS) {
            K93VNCScreen *sc = &c->screens[c->screen_count++];
            sc->id = k93_be32(sbuf);
            sc->x = k93_be16(sbuf + 4u);
            sc->y = k93_be16(sbuf + 6u);
            sc->width = k93_be16(sbuf + 8u);
            sc->height = k93_be16(sbuf + 10u);
            sc->flags = k93_be32(sbuf + 12u);
        }
    }

    if (rw > 0u && rh > 0u) {
        rc = k93_vnc_resize_fb(c, rw, rh);
        if (rc != K93_VNC_OK) {
            return rc;
        }
        if (c->cfg.callbacks.on_desktop_resize) {
            c->cfg.callbacks.on_desktop_resize(c->fb_width, c->fb_height, c->cfg.callbacks.user_ctx);
        }
    }
    return K93_VNC_OK;
}

static int k93_vnc_handle_fb_update(K93VNCClient *c) {
    uint8_t hdr[3];
    int rc = k93_vnc_io_read_exact(c, hdr, 3u);
    if (rc != K93_VNC_OK) {
        return rc;
    }
    uint16_t num_rects = k93_be16(hdr + 1u);

    for (uint16_t i = 0u; i < num_rects; i++) {
        uint8_t rhdr[12];
        rc = k93_vnc_io_read_exact(c, rhdr, 12u);
        if (rc != K93_VNC_OK) {
            return rc;
        }
        uint16_t rx = k93_be16(rhdr);
        uint16_t ry = k93_be16(rhdr + 2u);
        uint16_t rw = k93_be16(rhdr + 4u);
        uint16_t rh = k93_be16(rhdr + 6u);
        int32_t enc = (int32_t)k93_be32(rhdr + 8u);

        switch (enc) {
            case K93_VNC_ENC_RAW:
                rc = k93_vnc_decode_raw(c, rx, ry, rw, rh);
                break;
            case K93_VNC_ENC_COPYRECT:
                rc = k93_vnc_decode_copyrect(c, rx, ry, rw, rh);
                break;
            case K93_VNC_ENC_RRE:
                rc = k93_vnc_decode_rre(c, rx, ry, rw, rh);
                break;
            case K93_VNC_ENC_ZLIB:
                rc = k93_vnc_decode_zlib(c, rx, ry, rw, rh);
                break;
            case K93_VNC_ENC_ZRLE:
                rc = k93_vnc_decode_zrle(c, rx, ry, rw, rh);
                break;
            case K93_VNC_ENC_TIGHT:
                rc = k93_vnc_decode_tight(c, rx, ry, rw, rh);
                break;
            case K93_VNC_ENC_DESKTOP_SIZE:
                rc = k93_vnc_resize_fb(c, rw, rh);
                if (rc == K93_VNC_OK && c->cfg.callbacks.on_desktop_resize) {
                    c->cfg.callbacks.on_desktop_resize(c->fb_width, c->fb_height,
                                                       c->cfg.callbacks.user_ctx);
                }
                break;
            case K93_VNC_ENC_EXTENDED_DESKTOP_SIZE:
                rc = k93_vnc_decode_extended_desktop_size(c, rw, rh);
                break;
            default:
                k93_vnc_set_err(c, "Unsupported RFB encoding received");
                return K93_VNC_ERR_UNSUPPORTED;
        }
        if (rc != K93_VNC_OK) {
            return rc;
        }
    }

    c->frames_received++;
    c->fps_frame_accum++;
    uint64_t now = k93_vnc_now_us();
    if (now > c->last_fps_us && (now - c->last_fps_us) >= 1000000u) {
        double dt = (double)(now - c->last_fps_us) / 1000000.0;
        c->current_fps = (float)((double)c->fps_frame_accum / dt);
        c->fps_frame_accum = 0u;
        c->last_fps_us = now;
    }
    return K93_VNC_OK;
}

static int k93_vnc_handle_colour_map(K93VNCClient *c) {
    uint8_t hdr[5];
    int rc = k93_vnc_io_read_exact(c, hdr, 5u);
    if (rc != K93_VNC_OK) {
        return rc;
    }
    uint16_t count = k93_be16(hdr + 3u);
    return k93_vnc_io_skip_exact(c, (size_t)count * 6u);
}

static int k93_vnc_handle_server_cut_text(K93VNCClient *c) {
    uint8_t hdr[7];
    int rc = k93_vnc_io_read_exact(c, hdr, 7u);
    if (rc != K93_VNC_OK) {
        return rc;
    }
    int32_t signed_len = (int32_t)k93_be32(hdr + 3u);
    if (signed_len < 0) {
        /* Extended clipboard negative length: safely drain bounded payload */
        uint32_t ext_len = (uint32_t)(-(int64_t)signed_len);
        if (ext_len > K93_VNC_MAX_CLIPBOARD_BYTES) {
            return K93_VNC_ERR_BOUNDS;
        }
        return k93_vnc_io_skip_exact(c, (size_t)ext_len);
    }
    uint32_t len = (uint32_t)signed_len;
    if (len > K93_VNC_MAX_CLIPBOARD_BYTES * 2u) {
        return K93_VNC_ERR_BOUNDS;
    }
    if (len > K93_VNC_MAX_CLIPBOARD_BYTES) {
        /* Clamp delivered clipboard and drain strictly bounded remainder cleanly */
        char *buf = (char *)malloc(K93_VNC_MAX_CLIPBOARD_BYTES + 1u);
        if (!buf) {
            return K93_VNC_ERR_OOM;
        }
        rc = k93_vnc_io_read_exact(c, buf, K93_VNC_MAX_CLIPBOARD_BYTES);
        if (rc == K93_VNC_OK) {
            buf[K93_VNC_MAX_CLIPBOARD_BYTES] = '\0';
            rc = k93_vnc_io_skip_exact(c, (size_t)len - K93_VNC_MAX_CLIPBOARD_BYTES);
        }
        if (rc == K93_VNC_OK && c->cfg.callbacks.on_clipboard) {
            c->cfg.callbacks.on_clipboard(buf, K93_VNC_MAX_CLIPBOARD_BYTES,
                                          c->cfg.callbacks.user_ctx);
        }
        free(buf);
        return rc;
    }

    char *buf = (char *)malloc((size_t)len + 1u);
    if (!buf) {
        return K93_VNC_ERR_OOM;
    }
    if (len > 0u) {
        rc = k93_vnc_io_read_exact(c, buf, (size_t)len);
        if (rc != K93_VNC_OK) {
            free(buf);
            return rc;
        }
    }
    buf[len] = '\0';
    if (c->cfg.callbacks.on_clipboard) {
        c->cfg.callbacks.on_clipboard(buf, (size_t)len, c->cfg.callbacks.user_ctx);
    }
    free(buf);
    return K93_VNC_OK;
}

/* =========================================================================
 * Public Lifecycle & Operations
 * ========================================================================= */

void k93_vnc_config_init(K93VNCConfig *cfg) {
    if (!cfg) {
        return;
    }
    memset(cfg, 0, sizeof(*cfg));
    cfg->port = K93_DESK_PORT_VNC;
    cfg->shared_desktop = true;
    cfg->prefer_tls = true;
    cfg->allow_self_signed = false;
    cfg->allow_plain_fallback = true;
    cfg->lossless_444 = true;
    cfg->compress_level = 6u;
    cfg->jpeg_quality = 8u;
    cfg->timeout_ms = K93_VNC_DEFAULT_TIMEOUT_MS;
}

K93VNCClient *k93_vnc_client_create(const K93VNCConfig *cfg) {
    if (!cfg) {
        return NULL;
    }
    K93VNCClient *c = (K93VNCClient *)calloc(1u, sizeof(K93VNCClient));
    if (!c) {
        return NULL;
    }
    c->cfg = *cfg;
    c->raw_fd = -1;
    c->wake_fd = -1;
    if (c->cfg.port == 0u) {
        c->cfg.port = K93_DESK_PORT_VNC;
    }
    if (c->cfg.timeout_ms == 0u) {
        c->cfg.timeout_ms = K93_VNC_DEFAULT_TIMEOUT_MS;
    }
    return c;
}

void k93_vnc_disconnect(K93VNCClient *client) {
    if (!client) {
        return;
    }
    client->interrupted = 1;
    client->connected = false;
#if defined(HAVE_MBEDTLS) && HAVE_MBEDTLS
    k93_vnc_tls_cleanup(client);
#endif
    if (client->stream) {
        k93_stream_close(client->stream);
        client->stream = NULL;
    }
    client->raw_fd = -1;
    k93_vnc_free_zstreams(client);
}

void k93_vnc_client_destroy(K93VNCClient *client) {
    if (!client) {
        return;
    }
    k93_vnc_disconnect(client);
    free(client->fb_rgba);
    client->fb_rgba = NULL;
    client->fb_bytes = 0u;
    k93_vnc_secure_zero(client->cfg.password, sizeof(client->cfg.password));
    k93_vnc_secure_zero(client->cfg.username, sizeof(client->cfg.username));
    free(client);
}

void k93_vnc_interrupt(K93VNCClient *client) {
    if (!client) {
        return;
    }
    client->interrupted = 1;
    int fd = client->raw_fd;
    if (fd >= 0) {
        (void)shutdown(fd, SHUT_RDWR);
    }
}

void k93_vnc_set_wake_fd(K93VNCClient *client, int wake_fd) {
    if (!client) {
        return;
    }
    client->wake_fd = wake_fd;
}

int k93_vnc_connect(K93VNCClient *client) {
    if (!client || client->cfg.host[0] == '\0' || client->cfg.port == 0u) {
        return K93_VNC_ERR_INVALID;
    }
    k93_vnc_disconnect(client);
    client->interrupted = 0;

    K93TLSStreamConfig scfg;
    k93_tls_config_init(&scfg, false); /* RFB starts plain TCP; VeNCrypt upgrades to TLS */
    scfg.timeout_ms = client->cfg.timeout_ms;

    int rc = k93_stream_connect(client->cfg.host, client->cfg.port, &scfg, &client->stream);
    if (rc != K93_STREAM_OK) {
        k93_vnc_set_err(client, "TCP connection to VNC host failed");
        return (rc == K93_STREAM_ERR_TIMEOUT) ? K93_VNC_ERR_TIMEOUT : K93_VNC_ERR_IO;
    }
    client->raw_fd = k93_stream_get_fd(client->stream);

    rc = k93_vnc_handshake_on_stream(client);
    if (rc != K93_VNC_OK) {
        k93_vnc_disconnect(client);
        return rc;
    }
    return K93_VNC_OK;
}

int k93_vnc_attach_fd_and_handshake(K93VNCClient *client, int fd, bool take_ownership) {
    if (!client || fd < 0) {
        return K93_VNC_ERR_INVALID;
    }
    k93_vnc_disconnect(client);
    client->interrupted = 0;

    int rc = k93_stream_attach_fd(fd, take_ownership, client->cfg.timeout_ms, &client->stream);
    if (rc != K93_STREAM_OK) {
        return K93_VNC_ERR_IO;
    }
    client->raw_fd = fd;

    rc = k93_vnc_handshake_on_stream(client);
    if (rc != K93_VNC_OK) {
        k93_vnc_disconnect(client);
        return rc;
    }
    return K93_VNC_OK;
}

int k93_vnc_request_update(K93VNCClient *client,
                           bool incremental,
                           uint16_t x,
                           uint16_t y,
                           uint16_t w,
                           uint16_t h) {
    if (!client || !client->connected) {
        return K93_VNC_ERR_CLOSED;
    }
    if (w == 0u) {
        w = client->fb_width;
    }
    if (h == 0u) {
        h = client->fb_height;
    }
    uint8_t msg[10];
    msg[0] = (uint8_t)K93_VNC_C2S_FB_UPDATE_REQUEST;
    msg[1] = incremental ? 1u : 0u;
    k93_put_be16(msg + 2u, x);
    k93_put_be16(msg + 4u, y);
    k93_put_be16(msg + 6u, w);
    k93_put_be16(msg + 8u, h);
    return k93_vnc_io_write_all(client, msg, sizeof(msg));
}

int k93_vnc_poll_message(K93VNCClient *client, uint32_t timeout_ms) {
    if (!client || !client->connected || !client->stream) {
        return K93_VNC_ERR_CLOSED;
    }
    if (client->interrupted) {
        return K93_VNC_ERR_CLOSED;
    }

    if (!k93_vnc_has_buffered_tls_bytes(client)) {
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
            if (errno == EINTR) {
                return 0;
            }
            return K93_VNC_ERR_IO;
        }
        if (nfds == 2u && (pfds[1].revents & POLLIN) != 0 && (pfds[0].revents & POLLIN) == 0) {
            return 0;
        }
        if ((pfds[0].revents & (POLLERR | POLLNVAL)) != 0) {
            return K93_VNC_ERR_IO;
        }
        if ((pfds[0].revents & POLLIN) == 0 && (pfds[0].revents & POLLHUP) != 0) {
            return K93_VNC_ERR_CLOSED;
        }
        if ((pfds[0].revents & POLLIN) == 0) {
            return 0;
        }
    }

    uint8_t msg_type = 0u;
    int rc = k93_vnc_io_read_exact(client, &msg_type, 1u);
    if (rc != K93_VNC_OK) {
        return rc;
    }

    switch (msg_type) {
        case K93_VNC_S2C_FB_UPDATE:
            rc = k93_vnc_handle_fb_update(client);
            break;
        case K93_VNC_S2C_SET_COLOUR_MAP:
            rc = k93_vnc_handle_colour_map(client);
            break;
        case K93_VNC_S2C_BELL:
            if (client->cfg.callbacks.on_bell) {
                client->cfg.callbacks.on_bell(client->cfg.callbacks.user_ctx);
            }
            rc = K93_VNC_OK;
            break;
        case K93_VNC_S2C_SERVER_CUT_TEXT:
            rc = k93_vnc_handle_server_cut_text(client);
            break;
        default:
            k93_vnc_set_err(client, "Unknown RFB server message type");
            return K93_VNC_ERR_PROTOCOL;
    }
    return (rc == K93_VNC_OK) ? 1 : rc;
}

int k93_vnc_set_lossless_mode(K93VNCClient *client, bool lossless_444) {
    if (!client) {
        return K93_VNC_ERR_INVALID;
    }
    client->cfg.lossless_444 = lossless_444;
    if (!client->connected) {
        return K93_VNC_OK;
    }
    int rc = k93_vnc_send_set_encodings(client);
    if (rc != K93_VNC_OK) {
        return rc;
    }
    return k93_vnc_request_update(client, false, 0u, 0u, client->fb_width, client->fb_height);
}

int k93_vnc_send_key_event(K93VNCClient *client, uint32_t keysym, bool down) {
    if (!client || !client->connected) {
        return K93_VNC_ERR_CLOSED;
    }
    uint8_t msg[8];
    k93_vnc_encode_key_event(keysym, down, msg);
    return k93_vnc_io_write_all(client, msg, sizeof(msg));
}

int k93_vnc_send_pointer_event(K93VNCClient *client,
                               uint8_t rfb_button_mask,
                               uint16_t x,
                               uint16_t y) {
    if (!client || !client->connected) {
        return K93_VNC_ERR_CLOSED;
    }
    if (client->fb_width > 0u && x >= client->fb_width) {
        x = (uint16_t)(client->fb_width - 1u);
    }
    if (client->fb_height > 0u && y >= client->fb_height) {
        y = (uint16_t)(client->fb_height - 1u);
    }
    client->cursor_x = x;
    client->cursor_y = y;
    client->cursor_rfb_buttons = rfb_button_mask;

    uint8_t msg[6];
    k93_vnc_encode_pointer_event(rfb_button_mask, x, y, msg);
    return k93_vnc_io_write_all(client, msg, sizeof(msg));
}

int k93_vnc_send_clipboard(K93VNCClient *client, const char *utf8_text, size_t len) {
    if (!client || !client->connected) {
        return K93_VNC_ERR_CLOSED;
    }
    if (!utf8_text && len > 0u) {
        return K93_VNC_ERR_INVALID;
    }
    if (len > K93_VNC_MAX_CLIPBOARD_BYTES) {
        len = K93_VNC_MAX_CLIPBOARD_BYTES;
    }
    uint8_t hdr[8];
    hdr[0] = (uint8_t)K93_VNC_C2S_CLIENT_CUT_TEXT;
    hdr[1] = 0u;
    hdr[2] = 0u;
    hdr[3] = 0u;
    k93_put_be32(hdr + 4u, (uint32_t)len);
    int rc = k93_vnc_io_write_all(client, hdr, sizeof(hdr));
    if (rc == K93_VNC_OK && len > 0u) {
        rc = k93_vnc_io_write_all(client, utf8_text, len);
    }
    return rc;
}

int k93_vnc_send_set_desktop_size(K93VNCClient *client, uint16_t width, uint16_t height) {
    if (!client || !client->connected) {
        return K93_VNC_ERR_CLOSED;
    }
    if (width < K93_DESK_MIN_FRAME_WIDTH || width > K93_VNC_MAX_FB_WIDTH ||
        height < K93_DESK_MIN_FRAME_HEIGHT || height > K93_VNC_MAX_FB_HEIGHT) {
        return K93_VNC_ERR_BOUNDS;
    }
    uint32_t scr_id = (client->screen_count > 0u) ? client->screens[0].id : 0u;
    uint32_t scr_flags = (client->screen_count > 0u) ? client->screens[0].flags : 0u;
    uint8_t msg[24];
    memset(msg, 0, sizeof(msg));
    msg[0] = (uint8_t)K93_VNC_C2S_SET_DESKTOP_SIZE;
    msg[1] = 0u;
    k93_put_be16(msg + 2u, width);
    k93_put_be16(msg + 4u, height);
    msg[6] = 1u; /* number-of-screens */
    msg[7] = 0u;
    k93_put_be32(msg + 8u, scr_id);
    k93_put_be16(msg + 12u, 0u);
    k93_put_be16(msg + 14u, 0u);
    k93_put_be16(msg + 16u, width);
    k93_put_be16(msg + 18u, height);
    k93_put_be32(msg + 20u, scr_flags);
    return k93_vnc_io_write_all(client, msg, sizeof(msg));
}

static uint16_t k93_vnc_scale_coord(int32_t v, uint16_t ref_dim, uint16_t fb_dim) {
    if (fb_dim == 0u) {
        return 0u;
    }
    if (v <= 0) {
        return 0u;
    }
    if (ref_dim == 0u || ref_dim == fb_dim) {
        return (v >= (int32_t)fb_dim) ? (uint16_t)(fb_dim - 1u) : (uint16_t)v;
    }
    uint64_t scaled = ((uint64_t)(uint32_t)v * (uint64_t)fb_dim) / (uint64_t)ref_dim;
    if (scaled >= (uint64_t)fb_dim) {
        scaled = (uint64_t)fb_dim - 1u;
    }
    return (uint16_t)scaled;
}

static int k93_vnc_send_combo_keys(K93VNCClient *c, const uint32_t *keys, size_t count) {
    for (size_t i = 0u; i < count; i++) {
        int rc = k93_vnc_send_key_event(c, keys[i], true);
        if (rc != K93_VNC_OK) {
            return rc;
        }
    }
    for (size_t i = count; i > 0u; i--) {
        int rc = k93_vnc_send_key_event(c, keys[i - 1u], false);
        if (rc != K93_VNC_OK) {
            return rc;
        }
    }
    return K93_VNC_OK;
}

int k93_vnc_send_input_event(K93VNCClient *client, const K93DeskInputEvent *ev) {
    if (!client || !ev) {
        return K93_VNC_ERR_INVALID;
    }
    if (!client->connected) {
        return K93_VNC_ERR_CLOSED;
    }

    switch (ev->kind) {
        case K93_DESK_INPUT_POINTER_ABS:
        case K93_DESK_INPUT_POINTER_BUTTON: {
            uint16_t x = k93_vnc_scale_coord(ev->x, ev->desktop_width, client->fb_width);
            uint16_t y = k93_vnc_scale_coord(ev->y, ev->desktop_height, client->fb_height);
            uint8_t mask = k93_vnc_map_mouse_buttons(ev->button_mask);
            return k93_vnc_send_pointer_event(client, mask, x, y);
        }

        case K93_DESK_INPUT_POINTER_REL: {
            int32_t nx = (int32_t)client->cursor_x + ev->dx;
            int32_t ny = (int32_t)client->cursor_y + ev->dy;
            if (nx < 0) nx = 0;
            if (ny < 0) ny = 0;
            if (client->fb_width > 0u && nx >= (int32_t)client->fb_width) {
                nx = (int32_t)client->fb_width - 1;
            }
            if (client->fb_height > 0u && ny >= (int32_t)client->fb_height) {
                ny = (int32_t)client->fb_height - 1;
            }
            uint8_t mask = k93_vnc_map_mouse_buttons(ev->button_mask);
            return k93_vnc_send_pointer_event(client, mask, (uint16_t)nx, (uint16_t)ny);
        }

        case K93_DESK_INPUT_POINTER_WHEEL: {
            uint8_t base = k93_vnc_map_mouse_buttons(ev->button_mask);
            uint8_t wheel_bit = 0u;
            int clicks = 0;
            if (ev->wheel_y > 0) {
                wheel_bit = (1u << 3); /* RFB button 4: wheel up */
                clicks = ev->wheel_y;
            } else if (ev->wheel_y < 0) {
                wheel_bit = (1u << 4); /* RFB button 5: wheel down */
                clicks = -ev->wheel_y;
            } else if (ev->wheel_x < 0) {
                wheel_bit = (1u << 5); /* RFB button 6: wheel left */
                clicks = -ev->wheel_x;
            } else if (ev->wheel_x > 0) {
                wheel_bit = (1u << 6); /* RFB button 7: wheel right */
                clicks = ev->wheel_x;
            }
            if (clicks > 10) {
                clicks = 10;
            }
            uint16_t x = (ev->x > 0 || ev->y > 0)
                             ? k93_vnc_scale_coord(ev->x, ev->desktop_width, client->fb_width)
                             : client->cursor_x;
            uint16_t y = (ev->x > 0 || ev->y > 0)
                             ? k93_vnc_scale_coord(ev->y, ev->desktop_height, client->fb_height)
                             : client->cursor_y;
            for (int i = 0; i < clicks; i++) {
                int rc = k93_vnc_send_pointer_event(client, (uint8_t)(base | wheel_bit), x, y);
                if (rc != K93_VNC_OK) {
                    return rc;
                }
                rc = k93_vnc_send_pointer_event(client, base, x, y);
                if (rc != K93_VNC_OK) {
                    return rc;
                }
            }
            return K93_VNC_OK;
        }

        case K93_DESK_INPUT_KEY: {
            uint32_t sym = ev->keysym;
            if (sym == 0u && ev->vk_code != 0u) {
                sym = k93_vnc_unicode_to_keysym((uint32_t)ev->vk_code);
            }
            if (sym == 0u) {
                return K93_VNC_ERR_INVALID;
            }
            return k93_vnc_send_key_event(client, sym, ev->pressed);
        }

        case K93_DESK_INPUT_TEXT_UTF8: {
            size_t len = ev->utf8_len;
            if (len > K93_DESK_MAX_UTF8_TEXT) {
                len = K93_DESK_MAX_UTF8_TEXT;
            }
            size_t pos = 0u;
            while (pos < len) {
                uint8_t b0 = (uint8_t)ev->utf8_text[pos];
                uint32_t cp = 0u;
                size_t adv = 1u;
                if (b0 < 0x80u) {
                    cp = b0;
                } else if ((b0 & 0xE0u) == 0xC0u && pos + 1u < len) {
                    cp = ((uint32_t)(b0 & 0x1Fu) << 6) |
                         ((uint32_t)((uint8_t)ev->utf8_text[pos + 1u] & 0x3Fu));
                    adv = 2u;
                } else if ((b0 & 0xF0u) == 0xE0u && pos + 2u < len) {
                    cp = ((uint32_t)(b0 & 0x0Fu) << 12) |
                         ((uint32_t)((uint8_t)ev->utf8_text[pos + 1u] & 0x3Fu) << 6) |
                         ((uint32_t)((uint8_t)ev->utf8_text[pos + 2u] & 0x3Fu));
                    adv = 3u;
                } else if ((b0 & 0xF8u) == 0xF0u && pos + 3u < len) {
                    cp = ((uint32_t)(b0 & 0x07u) << 18) |
                         ((uint32_t)((uint8_t)ev->utf8_text[pos + 1u] & 0x3Fu) << 12) |
                         ((uint32_t)((uint8_t)ev->utf8_text[pos + 2u] & 0x3Fu) << 6) |
                         ((uint32_t)((uint8_t)ev->utf8_text[pos + 3u] & 0x3Fu));
                    adv = 4u;
                }
                pos += adv;
                uint32_t sym = k93_vnc_unicode_to_keysym(cp);
                if (sym != 0u) {
                    int rc = k93_vnc_send_key_event(client, sym, true);
                    if (rc != K93_VNC_OK) {
                        return rc;
                    }
                    rc = k93_vnc_send_key_event(client, sym, false);
                    if (rc != K93_VNC_OK) {
                        return rc;
                    }
                }
            }
            return K93_VNC_OK;
        }

        case K93_DESK_INPUT_SPECIAL_COMBO: {
            switch (ev->combo) {
                case K93_DESK_COMBO_CTRL_ALT_DEL: {
                    const uint32_t k[3] = { 0xFFE3u, 0xFFE9u, 0xFFFFu };
                    return k93_vnc_send_combo_keys(client, k, 3u);
                }
                case K93_DESK_COMBO_ALT_TAB: {
                    const uint32_t k[2] = { 0xFFE9u, 0xFF09u };
                    return k93_vnc_send_combo_keys(client, k, 2u);
                }
                case K93_DESK_COMBO_WIN_KEY: {
                    const uint32_t k[1] = { 0xFFEBu };
                    return k93_vnc_send_combo_keys(client, k, 1u);
                }
                case K93_DESK_COMBO_ESC: {
                    const uint32_t k[1] = { 0xFF1Bu };
                    return k93_vnc_send_combo_keys(client, k, 1u);
                }
                case K93_DESK_COMBO_PRINT_SCREEN: {
                    const uint32_t k[1] = { 0xFF61u };
                    return k93_vnc_send_combo_keys(client, k, 1u);
                }
                case K93_DESK_COMBO_CTRL_C: {
                    const uint32_t k[2] = { 0xFFE3u, (uint32_t)'c' };
                    return k93_vnc_send_combo_keys(client, k, 2u);
                }
                case K93_DESK_COMBO_CTRL_V: {
                    const uint32_t k[2] = { 0xFFE3u, (uint32_t)'v' };
                    return k93_vnc_send_combo_keys(client, k, 2u);
                }
                default:
                    return K93_VNC_OK;
            }
        }

        case K93_DESK_INPUT_CLIPBOARD: {
            size_t clen = ev->utf8_len;
            if (clen > K93_DESK_MAX_UTF8_TEXT) {
                clen = K93_DESK_MAX_UTF8_TEXT;
            }
            return k93_vnc_send_clipboard(client, ev->utf8_text, clen);
        }

        default:
            return K93_VNC_ERR_INVALID;
    }
}

/* =========================================================================
 * Inspection & Telemetry
 * ========================================================================= */

uint16_t k93_vnc_fb_width(const K93VNCClient *client) {
    return client ? client->fb_width : 0u;
}

uint16_t k93_vnc_fb_height(const K93VNCClient *client) {
    return client ? client->fb_height : 0u;
}

const uint8_t *k93_vnc_fb_pixels(const K93VNCClient *client) {
    return client ? client->fb_rgba : NULL;
}

const char *k93_vnc_desktop_name(const K93VNCClient *client) {
    return client ? client->desktop_name : "";
}

uint32_t k93_vnc_negotiated_security(const K93VNCClient *client) {
    return client ? client->negotiated_sec : 0u;
}

uint32_t k93_vnc_negotiated_vencrypt_subtype(const K93VNCClient *client) {
    return client ? client->negotiated_vencrypt : 0u;
}

bool k93_vnc_is_tls_active(const K93VNCClient *client) {
    return client ? client->tls_active : false;
}

bool k93_vnc_is_connected(const K93VNCClient *client) {
    return client ? client->connected : false;
}

bool k93_vnc_supports_extended_desktop_size(const K93VNCClient *client) {
    return client ? client->supports_ext_desktop_size : false;
}

const char *k93_vnc_last_error(const K93VNCClient *client) {
    return client ? client->last_error : "";
}

void k93_vnc_get_stats(const K93VNCClient *client, K93DeskSessionStats *out_stats) {
    if (!out_stats) {
        return;
    }
    memset(out_stats, 0, sizeof(*out_stats));
    out_stats->protocol = K93_DESK_PROTO_VNC;
    if (!client) {
        out_stats->state = K93_DESK_STATE_DISCONNECTED;
        return;
    }
    out_stats->state = client->connected ? K93_DESK_STATE_STREAMING : K93_DESK_STATE_DISCONNECTED;
    out_stats->fps = client->current_fps;
    out_stats->frames_received = client->frames_received;
    out_stats->frames_decoded = client->frames_received;
    out_stats->dirty_rects_received = client->dirty_rects_received;
    out_stats->bytes_received = client->bytes_received;
    out_stats->bytes_sent = client->bytes_sent;
    out_stats->video_width = client->fb_width;
    out_stats->video_height = client->fb_height;
    out_stats->is_still_444 = client->cfg.lossless_444;
    out_stats->using_h264 = false;
    out_stats->is_tls_encrypted = client->tls_active;

    uint64_t now = k93_vnc_now_us();
    if (client->connect_start_us > 0u && now > client->connect_start_us) {
        double secs = (double)(now - client->connect_start_us) / 1000000.0;
        if (secs >= 0.25) {
            out_stats->bitrate_kbps = (uint32_t)(((double)client->bytes_received * 8.0 / 1000.0) / secs);
        }
    }

    snprintf(out_stats->mode_name, sizeof(out_stats->mode_name), "%s",
             client->cfg.lossless_444 ? "VNC 4:4:4 Lossless" : "VNC Tight/ZRLE");
    snprintf(out_stats->status_message, sizeof(out_stats->status_message), "%s",
             client->connected
                 ? (client->desktop_name[0] ? client->desktop_name : "VNC Streaming")
                 : (client->last_error[0] ? client->last_error : "Disconnected"));
}
