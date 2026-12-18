/*
 * K93VNCCore.c
 * K93Desk v1.3.0 - Pure C99 RFB 3.8 / 3.889 (VNC & Apple ARD) Client Engine (MIT License)
 *
 * Implements:
 * - FIPS 46-3 DES + RFB bit-reversed VNCAuth challenge-response
 * - Apple Remote Desktop (ARD Type 30) Diffie-Hellman + MD5 + AES-128-ECB auth
 *   (Mbed TLS 3.6.8 mbedtls_mpi/mbedtls_aes when HAVE_MBEDTLS=1, 32-bit-safe
 *   pure-C99 Montgomery big-int + FIPS 197 AES-128-ECB fallback on host)
 * - RFB 3.3 / 3.7 / 3.8 / 3.889 handshake & security negotiation
 *   (None, VNCAuth, VeNCrypt 0.2, Apple ARD Type 30) with distinct missing-creds
 *   vs rejected-creds semantics
 * - Dual pixel format pipeline: 16-bit RGB565 Fast Motion + 32-bit RGBA8888 4:4:4
 *   with automatic 350ms still-frame 4:4:4 refinement and zero steady-state heap churn
 * - Optional Mbed TLS 3.6.8 STARTTLS upgrade for VeNCrypt TLS/X509 subtypes
 * - Streaming bounded-memory decoders for Raw, CopyRect, RRE, Hextile, Zlib,
 *   ZRLE, Tight, DesktopSize, ExtendedDesktopSize, and UTF-8 CutText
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
#include <fcntl.h>
#include <limits.h>
#include <netdb.h>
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

#if defined(HAVE_MBEDTLS) && HAVE_MBEDTLS
#include <mbedtls/aes.h>
#include <mbedtls/bignum.h>
#endif

/* =========================================================================
 * Internal Constants & Utility Helpers
 * ========================================================================= */

#define K93_VNC_ZBUF_IN_CAP           4096u
#define K93_VNC_ZBUF_OUT_CAP          8192u
#define K93_VNC_TIGHT_STREAMS         4u
#define K93_VNC_JPEG_SCRATCH_KEEP_CAP (1024u * 1024u)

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

static void k93_put_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)(v >> 8);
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
 * Apple ARD (Type 30) Crypto: AES-128-ECB & Big-Integer Modular Exp
 * ========================================================================= */

#if !(defined(HAVE_MBEDTLS) && HAVE_MBEDTLS)

static const uint8_t k93_aes_sbox[256] = {
    0x63u, 0x7Cu, 0x77u, 0x7Bu, 0xF2u, 0x6Bu, 0x6Fu, 0xC5u,
    0x30u, 0x01u, 0x67u, 0x2Bu, 0xFEu, 0xD7u, 0xABu, 0x76u,
    0xCAu, 0x82u, 0xC9u, 0x7Du, 0xFAu, 0x59u, 0x47u, 0xF0u,
    0xADu, 0xD4u, 0xA2u, 0xAFu, 0x9Cu, 0xA4u, 0x72u, 0xC0u,
    0xB7u, 0xFDu, 0x93u, 0x26u, 0x36u, 0x3Fu, 0xF7u, 0xCCu,
    0x34u, 0xA5u, 0xE5u, 0xF1u, 0x71u, 0xD8u, 0x31u, 0x15u,
    0x04u, 0xC7u, 0x23u, 0xC3u, 0x18u, 0x96u, 0x05u, 0x9Au,
    0x07u, 0x12u, 0x80u, 0xE2u, 0xEBu, 0x27u, 0xB2u, 0x75u,
    0x09u, 0x83u, 0x2Cu, 0x1Au, 0x1Bu, 0x6Eu, 0x5Au, 0xA0u,
    0x52u, 0x3Bu, 0xD6u, 0xB3u, 0x29u, 0xE3u, 0x2Fu, 0x84u,
    0x53u, 0xD1u, 0x00u, 0xEDu, 0x20u, 0xFCu, 0xB1u, 0x5Bu,
    0x6Au, 0xCBu, 0xBEu, 0x39u, 0x4Au, 0x4Cu, 0x58u, 0xCFu,
    0xD0u, 0xEFu, 0xAAu, 0xFBu, 0x43u, 0x4Du, 0x33u, 0x85u,
    0x45u, 0xF9u, 0x02u, 0x7Fu, 0x50u, 0x3Cu, 0x9Fu, 0xA8u,
    0x51u, 0xA3u, 0x40u, 0x8Fu, 0x92u, 0x9Du, 0x38u, 0xF5u,
    0xBCu, 0xB6u, 0xDAu, 0x21u, 0x10u, 0xFFu, 0xF3u, 0xD2u,
    0xCDu, 0x0Cu, 0x13u, 0xECu, 0x5Fu, 0x97u, 0x44u, 0x17u,
    0xC4u, 0xA7u, 0x7Eu, 0x3Du, 0x64u, 0x5Du, 0x19u, 0x73u,
    0x60u, 0x81u, 0x4Fu, 0xDCu, 0x22u, 0x2Au, 0x90u, 0x88u,
    0x46u, 0xEEu, 0xB8u, 0x14u, 0xDEu, 0x5Eu, 0x0Bu, 0xDBu,
    0xE0u, 0x32u, 0x3Au, 0x0Au, 0x49u, 0x06u, 0x24u, 0x5Cu,
    0xC2u, 0xD3u, 0xACu, 0x62u, 0x91u, 0x95u, 0xE4u, 0x79u,
    0xE7u, 0xC8u, 0x37u, 0x6Du, 0x8Du, 0xD5u, 0x4Eu, 0xA9u,
    0x6Cu, 0x56u, 0xF4u, 0xEAu, 0x65u, 0x7Au, 0xAEu, 0x08u,
    0xBAu, 0x78u, 0x25u, 0x2Eu, 0x1Cu, 0xA6u, 0xB4u, 0xC6u,
    0xE8u, 0xDDu, 0x74u, 0x1Fu, 0x4Bu, 0xBDu, 0x8Bu, 0x8Au,
    0x70u, 0x3Eu, 0xB5u, 0x66u, 0x48u, 0x03u, 0xF6u, 0x0Eu,
    0x61u, 0x35u, 0x57u, 0xB9u, 0x86u, 0xC1u, 0x1Du, 0x9Eu,
    0xE1u, 0xF8u, 0x98u, 0x11u, 0x69u, 0xD9u, 0x8Eu, 0x94u,
    0x9Bu, 0x1Eu, 0x87u, 0xE9u, 0xCEu, 0x55u, 0x28u, 0xDFu,
    0x8Cu, 0xA1u, 0x89u, 0x0Du, 0xBFu, 0xE6u, 0x42u, 0x68u,
    0x41u, 0x99u, 0x2Du, 0x0Fu, 0xB0u, 0x54u, 0xBBu, 0x16u
};

static const uint8_t k93_aes_inv_sbox[256] = {
    0x52u, 0x09u, 0x6Au, 0xD5u, 0x30u, 0x36u, 0xA5u, 0x38u,
    0xBFu, 0x40u, 0xA3u, 0x9Eu, 0x81u, 0xF3u, 0xD7u, 0xFBu,
    0x7Cu, 0xE3u, 0x39u, 0x82u, 0x9Bu, 0x2Fu, 0xFFu, 0x87u,
    0x34u, 0x8Eu, 0x43u, 0x44u, 0xC4u, 0xDEu, 0xE9u, 0xCBu,
    0x54u, 0x7Bu, 0x94u, 0x32u, 0xA6u, 0xC2u, 0x23u, 0x3Du,
    0xEEu, 0x4Cu, 0x95u, 0x0Bu, 0x42u, 0xFAu, 0xC3u, 0x4Eu,
    0x08u, 0x2Eu, 0xA1u, 0x66u, 0x28u, 0xD9u, 0x24u, 0xB2u,
    0x76u, 0x5Bu, 0xA2u, 0x49u, 0x6Du, 0x8Bu, 0xD1u, 0x25u,
    0x72u, 0xF8u, 0xF6u, 0x64u, 0x86u, 0x68u, 0x98u, 0x16u,
    0xD4u, 0xA4u, 0x5Cu, 0xCCu, 0x5Du, 0x65u, 0xB6u, 0x92u,
    0x6Cu, 0x70u, 0x48u, 0x50u, 0xFDu, 0xEDu, 0xB9u, 0xDAu,
    0x5Eu, 0x15u, 0x46u, 0x57u, 0xA7u, 0x8Du, 0x9Du, 0x84u,
    0x90u, 0xD8u, 0xABu, 0x00u, 0x8Cu, 0xBCu, 0xD3u, 0x0Au,
    0xF7u, 0xE4u, 0x58u, 0x05u, 0xB8u, 0xB3u, 0x45u, 0x06u,
    0xD0u, 0x2Cu, 0x1Eu, 0x8Fu, 0xCAu, 0x3Fu, 0x0Fu, 0x02u,
    0xC1u, 0xAFu, 0xBDu, 0x03u, 0x01u, 0x13u, 0x8Au, 0x6Bu,
    0x3Au, 0x91u, 0x11u, 0x41u, 0x4Fu, 0x67u, 0xDCu, 0xEAu,
    0x97u, 0xF2u, 0xCFu, 0xCEu, 0xF0u, 0xB4u, 0xE6u, 0x73u,
    0x96u, 0xACu, 0x74u, 0x22u, 0xE7u, 0xADu, 0x35u, 0x85u,
    0xE2u, 0xF9u, 0x37u, 0xE8u, 0x1Cu, 0x75u, 0xDFu, 0x6Eu,
    0x47u, 0xF1u, 0x1Au, 0x71u, 0x1Du, 0x29u, 0xC5u, 0x89u,
    0x6Fu, 0xB7u, 0x62u, 0x0Eu, 0xAAu, 0x18u, 0xBEu, 0x1Bu,
    0xFCu, 0x56u, 0x3Eu, 0x4Bu, 0xC6u, 0xD2u, 0x79u, 0x20u,
    0x9Au, 0xDBu, 0xC0u, 0xFEu, 0x78u, 0xCDu, 0x5Au, 0xF4u,
    0x1Fu, 0xDDu, 0xA8u, 0x33u, 0x88u, 0x07u, 0xC7u, 0x31u,
    0xB1u, 0x12u, 0x10u, 0x59u, 0x27u, 0x80u, 0xECu, 0x5Fu,
    0x60u, 0x51u, 0x7Fu, 0xA9u, 0x19u, 0xB5u, 0x4Au, 0x0Du,
    0x2Du, 0xE5u, 0x7Au, 0x9Fu, 0x93u, 0xC9u, 0x9Cu, 0xEFu,
    0xA0u, 0xE0u, 0x3Bu, 0x4Du, 0xAEu, 0x2Au, 0xF5u, 0xB0u,
    0xC8u, 0xEBu, 0xBBu, 0x3Cu, 0x83u, 0x53u, 0x99u, 0x61u,
    0x17u, 0x2Bu, 0x04u, 0x7Eu, 0xBAu, 0x77u, 0xD6u, 0x26u,
    0xE1u, 0x69u, 0x14u, 0x63u, 0x55u, 0x21u, 0x0Cu, 0x7Du
};

static const uint8_t k93_aes_rcon[10] = {
    0x01u, 0x02u, 0x04u, 0x08u, 0x10u, 0x20u, 0x40u, 0x80u, 0x1Bu, 0x36u
};

static uint8_t k93_aes_xtime(uint8_t x) {
    return (uint8_t)((uint8_t)(x << 1) ^ ((x & 0x80u) ? 0x1Bu : 0x00u));
}

static uint8_t k93_aes_gf_mul(uint8_t a, uint8_t b) {
    uint8_t p = 0u;
    for (int i = 0; i < 8; i++) {
        if ((b & 1u) != 0u) {
            p ^= a;
        }
        a = k93_aes_xtime(a);
        b >>= 1;
    }
    return p;
}

static void k93_aes128_expand_key(const uint8_t key[16], uint8_t rk[176]) {
    memcpy(rk, key, 16u);
    for (size_t i = 4u; i < 44u; i++) {
        uint8_t t[4];
        memcpy(t, rk + (i - 1u) * 4u, 4u);
        if ((i & 3u) == 0u) {
            uint8_t tmp = t[0];
            t[0] = k93_aes_sbox[t[1]] ^ k93_aes_rcon[(i / 4u) - 1u];
            t[1] = k93_aes_sbox[t[2]];
            t[2] = k93_aes_sbox[t[3]];
            t[3] = k93_aes_sbox[tmp];
        }
        for (size_t j = 0u; j < 4u; j++) {
            rk[i * 4u + j] = (uint8_t)(rk[(i - 4u) * 4u + j] ^ t[j]);
        }
        k93_vnc_secure_zero(t, sizeof(t));
    }
}

static void k93_aes_add_round_key(uint8_t s[16], const uint8_t *rk) {
    for (size_t i = 0u; i < 16u; i++) {
        s[i] ^= rk[i];
    }
}

static void k93_aes_shift_rows(uint8_t s[16]) {
    uint8_t t = s[1];
    s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t;

    t = s[2]; s[2] = s[10]; s[10] = t;
    t = s[6]; s[6] = s[14]; s[14] = t;

    t = s[15];
    s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t;
}

static void k93_aes_inv_shift_rows(uint8_t s[16]) {
    uint8_t t = s[13];
    s[13] = s[9]; s[9] = s[5]; s[5] = s[1]; s[1] = t;

    t = s[2]; s[2] = s[10]; s[10] = t;
    t = s[6]; s[6] = s[14]; s[14] = t;

    t = s[3];
    s[3] = s[7]; s[7] = s[11]; s[11] = s[15]; s[15] = t;
}

static void k93_aes_mix_columns(uint8_t s[16]) {
    for (size_t c = 0u; c < 4u; c++) {
        uint8_t *col = s + c * 4u;
        uint8_t a0 = col[0], a1 = col[1], a2 = col[2], a3 = col[3];
        uint8_t t = (uint8_t)(a0 ^ a1 ^ a2 ^ a3);
        col[0] = (uint8_t)(a0 ^ t ^ k93_aes_xtime((uint8_t)(a0 ^ a1)));
        col[1] = (uint8_t)(a1 ^ t ^ k93_aes_xtime((uint8_t)(a1 ^ a2)));
        col[2] = (uint8_t)(a2 ^ t ^ k93_aes_xtime((uint8_t)(a2 ^ a3)));
        col[3] = (uint8_t)(a3 ^ t ^ k93_aes_xtime((uint8_t)(a3 ^ a0)));
    }
}

static void k93_aes_inv_mix_columns(uint8_t s[16]) {
    for (size_t c = 0u; c < 4u; c++) {
        uint8_t *col = s + c * 4u;
        uint8_t a0 = col[0], a1 = col[1], a2 = col[2], a3 = col[3];
        col[0] = (uint8_t)(k93_aes_gf_mul(a0, 0x0Eu) ^ k93_aes_gf_mul(a1, 0x0Bu) ^
                           k93_aes_gf_mul(a2, 0x0Du) ^ k93_aes_gf_mul(a3, 0x09u));
        col[1] = (uint8_t)(k93_aes_gf_mul(a0, 0x09u) ^ k93_aes_gf_mul(a1, 0x0Eu) ^
                           k93_aes_gf_mul(a2, 0x0Bu) ^ k93_aes_gf_mul(a3, 0x0Du));
        col[2] = (uint8_t)(k93_aes_gf_mul(a0, 0x0Du) ^ k93_aes_gf_mul(a1, 0x09u) ^
                           k93_aes_gf_mul(a2, 0x0Eu) ^ k93_aes_gf_mul(a3, 0x0Bu));
        col[3] = (uint8_t)(k93_aes_gf_mul(a0, 0x0Bu) ^ k93_aes_gf_mul(a1, 0x0Du) ^
                           k93_aes_gf_mul(a2, 0x09u) ^ k93_aes_gf_mul(a3, 0x0Eu));
    }
}

#endif /* !HAVE_MBEDTLS */

void k93_vnc_aes128_ecb_encrypt_block(const uint8_t key[16],
                                      const uint8_t in[16],
                                      uint8_t out[16]) {
    if (!key || !in || !out) {
        return;
    }
#if defined(HAVE_MBEDTLS) && HAVE_MBEDTLS
    mbedtls_aes_context ctx;
    mbedtls_aes_init(&ctx);
    if (mbedtls_aes_setkey_enc(&ctx, key, 128u) == 0) {
        (void)mbedtls_aes_crypt_ecb(&ctx, MBEDTLS_AES_ENCRYPT, in, out);
    } else {
        memset(out, 0, 16u);
    }
    mbedtls_aes_free(&ctx);
#else
    uint8_t rk[176];
    uint8_t s[16];
    k93_aes128_expand_key(key, rk);
    memcpy(s, in, 16u);
    k93_aes_add_round_key(s, rk);
    for (size_t r = 1u; r < 10u; r++) {
        for (size_t i = 0u; i < 16u; i++) {
            s[i] = k93_aes_sbox[s[i]];
        }
        k93_aes_shift_rows(s);
        k93_aes_mix_columns(s);
        k93_aes_add_round_key(s, rk + r * 16u);
    }
    for (size_t i = 0u; i < 16u; i++) {
        s[i] = k93_aes_sbox[s[i]];
    }
    k93_aes_shift_rows(s);
    k93_aes_add_round_key(s, rk + 160u);
    memcpy(out, s, 16u);
    k93_vnc_secure_zero(s, sizeof(s));
    k93_vnc_secure_zero(rk, sizeof(rk));
#endif
}

void k93_vnc_aes128_ecb_decrypt_block(const uint8_t key[16],
                                      const uint8_t in[16],
                                      uint8_t out[16]) {
    if (!key || !in || !out) {
        return;
    }
#if defined(HAVE_MBEDTLS) && HAVE_MBEDTLS
    mbedtls_aes_context ctx;
    mbedtls_aes_init(&ctx);
    if (mbedtls_aes_setkey_dec(&ctx, key, 128u) == 0) {
        (void)mbedtls_aes_crypt_ecb(&ctx, MBEDTLS_AES_DECRYPT, in, out);
    } else {
        memset(out, 0, 16u);
    }
    mbedtls_aes_free(&ctx);
#else
    uint8_t rk[176];
    uint8_t s[16];
    k93_aes128_expand_key(key, rk);
    memcpy(s, in, 16u);
    k93_aes_add_round_key(s, rk + 160u);
    for (size_t r = 9u; r >= 1u; r--) {
        k93_aes_inv_shift_rows(s);
        for (size_t i = 0u; i < 16u; i++) {
            s[i] = k93_aes_inv_sbox[s[i]];
        }
        k93_aes_add_round_key(s, rk + r * 16u);
        k93_aes_inv_mix_columns(s);
    }
    k93_aes_inv_shift_rows(s);
    for (size_t i = 0u; i < 16u; i++) {
        s[i] = k93_aes_inv_sbox[s[i]];
    }
    k93_aes_add_round_key(s, rk);
    memcpy(out, s, 16u);
    k93_vnc_secure_zero(s, sizeof(s));
    k93_vnc_secure_zero(rk, sizeof(rk));
#endif
}

#if !(defined(HAVE_MBEDTLS) && HAVE_MBEDTLS)

#define K93_VNC_BN_MAX_LIMBS ((K93_VNC_ARD_MAX_KEY_LEN + 3u) / 4u)

static void k93_bn_from_be(uint32_t *dst, size_t k, const uint8_t *src, size_t len) {
    memset(dst, 0, k * sizeof(uint32_t));
    for (size_t i = 0u; i < len; i++) {
        size_t rev = len - 1u - i;
        size_t limb_idx = i / 4u;
        unsigned int shift = (unsigned int)((i % 4u) * 8u);
        if (limb_idx < k) {
            dst[limb_idx] |= ((uint32_t)src[rev]) << shift;
        }
    }
}

static int k93_bn_to_be(const uint32_t *src, size_t k, uint8_t *out, size_t out_len) {
    size_t sig_bytes = 0u;
    for (size_t i = k; i > 0u; i--) {
        uint32_t w = src[i - 1u];
        if (w != 0u) {
            size_t b = 1u;
            if ((w & 0xFF000000u) != 0u) {
                b = 4u;
            } else if ((w & 0x00FF0000u) != 0u) {
                b = 3u;
            } else if ((w & 0x0000FF00u) != 0u) {
                b = 2u;
            }
            sig_bytes = (i - 1u) * 4u + b;
            break;
        }
    }
    if (sig_bytes > out_len) {
        return K93_VNC_ERR_BOUNDS;
    }
    memset(out, 0, out_len);
    for (size_t i = 0u; i < sig_bytes; i++) {
        size_t limb_idx = i / 4u;
        unsigned int shift = (unsigned int)((i % 4u) * 8u);
        out[out_len - 1u - i] = (uint8_t)((src[limb_idx] >> shift) & 0xFFu);
    }
    return K93_VNC_OK;
}

static int k93_bn_cmp(const uint32_t *a, const uint32_t *b, size_t k) {
    for (size_t i = k; i > 0u; i--) {
        if (a[i - 1u] != b[i - 1u]) {
            return (a[i - 1u] > b[i - 1u]) ? 1 : -1;
        }
    }
    return 0;
}

static uint32_t k93_bn_add(uint32_t *a, const uint32_t *b, size_t k) {
    uint64_t carry = 0u;
    for (size_t i = 0u; i < k; i++) {
        uint64_t sum = (uint64_t)a[i] + (uint64_t)b[i] + carry;
        a[i] = (uint32_t)sum;
        carry = sum >> 32;
    }
    return (uint32_t)carry;
}

static uint32_t k93_bn_sub(uint32_t *a, const uint32_t *b, size_t k) {
    uint64_t borrow = 0u;
    for (size_t i = 0u; i < k; i++) {
        uint64_t ai = (uint64_t)a[i];
        uint64_t sub = (uint64_t)b[i] + borrow;
        a[i] = (uint32_t)(ai - sub);
        borrow = (ai < sub) ? 1u : 0u;
    }
    return (uint32_t)borrow;
}

static uint32_t k93_bn_shl1(uint32_t *a, size_t k) {
    uint32_t carry = 0u;
    for (size_t i = 0u; i < k; i++) {
        uint32_t next_carry = a[i] >> 31;
        a[i] = (a[i] << 1) | carry;
        carry = next_carry;
    }
    return carry;
}

static void k93_bn_mod_be(const uint8_t *src, size_t src_len,
                          const uint32_t *n, size_t k, uint32_t *out) {
    memset(out, 0, k * sizeof(uint32_t));
    for (size_t i = 0u; i < src_len; i++) {
        uint8_t byte = src[i];
        for (int bit = 7; bit >= 0; bit--) {
            uint32_t carry = k93_bn_shl1(out, k);
            out[0] |= (uint32_t)((byte >> bit) & 1u);
            if (carry != 0u || k93_bn_cmp(out, n, k) >= 0) {
                (void)k93_bn_sub(out, n, k);
            }
        }
    }
}

static uint32_t k93_bn_mont_n0inv(uint32_t n0) {
    uint32_t inv = 1u;
    for (int i = 0; i < 5; i++) {
        inv *= (uint32_t)(2u - n0 * inv);
    }
    return (uint32_t)(0u - inv);
}

static void k93_bn_mont_r2(const uint32_t *n, size_t k, uint32_t *r2) {
    memset(r2, 0, k * sizeof(uint32_t));
    r2[0] = 1u;
    size_t bits = k * 64u;
    for (size_t i = 0u; i < bits; i++) {
        uint32_t carry = k93_bn_shl1(r2, k);
        if (carry != 0u || k93_bn_cmp(r2, n, k) >= 0) {
            (void)k93_bn_sub(r2, n, k);
        }
    }
}

static void k93_bn_mont_mul(const uint32_t *a, const uint32_t *b,
                            const uint32_t *n, size_t k,
                            uint32_t n0inv, uint32_t *out) {
    uint32_t t[K93_VNC_BN_MAX_LIMBS + 2u];
    memset(t, 0, (k + 2u) * sizeof(uint32_t));

    for (size_t i = 0u; i < k; i++) {
        uint64_t carry = 0u;
        uint64_t ai = (uint64_t)a[i];
        for (size_t j = 0u; j < k; j++) {
            uint64_t prod = (uint64_t)t[j] + ai * (uint64_t)b[j] + carry;
            t[j] = (uint32_t)prod;
            carry = prod >> 32;
        }
        uint64_t sum = (uint64_t)t[k] + carry;
        t[k] = (uint32_t)sum;
        t[k + 1u] = (uint32_t)(sum >> 32);

        uint32_t m = t[0] * n0inv;
        uint64_t prod0 = (uint64_t)t[0] + (uint64_t)m * (uint64_t)n[0];
        carry = prod0 >> 32;
        for (size_t j = 1u; j < k; j++) {
            uint64_t prod = (uint64_t)t[j] + (uint64_t)m * (uint64_t)n[j] + carry;
            t[j - 1u] = (uint32_t)prod;
            carry = prod >> 32;
        }
        sum = (uint64_t)t[k] + carry;
        t[k - 1u] = (uint32_t)sum;
        t[k] = t[k + 1u] + (uint32_t)(sum >> 32);
        t[k + 1u] = 0u;
    }

    if (t[k] != 0u || k93_bn_cmp(t, n, k) >= 0) {
        (void)k93_bn_sub(t, n, k);
    }
    memcpy(out, t, k * sizeof(uint32_t));
    k93_vnc_secure_zero(t, (k + 2u) * sizeof(uint32_t));
}

static void k93_bn_modmul_even(const uint32_t *a, const uint32_t *b,
                               const uint32_t *n, size_t k, uint32_t *out) {
    uint32_t acc[K93_VNC_BN_MAX_LIMBS];
    memset(acc, 0, k * sizeof(uint32_t));
    for (size_t i = k; i > 0u; i--) {
        uint32_t w = a[i - 1u];
        for (int bit = 31; bit >= 0; bit--) {
            uint32_t carry = k93_bn_shl1(acc, k);
            if (carry != 0u || k93_bn_cmp(acc, n, k) >= 0) {
                (void)k93_bn_sub(acc, n, k);
            }
            if (((w >> bit) & 1u) != 0u) {
                carry = k93_bn_add(acc, b, k);
                if (carry != 0u || k93_bn_cmp(acc, n, k) >= 0) {
                    (void)k93_bn_sub(acc, n, k);
                }
            }
        }
    }
    memcpy(out, acc, k * sizeof(uint32_t));
    k93_vnc_secure_zero(acc, k * sizeof(uint32_t));
}

#endif /* !HAVE_MBEDTLS */

int k93_vnc_ard_modexp(const uint8_t *base,
                       size_t base_len,
                       const uint8_t *exp,
                       size_t exp_len,
                       const uint8_t *mod,
                       size_t mod_len,
                       uint8_t *out,
                       size_t out_len) {
    if (!base || base_len == 0u || !exp || exp_len == 0u ||
        !mod || mod_len == 0u || !out || out_len == 0u) {
        return K93_VNC_ERR_INVALID;
    }
    if (base_len > K93_VNC_ARD_MAX_KEY_LEN ||
        exp_len > K93_VNC_ARD_MAX_KEY_LEN ||
        mod_len > K93_VNC_ARD_MAX_KEY_LEN ||
        out_len > K93_VNC_ARD_MAX_KEY_LEN) {
        return K93_VNC_ERR_BOUNDS;
    }

    size_t mod_first = 0u;
    while (mod_first < mod_len && mod[mod_first] == 0u) {
        mod_first++;
    }
    if (mod_first == mod_len) {
        return K93_VNC_ERR_INVALID; /* modulus is zero */
    }
    const uint8_t *mod_sig = mod + mod_first;
    size_t mod_sig_len = mod_len - mod_first;
    if (mod_sig_len == 1u && mod_sig[0] == 1u) {
        memset(out, 0, out_len);
        return K93_VNC_OK; /* any base^exp mod 1 == 0 */
    }

#if defined(HAVE_MBEDTLS) && HAVE_MBEDTLS
    mbedtls_mpi mpi_base, mpi_exp, mpi_mod, mpi_res, mpi_tmp;
    mbedtls_mpi_init(&mpi_base);
    mbedtls_mpi_init(&mpi_exp);
    mbedtls_mpi_init(&mpi_mod);
    mbedtls_mpi_init(&mpi_res);
    mbedtls_mpi_init(&mpi_tmp);

    int rc = K93_VNC_OK;
    int mret = mbedtls_mpi_read_binary(&mpi_base, base, base_len);
    if (mret == 0) {
        mret = mbedtls_mpi_read_binary(&mpi_exp, exp, exp_len);
    }
    if (mret == 0) {
        mret = mbedtls_mpi_read_binary(&mpi_mod, mod_sig, mod_sig_len);
    }
    if (mret == 0) {
        if ((mod_sig[mod_sig_len - 1u] & 1u) != 0u) {
            mret = mbedtls_mpi_exp_mod(&mpi_res, &mpi_base, &mpi_exp, &mpi_mod, NULL);
        } else {
            /* Rare even modulus fallback via square-and-multiply */
            mret = mbedtls_mpi_mod_mpi(&mpi_base, &mpi_base, &mpi_mod);
            if (mret == 0) {
                mret = mbedtls_mpi_lset(&mpi_res, 1);
            }
            size_t ebits = mbedtls_mpi_bitlen(&mpi_exp);
            for (size_t i = ebits; i > 0u && mret == 0; i--) {
                mret = mbedtls_mpi_mul_mpi(&mpi_tmp, &mpi_res, &mpi_res);
                if (mret == 0) {
                    mret = mbedtls_mpi_mod_mpi(&mpi_res, &mpi_tmp, &mpi_mod);
                }
                if (mret == 0 && mbedtls_mpi_get_bit(&mpi_exp, i - 1u) != 0) {
                    mret = mbedtls_mpi_mul_mpi(&mpi_tmp, &mpi_res, &mpi_base);
                    if (mret == 0) {
                        mret = mbedtls_mpi_mod_mpi(&mpi_res, &mpi_tmp, &mpi_mod);
                    }
                }
            }
        }
    }
    if (mret == 0) {
        mret = mbedtls_mpi_write_binary(&mpi_res, out, out_len);
        if (mret == MBEDTLS_ERR_MPI_BUFFER_TOO_SMALL) {
            rc = K93_VNC_ERR_BOUNDS;
        } else if (mret != 0) {
            rc = K93_VNC_ERR_OOM;
        }
    } else {
        rc = (mret == MBEDTLS_ERR_MPI_ALLOC_FAILED) ? K93_VNC_ERR_OOM : K93_VNC_ERR_INVALID;
    }

    mbedtls_mpi_free(&mpi_tmp);
    mbedtls_mpi_free(&mpi_res);
    mbedtls_mpi_free(&mpi_mod);
    mbedtls_mpi_free(&mpi_exp);
    mbedtls_mpi_free(&mpi_base);
    return rc;
#else
    size_t k = (mod_sig_len + 3u) / 4u;
    if (k == 0u || k > K93_VNC_BN_MAX_LIMBS) {
        return K93_VNC_ERR_BOUNDS;
    }

    uint32_t n[K93_VNC_BN_MAX_LIMBS];
    uint32_t base_red[K93_VNC_BN_MAX_LIMBS];
    uint32_t acc[K93_VNC_BN_MAX_LIMBS];
    uint32_t base_m[K93_VNC_BN_MAX_LIMBS];
    uint32_t r2[K93_VNC_BN_MAX_LIMBS];
    uint32_t one[K93_VNC_BN_MAX_LIMBS];

    k93_bn_from_be(n, k, mod_sig, mod_sig_len);
    k93_bn_mod_be(base, base_len, n, k, base_red);

    memset(one, 0, k * sizeof(uint32_t));
    one[0] = 1u;

    size_t exp_first = 0u;
    while (exp_first < exp_len && exp[exp_first] == 0u) {
        exp_first++;
    }

    if ((n[0] & 1u) != 0u) {
        uint32_t n0inv = k93_bn_mont_n0inv(n[0]);
        k93_bn_mont_r2(n, k, r2);
        k93_bn_mont_mul(one, r2, n, k, n0inv, acc);
        k93_bn_mont_mul(base_red, r2, n, k, n0inv, base_m);

        for (size_t i = exp_first; i < exp_len; i++) {
            uint8_t eb = exp[i];
            for (int bit = 7; bit >= 0; bit--) {
                k93_bn_mont_mul(acc, acc, n, k, n0inv, acc);
                if (((eb >> bit) & 1u) != 0u) {
                    k93_bn_mont_mul(acc, base_m, n, k, n0inv, acc);
                }
            }
        }
        k93_bn_mont_mul(acc, one, n, k, n0inv, acc);
    } else {
        memcpy(acc, one, k * sizeof(uint32_t));
        memset(base_m, 0, k * sizeof(uint32_t));
        memset(r2, 0, k * sizeof(uint32_t));
        for (size_t i = exp_first; i < exp_len; i++) {
            uint8_t eb = exp[i];
            for (int bit = 7; bit >= 0; bit--) {
                k93_bn_modmul_even(acc, acc, n, k, acc);
                if (((eb >> bit) & 1u) != 0u) {
                    k93_bn_modmul_even(acc, base_red, n, k, acc);
                }
            }
        }
    }

    int rc = k93_bn_to_be(acc, k, out, out_len);
    k93_vnc_secure_zero(n, sizeof(n));
    k93_vnc_secure_zero(base_red, sizeof(base_red));
    k93_vnc_secure_zero(acc, sizeof(acc));
    k93_vnc_secure_zero(base_m, sizeof(base_m));
    k93_vnc_secure_zero(r2, sizeof(r2));
    k93_vnc_secure_zero(one, sizeof(one));
    return rc;
#endif
}

int k93_vnc_ard_encrypt_credentials(const uint8_t *shared_secret,
                                    size_t secret_len,
                                    const char *username,
                                    const char *password,
                                    uint8_t out_ciphertext[128]) {
    if (!shared_secret || secret_len == 0u ||
        secret_len > K93_VNC_ARD_MAX_KEY_LEN || !out_ciphertext) {
        return K93_VNC_ERR_INVALID;
    }

    uint8_t aes_key[16];
    uint8_t plain[128];

    k93_md5(shared_secret, secret_len, aes_key);

    if (k93_random_bytes(plain, sizeof(plain)) != 0) {
        memset(plain, 0, sizeof(plain));
    }

    size_t ulen = username ? strlen(username) : 0u;
    if (ulen > 63u) {
        ulen = 63u;
    }
    if (ulen > 0u) {
        memcpy(plain, username, ulen);
    }
    plain[ulen] = 0u;

    size_t plen = password ? strlen(password) : 0u;
    if (plen > 63u) {
        plen = 63u;
    }
    if (plen > 0u) {
        memcpy(plain + 64u, password, plen);
    }
    plain[64u + plen] = 0u;

    for (size_t off = 0u; off < 128u; off += 16u) {
        k93_vnc_aes128_ecb_encrypt_block(aes_key, plain + off, out_ciphertext + off);
    }

    k93_vnc_secure_zero(plain, sizeof(plain));
    k93_vnc_secure_zero(aes_key, sizeof(aes_key));
    return K93_VNC_OK;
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
    uint32_t clamped = 0u;
    if (((uint32_t)max_val & ((uint32_t)max_val + 1u)) == 0u) {
        clamped = val & (uint32_t)max_val;
    } else {
        uint32_t mask = 1u;
        while (mask < (uint32_t)max_val) {
            mask = (mask << 1) | 1u;
        }
        clamped = val & mask;
        if (clamped > (uint32_t)max_val) {
            clamped = (uint32_t)max_val;
        }
    }
    return (uint8_t)((clamped * 255u + (uint32_t)(max_val / 2u)) / (uint32_t)max_val);
}

void k93_vnc_convert_pixel_to_rgba(const uint8_t *px,
                                   const K93VNCPixelFormat *pf,
                                   uint8_t out_rgba[4]) {
    if (!px || !pf || !out_rgba) {
        return;
    }
    /* Fast paths for 32-bpp little-endian RGBX (negotiated) & BGRX (macOS default) */
    if (pf->bits_per_pixel == 32u && pf->true_colour_flag != 0u &&
        pf->big_endian_flag == 0u &&
        pf->red_max == 255u && pf->green_max == 255u && pf->blue_max == 255u) {
        if (pf->red_shift == 0u && pf->green_shift == 8u && pf->blue_shift == 16u) {
            out_rgba[0] = px[0];
            out_rgba[1] = px[1];
            out_rgba[2] = px[2];
            out_rgba[3] = 0xFFu;
            return;
        }
        if (pf->red_shift == 16u && pf->green_shift == 8u && pf->blue_shift == 0u) {
            out_rgba[0] = px[2];
            out_rgba[1] = px[1];
            out_rgba[2] = px[0];
            out_rgba[3] = 0xFFu;
            return;
        }
    }

    uint32_t raw = 0u;
    if (pf->bits_per_pixel == 32u) {
        raw = pf->big_endian_flag ? k93_be32(px) : k93_le32(px);
    } else if (pf->bits_per_pixel == 24u) {
        raw = pf->big_endian_flag
                  ? (((uint32_t)px[0] << 16) | ((uint32_t)px[1] << 8) | (uint32_t)px[2])
                  : ((uint32_t)px[0] | ((uint32_t)px[1] << 8) | ((uint32_t)px[2] << 16));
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

uint16_t k93_vnc_rgba_to_rgb565(uint8_t r, uint8_t g, uint8_t b) {
    return (uint16_t)(((uint16_t)(r & 0xF8u) << 8) |
                      ((uint16_t)(g & 0xFCu) << 3) |
                      ((uint16_t)(b >> 3)));
}

static bool k93_vnc_is_native_rgb565_pf(const K93VNCPixelFormat *pf) {
    return (pf &&
            pf->bits_per_pixel == 16u &&
            pf->true_colour_flag != 0u &&
            pf->big_endian_flag == 0u &&
            pf->red_max == 31u &&
            pf->green_max == 63u &&
            pf->blue_max == 31u &&
            pf->red_shift == 11u &&
            pf->green_shift == 5u &&
            pf->blue_shift == 0u);
}

static bool k93_vnc_is_native_rgba8_pf(const K93VNCPixelFormat *pf) {
    return (pf &&
            pf->bits_per_pixel == 32u &&
            pf->true_colour_flag != 0u &&
            pf->big_endian_flag == 0u &&
            pf->red_max == 255u &&
            pf->green_max == 255u &&
            pf->blue_max == 255u &&
            pf->red_shift == 0u &&
            pf->green_shift == 8u &&
            pf->blue_shift == 16u);
}

uint16_t k93_vnc_convert_pixel_to_rgb565(const uint8_t *px,
                                         const K93VNCPixelFormat *pf) {
    if (!px || !pf) {
        return 0u;
    }
    if (k93_vnc_is_native_rgb565_pf(pf)) {
        return k93_le16(px);
    }
    uint8_t rgba[4];
    k93_vnc_convert_pixel_to_rgba(px, pf, rgba);
    return k93_vnc_rgba_to_rgb565(rgba[0], rgba[1], rgba[2]);
}

static void k93_vnc_convert_pixel_to_fb(const uint8_t *px,
                                        const K93VNCPixelFormat *pf,
                                        uint8_t fb_bpp,
                                        uint8_t out_fb[4]) {
    if (fb_bpp == 2u) {
        uint16_t v = k93_vnc_convert_pixel_to_rgb565(px, pf);
        k93_put_le16(out_fb, v);
        out_fb[2] = 0u;
        out_fb[3] = 0u;
        return;
    }
    k93_vnc_convert_pixel_to_rgba(px, pf, out_fb);
}

static uint8_t k93_vnc_bpp_bytes(const K93VNCPixelFormat *pf);

static void k93_vnc_convert_row_to_fb(const uint8_t *src_row,
                                      uint16_t count,
                                      const K93VNCPixelFormat *pf,
                                      uint8_t fb_bpp,
                                      uint8_t *dst_row) {
    if (fb_bpp == 2u && k93_vnc_is_native_rgb565_pf(pf)) {
        memcpy(dst_row, src_row, (size_t)count * 2u);
        return;
    }
    if (fb_bpp == 4u && k93_vnc_is_native_rgba8_pf(pf)) {
        for (uint16_t x = 0u; x < count; x++) {
            const uint8_t *s = src_row + (size_t)x * 4u;
            uint8_t *d = dst_row + (size_t)x * 4u;
            d[0] = s[0];
            d[1] = s[1];
            d[2] = s[2];
            d[3] = 0xFFu;
        }
        return;
    }
    uint8_t wire_bpp = k93_vnc_bpp_bytes(pf);
    if (fb_bpp == 2u) {
        for (uint16_t x = 0u; x < count; x++) {
            uint16_t v = k93_vnc_convert_pixel_to_rgb565(src_row + (size_t)x * wire_bpp, pf);
            k93_put_le16(dst_row + (size_t)x * 2u, v);
        }
    } else {
        for (uint16_t x = 0u; x < count; x++) {
            k93_vnc_convert_pixel_to_rgba(src_row + (size_t)x * wire_bpp, pf, dst_row + (size_t)x * 4u);
        }
    }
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
    if (codepoint == 0x08u || codepoint == 0x7Fu) {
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

uint32_t k93_vnc_modifier_to_keysym(uint8_t desk_mod_bit, bool macos_server) {
    switch (desk_mod_bit) {
        case K93_DESK_MOD_SHIFT: return 0xFFE1u; /* XK_Shift_L */
        case K93_DESK_MOD_CTRL:  return 0xFFE3u; /* XK_Control_L */
        case K93_DESK_MOD_ALT:   return 0xFFE9u; /* XK_Alt_L (Option on macOS) */
        case K93_DESK_MOD_SUPER: return macos_server ? 0xFFE7u : 0xFFEBu; /* XK_Meta_L (Cmd) vs XK_Super_L */
        case K93_DESK_MOD_CAPS:  return 0xFFE5u; /* XK_Caps_Lock */
        default:                 return 0u;
    }
}

/* =========================================================================
 * Client Struct & Transport Layer (Plain TCP + Mbed TLS VeNCrypt STARTTLS)
 * ========================================================================= */

struct K93VNCClient {
    K93VNCConfig      cfg;
    pthread_mutex_t   fd_mu;
    K93TLSStream     *stream;
    int               raw_fd;
    int               wake_fd;
    volatile int      interrupted;
    bool              connected;
    bool              tls_active;
    bool              is_macos_server;
    int               rfb_major;
    int               rfb_minor;
    int               srv_rfb_major;
    int               srv_rfb_minor;
    uint32_t          negotiated_sec;
    uint32_t          negotiated_vencrypt;
    uint16_t          ard_generator;
    uint16_t          ard_key_len;
    uint8_t           srv_sec_count;
    uint8_t           srv_sec_types[16];

    /* Framebuffer (persistent RGBA8888 or RGB565 backing store) */
    uint16_t           fb_width;
    uint16_t           fb_height;
    uint8_t           *fb_buf;
    size_t             fb_bytes;
    uint8_t            fb_bpp;      /* 2 (RGB565) or 4 (RGBA8) */
    K93DeskPixelFormat fb_pixfmt;   /* K93_DESK_PIXFMT_RGB565 or K93_DESK_PIXFMT_RGBA8 */
    K93VNCPixelFormat  pf;
    char               desktop_name[K93_VNC_MAX_DESKTOP_NAME];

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

    /* Reusable Tight JPEG scratch buffers (zero malloc/free per rect in steady state) */
    uint8_t          *jpeg_buf;
    size_t            jpeg_buf_cap;
    uint8_t          *jpeg_rgba_buf;
    size_t            jpeg_rgba_cap;

    /* Automatic 350ms still-frame 4:4:4 refinement state */
    bool              still_refined;
    bool              awaiting_still_frame;
    bool              need_fast_return;
    uint64_t          last_activity_us;
    uint64_t          last_frame_us;
    uint32_t          rapid_frame_streak;

    /* Last pointer state for relative/wheel events */
    uint16_t          cursor_x;
    uint16_t          cursor_y;
    uint8_t           cursor_rfb_buttons;

    /* Real-time RTT, decode, FPS & sliding-window bitrate telemetry */
    uint64_t          frames_received;
    uint64_t          dirty_rects_received;
    uint64_t          bytes_received;
    uint64_t          bytes_sent;
    uint64_t          connect_start_us;
    uint64_t          last_fps_us;
    uint64_t          fps_frame_accum;
    uint64_t          window_bytes_start;
    uint32_t          current_bitrate_kbps;
    float             current_fps;
    uint64_t          last_req_sent_us;
    bool              last_req_incremental;
    bool              awaiting_req_response;
    bool              awaiting_non_inc_response;
    float             rtt_ms_ema;
    bool              has_rtt_sample;
    float             decode_ms_ema;
    bool              has_decode_sample;
    char              last_error[K93_DESK_STATUS_MSG_MAX];
};

static bool k93_vnc_is_interrupted(K93VNCClient *c) {
    if (!c) {
        return true;
    }
    return (__sync_fetch_and_or(&c->interrupted, 0) != 0);
}

static void k93_vnc_set_err(K93VNCClient *c, const char *msg) {
    if (!c || !msg) {
        return;
    }
    snprintf(c->last_error, sizeof(c->last_error), "%s", msg);
}

static void k93_vnc_emit_stage(K93VNCClient *c, const char *msg) {
    if (c && msg && c->cfg.callbacks.on_stage) {
        c->cfg.callbacks.on_stage(msg, c->cfg.callbacks.user_ctx);
    }
}

static int k93_vnc_tls_fingerprint_bridge(const uint8_t fp[32],
                                          const char fp_hex[65],
                                          void *user_ctx) {
    K93VNCClient *c = (K93VNCClient *)user_ctx;
    if (!c || !fp || !fp_hex) {
        return -1;
    }

    if (c->cfg.pinned_cert_sha256_hex[0] != '\0') {
        uint8_t want_fp[32];
        size_t want_len = 0u;
        if (strlen(c->cfg.pinned_cert_sha256_hex) != 64u ||
            k93_hex_decode(c->cfg.pinned_cert_sha256_hex, 64u,
                           want_fp, sizeof(want_fp), &want_len) != 0 ||
            want_len != 32u ||
            k93_ct_memcmp(fp, want_fp, 32u) != 0) {
            k93_vnc_set_err(c, "VeNCrypt TLS certificate pin mismatch");
            return -1;
        }
    }

    if (c->cfg.fingerprint_cb &&
        c->cfg.fingerprint_cb(fp, fp_hex, c->cfg.fingerprint_ctx) != 0) {
        k93_vnc_set_err(c, "VeNCrypt TLS certificate rejected by TOFU callback");
        return -1;
    }
    return 0;
}

static int k93_vnc_starttls(K93VNCClient *c, uint32_t subtype) {
    if (!c || !c->stream) {
        return K93_VNC_ERR_CLOSED;
    }
    c->last_error[0] = '\0';

    bool require_x509 = (subtype == K93_VNC_VENCRYPT_X509_NONE ||
                         subtype == K93_VNC_VENCRYPT_X509_VNC ||
                         subtype == K93_VNC_VENCRYPT_X509_PLAIN);
    bool verify_strict = require_x509 && !c->cfg.allow_self_signed;
    bool need_peer_cert = require_x509 ||
                          (c->cfg.pinned_cert_sha256_hex[0] != '\0') ||
                          (c->cfg.fingerprint_cb != NULL);

    K93TLSStreamConfig tcfg;
    k93_tls_config_init(&tcfg, true);
    tcfg.allow_self_signed = !verify_strict;
    tcfg.timeout_ms = (c->cfg.timeout_ms > 0u) ? c->cfg.timeout_ms : K93_VNC_DEFAULT_TIMEOUT_MS;
    tcfg.sni_hostname = (c->cfg.host[0] != '\0') ? c->cfg.host : NULL;
    if (need_peer_cert) {
        tcfg.fingerprint_cb = k93_vnc_tls_fingerprint_bridge;
        tcfg.fingerprint_ctx = c;
    }

    int src = k93_stream_upgrade_tls(c->stream, tcfg.sni_hostname, &tcfg);
    if (src != K93_STREAM_OK) {
        c->tls_active = false;
        if (src == K93_STREAM_ERR_UNSUPPORTED) {
            k93_vnc_set_err(c, "Mbed TLS not compiled in for VeNCrypt STARTTLS");
            return K93_VNC_ERR_UNSUPPORTED;
        }
        if (src == K93_STREAM_ERR_TLS_VERIFY) {
            k93_vnc_set_err(c, "VeNCrypt X.509 certificate verification failed");
            return K93_VNC_ERR_TLS;
        }
        if (src == K93_STREAM_ERR_TLS_PIN) {
            if (c->last_error[0] == '\0') {
                k93_vnc_set_err(c, "VeNCrypt TLS peer presented no certificate");
            }
            return K93_VNC_ERR_TLS;
        }
        if (src == K93_STREAM_ERR_TLS_MISMATCH) {
            k93_vnc_set_err(c, "VeNCrypt STARTTLS mismatch: peer may speak plaintext RFB");
            return K93_VNC_ERR_TLS;
        }
        if (src == K93_STREAM_ERR_TIMEOUT) {
            k93_vnc_set_err(c, "VeNCrypt TLS handshake timed out");
            return K93_VNC_ERR_TIMEOUT;
        }
        const char *detail = k93_stream_last_error(c->stream);
        k93_vnc_set_err(c, (detail && detail[0] != '\0') ? detail : "VeNCrypt TLS handshake failed");
        return K93_VNC_ERR_TLS;
    }

    c->tls_active = k93_stream_is_tls(c->stream);
    return K93_VNC_OK;
}

static int k93_vnc_io_read_exact(K93VNCClient *c, void *buf, size_t len) {
    if (!c || !c->stream) {
        return K93_VNC_ERR_CLOSED;
    }
    uint8_t *dst = (uint8_t *)buf;
    size_t got = 0u;
    while (got < len) {
        if (k93_vnc_is_interrupted(c)) {
            return K93_VNC_ERR_CLOSED;
        }
        ssize_t n = k93_stream_read(c->stream, dst + got, len - got);
        if (n == 0 || n == K93_STREAM_ERR_CLOSED) {
            return K93_VNC_ERR_CLOSED;
        }
        if (n < 0) {
            return (n == K93_STREAM_ERR_TIMEOUT) ? K93_VNC_ERR_TIMEOUT : K93_VNC_ERR_IO;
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
    if (k93_vnc_is_interrupted(c)) {
        return K93_VNC_ERR_CLOSED;
    }
    int rc = k93_stream_write_all(c->stream, buf, len);
    if (rc != K93_STREAM_OK) {
        if (rc == K93_STREAM_ERR_TIMEOUT) {
            return K93_VNC_ERR_TIMEOUT;
        }
        if (rc == K93_STREAM_ERR_CLOSED) {
            return K93_VNC_ERR_CLOSED;
        }
        return K93_VNC_ERR_IO;
    }
    c->bytes_sent += (uint64_t)len;
    return K93_VNC_OK;
}

static bool k93_vnc_has_buffered_tls_bytes(const K93VNCClient *c) {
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
 * Framebuffer Allocation & Dirty-Rect Emission (Dual RGB565 / RGBA8)
 * ========================================================================= */

static bool k93_vnc_active_is_lossless(const K93VNCClient *c) {
    return c && (c->cfg.lossless_444 || c->still_refined);
}

static int k93_vnc_resize_fb_fmt(K93VNCClient *c,
                                 uint16_t width,
                                 uint16_t height,
                                 K93DeskPixelFormat pixfmt) {
    if (!c || width == 0u || height == 0u ||
        width > K93_VNC_MAX_FB_WIDTH || height > K93_VNC_MAX_FB_HEIGHT) {
        k93_vnc_set_err(c, "Invalid VNC framebuffer dimensions");
        return K93_VNC_ERR_BOUNDS;
    }
    uint8_t bpp = (pixfmt == K93_DESK_PIXFMT_RGB565) ? 2u : 4u;
    size_t pixels = 0u;
    size_t bytes = 0u;
    if (k93_vnc_mul_overflow_size((size_t)width, (size_t)height, &pixels) ||
        k93_vnc_mul_overflow_size(pixels, (size_t)bpp, &bytes)) {
        return K93_VNC_ERR_BOUNDS;
    }

    if (c->fb_buf && c->fb_width == width && c->fb_height == height &&
        c->fb_pixfmt == pixfmt && c->fb_bpp == bpp && c->fb_bytes == bytes) {
        return K93_VNC_OK;
    }

    uint8_t *new_fb = (uint8_t *)calloc(1u, bytes);
    if (!new_fb) {
        k93_vnc_set_err(c, "Out of memory allocating VNC framebuffer");
        return K93_VNC_ERR_OOM;
    }

    if (c->fb_buf && c->fb_width == width && c->fb_height == height) {
        /* Preserve existing visual contents across RGB565 <-> RGBA8 mode toggles (zero black flash) */
        if (c->fb_bpp == 2u && bpp == 4u) {
            for (size_t i = 0u; i < pixels; i++) {
                uint16_t p565 = k93_le16(c->fb_buf + i * 2u);
                uint8_t r5 = (uint8_t)((p565 >> 11) & 0x1Fu);
                uint8_t g6 = (uint8_t)((p565 >> 5) & 0x3Fu);
                uint8_t b5 = (uint8_t)(p565 & 0x1Fu);
                new_fb[i * 4u + 0u] = (uint8_t)((r5 << 3) | (r5 >> 2));
                new_fb[i * 4u + 1u] = (uint8_t)((g6 << 2) | (g6 >> 4));
                new_fb[i * 4u + 2u] = (uint8_t)((b5 << 3) | (b5 >> 2));
                new_fb[i * 4u + 3u] = 0xFFu;
            }
        } else if (c->fb_bpp == 4u && bpp == 2u) {
            for (size_t i = 0u; i < pixels; i++) {
                const uint8_t *s = c->fb_buf + i * 4u;
                uint16_t p565 = k93_vnc_rgba_to_rgb565(s[0], s[1], s[2]);
                k93_put_le16(new_fb + i * 2u, p565);
            }
        }
    } else if (bpp == 4u) {
        /* Set opaque alpha channel for fresh RGBA8 framebuffer */
        for (size_t i = 3u; i < bytes; i += 4u) {
            new_fb[i] = 0xFFu;
        }
    }

    free(c->fb_buf);
    c->fb_buf = new_fb;
    c->fb_width = width;
    c->fb_height = height;
    c->fb_bytes = bytes;
    c->fb_bpp = bpp;
    c->fb_pixfmt = pixfmt;
    return K93_VNC_OK;
}

static int k93_vnc_resize_fb(K93VNCClient *c, uint16_t width, uint16_t height) {
    K93DeskPixelFormat want = k93_vnc_active_is_lossless(c)
                                  ? K93_DESK_PIXFMT_RGBA8
                                  : K93_DESK_PIXFMT_RGB565;
    return k93_vnc_resize_fb_fmt(c, width, height, want);
}

static bool k93_vnc_rect_in_bounds(const K93VNCClient *c,
                                   uint16_t rx,
                                   uint16_t ry,
                                   uint16_t rw,
                                   uint16_t rh) {
    if (!c || !c->fb_buf || c->fb_bpp == 0u || rw == 0u || rh == 0u) {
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

static void k93_vnc_fill_rect_fb(K93VNCClient *c,
                                 uint16_t rx,
                                 uint16_t ry,
                                 uint16_t rw,
                                 uint16_t rh,
                                 const uint8_t fb_px[4]) {
    size_t bpp = (size_t)c->fb_bpp;
    size_t fb_stride = (size_t)c->fb_width * bpp;
    uint8_t *row0 = c->fb_buf + (size_t)ry * fb_stride + (size_t)rx * bpp;
    if (bpp == 2u) {
        uint8_t b0 = fb_px[0];
        uint8_t b1 = fb_px[1];
        for (uint16_t x = 0u; x < rw; x++) {
            row0[(size_t)x * 2u + 0u] = b0;
            row0[(size_t)x * 2u + 1u] = b1;
        }
    } else {
        for (uint16_t x = 0u; x < rw; x++) {
            memcpy(row0 + (size_t)x * 4u, fb_px, 4u);
        }
    }
    size_t row_bytes = (size_t)rw * bpp;
    for (uint16_t y = 1u; y < rh; y++) {
        memcpy(row0 + (size_t)y * fb_stride, row0, row_bytes);
    }
}

static void k93_vnc_emit_dirty_rect(K93VNCClient *c,
                                    uint16_t rx,
                                    uint16_t ry,
                                    uint16_t rw,
                                    uint16_t rh) {
    if (!c || !c->fb_buf || !k93_vnc_rect_in_bounds(c, rx, ry, rw, rh)) {
        return;
    }
    c->dirty_rects_received++;
    if (!c->cfg.callbacks.on_dirty_rect) {
        return;
    }
    size_t bpp = (size_t)c->fb_bpp;
    size_t stride = (size_t)c->fb_width * bpp;
    const uint8_t *origin = c->fb_buf + (size_t)ry * stride + (size_t)rx * bpp;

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
    rect.data_len = (size_t)(rh - 1u) * stride + (size_t)rw * bpp;
    rect.pixel_format = c->fb_pixfmt;
    rect.is_full_frame = (rx == 0u && ry == 0u && rw == c->fb_width && rh == c->fb_height);
    rect.is_still_refinement = k93_vnc_active_is_lossless(c);

    c->cfg.callbacks.on_dirty_rect(&rect, c->cfg.callbacks.user_ctx);
}

static uint8_t k93_vnc_bpp_bytes(const K93VNCPixelFormat *pf) {
    if (pf->bits_per_pixel == 32u) {
        return 4u;
    }
    if (pf->bits_per_pixel == 24u) {
        return 3u;
    }
    if (pf->bits_per_pixel == 16u) {
        return 2u;
    }
    return 1u;
}

/* =========================================================================
 * RFB Security & Handshake
 * ========================================================================= */

static void k93_vnc_format_auth_diag(const K93VNCClient *c, char *out, size_t out_cap) {
    if (!c || !out || out_cap < 8u) {
        if (out && out_cap > 0u) {
            out[0] = '\0';
        }
        return;
    }
    unsigned smaj = (c->srv_rfb_major >= 0 && c->srv_rfb_major <= 999) ? (unsigned)c->srv_rfb_major : 0u;
    unsigned smin = (c->srv_rfb_minor >= 0 && c->srv_rfb_minor <= 999) ? (unsigned)c->srv_rfb_minor : 0u;
    unsigned cmaj = (c->rfb_major >= 0 && c->rfb_major <= 999) ? (unsigned)c->rfb_major : 0u;
    unsigned cmin = (c->rfb_minor >= 0 && c->rfb_minor <= 999) ? (unsigned)c->rfb_minor : 0u;
    unsigned sec = (unsigned)(c->negotiated_sec & 0xFFu);

    size_t pos = 0u;
    int n = snprintf(out, out_cap, " [rfb=%u.%u->%u.%u sec=%u", smaj, smin, cmaj, cmin, sec);
    if (n <= 0) {
        out[0] = '\0';
        return;
    }
    pos = ((size_t)n < out_cap) ? (size_t)n : (out_cap - 1u);

    if (c->negotiated_sec == K93_VNC_SEC_ARD && c->ard_key_len > 0u && pos + 2u < out_cap) {
        char part[24];
        int pn = snprintf(part, sizeof(part), " g=%u kl=%u",
                          (unsigned)c->ard_generator, (unsigned)c->ard_key_len);
        if (pn > 0 && pos + (size_t)pn + 1u < out_cap) {
            memcpy(out + pos, part, (size_t)pn);
            pos += (size_t)pn;
            out[pos] = '\0';
        }
    }

    if (c->srv_sec_count > 0u && pos + 5u < out_cap) {
        memcpy(out + pos, " t=", 3u);
        pos += 3u;
        out[pos] = '\0';
        uint8_t lim = (c->srv_sec_count <= 16u) ? c->srv_sec_count : 16u;
        for (uint8_t i = 0u; i < lim; i++) {
            char item[8];
            int in = snprintf(item, sizeof(item), "%s%u",
                              (i > 0u) ? "," : "", (unsigned)c->srv_sec_types[i]);
            if (in <= 0 || pos + (size_t)in + 1u >= out_cap) {
                break;
            }
            memcpy(out + pos, item, (size_t)in);
            pos += (size_t)in;
            out[pos] = '\0';
        }
    }

    if (pos + 1u < out_cap) {
        out[pos++] = ']';
        out[pos] = '\0';
    } else {
        out[out_cap - 2u] = ']';
        out[out_cap - 1u] = '\0';
    }
}

static int k93_vnc_read_security_result(K93VNCClient *c, const char *auth_label) {
    const char *prefix = (auth_label && auth_label[0] != '\0') ? auth_label : "Auth failed";
    char diag[64];
    k93_vnc_format_auth_diag(c, diag, sizeof(diag));

    uint8_t buf[4];
    int rc = k93_vnc_io_read_exact(c, buf, 4u);
    if (rc != K93_VNC_OK) {
        if (rc == K93_VNC_ERR_CLOSED) {
            char msg[K93_DESK_STATUS_MSG_MAX];
            snprintf(msg, sizeof(msg), "%.48s: connection closed by server%.63s", prefix, diag);
            k93_vnc_set_err(c, msg);
            return K93_VNC_ERR_AUTH;
        }
        return rc;
    }
    uint32_t status = k93_be32(buf);
    if (status == 0u) {
        return K93_VNC_OK;
    }
    char reason[128];
    reason[0] = '\0';
    if (c->rfb_major > 3 || (c->rfb_major == 3 && c->rfb_minor >= 8)) {
        uint8_t rlen_buf[4];
        if (k93_vnc_io_read_exact(c, rlen_buf, 4u) == K93_VNC_OK) {
            uint32_t rlen = k93_be32(rlen_buf);
            size_t cap = sizeof(reason) - 1u;
            size_t to_copy = (rlen < cap) ? (size_t)rlen : cap;
            if (to_copy > 0u && k93_vnc_io_read_exact(c, reason, to_copy) == K93_VNC_OK) {
                reason[to_copy] = '\0';
                for (size_t i = 0u; i < to_copy; i++) {
                    unsigned char ch = (unsigned char)reason[i];
                    if (ch < 0x20u || ch > 0x7Eu) {
                        reason[i] = ' ';
                    }
                }
            }
            /* Connection is failing auth immediately; never drain unbounded rlen. */
        }
    }
    char full_msg[K93_DESK_STATUS_MSG_MAX];
    if (reason[0] != '\0') {
        snprintf(full_msg, sizeof(full_msg), "%.34s: %.56s%.63s", prefix, reason, diag);
    } else {
        snprintf(full_msg, sizeof(full_msg), "%.48s: rejected by server%.63s", prefix, diag);
    }
    k93_vnc_set_err(c, full_msg);
    return K93_VNC_ERR_AUTH;
}

static int k93_vnc_do_vncauth(K93VNCClient *c) {
    if (c->cfg.password[0] == '\0') {
        k93_vnc_set_err(c, "VNC server requires a password.");
        return K93_VNC_ERR_CREDS_REQUIRED;
    }
    k93_vnc_emit_stage(c, "Authenticating (VNCAuth DES)...");
    uint8_t challenge[16];
    uint8_t response[16];
    int rc = k93_vnc_io_read_exact(c, challenge, 16u);
    if (rc != K93_VNC_OK) {
        k93_vnc_set_err(c, "Failed to read VNCAuth challenge");
        return rc;
    }
    k93_vnc_auth_response(c->cfg.password, challenge, response);
    rc = k93_vnc_io_write_all(c, response, 16u);
    k93_vnc_secure_zero(challenge, sizeof(challenge));
    k93_vnc_secure_zero(response, sizeof(response));
    if (rc != K93_VNC_OK) {
        return rc;
    }
    return k93_vnc_read_security_result(c, "Auth failed");
}

static int k93_vnc_do_plain_auth(K93VNCClient *c) {
    if (c->cfg.username[0] == '\0' || c->cfg.password[0] == '\0') {
        k93_vnc_set_err(c, "VNC server requires a username and password.");
        return K93_VNC_ERR_CREDS_REQUIRED;
    }
    k93_vnc_emit_stage(c, "Authenticating (VeNCrypt Plain)...");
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
    return k93_vnc_read_security_result(c, "Auth failed");
}

static bool k93_vnc_bytes_is_zero(const uint8_t *buf, size_t len) {
    for (size_t i = 0u; i < len; i++) {
        if (buf[i] != 0u) {
            return false;
        }
    }
    return true;
}

static bool k93_vnc_bytes_is_one(const uint8_t *buf, size_t len) {
    if (len == 0u) {
        return false;
    }
    for (size_t i = 0u; i + 1u < len; i++) {
        if (buf[i] != 0u) {
            return false;
        }
    }
    return (buf[len - 1u] == 1u);
}

static bool k93_vnc_be_sub_one(const uint8_t *src, uint8_t *dst, size_t len) {
    if (len == 0u) {
        return false;
    }
    memcpy(dst, src, len);
    for (size_t i = len; i > 0u; i--) {
        if (dst[i - 1u] > 0u) {
            dst[i - 1u] = (uint8_t)(dst[i - 1u] - 1u);
            return true;
        }
        dst[i - 1u] = 0xFFu;
    }
    return false;
}

static int k93_vnc_do_ard(K93VNCClient *c) {
    if (c->cfg.username[0] == '\0' && c->cfg.password[0] == '\0') {
        k93_vnc_set_err(c, "macOS Screen Sharing (ARD) requires a username and password.");
        return K93_VNC_ERR_CREDS_REQUIRED;
    }
    if (c->cfg.username[0] == '\0') {
        k93_vnc_set_err(c, "macOS Screen Sharing (ARD) requires a username.");
        return K93_VNC_ERR_CREDS_REQUIRED;
    }
    if (c->cfg.password[0] == '\0') {
        k93_vnc_set_err(c, "macOS Screen Sharing (ARD) requires a password.");
        return K93_VNC_ERR_CREDS_REQUIRED;
    }
    k93_vnc_emit_stage(c, "Authenticating (Apple ARD Type 30)...");

    uint8_t hdr[4];
    uint8_t prime[K93_VNC_ARD_MAX_KEY_LEN];
    uint8_t prime_minus_1[K93_VNC_ARD_MAX_KEY_LEN];
    uint8_t peer_pub[K93_VNC_ARD_MAX_KEY_LEN];
    uint8_t priv[K93_VNC_ARD_MAX_KEY_LEN];
    uint8_t client_pub[K93_VNC_ARD_MAX_KEY_LEN];
    uint8_t shared_secret[K93_VNC_ARD_MAX_KEY_LEN];
    uint8_t encrypted[128];
    uint8_t payload[128u + K93_VNC_ARD_MAX_KEY_LEN];

    memset(prime, 0, sizeof(prime));
    memset(prime_minus_1, 0, sizeof(prime_minus_1));
    memset(peer_pub, 0, sizeof(peer_pub));
    memset(priv, 0, sizeof(priv));
    memset(client_pub, 0, sizeof(client_pub));
    memset(shared_secret, 0, sizeof(shared_secret));
    memset(encrypted, 0, sizeof(encrypted));
    memset(payload, 0, sizeof(payload));

    int rc = k93_vnc_io_read_exact(c, hdr, 4u);
    if (rc != K93_VNC_OK) {
        k93_vnc_set_err(c, "Apple ARD handshake failed: could not read DH header");
        goto cleanup;
    }

    uint16_t generator = k93_be16(hdr);
    uint16_t key_len = k93_be16(hdr + 2u);
    c->ard_generator = generator;
    c->ard_key_len = key_len;
    if (generator < 2u) {
        k93_vnc_set_err(c, "Apple ARD handshake failed: invalid DH generator");
        rc = K93_VNC_ERR_PROTOCOL;
        goto cleanup;
    }
    if (key_len < 1u || key_len > K93_VNC_ARD_MAX_KEY_LEN) {
        k93_vnc_set_err(c, "Apple ARD handshake failed: invalid DH key length");
        rc = K93_VNC_ERR_BOUNDS;
        goto cleanup;
    }

    rc = k93_vnc_io_read_exact(c, prime, (size_t)key_len);
    if (rc != K93_VNC_OK) {
        k93_vnc_set_err(c, "Apple ARD handshake failed: could not read DH prime");
        goto cleanup;
    }
    rc = k93_vnc_io_read_exact(c, peer_pub, (size_t)key_len);
    if (rc != K93_VNC_OK) {
        k93_vnc_set_err(c, "Apple ARD handshake failed: could not read peer DH public key");
        goto cleanup;
    }

    /* Validate prime > 2 and peer_pub in [2, prime - 2] (blocking trivial/small-subgroup DH keys) */
    size_t ms_idx = 0u;
    while (ms_idx < (size_t)key_len && prime[ms_idx] == 0u) {
        ms_idx++;
    }
    if (ms_idx == (size_t)key_len || (ms_idx == (size_t)key_len - 1u && prime[ms_idx] <= 2u)) {
        k93_vnc_set_err(c, "Apple ARD handshake failed: invalid DH prime");
        rc = K93_VNC_ERR_PROTOCOL;
        goto cleanup;
    }
    bool prime_gt_3 = !(ms_idx == (size_t)key_len - 1u && prime[ms_idx] == 3u);
    (void)k93_vnc_be_sub_one(prime, prime_minus_1, (size_t)key_len);
    if (k93_vnc_bytes_is_zero(peer_pub, (size_t)key_len) ||
        k93_vnc_bytes_is_one(peer_pub, (size_t)key_len) ||
        memcmp(peer_pub, prime, (size_t)key_len) >= 0 ||
        (prime_gt_3 && memcmp(peer_pub, prime_minus_1, (size_t)key_len) == 0)) {
        k93_vnc_set_err(c, "Apple ARD handshake failed: invalid peer DH public key");
        rc = K93_VNC_ERR_PROTOCOL;
        goto cleanup;
    }

    /* Generate cryptographically random private exponent strictly in [2, prime - 1] (or 1 if prime == 3) */
    if (k93_random_bytes(priv, (size_t)key_len) != 0) {
        k93_vnc_set_err(c, "Apple ARD handshake failed: CSPRNG unavailable");
        rc = K93_VNC_ERR_AUTH;
        goto cleanup;
    }
    for (size_t i = 0u; i < ms_idx; i++) {
        priv[i] = 0u;
    }
    uint8_t top = prime[ms_idx];
    if (top <= 1u) {
        priv[ms_idx] = 0u;
    } else {
        uint8_t hi_bit = 0x80u;
        while (hi_bit > 1u && (top & hi_bit) == 0u) {
            hi_bit >>= 1;
        }
        priv[ms_idx] &= (uint8_t)(hi_bit - 1u);
    }
    if (k93_vnc_bytes_is_zero(priv, (size_t)key_len) ||
        (prime_gt_3 && k93_vnc_bytes_is_one(priv, (size_t)key_len))) {
        priv[(size_t)key_len - 1u] = prime_gt_3 ? 2u : 1u;
    }

    uint8_t gen_be[2];
    k93_put_be16(gen_be, generator);

    rc = k93_vnc_ard_modexp(gen_be, 2u, priv, (size_t)key_len,
                            prime, (size_t)key_len, client_pub, (size_t)key_len);
    if (rc != K93_VNC_OK) {
        k93_vnc_set_err(c, "Apple ARD handshake failed: DH public key computation error");
        goto cleanup;
    }

    rc = k93_vnc_ard_modexp(peer_pub, (size_t)key_len, priv, (size_t)key_len,
                            prime, (size_t)key_len, shared_secret, (size_t)key_len);
    if (rc != K93_VNC_OK) {
        k93_vnc_set_err(c, "Apple ARD handshake failed: DH shared secret computation error");
        goto cleanup;
    }
    if (k93_vnc_bytes_is_zero(shared_secret, (size_t)key_len) ||
        k93_vnc_bytes_is_one(shared_secret, (size_t)key_len)) {
        k93_vnc_set_err(c, "Apple ARD handshake failed: weak DH shared secret");
        rc = K93_VNC_ERR_PROTOCOL;
        goto cleanup;
    }

    rc = k93_vnc_ard_encrypt_credentials(shared_secret, (size_t)key_len,
                                         c->cfg.username, c->cfg.password, encrypted);
    if (rc != K93_VNC_OK) {
        k93_vnc_set_err(c, "Apple ARD handshake failed: credential encryption error");
        goto cleanup;
    }

    memcpy(payload, encrypted, 128u);
    memcpy(payload + 128u, client_pub, (size_t)key_len);

    rc = k93_vnc_io_write_all(c, payload, 128u + (size_t)key_len);
    if (rc != K93_VNC_OK) {
        k93_vnc_set_err(c, "Apple ARD handshake failed: could not send encrypted credentials");
        goto cleanup;
    }

    /* Zero all secrets immediately before awaiting server SecurityResult */
    k93_vnc_secure_zero(priv, sizeof(priv));
    k93_vnc_secure_zero(shared_secret, sizeof(shared_secret));
    k93_vnc_secure_zero(encrypted, sizeof(encrypted));
    k93_vnc_secure_zero(payload, sizeof(payload));
    k93_vnc_secure_zero(peer_pub, sizeof(peer_pub));
    k93_vnc_secure_zero(prime, sizeof(prime));
    k93_vnc_secure_zero(prime_minus_1, sizeof(prime_minus_1));
    k93_vnc_secure_zero(client_pub, sizeof(client_pub));

    return k93_vnc_read_security_result(c, "Apple ARD authentication failed");

cleanup:
    k93_vnc_secure_zero(priv, sizeof(priv));
    k93_vnc_secure_zero(shared_secret, sizeof(shared_secret));
    k93_vnc_secure_zero(encrypted, sizeof(encrypted));
    k93_vnc_secure_zero(payload, sizeof(payload));
    k93_vnc_secure_zero(peer_pub, sizeof(peer_pub));
    k93_vnc_secure_zero(prime, sizeof(prime));
    k93_vnc_secure_zero(prime_minus_1, sizeof(prime_minus_1));
    k93_vnc_secure_zero(client_pub, sizeof(client_pub));
    return rc;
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
    k93_vnc_emit_stage(c, "Negotiating VeNCrypt TLS...");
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
        k93_vnc_emit_stage(c, "Upgrading connection to VeNCrypt TLS...");
        if (c->cfg.callbacks.on_tls_upgrade) {
            rc = c->cfg.callbacks.on_tls_upgrade(c, chosen, c->cfg.callbacks.user_ctx);
            if (rc != K93_VNC_OK) {
                k93_vnc_set_err(c, "Custom VeNCrypt TLS upgrade failed");
                return rc;
            }
            c->tls_active = true;
        } else {
            rc = k93_vnc_starttls(c, chosen);
            if (rc != K93_VNC_OK) {
                return rc;
            }
        }
    }

    switch (chosen) {
        case K93_VNC_VENCRYPT_TLS_NONE:
        case K93_VNC_VENCRYPT_X509_NONE:
            return k93_vnc_read_security_result(c, "VeNCrypt TLS auth failed");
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
                for (size_t i = 0u; i < take; i++) {
                    unsigned char ch = (unsigned char)c->last_error[i];
                    if (ch < 0x20u || ch > 0x7Eu) {
                        c->last_error[i] = ' ';
                    }
                }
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

    c->ard_generator = 0u;
    c->ard_key_len = 0u;
    c->srv_sec_count = (count <= 16u) ? count : 16u;
    if (c->srv_sec_count > 0u) {
        memcpy(c->srv_sec_types, types, (size_t)c->srv_sec_count);
    }

    bool has_none = false;
    bool has_vncauth = false;
    bool has_vencrypt = false;
    bool has_ard = false;
    for (uint8_t i = 0u; i < count; i++) {
        if (types[i] == K93_VNC_SEC_NONE) {
            has_none = true;
        } else if (types[i] == K93_VNC_SEC_VNCAUTH) {
            has_vncauth = true;
        } else if (types[i] == K93_VNC_SEC_VENCRYPT) {
            has_vencrypt = true;
        } else if (types[i] == K93_VNC_SEC_ARD) {
            has_ard = true;
        }
    }

    bool can_tls = (c->cfg.callbacks.on_tls_upgrade != NULL) || k93_tls_is_available();
    bool has_user = (c->cfg.username[0] != '\0');
    bool has_pass = (c->cfg.password[0] != '\0');
    bool has_pin = (c->cfg.pinned_cert_sha256_hex[0] != '\0');
    bool allow_ard = (!has_pin && (c->cfg.allow_plain_fallback || !c->cfg.prefer_tls));
    bool allow_plain = (!has_pin && c->cfg.allow_plain_fallback);

    uint8_t chosen = K93_VNC_SEC_INVALID;
    if (has_vencrypt && c->cfg.prefer_tls && can_tls) {
        chosen = K93_VNC_SEC_VENCRYPT;
    } else if (has_ard && has_user && allow_ard) {
        chosen = K93_VNC_SEC_ARD;
    } else if (has_ard && has_pass && !has_vncauth && allow_ard) {
        chosen = K93_VNC_SEC_ARD;
    } else if (has_vncauth && has_pass && allow_plain) {
        chosen = K93_VNC_SEC_VNCAUTH;
    } else if (has_none && allow_plain) {
        chosen = K93_VNC_SEC_NONE;
    } else if (has_ard && allow_ard) {
        chosen = K93_VNC_SEC_ARD;
    } else if (has_vncauth && allow_plain) {
        chosen = K93_VNC_SEC_VNCAUTH;
    } else if (has_vencrypt && (can_tls || allow_plain)) {
        chosen = K93_VNC_SEC_VENCRYPT;
    }

    if (chosen == K93_VNC_SEC_INVALID) {
        char errbuf[K93_DESK_STATUS_MSG_MAX];
        size_t pos = (size_t)snprintf(errbuf, sizeof(errbuf), "Unsupported security types: [");
        for (uint8_t i = 0u; i < count; i++) {
            char item[16];
            int ilen = snprintf(item, sizeof(item), "%s%u",
                                (i > 0u) ? ", " : "",
                                (unsigned int)types[i]);
            if (ilen <= 0) {
                break;
            }
            if (pos + (size_t)ilen + 6u >= sizeof(errbuf)) {
                pos += (size_t)snprintf(errbuf + pos, sizeof(errbuf) - pos, ", ...");
                break;
            }
            memcpy(errbuf + pos, item, (size_t)ilen);
            pos += (size_t)ilen;
            errbuf[pos] = '\0';
        }
        if (pos + 2u <= sizeof(errbuf)) {
            errbuf[pos++] = ']';
            errbuf[pos] = '\0';
        }
        k93_vnc_set_err(c, errbuf);
        return K93_VNC_ERR_UNSUPPORTED;
    }

    if (chosen == K93_VNC_SEC_ARD) {
        if (c->cfg.username[0] == '\0' && c->cfg.password[0] == '\0') {
            k93_vnc_set_err(c, "macOS Screen Sharing (ARD) requires a username and password.");
            return K93_VNC_ERR_CREDS_REQUIRED;
        }
        if (c->cfg.username[0] == '\0') {
            k93_vnc_set_err(c, "macOS Screen Sharing (ARD) requires a username.");
            return K93_VNC_ERR_CREDS_REQUIRED;
        }
        if (c->cfg.password[0] == '\0') {
            k93_vnc_set_err(c, "macOS Screen Sharing (ARD) requires a password.");
            return K93_VNC_ERR_CREDS_REQUIRED;
        }
    } else if (chosen == K93_VNC_SEC_VNCAUTH) {
        if (c->cfg.password[0] == '\0') {
            k93_vnc_set_err(c, "VNC server requires a password.");
            return K93_VNC_ERR_CREDS_REQUIRED;
        }
    }

    rc = k93_vnc_io_write_all(c, &chosen, 1u);
    if (rc != K93_VNC_OK) {
        return rc;
    }
    c->negotiated_sec = (uint32_t)chosen;

    if (chosen == K93_VNC_SEC_NONE) {
        k93_vnc_emit_stage(c, "Completing RFB handshake (None)...");
        if (c->rfb_major > 3 || (c->rfb_major == 3 && c->rfb_minor >= 8)) {
            return k93_vnc_read_security_result(c, "Auth failed");
        }
        return K93_VNC_OK;
    }
    if (chosen == K93_VNC_SEC_VNCAUTH) {
        return k93_vnc_do_vncauth(c);
    }
    if (chosen == K93_VNC_SEC_VENCRYPT) {
        return k93_vnc_do_vencrypt(c);
    }
    if (chosen == K93_VNC_SEC_ARD) {
        return k93_vnc_do_ard(c);
    }
    return K93_VNC_ERR_UNSUPPORTED;
}

static int k93_vnc_send_set_pixel_format_rgb565(K93VNCClient *c) {
    /* Little-endian 16-bit RGB565 matching GL_RGB + GL_UNSIGNED_SHORT_5_6_5 */
    uint8_t msg[20];
    memset(msg, 0, sizeof(msg));
    msg[0] = (uint8_t)K93_VNC_C2S_SET_PIXEL_FORMAT;
    msg[4] = 16u;  /* bits-per-pixel */
    msg[5] = 16u;  /* depth */
    msg[6] = 0u;   /* little-endian */
    msg[7] = 1u;   /* true-colour */
    k93_put_be16(msg + 8u, 31u);   /* red-max   (5 bits) */
    k93_put_be16(msg + 10u, 63u);  /* green-max (6 bits) */
    k93_put_be16(msg + 12u, 31u);  /* blue-max  (5 bits) */
    msg[14] = 11u; /* red-shift   (bits 15..11) */
    msg[15] = 5u;  /* green-shift (bits 10..5)  */
    msg[16] = 0u;  /* blue-shift  (bits 4..0)   */

    int rc = k93_vnc_io_write_all(c, msg, sizeof(msg));
    if (rc == K93_VNC_OK) {
        c->pf.bits_per_pixel = 16u;
        c->pf.depth = 16u;
        c->pf.big_endian_flag = 0u;
        c->pf.true_colour_flag = 1u;
        c->pf.red_max = 31u;
        c->pf.green_max = 63u;
        c->pf.blue_max = 31u;
        c->pf.red_shift = 11u;
        c->pf.green_shift = 5u;
        c->pf.blue_shift = 0u;
    }
    return rc;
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

static int k93_vnc_send_set_encodings_mode(K93VNCClient *c, bool want_lossless) {
    int32_t encs[14];
    size_t n = 0u;

    if (want_lossless) {
        /* Crisp 4:4:4 lossless priority: CopyRect -> ZRLE -> Hextile -> Zlib -> Tight(lossless) -> RRE -> Raw */
        encs[n++] = K93_VNC_ENC_COPYRECT;
        encs[n++] = K93_VNC_ENC_ZRLE;
        encs[n++] = K93_VNC_ENC_HEXTILE;
        encs[n++] = K93_VNC_ENC_ZLIB;
        encs[n++] = K93_VNC_ENC_TIGHT;
        encs[n++] = K93_VNC_ENC_RRE;
        encs[n++] = K93_VNC_ENC_RAW;
    } else {
        /* Fast Motion turbo priority: Tight(JPEG Q6, C1) -> ZRLE -> Hextile -> CopyRect -> Zlib -> RRE -> Raw */
        encs[n++] = K93_VNC_ENC_TIGHT;
        encs[n++] = K93_VNC_ENC_ZRLE;
        encs[n++] = K93_VNC_ENC_HEXTILE;
        encs[n++] = K93_VNC_ENC_COPYRECT;
        encs[n++] = K93_VNC_ENC_ZLIB;
        encs[n++] = K93_VNC_ENC_RRE;
        encs[n++] = K93_VNC_ENC_RAW;
    }
    encs[n++] = K93_VNC_ENC_EXTENDED_DESKTOP_SIZE;
    encs[n++] = K93_VNC_ENC_DESKTOP_SIZE;

    uint8_t cl = want_lossless
                     ? ((c->cfg.compress_level > 9u) ? 6u : (c->cfg.compress_level < 4u ? 6u : c->cfg.compress_level))
                     : ((c->cfg.compress_level > 9u) ? 1u : c->cfg.compress_level);
    encs[n++] = (int32_t)(K93_VNC_ENC_COMPRESS_LEVEL_0 + (int32_t)cl);

    if (!want_lossless) {
        uint8_t jq = (c->cfg.jpeg_quality > 9u) ? 6u : c->cfg.jpeg_quality;
        encs[n++] = (int32_t)(K93_VNC_ENC_JPEG_QUALITY_0 + (int32_t)jq);
    }

    uint8_t msg[4 + 14 * 4];
    msg[0] = (uint8_t)K93_VNC_C2S_SET_ENCODINGS;
    msg[1] = 0u;
    k93_put_be16(msg + 2u, (uint16_t)n);
    for (size_t i = 0u; i < n; i++) {
        k93_put_be32(msg + 4u + i * 4u, (uint32_t)encs[i]);
    }
    return k93_vnc_io_write_all(c, msg, 4u + n * 4u);
}

static int k93_vnc_apply_format_and_encodings(K93VNCClient *c, bool want_lossless) {
    K93DeskPixelFormat want_fmt = want_lossless ? K93_DESK_PIXFMT_RGBA8 : K93_DESK_PIXFMT_RGB565;
    int rc = k93_vnc_resize_fb_fmt(c, c->fb_width, c->fb_height, want_fmt);
    if (rc != K93_VNC_OK) {
        return rc;
    }
    rc = want_lossless ? k93_vnc_send_set_pixel_format_rgba32(c)
                       : k93_vnc_send_set_pixel_format_rgb565(c);
    if (rc != K93_VNC_OK) {
        return rc;
    }
    return k93_vnc_send_set_encodings_mode(c, want_lossless);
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
    {
        char stage_buf[K93_DESK_STATUS_MSG_MAX];
        snprintf(stage_buf, sizeof(stage_buf), "RFB %d.%d handshake...", maj, min);
        k93_vnc_emit_stage(c, stage_buf);
    }
    c->srv_rfb_major = maj;
    c->srv_rfb_minor = min;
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

    c->is_macos_server = c->cfg.is_macos_host ||
                         (maj == 3 && min == 889) ||
                         (c->negotiated_sec == K93_VNC_SEC_ARD);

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
    size_t read_name = (name_len < sizeof(c->desktop_name) - 1u)
                           ? (size_t)name_len
                           : (sizeof(c->desktop_name) - 1u);
    size_t copy_name = read_name;
    if (read_name > 0u) {
        rc = k93_vnc_io_read_exact(c, c->desktop_name, read_name);
        if (rc != K93_VNC_OK) {
            return rc;
        }
        /* If truncated mid-UTF-8 codepoint, drop the incomplete trailing sequence. */
        if (name_len > read_name) {
            size_t tail = copy_name;
            size_t cont = 0u;
            while (tail > 0u && cont < 3u &&
                   ((unsigned char)c->desktop_name[tail - 1u] & 0xC0u) == 0x80u) {
                tail--;
                cont++;
            }
            if (tail > 0u) {
                unsigned char lead = (unsigned char)c->desktop_name[tail - 1u];
                size_t expected = 1u;
                if ((lead & 0xE0u) == 0xC0u) {
                    expected = 2u;
                } else if ((lead & 0xF0u) == 0xE0u) {
                    expected = 3u;
                } else if ((lead & 0xF8u) == 0xF0u) {
                    expected = 4u;
                }
                if (expected > 1u && (cont + 1u) < expected) {
                    copy_name = tail - 1u;
                }
            }
        }
        for (size_t i = 0u; i < copy_name; i++) {
            unsigned char ch = (unsigned char)c->desktop_name[i];
            if (ch < 0x20u || ch == 0x7Fu) {
                c->desktop_name[i] = ' ';
            }
        }
    }
    c->desktop_name[copy_name] = '\0';
    if (name_len > read_name) {
        rc = k93_vnc_io_skip_exact(c, (size_t)name_len - read_name);
        if (rc != K93_VNC_OK) {
            return rc;
        }
    }

    c->still_refined = false;
    c->awaiting_still_frame = false;
    c->need_fast_return = false;
    c->rapid_frame_streak = 0u;

    bool init_lossless = c->cfg.lossless_444;
    rc = k93_vnc_resize_fb_fmt(c, fb_w, fb_h,
                               init_lossless ? K93_DESK_PIXFMT_RGBA8 : K93_DESK_PIXFMT_RGB565);
    if (rc != K93_VNC_OK) {
        return rc;
    }

    rc = init_lossless ? k93_vnc_send_set_pixel_format_rgba32(c)
                       : k93_vnc_send_set_pixel_format_rgb565(c);
    if (rc != K93_VNC_OK) {
        return rc;
    }

    rc = k93_vnc_send_set_encodings_mode(c, init_lossless);
    if (rc != K93_VNC_OK) {
        return rc;
    }

    {
        char stage_buf[K93_DESK_STATUS_MSG_MAX];
        snprintf(stage_buf, sizeof(stage_buf), "Receiving initial %ux%u %s framebuffer...",
                 (unsigned int)c->fb_width,
                 (unsigned int)c->fb_height,
                 init_lossless ? "4:4:4" : "RGB565");
        k93_vnc_emit_stage(c, stage_buf);
    }

    c->connected = true;
    c->connect_start_us = k93_vnc_now_us();
    c->last_fps_us = c->connect_start_us;
    c->last_activity_us = c->connect_start_us;
    c->last_frame_us = c->connect_start_us;
    c->window_bytes_start = c->bytes_received;
    c->awaiting_req_response = false;
    c->awaiting_non_inc_response = false;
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
    uint8_t wire_bpp = k93_vnc_bpp_bytes(&c->pf);
    uint8_t fb_bpp = c->fb_bpp;
    size_t row_in_bytes = (size_t)rw * (size_t)wire_bpp;
    size_t fb_stride = (size_t)c->fb_width * (size_t)fb_bpp;

    /* Zero-copy fast path when server wire pixels already match native LE RGB565 */
    if (fb_bpp == 2u && k93_vnc_is_native_rgb565_pf(&c->pf)) {
        for (uint16_t y = 0u; y < rh; y++) {
            uint8_t *dst = c->fb_buf + (size_t)(ry + y) * fb_stride + (size_t)rx * 2u;
            int rc = k93_vnc_io_read_exact(c, dst, row_in_bytes);
            if (rc != K93_VNC_OK) {
                return rc;
            }
        }
        k93_vnc_emit_dirty_rect(c, rx, ry, rw, rh);
        return K93_VNC_OK;
    }

    uint8_t row_buf[K93_VNC_MAX_FB_WIDTH * 4u];
    if (row_in_bytes > sizeof(row_buf)) {
        return K93_VNC_ERR_BOUNDS;
    }

    for (uint16_t y = 0u; y < rh; y++) {
        int rc = k93_vnc_io_read_exact(c, row_buf, row_in_bytes);
        if (rc != K93_VNC_OK) {
            return rc;
        }
        uint8_t *dst = c->fb_buf + (size_t)(ry + y) * fb_stride + (size_t)rx * (size_t)fb_bpp;
        k93_vnc_convert_row_to_fb(row_buf, rw, &c->pf, fb_bpp, dst);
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

    size_t bpp = (size_t)c->fb_bpp;
    size_t fb_stride = (size_t)c->fb_width * bpp;
    size_t row_bytes = (size_t)rw * bpp;
    if (ry <= sy) {
        for (uint16_t y = 0u; y < rh; y++) {
            uint8_t *dst = c->fb_buf + (size_t)(ry + y) * fb_stride + (size_t)rx * bpp;
            const uint8_t *src = c->fb_buf + (size_t)(sy + y) * fb_stride + (size_t)sx * bpp;
            memmove(dst, src, row_bytes);
        }
    } else {
        for (uint16_t y = rh; y > 0u; y--) {
            uint16_t row = (uint16_t)(y - 1u);
            uint8_t *dst = c->fb_buf + (size_t)(ry + row) * fb_stride + (size_t)rx * bpp;
            const uint8_t *src = c->fb_buf + (size_t)(sy + row) * fb_stride + (size_t)sx * bpp;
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
    uint8_t fb_px[4];
    rc = k93_vnc_io_read_exact(c, px_raw, bpp);
    if (rc != K93_VNC_OK) {
        return rc;
    }
    k93_vnc_convert_pixel_to_fb(px_raw, &c->pf, c->fb_bpp, fb_px);
    k93_vnc_fill_rect_fb(c, rx, ry, rw, rh, fb_px);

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
        k93_vnc_convert_pixel_to_fb(px_raw, &c->pf, c->fb_bpp, fb_px);
        k93_vnc_fill_rect_fb(c, (uint16_t)(rx + sx), (uint16_t)(ry + sy), sw, sh, fb_px);
    }

    k93_vnc_emit_dirty_rect(c, rx, ry, rw, rh);
    return K93_VNC_OK;
}

/* RFC 6143 Section 7.7.4 Hextile decoder (16x16 tiles, dual RGB565 / RGBA8) */
static int k93_vnc_decode_hextile(K93VNCClient *c,
                                  uint16_t rx,
                                  uint16_t ry,
                                  uint16_t rw,
                                  uint16_t rh) {
    if (!k93_vnc_rect_in_bounds(c, rx, ry, rw, rh)) {
        return K93_VNC_ERR_BOUNDS;
    }

    uint8_t wire_bpp = k93_vnc_bpp_bytes(&c->pf);
    uint8_t fb_bpp = c->fb_bpp;
    size_t fb_stride = (size_t)c->fb_width * (size_t)fb_bpp;
    uint8_t bg_fb[4] = { 0u, 0u, 0u, 0xFFu };
    uint8_t fg_fb[4] = { 0u, 0u, 0u, 0xFFu };
    uint8_t tile_raw[16u * 16u * 4u];

    for (uint32_t ty = 0u; ty < (uint32_t)rh; ty += 16u) {
        uint32_t rem_y = (uint32_t)rh - ty;
        uint16_t th = (uint16_t)((rem_y > 16u) ? 16u : rem_y);
        for (uint32_t tx = 0u; tx < (uint32_t)rw; tx += 16u) {
            uint32_t rem_x = (uint32_t)rw - tx;
            uint16_t tw = (uint16_t)((rem_x > 16u) ? 16u : rem_x);

            uint8_t subenc = 0u;
            int rc = k93_vnc_io_read_exact(c, &subenc, 1u);
            if (rc != K93_VNC_OK) {
                return rc;
            }

            if ((subenc & 0x01u) != 0u) {
                /* Raw tile: ignore all other subencoding bits */
                size_t raw_bytes = (size_t)tw * (size_t)th * (size_t)wire_bpp;
                if (raw_bytes > sizeof(tile_raw)) {
                    return K93_VNC_ERR_BOUNDS;
                }
                rc = k93_vnc_io_read_exact(c, tile_raw, raw_bytes);
                if (rc != K93_VNC_OK) {
                    return rc;
                }
                for (uint16_t y = 0u; y < th; y++) {
                    uint8_t *dst = c->fb_buf + (size_t)(ry + ty + y) * fb_stride +
                                   (size_t)(rx + tx) * (size_t)fb_bpp;
                    const uint8_t *src_row = tile_raw + (size_t)y * (size_t)tw * (size_t)wire_bpp;
                    k93_vnc_convert_row_to_fb(src_row, tw, &c->pf, fb_bpp, dst);
                }
                continue;
            }

            if ((subenc & 0x02u) != 0u) {
                /* BackgroundSpecified */
                uint8_t px_raw[4] = { 0u, 0u, 0u, 0u };
                rc = k93_vnc_io_read_exact(c, px_raw, wire_bpp);
                if (rc != K93_VNC_OK) {
                    return rc;
                }
                k93_vnc_convert_pixel_to_fb(px_raw, &c->pf, fb_bpp, bg_fb);
            }

            k93_vnc_fill_rect_fb(c, (uint16_t)(rx + tx), (uint16_t)(ry + ty), tw, th, bg_fb);

            if ((subenc & 0x04u) != 0u) {
                /* ForegroundSpecified */
                uint8_t px_raw[4] = { 0u, 0u, 0u, 0u };
                rc = k93_vnc_io_read_exact(c, px_raw, wire_bpp);
                if (rc != K93_VNC_OK) {
                    return rc;
                }
                k93_vnc_convert_pixel_to_fb(px_raw, &c->pf, fb_bpp, fg_fb);
            }

            if ((subenc & 0x08u) != 0u) {
                /* AnySubrects */
                uint8_t num_sub = 0u;
                rc = k93_vnc_io_read_exact(c, &num_sub, 1u);
                if (rc != K93_VNC_OK) {
                    return rc;
                }
                bool coloured = ((subenc & 0x10u) != 0u);
                for (uint16_t s = 0u; s < (uint16_t)num_sub; s++) {
                    uint8_t sr_fb[4];
                    if (coloured) {
                        uint8_t px_raw[4] = { 0u, 0u, 0u, 0u };
                        rc = k93_vnc_io_read_exact(c, px_raw, wire_bpp);
                        if (rc != K93_VNC_OK) {
                            return rc;
                        }
                        k93_vnc_convert_pixel_to_fb(px_raw, &c->pf, fb_bpp, sr_fb);
                    } else {
                        memcpy(sr_fb, fg_fb, 4u);
                    }
                    uint8_t xywh[2];
                    rc = k93_vnc_io_read_exact(c, xywh, 2u);
                    if (rc != K93_VNC_OK) {
                        return rc;
                    }
                    uint16_t sx = (uint16_t)((xywh[0] >> 4) & 0x0Fu);
                    uint16_t sy = (uint16_t)(xywh[0] & 0x0Fu);
                    uint16_t sw = (uint16_t)(((xywh[1] >> 4) & 0x0Fu) + 1u);
                    uint16_t sh = (uint16_t)((xywh[1] & 0x0Fu) + 1u);
                    if ((uint32_t)sx + (uint32_t)sw > (uint32_t)tw ||
                        (uint32_t)sy + (uint32_t)sh > (uint32_t)th) {
                        k93_vnc_set_err(c, "Hextile subrectangle exceeds tile bounds");
                        return K93_VNC_ERR_BOUNDS;
                    }
                    k93_vnc_fill_rect_fb(c,
                                         (uint16_t)(rx + tx + sx),
                                         (uint16_t)(ry + ty + sy),
                                         sw,
                                         sh,
                                         sr_fb);
                }
            }
        }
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

    uint8_t wire_bpp = k93_vnc_bpp_bytes(&c->pf);
    uint8_t fb_bpp = c->fb_bpp;
    size_t row_in_bytes = (size_t)rw * (size_t)wire_bpp;
    uint8_t row_buf[K93_VNC_MAX_FB_WIDTH * 4u];
    if (row_in_bytes > sizeof(row_buf)) {
        return K93_VNC_ERR_BOUNDS;
    }

    K93VNCZlibPuller zp;
    k93_vnc_zpull_init(&zp, c, &c->z_zlib, (size_t)zlen);

    size_t fb_stride = (size_t)c->fb_width * (size_t)fb_bpp;
    bool direct_565 = (fb_bpp == 2u && k93_vnc_is_native_rgb565_pf(&c->pf));
    for (uint16_t y = 0u; y < rh; y++) {
        uint8_t *dst = c->fb_buf + (size_t)(ry + y) * fb_stride + (size_t)rx * (size_t)fb_bpp;
        if (direct_565) {
            rc = k93_vnc_zpull_read(&zp, dst, row_in_bytes);
            if (rc != K93_VNC_OK) {
                return rc;
            }
        } else {
            rc = k93_vnc_zpull_read(&zp, row_buf, row_in_bytes);
            if (rc != K93_VNC_OK) {
                return rc;
            }
            k93_vnc_convert_row_to_fb(row_buf, rw, &c->pf, fb_bpp, dst);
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

static int k93_vnc_zrle_read_cpixel_fb(K93VNCZlibPuller *zp,
                                       const K93VNCPixelFormat *pf,
                                       uint8_t cpix_len,
                                       bool shift_high,
                                       uint8_t fb_bpp,
                                       uint8_t out_fb[4]) {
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
        k93_vnc_convert_pixel_to_fb(expanded, pf, fb_bpp, out_fb);
        return K93_VNC_OK;
    }
    k93_vnc_convert_pixel_to_fb(raw, pf, fb_bpp, out_fb);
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

    uint8_t fb_bpp = c->fb_bpp;
    size_t fb_stride = (size_t)c->fb_width * (size_t)fb_bpp;
    bool direct_raw_565 = (fb_bpp == 2u && cpix_len == 2u && k93_vnc_is_native_rgb565_pf(&c->pf));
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
                if (direct_raw_565) {
                    size_t row_bytes = (size_t)tw * 2u;
                    for (uint16_t y = 0u; y < th; y++) {
                        uint8_t *dst = c->fb_buf + (size_t)(ry + ty + y) * fb_stride +
                                       (size_t)(rx + tx) * 2u;
                        rc = k93_vnc_zpull_read(&zp, dst, row_bytes);
                        if (rc != K93_VNC_OK) {
                            return rc;
                        }
                    }
                } else {
                    for (uint16_t y = 0u; y < th; y++) {
                        uint8_t *dst = c->fb_buf + (size_t)(ry + ty + y) * fb_stride +
                                       (size_t)(rx + tx) * (size_t)fb_bpp;
                        for (uint16_t x = 0u; x < tw; x++) {
                            uint8_t fb_px[4];
                            rc = k93_vnc_zrle_read_cpixel_fb(&zp, &c->pf, cpix_len, shift_high,
                                                             fb_bpp, fb_px);
                            if (rc != K93_VNC_OK) {
                                return rc;
                            }
                            memcpy(dst + (size_t)x * (size_t)fb_bpp, fb_px, (size_t)fb_bpp);
                        }
                    }
                }
            } else if (subenc == 1u) {
                /* Solid tile */
                uint8_t fb_px[4];
                rc = k93_vnc_zrle_read_cpixel_fb(&zp, &c->pf, cpix_len, shift_high, fb_bpp, fb_px);
                if (rc != K93_VNC_OK) {
                    return rc;
                }
                k93_vnc_fill_rect_fb(c, (uint16_t)(rx + tx), (uint16_t)(ry + ty), tw, th, fb_px);
            } else if (subenc >= 2u && subenc <= 16u) {
                /* Packed palette tile */
                uint8_t pal_size = subenc;
                for (uint8_t i = 0u; i < pal_size; i++) {
                    rc = k93_vnc_zrle_read_cpixel_fb(&zp, &c->pf, cpix_len, shift_high, fb_bpp, palette[i]);
                    if (rc != K93_VNC_OK) {
                        return rc;
                    }
                }
                uint8_t bpp_idx = (pal_size == 2u) ? 1u : ((pal_size <= 4u) ? 2u : 4u);
                uint8_t mask = (uint8_t)((1u << bpp_idx) - 1u);
                for (uint16_t y = 0u; y < th; y++) {
                    uint8_t *dst = c->fb_buf + (size_t)(ry + ty + y) * fb_stride +
                                   (size_t)(rx + tx) * (size_t)fb_bpp;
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
                        memcpy(dst + (size_t)x * (size_t)fb_bpp, palette[idx], (size_t)fb_bpp);
                    }
                }
            } else if (subenc == 128u) {
                /* Plain RLE tile (division-free ARMv7 inner loop) */
                uint32_t written = 0u;
                uint16_t px = 0u;
                uint16_t py = 0u;
                while (written < tile_px) {
                    uint8_t fb_px[4];
                    rc = k93_vnc_zrle_read_cpixel_fb(&zp, &c->pf, cpix_len, shift_high, fb_bpp, fb_px);
                    if (rc != K93_VNC_OK) {
                        return rc;
                    }
                    uint32_t run = 0u;
                    rc = k93_vnc_zrle_read_run_len(&zp, tile_px - written, &run);
                    if (rc != K93_VNC_OK) {
                        return rc;
                    }
                    uint32_t rem = run;
                    while (rem > 0u) {
                        uint16_t avail = (uint16_t)(tw - px);
                        uint32_t take = (rem < (uint32_t)avail) ? rem : (uint32_t)avail;
                        uint8_t *dst = c->fb_buf + (size_t)(ry + ty + py) * fb_stride +
                                       (size_t)(rx + tx + px) * (size_t)fb_bpp;
                        if (fb_bpp == 2u) {
                            for (uint32_t k = 0u; k < take; k++) {
                                dst[k * 2u + 0u] = fb_px[0];
                                dst[k * 2u + 1u] = fb_px[1];
                            }
                        } else {
                            for (uint32_t k = 0u; k < take; k++) {
                                memcpy(dst + k * 4u, fb_px, 4u);
                            }
                        }
                        px = (uint16_t)(px + (uint16_t)take);
                        if (px >= tw) {
                            px = 0u;
                            py++;
                        }
                        rem -= take;
                    }
                    written += run;
                }
            } else if (subenc >= 130u) {
                /* Palette RLE tile (division-free ARMv7 inner loop) */
                uint8_t pal_size = (uint8_t)(subenc - 128u);
                for (uint8_t i = 0u; i < pal_size; i++) {
                    rc = k93_vnc_zrle_read_cpixel_fb(&zp, &c->pf, cpix_len, shift_high, fb_bpp, palette[i]);
                    if (rc != K93_VNC_OK) {
                        return rc;
                    }
                }
                uint32_t written = 0u;
                uint16_t px = 0u;
                uint16_t py = 0u;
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
                    const uint8_t *col = palette[p_idx];
                    uint32_t rem = run;
                    while (rem > 0u) {
                        uint16_t avail = (uint16_t)(tw - px);
                        uint32_t take = (rem < (uint32_t)avail) ? rem : (uint32_t)avail;
                        uint8_t *dst = c->fb_buf + (size_t)(ry + ty + py) * fb_stride +
                                       (size_t)(rx + tx + px) * (size_t)fb_bpp;
                        if (fb_bpp == 2u) {
                            for (uint32_t k = 0u; k < take; k++) {
                                dst[k * 2u + 0u] = col[0];
                                dst[k * 2u + 1u] = col[1];
                            }
                        } else {
                            for (uint32_t k = 0u; k < take; k++) {
                                memcpy(dst + k * 4u, col, 4u);
                            }
                        }
                        px = (uint16_t)(px + (uint16_t)take);
                        if (px >= tw) {
                            px = 0u;
                            py++;
                        }
                        rem -= take;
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

static void k93_vnc_tight_tpixel_to_fb(const uint8_t *tp,
                                       const K93VNCPixelFormat *pf,
                                       bool rgb24,
                                       uint8_t fb_bpp,
                                       uint8_t out_fb[4]) {
    if (rgb24) {
        if (fb_bpp == 2u) {
            uint16_t v = k93_vnc_rgba_to_rgb565(tp[0], tp[1], tp[2]);
            k93_put_le16(out_fb, v);
            out_fb[2] = 0u;
            out_fb[3] = 0u;
        } else {
            out_fb[0] = tp[0];
            out_fb[1] = tp[1];
            out_fb[2] = tp[2];
            out_fb[3] = 0xFFu;
        }
        return;
    }
    k93_vnc_convert_pixel_to_fb(tp, pf, fb_bpp, out_fb);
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
    uint8_t fb_bpp = c->fb_bpp;
    uint8_t mode = (uint8_t)(comp_ctl >> 4);

    if (mode == 0x08u) {
        /* Tight Fill (Solid) */
        uint8_t tp[4];
        uint8_t fb_px[4];
        rc = k93_vnc_io_read_exact(c, tp, tpix_len);
        if (rc != K93_VNC_OK) {
            return rc;
        }
        k93_vnc_tight_tpixel_to_fb(tp, &c->pf, rgb24, fb_bpp, fb_px);
        k93_vnc_fill_rect_fb(c, rx, ry, rw, rh, fb_px);
        k93_vnc_emit_dirty_rect(c, rx, ry, rw, rh);
        return K93_VNC_OK;
    }

    if (mode == 0x09u) {
        /* Tight JPEG (reusable scratch buffers -> zero steady-state malloc/free) */
        size_t jlen = 0u;
        rc = k93_vnc_read_tight_compact_len(c, &jlen);
        if (rc != K93_VNC_OK) {
            return rc;
        }
        if (jlen == 0u || jlen > K93_VNC_MAX_JPEG_BYTES) {
            return K93_VNC_ERR_BOUNDS;
        }

        uint8_t *jbuf = NULL;
        bool temp_jbuf = false;
        if (jlen <= K93_VNC_JPEG_SCRATCH_KEEP_CAP) {
            if (jlen > c->jpeg_buf_cap) {
                uint8_t *grown = (uint8_t *)realloc(c->jpeg_buf, jlen);
                if (!grown) {
                    return K93_VNC_ERR_OOM;
                }
                c->jpeg_buf = grown;
                c->jpeg_buf_cap = jlen;
            }
            jbuf = c->jpeg_buf;
        } else {
            jbuf = (uint8_t *)malloc(jlen);
            if (!jbuf) {
                return K93_VNC_ERR_OOM;
            }
            temp_jbuf = true;
        }

        rc = k93_vnc_io_read_exact(c, jbuf, jlen);
        if (rc != K93_VNC_OK) {
            if (temp_jbuf) {
                free(jbuf);
            }
            return rc;
        }

        if (!c->cfg.callbacks.on_decode_jpeg) {
            if (temp_jbuf) {
                free(jbuf);
            }
            return K93_VNC_ERR_JPEG;
        }

        int jrc = -1;
        if (fb_bpp == 4u) {
            size_t fb_stride = (size_t)c->fb_width * 4u;
            uint8_t *origin = c->fb_buf + (size_t)ry * fb_stride + (size_t)rx * 4u;
            jrc = c->cfg.callbacks.on_decode_jpeg(jbuf, jlen, rw, rh, origin, fb_stride,
                                                  c->cfg.callbacks.user_ctx);
        } else {
            /* Decode JPEG to reusable RGBA8888 scratch then pack tightly into RGB565 fb */
            size_t rgba_stride = (size_t)rw * 4u;
            size_t rgba_need = 0u;
            if (k93_vnc_mul_overflow_size(rgba_stride, (size_t)rh, &rgba_need)) {
                if (temp_jbuf) {
                    free(jbuf);
                }
                return K93_VNC_ERR_BOUNDS;
            }
            uint8_t *rgba_tmp = NULL;
            bool temp_rgba = false;
            if (rgba_need <= K93_VNC_JPEG_SCRATCH_KEEP_CAP) {
                if (rgba_need > c->jpeg_rgba_cap) {
                    uint8_t *grown = (uint8_t *)realloc(c->jpeg_rgba_buf, rgba_need);
                    if (!grown) {
                        if (temp_jbuf) {
                            free(jbuf);
                        }
                        return K93_VNC_ERR_OOM;
                    }
                    c->jpeg_rgba_buf = grown;
                    c->jpeg_rgba_cap = rgba_need;
                }
                rgba_tmp = c->jpeg_rgba_buf;
            } else {
                rgba_tmp = (uint8_t *)malloc(rgba_need);
                if (!rgba_tmp) {
                    if (temp_jbuf) {
                        free(jbuf);
                    }
                    return K93_VNC_ERR_OOM;
                }
                temp_rgba = true;
            }

            jrc = c->cfg.callbacks.on_decode_jpeg(jbuf, jlen, rw, rh, rgba_tmp, rgba_stride,
                                                  c->cfg.callbacks.user_ctx);
            if (jrc == 0) {
                size_t fb_stride = (size_t)c->fb_width * 2u;
                for (uint16_t y = 0u; y < rh; y++) {
                    const uint8_t *src_row = rgba_tmp + (size_t)y * rgba_stride;
                    uint8_t *dst_row = c->fb_buf + (size_t)(ry + y) * fb_stride + (size_t)rx * 2u;
                    for (uint16_t x = 0u; x < rw; x++) {
                        const uint8_t *s = src_row + (size_t)x * 4u;
                        uint16_t v565 = k93_vnc_rgba_to_rgb565(s[0], s[1], s[2]);
                        k93_put_le16(dst_row + (size_t)x * 2u, v565);
                    }
                }
            }
            if (temp_rgba) {
                free(rgba_tmp);
            }
        }

        if (temp_jbuf) {
            free(jbuf);
        }
        if (jrc != 0) {
            return K93_VNC_ERR_JPEG;
        }
        k93_vnc_emit_dirty_rect(c, rx, ry, rw, rh);
        return K93_VNC_OK;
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
            k93_vnc_tight_tpixel_to_fb(tp, &c->pf, rgb24, fb_bpp, palette[i]);
        }
        size_t row_bytes = (num_colors <= 2u) ? (((size_t)rw + 7u) / 8u) : (size_t)rw;
        if (k93_vnc_mul_overflow_size(row_bytes, (size_t)rh, &uncomp_len)) {
            return K93_VNC_ERR_BOUNDS;
        }
    } else if (filter_id == 2u) {
        /* Gradient filter (24-bit RGB24 or 16-bit true-colour differential predictor) */
        bool grad16 = (!rgb24 && c->pf.bits_per_pixel == 16u && c->pf.true_colour_flag != 0u &&
                       c->pf.red_max > 0u && c->pf.green_max > 0u && c->pf.blue_max > 0u);
        if (!rgb24 && !grad16) {
            return K93_VNC_ERR_UNSUPPORTED;
        }
        size_t npx = (size_t)rw * (size_t)rh;
        if (k93_vnc_mul_overflow_size(npx, (size_t)tpix_len, &uncomp_len)) {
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

    size_t fb_stride = (size_t)c->fb_width * (size_t)fb_bpp;

    if (filter_id == 0u) {
        size_t row_in_bytes = (size_t)rw * (size_t)tpix_len;
        bool direct_565 = (fb_bpp == 2u && !rgb24 && k93_vnc_is_native_rgb565_pf(&c->pf));
        if (direct_565) {
            for (uint16_t y = 0u; y < rh; y++) {
                uint8_t *dst = c->fb_buf + (size_t)(ry + y) * fb_stride + (size_t)rx * 2u;
                rc = k93_vnc_tight_src_read(&ts, dst, row_in_bytes);
                if (rc != K93_VNC_OK) {
                    return rc;
                }
            }
        } else {
            uint8_t row_buf[K93_VNC_MAX_FB_WIDTH * 4u];
            if (row_in_bytes > sizeof(row_buf)) {
                return K93_VNC_ERR_BOUNDS;
            }
            for (uint16_t y = 0u; y < rh; y++) {
                rc = k93_vnc_tight_src_read(&ts, row_buf, row_in_bytes);
                if (rc != K93_VNC_OK) {
                    return rc;
                }
                uint8_t *dst = c->fb_buf + (size_t)(ry + y) * fb_stride + (size_t)rx * (size_t)fb_bpp;
                for (uint16_t x = 0u; x < rw; x++) {
                    uint8_t fb_px[4];
                    k93_vnc_tight_tpixel_to_fb(row_buf + (size_t)x * tpix_len,
                                               &c->pf, rgb24, fb_bpp, fb_px);
                    memcpy(dst + (size_t)x * (size_t)fb_bpp, fb_px, (size_t)fb_bpp);
                }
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
                uint8_t *dst = c->fb_buf + (size_t)(ry + y) * fb_stride + (size_t)rx * (size_t)fb_bpp;
                for (uint16_t x = 0u; x < rw; x++) {
                    uint8_t bit = (uint8_t)((row_idx[x >> 3] >> (7u - (x & 7u))) & 1u);
                    if (bit >= num_colors) {
                        return K93_VNC_ERR_BOUNDS;
                    }
                    memcpy(dst + (size_t)x * (size_t)fb_bpp, palette[bit], (size_t)fb_bpp);
                }
            }
        } else {
            for (uint16_t y = 0u; y < rh; y++) {
                rc = k93_vnc_tight_src_read(&ts, row_idx, (size_t)rw);
                if (rc != K93_VNC_OK) {
                    return rc;
                }
                uint8_t *dst = c->fb_buf + (size_t)(ry + y) * fb_stride + (size_t)rx * (size_t)fb_bpp;
                for (uint16_t x = 0u; x < rw; x++) {
                    uint8_t idx = row_idx[x];
                    if (idx >= num_colors) {
                        return K93_VNC_ERR_BOUNDS;
                    }
                    memcpy(dst + (size_t)x * (size_t)fb_bpp, palette[idx], (size_t)fb_bpp);
                }
            }
        }
    } else if (rgb24) {
        /* Gradient filter (24-bit RGB24) */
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
            uint8_t *dst = c->fb_buf + (size_t)(ry + y) * fb_stride + (size_t)rx * (size_t)fb_bpp;
            for (uint16_t x = 0u; x < rw; x++) {
                uint8_t rgb[3];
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
                    rgb[ch] = val;
                }
                if (fb_bpp == 2u) {
                    k93_put_le16(dst + (size_t)x * 2u, k93_vnc_rgba_to_rgb565(rgb[0], rgb[1], rgb[2]));
                } else {
                    dst[(size_t)x * 4u + 0u] = rgb[0];
                    dst[(size_t)x * 4u + 1u] = rgb[1];
                    dst[(size_t)x * 4u + 2u] = rgb[2];
                    dst[(size_t)x * 4u + 3u] = 0xFFu;
                }
            }
            memcpy(prev_row, cur_row, row_bytes);
        }
    } else {
        /* Gradient filter (16-bit true-colour) */
        uint16_t prev_row[K93_VNC_MAX_FB_WIDTH * 3u];
        uint16_t cur_row[K93_VNC_MAX_FB_WIDTH * 3u];
        uint8_t diff_row[K93_VNC_MAX_FB_WIDTH * 2u];
        size_t row_bytes = (size_t)rw * 2u;
        memset(prev_row, 0, (size_t)rw * 3u * sizeof(uint16_t));
        uint16_t cmax[3] = { c->pf.red_max, c->pf.green_max, c->pf.blue_max };
        uint8_t cshift[3] = { c->pf.red_shift, c->pf.green_shift, c->pf.blue_shift };
        bool direct_565 = (fb_bpp == 2u && k93_vnc_is_native_rgb565_pf(&c->pf));

        for (uint16_t y = 0u; y < rh; y++) {
            rc = k93_vnc_tight_src_read(&ts, diff_row, row_bytes);
            if (rc != K93_VNC_OK) {
                return rc;
            }
            uint8_t *dst = c->fb_buf + (size_t)(ry + y) * fb_stride + (size_t)rx * (size_t)fb_bpp;
            for (uint16_t x = 0u; x < rw; x++) {
                uint16_t raw = c->pf.big_endian_flag
                                   ? k93_be16(diff_row + (size_t)x * 2u)
                                   : k93_le16(diff_row + (size_t)x * 2u);
                uint16_t comp[3];
                for (int ch = 0; ch < 3; ch++) {
                    int left = (x > 0u) ? (int)cur_row[(size_t)(x - 1u) * 3u + (size_t)ch] : 0;
                    int top = (y > 0u) ? (int)prev_row[(size_t)x * 3u + (size_t)ch] : 0;
                    int tl = (x > 0u && y > 0u)
                                 ? (int)prev_row[(size_t)(x - 1u) * 3u + (size_t)ch]
                                 : 0;
                    int est = left + top - tl;
                    if (est < 0) {
                        est = 0;
                    } else if (est > (int)cmax[ch]) {
                        est = (int)cmax[ch];
                    }
                    uint16_t diff = (uint16_t)((raw >> cshift[ch]) & cmax[ch]);
                    uint16_t val = (uint16_t)(((uint32_t)est + (uint32_t)diff) & (uint32_t)cmax[ch]);
                    cur_row[(size_t)x * 3u + (size_t)ch] = val;
                    comp[ch] = val;
                }
                if (direct_565) {
                    uint16_t packed = (uint16_t)((comp[0] << 11) | (comp[1] << 5) | comp[2]);
                    k93_put_le16(dst + (size_t)x * 2u, packed);
                } else {
                    uint8_t r8 = k93_vnc_scale_channel(comp[0], cmax[0]);
                    uint8_t g8 = k93_vnc_scale_channel(comp[1], cmax[1]);
                    uint8_t b8 = k93_vnc_scale_channel(comp[2], cmax[2]);
                    if (fb_bpp == 2u) {
                        k93_put_le16(dst + (size_t)x * 2u, k93_vnc_rgba_to_rgb565(r8, g8, b8));
                    } else {
                        dst[(size_t)x * 4u + 0u] = r8;
                        dst[(size_t)x * 4u + 1u] = g8;
                        dst[(size_t)x * 4u + 2u] = b8;
                        dst[(size_t)x * 4u + 3u] = 0xFFu;
                    }
                }
            }
            memcpy(prev_row, cur_row, (size_t)rw * 3u * sizeof(uint16_t));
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
    uint64_t arrival_us = k93_vnc_now_us();
    if (c->awaiting_req_response && c->last_req_sent_us > 0u && arrival_us >= c->last_req_sent_us) {
        double sample_ms = (double)(arrival_us - c->last_req_sent_us) / 1000.0;
        if (!c->last_req_incremental || sample_ms <= 500.0) {
            if (sample_ms < 0.05) {
                sample_ms = 0.05;
            } else if (sample_ms > 5000.0) {
                sample_ms = 5000.0;
            }
            if (!c->has_rtt_sample) {
                c->rtt_ms_ema = (float)sample_ms;
                c->has_rtt_sample = true;
            } else {
                c->rtt_ms_ema = 0.75f * c->rtt_ms_ema + 0.25f * (float)sample_ms;
            }
        }
        c->awaiting_req_response = false;
        c->awaiting_non_inc_response = false;
    }

    uint8_t hdr[3];
    int rc = k93_vnc_io_read_exact(c, hdr, 3u);
    if (rc != K93_VNC_OK) {
        return rc;
    }
    uint16_t num_rects = k93_be16(hdr + 1u);
    uint64_t decode_start_us = k93_vnc_now_us();
    uint32_t pixel_rects = 0u;
    uint64_t rect_pixels_total = 0u;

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
                pixel_rects++;
                rect_pixels_total += (uint64_t)rw * (uint64_t)rh;
                break;
            case K93_VNC_ENC_COPYRECT:
                rc = k93_vnc_decode_copyrect(c, rx, ry, rw, rh);
                pixel_rects++;
                rect_pixels_total += (uint64_t)rw * (uint64_t)rh;
                break;
            case K93_VNC_ENC_RRE:
                rc = k93_vnc_decode_rre(c, rx, ry, rw, rh);
                pixel_rects++;
                rect_pixels_total += (uint64_t)rw * (uint64_t)rh;
                break;
            case K93_VNC_ENC_HEXTILE:
                rc = k93_vnc_decode_hextile(c, rx, ry, rw, rh);
                pixel_rects++;
                rect_pixels_total += (uint64_t)rw * (uint64_t)rh;
                break;
            case K93_VNC_ENC_ZLIB:
                rc = k93_vnc_decode_zlib(c, rx, ry, rw, rh);
                pixel_rects++;
                rect_pixels_total += (uint64_t)rw * (uint64_t)rh;
                break;
            case K93_VNC_ENC_ZRLE:
                rc = k93_vnc_decode_zrle(c, rx, ry, rw, rh);
                pixel_rects++;
                rect_pixels_total += (uint64_t)rw * (uint64_t)rh;
                break;
            case K93_VNC_ENC_TIGHT:
                rc = k93_vnc_decode_tight(c, rx, ry, rw, rh);
                pixel_rects++;
                rect_pixels_total += (uint64_t)rw * (uint64_t)rh;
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

    uint64_t now = k93_vnc_now_us();
    if (pixel_rects > 0u && now >= decode_start_us) {
        double dec_ms = (double)(now - decode_start_us) / 1000.0;
        if (dec_ms < 0.01) {
            dec_ms = 0.01;
        }
        if (!c->has_decode_sample) {
            c->decode_ms_ema = (float)dec_ms;
            c->has_decode_sample = true;
        } else {
            c->decode_ms_ema = 0.75f * c->decode_ms_ema + 0.25f * (float)dec_ms;
        }
    }

    c->frames_received++;
    c->fps_frame_accum++;
    if (c->awaiting_still_frame) {
        c->awaiting_still_frame = false;
        c->rapid_frame_streak = 0u;
    } else if (pixel_rects > 0u) {
        uint64_t since_prev = (now > c->last_frame_us) ? (now - c->last_frame_us) : 0u;
        if (since_prev > 0u && since_prev <= 250000u) {
            c->rapid_frame_streak++;
        } else {
            c->rapid_frame_streak = 1u;
        }
        c->last_activity_us = now;
        if (c->still_refined && !c->cfg.lossless_444) {
            uint64_t fb_area = (uint64_t)c->fb_width * (uint64_t)c->fb_height;
            if (c->rapid_frame_streak >= 2u ||
                (fb_area > 0u && rect_pixels_total * 10u >= fb_area)) {
                c->need_fast_return = true;
            }
        }
    }
    c->last_frame_us = now;

    if (now > c->last_fps_us && (now - c->last_fps_us) >= 500000u) {
        double dt = (double)(now - c->last_fps_us) / 1000000.0;
        c->current_fps = (float)((double)c->fps_frame_accum / dt);
        uint64_t dbytes = (c->bytes_received >= c->window_bytes_start)
                              ? (c->bytes_received - c->window_bytes_start)
                              : 0u;
        c->current_bitrate_kbps = (uint32_t)(((double)dbytes * 8.0 / 1000.0) / dt);
        c->fps_frame_accum = 0u;
        c->window_bytes_start = c->bytes_received;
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
    cfg->auto_still_444_refine = false;
    cfg->still_refine_delay_ms = K93_VNC_DEFAULT_STILL_REFINE_MS;
    cfg->is_macos_host = false;
    cfg->compress_level = 1u;
    cfg->jpeg_quality = 6u;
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
    if (pthread_mutex_init(&c->fd_mu, NULL) != 0) {
        free(c);
        return NULL;
    }
    c->cfg = *cfg;
    c->raw_fd = -1;
    c->wake_fd = -1;
    c->fb_bpp = c->cfg.lossless_444 ? 4u : 2u;
    c->fb_pixfmt = c->cfg.lossless_444 ? K93_DESK_PIXFMT_RGBA8 : K93_DESK_PIXFMT_RGB565;
    if (c->cfg.port == 0u) {
        c->cfg.port = K93_DESK_PORT_VNC;
    }
    if (c->cfg.timeout_ms == 0u) {
        c->cfg.timeout_ms = K93_VNC_DEFAULT_TIMEOUT_MS;
    }
    if (c->cfg.still_refine_delay_ms == 0u) {
        c->cfg.still_refine_delay_ms = K93_VNC_DEFAULT_STILL_REFINE_MS;
    }
    return c;
}

static void k93_vnc_free_scratch(K93VNCClient *client) {
    if (!client) {
        return;
    }
    free(client->jpeg_buf);
    client->jpeg_buf = NULL;
    client->jpeg_buf_cap = 0u;
    free(client->jpeg_rgba_buf);
    client->jpeg_rgba_buf = NULL;
    client->jpeg_rgba_cap = 0u;
}

static void k93_vnc_reset_transport(K93VNCClient *client) {
    if (!client) {
        return;
    }
    client->connected = false;
    client->srv_rfb_major = 0;
    client->srv_rfb_minor = 0;
    client->ard_generator = 0u;
    client->ard_key_len = 0u;
    client->srv_sec_count = 0u;
    memset(client->srv_sec_types, 0, sizeof(client->srv_sec_types));
    client->awaiting_req_response = false;
    client->awaiting_non_inc_response = false;
    client->still_refined = false;
    client->awaiting_still_frame = false;
    client->need_fast_return = false;
    client->tls_active = false;
    pthread_mutex_lock(&client->fd_mu);
    client->raw_fd = -1;
    if (client->stream) {
        k93_stream_close(client->stream);
        client->stream = NULL;
    }
    pthread_mutex_unlock(&client->fd_mu);
    k93_vnc_free_zstreams(client);
    k93_vnc_free_scratch(client);
}

void k93_vnc_disconnect(K93VNCClient *client) {
    if (!client) {
        return;
    }
    (void)__sync_lock_test_and_set(&client->interrupted, 1);
    k93_vnc_reset_transport(client);
}

void k93_vnc_client_destroy(K93VNCClient *client) {
    if (!client) {
        return;
    }
    k93_vnc_disconnect(client);
    free(client->fb_buf);
    client->fb_buf = NULL;
    client->fb_bytes = 0u;
    k93_vnc_free_scratch(client);
    k93_vnc_secure_zero(client->cfg.password, sizeof(client->cfg.password));
    k93_vnc_secure_zero(client->cfg.username, sizeof(client->cfg.username));
    pthread_mutex_destroy(&client->fd_mu);
    free(client);
}

void k93_vnc_interrupt(K93VNCClient *client) {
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

void k93_vnc_set_wake_fd(K93VNCClient *client, int wake_fd) {
    if (!client) {
        return;
    }
    client->wake_fd = wake_fd;
}

static void k93_vnc_tune_socket(int fd) {
    if (fd < 0) {
        return;
    }
    int one = 1;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
#ifdef SO_NOSIGPIPE
    (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
    int rcvbuf = 262144;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
}

static int k93_vnc_tcp_connect_interruptible(K93VNCClient *client, int *out_fd) {
    if (!client || !out_fd) {
        return K93_VNC_ERR_INVALID;
    }
    *out_fd = -1;

    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%u", (unsigned int)client->cfg.port);

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;

    struct addrinfo *res = NULL;
    int gai = getaddrinfo(client->cfg.host, port_str, &hints, &res);
    if (gai != 0 || !res) {
        char msg[K93_DESK_STATUS_MSG_MAX];
        snprintf(msg, sizeof(msg), "DNS lookup failed for %.72s: %.60s",
                 client->cfg.host, gai_strerror(gai));
        k93_vnc_set_err(client, msg);
        return K93_VNC_ERR_IO;
    }

    uint64_t timeout_us = (uint64_t)client->cfg.timeout_ms * 1000u;
    if (timeout_us == 0u) {
        timeout_us = (uint64_t)K93_VNC_DEFAULT_TIMEOUT_MS * 1000u;
    }
    uint64_t deadline_us = k93_vnc_now_us() + timeout_us;
    int last_errno = 0;
    bool timed_out = false;
    bool cancelled = false;

    for (struct addrinfo *ai = res; ai != NULL; ai = ai->ai_next) {
        if (k93_vnc_is_interrupted(client)) {
            cancelled = true;
            break;
        }
        uint64_t now_us = k93_vnc_now_us();
        if (now_us >= deadline_us) {
            timed_out = true;
            break;
        }

        int fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) {
            last_errno = errno;
            continue;
        }
#ifdef FD_CLOEXEC
        int fdflags = fcntl(fd, F_GETFD, 0);
        if (fdflags >= 0) {
            (void)fcntl(fd, F_SETFD, fdflags | FD_CLOEXEC);
        }
#endif
        int orig_fl = fcntl(fd, F_GETFL, 0);
        if (orig_fl >= 0) {
            (void)fcntl(fd, F_SETFL, orig_fl | O_NONBLOCK);
        }

        int rc = connect(fd, ai->ai_addr, ai->ai_addrlen);
        if (rc == 0) {
            if (orig_fl >= 0) {
                (void)fcntl(fd, F_SETFL, orig_fl);
            }
            k93_vnc_tune_socket(fd);
            freeaddrinfo(res);
            *out_fd = fd;
            return K93_VNC_OK;
        }

        if (errno == EINPROGRESS) {
            uint64_t addr_deadline_us = deadline_us;
            if (ai->ai_next != NULL && deadline_us > now_us) {
                uint64_t rem_us = deadline_us - now_us;
                uint64_t slice_us = rem_us / 2u;
                if (slice_us < 1500000u) {
                    slice_us = (rem_us < 1500000u) ? rem_us : 1500000u;
                }
                addr_deadline_us = now_us + slice_us;
            }
            for (;;) {
                if (k93_vnc_is_interrupted(client)) {
                    cancelled = true;
                    break;
                }
                now_us = k93_vnc_now_us();
                if (now_us >= deadline_us) {
                    timed_out = true;
                    break;
                }
                if (now_us >= addr_deadline_us) {
                    last_errno = ETIMEDOUT;
                    break;
                }
                uint64_t rem_ms = (addr_deadline_us - now_us + 999u) / 1000u;
                if (rem_ms > 200u) {
                    rem_ms = 200u;
                }
                struct pollfd pfds[2];
                nfds_t nfds = 1u;
                pfds[0].fd = fd;
                pfds[0].events = POLLOUT;
                pfds[0].revents = 0;
                if (client->wake_fd >= 0) {
                    pfds[1].fd = client->wake_fd;
                    pfds[1].events = POLLIN;
                    pfds[1].revents = 0;
                    nfds = 2u;
                }
                int pr = poll(pfds, nfds, (int)rem_ms);
                if (pr < 0) {
                    if (errno == EINTR) {
                        continue;
                    }
                    last_errno = errno;
                    break;
                }
                if (pr == 0) {
                    continue;
                }
                if (nfds == 2u && (pfds[1].revents & POLLIN) != 0) {
                    if (k93_vnc_is_interrupted(client)) {
                        cancelled = true;
                        break;
                    }
                    uint8_t drain_byte = 0u;
                    ssize_t dr = read(client->wake_fd, &drain_byte, 1u);
                    (void)dr;
                }
                if (k93_vnc_is_interrupted(client)) {
                    cancelled = true;
                    break;
                }
                if ((pfds[0].revents & (POLLOUT | POLLERR | POLLHUP)) != 0) {
                    int so_err = 0;
                    socklen_t so_len = sizeof(so_err);
                    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &so_len) == 0 && so_err == 0) {
                        if (orig_fl >= 0) {
                            (void)fcntl(fd, F_SETFL, orig_fl);
                        }
                        k93_vnc_tune_socket(fd);
                        freeaddrinfo(res);
                        *out_fd = fd;
                        return K93_VNC_OK;
                    }
                    last_errno = (so_err != 0) ? so_err : ECONNREFUSED;
                    break;
                }
            }
        } else {
            last_errno = errno;
        }

        close(fd);
        if (cancelled) {
            break;
        }
    }

    freeaddrinfo(res);

    if (cancelled) {
        k93_vnc_set_err(client, "VNC connection cancelled");
        return K93_VNC_ERR_CLOSED;
    }

    char msg[K93_DESK_STATUS_MSG_MAX];
    if (timed_out || last_errno == ETIMEDOUT) {
        snprintf(msg, sizeof(msg), "TCP connect timed out (%.96s:%u)",
                 client->cfg.host, (unsigned int)client->cfg.port);
        k93_vnc_set_err(client, msg);
        return K93_VNC_ERR_TIMEOUT;
    }
    if (last_errno == ECONNREFUSED) {
        snprintf(msg, sizeof(msg), "TCP connect refused (%.96s:%u)",
                 client->cfg.host, (unsigned int)client->cfg.port);
        k93_vnc_set_err(client, msg);
        return K93_VNC_ERR_IO;
    }
    if (last_errno != 0) {
        snprintf(msg, sizeof(msg), "TCP connect failed (%.64s:%u): %.64s",
                 client->cfg.host, (unsigned int)client->cfg.port, strerror(last_errno));
    } else {
        snprintf(msg, sizeof(msg), "TCP connect refused/timed out (%.96s:%u)",
                 client->cfg.host, (unsigned int)client->cfg.port);
    }
    k93_vnc_set_err(client, msg);
    return K93_VNC_ERR_IO;
}

int k93_vnc_connect(K93VNCClient *client) {
    if (!client || client->cfg.host[0] == '\0' || client->cfg.port == 0u) {
        return K93_VNC_ERR_INVALID;
    }
    if (k93_vnc_is_interrupted(client)) {
        k93_vnc_set_err(client, "VNC connection cancelled");
        return K93_VNC_ERR_CLOSED;
    }
    k93_vnc_reset_transport(client);
    client->last_error[0] = '\0';

    {
        char stage_buf[K93_DESK_STATUS_MSG_MAX];
        snprintf(stage_buf, sizeof(stage_buf), "Resolving & connecting TCP to %.96s:%u...",
                 client->cfg.host, (unsigned int)client->cfg.port);
        k93_vnc_emit_stage(client, stage_buf);
    }

    int fd = -1;
    int rc = k93_vnc_tcp_connect_interruptible(client, &fd);
    if (rc != K93_VNC_OK) {
        return rc;
    }

    K93TLSStream *stream = NULL;
    int src = k93_stream_attach_fd(fd, true, client->cfg.timeout_ms, &stream);
    if (src != K93_STREAM_OK || !stream) {
        close(fd);
        k93_vnc_set_err(client, "Failed to initialize VNC TCP stream");
        return K93_VNC_ERR_OOM;
    }

    pthread_mutex_lock(&client->fd_mu);
    client->stream = stream;
    client->raw_fd = k93_stream_get_fd(stream);
    pthread_mutex_unlock(&client->fd_mu);

    if (k93_vnc_is_interrupted(client)) {
        k93_vnc_reset_transport(client);
        k93_vnc_set_err(client, "VNC connection cancelled");
        return K93_VNC_ERR_CLOSED;
    }

    rc = k93_vnc_handshake_on_stream(client);
    if (rc != K93_VNC_OK) {
        k93_vnc_reset_transport(client);
        return rc;
    }
    return K93_VNC_OK;
}

int k93_vnc_attach_fd_and_handshake(K93VNCClient *client, int fd, bool take_ownership) {
    if (!client || fd < 0) {
        return K93_VNC_ERR_INVALID;
    }
    if (k93_vnc_is_interrupted(client)) {
        k93_vnc_set_err(client, "VNC connection cancelled");
        return K93_VNC_ERR_CLOSED;
    }
    k93_vnc_reset_transport(client);
    client->last_error[0] = '\0';

    k93_vnc_tune_socket(fd);

    K93TLSStream *stream = NULL;
    int rc = k93_stream_attach_fd(fd, take_ownership, client->cfg.timeout_ms, &stream);
    if (rc != K93_STREAM_OK || !stream) {
        return K93_VNC_ERR_IO;
    }

    pthread_mutex_lock(&client->fd_mu);
    client->stream = stream;
    client->raw_fd = fd;
    pthread_mutex_unlock(&client->fd_mu);

    if (k93_vnc_is_interrupted(client)) {
        k93_vnc_reset_transport(client);
        k93_vnc_set_err(client, "VNC connection cancelled");
        return K93_VNC_ERR_CLOSED;
    }

    rc = k93_vnc_handshake_on_stream(client);
    if (rc != K93_VNC_OK) {
        k93_vnc_reset_transport(client);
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
    uint64_t sent_us = k93_vnc_now_us();
    int rc = k93_vnc_io_write_all(client, msg, sizeof(msg));
    if (rc == K93_VNC_OK) {
        client->last_req_sent_us = sent_us;
        client->last_req_incremental = incremental;
        client->awaiting_req_response = true;
        if (!incremental) {
            client->awaiting_non_inc_response = true;
        }
    }
    return rc;
}

int k93_vnc_poll_message(K93VNCClient *client, uint32_t timeout_ms) {
    if (!client || !client->connected || !client->stream) {
        return K93_VNC_ERR_CLOSED;
    }
    if (k93_vnc_is_interrupted(client)) {
        return K93_VNC_ERR_CLOSED;
    }

    if (!k93_vnc_has_buffered_tls_bytes(client)) {
        int wait_ms = (timeout_ms > (uint32_t)INT_MAX) ? INT_MAX : (int)timeout_ms;
        if (client->wake_fd < 0) {
            int wr = k93_stream_wait_readable(client->stream, wait_ms);
            if (wr == 0) {
                return 0;
            }
            if (wr < 0) {
                return (wr == K93_STREAM_ERR_CLOSED) ? K93_VNC_ERR_CLOSED : K93_VNC_ERR_IO;
            }
        } else {
            int imm = k93_stream_wait_readable(client->stream, 0);
            if (imm < 0) {
                return (imm == K93_STREAM_ERR_CLOSED) ? K93_VNC_ERR_CLOSED : K93_VNC_ERR_IO;
            }
            if (imm == 0) {
                struct pollfd pfds[2];
                pfds[0].fd = client->raw_fd;
                pfds[0].events = POLLIN;
                pfds[0].revents = 0;
                pfds[1].fd = client->wake_fd;
                pfds[1].events = POLLIN;
                pfds[1].revents = 0;
                int pr = poll(pfds, 2u, wait_ms);
                if (pr == 0) {
                    return 0;
                }
                if (pr < 0) {
                    if (errno == EINTR) {
                        return 0;
                    }
                    return K93_VNC_ERR_IO;
                }
                if ((pfds[1].revents & POLLIN) != 0 && (pfds[0].revents & POLLIN) == 0) {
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
    client->still_refined = false;
    client->awaiting_still_frame = false;
    client->need_fast_return = false;
    if (!client->connected) {
        client->fb_bpp = lossless_444 ? 4u : 2u;
        client->fb_pixfmt = lossless_444 ? K93_DESK_PIXFMT_RGBA8 : K93_DESK_PIXFMT_RGB565;
        return K93_VNC_OK;
    }
    int rc = k93_vnc_apply_format_and_encodings(client, lossless_444);
    if (rc != K93_VNC_OK) {
        return rc;
    }
    return k93_vnc_request_update(client, false, 0u, 0u, client->fb_width, client->fb_height);
}

int k93_vnc_set_auto_still_refinement(K93VNCClient *client, bool enabled, uint32_t delay_ms) {
    if (!client) {
        return K93_VNC_ERR_INVALID;
    }
    client->cfg.auto_still_444_refine = enabled;
    client->cfg.still_refine_delay_ms = (delay_ms > 0u) ? delay_ms : K93_VNC_DEFAULT_STILL_REFINE_MS;
    if (!enabled && client->still_refined && !client->cfg.lossless_444) {
        client->still_refined = false;
        client->awaiting_still_frame = false;
        client->need_fast_return = false;
        if (client->connected) {
            int rc = k93_vnc_apply_format_and_encodings(client, false);
            if (rc == K93_VNC_OK && client->fb_buf && client->fb_width > 0u && client->fb_height > 0u) {
                k93_vnc_emit_dirty_rect(client, 0u, 0u, client->fb_width, client->fb_height);
            }
            return rc;
        }
    }
    return K93_VNC_OK;
}

int k93_vnc_tick_still_refinement(K93VNCClient *client, uint64_t now_us) {
    if (!client || !client->connected) {
        return 0;
    }
    if (client->cfg.lossless_444 || !client->cfg.auto_still_444_refine) {
        return 0;
    }
    if (now_us == 0u) {
        now_us = k93_vnc_now_us();
    }

    /* Fast return to 16bpp RGB565 once motion/input resumes after a crisp still snap.
     * Must wait until NO FramebufferUpdateRequest is in flight (awaiting_req_response == false)
     * so we never change c->pf while macOS screensharingd is mid-flight sending a 32bpp frame. */
    if (client->need_fast_return && client->still_refined &&
        !client->awaiting_req_response && !client->awaiting_non_inc_response) {
        client->need_fast_return = false;
        client->still_refined = false;
        client->awaiting_still_frame = false;
        int rc = k93_vnc_apply_format_and_encodings(client, false);
        if (rc != K93_VNC_OK) {
            return rc;
        }
        /* Re-emit the locally converted full RGB565 framebuffer so GLES texture switches cleanly
         * from RGBA8 -> RGB565 with zero black flash and zero extra network round-trip. */
        if (client->fb_buf && client->fb_width > 0u && client->fb_height > 0u) {
            k93_vnc_emit_dirty_rect(client, 0u, 0u, client->fb_width, client->fb_height);
        }
        return 1;
    }

    /* Trigger crisp 32bpp RGBA8888 4:4:4 refinement after 350ms idle */
    if (!client->still_refined &&
        !client->awaiting_non_inc_response &&
        client->frames_received >= 1u) {
        uint64_t delay_us = (uint64_t)(client->cfg.still_refine_delay_ms > 0u
                                           ? client->cfg.still_refine_delay_ms
                                           : K93_VNC_DEFAULT_STILL_REFINE_MS) * 1000u;
        bool idle_activity = (now_us >= client->last_activity_us &&
                              (now_us - client->last_activity_us) >= delay_us);
        bool idle_req = (!client->awaiting_req_response ||
                         (now_us >= client->last_req_sent_us &&
                          (now_us - client->last_req_sent_us) >= delay_us));
        if (idle_activity && idle_req) {
            client->still_refined = true;
            client->awaiting_still_frame = true;
            client->need_fast_return = false;
            int rc = k93_vnc_apply_format_and_encodings(client, true);
            if (rc != K93_VNC_OK) {
                client->still_refined = false;
                client->awaiting_still_frame = false;
                return rc;
            }
            rc = k93_vnc_request_update(client, false, 0u, 0u, client->fb_width, client->fb_height);
            if (rc != K93_VNC_OK) {
                client->still_refined = false;
                client->awaiting_still_frame = false;
                return rc;
            }
            return 1;
        }
    }
    return 0;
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

static bool k93_vnc_is_modifier_keysym(uint32_t sym) {
    return (sym >= 0xFFE1u && sym <= 0xFFEEu);
}

static uint32_t k93_vnc_vk_to_keysym(uint16_t vk, bool macos_server) {
    switch (vk) {
        case 0x08u: return 0xFF08u; /* BackSpace */
        case 0x09u: return 0xFF09u; /* Tab */
        case 0x0Du: return 0xFF0Du; /* Return */
        case 0x10u: return 0xFFE1u; /* Shift_L */
        case 0x11u: return 0xFFE3u; /* Control_L */
        case 0x12u: return 0xFFE9u; /* Alt_L / Option */
        case 0x1Bu: return 0xFF1Bu; /* Escape */
        case 0x20u: return 0x0020u; /* Space */
        case 0x21u: return 0xFF55u; /* Page_Up */
        case 0x22u: return 0xFF56u; /* Page_Down */
        case 0x23u: return 0xFF57u; /* End */
        case 0x24u: return 0xFF50u; /* Home */
        case 0x25u: return 0xFF51u; /* Left */
        case 0x26u: return 0xFF52u; /* Up */
        case 0x27u: return 0xFF53u; /* Right */
        case 0x28u: return 0xFF54u; /* Down */
        case 0x2Eu: return 0xFFFFu; /* Delete */
        case 0x5Bu: return macos_server ? 0xFFE7u : 0xFFEBu; /* Command / Super_L */
        case 0x5Cu: return macos_server ? 0xFFE8u : 0xFFECu; /* Command_R / Super_R */
        default:
            if (vk >= 0x70u && vk <= 0x7Bu) {
                return 0xFFBEu + (uint32_t)(vk - 0x70u); /* F1..F12 */
            }
            if (vk >= 'A' && vk <= 'Z') {
                return (uint32_t)(vk + ('a' - 'A'));
            }
            if (vk >= '0' && vk <= '9') {
                return (uint32_t)vk;
            }
            return k93_vnc_unicode_to_keysym((uint32_t)vk);
    }
}

static int k93_vnc_send_modifiers(K93VNCClient *client, uint8_t modifiers, bool down) {
    static const uint8_t kModOrder[4] = {
        K93_DESK_MOD_CTRL,
        K93_DESK_MOD_ALT,
        K93_DESK_MOD_SHIFT,
        K93_DESK_MOD_SUPER
    };
    if (modifiers == K93_DESK_MOD_NONE) {
        return K93_VNC_OK;
    }
    if (down) {
        for (size_t i = 0u; i < 4u; i++) {
            if ((modifiers & kModOrder[i]) != 0u) {
                uint32_t msym = k93_vnc_modifier_to_keysym(kModOrder[i], client->is_macos_server);
                if (msym != 0u) {
                    int rc = k93_vnc_send_key_event(client, msym, true);
                    if (rc != K93_VNC_OK) {
                        return rc;
                    }
                }
            }
        }
    } else {
        for (size_t i = 4u; i > 0u; i--) {
            if ((modifiers & kModOrder[i - 1u]) != 0u) {
                uint32_t msym = k93_vnc_modifier_to_keysym(kModOrder[i - 1u], client->is_macos_server);
                if (msym != 0u) {
                    int rc = k93_vnc_send_key_event(client, msym, false);
                    if (rc != K93_VNC_OK) {
                        return rc;
                    }
                }
            }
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

    client->last_activity_us = k93_vnc_now_us();
    if (client->still_refined && !client->cfg.lossless_444) {
        client->need_fast_return = true;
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
                sym = k93_vnc_vk_to_keysym(ev->vk_code, client->is_macos_server);
            }
            if (sym == 0u) {
                return K93_VNC_ERR_INVALID;
            }
            if (client->is_macos_server) {
                if (sym == 0xFFEBu) {
                    sym = 0xFFE7u; /* macOS screensharingd maps Meta_L (0xFFE7) -> Command */
                } else if (sym == 0xFFECu) {
                    sym = 0xFFE8u; /* Meta_R -> Command_R */
                }
            }
            uint8_t mods = k93_vnc_is_modifier_keysym(sym) ? K93_DESK_MOD_NONE : ev->modifiers;
            if (ev->pressed) {
                int rc = k93_vnc_send_modifiers(client, mods, true);
                if (rc != K93_VNC_OK) {
                    return rc;
                }
                return k93_vnc_send_key_event(client, sym, true);
            } else {
                int rc = k93_vnc_send_key_event(client, sym, false);
                if (rc != K93_VNC_OK) {
                    return rc;
                }
                return k93_vnc_send_modifiers(client, mods, false);
            }
        }

        case K93_DESK_INPUT_TEXT_UTF8: {
            size_t len = ev->utf8_len;
            if (len > K93_DESK_MAX_UTF8_TEXT) {
                len = K93_DESK_MAX_UTF8_TEXT;
            }
            int mrc = k93_vnc_send_modifiers(client, ev->modifiers, true);
            if (mrc != K93_VNC_OK) {
                return mrc;
            }
            size_t pos = 0u;
            int out_rc = K93_VNC_OK;
            while (pos < len) {
                uint8_t b0 = (uint8_t)ev->utf8_text[pos];
                uint32_t cp = 0u;
                size_t adv = 1u;
                if (b0 < 0x80u) {
                    cp = b0;
                } else if ((b0 & 0xE0u) == 0xC0u && pos + 1u < len &&
                           (((uint8_t)ev->utf8_text[pos + 1u] & 0xC0u) == 0x80u)) {
                    cp = ((uint32_t)(b0 & 0x1Fu) << 6) |
                         ((uint32_t)((uint8_t)ev->utf8_text[pos + 1u] & 0x3Fu));
                    adv = 2u;
                } else if ((b0 & 0xF0u) == 0xE0u && pos + 2u < len &&
                           (((uint8_t)ev->utf8_text[pos + 1u] & 0xC0u) == 0x80u) &&
                           (((uint8_t)ev->utf8_text[pos + 2u] & 0xC0u) == 0x80u)) {
                    cp = ((uint32_t)(b0 & 0x0Fu) << 12) |
                         ((uint32_t)((uint8_t)ev->utf8_text[pos + 1u] & 0x3Fu) << 6) |
                         ((uint32_t)((uint8_t)ev->utf8_text[pos + 2u] & 0x3Fu));
                    adv = 3u;
                } else if ((b0 & 0xF8u) == 0xF0u && pos + 3u < len &&
                           (((uint8_t)ev->utf8_text[pos + 1u] & 0xC0u) == 0x80u) &&
                           (((uint8_t)ev->utf8_text[pos + 2u] & 0xC0u) == 0x80u) &&
                           (((uint8_t)ev->utf8_text[pos + 3u] & 0xC0u) == 0x80u)) {
                    cp = ((uint32_t)(b0 & 0x07u) << 18) |
                         ((uint32_t)((uint8_t)ev->utf8_text[pos + 1u] & 0x3Fu) << 12) |
                         ((uint32_t)((uint8_t)ev->utf8_text[pos + 2u] & 0x3Fu) << 6) |
                         ((uint32_t)((uint8_t)ev->utf8_text[pos + 3u] & 0x3Fu));
                    adv = 4u;
                }
                pos += adv;
                uint32_t sym = k93_vnc_unicode_to_keysym(cp);
                if (sym != 0u) {
                    out_rc = k93_vnc_send_key_event(client, sym, true);
                    if (out_rc != K93_VNC_OK) {
                        break;
                    }
                    out_rc = k93_vnc_send_key_event(client, sym, false);
                    if (out_rc != K93_VNC_OK) {
                        break;
                    }
                }
            }
            int rel_rc = k93_vnc_send_modifiers(client, ev->modifiers, false);
            return (out_rc != K93_VNC_OK) ? out_rc : rel_rc;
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
                    const uint32_t k[1] = { client->is_macos_server ? 0xFFE7u : 0xFFEBu };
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
    return client ? client->fb_buf : NULL;
}

K93DeskPixelFormat k93_vnc_fb_pixel_format(const K93VNCClient *client) {
    return client ? client->fb_pixfmt : K93_DESK_PIXFMT_RGBA8;
}

uint8_t k93_vnc_fb_bpp_bytes(const K93VNCClient *client) {
    return client ? client->fb_bpp : 4u;
}

const K93VNCPixelFormat *k93_vnc_active_pixel_format(const K93VNCClient *client) {
    return client ? &client->pf : NULL;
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

bool k93_vnc_is_macos_server(const K93VNCClient *client) {
    return client ? client->is_macos_server : false;
}

bool k93_vnc_is_update_in_flight(const K93VNCClient *client) {
    return client ? client->awaiting_req_response : false;
}

bool k93_vnc_is_still_refined(const K93VNCClient *client) {
    return client ? client->still_refined : false;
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
    out_stats->frames_received = client->frames_received;
    out_stats->frames_decoded = client->frames_received;
    out_stats->dirty_rects_received = client->dirty_rects_received;
    out_stats->bytes_received = client->bytes_received;
    out_stats->bytes_sent = client->bytes_sent;
    out_stats->video_width = client->fb_width;
    out_stats->video_height = client->fb_height;
    out_stats->is_still_444 = k93_vnc_active_is_lossless(client);
    out_stats->using_h264 = false;
    out_stats->is_tls_encrypted = client->tls_active;
    out_stats->rtt_ms = client->rtt_ms_ema;
    out_stats->decode_ms = client->decode_ms_ema;

    uint64_t now = k93_vnc_now_us();
    if (client->last_frame_us > 0u && now > client->last_frame_us &&
        (now - client->last_frame_us) > 2500000u) {
        out_stats->fps = 0.0f;
    } else if (client->current_fps > 0.0f) {
        out_stats->fps = client->current_fps;
    } else if (client->frames_received > 0u && client->connect_start_us > 0u &&
               now > client->connect_start_us) {
        double secs = (double)(now - client->connect_start_us) / 1000000.0;
        if (secs >= 0.05) {
            out_stats->fps = (float)((double)client->frames_received / secs);
        }
    }

    if (client->current_bitrate_kbps > 0u) {
        out_stats->bitrate_kbps = client->current_bitrate_kbps;
    } else if (client->connect_start_us > 0u && now > client->connect_start_us) {
        double secs = (double)(now - client->connect_start_us) / 1000000.0;
        if (secs >= 0.1) {
            out_stats->bitrate_kbps = (uint32_t)(((double)client->bytes_received * 8.0 / 1000.0) / secs);
        }
    }

    const char *mode_label = "VNC RGB565 Fast";
    if (client->cfg.lossless_444) {
        mode_label = "VNC 4:4:4";
    } else if (client->still_refined) {
        mode_label = "VNC RGB565+4:4:4";
    }
    snprintf(out_stats->mode_name, sizeof(out_stats->mode_name), "%s", mode_label);
    snprintf(out_stats->status_message, sizeof(out_stats->status_message), "%s",
             client->connected
                 ? (client->desktop_name[0] ? client->desktop_name : "VNC Streaming")
                 : (client->last_error[0] ? client->last_error : "Disconnected"));
}
