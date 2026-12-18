/*
 * K93VNCCore.h
 * K93Desk v1.3.0 - Pure C99 RFB 3.8 / 3.889 (VNC & Apple ARD) Client Engine (MIT License)
 *
 * Supports:
 * - RFB 3.3 / 3.7 / 3.8 / 3.889 (macOS Screen Sharing) handshake over K93TLSStream
 * - Security types: None (1), VNCAuth DES (2, RFB bit-reversed key),
 *   VeNCrypt (19) TLSNone / TLSVnc / TLSPlain / X509None / X509Vnc / X509Plain
 *   via shared K93ApplianceKit v2.0.0 STARTTLS (k93_stream_upgrade_tls) &
 *   TLS-aware polling (k93_stream_wait_readable), and Apple Remote Desktop / ARD (30)
 *   Diffie-Hellman + MD5 + AES-128-ECB credential encryption
 * - Dual Pixel Format Turbo Pipeline:
 *     Fast Motion: 16-bit RGB565 (little-endian R5G6B5) + Tight JPEG / ZRLE / Hextile
 *     Crisp 4:4:4: 32-bit RGBA8888 + lossless ZRLE / Hextile / Zlib / Tight / Raw
 *     Optional 350ms automatic still-frame 4:4:4 refinement
 * - Encodings: Raw (0), CopyRect (1), RRE (2), Hextile (5), Zlib (6), Tight (7)
 *   (solid/basic/copy/palette/gradient/zlib/JPEG), ZRLE (16),
 *   DesktopSize (-223), ExtendedDesktopSize (-308)
 * - Input & Clipboard: KeyEvent (X11/macOS keysyms + modifier wrapping),
 *   PointerEvent, ClientCutText / ServerCutText UTF-8 clipboard, SetDesktopSize
 *
 * Strict pure-C99, 32-bit armv7 overflow-safe, zero unbounded allocations.
 */

#ifndef K93_VNC_CORE_H
#define K93_VNC_CORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "core/K93DeskProtocol.h"
#include "net/K93TLSStream.h"

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * Bounds, Limits & RFB Protocol Constants
 * ========================================================================= */

#define K93_VNC_MAX_FB_WIDTH           K93_DESK_MAX_FRAME_WIDTH
#define K93_VNC_MAX_FB_HEIGHT          K93_DESK_MAX_FRAME_HEIGHT
#define K93_VNC_MAX_DESKTOP_NAME       128u
#define K93_VNC_MAX_CLIPBOARD_BYTES    65536u
#define K93_VNC_MAX_COMPRESSED_BYTES   (16u * 1024u * 1024u)
#define K93_VNC_MAX_JPEG_BYTES         (8u * 1024u * 1024u)
#define K93_VNC_MAX_RRE_SUBRECTS       262144u
#define K93_VNC_MAX_EXT_SCREENS        16u
#define K93_VNC_ARD_MAX_KEY_LEN        512u
#define K93_VNC_DEFAULT_TIMEOUT_MS     5000u
#define K93_VNC_DEFAULT_STILL_REFINE_MS 350u

typedef enum K93VNCStatus {
    K93_VNC_OK                 =  0,
    K93_VNC_ERR_INVALID        = -1,
    K93_VNC_ERR_OOM            = -2,
    K93_VNC_ERR_IO             = -3,
    K93_VNC_ERR_TIMEOUT        = -4,
    K93_VNC_ERR_CLOSED         = -5,
    K93_VNC_ERR_PROTOCOL       = -6,
    K93_VNC_ERR_UNSUPPORTED    = -7,
    K93_VNC_ERR_AUTH           = -8,
    K93_VNC_ERR_TLS            = -9,
    K93_VNC_ERR_BOUNDS         = -10,
    K93_VNC_ERR_DECOMPRESS     = -11,
    K93_VNC_ERR_JPEG           = -12,
    K93_VNC_ERR_CREDS_REQUIRED = -13
} K93VNCStatus;

/* RFB Security Types (RFC 6143 + VeNCrypt + Apple Remote Desktop) */
typedef enum K93VNCSecurityType {
    K93_VNC_SEC_INVALID  = 0,
    K93_VNC_SEC_NONE     = 1,
    K93_VNC_SEC_VNCAUTH  = 2,
    K93_VNC_SEC_VENCRYPT = 19,
    K93_VNC_SEC_ARD      = 30
} K93VNCSecurityType;

/* VeNCrypt 0.2 Subtypes */
typedef enum K93VNCVeNCryptSubtype {
    K93_VNC_VENCRYPT_NONE       = 0,
    K93_VNC_VENCRYPT_PLAIN      = 256,
    K93_VNC_VENCRYPT_TLS_NONE   = 257,
    K93_VNC_VENCRYPT_TLS_VNC    = 258,
    K93_VNC_VENCRYPT_TLS_PLAIN  = 259,
    K93_VNC_VENCRYPT_X509_NONE  = 260,
    K93_VNC_VENCRYPT_X509_VNC   = 261,
    K93_VNC_VENCRYPT_X509_PLAIN = 262
} K93VNCVeNCryptSubtype;

/* RFB Encoding & Pseudo-Encoding IDs */
typedef enum K93VNCEncoding {
    K93_VNC_ENC_RAW                   = 0,
    K93_VNC_ENC_COPYRECT              = 1,
    K93_VNC_ENC_RRE                   = 2,
    K93_VNC_ENC_HEXTILE               = 5,
    K93_VNC_ENC_ZLIB                  = 6,
    K93_VNC_ENC_TIGHT                 = 7,
    K93_VNC_ENC_ZRLE                  = 16,
    K93_VNC_ENC_COMPRESS_LEVEL_0      = -256,
    K93_VNC_ENC_COMPRESS_LEVEL_1      = -255,
    K93_VNC_ENC_COMPRESS_LEVEL_6      = -250,
    K93_VNC_ENC_COMPRESS_LEVEL_9      = -247,
    K93_VNC_ENC_JPEG_QUALITY_0        = -32,
    K93_VNC_ENC_JPEG_QUALITY_6        = -26,
    K93_VNC_ENC_JPEG_QUALITY_8        = -24,
    K93_VNC_ENC_JPEG_QUALITY_9        = -23,
    K93_VNC_ENC_DESKTOP_SIZE          = -223,
    K93_VNC_ENC_EXTENDED_DESKTOP_SIZE = -308
} K93VNCEncoding;

/* RFB Client-to-Server Message IDs */
typedef enum K93VNCC2SMsg {
    K93_VNC_C2S_SET_PIXEL_FORMAT  = 0,
    K93_VNC_C2S_SET_ENCODINGS     = 2,
    K93_VNC_C2S_FB_UPDATE_REQUEST = 3,
    K93_VNC_C2S_KEY_EVENT         = 4,
    K93_VNC_C2S_POINTER_EVENT     = 5,
    K93_VNC_C2S_CLIENT_CUT_TEXT   = 6,
    K93_VNC_C2S_SET_DESKTOP_SIZE  = 251
} K93VNCC2SMsg;

/* RFB Server-to-Client Message IDs */
typedef enum K93VNCS2CMsg {
    K93_VNC_S2C_FB_UPDATE         = 0,
    K93_VNC_S2C_SET_COLOUR_MAP    = 1,
    K93_VNC_S2C_BELL              = 2,
    K93_VNC_S2C_SERVER_CUT_TEXT   = 3
} K93VNCS2CMsg;

typedef struct K93VNCPixelFormat {
    uint8_t  bits_per_pixel;
    uint8_t  depth;
    uint8_t  big_endian_flag;
    uint8_t  true_colour_flag;
    uint16_t red_max;
    uint16_t green_max;
    uint16_t blue_max;
    uint8_t  red_shift;
    uint8_t  green_shift;
    uint8_t  blue_shift;
} K93VNCPixelFormat;

typedef struct K93VNCScreen {
    uint32_t id;
    uint16_t x;
    uint16_t y;
    uint16_t width;
    uint16_t height;
    uint32_t flags;
} K93VNCScreen;

typedef struct K93VNCClient K93VNCClient;

/* =========================================================================
 * Callbacks & Configuration
 * ========================================================================= */

typedef void (*k93_vnc_dirty_rect_cb)(const K93DeskDirtyRect *rect, void *user_ctx);
typedef void (*k93_vnc_resize_cb)(uint16_t width, uint16_t height, void *user_ctx);
typedef void (*k93_vnc_clipboard_cb)(const char *utf8_text, size_t len, void *user_ctx);
typedef void (*k93_vnc_bell_cb)(void *user_ctx);

/*
 * Optional Tight JPEG decoder callback.
 * Decodes `jpeg_data` into RGBA8888 rows at `out_rgba` with stride `out_stride`
 * (matching `expected_w` x `expected_h`). Return 0 on success, negative on error.
 */
typedef int (*k93_vnc_jpeg_decode_cb)(const uint8_t *jpeg_data,
                                      size_t jpeg_len,
                                      uint16_t expected_w,
                                      uint16_t expected_h,
                                      uint8_t *out_rgba,
                                      size_t out_stride,
                                      void *user_ctx);

/*
 * Optional VeNCrypt TLS STARTTLS hook.
 * If NULL, built-in Mbed TLS 3.6.8 STARTTLS is performed when HAVE_MBEDTLS=1.
 * Return 0 on success, negative K93VNCStatus on failure.
 */
typedef int (*k93_vnc_tls_upgrade_cb)(K93VNCClient *client,
                                      uint32_t vencrypt_subtype,
                                      void *user_ctx);

/*
 * Optional connection-stage status callback (e.g., TCP connect, RFB handshake,
 * Apple ARD Type 30 auth, initial framebuffer request).
 */
typedef void (*k93_vnc_stage_cb)(const char *stage_msg, void *user_ctx);

typedef struct K93VNCCallbacks {
    k93_vnc_dirty_rect_cb  on_dirty_rect;
    k93_vnc_resize_cb      on_desktop_resize;
    k93_vnc_clipboard_cb   on_clipboard;
    k93_vnc_bell_cb        on_bell;
    k93_vnc_jpeg_decode_cb on_decode_jpeg;
    k93_vnc_tls_upgrade_cb on_tls_upgrade;
    void                  *user_ctx;
    k93_vnc_stage_cb       on_stage;
} K93VNCCallbacks;

typedef struct K93VNCConfig {
    char                   host[K93_DESK_HOST_ADDR_MAX];
    uint16_t               port;
    char                   username[K93_DESK_HOST_USER_MAX];
    char                   password[K93_DESK_HOST_CRED_MAX]; /* Never log */
    bool                   shared_desktop;
    bool                   prefer_tls;
    bool                   allow_self_signed;
    bool                   allow_plain_fallback;
    bool                   lossless_444;
    bool                   auto_still_444_refine; /* Auto 350ms idle 4:4:4 refinement in fast mode */
    uint32_t               still_refine_delay_ms; /* 0 -> K93_VNC_DEFAULT_STILL_REFINE_MS (350ms) */
    bool                   is_macos_host;         /* Hint for macOS screensharingd keysyms */
    uint8_t                compress_level;  /* 0..9, default 1 for fast motion */
    uint8_t                jpeg_quality;    /* 0..9, default 6 for fast motion */
    uint32_t               timeout_ms;      /* 0 -> K93_VNC_DEFAULT_TIMEOUT_MS (5000ms) */
    char                   pinned_cert_sha256_hex[K93_DESK_CERT_FP_HEX_MAX];
    k93_tls_fingerprint_cb fingerprint_cb;
    void                  *fingerprint_ctx;
    K93VNCCallbacks        callbacks;
} K93VNCConfig;

/* =========================================================================
 * Client Lifecycle & Session Operations
 * ========================================================================= */

void          k93_vnc_config_init(K93VNCConfig *cfg);
K93VNCClient *k93_vnc_client_create(const K93VNCConfig *cfg);
void          k93_vnc_client_destroy(K93VNCClient *client);

/* Connects over TCP and completes RFB 3.8 + Security + ServerInit + SetEncodings. */
int  k93_vnc_connect(K93VNCClient *client);

/* Performs RFB handshake on an already-connected socket fd (ideal for loopback tests). */
int  k93_vnc_attach_fd_and_handshake(K93VNCClient *client, int fd, bool take_ownership);

/* Closes active connection and releases stream/zlib buffers while keeping client handle valid. */
void k93_vnc_disconnect(K93VNCClient *client);

/* Thread-safe wake/abort for a blocking poll/read on another thread (calls shutdown). */
void k93_vnc_interrupt(K93VNCClient *client);

/* Optional pipe read-end fd watched alongside socket in k93_vnc_poll_message for instant wakeup. */
void k93_vnc_set_wake_fd(K93VNCClient *client, int wake_fd);

/* Requests a framebuffer update rectangle (w=0 or h=0 means full framebuffer). */
int  k93_vnc_request_update(K93VNCClient *client,
                            bool incremental,
                            uint16_t x,
                            uint16_t y,
                            uint16_t w,
                            uint16_t h);

/*
 * Polls socket up to `timeout_ms` and processes one Server-to-Client RFB message.
 * Returns:
 *   1 : one message read and dispatched
 *   0 : timeout elapsed with no complete message ready
 *  <0 : negative K93VNCStatus error or K93_VNC_ERR_CLOSED on EOF
 */
int  k93_vnc_poll_message(K93VNCClient *client, uint32_t timeout_ms);

/* Switches lossless 4:4:4 mode (re-sends SetPixelFormat + SetEncodings + full refresh). */
int  k93_vnc_set_lossless_mode(K93VNCClient *client, bool lossless_444);

/* Configures automatic still-frame 4:4:4 refinement delay (in ms) for Fast Motion mode. */
int  k93_vnc_set_auto_still_refinement(K93VNCClient *client, bool enabled, uint32_t delay_ms);

/*
 * Advances automatic 350ms still-frame 4:4:4 refinement state machine.
 * Pass `now_us == 0` to sample wall-clock time internally.
 * Returns 1 if a lossless still refinement update was triggered, 0 if no-op, <0 on error.
 */
int  k93_vnc_tick_still_refinement(K93VNCClient *client, uint64_t now_us);

/* Input & Control Messages */
int  k93_vnc_send_key_event(K93VNCClient *client, uint32_t keysym, bool down);
int  k93_vnc_send_pointer_event(K93VNCClient *client,
                                uint8_t rfb_button_mask,
                                uint16_t x,
                                uint16_t y);
int  k93_vnc_send_clipboard(K93VNCClient *client, const char *utf8_text, size_t len);
int  k93_vnc_send_set_desktop_size(K93VNCClient *client, uint16_t width, uint16_t height);
int  k93_vnc_send_input_event(K93VNCClient *client, const K93DeskInputEvent *ev);

/* =========================================================================
 * Inspection & Telemetry
 * ========================================================================= */

uint16_t                  k93_vnc_fb_width(const K93VNCClient *client);
uint16_t                  k93_vnc_fb_height(const K93VNCClient *client);
const uint8_t            *k93_vnc_fb_pixels(const K93VNCClient *client);
K93DeskPixelFormat        k93_vnc_fb_pixel_format(const K93VNCClient *client);
uint8_t                   k93_vnc_fb_bpp_bytes(const K93VNCClient *client);
const K93VNCPixelFormat  *k93_vnc_active_pixel_format(const K93VNCClient *client);
const char               *k93_vnc_desktop_name(const K93VNCClient *client);
uint32_t                  k93_vnc_negotiated_security(const K93VNCClient *client);
uint32_t                  k93_vnc_negotiated_vencrypt_subtype(const K93VNCClient *client);
bool                      k93_vnc_is_tls_active(const K93VNCClient *client);
bool                      k93_vnc_is_connected(const K93VNCClient *client);
bool                      k93_vnc_is_macos_server(const K93VNCClient *client);
bool                      k93_vnc_is_update_in_flight(const K93VNCClient *client);
bool                      k93_vnc_is_still_refined(const K93VNCClient *client);
bool                      k93_vnc_supports_extended_desktop_size(const K93VNCClient *client);
const char               *k93_vnc_last_error(const K93VNCClient *client);
void                      k93_vnc_get_stats(const K93VNCClient *client, K93DeskSessionStats *out_stats);

/* =========================================================================
 * Pure-C99 Crypto, Wire Codec & Input Helpers (Directly Unit-Testable)
 * ========================================================================= */

/* Reverses bit order of a single byte (RFB VNCAuth DES key quirk). */
uint8_t  k93_vnc_reverse_bits8(uint8_t b);

/* Standard FIPS 46-3 single-block DES encryption (64-bit key, 64-bit block). */
void     k93_vnc_des_encrypt_block(const uint8_t key8[8],
                                   const uint8_t in8[8],
                                   uint8_t out8[8]);

/*
 * Computes RFB VNCAuth (security type 2) 16-byte challenge-response:
 * truncates/zero-pads password to 8 bytes, bit-reverses every key byte,
 * and DES-ECB encrypts both 8-byte blocks of `challenge`.
 */
void     k93_vnc_auth_response(const char *password,
                               const uint8_t challenge[16],
                               uint8_t response[16]);

/*
 * Computes unsigned big-endian (base^exp) mod mod, left-zero-padded to exact
 * `out_len` bytes. Uses Mbed TLS mbedtls_mpi when HAVE_MBEDTLS=1 and a
 * 32-bit-safe pure-C99 Montgomery/binary big-int implementation otherwise.
 * Returns K93_VNC_OK (0) on success or negative K93VNCStatus on error.
 */
int      k93_vnc_ard_modexp(const uint8_t *base,
                            size_t base_len,
                            const uint8_t *exp,
                            size_t exp_len,
                            const uint8_t *mod,
                            size_t mod_len,
                            uint8_t *out,
                            size_t out_len);

/* FIPS 197 AES-128 single-block ECB encrypt/decrypt (16-byte key & block). */
void     k93_vnc_aes128_ecb_encrypt_block(const uint8_t key[16],
                                          const uint8_t in[16],
                                          uint8_t out[16]);
void     k93_vnc_aes128_ecb_decrypt_block(const uint8_t key[16],
                                          const uint8_t in[16],
                                          uint8_t out[16]);

/*
 * Apple Remote Desktop (ARD Type 30) 128-byte credential encryption:
 *   aes_key[16] = MD5(shared_secret[0..secret_len-1])
 *   plain[0..63]   = NUL-terminated username (max 63 chars + NUL + padding)
 *   plain[64..127] = NUL-terminated password (max 63 chars + NUL + padding)
 *   out_ciphertext = AES-128-ECB(aes_key, plain) over 8 x 16-byte blocks.
 * Returns K93_VNC_OK (0) on success or negative K93VNCStatus on error.
 */
int      k93_vnc_ard_encrypt_credentials(const uint8_t *shared_secret,
                                         size_t secret_len,
                                         const char *username,
                                         const char *password,
                                         uint8_t out_ciphertext[128]);

/* Parses 12-byte RFB protocol banner "RFB MMM.mmm\n". Returns 0 on success. */
int      k93_vnc_parse_protocol_version(const uint8_t raw12[12],
                                        int *out_major,
                                        int *out_minor);

/* Formats negotiated RFB client version banner into `out12`. */
void     k93_vnc_format_protocol_version(int server_major,
                                         int server_minor,
                                         uint8_t out12[12]);

/* Converts a single encoded RFB pixel according to `pf` into RGBA8888 bytes. */
void     k93_vnc_convert_pixel_to_rgba(const uint8_t *px,
                                       const K93VNCPixelFormat *pf,
                                       uint8_t out_rgba[4]);

/* Packs 8-bit RGB channels into little-endian RGB565 (R5G6B5: R<<11 | G<<5 | B). */
uint16_t k93_vnc_rgba_to_rgb565(uint8_t r, uint8_t g, uint8_t b);

/* Converts a single encoded RFB pixel according to `pf` into 16-bit RGB565 (R5G6B5). */
uint16_t k93_vnc_convert_pixel_to_rgb565(const uint8_t *px,
                                         const K93VNCPixelFormat *pf);

/* Maps a single K93DeskKeyModifier bit to X11/macOS keysym (macOS Super -> 0xFFE7 Meta_L). */
uint32_t k93_vnc_modifier_to_keysym(uint8_t desk_mod_bit, bool macos_server);

/* Decodes Tight 1..3 byte compact length integer. Returns 0 on success. */
int      k93_vnc_decode_tight_length(const uint8_t *buf,
                                     size_t buf_len,
                                     size_t *out_val,
                                     size_t *out_consumed);

/* Wire encoders for KeyEvent (8 bytes) and PointerEvent (6 bytes). */
size_t   k93_vnc_encode_key_event(uint32_t keysym, bool down, uint8_t out[8]);
size_t   k93_vnc_encode_pointer_event(uint8_t rfb_button_mask,
                                      uint16_t x,
                                      uint16_t y,
                                      uint8_t out[6]);

/* Maps K93DeskMouseButton bitmask to RFB PointerEvent button bitmask. */
uint8_t  k93_vnc_map_mouse_buttons(uint8_t desk_button_mask);

/* Maps Unicode scalar value to X11 keysym (ASCII direct, >0xFF -> 0x01000000|cp). */
uint32_t k93_vnc_unicode_to_keysym(uint32_t codepoint);

#ifdef __cplusplus
}
#endif

#endif /* K93_VNC_CORE_H */
