/*
 * K93BeamProto.h
 * K93Desk v1.3.0 - K93BM1 Ultra-Lean Wireless Monitor Binary Wire Protocol
 *
 * Pure C99 protocol codec, UDP fragmenter/reassembler, Zlib still-4:4:4 tile
 * codec (via miniz), constant-time HMAC-SHA256 authentication (via K93Crypto),
 * and bounded low-latency TCP/TLS + optional UDP client engine (via K93TLSStream).
 *
 * Design targets:
 *   - Apple iPad 2 (armv7, 32-bit, 512 MB RAM, iOS 8.4.1, 1024x768 1x LCD)
 *   - TailRTC-inspired zero-bloat 24-byte wire framing
 *   - UU Remote-inspired adaptive still/motion cadence (60/30 FPS -> 3 FPS idle)
 *   - Selkies-inspired lossless Zlib 4:4:4 BGRA tile refinement 250 ms after motion stops
 */

#ifndef K93_BEAM_PROTO_H
#define K93_BEAM_PROTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "net/K93TLSStream.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ---- Wire Constants ---- */
#define K93_BEAM_MAGIC_STR              "K93BM1"
#define K93_BEAM_MAGIC_LEN              6u
#define K93_BEAM_PROTO_VERSION          1u
#define K93_BEAM_DEFAULT_PORT           49300u

#define K93_BEAM_HEADER_SIZE            24u
#define K93_BEAM_FRAG_SUBHDR_SIZE       8u
#define K93_BEAM_HELLO_PAYLOAD_SIZE     72u
#define K93_BEAM_WELCOME_PAYLOAD_SIZE   76u
#define K93_BEAM_VIDEO_SUBHDR_SIZE      16u
#define K93_BEAM_TILE_SUBHDR_SIZE       24u
#define K93_BEAM_AUDIO_SUBHDR_SIZE      16u
#define K93_BEAM_INPUT_PAYLOAD_SIZE     16u
#define K93_BEAM_INPUT_ACK_PAYLOAD_SIZE 12u
#define K93_BEAM_PING_PAYLOAD_SIZE      16u
#define K93_BEAM_KEYFRAME_REQ_SIZE      8u
#define K93_BEAM_MODE_CTRL_SIZE         16u
#define K93_BEAM_BYE_PAYLOAD_SIZE       4u

#define K93_BEAM_NONCE_LEN              16u
#define K93_BEAM_HMAC_LEN               32u
#define K93_BEAM_MAX_TOKEN_LEN          128u

/* ---- Safety & Resource Bounds (32-bit armv7 / 512 MB Jetsam Safe) ---- */
#define K93_BEAM_MIN_DIM                64u
#define K93_BEAM_MAX_DIM                2048u
#define K93_BEAM_DEFAULT_WIDTH          1024u
#define K93_BEAM_DEFAULT_HEIGHT         768u
#define K93_BEAM_DEFAULT_FPS            60u
#define K93_BEAM_DEFAULT_IDLE_FPS       3u
#define K93_BEAM_DEFAULT_STILL_DELAY_MS 250u
#define K93_BEAM_DEFAULT_BITRATE_KBPS   8000u
#define K93_BEAM_MIN_BITRATE_KBPS       500u
#define K93_BEAM_MAX_BITRATE_KBPS       25000u

#define K93_BEAM_MAX_PAYLOAD_SIZE       (4u * 1024u * 1024u)
#define K93_BEAM_MAX_VIDEO_PAYLOAD_SIZE (2u * 1024u * 1024u)
#define K93_BEAM_MAX_TILE_RAW_BYTES     (4u * 1024u * 1024u)
#define K93_BEAM_RX_BUF_KEEP_MAX        (512u * 1024u)
#define K93_BEAM_TILE_BUF_KEEP_MAX      (512u * 1024u)
#define K93_BEAM_MAX_AUDIO_PAYLOAD_SIZE (64u * 1024u)
#define K93_BEAM_MAX_REASM_BYTES        (512u * 1024u)
#define K93_BEAM_DEFAULT_UDP_MTU        1380u
#define K93_BEAM_MIN_UDP_MTU            64u
#define K93_BEAM_MAX_UDP_MTU            65507u
#define K93_BEAM_MAX_FRAGS              255u

/* ---- Status Codes ---- */
typedef enum K93BeamStatus {
    K93_BEAM_OK                  = 0,
    K93_BEAM_ERR_INVALID_ARG     = -1,
    K93_BEAM_ERR_BAD_MAGIC       = -2,
    K93_BEAM_ERR_UNSUPPORTED_VER = -3,
    K93_BEAM_ERR_BOUNDS          = -4,
    K93_BEAM_ERR_OVERFLOW        = -5,
    K93_BEAM_ERR_AUTH            = -6,
    K93_BEAM_ERR_DECOMPRESS      = -7,
    K93_BEAM_ERR_COMPRESS        = -8,
    K93_BEAM_ERR_OOM             = -9,
    K93_BEAM_ERR_IO              = -10,
    K93_BEAM_ERR_TIMEOUT         = -11,
    K93_BEAM_ERR_CLOSED          = -12,
    K93_BEAM_ERR_REJECTED        = -13,
    K93_BEAM_ERR_INCOMPLETE      = -14,
    K93_BEAM_ERR_FRAGMENT         = -15,
    K93_BEAM_ERR_TLS              = -16,
    K93_BEAM_ERR_TLS_MISMATCH     = -17,
    K93_BEAM_ERR_SERVER_NEEDS_TLS = -18
} K93BeamStatus;

/* ---- Message Types ---- */
typedef enum K93BeamMsgType {
    K93_BEAM_MSG_HELLO        = 0x01u,
    K93_BEAM_MSG_WELCOME      = 0x02u,
    K93_BEAM_MSG_VIDEO_H264   = 0x10u,
    K93_BEAM_MSG_STILL_444    = 0x11u,
    K93_BEAM_MSG_AUDIO_PCM    = 0x12u,
    K93_BEAM_MSG_INPUT        = 0x20u,
    K93_BEAM_MSG_INPUT_ACK    = 0x21u,
    K93_BEAM_MSG_PING         = 0x30u,
    K93_BEAM_MSG_PONG         = 0x31u,
    K93_BEAM_MSG_KEYFRAME_REQ = 0x40u,
    K93_BEAM_MSG_MODE_CTRL    = 0x41u,
    K93_BEAM_MSG_BYE          = 0xFFu
} K93BeamMsgType;

/* ---- Header Flags ---- */
#define K93_BEAM_HDR_FLAG_NONE       0x0000u
#define K93_BEAM_HDR_FLAG_KEYFRAME   0x0001u
#define K93_BEAM_HDR_FLAG_SPS_PPS    0x0002u
#define K93_BEAM_HDR_FLAG_AVCC       0x0004u
#define K93_BEAM_HDR_FLAG_ZLIB       0x0008u
#define K93_BEAM_HDR_FLAG_FULL_FRAME 0x0010u
#define K93_BEAM_HDR_FLAG_IDLE_DROP  0x0020u
#define K93_BEAM_HDR_FLAG_ENCRYPTED  0x0040u
#define K93_BEAM_HDR_FLAG_FRAGMENTED 0x0080u

/* ---- Negotiated Capability Flags ---- */
#define K93_BEAM_CAP_H264_ANNEXB     0x0001u
#define K93_BEAM_CAP_H264_AVCC       0x0002u
#define K93_BEAM_CAP_STILL_444       0x0004u
#define K93_BEAM_CAP_AUDIO_PCM       0x0008u
#define K93_BEAM_CAP_ADAPTIVE_IDLE   0x0010u
#define K93_BEAM_CAP_UDP_VIDEO       0x0020u
#define K93_BEAM_CAP_TLS             0x0040u
#define K93_BEAM_CAP_INPUT_ACK       0x0080u

/* ---- WELCOME Status Codes ---- */
typedef enum K93BeamWelcomeStatus {
    K93_BEAM_WELCOME_OK              = 0u,
    K93_BEAM_WELCOME_AUTH_FAILED     = 1u,
    K93_BEAM_WELCOME_UNSUPPORTED_VER = 2u,
    K93_BEAM_WELCOME_BUSY            = 3u,
    K93_BEAM_WELCOME_INVALID_PARAMS  = 4u
} K93BeamWelcomeStatus;

/* ---- Pixel Format & Compression for STILL_444_TILE ---- */
typedef enum K93BeamPixelFormat {
    K93_BEAM_PIXFMT_BGRA8888 = 0u,
    K93_BEAM_PIXFMT_RGBA8888 = 1u
} K93BeamPixelFormat;

typedef enum K93BeamTileCompression {
    K93_BEAM_COMP_RAW  = 0u,
    K93_BEAM_COMP_ZLIB = 1u
} K93BeamTileCompression;

#define K93_BEAM_TILE_FLAG_FINAL      0x0001u
#define K93_BEAM_TILE_FLAG_FULL_FRAME 0x0002u

/* ---- Input Event Kinds & Flags ---- */
typedef enum K93BeamInputKind {
    K93_BEAM_INPUT_MOUSE_ABS    = 1u,
    K93_BEAM_INPUT_MOUSE_REL    = 2u,
    K93_BEAM_INPUT_MOUSE_BUTTON = 3u,
    K93_BEAM_INPUT_SCROLL       = 4u,
    K93_BEAM_INPUT_KEY          = 5u,
    K93_BEAM_INPUT_UTF32        = 6u,
    K93_BEAM_INPUT_SPECIAL      = 7u
} K93BeamInputKind;

typedef enum K93BeamInputAction {
    K93_BEAM_ACTION_NONE   = 0u,
    K93_BEAM_ACTION_DOWN   = 1u,
    K93_BEAM_ACTION_UP     = 2u,
    K93_BEAM_ACTION_REPEAT = 3u
} K93BeamInputAction;

#define K93_BEAM_BTN_LEFT      0x01u
#define K93_BEAM_BTN_RIGHT     0x02u
#define K93_BEAM_BTN_MIDDLE    0x04u
#define K93_BEAM_BTN_BACK      0x08u
#define K93_BEAM_BTN_FORWARD   0x10u

#define K93_BEAM_MOD_SHIFT     0x01u
#define K93_BEAM_MOD_CTRL      0x02u
#define K93_BEAM_MOD_ALT       0x04u
#define K93_BEAM_MOD_SUPER     0x08u
#define K93_BEAM_MOD_CAPS      0x10u

#define K93_BEAM_SPECIAL_CAD         1u /* Ctrl+Alt+Del */
#define K93_BEAM_SPECIAL_ALTTAB      2u /* Alt+Tab */
#define K93_BEAM_SPECIAL_WINKEY      3u /* Win / Cmd tap */
#define K93_BEAM_SPECIAL_ESC         4u /* Escape */
#define K93_BEAM_SPECIAL_PRINTSCREEN 5u /* Print Screen */
#define K93_BEAM_SPECIAL_CTRL_C      6u /* Ctrl+C */
#define K93_BEAM_SPECIAL_CTRL_V      7u /* Ctrl+V */
#define K93_BEAM_SPECIAL_LOCK        8u /* Lock screen */

/* ---- Keyframe Request Reasons ---- */
typedef enum K93BeamKeyframeReason {
    K93_BEAM_KF_MANUAL     = 0u,
    K93_BEAM_KF_PKT_LOSS   = 1u,
    K93_BEAM_KF_DECODER    = 2u,
    K93_BEAM_KF_RESUME_BG  = 3u
} K93BeamKeyframeReason;

/* ---- Still Mode Control Values ---- */
typedef enum K93BeamStillCtrlMode {
    K93_BEAM_STILL_CTRL_OFF          = 0u,
    K93_BEAM_STILL_CTRL_AUTO         = 1u,
    K93_BEAM_STILL_CTRL_FORCE_NOW    = 2u,
    K93_BEAM_STILL_CTRL_UNCHANGED    = 0xFFu
} K93BeamStillCtrlMode;

/* ---- Wire Structs ---- */
typedef struct K93BeamHeader {
    uint8_t  version;
    uint8_t  msg_type;
    uint16_t flags;
    uint8_t  frag_idx;
    uint8_t  frag_count;
    uint32_t seq;
    uint32_t payload_len;
    uint32_t session_id;
} K93BeamHeader;

typedef struct K93BeamHello {
    uint16_t width;
    uint16_t height;
    uint8_t  fps;
    uint8_t  idle_fps;
    uint16_t cap_flags;
    uint32_t bitrate_kbps;
    uint16_t still_delay_ms;
    uint16_t udp_port;
    uint64_t client_ts_us;
    uint8_t  client_nonce[K93_BEAM_NONCE_LEN];
    uint8_t  auth_mac[K93_BEAM_HMAC_LEN];
} K93BeamHello;

typedef struct K93BeamWelcome {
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
    uint8_t  server_nonce[K93_BEAM_NONCE_LEN];
    uint32_t server_features;
    uint8_t  auth_mac[K93_BEAM_HMAC_LEN];
} K93BeamWelcome;

typedef struct K93BeamVideoFrame {
    uint64_t       pts_us;
    uint32_t       frame_id;
    uint16_t       width;
    uint16_t       height;
    uint16_t       flags;     /* K93_BEAM_HDR_FLAG_KEYFRAME / SPS_PPS / AVCC / IDLE_DROP */
    const uint8_t *nal_data;  /* Points into packet buffer */
    size_t         nal_len;
} K93BeamVideoFrame;

typedef struct K93BeamStillTile {
    uint64_t pts_us;
    uint16_t x;
    uint16_t y;
    uint16_t width;
    uint16_t height;
    uint32_t uncompressed_size;
    uint8_t  pixel_format; /* K93BeamPixelFormat */
    uint8_t  compression;  /* K93BeamTileCompression */
    uint16_t tile_flags;   /* K93_BEAM_TILE_FLAG_* */
} K93BeamStillTile;

typedef struct K93BeamAudioChunk {
    uint64_t       pts_us;
    uint32_t       sample_rate;
    uint8_t        channels;
    uint8_t        bits_per_sample;
    uint16_t       frame_count;
    const uint8_t *pcm_data; /* Interleaved little-endian int16 PCM */
    size_t         pcm_len;
} K93BeamAudioChunk;

typedef struct K93BeamInputEvent {
    uint8_t  kind;         /* K93BeamInputKind */
    uint8_t  action;       /* K93BeamInputAction */
    uint8_t  buttons;      /* K93_BEAM_BTN_* */
    uint8_t  modifiers;    /* K93_BEAM_MOD_* */
    int16_t  x_or_dx;
    int16_t  y_or_dy;
    uint32_t code;         /* Keycode/keysym/UTF32/special ID */
    uint32_t client_ts_ms;
} K93BeamInputEvent;

typedef struct K93BeamInputAck {
    uint32_t acked_seq;
    uint32_t echo_ts_ms;
    uint32_t host_flags;
} K93BeamInputAck;

typedef struct K93BeamPingPong {
    uint64_t client_ts_us;
    uint64_t server_ts_us;
} K93BeamPingPong;

typedef struct K93BeamKeyframeReq {
    uint32_t reason;
    uint32_t last_good_seq;
} K93BeamKeyframeReq;

typedef struct K93BeamModeCtrl {
    uint8_t  still_444_mode; /* K93BeamStillCtrlMode */
    uint8_t  target_fps;     /* 0 = unchanged */
    uint8_t  idle_fps;       /* 0 = unchanged */
    uint8_t  audio_enabled;  /* 0 = off, 1 = on, 0xFF = unchanged */
    uint16_t still_delay_ms; /* 0 = unchanged */
    uint16_t req_width;      /* 0 = unchanged */
    uint16_t req_height;     /* 0 = unchanged */
    uint16_t reserved;
    uint32_t bitrate_kbps;   /* 0 = unchanged */
} K93BeamModeCtrl;

/* ---- Bounded UDP Fragment Reassembler ---- */
typedef struct K93BeamReassembler {
    uint8_t  *buf;
    size_t    cap;
    bool      active;
    uint32_t  active_seq;
    uint32_t  active_session_id;
    uint8_t   active_msg_type;
    uint16_t  active_flags;
    uint8_t   frag_count;
    uint8_t   received_count;
    uint32_t  total_len;
    uint32_t  bytes_received;
    uint32_t  last_completed_seq;
    bool      has_completed;
    uint8_t   received_bitmap[32];
    uint32_t  frag_offsets[K93_BEAM_MAX_FRAGS];
    uint16_t  frag_lens[K93_BEAM_MAX_FRAGS];
} K93BeamReassembler;

/* ---- Client Session Configuration, Telemetry & Packet View ---- */
typedef struct K93BeamClientConfig {
    uint16_t width;
    uint16_t height;
    uint8_t  fps;
    uint8_t  idle_fps;
    uint16_t still_delay_ms;
    uint32_t bitrate_kbps;
    bool     use_tls;
    bool     allow_self_signed;
    bool     use_udp_video;
    bool     enable_still_444;
    bool     enable_audio_pcm;
    bool     enable_adaptive_idle;
    bool     request_input_ack;
    uint32_t timeout_ms;
    const char *auth_token;
    size_t   auth_token_len;
    const char *sni_hostname;
    k93_tls_fingerprint_cb fingerprint_cb;
    void    *fingerprint_ctx;
} K93BeamClientConfig;

typedef struct K93BeamStats {
    uint64_t frames_video;
    uint64_t frames_still_tiles;
    uint64_t frames_audio;
    uint64_t dropped_frames;
    uint64_t packets_rx;
    uint64_t packets_tx;
    uint64_t bytes_rx;
    uint64_t bytes_tx;
    uint64_t last_rtt_us;
    uint64_t smoothed_rtt_us;
    uint64_t last_motion_us;
    uint64_t last_still_us;
    uint32_t last_video_seq;
    uint32_t current_bitrate_kbps;
    float    current_fps;
    bool     in_still_444_mode;
    bool     is_encrypted;
    bool     udp_active;
} K93BeamStats;

typedef struct K93BeamPacketView {
    K93BeamHeader header;
    union {
        K93BeamVideoFrame  video;
        struct {
            K93BeamStillTile info;
            const uint8_t   *pixels;    /* Decompressed BGRA/RGBA pixels */
            size_t           pixel_len;
        } tile;
        K93BeamAudioChunk  audio;
        K93BeamInputAck    input_ack;
        K93BeamPingPong    ping_pong;
        uint32_t           bye_reason;
    } body;
    bool needs_keyframe; /* Set true if UDP gap or sequence discontinuity detected */
} K93BeamPacketView;

typedef struct K93BeamConnectDiagnostics {
    uint32_t dns_ms;
    uint32_t tcp_ms;
    uint32_t tls_ms;
    uint32_t handshake_ms;
    int      last_stream_status;
    int      last_mbedtls_err;
    int      last_os_errno;
    uint8_t  welcome_status;
    uint32_t server_features;
    bool     tls_active;
    bool     tls_mismatch;
    bool     server_requires_tls;
    char     tls_version[32];
    char     tls_cipher[64];
    char     error_stage[32];
    char     error_detail[160];
} K93BeamConnectDiagnostics;

typedef struct K93BeamClient K93BeamClient;

/* ---- Utility ---- */
uint64_t    k93_beam_now_us(void);
const char *k93_beam_status_str(int status);
const char *k93_beam_msg_type_str(uint8_t msg_type);
bool        k93_beam_bytes_look_like_tls_record(const uint8_t *buf, size_t len);

/* ---- 24-Byte Header Codec ---- */
int k93_beam_header_encode(const K93BeamHeader *hdr, uint8_t out[K93_BEAM_HEADER_SIZE]);
int k93_beam_header_decode(const uint8_t in[K93_BEAM_HEADER_SIZE], K93BeamHeader *out_hdr);

/* ---- HELLO / WELCOME + Constant-Time HMAC-SHA256 Auth ---- */
void k93_beam_hello_init_defaults(K93BeamHello *hello);

int k93_beam_hello_encode(const K93BeamHello *hello,
                          const char *auth_token,
                          size_t token_len,
                          uint8_t out[K93_BEAM_HELLO_PAYLOAD_SIZE]);

int k93_beam_hello_decode(const uint8_t *in,
                          size_t in_len,
                          K93BeamHello *out_hello);

int k93_beam_hello_verify(const uint8_t *raw_payload,
                          size_t payload_len,
                          const char *auth_token,
                          size_t token_len);

int k93_beam_welcome_encode(const K93BeamWelcome *welcome,
                            const uint8_t client_nonce[K93_BEAM_NONCE_LEN],
                            const char *auth_token,
                            size_t token_len,
                            uint8_t out[K93_BEAM_WELCOME_PAYLOAD_SIZE]);

int k93_beam_welcome_decode(const uint8_t *in,
                            size_t in_len,
                            K93BeamWelcome *out_welcome);

int k93_beam_welcome_verify(const uint8_t *raw_payload,
                            size_t payload_len,
                            const uint8_t client_nonce[K93_BEAM_NONCE_LEN],
                            const char *auth_token,
                            size_t token_len);

/* ---- VIDEO_H264 Codec ---- */
int k93_beam_video_encode(const K93BeamVideoFrame *frame,
                          uint8_t *out,
                          size_t out_cap,
                          size_t *out_len);

int k93_beam_video_decode(const uint8_t *in,
                          size_t in_len,
                          uint16_t hdr_flags,
                          K93BeamVideoFrame *out_frame);

uint16_t k93_beam_video_inspect_nal_flags(const uint8_t *nal_data,
                                          size_t nal_len,
                                          bool is_avcc);

/* ---- STILL_444_TILE Codec (Zlib via miniz, zip-bomb & overflow hardened) ---- */
int k93_beam_tile_encode(const K93BeamStillTile *tile,
                         const uint8_t *raw_pixels,
                         size_t raw_len,
                         bool use_zlib,
                         int zlib_level,
                         uint8_t *out,
                         size_t out_cap,
                         size_t *out_len);

int k93_beam_tile_decode_header(const uint8_t *in,
                                size_t in_len,
                                uint16_t max_fb_width,
                                uint16_t max_fb_height,
                                K93BeamStillTile *out_tile,
                                const uint8_t **out_data,
                                size_t *out_data_len);

int k93_beam_tile_decompress(const K93BeamStillTile *tile,
                             const uint8_t *comp_data,
                             size_t comp_len,
                             uint8_t *out_pixels,
                             size_t out_cap,
                             size_t *out_len);

/* ---- AUDIO_PCM Codec ---- */
int k93_beam_audio_encode(const K93BeamAudioChunk *chunk,
                          uint8_t *out,
                          size_t out_cap,
                          size_t *out_len);

int k93_beam_audio_decode(const uint8_t *in,
                          size_t in_len,
                          K93BeamAudioChunk *out_chunk);

/* ---- INPUT / INPUT_ACK / PING / PONG / KEYFRAME_REQ / MODE_CTRL / BYE ---- */
int k93_beam_input_encode(const K93BeamInputEvent *ev,
                          uint8_t out[K93_BEAM_INPUT_PAYLOAD_SIZE]);
int k93_beam_input_decode(const uint8_t *in,
                          size_t in_len,
                          K93BeamInputEvent *out_ev);

int k93_beam_input_ack_encode(const K93BeamInputAck *ack,
                              uint8_t out[K93_BEAM_INPUT_ACK_PAYLOAD_SIZE]);
int k93_beam_input_ack_decode(const uint8_t *in,
                              size_t in_len,
                              K93BeamInputAck *out_ack);

int k93_beam_ping_encode(const K93BeamPingPong *pp,
                         uint8_t out[K93_BEAM_PING_PAYLOAD_SIZE]);
int k93_beam_ping_decode(const uint8_t *in,
                         size_t in_len,
                         K93BeamPingPong *out_pp);
uint64_t k93_beam_rtt_us(uint64_t sent_ts_us, uint64_t now_ts_us);

int k93_beam_keyframe_req_encode(const K93BeamKeyframeReq *req,
                                 uint8_t out[K93_BEAM_KEYFRAME_REQ_SIZE]);
int k93_beam_keyframe_req_decode(const uint8_t *in,
                                 size_t in_len,
                                 K93BeamKeyframeReq *out_req);

int k93_beam_mode_ctrl_encode(const K93BeamModeCtrl *ctrl,
                              uint8_t out[K93_BEAM_MODE_CTRL_SIZE]);
int k93_beam_mode_ctrl_decode(const uint8_t *in,
                              size_t in_len,
                              K93BeamModeCtrl *out_ctrl);

int k93_beam_bye_encode(uint32_t reason, uint8_t out[K93_BEAM_BYE_PAYLOAD_SIZE]);
int k93_beam_bye_decode(const uint8_t *in, size_t in_len, uint32_t *out_reason);

/* ---- UDP Fragmentation & Bounded Reassembly ---- */
typedef int (*k93_beam_emit_dgram_cb)(const uint8_t *dgram, size_t len, void *ctx);

int  k93_beam_fragment_packet(const K93BeamHeader *base_hdr,
                              const uint8_t *payload,
                              size_t payload_len,
                              size_t mtu,
                              k93_beam_emit_dgram_cb emit_cb,
                              void *ctx);

int  k93_beam_reasm_init(K93BeamReassembler *r, size_t max_payload_cap);
void k93_beam_reasm_reset(K93BeamReassembler *r);
void k93_beam_reasm_free(K93BeamReassembler *r);

/*
 * Feeds a single received UDP datagram into the reassembler.
 * Returns:
 *   1 : Complete packet available in *out_hdr / *out_payload / *out_payload_len.
 *   0 : Fragment accepted; waiting for remaining fragments.
 *  <0 : Malformed or out-of-bounds datagram (K93BeamStatus).
 */
int  k93_beam_reasm_push(K93BeamReassembler *r,
                         const uint8_t *dgram,
                         size_t dgram_len,
                         K93BeamHeader *out_hdr,
                         const uint8_t **out_payload,
                         size_t *out_payload_len,
                         bool *out_gap_detected);

/* ---- Framed Stream Helpers (K93TLSStream TCP_NODELAY / Mbed TLS 3.6.8) ---- */
int k93_beam_stream_write_packet(K93TLSStream *stream,
                                 const K93BeamHeader *hdr,
                                 const uint8_t *payload,
                                 size_t payload_len);

int k93_beam_stream_read_packet(K93TLSStream *stream,
                                K93BeamHeader *out_hdr,
                                uint8_t *payload_buf,
                                size_t payload_cap,
                                size_t *out_payload_len);

/* ---- High-Level Bounded K93Beam Client Engine ---- */
void           k93_beam_client_config_init(K93BeamClientConfig *cfg);
K93BeamClient *k93_beam_client_create(const K93BeamClientConfig *cfg);
int            k93_beam_client_connect(K93BeamClient *client,
                                       const char *host,
                                       uint16_t port);
int            k93_beam_client_connect_stream(K93BeamClient *client,
                                              K93TLSStream *stream);
void           k93_beam_client_interrupt(K93BeamClient *client);
void           k93_beam_client_disconnect(K93BeamClient *client, uint32_t reason);
void           k93_beam_client_destroy(K93BeamClient *client);

bool           k93_beam_client_is_connected(const K93BeamClient *client);
void           k93_beam_client_get_welcome(const K93BeamClient *client,
                                           K93BeamWelcome *out_welcome);
void           k93_beam_client_get_stats(const K93BeamClient *client,
                                         K93BeamStats *out_stats);
void           k93_beam_client_get_diagnostics(const K93BeamClient *client,
                                               K93BeamConnectDiagnostics *out_diag);
/* Must only be called on the polling thread when no K93BeamPacketView is live (or when idle). */
void           k93_beam_client_trim_buffers(K93BeamClient *client);

/*
 * Polls TCP/TLS (and UDP when negotiated) for up to `timeout_ms`.
 * Returns:
 *   1 : Packet decoded into `out_pkt` (pointers valid until next poll/destroy).
 *   0 : Timeout (no complete packet ready yet).
 *  <0 : Error or clean disconnect (K93_BEAM_ERR_CLOSED on EOF/BYE).
 */
int            k93_beam_client_poll(K93BeamClient *client,
                                    uint32_t timeout_ms,
                                    K93BeamPacketView *out_pkt);

int            k93_beam_client_send_input(K93BeamClient *client,
                                          const K93BeamInputEvent *ev);
int            k93_beam_client_send_ping(K93BeamClient *client,
                                         uint64_t now_us);
int            k93_beam_client_send_keyframe_req(K93BeamClient *client,
                                                 uint32_t reason);
int            k93_beam_client_send_mode_ctrl(K93BeamClient *client,
                                              const K93BeamModeCtrl *ctrl);
int            k93_beam_client_set_still_444(K93BeamClient *client,
                                             bool enabled,
                                             bool force_refresh_now);
int            k93_beam_client_request_resolution(K93BeamClient *client,
                                                  uint16_t width,
                                                  uint16_t height);

#ifdef __cplusplus
}
#endif

#endif /* K93_BEAM_PROTO_H */
