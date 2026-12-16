/*
 * K93RustDeskCore.h
 * K93Desk v1.0.0 - Pure C99 Self-Hosted RustDesk / SubnetDesk H.264 Client Engine
 *
 * Implements:
 * - Zero-bloat Protobuf wire encoder & decoder (varint, zigzag, bytes, submsg, oneof)
 * - RustDesk BytesCodec variable-length (1..4 byte LE) TCP stream framing
 * - rendezvous.proto (v1.1.x / v1.5.x): hbbs UDP/TCP PunchHoleRequest /
 *   PunchHoleResponse / RequestRelay + hbbr TCP RelayResponse + direct LAN TCP 21118
 * - Encrypted session framing: RFC 8439 ChaCha20-Poly1305 AEAD & NaCl
 *   XSalsa20-Poly1305 (crypto_secretbox) + salted SHA-256 password hash auth
 * - message.proto (v1.1.x / v1.5.x): H.264-only negotiation (VideoFrame.h264s = 10)
 *   explicitly rejecting VP9/AV1/H.265/VP8/RGB/YUV so Apple A5 HW decoder handles
 *   100% of video, plus MouseEvent, KeyEvent, Clipboard, TestDelay RTT & RefreshVideo
 *
 * Strict pure-C99, 32-bit armv7 overflow-safe, zero unbounded allocations.
 */

#ifndef K93_RUSTDESK_CORE_H
#define K93_RUSTDESK_CORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "core/K93DeskProtocol.h"
#include "net/K93TLSStream.h"

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * Constants, Ports, Limits & Status Codes
 * ========================================================================= */

#define K93_RD_PORT_HBBS_TCP       21116u
#define K93_RD_PORT_HBBS_UDP       21116u
#define K93_RD_PORT_HBBR_RELAY     21117u
#define K93_RD_PORT_DIRECT_TCP     21118u

#define K93_RD_MAX_PACKET_BYTES    (4u * 1024u * 1024u)
#define K93_RD_MAX_STRING_LEN      256u
#define K93_RD_MAX_CLIPBOARD_BYTES 65536u
#define K93_RD_DEFAULT_TIMEOUT_MS  10000u
#define K93_RD_KEY_LEN             32u
#define K93_RD_CHACHA_NONCE_LEN    12u
#define K93_RD_NACL_NONCE_LEN      24u
#define K93_RD_TAG_LEN             16u

typedef enum K93RDStatus {
    K93_RD_OK                    =  0,
    K93_RD_ERR_INVALID           = -1,
    K93_RD_ERR_OOM               = -2,
    K93_RD_ERR_IO                = -3,
    K93_RD_ERR_TIMEOUT           = -4,
    K93_RD_ERR_CLOSED            = -5,
    K93_RD_ERR_PROTOBUF          = -6,
    K93_RD_ERR_BOUNDS            = -7,
    K93_RD_ERR_CRYPTO            = -8,
    K93_RD_ERR_AUTH              = -9,
    K93_RD_ERR_RENDEZVOUS        = -10,
    K93_RD_ERR_RELAY             = -11,
    K93_RD_ERR_UNSUPPORTED_CODEC = -12,
    K93_RD_ERR_PEER_OFFLINE      = -13
} K93RDStatus;

/* =========================================================================
 * Minimal Pure-C99 Protobuf Wire Encoder / Decoder
 * ========================================================================= */

typedef enum K93PBWireType {
    K93_PB_WIRE_VARINT = 0,
    K93_PB_WIRE_64BIT  = 1,
    K93_PB_WIRE_BYTES  = 2,
    K93_PB_WIRE_32BIT  = 5
} K93PBWireType;

typedef struct K93PBWriter {
    uint8_t *buf;
    size_t   cap;
    size_t   pos;
    int      err;
} K93PBWriter;

typedef struct K93PBReader {
    const uint8_t *buf;
    size_t         len;
    size_t         pos;
} K93PBReader;

void     k93_pb_writer_init(K93PBWriter *w, uint8_t *buf, size_t cap);
int      k93_pb_write_varint(K93PBWriter *w, uint64_t val);
int      k93_pb_write_tag(K93PBWriter *w, uint32_t field_num, K93PBWireType wt);
int      k93_pb_write_uint64(K93PBWriter *w, uint32_t field_num, uint64_t val);
int      k93_pb_write_int32(K93PBWriter *w, uint32_t field_num, int32_t val);
int      k93_pb_write_sint32(K93PBWriter *w, uint32_t field_num, int32_t val);
int      k93_pb_write_int64(K93PBWriter *w, uint32_t field_num, int64_t val);
int      k93_pb_write_bool(K93PBWriter *w, uint32_t field_num, bool val);
int      k93_pb_write_bytes(K93PBWriter *w, uint32_t field_num, const void *data, size_t len);
int      k93_pb_write_string(K93PBWriter *w, uint32_t field_num, const char *str);
uint32_t k93_pb_zigzag_encode32(int32_t v);
int32_t  k93_pb_zigzag_decode32(uint32_t v);

void     k93_pb_reader_init(K93PBReader *r, const uint8_t *buf, size_t len);
bool     k93_pb_reader_eof(const K93PBReader *r);
int      k93_pb_read_varint(K93PBReader *r, uint64_t *out_val);
int      k93_pb_read_tag(K93PBReader *r, uint32_t *out_field, uint8_t *out_wt);
int      k93_pb_read_bytes(K93PBReader *r, const uint8_t **out_ptr, size_t *out_len);
int      k93_pb_read_string(K93PBReader *r, char *out_str, size_t out_cap);
int      k93_pb_skip_field(K93PBReader *r, uint8_t wire_type);

/* =========================================================================
 * RustDesk Wire Framing (BytesCodec) & Crypto Primitives
 * ========================================================================= */

int  k93_rd_frame_encode_header(size_t payload_len, uint8_t out_hdr[4], size_t *out_hdr_len);
int  k93_rd_frame_decode_header(const uint8_t *buf,
                                size_t buf_len,
                                size_t *out_payload_len,
                                size_t *out_hdr_len);

/* RFC 8439 ChaCha20-Poly1305 AEAD */
int  k93_rd_chacha20_poly1305_seal(const uint8_t key[K93_RD_KEY_LEN],
                                   const uint8_t nonce[K93_RD_CHACHA_NONCE_LEN],
                                   const uint8_t *aad,
                                   size_t aad_len,
                                   const uint8_t *plaintext,
                                   size_t pt_len,
                                   uint8_t *ciphertext,
                                   uint8_t tag[K93_RD_TAG_LEN]);

int  k93_rd_chacha20_poly1305_open(const uint8_t key[K93_RD_KEY_LEN],
                                   const uint8_t nonce[K93_RD_CHACHA_NONCE_LEN],
                                   const uint8_t *aad,
                                   size_t aad_len,
                                   const uint8_t *ciphertext,
                                   size_t ct_len,
                                   const uint8_t tag[K93_RD_TAG_LEN],
                                   uint8_t *plaintext);

/* NaCl crypto_secretbox_xsalsa20poly1305 (output = 16-byte MAC || ciphertext) */
int  k93_rd_nacl_secretbox_seal(const uint8_t key[K93_RD_KEY_LEN],
                                const uint8_t nonce[K93_RD_NACL_NONCE_LEN],
                                const uint8_t *plaintext,
                                size_t pt_len,
                                uint8_t *out_box);

int  k93_rd_nacl_secretbox_open(const uint8_t key[K93_RD_KEY_LEN],
                                const uint8_t nonce[K93_RD_NACL_NONCE_LEN],
                                const uint8_t *box,
                                size_t box_len,
                                uint8_t *plaintext);

/* RustDesk password auth hash: SHA256(SHA256(password || salt) || challenge) */
void k93_rd_compute_password_hash(const char *password,
                                  const char *salt,
                                  const char *challenge,
                                  uint8_t out_hash[32]);

/* =========================================================================
 * RustDesk rendezvous.proto & message.proto Structs & Field IDs
 * ========================================================================= */

/* rendezvous.proto RendezvousMessage oneof field numbers */
typedef enum K93RDRendezvousField {
    K93_RD_RV_PUNCH_HOLE_REQUEST  = 8,
    K93_RD_RV_PUNCH_HOLE          = 9,
    K93_RD_RV_PUNCH_HOLE_SENT     = 10,
    K93_RD_RV_PUNCH_HOLE_RESPONSE = 11,
    K93_RD_RV_REQUEST_RELAY       = 18,
    K93_RD_RV_RELAY_RESPONSE      = 19
} K93RDRendezvousField;

/* message.proto Message oneof field numbers */
typedef enum K93RDMessageField {
    K93_RD_MSG_SIGNED_ID      = 3,
    K93_RD_MSG_PUBLIC_KEY     = 4,
    K93_RD_MSG_TEST_DELAY     = 5,
    K93_RD_MSG_VIDEO_FRAME    = 6,
    K93_RD_MSG_LOGIN_REQUEST  = 7,
    K93_RD_MSG_LOGIN_RESPONSE = 8,
    K93_RD_MSG_HASH           = 9,
    K93_RD_MSG_MOUSE_EVENT    = 10,
    K93_RD_MSG_KEY_EVENT      = 11,
    K93_RD_MSG_CLIPBOARD      = 12,
    K93_RD_MSG_MISC           = 19,
    K93_RD_MSG_PEER_INFO      = 20
} K93RDMessageField;

/* message.proto VideoFrame oneof field numbers */
typedef enum K93RDVideoFrameField {
    K93_RD_VF_VP9   = 1,
    K93_RD_VF_VP9S  = 6,
    K93_RD_VF_RGB   = 7,
    K93_RD_VF_YUV   = 8,
    K93_RD_VF_H264S = 10, /* ONLY accepted codec on Apple A5 */
    K93_RD_VF_H265S = 11,
    K93_RD_VF_VP8S  = 12,
    K93_RD_VF_AV1S  = 13
} K93RDVideoFrameField;

typedef enum K93RDRendezvousMode {
    K93_RD_MODE_DIRECT_LAN     = 0, /* Direct TCP 21118 (SubnetDesk / LAN IP) */
    K93_RD_MODE_RENDEZVOUS_UDP = 1, /* hbbs UDP 21116 -> direct or hbbr relay */
    K93_RD_MODE_RENDEZVOUS_TCP = 2, /* hbbs TCP 21116 -> direct or hbbr relay */
    K93_RD_MODE_FORCE_RELAY    = 3  /* hbbs RequestRelay -> hbbr TCP 21117 */
} K93RDRendezvousMode;

typedef enum K93RDCipherMode {
    K93_RD_CIPHER_NONE              = 0,
    K93_RD_CIPHER_CHACHA20_POLY1305 = 1,
    K93_RD_CIPHER_NACL_SECRETBOX    = 2
} K93RDCipherMode;

typedef struct K93RDPunchHoleResponse {
    bool     has_socket_addr;
    char     peer_ip[64];
    uint16_t peer_port;
    uint8_t  peer_pk[32];
    size_t   peer_pk_len;
    int32_t  failure;
    char     relay_server[K93_DESK_HOST_RELAY_MAX];
    bool     is_local;
    char     other_failure[128];
} K93RDPunchHoleResponse;

typedef struct K93RDRelayResponse {
    bool     has_socket_addr;
    char     peer_ip[64];
    uint16_t peer_port;
    char     uuid[64];
    char     relay_server[K93_DESK_HOST_RELAY_MAX];
    char     peer_id[64];
    uint8_t  peer_pk[32];
    size_t   peer_pk_len;
    char     refuse_reason[128];
    char     version[32];
} K93RDRelayResponse;

typedef struct K93RDPeerInfo {
    char     username[64];
    char     hostname[64];
    char     platform[32];
    char     version[32];
    uint16_t width;
    uint16_t height;
    int32_t  current_display;
} K93RDPeerInfo;

typedef struct K93RDEncodedVideoFrame {
    const uint8_t *data;
    size_t         len;
    bool           is_keyframe;
    int64_t        pts;
} K93RDEncodedVideoFrame;

typedef void (*k93_rd_h264_frame_cb)(const K93RDEncodedVideoFrame *frame, void *user_ctx);

/* Protobuf message codec helpers (directly unit-testable) */
int k93_rd_parse_socket_addr(const uint8_t *raw,
                             size_t len,
                             char *out_ip,
                             size_t ip_cap,
                             uint16_t *out_port);

int k93_rd_encode_punch_hole_request(const char *peer_id,
                                     const char *licence_key,
                                     const char *token,
                                     bool force_relay,
                                     uint8_t *out_buf,
                                     size_t out_cap,
                                     size_t *out_len);

int k93_rd_decode_punch_hole_response(const uint8_t *buf,
                                      size_t len,
                                      K93RDPunchHoleResponse *out_resp);

int k93_rd_encode_request_relay(const char *peer_id,
                                const char *uuid,
                                const char *relay_server,
                                const char *licence_key,
                                bool secure,
                                uint8_t *out_buf,
                                size_t out_cap,
                                size_t *out_len);

int k93_rd_encode_relay_response(const char *uuid,
                                 const char *relay_server,
                                 const char *peer_id,
                                 uint8_t *out_buf,
                                 size_t out_cap,
                                 size_t *out_len);

int k93_rd_decode_relay_response(const uint8_t *buf,
                                 size_t len,
                                 K93RDRelayResponse *out_resp);

int k93_rd_encode_login_request(const char *username,
                                const uint8_t *password_hash,
                                size_t password_hash_len,
                                const char *my_id,
                                const char *my_name,
                                bool disable_audio,
                                uint8_t *out_buf,
                                size_t out_cap,
                                size_t *out_len);

/*
 * Decodes a Message.video_frame payload (VideoFrame submessage).
 * Accepts ONLY VideoFrame.h264s (field 10) and invokes `cb` per frame.
 * Explicitly rejects VP9 (1/6), RGB (7), YUV (8), H.265 (11), VP8 (12), AV1 (13)
 * returning K93_RD_ERR_UNSUPPORTED_CODEC and setting *out_rejected_field.
 */
int k93_rd_decode_video_frame(const uint8_t *vf_bytes,
                              size_t vf_len,
                              k93_rd_h264_frame_cb cb,
                              void *user_ctx,
                              uint32_t *out_rejected_field);

int k93_rd_encode_mouse_event(int32_t mask,
                              int32_t x,
                              int32_t y,
                              uint8_t *out_buf,
                              size_t out_cap,
                              size_t *out_len);

int k93_rd_encode_key_event(bool down,
                            bool press,
                            uint32_t unicode_or_chr,
                            int32_t control_key,
                            uint8_t modifiers,
                            uint8_t *out_buf,
                            size_t out_cap,
                            size_t *out_len);

int k93_rd_encode_refresh_video(uint8_t *out_buf, size_t out_cap, size_t *out_len);
int k93_rd_encode_h264_only_option(uint8_t *out_buf, size_t out_cap, size_t *out_len);
int k93_rd_encode_test_delay(int64_t time_us,
                             bool from_client,
                             uint8_t *out_buf,
                             size_t out_cap,
                             size_t *out_len);
int k93_rd_encode_clipboard(const char *utf8_text,
                            size_t text_len,
                            uint8_t *out_buf,
                            size_t out_cap,
                            size_t *out_len);

/* =========================================================================
 * RustDesk Session Client Lifecycle & Callbacks
 * ========================================================================= */

typedef struct K93RDClient K93RDClient;

typedef void (*k93_rd_video_cb)(const K93DeskVideoFrame *frame, void *user_ctx);
typedef void (*k93_rd_peer_info_cb)(const K93RDPeerInfo *info, void *user_ctx);
typedef void (*k93_rd_clipboard_cb)(const char *utf8_text, size_t len, void *user_ctx);
typedef void (*k93_rd_codec_rejected_cb)(uint32_t rejected_field, void *user_ctx);

typedef struct K93RDCallbacks {
    k93_rd_video_cb          on_video_frame;
    k93_rd_peer_info_cb      on_peer_info;
    k93_rd_clipboard_cb      on_clipboard;
    k93_rd_codec_rejected_cb on_codec_rejected;
    void                    *user_ctx;
} K93RDCallbacks;

typedef struct K93RDConfig {
    K93RDRendezvousMode mode;
    char                host[K93_DESK_HOST_ADDR_MAX];       /* Direct LAN IP or peer ID */
    uint16_t            port;                               /* Direct port (21118) or hbbs (21116) */
    char                peer_id[64];                        /* Remote RustDesk ID (hbbs/hbbr) */
    char                rendezvous_host[K93_DESK_HOST_RELAY_MAX]; /* hbbs host */
    uint16_t            rendezvous_port;                    /* hbbs port (21116) */
    char                relay_host[K93_DESK_HOST_RELAY_MAX];/* optional hbbr host override */
    uint16_t            relay_port;                         /* hbbr port (21117) */
    char                licence_key[128];                   /* hbbs public key / licence key */
    char                username[K93_DESK_HOST_USER_MAX];
    char                password[K93_DESK_HOST_CRED_MAX];   /* Never log */
    char                my_id[64];
    char                my_name[64];
    K93RDCipherMode     cipher_mode;
    bool                has_preshared_key;
    uint8_t             preshared_key[K93_RD_KEY_LEN];      /* Never log */
    bool                disable_audio;
    uint32_t            timeout_ms;
    K93RDCallbacks      callbacks;
} K93RDConfig;

void         k93_rd_config_init(K93RDConfig *cfg);
K93RDClient *k93_rd_client_create(const K93RDConfig *cfg);
void         k93_rd_client_destroy(K93RDClient *client);

/* Connects via direct TCP 21118 OR hbbs rendezvous + hbbr relay and completes login. */
int  k93_rd_connect(K93RDClient *client);

/* Performs RustDesk session handshake on an already-connected socket fd (loopback tests). */
int  k93_rd_attach_fd_and_handshake(K93RDClient *client, int fd, bool take_ownership);

void k93_rd_disconnect(K93RDClient *client);
void k93_rd_interrupt(K93RDClient *client);
void k93_rd_set_wake_fd(K93RDClient *client, int wake_fd);

/*
 * Polls socket up to `timeout_ms` and dispatches one RustDesk message.
 * Returns: 1 (message processed), 0 (timeout/idle), <0 (negative K93RDStatus).
 */
int  k93_rd_poll_message(K93RDClient *client, uint32_t timeout_ms);

/* Outbound session controls & input */
int  k93_rd_request_keyframe(K93RDClient *client);
int  k93_rd_send_ping(K93RDClient *client);
int  k93_rd_send_input_event(K93RDClient *client, const K93DeskInputEvent *ev);
int  k93_rd_send_clipboard(K93RDClient *client, const char *utf8_text, size_t len);

/* Telemetry & Inspection */
bool           k93_rd_is_connected(const K93RDClient *client);
bool           k93_rd_is_encrypted(const K93RDClient *client);
bool           k93_rd_is_relayed(const K93RDClient *client);
uint64_t       k93_rd_rejected_non_h264_count(const K93RDClient *client);
const char    *k93_rd_last_error(const K93RDClient *client);
void           k93_rd_get_peer_info(const K93RDClient *client, K93RDPeerInfo *out_info);
void           k93_rd_get_stats(const K93RDClient *client, K93DeskSessionStats *out_stats);

#ifdef __cplusplus
}
#endif

#endif /* K93_RUSTDESK_CORE_H */
