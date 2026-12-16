#ifndef K93_MOONLIGHT_CORE_H
#define K93_MOONLIGHT_CORE_H

/*
 * K93MoonlightCore.h
 * K93Desk v1.0.0 - Clean-Room Pure-C99 Moonlight / GameStream Protocol Engine
 *
 * Targets: Sunshine, Apollo, Nonary/Vibepollo, AlkaidLab/foundation-sunshine
 * (including Wired USB 127.0.0.1 loopback mode), Wolf, and Punktfunk.
 *
 * Hardware target: Apple iPad 2 (iPad2,4, 32-bit armv7, iOS 8.4.1, 512 MB RAM).
 * Strictly forces H.264 8-bit SDR 4:2:0 (HEVC, AV1, and HDR explicitly disabled).
 * Pure C99: zero Objective-C/Apple headers, strict bounds checking, 32-bit
 * overflow safety, bounded allocations, and zero logged secrets/PINs/keys.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "core/K93DeskProtocol.h"
#include "core/K93RingBuffer.h"

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * Protocol Constants & Bounded Memory Ceilings (512 MB iPad 2 Safe)
 * ========================================================================= */

#define K93_ML_DEFAULT_HTTP_PORT        47989u
#define K93_ML_DEFAULT_HTTPS_PORT       47984u
#define K93_ML_DEFAULT_RTSP_PORT        48010u
#define K93_ML_DEFAULT_VIDEO_PORT       47998u
#define K93_ML_DEFAULT_CONTROL_PORT     47999u
#define K93_ML_DEFAULT_AUDIO_PORT       48000u

#define K93_ML_DEFAULT_PACKET_SIZE      1024u
#define K93_ML_MIN_PACKET_SIZE          256u
#define K93_ML_MAX_PACKET_SIZE          1392u

#define K93_ML_MAX_APPS                 64u
#define K93_ML_MAX_HTTP_BODY_BYTES      (256u * 1024u)
#define K93_ML_MAX_RTSP_MSG_BYTES       (16u * 1024u)
#define K93_ML_MAX_RTP_PACKET_BYTES     1500u
#define K93_ML_MAX_FRAME_BYTES          (512u * 1024u)
#define K93_ML_FRAME_RING_BYTES         (1024u * 1024u)
#define K93_ML_FRAME_RING_SLOTS         32u
#define K93_ML_REORDER_WINDOW           32u
#define K93_ML_FEC_MAX_DATA_SHARDS      16u
#define K93_ML_MAX_SPS_PPS_BYTES        512u
#define K93_ML_MAX_CERT_PEM_BYTES       2048u
#define K93_ML_MAX_INPUT_PKT_BYTES      512u
#define K93_ML_PIN_LEN                  4u

/* Moonlight / Sunshine input magic values (wire big-endian/little-endian) */
#define K93_ML_INPUT_MAGIC_KEY_DOWN         0x00000003u
#define K93_ML_INPUT_MAGIC_KEY_UP           0x00000004u
#define K93_ML_INPUT_MAGIC_MOUSE_ABS        0x00000005u
#define K93_ML_INPUT_MAGIC_MOUSE_REL        0x00000007u
#define K93_ML_INPUT_MAGIC_MOUSE_BTN_DOWN   0x00000008u
#define K93_ML_INPUT_MAGIC_MOUSE_BTN_UP     0x00000009u
#define K93_ML_INPUT_MAGIC_SCROLL_VERT      0x0000000Au
#define K93_ML_INPUT_MAGIC_MULTI_GAMEPAD    0x0000000Cu
#define K93_ML_INPUT_MAGIC_UTF8_TEXT        0x00000017u
#define K93_ML_INPUT_MAGIC_SCROLL_HORIZ     0x55000001u

/* Moonlight NV_VIDEO_PACKET flags */
#define K93_ML_NV_FLAG_CONTAINS_PIC_DATA    0x01u
#define K93_ML_NV_FLAG_EOF                  0x02u
#define K93_ML_NV_FLAG_SOF                  0x04u

/* Moonlight mouse button wire identifiers */
#define K93_ML_MOUSE_BTN_LEFT               0x01u
#define K93_ML_MOUSE_BTN_MIDDLE             0x02u
#define K93_ML_MOUSE_BTN_RIGHT              0x03u
#define K93_ML_MOUSE_BTN_X1                 0x04u
#define K93_ML_MOUSE_BTN_X2                 0x05u

/* Moonlight keyboard modifier wire flags */
#define K93_ML_MOD_SHIFT                    0x01u
#define K93_ML_MOD_CTRL                     0x02u
#define K93_ML_MOD_ALT                      0x04u
#define K93_ML_MOD_META                     0x08u

/* =========================================================================
 * Status Codes
 * ========================================================================= */

typedef enum K93MoonlightStatus {
    K93_ML_OK                     = 0,
    K93_ML_ERR_INVALID_ARG        = -1,
    K93_ML_ERR_OOM                = -2,
    K93_ML_ERR_BUFFER_TOO_SMALL   = -3,
    K93_ML_ERR_OVERFLOW           = -4,
    K93_ML_ERR_PROTOCOL           = -5,
    K93_ML_ERR_NETWORK            = -6,
    K93_ML_ERR_TLS                = -7,
    K93_ML_ERR_AUTH_PAIRING       = -8,
    K93_ML_ERR_UNSUPPORTED_CODEC  = -9,
    K93_ML_ERR_TIMEOUT            = -10,
    K93_ML_ERR_CLOSED             = -11,
    K93_ML_ERR_NOT_PAIRED         = -12,
    K93_ML_ERR_CRYPTO             = -13,
    K93_ML_ERR_STATE              = -14
} K93MoonlightStatus;

/* =========================================================================
 * Endpoint, Stream Config & Client Identity
 * ========================================================================= */

typedef struct K93MoonlightEndpoint {
    char     host[K93_DESK_HOST_ADDR_MAX];
    uint16_t http_port;
    uint16_t https_port;
    uint16_t rtsp_port;
    uint16_t video_port;
    uint16_t control_port;
    uint16_t audio_port;
    bool     is_wired_usb;
    bool     tls_enabled;
    bool     tls_allow_tofu;
    char     cert_fingerprint_sha256[K93_DESK_CERT_FP_HEX_MAX];
} K93MoonlightEndpoint;

typedef struct K93MoonlightConfig {
    K93MoonlightEndpoint endpoint;
    K93DeskHostPreset    preset;
    uint16_t             width;
    uint16_t             height;
    uint8_t              fps;
    uint32_t             bitrate_kbps;
    uint16_t             packet_size;
    bool                 request_virtual_display;
    bool                 audio_enabled;
    bool                 encrypt_input;
    K93DeskVideoFormat   output_format;
    uint32_t             connect_timeout_ms;
    uint32_t             io_timeout_ms;
} K93MoonlightConfig;

typedef struct K93MoonlightIdentity {
    char     unique_id[33];
    uint8_t  client_cert_pem[K93_ML_MAX_CERT_PEM_BYTES];
    size_t   client_cert_pem_len;
    uint8_t  client_cert_sha256[32];
    char     client_cert_fp_hex[65];
    uint8_t  rikey[16];
    uint32_t rikeyid;
} K93MoonlightIdentity;

/* Resolve host/ports including Foundation-Sunshine Wired USB 127.0.0.1 override. */
int  k93_ml_resolve_endpoint(const K93DeskHostProfile *profile,
                             K93MoonlightEndpoint *out_ep);

/* Populate safe iPad 2 H.264 8-bit SDR config from a K93DeskHostProfile. */
void k93_ml_config_from_profile(const K93DeskHostProfile *profile,
                                K93MoonlightConfig *out_cfg);

/* Initialize client identity (random 16-hex uniqueid, cert SHA-256, rikey/rikeyid). */
int  k93_ml_identity_init(K93MoonlightIdentity *id, const char *optional_unique_id);

/* Securely wipe keys and identity material. */
void k93_ml_identity_wipe(K93MoonlightIdentity *id);

/* Safe iOS 8 / C99 wall-clock microsecond timestamp (uses gettimeofday, never clock_gettime). */
uint64_t k93_ml_now_us(void);

/* =========================================================================
 * Pure-C99 Pairing Crypto & AES-128 Helpers (Zero Secret Logging)
 * ========================================================================= */

/* Validate that `pin` is exactly 4 ASCII digits ('0'-'9'). Returns K93_ML_OK or error. */
int k93_ml_validate_pin(const char *pin);

/* Derive 16-byte GameStream/Sunshine pairing AES-128 key from salt + 4-digit PIN. */
int k93_ml_derive_pin_aes_key(const uint8_t salt[16],
                              const char *pin,
                              uint8_t server_gen,
                              uint8_t out_key[16]);

/* AES-128-ECB (len must be a positive multiple of 16; supports in-place). */
int k93_ml_aes128_ecb_encrypt(const uint8_t key[16],
                              const uint8_t *in,
                              uint8_t *out,
                              size_t len);
int k93_ml_aes128_ecb_decrypt(const uint8_t key[16],
                              const uint8_t *in,
                              uint8_t *out,
                              size_t len);

/* AES-128-CBC (len must be a positive multiple of 16; supports in-place). */
int k93_ml_aes128_cbc_encrypt(const uint8_t key[16],
                              const uint8_t iv[16],
                              const uint8_t *in,
                              uint8_t *out,
                              size_t len);
int k93_ml_aes128_cbc_decrypt(const uint8_t key[16],
                              const uint8_t iv[16],
                              const uint8_t *in,
                              uint8_t *out,
                              size_t len);

/* AES-128-GCM authenticated encryption / decryption (16-byte tag, CT tag check). */
int k93_ml_aes128_gcm_encrypt(const uint8_t key[16],
                              const uint8_t *iv,
                              size_t iv_len,
                              const uint8_t *aad,
                              size_t aad_len,
                              const uint8_t *plaintext,
                              size_t pt_len,
                              uint8_t *ciphertext,
                              uint8_t tag[16]);
int k93_ml_aes128_gcm_decrypt(const uint8_t key[16],
                              const uint8_t *iv,
                              size_t iv_len,
                              const uint8_t *aad,
                              size_t aad_len,
                              const uint8_t *ciphertext,
                              size_t ct_len,
                              const uint8_t tag[16],
                              uint8_t *plaintext);

/* =========================================================================
 * HTTP/HTTPS Control Plane & XML ServerInfo / AppList / Launch / Pair
 * ========================================================================= */

typedef struct K93MoonlightServerInfo {
    int      status_code;
    char     status_message[64];
    char     hostname[64];
    char     app_version[32];
    char     gfe_version[32];
    char     unique_id[64];
    char     state[64];
    uint16_t https_port;
    uint16_t external_port;
    uint32_t current_game;
    bool     pair_status;
    uint32_t server_codec_mode_support;
    uint32_t max_luma_pixels_hevc;
    uint8_t  server_generation;
    bool     supports_virtual_display;
} K93MoonlightServerInfo;

typedef struct K93MoonlightAppEntry {
    uint32_t id;
    char     title[128];
    bool     is_hdr_supported;
} K93MoonlightAppEntry;

typedef struct K93MoonlightLaunchResult {
    int      status_code;
    bool     game_session;
    bool     resume_ok;
    char     session_url[256];
    char     rtsp_host[K93_DESK_HOST_ADDR_MAX];
    uint16_t rtsp_port;
    bool     rtsp_encrypted;
} K93MoonlightLaunchResult;

typedef struct K93MoonlightPairResponse {
    int  status_code;
    bool paired;
    char plaincert_hex[4096];
    char challenge_resp_hex[256];
    char pairing_secret_hex[1024];
} K93MoonlightPairResponse;

/* Bounded XML extraction helpers (zero recursion, zero heap allocation). */
int k93_ml_xml_extract_tag(const char *xml,
                           size_t xml_len,
                           const char *tag,
                           char *out,
                           size_t out_cap);

int k93_ml_xml_extract_attr(const char *xml,
                            size_t xml_len,
                            const char *tag,
                            const char *attr,
                            char *out,
                            size_t out_cap);

/* XML parsers for GameStream / Sunshine / Apollo / Vibepollo / Wolf responses. */
int k93_ml_parse_serverinfo_xml(const char *xml,
                                size_t xml_len,
                                K93MoonlightServerInfo *out_info);

int k93_ml_parse_applist_xml(const char *xml,
                             size_t xml_len,
                             K93MoonlightAppEntry *out_apps,
                             size_t max_apps,
                             size_t *out_count);

int k93_ml_parse_launch_xml(const char *xml,
                            size_t xml_len,
                            K93MoonlightLaunchResult *out_res);

int k93_ml_parse_pair_xml(const char *xml,
                          size_t xml_len,
                          K93MoonlightPairResponse *out_res);

/* HTTP/HTTPS URL path & request builders. */
int k93_ml_build_serverinfo_path(const K93MoonlightIdentity *id,
                                 char *out,
                                 size_t out_cap);

int k93_ml_build_applist_path(const K93MoonlightIdentity *id,
                              char *out,
                              size_t out_cap);

/*
 * Builds /launch or /resume query string with explicit width=1024&height=768&
 * fps=30|60&bitrate=...&codec=h264&hdr=0 virtual-display parameters for
 * Vibepollo, Apollo, Foundation-Sunshine, Sunshine, and Wolf.
 */
int k93_ml_build_launch_path(const K93MoonlightIdentity *id,
                             const K93MoonlightConfig *cfg,
                             uint32_t app_id,
                             bool is_resume,
                             char *out,
                             size_t out_cap);

int k93_ml_build_cancel_path(const K93MoonlightIdentity *id,
                             char *out,
                             size_t out_cap);

int k93_ml_build_pair_stage_path(const K93MoonlightIdentity *id,
                                 const char *extra_query,
                                 char *out,
                                 size_t out_cap);

int k93_ml_build_http_get_request(const char *host,
                                  uint16_t port,
                                  const char *path_and_query,
                                  char *out,
                                  size_t out_cap,
                                  size_t *out_len);

/* Perform a bounded HTTP/1.1 or HTTPS GET via K93TLSStream + K93HTTPParser. */
int k93_ml_http_get(const K93MoonlightEndpoint *ep,
                    bool use_https,
                    const char *path_and_query,
                    uint32_t timeout_ms,
                    int *out_http_status,
                    char *out_body,
                    size_t out_body_cap,
                    size_t *out_body_len,
                    char out_peer_fp_hex[65]);

/* =========================================================================
 * RTSP Session Negotiation (H.264 8-bit SDR Forced, HEVC/AV1 Disabled)
 * ========================================================================= */

typedef struct K93MoonlightRTSPResponse {
    int      status_code;
    uint32_t cseq;
    size_t   content_length;
    char     session_id[64];
    char     ping_payload[32];
    uint16_t server_port;
    uint16_t video_port;
    uint16_t audio_port;
    uint16_t control_port;
    uint32_t server_feature_flags;
    bool     server_forces_non_h264;
    char     body[4096];
    size_t   body_len;
} K93MoonlightRTSPResponse;

int k93_ml_rtsp_build_options(const char *host,
                              uint16_t port,
                              uint32_t cseq,
                              char *out,
                              size_t out_cap,
                              size_t *out_len);

int k93_ml_rtsp_build_describe(const char *host,
                               uint16_t port,
                               uint32_t cseq,
                               char *out,
                               size_t out_cap,
                               size_t *out_len);

int k93_ml_rtsp_build_setup(const char *stream_id,
                            uint32_t cseq,
                            const char *session_id,
                            uint16_t client_port,
                            char *out,
                            size_t out_cap,
                            size_t *out_len);

int k93_ml_rtsp_build_announce_sdp(const K93MoonlightConfig *cfg,
                                   char *out,
                                   size_t out_cap,
                                   size_t *out_len);

int k93_ml_rtsp_build_announce(const K93MoonlightConfig *cfg,
                               uint32_t cseq,
                               const char *session_id,
                               char *out,
                               size_t out_cap,
                               size_t *out_len);

int k93_ml_rtsp_build_play(uint32_t cseq,
                           const char *session_id,
                           char *out,
                           size_t out_cap,
                           size_t *out_len);

int k93_ml_rtsp_parse_response(const uint8_t *buf,
                               size_t len,
                               K93MoonlightRTSPResponse *out_resp,
                               size_t *out_consumed);

/* =========================================================================
 * UDP RTP H.264 Depacketizer + Reorder Ring + XOR FEC + K93FrameRing
 * ========================================================================= */

typedef struct K93MoonlightReorderSlot K93MoonlightReorderSlot;
typedef struct K93MoonlightFECBlock    K93MoonlightFECBlock;

typedef struct K93MoonlightDepacketizer {
    K93FrameRing             frame_ring;
    K93FrameCursor           frame_cursor;
    K93DeskVideoFormat       output_format;

    /* Heap-allocated bounded working storage (keeps struct stack-safe) */
    K93MoonlightReorderSlot *reorder_slots;
    K93MoonlightFECBlock    *fec_block;
    uint8_t                 *frame_buf;
    size_t                   frame_len;
    size_t                   frame_cap;
    uint8_t                 *avcc_scratch;
    size_t                   avcc_scratch_cap;

    /* Reorder & RTP assembly state */
    bool                     seq_initialized;
    uint16_t                 next_expected_seq;
    bool                     in_fu_a;
    uint8_t                  fu_a_nal_header;
    bool                     frame_has_vcl;
    bool                     frame_is_keyframe;
    bool                     frame_corrupted;
    uint32_t                 current_rtp_ts;
    uint32_t                 frame_index;
    uint64_t                 last_recv_us;

    /* Cached SPS / PPS for keyframe injection */
    uint8_t                  sps[K93_ML_MAX_SPS_PPS_BYTES];
    size_t                   sps_len;
    uint8_t                  pps[K93_ML_MAX_SPS_PPS_BYTES];
    size_t                   pps_len;

    /* IDR recovery state */
    bool                     awaiting_idr;
    bool                     idr_request_needed;

    /* Telemetry counters */
    uint64_t                 packets_received;
    uint64_t                 packets_reordered;
    uint64_t                 packets_dropped;
    uint64_t                 fec_recovered;
    uint64_t                 frames_assembled;
    uint64_t                 keyframes_assembled;
    uint64_t                 idr_recovery_triggers;
} K93MoonlightDepacketizer;

int  k93_ml_depacketizer_init(K93MoonlightDepacketizer *dp,
                              K93DeskVideoFormat output_format);
void k93_ml_depacketizer_reset(K93MoonlightDepacketizer *dp);
void k93_ml_depacketizer_free(K93MoonlightDepacketizer *dp);

/* Feed RFC 6184 RTP H.264 packet (Single NAL, STAP-A, FU-A) with reorder ring. */
int  k93_ml_depacketizer_feed_rtp(K93MoonlightDepacketizer *dp,
                                  const uint8_t *pkt,
                                  size_t len,
                                  uint64_t recv_time_us);

/* Feed Moonlight/Sunshine RTP + 16-byte NV_VIDEO_PACKET H.264 stream packet. */
int  k93_ml_depacketizer_feed_nv_packet(K93MoonlightDepacketizer *dp,
                                        const uint8_t *pkt,
                                        size_t len,
                                        uint64_t recv_time_us);

/* Feed an XOR FEC parity shard covering [base_seq .. base_seq + data_count - 1]. */
int  k93_ml_depacketizer_feed_fec_xor(K93MoonlightDepacketizer *dp,
                                      uint16_t base_seq,
                                      uint8_t data_count,
                                      const uint8_t *parity,
                                      size_t parity_len,
                                      uint64_t recv_time_us);

/* Pop next completed H.264 frame from K93FrameRing. Returns 1 if popped, 0 if empty, <0 on err. */
int  k93_ml_depacketizer_pop_frame(K93MoonlightDepacketizer *dp,
                                   uint8_t *out_buf,
                                   size_t out_cap,
                                   K93DeskVideoFrame *out_frame);

/* Returns true once whenever loss triggered IDR recovery, clearing the latch. */
bool k93_ml_depacketizer_take_idr_request(K93MoonlightDepacketizer *dp);

/* =========================================================================
 * UDP / ENet-Compatible Framer, Input Encoders & Heartbeat / RTT Estimator
 * ========================================================================= */

typedef enum K93MoonlightENetCommand {
    K93_ML_ENET_CMD_NONE            = 0,
    K93_ML_ENET_CMD_ACK             = 1,
    K93_ML_ENET_CMD_CONNECT         = 2,
    K93_ML_ENET_CMD_VERIFY_CONNECT  = 3,
    K93_ML_ENET_CMD_DISCONNECT      = 4,
    K93_ML_ENET_CMD_PING            = 5,
    K93_ML_ENET_CMD_SEND_RELIABLE   = 6,
    K93_ML_ENET_CMD_SEND_UNRELIABLE = 7,
    K93_ML_ENET_CMD_PONG            = 8
} K93MoonlightENetCommand;

typedef enum K93MoonlightCtrlType {
    K93_ML_CTRL_TERMINATION    = 0x0109u,
    K93_ML_CTRL_PERIODIC_PING  = 0x0200u,
    K93_ML_CTRL_PERIODIC_PONG  = 0x0201u,
    K93_ML_CTRL_INPUT_DATA     = 0x0206u,
    K93_ML_CTRL_IDR_FRAME      = 0x0302u,
    K93_ML_CTRL_START_B        = 0x0307u
} K93MoonlightCtrlType;

typedef struct K93MoonlightGamepadState {
    uint16_t controller_number;
    uint16_t active_gamepad_mask;
    uint32_t button_flags;
    uint8_t  left_trigger;
    uint8_t  right_trigger;
    int16_t  left_stick_x;
    int16_t  left_stick_y;
    int16_t  right_stick_x;
    int16_t  right_stick_y;
} K93MoonlightGamepadState;

typedef struct K93MoonlightRTT {
    float    srtt_ms;
    float    rttvar_ms;
    float    last_rtt_ms;
    float    min_rtt_ms;
    float    max_rtt_ms;
    uint32_t next_seq;
    uint32_t last_ping_seq;
    uint64_t last_ping_sent_us;
    uint64_t last_pong_recv_us;
    uint64_t pings_sent;
    uint64_t pongs_received;
    bool     has_sample;
} K93MoonlightRTT;

/* Compact ENet-compatible UDP command framing. */
int k93_ml_enet_wrap(uint16_t peer_id,
                     K93MoonlightENetCommand cmd,
                     uint8_t channel_id,
                     uint16_t seq,
                     uint16_t sent_time_ms,
                     const uint8_t *payload,
                     size_t payload_len,
                     uint8_t *out,
                     size_t out_cap,
                     size_t *out_len);

int k93_ml_enet_unwrap(const uint8_t *pkt,
                       size_t pkt_len,
                       uint16_t *out_peer_id,
                       K93MoonlightENetCommand *out_cmd,
                       uint8_t *out_channel_id,
                       uint16_t *out_seq,
                       uint16_t *out_sent_time_ms,
                       const uint8_t **out_payload,
                       size_t *out_payload_len);

/* Moonlight / Sunshine input packet encoders (bounds-checked). */
int k93_ml_encode_mouse_move_abs(int16_t x,
                                 int16_t y,
                                 int16_t ref_width,
                                 int16_t ref_height,
                                 uint8_t *out,
                                 size_t out_cap,
                                 size_t *out_len);

int k93_ml_encode_mouse_move_rel(int16_t dx,
                                 int16_t dy,
                                 uint8_t *out,
                                 size_t out_cap,
                                 size_t *out_len);

int k93_ml_encode_mouse_button(bool pressed,
                               uint8_t ml_button,
                               uint8_t *out,
                               size_t out_cap,
                               size_t *out_len);

int k93_ml_encode_mouse_scroll(int16_t vertical_clicks,
                               int16_t horizontal_clicks,
                               uint8_t *out,
                               size_t out_cap,
                               size_t *out_len);

int k93_ml_encode_keyboard(bool pressed,
                           uint16_t vk_code,
                           uint8_t ml_modifiers,
                           uint8_t *out,
                           size_t out_cap,
                           size_t *out_len);

int k93_ml_encode_utf8_text(const char *utf8,
                            size_t utf8_len,
                            uint8_t *out,
                            size_t out_cap,
                            size_t *out_len);

int k93_ml_encode_gamepad(const K93MoonlightGamepadState *gp,
                          uint8_t *out,
                          size_t out_cap,
                          size_t *out_len);

/* Translate any normalized K93DeskInputEvent into a Moonlight wire packet. */
int k93_ml_encode_desk_input_event(const K93DeskInputEvent *ev,
                                   uint8_t *out,
                                   size_t out_cap,
                                   size_t *out_len);

/* AES-128-GCM input packet encryption / decryption using session rikey & seq. */
int k93_ml_encrypt_input_packet(const uint8_t rikey[16],
                                uint32_t rikeyid,
                                uint32_t seq,
                                const uint8_t *plain,
                                size_t plain_len,
                                uint8_t *out,
                                size_t out_cap,
                                size_t *out_len);

int k93_ml_decrypt_input_packet(const uint8_t rikey[16],
                                uint32_t expected_rikeyid,
                                const uint8_t *pkt,
                                size_t pkt_len,
                                uint32_t *out_seq,
                                uint8_t *out_plain,
                                size_t out_plain_cap,
                                size_t *out_plain_len);

/* Control-channel packet framing and heartbeat / RTT estimator. */
int k93_ml_ctrl_build_packet(K93MoonlightCtrlType type,
                             const uint8_t *payload,
                             size_t payload_len,
                             uint8_t *out,
                             size_t out_cap,
                             size_t *out_len);

int k93_ml_ctrl_parse_packet(const uint8_t *pkt,
                             size_t pkt_len,
                             K93MoonlightCtrlType *out_type,
                             const uint8_t **out_payload,
                             size_t *out_payload_len);

void k93_ml_rtt_init(K93MoonlightRTT *rtt);
uint32_t k93_ml_rtt_record_ping(K93MoonlightRTT *rtt, uint64_t now_us);
int  k93_ml_rtt_record_pong(K93MoonlightRTT *rtt,
                            uint32_t seq,
                            uint64_t echoed_ts_us,
                            uint64_t now_us);

int  k93_ml_build_ping_packet(K93MoonlightRTT *rtt,
                              uint64_t now_us,
                              uint8_t *out,
                              size_t out_cap,
                              size_t *out_len);

int  k93_ml_parse_pong_packet(const uint8_t *pkt,
                              size_t pkt_len,
                              uint32_t *out_seq,
                              uint64_t *out_echoed_ts_us);

/* =========================================================================
 * Full Live Session Lifecycle (HTTP/HTTPS + RTSP + UDP Video/Audio/Control)
 * ========================================================================= */

typedef struct K93MoonlightSession K93MoonlightSession;

typedef void (*k93_ml_video_frame_cb)(const K93DeskVideoFrame *frame, void *ctx);
typedef void (*k93_ml_audio_pcm_cb)(const K93DeskAudioPacket *audio, void *ctx);
typedef void (*k93_ml_termination_cb)(uint32_t reason_code, void *ctx);

typedef struct K93MoonlightPollCallbacks {
    k93_ml_video_frame_cb on_video_frame;
    k93_ml_audio_pcm_cb   on_audio_pcm;
    k93_ml_termination_cb on_termination;
    void                 *user_ctx;
} K93MoonlightPollCallbacks;

K93MoonlightSession *k93_ml_session_create(const K93MoonlightConfig *cfg);
void                 k93_ml_session_destroy(K93MoonlightSession *sess);

int  k93_ml_session_query_serverinfo(K93MoonlightSession *sess,
                                     K93MoonlightServerInfo *out_info);

int  k93_ml_session_pair_with_pin(K93MoonlightSession *sess,
                                  const char *pin);

int  k93_ml_session_fetch_applist(K93MoonlightSession *sess,
                                  K93MoonlightAppEntry *out_apps,
                                  size_t max_apps,
                                  size_t *out_count);

int  k93_ml_session_start_stream(K93MoonlightSession *sess,
                                 uint32_t app_id,
                                 bool use_https_launch);

int  k93_ml_session_poll(K93MoonlightSession *sess,
                         uint32_t timeout_ms,
                         const K93MoonlightPollCallbacks *cbs);

int  k93_ml_session_send_input(K93MoonlightSession *sess,
                               const K93DeskInputEvent *ev);

int  k93_ml_session_send_gamepad(K93MoonlightSession *sess,
                                 const K93MoonlightGamepadState *gp);

int  k93_ml_session_request_idr(K93MoonlightSession *sess);
void k93_ml_session_reset_depacketizer(K93MoonlightSession *sess);
int  k93_ml_session_send_heartbeat(K93MoonlightSession *sess);

/* Constant-time TLS certificate pin & CA/TOFU policy evaluator. */
int  k93_ml_check_tls_pin_policy(const char *expected_fp,
                                 bool allow_tofu,
                                 bool ca_verified,
                                 const char *peer_fp_hex);

void k93_ml_session_get_stats(const K93MoonlightSession *sess,
                              K93DeskSessionStats *out_stats);

const K93MoonlightServerInfo *k93_ml_session_server_info(const K93MoonlightSession *sess);
const K93MoonlightIdentity   *k93_ml_session_identity(const K93MoonlightSession *sess);

void k93_ml_session_stop(K93MoonlightSession *sess);

#ifdef __cplusplus
}
#endif

#endif /* K93_MOONLIGHT_CORE_H */
