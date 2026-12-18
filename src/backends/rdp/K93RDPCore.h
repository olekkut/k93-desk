#ifndef K93_RDP_CORE_H
#define K93_RDP_CORE_H

/*
 * K93RDPCore.h
 * K93Desk v1.3.0 - Clean-Room Pure-C99 Microsoft RDP & IronRDP Client Engine
 *
 * Target: Apple iPad 2 (iPad2,4, armv7 32-bit, iOS 8.4.1, 1024x768 1x IPS LCD)
 * Compatible servers: Windows RDP, macrdp, ClawTank, hypr-rdp, waydesk, wayshare
 *
 * Security & Hardening Guarantees:
 *   - Strict bounds checking on every PDU field and sub-record
 *   - 32-bit armv7 integer-overflow guards on all length and pixel math
 *   - Hard caps on allocations (zero unbounded allocations from peer input)
 *   - Secure zeroing of passwords, NTLM hashes, and session keys; zero secret logging
 *   - Single-pass RDPGFX AVC420 H.264 only (explicitly disables dual-pass AVC444)
 *   - Shared K93ApplianceKit v2.0.0 STARTTLS (k93_stream_upgrade_tls) & TLS-aware poll
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "core/K93DeskProtocol.h"
#include "net/K93TLSStream.h"

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * Protocol Bounds & Status Codes
 * ========================================================================= */

#define K93_RDP_MAX_TPKT_LEN          65535u
#define K93_RDP_MAX_FRAME_W           K93_DESK_MAX_FRAME_WIDTH
#define K93_RDP_MAX_FRAME_H           K93_DESK_MAX_FRAME_HEIGHT
#define K93_RDP_MAX_RECT_BYTES        (4u * 1024u * 1024u)
#define K93_RDP_MAX_DYNVC_CHANNELS    16u
#define K93_RDP_MAX_DYNVC_PDU         (2u * 1024u * 1024u)
#define K93_RDP_MAX_GFX_SURFACES      8u
#define K93_RDP_MAX_H264_BYTES        (1024u * 1024u)
#define K93_RDP_MAX_CLIPBOARD_BYTES   65536u
#define K93_RDP_MAX_STATIC_CHANNELS   8u

typedef enum K93RDPStatus {
    K93_RDP_OK                   = 0,
    K93_RDP_ERR_INVALID_ARG      = -1,
    K93_RDP_ERR_OOM              = -2,
    K93_RDP_ERR_BUFFER_TOO_SMALL = -3,
    K93_RDP_ERR_TRUNCATED        = -4,
    K93_RDP_ERR_BOUNDS           = -5,
    K93_RDP_ERR_OVERFLOW         = -6,
    K93_RDP_ERR_PROTOCOL         = -7,
    K93_RDP_ERR_UNSUPPORTED      = -8,
    K93_RDP_ERR_IO               = -9,
    K93_RDP_ERR_TIMEOUT          = -10,
    K93_RDP_ERR_CLOSED           = -11,
    K93_RDP_ERR_TLS              = -12,
    K93_RDP_ERR_TLS_PIN          = -13,
    K93_RDP_ERR_AUTH             = -14,
    K93_RDP_ERR_NEG_FAILURE      = -15
} K93RDPStatus;

/* =========================================================================
 * MS-RDPBCGR / MS-RDPEGFX / MS-RDPEDYC / MS-RDPEDISP Wire Constants
 * ========================================================================= */

/* X.224 Requested / Selected Security Protocols */
#define K93_RDP_SEC_PROTOCOL_RDP       0x00000000u
#define K93_RDP_SEC_PROTOCOL_SSL       0x00000001u
#define K93_RDP_SEC_PROTOCOL_HYBRID    0x00000002u
#define K93_RDP_SEC_PROTOCOL_RDSTLS    0x00000004u
#define K93_RDP_SEC_PROTOCOL_HYBRID_EX 0x00000008u

/* X.224 Negotiation Failure Codes */
#define K93_RDP_NEG_ERR_SSL_REQUIRED       0x00000001u
#define K93_RDP_NEG_ERR_SSL_NOT_ALLOWED    0x00000002u
#define K93_RDP_NEG_ERR_SSL_CERT_MISSING   0x00000003u
#define K93_RDP_NEG_ERR_INCONSISTENT_FLAGS 0x00000004u
#define K93_RDP_NEG_ERR_HYBRID_REQUIRED    0x00000005u

/* Fast-Path Output Update Codes */
#define K93_RDP_FP_UPDATE_ORDERS       0x00u
#define K93_RDP_FP_UPDATE_BITMAP       0x01u
#define K93_RDP_FP_UPDATE_PALETTE      0x02u
#define K93_RDP_FP_UPDATE_SYNCHRONIZE  0x03u
#define K93_RDP_FP_UPDATE_SURFCMDS     0x04u
#define K93_RDP_FP_UPDATE_PTR_NULL     0x05u
#define K93_RDP_FP_UPDATE_PTR_DEFAULT  0x06u
#define K93_RDP_FP_UPDATE_PTR_POSITION 0x08u
#define K93_RDP_FP_UPDATE_COLOR        0x09u
#define K93_RDP_FP_UPDATE_CACHED       0x0Au
#define K93_RDP_FP_UPDATE_POINTER      0x0Bu

/* Fast-Path Input Event Codes */
#define K93_RDP_FP_INPUT_SCANCODE      0x00u
#define K93_RDP_FP_INPUT_MOUSE         0x01u
#define K93_RDP_FP_INPUT_MOUSEX        0x02u
#define K93_RDP_FP_INPUT_SYNC          0x03u
#define K93_RDP_FP_INPUT_UNICODE       0x04u

/* Fast-Path Keyboard Flags */
#define K93_RDP_KBD_FLAG_RELEASE       0x01u
#define K93_RDP_KBD_FLAG_EXTENDED      0x02u
#define K93_RDP_KBD_FLAG_EXTENDED1     0x04u

/* Fast-Path Pointer Flags */
#define K93_RDP_PTR_FLAG_HWHEEL        0x0400u
#define K93_RDP_PTR_FLAG_WHEEL         0x0200u
#define K93_RDP_PTR_FLAG_WHEEL_NEG     0x0100u
#define K93_RDP_PTR_FLAG_MOVE          0x0800u
#define K93_RDP_PTR_FLAG_DOWN          0x8000u
#define K93_RDP_PTR_FLAG_BUTTON1       0x1000u
#define K93_RDP_PTR_FLAG_BUTTON2       0x2000u
#define K93_RDP_PTR_FLAG_BUTTON3       0x4000u

/* Bitmap Flags */
#define K93_RDP_BITMAP_COMPRESSION     0x0001u
#define K93_RDP_NO_BITMAP_COMP_HDR     0x0400u

/* Dynamic Virtual Channel Commands (MS-RDPEDYC) */
#define K93_RDP_DYNVC_CMD_CREATE       0x01u
#define K93_RDP_DYNVC_CMD_DATA_FIRST   0x02u
#define K93_RDP_DYNVC_CMD_DATA         0x03u
#define K93_RDP_DYNVC_CMD_CLOSE        0x04u
#define K93_RDP_DYNVC_CMD_CAPS         0x05u

/* RDPGFX Command IDs (MS-RDPEGFX) */
#define K93_RDPGFX_CMDID_WIRETOSURFACE_1    0x0001u
#define K93_RDPGFX_CMDID_WIRETOSURFACE_2    0x0002u
#define K93_RDPGFX_CMDID_DELETEENCODINGCTX  0x0003u
#define K93_RDPGFX_CMDID_SOLIDFILL          0x0004u
#define K93_RDPGFX_CMDID_SURFACETOSURFACE   0x0005u
#define K93_RDPGFX_CMDID_SURFACETOCACHE     0x0006u
#define K93_RDPGFX_CMDID_CACHETOSURFACE     0x0007u
#define K93_RDPGFX_CMDID_EVICTCACHEENTRY    0x0008u
#define K93_RDPGFX_CMDID_CREATESURFACE      0x0009u
#define K93_RDPGFX_CMDID_DELETESURFACE      0x000Au
#define K93_RDPGFX_CMDID_STARTFRAME         0x000Bu
#define K93_RDPGFX_CMDID_ENDFRAME           0x000Cu
#define K93_RDPGFX_CMDID_FRAMEACKNOWLEDGE   0x000Du
#define K93_RDPGFX_CMDID_RESETGRAPHICS      0x000Eu
#define K93_RDPGFX_CMDID_MAPSURFACETOOUTPUT 0x000Fu
#define K93_RDPGFX_CMDID_CAPSADVERTISE      0x0012u
#define K93_RDPGFX_CMDID_CAPSCONFIRM        0x0013u

/* RDPGFX Capability Versions & Flags (AVC420 ONLY, NEVER AVC444) */
#define K93_RDPGFX_CAPVERSION_8             0x00080004u
#define K93_RDPGFX_CAPVERSION_81            0x00080105u
#define K93_RDPGFX_CAPVERSION_10            0x000A0000u
#define K93_RDPGFX_CAPVERSION_104           0x000A0400u

#define K93_RDPGFX_CAPS_FLAG_THINCLIENT     0x00000001u
#define K93_RDPGFX_CAPS_FLAG_SMALL_CACHE    0x00000002u
#define K93_RDPGFX_CAPS_FLAG_AVC420_ENABLED 0x00000010u
#define K93_RDPGFX_CAPS_FLAG_AVC_DISABLED   0x00000020u
#define K93_RDPGFX_CAPS_FLAG_AVC_THINCLIENT 0x00000040u

/* RDPGFX Codec IDs */
#define K93_RDPGFX_CODECID_UNCOMPRESSED     0x0000u
#define K93_RDPGFX_CODECID_CAPROGRESSIVE    0x0009u
#define K93_RDPGFX_CODECID_AVC420           0x000Bu
#define K93_RDPGFX_CODECID_AVC444           0x000Eu
#define K93_RDPGFX_CODECID_AVC444V2         0x000Fu

/* MS-RDPEDISP Display Control PDU Types */
#define K93_RDP_DISP_TYPE_MONITOR_LAYOUT    0x00000002u
#define K93_RDP_DISP_TYPE_CAPS              0x00000005u

/* Channel Names */
#define K93_RDP_DVC_NAME_GFX                "Microsoft::Windows::RDS::Graphics"
#define K93_RDP_DVC_NAME_DISP               "Microsoft::Windows::RDS::DisplayControl"

/* =========================================================================
 * Overflow-Safe & Secret-Zeroing Primitives
 * ========================================================================= */

void k93_rdp_secure_zero(void *ptr, size_t len);
bool k93_rdp_mul_size(size_t a, size_t b, size_t *out);
bool k93_rdp_add_size(size_t a, size_t b, size_t *out);

/* =========================================================================
 * Pure-C99 Crypto Helpers for NTLMv2 & CredSSP (MD4, HMAC-MD5, RC4)
 * ========================================================================= */

typedef struct K93RDPRC4State {
    uint8_t s[256];
    uint8_t i;
    uint8_t j;
} K93RDPRC4State;

void k93_rdp_md4(const void *data, size_t len, uint8_t out[16]);
void k93_rdp_hmac_md5(const void *key,
                      size_t key_len,
                      const void *data,
                      size_t data_len,
                      uint8_t out[16]);
void k93_rdp_rc4_init(K93RDPRC4State *rc4, const uint8_t *key, size_t key_len);
void k93_rdp_rc4_crypt(K93RDPRC4State *rc4,
                       const uint8_t *in,
                       uint8_t *out,
                       size_t len);

/*
 * Encodes UTF-8 string into UTF-16LE bytes (without NUL terminator).
 * If uppercase_ascii is true, folds ASCII 'a'..'z' to 'A'..'Z' (for NTLMv2).
 * Returns K93_RDP_OK and sets *out_bytes on success.
 */
int k93_rdp_utf8_to_utf16le(const char *utf8,
                            size_t utf8_len,
                            bool uppercase_ascii,
                            uint8_t *out,
                            size_t out_cap,
                            size_t *out_bytes);

/* =========================================================================
 * NTLMv2 (MS-NLMP) & CredSSP (MS-CSSP) Message Builders & Parsers
 * ========================================================================= */

#define K93_RDP_NTLM_MAX_TARGET_INFO 1024u

typedef struct K93RDPNTLMChallenge {
    uint8_t  server_challenge[8];
    uint32_t negotiate_flags;
    uint8_t  target_info[K93_RDP_NTLM_MAX_TARGET_INFO];
    size_t   target_info_len;
    bool     has_timestamp;
    uint8_t  timestamp[8];
} K93RDPNTLMChallenge;

typedef struct K93RDPNTLMContext {
    uint8_t        negotiate_msg[64];
    size_t         negotiate_msg_len;
    uint8_t        challenge_msg[2048];
    size_t         challenge_msg_len;
    uint8_t        exported_session_key[16];
    uint8_t        client_sign_key[16];
    uint8_t        server_sign_key[16];
    uint8_t        client_seal_key[16];
    uint8_t        server_seal_key[16];
    K93RDPRC4State client_seal_rc4;
    K93RDPRC4State server_seal_rc4;
    uint32_t       client_seq;
    uint32_t       server_seq;
    bool           keys_ready;
} K93RDPNTLMContext;

typedef struct K93RDPCredSSPRequest {
    uint32_t       version;
    const uint8_t *nego_token;
    size_t         nego_token_len;
    const uint8_t *auth_info;
    size_t         auth_info_len;
    const uint8_t *pub_key_auth;
    size_t         pub_key_auth_len;
    bool           has_error_code;
    uint32_t       error_code;
    const uint8_t *client_nonce;
    size_t         client_nonce_len;
} K93RDPCredSSPRequest;

void k93_rdp_ntlm_ctx_init(K93RDPNTLMContext *ctx);
void k93_rdp_ntlm_ctx_clear(K93RDPNTLMContext *ctx);

int k93_rdp_ntlm_build_negotiate(K93RDPNTLMContext *ctx,
                                 uint8_t *out,
                                 size_t out_cap,
                                 size_t *out_len);

int k93_rdp_ntlm_parse_challenge(K93RDPNTLMContext *ctx,
                                 const uint8_t *msg,
                                 size_t msg_len,
                                 K93RDPNTLMChallenge *out_chal);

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
                                    size_t *out_len);

/* NTLMSSP Seal/Unseal (16-byte signature + ciphertext) for CredSSP authInfo/pubKeyAuth */
int k93_rdp_ntlm_seal(K93RDPNTLMContext *ctx,
                      const uint8_t *plaintext,
                      size_t pt_len,
                      uint8_t *out,
                      size_t out_cap,
                      size_t *out_len);

int k93_rdp_ntlm_unseal(K93RDPNTLMContext *ctx,
                        const uint8_t *sealed,
                        size_t sealed_len,
                        uint8_t *out_plaintext,
                        size_t out_cap,
                        size_t *out_len);

/* CredSSP TSRequest & TSCredentials ASN.1 DER builders & parser */
int k93_rdp_credssp_build_ts_request(const K93RDPCredSSPRequest *req,
                                     uint8_t *out,
                                     size_t out_cap,
                                     size_t *out_len);

int k93_rdp_credssp_parse_ts_request(const uint8_t *der,
                                     size_t der_len,
                                     K93RDPCredSSPRequest *out_req);

int k93_rdp_credssp_build_ts_credentials(const char *domain,
                                         const char *username,
                                         const char *password,
                                         uint8_t *out,
                                         size_t out_cap,
                                         size_t *out_len);

/* Computes CredSSP v5/v6 SHA-256 pubKeyAuth hash (client_to_server=true/false) */
int k93_rdp_credssp_compute_pubkey_hash(const uint8_t *pubkey_bits,
                                        size_t pubkey_len,
                                        const uint8_t client_nonce[32],
                                        bool client_to_server,
                                        uint8_t out_hash[32]);

/* Extracts raw BIT STRING payload from an X.509 DER SubjectPublicKeyInfo */
int k93_rdp_x509_extract_pubkey_bits(const uint8_t *spki_der,
                                     size_t spki_len,
                                     const uint8_t **out_bits,
                                     size_t *out_bits_len);

/* =========================================================================
 * TPKT (RFC 1006), X.224 (ISO 8073), MCS (T.125) & Capability PDUs
 * ========================================================================= */

typedef struct K93RDPX224Confirm {
    bool     has_neg_rsp;
    bool     is_failure;
    uint8_t  flags;
    uint32_t selected_protocol;
    uint32_t failure_code;
} K93RDPX224Confirm;

typedef struct K93RDPMCSConnectInfo {
    uint16_t io_channel_id;
    uint16_t channel_count;
    uint16_t channel_ids[K93_RDP_MAX_STATIC_CHANNELS];
    uint32_t server_rdp_version;
    uint32_t server_selected_protocol;
    uint32_t encryption_method;
    uint32_t encryption_level;
} K93RDPMCSConnectInfo;

int k93_rdp_tpkt_encode(const uint8_t *payload,
                        size_t payload_len,
                        uint8_t *out,
                        size_t out_cap,
                        size_t *out_len);

int k93_rdp_tpkt_parse(const uint8_t *buf,
                       size_t buf_len,
                       const uint8_t **out_payload,
                       size_t *out_payload_len,
                       size_t *out_total_len);

int k93_rdp_x224_build_conn_req(const char *cookie_user,
                                uint32_t requested_protocols,
                                uint8_t *out,
                                size_t out_cap,
                                size_t *out_len);

int k93_rdp_x224_parse_conn_confirm(const uint8_t *tpkt,
                                    size_t tpkt_len,
                                    K93RDPX224Confirm *out_confirm);

/* Validates that server-selected protocol strictly honors client TLS requirement (anti-downgrade). */
int k93_rdp_validate_selected_protocol(uint32_t requested_protocols,
                                       const K93RDPX224Confirm *confirm);

int k93_rdp_x224_wrap_data(const uint8_t *payload,
                           size_t payload_len,
                           uint8_t *out,
                           size_t out_cap,
                           size_t *out_len);

int k93_rdp_x224_unwrap_data(const uint8_t *tpkt,
                             size_t tpkt_len,
                             const uint8_t **out_payload,
                             size_t *out_payload_len);

int k93_rdp_mcs_build_connect_initial(uint16_t width,
                                      uint16_t height,
                                      uint32_t selected_protocol,
                                      const char *client_name,
                                      uint8_t *out,
                                      size_t out_cap,
                                      size_t *out_len);

int k93_rdp_mcs_parse_connect_response(const uint8_t *mcs_payload,
                                       size_t mcs_len,
                                       K93RDPMCSConnectInfo *out_info);

int k93_rdp_mcs_build_erect_domain(uint8_t *out, size_t out_cap, size_t *out_len);
int k93_rdp_mcs_build_attach_user(uint8_t *out, size_t out_cap, size_t *out_len);
int k93_rdp_mcs_parse_attach_user_confirm(const uint8_t *mcs_payload,
                                          size_t mcs_len,
                                          uint16_t *out_user_id);

int k93_rdp_mcs_build_channel_join(uint16_t user_id,
                                   uint16_t channel_id,
                                   uint8_t *out,
                                   size_t out_cap,
                                   size_t *out_len);

int k93_rdp_mcs_parse_channel_join_confirm(const uint8_t *mcs_payload,
                                           size_t mcs_len,
                                           uint16_t *out_channel_id);

int k93_rdp_mcs_wrap_send_data(uint16_t user_id,
                               uint16_t channel_id,
                               const uint8_t *data,
                               size_t data_len,
                               uint8_t *out,
                               size_t out_cap,
                               size_t *out_len);

int k93_rdp_mcs_parse_send_data_ind(const uint8_t *mcs_payload,
                                    size_t mcs_len,
                                    uint16_t *out_initiator,
                                    uint16_t *out_channel_id,
                                    const uint8_t **out_data,
                                    size_t *out_data_len);

int k93_rdp_build_client_info_pdu(const char *domain,
                                  const char *username,
                                  const char *password,
                                  bool include_credentials,
                                  uint8_t *out,
                                  size_t out_cap,
                                  size_t *out_len);

int k93_rdp_parse_demand_active_pdu(const uint8_t *pdu,
                                    size_t pdu_len,
                                    uint32_t *out_share_id);

int k93_rdp_build_confirm_active_pdu(uint32_t share_id,
                                     uint16_t user_id,
                                     uint16_t width,
                                     uint16_t height,
                                     uint8_t *out,
                                     size_t out_cap,
                                     size_t *out_len);

/* =========================================================================
 * Fast-Path Output, Interleaved RLE Bitmap & RDPGFX AVC420 / DISP Parsers
 * ========================================================================= */

typedef struct K93RDPFastPathHeader {
    uint8_t        action;
    uint8_t        flags;
    size_t         header_len;
    size_t         total_len;
    const uint8_t *payload;
    size_t         payload_len;
} K93RDPFastPathHeader;

int k93_rdp_fastpath_parse_header(const uint8_t *buf,
                                  size_t buf_len,
                                  K93RDPFastPathHeader *out_hdr);

/*
 * Decompresses an RDP Interleaved RLE bitmap (16-bpp RGB565 or 24-bpp BGR or
 * 32-bpp BGRX) into top-down BGRA8888 (width * height * 4 bytes).
 * Strictly bounds-checks both compressed input and output dimensions.
 */
int k93_rdp_rle_decompress_bgra(const uint8_t *src,
                                size_t src_len,
                                uint16_t width,
                                uint16_t height,
                                uint16_t bpp,
                                bool has_comp_hdr,
                                uint8_t *dst_bgra,
                                size_t dst_cap);

/* Converts bottom-up uncompressed RDP bitmap (15/16/24/32-bpp) to top-down BGRA8888 */
int k93_rdp_bitmap_raw_to_bgra(const uint8_t *src,
                               size_t src_len,
                               uint16_t width,
                               uint16_t height,
                               uint16_t bpp,
                               uint8_t *dst_bgra,
                               size_t dst_cap);

/* Decompresses MS-RDPEGFX ZGFX segmented packet (0xE0 single / 0xE1 multipart) */
int k93_rdp_zgfx_decompress(const uint8_t *src,
                            size_t src_len,
                            uint8_t *dst,
                            size_t dst_cap,
                            size_t *out_len);

/* Builds RDPGFX_CAPS_ADVERTISE_PDU advertising CAPVERSION_10 (AVC_THINCLIENT) + CAPVERSION_81 (AVC420) */
int k93_rdp_gfx_build_caps_advertise(uint8_t *out, size_t out_cap, size_t *out_len);

/* Builds RDPGFX_FRAME_ACKNOWLEDGE_PDU */
int k93_rdp_gfx_build_frame_ack(uint32_t queue_depth,
                                uint32_t frame_id,
                                uint32_t total_decoded,
                                uint8_t *out,
                                size_t out_cap,
                                size_t *out_len);

/* Parses RDPGFX_AVC420_BITMAP_STREAM extracting Annex-B H.264 slice (zero-copy) */
int k93_rdp_gfx_parse_avc420_stream(const uint8_t *stream,
                                    size_t stream_len,
                                    const uint8_t **out_h264,
                                    size_t *out_h264_len,
                                    uint32_t *out_region_count);

/* Builds MS-RDPEDISP DISPLAYCONTROL_MONITOR_LAYOUT_PDU (for macrdp, ClawTank, hypr-rdp, wayshare, Windows) */
int k93_rdp_disp_build_monitor_layout(uint16_t width,
                                      uint16_t height,
                                      uint8_t *out,
                                      size_t out_cap,
                                      size_t *out_len);

/* =========================================================================
 * Fast-Path Input PDU Encoders (Keyboard, Unicode, Mouse, Wheel, Combos)
 * ========================================================================= */

int k93_rdp_fastpath_encode_key(uint8_t scancode,
                                bool pressed,
                                bool extended,
                                uint8_t *out,
                                size_t out_cap,
                                size_t *out_len);

int k93_rdp_fastpath_encode_unicode(uint16_t utf16_code_unit,
                                    bool pressed,
                                    uint8_t *out,
                                    size_t out_cap,
                                    size_t *out_len);

int k93_rdp_fastpath_encode_mouse(uint16_t ptr_flags,
                                  uint16_t x,
                                  uint16_t y,
                                  uint8_t *out,
                                  size_t out_cap,
                                  size_t *out_len);

int k93_rdp_fastpath_encode_sync(uint8_t toggle_flags,
                                 uint8_t *out,
                                 size_t out_cap,
                                 size_t *out_len);

/* Translates a unified K93DeskInputEvent into 1 or more concatenated Fast-Path Input PDUs */
int k93_rdp_encode_input_event(const K93DeskInputEvent *ev,
                               uint16_t cur_x,
                               uint16_t cur_y,
                               uint16_t fb_width,
                               uint16_t fb_height,
                               uint8_t *out,
                               size_t out_cap,
                               size_t *out_len);

/* =========================================================================
 * Stateful RDP Client Engine (Connect, Poll, Callbacks, Send, Disconnect)
 * ========================================================================= */

typedef struct K93RDPClient K93RDPClient;

typedef struct K93RDPClientCallbacks {
    void (*on_video_frame)(const K93DeskVideoFrame *frame, void *user_ctx);
    void (*on_dirty_rect)(const K93DeskDirtyRect *rect, void *user_ctx);
    void (*on_clipboard_text)(const char *utf8_text, size_t len, void *user_ctx);
    void (*on_desktop_resize)(uint16_t width, uint16_t height, void *user_ctx);
    void (*on_state_change)(K93DeskConnectionState state, const char *message, void *user_ctx);
    int  (*on_tls_fingerprint)(const uint8_t sha256[32], const char sha256_hex[65], void *user_ctx);
    void *user_ctx;
} K93RDPClientCallbacks;

typedef struct K93RDPClientConfig {
    char     host[K93_DESK_HOST_ADDR_MAX];
    uint16_t port;
    uint16_t width;
    uint16_t height;
    char     username[K93_DESK_HOST_USER_MAX];
    char     domain[K93_DESK_HOST_DOMAIN_MAX];
    char     password[K93_DESK_HOST_CRED_MAX]; /* Securely zeroed on disconnect/destroy */
    char     pinned_cert_sha256[K93_DESK_CERT_FP_HEX_MAX];
    bool     tls_enabled;
    bool     allow_nla;
    bool     allow_self_signed;
    bool     prefer_avc420;
    uint32_t timeout_ms;
    const char *certs_dir;
} K93RDPClientConfig;

void k93_rdp_client_config_init(K93RDPClientConfig *cfg);
void k93_rdp_client_config_from_profile(K93RDPClientConfig *cfg,
                                        const K93DeskHostProfile *profile);

K93RDPClient *k93_rdp_client_create(const K93RDPClientConfig *cfg,
                                    const K93RDPClientCallbacks *callbacks);

/* Connects TCP -> X.224 -> TLS/NLA -> MCS -> Capabilities */
int k93_rdp_client_connect(K93RDPClient *client);

/* Attaches an already-connected plain TCP stream (takes ownership) and runs RDP handshake */
int k93_rdp_client_connect_stream(K93RDPClient *client, K93TLSStream *stream);

/*
 * Polls socket up to timeout_ms and processes at most one complete incoming RDP PDU
 * (Fast-Path Output or Slow-Path MCS SendDataIndication / drdynvc RDPGFX / DISP).
 * Returns:
 *    1 : PDU processed
 *    0 : timeout (no complete PDU yet)
 *   <0 : negative K93RDPStatus error / EOF
 */
int k93_rdp_client_poll(K93RDPClient *client, int timeout_ms);

/* Feed a raw Fast-Path Output or MCS/RDPGFX packet directly (ideal for unit tests) */
int k93_rdp_client_feed_fastpath(K93RDPClient *client, const uint8_t *pdu, size_t len);
int k93_rdp_client_feed_drdynvc(K93RDPClient *client, const uint8_t *pdu, size_t len);
int k93_rdp_client_feed_rdpgfx(K93RDPClient *client, const uint8_t *pdu, size_t len);

/* Outbound control & input actions */
int k93_rdp_client_send_input(K93RDPClient *client, const K93DeskInputEvent *ev);
int k93_rdp_client_send_display_resize(K93RDPClient *client, uint16_t width, uint16_t height);
int k93_rdp_client_send_refresh_rect(K93RDPClient *client);

/* Thread-safe wake/unblock for synchronous disconnect from another thread */
void k93_rdp_client_shutdown_socket(K93RDPClient *client);

/* Disconnects transport, zeroes secrets, preserves object for destroy */
void k93_rdp_client_disconnect(K93RDPClient *client);

/* Full zero-leak teardown and secure wipe */
void k93_rdp_client_destroy(K93RDPClient *client);

/* Inspection & Telemetry */
void k93_rdp_client_get_stats(const K93RDPClient *client, K93DeskSessionStats *out_stats);
const char *k93_rdp_client_last_error(const K93RDPClient *client);
uint32_t k93_rdp_client_selected_protocol(const K93RDPClient *client);
uint16_t k93_rdp_client_width(const K93RDPClient *client);
uint16_t k93_rdp_client_height(const K93RDPClient *client);
bool k93_rdp_client_is_gfx_active(const K93RDPClient *client);
bool k93_rdp_client_is_disp_active(const K93RDPClient *client);
bool k93_rdp_client_is_tls_active(const K93RDPClient *client);

#ifdef __cplusplus
}
#endif

#endif /* K93_RDP_CORE_H */
