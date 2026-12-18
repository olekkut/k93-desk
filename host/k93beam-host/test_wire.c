/*
 * test_wire.c
 * Portable C99 wire-protocol & macOS helper verification for k93beam_wire.h.
 * Runs on both Linux and macOS with zero third-party deps beyond system zlib.
 */

#include "k93beam_wire.h"

#include <stdio.h>
#include <string.h>

static int g_failures = 0;

#define CHECK(cond, msg)                                                \
    do {                                                                \
        if (!(cond)) {                                                  \
            fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__,   \
                    (msg));                                             \
            g_failures++;                                               \
        }                                                               \
    } while (0)

static void test_hmac_known_vector(void) {
    /* RFC 4231 Test Case 2: key="Jefe", data="what do ya want for nothing?" */
    static const uint8_t expected[32] = {
        0x5bu, 0xdcu, 0xc1u, 0x46u, 0xbfu, 0x60u, 0x75u, 0x4eu,
        0x6au, 0x04u, 0x24u, 0x26u, 0x08u, 0x95u, 0x75u, 0xc7u,
        0x5au, 0x00u, 0x3fu, 0x08u, 0x9du, 0x27u, 0x39u, 0x83u,
        0x9du, 0xecu, 0x58u, 0xb9u, 0x64u, 0xecu, 0x38u, 0x43u
    };
    const char *key = "Jefe";
    const char *msg = "what do ya want for nothing?";
    uint8_t out[32];
    k93w_hmac_sha256(key, strlen(key), msg, strlen(msg), out);
    CHECK(memcmp(out, expected, 32u) == 0, "RFC 4231 HMAC-SHA256 vector");
}

static void test_empty_token_hmac(void) {
    K93WHello h;
    memset(&h, 0, sizeof(h));
    h.width = 1024u;
    h.height = 768u;
    h.fps = 30u;
    h.idle_fps = 3u;
    h.cap_flags = K93W_CAP_H264_ANNEXB | K93W_CAP_STILL_444;
    h.bitrate_kbps = 6000u;
    h.still_delay_ms = 250u;
    for (size_t i = 0u; i < K93W_NONCE_LEN; i++) h.client_nonce[i] = (uint8_t)i;

    uint8_t wire[K93W_HELLO_PAYLOAD_SIZE];
    CHECK(k93w_hello_encode(&h, "", 0u, wire) == 0, "empty-token hello encode");
    CHECK(k93w_hello_verify(wire, sizeof(wire), "", 0u) == 0, "empty-token hello verify");
    CHECK(k93w_hello_verify(wire, sizeof(wire), "nonempty", 8u) != 0, "empty-token rejects secret");
}

static void test_avcc_adversarial_and_non_idr(void) {
    /* Non-IDR P-slice (type 1) with 4-byte length prefix, no SPS/PPS prepended */
    const uint8_t avcc_p[] = { 0x00u, 0x00u, 0x00u, 0x04u, 0x41u, 0x9Au, 0x01u, 0x02u };
    uint8_t out[64];
    size_t out_len = 0u;
    uint16_t flags = 0xFFFFu;
    CHECK(k93w_avcc_to_annexb(NULL, NULL, 0u, false,
                              avcc_p, sizeof(avcc_p), 4,
                              out, sizeof(out), &out_len, &flags) == 0,
          "non-IDR P-slice conversion");
    CHECK(out_len == 8u && out[0] == 0x00u && out[3] == 0x01u && out[4] == 0x41u,
          "non-IDR Annex-B start code + payload");
    CHECK(flags == K93W_HDR_FLAG_NONE, "non-IDR has no keyframe/sps flags");

    /* Truncated AVCC length must fail cleanly */
    const uint8_t bad_avcc[] = { 0x00u, 0x00u, 0x00u, 0x99u, 0x65u, 0x00u };
    CHECK(k93w_avcc_to_annexb(NULL, NULL, 0u, false,
                              bad_avcc, sizeof(bad_avcc), 4,
                              out, sizeof(out), &out_len, &flags) < 0,
          "rejects truncated AVCC length");

    /* Tiny output buffer must fail cleanly */
    CHECK(k93w_avcc_to_annexb(NULL, NULL, 0u, false,
                              avcc_p, sizeof(avcc_p), 4,
                              out, 4u, &out_len, &flags) < 0,
          "rejects output overflow");
}

static void test_input_and_mode_ctrl_codecs(void) {
    K93WInputEvent ev;
    memset(&ev, 0, sizeof(ev));
    ev.kind = K93W_INPUT_SCROLL;
    ev.action = K93W_ACTION_NONE;
    ev.buttons = 0u;
    ev.modifiers = K93W_MOD_SUPER;
    ev.x_or_dx = -3;
    ev.y_or_dy = 5;
    ev.code = 0u;
    ev.client_ts_ms = 4242u;

    uint8_t wire[K93W_INPUT_PAYLOAD_SIZE];
    K93WInputEvent dec;
    CHECK(k93w_input_encode(&ev, wire) == 0, "input encode");
    CHECK(k93w_input_decode(wire, sizeof(wire), &dec) == 0, "input decode");
    CHECK(dec.x_or_dx == -3 && dec.y_or_dy == 5 && dec.modifiers == K93W_MOD_SUPER &&
          dec.client_ts_ms == 4242u, "signed input coordinates preserved");

    /* MODE_CTRL decode */
    uint8_t mc_raw[K93W_MODE_CTRL_SIZE];
    memset(mc_raw, 0, sizeof(mc_raw));
    mc_raw[0] = K93W_STILL_CTRL_FORCE_NOW;
    mc_raw[1] = 30u;
    mc_raw[2] = 3u;
    mc_raw[3] = 0xFFu;
    k93w_wr_be16(mc_raw + 4, 250u);
    k93w_wr_be16(mc_raw + 6, 1024u);
    k93w_wr_be16(mc_raw + 8, 768u);
    k93w_wr_be32(mc_raw + 12, 6000u);
    K93WModeCtrl mc;
    CHECK(k93w_mode_ctrl_decode(mc_raw, sizeof(mc_raw), &mc) == 0, "mode_ctrl decode");
    CHECK(mc.still_444_mode == K93W_STILL_CTRL_FORCE_NOW && mc.target_fps == 30u &&
          mc.req_width == 1024u && mc.req_height == 768u && mc.bitrate_kbps == 6000u,
          "mode_ctrl fields exact");

    /* Aspect-fit & stretch mapping */
    double mx = 0.0, my = 0.0;
    k93w_map_stream_to_display(1024.0, 768.0, 1024u, 768u, 100.0, 50.0, 1440.0, 900.0, false, &mx, &my);
    CHECK(mx > 1539.5 && mx < 1540.5 && my > 949.5 && my < 950.5, "stretch mapping with non-zero origin");

    /* Keymap coverage */
    uint16_t kc = 0u;
    bool sh = false;
    CHECK(k93w_map_key_to_macos(0xFF08u, 0u, &kc, &sh) && kc == 0x33u, "Backspace -> 0x33");
    CHECK(k93w_map_key_to_macos(0xFF0Du, 0u, &kc, &sh) && kc == 0x24u, "Return -> 0x24");
    CHECK(k93w_map_key_to_macos(0xFFFFu, 0u, &kc, &sh) && kc == 0x75u, "ForwardDelete -> 0x75");
    CHECK(k93w_map_key_to_macos(0xFFBEu, 0u, &kc, &sh) && kc == 0x7Au, "F1 -> 0x7A");
    CHECK(k93w_map_key_to_macos(0xFFC9u, 0u, &kc, &sh) && kc == 0x6Fu, "F12 -> 0x6F");
    CHECK(k93w_map_key_to_macos(0u, 0x43u, &kc, &sh) && kc == 0x08u, "VK_C fallback -> 0x08");
}

static void test_v130_tls_detect_bands_and_scatter(void) {
    /* TLS ClientHello / Record detection */
    const uint8_t ch_tls12[6] = { 0x16u, 0x03u, 0x01u, 0x00u, 0xD0u, 0x01u };
    const uint8_t ch_tls13[6] = { 0x16u, 0x03u, 0x03u, 0x01u, 0x20u, 0x01u };
    const uint8_t alert_tls[6] = { 0x15u, 0x03u, 0x03u, 0x00u, 0x02u, 0x02u };
    const uint8_t beam_hdr[6] = { 'K', '9', '3', 'B', 'M', '1' };

    CHECK(k93w_is_tls_client_hello(ch_tls12, sizeof(ch_tls12)), "detects TLS 1.2 ClientHello");
    CHECK(k93w_is_tls_client_hello(ch_tls13, sizeof(ch_tls13)), "detects TLS 1.3 ClientHello");
    CHECK(!k93w_is_tls_client_hello(alert_tls, sizeof(alert_tls)), "TLS Alert is not ClientHello");
    CHECK(k93w_is_tls_record_header(alert_tls, sizeof(alert_tls)), "detects TLS Alert record");
    CHECK(!k93w_is_tls_client_hello(beam_hdr, sizeof(beam_hdr)), "K93BM1 magic is not TLS");
    CHECK(!k93w_is_tls_record_header(beam_hdr, sizeof(beam_hdr)), "K93BM1 magic is not TLS record");
    CHECK(!k93w_is_tls_client_hello(ch_tls12, 3u), "short buffer rejected cleanly");

    /* Still-4:4:4 bounded band height calculation */
    CHECK(k93w_compute_still_band_height(1024u, 768u, K93W_STILL_BAND_TARGET_BYTES) == 128u,
          "1024x768 -> exact 128-row (512 KiB) bands");
    CHECK(k93w_compute_still_band_height(1440u, 900u, K93W_STILL_BAND_TARGET_BYTES) == 91u,
          "1440x900 -> 91-row (~512 KiB) bands");
    CHECK(k93w_compute_still_band_height(1920u, 1080u, K93W_STILL_BAND_TARGET_BYTES) == 68u,
          "1920x1080 -> 68-row (~510 KiB) bands");
    CHECK(k93w_compute_still_band_height(256u, 64u, K93W_STILL_BAND_TARGET_BYTES) == 64u,
          "small 256x64 fits in single band");
    CHECK(k93w_compute_still_band_height(0u, 768u, K93W_STILL_BAND_TARGET_BYTES) == 0u,
          "zero width handled safely");

    /* Large (>1400B) scatter-gather k93w_send_packet_fd round-trip */
    int sp[2] = { -1, -1 };
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0, "create scatter-gather socketpair");
    if (sp[0] >= 0 && sp[1] >= 0) {
        enum { kLargeLen = 4096 };
        uint8_t payload[kLargeLen];
        uint8_t rx_payload[kLargeLen];
        for (size_t i = 0u; i < kLargeLen; i++) {
            payload[i] = (uint8_t)((i * 29u + 7u) & 0xFFu);
        }
        K93WHeader shdr = { K93W_PROTO_VERSION, K93W_MSG_VIDEO_H264,
                            K93W_HDR_FLAG_KEYFRAME, 0u, 1u, 99u, kLargeLen, 0xABCD1234u };
        uint8_t shdr_wire[K93W_HEADER_SIZE];
        CHECK(k93w_header_encode(&shdr, shdr_wire) == 0, "encode large packet header");
        CHECK(k93w_send_packet_fd(sp[0], shdr_wire, payload, sizeof(payload)) == 0,
              "sendmsg scatter-gather large packet");

        uint8_t rhdr_wire[K93W_HEADER_SIZE];
        K93WHeader rhdr;
        CHECK(k93w_recv_exact(sp[1], rhdr_wire, sizeof(rhdr_wire), 1000, false) == 0 &&
              k93w_header_decode(rhdr_wire, &rhdr) == 0 &&
              rhdr.seq == 99u && rhdr.payload_len == kLargeLen &&
              rhdr.session_id == 0xABCD1234u,
              "recv large scatter-gather header exact");
        CHECK(k93w_recv_exact(sp[1], rx_payload, sizeof(rx_payload), 1000, false) == 0 &&
              memcmp(rx_payload, payload, sizeof(payload)) == 0,
              "recv large scatter-gather payload byte-exact");
        close(sp[0]);
        close(sp[1]);
    }
}

int main(void) {
    if (k93w_run_self_check() != 0) {
        g_failures++;
    }
    test_hmac_known_vector();
    test_empty_token_hmac();
    test_avcc_adversarial_and_non_idr();
    test_input_and_mode_ctrl_codecs();
    test_v130_tls_detect_bands_and_scatter();

    if (g_failures != 0) {
        fprintf(stderr, "test_wire: FAILED (%d errors)\n", g_failures);
        return 1;
    }
    printf("[PASS] test_wire: all portable K93BM1 v%s wire & macOS mapper tests passed\n",
           K93W_HOST_VERSION);
    return 0;
}
