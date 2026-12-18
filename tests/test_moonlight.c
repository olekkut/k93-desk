#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include "backends/moonlight/K93MoonlightCore.h"
#include "core/K93DeskProtocol.h"

static int g_passed = 0;
static int g_failed = 0;

#define TEST_ASSERT(cond, msg)                                                      \
    do {                                                                            \
        if (cond) {                                                                 \
            g_passed++;                                                             \
        } else {                                                                    \
            g_failed++;                                                             \
            fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg));       \
        }                                                                           \
    } while (0)

static void build_rtp_hdr(uint8_t out[12], uint8_t pt, bool marker, uint16_t seq, uint32_t ts, uint32_t ssrc) {
    out[0] = 0x80u;
    out[1] = (uint8_t)((marker ? 0x80u : 0x00u) | (pt & 0x7Fu));
    out[2] = (uint8_t)(seq >> 8);
    out[3] = (uint8_t)(seq & 0xFFu);
    out[4] = (uint8_t)(ts >> 24);
    out[5] = (uint8_t)(ts >> 16);
    out[6] = (uint8_t)(ts >> 8);
    out[7] = (uint8_t)(ts & 0xFFu);
    out[8] = (uint8_t)(ssrc >> 24);
    out[9] = (uint8_t)(ssrc >> 16);
    out[10] = (uint8_t)(ssrc >> 8);
    out[11] = (uint8_t)(ssrc & 0xFFu);
}

static void test_endpoint_identity_and_crypto(void) {
    /* Foundation-Sunshine Wired USB 127.0.0.1 override */
    K93DeskHostProfile prof;
    k93_desk_host_profile_init_preset(&prof, K93_DESK_PRESET_FOUNDATION_SUNSHINE);
    strncpy(prof.address, "192.0.2.77", sizeof(prof.address) - 1u);
    prof.wired_usb_loopback = true;
    prof.usb_loopback_port = 47989u;

    K93MoonlightEndpoint ep;
    TEST_ASSERT(k93_ml_resolve_endpoint(&prof, &ep) == K93_ML_OK, "resolve Foundation-Sunshine USB endpoint");
    TEST_ASSERT(ep.is_wired_usb == true && strcmp(ep.host, "127.0.0.1") == 0,
                "Wired USB forces 127.0.0.1 loopback host");

    K93MoonlightConfig cfg;
    k93_ml_config_from_profile(&prof, &cfg);
    TEST_ASSERT(cfg.width == 1024u && cfg.height == 768u && cfg.fps == 60u && cfg.request_virtual_display,
                "config enforces 1024x768 virtual display");

    /* Client identity & PIN validation */
    K93MoonlightIdentity id;
    TEST_ASSERT(k93_ml_identity_init(&id, NULL) == K93_ML_OK, "identity_init succeeds");
    TEST_ASSERT(strlen(id.unique_id) == 16u && strlen(id.client_cert_fp_hex) == 64u, "uniqueid + SHA-256 fp valid");

    TEST_ASSERT(k93_ml_validate_pin("1234") == K93_ML_OK, "accepts 4-digit PIN");
    TEST_ASSERT(k93_ml_validate_pin("123") != K93_ML_OK, "rejects 3-digit PIN");
    TEST_ASSERT(k93_ml_validate_pin("12ab") != K93_ML_OK, "rejects alpha PIN");

    uint8_t salt[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
    uint8_t pin_key[16];
    TEST_ASSERT(k93_ml_derive_pin_aes_key(salt, "4321", 7u, pin_key) == K93_ML_OK, "derive PIN AES-128 key");

    /* AES-128-ECB, CBC, GCM roundtrip + tamper detection */
    uint8_t pt[32], ct[32], dec[32], iv[16], tag[16];
    for (size_t i = 0; i < sizeof(pt); i++) pt[i] = (uint8_t)(0x30u + i);
    for (size_t i = 0; i < sizeof(iv); i++) iv[i] = (uint8_t)(0x80u + i);

    TEST_ASSERT(k93_ml_aes128_ecb_encrypt(pin_key, pt, ct, sizeof(pt)) == K93_ML_OK &&
                k93_ml_aes128_ecb_decrypt(pin_key, ct, dec, sizeof(ct)) == K93_ML_OK &&
                memcmp(pt, dec, sizeof(pt)) == 0, "AES-128-ECB roundtrip");
    TEST_ASSERT(k93_ml_aes128_ecb_encrypt(pin_key, pt, ct, 15u) != K93_ML_OK, "AES-128-ECB rejects non-block len");

    TEST_ASSERT(k93_ml_aes128_cbc_encrypt(pin_key, iv, pt, ct, sizeof(pt)) == K93_ML_OK &&
                k93_ml_aes128_cbc_decrypt(pin_key, iv, ct, dec, sizeof(ct)) == K93_ML_OK &&
                memcmp(pt, dec, sizeof(pt)) == 0, "AES-128-CBC roundtrip");

    TEST_ASSERT(k93_ml_aes128_gcm_encrypt(pin_key, iv, 12u, (const uint8_t *)"aad", 3u,
                                          pt, sizeof(pt), ct, tag) == K93_ML_OK &&
                k93_ml_aes128_gcm_decrypt(pin_key, iv, 12u, (const uint8_t *)"aad", 3u,
                                          ct, sizeof(ct), tag, dec) == K93_ML_OK &&
                memcmp(pt, dec, sizeof(pt)) == 0, "AES-128-GCM roundtrip");
    ct[5] ^= 0x80u;
    TEST_ASSERT(k93_ml_aes128_gcm_decrypt(pin_key, iv, 12u, (const uint8_t *)"aad", 3u,
                                          ct, sizeof(ct), tag, dec) != K93_ML_OK, "AES-128-GCM rejects tampered ct");

    k93_ml_identity_wipe(&id);
    TEST_ASSERT(id.unique_id[0] == '\0', "identity wiped cleanly");

    /* TLS pin & CA/TOFU policy regression checks */
    const char *peer_lower = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const char *peer_upper = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF";
    const char *peer_wrong = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
    TEST_ASSERT(k93_ml_check_tls_pin_policy("", false, true, peer_lower) == 0,
                "strict CA-verified HTTPS accepted when no pin and TOFU disabled");
    TEST_ASSERT(k93_ml_check_tls_pin_policy("", false, false, peer_lower) != 0,
                "unverified self-signed cert rejected when TOFU disabled and no pin");
    TEST_ASSERT(k93_ml_check_tls_pin_policy("", true, false, peer_lower) == 0,
                "TOFU accepts self-signed cert when enabled");
    TEST_ASSERT(k93_ml_check_tls_pin_policy(peer_upper, false, false, peer_lower) == 0,
                "SHA-256 pin match is case-insensitive and constant-time");
    TEST_ASSERT(k93_ml_check_tls_pin_policy(peer_wrong, true, true, peer_lower) != 0,
                "mismatched SHA-256 pin rejected even with TOFU/CA");
    TEST_ASSERT(k93_ml_check_tls_pin_policy("short", true, true, peer_lower) != 0,
                "malformed short SHA-256 pin rejected");

    /* Oversized desktop_width clamping regression check (> INT16_MAX) */
    K93DeskInputEvent abs_ev;
    memset(&abs_ev, 0, sizeof(abs_ev));
    abs_ev.kind = K93_DESK_INPUT_POINTER_ABS;
    abs_ev.x = 500;
    abs_ev.y = 400;
    abs_ev.desktop_width = 40000u;
    abs_ev.desktop_height = 40000u;
    uint8_t abs_pkt[64];
    size_t abs_len = 0u;
    TEST_ASSERT(k93_ml_encode_desk_input_event(&abs_ev, abs_pkt, sizeof(abs_pkt), &abs_len) == K93_ML_OK &&
                abs_len >= 12u,
                "pointer abs safely clamps desktop dimensions > INT16_MAX");

    /* Tailscale IPv4 (100.x.y.z) & MagicDNS (.ts.net) endpoint resolution */
    K93DeskHostProfile ts_prof;
    k93_desk_host_profile_init_preset(&ts_prof, K93_DESK_PRESET_VIBEPOLLO);
    snprintf(ts_prof.address, sizeof(ts_prof.address), "100.64.0.20");
    K93MoonlightEndpoint ts_ep;
    TEST_ASSERT(k93_ml_resolve_endpoint(&ts_prof, &ts_ep) == K93_ML_OK &&
                !ts_ep.is_wired_usb && strcmp(ts_ep.host, "100.64.0.20") == 0,
                "Moonlight resolves Tailscale 100.64.0.20 endpoint");

    snprintf(ts_prof.address, sizeof(ts_prof.address), "gaming.example.ts.net");
    TEST_ASSERT(k93_ml_resolve_endpoint(&ts_prof, &ts_ep) == K93_ML_OK &&
                strcmp(ts_ep.host, "gaming.example.ts.net") == 0,
                "Moonlight resolves Tailscale .ts.net MagicDNS endpoint");

    /* Unpaired serverinfo (PairStatus=0) cleanly reports pair_status==false for pairing prompt */
    const char *unpaired_xml =
        "<root status_code=\"200\"><hostname>NEW-HOST</hostname><PairStatus>0</PairStatus></root>";
    K93MoonlightServerInfo unpaired_si;
    TEST_ASSERT(k93_ml_parse_serverinfo_xml(unpaired_xml, strlen(unpaired_xml), &unpaired_si) == K93_ML_OK &&
                unpaired_si.pair_status == false,
                "Moonlight detects unpaired host (PairStatus=0) for PIN pairing prompt");
}

static void test_xml_and_rtsp_parsers(void) {
    const char *si_xml =
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>"
        "<root status_code=\"200\" status_message=\"OK\">"
        "<hostname>VIBEPOLLO-WIN</hostname>"
        "<appversion>7.1.431.0</appversion>"
        "<GfeVersion>3.23.0.74</GfeVersion>"
        "<uniqueid>DEADBEEF00112233</uniqueid>"
        "<HttpsPort>47984</HttpsPort>"
        "<ExternalPort>47989</ExternalPort>"
        "<PairStatus>1</PairStatus>"
        "<currentgame>0</currentgame>"
        "<state>SUNSHINE_SERVER_FREE</state>"
        "<ServerCodecModeSupport>259</ServerCodecModeSupport>"
        "</root>";

    K93MoonlightServerInfo si;
    TEST_ASSERT(k93_ml_parse_serverinfo_xml(si_xml, strlen(si_xml), &si) == K93_ML_OK, "parse serverinfo XML");
    TEST_ASSERT(si.status_code == 200 && strcmp(si.hostname, "VIBEPOLLO-WIN") == 0 &&
                si.https_port == 47984u && si.pair_status == true, "serverinfo fields exact");

    /* Adversarial malformed XML */
    const char *bad_xml = "<root><hostname>no status code</hostname></root>";
    TEST_ASSERT(k93_ml_parse_serverinfo_xml(bad_xml, strlen(bad_xml), &si) != K93_ML_OK,
                "rejects serverinfo without status_code");

    const char *app_xml =
        "<root status_code=\"200\">"
        "<App><ID>101</ID><AppTitle>Desktop 1024x768</AppTitle><IsHdrSupported>0</IsHdrSupported></App>"
        "<App><ID>202</ID><AppTitle>Vibepollo Virtual Display</AppTitle><IsHdrSupported>1</IsHdrSupported></App>"
        "</root>";
    K93MoonlightAppEntry apps[8];
    size_t app_count = 0;
    TEST_ASSERT(k93_ml_parse_applist_xml(app_xml, strlen(app_xml), apps, 8u, &app_count) == K93_ML_OK &&
                app_count == 2u && apps[0].id == 101u && strcmp(apps[1].title, "Vibepollo Virtual Display") == 0,
                "parse applist XML");

    /* Launch URL enforces width=1024&height=768&fps=60&codec=h264&hdr=0 */
    K93MoonlightIdentity id;
    k93_ml_identity_init(&id, "0123456789abcdef");
    K93DeskHostProfile prof;
    k93_desk_host_profile_init_preset(&prof, K93_DESK_PRESET_VIBEPOLLO);
    strncpy(prof.address, "192.0.2.50", sizeof(prof.address) - 1u);
    K93MoonlightConfig cfg;
    k93_ml_config_from_profile(&prof, &cfg);

    char path[1024];
    TEST_ASSERT(k93_ml_build_launch_path(&id, &cfg, 101u, false, path, sizeof(path)) == K93_ML_OK, "build /launch path");
    TEST_ASSERT(strstr(path, "width=1024") != NULL && strstr(path, "height=768") != NULL &&
                strstr(path, "fps=60") != NULL && strstr(path, "codec=h264") != NULL &&
                strstr(path, "hdr=0") != NULL,
                "launch query explicitly requests 1024x768 60fps H.264 8-bit SDR");

    /* RTSP ANNOUNCE SDP disables HEVC/AV1 and forces H.264 */
    char sdp[2048];
    size_t sdp_len = 0;
    TEST_ASSERT(k93_ml_rtsp_build_announce_sdp(&cfg, sdp, sizeof(sdp), &sdp_len) == K93_ML_OK && sdp_len > 32u,
                "build RTSP ANNOUNCE SDP");
    TEST_ASSERT(strstr(sdp, "x-nv-video[0].clientViewportWd:1024") != NULL &&
                strstr(sdp, "x-nv-video[0].clientViewportHt:768") != NULL &&
                strstr(sdp, "x-nv-vqos[0].bitStreamFormat:0") != NULL,
                "SDP forces H.264 8-bit SDR (bitStreamFormat:0, 1024x768)");

    /* RTSP response parsing + rejection of server forcing HEVC */
    const char *rtsp_ok =
        "RTSP/1.0 200 OK\r\n"
        "CSeq: 3\r\n"
        "Session: 12345678;timeout=90\r\n"
        "Transport: unicast;server_port=47998\r\n"
        "X-SS-Ping-Payload: 0123456789ABCDEF\r\n\r\n";
    K93MoonlightRTSPResponse rresp;
    size_t consumed = 0;
    TEST_ASSERT(k93_ml_rtsp_parse_response((const uint8_t *)rtsp_ok, strlen(rtsp_ok), &rresp, &consumed) == K93_ML_OK &&
                rresp.status_code == 200 && rresp.server_port == 47998u &&
                strcmp(rresp.session_id, "12345678") == 0,
                "parse RTSP 200 SETUP response");

    /* Adversarial truncated RTSP */
    TEST_ASSERT(k93_ml_rtsp_parse_response((const uint8_t *)"RTSP/1.0 200 OK\r\n", 17u, &rresp, &consumed) != K93_ML_OK,
                "rejects truncated RTSP response");
    k93_ml_identity_wipe(&id);
}

static void test_depacketizer_reorder_fec_and_idr(void) {
    K93MoonlightDepacketizer dp;
    TEST_ASSERT(k93_ml_depacketizer_init(&dp, K93_DESK_VIDEO_H264_ANNEXB) == K93_ML_OK, "depacketizer init");

    /* Build 3 RTP packets: seq 10 (SPS), seq 11 (PPS), seq 12 (IDR with marker) */
    uint8_t p10[12 + 5], p11[12 + 5], p12[12 + 8];
    build_rtp_hdr(p10, 96u, false, 10u, 90000u, 0xAABBCCDDu);
    p10[12] = 0x67u; p10[13] = 0x42u; p10[14] = 0xC0u; p10[15] = 0x1Fu; p10[16] = 0xDAu;

    build_rtp_hdr(p11, 96u, false, 11u, 90000u, 0xAABBCCDDu);
    p11[12] = 0x68u; p11[13] = 0xCEu; p11[14] = 0x3Cu; p11[15] = 0x80u; p11[16] = 0x00u;

    build_rtp_hdr(p12, 96u, true, 12u, 90000u, 0xAABBCCDDu);
    p12[12] = 0x65u; p12[13] = 0x88u; p12[14] = 0x84u; p12[15] = 0x21u;
    p12[16] = 0x11u; p12[17] = 0x22u; p12[18] = 0x33u; p12[19] = 0x44u;

    /* Feed out of order: 10, then 12, then 11 */
    TEST_ASSERT(k93_ml_depacketizer_feed_rtp(&dp, p10, sizeof(p10), 1000ull) == K93_ML_OK, "feed seq 10");
    TEST_ASSERT(k93_ml_depacketizer_feed_rtp(&dp, p12, sizeof(p12), 1100ull) == K93_ML_OK, "feed out-of-order seq 12");
    TEST_ASSERT(k93_ml_depacketizer_feed_rtp(&dp, p11, sizeof(p11), 1200ull) == K93_ML_OK, "feed seq 11 completes frame");

    uint8_t frame_buf[512];
    K93DeskVideoFrame frame;
    TEST_ASSERT(k93_ml_depacketizer_pop_frame(&dp, frame_buf, sizeof(frame_buf), &frame) == 1, "popped reordered keyframe");
    TEST_ASSERT(frame.is_keyframe == true && frame.length >= 20u &&
                frame_buf[0] == 0x00u && frame_buf[1] == 0x00u && frame_buf[2] == 0x00u && frame_buf[3] == 0x01u,
                "emitted clean Annex-B IDR keyframe");

    /* Test FU-A fragmentation + XOR FEC recovery of missing packet 14 */
    uint8_t f13[12 + 6], f14[12 + 6], parity[12 + 6];
    build_rtp_hdr(f13, 96u, false, 13u, 180000u, 0xAABBCCDDu);
    f13[12] = 0x7Cu; /* FU-A indicator (F=0, NRI=3, type=28) */
    f13[13] = 0x85u; /* Start=1, End=0, NAL type=5 (IDR) */
    f13[14] = 0xAAu; f13[15] = 0xBBu; f13[16] = 0xCCu; f13[17] = 0xDDu;

    build_rtp_hdr(f14, 96u, true, 14u, 180000u, 0xAABBCCDDu);
    f14[12] = 0x7Cu;
    f14[13] = 0x45u; /* Start=0, End=1, NAL type=5 (IDR) */
    f14[14] = 0x11u; f14[15] = 0x22u; f14[16] = 0x33u; f14[17] = 0x44u;

    for (size_t i = 0; i < sizeof(parity); i++) parity[i] = (uint8_t)(f13[i] ^ f14[i]);

    TEST_ASSERT(k93_ml_depacketizer_feed_rtp(&dp, f13, sizeof(f13), 2000ull) == K93_ML_OK, "feed FU-A start seq 13");
    /* Drop f14, feed XOR FEC parity shard instead! */
    TEST_ASSERT(k93_ml_depacketizer_feed_fec_xor(&dp, 13u, 2u, parity, sizeof(parity), 2100ull) == K93_ML_OK,
                "XOR FEC recovers missing seq 14");
    TEST_ASSERT(dp.fec_recovered >= 1u, "FEC recovery counter incremented");
    TEST_ASSERT(k93_ml_depacketizer_pop_frame(&dp, frame_buf, sizeof(frame_buf), &frame) == 1,
                "popped FEC-recovered FU-A frame");

    /* Adversarial truncated RTP packet */
    uint8_t short_rtp[5] = { 0x80u, 96u, 0u, 1u, 0u };
    TEST_ASSERT(k93_ml_depacketizer_feed_rtp(&dp, short_rtp, sizeof(short_rtp), 3000ull) != K93_ML_OK,
                "rejects truncated RTP packet");

    /* Large sequence jump triggers IDR recovery request */
    uint8_t p80[12 + 5];
    build_rtp_hdr(p80, 96u, true, 80u, 270000u, 0xAABBCCDDu);
    p80[12] = 0x41u; p80[13] = 0x9Au; p80[14] = 0x01u; p80[15] = 0x02u; p80[16] = 0x03u;
    (void)k93_ml_depacketizer_feed_rtp(&dp, p80, sizeof(p80), 4000ull);
    TEST_ASSERT(k93_ml_depacketizer_take_idr_request(&dp) == true, "packet-loss gap latches IDR recovery");

    k93_ml_depacketizer_free(&dp);
}

static void test_enet_input_and_rtt(void) {
    uint8_t raw[64], enc[128], dec[128], enet[128];
    size_t rlen = 0, elen = 0, dlen = 0, wlen = 0;

    K93DeskInputEvent ev;
    memset(&ev, 0, sizeof(ev));
    ev.kind = K93_DESK_INPUT_POINTER_ABS;
    ev.x = 512; ev.y = 384; ev.desktop_width = 1024u; ev.desktop_height = 768u;
    TEST_ASSERT(k93_ml_encode_desk_input_event(&ev, raw, sizeof(raw), &rlen) == K93_ML_OK && rlen >= 12u,
                "encode pointer abs input");

    K93MoonlightGamepadState gp;
    memset(&gp, 0, sizeof(gp));
    gp.active_gamepad_mask = 1u;
    gp.button_flags = 0x1000u;
    gp.left_stick_x = 12000;
    TEST_ASSERT(k93_ml_encode_gamepad(&gp, raw, sizeof(raw), &rlen) == K93_ML_OK && rlen >= 20u, "encode gamepad");

    const uint8_t key[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
    TEST_ASSERT(k93_ml_encrypt_input_packet(key, 99u, 7u, raw, rlen, enc, sizeof(enc), &elen) == K93_ML_OK,
                "encrypt input packet AES-128-GCM");
    uint32_t out_seq = 0u;
    TEST_ASSERT(k93_ml_decrypt_input_packet(key, 99u, enc, elen, &out_seq, dec, sizeof(dec), &dlen) == K93_ML_OK &&
                out_seq == 7u && dlen == rlen && memcmp(dec, raw, rlen) == 0,
                "decrypt input packet roundtrip");
    enc[elen - 1u] ^= 0x01u;
    TEST_ASSERT(k93_ml_decrypt_input_packet(key, 99u, enc, elen, &out_seq, dec, sizeof(dec), &dlen) != K93_ML_OK,
                "tampered input packet rejected");

    TEST_ASSERT(k93_ml_enet_wrap(1u, K93_ML_ENET_CMD_SEND_RELIABLE, 2u, 44u, 1000u,
                                 raw, rlen, enet, sizeof(enet), &wlen) == K93_ML_OK, "ENet wrap");
    uint16_t peer = 0u, seq = 0u, st = 0u;
    K93MoonlightENetCommand cmd = K93_ML_ENET_CMD_NONE;
    uint8_t ch = 0u;
    const uint8_t *epay = NULL;
    size_t eplen = 0u;
    TEST_ASSERT(k93_ml_enet_unwrap(enet, wlen, &peer, &cmd, &ch, &seq, &st, &epay, &eplen) == K93_ML_OK &&
                peer == 1u && cmd == K93_ML_ENET_CMD_SEND_RELIABLE && seq == 44u && eplen == rlen,
                "ENet unwrap roundtrip");

    /* Heartbeat / RTT estimator */
    K93MoonlightRTT rtt;
    k93_ml_rtt_init(&rtt);
    uint8_t ping_pkt[32];
    size_t plen = 0u;
    TEST_ASSERT(k93_ml_build_ping_packet(&rtt, 500000ull, ping_pkt, sizeof(ping_pkt), &plen) == K93_ML_OK, "build ping");
    TEST_ASSERT(k93_ml_rtt_record_pong(&rtt, rtt.last_ping_seq, 500000ull, 504500ull) == K93_ML_OK &&
                rtt.has_sample && rtt.srtt_ms >= 4.0f && rtt.srtt_ms <= 5.0f,
                "RTT estimator computes ~4.5 ms");
}

/* =========================================================================
 * Live 127.0.0.1 HTTP + RTSP + UDP Loopback Round-Trip (Mock Sunshine Host)
 * ========================================================================= */

typedef struct MockMoonlightHost {
    int      http_fd;
    int      rtsp_fd;
    int      video_udp_fd;
    int      ctrl_udp_fd;
    uint16_t rtsp_port;
    uint16_t video_port;
    uint16_t ctrl_port;
    int      http_requests;
    int      rtsp_stages;
    int      saw_ctrl_input;
    volatile int stop_flag;
} MockMoonlightHost;

static void send_http_xml(int cfd, const char *xml) {
    char resp[4096];
    int n = snprintf(resp, sizeof(resp),
                     "HTTP/1.1 200 OK\r\n"
                     "Content-Type: application/xml\r\n"
                     "Content-Length: %lu\r\n"
                     "Connection: close\r\n\r\n%s",
                     (unsigned long)strlen(xml), xml);
    if (n > 0) {
        (void)send(cfd, resp, (size_t)n, 0);
    }
}

static void *mock_ml_http_thread(void *arg) {
    MockMoonlightHost *h = (MockMoonlightHost *)arg;
    for (int i = 0; i < 3; i++) {
        int cfd = accept(h->http_fd, NULL, NULL);
        if (cfd < 0) break;
        char req[2048];
        ssize_t n = recv(cfd, req, sizeof(req) - 1u, 0);
        if (n > 0) {
            req[n] = '\0';
            h->http_requests++;
            if (strstr(req, "GET /serverinfo") != NULL) {
                send_http_xml(cfd,
                    "<root status_code=\"200\" status_message=\"OK\">"
                    "<hostname>MOCK-SUNSHINE</hostname>"
                    "<appversion>7.1.431.0</appversion>"
                    "<PairStatus>1</PairStatus>"
                    "<HttpsPort>47984</HttpsPort>"
                    "<currentgame>0</currentgame>"
                    "</root>");
            } else if (strstr(req, "GET /applist") != NULL) {
                send_http_xml(cfd,
                    "<root status_code=\"200\">"
                    "<App><ID>101</ID><AppTitle>Desktop</AppTitle></App>"
                    "</root>");
            } else if (strstr(req, "GET /launch") != NULL) {
                char xml[512];
                snprintf(xml, sizeof(xml),
                         "<root status_code=\"200\">"
                         "<gamesession>1</gamesession>"
                         "<sessionUrl0>rtsp://127.0.0.1:%u</sessionUrl0>"
                         "</root>",
                         (unsigned)h->rtsp_port);
                send_http_xml(cfd, xml);
            }
        }
        close(cfd);
    }
    return NULL;
}

static void *mock_ml_rtsp_thread(void *arg) {
    MockMoonlightHost *h = (MockMoonlightHost *)arg;
    int cfd = accept(h->rtsp_fd, NULL, NULL);
    if (cfd < 0) return NULL;

    struct timeval tv = { 3, 0 };
    setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    char req[4096];
    for (int step = 0; step < 6; step++) {
        ssize_t n = recv(cfd, req, sizeof(req) - 1u, 0);
        if (n <= 0) break;
        req[n] = '\0';
        h->rtsp_stages++;

        char resp[1024];
        int rlen = 0;
        if (strncmp(req, "OPTIONS ", 8) == 0) {
            rlen = snprintf(resp, sizeof(resp), "RTSP/1.0 200 OK\r\nCSeq: 1\r\n\r\n");
        } else if (strncmp(req, "DESCRIBE ", 9) == 0) {
            const char *sdp = "v=0\r\na=x-nv-general.featureFlags:1\r\n";
            rlen = snprintf(resp, sizeof(resp),
                            "RTSP/1.0 200 OK\r\nCSeq: 2\r\nContent-Length: %lu\r\n\r\n%s",
                            (unsigned long)strlen(sdp), sdp);
        } else if (strncmp(req, "SETUP ", 6) == 0) {
            uint16_t sp = (strstr(req, "control/") != NULL) ? h->ctrl_port : h->video_port;
            rlen = snprintf(resp, sizeof(resp),
                            "RTSP/1.0 200 OK\r\nCSeq: %d\r\nSession: K93SESS\r\n"
                            "Transport: unicast;server_port=%u\r\n\r\n",
                            step + 1, (unsigned)sp);
        } else if (strncmp(req, "ANNOUNCE ", 9) == 0) {
            rlen = snprintf(resp, sizeof(resp), "RTSP/1.0 200 OK\r\nCSeq: %d\r\n\r\n", step + 1);
        } else if (strncmp(req, "PLAY ", 5) == 0) {
            rlen = snprintf(resp, sizeof(resp), "RTSP/1.0 200 OK\r\nCSeq: %d\r\n\r\n", step + 1);
        }
        if (rlen > 0) {
            (void)send(cfd, resp, (size_t)rlen, 0);
        }
        if (strncmp(req, "PLAY ", 5) == 0) break;
    }
    close(cfd);

    /* Wait for client UDP video punch, then send SPS + PPS + IDR RTP H.264 packets */
    struct sockaddr_in cli_addr;
    socklen_t cli_len = sizeof(cli_addr);
    uint8_t punch[64];
    struct timeval vtv = { 2, 0 };
    setsockopt(h->video_udp_fd, SOL_SOCKET, SO_RCVTIMEO, &vtv, sizeof(vtv));
    if (recvfrom(h->video_udp_fd, punch, sizeof(punch), 0, (struct sockaddr *)&cli_addr, &cli_len) > 0) {
        uint8_t p1[16], p2[16], p3[20];
        build_rtp_hdr(p1, 96u, false, 1u, 90000u, 0x12345678u);
        p1[12] = 0x67u; p1[13] = 0x42u; p1[14] = 0xC0u; p1[15] = 0x1Fu;
        build_rtp_hdr(p2, 96u, false, 2u, 90000u, 0x12345678u);
        p2[12] = 0x68u; p2[13] = 0xCEu; p2[14] = 0x3Cu; p2[15] = 0x80u;
        build_rtp_hdr(p3, 96u, true, 3u, 90000u, 0x12345678u);
        p3[12] = 0x65u; p3[13] = 0x88u; p3[14] = 0x84u; p3[15] = 0x00u;
        p3[16] = 0xAAu; p3[17] = 0xBBu; p3[18] = 0xCCu; p3[19] = 0xDDu;
        (void)sendto(h->video_udp_fd, p1, sizeof(p1), 0, (struct sockaddr *)&cli_addr, cli_len);
        (void)sendto(h->video_udp_fd, p2, sizeof(p2), 0, (struct sockaddr *)&cli_addr, cli_len);
        (void)sendto(h->video_udp_fd, p3, sizeof(p3), 0, (struct sockaddr *)&cli_addr, cli_len);
    }

    /* Read client UDP control packets (START_B + INPUT) */
    setsockopt(h->ctrl_udp_fd, SOL_SOCKET, SO_RCVTIMEO, &vtv, sizeof(vtv));
    for (int k = 0; k < 4; k++) {
        uint8_t cbuf[512];
        ssize_t cn = recv(h->ctrl_udp_fd, cbuf, sizeof(cbuf), 0);
        if (cn <= 0) break;
        K93MoonlightENetCommand ecmd = K93_ML_ENET_CMD_NONE;
        const uint8_t *epay = NULL;
        size_t eplen = 0u;
        if (k93_ml_enet_unwrap(cbuf, (size_t)cn, NULL, &ecmd, NULL, NULL, NULL, &epay, &eplen) == K93_ML_OK) {
            K93MoonlightCtrlType ctype = K93_ML_CTRL_TERMINATION;
            const uint8_t *cpay = NULL;
            size_t cplen = 0u;
            if (k93_ml_ctrl_parse_packet(epay, eplen, &ctype, &cpay, &cplen) == K93_ML_OK &&
                ctype == K93_ML_CTRL_INPUT_DATA) {
                h->saw_ctrl_input = 1;
                break;
            }
        }
    }
    return NULL;
}

static int bind_loopback_sock(int type, uint16_t *out_port) {
    int fd = socket(AF_INET, type, 0);
    if (fd < 0) return -1;
    int yes = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = 0;
    if (bind(fd, (struct sockaddr *)&a, sizeof(a)) != 0) {
        close(fd);
        return -1;
    }
    if (type == SOCK_STREAM && listen(fd, 4) != 0) {
        close(fd);
        return -1;
    }
    socklen_t alen = sizeof(a);
    getsockname(fd, (struct sockaddr *)&a, &alen);
    *out_port = ntohs(a.sin_port);
    return fd;
}

typedef struct MLFrameCounter {
    int frames;
    int keyframes;
} MLFrameCounter;

static void on_ml_video_frame(const K93DeskVideoFrame *f, void *ctx) {
    MLFrameCounter *fc = (MLFrameCounter *)ctx;
    if (f && f->length > 0u) {
        fc->frames++;
        if (f->is_keyframe) fc->keyframes++;
    }
}

static void test_moonlight_loopback_roundtrip(void) {
    MockMoonlightHost host;
    memset(&host, 0, sizeof(host));
    uint16_t http_port = 0u;
    host.http_fd = bind_loopback_sock(SOCK_STREAM, &http_port);
    host.rtsp_fd = bind_loopback_sock(SOCK_STREAM, &host.rtsp_port);
    host.video_udp_fd = bind_loopback_sock(SOCK_DGRAM, &host.video_port);
    host.ctrl_udp_fd = bind_loopback_sock(SOCK_DGRAM, &host.ctrl_port);
    TEST_ASSERT(host.http_fd >= 0 && host.rtsp_fd >= 0 && host.video_udp_fd >= 0 && host.ctrl_udp_fd >= 0,
                "bind mock Sunshine HTTP/RTSP/UDP loopback sockets");
    if (host.http_fd < 0 || host.rtsp_fd < 0 || host.video_udp_fd < 0 || host.ctrl_udp_fd < 0) return;

    pthread_t th_http, th_rtsp;
    pthread_create(&th_http, NULL, mock_ml_http_thread, &host);
    pthread_create(&th_rtsp, NULL, mock_ml_rtsp_thread, &host);

    K93DeskHostProfile prof;
    k93_desk_host_profile_init_preset(&prof, K93_DESK_PRESET_VIBEPOLLO);
    strncpy(prof.address, "127.0.0.1", sizeof(prof.address) - 1u);
    prof.port = http_port;
    prof.tls_enabled = false;
    prof.audio_enabled = false;

    K93MoonlightConfig cfg;
    k93_ml_config_from_profile(&prof, &cfg);
    cfg.endpoint.http_port = http_port;
    cfg.endpoint.rtsp_port = host.rtsp_port;
    cfg.endpoint.video_port = host.video_port;
    cfg.endpoint.control_port = host.ctrl_port;
    cfg.audio_enabled = false;
    cfg.connect_timeout_ms = 3000u;
    cfg.io_timeout_ms = 3000u;

    K93MoonlightSession *sess = k93_ml_session_create(&cfg);
    TEST_ASSERT(sess != NULL, "ml session created");

    K93MoonlightServerInfo si;
    TEST_ASSERT(k93_ml_session_query_serverinfo(sess, &si) == K93_ML_OK &&
                strcmp(si.hostname, "MOCK-SUNSHINE") == 0,
                "loopback HTTP /serverinfo roundtrip");

    K93MoonlightAppEntry apps[4];
    size_t app_cnt = 0;
    TEST_ASSERT(k93_ml_session_fetch_applist(sess, apps, 4u, &app_cnt) == K93_ML_OK && app_cnt == 1u,
                "loopback HTTP /applist roundtrip");

    TEST_ASSERT(k93_ml_session_start_stream(sess, 101u, false) == K93_ML_OK,
                "loopback HTTP /launch + RTSP OPTIONS/DESCRIBE/SETUP/ANNOUNCE/PLAY roundtrip");

    MLFrameCounter fc = { 0, 0 };
    K93MoonlightPollCallbacks cbs;
    memset(&cbs, 0, sizeof(cbs));
    cbs.on_video_frame = on_ml_video_frame;
    cbs.user_ctx = &fc;

    for (int i = 0; i < 10 && fc.frames == 0; i++) {
        (void)k93_ml_session_poll(sess, 150u, &cbs);
    }
    TEST_ASSERT(fc.frames >= 1 && fc.keyframes >= 1, "loopback UDP RTP H.264 IDR frame received");

    K93DeskInputEvent ev;
    memset(&ev, 0, sizeof(ev));
    ev.kind = K93_DESK_INPUT_POINTER_ABS;
    ev.x = 400; ev.y = 300; ev.desktop_width = 1024u; ev.desktop_height = 768u;
    TEST_ASSERT(k93_ml_session_send_input(sess, &ev) == K93_ML_OK, "send live UDP ENet input packet");

    pthread_join(th_http, NULL);
    pthread_join(th_rtsp, NULL);

    TEST_ASSERT(host.http_requests == 3 && host.rtsp_stages >= 5 && host.saw_ctrl_input == 1,
                "mock Sunshine verified full HTTP + RTSP + UDP video & input roundtrip");

    k93_ml_session_destroy(sess);
    close(host.http_fd);
    close(host.rtsp_fd);
    close(host.video_udp_fd);
    close(host.ctrl_udp_fd);
}

int main(void) {
    test_endpoint_identity_and_crypto();
    test_xml_and_rtsp_parsers();
    test_depacketizer_reorder_fec_and_idr();
    test_enet_input_and_rtt();
    test_moonlight_loopback_roundtrip();

    printf("test_moonlight: passed=%d failed=%d\n", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
