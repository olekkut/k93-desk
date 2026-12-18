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

#include "backends/beam/K93BeamProto.h"
#include "core/K93Crypto.h"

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

static void test_header_and_adversarial(void) {
    K93BeamHeader hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.version = K93_BEAM_PROTO_VERSION;
    hdr.msg_type = K93_BEAM_MSG_VIDEO_H264;
    hdr.flags = K93_BEAM_HDR_FLAG_KEYFRAME | K93_BEAM_HDR_FLAG_SPS_PPS;
    hdr.frag_idx = 0u;
    hdr.frag_count = 1u;
    hdr.seq = 42u;
    hdr.payload_len = 1234u;
    hdr.session_id = 0x11223344u;

    uint8_t wire[K93_BEAM_HEADER_SIZE];
    TEST_ASSERT(k93_beam_header_encode(&hdr, wire) == K93_BEAM_OK, "header encode OK");
    TEST_ASSERT(memcmp(wire, K93_BEAM_MAGIC_STR, K93_BEAM_MAGIC_LEN) == 0, "magic K93BM1");

    K93BeamHeader dec;
    TEST_ASSERT(k93_beam_header_decode(wire, &dec) == K93_BEAM_OK, "header decode OK");
    TEST_ASSERT(dec.version == hdr.version && dec.msg_type == hdr.msg_type &&
                dec.flags == hdr.flags && dec.seq == hdr.seq &&
                dec.payload_len == hdr.payload_len && dec.session_id == hdr.session_id,
                "header roundtrip exact");

    /* Adversarial bad magic, bad version, oversized payload */
    uint8_t bad[K93_BEAM_HEADER_SIZE];
    memcpy(bad, wire, sizeof(bad));
    bad[0] = 'X';
    TEST_ASSERT(k93_beam_header_decode(bad, &dec) == K93_BEAM_ERR_BAD_MAGIC, "rejects bad magic");

    memcpy(bad, wire, sizeof(bad));
    bad[6] = 99u;
    TEST_ASSERT(k93_beam_header_decode(bad, &dec) == K93_BEAM_ERR_UNSUPPORTED_VER, "rejects unsupported version");

    memcpy(bad, wire, sizeof(bad));
    /* payload_len at bytes 16..19 big-endian -> set to 0x7FFFFFFF */
    bad[16] = 0x7Fu; bad[17] = 0xFFu; bad[18] = 0xFFu; bad[19] = 0xFFu;
    TEST_ASSERT(k93_beam_header_decode(bad, &dec) == K93_BEAM_ERR_BOUNDS, "rejects oversized payload_len");
}

static void test_hello_welcome_hmac_auth(void) {
    const char *token = "k93beam-unit-secret-token";
    size_t tok_len = strlen(token);

    K93BeamHello hello;
    k93_beam_hello_init_defaults(&hello);
    for (size_t i = 0; i < K93_BEAM_NONCE_LEN; i++) {
        hello.client_nonce[i] = (uint8_t)(0xA0u + i);
    }
    hello.client_ts_us = 123456789ull;

    uint8_t hwire[K93_BEAM_HELLO_PAYLOAD_SIZE];
    TEST_ASSERT(k93_beam_hello_encode(&hello, token, tok_len, hwire) == K93_BEAM_OK, "hello encode");
    TEST_ASSERT(k93_beam_hello_verify(hwire, sizeof(hwire), token, tok_len) == K93_BEAM_OK, "hello verify valid token");
    TEST_ASSERT(k93_beam_hello_verify(hwire, sizeof(hwire), "wrong-token", 11u) == K93_BEAM_ERR_AUTH, "hello rejects wrong token");

    /* Tamper 1 byte in HMAC */
    hwire[K93_BEAM_HELLO_PAYLOAD_SIZE - 1u] ^= 0x01u;
    TEST_ASSERT(k93_beam_hello_verify(hwire, sizeof(hwire), token, tok_len) == K93_BEAM_ERR_AUTH, "hello rejects tampered HMAC");
    hwire[K93_BEAM_HELLO_PAYLOAD_SIZE - 1u] ^= 0x01u;

    K93BeamHello hdec;
    TEST_ASSERT(k93_beam_hello_decode(hwire, sizeof(hwire), &hdec) == K93_BEAM_OK, "hello decode");
    TEST_ASSERT(hdec.width == 1024u && hdec.height == 768u && hdec.fps == 60u && hdec.idle_fps == 3u,
                "hello negotiated params exact");
    TEST_ASSERT(k93_beam_hello_decode(hwire, 12u, &hdec) != K93_BEAM_OK, "hello rejects truncated payload");

    /* WELCOME */
    K93BeamWelcome w;
    memset(&w, 0, sizeof(w));
    w.status = K93_BEAM_WELCOME_OK;
    w.fps = 60u;
    w.idle_fps = 3u;
    w.width = 1024u;
    w.height = 768u;
    w.cap_flags = K93_BEAM_CAP_H264_ANNEXB | K93_BEAM_CAP_STILL_444 | K93_BEAM_CAP_ADAPTIVE_IDLE;
    w.still_delay_ms = 250u;
    w.bitrate_kbps = 8000u;
    w.session_id = 0xCAFEBABEu;
    w.max_tile_dim = 1024u;
    for (size_t i = 0; i < K93_BEAM_NONCE_LEN; i++) {
        w.server_nonce[i] = (uint8_t)(0x50u + i);
    }

    uint8_t wwire[K93_BEAM_WELCOME_PAYLOAD_SIZE];
    TEST_ASSERT(k93_beam_welcome_encode(&w, hello.client_nonce, token, tok_len, wwire) == K93_BEAM_OK, "welcome encode");
    TEST_ASSERT(k93_beam_welcome_verify(wwire, sizeof(wwire), hello.client_nonce, token, tok_len) == K93_BEAM_OK, "welcome verify valid");
    TEST_ASSERT(k93_beam_welcome_verify(wwire, sizeof(wwire), hello.client_nonce, "bad", 3u) == K93_BEAM_ERR_AUTH, "welcome rejects wrong token");

    K93BeamWelcome wdec;
    TEST_ASSERT(k93_beam_welcome_decode(wwire, sizeof(wwire), &wdec) == K93_BEAM_OK, "welcome decode");
    TEST_ASSERT(wdec.session_id == 0xCAFEBABEu && wdec.still_delay_ms == 250u, "welcome fields exact");
}

static void test_video_tile_audio_input_codecs(void) {
    /* VIDEO_H264 Annex-B with SPS + PPS + IDR */
    const uint8_t annexb[] = {
        0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0xC0, 0x1F,
        0x00, 0x00, 0x01,       0x68, 0xCE, 0x3C, 0x80,
        0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84, 0x00, 0x10
    };
    uint16_t nal_flags = k93_beam_video_inspect_nal_flags(annexb, sizeof(annexb), false);
    TEST_ASSERT((nal_flags & K93_BEAM_HDR_FLAG_KEYFRAME) != 0u &&
                (nal_flags & K93_BEAM_HDR_FLAG_SPS_PPS) != 0u,
                "video inspect detects IDR + SPS/PPS");

    K93BeamVideoFrame vf;
    memset(&vf, 0, sizeof(vf));
    vf.pts_us = 1000000ull;
    vf.frame_id = 7u;
    vf.width = 1024u;
    vf.height = 768u;
    vf.flags = nal_flags;
    vf.nal_data = annexb;
    vf.nal_len = sizeof(annexb);

    uint8_t vbuf[128];
    size_t vlen = 0;
    TEST_ASSERT(k93_beam_video_encode(&vf, vbuf, sizeof(vbuf), &vlen) == K93_BEAM_OK, "video encode");
    K93BeamVideoFrame vdec;
    TEST_ASSERT(k93_beam_video_decode(vbuf, vlen, nal_flags, &vdec) == K93_BEAM_OK, "video decode");
    TEST_ASSERT(vdec.frame_id == 7u && vdec.nal_len == sizeof(annexb) &&
                memcmp(vdec.nal_data, annexb, sizeof(annexb)) == 0, "video roundtrip exact");
    TEST_ASSERT(k93_beam_video_decode(vbuf, 8u, nal_flags, &vdec) != K93_BEAM_OK, "video rejects truncated");

    /* STILL_444_TILE Zlib compression + decompression + bounds hardening */
    const uint16_t tw = 32u, th = 24u;
    const size_t raw_len = (size_t)tw * (size_t)th * 4u;
    uint8_t raw_px[32u * 24u * 4u];
    for (size_t i = 0; i < raw_len; i++) {
        raw_px[i] = (uint8_t)((i * 13u) & 0xFFu);
    }

    K93BeamStillTile tile;
    memset(&tile, 0, sizeof(tile));
    tile.pts_us = 2000000ull;
    tile.x = 64u;
    tile.y = 48u;
    tile.width = tw;
    tile.height = th;
    tile.uncompressed_size = (uint32_t)raw_len;
    tile.pixel_format = K93_BEAM_PIXFMT_BGRA8888;
    tile.compression = K93_BEAM_COMP_ZLIB;
    tile.tile_flags = K93_BEAM_TILE_FLAG_FINAL;

    uint8_t tbuf[8192];
    size_t tlen = 0;
    TEST_ASSERT(k93_beam_tile_encode(&tile, raw_px, raw_len, true, 6, tbuf, sizeof(tbuf), &tlen) == K93_BEAM_OK,
                "still tile zlib encode");

    K93BeamStillTile tdec;
    const uint8_t *comp_ptr = NULL;
    size_t comp_len = 0;
    TEST_ASSERT(k93_beam_tile_decode_header(tbuf, tlen, 1024u, 768u, &tdec, &comp_ptr, &comp_len) == K93_BEAM_OK,
                "still tile decode header");
    uint8_t out_px[32u * 24u * 4u];
    size_t out_px_len = 0;
    TEST_ASSERT(k93_beam_tile_decompress(&tdec, comp_ptr, comp_len, out_px, sizeof(out_px), &out_px_len) == K93_BEAM_OK,
                "still tile zlib decompress");
    TEST_ASSERT(out_px_len == raw_len && memcmp(out_px, raw_px, raw_len) == 0, "still tile pixel exact");

    /* Adversarial out-of-bounds tile (x + w > max_fb_width) */
    TEST_ASSERT(k93_beam_tile_decode_header(tbuf, tlen, 80u, 768u, &tdec, &comp_ptr, &comp_len) == K93_BEAM_ERR_BOUNDS,
                "still tile rejects out-of-bounds rect");

    /* Adversarial Zlib zip-bomb tile (compressed payload expands past tile width*height*4) */
    K93BeamStillTile tiny_tile;
    memset(&tiny_tile, 0, sizeof(tiny_tile));
    tiny_tile.width = 1u;
    tiny_tile.height = 1u;
    tiny_tile.uncompressed_size = 4u;
    tiny_tile.pixel_format = K93_BEAM_PIXFMT_BGRA8888;
    tiny_tile.compression = K93_BEAM_COMP_ZLIB;
    uint8_t tiny_out[16];
    size_t tiny_out_len = 0u;
    /* Feed the 32x24 (3072B) compressed payload into a 1x1 (4B) tile -> MUST hard-abort */
    TEST_ASSERT(k93_beam_tile_decompress(&tiny_tile, comp_ptr, comp_len,
                                         tiny_out, sizeof(tiny_out), &tiny_out_len) == K93_BEAM_ERR_OVERFLOW,
                "still tile zlib decompress hard-aborts zip-bomb expansion");

    /* AUDIO_PCM */
    uint8_t pcm[64];
    for (size_t i = 0; i < sizeof(pcm); i++) pcm[i] = (uint8_t)(i + 1u);
    K93BeamAudioChunk ac;
    memset(&ac, 0, sizeof(ac));
    ac.pts_us = 3000000ull;
    ac.sample_rate = 48000u;
    ac.channels = 2u;
    ac.bits_per_sample = 16u;
    ac.frame_count = 16u;
    ac.pcm_data = pcm;
    ac.pcm_len = sizeof(pcm);
    uint8_t abuf[128];
    size_t alen = 0;
    K93BeamAudioChunk adec;
    TEST_ASSERT(k93_beam_audio_encode(&ac, abuf, sizeof(abuf), &alen) == K93_BEAM_OK &&
                k93_beam_audio_decode(abuf, alen, &adec) == K93_BEAM_OK &&
                adec.sample_rate == 48000u && adec.pcm_len == sizeof(pcm) &&
                memcmp(adec.pcm_data, pcm, sizeof(pcm)) == 0,
                "audio PCM roundtrip");

    /* INPUT (16-byte) + INPUT_ACK + PING/PONG + KEYFRAME_REQ + MODE_CTRL + BYE */
    K93BeamInputEvent in_ev;
    memset(&in_ev, 0, sizeof(in_ev));
    in_ev.kind = K93_BEAM_INPUT_MOUSE_ABS;
    in_ev.action = K93_BEAM_ACTION_DOWN;
    in_ev.buttons = K93_BEAM_BTN_LEFT;
    in_ev.modifiers = K93_BEAM_MOD_CTRL;
    in_ev.x_or_dx = 512;
    in_ev.y_or_dy = 384;
    in_ev.code = 0x41u;
    in_ev.client_ts_ms = 9999u;
    uint8_t in_wire[K93_BEAM_INPUT_PAYLOAD_SIZE];
    K93BeamInputEvent in_dec;
    TEST_ASSERT(k93_beam_input_encode(&in_ev, in_wire) == K93_BEAM_OK &&
                k93_beam_input_decode(in_wire, sizeof(in_wire), &in_dec) == K93_BEAM_OK &&
                in_dec.x_or_dx == 512 && in_dec.y_or_dy == 384 && in_dec.buttons == K93_BEAM_BTN_LEFT,
                "input 16B roundtrip");

    K93BeamPingPong pp = { 100000ull, 100500ull }, pp_dec;
    uint8_t pp_wire[K93_BEAM_PING_PAYLOAD_SIZE];
    TEST_ASSERT(k93_beam_ping_encode(&pp, pp_wire) == K93_BEAM_OK &&
                k93_beam_ping_decode(pp_wire, sizeof(pp_wire), &pp_dec) == K93_BEAM_OK &&
                k93_beam_rtt_us(pp_dec.client_ts_us, 102500ull) == 2500ull,
                "ping/pong & RTT math");

    K93BeamKeyframeReq kf = { K93_BEAM_KF_PKT_LOSS, 55u }, kf_dec;
    uint8_t kf_wire[K93_BEAM_KEYFRAME_REQ_SIZE];
    TEST_ASSERT(k93_beam_keyframe_req_encode(&kf, kf_wire) == K93_BEAM_OK &&
                k93_beam_keyframe_req_decode(kf_wire, sizeof(kf_wire), &kf_dec) == K93_BEAM_OK &&
                kf_dec.reason == K93_BEAM_KF_PKT_LOSS && kf_dec.last_good_seq == 55u,
                "keyframe_req roundtrip");

    K93BeamModeCtrl mc;
    memset(&mc, 0, sizeof(mc));
    mc.still_444_mode = K93_BEAM_STILL_CTRL_FORCE_NOW;
    mc.target_fps = 60u;
    mc.req_width = 1024u;
    mc.req_height = 768u;
    mc.bitrate_kbps = 10000u;
    uint8_t mc_wire[K93_BEAM_MODE_CTRL_SIZE];
    K93BeamModeCtrl mc_dec;
    TEST_ASSERT(k93_beam_mode_ctrl_encode(&mc, mc_wire) == K93_BEAM_OK &&
                k93_beam_mode_ctrl_decode(mc_wire, sizeof(mc_wire), &mc_dec) == K93_BEAM_OK &&
                mc_dec.still_444_mode == K93_BEAM_STILL_CTRL_FORCE_NOW && mc_dec.bitrate_kbps == 10000u,
                "mode_ctrl roundtrip");

    uint8_t bye_wire[K93_BEAM_BYE_PAYLOAD_SIZE];
    uint32_t bye_reason = 0u;
    TEST_ASSERT(k93_beam_bye_encode(7u, bye_wire) == K93_BEAM_OK &&
                k93_beam_bye_decode(bye_wire, sizeof(bye_wire), &bye_reason) == K93_BEAM_OK &&
                bye_reason == 7u,
                "bye roundtrip");
}

typedef struct FragCollector {
    uint8_t dgrams[32][1500];
    size_t  lens[32];
    size_t  count;
} FragCollector;

static int collect_dgram_cb(const uint8_t *dgram, size_t len, void *ctx) {
    FragCollector *fc = (FragCollector *)ctx;
    if (fc->count >= 32u || len > sizeof(fc->dgrams[0])) return -1;
    memcpy(fc->dgrams[fc->count], dgram, len);
    fc->lens[fc->count] = len;
    fc->count++;
    return 0;
}

static void test_udp_fragment_and_reassembly(void) {
    uint8_t big_payload[4200];
    for (size_t i = 0; i < sizeof(big_payload); i++) {
        big_payload[i] = (uint8_t)((i * 37u + 11u) & 0xFFu);
    }

    K93BeamHeader base;
    memset(&base, 0, sizeof(base));
    base.version = K93_BEAM_PROTO_VERSION;
    base.msg_type = K93_BEAM_MSG_VIDEO_H264;
    base.flags = K93_BEAM_HDR_FLAG_KEYFRAME;
    base.seq = 100u;
    base.session_id = 0x10203040u;

    FragCollector fc;
    memset(&fc, 0, sizeof(fc));
    TEST_ASSERT(k93_beam_fragment_packet(&base, big_payload, sizeof(big_payload),
                                         1000u, collect_dgram_cb, &fc) == K93_BEAM_OK,
                "fragment 4200B payload at 1000B MTU");
    TEST_ASSERT(fc.count >= 5u, "split into multiple fragments");

    K93BeamReassembler reasm;
    TEST_ASSERT(k93_beam_reasm_init(&reasm, 65536u) == K93_BEAM_OK, "reasm init");

    /* Deliver fragments out-of-order (reverse) + duplicate fragment 0 */
    K93BeamHeader out_hdr;
    const uint8_t *out_pay = NULL;
    size_t out_len = 0;
    bool gap = false;
    int completed = 0;

    for (size_t i = fc.count; i > 0; i--) {
        int rc = k93_beam_reasm_push(&reasm, fc.dgrams[i - 1u], fc.lens[i - 1u],
                                     &out_hdr, &out_pay, &out_len, &gap);
        if (i > 1u) {
            TEST_ASSERT(rc == 0, "intermediate out-of-order fragment buffered");
        } else {
            completed = rc;
        }
        if (i == fc.count) {
            /* Duplicate the first delivered fragment */
            int dup_rc = k93_beam_reasm_push(&reasm, fc.dgrams[i - 1u], fc.lens[i - 1u],
                                             &out_hdr, &out_pay, &out_len, &gap);
            TEST_ASSERT(dup_rc == 0, "duplicate fragment ignored cleanly");
        }
    }

    TEST_ASSERT(completed == 1, "out-of-order reassembly completed");
    TEST_ASSERT(out_len == sizeof(big_payload) && memcmp(out_pay, big_payload, sizeof(big_payload)) == 0,
                "reassembled payload bit-exact");

    /* Adversarial truncated fragment */
    TEST_ASSERT(k93_beam_reasm_push(&reasm, fc.dgrams[0], 10u, &out_hdr, &out_pay, &out_len, &gap) < 0,
                "reasm rejects truncated datagram");

    k93_beam_reasm_free(&reasm);
}

/* =========================================================================
 * Live 127.0.0.1 TCP Loopback Mock K93Beam Server Round-Trip
 * ========================================================================= */

typedef struct MockBeamServer {
    int  listen_fd;
    char token[64];
    int  saw_input;
    int  saw_ping;
    int  saw_keyframe_req;
    int  saw_mode_ctrl;
    int  saw_bye;
    int  handshake_ok;
} MockBeamServer;

static void *mock_beam_server_thread(void *arg) {
    MockBeamServer *srv = (MockBeamServer *)arg;
    int cfd = accept(srv->listen_fd, NULL, NULL);
    if (cfd < 0) return NULL;

    K93TLSStream *stream = NULL;
    if (k93_stream_attach_fd(cfd, true, 3000u, &stream) != K93_STREAM_OK || !stream) {
        close(cfd);
        return NULL;
    }

    K93BeamHeader hdr;
    uint8_t buf[4096];
    size_t pay_len = 0;

    /* 1. Read & verify HELLO */
    if (k93_beam_stream_read_packet(stream, &hdr, buf, sizeof(buf), &pay_len) != K93_BEAM_OK ||
        hdr.msg_type != K93_BEAM_MSG_HELLO) {
        k93_stream_close(stream);
        return NULL;
    }
    K93BeamHello hello;
    if (k93_beam_hello_verify(buf, pay_len, srv->token, strlen(srv->token)) != K93_BEAM_OK ||
        k93_beam_hello_decode(buf, pay_len, &hello) != K93_BEAM_OK) {
        k93_stream_close(stream);
        return NULL;
    }
    srv->handshake_ok = 1;

    /* 2. Send signed WELCOME */
    K93BeamWelcome wel;
    memset(&wel, 0, sizeof(wel));
    wel.status = K93_BEAM_WELCOME_OK;
    wel.fps = hello.fps;
    wel.idle_fps = hello.idle_fps;
    wel.width = hello.width;
    wel.height = hello.height;
    wel.cap_flags = K93_BEAM_CAP_H264_ANNEXB | K93_BEAM_CAP_STILL_444 |
                    K93_BEAM_CAP_AUDIO_PCM | K93_BEAM_CAP_ADAPTIVE_IDLE | K93_BEAM_CAP_INPUT_ACK;
    wel.still_delay_ms = 250u;
    wel.bitrate_kbps = hello.bitrate_kbps;
    wel.session_id = 0x55AA1234u;
    wel.max_tile_dim = 1024u;
    for (size_t i = 0; i < K93_BEAM_NONCE_LEN; i++) wel.server_nonce[i] = (uint8_t)(i + 1u);

    uint8_t wwire[K93_BEAM_WELCOME_PAYLOAD_SIZE];
    k93_beam_welcome_encode(&wel, hello.client_nonce, srv->token, strlen(srv->token), wwire);

    K93BeamHeader whdr;
    memset(&whdr, 0, sizeof(whdr));
    whdr.version = K93_BEAM_PROTO_VERSION;
    whdr.msg_type = K93_BEAM_MSG_WELCOME;
    whdr.seq = 1u;
    whdr.session_id = wel.session_id;
    k93_beam_stream_write_packet(stream, &whdr, wwire, sizeof(wwire));

    /* 3. Push VIDEO_H264 keyframe */
    const uint8_t annexb[] = {
        0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0xC0, 0x1F,
        0x00, 0x00, 0x00, 0x01, 0x68, 0xCE, 0x3C, 0x80,
        0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84, 0x01
    };
    K93BeamVideoFrame vf;
    memset(&vf, 0, sizeof(vf));
    vf.pts_us = 10000ull;
    vf.frame_id = 1u;
    vf.width = 1024u;
    vf.height = 768u;
    vf.flags = K93_BEAM_HDR_FLAG_KEYFRAME | K93_BEAM_HDR_FLAG_SPS_PPS;
    vf.nal_data = annexb;
    vf.nal_len = sizeof(annexb);
    size_t vlen = 0;
    k93_beam_video_encode(&vf, buf, sizeof(buf), &vlen);
    K93BeamHeader vhdr;
    memset(&vhdr, 0, sizeof(vhdr));
    vhdr.version = K93_BEAM_PROTO_VERSION;
    vhdr.msg_type = K93_BEAM_MSG_VIDEO_H264;
    vhdr.flags = vf.flags;
    vhdr.seq = 2u;
    vhdr.session_id = wel.session_id;
    k93_beam_stream_write_packet(stream, &vhdr, buf, vlen);

    /* 4. Push Zlib STILL_444_TILE (16x16 BGRA) */
    uint8_t px[16u * 16u * 4u];
    for (size_t i = 0; i < sizeof(px); i++) px[i] = (uint8_t)(i & 0xFFu);
    K93BeamStillTile st;
    memset(&st, 0, sizeof(st));
    st.pts_us = 260000ull;
    st.x = 16u; st.y = 32u; st.width = 16u; st.height = 16u;
    st.uncompressed_size = (uint32_t)sizeof(px);
    st.pixel_format = K93_BEAM_PIXFMT_BGRA8888;
    st.compression = K93_BEAM_COMP_ZLIB;
    st.tile_flags = K93_BEAM_TILE_FLAG_FINAL;
    size_t tlen = 0;
    k93_beam_tile_encode(&st, px, sizeof(px), true, 6, buf, sizeof(buf), &tlen);
    K93BeamHeader thdr;
    memset(&thdr, 0, sizeof(thdr));
    thdr.version = K93_BEAM_PROTO_VERSION;
    thdr.msg_type = K93_BEAM_MSG_STILL_444;
    thdr.flags = K93_BEAM_HDR_FLAG_ZLIB;
    thdr.seq = 3u;
    thdr.session_id = wel.session_id;
    k93_beam_stream_write_packet(stream, &thdr, buf, tlen);

    /* 5. Serve client INPUT / PING / KEYFRAME_REQ / MODE_CTRL until BYE */
    for (int iter = 0; iter < 16; iter++) {
        if (k93_beam_stream_read_packet(stream, &hdr, buf, sizeof(buf), &pay_len) != K93_BEAM_OK) {
            break;
        }
        if (hdr.msg_type == K93_BEAM_MSG_INPUT) {
            K93BeamInputEvent ev;
            if (k93_beam_input_decode(buf, pay_len, &ev) == K93_BEAM_OK) {
                srv->saw_input = 1;
                K93BeamInputAck ack = { hdr.seq, ev.client_ts_ms, 0u };
                uint8_t awire[K93_BEAM_INPUT_ACK_PAYLOAD_SIZE];
                k93_beam_input_ack_encode(&ack, awire);
                K93BeamHeader ahdr;
                memset(&ahdr, 0, sizeof(ahdr));
                ahdr.version = K93_BEAM_PROTO_VERSION;
                ahdr.msg_type = K93_BEAM_MSG_INPUT_ACK;
                ahdr.seq = 10u + (uint32_t)iter;
                ahdr.session_id = wel.session_id;
                k93_beam_stream_write_packet(stream, &ahdr, awire, sizeof(awire));
            }
        } else if (hdr.msg_type == K93_BEAM_MSG_PING) {
            K93BeamPingPong pp;
            if (k93_beam_ping_decode(buf, pay_len, &pp) == K93_BEAM_OK) {
                srv->saw_ping = 1;
                pp.server_ts_us = k93_beam_now_us();
                uint8_t pwire[K93_BEAM_PING_PAYLOAD_SIZE];
                k93_beam_ping_encode(&pp, pwire);
                K93BeamHeader phdr;
                memset(&phdr, 0, sizeof(phdr));
                phdr.version = K93_BEAM_PROTO_VERSION;
                phdr.msg_type = K93_BEAM_MSG_PONG;
                phdr.seq = 20u + (uint32_t)iter;
                phdr.session_id = wel.session_id;
                k93_beam_stream_write_packet(stream, &phdr, pwire, sizeof(pwire));
            }
        } else if (hdr.msg_type == K93_BEAM_MSG_KEYFRAME_REQ) {
            srv->saw_keyframe_req = 1;
        } else if (hdr.msg_type == K93_BEAM_MSG_MODE_CTRL) {
            srv->saw_mode_ctrl = 1;
        } else if (hdr.msg_type == K93_BEAM_MSG_BYE) {
            srv->saw_bye = 1;
            break;
        }
    }

    k93_stream_close(stream);
    return NULL;
}

static void test_beam_loopback_roundtrip(void) {
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    TEST_ASSERT(lfd >= 0, "create loopback TCP socket");
    if (lfd < 0) return;

    int yes = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;

    TEST_ASSERT(bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) == 0, "bind 127.0.0.1 ephemeral");
    TEST_ASSERT(listen(lfd, 2) == 0, "listen 127.0.0.1");
    socklen_t alen = sizeof(addr);
    getsockname(lfd, (struct sockaddr *)&addr, &alen);
    uint16_t port = ntohs(addr.sin_port);

    MockBeamServer srv;
    memset(&srv, 0, sizeof(srv));
    srv.listen_fd = lfd;
    snprintf(srv.token, sizeof(srv.token), "%s", "beam-loopback-secret");

    pthread_t th;
    TEST_ASSERT(pthread_create(&th, NULL, mock_beam_server_thread, &srv) == 0, "start mock beam server");

    K93BeamClientConfig cfg;
    k93_beam_client_config_init(&cfg);
    cfg.use_tls = false;
    cfg.use_udp_video = false;
    cfg.enable_still_444 = true;
    cfg.request_input_ack = true;
    cfg.timeout_ms = 3000u;
    cfg.auth_token = srv.token;
    cfg.auth_token_len = strlen(srv.token);

    K93BeamClient *cli = k93_beam_client_create(&cfg);
    TEST_ASSERT(cli != NULL, "beam client created");

    int conn_rc = k93_beam_client_connect(cli, "127.0.0.1", port);
    TEST_ASSERT(conn_rc == K93_BEAM_OK && k93_beam_client_is_connected(cli), "loopback HELLO/WELCOME connected");

    K93BeamWelcome wel;
    k93_beam_client_get_welcome(cli, &wel);
    TEST_ASSERT(wel.session_id == 0x55AA1234u && wel.width == 1024u && wel.height == 768u, "welcome session verified");

    /* Receive VIDEO_H264 + STILL_444_TILE */
    K93BeamPacketView pkt;
    TEST_ASSERT(k93_beam_client_poll(cli, 2000u, &pkt) == 1 &&
                pkt.header.msg_type == K93_BEAM_MSG_VIDEO_H264 &&
                pkt.body.video.nal_len == 24u,
                "loopback received VIDEO_H264 keyframe");

    TEST_ASSERT(k93_beam_client_poll(cli, 2000u, &pkt) == 1 &&
                pkt.header.msg_type == K93_BEAM_MSG_STILL_444 &&
                pkt.body.tile.info.width == 16u && pkt.body.tile.info.height == 16u &&
                pkt.body.tile.pixel_len == 16u * 16u * 4u,
                "loopback received & decompressed Zlib STILL_444_TILE");

    /* Send INPUT -> expect INPUT_ACK */
    K93BeamInputEvent ev;
    memset(&ev, 0, sizeof(ev));
    ev.kind = K93_BEAM_INPUT_MOUSE_ABS;
    ev.x_or_dx = 300;
    ev.y_or_dy = 200;
    ev.client_ts_ms = 1234u;
    TEST_ASSERT(k93_beam_client_send_input(cli, &ev) == K93_BEAM_OK, "send INPUT");
    TEST_ASSERT(k93_beam_client_poll(cli, 2000u, &pkt) == 1 &&
                pkt.header.msg_type == K93_BEAM_MSG_INPUT_ACK &&
                pkt.body.input_ack.echo_ts_ms == 1234u,
                "loopback received INPUT_ACK");

    /* Send PING -> expect PONG and real smoothed_rtt_us measurement */
    uint64_t ping_ts = k93_beam_now_us();
    if (ping_ts > 2000ull) {
        ping_ts -= 2000ull; /* ensure measurable non-zero RTT even on sub-ms loopback */
    }
    TEST_ASSERT(k93_beam_client_send_ping(cli, ping_ts) == K93_BEAM_OK, "send PING");
    TEST_ASSERT(k93_beam_client_poll(cli, 2000u, &pkt) == 1 &&
                pkt.header.msg_type == K93_BEAM_MSG_PONG,
                "loopback received PONG");

    /* Send KEYFRAME_REQ + MODE_CTRL + BYE */
    TEST_ASSERT(k93_beam_client_send_keyframe_req(cli, K93_BEAM_KF_MANUAL) == K93_BEAM_OK, "send KEYFRAME_REQ");
    TEST_ASSERT(k93_beam_client_set_still_444(cli, true, true) == K93_BEAM_OK, "send MODE_CTRL still 4:4:4");

    K93BeamStats stats;
    k93_beam_client_get_stats(cli, &stats);
    TEST_ASSERT(stats.frames_video == 1u && stats.frames_still_tiles == 1u && stats.smoothed_rtt_us > 0u,
                "beam client stats & smoothed RTT accurate");

    k93_beam_client_disconnect(cli, 0u);
    k93_beam_client_destroy(cli);

    pthread_join(th, NULL);
    close(lfd);

    TEST_ASSERT(srv.handshake_ok == 1 && srv.saw_input == 1 && srv.saw_ping == 1 &&
                srv.saw_keyframe_req == 1 && srv.saw_mode_ctrl == 1 && srv.saw_bye == 1,
                "server verified complete loopback session lifecycle");
}

static void test_beam_client_interrupt_unblocks_connect_and_poll(void) {
    K93BeamClientConfig cfg;
    k93_beam_client_config_init(&cfg);
    K93BeamClient *cli = k93_beam_client_create(&cfg);
    TEST_ASSERT(cli != NULL, "interrupt test beam client created");
    k93_beam_client_interrupt(cli);
    TEST_ASSERT(k93_beam_client_connect(cli, "127.0.0.1", 49300u) == K93_BEAM_ERR_CLOSED,
                "k93_beam_client_interrupt causes subsequent connect to abort immediately");
    K93BeamPacketView pkt;
    TEST_ASSERT(k93_beam_client_poll(cli, 1000u, &pkt) == K93_BEAM_ERR_CLOSED,
                "k93_beam_client_interrupt causes subsequent poll to return CLOSED immediately");
    k93_beam_client_destroy(cli);
}

static void *mock_beam_tls_alert_thread(void *arg) {
    int lfd = *(int *)arg;
    int cfd = accept(lfd, NULL, NULL);
    if (cfd < 0) return NULL;
    uint8_t sink[128];
    (void)recv(cfd, sink, sizeof(sink), 0);
    /* TLS 1.2 fatal unexpected_message Alert record (0x15 0x03 0x03 0x00 0x02 0x02 0x0A) */
    static const uint8_t kTlsAlert[7] = { 0x15u, 0x03u, 0x03u, 0x00u, 0x02u, 0x02u, 0x0Au };
    (void)send(cfd, kTlsAlert, sizeof(kTlsAlert), 0);
    close(cfd);
    return NULL;
}

static void test_beam_v130_diagnostics_tls_detect_and_trim(void) {
    /* TLS record signature detector */
    const uint8_t tls_alert[5] = { 0x15u, 0x03u, 0x03u, 0x00u, 0x02u };
    const uint8_t tls_hello[5] = { 0x16u, 0x03u, 0x01u, 0x00u, 0x80u };
    const uint8_t beam_magic[6] = { 'K', '9', '3', 'B', 'M', '1' };
    TEST_ASSERT(k93_beam_bytes_look_like_tls_record(tls_alert, sizeof(tls_alert)) == true,
                "detects TLS alert record header");
    TEST_ASSERT(k93_beam_bytes_look_like_tls_record(tls_hello, sizeof(tls_hello)) == true,
                "detects TLS handshake record header");
    TEST_ASSERT(k93_beam_bytes_look_like_tls_record(beam_magic, sizeof(beam_magic)) == false,
                "does not misclassify K93BM1 magic as TLS record");

    /* Plaintext client connecting to TLS-only server detects K93_BEAM_ERR_SERVER_NEEDS_TLS */
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    TEST_ASSERT(lfd >= 0, "create TLS-alert mock listener");
    if (lfd >= 0) {
        int yes = 1;
        setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        if (bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) == 0 && listen(lfd, 2) == 0) {
            socklen_t alen = sizeof(addr);
            getsockname(lfd, (struct sockaddr *)&addr, &alen);
            uint16_t port = ntohs(addr.sin_port);
            pthread_t th;
            pthread_create(&th, NULL, mock_beam_tls_alert_thread, &lfd);

            K93BeamClientConfig cfg;
            k93_beam_client_config_init(&cfg);
            cfg.use_tls = false;
            cfg.timeout_ms = 2000u;
            K93BeamClient *cli = k93_beam_client_create(&cfg);
            TEST_ASSERT(cli != NULL, "beam client created for TLS-alert check");
            int rc = k93_beam_client_connect(cli, "127.0.0.1", port);
            K93BeamConnectDiagnostics diag;
            k93_beam_client_get_diagnostics(cli, &diag);
            TEST_ASSERT(rc == K93_BEAM_ERR_SERVER_NEEDS_TLS && diag.server_requires_tls == true,
                        "plaintext client detects TLS-only server via K93_BEAM_ERR_SERVER_NEEDS_TLS");
            k93_beam_client_trim_buffers(cli);
            k93_beam_client_destroy(cli);
            pthread_join(th, NULL);
        }
        close(lfd);
    }
}

int main(void) {
    test_header_and_adversarial();
    test_hello_welcome_hmac_auth();
    test_video_tile_audio_input_codecs();
    test_udp_fragment_and_reassembly();
    test_beam_loopback_roundtrip();
    test_beam_client_interrupt_unblocks_connect_and_poll();
    test_beam_v130_diagnostics_tls_detect_and_trim();

    printf("test_beam: passed=%d failed=%d\n", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
