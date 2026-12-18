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

#include "backends/rdp/K93RDPCore.h"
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

static void put_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)(v >> 8);
}

static void put_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void test_crypto_overflow_and_ntlm_credssp(void) {
    /* 32-bit safe overflow guards */
    size_t out = 0;
    TEST_ASSERT(k93_rdp_mul_size(1024u, 768u, &out) && out == 786432u, "mul_size normal");
    TEST_ASSERT(!k93_rdp_mul_size(SIZE_MAX, 2u, &out), "mul_size catches overflow");
    TEST_ASSERT(!k93_rdp_add_size(SIZE_MAX, 1u, &out), "add_size catches overflow");

    /* RFC 1320 MD4 test vectors */
    uint8_t d16[16];
    char hex[33];
    k93_rdp_md4("", 0u, d16);
    k93_hex_encode(d16, 16u, hex, sizeof(hex));
    TEST_ASSERT(strcmp(hex, "31d6cfe0d16ae931b73c59d7e0c089c0") == 0, "MD4 empty vector");

    k93_rdp_md4("abc", 3u, d16);
    k93_hex_encode(d16, 16u, hex, sizeof(hex));
    TEST_ASSERT(strcmp(hex, "a448017aaf21d8525fc10ae87aa6729d") == 0, "MD4 'abc' vector");

    /* RFC 2104 HMAC-MD5 vector */
    k93_rdp_hmac_md5("Jefe", 4u, "what do ya want for nothing?", 28u, d16);
    k93_hex_encode(d16, 16u, hex, sizeof(hex));
    TEST_ASSERT(strcmp(hex, "750c783e6ab0b503eaa86e310a5db738") == 0, "HMAC-MD5 RFC 2104 vector");

    /* RC4 roundtrip */
    K93RDPRC4State rc4a, rc4b;
    const uint8_t rkey[5] = { 'K','9','3','R','C' };
    uint8_t rpt[16] = "Hello IronRDP!!", rct[16], rdec[16];
    k93_rdp_rc4_init(&rc4a, rkey, sizeof(rkey));
    k93_rdp_rc4_init(&rc4b, rkey, sizeof(rkey));
    k93_rdp_rc4_crypt(&rc4a, rpt, rct, sizeof(rpt));
    k93_rdp_rc4_crypt(&rc4b, rct, rdec, sizeof(rct));
    TEST_ASSERT(memcmp(rpt, rdec, sizeof(rpt)) == 0, "RC4 encrypt/decrypt roundtrip");

    /* UTF-8 -> UTF-16LE with uppercase folding */
    uint8_t u16[32];
    size_t u16_len = 0;
    TEST_ASSERT(k93_rdp_utf8_to_utf16le("k93", 3u, true, u16, sizeof(u16), &u16_len) == K93_RDP_OK &&
                u16_len == 6u && u16[0] == 'K' && u16[1] == 0 && u16[2] == '9',
                "UTF-8 to UTF-16LE uppercase");

    /* NTLMv2 Negotiate -> Challenge -> Authenticate + Seal */
    K93RDPNTLMContext nctx;
    k93_rdp_ntlm_ctx_init(&nctx);
    uint8_t nego[128];
    size_t nego_len = 0;
    TEST_ASSERT(k93_rdp_ntlm_build_negotiate(&nctx, nego, sizeof(nego), &nego_len) == K93_RDP_OK &&
                nego_len >= 32u && memcmp(nego, "NTLMSSP\0", 8u) == 0,
                "NTLM Negotiate Type 1 built");

    /* Build synthetic Type 2 Challenge with minimal TargetInfo (MsvAvEOL) */
    uint8_t chal_msg[64];
    memset(chal_msg, 0, sizeof(chal_msg));
    memcpy(chal_msg, "NTLMSSP\0", 8u);
    put_le32(chal_msg + 8, 2u); /* Type 2 */
    put_le32(chal_msg + 20, 0x00088205u | 0x40000000u | 0x20000000u | 0x00800000u); /* NTLM2 + 128 + KeyExch + TargetInfo */
    for (int i = 0; i < 8; i++) chal_msg[24 + i] = (uint8_t)(0x11u + i);
    /* TargetInfo security buffer: len=4, max=4, offset=56 */
    put_le16(chal_msg + 40, 4u);
    put_le16(chal_msg + 42, 4u);
    put_le32(chal_msg + 44, 56u);

    K93RDPNTLMChallenge chal;
    TEST_ASSERT(k93_rdp_ntlm_parse_challenge(&nctx, chal_msg, 60u, &chal) == K93_RDP_OK &&
                chal.server_challenge[0] == 0x11u, "NTLM Challenge Type 2 parsed");

    uint8_t auth_msg[512];
    size_t auth_len = 0;
    const uint8_t cchal[8] = { 1,2,3,4,5,6,7,8 };
    const uint8_t exp_key[16] = { 9,8,7,6,5,4,3,2,1,0,1,2,3,4,5,6 };
    TEST_ASSERT(k93_rdp_ntlm_build_authenticate(&nctx, &chal, "WORKGROUP", "user", "pass", "IPAD2",
                                                cchal, exp_key, auth_msg, sizeof(auth_msg), &auth_len) == K93_RDP_OK &&
                auth_len >= 88u && memcmp(auth_msg, "NTLMSSP\0", 8u) == 0,
                "NTLM Authenticate Type 3 built");

    /* CredSSP TSRequest & TSCredentials DER roundtrip */
    uint8_t creds_der[256];
    size_t creds_len = 0;
    TEST_ASSERT(k93_rdp_credssp_build_ts_credentials("WORKGROUP", "user", "pass",
                                                     creds_der, sizeof(creds_der), &creds_len) == K93_RDP_OK &&
                creds_len > 16u && creds_der[0] == 0x30u,
                "CredSSP TSCredentials DER built");

    uint8_t sealed[300];
    size_t sealed_len = 0;
    TEST_ASSERT(k93_rdp_ntlm_seal(&nctx, creds_der, creds_len, sealed, sizeof(sealed), &sealed_len) == K93_RDP_OK &&
                sealed_len == creds_len + 16u, "NTLM seal produces 16B signature + ciphertext");

    K93RDPCredSSPRequest creq, cdec;
    memset(&creq, 0, sizeof(creq));
    creq.version = 6u;
    creq.nego_token = nego;
    creq.nego_token_len = nego_len;
    uint8_t ts_der[512];
    size_t ts_len = 0;
    TEST_ASSERT(k93_rdp_credssp_build_ts_request(&creq, ts_der, sizeof(ts_der), &ts_len) == K93_RDP_OK &&
                k93_rdp_credssp_parse_ts_request(ts_der, ts_len, &cdec) == K93_RDP_OK &&
                cdec.version == 6u && cdec.nego_token_len == nego_len,
                "CredSSP TSRequest DER roundtrip");

    /* Adversarial truncated DER */
    TEST_ASSERT(k93_rdp_credssp_parse_ts_request(ts_der, 4u, &cdec) != K93_RDP_OK,
                "CredSSP rejects truncated DER");

    /* Adversarial oversized CredSSP TSRequest field length (32-bit overflow guard) */
    K93RDPCredSSPRequest ov_req;
    memset(&ov_req, 0, sizeof(ov_req));
    ov_req.version = 6u;
    ov_req.nego_token = nego;
    ov_req.nego_token_len = K93_RDP_MAX_DYNVC_PDU + 1u;
    TEST_ASSERT(k93_rdp_credssp_build_ts_request(&ov_req, ts_der, sizeof(ts_der), &ts_len) == K93_RDP_ERR_OVERFLOW,
                "CredSSP rejects oversized nego_token_len before size addition");

    uint8_t pkh1[32], pkh2[32], nonce32[32];
    memset(nonce32, 0xAB, sizeof(nonce32));
    TEST_ASSERT(k93_rdp_credssp_compute_pubkey_hash((const uint8_t *)"PUBKEY", 6u, nonce32, true, pkh1) == K93_RDP_OK &&
                k93_rdp_credssp_compute_pubkey_hash((const uint8_t *)"PUBKEY", 6u, nonce32, false, pkh2) == K93_RDP_OK &&
                memcmp(pkh1, pkh2, 32u) != 0,
                "CredSSP pubKeyAuth hashes distinct client vs server");

    k93_rdp_ntlm_ctx_clear(&nctx);
}

static void test_tpkt_x224_mcs_rdpgfx_and_rle(void) {
    /* TPKT roundtrip + adversarial truncated/bad version */
    uint8_t tpkt[64];
    size_t tlen = 0;
    const uint8_t msg[5] = { 1, 2, 3, 4, 5 };
    TEST_ASSERT(k93_rdp_tpkt_encode(msg, sizeof(msg), tpkt, sizeof(tpkt), &tlen) == K93_RDP_OK && tlen == 9u,
                "TPKT encode");
    const uint8_t *pp = NULL;
    size_t pplen = 0, tot = 0;
    TEST_ASSERT(k93_rdp_tpkt_parse(tpkt, tlen, &pp, &pplen, &tot) == K93_RDP_OK && pplen == 5u && tot == 9u,
                "TPKT parse");
    TEST_ASSERT(k93_rdp_tpkt_parse(tpkt, 3u, &pp, &pplen, &tot) == K93_RDP_ERR_TRUNCATED, "TPKT rejects short header");

    /* X.224 Connection Request + Confirm */
    uint8_t xreq[128];
    size_t xlen = 0;
    TEST_ASSERT(k93_rdp_x224_build_conn_req("k93", K93_RDP_SEC_PROTOCOL_SSL | K93_RDP_SEC_PROTOCOL_HYBRID,
                                            xreq, sizeof(xreq), &xlen) == K93_RDP_OK && xlen > 11u,
                "X.224 ConnReq built");

    /* Build synthetic X.224 Connection Confirm (PROTOCOL_SSL selected) */
    uint8_t xconf[19] = {
        0x03, 0x00, 0x00, 0x13, /* TPKT len=19 */
        0x0E, 0xD0, 0x00, 0x00, 0x12, 0x34, 0x00, /* X.224 CC */
        0x02, 0x00, 0x08, 0x00, /* RDP_NEG_RSP */
        0x01, 0x00, 0x00, 0x00  /* PROTOCOL_SSL */
    };
    K93RDPX224Confirm conf;
    TEST_ASSERT(k93_rdp_x224_parse_conn_confirm(xconf, sizeof(xconf), &conf) == K93_RDP_OK &&
                conf.has_neg_rsp && conf.selected_protocol == K93_RDP_SEC_PROTOCOL_SSL,
                "X.224 ConnConfirm SSL parsed");

    /* Adversarial Negotiation Failure */
    xconf[11] = 0x03u; /* RDP_NEG_FAILURE */
    xconf[15] = K93_RDP_NEG_ERR_HYBRID_REQUIRED;
    TEST_ASSERT(k93_rdp_x224_parse_conn_confirm(xconf, sizeof(xconf), &conf) == K93_RDP_ERR_NEG_FAILURE &&
                conf.is_failure && conf.failure_code == K93_RDP_NEG_ERR_HYBRID_REQUIRED,
                "X.224 detects RDP_NEG_FAILURE");

    /* Anti-downgrade validation regression checks */
    K93RDPX224Confirm c_ok = { true, false, 0u, K93_RDP_SEC_PROTOCOL_SSL, 0u };
    K93RDPX224Confirm c_downgrade = { true, false, 0u, K93_RDP_SEC_PROTOCOL_RDP, 0u };
    K93RDPX224Confirm c_unreq = { true, false, 0u, K93_RDP_SEC_PROTOCOL_HYBRID, 0u };
    K93RDPX224Confirm c_multibit = { true, false, 0u, K93_RDP_SEC_PROTOCOL_SSL | K93_RDP_SEC_PROTOCOL_HYBRID, 0u };
    K93RDPX224Confirm c_no_rsp = { false, false, 0u, K93_RDP_SEC_PROTOCOL_SSL, 0u };
    TEST_ASSERT(k93_rdp_validate_selected_protocol(K93_RDP_SEC_PROTOCOL_SSL | K93_RDP_SEC_PROTOCOL_HYBRID, &c_ok) == K93_RDP_OK,
                "TLS negotiation accepts requested SSL");
    TEST_ASSERT(k93_rdp_validate_selected_protocol(K93_RDP_SEC_PROTOCOL_SSL | K93_RDP_SEC_PROTOCOL_HYBRID, &c_downgrade) == K93_RDP_ERR_TLS,
                "TLS negotiation rejects silent downgrade to PROTOCOL_RDP");
    TEST_ASSERT(k93_rdp_validate_selected_protocol(K93_RDP_SEC_PROTOCOL_SSL, &c_unreq) == K93_RDP_ERR_TLS,
                "TLS negotiation rejects unrequested protocol bit");
    TEST_ASSERT(k93_rdp_validate_selected_protocol(K93_RDP_SEC_PROTOCOL_SSL | K93_RDP_SEC_PROTOCOL_HYBRID, &c_multibit) == K93_RDP_ERR_TLS,
                "TLS negotiation rejects multi-bit selected_protocol");
    TEST_ASSERT(k93_rdp_validate_selected_protocol(K93_RDP_SEC_PROTOCOL_SSL, &c_no_rsp) == K93_RDP_ERR_TLS,
                "TLS negotiation rejects missing RDP_NEG_RSP");

    /* ZGFX multipart 0xE1 strict uncomp_size enforcement regression check */
    uint8_t zgfx_bad[32];
    size_t zp = 0u;
    zgfx_bad[zp++] = 0xE1u;            /* multipart descriptor */
    put_le16(zgfx_bad + zp, 1u); zp += 2u; /* seg_count = 1 */
    put_le32(zgfx_bad + zp, 2u); zp += 4u; /* declared uncomp_size = 2 */
    put_le32(zgfx_bad + zp, 5u); zp += 4u; /* seg_size = 5 (1 flag + 4 uncompressed bytes > 2!) */
    zgfx_bad[zp++] = 0x00u;            /* uncompressed segment flag */
    zgfx_bad[zp++] = 'A'; zgfx_bad[zp++] = 'B'; zgfx_bad[zp++] = 'C'; zgfx_bad[zp++] = 'D';
    uint8_t zout[64];
    size_t zout_len = 0u;
    TEST_ASSERT(k93_rdp_zgfx_decompress(zgfx_bad, zp, zout, sizeof(zout), &zout_len) != K93_RDP_OK,
                "ZGFX 0xE1 rejects segment expanding past declared uncomp_size");
    /* Valid exact-size 0xE1 multipart passes */
    put_le32(zgfx_bad + 3u, 4u); /* declared uncomp_size = 4 */
    TEST_ASSERT(k93_rdp_zgfx_decompress(zgfx_bad, zp, zout, sizeof(zout), &zout_len) == K93_RDP_OK &&
                zout_len == 4u && memcmp(zout, "ABCD", 4u) == 0,
                "ZGFX 0xE1 exact uncomp_size succeeds");

    /* RDPGFX CapsAdvertise MUST advertise AVC420 and NEVER AVC444 */
    uint8_t gcaps[128];
    size_t gclen = 0;
    TEST_ASSERT(k93_rdp_gfx_build_caps_advertise(gcaps, sizeof(gcaps), &gclen) == K93_RDP_OK && gclen >= 24u,
                "RDPGFX CapsAdvertise built");

    /* MS-RDPEDISP MonitorLayout PDU */
    uint8_t disp[64];
    size_t dlen = 0;
    TEST_ASSERT(k93_rdp_disp_build_monitor_layout(1024u, 768u, disp, sizeof(disp), &dlen) == K93_RDP_OK && dlen >= 56u,
                "DISP MonitorLayout 1024x768 built");

    /* Raw 24-bpp bottom-up bitmap -> top-down BGRA8888 */
    uint8_t raw24[2 * 2 * 3] = {
        /* bottom row (y=1): blue, green */
        0xFF, 0x00, 0x00,   0x00, 0xFF, 0x00,
        /* top row (y=0): red, white */
        0x00, 0x00, 0xFF,   0xFF, 0xFF, 0xFF
    };
    uint8_t bgra[2 * 2 * 4];
    TEST_ASSERT(k93_rdp_bitmap_raw_to_bgra(raw24, sizeof(raw24), 2u, 2u, 24u, bgra, sizeof(bgra)) == K93_RDP_OK,
                "raw 24bpp bitmap converted");
    /* Top-left pixel (0,0) should be red: B=0, G=0, R=255, A=255 */
    TEST_ASSERT(bgra[0] == 0x00u && bgra[1] == 0x00u && bgra[2] == 0xFFu && bgra[3] == 0xFFu,
                "bottom-up flip & BGRA channel order exact");

    /* Adversarial truncated raw bitmap */
    TEST_ASSERT(k93_rdp_bitmap_raw_to_bgra(raw24, 4u, 2u, 2u, 24u, bgra, sizeof(bgra)) != K93_RDP_OK,
                "raw bitmap rejects truncated source");

    /* Interleaved RLE 24bpp solid color fill (4x2 = 8 pixels: opcode 0x68 = REGULAR_COLOR_RUN len=8) */
    uint8_t rle_in[4] = { 0x68u, 0x10u, 0x20u, 0x30u };
    uint8_t rle_out[4 * 2 * 4];
    TEST_ASSERT(k93_rdp_rle_decompress_bgra(rle_in, sizeof(rle_in), 4u, 2u, 24u, false, rle_out, sizeof(rle_out)) == K93_RDP_OK &&
                rle_out[0] == 0x10u && rle_out[1] == 0x20u && rle_out[2] == 0x30u && rle_out[3] == 0xFFu,
                "RLE 24bpp color run decompressed");

    /* Adversarial RLE overflow / truncated */
    uint8_t bad_rle[2] = { 0x68u, 0x10u };
    TEST_ASSERT(k93_rdp_rle_decompress_bgra(bad_rle, sizeof(bad_rle), 4u, 2u, 24u, false, rle_out, sizeof(rle_out)) != K93_RDP_OK,
                "RLE rejects truncated color run");

    /* Fast-Path Input unified K93DeskInputEvent (mouse, key, Ctrl+Alt+Del) */
    uint8_t fp_in[256];
    size_t fp_len = 0;
    K93DeskInputEvent ev;
    memset(&ev, 0, sizeof(ev));
    ev.kind = K93_DESK_INPUT_SPECIAL_COMBO;
    ev.combo = K93_DESK_COMBO_CTRL_ALT_DEL;
    TEST_ASSERT(k93_rdp_encode_input_event(&ev, 100u, 100u, 1024u, 768u, fp_in, sizeof(fp_in), &fp_len) == K93_RDP_OK &&
                fp_len > 8u, "Fast-Path Input encodes Ctrl+Alt+Del");

    /* AVC420 stream parser + explicit AVC444 rejection in RDPGFX */
    uint8_t avc420_stream[64];
    /* numRegions=1 (4B LE), 1 rect (8B: 0,0,1024,768), 1 quantQuality (2B), Annex-B IDR */
    put_le32(avc420_stream + 0, 1u);
    put_le16(avc420_stream + 4, 0u);
    put_le16(avc420_stream + 6, 0u);
    put_le16(avc420_stream + 8, 1024u);
    put_le16(avc420_stream + 10, 768u);
    avc420_stream[12] = 22u;
    avc420_stream[13] = 100u;
    const uint8_t idr[12] = { 0x00,0x00,0x00,0x01, 0x67,0x42,0xC0,0x1F, 0x00,0x00,0x01, 0x65 };
    memcpy(avc420_stream + 14, idr, sizeof(idr));

    const uint8_t *h264 = NULL;
    size_t h264_len = 0;
    uint32_t rcnt = 0;
    TEST_ASSERT(k93_rdp_gfx_parse_avc420_stream(avc420_stream, 14u + sizeof(idr), &h264, &h264_len, &rcnt) == K93_RDP_OK &&
                rcnt == 1u && h264_len == sizeof(idr) && memcmp(h264, idr, sizeof(idr)) == 0,
                "AVC420 stream extracts zero-copy Annex-B H.264");
}

/* =========================================================================
 * Live 127.0.0.1 TCP Loopback Mock RDP Server Round-Trip
 * ========================================================================= */

typedef struct MockRDPServer {
    int listen_fd;
    int handshake_ok;
    int saw_fastpath_input;
    int saw_disp_resize;
} MockRDPServer;

static int read_exact_fd(int fd, uint8_t *buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        ssize_t n = recv(fd, buf + got, len - got, 0);
        if (n <= 0) return -1;
        got += (size_t)n;
    }
    return 0;
}

static int read_tpkt_or_fp(int fd, uint8_t *buf, size_t cap, size_t *out_len) {
    if (read_exact_fd(fd, buf, 2u) != 0) return -1;
    if (buf[0] == 0x03u) {
        if (read_exact_fd(fd, buf + 2, 2u) != 0) return -1;
        uint16_t len = (uint16_t)(((uint16_t)buf[2] << 8) | buf[3]);
        if (len < 4u || len > cap) return -1;
        if (len > 4u && read_exact_fd(fd, buf + 4, (size_t)(len - 4u)) != 0) return -1;
        *out_len = len;
        return 0;
    }
    /* Fast-Path Input PDU */
    size_t len = 0;
    size_t hdr = 2u;
    if (buf[1] & 0x80u) {
        if (read_exact_fd(fd, buf + 2, 1u) != 0) return -1;
        len = (((size_t)(buf[1] & 0x7Fu)) << 8) | buf[2];
        hdr = 3u;
    } else {
        len = buf[1];
    }
    if (len < hdr || len > cap) return -1;
    if (len > hdr && read_exact_fd(fd, buf + hdr, len - hdr) != 0) return -1;
    *out_len = len;
    return 0;
}

static void send_x224_mcs_ind(int fd, uint16_t channel_id, const uint8_t *data, size_t dlen) {
    uint8_t pkt[2048];
    size_t pos = 0;
    size_t per_len_sz = (dlen < 0x80u) ? 1u : 2u;
    size_t total = 7u + 6u + per_len_sz + dlen;
    pkt[pos++] = 0x03u; pkt[pos++] = 0x00u;
    pkt[pos++] = (uint8_t)(total >> 8); pkt[pos++] = (uint8_t)(total & 0xFFu);
    pkt[pos++] = 0x02u; pkt[pos++] = 0xF0u; pkt[pos++] = 0x80u;
    pkt[pos++] = 0x68u; /* SendDataIndication */
    pkt[pos++] = 0x00u; pkt[pos++] = 0x01u; /* initiator rel */
    pkt[pos++] = (uint8_t)(channel_id >> 8); pkt[pos++] = (uint8_t)(channel_id & 0xFFu);
    pkt[pos++] = 0x70u;
    if (dlen < 0x80u) {
        pkt[pos++] = (uint8_t)dlen;
    } else {
        pkt[pos++] = (uint8_t)(0x80u | (dlen >> 8));
        pkt[pos++] = (uint8_t)(dlen & 0xFFu);
    }
    memcpy(pkt + pos, data, dlen);
    pos += dlen;
    (void)send(fd, pkt, pos, 0);
}

static void *mock_rdp_server_thread(void *arg) {
    MockRDPServer *srv = (MockRDPServer *)arg;
    int cfd = accept(srv->listen_fd, NULL, NULL);
    if (cfd < 0) return NULL;
    struct timeval tv = { 3, 0 };
    setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    uint8_t rx[4096];
    size_t rlen = 0;

    /* 1. X.224 ConnReq -> reply ConnConfirm (PROTOCOL_RDP = 0 for plain loopback) */
    if (read_tpkt_or_fp(cfd, rx, sizeof(rx), &rlen) != 0) goto done;
    uint8_t xcc[19] = {
        0x03,0x00,0x00,0x13, 0x0E,0xD0,0x00,0x00,0x12,0x34,0x00,
        0x02,0x00,0x08,0x00, 0x00,0x00,0x00,0x00
    };
    (void)send(cfd, xcc, sizeof(xcc), 0);

    /* 2. MCS Connect-Initial -> reply Connect-Response with io=1003, channels=[1004,1005,1006(drdynvc)] */
    if (read_tpkt_or_fp(cfd, rx, sizeof(rx), &rlen) != 0) goto done;
    {
        /* GCC Server Data blocks: SC_CORE (0x0C01) + SC_NET (0x0C03) */
        uint8_t gcc_blocks[32];
        size_t gp = 0;
        /* SC_CORE: type=0x0C01, len=12, ver=0x00080004, proto=0 */
        put_le16(gcc_blocks + gp, 0x0C01u); gp += 2;
        put_le16(gcc_blocks + gp, 12u); gp += 2;
        put_le32(gcc_blocks + gp, 0x00080004u); gp += 4;
        put_le32(gcc_blocks + gp, 0u); gp += 4;
        /* SC_NET: type=0x0C03, len=14, io=1003, ch_cnt=3, [1004, 1005, 1006] */
        put_le16(gcc_blocks + gp, 0x0C03u); gp += 2;
        put_le16(gcc_blocks + gp, 14u); gp += 2;
        put_le16(gcc_blocks + gp, 1003u); gp += 2;
        put_le16(gcc_blocks + gp, 3u); gp += 2;
        put_le16(gcc_blocks + gp, 1004u); gp += 2;
        put_le16(gcc_blocks + gp, 1005u); gp += 2;
        put_le16(gcc_blocks + gp, 1006u); gp += 2;

        uint8_t ud[64];
        size_t up = 0;
        ud[up++] = 'M'; ud[up++] = 'c'; ud[up++] = 'D'; ud[up++] = 'n';
        ud[up++] = (uint8_t)gp;
        memcpy(ud + up, gcc_blocks, gp); up += gp;

        uint8_t body[96];
        size_t bp = 0;
        body[bp++] = 0x0Au; body[bp++] = 0x01u; body[bp++] = 0x00u; /* result = 0 */
        body[bp++] = 0x02u; body[bp++] = 0x01u; body[bp++] = 0x00u; /* calledConnectId */
        body[bp++] = 0x30u; body[bp++] = 0x00u;                     /* domainParameters */
        body[bp++] = 0x04u; body[bp++] = (uint8_t)up;               /* userData */
        memcpy(body + bp, ud, up); bp += up;

        uint8_t mcs[128];
        size_t mp = 0;
        mcs[mp++] = 0x7Fu; mcs[mp++] = 0x66u; mcs[mp++] = (uint8_t)bp;
        memcpy(mcs + mp, body, bp); mp += bp;

        uint8_t tpkt_out[160];
        size_t tlen = 0;
        if (k93_rdp_x224_wrap_data(mcs, mp, tpkt_out, sizeof(tpkt_out), &tlen) == K93_RDP_OK) {
            (void)send(cfd, tpkt_out, tlen, 0);
        }
    }

    /* 3. Read ErectDomain + AttachUser -> reply AttachUserConfirm (user_id = 1007 -> rel=6) */
    if (read_tpkt_or_fp(cfd, rx, sizeof(rx), &rlen) != 0) goto done;
    if (read_tpkt_or_fp(cfd, rx, sizeof(rx), &rlen) != 0) goto done;
    {
        uint8_t auc[4] = { 0x2Eu, 0x00u, 0x00u, 0x06u };
        uint8_t out[32]; size_t olen = 0;
        k93_rdp_x224_wrap_data(auc, sizeof(auc), out, sizeof(out), &olen);
        (void)send(cfd, out, olen, 0);
    }

    /* 4. Serve 5 ChannelJoin requests */
    for (int j = 0; j < 5; j++) {
        if (read_tpkt_or_fp(cfd, rx, sizeof(rx), &rlen) != 0) goto done;
        const uint8_t *mp = NULL; size_t mlen = 0;
        if (k93_rdp_x224_unwrap_data(rx, rlen, &mp, &mlen) != K93_RDP_OK || mlen < 5u) goto done;
        uint8_t cjc[8] = { 0x3Eu, 0x00u, mp[1], mp[2], mp[3], mp[4], mp[3], mp[4] };
        uint8_t out[32]; size_t olen = 0;
        k93_rdp_x224_wrap_data(cjc, sizeof(cjc), out, sizeof(out), &olen);
        (void)send(cfd, out, olen, 0);
    }

    /* 5. Read Client Info PDU -> send Demand Active PDU (share_id = 0x000103EA) */
    if (read_tpkt_or_fp(cfd, rx, sizeof(rx), &rlen) != 0) goto done;
    {
        uint8_t da[32];
        memset(da, 0, sizeof(da));
        put_le16(da + 0, 22u); /* totalLength */
        put_le16(da + 2, 0x0011u); /* PDUTYPE_DEMANDACTIVE (0x1 | version 0x10) */
        put_le16(da + 4, 1002u); /* pduSource */
        put_le32(da + 6, 0x000103EAu); /* shareId */
        put_le16(da + 10, 4u); /* lenSourceDescriptor */
        put_le16(da + 12, 4u); /* lenCombinedCaps */
        memcpy(da + 14, "RDP\0", 4u);
        put_le16(da + 18, 0u); /* numCaps = 0 */
        send_x224_mcs_ind(cfd, 1003u, da, 22u);
    }

    /* 6. Read ConfirmActive + Sync + Cooperate + RequestControl + FontList */
    for (int f = 0; f < 5; f++) {
        if (read_tpkt_or_fp(cfd, rx, sizeof(rx), &rlen) != 0) goto done;
    }
    srv->handshake_ok = 1;

    /* 7. Send drdynvc CREATE for RDPGFX (ch=1) and DISP (ch=2) via static channel 1006 */
    {
        uint8_t svc[128];
        /* Static VC header (8 bytes): length(4) + flags(4 = FIRST|LAST = 3) */
        const char *gname = K93_RDP_DVC_NAME_GFX;
        size_t glen = strlen(gname) + 1u;
        size_t pay = 2u + glen;
        put_le32(svc + 0, (uint32_t)pay);
        put_le32(svc + 4, 0x03u);
        svc[8] = 0x10u; /* CREATE, cbid=0 (1-byte channel id) */
        svc[9] = 1u;    /* gfx channel id = 1 */
        memcpy(svc + 10, gname, glen);
        send_x224_mcs_ind(cfd, 1006u, svc, 8u + pay);

        const char *dname = K93_RDP_DVC_NAME_DISP;
        size_t dlen = strlen(dname) + 1u;
        pay = 2u + dlen;
        put_le32(svc + 0, (uint32_t)pay);
        put_le32(svc + 4, 0x03u);
        svc[8] = 0x10u; /* CREATE, cbid=0 */
        svc[9] = 2u;    /* disp channel id = 2 */
        memcpy(svc + 10, dname, dlen);
        send_x224_mcs_ind(cfd, 1006u, svc, 8u + pay);
    }

    /* 8. Send RDPGFX WIRETOSURFACE_2 with AVC420 H.264 IDR over drdynvc ch=1 */
    {
        uint8_t avc[32];
        put_le32(avc + 0, 1u); /* numRegions=1 */
        put_le16(avc + 4, 0u); put_le16(avc + 6, 0u);
        put_le16(avc + 8, 1024u); put_le16(avc + 10, 768u);
        avc[12] = 22u; avc[13] = 100u;
        const uint8_t idr[10] = { 0x00,0x00,0x00,0x01, 0x65,0x88,0x84,0x01,0x02,0x03 };
        memcpy(avc + 14, idr, sizeof(idr));
        size_t avc_len = 14u + sizeof(idr);

        uint8_t gfx[128];
        /* RDPGFX_HEADER (8B): cmdId=WIRETOSURFACE_2 (2), flags=0, pduLength */
        size_t pdu_len = 8u + 13u + avc_len;
        put_le16(gfx + 0, K93_RDPGFX_CMDID_WIRETOSURFACE_2);
        put_le16(gfx + 2, 0u);
        put_le32(gfx + 4, (uint32_t)pdu_len);
        put_le16(gfx + 8, 1u); /* surfaceId */
        put_le16(gfx + 10, K93_RDPGFX_CODECID_AVC420);
        put_le32(gfx + 12, 1u); /* codecContextId */
        gfx[16] = 0x20u; /* PIXEL_FORMAT_XRGB_8888 */
        put_le32(gfx + 17, (uint32_t)avc_len);
        memcpy(gfx + 21, avc, avc_len);

        uint8_t svc[256];
        size_t pay = 2u + pdu_len;
        put_le32(svc + 0, (uint32_t)pay);
        put_le32(svc + 4, 0x03u);
        svc[8] = 0x30u; /* DATA, cbid=0 */
        svc[9] = 1u;    /* gfx channel id */
        memcpy(svc + 10, gfx, pdu_len);
        send_x224_mcs_ind(cfd, 1006u, svc, 8u + pay);
    }

    /* 9. Send a Fast-Path Output Uncompressed 2x2 32-bpp Bitmap Update */
    {
        uint8_t fp[96];
        size_t p = 0;
        /* Fast-Path header: action=0 (2 bits), flags=0; length (1 byte) */
        size_t bmp_data_len = 2u * 2u * 4u;
        size_t rect_hdr = 18u;
        size_t upd_size = 4u + rect_hdr + bmp_data_len;
        size_t total_fp = 2u + 3u + upd_size;
        fp[p++] = 0x00u; /* Fast-Path output */
        fp[p++] = (uint8_t)total_fp;
        fp[p++] = K93_RDP_FP_UPDATE_BITMAP; /* updateHeader */
        put_le16(fp + p, (uint16_t)upd_size); p += 2;
        put_le16(fp + p, 0x0001u); p += 2; /* updateType = BITMAP */
        put_le16(fp + p, 1u); p += 2;      /* numberRectangles = 1 */
        put_le16(fp + p, 10u); p += 2;     /* destLeft */
        put_le16(fp + p, 20u); p += 2;     /* destTop */
        put_le16(fp + p, 11u); p += 2;     /* destRight (inclusive) */
        put_le16(fp + p, 21u); p += 2;     /* destBottom (inclusive) */
        put_le16(fp + p, 2u); p += 2;      /* width */
        put_le16(fp + p, 2u); p += 2;      /* height */
        put_le16(fp + p, 32u); p += 2;     /* bpp */
        put_le16(fp + p, 0u); p += 2;      /* flags = uncompressed */
        put_le16(fp + p, (uint16_t)bmp_data_len); p += 2;
        memset(fp + p, 0xCC, bmp_data_len); p += bmp_data_len;
        (void)send(cfd, fp, p, 0);
    }

    /* 10. Receive client drdynvc replies, Fast-Path Input, and DISP resize */
    for (int k = 0; k < 12; k++) {
        if (read_tpkt_or_fp(cfd, rx, sizeof(rx), &rlen) != 0) break;
        if (rx[0] != 0x03u) {
            srv->saw_fastpath_input = 1;
        } else if (rlen >= 24u) {
            /* Check if MCS SendDataRequest on drdynvc channel 1006 carries DISP MONITOR_LAYOUT */
            for (size_t i = 0; i + 4u <= rlen; i++) {
                if (rx[i] == 0x02u && rx[i + 1] == 0x00u && rx[i + 2] == 0x00u && rx[i + 3] == 0x00u &&
                    i >= 14u && rx[i - 1] == 2u) {
                    srv->saw_disp_resize = 1;
                }
            }
        }
        if (srv->saw_fastpath_input && srv->saw_disp_resize) break;
    }

done:
    close(cfd);
    return NULL;
}

typedef struct RDPCallbackState {
    int h264_frames;
    int dirty_rects;
} RDPCallbackState;

static void on_rdp_video(const K93DeskVideoFrame *f, void *ctx) {
    RDPCallbackState *st = (RDPCallbackState *)ctx;
    if (f && f->length > 0u) st->h264_frames++;
}

static void on_rdp_dirty(const K93DeskDirtyRect *r, void *ctx) {
    RDPCallbackState *st = (RDPCallbackState *)ctx;
    if (r && r->width == 2u && r->height == 2u) st->dirty_rects++;
}

static void test_rdp_loopback_roundtrip(void) {
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    TEST_ASSERT(lfd >= 0, "create RDP loopback socket");
    if (lfd < 0) return;
    int yes = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    TEST_ASSERT(bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) == 0 && listen(lfd, 2) == 0,
                "bind & listen 127.0.0.1 RDP mock");
    socklen_t alen = sizeof(addr);
    getsockname(lfd, (struct sockaddr *)&addr, &alen);
    uint16_t port = ntohs(addr.sin_port);

    MockRDPServer srv;
    memset(&srv, 0, sizeof(srv));
    srv.listen_fd = lfd;
    pthread_t th;
    pthread_create(&th, NULL, mock_rdp_server_thread, &srv);

    RDPCallbackState cb_state = { 0, 0 };
    K93RDPClientCallbacks cbs;
    memset(&cbs, 0, sizeof(cbs));
    cbs.on_video_frame = on_rdp_video;
    cbs.on_dirty_rect = on_rdp_dirty;
    cbs.user_ctx = &cb_state;

    K93RDPClientConfig cfg;
    k93_rdp_client_config_init(&cfg);
    strncpy(cfg.host, "127.0.0.1", sizeof(cfg.host) - 1u);
    cfg.port = port;
    cfg.tls_enabled = false;
    cfg.allow_nla = false;
    cfg.prefer_avc420 = true;
    cfg.timeout_ms = 3000u;

    K93RDPClient *cli = k93_rdp_client_create(&cfg, &cbs);
    TEST_ASSERT(cli != NULL, "RDP client created");
    TEST_ASSERT(k93_rdp_client_connect(cli) == K93_RDP_OK, "loopback X.224 -> MCS -> ConfirmActive connected");

    /* Poll for drdynvc CREATE (GFX + DISP) + AVC420 H.264 + Fast-Path Bitmap */
    for (int i = 0; i < 10 && (cb_state.h264_frames == 0 || cb_state.dirty_rects == 0); i++) {
        int prc = k93_rdp_client_poll(cli, 500);
        if (prc < 0) break;
    }

    TEST_ASSERT(k93_rdp_client_is_gfx_active(cli), "drdynvc RDPGFX channel active");
    TEST_ASSERT(k93_rdp_client_is_disp_active(cli), "drdynvc DISP channel active");
    TEST_ASSERT(cb_state.h264_frames >= 1, "loopback received RDPGFX AVC420 H.264 frame");
    TEST_ASSERT(cb_state.dirty_rects >= 1, "loopback received Fast-Path 2x2 dirty bitmap");

    /* Send Fast-Path Input + DISP resize */
    K93DeskInputEvent ev;
    memset(&ev, 0, sizeof(ev));
    ev.kind = K93_DESK_INPUT_POINTER_ABS;
    ev.x = 512; ev.y = 384; ev.desktop_width = 1024u; ev.desktop_height = 768u;
    TEST_ASSERT(k93_rdp_client_send_input(cli, &ev) == K93_RDP_OK, "send Fast-Path Input PDU");
    TEST_ASSERT(k93_rdp_client_send_display_resize(cli, 1024u, 768u) == K93_RDP_OK, "send DISP MonitorLayout resize");

    /* Verify adversarial AVC444 PDU is explicitly rejected on Apple A5 */
    uint8_t bad_avc444[24];
    put_le16(bad_avc444 + 0, K93_RDPGFX_CMDID_WIRETOSURFACE_2);
    put_le16(bad_avc444 + 2, 0u);
    put_le32(bad_avc444 + 4, 21u);
    put_le16(bad_avc444 + 8, 1u);
    put_le16(bad_avc444 + 10, K93_RDPGFX_CODECID_AVC444);
    put_le32(bad_avc444 + 12, 1u);
    bad_avc444[16] = 0x20u;
    put_le32(bad_avc444 + 17, 0u);
    TEST_ASSERT(k93_rdp_client_feed_rdpgfx(cli, bad_avc444, 21u) == K93_RDP_ERR_UNSUPPORTED,
                "explicitly rejects dual-pass AVC444 on Apple A5");
    TEST_ASSERT(k93_rdp_client_feed_rdpgfx(cli, bad_avc444, K93_RDP_MAX_DYNVC_PDU + 1u) == K93_RDP_ERR_BOUNDS,
                "rdpgfx rejects oversized PDU len before 32-bit size multiply");

    k93_rdp_client_destroy(cli);
    pthread_join(th, NULL);
    close(lfd);

    TEST_ASSERT(srv.handshake_ok == 1 && srv.saw_fastpath_input == 1 && srv.saw_disp_resize == 1,
                "mock RDP server verified handshake + input + DISP resize");
}

static void test_rdp_starttls_and_wait_readable_hardening(void) {
    /* Profile -> RDP config preserves TLS/NLA semantics */
    K93DeskHostProfile prof;
    k93_desk_host_profile_init_preset(&prof, K93_DESK_PRESET_WINDOWS_RDP);
    snprintf(prof.address, sizeof(prof.address), "192.0.2.40");
    snprintf(prof.username, sizeof(prof.username), "admin");

    K93RDPClientConfig cfg;
    k93_rdp_client_config_from_profile(&cfg, &prof);
    TEST_ASSERT(cfg.tls_enabled == true && cfg.allow_nla == true && cfg.port == K93_DESK_PORT_RDP,
                "Windows RDP profile enables STARTTLS + NLA when username present");

    prof.username[0] = '\0';
    k93_rdp_client_config_from_profile(&cfg, &prof);
    TEST_ASSERT(cfg.tls_enabled == true && cfg.allow_nla == false,
                "Windows RDP profile disables NLA when username empty");

    /* Anti-downgrade validation rejects plaintext or multi-bit protocol selections */
    K93RDPX224Confirm cnf;
    memset(&cnf, 0, sizeof(cnf));
    cnf.has_neg_rsp = true;
    cnf.selected_protocol = K93_RDP_SEC_PROTOCOL_RDP;
    TEST_ASSERT(k93_rdp_validate_selected_protocol(
                    K93_RDP_SEC_PROTOCOL_SSL | K93_RDP_SEC_PROTOCOL_HYBRID, &cnf) == K93_RDP_ERR_TLS,
                "anti-downgrade rejects RDP plaintext when SSL|HYBRID requested");
    cnf.selected_protocol = K93_RDP_SEC_PROTOCOL_SSL | K93_RDP_SEC_PROTOCOL_HYBRID;
    TEST_ASSERT(k93_rdp_validate_selected_protocol(
                    K93_RDP_SEC_PROTOCOL_SSL | K93_RDP_SEC_PROTOCOL_HYBRID, &cnf) == K93_RDP_ERR_TLS,
                "anti-downgrade rejects multi-bit selected_protocol");
    cnf.selected_protocol = K93_RDP_SEC_PROTOCOL_HYBRID;
    TEST_ASSERT(k93_rdp_validate_selected_protocol(
                    K93_RDP_SEC_PROTOCOL_SSL | K93_RDP_SEC_PROTOCOL_HYBRID, &cnf) == K93_RDP_OK,
                "anti-downgrade accepts valid HYBRID selection");

    /* Fail-closed STARTTLS when Mbed TLS unavailable (host C99 HAVE_MBEDTLS=0) */
    if (!k93_tls_is_available()) {
        int sv[2] = { -1, -1 };
        TEST_ASSERT(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0, "create socketpair for RDP TLS fail-closed");
        if (sv[0] >= 0) {
            K93TLSStream *st = NULL;
            TEST_ASSERT(k93_stream_attach_fd(sv[0], true, 1000u, &st) == K93_STREAM_OK && st != NULL,
                        "attach socketpair fd to K93TLSStream");
            K93RDPClientConfig tcfg;
            k93_rdp_client_config_init(&tcfg);
            snprintf(tcfg.host, sizeof(tcfg.host), "127.0.0.1");
            tcfg.port = 3389u;
            tcfg.tls_enabled = true;
            K93RDPClient *cli = k93_rdp_client_create(&tcfg, NULL);
            TEST_ASSERT(cli != NULL, "create RDP client for fail-closed TLS check");
            int rc = k93_rdp_client_connect_stream(cli, st);
            TEST_ASSERT(rc == K93_RDP_ERR_TLS && !k93_rdp_client_is_tls_active(cli),
                        "RDP connect_stream fails closed when TLS requested without Mbed TLS");
            k93_rdp_client_destroy(cli);
            close(sv[1]);
        }
    }

    /* k93_stream_wait_readable() idle timeout & immediate readiness on socketpair */
    int sp[2] = { -1, -1 };
    TEST_ASSERT(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0, "create socketpair for wait_readable");
    if (sp[0] >= 0) {
        K93TLSStream *st = NULL;
        TEST_ASSERT(k93_stream_attach_fd(sp[0], true, 1000u, &st) == K93_STREAM_OK && st != NULL,
                    "attach wait_readable stream");
        TEST_ASSERT(k93_stream_wait_readable(st, 10) == 0,
                    "k93_stream_wait_readable times out cleanly when idle");
        uint8_t byte = 0x42u;
        TEST_ASSERT(write(sp[1], &byte, 1u) == 1, "write 1 byte to peer");
        TEST_ASSERT(k93_stream_wait_readable(st, 500) == 1,
                    "k93_stream_wait_readable wakes immediately when byte ready");
        uint8_t rb = 0u;
        TEST_ASSERT(k93_stream_read(st, &rb, 1u) == 1 && rb == 0x42u, "read 1 byte exact");
        close(sp[1]);
        TEST_ASSERT(k93_stream_wait_readable(st, 500) == 1 && k93_stream_read(st, &rb, 1u) == 0,
                    "k93_stream_wait_readable reports EOF without stall");
        k93_stream_close(st);
    }
}

int main(void) {
    test_crypto_overflow_and_ntlm_credssp();
    test_tpkt_x224_mcs_rdpgfx_and_rle();
    test_rdp_loopback_roundtrip();
    test_rdp_starttls_and_wait_readable_hardening();

    printf("test_rdp: passed=%d failed=%d\n", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
