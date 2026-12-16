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

#include "miniz.h"
#include "backends/vnc/K93VNCCore.h"
#include "backends/rustdesk/K93RustDeskCore.h"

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

static void put_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xFFu);
}

static void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)((v >> 16) & 0xFFu);
    p[2] = (uint8_t)((v >> 8) & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

static int read_exact_fd(int fd, uint8_t *buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        ssize_t n = recv(fd, buf + got, len - got, 0);
        if (n <= 0) return -1;
        got += (size_t)n;
    }
    return 0;
}

/* =========================================================================
 * Part 1: VNC / RFB 3.8 Unit + Adversarial + Live 127.0.0.1 Loopback Tests
 * ========================================================================= */

static void test_vnc_unit_and_adversarial(void) {
    int maj = 0, min = 0;
    TEST_ASSERT(k93_vnc_parse_protocol_version((const uint8_t *)"RFB 003.008\n", &maj, &min) == 0 &&
                maj == 3 && min == 8, "parse RFB 3.8 banner");
    TEST_ASSERT(k93_vnc_parse_protocol_version((const uint8_t *)"HTTP/1.1 200", &maj, &min) != 0,
                "rejects non-RFB banner");

    uint8_t banner[12];
    k93_vnc_format_protocol_version(3, 8, banner);
    TEST_ASSERT(memcmp(banner, "RFB 003.008\n", 12u) == 0, "format RFB 3.8 banner");

    /* Bit-reversal quirk & FIPS 46-3 DES known test vector */
    TEST_ASSERT(k93_vnc_reverse_bits8(0x01u) == 0x80u && k93_vnc_reverse_bits8(0xB4u) == 0x2Du,
                "RFB DES key bit reversal");
    const uint8_t des_key[8] = { 0x13, 0x34, 0x57, 0x79, 0x9B, 0xBC, 0xDF, 0xF1 };
    const uint8_t des_pt[8]  = { 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF };
    const uint8_t des_exp[8] = { 0x85, 0xE8, 0x13, 0x54, 0x0F, 0x0A, 0xB4, 0x05 };
    uint8_t des_ct[8];
    k93_vnc_des_encrypt_block(des_key, des_pt, des_ct);
    TEST_ASSERT(memcmp(des_ct, des_exp, 8u) == 0, "FIPS 46-3 DES vector exact");

    /* VNCAuth 16-byte challenge-response */
    const uint8_t chal[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
    uint8_t r1[16], r2[16];
    k93_vnc_auth_response("k93vnc", chal, r1);
    k93_vnc_auth_response("other!", chal, r2);
    TEST_ASSERT(memcmp(r1, r2, 16u) != 0, "VNCAuth responses differ per password");

    /* Pixel conversion */
    K93VNCPixelFormat pf = { 32u, 24u, 0u, 1u, 255u, 255u, 255u, 16u, 8u, 0u };
    uint8_t bgrx[4] = { 0x10u, 0x20u, 0x30u, 0x00u };
    uint8_t rgba[4] = { 0 };
    k93_vnc_convert_pixel_to_rgba(bgrx, &pf, rgba);
    TEST_ASSERT(rgba[0] == 0x30u && rgba[1] == 0x20u && rgba[2] == 0x10u && rgba[3] == 0xFFu,
                "pixel format conversion exact");

    /* Tight compact length + adversarial truncated */
    uint8_t tl1[1] = { 0x7Fu };
    uint8_t tl2[2] = { 0x85u, 0x02u };
    uint8_t tl_trunc[1] = { 0x85u };
    size_t val = 0, cons = 0;
    TEST_ASSERT(k93_vnc_decode_tight_length(tl1, 1u, &val, &cons) == 0 && val == 127u && cons == 1u,
                "Tight 1B length");
    TEST_ASSERT(k93_vnc_decode_tight_length(tl2, 2u, &val, &cons) == 0 && val == 261u && cons == 2u,
                "Tight 2B length");
    TEST_ASSERT(k93_vnc_decode_tight_length(tl_trunc, 1u, &val, &cons) != 0,
                "Tight rejects truncated length");

    /* Wire KeyEvent / PointerEvent / Unicode keysym */
    uint8_t kev[8], pev[6];
    TEST_ASSERT(k93_vnc_encode_key_event(0xFF1Bu, true, kev) == 8u && kev[0] == 4u && kev[1] == 1u,
                "RFB KeyEvent wire format");
    TEST_ASSERT(k93_vnc_encode_pointer_event(1u, 1023u, 767u, pev) == 6u && pev[0] == 5u && pev[1] == 1u,
                "RFB PointerEvent wire format");
    TEST_ASSERT(k93_vnc_unicode_to_keysym('Z') == 'Z' && k93_vnc_unicode_to_keysym(0x00E9u) == 0x00E9u &&
                k93_vnc_unicode_to_keysym(0x20ACu) == 0x010020ACu,
                "Unicode to X11 keysym mapping");
}

typedef struct MockVNCServer {
    int  listen_fd;
    char password[32];
    int  auth_ok;
    int  saw_key_event;
    int  saw_pointer_event;
    int  saw_client_cut;
} MockVNCServer;

static void *mock_vnc_server_thread(void *arg) {
    MockVNCServer *srv = (MockVNCServer *)arg;
    int cfd = accept(srv->listen_fd, NULL, NULL);
    if (cfd < 0) return NULL;
    struct timeval tv = { 3, 0 };
    setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    uint8_t buf[512];

    /* 1. RFB 3.8 version banner */
    (void)send(cfd, "RFB 003.008\n", 12u, 0);
    if (read_exact_fd(cfd, buf, 12u) != 0) goto done;

    /* 2. Security types: offer VNCAuth (2) */
    uint8_t sec_list[2] = { 1u, (uint8_t)K93_VNC_SEC_VNCAUTH };
    (void)send(cfd, sec_list, sizeof(sec_list), 0);
    if (read_exact_fd(cfd, buf, 1u) != 0 || buf[0] != K93_VNC_SEC_VNCAUTH) goto done;

    /* 3. VNCAuth DES challenge-response */
    uint8_t chal[16] = { 0x10,0x21,0x32,0x43,0x54,0x65,0x76,0x87,
                         0x98,0xA9,0xBA,0xCB,0xDC,0xED,0xFE,0x0F };
    uint8_t expected[16];
    k93_vnc_auth_response(srv->password, chal, expected);
    (void)send(cfd, chal, 16u, 0);
    if (read_exact_fd(cfd, buf, 16u) != 0) goto done;
    if (memcmp(buf, expected, 16u) != 0) {
        uint8_t fail[4] = { 0,0,0,1 };
        (void)send(cfd, fail, 4u, 0);
        goto done;
    }
    srv->auth_ok = 1;
    uint8_t sec_ok[4] = { 0,0,0,0 };
    (void)send(cfd, sec_ok, 4u, 0);

    /* 4. ClientInit (1B) -> ServerInit (64x48 32bpp RGBA) */
    if (read_exact_fd(cfd, buf, 1u) != 0) goto done;
    uint8_t sinit[36];
    memset(sinit, 0, sizeof(sinit));
    put_be16(sinit + 0, 64u);
    put_be16(sinit + 2, 48u);
    sinit[4] = 32u; sinit[5] = 24u; sinit[6] = 0u; sinit[7] = 1u;
    put_be16(sinit + 8, 255u); put_be16(sinit + 10, 255u); put_be16(sinit + 12, 255u);
    sinit[14] = 0u; sinit[15] = 8u; sinit[16] = 16u;
    put_be32(sinit + 20, 7u);
    memcpy(sinit + 24, "MockVNC", 7u);
    (void)send(cfd, sinit, 31u, 0);

    /* 5. Drain client SetPixelFormat + SetEncodings + initial FBUpdateRequest */
    for (int i = 0; i < 3; i++) {
        if (read_exact_fd(cfd, buf, 1u) != 0) goto done;
        if (buf[0] == K93_VNC_C2S_SET_PIXEL_FORMAT) {
            if (read_exact_fd(cfd, buf, 19u) != 0) goto done;
        } else if (buf[0] == K93_VNC_C2S_SET_ENCODINGS) {
            if (read_exact_fd(cfd, buf, 3u) != 0) goto done;
            uint16_t nenc = (uint16_t)(((uint16_t)buf[1] << 8) | buf[2]);
            if (nenc > 64u || read_exact_fd(cfd, buf, (size_t)nenc * 4u) != 0) goto done;
        } else if (buf[0] == K93_VNC_C2S_FB_UPDATE_REQUEST) {
            if (read_exact_fd(cfd, buf, 9u) != 0) goto done;
        }
    }

    /* 6. Send FramebufferUpdate with 4 rects: Raw (0) + CopyRect (1) + Zlib (6) + Tight Solid (7) */
    {
        uint8_t fbu[512];
        size_t p = 0;
        fbu[p++] = K93_VNC_S2C_FB_UPDATE;
        fbu[p++] = 0u;
        put_be16(fbu + p, 4u); p += 2; /* 4 rects */

        /* Rect 1: Raw 2x2 at (0,0) -> red RGBA (0xFF, 0x00, 0x00, 0xFF) */
        put_be16(fbu + p, 0u); p += 2;
        put_be16(fbu + p, 0u); p += 2;
        put_be16(fbu + p, 2u); p += 2;
        put_be16(fbu + p, 2u); p += 2;
        put_be32(fbu + p, (uint32_t)K93_VNC_ENC_RAW); p += 4;
        for (int k = 0; k < 4; k++) {
            fbu[p++] = 0xFFu; fbu[p++] = 0x00u; fbu[p++] = 0x00u; fbu[p++] = 0xFFu;
        }

        /* Rect 2: CopyRect 2x2 to (10,10) from (0,0) */
        put_be16(fbu + p, 10u); p += 2;
        put_be16(fbu + p, 10u); p += 2;
        put_be16(fbu + p, 2u); p += 2;
        put_be16(fbu + p, 2u); p += 2;
        put_be32(fbu + p, (uint32_t)K93_VNC_ENC_COPYRECT); p += 4;
        put_be16(fbu + p, 0u); p += 2;
        put_be16(fbu + p, 0u); p += 2;

        /* Rect 3: Zlib 2x2 at (20,20) -> green RGBA */
        uint8_t green_raw[16];
        for (int k = 0; k < 4; k++) {
            green_raw[k * 4 + 0] = 0x00u; green_raw[k * 4 + 1] = 0xFFu;
            green_raw[k * 4 + 2] = 0x00u; green_raw[k * 4 + 3] = 0xFFu;
        }
        uint8_t zout[64];
        mz_ulong zlen = (mz_ulong)sizeof(zout);
        mz_compress(zout, &zlen, green_raw, sizeof(green_raw));
        put_be16(fbu + p, 20u); p += 2;
        put_be16(fbu + p, 20u); p += 2;
        put_be16(fbu + p, 2u); p += 2;
        put_be16(fbu + p, 2u); p += 2;
        put_be32(fbu + p, (uint32_t)K93_VNC_ENC_ZLIB); p += 4;
        put_be32(fbu + p, (uint32_t)zlen); p += 4;
        memcpy(fbu + p, zout, (size_t)zlen); p += (size_t)zlen;

        /* Rect 4: Tight Solid Fill 4x4 at (30,30) -> blue (R=0, G=0, B=0xFF) */
        put_be16(fbu + p, 30u); p += 2;
        put_be16(fbu + p, 30u); p += 2;
        put_be16(fbu + p, 4u); p += 2;
        put_be16(fbu + p, 4u); p += 2;
        put_be32(fbu + p, (uint32_t)K93_VNC_ENC_TIGHT); p += 4;
        fbu[p++] = 0x80u; /* Tight solid fill control byte */
        fbu[p++] = 0x00u; fbu[p++] = 0x00u; fbu[p++] = 0xFFu;

        (void)send(cfd, fbu, p, 0);
    }

    /* 7. Send ServerCutText clipboard */
    {
        const char *clip = "k93vnc-clip";
        uint8_t msg[32];
        msg[0] = K93_VNC_S2C_SERVER_CUT_TEXT;
        msg[1] = 0u; msg[2] = 0u; msg[3] = 0u;
        put_be32(msg + 4, (uint32_t)strlen(clip));
        memcpy(msg + 8, clip, strlen(clip));
        (void)send(cfd, msg, 8u + strlen(clip), 0);
    }

    /* 8. Receive client KeyEvent, PointerEvent, ClientCutText */
    for (int i = 0; i < 8; i++) {
        if (read_exact_fd(cfd, buf, 1u) != 0) break;
        if (buf[0] == K93_VNC_C2S_KEY_EVENT) {
            if (read_exact_fd(cfd, buf, 7u) != 0) break;
            srv->saw_key_event = 1;
        } else if (buf[0] == K93_VNC_C2S_POINTER_EVENT) {
            if (read_exact_fd(cfd, buf, 5u) != 0) break;
            srv->saw_pointer_event = 1;
        } else if (buf[0] == K93_VNC_C2S_CLIENT_CUT_TEXT) {
            if (read_exact_fd(cfd, buf, 7u) != 0) break;
            uint32_t clen = ((uint32_t)buf[3] << 24) | ((uint32_t)buf[4] << 16) |
                            ((uint32_t)buf[5] << 8) | buf[6];
            if (clen <= sizeof(buf) && read_exact_fd(cfd, buf, clen) == 0) {
                srv->saw_client_cut = 1;
            }
        } else if (buf[0] == K93_VNC_C2S_FB_UPDATE_REQUEST) {
            if (read_exact_fd(cfd, buf, 9u) != 0) break;
        }
        if (srv->saw_key_event && srv->saw_pointer_event && srv->saw_client_cut) break;
    }

done:
    close(cfd);
    return NULL;
}

typedef struct VNCCbState {
    int  dirty_rects;
    char clipboard[64];
} VNCCbState;

static void on_vnc_dirty(const K93DeskDirtyRect *r, void *ctx) {
    VNCCbState *s = (VNCCbState *)ctx;
    if (r && r->width > 0u && r->height > 0u) s->dirty_rects++;
}

static void on_vnc_clip(const char *txt, size_t len, void *ctx) {
    VNCCbState *s = (VNCCbState *)ctx;
    if (txt && len < sizeof(s->clipboard)) {
        memcpy(s->clipboard, txt, len);
        s->clipboard[len] = '\0';
    }
}

static void test_vnc_loopback_roundtrip(void) {
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    TEST_ASSERT(lfd >= 0, "create VNC loopback socket");
    if (lfd < 0) return;
    int yes = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    TEST_ASSERT(bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) == 0 && listen(lfd, 2) == 0,
                "bind & listen VNC loopback");
    socklen_t alen = sizeof(addr);
    getsockname(lfd, (struct sockaddr *)&addr, &alen);
    uint16_t port = ntohs(addr.sin_port);

    MockVNCServer srv;
    memset(&srv, 0, sizeof(srv));
    srv.listen_fd = lfd;
    strncpy(srv.password, "vncpass8", sizeof(srv.password) - 1u);
    pthread_t th;
    pthread_create(&th, NULL, mock_vnc_server_thread, &srv);

    VNCCbState cbs;
    memset(&cbs, 0, sizeof(cbs));
    K93VNCConfig cfg;
    k93_vnc_config_init(&cfg);
    strncpy(cfg.host, "127.0.0.1", sizeof(cfg.host) - 1u);
    cfg.port = port;
    strncpy(cfg.password, "vncpass8", sizeof(cfg.password) - 1u);
    cfg.prefer_tls = false;
    cfg.timeout_ms = 3000u;
    cfg.callbacks.on_dirty_rect = on_vnc_dirty;
    cfg.callbacks.on_clipboard = on_vnc_clip;
    cfg.callbacks.user_ctx = &cbs;

    K93VNCClient *cli = k93_vnc_client_create(&cfg);
    TEST_ASSERT(cli != NULL, "VNC client created");
    TEST_ASSERT(k93_vnc_connect(cli) == K93_VNC_OK && k93_vnc_is_connected(cli),
                "loopback RFB 3.8 + VNCAuth DES handshake succeeded");
    TEST_ASSERT(k93_vnc_fb_width(cli) == 64u && k93_vnc_fb_height(cli) == 48u &&
                strcmp(k93_vnc_desktop_name(cli), "MockVNC") == 0,
                "VNC ServerInit dimensions & desktop name exact");
    TEST_ASSERT(k93_vnc_request_update(cli, false, 0u, 0u, 0u, 0u) == K93_VNC_OK,
                "send initial VNC FramebufferUpdateRequest");

    /* Poll FramebufferUpdate (4 rects) + ServerCutText */
    TEST_ASSERT(k93_vnc_poll_message(cli, 2000u) == 1, "polled FramebufferUpdate");
    TEST_ASSERT(k93_vnc_poll_message(cli, 2000u) == 1, "polled ServerCutText");

    TEST_ASSERT(cbs.dirty_rects == 4, "received all 4 encodings (Raw, CopyRect, Zlib, Tight solid)");
    TEST_ASSERT(strcmp(cbs.clipboard, "k93vnc-clip") == 0, "received ServerCutText UTF-8 clipboard");

    /* Verify exact pixel values in framebuffer */
    const uint8_t *fb = k93_vnc_fb_pixels(cli);
    TEST_ASSERT(fb != NULL, "VNC framebuffer allocated");
    if (fb) {
        const uint8_t *p_copy = fb + (10u * 64u + 10u) * 4u;
        const uint8_t *p_zlib = fb + (20u * 64u + 20u) * 4u;
        const uint8_t *p_tight = fb + (30u * 64u + 30u) * 4u;
        TEST_ASSERT(p_copy[0] == 0xFFu && p_copy[1] == 0x00u && p_copy[2] == 0x00u, "CopyRect red pixel exact");
        TEST_ASSERT(p_zlib[0] == 0x00u && p_zlib[1] == 0xFFu && p_zlib[2] == 0x00u, "Zlib green pixel exact");
        TEST_ASSERT(p_tight[0] == 0x00u && p_tight[1] == 0x00u && p_tight[2] == 0xFFu, "Tight solid blue pixel exact");
    }

    /* Send KeyEvent + PointerEvent + ClientCutText */
    TEST_ASSERT(k93_vnc_send_key_event(cli, 'a', true) == K93_VNC_OK, "send VNC KeyEvent");
    TEST_ASSERT(k93_vnc_send_pointer_event(cli, 1u, 32u, 24u) == K93_VNC_OK, "send VNC PointerEvent");
    TEST_ASSERT(k93_vnc_send_clipboard(cli, "hello", 5u) == K93_VNC_OK, "send VNC ClientCutText");

    pthread_join(th, NULL);
    k93_vnc_client_destroy(cli);
    close(lfd);

    TEST_ASSERT(srv.auth_ok == 1 && srv.saw_key_event == 1 &&
                srv.saw_pointer_event == 1 && srv.saw_client_cut == 1,
                "mock VNC server verified DES auth + input + clipboard roundtrip");
}

/* Adversarial VNC loopback: 1x1 Zlib zip-bomb & 1.8 GB ServerCutText DoS rejection */
typedef struct MockVNCAdversarial {
    int listen_fd;
    int attack_mode; /* 0 = zlib zip bomb, 1 = oversized ServerCutText */
} MockVNCAdversarial;

static void *mock_vnc_adv_thread(void *arg) {
    MockVNCAdversarial *m = (MockVNCAdversarial *)arg;
    int cfd = accept(m->listen_fd, NULL, NULL);
    if (cfd < 0) return NULL;
    struct timeval tv = { 3, 0 };
    setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    uint8_t buf[256];

    (void)send(cfd, "RFB 003.008\n", 12u, 0);
    if (read_exact_fd(cfd, buf, 12u) != 0) goto done;
    uint8_t sec[2] = { 1u, (uint8_t)K93_VNC_SEC_NONE };
    (void)send(cfd, sec, 2u, 0);
    if (read_exact_fd(cfd, buf, 1u) != 0) goto done;
    uint8_t ok4[4] = { 0, 0, 0, 0 };
    (void)send(cfd, ok4, 4u, 0);
    if (read_exact_fd(cfd, buf, 1u) != 0) goto done;

    uint8_t sinit[31];
    memset(sinit, 0, sizeof(sinit));
    put_be16(sinit + 0, 16u);
    put_be16(sinit + 2, 16u);
    sinit[4] = 32u; sinit[5] = 24u; sinit[6] = 0u; sinit[7] = 1u;
    put_be16(sinit + 8, 255u); put_be16(sinit + 10, 255u); put_be16(sinit + 12, 255u);
    sinit[14] = 0u; sinit[15] = 8u; sinit[16] = 16u;
    put_be32(sinit + 20, 7u);
    memcpy(sinit + 24, "AdvHost", 7u);
    (void)send(cfd, sinit, sizeof(sinit), 0);

    if (m->attack_mode == 0) {
        /* Compress 4096 zero bytes into a tiny stream inside a 1x1 (4-byte) Zlib rect */
        uint8_t bomb_raw[4096];
        memset(bomb_raw, 0, sizeof(bomb_raw));
        uint8_t bomb_z[256];
        mz_ulong zlen = (mz_ulong)sizeof(bomb_z);
        mz_compress(bomb_z, &zlen, bomb_raw, sizeof(bomb_raw));

        uint8_t fbu[512];
        size_t p = 0u;
        fbu[p++] = K93_VNC_S2C_FB_UPDATE;
        fbu[p++] = 0u;
        put_be16(fbu + p, 1u); p += 2u;
        put_be16(fbu + p, 0u); p += 2u;
        put_be16(fbu + p, 0u); p += 2u;
        put_be16(fbu + p, 1u); p += 2u;
        put_be16(fbu + p, 1u); p += 2u;
        put_be32(fbu + p, (uint32_t)K93_VNC_ENC_ZLIB); p += 4u;
        put_be32(fbu + p, (uint32_t)zlen); p += 4u;
        memcpy(fbu + p, bomb_z, (size_t)zlen); p += (size_t)zlen;
        (void)send(cfd, fbu, p, 0);
    } else {
        /* Send ServerCutText claiming 1.8 GB payload */
        uint8_t cut[8];
        cut[0] = K93_VNC_S2C_SERVER_CUT_TEXT;
        cut[1] = 0u; cut[2] = 0u; cut[3] = 0u;
        put_be32(cut + 4u, 0x70000000u);
        (void)send(cfd, cut, sizeof(cut), 0);
    }
    /* Wait briefly for client to reject & close */
    (void)recv(cfd, buf, sizeof(buf), 0);
done:
    close(cfd);
    return NULL;
}

static void test_vnc_adversarial_loopback(void) {
    for (int mode = 0; mode < 2; mode++) {
        int lfd = socket(AF_INET, SOCK_STREAM, 0);
        if (lfd < 0) return;
        int yes = 1;
        setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        if (bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(lfd, 2) != 0) {
            close(lfd);
            return;
        }
        socklen_t alen = sizeof(addr);
        getsockname(lfd, (struct sockaddr *)&addr, &alen);
        uint16_t port = ntohs(addr.sin_port);

        MockVNCAdversarial adv = { lfd, mode };
        pthread_t th;
        pthread_create(&th, NULL, mock_vnc_adv_thread, &adv);

        K93VNCConfig cfg;
        k93_vnc_config_init(&cfg);
        strncpy(cfg.host, "127.0.0.1", sizeof(cfg.host) - 1u);
        cfg.port = port;
        cfg.prefer_tls = false;
        cfg.timeout_ms = 2000u;
        K93VNCClient *cli = k93_vnc_client_create(&cfg);
        TEST_ASSERT(cli != NULL && k93_vnc_connect(cli) == K93_VNC_OK, "adv VNC connected");
        int prc = k93_vnc_poll_message(cli, 2000u);
        if (mode == 0) {
            TEST_ASSERT(prc == K93_VNC_ERR_DECOMPRESS,
                        "VNC Zlib zip-bomb (excess decompressed bytes) hard-aborted");
        } else {
            TEST_ASSERT(prc == K93_VNC_ERR_BOUNDS,
                        "VNC oversized 1.8GB ServerCutText rejected immediately without blocking");
        }
        k93_vnc_client_destroy(cli);
        pthread_join(th, NULL);
        close(lfd);
    }
}

/* =========================================================================
 * Part 2: RustDesk Unit + Adversarial + Live 127.0.0.1 Loopback Tests
 * ========================================================================= */

static void on_rd_test_h264(const K93RDEncodedVideoFrame *f, void *ctx) {
    int *cnt = (int *)ctx;
    if (f && f->len > 0u) (*cnt)++;
}

static void test_rustdesk_unit_and_adversarial(void) {
    /* Protobuf writer/reader + adversarial truncated varint & bytes */
    uint8_t buf[128];
    K93PBWriter w;
    k93_pb_writer_init(&w, buf, sizeof(buf));
    TEST_ASSERT(k93_pb_write_uint64(&w, 1u, 987654321ull) == K93_RD_OK, "pb write uint64");
    TEST_ASSERT(k93_pb_write_sint32(&w, 2u, -12345) == K93_RD_OK, "pb write sint32");
    TEST_ASSERT(k93_pb_write_string(&w, 3u, "SubnetDesk") == K93_RD_OK, "pb write string");

    K93PBReader r;
    k93_pb_reader_init(&r, buf, w.pos);
    uint32_t fn = 0; uint8_t wt = 0; uint64_t uv = 0; char str[32];
    TEST_ASSERT(k93_pb_read_tag(&r, &fn, &wt) == K93_RD_OK && fn == 1u &&
                k93_pb_read_varint(&r, &uv) == K93_RD_OK && uv == 987654321ull, "pb read uint64");
    TEST_ASSERT(k93_pb_read_tag(&r, &fn, &wt) == K93_RD_OK && fn == 2u &&
                k93_pb_read_varint(&r, &uv) == K93_RD_OK && k93_pb_zigzag_decode32((uint32_t)uv) == -12345,
                "pb read zigzag sint32");
    TEST_ASSERT(k93_pb_read_tag(&r, &fn, &wt) == K93_RD_OK && fn == 3u &&
                k93_pb_read_string(&r, str, sizeof(str)) == K93_RD_OK && strcmp(str, "SubnetDesk") == 0,
                "pb read string");

    /* Adversarial oversized length-delimited field */
    uint8_t bad_pb[4] = { 0x1Au, 0xFFu, 0x7Fu, 0x00u }; /* field 3 bytes len=16383, only 1 byte left */
    k93_pb_reader_init(&r, bad_pb, sizeof(bad_pb));
    TEST_ASSERT(k93_pb_read_tag(&r, &fn, &wt) == K93_RD_OK, "bad_pb tag");
    const uint8_t *bp = NULL; size_t blen = 0;
    TEST_ASSERT(k93_pb_read_bytes(&r, &bp, &blen) != K93_RD_OK, "pb rejects truncated length-delimited field");

    /* BytesCodec framing */
    uint8_t fhdr[4]; size_t fhlen = 0, plen = 0, dlen = 0;
    TEST_ASSERT(k93_rd_frame_encode_header(50000u, fhdr, &fhlen) == K93_RD_OK &&
                k93_rd_frame_decode_header(fhdr, fhlen, &plen, &dlen) == K93_RD_OK && plen == 50000u,
                "BytesCodec 3-byte header roundtrip");
    TEST_ASSERT(k93_rd_frame_encode_header(K93_RD_MAX_PACKET_BYTES + 1u, fhdr, &fhlen) != K93_RD_OK,
                "BytesCodec rejects oversized packet");

    /* ChaCha20-Poly1305 & NaCl secretbox */
    uint8_t key[32], n12[12], n24[24], pt[20] = "K93RustDeskPayload!", ct[20], dec[20], tag[16], box[36];
    for (int i = 0; i < 32; i++) key[i] = (uint8_t)(0x20 + i);
    for (int i = 0; i < 12; i++) n12[i] = (uint8_t)(0x50 + i);
    for (int i = 0; i < 24; i++) n24[i] = (uint8_t)(0x70 + i);

    TEST_ASSERT(k93_rd_chacha20_poly1305_seal(key, n12, (const uint8_t *)"aad", 3u, pt, sizeof(pt), ct, tag) == K93_RD_OK &&
                k93_rd_chacha20_poly1305_open(key, n12, (const uint8_t *)"aad", 3u, ct, sizeof(ct), tag, dec) == K93_RD_OK &&
                memcmp(pt, dec, sizeof(pt)) == 0, "ChaCha20-Poly1305 roundtrip");
    tag[0] ^= 0x40u;
    TEST_ASSERT(k93_rd_chacha20_poly1305_open(key, n12, (const uint8_t *)"aad", 3u, ct, sizeof(ct), tag, dec) != K93_RD_OK,
                "ChaCha20-Poly1305 rejects bad tag");

    TEST_ASSERT(k93_rd_nacl_secretbox_seal(key, n24, pt, sizeof(pt), box) == K93_RD_OK &&
                k93_rd_nacl_secretbox_open(key, n24, box, sizeof(box), dec) == K93_RD_OK &&
                memcmp(pt, dec, sizeof(pt)) == 0, "NaCl secretbox roundtrip");
    box[20] ^= 0x02u;
    TEST_ASSERT(k93_rd_nacl_secretbox_open(key, n24, box, sizeof(box), dec) != K93_RD_OK,
                "NaCl secretbox rejects tampered ciphertext");

    /* H.264-only VideoFrame decoder accepts h264s (10) and rejects VP9/H.265/AV1 */
    uint8_t ef[32], frames[48], vf[64];
    K93PBWriter ew, fw, vw;
    k93_pb_writer_init(&ew, ef, sizeof(ef));
    const uint8_t nal[8] = { 0,0,0,1, 0x65,0x88,0x84,0x01 };
    k93_pb_write_bytes(&ew, 1u, nal, sizeof(nal));
    k93_pb_write_bool(&ew, 2u, true);
    k93_pb_writer_init(&fw, frames, sizeof(frames));
    k93_pb_write_bytes(&fw, 1u, ef, ew.pos);

    k93_pb_writer_init(&vw, vf, sizeof(vf));
    k93_pb_write_bytes(&vw, K93_RD_VF_H264S, frames, fw.pos);
    int hcnt = 0; uint32_t rej = 0;
    TEST_ASSERT(k93_rd_decode_video_frame(vf, vw.pos, on_rd_test_h264, &hcnt, &rej) == K93_RD_OK && hcnt == 1,
                "VideoFrame accepts h264s (field 10)");

    const uint32_t bad_codecs[3] = { K93_RD_VF_VP9S, K93_RD_VF_H265S, K93_RD_VF_AV1S };
    for (int i = 0; i < 3; i++) {
        k93_pb_writer_init(&vw, vf, sizeof(vf));
        k93_pb_write_bytes(&vw, bad_codecs[i], frames, fw.pos);
        rej = 0;
        TEST_ASSERT(k93_rd_decode_video_frame(vf, vw.pos, on_rd_test_h264, &hcnt, &rej) == K93_RD_ERR_UNSUPPORTED_CODEC &&
                    rej == bad_codecs[i], "VideoFrame explicitly rejects VP9/H.265/AV1");
    }

    /* Regression: long pw+salt (>512 bytes) MUST still incorporate salt */
    char long_pw[400], long_salt1[300], long_salt2[300];
    memset(long_pw, 'P', sizeof(long_pw) - 1u); long_pw[sizeof(long_pw) - 1u] = '\0';
    memset(long_salt1, 'A', sizeof(long_salt1) - 1u); long_salt1[sizeof(long_salt1) - 1u] = '\0';
    memset(long_salt2, 'B', sizeof(long_salt2) - 1u); long_salt2[sizeof(long_salt2) - 1u] = '\0';
    uint8_t lh1[32], lh2[32];
    k93_rd_compute_password_hash(long_pw, long_salt1, "chal", lh1);
    k93_rd_compute_password_hash(long_pw, long_salt2, "chal", lh2);
    TEST_ASSERT(memcmp(lh1, lh2, 32u) != 0, "RustDesk password hash preserves salt when pw+salt > 512");

    /* Regression: k93_rd_parse_socket_addr rejects trailing garbage in port and
     * handles 18-char ASCII IPv4:port without mangling it as binary IPv6 */
    char parsed_ip[64];
    uint16_t parsed_port = 0u;
    TEST_ASSERT(k93_rd_parse_socket_addr((const uint8_t *)"127.0.0.1:21118abc", 18u,
                                         parsed_ip, sizeof(parsed_ip), &parsed_port) != K93_RD_OK,
                "socket addr parser rejects 18-byte trailing garbage in port");
    TEST_ASSERT(k93_rd_parse_socket_addr((const uint8_t *)"127.0.0.1:21118x", 16u,
                                         parsed_ip, sizeof(parsed_ip), &parsed_port) != K93_RD_OK,
                "socket addr parser rejects 16-byte trailing garbage in port");
    TEST_ASSERT(k93_rd_parse_socket_addr((const uint8_t *)"198.51.100.2:21118", 18u,
                                         parsed_ip, sizeof(parsed_ip), &parsed_port) == K93_RD_OK &&
                strcmp(parsed_ip, "198.51.100.2") == 0 && parsed_port == 21118u,
                "socket addr parser handles 18-byte ASCII IPv4:port cleanly");
    const uint8_t raw_v6[18] = {
        0xFE, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
        0x52, 0x7E
    };
    TEST_ASSERT(k93_rd_parse_socket_addr(raw_v6, sizeof(raw_v6),
                                         parsed_ip, sizeof(parsed_ip), &parsed_port) == K93_RD_OK &&
                strcmp(parsed_ip, "fe80::1") == 0 && parsed_port == 21118u,
                "socket addr parser decodes binary 18-byte IPv6 + port");
    TEST_ASSERT(k93_rd_parse_socket_addr((const uint8_t *)"127.0.0.1:21118", 15u,
                                         parsed_ip, sizeof(parsed_ip), &parsed_port) == K93_RD_OK &&
                parsed_port == 21118u,
                "socket addr parser accepts clean host:port");
}

typedef struct MockRDServer {
    int  listen_fd;
    char password[32];
    uint8_t key[32];
    uint64_t tx_seq;
    uint64_t rx_seq;
    int  login_verified;
    int  saw_input;
} MockRDServer;

static int rd_srv_send_enc(MockRDServer *s, int fd, const uint8_t *msg, size_t len) {
    uint8_t nonce[12];
    memset(nonce, 0, sizeof(nonce));
    nonce[0] = 0x02u; /* Server -> Client direction domain separator */
    s->tx_seq++;
    for (int i = 0; i < 8; i++) nonce[4 + i] = (uint8_t)((s->tx_seq >> (i * 8)) & 0xFFu);

    uint8_t *out = (uint8_t *)malloc(len + 16u + 4u);
    if (!out) return -1;
    uint8_t hdr[4];
    size_t hlen = 0;
    k93_rd_frame_encode_header(len + 16u, hdr, &hlen);
    memcpy(out, hdr, hlen);
    k93_rd_chacha20_poly1305_seal(s->key, nonce, NULL, 0u, msg, len, out + hlen, out + hlen + len);
    ssize_t sn = send(fd, out, hlen + len + 16u, 0);
    free(out);
    return (sn == (ssize_t)(hlen + len + 16u)) ? 0 : -1;
}

static int rd_srv_recv_enc(MockRDServer *s, int fd, uint8_t *out, size_t cap, size_t *out_len) {
    uint8_t first = 0;
    if (read_exact_fd(fd, &first, 1u) != 0) return -1;
    size_t hlen = (size_t)(first & 0x03u) + 1u;
    uint8_t hbuf[4] = { first, 0, 0, 0 };
    if (hlen > 1u && read_exact_fd(fd, hbuf + 1, hlen - 1u) != 0) return -1;
    size_t pay_len = 0, dec_hlen = 0;
    if (k93_rd_frame_decode_header(hbuf, hlen, &pay_len, &dec_hlen) != K93_RD_OK) return -1;
    if (pay_len < 16u || pay_len - 16u > cap) return -1;
    uint8_t *raw = (uint8_t *)malloc(pay_len);
    if (!raw) return -1;
    int rc = read_exact_fd(fd, raw, pay_len);
    if (rc == 0) {
        uint8_t nonce[12];
        memset(nonce, 0, sizeof(nonce));
        nonce[0] = 0x01u; /* Client -> Server direction domain separator */
        s->rx_seq++;
        for (int i = 0; i < 8; i++) nonce[4 + i] = (uint8_t)((s->rx_seq >> (i * 8)) & 0xFFu);
        size_t pt_len = pay_len - 16u;
        rc = k93_rd_chacha20_poly1305_open(s->key, nonce, NULL, 0u, raw, pt_len, raw + pt_len, out);
        if (rc == K93_RD_OK) *out_len = pt_len;
    }
    free(raw);
    return rc;
}

static void *mock_rd_server_thread(void *arg) {
    MockRDServer *srv = (MockRDServer *)arg;
    int cfd = accept(srv->listen_fd, NULL, NULL);
    if (cfd < 0) return NULL;
    struct timeval tv = { 3, 0 };
    setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    uint8_t msg[512], sub[256], rx[1024];
    K93PBWriter w, sw;

    /* 1. Send Hash(salt="s1", challenge="c1") */
    k93_pb_writer_init(&sw, sub, sizeof(sub));
    k93_pb_write_string(&sw, 1u, "s1");
    k93_pb_write_string(&sw, 2u, "c1");
    k93_pb_writer_init(&w, msg, sizeof(msg));
    k93_pb_write_bytes(&w, K93_RD_MSG_HASH, sub, sw.pos);
    if (rd_srv_send_enc(srv, cfd, msg, w.pos) != 0) goto done;

    /* 2. Receive LoginRequest and verify salted SHA-256 password hash */
    size_t rlen = 0;
    if (rd_srv_recv_enc(srv, cfd, rx, sizeof(rx), &rlen) != 0) goto done;
    {
        uint8_t want_hash[32];
        k93_rd_compute_password_hash(srv->password, "s1", "c1", want_hash);
        /* Verify expected 32-byte hash appears inside LoginRequest */
        for (size_t i = 0; i + 32u <= rlen; i++) {
            if (memcmp(rx + i, want_hash, 32u) == 0) {
                srv->login_verified = 1;
                break;
            }
        }
    }

    /* 3. Send LoginResponse with PeerInfo */
    {
        uint8_t pi[128], lr[192];
        K93PBWriter piw, lrw;
        k93_pb_writer_init(&piw, pi, sizeof(pi));
        k93_pb_write_string(&piw, 1u, "alice");
        k93_pb_write_string(&piw, 2u, "MOCK-RUSTDESK");
        k93_pb_write_string(&piw, 3u, "Linux");
        k93_pb_writer_init(&lrw, lr, sizeof(lr));
        k93_pb_write_bytes(&lrw, 2u, pi, piw.pos);
        k93_pb_writer_init(&w, msg, sizeof(msg));
        k93_pb_write_bytes(&w, K93_RD_MSG_LOGIN_RESPONSE, lr, lrw.pos);
        if (rd_srv_send_enc(srv, cfd, msg, w.pos) != 0) goto done;
    }

    /* 4. Push H.264 VideoFrame.h264s (field 10) */
    {
        uint8_t ef[32], h264s[48], vf[64];
        K93PBWriter ew, hw, vw;
        const uint8_t nal[10] = { 0,0,0,1, 0x67,0x42,0xC0,0x1F, 0x65,0x88 };
        k93_pb_writer_init(&ew, ef, sizeof(ef));
        k93_pb_write_bytes(&ew, 1u, nal, sizeof(nal));
        k93_pb_write_bool(&ew, 2u, true);
        k93_pb_writer_init(&hw, h264s, sizeof(h264s));
        k93_pb_write_bytes(&hw, 1u, ef, ew.pos);
        k93_pb_writer_init(&vw, vf, sizeof(vf));
        k93_pb_write_bytes(&vw, K93_RD_VF_H264S, h264s, hw.pos);
        k93_pb_writer_init(&w, msg, sizeof(msg));
        k93_pb_write_bytes(&w, K93_RD_MSG_VIDEO_FRAME, vf, vw.pos);
        if (rd_srv_send_enc(srv, cfd, msg, w.pos) != 0) goto done;

        /* 5. Push forbidden VP9 frame to confirm client rejects non-H.264 over live socket */
        k93_pb_writer_init(&vw, vf, sizeof(vf));
        k93_pb_write_bytes(&vw, K93_RD_VF_VP9S, h264s, hw.pos);
        k93_pb_writer_init(&w, msg, sizeof(msg));
        k93_pb_write_bytes(&w, K93_RD_MSG_VIDEO_FRAME, vf, vw.pos);
        if (rd_srv_send_enc(srv, cfd, msg, w.pos) != 0) goto done;
    }

    /* 6. Receive client messages (H.264 option re-assert + refresh + MouseEvent) */
    for (int k = 0; k < 6; k++) {
        if (rd_srv_recv_enc(srv, cfd, rx, sizeof(rx), &rlen) != 0) break;
        K93PBReader pr;
        k93_pb_reader_init(&pr, rx, rlen);
        uint32_t fn = 0; uint8_t wt = 0;
        if (k93_pb_read_tag(&pr, &fn, &wt) == K93_RD_OK &&
            (fn == K93_RD_MSG_MOUSE_EVENT || fn == K93_RD_MSG_KEY_EVENT)) {
            srv->saw_input = 1;
            break;
        }
    }

done:
    close(cfd);
    return NULL;
}

typedef struct RDCbState {
    int  h264_frames;
    int  rejected_codecs;
    char peer_host[64];
} RDCbState;

static void on_rd_video_cb(const K93DeskVideoFrame *f, void *ctx) {
    RDCbState *s = (RDCbState *)ctx;
    if (f && f->length > 0u) s->h264_frames++;
}

static void on_rd_peer_cb(const K93RDPeerInfo *info, void *ctx) {
    RDCbState *s = (RDCbState *)ctx;
    if (info) snprintf(s->peer_host, sizeof(s->peer_host), "%s", info->hostname);
}

static void on_rd_reject_cb(uint32_t field, void *ctx) {
    RDCbState *s = (RDCbState *)ctx;
    if (field == K93_RD_VF_VP9S) s->rejected_codecs++;
}

static void test_rustdesk_loopback_roundtrip(void) {
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    TEST_ASSERT(lfd >= 0, "create RustDesk loopback socket");
    if (lfd < 0) return;
    int yes = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    TEST_ASSERT(bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) == 0 && listen(lfd, 2) == 0,
                "bind & listen RustDesk loopback");
    socklen_t alen = sizeof(addr);
    getsockname(lfd, (struct sockaddr *)&addr, &alen);
    uint16_t port = ntohs(addr.sin_port);

    MockRDServer srv;
    memset(&srv, 0, sizeof(srv));
    srv.listen_fd = lfd;
    strncpy(srv.password, "rd-secret-2026", sizeof(srv.password) - 1u);
    for (int i = 0; i < 32; i++) srv.key[i] = (uint8_t)(0xA1u + i);

    pthread_t th;
    pthread_create(&th, NULL, mock_rd_server_thread, &srv);

    RDCbState cbs;
    memset(&cbs, 0, sizeof(cbs));
    K93RDConfig cfg;
    k93_rd_config_init(&cfg);
    cfg.mode = K93_RD_MODE_DIRECT_LAN;
    strncpy(cfg.host, "127.0.0.1", sizeof(cfg.host) - 1u);
    cfg.port = port;
    strncpy(cfg.password, "rd-secret-2026", sizeof(cfg.password) - 1u);
    cfg.cipher_mode = K93_RD_CIPHER_CHACHA20_POLY1305;
    cfg.has_preshared_key = true;
    memcpy(cfg.preshared_key, srv.key, 32u);
    cfg.timeout_ms = 3000u;
    cfg.callbacks.on_video_frame = on_rd_video_cb;
    cfg.callbacks.on_peer_info = on_rd_peer_cb;
    cfg.callbacks.on_codec_rejected = on_rd_reject_cb;
    cfg.callbacks.user_ctx = &cbs;

    K93RDClient *cli = k93_rd_client_create(&cfg);
    TEST_ASSERT(cli != NULL, "RustDesk client created");
    TEST_ASSERT(k93_rd_connect(cli) == K93_RD_OK && k93_rd_is_connected(cli) && k93_rd_is_encrypted(cli),
                "loopback encrypted Direct LAN RustDesk login succeeded");
    TEST_ASSERT(strcmp(cbs.peer_host, "MOCK-RUSTDESK") == 0, "PeerInfo received");

    /* Poll H.264 frame (accepted) and VP9 frame (explicitly rejected!) */
    TEST_ASSERT(k93_rd_poll_message(cli, 2000u) == 1 && cbs.h264_frames == 1,
                "loopback received H.264 VideoFrame.h264s");
    TEST_ASSERT(k93_rd_poll_message(cli, 2000u) == K93_RD_ERR_UNSUPPORTED_CODEC &&
                cbs.rejected_codecs == 1 && k93_rd_rejected_non_h264_count(cli) == 1u,
                "loopback explicitly rejected VP9 frame on Apple A5");

    /* Send MouseEvent */
    K93DeskInputEvent ev;
    memset(&ev, 0, sizeof(ev));
    ev.kind = K93_DESK_INPUT_POINTER_ABS;
    ev.x = 512; ev.y = 384; ev.desktop_width = 1024u; ev.desktop_height = 768u;
    TEST_ASSERT(k93_rd_send_input_event(cli, &ev) == K93_RD_OK, "send encrypted RustDesk MouseEvent");

    pthread_join(th, NULL);
    k93_rd_client_destroy(cli);
    close(lfd);

    TEST_ASSERT(srv.login_verified == 1 && srv.saw_input == 1,
                "mock RustDesk server verified encrypted login + input roundtrip");
}

/* Adversarial RustDesk loopback: plaintext downgrade & cross-direction reflection rejection */
typedef struct MockRDAdversarial {
    int     listen_fd;
    int     mode; /* 0 = plaintext HASH downgrade, 1 = reflected client-direction nonce */
    uint8_t key[32];
} MockRDAdversarial;

static void *mock_rd_adv_thread(void *arg) {
    MockRDAdversarial *adv = (MockRDAdversarial *)arg;
    int cfd = accept(adv->listen_fd, NULL, NULL);
    if (cfd < 0) return NULL;
    uint8_t msg[128], sub[64];
    K93PBWriter w, sw;
    k93_pb_writer_init(&sw, sub, sizeof(sub));
    k93_pb_write_string(&sw, 1u, "s1");
    k93_pb_write_string(&sw, 2u, "c1");
    k93_pb_writer_init(&w, msg, sizeof(msg));
    k93_pb_write_bytes(&w, K93_RD_MSG_HASH, sub, sw.pos);

    if (adv->mode == 0) {
        /* Plaintext BytesCodec frame (no SIGNED_ID / PUBLIC_KEY key exchange) */
        uint8_t hdr[4];
        size_t hlen = 0u;
        k93_rd_frame_encode_header(w.pos, hdr, &hlen);
        (void)send(cfd, hdr, hlen, 0);
        (void)send(cfd, msg, w.pos, 0);
    } else {
        /* Encrypt with wrong (client->server = 0x01) direction byte to simulate reflection */
        uint8_t nonce[12];
        memset(nonce, 0, sizeof(nonce));
        nonce[0] = 0x01u;
        nonce[4] = 0x01u;
        uint8_t enc[256], hdr[4];
        size_t hlen = 0u;
        k93_rd_frame_encode_header(w.pos + 16u, hdr, &hlen);
        k93_rd_chacha20_poly1305_seal(adv->key, nonce, NULL, 0u, msg, w.pos, enc, enc + w.pos);
        (void)send(cfd, hdr, hlen, 0);
        (void)send(cfd, enc, w.pos + 16u, 0);
    }
    close(cfd);
    return NULL;
}

static void test_rustdesk_adversarial_security(void) {
    for (int mode = 0; mode < 2; mode++) {
        int lfd = socket(AF_INET, SOCK_STREAM, 0);
        if (lfd < 0) return;
        int yes = 1;
        setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        if (bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(lfd, 2) != 0) {
            close(lfd);
            return;
        }
        socklen_t alen = sizeof(addr);
        getsockname(lfd, (struct sockaddr *)&addr, &alen);
        uint16_t port = ntohs(addr.sin_port);

        MockRDAdversarial adv;
        memset(&adv, 0, sizeof(adv));
        adv.listen_fd = lfd;
        adv.mode = mode;
        for (int i = 0; i < 32; i++) adv.key[i] = (uint8_t)(0x55u + i);
        pthread_t th;
        pthread_create(&th, NULL, mock_rd_adv_thread, &adv);

        K93RDConfig cfg;
        k93_rd_config_init(&cfg);
        cfg.mode = K93_RD_MODE_DIRECT_LAN;
        strncpy(cfg.host, "127.0.0.1", sizeof(cfg.host) - 1u);
        cfg.port = port;
        cfg.cipher_mode = K93_RD_CIPHER_CHACHA20_POLY1305;
        cfg.timeout_ms = 2000u;
        if (mode == 1) {
            cfg.has_preshared_key = true;
            memcpy(cfg.preshared_key, adv.key, 32u);
        }

        K93RDClient *cli = k93_rd_client_create(&cfg);
        int rc = k93_rd_connect(cli);
        if (mode == 0) {
            TEST_ASSERT(rc == K93_RD_ERR_CRYPTO,
                        "RustDesk refuses silent plaintext downgrade when encryption required");
        } else {
            TEST_ASSERT(rc == K93_RD_ERR_CRYPTO,
                        "RustDesk rejects reflected client-direction AEAD frame");
        }
        k93_rd_client_destroy(cli);
        pthread_join(th, NULL);
        close(lfd);
    }
}

int main(void) {
    test_vnc_unit_and_adversarial();
    test_vnc_loopback_roundtrip();
    test_vnc_adversarial_loopback();
    test_rustdesk_unit_and_adversarial();
    test_rustdesk_loopback_roundtrip();
    test_rustdesk_adversarial_security();

    printf("test_vnc_rustdesk: passed=%d failed=%d\n", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
