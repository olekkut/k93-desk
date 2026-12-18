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
#include <time.h>
#include <unistd.h>

#include "miniz.h"
#include "core/K93Crypto.h"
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

    /* macOS Screen Sharing RFB 003.889 parsing & RFB 003.008 response */
    TEST_ASSERT(k93_vnc_parse_protocol_version((const uint8_t *)"RFB 003.889\n", &maj, &min) == 0 &&
                maj == 3 && min == 889, "parse macOS RFB 3.889 banner");
    k93_vnc_format_protocol_version(3, 889, banner);
    TEST_ASSERT(memcmp(banner, "RFB 003.008\n", 12u) == 0, "format RFB 3.889 responds RFB 3.8");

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

    /* Pixel conversion: macOS 32bpp BGRA/BGRX, big-endian XRGB, and 16bpp RGB565 */
    K93VNCPixelFormat pf = { 32u, 24u, 0u, 1u, 255u, 255u, 255u, 16u, 8u, 0u };
    uint8_t bgrx[4] = { 0x10u, 0x20u, 0x30u, 0x00u };
    uint8_t rgba[4] = { 0 };
    k93_vnc_convert_pixel_to_rgba(bgrx, &pf, rgba);
    TEST_ASSERT(rgba[0] == 0x30u && rgba[1] == 0x20u && rgba[2] == 0x10u && rgba[3] == 0xFFu,
                "pixel format macOS 32bpp BGRA/BGRX conversion exact");

    K93VNCPixelFormat pf_be = { 32u, 24u, 1u, 1u, 255u, 255u, 255u, 16u, 8u, 0u };
    uint8_t be_xrgb[4] = { 0x00u, 0xAAu, 0xBBu, 0xCCu };
    k93_vnc_convert_pixel_to_rgba(be_xrgb, &pf_be, rgba);
    TEST_ASSERT(rgba[0] == 0xAAu && rgba[1] == 0xBBu && rgba[2] == 0xCCu && rgba[3] == 0xFFu,
                "pixel format 32bpp big-endian XRGB conversion exact");

    K93VNCPixelFormat pf_565 = { 16u, 16u, 0u, 1u, 31u, 63u, 31u, 11u, 5u, 0u };
    uint8_t rgb565_red[2] = { 0x00u, 0xF8u }; /* R=31, G=0, B=0 */
    k93_vnc_convert_pixel_to_rgba(rgb565_red, &pf_565, rgba);
    TEST_ASSERT(rgba[0] == 0xFFu && rgba[1] == 0x00u && rgba[2] == 0x00u && rgba[3] == 0xFFu,
                "pixel format 16bpp RGB565 conversion exact");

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

    /* v1.2.0: 16-bit RGB565 channel packing (no R/B swap) & macOS modifier keysyms */
    TEST_ASSERT(k93_vnc_rgba_to_rgb565(0xFFu, 0x00u, 0x00u) == 0xF800u &&
                k93_vnc_rgba_to_rgb565(0x00u, 0xFFu, 0x00u) == 0x07E0u &&
                k93_vnc_rgba_to_rgb565(0x00u, 0x00u, 0xFFu) == 0x001Fu &&
                k93_vnc_rgba_to_rgb565(0xFFu, 0xFFu, 0xFFu) == 0xFFFFu,
                "RGB565 R5G6B5 packing exact (no red/blue swap)");
    TEST_ASSERT(k93_vnc_convert_pixel_to_rgb565(rgb565_red, &pf_565) == 0xF800u,
                "convert 16bpp RGB565 pixel to RGB565 exact");
    uint8_t bgrx_green[4] = { 0x00u, 0xFFu, 0x00u, 0x00u };
    TEST_ASSERT(k93_vnc_convert_pixel_to_rgb565(bgrx_green, &pf) == 0x07E0u,
                "convert 32bpp macOS BGRX green pixel to RGB565 exact");
    TEST_ASSERT(k93_vnc_modifier_to_keysym(K93_DESK_MOD_SUPER, true) == 0xFFE7u &&
                k93_vnc_modifier_to_keysym(K93_DESK_MOD_SUPER, false) == 0xFFEBu &&
                k93_vnc_modifier_to_keysym(K93_DESK_MOD_ALT, true) == 0xFFE9u,
                "macOS Command/Super (0xFFE7) vs X11 Super (0xFFEB) modifier keysyms exact");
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

/* =========================================================================
 * Part 1B: macOS Screen Sharing (RFB 003.889 + Apple ARD Type 30 + Hextile)
 * ========================================================================= */

static void fill_prime_512(uint8_t p[64]) {
    /* 2^512 - 569 (verified 512-bit prime) */
    memset(p, 0xFF, 64u);
    p[62] = 0xFDu;
    p[63] = 0xC7u;
}

static void fill_prime_1024(uint8_t p[128]) {
    /* 2^1024 - 105 (verified 1024-bit prime) */
    memset(p, 0xFF, 128u);
    p[127] = 0x97u;
}

static void test_vnc_ard_crypto_unit(void) {
    /* Small modular exponentiation vectors */
    const uint8_t b1[1] = { 2u };
    const uint8_t e1[1] = { 10u };
    const uint8_t m1[2] = { 0x03u, 0xE8u }; /* 1000 */
    uint8_t out2[2] = { 0 };
    TEST_ASSERT(k93_vnc_ard_modexp(b1, 1u, e1, 1u, m1, 2u, out2, 2u) == 0 &&
                out2[0] == 0x00u && out2[1] == 0x18u,
                "ARD modexp 2^10 mod 1000 == 24");

    const uint8_t b2[1] = { 5u };
    const uint8_t e2[1] = { 3u };
    const uint8_t m2[1] = { 13u };
    uint8_t out1[1] = { 0 };
    TEST_ASSERT(k93_vnc_ard_modexp(b2, 1u, e2, 1u, m2, 1u, out1, 1u) == 0 &&
                out1[0] == 8u,
                "ARD modexp 5^3 mod 13 == 8");

    const uint8_t b3[2] = { 0x00u, 0x02u };
    const uint8_t e3[2] = { 0x00u, 0x10u }; /* 16 */
    const uint8_t m3[2] = { 0xFFu, 0xFBu }; /* 65531 */
    uint8_t out4[4] = { 0xAAu, 0xAAu, 0xAAu, 0xAAu };
    TEST_ASSERT(k93_vnc_ard_modexp(b3, 2u, e3, 2u, m3, 2u, out4, 4u) == 0 &&
                out4[0] == 0u && out4[1] == 0u && out4[2] == 0u && out4[3] == 5u,
                "ARD modexp 2^16 mod 65531 == 5 with big-endian zero padding");

    /* Invalid arguments rejected */
    const uint8_t zero_mod[2] = { 0u, 0u };
    TEST_ASSERT(k93_vnc_ard_modexp(b1, 1u, e1, 1u, zero_mod, 2u, out2, 2u) != 0,
                "ARD modexp rejects zero modulus");
    TEST_ASSERT(k93_vnc_ard_modexp(NULL, 1u, e1, 1u, m1, 2u, out2, 2u) != 0 &&
                k93_vnc_ard_modexp(b1, 1u, e1, 1u, m1, 2u, out2, 0u) != 0,
                "ARD modexp rejects NULL / zero out_len");

    /* 512-bit (64-byte) & 1024-bit (128-byte) Diffie-Hellman key agreement */
    uint8_t p64[64], priv_a64[64], priv_b64[64], pub_a64[64], pub_b64[64], sec_a64[64], sec_b64[64];
    fill_prime_512(p64);
    for (size_t i = 0; i < 64u; i++) {
        priv_a64[i] = (uint8_t)((i * 7u + 19u) & 0xFFu);
        priv_b64[i] = (uint8_t)((i * 13u + 41u) & 0xFFu);
    }
    priv_a64[0] = 0x3Au;
    priv_b64[0] = 0x5Bu;
    const uint8_t gen2[2] = { 0x00u, 0x02u };
    TEST_ASSERT(k93_vnc_ard_modexp(gen2, 2u, priv_a64, 64u, p64, 64u, pub_a64, 64u) == 0 &&
                k93_vnc_ard_modexp(gen2, 2u, priv_b64, 64u, p64, 64u, pub_b64, 64u) == 0 &&
                k93_vnc_ard_modexp(pub_b64, 64u, priv_a64, 64u, p64, 64u, sec_a64, 64u) == 0 &&
                k93_vnc_ard_modexp(pub_a64, 64u, priv_b64, 64u, p64, 64u, sec_b64, 64u) == 0 &&
                memcmp(sec_a64, sec_b64, 64u) == 0,
                "ARD 64-byte (512-bit) DH shared secret agreement exact");

    uint8_t p128[128], priv_a[128], priv_b[128], pub_a[128], pub_b[128], sec_a[128], sec_b[128];
    fill_prime_1024(p128);
    for (size_t i = 0; i < 128u; i++) {
        priv_a[i] = (uint8_t)((i * 11u + 23u) & 0xFFu);
        priv_b[i] = (uint8_t)((i * 17u + 53u) & 0xFFu);
    }
    priv_a[0] = 0x2Cu;
    priv_b[0] = 0x6Du;
    TEST_ASSERT(k93_vnc_ard_modexp(gen2, 2u, priv_a, 128u, p128, 128u, pub_a, 128u) == 0 &&
                k93_vnc_ard_modexp(gen2, 2u, priv_b, 128u, p128, 128u, pub_b, 128u) == 0 &&
                k93_vnc_ard_modexp(pub_b, 128u, priv_a, 128u, p128, 128u, sec_a, 128u) == 0 &&
                k93_vnc_ard_modexp(pub_a, 128u, priv_b, 128u, p128, 128u, sec_b, 128u) == 0 &&
                memcmp(sec_a, sec_b, 128u) == 0,
                "ARD 128-byte (1024-bit) DH shared secret agreement exact");

    /* AES-128-ECB encrypt/decrypt exact vector + avalanche check */
    const uint8_t aes_key[16] = {
        0x10u, 0x11u, 0x12u, 0x13u, 0x14u, 0x15u, 0x16u, 0x17u,
        0x18u, 0x19u, 0x1Au, 0x1Bu, 0x1Cu, 0x1Du, 0x1Eu, 0x1Fu
    };
    const uint8_t aes_pt[16] = {
        'K','9','3','D','e','s','k','A','R','D','B','l','o','c','k','!'
    };
    const uint8_t aes_exp[16] = {
        0xF6u, 0x45u, 0xD3u, 0x95u, 0xF7u, 0x8Cu, 0x74u, 0xEDu,
        0xA4u, 0x11u, 0xB7u, 0x00u, 0x75u, 0x4Fu, 0x22u, 0xFDu
    };
    uint8_t aes_ct[16] = { 0 }, aes_dec[16] = { 0 }, aes_ct2[16] = { 0 };
    k93_vnc_aes128_ecb_encrypt_block(aes_key, aes_pt, aes_ct);
    TEST_ASSERT(memcmp(aes_ct, aes_exp, 16u) == 0, "AES-128-ECB encrypt matches OpenSSL reference");
    k93_vnc_aes128_ecb_decrypt_block(aes_key, aes_ct, aes_dec);
    TEST_ASSERT(memcmp(aes_dec, aes_pt, 16u) == 0, "AES-128-ECB decrypt roundtrip exact");

    uint8_t pt_flip[16];
    memcpy(pt_flip, aes_pt, 16u);
    pt_flip[0] ^= 0x01u;
    k93_vnc_aes128_ecb_encrypt_block(aes_key, pt_flip, aes_ct2);
    TEST_ASSERT(memcmp(aes_ct, aes_ct2, 16u) != 0, "AES-128-ECB ciphertext changes on 1-bit flip");

    /* ARD 128-byte credential encryption + MD5(shared_secret) decryption check */
    uint8_t ct128[128], pt128[128], md5_key[16];
    TEST_ASSERT(k93_vnc_ard_encrypt_credentials(sec_a64, sizeof(sec_a64),
                                                "testmac", "ard-pass-11", ct128) == 0,
                "ARD encrypt_credentials returns 0");
    k93_md5(sec_a64, sizeof(sec_a64), md5_key);
    for (size_t blk = 0; blk < 128u; blk += 16u) {
        k93_vnc_aes128_ecb_decrypt_block(md5_key, ct128 + blk, pt128 + blk);
    }
    TEST_ASSERT(memchr(pt128, '\0', 64u) != NULL && strcmp((const char *)pt128, "testmac") == 0,
                "ARD decrypted username in bytes 0..63 exact");
    TEST_ASSERT(memchr(pt128 + 64u, '\0', 64u) != NULL &&
                strcmp((const char *)(pt128 + 64u), "ard-pass-11") == 0,
                "ARD decrypted password in bytes 64..127 exact");

    /* Overlong username/password (>63 chars) safely truncated + NUL-terminated */
    char long_u[80], long_p[80];
    memset(long_u, 'u', 79u); long_u[79] = '\0';
    memset(long_p, 'p', 79u); long_p[79] = '\0';
    TEST_ASSERT(k93_vnc_ard_encrypt_credentials(sec_a64, sizeof(sec_a64), long_u, long_p, ct128) == 0,
                "ARD encrypt_credentials handles overlong strings safely");
    for (size_t blk = 0; blk < 128u; blk += 16u) {
        k93_vnc_aes128_ecb_decrypt_block(md5_key, ct128 + blk, pt128 + blk);
    }
    TEST_ASSERT(pt128[63] == '\0' && strlen((const char *)pt128) == 63u &&
                pt128[127] == '\0' && strlen((const char *)(pt128 + 64u)) == 63u,
                "ARD overlong username/password safely truncated to 63 chars + NUL");

    /* ARD modexp edge cases: even modulus, mod==1, exp==0, base==0, base>=mod,
     * leading zero bytes, out_len bounds, oversized key_len, and in-place aliasing */
    {
        const uint8_t b_3[1] = { 3u }, e_5[1] = { 5u }, m_4[1] = { 4u };
        uint8_t r1[1] = { 0u };
        TEST_ASSERT(k93_vnc_ard_modexp(b_3, 1u, e_5, 1u, m_4, 1u, r1, 1u) == K93_VNC_OK && r1[0] == 3u,
                    "ARD modexp even modulus 3^5 mod 4 == 3");

        const uint8_t b_7[1] = { 7u }, e_13[1] = { 13u }, m_100[1] = { 100u };
        TEST_ASSERT(k93_vnc_ard_modexp(b_7, 1u, e_13, 1u, m_100, 1u, r1, 1u) == K93_VNC_OK && r1[0] == 7u,
                    "ARD modexp even modulus 7^13 mod 100 == 7");

        const uint8_t m_one[2] = { 0x00u, 0x01u };
        const uint8_t e_zero[1] = { 0u };
        const uint8_t b_zero[1] = { 0u };
        uint8_t r2[2] = { 0xFFu, 0xFFu };
        TEST_ASSERT(k93_vnc_ard_modexp(b2, 1u, e2, 1u, m_one, 2u, r2, 2u) == K93_VNC_OK &&
                    r2[0] == 0u && r2[1] == 0u,
                    "ARD modexp mod==1 returns 0");
        TEST_ASSERT(k93_vnc_ard_modexp(b_zero, 1u, e_zero, 1u, m_one, 2u, r2, 2u) == K93_VNC_OK &&
                    r2[0] == 0u && r2[1] == 0u,
                    "ARD modexp 0^0 mod 1 == 0");
        TEST_ASSERT(k93_vnc_ard_modexp(b2, 1u, e_zero, 1u, m2, 1u, r1, 1u) == K93_VNC_OK && r1[0] == 1u,
                    "ARD modexp 5^0 mod 13 == 1");
        TEST_ASSERT(k93_vnc_ard_modexp(b_zero, 1u, e_zero, 1u, m2, 1u, r1, 1u) == K93_VNC_OK && r1[0] == 1u,
                    "ARD modexp 0^0 mod 13 == 1");
        TEST_ASSERT(k93_vnc_ard_modexp(b_zero, 1u, e_5, 1u, m2, 1u, r1, 1u) == K93_VNC_OK && r1[0] == 0u,
                    "ARD modexp 0^5 mod 13 == 0");

        const uint8_t b_25[1] = { 25u }, e_2[1] = { 2u };
        TEST_ASSERT(k93_vnc_ard_modexp(b_25, 1u, e_2, 1u, m2, 1u, r1, 1u) == K93_VNC_OK && r1[0] == 1u,
                    "ARD modexp base>=mod: 25^2 mod 13 == 1");

        const uint8_t b_lz[4] = { 0u, 0u, 0u, 5u };
        const uint8_t m_lz[4] = { 0u, 0u, 0u, 13u };
        TEST_ASSERT(k93_vnc_ard_modexp(b_lz, 4u, e2, 1u, m_lz, 4u, r2, 2u) == K93_VNC_OK &&
                    r2[0] == 0u && r2[1] == 8u,
                    "ARD modexp handles leading zero bytes in base & modulus");

        /* out_len too small for result 0x0100 (256) */
        const uint8_t b_16[1] = { 16u }, m_500[2] = { 0x01u, 0xF4u };
        TEST_ASSERT(k93_vnc_ard_modexp(b_16, 1u, e_2, 1u, m_500, 2u, r1, 1u) == K93_VNC_ERR_BOUNDS,
                    "ARD modexp rejects out_len too small for result");

        /* Over-maximum modulus (> 512 bytes) rejected */
        uint8_t huge_mod[513];
        memset(huge_mod, 0xFFu, sizeof(huge_mod));
        TEST_ASSERT(k93_vnc_ard_modexp(b2, 1u, e2, 1u, huge_mod, sizeof(huge_mod), r1, 1u) != K93_VNC_OK,
                    "ARD modexp rejects modulus > 512 bytes");

        /* In-place aliasing (out == base) */
        uint8_t alias_buf[2] = { 0x00u, 0x05u };
        TEST_ASSERT(k93_vnc_ard_modexp(alias_buf, 2u, e2, 1u, m2, 1u, alias_buf, 2u) == K93_VNC_OK &&
                    alias_buf[0] == 0u && alias_buf[1] == 8u,
                    "ARD modexp handles in-place aliasing out == base");
    }

    /* Pixel conversion safety: max==0 and shift>=32 must never divide by zero or UB */
    {
        K93VNCPixelFormat bad_pf;
        memset(&bad_pf, 0, sizeof(bad_pf));
        bad_pf.bits_per_pixel = 32u;
        bad_pf.depth = 24u;
        bad_pf.true_colour_flag = 1u;
        bad_pf.red_max = 0u;
        bad_pf.green_max = 0u;
        bad_pf.blue_max = 0u;
        bad_pf.red_shift = 40u;
        bad_pf.green_shift = 32u;
        bad_pf.blue_shift = 255u;
        const uint8_t px4[4] = { 0xFFu, 0xAAu, 0x55u, 0x11u };
        uint8_t rgba[4] = { 0xCCu, 0xCCu, 0xCCu, 0x00u };
        k93_vnc_convert_pixel_to_rgba(px4, &bad_pf, rgba);
        TEST_ASSERT(rgba[0] == 0u && rgba[1] == 0u && rgba[2] == 0u && rgba[3] == 0xFFu,
                    "pixel conversion handles *_max==0 and shift>=32 safely");
    }

    /* Pre-connect interrupt preservation (cancellation before connect must abort immediately) */
    {
        K93VNCConfig cfg;
        k93_vnc_config_init(&cfg);
        snprintf(cfg.host, sizeof(cfg.host), "127.0.0.1");
        cfg.port = 5900u;
        cfg.timeout_ms = 500u;
        K93VNCClient *cli = k93_vnc_client_create(&cfg);
        TEST_ASSERT(cli != NULL, "pre-interrupt VNC client created");
        if (cli) {
            k93_vnc_interrupt(cli);
            TEST_ASSERT(k93_vnc_connect(cli) == K93_VNC_ERR_CLOSED,
                        "VNC k93_vnc_connect respects prior k93_vnc_interrupt immediately");
            k93_vnc_client_destroy(cli);
        }
    }
}

static void encode_rgb_for_pf(uint8_t r, uint8_t g, uint8_t b,
                              const K93VNCPixelFormat *pf,
                              uint8_t out[4]) {
    uint32_t rv = (pf->red_max == 255u) ? (uint32_t)r : ((uint32_t)r * pf->red_max / 255u);
    uint32_t gv = (pf->green_max == 255u) ? (uint32_t)g : ((uint32_t)g * pf->green_max / 255u);
    uint32_t bv = (pf->blue_max == 255u) ? (uint32_t)b : ((uint32_t)b * pf->blue_max / 255u);
    uint32_t v = (rv << pf->red_shift) | (gv << pf->green_shift) | (bv << pf->blue_shift);
    if (pf->big_endian_flag) {
        out[0] = (uint8_t)((v >> 24) & 0xFFu);
        out[1] = (uint8_t)((v >> 16) & 0xFFu);
        out[2] = (uint8_t)((v >> 8) & 0xFFu);
        out[3] = (uint8_t)(v & 0xFFu);
    } else {
        out[0] = (uint8_t)(v & 0xFFu);
        out[1] = (uint8_t)((v >> 8) & 0xFFu);
        out[2] = (uint8_t)((v >> 16) & 0xFFu);
        out[3] = (uint8_t)((v >> 24) & 0xFFu);
    }
}

typedef struct MockMacOSARDServer {
    int  listen_fd;
    char expected_user[64];
    char expected_pass[64];
    int  saw_rfb38;
    int  saw_ard_selected;
    int  auth_ok;
    int  auth_rejected;
    int  saw_set_pf;
    int  saw_hextile_enc;
    int  saw_fb_req;
    char got_user[64];
    char got_pass[64];
} MockMacOSARDServer;

static void *mock_macos_ard_server_thread(void *arg) {
    MockMacOSARDServer *srv = (MockMacOSARDServer *)arg;
    int cfd = accept(srv->listen_fd, NULL, NULL);
    if (cfd < 0) return NULL;
    struct timeval tv = { 5, 0 };
    setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    uint8_t buf[512];

    /* 1. Advertise macOS Screen Sharing RFB 003.889 banner */
    (void)send(cfd, "RFB 003.889\n", 12u, 0);
    if (read_exact_fd(cfd, buf, 12u) != 0) goto done;
    if (memcmp(buf, "RFB 003.008\n", 12u) == 0) {
        srv->saw_rfb38 = 1;
    }

    /* 2. Offer Apple security types including ARD (30) */
    uint8_t sec_list[3] = { 2u, 35u, (uint8_t)K93_VNC_SEC_ARD };
    (void)send(cfd, sec_list, sizeof(sec_list), 0);
    if (read_exact_fd(cfd, buf, 1u) != 0) goto done;
    if (buf[0] != (uint8_t)K93_VNC_SEC_ARD) goto done;
    srv->saw_ard_selected = 1;

    /* 3. Apple ARD Type 30 DH parameters: generator=2, key_length=128, prime[128], server_pub[128] */
    uint8_t prime[128], srv_priv[128], srv_pub[128];
    fill_prime_1024(prime);
    for (size_t i = 0; i < 128u; i++) {
        srv_priv[i] = (uint8_t)((i * 29u + 7u) & 0xFFu);
    }
    srv_priv[0] = 0x41u;
    const uint8_t gen_bytes[2] = { 0x00u, 0x02u };
    if (k93_vnc_ard_modexp(gen_bytes, 2u, srv_priv, 128u, prime, 128u, srv_pub, 128u) != 0) {
        goto done;
    }

    uint8_t dh_msg[4 + 128 + 128];
    put_be16(dh_msg + 0, 2u);    /* generator */
    put_be16(dh_msg + 2, 128u);  /* key_length */
    memcpy(dh_msg + 4, prime, 128u);
    memcpy(dh_msg + 132, srv_pub, 128u);
    (void)send(cfd, dh_msg, sizeof(dh_msg), 0);

    /* 4. Read client [encrypted_128_bytes | client_pub[128]] */
    uint8_t cli_enc[128], cli_pub[128];
    if (read_exact_fd(cfd, cli_enc, 128u) != 0) goto done;
    if (read_exact_fd(cfd, cli_pub, 128u) != 0) goto done;

    /* Compute shared = client_pub^srv_priv mod prime, aes_key = MD5(shared) */
    uint8_t shared[128], aes_key[16], plain[128];
    if (k93_vnc_ard_modexp(cli_pub, 128u, srv_priv, 128u, prime, 128u, shared, 128u) != 0) {
        goto done;
    }
    k93_md5(shared, sizeof(shared), aes_key);
    for (size_t blk = 0; blk < 128u; blk += 16u) {
        k93_vnc_aes128_ecb_decrypt_block(aes_key, cli_enc + blk, plain + blk);
    }

    bool nul_ok = (memchr(plain, '\0', 64u) != NULL) && (memchr(plain + 64u, '\0', 64u) != NULL);
    if (nul_ok) {
        snprintf(srv->got_user, sizeof(srv->got_user), "%.63s", (const char *)plain);
        snprintf(srv->got_pass, sizeof(srv->got_pass), "%.63s", (const char *)(plain + 64u));
    }

    if (!nul_ok ||
        strcmp(srv->got_user, srv->expected_user) != 0 ||
        strcmp(srv->got_pass, srv->expected_pass) != 0) {
        srv->auth_rejected = 1;
        const char *reason = "Invalid ARD credentials";
        uint8_t fail_msg[8 + 32];
        put_be32(fail_msg + 0, 1u);
        put_be32(fail_msg + 4, (uint32_t)strlen(reason));
        memcpy(fail_msg + 8, reason, strlen(reason));
        (void)send(cfd, fail_msg, 8u + strlen(reason), 0);
        goto done;
    }

    srv->auth_ok = 1;
    uint8_t sec_ok[4] = { 0, 0, 0, 0 };
    (void)send(cfd, sec_ok, 4u, 0);

    /* 5. ClientInit (1B) -> ServerInit (64x48 macOS native 32bpp BGRA/BGRX) */
    if (read_exact_fd(cfd, buf, 1u) != 0) goto done;
    K93VNCPixelFormat active_pf = { 32u, 24u, 0u, 1u, 255u, 255u, 255u, 16u, 8u, 0u };
    uint8_t sinit[40];
    memset(sinit, 0, sizeof(sinit));
    put_be16(sinit + 0, 64u);
    put_be16(sinit + 2, 48u);
    sinit[4] = active_pf.bits_per_pixel;
    sinit[5] = active_pf.depth;
    sinit[6] = active_pf.big_endian_flag;
    sinit[7] = active_pf.true_colour_flag;
    put_be16(sinit + 8, active_pf.red_max);
    put_be16(sinit + 10, active_pf.green_max);
    put_be16(sinit + 12, active_pf.blue_max);
    sinit[14] = active_pf.red_shift;
    sinit[15] = active_pf.green_shift;
    sinit[16] = active_pf.blue_shift;
    put_be32(sinit + 20, 11u);
    memcpy(sinit + 24, "MockMacBook", 11u);
    (void)send(cfd, sinit, 35u, 0);

    /* 6. Drain SetPixelFormat, SetEncodings, and initial FBUpdateRequest */
    for (int i = 0; i < 5; i++) {
        if (read_exact_fd(cfd, buf, 1u) != 0) goto done;
        if (buf[0] == K93_VNC_C2S_SET_PIXEL_FORMAT) {
            if (read_exact_fd(cfd, buf, 19u) != 0) goto done;
            active_pf.bits_per_pixel   = buf[3];
            active_pf.depth            = buf[4];
            active_pf.big_endian_flag  = buf[5];
            active_pf.true_colour_flag = buf[6];
            active_pf.red_max   = (uint16_t)(((uint16_t)buf[7] << 8) | buf[8]);
            active_pf.green_max = (uint16_t)(((uint16_t)buf[9] << 8) | buf[10]);
            active_pf.blue_max  = (uint16_t)(((uint16_t)buf[11] << 8) | buf[12]);
            active_pf.red_shift   = buf[13];
            active_pf.green_shift = buf[14];
            active_pf.blue_shift  = buf[15];
            srv->saw_set_pf = 1;
        } else if (buf[0] == K93_VNC_C2S_SET_ENCODINGS) {
            if (read_exact_fd(cfd, buf, 3u) != 0) goto done;
            uint16_t nenc = (uint16_t)(((uint16_t)buf[1] << 8) | buf[2]);
            if (nenc > 64u || read_exact_fd(cfd, buf, (size_t)nenc * 4u) != 0) goto done;
            for (uint16_t e = 0u; e < nenc; e++) {
                int32_t code = (int32_t)(((uint32_t)buf[e * 4u] << 24) |
                                         ((uint32_t)buf[e * 4u + 1u] << 16) |
                                         ((uint32_t)buf[e * 4u + 2u] << 8) |
                                         (uint32_t)buf[e * 4u + 3u]);
                if (code == K93_VNC_ENC_HEXTILE) {
                    srv->saw_hextile_enc = 1;
                }
            }
        } else if (buf[0] == K93_VNC_C2S_FB_UPDATE_REQUEST) {
            if (read_exact_fd(cfd, buf, 9u) != 0) goto done;
            srv->saw_fb_req = 1;
            break;
        }
    }

    /* 7. Send FramebufferUpdate with 3 rects:
     *    Rect 1: Hextile (5) 32x32 at (0,0) testing all 5 Hextile subencoding flags
     *    Rect 2: Hextile (5) partial edge tile 10x6 at (48,0)
     *    Rect 3: Raw (0) 4x4 at (40,20)
     */
    {
        uint8_t fbu[2048];
        size_t p = 0u;
        uint8_t px[4];

        fbu[p++] = K93_VNC_S2C_FB_UPDATE;
        fbu[p++] = 0u;
        put_be16(fbu + p, 3u); p += 2u;

        /* Rect 1: Hextile 32x32 at (0,0) -> 4 tiles (16x16 each) */
        put_be16(fbu + p, 0u);  p += 2u;
        put_be16(fbu + p, 0u);  p += 2u;
        put_be16(fbu + p, 32u); p += 2u;
        put_be16(fbu + p, 32u); p += 2u;
        put_be32(fbu + p, (uint32_t)K93_VNC_ENC_HEXTILE); p += 4u;

        /* Tile (0,0): BackgroundSpecified(0x02) | ForegroundSpecified(0x04) | AnySubrects(0x08) */
        fbu[p++] = 0x02u | 0x04u | 0x08u;
        encode_rgb_for_pf(0x10u, 0x80u, 0x90u, &active_pf, px); /* bg Teal */
        memcpy(fbu + p, px, 4u); p += 4u;
        encode_rgb_for_pf(0xF0u, 0x70u, 0x20u, &active_pf, px); /* fg Orange */
        memcpy(fbu + p, px, 4u); p += 4u;
        fbu[p++] = 1u; /* 1 subrect: x=2, y=3, w=4, h=5 */
        fbu[p++] = (uint8_t)((2u << 4) | 3u);
        fbu[p++] = (uint8_t)(((4u - 1u) << 4) | (5u - 1u));

        /* Tile (1,0): AnySubrects(0x08) only -> persists Teal bg + Orange fg */
        fbu[p++] = 0x08u;
        fbu[p++] = 1u; /* 1 subrect: x=1, y=1, w=2, h=2 */
        fbu[p++] = (uint8_t)((1u << 4) | 1u);
        fbu[p++] = (uint8_t)(((2u - 1u) << 4) | (2u - 1u));

        /* Tile (0,1): BackgroundSpecified(0x02) | AnySubrects(0x08) | SubrectsColoured(0x10) */
        fbu[p++] = 0x02u | 0x08u | 0x10u;
        encode_rgb_for_pf(0x12u, 0x23u, 0x45u, &active_pf, px); /* bg Navy */
        memcpy(fbu + p, px, 4u); p += 4u;
        fbu[p++] = 2u; /* 2 coloured subrects */
        /* Subrect 0: Magenta at (0,0) 3x3 */
        encode_rgb_for_pf(0xEEu, 0x11u, 0xCCu, &active_pf, px);
        memcpy(fbu + p, px, 4u); p += 4u;
        fbu[p++] = 0x00u;
        fbu[p++] = (uint8_t)(((3u - 1u) << 4) | (3u - 1u));
        /* Subrect 1: Yellow at (8,8) 4x2 */
        encode_rgb_for_pf(0xFFu, 0xEEu, 0x00u, &active_pf, px);
        memcpy(fbu + p, px, 4u); p += 4u;
        fbu[p++] = (uint8_t)((8u << 4) | 8u);
        fbu[p++] = (uint8_t)(((4u - 1u) << 4) | (2u - 1u));

        /* Tile (1,1): Raw(0x01) -> 16x16 gradient pixels */
        fbu[p++] = 0x01u;
        for (uint16_t ty = 0u; ty < 16u; ty++) {
            for (uint16_t tx = 0u; tx < 16u; tx++) {
                encode_rgb_for_pf((uint8_t)(0x40u + tx), (uint8_t)(0x80u + ty), 0xA0u, &active_pf, px);
                memcpy(fbu + p, px, 4u); p += 4u;
            }
        }

        /* Rect 2: Partial edge Hextile 10x6 at (48,0) */
        put_be16(fbu + p, 48u); p += 2u;
        put_be16(fbu + p, 0u);  p += 2u;
        put_be16(fbu + p, 10u); p += 2u;
        put_be16(fbu + p, 6u);  p += 2u;
        put_be32(fbu + p, (uint32_t)K93_VNC_ENC_HEXTILE); p += 4u;
        fbu[p++] = 0x02u | 0x08u | 0x10u;
        encode_rgb_for_pf(0x77u, 0x11u, 0x99u, &active_pf, px); /* bg Purple */
        memcpy(fbu + p, px, 4u); p += 4u;
        fbu[p++] = 1u;
        encode_rgb_for_pf(0x00u, 0xEEu, 0xFFu, &active_pf, px); /* Cyan at (2,1) 3x2 */
        memcpy(fbu + p, px, 4u); p += 4u;
        fbu[p++] = (uint8_t)((2u << 4) | 1u);
        fbu[p++] = (uint8_t)(((3u - 1u) << 4) | (2u - 1u));

        /* Rect 3: Raw 4x4 at (40,20) -> Lime */
        put_be16(fbu + p, 40u); p += 2u;
        put_be16(fbu + p, 20u); p += 2u;
        put_be16(fbu + p, 4u);  p += 2u;
        put_be16(fbu + p, 4u);  p += 2u;
        put_be32(fbu + p, (uint32_t)K93_VNC_ENC_RAW); p += 4u;
        encode_rgb_for_pf(0x22u, 0xDDu, 0x33u, &active_pf, px);
        for (int k = 0; k < 16; k++) {
            memcpy(fbu + p, px, 4u); p += 4u;
        }

        (void)send(cfd, fbu, p, 0);
    }

    /* Wait briefly for client disconnect */
    (void)recv(cfd, buf, sizeof(buf), 0);

done:
    close(cfd);
    return NULL;
}

static void test_vnc_macos_ard_hextile_loopback(void) {
    /* Pass 1: Valid ARD Type 30 credentials + Hextile & Raw dirty rect verification */
    {
        int lfd = socket(AF_INET, SOCK_STREAM, 0);
        TEST_ASSERT(lfd >= 0, "create ARD loopback socket");
        if (lfd < 0) return;
        int yes = 1;
        setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        TEST_ASSERT(bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) == 0 && listen(lfd, 2) == 0,
                    "bind & listen ARD loopback");
        socklen_t alen = sizeof(addr);
        getsockname(lfd, (struct sockaddr *)&addr, &alen);
        uint16_t port = ntohs(addr.sin_port);

        MockMacOSARDServer srv;
        memset(&srv, 0, sizeof(srv));
        srv.listen_fd = lfd;
        snprintf(srv.expected_user, sizeof(srv.expected_user), "testmac");
        snprintf(srv.expected_pass, sizeof(srv.expected_pass), "ard-pass-11");

        pthread_t th;
        pthread_create(&th, NULL, mock_macos_ard_server_thread, &srv);

        VNCCbState cbs;
        memset(&cbs, 0, sizeof(cbs));
        K93VNCConfig cfg;
        k93_vnc_config_init(&cfg);
        snprintf(cfg.host, sizeof(cfg.host), "127.0.0.1");
        cfg.port = port;
        snprintf(cfg.username, sizeof(cfg.username), "testmac");
        snprintf(cfg.password, sizeof(cfg.password), "ard-pass-11");
        cfg.prefer_tls = false;
        cfg.allow_plain_fallback = true;
        cfg.timeout_ms = 5000u;
        cfg.callbacks.on_dirty_rect = on_vnc_dirty;
        cfg.callbacks.user_ctx = &cbs;

        K93VNCClient *cli = k93_vnc_client_create(&cfg);
        TEST_ASSERT(cli != NULL, "ARD VNC client created");
        TEST_ASSERT(k93_vnc_connect(cli) == K93_VNC_OK && k93_vnc_is_connected(cli),
                    "loopback RFB 003.889 + Apple ARD Type 30 handshake succeeded");
        TEST_ASSERT(k93_vnc_negotiated_security(cli) == K93_VNC_SEC_ARD,
                    "VNC client negotiated Apple ARD security type 30");
        TEST_ASSERT(k93_vnc_fb_width(cli) == 64u && k93_vnc_fb_height(cli) == 48u &&
                    strcmp(k93_vnc_desktop_name(cli), "MockMacBook") == 0,
                    "ARD ServerInit 64x48 & MockMacBook desktop name exact");

        TEST_ASSERT(k93_vnc_request_update(cli, false, 0u, 0u, 0u, 0u) == K93_VNC_OK,
                    "ARD send initial FramebufferUpdateRequest");
        TEST_ASSERT(k93_vnc_poll_message(cli, 3000u) == 1 && cbs.dirty_rects == 3,
                    "ARD received Hextile (full + partial) & Raw FramebufferUpdate");

        const uint8_t *fb = k93_vnc_fb_pixels(cli);
        TEST_ASSERT(fb != NULL, "ARD framebuffer allocated");
        if (fb) {
            /* Tile (0,0): bg Teal (0x10,0x80,0x90), fg Orange (0xF0,0x70,0x20) at (2..5,3..7) */
            const uint8_t *t00_bg = fb + (0u * 64u + 0u) * 4u;
            const uint8_t *t00_fg = fb + (3u * 64u + 2u) * 4u;
            const uint8_t *t00_fg2 = fb + (7u * 64u + 5u) * 4u;
            const uint8_t *t00_out = fb + (7u * 64u + 6u) * 4u;
            TEST_ASSERT(t00_bg[0] == 0x10u && t00_bg[1] == 0x80u && t00_bg[2] == 0x90u && t00_bg[3] == 0xFFu,
                        "Hextile Tile(0,0) BackgroundSpecified Teal exact");
            TEST_ASSERT(t00_fg[0] == 0xF0u && t00_fg[1] == 0x70u && t00_fg[2] == 0x20u &&
                        t00_fg2[0] == 0xF0u && t00_fg2[1] == 0x70u && t00_fg2[2] == 0x20u,
                        "Hextile Tile(0,0) ForegroundSpecified + AnySubrects Orange exact");
            TEST_ASSERT(t00_out[0] == 0x10u && t00_out[1] == 0x80u && t00_out[2] == 0x90u,
                        "Hextile Tile(0,0) outside subrect remains Teal");

            /* Tile (1,0) at x=16..31, y=0..15: persisted Teal bg + persisted Orange fg at (17,1) */
            const uint8_t *t10_bg = fb + (0u * 64u + 16u) * 4u;
            const uint8_t *t10_fg = fb + (1u * 64u + 17u) * 4u;
            TEST_ASSERT(t10_bg[0] == 0x10u && t10_bg[1] == 0x80u && t10_bg[2] == 0x90u,
                        "Hextile Tile(1,0) persisted background Teal exact");
            TEST_ASSERT(t10_fg[0] == 0xF0u && t10_fg[1] == 0x70u && t10_fg[2] == 0x20u,
                        "Hextile Tile(1,0) persisted foreground Orange exact");

            /* Tile (0,1) at x=0..15, y=16..31: Navy bg, Magenta (0,16), Yellow (8,24) */
            const uint8_t *t01_mag = fb + (16u * 64u + 0u) * 4u;
            const uint8_t *t01_yel = fb + (24u * 64u + 8u) * 4u;
            const uint8_t *t01_nav = fb + (31u * 64u + 15u) * 4u;
            TEST_ASSERT(t01_mag[0] == 0xEEu && t01_mag[1] == 0x11u && t01_mag[2] == 0xCCu,
                        "Hextile Tile(0,1) SubrectsColoured Magenta exact");
            TEST_ASSERT(t01_yel[0] == 0xFFu && t01_yel[1] == 0xEEu && t01_yel[2] == 0x00u,
                        "Hextile Tile(0,1) SubrectsColoured Yellow exact");
            TEST_ASSERT(t01_nav[0] == 0x12u && t01_nav[1] == 0x23u && t01_nav[2] == 0x45u,
                        "Hextile Tile(0,1) BackgroundSpecified Navy exact");

            /* Tile (1,1) at x=16..31, y=16..31: Raw subencoding gradient */
            const uint8_t *t11_tl = fb + (16u * 64u + 16u) * 4u;
            const uint8_t *t11_br = fb + (31u * 64u + 31u) * 4u;
            TEST_ASSERT(t11_tl[0] == 0x40u && t11_tl[1] == 0x80u && t11_tl[2] == 0xA0u &&
                        t11_br[0] == 0x4Fu && t11_br[1] == 0x8Fu && t11_br[2] == 0xA0u,
                        "Hextile Tile(1,1) Raw subencoding pixels exact");

            /* Rect 2: Partial 10x6 Hextile at (48,0): Purple bg + Cyan at (50,1) */
            const uint8_t *p_purp = fb + (0u * 64u + 48u) * 4u;
            const uint8_t *p_cyan = fb + (1u * 64u + 50u) * 4u;
            TEST_ASSERT(p_purp[0] == 0x77u && p_purp[1] == 0x11u && p_purp[2] == 0x99u &&
                        p_cyan[0] == 0x00u && p_cyan[1] == 0xEEu && p_cyan[2] == 0xFFu,
                        "Hextile partial edge 10x6 tile pixels exact");

            /* Rect 3: Raw 4x4 at (40,20): Lime (0x22,0xDD,0x33,0xFF) */
            const uint8_t *p_raw = fb + (20u * 64u + 40u) * 4u;
            TEST_ASSERT(p_raw[0] == 0x22u && p_raw[1] == 0xDDu && p_raw[2] == 0x33u && p_raw[3] == 0xFFu,
                        "ARD Raw 4x4 dirty rect Lime pixel exact");
        }

        k93_vnc_client_destroy(cli);
        pthread_join(th, NULL);
        close(lfd);

        TEST_ASSERT(srv.saw_rfb38 == 1 && srv.saw_ard_selected == 1 && srv.auth_ok == 1,
                    "mock macOS server verified RFB 3.889->3.8 + ARD Type 30 DH+AES auth");
        TEST_ASSERT(srv.saw_set_pf == 1 && srv.saw_hextile_enc == 1 && srv.saw_fb_req == 1,
                    "mock macOS server observed SetPixelFormat + Hextile encoding + FBUpdateRequest");
    }

    /* Pass 2: Wrong password rejection -> K93_VNC_ERR_AUTH + server reason string */
    {
        int lfd = socket(AF_INET, SOCK_STREAM, 0);
        TEST_ASSERT(lfd >= 0, "create ARD reject loopback socket");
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

        MockMacOSARDServer srv;
        memset(&srv, 0, sizeof(srv));
        srv.listen_fd = lfd;
        snprintf(srv.expected_user, sizeof(srv.expected_user), "testmac");
        snprintf(srv.expected_pass, sizeof(srv.expected_pass), "ard-pass-11");

        pthread_t th;
        pthread_create(&th, NULL, mock_macos_ard_server_thread, &srv);

        K93VNCConfig cfg;
        k93_vnc_config_init(&cfg);
        snprintf(cfg.host, sizeof(cfg.host), "127.0.0.1");
        cfg.port = port;
        snprintf(cfg.username, sizeof(cfg.username), "testmac");
        snprintf(cfg.password, sizeof(cfg.password), "wrong-password");
        cfg.prefer_tls = false;
        cfg.allow_plain_fallback = true;
        cfg.timeout_ms = 5000u;

        K93VNCClient *cli = k93_vnc_client_create(&cfg);
        int rc = k93_vnc_connect(cli);
        TEST_ASSERT(rc == K93_VNC_ERR_AUTH && !k93_vnc_is_connected(cli),
                    "ARD wrong password returns K93_VNC_ERR_AUTH and stays disconnected");
        TEST_ASSERT(strstr(k93_vnc_last_error(cli), "Invalid ARD credentials") != NULL,
                    "ARD k93_vnc_last_error preserves server rejection reason string");
        TEST_ASSERT(strstr(k93_vnc_last_error(cli), "[rfb=3.889->3.8 sec=30 g=2 kl=128") != NULL &&
                    strstr(k93_vnc_last_error(cli), "testmac") == NULL &&
                    strstr(k93_vnc_last_error(cli), "wrong-password") == NULL,
                    "ARD auth failure includes non-secret handshake diagnostics and never leaks creds");

        k93_vnc_client_destroy(cli);
        pthread_join(th, NULL);
        close(lfd);

        TEST_ASSERT(srv.auth_rejected == 1 && srv.auth_ok == 0,
                    "mock macOS server verified wrong-password rejection path");
    }
}

/* Adversarial VNC loopback:
 *   mode 0 = 1x1 Zlib zip-bomb
 *   mode 1 = 1.8 GB ServerCutText DoS
 *   mode 2 = Hextile partial edge tile (10x6) with out-of-bounds subrect
 *   mode 3 = Apple ARD Type 30 trivial peer_pub == 1
 *   mode 4 = Apple ARD Type 30 degenerate peer_pub == prime - 1
 */
typedef struct MockVNCAdversarial {
    int listen_fd;
    int attack_mode;
} MockVNCAdversarial;

static void *mock_vnc_adv_thread(void *arg) {
    MockVNCAdversarial *m = (MockVNCAdversarial *)arg;
    int cfd = accept(m->listen_fd, NULL, NULL);
    if (cfd < 0) return NULL;
    struct timeval tv = { 3, 0 };
    setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    uint8_t buf[256];

    if (m->attack_mode == 3 || m->attack_mode == 4) {
        (void)send(cfd, "RFB 003.889\n", 12u, 0);
        if (read_exact_fd(cfd, buf, 12u) != 0) goto done;
        uint8_t sec[2] = { 1u, (uint8_t)K93_VNC_SEC_ARD };
        (void)send(cfd, sec, 2u, 0);
        if (read_exact_fd(cfd, buf, 1u) != 0) goto done;

        uint8_t prime[64], bad_pub[64];
        fill_prime_512(prime);
        if (m->attack_mode == 3) {
            memset(bad_pub, 0, sizeof(bad_pub));
            bad_pub[63] = 1u; /* Trivial peer_pub == 1 */
        } else {
            memcpy(bad_pub, prime, sizeof(bad_pub));
            bad_pub[63] = (uint8_t)(bad_pub[63] - 1u); /* Degenerate peer_pub == prime - 1 (prime is odd) */
        }
        uint8_t dh_msg[4 + 64 + 64];
        put_be16(dh_msg + 0, 2u);
        put_be16(dh_msg + 2, 64u);
        memcpy(dh_msg + 4, prime, 64u);
        memcpy(dh_msg + 68, bad_pub, 64u);
        (void)send(cfd, dh_msg, sizeof(dh_msg), 0);
        (void)recv(cfd, buf, sizeof(buf), 0);
        goto done;
    }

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
    } else if (m->attack_mode == 1) {
        /* Send ServerCutText claiming 1.8 GB payload */
        uint8_t cut[8];
        cut[0] = K93_VNC_S2C_SERVER_CUT_TEXT;
        cut[1] = 0u; cut[2] = 0u; cut[3] = 0u;
        put_be32(cut + 4u, 0x70000000u);
        (void)send(cfd, cut, sizeof(cut), 0);
    } else if (m->attack_mode == 2) {
        /* Send Hextile partial edge tile 10x6 with subrect x=8,w=4 (exceeds tile width 10) */
        uint8_t fbu[64];
        size_t p = 0u;
        fbu[p++] = K93_VNC_S2C_FB_UPDATE;
        fbu[p++] = 0u;
        put_be16(fbu + p, 1u); p += 2u;
        put_be16(fbu + p, 0u); p += 2u;
        put_be16(fbu + p, 0u); p += 2u;
        put_be16(fbu + p, 10u); p += 2u;
        put_be16(fbu + p, 6u); p += 2u;
        put_be32(fbu + p, (uint32_t)K93_VNC_ENC_HEXTILE); p += 4u;
        fbu[p++] = 0x08u; /* AnySubrects */
        fbu[p++] = 1u;    /* 1 subrect */
        fbu[p++] = (uint8_t)((8u << 4) | 0u);          /* x=8, y=0 */
        fbu[p++] = (uint8_t)(((4u - 1u) << 4) | 0u);   /* w=4 -> 8+4=12 > 10! */
        (void)send(cfd, fbu, p, 0);
    }
    /* Wait briefly for client to reject & close */
    (void)recv(cfd, buf, sizeof(buf), 0);
done:
    close(cfd);
    return NULL;
}

static void test_vnc_adversarial_loopback(void) {
    for (int mode = 0; mode < 5; mode++) {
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
        cfg.allow_plain_fallback = true;
        cfg.timeout_ms = 2000u;
        if (mode == 3 || mode == 4) {
            snprintf(cfg.username, sizeof(cfg.username), "testmac");
            snprintf(cfg.password, sizeof(cfg.password), "ard-pass-11");
        }
        K93VNCClient *cli = k93_vnc_client_create(&cfg);
        if (mode == 3) {
            TEST_ASSERT(cli != NULL && k93_vnc_connect(cli) == K93_VNC_ERR_PROTOCOL,
                        "ARD rejects trivial server peer_pub == 1");
        } else if (mode == 4) {
            TEST_ASSERT(cli != NULL && k93_vnc_connect(cli) == K93_VNC_ERR_PROTOCOL,
                        "ARD rejects degenerate server peer_pub == prime - 1");
        } else {
            TEST_ASSERT(cli != NULL && k93_vnc_connect(cli) == K93_VNC_OK, "adv VNC connected");
            int prc = k93_vnc_poll_message(cli, 2000u);
            if (mode == 0) {
                TEST_ASSERT(prc == K93_VNC_ERR_DECOMPRESS,
                            "VNC Zlib zip-bomb (excess decompressed bytes) hard-aborted");
            } else if (mode == 1) {
                TEST_ASSERT(prc == K93_VNC_ERR_BOUNDS,
                            "VNC oversized 1.8GB ServerCutText rejected immediately without blocking");
            } else {
                TEST_ASSERT(prc == K93_VNC_ERR_BOUNDS,
                            "VNC Hextile out-of-bounds subrect in partial 10x6 tile rejected");
            }
        }
        k93_vnc_client_destroy(cli);
        pthread_join(th, NULL);
        close(lfd);
    }
}

/* =========================================================================
 * Part 1C: v1.2.0 VNC RGB565 Turbo, Tight/JPEG, 4:4:4 Switch, RTT,
 *          Missing-Credentials Errors & 500-Frame Zero-Leak Stress Test
 * ========================================================================= */

static void put_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)(v >> 8);
}

static uint16_t get_le16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static void sleep_ms(unsigned ms) {
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000u);
    ts.tv_nsec = (long)((ms % 1000u) * 1000000u);
    (void)nanosleep(&ts, NULL);
}

static long read_linux_rss_kb(void) {
    FILE *f = fopen("/proc/self/statm", "r");
    if (!f) return -1;
    long total_pages = 0, rss_pages = 0;
    int got = fscanf(f, "%ld %ld", &total_pages, &rss_pages);
    fclose(f);
    if (got != 2) return -1;
    long page_sz = sysconf(_SC_PAGESIZE);
    if (page_sz <= 0) page_sz = 4096;
    return (rss_pages * page_sz) / 1024;
}

typedef struct MockRGB565TurboServer {
    int  listen_fd;
    int  saw_rgb565_pf;
    int  saw_fast_encodings;
    int  saw_rgba32_switch_pf;
    int  saw_full_refresh_after_switch;
    int  sent_rgb565_frame;
    int  sent_rgba32_frame;
} MockRGB565TurboServer;

static void *mock_rgb565_turbo_server_thread(void *arg) {
    MockRGB565TurboServer *srv = (MockRGB565TurboServer *)arg;
    int cfd = accept(srv->listen_fd, NULL, NULL);
    if (cfd < 0) return NULL;
    struct timeval tv = { 5, 0 };
    setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    uint8_t buf[512];
    (void)send(cfd, "RFB 003.008\n", 12u, 0);
    if (read_exact_fd(cfd, buf, 12u) != 0) goto done;
    uint8_t sec_list[2] = { 1u, (uint8_t)K93_VNC_SEC_NONE };
    (void)send(cfd, sec_list, 2u, 0);
    if (read_exact_fd(cfd, buf, 1u) != 0) goto done;
    uint8_t ok4[4] = { 0, 0, 0, 0 };
    (void)send(cfd, ok4, 4u, 0);
    if (read_exact_fd(cfd, buf, 1u) != 0) goto done; /* ClientInit */

    /* ServerInit: 64x48 native macOS 32bpp BGRA */
    uint8_t sinit[36];
    memset(sinit, 0, sizeof(sinit));
    put_be16(sinit + 0, 64u);
    put_be16(sinit + 2, 48u);
    sinit[4] = 32u; sinit[5] = 24u; sinit[6] = 0u; sinit[7] = 1u;
    put_be16(sinit + 8, 255u); put_be16(sinit + 10, 255u); put_be16(sinit + 12, 255u);
    sinit[14] = 16u; sinit[15] = 8u; sinit[16] = 0u;
    put_be32(sinit + 20, 8u);
    memcpy(sinit + 24, "Turbo565", 8u);
    (void)send(cfd, sinit, 32u, 0);

    /* Phase 1: Drain SetPixelFormat (must be 16bpp RGB565), SetEncodings, and FBUpdateRequest */
    for (int i = 0; i < 6; i++) {
        if (read_exact_fd(cfd, buf, 1u) != 0) goto done;
        if (buf[0] == K93_VNC_C2S_SET_PIXEL_FORMAT) {
            if (read_exact_fd(cfd, buf, 19u) != 0) goto done;
            uint8_t bpp = buf[3], depth = buf[4], be = buf[5], tc = buf[6];
            uint16_t rmax = (uint16_t)(((uint16_t)buf[7] << 8) | buf[8]);
            uint16_t gmax = (uint16_t)(((uint16_t)buf[9] << 8) | buf[10]);
            uint16_t bmax = (uint16_t)(((uint16_t)buf[11] << 8) | buf[12]);
            uint8_t rsh = buf[13], gsh = buf[14], bsh = buf[15];
            if (bpp == 16u && depth == 16u && be == 0u && tc == 1u &&
                rmax == 31u && gmax == 63u && bmax == 31u &&
                rsh == 11u && gsh == 5u && bsh == 0u) {
                srv->saw_rgb565_pf = 1;
            }
        } else if (buf[0] == K93_VNC_C2S_SET_ENCODINGS) {
            if (read_exact_fd(cfd, buf, 3u) != 0) goto done;
            uint16_t nenc = (uint16_t)(((uint16_t)buf[1] << 8) | buf[2]);
            if (nenc > 64u || read_exact_fd(cfd, buf, (size_t)nenc * 4u) != 0) goto done;
            int has_tight = 0, has_zrle = 0, has_hextile = 0;
            for (uint16_t e = 0u; e < nenc; e++) {
                int32_t code = (int32_t)(((uint32_t)buf[e * 4u] << 24) |
                                         ((uint32_t)buf[e * 4u + 1u] << 16) |
                                         ((uint32_t)buf[e * 4u + 2u] << 8) |
                                         (uint32_t)buf[e * 4u + 3u]);
                if (code == K93_VNC_ENC_TIGHT) has_tight = 1;
                if (code == K93_VNC_ENC_ZRLE) has_zrle = 1;
                if (code == K93_VNC_ENC_HEXTILE) has_hextile = 1;
            }
            if (has_tight && has_zrle && has_hextile) {
                srv->saw_fast_encodings = 1;
            }
        } else if (buf[0] == K93_VNC_C2S_FB_UPDATE_REQUEST) {
            if (read_exact_fd(cfd, buf, 9u) != 0) goto done;
            break;
        }
    }

    /* Delay 15ms so client measures real non-zero RTT */
    sleep_ms(15u);

    /* Send 16-bit RGB565 FramebufferUpdate with 4 rects: Raw + Hextile + ZRLE + Tight JPEG */
    {
        uint8_t fbu[1024];
        size_t p = 0u;
        fbu[p++] = K93_VNC_S2C_FB_UPDATE;
        fbu[p++] = 0u;
        put_be16(fbu + p, 4u); p += 2u;

        /* Rect 1: Raw 4x4 at (0,0) -> pure Red RGB565 (0xF800) */
        put_be16(fbu + p, 0u); p += 2u;
        put_be16(fbu + p, 0u); p += 2u;
        put_be16(fbu + p, 4u); p += 2u;
        put_be16(fbu + p, 4u); p += 2u;
        put_be32(fbu + p, (uint32_t)K93_VNC_ENC_RAW); p += 4u;
        for (int k = 0; k < 16; k++) {
            put_le16(fbu + p, 0xF800u); p += 2u;
        }

        /* Rect 2: Hextile 16x16 at (16,0) -> Green bg (0x07E0) + Blue subrect (0x001F) at (2,2,4x4) */
        put_be16(fbu + p, 16u); p += 2u;
        put_be16(fbu + p, 0u);  p += 2u;
        put_be16(fbu + p, 16u); p += 2u;
        put_be16(fbu + p, 16u); p += 2u;
        put_be32(fbu + p, (uint32_t)K93_VNC_ENC_HEXTILE); p += 4u;
        fbu[p++] = 0x02u | 0x04u | 0x08u;
        put_le16(fbu + p, 0x07E0u); p += 2u; /* Green bg */
        put_le16(fbu + p, 0x001Fu); p += 2u; /* Blue fg */
        fbu[p++] = 1u;
        fbu[p++] = (uint8_t)((2u << 4) | 2u);
        fbu[p++] = (uint8_t)(((4u - 1u) << 4) | (4u - 1u));

        /* Rect 3: ZRLE 16x16 at (32,0) -> Solid Cyan (0x07FF) */
        uint8_t zrle_plain[3] = { 1u, 0xFFu, 0x07u }; /* subenc=1 (solid), le16 0x07FF */
        uint8_t zrle_z[64];
        mz_ulong zrle_zlen = (mz_ulong)sizeof(zrle_z);
        mz_compress(zrle_z, &zrle_zlen, zrle_plain, sizeof(zrle_plain));
        put_be16(fbu + p, 32u); p += 2u;
        put_be16(fbu + p, 0u);  p += 2u;
        put_be16(fbu + p, 16u); p += 2u;
        put_be16(fbu + p, 16u); p += 2u;
        put_be32(fbu + p, (uint32_t)K93_VNC_ENC_ZRLE); p += 4u;
        put_be32(fbu + p, (uint32_t)zrle_zlen); p += 4u;
        memcpy(fbu + p, zrle_z, (size_t)zrle_zlen); p += (size_t)zrle_zlen;

        /* Rect 4: Tight JPEG 8x8 at (0,16) -> triggers on_decode_jpeg callback */
        const uint8_t fake_jpg[8] = { 'M','O','C','K','J','P','E','G' };
        put_be16(fbu + p, 0u);  p += 2u;
        put_be16(fbu + p, 16u); p += 2u;
        put_be16(fbu + p, 8u);  p += 2u;
        put_be16(fbu + p, 8u);  p += 2u;
        put_be32(fbu + p, (uint32_t)K93_VNC_ENC_TIGHT); p += 4u;
        fbu[p++] = 0x90u; /* Tight JPEG subencoding */
        fbu[p++] = (uint8_t)sizeof(fake_jpg); /* 1-byte compact length */
        memcpy(fbu + p, fake_jpg, sizeof(fake_jpg)); p += sizeof(fake_jpg);

        (void)send(cfd, fbu, p, 0);
        srv->sent_rgb565_frame = 1;
    }

    /* Phase 2: Wait for mid-session switch to 32bpp RGBA8 (SetPixelFormat + SetEncodings + full FBUpdateRequest) */
    for (int i = 0; i < 8; i++) {
        if (read_exact_fd(cfd, buf, 1u) != 0) goto done;
        if (buf[0] == K93_VNC_C2S_SET_PIXEL_FORMAT) {
            if (read_exact_fd(cfd, buf, 19u) != 0) goto done;
            uint8_t bpp = buf[3], depth = buf[4];
            if (bpp == 32u && depth == 24u) {
                srv->saw_rgba32_switch_pf = 1;
            }
        } else if (buf[0] == K93_VNC_C2S_SET_ENCODINGS) {
            if (read_exact_fd(cfd, buf, 3u) != 0) goto done;
            uint16_t nenc = (uint16_t)(((uint16_t)buf[1] << 8) | buf[2]);
            if (nenc > 64u || read_exact_fd(cfd, buf, (size_t)nenc * 4u) != 0) goto done;
        } else if (buf[0] == K93_VNC_C2S_FB_UPDATE_REQUEST) {
            if (read_exact_fd(cfd, buf, 9u) != 0) goto done;
            if (srv->saw_rgba32_switch_pf && buf[0] == 0u) {
                srv->saw_full_refresh_after_switch = 1;
                break;
            }
        }
    }

    /* Send 32bpp RGBA8888 Raw rect at (48,0) 4x4 -> Yellow (0xFF, 0xFF, 0x00, 0xFF) */
    if (srv->saw_rgba32_switch_pf) {
        sleep_ms(12u);
        uint8_t fbu[128];
        size_t p = 0u;
        fbu[p++] = K93_VNC_S2C_FB_UPDATE;
        fbu[p++] = 0u;
        put_be16(fbu + p, 1u); p += 2u;
        put_be16(fbu + p, 48u); p += 2u;
        put_be16(fbu + p, 0u);  p += 2u;
        put_be16(fbu + p, 4u);  p += 2u;
        put_be16(fbu + p, 4u);  p += 2u;
        put_be32(fbu + p, (uint32_t)K93_VNC_ENC_RAW); p += 4u;
        for (int k = 0; k < 16; k++) {
            fbu[p++] = 0xFFu; fbu[p++] = 0xFFu; fbu[p++] = 0x00u; fbu[p++] = 0xFFu;
        }
        (void)send(cfd, fbu, p, 0);
        srv->sent_rgba32_frame = 1;
    }

    (void)recv(cfd, buf, sizeof(buf), 0);
done:
    close(cfd);
    return NULL;
}

typedef struct TurboCbState {
    int rgb565_rects;
    int rgba8_rects;
    int jpeg_decodes;
} TurboCbState;

static void on_turbo_dirty(const K93DeskDirtyRect *r, void *ctx) {
    TurboCbState *s = (TurboCbState *)ctx;
    if (!r || !s) return;
    if (r->pixel_format == K93_DESK_PIXFMT_RGB565) {
        s->rgb565_rects++;
    } else if (r->pixel_format == K93_DESK_PIXFMT_RGBA8) {
        s->rgba8_rects++;
    }
}

static int on_turbo_decode_jpeg(const uint8_t *jpeg_data,
                                size_t jpeg_len,
                                uint16_t expected_w,
                                uint16_t expected_h,
                                uint8_t *out_rgba,
                                size_t out_stride,
                                void *ctx) {
    TurboCbState *s = (TurboCbState *)ctx;
    if (!jpeg_data || jpeg_len != 8u || memcmp(jpeg_data, "MOCKJPEG", 8u) != 0) {
        return -1;
    }
    if (s) s->jpeg_decodes++;
    for (uint16_t y = 0u; y < expected_h; y++) {
        uint8_t *row = out_rgba + (size_t)y * out_stride;
        for (uint16_t x = 0u; x < expected_w; x++) {
            row[(size_t)x * 4u + 0u] = 0xFFu; /* Magenta R */
            row[(size_t)x * 4u + 1u] = 0x00u; /* G */
            row[(size_t)x * 4u + 2u] = 0xFFu; /* B */
            row[(size_t)x * 4u + 3u] = 0xFFu; /* A */
        }
    }
    return 0;
}

static void test_vnc_rgb565_turbo_and_444_switch_loopback(void) {
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    TEST_ASSERT(lfd >= 0, "create RGB565 turbo loopback socket");
    if (lfd < 0) return;
    int yes = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    TEST_ASSERT(bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) == 0 && listen(lfd, 2) == 0,
                "bind & listen RGB565 turbo loopback");
    socklen_t alen = sizeof(addr);
    getsockname(lfd, (struct sockaddr *)&addr, &alen);
    uint16_t port = ntohs(addr.sin_port);

    MockRGB565TurboServer srv;
    memset(&srv, 0, sizeof(srv));
    srv.listen_fd = lfd;
    pthread_t th;
    pthread_create(&th, NULL, mock_rgb565_turbo_server_thread, &srv);

    TurboCbState cbs;
    memset(&cbs, 0, sizeof(cbs));
    K93VNCConfig cfg;
    k93_vnc_config_init(&cfg);
    snprintf(cfg.host, sizeof(cfg.host), "127.0.0.1");
    cfg.port = port;
    cfg.prefer_tls = false;
    cfg.allow_plain_fallback = true;
    cfg.lossless_444 = false; /* Fast Motion 16-bit RGB565 mode */
    cfg.auto_still_444_refine = false;
    cfg.timeout_ms = 5000u;
    cfg.callbacks.on_dirty_rect = on_turbo_dirty;
    cfg.callbacks.on_decode_jpeg = on_turbo_decode_jpeg;
    cfg.callbacks.user_ctx = &cbs;

    K93VNCClient *cli = k93_vnc_client_create(&cfg);
    TEST_ASSERT(cli != NULL, "RGB565 VNC client created");
    TEST_ASSERT(k93_vnc_connect(cli) == K93_VNC_OK && k93_vnc_is_connected(cli),
                "RGB565 turbo loopback connected");
    TEST_ASSERT(k93_vnc_fb_pixel_format(cli) == K93_DESK_PIXFMT_RGB565 &&
                k93_vnc_fb_bpp_bytes(cli) == 2u,
                "fast mode configures framebuffer as 16bpp RGB565");

    TEST_ASSERT(k93_vnc_request_update(cli, false, 0u, 0u, 0u, 0u) == K93_VNC_OK,
                "RGB565 send initial FramebufferUpdateRequest");
    TEST_ASSERT(k93_vnc_poll_message(cli, 3000u) == 1,
                "RGB565 polled 4-rect FramebufferUpdate (Raw/Hextile/ZRLE/TightJPEG)");
    TEST_ASSERT(cbs.rgb565_rects == 4 && cbs.jpeg_decodes == 1,
                "RGB565 emitted 4 RGB565 dirty rects and invoked Tight JPEG decoder");

    const uint8_t *fb565 = k93_vnc_fb_pixels(cli);
    TEST_ASSERT(fb565 != NULL, "RGB565 framebuffer pointer valid");
    if (fb565) {
        uint16_t px_raw     = get_le16(fb565 + (0u * 64u + 0u) * 2u);
        uint16_t px_hex_bg  = get_le16(fb565 + (0u * 64u + 16u) * 2u);
        uint16_t px_hex_fg  = get_le16(fb565 + (2u * 64u + 18u) * 2u);
        uint16_t px_zrle    = get_le16(fb565 + (0u * 64u + 32u) * 2u);
        uint16_t px_jpeg    = get_le16(fb565 + (16u * 64u + 0u) * 2u);
        TEST_ASSERT(px_raw == 0xF800u, "RGB565 Raw Red pixel exact (0xF800)");
        TEST_ASSERT(px_hex_bg == 0x07E0u && px_hex_fg == 0x001Fu,
                    "RGB565 Hextile Green bg (0x07E0) & Blue fg (0x001F) exact");
        TEST_ASSERT(px_zrle == 0x07FFu, "RGB565 ZRLE solid Cyan pixel exact (0x07FF)");
        TEST_ASSERT(px_jpeg == 0xF81Fu, "RGB565 Tight JPEG Magenta pixel exact (0xF81F)");
    }

    K93DeskSessionStats st1;
    k93_vnc_get_stats(cli, &st1);
    TEST_ASSERT(st1.rtt_ms >= 5.0f && st1.frames_received == 1u,
                "RGB565 pipelined update measured real non-zero rtt_ms");

    /* Mid-session dynamic switch to 32bpp 4:4:4 lossless without disconnecting */
    TEST_ASSERT(k93_vnc_set_lossless_mode(cli, true) == K93_VNC_OK,
                "mid-session switch to 32bpp 4:4:4 lossless succeeded");
    TEST_ASSERT(k93_vnc_fb_pixel_format(cli) == K93_DESK_PIXFMT_RGBA8 &&
                k93_vnc_fb_bpp_bytes(cli) == 4u,
                "framebuffer seamlessly switched to 32bpp RGBA8");
    TEST_ASSERT(k93_vnc_poll_message(cli, 3000u) == 1,
                "polled post-switch 32bpp RGBA8 FramebufferUpdate");
    TEST_ASSERT(cbs.rgba8_rects >= 1, "post-switch dirty rect emitted as RGBA8");

    const uint8_t *fb32 = k93_vnc_fb_pixels(cli);
    if (fb32) {
        const uint8_t *p_preserved_red = fb32 + (0u * 64u + 0u) * 4u;
        const uint8_t *p_yellow        = fb32 + (0u * 64u + 48u) * 4u;
        TEST_ASSERT(p_preserved_red[0] == 0xFFu && p_preserved_red[1] == 0x00u && p_preserved_red[2] == 0x00u,
                    "existing RGB565 red pixel preserved cleanly across 4:4:4 upgrade");
        TEST_ASSERT(p_yellow[0] == 0xFFu && p_yellow[1] == 0xFFu &&
                    p_yellow[2] == 0x00u && p_yellow[3] == 0xFFu,
                    "32bpp RGBA8 post-switch Yellow pixel exact");
    }

    k93_vnc_client_destroy(cli);
    pthread_join(th, NULL);
    close(lfd);

    TEST_ASSERT(srv.saw_rgb565_pf == 1 && srv.saw_fast_encodings == 1 &&
                srv.saw_rgba32_switch_pf == 1 && srv.saw_full_refresh_after_switch == 1,
                "server verified RGB565 SetPixelFormat, fast encodings, and mid-session 32bpp 4:4:4 switch");
}

/* Verify need_fast_return after 350ms still refinement NEVER switches SetPixelFormat mid-flight */
typedef struct MockFastReturnServer {
    int listen_fd;
    int saw_still_32bpp;
    int saw_fast_return_16bpp;
} MockFastReturnServer;

static void *mock_fast_return_server_thread(void *arg) {
    MockFastReturnServer *srv = (MockFastReturnServer *)arg;
    int cfd = accept(srv->listen_fd, NULL, NULL);
    if (cfd < 0) return NULL;
    struct timeval tv = { 4, 0 };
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
    memcpy(sinit + 24, "FastRet", 7u);
    (void)send(cfd, sinit, sizeof(sinit), 0);

    uint8_t cur_bpp = 32u;
    int updates_sent = 0;
    for (;;) {
        uint8_t mtype = 0u;
        if (read_exact_fd(cfd, &mtype, 1u) != 0) break;
        if (mtype == K93_VNC_C2S_SET_PIXEL_FORMAT) {
            if (read_exact_fd(cfd, buf, 19u) != 0) break;
            cur_bpp = buf[3];
            if (cur_bpp == 32u) srv->saw_still_32bpp = 1;
            if (cur_bpp == 16u && srv->saw_still_32bpp) srv->saw_fast_return_16bpp = 1;
        } else if (mtype == K93_VNC_C2S_SET_ENCODINGS) {
            if (read_exact_fd(cfd, buf, 3u) != 0) break;
            uint16_t nenc = (uint16_t)(((uint16_t)buf[1] << 8) | buf[2]);
            if (nenc > 64u) break;
            if (read_exact_fd(cfd, buf, (size_t)nenc * 4u) != 0) break;
        } else if (mtype == K93_VNC_C2S_FB_UPDATE_REQUEST) {
            if (read_exact_fd(cfd, buf, 9u) != 0) break;
            updates_sent++;
            if (updates_sent == 3) {
                /* Wait for client pointer event while incremental 32bpp request is in flight! */
                uint8_t pt = 0u;
                if (read_exact_fd(cfd, &pt, 1u) != 0) break;
                if (pt == K93_VNC_C2S_POINTER_EVENT) {
                    if (read_exact_fd(cfd, buf, 5u) != 0) break;
                }
            }
            /* Emit 1x1 Raw rect in current negotiated pixel format (cur_bpp) */
            uint8_t fbu[32];
            size_t p = 0u;
            fbu[p++] = K93_VNC_S2C_FB_UPDATE;
            fbu[p++] = 0u;
            put_be16(fbu + p, 1u); p += 2u;
            put_be16(fbu + p, 0u); p += 2u;
            put_be16(fbu + p, 0u); p += 2u;
            put_be16(fbu + p, 1u); p += 2u;
            put_be16(fbu + p, 1u); p += 2u;
            put_be32(fbu + p, (uint32_t)K93_VNC_ENC_RAW); p += 4u;
            if (cur_bpp == 16u) {
                fbu[p++] = 0x00u; fbu[p++] = 0xF8u; /* RGB565 Red */
            } else {
                fbu[p++] = 0x11u; fbu[p++] = 0x22u; fbu[p++] = 0x33u; fbu[p++] = 0xFFu;
            }
            (void)send(cfd, fbu, p, 0);
        } else if (mtype == K93_VNC_C2S_POINTER_EVENT) {
            if (read_exact_fd(cfd, buf, 5u) != 0) break;
        } else {
            break;
        }
    }
done:
    close(cfd);
    return NULL;
}

static void test_vnc_fast_return_defers_while_update_inflight(void) {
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

    MockFastReturnServer srv;
    memset(&srv, 0, sizeof(srv));
    srv.listen_fd = lfd;
    pthread_t th;
    pthread_create(&th, NULL, mock_fast_return_server_thread, &srv);

    K93VNCConfig cfg;
    k93_vnc_config_init(&cfg);
    snprintf(cfg.host, sizeof(cfg.host), "127.0.0.1");
    cfg.port = port;
    cfg.prefer_tls = false;
    cfg.allow_plain_fallback = true;
    cfg.lossless_444 = false;
    cfg.auto_still_444_refine = true;
    cfg.still_refine_delay_ms = 50u;
    cfg.timeout_ms = 4000u;

    K93VNCClient *cli = k93_vnc_client_create(&cfg);
    TEST_ASSERT(cli != NULL && k93_vnc_connect(cli) == K93_VNC_OK, "fast-return test connected");
    TEST_ASSERT(k93_vnc_request_update(cli, false, 0u, 0u, 0u, 0u) == K93_VNC_OK &&
                k93_vnc_poll_message(cli, 3000u) == 1,
                "fast-return initial 16bpp frame received");

    /* Trigger 32bpp auto still-refinement via future timestamp */
    struct timeval now_tv;
    gettimeofday(&now_tv, NULL);
    uint64_t future_us = (uint64_t)now_tv.tv_sec * 1000000ull + (uint64_t)now_tv.tv_usec + 1000000ull;
    TEST_ASSERT(k93_vnc_tick_still_refinement(cli, future_us) == 1 &&
                k93_vnc_fb_pixel_format(cli) == K93_DESK_PIXFMT_RGBA8,
                "auto still refinement upgraded to 32bpp RGBA8");
    TEST_ASSERT(k93_vnc_poll_message(cli, 3000u) == 1, "still 32bpp frame received");

    /* Queue an incremental 32bpp FramebufferUpdateRequest, THEN send pointer input */
    TEST_ASSERT(k93_vnc_request_update(cli, true, 0u, 0u, 0u, 0u) == K93_VNC_OK &&
                k93_vnc_is_update_in_flight(cli),
                "incremental 32bpp update in flight");
    K93DeskInputEvent pev;
    memset(&pev, 0, sizeof(pev));
    pev.kind = K93_DESK_INPUT_POINTER_ABS;
    pev.x = 4;
    pev.y = 4;
    TEST_ASSERT(k93_vnc_send_input_event(cli, &pev) == K93_VNC_OK, "pointer input sent while 32bpp update in flight");

    /* Tick MUST defer SetPixelFormat while incremental 32bpp request is in flight! */
    TEST_ASSERT(k93_vnc_tick_still_refinement(cli, 0u) == 0 &&
                k93_vnc_fb_pixel_format(cli) == K93_DESK_PIXFMT_RGBA8,
                "need_fast_return defers SetPixelFormat while update is in flight (zero wire desync)");

    /* Receive the in-flight 32bpp response cleanly, THEN tick switches back to 16bpp RGB565 */
    TEST_ASSERT(k93_vnc_poll_message(cli, 3000u) == 1 && !k93_vnc_is_update_in_flight(cli),
                "in-flight 32bpp frame decoded cleanly without desync");
    TEST_ASSERT(k93_vnc_tick_still_refinement(cli, 0u) == 1 &&
                k93_vnc_fb_pixel_format(cli) == K93_DESK_PIXFMT_RGB565,
                "need_fast_return cleanly returns to 16bpp RGB565 right between frames");

    k93_vnc_client_destroy(cli);
    pthread_join(th, NULL);
    close(lfd);
    TEST_ASSERT(srv.saw_still_32bpp == 1 && srv.saw_fast_return_16bpp == 1,
                "mock server verified 32bpp still refinement followed by safe 16bpp fast return");
}

/* Missing-credentials error transition test (ARD Type 30 & VNCAuth Type 2 -> K93_VNC_ERR_CREDS_REQUIRED) */
typedef struct MockCredsServer {
    int     listen_fd;
    uint8_t sec_type;
} MockCredsServer;

static void *mock_creds_server_thread(void *arg) {
    MockCredsServer *srv = (MockCredsServer *)arg;
    int cfd = accept(srv->listen_fd, NULL, NULL);
    if (cfd < 0) return NULL;
    struct timeval tv = { 3, 0 };
    setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    uint8_t buf[64];
    (void)send(cfd, (srv->sec_type == K93_VNC_SEC_ARD) ? "RFB 003.889\n" : "RFB 003.008\n", 12u, 0);
    if (read_exact_fd(cfd, buf, 12u) == 0) {
        uint8_t sec_list[2] = { 1u, srv->sec_type };
        (void)send(cfd, sec_list, 2u, 0);
        (void)recv(cfd, buf, sizeof(buf), 0);
    }
    close(cfd);
    return NULL;
}

static void test_vnc_missing_credentials_errors_loopback(void) {
    const uint8_t types[2] = { (uint8_t)K93_VNC_SEC_ARD, (uint8_t)K93_VNC_SEC_VNCAUTH };
    for (int t = 0; t < 2; t++) {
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

        MockCredsServer srv = { lfd, types[t] };
        pthread_t th;
        pthread_create(&th, NULL, mock_creds_server_thread, &srv);

        K93VNCConfig cfg;
        k93_vnc_config_init(&cfg);
        snprintf(cfg.host, sizeof(cfg.host), "127.0.0.1");
        cfg.port = port;
        cfg.prefer_tls = false;
        cfg.allow_plain_fallback = true;
        cfg.timeout_ms = 3000u;
        /* Deliberately leave username/password empty */
        K93VNCClient *cli = k93_vnc_client_create(&cfg);
        int rc = k93_vnc_connect(cli);
        TEST_ASSERT(rc == K93_VNC_ERR_CREDS_REQUIRED && !k93_vnc_is_connected(cli),
                    (t == 0) ? "ARD Type 30 missing credentials returns K93_VNC_ERR_CREDS_REQUIRED"
                             : "VNCAuth Type 2 missing password returns K93_VNC_ERR_CREDS_REQUIRED");
        k93_vnc_client_destroy(cli);
        pthread_join(th, NULL);
        close(lfd);
    }
}

/* 500-Frame Sustained VNC RGB565/Tight Memory-Leak & Pipelining Stress Test */
typedef struct Mock500FrameServer {
    int listen_fd;
    int frames_sent;
} Mock500FrameServer;

static void *mock_500_frame_server_thread(void *arg) {
    Mock500FrameServer *srv = (Mock500FrameServer *)arg;
    int cfd = accept(srv->listen_fd, NULL, NULL);
    if (cfd < 0) return NULL;
    struct timeval tv = { 10, 0 };
    setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    uint8_t buf[512];
    (void)send(cfd, "RFB 003.008\n", 12u, 0);
    if (read_exact_fd(cfd, buf, 12u) != 0) goto done;
    uint8_t sec[2] = { 1u, (uint8_t)K93_VNC_SEC_NONE };
    (void)send(cfd, sec, 2u, 0);
    if (read_exact_fd(cfd, buf, 1u) != 0) goto done;
    uint8_t ok4[4] = { 0, 0, 0, 0 };
    (void)send(cfd, ok4, 4u, 0);
    if (read_exact_fd(cfd, buf, 1u) != 0) goto done;

    /* 128x96 framebuffer */
    uint8_t sinit[36];
    memset(sinit, 0, sizeof(sinit));
    put_be16(sinit + 0, 128u);
    put_be16(sinit + 2, 96u);
    sinit[4] = 32u; sinit[5] = 24u; sinit[6] = 0u; sinit[7] = 1u;
    put_be16(sinit + 8, 255u); put_be16(sinit + 10, 255u); put_be16(sinit + 12, 255u);
    sinit[14] = 16u; sinit[15] = 8u; sinit[16] = 0u;
    put_be32(sinit + 20, 9u);
    memcpy(sinit + 24, "Stress500", 9u);
    (void)send(cfd, sinit, 33u, 0);

    /* Drain initial SetPixelFormat + SetEncodings */
    for (int i = 0; i < 4; i++) {
        if (read_exact_fd(cfd, buf, 1u) != 0) goto done;
        if (buf[0] == K93_VNC_C2S_SET_PIXEL_FORMAT) {
            if (read_exact_fd(cfd, buf, 19u) != 0) goto done;
        } else if (buf[0] == K93_VNC_C2S_SET_ENCODINGS) {
            if (read_exact_fd(cfd, buf, 3u) != 0) goto done;
            uint16_t nenc = (uint16_t)(((uint16_t)buf[1] << 8) | buf[2]);
            if (nenc > 64u || read_exact_fd(cfd, buf, (size_t)nenc * 4u) != 0) goto done;
        } else if (buf[0] == K93_VNC_C2S_FB_UPDATE_REQUEST) {
            if (read_exact_fd(cfd, buf, 9u) != 0) goto done;
            break;
        }
    }

    /* Stream 500 consecutive pipelined RGB565 frames (alternating Raw, Hextile, Tight Solid, Tight JPEG) */
    uint8_t frame_pkt[1024];
    for (int f = 0; f < 500; f++) {
        if (f > 0) {
            /* Wait for pipelined client FBUpdateRequest */
            if (read_exact_fd(cfd, buf, 1u) != 0) goto done;
            if (buf[0] == K93_VNC_C2S_FB_UPDATE_REQUEST) {
                if (read_exact_fd(cfd, buf, 9u) != 0) goto done;
            }
        }
        size_t p = 0u;
        frame_pkt[p++] = K93_VNC_S2C_FB_UPDATE;
        frame_pkt[p++] = 0u;
        put_be16(frame_pkt + p, 2u); p += 2u; /* 2 rects per frame */

        uint16_t c1 = (uint16_t)(((f & 31) << 11) | (((f * 2) & 63) << 5) | ((f * 3) & 31));
        /* Rect A: 16x16 Raw RGB565 at (0,0) = 512B */
        put_be16(frame_pkt + p, 0u);  p += 2u;
        put_be16(frame_pkt + p, 0u);  p += 2u;
        put_be16(frame_pkt + p, 16u); p += 2u;
        put_be16(frame_pkt + p, 16u); p += 2u;
        put_be32(frame_pkt + p, (uint32_t)K93_VNC_ENC_RAW); p += 4u;
        for (int k = 0; k < 256; k++) {
            put_le16(frame_pkt + p, c1); p += 2u;
        }

        /* Rect B: alternates Tight Solid (even) and Tight JPEG (odd) */
        if ((f & 1) == 0) {
            put_be16(frame_pkt + p, 32u); p += 2u;
            put_be16(frame_pkt + p, 16u); p += 2u;
            put_be16(frame_pkt + p, 32u); p += 2u;
            put_be16(frame_pkt + p, 32u); p += 2u;
            put_be32(frame_pkt + p, (uint32_t)K93_VNC_ENC_TIGHT); p += 4u;
            frame_pkt[p++] = 0x80u; /* Tight Solid */
            put_le16(frame_pkt + p, (uint16_t)(c1 ^ 0xFFFFu)); p += 2u;
        } else {
            const uint8_t fake_jpg[8] = { 'M','O','C','K','J','P','E','G' };
            put_be16(frame_pkt + p, 64u); p += 2u;
            put_be16(frame_pkt + p, 16u); p += 2u;
            put_be16(frame_pkt + p, 16u); p += 2u;
            put_be16(frame_pkt + p, 16u); p += 2u;
            put_be32(frame_pkt + p, (uint32_t)K93_VNC_ENC_TIGHT); p += 4u;
            frame_pkt[p++] = 0x90u; /* Tight JPEG */
            frame_pkt[p++] = (uint8_t)sizeof(fake_jpg);
            memcpy(frame_pkt + p, fake_jpg, sizeof(fake_jpg)); p += sizeof(fake_jpg);
        }

        if (send(cfd, frame_pkt, p, 0) != (ssize_t)p) goto done;
        srv->frames_sent++;
    }

done:
    close(cfd);
    return NULL;
}

static void test_vnc_500_frame_leak_stress_loopback(void) {
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    TEST_ASSERT(lfd >= 0, "create 500-frame stress socket");
    if (lfd < 0) return;
    int yes = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    TEST_ASSERT(bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) == 0 && listen(lfd, 2) == 0,
                "bind & listen 500-frame stress socket");
    socklen_t alen = sizeof(addr);
    getsockname(lfd, (struct sockaddr *)&addr, &alen);
    uint16_t port = ntohs(addr.sin_port);

    Mock500FrameServer srv;
    memset(&srv, 0, sizeof(srv));
    srv.listen_fd = lfd;
    pthread_t th;
    pthread_create(&th, NULL, mock_500_frame_server_thread, &srv);

    TurboCbState cbs;
    memset(&cbs, 0, sizeof(cbs));
    K93VNCConfig cfg;
    k93_vnc_config_init(&cfg);
    snprintf(cfg.host, sizeof(cfg.host), "127.0.0.1");
    cfg.port = port;
    cfg.prefer_tls = false;
    cfg.allow_plain_fallback = true;
    cfg.lossless_444 = false;
    cfg.auto_still_444_refine = false;
    cfg.timeout_ms = 5000u;
    cfg.callbacks.on_dirty_rect = on_turbo_dirty;
    cfg.callbacks.on_decode_jpeg = on_turbo_decode_jpeg;
    cfg.callbacks.user_ctx = &cbs;

    K93VNCClient *cli = k93_vnc_client_create(&cfg);
    TEST_ASSERT(cli != NULL && k93_vnc_connect(cli) == K93_VNC_OK,
                "500-frame stress VNC connected");

    long rss_warm_kb = -1;
    long rss_end_kb = -1;
    int ok_frames = 0;

    if (k93_vnc_request_update(cli, false, 0u, 0u, 0u, 0u) == K93_VNC_OK) {
        for (int f = 0; f < 500; f++) {
            int prc = k93_vnc_poll_message(cli, 3000u);
            if (prc != 1) break;
            ok_frames++;
            if (f == 15) {
                rss_warm_kb = read_linux_rss_kb();
            }
            if (f < 499) {
                if (k93_vnc_request_update(cli, true, 0u, 0u, 0u, 0u) != K93_VNC_OK) {
                    break;
                }
            }
        }
    }
    rss_end_kb = read_linux_rss_kb();

    K93DeskSessionStats stats;
    k93_vnc_get_stats(cli, &stats);
    TEST_ASSERT(ok_frames == 500 && stats.frames_received == 500u && cbs.rgb565_rects == 1000 &&
                cbs.jpeg_decodes == 250,
                "500-frame sustained VNC RGB565 + Tight JPEG pipelined soak completed cleanly");
    if (rss_warm_kb > 0 && rss_end_kb > 0) {
        long growth_kb = (rss_end_kb > rss_warm_kb) ? (rss_end_kb - rss_warm_kb) : 0;
        TEST_ASSERT(growth_kb <= 2048,
                    "500-frame VNC sustained soak RSS growth bounded (<= 2 MB, zero leak)");
    }

    k93_vnc_client_destroy(cli);
    pthread_join(th, NULL);
    close(lfd);
    TEST_ASSERT(srv.frames_sent == 500, "500-frame mock server transmitted all 500 pipelined frames");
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

    /* Pre-connect interrupt preservation for RustDesk */
    {
        K93RDConfig rd_cfg;
        k93_rd_config_init(&rd_cfg);
        rd_cfg.mode = K93_RD_MODE_DIRECT_LAN;
        snprintf(rd_cfg.host, sizeof(rd_cfg.host), "127.0.0.1");
        rd_cfg.port = 21118u;
        rd_cfg.timeout_ms = 500u;
        K93RDClient *rd_cli = k93_rd_client_create(&rd_cfg);
        TEST_ASSERT(rd_cli != NULL, "pre-interrupt RustDesk client created");
        if (rd_cli) {
            k93_rd_interrupt(rd_cli);
            TEST_ASSERT(k93_rd_connect(rd_cli) == K93_RD_ERR_CLOSED,
                        "RustDesk k93_rd_connect respects prior k93_rd_interrupt immediately");
            k93_rd_client_destroy(rd_cli);
        }
    }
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

static void on_vnc_bell_count(void *ctx) {
    if (ctx) {
        int *cnt = (int *)ctx;
        (*cnt)++;
    }
}

static void *mock_vnc_wait_readable_server(void *arg) {
    int lfd = *(int *)arg;
    int cfd = accept(lfd, NULL, NULL);
    if (cfd < 0) return NULL;

    /* RFB 3.8 + Security None(1) + ServerInit(64x64) */
    static const char kVer[] = "RFB 003.008\n";
    (void)send(cfd, kVer, 12u, 0);
    uint8_t cver[12];
    if (recv(cfd, cver, 12u, MSG_WAITALL) != 12) { close(cfd); return NULL; }
    uint8_t sec_list[2] = { 1u, 1u };
    (void)send(cfd, sec_list, 2u, 0);
    uint8_t sec_pick = 0u;
    if (recv(cfd, &sec_pick, 1u, MSG_WAITALL) != 1) { close(cfd); return NULL; }
    uint8_t sec_ok[4] = { 0u, 0u, 0u, 0u };
    (void)send(cfd, sec_ok, 4u, 0);
    uint8_t shared = 0u;
    if (recv(cfd, &shared, 1u, MSG_WAITALL) != 1) { close(cfd); return NULL; }

    uint8_t srv_init[28];
    memset(srv_init, 0, sizeof(srv_init));
    srv_init[0] = 0u; srv_init[1] = 64u; /* w=64 */
    srv_init[2] = 0u; srv_init[3] = 64u; /* h=64 */
    srv_init[4] = 32u; srv_init[5] = 24u; srv_init[7] = 1u;
    srv_init[9] = 0xFFu; srv_init[11] = 0xFFu; srv_init[13] = 0xFFu;
    srv_init[14] = 0u; srv_init[15] = 8u; srv_init[16] = 16u;
    srv_init[23] = 4u;
    memcpy(srv_init + 24, "Poll", 4u);
    (void)send(cfd, srv_init, sizeof(srv_init), 0);

    /* Wait briefly while client tests idle timeout & wake_fd, then send S2C_BELL (0x02) */
    struct timespec ts = { 0, 60000000L };
    (void)nanosleep(&ts, NULL);
    uint8_t bell = K93_VNC_S2C_BELL;
    (void)send(cfd, &bell, 1u, 0);

    /* Drain briefly until client closes */
    uint8_t drain[128];
    while (recv(cfd, drain, sizeof(drain), 0) > 0) {}
    close(cfd);
    return NULL;
}

static void test_vnc_starttls_and_wait_readable_hardening(void) {
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    TEST_ASSERT(lfd >= 0, "create VNC wait_readable listener");
    if (lfd < 0) return;
    int yes = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    TEST_ASSERT(bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) == 0 && listen(lfd, 2) == 0,
                "bind & listen VNC wait_readable mock");
    socklen_t alen = sizeof(addr);
    getsockname(lfd, (struct sockaddr *)&addr, &alen);
    uint16_t port = ntohs(addr.sin_port);

    pthread_t th;
    pthread_create(&th, NULL, mock_vnc_wait_readable_server, &lfd);

    int bell_count = 0;
    K93VNCConfig cfg;
    k93_vnc_config_init(&cfg);
    snprintf(cfg.host, sizeof(cfg.host), "127.0.0.1");
    cfg.port = port;
    cfg.prefer_tls = false;
    cfg.allow_plain_fallback = true;
    cfg.timeout_ms = 2000u;
    cfg.callbacks.on_bell = on_vnc_bell_count;
    cfg.callbacks.user_ctx = &bell_count;

    K93VNCClient *cli = k93_vnc_client_create(&cfg);
    TEST_ASSERT(cli != NULL && k93_vnc_connect(cli) == K93_VNC_OK,
                "VNC client connects for wait_readable & wake_fd test");

    /* 1. wake_fd < 0 -> direct k93_stream_wait_readable() idle timeout returns 0 */
    TEST_ASSERT(k93_vnc_poll_message(cli, 5u) == 0,
                "VNC poll_message (wake_fd<0) uses k93_stream_wait_readable and returns 0 on timeout");

    /* 2. wake_fd >= 0 -> pipe write wakes poll_message immediately returning 0 */
    int wpipe[2] = { -1, -1 };
    if (pipe(wpipe) == 0) {
        k93_vnc_set_wake_fd(cli, wpipe[0]);
        uint8_t wb = 1u;
        TEST_ASSERT(write(wpipe[1], &wb, 1u) == 1, "write byte to VNC wake_fd pipe");
        TEST_ASSERT(k93_vnc_poll_message(cli, 500u) == 0,
                    "VNC poll_message wakes immediately on wake_fd");
        uint8_t drain_b = 0u;
        ssize_t rn = read(wpipe[0], &drain_b, 1u);
        TEST_ASSERT(rn == 1 && drain_b == 1u, "drain wake_fd pipe byte");
        k93_vnc_set_wake_fd(cli, -1);
        close(wpipe[0]);
        close(wpipe[1]);
    }

    /* 3. Receive S2C_BELL via k93_stream_wait_readable() */
    int prc = k93_vnc_poll_message(cli, 1000u);
    TEST_ASSERT(prc == 1 && bell_count == 1,
                "VNC poll_message receives S2C_BELL cleanly via k93_stream_wait_readable");

    k93_vnc_client_destroy(cli);
    pthread_join(th, NULL);
    close(lfd);
}

int main(void) {
    test_vnc_unit_and_adversarial();
    test_vnc_ard_crypto_unit();
    test_vnc_loopback_roundtrip();
    test_vnc_macos_ard_hextile_loopback();
    test_vnc_adversarial_loopback();
    test_vnc_rgb565_turbo_and_444_switch_loopback();
    test_vnc_fast_return_defers_while_update_inflight();
    test_vnc_missing_credentials_errors_loopback();
    test_vnc_500_frame_leak_stress_loopback();
    test_vnc_starttls_and_wait_readable_hardening();
    test_rustdesk_unit_and_adversarial();
    test_rustdesk_loopback_roundtrip();
    test_rustdesk_adversarial_security();

    printf("test_vnc_rustdesk: passed=%d failed=%d\n", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
