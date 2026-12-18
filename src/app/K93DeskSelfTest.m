#import "app/K93DeskSelfTest.h"
#import "ui/K93DeskShellViewController.h"
#import "ui/K93DeskHostsViewController.h"
#import "ui/K93DeskCanvasViewController.h"
#import "ui/K93DeskProtocolsViewController.h"
#import "ui/K93DeskDiagnosticsViewController.h"
#import "core/K93DeskSessionManager.h"
#import "core/K93DeskTelemetry.h"
#import "core/K93DeskHostSecrets.h"
#import "backends/vnc/K93VNCBackend.h"
#import "backends/beam/K93BeamBackend.h"
#include "core/K93DeskProtocol.h"
#include "core/K93DeskHostStore.h"
#include "core/K93DeskWOL.h"
#include "backends/moonlight/K93MoonlightCore.h"
#include "backends/rdp/K93RDPCore.h"
#include "backends/vnc/K93VNCCore.h"
#include "backends/rustdesk/K93RustDeskCore.h"
#include "backends/beam/K93BeamProto.h"
#import <K93ApplianceKit.h>
#import "runtime/K93SecretStore.h"
#import "net/K93LANDiscovery.h"
#include "net/K93UDPSocket.h"
#include "core/K93Crypto.h"

#include <arpa/inet.h>
#include <errno.h>
#include <math.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

static void k93_desk_st_secure_zero(void *ptr, size_t len) {
    if (!ptr || len == 0u) {
        return;
    }
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len-- > 0u) {
        *p++ = 0u;
    }
}

static void k93_desk_st_noop_timer_cb(CFRunLoopTimerRef timer, void *info) {
    (void)timer;
    (void)info;
}

/*
 * On Darwin/iOS 8 headless CLI (without UIApplicationMain), kCFRunLoopDefaultMode
 * starts with 0 sources/timers, causing CFRunLoopRunInMode() to return
 * kCFRunLoopRunFinished immediately without polling _dispatch_get_main_queue_port_4CF().
 * Attaching a far-future no-op timer keeps the mode non-empty so main-queue GCD
 * blocks (GL texture uploads, stats, delegate callbacks) drain cleanly with 0% spin.
 */
static CFRunLoopTimerRef k93_desk_st_attach_main_runloop_keepalive(void) {
    CFRunLoopTimerRef timer = CFRunLoopTimerCreate(
        kCFAllocatorDefault,
        CFAbsoluteTimeGetCurrent() + 86400.0,
        86400.0,
        0,
        0,
        k93_desk_st_noop_timer_cb,
        NULL);
    if (timer != NULL) {
        CFRunLoopAddTimer(CFRunLoopGetMain(), timer, kCFRunLoopDefaultMode);
    }
    return timer;
}

static void k93_desk_st_detach_main_runloop_keepalive(CFRunLoopTimerRef timer) {
    if (timer != NULL) {
        CFRunLoopTimerInvalidate(timer);
        CFRelease(timer);
    }
}

static void k93_desk_st_pump_main_runloop(CFTimeInterval seconds) {
    CFAbsoluteTime t0 = CFAbsoluteTimeGetCurrent();
    CFRunLoopRunResult res = CFRunLoopRunInMode(kCFRunLoopDefaultMode, seconds, false);
    if (res == kCFRunLoopRunFinished) {
        CFAbsoluteTime elapsed = CFAbsoluteTimeGetCurrent() - t0;
        if (elapsed < seconds) {
            useconds_t remUs = (useconds_t)((seconds - elapsed) * 1000000.0);
            if (remUs > 0u) {
                usleep(remUs);
            }
        }
    }
}

@interface K93DeskBenchObserver : NSObject <K93DeskBackendDelegate> {
    NSLock *_lock;
    BOOL _streaming;
    BOOL _hadError;
    NSInteger _errorCode;
    NSString *_errorMessage;
    NSError *_lastErrorObject;
    uint64_t _dirtyRectCount;
    uint64_t _videoFrameCount;
    CFAbsoluteTime _lastActivityTime;
}
@property (nonatomic, assign, readonly) BOOL streaming;
@property (nonatomic, assign, readonly) BOOL hadError;
@property (nonatomic, assign, readonly) NSInteger errorCode;
@property (nonatomic, copy, readonly, nullable) NSString *errorMessage;
@property (nonatomic, strong, readonly, nullable) NSError *lastErrorObject;
@property (nonatomic, assign, readonly) uint64_t dirtyRectCount;
@property (nonatomic, assign, readonly) uint64_t videoFrameCount;
@property (nonatomic, assign, readonly) CFAbsoluteTime lastActivityTime;
@end

@implementation K93DeskBenchObserver

- (instancetype)init {
    self = [super init];
    if (self) {
        _lock = [[NSLock alloc] init];
    }
    return self;
}

- (BOOL)streaming {
    [_lock lock];
    BOOL v = _streaming;
    [_lock unlock];
    return v;
}

- (BOOL)hadError {
    [_lock lock];
    BOOL v = _hadError;
    [_lock unlock];
    return v;
}

- (NSInteger)errorCode {
    [_lock lock];
    NSInteger v = _errorCode;
    [_lock unlock];
    return v;
}

- (nullable NSString *)errorMessage {
    [_lock lock];
    NSString *v = [_errorMessage copy];
    [_lock unlock];
    return v;
}

- (nullable NSError *)lastErrorObject {
    [_lock lock];
    NSError *v = _lastErrorObject;
    [_lock unlock];
    return v;
}

- (uint64_t)dirtyRectCount {
    [_lock lock];
    uint64_t v = _dirtyRectCount;
    [_lock unlock];
    return v;
}

- (uint64_t)videoFrameCount {
    [_lock lock];
    uint64_t v = _videoFrameCount;
    [_lock unlock];
    return v;
}

- (CFAbsoluteTime)lastActivityTime {
    [_lock lock];
    CFAbsoluteTime v = _lastActivityTime;
    [_lock unlock];
    return v;
}

- (void)deskBackend:(id<K93DeskBackend>)backend
     didChangeState:(K93DeskConnectionState)state
            message:(nullable NSString *)message {
    (void)backend;
    [_lock lock];
    if (state == K93_DESK_STATE_STREAMING) {
        _streaming = YES;
        _lastActivityTime = CFAbsoluteTimeGetCurrent();
    } else if (state == K93_DESK_STATE_ERROR) {
        _hadError = YES;
        if (message.length > 0 && _errorMessage.length == 0) {
            _errorMessage = [message copy];
        }
    }
    [_lock unlock];
}

- (void)deskBackend:(id<K93DeskBackend>)backend
didReceiveDirtyRect:(const K93DeskDirtyRect *)rect {
    (void)backend;
    (void)rect;
    [_lock lock];
    _dirtyRectCount++;
    _lastActivityTime = CFAbsoluteTimeGetCurrent();
    [_lock unlock];
}

- (void)deskBackend:(id<K93DeskBackend>)backend
didReceiveVideoFrame:(const K93DeskVideoFrame *)frame {
    (void)backend;
    (void)frame;
    [_lock lock];
    _videoFrameCount++;
    _lastActivityTime = CFAbsoluteTimeGetCurrent();
    [_lock unlock];
}

- (void)deskBackend:(id<K93DeskBackend>)backend
  didEncounterError:(NSError *)error {
    (void)backend;
    [_lock lock];
    _hadError = YES;
    _errorCode = error ? error.code : 0;
    _lastErrorObject = error;
    if (error.localizedDescription.length > 0) {
        _errorMessage = [error.localizedDescription copy];
    }
    [_lock unlock];
}

@end

@interface K93DeskSelfTestStateObserver : NSObject <K93DeskSessionManagerDelegate> {
    NSLock *_lock;
    BOOL _sawConnecting;
    BOOL _sawError;
    BOOL _sawDisconnectedAfterError;
    BOOL _sawStreaming;
    NSString *_lastError;
}
@property (nonatomic, assign, readonly) BOOL sawConnecting;
@property (nonatomic, assign, readonly) BOOL sawError;
@property (nonatomic, assign, readonly) BOOL sawDisconnectedAfterError;
@property (nonatomic, assign, readonly) BOOL sawStreaming;
@property (nonatomic, copy, readonly, nullable) NSString *lastError;
@end

@implementation K93DeskSelfTestStateObserver

- (instancetype)init {
    self = [super init];
    if (self) {
        _lock = [[NSLock alloc] init];
    }
    return self;
}

- (BOOL)sawConnecting {
    [_lock lock];
    BOOL v = _sawConnecting;
    [_lock unlock];
    return v;
}

- (BOOL)sawError {
    [_lock lock];
    BOOL v = _sawError;
    [_lock unlock];
    return v;
}

- (BOOL)sawDisconnectedAfterError {
    [_lock lock];
    BOOL v = _sawDisconnectedAfterError;
    [_lock unlock];
    return v;
}

- (BOOL)sawStreaming {
    [_lock lock];
    BOOL v = _sawStreaming;
    [_lock unlock];
    return v;
}

- (nullable NSString *)lastError {
    [_lock lock];
    NSString *v = [_lastError copy];
    [_lock unlock];
    return v;
}

- (void)sessionManager:(K93DeskSessionManager *)manager
        didChangeState:(K93DeskConnectionState)state
              protocol:(K93DeskProtocolKind)protocol
               message:(nullable NSString *)message {
    (void)manager;
    (void)protocol;
    [_lock lock];
    if (state == K93_DESK_STATE_CONNECTING) {
        _sawConnecting = YES;
    } else if (state == K93_DESK_STATE_ERROR) {
        _sawError = YES;
        if (message.length > 0) {
            _lastError = [message copy];
        }
    } else if (state == K93_DESK_STATE_DISCONNECTED) {
        if (_sawError) {
            _sawDisconnectedAfterError = YES;
        }
    } else if (state == K93_DESK_STATE_STREAMING) {
        _sawStreaming = YES;
    }
    [_lock unlock];
}

- (void)sessionManager:(K93DeskSessionManager *)manager
     didEncounterError:(NSError *)error {
    (void)manager;
    [_lock lock];
    _sawError = YES;
    if (error.localizedDescription.length > 0) {
        _lastError = [error.localizedDescription copy];
    }
    [_lock unlock];
}

@end

static void k93_desk_st_tick_runloop(NSTimeInterval seconds) {
    NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:seconds];
    while ([deadline timeIntervalSinceNow] > 0.0) {
        CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.015, true);
    }
}

static void k93_desk_st_run_on_main(dispatch_block_t block) {
    if (!block) return;
    if ([NSThread isMainThread]) {
        block();
    } else {
        dispatch_sync(dispatch_get_main_queue(), block);
    }
}

static BOOL k93_desk_st_save_view_png(UIView *view, NSString *path, NSUInteger *outBytes) {
    if (outBytes) *outBytes = 0;
    if (!view || path.length == 0) return NO;
    CGSize sz = view.bounds.size;
    if (sz.width < 10.0f || sz.height < 10.0f) return NO;
    UIGraphicsBeginImageContextWithOptions(sz, YES, 1.0f);
    CGContextRef ctx = UIGraphicsGetCurrentContext();
    if (ctx) {
        [view.layer renderInContext:ctx];
    }
    UIImage *img = UIGraphicsGetImageFromCurrentImageContext();
    UIGraphicsEndImageContext();
    if (!img) return NO;
    NSData *png = UIImagePNGRepresentation(img);
    if (png.length == 0) return NO;
    if (outBytes) *outBytes = png.length;
    return [png writeToFile:path atomically:YES];
}

static void k93_desk_st_put_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)(v >> 8);
}

static void k93_desk_st_put_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void k93_desk_st_rd_h264_cb(const K93RDEncodedVideoFrame *frame, void *ctx) {
    if (frame && frame->len > 0u && ctx) {
        int *cnt = (int *)ctx;
        (*cnt)++;
    }
}

/* ---- v1.3.0 Loopback Helpers (K93Beam Plaintext/TLS-Mismatch, STARTTLS, HTTP Pull) ---- */

static int k93_desk_st_listen_loopback(uint16_t *out_port) {
    if (out_port) *out_port = 0u;
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) return -1;
    int yes = 1;
    (void)setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(lfd, 4) != 0) {
        close(lfd);
        return -1;
    }
    socklen_t alen = sizeof(addr);
    if (getsockname(lfd, (struct sockaddr *)&addr, &alen) != 0) {
        close(lfd);
        return -1;
    }
    if (out_port) *out_port = ntohs(addr.sin_port);
    return lfd;
}

static int k93_desk_st_recv_exact(int fd, uint8_t *buf, size_t len) {
    size_t got = 0u;
    while (got < len) {
        ssize_t n = recv(fd, buf + got, len - got, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        got += (size_t)n;
    }
    return 0;
}

static int k93_desk_st_send_all(int fd, const uint8_t *buf, size_t len) {
    size_t sent = 0u;
    while (sent < len) {
        ssize_t n = send(fd, buf + sent, len - sent, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        sent += (size_t)n;
    }
    return 0;
}

typedef struct K93DeskSTLoopbackServer {
    int  listen_fd;
    int  mode; /* 0 = plaintext K93BM1 server, 1 = plaintext peer rejecting TLS ClientHello, 2 = STARTTLS plaintext peer */
    int  handshake_ok;
    int  saw_ping;
    int  saw_bye;
    char token[32];
} K93DeskSTLoopbackServer;

static void *k93_desk_st_loopback_thread(void *arg) {
    K93DeskSTLoopbackServer *srv = (K93DeskSTLoopbackServer *)arg;
    if (!srv || srv->listen_fd < 0) return NULL;

    struct timeval atv = { 3, 0 };
    (void)setsockopt(srv->listen_fd, SOL_SOCKET, SO_RCVTIMEO, &atv, sizeof(atv));
    int cfd = accept(srv->listen_fd, NULL, NULL);
    if (cfd < 0) return NULL;

    struct timeval tv = { 3, 0 };
    (void)setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#ifdef SO_NOSIGPIPE
    int nosig = 1;
    (void)setsockopt(cfd, SOL_SOCKET, SO_NOSIGPIPE, &nosig, sizeof(nosig));
#endif

    if (srv->mode == 1) {
        /* Plaintext K93Beam host receiving an accidental TLS ClientHello -> send plaintext banner */
        uint8_t peek[64];
        (void)recv(cfd, peek, sizeof(peek), 0);
        static const char kPlainBanner[] = "K93BM1_PLAINTEXT_HOST\r\n";
        (void)k93_desk_st_send_all(cfd, (const uint8_t *)kPlainBanner, sizeof(kPlainBanner) - 1u);
        close(cfd);
        return NULL;
    }

    if (srv->mode == 2) {
        /* Mid-stream STARTTLS peer: complete 4-byte plain greeting then reply plaintext to ClientHello */
        uint8_t req[4];
        if (k93_desk_st_recv_exact(cfd, req, 4u) == 0 && memcmp(req, "STLS", 4u) == 0) {
            static const char kOk[] = "OK\r\n";
            (void)k93_desk_st_send_all(cfd, (const uint8_t *)kOk, 4u);
            uint8_t hello[64];
            (void)recv(cfd, hello, sizeof(hello), 0);
            static const char kNoTls[] = "PLAIN_NO_STARTTLS\r\n";
            (void)k93_desk_st_send_all(cfd, (const uint8_t *)kNoTls, sizeof(kNoTls) - 1u);
        }
        close(cfd);
        return NULL;
    }

    /* Mode 0: Full plaintext K93BM1 loopback server (HELLO -> WELCOME -> H264 + STILL444 + PONG) */
    uint8_t hbuf[K93_BEAM_HEADER_SIZE];
    if (k93_desk_st_recv_exact(cfd, hbuf, sizeof(hbuf)) != 0) {
        close(cfd);
        return NULL;
    }
    K93BeamHeader hh;
    if (k93_beam_header_decode(hbuf, &hh) != K93_BEAM_OK ||
        hh.msg_type != K93_BEAM_MSG_HELLO ||
        hh.payload_len != K93_BEAM_HELLO_PAYLOAD_SIZE) {
        close(cfd);
        return NULL;
    }
    uint8_t hello_raw[K93_BEAM_HELLO_PAYLOAD_SIZE];
    if (k93_desk_st_recv_exact(cfd, hello_raw, sizeof(hello_raw)) != 0) {
        close(cfd);
        return NULL;
    }
    K93BeamHello hello_dec;
    if (k93_beam_hello_decode(hello_raw, sizeof(hello_raw), &hello_dec) != K93_BEAM_OK) {
        close(cfd);
        return NULL;
    }
    size_t tok_len = strlen(srv->token);
    if (k93_beam_hello_verify(hello_raw, sizeof(hello_raw),
                              tok_len > 0u ? srv->token : NULL, tok_len) != K93_BEAM_OK) {
        close(cfd);
        return NULL;
    }
    srv->handshake_ok = 1;

    /* Send WELCOME */
    K93BeamWelcome wel;
    memset(&wel, 0, sizeof(wel));
    wel.status = K93_BEAM_WELCOME_OK;
    wel.session_id = 0x93001300u;
    wel.width = 1024u;
    wel.height = 768u;
    wel.fps = 60u;
    wel.idle_fps = 3u;
    wel.cap_flags = K93_BEAM_CAP_H264_ANNEXB | K93_BEAM_CAP_STILL_444 |
                    K93_BEAM_CAP_ADAPTIVE_IDLE | K93_BEAM_CAP_INPUT_ACK;
    wel.still_delay_ms = 250u;
    wel.bitrate_kbps = 8000u;
    wel.max_tile_dim = 1024u;
    uint8_t wbody[K93_BEAM_WELCOME_PAYLOAD_SIZE];
    (void)k93_beam_welcome_encode(&wel,
                                  hello_dec.client_nonce,
                                  tok_len > 0u ? srv->token : NULL,
                                  tok_len,
                                  wbody);

    K93BeamHeader wh = { K93_BEAM_PROTO_VERSION, K93_BEAM_MSG_WELCOME, 0u, 0u, 1u, 1u,
                         K93_BEAM_WELCOME_PAYLOAD_SIZE, 0x93001300u };
    uint8_t whdr[K93_BEAM_HEADER_SIZE];
    (void)k93_beam_header_encode(&wh, whdr);
    if (k93_desk_st_send_all(cfd, whdr, sizeof(whdr)) != 0 ||
        k93_desk_st_send_all(cfd, wbody, sizeof(wbody)) != 0) {
        close(cfd);
        return NULL;
    }

    /* Send 1 synthetic Annex-B H.264 IDR keyframe */
    static const uint8_t kSynNAL[] = {
        0x00u, 0x00u, 0x00u, 0x01u, 0x67u, 0x42u, 0xC0u, 0x1Fu,
        0x00u, 0x00u, 0x00u, 0x01u, 0x68u, 0xCEu, 0x38u, 0x80u,
        0x00u, 0x00u, 0x00u, 0x01u, 0x65u, 0x88u, 0x84u, 0x21u
    };
    uint8_t vbuf[128];
    size_t vlen = 0u;
    K93BeamVideoFrame vframe;
    memset(&vframe, 0, sizeof(vframe));
    vframe.pts_us = 1000ull;
    vframe.frame_id = 1u;
    vframe.width = 1024u;
    vframe.height = 768u;
    vframe.flags = (uint16_t)(K93_BEAM_HDR_FLAG_KEYFRAME | K93_BEAM_HDR_FLAG_SPS_PPS);
    vframe.nal_data = kSynNAL;
    vframe.nal_len = sizeof(kSynNAL);
    if (k93_beam_video_encode(&vframe, vbuf, sizeof(vbuf), &vlen) == K93_BEAM_OK) {
        K93BeamHeader vh = { K93_BEAM_PROTO_VERSION, K93_BEAM_MSG_VIDEO_H264,
                             (uint16_t)(K93_BEAM_HDR_FLAG_KEYFRAME | K93_BEAM_HDR_FLAG_SPS_PPS),
                             0u, 1u, 2u, (uint32_t)vlen, 0x93001300u };
        (void)k93_beam_header_encode(&vh, whdr);
        (void)k93_desk_st_send_all(cfd, whdr, sizeof(whdr));
        (void)k93_desk_st_send_all(cfd, vbuf, vlen);
    }

    /* Send 1 lossless Zlib 16x16 BGRA8888 STILL_444 tile */
    uint8_t px[16u * 16u * 4u];
    for (size_t i = 0u; i < sizeof(px); i += 4u) {
        px[i + 0u] = 0xCCu; px[i + 1u] = 0x88u; px[i + 2u] = 0x22u; px[i + 3u] = 0xFFu;
    }
    K93BeamStillTile tinfo;
    memset(&tinfo, 0, sizeof(tinfo));
    tinfo.x = 0u; tinfo.y = 0u; tinfo.width = 16u; tinfo.height = 16u;
    tinfo.uncompressed_size = (uint32_t)sizeof(px);
    tinfo.pixel_format = K93_BEAM_PIXFMT_BGRA8888;
    tinfo.compression = K93_BEAM_COMP_ZLIB;
    tinfo.tile_flags = K93_BEAM_TILE_FLAG_FINAL;
    uint8_t tbuf[2048];
    size_t tlen = 0u;
    if (k93_beam_tile_encode(&tinfo, px, sizeof(px), true, 1, tbuf, sizeof(tbuf), &tlen) == K93_BEAM_OK) {
        K93BeamHeader th = { K93_BEAM_PROTO_VERSION, K93_BEAM_MSG_STILL_444,
                             K93_BEAM_HDR_FLAG_ZLIB, 0u, 1u, 3u, (uint32_t)tlen, 0x93001300u };
        (void)k93_beam_header_encode(&th, whdr);
        (void)k93_desk_st_send_all(cfd, whdr, sizeof(whdr));
        (void)k93_desk_st_send_all(cfd, tbuf, tlen);
    }

    /* Handle client PING / BYE / KEYFRAME_REQ until close */
    uint32_t seq = 4u;
    for (int iter = 0; iter < 16; iter++) {
        if (k93_desk_st_recv_exact(cfd, hbuf, sizeof(hbuf)) != 0) break;
        K93BeamHeader ch;
        if (k93_beam_header_decode(hbuf, &ch) != K93_BEAM_OK || ch.payload_len > 256u) break;
        uint8_t body[256];
        if (ch.payload_len > 0u && k93_desk_st_recv_exact(cfd, body, ch.payload_len) != 0) break;

        if (ch.msg_type == K93_BEAM_MSG_PING && ch.payload_len == K93_BEAM_PING_PAYLOAD_SIZE) {
            srv->saw_ping = 1;
            K93BeamPingPong pp;
            if (k93_beam_ping_decode(body, ch.payload_len, &pp) == K93_BEAM_OK) {
                pp.server_ts_us = k93_beam_now_us();
                uint8_t pong_body[K93_BEAM_PING_PAYLOAD_SIZE];
                (void)k93_beam_ping_encode(&pp, pong_body);
                K93BeamHeader ph = { K93_BEAM_PROTO_VERSION, K93_BEAM_MSG_PONG, 0u, 0u, 1u,
                                     seq++, K93_BEAM_PING_PAYLOAD_SIZE, 0x93001300u };
                (void)k93_beam_header_encode(&ph, whdr);
                (void)k93_desk_st_send_all(cfd, whdr, sizeof(whdr));
                (void)k93_desk_st_send_all(cfd, pong_body, sizeof(pong_body));
            }
        } else if (ch.msg_type == K93_BEAM_MSG_BYE) {
            srv->saw_bye = 1;
            break;
        }
    }

    close(cfd);
    return NULL;
}

static NSString * _Nullable k93_desk_st_http_get_loopback(uint16_t port, NSString *path) {
    if (port == 0u || path.length == 0) return nil;
    K93TLSStreamConfig cfg;
    k93_tls_config_init(&cfg, false);
    cfg.timeout_ms = 3000u;
    K93TLSStream *stream = NULL;
    if (k93_stream_connect("127.0.0.1", port, &cfg, &stream) != K93_STREAM_OK || !stream) {
        return nil;
    }
    NSString *req = [NSString stringWithFormat:
                     @"GET %@ HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nConnection: close\r\n\r\n",
                     path, (unsigned)port];
    NSData *reqData = [req dataUsingEncoding:NSUTF8StringEncoding];
    if (k93_stream_write_all(stream, reqData.bytes, reqData.length) != K93_STREAM_OK) {
        k93_stream_close(stream);
        return nil;
    }
    NSMutableData *resp = [NSMutableData dataWithCapacity:4096];
    uint8_t buf[2048];
    while (resp.length < 32768u) {
        ssize_t n = k93_stream_read(stream, buf, sizeof(buf));
        if (n <= 0) break;
        [resp appendBytes:buf length:(NSUInteger)n];
    }
    k93_stream_close(stream);
    return [[NSString alloc] initWithData:resp encoding:NSUTF8StringEncoding];
}

@implementation K93DeskSelfTest

+ (int)runSelfTest {
    K93DeskSelfTestSummary s = [self runSelfTestWithSummary];
    return (s.failed == 0 && s.passed >= 140) ? 0 : 1;
}

+ (K93DeskSelfTestSummary)runSelfTestWithSummary {
    __block NSInteger passed = 0;
    __block NSInteger failed = 0;

    void (^assertCheck)(BOOL, NSString *) = ^(BOOL cond, NSString *label) {
        if (cond) {
            passed++;
            printf("[PASS] %s\n", label.UTF8String);
        } else {
            failed++;
            printf("[FAIL] %s\n", label.UTF8String);
        }
        fflush(stdout);
    };

    printf("=== K93Desk v1.3.0 Live Silicon Self-Test ===\n");
    fflush(stdout);

    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *tmpRoot = [NSTemporaryDirectory() stringByAppendingPathComponent:
                         [NSString stringWithFormat:@"k93desk_selftest_%d", getpid()]];
    [fm createDirectoryAtPath:tmpRoot withIntermediateDirectories:YES attributes:nil error:nil];

    /* 1. Core Protocol Types, HostStore & Wake-on-LAN (14 assertions) */
    @autoreleasepool {
        assertCheck(K93_DESK_PROTO_COUNT == 5 && K93_DESK_PRESET_COUNT == 17,
                    @"Core.5_protocols_and_17_presets_defined");

        K93DeskHostProfile usbProf;
        k93_desk_host_profile_init_preset(&usbProf, K93_DESK_PRESET_FOUNDATION_SUNSHINE);
        strncpy(usbProf.address, "192.0.2.99", sizeof(usbProf.address) - 1u);
        assertCheck(usbProf.width == 1024u && usbProf.height == 768u && usbProf.fps == 60u,
                    @"Core.FoundationSunshine_1024x768_60fps");
        assertCheck(usbProf.wired_usb_loopback &&
                    strcmp(k93_desk_effective_host_address(&usbProf), "127.0.0.1") == 0,
                    @"Core.WiredUSB_overrides_127_0_0_1");

        /* macOS Screen Sharing preset & URI/Tailscale endpoint sanitizer (v1.2.0) */
        K93DeskHostProfile macPreset;
        k93_desk_host_profile_init_preset(&macPreset, K93_DESK_PRESET_MACOS_SCREEN_SHARING);
        assertCheck(macPreset.protocol == K93_DESK_PROTO_VNC &&
                    macPreset.port == 5900u &&
                    !macPreset.tls_enabled &&
                    !macPreset.still_444_refinement,
                    @"Core.MacOSScreenSharing_preset_VNC_5900_noTLS_fastMotion");
        assertCheck(K93_DESK_PIXFMT_RGB565 == 2 &&
                    K93GLESPixelFormatRGB565 == 2 &&
                    K93DeskErrorCredentialsRequired == 1011 &&
                    K93DeskErrorPairingRequired == 1012,
                    @"Core.v120_RGB565_and_AuthError_constants");

        char sanHost[K93_DESK_HOST_ADDR_MAX];
        uint16_t sanPort = 5900u;
        BOOL sanVncOk = (k93_desk_sanitize_host_endpoint("vnc://192.0.2.111/", sanHost, sizeof(sanHost), &sanPort) == 0 &&
                         strcmp(sanHost, "192.0.2.111") == 0 && sanPort == 5900u);
        sanPort = 3389u;
        BOOL sanRdpOk = (k93_desk_sanitize_host_endpoint("rdp://10.0.0.5:3390/", sanHost, sizeof(sanHost), &sanPort) == 0 &&
                         strcmp(sanHost, "10.0.0.5") == 0 && sanPort == 3390u);
        sanPort = 5900u;
        BOOL sanTsIpOk = (k93_desk_sanitize_host_endpoint("vnc://100.64.0.10:5900/", sanHost, sizeof(sanHost), &sanPort) == 0 &&
                          strcmp(sanHost, "100.64.0.10") == 0 && sanPort == 5900u);
        sanPort = 3389u;
        BOOL sanTsDnsOk = (k93_desk_sanitize_host_endpoint("rdp://workstation.example.ts.net/", sanHost, sizeof(sanHost), &sanPort) == 0 &&
                           strcmp(sanHost, "workstation.example.ts.net") == 0 && sanPort == 3389u);
        assertCheck(sanVncOk && sanRdpOk && sanTsIpOk && sanTsDnsOk,
                    @"HostStore.sanitize_URI_vnc_rdp_and_Tailscale");

        BOOL sanInvOk = (k93_desk_sanitize_host_endpoint("", sanHost, sizeof(sanHost), &sanPort) == -1 &&
                         k93_desk_sanitize_host_endpoint("vnc://", sanHost, sizeof(sanHost), &sanPort) == -1 &&
                         k93_desk_sanitize_host_endpoint("host:99999", sanHost, sizeof(sanHost), &sanPort) == -1 &&
                         k93_desk_sanitize_host_endpoint("host:0", sanHost, sizeof(sanHost), &sanPort) == -1 &&
                         k93_desk_sanitize_host_endpoint("host:abc", sanHost, sizeof(sanHost), &sanPort) == -1);
        assertCheck(sanInvOk, @"HostStore.sanitize_URI_rejects_invalid");

        K93DeskHostStore store;
        k93_desk_host_store_init(&store);
        assertCheck(k93_desk_host_store_seed_defaults(&store) == 0 && k93_desk_host_store_count(&store) >= 5u,
                    @"HostStore.seed_defaults");

        K93DeskHostProfile custom;
        k93_desk_host_profile_init_preset(&custom, K93_DESK_PRESET_VIBEPOLLO);
        strncpy(custom.name, "SelfTest Box", sizeof(custom.name) - 1u);
        strncpy(custom.address, "10.10.0.5", sizeof(custom.address) - 1u);
        strncpy(custom.mac_address, "00:11:22:33:44:55", sizeof(custom.mac_address) - 1u);
        custom.bitrate_kbps = 999999u;
        char assignedId[K93_DESK_HOST_ID_MAX];
        assertCheck(k93_desk_host_store_upsert(&store, &custom, assignedId, sizeof(assignedId)) == 0,
                    @"HostStore.upsert_custom_host");
        const K93DeskHostProfile *found = k93_desk_host_store_find(&store, assignedId);
        assertCheck(found != NULL && found->bitrate_kbps == K93_DESK_MAX_BITRATE_KBPS,
                    @"HostStore.clamp_bitrate_15Mbps");

        NSString *storePath = [tmpRoot stringByAppendingPathComponent:@"hosts.json"];
        assertCheck(k93_desk_host_store_save_file(&store, storePath.UTF8String) == 0,
                    @"HostStore.atomic_save_file");
        K93DeskHostStore reloaded;
        assertCheck(k93_desk_host_store_load_file(&reloaded, storePath.UTF8String) == 0 &&
                    k93_desk_host_store_count(&reloaded) == k93_desk_host_store_count(&store),
                    @"HostStore.atomic_load_file_exact");
        assertCheck(k93_desk_host_store_from_json(&reloaded, "{corrupt", 8u) != 0,
                    @"HostStore.rejects_malformed_json");
        assertCheck(k93_desk_host_store_remove(&store, assignedId) == 0,
                    @"HostStore.remove_host");

        /* Selective clear_demo_hosts removes seeded demos while preserving user hosts (v1.2.0) */
        K93DeskHostStore demoStore;
        k93_desk_host_store_init(&demoStore);
        k93_desk_host_store_seed_defaults(&demoStore);
        size_t demoSeeded = k93_desk_host_store_count(&demoStore);
        K93DeskHostProfile firstDemo;
        BOOL isDemoDetected = (k93_desk_host_store_get(&demoStore, 0u, &firstDemo) == 0 &&
                               k93_desk_host_profile_is_demo(&firstDemo));
        K93DeskHostProfile userKeep;
        k93_desk_host_profile_init_preset(&userKeep, K93_DESK_PRESET_MACOS_SCREEN_SHARING);
        strncpy(userKeep.name, "Keep User Mac", sizeof(userKeep.name) - 1u);
        strncpy(userKeep.address, "198.51.100.88", sizeof(userKeep.address) - 1u);
        char keepId[K93_DESK_HOST_ID_MAX];
        k93_desk_host_store_upsert(&demoStore, &userKeep, keepId, sizeof(keepId));
        size_t clearedDemos = k93_desk_host_store_clear_demo_hosts(&demoStore);
        assertCheck(isDemoDetected &&
                    clearedDemos == demoSeeded &&
                    k93_desk_host_store_count(&demoStore) == 1u &&
                    k93_desk_host_store_find(&demoStore, keepId) != NULL,
                    @"HostStore.clear_demo_hosts_preserves_user_hosts");

        uint8_t mac[K93_DESK_WOL_MAC_LEN];
        char macFmt[32];
        uint8_t wolPkt[K93_DESK_WOL_PACKET_LEN];
        assertCheck(k93_desk_wol_parse_mac("aa-bb-cc-dd-ee-01", mac) == 0 &&
                    k93_desk_wol_format_mac(mac, macFmt, sizeof(macFmt)) == 0 &&
                    strcmp(macFmt, "AA:BB:CC:DD:EE:01") == 0,
                    @"WOL.parse_and_format_MAC");
        assertCheck(k93_desk_wol_parse_mac("00:00:00:00:00:00", mac) != 0 &&
                    k93_desk_wol_parse_mac("FF:FF:FF:FF:FF:FF", mac) != 0,
                    @"WOL.rejects_zero_and_broadcast_MAC");
        assertCheck(k93_desk_wol_build_packet(mac, wolPkt) != 0 ||
                    k93_desk_wol_build_packet_from_str("DE:AD:BE:EF:12:34", wolPkt) == 0,
                    @"WOL.build_102B_magic_packet");
        BOOL wolHeaderOk = (wolPkt[0] == 0xFFu && wolPkt[5] == 0xFFu &&
                            wolPkt[6] == 0xDEu && wolPkt[96] == 0xDEu && wolPkt[101] == 0x34u);
        assertCheck(wolHeaderOk, @"WOL.magic_packet_16x_MAC_exact");
    }

    /* 2. Moonlight / GameStream Engine (10 assertions) */
    @autoreleasepool {
        K93DeskHostProfile prof;
        k93_desk_host_profile_init_preset(&prof, K93_DESK_PRESET_VIBEPOLLO);
        strncpy(prof.address, "198.51.100.50", sizeof(prof.address) - 1u);
        K93MoonlightConfig cfg;
        k93_ml_config_from_profile(&prof, &cfg);
        assertCheck(cfg.width == 1024u && cfg.height == 768u && cfg.request_virtual_display,
                    @"Moonlight.config_1024x768_virtual_display");

        K93MoonlightIdentity ident;
        assertCheck(k93_ml_identity_init(&ident, NULL) == K93_ML_OK && strlen(ident.unique_id) == 16u,
                    @"Moonlight.identity_init_SHA256");

        char lpath[1024];
        assertCheck(k93_ml_build_launch_path(&ident, &cfg, 101u, false, lpath, sizeof(lpath)) == K93_ML_OK &&
                    strstr(lpath, "width=1024") != NULL && strstr(lpath, "codec=h264") != NULL &&
                    strstr(lpath, "hdr=0") != NULL,
                    @"Moonlight.launch_query_forces_H264_SDR");

        char sdp[2048];
        size_t sdpLen = 0;
        assertCheck(k93_ml_rtsp_build_announce_sdp(&cfg, sdp, sizeof(sdp), &sdpLen) == K93_ML_OK &&
                    strstr(sdp, "bitStreamFormat:0") != NULL,
                    @"Moonlight.RTSP_SDP_disables_HEVC_AV1");

        const char *xml = "<root status_code=\"200\"><hostname>VIBE</hostname><PairStatus>1</PairStatus></root>";
        K93MoonlightServerInfo si;
        assertCheck(k93_ml_parse_serverinfo_xml(xml, strlen(xml), &si) == K93_ML_OK && si.pair_status,
                    @"Moonlight.serverinfo_XML_parser");

        uint8_t key[16] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
        uint8_t pt[16] = "K93MoonlightGCM", enc[64], dec[64];
        size_t elen = 0, dlen = 0;
        uint32_t outSeq = 0;
        BOOL gcmOk = (k93_ml_encrypt_input_packet(key, 5u, 1u, pt, sizeof(pt), enc, sizeof(enc), &elen) == K93_ML_OK &&
                      k93_ml_decrypt_input_packet(key, 5u, enc, elen, &outSeq, dec, sizeof(dec), &dlen) == K93_ML_OK &&
                      dlen == sizeof(pt) && memcmp(pt, dec, sizeof(pt)) == 0);
        enc[elen - 1u] ^= 0x01u;
        BOOL gcmTamper = (k93_ml_decrypt_input_packet(key, 5u, enc, elen, &outSeq, dec, sizeof(dec), &dlen) != K93_ML_OK);
        assertCheck(gcmOk && gcmTamper, @"Moonlight.AES128_GCM_input_roundtrip_and_tamper");

        uint8_t enet[64];
        size_t enetLen = 0;
        K93MoonlightENetCommand ecmd = K93_ML_ENET_CMD_NONE;
        const uint8_t *epay = NULL;
        size_t eplen = 0;
        assertCheck(k93_ml_enet_wrap(1u, K93_ML_ENET_CMD_SEND_RELIABLE, 0u, 9u, 100u, pt, 8u, enet, sizeof(enet), &enetLen) == K93_ML_OK &&
                    k93_ml_enet_unwrap(enet, enetLen, NULL, &ecmd, NULL, NULL, NULL, &epay, &eplen) == K93_ML_OK &&
                    ecmd == K93_ML_ENET_CMD_SEND_RELIABLE && eplen == 8u,
                    @"Moonlight.ENet_wrap_unwrap");

        K93MoonlightDepacketizer dp;
        assertCheck(k93_ml_depacketizer_init(&dp, K93_DESK_VIDEO_H264_ANNEXB) == K93_ML_OK,
                    @"Moonlight.depacketizer_init");
        uint8_t rtp[18] = {0x80, 0xE0, 0x00, 0x01, 0,0,0,90, 0,0,0,1, 0x65, 0x88, 0x84, 1, 2, 3};
        uint8_t fbuf[128];
        K93DeskVideoFrame vf;
        assertCheck(k93_ml_depacketizer_feed_rtp(&dp, rtp, sizeof(rtp), 1000ull) == K93_ML_OK &&
                    k93_ml_depacketizer_pop_frame(&dp, fbuf, sizeof(fbuf), &vf) == 1 && vf.is_keyframe,
                    @"Moonlight.RTP_H264_depacketize_IDR");
        k93_ml_depacketizer_free(&dp);

        K93MoonlightRTT rtt;
        k93_ml_rtt_init(&rtt);
        uint32_t pseq = k93_ml_rtt_record_ping(&rtt, 10000ull);
        assertCheck(k93_ml_rtt_record_pong(&rtt, pseq, 10000ull, 13000ull) == K93_ML_OK && rtt.srtt_ms >= 2.5f,
                    @"Moonlight.RTT_estimator");
        k93_ml_identity_wipe(&ident);
    }

    /* 3. Microsoft RDP & IronRDP Engine (10 assertions) */
    @autoreleasepool {
        size_t ov = 0;
        assertCheck(!k93_rdp_mul_size(SIZE_MAX, 2u, &ov) && !k93_rdp_add_size(SIZE_MAX, 1u, &ov),
                    @"RDP.32bit_overflow_guards");

        uint8_t md4d[16];
        char hex[33];
        k93_rdp_md4("abc", 3u, md4d);
        k93_hex_encode(md4d, 16u, hex, sizeof(hex));
        assertCheck(strcmp(hex, "a448017aaf21d8525fc10ae87aa6729d") == 0, @"RDP.MD4_RFC1320");

        k93_rdp_hmac_md5("Jefe", 4u, "what do ya want for nothing?", 28u, md4d);
        k93_hex_encode(md4d, 16u, hex, sizeof(hex));
        assertCheck(strcmp(hex, "750c783e6ab0b503eaa86e310a5db738") == 0, @"RDP.HMAC_MD5_RFC2104");

        uint8_t xreq[128];
        size_t xlen = 0;
        assertCheck(k93_rdp_x224_build_conn_req("k93", K93_RDP_SEC_PROTOCOL_SSL | K93_RDP_SEC_PROTOCOL_HYBRID,
                                                xreq, sizeof(xreq), &xlen) == K93_RDP_OK && xlen > 11u,
                    @"RDP.X224_ConnReq_SSL_NLA");

        uint8_t gcaps[128];
        size_t gclen = 0;
        assertCheck(k93_rdp_gfx_build_caps_advertise(gcaps, sizeof(gcaps), &gclen) == K93_RDP_OK && gclen >= 24u,
                    @"RDP.RDPGFX_CapsAdvertise_AVC420");

        uint8_t disp[64];
        size_t dlen = 0;
        assertCheck(k93_rdp_disp_build_monitor_layout(1024u, 768u, disp, sizeof(disp), &dlen) == K93_RDP_OK && dlen >= 56u,
                    @"RDP.DISP_MonitorLayout_1024x768");

        uint8_t rleIn[4] = { 0x68u, 0x10u, 0x20u, 0x30u };
        uint8_t rleOut[4 * 2 * 4];
        assertCheck(k93_rdp_rle_decompress_bgra(rleIn, sizeof(rleIn), 4u, 2u, 24u, false, rleOut, sizeof(rleOut)) == K93_RDP_OK &&
                    rleOut[0] == 0x10u && rleOut[3] == 0xFFu,
                    @"RDP.RLE_bitmap_decompress");

        uint8_t fpIn[128];
        size_t fpLen = 0;
        K93DeskInputEvent cad;
        memset(&cad, 0, sizeof(cad));
        cad.kind = K93_DESK_INPUT_SPECIAL_COMBO;
        cad.combo = K93_DESK_COMBO_CTRL_ALT_DEL;
        assertCheck(k93_rdp_encode_input_event(&cad, 0u, 0u, 1024u, 768u, fpIn, sizeof(fpIn), &fpLen) == K93_RDP_OK && fpLen > 4u,
                    @"RDP.FastPath_Input_CtrlAltDel");

        uint8_t avc420[26];
        k93_desk_st_put_le32(avc420 + 0, 1u);
        k93_desk_st_put_le16(avc420 + 4, 0u); k93_desk_st_put_le16(avc420 + 6, 0u);
        k93_desk_st_put_le16(avc420 + 8, 1024u); k93_desk_st_put_le16(avc420 + 10, 768u);
        avc420[12] = 22u; avc420[13] = 100u;
        const uint8_t idr[12] = {0,0,0,1,0x67,0x42,0xC0,0x1F,0,0,1,0x65};
        memcpy(avc420 + 14, idr, sizeof(idr));
        const uint8_t *h264 = NULL; size_t hlen = 0;
        assertCheck(k93_rdp_gfx_parse_avc420_stream(avc420, sizeof(avc420), &h264, &hlen, NULL) == K93_RDP_OK && hlen == 12u,
                    @"RDP.AVC420_stream_extract");

        K93RDPClientConfig rcfg;
        k93_rdp_client_config_init(&rcfg);
        K93RDPClient *rcli = k93_rdp_client_create(&rcfg, NULL);
        uint8_t bad444[21];
        k93_desk_st_put_le16(bad444 + 0, K93_RDPGFX_CMDID_WIRETOSURFACE_2);
        k93_desk_st_put_le16(bad444 + 2, 0u);
        k93_desk_st_put_le32(bad444 + 4, 21u);
        k93_desk_st_put_le16(bad444 + 8, 1u);
        k93_desk_st_put_le16(bad444 + 10, K93_RDPGFX_CODECID_AVC444);
        k93_desk_st_put_le32(bad444 + 12, 1u);
        bad444[16] = 0x20u;
        k93_desk_st_put_le32(bad444 + 17, 0u);
        assertCheck(rcli != NULL && k93_rdp_client_feed_rdpgfx(rcli, bad444, sizeof(bad444)) == K93_RDP_ERR_UNSUPPORTED,
                    @"RDP.explicitly_rejects_AVC444");
        k93_rdp_client_destroy(rcli);
    }

    /* 4. VNC / RFB 3.8 Engine (8 assertions) */
    @autoreleasepool {
        int maj = 0, min = 0;
        uint8_t vbuf[12];
        assertCheck(k93_vnc_parse_protocol_version((const uint8_t *)"RFB 003.008\n", &maj, &min) == 0 && maj == 3 && min == 8,
                    @"VNC.parse_RFB_3_8_banner");
        k93_vnc_format_protocol_version(3, 8, vbuf);
        assertCheck(memcmp(vbuf, "RFB 003.008\n", 12u) == 0, @"VNC.format_RFB_3_8_banner");
        assertCheck(k93_vnc_reverse_bits8(0xB4u) == 0x2Du, @"VNC.DES_bit_reverse");

        const uint8_t desKey[8] = { 0x13u, 0x34u, 0x57u, 0x79u, 0x9Bu, 0xBCu, 0xDFu, 0xF1u };
        const uint8_t desPt[8]  = { 0x01u, 0x23u, 0x45u, 0x67u, 0x89u, 0xABu, 0xCDu, 0xEFu };
        const uint8_t desExp[8] = { 0x85u, 0xE8u, 0x13u, 0x54u, 0x0Fu, 0x0Au, 0xB4u, 0x05u };
        uint8_t desCt[8] = { 0 };
        k93_vnc_des_encrypt_block(desKey, desPt, desCt);
        const uint8_t chal[16] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
        uint8_t resp1[16], resp2[16];
        k93_vnc_auth_response("secret", chal, resp1);
        k93_vnc_auth_response("secret", chal, resp2);
        assertCheck(memcmp(desCt, desExp, 8u) == 0 &&
                    memcmp(resp1, resp2, 16u) == 0 &&
                    memcmp(resp1, chal, 16u) != 0,
                    @"VNC.DES_FIPS46_3_and_VNCAuth_deterministic");

        K93VNCPixelFormat pf = { 32u, 24u, 0u, 1u, 255u, 255u, 255u, 16u, 8u, 0u };
        uint8_t bgrx[4] = { 0x11u, 0x22u, 0x33u, 0x00u };
        uint8_t rgba[4] = { 0 };
        k93_vnc_convert_pixel_to_rgba(bgrx, &pf, rgba);
        assertCheck(rgba[0] == 0x33u && rgba[1] == 0x22u && rgba[2] == 0x11u && rgba[3] == 0xFFu,
                    @"VNC.pixel_BGRA_to_RGBA");

        uint8_t tlenBytes[2] = { 0x85u, 0x02u };
        size_t tval = 0, tcons = 0;
        assertCheck(k93_vnc_decode_tight_length(tlenBytes, sizeof(tlenBytes), &tval, &tcons) == 0 &&
                    tval == 261u && tcons == 2u,
                    @"VNC.Tight_compact_length_decode");

        uint8_t kev[8], pev[6];
        assertCheck(k93_vnc_encode_key_event(0xFF1Bu, true, kev) == 8u && kev[0] == K93_VNC_C2S_KEY_EVENT &&
                    k93_vnc_encode_pointer_event(1u, 512u, 384u, pev) == 6u && pev[0] == K93_VNC_C2S_POINTER_EVENT,
                    @"VNC.wire_KeyEvent_and_PointerEvent");

        assertCheck(k93_vnc_unicode_to_keysym('A') == 'A' && k93_vnc_unicode_to_keysym(0x20ACu) == 0x010020ACu,
                    @"VNC.unicode_to_X11_keysym");

        /* v1.2.0 RGB565 packing (no R/B swap) & macOS Command/Super keysym */
        assertCheck(k93_vnc_rgba_to_rgb565(0xFFu, 0x00u, 0x00u) == 0xF800u &&
                    k93_vnc_rgba_to_rgb565(0x00u, 0xFFu, 0x00u) == 0x07E0u &&
                    k93_vnc_rgba_to_rgb565(0x00u, 0x00u, 0xFFu) == 0x001Fu &&
                    k93_vnc_modifier_to_keysym(K93_DESK_MOD_SUPER, true) == 0xFFE7u,
                    @"VNC.RGB565_channel_order_and_macOS_Super_keysym");

        /* macOS Screen Sharing RFB 003.889 + Apple ARD Type 30 crypto on-device */
        int majMac = 0, minMac = 0;
        uint8_t macResp[12];
        BOOL rfb889Ok = (k93_vnc_parse_protocol_version((const uint8_t *)"RFB 003.889\n", &majMac, &minMac) == 0 &&
                         majMac == 3 && minMac == 889);
        k93_vnc_format_protocol_version(3, 889, macResp);
        rfb889Ok = rfb889Ok && (memcmp(macResp, "RFB 003.008\n", 12u) == 0);
        assertCheck(rfb889Ok, @"VNC.parse_and_format_RFB_3_889");

        /* RFC 1321 MD5 known-answer vectors on armv7 (HAVE_MBEDTLS=1) */
        uint8_t md5Empty[16], md5Abc[16], md5Msg[16];
        char md5HexEmpty[33], md5HexAbc[33], md5HexMsg[33];
        k93_md5("", 0u, md5Empty);
        k93_md5("abc", 3u, md5Abc);
        k93_md5("message digest", 14u, md5Msg);
        k93_hex_encode(md5Empty, 16u, md5HexEmpty, sizeof(md5HexEmpty));
        k93_hex_encode(md5Abc, 16u, md5HexAbc, sizeof(md5HexAbc));
        k93_hex_encode(md5Msg, 16u, md5HexMsg, sizeof(md5HexMsg));
        assertCheck(strcmp(md5HexEmpty, "d41d8cd98f00b204e9800998ecf8427e") == 0 &&
                    strcmp(md5HexAbc,   "900150983cd24fb0d6963f7d28e17f72") == 0 &&
                    strcmp(md5HexMsg,   "f96b697d7cb7938d525a2f31aaf161d0") == 0,
                    @"VNC.MD5_RFC1321_known_vectors");

        uint8_t ardPrime[64], ardPrivA[64], ardPrivB[64], ardPubA[64], ardPubB[64], ardSecA[64], ardSecB[64];
        memset(ardPrime, 0xFF, sizeof(ardPrime));
        ardPrime[62] = 0xFDu; ardPrime[63] = 0xC7u; /* 2^512 - 569 prime */
        for (size_t i = 0; i < 64u; i++) {
            ardPrivA[i] = (uint8_t)((i * 7u + 19u) & 0xFFu);
            ardPrivB[i] = (uint8_t)((i * 13u + 41u) & 0xFFu);
        }
        ardPrivA[0] = 0x3Au; ardPrivB[0] = 0x5Bu;
        const uint8_t ardGen[2] = { 0x00u, 0x02u };
        BOOL ardDhOk = (k93_vnc_ard_modexp(ardGen, 2u, ardPrivA, 64u, ardPrime, 64u, ardPubA, 64u) == 0 &&
                        k93_vnc_ard_modexp(ardGen, 2u, ardPrivB, 64u, ardPrime, 64u, ardPubB, 64u) == 0 &&
                        k93_vnc_ard_modexp(ardPubB, 64u, ardPrivA, 64u, ardPrime, 64u, ardSecA, 64u) == 0 &&
                        k93_vnc_ard_modexp(ardPubA, 64u, ardPrivB, 64u, ardPrime, 64u, ardSecB, 64u) == 0 &&
                        memcmp(ardSecA, ardSecB, 64u) == 0);
        assertCheck(ardDhOk, @"VNC.ARD_512bit_DH_modexp_agreement");

        /* Exact small modexp KAT (2^13 mod 1009 == 0x00000078) + 1024-bit DH + CSPRNG */
        const uint8_t katExp[1] = { 13u };
        const uint8_t katMod[2] = { 0x03u, 0xF1u }; /* 1009 */
        uint8_t katOut[4] = { 0 };
        uint8_t p128[128], privA128[128], privB128[128], pubA128[128], pubB128[128], secA128[128], secB128[128];
        memset(p128, 0xFF, sizeof(p128));
        p128[127] = 0x97u; /* 2^1024 - 105 prime (matches macOS 128-byte ARD DH width) */
        for (size_t i = 0; i < 128u; i++) {
            privA128[i] = (uint8_t)((i * 11u + 23u) & 0xFFu);
            privB128[i] = (uint8_t)((i * 17u + 53u) & 0xFFu);
        }
        privA128[0] = 0x2Cu; privB128[0] = 0x6Du;
        uint8_t rnd32[32] = { 0 };
        uint8_t rndOr = 0u;
        BOOL rndOk = (k93_random_bytes(rnd32, sizeof(rnd32)) == 0);
        for (size_t i = 0; i < sizeof(rnd32); i++) rndOr |= rnd32[i];
        BOOL ard1024Ok = (k93_vnc_ard_modexp(ardGen, 2u, katExp, 1u, katMod, 2u, katOut, 4u) == 0 &&
                          katOut[0] == 0x00u && katOut[1] == 0x00u && katOut[2] == 0x00u && katOut[3] == 0x78u &&
                          k93_vnc_ard_modexp(ardGen, 2u, privA128, 128u, p128, 128u, pubA128, 128u) == 0 &&
                          k93_vnc_ard_modexp(ardGen, 2u, privB128, 128u, p128, 128u, pubB128, 128u) == 0 &&
                          k93_vnc_ard_modexp(pubB128, 128u, privA128, 128u, p128, 128u, secA128, 128u) == 0 &&
                          k93_vnc_ard_modexp(pubA128, 128u, privB128, 128u, p128, 128u, secB128, 128u) == 0 &&
                          memcmp(secA128, secB128, 128u) == 0 &&
                          rndOk && rndOr != 0u);
        assertCheck(ard1024Ok, @"VNC.ARD_1024bit_DH_modexp_KAT_and_CSPRNG");

        const uint8_t aesKey[16] = {
            0x10u,0x11u,0x12u,0x13u,0x14u,0x15u,0x16u,0x17u,
            0x18u,0x19u,0x1Au,0x1Bu,0x1Cu,0x1Du,0x1Eu,0x1Fu
        };
        const uint8_t aesPt[16] = { 'K','9','3','D','e','s','k','A','R','D','B','l','o','c','k','!' };
        const uint8_t aesExp[16] = {
            0xF6u,0x45u,0xD3u,0x95u,0xF7u,0x8Cu,0x74u,0xEDu,
            0xA4u,0x11u,0xB7u,0x00u,0x75u,0x4Fu,0x22u,0xFDu
        };
        uint8_t aesCt[16], aesDec[16];
        k93_vnc_aes128_ecb_encrypt_block(aesKey, aesPt, aesCt);
        k93_vnc_aes128_ecb_decrypt_block(aesKey, aesCt, aesDec);
        uint8_t ardCt[128], ardCt2[128], ardPlain[128], ardKey[16];
        BOOL ardEncOk = (memcmp(aesCt, aesExp, 16u) == 0 &&
                         memcmp(aesDec, aesPt, 16u) == 0 &&
                         k93_vnc_ard_encrypt_credentials(secA128, sizeof(secA128), "testmac", "ard-pass-11", ardCt) == 0 &&
                         k93_vnc_ard_encrypt_credentials(secA128, sizeof(secA128), "testmac", "ard-pass-11", ardCt2) == 0 &&
                         memcmp(ardCt, ardCt2, 128u) != 0);
        if (ardEncOk) {
            k93_md5(secA128, sizeof(secA128), ardKey);
            for (size_t blk = 0; blk < 128u; blk += 16u) {
                k93_vnc_aes128_ecb_decrypt_block(ardKey, ardCt + blk, ardPlain + blk);
            }
            ardEncOk = (memchr(ardPlain, '\0', 64u) != NULL &&
                        strcmp((const char *)ardPlain, "testmac") == 0 &&
                        memchr(ardPlain + 64u, '\0', 64u) != NULL &&
                        strcmp((const char *)(ardPlain + 64u), "ard-pass-11") == 0);
        }
        assertCheck(ardEncOk, @"VNC.ARD_AES128_ECB_and_credentials_roundtrip");
    }

    /* 5. RustDesk Self-Hosted H.264 Engine (10 assertions) */
    @autoreleasepool {
        uint8_t pb[64];
        K93PBWriter w;
        k93_pb_writer_init(&w, pb, sizeof(pb));
        k93_pb_write_uint64(&w, 1u, 123456ull);
        k93_pb_write_sint32(&w, 2u, -42);
        k93_pb_write_string(&w, 3u, "k93desk");
        K93PBReader r;
        k93_pb_reader_init(&r, pb, w.pos);
        uint32_t fnum = 0; uint8_t wt = 0; uint64_t uv = 0; char sbuf[32];
        BOOL pbOk = (k93_pb_read_tag(&r, &fnum, &wt) == 0 && fnum == 1u &&
                     k93_pb_read_varint(&r, &uv) == 0 && uv == 123456ull &&
                     k93_pb_read_tag(&r, &fnum, &wt) == 0 && fnum == 2u &&
                     k93_pb_read_varint(&r, &uv) == 0 && k93_pb_zigzag_decode32((uint32_t)uv) == -42 &&
                     k93_pb_read_tag(&r, &fnum, &wt) == 0 && fnum == 3u &&
                     k93_pb_read_string(&r, sbuf, sizeof(sbuf)) == 0 && strcmp(sbuf, "k93desk") == 0);
        assertCheck(pbOk, @"RustDesk.Protobuf_wire_roundtrip");

        uint8_t fhdr[4]; size_t fhlen = 0, decPay = 0, decHdr = 0;
        assertCheck(k93_rd_frame_encode_header(1024u, fhdr, &fhlen) == K93_RD_OK &&
                    k93_rd_frame_decode_header(fhdr, fhlen, &decPay, &decHdr) == K93_RD_OK && decPay == 1024u,
                    @"RustDesk.BytesCodec_varlen_framing");

        uint8_t key[32], nonce12[12], nonce24[24], ct[32], pt[16] = "RustDeskH264Key", dec[32], tag[16], box[48];
        for (int i = 0; i < 32; i++) key[i] = (uint8_t)(i + 1);
        for (int i = 0; i < 12; i++) nonce12[i] = (uint8_t)(0x40 + i);
        for (int i = 0; i < 24; i++) nonce24[i] = (uint8_t)(0x80 + i);
        BOOL ccOk = (k93_rd_chacha20_poly1305_seal(key, nonce12, NULL, 0, pt, 16u, ct, tag) == K93_RD_OK &&
                     k93_rd_chacha20_poly1305_open(key, nonce12, NULL, 0, ct, 16u, tag, dec) == K93_RD_OK &&
                     memcmp(pt, dec, 16u) == 0);
        ct[0] ^= 0x01u;
        BOOL ccTamper = (k93_rd_chacha20_poly1305_open(key, nonce12, NULL, 0, ct, 16u, tag, dec) != K93_RD_OK);
        assertCheck(ccOk && ccTamper, @"RustDesk.ChaCha20_Poly1305_AEAD_and_tamper");

        BOOL naclOk = (k93_rd_nacl_secretbox_seal(key, nonce24, pt, 16u, box) == K93_RD_OK &&
                       k93_rd_nacl_secretbox_open(key, nonce24, box, 32u, dec) == K93_RD_OK &&
                       memcmp(pt, dec, 16u) == 0);
        box[0] ^= 0x01u;
        BOOL naclTamper = (k93_rd_nacl_secretbox_open(key, nonce24, box, 32u, dec) != K93_RD_OK);
        assertCheck(naclOk && naclTamper, @"RustDesk.NaCl_secretbox_and_tamper");

        uint8_t ph1[32], ph2[32];
        k93_rd_compute_password_hash("pw", "salt", "chal", ph1);
        k93_rd_compute_password_hash("pw", "salt", "chal", ph2);
        assertCheck(memcmp(ph1, ph2, 32u) == 0, @"RustDesk.salted_SHA256_password_hash");

        uint8_t msgBuf[256]; size_t mlen = 0;
        assertCheck(k93_rd_encode_punch_hole_request("123456789", "pub", "", false, msgBuf, sizeof(msgBuf), &mlen) == K93_RD_OK && mlen > 6u,
                    @"RustDesk.PunchHoleRequest_encode");
        assertCheck(k93_rd_encode_request_relay("123456789", "uuid-1", "127.0.0.1:21117", "pub", true, msgBuf, sizeof(msgBuf), &mlen) == K93_RD_OK && mlen > 8u,
                    @"RustDesk.RequestRelay_encode");

        /* H.264-only VideoFrame.h264s (field 10) accepted; VP9/AV1/H.265 rejected! */
        uint8_t innerFrame[32], h264sMsg[48], vfH264[64];
        K93PBWriter iw, hw, vw;
        k93_pb_writer_init(&iw, innerFrame, sizeof(innerFrame));
        const uint8_t nal[6] = {0,0,0,1,0x65,0x88};
        k93_pb_write_bytes(&iw, 1u, nal, sizeof(nal));
        k93_pb_write_bool(&iw, 2u, true);
        k93_pb_writer_init(&hw, h264sMsg, sizeof(h264sMsg));
        k93_pb_write_bytes(&hw, 1u, innerFrame, iw.pos);
        k93_pb_writer_init(&vw, vfH264, sizeof(vfH264));
        k93_pb_write_bytes(&vw, K93_RD_VF_H264S, h264sMsg, hw.pos);
        int h264Cnt = 0; uint32_t rejField = 0;
        assertCheck(k93_rd_decode_video_frame(vfH264, vw.pos, k93_desk_st_rd_h264_cb, &h264Cnt, &rejField) == K93_RD_OK && h264Cnt == 1,
                    @"RustDesk.VideoFrame_accepts_h264s_field10");

        uint8_t vfAV1[32];
        k93_pb_writer_init(&vw, vfAV1, sizeof(vfAV1));
        k93_pb_write_bytes(&vw, K93_RD_VF_AV1S, h264sMsg, hw.pos);
        assertCheck(k93_rd_decode_video_frame(vfAV1, vw.pos, k93_desk_st_rd_h264_cb, &h264Cnt, &rejField) == K93_RD_ERR_UNSUPPORTED_CODEC &&
                    rejField == K93_RD_VF_AV1S,
                    @"RustDesk.VideoFrame_rejects_AV1_VP9_H265");

        assertCheck(k93_rd_encode_mouse_event(1, 100, 200, msgBuf, sizeof(msgBuf), &mlen) == K93_RD_OK && mlen > 4u,
                    @"RustDesk.MouseEvent_encode");
    }

    /* 6. K93Beam K93BM1 Wire Protocol Engine (10 assertions) */
    @autoreleasepool {
        K93BeamHeader bh = { K93_BEAM_PROTO_VERSION, K93_BEAM_MSG_VIDEO_H264, K93_BEAM_HDR_FLAG_KEYFRAME, 0, 1, 7u, 128u, 0x1234u };
        uint8_t bwire[K93_BEAM_HEADER_SIZE];
        K93BeamHeader bdec;
        assertCheck(k93_beam_header_encode(&bh, bwire) == K93_BEAM_OK &&
                    k93_beam_header_decode(bwire, &bdec) == K93_BEAM_OK && bdec.seq == 7u,
                    @"Beam.K93BM1_24B_header_roundtrip");
        bwire[0] = 'Z';
        assertCheck(k93_beam_header_decode(bwire, &bdec) == K93_BEAM_ERR_BAD_MAGIC,
                    @"Beam.rejects_bad_magic");

        K93BeamHello hello;
        k93_beam_hello_init_defaults(&hello);
        uint8_t hwire[K93_BEAM_HELLO_PAYLOAD_SIZE];
        assertCheck(k93_beam_hello_encode(&hello, "tok", 3u, hwire) == K93_BEAM_OK &&
                    k93_beam_hello_verify(hwire, sizeof(hwire), "tok", 3u) == K93_BEAM_OK &&
                    k93_beam_hello_verify(hwire, sizeof(hwire), "bad", 3u) == K93_BEAM_ERR_AUTH,
                    @"Beam.HELLO_HMAC_SHA256_verify_and_reject");

        const uint8_t ab[] = {0,0,0,1,0x67,0x42,0xC0,0x1F,0,0,0,1,0x65,0x88};
        assertCheck((k93_beam_video_inspect_nal_flags(ab, sizeof(ab), false) &
                     (K93_BEAM_HDR_FLAG_KEYFRAME | K93_BEAM_HDR_FLAG_SPS_PPS)) ==
                    (K93_BEAM_HDR_FLAG_KEYFRAME | K93_BEAM_HDR_FLAG_SPS_PPS),
                    @"Beam.video_inspect_SPS_PPS_IDR");

        uint8_t px[16 * 16 * 4], outPx[16 * 16 * 4], tbuf[2048];
        for (size_t i = 0; i < sizeof(px); i++) px[i] = (uint8_t)(i & 0xFFu);
        K93BeamStillTile st;
        memset(&st, 0, sizeof(st));
        st.x = 0u; st.y = 0u; st.width = 16u; st.height = 16u;
        st.uncompressed_size = (uint32_t)sizeof(px);
        st.pixel_format = K93_BEAM_PIXFMT_BGRA8888;
        st.compression = K93_BEAM_COMP_ZLIB;
        size_t tlen = 0, outPxLen = 0, clen = 0;
        K93BeamStillTile stDec;
        const uint8_t *cptr = NULL;
        assertCheck(k93_beam_tile_encode(&st, px, sizeof(px), true, 6, tbuf, sizeof(tbuf), &tlen) == K93_BEAM_OK &&
                    k93_beam_tile_decode_header(tbuf, tlen, 1024u, 768u, &stDec, &cptr, &clen) == K93_BEAM_OK &&
                    k93_beam_tile_decompress(&stDec, cptr, clen, outPx, sizeof(outPx), &outPxLen) == K93_BEAM_OK &&
                    outPxLen == sizeof(px) && memcmp(px, outPx, sizeof(px)) == 0,
                    @"Beam.STILL_444_TILE_Zlib_roundtrip");

        assertCheck(k93_beam_tile_decode_header(tbuf, tlen, 8u, 8u, &stDec, &cptr, &clen) == K93_BEAM_ERR_BOUNDS,
                    @"Beam.STILL_444_TILE_rejects_OOB");

        K93BeamInputEvent bev;
        memset(&bev, 0, sizeof(bev));
        bev.kind = K93_BEAM_INPUT_KEY; bev.code = 0x1Bu;
        uint8_t bkw[K93_BEAM_INPUT_PAYLOAD_SIZE];
        K93BeamInputEvent bdecEv;
        assertCheck(k93_beam_input_encode(&bev, bkw) == K93_BEAM_OK &&
                    k93_beam_input_decode(bkw, sizeof(bkw), &bdecEv) == K93_BEAM_OK && bdecEv.code == 0x1Bu,
                    @"Beam.16B_INPUT_roundtrip");

        K93BeamPingPong pp = { 50000ull, 50200ull }, ppd;
        uint8_t ppw[K93_BEAM_PING_PAYLOAD_SIZE];
        assertCheck(k93_beam_ping_encode(&pp, ppw) == K93_BEAM_OK &&
                    k93_beam_ping_decode(ppw, sizeof(ppw), &ppd) == K93_BEAM_OK &&
                    k93_beam_rtt_us(ppd.client_ts_us, 52000ull) == 2000ull,
                    @"Beam.PING_PONG_RTT");

        K93BeamModeCtrl mc;
        memset(&mc, 0, sizeof(mc));
        mc.still_444_mode = K93_BEAM_STILL_CTRL_FORCE_NOW;
        mc.target_fps = 60u;
        uint8_t mcw[K93_BEAM_MODE_CTRL_SIZE];
        K93BeamModeCtrl mcd;
        assertCheck(k93_beam_mode_ctrl_encode(&mc, mcw) == K93_BEAM_OK &&
                    k93_beam_mode_ctrl_decode(mcw, sizeof(mcw), &mcd) == K93_BEAM_OK &&
                    mcd.still_444_mode == K93_BEAM_STILL_CTRL_FORCE_NOW,
                    @"Beam.MODE_CTRL_roundtrip");

        K93BeamReassembler reasm;
        assertCheck(k93_beam_reasm_init(&reasm, 8192u) == K93_BEAM_OK, @"Beam.UDP_reassembler_init");
        k93_beam_reasm_free(&reasm);
    }

    /* 7. K93DeskSessionManager & K93PluginRegistry Mutual-Exclusion (10 assertions) */
    @autoreleasepool {
        NSString *regPath = [tmpRoot stringByAppendingPathComponent:@"reg.json"];
        K93KVStore *kv = [[K93KVStore alloc] initWithFilePath:regPath];
        K93PluginRegistry *reg = [[K93PluginRegistry alloc] initWithStore:kv];
        K93DeskSessionManager *mgr = [[K93DeskSessionManager alloc] initWithPluginRegistry:reg];

        assertCheck([reg pluginsInCategory:K93DeskPluginCategoryProtocols].count == 5,
                    @"SessionManager.registers_all_5_protocol_plugins");
        BOOL allOn = YES;
        for (int i = 0; i < (int)K93_DESK_PROTO_COUNT; i++) {
            if (![mgr isProtocolEnabled:(K93DeskProtocolKind)i]) allOn = NO;
        }
        assertCheck(allOn, @"SessionManager.all_5_protocols_default_enabled");

        [mgr setProtocol:K93_DESK_PROTO_RDP enabled:NO];
        assertCheck(![mgr isProtocolEnabled:K93_DESK_PROTO_RDP], @"SessionManager.independent_disable_RDP");

        K93DeskHostProfile rdpProf;
        k93_desk_host_profile_init_preset(&rdpProf, K93_DESK_PRESET_WINDOWS_RDP);
        strncpy(rdpProf.name, "Disabled RDP", sizeof(rdpProf.name) - 1u);
        strncpy(rdpProf.address, "127.0.0.1", sizeof(rdpProf.address) - 1u);
        NSError *disErr = nil;
        BOOL blocked = ![mgr connectToHost:&rdpProf error:&disErr];
        assertCheck(blocked && disErr.code == K93DeskErrorProtocolDisabled,
                    @"SessionManager.blocks_disabled_protocol_with_error");
        assertCheck(!mgr.hasActiveSession && mgr.activeBackend == nil,
                    @"SessionManager.zero_active_backend_when_blocked");

        [mgr setProtocol:K93_DESK_PROTO_RDP enabled:YES];
        assertCheck([mgr isProtocolEnabled:K93_DESK_PROTO_RDP], @"SessionManager.reenable_RDP");

        /* Invalid empty-address profile rejected cleanly */
        K93DeskHostProfile emptyProf;
        k93_desk_host_profile_init_preset(&emptyProf, K93_DESK_PRESET_K93BEAM_LAN);
        NSError *invErr = nil;
        assertCheck(![mgr connectToHost:&emptyProf error:&invErr] && invErr.code == K93DeskErrorInvalidProfile,
                    @"SessionManager.rejects_invalid_empty_host");

        /* Disconnected stats return clean defaults */
        K93DeskSessionStats idleStats = [mgr currentStats];
        assertCheck(idleStats.state == K93_DESK_STATE_DISCONNECTED, @"SessionManager.idle_stats_disconnected");

        /* Disconnect is idempotent */
        [mgr disconnectActiveSession];
        assertCheck(mgr.activeBackend == nil && !mgr.hasActiveSession, @"SessionManager.idempotent_disconnect");

        /* Reset restores all 5 enabled */
        [reg resetAllToDefaults];
        assertCheck([mgr isProtocolEnabled:K93_DESK_PROTO_MOONLIGHT] &&
                    [mgr isProtocolEnabled:K93_DESK_PROTO_BEAM],
                    @"PluginRegistry.resetAllToDefaults");

        /* Honest state machine: closed loopback port transitions CONNECTING -> ERROR -> DISCONNECTED, NEVER LIVE */
        uint16_t closedPort = 0u;
        int probeFd = socket(AF_INET, SOCK_STREAM, 0);
        if (probeFd >= 0) {
            struct sockaddr_in saddr;
            memset(&saddr, 0, sizeof(saddr));
            saddr.sin_family = AF_INET;
            saddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            saddr.sin_port = 0;
            if (bind(probeFd, (struct sockaddr *)&saddr, sizeof(saddr)) == 0) {
                socklen_t slen = sizeof(saddr);
                if (getsockname(probeFd, (struct sockaddr *)&saddr, &slen) == 0) {
                    closedPort = ntohs(saddr.sin_port);
                }
            }
            close(probeFd);
        }

        K93DeskSelfTestStateObserver *obs = [[K93DeskSelfTestStateObserver alloc] init];
        mgr.delegate = obs;

        K93DeskHostProfile closedProf;
        k93_desk_host_profile_init_preset(&closedProf, K93_DESK_PRESET_MACOS_SCREEN_SHARING);
        strncpy(closedProf.name, "Closed Loopback", sizeof(closedProf.name) - 1u);
        strncpy(closedProf.address, "127.0.0.1", sizeof(closedProf.address) - 1u);
        strncpy(closedProf.username, "selftestuser", sizeof(closedProf.username) - 1u);
        strncpy(closedProf.credential_key, "NeverLogThisSecret93", sizeof(closedProf.credential_key) - 1u);
        closedProf.port = (closedPort != 0u) ? closedPort : 59999u;

        NSError *connErr = nil;
        BOOL started = [mgr connectToHost:&closedProf error:&connErr];
        BOOL notFakeLiveAtStart = (started && !mgr.isStreaming);
        assertCheck(notFakeLiveAtStart, @"SessionManager.connect_never_fake_LIVE_before_handshake");

        NSDate *waitEnd = [NSDate dateWithTimeIntervalSinceNow:3.5];
        while ([waitEnd timeIntervalSinceNow] > 0.0) {
            if (obs.sawError &&
                obs.sawDisconnectedAfterError &&
                mgr.connectionState == K93_DESK_STATE_DISCONNECTED &&
                mgr.activeBackend == nil &&
                !mgr.hasActiveSession) {
                break;
            }
            usleep(15000);
        }

        assertCheck(obs.sawConnecting && obs.sawError && obs.sawDisconnectedAfterError && !obs.sawStreaming,
                    @"SessionManager.closed_port_CONNECTING_ERROR_DISCONNECTED_never_LIVE");
        assertCheck(!mgr.isStreaming && !mgr.isConnecting && !mgr.hasActiveSession &&
                    mgr.activeBackend == nil && mgr.connectionState == K93_DESK_STATE_DISCONNECTED,
                    @"SessionManager.clean_teardown_after_closed_port_error");
        assertCheck(mgr.lastErrorMessage.length > 0 && mgr.lastErrorCode != 0 && mgr.recentConnectionLog.count > 0,
                    @"SessionManager.preserves_lastErrorCode_Message_and_connectionLog");

        BOOL secretLeaked = NO;
        if (mgr.lastErrorMessage && [mgr.lastErrorMessage rangeOfString:@"NeverLogThisSecret93"].location != NSNotFound) {
            secretLeaked = YES;
        }
        for (NSString *entry in mgr.recentConnectionLog) {
            if ([entry rangeOfString:@"NeverLogThisSecret93"].location != NSNotFound) {
                secretLeaked = YES;
                break;
            }
        }
        assertCheck(!secretLeaked, @"SessionManager.recentConnectionLog_scrubs_credentials");

        K93DeskHostProfile lastAttempted;
        memset(&lastAttempted, 0, sizeof(lastAttempted));
        BOOL gotLast = [mgr getLastAttemptedProfile:&lastAttempted];
        [mgr clearLastError];
        assertCheck(gotLast && lastAttempted.port == closedProf.port && mgr.lastErrorMessage == nil,
                    @"SessionManager.getLastAttemptedProfile_and_clearLastError");
        mgr.delegate = nil;
    }

    /* 8. UI Shell, Hosts, Canvas, Protocols, Diagnostics, GLES2 & VideoToolbox (18 assertions on main thread) */
    k93_desk_st_run_on_main(^{
    @autoreleasepool {
        NSString *uiStorePath = [tmpRoot stringByAppendingPathComponent:@"ui_hosts.json"];
        NSString *uiRegPath = [tmpRoot stringByAppendingPathComponent:@"ui_reg.json"];
        K93PluginRegistry *uiReg = [[K93PluginRegistry alloc] initWithStore:[[K93KVStore alloc] initWithFilePath:uiRegPath]];
        K93DeskSessionManager *uiMgr = [[K93DeskSessionManager alloc] initWithPluginRegistry:uiReg];
        K93Theme *day = [K93Theme themeForMode:K93ThemeModeDay];
        K93Theme *night = [K93Theme themeForMode:K93ThemeModeNight];

        K93DeskShellViewController *shell = [[K93DeskShellViewController alloc] initWithSessionManager:uiMgr
                                                                                         storeFilePath:uiStorePath
                                                                                                 theme:day];
        shell.view.frame = CGRectMake(0.0f, 0.0f, 1024.0f, 768.0f);
        [shell.view setNeedsLayout];
        [shell.view layoutIfNeeded];

        assertCheck(shell.tabItems.count == 4, @"UI.Shell_has_4_tabs");
        assertCheck(fabs(shell.diagnosticsVC.topContentInset - 76.0) < 0.5,
                    @"UI.Diagnostics_topContentInset_76pt");

        /* First-launch Hosts VC starts cleanly empty (zero fake pre-seeded hosts) */
        assertCheck(k93_desk_host_store_count([shell.hostsVC hostStorePointer]) == 0u,
                    @"UI.Hosts_first_launch_cleanly_empty_0_hosts");
        [shell.hostsVC seedDemoHostsIfEmpty];
        assertCheck(k93_desk_host_store_count([shell.hostsVC hostStorePointer]) >= 5u,
                    @"UI.Hosts_seedDemoHostsIfEmpty_populates_previews");

        [shell selectTabAtIndex:1];
        assertCheck(shell.selectedIndex == 1 && shell.selectedViewController == shell.canvasVC,
                    @"UI.Shell_switches_to_Monitor_tab");
        [shell selectTabAtIndex:2];
        assertCheck(shell.selectedIndex == 2 && shell.selectedViewController == shell.protocolsVC,
                    @"UI.Shell_switches_to_Protocols_tab");
        [shell selectTabAtIndex:3];
        assertCheck(shell.selectedIndex == 3 && shell.selectedViewController == shell.diagnosticsVC,
                    @"UI.Shell_switches_to_Diagnostics_tab");
        [shell selectTabAtIndex:0];

        /* Hosts sheets (Preset Menu + Bitrate Number Picker) */
        K93MenuSheetController *presetMenu = [shell.hostsVC buildPresetPickerMenuForTheme:night];
        assertCheck(presetMenu.actions.count >= 18, @"UI.Hosts_preset_menu_all_17_presets");

        K93DeskHostProfile sampleProf;
        k93_desk_host_profile_init_preset(&sampleProf, K93_DESK_PRESET_VIBEPOLLO);
        K93NumberPickerSheetController *brPicker = [shell.hostsVC buildBitratePickerForProfile:&sampleProf theme:night];
        brPicker.view.frame = CGRectMake(0.0f, 0.0f, 1024.0f, 768.0f);
        [brPicker.view layoutIfNeeded];
        [brPicker incrementValue];
        assertCheck(brPicker.currentValue == 11 && brPicker.minimumValue == 2 && brPicker.maximumValue == 15,
                    @"UI.Hosts_Bitrate_NumberPicker_2_to_15_Mbps");

        /* Clipped frosted backdrop capture & 0 KB post-dismiss release */
        [presetMenu.view setFrame:CGRectMake(0.0f, 0.0f, 1024.0f, 768.0f)];
        [presetMenu.view layoutIfNeeded];
        [presetMenu captureBackdropFromView:shell.view];
        BOOL capOk = (presetMenu.frostedBackdropImageView.image != nil);
        [presetMenu releaseFrostedBackdrop];
        BOOL relOk = (presetMenu.frostedBackdropImageView.image == nil);
        assertCheck(capOk && relOk, @"UI.Overlay_frosted_backdrop_0KB_post_dismiss");

        /* Canvas dual hardware pipeline: H264 DisplayLayer + GLES2 4:4:4 & RGB565 surface */
        assertCheck(shell.canvasVC.h264Decoder != nil && shell.canvasVC.h264Decoder.displayLayer != nil,
                    @"Canvas.H264Decoder_AVSampleBufferDisplayLayer_ready");
        assertCheck(shell.canvasVC.framebufferView != nil && shell.canvasVC.framebufferView.renderer != nil,
                    @"Canvas.GLESFramebufferView_ready");

        /* v1.2.0: bottom keyboard accessoryBar MUST be hidden by default (never obscures macOS Dock) */
        assertCheck(shell.canvasVC.accessoryBar.hidden == YES && !shell.canvasVC.virtualKeyboardVisible,
                    @"Canvas.accessoryBar_hidden_by_default");
        [shell.canvasVC setVirtualKeyboardVisible:YES animated:NO];
        BOOL barShownOnDemand = (shell.canvasVC.virtualKeyboardVisible && !shell.canvasVC.accessoryBar.hidden);
        [shell.canvasVC setVirtualKeyboardVisible:NO animated:NO];
        BOOL barHiddenAfterDismiss = (!shell.canvasVC.virtualKeyboardVisible && shell.canvasVC.accessoryBar.hidden);
        assertCheck(barShownOnDemand && barHiddenAfterDismiss,
                    @"Canvas.accessoryBar_shows_and_hides_on_demand");

        BOOL patOk = [shell.canvasVC renderSynthetic444TestPattern];
        assertCheck(patOk && shell.canvasVC.showingGLES444Surface &&
                    shell.canvasVC.framebufferView.renderer.framebufferWidth == 1024 &&
                    shell.canvasVC.framebufferView.renderer.framebufferHeight == 768,
                    @"Canvas.GLES2_1024x768_444_dirty_rect_upload");

        /* v1.2.0: GLES2 RGB565 format + odd-width upload + renderedContentRectForBounds letterbox math */
        K93GLESFramebufferRenderer *fbRend = shell.canvasVC.framebufferView.renderer;
        BOOL rgb565CfgOk = [fbRend configureWithWidth:1440 height:900 pixelFormat:K93GLESPixelFormatRGB565];
        BOOL rgb565UploadOk = NO;
        if (rgb565CfgOk) {
            uint16_t oddTile[65 * 33];
            for (size_t i = 0; i < (size_t)(65 * 33); i++) {
                oddTile[i] = (uint16_t)0xF800u; /* pure red RGB565 */
            }
            rgb565UploadOk = [fbRend updateDirtyRect:CGRectMake(11.0f, 7.0f, 65.0f, 33.0f)
                                              pixels:oddTile
                                              stride:(65u * 2u)];
        }
        assertCheck(rgb565CfgOk && rgb565UploadOk &&
                    fbRend.pixelFormat == K93GLESPixelFormatRGB565 &&
                    fbRend.framebufferWidth == 1440 && fbRend.framebufferHeight == 900,
                    @"Canvas.GLES2_RGB565_1440x900_odd_width_dirty_rect_upload");

        [fbRend resetTransform];
        CGRect landRect = [fbRend renderedContentRectForBounds:CGRectMake(0.0f, 0.0f, 1024.0f, 768.0f)];
        CGRect portRect = [fbRend renderedContentRectForBounds:CGRectMake(0.0f, 0.0f, 768.0f, 1024.0f)];
        CGRect viewRect = [shell.canvasVC.framebufferView renderedContentRect];
        BOOL landOk = (fabs(landRect.origin.x - 0.0) < 0.5 &&
                       fabs(landRect.origin.y - 64.0) < 0.5 &&
                       fabs(landRect.size.width - 1024.0) < 0.5 &&
                       fabs(landRect.size.height - 640.0) < 0.5);
        BOOL portOk = (fabs(portRect.origin.x - 0.0) < 0.5 &&
                       fabs(portRect.origin.y - 272.0) < 0.5 &&
                       fabs(portRect.size.width - 768.0) < 0.5 &&
                       fabs(portRect.size.height - 480.0) < 0.5);
        BOOL viewRectOk = (viewRect.size.width > 100.0 && viewRect.size.height > 100.0);
        assertCheck(landOk && portOk && viewRectOk,
                    @"GLES.renderedContentRect_1440x900_letterbox_1024x768_and_768x1024");

        /* Re-render 1024x768 4:4:4 pattern so renderer state matches normal standby/test state */
        [shell.canvasVC renderSynthetic444TestPattern];

        /* v1.2.0: K93CredentialsPromptSheet verification (Day & Night themes + keyboard overlap) */
        K93CredentialsPromptSheet *credSheet = [[K93CredentialsPromptSheet alloc] initWithTheme:night];
        credSheet.promptTitle = @"Sign In";
        credSheet.errorBannerText = @"Authentication rejected";
        credSheet.showUsernameField = YES;
        credSheet.initialUsername = @"testuser";
        credSheet.passwordPlaceholder = @"Password";
        credSheet.showRememberToggle = YES;
        credSheet.rememberCredentials = YES;
        credSheet.confirmTitle = @"Connect";
        credSheet.view.frame = CGRectMake(0.0f, 0.0f, 1024.0f, 768.0f);
        [credSheet.view setNeedsLayout];
        [credSheet.view layoutIfNeeded];
        CGRect cardNoKb = [credSheet targetCardFrameForContainerBounds:CGRectMake(0.0f, 0.0f, 1024.0f, 768.0f)
                                                       keyboardOverlap:0.0f];
        CGRect cardWithKb = [credSheet targetCardFrameForContainerBounds:CGRectMake(0.0f, 0.0f, 1024.0f, 768.0f)
                                                         keyboardOverlap:352.0f];
        [credSheet applyTheme:day];
        assertCheck(credSheet != nil &&
                    cardNoKb.size.width >= 300.0f && cardNoKb.size.height >= 160.0f &&
                    cardWithKb.origin.y < cardNoKb.origin.y,
                    @"UI.K93CredentialsPromptSheet_layout_and_keyboard_shift");

        /* Background glFinish() pause/resume safety */
        [shell.canvasVC pauseRenderingForBackground];
        BOOL pausedOk = shell.canvasVC.framebufferView.glesContext.isPaused;
        [shell.canvasVC resumeRenderingFromBackground];
        assertCheck(pausedOk, @"Canvas.background_glFinish_pause_safe");

        /* Direct vs Trackpad mode toggle & zoom reset */
        shell.canvasVC.trackpadMode = YES;
        [shell.canvasVC resetZoomAndPan];
        assertCheck(shell.canvasVC.trackpadMode && fabs(shell.canvasVC.currentZoomScale - 1.0) < 0.01,
                    @"Canvas.trackpad_toggle_and_zoom_reset");

        /* KeyboardAccessoryBar & Bluetooth UIKeyCommand router */
        assertCheck(shell.canvasVC.accessoryBar.items.count >= 24,
                    @"Canvas.KeyboardAccessoryBar_has_ESC_TAB_CTRL_ALT_WIN_CAD_F1_F12");
        assertCheck([shell.canvasVC keyCommands].count >= 30,
                    @"Canvas.Bluetooth_UIKeyCommand_router_bindings");

        /* Kiosk fullscreen toggle hides chrome */
        [shell setChromeHidden:YES animated:NO];
        BOOL chromeWasHidden = shell.chromeHidden;
        [shell setChromeHidden:NO animated:NO];
        assertCheck(chromeWasHidden && !shell.chromeHidden, @"UI.Shell_kiosk_chrome_hide_show");

        /* Theme switch across all controllers */
        [shell applyTheme:night];
        assertCheck(shell.currentTheme.mode == K93ThemeModeNight &&
                    shell.hostsVC.theme.mode == K93ThemeModeNight &&
                    shell.protocolsVC.theme.mode == K93ThemeModeNight,
                    @"UI.Shell_live_theme_propagation");

        /* Protocols tab bitrate picker & switchboard */
        K93NumberPickerSheetController *defBr = [shell.protocolsVC buildDefaultBitratePickerForTheme:night];
        assertCheck(defBr != nil && defBr.minimumValue == 2 && defBr.maximumValue == 15,
                    @"UI.Protocols_default_bitrate_picker");

        /* v1.3.0 UI: Diagnostics Flight Recorder + Host Editor Smart TLS + TLS Mismatch Banner + Bonjour Mapping */
        assertCheck([shell.diagnosticsVC.appVersionString isEqualToString:@K93_DESK_VERSION_STRING],
                    @"UI.Diagnostics_v130_version_string");
        [shell.diagnosticsVC selectSegment:K93DeskDiagnosticsSegmentFlightRecorder];
        [shell.diagnosticsVC refreshMetrics];
        [shell.diagnosticsVC applyTheme:day];
        [shell.diagnosticsVC applyTheme:night];
        BOOL diagSegOk = (shell.diagnosticsVC.selectedSegment == K93DeskDiagnosticsSegmentFlightRecorder &&
                          shell.diagnosticsVC.telemetryInspectorVC != nil &&
                          shell.diagnosticsVC.systemDiagnosticsVC != nil);
        [shell.diagnosticsVC selectSegment:K93DeskDiagnosticsSegmentSystemAndTLS];
        assertCheck(diagSegOk, @"UI.Diagnostics_FlightRecorder_segment_and_theme_safe");

        /* Host Editor protocol-smart TLS defaults & explicit user override preservation */
        K93DeskHostProfile editorProf;
        k93_desk_host_profile_init_preset(&editorProf, K93_DESK_PRESET_K93BEAM_LAN);
        K93DeskHostEditorSheet *editor = [shell.hostsVC buildHostEditorForProfile:&editorProf isNew:YES theme:night];
        editor.view.frame = CGRectMake(0.0f, 0.0f, 1024.0f, 768.0f);
        [editor.view layoutIfNeeded];
        BOOL initBeamNoTLS = (!editor.tlsEnabled && !editor.userOverrodeTLS);
        [editor selectProtocol:K93_DESK_PROTO_RDP];
        BOOL rdpAutoTLS = (editor.tlsEnabled && !editor.userOverrodeTLS);
        [editor selectProtocol:K93_DESK_PROTO_BEAM];
        BOOL beamAutoNoTLS = (!editor.tlsEnabled && !editor.userOverrodeTLS);
        [editor setTLSEnabledByUser:YES];
        [editor selectProtocol:K93_DESK_PROTO_BEAM];
        BOOL overrideKept = (editor.userOverrodeTLS && editor.tlsEnabled);
        [editor applyTheme:day];
        assertCheck(initBeamNoTLS && rdpAutoTLS && beamAutoNoTLS && overrideKept,
                    @"UI.HostEditor_protocol_smart_TLS_defaults_and_user_override");

        /* Canvas TLS mismatch 1-tap banner & HostsVC setTLSEnabled persistence */
        K93DeskHostProfile tlsHost;
        k93_desk_host_profile_init_preset(&tlsHost, K93_DESK_PRESET_K93BEAM_LAN);
        snprintf(tlsHost.name, sizeof(tlsHost.name), "Mismatch Beam Host");
        snprintf(tlsHost.address, sizeof(tlsHost.address), "192.0.2.55");
        tlsHost.tls_enabled = true;
        char tlsHostId[K93_DESK_HOST_ID_MAX];
        BOOL addedTlsHost = (k93_desk_host_store_upsert([shell.hostsVC hostStorePointer], &tlsHost,
                                                        tlsHostId, sizeof(tlsHostId)) == 0);
        NSError *mmErr = [NSError errorWithDomain:K93DeskErrorDomain
                                             code:K93DeskErrorTLSMismatch
                                         userInfo:@{
                                             NSLocalizedDescriptionKey: @"Host rejected TLS (plaintext open-LAN)",
                                             K93DeskErrorUserInfoSuggestDisableTLSKey: @YES
                                         }];
        [shell.canvasVC presentTLSMismatchPromptForError:mmErr];
        BOOL bannerShown = shell.canvasVC.showingTLSMismatchBanner;
        NSString *tlsIdStr = [NSString stringWithUTF8String:tlsHostId];
        BOOL disabledSaved = addedTlsHost && [shell.hostsVC setTLSEnabled:NO forHostId:tlsIdStr];
        const K93DeskHostProfile *afterDisable = k93_desk_host_store_find([shell.hostsVC hostStorePointer], tlsHostId);
        assertCheck(bannerShown && disabledSaved && afterDisable != NULL && !afterDisable->tls_enabled,
                    @"UI.Canvas_TLSMismatch_banner_and_setTLSEnabled_persists");

        /* Bonjour K93LANDiscoveredService -> HostsVC profile builder (K93Beam defaults tls_enabled=false!) */
        K93LANDiscoveredService *beamSvc = [[K93LANDiscoveredService alloc]
                                            initWithName:@"Studio Mac"
                                             serviceType:K93LANServiceTypeK93Beam
                                                  domain:K93LANDomainLocal
                                                hostName:@"studiomac.local."
                                             ipv4Address:@"192.0.2.77"
                                             ipv6Address:nil
                                                    port:49300u
                                           txtRecordDict:@{ @"ver": @"1.3.0", @"tls": @"0", @"host": @"Studio Mac" }
                                                lastSeen:[NSDate date]];
        K93DeskHostProfile builtBeam;
        BOOL builtBeamOk = [shell.hostsVC buildProfile:&builtBeam fromDiscoveredService:beamSvc];
        assertCheck(builtBeamOk &&
                    builtBeam.protocol == K93_DESK_PROTO_BEAM &&
                    builtBeam.preset == K93_DESK_PRESET_K93BEAM_LAN &&
                    builtBeam.port == 49300u &&
                    !builtBeam.tls_enabled &&
                    strcmp(builtBeam.address, "192.0.2.77") == 0,
                    @"Bonjour.HostsVC_maps_k93beam_service_with_tls_false");

        K93LANDiscoveredService *vncSvc = [[K93LANDiscoveredService alloc]
                                           initWithName:@"Mac Screen"
                                            serviceType:K93LANServiceTypeRFB
                                                 domain:K93LANDomainLocal
                                               hostName:@"macbook.local."
                                            ipv4Address:@"192.0.2.78"
                                            ipv6Address:nil
                                                   port:5900u
                                          txtRecordDict:nil
                                               lastSeen:[NSDate date]];
        K93LANDiscoveredService *rdpSvc = [[K93LANDiscoveredService alloc]
                                           initWithName:@"Workstation"
                                            serviceType:K93LANServiceTypeRDP
                                                 domain:K93LANDomainLocal
                                               hostName:@"winbox.local."
                                            ipv4Address:@"192.0.2.79"
                                            ipv6Address:nil
                                                   port:3389u
                                          txtRecordDict:nil
                                               lastSeen:[NSDate date]];
        K93DeskHostProfile builtVnc, builtRdp;
        BOOL builtVncOk = [shell.hostsVC buildProfile:&builtVnc fromDiscoveredService:vncSvc];
        BOOL builtRdpOk = [shell.hostsVC buildProfile:&builtRdp fromDiscoveredService:rdpSvc];
        assertCheck(builtVncOk && builtVnc.protocol == K93_DESK_PROTO_VNC && builtVnc.port == 5900u &&
                    builtRdpOk && builtRdp.protocol == K93_DESK_PROTO_RDP && builtRdp.port == 3389u &&
                    builtRdp.tls_enabled,
                    @"Bonjour.HostsVC_maps_RFB_and_RDP_discovered_services");

        /* Add discovered service via HostsVC 1-tap helper (without connecting) */
        char discAssignedId[K93_DESK_HOST_ID_MAX];
        memset(discAssignedId, 0, sizeof(discAssignedId));
        BOOL addedDisc = [shell.hostsVC addOrConnectDiscoveredService:beamSvc
                                                   connectImmediately:NO
                                                           assignedId:discAssignedId
                                                        assignedIdCap:sizeof(discAssignedId)];
        assertCheck(addedDisc && discAssignedId[0] != '\0' &&
                    k93_desk_host_store_find([shell.hostsVC hostStorePointer], discAssignedId) != NULL,
                    @"Bonjour.HostsVC_addOrConnectDiscoveredService_persists");
    }
    });

    /* 9. v1.3.0 Protocol Defaults, K93UDPSocket WOL, STARTTLS & K93Beam Loopback (17 assertions) */
    @autoreleasepool {
        /* Preset default tls_enabled=false for K93Beam LAN + v1.3.0 error contract */
        K93DeskHostProfile beamPreset;
        k93_desk_host_profile_init_preset(&beamPreset, K93_DESK_PRESET_K93BEAM_LAN);
        assertCheck(beamPreset.protocol == K93_DESK_PROTO_BEAM &&
                    beamPreset.port == K93_DESK_PORT_BEAM &&
                    !beamPreset.tls_enabled &&
                    beamPreset.fps == K93_DESK_MAX_FPS,
                    @"Core.v130_K93BeamLAN_preset_defaults_tls_false");

        assertCheck(!k93_desk_preset_default_tls(K93_DESK_PRESET_K93BEAM_LAN) &&
                    !k93_desk_preset_default_tls(K93_DESK_PRESET_MACOS_SCREEN_SHARING) &&
                    k93_desk_preset_default_tls(K93_DESK_PRESET_WINDOWS_RDP) &&
                    !k93_desk_protocol_default_tls(K93_DESK_PROTO_BEAM) &&
                    k93_desk_protocol_default_tls(K93_DESK_PROTO_RDP),
                    @"Core.v130_preset_and_protocol_default_tls_helpers");

        assertCheck(strcmp(K93_DESK_VERSION_STRING, "1.3.0") == 0 &&
                    K93DeskErrorTLSMismatch == 1013 &&
                    K93DeskErrorStartTLSFailed == 1014 &&
                    K93_DESK_ERR_TLS_MISMATCH == 1013 &&
                    strcmp(k93_desk_error_code_name(K93_DESK_ERR_TLS_MISMATCH), "tls_mismatch") == 0,
                    @"Core.v130_version_and_TLSMismatch_StartTLS_error_codes");

        NSError *eMismatch = [NSError errorWithDomain:K93DeskErrorDomain code:K93DeskErrorTLSMismatch userInfo:nil];
        NSError *eFlag = [NSError errorWithDomain:K93DeskErrorDomain
                                             code:K93DeskErrorTLSFailed
                                         userInfo:@{ K93DeskErrorUserInfoSuggestDisableTLSKey: @YES }];
        NSError *eOther = [NSError errorWithDomain:K93DeskErrorDomain code:K93DeskErrorConnectionFailed userInfo:nil];
        assertCheck(K93DeskErrorIsTLSMismatch(eMismatch) &&
                    K93DeskErrorIsTLSMismatch(eFlag) &&
                    !K93DeskErrorIsTLSMismatch(eOther) &&
                    !K93DeskErrorIsTLSMismatch(nil),
                    @"Core.v130_K93DeskErrorIsTLSMismatch_helper");

        /* Kit v2.0.0 K93UDPSocket + K93DeskWOL loopback 102B magic packet round-trip */
        K93UDPSocketConfig ucfg;
        k93_udp_config_init(&ucfg, K93_UDP_FAMILY_IPV4);
        K93UDPSocket *rxSock = NULL;
        BOOL wolUdpOk = NO;
        if (k93_udp_open(&ucfg, &rxSock) == K93_UDP_OK &&
            k93_udp_bind(rxSock, "127.0.0.1", 0u) == K93_UDP_OK) {
            uint16_t uport = k93_udp_local_port(rxSock);
            uint8_t expectPkt[K93_DESK_WOL_PACKET_LEN];
            uint8_t rxPkt[256];
            if (uport > 0u &&
                k93_desk_wol_build_packet_from_str("DE:AD:BE:EF:13:00", expectPkt) == 0 &&
                k93_desk_wol_send("DE:AD:BE:EF:13:00", "127.0.0.1", uport) == 0) {
                ssize_t rlen = k93_udp_recvfrom(rxSock, rxPkt, sizeof(rxPkt), NULL, 1000);
                wolUdpOk = (rlen == (ssize_t)K93_DESK_WOL_PACKET_LEN &&
                            memcmp(rxPkt, expectPkt, K93_DESK_WOL_PACKET_LEN) == 0);
            }
        }
        k93_udp_close(rxSock);
        assertCheck(wolUdpOk, @"WOL.K93UDPSocket_loopback_102B_magic_packet_roundtrip");

        /* k93_stream_wait_readable() on loopback TCP socket pair (timeout=0, readable=1, EOF=1) */
        int sp[2] = { -1, -1 };
        BOOL waitReadableOk = NO;
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0) {
            K93TLSStream *sWrap = NULL;
            if (k93_stream_attach_fd(sp[0], true, 1000u, &sWrap) == K93_STREAM_OK && sWrap) {
                int w0 = k93_stream_wait_readable(sWrap, 0);
                uint8_t b = 0x93u;
                ssize_t wn = write(sp[1], &b, 1u);
                int w1 = k93_stream_wait_readable(sWrap, 500);
                uint8_t rb = 0u;
                ssize_t rn = k93_stream_read(sWrap, &rb, 1u);
                close(sp[1]);
                sp[1] = -1;
                int w2 = k93_stream_wait_readable(sWrap, 500);
                ssize_t reof = k93_stream_read(sWrap, &rb, 1u);
                waitReadableOk = (w0 == 0 && wn == 1 && w1 == 1 && rn == 1 && rb == 0x93u && w2 == 1 && reof == 0);
                k93_stream_close(sWrap);
            } else {
                close(sp[0]);
            }
            if (sp[1] >= 0) close(sp[1]);
        }
        assertCheck(waitReadableOk, @"TLS.k93_stream_wait_readable_idle_ready_and_EOF");

        /* k93_stream_upgrade_tls() invalid arg & plaintext-mismatch classifier */
        assertCheck(k93_stream_upgrade_tls(NULL, "localhost", NULL) == K93_STREAM_ERR_INVALID_ARG &&
                    !k93_tls_error_is_plaintext_mismatch(0),
                    @"TLS.k93_stream_upgrade_tls_invalid_arg_and_classifier");

        /* Real mid-stream STARTTLS against plaintext peer -> K93_STREAM_ERR_TLS_MISMATCH */
        {
            uint16_t stlsPort = 0u;
            int lfd = k93_desk_st_listen_loopback(&stlsPort);
            BOOL stlsMismatchOk = NO;
            if (lfd >= 0 && stlsPort > 0u) {
                K93DeskSTLoopbackServer srv;
                memset(&srv, 0, sizeof(srv));
                srv.listen_fd = lfd;
                srv.mode = 2;
                pthread_t th;
                if (pthread_create(&th, NULL, k93_desk_st_loopback_thread, &srv) == 0) {
                    K93TLSStreamConfig scfg;
                    k93_tls_config_init(&scfg, false);
                    scfg.timeout_ms = 2000u;
                    K93TLSStream *st = NULL;
                    if (k93_stream_connect("127.0.0.1", stlsPort, &scfg, &st) == K93_STREAM_OK && st) {
                        uint8_t ack[4] = { 0 };
                        if (k93_stream_write_all(st, "STLS", 4u) == K93_STREAM_OK &&
                            k93_stream_read(st, ack, 4u) == 4 &&
                            memcmp(ack, "OK\r\n", 4u) == 0) {
                            K93TLSStreamConfig ucfgTls;
                            k93_tls_config_init(&ucfgTls, true);
                            ucfgTls.allow_self_signed = true;
                            ucfgTls.timeout_ms = 2000u;
                            int urc = k93_stream_upgrade_tls(st, "127.0.0.1", &ucfgTls);
                            if (k93_tls_is_available()) {
                                stlsMismatchOk = (urc == K93_STREAM_ERR_TLS_MISMATCH &&
                                                  !k93_stream_is_tls(st) &&
                                                  k93_stream_last_mbedtls_error(st) != 0 &&
                                                  k93_stream_last_error(st)[0] != '\0');
                            } else {
                                stlsMismatchOk = (urc == K93_STREAM_ERR_UNSUPPORTED);
                            }
                        }
                        k93_stream_close(st);
                    }
                    pthread_join(th, NULL);
                }
                close(lfd);
            }
            assertCheck(stlsMismatchOk, @"TLS.STARTTLS_midstream_upgrade_detects_plaintext_mismatch");
        }

        /* RDP STARTTLS anti-downgrade & VNC VeNCrypt wake_fd poll safety */
        {
            K93DeskHostProfile rdpProf;
            k93_desk_host_profile_init_preset(&rdpProf, K93_DESK_PRESET_WINDOWS_RDP);
            snprintf(rdpProf.address, sizeof(rdpProf.address), "192.0.2.33");
            snprintf(rdpProf.username, sizeof(rdpProf.username), "user");
            K93RDPClientConfig rcfg;
            k93_rdp_client_config_from_profile(&rcfg, &rdpProf);
            K93RDPX224Confirm badDown;
            memset(&badDown, 0, sizeof(badDown));
            badDown.has_neg_rsp = true;
            badDown.selected_protocol = K93_RDP_SEC_PROTOCOL_RDP;
            int downRc = k93_rdp_validate_selected_protocol(
                K93_RDP_SEC_PROTOCOL_SSL | K93_RDP_SEC_PROTOCOL_HYBRID, &badDown);
            assertCheck(rcfg.tls_enabled && rcfg.allow_nla && downRc == K93_RDP_ERR_TLS,
                        @"RDP.STARTTLS_config_and_anti_downgrade_enforced");

            K93VNCConfig vcfg;
            k93_vnc_config_init(&vcfg);
            K93VNCClient *vc = k93_vnc_client_create(&vcfg);
            int pfd[2] = { -1, -1 };
            BOOL vncWakeSafe = NO;
            if (vc && pipe(pfd) == 0) {
                k93_vnc_set_wake_fd(vc, pfd[0]);
                vncWakeSafe = (k93_vnc_poll_message(vc, 10u) == K93_VNC_ERR_CLOSED &&
                               !k93_vnc_is_tls_active(vc));
                close(pfd[0]);
                close(pfd[1]);
            }
            k93_vnc_client_destroy(vc);
            assertCheck(vncWakeSafe, @"VNC.VeNCrypt_STARTTLS_and_wake_fd_poll_safe");
        }

        /* K93Beam C99 loopback: HELLO -> WELCOME + H264 + STILL_444 + PING/PONG (<25ms RTT) */
        {
            uint16_t bport = 0u;
            int lfd = k93_desk_st_listen_loopback(&bport);
            BOOL connOk = NO, mediaOk = NO, rttOk = NO;
            if (lfd >= 0 && bport > 0u) {
                K93DeskSTLoopbackServer srv;
                memset(&srv, 0, sizeof(srv));
                srv.listen_fd = lfd;
                srv.mode = 0;
                pthread_t th;
                if (pthread_create(&th, NULL, k93_desk_st_loopback_thread, &srv) == 0) {
                    K93BeamClientConfig bcfg;
                    k93_beam_client_config_init(&bcfg);
                    bcfg.use_tls = false;
                    bcfg.timeout_ms = 2000u;
                    K93BeamClient *bcli = k93_beam_client_create(&bcfg);
                    if (bcli && k93_beam_client_connect(bcli, "127.0.0.1", bport) == K93_BEAM_OK) {
                        K93BeamWelcome bw;
                        k93_beam_client_get_welcome(bcli, &bw);
                        connOk = (k93_beam_client_is_connected(bcli) &&
                                  bw.session_id == 0x93001300u &&
                                  bw.width == 1024u && bw.height == 768u);

                        K93BeamPacketView pkt1, pkt2, pkt3;
                        int r1 = k93_beam_client_poll(bcli, 1500u, &pkt1);
                        int r2 = k93_beam_client_poll(bcli, 1500u, &pkt2);
                        mediaOk = (r1 == 1 && pkt1.header.msg_type == K93_BEAM_MSG_VIDEO_H264 &&
                                   r2 == 1 && pkt2.header.msg_type == K93_BEAM_MSG_STILL_444 &&
                                   pkt2.body.tile.info.width == 16u && pkt2.body.tile.info.height == 16u);

                        uint64_t tPing = k93_beam_now_us();
                        int spRc = k93_beam_client_send_ping(bcli, tPing);
                        int r3 = k93_beam_client_poll(bcli, 1500u, &pkt3);
                        K93BeamStats bst;
                        k93_beam_client_get_stats(bcli, &bst);
                        double rttMs = (double)bst.smoothed_rtt_us / 1000.0;
                        rttOk = (spRc == K93_BEAM_OK && r3 == 1 &&
                                 pkt3.header.msg_type == K93_BEAM_MSG_PONG &&
                                 rttMs < 25.0);
                        k93_beam_client_disconnect(bcli, 0u);
                    }
                    k93_beam_client_destroy(bcli);
                    pthread_join(th, NULL);
                }
                close(lfd);
            }
            assertCheck(connOk, @"Beam.loopback_plaintext_HELLO_WELCOME_connected");
            assertCheck(mediaOk, @"Beam.loopback_receives_H264_and_STILL_444_Zlib_tile");
            assertCheck(rttOk, @"Beam.loopback_PING_PONG_RTT_under_25ms");
        }

        /* K93Beam C99 client TLS-against-plaintext detects K93_BEAM_ERR_TLS_MISMATCH */
        {
            uint16_t mport = 0u;
            int lfd = k93_desk_st_listen_loopback(&mport);
            BOOL cMismatchOk = NO;
            if (lfd >= 0 && mport > 0u) {
                K93DeskSTLoopbackServer srv;
                memset(&srv, 0, sizeof(srv));
                srv.listen_fd = lfd;
                srv.mode = 1;
                pthread_t th;
                if (pthread_create(&th, NULL, k93_desk_st_loopback_thread, &srv) == 0) {
                    K93BeamClientConfig bcfg;
                    k93_beam_client_config_init(&bcfg);
                    bcfg.use_tls = true;
                    bcfg.allow_self_signed = true;
                    bcfg.timeout_ms = 2000u;
                    K93BeamClient *bcli = k93_beam_client_create(&bcfg);
                    if (bcli) {
                        int crc = k93_beam_client_connect(bcli, "127.0.0.1", mport);
                        cMismatchOk = k93_tls_is_available()
                            ? (crc == K93_BEAM_ERR_TLS_MISMATCH)
                            : (crc == K93_BEAM_ERR_TLS || crc == K93_BEAM_ERR_TLS_MISMATCH);
                        k93_beam_client_destroy(bcli);
                    }
                    pthread_join(th, NULL);
                }
                close(lfd);
            }
            assertCheck(cMismatchOk, @"Beam.C99_TLS_against_plaintext_returns_ERR_TLS_MISMATCH");
        }

        /* K93BeamBackend ObjC loopback: default preset (tls_enabled=false) reaches STREAMING */
        {
            uint16_t bport = 0u;
            int lfd = k93_desk_st_listen_loopback(&bport);
            BOOL backendStreamOk = NO;
            if (lfd >= 0 && bport > 0u) {
                K93DeskSTLoopbackServer srv;
                memset(&srv, 0, sizeof(srv));
                srv.listen_fd = lfd;
                srv.mode = 0;
                pthread_t th;
                if (pthread_create(&th, NULL, k93_desk_st_loopback_thread, &srv) == 0) {
                    K93DeskHostProfile bp;
                    k93_desk_host_profile_init_preset(&bp, K93_DESK_PRESET_K93BEAM_LAN);
                    snprintf(bp.name, sizeof(bp.name), "LoopbackBeam");
                    snprintf(bp.address, sizeof(bp.address), "127.0.0.1");
                    bp.port = bport;
                    bp.audio_enabled = false;

                    K93BeamBackend *be = [[K93BeamBackend alloc] init];
                    K93DeskBenchObserver *bobs = [[K93DeskBenchObserver alloc] init];
                    be.delegate = bobs;
                    NSError *beErr = nil;
                    if ([be connectToHost:&bp error:&beErr]) {
                        for (int i = 0; i < 120; i++) {
                            if (bobs.streaming && (bobs.videoFrameCount > 0u || bobs.dirtyRectCount > 0u)) {
                                break;
                            }
                            if (bobs.hadError) break;
                            usleep(15000);
                        }
                        K93DeskSessionStats st = [be currentStats];
                        backendStreamOk = (bobs.streaming && !bobs.hadError &&
                                           be.negotiatedWidth == 1024u && be.negotiatedHeight == 768u &&
                                           (st.frames_received > 0u || st.dirty_rects_received > 0u));
                    }
                    [be disconnect];
                    be.delegate = nil;
                    pthread_join(th, NULL);
                }
                close(lfd);
            }
            assertCheck(backendStreamOk, @"Beam.ObjC_Backend_default_preset_loopback_STREAMING");
        }

        /* K93BeamBackend ObjC loopback: tls_enabled=true against plaintext emits K93DeskErrorTLSMismatch */
        {
            uint16_t mport = 0u;
            int lfd = k93_desk_st_listen_loopback(&mport);
            BOOL objCMismatchOk = NO;
            if (lfd >= 0 && mport > 0u) {
                K93DeskSTLoopbackServer srv;
                memset(&srv, 0, sizeof(srv));
                srv.listen_fd = lfd;
                srv.mode = 1;
                pthread_t th;
                if (pthread_create(&th, NULL, k93_desk_st_loopback_thread, &srv) == 0) {
                    K93DeskHostProfile bp;
                    k93_desk_host_profile_init_preset(&bp, K93_DESK_PRESET_K93BEAM_LAN);
                    snprintf(bp.name, sizeof(bp.name), "MismatchBeam");
                    snprintf(bp.address, sizeof(bp.address), "127.0.0.1");
                    bp.port = mport;
                    bp.tls_enabled = true;
                    bp.tls_allow_tofu = true;
                    bp.audio_enabled = false;

                    K93BeamBackend *be = [[K93BeamBackend alloc] init];
                    K93DeskBenchObserver *bobs = [[K93DeskBenchObserver alloc] init];
                    be.delegate = bobs;
                    NSError *beErr = nil;
                    if ([be connectToHost:&bp error:&beErr]) {
                        for (int i = 0; i < 120; i++) {
                            if (bobs.hadError) break;
                            usleep(15000);
                        }
                        objCMismatchOk = (bobs.hadError &&
                                          bobs.errorCode == K93DeskErrorTLSMismatch &&
                                          K93DeskErrorIsTLSMismatch(bobs.lastErrorObject));
                    }
                    [be disconnect];
                    be.delegate = nil;
                    pthread_join(th, NULL);
                }
                close(lfd);
            }
            assertCheck(objCMismatchOk, @"Beam.ObjC_Backend_TLS_mismatch_emits_K93DeskErrorTLSMismatch");
        }
    }

    /* 10. Deep Telemetry JSONL Persistence, Secret Redaction & LAN HTTP Pull (6 assertions) */
    @autoreleasepool {
        NSString *telBase = [tmpRoot stringByAppendingPathComponent:@"tel_isolated"];
        K93DeskTelemetry *tel = [[K93DeskTelemetry alloc] initWithBaseDirectory:telBase];
        assertCheck(tel != nil &&
                    tel.telemetryDirectory.length > 0 &&
                    [tel.telemetryDirectory hasSuffix:@"K93Telemetry"] &&
                    tel.currentSessionFilePath.length > 0,
                    @"Telemetry.isolated_init_creates_K93Telemetry_session");

        NSString *canarySecret = @"UltraSecretDeskPass93!XYZ";
        K93DeskHostProfile tProf;
        k93_desk_host_profile_init_preset(&tProf, K93_DESK_PRESET_K93BEAM_LAN);
        snprintf(tProf.id, sizeof(tProf.id), "host-tel-1");
        snprintf(tProf.name, sizeof(tProf.name), "Telemetry Mac");
        snprintf(tProf.address, sizeof(tProf.address), "192.0.2.88");
        snprintf(tProf.username, sizeof(tProf.username), "tester");
        snprintf(tProf.credential_key, sizeof(tProf.credential_key), "%s", canarySecret.UTF8String);

        [tel beginSessionWithProfile:&tProf];
        [tel recordStage:K93_DESK_STAGE_DNS protocol:K93_DESK_PROTO_BEAM durationMs:1.2 success:YES detail:@"resolved"];
        [tel recordStage:K93_DESK_STAGE_TCP protocol:K93_DESK_PROTO_BEAM durationMs:2.4 success:YES detail:@"connected"];
        [tel recordStage:K93_DESK_STAGE_STARTTLS protocol:K93_DESK_PROTO_BEAM durationMs:4.1 success:NO
                  detail:[NSString stringWithFormat:@"password=%@ rejected", canarySecret]];
        [tel recordAuthNegotiatedForProtocol:K93_DESK_PROTO_BEAM method:@"HMAC-SHA256" securityCode:1 tlsActive:NO detail:@"open-lan"];
        K93DeskSessionStats tst;
        memset(&tst, 0, sizeof(tst));
        tst.protocol = K93_DESK_PROTO_BEAM;
        tst.state = K93_DESK_STATE_STREAMING;
        tst.fps = 59.8f;
        tst.rtt_ms = 4.2f;
        tst.decode_ms = 2.1f;
        tst.upload_ms = 0.8f;
        tst.bitrate_kbps = 8200u;
        tst.frames_received = 120u;
        tst.frames_decoded = 120u;
        tst.still444_tiles = 4u;
        [tel recordPerfFromStats:&tst uploadMs:0.8f still444Tiles:4u force:YES];
        [tel recordErrorForProtocol:K93_DESK_PROTO_BEAM
                          errorCode:K93DeskErrorTLSMismatch
                            osErrno:ECONNRESET
                              stage:@"tls"
                       serverReason:@"plaintext_host"
                            message:[NSString stringWithFormat:@"token=%@ handshake mismatch", canarySecret]];
        NSDictionary *summary = [tel endSessionForProtocol:K93_DESK_PROTO_BEAM
                                                    reason:@"selftest_complete"
                                                 errorCode:K93DeskErrorTLSMismatch
                                                finalStats:&tst];
        [tel flush];

        NSString *jsonlText = [tel exportLatestSessionJSONL];
        NSArray<NSString *> *sessFiles = [tel listSessionFiles];
        BOOL jsonlLinesOk = (jsonlText.length > 64u && sessFiles.count >= 1u &&
                             [jsonlText rangeOfString:@"\"event\":"].location != NSNotFound &&
                             summary != nil);
        assertCheck(jsonlLinesOk, @"Telemetry.JSONL_persists_stages_auth_perf_error_postmortem");

        NSString *diskText = tel.currentSessionFilePath
            ? [NSString stringWithContentsOfFile:tel.currentSessionFilePath encoding:NSUTF8StringEncoding error:nil]
            : nil;
        BOOL zeroLeak = (diskText.length > 0 &&
                         [diskText rangeOfString:canarySecret].location == NSNotFound &&
                         [jsonlText rangeOfString:canarySecret].location == NSNotFound);
        assertCheck(zeroLeak, @"Telemetry.JSONL_zero_secret_redaction_on_disk");

        [tel registerEphemeralSecret:@"TempToken93ABC"];
        NSString *redacted = [tel redactString:@"Authorization: Bearer TempToken93ABC password=MyOtherPass"];
        [tel clearEphemeralSecrets];
        assertCheck(redacted.length > 0 &&
                    [redacted rangeOfString:@"TempToken93ABC"].location == NSNotFound &&
                    [redacted rangeOfString:@"MyOtherPass"].location == NSNotFound,
                    @"Telemetry.redactString_scrubs_ephemeral_and_kv_secrets");

        /* Read-only LAN HTTP pull over 127.0.0.1 ephemeral port */
        NSError *lanErr = nil;
        BOOL lanHttpOk = NO;
        if ([tel startLANServerOnBindAddress:@"127.0.0.1" port:0u error:&lanErr] &&
            tel.lanServerRunning && tel.lanServerPort > 0u) {
            NSString *rSessions = k93_desk_st_http_get_loopback(tel.lanServerPort, @"/api/telemetry/sessions");
            NSString *rLatest = k93_desk_st_http_get_loopback(tel.lanServerPort, @"/api/telemetry/latest");
            NSString *rExport = k93_desk_st_http_get_loopback(tel.lanServerPort, @"/api/telemetry/export/latest");
            lanHttpOk = ([rSessions rangeOfString:@"200 OK"].location != NSNotFound &&
                         [rSessions rangeOfString:@"sessions"].location != NSNotFound &&
                         [rLatest rangeOfString:@"200 OK"].location != NSNotFound &&
                         [rExport rangeOfString:@"200 OK"].location != NSNotFound &&
                         [rExport rangeOfString:canarySecret].location == NSNotFound);
            [tel stopLANServer];
        }
        assertCheck(lanHttpOk && !tel.lanServerRunning,
                    @"Telemetry.LAN_HTTP_readonly_sessions_latest_export_redacted");

        /* Verify production sharedTelemetry initializes cleanly under .../K93Telemetry */
        K93DeskTelemetry *sharedTel = [K93DeskTelemetry sharedTelemetry];
        [sharedTel flush];
        assertCheck(sharedTel != nil &&
                    sharedTel.telemetryDirectory.length > 0 &&
                    [sharedTel.telemetryDirectory hasSuffix:@"K93Telemetry"] &&
                    sharedTel.currentSessionFilePath.length > 0,
                    @"Telemetry.sharedTelemetry_ready_and_flushed");
    }

    /* 11. Encrypted K93SecretStore, HostSecrets Migration & Kit v2.0.0 Crypto/Bonjour (8 assertions) */
    @autoreleasepool {
        /* K93SecretStore AES-256-GCM encrypted file vault round-trip & zero plaintext on disk */
        NSString *vaultPath = [tmpRoot stringByAppendingPathComponent:@"test_vault.k93sec"];
        K93SecretStore *ss = [[K93SecretStore alloc] initWithService:@"org.olekkut.k93desk.selftest"
                                                         backendMode:K93SecretStoreBackendEncryptedFileOnly
                                                    fallbackFilePath:vaultPath];
        NSString *vaultSecret = @"VaultCipherPass93#ZeroPlain";
        NSError *ssErr = nil;
        BOOL storedOk = [ss setString:vaultSecret forAccount:@"host-vault-1" error:&ssErr];
        NSString *readBack = [ss stringForAccount:@"host-vault-1" error:&ssErr];
        NSData *rawVault = [NSData dataWithContentsOfFile:vaultPath];
        NSData *needle = [vaultSecret dataUsingEncoding:NSUTF8StringEncoding];
        BOOL noPlainInVault = (rawVault.length > 0 &&
                               [rawVault rangeOfData:needle options:0 range:NSMakeRange(0, rawVault.length)].location == NSNotFound);
        assertCheck(storedOk && [readBack isEqualToString:vaultSecret] && noPlainInVault,
                    @"SecretStore.AES256GCM_roundtrip_and_zero_plaintext_on_disk");

        /* Transparent non-destructive migration of legacy plaintext k93desk_hosts.json */
        NSString *migStorePath = [tmpRoot stringByAppendingPathComponent:@"legacy_hosts.json"];
        NSString *legacySecret = @"LegacyMacVncPass93!MigrateMe";
        K93DeskHostStore legacyStore;
        k93_desk_host_store_init(&legacyStore);
        K93DeskHostProfile h1, h2;
        k93_desk_host_profile_init_preset(&h1, K93_DESK_PRESET_MACOS_SCREEN_SHARING);
        snprintf(h1.name, sizeof(h1.name), "Legacy Mac");
        snprintf(h1.address, sizeof(h1.address), "192.0.2.91");
        snprintf(h1.username, sizeof(h1.username), "macuser");
        snprintf(h1.credential_key, sizeof(h1.credential_key), "%s", legacySecret.UTF8String);
        char id1[K93_DESK_HOST_ID_MAX];
        k93_desk_host_store_upsert(&legacyStore, &h1, id1, sizeof(id1));

        k93_desk_host_profile_init_preset(&h2, K93_DESK_PRESET_K93BEAM_LAN);
        snprintf(h2.name, sizeof(h2.name), "Open LAN Beam");
        snprintf(h2.address, sizeof(h2.address), "192.0.2.92");
        char id2[K93_DESK_HOST_ID_MAX];
        k93_desk_host_store_upsert(&legacyStore, &h2, id2, sizeof(id2));
        /* Save raw legacy plaintext JSON directly via pure-C99 API */
        BOOL wroteLegacy = (k93_desk_host_store_save_file(&legacyStore, migStorePath.UTF8String) == 0);

        K93DeskHostSecrets *hostSecrets = [K93DeskHostSecrets isolatedSecretsForStorePath:migStorePath];
        K93DeskHostStore migratedStore;
        size_t migratedCount = 0u;
        int loadRc = [hostSecrets loadStore:&migratedStore fromPath:migStorePath migratedCount:&migratedCount];
        const K93DeskHostProfile *m1 = k93_desk_host_store_find(&migratedStore, id1);
        const K93DeskHostProfile *m2 = k93_desk_host_store_find(&migratedStore, id2);
        NSString *scrubbedJson = [NSString stringWithContentsOfFile:migStorePath encoding:NSUTF8StringEncoding error:nil];
        BOOL migOk = (wroteLegacy && loadRc == 0 && migratedCount >= 1u &&
                      k93_desk_host_store_count(&migratedStore) == 2u &&
                      m1 != NULL && strcmp(m1->credential_key, legacySecret.UTF8String) == 0 &&
                      m2 != NULL && strcmp(m2->address, "192.0.2.92") == 0 &&
                      scrubbedJson.length > 0 &&
                      [scrubbedJson rangeOfString:legacySecret].location == NSNotFound);
        assertCheck(migOk, @"SecretStore.HostSecrets_migrates_legacy_JSON_zero_plaintext_zero_loss");

        /* Reload from scrubbed JSON re-hydrates secret from encrypted vault, then delete removes it */
        K93DeskHostStore rehydrated;
        size_t migratedAgain = 99u;
        int reloadRc = [hostSecrets loadStore:&rehydrated fromPath:migStorePath migratedCount:&migratedAgain];
        const K93DeskHostProfile *rh1 = k93_desk_host_store_find(&rehydrated, id1);
        BOOL rehydratedOk = (reloadRc == 0 && migratedAgain == 0u &&
                             rh1 != NULL && strcmp(rh1->credential_key, legacySecret.UTF8String) == 0);
        NSString *id1Str = [NSString stringWithUTF8String:id1];
        BOOL delOk = [hostSecrets deleteSecretForHostId:id1Str];
        NSString *afterDel = [hostSecrets secretForHostId:id1Str error:nil];
        assertCheck(rehydratedOk && delOk && afterDel == nil,
                    @"SecretStore.HostSecrets_rehydrates_and_deletes_cleanly");

        /* Save new host with secret via HostSecrets -> scrubbed on disk + lookup matches */
        K93DeskHostProfile h3;
        k93_desk_host_profile_init_preset(&h3, K93_DESK_PRESET_WINDOWS_RDP);
        snprintf(h3.name, sizeof(h3.name), "Vault RDP");
        snprintf(h3.address, sizeof(h3.address), "192.0.2.93");
        snprintf(h3.username, sizeof(h3.username), "rdpuser");
        snprintf(h3.credential_key, sizeof(h3.credential_key), "NewRdpSecret93!");
        char id3[K93_DESK_HOST_ID_MAX];
        k93_desk_host_store_upsert(&rehydrated, &h3, id3, sizeof(id3));
        BOOL savedVault = [hostSecrets saveStore:&rehydrated toPath:migStorePath];
        NSString *savedJson2 = [NSString stringWithContentsOfFile:migStorePath encoding:NSUTF8StringEncoding error:nil];
        NSString *got3 = [hostSecrets secretForHostId:[NSString stringWithUTF8String:id3] error:nil];
        assertCheck(savedVault &&
                    [got3 isEqualToString:@"NewRdpSecret93!"] &&
                    savedJson2.length > 0 &&
                    [savedJson2 rangeOfString:@"NewRdpSecret93!"].location == NSNotFound,
                    @"SecretStore.HostSecrets_saveStore_scrubs_JSON_and_vaults_secret");

        /* Kit v2.0.0 K93Crypto smoke (PBKDF2 + HKDF + ChaCha20-Poly1305 + TOTP) */
        uint8_t dk[32], hk[32], ct[16], ptOut[16], tag[16];
        static const uint8_t kMsg[16] = {
            'K','9','3','D','e','s','k','-','v','1','.','3','.','0','!','!'
        };
        static const uint8_t kNonce[12] = { 1,2,3,4,5,6,7,8,9,10,11,12 };
        uint32_t totpCode = 0u;
        BOOL cryptoV2Ok = (k93_pbkdf2_hmac_sha256("pw", 2u, (const uint8_t *)"salt", 4u, 100u, dk, sizeof(dk)) == 0 &&
                           k93_hkdf_sha256((const uint8_t *)"salt", 4u, dk, sizeof(dk), (const uint8_t *)"info", 4u, hk, sizeof(hk)) == 0 &&
                           k93_chacha20_poly1305_encrypt(hk, kNonce, NULL, 0u, kMsg, sizeof(kMsg), ct, tag) == 0 &&
                           k93_chacha20_poly1305_decrypt(hk, kNonce, NULL, 0u, ct, sizeof(ct), tag, ptOut) == 0 &&
                           memcmp(ptOut, kMsg, sizeof(kMsg)) == 0 &&
                           k93_totp_generate((const uint8_t *)"12345678901234567890", 20u, 59u, 30u, K93_TOTP_SHA1, 6u, &totpCode) == 0 &&
                           totpCode == 287082u);
        assertCheck(cryptoV2Ok, @"Crypto.KitV2_PBKDF2_HKDF_ChaCha20Poly1305_TOTP");

        /* K93LANDiscovery service presets, TXT parser, deterministic upsert/dedup/remove */
        NSArray<NSString *> *rdTypes = [K93LANDiscovery remoteDesktopServiceTypes];
        BOOL typesOk = ([rdTypes containsObject:K93LANServiceTypeK93Beam] &&
                        [rdTypes containsObject:K93LANServiceTypeRFB] &&
                        [rdTypes containsObject:K93LANServiceTypeRDP] &&
                        [rdTypes containsObject:K93LANServiceTypeNVStream]);
        assertCheck(typesOk, @"Bonjour.K93LANDiscovery_remoteDesktopServiceTypes_complete");

        /* RFC 6763 length-prefixed TXT record parse ("ver=1.3.0", "tls=0", "host=Studio") */
        const uint8_t rawTxt[] = {
            9,'v','e','r','=','1','.','3','.','0',
            5,'t','l','s','=','0',
            11,'h','o','s','t','=','S','t','u','d','i','o'
        };
        NSDictionary<NSString *, NSString *> *parsedTxt =
            [K93LANDiscoveredService parseTXTRecordData:[NSData dataWithBytes:rawTxt length:sizeof(rawTxt)]];
        assertCheck([parsedTxt[@"ver"] isEqualToString:@"1.3.0"] &&
                    [parsedTxt[@"tls"] isEqualToString:@"0"] &&
                    [parsedTxt[@"host"] isEqualToString:@"Studio"],
                    @"Bonjour.K93LANDiscoveredService_TXT_record_parser");

        K93LANDiscovery *disc = [[K93LANDiscovery alloc] init];
        K93LANDiscoveredService *s1 = [[K93LANDiscoveredService alloc]
                                       initWithName:@"Alpha"
                                        serviceType:K93LANServiceTypeK93Beam
                                             domain:K93LANDomainLocal
                                           hostName:@"alpha.local."
                                        ipv4Address:@"192.0.2.101"
                                        ipv6Address:nil
                                               port:49300u
                                      txtRecordDict:@{ @"tls": @"0" }
                                           lastSeen:[NSDate date]];
        K93LANDiscoveredService *s1Updated = [[K93LANDiscoveredService alloc]
                                              initWithName:@"Alpha"
                                               serviceType:K93LANServiceTypeK93Beam
                                                    domain:K93LANDomainLocal
                                                  hostName:@"alpha.local."
                                               ipv4Address:@"192.0.2.102"
                                               ipv6Address:nil
                                                      port:49300u
                                             txtRecordDict:@{ @"tls": @"0" }
                                                  lastSeen:[NSDate date]];
        BOOL insNew = [disc upsertDiscoveredService:s1];
        BOOL insUpd = ![disc upsertDiscoveredService:s1Updated];
        BOOL dedupOk = (disc.discoveredServices.count == 1u &&
                        [disc.discoveredServices[0].ipv4Address isEqualToString:@"192.0.2.102"]);
        BOOL remOk = [disc removeDiscoveredServiceWithKey:s1.serviceKey] && disc.discoveredServices.count == 0u;
        [disc reset];
        assertCheck(insNew && insUpd && dedupOk && remOk,
                    @"Bonjour.K93LANDiscovery_upsert_dedup_update_and_remove");
    }

    /* Cleanup temp directory & trim caches before final Peak RSS check */
    [fm removeItemAtPath:tmpRoot error:nil];
    [[K93MemoryCoordinator sharedCoordinator] handleMemoryTier:K93MemoryTier1];
    [K93GlassAssetFactory clearCache];

    /* 9. Final Peak RSS Budget Assertion (< 28.0 MB) */
    K93MemoryCoordinator *mcFinal = [K93MemoryCoordinator sharedCoordinator];
    double curMB = (double)[mcFinal currentRSSBytes] / (1024.0 * 1024.0);
    double peakMB = (double)[mcFinal peakRSSBytes] / (1024.0 * 1024.0);
    assertCheck(peakMB < 28.0,
                [NSString stringWithFormat:@"MemoryBudget.peak_RSS_under_28MB (peak=%.2f MB, cur=%.2f MB)", peakMB, curMB]);

    printf("SELFTEST_SUMMARY passed=%ld failed=%ld current_rss_mb=%.2f peak_rss_mb=%.2f\n",
           (long)passed, (long)failed, curMB, peakMB);
    fflush(stdout);

    K93DeskSelfTestSummary summary;
    summary.passed = passed;
    summary.failed = failed;
    summary.currentRSSMB = curMB;
    summary.peakRSSMB = peakMB;
    return summary;
}

/* =========================================================================
 * Live 1024x768 1x Preview Renderer (6 PNGs)
 * ========================================================================= */

+ (int)renderPreviewsToDirectory:(NSString *)outDir window:(nullable UIWindow *)window {
    if (outDir.length == 0) {
        fprintf(stderr, "RENDER_PREVIEWS_ERROR: missing output directory\n");
        return 1;
    }

    NSFileManager *fm = [NSFileManager defaultManager];
    NSError *dirErr = nil;
    if (![fm createDirectoryAtPath:outDir withIntermediateDirectories:YES attributes:nil error:&dirErr]) {
        fprintf(stderr, "RENDER_PREVIEWS_ERROR: cannot create %s\n", outDir.UTF8String);
        return 1;
    }

    NSString *tmpRoot = [NSTemporaryDirectory() stringByAppendingPathComponent:
                         [NSString stringWithFormat:@"k93desk_previews_%d", getpid()]];
    [fm createDirectoryAtPath:tmpRoot withIntermediateDirectories:YES attributes:nil error:nil];
    NSString *storePath = [tmpRoot stringByAppendingPathComponent:@"hosts.json"];
    NSString *regPath = [tmpRoot stringByAppendingPathComponent:@"reg.json"];

    const CGRect canvasRect = CGRectMake(0.0f, 0.0f, 1024.0f, 768.0f);
    K93Theme *dayTheme = [K93Theme themeForMode:K93ThemeModeDay];
    K93Theme *nightTheme = [K93Theme themeForMode:K93ThemeModeNight];

    __block int okCount = 0;
    __block int failCount = 0;
    void (^recordPNG)(NSString *, BOOL, NSUInteger) = ^(NSString *fname, BOOL ok, NSUInteger bytes) {
        if (ok && bytes > 2048u) {
            okCount++;
            printf("[PREVIEW PASS] %s (%lu bytes, 1024x768)\n", fname.UTF8String, (unsigned long)bytes);
        } else {
            failCount++;
            printf("[PREVIEW FAIL] %s (ok=%d bytes=%lu)\n", fname.UTF8String, ok, (unsigned long)bytes);
        }
        fflush(stdout);
    };

    K93PluginRegistry *reg = [[K93PluginRegistry alloc] initWithStore:[[K93KVStore alloc] initWithFilePath:regPath]];
    K93DeskSessionManager *mgr = [[K93DeskSessionManager alloc] initWithPluginRegistry:reg];

    /* 01_hosts_day.png: Saved Hosts 2-column grid in Day Paper theme */
    @autoreleasepool {
        [K93GlassAssetFactory prebakeAssetsForTheme:dayTheme];
        UIView *stage = [[UIView alloc] initWithFrame:canvasRect];
        stage.backgroundColor = dayTheme.canvasColor;
        if (window) [window addSubview:stage];

        K93DeskShellViewController *shell = [[K93DeskShellViewController alloc] initWithSessionManager:mgr
                                                                                         storeFilePath:storePath
                                                                                                 theme:dayTheme];
        [shell beginAppearanceTransition:YES animated:NO];
        shell.view.frame = canvasRect;
        [stage addSubview:shell.view];
        [shell endAppearanceTransition];
        [shell selectTabAtIndex:0];
        [shell.hostsVC seedDemoHostsIfEmpty];
        [shell.view setNeedsLayout];
        [shell.view layoutIfNeeded];
        k93_desk_st_tick_runloop(0.08);

        NSUInteger bytes = 0;
        NSString *p = [outDir stringByAppendingPathComponent:@"01_hosts_day.png"];
        BOOL ok = k93_desk_st_save_view_png(stage, p, &bytes);
        [shell beginAppearanceTransition:NO animated:NO];
        [shell.view removeFromSuperview];
        [shell endAppearanceTransition];
        [stage removeFromSuperview];
        recordPNG(@"01_hosts_day.png", ok, bytes);
    }

    /* 02_hosts_night_presets.png: Night IPS Hosts grid + frosted Add Host Preset menu */
    @autoreleasepool {
        [K93GlassAssetFactory prebakeAssetsForTheme:nightTheme];
        UIView *stage = [[UIView alloc] initWithFrame:canvasRect];
        stage.backgroundColor = nightTheme.canvasColor;
        if (window) [window addSubview:stage];

        K93DeskShellViewController *shell = [[K93DeskShellViewController alloc] initWithSessionManager:mgr
                                                                                         storeFilePath:storePath
                                                                                                 theme:nightTheme];
        [shell beginAppearanceTransition:YES animated:NO];
        shell.view.frame = canvasRect;
        [stage addSubview:shell.view];
        [shell endAppearanceTransition];
        [shell selectTabAtIndex:0];
        [shell.hostsVC seedDemoHostsIfEmpty];
        [shell.view setNeedsLayout];
        [shell.view layoutIfNeeded];
        k93_desk_st_tick_runloop(0.06);

        K93MenuSheetController *menu = [shell.hostsVC buildPresetPickerMenuForTheme:nightTheme];
        [menu setAnchorView:stage rect:CGRectMake(canvasRect.size.width - 124.0f, 84.0f, 108.0f, 36.0f)];
        [menu beginAppearanceTransition:YES animated:NO];
        menu.view.frame = canvasRect;
        [stage addSubview:menu.view];
        [menu endAppearanceTransition];
        [menu.view setNeedsLayout];
        [menu.view layoutIfNeeded];
        [menu captureBackdropFromView:shell.view];
        menu.scrimControl.alpha = 1.0f;
        menu.cardContainerView.alpha = 1.0f;
        menu.cardContainerView.transform = CGAffineTransformIdentity;
        k93_desk_st_tick_runloop(0.06);

        NSUInteger bytes = 0;
        NSString *p = [outDir stringByAppendingPathComponent:@"02_hosts_night_presets.png"];
        BOOL ok = k93_desk_st_save_view_png(stage, p, &bytes);
        [menu releaseFrostedBackdrop];
        [menu beginAppearanceTransition:NO animated:NO];
        [menu.view removeFromSuperview];
        [menu endAppearanceTransition];
        [shell beginAppearanceTransition:NO animated:NO];
        [shell.view removeFromSuperview];
        [shell endAppearanceTransition];
        [stage removeFromSuperview];
        recordPNG(@"02_hosts_night_presets.png", ok, bytes);
    }

    /* 03_monitor_444_canvas.png: Monitor tab with live GLES2 4:4:4 surface + HUD + Toolbar + KeyBar */
    @autoreleasepool {
        [K93GlassAssetFactory prebakeAssetsForTheme:nightTheme];
        UIView *stage = [[UIView alloc] initWithFrame:canvasRect];
        stage.backgroundColor = nightTheme.canvasColor;
        if (window) [window addSubview:stage];

        K93DeskShellViewController *shell = [[K93DeskShellViewController alloc] initWithSessionManager:mgr
                                                                                         storeFilePath:storePath
                                                                                                 theme:nightTheme];
        [shell beginAppearanceTransition:YES animated:NO];
        shell.view.frame = canvasRect;
        [stage addSubview:shell.view];
        [shell endAppearanceTransition];
        [shell selectTabAtIndex:1];
        [shell.canvasVC renderSynthetic444TestPattern];
        shell.canvasVC.virtualKeyboardVisible = YES;
        shell.canvasVC.accessoryBar.hidden = NO;
        [shell.view setNeedsLayout];
        [shell.view layoutIfNeeded];
        k93_desk_st_tick_runloop(0.08);

        /* Composite live GLES2 glReadPixels image behind UI chrome so CAEAGLLayer is crisp */
        UIImage *glImg = [shell.canvasVC snapshotGLESFramebuffer];
        UIImageView *glOverlay = nil;
        if (glImg) {
            CGRect fbRect = [shell.canvasVC.framebufferView convertRect:shell.canvasVC.framebufferView.bounds toView:stage];
            glOverlay = [[UIImageView alloc] initWithFrame:fbRect];
            glOverlay.image = glImg;
            glOverlay.contentMode = UIViewContentModeScaleToFill;
            [shell.canvasVC.view insertSubview:glOverlay aboveSubview:shell.canvasVC.framebufferView];
        }

        NSUInteger bytes = 0;
        NSString *p = [outDir stringByAppendingPathComponent:@"03_monitor_444_canvas.png"];
        BOOL ok = (glImg != nil) && k93_desk_st_save_view_png(stage, p, &bytes);
        [glOverlay removeFromSuperview];
        [shell.canvasVC pauseRenderingForBackground];
        [shell beginAppearanceTransition:NO animated:NO];
        [shell.view removeFromSuperview];
        [shell endAppearanceTransition];
        [stage removeFromSuperview];
        recordPNG(@"03_monitor_444_canvas.png", ok, bytes);
    }

    /* 04_protocols_switchboard.png: Protocol Switchboard with 5 independent engine switches */
    @autoreleasepool {
        [K93GlassAssetFactory prebakeAssetsForTheme:dayTheme];
        UIView *stage = [[UIView alloc] initWithFrame:canvasRect];
        stage.backgroundColor = dayTheme.canvasColor;
        if (window) [window addSubview:stage];

        K93DeskShellViewController *shell = [[K93DeskShellViewController alloc] initWithSessionManager:mgr
                                                                                         storeFilePath:storePath
                                                                                                 theme:dayTheme];
        [shell beginAppearanceTransition:YES animated:NO];
        shell.view.frame = canvasRect;
        [stage addSubview:shell.view];
        [shell endAppearanceTransition];
        [shell selectTabAtIndex:2];
        [shell.protocolsVC refreshState];
        [shell.view setNeedsLayout];
        [shell.view layoutIfNeeded];
        k93_desk_st_tick_runloop(0.08);

        NSUInteger bytes = 0;
        NSString *p = [outDir stringByAppendingPathComponent:@"04_protocols_switchboard.png"];
        BOOL ok = k93_desk_st_save_view_png(stage, p, &bytes);
        [shell beginAppearanceTransition:NO animated:NO];
        [shell.view removeFromSuperview];
        [shell endAppearanceTransition];
        [stage removeFromSuperview];
        recordPNG(@"04_protocols_switchboard.png", ok, bytes);
    }

    /* 05_bitrate_number_picker.png: Night IPS K93NumberPickerSheetController (2-15 Mbps) */
    @autoreleasepool {
        [K93GlassAssetFactory prebakeAssetsForTheme:nightTheme];
        UIView *stage = [[UIView alloc] initWithFrame:canvasRect];
        stage.backgroundColor = nightTheme.canvasColor;
        if (window) [window addSubview:stage];

        K93DeskShellViewController *shell = [[K93DeskShellViewController alloc] initWithSessionManager:mgr
                                                                                         storeFilePath:storePath
                                                                                                 theme:nightTheme];
        [shell beginAppearanceTransition:YES animated:NO];
        shell.view.frame = canvasRect;
        [stage addSubview:shell.view];
        [shell endAppearanceTransition];
        [shell selectTabAtIndex:2];
        [shell.view setNeedsLayout];
        [shell.view layoutIfNeeded];
        k93_desk_st_tick_runloop(0.06);

        K93NumberPickerSheetController *picker = [shell.protocolsVC buildDefaultBitratePickerForTheme:nightTheme];
        [picker beginAppearanceTransition:YES animated:NO];
        picker.view.frame = canvasRect;
        [stage addSubview:picker.view];
        [picker endAppearanceTransition];
        [picker.view setNeedsLayout];
        [picker.view layoutIfNeeded];
        [picker captureBackdropFromView:shell.view];
        picker.scrimControl.alpha = 1.0f;
        picker.cardContainerView.alpha = 1.0f;
        picker.cardContainerView.transform = CGAffineTransformIdentity;
        k93_desk_st_tick_runloop(0.06);

        NSUInteger bytes = 0;
        NSString *p = [outDir stringByAppendingPathComponent:@"05_bitrate_number_picker.png"];
        BOOL ok = k93_desk_st_save_view_png(stage, p, &bytes);
        [picker releaseFrostedBackdrop];
        [picker beginAppearanceTransition:NO animated:NO];
        [picker.view removeFromSuperview];
        [picker endAppearanceTransition];
        [shell beginAppearanceTransition:NO animated:NO];
        [shell.view removeFromSuperview];
        [shell endAppearanceTransition];
        [stage removeFromSuperview];
        recordPNG(@"05_bitrate_number_picker.png", ok, bytes);
    }

    /* 06_diagnostics_immortal_tls.png: Diagnostics tab with 76pt topContentInset & Mbed TLS CA info */
    @autoreleasepool {
        [K93GlassAssetFactory prebakeAssetsForTheme:dayTheme];
        UIView *stage = [[UIView alloc] initWithFrame:canvasRect];
        stage.backgroundColor = dayTheme.canvasColor;
        if (window) [window addSubview:stage];

        K93DeskShellViewController *shell = [[K93DeskShellViewController alloc] initWithSessionManager:mgr
                                                                                         storeFilePath:storePath
                                                                                                 theme:dayTheme];
        [shell beginAppearanceTransition:YES animated:NO];
        shell.view.frame = canvasRect;
        [stage addSubview:shell.view];
        [shell endAppearanceTransition];
        [shell selectTabAtIndex:3];
        shell.diagnosticsVC.topContentInset = 76.0f;
        [shell.diagnosticsVC refreshMetrics];
        [shell.view setNeedsLayout];
        [shell.view layoutIfNeeded];
        k93_desk_st_tick_runloop(0.08);

        NSUInteger bytes = 0;
        NSString *p = [outDir stringByAppendingPathComponent:@"06_diagnostics_immortal_tls.png"];
        BOOL ok = k93_desk_st_save_view_png(stage, p, &bytes);
        [shell beginAppearanceTransition:NO animated:NO];
        [shell.view removeFromSuperview];
        [shell endAppearanceTransition];
        [stage removeFromSuperview];
        recordPNG(@"06_diagnostics_immortal_tls.png", ok, bytes);
    }

    [fm removeItemAtPath:tmpRoot error:nil];
    [K93GlassAssetFactory clearCache];
    printf("RENDER_PREVIEWS_DONE passed=%d failed=%d dir=%s\n", okCount, failCount, outDir.UTF8String);
    fflush(stdout);
    return (failCount == 0 && okCount == 6) ? 0 : 1;
}

/* =========================================================================
 * Real Hardware Live Benchmarks (--live-vnc-bench & --live-beam-bench)
 * ========================================================================= */

static void k93_desk_st_copy_env_trim_crlf(const char *val, char *dst, size_t dstCap) {
    if (!dst || dstCap == 0u) return;
    dst[0] = '\0';
    if (!val || val[0] == '\0') return;
    size_t len = strlen(val);
    while (len > 0u && (val[len - 1u] == '\r' || val[len - 1u] == '\n')) {
        len--;
    }
    if (len >= dstCap) {
        len = dstCap - 1u;
    }
    if (len > 0u) {
        memcpy(dst, val, len);
    }
    dst[len] = '\0';
}

+ (int)runLiveVNCBenchWithEndpoint:(NSString *)hostPort
                           seconds:(NSInteger)seconds
                          lossless:(BOOL)lossless {
    if (seconds < 1) seconds = 20;
    if (seconds > 3600) seconds = 3600;

    char hostBuf[K93_DESK_HOST_ADDR_MAX];
    uint16_t port = K93_DESK_PORT_VNC;
    if (hostPort.length == 0 ||
        k93_desk_sanitize_host_endpoint(hostPort.UTF8String, hostBuf, sizeof(hostBuf), &port) != 0) {
        fprintf(stderr, "LIVE_VNC_BENCH_ERROR: invalid host:port endpoint\n");
        printf("LIVE_VNC_BENCH frames=0 fps=0.0 rtt_ms=0.0 mbps=0.00 start_rss_mb=0.00 end_rss_mb=0.00 peak_rss_mb=0.00 leak_mb=0.00\n");
        fflush(stdout);
        return 1;
    }

    K93MemoryCoordinator *mc = [K93MemoryCoordinator sharedCoordinator];
    mc.rssBudgetBytes = 35u * 1024u * 1024u;
    [mc resetPeakRSS];
    (void)[K93DeskTelemetry sharedTelemetry];

    K93DeskHostProfile profile;
    k93_desk_host_profile_init_preset(&profile, K93_DESK_PRESET_MACOS_SCREEN_SHARING);
    snprintf(profile.name, sizeof(profile.name), "LiveVNCBench");
    snprintf(profile.address, sizeof(profile.address), "%s", hostBuf);
    profile.port = port;
    profile.still_444_refinement = lossless ? true : false;
    /* Keep benchmark mode deterministic (pure RGB565 when lossless==0, pure RGBA8 when lossless==1) */
    profile.adaptive_idle_dropper = false;

    const char *envUser = getenv("K93_TEST_USER");
    const char *envPass = getenv("K93_TEST_PASS");
    k93_desk_st_copy_env_trim_crlf(envUser, profile.username, sizeof(profile.username));
    k93_desk_st_copy_env_trim_crlf(envPass, profile.credential_key, sizeof(profile.credential_key));
    (void)unsetenv("K93_TEST_USER");
    (void)unsetenv("K93_TEST_PASS");

    CFRunLoopTimerRef keepAliveTimer = k93_desk_st_attach_main_runloop_keepalive();

    K93GLESFramebufferView *fbView = [[K93GLESFramebufferView alloc] initWithFrame:CGRectMake(0.0f, 0.0f, 1024.0f, 768.0f)];
    K93GLESContext *standaloneCtx = nil;
    K93GLESFramebufferRenderer *renderer = fbView.renderer;
    if (fbView.glesContext) {
        [fbView.glesContext resizeFromLayerIfNeeded];
    }
    if (!renderer) {
        standaloneCtx = [[K93GLESContext alloc] initStandalone];
        if (standaloneCtx) {
            renderer = [[K93GLESFramebufferRenderer alloc] initWithGLESContext:standaloneCtx];
        }
    }

    K93VNCBackend *backend = [[K93VNCBackend alloc] init];
    K93DeskBenchObserver *obs = [[K93DeskBenchObserver alloc] init];
    backend.delegate = obs;
    [backend attachVideoDecoder:nil framebufferRenderer:renderer audioEngine:nil];

    NSError *connErr = nil;
    BOOL started = [backend connectToHost:&profile error:&connErr];
    k93_desk_st_secure_zero(&profile, sizeof(profile));

    if (!started) {
        fprintf(stderr, "LIVE_VNC_BENCH_ERROR: connect start failed (%s)\n",
                connErr ? connErr.localizedDescription.UTF8String : "unknown");
        [backend disconnect];
        [backend attachVideoDecoder:nil framebufferRenderer:nil audioEngine:nil];
        backend.delegate = nil;
        if (standaloneCtx) {
            [renderer invalidateGLResources];
            [standaloneCtx invalidate];
        } else {
            [fbView.renderer invalidateGLResources];
            [fbView.glesContext invalidate];
        }
        k93_desk_st_detach_main_runloop_keepalive(keepAliveTimer);
        printf("LIVE_VNC_BENCH frames=0 fps=0.0 rtt_ms=0.0 mbps=0.00 start_rss_mb=0.00 end_rss_mb=0.00 peak_rss_mb=0.00 leak_mb=0.00\n");
        fflush(stdout);
        return 1;
    }

    /* Wait up to 12 seconds for real handshake + authentication */
    CFAbsoluteTime connectDeadline = CFAbsoluteTimeGetCurrent() + 12.0;
    while (CFAbsoluteTimeGetCurrent() < connectDeadline) {
        @autoreleasepool {
            k93_desk_st_pump_main_runloop(0.015);
            if (obs.streaming) {
                break;
            }
            if (obs.hadError || backend.connectionState == K93_DESK_STATE_ERROR) {
                break;
            }
        }
    }

    if (!obs.streaming) {
        NSString *errMsg = obs.errorMessage ?: @"Connection timed out before STREAMING";
        fprintf(stderr, "LIVE_VNC_BENCH_ERROR: %s (code=%ld)\n",
                errMsg.UTF8String, (long)obs.errorCode);
        [backend disconnect];
        [backend attachVideoDecoder:nil framebufferRenderer:nil audioEngine:nil];
        backend.delegate = nil;
        if (standaloneCtx) {
            [renderer invalidateGLResources];
            [standaloneCtx invalidate];
        } else {
            [fbView.renderer invalidateGLResources];
            [fbView.glesContext invalidate];
        }
        k93_desk_st_detach_main_runloop_keepalive(keepAliveTimer);
        double curMB = (double)[mc currentRSSBytes] / (1024.0 * 1024.0);
        printf("LIVE_VNC_BENCH frames=0 fps=0.0 rtt_ms=0.0 mbps=0.00 start_rss_mb=%.2f end_rss_mb=%.2f peak_rss_mb=%.2f leak_mb=0.00\n",
               curMB, curMB, curMB);
        fflush(stdout);
        return 1;
    }

    /* Warmup: wait for initial 1-2 frames & GL texture/staging-ring allocation to settle */
    CFAbsoluteTime warmupStart = CFAbsoluteTimeGetCurrent();
    CFAbsoluteTime warmupDeadline = warmupStart + 4.0;
    CFAbsoluteTime lastWarmupReq = warmupStart;
    while (CFAbsoluteTimeGetCurrent() < warmupDeadline) {
        @autoreleasepool {
            k93_desk_st_pump_main_runloop(0.015);
            if (obs.hadError ||
                backend.connectionState == K93_DESK_STATE_ERROR ||
                backend.connectionState == K93_DESK_STATE_DISCONNECTED) {
                break;
            }
            K93DeskSessionStats wst = [backend currentStats];
            CFAbsoluteTime now = CFAbsoluteTimeGetCurrent();
            if (wst.frames_received >= 2u ||
                (wst.frames_received >= 1u && (now - warmupStart) >= 0.60)) {
                break;
            }
            if ((now - lastWarmupReq) >= 0.35) {
                [backend requestKeyframe];
                lastWarmupReq = now;
            }
        }
    }
    for (int i = 0; i < 6; i++) {
        @autoreleasepool {
            k93_desk_st_pump_main_runloop(0.020);
        }
    }

    K93DeskSessionStats baseStats = [backend currentStats];
    uint64_t baseFrames = baseStats.frames_received;
    uint64_t baseRects = baseStats.dirty_rects_received;
    uint64_t baseBytes = baseStats.bytes_received;
    double startRSSMB = (double)[mc currentRSSBytes] / (1024.0 * 1024.0);
    double peakRSSMB = startRSSMB;
    double rttSum = 0.0;
    uint64_t rttSamples = 0u;
    double lastNonZeroRtt = (baseStats.rtt_ms > 0.0f && isfinite((double)baseStats.rtt_ms))
                                ? (double)baseStats.rtt_ms : 0.0;

    printf("LIVE_VNC_BENCH_START mode=%s fb=%ux%u pixfmt=%ld seconds=%ld warm_rss_mb=%.2f\n",
           lossless ? "lossless_444" : "fast_rgb565",
           (unsigned)baseStats.video_width,
           (unsigned)baseStats.video_height,
           (long)(renderer ? renderer.pixelFormat : -1),
           (long)seconds,
           startRSSMB);
    fflush(stdout);

    CFAbsoluteTime soakStart = CFAbsoluteTimeGetCurrent();
    CFAbsoluteTime soakEnd = soakStart + (CFAbsoluteTime)seconds;
    CFAbsoluteTime lastFrameTime = soakStart;
    CFAbsoluteTime lastKeyframeReqTime = soakStart;
    CFAbsoluteTime lastRssSampleTime = soakStart;
    uint64_t prevFrames = baseFrames;
    uint64_t prevRects = baseRects;
    BOOL waitingForKeyframe = NO;
    BOOL lostConnection = NO;

    while (CFAbsoluteTimeGetCurrent() < soakEnd) {
        @autoreleasepool {
            k93_desk_st_pump_main_runloop(0.010);
            CFAbsoluteTime now = CFAbsoluteTimeGetCurrent();

            if (obs.hadError ||
                backend.connectionState == K93_DESK_STATE_ERROR ||
                backend.connectionState == K93_DESK_STATE_DISCONNECTED) {
                lostConnection = YES;
                break;
            }

            K93DeskSessionStats st = [backend currentStats];
            if (st.frames_received > prevFrames || st.dirty_rects_received > prevRects) {
                prevFrames = st.frames_received;
                prevRects = st.dirty_rects_received;
                lastFrameTime = now;
                waitingForKeyframe = NO;
                if (st.rtt_ms > 0.0f && isfinite((double)st.rtt_ms)) {
                    rttSum += (double)st.rtt_ms;
                    rttSamples++;
                    lastNonZeroRtt = (double)st.rtt_ms;
                }
            }

            /* Keep static desktops continuously exercised without piling up requests */
            if (!waitingForKeyframe && (now - lastFrameTime) >= 0.20 &&
                (now - lastKeyframeReqTime) >= 0.20) {
                [backend requestKeyframe];
                lastKeyframeReqTime = now;
                waitingForKeyframe = YES;
            } else if (waitingForKeyframe && (now - lastKeyframeReqTime) >= 1.50) {
                [backend requestKeyframe];
                lastKeyframeReqTime = now;
            }

            if ((now - lastRssSampleTime) >= 0.10) {
                double curMB = (double)[mc currentRSSBytes] / (1024.0 * 1024.0);
                if (curMB > peakRSSMB) {
                    peakRSSMB = curMB;
                }
                lastRssSampleTime = now;
            }
        }
    }

    CFAbsoluteTime soakActualEnd = CFAbsoluteTimeGetCurrent();
    for (int i = 0; i < 4; i++) {
        @autoreleasepool {
            k93_desk_st_pump_main_runloop(0.015);
        }
    }

    K93DeskSessionStats endStats = [backend currentStats];
    double endRSSMB = (double)[mc currentRSSBytes] / (1024.0 * 1024.0);
    if (endRSSMB > peakRSSMB) {
        peakRSSMB = endRSSMB;
    }
    double leakMB = (endRSSMB > startRSSMB) ? (endRSSMB - startRSSMB) : 0.0;

    double elapsed = soakActualEnd - soakStart;
    if (elapsed < 0.001) {
        elapsed = 0.001;
    }
    uint64_t soakFrames = (endStats.frames_received >= baseFrames)
                              ? (endStats.frames_received - baseFrames)
                              : endStats.frames_received;
    uint64_t soakBytes = (endStats.bytes_received >= baseBytes)
                             ? (endStats.bytes_received - baseBytes)
                             : endStats.bytes_received;
    double fps = (double)soakFrames / elapsed;
    double mbps = ((double)soakBytes * 8.0) / (elapsed * 1000000.0);
    double rttMs = (rttSamples > 0u)
                       ? (rttSum / (double)rttSamples)
                       : ((endStats.rtt_ms > 0.0f && isfinite((double)endStats.rtt_ms))
                              ? (double)endStats.rtt_ms : lastNonZeroRtt);

    [backend disconnect];
    [backend attachVideoDecoder:nil framebufferRenderer:nil audioEngine:nil];
    backend.delegate = nil;
    [[K93DeskTelemetry sharedTelemetry] flush];
    if (standaloneCtx) {
        [renderer invalidateGLResources];
        [standaloneCtx invalidate];
    } else {
        [fbView.renderer invalidateGLResources];
        [fbView.glesContext invalidate];
    }
    k93_desk_st_detach_main_runloop_keepalive(keepAliveTimer);

    printf("LIVE_VNC_BENCH frames=%llu fps=%.1f rtt_ms=%.1f mbps=%.2f start_rss_mb=%.2f end_rss_mb=%.2f peak_rss_mb=%.2f leak_mb=%.2f\n",
           (unsigned long long)soakFrames,
           fps,
           rttMs,
           mbps,
           startRSSMB,
           endRSSMB,
           peakRSSMB,
           leakMB);
    fflush(stdout);

    BOOL passed = (!lostConnection && soakFrames > 0u && peakRSSMB <= 35.0 && leakMB <= 5.0);
    return passed ? 0 : 1;
}

+ (int)runLiveBeamBenchWithEndpoint:(NSString *)hostPort
                            seconds:(NSInteger)seconds {
    if (seconds < 1) seconds = 20;
    if (seconds > 3600) seconds = 3600;

    char hostBuf[K93_DESK_HOST_ADDR_MAX];
    uint16_t port = K93_DESK_PORT_BEAM;
    if (hostPort.length == 0 ||
        k93_desk_sanitize_host_endpoint(hostPort.UTF8String, hostBuf, sizeof(hostBuf), &port) != 0) {
        fprintf(stderr, "LIVE_BEAM_BENCH_ERROR: invalid host:port endpoint\n");
        printf("LIVE_BEAM_BENCH frames=0 fps=0.0 rtt_ms=0.0 mbps=0.00 start_rss_mb=0.00 end_rss_mb=0.00 peak_rss_mb=0.00 leak_mb=0.00\n");
        fflush(stdout);
        return 1;
    }

    K93MemoryCoordinator *mc = [K93MemoryCoordinator sharedCoordinator];
    mc.rssBudgetBytes = 35u * 1024u * 1024u;
    [mc resetPeakRSS];
    (void)[K93DeskTelemetry sharedTelemetry];

    K93DeskHostProfile profile;
    k93_desk_host_profile_init_preset(&profile, K93_DESK_PRESET_K93BEAM_LAN);
    snprintf(profile.name, sizeof(profile.name), "LiveBeamBench");
    snprintf(profile.address, sizeof(profile.address), "%s", hostBuf);
    profile.port = port;
    char tlsBuf[8];
    k93_desk_st_copy_env_trim_crlf(getenv("K93_TEST_TLS"), tlsBuf, sizeof(tlsBuf));
    profile.tls_enabled = (strcmp(tlsBuf, "1") == 0) ? true : false;
    profile.tls_allow_tofu = true;
    profile.audio_enabled = false;

    const char *envToken = getenv("K93_TEST_TOKEN");
    k93_desk_st_copy_env_trim_crlf(envToken, profile.credential_key, sizeof(profile.credential_key));
    (void)unsetenv("K93_TEST_TOKEN");

    CFRunLoopTimerRef keepAliveTimer = k93_desk_st_attach_main_runloop_keepalive();

    K93H264Decoder *decoder = [[K93H264Decoder alloc] initWithMode:K93H264DecoderModePixelBuffer];
    decoder.onDecodedPixelBuffer = ^(CVPixelBufferRef pixelBuffer, uint64_t ptsUs) {
        (void)pixelBuffer;
        (void)ptsUs;
    };

    K93GLESFramebufferView *fbView = [[K93GLESFramebufferView alloc] initWithFrame:CGRectMake(0.0f, 0.0f, 1024.0f, 768.0f)];
    K93GLESContext *standaloneCtx = nil;
    K93GLESFramebufferRenderer *renderer = fbView.renderer;
    if (fbView.glesContext) {
        [fbView.glesContext resizeFromLayerIfNeeded];
    }
    if (!renderer) {
        standaloneCtx = [[K93GLESContext alloc] initStandalone];
        if (standaloneCtx) {
            renderer = [[K93GLESFramebufferRenderer alloc] initWithGLESContext:standaloneCtx];
        }
    }

    K93BeamBackend *backend = [[K93BeamBackend alloc] init];
    K93DeskBenchObserver *obs = [[K93DeskBenchObserver alloc] init];
    backend.delegate = obs;
    [backend attachVideoDecoder:decoder framebufferRenderer:renderer audioEngine:nil];

    NSError *connErr = nil;
    BOOL started = [backend connectToHost:&profile error:&connErr];
    k93_desk_st_secure_zero(&profile, sizeof(profile));

    if (!started) {
        fprintf(stderr, "LIVE_BEAM_BENCH_ERROR: connect start failed (%s)\n",
                connErr ? connErr.localizedDescription.UTF8String : "unknown");
        [backend disconnect];
        [backend attachVideoDecoder:nil framebufferRenderer:nil audioEngine:nil];
        backend.delegate = nil;
        [decoder invalidate];
        if (standaloneCtx) {
            [renderer invalidateGLResources];
            [standaloneCtx invalidate];
        } else {
            [fbView.renderer invalidateGLResources];
            [fbView.glesContext invalidate];
        }
        k93_desk_st_detach_main_runloop_keepalive(keepAliveTimer);
        printf("LIVE_BEAM_BENCH frames=0 fps=0.0 rtt_ms=0.0 mbps=0.00 start_rss_mb=0.00 end_rss_mb=0.00 peak_rss_mb=0.00 leak_mb=0.00\n");
        fflush(stdout);
        return 1;
    }

    CFAbsoluteTime connectDeadline = CFAbsoluteTimeGetCurrent() + 12.0;
    while (CFAbsoluteTimeGetCurrent() < connectDeadline) {
        @autoreleasepool {
            k93_desk_st_pump_main_runloop(0.015);
            if (obs.streaming) {
                break;
            }
            if (obs.hadError || backend.connectionState == K93_DESK_STATE_ERROR) {
                break;
            }
        }
    }

    if (!obs.streaming) {
        NSString *errMsg = obs.errorMessage ?: @"Connection timed out before STREAMING";
        fprintf(stderr, "LIVE_BEAM_BENCH_ERROR: %s (code=%ld)\n",
                errMsg.UTF8String, (long)obs.errorCode);
        [backend disconnect];
        [backend attachVideoDecoder:nil framebufferRenderer:nil audioEngine:nil];
        backend.delegate = nil;
        [decoder invalidate];
        if (standaloneCtx) {
            [renderer invalidateGLResources];
            [standaloneCtx invalidate];
        } else {
            [fbView.renderer invalidateGLResources];
            [fbView.glesContext invalidate];
        }
        k93_desk_st_detach_main_runloop_keepalive(keepAliveTimer);
        double curMB = (double)[mc currentRSSBytes] / (1024.0 * 1024.0);
        printf("LIVE_BEAM_BENCH frames=0 fps=0.0 rtt_ms=0.0 mbps=0.00 start_rss_mb=%.2f end_rss_mb=%.2f peak_rss_mb=%.2f leak_mb=0.00\n",
               curMB, curMB, curMB);
        fflush(stdout);
        return 1;
    }

    /* Warmup: let VideoToolbox H.264 decoder + GLES texture initialize cleanly */
    CFAbsoluteTime warmupStart = CFAbsoluteTimeGetCurrent();
    CFAbsoluteTime warmupDeadline = warmupStart + 4.0;
    while (CFAbsoluteTimeGetCurrent() < warmupDeadline) {
        @autoreleasepool {
            k93_desk_st_pump_main_runloop(0.015);
            if (obs.hadError ||
                backend.connectionState == K93_DESK_STATE_ERROR ||
                backend.connectionState == K93_DESK_STATE_DISCONNECTED) {
                break;
            }
            K93DeskSessionStats wst = [backend currentStats];
            CFAbsoluteTime now = CFAbsoluteTimeGetCurrent();
            if (wst.frames_received >= 2u ||
                ((wst.frames_received + wst.dirty_rects_received) >= 1u && (now - warmupStart) >= 0.70)) {
                break;
            }
        }
    }
    for (int i = 0; i < 4; i++) {
        @autoreleasepool {
            k93_desk_st_pump_main_runloop(0.015);
        }
    }

    K93DeskSessionStats baseStats = [backend currentStats];
    uint64_t baseVideoFrames = baseStats.frames_received;
    uint64_t baseStillTiles = baseStats.dirty_rects_received;
    uint64_t baseBytes = baseStats.bytes_received;
    double startRSSMB = (double)[mc currentRSSBytes] / (1024.0 * 1024.0);
    double peakRSSMB = startRSSMB;
    double rttSum = 0.0;
    uint64_t rttSamples = 0u;
    double lastNonZeroRtt = (baseStats.rtt_ms > 0.0f && isfinite((double)baseStats.rtt_ms))
                                ? (double)baseStats.rtt_ms : 0.0;

    printf("LIVE_BEAM_BENCH_START fb=%ux%u fps=%u seconds=%ld warm_rss_mb=%.2f\n",
           (unsigned)backend.negotiatedWidth,
           (unsigned)backend.negotiatedHeight,
           (unsigned)backend.negotiatedFPS,
           (long)seconds,
           startRSSMB);
    fflush(stdout);

    CFAbsoluteTime soakStart = CFAbsoluteTimeGetCurrent();
    CFAbsoluteTime soakEnd = soakStart + (CFAbsoluteTime)seconds;
    CFAbsoluteTime lastFrameTime = soakStart;
    CFAbsoluteTime lastKeyframeReqTime = soakStart;
    CFAbsoluteTime lastRssSampleTime = soakStart;
    uint64_t prevTotal = baseVideoFrames + baseStillTiles;
    BOOL lostConnection = NO;

    while (CFAbsoluteTimeGetCurrent() < soakEnd) {
        @autoreleasepool {
            k93_desk_st_pump_main_runloop(0.010);
            CFAbsoluteTime now = CFAbsoluteTimeGetCurrent();

            if (obs.hadError ||
                backend.connectionState == K93_DESK_STATE_ERROR ||
                backend.connectionState == K93_DESK_STATE_DISCONNECTED) {
                lostConnection = YES;
                break;
            }

            K93DeskSessionStats st = [backend currentStats];
            uint64_t curTotal = st.frames_received + st.dirty_rects_received;
            if (curTotal > prevTotal) {
                prevTotal = curTotal;
                lastFrameTime = now;
                if (st.rtt_ms > 0.0f && isfinite((double)st.rtt_ms)) {
                    rttSum += (double)st.rtt_ms;
                    rttSamples++;
                    lastNonZeroRtt = (double)st.rtt_ms;
                }
            }

            if ((now - lastFrameTime) >= 0.50 && (now - lastKeyframeReqTime) >= 0.50) {
                [backend requestKeyframe];
                lastKeyframeReqTime = now;
            }

            if ((now - lastRssSampleTime) >= 0.10) {
                double curMB = (double)[mc currentRSSBytes] / (1024.0 * 1024.0);
                if (curMB > peakRSSMB) {
                    peakRSSMB = curMB;
                }
                lastRssSampleTime = now;
            }
        }
    }

    CFAbsoluteTime soakActualEnd = CFAbsoluteTimeGetCurrent();
    for (int i = 0; i < 4; i++) {
        @autoreleasepool {
            k93_desk_st_pump_main_runloop(0.015);
        }
    }

    K93DeskSessionStats endStats = [backend currentStats];
    double endRSSMB = (double)[mc currentRSSBytes] / (1024.0 * 1024.0);
    if (endRSSMB > peakRSSMB) {
        peakRSSMB = endRSSMB;
    }
    double leakMB = (endRSSMB > startRSSMB) ? (endRSSMB - startRSSMB) : 0.0;

    double elapsed = soakActualEnd - soakStart;
    if (elapsed < 0.001) {
        elapsed = 0.001;
    }
    uint64_t videoDelta = (endStats.frames_received >= baseVideoFrames)
                              ? (endStats.frames_received - baseVideoFrames)
                              : endStats.frames_received;
    uint64_t tileDelta = (endStats.dirty_rects_received >= baseStillTiles)
                             ? (endStats.dirty_rects_received - baseStillTiles)
                             : endStats.dirty_rects_received;
    uint64_t soakFrames = (videoDelta > 0u) ? videoDelta : tileDelta;
    uint64_t soakBytes = (endStats.bytes_received >= baseBytes)
                             ? (endStats.bytes_received - baseBytes)
                             : endStats.bytes_received;
    double fps = (double)soakFrames / elapsed;
    double mbps = ((double)soakBytes * 8.0) / (elapsed * 1000000.0);
    double rttMs = (rttSamples > 0u)
                       ? (rttSum / (double)rttSamples)
                       : ((endStats.rtt_ms > 0.0f && isfinite((double)endStats.rtt_ms))
                              ? (double)endStats.rtt_ms : lastNonZeroRtt);

    [backend disconnect];
    [backend attachVideoDecoder:nil framebufferRenderer:nil audioEngine:nil];
    backend.delegate = nil;
    [[K93DeskTelemetry sharedTelemetry] flush];
    [decoder flush];
    [decoder invalidate];
    if (standaloneCtx) {
        [renderer invalidateGLResources];
        [standaloneCtx invalidate];
    } else {
        [fbView.renderer invalidateGLResources];
        [fbView.glesContext invalidate];
    }
    k93_desk_st_detach_main_runloop_keepalive(keepAliveTimer);

    printf("LIVE_BEAM_BENCH frames=%llu fps=%.1f rtt_ms=%.1f mbps=%.2f start_rss_mb=%.2f end_rss_mb=%.2f peak_rss_mb=%.2f leak_mb=%.2f\n",
           (unsigned long long)soakFrames,
           fps,
           rttMs,
           mbps,
           startRSSMB,
           endRSSMB,
           peakRSSMB,
           leakMB);
    fflush(stdout);

    BOOL passed = (!lostConnection && soakFrames > 0u && peakRSSMB <= 35.0 && leakMB <= 5.0);
    return passed ? 0 : 1;
}

@end
