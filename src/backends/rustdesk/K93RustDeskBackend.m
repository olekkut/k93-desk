/*
 * K93RustDeskBackend.m
 * K93Desk v1.2.0 - Objective-C ARC RustDesk / SubnetDesk H.264 Backend (<K93DeskBackend>)
 *
 * Threading & Jetsam safety:
 * - All blocking TCP/UDP/Protobuf/crypto I/O runs strictly on one serial GCD
 *   worker queue (_ioQueue) with per-iteration @autoreleasepool hygiene, woken
 *   immediately via a non-blocking self-pipe.
 * - Incoming H.264 frames (VideoFrame.h264s = 10) feed directly into the shared
 *   K93H264Decoder (hardware Apple A5 VideoToolbox / AVSampleBufferDisplayLayer).
 * - 60 Hz pointer-move coalescing with immediate flush before clicks/wheels/keys.
 * - Non-H.264 codecs (VP9, AV1, H.265, VP8, RGB, YUV) are rejected in C99 core
 *   so the Cortex-A9 never attempts software video decode.
 * - -disconnect interrupts sockets, joins _ioQueue synchronously, scrubs keys,
 *   flushes K93H264Decoder, and releases all heap allocations.
 */

#import "backends/rustdesk/K93RustDeskBackend.h"
#import "backends/rustdesk/K93RustDeskCore.h"
#import "core/K93DeskTelemetry.h"
#import <K93ApplianceKit.h>
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/time.h>
#include <unistd.h>

#define K93_RD_INPUT_QUEUE_CAP   128u
#define K93_RD_CONNECT_TIMEOUT_MS 5000u
#define K93_RD_POLL_SLICE_MS     8u
#define K93_RD_PTR_COALESCE_US   16000ULL

static uint64_t k93RDBackendNowUs(void) {
    struct timeval tv;
    if (gettimeofday(&tv, NULL) != 0) {
        return 0u;
    }
    return (uint64_t)tv.tv_sec * 1000000u + (uint64_t)tv.tv_usec;
}

@interface K93RustDeskBackend () {
    NSLock *_lock;
    dispatch_queue_t _ioQueue;
    K93RDClient *_client;
    int _wakePipe[2];
    K93DeskConnectionState _state;
    BOOL _stopRequested;
    uint64_t _sessionGen;
    BOOL _isWiredUSB;
    BOOL _hadPassword;
    float _lastDecodeMs;
    uint64_t _framesDecoded;
    uint64_t _decodeErrors;
    uint64_t _connectStartUs;
    BOOL _firstFrameLogged;
    K93RDCipherMode _cipherMode;
    K93DeskSessionStats _cachedStats;

    /* Outbound commands + 60 Hz pointer-move coalescer (drained exclusively on _ioQueue) */
    K93DeskInputEvent _inputRing[K93_RD_INPUT_QUEUE_CAP];
    uint32_t _inputHead;
    uint32_t _inputCount;
    BOOL _hasPendingPointer;
    K93DeskInputEvent _pendingPointer;
    uint64_t _lastPointerEnqUs;
    BOOL _pendingKeyframe;

    __weak K93H264Decoder *_videoDecoder;
    __weak K93GLESFramebufferRenderer *_fbRenderer;
    __weak K93AudioEngine *_audioEngine;
}
- (void)handleCoreVideoFrame:(const K93DeskVideoFrame *)frame;
- (void)handleCorePeerInfo:(const K93RDPeerInfo *)info;
- (void)handleCoreClipboard:(const char *)utf8Text length:(size_t)len;
- (void)handleCoreCodecRejected:(uint32_t)rejectedField;
@end

static void k93RDCoreVideoCB(const K93DeskVideoFrame *frame, void *userCtx) {
    K93RustDeskBackend *backend = (__bridge K93RustDeskBackend *)userCtx;
    if (backend && frame) {
        [backend handleCoreVideoFrame:frame];
    }
}

static void k93RDCorePeerInfoCB(const K93RDPeerInfo *info, void *userCtx) {
    K93RustDeskBackend *backend = (__bridge K93RustDeskBackend *)userCtx;
    if (backend && info) {
        [backend handleCorePeerInfo:info];
    }
}

static void k93RDCoreClipboardCB(const char *utf8Text, size_t len, void *userCtx) {
    K93RustDeskBackend *backend = (__bridge K93RustDeskBackend *)userCtx;
    if (backend && utf8Text) {
        [backend handleCoreClipboard:utf8Text length:len];
    }
}

static void k93RDCoreCodecRejectedCB(uint32_t rejectedField, void *userCtx) {
    K93RustDeskBackend *backend = (__bridge K93RustDeskBackend *)userCtx;
    if (backend) {
        [backend handleCoreCodecRejected:rejectedField];
    }
}

static void k93_rd_backend_secure_zero(void *ptr, size_t len) {
    if (!ptr || len == 0u) {
        return;
    }
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len-- > 0u) {
        *p++ = 0u;
    }
}

static const void *kK93RDIoQueueKey = &kK93RDIoQueueKey;

@implementation K93RustDeskBackend

@synthesize delegate = _delegate;

- (instancetype)init {
    self = [super init];
    if (self) {
        _lock = [[NSLock alloc] init];
        _ioQueue = dispatch_queue_create("org.olekkut.k93desk.rustdesk.io", DISPATCH_QUEUE_SERIAL);
        dispatch_queue_set_specific(_ioQueue, kK93RDIoQueueKey, (void *)kK93RDIoQueueKey, NULL);
        _client = NULL;
        _wakePipe[0] = -1;
        _wakePipe[1] = -1;
        _state = K93_DESK_STATE_DISCONNECTED;
        _stopRequested = NO;
        _sessionGen = 0u;
        memset(&_cachedStats, 0, sizeof(_cachedStats));
        _cachedStats.protocol = K93_DESK_PROTO_RUSTDESK;
        _cachedStats.state = K93_DESK_STATE_DISCONNECTED;
        _cachedStats.using_h264 = true;
        snprintf(_cachedStats.mode_name, sizeof(_cachedStats.mode_name), "RustDesk H.264");
        snprintf(_cachedStats.status_message, sizeof(_cachedStats.status_message), "Disconnected");
    }
    return self;
}

- (void)dealloc {
    [self disconnectFromDealloc:YES];
}

#pragma mark - Self-Pipe Wake Helpers

- (void)openWakePipe {
    if (_wakePipe[0] >= 0) {
        return;
    }
    if (pipe(_wakePipe) == 0) {
        for (int i = 0; i < 2; i++) {
            int fl = fcntl(_wakePipe[i], F_GETFL, 0);
            if (fl >= 0) {
                (void)fcntl(_wakePipe[i], F_SETFL, fl | O_NONBLOCK);
            }
            int fdfl = fcntl(_wakePipe[i], F_GETFD, 0);
            if (fdfl >= 0) {
                (void)fcntl(_wakePipe[i], F_SETFD, fdfl | FD_CLOEXEC);
            }
        }
    } else {
        _wakePipe[0] = -1;
        _wakePipe[1] = -1;
    }
}

- (void)closeWakePipe {
    if (_wakePipe[0] >= 0) {
        close(_wakePipe[0]);
        _wakePipe[0] = -1;
    }
    if (_wakePipe[1] >= 0) {
        close(_wakePipe[1]);
        _wakePipe[1] = -1;
    }
}

- (void)signalWakePipeLocked {
    if (_wakePipe[1] >= 0) {
        uint8_t b = 1u;
        ssize_t ignored = write(_wakePipe[1], &b, 1u);
        (void)ignored;
    }
}

- (void)drainWakePipe {
    int rfd = -1;
    [_lock lock];
    rfd = _wakePipe[0];
    [_lock unlock];
    if (rfd < 0) {
        return;
    }
    uint8_t buf[32];
    while (read(rfd, buf, sizeof(buf)) > 0) {
    }
}

#pragma mark - K93DeskBackend Properties

- (K93DeskProtocolKind)protocolKind {
    return K93_DESK_PROTO_RUSTDESK;
}

- (NSString *)pluginIdentifier {
    return [NSString stringWithUTF8String:k93_desk_protocol_id(K93_DESK_PROTO_RUSTDESK)];
}

- (NSString *)displayName {
    return @"RustDesk (H.264)";
}

- (K93DeskConnectionState)connectionState {
    [_lock lock];
    K93DeskConnectionState s = _state;
    [_lock unlock];
    return s;
}

- (BOOL)isStill444Active {
    return NO;
}

#pragma mark - Pipeline Attachment

- (void)attachVideoDecoder:(nullable K93H264Decoder *)videoDecoder
       framebufferRenderer:(nullable K93GLESFramebufferRenderer *)framebufferRenderer
               audioEngine:(nullable K93AudioEngine *)audioEngine {
    [_lock lock];
    _videoDecoder = videoDecoder;
    _fbRenderer = framebufferRenderer;
    _audioEngine = audioEngine;
    [_lock unlock];
}

#pragma mark - Helpers

- (NSError *)makeErrorWithCode:(K93DeskErrorCode)code message:(NSString *)message {
    return [NSError errorWithDomain:K93DeskErrorDomain
                               code:code
                           userInfo:@{
                               NSLocalizedDescriptionKey: message ? message : @"RustDesk error"
                           }];
}

- (void)transitionState:(K93DeskConnectionState)newState message:(nullable NSString *)message {
    [_lock lock];
    if (_stopRequested && newState != K93_DESK_STATE_DISCONNECTED) {
        [_lock unlock];
        return;
    }
    _state = newState;
    _cachedStats.state = newState;
    if (message) {
        snprintf(_cachedStats.status_message,
                 sizeof(_cachedStats.status_message),
                 "%s",
                 [message UTF8String]);
    }
    id<K93DeskBackendDelegate> del = _delegate;
    [_lock unlock];

    if (del && [del respondsToSelector:@selector(deskBackend:didChangeState:message:)]) {
        [del deskBackend:self didChangeState:newState message:message];
    }
}

- (void)emitErrorCode:(K93DeskErrorCode)code message:(NSString *)message {
    NSString *msg = (message.length > 0) ? message : @"RustDesk error";
    [_lock lock];
    BOOL stopping = _stopRequested;
    if (!stopping) {
        _state = K93_DESK_STATE_ERROR;
        _cachedStats.state = K93_DESK_STATE_ERROR;
        snprintf(_cachedStats.status_message,
                 sizeof(_cachedStats.status_message),
                 "%s",
                 msg.UTF8String ? msg.UTF8String : "Error");
    }
    [_lock unlock];
    if (stopping) {
        return;
    }

    NSError *err = [self makeErrorWithCode:code message:msg];
    id<K93DeskBackendDelegate> del = self.delegate;
    if (del && [del respondsToSelector:@selector(deskBackend:didEncounterError:)]) {
        [del deskBackend:self didEncounterError:err];
    }
    /* Re-read delegate: K93DeskSessionManager detaches after emitting ERROR + exact NSError. */
    id<K93DeskBackendDelegate> delAfter = self.delegate;
    if (delAfter && [delAfter respondsToSelector:@selector(deskBackend:didChangeState:message:)]) {
        [delAfter deskBackend:self didChangeState:K93_DESK_STATE_ERROR message:msg];
    }
}

#pragma mark - Core Callbacks (Invoked on _ioQueue)

- (void)handleCoreVideoFrame:(const K93DeskVideoFrame *)frame {
    if (!frame || !frame->data || frame->length == 0u) {
        return;
    }

    BOOL emitFirstFrame = NO;
    double firstFrameMs = 0.0;
    [_lock lock];
    BOOL stop = _stopRequested;
    K93H264Decoder *decoder = _videoDecoder;
    id<K93DeskBackendDelegate> del = _delegate;
    if (!stop && !_firstFrameLogged) {
        _firstFrameLogged = YES;
        emitFirstFrame = YES;
        uint64_t ffNow = k93RDBackendNowUs();
        if (_connectStartUs > 0u && ffNow >= _connectStartUs) {
            firstFrameMs = (double)(ffNow - _connectStartUs) / 1000.0;
        }
    }
    [_lock unlock];

    if (stop) {
        return;
    }
    if (emitFirstFrame) {
        [[K93DeskTelemetry sharedTelemetry] recordStage:K93_DESK_STAGE_FIRST_FRAME
                                               protocol:K93_DESK_PROTO_RUSTDESK
                                             durationMs:firstFrameMs
                                                success:YES
                                                 detail:@"h264s"];
    }

    if (decoder != nil) {
        uint64_t t0 = k93RDBackendNowUs();
        NSData *frameData = [NSData dataWithBytesNoCopy:(void *)frame->data
                                                 length:frame->length
                                           freeWhenDone:NO];
        NSError *decErr = nil;
        BOOL ok = NO;
        if (frame->format == K93_DESK_VIDEO_H264_ANNEXB) {
            ok = [decoder decodeAnnexBFrame:frameData ptsUs:frame->pts_us error:&decErr];
        } else {
            ok = [decoder decodeAVCCFrame:frameData
                                    ptsUs:frame->pts_us
                               isKeyframe:frame->is_keyframe ? YES : NO
                                    error:&decErr];
        }
        uint64_t t1 = k93RDBackendNowUs();
        float ms = (t1 >= t0) ? (float)((double)(t1 - t0) / 1000.0) : 0.0f;

        [_lock lock];
        _lastDecodeMs = (_lastDecodeMs <= 0.0f)
            ? ms
            : (_lastDecodeMs * 0.75f + ms * 0.25f);
        if (ok) {
            _framesDecoded++;
        } else {
            _decodeErrors++;
            _pendingKeyframe = YES;
        }
        [_lock unlock];
    }

    if (del && [del respondsToSelector:@selector(deskBackend:didReceiveVideoFrame:)]) {
        [del deskBackend:self didReceiveVideoFrame:frame];
    }
}

- (void)handleCorePeerInfo:(const K93RDPeerInfo *)info {
    if (!info) {
        return;
    }
    [_lock lock];
    if (info->width > 0u && info->height > 0u) {
        _cachedStats.video_width = info->width;
        _cachedStats.video_height = info->height;
    }
    [_lock unlock];
}

- (void)handleCoreClipboard:(const char *)utf8Text length:(size_t)len {
    if (!utf8Text || len == 0u) {
        return;
    }
    NSString *str = [[NSString alloc] initWithBytes:utf8Text
                                             length:len
                                           encoding:NSUTF8StringEncoding];
    if (!str) {
        return;
    }
    id<K93DeskBackendDelegate> del = self.delegate;
    if (del && [del respondsToSelector:@selector(deskBackend:didReceiveClipboardText:)]) {
        [del deskBackend:self didReceiveClipboardText:str];
    }
}

- (void)handleCoreCodecRejected:(uint32_t)rejectedField {
    NSString *codecName = @"non-H.264";
    switch (rejectedField) {
        case K93_RD_VF_VP9:
        case K93_RD_VF_VP9S:  codecName = @"VP9"; break;
        case K93_RD_VF_H265S: codecName = @"H.265/HEVC"; break;
        case K93_RD_VF_AV1S:  codecName = @"AV1"; break;
        case K93_RD_VF_VP8S:  codecName = @"VP8"; break;
        case K93_RD_VF_RGB:   codecName = @"Raw RGB"; break;
        case K93_RD_VF_YUV:   codecName = @"Raw YUV"; break;
        default: break;
    }
    NSString *msg = [NSString stringWithFormat:
        @"Rejected %@ video frame (iPad 2 Apple A5 requires H.264 only). Enable H.264 on host.",
        codecName];
    [[K93DeskTelemetry sharedTelemetry] recordErrorForProtocol:K93_DESK_PROTO_RUSTDESK
                                                     errorCode:K93DeskErrorUnsupportedProtocol
                                                       osErrno:0
                                                         stage:@"codec_filter"
                                                  serverReason:codecName
                                                       message:msg];
    [self emitErrorCode:K93DeskErrorUnsupportedProtocol message:msg];
}

#pragma mark - Connect & Worker Loop

- (BOOL)connectToHost:(const K93DeskHostProfile *)profile
                error:(NSError * _Nullable * _Nullable)error {
    if (!profile) {
        if (error) {
            *error = [self makeErrorWithCode:K93DeskErrorInvalidProfile
                                     message:@"RustDesk host profile is nil."];
        }
        return NO;
    }

    const char *addr = k93_desk_effective_host_address(profile);
    uint16_t port = k93_desk_effective_host_port(profile);
    if (!addr || addr[0] == '\0') {
        if (error) {
            *error = [self makeErrorWithCode:K93DeskErrorInvalidProfile
                                     message:@"RustDesk peer ID or IP address is missing."];
        }
        return NO;
    }

    [self disconnect];

    K93RDConfig cfg;
    k93_rd_config_init(&cfg);
    snprintf(cfg.username, sizeof(cfg.username), "%s", profile->username);
    snprintf(cfg.password, sizeof(cfg.password), "%s", profile->credential_key);
    snprintf(cfg.licence_key, sizeof(cfg.licence_key), "%s", profile->domain);
    cfg.disable_audio = !profile->audio_enabled;
    cfg.cipher_mode = profile->tls_enabled ? K93_RD_CIPHER_CHACHA20_POLY1305 : K93_RD_CIPHER_NONE;
    cfg.timeout_ms = K93_RD_CONNECT_TIMEOUT_MS;
    BOOL hasPassword = (profile->credential_key[0] != '\0');

    if (profile->preset == K93_DESK_PRESET_RUSTDESK_OSS && profile->relay_host[0] != '\0') {
        cfg.mode = K93_RD_MODE_RENDEZVOUS_TCP;
        snprintf(cfg.peer_id, sizeof(cfg.peer_id), "%s", addr);
        snprintf(cfg.rendezvous_host, sizeof(cfg.rendezvous_host), "%s", profile->relay_host);
        cfg.rendezvous_port = (profile->relay_port != 0u) ? profile->relay_port : K93_RD_PORT_HBBS_TCP;
        snprintf(cfg.relay_host, sizeof(cfg.relay_host), "%s", profile->relay_host);
        cfg.relay_port = K93_RD_PORT_HBBR_RELAY;
    } else {
        /* SubnetDesk / direct LAN IP TCP 21118 mode */
        cfg.mode = K93_RD_MODE_DIRECT_LAN;
        snprintf(cfg.host, sizeof(cfg.host), "%s", addr);
        cfg.port = (port != 0u) ? port : K93_RD_PORT_DIRECT_TCP;
    }

    cfg.callbacks.on_video_frame = k93RDCoreVideoCB;
    cfg.callbacks.on_peer_info = k93RDCorePeerInfoCB;
    cfg.callbacks.on_clipboard = k93RDCoreClipboardCB;
    cfg.callbacks.on_codec_rejected = k93RDCoreCodecRejectedCB;
    cfg.callbacks.user_ctx = (__bridge void *)self;

    NSString *connectMsg = (cfg.mode == K93_RD_MODE_RENDEZVOUS_TCP)
        ? [NSString stringWithFormat:@"Contacting RustDesk hbbs %s:%u...",
           cfg.rendezvous_host, (unsigned)cfg.rendezvous_port]
        : [NSString stringWithFormat:@"Connecting TCP to RustDesk %s:%u...",
           cfg.host, (unsigned)cfg.port];

    if (profile->credential_key[0] != '\0') {
        NSString *cred = [NSString stringWithUTF8String:profile->credential_key];
        if (cred.length >= 3u) {
            [[K93DeskTelemetry sharedTelemetry] registerEphemeralSecret:cred];
        }
    }
    K93RDCipherMode cipherCopy = cfg.cipher_mode;
    NSString *telHost = (cfg.mode == K93_RD_MODE_RENDEZVOUS_TCP)
        ? [NSString stringWithUTF8String:cfg.rendezvous_host]
        : [NSString stringWithUTF8String:cfg.host];
    uint16_t telPort = (cfg.mode == K93_RD_MODE_RENDEZVOUS_TCP) ? cfg.rendezvous_port : cfg.port;

    K93RDClient *client = k93_rd_client_create(&cfg);
    k93_rd_backend_secure_zero(&cfg, sizeof(cfg));
    if (!client) {
        if (error) {
            *error = [self makeErrorWithCode:K93DeskErrorOutOfMemory
                                     message:@"Failed to allocate RustDesk client context."];
        }
        return NO;
    }

    [_lock lock];
    [self openWakePipe];
    k93_rd_set_wake_fd(client, _wakePipe[0]);
    _client = client;
    _stopRequested = NO;
    _isWiredUSB = profile->wired_usb_loopback ? YES : NO;
    _hadPassword = hasPassword;
    _lastDecodeMs = 0.0f;
    _framesDecoded = 0u;
    _decodeErrors = 0u;
    _connectStartUs = k93RDBackendNowUs();
    _firstFrameLogged = NO;
    _cipherMode = cipherCopy;
    _inputHead = 0u;
    _inputCount = 0u;
    _hasPendingPointer = NO;
    _lastPointerEnqUs = 0u;
    memset(&_pendingPointer, 0, sizeof(_pendingPointer));
    _pendingKeyframe = NO;
    _sessionGen++;
    uint64_t myGen = _sessionGen;
    _state = K93_DESK_STATE_CONNECTING;
    [_lock unlock];

    [[K93DeskTelemetry sharedTelemetry] recordConnectAttemptForProtocol:K93_DESK_PROTO_RUSTDESK
                                                                 preset:profile->preset
                                                                   host:telHost
                                                                   port:telPort
                                                             tlsEnabled:profile->tls_enabled ? YES : NO];

    [self transitionState:K93_DESK_STATE_CONNECTING message:connectMsg];

    __weak K93RustDeskBackend *weakSelf = self;
    dispatch_async(_ioQueue, ^{
        @autoreleasepool {
            K93RustDeskBackend *strongSelf = weakSelf;
            if (!strongSelf) {
                return;
            }
            [strongSelf runWorkerForGeneration:myGen];
        }
    });
    return YES;
}

- (void)enqueueInputLocked:(const K93DeskInputEvent *)event {
    if (_inputCount >= K93_RD_INPUT_QUEUE_CAP) {
        _inputHead = (_inputHead + 1u) % K93_RD_INPUT_QUEUE_CAP;
        _inputCount--;
    }
    uint32_t tail = (_inputHead + _inputCount) % K93_RD_INPUT_QUEUE_CAP;
    _inputRing[tail] = *event;
    _inputCount++;
}

- (void)flushPendingPointerLocked:(uint64_t)nowUs {
    if (!_hasPendingPointer) {
        return;
    }
    [self enqueueInputLocked:&_pendingPointer];
    _hasPendingPointer = NO;
    _lastPointerEnqUs = nowUs;
}

- (void)flushOutboundCommandsOnIOQueue:(K93RDClient *)c {
    [self drainWakePipe];

    uint64_t nowUs = k93RDBackendNowUs();
    for (;;) {
        K93DeskInputEvent ev;
        BOOL hasEv = NO;
        BOOL doKeyframe = NO;

        [_lock lock];
        if (_hasPendingPointer &&
            (_lastPointerEnqUs == 0u || nowUs < _lastPointerEnqUs ||
             (nowUs - _lastPointerEnqUs) >= K93_RD_PTR_COALESCE_US)) {
            [self flushPendingPointerLocked:nowUs];
        }
        if (_pendingKeyframe) {
            doKeyframe = YES;
            _pendingKeyframe = NO;
        } else if (_inputCount > 0u) {
            ev = _inputRing[_inputHead];
            _inputHead = (_inputHead + 1u) % K93_RD_INPUT_QUEUE_CAP;
            _inputCount--;
            hasEv = YES;
        }
        [_lock unlock];

        if (doKeyframe) {
            (void)k93_rd_request_keyframe(c);
        } else if (hasEv) {
            (void)k93_rd_send_input_event(c, &ev);
        } else {
            break;
        }
    }
}

- (void)runWorkerForGeneration:(uint64_t)gen {
    [_lock lock];
    BOOL cancelled = (_stopRequested || _sessionGen != gen || _client == NULL);
    K93RDClient *c = _client;
    [_lock unlock];
    if (cancelled) {
        return;
    }

    uint64_t tConn0 = k93RDBackendNowUs();
    errno = 0;
    int rc = k93_rd_connect(c);
    int savedErrno = errno;
    uint64_t tConn1 = k93RDBackendNowUs();
    double connMs = (tConn1 >= tConn0) ? ((double)(tConn1 - tConn0) / 1000.0) : 0.0;
    if (rc != K93_RD_OK) {
        [_lock lock];
        BOOL stopped = (_stopRequested || _sessionGen != gen);
        BOOL hadPwd = _hadPassword;
        [_lock unlock];
        if (!stopped) {
            const char *errCStr = k93_rd_last_error(c);
            NSString *msg = (errCStr && errCStr[0] != '\0')
                                ? ([NSString stringWithUTF8String:errCStr] ?: @"RustDesk connection failed")
                                : @"RustDesk connection failed";
            K93DeskErrorCode code = K93DeskErrorConnectionFailed;
            NSString *errStage = @"connect";
            if (rc == K93_RD_ERR_AUTH) {
                errStage = @"auth";
                code = hadPwd ? K93DeskErrorAuthFailed : K93DeskErrorCredentialsRequired;
                if (!hadPwd && [msg rangeOfString:@"password" options:NSCaseInsensitiveSearch].location == NSNotFound) {
                    msg = @"RustDesk host requires a password.";
                }
            } else if (rc == K93_RD_ERR_TIMEOUT) {
                code = K93DeskErrorTimeout;
                if ([msg rangeOfString:@"timed out" options:NSCaseInsensitiveSearch].location == NSNotFound) {
                    msg = [NSString stringWithFormat:@"%@ (timed out)", msg];
                }
            } else if (rc == K93_RD_ERR_CRYPTO) {
                errStage = @"crypto";
                code = K93DeskErrorTLSFailed;
            } else if (rc == K93_RD_ERR_RENDEZVOUS) {
                errStage = @"rendezvous";
                if (savedErrno != 0 && savedErrno != EINPROGRESS) {
                    msg = [NSString stringWithFormat:@"%@: %s", msg, strerror(savedErrno)];
                }
            } else if (rc == K93_RD_ERR_RELAY) {
                errStage = @"relay";
                if (savedErrno != 0 && savedErrno != EINPROGRESS) {
                    msg = [NSString stringWithFormat:@"%@: %s", msg, strerror(savedErrno)];
                }
            } else if (rc == K93_RD_ERR_PROTOBUF || rc == K93_RD_ERR_BOUNDS) {
                errStage = @"protocol";
                code = K93DeskErrorProtocolViolation;
            } else if (rc == K93_RD_ERR_IO && savedErrno != 0 && savedErrno != EINPROGRESS) {
                msg = [NSString stringWithFormat:@"%@: %s", msg, strerror(savedErrno)];
            }
            [[K93DeskTelemetry sharedTelemetry] recordStage:K93_DESK_STAGE_HANDSHAKE
                                                   protocol:K93_DESK_PROTO_RUSTDESK
                                                 durationMs:connMs
                                                    success:NO
                                                     detail:msg];
            [[K93DeskTelemetry sharedTelemetry] recordErrorForProtocol:K93_DESK_PROTO_RUSTDESK
                                                             errorCode:code
                                                               osErrno:savedErrno
                                                                 stage:errStage
                                                          serverReason:msg
                                                               message:msg];
            [self emitErrorCode:code message:msg];
        }
        return;
    }

    [_lock lock];
    BOOL stoppedAfterConnect = (_stopRequested || _sessionGen != gen || _client != c);
    K93RDCipherMode activeCipher = _cipherMode;
    [_lock unlock];
    if (stoppedAfterConnect) {
        return;
    }

    BOOL enc = k93_rd_is_encrypted(c) ? YES : NO;
    BOOL relayed = k93_rd_is_relayed(c) ? YES : NO;
    NSString *authMethod = enc
        ? ((activeCipher == K93_RD_CIPHER_NACL_SECRETBOX) ? @"NaCl_SecretBox_SHA256" : @"ChaCha20_Poly1305_SHA256")
        : @"RustDesk_Plain_SHA256";
    [[K93DeskTelemetry sharedTelemetry] recordStage:K93_DESK_STAGE_HANDSHAKE
                                           protocol:K93_DESK_PROTO_RUSTDESK
                                         durationMs:connMs
                                            success:YES
                                             detail:(relayed ? @"hbbr_relay" : @"direct_lan")];
    [[K93DeskTelemetry sharedTelemetry] recordAuthNegotiatedForProtocol:K93_DESK_PROTO_RUSTDESK
                                                                 method:authMethod
                                                           securityCode:(int32_t)activeCipher
                                                              tlsActive:enc
                                                                 detail:(relayed ? @"relayed" : @"direct")];

    K93RDPeerInfo info;
    k93_rd_get_peer_info(c, &info);
    NSString *readyMsg = (info.hostname[0] != '\0')
                             ? [NSString stringWithFormat:@"RustDesk H.264: %s", info.hostname]
                             : @"RustDesk H.264 Streaming";
    [self transitionState:K93_DESK_STATE_STREAMING message:readyMsg];

    /* Request initial H.264 IDR keyframe & send initial RTT ping */
    (void)k93_rd_request_keyframe(c);
    (void)k93_rd_send_ping(c);

    uint64_t lastStatsUs = k93RDBackendNowUs();
    uint64_t lastPingUs = lastStatsUs;

    for (;;) {
        @autoreleasepool {
            [_lock lock];
            BOOL stop = (_stopRequested || _sessionGen != gen || _client != c);
            [_lock unlock];
            if (stop) {
                break;
            }

            [self flushOutboundCommandsOnIOQueue:c];

            errno = 0;
            int pr = k93_rd_poll_message(c, K93_RD_POLL_SLICE_MS);
            int pollErrno = errno;
            if (pr < 0 && pr != K93_RD_ERR_UNSUPPORTED_CODEC) {
                [_lock lock];
                BOOL expectedStop = (_stopRequested || _sessionGen != gen);
                [_lock unlock];
                if (!expectedStop) {
                    const char *errCStr = k93_rd_last_error(c);
                    NSString *msg = (errCStr && errCStr[0] != '\0')
                                        ? ([NSString stringWithUTF8String:errCStr] ?: @"RustDesk session closed")
                                        : @"RustDesk session closed";
                    if (pr == K93_RD_ERR_CLOSED) {
                        [self transitionState:K93_DESK_STATE_DISCONNECTED message:msg];
                    } else {
                        K93DeskErrorCode pcode = K93DeskErrorProtocolViolation;
                        if (pr == K93_RD_ERR_TIMEOUT) {
                            pcode = K93DeskErrorTimeout;
                        } else if (pr == K93_RD_ERR_CRYPTO) {
                            pcode = K93DeskErrorTLSFailed;
                        } else if (pr == K93_RD_ERR_IO) {
                            pcode = K93DeskErrorConnectionFailed;
                            if (pollErrno != 0 && pollErrno != EINPROGRESS) {
                                msg = [NSString stringWithFormat:@"%@: %s", msg, strerror(pollErrno)];
                            }
                        }
                        [[K93DeskTelemetry sharedTelemetry] recordErrorForProtocol:K93_DESK_PROTO_RUSTDESK
                                                                         errorCode:pcode
                                                                           osErrno:pollErrno
                                                                             stage:@"stream"
                                                                      serverReason:msg
                                                                           message:msg];
                        [self emitErrorCode:pcode message:msg];
                    }
                }
                break;
            }

            uint64_t now = k93RDBackendNowUs();
            if (now > lastPingUs && (now - lastPingUs) >= 2000000u) {
                lastPingUs = now;
                (void)k93_rd_send_ping(c);
            }
            if (now > lastStatsUs && (now - lastStatsUs) >= 500000u) {
                lastStatsUs = now;
                K93DeskSessionStats st;
                k93_rd_get_stats(c, &st);
                [_lock lock];
                st.decode_ms = _lastDecodeMs;
                st.frames_decoded = _framesDecoded;
                st.dropped_frames += _decodeErrors;
                st.is_wired_usb = _isWiredUSB ? true : false;
                _cachedStats = st;
                id<K93DeskBackendDelegate> del = _delegate;
                [_lock unlock];
                [[K93DeskTelemetry sharedTelemetry] recordPerfFromStats:&st
                                                               uploadMs:0.0f
                                                          still444Tiles:0u
                                                                  force:NO];
                if (del && [del respondsToSelector:@selector(deskBackend:didUpdateStats:)]) {
                    [del deskBackend:self didUpdateStats:&st];
                }
            }
        }
    }
}

#pragma mark - Synchronous Zero-Leak Disconnect

- (void)cleanupClientOnIOQueue {
    @autoreleasepool {
        K93RDClient *toFree = NULL;
        [_lock lock];
        toFree = _client;
        _client = NULL;
        _state = K93_DESK_STATE_DISCONNECTED;
        _inputHead = 0u;
        _inputCount = 0u;
        _hasPendingPointer = NO;
        _lastPointerEnqUs = 0u;
        memset(&_pendingPointer, 0, sizeof(_pendingPointer));
        _pendingKeyframe = NO;
        [self closeWakePipe];
        memset(&_cachedStats, 0, sizeof(_cachedStats));
        _cachedStats.protocol = K93_DESK_PROTO_RUSTDESK;
        _cachedStats.state = K93_DESK_STATE_DISCONNECTED;
        _cachedStats.using_h264 = true;
        snprintf(_cachedStats.mode_name, sizeof(_cachedStats.mode_name), "RustDesk H.264");
        snprintf(_cachedStats.status_message, sizeof(_cachedStats.status_message), "Disconnected");
        [_lock unlock];

        if (toFree != NULL) {
            k93_rd_client_destroy(toFree);
        }
    }
}

- (void)disconnect {
    [self disconnectFromDealloc:NO];
}

- (void)disconnectFromDealloc:(BOOL)fromDealloc {
    K93RDClient *clientToInterrupt = NULL;
    K93H264Decoder *decoder = nil;
    [_lock lock];
    _stopRequested = YES;
    _sessionGen++;
    clientToInterrupt = _client;
    decoder = _videoDecoder;
    [self signalWakePipeLocked];
    [_lock unlock];

    if (clientToInterrupt != NULL) {
        k93_rd_interrupt(clientToInterrupt);
    }

    BOOL onIOQueue = (dispatch_get_specific(kK93RDIoQueueKey) == kK93RDIoQueueKey);
    if (fromDealloc) {
        if (onIOQueue) {
            [self cleanupClientOnIOQueue];
        } else if (_ioQueue != NULL) {
            __unsafe_unretained K93RustDeskBackend *unretainedSelf = self;
            dispatch_sync(_ioQueue, ^{
                [unretainedSelf cleanupClientOnIOQueue];
            });
        }
    } else if (onIOQueue) {
        /* Defer client destroy until current _ioQueue worker frame unwinds (zero UAF). */
        dispatch_async(_ioQueue, ^{
            [self cleanupClientOnIOQueue];
        });
    } else if (_ioQueue != NULL) {
        dispatch_sync(_ioQueue, ^{
            [self cleanupClientOnIOQueue];
        });
    }

    if (decoder != nil) {
        [decoder flush];
    }
    [[K93DeskTelemetry sharedTelemetry] flush];
}

#pragma mark - Input, Keyframe, 4:4:4 Toggle & Stats

- (BOOL)sendInputEvent:(const K93DeskInputEvent *)event {
    if (!event) {
        return NO;
    }
    uint64_t nowUs = k93RDBackendNowUs();
    [_lock lock];
    if (_stopRequested || _state != K93_DESK_STATE_STREAMING || _client == NULL) {
        [_lock unlock];
        return NO;
    }
    if (event->kind == K93_DESK_INPUT_POINTER_ABS ||
        event->kind == K93_DESK_INPUT_POINTER_REL) {
        /* 60 Hz (16 ms) pointer-move coalescing so touch drags stay crisp and never queue stale packets. */
        BOOL readyNow = (!_hasPendingPointer &&
                         (_lastPointerEnqUs == 0u || nowUs < _lastPointerEnqUs ||
                          (nowUs - _lastPointerEnqUs) >= K93_RD_PTR_COALESCE_US));
        if (readyNow) {
            [self enqueueInputLocked:event];
            _lastPointerEnqUs = nowUs;
            [self signalWakePipeLocked];
        } else {
            if (_hasPendingPointer && _pendingPointer.kind != event->kind) {
                [self flushPendingPointerLocked:nowUs];
                [self signalWakePipeLocked];
            }
            if (_hasPendingPointer &&
                _pendingPointer.kind == K93_DESK_INPUT_POINTER_REL &&
                event->kind == K93_DESK_INPUT_POINTER_REL) {
                _pendingPointer.dx += event->dx;
                _pendingPointer.dy += event->dy;
                _pendingPointer.button_mask = event->button_mask;
                _pendingPointer.modifiers = event->modifiers;
            } else {
                _pendingPointer = *event;
                _hasPendingPointer = YES;
            }
        }
    } else {
        /* Flush any coalesced pointer move immediately BEFORE button/wheel/key events. */
        [self flushPendingPointerLocked:nowUs];
        [self enqueueInputLocked:event];
        [self signalWakePipeLocked];
    }
    [_lock unlock];
    return YES;
}

- (void)requestKeyframe {
    [_lock lock];
    if (!_stopRequested && _client != NULL) {
        _pendingKeyframe = YES;
        [self signalWakePipeLocked];
    }
    [_lock unlock];
    [[K93DeskTelemetry sharedTelemetry] recordKeyframeRequestForProtocol:K93_DESK_PROTO_RUSTDESK
                                                                  reason:@"manual"];
}

- (BOOL)toggleStill444Mode:(BOOL)enabled {
    (void)enabled;
    /* RustDesk is H.264 4:2:0 only on Apple A5; returning NO lets SessionManager use VNC companion. */
    return NO;
}

- (void)handleMemoryWarningTier:(NSInteger)tier {
    if (tier >= 2) {
        [_lock lock];
        K93H264Decoder *decoder = _videoDecoder;
        if (!_stopRequested && _client != NULL) {
            _pendingKeyframe = YES;
            [self signalWakePipeLocked];
        }
        [_lock unlock];
        if (decoder != nil) {
            [decoder flush];
        }
    }
}

- (K93DeskSessionStats)currentStats {
    [_lock lock];
    K93DeskSessionStats snap = _cachedStats;
    snap.state = _state;
    snap.decode_ms = _lastDecodeMs;
    snap.frames_decoded = _framesDecoded;
    snap.is_wired_usb = _isWiredUSB ? true : false;
    [_lock unlock];
    return snap;
}

@end
