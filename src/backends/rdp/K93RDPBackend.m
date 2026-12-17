#import "backends/rdp/K93RDPBackend.h"
#import "backends/rdp/K93RDPCore.h"
#import <K93ApplianceKit.h>

#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>

#define K93_RDP_INPUT_QUEUE_CAP      128u
#define K93_RDP_MAX_INFLIGHT_RECTS   4
#define K93_RDP_CONNECT_TIMEOUT_MS   8000u
#define K93_RDP_POLL_SLICE_MS        10

static const void *kK93RDPIOQueueKey = &kK93RDPIOQueueKey;

static uint64_t k93_rdp_backend_now_us(void) {
    struct timeval tv;
    if (gettimeofday(&tv, NULL) != 0) {
        return 0u;
    }
    return (uint64_t)tv.tv_sec * 1000000u + (uint64_t)tv.tv_usec;
}

@interface K93RDPBackend () {
    NSLock *_lock;
    dispatch_queue_t _ioQueue;

    K93RDPClient *_client;
    int _activeFd;
    BOOL _stopRequested;
    BOOL _sessionRunning;
    uint64_t _sessionGen;

    K93DeskConnectionState _connectionState;
    BOOL _isStill444Active;
    BOOL _usingH264;
    BOOL _preferStill444;
    BOOL _isWiredUSB;
    uint32_t _negotiatedSecurityProtocol;
    BOOL _gfxActive;
    BOOL _dispActive;

    /* Shared hardware pipeline references (weak; cleared on disconnect/detach) */
    __weak K93H264Decoder *_videoDecoder;
    __weak K93GLESFramebufferRenderer *_framebufferRenderer;
    __weak K93AudioEngine *_audioEngine;

    /* Bounded outbound input & control queue drained strictly on _ioQueue */
    K93DeskInputEvent _inputRing[K93_RDP_INPUT_QUEUE_CAP];
    uint32_t _inputHead;
    uint32_t _inputTail;
    uint32_t _inputCount;
    BOOL _pendingRefreshRect;
    BOOL _pendingResize;
    uint16_t _pendingResizeW;
    uint16_t _pendingResizeH;

    /* Bounded main-thread dirty-rect backpressure counter */
    int32_t _inflightDirtyRects;

    /* Live telemetry */
    K93DeskSessionStats _stats;
    uint64_t _fpsWindowStartUs;
    uint32_t _fpsWindowFrames;
    uint64_t _bpsWindowBytes;
    uint64_t _lastStatsEmitUs;
}

@property (nonatomic, copy) NSString *statusMessage;

- (void)handleCoreVideoFrame:(const K93DeskVideoFrame *)frame;
- (void)handleCoreDirtyRect:(const K93DeskDirtyRect *)rect;
- (void)handleCoreClipboardText:(const char *)utf8 length:(size_t)len;
- (void)handleCoreDesktopResizeWidth:(uint16_t)width height:(uint16_t)height;
- (void)handleCoreStateChange:(K93DeskConnectionState)state message:(const char *)msg;
- (int)handleCoreTLSFingerprintHex:(const char *)sha256Hex;

@end

/* =========================================================================
 * Pure-C Trampoline Callbacks (Invoked Strictly on _ioQueue)
 * ========================================================================= */

static void rdp_cb_video_frame(const K93DeskVideoFrame *frame, void *ctx) {
    K93RDPBackend *backend = (__bridge K93RDPBackend *)ctx;
    if (backend && frame) {
        [backend handleCoreVideoFrame:frame];
    }
}

static void rdp_cb_dirty_rect(const K93DeskDirtyRect *rect, void *ctx) {
    K93RDPBackend *backend = (__bridge K93RDPBackend *)ctx;
    if (backend && rect) {
        [backend handleCoreDirtyRect:rect];
    }
}

static void rdp_cb_clipboard(const char *utf8_text, size_t len, void *ctx) {
    K93RDPBackend *backend = (__bridge K93RDPBackend *)ctx;
    if (backend && utf8_text && len > 0u) {
        [backend handleCoreClipboardText:utf8_text length:len];
    }
}

static void rdp_cb_resize(uint16_t width, uint16_t height, void *ctx) {
    K93RDPBackend *backend = (__bridge K93RDPBackend *)ctx;
    if (backend) {
        [backend handleCoreDesktopResizeWidth:width height:height];
    }
}

static void rdp_cb_state(K93DeskConnectionState state, const char *message, void *ctx) {
    K93RDPBackend *backend = (__bridge K93RDPBackend *)ctx;
    if (backend) {
        [backend handleCoreStateChange:state message:message];
    }
}

static int rdp_cb_tls_fp(const uint8_t sha256[32], const char sha256_hex[65], void *ctx) {
    (void)sha256;
    K93RDPBackend *backend = (__bridge K93RDPBackend *)ctx;
    if (!backend || !sha256_hex) {
        return 0;
    }
    return [backend handleCoreTLSFingerprintHex:sha256_hex];
}

@implementation K93RDPBackend

@synthesize delegate = _delegate;

- (instancetype)init {
    self = [super init];
    if (self) {
        _lock = [[NSLock alloc] init];
        _ioQueue = dispatch_queue_create("org.olekkut.k93desk.rdp.io", DISPATCH_QUEUE_SERIAL);
        dispatch_queue_set_specific(_ioQueue, kK93RDPIOQueueKey, (void *)kK93RDPIOQueueKey, NULL);

        _client = NULL;
        _activeFd = -1;
        _stopRequested = NO;
        _sessionRunning = NO;
        _sessionGen = 0u;
        _connectionState = K93_DESK_STATE_DISCONNECTED;
        _isStill444Active = NO;
        _usingH264 = NO;
        _preferStill444 = NO;
        _isWiredUSB = NO;
        _inflightDirtyRects = 0;

        memset(&_stats, 0, sizeof(_stats));
        _stats.protocol = K93_DESK_PROTO_RDP;
        _stats.state = K93_DESK_STATE_DISCONNECTED;
        _stats.video_width = K93_DESK_DEFAULT_WIDTH;
        _stats.video_height = K93_DESK_DEFAULT_HEIGHT;
        snprintf(_stats.mode_name, sizeof(_stats.mode_name), "RDP Idle");
        snprintf(_stats.status_message, sizeof(_stats.status_message), "Disconnected");
    }
    return self;
}

- (void)dealloc {
    [self disconnect];
}

#pragma mark - K93DeskBackend Properties

- (K93DeskProtocolKind)protocolKind {
    return K93_DESK_PROTO_RDP;
}

- (NSString *)pluginIdentifier {
    return @"k93desk.proto.rdp";
}

- (NSString *)displayName {
    return @"Microsoft RDP (AVC420)";
}

- (K93DeskConnectionState)connectionState {
    [_lock lock];
    K93DeskConnectionState st = _connectionState;
    [_lock unlock];
    return st;
}

- (BOOL)isStill444Active {
    [_lock lock];
    BOOL active = _isStill444Active;
    [_lock unlock];
    return active;
}

- (uint32_t)negotiatedSecurityProtocol {
    [_lock lock];
    uint32_t v = _negotiatedSecurityProtocol;
    [_lock unlock];
    return v;
}

- (BOOL)isGFXActive {
    [_lock lock];
    BOOL v = _gfxActive;
    [_lock unlock];
    return v;
}

- (BOOL)isDISPActive {
    [_lock lock];
    BOOL v = _dispActive;
    [_lock unlock];
    return v;
}

#pragma mark - Shared Hardware Pipeline Attachment

- (void)attachVideoDecoder:(nullable K93H264Decoder *)videoDecoder
       framebufferRenderer:(nullable K93GLESFramebufferRenderer *)framebufferRenderer
               audioEngine:(nullable K93AudioEngine *)audioEngine {
    [_lock lock];
    _videoDecoder = videoDecoder;
    _framebufferRenderer = framebufferRenderer;
    _audioEngine = audioEngine;
    [_lock unlock];
}

#pragma mark - Error Helper

- (NSError *)errorWithCode:(K93DeskErrorCode)code message:(NSString *)message {
    return [NSError errorWithDomain:K93DeskErrorDomain
                               code:code
                           userInfo:@{
                               NSLocalizedDescriptionKey: message ?: @"RDP session error"
                           }];
}

- (K93DeskErrorCode)deskErrorCodeForRDPStatus:(int)rc {
    switch (rc) {
        case K93_RDP_ERR_TLS:
        case K93_RDP_ERR_TLS_PIN:
            return K93DeskErrorTLSFailed;
        case K93_RDP_ERR_AUTH:
        case K93_RDP_ERR_NEG_FAILURE:
            return K93DeskErrorAuthFailed;
        case K93_RDP_ERR_TIMEOUT:
            return K93DeskErrorTimeout;
        case K93_RDP_ERR_OOM:
            return K93DeskErrorOutOfMemory;
        case K93_RDP_ERR_PROTOCOL:
        case K93_RDP_ERR_BOUNDS:
        case K93_RDP_ERR_OVERFLOW:
        case K93_RDP_ERR_TRUNCATED:
            return K93DeskErrorProtocolViolation;
        default:
            return K93DeskErrorConnectionFailed;
    }
}

#pragma mark - Connection & Worker Loop

- (BOOL)connectToHost:(const K93DeskHostProfile *)profile
                error:(NSError * _Nullable * _Nullable)error {
    if (!profile) {
        if (error) {
            *error = [self errorWithCode:K93DeskErrorInvalidProfile
                                 message:@"RDP host profile is missing."];
        }
        return NO;
    }

    const char *addr = k93_desk_effective_host_address(profile);
    uint16_t port = k93_desk_effective_host_port(profile);
    if (!addr || addr[0] == '\0' || port == 0u) {
        if (error) {
            *error = [self errorWithCode:K93DeskErrorInvalidProfile
                                 message:@"RDP host address or port is empty."];
        }
        return NO;
    }

    /* Idempotent clean teardown of any prior session before starting a new one. */
    [self disconnect];

    K93RDPClientConfig cfg;
    k93_rdp_client_config_from_profile(&cfg, profile);
    cfg.timeout_ms = K93_RDP_CONNECT_TIMEOUT_MS;

    K93RDPClientCallbacks cbs;
    memset(&cbs, 0, sizeof(cbs));
    cbs.on_video_frame = rdp_cb_video_frame;
    cbs.on_dirty_rect = rdp_cb_dirty_rect;
    cbs.on_clipboard_text = rdp_cb_clipboard;
    cbs.on_desktop_resize = rdp_cb_resize;
    cbs.on_state_change = rdp_cb_state;
    cbs.on_tls_fingerprint = rdp_cb_tls_fp;
    cbs.user_ctx = (__bridge void *)self;

    K93RDPClient *client = k93_rdp_client_create(&cfg, &cbs);
    k93_rdp_secure_zero(&cfg, sizeof(cfg));
    if (!client) {
        if (error) {
            *error = [self errorWithCode:K93DeskErrorOutOfMemory
                                 message:@"Failed to allocate RDP client state."];
        }
        return NO;
    }

    uint64_t gen = 0u;
    [_lock lock];
    _client = client;
    _activeFd = -1;
    _stopRequested = NO;
    _sessionRunning = YES;
    _sessionGen++;
    gen = _sessionGen;
    _connectionState = K93_DESK_STATE_CONNECTING;
    _isWiredUSB = profile->wired_usb_loopback ? YES : NO;
    _preferStill444 = NO;
    _isStill444Active = NO;
    _usingH264 = NO;
    _negotiatedSecurityProtocol = 0u;
    _gfxActive = NO;
    _dispActive = NO;
    _inputHead = 0u;
    _inputTail = 0u;
    _inputCount = 0u;
    _pendingRefreshRect = NO;
    _pendingResize = NO;
    _fpsWindowStartUs = k93_rdp_backend_now_us();
    _fpsWindowFrames = 0u;
    _bpsWindowBytes = 0u;
    _lastStatsEmitUs = _fpsWindowStartUs;
    memset(&_stats, 0, sizeof(_stats));
    _stats.protocol = K93_DESK_PROTO_RDP;
    _stats.state = K93_DESK_STATE_CONNECTING;
    _stats.video_width = k93_rdp_client_width(client);
    _stats.video_height = k93_rdp_client_height(client);
    _stats.is_wired_usb = profile->wired_usb_loopback;
    snprintf(_stats.mode_name, sizeof(_stats.mode_name), "RDP Connecting");
    snprintf(_stats.status_message, sizeof(_stats.status_message), "Connecting to %s:%u...", addr, (unsigned)port);
    [_lock unlock];

    NSString *hostCopy = [NSString stringWithUTF8String:addr];
    uint16_t portCopy = port;
    NSString *connectMsg = [NSString stringWithFormat:@"Connecting TCP to %@:%u...",
                            hostCopy ? hostCopy : @"host", (unsigned)portCopy];
    [self handleCoreStateChange:K93_DESK_STATE_CONNECTING message:connectMsg.UTF8String];

    dispatch_async(_ioQueue, ^{
        @autoreleasepool {
            [self runSessionLoopWithHost:hostCopy port:portCopy generation:gen];
        }
    });

    return YES;
}

- (void)drainPendingOutboundOnIOQueue {
    K93RDPClient *client = _client;
    if (!client) {
        return;
    }

    for (;;) {
        K93DeskInputEvent ev;
        BOOL hasEvent = NO;
        BOOL doRefresh = NO;
        BOOL doResize = NO;
        uint16_t rw = 0u, rh = 0u;

        [_lock lock];
        if (_stopRequested) {
            [_lock unlock];
            return;
        }
        if (_inputCount > 0u) {
            ev = _inputRing[_inputHead];
            _inputHead = (_inputHead + 1u) % K93_RDP_INPUT_QUEUE_CAP;
            _inputCount--;
            hasEvent = YES;
        } else if (_pendingResize) {
            doResize = YES;
            rw = _pendingResizeW;
            rh = _pendingResizeH;
            _pendingResize = NO;
        } else if (_pendingRefreshRect) {
            doRefresh = YES;
            _pendingRefreshRect = NO;
        }
        [_lock unlock];

        if (hasEvent) {
            (void)k93_rdp_client_send_input(client, &ev);
            continue;
        }
        if (doResize) {
            (void)k93_rdp_client_send_display_resize(client, rw, rh);
            continue;
        }
        if (doRefresh) {
            (void)k93_rdp_client_send_refresh_rect(client);
            continue;
        }
        break;
    }
}

- (void)runSessionLoopWithHost:(NSString *)host
                          port:(uint16_t)port
                    generation:(uint64_t)gen {
    [_lock lock];
    BOOL stopped = (_stopRequested || _sessionGen != gen || _client == NULL);
    K93RDPClient *client = _client;
    [_lock unlock];
    if (stopped || !client) {
        return;
    }

    /* Step 1: Open plain TCP K93TLSStream with bounded connect timeout */
    K93TLSStreamConfig scfg;
    k93_tls_config_init(&scfg, false);
    scfg.timeout_ms = K93_RDP_CONNECT_TIMEOUT_MS;

    K93TLSStream *stream = NULL;
    errno = 0;
    int src = k93_stream_connect(host.UTF8String, port, &scfg, &stream);
    int savedErrno = errno;

    [_lock lock];
    stopped = (_stopRequested || _sessionGen != gen);
    [_lock unlock];

    if (stopped) {
        if (stream) {
            k93_stream_close(stream);
        }
        return;
    }

    if (src != K93_STREAM_OK || !stream) {
        NSString *msg = nil;
        K93DeskErrorCode code = K93DeskErrorConnectionFailed;
        if (src == K93_STREAM_ERR_RESOLVE) {
            msg = [NSString stringWithFormat:@"RDP DNS lookup failed for %@", host];
        } else if (src == K93_STREAM_ERR_TIMEOUT) {
            code = K93DeskErrorTimeout;
            msg = [NSString stringWithFormat:@"RDP TCP connect timed out (%@:%u)", host, (unsigned)port];
        } else if (savedErrno != 0 && savedErrno != EINPROGRESS) {
            msg = [NSString stringWithFormat:@"RDP TCP connect to %@:%u failed: %s",
                   host, (unsigned)port, strerror(savedErrno)];
        } else {
            msg = [NSString stringWithFormat:@"RDP TCP connection refused or unreachable (%@:%u)",
                   host, (unsigned)port];
        }
        [self handleCoreStateChange:K93_DESK_STATE_ERROR message:msg.UTF8String];
        id<K93DeskBackendDelegate> del = self.delegate;
        if (del && [del respondsToSelector:@selector(deskBackend:didEncounterError:)]) {
            [del deskBackend:self didEncounterError:[self errorWithCode:code message:msg]];
        }
        return;
    }

    /* Expose fd under lock so -disconnect can safely unblock handshake/poll via shutdown(). */
    [_lock lock];
    _activeFd = k93_stream_get_fd(stream);
    [_lock unlock];

    /* Step 2: Run full RDP handshake (X.224 -> TLS/CredSSP NLA -> MCS -> Capabilities) */
    errno = 0;
    int rc = k93_rdp_client_connect_stream(client, stream);
    savedErrno = errno;
    if (rc != K93_RDP_OK) {
        [_lock lock];
        _activeFd = -1;
        BOOL wasStopped = (_stopRequested || _sessionGen != gen);
        K93DeskConnectionState curState = _connectionState;
        [_lock unlock];

        if (!wasStopped) {
            const char *errCStr = k93_rdp_client_last_error(client);
            NSString *msg = (errCStr && errCStr[0] != '\0')
                                ? ([NSString stringWithUTF8String:errCStr] ?: @"RDP handshake failed.")
                                : @"RDP handshake failed.";
            if (rc == K93_RDP_ERR_IO && savedErrno != 0 && savedErrno != EINPROGRESS) {
                msg = [NSString stringWithFormat:@"%@: %s", msg, strerror(savedErrno)];
            }
            if (curState != K93_DESK_STATE_ERROR) {
                [self handleCoreStateChange:K93_DESK_STATE_ERROR message:msg.UTF8String];
            }
            K93DeskErrorCode code = [self deskErrorCodeForRDPStatus:rc];
            id<K93DeskBackendDelegate> del = self.delegate;
            if (del && [del respondsToSelector:@selector(deskBackend:didEncounterError:)]) {
                [del deskBackend:self didEncounterError:[self errorWithCode:code message:msg]];
            }
        }
        return;
    }

    [_lock lock];
    _negotiatedSecurityProtocol = k93_rdp_client_selected_protocol(client);
    [_lock unlock];

    /* Step 3: Main streaming loop (outbound drain + incoming PDU poll) */
    for (;;) {
        @autoreleasepool {
            [_lock lock];
            BOOL shouldStop = (_stopRequested || _sessionGen != gen);
            [_lock unlock];
            if (shouldStop) {
                break;
            }

            [self drainPendingOutboundOnIOQueue];

            errno = 0;
            int pr = k93_rdp_client_poll(client, K93_RDP_POLL_SLICE_MS);
            int pollErrno = errno;
            if (pr < 0) {
                [_lock lock];
                BOOL wasStopped = (_stopRequested || _sessionGen != gen);
                [_lock unlock];
                if (!wasStopped) {
                    if (pr == K93_RDP_ERR_CLOSED) {
                        [self handleCoreStateChange:K93_DESK_STATE_DISCONNECTED
                                            message:"Remote RDP host closed session"];
                    } else {
                        const char *errCStr = k93_rdp_client_last_error(client);
                        NSString *msg = (errCStr && errCStr[0] != '\0')
                                            ? ([NSString stringWithUTF8String:errCStr] ?: @"RDP transport error.")
                                            : @"RDP transport error.";
                        if (pr == K93_RDP_ERR_IO && pollErrno != 0 && pollErrno != EINPROGRESS) {
                            msg = [NSString stringWithFormat:@"%@: %s", msg, strerror(pollErrno)];
                        }
                        [self handleCoreStateChange:K93_DESK_STATE_ERROR message:msg.UTF8String];
                        id<K93DeskBackendDelegate> del = self.delegate;
                        if (del && [del respondsToSelector:@selector(deskBackend:didEncounterError:)]) {
                            [del deskBackend:self
                           didEncounterError:[self errorWithCode:[self deskErrorCodeForRDPStatus:pr]
                                                         message:msg]];
                        }
                    }
                }
                break;
            }

            [self refreshStatsOnIOQueue];
        }
    }

    [_lock lock];
    _activeFd = -1;
    [_lock unlock];
    k93_rdp_client_disconnect(client);
}

#pragma mark - Synchronous Zero-Leak Disconnect

- (void)disconnect {
    [_lock lock];
    _stopRequested = YES;
    _sessionGen++;
    int fdToWake = _activeFd;
    _activeFd = -1;
    _inputHead = 0u;
    _inputTail = 0u;
    _inputCount = 0u;
    _pendingRefreshRect = NO;
    _pendingResize = NO;
    [_lock unlock];

    if (fdToWake >= 0) {
        (void)shutdown(fdToWake, SHUT_RDWR);
    }

    dispatch_block_t cleanupBlock = ^{
        if (self->_client != NULL) {
            k93_rdp_client_destroy(self->_client);
            self->_client = NULL;
        }
    };

    if (dispatch_get_specific(kK93RDPIOQueueKey) == kK93RDPIOQueueKey) {
        /* Defer destroy until current _ioQueue frame unwinds (zero UAF). */
        dispatch_async(_ioQueue, cleanupBlock);
    } else if (_ioQueue != NULL) {
        dispatch_sync(_ioQueue, cleanupBlock);
    }

    K93H264Decoder *decoder = nil;
    [_lock lock];
    decoder = _videoDecoder;
    _sessionRunning = NO;
    _connectionState = K93_DESK_STATE_DISCONNECTED;
    _isStill444Active = NO;
    _usingH264 = NO;
    _gfxActive = NO;
    _dispActive = NO;
    _negotiatedSecurityProtocol = 0u;
    _stats.state = K93_DESK_STATE_DISCONNECTED;
    _stats.fps = 0.0f;
    _stats.bitrate_kbps = 0u;
    snprintf(_stats.status_message, sizeof(_stats.status_message), "Disconnected");
    [_lock unlock];

    if (decoder != nil) {
        [decoder flush];
    }
}

#pragma mark - Outbound Input, Keyframe, 4:4:4 & DISP Resize

- (BOOL)sendInputEvent:(const K93DeskInputEvent *)event {
    if (!event) {
        return NO;
    }
    BOOL queued = NO;
    [_lock lock];
    if (_sessionRunning && !_stopRequested && _connectionState == K93_DESK_STATE_STREAMING) {
        if (_inputCount < K93_RDP_INPUT_QUEUE_CAP) {
            _inputRing[_inputTail] = *event;
            _inputTail = (_inputTail + 1u) % K93_RDP_INPUT_QUEUE_CAP;
            _inputCount++;
            queued = YES;
        } else if (event->kind == K93_DESK_INPUT_POINTER_ABS ||
                   event->kind == K93_DESK_INPUT_POINTER_REL) {
            /* Coalesce latest pointer move when saturated */
            uint32_t lastIdx = (_inputTail + K93_RDP_INPUT_QUEUE_CAP - 1u) % K93_RDP_INPUT_QUEUE_CAP;
            _inputRing[lastIdx] = *event;
            queued = YES;
        }
    }
    [_lock unlock];
    return queued;
}

- (void)requestKeyframe {
    K93H264Decoder *decoder = nil;
    [_lock lock];
    if (_sessionRunning && !_stopRequested) {
        _pendingRefreshRect = YES;
    }
    decoder = _videoDecoder;
    [_lock unlock];

    if (decoder != nil) {
        [decoder flush];
    }
}

- (BOOL)toggleStill444Mode:(BOOL)enabled {
    BOOL changed = NO;
    [_lock lock];
    if (_sessionRunning && !_stopRequested) {
        _preferStill444 = enabled;
        _isStill444Active = enabled || !_usingH264;
        if (enabled) {
            _pendingRefreshRect = YES;
        }
        _stats.is_still_444 = _isStill444Active ? true : false;
        changed = YES;
    }
    [_lock unlock];

    if (changed) {
        id<K93DeskBackendDelegate> del = self.delegate;
        if (del && [del respondsToSelector:@selector(deskBackend:didChangeStill444Mode:)]) {
            [del deskBackend:self didChangeStill444Mode:self.isStill444Active];
        }
    }
    return changed;
}

- (BOOL)requestRemoteResolutionWidth:(uint16_t)width height:(uint16_t)height {
    if (width < K93_DESK_MIN_FRAME_WIDTH || height < K93_DESK_MIN_FRAME_HEIGHT ||
        width > K93_DESK_MAX_FRAME_WIDTH || height > K93_DESK_MAX_FRAME_HEIGHT) {
        return NO;
    }
    BOOL ok = NO;
    [_lock lock];
    if (_sessionRunning && !_stopRequested && _connectionState == K93_DESK_STATE_STREAMING) {
        _pendingResizeW = width;
        _pendingResizeH = height;
        _pendingResize = YES;
        ok = YES;
    }
    [_lock unlock];
    return ok;
}

- (void)handleMemoryWarningTier:(NSInteger)tier {
    K93H264Decoder *decoder = nil;
    [_lock lock];
    decoder = _videoDecoder;
    [_lock unlock];
    if (tier >= 1 && decoder != nil) {
        [decoder flush];
    }
}

- (K93DeskSessionStats)currentStats {
    [_lock lock];
    K93DeskSessionStats snap = _stats;
    [_lock unlock];
    return snap;
}

#pragma mark - Core Callback Handlers (Invoked on _ioQueue)

- (void)handleCoreVideoFrame:(const K93DeskVideoFrame *)frame {
    if (!frame || !frame->data || frame->length == 0u) {
        return;
    }

    K93H264Decoder *decoder = nil;
    BOOL preferStill = NO;
    [_lock lock];
    decoder = _videoDecoder;
    preferStill = _preferStill444;
    _usingH264 = YES;
    _isStill444Active = preferStill;
    _fpsWindowFrames++;
    _bpsWindowBytes += frame->length;
    [_lock unlock];

    /* Wire AVC420 H.264 Annex-B access unit directly into Apple A5 VideoToolbox decoder. */
    if (decoder != nil) {
        uint64_t t0 = k93_rdp_backend_now_us();
        NSData *nalData = [NSData dataWithBytesNoCopy:(void *)frame->data
                                               length:frame->length
                                         freeWhenDone:NO];
        NSError *decErr = nil;
        BOOL decoded = NO;
        if (frame->format == K93_DESK_VIDEO_H264_AVCC) {
            decoded = [decoder decodeAVCCFrame:nalData
                                         ptsUs:frame->pts_us
                                    isKeyframe:frame->is_keyframe ? YES : NO
                                         error:&decErr];
        } else {
            decoded = [decoder decodeAnnexBFrame:nalData
                                           ptsUs:frame->pts_us
                                           error:&decErr];
        }
        uint64_t t1 = k93_rdp_backend_now_us();
        float decodeMs = (t1 >= t0) ? ((float)(t1 - t0) / 1000.0f) : 0.0f;

        [_lock lock];
        _stats.decode_ms = decodeMs;
        if (decoded) {
            _stats.frames_decoded++;
        } else {
            _stats.dropped_frames++;
        }
        [_lock unlock];
    }

    id<K93DeskBackendDelegate> del = self.delegate;
    if (del && [del respondsToSelector:@selector(deskBackend:didReceiveVideoFrame:)]) {
        [del deskBackend:self didReceiveVideoFrame:frame];
    }
}

- (void)handleCoreDirtyRect:(const K93DeskDirtyRect *)rect {
    if (!rect || !rect->pixels || rect->width == 0u || rect->height == 0u || rect->data_len == 0u) {
        return;
    }

    K93GLESFramebufferRenderer *renderer = nil;
    BOOL canEnqueue = NO;
    uint64_t gen = 0u;

    [_lock lock];
    renderer = _framebufferRenderer;
    _isStill444Active = YES;
    _fpsWindowFrames++;
    _bpsWindowBytes += rect->data_len;
    gen = _sessionGen;
    if (renderer != nil && _inflightDirtyRects < K93_RDP_MAX_INFLIGHT_RECTS) {
        _inflightDirtyRects++;
        canEnqueue = YES;
    } else if (renderer != nil) {
        _stats.dropped_frames++;
    }
    [_lock unlock];

    /* Marshal GLES2 glTexSubImage2D upload strictly onto the main thread. */
    if (canEnqueue && renderer != nil) {
        NSData *pixelCopy = [NSData dataWithBytes:rect->pixels length:rect->data_len];
        CGRect dirty = CGRectMake((CGFloat)rect->x,
                                  (CGFloat)rect->y,
                                  (CGFloat)rect->width,
                                  (CGFloat)rect->height);
        NSInteger fbW = (NSInteger)(rect->fb_width > 0u ? rect->fb_width : K93_DESK_DEFAULT_WIDTH);
        NSInteger fbH = (NSInteger)(rect->fb_height > 0u ? rect->fb_height : K93_DESK_DEFAULT_HEIGHT);
        size_t stride = rect->stride_bytes;
        K93GLESPixelFormat glFmt = (rect->pixel_format == K93_DESK_PIXFMT_RGBA8)
                                       ? K93GLESPixelFormatRGBA8
                                       : K93GLESPixelFormatBGRA8;

        __weak typeof(self) weakSelf = self;
        dispatch_async(dispatch_get_main_queue(), ^{
            K93RDPBackend *strongSelf = weakSelf;
            if (!strongSelf) {
                return;
            }
            BOOL stillCurrent = NO;
            [strongSelf->_lock lock];
            stillCurrent = (!strongSelf->_stopRequested && strongSelf->_sessionGen == gen);
            [strongSelf->_lock unlock];

            if (stillCurrent && renderer.glesContext != nil && !renderer.glesContext.backgrounded) {
                if (renderer.framebufferWidth != fbW ||
                    renderer.framebufferHeight != fbH ||
                    renderer.pixelFormat != glFmt) {
                    [renderer configureWithWidth:fbW height:fbH pixelFormat:glFmt];
                }
                [renderer updateDirtyRect:dirty pixels:pixelCopy.bytes stride:stride];
            }

            [strongSelf->_lock lock];
            if (strongSelf->_inflightDirtyRects > 0) {
                strongSelf->_inflightDirtyRects--;
            }
            strongSelf->_stats.frames_decoded++;
            [strongSelf->_lock unlock];
        });
    }

    id<K93DeskBackendDelegate> del = self.delegate;
    if (del && [del respondsToSelector:@selector(deskBackend:didReceiveDirtyRect:)]) {
        [del deskBackend:self didReceiveDirtyRect:rect];
    }
}

- (void)handleCoreClipboardText:(const char *)utf8 length:(size_t)len {
    if (!utf8 || len == 0u) {
        return;
    }
    NSString *text = [[NSString alloc] initWithBytes:utf8 length:len encoding:NSUTF8StringEncoding];
    if (text.length == 0u) {
        return;
    }
    id<K93DeskBackendDelegate> del = self.delegate;
    if (del && [del respondsToSelector:@selector(deskBackend:didReceiveClipboardText:)]) {
        [del deskBackend:self didReceiveClipboardText:text];
    }
}

- (void)handleCoreDesktopResizeWidth:(uint16_t)width height:(uint16_t)height {
    [_lock lock];
    _stats.video_width = width;
    _stats.video_height = height;
    [_lock unlock];
}

- (void)handleCoreStateChange:(K93DeskConnectionState)state message:(const char *)msg {
    NSString *nsMsg = (msg && msg[0] != '\0')
                          ? [NSString stringWithUTF8String:msg]
                          : [NSString stringWithUTF8String:k93_desk_state_name(state)];
    [_lock lock];
    if (_stopRequested && state != K93_DESK_STATE_DISCONNECTED) {
        [_lock unlock];
        return;
    }
    _connectionState = state;
    _stats.state = state;
    snprintf(_stats.status_message, sizeof(_stats.status_message), "%s",
             nsMsg.UTF8String ? nsMsg.UTF8String : "");
    [_lock unlock];

    id<K93DeskBackendDelegate> del = self.delegate;
    if (del && [del respondsToSelector:@selector(deskBackend:didChangeState:message:)]) {
        [del deskBackend:self didChangeState:state message:nsMsg];
    }
}

- (int)handleCoreTLSFingerprintHex:(const char *)sha256Hex {
    BOOL (^cb)(NSString *) = self.onVerifyCertificateFingerprint;
    if (!cb) {
        return 0;
    }
    NSString *hexStr = [NSString stringWithUTF8String:sha256Hex];
    return cb(hexStr) ? 0 : -1;
}

- (void)refreshStatsOnIOQueue {
    K93RDPClient *client = _client;
    if (!client) {
        return;
    }

    uint64_t now = k93_rdp_backend_now_us();
    K93DeskSessionStats coreSnap;
    k93_rdp_client_get_stats(client, &coreSnap);

    BOOL shouldEmit = NO;
    K93DeskSessionStats emitSnap;

    [_lock lock];
    _gfxActive = k93_rdp_client_is_gfx_active(client) ? YES : NO;
    _dispActive = k93_rdp_client_is_disp_active(client) ? YES : NO;

    _stats.frames_received = coreSnap.frames_received;
    _stats.dirty_rects_received = coreSnap.dirty_rects_received;
    _stats.bytes_received = coreSnap.bytes_received;
    _stats.bytes_sent = coreSnap.bytes_sent;
    _stats.video_width = coreSnap.video_width;
    _stats.video_height = coreSnap.video_height;
    _stats.using_h264 = coreSnap.using_h264;
    _stats.is_still_444 = _isStill444Active ? true : false;
    _stats.is_wired_usb = _isWiredUSB ? true : false;
    _stats.is_tls_encrypted = coreSnap.is_tls_encrypted;
    snprintf(_stats.mode_name, sizeof(_stats.mode_name), "%s", coreSnap.mode_name);

    if (now >= _fpsWindowStartUs + 1000000u) {
        double secs = (double)(now - _fpsWindowStartUs) / 1000000.0;
        if (secs > 0.0) {
            _stats.fps = (float)((double)_fpsWindowFrames / secs);
            _stats.bitrate_kbps = (uint32_t)(((double)_bpsWindowBytes * 8.0) / (secs * 1000.0));
        }
        _fpsWindowStartUs = now;
        _fpsWindowFrames = 0u;
        _bpsWindowBytes = 0u;
    }

    if (now >= _lastStatsEmitUs + 1000000u) {
        _lastStatsEmitUs = now;
        emitSnap = _stats;
        shouldEmit = YES;
    }
    [_lock unlock];

    if (shouldEmit) {
        id<K93DeskBackendDelegate> del = self.delegate;
        if (del && [del respondsToSelector:@selector(deskBackend:didUpdateStats:)]) {
            [del deskBackend:self didUpdateStats:&emitSnap];
        }
    }
}

@end
