/*
 * K93MoonlightBackend.m
 * K93Desk v1.2.0 - Moonlight / Sunshine / Apollo / Vibepollo / Wolf ObjC ARC Backend
 *
 * Strictly conforms to <K93DeskBackend>. Runs all network I/O and C99 session
 * state exclusively on a dedicated worker pthread with per-iteration
 * @autoreleasepool hygiene, 60 Hz pointer-move coalescing, real RTT/decode
 * telemetry, and synchronous zero-leak teardown on disconnect.
 */

#import "backends/moonlight/K93MoonlightBackend.h"
#import "core/K93DeskTelemetry.h"

#import <K93ApplianceKit.h>

#include "backends/moonlight/K93MoonlightCore.h"

#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>

#define K93_ML_BACKEND_INPUT_QUEUE_CAP   64u
#define K93_ML_BACKEND_STATS_INTERVAL_US 500000ULL
#define K93_ML_BACKEND_POLL_TIMEOUT_MS   8u
#define K93_ML_BACKEND_PTR_COALESCE_US   16000ULL

static void k93_ml_backend_secure_zero(void *ptr, size_t len) {
    if (!ptr || len == 0u) {
        return;
    }
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len-- > 0u) {
        *p++ = 0u;
    }
}

@interface K93MoonlightBackend () {
    pthread_mutex_t          _stateLock;
    pthread_cond_t           _pairingCond;
    pthread_mutex_t          _inputLock;
    pthread_mutex_t          _statsLock;
    pthread_t                _workerThread;
    BOOL                     _workerRunning;
    volatile int32_t         _stopRequested;
    volatile int32_t         _keyframeRequested;
    volatile int32_t         _resetDepacketizerRequested;

    /* Shared hardware pipeline references (weak; cleared on disconnect/detach) */
    __weak K93H264Decoder            *_videoDecoder;
    __weak K93GLESFramebufferRenderer *_framebufferRenderer;
    __weak K93AudioEngine            *_audioEngine;
    BOOL                       _startedAudioPlayback;

    /* Session state & configuration */
    K93DeskConnectionState   _connectionState;
    K93DeskHostProfile       _profile;
    K93MoonlightConfig       _mlConfig;
    K93DeskSessionStats      _cachedStats;

    /* Pending 4-digit pairing PIN (wiped immediately upon consumption/disconnect) */
    char                     _pendingPIN[8];
    BOOL                     _hasPendingPIN;
    BOOL                     _waitingForPIN;

    /* Bounded non-blocking input ring + 60 Hz pointer-move coalescer (drained by worker) */
    K93DeskInputEvent        _inputQueue[K93_ML_BACKEND_INPUT_QUEUE_CAP];
    size_t                   _inputHead;
    size_t                   _inputTail;
    size_t                   _inputCount;
    BOOL                     _hasPendingPointer;
    K93DeskInputEvent        _pendingPointer;
    uint64_t                 _lastPointerEnqUs;

    /* Metadata */
    NSString                *_connectedHostName;
    NSString                *_serverUniqueID;
    BOOL                     _isHostPaired;
    BOOL                     _isWiredUSBMode;
    uint64_t                 _framesDecoded;
    float                    _lastDecodeMs;
    uint64_t                 _lastStatsPushUs;
    uint64_t                 _connectStartUs;
    BOOL                     _firstFrameLogged;
}

- (void)workerMain;
- (void)handleVideoFrameFromCore:(const K93DeskVideoFrame *)frame
                         session:(K93MoonlightSession *)session;
- (void)handleAudioPCMFromCore:(const K93DeskAudioPacket *)packet;
- (void)handleTerminationFromCore:(uint32_t)reasonCode;

@end

static void *k93MoonlightWorkerEntry(void *arg) {
    @autoreleasepool {
        K93MoonlightBackend *backend = (__bridge_transfer K93MoonlightBackend *)arg;
        [backend workerMain];
    }
    return NULL;
}

typedef struct K93MLCallbackBridge {
    __unsafe_unretained K93MoonlightBackend *backend;
    K93MoonlightSession                     *session;
} K93MLCallbackBridge;

static void k93MLOnVideoFrame(const K93DeskVideoFrame *frame, void *ctx) {
    K93MLCallbackBridge *b = (K93MLCallbackBridge *)ctx;
    if (!b || !b->backend || !frame) {
        return;
    }
    @autoreleasepool {
        [b->backend handleVideoFrameFromCore:frame session:b->session];
    }
}

static void k93MLOnAudioPCM(const K93DeskAudioPacket *audio, void *ctx) {
    K93MLCallbackBridge *b = (K93MLCallbackBridge *)ctx;
    if (!b || !b->backend || !audio) {
        return;
    }
    @autoreleasepool {
        [b->backend handleAudioPCMFromCore:audio];
    }
}

static void k93MLOnTermination(uint32_t reason_code, void *ctx) {
    K93MLCallbackBridge *b = (K93MLCallbackBridge *)ctx;
    if (!b || !b->backend) {
        return;
    }
    @autoreleasepool {
        [b->backend handleTerminationFromCore:reason_code];
    }
}

@implementation K93MoonlightBackend

@synthesize delegate = _delegate;

- (instancetype)init {
    self = [super init];
    if (!self) {
        return nil;
    }
    pthread_mutex_init(&_stateLock, NULL);
    pthread_cond_init(&_pairingCond, NULL);
    pthread_mutex_init(&_inputLock, NULL);
    pthread_mutex_init(&_statsLock, NULL);

    _connectionState = K93_DESK_STATE_DISCONNECTED;
    memset(&_profile, 0, sizeof(_profile));
    memset(&_mlConfig, 0, sizeof(_mlConfig));
    memset(&_cachedStats, 0, sizeof(_cachedStats));
    _cachedStats.protocol = K93_DESK_PROTO_MOONLIGHT;
    _cachedStats.state = K93_DESK_STATE_DISCONNECTED;
    _cachedStats.video_width = K93_DESK_DEFAULT_WIDTH;
    _cachedStats.video_height = K93_DESK_DEFAULT_HEIGHT;
    _cachedStats.using_h264 = true;
    snprintf(_cachedStats.mode_name, sizeof(_cachedStats.mode_name), "Moonlight H.264");
    snprintf(_cachedStats.status_message, sizeof(_cachedStats.status_message), "Disconnected");
    return self;
}

- (void)dealloc {
    [self disconnectFromDealloc:YES];
    k93_ml_backend_secure_zero(&_profile, sizeof(_profile));
    k93_ml_backend_secure_zero(_pendingPIN, sizeof(_pendingPIN));
    pthread_cond_destroy(&_pairingCond);
    pthread_mutex_destroy(&_stateLock);
    pthread_mutex_destroy(&_inputLock);
    pthread_mutex_destroy(&_statsLock);
}

#pragma mark - K93DeskBackend Properties

- (K93DeskProtocolKind)protocolKind {
    return K93_DESK_PROTO_MOONLIGHT;
}

- (NSString *)pluginIdentifier {
    return [NSString stringWithUTF8String:k93_desk_protocol_id(K93_DESK_PROTO_MOONLIGHT)];
}

- (NSString *)displayName {
    return @"Moonlight / Sunshine";
}

- (K93DeskConnectionState)connectionState {
    pthread_mutex_lock(&_stateLock);
    K93DeskConnectionState st = _connectionState;
    pthread_mutex_unlock(&_stateLock);
    return st;
}

- (BOOL)isStill444Active {
    return NO;
}

- (nullable NSString *)connectedHostName {
    pthread_mutex_lock(&_stateLock);
    NSString *v = [_connectedHostName copy];
    pthread_mutex_unlock(&_stateLock);
    return v;
}

- (nullable NSString *)serverUniqueID {
    pthread_mutex_lock(&_stateLock);
    NSString *v = [_serverUniqueID copy];
    pthread_mutex_unlock(&_stateLock);
    return v;
}

- (BOOL)isHostPaired {
    pthread_mutex_lock(&_stateLock);
    BOOL v = _isHostPaired;
    pthread_mutex_unlock(&_stateLock);
    return v;
}

- (BOOL)isWiredUSBMode {
    pthread_mutex_lock(&_stateLock);
    BOOL v = _isWiredUSBMode;
    pthread_mutex_unlock(&_stateLock);
    return v;
}

#pragma mark - Helpers

- (NSError *)errorWithCode:(K93DeskErrorCode)code message:(NSString *)message {
    return [NSError errorWithDomain:K93DeskErrorDomain
                               code:code
                           userInfo:@{
                               NSLocalizedDescriptionKey: message ? message : @"Moonlight backend error"
                           }];
}

- (void)transitionState:(K93DeskConnectionState)state message:(nullable NSString *)message {
    if ([self isStopRequested] && state != K93_DESK_STATE_DISCONNECTED) {
        return;
    }

    pthread_mutex_lock(&_stateLock);
    _connectionState = state;
    pthread_mutex_unlock(&_stateLock);

    pthread_mutex_lock(&_statsLock);
    _cachedStats.state = state;
    if (message != nil) {
        const char *utf8 = [message UTF8String];
        if (utf8) {
            snprintf(_cachedStats.status_message, sizeof(_cachedStats.status_message), "%s", utf8);
        }
    }
    pthread_mutex_unlock(&_statsLock);

    id<K93DeskBackendDelegate> del = self.delegate;
    if (del && [del respondsToSelector:@selector(deskBackend:didChangeState:message:)]) {
        [del deskBackend:self didChangeState:state message:message];
    }
}

- (void)reportErrorCode:(K93DeskErrorCode)code message:(NSString *)message {
    if ([self isStopRequested]) {
        return;
    }
    pthread_mutex_lock(&_stateLock);
    _connectionState = K93_DESK_STATE_ERROR;
    pthread_mutex_unlock(&_stateLock);

    pthread_mutex_lock(&_statsLock);
    _cachedStats.state = K93_DESK_STATE_ERROR;
    if (message != nil && message.UTF8String != NULL) {
        snprintf(_cachedStats.status_message, sizeof(_cachedStats.status_message), "%s", message.UTF8String);
    }
    pthread_mutex_unlock(&_statsLock);

    NSError *err = [self errorWithCode:code message:message];
    id<K93DeskBackendDelegate> del = self.delegate;
    if (del && [del respondsToSelector:@selector(deskBackend:didEncounterError:)]) {
        [del deskBackend:self didEncounterError:err];
    }
    /* Re-read delegate: K93DeskSessionManager detaches after emitting ERROR + exact NSError. */
    id<K93DeskBackendDelegate> delAfter = self.delegate;
    if (delAfter && [delAfter respondsToSelector:@selector(deskBackend:didChangeState:message:)]) {
        [delAfter deskBackend:self didChangeState:K93_DESK_STATE_ERROR message:message];
    }
}

- (BOOL)isStopRequested {
    return (__sync_add_and_fetch(&_stopRequested, 0) != 0);
}

#pragma mark - K93DeskBackend Methods

- (void)attachVideoDecoder:(nullable K93H264Decoder *)videoDecoder
       framebufferRenderer:(nullable K93GLESFramebufferRenderer *)framebufferRenderer
               audioEngine:(nullable K93AudioEngine *)audioEngine {
    pthread_mutex_lock(&_stateLock);
    _videoDecoder = videoDecoder;
    _framebufferRenderer = framebufferRenderer;
    _audioEngine = audioEngine;
    pthread_mutex_unlock(&_stateLock);
}

- (BOOL)connectToHost:(const K93DeskHostProfile *)profile
                error:(NSError * _Nullable * _Nullable)error {
    if (!profile) {
        if (error) {
            *error = [self errorWithCode:K93DeskErrorInvalidProfile
                                 message:@"Missing Moonlight host profile."];
        }
        return NO;
    }
    if (profile->protocol != K93_DESK_PROTO_MOONLIGHT) {
        if (error) {
            *error = [self errorWithCode:K93DeskErrorUnsupportedProtocol
                                 message:@"Host profile protocol is not Moonlight."];
        }
        return NO;
    }

    K93MoonlightConfig cfg;
    k93_ml_config_from_profile(profile, &cfg);
    if (cfg.endpoint.host[0] == '\0') {
        if (error) {
            *error = [self errorWithCode:K93DeskErrorInvalidProfile
                                 message:@"Host address is empty."];
        }
        return NO;
    }

    /* Guarantee clean slate before starting new worker */
    [self disconnect];

    pthread_mutex_lock(&_stateLock);
    _profile = *profile;
    /* Scrub unused credential copy immediately after PIN extraction below */
    _mlConfig = cfg;
    _isWiredUSBMode = cfg.endpoint.is_wired_usb ? YES : NO;
    _isHostPaired = NO;
    _connectedHostName = nil;
    _serverUniqueID = nil;
    _waitingForPIN = NO;
    _hasPendingPIN = NO;
    k93_ml_backend_secure_zero(_pendingPIN, sizeof(_pendingPIN));

    /* If profile already holds a 4-digit PIN in credential_key, preload it without logging */
    if (k93_ml_validate_pin(profile->credential_key) == K93_ML_OK) {
        memcpy(_pendingPIN, profile->credential_key, K93_ML_PIN_LEN);
        _pendingPIN[K93_ML_PIN_LEN] = '\0';
        _hasPendingPIN = YES;
        NSString *pinSecret = [NSString stringWithUTF8String:_pendingPIN];
        if (pinSecret.length > 0) {
            [[K93DeskTelemetry sharedTelemetry] registerEphemeralSecret:pinSecret];
        }
    }
    k93_ml_backend_secure_zero(_profile.credential_key, sizeof(_profile.credential_key));

    __sync_lock_test_and_set(&_stopRequested, 0);
    __sync_lock_test_and_set(&_keyframeRequested, 0);
    __sync_lock_test_and_set(&_resetDepacketizerRequested, 0);
    _framesDecoded = 0u;
    _lastDecodeMs = 0.0f;
    _lastStatsPushUs = 0u;
    _connectStartUs = k93_ml_now_us();
    _firstFrameLogged = NO;

    pthread_mutex_lock(&_inputLock);
    _inputHead = 0u;
    _inputTail = 0u;
    _inputCount = 0u;
    _hasPendingPointer = NO;
    _lastPointerEnqUs = 0u;
    memset(&_pendingPointer, 0, sizeof(_pendingPointer));
    pthread_mutex_unlock(&_inputLock);

    pthread_mutex_lock(&_statsLock);
    memset(&_cachedStats, 0, sizeof(_cachedStats));
    _cachedStats.protocol = K93_DESK_PROTO_MOONLIGHT;
    _cachedStats.state = K93_DESK_STATE_CONNECTING;
    _cachedStats.video_width = cfg.width;
    _cachedStats.video_height = cfg.height;
    _cachedStats.using_h264 = true;
    _cachedStats.is_wired_usb = cfg.endpoint.is_wired_usb;
    _cachedStats.is_tls_encrypted = cfg.endpoint.tls_enabled;
    snprintf(_cachedStats.mode_name, sizeof(_cachedStats.mode_name), "%s",
             cfg.endpoint.is_wired_usb ? "Moonlight USB H.264" : "Moonlight H.264");
    snprintf(_cachedStats.status_message, sizeof(_cachedStats.status_message),
             "Connecting to %s:%u...", cfg.endpoint.host, (unsigned)cfg.endpoint.http_port);
    pthread_mutex_unlock(&_statsLock);

    _connectionState = K93_DESK_STATE_CONNECTING;
    pthread_mutex_unlock(&_stateLock);

    [[K93DeskTelemetry sharedTelemetry] recordConnectAttemptForProtocol:K93_DESK_PROTO_MOONLIGHT
                                                                 preset:profile->preset
                                                                   host:[NSString stringWithUTF8String:cfg.endpoint.host]
                                                                   port:cfg.endpoint.http_port
                                                             tlsEnabled:cfg.endpoint.tls_enabled ? YES : NO];

    NSString *connectMsg = cfg.endpoint.is_wired_usb
        ? [NSString stringWithFormat:@"Connecting (Wired USB 127.0.0.1:%u)...",
           (unsigned)cfg.endpoint.http_port]
        : [NSString stringWithFormat:@"Connecting to %s:%u...",
           cfg.endpoint.host, (unsigned)cfg.endpoint.http_port];
    [self transitionState:K93_DESK_STATE_CONNECTING message:connectMsg];

    pthread_mutex_lock(&_stateLock);
    if ([self isStopRequested]) {
        k93_ml_backend_secure_zero(&_profile, sizeof(_profile));
        k93_ml_backend_secure_zero(_pendingPIN, sizeof(_pendingPIN));
        _hasPendingPIN = NO;
        _connectionState = K93_DESK_STATE_DISCONNECTED;
        pthread_mutex_unlock(&_stateLock);
        if (error) {
            *error = [self errorWithCode:K93DeskErrorConnectionFailed
                                 message:@"Connection cancelled."];
        }
        return NO;
    }

    void *retainedSelf = (__bridge_retained void *)self;
    int rc = pthread_create(&_workerThread, NULL, k93MoonlightWorkerEntry, retainedSelf);
    if (rc != 0) {
        CFRelease(retainedSelf);
        k93_ml_backend_secure_zero(&_profile, sizeof(_profile));
        k93_ml_backend_secure_zero(_pendingPIN, sizeof(_pendingPIN));
        _hasPendingPIN = NO;
        _connectionState = K93_DESK_STATE_DISCONNECTED;
        pthread_mutex_unlock(&_stateLock);
        if (error) {
            *error = [self errorWithCode:K93DeskErrorOutOfMemory
                                 message:@"Failed to start Moonlight worker thread."];
        }
        return NO;
    }
    _workerRunning = YES;
    pthread_mutex_unlock(&_stateLock);
    return YES;
}

- (void)disconnect {
    [self disconnectFromDealloc:NO];
}

- (void)disconnectFromDealloc:(BOOL)fromDealloc {
    __sync_lock_test_and_set(&_stopRequested, 1);

    pthread_t joinTarget;
    BOOL shouldJoin = NO;
    BOOL onWorkerThread = NO;
    K93H264Decoder *decoder = nil;
    K93AudioEngine *audio = nil;
    BOOL stopAudio = NO;

    pthread_mutex_lock(&_stateLock);
    pthread_cond_broadcast(&_pairingCond);
    if (_workerRunning) {
        joinTarget = _workerThread;
        if (pthread_equal(pthread_self(), joinTarget)) {
            onWorkerThread = YES;
            if (fromDealloc) {
                _workerRunning = NO;
            }
        } else {
            shouldJoin = YES;
            _workerRunning = NO;
        }
    }
    pthread_mutex_unlock(&_stateLock);

    if (shouldJoin) {
        (void)pthread_join(joinTarget, NULL);
    } else if (onWorkerThread && fromDealloc) {
        /* Worker exited its loop and released the final ref to self on its own thread. */
        (void)pthread_detach(pthread_self());
    }

    pthread_mutex_lock(&_stateLock);
    decoder = _videoDecoder;
    audio = _audioEngine;
    stopAudio = _startedAudioPlayback;
    _startedAudioPlayback = NO;
    _waitingForPIN = NO;
    _hasPendingPIN = NO;
    _connectedHostName = nil;
    _serverUniqueID = nil;
    _isHostPaired = NO;
    _isWiredUSBMode = NO;
    k93_ml_backend_secure_zero(_pendingPIN, sizeof(_pendingPIN));
    k93_ml_backend_secure_zero(&_profile, sizeof(_profile));
    k93_ml_backend_secure_zero(&_mlConfig, sizeof(_mlConfig));
    K93DeskConnectionState prevState = _connectionState;
    _connectionState = K93_DESK_STATE_DISCONNECTED;
    pthread_mutex_unlock(&_stateLock);

    pthread_mutex_lock(&_inputLock);
    _inputHead = 0u;
    _inputTail = 0u;
    _inputCount = 0u;
    _hasPendingPointer = NO;
    _lastPointerEnqUs = 0u;
    memset(&_pendingPointer, 0, sizeof(_pendingPointer));
    memset(_inputQueue, 0, sizeof(_inputQueue));
    pthread_mutex_unlock(&_inputLock);

    pthread_mutex_lock(&_statsLock);
    _cachedStats.state = K93_DESK_STATE_DISCONNECTED;
    _cachedStats.fps = 0.0f;
    _cachedStats.bitrate_kbps = 0u;
    snprintf(_cachedStats.status_message, sizeof(_cachedStats.status_message), "Disconnected");
    pthread_mutex_unlock(&_statsLock);

    if (decoder != nil) {
        [decoder flush];
    }
    if (audio != nil && stopAudio) {
        [audio stopPlayback];
    }

    if (!fromDealloc && prevState != K93_DESK_STATE_DISCONNECTED) {
        id<K93DeskBackendDelegate> del = self.delegate;
        if (del && [del respondsToSelector:@selector(deskBackend:didChangeState:message:)]) {
            [del deskBackend:self didChangeState:K93_DESK_STATE_DISCONNECTED message:@"Disconnected"];
        }
    }
    [[K93DeskTelemetry sharedTelemetry] flush];
}

- (void)enqueueInputLocked:(const K93DeskInputEvent *)event {
    if (_inputCount >= K93_ML_BACKEND_INPUT_QUEUE_CAP) {
        /* Drop oldest queued event when saturated to preserve low latency */
        _inputHead = (_inputHead + 1u) % K93_ML_BACKEND_INPUT_QUEUE_CAP;
        _inputCount--;
    }
    _inputQueue[_inputTail] = *event;
    _inputTail = (_inputTail + 1u) % K93_ML_BACKEND_INPUT_QUEUE_CAP;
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

- (BOOL)sendInputEvent:(const K93DeskInputEvent *)event {
    if (!event) {
        return NO;
    }
    if ([self connectionState] != K93_DESK_STATE_STREAMING) {
        return NO;
    }

    uint64_t nowUs = k93_ml_now_us();
    pthread_mutex_lock(&_inputLock);
    if (event->kind == K93_DESK_INPUT_POINTER_ABS ||
        event->kind == K93_DESK_INPUT_POINTER_REL) {
        /* 60 Hz (16 ms) pointer-move coalescing so touch drags never queue stale packets. */
        BOOL readyNow = (!_hasPendingPointer &&
                         (_lastPointerEnqUs == 0u || nowUs < _lastPointerEnqUs ||
                          (nowUs - _lastPointerEnqUs) >= K93_ML_BACKEND_PTR_COALESCE_US));
        if (readyNow) {
            [self enqueueInputLocked:event];
            _lastPointerEnqUs = nowUs;
        } else {
            if (_hasPendingPointer && _pendingPointer.kind != event->kind) {
                [self flushPendingPointerLocked:nowUs];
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
        /* Flush any coalesced pointer move BEFORE button/wheel/key events. */
        [self flushPendingPointerLocked:nowUs];
        [self enqueueInputLocked:event];
    }
    pthread_mutex_unlock(&_inputLock);
    return YES;
}

- (void)requestKeyframe {
    __sync_lock_test_and_set(&_keyframeRequested, 1);
    [[K93DeskTelemetry sharedTelemetry] recordKeyframeRequestForProtocol:K93_DESK_PROTO_MOONLIGHT
                                                                  reason:@"manual"];
}

- (BOOL)toggleStill444Mode:(BOOL)enabled {
    (void)enabled;
    /*
     * Moonlight streams 8-bit 4:2:0 H.264. Returning NO allows
     * K93DeskSessionManager to swap cleanly to the VNC crisp-text companion
     * port when configured on the host profile.
     */
    return NO;
}

- (K93DeskSessionStats)currentStats {
    pthread_mutex_lock(&_statsLock);
    K93DeskSessionStats snap = _cachedStats;
    pthread_mutex_unlock(&_statsLock);
    return snap;
}

- (BOOL)submitPairingPIN:(NSString *)pin error:(NSError * _Nullable * _Nullable)error {
    if (!pin) {
        if (error) {
            *error = [self errorWithCode:K93DeskErrorAuthFailed
                                 message:@"Pairing PIN must be 4 digits."];
        }
        return NO;
    }
    const char *utf8 = [pin UTF8String];
    if (!utf8 || k93_ml_validate_pin(utf8) != K93_ML_OK) {
        if (error) {
            *error = [self errorWithCode:K93DeskErrorAuthFailed
                                 message:@"Pairing PIN must be exactly 4 numeric digits."];
        }
        return NO;
    }

    pthread_mutex_lock(&_stateLock);
    memcpy(_pendingPIN, utf8, K93_ML_PIN_LEN);
    _pendingPIN[K93_ML_PIN_LEN] = '\0';
    _hasPendingPIN = YES;
    pthread_cond_broadcast(&_pairingCond);
    pthread_mutex_unlock(&_stateLock);
    [[K93DeskTelemetry sharedTelemetry] registerEphemeralSecret:pin];
    return YES;
}

- (void)handleMemoryWarningTier:(NSInteger)tier {
    if (tier >= 2) {
        __sync_lock_test_and_set(&_resetDepacketizerRequested, 1);
        __sync_lock_test_and_set(&_keyframeRequested, 1);
        pthread_mutex_lock(&_stateLock);
        K93H264Decoder *decoder = _videoDecoder;
        pthread_mutex_unlock(&_stateLock);
        if (decoder != nil) {
            [decoder flush];
        }
    }
}

#pragma mark - Worker Thread & Media Pipeline

- (void)handleVideoFrameFromCore:(const K93DeskVideoFrame *)frame
                         session:(K93MoonlightSession *)session {
    if (!frame || !frame->data || frame->length == 0u || [self isStopRequested]) {
        return;
    }

    pthread_mutex_lock(&_stateLock);
    K93H264Decoder *decoder = _videoDecoder;
    BOOL emitFirstFrame = NO;
    double firstFrameMs = 0.0;
    if (!_firstFrameLogged) {
        _firstFrameLogged = YES;
        emitFirstFrame = YES;
        uint64_t ffNow = k93_ml_now_us();
        if (_connectStartUs > 0u && ffNow >= _connectStartUs) {
            firstFrameMs = (double)(ffNow - _connectStartUs) / 1000.0;
        }
    }
    pthread_mutex_unlock(&_stateLock);

    if (emitFirstFrame) {
        [[K93DeskTelemetry sharedTelemetry] recordStage:K93_DESK_STAGE_FIRST_FRAME
                                               protocol:K93_DESK_PROTO_MOONLIGHT
                                             durationMs:firstFrameMs
                                                success:YES
                                                 detail:@"h264_udp"];
    }

    if (decoder != nil) {
        uint64_t t0 = k93_ml_now_us();
        NSData *frameData = [NSData dataWithBytesNoCopy:(void *)frame->data
                                                 length:frame->length
                                           freeWhenDone:NO];
        NSError *decErr = nil;
        BOOL decoded = NO;
        if (frame->format == K93_DESK_VIDEO_H264_AVCC) {
            decoded = [decoder decodeAVCCFrame:frameData
                                         ptsUs:frame->pts_us
                                    isKeyframe:frame->is_keyframe ? YES : NO
                                         error:&decErr];
        } else {
            decoded = [decoder decodeAnnexBFrame:frameData
                                           ptsUs:frame->pts_us
                                           error:&decErr];
        }
        uint64_t t1 = k93_ml_now_us();
        if (decoded) {
            _framesDecoded++;
            if (t1 >= t0) {
                float decMs = (float)(t1 - t0) / 1000.0f;
                _lastDecodeMs = (_lastDecodeMs <= 0.0f)
                    ? decMs
                    : (_lastDecodeMs * 0.75f + decMs * 0.25f);
            }
        } else if (session != NULL) {
            [[K93DeskTelemetry sharedTelemetry] recordKeyframeRequestForProtocol:K93_DESK_PROTO_MOONLIGHT
                                                                          reason:@"decode_error"];
            (void)k93_ml_session_request_idr(session);
        }
    }

    id<K93DeskBackendDelegate> del = self.delegate;
    if (del && [del respondsToSelector:@selector(deskBackend:didReceiveVideoFrame:)]) {
        [del deskBackend:self didReceiveVideoFrame:frame];
    }
}

- (void)handleAudioPCMFromCore:(const K93DeskAudioPacket *)packet {
    if (!packet || !packet->pcm_bytes || packet->byte_length == 0u || [self isStopRequested]) {
        return;
    }

    pthread_mutex_lock(&_stateLock);
    K93AudioEngine *audio = _audioEngine;
    BOOL started = _startedAudioPlayback;
    pthread_mutex_unlock(&_stateLock);

    if (audio != nil) {
        if (!started && !audio.isPlaying) {
            if ([audio startPlaybackError:nil]) {
                pthread_mutex_lock(&_stateLock);
                _startedAudioPlayback = YES;
                pthread_mutex_unlock(&_stateLock);
            }
        }
        (void)[audio writePlaybackPCM:packet->pcm_bytes byteLength:packet->byte_length];
    }

    id<K93DeskBackendDelegate> del = self.delegate;
    if (del && [del respondsToSelector:@selector(deskBackend:didReceiveAudioPCM:)]) {
        [del deskBackend:self didReceiveAudioPCM:packet];
    }
}

- (void)handleTerminationFromCore:(uint32_t)reasonCode {
    NSString *msg = [NSString stringWithFormat:@"Remote host terminated stream (0x%08x)",
                     (unsigned)reasonCode];
    [self transitionState:K93_DESK_STATE_DISCONNECTED message:msg];
}

- (void)publishStatsFromSession:(K93MoonlightSession *)session force:(BOOL)force {
    uint64_t now = k93_ml_now_us();
    if (!force && _lastStatsPushUs != 0u && now >= _lastStatsPushUs &&
        (now - _lastStatsPushUs) < K93_ML_BACKEND_STATS_INTERVAL_US) {
        return;
    }
    _lastStatsPushUs = now;

    K93DeskSessionStats stats;
    k93_ml_session_get_stats(session, &stats);
    stats.frames_decoded = _framesDecoded;
    stats.decode_ms = _lastDecodeMs;

    pthread_mutex_lock(&_statsLock);
    _cachedStats = stats;
    pthread_mutex_unlock(&_statsLock);

    [[K93DeskTelemetry sharedTelemetry] recordPerfFromStats:&stats
                                                   uploadMs:0.0f
                                              still444Tiles:0u
                                                      force:NO];

    id<K93DeskBackendDelegate> del = self.delegate;
    if (del && [del respondsToSelector:@selector(deskBackend:didUpdateStats:)]) {
        [del deskBackend:self didUpdateStats:&stats];
    }
}

- (BOOL)waitForPairingPIN:(char[K93_ML_PIN_LEN + 1u])outPIN {
    pthread_mutex_lock(&_stateLock);
    _waitingForPIN = YES;
    while (!_hasPendingPIN && ![self isStopRequested]) {
        struct timeval tv;
        gettimeofday(&tv, NULL);
        struct timespec ts;
        ts.tv_sec = tv.tv_sec;
        ts.tv_nsec = (long)tv.tv_usec * 1000L + 200000000L; /* 200 ms wakeup interval */
        if (ts.tv_nsec >= 1000000000L) {
            ts.tv_sec += 1;
            ts.tv_nsec -= 1000000000L;
        }
        (void)pthread_cond_timedwait(&_pairingCond, &_stateLock, &ts);
    }
    BOOL got = NO;
    if (_hasPendingPIN && ![self isStopRequested]) {
        memcpy(outPIN, _pendingPIN, K93_ML_PIN_LEN + 1u);
        k93_ml_backend_secure_zero(_pendingPIN, sizeof(_pendingPIN));
        _hasPendingPIN = NO;
        got = YES;
    }
    _waitingForPIN = NO;
    pthread_mutex_unlock(&_stateLock);
    return got;
}

- (void)workerMain {
    K93MoonlightConfig cfg;
    pthread_mutex_lock(&_stateLock);
    cfg = _mlConfig;
    pthread_mutex_unlock(&_stateLock);

    K93MoonlightSession *session = k93_ml_session_create(&cfg);
    if (!session) {
        [self reportErrorCode:K93DeskErrorOutOfMemory
                      message:@"Failed to allocate Moonlight session state."];
        return;
    }

    /* 1. Query /serverinfo */
    [self transitionState:K93_DESK_STATE_CONNECTING
                  message:[NSString stringWithFormat:@"Querying Moonlight /serverinfo (%s:%u)...",
                           cfg.endpoint.host, (unsigned)cfg.endpoint.http_port]];

    K93MoonlightServerInfo info;
    uint64_t tInfo0 = k93_ml_now_us();
    errno = 0;
    int rc = k93_ml_session_query_serverinfo(session, &info);
    int savedErrno = errno;
    uint64_t tInfo1 = k93_ml_now_us();
    double infoMs = (tInfo1 >= tInfo0) ? ((double)(tInfo1 - tInfo0) / 1000.0) : 0.0;
    if ([self isStopRequested]) {
        k93_ml_session_destroy(session);
        return;
    }
    if (rc != K93_ML_OK) {
        K93DeskErrorCode ecode = K93DeskErrorConnectionFailed;
        NSString *msg = nil;
        if (rc == K93_ML_ERR_TIMEOUT) {
            ecode = K93DeskErrorTimeout;
            msg = [NSString stringWithFormat:@"Connection timed out reaching Moonlight host (%s:%u)",
                   cfg.endpoint.host, (unsigned)cfg.endpoint.http_port];
        } else if (rc == K93_ML_ERR_TLS) {
            ecode = K93DeskErrorTLSFailed;
            msg = [NSString stringWithFormat:@"Moonlight TLS verification failed (%s:%u)",
                   cfg.endpoint.host, (unsigned)cfg.endpoint.https_port];
        } else if (rc == K93_ML_ERR_PROTOCOL) {
            ecode = K93DeskErrorProtocolViolation;
            msg = [NSString stringWithFormat:@"Invalid Moonlight /serverinfo response from %s:%u",
                   cfg.endpoint.host, (unsigned)cfg.endpoint.http_port];
        } else if (savedErrno != 0 && savedErrno != EINPROGRESS) {
            msg = [NSString stringWithFormat:@"Failed to connect to Moonlight host %s:%u: %s",
                   cfg.endpoint.host, (unsigned)cfg.endpoint.http_port, strerror(savedErrno)];
        } else {
            msg = [NSString stringWithFormat:@"Moonlight host %s:%u refused connection or is unreachable",
                   cfg.endpoint.host, (unsigned)cfg.endpoint.http_port];
        }
        [[K93DeskTelemetry sharedTelemetry] recordStage:K93_DESK_STAGE_HANDSHAKE
                                               protocol:K93_DESK_PROTO_MOONLIGHT
                                             durationMs:infoMs
                                                success:NO
                                                 detail:msg];
        [[K93DeskTelemetry sharedTelemetry] recordErrorForProtocol:K93_DESK_PROTO_MOONLIGHT
                                                         errorCode:ecode
                                                           osErrno:savedErrno
                                                             stage:@"serverinfo"
                                                      serverReason:nil
                                                           message:msg];
        [self reportErrorCode:ecode message:msg];
        k93_ml_session_destroy(session);
        return;
    }

    [[K93DeskTelemetry sharedTelemetry] recordStage:K93_DESK_STAGE_HANDSHAKE
                                           protocol:K93_DESK_PROTO_MOONLIGHT
                                         durationMs:infoMs
                                            success:YES
                                             detail:(info.pair_status ? @"serverinfo_paired" : @"serverinfo_unpaired")];
    if (info.pair_status) {
        [[K93DeskTelemetry sharedTelemetry] recordAuthNegotiatedForProtocol:K93_DESK_PROTO_MOONLIGHT
                                                                     method:@"GameStream_Paired_TLS"
                                                               securityCode:2
                                                                  tlsActive:cfg.endpoint.tls_enabled ? YES : NO
                                                                     detail:nil];
    }

    pthread_mutex_lock(&_stateLock);
    _connectedHostName = (info.hostname[0] != '\0') ? [NSString stringWithUTF8String:info.hostname] : nil;
    _serverUniqueID = (info.unique_id[0] != '\0') ? [NSString stringWithUTF8String:info.unique_id] : nil;
    _isHostPaired = info.pair_status ? YES : NO;
    pthread_mutex_unlock(&_stateLock);

    /* 2. PIN Pairing if host is not yet paired */
    while (!info.pair_status && ![self isStopRequested]) {
        @autoreleasepool {
            BOOL hadPreloadedPIN = NO;
            pthread_mutex_lock(&_stateLock);
            hadPreloadedPIN = _hasPendingPIN;
            pthread_mutex_unlock(&_stateLock);

            NSString *pairMsg = @"Host requires 4-digit Moonlight pairing PIN";
            [self transitionState:K93_DESK_STATE_PAIRING message:pairMsg];
            if (!hadPreloadedPIN) {
                /* Notify UI to present 4-digit PIN prompt; SessionManager keeps PAIRING backend alive. */
                id<K93DeskBackendDelegate> del = self.delegate;
                if (del && [del respondsToSelector:@selector(deskBackend:didEncounterError:)]) {
                    [del deskBackend:self
                   didEncounterError:[self errorWithCode:K93DeskErrorPairingRequired
                                                 message:pairMsg]];
                }
            }

            char pin_buf[K93_ML_PIN_LEN + 1u];
            memset(pin_buf, 0, sizeof(pin_buf));
            if (![self waitForPairingPIN:pin_buf]) {
                k93_ml_backend_secure_zero(pin_buf, sizeof(pin_buf));
                k93_ml_session_destroy(session);
                return;
            }
            uint64_t tPair0 = k93_ml_now_us();
            errno = 0;
            rc = k93_ml_session_pair_with_pin(session, pin_buf);
            savedErrno = errno;
            uint64_t tPair1 = k93_ml_now_us();
            double pairMs = (tPair1 >= tPair0) ? ((double)(tPair1 - tPair0) / 1000.0) : 0.0;
            k93_ml_backend_secure_zero(pin_buf, sizeof(pin_buf));
            if ([self isStopRequested]) {
                k93_ml_session_destroy(session);
                return;
            }
            if (rc == K93_ML_OK) {
                info.pair_status = true;
                pthread_mutex_lock(&_stateLock);
                _isHostPaired = YES;
                pthread_mutex_unlock(&_stateLock);
                [[K93DeskTelemetry sharedTelemetry] recordStage:K93_DESK_STAGE_PAIRING
                                                       protocol:K93_DESK_PROTO_MOONLIGHT
                                                     durationMs:pairMs
                                                        success:YES
                                                         detail:@"pin_paired"];
                [[K93DeskTelemetry sharedTelemetry] recordAuthNegotiatedForProtocol:K93_DESK_PROTO_MOONLIGHT
                                                                             method:@"GameStream_PIN_Paired"
                                                                       securityCode:1
                                                                          tlsActive:cfg.endpoint.tls_enabled ? YES : NO
                                                                             detail:nil];
                break;
            }
            if (rc == K93_ML_ERR_AUTH_PAIRING) {
                /* Keep PAIRING session alive so canvas immediately re-prompts without tearing down
                 * or letting SessionManager clobber K93DeskErrorPairingRequired with ConnectionFailed. */
                NSString *rejectMsg = @"Pairing PIN rejected by host. Enter the 4-digit PIN shown on host.";
                [[K93DeskTelemetry sharedTelemetry] recordStage:K93_DESK_STAGE_PAIRING
                                                       protocol:K93_DESK_PROTO_MOONLIGHT
                                                     durationMs:pairMs
                                                        success:NO
                                                         detail:@"pin_rejected"];
                [[K93DeskTelemetry sharedTelemetry] recordErrorForProtocol:K93_DESK_PROTO_MOONLIGHT
                                                                 errorCode:K93DeskErrorPairingRequired
                                                                   osErrno:savedErrno
                                                                     stage:@"pairing"
                                                              serverReason:@"PIN rejected"
                                                                   message:rejectMsg];
                id<K93DeskBackendDelegate> del = self.delegate;
                if (del && [del respondsToSelector:@selector(deskBackend:didEncounterError:)]) {
                    [del deskBackend:self
                   didEncounterError:[self errorWithCode:K93DeskErrorPairingRequired
                                                 message:rejectMsg]];
                }
                continue;
            }
            K93DeskErrorCode pcode = K93DeskErrorPairingRequired;
            NSString *pmsg = @"Pairing PIN rejected by host. Enter the 4-digit PIN shown on host.";
            if (rc == K93_ML_ERR_TIMEOUT) {
                pcode = K93DeskErrorTimeout;
                pmsg = @"Moonlight pairing timed out.";
            } else if (rc == K93_ML_ERR_TLS) {
                pcode = K93DeskErrorTLSFailed;
                pmsg = @"Moonlight pairing TLS certificate verification failed.";
            } else if (rc == K93_ML_ERR_NETWORK) {
                pcode = K93DeskErrorConnectionFailed;
                pmsg = (savedErrno != 0 && savedErrno != EINPROGRESS)
                    ? [NSString stringWithFormat:@"Moonlight pairing network error: %s", strerror(savedErrno)]
                    : @"Moonlight pairing network connection lost.";
            }
            [[K93DeskTelemetry sharedTelemetry] recordStage:K93_DESK_STAGE_PAIRING
                                                   protocol:K93_DESK_PROTO_MOONLIGHT
                                                 durationMs:pairMs
                                                    success:NO
                                                     detail:pmsg];
            [[K93DeskTelemetry sharedTelemetry] recordErrorForProtocol:K93_DESK_PROTO_MOONLIGHT
                                                             errorCode:pcode
                                                               osErrno:savedErrno
                                                                 stage:@"pairing"
                                                          serverReason:pmsg
                                                               message:pmsg];
            [self reportErrorCode:pcode message:pmsg];
            k93_ml_session_destroy(session);
            return;
        }
    }

    /* 3. Fetch /applist to pick Desktop / Virtual Display app ID */
    [self transitionState:K93_DESK_STATE_CONNECTING
                  message:@"Negotiating RTSP H.264 8-bit SDR stream..."];

    uint32_t target_app_id = 1u;
    if (info.current_game != 0u) {
        target_app_id = info.current_game;
    } else {
        K93MoonlightAppEntry apps[16];
        size_t app_count = 0u;
        if (k93_ml_session_fetch_applist(session, apps, 16u, &app_count) == K93_ML_OK && app_count > 0u) {
            target_app_id = apps[0].id;
            for (size_t i = 0u; i < app_count; i++) {
                if (strstr(apps[i].title, "Desktop") != NULL ||
                    strstr(apps[i].title, "Virtual") != NULL) {
                    target_app_id = apps[i].id;
                    break;
                }
            }
        }
    }

    if ([self isStopRequested]) {
        k93_ml_session_destroy(session);
        return;
    }

    /* 4. Launch / Resume + RTSP H.264 8-bit SDR negotiation + UDP media open */
    uint64_t tStart0 = k93_ml_now_us();
    errno = 0;
    rc = k93_ml_session_start_stream(session, target_app_id, cfg.endpoint.tls_enabled);
    savedErrno = errno;
    uint64_t tStart1 = k93_ml_now_us();
    double startMs = (tStart1 >= tStart0) ? ((double)(tStart1 - tStart0) / 1000.0) : 0.0;
    if ([self isStopRequested]) {
        k93_ml_session_destroy(session);
        return;
    }
    if (rc != K93_ML_OK) {
        K93DeskSessionStats errStats;
        k93_ml_session_get_stats(session, &errStats);
        NSString *coreReason = (errStats.status_message[0] != '\0')
            ? [NSString stringWithUTF8String:errStats.status_message]
            : nil;

        K93DeskErrorCode ecode = K93DeskErrorConnectionFailed;
        NSString *msg = coreReason ? coreReason : @"Failed to start Moonlight H.264 stream.";
        if (rc == K93_ML_ERR_UNSUPPORTED_CODEC) {
            ecode = K93DeskErrorProtocolViolation;
            msg = @"Host forced HEVC/AV1; iPad 2 requires H.264 8-bit SDR.";
        } else if (rc == K93_ML_ERR_TLS) {
            ecode = K93DeskErrorTLSFailed;
            msg = @"TLS certificate verification failed.";
        } else if (rc == K93_ML_ERR_TIMEOUT) {
            ecode = K93DeskErrorTimeout;
            msg = coreReason
                ? [NSString stringWithFormat:@"%@ (timed out)", coreReason]
                : @"Timed out negotiating RTSP session.";
        } else if (rc == K93_ML_ERR_NETWORK && savedErrno != 0 && savedErrno != EINPROGRESS) {
            msg = [NSString stringWithFormat:@"%@: %s",
                   coreReason ? coreReason : @"Moonlight stream network error",
                   strerror(savedErrno)];
        }
        [[K93DeskTelemetry sharedTelemetry] recordStage:K93_DESK_STAGE_STREAM_INIT
                                               protocol:K93_DESK_PROTO_MOONLIGHT
                                             durationMs:startMs
                                                success:NO
                                                 detail:msg];
        [[K93DeskTelemetry sharedTelemetry] recordErrorForProtocol:K93_DESK_PROTO_MOONLIGHT
                                                         errorCode:ecode
                                                           osErrno:savedErrno
                                                             stage:@"rtsp_start"
                                                      serverReason:coreReason
                                                           message:msg];
        [self reportErrorCode:ecode message:msg];
        k93_ml_session_destroy(session);
        return;
    }

    [[K93DeskTelemetry sharedTelemetry] recordStage:K93_DESK_STAGE_STREAM_INIT
                                           protocol:K93_DESK_PROTO_MOONLIGHT
                                         durationMs:startMs
                                            success:YES
                                             detail:(cfg.endpoint.is_wired_usb ? @"wired_usb_h264" : @"lan_h264")];

    [self transitionState:K93_DESK_STATE_STREAMING
                  message:cfg.endpoint.is_wired_usb
                              ? @"Streaming H.264 (Wired USB 127.0.0.1)"
                              : @"Streaming H.264 8-bit SDR"];
    (void)k93_ml_session_send_heartbeat(session);
    [self publishStatsFromSession:session force:YES];

    /* 5. Real-time UDP media & input poll loop */
    K93MLCallbackBridge bridge;
    bridge.backend = self;
    bridge.session = session;

    K93MoonlightPollCallbacks cbs;
    cbs.on_video_frame = k93MLOnVideoFrame;
    cbs.on_audio_pcm = k93MLOnAudioPCM;
    cbs.on_termination = k93MLOnTermination;
    cbs.user_ctx = &bridge;

    while (![self isStopRequested]) {
        @autoreleasepool {
            /* Flush any aged 60 Hz coalesced pointer move before draining outbound queue */
            uint64_t nowInputUs = k93_ml_now_us();
            pthread_mutex_lock(&_inputLock);
            if (_hasPendingPointer &&
                (_lastPointerEnqUs == 0u || nowInputUs < _lastPointerEnqUs ||
                 (nowInputUs - _lastPointerEnqUs) >= K93_ML_BACKEND_PTR_COALESCE_US)) {
                [self flushPendingPointerLocked:nowInputUs];
            }
            pthread_mutex_unlock(&_inputLock);

            /* Drain pending UI input events without holding lock across socket I/O */
            for (;;) {
                K93DeskInputEvent ev;
                BOOL haveEvent = NO;
                pthread_mutex_lock(&_inputLock);
                if (_inputCount > 0u) {
                    ev = _inputQueue[_inputHead];
                    _inputHead = (_inputHead + 1u) % K93_ML_BACKEND_INPUT_QUEUE_CAP;
                    _inputCount--;
                    haveEvent = YES;
                }
                pthread_mutex_unlock(&_inputLock);
                if (!haveEvent) {
                    break;
                }
                (void)k93_ml_session_send_input(session, &ev);
            }

            if (__sync_lock_test_and_set(&_resetDepacketizerRequested, 0) != 0) {
                k93_ml_session_reset_depacketizer(session);
                (void)k93_ml_session_request_idr(session);
            }
            if (__sync_lock_test_and_set(&_keyframeRequested, 0) != 0) {
                (void)k93_ml_session_request_idr(session);
            }

            errno = 0;
            int prc = k93_ml_session_poll(session, K93_ML_BACKEND_POLL_TIMEOUT_MS, &cbs);
            int pollErrno = errno;
            if (prc == K93_ML_ERR_CLOSED) {
                if (![self isStopRequested] && [self connectionState] != K93_DESK_STATE_DISCONNECTED) {
                    [self transitionState:K93_DESK_STATE_DISCONNECTED
                                  message:@"Remote Moonlight host closed stream"];
                }
                break;
            }
            if (prc != K93_ML_OK && prc != K93_ML_ERR_TIMEOUT) {
                NSString *pollMsg = (pollErrno != 0 && pollErrno != EINPROGRESS)
                    ? [NSString stringWithFormat:@"Moonlight UDP transport error: %s", strerror(pollErrno)]
                    : @"Moonlight UDP transport error.";
                [[K93DeskTelemetry sharedTelemetry] recordErrorForProtocol:K93_DESK_PROTO_MOONLIGHT
                                                                 errorCode:K93DeskErrorConnectionFailed
                                                                   osErrno:pollErrno
                                                                     stage:@"udp_stream"
                                                              serverReason:nil
                                                                   message:pollMsg];
                [self reportErrorCode:K93DeskErrorConnectionFailed message:pollMsg];
                break;
            }
            [self publishStatsFromSession:session force:NO];
        }
    }

    k93_ml_session_stop(session);
    k93_ml_session_destroy(session);
}

@end
