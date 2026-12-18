/*
 * K93BeamBackend.m
 * K93Desk v1.3.0 - K93Beam Ultra-Lean Wireless Monitor Backend (ObjC ARC)
 *
 * Implements id<K93DeskBackend> over K93BeamProto (K93BM1 binary wire protocol):
 *   - Hardware H.264 30/60 FPS motion stream -> K93H264Decoder (zero-NSData byte path)
 *   - Lossless Zlib 4:4:4 BGRA still tiles -> K93GLESFramebufferRenderer (bounded 4-slot ring
 *     with automatic >512 KiB buffer reclamation and tear-free final-band presentation)
 *   - 48 kHz stereo PCM audio -> K93AudioEngine
 *   - 60 Hz pointer-move coalescing + immediate flush before clicks/wheels/keys
 *   - Constant-time HMAC-SHA256 auth + optional Mbed TLS 3.6.8 TOFU/pinning
 *   - Actionable TLS-vs-plaintext mismatch detection (K93DeskErrorTLSMismatch)
 *   - Deep K93DeskTelemetry flight-recorder instrumentation (zero secrets logged)
 *   - Strict synchronous zero-leak teardown on disconnect
 */

#import "backends/beam/K93BeamBackend.h"
#include "backends/beam/K93BeamProto.h"
#import "core/K93DeskTelemetry.h"
#include "core/K93Crypto.h"

#import "video/K93H264Decoder.h"
#import "gpu/K93GLESFramebufferRenderer.h"
#import "audio/K93AudioEngine.h"

#include <ctype.h>
#include <errno.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>

#define K93_BEAM_TILE_RING_SLOTS        4u
#define K93_BEAM_TILE_RING_RETAIN_BYTES (512u * 1024u)
#define K93_BEAM_TILE_RING_MAX_BYTES    (4u * 1024u * 1024u)
#define K93_BEAM_POINTER_COALESCE_US    16000ULL
#define K93_BEAM_CONNECT_TIMEOUT_MS     5000u
#define K93_BEAM_POLL_SLICE_MS          8u

typedef struct K93BeamTileSlot {
    uint8_t *buf;
    size_t   cap;
    BOOL     inUse;
    BOOL     freeWhenDone;
} K93BeamTileSlot;

static void k93_beam_backend_secure_zero(void *ptr, size_t len) {
    if (!ptr || len == 0u) {
        return;
    }
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len-- > 0u) {
        *p++ = 0u;
    }
}

static bool k93_beam_is_valid_hex_sha256(const char *s) {
    if (!s || strlen(s) != 64u) {
        return false;
    }
    for (size_t i = 0u; i < 64u; i++) {
        unsigned char c = (unsigned char)s[i];
        bool ok = (c >= '0' && c <= '9') ||
                  (c >= 'a' && c <= 'f') ||
                  (c >= 'A' && c <= 'F');
        if (!ok) {
            return false;
        }
    }
    return true;
}

static NSString *k93_beam_keyframe_reason_str(uint32_t reason) {
    switch (reason) {
        case K93_BEAM_KF_MANUAL:    return @"manual";
        case K93_BEAM_KF_PKT_LOSS:  return @"pkt_loss";
        case K93_BEAM_KF_DECODER:   return @"decoder_recovery";
        case K93_BEAM_KF_RESUME_BG: return @"resume_bg";
        default:                    return @"unknown";
    }
}

typedef struct K93BeamPinContext {
    char expected_hex[K93_DESK_CERT_FP_HEX_MAX];
    bool has_pin;
} K93BeamPinContext;

static int k93_beam_tls_pin_callback(const uint8_t sha256[32],
                                     const char sha256_hex[65],
                                     void *user_ctx) {
    (void)sha256;
    const K93BeamPinContext *ctx = (const K93BeamPinContext *)user_ctx;
    if (!ctx || !ctx->has_pin) {
        return 0; /* TOFU / CA-verified without explicit pin */
    }
    if (!sha256_hex) {
        return -1;
    }
    char normalized_peer[65];
    for (size_t i = 0u; i < 64u; i++) {
        unsigned char ch = (unsigned char)sha256_hex[i];
        if (ch == '\0') {
            return -1;
        }
        normalized_peer[i] = (char)tolower(ch);
    }
    normalized_peer[64] = '\0';
    return (k93_ct_memcmp(normalized_peer, ctx->expected_hex, 64u) == 0) ? 0 : -1;
}

static int16_t k93_beam_clamp_i16(int32_t v) {
    if (v > 32767) return 32767;
    if (v < -32768) return -32768;
    return (int16_t)v;
}

static size_t k93_beam_decode_utf8_one(const uint8_t *s, size_t len, uint32_t *out_cp) {
    if (!s || len == 0u || !out_cp) {
        return 0u;
    }
    uint8_t c0 = s[0];
    if (c0 < 0x80u) {
        *out_cp = c0;
        return 1u;
    }
    if ((c0 & 0xE0u) == 0xC0u && len >= 2u && (s[1] & 0xC0u) == 0x80u) {
        *out_cp = ((uint32_t)(c0 & 0x1Fu) << 6) | (uint32_t)(s[1] & 0x3Fu);
        return 2u;
    }
    if ((c0 & 0xF0u) == 0xE0u && len >= 3u &&
        (s[1] & 0xC0u) == 0x80u && (s[2] & 0xC0u) == 0x80u) {
        *out_cp = ((uint32_t)(c0 & 0x0Fu) << 12) |
                  ((uint32_t)(s[1] & 0x3Fu) << 6) |
                  (uint32_t)(s[2] & 0x3Fu);
        return 3u;
    }
    if ((c0 & 0xF8u) == 0xF0u && len >= 4u &&
        (s[1] & 0xC0u) == 0x80u && (s[2] & 0xC0u) == 0x80u && (s[3] & 0xC0u) == 0x80u) {
        *out_cp = ((uint32_t)(c0 & 0x07u) << 18) |
                  ((uint32_t)(s[1] & 0x3Fu) << 12) |
                  ((uint32_t)(s[2] & 0x3Fu) << 6) |
                  (uint32_t)(s[3] & 0x3Fu);
        return 4u;
    }
    *out_cp = 0xFFFDu;
    return 1u;
}

static void *k93_beam_worker_entry(void *arg);

@interface K93BeamBackend ()
@property (nonatomic, assign, readwrite) uint16_t negotiatedWidth;
@property (nonatomic, assign, readwrite) uint16_t negotiatedHeight;
@property (nonatomic, assign, readwrite) uint8_t  negotiatedFPS;
- (void)runWorkerLoop;
- (BOOL)flushPendingPointerLocked:(uint64_t)nowUs;
- (void)flushPendingPointerIfAged:(uint64_t)nowUs;
@end

@implementation K93BeamBackend {
    NSLock                    *_stateLock;
    NSLock                    *_clientAccessLock;
    K93DeskConnectionState     _connectionState;
    BOOL                       _still444Active;
    BOOL                       _still444Preferred;
    BOOL                       _audioStarted;
    BOOL                       _stopRequested;
    BOOL                       _workerRunning;
    BOOL                       _hadAuthToken;
    BOOL                       _requestedTLS;
    BOOL                       _firstFrameLogged;
    BOOL                       _trimClientBuffersPending;
    uint64_t                   _streamingStartUs;
    uint64_t                   _sessionGen;
    int32_t                    _inflightTiles;
    K93BeamTileSlot            _tileRing[K93_BEAM_TILE_RING_SLOTS];
    pthread_t                  _workerThread;

    /* 60 Hz pointer-move coalescing (guarded by _clientAccessLock) */
    BOOL                       _hasPendingPointer;
    K93DeskInputEvent          _pendingPointer;
    uint64_t                   _lastPointerSentUs;

    K93DeskHostProfile         _profile;
    K93BeamPinContext          _pinCtx;
    K93BeamClient             *_client;

    __weak K93H264Decoder            *_videoDecoder;
    __weak K93GLESFramebufferRenderer *_framebufferRenderer;
    __weak K93AudioEngine            *_audioEngine;

    uint64_t                   _framesDecoded;
    uint64_t                   _still444TilesCount;
    float                      _lastDecodeMs;
    float                      _lastUploadMs;
    uint64_t                   _lastKeyframeReqUs;
    char                       _statusMessage[K93_DESK_STATUS_MSG_MAX];
}

@synthesize delegate = _delegate;

- (instancetype)init {
    self = [super init];
    if (!self) {
        return nil;
    }
    _stateLock = [[NSLock alloc] init];
    _clientAccessLock = [[NSLock alloc] init];
    _connectionState = K93_DESK_STATE_DISCONNECTED;
    _still444Active = NO;
    _still444Preferred = YES;
    _audioStarted = NO;
    _stopRequested = NO;
    _workerRunning = NO;
    _trimClientBuffersPending = NO;
    _client = NULL;
    snprintf(_statusMessage, sizeof(_statusMessage), "Disconnected");
    return self;
}

- (void)dealloc {
    [self disconnectFromDealloc:YES];
    [_stateLock lock];
    for (size_t i = 0u; i < K93_BEAM_TILE_RING_SLOTS; i++) {
        free(_tileRing[i].buf);
        _tileRing[i].buf = NULL;
        _tileRing[i].cap = 0u;
        _tileRing[i].inUse = NO;
        _tileRing[i].freeWhenDone = NO;
    }
    _videoDecoder = nil;
    _framebufferRenderer = nil;
    _audioEngine = nil;
    [_stateLock unlock];
}

#pragma mark - K93DeskBackend Metadata Properties

- (K93DeskProtocolKind)protocolKind {
    return K93_DESK_PROTO_BEAM;
}

- (NSString *)pluginIdentifier {
    return [NSString stringWithUTF8String:k93_desk_protocol_id(K93_DESK_PROTO_BEAM)];
}

- (NSString *)displayName {
    return @"K93Beam";
}

- (K93DeskConnectionState)connectionState {
    [_stateLock lock];
    K93DeskConnectionState st = _connectionState;
    [_stateLock unlock];
    return st;
}

- (BOOL)isStill444Active {
    [_stateLock lock];
    BOOL active = _still444Active;
    [_stateLock unlock];
    return active;
}

#pragma mark - Pipeline Attachment

- (void)attachVideoDecoder:(nullable K93H264Decoder *)videoDecoder
       framebufferRenderer:(nullable K93GLESFramebufferRenderer *)framebufferRenderer
               audioEngine:(nullable K93AudioEngine *)audioEngine {
    [_stateLock lock];
    _videoDecoder = videoDecoder;
    _framebufferRenderer = framebufferRenderer;
    _audioEngine = audioEngine;
    [_stateLock unlock];
}

#pragma mark - State & Error Helpers

- (void)setConnectionState:(K93DeskConnectionState)state message:(nullable NSString *)message {
    [_stateLock lock];
    if (_stopRequested && state != K93_DESK_STATE_DISCONNECTED) {
        [_stateLock unlock];
        return;
    }
    _connectionState = state;
    if (message.length > 0 && message.UTF8String != NULL) {
        snprintf(_statusMessage, sizeof(_statusMessage), "%s", message.UTF8String);
    } else {
        snprintf(_statusMessage, sizeof(_statusMessage), "%s", k93_desk_state_name(state));
    }
    [_stateLock unlock];

    id<K93DeskBackendDelegate> del = self.delegate;
    if ([del respondsToSelector:@selector(deskBackend:didChangeState:message:)]) {
        [del deskBackend:self didChangeState:state message:message];
    }
}

- (void)updateStill444Active:(BOOL)active {
    BOOL changed = NO;
    [_stateLock lock];
    if (_still444Active != active) {
        _still444Active = active;
        changed = YES;
    }
    [_stateLock unlock];

    if (changed) {
        id<K93DeskBackendDelegate> del = self.delegate;
        if ([del respondsToSelector:@selector(deskBackend:didChangeStill444Mode:)]) {
            [del deskBackend:self didChangeStill444Mode:active];
        }
    }
}

- (NSError *)errorWithCode:(K93DeskErrorCode)code
               description:(NSString *)desc
                     stage:(nullable NSString *)stage
                   osErrno:(int)osErrno
                   tlsCode:(int)tlsCode
          suggestDisableTLS:(BOOL)suggestDisableTLS
                    detail:(nullable NSString *)detail {
    NSMutableDictionary<NSString *, id> *info = [NSMutableDictionary dictionaryWithCapacity:6];
    info[NSLocalizedDescriptionKey] = desc ?: @"K93Beam error";
    if (stage.length > 0) {
        info[K93DeskErrorUserInfoStageKey] = stage;
    }
    if (osErrno != 0) {
        info[K93DeskErrorUserInfoErrnoKey] = @(osErrno);
    }
    if (tlsCode != 0) {
        info[K93DeskErrorUserInfoTLSCodeKey] = @(tlsCode);
    }
    if (suggestDisableTLS) {
        info[K93DeskErrorUserInfoSuggestDisableTLSKey] = @YES;
    }
    if (detail.length > 0) {
        NSString *safeDetail = [[K93DeskTelemetry sharedTelemetry] redactString:detail];
        if (safeDetail.length > 0) {
            info[K93DeskErrorUserInfoDetailKey] = safeDetail;
        }
    }
    return [NSError errorWithDomain:K93DeskErrorDomain code:code userInfo:info];
}

- (NSError *)errorWithCode:(K93DeskErrorCode)code description:(NSString *)desc {
    return [self errorWithCode:code
                   description:desc
                         stage:nil
                       osErrno:0
                       tlsCode:0
              suggestDisableTLS:NO
                        detail:nil];
}

- (void)notifyErrorCode:(K93DeskErrorCode)code
            description:(NSString *)desc
                  stage:(nullable NSString *)stage
                osErrno:(int)osErrno
                tlsCode:(int)tlsCode
       suggestDisableTLS:(BOOL)suggestDisableTLS
           serverReason:(nullable NSString *)serverReason
                 detail:(nullable NSString *)detail {
    [_stateLock lock];
    BOOL stopping = _stopRequested;
    if (!stopping) {
        _connectionState = K93_DESK_STATE_ERROR;
        if (desc.length > 0 && desc.UTF8String != NULL) {
            snprintf(_statusMessage, sizeof(_statusMessage), "%s", desc.UTF8String);
        } else {
            snprintf(_statusMessage, sizeof(_statusMessage), "Error");
        }
    }
    [_stateLock unlock];
    if (stopping) {
        return;
    }

    [[K93DeskTelemetry sharedTelemetry] recordErrorForProtocol:K93_DESK_PROTO_BEAM
                                                     errorCode:(NSInteger)code
                                                       osErrno:osErrno
                                                         stage:stage
                                                  serverReason:(serverReason.length > 0 ? serverReason : detail)
                                                       message:desc];

    NSError *err = [self errorWithCode:code
                           description:desc
                                 stage:stage
                               osErrno:osErrno
                               tlsCode:tlsCode
                      suggestDisableTLS:suggestDisableTLS
                                detail:detail];
    id<K93DeskBackendDelegate> del = self.delegate;
    if ([del respondsToSelector:@selector(deskBackend:didEncounterError:)]) {
        [del deskBackend:self didEncounterError:err];
    }
    /* Re-read delegate: K93DeskSessionManager detaches after emitting ERROR + exact NSError. */
    id<K93DeskBackendDelegate> delAfter = self.delegate;
    if (delAfter && [delAfter respondsToSelector:@selector(deskBackend:didChangeState:message:)]) {
        [delAfter deskBackend:self didChangeState:K93_DESK_STATE_ERROR message:desc];
    }
}

#pragma mark - Connect & Synchronous Zero-Leak Disconnect

- (BOOL)connectToHost:(const K93DeskHostProfile *)profile
                error:(NSError * _Nullable * _Nullable)error {
    if (!profile) {
        if (error) {
            *error = [self errorWithCode:K93DeskErrorInvalidProfile
                             description:@"K93Beam requires a valid host profile"];
        }
        return NO;
    }

    const char *addr = k93_desk_effective_host_address(profile);
    uint16_t port = k93_desk_effective_host_port(profile);
    if (!addr || addr[0] == '\0' || port == 0u) {
        if (error) {
            *error = [self errorWithCode:K93DeskErrorInvalidProfile
                             description:@"K93Beam host address or port is invalid"];
        }
        return NO;
    }

    bool hasPin = (profile->cert_fingerprint_sha256[0] != '\0');
    bool wantTLS = profile->tls_enabled || hasPin;
    if (wantTLS && !k93_tls_is_available()) {
        NSString *msg = @"K93Beam TLS requested but Mbed TLS is unavailable";
        [[K93DeskTelemetry sharedTelemetry] recordErrorForProtocol:K93_DESK_PROTO_BEAM
                                                         errorCode:K93DeskErrorTLSFailed
                                                           osErrno:0
                                                             stage:@"tls"
                                                      serverReason:@"mbedtls_unavailable"
                                                           message:msg];
        if (error) {
            *error = [self errorWithCode:K93DeskErrorTLSFailed
                             description:msg
                                   stage:@"tls"
                                 osErrno:0
                                 tlsCode:0
                        suggestDisableTLS:NO
                                  detail:@"mbedtls_unavailable"];
        }
        return NO;
    }
    if (hasPin && !k93_beam_is_valid_hex_sha256(profile->cert_fingerprint_sha256)) {
        if (error) {
            *error = [self errorWithCode:K93DeskErrorInvalidProfile
                             description:@"K93Beam TLS certificate pin must be 64 hex characters"];
        }
        return NO;
    }

    /* Guarantee clean slate before launching worker */
    [self disconnect];

    size_t credLen = strnlen(profile->credential_key, K93_DESK_HOST_CRED_MAX - 1u);
    if (credLen > 0u) {
        NSString *tokStr = [[NSString alloc] initWithBytes:profile->credential_key
                                                    length:credLen
                                                  encoding:NSUTF8StringEncoding];
        if (tokStr.length > 0) {
            [[K93DeskTelemetry sharedTelemetry] registerEphemeralSecret:tokStr];
        }
    }

    [[K93DeskTelemetry sharedTelemetry] recordConnectAttemptForProtocol:K93_DESK_PROTO_BEAM
                                                                 preset:profile->preset
                                                                   host:[NSString stringWithUTF8String:addr]
                                                                   port:port
                                                             tlsEnabled:(wantTLS ? YES : NO)];

    [_stateLock lock];
    _profile = *profile;
    _stopRequested = NO;
    _sessionGen++;
    _still444Active = NO;
    _still444Preferred = profile->still_444_refinement ? YES : NO;
    _framesDecoded = 0u;
    _still444TilesCount = 0u;
    _lastDecodeMs = 0.0f;
    _lastUploadMs = 0.0f;
    _lastKeyframeReqUs = 0u;
    _audioStarted = NO;
    _firstFrameLogged = NO;
    _streamingStartUs = 0u;
    _requestedTLS = wantTLS ? YES : NO;
    self.negotiatedWidth = 0u;
    self.negotiatedHeight = 0u;
    self.negotiatedFPS = 0u;

    memset(&_pinCtx, 0, sizeof(_pinCtx));
    if (hasPin) {
        for (size_t i = 0u; i < 64u; i++) {
            _pinCtx.expected_hex[i] = (char)tolower((unsigned char)profile->cert_fingerprint_sha256[i]);
        }
        _pinCtx.expected_hex[64] = '\0';
        _pinCtx.has_pin = true;
    }

    K93BeamClientConfig cfg;
    k93_beam_client_config_init(&cfg);
    cfg.width                = (profile->width > 0u) ? profile->width : K93_BEAM_DEFAULT_WIDTH;
    cfg.height               = (profile->height > 0u) ? profile->height : K93_BEAM_DEFAULT_HEIGHT;
    cfg.fps                  = (profile->fps > 0u) ? profile->fps : K93_BEAM_DEFAULT_FPS;
    cfg.idle_fps             = (profile->idle_fps > 0u) ? profile->idle_fps : K93_BEAM_DEFAULT_IDLE_FPS;
    cfg.bitrate_kbps         = (profile->bitrate_kbps > 0u) ? profile->bitrate_kbps : K93_BEAM_DEFAULT_BITRATE_KBPS;
    cfg.still_delay_ms       = K93_BEAM_DEFAULT_STILL_DELAY_MS;
    cfg.use_tls              = wantTLS;
    cfg.allow_self_signed    = profile->tls_allow_tofu || hasPin;
    cfg.use_udp_video        = false; /* Low-latency TCP_NODELAY default on Wi-Fi/USB */
    cfg.enable_still_444     = profile->still_444_refinement;
    cfg.enable_audio_pcm     = profile->audio_enabled;
    cfg.enable_adaptive_idle = profile->adaptive_idle_dropper;
    cfg.request_input_ack    = false;
    cfg.timeout_ms           = K93_BEAM_CONNECT_TIMEOUT_MS;
    cfg.auth_token           = profile->credential_key;
    cfg.auth_token_len       = credLen;
    _hadAuthToken            = (cfg.auth_token_len > 0u) ? YES : NO;
    cfg.sni_hostname         = addr;
    cfg.fingerprint_cb       = _pinCtx.has_pin ? k93_beam_tls_pin_callback : NULL;
    cfg.fingerprint_ctx      = _pinCtx.has_pin ? &_pinCtx : NULL;

    K93BeamClient *newClient = k93_beam_client_create(&cfg);
    k93_beam_backend_secure_zero(&cfg, sizeof(cfg));
    /* Scrub credential_key from local profile copy immediately (K93BeamClient holds its own copy). */
    k93_beam_backend_secure_zero(_profile.credential_key, sizeof(_profile.credential_key));
    if (!newClient) {
        k93_beam_backend_secure_zero(&_profile, sizeof(_profile));
        k93_beam_backend_secure_zero(&_pinCtx, sizeof(_pinCtx));
        [_stateLock unlock];
        if (error) {
            *error = [self errorWithCode:K93DeskErrorOutOfMemory
                             description:@"Failed to allocate K93Beam client"];
        }
        return NO;
    }

    [_clientAccessLock lock];
    _client = newClient;
    _hasPendingPointer = NO;
    _lastPointerSentUs = 0u;
    memset(&_pendingPointer, 0, sizeof(_pendingPointer));
    [_clientAccessLock unlock];

    _connectionState = K93_DESK_STATE_CONNECTING;
    _trimClientBuffersPending = NO;
    [_stateLock unlock];

    [self setConnectionState:K93_DESK_STATE_CONNECTING
                     message:[NSString stringWithFormat:@"Connecting to %s:%u...", addr, (unsigned)port]];

    [_stateLock lock];
    if (_stopRequested) {
        [_stateLock unlock];
        [_clientAccessLock lock];
        K93BeamClient *cancelledClient = _client;
        _client = NULL;
        [_clientAccessLock unlock];
        if (cancelledClient) {
            k93_beam_client_destroy(cancelledClient);
        }
        [_stateLock lock];
        k93_beam_backend_secure_zero(&_profile, sizeof(_profile));
        k93_beam_backend_secure_zero(&_pinCtx, sizeof(_pinCtx));
        _connectionState = K93_DESK_STATE_DISCONNECTED;
        [_stateLock unlock];
        if (error) {
            *error = [self errorWithCode:K93DeskErrorConnectionFailed
                             description:@"K93Beam connection cancelled"];
        }
        return NO;
    }

    /* Retain self across pthread lifetime; released right before worker exits */
    void *retainedSelf = (__bridge_retained void *)self;
    int prc = pthread_create(&_workerThread, NULL, k93_beam_worker_entry, retainedSelf);
    if (prc != 0) {
        CFRelease(retainedSelf);
        _workerRunning = NO;
        _connectionState = K93_DESK_STATE_DISCONNECTED;
        k93_beam_backend_secure_zero(&_profile, sizeof(_profile));
        k93_beam_backend_secure_zero(&_pinCtx, sizeof(_pinCtx));
        [_stateLock unlock];

        [_clientAccessLock lock];
        K93BeamClient *failedClient = _client;
        _client = NULL;
        [_clientAccessLock unlock];
        if (failedClient) {
            k93_beam_client_destroy(failedClient);
        }
        if (error) {
            *error = [self errorWithCode:K93DeskErrorOutOfMemory
                             description:@"Unable to start K93Beam worker thread"];
        }
        return NO;
    }
    _workerRunning = YES;
    [_stateLock unlock];

    return YES;
}

- (void)disconnect {
    [self disconnectFromDealloc:NO];
}

- (void)disconnectFromDealloc:(BOOL)fromDealloc {
    pthread_t threadToJoin;
    BOOL shouldJoin = NO;
    BOOL onWorkerThread = NO;
    BOOL wasActive = NO;
    K93H264Decoder *decoderToFlush = nil;
    K93AudioEngine *audioToStop = nil;
    BOOL stopAudio = NO;

    [_stateLock lock];
    wasActive = (_connectionState == K93_DESK_STATE_STREAMING ||
                 _connectionState == K93_DESK_STATE_CONNECTING);
    _stopRequested = YES;
    _trimClientBuffersPending = NO;
    _sessionGen++;
    if (_workerRunning) {
        threadToJoin = _workerThread;
        if (pthread_equal(pthread_self(), threadToJoin)) {
            onWorkerThread = YES;
            if (fromDealloc) {
                _workerRunning = NO;
            }
        } else {
            shouldJoin = YES;
            _workerRunning = NO;
        }
    }
    decoderToFlush = _videoDecoder;
    audioToStop = _audioEngine;
    stopAudio = _audioStarted;
    _audioStarted = NO;
    [_stateLock unlock];

    if (wasActive && !onWorkerThread && !fromDealloc) {
        K93DeskSessionStats finalSnap = [self currentStats];
        [[K93DeskTelemetry sharedTelemetry] recordPerfFromStats:&finalSnap
                                                       uploadMs:finalSnap.upload_ms
                                                  still444Tiles:finalSnap.still444_tiles
                                                          force:YES];
    }

    /* Interrupt active TCP/UDP socket BEFORE pthread_join so disconnect never stalls up to 5s. */
    [_clientAccessLock lock];
    K93BeamClient *clientToInterrupt = _client;
    if (clientToInterrupt != NULL) {
        k93_beam_client_interrupt(clientToInterrupt);
    }
    [_clientAccessLock unlock];

    if (shouldJoin) {
        (void)pthread_join(threadToJoin, NULL);
    } else if (onWorkerThread && fromDealloc) {
        /* Worker exited runWorkerLoop and released the final ref to self on its own thread. */
        (void)pthread_detach(pthread_self());
    }

    /* Detach client pointer under _clientAccessLock after worker exit so zero UAF is possible */
    if (!onWorkerThread || fromDealloc) {
        [_clientAccessLock lock];
        K93BeamClient *clientToDestroy = _client;
        _client = NULL;
        _hasPendingPointer = NO;
        _lastPointerSentUs = 0u;
        memset(&_pendingPointer, 0, sizeof(_pendingPointer));
        [_clientAccessLock unlock];

        if (clientToDestroy) {
            k93_beam_client_destroy(clientToDestroy);
        }
    }

    [_stateLock lock];
    if (!onWorkerThread || fromDealloc) {
        _workerRunning = NO;
    }
    /* Release idle staging buffers immediately; in-flight slots free upon main-queue drain. */
    for (size_t i = 0u; i < K93_BEAM_TILE_RING_SLOTS; i++) {
        if (_tileRing[i].inUse) {
            _tileRing[i].freeWhenDone = YES;
        } else if (_tileRing[i].buf != NULL) {
            free(_tileRing[i].buf);
            _tileRing[i].buf = NULL;
            _tileRing[i].cap = 0u;
            _tileRing[i].freeWhenDone = NO;
        }
    }
    /* Scrub credential copy in local profile snapshot */
    k93_beam_backend_secure_zero(&_profile, sizeof(_profile));
    k93_beam_backend_secure_zero(&_pinCtx, sizeof(_pinCtx));
    _still444Active = NO;
    _hadAuthToken = NO;
    _requestedTLS = NO;
    if (fromDealloc) {
        _connectionState = K93_DESK_STATE_DISCONNECTED;
    }
    self.negotiatedWidth = 0u;
    self.negotiatedHeight = 0u;
    self.negotiatedFPS = 0u;
    [_stateLock unlock];

    if (decoderToFlush) {
        [decoderToFlush flush];
    }
    if (stopAudio && audioToStop) {
        [audioToStop stopPlayback];
    }

    if (!fromDealloc && self.connectionState != K93_DESK_STATE_DISCONNECTED) {
        [self setConnectionState:K93_DESK_STATE_DISCONNECTED message:@"Disconnected"];
    }
}

#pragma mark - Worker Loop

static void *k93_beam_worker_entry(void *arg) {
    K93BeamBackend *backend = (__bridge_transfer K93BeamBackend *)arg;
    @autoreleasepool {
        [backend runWorkerLoop];
    }
    return NULL;
}

- (void)runWorkerLoop {
    K93BeamClient *client = NULL;
    char hostBuf[K93_DESK_HOST_ADDR_MAX];
    uint16_t port = 0u;
    BOOL wantTLS = NO;
    BOOL hadToken = NO;

    [_stateLock lock];
    client = _client;
    const char *addr = k93_desk_effective_host_address(&_profile);
    snprintf(hostBuf, sizeof(hostBuf), "%s", addr ? addr : "");
    port = k93_desk_effective_host_port(&_profile);
    wantTLS = _requestedTLS;
    hadToken = _hadAuthToken;
    [_stateLock unlock];

    if (!client || hostBuf[0] == '\0' || port == 0u) {
        return;
    }

    K93BeamWelcome welcome;
    memset(&welcome, 0, sizeof(welcome));

    /* Wrap connect/handshake phase in dedicated autoreleasepool so connect-time
     * temporary ObjC objects drain before entering the steady-state streaming loop. */
    @autoreleasepool {
        errno = 0;
        int crc = k93_beam_client_connect(client, hostBuf, port);
        int savedErrno = errno;

        K93BeamConnectDiagnostics diag;
        memset(&diag, 0, sizeof(diag));
        k93_beam_client_get_diagnostics(client, &diag);

        K93DeskTelemetry *telemetry = [K93DeskTelemetry sharedTelemetry];
        int effErrno = (diag.last_os_errno != 0) ? diag.last_os_errno : savedErrno;
        NSString *diagDetail = (diag.error_detail[0] != '\0')
            ? [NSString stringWithUTF8String:diag.error_detail]
            : nil;

        if (diag.dns_ms > 0u) {
            [telemetry recordStage:K93_DESK_STAGE_DNS
                          protocol:K93_DESK_PROTO_BEAM
                        durationMs:(double)diag.dns_ms
                           success:(strcmp(diag.error_stage, "dns") != 0)
                            detail:(strcmp(diag.error_stage, "dns") == 0 ? diagDetail : nil)];
        }
        BOOL tcpOk = (crc == K93_BEAM_OK) ||
                     (strcmp(diag.error_stage, "dns") != 0 && strcmp(diag.error_stage, "tcp") != 0);
        if (strcmp(diag.error_stage, "dns") != 0) {
            [telemetry recordStage:K93_DESK_STAGE_TCP
                          protocol:K93_DESK_PROTO_BEAM
                        durationMs:(double)diag.tcp_ms
                           success:tcpOk
                            detail:(tcpOk ? @"TCP_NODELAY connected" : diagDetail)];
        }
        if (wantTLS && tcpOk) {
            BOOL tlsOk = (crc == K93_BEAM_OK) ||
                         (strcmp(diag.error_stage, "tls") != 0);
            NSString *tlsDetail = tlsOk
                ? [NSString stringWithFormat:@"%s %s",
                   diag.tls_version[0] ? diag.tls_version : "TLS",
                   diag.tls_cipher[0] ? diag.tls_cipher : ""]
                : (diag.tls_mismatch ? @"tls_mismatch_plaintext_peer" : diagDetail);
            [telemetry recordStage:K93_DESK_STAGE_TLS
                          protocol:K93_DESK_PROTO_BEAM
                        durationMs:(double)diag.tls_ms
                           success:tlsOk
                            detail:tlsDetail];
        }

        if (crc != K93_BEAM_OK) {
            if (tcpOk && (!wantTLS || strcmp(diag.error_stage, "tls") != 0)) {
                BOOL isAuthStage = (strcmp(diag.error_stage, "auth") == 0);
                [telemetry recordStage:(isAuthStage ? K93_DESK_STAGE_AUTH : K93_DESK_STAGE_HANDSHAKE)
                              protocol:K93_DESK_PROTO_BEAM
                            durationMs:(double)diag.handshake_ms
                               success:NO
                                detail:diagDetail];
            }

            [_stateLock lock];
            BOOL stopping = _stopRequested;
            [_stateLock unlock];
            if (!stopping) {
                K93DeskErrorCode code = K93DeskErrorConnectionFailed;
                BOOL suggestDisableTLS = NO;
                NSString *stage = (diag.error_stage[0] != '\0')
                    ? [NSString stringWithUTF8String:diag.error_stage]
                    : @"connect";
                NSString *msg = nil;

                if (crc == K93_BEAM_ERR_TLS_MISMATCH) {
                    code = K93DeskErrorTLSMismatch;
                    suggestDisableTLS = YES;
                    stage = @"tls";
                    msg = [NSString stringWithFormat:
                           @"K93Beam host (%s:%u) is running in plaintext LAN mode while TLS is enabled. "
                           @"Disable TLS & Retry to connect.",
                           hostBuf, (unsigned)port];
                } else if (crc == K93_BEAM_ERR_SERVER_NEEDS_TLS) {
                    code = K93DeskErrorTLSFailed;
                    stage = @"handshake";
                    msg = [NSString stringWithFormat:
                           @"K93Beam host (%s:%u) requires TLS encryption. Enable TLS in host settings to connect.",
                           hostBuf, (unsigned)port];
                } else if (crc == K93_BEAM_ERR_TLS) {
                    code = K93DeskErrorTLSFailed;
                    stage = @"tls";
                    if (diagDetail.length > 0) {
                        msg = [NSString stringWithFormat:
                               @"K93Beam TLS handshake or certificate verification failed (%s:%u): %@",
                               hostBuf, (unsigned)port, diagDetail];
                    } else {
                        msg = [NSString stringWithFormat:
                               @"K93Beam TLS handshake or certificate verification failed (%s:%u)",
                               hostBuf, (unsigned)port];
                    }
                } else if (crc == K93_BEAM_ERR_AUTH) {
                    stage = @"auth";
                    if (!hadToken) {
                        code = K93DeskErrorCredentialsRequired;
                        msg = [NSString stringWithFormat:@"K93Beam host requires an access token (%s:%u)",
                               hostBuf, (unsigned)port];
                    } else {
                        code = K93DeskErrorAuthFailed;
                        msg = [NSString stringWithFormat:@"K93Beam access token rejected by host (%s:%u)",
                               hostBuf, (unsigned)port];
                    }
                } else if (crc == K93_BEAM_ERR_TIMEOUT) {
                    code = K93DeskErrorTimeout;
                    msg = [NSString stringWithFormat:@"K93Beam connect timed out (%s:%u)",
                           hostBuf, (unsigned)port];
                } else if (crc == K93_BEAM_ERR_REJECTED) {
                    code = K93DeskErrorAuthFailed;
                    stage = @"auth";
                    msg = [NSString stringWithFormat:@"K93Beam host rejected session (%s:%u)",
                           hostBuf, (unsigned)port];
                } else if (crc == K93_BEAM_ERR_BOUNDS || crc == K93_BEAM_ERR_BAD_MAGIC ||
                           crc == K93_BEAM_ERR_UNSUPPORTED_VER) {
                    code = K93DeskErrorProtocolViolation;
                    stage = @"handshake";
                    msg = [NSString stringWithFormat:@"K93Beam protocol mismatch (%s)",
                           k93_beam_status_str(crc)];
                } else if (crc == K93_BEAM_ERR_IO && effErrno != 0 && effErrno != EINPROGRESS) {
                    msg = [NSString stringWithFormat:@"K93Beam connect to %s:%u failed: %s",
                           hostBuf, (unsigned)port, strerror(effErrno)];
                } else if (crc == K93_BEAM_ERR_IO) {
                    msg = [NSString stringWithFormat:@"K93Beam connection refused or unreachable (%s:%u)",
                           hostBuf, (unsigned)port];
                } else {
                    msg = [NSString stringWithFormat:@"K93Beam connect failed (%s)",
                           k93_beam_status_str(crc)];
                }

                [self notifyErrorCode:code
                          description:msg
                                stage:stage
                              osErrno:effErrno
                              tlsCode:diag.last_mbedtls_err
                     suggestDisableTLS:suggestDisableTLS
                         serverReason:diagDetail
                               detail:diagDetail];
            }
            return;
        }

        [_stateLock lock];
        BOOL stoppedDuringConnect = _stopRequested;
        [_stateLock unlock];
        if (stoppedDuringConnect) {
            k93_beam_client_disconnect(client, 0u);
            return;
        }

        k93_beam_client_get_welcome(client, &welcome);

        [telemetry recordStage:K93_DESK_STAGE_HANDSHAKE
                      protocol:K93_DESK_PROTO_BEAM
                    durationMs:(double)diag.handshake_ms
                       success:YES
                        detail:[NSString stringWithFormat:@"%ux%u@%uFPS still444=%d",
                                (unsigned)welcome.width,
                                (unsigned)welcome.height,
                                (unsigned)welcome.fps,
                                (welcome.cap_flags & K93_BEAM_CAP_STILL_444) ? 1 : 0]];
        [telemetry recordAuthNegotiatedForProtocol:K93_DESK_PROTO_BEAM
                                            method:(hadToken ? @"HMAC-SHA256" : @"open-LAN")
                                      securityCode:(int32_t)welcome.status
                                         tlsActive:(diag.tls_active ? YES : NO)
                                            detail:[NSString stringWithFormat:@"features=0x%x",
                                                    (unsigned)welcome.server_features]];

        [_stateLock lock];
        self.negotiatedWidth = welcome.width;
        self.negotiatedHeight = welcome.height;
        self.negotiatedFPS = welcome.fps;
        _streamingStartUs = k93_beam_now_us();
        [_stateLock unlock];

        NSString *liveMsg = [NSString stringWithFormat:@"Streaming %ux%u @ %u FPS",
                             (unsigned)welcome.width,
                             (unsigned)welcome.height,
                             (unsigned)welcome.fps];
        [self setConnectionState:K93_DESK_STATE_STREAMING message:liveMsg];
    }

    /* Request an immediate IDR keyframe and RTT ping on session start */
    uint64_t lastPingUs = k93_beam_now_us();
    uint64_t lastStatsUs = lastPingUs;
    uint32_t pingsSent = 1u;
    (void)k93_beam_client_send_keyframe_req(client, K93_BEAM_KF_MANUAL);
    [[K93DeskTelemetry sharedTelemetry] recordKeyframeRequestForProtocol:K93_DESK_PROTO_BEAM
                                                                  reason:@"session_start"];
    (void)k93_beam_client_send_ping(client, lastPingUs);

    for (;;) {
        @autoreleasepool {
            [_stateLock lock];
            BOOL stop = _stopRequested;
            BOOL doTrim = _trimClientBuffersPending;
            _trimClientBuffersPending = NO;
            [_stateLock unlock];
            if (stop) {
                break;
            }
            if (doTrim) {
                /* Safe: executed on the sole poll thread when no K93BeamPacketView is live. */
                k93_beam_client_trim_buffers(client);
            }

            /* Flush any coalesced pointer move once 16ms (60 Hz) window elapses */
            [self flushPendingPointerIfAged:k93_beam_now_us()];

            K93BeamPacketView pkt;
            errno = 0;
            int prc = k93_beam_client_poll(client, K93_BEAM_POLL_SLICE_MS, &pkt);
            int pollErrno = errno;
            if (prc == 1) {
                [self handlePacket:&pkt client:client];
            } else if (prc < 0) {
                [_stateLock lock];
                BOOL userStopped = _stopRequested;
                [_stateLock unlock];
                if (!userStopped) {
                    K93DeskSessionStats finalSnap = [self currentStats];
                    [[K93DeskTelemetry sharedTelemetry] recordPerfFromStats:&finalSnap
                                                                   uploadMs:finalSnap.upload_ms
                                                              still444Tiles:finalSnap.still444_tiles
                                                                      force:YES];
                    if (prc == K93_BEAM_ERR_CLOSED) {
                        [self setConnectionState:K93_DESK_STATE_DISCONNECTED
                                         message:@"Remote host closed K93Beam session"];
                    } else {
                        K93DeskErrorCode pcode = K93DeskErrorConnectionFailed;
                        if (prc == K93_BEAM_ERR_TIMEOUT) {
                            pcode = K93DeskErrorTimeout;
                        } else if (prc == K93_BEAM_ERR_BOUNDS || prc == K93_BEAM_ERR_BAD_MAGIC) {
                            pcode = K93DeskErrorProtocolViolation;
                        }
                        NSString *errMsg = (prc == K93_BEAM_ERR_IO && pollErrno != 0 && pollErrno != EINPROGRESS)
                            ? [NSString stringWithFormat:@"K93Beam transport error: %s", strerror(pollErrno)]
                            : [NSString stringWithFormat:@"K93Beam stream error (%s)", k93_beam_status_str(prc)];
                        [self notifyErrorCode:pcode
                                  description:errMsg
                                        stage:@"stream"
                                      osErrno:pollErrno
                                      tlsCode:0
                             suggestDisableTLS:NO
                                 serverReason:[NSString stringWithUTF8String:k93_beam_status_str(prc)]
                                       detail:nil];
                    }
                }
                break;
            }

            uint64_t now = k93_beam_now_us();
            [self flushPendingPointerIfAged:now];

            /* Fast second ping at +250ms to lock onto true LAN RTT immediately, then 1 Hz */
            uint64_t pingIntervalUs = (pingsSent < 2u) ? 250000ull : 1000000ull;
            if (now >= lastPingUs && now - lastPingUs >= pingIntervalUs) {
                lastPingUs = now;
                pingsSent++;
                (void)k93_beam_client_send_ping(client, now);
            }
            if (now >= lastStatsUs && now - lastStatsUs >= 500000u) {
                lastStatsUs = now;
                K93DeskSessionStats snap = [self currentStats];
                [[K93DeskTelemetry sharedTelemetry] recordPerfFromStats:&snap
                                                               uploadMs:snap.upload_ms
                                                          still444Tiles:snap.still444_tiles
                                                                  force:NO];
                id<K93DeskBackendDelegate> del = self.delegate;
                if ([del respondsToSelector:@selector(deskBackend:didUpdateStats:)]) {
                    [del deskBackend:self didUpdateStats:&snap];
                }
            }
        }
    }

    k93_beam_client_disconnect(client, 0u);
}

- (void)recordFirstFrameIfNeeded:(NSString *)kindDetail {
    BOOL emit = NO;
    double elapsedMs = 0.0;
    uint64_t nowUs = k93_beam_now_us();
    [_stateLock lock];
    if (!_firstFrameLogged) {
        _firstFrameLogged = YES;
        emit = YES;
        if (_streamingStartUs > 0u && nowUs >= _streamingStartUs) {
            elapsedMs = (double)(nowUs - _streamingStartUs) / 1000.0;
        }
    }
    [_stateLock unlock];
    if (emit) {
        [[K93DeskTelemetry sharedTelemetry] recordStage:K93_DESK_STAGE_FIRST_FRAME
                                               protocol:K93_DESK_PROTO_BEAM
                                             durationMs:elapsedMs
                                                success:YES
                                                 detail:kindDetail];
    }
}

- (void)handlePacket:(const K93BeamPacketView *)pkt client:(K93BeamClient *)client {
    if (!pkt || !client) {
        return;
    }

    switch (pkt->header.msg_type) {
        case K93_BEAM_MSG_VIDEO_H264: {
            const K93BeamVideoFrame *vf = &pkt->body.video;
            BOOL isAVCC = ((vf->flags & K93_BEAM_HDR_FLAG_AVCC) != 0u);
            BOOL isKey  = ((vf->flags & K93_BEAM_HDR_FLAG_KEYFRAME) != 0u);
            BOOL isIdle = ((vf->flags & K93_BEAM_HDR_FLAG_IDLE_DROP) != 0u);

            K93H264Decoder *decoder = nil;
            BOOL userPinnedStill = NO;
            [_stateLock lock];
            decoder = _videoDecoder;
            userPinnedStill = _still444Preferred;
            [_stateLock unlock];

            if (decoder && vf->nal_data && vf->nal_len > 0u) {
                uint64_t t0 = k93_beam_now_us();
                NSError *decErr = nil;
                BOOL ok = NO;
                if (isAVCC) {
                    ok = [decoder decodeAVCCBytes:vf->nal_data
                                           length:vf->nal_len
                                            ptsUs:vf->pts_us
                                       isKeyframe:isKey
                                            error:&decErr];
                } else {
                    ok = [decoder decodeAnnexBBytes:vf->nal_data
                                             length:vf->nal_len
                                              ptsUs:vf->pts_us
                                              error:&decErr];
                }
                uint64_t t1 = k93_beam_now_us();
                float decMs = (t1 >= t0) ? (float)((double)(t1 - t0) / 1000.0) : 0.0f;

                [_stateLock lock];
                _lastDecodeMs = (_lastDecodeMs <= 0.0f)
                    ? decMs
                    : (_lastDecodeMs * 0.75f + decMs * 0.25f);
                if (ok) {
                    _framesDecoded++;
                }
                [_stateLock unlock];

                if (ok) {
                    [self recordFirstFrameIfNeeded:(isKey ? @"h264_idr" : @"h264_p")];
                }

                if (!ok || pkt->needs_keyframe) {
                    [self maybeRequestKeyframeThrottled:client reason:K93_BEAM_KF_DECODER];
                }
            } else if (pkt->needs_keyframe) {
                [self maybeRequestKeyframeThrottled:client reason:K93_BEAM_KF_PKT_LOSS];
            }

            /* Seamlessly switch back to hardware H.264 view when active motion resumes */
            if (!isIdle) {
                (void)userPinnedStill;
                [self updateStill444Active:NO];
            }

            id<K93DeskBackendDelegate> del = self.delegate;
            if ([del respondsToSelector:@selector(deskBackend:didReceiveVideoFrame:)]) {
                K93DeskVideoFrame df;
                memset(&df, 0, sizeof(df));
                df.data        = vf->nal_data;
                df.length      = vf->nal_len;
                df.format      = isAVCC ? K93_DESK_VIDEO_H264_AVCC : K93_DESK_VIDEO_H264_ANNEXB;
                df.pts_us      = vf->pts_us;
                df.frame_index = vf->frame_id;
                df.width       = vf->width;
                df.height      = vf->height;
                df.is_keyframe = isKey ? true : false;
                df.flags       = K93_DESK_VIDEO_FLAG_NONE;
                if (isKey) {
                    df.flags |= K93_DESK_VIDEO_FLAG_KEYFRAME;
                }
                if ((vf->flags & K93_BEAM_HDR_FLAG_SPS_PPS) != 0u) {
                    df.flags |= K93_DESK_VIDEO_FLAG_HAS_SPSPPS;
                }
                if (pkt->needs_keyframe) {
                    df.flags |= K93_DESK_VIDEO_FLAG_DISCONTINUITY;
                }
                [del deskBackend:self didReceiveVideoFrame:&df];
            }
            break;
        }

        case K93_BEAM_MSG_STILL_444: {
            const K93BeamStillTile *ti = &pkt->body.tile.info;
            const uint8_t *pixels = pkt->body.tile.pixels;
            size_t pixelLen = pkt->body.tile.pixel_len;
            if (!pixels || pixelLen == 0u) {
                break;
            }

            uint16_t fbW = self.negotiatedWidth ? self.negotiatedWidth : K93_BEAM_DEFAULT_WIDTH;
            uint16_t fbH = self.negotiatedHeight ? self.negotiatedHeight : K93_BEAM_DEFAULT_HEIGHT;
            uint16_t tileW = ti->width;
            uint16_t tileH = ti->height;
            size_t stride = (size_t)tileW * 4u;
            BOOL isBGRA = (ti->pixel_format == K93_BEAM_PIXFMT_BGRA8888);
            BOOL isFull = ((ti->tile_flags & K93_BEAM_TILE_FLAG_FULL_FRAME) != 0u) ||
                          (ti->x == 0u && ti->y == 0u && tileW == fbW && tileH == fbH);
            BOOL isFinal = ((ti->tile_flags & K93_BEAM_TILE_FLAG_FINAL) != 0u) || isFull;

            K93GLESFramebufferRenderer *renderer = nil;
            NSInteger slotIdx = -1;
            uint8_t *slotBuf = NULL;
            uint64_t gen = 0u;
            uint64_t tTile0 = k93_beam_now_us();

            [_stateLock lock];
            _still444TilesCount++;
            renderer = _framebufferRenderer;
            gen = _sessionGen;
            if (renderer && !_stopRequested && pixelLen <= K93_BEAM_MAX_TILE_RAW_BYTES) {
                for (size_t i = 0u; i < K93_BEAM_TILE_RING_SLOTS; i++) {
                    if (!_tileRing[i].inUse) {
                        slotIdx = (NSInteger)i;
                        break;
                    }
                }
                if (slotIdx >= 0) {
                    K93BeamTileSlot *slot = &_tileRing[slotIdx];
                    if (slot->cap < pixelLen) {
                        size_t totalCap = 0u;
                        for (size_t i = 0u; i < K93_BEAM_TILE_RING_SLOTS; i++) {
                            if ((NSInteger)i != slotIdx) {
                                totalCap += _tileRing[i].cap;
                            }
                        }
                        if (totalCap + pixelLen > K93_BEAM_TILE_RING_MAX_BYTES) {
                            /* Reclaim idle peer slots before allocating to respect strict 4 MB ceiling */
                            for (size_t i = 0u; i < K93_BEAM_TILE_RING_SLOTS &&
                                 (totalCap + pixelLen > K93_BEAM_TILE_RING_MAX_BYTES); i++) {
                                if ((NSInteger)i != slotIdx && !_tileRing[i].inUse && _tileRing[i].buf != NULL) {
                                    totalCap -= _tileRing[i].cap;
                                    free(_tileRing[i].buf);
                                    _tileRing[i].buf = NULL;
                                    _tileRing[i].cap = 0u;
                                }
                            }
                        }
                        if (totalCap + pixelLen <= K93_BEAM_TILE_RING_MAX_BYTES) {
                            uint8_t *nb = (uint8_t *)realloc(slot->buf, pixelLen);
                            if (nb != NULL) {
                                slot->buf = nb;
                                slot->cap = pixelLen;
                            } else {
                                slotIdx = -1;
                            }
                        } else {
                            slotIdx = -1;
                        }
                    }
                    if (slotIdx >= 0) {
                        slot->inUse = YES;
                        slot->freeWhenDone = NO;
                        slotBuf = slot->buf;
                        _inflightTiles++;
                    }
                }
            }
            [_stateLock unlock];

            [self recordFirstFrameIfNeeded:@"still_444"];

            if (slotIdx >= 0 && slotBuf != NULL && renderer) {
                /* Steady-state zero-alloc for <=512 KiB bands; oversized tiles auto-free after upload */
                memcpy(slotBuf, pixels, pixelLen);
                CGRect dirtyRect = CGRectMake((CGFloat)ti->x,
                                              (CGFloat)ti->y,
                                              (CGFloat)tileW,
                                              (CGFloat)tileH);
                K93GLESPixelFormat glFmt = isBGRA ? K93GLESPixelFormatBGRA8 : K93GLESPixelFormatRGBA8;
                __weak typeof(self) weakSelf = self;
                dispatch_async(dispatch_get_main_queue(), ^{
                    @autoreleasepool {
                        K93BeamBackend *strongSelf = weakSelf;
                        if (!strongSelf) {
                            return;
                        }
                        BOOL stillCurrent = NO;
                        [strongSelf->_stateLock lock];
                        stillCurrent = (!strongSelf->_stopRequested && strongSelf->_sessionGen == gen);
                        [strongSelf->_stateLock unlock];

                        BOOL uploaded = NO;
                        if (stillCurrent && renderer.glesContext != nil && !renderer.glesContext.backgrounded) {
                            if (renderer.textureID == 0 ||
                                renderer.framebufferWidth != (NSInteger)fbW ||
                                renderer.framebufferHeight != (NSInteger)fbH ||
                                renderer.pixelFormat != glFmt) {
                                renderer.filterMode = K93GLESFilterModeNearest;
                                [renderer configureWithWidth:(NSInteger)fbW
                                                      height:(NSInteger)fbH
                                                 pixelFormat:glFmt];
                            }
                            if (renderer.textureID != 0) {
                                [renderer updateDirtyRect:dirtyRect
                                                   pixels:slotBuf
                                                   stride:stride];
                                uploaded = YES;
                            }
                        }

                        uint64_t tTile1 = k93_beam_now_us();
                        float tileMs = (tTile1 >= tTile0) ? (float)((double)(tTile1 - tTile0) / 1000.0) : 0.0f;

                        [strongSelf->_stateLock lock];
                        K93BeamTileSlot *doneSlot = &strongSelf->_tileRing[slotIdx];
                        doneSlot->inUse = NO;
                        if (doneSlot->freeWhenDone ||
                            strongSelf->_stopRequested ||
                            doneSlot->cap > K93_BEAM_TILE_RING_RETAIN_BYTES) {
                            free(doneSlot->buf);
                            doneSlot->buf = NULL;
                            doneSlot->cap = 0u;
                            doneSlot->freeWhenDone = NO;
                        }
                        if (strongSelf->_inflightTiles > 0) {
                            strongSelf->_inflightTiles--;
                        }
                        if (stillCurrent && uploaded) {
                            strongSelf->_lastUploadMs = (strongSelf->_lastUploadMs <= 0.0f)
                                ? tileMs
                                : (strongSelf->_lastUploadMs * 0.75f + tileMs * 0.25f);
                        }
                        [strongSelf->_stateLock unlock];

                        if (stillCurrent && uploaded) {
                            [[K93DeskTelemetry sharedTelemetry] recordStill444TileForProtocol:K93_DESK_PROTO_BEAM
                                                                                        width:tileW
                                                                                       height:tileH
                                                                                     uploadMs:tileMs];
                            /* Switch from H.264 view to 4:4:4 GLES view only once final band is uploaded */
                            if (isFinal) {
                                [strongSelf updateStill444Active:YES];
                            }
                        }
                    }
                });
            } else if (renderer == nil) {
                /* Headless / benchmark path with no GLES renderer attached */
                [[K93DeskTelemetry sharedTelemetry] recordStill444TileForProtocol:K93_DESK_PROTO_BEAM
                                                                            width:tileW
                                                                           height:tileH
                                                                         uploadMs:0.0f];
                if (isFinal) {
                    [self updateStill444Active:YES];
                }
            }

            id<K93DeskBackendDelegate> del = self.delegate;
            if ([del respondsToSelector:@selector(deskBackend:didReceiveDirtyRect:)]) {
                K93DeskDirtyRect dr;
                memset(&dr, 0, sizeof(dr));
                dr.x                   = ti->x;
                dr.y                   = ti->y;
                dr.width               = tileW;
                dr.height              = tileH;
                dr.fb_width            = fbW;
                dr.fb_height           = fbH;
                dr.pixels              = pixels;
                dr.stride_bytes        = stride;
                dr.data_len            = pixelLen;
                dr.pixel_format        = isBGRA ? K93_DESK_PIXFMT_BGRA8 : K93_DESK_PIXFMT_RGBA8;
                dr.is_full_frame       = isFull ? true : false;
                dr.is_still_refinement = true;
                [del deskBackend:self didReceiveDirtyRect:&dr];
            }
            break;
        }

        case K93_BEAM_MSG_AUDIO_PCM: {
            const K93BeamAudioChunk *ac = &pkt->body.audio;
            K93AudioEngine *audio = nil;
            BOOL audioWanted = NO;
            BOOL needsStart = NO;
            [_stateLock lock];
            audio = _audioEngine;
            audioWanted = _profile.audio_enabled ? YES : NO;
            if (audio && audioWanted && !_audioStarted) {
                needsStart = YES;
                _audioStarted = YES;
            }
            [_stateLock unlock];

            if (audio && audioWanted && ac->pcm_data && ac->pcm_len > 0u) {
                if (needsStart && !audio.isPlaying) {
                    (void)[audio startPlaybackError:NULL];
                }
                [audio writePlaybackPCM:ac->pcm_data byteLength:ac->pcm_len];
            }

            id<K93DeskBackendDelegate> del = self.delegate;
            if ([del respondsToSelector:@selector(deskBackend:didReceiveAudioPCM:)]) {
                K93DeskAudioPacket ap;
                ap.pcm_bytes   = ac->pcm_data;
                ap.byte_length = ac->pcm_len;
                ap.sample_rate = ac->sample_rate;
                ap.channels    = ac->channels;
                ap.pts_us      = ac->pts_us;
                [del deskBackend:self didReceiveAudioPCM:&ap];
            }
            break;
        }

        default:
            break;
    }
}

- (void)maybeRequestKeyframeThrottled:(K93BeamClient *)client reason:(uint32_t)reason {
    uint64_t now = k93_beam_now_us();
    BOOL send = NO;
    [_stateLock lock];
    if (now < _lastKeyframeReqUs || now - _lastKeyframeReqUs >= 250000u) {
        _lastKeyframeReqUs = now;
        send = YES;
    }
    [_stateLock unlock];
    if (send && client) {
        (void)k93_beam_client_send_keyframe_req(client, reason);
        [[K93DeskTelemetry sharedTelemetry] recordKeyframeRequestForProtocol:K93_DESK_PROTO_BEAM
                                                                      reason:k93_beam_keyframe_reason_str(reason)];
    }
}

#pragma mark - Input, Keyframe, Still-4:4:4 Toggle & Stats

- (BOOL)flushPendingPointerLocked:(uint64_t)nowUs {
    if (!_hasPendingPointer || !_client || !k93_beam_client_is_connected(_client)) {
        _hasPendingPointer = NO;
        return YES;
    }
    K93BeamInputEvent pev;
    memset(&pev, 0, sizeof(pev));
    pev.buttons      = _pendingPointer.button_mask;
    pev.modifiers    = _pendingPointer.modifiers;
    pev.client_ts_ms = (uint32_t)((nowUs / 1000u) & 0xFFFFFFFFu);
    if (_pendingPointer.kind == K93_DESK_INPUT_POINTER_REL) {
        pev.kind    = K93_BEAM_INPUT_MOUSE_REL;
        pev.x_or_dx = k93_beam_clamp_i16(_pendingPointer.dx);
        pev.y_or_dy = k93_beam_clamp_i16(_pendingPointer.dy);
    } else {
        pev.kind    = K93_BEAM_INPUT_MOUSE_ABS;
        pev.x_or_dx = k93_beam_clamp_i16(_pendingPointer.x);
        pev.y_or_dy = k93_beam_clamp_i16(_pendingPointer.y);
    }
    _hasPendingPointer = NO;
    _lastPointerSentUs = nowUs;
    return (k93_beam_client_send_input(_client, &pev) == K93_BEAM_OK);
}

- (void)flushPendingPointerIfAged:(uint64_t)nowUs {
    [_clientAccessLock lock];
    if (_hasPendingPointer &&
        (_lastPointerSentUs == 0u || nowUs < _lastPointerSentUs ||
         (nowUs - _lastPointerSentUs) >= K93_BEAM_POINTER_COALESCE_US)) {
        (void)[self flushPendingPointerLocked:nowUs];
    }
    [_clientAccessLock unlock];
}

- (BOOL)sendInputEvent:(const K93DeskInputEvent *)event {
    if (!event) {
        return NO;
    }

    uint64_t nowUs = k93_beam_now_us();
    uint32_t tsMs = (uint32_t)((nowUs / 1000u) & 0xFFFFFFFFu);

    /* 60 Hz (16 ms) pointer-move coalescing so touch drags never queue stale packets. */
    if (event->kind == K93_DESK_INPUT_POINTER_ABS ||
        event->kind == K93_DESK_INPUT_POINTER_REL) {
        BOOL ok = NO;
        [_clientAccessLock lock];
        if (!_client || !k93_beam_client_is_connected(_client)) {
            [_clientAccessLock unlock];
            return NO;
        }
        BOOL readyNow = (!_hasPendingPointer &&
                         (_lastPointerSentUs == 0u || nowUs < _lastPointerSentUs ||
                          (nowUs - _lastPointerSentUs) >= K93_BEAM_POINTER_COALESCE_US));
        if (readyNow) {
            K93BeamInputEvent pev;
            memset(&pev, 0, sizeof(pev));
            pev.buttons      = event->button_mask;
            pev.modifiers    = event->modifiers;
            pev.client_ts_ms = tsMs;
            if (event->kind == K93_DESK_INPUT_POINTER_REL) {
                pev.kind    = K93_BEAM_INPUT_MOUSE_REL;
                pev.x_or_dx = k93_beam_clamp_i16(event->dx);
                pev.y_or_dy = k93_beam_clamp_i16(event->dy);
            } else {
                pev.kind    = K93_BEAM_INPUT_MOUSE_ABS;
                pev.x_or_dx = k93_beam_clamp_i16(event->x);
                pev.y_or_dy = k93_beam_clamp_i16(event->y);
            }
            _lastPointerSentUs = nowUs;
            ok = (k93_beam_client_send_input(_client, &pev) == K93_BEAM_OK);
        } else {
            if (_hasPendingPointer && _pendingPointer.kind != event->kind) {
                (void)[self flushPendingPointerLocked:nowUs];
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
            ok = YES;
        }
        [_clientAccessLock unlock];
        return ok;
    }

    if (event->kind == K93_DESK_INPUT_TEXT_UTF8) {
        size_t len = event->utf8_len;
        if (len > K93_DESK_MAX_UTF8_TEXT) {
            len = K93_DESK_MAX_UTF8_TEXT;
        }
        size_t pos = 0u;
        BOOL allOk = YES;
        [_clientAccessLock lock];
        if (!_client || !k93_beam_client_is_connected(_client)) {
            [_clientAccessLock unlock];
            return NO;
        }
        (void)[self flushPendingPointerLocked:nowUs];
        while (pos < len) {
            uint32_t cp = 0u;
            size_t step = k93_beam_decode_utf8_one((const uint8_t *)event->utf8_text + pos,
                                                   len - pos,
                                                   &cp);
            if (step == 0u) {
                break;
            }
            pos += step;
            K93BeamInputEvent bev;
            memset(&bev, 0, sizeof(bev));
            bev.kind         = K93_BEAM_INPUT_UTF32;
            bev.action       = K93_BEAM_ACTION_DOWN;
            bev.modifiers    = event->modifiers;
            bev.code         = cp;
            bev.client_ts_ms = tsMs;
            if (k93_beam_client_send_input(_client, &bev) != K93_BEAM_OK) {
                allOk = NO;
                break;
            }
        }
        [_clientAccessLock unlock];
        return allOk;
    }

    K93BeamInputEvent bev;
    memset(&bev, 0, sizeof(bev));
    bev.buttons      = event->button_mask;
    bev.modifiers    = event->modifiers;
    bev.client_ts_ms = tsMs;

    switch (event->kind) {
        case K93_DESK_INPUT_POINTER_BUTTON:
            bev.kind    = K93_BEAM_INPUT_MOUSE_BUTTON;
            bev.action  = event->pressed ? K93_BEAM_ACTION_DOWN : K93_BEAM_ACTION_UP;
            bev.x_or_dx = k93_beam_clamp_i16(event->x);
            bev.y_or_dy = k93_beam_clamp_i16(event->y);
            bev.code    = (uint32_t)event->button_changed;
            break;

        case K93_DESK_INPUT_POINTER_WHEEL:
            bev.kind    = K93_BEAM_INPUT_SCROLL;
            bev.action  = K93_BEAM_ACTION_NONE;
            bev.x_or_dx = event->wheel_x;
            bev.y_or_dy = event->wheel_y;
            break;

        case K93_DESK_INPUT_KEY: {
            bev.kind   = K93_BEAM_INPUT_KEY;
            bev.action = event->pressed ? K93_BEAM_ACTION_DOWN : K93_BEAM_ACTION_UP;
            uint16_t scEncoded = (uint16_t)(event->scancode & 0x7FFFu);
            if (event->key_extended) {
                scEncoded |= 0x8000u;
            }
            bev.x_or_dx = (int16_t)scEncoded;
            bev.y_or_dy = (int16_t)event->vk_code;
            bev.code    = (event->keysym != 0u)
                              ? event->keysym
                              : ((event->vk_code != 0u) ? (uint32_t)event->vk_code
                                                        : (uint32_t)event->scancode);
            break;
        }

        case K93_DESK_INPUT_SPECIAL_COMBO:
            bev.kind   = K93_BEAM_INPUT_SPECIAL;
            bev.action = K93_BEAM_ACTION_DOWN;
            switch (event->combo) {
                case K93_DESK_COMBO_CTRL_ALT_DEL: bev.code = K93_BEAM_SPECIAL_CAD; break;
                case K93_DESK_COMBO_ALT_TAB:      bev.code = K93_BEAM_SPECIAL_ALTTAB; break;
                case K93_DESK_COMBO_WIN_KEY:      bev.code = K93_BEAM_SPECIAL_WINKEY; break;
                case K93_DESK_COMBO_ESC:          bev.code = K93_BEAM_SPECIAL_ESC; break;
                case K93_DESK_COMBO_PRINT_SCREEN: bev.code = K93_BEAM_SPECIAL_PRINTSCREEN; break;
                case K93_DESK_COMBO_CTRL_C:       bev.code = K93_BEAM_SPECIAL_CTRL_C; break;
                case K93_DESK_COMBO_CTRL_V:       bev.code = K93_BEAM_SPECIAL_CTRL_V; break;
                default:                          return NO;
            }
            break;

        case K93_DESK_INPUT_CLIPBOARD:
        default:
            return NO;
    }

    BOOL sent = NO;
    [_clientAccessLock lock];
    if (_client && k93_beam_client_is_connected(_client)) {
        /* Flush pending coalesced pointer position BEFORE button/wheel/key events. */
        (void)[self flushPendingPointerLocked:nowUs];
        sent = (k93_beam_client_send_input(_client, &bev) == K93_BEAM_OK);
    }
    [_clientAccessLock unlock];
    return sent;
}

- (void)requestKeyframe {
    BOOL sent = NO;
    [_clientAccessLock lock];
    if (_client && k93_beam_client_is_connected(_client)) {
        sent = (k93_beam_client_send_keyframe_req(_client, K93_BEAM_KF_MANUAL) == K93_BEAM_OK);
    }
    [_clientAccessLock unlock];
    if (sent) {
        [[K93DeskTelemetry sharedTelemetry] recordKeyframeRequestForProtocol:K93_DESK_PROTO_BEAM
                                                                      reason:@"manual"];
    }
}

- (BOOL)toggleStill444Mode:(BOOL)enabled {
    [_stateLock lock];
    _still444Preferred = enabled;
    [_stateLock unlock];

    BOOL connected = NO;
    int rc = K93_BEAM_OK;
    [_clientAccessLock lock];
    if (_client && k93_beam_client_is_connected(_client)) {
        connected = YES;
        rc = k93_beam_client_set_still_444(_client, enabled ? true : false, enabled ? true : false);
        if (rc == K93_BEAM_OK && !enabled) {
            (void)k93_beam_client_send_keyframe_req(_client, K93_BEAM_KF_MANUAL);
        }
    }
    [_clientAccessLock unlock];

    if (!connected) {
        [self updateStill444Active:enabled];
        return YES;
    }
    if (rc != K93_BEAM_OK) {
        return NO;
    }
    [self updateStill444Active:enabled];
    return YES;
}

- (BOOL)requestRemoteResolutionWidth:(uint16_t)width height:(uint16_t)height {
    BOOL ok = NO;
    [_clientAccessLock lock];
    if (_client && k93_beam_client_is_connected(_client)) {
        ok = (k93_beam_client_request_resolution(_client, width, height) == K93_BEAM_OK);
    }
    [_clientAccessLock unlock];
    return ok;
}

- (void)handleMemoryWarningTier:(NSInteger)tier {
    K93H264Decoder *decoder = nil;
    K93GLESFramebufferRenderer *renderer = nil;

    BOOL deferClientTrim = NO;

    [_stateLock lock];
    decoder = _videoDecoder;
    renderer = _framebufferRenderer;
    if (tier >= 1) {
        if (_workerRunning) {
            _trimClientBuffersPending = YES;
            deferClientTrim = YES;
        }
        for (size_t i = 0u; i < K93_BEAM_TILE_RING_SLOTS; i++) {
            if (_tileRing[i].inUse) {
                _tileRing[i].freeWhenDone = YES;
            } else if (_tileRing[i].buf != NULL) {
                free(_tileRing[i].buf);
                _tileRing[i].buf = NULL;
                _tileRing[i].cap = 0u;
                _tileRing[i].freeWhenDone = NO;
            }
        }
    }
    [_stateLock unlock];

    if (tier >= 1) {
        if (!deferClientTrim) {
            [_clientAccessLock lock];
            if (_client) {
                k93_beam_client_trim_buffers(_client);
            }
            [_clientAccessLock unlock];
        }

        if (decoder) {
            [decoder trimMemory];
        }
        if (renderer) {
            dispatch_async(dispatch_get_main_queue(), ^{
                @autoreleasepool {
                    [renderer trimScratchBuffer];
                }
            });
        }
    }

    if (tier >= 2) {
        if (decoder) {
            [decoder flush];
        }
        [self requestKeyframe];
    }
}

- (K93DeskSessionStats)currentStats {
    K93DeskSessionStats st;
    memset(&st, 0, sizeof(st));
    st.protocol = K93_DESK_PROTO_BEAM;

    [_stateLock lock];
    st.state          = _connectionState;
    st.is_still_444   = _still444Active ? true : false;
    st.using_h264     = (!_still444Active && _connectionState == K93_DESK_STATE_STREAMING);
    st.is_wired_usb   = _profile.wired_usb_loopback;
    st.frames_decoded = _framesDecoded;
    st.decode_ms      = _lastDecodeMs;
    st.upload_ms      = _lastUploadMs;
    st.still444_tiles = _still444TilesCount;
    st.video_width    = self.negotiatedWidth ? self.negotiatedWidth : _profile.width;
    st.video_height   = self.negotiatedHeight ? self.negotiatedHeight : _profile.height;
    snprintf(st.status_message, sizeof(st.status_message), "%s", _statusMessage);
    [_stateLock unlock];

    K93BeamStats bs;
    memset(&bs, 0, sizeof(bs));
    BOOL hasClient = NO;
    [_clientAccessLock lock];
    if (_client) {
        k93_beam_client_get_stats(_client, &bs);
        hasClient = YES;
    }
    [_clientAccessLock unlock];

    if (hasClient) {
        st.fps                  = bs.current_fps;
        st.bitrate_kbps         = bs.current_bitrate_kbps;
        st.rtt_ms               = (float)((double)bs.smoothed_rtt_us / 1000.0);
        st.dropped_frames       = bs.dropped_frames;
        st.frames_received      = bs.frames_video;
        st.dirty_rects_received = bs.frames_still_tiles;
        if (bs.frames_still_tiles > st.still444_tiles) {
            st.still444_tiles   = bs.frames_still_tiles;
        }
        st.bytes_received       = bs.bytes_rx;
        st.bytes_sent           = bs.bytes_tx;
        st.is_tls_encrypted     = bs.is_encrypted;
    }

    if (st.is_still_444) {
        snprintf(st.mode_name, sizeof(st.mode_name), "K93Beam 4:4:4 Still");
    } else if (st.is_tls_encrypted) {
        snprintf(st.mode_name, sizeof(st.mode_name), "K93Beam TLS H.264");
    } else {
        snprintf(st.mode_name, sizeof(st.mode_name), "K93Beam LAN H.264");
    }
    return st;
}

@end
