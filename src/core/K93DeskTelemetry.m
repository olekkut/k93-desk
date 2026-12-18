/*
 * K93DeskTelemetry.m
 * K93Desk v1.3.0 - Deep Postmortem Telemetry & Flight Recorder Implementation
 *
 * Backed by K93ApplianceKit v2.0.0 K93TelemetryRecorder / K93TelemetryCore
 * and K93LANServer for optional read-only LAN HTTP postmortem log pulls.
 */

#import "core/K93DeskTelemetry.h"
#import "core/K93DeskBackendProtocol.h"
#import <K93ApplianceKit.h>
#import "runtime/K93TelemetryRecorder.h"
#include "net/K93LANServer.h"

#include <errno.h>
#include <math.h>
#include <mach/mach.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>

NSString * const K93DeskTelemetryLANServerDidChangeNotification =
    @"K93DeskTelemetryLANServerDidChangeNotification";

static const uint64_t kK93DeskPerfMinIntervalUs       = 1000000ULL; /* 1.0s periodic perf cadence */
static const uint64_t kK93DeskStillTileLogMinInterval = 1000000ULL; /* Max 1 tile event/sec in JSONL */

static uint64_t k93_desk_tel_now_us(void) {
    struct timeval tv;
    memset(&tv, 0, sizeof(tv));
    if (gettimeofday(&tv, NULL) != 0) {
        return 0u;
    }
    return (uint64_t)tv.tv_sec * 1000000ULL + (uint64_t)tv.tv_usec;
}

static NSString *k93_desk_tel_subsystem(K93DeskProtocolKind protocol) {
    switch (protocol) {
        case K93_DESK_PROTO_MOONLIGHT: return @"moonlight";
        case K93_DESK_PROTO_RDP:       return @"rdp";
        case K93_DESK_PROTO_VNC:       return @"vnc";
        case K93_DESK_PROTO_RUSTDESK:  return @"rustdesk";
        case K93_DESK_PROTO_BEAM:      return @"k93beam";
        default:                       return @"session";
    }
}

static void k93_desk_tel_health_route(const K93ServerRequest *req,
                                      K93ServerResponse *res,
                                      void *user_ctx) {
    (void)user_ctx;
    if (!req || !res) {
        return;
    }
    if (req->method && strcmp(req->method, "GET") != 0 && strcmp(req->method, "HEAD") != 0) {
        (void)k93_server_send_json(res, 405, "{\"error\":\"method_not_allowed\"}");
        return;
    }
    static const char kHealthJSON[] =
        "{\"app\":\"K93Desk\",\"version\":\"" K93_DESK_VERSION_STRING "\","
        "\"readonly\":true,\"endpoints\":["
        "\"/api/telemetry/sessions\","
        "\"/api/telemetry/latest\","
        "\"/api/telemetry/export/<id>\"]}";
    (void)k93_server_send_json(res, 200, kHealthJSON);
}

static NSString *k93_desk_tel_default_base_directory(void) {
    NSFileManager *fm = [NSFileManager defaultManager];
    BOOL isDir = NO;
    /* Persist consistently under /var/mobile/Documents/K93Desk on iOS devices
     * whether launched from SpringBoard (mobile) or via SSH CLI bench/self-test (root). */
    if ([fm fileExistsAtPath:@"/var/mobile/Documents" isDirectory:&isDir] && isDir) {
        return @"/var/mobile/Documents/K93Desk";
    }
    NSArray<NSString *> *docs =
        NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    NSString *docsDir = (docs.count > 0 && docs.firstObject.length > 0)
        ? docs.firstObject
        : NSTemporaryDirectory();
    if ([docsDir.lastPathComponent isEqualToString:@"K93Desk"]) {
        return docsDir;
    }
    return [docsDir stringByAppendingPathComponent:@"K93Desk"];
}

static float k93_desk_tel_mach_rss_mb(void) {
    uint64_t rssBytes = [[K93MemoryCoordinator sharedCoordinator] currentRSSBytes];
    if (rssBytes > 0u) {
        return (float)((double)rssBytes / (1024.0 * 1024.0));
    }
    struct mach_task_basic_info info;
    mach_msg_type_number_t count = MACH_TASK_BASIC_INFO_COUNT;
    memset(&info, 0, sizeof(info));
    if (task_info(mach_task_self(), MACH_TASK_BASIC_INFO, (task_info_t)&info, &count) == KERN_SUCCESS) {
        return (float)((double)info.resident_size / (1024.0 * 1024.0));
    }
    return 0.0f;
}

static void k93_desk_tel_stream_cb(const K93StreamTelemetryEvent *ev, void *user_ctx);

@interface K93DeskTelemetry () {
    NSLock *_lock;
    K93TelemetryRecorder *_recorder;
    NSString *_baseDirectory;

    /* Active remote session postmortem state */
    BOOL _sessionActive;
    K93DeskProtocolKind _sessionProtocol;
    K93DeskHostPreset _sessionPreset;
    NSString *_sessionHost;
    uint16_t _sessionPort;
    uint64_t _sessionStartUs;
    uint64_t _lastPerfEmitUs;
    uint64_t _lastStillTileLogUs;
    uint64_t _prevDroppedFrames;
    uint64_t _pendingKeyframeDelta;
    uint64_t _still444TilesTotal;
    double _stageMs[9];
    NSString *_authMethod;
    int32_t _authSecurityCode;
    BOOL _tlsActive;
    NSInteger _lastErrorCode;
    int _lastErrno;
    NSString *_lastErrorStage;
    NSString *_lastServerReason;
    float _startRSSMB;
    float _peakRSSMB;
    double _fpsSum;
    uint64_t _fpsCount;
    double _rttSum;
    uint64_t _rttCount;
    double _decodeSum;
    uint64_t _decodeCount;
    double _uploadSum;
    uint64_t _uploadCount;
    double _mbpsSum;
    uint64_t _mbpsCount;
    uint64_t _lastFramesReceived;
    uint64_t _lastFramesDecoded;
    uint64_t _lastDroppedFrames;
    uint64_t _lastBytesReceived;
    uint64_t _lastBytesSent;
    NSDictionary<NSString *, id> *_lastPostmortemSummary;

    /* Optional read-only LAN HTTP server */
    K93LANServer *_lanServer;
    BOOL _lanServerRunning;
    uint16_t _lanServerPort;
    NSString *_lanBindAddress;
}
- (void)handleStreamTelemetryEvent:(const K93StreamTelemetryEvent *)ev;
@end

@implementation K93DeskTelemetry

+ (instancetype)sharedTelemetry {
    static K93DeskTelemetry *shared = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        shared = [[K93DeskTelemetry alloc] initSharedInstance];
    });
    return shared;
}

+ (float)currentRSSMB {
    return k93_desk_tel_mach_rss_mb();
}

- (instancetype)initSharedInstance {
    self = [super init];
    if (self) {
        _lock = [[NSLock alloc] init];
        [self resetSessionAccumulatorsLocked];

        NSString *defaultBase = k93_desk_tel_default_base_directory();
        _recorder = [K93TelemetryRecorder configureSharedRecorderWithAppName:@"K93Desk"
                                                                  appVersion:@K93_DESK_VERSION_STRING
                                                               baseDirectory:defaultBase];
        _baseDirectory = [defaultBase copy];
        [_recorder installCrashAndExceptionHandlers];
        [_recorder startObservingMemoryAndLifecycle];
        [[K93NetClient sharedClient] attachTelemetryRecorder:_recorder];
        k93_stream_set_global_telemetry_cb(k93_desk_tel_stream_cb, (__bridge void *)self);

        [_recorder logLevel:K93_TELEMETRY_LEVEL_INFO
                   category:K93_TELEMETRY_CAT_LIFECYCLE
                  subsystem:@"k93desk"
                      event:@"telemetry_initialized"
                    message:@"K93Desk deep telemetry flight recorder online"
                     fields:@{
                         @"version": @K93_DESK_VERSION_STRING,
                         @"rss_mb": @(round((double)k93_desk_tel_mach_rss_mb() * 100.0) / 100.0),
                         @"recovered_crash": @(_recorder.hasRecoveredCrashBreadcrumb)
                     }];
    }
    return self;
}

- (instancetype)init {
    return [self initWithBaseDirectory:nil];
}

- (instancetype)initWithBaseDirectory:(nullable NSString *)baseDirectory {
    self = [super init];
    if (self) {
        _lock = [[NSLock alloc] init];
        [self resetSessionAccumulatorsLocked];

        _recorder = [[K93TelemetryRecorder alloc] initWithAppName:@"K93Desk"
                                                       appVersion:@K93_DESK_VERSION_STRING
                                                    baseDirectory:baseDirectory];
        _baseDirectory = baseDirectory.length > 0
            ? [baseDirectory copy]
            : ([_recorder.telemetryDirectory stringByDeletingLastPathComponent] ?: @"");
    }
    return self;
}

- (void)dealloc {
    [self stopLANServer];
    [_recorder clearEphemeralSecrets];
    [_recorder flush];
}

#pragma mark - Internal Accumulators

- (void)resetSessionAccumulatorsLocked {
    _sessionActive = NO;
    _sessionProtocol = K93_DESK_PROTO_BEAM;
    _sessionPreset = K93_DESK_PRESET_K93BEAM_LAN;
    _sessionHost = nil;
    _sessionPort = 0u;
    _sessionStartUs = 0u;
    _lastPerfEmitUs = 0u;
    _lastStillTileLogUs = 0u;
    _prevDroppedFrames = 0u;
    _pendingKeyframeDelta = 0u;
    _still444TilesTotal = 0u;
    for (size_t i = 0u; i < 9u; i++) {
        _stageMs[i] = -1.0;
    }
    _authMethod = nil;
    _authSecurityCode = 0;
    _tlsActive = NO;
    _lastErrorCode = 0;
    _lastErrno = 0;
    _lastErrorStage = nil;
    _lastServerReason = nil;
    _startRSSMB = 0.0f;
    _peakRSSMB = 0.0f;
    _fpsSum = 0.0;
    _fpsCount = 0u;
    _rttSum = 0.0;
    _rttCount = 0u;
    _decodeSum = 0.0;
    _decodeCount = 0u;
    _uploadSum = 0.0;
    _uploadCount = 0u;
    _mbpsSum = 0.0;
    _mbpsCount = 0u;
    _lastFramesReceived = 0u;
    _lastFramesDecoded = 0u;
    _lastDroppedFrames = 0u;
    _lastBytesReceived = 0u;
    _lastBytesSent = 0u;
}

#pragma mark - Read-Only Properties

- (nullable K93TelemetryRecorder *)recorder {
    return _recorder;
}

- (NSString *)baseDirectory {
    return _baseDirectory ?: @"";
}

- (NSString *)telemetryDirectory {
    return _recorder.telemetryDirectory ?: @"";
}

- (nullable NSString *)currentSessionFilePath {
    NSString *p = _recorder.activeSessionPath;
    return p.length > 0 ? p : nil;
}

- (nullable NSDictionary<NSString *, id> *)lastPostmortemSummary {
    [_lock lock];
    NSDictionary<NSString *, id> *copy = [_lastPostmortemSummary copy];
    [_lock unlock];
    return copy;
}

- (BOOL)lanServerRunning {
    [_lock lock];
    BOOL running = _lanServerRunning;
    [_lock unlock];
    return running;
}

- (uint16_t)lanServerPort {
    [_lock lock];
    uint16_t p = _lanServerPort;
    [_lock unlock];
    return p;
}

- (nullable NSString *)lanServerBaseURL {
    [_lock lock];
    BOOL running = _lanServerRunning;
    uint16_t port = _lanServerPort;
    NSString *bindAddr = [_lanBindAddress copy];
    [_lock unlock];

    if (!running || port == 0u) {
        return nil;
    }
    NSString *host = nil;
    if (bindAddr.length > 0 && ![bindAddr isEqualToString:@"0.0.0.0"]) {
        host = bindAddr;
    } else {
        NSString *wifi = [K93KioskController wifiIPv4Address];
        host = (wifi.length > 0 && ![wifi isEqualToString:@"Not connected"]) ? wifi : @"127.0.0.1";
    }
    return [NSString stringWithFormat:@"http://%@:%u", host, (unsigned)port];
}

#pragma mark - Runtime Secret Redaction

- (void)registerEphemeralSecret:(nullable NSString *)secret {
    if (secret.length < 3u) {
        return;
    }
    [_recorder registerEphemeralSecret:secret];
}

- (void)clearEphemeralSecrets {
    [_recorder clearEphemeralSecrets];
}

- (NSString *)redactString:(nullable NSString *)input {
    if (!input) {
        return @"";
    }
    return [_recorder redactString:input];
}

#pragma mark - Session Lifecycle & Sanitized Profile

- (void)beginSessionWithProfile:(const K93DeskHostProfile *)profile {
    if (!profile) {
        return;
    }

    const char *effAddr = k93_desk_effective_host_address(profile);
    uint16_t effPort = k93_desk_effective_host_port(profile);
    NSString *hostStr = (effAddr && effAddr[0] != '\0') ? [NSString stringWithUTF8String:effAddr] : @"";
    NSString *labelStr = (profile->name[0] != '\0') ? [NSString stringWithUTF8String:profile->name] : @"";
    NSString *profileId = (profile->id[0] != '\0') ? [NSString stringWithUTF8String:profile->id] : @"";
    NSString *protoName = [NSString stringWithUTF8String:k93_desk_protocol_name(profile->protocol)] ?: @"Unknown";
    NSString *presetName = [NSString stringWithUTF8String:k93_desk_preset_name(profile->preset)] ?: @"Custom";
    NSString *sub = k93_desk_tel_subsystem(profile->protocol);
    float rssMB = k93_desk_tel_mach_rss_mb();

    /* Register credential for runtime scrubbing (skip if it matches the numeric port). */
    [_recorder clearEphemeralSecrets];
    if (profile->credential_key[0] != '\0') {
        char portBuf[16];
        (void)snprintf(portBuf, sizeof(portBuf), "%u", (unsigned)effPort);
        if (strlen(profile->credential_key) >= 3u && strcmp(profile->credential_key, portBuf) != 0) {
            NSString *cred = [NSString stringWithUTF8String:profile->credential_key];
            if (cred.length >= 3u) {
                [_recorder registerEphemeralSecret:cred];
            }
        }
    }

    [_lock lock];
    [self resetSessionAccumulatorsLocked];
    _sessionActive = YES;
    _sessionProtocol = profile->protocol;
    _sessionPreset = profile->preset;
    _sessionHost = [hostStr copy];
    _sessionPort = effPort;
    _sessionStartUs = k93_desk_tel_now_us();
    _startRSSMB = rssMB;
    _peakRSSMB = rssMB;
    _tlsActive = profile->tls_enabled ? YES : NO;
    [_lock unlock];

    NSDictionary<NSString *, id> *sanitizedFields = @{
        @"profile_id": profileId ?: @"",
        @"label": labelStr ?: @"",
        @"protocol": protoName,
        @"preset": presetName,
        @"host": hostStr ?: @"",
        @"port": @(effPort),
        @"width": @(profile->width),
        @"height": @(profile->height),
        @"fps": @(profile->fps),
        @"bitrate_kbps": @(profile->bitrate_kbps),
        @"tls_enabled": @(profile->tls_enabled ? YES : NO),
        @"tls_allow_tofu": @(profile->tls_allow_tofu ? YES : NO),
        @"has_cert_pin": @(profile->cert_fingerprint_sha256[0] != '\0'),
        @"wired_usb": @(profile->wired_usb_loopback ? YES : NO),
        @"audio_enabled": @(profile->audio_enabled ? YES : NO),
        @"still_444": @(profile->still_444_refinement ? YES : NO),
        @"adaptive_idle": @(profile->adaptive_idle_dropper ? YES : NO),
        @"has_username": @(profile->username[0] != '\0'),
        @"has_credential": @(profile->credential_key[0] != '\0'),
        @"has_relay": @(profile->relay_host[0] != '\0'),
        @"start_rss_mb": @(round((double)rssMB * 100.0) / 100.0)
    };

    NSString *msg = [NSString stringWithFormat:@"Session start %@ (%@) -> %@:%u tls=%d",
                     protoName, presetName, hostStr, (unsigned)effPort, profile->tls_enabled ? 1 : 0];
    [_recorder logLevel:K93_TELEMETRY_LEVEL_INFO
               category:K93_TELEMETRY_CAT_LIFECYCLE
              subsystem:sub
                  event:@"session_profile_summary"
                message:msg
                 fields:sanitizedFields];
    [_recorder recordMetric:K93_TELEMETRY_METRIC_RSS_MB value:(double)rssMB];
}

- (void)recordConnectAttemptForProtocol:(K93DeskProtocolKind)protocol
                                 preset:(K93DeskHostPreset)preset
                                   host:(nullable NSString *)host
                                   port:(uint16_t)port
                             tlsEnabled:(BOOL)tlsEnabled {
    float rssMB = k93_desk_tel_mach_rss_mb();
    NSString *safeHost = host ?: @"";
    NSString *sub = k93_desk_tel_subsystem(protocol);
    NSString *protoName = [NSString stringWithUTF8String:k93_desk_protocol_name(protocol)] ?: @"Unknown";
    NSString *presetName = [NSString stringWithUTF8String:k93_desk_preset_name(preset)] ?: @"Custom";

    [_lock lock];
    if (!_sessionActive) {
        /* Standalone backend/bench launch outside SessionManager */
        [self resetSessionAccumulatorsLocked];
        _sessionActive = YES;
        _sessionProtocol = protocol;
        _sessionPreset = preset;
        _sessionHost = [safeHost copy];
        _sessionPort = port;
        _sessionStartUs = k93_desk_tel_now_us();
        _startRSSMB = rssMB;
        _peakRSSMB = rssMB;
        _tlsActive = tlsEnabled;
    } else {
        if (safeHost.length > 0) {
            _sessionHost = [safeHost copy];
        }
        if (port > 0u) {
            _sessionPort = port;
        }
        if (rssMB > _peakRSSMB) {
            _peakRSSMB = rssMB;
        }
    }
    [_lock unlock];

    NSString *msg = [NSString stringWithFormat:@"Connect attempt %@ -> %@:%u (tls=%d)",
                     protoName, safeHost, (unsigned)port, tlsEnabled ? 1 : 0];
    [_recorder logLevel:K93_TELEMETRY_LEVEL_INFO
               category:K93_TELEMETRY_CAT_NETWORK
              subsystem:sub
                  event:@"connect_attempt"
                message:msg
                 fields:@{
                     @"protocol": protoName,
                     @"preset": presetName,
                     @"host": safeHost,
                     @"port": @(port),
                     @"tls_enabled": @(tlsEnabled),
                     @"rss_mb": @(round((double)rssMB * 100.0) / 100.0)
                 }];
}

- (void)recordStage:(K93DeskTelemetryStage)stage
           protocol:(K93DeskProtocolKind)protocol
         durationMs:(double)durationMs
            success:(BOOL)success
             detail:(nullable NSString *)detail {
    const char *stageCStr = k93_desk_telemetry_stage_name(stage);
    NSString *stageName = [NSString stringWithUTF8String:stageCStr] ?: @"unknown";
    NSString *sub = k93_desk_tel_subsystem(protocol);
    NSString *safeDetail = detail.length > 0 ? [_recorder redactString:detail] : nil;

    NSString *hostCopy = nil;
    uint16_t portCopy = 0u;
    [_lock lock];
    if ((int)stage >= 0 && (int)stage < 9 && durationMs >= 0.0) {
        _stageMs[(int)stage] = durationMs;
    }
    if ((stage == K93_DESK_STAGE_TLS || stage == K93_DESK_STAGE_STARTTLS) && success) {
        _tlsActive = YES;
    }
    hostCopy = [_sessionHost copy];
    portCopy = _sessionPort;
    [_lock unlock];

    [_recorder recordNetworkStage:stageName
                        subsystem:sub
                             host:hostCopy
                             port:portCopy
                       durationMs:durationMs
                        errorCode:(success ? 0 : -1)
                         sysErrno:0
                           detail:safeDetail
                           fields:@{
                               @"stage": stageName,
                               @"success": @(success),
                               @"duration_ms": @(round(durationMs * 100.0) / 100.0)
                           }];
}

- (void)recordAuthNegotiatedForProtocol:(K93DeskProtocolKind)protocol
                                 method:(NSString *)authMethod
                           securityCode:(int32_t)securityCode
                              tlsActive:(BOOL)tlsActive
                                 detail:(nullable NSString *)detail {
    NSString *sub = k93_desk_tel_subsystem(protocol);
    NSString *method = authMethod.length > 0 ? authMethod : @"unknown";
    NSString *safeDetail = detail.length > 0 ? [_recorder redactString:detail] : nil;

    [_lock lock];
    _authMethod = [method copy];
    _authSecurityCode = securityCode;
    _tlsActive = tlsActive;
    [_lock unlock];

    [_recorder recordAuthEvent:@"auth_negotiated"
                     subsystem:sub
                    authMethod:method
                       success:YES
                     errorCode:0
                        detail:safeDetail
                        fields:@{
                            @"auth_method": method,
                            @"security_code": @(securityCode),
                            @"tls_active": @(tlsActive)
                        }];
}

- (void)recordStateChange:(K93DeskConnectionState)state
                 protocol:(K93DeskProtocolKind)protocol
                  message:(nullable NSString *)message {
    NSString *sub = k93_desk_tel_subsystem(protocol);
    NSString *toState = [NSString stringWithUTF8String:k93_desk_state_name(state)] ?: @"Unknown";
    NSString *safeMsg = message.length > 0 ? [_recorder redactString:message] : nil;

    [_recorder recordStateTransitionFrom:nil
                                      to:toState
                               subsystem:sub
                                  reason:safeMsg
                                  fields:@{
                                      @"protocol": [NSString stringWithUTF8String:k93_desk_protocol_name(protocol)] ?: @"Unknown",
                                      @"state_code": @(state)
                                  }];
}

- (void)recordErrorForProtocol:(K93DeskProtocolKind)protocol
                     errorCode:(NSInteger)errorCode
                       osErrno:(int)osErrno
                         stage:(nullable NSString *)stage
                  serverReason:(nullable NSString *)serverReason
                       message:(nullable NSString *)message {
    NSString *sub = k93_desk_tel_subsystem(protocol);
    NSString *safeReason = serverReason.length > 0 ? [_recorder redactString:serverReason] : nil;
    NSString *safeMsg = message.length > 0 ? [_recorder redactString:message] : nil;
    NSString *stageStr = stage.length > 0 ? stage : @"runtime";
    const char *errName = k93_desk_error_code_name((int)errorCode);
    const char *errnoStr = (osErrno > 0) ? strerror(osErrno) : "";
    float rssMB = k93_desk_tel_mach_rss_mb();

    [_lock lock];
    _lastErrorCode = errorCode;
    _lastErrno = osErrno;
    _lastErrorStage = [stageStr copy];
    if (safeReason.length > 0) {
        _lastServerReason = [safeReason copy];
    } else if (safeMsg.length > 0) {
        _lastServerReason = [safeMsg copy];
    }
    if (rssMB > _peakRSSMB) {
        _peakRSSMB = rssMB;
    }
    [_lock unlock];

    NSMutableDictionary<NSString *, id> *fields = [NSMutableDictionary dictionaryWithCapacity:8];
    fields[@"protocol"] = [NSString stringWithUTF8String:k93_desk_protocol_name(protocol)] ?: @"Unknown";
    fields[@"error_code"] = @(errorCode);
    fields[@"error_name"] = [NSString stringWithUTF8String:errName] ?: @"unknown";
    fields[@"errno"] = @(osErrno);
    if (errnoStr && errnoStr[0] != '\0') {
        fields[@"errno_str"] = [NSString stringWithUTF8String:errnoStr] ?: @"";
    }
    fields[@"stage"] = stageStr;
    if (safeReason.length > 0) {
        fields[@"server_reason"] = safeReason;
    }
    fields[@"rss_mb"] = @(round((double)rssMB * 100.0) / 100.0);

    NSString *detail = safeMsg ?: safeReason ?: @"K93Desk backend error";
    [_recorder recordErrorInSubsystem:sub
                             category:K93_TELEMETRY_CAT_PROTOCOL
                                event:@"backend_error"
                            errorCode:(int32_t)errorCode
                             sysErrno:(int32_t)osErrno
                               detail:detail
                               fields:fields];
}

- (void)recordPerfSnapshot:(const K93DeskPerfSnapshot *)snapshot force:(BOOL)force {
    if (!snapshot) {
        return;
    }

    uint64_t nowUs = k93_desk_tel_now_us();
    float rssMB = (snapshot->rss_mb > 0.0f) ? snapshot->rss_mb : k93_desk_tel_mach_rss_mb();
    uint64_t droppedDelta = 0u;
    uint64_t kfDelta = 0u;
    uint64_t tilesTotal = 0u;

    [_lock lock];
    if (!force && _lastPerfEmitUs > 0u && nowUs >= _lastPerfEmitUs &&
        (nowUs - _lastPerfEmitUs) < kK93DeskPerfMinIntervalUs) {
        /* Still keep peak RSS & latest counters fresh even when throttled. */
        if (rssMB > _peakRSSMB) {
            _peakRSSMB = rssMB;
        }
        _lastFramesReceived = snapshot->frames_received;
        _lastFramesDecoded = snapshot->frames_decoded;
        _lastDroppedFrames = snapshot->dropped_frames;
        _lastBytesReceived = snapshot->bytes_received;
        _lastBytesSent = snapshot->bytes_sent;
        if (snapshot->still444_tiles > _still444TilesTotal) {
            _still444TilesTotal = snapshot->still444_tiles;
        }
        [_lock unlock];
        return;
    }
    _lastPerfEmitUs = nowUs;

    if (snapshot->dropped_frames >= _prevDroppedFrames) {
        droppedDelta = snapshot->dropped_frames - _prevDroppedFrames;
    }
    _prevDroppedFrames = snapshot->dropped_frames;
    kfDelta = _pendingKeyframeDelta;
    _pendingKeyframeDelta = 0u;

    if (snapshot->still444_tiles > _still444TilesTotal) {
        _still444TilesTotal = snapshot->still444_tiles;
    }
    tilesTotal = _still444TilesTotal;

    if (rssMB > _peakRSSMB) {
        _peakRSSMB = rssMB;
    }
    if (snapshot->fps >= 0.0f && isfinite(snapshot->fps)) {
        _fpsSum += (double)snapshot->fps;
        _fpsCount++;
    }
    if (snapshot->rtt_ms > 0.0f && isfinite(snapshot->rtt_ms)) {
        _rttSum += (double)snapshot->rtt_ms;
        _rttCount++;
    }
    if (snapshot->decode_ms > 0.0f && isfinite(snapshot->decode_ms)) {
        _decodeSum += (double)snapshot->decode_ms;
        _decodeCount++;
    }
    if (snapshot->upload_ms > 0.0f && isfinite(snapshot->upload_ms)) {
        _uploadSum += (double)snapshot->upload_ms;
        _uploadCount++;
    }
    if (snapshot->mbps >= 0.0f && isfinite(snapshot->mbps)) {
        _mbpsSum += (double)snapshot->mbps;
        _mbpsCount++;
    }
    _lastFramesReceived = snapshot->frames_received;
    _lastFramesDecoded = snapshot->frames_decoded;
    _lastDroppedFrames = snapshot->dropped_frames;
    _lastBytesReceived = snapshot->bytes_received;
    _lastBytesSent = snapshot->bytes_sent;
    [_lock unlock];

    K93TelemetryPerfSnapshot kitSnap;
    k93_telemetry_perf_snapshot_init(&kitSnap);
    kitSnap.fps = (double)snapshot->fps;
    kitSnap.rtt_ms = (snapshot->rtt_ms > 0.0f) ? (double)snapshot->rtt_ms : -1.0;
    kitSnap.decode_ms = (snapshot->decode_ms > 0.0f) ? (double)snapshot->decode_ms : -1.0;
    kitSnap.upload_ms = (snapshot->upload_ms > 0.0f) ? (double)snapshot->upload_ms : -1.0;
    kitSnap.mbps = (double)snapshot->mbps;
    kitSnap.rss_mb = (double)rssMB;
    kitSnap.dropped_frames_delta = droppedDelta;
    kitSnap.keyframe_requests_delta = kfDelta;

    NSString *sub = k93_desk_tel_subsystem(snapshot->protocol);
    NSString *modeName = (snapshot->mode_name[0] != '\0')
        ? ([NSString stringWithUTF8String:snapshot->mode_name] ?: @"")
        : @"";

    NSDictionary<NSString *, id> *extra = @{
        @"dropped_frames": @(snapshot->dropped_frames),
        @"still444_tiles": @(tilesTotal),
        @"frames_received": @(snapshot->frames_received),
        @"frames_decoded": @(snapshot->frames_decoded),
        @"video_w": @(snapshot->video_width),
        @"video_h": @(snapshot->video_height),
        @"using_h264": @(snapshot->using_h264 ? YES : NO),
        @"is_still_444": @(snapshot->is_still_444 ? YES : NO),
        @"tls": @(snapshot->is_tls_encrypted ? YES : NO),
        @"mode": modeName
    };

    [_recorder recordPerfSnapshot:kitSnap subsystem:sub extraFields:extra];
}

- (void)recordPerfFromStats:(const K93DeskSessionStats *)stats
                   uploadMs:(float)uploadMs
              still444Tiles:(uint64_t)still444Tiles
                      force:(BOOL)force {
    if (!stats) {
        return;
    }
    K93DeskPerfSnapshot snap;
    k93_desk_perf_snapshot_from_stats(&snap, stats, uploadMs, still444Tiles);
    [self recordPerfSnapshot:&snap force:force];
}

- (void)recordStill444TileForProtocol:(K93DeskProtocolKind)protocol
                                width:(uint16_t)width
                               height:(uint16_t)height
                             uploadMs:(float)uploadMs {
    uint64_t nowUs = k93_desk_tel_now_us();
    BOOL shouldLog = NO;
    uint64_t totalTiles = 0u;

    [_lock lock];
    _still444TilesTotal++;
    totalTiles = _still444TilesTotal;
    if (uploadMs > 0.0f && isfinite(uploadMs)) {
        _uploadSum += (double)uploadMs;
        _uploadCount++;
    }
    if (_lastStillTileLogUs == 0u || nowUs < _lastStillTileLogUs ||
        (nowUs - _lastStillTileLogUs) >= kK93DeskStillTileLogMinInterval) {
        _lastStillTileLogUs = nowUs;
        shouldLog = YES;
    }
    [_lock unlock];

    if (uploadMs > 0.0f && isfinite(uploadMs)) {
        [_recorder recordMetric:K93_TELEMETRY_METRIC_UPLOAD_MS value:(double)uploadMs];
    }

    if (shouldLog) {
        NSString *sub = k93_desk_tel_subsystem(protocol);
        [_recorder logLevel:K93_TELEMETRY_LEVEL_DEBUG
                   category:K93_TELEMETRY_CAT_PERF
                  subsystem:sub
                      event:@"still444_tile"
                    message:[NSString stringWithFormat:@"4:4:4 tile %ux%u (total=%llu)",
                             (unsigned)width, (unsigned)height, (unsigned long long)totalTiles]
                     fields:@{
                         @"width": @(width),
                         @"height": @(height),
                         @"upload_ms": @(round((double)uploadMs * 100.0) / 100.0),
                         @"still444_tiles": @(totalTiles)
                     }];
    }
}

- (void)recordKeyframeRequestForProtocol:(K93DeskProtocolKind)protocol
                                  reason:(nullable NSString *)reason {
    [_lock lock];
    _pendingKeyframeDelta++;
    [_lock unlock];

    NSString *sub = k93_desk_tel_subsystem(protocol);
    NSString *safeReason = reason.length > 0 ? [_recorder redactString:reason] : @"manual";
    [_recorder logLevel:K93_TELEMETRY_LEVEL_DEBUG
               category:K93_TELEMETRY_CAT_PROTOCOL
              subsystem:sub
                  event:@"keyframe_request"
                message:[NSString stringWithFormat:@"Keyframe / refresh requested (%@)", safeReason]
                 fields:@{ @"reason": safeReason }];
}

- (void)recordMemoryWarningTier:(NSInteger)tier rssMB:(float)rssMB {
    float actualMB = (rssMB > 0.0f) ? rssMB : k93_desk_tel_mach_rss_mb();
    [_lock lock];
    if (actualMB > _peakRSSMB) {
        _peakRSSMB = actualMB;
    }
    [_lock unlock];

    K93MemoryCoordinator *mc = [K93MemoryCoordinator sharedCoordinator];
    uint64_t curBytes = (uint64_t)((double)actualMB * 1024.0 * 1024.0);
    uint64_t peakBytes = [mc peakRSSBytes];
    if (peakBytes < curBytes) {
        peakBytes = curBytes;
    }
    uint64_t budgetBytes = mc.rssBudgetBytes > 0u ? mc.rssBudgetBytes : (28u * 1024u * 1024u);
    [_recorder recordMemoryPressureTier:tier
                        currentRSSBytes:curBytes
                           peakRSSBytes:peakBytes
                            budgetBytes:budgetBytes];
}

- (NSDictionary<NSString *, id> *)endSessionForProtocol:(K93DeskProtocolKind)protocol
                                                 reason:(nullable NSString *)reason
                                              errorCode:(NSInteger)errorCode
                                             finalStats:(nullable const K93DeskSessionStats *)finalStats {
    uint64_t nowUs = k93_desk_tel_now_us();
    float endRSSMB = k93_desk_tel_mach_rss_mb();
    NSString *safeReason = reason.length > 0 ? [_recorder redactString:reason] : @"disconnected";

    K93DeskHostPreset preset = K93_DESK_PRESET_K93BEAM_LAN;
    NSString *hostCopy = @"";
    uint16_t portCopy = 0u;
    double durationSec = 0.0;
    double stages[9];
    NSString *authMethod = @"none";
    int32_t authSecCode = 0;
    BOOL tlsActive = NO;
    NSInteger finalErrCode = errorCode;
    int finalErrno = 0;
    NSString *errStage = nil;
    NSString *serverReason = nil;
    float startRSS = endRSSMB;
    float peakRSS = endRSSMB;
    double avgFPS = 0.0, avgRTT = 0.0, avgDec = 0.0, avgUp = 0.0, avgMbps = 0.0;
    uint64_t framesRx = 0u, framesDec = 0u, dropped = 0u, stillTiles = 0u;
    uint64_t bytesRx = 0u, bytesTx = 0u;

    [_lock lock];
    preset = _sessionPreset;
    if (_sessionHost.length > 0) {
        hostCopy = [_sessionHost copy];
    }
    portCopy = _sessionPort;
    if (_sessionStartUs > 0u && nowUs >= _sessionStartUs) {
        durationSec = (double)(nowUs - _sessionStartUs) / 1000000.0;
    }
    memcpy(stages, _stageMs, sizeof(stages));
    if (_authMethod.length > 0) {
        authMethod = [_authMethod copy];
    }
    authSecCode = _authSecurityCode;
    tlsActive = _tlsActive;
    if (finalErrCode == 0 && _lastErrorCode != 0) {
        finalErrCode = _lastErrorCode;
    }
    finalErrno = _lastErrno;
    errStage = [_lastErrorStage copy];
    serverReason = [_lastServerReason copy];
    if (_startRSSMB > 0.0f) {
        startRSS = _startRSSMB;
    }
    peakRSS = (_peakRSSMB > endRSSMB) ? _peakRSSMB : endRSSMB;
    avgFPS = (_fpsCount > 0u) ? (_fpsSum / (double)_fpsCount) : 0.0;
    avgRTT = (_rttCount > 0u) ? (_rttSum / (double)_rttCount) : 0.0;
    avgDec = (_decodeCount > 0u) ? (_decodeSum / (double)_decodeCount) : 0.0;
    avgUp  = (_uploadCount > 0u) ? (_uploadSum / (double)_uploadCount) : 0.0;
    avgMbps = (_mbpsCount > 0u) ? (_mbpsSum / (double)_mbpsCount) : 0.0;
    framesRx = _lastFramesReceived;
    framesDec = _lastFramesDecoded;
    dropped = _lastDroppedFrames;
    stillTiles = _still444TilesTotal;
    bytesRx = _lastBytesReceived;
    bytesTx = _lastBytesSent;

    if (finalStats != NULL) {
        if (finalStats->frames_received > framesRx) framesRx = finalStats->frames_received;
        if (finalStats->frames_decoded > framesDec) framesDec = finalStats->frames_decoded;
        if (finalStats->dropped_frames > dropped) dropped = finalStats->dropped_frames;
        if (finalStats->still444_tiles > stillTiles) stillTiles = finalStats->still444_tiles;
        if (finalStats->bytes_received > bytesRx) bytesRx = finalStats->bytes_received;
        if (finalStats->bytes_sent > bytesTx) bytesTx = finalStats->bytes_sent;
        if (avgFPS <= 0.0 && finalStats->fps > 0.0f) avgFPS = (double)finalStats->fps;
        if (avgRTT <= 0.0 && finalStats->rtt_ms > 0.0f) avgRTT = (double)finalStats->rtt_ms;
        if (avgDec <= 0.0 && finalStats->decode_ms > 0.0f) avgDec = (double)finalStats->decode_ms;
        if (avgUp <= 0.0 && finalStats->upload_ms > 0.0f) avgUp = (double)finalStats->upload_ms;
        if (avgMbps <= 0.0 && finalStats->bitrate_kbps > 0u) avgMbps = (double)finalStats->bitrate_kbps / 1000.0;
        if (finalStats->is_tls_encrypted) tlsActive = YES;
    }

    float rssDelta = endRSSMB - startRSS;
    NSMutableDictionary<NSString *, id> *summary = [NSMutableDictionary dictionaryWithCapacity:28];
    summary[@"protocol"] = [NSString stringWithUTF8String:k93_desk_protocol_name(protocol)] ?: @"Unknown";
    summary[@"preset"] = [NSString stringWithUTF8String:k93_desk_preset_name(preset)] ?: @"Custom";
    summary[@"host"] = hostCopy;
    summary[@"port"] = @(portCopy);
    summary[@"duration_sec"] = @(round(durationSec * 100.0) / 100.0);
    summary[@"reason"] = safeReason;
    summary[@"error_code"] = @(finalErrCode);
    summary[@"error_name"] = [NSString stringWithUTF8String:k93_desk_error_code_name((int)finalErrCode)] ?: @"none";
    summary[@"errno"] = @(finalErrno);
    if (errStage.length > 0) summary[@"error_stage"] = errStage;
    if (serverReason.length > 0) summary[@"server_reason"] = serverReason;
    summary[@"auth_method"] = authMethod;
    summary[@"security_code"] = @(authSecCode);
    summary[@"tls_active"] = @(tlsActive);
    if (stages[K93_DESK_STAGE_DNS] >= 0.0)        summary[@"dns_ms"] = @(round(stages[K93_DESK_STAGE_DNS] * 100.0) / 100.0);
    if (stages[K93_DESK_STAGE_TCP] >= 0.0)        summary[@"tcp_ms"] = @(round(stages[K93_DESK_STAGE_TCP] * 100.0) / 100.0);
    if (stages[K93_DESK_STAGE_TLS] >= 0.0)        summary[@"tls_ms"] = @(round(stages[K93_DESK_STAGE_TLS] * 100.0) / 100.0);
    if (stages[K93_DESK_STAGE_STARTTLS] >= 0.0)   summary[@"starttls_ms"] = @(round(stages[K93_DESK_STAGE_STARTTLS] * 100.0) / 100.0);
    if (stages[K93_DESK_STAGE_HANDSHAKE] >= 0.0)  summary[@"handshake_ms"] = @(round(stages[K93_DESK_STAGE_HANDSHAKE] * 100.0) / 100.0);
    if (stages[K93_DESK_STAGE_FIRST_FRAME] >= 0.0) summary[@"first_frame_ms"] = @(round(stages[K93_DESK_STAGE_FIRST_FRAME] * 100.0) / 100.0);
    summary[@"frames_received"] = @(framesRx);
    summary[@"frames_decoded"] = @(framesDec);
    summary[@"dropped_frames"] = @(dropped);
    summary[@"still444_tiles"] = @(stillTiles);
    summary[@"bytes_received"] = @(bytesRx);
    summary[@"bytes_sent"] = @(bytesTx);
    summary[@"avg_fps"] = @(round(avgFPS * 100.0) / 100.0);
    summary[@"avg_rtt_ms"] = @(round(avgRTT * 100.0) / 100.0);
    summary[@"avg_decode_ms"] = @(round(avgDec * 100.0) / 100.0);
    summary[@"avg_upload_ms"] = @(round(avgUp * 100.0) / 100.0);
    summary[@"avg_mbps"] = @(round(avgMbps * 100.0) / 100.0);
    summary[@"start_rss_mb"] = @(round((double)startRSS * 100.0) / 100.0);
    summary[@"end_rss_mb"] = @(round((double)endRSSMB * 100.0) / 100.0);
    summary[@"peak_rss_mb"] = @(round((double)peakRSS * 100.0) / 100.0);
    summary[@"rss_delta_mb"] = @(round((double)rssDelta * 100.0) / 100.0);

    _lastPostmortemSummary = [summary copy];
    [self resetSessionAccumulatorsLocked];
    [_lock unlock];

    NSString *sub = k93_desk_tel_subsystem(protocol);
    K93TelemetryLevel lvl = (finalErrCode != 0) ? K93_TELEMETRY_LEVEL_ERROR : K93_TELEMETRY_LEVEL_INFO;
    NSString *msg = [NSString stringWithFormat:
                     @"Postmortem %@: %@ (dur=%.1fs err=%ld auth=%@ frames=%llu drop=%llu tiles=%llu rss=%.2f->%.2fMB d=%.2fMB)",
                     summary[@"protocol"], safeReason, durationSec, (long)finalErrCode,
                     authMethod, (unsigned long long)framesRx, (unsigned long long)dropped,
                     (unsigned long long)stillTiles, (double)startRSS, (double)endRSSMB, (double)rssDelta];

    [_recorder logLevel:lvl
               category:K93_TELEMETRY_CAT_LIFECYCLE
              subsystem:sub
                  event:@"session_postmortem"
              errorCode:(int32_t)finalErrCode
               sysErrno:(int32_t)finalErrno
             durationMs:(durationSec * 1000.0)
                message:msg
                 fields:summary];
    [_recorder flush];
    [_recorder clearEphemeralSecrets];

    return [summary copy];
}

#pragma mark - Persistence & Export

- (void)flush {
    [_recorder flush];
}

- (NSArray<NSString *> *)listSessionFiles {
    NSArray<NSDictionary<NSString *, id> *> *sessions = [_recorder persistedSessions];
    NSMutableArray<NSString *> *paths = [NSMutableArray arrayWithCapacity:sessions.count];
    for (NSDictionary<NSString *, id> *s in sessions) {
        NSString *p = s[@"path"];
        if ([p isKindOfClass:[NSString class]] && p.length > 0) {
            [paths addObject:p];
        }
    }
    return paths;
}

- (nullable NSString *)exportLatestSessionJSONL {
    [_recorder flush];
    NSError *err = nil;
    NSData *data = [_recorder exportSessionDataForId:@"latest" error:&err];
    if (!data || data.length == 0) {
        return nil;
    }
    return [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
}

#pragma mark - Optional Read-Only LAN HTTP Server

- (BOOL)startLANServerOnPort:(uint16_t)port
                       error:(NSError * _Nullable * _Nullable)error {
    return [self startLANServerOnBindAddress:nil port:port error:error];
}

- (BOOL)startLANServerOnBindAddress:(nullable NSString *)bindAddress
                               port:(uint16_t)port
                              error:(NSError * _Nullable * _Nullable)error {
    [self stopLANServer];

    K93LANServerConfig cfg;
    k93_server_config_init(&cfg, port);
    cfg.bind_address = (bindAddress.length > 0) ? bindAddress.UTF8String : "0.0.0.0";

    K93LANServer *srv = k93_server_create(&cfg);
    if (!srv) {
        if (error) {
            *error = [NSError errorWithDomain:K93DeskErrorDomain
                                         code:K93DeskErrorOutOfMemory
                                     userInfo:@{ NSLocalizedDescriptionKey: @"Failed to allocate K93LANServer for telemetry" }];
        }
        return NO;
    }

    (void)k93_server_add_route(srv, "GET", "/", k93_desk_tel_health_route, NULL);
    (void)k93_server_add_route(srv, "GET", "/api/telemetry/health", k93_desk_tel_health_route, NULL);

    if (![_recorder registerRoutesOnLANServer:srv]) {
        k93_server_destroy(srv);
        if (error) {
            *error = [NSError errorWithDomain:K93DeskErrorDomain
                                         code:K93DeskErrorConnectionFailed
                                     userInfo:@{ NSLocalizedDescriptionKey: @"Failed to register /api/telemetry/* routes" }];
        }
        return NO;
    }

    int rc = k93_server_start(srv);
    if (rc != K93_SERVER_OK) {
        k93_server_destroy(srv);
        if (error) {
            NSString *msg = [NSString stringWithFormat:@"Failed to bind LAN telemetry HTTP server on port %u (rc=%d)",
                             (unsigned)port, rc];
            *error = [NSError errorWithDomain:K93DeskErrorDomain
                                         code:K93DeskErrorConnectionFailed
                                     userInfo:@{ NSLocalizedDescriptionKey: msg }];
        }
        return NO;
    }

    uint16_t boundPort = k93_server_bound_port(srv);

    [_lock lock];
    _lanServer = srv;
    _lanServerRunning = YES;
    _lanServerPort = boundPort;
    _lanBindAddress = (bindAddress.length > 0) ? [bindAddress copy] : @"0.0.0.0";
    [_lock unlock];

    [_recorder logLevel:K93_TELEMETRY_LEVEL_INFO
               category:K93_TELEMETRY_CAT_NETWORK
              subsystem:@"telemetry_http"
                  event:@"lan_server_started"
                message:[NSString stringWithFormat:@"Read-only LAN telemetry server listening on port %u", (unsigned)boundPort]
                 fields:@{
                     @"port": @(boundPort),
                     @"readonly": @YES,
                     @"routes": @"/api/telemetry/sessions,/api/telemetry/latest,/api/telemetry/export/<id>"
                 }];

    dispatch_async(dispatch_get_main_queue(), ^{
        @autoreleasepool {
            [[NSNotificationCenter defaultCenter] postNotificationName:K93DeskTelemetryLANServerDidChangeNotification
                                                                object:self];
        }
    });
    return YES;
}

- (void)stopLANServer {
    K93LANServer *srv = NULL;
    uint16_t prevPort = 0u;
    [_lock lock];
    srv = _lanServer;
    prevPort = _lanServerPort;
    _lanServer = NULL;
    _lanServerRunning = NO;
    _lanServerPort = 0u;
    _lanBindAddress = nil;
    [_lock unlock];

    if (srv != NULL) {
        k93_server_destroy(srv);
        [_recorder logLevel:K93_TELEMETRY_LEVEL_INFO
                   category:K93_TELEMETRY_CAT_NETWORK
                  subsystem:@"telemetry_http"
                      event:@"lan_server_stopped"
                    message:[NSString stringWithFormat:@"LAN telemetry server stopped (port %u)", (unsigned)prevPort]
                     fields:@{ @"port": @(prevPort) }];
        dispatch_async(dispatch_get_main_queue(), ^{
            @autoreleasepool {
                [[NSNotificationCenter defaultCenter] postNotificationName:K93DeskTelemetryLANServerDidChangeNotification
                                                                    object:self];
            }
        });
    }
}

- (void)handleStreamTelemetryEvent:(const K93StreamTelemetryEvent *)ev {
    if (!ev) {
        return;
    }
    /* Avoid recursive logging for local loopback telemetry HTTP pulls. */
    if (ev->stage == K93_STREAM_STAGE_CLOSE) {
        return;
    }

    K93DeskProtocolKind proto = K93_DESK_PROTO_BEAM;
    BOOL active = NO;
    [_lock lock];
    active = _sessionActive;
    proto = _sessionProtocol;
    if (active) {
        if (ev->dns_ms > 0u && _stageMs[K93_DESK_STAGE_DNS] < 0.0) {
            _stageMs[K93_DESK_STAGE_DNS] = (double)ev->dns_ms;
        }
        if (ev->tcp_ms > 0u && _stageMs[K93_DESK_STAGE_TCP] < 0.0) {
            _stageMs[K93_DESK_STAGE_TCP] = (double)ev->tcp_ms;
        }
        if (ev->tls_ms > 0u) {
            if (ev->is_starttls) {
                _stageMs[K93_DESK_STAGE_STARTTLS] = (double)ev->tls_ms;
            } else {
                _stageMs[K93_DESK_STAGE_TLS] = (double)ev->tls_ms;
            }
        }
        if (ev->status == K93_STREAM_OK && ev->is_tls) {
            _tlsActive = YES;
        }
    }
    [_lock unlock];

    NSString *sub = active ? k93_desk_tel_subsystem(proto) : @"tls_stream";
    NSString *stageName = @"tcp";
    double durMs = (double)ev->total_ms;
    switch (ev->stage) {
        case K93_STREAM_STAGE_DNS:
            stageName = @"dns";
            durMs = (double)ev->dns_ms;
            break;
        case K93_STREAM_STAGE_TCP_CONNECT:
            stageName = @"tcp";
            durMs = (double)ev->tcp_ms;
            break;
        case K93_STREAM_STAGE_TLS_HANDSHAKE:
            stageName = @"tls";
            durMs = (double)ev->tls_ms;
            break;
        case K93_STREAM_STAGE_STARTTLS:
            stageName = @"starttls";
            durMs = (double)ev->tls_ms;
            break;
        case K93_STREAM_STAGE_IO_ERROR:
            stageName = @"io_error";
            break;
        default:
            stageName = @"stream";
            break;
    }

    NSString *hostStr = (ev->host[0] != '\0') ? [NSString stringWithUTF8String:ev->host] : nil;
    NSString *tlsVer = (ev->tls_version[0] != '\0') ? [NSString stringWithUTF8String:ev->tls_version] : @"";
    NSString *tlsCipher = (ev->tls_cipher[0] != '\0') ? [NSString stringWithUTF8String:ev->tls_cipher] : @"";
    NSString *detailStr = (ev->error_detail[0] != '\0')
        ? [_recorder redactString:[NSString stringWithUTF8String:ev->error_detail]]
        : nil;

    NSMutableDictionary<NSString *, id> *fields = [NSMutableDictionary dictionaryWithCapacity:10];
    fields[@"dns_ms"] = @(ev->dns_ms);
    fields[@"tcp_ms"] = @(ev->tcp_ms);
    fields[@"tls_ms"] = @(ev->tls_ms);
    fields[@"total_ms"] = @(ev->total_ms);
    fields[@"is_tls"] = @(ev->is_tls ? YES : NO);
    fields[@"is_starttls"] = @(ev->is_starttls ? YES : NO);
    fields[@"session_resumed"] = @(ev->session_resumed ? YES : NO);
    if (ev->mbedtls_err != 0) {
        fields[@"mbedtls_err"] = @(ev->mbedtls_err);
    }
    if (tlsVer.length > 0) {
        fields[@"tls_version"] = tlsVer;
    }
    if (tlsCipher.length > 0) {
        fields[@"tls_cipher"] = tlsCipher;
    }

    [_recorder recordNetworkStage:stageName
                        subsystem:sub
                             host:hostStr
                             port:ev->port
                       durationMs:durMs
                        errorCode:(int32_t)ev->status
                         sysErrno:(int32_t)ev->os_errno
                           detail:detailStr
                           fields:fields];
}

@end

static void k93_desk_tel_stream_cb(const K93StreamTelemetryEvent *ev, void *user_ctx) {
    if (!ev || !user_ctx) {
        return;
    }
    @autoreleasepool {
        K93DeskTelemetry *tel = (__bridge K93DeskTelemetry *)user_ctx;
        [tel handleStreamTelemetryEvent:ev];
    }
}

#pragma mark - Pure-C Convenience Bridges

void k93_desk_telemetry_log_connect_attempt(K93DeskProtocolKind protocol,
                                            K93DeskHostPreset preset,
                                            const char *host,
                                            uint16_t port,
                                            bool tls_enabled) {
    @autoreleasepool {
        NSString *hostStr = (host && host[0] != '\0') ? [NSString stringWithUTF8String:host] : @"";
        [[K93DeskTelemetry sharedTelemetry] recordConnectAttemptForProtocol:protocol
                                                                     preset:preset
                                                                       host:hostStr
                                                                       port:port
                                                                 tlsEnabled:tls_enabled ? YES : NO];
    }
}

void k93_desk_telemetry_log_stage(K93DeskProtocolKind protocol,
                                  K93DeskTelemetryStage stage,
                                  double duration_ms,
                                  bool success,
                                  const char *detail) {
    @autoreleasepool {
        NSString *detailStr = (detail && detail[0] != '\0') ? [NSString stringWithUTF8String:detail] : nil;
        [[K93DeskTelemetry sharedTelemetry] recordStage:stage
                                               protocol:protocol
                                             durationMs:duration_ms
                                                success:success ? YES : NO
                                                 detail:detailStr];
    }
}

void k93_desk_telemetry_log_auth(K93DeskProtocolKind protocol,
                                 const char *auth_method,
                                 int32_t security_code,
                                 bool tls_active,
                                 const char *detail) {
    @autoreleasepool {
        NSString *methodStr = (auth_method && auth_method[0] != '\0')
            ? [NSString stringWithUTF8String:auth_method]
            : @"unknown";
        NSString *detailStr = (detail && detail[0] != '\0')
            ? [NSString stringWithUTF8String:detail]
            : nil;
        [[K93DeskTelemetry sharedTelemetry] recordAuthNegotiatedForProtocol:protocol
                                                                     method:methodStr
                                                               securityCode:security_code
                                                                  tlsActive:tls_active ? YES : NO
                                                                     detail:detailStr];
    }
}

void k93_desk_telemetry_log_error(K93DeskProtocolKind protocol,
                                  int32_t error_code,
                                  int os_errno,
                                  const char *stage,
                                  const char *server_reason,
                                  const char *message) {
    @autoreleasepool {
        NSString *stageStr = (stage && stage[0] != '\0') ? [NSString stringWithUTF8String:stage] : nil;
        NSString *reasonStr = (server_reason && server_reason[0] != '\0') ? [NSString stringWithUTF8String:server_reason] : nil;
        NSString *msgStr = (message && message[0] != '\0') ? [NSString stringWithUTF8String:message] : nil;
        [[K93DeskTelemetry sharedTelemetry] recordErrorForProtocol:protocol
                                                         errorCode:(NSInteger)error_code
                                                           osErrno:os_errno
                                                             stage:stageStr
                                                      serverReason:reasonStr
                                                           message:msgStr];
    }
}

void k93_desk_telemetry_log_perf(const K93DeskPerfSnapshot *snapshot, bool force) {
    if (!snapshot) {
        return;
    }
    @autoreleasepool {
        [[K93DeskTelemetry sharedTelemetry] recordPerfSnapshot:snapshot force:force ? YES : NO];
    }
}

void k93_desk_telemetry_log_still444_tile(K93DeskProtocolKind protocol,
                                          uint16_t width,
                                          uint16_t height,
                                          float upload_ms) {
    @autoreleasepool {
        [[K93DeskTelemetry sharedTelemetry] recordStill444TileForProtocol:protocol
                                                                    width:width
                                                                   height:height
                                                                 uploadMs:upload_ms];
    }
}

void k93_desk_telemetry_log_keyframe_req(K93DeskProtocolKind protocol,
                                         const char *reason) {
    @autoreleasepool {
        NSString *reasonStr = (reason && reason[0] != '\0') ? [NSString stringWithUTF8String:reason] : nil;
        [[K93DeskTelemetry sharedTelemetry] recordKeyframeRequestForProtocol:protocol
                                                                      reason:reasonStr];
    }
}

void k93_desk_telemetry_log_disconnect(K93DeskProtocolKind protocol,
                                       const char *reason,
                                       int32_t error_code,
                                       const K93DeskSessionStats *final_stats) {
    @autoreleasepool {
        NSString *reasonStr = (reason && reason[0] != '\0') ? [NSString stringWithUTF8String:reason] : nil;
        (void)[[K93DeskTelemetry sharedTelemetry] endSessionForProtocol:protocol
                                                                 reason:reasonStr
                                                              errorCode:(NSInteger)error_code
                                                             finalStats:final_stats];
    }
}
