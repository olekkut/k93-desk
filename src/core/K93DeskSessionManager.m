#import "core/K93DeskSessionManager.h"
#import "core/K93DeskHostStore.h"
#import "core/K93DeskTelemetry.h"
#import <K93ApplianceKit.h>

#import "backends/moonlight/K93MoonlightBackend.h"
#import "backends/rdp/K93RDPBackend.h"
#import "backends/vnc/K93VNCBackend.h"
#import "backends/rustdesk/K93RustDeskBackend.h"
#import "backends/beam/K93BeamBackend.h"

#include <sys/time.h>
#include <time.h>

NSString * const K93DeskErrorDomain = @"org.olekkut.k93desk.error";

NSString * const K93DeskPluginCategoryProtocols = @"Protocols";
NSString * const K93DeskPluginIDMoonlight       = @"k93desk.proto.moonlight";
NSString * const K93DeskPluginIDRDP             = @"k93desk.proto.rdp";
NSString * const K93DeskPluginIDVNC             = @"k93desk.proto.vnc";
NSString * const K93DeskPluginIDRustDesk        = @"k93desk.proto.rustdesk";
NSString * const K93DeskPluginIDBeam            = @"k93desk.proto.beam";

NSString * const K93DeskSessionDidChangeStateNotification   = @"K93DeskSessionDidChangeStateNotification";
NSString * const K93DeskSessionDidUpdateStatsNotification   = @"K93DeskSessionDidUpdateStatsNotification";
NSString * const K93DeskSessionDidSwitchBackendNotification = @"K93DeskSessionDidSwitchBackendNotification";
NSString * const K93DeskSessionStateKey                     = @"state";
NSString * const K93DeskSessionProtocolKey                  = @"protocol";
NSString * const K93DeskSessionMessageKey                   = @"message";

static NSString * const kK93DeskMemoryHandlerKey = @"k93desk.session.manager";
static const NSUInteger kK93DeskMaxConnectionLogEntries = 20u;

static void k93_desk_session_secure_zero(void *ptr, size_t len) {
    if (!ptr || len == 0u) {
        return;
    }
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len-- > 0u) {
        *p++ = 0u;
    }
}

@interface K93DeskSessionManager () {
    NSLock *_lock;
    NSRecursiveLock *_transitionLock;
    dispatch_queue_t _cleanupQueue;
    K93PluginRegistry *_pluginRegistry;
    id<K93DeskBackend> _activeBackend;
    K93DeskProtocolKind _activeProtocol;
    K93DeskConnectionState _connectionState;
    BOOL _hasActiveProfile;
    K93DeskHostProfile _activeProfile;
    BOOL _hasLastAttemptedProfile;
    K93DeskHostProfile _lastAttemptedProfile;
    BOOL _usingVNCCompanion;
    K93DeskHostProfile _primaryProfile;
    NSInteger _lastErrorCode;
    NSString *_lastErrorMessage;
    NSString *_statusMessage;
    NSMutableArray<NSString *> *_connectionLog;
    uint64_t _stateCallbackSeq;
    BOOL _telemetrySessionActive;
    NSUInteger _totalSwitchesPerformed;
    NSUInteger _totalTeardownsPerformed;

    __weak K93H264Decoder *_videoDecoder;
    __weak K93GLESFramebufferRenderer *_framebufferRenderer;
    __weak K93AudioEngine *_audioEngine;
}
@end

@implementation K93DeskSessionManager

+ (instancetype)sharedManager {
    static K93DeskSessionManager *shared = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        shared = [[K93DeskSessionManager alloc] initWithPluginRegistry:[K93PluginRegistry sharedRegistry]];
    });
    return shared;
}

- (instancetype)init {
    return [self initWithPluginRegistry:[K93PluginRegistry sharedRegistry]];
}

- (instancetype)initWithPluginRegistry:(nullable K93PluginRegistry *)registry {
    self = [super init];
    if (self) {
        _lock = [[NSLock alloc] init];
        _transitionLock = [[NSRecursiveLock alloc] init];
        _cleanupQueue = dispatch_queue_create("org.olekkut.k93desk.session.cleanup", DISPATCH_QUEUE_SERIAL);
        dispatch_set_target_queue(_cleanupQueue, dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_LOW, 0));
        _pluginRegistry = registry ? registry : [K93PluginRegistry sharedRegistry];
        _activeBackend = nil;
        _activeProtocol = K93_DESK_PROTO_BEAM;
        _connectionState = K93_DESK_STATE_DISCONNECTED;
        _hasActiveProfile = NO;
        _hasLastAttemptedProfile = NO;
        _usingVNCCompanion = NO;
        _lastErrorCode = 0;
        _lastErrorMessage = nil;
        _statusMessage = nil;
        _connectionLog = [[NSMutableArray alloc] initWithCapacity:kK93DeskMaxConnectionLogEntries];
        _stateCallbackSeq = 0u;
        memset(&_activeProfile, 0, sizeof(_activeProfile));
        memset(&_lastAttemptedProfile, 0, sizeof(_lastAttemptedProfile));
        memset(&_primaryProfile, 0, sizeof(_primaryProfile));

        [self registerDefaultProtocolPlugins];

        [[NSNotificationCenter defaultCenter] addObserver:self
                                                 selector:@selector(handlePluginRegistryDidChange:)
                                                     name:K93PluginRegistryDidChangeNotification
                                                   object:_pluginRegistry];

        __weak typeof(self) weakSelf = self;
        [[K93MemoryCoordinator sharedCoordinator] registerHandler:^(K93MemoryTier tier) {
            [weakSelf handleMemoryCoordinatorTier:tier];
        }
                                                       forMinTier:K93MemoryTier2
                                                         priority:K93MemoryHandlerPriorityHigh
                                                              key:kK93DeskMemoryHandlerKey];
    }
    return self;
}

- (void)dealloc {
    [[NSNotificationCenter defaultCenter] removeObserver:self];
    [[K93MemoryCoordinator sharedCoordinator] unregisterHandlerForKey:kK93DeskMemoryHandlerKey];
    [self teardownActiveBackendTriggeringMemoryTrim:NO notify:NO];
    k93_desk_session_secure_zero(&_lastAttemptedProfile, sizeof(_lastAttemptedProfile));
    _hasLastAttemptedProfile = NO;
}

#pragma mark - Connection Log (20-entry Ring Buffer, Zero Secrets)

- (NSString *)scrubSecret:(const char *)secret
                 fromText:(NSString *)text
               activePort:(uint16_t)port {
    if (!secret || secret[0] == '\0' || text.length == 0) {
        return text;
    }
    size_t slen = strlen(secret);
    if (slen < 3u) {
        return text;
    }
    /* Avoid falsely redacting a numeric port string when secret happens to match port digits. */
    if (port > 0u) {
        char portBuf[16];
        (void)snprintf(portBuf, sizeof(portBuf), "%u", (unsigned)port);
        if (strcmp(secret, portBuf) == 0) {
            return text;
        }
    }
    NSString *secretStr = [NSString stringWithUTF8String:secret];
    if (secretStr.length == 0) {
        return text;
    }
    if ([text rangeOfString:secretStr].location == NSNotFound) {
        return text;
    }
    return [text stringByReplacingOccurrencesOfString:secretStr withString:@"[REDACTED]"];
}

- (void)appendConnectionLogLocked:(NSString *)entry {
    if (entry.length == 0) {
        return;
    }
    NSString *safeEntry = entry;
    uint16_t activePort = _hasActiveProfile ? k93_desk_effective_host_port(&_activeProfile) : 0u;
    uint16_t lastPort = _hasLastAttemptedProfile ? k93_desk_effective_host_port(&_lastAttemptedProfile) : 0u;
    if (_hasActiveProfile) {
        safeEntry = [self scrubSecret:_activeProfile.credential_key fromText:safeEntry activePort:activePort];
    }
    if (_hasLastAttemptedProfile) {
        safeEntry = [self scrubSecret:_lastAttemptedProfile.credential_key fromText:safeEntry activePort:lastPort];
    }
    safeEntry = [self scrubSecret:_primaryProfile.credential_key fromText:safeEntry activePort:activePort];

    struct timeval tv;
    memset(&tv, 0, sizeof(tv));
    (void)gettimeofday(&tv, NULL);
    struct tm tmv;
    memset(&tmv, 0, sizeof(tmv));
    time_t sec = tv.tv_sec;
    (void)localtime_r(&sec, &tmv);

    NSString *line = [NSString stringWithFormat:@"[%02d:%02d:%02d] %@",
                      tmv.tm_hour, tmv.tm_min, tmv.tm_sec, safeEntry];
    [_connectionLog addObject:line];
    while (_connectionLog.count > kK93DeskMaxConnectionLogEntries) {
        [_connectionLog removeObjectAtIndex:0];
    }
}

#pragma mark - Plugin Registry

+ (NSString *)pluginIdentifierForProtocol:(K93DeskProtocolKind)protocol {
    switch (protocol) {
        case K93_DESK_PROTO_MOONLIGHT: return K93DeskPluginIDMoonlight;
        case K93_DESK_PROTO_RDP:       return K93DeskPluginIDRDP;
        case K93_DESK_PROTO_VNC:       return K93DeskPluginIDVNC;
        case K93_DESK_PROTO_RUSTDESK:  return K93DeskPluginIDRustDesk;
        case K93_DESK_PROTO_BEAM:      return K93DeskPluginIDBeam;
        default:                       return @"k93desk.proto.unknown";
    }
}

- (void)registerDefaultProtocolPlugins {
    NSArray<K93PluginDescriptor *> *plugins = @[
        [K93PluginDescriptor descriptorWithIdentifier:K93DeskPluginIDMoonlight
                                          displayName:@"Moonlight / GameStream"
                                              summary:@"60 FPS H.264 for Vibepollo, Foundation-Sunshine (USB), Sunshine, Apollo, Wolf"
                                             category:K93DeskPluginCategoryProtocols
                                       defaultEnabled:YES],
        [K93PluginDescriptor descriptorWithIdentifier:K93DeskPluginIDRDP
                                          displayName:@"Microsoft RDP (AVC420)"
                                              summary:@"Single-pass H.264 AVC420 + dirty rects for Windows, macrdp, ClawTank, hypr-rdp, Waydesk"
                                             category:K93DeskPluginCategoryProtocols
                                       defaultEnabled:YES],
        [K93PluginDescriptor descriptorWithIdentifier:K93DeskPluginIDVNC
                                          displayName:@"VNC / RFB 3.8 (4:4:4)"
                                              summary:@"Lossless 4:4:4 dirty-rect rendering for wayvnc, Pi-KVM, TigerVNC, macOS Screen Sharing"
                                             category:K93DeskPluginCategoryProtocols
                                       defaultEnabled:YES],
        [K93PluginDescriptor descriptorWithIdentifier:K93DeskPluginIDRustDesk
                                          displayName:@"RustDesk (H.264)"
                                              summary:@"Self-hosted hbbs/hbbr relay and SubnetDesk direct LAN H.264 sessions"
                                             category:K93DeskPluginCategoryProtocols
                                       defaultEnabled:YES],
        [K93PluginDescriptor descriptorWithIdentifier:K93DeskPluginIDBeam
                                          displayName:@"K93Beam Wireless Monitor"
                                              summary:@"Ultra-lean LAN H.264 + 4:4:4 still-text refinement with adaptive 3 FPS idle floor"
                                             category:K93DeskPluginCategoryProtocols
                                       defaultEnabled:YES]
    ];

    for (K93PluginDescriptor *desc in plugins) {
        [_pluginRegistry registerPlugin:desc];
    }
}

- (K93PluginRegistry *)pluginRegistry {
    return _pluginRegistry;
}

- (BOOL)isProtocolEnabled:(K93DeskProtocolKind)protocol {
    NSString *ident = [[self class] pluginIdentifierForProtocol:protocol];
    return [_pluginRegistry isPluginEnabled:ident];
}

- (void)setProtocol:(K93DeskProtocolKind)protocol enabled:(BOOL)enabled {
    NSString *ident = [[self class] pluginIdentifierForProtocol:protocol];
    [_pluginRegistry setPluginEnabled:enabled forIdentifier:ident];
}

- (void)handlePluginRegistryDidChange:(NSNotification *)note {
    NSDictionary *info = note.userInfo;
    NSString *ident = info[K93PluginIdentifierKey];
    NSNumber *enabledNum = info[K93PluginEnabledKey];
    if (![ident isKindOfClass:[NSString class]] || ![enabledNum isKindOfClass:[NSNumber class]]) {
        return;
    }
    if (enabledNum.boolValue) {
        return;
    }

    BOOL shouldDisconnect = NO;
    [_lock lock];
    if (_activeBackend != nil) {
        NSString *activeID = [[self class] pluginIdentifierForProtocol:_activeProtocol];
        if ([activeID isEqualToString:ident]) {
            shouldDisconnect = YES;
        }
    }
    [_lock unlock];

    if (shouldDisconnect) {
        [self disconnectActiveSession];
    }
}

#pragma mark - State Properties

- (nullable id<K93DeskBackend>)activeBackend {
    [_lock lock];
    id<K93DeskBackend> backend = _activeBackend;
    [_lock unlock];
    return backend;
}

- (BOOL)hasActiveSession {
    [_lock lock];
    BOOL active = (_activeBackend != nil &&
                   _connectionState != K93_DESK_STATE_DISCONNECTED &&
                   _connectionState != K93_DESK_STATE_ERROR);
    [_lock unlock];
    return active;
}

- (BOOL)isStreaming {
    [_lock lock];
    BOOL streaming = (_activeBackend != nil &&
                      _connectionState == K93_DESK_STATE_STREAMING);
    [_lock unlock];
    return streaming;
}

- (BOOL)isConnecting {
    [_lock lock];
    BOOL connecting = (_activeBackend != nil &&
                       (_connectionState == K93_DESK_STATE_CONNECTING ||
                        _connectionState == K93_DESK_STATE_PAIRING ||
                        _connectionState == K93_DESK_STATE_RECONNECTING));
    [_lock unlock];
    return connecting;
}

- (K93DeskProtocolKind)activeProtocol {
    [_lock lock];
    K93DeskProtocolKind proto = _activeProtocol;
    [_lock unlock];
    return proto;
}

- (K93DeskConnectionState)connectionState {
    [_lock lock];
    K93DeskConnectionState st = _connectionState;
    [_lock unlock];
    return st;
}

- (NSInteger)lastErrorCode {
    [_lock lock];
    NSInteger code = _lastErrorCode;
    [_lock unlock];
    return code;
}

- (nullable NSString *)lastErrorMessage {
    [_lock lock];
    NSString *msg = [_lastErrorMessage copy];
    [_lock unlock];
    return msg;
}

- (nullable NSString *)statusMessage {
    [_lock lock];
    NSString *msg = [_statusMessage copy];
    [_lock unlock];
    return msg;
}

- (NSArray<NSString *> *)recentConnectionLog {
    [_lock lock];
    NSArray<NSString *> *copy = [_connectionLog copy];
    [_lock unlock];
    return copy ? copy : @[];
}

- (void)clearLastError {
    [_lock lock];
    _lastErrorCode = 0;
    _lastErrorMessage = nil;
    if (_activeBackend == nil) {
        _statusMessage = nil;
        k93_desk_session_secure_zero(&_lastAttemptedProfile, sizeof(_lastAttemptedProfile));
        _hasLastAttemptedProfile = NO;
    }
    [_lock unlock];
}

- (BOOL)isStill444Active {
    [_lock lock];
    id<K93DeskBackend> backend = _activeBackend;
    BOOL companion = _usingVNCCompanion;
    [_lock unlock];
    if (companion) {
        return YES;
    }
    return backend ? backend.isStill444Active : NO;
}

- (BOOL)isUsingVNCCompanion {
    [_lock lock];
    BOOL companion = _usingVNCCompanion;
    [_lock unlock];
    return companion;
}

- (NSUInteger)totalSwitchesPerformed {
    [_lock lock];
    NSUInteger count = _totalSwitchesPerformed;
    [_lock unlock];
    return count;
}

- (NSUInteger)totalTeardownsPerformed {
    [_lock lock];
    NSUInteger count = _totalTeardownsPerformed;
    [_lock unlock];
    return count;
}

- (nullable K93H264Decoder *)videoDecoder {
    [_lock lock];
    K93H264Decoder *decoder = _videoDecoder;
    [_lock unlock];
    return decoder;
}

- (nullable K93GLESFramebufferRenderer *)framebufferRenderer {
    [_lock lock];
    K93GLESFramebufferRenderer *renderer = _framebufferRenderer;
    [_lock unlock];
    return renderer;
}

- (nullable K93AudioEngine *)audioEngine {
    [_lock lock];
    K93AudioEngine *audio = _audioEngine;
    [_lock unlock];
    return audio;
}

- (BOOL)getActiveProfile:(K93DeskHostProfile *)outProfile {
    if (!outProfile) {
        return NO;
    }
    [_lock lock];
    BOOL has = _hasActiveProfile;
    if (has) {
        *outProfile = _activeProfile;
    }
    [_lock unlock];
    return has;
}

- (BOOL)getLastAttemptedProfile:(K93DeskHostProfile *)outProfile {
    if (!outProfile) {
        return NO;
    }
    [_lock lock];
    BOOL has = _hasLastAttemptedProfile;
    if (has) {
        *outProfile = _lastAttemptedProfile;
    }
    [_lock unlock];
    return has;
}

#pragma mark - Shared Hardware Pipeline Attachment

- (void)attachVideoDecoder:(nullable K93H264Decoder *)videoDecoder
       framebufferRenderer:(nullable K93GLESFramebufferRenderer *)framebufferRenderer
               audioEngine:(nullable K93AudioEngine *)audioEngine {
    [_lock lock];
    _videoDecoder = videoDecoder;
    _framebufferRenderer = framebufferRenderer;
    _audioEngine = audioEngine;
    id<K93DeskBackend> backend = _activeBackend;
    [_lock unlock];

    if (backend != nil) {
        [backend attachVideoDecoder:videoDecoder
                framebufferRenderer:framebufferRenderer
                        audioEngine:audioEngine];
    }
}

#pragma mark - Strictly Mutually-Exclusive Backend Factory & Teardown

- (nullable id<K93DeskBackend>)createBackendForProtocol:(K93DeskProtocolKind)protocol {
    switch (protocol) {
        case K93_DESK_PROTO_MOONLIGHT:
            return [[K93MoonlightBackend alloc] init];
        case K93_DESK_PROTO_RDP:
            return [[K93RDPBackend alloc] init];
        case K93_DESK_PROTO_VNC:
            return [[K93VNCBackend alloc] init];
        case K93_DESK_PROTO_RUSTDESK:
            return [[K93RustDeskBackend alloc] init];
        case K93_DESK_PROTO_BEAM:
            return [[K93BeamBackend alloc] init];
        default:
            return nil;
    }
}

- (BOOL)teardownActiveBackendTriggeringMemoryTrim:(BOOL)triggerTrim notify:(BOOL)shouldNotify {
    [_transitionLock lock];
    id<K93DeskBackend> prior = nil;
    K93DeskProtocolKind priorProto = K93_DESK_PROTO_BEAM;
    K93H264Decoder *decoder = nil;
    K93AudioEngine *audio = nil;

    BOOL endTelemetry = NO;
    [_lock lock];
    prior = _activeBackend;
    priorProto = _activeProtocol;
    _activeBackend = nil;
    _connectionState = K93_DESK_STATE_DISCONNECTED;
    _hasActiveProfile = NO;
    _usingVNCCompanion = NO;
    k93_desk_session_secure_zero(&_activeProfile, sizeof(_activeProfile));
    k93_desk_session_secure_zero(&_primaryProfile, sizeof(_primaryProfile));
    decoder = _videoDecoder;
    audio = _audioEngine;
    if (prior != nil) {
        if (_telemetrySessionActive) {
            _telemetrySessionActive = NO;
            endTelemetry = YES;
        }
        _totalTeardownsPerformed++;
        if (_lastErrorMessage == nil) {
            _statusMessage = @"Disconnected";
        }
        [self appendConnectionLogLocked:[NSString stringWithFormat:@"%s disconnected",
                                         k93_desk_protocol_name(priorProto)]];
    }
    [_lock unlock];

    if (prior == nil) {
        [_transitionLock unlock];
        return NO;
    }

    if (endTelemetry) {
        K93DeskSessionStats finalStats = [prior currentStats];
        (void)[[K93DeskTelemetry sharedTelemetry] endSessionForProtocol:priorProto
                                                                 reason:@"user_disconnect"
                                                              errorCode:0
                                                             finalStats:&finalStats];
    }

    @autoreleasepool {
        prior.delegate = nil;
        [prior attachVideoDecoder:nil framebufferRenderer:nil audioEngine:nil];
        [prior disconnect];
        prior = nil;
    }

    if (decoder != nil) {
        [decoder flush];
    }
    if (audio != nil && audio.isPlaying) {
        [audio stopPlayback];
    }

    if (triggerTrim) {
        [[K93MemoryCoordinator sharedCoordinator] handleMemoryTier:K93MemoryTier1];
    }

    [_transitionLock unlock];

    if (shouldNotify) {
        id<K93DeskSessionManagerDelegate> del = self.delegate;
        if (del && [del respondsToSelector:@selector(sessionManager:didChangeState:protocol:message:)]) {
            [del sessionManager:self
                 didChangeState:K93_DESK_STATE_DISCONNECTED
                       protocol:priorProto
                        message:@"Disconnected"];
        }
        [self postStateNotification:K93_DESK_STATE_DISCONNECTED
                           protocol:priorProto
                            message:@"Disconnected"];
    }
    return YES;
}

- (BOOL)teardownActiveBackendTriggeringMemoryTrim:(BOOL)triggerTrim {
    return [self teardownActiveBackendTriggeringMemoryTrim:triggerTrim notify:YES];
}

- (void)scheduleAsyncTeardownForBackend:(id<K93DeskBackend>)staleBackend
                                decoder:(nullable K93H264Decoder *)decoder
                                  audio:(nullable K93AudioEngine *)audio {
    if (!staleBackend) {
        return;
    }
    /* Detach delegate & shared pipeline synchronously BEFORE async disconnect so a dying
     * backend can never flush/stop a newly started replacement session's decoder/audio/GLES. */
    staleBackend.delegate = nil;
    [staleBackend attachVideoDecoder:nil framebufferRenderer:nil audioEngine:nil];
    __weak typeof(self) weakSelf = self;
    dispatch_async(_cleanupQueue, ^{
        @autoreleasepool {
            staleBackend.delegate = nil;
            [staleBackend attachVideoDecoder:nil framebufferRenderer:nil audioEngine:nil];
            [staleBackend disconnect];
        }
        K93DeskSessionManager *strongSelf = weakSelf;
        BOOL stillIdle = YES;
        if (strongSelf != nil) {
            [strongSelf->_lock lock];
            stillIdle = (strongSelf->_activeBackend == nil);
            [strongSelf->_lock unlock];
        }
        if (stillIdle) {
            if (decoder != nil) {
                [decoder flush];
            }
            if (audio != nil && audio.isPlaying) {
                [audio stopPlayback];
            }
            [[K93MemoryCoordinator sharedCoordinator] handleMemoryTier:K93MemoryTier1];
        }
    });
}

- (NSError *)makeErrorWithCode:(K93DeskErrorCode)code message:(NSString *)message {
    return [NSError errorWithDomain:K93DeskErrorDomain
                               code:code
                           userInfo:@{
                               NSLocalizedDescriptionKey: message ? message : @"K93Desk session error"
                           }];
}

- (BOOL)connectInternalToHost:(const K93DeskHostProfile *)profile
               preservePrimary:(BOOL)preservePrimary
                         error:(NSError * _Nullable * _Nullable)error {
    if (!profile) {
        if (error) {
            *error = [self makeErrorWithCode:K93DeskErrorInvalidProfile
                                     message:@"Host profile is missing."];
        }
        return NO;
    }

    [_transitionLock lock];

    K93DeskHostProfile sanitized = *profile;
    k93_desk_host_profile_clamp(&sanitized);

    char reason[128];
    if (k93_desk_host_profile_validate(&sanitized, reason, sizeof(reason)) != 0) {
        NSString *reasonStr = [NSString stringWithUTF8String:reason] ?: @"Invalid host profile";
        [[K93DeskTelemetry sharedTelemetry] recordErrorForProtocol:sanitized.protocol
                                                         errorCode:K93DeskErrorInvalidProfile
                                                           osErrno:0
                                                             stage:@"validate"
                                                      serverReason:nil
                                                           message:reasonStr];
        if (error) {
            *error = [self makeErrorWithCode:K93DeskErrorInvalidProfile
                                     message:reasonStr];
        }
        k93_desk_session_secure_zero(&sanitized, sizeof(sanitized));
        [_transitionLock unlock];
        return NO;
    }

    if (![self isProtocolEnabled:sanitized.protocol]) {
        NSString *msg = [NSString stringWithFormat:
            @"Protocol %s is disabled in K93PluginRegistry. Enable it in the Protocols tab to connect.",
            k93_desk_protocol_name(sanitized.protocol)];
        [[K93DeskTelemetry sharedTelemetry] recordErrorForProtocol:sanitized.protocol
                                                         errorCode:K93DeskErrorProtocolDisabled
                                                           osErrno:0
                                                             stage:@"policy"
                                                      serverReason:nil
                                                           message:msg];
        if (error) {
            *error = [self makeErrorWithCode:K93DeskErrorProtocolDisabled message:msg];
        }
        k93_desk_session_secure_zero(&sanitized, sizeof(sanitized));
        [_transitionLock unlock];
        return NO;
    }

    /* Clear prior error and record attempted profile for Retry / Edit Host. */
    [_lock lock];
    _lastErrorCode = 0;
    _lastErrorMessage = nil;
    if (!preservePrimary) {
        k93_desk_session_secure_zero(&_lastAttemptedProfile, sizeof(_lastAttemptedProfile));
        _lastAttemptedProfile = sanitized;
        _hasLastAttemptedProfile = YES;
    }
    [_lock unlock];

    /* Save primary profile before teardown if switching into/out of VNC companion mode. */
    K93DeskHostProfile savedPrimary;
    memset(&savedPrimary, 0, sizeof(savedPrimary));
    if (preservePrimary) {
        [_lock lock];
        savedPrimary = _primaryProfile;
        [_lock unlock];
    }

    /* Strictly enforce ONE active backend: completely tear down any prior backend first. */
    BOOL hadPrior = [self teardownActiveBackendTriggeringMemoryTrim:YES];

    id<K93DeskBackend> nextBackend = [self createBackendForProtocol:sanitized.protocol];
    if (nextBackend == nil) {
        if (error) {
            *error = [self makeErrorWithCode:K93DeskErrorUnsupportedProtocol
                                     message:@"Unsupported remote desktop protocol."];
        }
        k93_desk_session_secure_zero(&sanitized, sizeof(sanitized));
        k93_desk_session_secure_zero(&savedPrimary, sizeof(savedPrimary));
        [_transitionLock unlock];
        return NO;
    }

    K93H264Decoder *decoder = nil;
    K93GLESFramebufferRenderer *fbRenderer = nil;
    K93AudioEngine *audio = nil;
    const char *effAddr = k93_desk_effective_host_address(&sanitized);
    uint16_t effPort = k93_desk_effective_host_port(&sanitized);
    NSString *initMsg = [NSString stringWithFormat:@"Connecting to %s:%u...",
                         (effAddr && effAddr[0] != '\0') ? effAddr : "host",
                         (unsigned)effPort];
    uint64_t seqBefore = 0u;

    [_lock lock];
    decoder = _videoDecoder;
    fbRenderer = _framebufferRenderer;
    audio = _audioEngine;
    _activeBackend = nextBackend;
    _activeProtocol = sanitized.protocol;
    _connectionState = K93_DESK_STATE_CONNECTING;
    _lastErrorCode = 0;
    _lastErrorMessage = nil;
    _statusMessage = initMsg;
    k93_desk_session_secure_zero(&_activeProfile, sizeof(_activeProfile));
    _activeProfile = sanitized;
    _hasActiveProfile = YES;
    if (preservePrimary) {
        k93_desk_session_secure_zero(&_primaryProfile, sizeof(_primaryProfile));
        _primaryProfile = savedPrimary;
        _usingVNCCompanion = YES;
    } else {
        k93_desk_session_secure_zero(&_primaryProfile, sizeof(_primaryProfile));
        _primaryProfile = sanitized;
        _usingVNCCompanion = NO;
        k93_desk_session_secure_zero(&_lastAttemptedProfile, sizeof(_lastAttemptedProfile));
        _lastAttemptedProfile = sanitized;
        _hasLastAttemptedProfile = YES;
    }
    if (hadPrior) {
        _totalSwitchesPerformed++;
    }
    _telemetrySessionActive = YES;
    seqBefore = _stateCallbackSeq;
    [self appendConnectionLogLocked:[NSString stringWithFormat:@"%s %@ (%s)",
                                     k93_desk_protocol_name(sanitized.protocol),
                                     initMsg,
                                     k93_desk_preset_name(sanitized.preset)]];
    [_lock unlock];

    /* Emit sanitized session profile summary (zero credentials) before backend connect. */
    [[K93DeskTelemetry sharedTelemetry] beginSessionWithProfile:&sanitized];

    nextBackend.delegate = self;
    [nextBackend attachVideoDecoder:decoder
                framebufferRenderer:fbRenderer
                        audioEngine:audio];

    NSError *connectErr = nil;
    BOOL started = [nextBackend connectToHost:&sanitized error:&connectErr];
    K93DeskProtocolKind requestedProto = sanitized.protocol;
    k93_desk_session_secure_zero(&sanitized, sizeof(sanitized));
    k93_desk_session_secure_zero(&savedPrimary, sizeof(savedPrimary));

    if (!started) {
        NSError *finalErr = connectErr ? connectErr : [self makeErrorWithCode:K93DeskErrorConnectionFailed
                                                                      message:@"Failed to start backend session."];
        NSString *errMsg = (finalErr.localizedDescription.length > 0)
                               ? [finalErr.localizedDescription copy]
                               : @"Connection failed";
        BOOL endTelemetry = NO;
        [_lock lock];
        _lastErrorCode = finalErr.code;
        _lastErrorMessage = errMsg;
        _statusMessage = errMsg;
        _connectionState = K93_DESK_STATE_ERROR;
        if (_telemetrySessionActive) {
            _telemetrySessionActive = NO;
            endTelemetry = YES;
        }
        [self appendConnectionLogLocked:[NSString stringWithFormat:@"%s error: %@",
                                         k93_desk_protocol_name(requestedProto), errMsg]];
        [_lock unlock];

        int errErrno = [finalErr.userInfo[K93DeskErrorUserInfoErrnoKey] isKindOfClass:[NSNumber class]]
            ? [finalErr.userInfo[K93DeskErrorUserInfoErrnoKey] intValue] : 0;
        NSString *errStage = [finalErr.userInfo[K93DeskErrorUserInfoStageKey] isKindOfClass:[NSString class]]
            ? finalErr.userInfo[K93DeskErrorUserInfoStageKey] : @"connect_start";
        [[K93DeskTelemetry sharedTelemetry] recordErrorForProtocol:requestedProto
                                                         errorCode:finalErr.code
                                                           osErrno:errErrno
                                                             stage:errStage
                                                      serverReason:nil
                                                           message:errMsg];
        if (endTelemetry) {
            (void)[[K93DeskTelemetry sharedTelemetry] endSessionForProtocol:requestedProto
                                                                     reason:errMsg
                                                                  errorCode:finalErr.code
                                                                 finalStats:NULL];
        }

        id<K93DeskSessionManagerDelegate> del = self.delegate;
        if (del && [del respondsToSelector:@selector(sessionManager:didChangeState:protocol:message:)]) {
            [del sessionManager:self didChangeState:K93_DESK_STATE_ERROR protocol:requestedProto message:errMsg];
        }
        if (del && [del respondsToSelector:@selector(sessionManager:didEncounterError:)]) {
            [del sessionManager:self didEncounterError:finalErr];
        }
        [self postStateNotification:K93_DESK_STATE_ERROR protocol:requestedProto message:errMsg];

        [self teardownActiveBackendTriggeringMemoryTrim:YES];
        [_transitionLock unlock];
        if (error) {
            *error = finalErr;
        }
        return NO;
    }

    K93DeskProtocolKind switchedProto = nextBackend.protocolKind;
    BOOL emitConnectingFallback = NO;
    [_lock lock];
    if (_activeBackend == nextBackend && _stateCallbackSeq == seqBefore) {
        emitConnectingFallback = YES;
    }
    [_lock unlock];

    [_transitionLock unlock];

    if (emitConnectingFallback && [self isCurrentBackend:nextBackend]) {
        id<K93DeskSessionManagerDelegate> del = self.delegate;
        if (del && [del respondsToSelector:@selector(sessionManager:didChangeState:protocol:message:)]) {
            [del sessionManager:self didChangeState:K93_DESK_STATE_CONNECTING protocol:switchedProto message:initMsg];
        }
        [self postStateNotification:K93_DESK_STATE_CONNECTING protocol:switchedProto message:initMsg];
    }

    dispatch_async(dispatch_get_main_queue(), ^{
        @autoreleasepool {
            [[NSNotificationCenter defaultCenter] postNotificationName:K93DeskSessionDidSwitchBackendNotification
                                                                object:self
                                                              userInfo:@{
                                                                  K93DeskSessionProtocolKey: @(switchedProto)
                                                              }];
        }
    });
    return YES;
}

- (BOOL)connectToHost:(const K93DeskHostProfile *)profile
                error:(NSError * _Nullable * _Nullable)error {
    return [self connectInternalToHost:profile preservePrimary:NO error:error];
}

- (void)disconnectActiveSession {
    [self teardownActiveBackendTriggeringMemoryTrim:YES];
    [_lock lock];
    if (_activeBackend == nil && _lastErrorMessage == nil) {
        _lastErrorCode = 0;
        k93_desk_session_secure_zero(&_lastAttemptedProfile, sizeof(_lastAttemptedProfile));
        _hasLastAttemptedProfile = NO;
    }
    [_lock unlock];
}

#pragma mark - Active Session Operations

- (BOOL)sendInputEvent:(const K93DeskInputEvent *)event {
    if (!event) {
        return NO;
    }
    [_lock lock];
    id<K93DeskBackend> backend = _activeBackend;
    [_lock unlock];
    if (!backend) {
        return NO;
    }
    return [backend sendInputEvent:event];
}

- (void)requestKeyframe {
    [_lock lock];
    id<K93DeskBackend> backend = _activeBackend;
    K93DeskProtocolKind proto = _activeProtocol;
    [_lock unlock];
    if (backend) {
        [[K93DeskTelemetry sharedTelemetry] recordKeyframeRequestForProtocol:proto
                                                                      reason:@"session_manager"];
        [backend requestKeyframe];
    }
}

- (BOOL)toggleStill444Mode:(BOOL)enabled
                     error:(NSError * _Nullable * _Nullable)error {
    [_transitionLock lock];
    [_lock lock];
    id<K93DeskBackend> backend = _activeBackend;
    BOOL companionActive = _usingVNCCompanion;
    BOOL hasProfile = _hasActiveProfile;
    K93DeskHostProfile primary = _primaryProfile;
    K93DeskHostProfile current = _activeProfile;
    [_lock unlock];

    if (!backend || !hasProfile) {
        k93_desk_session_secure_zero(&primary, sizeof(primary));
        k93_desk_session_secure_zero(&current, sizeof(current));
        [_transitionLock unlock];
        if (error) {
            *error = [self makeErrorWithCode:K93DeskErrorNotConnected
                                     message:@"No active session to toggle 4:4:4 mode."];
        }
        return NO;
    }

    /* Returning from VNC crisp-text companion back to primary H.264 protocol. */
    if (companionActive && !enabled) {
        BOOL ok = [self connectInternalToHost:&primary preservePrimary:NO error:error];
        k93_desk_session_secure_zero(&primary, sizeof(primary));
        k93_desk_session_secure_zero(&current, sizeof(current));
        [_transitionLock unlock];
        return ok;
    }

    /* Try native backend 4:4:4 / still refinement toggle first (K93Beam, VNC, RDP). */
    if ([backend toggleStill444Mode:enabled]) {
        k93_desk_session_secure_zero(&primary, sizeof(primary));
        k93_desk_session_secure_zero(&current, sizeof(current));
        [_transitionLock unlock];
        return YES;
    }

    /* Fallback: 1-tap swap to VNC crisp-text companion port if configured on host profile. */
    if (enabled && !companionActive && current.protocol != K93_DESK_PROTO_VNC && current.vnc_companion_port > 0u) {
        if (![self isProtocolEnabled:K93_DESK_PROTO_VNC]) {
            k93_desk_session_secure_zero(&primary, sizeof(primary));
            k93_desk_session_secure_zero(&current, sizeof(current));
            [_transitionLock unlock];
            if (error) {
                *error = [self makeErrorWithCode:K93DeskErrorProtocolDisabled
                                         message:@"VNC protocol is disabled; cannot switch to 4:4:4 VNC companion."];
            }
            return NO;
        }

        K93DeskHostProfile vncProfile = current;
        vncProfile.protocol = K93_DESK_PROTO_VNC;
        vncProfile.preset = K93_DESK_PRESET_WAYVNC;
        vncProfile.port = current.vnc_companion_port;
        if (vncProfile.wired_usb_loopback) {
            vncProfile.usb_loopback_port = current.vnc_companion_port;
        }
        vncProfile.audio_enabled = false;
        vncProfile.still_444_refinement = true;

        [_lock lock];
        _primaryProfile = current;
        [_lock unlock];

        BOOL ok = [self connectInternalToHost:&vncProfile preservePrimary:YES error:error];
        k93_desk_session_secure_zero(&vncProfile, sizeof(vncProfile));
        k93_desk_session_secure_zero(&primary, sizeof(primary));
        k93_desk_session_secure_zero(&current, sizeof(current));
        [_transitionLock unlock];
        return ok;
    }

    k93_desk_session_secure_zero(&primary, sizeof(primary));
    k93_desk_session_secure_zero(&current, sizeof(current));
    [_transitionLock unlock];
    if (error) {
        *error = [self makeErrorWithCode:K93DeskErrorUnsupportedProtocol
                                 message:@"Active backend does not support 4:4:4 still toggle and no VNC companion port is configured."];
    }
    return NO;
}

- (BOOL)requestRemoteResolutionWidth:(uint16_t)width height:(uint16_t)height {
    [_lock lock];
    id<K93DeskBackend> backend = _activeBackend;
    [_lock unlock];
    if (backend && [backend respondsToSelector:@selector(requestRemoteResolutionWidth:height:)]) {
        return [backend requestRemoteResolutionWidth:width height:height];
    }
    return NO;
}

- (BOOL)submitPairingPIN:(NSString *)pin error:(NSError * _Nullable * _Nullable)error {
    if (pin.length > 0) {
        [[K93DeskTelemetry sharedTelemetry] registerEphemeralSecret:pin];
    }
    [_lock lock];
    id<K93DeskBackend> backend = _activeBackend;
    BOOL hasLast = _hasLastAttemptedProfile;
    K93DeskHostProfile lastProf = _lastAttemptedProfile;
    [_lock unlock];
    if (!backend) {
        if (hasLast && lastProf.protocol == K93_DESK_PROTO_MOONLIGHT && pin.length > 0) {
            const char *pinUtf8 = [pin UTF8String];
            if (pinUtf8 && pinUtf8[0] != '\0') {
                snprintf(lastProf.credential_key, sizeof(lastProf.credential_key), "%s", pinUtf8);
                BOOL ok = [self connectToHost:&lastProf error:error];
                k93_desk_session_secure_zero(&lastProf, sizeof(lastProf));
                return ok;
            }
        }
        k93_desk_session_secure_zero(&lastProf, sizeof(lastProf));
        if (error) {
            *error = [self makeErrorWithCode:K93DeskErrorNotConnected
                                     message:@"No active session for pairing PIN."];
        }
        return NO;
    }
    k93_desk_session_secure_zero(&lastProf, sizeof(lastProf));
    if ([backend respondsToSelector:@selector(submitPairingPIN:error:)]) {
        BOOL ok = [backend submitPairingPIN:pin error:error];
        if (ok) {
            [_lock lock];
            if (_lastErrorCode == K93DeskErrorPairingRequired) {
                _lastErrorCode = 0;
                _lastErrorMessage = nil;
            }
            [_lock unlock];
        }
        return ok;
    }
    if (error) {
        *error = [self makeErrorWithCode:K93DeskErrorUnsupportedProtocol
                                 message:@"Active protocol does not use PIN pairing."];
    }
    return NO;
}

- (K93DeskSessionStats)currentStats {
    [_lock lock];
    id<K93DeskBackend> backend = _activeBackend;
    K93DeskProtocolKind proto = _activeProtocol;
    K93DeskConnectionState st = _connectionState;
    NSString *errMsg = [_lastErrorMessage copy];
    [_lock unlock];

    if (backend != nil) {
        return [backend currentStats];
    }

    K93DeskSessionStats idle;
    memset(&idle, 0, sizeof(idle));
    idle.protocol = proto;
    idle.state = st;
    idle.video_width = K93_DESK_DEFAULT_WIDTH;
    idle.video_height = K93_DESK_DEFAULT_HEIGHT;
    snprintf(idle.mode_name, sizeof(idle.mode_name), "Idle");
    if (errMsg.length > 0 && errMsg.UTF8String != NULL) {
        snprintf(idle.status_message, sizeof(idle.status_message), "%s", errMsg.UTF8String);
    } else {
        snprintf(idle.status_message, sizeof(idle.status_message), "No active session (0 KB backend RAM)");
    }
    return idle;
}

- (nullable NSDictionary<NSString *, id> *)lastSessionPostmortem {
    return [[K93DeskTelemetry sharedTelemetry] lastPostmortemSummary];
}

#pragma mark - Memory Coordinator Pressure Hook

- (void)handleMemoryCoordinatorTier:(K93MemoryTier)tier {
    [[K93DeskTelemetry sharedTelemetry] recordMemoryWarningTier:(NSInteger)tier
                                                          rssMB:[K93DeskTelemetry currentRSSMB]];
    [_lock lock];
    id<K93DeskBackend> backend = _activeBackend;
    K93H264Decoder *decoder = _videoDecoder;
    [_lock unlock];

    if (backend && [backend respondsToSelector:@selector(handleMemoryWarningTier:)]) {
        [backend handleMemoryWarningTier:(NSInteger)tier];
    }
    if (tier >= K93MemoryTier3 && decoder != nil) {
        [decoder flush];
    }
}

#pragma mark - Notification Helper

- (void)postStateNotification:(K93DeskConnectionState)state
                     protocol:(K93DeskProtocolKind)protocol
                      message:(nullable NSString *)message {
    NSMutableDictionary *info = [NSMutableDictionary dictionaryWithCapacity:3];
    info[K93DeskSessionStateKey] = @(state);
    info[K93DeskSessionProtocolKey] = @(protocol);
    if (message != nil) {
        info[K93DeskSessionMessageKey] = message;
    }
    dispatch_async(dispatch_get_main_queue(), ^{
        @autoreleasepool {
            [[NSNotificationCenter defaultCenter] postNotificationName:K93DeskSessionDidChangeStateNotification
                                                                object:self
                                                              userInfo:info];
        }
    });
}

#pragma mark - K93DeskBackendDelegate

- (BOOL)isCurrentBackend:(id<K93DeskBackend>)backend {
    [_lock lock];
    BOOL match = (backend != nil && backend == _activeBackend);
    [_lock unlock];
    return match;
}

- (void)handleFatalFailureFromBackend:(id<K93DeskBackend>)backend
                              message:(nullable NSString *)message
                                error:(nullable NSError *)error {
    if (!backend) {
        return;
    }

    NSString *errMsg = nil;
    if (message.length > 0) {
        errMsg = [message copy];
    } else if (error.localizedDescription.length > 0) {
        errMsg = [error.localizedDescription copy];
    } else {
        errMsg = @"Connection failed";
    }

    NSError *emitErr = error ? error : [self makeErrorWithCode:K93DeskErrorConnectionFailed message:errMsg];
    K93DeskProtocolKind proto = K93_DESK_PROTO_BEAM;
    K93H264Decoder *decoder = nil;
    K93AudioEngine *audio = nil;
    uint64_t errSeq = 0u;

    BOOL endTelemetry = NO;
    [_lock lock];
    if (backend != _activeBackend) {
        [_lock unlock];
        return;
    }
    _stateCallbackSeq++;
    errSeq = _stateCallbackSeq;
    proto = _activeProtocol;
    _connectionState = K93_DESK_STATE_ERROR;
    _lastErrorCode = emitErr.code;
    _lastErrorMessage = errMsg;
    _statusMessage = errMsg;
    _activeBackend = nil;
    _hasActiveProfile = NO;
    _usingVNCCompanion = NO;
    if (_telemetrySessionActive) {
        _telemetrySessionActive = NO;
        endTelemetry = YES;
    }
    k93_desk_session_secure_zero(&_activeProfile, sizeof(_activeProfile));
    k93_desk_session_secure_zero(&_primaryProfile, sizeof(_primaryProfile));
    decoder = _videoDecoder;
    audio = _audioEngine;
    _totalTeardownsPerformed++;
    [self appendConnectionLogLocked:[NSString stringWithFormat:@"%s error: %@",
                                     k93_desk_protocol_name(proto), errMsg]];
    [_lock unlock];

    /* Prevent follow-up callbacks (e.g. didEncounterError:) and pipeline touches immediately. */
    backend.delegate = nil;
    [backend attachVideoDecoder:nil framebufferRenderer:nil audioEngine:nil];

    if (endTelemetry) {
        K93DeskSessionStats finalStats = [backend currentStats];
        (void)[[K93DeskTelemetry sharedTelemetry] endSessionForProtocol:proto
                                                                 reason:errMsg
                                                              errorCode:emitErr.code
                                                             finalStats:&finalStats];
    }

    /* 1. Emit ERROR state immediately so UI/observers see CONNECTING -> ERROR. */
    id<K93DeskSessionManagerDelegate> del = self.delegate;
    if (del && [del respondsToSelector:@selector(sessionManager:didChangeState:protocol:message:)]) {
        [del sessionManager:self didChangeState:K93_DESK_STATE_ERROR protocol:proto message:errMsg];
    }
    if (del && [del respondsToSelector:@selector(sessionManager:didEncounterError:)]) {
        [del sessionManager:self didEncounterError:emitErr];
    }
    [self postStateNotification:K93_DESK_STATE_ERROR protocol:proto message:errMsg];

    /* 2. Transition state to DISCONNECTED while preserving _lastErrorMessage & _lastAttemptedProfile,
     *    guarded by _stateCallbackSeq == errSeq so a concurrent retry/reconnect is never clobbered. */
    BOOL transitionedToIdle = NO;
    [_lock lock];
    if (_activeBackend == nil && _stateCallbackSeq == errSeq) {
        _connectionState = K93_DESK_STATE_DISCONNECTED;
        [self appendConnectionLogLocked:[NSString stringWithFormat:@"%s disconnected after error",
                                         k93_desk_protocol_name(proto)]];
        transitionedToIdle = YES;
    }
    [_lock unlock];

    if (transitionedToIdle) {
        id<K93DeskSessionManagerDelegate> delAfter = self.delegate;
        if (delAfter && [delAfter respondsToSelector:@selector(sessionManager:didChangeState:protocol:message:)]) {
            [delAfter sessionManager:self
                      didChangeState:K93_DESK_STATE_DISCONNECTED
                            protocol:proto
                             message:@"Disconnected"];
        }
        [self postStateNotification:K93_DESK_STATE_DISCONNECTED
                           protocol:proto
                            message:@"Disconnected"];
    }

    /* 3. Tear down failed backend off the backend worker thread to avoid self-join deadlock. */
    [self scheduleAsyncTeardownForBackend:backend decoder:decoder audio:audio];
}

- (void)deskBackend:(id<K93DeskBackend>)backend
     didChangeState:(K93DeskConnectionState)state
            message:(nullable NSString *)message {
    if (!backend) {
        return;
    }

    if (state == K93_DESK_STATE_ERROR) {
        [self handleFatalFailureFromBackend:backend message:message error:nil];
        return;
    }

    if (state == K93_DESK_STATE_DISCONNECTED) {
        NSString *discMsg = (message.length > 0) ? [message copy] : @"Disconnected";
        K93DeskProtocolKind proto = K93_DESK_PROTO_BEAM;
        K93H264Decoder *decoder = nil;
        K93AudioEngine *audio = nil;

        BOOL endTelemetry = NO;
        [_lock lock];
        if (backend != _activeBackend) {
            [_lock unlock];
            return;
        }
        _stateCallbackSeq++;
        proto = _activeProtocol;
        _connectionState = K93_DESK_STATE_DISCONNECTED;
        _statusMessage = discMsg;
        _activeBackend = nil;
        _hasActiveProfile = NO;
        _usingVNCCompanion = NO;
        if (_telemetrySessionActive) {
            _telemetrySessionActive = NO;
            endTelemetry = YES;
        }
        k93_desk_session_secure_zero(&_activeProfile, sizeof(_activeProfile));
        k93_desk_session_secure_zero(&_primaryProfile, sizeof(_primaryProfile));
        decoder = _videoDecoder;
        audio = _audioEngine;
        _totalTeardownsPerformed++;
        [self appendConnectionLogLocked:[NSString stringWithFormat:@"%s disconnected: %@",
                                         k93_desk_protocol_name(proto), discMsg]];
        [_lock unlock];

        backend.delegate = nil;
        [backend attachVideoDecoder:nil framebufferRenderer:nil audioEngine:nil];

        if (endTelemetry) {
            K93DeskSessionStats finalStats = [backend currentStats];
            (void)[[K93DeskTelemetry sharedTelemetry] endSessionForProtocol:proto
                                                                     reason:discMsg
                                                                  errorCode:0
                                                                 finalStats:&finalStats];
        }

        id<K93DeskSessionManagerDelegate> del = self.delegate;
        if (del && [del respondsToSelector:@selector(sessionManager:didChangeState:protocol:message:)]) {
            [del sessionManager:self didChangeState:K93_DESK_STATE_DISCONNECTED protocol:proto message:discMsg];
        }
        [self postStateNotification:K93_DESK_STATE_DISCONNECTED protocol:proto message:discMsg];

        [self scheduleAsyncTeardownForBackend:backend decoder:decoder audio:audio];
        return;
    }

    NSString *statusCopy = (message.length > 0)
                               ? [message copy]
                               : [NSString stringWithUTF8String:k93_desk_state_name(state)];
    K93DeskProtocolKind proto = K93_DESK_PROTO_BEAM;

    [_lock lock];
    if (backend != _activeBackend) {
        [_lock unlock];
        return;
    }
    _stateCallbackSeq++;
    _connectionState = state;
    _statusMessage = statusCopy;
    if (state == K93_DESK_STATE_STREAMING) {
        _lastErrorCode = 0;
        _lastErrorMessage = nil;
    }
    proto = _activeProtocol;
    [self appendConnectionLogLocked:[NSString stringWithFormat:@"%s %s: %@",
                                     k93_desk_protocol_name(proto),
                                     k93_desk_state_name(state),
                                     statusCopy]];
    [_lock unlock];

    [[K93DeskTelemetry sharedTelemetry] recordStateChange:state
                                                 protocol:proto
                                                  message:statusCopy];

    id<K93DeskSessionManagerDelegate> del = self.delegate;
    if (del && [del respondsToSelector:@selector(sessionManager:didChangeState:protocol:message:)]) {
        [del sessionManager:self didChangeState:state protocol:proto message:statusCopy];
    }
    [self postStateNotification:state protocol:proto message:statusCopy];
}

- (void)deskBackend:(id<K93DeskBackend>)backend
didReceiveVideoFrame:(const K93DeskVideoFrame *)frame {
    if (!frame || ![self isCurrentBackend:backend]) {
        return;
    }
    id<K93DeskSessionManagerDelegate> del = self.delegate;
    if (del && [del respondsToSelector:@selector(sessionManager:didReceiveVideoFrame:)]) {
        [del sessionManager:self didReceiveVideoFrame:frame];
    }
}

- (void)deskBackend:(id<K93DeskBackend>)backend
didReceiveDirtyRect:(const K93DeskDirtyRect *)rect {
    if (!rect || ![self isCurrentBackend:backend]) {
        return;
    }
    id<K93DeskSessionManagerDelegate> del = self.delegate;
    if (del && [del respondsToSelector:@selector(sessionManager:didReceiveDirtyRect:)]) {
        [del sessionManager:self didReceiveDirtyRect:rect];
    }
}

- (void)deskBackend:(id<K93DeskBackend>)backend
 didReceiveAudioPCM:(const K93DeskAudioPacket *)packet {
    if (!packet || ![self isCurrentBackend:backend]) {
        return;
    }
    id<K93DeskSessionManagerDelegate> del = self.delegate;
    if (del && [del respondsToSelector:@selector(sessionManager:didReceiveAudioPCM:)]) {
        [del sessionManager:self didReceiveAudioPCM:packet];
    }
}

- (void)deskBackend:(id<K93DeskBackend>)backend
     didUpdateStats:(const K93DeskSessionStats *)stats {
    if (!stats || ![self isCurrentBackend:backend]) {
        return;
    }
    [[K93DeskTelemetry sharedTelemetry] recordPerfFromStats:stats
                                                   uploadMs:stats->upload_ms
                                              still444Tiles:stats->still444_tiles
                                                      force:NO];
    id<K93DeskSessionManagerDelegate> del = self.delegate;
    if (del && [del respondsToSelector:@selector(sessionManager:didUpdateStats:)]) {
        [del sessionManager:self didUpdateStats:stats];
    }
    K93DeskProtocolKind proto = stats->protocol;
    K93DeskConnectionState st = stats->state;
    dispatch_async(dispatch_get_main_queue(), ^{
        @autoreleasepool {
            [[NSNotificationCenter defaultCenter] postNotificationName:K93DeskSessionDidUpdateStatsNotification
                                                                object:self
                                                              userInfo:@{
                                                                  K93DeskSessionProtocolKey: @(proto),
                                                                  K93DeskSessionStateKey: @(st)
                                                              }];
        }
    });
}

- (void)deskBackend:(id<K93DeskBackend>)backend
didReceiveClipboardText:(NSString *)text {
    if (!text || ![self isCurrentBackend:backend]) {
        return;
    }
    id<K93DeskSessionManagerDelegate> del = self.delegate;
    if (del && [del respondsToSelector:@selector(sessionManager:didReceiveClipboardText:)]) {
        [del sessionManager:self didReceiveClipboardText:text];
    }
}

- (void)deskBackend:(id<K93DeskBackend>)backend
  didEncounterError:(NSError *)error {
    if (!backend || !error) {
        return;
    }

    /* Non-fatal pairing prompt while backend stays alive in PAIRING state awaiting submitPairingPIN:. */
    if (error.code == K93DeskErrorPairingRequired) {
        BOOL keepAliveForPairing = NO;
        K93DeskProtocolKind proto = K93_DESK_PROTO_MOONLIGHT;
        NSString *errMsg = (error.localizedDescription.length > 0)
                               ? [error.localizedDescription copy]
                               : @"Host requires 4-digit pairing PIN.";
        [_lock lock];
        if (backend == _activeBackend && _connectionState == K93_DESK_STATE_PAIRING) {
            keepAliveForPairing = YES;
            proto = _activeProtocol;
            _lastErrorCode = error.code;
            _lastErrorMessage = errMsg;
            _statusMessage = errMsg;
            [self appendConnectionLogLocked:[NSString stringWithFormat:@"%s pairing required: %@",
                                             k93_desk_protocol_name(proto), errMsg]];
        }
        [_lock unlock];

        if (keepAliveForPairing) {
            id<K93DeskSessionManagerDelegate> del = self.delegate;
            if (del && [del respondsToSelector:@selector(sessionManager:didEncounterError:)]) {
                [del sessionManager:self didEncounterError:error];
            }
            return;
        }
    }

    [self handleFatalFailureFromBackend:backend
                                message:error.localizedDescription
                                  error:error];
}

- (void)deskBackend:(id<K93DeskBackend>)backend
didChangeStill444Mode:(BOOL)enabled {
    if (![self isCurrentBackend:backend]) {
        return;
    }
    id<K93DeskSessionManagerDelegate> del = self.delegate;
    if (del && [del respondsToSelector:@selector(sessionManager:didChangeStill444Mode:)]) {
        [del sessionManager:self didChangeStill444Mode:enabled];
    }
}

@end
