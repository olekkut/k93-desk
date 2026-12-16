#import "core/K93DeskSessionManager.h"
#import "core/K93DeskHostStore.h"
#import <K93ApplianceKit.h>

#import "backends/moonlight/K93MoonlightBackend.h"
#import "backends/rdp/K93RDPBackend.h"
#import "backends/vnc/K93VNCBackend.h"
#import "backends/rustdesk/K93RustDeskBackend.h"
#import "backends/beam/K93BeamBackend.h"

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
    K93PluginRegistry *_pluginRegistry;
    id<K93DeskBackend> _activeBackend;
    K93DeskProtocolKind _activeProtocol;
    K93DeskConnectionState _connectionState;
    BOOL _hasActiveProfile;
    K93DeskHostProfile _activeProfile;
    BOOL _usingVNCCompanion;
    K93DeskHostProfile _primaryProfile;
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
        _pluginRegistry = registry ? registry : [K93PluginRegistry sharedRegistry];
        _activeBackend = nil;
        _activeProtocol = K93_DESK_PROTO_BEAM;
        _connectionState = K93_DESK_STATE_DISCONNECTED;
        _hasActiveProfile = NO;
        _usingVNCCompanion = NO;
        memset(&_activeProfile, 0, sizeof(_activeProfile));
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
    [self teardownActiveBackendTriggeringMemoryTrim:NO];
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
    BOOL active = (_activeBackend != nil);
    [_lock unlock];
    return active;
}

- (K93DeskProtocolKind)activeProtocol {
    [_lock lock];
    K93DeskProtocolKind proto = _activeProtocol;
    [_lock unlock];
    return proto;
}

- (K93DeskConnectionState)connectionState {
    [_lock lock];
    id<K93DeskBackend> backend = _activeBackend;
    K93DeskConnectionState fallback = _connectionState;
    [_lock unlock];
    return backend ? backend.connectionState : fallback;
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

- (BOOL)teardownActiveBackendTriggeringMemoryTrim:(BOOL)triggerTrim {
    [_transitionLock lock];
    id<K93DeskBackend> prior = nil;
    K93DeskProtocolKind priorProto = K93_DESK_PROTO_BEAM;
    K93H264Decoder *decoder = nil;
    K93AudioEngine *audio = nil;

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
        _totalTeardownsPerformed++;
    }
    [_lock unlock];

    if (prior == nil) {
        [_transitionLock unlock];
        return NO;
    }

    @autoreleasepool {
        prior.delegate = nil;
        [prior disconnect];
        [prior attachVideoDecoder:nil framebufferRenderer:nil audioEngine:nil];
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

    [self postStateNotification:K93_DESK_STATE_DISCONNECTED
                       protocol:priorProto
                        message:@"Disconnected"];
    return YES;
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
        if (error) {
            *error = [self makeErrorWithCode:K93DeskErrorInvalidProfile
                                     message:[NSString stringWithUTF8String:reason]];
        }
        k93_desk_session_secure_zero(&sanitized, sizeof(sanitized));
        [_transitionLock unlock];
        return NO;
    }

    if (![self isProtocolEnabled:sanitized.protocol]) {
        NSString *msg = [NSString stringWithFormat:
            @"Protocol %s is disabled in K93PluginRegistry. Enable it in the Protocols tab to connect.",
            k93_desk_protocol_name(sanitized.protocol)];
        if (error) {
            *error = [self makeErrorWithCode:K93DeskErrorProtocolDisabled message:msg];
        }
        k93_desk_session_secure_zero(&sanitized, sizeof(sanitized));
        [_transitionLock unlock];
        return NO;
    }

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

    [_lock lock];
    decoder = _videoDecoder;
    fbRenderer = _framebufferRenderer;
    audio = _audioEngine;
    _activeBackend = nextBackend;
    _activeProtocol = sanitized.protocol;
    _connectionState = K93_DESK_STATE_CONNECTING;
    _activeProfile = sanitized;
    _hasActiveProfile = YES;
    if (preservePrimary) {
        _primaryProfile = savedPrimary;
        _usingVNCCompanion = YES;
    } else {
        _primaryProfile = sanitized;
        _usingVNCCompanion = NO;
    }
    if (hadPrior) {
        _totalSwitchesPerformed++;
    }
    [_lock unlock];

    nextBackend.delegate = self;
    [nextBackend attachVideoDecoder:decoder
                framebufferRenderer:fbRenderer
                        audioEngine:audio];

    NSError *connectErr = nil;
    BOOL started = [nextBackend connectToHost:&sanitized error:&connectErr];
    k93_desk_session_secure_zero(&sanitized, sizeof(sanitized));
    k93_desk_session_secure_zero(&savedPrimary, sizeof(savedPrimary));

    if (!started) {
        [self teardownActiveBackendTriggeringMemoryTrim:YES];
        [_transitionLock unlock];
        if (error) {
            *error = connectErr ? connectErr : [self makeErrorWithCode:K93DeskErrorConnectionFailed
                                                               message:@"Failed to start backend session."];
        }
        return NO;
    }

    K93DeskProtocolKind switchedProto = nextBackend.protocolKind;
    [_transitionLock unlock];

    dispatch_async(dispatch_get_main_queue(), ^{
        [[NSNotificationCenter defaultCenter] postNotificationName:K93DeskSessionDidSwitchBackendNotification
                                                            object:self
                                                          userInfo:@{
                                                              K93DeskSessionProtocolKey: @(switchedProto)
                                                          }];
    });
    return YES;
}

- (BOOL)connectToHost:(const K93DeskHostProfile *)profile
                error:(NSError * _Nullable * _Nullable)error {
    return [self connectInternalToHost:profile preservePrimary:NO error:error];
}

- (void)disconnectActiveSession {
    [self teardownActiveBackendTriggeringMemoryTrim:YES];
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
    [_lock unlock];
    if (backend) {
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
    [_lock lock];
    id<K93DeskBackend> backend = _activeBackend;
    [_lock unlock];
    if (!backend) {
        if (error) {
            *error = [self makeErrorWithCode:K93DeskErrorNotConnected
                                     message:@"No active session for pairing PIN."];
        }
        return NO;
    }
    if ([backend respondsToSelector:@selector(submitPairingPIN:error:)]) {
        return [backend submitPairingPIN:pin error:error];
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
    [_lock unlock];

    if (backend != nil) {
        return [backend currentStats];
    }

    K93DeskSessionStats idle;
    memset(&idle, 0, sizeof(idle));
    idle.protocol = proto;
    idle.state = K93_DESK_STATE_DISCONNECTED;
    idle.video_width = K93_DESK_DEFAULT_WIDTH;
    idle.video_height = K93_DESK_DEFAULT_HEIGHT;
    snprintf(idle.mode_name, sizeof(idle.mode_name), "Idle");
    snprintf(idle.status_message, sizeof(idle.status_message), "No active session (0 KB backend RAM)");
    return idle;
}

#pragma mark - Memory Coordinator Pressure Hook

- (void)handleMemoryCoordinatorTier:(K93MemoryTier)tier {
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
        [[NSNotificationCenter defaultCenter] postNotificationName:K93DeskSessionDidChangeStateNotification
                                                            object:self
                                                          userInfo:info];
    });
}

#pragma mark - K93DeskBackendDelegate

- (BOOL)isCurrentBackend:(id<K93DeskBackend>)backend {
    [_lock lock];
    BOOL match = (backend != nil && backend == _activeBackend);
    [_lock unlock];
    return match;
}

- (void)deskBackend:(id<K93DeskBackend>)backend
     didChangeState:(K93DeskConnectionState)state
            message:(nullable NSString *)message {
    if (![self isCurrentBackend:backend]) {
        return;
    }
    [_lock lock];
    _connectionState = state;
    K93DeskProtocolKind proto = backend.protocolKind;
    [_lock unlock];

    id<K93DeskSessionManagerDelegate> del = self.delegate;
    if (del && [del respondsToSelector:@selector(sessionManager:didChangeState:protocol:message:)]) {
        [del sessionManager:self didChangeState:state protocol:proto message:message];
    }
    [self postStateNotification:state protocol:proto message:message];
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
    id<K93DeskSessionManagerDelegate> del = self.delegate;
    if (del && [del respondsToSelector:@selector(sessionManager:didUpdateStats:)]) {
        [del sessionManager:self didUpdateStats:stats];
    }
    K93DeskProtocolKind proto = stats->protocol;
    K93DeskConnectionState st = stats->state;
    dispatch_async(dispatch_get_main_queue(), ^{
        [[NSNotificationCenter defaultCenter] postNotificationName:K93DeskSessionDidUpdateStatsNotification
                                                            object:self
                                                          userInfo:@{
                                                              K93DeskSessionProtocolKey: @(proto),
                                                              K93DeskSessionStateKey: @(st)
                                                          }];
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
    if (!error || ![self isCurrentBackend:backend]) {
        return;
    }
    id<K93DeskSessionManagerDelegate> del = self.delegate;
    if (del && [del respondsToSelector:@selector(sessionManager:didEncounterError:)]) {
        [del sessionManager:self didEncounterError:error];
    }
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
