#import <Foundation/Foundation.h>
#import "core/K93DeskBackendProtocol.h"

@class K93PluginRegistry;
@class K93H264Decoder;
@class K93GLESFramebufferRenderer;
@class K93AudioEngine;
@class K93DeskSessionManager;

NS_ASSUME_NONNULL_BEGIN

/* Canonical K93PluginRegistry identifiers for all 5 remote desktop protocols. */
FOUNDATION_EXPORT NSString * const K93DeskPluginCategoryProtocols;
FOUNDATION_EXPORT NSString * const K93DeskPluginIDMoonlight;
FOUNDATION_EXPORT NSString * const K93DeskPluginIDRDP;
FOUNDATION_EXPORT NSString * const K93DeskPluginIDVNC;
FOUNDATION_EXPORT NSString * const K93DeskPluginIDRustDesk;
FOUNDATION_EXPORT NSString * const K93DeskPluginIDBeam;

/* Lifecycle notifications posted on the main queue. */
FOUNDATION_EXPORT NSString * const K93DeskSessionDidChangeStateNotification;
FOUNDATION_EXPORT NSString * const K93DeskSessionDidUpdateStatsNotification;
FOUNDATION_EXPORT NSString * const K93DeskSessionDidSwitchBackendNotification;
FOUNDATION_EXPORT NSString * const K93DeskSessionStateKey;
FOUNDATION_EXPORT NSString * const K93DeskSessionProtocolKey;
FOUNDATION_EXPORT NSString * const K93DeskSessionMessageKey;

@protocol K93DeskSessionManagerDelegate <NSObject>
@optional

- (void)sessionManager:(K93DeskSessionManager *)manager
        didChangeState:(K93DeskConnectionState)state
              protocol:(K93DeskProtocolKind)protocol
               message:(nullable NSString *)message;

- (void)sessionManager:(K93DeskSessionManager *)manager
  didReceiveVideoFrame:(const K93DeskVideoFrame *)frame;

- (void)sessionManager:(K93DeskSessionManager *)manager
   didReceiveDirtyRect:(const K93DeskDirtyRect *)rect;

- (void)sessionManager:(K93DeskSessionManager *)manager
    didReceiveAudioPCM:(const K93DeskAudioPacket *)packet;

- (void)sessionManager:(K93DeskSessionManager *)manager
        didUpdateStats:(const K93DeskSessionStats *)stats;

- (void)sessionManager:(K93DeskSessionManager *)manager
didReceiveClipboardText:(NSString *)text;

- (void)sessionManager:(K93DeskSessionManager *)manager
     didEncounterError:(NSError *)error;

- (void)sessionManager:(K93DeskSessionManager *)manager
 didChangeStill444Mode:(BOOL)enabled;

@end

/*
 * K93DeskSessionManager
 *
 * Central coordinator enforcing strictly ONE active protocol backend at a time:
 *   1. Registers all 5 protocol engines in K93PluginRegistry with persistent
 *      independent enable/disable switches.
 *   2. Checks K93PluginRegistry enabled state before instantiating any backend.
 *   3. Completely tears down any prior backend, flushes shared pipeline objects,
 *      releases the prior backend to nil, and triggers K93MemoryCoordinator
 *      Tier 1 trim on every switch or disconnect so inactive backends consume
 *      0 KB RAM and 0 CPU.
 *   4. Automatically disconnects if the active protocol is disabled in
 *      K93PluginRegistry while running.
 */
@interface K93DeskSessionManager : NSObject <K93DeskBackendDelegate>

@property (nonatomic, strong, readonly) K93PluginRegistry *pluginRegistry;
@property (nonatomic, strong, readonly, nullable) id<K93DeskBackend> activeBackend;
@property (nonatomic, assign, readonly) BOOL hasActiveSession;
@property (nonatomic, assign, readonly) BOOL isStreaming;
@property (nonatomic, assign, readonly) BOOL isConnecting;
@property (nonatomic, assign, readonly) K93DeskProtocolKind activeProtocol;
@property (nonatomic, assign, readonly) K93DeskConnectionState connectionState;
@property (nonatomic, assign, readonly) NSInteger lastErrorCode;
@property (nonatomic, copy, readonly, nullable) NSString *lastErrorMessage;
@property (nonatomic, copy, readonly, nullable) NSString *statusMessage;
@property (nonatomic, copy, readonly) NSArray<NSString *> *recentConnectionLog;
@property (nonatomic, assign, readonly) BOOL isStill444Active;
@property (nonatomic, assign, readonly) BOOL isUsingVNCCompanion;
@property (nonatomic, assign, readonly) NSUInteger totalSwitchesPerformed;
@property (nonatomic, assign, readonly) NSUInteger totalTeardownsPerformed;
@property (nonatomic, weak, readonly, nullable) K93H264Decoder *videoDecoder;
@property (nonatomic, weak, readonly, nullable) K93GLESFramebufferRenderer *framebufferRenderer;
@property (nonatomic, weak, readonly, nullable) K93AudioEngine *audioEngine;
@property (nonatomic, weak, nullable) id<K93DeskSessionManagerDelegate> delegate;

+ (instancetype)sharedManager;

/* Initialize with a specific plugin registry (pass nil for [K93PluginRegistry sharedRegistry]). */
- (instancetype)initWithPluginRegistry:(nullable K93PluginRegistry *)registry;

/* Register all 5 protocol plugins in pluginRegistry (idempotent). */
- (void)registerDefaultProtocolPlugins;

/* Map between protocol enum and K93PluginRegistry identifier. */
+ (NSString *)pluginIdentifierForProtocol:(K93DeskProtocolKind)protocol;

/* Query or toggle per-protocol enabled state via K93PluginRegistry. */
- (BOOL)isProtocolEnabled:(K93DeskProtocolKind)protocol;
- (void)setProtocol:(K93DeskProtocolKind)protocol enabled:(BOOL)enabled;

/* Attach shared hardware rendering/audio pipeline from canvas view controller. */
- (void)attachVideoDecoder:(nullable K93H264Decoder *)videoDecoder
       framebufferRenderer:(nullable K93GLESFramebufferRenderer *)framebufferRenderer
               audioEngine:(nullable K93AudioEngine *)audioEngine;

/*
 * Connect to host profile using its configured protocol.
 * Enforces K93PluginRegistry check, completely tears down any existing backend,
 * runs K93MemoryCoordinator Tier 1 trim, and instantiates ONLY the requested backend.
 */
- (BOOL)connectToHost:(const K93DeskHostProfile *)profile
                error:(NSError * _Nullable * _Nullable)error;

/* Synchronously tear down active backend, detach pipeline, and trigger Tier 1 trim. */
- (void)disconnectActiveSession;

/* Clear the cached last error message (e.g., when dismissing the error card). */
- (void)clearLastError;

/* Copy active host profile if a session is active. Returns YES if active. */
- (BOOL)getActiveProfile:(K93DeskHostProfile *)outProfile;

/* Copy last attempted or active host profile (preserved after error teardown for Retry / Edit Host). */
- (BOOL)getLastAttemptedProfile:(K93DeskHostProfile *)outProfile;

/* Forward input event to the active backend. */
- (BOOL)sendInputEvent:(const K93DeskInputEvent *)event;

/* Request immediate keyframe / full screen refresh from active backend. */
- (void)requestKeyframe;

/*
 * Toggle lossless 4:4:4 crisp-text / still refinement mode.
 * Delegates to active backend first; if backend does not natively toggle 4:4:4
 * and the active profile specifies a vnc_companion_port (and VNC is enabled),
 * cleanly swaps to K93VNCBackend on the companion port (and swaps back when disabled)
 * while maintaining strictly one active backend at all times.
 */
- (BOOL)toggleStill444Mode:(BOOL)enabled
                     error:(NSError * _Nullable * _Nullable)error;

/* Optional dynamic resize & pairing pass-throughs. */
- (BOOL)requestRemoteResolutionWidth:(uint16_t)width height:(uint16_t)height;
- (BOOL)submitPairingPIN:(NSString *)pin error:(NSError * _Nullable * _Nullable)error;

/* Return current session stats (or clean disconnected defaults when idle). */
- (K93DeskSessionStats)currentStats;

/* Return sanitized postmortem summary dictionary from the most recently ended session. */
- (nullable NSDictionary<NSString *, id> *)lastSessionPostmortem;

@end

NS_ASSUME_NONNULL_END
