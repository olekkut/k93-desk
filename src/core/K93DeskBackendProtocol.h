#import <Foundation/Foundation.h>
#include "core/K93DeskProtocol.h"

@class K93H264Decoder;
@class K93GLESFramebufferRenderer;
@class K93AudioEngine;

@protocol K93DeskBackend;

NS_ASSUME_NONNULL_BEGIN

FOUNDATION_EXPORT NSString * const K93DeskErrorDomain;

typedef NS_ENUM(NSInteger, K93DeskErrorCode) {
    K93DeskErrorInvalidProfile      = 1001,
    K93DeskErrorProtocolDisabled    = 1002,
    K93DeskErrorUnsupportedProtocol = 1003,
    K93DeskErrorConnectionFailed    = 1004,
    K93DeskErrorTLSFailed           = 1005,
    K93DeskErrorAuthFailed          = 1006,
    K93DeskErrorProtocolViolation   = 1007,
    K93DeskErrorNotConnected        = 1008,
    K93DeskErrorOutOfMemory         = 1009,
    K93DeskErrorTimeout             = 1010,
    K93DeskErrorCredentialsRequired = 1011,
    K93DeskErrorPairingRequired     = 1012,
    K93DeskErrorTLSMismatch         = 1013,
    K93DeskErrorStartTLSFailed      = 1014
};

/*
 * Standard NSError userInfo keys for structured postmortem telemetry and
 * actionable UI recovery (macros avoid extra linker symbols in test targets).
 */
#define K93DeskErrorUserInfoStageKey             @"K93DeskErrorStage"
#define K93DeskErrorUserInfoErrnoKey             @"K93DeskErrorErrno"
#define K93DeskErrorUserInfoTLSCodeKey           @"K93DeskErrorTLSCode"
#define K93DeskErrorUserInfoSuggestDisableTLSKey @"K93DeskErrorSuggestDisableTLS"
#define K93DeskErrorUserInfoDetailKey            @"K93DeskErrorDetail"

static inline __attribute__((unused)) BOOL K93DeskErrorIsTLSMismatch(NSError * _Nullable error) {
    if (!error) {
        return NO;
    }
    if ([error.domain isEqualToString:K93DeskErrorDomain] &&
        error.code == K93DeskErrorTLSMismatch) {
        return YES;
    }
    id flag = error.userInfo[K93DeskErrorUserInfoSuggestDisableTLSKey];
    return ([flag isKindOfClass:[NSNumber class]] && [(NSNumber *)flag boolValue]);
}

/*
 * Delegate callbacks invoked by a K93DeskBackend implementation.
 * Implementations may invoke these on a worker queue or the main queue;
 * K93DeskSessionManager marshals UI-facing notifications cleanly.
 */
@protocol K93DeskBackendDelegate <NSObject>
@optional

- (void)deskBackend:(id<K93DeskBackend>)backend
     didChangeState:(K93DeskConnectionState)state
            message:(nullable NSString *)message;

- (void)deskBackend:(id<K93DeskBackend>)backend
didReceiveVideoFrame:(const K93DeskVideoFrame *)frame;

- (void)deskBackend:(id<K93DeskBackend>)backend
didReceiveDirtyRect:(const K93DeskDirtyRect *)rect;

- (void)deskBackend:(id<K93DeskBackend>)backend
 didReceiveAudioPCM:(const K93DeskAudioPacket *)packet;

- (void)deskBackend:(id<K93DeskBackend>)backend
     didUpdateStats:(const K93DeskSessionStats *)stats;

- (void)deskBackend:(id<K93DeskBackend>)backend
didReceiveClipboardText:(NSString *)text;

- (void)deskBackend:(id<K93DeskBackend>)backend
  didEncounterError:(NSError *)error;

- (void)deskBackend:(id<K93DeskBackend>)backend
didChangeStill444Mode:(BOOL)enabled;

@end

/*
 * Uniform Objective-C ARC protocol implemented by all 5 mutually-exclusive
 * remote desktop & wireless monitor backends:
 *   - K93MoonlightBackend (src/backends/moonlight/K93MoonlightBackend.h)
 *   - K93RDPBackend       (src/backends/rdp/K93RDPBackend.h)
 *   - K93VNCBackend       (src/backends/vnc/K93VNCBackend.h)
 *   - K93RustDeskBackend  (src/backends/rustdesk/K93RustDeskBackend.h)
 *   - K93BeamBackend      (src/backends/beam/K93BeamBackend.h)
 *
 * Strictly ONE backend instance exists at any time inside K93DeskSessionManager.
 * On disconnect, the backend MUST synchronously stop all worker threads/queues,
 * close sockets/TLS streams, flush/detach shared pipeline objects, and release
 * all C/ObjC allocations so inactive protocols use 0 KB RAM and 0 CPU.
 */
@protocol K93DeskBackend <NSObject>

@property (nonatomic, readonly) K93DeskProtocolKind protocolKind;
@property (nonatomic, copy, readonly) NSString *pluginIdentifier;
@property (nonatomic, copy, readonly) NSString *displayName;
@property (nonatomic, readonly) K93DeskConnectionState connectionState;
@property (nonatomic, readonly) BOOL isStill444Active;
@property (nonatomic, weak, nullable) id<K93DeskBackendDelegate> delegate;

/* Attach or detach shared hardware rendering and audio pipeline instances. */
- (void)attachVideoDecoder:(nullable K93H264Decoder *)videoDecoder
       framebufferRenderer:(nullable K93GLESFramebufferRenderer *)framebufferRenderer
               audioEngine:(nullable K93AudioEngine *)audioEngine;

/* Initiate connection using profile. Returns NO and populates error on invalid/failed start. */
- (BOOL)connectToHost:(const K93DeskHostProfile *)profile
                error:(NSError * _Nullable * _Nullable)error;

/* Synchronous, idempotent, zero-leak teardown of sockets, threads, and core C state. */
- (void)disconnect;

/* Forward normalized input event to remote host. Returns YES if queued/sent. */
- (BOOL)sendInputEvent:(const K93DeskInputEvent *)event;

/* Request immediate IDR keyframe or full framebuffer refresh. */
- (void)requestKeyframe;

/* Toggle crisp 4:4:4 still refinement / lossless mode. Returns YES if applied by backend. */
- (BOOL)toggleStill444Mode:(BOOL)enabled;

/* Return thread-safe snapshot of current session statistics. */
- (K93DeskSessionStats)currentStats;

@optional

/* Dynamic remote display resize request (RDP DISP, VNC ExtendedDesktopSize, K93Beam). */
- (BOOL)requestRemoteResolutionWidth:(uint16_t)width height:(uint16_t)height;

/* Submit pairing PIN (Moonlight / Sunshine / Apollo / Vibepollo). */
- (BOOL)submitPairingPIN:(NSString *)pin error:(NSError * _Nullable * _Nullable)error;

/* Optional hook invoked on K93MemoryCoordinator pressure events. */
- (void)handleMemoryWarningTier:(NSInteger)tier;

@end

NS_ASSUME_NONNULL_END
