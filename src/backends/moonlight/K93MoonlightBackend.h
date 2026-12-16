#import <Foundation/Foundation.h>
#import "core/K93DeskBackendProtocol.h"

NS_ASSUME_NONNULL_BEGIN

/*
 * K93MoonlightBackend
 *
 * Objective-C ARC backend conforming to <K93DeskBackend> for Moonlight /
 * GameStream hosts (Vibepollo, AlkaidLab/foundation-sunshine including Wired USB
 * 127.0.0.1 loopback mode, Sunshine, Apollo, Wolf, and Punktfunk).
 *
 * Wires pure-C99 K93MoonlightCore directly into K93ApplianceKit's Apple A5
 * hardware K93H264Decoder and K93AudioEngine, with strictly synchronous,
 * zero-leak teardown on disconnect.
 */
@interface K93MoonlightBackend : NSObject <K93DeskBackend>

@property (nonatomic, copy, readonly, nullable) NSString *connectedHostName;
@property (nonatomic, copy, readonly, nullable) NSString *serverUniqueID;
@property (nonatomic, assign, readonly) BOOL isHostPaired;
@property (nonatomic, assign, readonly) BOOL isWiredUSBMode;

@end

NS_ASSUME_NONNULL_END
