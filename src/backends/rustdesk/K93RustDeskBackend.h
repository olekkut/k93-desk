/*
 * K93RustDeskBackend.h
 * K93Desk v1.0.0 - Objective-C ARC RustDesk / SubnetDesk H.264 Backend (<K93DeskBackend>)
 *
 * Bridges pure-C99 K93RustDeskCore (hbbs/hbbr relay + SubnetDesk direct LAN TCP 21118,
 * H.264-only negotiation explicitly rejecting VP9/AV1/H.265) to Apple A5 hardware
 * K93H264Decoder (AVSampleBufferDisplayLayer / VTDecompressionSession).
 */

#import <Foundation/Foundation.h>
#import "core/K93DeskBackendProtocol.h"

NS_ASSUME_NONNULL_BEGIN

@interface K93RustDeskBackend : NSObject <K93DeskBackend>

@end

NS_ASSUME_NONNULL_END
