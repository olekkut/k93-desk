/*
 * K93BeamBackend.h
 * K93Desk v1.0.0 - K93Beam Ultra-Lean Wireless Monitor Backend (ObjC ARC)
 *
 * Conforms to id<K93DeskBackend>. Seamlessly switches between Apple A5
 * hardware H.264 decode (K93H264Decoder) during motion and lossless Zlib
 * 4:4:4 BGRA tile refinement (K93GLESFramebufferRenderer) when static.
 */

#import <Foundation/Foundation.h>
#import "core/K93DeskBackendProtocol.h"

NS_ASSUME_NONNULL_BEGIN

@interface K93BeamBackend : NSObject <K93DeskBackend>

/* Negotiated remote framebuffer dimensions (0 when disconnected). */
@property (nonatomic, readonly) uint16_t negotiatedWidth;
@property (nonatomic, readonly) uint16_t negotiatedHeight;
@property (nonatomic, readonly) uint8_t  negotiatedFPS;

@end

NS_ASSUME_NONNULL_END
