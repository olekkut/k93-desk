/*
 * K93VNCBackend.h
 * K93Desk v1.2.0 - Objective-C ARC VNC / RFB 3.8 & 3.889 (ARD) Turbo Backend (<K93DeskBackend>)
 *
 * Bridges pure-C99 K93VNCCore (Apple ARD Type 30, VeNCrypt TLS, VNCAuth DES,
 * 16-bit RGB565 Fast Motion + 32-bit RGBA8888 4:4:4, 350ms still refinement,
 * Hextile, Tight JPEG, ZRLE, Zlib, CopyRect, RRE, Raw) to K93GLESFramebufferRenderer
 * via a fixed 4-slot zero-alloc reusable staging ring.
 */

#import <Foundation/Foundation.h>
#import "core/K93DeskBackendProtocol.h"

NS_ASSUME_NONNULL_BEGIN

@interface K93VNCBackend : NSObject <K93DeskBackend>

@end

NS_ASSUME_NONNULL_END
