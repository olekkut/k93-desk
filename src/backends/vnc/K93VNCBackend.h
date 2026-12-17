/*
 * K93VNCBackend.h
 * K93Desk v1.1.0 - Objective-C ARC VNC / RFB 3.8 & 3.889 (ARD) Backend (<K93DeskBackend>)
 *
 * Bridges pure-C99 K93VNCCore (Apple ARD Type 30, VeNCrypt TLS, VNCAuth DES,
 * Hextile, Tight, ZRLE, Zlib, CopyRect, RRE, Raw) to K93GLESFramebufferRenderer
 * (glTexSubImage2D dirty rectangles for razor-sharp 4:4:4 text on macOS Screen
 * Sharing, wayvnc, Pi-KVM, TigerVNC, TightVNC, Proxmox, DeskVNC, OpenScreens).
 */

#import <Foundation/Foundation.h>
#import "core/K93DeskBackendProtocol.h"

NS_ASSUME_NONNULL_BEGIN

@interface K93VNCBackend : NSObject <K93DeskBackend>

@end

NS_ASSUME_NONNULL_END
