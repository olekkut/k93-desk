/*
 * K93VNCBackend.h
 * K93Desk v1.0.0 - Objective-C ARC VNC / RFB 3.8 Backend (<K93DeskBackend>)
 *
 * Bridges pure-C99 K93VNCCore to K93GLESFramebufferRenderer (glTexSubImage2D
 * dirty rectangles for razor-sharp 4:4:4 text on wayvnc, Pi-KVM, TigerVNC,
 * TightVNC, Proxmox, DeskVNC, OpenScreens, and macOS Screen Sharing).
 */

#import <Foundation/Foundation.h>
#import "core/K93DeskBackendProtocol.h"

NS_ASSUME_NONNULL_BEGIN

@interface K93VNCBackend : NSObject <K93DeskBackend>

@end

NS_ASSUME_NONNULL_END
