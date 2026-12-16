#import <Foundation/Foundation.h>
#import "core/K93DeskBackendProtocol.h"

NS_ASSUME_NONNULL_BEGIN

/*
 * K93RDPBackend
 * Objective-C ARC implementation of id<K93DeskBackend> backed by pure-C99 K93RDPCore.
 *
 * Dual-pipeline rendering on iPad 2 (Apple A5 / PowerVR SGX543MP2):
 *   - RDPGFX single-pass AVC420 H.264 NALUs -> K93H264Decoder (hardware VideoToolbox)
 *   - Fast-Path / Slow-Path / RDPGFX dirty-rect bitmaps -> K93GLESFramebufferRenderer
 *   - Dynamic display resize via MS-RDPEDISP (macrdp, ClawTank, hypr-rdp, wayshare, Windows)
 *
 * Guarantees synchronous, idempotent, zero-leak teardown on -disconnect and -dealloc.
 */
@interface K93RDPBackend : NSObject <K93DeskBackend>

/*
 * Optional leaf certificate SHA-256 fingerprint verification/TOFU callback.
 * Return YES to accept the server certificate, or NO to abort the connection.
 */
@property (nonatomic, copy, nullable) BOOL (^onVerifyCertificateFingerprint)(NSString *sha256Hex);

/* Last negotiated server protocol (K93_RDP_SEC_PROTOCOL_*). */
@property (nonatomic, readonly) uint32_t negotiatedSecurityProtocol;

/* YES once drdynvc Microsoft::Windows::RDS::Graphics is open. */
@property (nonatomic, readonly, getter=isGFXActive) BOOL gfxActive;

/* YES once drdynvc Microsoft::Windows::RDS::DisplayControl is open. */
@property (nonatomic, readonly, getter=isDISPActive) BOOL dispActive;

@end

NS_ASSUME_NONNULL_END
