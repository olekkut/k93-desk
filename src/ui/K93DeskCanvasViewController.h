#import <UIKit/UIKit.h>
#import <K93ApplianceKit.h>
#import "core/K93DeskSessionManager.h"

NS_ASSUME_NONNULL_BEGIN

/* Posted synchronously when user triggers 1-tap "Disable TLS & Retry" if onDisableTLSForHost is nil. */
FOUNDATION_EXPORT NSString * const K93DeskHostDidRequestDisableTLSNotification;
FOUNDATION_EXPORT NSString * const K93DeskHostIdUserInfoKey;

/*
 * K93DeskCanvasViewController
 * 60-FPS fullscreen/windowed remote display canvas hosting BOTH:
 *   1. K93H264Decoder (AVSampleBufferDisplayLayer zero-copy hardware H.264)
 *   2. K93GLESFramebufferView (K93GLESFramebufferRenderer 4:4:4 dirty-rect surface
 *      with mandatory background glFinish() pause safety)
 * Plus multi-touch Direct vs Trackpad input, pinch-zoom/pan, Bluetooth 2.1
 * UIKeyCommand router, virtual keyboard + K93KeyboardAccessoryBar, floating
 * collapsible toolbar (4:4:4 toggle, Kiosk toggle, Keyboard, HUD, Disconnect),
 * and live telemetry HUD (FPS / Mbps / RTT / RSS / Active Protocol).
 */
@interface K93DeskCanvasViewController : UIViewController <K93DeskSessionManagerDelegate>

@property (nonatomic, strong) K93Theme *theme;
@property (nonatomic, assign) CGFloat topContentInset;
@property (nonatomic, strong, readonly) K93DeskSessionManager *sessionManager;
@property (nonatomic, strong, readonly) K93H264Decoder *h264Decoder;
@property (nonatomic, strong, readonly) K93GLESFramebufferView *framebufferView;
@property (nonatomic, strong, readonly) K93AudioEngine *audioEngine;
@property (nonatomic, strong, readonly) K93KeyboardAccessoryBar *accessoryBar;
@property (nonatomic, strong, readonly) K93HardwareKeyRouter *hardwareKeyRouter;

@property (nonatomic, assign) BOOL trackpadMode;
@property (nonatomic, assign) BOOL toolbarCollapsed;
@property (nonatomic, assign) BOOL statsHUDVisible;
@property (nonatomic, assign) BOOL kioskFullscreen;
@property (nonatomic, assign) BOOL virtualKeyboardVisible;
@property (nonatomic, assign, readonly) CGFloat currentZoomScale;
@property (nonatomic, assign, readonly) BOOL showingGLES444Surface;
@property (nonatomic, assign, readonly) BOOL showingTLSMismatchBanner;

@property (nonatomic, copy, nullable) void (^onRequestKioskFullscreen)(BOOL fullscreen);
@property (nonatomic, copy, nullable) void (^onRequestOpenHostsTab)(void);
@property (nonatomic, copy, nullable) void (^onRequestEditHost)(NSString * _Nullable hostId);
@property (nonatomic, copy, nullable) void (^onSessionStateMessage)(NSString *message, NSString * _Nullable iconName);
@property (nonatomic, copy, nullable) void (^onSaveHostCredentials)(NSString *hostId, NSString * _Nullable username, NSString * _Nullable password);
@property (nonatomic, copy, nullable) void (^onDisableTLSForHost)(NSString *hostId);

- (instancetype)initWithSessionManager:(K93DeskSessionManager *)sessionManager
                                 theme:(nullable K93Theme *)theme;

- (void)applyTheme:(K93Theme *)theme;
- (void)pauseRenderingForBackground;
- (void)resumeRenderingFromBackground;
- (void)resetZoomAndPan;
- (void)setVirtualKeyboardVisible:(BOOL)visible animated:(BOOL)animated;
- (void)refreshStatsHUD;
- (CGPoint)desktopPointFromViewPoint:(CGPoint)pt;
- (CGPoint)viewPointFromDesktopPoint:(CGPoint)dpt;
- (void)presentInteractiveAuthPromptForError:(NSError *)error;
- (void)presentTLSMismatchPromptForError:(NSError *)error;
- (BOOL)disableTLSAndRetryLastHost:(NSError * _Nullable * _Nullable)outError;

/*
 * Uploads a crisp 1024x768 4:4:4 test pattern via glTexSubImage2D into the
 * PowerVR GLES2 framebuffer view for calibration, self-test, and live PNG previews.
 */
- (BOOL)renderSynthetic444TestPattern;
- (nullable UIImage *)snapshotGLESFramebuffer;

@end

NS_ASSUME_NONNULL_END
