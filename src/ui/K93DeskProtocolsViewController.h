#import <UIKit/UIKit.h>
#import <K93ApplianceKit.h>
#include "core/K93DeskHostStore.h"

@class K93DeskSessionManager;

NS_ASSUME_NONNULL_BEGIN

/*
 * K93DeskProtocolsViewController
 * Dedicated Protocol Switchboard & Global Settings tab powered by K93PluginRegistry.
 * Allows independent ON/OFF toggling of all 5 protocol engines with clear
 * non-conflicting active/standby/disabled status badges, plus iPad 2 stream
 * defaults (1024x768, 30/60 FPS, 2-15 Mbps, Wired USB 127.0.0.1, Adaptive Idle
 * Dropper, 4:4:4 Still Refinement, and TLS TOFU verification policy).
 */
@interface K93DeskProtocolsViewController : UIViewController

@property (nonatomic, strong) K93Theme *theme;
@property (nonatomic, assign) CGFloat topContentInset;
@property (nonatomic, strong, readonly) K93DeskSessionManager *sessionManager;
@property (nonatomic, copy, nullable) void (^onSettingsChanged)(void);

- (instancetype)initWithSessionManager:(K93DeskSessionManager *)sessionManager
                             hostStore:(nullable K93DeskHostStore *)hostStore
                                 theme:(nullable K93Theme *)theme;

- (void)refreshState;
- (void)applyTheme:(K93Theme *)theme;

/* Exposed for preview capture and self-test verification. */
- (K93NumberPickerSheetController *)buildDefaultBitratePickerForTheme:(K93Theme *)theme;

@end

NS_ASSUME_NONNULL_END
