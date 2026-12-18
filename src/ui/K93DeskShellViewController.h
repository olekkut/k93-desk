#import <UIKit/UIKit.h>
#import <K93ApplianceKit.h>
#import "ui/K93DeskDiagnosticsViewController.h"

@class K93DeskSessionManager;
@class K93DeskHostsViewController;
@class K93DeskCanvasViewController;
@class K93DeskProtocolsViewController;

NS_ASSUME_NONNULL_BEGIN

/*
 * K93DeskShellViewController
 * 4-tab K93ApplianceShellViewController hosting:
 *   0: Hosts       (K93DeskHostsViewController)
 *   1: Monitor     (K93DeskCanvasViewController)
 *   2: Protocols   (K93DeskProtocolsViewController)
 *   3: Diagnostics (K93DeskDiagnosticsViewController: System & TLS + Telemetry Flight Recorder, topContentInset = 76.0f)
 */
@interface K93DeskShellViewController : K93ApplianceShellViewController

@property (nonatomic, strong, readonly) K93DeskSessionManager *sessionManager;
@property (nonatomic, strong, readonly) K93DeskHostsViewController *hostsVC;
@property (nonatomic, strong, readonly) K93DeskCanvasViewController *canvasVC;
@property (nonatomic, strong, readonly) K93DeskProtocolsViewController *protocolsVC;
@property (nonatomic, strong, readonly) K93DeskDiagnosticsViewController *diagnosticsVC;

- (instancetype)initWithTheme:(nullable K93Theme *)theme;
- (instancetype)initWithSessionManager:(nullable K93DeskSessionManager *)sessionManager
                         storeFilePath:(nullable NSString *)storeFilePath
                                 theme:(nullable K93Theme *)theme;

- (K93MenuSheetController *)buildQuickControlsMenuForTheme:(K93Theme *)theme;

@end

NS_ASSUME_NONNULL_END
