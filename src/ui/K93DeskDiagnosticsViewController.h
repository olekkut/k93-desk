#import <UIKit/UIKit.h>
#import <K93ApplianceKit.h>
#import "ui/K93TelemetryInspectorViewController.h"
#import "core/K93DeskTelemetry.h"

NS_ASSUME_NONNULL_BEGIN

typedef NS_ENUM(NSInteger, K93DeskDiagnosticsSegment) {
    K93DeskDiagnosticsSegmentSystemAndTLS   = 0,
    K93DeskDiagnosticsSegmentFlightRecorder = 1
};

/*
 * K93DeskDiagnosticsViewController
 * Unified Diagnostics & Postmortem Flight Recorder tab for K93Desk v1.3.0:
 *   - Segment 0: K93DiagnosticsViewController (Mach RSS gauge, Memory Tiers, Device & Immortal TLS)
 *   - Segment 1: K93TelemetryInspectorViewController (Live JSONL flight log, Errors filter,
 *                Postmortem summary card, 1-tap Export JSONL Bundle)
 *   - Toggleable Read-Only LAN HTTP Telemetry Server (/api/telemetry/sessions,
 *     /api/telemetry/latest, /api/telemetry/export/<id>) for 1-command curl/scp pulls.
 *
 * Strictly iOS 8.4.1 / armv7 safe (ZERO UIAlertController, ZERO UIVisualEffectView).
 */
@interface K93DeskDiagnosticsViewController : UIViewController

@property (nonatomic, strong) K93Theme *theme;
@property (nonatomic, strong, readonly) K93DeskTelemetry *telemetry;
@property (nonatomic, strong, readonly) K93DiagnosticsViewController *systemDiagnosticsVC;
@property (nonatomic, strong, readonly) K93TelemetryInspectorViewController *telemetryInspectorVC;

@property (nonatomic, copy, nullable) NSString *appDisplayName;
@property (nonatomic, copy, nullable) NSString *appVersionString;
@property (nonatomic, assign) CGFloat topContentInset;
@property (nonatomic, assign) K93DeskDiagnosticsSegment selectedSegment;
@property (nonatomic, assign, readonly) BOOL lanTelemetryServerEnabled;

@property (nonatomic, copy, nullable) void (^onRunSelfTest)(K93DiagnosticsViewController *controller);

- (instancetype)initWithTheme:(nullable K93Theme *)theme;
- (instancetype)initWithTelemetry:(nullable K93DeskTelemetry *)telemetry
                            theme:(nullable K93Theme *)theme;

- (void)selectSegment:(K93DeskDiagnosticsSegment)segment;
- (BOOL)setLANTelemetryServerEnabled:(BOOL)enabled
                               error:(NSError * _Nullable * _Nullable)error;
- (void)presentLANEndpointsSheet;

- (void)refreshMetrics;
- (void)applyTheme:(K93Theme *)theme;

@end

NS_ASSUME_NONNULL_END
