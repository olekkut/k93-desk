#import "app/K93DeskAppDelegate.h"
#import "app/K93DeskSelfTest.h"
#import "ui/K93DeskShellViewController.h"
#import "ui/K93DeskCanvasViewController.h"
#import "core/K93DeskSessionManager.h"
#import "core/K93DeskTelemetry.h"
#import <K93ApplianceKit.h>
#include <stdlib.h>

static NSString * _Nullable k93_desk_cli_value_for_flag(NSArray<NSString *> *args, NSString *flag) {
    NSString *prefix = [flag stringByAppendingString:@"="];
    for (NSUInteger i = 1; i < args.count; i++) {
        NSString *arg = args[i];
        if ([arg isEqualToString:flag] && i + 1 < args.count) {
            return args[i + 1];
        }
        if ([arg hasPrefix:prefix]) {
            return [arg substringFromIndex:prefix.length];
        }
    }
    return nil;
}

@interface K93DeskAppDelegate ()
@property (nonatomic, strong, readwrite, nullable) K93DeskShellViewController *shellController;
@end

@implementation K93DeskAppDelegate

- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)launchOptions {
    (void)application;
    (void)launchOptions;

    /* Initialize Jetsam memory coordinator, deep telemetry flight recorder & kiosk telemetry before UI allocation */
    K93MemoryCoordinator *mc = [K93MemoryCoordinator sharedCoordinator];
    mc.rssBudgetBytes = 28u * 1024u * 1024u;
    [mc startObserving];
    (void)[K93DeskTelemetry sharedTelemetry];
    [[K93KioskController sharedController] startBatteryMonitoring];

    [[K93DeskSessionManager sharedManager] registerDefaultProtocolPlugins];

    K93Theme *theme = [K93Theme currentTheme];
    [K93GlassAssetFactory prebakeAssetsForTheme:theme];

    self.window = [[UIWindow alloc] initWithFrame:[UIScreen mainScreen].bounds];
    self.window.backgroundColor = theme.canvasColor;
    self.window.tintColor = theme.accentColor;

    self.shellController = [[K93DeskShellViewController alloc] initWithTheme:theme];
    self.window.rootViewController = self.shellController;
    [self.window makeKeyAndVisible];

    NSArray<NSString *> *args = [[NSProcessInfo processInfo] arguments];
    NSString *previewDir = k93_desk_cli_value_for_flag(args, @"--render-previews");
    BOOL alsoSelfTest = [args containsObject:@"--self-test"];
    if (previewDir.length > 0 || alsoSelfTest) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.25 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            int rc = 0;
            if (alsoSelfTest) {
                rc = [K93DeskSelfTest runSelfTest];
            }
            int prc = 0;
            if (previewDir.length > 0) {
                prc = [K93DeskSelfTest renderPreviewsToDirectory:previewDir window:self.window];
            }
            exit((rc == 0 && prc == 0) ? 0 : 1);
        });
    }

    return YES;
}

- (void)applicationWillResignActive:(UIApplication *)application {
    (void)application;
    [self.shellController.canvasVC pauseRenderingForBackground];
    [[K93DeskTelemetry sharedTelemetry] flush];
}

- (void)applicationDidEnterBackground:(UIApplication *)application {
    (void)application;
    [self.shellController.canvasVC pauseRenderingForBackground];
    K93MemoryCoordinator *mc = [K93MemoryCoordinator sharedCoordinator];
    if (!mc.isObserving) {
        [mc notifyDidEnterBackground];
    }
    [[K93DeskTelemetry sharedTelemetry] flush];
}

- (void)applicationDidReceiveMemoryWarning:(UIApplication *)application {
    (void)application;
    K93MemoryCoordinator *mc = [K93MemoryCoordinator sharedCoordinator];
    if (!mc.isObserving) {
        [mc handleDidReceiveMemoryWarning];
    }
}

- (void)applicationWillTerminate:(UIApplication *)application {
    (void)application;
    [[K93DeskSessionManager sharedManager] disconnectActiveSession];
    [[K93DeskTelemetry sharedTelemetry] stopLANServer];
    [[K93DeskTelemetry sharedTelemetry] flush];
}

@end
