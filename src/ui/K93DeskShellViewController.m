#import "ui/K93DeskShellViewController.h"
#import "ui/K93DeskHostsViewController.h"
#import "ui/K93DeskCanvasViewController.h"
#import "ui/K93DeskProtocolsViewController.h"
#import "ui/K93DeskDiagnosticsViewController.h"
#import "core/K93DeskSessionManager.h"
#import "core/K93DeskTelemetry.h"
#import "app/K93DeskSelfTest.h"

@interface K93DeskShellViewController () <K93DeskHostsViewControllerDelegate>
@property (nonatomic, strong, readwrite) K93DeskSessionManager *sessionManager;
@property (nonatomic, strong, readwrite) K93DeskHostsViewController *hostsVC;
@property (nonatomic, strong, readwrite) K93DeskCanvasViewController *canvasVC;
@property (nonatomic, strong, readwrite) K93DeskProtocolsViewController *protocolsVC;
@property (nonatomic, strong, readwrite) K93DeskDiagnosticsViewController *diagnosticsVC;
@end

@implementation K93DeskShellViewController

- (instancetype)initWithTheme:(nullable K93Theme *)theme {
    return [self initWithSessionManager:nil storeFilePath:nil theme:theme];
}

- (instancetype)initWithSessionManager:(nullable K93DeskSessionManager *)sessionManager
                         storeFilePath:(nullable NSString *)storeFilePath
                                 theme:(nullable K93Theme *)theme {
    K93Theme *resolved = theme ?: [K93Theme currentTheme];
    K93DeskSessionManager *mgr = sessionManager ?: [K93DeskSessionManager sharedManager];
    [mgr registerDefaultProtocolPlugins];

    K93DeskHostsViewController *hosts =
        [[K93DeskHostsViewController alloc] initWithSessionManager:mgr
                                                     storeFilePath:storeFilePath
                                                             theme:resolved];
    K93DeskCanvasViewController *canvas =
        [[K93DeskCanvasViewController alloc] initWithSessionManager:mgr
                                                              theme:resolved];
    K93DeskProtocolsViewController *protocols =
        [[K93DeskProtocolsViewController alloc] initWithSessionManager:mgr
                                                             hostStore:[hosts hostStorePointer]
                                                                 theme:resolved];
    K93DeskTelemetry *telemetry = [K93DeskTelemetry sharedTelemetry];
    K93DeskDiagnosticsViewController *diag =
        [[K93DeskDiagnosticsViewController alloc] initWithTelemetry:telemetry theme:resolved];
    diag.appDisplayName = @"K93Desk";
    diag.appVersionString = @K93_DESK_VERSION_STRING;
    diag.topContentInset = 76.0f;

    NSArray<K93ShellTabItem *> *items = @[
        [K93ShellTabItem itemWithTitle:@"Hosts" iconName:@"server" viewController:hosts],
        [K93ShellTabItem itemWithTitle:@"Monitor" iconName:@"video" viewController:canvas],
        [K93ShellTabItem itemWithTitle:@"Protocols" iconName:@"modules" viewController:protocols],
        [K93ShellTabItem itemWithTitle:@"Diagnostics" iconName:@"diagnostics" viewController:diag]
    ];

    self = [super initWithItems:items theme:resolved];
    if (self) {
        _sessionManager = mgr;
        _hostsVC = hosts;
        _canvasVC = canvas;
        _protocolsVC = protocols;
        _diagnosticsVC = diag;

        hosts.delegate = self;
        hosts.topContentInset = 76.0f;
        canvas.topContentInset = 76.0f;
        protocols.topContentInset = 76.0f;
        diag.topContentInset = 76.0f;

        self.leftStatusText = @"K93Desk 1.3";
        self.leftStatusIconName = @"wifi";
        self.leftStatusAccentBarVisible = YES;

        __weak typeof(self) weakSelf = self;

        self.onLeftStatusTapped = ^(UIView *anchorView) {
            (void)anchorView;
            K93DeskShellViewController *strongSelf = weakSelf;
            if (!strongSelf) return;
            if (strongSelf.sessionManager.hasActiveSession ||
                strongSelf.sessionManager.lastErrorMessage.length > 0) {
                [strongSelf selectTabAtIndex:1];
            } else {
                [strongSelf selectTabAtIndex:0];
            }
        };

        K93ShellActionItem *themeAct = [K93ShellActionItem circleActionWithIconName:@"theme"
                                                                 accessibilityLabel:@"Theme"
                                                                            handler:^(UIView *anchorView) {
            [weakSelf presentThemeMenuFromAnchor:anchorView];
        }];
        K93ShellActionItem *menuAct = [K93ShellActionItem circleActionWithIconName:@"settings"
                                                                accessibilityLabel:@"Controls"
                                                                           handler:^(UIView *anchorView) {
            K93DeskShellViewController *strongSelf = weakSelf;
            if (!strongSelf) return;
            K93MenuSheetController *menu = [strongSelf buildQuickControlsMenuForTheme:strongSelf.currentTheme];
            [menu setAnchorView:anchorView rect:anchorView.bounds];
            [menu presentFromViewController:strongSelf];
        }];
        self.rightActionItems = @[themeAct, menuAct];

        protocols.onSettingsChanged = ^{
            [weakSelf.hostsVC saveHostStore];
            [weakSelf.hostsVC reloadHosts];
        };

        canvas.onRequestKioskFullscreen = ^(BOOL fullscreen) {
            [weakSelf setChromeHidden:fullscreen animated:YES];
        };
        canvas.onRequestOpenHostsTab = ^{
            [weakSelf selectTabAtIndex:0];
        };
        canvas.onRequestEditHost = ^(NSString * _Nullable hostId) {
            K93DeskShellViewController *strongSelf = weakSelf;
            if (!strongSelf) return;
            [strongSelf selectTabAtIndex:0];
            if (hostId.length > 0) {
                dispatch_async(dispatch_get_main_queue(), ^{
                    [strongSelf.hostsVC presentEditFlowForHostId:hostId];
                });
            }
        };
        canvas.onSessionStateMessage = ^(NSString *message, NSString * _Nullable iconName) {
            [weakSelf showToast:message iconName:iconName];
        };
        canvas.onSaveHostCredentials = ^(NSString *hostId, NSString * _Nullable username, NSString * _Nullable password) {
            [weakSelf.hostsVC updateSavedCredentialsForHostId:hostId
                                                     username:username
                                                     password:password];
        };
        canvas.onDisableTLSForHost = ^(NSString *hostId) {
            [weakSelf.hostsVC setTLSEnabled:NO forHostId:hostId];
        };

        diag.onRunSelfTest = ^(K93DiagnosticsViewController *controller) {
            (void)controller;
            [weakSelf showToast:@"Running 140+ K93Desk silicon self-tests..." iconName:@"cpu"];
            dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
                K93DeskSelfTestSummary summary = [K93DeskSelfTest runSelfTestWithSummary];
                dispatch_async(dispatch_get_main_queue(), ^{
                    K93DeskShellViewController *strongSelf = weakSelf;
                    if (!strongSelf) return;
                    NSString *msg = [NSString stringWithFormat:@"Passed: %ld | Failed: %ld | Peak RSS: %.2f MB",
                                     (long)summary.passed, (long)summary.failed, summary.peakRSSMB];
                    [K93AlertSheetController presentNoticeFrom:strongSelf
                                                         title:(summary.failed == 0) ? @"K93Desk Self-Test PASS" : @"K93Desk Self-Test FAIL"
                                                       message:msg
                                                       okTitle:@"OK"
                                                         theme:strongSelf.currentTheme
                                                    completion:nil];
                    [strongSelf.diagnosticsVC refreshMetrics];
                });
            });
        };

        [[NSNotificationCenter defaultCenter] addObserver:self
                                                 selector:@selector(handleSessionNotification:)
                                                     name:K93DeskSessionDidChangeStateNotification
                                                   object:nil];
    }
    return self;
}

- (void)dealloc {
    [[NSNotificationCenter defaultCenter] removeObserver:self];
}

- (void)handleSessionNotification:(NSNotification *)note {
    (void)note;
    if (![NSThread isMainThread]) {
        __weak typeof(self) weakSelf = self;
        dispatch_async(dispatch_get_main_queue(), ^{
            [weakSelf handleSessionNotification:nil];
        });
        return;
    }
    if (self.sessionManager.isStreaming) {
        NSString *pName = [NSString stringWithUTF8String:k93_desk_protocol_name(self.sessionManager.activeProtocol)];
        self.leftStatusText = [NSString stringWithFormat:@"%@ LIVE", pName];
        self.leftStatusIconName = @"video";
    } else if (self.sessionManager.isConnecting) {
        NSString *pName = [NSString stringWithUTF8String:k93_desk_protocol_name(self.sessionManager.activeProtocol)];
        self.leftStatusText = [NSString stringWithFormat:@"%@ CONNECTING...", pName];
        self.leftStatusIconName = @"network";
    } else {
        self.leftStatusText = @"K93Desk 1.3";
        self.leftStatusIconName = @"wifi";
    }
}

- (void)viewDidLayoutSubviews {
    [super viewDidLayoutSubviews];
    CGFloat inset = self.chromeHidden ? 0.0f : MAX(76.0f, self.topContentInset);
    self.hostsVC.topContentInset = inset;
    self.canvasVC.topContentInset = inset;
    self.protocolsVC.topContentInset = inset;
    self.diagnosticsVC.topContentInset = 76.0f;
}

- (void)applyTheme:(K93Theme *)theme {
    [super applyTheme:theme];
    [self.hostsVC applyTheme:theme];
    [self.canvasVC applyTheme:theme];
    [self.protocolsVC applyTheme:theme];
    [self.diagnosticsVC applyTheme:theme];
}

#pragma mark - K93DeskHostsViewControllerDelegate

- (void)hostsViewController:(K93DeskHostsViewController *)controller
     didRequestConnectHost:(const K93DeskHostProfile *)profile {
    (void)controller;
    if (!profile) return;

    /* Ensure canvas pipeline is loaded & attached before starting backend */
    (void)self.canvasVC.view;

    NSError *err = nil;
    BOOL ok = [self.sessionManager connectToHost:profile error:&err];
    if (!ok) {
        if (err && K93DeskErrorIsTLSMismatch(err)) {
            [self selectTabAtIndex:1];
            [self handleSessionNotification:nil];
            [self.hostsVC reloadHosts];
            [self.protocolsVC refreshState];
            [self.canvasVC presentTLSMismatchPromptForError:err];
            return;
        }
        if (err && (err.code == K93DeskErrorAuthFailed ||
                    err.code == K93DeskErrorCredentialsRequired ||
                    err.code == K93DeskErrorPairingRequired)) {
            [self selectTabAtIndex:1];
            [self handleSessionNotification:nil];
            [self.hostsVC reloadHosts];
            [self.protocolsVC refreshState];
            [self.canvasVC presentInteractiveAuthPromptForError:err];
            return;
        }
        [K93AlertSheetController presentNoticeFrom:self
                                             title:@"Connection Failed"
                                           message:(err.localizedDescription ?: @"Unable to start remote session")
                                           okTitle:@"OK"
                                             theme:self.currentTheme
                                        completion:nil];
        return;
    }
    [self selectTabAtIndex:1];
    [self handleSessionNotification:nil];
    [self.hostsVC reloadHosts];
    [self.protocolsVC refreshState];
    [self showToast:[NSString stringWithFormat:@"Connecting %s (%s)...",
                     profile->name,
                     k93_desk_protocol_name(profile->protocol)]
           iconName:@"network"];
}

- (void)hostsViewControllerDidRequestDisconnect:(K93DeskHostsViewController *)controller {
    (void)controller;
    BOOL wasConnecting = self.sessionManager.isConnecting;
    [self.sessionManager disconnectActiveSession];
    [self handleSessionNotification:nil];
    [self.hostsVC reloadHosts];
    [self.protocolsVC refreshState];
    [self showToast:(wasConnecting ? @"Connection cancelled" : @"Session disconnected (0 KB backend RAM)")
           iconName:@"stop"];
}

- (void)hostsViewController:(K93DeskHostsViewController *)controller
            didShowMessage:(NSString *)message
                  iconName:(nullable NSString *)iconName {
    (void)controller;
    [self showToast:message iconName:iconName];
}

#pragma mark - Quick Menus

- (void)presentThemeMenuFromAnchor:(UIView *)anchor {
    K93MenuSheetController *menu = [[K93MenuSheetController alloc] initWithTitle:@"IPS LCD Display Theme"
                                                                         message:@"WCAG 2.1 AA/AAA calibrated palettes"
                                                                           theme:self.currentTheme];
    for (K93Theme *t in [K93Theme allThemes]) {
        K93ThemeMode m = t.mode;
        [menu addAction:[K93MenuAction actionWithTitle:t.displayName
                                              subtitle:t.isEInk ? @"Opaque chrome mode" : nil
                                            detailText:t.isDark ? @"Dark" : @"Light"
                                              iconName:@"theme"
                                                 style:K93MenuActionStyleDefault
                                               checked:(t.mode == self.currentTheme.mode)
                                               handler:^{
            [K93Theme setSavedThemeMode:m];
        }]];
    }
    [menu addAction:[K93MenuAction cancelActionWithTitle:@"Cancel" handler:nil]];
    [menu setAnchorView:anchor rect:anchor.bounds];
    [menu presentFromViewController:self];
}

- (K93MenuSheetController *)buildQuickControlsMenuForTheme:(K93Theme *)theme {
    K93MenuSheetController *menu = [[K93MenuSheetController alloc] initWithTitle:@"K93Desk Appliance Controls"
                                                                         message:@"K93Desk 1.3 | 5-Engine Remote Desktop & Wireless Monitor"
                                                                           theme:theme];
    __weak typeof(self) weakSelf = self;

    [menu addAction:[K93MenuAction actionWithTitle:@"Toggle Kiosk Fullscreen"
                                          subtitle:@"Hide top bar & keep screen awake"
                                        detailText:self.chromeHidden ? @"ON" : @"OFF"
                                          iconName:@"fullscreen"
                                             style:K93MenuActionStyleDefault
                                           checked:self.chromeHidden
                                           handler:^{
        BOOL next = !weakSelf.chromeHidden;
        weakSelf.canvasVC.kioskFullscreen = next;
        [K93KioskController sharedController].keepScreenAwake = next;
        [weakSelf setChromeHidden:next animated:YES];
    }]];

    [menu addAction:[K93MenuAction actionWithTitle:@"Local GPU Test Pattern"
                                          subtitle:@"Offline 1024x768 1:1 PowerVR calibration surface"
                                        detailText:@"1:1"
                                          iconName:@"grid"
                                             style:K93MenuActionStyleDefault
                                           checked:NO
                                           handler:^{
        [weakSelf selectTabAtIndex:1];
        [weakSelf.canvasVC renderSynthetic444TestPattern];
    }]];

    [menu addAction:[K93MenuAction actionWithTitle:@"Telemetry Flight Recorder"
                                          subtitle:@"Inspect live JSONL logs & export postmortem"
                                        detailText:nil
                                          iconName:@"diagnostics"
                                             style:K93MenuActionStyleDefault
                                           checked:NO
                                           handler:^{
        [weakSelf selectTabAtIndex:3];
        [weakSelf.diagnosticsVC selectSegment:K93DeskDiagnosticsSegmentFlightRecorder];
    }]];

    BOOL lanOn = [K93DeskTelemetry sharedTelemetry].lanServerRunning;
    [menu addAction:[K93MenuAction actionWithTitle:@"LAN Telemetry HTTP Pull"
                                          subtitle:@"Toggle read-only /api/telemetry/latest endpoint"
                                        detailText:lanOn ? @"ON" : @"OFF"
                                          iconName:@"network"
                                             style:K93MenuActionStyleDefault
                                           checked:lanOn
                                           handler:^{
        K93DeskShellViewController *strongSelf = weakSelf;
        if (!strongSelf) return;
        BOOL next = ![K93DeskTelemetry sharedTelemetry].lanServerRunning;
        NSError *lanErr = nil;
        BOOL ok = [strongSelf.diagnosticsVC setLANTelemetryServerEnabled:next error:&lanErr];
        if (!ok) {
            [K93AlertSheetController presentNoticeFrom:strongSelf
                                                 title:@"LAN Telemetry Server Failed"
                                               message:(lanErr.localizedDescription ?: @"Unable to bind LAN HTTP server.")
                                               okTitle:@"OK"
                                                 theme:strongSelf.currentTheme
                                            completion:nil];
        } else if (next) {
            NSString *url = [K93DeskTelemetry sharedTelemetry].lanServerBaseURL ?: @"active";
            [strongSelf showToast:[NSString stringWithFormat:@"LAN Telemetry ON (%@)", url]
                         iconName:@"network"];
        } else {
            [strongSelf showToast:@"LAN Telemetry HTTP server stopped" iconName:@"stop"];
        }
    }]];

    [menu addAction:[K93MenuAction actionWithTitle:@"Memory Tier 1 Trim"
                                          subtitle:@"Release scratch caches (512 MB Jetsam guard)"
                                        detailText:@"T1"
                                          iconName:@"memory"
                                             style:K93MenuActionStyleDefault
                                           checked:NO
                                           handler:^{
        [[K93MemoryCoordinator sharedCoordinator] handleMemoryTier:K93MemoryTier1];
        [weakSelf.diagnosticsVC refreshMetrics];
        [weakSelf showToast:@"Memory Tier 1 trim complete" iconName:@"check"];
    }]];

    [menu addAction:[K93MenuAction actionWithTitle:@"Clear Sample Hosts"
                                          subtitle:@"Remove seeded demo hosts (keeps your hosts)"
                                        detailText:nil
                                          iconName:@"trash"
                                             style:K93MenuActionStyleDestructive
                                           checked:NO
                                           handler:^{
        [weakSelf.hostsVC clearSampleHosts];
    }]];

    if (self.sessionManager.hasActiveSession) {
        NSString *stopTitle = self.sessionManager.isConnecting
            ? @"Cancel Connecting Session"
            : @"Disconnect Active Session";
        [menu addAction:[K93MenuAction actionWithTitle:stopTitle
                                              iconName:@"stop"
                                                 style:K93MenuActionStyleDestructive
                                               handler:^{
            [weakSelf.sessionManager disconnectActiveSession];
            [weakSelf handleSessionNotification:nil];
            [weakSelf.hostsVC reloadHosts];
            [weakSelf.protocolsVC refreshState];
        }]];
    }

    [menu addAction:[K93MenuAction sectionHeaderWithTitle:@"Display Themes"]];
    for (K93Theme *t in [K93Theme allThemes]) {
        K93ThemeMode m = t.mode;
        [menu addAction:[K93MenuAction actionWithTitle:t.displayName
                                              subtitle:nil
                                            detailText:t.isDark ? @"Dark" : @"Light"
                                              iconName:@"theme"
                                                 style:K93MenuActionStyleDefault
                                               checked:(t.mode == theme.mode)
                                               handler:^{
            [K93Theme setSavedThemeMode:m];
        }]];
    }

    [menu addAction:[K93MenuAction cancelActionWithTitle:@"Cancel" handler:nil]];
    return menu;
}

@end
