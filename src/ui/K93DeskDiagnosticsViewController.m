/*
 * K93DeskDiagnosticsViewController.m
 * K93Desk v1.3.0 - Unified System Diagnostics, Telemetry Flight Recorder & LAN Pull UI
 *
 * Strictly iOS 8.4.1 / armv7 safe (ZERO UIAlertController, ZERO UIVisualEffectView).
 */

#import "ui/K93DeskDiagnosticsViewController.h"

static const CGFloat kK93DeskDiagControlBarHeight = 52.0f;

@interface K93DeskDiagnosticsViewController ()
@property (nonatomic, strong, readwrite) K93DeskTelemetry *telemetry;
@property (nonatomic, strong, readwrite) K93DiagnosticsViewController *systemDiagnosticsVC;
@property (nonatomic, strong, readwrite) K93TelemetryInspectorViewController *telemetryInspectorVC;

@property (nonatomic, strong) UIView *controlBar;
@property (nonatomic, strong) UIView *controlBarDivider;
@property (nonatomic, strong) UISegmentedControl *segmentControl;
@property (nonatomic, strong) UIButton *lanInfoButton;
@property (nonatomic, strong) UILabel *lanLabel;
@property (nonatomic, strong) UISwitch *lanSwitch;
@end

@implementation K93DeskDiagnosticsViewController

- (instancetype)init {
    return [self initWithTelemetry:nil theme:nil];
}

- (instancetype)initWithTheme:(nullable K93Theme *)theme {
    return [self initWithTelemetry:nil theme:theme];
}

- (instancetype)initWithTelemetry:(nullable K93DeskTelemetry *)telemetry
                            theme:(nullable K93Theme *)theme {
    self = [super initWithNibName:nil bundle:nil];
    if (self) {
        _theme = theme ?: [K93Theme currentTheme];
        _telemetry = telemetry ?: [K93DeskTelemetry sharedTelemetry];
        _selectedSegment = K93DeskDiagnosticsSegmentSystemAndTLS;
        _topContentInset = 76.0f;
        self.title = @"Diagnostics";

        _systemDiagnosticsVC = [[K93DiagnosticsViewController alloc] initWithTheme:_theme];
        _telemetryInspectorVC = [[K93TelemetryInspectorViewController alloc] initWithRecorder:_telemetry.recorder
                                                                                      theme:_theme];
    }
    return self;
}

- (void)dealloc {
    [[NSNotificationCenter defaultCenter] removeObserver:self];
}

- (UIStatusBarStyle)preferredStatusBarStyle {
    return self.theme.statusBarStyle;
}

#pragma mark - Forwarded Configuration Properties

- (void)setAppDisplayName:(nullable NSString *)appDisplayName {
    _appDisplayName = [appDisplayName copy];
    self.systemDiagnosticsVC.appDisplayName = _appDisplayName;
}

- (void)setAppVersionString:(nullable NSString *)appVersionString {
    _appVersionString = [appVersionString copy];
    self.systemDiagnosticsVC.appVersionString = _appVersionString;
}

- (void)setOnRunSelfTest:(nullable void (^)(K93DiagnosticsViewController * _Nonnull))onRunSelfTest {
    _onRunSelfTest = [onRunSelfTest copy];
    self.systemDiagnosticsVC.onRunSelfTest = _onRunSelfTest;
}

- (void)setTopContentInset:(CGFloat)topContentInset {
    _topContentInset = topContentInset;
    [self syncChildInsets];
    if (self.isViewLoaded) {
        [self.view setNeedsLayout];
    }
}

- (BOOL)lanTelemetryServerEnabled {
    return self.telemetry.lanServerRunning;
}

- (void)syncChildInsets {
    CGFloat childInset = self.topContentInset + kK93DeskDiagControlBarHeight;
    self.systemDiagnosticsVC.topContentInset = childInset;
    self.telemetryInspectorVC.topContentInset = childInset;
}

#pragma mark - View Lifecycle

- (void)viewDidLoad {
    [super viewDidLoad];
    self.automaticallyAdjustsScrollViewInsets = NO;

    [self addChildViewController:self.systemDiagnosticsVC];
    self.systemDiagnosticsVC.view.frame = self.view.bounds;
    self.systemDiagnosticsVC.view.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    [self.view addSubview:self.systemDiagnosticsVC.view];
    [self.systemDiagnosticsVC didMoveToParentViewController:self];

    [self addChildViewController:self.telemetryInspectorVC];
    self.telemetryInspectorVC.view.frame = self.view.bounds;
    self.telemetryInspectorVC.view.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    [self.view addSubview:self.telemetryInspectorVC.view];
    [self.telemetryInspectorVC didMoveToParentViewController:self];

    self.controlBar = [[UIView alloc] initWithFrame:CGRectZero];
    [self.view addSubview:self.controlBar];

    self.controlBarDivider = [[UIView alloc] initWithFrame:CGRectZero];
    [self.controlBar addSubview:self.controlBarDivider];

    self.segmentControl = [[UISegmentedControl alloc] initWithItems:@[@"System & TLS", @"Flight Recorder"]];
    self.segmentControl.selectedSegmentIndex = (NSInteger)self.selectedSegment;
    [self.segmentControl addTarget:self
                            action:@selector(handleSegmentChanged:)
                  forControlEvents:UIControlEventValueChanged];
    [self.controlBar addSubview:self.segmentControl];

    self.lanInfoButton = [UIButton buttonWithType:UIButtonTypeCustom];
    self.lanInfoButton.titleLabel.font = [UIFont fontWithName:@"Menlo-Regular" size:12.0f]
        ?: [UIFont systemFontOfSize:12.0f];
    self.lanInfoButton.contentHorizontalAlignment = UIControlContentHorizontalAlignmentRight;
    [self.lanInfoButton addTarget:self
                           action:@selector(handleLANInfoTapped:)
                 forControlEvents:UIControlEventTouchUpInside];
    [self.controlBar addSubview:self.lanInfoButton];

    self.lanLabel = [[UILabel alloc] initWithFrame:CGRectZero];
    self.lanLabel.font = [UIFont fontWithName:@"HelveticaNeue-Medium" size:13.0f]
        ?: [UIFont systemFontOfSize:13.0f];
    self.lanLabel.text = @"LAN Pull";
    self.lanLabel.textAlignment = NSTextAlignmentRight;
    [self.controlBar addSubview:self.lanLabel];

    self.lanSwitch = [[UISwitch alloc] initWithFrame:CGRectZero];
    self.lanSwitch.on = self.telemetry.lanServerRunning;
    [self.lanSwitch addTarget:self
                       action:@selector(handleLANSwitchToggled:)
             forControlEvents:UIControlEventValueChanged];
    [self.controlBar addSubview:self.lanSwitch];

    NSNotificationCenter *nc = [NSNotificationCenter defaultCenter];
    [nc addObserver:self
           selector:@selector(handleThemeChanged:)
               name:K93ThemeDidChangeNotification
             object:nil];
    [nc addObserver:self
           selector:@selector(handleLANServerStateChanged:)
               name:K93DeskTelemetryLANServerDidChangeNotification
             object:nil];

    [self syncChildInsets];
    [self updateVisibleSegmentViews];
    [self updateLANStatusControls];
    [self applyTheme:self.theme];
}

- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    [self refreshMetrics];
}

- (void)viewDidLayoutSubviews {
    [super viewDidLayoutSubviews];

    CGRect bounds = self.view.bounds;
    CGFloat w = CGRectGetWidth(bounds);
    if (w < 120.0f) {
        return;
    }

    self.systemDiagnosticsVC.view.frame = bounds;
    self.telemetryInspectorVC.view.frame = bounds;

    CGFloat barY = MAX(0.0f, self.topContentInset);
    self.controlBar.frame = CGRectMake(0.0f, barY, w, kK93DeskDiagControlBarHeight);
    self.controlBarDivider.frame = CGRectMake(0.0f, kK93DeskDiagControlBarHeight - 1.0f, w, 1.0f);

    CGFloat pad = 16.0f;
    CGFloat segW = MIN(300.0f, MAX(190.0f, floorf((float)(w * 0.34f))));
    CGFloat segH = 32.0f;
    self.segmentControl.frame = CGRectMake(pad,
                                           floorf((float)((kK93DeskDiagControlBarHeight - segH) * 0.5f)),
                                           segW,
                                           segH);

    CGSize swSize = self.lanSwitch.bounds.size;
    if (swSize.width < 40.0f) {
        swSize = CGSizeMake(51.0f, 31.0f);
    }
    CGFloat swX = w - pad - swSize.width;
    CGFloat swY = floorf((float)((kK93DeskDiagControlBarHeight - swSize.height) * 0.5f));
    self.lanSwitch.frame = CGRectMake(swX, swY, swSize.width, swSize.height);

    CGFloat labelW = 64.0f;
    CGFloat labelX = swX - 8.0f - labelW;
    self.lanLabel.frame = CGRectMake(labelX, 0.0f, labelW, kK93DeskDiagControlBarHeight);

    CGFloat infoX = CGRectGetMaxX(self.segmentControl.frame) + 12.0f;
    CGFloat infoW = MAX(0.0f, labelX - infoX - 8.0f);
    self.lanInfoButton.frame = CGRectMake(infoX, 0.0f, infoW, kK93DeskDiagControlBarHeight);
    self.lanInfoButton.hidden = (infoW < 70.0f);

    [self.view bringSubviewToFront:self.controlBar];
    [self syncChildInsets];
}

#pragma mark - Segment & LAN HTTP Server Controls

- (void)setSelectedSegment:(K93DeskDiagnosticsSegment)selectedSegment {
    [self selectSegment:selectedSegment];
}

- (void)selectSegment:(K93DeskDiagnosticsSegment)segment {
    K93DeskDiagnosticsSegment clamped = (segment == K93DeskDiagnosticsSegmentFlightRecorder)
        ? K93DeskDiagnosticsSegmentFlightRecorder
        : K93DeskDiagnosticsSegmentSystemAndTLS;
    _selectedSegment = clamped;
    if (self.isViewLoaded) {
        if (self.segmentControl.selectedSegmentIndex != (NSInteger)clamped) {
            self.segmentControl.selectedSegmentIndex = (NSInteger)clamped;
        }
        [self updateVisibleSegmentViews];
        if (clamped == K93DeskDiagnosticsSegmentFlightRecorder) {
            [self.telemetryInspectorVC refreshTelemetry];
        } else {
            [self.systemDiagnosticsVC refreshMetrics];
        }
    }
}

- (void)updateVisibleSegmentViews {
    BOOL showInspector = (self.selectedSegment == K93DeskDiagnosticsSegmentFlightRecorder);
    self.systemDiagnosticsVC.view.hidden = showInspector;
    self.telemetryInspectorVC.view.hidden = !showInspector;
}

- (BOOL)setLANTelemetryServerEnabled:(BOOL)enabled
                               error:(NSError * _Nullable * _Nullable)error {
    BOOL ok = YES;
    if (enabled) {
        if (!self.telemetry.lanServerRunning) {
            ok = [self.telemetry startLANServerOnPort:K93_DESK_TELEMETRY_DEFAULT_LAN_PORT
                                                error:error];
        }
    } else {
        [self.telemetry stopLANServer];
    }
    [self updateLANStatusControls];
    return ok;
}

- (void)updateLANStatusControls {
    BOOL running = self.telemetry.lanServerRunning;
    NSString *baseURL = self.telemetry.lanServerBaseURL;

    if (running && baseURL.length > 0) {
        NSString *latestURL = [NSString stringWithFormat:@"%@/api/telemetry/latest", baseURL];
        self.telemetryInspectorVC.lanEndpointHint = latestURL;
        if (self.isViewLoaded) {
            self.lanSwitch.on = YES;
            NSString *title = [NSString stringWithFormat:@"GET %@/api/telemetry/*", baseURL];
            [self.lanInfoButton setTitle:title forState:UIControlStateNormal];
            [self.lanInfoButton setTitleColor:self.theme.accentColor forState:UIControlStateNormal];
        }
    } else {
        self.telemetryInspectorVC.lanEndpointHint = nil;
        if (self.isViewLoaded) {
            self.lanSwitch.on = NO;
            [self.lanInfoButton setTitle:@"LAN HTTP Telemetry: OFF (Read-Only)" forState:UIControlStateNormal];
            [self.lanInfoButton setTitleColor:self.theme.mutedColor forState:UIControlStateNormal];
        }
    }
}

- (void)presentLANEndpointsSheet {
    NSString *baseURL = self.telemetry.lanServerBaseURL;
    NSString *telDir = self.telemetry.telemetryDirectory ?: @"/var/mobile/Documents/K93Desk/K93Telemetry";
    NSString *msg = nil;
    if (self.telemetry.lanServerRunning && baseURL.length > 0) {
        msg = [NSString stringWithFormat:
               @"Read-only LAN HTTP server is active (zero secrets persisted):\n\n"
               @"curl %@/api/telemetry/sessions\n"
               @"curl %@/api/telemetry/latest\n"
               @"curl %@/api/telemetry/export/latest -o k93desk.jsonl\n\n"
               @"Disk path (scp):\n%@",
               baseURL, baseURL, baseURL, telDir];
    } else {
        msg = [NSString stringWithFormat:
               @"Enable 'LAN Pull' to expose read-only HTTP postmortem endpoints on port %u:\n"
               @"- /api/telemetry/sessions\n"
               @"- /api/telemetry/latest\n"
               @"- /api/telemetry/export/<id>\n\n"
               @"Rotating JSONL logs are always saved to:\n%@",
               (unsigned)K93_DESK_TELEMETRY_DEFAULT_LAN_PORT, telDir];
    }
    [K93AlertSheetController presentNoticeFrom:self
                                         title:@"Postmortem Telemetry Pull"
                                       message:msg
                                       okTitle:@"OK"
                                         theme:self.theme
                                    completion:nil];
}

#pragma mark - Actions & Notifications

- (void)handleSegmentChanged:(UISegmentedControl *)sender {
    K93DeskDiagnosticsSegment next = (sender.selectedSegmentIndex == 1)
        ? K93DeskDiagnosticsSegmentFlightRecorder
        : K93DeskDiagnosticsSegmentSystemAndTLS;
    [self selectSegment:next];
}

- (void)handleLANSwitchToggled:(UISwitch *)sender {
    BOOL wantOn = sender.isOn;
    NSError *err = nil;
    BOOL ok = [self setLANTelemetryServerEnabled:wantOn error:&err];
    if (!ok) {
        sender.on = NO;
        [K93AlertSheetController presentNoticeFrom:self
                                             title:@"LAN Telemetry Server Failed"
                                           message:(err.localizedDescription ?: @"Unable to start read-only LAN HTTP server.")
                                           okTitle:@"OK"
                                             theme:self.theme
                                        completion:nil];
        return;
    }
    if (wantOn && self.telemetry.lanServerBaseURL.length > 0) {
        [K93ToastView showInView:(self.view.window ?: self.view)
                         message:[NSString stringWithFormat:@"LAN Telemetry ON (%@)", self.telemetry.lanServerBaseURL]
                        iconName:@"network"
                           theme:self.theme
                        duration:2.2];
    } else {
        [K93ToastView showInView:(self.view.window ?: self.view)
                         message:@"LAN Telemetry Server stopped"
                        iconName:@"stop"
                           theme:self.theme
                        duration:1.6];
    }
}

- (void)handleLANInfoTapped:(UIButton *)sender {
    (void)sender;
    [self presentLANEndpointsSheet];
}

- (void)handleThemeChanged:(NSNotification *)note {
    (void)note;
    [self applyTheme:[K93Theme currentTheme]];
}

- (void)handleLANServerStateChanged:(NSNotification *)note {
    (void)note;
    if (![NSThread isMainThread]) {
        __weak typeof(self) weakSelf = self;
        dispatch_async(dispatch_get_main_queue(), ^{
            [weakSelf updateLANStatusControls];
        });
        return;
    }
    [self updateLANStatusControls];
}

#pragma mark - Public Refresh & Theme

- (void)refreshMetrics {
    [self.systemDiagnosticsVC refreshMetrics];
    [self.telemetryInspectorVC refreshTelemetry];
    [self updateLANStatusControls];
}

- (void)applyTheme:(K93Theme *)theme {
    self.theme = theme ?: [K93Theme currentTheme];
    [self.systemDiagnosticsVC applyTheme:self.theme];
    [self.telemetryInspectorVC applyTheme:self.theme];

    if (!self.isViewLoaded) {
        return;
    }
    self.view.backgroundColor = self.theme.canvasColor;
    if (self.controlBar) {
        self.controlBar.backgroundColor = self.theme.elevatedColor;
    }
    if (self.controlBarDivider) {
        self.controlBarDivider.backgroundColor = self.theme.hairlineColor;
    }
    if (self.segmentControl) {
        self.segmentControl.tintColor = self.theme.accentColor;
    }
    if (self.lanLabel) {
        self.lanLabel.textColor = self.theme.inkColor;
    }
    if (self.lanSwitch) {
        self.lanSwitch.onTintColor = self.theme.accentColor;
    }
    [self updateLANStatusControls];
    [self setNeedsStatusBarAppearanceUpdate];
}

@end
