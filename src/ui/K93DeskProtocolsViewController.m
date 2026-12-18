#import "ui/K93DeskProtocolsViewController.h"
#import "core/K93DeskSessionManager.h"

#include <math.h>

static UIButton *k93_desk_proto_make_pill_button(NSString *title,
                                                 NSString * _Nullable iconName,
                                                 K93Theme *theme) {
    UIButton *btn = [UIButton buttonWithType:UIButtonTypeCustom];
    btn.titleLabel.font = [UIFont fontWithName:@"HelveticaNeue-Medium" size:13.0f]
                       ?: [UIFont boldSystemFontOfSize:13.0f];
    btn.titleLabel.lineBreakMode = NSLineBreakByTruncatingTail;
    btn.contentEdgeInsets = UIEdgeInsetsMake(0.0f, 12.0f, 0.0f, 12.0f);
    [btn setTitle:title forState:UIControlStateNormal];
    [btn setTitleColor:theme.primaryOnGlassColor forState:UIControlStateNormal];
    [btn setBackgroundImage:[K93GlassAssetFactory pillImageForTheme:theme] forState:UIControlStateNormal];
    if (iconName.length > 0) {
        UIImage *icon = [K93GlassAssetFactory vectorIconNamed:iconName size:14.0f color:theme.accentOnGlassColor];
        if (icon) {
            [btn setImage:icon forState:UIControlStateNormal];
            btn.imageEdgeInsets = UIEdgeInsetsMake(0.0f, -3.0f, 0.0f, 4.0f);
        }
    }
    return btn;
}

@interface K93DeskProtocolRowView : UIView
@property (nonatomic, assign) K93DeskProtocolKind protocolKind;
@property (nonatomic, strong) UIImageView *bgView;
@property (nonatomic, strong) UIImageView *iconView;
@property (nonatomic, strong) UILabel *titleLabel;
@property (nonatomic, strong) UILabel *detailLabel;
@property (nonatomic, strong) K93StatusBadgeView *statusBadge;
@property (nonatomic, strong) UISwitch *toggleSwitch;
@property (nonatomic, copy, nullable) void (^onToggle)(K93DeskProtocolKind kind, BOOL enabled);
@end

@implementation K93DeskProtocolRowView

- (instancetype)initWithProtocol:(K93DeskProtocolKind)kind
                           title:(NSString *)title
                          detail:(NSString *)detail
                        iconName:(NSString *)iconName
                           theme:(K93Theme *)theme {
    self = [super initWithFrame:CGRectZero];
    if (self) {
        self.opaque = NO;
        _protocolKind = kind;

        _bgView = [[UIImageView alloc] initWithImage:[K93GlassAssetFactory cardImageForTheme:theme]];
        _bgView.userInteractionEnabled = NO;
        [self addSubview:_bgView];

        _iconView = [[UIImageView alloc] initWithImage:[K93GlassAssetFactory vectorIconNamed:iconName
                                                                                        size:18.0f
                                                                                       color:theme.accentOnGlassColor]];
        _iconView.contentMode = UIViewContentModeCenter;
        [self addSubview:_iconView];

        _titleLabel = [[UILabel alloc] initWithFrame:CGRectZero];
        _titleLabel.font = [UIFont boldSystemFontOfSize:15.0f];
        _titleLabel.text = title;
        _titleLabel.textColor = theme.primaryOnGlassColor;
        [self addSubview:_titleLabel];

        _detailLabel = [[UILabel alloc] initWithFrame:CGRectZero];
        _detailLabel.font = [UIFont systemFontOfSize:12.0f];
        _detailLabel.text = detail;
        _detailLabel.textColor = theme.secondaryOnGlassColor;
        _detailLabel.lineBreakMode = NSLineBreakByTruncatingTail;
        [self addSubview:_detailLabel];

        _statusBadge = [[K93StatusBadgeView alloc] initWithText:@"STANDBY 0 KB"
                                                          level:K93SemanticLevelNeutral
                                                          theme:theme];
        [self addSubview:_statusBadge];

        _toggleSwitch = [[UISwitch alloc] initWithFrame:CGRectZero];
        _toggleSwitch.onTintColor = theme.accentColor;
        [_toggleSwitch addTarget:self action:@selector(handleSwitchChanged:) forControlEvents:UIControlEventValueChanged];
        [self addSubview:_toggleSwitch];
    }
    return self;
}

- (void)handleSwitchChanged:(UISwitch *)sender {
    if (self.onToggle) {
        self.onToggle(self.protocolKind, sender.isOn);
    }
}

- (void)updateStreaming:(BOOL)isStreaming
             connecting:(BOOL)isConnecting
                enabled:(BOOL)enabled
               iconName:(NSString *)iconName
                  theme:(K93Theme *)theme {
    self.bgView.image = [K93GlassAssetFactory cardImageForTheme:theme];
    self.iconView.image = [K93GlassAssetFactory vectorIconNamed:iconName size:18.0f color:theme.accentOnGlassColor];
    self.titleLabel.textColor = theme.primaryOnGlassColor;
    self.detailLabel.textColor = theme.secondaryOnGlassColor;
    self.toggleSwitch.onTintColor = theme.accentColor;
    if (self.toggleSwitch.isOn != enabled) {
        [self.toggleSwitch setOn:enabled animated:NO];
    }

    if (isStreaming) {
        self.statusBadge.text = @"LIVE";
        self.statusBadge.level = K93SemanticLevelSuccess;
    } else if (isConnecting) {
        self.statusBadge.text = @"CONNECTING";
        self.statusBadge.level = K93SemanticLevelInfo;
    } else if (enabled) {
        self.statusBadge.text = @"STANDBY 0 KB";
        self.statusBadge.level = K93SemanticLevelNeutral;
    } else {
        self.statusBadge.text = @"DISABLED";
        self.statusBadge.level = K93SemanticLevelWarning;
    }
    [self.statusBadge applyTheme:theme];
    [self setNeedsLayout];
}

- (void)layoutSubviews {
    [super layoutSubviews];
    CGRect b = self.bounds;
    CGFloat w = floorf((float)CGRectGetWidth(b));
    CGFloat h = floorf((float)CGRectGetHeight(b));
    if (w < 40.0f || h < 40.0f) return;

    self.bgView.frame = b;

    CGFloat pad = 14.0f;
    CGSize swSz = [self.toggleSwitch sizeThatFits:CGSizeZero];
    CGFloat swX = floorf((float)(w - pad - swSz.width));
    CGFloat swY = floorf((float)((h - swSz.height) * 0.5f));
    self.toggleSwitch.frame = CGRectMake(swX, swY, swSz.width, swSz.height);

    CGSize badgeSz = [self.statusBadge sizeThatFits:CGSizeMake(140.0f, 24.0f)];
    CGFloat badgeW = ceilf((float)MAX(badgeSz.width, 92.0f));
    CGFloat badgeX = floorf((float)(swX - 12.0f - badgeW));
    self.statusBadge.frame = CGRectMake(badgeX, floorf((float)((h - 24.0f) * 0.5f)), badgeW, 24.0f);

    self.iconView.frame = CGRectMake(pad, floorf((float)((h - 24.0f) * 0.5f)), 24.0f, 24.0f);
    CGFloat textX = pad + 32.0f;
    CGFloat textW = MAX(80.0f, badgeX - textX - 10.0f);
    self.titleLabel.frame = CGRectMake(textX, 11.0f, floorf((float)textW), 20.0f);
    self.detailLabel.frame = CGRectMake(textX, 33.0f, floorf((float)textW), 18.0f);
}

@end

@interface K93DeskProtocolsViewController ()
@property (nonatomic, strong, readwrite) K93DeskSessionManager *sessionManager;
@property (nonatomic, strong) UIScrollView *scrollView;

@property (nonatomic, strong) UIView *bannerCard;
@property (nonatomic, strong) UIImageView *bannerBgView;
@property (nonatomic, strong) UILabel *bannerTitleLabel;
@property (nonatomic, strong) UILabel *bannerSummaryLabel;
@property (nonatomic, strong) K93StatusBadgeView *guardBadge;
@property (nonatomic, strong) UIButton *resetDefaultsButton;

@property (nonatomic, strong) UILabel *enginesHeaderLabel;
@property (nonatomic, strong) NSMutableArray<K93DeskProtocolRowView *> *protocolRows;

@property (nonatomic, strong) UILabel *settingsHeaderLabel;
@property (nonatomic, strong) UIView *settingsCard;
@property (nonatomic, strong) UIImageView *settingsBgView;

@property (nonatomic, strong) UILabel *resLabel;
@property (nonatomic, strong) UIButton *resButton;
@property (nonatomic, strong) UILabel *fpsLabel;
@property (nonatomic, strong) UIButton *fpsButton;
@property (nonatomic, strong) UILabel *bitrateLabel;
@property (nonatomic, strong) UIButton *bitrateButton;

@property (nonatomic, strong) UILabel *usbLabel;
@property (nonatomic, strong) UISwitch *usbSwitch;
@property (nonatomic, strong) UILabel *idleLabel;
@property (nonatomic, strong) UISwitch *idleSwitch;
@property (nonatomic, strong) UILabel *stillLabel;
@property (nonatomic, strong) UISwitch *stillSwitch;
@property (nonatomic, strong) UILabel *tofuLabel;
@property (nonatomic, strong) UISwitch *tofuSwitch;
@property (nonatomic, strong) UILabel *tlsInfoLabel;

@property (nonatomic, strong) UILabel *logHeaderLabel;
@property (nonatomic, strong) UIView *logCard;
@property (nonatomic, strong) UIImageView *logBgView;
@property (nonatomic, strong) UILabel *logStatusLabel;
@property (nonatomic, strong) UIView *logTextBox;
@property (nonatomic, strong) UILabel *logBodyLabel;
@end

@implementation K93DeskProtocolsViewController {
    K93DeskHostStore *_hostStore;
    K93DeskGlobalSettings _fallbackSettings;
}

- (instancetype)initWithSessionManager:(K93DeskSessionManager *)sessionManager
                             hostStore:(nullable K93DeskHostStore *)hostStore
                                 theme:(nullable K93Theme *)theme {
    self = [super initWithNibName:nil bundle:nil];
    if (self) {
        _sessionManager = sessionManager ?: [K93DeskSessionManager sharedManager];
        _hostStore = hostStore;
        k93_desk_global_settings_init_defaults(&_fallbackSettings);
        _theme = theme ?: [K93Theme currentTheme];
        _topContentInset = 76.0f;
        _protocolRows = [NSMutableArray array];
    }
    return self;
}

- (void)dealloc {
    [[NSNotificationCenter defaultCenter] removeObserver:self];
}

- (K93DeskGlobalSettings *)settingsPtr {
    return _hostStore ? &_hostStore->settings : &_fallbackSettings;
}

- (void)notifySettingsChanged {
    K93DeskGlobalSettings *st = [self settingsPtr];
    k93_desk_global_settings_clamp(st);
    for (int i = 0; i < (int)K93_DESK_PROTO_COUNT; i++) {
        st->protocol_enabled[i] = [self.sessionManager isProtocolEnabled:(K93DeskProtocolKind)i];
    }
    if (self.onSettingsChanged) {
        self.onSettingsChanged();
    }
}

+ (NSString *)iconNameForProtocol:(K93DeskProtocolKind)kind {
    switch (kind) {
        case K93_DESK_PROTO_MOONLIGHT: return @"video";
        case K93_DESK_PROTO_RDP:       return @"server";
        case K93_DESK_PROTO_VNC:       return @"code";
        case K93_DESK_PROTO_RUSTDESK:  return @"network";
        case K93_DESK_PROTO_BEAM:      return @"wifi";
        default:                       return @"modules";
    }
}

+ (NSString *)detailForProtocol:(K93DeskProtocolKind)kind {
    switch (kind) {
        case K93_DESK_PROTO_MOONLIGHT:
            return @"H.264 60 FPS (Vibepollo, Foundation-Sunshine, Apollo, Wolf) | TCP 47984/47989 + USB";
        case K93_DESK_PROTO_RDP:
            return @"RDPGFX AVC420 H.264 + Fast-Path Bitmaps + DISP Resize (Windows, macrdp, ClawTank, hypr-rdp)";
        case K93_DESK_PROTO_VNC:
            return @"RFB 3.8/3.889 + Apple ARD Type 30 + Hextile/ZRLE/Tight + VeNCrypt TLS (macOS Screen Sharing, wayvnc, Pi-KVM, TigerVNC)";
        case K93_DESK_PROTO_RUSTDESK:
            return @"Self-Hosted hbbs/hbbr + Direct LAN TCP 21118 (H.264-only VideoFrame.h264s)";
        case K93_DESK_PROTO_BEAM:
            return @"K93BM1 Wire Protocol: H.264 Motion + 4:4:4 Still Tiles (Port 49300, Open-LAN / Optional TLS)";
        default:
            return @"";
    }
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = self.theme.canvasColor;

    self.scrollView = [[UIScrollView alloc] initWithFrame:self.view.bounds];
    self.scrollView.alwaysBounceVertical = YES;
    self.scrollView.backgroundColor = [UIColor clearColor];
    [self.view addSubview:self.scrollView];

    /* Top mutually-exclusive status banner */
    self.bannerCard = [[UIView alloc] initWithFrame:CGRectZero];
    self.bannerCard.opaque = NO;
    [self.scrollView addSubview:self.bannerCard];

    self.bannerBgView = [[UIImageView alloc] initWithImage:[K93GlassAssetFactory cardImageForTheme:self.theme]];
    self.bannerBgView.userInteractionEnabled = NO;
    [self.bannerCard addSubview:self.bannerBgView];

    self.bannerTitleLabel = [[UILabel alloc] initWithFrame:CGRectZero];
    self.bannerTitleLabel.font = [UIFont boldSystemFontOfSize:17.0f];
    self.bannerTitleLabel.text = @"Protocol Switchboard (K93PluginRegistry)";
    self.bannerTitleLabel.textColor = self.theme.primaryOnGlassColor;
    [self.bannerCard addSubview:self.bannerTitleLabel];

    self.bannerSummaryLabel = [[UILabel alloc] initWithFrame:CGRectZero];
    self.bannerSummaryLabel.font = [UIFont systemFontOfSize:12.5f];
    self.bannerSummaryLabel.textColor = self.theme.secondaryOnGlassColor;
    [self.bannerCard addSubview:self.bannerSummaryLabel];

    self.guardBadge = [[K93StatusBadgeView alloc] initWithText:@"1 ACTIVE MAX"
                                                         level:K93SemanticLevelSuccess
                                                         theme:self.theme];
    [self.bannerCard addSubview:self.guardBadge];

    self.resetDefaultsButton = k93_desk_proto_make_pill_button(@"Reset Defaults", @"refresh", self.theme);
    [self.resetDefaultsButton addTarget:self action:@selector(handleResetDefaultsTapped) forControlEvents:UIControlEventTouchUpInside];
    [self.bannerCard addSubview:self.resetDefaultsButton];

    /* Engines section header */
    self.enginesHeaderLabel = [[UILabel alloc] initWithFrame:CGRectZero];
    self.enginesHeaderLabel.font = [UIFont boldSystemFontOfSize:13.0f];
    self.enginesHeaderLabel.text = @"PROTOCOL ENGINES (INDEPENDENT ON/OFF SWITCHES)";
    self.enginesHeaderLabel.textColor = self.theme.secondaryOnGlassColor;
    [self.scrollView addSubview:self.enginesHeaderLabel];

    __weak typeof(self) weakSelf = self;
    for (int i = 0; i < (int)K93_DESK_PROTO_COUNT; i++) {
        K93DeskProtocolKind kind = (K93DeskProtocolKind)i;
        NSString *title = [NSString stringWithUTF8String:k93_desk_protocol_name(kind)];
        NSString *detail = [K93DeskProtocolsViewController detailForProtocol:kind];
        NSString *icon = [K93DeskProtocolsViewController iconNameForProtocol:kind];
        K93DeskProtocolRowView *row = [[K93DeskProtocolRowView alloc] initWithProtocol:kind
                                                                                 title:title
                                                                                detail:detail
                                                                              iconName:icon
                                                                                 theme:self.theme];
        row.onToggle = ^(K93DeskProtocolKind k, BOOL enabled) {
            [weakSelf.sessionManager setProtocol:k enabled:enabled];
            [weakSelf notifySettingsChanged];
            [weakSelf refreshState];
        };
        [self.scrollView addSubview:row];
        [self.protocolRows addObject:row];
    }

    /* Global settings card */
    self.settingsHeaderLabel = [[UILabel alloc] initWithFrame:CGRectZero];
    self.settingsHeaderLabel.font = [UIFont boldSystemFontOfSize:13.0f];
    self.settingsHeaderLabel.text = @"STREAMING, USB LOOPBACK & SECURITY DEFAULTS";
    self.settingsHeaderLabel.textColor = self.theme.secondaryOnGlassColor;
    [self.scrollView addSubview:self.settingsHeaderLabel];

    self.settingsCard = [[UIView alloc] initWithFrame:CGRectZero];
    self.settingsCard.opaque = NO;
    [self.scrollView addSubview:self.settingsCard];

    self.settingsBgView = [[UIImageView alloc] initWithImage:[K93GlassAssetFactory cardImageForTheme:self.theme]];
    self.settingsBgView.userInteractionEnabled = NO;
    [self.settingsCard addSubview:self.settingsBgView];

    self.resLabel = [self makeSettingLabel:@"Default Resolution (1x Native)"];
    self.resButton = k93_desk_proto_make_pill_button(@"1024x768", @"fullscreen", self.theme);
    [self.resButton addTarget:self action:@selector(handleResolutionTapped:) forControlEvents:UIControlEventTouchUpInside];

    self.fpsLabel = [self makeSettingLabel:@"Default Target Frame Rate"];
    self.fpsButton = k93_desk_proto_make_pill_button(@"30 FPS", @"video", self.theme);
    [self.fpsButton addTarget:self action:@selector(handleFPSTapped) forControlEvents:UIControlEventTouchUpInside];

    self.bitrateLabel = [self makeSettingLabel:@"Default Target Bitrate (2-15 Mbps)"];
    self.bitrateButton = k93_desk_proto_make_pill_button(@"6 Mbps", @"sliders", self.theme);
    [self.bitrateButton addTarget:self action:@selector(handleBitrateTapped) forControlEvents:UIControlEventTouchUpInside];

    self.usbLabel = [self makeSettingLabel:@"Wired USB Mode (127.0.0.1 Loopback Override)"];
    self.usbSwitch = [self makeSettingSwitch:@selector(handleUSBSwitch:)];

    self.idleLabel = [self makeSettingLabel:@"Adaptive Idle Dropper (Throttle Static Screens to 3 FPS)"];
    self.idleSwitch = [self makeSettingSwitch:@selector(handleIdleSwitch:)];

    self.stillLabel = [self makeSettingLabel:@"Crisp 4:4:4 Still Text Refinement (250 ms Lossless Tiles)"];
    self.stillSwitch = [self makeSettingSwitch:@selector(handleStillSwitch:)];

    self.tofuLabel = [self makeSettingLabel:@"Security: TLS TOFU (Pin Self-Signed LAN Certificates)"];
    self.tofuSwitch = [self makeSettingSwitch:@selector(handleTOFUSwitch:)];

    self.tlsInfoLabel = [[UILabel alloc] initWithFrame:CGRectZero];
    self.tlsInfoLabel.font = [UIFont fontWithName:@"Menlo" size:11.5f] ?: [UIFont systemFontOfSize:11.5f];
    self.tlsInfoLabel.textColor = self.theme.secondaryOnGlassColor;
    self.tlsInfoLabel.text = [NSString stringWithFormat:@"TLS Engine: Mbed TLS 3.6.8 (TLS 1.2/1.3) | Bundled Mozilla CA Roots: %lu",
                              (unsigned long)k93_mozilla_ca_cert_count];

    NSArray<UIView *> *settingViews = @[
        self.resLabel, self.resButton,
        self.fpsLabel, self.fpsButton,
        self.bitrateLabel, self.bitrateButton,
        self.usbLabel, self.usbSwitch,
        self.idleLabel, self.idleSwitch,
        self.stillLabel, self.stillSwitch,
        self.tofuLabel, self.tofuSwitch,
        self.tlsInfoLabel
    ];
    for (UIView *v in settingViews) {
        [self.settingsCard addSubview:v];
    }

    /* Recent Connection Diagnostics card */
    self.logHeaderLabel = [[UILabel alloc] initWithFrame:CGRectZero];
    self.logHeaderLabel.font = [UIFont boldSystemFontOfSize:13.0f];
    self.logHeaderLabel.text = @"RECENT CONNECTION DIAGNOSTICS (CREDENTIALS NEVER LOGGED)";
    self.logHeaderLabel.textColor = self.theme.secondaryOnGlassColor;
    [self.scrollView addSubview:self.logHeaderLabel];

    self.logCard = [[UIView alloc] initWithFrame:CGRectZero];
    self.logCard.opaque = NO;
    [self.scrollView addSubview:self.logCard];

    self.logBgView = [[UIImageView alloc] initWithImage:[K93GlassAssetFactory cardImageForTheme:self.theme]];
    self.logBgView.userInteractionEnabled = NO;
    [self.logCard addSubview:self.logBgView];

    self.logStatusLabel = [[UILabel alloc] initWithFrame:CGRectZero];
    self.logStatusLabel.font = [UIFont boldSystemFontOfSize:12.5f];
    self.logStatusLabel.lineBreakMode = NSLineBreakByTruncatingTail;
    self.logStatusLabel.textColor = self.theme.secondaryOnGlassColor;
    [self.logCard addSubview:self.logStatusLabel];

    self.logTextBox = [[UIView alloc] initWithFrame:CGRectZero];
    self.logTextBox.backgroundColor = self.theme.codeBackgroundColor;
    self.logTextBox.layer.borderColor = self.theme.hairlineColor.CGColor;
    self.logTextBox.layer.borderWidth = 1.0f;
    [self.logCard addSubview:self.logTextBox];

    self.logBodyLabel = [[UILabel alloc] initWithFrame:CGRectZero];
    self.logBodyLabel.font = [UIFont fontWithName:@"Menlo" size:11.0f] ?: [UIFont systemFontOfSize:11.0f];
    self.logBodyLabel.numberOfLines = 8;
    self.logBodyLabel.lineBreakMode = NSLineBreakByTruncatingTail;
    self.logBodyLabel.textColor = self.theme.codeTextColor;
    [self.logTextBox addSubview:self.logBodyLabel];

    NSNotificationCenter *nc = [NSNotificationCenter defaultCenter];
    [nc addObserver:self selector:@selector(handleExternalChange:) name:K93PluginRegistryDidChangeNotification object:nil];
    [nc addObserver:self selector:@selector(handleExternalChange:) name:K93DeskSessionDidChangeStateNotification object:nil];

    [self refreshState];
}

- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    [self refreshState];
}

- (UILabel *)makeSettingLabel:(NSString *)text {
    UILabel *l = [[UILabel alloc] initWithFrame:CGRectZero];
    l.font = [UIFont systemFontOfSize:14.0f];
    l.text = text;
    l.textColor = self.theme.primaryOnGlassColor;
    l.lineBreakMode = NSLineBreakByTruncatingTail;
    return l;
}

- (UISwitch *)makeSettingSwitch:(SEL)action {
    UISwitch *sw = [[UISwitch alloc] initWithFrame:CGRectZero];
    sw.onTintColor = self.theme.accentColor;
    [sw addTarget:self action:action forControlEvents:UIControlEventValueChanged];
    return sw;
}

- (void)handleExternalChange:(NSNotification *)note {
    (void)note;
    if (![NSThread isMainThread]) {
        __weak typeof(self) weakSelf = self;
        dispatch_async(dispatch_get_main_queue(), ^{
            [weakSelf refreshState];
        });
        return;
    }
    [self refreshState];
}

- (void)refreshState {
    if (!self.isViewLoaded) return;

    NSInteger enabledCount = 0;
    BOOL isStreaming = self.sessionManager.isStreaming;
    BOOL isConnecting = self.sessionManager.isConnecting;
    K93DeskProtocolKind activeProto = self.sessionManager.activeProtocol;

    for (NSUInteger i = 0; i < self.protocolRows.count; i++) {
        K93DeskProtocolKind kind = (K93DeskProtocolKind)i;
        BOOL en = [self.sessionManager isProtocolEnabled:kind];
        if (en) enabledCount++;
        BOOL rowStreaming = isStreaming && (activeProto == kind);
        BOOL rowConnecting = isConnecting && (activeProto == kind);
        NSString *icon = [K93DeskProtocolsViewController iconNameForProtocol:kind];
        [self.protocolRows[i] updateStreaming:rowStreaming
                                   connecting:rowConnecting
                                      enabled:en
                                     iconName:icon
                                        theme:self.theme];
    }

    NSString *statusSummary = @"Active: None (Idle)";
    if (isStreaming) {
        statusSummary = [NSString stringWithFormat:@"Active: %s (LIVE)", k93_desk_protocol_name(activeProto)];
    } else if (isConnecting) {
        statusSummary = [NSString stringWithFormat:@"Connecting: %s...", k93_desk_protocol_name(activeProto)];
    }
    self.bannerSummaryLabel.text = [NSString stringWithFormat:@"%@ | Enabled: %ld/5 | Inactive Engines: 0 KB RAM / 0%% CPU",
                                    statusSummary, (long)enabledCount];

    NSString *lastErr = self.sessionManager.lastErrorMessage;
    NSString *stageMsg = self.sessionManager.statusMessage;
    if (lastErr.length > 0) {
        self.logStatusLabel.text = [NSString stringWithFormat:@"Last Error: %@", lastErr];
        self.logStatusLabel.textColor = self.theme.destructiveOnGlassColor;
    } else if (stageMsg.length > 0) {
        self.logStatusLabel.text = [NSString stringWithFormat:@"Status: %@", stageMsg];
        self.logStatusLabel.textColor = self.theme.primaryOnGlassColor;
    } else {
        self.logStatusLabel.text = @"Status: Idle (No recent connection errors)";
        self.logStatusLabel.textColor = self.theme.secondaryOnGlassColor;
    }

    NSArray<NSString *> *logs = self.sessionManager.recentConnectionLog;
    if (logs.count > 0) {
        NSUInteger startIdx = (logs.count > 8) ? (logs.count - 8) : 0;
        NSArray<NSString *> *tail = [logs subarrayWithRange:NSMakeRange(startIdx, logs.count - startIdx)];
        self.logBodyLabel.text = [tail componentsJoinedByString:@"\n"];
    } else {
        self.logBodyLabel.text = @"Connect to a host to record timestamped TCP, TLS, and authentication stages.";
    }

    K93DeskGlobalSettings *st = [self settingsPtr];
    [self.resButton setTitle:[NSString stringWithFormat:@"%ux%u", (unsigned)st->default_width, (unsigned)st->default_height]
                    forState:UIControlStateNormal];
    [self.fpsButton setTitle:[NSString stringWithFormat:@"%u FPS", (unsigned)st->default_fps]
                    forState:UIControlStateNormal];
    [self.bitrateButton setTitle:[NSString stringWithFormat:@"%u Mbps", (unsigned)((st->default_bitrate_kbps + 500u) / 1000u)]
                        forState:UIControlStateNormal];

    self.usbSwitch.on = st->wired_usb_mode;
    self.idleSwitch.on = st->adaptive_idle_dropper;
    self.stillSwitch.on = st->still_444_enabled;
    self.tofuSwitch.on = st->tls_tofu_enabled;
}

- (void)viewDidLayoutSubviews {
    [super viewDidLayoutSubviews];
    CGRect b = self.view.bounds;
    CGFloat w = floorf((float)CGRectGetWidth(b));
    CGFloat h = floorf((float)CGRectGetHeight(b));
    if (w < 40.0f || h < 40.0f) return;

    self.scrollView.frame = b;

    CGFloat pad = 16.0f;
    CGFloat cardW = w - pad * 2.0f;
    CGFloat y = self.topContentInset + 8.0f;

    /* Banner card */
    CGFloat bannerH = 68.0f;
    self.bannerCard.frame = CGRectMake(pad, y, cardW, bannerH);
    self.bannerBgView.frame = self.bannerCard.bounds;
    CGFloat resetW = 136.0f;
    CGSize guardSz = [self.guardBadge sizeThatFits:CGSizeMake(140.0f, 24.0f)];
    CGFloat guardW = ceilf((float)MAX(guardSz.width, 96.0f));
    self.resetDefaultsButton.frame = CGRectMake(floorf((float)(cardW - 14.0f - resetW)), 16.0f, resetW, 36.0f);
    self.guardBadge.frame = CGRectMake(floorf((float)(cardW - 14.0f - resetW - 10.0f - guardW)), 22.0f, guardW, 24.0f);
    CGFloat bannerTextW = MAX(100.0f, CGRectGetMinX(self.guardBadge.frame) - 24.0f);
    self.bannerTitleLabel.frame = CGRectMake(14.0f, 12.0f, floorf((float)bannerTextW), 22.0f);
    self.bannerSummaryLabel.frame = CGRectMake(14.0f, 36.0f, floorf((float)bannerTextW), 18.0f);

    y += bannerH + 14.0f;

    /* Engines header + 5 rows */
    self.enginesHeaderLabel.frame = CGRectMake(pad + 4.0f, y, cardW - 8.0f, 18.0f);
    y += 22.0f;

    CGFloat rowH = 62.0f;
    for (K93DeskProtocolRowView *row in self.protocolRows) {
        row.frame = CGRectMake(pad, y, cardW, rowH);
        y += rowH + 8.0f;
    }

    y += 8.0f;
    self.settingsHeaderLabel.frame = CGRectMake(pad + 4.0f, y, cardW - 8.0f, 18.0f);
    y += 22.0f;

    /* Settings card (7 setting rows + TLS footer) */
    CGFloat sRowH = 44.0f;
    CGFloat sPad = 14.0f;
    CGFloat settingsH = sPad + 7.0f * sRowH + 28.0f + sPad;
    self.settingsCard.frame = CGRectMake(pad, y, cardW, settingsH);
    self.settingsBgView.frame = self.settingsCard.bounds;

    CGFloat sy = sPad;
    CGFloat ctrlW = 132.0f;
    CGFloat labelW = MAX(120.0f, cardW - sPad * 2.0f - ctrlW - 12.0f);

    UILabel *btnLabels[3] = { self.resLabel, self.fpsLabel, self.bitrateLabel };
    UIButton *btns[3] = { self.resButton, self.fpsButton, self.bitrateButton };
    for (size_t i = 0u; i < 3u; i++) {
        if (btnLabels[i]) {
            btnLabels[i].frame = CGRectMake(sPad, sy, floorf((float)labelW), sRowH);
        }
        if (btns[i]) {
            btns[i].frame = CGRectMake(floorf((float)(cardW - sPad - ctrlW)), sy + 4.0f, ctrlW, 34.0f);
        }
        sy += sRowH;
    }

    UILabel *swLabels[4] = { self.usbLabel, self.idleLabel, self.stillLabel, self.tofuLabel };
    UISwitch *sws[4] = { self.usbSwitch, self.idleSwitch, self.stillSwitch, self.tofuSwitch };
    for (size_t i = 0u; i < 4u; i++) {
        if (!sws[i]) continue;
        CGSize swSz = [sws[i] sizeThatFits:CGSizeZero];
        CGFloat swX = floorf((float)(cardW - sPad - swSz.width));
        if (swLabels[i]) {
            swLabels[i].frame = CGRectMake(sPad, sy, floorf((float)(swX - sPad - 12.0f)), sRowH);
        }
        sws[i].frame = CGRectMake(swX, floorf((float)(sy + (sRowH - swSz.height) * 0.5f)), swSz.width, swSz.height);
        sy += sRowH;
    }

    self.tlsInfoLabel.frame = CGRectMake(sPad, sy + 6.0f, cardW - sPad * 2.0f, 20.0f);

    y += settingsH + 16.0f;

    /* Recent Connection Diagnostics card */
    self.logHeaderLabel.frame = CGRectMake(pad + 4.0f, y, cardW - 8.0f, 18.0f);
    y += 22.0f;

    CGFloat logCardH = 166.0f;
    self.logCard.frame = CGRectMake(pad, y, cardW, logCardH);
    self.logBgView.frame = self.logCard.bounds;
    self.logStatusLabel.frame = CGRectMake(sPad, 12.0f, cardW - sPad * 2.0f, 18.0f);
    self.logTextBox.frame = CGRectMake(sPad, 36.0f, cardW - sPad * 2.0f, logCardH - 50.0f);
    self.logBodyLabel.frame = CGRectMake(10.0f, 6.0f, CGRectGetWidth(self.logTextBox.bounds) - 20.0f, CGRectGetHeight(self.logTextBox.bounds) - 12.0f);

    y += logCardH + 24.0f;
    self.scrollView.contentSize = CGSizeMake(w, MAX(h, y));
}

- (void)applyTheme:(K93Theme *)theme {
    if (!theme) return;
    self.theme = theme;
    if (!self.isViewLoaded || !self.resetDefaultsButton) return;
    self.view.backgroundColor = theme.canvasColor;

    self.bannerBgView.image = [K93GlassAssetFactory cardImageForTheme:theme];
    self.bannerTitleLabel.textColor = theme.primaryOnGlassColor;
    self.bannerSummaryLabel.textColor = theme.secondaryOnGlassColor;
    [self.guardBadge applyTheme:theme];

    self.enginesHeaderLabel.textColor = theme.secondaryOnGlassColor;
    self.settingsHeaderLabel.textColor = theme.secondaryOnGlassColor;
    self.settingsBgView.image = [K93GlassAssetFactory cardImageForTheme:theme];
    self.tlsInfoLabel.textColor = theme.secondaryOnGlassColor;

    self.logHeaderLabel.textColor = theme.secondaryOnGlassColor;
    self.logBgView.image = [K93GlassAssetFactory cardImageForTheme:theme];
    self.logTextBox.backgroundColor = theme.codeBackgroundColor;
    self.logTextBox.layer.borderColor = theme.hairlineColor.CGColor;
    self.logBodyLabel.textColor = theme.codeTextColor;

    UIImage *pill = [K93GlassAssetFactory pillImageForTheme:theme];
    UIButton *btns[4] = { self.resetDefaultsButton, self.resButton, self.fpsButton, self.bitrateButton };
    NSString *icons[4] = { @"refresh", @"fullscreen", @"video", @"sliders" };
    for (size_t i = 0u; i < 4u; i++) {
        if (!btns[i]) continue;
        [btns[i] setBackgroundImage:pill forState:UIControlStateNormal];
        [btns[i] setTitleColor:theme.primaryOnGlassColor forState:UIControlStateNormal];
        [btns[i] setImage:[K93GlassAssetFactory vectorIconNamed:icons[i] size:14.0f color:theme.accentOnGlassColor]
                 forState:UIControlStateNormal];
    }

    UILabel *labels[7] = {
        self.resLabel, self.fpsLabel, self.bitrateLabel,
        self.usbLabel, self.idleLabel, self.stillLabel, self.tofuLabel
    };
    for (size_t i = 0u; i < 7u; i++) {
        if (labels[i]) {
            labels[i].textColor = theme.primaryOnGlassColor;
        }
    }
    UISwitch *sws[4] = { self.usbSwitch, self.idleSwitch, self.stillSwitch, self.tofuSwitch };
    for (size_t i = 0u; i < 4u; i++) {
        if (sws[i]) {
            sws[i].onTintColor = theme.accentColor;
        }
    }

    [self refreshState];
}

#pragma mark - Setting Handlers

- (void)handleResolutionTapped:(UIButton *)sender {
    K93DeskGlobalSettings *st = [self settingsPtr];
    K93MenuSheetController *menu = [[K93MenuSheetController alloc] initWithTitle:@"Default Resolution"
                                                                         message:@"1024x768 matches iPad 2 IPS LCD 1:1"
                                                                           theme:self.theme];
    __weak typeof(self) weakSelf = self;
    typedef struct { uint16_t w; uint16_t h; const char *label; const char *sub; } ResChoice;
    static const ResChoice kResChoices[3] = {
        { 1024u, 768u, "1024x768 (Recommended)", "Exact 1:1 iPad 2 native panel" },
        { 1280u, 960u, "1280x960 (4:3 High)",    "Downscaled workspace density" },
        {  800u, 600u, "800x600 (Low Bandwidth)", "Minimal Wi-Fi bitrate footprint" }
    };
    for (int i = 0; i < 3; i++) {
        uint16_t rw = kResChoices[i].w;
        uint16_t rh = kResChoices[i].h;
        BOOL chk = (st->default_width == rw && st->default_height == rh);
        [menu addAction:[K93MenuAction actionWithTitle:[NSString stringWithUTF8String:kResChoices[i].label]
                                              subtitle:[NSString stringWithUTF8String:kResChoices[i].sub]
                                            detailText:nil
                                              iconName:@"fullscreen"
                                                 style:K93MenuActionStyleDefault
                                               checked:chk
                                               handler:^{
            K93DeskProtocolsViewController *strongSelf = weakSelf;
            if (!strongSelf) return;
            K93DeskGlobalSettings *s = [strongSelf settingsPtr];
            s->default_width = rw;
            s->default_height = rh;
            [strongSelf notifySettingsChanged];
            [strongSelf refreshState];
        }]];
    }
    [menu addAction:[K93MenuAction cancelActionWithTitle:@"Cancel" handler:nil]];
    [menu setAnchorView:sender rect:sender.bounds];
    [menu presentFromViewController:self];
}

- (void)handleFPSTapped {
    K93DeskGlobalSettings *st = [self settingsPtr];
    st->default_fps = (st->default_fps == 60u) ? 30u : 60u;
    [self notifySettingsChanged];
    [self refreshState];
}

- (K93NumberPickerSheetController *)buildDefaultBitratePickerForTheme:(K93Theme *)theme {
    K93DeskGlobalSettings *st = [self settingsPtr];
    NSInteger initMbps = (NSInteger)((st->default_bitrate_kbps + 500u) / 1000u);
    if (initMbps < 2) initMbps = 2;
    if (initMbps > 15) initMbps = 15;

    __weak typeof(self) weakSelf = self;
    K93NumberPickerSheetController *picker =
        [[K93NumberPickerSheetController alloc] initWithTitle:@"Default Bitrate"
                                                      message:@"Apple A5 + BCM4329 target (2-15 Mbps)"
                                                 minimumValue:2
                                                 maximumValue:15
                                                 initialValue:initMbps
                                                  stepperStep:1
                                                    unitLabel:@"Mbps"
                                                 confirmTitle:@"Apply"
                                                        theme:theme];
    picker.onConfirm = ^(NSInteger value) {
        K93DeskProtocolsViewController *strongSelf = weakSelf;
        if (!strongSelf) return;
        K93DeskGlobalSettings *s = [strongSelf settingsPtr];
        s->default_bitrate_kbps = (uint32_t)value * 1000u;
        [strongSelf notifySettingsChanged];
        [strongSelf refreshState];
    };
    return picker;
}

- (void)handleBitrateTapped {
    K93NumberPickerSheetController *picker = [self buildDefaultBitratePickerForTheme:self.theme];
    [picker presentFromViewController:self];
}

- (void)handleUSBSwitch:(UISwitch *)sender {
    [self settingsPtr]->wired_usb_mode = sender.isOn;
    [self notifySettingsChanged];
    [self refreshState];
}

- (void)handleIdleSwitch:(UISwitch *)sender {
    [self settingsPtr]->adaptive_idle_dropper = sender.isOn;
    [self notifySettingsChanged];
    [self refreshState];
}

- (void)handleStillSwitch:(UISwitch *)sender {
    [self settingsPtr]->still_444_enabled = sender.isOn;
    [self notifySettingsChanged];
    [self refreshState];
}

- (void)handleTOFUSwitch:(UISwitch *)sender {
    [self settingsPtr]->tls_tofu_enabled = sender.isOn;
    [self notifySettingsChanged];
    [self refreshState];
}

- (void)handleResetDefaultsTapped {
    [self.sessionManager.pluginRegistry resetAllToDefaults];
    k93_desk_global_settings_init_defaults([self settingsPtr]);
    [self notifySettingsChanged];
    [self refreshState];
    if (self.view) {
        [K93ToastView showInView:self.view
                         message:@"All 5 protocol engines & stream defaults restored"
                        iconName:@"check"
                           theme:self.theme
                        duration:2.0];
    }
}

@end
