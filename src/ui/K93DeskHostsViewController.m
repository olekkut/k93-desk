#import "ui/K93DeskHostsViewController.h"
#import "core/K93DeskSessionManager.h"
#include "core/K93DeskWOL.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

static void k93_desk_hosts_secure_zero(void *ptr, size_t len) {
    if (!ptr || len == 0u) return;
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len-- > 0u) {
        *p++ = 0u;
    }
}

static NSString *k93_desk_default_store_path(void) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSArray<NSString *> *appSupport =
        NSSearchPathForDirectoriesInDomains(NSApplicationSupportDirectory, NSUserDomainMask, YES);
    NSString *baseDir = appSupport.firstObject ?: NSTemporaryDirectory();
    NSString *privDir = [baseDir stringByAppendingPathComponent:@"K93Desk"];
    NSDictionary *attrs = @{ NSFilePosixPermissions: @(0700) };
    if (![fm fileExistsAtPath:privDir]) {
        [fm createDirectoryAtPath:privDir withIntermediateDirectories:YES attributes:attrs error:nil];
    }
    (void)chmod(privDir.UTF8String, 0700);

    NSString *newPath = [privDir stringByAppendingPathComponent:@"k93desk_hosts.json"];

    /* One-time migration from legacy Documents path so credentials never sit in Documents */
    NSArray<NSString *> *docsPaths =
        NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    NSString *docs = docsPaths.firstObject;
    if (docs.length > 0) {
        NSString *legacyPath = [docs stringByAppendingPathComponent:@"k93desk_hosts.json"];
        if (![fm fileExistsAtPath:newPath] && [fm fileExistsAtPath:legacyPath]) {
            if ([fm moveItemAtPath:legacyPath toPath:newPath error:nil]) {
                (void)chmod(newPath.UTF8String, 0600);
            }
        }
    }
    return newPath;
}

static void k93_desk_copy_nsstring(char *dst, size_t cap, NSString * _Nullable str) {
    if (!dst || cap == 0) return;
    if (!str || str.length == 0) {
        dst[0] = '\0';
        return;
    }
    const char *utf8 = str.UTF8String;
    if (!utf8) {
        dst[0] = '\0';
        return;
    }
    strncpy(dst, utf8, cap - 1u);
    dst[cap - 1u] = '\0';
}

static K93SemanticLevel k93_desk_level_for_protocol(K93DeskProtocolKind kind) {
    switch (kind) {
        case K93_DESK_PROTO_MOONLIGHT: return K93SemanticLevelInfo;
        case K93_DESK_PROTO_RDP:       return K93SemanticLevelSuccess;
        case K93_DESK_PROTO_VNC:       return K93SemanticLevelWarning;
        case K93_DESK_PROTO_RUSTDESK:  return K93SemanticLevelNeutral;
        case K93_DESK_PROTO_BEAM:      return K93SemanticLevelInfo;
        default:                       return K93SemanticLevelNeutral;
    }
}

static UIButton *k93_desk_hosts_make_pill_button(NSString *title,
                                                 NSString * _Nullable iconName,
                                                 K93Theme *theme,
                                                 BOOL destructive) {
    UIButton *btn = [UIButton buttonWithType:UIButtonTypeCustom];
    btn.titleLabel.font = [UIFont fontWithName:@"HelveticaNeue-Medium" size:13.0f]
                       ?: [UIFont boldSystemFontOfSize:13.0f];
    btn.titleLabel.lineBreakMode = NSLineBreakByTruncatingTail;
    btn.contentEdgeInsets = UIEdgeInsetsMake(0.0f, 10.0f, 0.0f, 10.0f);
    [btn setTitle:title forState:UIControlStateNormal];
    UIColor *fg = destructive ? theme.destructiveOnGlassColor : theme.primaryOnGlassColor;
    [btn setTitleColor:fg forState:UIControlStateNormal];
    [btn setBackgroundImage:[K93GlassAssetFactory pillImageForTheme:theme] forState:UIControlStateNormal];
    if (iconName.length > 0) {
        UIColor *icColor = destructive ? theme.destructiveOnGlassColor : theme.accentOnGlassColor;
        UIImage *icon = [K93GlassAssetFactory vectorIconNamed:iconName size:14.0f color:icColor];
        if (icon) {
            [btn setImage:icon forState:UIControlStateNormal];
            btn.imageEdgeInsets = UIEdgeInsetsMake(0.0f, -3.0f, 0.0f, 4.0f);
        }
    }
    return btn;
}

@interface K93DeskHostCardView : UIView
@property (nonatomic, copy) NSString *hostId;
@property (nonatomic, strong) UIImageView *bgView;
@property (nonatomic, strong) UILabel *nameLabel;
@property (nonatomic, strong) UILabel *presetLabel;
@property (nonatomic, strong) UILabel *endpointLabel;
@property (nonatomic, strong) UILabel *streamLabel;
@property (nonatomic, strong) K93StatusBadgeView *protocolBadge;
@property (nonatomic, strong) K93StatusBadgeView *stateBadge;
@property (nonatomic, strong) UIButton *connectButton;
@property (nonatomic, strong) UIButton *wolButton;
@property (nonatomic, strong) UIButton *editButton;
@property (nonatomic, copy, nullable) void (^onConnect)(NSString *hostId);
@property (nonatomic, copy, nullable) void (^onWake)(NSString *hostId);
@property (nonatomic, copy, nullable) void (^onEdit)(NSString *hostId, UIView *anchorView);
- (void)configureWithProfile:(const K93DeskHostProfile *)profile
                      active:(BOOL)isActive
             protocolEnabled:(BOOL)protoEnabled
                       theme:(K93Theme *)theme;
@end

@implementation K93DeskHostCardView

- (instancetype)initWithFrame:(CGRect)frame theme:(K93Theme *)theme {
    self = [super initWithFrame:frame];
    if (self) {
        self.opaque = NO;
        _bgView = [[UIImageView alloc] initWithImage:[K93GlassAssetFactory cardImageForTheme:theme]];
        _bgView.userInteractionEnabled = NO;
        [self addSubview:_bgView];

        _nameLabel = [[UILabel alloc] initWithFrame:CGRectZero];
        _nameLabel.font = [UIFont boldSystemFontOfSize:16.0f];
        _nameLabel.lineBreakMode = NSLineBreakByTruncatingTail;
        [self addSubview:_nameLabel];

        _presetLabel = [[UILabel alloc] initWithFrame:CGRectZero];
        _presetLabel.font = [UIFont systemFontOfSize:12.0f];
        _presetLabel.lineBreakMode = NSLineBreakByTruncatingTail;
        [self addSubview:_presetLabel];

        _endpointLabel = [[UILabel alloc] initWithFrame:CGRectZero];
        _endpointLabel.font = [UIFont fontWithName:@"Menlo" size:12.5f] ?: [UIFont systemFontOfSize:12.5f];
        _endpointLabel.lineBreakMode = NSLineBreakByTruncatingTail;
        [self addSubview:_endpointLabel];

        _streamLabel = [[UILabel alloc] initWithFrame:CGRectZero];
        _streamLabel.font = [UIFont systemFontOfSize:12.0f];
        _streamLabel.lineBreakMode = NSLineBreakByTruncatingTail;
        [self addSubview:_streamLabel];

        _protocolBadge = [[K93StatusBadgeView alloc] initWithText:@"Protocol"
                                                            level:K93SemanticLevelInfo
                                                            theme:theme];
        [self addSubview:_protocolBadge];

        _stateBadge = [[K93StatusBadgeView alloc] initWithText:@"READY"
                                                         level:K93SemanticLevelNeutral
                                                         theme:theme];
        [self addSubview:_stateBadge];

        _connectButton = k93_desk_hosts_make_pill_button(@"Connect", @"play", theme, NO);
        [_connectButton addTarget:self action:@selector(handleConnectTap) forControlEvents:UIControlEventTouchUpInside];
        [self addSubview:_connectButton];

        _wolButton = k93_desk_hosts_make_pill_button(@"Wake", @"spark", theme, NO);
        [_wolButton addTarget:self action:@selector(handleWakeTap) forControlEvents:UIControlEventTouchUpInside];
        [self addSubview:_wolButton];

        _editButton = k93_desk_hosts_make_pill_button(@"Edit", @"sliders", theme, NO);
        [_editButton addTarget:self action:@selector(handleEditTap:) forControlEvents:UIControlEventTouchUpInside];
        [self addSubview:_editButton];
    }
    return self;
}

- (void)configureWithProfile:(const K93DeskHostProfile *)profile
                      active:(BOOL)isActive
             protocolEnabled:(BOOL)protoEnabled
                       theme:(K93Theme *)theme {
    if (!profile) return;
    self.hostId = [NSString stringWithUTF8String:profile->id];
    self.bgView.image = [K93GlassAssetFactory cardImageForTheme:theme];

    NSString *name = [NSString stringWithUTF8String:profile->name];
    NSString *preset = [NSString stringWithUTF8String:k93_desk_preset_name(profile->preset)];
    NSString *protoName = [NSString stringWithUTF8String:k93_desk_protocol_name(profile->protocol)];
    const char *effAddr = k93_desk_effective_host_address(profile);
    uint16_t effPort = k93_desk_effective_host_port(profile);

    self.nameLabel.text = name.length ? name : preset;
    self.nameLabel.textColor = theme.primaryOnGlassColor;

    self.presetLabel.text = [NSString stringWithFormat:@"Preset: %@%@",
                             preset,
                             profile->wired_usb_loopback ? @" [Wired USB]" : @""];
    self.presetLabel.textColor = theme.secondaryOnGlassColor;

    NSString *addrStr = (effAddr && effAddr[0] != '\0') ? [NSString stringWithUTF8String:effAddr] : @"Unconfigured";
    self.endpointLabel.text = [NSString stringWithFormat:@"%@:%u%@",
                               addrStr,
                               (unsigned)effPort,
                               (profile->vnc_companion_port > 0)
                                   ? [NSString stringWithFormat:@"  |  VNC:%u", (unsigned)profile->vnc_companion_port]
                                   : @""];
    self.endpointLabel.textColor = theme.accentOnGlassColor;

    double mbps = (double)profile->bitrate_kbps / 1000.0;
    NSString *macTag = (profile->mac_address[0] != '\0')
        ? [NSString stringWithFormat:@" | WoL %@", [NSString stringWithUTF8String:profile->mac_address]]
        : @"";
    self.streamLabel.text = [NSString stringWithFormat:@"%ux%u @ %u fps | %.1f Mbps%@",
                             (unsigned)profile->width,
                             (unsigned)profile->height,
                             (unsigned)profile->fps,
                             mbps,
                             macTag];
    self.streamLabel.textColor = theme.secondaryOnGlassColor;

    self.protocolBadge.text = protoName;
    self.protocolBadge.level = k93_desk_level_for_protocol(profile->protocol);
    [self.protocolBadge applyTheme:theme];

    if (isActive) {
        self.stateBadge.text = @"ACTIVE";
        self.stateBadge.level = K93SemanticLevelSuccess;
    } else if (!protoEnabled) {
        self.stateBadge.text = @"DISABLED";
        self.stateBadge.level = K93SemanticLevelWarning;
    } else {
        self.stateBadge.text = profile->tls_enabled ? @"TLS READY" : @"LAN READY";
        self.stateBadge.level = K93SemanticLevelNeutral;
    }
    [self.stateBadge applyTheme:theme];

    UIImage *pill = [K93GlassAssetFactory pillImageForTheme:theme];
    [self.connectButton setBackgroundImage:pill forState:UIControlStateNormal];
    [self.wolButton setBackgroundImage:pill forState:UIControlStateNormal];
    [self.editButton setBackgroundImage:pill forState:UIControlStateNormal];

    if (isActive) {
        [self.connectButton setTitle:@"Disconnect" forState:UIControlStateNormal];
        [self.connectButton setTitleColor:theme.destructiveOnGlassColor forState:UIControlStateNormal];
        [self.connectButton setImage:[K93GlassAssetFactory vectorIconNamed:@"stop" size:14.0f color:theme.destructiveOnGlassColor]
                            forState:UIControlStateNormal];
    } else {
        [self.connectButton setTitle:@"Connect" forState:UIControlStateNormal];
        [self.connectButton setTitleColor:theme.primaryOnGlassColor forState:UIControlStateNormal];
        [self.connectButton setImage:[K93GlassAssetFactory vectorIconNamed:@"play" size:14.0f color:theme.accentOnGlassColor]
                            forState:UIControlStateNormal];
    }
    self.connectButton.enabled = protoEnabled || isActive;
    self.connectButton.alpha = self.connectButton.enabled ? 1.0f : 0.45f;

    [self.wolButton setTitleColor:theme.primaryOnGlassColor forState:UIControlStateNormal];
    [self.wolButton setImage:[K93GlassAssetFactory vectorIconNamed:@"spark" size:14.0f color:theme.accentOnGlassColor]
                    forState:UIControlStateNormal];

    [self.editButton setTitleColor:theme.primaryOnGlassColor forState:UIControlStateNormal];
    [self.editButton setImage:[K93GlassAssetFactory vectorIconNamed:@"sliders" size:14.0f color:theme.accentOnGlassColor]
                     forState:UIControlStateNormal];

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
    CGSize protoSz = [self.protocolBadge sizeThatFits:CGSizeMake(140.0f, 24.0f)];
    CGFloat protoW = ceilf((float)MAX(protoSz.width, 66.0f));
    CGSize stateSz = [self.stateBadge sizeThatFits:CGSizeMake(120.0f, 24.0f)];
    CGFloat stateW = ceilf((float)MAX(stateSz.width, 64.0f));

    CGFloat badgesW = protoW + 6.0f + stateW;
    CGFloat titleW = MAX(80.0f, w - pad * 2.0f - badgesW - 8.0f);

    self.nameLabel.frame = CGRectMake(pad, 12.0f, floorf((float)titleW), 22.0f);
    self.stateBadge.frame = CGRectMake(floorf((float)(w - pad - stateW)), 11.0f, stateW, 24.0f);
    self.protocolBadge.frame = CGRectMake(floorf((float)(w - pad - stateW - 6.0f - protoW)), 11.0f, protoW, 24.0f);

    self.presetLabel.frame = CGRectMake(pad, 36.0f, w - pad * 2.0f, 18.0f);
    self.endpointLabel.frame = CGRectMake(pad, 58.0f, w - pad * 2.0f, 18.0f);
    self.streamLabel.frame = CGRectMake(pad, 78.0f, w - pad * 2.0f, 18.0f);

    CGFloat btnH = 36.0f;
    CGFloat btnY = floorf((float)(h - pad - btnH));
    CGFloat gap = 8.0f;
    CGFloat usableW = w - pad * 2.0f;
    CGFloat editW = 74.0f;
    CGFloat wolW = 82.0f;
    CGFloat connW = MAX(96.0f, usableW - editW - wolW - gap * 2.0f);

    self.connectButton.frame = CGRectMake(pad, btnY, floorf((float)connW), btnH);
    self.wolButton.frame = CGRectMake(floorf((float)(pad + connW + gap)), btnY, wolW, btnH);
    self.editButton.frame = CGRectMake(floorf((float)(w - pad - editW)), btnY, editW, btnH);
}

- (void)handleConnectTap {
    if (self.onConnect && self.hostId.length > 0) {
        self.onConnect(self.hostId);
    }
}

- (void)handleWakeTap {
    if (self.onWake && self.hostId.length > 0) {
        self.onWake(self.hostId);
    }
}

- (void)handleEditTap:(UIButton *)sender {
    if (self.onEdit && self.hostId.length > 0) {
        self.onEdit(self.hostId, sender);
    }
}

@end

@interface K93DeskHostsViewController ()
@property (nonatomic, strong, readwrite) K93DeskSessionManager *sessionManager;
@property (nonatomic, copy, readwrite) NSString *storeFilePath;

@property (nonatomic, strong) UIView *headerContainer;
@property (nonatomic, strong) UILabel *headerTitleLabel;
@property (nonatomic, strong) UILabel *headerSubtitleLabel;
@property (nonatomic, strong) UIButton *addHostButton;
@property (nonatomic, strong) UIButton *presetsButton;
@property (nonatomic, strong) UIButton *wolQuickButton;

@property (nonatomic, strong) UIScrollView *presetRibbonScroll;
@property (nonatomic, strong) NSMutableArray<UIButton *> *presetRibbonButtons;

@property (nonatomic, strong) UIScrollView *cardsScrollView;
@property (nonatomic, strong) NSMutableArray<K93DeskHostCardView *> *cardViews;
@property (nonatomic, strong) UILabel *emptyStateLabel;
@end

@implementation K93DeskHostsViewController {
    K93DeskHostStore _hostStore;
}

- (instancetype)initWithSessionManager:(K93DeskSessionManager *)sessionManager
                         storeFilePath:(nullable NSString *)storeFilePath
                                 theme:(nullable K93Theme *)theme {
    self = [super initWithNibName:nil bundle:nil];
    if (self) {
        _sessionManager = sessionManager ?: [K93DeskSessionManager sharedManager];
        _storeFilePath = storeFilePath.length > 0 ? [storeFilePath copy] : k93_desk_default_store_path();
        _theme = theme ?: [K93Theme currentTheme];
        _topContentInset = 76.0f;
        _cardViews = [NSMutableArray array];
        _presetRibbonButtons = [NSMutableArray array];

        k93_desk_host_store_init(&_hostStore);
        int rc = k93_desk_host_store_load_file(&_hostStore, _storeFilePath.UTF8String);
        if (rc != 0 || _hostStore.host_count == 0u) {
            k93_desk_host_store_seed_defaults(&_hostStore);
            k93_desk_host_store_save_file(&_hostStore, _storeFilePath.UTF8String);
        }
    }
    return self;
}

- (void)dealloc {
    [[NSNotificationCenter defaultCenter] removeObserver:self];
    k93_desk_host_store_clear(&_hostStore);
}

- (K93DeskHostStore *)hostStorePointer {
    return &_hostStore;
}

- (BOOL)saveHostStore {
    return k93_desk_host_store_save_file(&_hostStore, self.storeFilePath.UTF8String) == 0;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = self.theme.canvasColor;

    self.headerContainer = [[UIView alloc] initWithFrame:CGRectZero];
    self.headerContainer.backgroundColor = [UIColor clearColor];
    [self.view addSubview:self.headerContainer];

    self.headerTitleLabel = [[UILabel alloc] initWithFrame:CGRectZero];
    self.headerTitleLabel.font = [UIFont boldSystemFontOfSize:20.0f];
    self.headerTitleLabel.text = @"Saved Remote Hosts";
    self.headerTitleLabel.textColor = self.theme.primaryOnGlassColor;
    [self.headerContainer addSubview:self.headerTitleLabel];

    self.headerSubtitleLabel = [[UILabel alloc] initWithFrame:CGRectZero];
    self.headerSubtitleLabel.font = [UIFont systemFontOfSize:13.0f];
    self.headerSubtitleLabel.textColor = self.theme.secondaryOnGlassColor;
    [self.headerContainer addSubview:self.headerSubtitleLabel];

    self.addHostButton = k93_desk_hosts_make_pill_button(@"Add Host", @"plus", self.theme, NO);
    [self.addHostButton addTarget:self action:@selector(handleAddHostTapped:) forControlEvents:UIControlEventTouchUpInside];
    [self.headerContainer addSubview:self.addHostButton];

    self.presetsButton = k93_desk_hosts_make_pill_button(@"All Presets", @"grid", self.theme, NO);
    [self.presetsButton addTarget:self action:@selector(handlePresetsTapped:) forControlEvents:UIControlEventTouchUpInside];
    [self.headerContainer addSubview:self.presetsButton];

    self.wolQuickButton = k93_desk_hosts_make_pill_button(@"Wake MAC", @"spark", self.theme, NO);
    [self.wolQuickButton addTarget:self action:@selector(handleQuickWOLTapped) forControlEvents:UIControlEventTouchUpInside];
    [self.headerContainer addSubview:self.wolQuickButton];

    /* Quick-Preset Ribbon for the 8 flagship host targets */
    self.presetRibbonScroll = [[UIScrollView alloc] initWithFrame:CGRectZero];
    self.presetRibbonScroll.showsHorizontalScrollIndicator = NO;
    self.presetRibbonScroll.showsVerticalScrollIndicator = NO;
    self.presetRibbonScroll.alwaysBounceHorizontal = YES;
    [self.view addSubview:self.presetRibbonScroll];

    static const K93DeskHostPreset kQuickPresets[8] = {
        K93_DESK_PRESET_VIBEPOLLO,
        K93_DESK_PRESET_FOUNDATION_SUNSHINE,
        K93_DESK_PRESET_WINDOWS_RDP,
        K93_DESK_PRESET_MAC_RDP,
        K93_DESK_PRESET_HYPR_RDP,
        K93_DESK_PRESET_WAYVNC,
        K93_DESK_PRESET_RUSTDESK_OSS,
        K93_DESK_PRESET_K93BEAM_LAN
    };
    static NSString * const kQuickTitles[8] = {
        @"+ Vibepollo",
        @"+ Foundation-Sunshine",
        @"+ Windows RDP",
        @"+ macrdp/ClawTank",
        @"+ hypr-rdp/waydesk",
        @"+ wayvnc/Pi-KVM",
        @"+ RustDesk",
        @"+ K93Beam LAN"
    };

    for (NSInteger i = 0; i < 8; i++) {
        UIButton *btn = k93_desk_hosts_make_pill_button(kQuickTitles[i], nil, self.theme, NO);
        btn.tag = (NSInteger)kQuickPresets[i];
        btn.titleLabel.font = [UIFont systemFontOfSize:12.5f];
        [btn addTarget:self action:@selector(handleQuickPresetButton:) forControlEvents:UIControlEventTouchUpInside];
        [self.presetRibbonScroll addSubview:btn];
        [self.presetRibbonButtons addObject:btn];
    }

    self.cardsScrollView = [[UIScrollView alloc] initWithFrame:CGRectZero];
    self.cardsScrollView.alwaysBounceVertical = YES;
    self.cardsScrollView.backgroundColor = [UIColor clearColor];
    [self.view addSubview:self.cardsScrollView];

    self.emptyStateLabel = [[UILabel alloc] initWithFrame:CGRectZero];
    self.emptyStateLabel.textAlignment = NSTextAlignmentCenter;
    self.emptyStateLabel.numberOfLines = 0;
    self.emptyStateLabel.font = [UIFont systemFontOfSize:15.0f];
    self.emptyStateLabel.text = @"No saved hosts yet. Tap Add Host or pick a Quick Preset above.";
    self.emptyStateLabel.textColor = self.theme.secondaryOnGlassColor;
    self.emptyStateLabel.hidden = YES;
    [self.cardsScrollView addSubview:self.emptyStateLabel];

    NSNotificationCenter *nc = [NSNotificationCenter defaultCenter];
    [nc addObserver:self selector:@selector(handleStateOrPluginNotification:) name:K93DeskSessionDidChangeStateNotification object:nil];
    [nc addObserver:self selector:@selector(handleStateOrPluginNotification:) name:K93PluginRegistryDidChangeNotification object:nil];

    [self reloadHosts];
}

- (void)handleStateOrPluginNotification:(NSNotification *)note {
    (void)note;
    if (![NSThread isMainThread]) {
        __weak typeof(self) weakSelf = self;
        dispatch_async(dispatch_get_main_queue(), ^{
            [weakSelf reloadHosts];
        });
        return;
    }
    [self reloadHosts];
}

- (void)reloadHosts {
    if (!self.isViewLoaded) return;

    for (K93DeskHostCardView *card in self.cardViews) {
        [card removeFromSuperview];
    }
    [self.cardViews removeAllObjects];

    K93DeskHostProfile activeProf;
    BOOL hasActive = [self.sessionManager getActiveProfile:&activeProf];

    size_t count = k93_desk_host_store_count(&_hostStore);
    self.emptyStateLabel.hidden = (count > 0u);

    NSInteger enabledCount = 0;
    for (int i = 0; i < (int)K93_DESK_PROTO_COUNT; i++) {
        if ([self.sessionManager isProtocolEnabled:(K93DeskProtocolKind)i]) {
            enabledCount++;
        }
    }
    self.headerSubtitleLabel.text = [NSString stringWithFormat:@"%lu host(s) | %ld/5 protocol engines enabled | 1024x768 1x native",
                                     (unsigned long)count, (long)enabledCount];

    __weak typeof(self) weakSelf = self;
    for (size_t i = 0; i < count; i++) {
        K93DeskHostProfile p;
        if (k93_desk_host_store_get(&_hostStore, i, &p) != 0) continue;

        BOOL isActive = (hasActive && activeProf.id[0] != '\0' && strcmp(activeProf.id, p.id) == 0);
        BOOL protoEnabled = [self.sessionManager isProtocolEnabled:p.protocol];

        K93DeskHostCardView *card = [[K93DeskHostCardView alloc] initWithFrame:CGRectZero theme:self.theme];
        [card configureWithProfile:&p active:isActive protocolEnabled:protoEnabled theme:self.theme];

        card.onConnect = ^(NSString *hostId) {
            [weakSelf handleConnectForHostId:hostId];
        };
        card.onWake = ^(NSString *hostId) {
            [weakSelf handleWakeForHostId:hostId];
        };
        card.onEdit = ^(NSString *hostId, UIView *anchor) {
            [weakSelf handleEditForHostId:hostId anchorView:anchor];
        };

        [self.cardsScrollView addSubview:card];
        [self.cardViews addObject:card];
        k93_desk_hosts_secure_zero(&p, sizeof(p));
    }
    k93_desk_hosts_secure_zero(&activeProf, sizeof(activeProf));

    [self.view setNeedsLayout];
    [self.view layoutIfNeeded];
}

- (void)viewDidLayoutSubviews {
    [super viewDidLayoutSubviews];
    CGRect b = self.view.bounds;
    CGFloat w = floorf((float)CGRectGetWidth(b));
    CGFloat h = floorf((float)CGRectGetHeight(b));
    if (w < 40.0f || h < 40.0f) return;

    CGFloat pad = 16.0f;
    CGFloat topY = self.topContentInset + 6.0f;
    CGFloat headerH = 54.0f;
    self.headerContainer.frame = CGRectMake(pad, topY, w - pad * 2.0f, headerH);

    CGFloat hw = CGRectGetWidth(self.headerContainer.bounds);
    CGFloat btnH = 36.0f;
    CGFloat btnY = 8.0f;
    CGFloat addW = 108.0f;
    CGFloat preW = 114.0f;
    CGFloat wolW = 112.0f;
    CGFloat gap = 8.0f;
    CGFloat rightClusterW = addW + preW + wolW + gap * 2.0f;

    CGFloat titleW = MAX(120.0f, hw - rightClusterW - 12.0f);
    self.headerTitleLabel.frame = CGRectMake(0.0f, 2.0f, floorf((float)titleW), 24.0f);
    self.headerSubtitleLabel.frame = CGRectMake(0.0f, 28.0f, floorf((float)titleW), 18.0f);

    self.addHostButton.frame = CGRectMake(floorf((float)(hw - addW)), btnY, addW, btnH);
    self.presetsButton.frame = CGRectMake(floorf((float)(hw - addW - gap - preW)), btnY, preW, btnH);
    self.wolQuickButton.frame = CGRectMake(floorf((float)(hw - rightClusterW)), btnY, wolW, btnH);

    /* Preset quick-add horizontal ribbon */
    CGFloat ribbonY = topY + headerH + 4.0f;
    CGFloat ribbonH = 38.0f;
    self.presetRibbonScroll.frame = CGRectMake(pad, ribbonY, w - pad * 2.0f, ribbonH);
    CGFloat rx = 0.0f;
    UIFont *rFont = [UIFont systemFontOfSize:12.5f];
    for (UIButton *btn in self.presetRibbonButtons) {
        NSString *t = [btn titleForState:UIControlStateNormal] ?: @"";
        CGSize sz = [t sizeWithAttributes:@{ NSFontAttributeName: rFont }];
        CGFloat bw = ceilf((float)sz.width) + 22.0f;
        btn.frame = CGRectMake(rx, 3.0f, bw, 32.0f);
        rx += bw + 8.0f;
    }
    self.presetRibbonScroll.contentSize = CGSizeMake(MAX(w - pad * 2.0f, rx), ribbonH);

    /* Responsive 2-column landscape / 1-column portrait host card grid */
    CGFloat scrollY = ribbonY + ribbonH + 10.0f;
    CGFloat scrollH = MAX(80.0f, h - scrollY);
    self.cardsScrollView.frame = CGRectMake(0.0f, scrollY, w, scrollH);

    NSInteger cols = (w >= 800.0f) ? 2 : 1;
    CGFloat cardGap = 14.0f;
    CGFloat cardW = floorf((float)((w - pad * 2.0f - cardGap * (cols - 1)) / cols));
    CGFloat cardH = 152.0f;

    for (NSUInteger i = 0; i < self.cardViews.count; i++) {
        NSInteger col = (NSInteger)(i % (NSUInteger)cols);
        NSInteger row = (NSInteger)(i / (NSUInteger)cols);
        CGFloat cx = pad + col * (cardW + cardGap);
        CGFloat cy = 4.0f + row * (cardH + cardGap);
        self.cardViews[i].frame = CGRectMake(floorf((float)cx), floorf((float)cy), cardW, cardH);
    }

    NSInteger totalRows = (self.cardViews.count == 0) ? 0 : (NSInteger)((self.cardViews.count + (NSUInteger)cols - 1u) / (NSUInteger)cols);
    CGFloat contentH = MAX(scrollH, 4.0f + totalRows * (cardH + cardGap) + 20.0f);
    self.cardsScrollView.contentSize = CGSizeMake(w, contentH);
    self.emptyStateLabel.frame = CGRectMake(pad * 2.0f, 48.0f, w - pad * 4.0f, 64.0f);
}

- (void)applyTheme:(K93Theme *)theme {
    if (!theme) return;
    self.theme = theme;
    if (!self.isViewLoaded || !self.addHostButton) return;
    self.view.backgroundColor = theme.canvasColor;
    self.headerTitleLabel.textColor = theme.primaryOnGlassColor;
    self.headerSubtitleLabel.textColor = theme.secondaryOnGlassColor;
    self.emptyStateLabel.textColor = theme.secondaryOnGlassColor;

    UIImage *pill = [K93GlassAssetFactory pillImageForTheme:theme];
    NSArray<UIButton *> *hdrBtns = @[self.addHostButton, self.presetsButton, self.wolQuickButton];
    NSArray<NSString *> *hdrIcons = @[@"plus", @"grid", @"spark"];
    for (NSUInteger i = 0; i < hdrBtns.count; i++) {
        UIButton *b = hdrBtns[i];
        [b setBackgroundImage:pill forState:UIControlStateNormal];
        [b setTitleColor:theme.primaryOnGlassColor forState:UIControlStateNormal];
        [b setImage:[K93GlassAssetFactory vectorIconNamed:hdrIcons[i] size:14.0f color:theme.accentOnGlassColor]
           forState:UIControlStateNormal];
    }
    for (UIButton *b in self.presetRibbonButtons) {
        [b setBackgroundImage:pill forState:UIControlStateNormal];
        [b setTitleColor:theme.primaryOnGlassColor forState:UIControlStateNormal];
    }
    [self reloadHosts];
}

#pragma mark - Actions & K93OverlayViewController Sheets

- (void)notifyToast:(NSString *)msg icon:(NSString *)iconName {
    if ([self.delegate respondsToSelector:@selector(hostsViewController:didShowMessage:iconName:)]) {
        [self.delegate hostsViewController:self didShowMessage:msg iconName:iconName];
    } else if (self.view) {
        [K93ToastView showInView:self.view message:msg iconName:iconName theme:self.theme duration:2.0];
    }
}

- (void)handleConnectForHostId:(NSString *)hostId {
    const K93DeskHostProfile *found = k93_desk_host_store_find(&_hostStore, hostId.UTF8String);
    if (!found) return;

    K93DeskHostProfile activeProf;
    BOOL matchActive = ([self.sessionManager getActiveProfile:&activeProf] && strcmp(activeProf.id, found->id) == 0);
    k93_desk_hosts_secure_zero(&activeProf, sizeof(activeProf));
    if (matchActive) {
        if ([self.delegate respondsToSelector:@selector(hostsViewControllerDidRequestDisconnect:)]) {
            [self.delegate hostsViewControllerDidRequestDisconnect:self];
        } else {
            [self.sessionManager disconnectActiveSession];
        }
        [self reloadHosts];
        return;
    }

    if (![self.sessionManager isProtocolEnabled:found->protocol]) {
        NSString *pName = [NSString stringWithUTF8String:k93_desk_protocol_name(found->protocol)];
        [K93AlertSheetController presentNoticeFrom:self
                                             title:@"Protocol Disabled"
                                           message:[NSString stringWithFormat:@"%@ engine is switched OFF in the Protocols tab. Enable it first to connect.", pName]
                                           okTitle:@"OK"
                                             theme:self.theme
                                        completion:nil];
        return;
    }

    K93DeskHostProfile copy = *found;
    if (copy.address[0] == '\0' && !copy.wired_usb_loopback) {
        [self presentAddressEditorForProfile:&copy isNew:NO];
        k93_desk_hosts_secure_zero(&copy, sizeof(copy));
        return;
    }

    if ([self.delegate respondsToSelector:@selector(hostsViewController:didRequestConnectHost:)]) {
        [self.delegate hostsViewController:self didRequestConnectHost:&copy];
    } else {
        NSError *err = nil;
        if (![self.sessionManager connectToHost:&copy error:&err]) {
            [K93AlertSheetController presentNoticeFrom:self
                                                 title:@"Connection Error"
                                               message:(err.localizedDescription ?: @"Failed to connect")
                                               okTitle:@"OK"
                                                 theme:self.theme
                                            completion:nil];
        }
    }
    k93_desk_hosts_secure_zero(&copy, sizeof(copy));
}

- (void)handleWakeForHostId:(NSString *)hostId {
    const K93DeskHostProfile *found = k93_desk_host_store_find(&_hostStore, hostId.UTF8String);
    if (!found) return;

    if (found->mac_address[0] == '\0') {
        K93DeskHostProfile copy = *found;
        [self presentMACEditorForProfile:&copy];
        return;
    }

    int rc = k93_desk_wol_send(found->mac_address, K93_DESK_WOL_DEFAULT_BCAST, K93_DESK_WOL_DEFAULT_PORT);
    if (rc == 0) {
        NSString *msg = [NSString stringWithFormat:@"Sent Wake-on-LAN packet to %s", found->mac_address];
        [self notifyToast:msg icon:@"spark"];
    } else {
        [K93AlertSheetController presentNoticeFrom:self
                                             title:@"Wake-on-LAN Failed"
                                           message:@"Verify the MAC address format (AA:BB:CC:DD:EE:FF) and LAN Wi-Fi connection."
                                           okTitle:@"OK"
                                             theme:self.theme
                                        completion:nil];
    }
}

- (void)handleQuickWOLTapped {
    __weak typeof(self) weakSelf = self;
    [K93TextInputSheetController presentPromptFrom:self
                                             title:@"Send Wake-on-LAN"
                                           message:@"Broadcast 102-byte UDP magic packet to 255.255.255.255:9"
                                       placeholder:@"AA:BB:CC:DD:EE:FF"
                                       initialText:@""
                                      keyboardType:UIKeyboardTypeASCIICapable
                                      confirmTitle:@"Wake"
                                             theme:self.theme
                                          onSubmit:^(NSString *value) {
        uint8_t mac[K93_DESK_WOL_MAC_LEN];
        if (k93_desk_wol_parse_mac(value.UTF8String, mac) != 0) {
            [K93AlertSheetController presentNoticeFrom:weakSelf
                                                 title:@"Invalid MAC"
                                               message:@"Enter a valid 6-byte Ethernet MAC address (e.g. 00:11:22:33:44:55)."
                                               okTitle:@"OK"
                                                 theme:weakSelf.theme
                                            completion:nil];
            return;
        }
        int rc = k93_desk_wol_send(value.UTF8String, K93_DESK_WOL_DEFAULT_BCAST, K93_DESK_WOL_DEFAULT_PORT);
        [weakSelf notifyToast:(rc == 0 ? @"Wake-on-LAN magic packet sent" : @"Wake-on-LAN send failed")
                         icon:(rc == 0 ? @"spark" : @"warning")];
    }];
}

- (void)handleAddHostTapped:(UIButton *)sender {
    K93MenuSheetController *menu = [self buildPresetPickerMenuForTheme:self.theme];
    [menu setAnchorView:sender rect:sender.bounds];
    [menu presentFromViewController:self];
}

- (void)handlePresetsTapped:(UIButton *)sender {
    [self handleAddHostTapped:sender];
}

- (void)handleQuickPresetButton:(UIButton *)sender {
    K93DeskHostPreset preset = (K93DeskHostPreset)sender.tag;
    [self startCreateHostWithPreset:preset];
}

- (K93MenuSheetController *)buildPresetPickerMenuForTheme:(K93Theme *)theme {
    K93MenuSheetController *menu = [[K93MenuSheetController alloc] initWithTitle:@"Add Host Preset"
                                                                         message:@"1024x768 1x iPad 2 defaults applied automatically"
                                                                           theme:theme];
    menu.preferredWidth = 340.0f;
    __weak typeof(self) weakSelf = self;

    for (int p = 0; p < (int)K93_DESK_PRESET_COUNT; p++) {
        K93DeskHostPreset preset = (K93DeskHostPreset)p;
        K93DeskProtocolKind proto = k93_desk_preset_protocol(preset);
        NSString *title = [NSString stringWithUTF8String:k93_desk_preset_name(preset)];
        NSString *protoName = [NSString stringWithUTF8String:k93_desk_protocol_name(proto)];
        uint16_t defPort = k93_desk_preset_default_port(preset);
        [menu addAction:[K93MenuAction actionWithTitle:title
                                              subtitle:[NSString stringWithFormat:@"%@ | TCP/UDP %u", protoName, (unsigned)defPort]
                                            detailText:protoName
                                              iconName:@"server"
                                                 style:K93MenuActionStyleDefault
                                               checked:NO
                                               handler:^{
            [weakSelf startCreateHostWithPreset:preset];
        }]];
    }
    [menu addAction:[K93MenuAction cancelActionWithTitle:@"Cancel" handler:nil]];
    return menu;
}

- (void)startCreateHostWithPreset:(K93DeskHostPreset)preset {
    K93DeskHostProfile p;
    k93_desk_host_profile_init_preset(&p, preset);
    p.width = _hostStore.settings.default_width;
    p.height = _hostStore.settings.default_height;
    p.tls_allow_tofu = _hostStore.settings.tls_tofu_enabled;
    p.adaptive_idle_dropper = _hostStore.settings.adaptive_idle_dropper;
    p.still_444_refinement = _hostStore.settings.still_444_enabled;
    if (_hostStore.settings.wired_usb_mode) {
        p.wired_usb_loopback = true;
    }
    k93_desk_copy_nsstring(p.name, sizeof(p.name), [NSString stringWithUTF8String:k93_desk_preset_name(preset)]);
    k93_desk_copy_nsstring(p.address, sizeof(p.address), p.wired_usb_loopback ? @"127.0.0.1" : @"192.168.1.10");

    [self presentAddressEditorForProfile:&p isNew:YES];
}

- (void)presentAddressEditorForProfile:(const K93DeskHostProfile *)profile isNew:(BOOL)isNew {
    K93DeskHostProfile working = *profile;
    K93PromptFieldConfig *nameField = [K93PromptFieldConfig fieldWithPlaceholder:@"Workstation Name"
                                                                     initialText:[NSString stringWithUTF8String:working.name]
                                                                    keyboardType:UIKeyboardTypeDefault];
    nameField.label = @"Display Name";

    K93PromptFieldConfig *addrField = [K93PromptFieldConfig fieldWithPlaceholder:@"192.168.1.50 or hostname"
                                                                     initialText:[NSString stringWithUTF8String:working.address]
                                                                    keyboardType:UIKeyboardTypeURL];
    addrField.label = @"Host IP / Hostname";

    __weak typeof(self) weakSelf = self;
    NSString *title = isNew ? [NSString stringWithFormat:@"New %s", k93_desk_preset_name(working.preset)] : @"Edit Host Endpoint";
    [K93TextInputSheetController presentTwoFieldPromptFrom:self
                                                     title:title
                                                   message:[NSString stringWithFormat:@"Protocol: %s (Port %u)",
                                                            k93_desk_protocol_name(working.protocol),
                                                            (unsigned)working.port]
                                                firstField:nameField
                                               secondField:addrField
                                              confirmTitle:@"Save"
                                                     theme:self.theme
                                                  onSubmit:^(NSString *firstValue, NSString *secondValue) {
        K93DeskHostProfile updated = working;
        k93_desk_copy_nsstring(updated.name, sizeof(updated.name), firstValue.length ? firstValue : @"Remote Host");
        k93_desk_copy_nsstring(updated.address, sizeof(updated.address), secondValue);
        [weakSelf upsertAndPersistProfile:&updated];
    }];
}

- (void)presentMACEditorForProfile:(const K93DeskHostProfile *)profile {
    K93DeskHostProfile working = *profile;
    __weak typeof(self) weakSelf = self;
    [K93TextInputSheetController presentPromptFrom:self
                                             title:@"Wake-on-LAN MAC"
                                           message:@"Ethernet MAC address for UDP magic packet (255.255.255.255:9)"
                                       placeholder:@"AA:BB:CC:DD:EE:FF"
                                       initialText:[NSString stringWithUTF8String:working.mac_address]
                                      keyboardType:UIKeyboardTypeASCIICapable
                                      confirmTitle:@"Save MAC"
                                             theme:self.theme
                                          onSubmit:^(NSString *value) {
        K93DeskHostProfile updated = working;
        if (value.length > 0) {
            uint8_t mac[K93_DESK_WOL_MAC_LEN];
            if (k93_desk_wol_parse_mac(value.UTF8String, mac) != 0) {
                [K93AlertSheetController presentNoticeFrom:weakSelf
                                                     title:@"Invalid MAC"
                                                   message:@"Expected format AA:BB:CC:DD:EE:FF."
                                                   okTitle:@"OK"
                                                     theme:weakSelf.theme
                                                completion:nil];
                return;
            }
            k93_desk_wol_format_mac(mac, updated.mac_address, sizeof(updated.mac_address));
        } else {
            updated.mac_address[0] = '\0';
        }
        [weakSelf upsertAndPersistProfile:&updated];
    }];
}

- (void)presentCredentialsEditorForProfile:(const K93DeskHostProfile *)profile {
    K93DeskHostProfile working = *profile;
    K93PromptFieldConfig *userField = [K93PromptFieldConfig fieldWithPlaceholder:@"Username or Peer ID"
                                                                     initialText:[NSString stringWithUTF8String:working.username]
                                                                    keyboardType:UIKeyboardTypeASCIICapable];
    userField.label = @"Username / Peer ID";

    K93PromptFieldConfig *credField = [K93PromptFieldConfig secureFieldWithLabel:@"Password / Auth Token"
                                                                     placeholder:@"Leave blank to keep existing"];

    __weak typeof(self) weakSelf = self;
    [K93TextInputSheetController presentTwoFieldPromptFrom:self
                                                     title:@"Host Credentials"
                                                   message:@"Stored with 0600 file permissions and never logged."
                                                firstField:userField
                                               secondField:credField
                                              confirmTitle:@"Save"
                                                     theme:self.theme
                                                  onSubmit:^(NSString *firstValue, NSString *secondValue) {
        K93DeskHostProfile updated = working;
        k93_desk_copy_nsstring(updated.username, sizeof(updated.username), firstValue);
        if (secondValue.length > 0) {
            k93_desk_copy_nsstring(updated.credential_key, sizeof(updated.credential_key), secondValue);
        }
        [weakSelf upsertAndPersistProfile:&updated];
        k93_desk_hosts_secure_zero(&updated, sizeof(updated));
    }];
    k93_desk_hosts_secure_zero(&working, sizeof(working));
}

- (void)upsertAndPersistProfile:(const K93DeskHostProfile *)profile {
    char errBuf[128];
    errBuf[0] = '\0';
    if (k93_desk_host_profile_validate(profile, errBuf, sizeof(errBuf)) != 0) {
        [K93AlertSheetController presentNoticeFrom:self
                                             title:@"Invalid Host Profile"
                                           message:[NSString stringWithUTF8String:(errBuf[0] ? errBuf : "Check host fields")]
                                           okTitle:@"OK"
                                             theme:self.theme
                                        completion:nil];
        return;
    }
    if (k93_desk_host_store_upsert(&_hostStore, profile, NULL, 0) != 0) {
        [K93AlertSheetController presentNoticeFrom:self
                                             title:@"Host Limit Reached"
                                           message:@"Maximum 64 saved host profiles reached."
                                           okTitle:@"OK"
                                             theme:self.theme
                                        completion:nil];
        return;
    }
    [self saveHostStore];
    [self reloadHosts];
    [self notifyToast:[NSString stringWithFormat:@"Saved %s", profile->name] icon:@"check"];
}

- (void)handleEditForHostId:(NSString *)hostId anchorView:(UIView *)anchor {
    const K93DeskHostProfile *found = k93_desk_host_store_find(&_hostStore, hostId.UTF8String);
    if (!found) return;
    K93MenuSheetController *menu = [self buildHostActionsMenuForProfile:found theme:self.theme];
    [menu setAnchorView:anchor rect:anchor.bounds];
    [menu presentFromViewController:self];
}

- (K93NumberPickerSheetController *)buildBitratePickerForProfile:(const K93DeskHostProfile *)profile
                                                           theme:(K93Theme *)theme {
    K93DeskHostProfile working = *profile;
    NSInteger initMbps = (NSInteger)((working.bitrate_kbps + 500u) / 1000u);
    if (initMbps < 2) initMbps = 2;
    if (initMbps > 15) initMbps = 15;

    __weak typeof(self) weakSelf = self;
    K93NumberPickerSheetController *picker =
        [[K93NumberPickerSheetController alloc] initWithTitle:@"Stream Bitrate"
                                                      message:@"BCM4329 Wi-Fi sweet spot: 4-12 Mbps"
                                                 minimumValue:2
                                                 maximumValue:15
                                                 initialValue:initMbps
                                                  stepperStep:1
                                                    unitLabel:@"Mbps"
                                                 confirmTitle:@"Apply"
                                                        theme:theme];
    picker.onConfirm = ^(NSInteger value) {
        K93DeskHostProfile updated = working;
        updated.bitrate_kbps = (uint32_t)value * 1000u;
        [weakSelf upsertAndPersistProfile:&updated];
    };
    return picker;
}

- (K93MenuSheetController *)buildHostActionsMenuForProfile:(const K93DeskHostProfile *)profile
                                                     theme:(K93Theme *)theme {
    K93DeskHostProfile working = *profile;
    NSString *title = [NSString stringWithUTF8String:working.name];
    K93MenuSheetController *menu = [[K93MenuSheetController alloc] initWithTitle:title
                                                                         message:[NSString stringWithFormat:@"%s | %s:%u",
                                                                                  k93_desk_protocol_name(working.protocol),
                                                                                  k93_desk_effective_host_address(&working),
                                                                                  (unsigned)k93_desk_effective_host_port(&working)]
                                                                           theme:theme];
    menu.preferredWidth = 340.0f;
    __weak typeof(self) weakSelf = self;

    [menu addAction:[K93MenuAction actionWithTitle:@"Edit Name & Address"
                                          subtitle:@"Hostname or LAN IP"
                                        detailText:nil
                                          iconName:@"network"
                                             style:K93MenuActionStyleDefault
                                           checked:NO
                                           handler:^{
        [weakSelf presentAddressEditorForProfile:&working isNew:NO];
    }]];

    [menu addAction:[K93MenuAction actionWithTitle:@"Edit Port"
                                          subtitle:@"TCP/UDP endpoint port"
                                        detailText:[NSString stringWithFormat:@"%u", (unsigned)working.port]
                                          iconName:@"sliders"
                                             style:K93MenuActionStyleDefault
                                           checked:NO
                                           handler:^{
        K93DeskHostsViewController *strongSelf = weakSelf;
        if (!strongSelf) return;
        K93NumberPickerSheetController *p =
            [[K93NumberPickerSheetController alloc] initWithTitle:@"Host Port"
                                                          message:@"Enter or step TCP/UDP port (1-65535)"
                                                     minimumValue:1
                                                     maximumValue:65535
                                                     initialValue:(NSInteger)(working.port ? working.port : 3389)
                                                      stepperStep:1
                                                        unitLabel:@"port"
                                                     confirmTitle:@"Save"
                                                            theme:strongSelf.theme];
        p.onConfirm = ^(NSInteger val) {
            K93DeskHostProfile updated = working;
            updated.port = (uint16_t)val;
            [weakSelf upsertAndPersistProfile:&updated];
            k93_desk_hosts_secure_zero(&updated, sizeof(updated));
        };
        [p presentFromViewController:strongSelf];
    }]];

    [menu addAction:[K93MenuAction actionWithTitle:@"Credentials / Token"
                                          subtitle:@"Username, Password, or Beam Token"
                                        detailText:(working.credential_key[0] ? @"SET" : @"NONE")
                                          iconName:@"lock"
                                             style:K93MenuActionStyleDefault
                                           checked:NO
                                           handler:^{
        [weakSelf presentCredentialsEditorForProfile:&working];
    }]];

    [menu addAction:[K93MenuAction actionWithTitle:@"Stream Bitrate"
                                          subtitle:@"2-15 Mbps target ceiling"
                                        detailText:[NSString stringWithFormat:@"%.0f Mbps", (double)working.bitrate_kbps / 1000.0]
                                          iconName:@"wifi"
                                             style:K93MenuActionStyleDefault
                                           checked:NO
                                           handler:^{
        K93DeskHostsViewController *strongSelf = weakSelf;
        if (!strongSelf) return;
        K93NumberPickerSheetController *picker = [strongSelf buildBitratePickerForProfile:&working theme:strongSelf.theme];
        [picker presentFromViewController:strongSelf];
    }]];

    [menu addAction:[K93MenuAction actionWithTitle:@"Frame Rate"
                                          subtitle:@"Toggle 30 FPS vs 60 FPS"
                                        detailText:[NSString stringWithFormat:@"%u FPS", (unsigned)working.fps]
                                          iconName:@"video"
                                             style:K93MenuActionStyleDefault
                                           checked:(working.fps == 60u)
                                           handler:^{
        K93DeskHostProfile updated = working;
        updated.fps = (updated.fps == 60u) ? 30u : 60u;
        [weakSelf upsertAndPersistProfile:&updated];
    }]];

    [menu addAction:[K93MenuAction actionWithTitle:@"Wired USB Loopback"
                                          subtitle:@"Route to 127.0.0.1 USB tunnel"
                                        detailText:(working.wired_usb_loopback ? @"ON" : @"OFF")
                                          iconName:@"sync"
                                             style:K93MenuActionStyleDefault
                                           checked:working.wired_usb_loopback
                                           handler:^{
        K93DeskHostProfile updated = working;
        updated.wired_usb_loopback = !updated.wired_usb_loopback;
        [weakSelf upsertAndPersistProfile:&updated];
    }]];

    [menu addAction:[K93MenuAction actionWithTitle:@"VNC 4:4:4 Companion Port"
                                          subtitle:@"1-tap lossless text switch (0 = off)"
                                        detailText:(working.vnc_companion_port ? [NSString stringWithFormat:@"%u", (unsigned)working.vnc_companion_port] : @"OFF")
                                          iconName:@"code"
                                             style:K93MenuActionStyleDefault
                                           checked:(working.vnc_companion_port > 0)
                                           handler:^{
        K93DeskHostsViewController *strongSelf = weakSelf;
        if (!strongSelf) return;
        K93NumberPickerSheetController *p =
            [[K93NumberPickerSheetController alloc] initWithTitle:@"VNC Companion Port"
                                                          message:@"Set 5900 for 1-tap crisp 4:4:4 toggle, or 0 to disable"
                                                     minimumValue:0
                                                     maximumValue:65535
                                                     initialValue:(NSInteger)(working.vnc_companion_port ? working.vnc_companion_port : 5900)
                                                      stepperStep:1
                                                        unitLabel:@"port"
                                                     confirmTitle:@"Save"
                                                            theme:strongSelf.theme];
        p.onConfirm = ^(NSInteger val) {
            K93DeskHostProfile updated = working;
            updated.vnc_companion_port = (uint16_t)val;
            [weakSelf upsertAndPersistProfile:&updated];
            k93_desk_hosts_secure_zero(&updated, sizeof(updated));
        };
        [p presentFromViewController:strongSelf];
    }]];

    [menu addAction:[K93MenuAction actionWithTitle:@"Wake-on-LAN MAC"
                                          subtitle:(working.mac_address[0] ? [NSString stringWithUTF8String:working.mac_address] : @"Not configured")
                                        detailText:nil
                                          iconName:@"spark"
                                             style:K93MenuActionStyleDefault
                                           checked:(working.mac_address[0] != '\0')
                                           handler:^{
        [weakSelf presentMACEditorForProfile:&working];
    }]];

    [menu addAction:[K93MenuAction actionWithTitle:@"Delete Host"
                                          iconName:@"trash"
                                             style:K93MenuActionStyleDestructive
                                           handler:^{
        K93DeskHostsViewController *strongSelf = weakSelf;
        if (!strongSelf) return;
        NSString *hostIdCopy = [NSString stringWithUTF8String:working.id];
        NSString *hostNameCopy = [NSString stringWithUTF8String:working.name];
        [K93AlertSheetController presentConfirmFrom:strongSelf
                                              title:@"Delete Host?"
                                            message:[NSString stringWithFormat:@"Remove \"%@\" from saved hosts?", hostNameCopy]
                                       confirmTitle:@"Delete"
                                        destructive:YES
                                        cancelTitle:@"Cancel"
                                              theme:strongSelf.theme
                                          onConfirm:^{
            K93DeskHostsViewController *s2 = weakSelf;
            if (!s2) return;
            K93DeskHostStore *st = [s2 hostStorePointer];
            if (k93_desk_host_store_remove(st, hostIdCopy.UTF8String) == 0) {
                [s2 saveHostStore];
                [s2 reloadHosts];
                [s2 notifyToast:@"Host deleted" icon:@"trash"];
            }
        }];
    }]];

    [menu addAction:[K93MenuAction cancelActionWithTitle:@"Cancel" handler:nil]];
    return menu;
}

@end
