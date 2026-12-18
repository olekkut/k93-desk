#import "ui/K93DeskCanvasViewController.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

NSString * const K93DeskHostDidRequestDisableTLSNotification = @"K93DeskHostDidRequestDisableTLSNotification";
NSString * const K93DeskHostIdUserInfoKey = @"hostId";

/* Weak NSTimer proxy prevents NSTimer -> ViewController strong retain cycles. */
@interface K93DeskCanvasTimerProxy : NSObject
@property (nonatomic, weak) id target;
@property (nonatomic, assign) SEL selector;
- (void)onFire:(NSTimer *)timer;
@end

@implementation K93DeskCanvasTimerProxy
- (void)onFire:(NSTimer *)timer {
    id strongTarget = self.target;
    if (strongTarget && [strongTarget respondsToSelector:self.selector]) {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Warc-performSelector-leaks"
        [strongTarget performSelector:self.selector];
#pragma clang diagnostic pop
    } else {
        [timer invalidate];
    }
}
@end

static void k93_desk_canvas_secure_zero(void *ptr, size_t len) {
    if (!ptr || len == 0u) return;
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len-- > 0u) {
        *p++ = 0u;
    }
}

static void k93_desk_canvas_copy_nsstring(char *dst, size_t cap, NSString * _Nullable str) {
    if (!dst || cap == 0u) return;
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

static BOOL k93_desk_canvas_error_needs_auth_prompt(NSError * _Nullable error) {
    if (!error) return NO;
    NSInteger code = error.code;
    return (code == K93DeskErrorAuthFailed ||
            code == K93DeskErrorCredentialsRequired ||
            code == K93DeskErrorPairingRequired);
}

static UIButton *k93_desk_canvas_make_tool_button(NSString *title,
                                                  NSString * _Nullable iconName,
                                                  K93Theme *theme,
                                                  BOOL destructive) {
    UIButton *btn = [UIButton buttonWithType:UIButtonTypeCustom];
    btn.titleLabel.font = [UIFont fontWithName:@"HelveticaNeue-Medium" size:12.0f]
                       ?: [UIFont boldSystemFontOfSize:12.0f];
    btn.titleLabel.lineBreakMode = NSLineBreakByClipping;
    btn.contentEdgeInsets = UIEdgeInsetsMake(0.0f, 8.0f, 0.0f, 8.0f);
    [btn setTitle:title forState:UIControlStateNormal];
    UIColor *fg = destructive ? theme.destructiveOnGlassColor : theme.primaryOnGlassColor;
    [btn setTitleColor:fg forState:UIControlStateNormal];
    [btn setBackgroundImage:[K93GlassAssetFactory pillImageForTheme:theme] forState:UIControlStateNormal];
    if (iconName.length > 0) {
        UIColor *ic = destructive ? theme.destructiveOnGlassColor : theme.accentOnGlassColor;
        UIImage *img = [K93GlassAssetFactory vectorIconNamed:iconName size:13.0f color:ic];
        if (img) {
            [btn setImage:img forState:UIControlStateNormal];
            btn.imageEdgeInsets = UIEdgeInsetsMake(0.0f, -2.0f, 0.0f, 3.0f);
        }
    }
    return btn;
}

static uint8_t k93_desk_mods_from_bar(K93KeyModifierFlags barMods, BOOL superActive) {
    uint8_t m = K93_DESK_MOD_NONE;
    if (barMods & K93KeyModifierControl) m |= K93_DESK_MOD_CTRL;
    if (barMods & K93KeyModifierAlt)     m |= K93_DESK_MOD_ALT;
    if (barMods & K93KeyModifierShift)   m |= K93_DESK_MOD_SHIFT;
    if ((barMods & K93KeyModifierCommand) || superActive) m |= K93_DESK_MOD_SUPER;
    return m;
}

static void k93_desk_map_special_key(K93SpecialKey key,
                                     uint16_t *outScancode,
                                     bool *outExtended,
                                     uint32_t *outKeysym,
                                     uint16_t *outVK) {
    *outScancode = 0u;
    *outExtended = false;
    *outKeysym = 0u;
    *outVK = 0u;
    switch (key) {
        case K93SpecialKeyEscape:    *outScancode = 0x01u; *outKeysym = 0xFF1Bu; *outVK = 0x1Bu; break;
        case K93SpecialKeyTab:       *outScancode = 0x0Fu; *outKeysym = 0xFF09u; *outVK = 0x09u; break;
        case K93SpecialKeyEnter:     *outScancode = 0x1Cu; *outKeysym = 0xFF0Du; *outVK = 0x0Du; break;
        case K93SpecialKeyBackspace: *outScancode = 0x0Eu; *outKeysym = 0xFF08u; *outVK = 0x08u; break;
        case K93SpecialKeyDelete:    *outScancode = 0x53u; *outExtended = true; *outKeysym = 0xFFFFu; *outVK = 0x2Eu; break;
        case K93SpecialKeyUp:        *outScancode = 0x48u; *outExtended = true; *outKeysym = 0xFF52u; *outVK = 0x26u; break;
        case K93SpecialKeyDown:      *outScancode = 0x50u; *outExtended = true; *outKeysym = 0xFF54u; *outVK = 0x28u; break;
        case K93SpecialKeyLeft:      *outScancode = 0x4Bu; *outExtended = true; *outKeysym = 0xFF51u; *outVK = 0x25u; break;
        case K93SpecialKeyRight:     *outScancode = 0x4Du; *outExtended = true; *outKeysym = 0xFF53u; *outVK = 0x27u; break;
        case K93SpecialKeyHome:      *outScancode = 0x47u; *outExtended = true; *outKeysym = 0xFF50u; *outVK = 0x24u; break;
        case K93SpecialKeyEnd:       *outScancode = 0x4Fu; *outExtended = true; *outKeysym = 0xFF57u; *outVK = 0x23u; break;
        case K93SpecialKeyPageUp:    *outScancode = 0x49u; *outExtended = true; *outKeysym = 0xFF55u; *outVK = 0x21u; break;
        case K93SpecialKeyPageDown:  *outScancode = 0x51u; *outExtended = true; *outKeysym = 0xFF56u; *outVK = 0x22u; break;
        default: break;
    }
}

static void k93_desk_map_function_key(NSInteger fIndex,
                                      uint16_t *outScancode,
                                      uint32_t *outKeysym,
                                      uint16_t *outVK) {
    static const uint16_t kFScancodes[12] = {
        0x3Bu, 0x3Cu, 0x3Du, 0x3Eu, 0x3Fu, 0x40u,
        0x41u, 0x42u, 0x43u, 0x44u, 0x57u, 0x58u
    };
    if (fIndex < 1 || fIndex > 12) {
        *outScancode = 0u;
        *outKeysym = 0u;
        *outVK = 0u;
        return;
    }
    *outScancode = kFScancodes[fIndex - 1];
    *outKeysym = (uint32_t)(0xFFBEu + (uint32_t)(fIndex - 1));
    *outVK = (uint16_t)(0x70u + (uint16_t)(fIndex - 1));
}

@interface K93DeskCanvasViewController () <UITextFieldDelegate, UIGestureRecognizerDelegate>
@property (nonatomic, strong, readwrite) K93DeskSessionManager *sessionManager;
@property (nonatomic, strong, readwrite) K93H264Decoder *h264Decoder;
@property (nonatomic, strong, readwrite) K93GLESFramebufferView *framebufferView;
@property (nonatomic, strong, readwrite) K93AudioEngine *audioEngine;
@property (nonatomic, strong, readwrite) K93KeyboardAccessoryBar *accessoryBar;
@property (nonatomic, strong, readwrite) K93HardwareKeyRouter *hardwareKeyRouter;

@property (nonatomic, strong) UIView *stageView;
@property (nonatomic, strong) UIView *videoContainerView;
@property (nonatomic, strong) UIView *trackpadCursorView;

/* Standby card shown when no session, error, or test pattern is active */
@property (nonatomic, strong) UIView *standbyCard;
@property (nonatomic, strong) UIImageView *standbyBgView;
@property (nonatomic, strong) UILabel *standbyTitleLabel;
@property (nonatomic, strong) UILabel *standbyDetailLabel;
@property (nonatomic, strong) UIButton *openHostsButton;
@property (nonatomic, strong) UIButton *testPatternButton;

/* Connecting / Pairing / Reconnecting progress card */
@property (nonatomic, strong) UIView *connectingCard;
@property (nonatomic, strong) UIImageView *connectingBgView;
@property (nonatomic, strong) K93StatusBadgeView *connectingBadge;
@property (nonatomic, strong) UIActivityIndicatorView *connectingSpinner;
@property (nonatomic, strong) UILabel *connectingTitleLabel;
@property (nonatomic, strong) UILabel *connectingStageLabel;
@property (nonatomic, strong) UIButton *connectingCancelButton;

/* Connection Error card with exact reason, TLS mismatch recovery banner, recent log, Retry / Edit Host / Back to Hosts */
@property (nonatomic, strong) UIView *errorCard;
@property (nonatomic, strong) UIImageView *errorBgView;
@property (nonatomic, strong) K93StatusBadgeView *errorBadge;
@property (nonatomic, strong) UILabel *errorTitleLabel;
@property (nonatomic, strong) UILabel *errorReasonLabel;
@property (nonatomic, strong) UIView *errorTLSBannerView;
@property (nonatomic, strong) UILabel *errorTLSBannerLabel;
@property (nonatomic, strong) UIButton *errorDisableTLSButton;
@property (nonatomic, strong) UIView *errorLogContainer;
@property (nonatomic, strong) UILabel *errorLogLabel;
@property (nonatomic, strong) UIButton *errorRetryButton;
@property (nonatomic, strong) UIButton *errorEditHostButton;
@property (nonatomic, strong) UIButton *errorBackHostsButton;
@property (nonatomic, assign) BOOL lastErrorWasTLSMismatch;
@property (nonatomic, strong, nullable) NSError *lastTLSMismatchError;
@property (nonatomic, assign, readwrite) BOOL showingTLSMismatchBanner;

/* Live Stats HUD */
@property (nonatomic, strong) UIView *hudCard;
@property (nonatomic, strong) UIImageView *hudBgView;
@property (nonatomic, strong) UILabel *hudLabel;
@property (nonatomic, strong) K93StatusBadgeView *hudModeBadge;

/* Floating collapsible toolbar */
@property (nonatomic, strong) UIView *toolbarContainer;
@property (nonatomic, strong) UIImageView *toolbarBgView;
@property (nonatomic, strong) UIButton *collapseButton;
@property (nonatomic, strong) UIButton *still444Button;
@property (nonatomic, strong) UIButton *touchModeButton;
@property (nonatomic, strong) UIButton *keyboardButton;
@property (nonatomic, strong) UIButton *kioskButton;
@property (nonatomic, strong) UIButton *idrResetButton;
@property (nonatomic, strong) UIButton *hudToggleButton;
@property (nonatomic, strong) UIButton *disconnectButton;

/* Offscreen UITextField for iOS soft keyboard input */
@property (nonatomic, strong) UITextField *hiddenTextField;
@property (nonatomic, assign) CGFloat keyboardOverlapHeight;
@property (nonatomic, assign) BOOL superModifierSticky;

/* Zoom / pan & virtual trackpad cursor */
@property (nonatomic, assign, readwrite) CGFloat currentZoomScale;
@property (nonatomic, assign) CGPoint currentPanOffset;
@property (nonatomic, assign) CGFloat pinchStartScale;
@property (nonatomic, assign) CGPoint virtualCursor;
@property (nonatomic, assign) uint16_t remoteWidth;
@property (nonatomic, assign) uint16_t remoteHeight;
@property (nonatomic, assign) K93GLESPixelFormat configuredGLFormat;
@property (nonatomic, assign) BOOL glesConfigured;
@property (nonatomic, assign, readwrite) BOOL showingGLES444Surface;
@property (nonatomic, assign) BOOL syntheticPatternActive;

/* Guard against duplicate/recursive credentials or pairing prompt sheets */
@property (nonatomic, assign) BOOL authPromptPresented;
@property (nonatomic, weak, nullable) K93OverlayViewController *activeAuthPrompt;

@property (nonatomic, strong, nullable) NSTimer *statsTimer;
@end

@implementation K93DeskCanvasViewController {
    K93DeskSessionStats _latestStats;
    volatile int32_t _presentScheduled;
    volatile int32_t _presentRequestSeq;
    volatile int32_t _fallbackInflightDirtyRects;
}

- (instancetype)initWithSessionManager:(K93DeskSessionManager *)sessionManager
                                 theme:(nullable K93Theme *)theme {
    self = [super initWithNibName:nil bundle:nil];
    if (self) {
        _sessionManager = sessionManager ?: [K93DeskSessionManager sharedManager];
        _theme = theme ?: [K93Theme currentTheme];
        _topContentInset = 76.0f;
        _statsHUDVisible = YES;
        _currentZoomScale = 1.0f;
        _currentPanOffset = CGPointZero;
        _remoteWidth = K93_DESK_DEFAULT_WIDTH;
        _remoteHeight = K93_DESK_DEFAULT_HEIGHT;
        _virtualCursor = CGPointMake(512.0f, 384.0f);
        memset(&_latestStats, 0, sizeof(_latestStats));

        _h264Decoder = [[K93H264Decoder alloc] initWithMode:K93H264DecoderModeDisplayLayer];
        _audioEngine = [[K93AudioEngine alloc] initWithPlaybackSampleRate:48000.0
                                                        captureSampleRate:16000.0
                                                        ringCapacityBytes:65536u];
        _hardwareKeyRouter = [[K93HardwareKeyRouter alloc] init];
        [self configureHardwareKeyRouter];
    }
    return self;
}

- (void)dealloc {
    [[NSNotificationCenter defaultCenter] removeObserver:self];
    [_statsTimer invalidate];
    _statsTimer = nil;
    [_sessionManager attachVideoDecoder:nil framebufferRenderer:nil audioEngine:nil];
    [_h264Decoder invalidate];
    [_audioEngine stopAll];
    [_framebufferView.glesContext invalidate];
}

#pragma mark - Bluetooth 2.1 UIKeyCommand Router

- (void)configureHardwareKeyRouter {
    __weak typeof(self) weakSelf = self;

    [self.hardwareKeyRouter bindArrowKeysWithHandler:^(K93SpecialKey arrowKey, UIKeyModifierFlags flags) {
        uint8_t mods = K93_DESK_MOD_NONE;
        if (flags & UIKeyModifierControl)   mods |= K93_DESK_MOD_CTRL;
        if (flags & UIKeyModifierAlternate) mods |= K93_DESK_MOD_ALT;
        if (flags & UIKeyModifierShift)     mods |= K93_DESK_MOD_SHIFT;
        if (flags & UIKeyModifierCommand)   mods |= K93_DESK_MOD_SUPER;
        [weakSelf sendSpecialKeyTap:arrowKey modifiers:mods];
    }];

    [self.hardwareKeyRouter bindInput:UIKeyInputEscape modifierFlags:0 handler:^{
        [weakSelf sendSpecialKeyTap:K93SpecialKeyEscape modifiers:K93_DESK_MOD_NONE];
    }];

    [self.hardwareKeyRouter bindInput:@"\t" modifierFlags:0 handler:^{
        [weakSelf sendSpecialKeyTap:K93SpecialKeyTab modifiers:K93_DESK_MOD_NONE];
    }];

    [self.hardwareKeyRouter bindInput:@"\t" modifierFlags:UIKeyModifierAlternate handler:^{
        [weakSelf sendSpecialCombo:K93_DESK_COMBO_ALT_TAB];
    }];

    [self.hardwareKeyRouter bindInput:@"\r" modifierFlags:0 handler:^{
        [weakSelf sendSpecialKeyTap:K93SpecialKeyEnter modifiers:K93_DESK_MOD_NONE];
    }];

    NSString *letters = @"abcdefghijklmnopqrstuvwxyz";
    for (NSUInteger i = 0; i < letters.length; i++) {
        NSString *ch = [letters substringWithRange:NSMakeRange(i, 1)];
        unichar c = [ch characterAtIndex:0];
        [self.hardwareKeyRouter bindCtrlLetter:ch handler:^{
            uint16_t vk = (uint16_t)(0x41u + (uint16_t)(c - 'a'));
            [weakSelf sendKeyTapScancode:0u extended:false keysym:(uint32_t)c vkCode:vk modifiers:K93_DESK_MOD_CTRL];
        }];
    }

    [self.hardwareKeyRouter bindInput:@"f"
                        modifierFlags:(UIKeyModifierCommand | UIKeyModifierShift)
                              handler:^{
        [weakSelf handleKioskToggleTapped];
    }];
}

- (BOOL)canBecomeFirstResponder {
    return YES;
}

- (NSArray<UIKeyCommand *> *)keyCommands {
    return [self.hardwareKeyRouter keyCommandsForAction:@selector(handleHardwareKeyCommand:)];
}

- (void)handleHardwareKeyCommand:(UIKeyCommand *)command {
    [self.hardwareKeyRouter handleKeyCommand:command];
}

#pragma mark - View Lifecycle & Pipeline Attachment

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = [UIColor colorWithRed:0.05f green:0.06f blue:0.08f alpha:1.0f];

    /* Display stage hosting BOTH H.264 AVSampleBufferDisplayLayer and GLES2 4:4:4 surface */
    self.stageView = [[UIView alloc] initWithFrame:self.view.bounds];
    self.stageView.backgroundColor = [UIColor colorWithRed:0.05f green:0.06f blue:0.08f alpha:1.0f];
    self.stageView.clipsToBounds = YES;
    [self.view addSubview:self.stageView];

    self.videoContainerView = [[UIView alloc] initWithFrame:self.stageView.bounds];
    self.videoContainerView.backgroundColor = [UIColor blackColor];
    self.videoContainerView.userInteractionEnabled = NO;
    if (self.h264Decoder.displayLayer) {
        self.h264Decoder.displayLayer.frame = self.videoContainerView.bounds;
        [self.videoContainerView.layer addSublayer:self.h264Decoder.displayLayer];
    }
    [self.stageView addSubview:self.videoContainerView];

    self.framebufferView = [[K93GLESFramebufferView alloc] initWithFrame:self.stageView.bounds];
    self.framebufferView.userInteractionEnabled = NO;
    self.framebufferView.renderer.filterMode = K93GLESFilterModeNearest;
    self.framebufferView.hidden = YES;
    [self.stageView addSubview:self.framebufferView];

    /* Subtle trackpad virtual cursor indicator */
    self.trackpadCursorView = [[UIView alloc] initWithFrame:CGRectMake(0.0f, 0.0f, 14.0f, 14.0f)];
    self.trackpadCursorView.backgroundColor = [UIColor colorWithRed:0.25f green:0.75f blue:1.0f alpha:0.85f];
    self.trackpadCursorView.layer.borderColor = [UIColor whiteColor].CGColor;
    self.trackpadCursorView.layer.borderWidth = 1.5f;
    self.trackpadCursorView.userInteractionEnabled = NO;
    self.trackpadCursorView.hidden = YES;
    [self.stageView addSubview:self.trackpadCursorView];

    /* Standby, Connecting, and Error overlay cards */
    [self buildStandbyCard];
    [self buildConnectingCard];
    [self buildErrorCard];

    /* Live Stats HUD */
    [self buildStatsHUD];

    /* Floating collapsible toolbar */
    [self buildFloatingToolbar];

    /* Hidden UITextField for iOS soft keyboard + docked K93KeyboardAccessoryBar */
    self.hiddenTextField = [[UITextField alloc] initWithFrame:CGRectMake(-200.0f, -200.0f, 10.0f, 10.0f)];
    self.hiddenTextField.autocorrectionType = UITextAutocorrectionTypeNo;
    self.hiddenTextField.autocapitalizationType = UITextAutocapitalizationTypeNone;
    self.hiddenTextField.spellCheckingType = UITextSpellCheckingTypeNo;
    self.hiddenTextField.delegate = self;
    self.hiddenTextField.text = @" ";
    [self.view addSubview:self.hiddenTextField];

    [self buildKeyboardAccessoryBar];
    [self installGestureRecognizers];

    /* Attach shared hardware rendering/audio pipeline to K93DeskSessionManager */
    self.sessionManager.delegate = self;
    [self.sessionManager attachVideoDecoder:self.h264Decoder
                        framebufferRenderer:self.framebufferView.renderer
                                audioEngine:self.audioEngine];

    NSNotificationCenter *nc = [NSNotificationCenter defaultCenter];
    [nc addObserver:self selector:@selector(handleAppWillResign:) name:UIApplicationWillResignActiveNotification object:nil];
    [nc addObserver:self selector:@selector(handleAppWillResign:) name:UIApplicationDidEnterBackgroundNotification object:nil];
    [nc addObserver:self selector:@selector(handleAppDidBecomeActive:) name:UIApplicationDidBecomeActiveNotification object:nil];
    [nc addObserver:self selector:@selector(handleKeyboardWillChangeFrame:) name:UIKeyboardWillChangeFrameNotification object:nil];
    [nc addObserver:self selector:@selector(handleKeyboardWillHide:) name:UIKeyboardWillHideNotification object:nil];
    [nc addObserver:self selector:@selector(handleKeyboardDidHide:) name:UIKeyboardDidHideNotification object:nil];
    [nc addObserver:self selector:@selector(handleSessionStateNotification:) name:K93DeskSessionDidChangeStateNotification object:nil];

    [self updateVisualState];
}

- (void)buildStandbyCard {
    self.standbyCard = [[UIView alloc] initWithFrame:CGRectZero];
    self.standbyCard.opaque = NO;
    [self.view addSubview:self.standbyCard];

    self.standbyBgView = [[UIImageView alloc] initWithImage:[K93GlassAssetFactory sheetCardImageForTheme:self.theme]];
    self.standbyBgView.userInteractionEnabled = NO;
    [self.standbyCard addSubview:self.standbyBgView];

    self.standbyTitleLabel = [[UILabel alloc] initWithFrame:CGRectZero];
    self.standbyTitleLabel.font = [UIFont boldSystemFontOfSize:19.0f];
    self.standbyTitleLabel.textAlignment = NSTextAlignmentCenter;
    self.standbyTitleLabel.text = @"K93Desk 60-FPS Remote Monitor";
    self.standbyTitleLabel.textColor = self.theme.primaryOnGlassColor;
    [self.standbyCard addSubview:self.standbyTitleLabel];

    self.standbyDetailLabel = [[UILabel alloc] initWithFrame:CGRectZero];
    self.standbyDetailLabel.font = [UIFont systemFontOfSize:13.5f];
    self.standbyDetailLabel.textAlignment = NSTextAlignmentCenter;
    self.standbyDetailLabel.numberOfLines = 0;
    self.standbyDetailLabel.text = @"Dual Hardware Pipeline Standby:\nApple A5 VideoToolbox H.264 + PowerVR SGX543MP2 4:4:4 Surface.\nConnect a saved host from Hosts, or run an offline local GPU test.";
    self.standbyDetailLabel.textColor = self.theme.secondaryOnGlassColor;
    [self.standbyCard addSubview:self.standbyDetailLabel];

    self.openHostsButton = k93_desk_canvas_make_tool_button(@"Open Hosts", @"server", self.theme, NO);
    [self.openHostsButton addTarget:self action:@selector(handleOpenHostsTapped) forControlEvents:UIControlEventTouchUpInside];
    [self.standbyCard addSubview:self.openHostsButton];

    self.testPatternButton = k93_desk_canvas_make_tool_button(@"Local GPU Test Pattern", @"grid", self.theme, NO);
    [self.testPatternButton addTarget:self action:@selector(handleTestPatternTapped) forControlEvents:UIControlEventTouchUpInside];
    [self.standbyCard addSubview:self.testPatternButton];
}

- (void)buildConnectingCard {
    self.connectingCard = [[UIView alloc] initWithFrame:CGRectZero];
    self.connectingCard.opaque = NO;
    self.connectingCard.hidden = YES;
    [self.view addSubview:self.connectingCard];

    self.connectingBgView = [[UIImageView alloc] initWithImage:[K93GlassAssetFactory sheetCardImageForTheme:self.theme]];
    self.connectingBgView.userInteractionEnabled = NO;
    [self.connectingCard addSubview:self.connectingBgView];

    self.connectingBadge = [[K93StatusBadgeView alloc] initWithText:@"CONNECTING"
                                                              level:K93SemanticLevelInfo
                                                              theme:self.theme];
    [self.connectingCard addSubview:self.connectingBadge];

    UIActivityIndicatorViewStyle spinStyle = self.theme.isDark
        ? UIActivityIndicatorViewStyleWhiteLarge
        : UIActivityIndicatorViewStyleGray;
    self.connectingSpinner = [[UIActivityIndicatorView alloc] initWithActivityIndicatorStyle:spinStyle];
    self.connectingSpinner.hidesWhenStopped = YES;
    [self.connectingCard addSubview:self.connectingSpinner];

    self.connectingTitleLabel = [[UILabel alloc] initWithFrame:CGRectZero];
    self.connectingTitleLabel.font = [UIFont boldSystemFontOfSize:17.5f];
    self.connectingTitleLabel.textAlignment = NSTextAlignmentCenter;
    self.connectingTitleLabel.lineBreakMode = NSLineBreakByTruncatingMiddle;
    self.connectingTitleLabel.text = @"Connecting...";
    self.connectingTitleLabel.textColor = self.theme.primaryOnGlassColor;
    [self.connectingCard addSubview:self.connectingTitleLabel];

    self.connectingStageLabel = [[UILabel alloc] initWithFrame:CGRectZero];
    self.connectingStageLabel.font = [UIFont systemFontOfSize:13.5f];
    self.connectingStageLabel.textAlignment = NSTextAlignmentCenter;
    self.connectingStageLabel.numberOfLines = 3;
    self.connectingStageLabel.text = @"Opening TCP connection and protocol handshake...";
    self.connectingStageLabel.textColor = self.theme.secondaryOnGlassColor;
    [self.connectingCard addSubview:self.connectingStageLabel];

    self.connectingCancelButton = k93_desk_canvas_make_tool_button(@"Cancel", @"close", self.theme, YES);
    [self.connectingCancelButton addTarget:self action:@selector(handleCancelConnectingTapped) forControlEvents:UIControlEventTouchUpInside];
    [self.connectingCard addSubview:self.connectingCancelButton];
}

- (void)buildErrorCard {
    self.errorCard = [[UIView alloc] initWithFrame:CGRectZero];
    self.errorCard.opaque = NO;
    self.errorCard.hidden = YES;
    [self.view addSubview:self.errorCard];

    self.errorBgView = [[UIImageView alloc] initWithImage:[K93GlassAssetFactory sheetCardImageForTheme:self.theme]];
    self.errorBgView.userInteractionEnabled = NO;
    [self.errorCard addSubview:self.errorBgView];

    self.errorBadge = [[K93StatusBadgeView alloc] initWithText:@"CONNECTION FAILED"
                                                         level:K93SemanticLevelDanger
                                                         theme:self.theme];
    [self.errorCard addSubview:self.errorBadge];

    self.errorTitleLabel = [[UILabel alloc] initWithFrame:CGRectZero];
    self.errorTitleLabel.font = [UIFont boldSystemFontOfSize:17.0f];
    self.errorTitleLabel.textAlignment = NSTextAlignmentCenter;
    self.errorTitleLabel.lineBreakMode = NSLineBreakByTruncatingMiddle;
    self.errorTitleLabel.text = @"Connection Failed";
    self.errorTitleLabel.textColor = self.theme.primaryOnGlassColor;
    [self.errorCard addSubview:self.errorTitleLabel];

    self.errorReasonLabel = [[UILabel alloc] initWithFrame:CGRectZero];
    self.errorReasonLabel.font = [UIFont fontWithName:@"HelveticaNeue-Medium" size:14.0f]
                              ?: [UIFont boldSystemFontOfSize:14.0f];
    self.errorReasonLabel.textAlignment = NSTextAlignmentCenter;
    self.errorReasonLabel.numberOfLines = 3;
    self.errorReasonLabel.textColor = self.theme.destructiveOnGlassColor;
    [self.errorCard addSubview:self.errorReasonLabel];

    /* Inline TLS-vs-plaintext mismatch recovery banner (iOS 8.4.1 safe K93 glass card) */
    self.errorTLSBannerView = [[UIView alloc] initWithFrame:CGRectZero];
    self.errorTLSBannerView.layer.cornerRadius = 8.0f;
    self.errorTLSBannerView.layer.borderWidth = 1.0f;
    self.errorTLSBannerView.hidden = YES;
    [self.errorCard addSubview:self.errorTLSBannerView];

    self.errorTLSBannerLabel = [[UILabel alloc] initWithFrame:CGRectZero];
    self.errorTLSBannerLabel.font = [UIFont fontWithName:@"HelveticaNeue-Medium" size:12.5f]
                                 ?: [UIFont systemFontOfSize:12.5f];
    self.errorTLSBannerLabel.textAlignment = NSTextAlignmentCenter;
    self.errorTLSBannerLabel.numberOfLines = 3;
    [self.errorTLSBannerView addSubview:self.errorTLSBannerLabel];

    self.errorDisableTLSButton = k93_desk_canvas_make_tool_button(@"Disable TLS & Retry", @"refresh", self.theme, NO);
    self.errorDisableTLSButton.titleLabel.font = [UIFont boldSystemFontOfSize:13.5f];
    [self.errorDisableTLSButton addTarget:self
                                   action:@selector(handleDisableTLSAndRetryTapped)
                         forControlEvents:UIControlEventTouchUpInside];
    self.errorDisableTLSButton.hidden = YES;
    [self.errorCard addSubview:self.errorDisableTLSButton];
    [self applyTLSBannerColorsForTheme:self.theme];

    self.errorLogContainer = [[UIView alloc] initWithFrame:CGRectZero];
    self.errorLogContainer.backgroundColor = self.theme.codeBackgroundColor;
    self.errorLogContainer.layer.borderColor = self.theme.hairlineColor.CGColor;
    self.errorLogContainer.layer.borderWidth = 1.0f;
    self.errorLogContainer.hidden = YES;
    [self.errorCard addSubview:self.errorLogContainer];

    self.errorLogLabel = [[UILabel alloc] initWithFrame:CGRectZero];
    self.errorLogLabel.font = [UIFont fontWithName:@"Menlo" size:10.5f] ?: [UIFont systemFontOfSize:10.5f];
    self.errorLogLabel.textColor = self.theme.codeTextColor;
    self.errorLogLabel.numberOfLines = 4;
    self.errorLogLabel.lineBreakMode = NSLineBreakByTruncatingTail;
    [self.errorLogContainer addSubview:self.errorLogLabel];

    self.errorRetryButton = k93_desk_canvas_make_tool_button(@"Retry", @"refresh", self.theme, NO);
    [self.errorRetryButton addTarget:self action:@selector(handleRetryTapped) forControlEvents:UIControlEventTouchUpInside];
    [self.errorCard addSubview:self.errorRetryButton];

    self.errorEditHostButton = k93_desk_canvas_make_tool_button(@"Edit Host", @"sliders", self.theme, NO);
    [self.errorEditHostButton addTarget:self action:@selector(handleEditFailedHostTapped) forControlEvents:UIControlEventTouchUpInside];
    [self.errorCard addSubview:self.errorEditHostButton];

    self.errorBackHostsButton = k93_desk_canvas_make_tool_button(@"Back to Hosts", @"server", self.theme, NO);
    [self.errorBackHostsButton addTarget:self action:@selector(handleBackToHostsTapped) forControlEvents:UIControlEventTouchUpInside];
    [self.errorCard addSubview:self.errorBackHostsButton];
}

- (void)buildStatsHUD {
    self.hudCard = [[UIView alloc] initWithFrame:CGRectZero];
    self.hudCard.opaque = NO;
    self.hudCard.userInteractionEnabled = NO;
    [self.view addSubview:self.hudCard];

    self.hudBgView = [[UIImageView alloc] initWithImage:[K93GlassAssetFactory capsulePillImageForTheme:self.theme]];
    self.hudBgView.userInteractionEnabled = NO;
    [self.hudCard addSubview:self.hudBgView];

    self.hudModeBadge = [[K93StatusBadgeView alloc] initWithText:@"IDLE"
                                                           level:K93SemanticLevelNeutral
                                                           theme:self.theme];
    [self.hudCard addSubview:self.hudModeBadge];

    self.hudLabel = [[UILabel alloc] initWithFrame:CGRectZero];
    self.hudLabel.font = [UIFont fontWithName:@"Menlo" size:11.5f] ?: [UIFont systemFontOfSize:11.5f];
    self.hudLabel.textColor = self.theme.primaryOnGlassColor;
    self.hudLabel.text = @"0.0 fps | 0.0 Mbps | 0 ms | 0.0 MB RSS";
    [self.hudCard addSubview:self.hudLabel];
}

- (void)buildFloatingToolbar {
    self.toolbarContainer = [[UIView alloc] initWithFrame:CGRectZero];
    self.toolbarContainer.opaque = NO;
    [self.view addSubview:self.toolbarContainer];

    self.toolbarBgView = [[UIImageView alloc] initWithImage:[K93GlassAssetFactory capsulePillImageForTheme:self.theme]];
    self.toolbarBgView.userInteractionEnabled = NO;
    [self.toolbarContainer addSubview:self.toolbarBgView];

    self.collapseButton   = k93_desk_canvas_make_tool_button(@"Tools", @"sliders", self.theme, NO);
    self.still444Button   = k93_desk_canvas_make_tool_button(@"4:4:4", @"code", self.theme, NO);
    self.touchModeButton  = k93_desk_canvas_make_tool_button(@"Direct", @"spark", self.theme, NO);
    self.keyboardButton   = k93_desk_canvas_make_tool_button(@"Keys", @"keyboard", self.theme, NO);
    self.kioskButton      = k93_desk_canvas_make_tool_button(@"Kiosk", @"fullscreen", self.theme, NO);
    self.idrResetButton   = k93_desk_canvas_make_tool_button(@"IDR", @"refresh", self.theme, NO);
    self.hudToggleButton  = k93_desk_canvas_make_tool_button(@"HUD", @"info", self.theme, NO);
    self.disconnectButton = k93_desk_canvas_make_tool_button(@"End", @"stop", self.theme, YES);

    [self.collapseButton addTarget:self action:@selector(handleCollapseTapped) forControlEvents:UIControlEventTouchUpInside];
    [self.still444Button addTarget:self action:@selector(handleStill444ToggleTapped) forControlEvents:UIControlEventTouchUpInside];
    [self.touchModeButton addTarget:self action:@selector(handleTouchModeToggleTapped) forControlEvents:UIControlEventTouchUpInside];
    [self.keyboardButton addTarget:self action:@selector(handleKeyboardToggleTapped) forControlEvents:UIControlEventTouchUpInside];
    [self.kioskButton addTarget:self action:@selector(handleKioskToggleTapped) forControlEvents:UIControlEventTouchUpInside];
    [self.idrResetButton addTarget:self action:@selector(handleIDRResetTapped) forControlEvents:UIControlEventTouchUpInside];
    [self.hudToggleButton addTarget:self action:@selector(handleHUDToggleTapped) forControlEvents:UIControlEventTouchUpInside];
    [self.disconnectButton addTarget:self action:@selector(handleDisconnectTapped) forControlEvents:UIControlEventTouchUpInside];

    NSArray<UIButton *> *btns = @[
        self.collapseButton, self.still444Button, self.touchModeButton,
        self.keyboardButton, self.kioskButton, self.idrResetButton,
        self.hudToggleButton, self.disconnectButton
    ];
    for (UIButton *b in btns) {
        [self.toolbarContainer addSubview:b];
    }
}

- (void)buildKeyboardAccessoryBar {
    NSMutableArray<K93AccessoryKeyItem *> *items = [NSMutableArray array];
    [items addObject:[K93AccessoryKeyItem keyWithTitle:@"ESC" specialKey:K93SpecialKeyEscape]];
    [items addObject:[K93AccessoryKeyItem keyWithTitle:@"TAB" specialKey:K93SpecialKeyTab]];
    [items addObject:[K93AccessoryKeyItem modifierKeyWithTitle:@"CTRL" specialKey:K93SpecialKeyControl]];
    [items addObject:[K93AccessoryKeyItem modifierKeyWithTitle:@"ALT" specialKey:K93SpecialKeyAlt]];
    [items addObject:[K93AccessoryKeyItem keyWithTitle:@"WIN/CMD" insertText:@"__K93_WIN__"]];
    [items addObject:[K93AccessoryKeyItem keyWithTitle:@"Ctrl+Alt+Del" insertText:@"__K93_CAD__"]];
    [items addObject:[K93AccessoryKeyItem keyWithTitle:@"Alt+Tab" insertText:@"__K93_ALTTAB__"]];
    [items addObject:[K93AccessoryKeyItem keyWithTitle:@"UP" specialKey:K93SpecialKeyUp]];
    [items addObject:[K93AccessoryKeyItem keyWithTitle:@"DN" specialKey:K93SpecialKeyDown]];
    [items addObject:[K93AccessoryKeyItem keyWithTitle:@"LT" specialKey:K93SpecialKeyLeft]];
    [items addObject:[K93AccessoryKeyItem keyWithTitle:@"RT" specialKey:K93SpecialKeyRight]];
    for (NSInteger f = 1; f <= 12; f++) {
        NSString *title = [NSString stringWithFormat:@"F%ld", (long)f];
        NSString *tok = [NSString stringWithFormat:@"__K93_F%ld__", (long)f];
        [items addObject:[K93AccessoryKeyItem keyWithTitle:title insertText:tok]];
    }
    [items addObject:[K93AccessoryKeyItem keyWithTitle:@"HOME" specialKey:K93SpecialKeyHome]];
    [items addObject:[K93AccessoryKeyItem keyWithTitle:@"END" specialKey:K93SpecialKeyEnd]];
    [items addObject:[K93AccessoryKeyItem keyWithTitle:@"PGUP" specialKey:K93SpecialKeyPageUp]];
    [items addObject:[K93AccessoryKeyItem keyWithTitle:@"PGDN" specialKey:K93SpecialKeyPageDown]];
    [items addObject:[K93AccessoryKeyItem keyWithTitle:@"DEL" specialKey:K93SpecialKeyDelete]];
    [items addObject:[K93AccessoryKeyItem keyWithTitle:@"HIDE" specialKey:K93SpecialKeyDismissKeyboard]];

    self.accessoryBar = [[K93KeyboardAccessoryBar alloc] initWithItems:items theme:self.theme];
    self.accessoryBar.hidden = YES;
    self.accessoryBar.alpha = 0.0f;
    self.accessoryBar.userInteractionEnabled = NO;

    __weak typeof(self) weakSelf = self;
    self.accessoryBar.onKeyText = ^(NSString *text, K93KeyModifierFlags barMods) {
        if (!weakSelf) return;
        if ([text isEqualToString:@"__K93_WIN__"]) {
            weakSelf.superModifierSticky = !weakSelf.superModifierSticky;
            [weakSelf sendSpecialCombo:K93_DESK_COMBO_WIN_KEY];
            return;
        }
        if ([text isEqualToString:@"__K93_CAD__"]) {
            [weakSelf sendSpecialCombo:K93_DESK_COMBO_CTRL_ALT_DEL];
            weakSelf.superModifierSticky = NO;
            return;
        }
        if ([text isEqualToString:@"__K93_ALTTAB__"]) {
            [weakSelf sendSpecialCombo:K93_DESK_COMBO_ALT_TAB];
            return;
        }
        if ([text hasPrefix:@"__K93_F"] && [text hasSuffix:@"__"]) {
            NSString *numStr = [text substringWithRange:NSMakeRange(7, text.length - 9)];
            NSInteger fNum = [numStr integerValue];
            uint16_t sc = 0u, vk = 0u;
            uint32_t ks = 0u;
            k93_desk_map_function_key(fNum, &sc, &ks, &vk);
            uint8_t mods = k93_desk_mods_from_bar(barMods, weakSelf.superModifierSticky);
            weakSelf.superModifierSticky = NO;
            [weakSelf sendKeyTapScancode:sc extended:false keysym:ks vkCode:vk modifiers:mods];
            return;
        }
        uint8_t mods = k93_desk_mods_from_bar(barMods, weakSelf.superModifierSticky);
        weakSelf.superModifierSticky = NO;
        [weakSelf sendUTF8Text:text modifiers:mods];
    };

    self.accessoryBar.onSpecialKey = ^(K93SpecialKey key, K93KeyModifierFlags barMods) {
        if (!weakSelf) return;
        if (key == K93SpecialKeyDismissKeyboard) {
            [weakSelf setVirtualKeyboardVisible:NO animated:YES];
            return;
        }
        uint8_t mods = k93_desk_mods_from_bar(barMods, weakSelf.superModifierSticky);
        weakSelf.superModifierSticky = NO;
        [weakSelf sendSpecialKeyTap:key modifiers:mods];
    };

    /* Docked directly as a subview of the canvas to avoid inputAccessoryView reparenting issues */
    [self.view addSubview:self.accessoryBar];
}

- (void)installGestureRecognizers {
    UITapGestureRecognizer *singleTap = [[UITapGestureRecognizer alloc] initWithTarget:self action:@selector(handleSingleTap:)];
    singleTap.numberOfTapsRequired = 1;
    singleTap.numberOfTouchesRequired = 1;

    UITapGestureRecognizer *doubleTap = [[UITapGestureRecognizer alloc] initWithTarget:self action:@selector(handleDoubleTap:)];
    doubleTap.numberOfTapsRequired = 2;
    doubleTap.numberOfTouchesRequired = 1;
    [singleTap requireGestureRecognizerToFail:doubleTap];

    UITapGestureRecognizer *twoFingerTap = [[UITapGestureRecognizer alloc] initWithTarget:self action:@selector(handleTwoFingerTap:)];
    twoFingerTap.numberOfTapsRequired = 1;
    twoFingerTap.numberOfTouchesRequired = 2;

    UILongPressGestureRecognizer *longPress = [[UILongPressGestureRecognizer alloc] initWithTarget:self action:@selector(handleLongPress:)];
    longPress.minimumPressDuration = 0.45;

    UIPanGestureRecognizer *oneFingerPan = [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(handleOneFingerPan:)];
    oneFingerPan.minimumNumberOfTouches = 1;
    oneFingerPan.maximumNumberOfTouches = 1;

    UIPanGestureRecognizer *twoFingerScroll = [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(handleTwoFingerScroll:)];
    twoFingerScroll.minimumNumberOfTouches = 2;
    twoFingerScroll.maximumNumberOfTouches = 2;

    UIPinchGestureRecognizer *pinch = [[UIPinchGestureRecognizer alloc] initWithTarget:self action:@selector(handlePinch:)];
    pinch.delegate = self;

    [self.stageView addGestureRecognizer:singleTap];
    [self.stageView addGestureRecognizer:doubleTap];
    [self.stageView addGestureRecognizer:twoFingerTap];
    [self.stageView addGestureRecognizer:longPress];
    [self.stageView addGestureRecognizer:oneFingerPan];
    [self.stageView addGestureRecognizer:twoFingerScroll];
    [self.stageView addGestureRecognizer:pinch];
}

- (BOOL)gestureRecognizer:(UIGestureRecognizer *)gestureRecognizer
shouldRecognizeSimultaneouslyWithGestureRecognizer:(UIGestureRecognizer *)otherGestureRecognizer {
    (void)gestureRecognizer;
    (void)otherGestureRecognizer;
    return NO;
}

- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    if (!self.virtualKeyboardVisible) {
        self.keyboardOverlapHeight = 0.0f;
        self.accessoryBar.hidden = YES;
        self.accessoryBar.alpha = 0.0f;
        self.accessoryBar.userInteractionEnabled = NO;
    }
    [self updateVisualState];
    [self refreshStatsHUD];
}

- (void)viewDidAppear:(BOOL)animated {
    [super viewDidAppear:animated];
    [self startStatsTimer];
    [self resumeRenderingFromBackground];
    if (self.view.window && ![self isFirstResponder] && !self.virtualKeyboardVisible) {
        [self becomeFirstResponder];
    }
}

- (void)viewWillDisappear:(BOOL)animated {
    [super viewWillDisappear:animated];
    [self.statsTimer invalidate];
    self.statsTimer = nil;
    if (self.virtualKeyboardVisible) {
        [self setVirtualKeyboardVisible:NO animated:NO];
    }
}

- (void)startStatsTimer {
    if (self.statsTimer) return;
    K93DeskCanvasTimerProxy *proxy = [[K93DeskCanvasTimerProxy alloc] init];
    proxy.target = self;
    proxy.selector = @selector(refreshStatsHUD);
    self.statsTimer = [NSTimer scheduledTimerWithTimeInterval:1.0
                                                       target:proxy
                                                     selector:@selector(onFire:)
                                                     userInfo:nil
                                                      repeats:YES];
}

#pragma mark - Background glFinish() & Lifecycle Guards

- (void)handleAppWillResign:(NSNotification *)note {
    (void)note;
    [self pauseRenderingForBackground];
}

- (void)handleAppDidBecomeActive:(NSNotification *)note {
    (void)note;
    if (self.isViewLoaded && self.view.window != nil) {
        [self resumeRenderingFromBackground];
    }
}

- (void)pauseRenderingForBackground {
    [self.statsTimer invalidate];
    self.statsTimer = nil;
    /* Mandatory iOS 8 PowerVR SGX543MP2 background safety: glFinish() inside pause */
    [self.framebufferView.glesContext pause];
    [self.h264Decoder flush];
    [self.audioEngine stopAll];
}

- (void)resumeRenderingFromBackground {
    [self.framebufferView.glesContext resume];
    if (self.showingGLES444Surface && self.glesConfigured) {
        [self.framebufferView renderNow];
    }
    if (self.sessionManager.isStreaming) {
        [self.sessionManager requestKeyframe];
    }
    [self startStatsTimer];
}

- (void)handleSessionStateNotification:(NSNotification *)note {
    (void)note;
    if (![NSThread isMainThread]) {
        __weak typeof(self) weakSelf = self;
        dispatch_async(dispatch_get_main_queue(), ^{
            [weakSelf handleSessionStateNotification:nil];
        });
        return;
    }
    [self updateVisualState];
    [self refreshStatsHUD];
}

- (void)handleKeyboardWillChangeFrame:(NSNotification *)note {
    if (!self.virtualKeyboardVisible) {
        /* Ignore software keyboard from modal overlays; keep canvas accessory bar strictly hidden. */
        self.keyboardOverlapHeight = 0.0f;
        self.accessoryBar.hidden = YES;
        self.accessoryBar.alpha = 0.0f;
        self.accessoryBar.userInteractionEnabled = NO;
        return;
    }
    CGRect endFrame = [note.userInfo[UIKeyboardFrameEndUserInfoKey] CGRectValue];
    CGRect localFrame = [self.view convertRect:endFrame fromView:nil];
    CGFloat overlap = MAX(0.0f, CGRectGetHeight(self.view.bounds) - CGRectGetMinY(localFrame));
    if (overlap < 1.0f) overlap = 0.0f;
    CGFloat prevOverlap = self.keyboardOverlapHeight;
    self.keyboardOverlapHeight = overlap;
    if (prevOverlap > 1.0f && overlap < 1.0f) {
        /* System keyboard dismissed via iPad dismiss key: hide accessory bar cleanly. */
        [self setVirtualKeyboardVisible:NO animated:YES];
        return;
    }
    [self.view setNeedsLayout];
    [self.view layoutIfNeeded];
}

- (void)handleKeyboardWillHide:(NSNotification *)note {
    (void)note;
    self.keyboardOverlapHeight = 0.0f;
    if (self.virtualKeyboardVisible) {
        [self setVirtualKeyboardVisible:NO animated:NO];
    } else if (self.isViewLoaded) {
        self.accessoryBar.hidden = YES;
        self.accessoryBar.alpha = 0.0f;
        self.accessoryBar.userInteractionEnabled = NO;
        [self.view setNeedsLayout];
    }
}

- (void)handleKeyboardDidHide:(NSNotification *)note {
    (void)note;
    self.keyboardOverlapHeight = 0.0f;
    if (self.virtualKeyboardVisible && ![self.hiddenTextField isFirstResponder]) {
        [self setVirtualKeyboardVisible:NO animated:NO];
    } else if (!self.virtualKeyboardVisible && self.isViewLoaded) {
        self.accessoryBar.hidden = YES;
        self.accessoryBar.alpha = 0.0f;
        self.accessoryBar.userInteractionEnabled = NO;
        [self.view setNeedsLayout];
    }
}

#pragma mark - Layout & Visual State

- (void)viewDidLayoutSubviews {
    [super viewDidLayoutSubviews];
    CGRect b = self.view.bounds;
    CGFloat w = floorf((float)CGRectGetWidth(b));
    CGFloat h = floorf((float)CGRectGetHeight(b));
    if (w < 40.0f || h < 40.0f) return;

    self.stageView.frame = b;
    [self applyVideoAndGLESTransform];

    [CATransaction begin];
    [CATransaction setDisableActions:YES];
    self.h264Decoder.displayLayer.frame = self.videoContainerView.bounds;
    [CATransaction commit];

    self.framebufferView.frame = self.stageView.bounds;

    /* Virtual cursor position */
    CGPoint cursorPt = [self viewPointFromDesktopPoint:self.virtualCursor];
    self.trackpadCursorView.center = cursorPt;

    /* Top offset below floating shell tab bar (or near top in kiosk mode) */
    CGFloat safeTop = self.kioskFullscreen ? 12.0f : (self.topContentInset + 6.0f);

    /* Standby center card */
    CGFloat cardW = MIN(540.0f, w - 48.0f);
    CGFloat cardH = 216.0f;
    self.standbyCard.frame = CGRectMake(floorf((float)((w - cardW) * 0.5f)),
                                        floorf((float)MAX(safeTop + 44.0f, (h - cardH) * 0.5f)),
                                        cardW,
                                        cardH);
    self.standbyBgView.frame = self.standbyCard.bounds;
    self.standbyTitleLabel.frame = CGRectMake(20.0f, 22.0f, cardW - 40.0f, 26.0f);
    self.standbyDetailLabel.frame = CGRectMake(24.0f, 54.0f, cardW - 48.0f, 76.0f);
    CGFloat hostsBtnW = 152.0f;
    CGFloat patternBtnW = 216.0f;
    CGFloat sBtnH = 38.0f;
    CGFloat sGap = 14.0f;
    CGFloat sStartX = floorf((float)((cardW - (hostsBtnW + patternBtnW + sGap)) * 0.5f));
    self.openHostsButton.frame = CGRectMake(sStartX, cardH - 54.0f, hostsBtnW, sBtnH);
    self.testPatternButton.frame = CGRectMake(sStartX + hostsBtnW + sGap, cardH - 54.0f, patternBtnW, sBtnH);

    /* Connecting specular progress card */
    CGFloat connW = MIN(520.0f, w - 48.0f);
    CGFloat connH = 232.0f;
    self.connectingCard.frame = CGRectMake(floorf((float)((w - connW) * 0.5f)),
                                           floorf((float)MAX(safeTop + 44.0f, (h - connH) * 0.5f)),
                                           connW,
                                           connH);
    self.connectingBgView.frame = self.connectingCard.bounds;
    CGSize cBadgeSz = [self.connectingBadge sizeThatFits:CGSizeMake(220.0f, 24.0f)];
    CGFloat cBadgeW = ceilf((float)MAX(cBadgeSz.width, 110.0f));
    self.connectingBadge.frame = CGRectMake(floorf((float)((connW - cBadgeW) * 0.5f)), 20.0f, cBadgeW, 24.0f);
    self.connectingSpinner.center = CGPointMake(floorf((float)(connW * 0.5f)), 70.0f);
    self.connectingTitleLabel.frame = CGRectMake(20.0f, 94.0f, connW - 40.0f, 24.0f);
    self.connectingStageLabel.frame = CGRectMake(24.0f, 122.0f, connW - 48.0f, 44.0f);
    CGFloat cancelBtnW = 156.0f;
    self.connectingCancelButton.frame = CGRectMake(floorf((float)((connW - cancelBtnW) * 0.5f)),
                                                   connH - 54.0f,
                                                   cancelBtnW,
                                                   38.0f);

    /* Error card with exact reason + optional TLS mismatch recovery banner + recent connection log */
    BOOL showLogBox = !self.errorLogContainer.hidden;
    BOOL showTLSBanner = !self.errorTLSBannerView.hidden;
    CGFloat errW = MIN(560.0f, w - 48.0f);
    CGFloat errH = 236.0f;
    if (showTLSBanner) {
        errH += 108.0f;
    }
    if (showLogBox) {
        errH += 88.0f;
    }
    CGFloat maxErrH = MAX(236.0f, h - safeTop - 76.0f);
    if (errH > maxErrH) {
        errH = floorf((float)maxErrH);
    }
    self.errorCard.frame = CGRectMake(floorf((float)((w - errW) * 0.5f)),
                                      floorf((float)MAX(safeTop + 38.0f, (h - errH) * 0.5f)),
                                      errW,
                                      errH);
    self.errorBgView.frame = self.errorCard.bounds;
    CGSize eBadgeSz = [self.errorBadge sizeThatFits:CGSizeMake(240.0f, 24.0f)];
    CGFloat eBadgeW = ceilf((float)MAX(eBadgeSz.width, 136.0f));
    self.errorBadge.frame = CGRectMake(floorf((float)((errW - eBadgeW) * 0.5f)), 16.0f, eBadgeW, 24.0f);
    self.errorTitleLabel.frame = CGRectMake(20.0f, 46.0f, errW - 40.0f, 24.0f);
    self.errorReasonLabel.frame = CGRectMake(24.0f, 74.0f, errW - 48.0f, 52.0f);

    CGFloat cursorY = 132.0f;
    CGFloat eBtnY = errH - 52.0f;

    if (showTLSBanner) {
        CGFloat bannerH = 54.0f;
        self.errorTLSBannerView.frame = CGRectMake(20.0f, cursorY, errW - 40.0f, bannerH);
        self.errorTLSBannerLabel.frame = CGRectMake(10.0f, 4.0f, errW - 60.0f, bannerH - 8.0f);
        cursorY += bannerH + 8.0f;
        CGFloat disW = MIN(260.0f, errW - 40.0f);
        self.errorDisableTLSButton.frame = CGRectMake(floorf((float)((errW - disW) * 0.5f)), cursorY, disW, 38.0f);
        cursorY += 38.0f + 10.0f;
    } else {
        self.errorTLSBannerView.frame = CGRectZero;
        self.errorDisableTLSButton.frame = CGRectZero;
    }

    if (showLogBox) {
        CGFloat logAvail = eBtnY - cursorY - 10.0f;
        if (logAvail >= 44.0f) {
            CGFloat logH = MIN(114.0f, logAvail);
            self.errorLogContainer.frame = CGRectMake(20.0f, cursorY, errW - 40.0f, logH);
            self.errorLogLabel.frame = CGRectMake(10.0f, 6.0f, errW - 60.0f, MAX(20.0f, logH - 12.0f));
        } else {
            self.errorLogContainer.frame = CGRectZero;
            self.errorLogLabel.frame = CGRectZero;
        }
    }
    CGFloat eBtnGap = 10.0f;
    CGFloat eBtnPad = 20.0f;
    CGFloat eBtnW = floorf((float)((errW - eBtnPad * 2.0f - eBtnGap * 2.0f) / 3.0f));
    self.errorRetryButton.frame = CGRectMake(eBtnPad, eBtnY, eBtnW, 38.0f);
    self.errorEditHostButton.frame = CGRectMake(eBtnPad + eBtnW + eBtnGap, eBtnY, eBtnW, 38.0f);
    self.errorBackHostsButton.frame = CGRectMake(errW - eBtnPad - eBtnW, eBtnY, eBtnW, 38.0f);

    /* Live Stats HUD (top-left pill) */
    CGFloat hudH = 34.0f;
    CGSize modeSz = [self.hudModeBadge sizeThatFits:CGSizeMake(140.0f, 22.0f)];
    CGFloat modeW = ceilf((float)MAX(modeSz.width, 64.0f));
    CGFloat maxHudTextW = MAX(80.0f, w - 32.0f - modeW - 34.0f);
    CGSize hudTextSz = [self.hudLabel sizeThatFits:CGSizeMake(maxHudTextW, hudH)];
    CGFloat hudW = MIN(w - 32.0f, ceilf((float)hudTextSz.width) + modeW + 34.0f);
    self.hudCard.frame = CGRectMake(16.0f, safeTop, floorf((float)hudW), hudH);
    self.hudBgView.frame = self.hudCard.bounds;
    self.hudModeBadge.frame = CGRectMake(8.0f, 6.0f, modeW, 22.0f);
    self.hudLabel.frame = CGRectMake(8.0f + modeW + 8.0f, 0.0f, floorf((float)(hudW - modeW - 24.0f)), hudH);

    /* Docked K93KeyboardAccessoryBar: strictly hidden & tucked offscreen unless virtualKeyboardVisible == YES */
    CGFloat kbBarH = 44.0f;
    BOOL showAccessory = self.virtualKeyboardVisible;
    self.accessoryBar.hidden = !showAccessory;
    self.accessoryBar.alpha = showAccessory ? 1.0f : 0.0f;
    self.accessoryBar.userInteractionEnabled = showAccessory;
    CGFloat kbBottomInset = showAccessory ? (self.keyboardOverlapHeight + kbBarH) : 0.0f;
    if (showAccessory) {
        self.accessoryBar.frame = CGRectMake(0.0f,
                                             floorf((float)(h - self.keyboardOverlapHeight - kbBarH)),
                                             w,
                                             kbBarH);
    } else {
        self.accessoryBar.frame = CGRectMake(0.0f, floorf((float)(h + 16.0f)), w, kbBarH);
    }

    /* Floating collapsible toolbar positioned neatly above bottom edge or accessory bar */
    CGFloat tbH = 44.0f;
    CGFloat tbY = floorf((float)(h - kbBottomInset - tbH - 12.0f));
    UIButton *extraBtns[7] = {
        self.still444Button, self.touchModeButton, self.keyboardButton,
        self.kioskButton, self.idrResetButton, self.hudToggleButton,
        self.disconnectButton
    };
    for (size_t i = 0u; i < 7u; i++) {
        if (extraBtns[i]) {
            extraBtns[i].hidden = self.toolbarCollapsed;
        }
    }

    if (self.toolbarCollapsed) {
        CGFloat cw = 96.0f;
        self.toolbarContainer.frame = CGRectMake(floorf((float)(w - 16.0f - cw)), tbY, cw, tbH);
        self.toolbarBgView.frame = self.toolbarContainer.bounds;
        self.collapseButton.frame = CGRectMake(6.0f, 5.0f, cw - 12.0f, 34.0f);
    } else {
        UIButton *allBtns[8] = {
            self.collapseButton, self.still444Button, self.touchModeButton,
            self.keyboardButton, self.kioskButton, self.idrResetButton,
            self.hudToggleButton, self.disconnectButton
        };
        CGFloat x = 8.0f;
        CGFloat gap = 6.0f;
        UIFont *bf = self.collapseButton.titleLabel.font ?: [UIFont boldSystemFontOfSize:12.0f];
        for (size_t i = 0u; i < 8u; i++) {
            UIButton *btn = allBtns[i];
            if (!btn) continue;
            NSString *t = [btn titleForState:UIControlStateNormal] ?: @"";
            CGSize tsz = [t sizeWithAttributes:@{ NSFontAttributeName: bf }];
            CGFloat bw = MAX(68.0f, ceilf((float)tsz.width) + 34.0f);
            btn.frame = CGRectMake(x, 5.0f, bw, 34.0f);
            x += bw + gap;
        }
        CGFloat tbW = MIN(w - 24.0f, x + 2.0f);
        self.toolbarContainer.frame = CGRectMake(floorf((float)((w - tbW) * 0.5f)), tbY, floorf((float)tbW), tbH);
        self.toolbarBgView.frame = self.toolbarContainer.bounds;
    }
}

- (void)applyVideoAndGLESTransform {
    CGRect stageBounds = self.stageView.bounds;
    CGFloat z = self.currentZoomScale;
    if (z < 1.0f) z = 1.0f;
    if (z > 3.0f) z = 3.0f;

    /* Update GLES2 framebuffer renderer pan/zoom + crisp nearest filter at 1x */
    self.framebufferView.renderer.zoomScale = z;
    self.framebufferView.renderer.panOffset = self.currentPanOffset;
    self.framebufferView.renderer.filterMode = (z <= 1.02f) ? K93GLESFilterModeNearest : K93GLESFilterModeLinear;

    /* Mirror pan/zoom on H.264 display layer container */
    self.videoContainerView.transform = CGAffineTransformIdentity;
    self.videoContainerView.frame = stageBounds;
    if (z > 1.01f) {
        CGFloat tx = self.currentPanOffset.x * CGRectGetWidth(stageBounds) * 0.5f;
        CGFloat ty = -self.currentPanOffset.y * CGRectGetHeight(stageBounds) * 0.5f;
        CGAffineTransform tr = CGAffineTransformMakeTranslation(tx, ty);
        self.videoContainerView.transform = CGAffineTransformScale(tr, z, z);
    }

    if (self.showingGLES444Surface && self.glesConfigured) {
        [self.framebufferView renderNow];
    }
}

- (void)updateVisualState {
    BOOL isStreaming = self.sessionManager.isStreaming;
    BOOL isConnecting = self.sessionManager.isConnecting;
    K93DeskConnectionState state = self.sessionManager.connectionState;
    NSString *lastErr = self.sessionManager.lastErrorMessage;

    if (isConnecting || isStreaming) {
        /* Never leave the local test pattern visible when a real connection is in progress or live. */
        self.syntheticPatternActive = NO;
    }

    BOOL showError = (!isStreaming && !isConnecting && !self.syntheticPatternActive &&
                      (state == K93_DESK_STATE_ERROR || lastErr.length > 0 || self.lastErrorWasTLSMismatch));
    BOOL showStage = isStreaming || self.syntheticPatternActive;

    self.connectingCard.hidden = !isConnecting;
    self.errorCard.hidden = !showError;
    self.standbyCard.hidden = (showStage || isConnecting || showError);
    self.videoContainerView.hidden = (!showStage || self.showingGLES444Surface);
    self.framebufferView.hidden = (!showStage || !self.showingGLES444Surface);
    self.trackpadCursorView.hidden = (!showStage || !self.trackpadMode);
    self.hudCard.hidden = !self.statsHUDVisible;
    self.accessoryBar.hidden = !self.virtualKeyboardVisible;
    self.accessoryBar.alpha = self.virtualKeyboardVisible ? 1.0f : 0.0f;
    self.accessoryBar.userInteractionEnabled = self.virtualKeyboardVisible;

    if (isConnecting) {
        if (!self.connectingSpinner.isAnimating) {
            [self.connectingSpinner startAnimating];
        }
        NSString *pName = [NSString stringWithUTF8String:k93_desk_protocol_name(self.sessionManager.activeProtocol)];
        NSString *stageTag = @"CONNECTING";
        if (state == K93_DESK_STATE_PAIRING) {
            stageTag = @"PAIRING";
        } else if (state == K93_DESK_STATE_RECONNECTING) {
            stageTag = @"RECONNECTING";
        }
        self.connectingBadge.text = [NSString stringWithFormat:@"%@ %@", pName, stageTag];
        self.connectingBadge.level = K93SemanticLevelInfo;
        [self.connectingBadge applyTheme:self.theme];

        K93DeskHostProfile prof;
        BOOL gotProf = [self.sessionManager getActiveProfile:&prof] ||
                       [self.sessionManager getLastAttemptedProfile:&prof];
        if (gotProf) {
            const char *effAddr = k93_desk_effective_host_address(&prof);
            uint16_t effPort = k93_desk_effective_host_port(&prof);
            NSString *addr = (effAddr && effAddr[0] != '\0') ? [NSString stringWithUTF8String:effAddr] : @"host";
            self.connectingTitleLabel.text = [NSString stringWithFormat:@"Connecting to %@:%u...",
                                              addr, (unsigned)effPort];
            k93_desk_canvas_secure_zero(&prof, sizeof(prof));
        } else {
            self.connectingTitleLabel.text = [NSString stringWithFormat:@"Connecting (%@)...", pName];
        }

        NSString *stageMsg = self.sessionManager.statusMessage;
        self.connectingStageLabel.text = stageMsg.length > 0
            ? stageMsg
            : @"Opening TCP socket and protocol handshake...";
    } else if (self.connectingSpinner.isAnimating) {
        [self.connectingSpinner stopAnimating];
    }

    if (showError) {
        BOOL isTLSMismatch = self.lastErrorWasTLSMismatch ||
                             (self.sessionManager.lastErrorCode == K93DeskErrorTLSMismatch);
        K93DeskHostProfile lastProf;
        memset(&lastProf, 0, sizeof(lastProf));
        BOOL gotLast = [self.sessionManager getLastAttemptedProfile:&lastProf];
        BOOL canDisableTLS = isTLSMismatch && ((gotLast && lastProf.tls_enabled) ||
                                               (!gotLast && self.lastErrorWasTLSMismatch));

        self.showingTLSMismatchBanner = canDisableTLS;
        self.errorTLSBannerView.hidden = !canDisableTLS;
        self.errorDisableTLSButton.hidden = !canDisableTLS;

        if (canDisableTLS) {
            self.errorBadge.text = @"TLS MISMATCH";
            self.errorBadge.level = K93SemanticLevelWarning;
            if (gotLast && lastProf.protocol == K93_DESK_PROTO_BEAM) {
                self.errorTLSBannerLabel.text = @"Host appears to be running plaintext open-LAN K93Beam without TLS. Turn TLS OFF and reconnect?";
            } else if (gotLast && lastProf.protocol == K93_DESK_PROTO_VNC) {
                self.errorTLSBannerLabel.text = @"VNC host rejected TLS (likely plaintext LAN / macOS ARD). Turn TLS OFF and reconnect?";
            } else {
                self.errorTLSBannerLabel.text = @"Server rejected TLS handshake because it expects plaintext LAN. Disable TLS and retry?";
            }
            self.errorDisableTLSButton.enabled = YES;
            self.errorDisableTLSButton.alpha = 1.0f;
        } else {
            self.errorBadge.text = @"CONNECTION FAILED";
            self.errorBadge.level = K93SemanticLevelDanger;
        }
        [self.errorBadge applyTheme:self.theme];

        if (gotLast) {
            const char *effAddr = k93_desk_effective_host_address(&lastProf);
            uint16_t effPort = k93_desk_effective_host_port(&lastProf);
            NSString *addr = (effAddr && effAddr[0] != '\0') ? [NSString stringWithUTF8String:effAddr] : @"host";
            NSString *name = (lastProf.name[0] != '\0') ? [NSString stringWithUTF8String:lastProf.name] : addr;
            self.errorTitleLabel.text = [NSString stringWithFormat:@"%@ (%@:%u)",
                                         name, addr, (unsigned)effPort];
            self.errorRetryButton.enabled = YES;
            self.errorRetryButton.alpha = 1.0f;
            self.errorEditHostButton.enabled = (lastProf.id[0] != '\0');
            self.errorEditHostButton.alpha = self.errorEditHostButton.enabled ? 1.0f : 0.45f;
            k93_desk_canvas_secure_zero(&lastProf, sizeof(lastProf));
        } else {
            self.errorTitleLabel.text = @"Connection Failed";
            self.errorRetryButton.enabled = NO;
            self.errorRetryButton.alpha = 0.45f;
            self.errorEditHostButton.enabled = NO;
            self.errorEditHostButton.alpha = 0.45f;
        }

        NSString *reasonText = (lastErr.length > 0)
            ? lastErr
            : (self.lastTLSMismatchError.localizedDescription.length > 0
               ? self.lastTLSMismatchError.localizedDescription
               : @"Unable to establish remote desktop connection.");
        self.errorReasonLabel.text = reasonText;

        NSArray<NSString *> *logs = self.sessionManager.recentConnectionLog;
        if (logs.count > 0) {
            NSUInteger startIdx = (logs.count > 4) ? (logs.count - 4) : 0;
            NSArray<NSString *> *tail = [logs subarrayWithRange:NSMakeRange(startIdx, logs.count - startIdx)];
            self.errorLogLabel.text = [tail componentsJoinedByString:@"\n"];
            self.errorLogContainer.hidden = NO;
        } else {
            self.errorLogLabel.text = @"";
            self.errorLogContainer.hidden = YES;
        }
    } else {
        self.showingTLSMismatchBanner = NO;
        self.errorTLSBannerView.hidden = YES;
        self.errorDisableTLSButton.hidden = YES;
    }

    [self.touchModeButton setTitle:(self.trackpadMode ? @"Trackpad" : @"Direct") forState:UIControlStateNormal];
    [self updateStill444ToolbarBadge];
    [self.kioskButton setTitle:(self.kioskFullscreen ? @"Exit Kiosk" : @"Kiosk") forState:UIControlStateNormal];
    [self.disconnectButton setTitle:(isConnecting ? @"Cancel" : @"End") forState:UIControlStateNormal];
    BOOL canEnd = showStage || isConnecting;
    self.disconnectButton.enabled = canEnd;
    self.disconnectButton.alpha = canEnd ? 1.0f : 0.45f;

    [self.view setNeedsLayout];
}

- (void)applyTLSBannerColorsForTheme:(K93Theme *)theme {
    if (!theme || !self.errorTLSBannerView) return;
    if (theme.isEInk) {
        self.errorTLSBannerView.backgroundColor = [UIColor whiteColor];
        self.errorTLSBannerView.layer.borderWidth = 1.5f;
        self.errorTLSBannerView.layer.borderColor = [UIColor blackColor].CGColor;
        self.errorTLSBannerLabel.textColor = [UIColor blackColor];
    } else if (theme.isDark) {
        self.errorTLSBannerView.backgroundColor = [theme.warningColor colorWithAlphaComponent:0.16f];
        self.errorTLSBannerView.layer.borderWidth = 1.0f;
        self.errorTLSBannerView.layer.borderColor = [theme.warningColor colorWithAlphaComponent:0.55f].CGColor;
        self.errorTLSBannerLabel.textColor = theme.primaryOnGlassColor;
    } else {
        self.errorTLSBannerView.backgroundColor = [theme.warningColor colorWithAlphaComponent:0.12f];
        self.errorTLSBannerView.layer.borderWidth = 1.0f;
        self.errorTLSBannerView.layer.borderColor = [theme.warningColor colorWithAlphaComponent:0.45f].CGColor;
        self.errorTLSBannerLabel.textColor = theme.primaryOnGlassColor;
    }
    if (self.errorDisableTLSButton) {
        UIImage *pill = [K93GlassAssetFactory pillImageForTheme:theme];
        [self.errorDisableTLSButton setBackgroundImage:pill forState:UIControlStateNormal];
        [self.errorDisableTLSButton setTitleColor:theme.accentOnGlassColor forState:UIControlStateNormal];
        UIImage *ic = [K93GlassAssetFactory vectorIconNamed:@"refresh" size:13.0f color:theme.accentOnGlassColor];
        if (ic) {
            [self.errorDisableTLSButton setImage:ic forState:UIControlStateNormal];
        }
    }
}

- (void)applyTheme:(K93Theme *)theme {
    if (!theme) return;
    self.theme = theme;
    if (!self.isViewLoaded || !self.standbyCard) return;
    [self.accessoryBar applyTheme:theme];

    UIImage *sheetImg = [K93GlassAssetFactory sheetCardImageForTheme:theme];
    self.standbyBgView.image = sheetImg;
    self.standbyTitleLabel.textColor = theme.primaryOnGlassColor;
    self.standbyDetailLabel.textColor = theme.secondaryOnGlassColor;

    self.connectingBgView.image = sheetImg;
    [self.connectingBadge applyTheme:theme];
    self.connectingSpinner.activityIndicatorViewStyle = theme.isDark
        ? UIActivityIndicatorViewStyleWhiteLarge
        : UIActivityIndicatorViewStyleGray;
    self.connectingTitleLabel.textColor = theme.primaryOnGlassColor;
    self.connectingStageLabel.textColor = theme.secondaryOnGlassColor;

    self.errorBgView.image = sheetImg;
    [self.errorBadge applyTheme:theme];
    self.errorTitleLabel.textColor = theme.primaryOnGlassColor;
    self.errorReasonLabel.textColor = theme.destructiveOnGlassColor;
    [self applyTLSBannerColorsForTheme:theme];
    self.errorLogContainer.backgroundColor = theme.codeBackgroundColor;
    self.errorLogContainer.layer.borderColor = theme.hairlineColor.CGColor;
    self.errorLogLabel.textColor = theme.codeTextColor;

    self.hudBgView.image = [K93GlassAssetFactory capsulePillImageForTheme:theme];
    self.hudLabel.textColor = theme.primaryOnGlassColor;
    [self.hudModeBadge applyTheme:theme];

    self.toolbarBgView.image = [K93GlassAssetFactory capsulePillImageForTheme:theme];
    UIImage *pill = [K93GlassAssetFactory pillImageForTheme:theme];
    UIButton *normalBtns[12] = {
        self.openHostsButton, self.testPatternButton,
        self.errorRetryButton, self.errorEditHostButton, self.errorBackHostsButton,
        self.collapseButton, self.still444Button, self.touchModeButton,
        self.keyboardButton, self.kioskButton, self.idrResetButton, self.hudToggleButton
    };
    NSString *normalIcons[12] = {
        @"server", @"grid",
        @"refresh", @"sliders", @"server",
        @"sliders", @"code", @"spark",
        @"keyboard", @"fullscreen", @"refresh", @"info"
    };
    for (size_t i = 0u; i < 12u; i++) {
        UIButton *b = normalBtns[i];
        if (!b) continue;
        [b setBackgroundImage:pill forState:UIControlStateNormal];
        [b setTitleColor:theme.primaryOnGlassColor forState:UIControlStateNormal];
        [b setImage:[K93GlassAssetFactory vectorIconNamed:normalIcons[i] size:13.0f color:theme.accentOnGlassColor]
           forState:UIControlStateNormal];
    }
    [self.disconnectButton setBackgroundImage:pill forState:UIControlStateNormal];
    [self.disconnectButton setTitleColor:theme.destructiveOnGlassColor forState:UIControlStateNormal];
    [self.disconnectButton setImage:[K93GlassAssetFactory vectorIconNamed:@"stop" size:13.0f color:theme.destructiveOnGlassColor]
                           forState:UIControlStateNormal];

    [self.connectingCancelButton setBackgroundImage:pill forState:UIControlStateNormal];
    [self.connectingCancelButton setTitleColor:theme.destructiveOnGlassColor forState:UIControlStateNormal];
    [self.connectingCancelButton setImage:[K93GlassAssetFactory vectorIconNamed:@"close" size:13.0f color:theme.destructiveOnGlassColor]
                                 forState:UIControlStateNormal];

    [self updateStill444ToolbarBadge];
    [self refreshStatsHUD];
}

- (BOOL)isEffective444Active {
    if (self.sessionManager.isStreaming) {
        return self.sessionManager.isStill444Active || _latestStats.is_still_444;
    }
    if (self.syntheticPatternActive) {
        return YES;
    }
    return self.showingGLES444Surface;
}

- (void)updateStill444ToolbarBadge {
    if (!self.still444Button) return;
    BOOL is444 = [self isEffective444Active];
    if (is444) {
        [self.still444Button setTitle:@"4:4:4" forState:UIControlStateNormal];
        [self.still444Button setTitleColor:self.theme.successColor forState:UIControlStateNormal];
        UIImage *ic = [K93GlassAssetFactory vectorIconNamed:@"code" size:13.0f color:self.theme.successColor];
        if (ic) {
            [self.still444Button setImage:ic forState:UIControlStateNormal];
        }
    } else {
        [self.still444Button setTitle:@"FAST" forState:UIControlStateNormal];
        [self.still444Button setTitleColor:self.theme.accentOnGlassColor forState:UIControlStateNormal];
        UIImage *ic = [K93GlassAssetFactory vectorIconNamed:@"spark" size:13.0f color:self.theme.accentOnGlassColor];
        if (ic) {
            [self.still444Button setImage:ic forState:UIControlStateNormal];
        }
    }
}

- (UIColor *)hudColorForRSSMB:(double)rssMB {
    if (rssMB < 30.0) {
        return self.theme.successColor;
    } else if (rssMB <= 45.0) {
        return self.theme.warningColor;
    }
    return self.theme.dangerColor;
}

- (void)setHUDPrefix:(NSString *)prefix rssMB:(double)rssMB {
    UIFont *baseFont = [UIFont fontWithName:@"Menlo" size:11.5f] ?: [UIFont systemFontOfSize:11.5f];
    UIFont *rssFont = [UIFont fontWithName:@"Menlo-Bold" size:11.5f] ?: [UIFont boldSystemFontOfSize:11.5f];
    UIColor *rssColor = [self hudColorForRSSMB:rssMB];

    NSString *rssStr = [NSString stringWithFormat:@"%.1f MB RSS", rssMB];
    NSMutableAttributedString *attr = [[NSMutableAttributedString alloc] init];
    if (prefix.length > 0) {
        [attr appendAttributedString:[[NSAttributedString alloc] initWithString:prefix
                                                                     attributes:@{
            NSFontAttributeName: baseFont,
            NSForegroundColorAttributeName: self.theme.primaryOnGlassColor
        }]];
    }
    [attr appendAttributedString:[[NSAttributedString alloc] initWithString:rssStr
                                                                 attributes:@{
        NSFontAttributeName: rssFont,
        NSForegroundColorAttributeName: rssColor
    }]];
    self.hudLabel.attributedText = attr;
}

- (void)refreshStatsHUD {
    K93DeskSessionStats st = [self.sessionManager currentStats];
    _latestStats = st;

    K93MemoryCoordinator *mc = [K93MemoryCoordinator sharedCoordinator];
    double rssMB = (double)[mc currentRSSBytes] / (1024.0 * 1024.0);

    if (self.sessionManager.isStreaming) {
        NSString *protoName = [NSString stringWithUTF8String:k93_desk_protocol_name(st.protocol)];
        BOOL is444 = self.sessionManager.isStill444Active || st.is_still_444;
        NSString *modeTag = is444 ? @"4:4:4" : (st.using_h264 ? @"H.264" : @"FAST");
        self.hudModeBadge.text = [NSString stringWithFormat:@"%@ %@", protoName, modeTag];
        self.hudModeBadge.level = K93SemanticLevelSuccess;
        double mbps = (double)st.bitrate_kbps / 1000.0;
        NSString *rttStr = (st.rtt_ms > 0.0f && st.rtt_ms < 10.0f)
            ? [NSString stringWithFormat:@"%.1f ms", st.rtt_ms]
            : [NSString stringWithFormat:@"%.0f ms", st.rtt_ms];
        NSString *prefix = [NSString stringWithFormat:@"%.0f fps | %.1f Mbps | %@ | ",
                            st.fps, mbps, rttStr];
        [self setHUDPrefix:prefix rssMB:rssMB];
    } else if (self.sessionManager.isConnecting) {
        NSString *protoName = [NSString stringWithUTF8String:k93_desk_protocol_name(self.sessionManager.activeProtocol)];
        self.hudModeBadge.text = [NSString stringWithFormat:@"%@ CONNECTING", protoName];
        self.hudModeBadge.level = K93SemanticLevelInfo;
        [self setHUDPrefix:@"Handshaking... | " rssMB:rssMB];
    } else if (self.syntheticPatternActive) {
        self.hudModeBadge.text = @"LOCAL TEST 4:4:4";
        self.hudModeBadge.level = K93SemanticLevelInfo;
        [self setHUDPrefix:@"Local GPU Pattern | 1024x768 1:1 | " rssMB:rssMB];
    } else if (self.sessionManager.connectionState == K93_DESK_STATE_ERROR ||
               self.sessionManager.lastErrorMessage.length > 0) {
        self.hudModeBadge.text = @"ERROR";
        self.hudModeBadge.level = K93SemanticLevelDanger;
        [self setHUDPrefix:@"Disconnected | " rssMB:rssMB];
    } else {
        self.hudModeBadge.text = @"STANDBY";
        self.hudModeBadge.level = K93SemanticLevelNeutral;
        [self setHUDPrefix:@"0 fps | 0.0 Mbps | 0 ms | " rssMB:rssMB];
    }
    [self.hudModeBadge applyTheme:self.theme];
    [self updateStill444ToolbarBadge];
    [self.view setNeedsLayout];
}

#pragma mark - Coordinate Mapping & Multi-Touch Gestures

- (CGRect)currentRenderedContentRectInStage {
    CGRect stageBounds = self.stageView.bounds;
    CGFloat vw = CGRectGetWidth(stageBounds);
    CGFloat vh = CGRectGetHeight(stageBounds);
    if (vw < 1.0f || vh < 1.0f) {
        return stageBounds;
    }

    if (self.showingGLES444Surface &&
        self.framebufferView != nil &&
        self.framebufferView.renderer.framebufferWidth > 0 &&
        self.framebufferView.renderer.framebufferHeight > 0) {
        CGRect glRect = [self.framebufferView renderedContentRect];
        if (CGRectGetWidth(glRect) >= 1.0f && CGRectGetHeight(glRect) >= 1.0f) {
            return [self.stageView convertRect:glRect fromView:self.framebufferView];
        }
    }

    /* Exact aspect-fit + zoom + pan calculation matching AVLayerVideoGravityResizeAspect & GLES renderer */
    CGFloat dw = (CGFloat)(self.remoteWidth ? self.remoteWidth : K93_DESK_DEFAULT_WIDTH);
    CGFloat dh = (CGFloat)(self.remoteHeight ? self.remoteHeight : K93_DESK_DEFAULT_HEIGHT);
    CGFloat vpAspect = vw / vh;
    CGFloat fbAspect = dw / dh;
    CGFloat sx = 1.0f;
    CGFloat sy = 1.0f;
    if (fbAspect > vpAspect) {
        sy = vpAspect / fbAspect;
    } else {
        sx = fbAspect / vpAspect;
    }
    CGFloat z = MAX(1.0f, self.currentZoomScale);
    sx *= z;
    sy *= z;

    CGFloat cw = sx * vw;
    CGFloat ch = sy * vh;
    CGFloat cx = CGRectGetMidX(stageBounds) + self.currentPanOffset.x * vw * 0.5f;
    CGFloat cy = CGRectGetMidY(stageBounds) - self.currentPanOffset.y * vh * 0.5f;
    return CGRectMake(cx - cw * 0.5f, cy - ch * 0.5f, cw, ch);
}

- (CGPoint)desktopPointFromViewPoint:(CGPoint)pt {
    CGRect contentRect = [self currentRenderedContentRectInStage];
    CGFloat cw = MAX(1.0f, CGRectGetWidth(contentRect));
    CGFloat ch = MAX(1.0f, CGRectGetHeight(contentRect));
    CGFloat u = (pt.x - CGRectGetMinX(contentRect)) / cw;
    CGFloat v = (pt.y - CGRectGetMinY(contentRect)) / ch;
    if (u < 0.0f) u = 0.0f;
    if (u > 1.0f) u = 1.0f;
    if (v < 0.0f) v = 0.0f;
    if (v > 1.0f) v = 1.0f;
    uint16_t dw = self.remoteWidth ? self.remoteWidth : K93_DESK_DEFAULT_WIDTH;
    uint16_t dh = self.remoteHeight ? self.remoteHeight : K93_DESK_DEFAULT_HEIGHT;
    CGFloat maxX = (dw > 1u) ? (CGFloat)(dw - 1u) : 0.0f;
    CGFloat maxY = (dh > 1u) ? (CGFloat)(dh - 1u) : 0.0f;
    CGFloat dx = floorf((float)(u * (CGFloat)dw));
    CGFloat dy = floorf((float)(v * (CGFloat)dh));
    if (dx < 0.0f) dx = 0.0f;
    if (dx > maxX) dx = maxX;
    if (dy < 0.0f) dy = 0.0f;
    if (dy > maxY) dy = maxY;
    return CGPointMake(dx, dy);
}

- (CGPoint)viewPointFromDesktopPoint:(CGPoint)dpt {
    CGRect contentRect = [self currentRenderedContentRectInStage];
    uint16_t dw = self.remoteWidth ? self.remoteWidth : K93_DESK_DEFAULT_WIDTH;
    uint16_t dh = self.remoteHeight ? self.remoteHeight : K93_DESK_DEFAULT_HEIGHT;
    CGFloat u = (dw > 0u) ? (dpt.x / (CGFloat)dw) : 0.0f;
    CGFloat v = (dh > 0u) ? (dpt.y / (CGFloat)dh) : 0.0f;
    if (u < 0.0f) u = 0.0f;
    if (u > 1.0f) u = 1.0f;
    if (v < 0.0f) v = 0.0f;
    if (v > 1.0f) v = 1.0f;
    return CGPointMake(CGRectGetMinX(contentRect) + u * CGRectGetWidth(contentRect),
                       CGRectGetMinY(contentRect) + v * CGRectGetHeight(contentRect));
}

- (void)sendPointerMoveAbs:(CGPoint)dpt buttonMask:(uint8_t)mask {
    K93DeskInputEvent ev;
    memset(&ev, 0, sizeof(ev));
    ev.kind = K93_DESK_INPUT_POINTER_ABS;
    ev.x = (int32_t)dpt.x;
    ev.y = (int32_t)dpt.y;
    ev.desktop_width = self.remoteWidth ? self.remoteWidth : K93_DESK_DEFAULT_WIDTH;
    ev.desktop_height = self.remoteHeight ? self.remoteHeight : K93_DESK_DEFAULT_HEIGHT;
    ev.button_mask = mask;
    [self.sessionManager sendInputEvent:&ev];
}

- (void)sendPointerButton:(K93DeskMouseButton)btn atDesktopPoint:(CGPoint)dpt pressed:(BOOL)pressed {
    K93DeskInputEvent ev;
    memset(&ev, 0, sizeof(ev));
    ev.kind = K93_DESK_INPUT_POINTER_BUTTON;
    ev.x = (int32_t)dpt.x;
    ev.y = (int32_t)dpt.y;
    ev.desktop_width = self.remoteWidth ? self.remoteWidth : K93_DESK_DEFAULT_WIDTH;
    ev.desktop_height = self.remoteHeight ? self.remoteHeight : K93_DESK_DEFAULT_HEIGHT;
    ev.button_changed = (uint8_t)btn;
    ev.button_mask = pressed ? (uint8_t)btn : 0u;
    ev.pressed = pressed ? true : false;
    [self.sessionManager sendInputEvent:&ev];
}

- (void)handleSingleTap:(UITapGestureRecognizer *)gr {
    if (!self.sessionManager.isStreaming) return;
    CGPoint dpt = self.trackpadMode ? self.virtualCursor : [self desktopPointFromViewPoint:[gr locationInView:self.stageView]];
    [self sendPointerMoveAbs:dpt buttonMask:0u];
    [self sendPointerButton:K93_DESK_BTN_LEFT atDesktopPoint:dpt pressed:YES];
    [self sendPointerButton:K93_DESK_BTN_LEFT atDesktopPoint:dpt pressed:NO];
}

- (void)handleDoubleTap:(UITapGestureRecognizer *)gr {
    if (!self.sessionManager.isStreaming) return;
    CGPoint dpt = self.trackpadMode ? self.virtualCursor : [self desktopPointFromViewPoint:[gr locationInView:self.stageView]];
    [self sendPointerMoveAbs:dpt buttonMask:0u];
    for (int i = 0; i < 2; i++) {
        [self sendPointerButton:K93_DESK_BTN_LEFT atDesktopPoint:dpt pressed:YES];
        [self sendPointerButton:K93_DESK_BTN_LEFT atDesktopPoint:dpt pressed:NO];
    }
}

- (void)handleTwoFingerTap:(UITapGestureRecognizer *)gr {
    if (!self.sessionManager.isStreaming) return;
    CGPoint dpt = self.trackpadMode ? self.virtualCursor : [self desktopPointFromViewPoint:[gr locationInView:self.stageView]];
    [self sendPointerMoveAbs:dpt buttonMask:0u];
    [self sendPointerButton:K93_DESK_BTN_RIGHT atDesktopPoint:dpt pressed:YES];
    [self sendPointerButton:K93_DESK_BTN_RIGHT atDesktopPoint:dpt pressed:NO];
}

- (void)handleLongPress:(UILongPressGestureRecognizer *)gr {
    if (!self.sessionManager.isStreaming) return;
    if (gr.state != UIGestureRecognizerStateBegan) return;
    CGPoint dpt = self.trackpadMode ? self.virtualCursor : [self desktopPointFromViewPoint:[gr locationInView:self.stageView]];
    [self sendPointerMoveAbs:dpt buttonMask:0u];
    [self sendPointerButton:K93_DESK_BTN_RIGHT atDesktopPoint:dpt pressed:YES];
    [self sendPointerButton:K93_DESK_BTN_RIGHT atDesktopPoint:dpt pressed:NO];
}

- (void)handleOneFingerPan:(UIPanGestureRecognizer *)gr {
    CGPoint delta = [gr translationInView:self.stageView];
    [gr setTranslation:CGPointZero inView:self.stageView];

    if (self.trackpadMode) {
        if (!self.sessionManager.isStreaming) return;
        CGFloat accel = 1.35f;
        int32_t dx = (int32_t)lrintf((float)(delta.x * accel));
        int32_t dy = (int32_t)lrintf((float)(delta.y * accel));
        uint16_t dw = self.remoteWidth ? self.remoteWidth : K93_DESK_DEFAULT_WIDTH;
        uint16_t dh = self.remoteHeight ? self.remoteHeight : K93_DESK_DEFAULT_HEIGHT;
        CGFloat nx = self.virtualCursor.x + (CGFloat)dx;
        CGFloat ny = self.virtualCursor.y + (CGFloat)dy;
        if (nx < 0.0f) nx = 0.0f;
        if (nx > (CGFloat)(dw - 1u)) nx = (CGFloat)(dw - 1u);
        if (ny < 0.0f) ny = 0.0f;
        if (ny > (CGFloat)(dh - 1u)) ny = (CGFloat)(dh - 1u);
        self.virtualCursor = CGPointMake(nx, ny);
        self.trackpadCursorView.center = [self viewPointFromDesktopPoint:self.virtualCursor];

        K93DeskInputEvent ev;
        memset(&ev, 0, sizeof(ev));
        ev.kind = K93_DESK_INPUT_POINTER_REL;
        ev.x = (int32_t)nx;
        ev.y = (int32_t)ny;
        ev.dx = dx;
        ev.dy = dy;
        ev.desktop_width = dw;
        ev.desktop_height = dh;
        [self.sessionManager sendInputEvent:&ev];
        return;
    }

    if (self.currentZoomScale > 1.02f) {
        CGFloat vw = MAX(1.0f, CGRectGetWidth(self.stageView.bounds));
        CGFloat vh = MAX(1.0f, CGRectGetHeight(self.stageView.bounds));
        CGFloat px = self.currentPanOffset.x + (delta.x / vw) * 2.0f;
        CGFloat py = self.currentPanOffset.y - (delta.y / vh) * 2.0f;
        CGFloat maxOff = self.currentZoomScale - 1.0f;
        if (px > maxOff) px = maxOff;
        if (px < -maxOff) px = -maxOff;
        if (py > maxOff) py = maxOff;
        if (py < -maxOff) py = -maxOff;
        self.currentPanOffset = CGPointMake(px, py);
        [self applyVideoAndGLESTransform];
        return;
    }

    if (!self.sessionManager.isStreaming) return;
    CGPoint dpt = [self desktopPointFromViewPoint:[gr locationInView:self.stageView]];
    if (gr.state == UIGestureRecognizerStateBegan) {
        [self sendPointerMoveAbs:dpt buttonMask:K93_DESK_BTN_LEFT];
        [self sendPointerButton:K93_DESK_BTN_LEFT atDesktopPoint:dpt pressed:YES];
    } else if (gr.state == UIGestureRecognizerStateChanged) {
        [self sendPointerMoveAbs:dpt buttonMask:K93_DESK_BTN_LEFT];
    } else {
        [self sendPointerButton:K93_DESK_BTN_LEFT atDesktopPoint:dpt pressed:NO];
    }
}

- (void)handleTwoFingerScroll:(UIPanGestureRecognizer *)gr {
    if (!self.sessionManager.isStreaming) return;
    CGPoint delta = [gr translationInView:self.stageView];
    [gr setTranslation:CGPointZero inView:self.stageView];
    long rwy = lrintf((float)(delta.y * 0.25f));
    long rwx = lrintf((float)(delta.x * 0.25f));
    if (rwy > 32767L) rwy = 32767L;
    if (rwy < -32768L) rwy = -32768L;
    if (rwx > 32767L) rwx = 32767L;
    if (rwx < -32768L) rwx = -32768L;
    int16_t wy = (int16_t)rwy;
    int16_t wx = (int16_t)rwx;
    if (wx == 0 && wy == 0) return;

    CGPoint dpt = self.trackpadMode
        ? self.virtualCursor
        : [self desktopPointFromViewPoint:[gr locationInView:self.stageView]];

    K93DeskInputEvent ev;
    memset(&ev, 0, sizeof(ev));
    ev.kind = K93_DESK_INPUT_POINTER_WHEEL;
    ev.x = (int32_t)dpt.x;
    ev.y = (int32_t)dpt.y;
    ev.desktop_width = self.remoteWidth ? self.remoteWidth : K93_DESK_DEFAULT_WIDTH;
    ev.desktop_height = self.remoteHeight ? self.remoteHeight : K93_DESK_DEFAULT_HEIGHT;
    ev.wheel_x = wx;
    ev.wheel_y = wy;
    [self.sessionManager sendInputEvent:&ev];
}

- (void)handlePinch:(UIPinchGestureRecognizer *)gr {
    if (gr.state == UIGestureRecognizerStateBegan) {
        self.pinchStartScale = self.currentZoomScale;
    } else if (gr.state == UIGestureRecognizerStateChanged) {
        CGFloat z = self.pinchStartScale * gr.scale;
        if (z < 1.0f) z = 1.0f;
        if (z > 3.0f) z = 3.0f;
        self.currentZoomScale = z;
        if (z <= 1.01f) {
            self.currentPanOffset = CGPointZero;
        }
        [self applyVideoAndGLESTransform];
    }
}

- (void)resetZoomAndPan {
    self.currentZoomScale = 1.0f;
    self.currentPanOffset = CGPointZero;
    [self.framebufferView.renderer resetTransform];
    [self applyVideoAndGLESTransform];
}

#pragma mark - Keyboard Event Dispatch

- (void)sendKeyTapScancode:(uint16_t)scancode
                  extended:(bool)extended
                    keysym:(uint32_t)keysym
                    vkCode:(uint16_t)vkCode
                 modifiers:(uint8_t)modifiers {
    K93DeskInputEvent ev;
    memset(&ev, 0, sizeof(ev));
    ev.kind = K93_DESK_INPUT_KEY;
    ev.scancode = scancode;
    ev.key_extended = extended;
    ev.keysym = keysym;
    ev.vk_code = vkCode;
    ev.modifiers = modifiers;
    ev.pressed = true;
    [self.sessionManager sendInputEvent:&ev];
    ev.pressed = false;
    [self.sessionManager sendInputEvent:&ev];
}

- (void)sendSpecialKeyTap:(K93SpecialKey)key modifiers:(uint8_t)modifiers {
    uint16_t sc = 0u, vk = 0u;
    bool ext = false;
    uint32_t ks = 0u;
    k93_desk_map_special_key(key, &sc, &ext, &ks, &vk);
    [self sendKeyTapScancode:sc extended:ext keysym:ks vkCode:vk modifiers:modifiers];
}

- (void)sendSpecialCombo:(K93DeskSpecialCombo)combo {
    K93DeskInputEvent ev;
    memset(&ev, 0, sizeof(ev));
    ev.kind = K93_DESK_INPUT_SPECIAL_COMBO;
    ev.combo = combo;
    ev.pressed = true;
    [self.sessionManager sendInputEvent:&ev];
}

- (void)sendUTF8Text:(NSString *)text modifiers:(uint8_t)modifiers {
    if (text.length == 0) return;
    const char *utf8 = text.UTF8String;
    if (!utf8 || utf8[0] == '\0') return;
    size_t len = strlen(utf8);
    if (len >= K93_DESK_MAX_UTF8_TEXT) {
        len = K93_DESK_MAX_UTF8_TEXT - 1u;
    }

    if (modifiers != K93_DESK_MOD_NONE && len == 1u) {
        uint8_t ch = (uint8_t)utf8[0];
        uint16_t vk = (ch >= 'a' && ch <= 'z') ? (uint16_t)(ch - 'a' + 0x41u) : (uint16_t)ch;
        [self sendKeyTapScancode:0u extended:false keysym:(uint32_t)ch vkCode:vk modifiers:modifiers];
        return;
    }

    K93DeskInputEvent ev;
    memset(&ev, 0, sizeof(ev));
    ev.kind = K93_DESK_INPUT_TEXT_UTF8;
    ev.modifiers = modifiers;
    memcpy(ev.utf8_text, utf8, len);
    ev.utf8_text[len] = '\0';
    ev.utf8_len = (uint8_t)len;
    ev.pressed = true;
    [self.sessionManager sendInputEvent:&ev];
}

- (BOOL)textField:(UITextField *)textField
shouldChangeCharactersInRange:(NSRange)range
replacementString:(NSString *)string {
    (void)textField;
    K93KeyModifierFlags barMods = [self.accessoryBar consumeActiveModifiers];
    uint8_t mods = k93_desk_mods_from_bar(barMods, self.superModifierSticky);
    self.superModifierSticky = NO;

    if (string.length == 0 && range.length > 0) {
        [self sendSpecialKeyTap:K93SpecialKeyBackspace modifiers:mods];
    } else if ([string isEqualToString:@"\n"]) {
        [self sendSpecialKeyTap:K93SpecialKeyEnter modifiers:mods];
    } else if (string.length > 0) {
        [self sendUTF8Text:string modifiers:mods];
    }
    self.hiddenTextField.text = @" ";
    return NO;
}

- (BOOL)textFieldShouldReturn:(UITextField *)textField {
    (void)textField;
    K93KeyModifierFlags barMods = [self.accessoryBar consumeActiveModifiers];
    uint8_t mods = k93_desk_mods_from_bar(barMods, self.superModifierSticky);
    self.superModifierSticky = NO;
    [self sendSpecialKeyTap:K93SpecialKeyEnter modifiers:mods];
    return NO;
}

- (void)textFieldDidEndEditing:(UITextField *)textField {
    if (textField == self.hiddenTextField) {
        self.keyboardOverlapHeight = 0.0f;
        if (self.virtualKeyboardVisible) {
            [self setVirtualKeyboardVisible:NO animated:NO];
        } else if (self.isViewLoaded) {
            self.accessoryBar.hidden = YES;
            self.accessoryBar.alpha = 0.0f;
            self.accessoryBar.userInteractionEnabled = NO;
            [self.view setNeedsLayout];
        }
    }
}

- (void)setVirtualKeyboardVisible:(BOOL)virtualKeyboardVisible {
    _virtualKeyboardVisible = virtualKeyboardVisible;
    if (self.isViewLoaded) {
        self.accessoryBar.hidden = !virtualKeyboardVisible;
        self.accessoryBar.alpha = virtualKeyboardVisible ? 1.0f : 0.0f;
        self.accessoryBar.userInteractionEnabled = virtualKeyboardVisible;
        if (!virtualKeyboardVisible) {
            self.keyboardOverlapHeight = 0.0f;
        }
        [self.view setNeedsLayout];
    }
}

- (void)setVirtualKeyboardVisible:(BOOL)visible animated:(BOOL)animated {
    (void)animated;
    self.virtualKeyboardVisible = visible;
    if (visible) {
        [self.hiddenTextField becomeFirstResponder];
    } else {
        if ([self.hiddenTextField isFirstResponder]) {
            [self.hiddenTextField resignFirstResponder];
        }
        self.keyboardOverlapHeight = 0.0f;
        self.accessoryBar.hidden = YES;
        self.accessoryBar.alpha = 0.0f;
        self.accessoryBar.userInteractionEnabled = NO;
        if (self.view.window && !self.authPromptPresented) {
            [self becomeFirstResponder];
        }
    }
    if (self.isViewLoaded) {
        [self.view setNeedsLayout];
        [self.view layoutIfNeeded];
    }
}

#pragma mark - Toolbar Actions

- (void)handleCollapseTapped {
    self.toolbarCollapsed = !self.toolbarCollapsed;
    [self.collapseButton setTitle:(self.toolbarCollapsed ? @"Tools" : @"Hide") forState:UIControlStateNormal];
    [self.view setNeedsLayout];
}

- (void)handleStill444ToggleTapped {
    if (self.sessionManager.isStreaming) {
        BOOL target = ![self isEffective444Active];
        NSError *err = nil;
        BOOL ok = [self.sessionManager toggleStill444Mode:target error:&err];
        if (!ok) {
            if (self.onSessionStateMessage) {
                self.onSessionStateMessage(err.localizedDescription ?: @"4:4:4 toggle unavailable", @"warning");
            }
        } else {
            _latestStats.is_still_444 = target ? true : false;
            if (self.sessionManager.activeProtocol == K93_DESK_PROTO_VNC) {
                self.showingGLES444Surface = YES;
                if (self.onSessionStateMessage) {
                    self.onSessionStateMessage(target ? @"4:4:4 Lossless Mode Active" : @"FAST Motion Mode (RGB565/JPEG)",
                                               target ? @"code" : @"spark");
                }
            } else {
                self.showingGLES444Surface = target || self.sessionManager.isUsingVNCCompanion;
                if (self.onSessionStateMessage) {
                    self.onSessionStateMessage(target ? @"4:4:4 Crisp Mode Active" : @"FAST H.264 Motion Mode",
                                               target ? @"code" : @"spark");
                }
            }
        }
    } else if (self.syntheticPatternActive) {
        self.showingGLES444Surface = YES;
        [self.framebufferView renderNow];
    } else if (self.onSessionStateMessage) {
        self.onSessionStateMessage(@"Connect to a host first to toggle 4:4:4 / FAST mode", @"info");
    }
    [self updateVisualState];
    [self refreshStatsHUD];
}

- (void)handleTouchModeToggleTapped {
    self.trackpadMode = !self.trackpadMode;
    [self updateVisualState];
    if (self.onSessionStateMessage) {
        self.onSessionStateMessage(self.trackpadMode ? @"Trackpad Relative Mode" : @"Direct Touch Mode", @"spark");
    }
}

- (void)handleKeyboardToggleTapped {
    [self setVirtualKeyboardVisible:!self.virtualKeyboardVisible animated:YES];
}

- (void)handleKioskToggleTapped {
    self.kioskFullscreen = !self.kioskFullscreen;
    [K93KioskController sharedController].keepScreenAwake = self.kioskFullscreen;
    if (self.onRequestKioskFullscreen) {
        self.onRequestKioskFullscreen(self.kioskFullscreen);
    }
    [self updateVisualState];
}

- (void)handleIDRResetTapped {
    [self resetZoomAndPan];
    if (self.sessionManager.isStreaming) {
        [self.sessionManager requestKeyframe];
    }
    if (self.onSessionStateMessage) {
        self.onSessionStateMessage(@"Zoom 1.0x Reset + Keyframe Requested", @"refresh");
    }
}

- (void)handleHUDToggleTapped {
    self.statsHUDVisible = !self.statsHUDVisible;
    [self updateVisualState];
}

- (void)handleDisconnectTapped {
    BOOL wasConnecting = self.sessionManager.isConnecting;
    self.syntheticPatternActive = NO;
    self.showingGLES444Surface = NO;
    self.lastErrorWasTLSMismatch = NO;
    self.lastTLSMismatchError = nil;
    if (self.virtualKeyboardVisible) {
        [self setVirtualKeyboardVisible:NO animated:NO];
    }
    if (self.sessionManager.hasActiveSession) {
        [self.sessionManager disconnectActiveSession];
    }
    [self.h264Decoder flush];
    [self.audioEngine stopAll];
    [self resetZoomAndPan];
    [self updateVisualState];
    [self refreshStatsHUD];
    if (wasConnecting && self.onSessionStateMessage) {
        self.onSessionStateMessage(@"Connection cancelled", @"stop");
    }
}

- (void)handleCancelConnectingTapped {
    [self handleDisconnectTapped];
}

- (BOOL)disableTLSAndRetryLastHost:(NSError * _Nullable * _Nullable)outError {
    K93DeskHostProfile lastProf;
    memset(&lastProf, 0, sizeof(lastProf));
    BOOL gotProf = [self.sessionManager getLastAttemptedProfile:&lastProf] ||
                   [self.sessionManager getActiveProfile:&lastProf];
    if (!gotProf) {
        if (outError) {
            *outError = [NSError errorWithDomain:K93DeskErrorDomain
                                            code:K93DeskErrorInvalidProfile
                                        userInfo:@{ NSLocalizedDescriptionKey: @"No recent host profile to retry." }];
        }
        return NO;
    }

    lastProf.tls_enabled = false;

    if (lastProf.id[0] != '\0') {
        NSString *hostId = [NSString stringWithUTF8String:lastProf.id];
        if (hostId.length > 0) {
            if (self.onDisableTLSForHost) {
                self.onDisableTLSForHost(hostId);
            } else {
                [[NSNotificationCenter defaultCenter] postNotificationName:K93DeskHostDidRequestDisableTLSNotification
                                                                    object:self
                                                                  userInfo:@{ K93DeskHostIdUserInfoKey: hostId }];
            }
        }
    }

    self.lastErrorWasTLSMismatch = NO;
    self.lastTLSMismatchError = nil;
    self.syntheticPatternActive = NO;
    [self.sessionManager clearLastError];

    NSError *err = nil;
    BOOL ok = [self.sessionManager connectToHost:&lastProf error:&err];
    k93_desk_canvas_secure_zero(&lastProf, sizeof(lastProf));

    if (outError) {
        *outError = err;
    }

    if (ok) {
        if (self.onSessionStateMessage) {
            self.onSessionStateMessage(@"TLS disabled on profile; reconnecting...", @"network");
        }
    } else if (!outError) {
        if (k93_desk_canvas_error_needs_auth_prompt(err)) {
            [self presentInteractiveAuthPromptForError:err];
        } else if (err && self.isViewLoaded && self.view.window != nil) {
            [K93AlertSheetController presentNoticeFrom:self
                                                 title:@"Reconnect Failed"
                                               message:(err.localizedDescription ?: @"Unable to reconnect without TLS")
                                               okTitle:@"OK"
                                                 theme:self.theme
                                            completion:nil];
        }
    }

    [self updateVisualState];
    [self refreshStatsHUD];
    return ok;
}

- (void)handleDisableTLSAndRetryTapped {
    [self disableTLSAndRetryLastHost:nil];
}

- (void)handleRetryTapped {
    K93DeskHostProfile lastProf;
    if (![self.sessionManager getLastAttemptedProfile:&lastProf]) {
        if (self.onRequestOpenHostsTab) {
            self.onRequestOpenHostsTab();
        }
        return;
    }
    self.lastErrorWasTLSMismatch = NO;
    self.lastTLSMismatchError = nil;
    self.syntheticPatternActive = NO;
    [self.sessionManager clearLastError];
    NSError *err = nil;
    BOOL ok = [self.sessionManager connectToHost:&lastProf error:&err];
    k93_desk_canvas_secure_zero(&lastProf, sizeof(lastProf));
    if (!ok) {
        if (k93_desk_canvas_error_needs_auth_prompt(err)) {
            [self presentInteractiveAuthPromptForError:err];
        } else if (K93DeskErrorIsTLSMismatch(err)) {
            self.lastErrorWasTLSMismatch = YES;
            self.lastTLSMismatchError = err;
            [self presentTLSMismatchPromptForError:err];
        } else {
            [K93AlertSheetController presentNoticeFrom:self
                                                 title:@"Retry Failed"
                                               message:(err.localizedDescription ?: @"Unable to start remote session")
                                               okTitle:@"OK"
                                                 theme:self.theme
                                            completion:nil];
        }
    }
    [self updateVisualState];
    [self refreshStatsHUD];
}

- (void)handleEditFailedHostTapped {
    K93DeskHostProfile lastProf;
    NSString *hostId = nil;
    if ([self.sessionManager getLastAttemptedProfile:&lastProf]) {
        if (lastProf.id[0] != '\0') {
            hostId = [NSString stringWithUTF8String:lastProf.id];
        }
        k93_desk_canvas_secure_zero(&lastProf, sizeof(lastProf));
    }
    self.lastErrorWasTLSMismatch = NO;
    self.lastTLSMismatchError = nil;
    [self.sessionManager clearLastError];
    [self updateVisualState];
    [self refreshStatsHUD];
    if (self.onRequestEditHost) {
        self.onRequestEditHost(hostId);
    } else if (self.onRequestOpenHostsTab) {
        self.onRequestOpenHostsTab();
    }
}

- (void)handleBackToHostsTapped {
    self.lastErrorWasTLSMismatch = NO;
    self.lastTLSMismatchError = nil;
    [self.sessionManager clearLastError];
    [self updateVisualState];
    [self refreshStatsHUD];
    if (self.onRequestOpenHostsTab) {
        self.onRequestOpenHostsTab();
    }
}

- (void)handleOpenHostsTapped {
    if (self.onRequestOpenHostsTab) {
        self.onRequestOpenHostsTab();
    }
}

- (void)handleTestPatternTapped {
    [self renderSynthetic444TestPattern];
}

#pragma mark - Interactive Auth & Moonlight Pairing Prompts

- (void)presentInteractiveAuthPromptForError:(NSError *)error {
    if (!k93_desk_canvas_error_needs_auth_prompt(error)) {
        return;
    }
    if (![NSThread isMainThread]) {
        __weak typeof(self) weakSelf = self;
        dispatch_async(dispatch_get_main_queue(), ^{
            [weakSelf presentInteractiveAuthPromptForError:error];
        });
        return;
    }
    if (!self.isViewLoaded || self.view.window == nil) {
        return;
    }
    UIViewController *presenter = self.parentViewController ?: self;
    if (self.authPromptPresented || self.activeAuthPrompt != nil ||
        presenter.presentedViewController != nil) {
        return;
    }

    K93DeskHostProfile targetProf;
    memset(&targetProf, 0, sizeof(targetProf));
    BOOL gotProf = [self.sessionManager getActiveProfile:&targetProf] ||
                   [self.sessionManager getLastAttemptedProfile:&targetProf];
    if (!gotProf) {
        return;
    }

    if (self.virtualKeyboardVisible) {
        [self setVirtualKeyboardVisible:NO animated:NO];
    }

    NSString *hostName = (targetProf.name[0] != '\0')
        ? [NSString stringWithUTF8String:targetProf.name]
        : [NSString stringWithUTF8String:k93_desk_effective_host_address(&targetProf)];
    if (hostName.length == 0) {
        hostName = [NSString stringWithUTF8String:k93_desk_protocol_name(targetProf.protocol)];
    }

    __weak typeof(self) weakSelf = self;

    if (error.code == K93DeskErrorPairingRequired) {
        NSString *title = [NSString stringWithFormat:@"Pair %@", hostName];
        NSString *banner = (error.localizedDescription.length > 0)
            ? error.localizedDescription
            : @"Enter the 4-digit pairing PIN shown on your Moonlight / Sunshine host.";
        k93_desk_canvas_secure_zero(&targetProf, sizeof(targetProf));

        self.authPromptPresented = YES;
        K93CredentialsPromptSheet *sheet =
            [K93CredentialsPromptSheet presentFrom:presenter
                                             title:title
                                       errorBanner:banner
                                 showUsernameField:NO
                                   initialUsername:nil
                               passwordPlaceholder:@"4-Digit Pairing PIN"
                                showRememberToggle:NO
                                 rememberDefaultOn:NO
                                      confirmTitle:@"Pair"
                                             theme:self.theme
                                          onSubmit:^(NSString *username, NSString *pin, BOOL remember) {
            (void)username;
            (void)remember;
            K93DeskCanvasViewController *strongSelf = weakSelf;
            if (!strongSelf) return;
            strongSelf.authPromptPresented = NO;
            strongSelf.activeAuthPrompt = nil;

            NSString *trimmedPIN =
                [pin stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
            dispatch_async(dispatch_get_main_queue(), ^{
                K93DeskCanvasViewController *s2 = weakSelf;
                if (!s2) return;
                NSError *pinErr = nil;
                BOOL ok = [s2.sessionManager submitPairingPIN:trimmedPIN error:&pinErr];
                if (!ok) {
                    NSError *retryErr = [NSError errorWithDomain:K93DeskErrorDomain
                                                            code:K93DeskErrorPairingRequired
                                                        userInfo:@{
                        NSLocalizedDescriptionKey: (pinErr.localizedDescription ?: @"Pairing PIN must be 4 numeric digits.")
                    }];
                    [s2 presentInteractiveAuthPromptForError:retryErr];
                } else {
                    if (s2.onSessionStateMessage) {
                        s2.onSessionStateMessage(@"Pairing PIN submitted...", @"lock");
                    }
                    [s2 updateVisualState];
                    [s2 refreshStatsHUD];
                }
            });
        }
                                          onCancel:^{
            K93DeskCanvasViewController *strongSelf = weakSelf;
            if (!strongSelf) return;
            strongSelf.authPromptPresented = NO;
            strongSelf.activeAuthPrompt = nil;
            if (strongSelf.sessionManager.connectionState == K93_DESK_STATE_PAIRING) {
                [strongSelf.sessionManager disconnectActiveSession];
            }
            [strongSelf updateVisualState];
            [strongSelf refreshStatsHUD];
        }];
        sheet.passwordKeyboardType = UIKeyboardTypeNumberPad;
        sheet.securePasswordEntry = NO;
        self.activeAuthPrompt = sheet;
        return;
    }

    K93DeskHostProfile retryTemplate = targetProf;
    k93_desk_canvas_secure_zero(retryTemplate.credential_key, sizeof(retryTemplate.credential_key));
    k93_desk_canvas_secure_zero(&targetProf, sizeof(targetProf));

    NSString *hostId = (retryTemplate.id[0] != '\0') ? [NSString stringWithUTF8String:retryTemplate.id] : @"";
    NSString *title = [NSString stringWithFormat:@"Credentials for %@", hostName];
    NSString *banner = (error.localizedDescription.length > 0)
        ? error.localizedDescription
        : @"Authentication required. Enter credentials to retry.";

    BOOL showUser = (retryTemplate.protocol != K93_DESK_PROTO_BEAM &&
                     retryTemplate.protocol != K93_DESK_PROTO_MOONLIGHT);
    NSString *initialUser = showUser ? [NSString stringWithUTF8String:retryTemplate.username] : nil;
    NSString *userPlaceholder = @"Username";
    NSString *passPlaceholder = @"Password";

    if (retryTemplate.protocol == K93_DESK_PROTO_BEAM) {
        passPlaceholder = @"K93Beam Auth Token";
    } else if (retryTemplate.preset == K93_DESK_PRESET_MACOS_SCREEN_SHARING) {
        userPlaceholder = @"macOS Short Username";
        passPlaceholder = @"macOS Account Password";
    } else if (retryTemplate.protocol == K93_DESK_PROTO_RDP) {
        userPlaceholder = @"RDP Username";
        passPlaceholder = @"RDP Password";
    } else if (retryTemplate.protocol == K93_DESK_PROTO_RUSTDESK) {
        userPlaceholder = @"Peer ID / Username";
        passPlaceholder = @"RustDesk Session Password";
    } else if (retryTemplate.protocol == K93_DESK_PROTO_VNC) {
        userPlaceholder = @"Username (optional for VNCAuth)";
        passPlaceholder = @"VNC Password";
    }

    BOOL canSave = (hostId.length > 0);
    self.authPromptPresented = YES;
    K93CredentialsPromptSheet *sheet =
        [K93CredentialsPromptSheet presentFrom:presenter
                                         title:title
                                   errorBanner:banner
                             showUsernameField:showUser
                               initialUsername:initialUser
                           passwordPlaceholder:passPlaceholder
                            showRememberToggle:canSave
                             rememberDefaultOn:canSave
                                  confirmTitle:@"Connect"
                                         theme:self.theme
                                      onSubmit:^(NSString *username, NSString *password, BOOL remember) {
        K93DeskCanvasViewController *strongSelf = weakSelf;
        if (!strongSelf) return;
        strongSelf.authPromptPresented = NO;
        strongSelf.activeAuthPrompt = nil;

        dispatch_async(dispatch_get_main_queue(), ^{
            K93DeskCanvasViewController *s2 = weakSelf;
            if (!s2) return;
            K93DeskHostProfile retryProf = retryTemplate;
            NSString *trimmedUser =
                [username stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
            if (showUser) {
                k93_desk_canvas_copy_nsstring(retryProf.username, sizeof(retryProf.username), trimmedUser);
            }
            if (password.length > 0) {
                k93_desk_canvas_copy_nsstring(retryProf.credential_key, sizeof(retryProf.credential_key), password);
            }
            if (remember && canSave && s2.onSaveHostCredentials) {
                s2.onSaveHostCredentials(hostId, showUser ? trimmedUser : nil, password);
            }
            s2.syntheticPatternActive = NO;
            [s2.sessionManager clearLastError];
            NSError *connErr = nil;
            BOOL ok = [s2.sessionManager connectToHost:&retryProf error:&connErr];
            k93_desk_canvas_secure_zero(&retryProf, sizeof(retryProf));
            if (!ok && connErr) {
                if (k93_desk_canvas_error_needs_auth_prompt(connErr)) {
                    [s2 presentInteractiveAuthPromptForError:connErr];
                } else {
                    [K93AlertSheetController presentNoticeFrom:s2
                                                         title:@"Connection Failed"
                                                       message:(connErr.localizedDescription ?: @"Unable to start remote session")
                                                       okTitle:@"OK"
                                                         theme:s2.theme
                                                    completion:nil];
                }
            }
            [s2 updateVisualState];
            [s2 refreshStatsHUD];
        });
    }
                                      onCancel:^{
        K93DeskCanvasViewController *strongSelf = weakSelf;
        if (!strongSelf) return;
        strongSelf.authPromptPresented = NO;
        strongSelf.activeAuthPrompt = nil;
    }];
    sheet.usernamePlaceholder = userPlaceholder;
    self.activeAuthPrompt = sheet;
}

- (void)presentTLSMismatchPromptForError:(NSError *)error {
    if (!K93DeskErrorIsTLSMismatch(error)) {
        return;
    }
    if (![NSThread isMainThread]) {
        __weak typeof(self) weakSelf = self;
        dispatch_async(dispatch_get_main_queue(), ^{
            [weakSelf presentTLSMismatchPromptForError:error];
        });
        return;
    }

    self.syntheticPatternActive = NO;
    self.showingGLES444Surface = NO;
    self.lastErrorWasTLSMismatch = YES;
    self.lastTLSMismatchError = error;
    [self updateVisualState];

    if (!self.isViewLoaded || self.view.window == nil) {
        return;
    }
    UIViewController *presenter = self.parentViewController ?: self;
    if (self.authPromptPresented || self.activeAuthPrompt != nil ||
        presenter.presentedViewController != nil) {
        return;
    }

    K93DeskHostProfile targetProf;
    memset(&targetProf, 0, sizeof(targetProf));
    BOOL gotProf = [self.sessionManager getLastAttemptedProfile:&targetProf] ||
                   [self.sessionManager getActiveProfile:&targetProf];
    if (!gotProf || !targetProf.tls_enabled) {
        k93_desk_canvas_secure_zero(&targetProf, sizeof(targetProf));
        return;
    }

    NSString *hostName = (targetProf.name[0] != '\0')
        ? [NSString stringWithUTF8String:targetProf.name]
        : [NSString stringWithUTF8String:k93_desk_effective_host_address(&targetProf)];
    NSString *protoName = [NSString stringWithUTF8String:k93_desk_protocol_name(targetProf.protocol)];
    k93_desk_canvas_secure_zero(&targetProf, sizeof(targetProf));

    if (hostName.length == 0) {
        hostName = protoName;
    }
    if (self.virtualKeyboardVisible) {
        [self setVirtualKeyboardVisible:NO animated:NO];
    }

    NSString *detail = (error.localizedDescription.length > 0)
        ? error.localizedDescription
        : @"Server appears to be running plaintext open-LAN without TLS.";
    NSString *msg = [NSString stringWithFormat:@"%@\n\nDisable TLS on this %@ host profile, save the change, and reconnect immediately?",
                     detail, protoName];

    self.authPromptPresented = YES;
    __weak typeof(self) weakSelf = self;
    K93AlertSheetController *sheet =
        [K93AlertSheetController presentConfirmFrom:presenter
                                              title:[NSString stringWithFormat:@"Disable TLS for %@?", hostName]
                                            message:msg
                                       confirmTitle:@"Disable TLS & Retry"
                                        destructive:NO
                                        cancelTitle:@"Keep TLS"
                                              theme:self.theme
                                          onConfirm:^{
        K93DeskCanvasViewController *strongSelf = weakSelf;
        if (!strongSelf) return;
        strongSelf.authPromptPresented = NO;
        strongSelf.activeAuthPrompt = nil;
        dispatch_async(dispatch_get_main_queue(), ^{
            [weakSelf disableTLSAndRetryLastHost:nil];
        });
    }];
    sheet.onDismiss = ^{
        K93DeskCanvasViewController *strongSelf = weakSelf;
        if (!strongSelf) return;
        strongSelf.authPromptPresented = NO;
        strongSelf.activeAuthPrompt = nil;
    };
    self.activeAuthPrompt = sheet;
}

#pragma mark - K93DeskSessionManagerDelegate

- (void)sessionManager:(K93DeskSessionManager *)manager
        didChangeState:(K93DeskConnectionState)state
              protocol:(K93DeskProtocolKind)protocol
               message:(nullable NSString *)message {
    (void)manager;
    __weak typeof(self) weakSelf = self;
    dispatch_async(dispatch_get_main_queue(), ^{
        K93DeskCanvasViewController *strongSelf = weakSelf;
        if (!strongSelf) return;
        if (state == K93_DESK_STATE_CONNECTING ||
            state == K93_DESK_STATE_PAIRING ||
            state == K93_DESK_STATE_RECONNECTING) {
            /* Never auto-show the synthetic test pattern while connecting. */
            strongSelf.syntheticPatternActive = NO;
            strongSelf.showingGLES444Surface = NO;
            strongSelf.lastErrorWasTLSMismatch = NO;
            strongSelf.lastTLSMismatchError = nil;
        } else if (state == K93_DESK_STATE_STREAMING) {
            strongSelf.syntheticPatternActive = NO;
            strongSelf.lastErrorWasTLSMismatch = NO;
            strongSelf.lastTLSMismatchError = nil;
            if (protocol == K93_DESK_PROTO_VNC) {
                strongSelf.showingGLES444Surface = YES;
            }
        } else if (state == K93_DESK_STATE_ERROR) {
            strongSelf.syntheticPatternActive = NO;
            strongSelf.showingGLES444Surface = NO;
            [strongSelf.h264Decoder flush];
            [strongSelf.audioEngine stopAll];
            if (strongSelf.virtualKeyboardVisible) {
                [strongSelf setVirtualKeyboardVisible:NO animated:NO];
            }
        } else if (state == K93_DESK_STATE_DISCONNECTED) {
            strongSelf.showingGLES444Surface = strongSelf.syntheticPatternActive;
            if (strongSelf.virtualKeyboardVisible) {
                [strongSelf setVirtualKeyboardVisible:NO animated:NO];
            }
        }
        [strongSelf updateVisualState];
        [strongSelf refreshStatsHUD];
        if (message.length > 0 && strongSelf.onSessionStateMessage &&
            (state == K93_DESK_STATE_STREAMING || state == K93_DESK_STATE_ERROR)) {
            strongSelf.onSessionStateMessage(message, (state == K93_DESK_STATE_ERROR) ? @"warning" : @"network");
        }
    });
}

- (void)sessionManager:(K93DeskSessionManager *)manager
     didEncounterError:(NSError *)error {
    (void)manager;
    NSError *errCopy = error;
    __weak typeof(self) weakSelf = self;
    dispatch_async(dispatch_get_main_queue(), ^{
        K93DeskCanvasViewController *strongSelf = weakSelf;
        if (!strongSelf) return;
        BOOL isLivePairing = (errCopy.code == K93DeskErrorPairingRequired &&
                              strongSelf.sessionManager.connectionState == K93_DESK_STATE_PAIRING);
        if (!isLivePairing) {
            strongSelf.syntheticPatternActive = NO;
            strongSelf.showingGLES444Surface = NO;
            [strongSelf.h264Decoder flush];
            [strongSelf.audioEngine stopAll];
            if (strongSelf.virtualKeyboardVisible) {
                [strongSelf setVirtualKeyboardVisible:NO animated:NO];
            }
        }
        if (K93DeskErrorIsTLSMismatch(errCopy)) {
            strongSelf.lastErrorWasTLSMismatch = YES;
            strongSelf.lastTLSMismatchError = errCopy;
        } else {
            strongSelf.lastErrorWasTLSMismatch = NO;
            strongSelf.lastTLSMismatchError = nil;
        }
        [strongSelf updateVisualState];
        [strongSelf refreshStatsHUD];
        if (k93_desk_canvas_error_needs_auth_prompt(errCopy)) {
            [strongSelf presentInteractiveAuthPromptForError:errCopy];
        } else if (K93DeskErrorIsTLSMismatch(errCopy)) {
            [strongSelf presentTLSMismatchPromptForError:errCopy];
        }
    });
}

- (void)sessionManager:(K93DeskSessionManager *)manager
  didReceiveVideoFrame:(const K93DeskVideoFrame *)frame {
    if (!frame || !frame->data || frame->length == 0) return;

    uint16_t fw = frame->width;
    uint16_t fh = frame->height;

    /* Avoid double-decoding when the active backend already feeds self.h264Decoder directly. */
    if (manager.videoDecoder != self.h264Decoder) {
        NSData *payload = [NSData dataWithBytes:frame->data length:frame->length];
        K93DeskVideoFormat fmt = frame->format;
        uint64_t pts = frame->pts_us;
        BOOL isKF = frame->is_keyframe ? YES : NO;
        NSError *err = nil;
        if (fmt == K93_DESK_VIDEO_H264_ANNEXB) {
            [self.h264Decoder decodeAnnexBFrame:payload ptsUs:pts error:&err];
        } else {
            [self.h264Decoder decodeAVCCFrame:payload ptsUs:pts isKeyframe:isKF error:&err];
        }
    }

    __weak typeof(self) weakSelf = self;
    dispatch_async(dispatch_get_main_queue(), ^{
        K93DeskCanvasViewController *strongSelf = weakSelf;
        if (!strongSelf) return;
        if (fw >= K93_DESK_MIN_FRAME_WIDTH && fh >= K93_DESK_MIN_FRAME_HEIGHT) {
            strongSelf.remoteWidth = fw;
            strongSelf.remoteHeight = fh;
        }
        if (strongSelf.showingGLES444Surface && !strongSelf.sessionManager.isStill444Active) {
            strongSelf.showingGLES444Surface = NO;
            [strongSelf updateVisualState];
        }
    });
}

- (void)scheduleCoalescedGLESPresentForTargetSeq:(int32_t)targetSeq
                                        fbWidth:(uint16_t)fbw
                                       fbHeight:(uint16_t)fbh
                                       glFormat:(K93GLESPixelFormat)glFmt
                                     deferCount:(int)deferCount {
    __weak typeof(self) weakSelf = self;
    dispatch_async(dispatch_get_main_queue(), ^{
        @autoreleasepool {
            K93DeskCanvasViewController *strongSelf = weakSelf;
            if (!strongSelf) return;

            int32_t curSeq = __sync_add_and_fetch(&strongSelf->_presentRequestSeq, 0);
            BOOL moreQueuedBehindUs = (curSeq != targetSeq);
            BOOL shouldDrawNow = (!moreQueuedBehindUs || deferCount >= 2);

            if (shouldDrawNow &&
                strongSelf.framebufferView.glesContext &&
                !strongSelf.framebufferView.glesContext.backgrounded &&
                strongSelf.framebufferView.renderer.textureID != 0) {
                strongSelf.glesConfigured = YES;
                strongSelf.configuredGLFormat = glFmt;
                NSInteger curTexW = strongSelf.framebufferView.renderer.framebufferWidth;
                NSInteger curTexH = strongSelf.framebufferView.renderer.framebufferHeight;
                uint16_t effW = (curTexW >= (NSInteger)K93_DESK_MIN_FRAME_WIDTH &&
                                 curTexW <= (NSInteger)K93_DESK_MAX_FRAME_WIDTH)
                    ? (uint16_t)curTexW : fbw;
                uint16_t effH = (curTexH >= (NSInteger)K93_DESK_MIN_FRAME_HEIGHT &&
                                 curTexH <= (NSInteger)K93_DESK_MAX_FRAME_HEIGHT)
                    ? (uint16_t)curTexH : fbh;
                if (effW >= K93_DESK_MIN_FRAME_WIDTH && effH >= K93_DESK_MIN_FRAME_HEIGHT) {
                    strongSelf.remoteWidth = effW;
                    strongSelf.remoteHeight = effH;
                }
                BOOL wasShowing = strongSelf.showingGLES444Surface;
                /* Skip redundant second GPU swap if the backend already presented this upload. */
                if (strongSelf.framebufferView.renderer.hasPendingContent || !wasShowing) {
                    [strongSelf.framebufferView renderNow];
                }
                if (!wasShowing) {
                    strongSelf.showingGLES444Surface = YES;
                    [strongSelf updateVisualState];
                }
            }

            if (moreQueuedBehindUs) {
                /* Re-enqueue trailing present strictly FIFO-after all newly queued uploads. */
                [strongSelf scheduleCoalescedGLESPresentForTargetSeq:curSeq
                                                             fbWidth:fbw
                                                            fbHeight:fbh
                                                            glFormat:glFmt
                                                          deferCount:(shouldDrawNow ? 0 : deferCount + 1)];
                return;
            }

            __sync_lock_release(&strongSelf->_presentScheduled);
            int32_t postSeq = __sync_add_and_fetch(&strongSelf->_presentRequestSeq, 0);
            if (postSeq != curSeq &&
                __sync_lock_test_and_set(&strongSelf->_presentScheduled, 1) == 0) {
                [strongSelf scheduleCoalescedGLESPresentForTargetSeq:postSeq
                                                             fbWidth:fbw
                                                            fbHeight:fbh
                                                            glFormat:glFmt
                                                          deferCount:0];
            }
        }
    });
}

- (void)sessionManager:(K93DeskSessionManager *)manager
   didReceiveDirtyRect:(const K93DeskDirtyRect *)rect {
    if (!rect || !rect->pixels || rect->width == 0 || rect->height == 0) return;
    uint16_t fbw = rect->fb_width ? rect->fb_width : K93_DESK_DEFAULT_WIDTH;
    uint16_t fbh = rect->fb_height ? rect->fb_height : K93_DESK_DEFAULT_HEIGHT;
    K93GLESPixelFormat glFmt = K93GLESPixelFormatRGBA8;
    size_t bpp = 4u;
    if (rect->pixel_format == K93_DESK_PIXFMT_BGRA8) {
        glFmt = K93GLESPixelFormatBGRA8;
    } else if (rect->pixel_format == K93_DESK_PIXFMT_RGB565) {
        glFmt = K93GLESPixelFormatRGB565;
        bpp = 2u;
    }

    /*
     * When self.framebufferView.renderer is already attached directly to the active
     * backend, the backend performs the bounded texture upload on the main queue.
     * Schedule a trailing-edge present guaranteed to run FIFO-after every upload in
     * a burst, without double-copying or double-presenting.
     */
    if (manager.framebufferRenderer == self.framebufferView.renderer) {
        int32_t seq = __sync_add_and_fetch(&_presentRequestSeq, 1);
        if (__sync_lock_test_and_set(&_presentScheduled, 1) == 0) {
            [self scheduleCoalescedGLESPresentForTargetSeq:seq
                                                   fbWidth:fbw
                                                  fbHeight:fbh
                                                  glFormat:glFmt
                                                deferCount:0];
        }
        return;
    }

    /* Fallback path when no renderer was attached directly to the backend. */
    size_t rowBytes = (size_t)rect->width * bpp;
    size_t stride = rect->stride_bytes >= rowBytes ? rect->stride_bytes : rowBytes;
    if (stride > 65536u || rect->height > K93_DESK_MAX_FRAME_HEIGHT) return;
    size_t copyLen = stride * (size_t)rect->height;
    if (rect->data_len > 0u && rect->data_len < copyLen) {
        return; /* Reject truncated pixel buffer to prevent out-of-bounds read */
    }
    if (__sync_fetch_and_add(&_fallbackInflightDirtyRects, 1) >= 4) {
        __sync_fetch_and_sub(&_fallbackInflightDirtyRects, 1);
        return;
    }
    NSData *pxCopy = [NSData dataWithBytes:rect->pixels length:copyLen];
    uint16_t rx = rect->x;
    uint16_t ry = rect->y;
    uint16_t rw = rect->width;
    uint16_t rh = rect->height;

    __weak typeof(self) weakSelf = self;
    dispatch_async(dispatch_get_main_queue(), ^{
        K93DeskCanvasViewController *strongSelf = weakSelf;
        if (!strongSelf) return;
        if (strongSelf.framebufferView.glesContext &&
            !strongSelf.framebufferView.glesContext.backgrounded) {
            if (!strongSelf.glesConfigured ||
                strongSelf.framebufferView.renderer.framebufferWidth != (NSInteger)fbw ||
                strongSelf.framebufferView.renderer.framebufferHeight != (NSInteger)fbh ||
                strongSelf.configuredGLFormat != glFmt) {
                strongSelf.glesConfigured = [strongSelf.framebufferView configureWithWidth:(NSInteger)fbw
                                                                                    height:(NSInteger)fbh
                                                                               pixelFormat:glFmt];
                strongSelf.configuredGLFormat = glFmt;
                strongSelf.remoteWidth = fbw;
                strongSelf.remoteHeight = fbh;
            }
            if (strongSelf.glesConfigured) {
                [strongSelf.framebufferView updateDirtyRect:CGRectMake((CGFloat)rx, (CGFloat)ry, (CGFloat)rw, (CGFloat)rh)
                                                     pixels:pxCopy.bytes
                                                     stride:stride];
                [strongSelf.framebufferView renderNow];
                if (!strongSelf.showingGLES444Surface) {
                    strongSelf.showingGLES444Surface = YES;
                    [strongSelf updateVisualState];
                }
            }
        }
        __sync_fetch_and_sub(&strongSelf->_fallbackInflightDirtyRects, 1);
    });
}

- (void)sessionManager:(K93DeskSessionManager *)manager
    didReceiveAudioPCM:(const K93DeskAudioPacket *)packet {
    if (!packet || !packet->pcm_bytes || packet->byte_length == 0) return;
    /* Avoid double-writing PCM when the active backend already feeds self.audioEngine directly. */
    if (manager.audioEngine == self.audioEngine) {
        return;
    }
    [self.audioEngine writePlaybackPCM:packet->pcm_bytes byteLength:packet->byte_length];
}

- (void)sessionManager:(K93DeskSessionManager *)manager
        didUpdateStats:(const K93DeskSessionStats *)stats {
    (void)manager;
    if (!stats) return;
    K93DeskSessionStats copy = *stats;
    __weak typeof(self) weakSelf = self;
    dispatch_async(dispatch_get_main_queue(), ^{
        K93DeskCanvasViewController *strongSelf = weakSelf;
        if (!strongSelf) return;
        strongSelf->_latestStats = copy;
        if (copy.video_width >= K93_DESK_MIN_FRAME_WIDTH &&
            copy.video_height >= K93_DESK_MIN_FRAME_HEIGHT) {
            strongSelf.remoteWidth = copy.video_width;
            strongSelf.remoteHeight = copy.video_height;
        }
        [strongSelf refreshStatsHUD];
    });
}

- (void)sessionManager:(K93DeskSessionManager *)manager
 didChangeStill444Mode:(BOOL)enabled {
    (void)manager;
    __weak typeof(self) weakSelf = self;
    dispatch_async(dispatch_get_main_queue(), ^{
        K93DeskCanvasViewController *strongSelf = weakSelf;
        if (!strongSelf) return;
        strongSelf->_latestStats.is_still_444 = enabled ? true : false;
        if (strongSelf.sessionManager.activeProtocol == K93_DESK_PROTO_VNC) {
            strongSelf.showingGLES444Surface = YES;
        } else {
            strongSelf.showingGLES444Surface = enabled || strongSelf.sessionManager.isUsingVNCCompanion;
        }
        [strongSelf updateVisualState];
        [strongSelf refreshStatsHUD];
    });
}

- (void)sessionManager:(K93DeskSessionManager *)manager
didReceiveClipboardText:(NSString *)text {
    (void)manager;
    if (text.length == 0) return;
    __weak typeof(self) weakSelf = self;
    dispatch_async(dispatch_get_main_queue(), ^{
        K93DeskCanvasViewController *strongSelf = weakSelf;
        if (!strongSelf) return;
        [UIPasteboard generalPasteboard].string = text;
        if (strongSelf.onSessionStateMessage) {
            strongSelf.onSessionStateMessage(@"Remote clipboard synced", @"copy");
        }
    });
}

#pragma mark - Synthetic 1024x768 4:4:4 Calibration Pattern (Self-Test & Previews)

- (BOOL)renderSynthetic444TestPattern {
    if (!self.isViewLoaded) {
        (void)self.view;
    }
    const NSInteger W = 1024;
    const NSInteger H = 768;
    if (![self.framebufferView configureWithWidth:W height:H pixelFormat:K93GLESPixelFormatRGBA8]) {
        return NO;
    }
    self.glesConfigured = YES;
    self.configuredGLFormat = K93GLESPixelFormatRGBA8;
    self.remoteWidth = (uint16_t)W;
    self.remoteHeight = (uint16_t)H;

    /* Allocate 1-strip 1024x64 RGBA buffer (256 KB) and upload in 12 dirty-rect tiles */
    const NSInteger stripH = 64;
    uint8_t *strip = (uint8_t *)malloc((size_t)(W * stripH * 4));
    if (!strip) return NO;

    for (NSInteger tile = 0; tile < H / stripH; tile++) {
        NSInteger y0 = tile * stripH;
        for (NSInteger ly = 0; ly < stripH; ly++) {
            NSInteger y = y0 + ly;
            uint8_t *row = strip + (size_t)(ly * W * 4);
            for (NSInteger x = 0; x < W; x++) {
                uint8_t r = 18, g = 22, b = 30;
                /* Subtle 32px workstation grid */
                if ((x % 32) == 0 || (y % 32) == 0) {
                    r = 32; g = 38; b = 50;
                }
                /* Simulated IDE window chrome & code lines */
                if (x >= 48 && x < 976 && y >= 112 && y < 632) {
                    r = 22; g = 26; b = 34;
                    if (y < 144) {
                        r = 34; g = 42; b = 56;
                    } else if (x < 224) {
                        r = 17; g = 21; b = 28;
                        if (((y - 160) % 24) >= 6 && ((y - 160) % 24) < 12 && x >= 68 && x < 188) {
                            r = 105; g = 148; b = 218;
                        }
                    } else {
                        /* Crisp 1px chroma test bars & syntax lines */
                        NSInteger line = (y - 160) / 22;
                        NSInteger inLine = (y - 160) % 22;
                        if (y >= 160 && y < 480 && inLine >= 4 && inLine < 11) {
                            NSInteger indent = 248 + (line % 4) * 24;
                            NSInteger lineEnd = indent + 180 + ((line * 53) % 340);
                            if (x >= indent && x < lineEnd && x < 948) {
                                if (x < indent + 64) {
                                    r = 110; g = 174; b = 255; /* Keyword blue */
                                } else if (x < indent + 150) {
                                    r = 79; g = 214; b = 133; /* Symbol green */
                                } else if (x < indent + 240) {
                                    r = 242; g = 184; b = 75; /* Constant amber */
                                } else {
                                    r = 228; g = 232; b = 238; /* Foreground ink */
                                }
                            }
                        } else if (y >= 504 && y < 604 && x >= 248 && x < 948) {
                            /* 4:4:4 chroma sharpness checker stripes */
                            NSInteger band = (x - 248) / 140;
                            if (((x + y) & 1) == 0) {
                                switch (band % 5) {
                                    case 0: r = 245; g = 80;  b = 80;  break;
                                    case 1: r = 79;  g = 214; b = 133; break;
                                    case 2: r = 110; g = 174; b = 255; break;
                                    case 3: r = 242; g = 184; b = 75;  break;
                                    default: r = 236; g = 240; b = 246; break;
                                }
                            } else {
                                r = 16; g = 20; b = 28;
                            }
                        }
                    }
                    /* Crisp 1px window border */
                    if (x == 48 || x == 975 || y == 112 || y == 631) {
                        r = 88; g = 130; b = 196;
                    }
                }
                row[x * 4 + 0] = r;
                row[x * 4 + 1] = g;
                row[x * 4 + 2] = b;
                row[x * 4 + 3] = 255;
            }
        }
        [self.framebufferView updateDirtyRect:CGRectMake(0.0f, (CGFloat)y0, (CGFloat)W, (CGFloat)stripH)
                                       pixels:strip
                                       stride:(size_t)(W * 4)];
    }
    free(strip);

    self.syntheticPatternActive = YES;
    self.showingGLES444Surface = YES;
    [self updateVisualState];
    [self.framebufferView renderNow];
    [self refreshStatsHUD];
    return YES;
}

- (nullable UIImage *)snapshotGLESFramebuffer {
    if (!self.glesConfigured) return nil;
    return [self.framebufferView snapshotImage];
}

@end
