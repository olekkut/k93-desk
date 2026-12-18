#import "ui/K93DeskHostsViewController.h"
#import "ui/K93DeskCanvasViewController.h"
#import "core/K93DeskSessionManager.h"
#import "core/K93DeskHostSecrets.h"
#import "net/K93LANDiscovery.h"
#include "core/K93DeskWOL.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

typedef NS_ENUM(NSInteger, K93DeskHostCardSessionState) {
    K93DeskHostCardSessionStateIdle       = 0,
    K93DeskHostCardSessionStateConnecting = 1,
    K93DeskHostCardSessionStateStreaming  = 2
};

static void k93_desk_hosts_secure_zero(void *ptr, size_t len) {
    if (!ptr || len == 0u) return;
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len-- > 0u) {
        *p++ = 0u;
    }
}

static BOOL k93_desk_protocol_uses_credentials(K93DeskProtocolKind proto) {
    return (proto == K93_DESK_PROTO_VNC ||
            proto == K93_DESK_PROTO_RDP ||
            proto == K93_DESK_PROTO_RUSTDESK);
}

static BOOL k93_desk_profile_needs_credentials_prompt(const K93DeskHostProfile *p) {
    if (!p) return NO;
    if (p->preset == K93_DESK_PRESET_MACOS_SCREEN_SHARING ||
        p->protocol == K93_DESK_PROTO_RDP) {
        return (p->username[0] == '\0' || p->credential_key[0] == '\0');
    }
    if (p->protocol == K93_DESK_PROTO_VNC ||
        p->protocol == K93_DESK_PROTO_RUSTDESK) {
        return (p->credential_key[0] == '\0');
    }
    return NO;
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

static UIImage *k93_desk_hosts_solid_button_image(UIColor *fillColor, CGFloat radius) {
    const CGFloat w = 24.0f;
    const CGFloat h = 24.0f;
    UIGraphicsBeginImageContextWithOptions(CGSizeMake(w, h), NO, 1.0f);
    CGRect r = CGRectMake(0.5f, 0.5f, w - 1.0f, h - 1.0f);
    UIBezierPath *path = [UIBezierPath bezierPathWithRoundedRect:r cornerRadius:MAX(1.0f, radius - 0.5f)];
    if (fillColor) {
        [fillColor setFill];
        [path fill];
    }
    UIImage *raw = UIGraphicsGetImageFromCurrentImageContext();
    UIGraphicsEndImageContext();
    CGFloat cap = MIN(radius, 10.0f);
    return [raw resizableImageWithCapInsets:UIEdgeInsetsMake(cap, cap, cap, cap)
                               resizingMode:UIImageResizingModeStretch];
}

static K93DeskHostPreset k93_desk_canonical_preset_for_protocol(K93DeskProtocolKind proto) {
    switch (proto) {
        case K93_DESK_PROTO_BEAM:      return K93_DESK_PRESET_K93BEAM_LAN;
        case K93_DESK_PROTO_VNC:       return K93_DESK_PRESET_MACOS_SCREEN_SHARING;
        case K93_DESK_PROTO_RDP:       return K93_DESK_PRESET_WINDOWS_RDP;
        case K93_DESK_PROTO_MOONLIGHT: return K93_DESK_PRESET_SUNSHINE_APOLLO;
        case K93_DESK_PROTO_RUSTDESK:  return K93_DESK_PRESET_RUSTDESK_OSS;
        default:                       return K93_DESK_PRESET_K93BEAM_LAN;
    }
}

static NSInteger k93_desk_segment_for_protocol(K93DeskProtocolKind proto) {
    switch (proto) {
        case K93_DESK_PROTO_BEAM:      return 0;
        case K93_DESK_PROTO_VNC:       return 1;
        case K93_DESK_PROTO_RDP:       return 2;
        case K93_DESK_PROTO_MOONLIGHT: return 3;
        case K93_DESK_PROTO_RUSTDESK:  return 4;
        default:                       return 0;
    }
}

static K93DeskProtocolKind k93_desk_protocol_for_segment(NSInteger seg) {
    switch (seg) {
        case 0:  return K93_DESK_PROTO_BEAM;
        case 1:  return K93_DESK_PROTO_VNC;
        case 2:  return K93_DESK_PROTO_RDP;
        case 3:  return K93_DESK_PROTO_MOONLIGHT;
        case 4:  return K93_DESK_PROTO_RUSTDESK;
        default: return K93_DESK_PROTO_BEAM;
    }
}

static NSString *k93_desk_tls_subtitle_for_preset(K93DeskHostPreset preset,
                                                  K93DeskProtocolKind proto,
                                                  BOOL tlsOn,
                                                  BOOL userOverride) {
    NSString *modeTag = tlsOn ? @"ON (TLS)" : @"OFF (Plaintext LAN)";
    if (userOverride) {
        return [NSString stringWithFormat:@"%@ - Manual override", modeTag];
    }
    if (preset == K93_DESK_PRESET_K93BEAM_LAN || proto == K93_DESK_PROTO_BEAM) {
        return tlsOn
            ? @"ON (TLS) - Optional TLS mode for K93Beam"
            : @"OFF by default for open-LAN k93beam-macos";
    }
    if (preset == K93_DESK_PRESET_MACOS_SCREEN_SHARING) {
        return tlsOn
            ? @"ON (VeNCrypt TLS)"
            : @"OFF by default for macOS Screen Sharing ARD";
    }
    if (proto == K93_DESK_PROTO_VNC) {
        return tlsOn
            ? @"ON (VeNCrypt TLS default for this preset)"
            : @"OFF (Plaintext LAN VNC / RFB)";
    }
    if (proto == K93_DESK_PROTO_RDP) {
        return tlsOn
            ? @"ON (TLS / NLA STARTTLS default)"
            : @"OFF (Plaintext RDP)";
    }
    return tlsOn
        ? @"ON (Protocol default TLS)"
        : @"OFF (Plaintext LAN)";
}

static BOOL k93_desk_parse_txt_bool(NSString * _Nullable val, BOOL *outBool) {
    if (!val || val.length == 0 || !outBool) return NO;
    NSString *lc = [[val stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] lowercaseString];
    if ([lc isEqualToString:@"1"] || [lc isEqualToString:@"true"] ||
        [lc isEqualToString:@"yes"] || [lc isEqualToString:@"on"]) {
        *outBool = YES;
        return YES;
    }
    if ([lc isEqualToString:@"0"] || [lc isEqualToString:@"false"] ||
        [lc isEqualToString:@"no"] || [lc isEqualToString:@"off"]) {
        *outBool = NO;
        return YES;
    }
    return NO;
}

static NSString *k93_desk_strip_trailing_dot(NSString * _Nullable host) {
    if (host.length == 0) return @"";
    NSString *trimmed = [host stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    while (trimmed.length > 1 && [trimmed hasSuffix:@"."]) {
        trimmed = [trimmed substringToIndex:trimmed.length - 1];
    }
    return trimmed;
}

#pragma mark - K93DeskHostEditorSheet

@interface K93DeskHostEditorSheet () <UITextFieldDelegate>
@property (nonatomic, assign, readwrite) BOOL isNewHost;
@property (nonatomic, assign, readwrite) K93DeskProtocolKind selectedProtocol;
@property (nonatomic, assign, readwrite) K93DeskHostPreset selectedPreset;
@property (nonatomic, assign, readwrite) BOOL tlsEnabled;
@property (nonatomic, assign, readwrite) BOOL userOverrodeTLS;
@property (nonatomic, assign, readwrite) BOOL userOverrodePort;

@property (nonatomic, strong) UILabel *titleLabel;
@property (nonatomic, strong) UIView *errorBannerView;
@property (nonatomic, strong) UILabel *errorBannerLabel;
@property (nonatomic, strong) UIScrollView *bodyScrollView;

@property (nonatomic, strong) UILabel *nameLabel;
@property (nonatomic, strong, readwrite) UITextField *nameTextField;
@property (nonatomic, strong) UILabel *addressLabel;
@property (nonatomic, strong, readwrite) UITextField *addressTextField;
@property (nonatomic, strong) UILabel *portLabel;
@property (nonatomic, strong, readwrite) UITextField *portTextField;

@property (nonatomic, strong) UILabel *protocolLabel;
@property (nonatomic, strong, readwrite) UISegmentedControl *protocolSegmentedControl;
@property (nonatomic, strong) UILabel *presetInfoLabel;

@property (nonatomic, strong) UIView *tlsRowBox;
@property (nonatomic, strong) UILabel *tlsTitleLabel;
@property (nonatomic, strong) UILabel *tlsDetailLabel;
@property (nonatomic, strong, readwrite) UISwitch *tlsSwitch;

@property (nonatomic, strong) UIView *buttonDivider;
@property (nonatomic, strong) UIButton *cancelButton;
@property (nonatomic, strong) UIButton *saveButton;
@property (nonatomic, copy, nullable) NSString *errorMessage;
@end

@implementation K93DeskHostEditorSheet {
    K93DeskHostProfile _editingProfile;
}

- (instancetype)initWithProfile:(const K93DeskHostProfile *)profile
                          isNew:(BOOL)isNew
                          theme:(nullable K93Theme *)theme {
    self = [super initWithTheme:theme];
    if (self) {
        _isNewHost = isNew;
        if (profile) {
            _editingProfile = *profile;
            /* Never hold saved passwords in editor sheet state; existing host re-fetches from store. */
            k93_desk_hosts_secure_zero(_editingProfile.credential_key, sizeof(_editingProfile.credential_key));
        } else {
            k93_desk_host_profile_init_preset(&_editingProfile, K93_DESK_PRESET_K93BEAM_LAN);
        }
        _selectedPreset = _editingProfile.preset;
        _selectedProtocol = _editingProfile.protocol;
        _tlsEnabled = _editingProfile.tls_enabled ? YES : NO;

        if (isNew) {
            _userOverrodeTLS = NO;
            _userOverrodePort = NO;
        } else {
            BOOL presetDefTls = k93_desk_preset_default_tls(_selectedPreset) ? YES : NO;
            uint16_t presetDefPort = k93_desk_preset_default_port(_selectedPreset);
            uint16_t protoDefPort = k93_desk_protocol_default_port(_selectedProtocol);
            _userOverrodeTLS = (_tlsEnabled != presetDefTls);
            _userOverrodePort = (_editingProfile.port != 0u &&
                                 _editingProfile.port != presetDefPort &&
                                 _editingProfile.port != protoDefPort);
        }
    }
    return self;
}

- (void)dealloc {
    _nameTextField.delegate = nil;
    _addressTextField.delegate = nil;
    _portTextField.delegate = nil;
    k93_desk_hosts_secure_zero(&_editingProfile, sizeof(_editingProfile));
}

- (UITextField *)makeEditorTextFieldWithPlaceholder:(NSString *)placeholder
                                        initialText:(NSString *)initialText
                                       keyboardType:(UIKeyboardType)kbType
                                      returnKeyType:(UIReturnKeyType)retType
                                                tag:(NSInteger)tag {
    UITextField *tf = [[UITextField alloc] initWithFrame:CGRectZero];
    tf.tag = tag;
    tf.delegate = self;
    tf.font = [UIFont fontWithName:@"HelveticaNeue" size:14.5f] ?: [UIFont systemFontOfSize:14.5f];
    tf.borderStyle = UITextBorderStyleNone;
    tf.layer.cornerRadius = 8.0f;
    tf.layer.borderWidth = 1.0f;
    tf.leftView = [[UIView alloc] initWithFrame:CGRectMake(0.0f, 0.0f, 10.0f, 38.0f)];
    tf.leftViewMode = UITextFieldViewModeAlways;
    tf.rightView = [[UIView alloc] initWithFrame:CGRectMake(0.0f, 0.0f, 8.0f, 38.0f)];
    tf.rightViewMode = UITextFieldViewModeUnlessEditing;
    tf.text = initialText ?: @"";
    tf.placeholder = placeholder ?: @"";
    tf.keyboardType = kbType;
    tf.autocapitalizationType = (tag == 0) ? UITextAutocapitalizationTypeWords : UITextAutocapitalizationTypeNone;
    tf.autocorrectionType = UITextAutocorrectionTypeNo;
    tf.clearButtonMode = UITextFieldViewModeWhileEditing;
    tf.returnKeyType = retType;
    return tf;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    UIView *card = self.cardContainerView;

    self.titleLabel = [[UILabel alloc] initWithFrame:CGRectZero];
    self.titleLabel.font = [UIFont fontWithName:@"HelveticaNeue-Bold" size:17.0f] ?: [UIFont boldSystemFontOfSize:17.0f];
    self.titleLabel.textAlignment = NSTextAlignmentCenter;
    self.titleLabel.text = self.isNewHost
        ? [NSString stringWithFormat:@"New %s", k93_desk_preset_name(self.selectedPreset)]
        : @"Edit Host Profile";
    [card addSubview:self.titleLabel];

    self.errorBannerView = [[UIView alloc] initWithFrame:CGRectZero];
    self.errorBannerView.layer.cornerRadius = 8.0f;
    self.errorBannerView.layer.borderWidth = 1.0f;
    self.errorBannerView.hidden = YES;
    [card addSubview:self.errorBannerView];

    self.errorBannerLabel = [[UILabel alloc] initWithFrame:CGRectZero];
    self.errorBannerLabel.font = [UIFont fontWithName:@"HelveticaNeue-Medium" size:12.5f] ?: [UIFont systemFontOfSize:12.5f];
    self.errorBannerLabel.numberOfLines = 2;
    [self.errorBannerView addSubview:self.errorBannerLabel];

    self.bodyScrollView = [[UIScrollView alloc] initWithFrame:CGRectZero];
    self.bodyScrollView.backgroundColor = [UIColor clearColor];
    self.bodyScrollView.alwaysBounceVertical = NO;
    [card addSubview:self.bodyScrollView];

    self.nameLabel = [[UILabel alloc] initWithFrame:CGRectZero];
    self.nameLabel.font = [UIFont fontWithName:@"HelveticaNeue-Medium" size:12.0f] ?: [UIFont systemFontOfSize:12.0f];
    self.nameLabel.text = @"Display Name";
    [self.bodyScrollView addSubview:self.nameLabel];

    NSString *initName = [NSString stringWithUTF8String:_editingProfile.name];
    self.nameTextField = [self makeEditorTextFieldWithPlaceholder:@"Workstation Name"
                                                      initialText:initName
                                                     keyboardType:UIKeyboardTypeDefault
                                                    returnKeyType:UIReturnKeyNext
                                                              tag:0];
    [self.bodyScrollView addSubview:self.nameTextField];

    self.addressLabel = [[UILabel alloc] initWithFrame:CGRectZero];
    self.addressLabel.font = [UIFont fontWithName:@"HelveticaNeue-Medium" size:12.0f] ?: [UIFont systemFontOfSize:12.0f];
    self.addressLabel.text = @"Host IP / Hostname / URI";
    [self.bodyScrollView addSubview:self.addressLabel];

    NSString *initAddr = [NSString stringWithUTF8String:_editingProfile.address];
    self.addressTextField = [self makeEditorTextFieldWithPlaceholder:@"host.local or IP (vnc://... OK)"
                                                         initialText:initAddr
                                                        keyboardType:UIKeyboardTypeURL
                                                       returnKeyType:UIReturnKeyNext
                                                                 tag:1];
    [self.bodyScrollView addSubview:self.addressTextField];

    self.portLabel = [[UILabel alloc] initWithFrame:CGRectZero];
    self.portLabel.font = [UIFont fontWithName:@"HelveticaNeue-Medium" size:12.0f] ?: [UIFont systemFontOfSize:12.0f];
    self.portLabel.text = @"Port";
    [self.bodyScrollView addSubview:self.portLabel];

    uint16_t initPort = _editingProfile.port ? _editingProfile.port : k93_desk_preset_default_port(self.selectedPreset);
    self.portTextField = [self makeEditorTextFieldWithPlaceholder:@"49300"
                                                      initialText:[NSString stringWithFormat:@"%u", (unsigned)initPort]
                                                     keyboardType:UIKeyboardTypeNumberPad
                                                    returnKeyType:UIReturnKeyDone
                                                              tag:2];
    [self.portTextField addTarget:self
                           action:@selector(handlePortFieldEdited:)
                 forControlEvents:UIControlEventEditingChanged];
    [self.bodyScrollView addSubview:self.portTextField];

    self.protocolLabel = [[UILabel alloc] initWithFrame:CGRectZero];
    self.protocolLabel.font = [UIFont fontWithName:@"HelveticaNeue-Medium" size:12.0f] ?: [UIFont systemFontOfSize:12.0f];
    self.protocolLabel.text = @"Protocol";
    [self.bodyScrollView addSubview:self.protocolLabel];

    self.protocolSegmentedControl = [[UISegmentedControl alloc] initWithItems:@[@"Beam", @"VNC", @"RDP", @"Moon", @"Rust"]];
    self.protocolSegmentedControl.selectedSegmentIndex = k93_desk_segment_for_protocol(self.selectedProtocol);
    [self.protocolSegmentedControl addTarget:self
                                      action:@selector(handleProtocolSegmentChanged:)
                            forControlEvents:UIControlEventValueChanged];
    [self.bodyScrollView addSubview:self.protocolSegmentedControl];

    self.presetInfoLabel = [[UILabel alloc] initWithFrame:CGRectZero];
    self.presetInfoLabel.font = [UIFont fontWithName:@"HelveticaNeue" size:11.5f] ?: [UIFont systemFontOfSize:11.5f];
    self.presetInfoLabel.lineBreakMode = NSLineBreakByTruncatingTail;
    [self.bodyScrollView addSubview:self.presetInfoLabel];

    self.tlsRowBox = [[UIView alloc] initWithFrame:CGRectZero];
    self.tlsRowBox.layer.cornerRadius = 8.0f;
    self.tlsRowBox.layer.borderWidth = 1.0f;
    [self.bodyScrollView addSubview:self.tlsRowBox];

    self.tlsTitleLabel = [[UILabel alloc] initWithFrame:CGRectZero];
    self.tlsTitleLabel.font = [UIFont fontWithName:@"HelveticaNeue-Bold" size:13.5f] ?: [UIFont boldSystemFontOfSize:13.5f];
    self.tlsTitleLabel.text = @"TLS Encryption";
    [self.tlsRowBox addSubview:self.tlsTitleLabel];

    self.tlsDetailLabel = [[UILabel alloc] initWithFrame:CGRectZero];
    self.tlsDetailLabel.font = [UIFont fontWithName:@"HelveticaNeue" size:11.5f] ?: [UIFont systemFontOfSize:11.5f];
    self.tlsDetailLabel.lineBreakMode = NSLineBreakByTruncatingTail;
    [self.tlsRowBox addSubview:self.tlsDetailLabel];

    self.tlsSwitch = [[UISwitch alloc] initWithFrame:CGRectZero];
    self.tlsSwitch.on = self.tlsEnabled;
    [self.tlsSwitch addTarget:self action:@selector(handleTLSSwitchChanged:) forControlEvents:UIControlEventValueChanged];
    [self.tlsRowBox addSubview:self.tlsSwitch];

    self.buttonDivider = [[UIView alloc] initWithFrame:CGRectZero];
    [card addSubview:self.buttonDivider];

    self.cancelButton = [UIButton buttonWithType:UIButtonTypeCustom];
    [self.cancelButton setTitle:@"Cancel" forState:UIControlStateNormal];
    self.cancelButton.titleLabel.font = [UIFont fontWithName:@"HelveticaNeue-Medium" size:15.0f] ?: [UIFont systemFontOfSize:15.0f];
    [self.cancelButton addTarget:self action:@selector(handleCancelTap:) forControlEvents:UIControlEventTouchUpInside];
    [card addSubview:self.cancelButton];

    self.saveButton = [UIButton buttonWithType:UIButtonTypeCustom];
    [self.saveButton setTitle:@"Save" forState:UIControlStateNormal];
    self.saveButton.titleLabel.font = [UIFont fontWithName:@"HelveticaNeue-Bold" size:15.0f] ?: [UIFont boldSystemFontOfSize:15.0f];
    [self.saveButton addTarget:self action:@selector(handleSaveTap:) forControlEvents:UIControlEventTouchUpInside];
    [card addSubview:self.saveButton];

    [self refreshProtocolAndTLSLabels];
    [self applyTheme:self.theme];
}

- (void)refreshProtocolAndTLSLabels {
    if (!self.isViewLoaded) return;
    if (self.isNewHost && self.titleLabel) {
        self.titleLabel.text = [NSString stringWithFormat:@"New %s", k93_desk_preset_name(self.selectedPreset)];
    }
    if (self.presetInfoLabel) {
        self.presetInfoLabel.text = [NSString stringWithFormat:@"Preset: %s | Default Port %u | Smart TLS: %@",
                                     k93_desk_preset_name(self.selectedPreset),
                                     (unsigned)k93_desk_preset_default_port(self.selectedPreset),
                                     k93_desk_preset_default_tls(self.selectedPreset) ? @"ON" : @"OFF"];
    }
    if (self.tlsDetailLabel) {
        self.tlsDetailLabel.text = k93_desk_tls_subtitle_for_preset(self.selectedPreset,
                                                                    self.selectedProtocol,
                                                                    self.tlsEnabled,
                                                                    self.userOverrodeTLS);
    }
    if (self.tlsSwitch && self.tlsSwitch.isOn != self.tlsEnabled) {
        [self.tlsSwitch setOn:self.tlsEnabled animated:NO];
    }
}

- (void)selectPreset:(K93DeskHostPreset)preset {
    if ((int)preset < 0 || preset >= K93_DESK_PRESET_COUNT) {
        preset = K93_DESK_PRESET_K93BEAM_LAN;
    }
    K93DeskProtocolKind newProto = k93_desk_preset_protocol(preset);
    self.selectedPreset = preset;
    self.selectedProtocol = newProto;
    _editingProfile.preset = preset;
    _editingProfile.protocol = newProto;

    if (!self.userOverrodePort) {
        uint16_t defPort = k93_desk_preset_default_port(preset);
        _editingProfile.port = defPort;
        if (self.isViewLoaded && self.portTextField) {
            self.portTextField.text = [NSString stringWithFormat:@"%u", (unsigned)defPort];
        }
    }
    if (!self.userOverrodeTLS) {
        self.tlsEnabled = k93_desk_preset_default_tls(preset) ? YES : NO;
        _editingProfile.tls_enabled = self.tlsEnabled ? true : false;
    }

    if (preset == K93_DESK_PRESET_MACOS_SCREEN_SHARING) {
        _editingProfile.audio_enabled = false;
        _editingProfile.still_444_refinement = false;
    } else if (newProto == K93_DESK_PROTO_VNC) {
        _editingProfile.audio_enabled = false;
    } else {
        _editingProfile.audio_enabled = true;
    }

    if (self.isViewLoaded && self.protocolSegmentedControl) {
        NSInteger seg = k93_desk_segment_for_protocol(newProto);
        if (self.protocolSegmentedControl.selectedSegmentIndex != seg) {
            self.protocolSegmentedControl.selectedSegmentIndex = seg;
        }
    }
    [self refreshProtocolAndTLSLabels];
}

- (void)selectProtocol:(K93DeskProtocolKind)protocol {
    if ((int)protocol < 0 || protocol >= K93_DESK_PROTO_COUNT) {
        return;
    }
    K93DeskHostPreset nextPreset = (k93_desk_preset_protocol(self.selectedPreset) == protocol)
        ? self.selectedPreset
        : k93_desk_canonical_preset_for_protocol(protocol);
    [self selectPreset:nextPreset];
}

- (void)setTLSEnabledByUser:(BOOL)enabled {
    self.tlsEnabled = enabled;
    self.userOverrodeTLS = YES;
    _editingProfile.tls_enabled = enabled ? true : false;
    [self refreshProtocolAndTLSLabels];
}

- (void)handleProtocolSegmentChanged:(UISegmentedControl *)sender {
    K93DeskProtocolKind proto = k93_desk_protocol_for_segment(sender.selectedSegmentIndex);
    [self selectProtocol:proto];
}

- (void)handlePortFieldEdited:(UITextField *)sender {
    (void)sender;
    self.userOverrodePort = YES;
}

- (void)handleTLSSwitchChanged:(UISwitch *)sender {
    [self setTLSEnabledByUser:sender.isOn];
}

- (void)applyTheme:(K93Theme *)theme {
    [super applyTheme:theme];
    if (!self.isViewLoaded || !self.nameTextField || !self.addressTextField ||
        !self.portTextField || !self.tlsSwitch) {
        return;
    }

    self.titleLabel.textColor = self.theme.primaryOnGlassColor;
    self.nameLabel.textColor = self.theme.secondaryOnGlassColor;
    self.addressLabel.textColor = self.theme.secondaryOnGlassColor;
    self.portLabel.textColor = self.theme.secondaryOnGlassColor;
    self.protocolLabel.textColor = self.theme.secondaryOnGlassColor;
    self.presetInfoLabel.textColor = self.theme.secondaryOnGlassColor;
    self.tlsTitleLabel.textColor = self.theme.primaryOnGlassColor;
    self.tlsDetailLabel.textColor = self.theme.secondaryOnGlassColor;
    self.buttonDivider.backgroundColor = self.theme.hairlineColor;

    if (self.theme.isEInk) {
        self.errorBannerView.backgroundColor = [UIColor whiteColor];
        self.errorBannerView.layer.borderColor = [UIColor blackColor].CGColor;
        self.errorBannerLabel.textColor = self.theme.destructiveOnGlassColor;
        self.tlsRowBox.backgroundColor = [UIColor whiteColor];
        self.tlsRowBox.layer.borderColor = [UIColor blackColor].CGColor;
    } else if (self.theme.isDark) {
        self.errorBannerView.backgroundColor = [self.theme.destructiveOnGlassColor colorWithAlphaComponent:0.14f];
        self.errorBannerView.layer.borderColor = [self.theme.destructiveOnGlassColor colorWithAlphaComponent:0.50f].CGColor;
        self.errorBannerLabel.textColor = self.theme.destructiveOnGlassColor;
        self.tlsRowBox.backgroundColor = [UIColor colorWithWhite:1.0f alpha:0.06f];
        self.tlsRowBox.layer.borderColor = self.theme.hairlineColor.CGColor;
    } else {
        self.errorBannerView.backgroundColor = [self.theme.destructiveOnGlassColor colorWithAlphaComponent:0.09f];
        self.errorBannerView.layer.borderColor = [self.theme.destructiveOnGlassColor colorWithAlphaComponent:0.38f].CGColor;
        self.errorBannerLabel.textColor = self.theme.destructiveOnGlassColor;
        self.tlsRowBox.backgroundColor = [UIColor colorWithWhite:0.0f alpha:0.04f];
        self.tlsRowBox.layer.borderColor = self.theme.hairlineColor.CGColor;
    }

    UIKeyboardAppearance kbApp = self.theme.isDark ? UIKeyboardAppearanceDark : UIKeyboardAppearanceDefault;
    UIColor *fieldBg = self.theme.isEInk
        ? [UIColor whiteColor]
        : (self.theme.isDark ? [UIColor colorWithWhite:1.0f alpha:0.08f] : [UIColor colorWithWhite:0.0f alpha:0.05f]);
    UIColor *fieldBorder = self.theme.isEInk ? [UIColor blackColor] : self.theme.hairlineColor;
    UIColor *phColor = self.theme.secondaryOnGlassColor ?: [UIColor grayColor];

    UITextField *fields[3] = { self.nameTextField, self.addressTextField, self.portTextField };
    NSString *placeholders[3] = { @"Workstation Name", @"host.local or IP (vnc://... OK)", @"Port" };
    for (size_t i = 0u; i < 3u; i++) {
        UITextField *tf = fields[i];
        if (!tf) continue;
        tf.keyboardAppearance = kbApp;
        tf.textColor = self.theme.primaryOnGlassColor;
        tf.tintColor = self.theme.accentOnGlassColor;
        tf.backgroundColor = fieldBg;
        tf.layer.borderColor = fieldBorder.CGColor;
        tf.attributedPlaceholder = [[NSAttributedString alloc] initWithString:placeholders[i]
                                                                   attributes:@{ NSForegroundColorAttributeName: phColor }];
    }

    self.protocolSegmentedControl.tintColor = self.theme.isEInk ? [UIColor blackColor] : self.theme.accentOnGlassColor;
    self.tlsSwitch.onTintColor = self.theme.isEInk ? [UIColor blackColor] : self.theme.accentOnGlassColor;

    UIImage *subtleHl = k93_desk_hosts_solid_button_image(self.theme.activePillFillColor, 10.0f);
    [self.cancelButton setTitleColor:self.theme.secondaryOnGlassColor forState:UIControlStateNormal];
    [self.cancelButton setBackgroundImage:subtleHl forState:UIControlStateHighlighted];

    UIImage *primaryBg = k93_desk_hosts_solid_button_image(self.theme.accentOnGlassColor, 10.0f);
    UIImage *primaryHl = k93_desk_hosts_solid_button_image([self.theme.accentOnGlassColor colorWithAlphaComponent:0.80f], 10.0f);
    [self.saveButton setBackgroundImage:primaryBg forState:UIControlStateNormal];
    [self.saveButton setBackgroundImage:primaryHl forState:UIControlStateHighlighted];
    [self.saveButton setTitleColor:self.theme.onAccentButtonColor forState:UIControlStateNormal];
}

- (CGRect)targetCardFrameForContainerBounds:(CGRect)bounds keyboardOverlap:(CGFloat)keyboardOverlap {
    CGFloat w = floorf((float)MIN(468.0f, bounds.size.width - 32.0f));
    CGFloat idealH = (self.errorMessage.length > 0) ? 416.0f : 374.0f;
    CGFloat maxH = floorf((float)MAX(240.0f, bounds.size.height - keyboardOverlap - 28.0f));
    CGFloat h = floorf((float)MIN(idealH, maxH));
    CGFloat availH = MAX(h + 16.0f, bounds.size.height - keyboardOverlap);
    CGFloat x = floorf((float)((bounds.size.width - w) * 0.5f));
    CGFloat y = floorf((float)MAX(18.0f, (availH - h) * 0.5f));
    return CGRectMake(x, y, w, h);
}

- (void)layoutCardContents {
    if (!self.isViewLoaded) return;
    CGRect b = self.cardContainerView.bounds;
    CGFloat w = floorf((float)b.size.width);
    CGFloat h = floorf((float)b.size.height);
    if (w < 160.0f || h < 160.0f) return;

    CGFloat pad = 18.0f;
    CGFloat innerW = w - pad * 2.0f;
    CGFloat dividerY = MAX(100.0f, h - 62.0f);

    CGFloat topY = 14.0f;
    self.titleLabel.frame = CGRectMake(pad, topY, innerW, 24.0f);
    topY += 30.0f;

    if (self.errorMessage.length > 0) {
        self.errorBannerView.hidden = NO;
        self.errorBannerLabel.text = self.errorMessage;
        self.errorBannerView.frame = CGRectMake(pad, topY, innerW, 38.0f);
        self.errorBannerLabel.frame = CGRectMake(10.0f, 4.0f, innerW - 20.0f, 30.0f);
        topY += 44.0f;
    } else {
        self.errorBannerView.hidden = YES;
        self.errorBannerView.frame = CGRectZero;
    }

    CGFloat scrollH = MAX(60.0f, dividerY - topY - 4.0f);
    self.bodyScrollView.frame = CGRectMake(0.0f, topY, w, scrollH);

    CGFloat y = 2.0f;
    self.nameLabel.frame = CGRectMake(pad, y, innerW, 16.0f);
    y += 17.0f;
    self.nameTextField.frame = CGRectMake(pad, y, innerW, 38.0f);
    y += 46.0f;

    CGFloat portW = 92.0f;
    CGFloat fieldGap = 10.0f;
    CGFloat addrW = MAX(120.0f, innerW - portW - fieldGap);
    self.addressLabel.frame = CGRectMake(pad, y, addrW, 16.0f);
    self.portLabel.frame = CGRectMake(pad + addrW + fieldGap, y, portW, 16.0f);
    y += 17.0f;
    self.addressTextField.frame = CGRectMake(pad, y, addrW, 38.0f);
    self.portTextField.frame = CGRectMake(pad + addrW + fieldGap, y, portW, 38.0f);
    y += 46.0f;

    self.protocolLabel.frame = CGRectMake(pad, y, innerW, 16.0f);
    y += 17.0f;
    self.protocolSegmentedControl.frame = CGRectMake(pad, y, innerW, 30.0f);
    y += 34.0f;
    self.presetInfoLabel.frame = CGRectMake(pad, y, innerW, 16.0f);
    y += 22.0f;

    CGFloat tlsH = 50.0f;
    self.tlsRowBox.frame = CGRectMake(pad, y, innerW, tlsH);
    CGSize swSz = [self.tlsSwitch sizeThatFits:CGSizeZero];
    if (swSz.width < 40.0f) swSz = CGSizeMake(51.0f, 31.0f);
    CGFloat swX = floorf((float)(innerW - 10.0f - swSz.width));
    self.tlsSwitch.frame = CGRectMake(swX, floorf((float)((tlsH - swSz.height) * 0.5f)), swSz.width, swSz.height);
    CGFloat tlsTextW = MAX(80.0f, swX - 18.0f);
    self.tlsTitleLabel.frame = CGRectMake(10.0f, 7.0f, tlsTextW, 18.0f);
    self.tlsDetailLabel.frame = CGRectMake(10.0f, 26.0f, tlsTextW, 16.0f);
    y += tlsH + 8.0f;

    self.bodyScrollView.contentSize = CGSizeMake(w, y);

    self.buttonDivider.frame = CGRectMake(1.0f, dividerY, w - 2.0f, 1.0f);
    CGFloat bGap = 12.0f;
    CGFloat bw = floorf((float)((w - pad * 2.0f - bGap) * 0.5f));
    self.cancelButton.frame = CGRectMake(pad, dividerY + 10.0f, bw, 42.0f);
    self.saveButton.frame = CGRectMake(pad + bw + bGap, dividerY + 10.0f, w - pad * 2.0f - bw - bGap, 42.0f);
}

- (K93DeskHostProfile)currentDraftProfile {
    K93DeskHostProfile draft = _editingProfile;
    draft.preset = self.selectedPreset;
    draft.protocol = self.selectedProtocol;
    draft.tls_enabled = self.tlsEnabled ? true : false;

    if (self.isViewLoaded) {
        NSString *nameStr = [self.nameTextField.text stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
        if (nameStr.length > 0) {
            k93_desk_copy_nsstring(draft.name, sizeof(draft.name), nameStr);
        } else {
            k93_desk_copy_nsstring(draft.name, sizeof(draft.name), [NSString stringWithUTF8String:k93_desk_preset_name(draft.preset)]);
        }

        NSString *addrStr = [self.addressTextField.text stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
        k93_desk_copy_nsstring(draft.address, sizeof(draft.address), addrStr);

        NSString *portStr = [self.portTextField.text stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
        NSInteger portVal = [portStr integerValue];
        if (portVal >= 1 && portVal <= 65535) {
            draft.port = (uint16_t)portVal;
        }
    }
    return draft;
}

- (void)handleBackgroundTapDismiss {
    [self handleCancelTap:nil];
}

- (void)handleCancelTap:(id)sender {
    (void)sender;
    void (^cancelBlock)(void) = [self.onCancelEdit copy];
    self.onCancelEdit = nil;
    self.onSaveProfile = nil;
    [self dismissOverlayWithCompletion:^{
        if (cancelBlock) cancelBlock();
    }];
}

- (void)handleSaveTap:(id)sender {
    (void)sender;
    NSString *portStr = [self.portTextField.text stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    uint16_t chosenPort = k93_desk_preset_default_port(self.selectedPreset);
    if (portStr.length > 0) {
        char *endPtr = NULL;
        long pval = strtol(portStr.UTF8String, &endPtr, 10);
        if (!endPtr || *endPtr != '\0' || pval < 1 || pval > 65535) {
            self.errorMessage = @"Port must be a number between 1 and 65535.";
            [self.view setNeedsLayout];
            [self.view layoutIfNeeded];
            return;
        }
        chosenPort = (uint16_t)pval;
    }

    K93DeskHostProfile draft = [self currentDraftProfile];
    draft.port = chosenPort;

    NSString *rawAddr = [self.addressTextField.text stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (draft.wired_usb_loopback && rawAddr.length == 0) {
        k93_desk_copy_nsstring(draft.address, sizeof(draft.address), @"127.0.0.1");
    } else {
        char cleanHost[K93_DESK_HOST_ADDR_MAX];
        memset(cleanHost, 0, sizeof(cleanHost));
        uint16_t parsedPort = chosenPort;
        if (k93_desk_sanitize_host_endpoint(rawAddr.UTF8String ?: "",
                                            cleanHost,
                                            sizeof(cleanHost),
                                            &parsedPort) != 0) {
            self.errorMessage = @"Enter a valid hostname, IP address, or URI (e.g. mac.local or 192.0.2.10).";
            k93_desk_hosts_secure_zero(&draft, sizeof(draft));
            [self.view setNeedsLayout];
            [self.view layoutIfNeeded];
            return;
        }
        strncpy(draft.address, cleanHost, sizeof(draft.address) - 1u);
        draft.address[sizeof(draft.address) - 1u] = '\0';
        draft.port = parsedPort;
    }

    self.errorMessage = nil;
    void (^saveBlock)(const K93DeskHostProfile *) = [self.onSaveProfile copy];
    self.onSaveProfile = nil;
    self.onCancelEdit = nil;
    [self dismissOverlayWithCompletion:^{
        if (saveBlock) {
            saveBlock(&draft);
        }
    }];
}

- (BOOL)textFieldShouldReturn:(UITextField *)textField {
    if (textField == self.nameTextField) {
        [self.addressTextField becomeFirstResponder];
    } else if (textField == self.addressTextField) {
        [self.portTextField becomeFirstResponder];
    } else {
        [self handleSaveTap:textField];
    }
    return YES;
}

@end

#pragma mark - K93DeskDiscoveredCardView

@interface K93DeskDiscoveredCardView : UIView
@property (nonatomic, strong) K93LANDiscoveredService *service;
@property (nonatomic, strong) UIImageView *bgView;
@property (nonatomic, strong) UILabel *nameLabel;
@property (nonatomic, strong) UILabel *endpointLabel;
@property (nonatomic, strong) UILabel *detailLabel;
@property (nonatomic, strong) K93StatusBadgeView *protocolBadge;
@property (nonatomic, strong) K93StatusBadgeView *modeBadge;
@property (nonatomic, strong) UIButton *connectButton;
@property (nonatomic, strong) UIButton *saveButton;
@property (nonatomic, copy, nullable) void (^onConnect)(K93LANDiscoveredService *service);
@property (nonatomic, copy, nullable) void (^onSave)(K93LANDiscoveredService *service);
- (void)configureWithService:(K93LANDiscoveredService *)service
                     profile:(const K93DeskHostProfile *)profile
                alreadySaved:(BOOL)alreadySaved
             protocolEnabled:(BOOL)protoEnabled
                       theme:(K93Theme *)theme;
@end

@implementation K93DeskDiscoveredCardView

- (instancetype)initWithFrame:(CGRect)frame theme:(K93Theme *)theme {
    self = [super initWithFrame:frame];
    if (self) {
        self.opaque = NO;
        _bgView = [[UIImageView alloc] initWithImage:[K93GlassAssetFactory cardImageForTheme:theme]];
        _bgView.userInteractionEnabled = NO;
        [self addSubview:_bgView];

        _nameLabel = [[UILabel alloc] initWithFrame:CGRectZero];
        _nameLabel.font = [UIFont boldSystemFontOfSize:15.0f];
        _nameLabel.lineBreakMode = NSLineBreakByTruncatingTail;
        [self addSubview:_nameLabel];

        _endpointLabel = [[UILabel alloc] initWithFrame:CGRectZero];
        _endpointLabel.font = [UIFont fontWithName:@"Menlo" size:12.0f] ?: [UIFont systemFontOfSize:12.0f];
        _endpointLabel.lineBreakMode = NSLineBreakByTruncatingTail;
        [self addSubview:_endpointLabel];

        _detailLabel = [[UILabel alloc] initWithFrame:CGRectZero];
        _detailLabel.font = [UIFont systemFontOfSize:11.5f];
        _detailLabel.lineBreakMode = NSLineBreakByTruncatingTail;
        [self addSubview:_detailLabel];

        _protocolBadge = [[K93StatusBadgeView alloc] initWithText:@"LAN"
                                                            level:K93SemanticLevelInfo
                                                            theme:theme];
        [self addSubview:_protocolBadge];

        _modeBadge = [[K93StatusBadgeView alloc] initWithText:@"OPEN LAN"
                                                        level:K93SemanticLevelNeutral
                                                        theme:theme];
        [self addSubview:_modeBadge];

        _connectButton = k93_desk_hosts_make_pill_button(@"Connect", @"play", theme, NO);
        [_connectButton addTarget:self action:@selector(handleConnectTap) forControlEvents:UIControlEventTouchUpInside];
        [self addSubview:_connectButton];

        _saveButton = k93_desk_hosts_make_pill_button(@"Add", @"plus", theme, NO);
        [_saveButton addTarget:self action:@selector(handleSaveTap) forControlEvents:UIControlEventTouchUpInside];
        [self addSubview:_saveButton];
    }
    return self;
}

- (void)configureWithService:(K93LANDiscoveredService *)service
                     profile:(const K93DeskHostProfile *)profile
                alreadySaved:(BOOL)alreadySaved
             protocolEnabled:(BOOL)protoEnabled
                       theme:(K93Theme *)theme {
    if (!service || !profile) return;
    self.service = service;
    self.bgView.image = [K93GlassAssetFactory cardImageForTheme:theme];

    NSString *name = [NSString stringWithUTF8String:profile->name];
    NSString *addr = [NSString stringWithUTF8String:profile->address];
    NSString *protoName = [NSString stringWithUTF8String:k93_desk_protocol_name(profile->protocol)];

    self.nameLabel.text = name.length ? name : service.name;
    self.nameLabel.textColor = theme.primaryOnGlassColor;

    self.endpointLabel.text = [NSString stringWithFormat:@"%@:%u", addr, (unsigned)profile->port];
    self.endpointLabel.textColor = theme.accentOnGlassColor;

    NSString *authTxt = [service txtValueForKey:@"auth"];
    BOOL authReq = NO;
    BOOL hasAuthHint = k93_desk_parse_txt_bool(authTxt, &authReq);
    NSString *tlsDesc = profile->tls_enabled ? @"TLS ON" : @"Open LAN (TLS OFF)";
    self.detailLabel.text = [NSString stringWithFormat:@"%@ | %@%@",
                             service.serviceType,
                             tlsDesc,
                             (hasAuthHint && authReq) ? @" | Token Auth" : @""];
    self.detailLabel.textColor = theme.secondaryOnGlassColor;

    self.protocolBadge.text = protoName;
    self.protocolBadge.level = k93_desk_level_for_protocol(profile->protocol);
    [self.protocolBadge applyTheme:theme];

    if (!protoEnabled) {
        self.modeBadge.text = @"DISABLED";
        self.modeBadge.level = K93SemanticLevelWarning;
    } else if (alreadySaved) {
        self.modeBadge.text = @"SAVED";
        self.modeBadge.level = K93SemanticLevelSuccess;
    } else {
        self.modeBadge.text = profile->tls_enabled ? @"TLS" : @"OPEN LAN";
        self.modeBadge.level = K93SemanticLevelInfo;
    }
    [self.modeBadge applyTheme:theme];

    UIImage *pill = [K93GlassAssetFactory pillImageForTheme:theme];
    [self.connectButton setBackgroundImage:pill forState:UIControlStateNormal];
    [self.connectButton setTitleColor:theme.primaryOnGlassColor forState:UIControlStateNormal];
    [self.connectButton setImage:[K93GlassAssetFactory vectorIconNamed:@"play" size:13.0f color:theme.accentOnGlassColor]
                        forState:UIControlStateNormal];
    self.connectButton.enabled = protoEnabled;
    self.connectButton.alpha = protoEnabled ? 1.0f : 0.45f;

    [self.saveButton setBackgroundImage:pill forState:UIControlStateNormal];
    [self.saveButton setTitle:(alreadySaved ? @"Saved" : @"Add") forState:UIControlStateNormal];
    [self.saveButton setTitleColor:theme.primaryOnGlassColor forState:UIControlStateNormal];
    [self.saveButton setImage:[K93GlassAssetFactory vectorIconNamed:(alreadySaved ? @"check" : @"plus")
                                                               size:13.0f
                                                              color:theme.accentOnGlassColor]
                     forState:UIControlStateNormal];
    self.saveButton.enabled = !alreadySaved;
    self.saveButton.alpha = alreadySaved ? 0.65f : 1.0f;

    [self setNeedsLayout];
}

- (void)layoutSubviews {
    [super layoutSubviews];
    CGRect b = self.bounds;
    CGFloat w = floorf((float)CGRectGetWidth(b));
    CGFloat h = floorf((float)CGRectGetHeight(b));
    if (w < 60.0f || h < 60.0f) return;

    self.bgView.frame = b;

    CGFloat pad = 12.0f;
    CGSize protoSz = [self.protocolBadge sizeThatFits:CGSizeMake(120.0f, 22.0f)];
    CGFloat protoW = ceilf((float)MAX(protoSz.width, 60.0f));
    CGSize modeSz = [self.modeBadge sizeThatFits:CGSizeMake(120.0f, 22.0f)];
    CGFloat modeW = ceilf((float)MAX(modeSz.width, 58.0f));

    CGFloat badgesW = protoW + 6.0f + modeW;
    CGFloat titleW = MAX(80.0f, w - pad * 2.0f - badgesW - 8.0f);

    self.nameLabel.frame = CGRectMake(pad, 10.0f, floorf((float)titleW), 20.0f);
    self.modeBadge.frame = CGRectMake(floorf((float)(w - pad - modeW)), 9.0f, modeW, 22.0f);
    self.protocolBadge.frame = CGRectMake(floorf((float)(w - pad - modeW - 6.0f - protoW)), 9.0f, protoW, 22.0f);

    self.endpointLabel.frame = CGRectMake(pad, 33.0f, w - pad * 2.0f, 17.0f);
    self.detailLabel.frame = CGRectMake(pad, 52.0f, w - pad * 2.0f, 16.0f);

    CGFloat btnH = 34.0f;
    CGFloat btnY = floorf((float)(h - 10.0f - btnH));
    CGFloat gap = 8.0f;
    CGFloat saveW = 86.0f;
    CGFloat connW = MAX(96.0f, w - pad * 2.0f - saveW - gap);
    self.connectButton.frame = CGRectMake(pad, btnY, floorf((float)connW), btnH);
    self.saveButton.frame = CGRectMake(floorf((float)(w - pad - saveW)), btnY, saveW, btnH);
}

- (void)handleConnectTap {
    if (self.onConnect && self.service) {
        self.onConnect(self.service);
    }
}

- (void)handleSaveTap {
    if (self.onSave && self.service) {
        self.onSave(self.service);
    }
}

@end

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
                sessionState:(K93DeskHostCardSessionState)sessionState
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

        _stateBadge = [[K93StatusBadgeView alloc] initWithText:@"LAN READY"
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
                sessionState:(K93DeskHostCardSessionState)sessionState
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

    NSString *credNote = k93_desk_profile_needs_credentials_prompt(profile)
        ? @" | Credentials on Connect"
        : @"";
    self.presetLabel.text = [NSString stringWithFormat:@"Preset: %@%@%@",
                             preset,
                             profile->wired_usb_loopback ? @" [Wired USB]" : @"",
                             credNote];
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

    /* Honest badges: green LIVE ONLY when streaming, blue CONNECTING ONLY while connecting. */
    if (sessionState == K93DeskHostCardSessionStateStreaming) {
        self.stateBadge.text = @"LIVE";
        self.stateBadge.level = K93SemanticLevelSuccess;
    } else if (sessionState == K93DeskHostCardSessionStateConnecting) {
        self.stateBadge.text = @"CONNECTING";
        self.stateBadge.level = K93SemanticLevelInfo;
    } else if (!protoEnabled) {
        self.stateBadge.text = @"DISABLED";
        self.stateBadge.level = K93SemanticLevelWarning;
    } else if (profile->preset == K93_DESK_PRESET_MACOS_SCREEN_SHARING && !profile->tls_enabled) {
        self.stateBadge.text = @"ARD READY";
        self.stateBadge.level = K93SemanticLevelNeutral;
    } else {
        self.stateBadge.text = profile->tls_enabled ? @"TLS READY" : @"LAN READY";
        self.stateBadge.level = K93SemanticLevelNeutral;
    }
    [self.stateBadge applyTheme:theme];

    UIImage *pill = [K93GlassAssetFactory pillImageForTheme:theme];
    [self.connectButton setBackgroundImage:pill forState:UIControlStateNormal];
    [self.wolButton setBackgroundImage:pill forState:UIControlStateNormal];
    [self.editButton setBackgroundImage:pill forState:UIControlStateNormal];

    if (sessionState == K93DeskHostCardSessionStateStreaming) {
        [self.connectButton setTitle:@"Disconnect" forState:UIControlStateNormal];
        [self.connectButton setTitleColor:theme.destructiveOnGlassColor forState:UIControlStateNormal];
        [self.connectButton setImage:[K93GlassAssetFactory vectorIconNamed:@"stop" size:14.0f color:theme.destructiveOnGlassColor]
                            forState:UIControlStateNormal];
    } else if (sessionState == K93DeskHostCardSessionStateConnecting) {
        [self.connectButton setTitle:@"Cancel" forState:UIControlStateNormal];
        [self.connectButton setTitleColor:theme.destructiveOnGlassColor forState:UIControlStateNormal];
        [self.connectButton setImage:[K93GlassAssetFactory vectorIconNamed:@"close" size:14.0f color:theme.destructiveOnGlassColor]
                            forState:UIControlStateNormal];
    } else {
        [self.connectButton setTitle:@"Connect" forState:UIControlStateNormal];
        [self.connectButton setTitleColor:theme.primaryOnGlassColor forState:UIControlStateNormal];
        [self.connectButton setImage:[K93GlassAssetFactory vectorIconNamed:@"play" size:14.0f color:theme.accentOnGlassColor]
                            forState:UIControlStateNormal];
    }
    self.connectButton.enabled = protoEnabled || (sessionState != K93DeskHostCardSessionStateIdle);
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
    CGFloat protoW = ceilf((float)MAX(protoSz.width, 64.0f));
    CGSize stateSz = [self.stateBadge sizeThatFits:CGSizeMake(150.0f, 24.0f)];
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

@interface K93DeskHostsViewController () <K93LANDiscoveryDelegate>
@property (nonatomic, strong, readwrite) K93DeskSessionManager *sessionManager;
@property (nonatomic, copy, readwrite) NSString *storeFilePath;
@property (nonatomic, strong, readwrite) K93DeskHostSecrets *hostSecrets;
@property (nonatomic, assign, readwrite) NSUInteger migratedCredentialsCount;
@property (nonatomic, strong, readwrite) K93LANDiscovery *lanDiscovery;

@property (nonatomic, strong) UIView *headerContainer;
@property (nonatomic, strong) UILabel *headerTitleLabel;
@property (nonatomic, strong) UILabel *headerSubtitleLabel;
@property (nonatomic, strong) UIButton *addHostButton;
@property (nonatomic, strong) UIButton *presetsButton;
@property (nonatomic, strong) UIButton *wolQuickButton;

@property (nonatomic, strong) UIScrollView *presetRibbonScroll;
@property (nonatomic, strong) NSMutableArray<UIButton *> *presetRibbonButtons;

@property (nonatomic, strong) UIScrollView *cardsScrollView;
@property (nonatomic, strong) UIView *lanSectionHeaderView;
@property (nonatomic, strong) UILabel *lanSectionTitleLabel;
@property (nonatomic, strong) K93StatusBadgeView *lanSectionBadge;
@property (nonatomic, strong) UIButton *lanRescanButton;
@property (nonatomic, strong) NSMutableArray<K93DeskDiscoveredCardView *> *discoveredCardViews;
@property (nonatomic, strong) UILabel *savedSectionTitleLabel;
@property (nonatomic, strong) NSMutableArray<K93DeskHostCardView *> *cardViews;

/* Clean first-launch empty state card (replaces legacy fake pre-seeded hosts) */
@property (nonatomic, strong) UIView *emptyStateCard;
@property (nonatomic, strong) UIImageView *emptyStateBgView;
@property (nonatomic, strong) UIImageView *emptyStateIconView;
@property (nonatomic, strong) UILabel *emptyStateTitleLabel;
@property (nonatomic, strong) UILabel *emptyStateDetailLabel;
@property (nonatomic, strong) UIButton *emptyMacPresetButton;
@property (nonatomic, strong) UIButton *emptyAddHostButton;

/* Guard against duplicate/recursive credentials prompt sheets */
@property (nonatomic, assign) BOOL credentialsPromptActive;
@property (nonatomic, weak, nullable) K93OverlayViewController *activeCredentialsPrompt;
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
        BOOL customPath = (storeFilePath.length > 0);
        _storeFilePath = customPath ? [storeFilePath copy] : k93_desk_default_store_path();
        _hostSecrets = customPath
            ? [K93DeskHostSecrets isolatedSecretsForStorePath:_storeFilePath]
            : [K93DeskHostSecrets sharedSecrets];
        _theme = theme ?: [K93Theme currentTheme];
        _topContentInset = 76.0f;
        _cardViews = [NSMutableArray array];
        _discoveredCardViews = [NSMutableArray array];
        _presetRibbonButtons = [NSMutableArray array];

        _lanDiscovery = [[K93LANDiscovery alloc] init];
        _lanDiscovery.delegate = self;

        k93_desk_host_store_init(&_hostStore);
        size_t migrated = 0u;
        int rc = [_hostSecrets loadStore:&_hostStore
                                fromPath:_storeFilePath
                           migratedCount:&migrated];
        _migratedCredentialsCount = (NSUInteger)migrated;
        if (rc != 0) {
            /* Never auto-seed fake IPs on normal launch; leave store cleanly empty. */
            k93_desk_host_store_init(&_hostStore);
        }

        [[NSNotificationCenter defaultCenter] addObserver:self
                                                 selector:@selector(handleDisableTLSNotification:)
                                                     name:K93DeskHostDidRequestDisableTLSNotification
                                                   object:nil];
    }
    return self;
}

- (void)dealloc {
    [[NSNotificationCenter defaultCenter] removeObserver:self];
    _lanDiscovery.delegate = nil;
    [_lanDiscovery stopBrowsing];
    k93_desk_host_store_clear(&_hostStore);
}

- (K93DeskHostStore *)hostStorePointer {
    return &_hostStore;
}

- (BOOL)saveHostStore {
    return [self.hostSecrets saveStore:&_hostStore toPath:self.storeFilePath];
}

- (NSArray<K93LANDiscoveredService *> *)discoveredLANServices {
    return self.lanDiscovery.discoveredServices ?: @[];
}

- (void)startLANDiscovery {
    if (!self.lanDiscovery) return;
    if (!self.lanDiscovery.isBrowsing) {
        [self.lanDiscovery startBrowsingForServiceTypes:@[
            K93LANServiceTypeK93Beam,
            K93LANServiceTypeRFB,
            K93LANServiceTypeRDP,
            K93LANServiceTypeNVStream
        ]];
    }
    [self reloadDiscoveredLANSection];
}

- (void)stopLANDiscovery {
    [self.lanDiscovery stopBrowsing];
    [self reloadDiscoveredLANSection];
}

- (BOOL)buildProfile:(K93DeskHostProfile *)outProfile
fromDiscoveredService:(K93LANDiscoveredService *)service {
    if (!outProfile || !service) {
        return NO;
    }

    NSString *normType = [K93LANDiscovery normalizedServiceType:service.serviceType];
    K93DeskHostPreset preset = K93_DESK_PRESET_K93BEAM_LAN;

    if ([normType isEqualToString:K93LANServiceTypeK93Beam]) {
        preset = K93_DESK_PRESET_K93BEAM_LAN;
    } else if ([normType isEqualToString:K93LANServiceTypeRFB]) {
        NSString *lcName = [service.name lowercaseString] ?: @"";
        NSString *lcServer = [[service txtValueForKey:@"server"] lowercaseString] ?: @"";
        BOOL txtTls = NO;
        BOOL hasTxtTls = k93_desk_parse_txt_bool([service txtValueForKey:@"tls"], &txtTls);
        if ([lcName rangeOfString:@"wayvnc"].location != NSNotFound ||
            [lcServer rangeOfString:@"wayvnc"].location != NSNotFound) {
            preset = K93_DESK_PRESET_WAYVNC;
        } else if ([lcName rangeOfString:@"pikvm"].location != NSNotFound ||
                   [lcServer rangeOfString:@"pikvm"].location != NSNotFound) {
            preset = K93_DESK_PRESET_PIKVM;
        } else if (hasTxtTls && txtTls) {
            preset = K93_DESK_PRESET_TIGERVNC;
        } else {
            preset = K93_DESK_PRESET_MACOS_SCREEN_SHARING;
        }
    } else if ([normType isEqualToString:K93LANServiceTypeRDP]) {
        preset = K93_DESK_PRESET_WINDOWS_RDP;
    } else if ([normType isEqualToString:K93LANServiceTypeNVStream]) {
        preset = K93_DESK_PRESET_SUNSHINE_APOLLO;
    } else {
        return NO;
    }

    k93_desk_host_profile_init_preset(outProfile, preset);
    outProfile->width = _hostStore.settings.default_width;
    outProfile->height = _hostStore.settings.default_height;
    outProfile->tls_allow_tofu = _hostStore.settings.tls_tofu_enabled;
    outProfile->adaptive_idle_dropper = _hostStore.settings.adaptive_idle_dropper;
    if (preset != K93_DESK_PRESET_MACOS_SCREEN_SHARING) {
        outProfile->still_444_refinement = _hostStore.settings.still_444_enabled;
    }

    /* Protocol-correct TLS default (K93Beam LAN MUST default tls_enabled = false!). */
    outProfile->tls_enabled = k93_desk_preset_default_tls(preset);
    if (preset == K93_DESK_PRESET_K93BEAM_LAN) {
        outProfile->tls_enabled = false;
    }
    BOOL txtTlsFlag = NO;
    if (k93_desk_parse_txt_bool([service txtValueForKey:@"tls"], &txtTlsFlag)) {
        outProfile->tls_enabled = txtTlsFlag ? true : false;
    }

    /* Resolve best address (prefer IPv4, fallback IPv6 or hostName without trailing '.'). */
    NSString *rawAddr = service.ipv4Address;
    if (rawAddr.length == 0) rawAddr = service.ipv6Address;
    if (rawAddr.length == 0) rawAddr = k93_desk_strip_trailing_dot(service.hostName);
    if (rawAddr.length == 0) rawAddr = k93_desk_strip_trailing_dot(service.resolvedAddress);

    char cleanHost[K93_DESK_HOST_ADDR_MAX];
    memset(cleanHost, 0, sizeof(cleanHost));
    uint16_t parsedPort = service.port;
    if (parsedPort == 0u) {
        NSString *txtPortStr = [service txtValueForKey:@"port"];
        if (txtPortStr.length > 0) {
            long pv = strtol(txtPortStr.UTF8String, NULL, 10);
            if (pv >= 1 && pv <= 65535) {
                parsedPort = (uint16_t)pv;
            }
        }
    }
    if (parsedPort == 0u) {
        parsedPort = k93_desk_preset_default_port(preset);
    }

    if (rawAddr.length == 0 ||
        k93_desk_sanitize_host_endpoint(rawAddr.UTF8String, cleanHost, sizeof(cleanHost), &parsedPort) != 0) {
        return NO;
    }
    k93_desk_copy_nsstring(outProfile->address, sizeof(outProfile->address), [NSString stringWithUTF8String:cleanHost]);
    outProfile->port = parsedPort;

    NSString *displayName = [service.name stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (displayName.length == 0) {
        displayName = [[service txtValueForKey:@"host"] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    }
    if (displayName.length == 0) {
        displayName = [NSString stringWithUTF8String:k93_desk_preset_name(preset)];
    }
    k93_desk_copy_nsstring(outProfile->name, sizeof(outProfile->name), displayName);
    k93_desk_host_profile_clamp(outProfile);
    return YES;
}

- (BOOL)addOrConnectDiscoveredService:(K93LANDiscoveredService *)service
                   connectImmediately:(BOOL)connectImmediately
                           assignedId:(char * _Nullable)outId
                        assignedIdCap:(size_t)outIdCap {
    if (outId && outIdCap > 0u) {
        outId[0] = '\0';
    }
    K93DeskHostProfile prof;
    memset(&prof, 0, sizeof(prof));
    if (![self buildProfile:&prof fromDiscoveredService:service]) {
        [self notifyToast:@"Waiting for LAN host address to resolve..." icon:@"network"];
        return NO;
    }

    char matchedId[K93_DESK_HOST_ID_MAX];
    memset(matchedId, 0, sizeof(matchedId));
    BOOL exists = (k93_desk_host_store_find_by_endpoint(&_hostStore,
                                                        prof.protocol,
                                                        prof.address,
                                                        prof.port,
                                                        matchedId,
                                                        sizeof(matchedId)) == 0);
    if (!exists) {
        BOOL saved = [self upsertAndPersistProfile:&prof
                                        assignedId:matchedId
                                     assignedIdCap:sizeof(matchedId)
                                         showToast:!connectImmediately];
        k93_desk_hosts_secure_zero(&prof, sizeof(prof));
        if (!saved || matchedId[0] == '\0') {
            return NO;
        }
    } else {
        k93_desk_hosts_secure_zero(&prof, sizeof(prof));
        if (!connectImmediately) {
            [self notifyToast:@"Host already in Saved Hosts" icon:@"check"];
        }
    }

    if (outId && outIdCap > 0u) {
        strncpy(outId, matchedId, outIdCap - 1u);
        outId[outIdCap - 1u] = '\0';
    }

    if (connectImmediately) {
        [self handleConnectForHostId:[NSString stringWithUTF8String:matchedId]];
    }
    return YES;
}

- (BOOL)setTLSEnabled:(BOOL)tlsEnabled forHostId:(NSString *)hostId {
    if (hostId.length == 0) return NO;
    const K93DeskHostProfile *fresh = k93_desk_host_store_find(&_hostStore, hostId.UTF8String);
    if (!fresh) return NO;

    K93DeskHostProfile updated = *fresh;
    updated.tls_enabled = tlsEnabled ? true : false;
    BOOL ok = [self upsertAndPersistProfile:&updated assignedId:NULL assignedIdCap:0 showToast:NO];
    k93_desk_hosts_secure_zero(&updated, sizeof(updated));
    return ok;
}

- (void)handleDisableTLSNotification:(NSNotification *)note {
    NSString *hostId = note.userInfo[K93DeskHostIdUserInfoKey];
    if (![hostId isKindOfClass:[NSString class]] || hostId.length == 0) {
        return;
    }
    if (![NSThread isMainThread]) {
        __weak typeof(self) weakSelf = self;
        dispatch_async(dispatch_get_main_queue(), ^{
            [weakSelf setTLSEnabled:NO forHostId:hostId];
        });
        return;
    }
    [self setTLSEnabled:NO forHostId:hostId];
}

- (void)seedDemoHostsIfEmpty {
    if (k93_desk_host_store_count(&_hostStore) == 0u) {
        k93_desk_host_store_seed_defaults(&_hostStore);
        [self saveHostStore];
        [self reloadHosts];
    }
}

- (BOOL)hasAnyDemoHosts {
    size_t count = k93_desk_host_store_count(&_hostStore);
    for (size_t i = 0u; i < count; i++) {
        K93DeskHostProfile p;
        if (k93_desk_host_store_get(&_hostStore, i, &p) == 0) {
            bool isDemo = k93_desk_host_profile_is_demo(&p);
            k93_desk_hosts_secure_zero(&p, sizeof(p));
            if (isDemo) {
                return YES;
            }
        }
    }
    return NO;
}

- (size_t)clearSampleHosts {
    size_t removed = k93_desk_host_store_clear_demo_hosts(&_hostStore);
    if (removed > 0u) {
        [self saveHostStore];
        [self reloadHosts];
        NSString *msg = [NSString stringWithFormat:@"Cleared %lu sample host%s",
                         (unsigned long)removed,
                         (removed == 1u ? "" : "s")];
        [self notifyToast:msg icon:@"trash"];
    } else {
        [self notifyToast:@"No sample hosts to clear" icon:@"info"];
    }
    return removed;
}

- (BOOL)updateSavedCredentialsForHostId:(NSString *)hostId
                               username:(nullable NSString *)username
                               password:(nullable NSString *)password {
    if (hostId.length == 0) return NO;
    const K93DeskHostProfile *fresh = k93_desk_host_store_find(&_hostStore, hostId.UTF8String);
    if (!fresh) return NO;

    K93DeskHostProfile updated = *fresh;
    if (username != nil) {
        NSString *trimmedUser =
            [username stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
        k93_desk_copy_nsstring(updated.username, sizeof(updated.username), trimmedUser);
    }
    if (password != nil && password.length > 0) {
        k93_desk_copy_nsstring(updated.credential_key, sizeof(updated.credential_key), password);
    }
    BOOL ok = [self upsertAndPersistProfile:&updated assignedId:NULL assignedIdCap:0 showToast:NO];
    k93_desk_hosts_secure_zero(&updated, sizeof(updated));
    return ok;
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

    /* Quick-Preset Ribbon (leading with macOS Screen Sharing ARD Type 30) */
    self.presetRibbonScroll = [[UIScrollView alloc] initWithFrame:CGRectZero];
    self.presetRibbonScroll.showsHorizontalScrollIndicator = NO;
    self.presetRibbonScroll.showsVerticalScrollIndicator = NO;
    self.presetRibbonScroll.alwaysBounceHorizontal = YES;
    [self.view addSubview:self.presetRibbonScroll];

    static const K93DeskHostPreset kQuickPresets[9] = {
        K93_DESK_PRESET_MACOS_SCREEN_SHARING,
        K93_DESK_PRESET_VIBEPOLLO,
        K93_DESK_PRESET_FOUNDATION_SUNSHINE,
        K93_DESK_PRESET_WINDOWS_RDP,
        K93_DESK_PRESET_MAC_RDP,
        K93_DESK_PRESET_HYPR_RDP,
        K93_DESK_PRESET_WAYVNC,
        K93_DESK_PRESET_RUSTDESK_OSS,
        K93_DESK_PRESET_K93BEAM_LAN
    };
    static NSString * const kQuickTitles[9] = {
        @"+ macOS Screen Sharing",
        @"+ Vibepollo",
        @"+ Foundation-Sunshine",
        @"+ Windows RDP",
        @"+ macrdp/ClawTank",
        @"+ hypr-rdp/waydesk",
        @"+ wayvnc/Pi-KVM",
        @"+ RustDesk",
        @"+ K93Beam LAN"
    };

    for (NSInteger i = 0; i < 9; i++) {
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

    /* Live Bonjour "Discovered on LAN" section header */
    self.lanSectionHeaderView = [[UIView alloc] initWithFrame:CGRectZero];
    self.lanSectionHeaderView.backgroundColor = [UIColor clearColor];
    [self.cardsScrollView addSubview:self.lanSectionHeaderView];

    self.lanSectionTitleLabel = [[UILabel alloc] initWithFrame:CGRectZero];
    self.lanSectionTitleLabel.font = [UIFont boldSystemFontOfSize:12.5f];
    self.lanSectionTitleLabel.text = @"DISCOVERED ON LAN";
    self.lanSectionTitleLabel.textColor = self.theme.secondaryOnGlassColor;
    [self.lanSectionHeaderView addSubview:self.lanSectionTitleLabel];

    self.lanSectionBadge = [[K93StatusBadgeView alloc] initWithText:@"BONJOUR"
                                                              level:K93SemanticLevelNeutral
                                                              theme:self.theme];
    [self.lanSectionHeaderView addSubview:self.lanSectionBadge];

    self.lanRescanButton = k93_desk_hosts_make_pill_button(@"Rescan", @"refresh", self.theme, NO);
    self.lanRescanButton.titleLabel.font = [UIFont fontWithName:@"HelveticaNeue-Medium" size:12.0f]
                                        ?: [UIFont boldSystemFontOfSize:12.0f];
    [self.lanRescanButton addTarget:self action:@selector(handleRescanLANTapped) forControlEvents:UIControlEventTouchUpInside];
    [self.lanSectionHeaderView addSubview:self.lanRescanButton];

    self.savedSectionTitleLabel = [[UILabel alloc] initWithFrame:CGRectZero];
    self.savedSectionTitleLabel.font = [UIFont boldSystemFontOfSize:12.5f];
    self.savedSectionTitleLabel.text = @"SAVED HOSTS";
    self.savedSectionTitleLabel.textColor = self.theme.secondaryOnGlassColor;
    [self.cardsScrollView addSubview:self.savedSectionTitleLabel];

    /* Clean specular empty state card shown when no saved hosts exist */
    self.emptyStateCard = [[UIView alloc] initWithFrame:CGRectZero];
    self.emptyStateCard.opaque = NO;
    self.emptyStateCard.hidden = YES;
    [self.cardsScrollView addSubview:self.emptyStateCard];

    self.emptyStateBgView = [[UIImageView alloc] initWithImage:[K93GlassAssetFactory sheetCardImageForTheme:self.theme]];
    self.emptyStateBgView.userInteractionEnabled = NO;
    [self.emptyStateCard addSubview:self.emptyStateBgView];

    self.emptyStateIconView = [[UIImageView alloc] initWithImage:[K93GlassAssetFactory vectorIconNamed:@"server"
                                                                                                  size:28.0f
                                                                                                 color:self.theme.accentOnGlassColor]];
    self.emptyStateIconView.contentMode = UIViewContentModeCenter;
    [self.emptyStateCard addSubview:self.emptyStateIconView];

    self.emptyStateTitleLabel = [[UILabel alloc] initWithFrame:CGRectZero];
    self.emptyStateTitleLabel.textAlignment = NSTextAlignmentCenter;
    self.emptyStateTitleLabel.font = [UIFont boldSystemFontOfSize:18.0f];
    self.emptyStateTitleLabel.text = @"No Saved Hosts Yet";
    self.emptyStateTitleLabel.textColor = self.theme.primaryOnGlassColor;
    [self.emptyStateCard addSubview:self.emptyStateTitleLabel];

    self.emptyStateDetailLabel = [[UILabel alloc] initWithFrame:CGRectZero];
    self.emptyStateDetailLabel.textAlignment = NSTextAlignmentCenter;
    self.emptyStateDetailLabel.numberOfLines = 0;
    self.emptyStateDetailLabel.font = [UIFont systemFontOfSize:13.5f];
    self.emptyStateDetailLabel.text = @"Tap a Preset Above or '+ Add Host' to Connect.\nPaste hostnames, IP addresses, or URIs like vnc://host.local/ seamlessly.";
    self.emptyStateDetailLabel.textColor = self.theme.secondaryOnGlassColor;
    [self.emptyStateCard addSubview:self.emptyStateDetailLabel];

    self.emptyMacPresetButton = k93_desk_hosts_make_pill_button(@"+ macOS Screen Sharing", @"code", self.theme, NO);
    [self.emptyMacPresetButton addTarget:self action:@selector(handleEmptyMacOSTapped) forControlEvents:UIControlEventTouchUpInside];
    [self.emptyStateCard addSubview:self.emptyMacPresetButton];

    self.emptyAddHostButton = k93_desk_hosts_make_pill_button(@"+ Add Host", @"plus", self.theme, NO);
    [self.emptyAddHostButton addTarget:self action:@selector(handleAddHostTapped:) forControlEvents:UIControlEventTouchUpInside];
    [self.emptyStateCard addSubview:self.emptyAddHostButton];

    NSNotificationCenter *nc = [NSNotificationCenter defaultCenter];
    [nc addObserver:self selector:@selector(handleStateOrPluginNotification:) name:K93DeskSessionDidChangeStateNotification object:nil];
    [nc addObserver:self selector:@selector(handleStateOrPluginNotification:) name:K93PluginRegistryDidChangeNotification object:nil];

    [self reloadHosts];
}

- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    [self startLANDiscovery];
}

- (void)viewWillDisappear:(BOOL)animated {
    [super viewWillDisappear:animated];
    [self stopLANDiscovery];
}

#pragma mark - K93LANDiscoveryDelegate

- (void)lanDiscovery:(K93LANDiscovery *)discovery
   didUpdateServices:(NSArray<K93LANDiscoveredService *> *)services {
    (void)discovery;
    (void)services;
    [self reloadDiscoveredLANSection];
}

- (void)lanDiscovery:(K93LANDiscovery *)discovery
    didFailWithError:(NSError *)error
         serviceType:(nullable NSString *)serviceType {
    (void)discovery;
    (void)error;
    (void)serviceType;
    [self reloadDiscoveredLANSection];
}

- (void)handleRescanLANTapped {
    [self.lanDiscovery reset];
    [self startLANDiscovery];
    [self notifyToast:@"Scanning LAN for K93Beam, VNC, RDP & Moonlight..." icon:@"wifi"];
}

- (void)reloadDiscoveredLANSection {
    if (!self.isViewLoaded) return;

    for (K93DeskDiscoveredCardView *card in self.discoveredCardViews) {
        [card removeFromSuperview];
    }
    [self.discoveredCardViews removeAllObjects];

    NSArray<K93LANDiscoveredService *> *services = self.discoveredLANServices;
    __weak typeof(self) weakSelf = self;

    for (K93LANDiscoveredService *svc in services) {
        K93DeskHostProfile prof;
        memset(&prof, 0, sizeof(prof));
        if (![self buildProfile:&prof fromDiscoveredService:svc]) {
            continue;
        }
        BOOL saved = (k93_desk_host_store_find_by_endpoint(&_hostStore,
                                                           prof.protocol,
                                                           prof.address,
                                                           prof.port,
                                                           NULL,
                                                           0u) == 0);
        BOOL protoEnabled = [self.sessionManager isProtocolEnabled:prof.protocol];

        K93DeskDiscoveredCardView *card = [[K93DeskDiscoveredCardView alloc] initWithFrame:CGRectZero theme:self.theme];
        [card configureWithService:svc
                           profile:&prof
                      alreadySaved:saved
                   protocolEnabled:protoEnabled
                             theme:self.theme];
        card.onConnect = ^(K93LANDiscoveredService *selected) {
            [weakSelf addOrConnectDiscoveredService:selected connectImmediately:YES assignedId:NULL assignedIdCap:0u];
        };
        card.onSave = ^(K93LANDiscoveredService *selected) {
            [weakSelf addOrConnectDiscoveredService:selected connectImmediately:NO assignedId:NULL assignedIdCap:0u];
        };
        [self.cardsScrollView addSubview:card];
        [self.discoveredCardViews addObject:card];
        k93_desk_hosts_secure_zero(&prof, sizeof(prof));
    }

    if (self.discoveredCardViews.count > 0) {
        self.lanSectionBadge.text = [NSString stringWithFormat:@"%lu FOUND", (unsigned long)self.discoveredCardViews.count];
        self.lanSectionBadge.level = K93SemanticLevelSuccess;
    } else if (self.lanDiscovery.isBrowsing) {
        self.lanSectionBadge.text = @"SCANNING";
        self.lanSectionBadge.level = K93SemanticLevelInfo;
    } else {
        self.lanSectionBadge.text = @"BONJOUR";
        self.lanSectionBadge.level = K93SemanticLevelNeutral;
    }
    [self.lanSectionBadge applyTheme:self.theme];

    [self.view setNeedsLayout];
    [self.view layoutIfNeeded];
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
    BOOL isStreaming = self.sessionManager.isStreaming;
    BOOL isConnecting = self.sessionManager.isConnecting;

    size_t count = k93_desk_host_store_count(&_hostStore);
    self.emptyStateCard.hidden = (count > 0u);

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

        K93DeskHostCardSessionState cardState = K93DeskHostCardSessionStateIdle;
        if (hasActive && activeProf.id[0] != '\0' && strcmp(activeProf.id, p.id) == 0) {
            if (isStreaming) {
                cardState = K93DeskHostCardSessionStateStreaming;
            } else if (isConnecting) {
                cardState = K93DeskHostCardSessionStateConnecting;
            }
        }
        BOOL protoEnabled = [self.sessionManager isProtocolEnabled:p.protocol];

        K93DeskHostCardView *card = [[K93DeskHostCardView alloc] initWithFrame:CGRectZero theme:self.theme];
        [card configureWithProfile:&p sessionState:cardState protocolEnabled:protoEnabled theme:self.theme];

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

    [self reloadDiscoveredLANSection];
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

    /* Responsive 2-column landscape / 1-column portrait scroll layout */
    CGFloat scrollY = ribbonY + ribbonH + 8.0f;
    CGFloat scrollH = MAX(80.0f, h - scrollY);
    self.cardsScrollView.frame = CGRectMake(0.0f, scrollY, w, scrollH);

    NSInteger cols = (w >= 800.0f) ? 2 : 1;
    CGFloat cardGap = 14.0f;
    CGFloat cardW = floorf((float)((w - pad * 2.0f - cardGap * (cols - 1)) / cols));

    /* Section 1: Discovered on LAN (Bonjour) */
    CGFloat cy = 2.0f;
    CGFloat lanHdrH = 34.0f;
    self.lanSectionHeaderView.frame = CGRectMake(pad, cy, w - pad * 2.0f, lanHdrH);
    CGFloat lhw = CGRectGetWidth(self.lanSectionHeaderView.bounds);
    CGFloat rescanW = 92.0f;
    self.lanRescanButton.frame = CGRectMake(floorf((float)(lhw - rescanW)), 2.0f, rescanW, 30.0f);
    CGSize lBadgeSz = [self.lanSectionBadge sizeThatFits:CGSizeMake(120.0f, 22.0f)];
    CGFloat lBadgeW = ceilf((float)MAX(lBadgeSz.width, 74.0f));
    CGSize lTitleSz = [self.lanSectionTitleLabel sizeThatFits:CGSizeMake(220.0f, 20.0f)];
    CGFloat lTitleW = ceilf((float)MIN(lTitleSz.width + 4.0f, MAX(80.0f, lhw - rescanW - lBadgeW - 20.0f)));
    self.lanSectionTitleLabel.frame = CGRectMake(2.0f, 7.0f, lTitleW, 20.0f);
    self.lanSectionBadge.frame = CGRectMake(lTitleW + 10.0f, 6.0f, lBadgeW, 22.0f);
    cy += lanHdrH + 6.0f;

    if (self.discoveredCardViews.count > 0) {
        CGFloat lanCardH = 114.0f;
        for (NSUInteger i = 0; i < self.discoveredCardViews.count; i++) {
            NSInteger col = (NSInteger)(i % (NSUInteger)cols);
            NSInteger row = (NSInteger)(i / (NSUInteger)cols);
            CGFloat cx = pad + col * (cardW + cardGap);
            CGFloat dy = cy + row * (lanCardH + 12.0f);
            self.discoveredCardViews[i].frame = CGRectMake(floorf((float)cx), floorf((float)dy), cardW, lanCardH);
        }
        NSInteger lanRows = (NSInteger)((self.discoveredCardViews.count + (NSUInteger)cols - 1u) / (NSUInteger)cols);
        cy += lanRows * (lanCardH + 12.0f) + 6.0f;
    }

    /* Section 2: Saved Hosts */
    BOOL showSavedHeader = (self.cardViews.count > 0 || self.discoveredCardViews.count > 0);
    self.savedSectionTitleLabel.hidden = !showSavedHeader;
    if (showSavedHeader) {
        self.savedSectionTitleLabel.frame = CGRectMake(pad + 2.0f, cy, w - pad * 2.0f, 20.0f);
        cy += 24.0f;
    }

    CGFloat cardH = 152.0f;
    for (NSUInteger i = 0; i < self.cardViews.count; i++) {
        NSInteger col = (NSInteger)(i % (NSUInteger)cols);
        NSInteger row = (NSInteger)(i / (NSUInteger)cols);
        CGFloat cx = pad + col * (cardW + cardGap);
        CGFloat dy = cy + row * (cardH + cardGap);
        self.cardViews[i].frame = CGRectMake(floorf((float)cx), floorf((float)dy), cardW, cardH);
    }

    NSInteger totalRows = (self.cardViews.count == 0) ? 0 : (NSInteger)((self.cardViews.count + (NSUInteger)cols - 1u) / (NSUInteger)cols);
    CGFloat savedBottom = cy + totalRows * (cardH + cardGap) + 20.0f;

    /* Centered empty-state card when host list is empty (strictly below LAN section so zero overlap) */
    CGFloat emptyW = MIN(560.0f, w - pad * 2.0f);
    CGFloat emptyH = 222.0f;
    CGFloat emptyY = floorf((float)MAX(cy + 12.0f, (scrollH - emptyH) * 0.36f));
    self.emptyStateCard.frame = CGRectMake(floorf((float)((w - emptyW) * 0.5f)), emptyY, emptyW, emptyH);
    self.emptyStateBgView.frame = self.emptyStateCard.bounds;
    self.emptyStateIconView.frame = CGRectMake(floorf((float)((emptyW - 36.0f) * 0.5f)), 20.0f, 36.0f, 32.0f);
    self.emptyStateTitleLabel.frame = CGRectMake(20.0f, 56.0f, emptyW - 40.0f, 24.0f);
    self.emptyStateDetailLabel.frame = CGRectMake(24.0f, 84.0f, emptyW - 48.0f, 64.0f);

    CGFloat macBtnW = 208.0f;
    CGFloat addBtnW = 136.0f;
    CGFloat eGap = 12.0f;
    CGFloat eStartX = floorf((float)((emptyW - (macBtnW + addBtnW + eGap)) * 0.5f));
    self.emptyMacPresetButton.frame = CGRectMake(eStartX, emptyH - 54.0f, macBtnW, 38.0f);
    self.emptyAddHostButton.frame = CGRectMake(eStartX + macBtnW + eGap, emptyH - 54.0f, addBtnW, 38.0f);

    CGFloat minContentBottom = self.emptyStateCard.hidden ? savedBottom : MAX(savedBottom, emptyY + emptyH + 20.0f);
    self.cardsScrollView.contentSize = CGSizeMake(w, MAX(scrollH, minContentBottom));
}

- (void)applyTheme:(K93Theme *)theme {
    if (!theme) return;
    self.theme = theme;
    if (!self.isViewLoaded || !self.addHostButton) return;
    self.view.backgroundColor = theme.canvasColor;
    self.headerTitleLabel.textColor = theme.primaryOnGlassColor;
    self.headerSubtitleLabel.textColor = theme.secondaryOnGlassColor;
    self.lanSectionTitleLabel.textColor = theme.secondaryOnGlassColor;
    self.savedSectionTitleLabel.textColor = theme.secondaryOnGlassColor;
    [self.lanSectionBadge applyTheme:theme];

    self.emptyStateBgView.image = [K93GlassAssetFactory sheetCardImageForTheme:theme];
    self.emptyStateIconView.image = [K93GlassAssetFactory vectorIconNamed:@"server" size:28.0f color:theme.accentOnGlassColor];
    self.emptyStateTitleLabel.textColor = theme.primaryOnGlassColor;
    self.emptyStateDetailLabel.textColor = theme.secondaryOnGlassColor;

    UIImage *pill = [K93GlassAssetFactory pillImageForTheme:theme];
    UIButton *hdrBtns[6] = {
        self.addHostButton, self.presetsButton, self.wolQuickButton,
        self.emptyMacPresetButton, self.emptyAddHostButton, self.lanRescanButton
    };
    NSString *hdrIcons[6] = { @"plus", @"grid", @"spark", @"code", @"plus", @"refresh" };
    for (size_t i = 0u; i < 6u; i++) {
        UIButton *b = hdrBtns[i];
        if (!b) continue;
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

- (void)handleEmptyMacOSTapped {
    [self startCreateHostWithPreset:K93_DESK_PRESET_MACOS_SCREEN_SHARING];
}

- (void)handleConnectForHostId:(NSString *)hostId {
    const K93DeskHostProfile *found = k93_desk_host_store_find(&_hostStore, hostId.UTF8String);
    if (!found) return;

    K93DeskHostProfile activeProf;
    BOOL hasActive = [self.sessionManager getActiveProfile:&activeProf];
    BOOL matchLiveOrConnecting = (hasActive &&
                                  (self.sessionManager.isStreaming || self.sessionManager.isConnecting) &&
                                  strcmp(activeProf.id, found->id) == 0);
    k93_desk_hosts_secure_zero(&activeProf, sizeof(activeProf));
    if (matchLiveOrConnecting) {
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

    if (k93_desk_profile_needs_credentials_prompt(&copy)) {
        [self presentConnectCredentialsPromptForProfile:&copy];
        k93_desk_hosts_secure_zero(&copy, sizeof(copy));
        return;
    }

    [self dispatchConnectForProfile:&copy];
    k93_desk_hosts_secure_zero(&copy, sizeof(copy));
}

- (void)dispatchConnectForProfile:(const K93DeskHostProfile *)profile {
    if (!profile) return;
    if ([self.delegate respondsToSelector:@selector(hostsViewController:didRequestConnectHost:)]) {
        [self.delegate hostsViewController:self didRequestConnectHost:profile];
    } else {
        NSError *err = nil;
        if (![self.sessionManager connectToHost:profile error:&err]) {
            [K93AlertSheetController presentNoticeFrom:self
                                                 title:@"Connection Error"
                                               message:(err.localizedDescription ?: @"Failed to connect")
                                               okTitle:@"OK"
                                                 theme:self.theme
                                            completion:nil];
        }
    }
}

- (void)presentConnectCredentialsPromptForProfile:(const K93DeskHostProfile *)profile {
    if (!profile) return;
    UIViewController *presenter = self.parentViewController ?: self;
    if (self.credentialsPromptActive || self.activeCredentialsPrompt != nil ||
        presenter.presentedViewController != nil) {
        return;
    }

    K93DeskHostProfile templateCopy = *profile;
    k93_desk_hosts_secure_zero(templateCopy.credential_key, sizeof(templateCopy.credential_key));
    NSString *hostId = (templateCopy.id[0] != '\0') ? [NSString stringWithUTF8String:templateCopy.id] : @"";
    NSString *hostName = (templateCopy.name[0] != '\0')
        ? [NSString stringWithUTF8String:templateCopy.name]
        : [NSString stringWithUTF8String:k93_desk_preset_name(templateCopy.preset)];
    NSString *title = [NSString stringWithFormat:@"Sign in to %@", hostName];
    NSString *initialUser = [NSString stringWithUTF8String:templateCopy.username];
    BOOL showUser = YES;
    NSString *userPlaceholder = @"Username";
    NSString *passPlaceholder = @"Password";

    if (templateCopy.preset == K93_DESK_PRESET_MACOS_SCREEN_SHARING) {
        userPlaceholder = @"macOS Short Username";
        passPlaceholder = @"macOS Account Password";
    } else if (templateCopy.protocol == K93_DESK_PROTO_RDP) {
        userPlaceholder = @"RDP Username";
        passPlaceholder = @"RDP Password";
    } else if (templateCopy.protocol == K93_DESK_PROTO_RUSTDESK) {
        userPlaceholder = @"Peer ID / Username";
        passPlaceholder = @"RustDesk Session Password";
    } else if (templateCopy.protocol == K93_DESK_PROTO_VNC) {
        userPlaceholder = @"Username (optional for VNCAuth)";
        passPlaceholder = @"VNC Password";
    }

    self.credentialsPromptActive = YES;
    __weak typeof(self) weakSelf = self;
    K93CredentialsPromptSheet *sheet =
        [K93CredentialsPromptSheet presentFrom:presenter
                                         title:title
                                   errorBanner:nil
                             showUsernameField:showUser
                               initialUsername:initialUser
                           passwordPlaceholder:passPlaceholder
                            showRememberToggle:(hostId.length > 0)
                             rememberDefaultOn:(hostId.length > 0)
                                  confirmTitle:@"Connect"
                                         theme:self.theme
                                      onSubmit:^(NSString *username, NSString *password, BOOL remember) {
        K93DeskHostsViewController *strongSelf = weakSelf;
        if (!strongSelf) return;
        strongSelf.credentialsPromptActive = NO;
        strongSelf.activeCredentialsPrompt = nil;

        dispatch_async(dispatch_get_main_queue(), ^{
            K93DeskHostsViewController *s2 = weakSelf;
            if (!s2) return;
            K93DeskHostProfile connectProf = templateCopy;
            if (hostId.length > 0) {
                const K93DeskHostProfile *fresh =
                    k93_desk_host_store_find(&s2->_hostStore, hostId.UTF8String);
                if (fresh) {
                    connectProf = *fresh;
                }
            }
            NSString *trimmedUser =
                [username stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
            if (showUser) {
                k93_desk_copy_nsstring(connectProf.username, sizeof(connectProf.username), trimmedUser);
            }
            if (password.length > 0) {
                k93_desk_copy_nsstring(connectProf.credential_key, sizeof(connectProf.credential_key), password);
            }
            if (remember && hostId.length > 0) {
                [s2 upsertAndPersistProfile:&connectProf
                                 assignedId:NULL
                              assignedIdCap:0
                                  showToast:NO];
            }
            [s2 dispatchConnectForProfile:&connectProf];
            k93_desk_hosts_secure_zero(&connectProf, sizeof(connectProf));
        });
    }
                                      onCancel:^{
        K93DeskHostsViewController *strongSelf = weakSelf;
        if (!strongSelf) return;
        strongSelf.credentialsPromptActive = NO;
        strongSelf.activeCredentialsPrompt = nil;
    }];
    sheet.usernamePlaceholder = userPlaceholder;
    self.activeCredentialsPrompt = sheet;
}

- (void)handleWakeForHostId:(NSString *)hostId {
    const K93DeskHostProfile *found = k93_desk_host_store_find(&_hostStore, hostId.UTF8String);
    if (!found) return;

    if (found->mac_address[0] == '\0') {
        K93DeskHostProfile copy = *found;
        [self presentMACEditorForProfile:&copy];
        k93_desk_hosts_secure_zero(&copy, sizeof(copy));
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
    if ([self hasAnyDemoHosts]) {
        [menu addAction:[K93MenuAction sectionHeaderWithTitle:@"Sample Hosts"]];
        [menu addAction:[K93MenuAction actionWithTitle:@"Clear Sample Hosts"
                                              subtitle:@"Remove seeded demo hosts (keeps your hosts)"
                                            detailText:nil
                                              iconName:@"trash"
                                                 style:K93MenuActionStyleDestructive
                                               checked:NO
                                               handler:^{
            [weakSelf clearSampleHosts];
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
    if (preset != K93_DESK_PRESET_MACOS_SCREEN_SHARING) {
        p.still_444_refinement = _hostStore.settings.still_444_enabled;
    }
    if (_hostStore.settings.wired_usb_mode) {
        p.wired_usb_loopback = true;
    }
    if (p.name[0] == '\0') {
        k93_desk_copy_nsstring(p.name, sizeof(p.name), [NSString stringWithUTF8String:k93_desk_preset_name(preset)]);
    }
    /* Never pre-fill fake LAN IPs; only pre-fill 127.0.0.1 for Wired USB loopback. */
    if (p.wired_usb_loopback) {
        k93_desk_copy_nsstring(p.address, sizeof(p.address), @"127.0.0.1");
    } else {
        p.address[0] = '\0';
    }

    [self presentAddressEditorForProfile:&p isNew:YES];
    k93_desk_hosts_secure_zero(&p, sizeof(p));
}

- (void)presentEditFlowForHostId:(NSString *)hostId {
    if (hostId.length == 0) return;
    const K93DeskHostProfile *found = k93_desk_host_store_find(&_hostStore, hostId.UTF8String);
    if (!found) return;

    UIView *anchor = nil;
    for (K93DeskHostCardView *card in self.cardViews) {
        if ([card.hostId isEqualToString:hostId] && card.editButton.window != nil) {
            anchor = card.editButton;
            break;
        }
    }

    K93MenuSheetController *menu = [self buildHostActionsMenuForProfile:found theme:self.theme];
    if (anchor) {
        [menu setAnchorView:anchor rect:anchor.bounds];
    }
    [menu presentFromViewController:self];
}

- (void)presentCredentialsEditorForHostId:(NSString *)hostId {
    if (hostId.length == 0) return;
    const K93DeskHostProfile *found = k93_desk_host_store_find(&_hostStore, hostId.UTF8String);
    if (!found) return;
    K93DeskHostProfile copy = *found;
    [self presentCredentialsEditorForProfile:&copy allowSkip:NO];
    k93_desk_hosts_secure_zero(&copy, sizeof(copy));
}

- (K93DeskHostEditorSheet *)buildHostEditorForProfile:(const K93DeskHostProfile *)profile
                                                isNew:(BOOL)isNew
                                                theme:(K93Theme *)theme {
    NSString *existingId = (profile && profile->id[0] != '\0')
        ? [NSString stringWithUTF8String:profile->id]
        : @"";
    K93DeskHostEditorSheet *editor = [[K93DeskHostEditorSheet alloc] initWithProfile:profile
                                                                               isNew:isNew
                                                                               theme:theme];
    __weak typeof(self) weakSelf = self;
    editor.onSaveProfile = ^(const K93DeskHostProfile *draft) {
        K93DeskHostsViewController *strongSelf = weakSelf;
        if (!strongSelf || !draft) return;

        K93DeskHostProfile updated = *draft;
        if (!isNew && existingId.length > 0) {
            const K93DeskHostProfile *fresh =
                k93_desk_host_store_find(&strongSelf->_hostStore, existingId.UTF8String);
            if (fresh) {
                /* Preserve saved credentials/metadata while applying edited name/address/port/protocol/preset/TLS. */
                updated = *fresh;
                memcpy(updated.name, draft->name, sizeof(updated.name));
                memcpy(updated.address, draft->address, sizeof(updated.address));
                updated.port = draft->port;
                updated.protocol = draft->protocol;
                updated.preset = draft->preset;
                updated.tls_enabled = draft->tls_enabled;
                updated.audio_enabled = draft->audio_enabled;
                if (draft->preset == K93_DESK_PRESET_MACOS_SCREEN_SHARING &&
                    fresh->preset != K93_DESK_PRESET_MACOS_SCREEN_SHARING) {
                    updated.still_444_refinement = false;
                }
            }
        }

        BOOL shouldPromptCreds = (isNew && k93_desk_protocol_uses_credentials(updated.protocol));
        char assignedId[K93_DESK_HOST_ID_MAX];
        memset(assignedId, 0, sizeof(assignedId));

        BOOL savedOk = [strongSelf upsertAndPersistProfile:&updated
                                                assignedId:assignedId
                                             assignedIdCap:sizeof(assignedId)
                                                 showToast:!shouldPromptCreds];
        k93_desk_hosts_secure_zero(&updated, sizeof(updated));

        if (savedOk && shouldPromptCreds && assignedId[0] != '\0') {
            const K93DeskHostProfile *savedProf = k93_desk_host_store_find(&strongSelf->_hostStore, assignedId);
            if (savedProf) {
                K93DeskHostProfile credCopy = *savedProf;
                [strongSelf presentCredentialsEditorForProfile:&credCopy allowSkip:YES];
                k93_desk_hosts_secure_zero(&credCopy, sizeof(credCopy));
            }
        }
    };
    return editor;
}

- (void)presentAddressEditorForProfile:(const K93DeskHostProfile *)profile isNew:(BOOL)isNew {
    if (!profile) return;
    K93DeskHostEditorSheet *editor = [self buildHostEditorForProfile:profile isNew:isNew theme:self.theme];
    [editor presentFromViewController:self];
}

- (void)presentMACEditorForProfile:(const K93DeskHostProfile *)profile {
    if (!profile) return;
    NSString *hostId = [NSString stringWithUTF8String:profile->id];
    NSString *initialMAC = [NSString stringWithUTF8String:profile->mac_address];
    __weak typeof(self) weakSelf = self;
    [K93TextInputSheetController presentPromptFrom:self
                                             title:@"Wake-on-LAN MAC"
                                           message:@"Ethernet MAC address for UDP magic packet (255.255.255.255:9)"
                                       placeholder:@"AA:BB:CC:DD:EE:FF"
                                       initialText:initialMAC
                                      keyboardType:UIKeyboardTypeASCIICapable
                                      confirmTitle:@"Save MAC"
                                             theme:self.theme
                                          onSubmit:^(NSString *value) {
        K93DeskHostsViewController *strongSelf = weakSelf;
        if (!strongSelf) return;
        const K93DeskHostProfile *fresh = k93_desk_host_store_find(&strongSelf->_hostStore, hostId.UTF8String);
        if (!fresh) return;
        K93DeskHostProfile updated = *fresh;
        if (value.length > 0) {
            uint8_t mac[K93_DESK_WOL_MAC_LEN];
            if (k93_desk_wol_parse_mac(value.UTF8String, mac) != 0) {
                [K93AlertSheetController presentNoticeFrom:strongSelf
                                                     title:@"Invalid MAC"
                                                   message:@"Expected format AA:BB:CC:DD:EE:FF."
                                                   okTitle:@"OK"
                                                     theme:strongSelf.theme
                                                completion:nil];
                k93_desk_hosts_secure_zero(&updated, sizeof(updated));
                return;
            }
            k93_desk_wol_format_mac(mac, updated.mac_address, sizeof(updated.mac_address));
        } else {
            updated.mac_address[0] = '\0';
        }
        [strongSelf upsertAndPersistProfile:&updated assignedId:NULL assignedIdCap:0 showToast:YES];
        k93_desk_hosts_secure_zero(&updated, sizeof(updated));
    }];
}

- (void)presentCredentialsEditorForProfile:(const K93DeskHostProfile *)profile {
    [self presentCredentialsEditorForProfile:profile allowSkip:NO];
}

- (void)presentCredentialsEditorForProfile:(const K93DeskHostProfile *)profile allowSkip:(BOOL)allowSkip {
    if (!profile) return;
    NSString *hostId = [NSString stringWithUTF8String:profile->id];
    NSString *initialUser = [NSString stringWithUTF8String:profile->username];
    K93DeskHostPreset preset = profile->preset;
    K93DeskProtocolKind proto = profile->protocol;

    NSString *userLabel = @"Username / Peer ID";
    NSString *userPlaceholder = @"Username or Peer ID";
    NSString *msg = @"Stored encrypted in K93SecretStore and never logged.";

    if (preset == K93_DESK_PRESET_MACOS_SCREEN_SHARING) {
        userLabel = @"macOS Username";
        userPlaceholder = @"Short account username";
        msg = @"Enter your macOS username and password for Apple ARD Type 30. Encrypted via K93SecretStore, never logged.";
    } else if (proto == K93_DESK_PROTO_VNC) {
        userLabel = @"Username (optional for VNCAuth)";
        userPlaceholder = @"Username for ARD / VeNCrypt";
        msg = @"Enter VNC password (and username for Apple ARD / VeNCrypt). Encrypted via K93SecretStore, never logged.";
    } else if (proto == K93_DESK_PROTO_RDP) {
        userLabel = @"RDP Username";
        userPlaceholder = @"Account username";
        msg = @"Enter RDP username and password. Encrypted via K93SecretStore, never logged.";
    } else if (proto == K93_DESK_PROTO_RUSTDESK) {
        userLabel = @"Peer ID / Username";
        userPlaceholder = @"RustDesk Peer ID or username";
        msg = @"Enter RustDesk Peer ID and session password. Encrypted via K93SecretStore, never logged.";
    }

    K93PromptFieldConfig *userField = [K93PromptFieldConfig fieldWithPlaceholder:userPlaceholder
                                                                     initialText:initialUser
                                                                    keyboardType:UIKeyboardTypeASCIICapable];
    userField.label = userLabel;

    NSString *passPlaceholder = allowSkip ? @"Enter password" : @"Leave blank to keep existing";
    K93PromptFieldConfig *credField = [K93PromptFieldConfig secureFieldWithLabel:@"Password / Auth Token"
                                                                     placeholder:passPlaceholder];

    K93TextInputSheetController *sheet =
        [[K93TextInputSheetController alloc] initWithTitle:@"Host Credentials"
                                                   message:msg
                                                    fields:@[userField, credField]
                                              confirmTitle:@"Save"
                                               cancelTitle:(allowSkip ? @"Skip" : @"Cancel")
                                                     theme:self.theme];

    __weak typeof(self) weakSelf = self;
    sheet.onSubmit = ^(NSArray<NSString *> *values) {
        K93DeskHostsViewController *strongSelf = weakSelf;
        if (!strongSelf) return;
        const K93DeskHostProfile *fresh = k93_desk_host_store_find(&strongSelf->_hostStore, hostId.UTF8String);
        if (!fresh) return;

        K93DeskHostProfile updated = *fresh;
        NSString *firstValue = (values.count > 0) ? values[0] : @"";
        NSString *secondValue = (values.count > 1) ? values[1] : @"";
        NSString *trimmedUser = [firstValue stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
        k93_desk_copy_nsstring(updated.username, sizeof(updated.username), trimmedUser);
        if (secondValue.length > 0) {
            k93_desk_copy_nsstring(updated.credential_key, sizeof(updated.credential_key), secondValue);
        }
        [strongSelf upsertAndPersistProfile:&updated assignedId:NULL assignedIdCap:0 showToast:YES];
        k93_desk_hosts_secure_zero(&updated, sizeof(updated));
    };

    if (allowSkip) {
        sheet.onCancel = ^{
            [weakSelf notifyToast:@"Host saved (add credentials anytime via Edit)" icon:@"check"];
        };
    }

    [sheet presentFromViewController:self];
}

- (void)upsertAndPersistProfile:(const K93DeskHostProfile *)profile {
    [self upsertAndPersistProfile:profile assignedId:NULL assignedIdCap:0 showToast:YES];
}

- (BOOL)upsertAndPersistProfile:(const K93DeskHostProfile *)profile
                     assignedId:(char * _Nullable)outId
                  assignedIdCap:(size_t)outIdCap
                      showToast:(BOOL)showToast {
    char errBuf[128];
    errBuf[0] = '\0';
    if (k93_desk_host_profile_validate(profile, errBuf, sizeof(errBuf)) != 0) {
        [K93AlertSheetController presentNoticeFrom:self
                                             title:@"Invalid Host Profile"
                                           message:[NSString stringWithUTF8String:(errBuf[0] ? errBuf : "Check host fields")]
                                           okTitle:@"OK"
                                             theme:self.theme
                                        completion:nil];
        return NO;
    }
    if (k93_desk_host_store_upsert(&_hostStore, profile, outId, outIdCap) != 0) {
        [K93AlertSheetController presentNoticeFrom:self
                                             title:@"Host Limit Reached"
                                           message:@"Maximum 64 saved host profiles reached."
                                           okTitle:@"OK"
                                             theme:self.theme
                                        completion:nil];
        return NO;
    }
    [self saveHostStore];
    [self reloadHosts];
    if (showToast) {
        [self notifyToast:[NSString stringWithFormat:@"Saved %s", profile->name] icon:@"check"];
    }
    return YES;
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
    K93DeskHostProfile fallbackCopy = *profile;
    k93_desk_hosts_secure_zero(fallbackCopy.credential_key, sizeof(fallbackCopy.credential_key));
    NSString *hostId = (profile->id[0] != '\0') ? [NSString stringWithUTF8String:profile->id] : @"";

    NSInteger initMbps = (NSInteger)((fallbackCopy.bitrate_kbps + 500u) / 1000u);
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
        K93DeskHostsViewController *strongSelf = weakSelf;
        if (!strongSelf) return;
        K93DeskHostProfile updated = fallbackCopy;
        if (hostId.length > 0) {
            const K93DeskHostProfile *fresh = k93_desk_host_store_find(&strongSelf->_hostStore, hostId.UTF8String);
            if (fresh) updated = *fresh;
        }
        updated.bitrate_kbps = (uint32_t)value * 1000u;
        [strongSelf upsertAndPersistProfile:&updated assignedId:NULL assignedIdCap:0 showToast:YES];
        k93_desk_hosts_secure_zero(&updated, sizeof(updated));
    };
    return picker;
}

- (K93MenuSheetController *)buildChangePresetMenuForProfile:(const K93DeskHostProfile *)profile
                                                      theme:(K93Theme *)theme {
    NSString *hostId = (profile && profile->id[0] != '\0') ? [NSString stringWithUTF8String:profile->id] : @"";
    K93DeskHostPreset currentPreset = profile ? profile->preset : K93_DESK_PRESET_K93BEAM_LAN;

    K93MenuSheetController *menu =
        [[K93MenuSheetController alloc] initWithTitle:@"Change Protocol / Preset"
                                              message:@"Default port updates automatically unless customized"
                                                theme:theme];
    menu.preferredWidth = 350.0f;
    __weak typeof(self) weakSelf = self;

    for (int protoIdx = 0; protoIdx < (int)K93_DESK_PROTO_COUNT; protoIdx++) {
        K93DeskProtocolKind groupProto = (K93DeskProtocolKind)protoIdx;
        NSString *groupName = [NSString stringWithUTF8String:k93_desk_protocol_name(groupProto)];
        [menu addAction:[K93MenuAction sectionHeaderWithTitle:groupName]];

        for (int p = 0; p < (int)K93_DESK_PRESET_COUNT; p++) {
            K93DeskHostPreset candidate = (K93DeskHostPreset)p;
            if (k93_desk_preset_protocol(candidate) != groupProto) {
                continue;
            }
            NSString *presetTitle = [NSString stringWithUTF8String:k93_desk_preset_name(candidate)];
            uint16_t defPort = k93_desk_preset_default_port(candidate);
            [menu addAction:[K93MenuAction actionWithTitle:presetTitle
                                                  subtitle:[NSString stringWithFormat:@"%@ | Default Port %u", groupName, (unsigned)defPort]
                                                detailText:groupName
                                                  iconName:@"modules"
                                                     style:K93MenuActionStyleDefault
                                                   checked:(candidate == currentPreset)
                                                   handler:^{
                K93DeskHostsViewController *strongSelf = weakSelf;
                if (!strongSelf || hostId.length == 0) return;
                const K93DeskHostProfile *fresh =
                    k93_desk_host_store_find(&strongSelf->_hostStore, hostId.UTF8String);
                if (!fresh) return;

                K93DeskHostProfile updated = *fresh;
                K93DeskHostPreset oldPreset = updated.preset;
                K93DeskProtocolKind oldProto = updated.protocol;
                uint16_t oldDefPort = k93_desk_preset_default_port(oldPreset);
                uint16_t oldProtoDefPort = k93_desk_protocol_default_port(oldProto);

                K93DeskProtocolKind newProto = k93_desk_preset_protocol(candidate);
                uint16_t newDefPort = k93_desk_preset_default_port(candidate);

                updated.preset = candidate;
                updated.protocol = newProto;

                BOOL portWasDefault = (updated.port == 0u ||
                                       updated.port == oldDefPort ||
                                       updated.port == oldProtoDefPort);
                if (portWasDefault) {
                    updated.port = newDefPort;
                }
                if (updated.wired_usb_loopback &&
                    (updated.usb_loopback_port == 0u ||
                     updated.usb_loopback_port == oldDefPort ||
                     updated.usb_loopback_port == oldProtoDefPort)) {
                    updated.usb_loopback_port = newDefPort;
                }

                BOOL oldDefTls = k93_desk_preset_default_tls(oldPreset) ? YES : NO;
                BOOL newDefTls = k93_desk_preset_default_tls(candidate) ? YES : NO;
                BOOL tlsWasDefault = ((updated.tls_enabled ? YES : NO) == oldDefTls);
                if (tlsWasDefault) {
                    updated.tls_enabled = newDefTls ? true : false;
                }

                if (candidate == K93_DESK_PRESET_MACOS_SCREEN_SHARING) {
                    updated.audio_enabled = false;
                    updated.still_444_refinement = false;
                } else if (newProto == K93_DESK_PROTO_VNC) {
                    updated.audio_enabled = false;
                } else {
                    updated.audio_enabled = true;
                }

                if (candidate == K93_DESK_PRESET_FOUNDATION_SUNSHINE) {
                    updated.wired_usb_loopback = true;
                    updated.usb_loopback_port = K93_DESK_PORT_MOONLIGHT;
                } else if (oldPreset == K93_DESK_PRESET_FOUNDATION_SUNSHINE) {
                    updated.wired_usb_loopback = false;
                }

                if (candidate == K93_DESK_PRESET_RUSTDESK_OSS && updated.relay_port == 0u) {
                    updated.relay_port = K93_DESK_PORT_RUSTDESK_HBBS;
                }

                BOOL ok = [strongSelf upsertAndPersistProfile:&updated
                                                   assignedId:NULL
                                                assignedIdCap:0
                                                    showToast:NO];
                if (ok) {
                    NSString *toast = portWasDefault
                        ? [NSString stringWithFormat:@"Switched to %s (%s :%u)",
                           k93_desk_preset_name(candidate),
                           k93_desk_protocol_name(newProto),
                           (unsigned)updated.port]
                        : [NSString stringWithFormat:@"Switched to %s (kept port %u)",
                           k93_desk_preset_name(candidate),
                           (unsigned)updated.port];
                    [strongSelf notifyToast:toast icon:@"check"];
                }
                k93_desk_hosts_secure_zero(&updated, sizeof(updated));
            }]];
        }
    }

    [menu addAction:[K93MenuAction cancelActionWithTitle:@"Cancel" handler:nil]];
    return menu;
}

- (K93MenuSheetController *)buildHostActionsMenuForProfile:(const K93DeskHostProfile *)profile
                                                     theme:(K93Theme *)theme {
    NSString *hostId = [NSString stringWithUTF8String:profile->id];
    NSString *title = [NSString stringWithUTF8String:profile->name];
    NSString *curPresetName = [NSString stringWithUTF8String:k93_desk_preset_name(profile->preset)];
    NSString *curProtoName = [NSString stringWithUTF8String:k93_desk_protocol_name(profile->protocol)];
    uint16_t curPort = profile->port;
    BOOL hasCreds = (profile->credential_key[0] != '\0');
    uint32_t curBitrate = profile->bitrate_kbps;
    uint8_t curFps = profile->fps;
    BOOL curUsb = profile->wired_usb_loopback;
    BOOL curTls = profile->tls_enabled;
    uint16_t curVncComp = profile->vnc_companion_port;
    NSString *curMac = [NSString stringWithUTF8String:profile->mac_address];

    K93MenuSheetController *menu = [[K93MenuSheetController alloc] initWithTitle:title
                                                                         message:[NSString stringWithFormat:@"%s | %s:%u",
                                                                                  k93_desk_protocol_name(profile->protocol),
                                                                                  k93_desk_effective_host_address(profile),
                                                                                  (unsigned)k93_desk_effective_host_port(profile)]
                                                                           theme:theme];
    menu.preferredWidth = 340.0f;
    __weak typeof(self) weakSelf = self;

    [menu addAction:[K93MenuAction actionWithTitle:@"Edit Host & TLS"
                                          subtitle:@"Name, Address, Port, Protocol & TLS Toggle"
                                        detailText:nil
                                          iconName:@"network"
                                             style:K93MenuActionStyleDefault
                                           checked:NO
                                           handler:^{
        K93DeskHostsViewController *strongSelf = weakSelf;
        if (!strongSelf) return;
        const K93DeskHostProfile *fresh = k93_desk_host_store_find(&strongSelf->_hostStore, hostId.UTF8String);
        if (!fresh) return;
        K93DeskHostProfile copy = *fresh;
        [strongSelf presentAddressEditorForProfile:&copy isNew:NO];
        k93_desk_hosts_secure_zero(&copy, sizeof(copy));
    }]];

    [menu addAction:[K93MenuAction actionWithTitle:@"Protocol & Preset"
                                          subtitle:[NSString stringWithFormat:@"%@ (%@)", curPresetName, curProtoName]
                                        detailText:curProtoName
                                          iconName:@"modules"
                                             style:K93MenuActionStyleDefault
                                           checked:NO
                                           handler:^{
        K93DeskHostsViewController *strongSelf = weakSelf;
        if (!strongSelf) return;
        const K93DeskHostProfile *fresh = k93_desk_host_store_find(&strongSelf->_hostStore, hostId.UTF8String);
        if (!fresh) return;
        K93MenuSheetController *presetSheet =
            [strongSelf buildChangePresetMenuForProfile:fresh theme:strongSelf.theme];
        [presetSheet presentFromViewController:strongSelf];
    }]];

    [menu addAction:[K93MenuAction actionWithTitle:@"Edit Port"
                                          subtitle:@"TCP/UDP endpoint port"
                                        detailText:[NSString stringWithFormat:@"%u", (unsigned)curPort]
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
                                                     initialValue:(NSInteger)(curPort ? curPort : 5900)
                                                      stepperStep:1
                                                        unitLabel:@"port"
                                                     confirmTitle:@"Save"
                                                            theme:strongSelf.theme];
        p.onConfirm = ^(NSInteger val) {
            K93DeskHostsViewController *s2 = weakSelf;
            if (!s2) return;
            const K93DeskHostProfile *fresh = k93_desk_host_store_find(&s2->_hostStore, hostId.UTF8String);
            if (!fresh) return;
            K93DeskHostProfile updated = *fresh;
            updated.port = (uint16_t)val;
            [s2 upsertAndPersistProfile:&updated assignedId:NULL assignedIdCap:0 showToast:YES];
            k93_desk_hosts_secure_zero(&updated, sizeof(updated));
        };
        [p presentFromViewController:strongSelf];
    }]];

    [menu addAction:[K93MenuAction actionWithTitle:@"Credentials / Token"
                                          subtitle:@"Username, Password, or Beam Token"
                                        detailText:(hasCreds ? @"SET" : @"NONE")
                                          iconName:@"lock"
                                             style:K93MenuActionStyleDefault
                                           checked:hasCreds
                                           handler:^{
        [weakSelf presentCredentialsEditorForHostId:hostId];
    }]];

    NSString *tlsSub = k93_desk_tls_subtitle_for_preset(profile->preset,
                                                        profile->protocol,
                                                        curTls,
                                                        curTls != (k93_desk_preset_default_tls(profile->preset) ? YES : NO));
    [menu addAction:[K93MenuAction actionWithTitle:@"TLS Transport"
                                          subtitle:tlsSub
                                        detailText:(curTls ? @"ON (TLS)" : @"OFF (LAN)")
                                          iconName:@"cert"
                                             style:K93MenuActionStyleDefault
                                           checked:curTls
                                           handler:^{
        K93DeskHostsViewController *strongSelf = weakSelf;
        if (!strongSelf) return;
        const K93DeskHostProfile *fresh = k93_desk_host_store_find(&strongSelf->_hostStore, hostId.UTF8String);
        if (!fresh) return;
        K93DeskHostProfile updated = *fresh;
        updated.tls_enabled = !updated.tls_enabled;
        [strongSelf upsertAndPersistProfile:&updated assignedId:NULL assignedIdCap:0 showToast:YES];
        k93_desk_hosts_secure_zero(&updated, sizeof(updated));
    }]];

    [menu addAction:[K93MenuAction actionWithTitle:@"Stream Bitrate"
                                          subtitle:@"2-15 Mbps target ceiling"
                                        detailText:[NSString stringWithFormat:@"%.0f Mbps", (double)curBitrate / 1000.0]
                                          iconName:@"wifi"
                                             style:K93MenuActionStyleDefault
                                           checked:NO
                                           handler:^{
        K93DeskHostsViewController *strongSelf = weakSelf;
        if (!strongSelf) return;
        const K93DeskHostProfile *fresh = k93_desk_host_store_find(&strongSelf->_hostStore, hostId.UTF8String);
        if (!fresh) return;
        K93NumberPickerSheetController *picker = [strongSelf buildBitratePickerForProfile:fresh theme:strongSelf.theme];
        [picker presentFromViewController:strongSelf];
    }]];

    [menu addAction:[K93MenuAction actionWithTitle:@"Frame Rate"
                                          subtitle:@"Toggle 30 FPS vs 60 FPS"
                                        detailText:[NSString stringWithFormat:@"%u FPS", (unsigned)curFps]
                                          iconName:@"video"
                                             style:K93MenuActionStyleDefault
                                           checked:(curFps == 60u)
                                           handler:^{
        K93DeskHostsViewController *strongSelf = weakSelf;
        if (!strongSelf) return;
        const K93DeskHostProfile *fresh = k93_desk_host_store_find(&strongSelf->_hostStore, hostId.UTF8String);
        if (!fresh) return;
        K93DeskHostProfile updated = *fresh;
        updated.fps = (updated.fps == 60u) ? 30u : 60u;
        [strongSelf upsertAndPersistProfile:&updated assignedId:NULL assignedIdCap:0 showToast:YES];
        k93_desk_hosts_secure_zero(&updated, sizeof(updated));
    }]];

    [menu addAction:[K93MenuAction actionWithTitle:@"Wired USB Loopback"
                                          subtitle:@"Route to 127.0.0.1 USB tunnel"
                                        detailText:(curUsb ? @"ON" : @"OFF")
                                          iconName:@"sync"
                                             style:K93MenuActionStyleDefault
                                           checked:curUsb
                                           handler:^{
        K93DeskHostsViewController *strongSelf = weakSelf;
        if (!strongSelf) return;
        const K93DeskHostProfile *fresh = k93_desk_host_store_find(&strongSelf->_hostStore, hostId.UTF8String);
        if (!fresh) return;
        K93DeskHostProfile updated = *fresh;
        updated.wired_usb_loopback = !updated.wired_usb_loopback;
        [strongSelf upsertAndPersistProfile:&updated assignedId:NULL assignedIdCap:0 showToast:YES];
        k93_desk_hosts_secure_zero(&updated, sizeof(updated));
    }]];

    [menu addAction:[K93MenuAction actionWithTitle:@"VNC 4:4:4 Companion Port"
                                          subtitle:@"1-tap lossless text switch (0 = off)"
                                        detailText:(curVncComp ? [NSString stringWithFormat:@"%u", (unsigned)curVncComp] : @"OFF")
                                          iconName:@"code"
                                             style:K93MenuActionStyleDefault
                                           checked:(curVncComp > 0)
                                           handler:^{
        K93DeskHostsViewController *strongSelf = weakSelf;
        if (!strongSelf) return;
        K93NumberPickerSheetController *p =
            [[K93NumberPickerSheetController alloc] initWithTitle:@"VNC Companion Port"
                                                          message:@"Set 5900 for 1-tap crisp 4:4:4 toggle, or 0 to disable"
                                                     minimumValue:0
                                                     maximumValue:65535
                                                     initialValue:(NSInteger)(curVncComp ? curVncComp : 5900)
                                                      stepperStep:1
                                                        unitLabel:@"port"
                                                     confirmTitle:@"Save"
                                                            theme:strongSelf.theme];
        p.onConfirm = ^(NSInteger val) {
            K93DeskHostsViewController *s2 = weakSelf;
            if (!s2) return;
            const K93DeskHostProfile *fresh = k93_desk_host_store_find(&s2->_hostStore, hostId.UTF8String);
            if (!fresh) return;
            K93DeskHostProfile updated = *fresh;
            updated.vnc_companion_port = (uint16_t)val;
            [s2 upsertAndPersistProfile:&updated assignedId:NULL assignedIdCap:0 showToast:YES];
            k93_desk_hosts_secure_zero(&updated, sizeof(updated));
        };
        [p presentFromViewController:strongSelf];
    }]];

    [menu addAction:[K93MenuAction actionWithTitle:@"Wake-on-LAN MAC"
                                          subtitle:(curMac.length > 0 ? curMac : @"Not configured")
                                        detailText:nil
                                          iconName:@"spark"
                                             style:K93MenuActionStyleDefault
                                           checked:(curMac.length > 0)
                                           handler:^{
        K93DeskHostsViewController *strongSelf = weakSelf;
        if (!strongSelf) return;
        const K93DeskHostProfile *fresh = k93_desk_host_store_find(&strongSelf->_hostStore, hostId.UTF8String);
        if (!fresh) return;
        K93DeskHostProfile copy = *fresh;
        [strongSelf presentMACEditorForProfile:&copy];
        k93_desk_hosts_secure_zero(&copy, sizeof(copy));
    }]];

    [menu addAction:[K93MenuAction actionWithTitle:@"Delete Host"
                                          iconName:@"trash"
                                             style:K93MenuActionStyleDestructive
                                           handler:^{
        K93DeskHostsViewController *strongSelf = weakSelf;
        if (!strongSelf) return;
        [K93AlertSheetController presentConfirmFrom:strongSelf
                                              title:@"Delete Host?"
                                            message:[NSString stringWithFormat:@"Remove \"%@\" from saved hosts?", title]
                                       confirmTitle:@"Delete"
                                        destructive:YES
                                        cancelTitle:@"Cancel"
                                              theme:strongSelf.theme
                                          onConfirm:^{
            K93DeskHostsViewController *s2 = weakSelf;
            if (!s2) return;
            K93DeskHostStore *st = [s2 hostStorePointer];
            if (k93_desk_host_store_remove(st, hostId.UTF8String) == 0) {
                [s2.hostSecrets deleteSecretForHostId:hostId];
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
