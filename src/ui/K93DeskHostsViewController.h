#import <UIKit/UIKit.h>
#import <K93ApplianceKit.h>
#include "core/K93DeskHostStore.h"

@class K93DeskSessionManager;
@class K93DeskHostsViewController;
@class K93DeskHostSecrets;
@class K93LANDiscovery;
@class K93LANDiscoveredService;

NS_ASSUME_NONNULL_BEGIN

/*
 * K93DeskHostEditorSheet
 * iOS 8.4.1-safe K93OverlayViewController host editor exposing Name, Endpoint/URI,
 * Port, Protocol selector, and clear TLS toggle with protocol-smart defaults
 * (switching protocol/preset updates TLS & port defaults unless user explicitly
 * overrode them). Pure K93OverlayViewController glass sheet.
 */
@interface K93DeskHostEditorSheet : K93OverlayViewController

@property (nonatomic, assign, readonly) BOOL isNewHost;
@property (nonatomic, assign, readonly) K93DeskProtocolKind selectedProtocol;
@property (nonatomic, assign, readonly) K93DeskHostPreset selectedPreset;
@property (nonatomic, assign, readonly) BOOL tlsEnabled;
@property (nonatomic, assign, readonly) BOOL userOverrodeTLS;
@property (nonatomic, assign, readonly) BOOL userOverrodePort;
@property (nonatomic, strong, readonly, nullable) UITextField *nameTextField;
@property (nonatomic, strong, readonly, nullable) UITextField *addressTextField;
@property (nonatomic, strong, readonly, nullable) UITextField *portTextField;
@property (nonatomic, strong, readonly, nullable) UISegmentedControl *protocolSegmentedControl;
@property (nonatomic, strong, readonly, nullable) UISwitch *tlsSwitch;

@property (nonatomic, copy, nullable) void (^onSaveProfile)(const K93DeskHostProfile *profile);
@property (nonatomic, copy, nullable) void (^onCancelEdit)(void);

- (instancetype)initWithProfile:(const K93DeskHostProfile *)profile
                          isNew:(BOOL)isNew
                          theme:(nullable K93Theme *)theme;

/* Programmatic helpers exposed for interactive UI & deterministic --self-test verification. */
- (void)selectProtocol:(K93DeskProtocolKind)protocol;
- (void)selectPreset:(K93DeskHostPreset)preset;
- (void)setTLSEnabledByUser:(BOOL)enabled;
- (K93DeskHostProfile)currentDraftProfile;

@end

@protocol K93DeskHostsViewControllerDelegate <NSObject>
@optional
- (void)hostsViewController:(K93DeskHostsViewController *)controller
      didRequestConnectHost:(const K93DeskHostProfile *)profile;
- (void)hostsViewControllerDidRequestDisconnect:(K93DeskHostsViewController *)controller;
- (void)hostsViewController:(K93DeskHostsViewController *)controller
             didShowMessage:(NSString *)message
                   iconName:(nullable NSString *)iconName;
@end

/*
 * K93DeskHostsViewController
 * Saved remote host grid/list + live Bonjour "Discovered on LAN" auto-discovery
 * section (_k93beam._tcp., _rfb._tcp., _rdp._tcp., _nvstream._tcp.), transparent
 * K93SecretStore credential migration, 1-tap Connect, Wake-on-LAN, and
 * K93OverlayViewController Host Editor / Preset / Bitrate sheets.
 */
@interface K93DeskHostsViewController : UIViewController

@property (nonatomic, strong) K93Theme *theme;
@property (nonatomic, assign) CGFloat topContentInset;
@property (nonatomic, weak, nullable) id<K93DeskHostsViewControllerDelegate> delegate;
@property (nonatomic, strong, readonly) K93DeskSessionManager *sessionManager;
@property (nonatomic, copy, readonly) NSString *storeFilePath;
@property (nonatomic, strong, readonly) K93DeskHostSecrets *hostSecrets;
@property (nonatomic, assign, readonly) NSUInteger migratedCredentialsCount;
@property (nonatomic, strong, readonly) K93LANDiscovery *lanDiscovery;
@property (nonatomic, copy, readonly) NSArray<K93LANDiscoveredService *> *discoveredLANServices;

- (instancetype)initWithSessionManager:(K93DeskSessionManager *)sessionManager
                         storeFilePath:(nullable NSString *)storeFilePath
                                 theme:(nullable K93Theme *)theme;

- (K93DeskHostStore *)hostStorePointer;
- (void)reloadHosts;
- (BOOL)saveHostStore;
- (void)applyTheme:(K93Theme *)theme;

/* Bonjour LAN Auto-Discovery controls & 1-tap profile builder (also usable in --self-test). */
- (void)startLANDiscovery;
- (void)stopLANDiscovery;
- (BOOL)buildProfile:(K93DeskHostProfile *)outProfile
fromDiscoveredService:(K93LANDiscoveredService *)service;
- (BOOL)addOrConnectDiscoveredService:(K93LANDiscoveredService *)service
                   connectImmediately:(BOOL)connectImmediately
                           assignedId:(char * _Nullable)outId
                        assignedIdCap:(size_t)outIdCap;

/* Explicit helper for --render-previews / K93DeskSelfTest; normal launches stay empty. */
- (void)seedDemoHostsIfEmpty;

/* Remove built-in seeded demo hosts while preserving user-added hosts. Returns count removed. */
- (size_t)clearSampleHosts;

/* Persist updated username/password for an existing host ID (used by interactive auth prompts). */
- (BOOL)updateSavedCredentialsForHostId:(NSString *)hostId
                               username:(nullable NSString *)username
                               password:(nullable NSString *)password;

/* Persist updated TLS enabled state for an existing host ID (used by 1-tap Disable TLS & Retry). */
- (BOOL)setTLSEnabled:(BOOL)tlsEnabled forHostId:(NSString *)hostId;

/* Jump straight into host edit/credentials flow for a saved host ID (e.g. from Monitor error card). */
- (void)presentEditFlowForHostId:(NSString *)hostId;
- (void)presentCredentialsEditorForHostId:(NSString *)hostId;

/* Sheet builders exposed for interactive use and deterministic self-test / preview capture. */
- (K93DeskHostEditorSheet *)buildHostEditorForProfile:(const K93DeskHostProfile *)profile
                                                isNew:(BOOL)isNew
                                                theme:(K93Theme *)theme;
- (K93MenuSheetController *)buildPresetPickerMenuForTheme:(K93Theme *)theme;
- (K93MenuSheetController *)buildHostActionsMenuForProfile:(const K93DeskHostProfile *)profile
                                                     theme:(K93Theme *)theme;
- (K93MenuSheetController *)buildChangePresetMenuForProfile:(const K93DeskHostProfile *)profile
                                                      theme:(K93Theme *)theme;
- (K93NumberPickerSheetController *)buildBitratePickerForProfile:(const K93DeskHostProfile *)profile
                                                           theme:(K93Theme *)theme;

@end

NS_ASSUME_NONNULL_END
