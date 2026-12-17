#import <UIKit/UIKit.h>
#import <K93ApplianceKit.h>
#include "core/K93DeskHostStore.h"

@class K93DeskSessionManager;
@class K93DeskHostsViewController;

NS_ASSUME_NONNULL_BEGIN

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
 * Saved remote host grid/list with protocol badges, 1-tap Connect, Wake-on-LAN,
 * and Add/Edit/Preset configuration sheets built exclusively on K93OverlayViewController
 * and K93NumberPickerSheetController.
 */
@interface K93DeskHostsViewController : UIViewController

@property (nonatomic, strong) K93Theme *theme;
@property (nonatomic, assign) CGFloat topContentInset;
@property (nonatomic, weak, nullable) id<K93DeskHostsViewControllerDelegate> delegate;
@property (nonatomic, strong, readonly) K93DeskSessionManager *sessionManager;
@property (nonatomic, copy, readonly) NSString *storeFilePath;

- (instancetype)initWithSessionManager:(K93DeskSessionManager *)sessionManager
                         storeFilePath:(nullable NSString *)storeFilePath
                                 theme:(nullable K93Theme *)theme;

- (K93DeskHostStore *)hostStorePointer;
- (void)reloadHosts;
- (BOOL)saveHostStore;
- (void)applyTheme:(K93Theme *)theme;

/* Explicit helper for --render-previews / K93DeskSelfTest; normal launches stay empty. */
- (void)seedDemoHostsIfEmpty;

/* Jump straight into host edit/credentials flow for a saved host ID (e.g. from Monitor error card). */
- (void)presentEditFlowForHostId:(NSString *)hostId;
- (void)presentCredentialsEditorForHostId:(NSString *)hostId;

/* Sheet builders exposed for interactive use and deterministic self-test / preview capture. */
- (K93MenuSheetController *)buildPresetPickerMenuForTheme:(K93Theme *)theme;
- (K93MenuSheetController *)buildHostActionsMenuForProfile:(const K93DeskHostProfile *)profile
                                                     theme:(K93Theme *)theme;
- (K93NumberPickerSheetController *)buildBitratePickerForProfile:(const K93DeskHostProfile *)profile
                                                           theme:(K93Theme *)theme;

@end

NS_ASSUME_NONNULL_END
