#import <UIKit/UIKit.h>

@class K93DeskShellViewController;

NS_ASSUME_NONNULL_BEGIN

@interface K93DeskAppDelegate : UIResponder <UIApplicationDelegate>

@property (nonatomic, strong, nullable) UIWindow *window;
@property (nonatomic, strong, readonly, nullable) K93DeskShellViewController *shellController;

@end

NS_ASSUME_NONNULL_END
