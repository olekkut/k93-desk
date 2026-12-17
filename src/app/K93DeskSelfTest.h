#import <UIKit/UIKit.h>

NS_ASSUME_NONNULL_BEGIN

typedef struct K93DeskSelfTestSummary {
    NSInteger passed;
    NSInteger failed;
    double    peakRSSMB;
    double    currentRSSMB;
} K93DeskSelfTestSummary;

@interface K93DeskSelfTest : NSObject

/*
 * Runs 90+ live silicon assertions across K93Desk core, URI sanitizer, all 5 protocol
 * engines (including Apple ARD Type 30 & RFB 3.889), honest session state machine,
 * mutually-exclusive switching, UI shell/sheets/canvas, and Peak RSS < 28 MB.
 * Returns 0 on 100% pass, non-zero otherwise.
 */
+ (int)runSelfTest;
+ (K93DeskSelfTestSummary)runSelfTestWithSummary;

/*
 * Renders 6 exact 1024x768 1x live PNG UI previews into outDir.
 * Returns 0 on success.
 */
+ (int)renderPreviewsToDirectory:(NSString *)outDir window:(nullable UIWindow *)window;

@end

NS_ASSUME_NONNULL_END
