#import <UIKit/UIKit.h>
#import <stdio.h>
#import <stdlib.h>
#import <string.h>

#import "K93DeskAppDelegate.h"
#import "K93DeskSelfTest.h"

int main(int argc, char *argv[]) {
    @autoreleasepool {
        BOOL selfTestMode = NO;
        NSString *previewDir = nil;
        NSString *liveVncEndpoint = nil;
        NSString *liveBeamEndpoint = nil;
        NSInteger benchSeconds = 20;
        BOOL benchLossless = NO;

        for (int i = 1; i < argc; i++) {
            if (strcmp(argv[i], "--self-test") == 0) {
                selfTestMode = YES;
            } else if (strcmp(argv[i], "--render-previews") == 0) {
                if (i + 1 >= argc) {
                    fprintf(stderr, "Usage: K93Desk --render-previews <dir>\n");
                    return 1;
                }
                previewDir = [NSString stringWithUTF8String:argv[++i]];
            } else if (strncmp(argv[i], "--render-previews=", 18) == 0) {
                previewDir = [NSString stringWithUTF8String:(argv[i] + 18)];
            } else if (strcmp(argv[i], "--live-vnc-bench") == 0) {
                if (i + 1 >= argc) {
                    fprintf(stderr, "Usage: K93Desk --live-vnc-bench host:port [--seconds N] [--lossless 0|1]\n");
                    return 1;
                }
                liveVncEndpoint = [NSString stringWithUTF8String:argv[++i]];
            } else if (strncmp(argv[i], "--live-vnc-bench=", 17) == 0) {
                liveVncEndpoint = [NSString stringWithUTF8String:(argv[i] + 17)];
            } else if (strcmp(argv[i], "--live-beam-bench") == 0) {
                if (i + 1 >= argc) {
                    fprintf(stderr, "Usage: K93Desk --live-beam-bench host:port [--seconds N]\n");
                    return 1;
                }
                liveBeamEndpoint = [NSString stringWithUTF8String:argv[++i]];
            } else if (strncmp(argv[i], "--live-beam-bench=", 18) == 0) {
                liveBeamEndpoint = [NSString stringWithUTF8String:(argv[i] + 18)];
            } else if (strcmp(argv[i], "--seconds") == 0) {
                if (i + 1 >= argc) {
                    fprintf(stderr, "Missing value for --seconds\n");
                    return 1;
                }
                long v = strtol(argv[++i], NULL, 10);
                if (v < 1 || v > 3600) {
                    fprintf(stderr, "Invalid --seconds value (expected 1..3600)\n");
                    return 1;
                }
                benchSeconds = (NSInteger)v;
            } else if (strncmp(argv[i], "--seconds=", 10) == 0) {
                long v = strtol(argv[i] + 10, NULL, 10);
                if (v < 1 || v > 3600) {
                    fprintf(stderr, "Invalid --seconds value (expected 1..3600)\n");
                    return 1;
                }
                benchSeconds = (NSInteger)v;
            } else if (strcmp(argv[i], "--lossless") == 0) {
                if (i + 1 >= argc) {
                    fprintf(stderr, "Missing value for --lossless (expected 0 or 1)\n");
                    return 1;
                }
                benchLossless = (strtol(argv[++i], NULL, 10) != 0) ? YES : NO;
            } else if (strncmp(argv[i], "--lossless=", 11) == 0) {
                benchLossless = (strtol(argv[i] + 11, NULL, 10) != 0) ? YES : NO;
            }
        }

        if (selfTestMode || previewDir.length > 0 ||
            liveVncEndpoint.length > 0 || liveBeamEndpoint.length > 0) {
            int exitCode = 0;
            if (selfTestMode) {
                if ([K93DeskSelfTest runSelfTest] != 0) {
                    exitCode = 1;
                }
            }
            if (previewDir.length > 0) {
                if ([K93DeskSelfTest renderPreviewsToDirectory:previewDir window:nil] != 0) {
                    exitCode = 1;
                }
            }
            if (liveVncEndpoint.length > 0) {
                if ([K93DeskSelfTest runLiveVNCBenchWithEndpoint:liveVncEndpoint
                                                         seconds:benchSeconds
                                                        lossless:benchLossless] != 0) {
                    exitCode = 1;
                }
            }
            if (liveBeamEndpoint.length > 0) {
                if ([K93DeskSelfTest runLiveBeamBenchWithEndpoint:liveBeamEndpoint
                                                          seconds:benchSeconds] != 0) {
                    exitCode = 1;
                }
            }
            return exitCode;
        }

        return UIApplicationMain(argc, argv, nil, NSStringFromClass([K93DeskAppDelegate class]));
    }
}
