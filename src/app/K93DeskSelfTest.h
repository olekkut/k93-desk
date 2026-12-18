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
 * Runs 140+ live silicon assertions across K93Desk v1.3.0 core, URI/Tailscale
 * sanitizer, all 5 protocol engines (including K93Beam loopback + TLS mismatch,
 * RDP/VNC STARTTLS, Apple ARD Type 30, RFB 3.889 & RGB565), honest session state
 * machine, K93DeskTelemetry JSONL persistence/redaction/LAN HTTP pull,
 * K93SecretStore encrypted migration, Bonjour K93LANDiscovery state, Host Editor
 * smart TLS defaults, TLS mismatch 1-tap banner, and Peak RSS < 28 MB.
 * Returns 0 on 100% pass, non-zero otherwise.
 */
+ (int)runSelfTest;
+ (K93DeskSelfTestSummary)runSelfTestWithSummary;

/*
 * Renders 6 exact 1024x768 1x live PNG UI previews into outDir.
 * Returns 0 on success.
 */
+ (int)renderPreviewsToDirectory:(NSString *)outDir window:(nullable UIWindow *)window;

/*
 * Runs a real hardware VNC/ARD soak benchmark exercising K93VNCBackend +
 * K93GLESContext + K93GLESFramebufferRenderer (RGB565 when lossless==NO,
 * RGBA8 when lossless==YES) for `seconds` seconds.
 * Reads K93_TEST_USER and K93_TEST_PASS strictly from getenv(); never logs secrets.
 * Prints:
 *   LIVE_VNC_BENCH frames=N fps=X.X rtt_ms=Y.Y mbps=Z.Z start_rss_mb=A end_rss_mb=B peak_rss_mb=C leak_mb=D
 * Returns 0 iff frames > 0, peak_rss_mb <= 35.0, and leak_mb <= 5.0.
 */
+ (int)runLiveVNCBenchWithEndpoint:(NSString *)hostPort
                           seconds:(NSInteger)seconds
                          lossless:(BOOL)lossless;

/*
 * Runs a real hardware K93Beam soak benchmark exercising K93BeamBackend +
 * K93H264Decoder + K93GLESFramebufferRenderer for `seconds` seconds.
 * Reads optional K93_TEST_TOKEN strictly from getenv(); never logs secrets.
 * Prints:
 *   LIVE_BEAM_BENCH frames=N fps=X.X rtt_ms=Y.Y mbps=Z.Z start_rss_mb=A end_rss_mb=B peak_rss_mb=C leak_mb=D
 * Returns 0 iff frames > 0, peak_rss_mb <= 35.0, and leak_mb <= 5.0.
 */
+ (int)runLiveBeamBenchWithEndpoint:(NSString *)hostPort
                            seconds:(NSInteger)seconds;

@end

NS_ASSUME_NONNULL_END
