#ifndef K93_DESK_TELEMETRY_H
#define K93_DESK_TELEMETRY_H

/*
 * K93DeskTelemetry.h
 * K93Desk v1.3.0 - Deep Postmortem Telemetry & Flight Recorder Facade
 *
 * Backed by K93ApplianceKit v2.0.0's K93TelemetryRecorder / K93TelemetryCore.
 * Persists rotating, secret-redacted JSONL session flight logs under:
 *   /var/mobile/Documents/K93Desk/K93Telemetry/
 *
 * Safe to include from both pure-C99 and Objective-C ARC translation units.
 * Zero passwords, tokens, PINs, or private auth strings are ever written.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "core/K93DeskProtocol.h"

#ifdef __cplusplus
extern "C" {
#endif

#define K93_DESK_TELEMETRY_DEFAULT_LAN_PORT 49380u

#if defined(__clang__) && defined(__OBJC__)
#define K93_DESK_TEL_NULLABLE _Nullable
#define K93_DESK_TEL_NONNULL  _Nonnull
#else
#define K93_DESK_TEL_NULLABLE
#define K93_DESK_TEL_NONNULL
#endif

typedef enum K93DeskTelemetryStage {
    K93_DESK_STAGE_DNS         = 0,
    K93_DESK_STAGE_TCP         = 1,
    K93_DESK_STAGE_TLS         = 2,
    K93_DESK_STAGE_STARTTLS    = 3,
    K93_DESK_STAGE_HANDSHAKE   = 4,
    K93_DESK_STAGE_AUTH        = 5,
    K93_DESK_STAGE_PAIRING     = 6,
    K93_DESK_STAGE_STREAM_INIT = 7,
    K93_DESK_STAGE_FIRST_FRAME = 8
} K93DeskTelemetryStage;

typedef struct K93DeskPerfSnapshot {
    K93DeskProtocolKind    protocol;
    K93DeskConnectionState state;
    float                  fps;
    float                  rtt_ms;
    float                  decode_ms;
    float                  upload_ms;
    float                  mbps;
    float                  rss_mb;
    uint64_t               dropped_frames;
    uint64_t               still444_tiles;
    uint64_t               frames_received;
    uint64_t               frames_decoded;
    uint64_t               bytes_received;
    uint64_t               bytes_sent;
    uint16_t               video_width;
    uint16_t               video_height;
    bool                   using_h264;
    bool                   is_still_444;
    bool                   is_tls_encrypted;
    bool                   is_wired_usb;
    char                   mode_name[K93_DESK_MODE_NAME_MAX];
} K93DeskPerfSnapshot;

K93_DESK_INLINE const char * K93_DESK_TEL_NONNULL k93_desk_telemetry_stage_name(K93DeskTelemetryStage stage) {
    switch (stage) {
        case K93_DESK_STAGE_DNS:         return "dns";
        case K93_DESK_STAGE_TCP:         return "tcp";
        case K93_DESK_STAGE_TLS:         return "tls";
        case K93_DESK_STAGE_STARTTLS:    return "starttls";
        case K93_DESK_STAGE_HANDSHAKE:   return "handshake";
        case K93_DESK_STAGE_AUTH:        return "auth";
        case K93_DESK_STAGE_PAIRING:     return "pairing";
        case K93_DESK_STAGE_STREAM_INIT: return "stream_init";
        case K93_DESK_STAGE_FIRST_FRAME: return "first_frame";
        default:                         return "unknown";
    }
}

K93_DESK_INLINE void k93_desk_perf_snapshot_from_stats(K93DeskPerfSnapshot * K93_DESK_TEL_NULLABLE out_snap,
                                                       const K93DeskSessionStats * K93_DESK_TEL_NULLABLE stats,
                                                       float upload_ms,
                                                       uint64_t still444_tiles) {
    if (!out_snap) {
        return;
    }
    memset(out_snap, 0, sizeof(*out_snap));
    if (!stats) {
        return;
    }
    out_snap->protocol         = stats->protocol;
    out_snap->state            = stats->state;
    out_snap->fps              = stats->fps;
    out_snap->rtt_ms           = stats->rtt_ms;
    out_snap->decode_ms        = stats->decode_ms;
    out_snap->upload_ms        = (upload_ms > 0.0f) ? upload_ms : stats->upload_ms;
    out_snap->mbps             = (float)stats->bitrate_kbps / 1000.0f;
    out_snap->rss_mb           = 0.0f; /* Auto-sampled from Mach RSS if <= 0 */
    out_snap->dropped_frames   = stats->dropped_frames;
    out_snap->still444_tiles   = (still444_tiles > 0u) ? still444_tiles : stats->still444_tiles;
    out_snap->frames_received  = stats->frames_received;
    out_snap->frames_decoded   = stats->frames_decoded;
    out_snap->bytes_received   = stats->bytes_received;
    out_snap->bytes_sent       = stats->bytes_sent;
    out_snap->video_width      = stats->video_width;
    out_snap->video_height     = stats->video_height;
    out_snap->using_h264       = stats->using_h264;
    out_snap->is_still_444     = stats->is_still_444;
    out_snap->is_tls_encrypted = stats->is_tls_encrypted;
    out_snap->is_wired_usb     = stats->is_wired_usb;
    memcpy(out_snap->mode_name, stats->mode_name, sizeof(out_snap->mode_name));
    out_snap->mode_name[sizeof(out_snap->mode_name) - 1u] = '\0';
}

/* C-callable convenience hooks forwarding to [K93DeskTelemetry sharedTelemetry] */
void k93_desk_telemetry_log_connect_attempt(K93DeskProtocolKind protocol,
                                            K93DeskHostPreset preset,
                                            const char * K93_DESK_TEL_NULLABLE host,
                                            uint16_t port,
                                            bool tls_enabled);

void k93_desk_telemetry_log_stage(K93DeskProtocolKind protocol,
                                  K93DeskTelemetryStage stage,
                                  double duration_ms,
                                  bool success,
                                  const char * K93_DESK_TEL_NULLABLE detail);

void k93_desk_telemetry_log_auth(K93DeskProtocolKind protocol,
                                 const char * K93_DESK_TEL_NULLABLE auth_method,
                                 int32_t security_code,
                                 bool tls_active,
                                 const char * K93_DESK_TEL_NULLABLE detail);

void k93_desk_telemetry_log_error(K93DeskProtocolKind protocol,
                                  int32_t error_code,
                                  int os_errno,
                                  const char * K93_DESK_TEL_NULLABLE stage,
                                  const char * K93_DESK_TEL_NULLABLE server_reason,
                                  const char * K93_DESK_TEL_NULLABLE message);

void k93_desk_telemetry_log_perf(const K93DeskPerfSnapshot * K93_DESK_TEL_NULLABLE snapshot, bool force);

void k93_desk_telemetry_log_still444_tile(K93DeskProtocolKind protocol,
                                          uint16_t width,
                                          uint16_t height,
                                          float upload_ms);

void k93_desk_telemetry_log_keyframe_req(K93DeskProtocolKind protocol,
                                         const char * K93_DESK_TEL_NULLABLE reason);

void k93_desk_telemetry_log_disconnect(K93DeskProtocolKind protocol,
                                       const char * K93_DESK_TEL_NULLABLE reason,
                                       int32_t error_code,
                                       const K93DeskSessionStats * K93_DESK_TEL_NULLABLE final_stats);

#ifdef __cplusplus
}
#endif

#ifdef __OBJC__
#import <Foundation/Foundation.h>

@class K93TelemetryRecorder;

NS_ASSUME_NONNULL_BEGIN

FOUNDATION_EXPORT NSString * const K93DeskTelemetryLANServerDidChangeNotification;

@interface K93DeskTelemetry : NSObject

@property (nonatomic, strong, readonly, nullable) K93TelemetryRecorder *recorder;
@property (nonatomic, copy, readonly) NSString *baseDirectory;
@property (nonatomic, copy, readonly) NSString *telemetryDirectory;
@property (nonatomic, copy, readonly, nullable) NSString *currentSessionFilePath;
@property (nonatomic, copy, readonly, nullable) NSDictionary<NSString *, id> *lastPostmortemSummary;

@property (nonatomic, assign, readonly) BOOL lanServerRunning;
@property (nonatomic, assign, readonly) uint16_t lanServerPort;
@property (nonatomic, copy, readonly, nullable) NSString *lanServerBaseURL;

+ (instancetype)sharedTelemetry;

/* Isolated initializer for unit/self-tests using a temporary base directory. */
- (instancetype)initWithBaseDirectory:(nullable NSString *)baseDirectory;

/* Current Mach resident set size in MiB (used for RSS telemetry & leak deltas). */
+ (float)currentRSSMB;

/* ---- Session Lifecycle & Sanitized Profile Logging ---- */

/* Starts a tracked remote desktop session and emits a secret-redacted profile summary. */
- (void)beginSessionWithProfile:(const K93DeskHostProfile *)profile;

/* Emits a connect attempt event (safe for direct backend / bench runs outside SessionManager). */
- (void)recordConnectAttemptForProtocol:(K93DeskProtocolKind)protocol
                                 preset:(K93DeskHostPreset)preset
                                   host:(nullable NSString *)host
                                   port:(uint16_t)port
                             tlsEnabled:(BOOL)tlsEnabled;

/* Records DNS / TCP / TLS / STARTTLS / Handshake / Auth / Pairing / StreamInit / FirstFrame timings. */
- (void)recordStage:(K93DeskTelemetryStage)stage
           protocol:(K93DeskProtocolKind)protocol
         durationMs:(double)durationMs
            success:(BOOL)success
             detail:(nullable NSString *)detail;

/* Records negotiated auth & security method (ARD sec=30, DES sec=2, NLA, HMAC-SHA256, etc.). */
- (void)recordAuthNegotiatedForProtocol:(K93DeskProtocolKind)protocol
                                 method:(NSString *)authMethod
                           securityCode:(int32_t)securityCode
                              tlsActive:(BOOL)tlsActive
                                 detail:(nullable NSString *)detail;

/* Records connection state transitions (CONNECTING -> PAIRING -> STREAMING -> DISCONNECTED/ERROR). */
- (void)recordStateChange:(K93DeskConnectionState)state
                 protocol:(K93DeskProtocolKind)protocol
                  message:(nullable NSString *)message;

/* Records exact K93DeskErrorCode + POSIX errno + server rejection reason + redacted detail message. */
- (void)recordErrorForProtocol:(K93DeskProtocolKind)protocol
                     errorCode:(NSInteger)errorCode
                       osErrno:(int)osErrno
                         stage:(nullable NSString *)stage
                  serverReason:(nullable NSString *)serverReason
                       message:(nullable NSString *)message;

/* Records 1s periodic perf snapshot (throttled to >= 1000 ms unless force == YES). */
- (void)recordPerfSnapshot:(const K93DeskPerfSnapshot *)snapshot force:(BOOL)force;

/* Convenience overload deriving K93DeskPerfSnapshot directly from K93DeskSessionStats. */
- (void)recordPerfFromStats:(const K93DeskSessionStats *)stats
                   uploadMs:(float)uploadMs
              still444Tiles:(uint64_t)still444Tiles
                      force:(BOOL)force;

/* Records a 4:4:4 still-refinement tile event and increments the session tile counter. */
- (void)recordStill444TileForProtocol:(K93DeskProtocolKind)protocol
                                width:(uint16_t)width
                               height:(uint16_t)height
                             uploadMs:(float)uploadMs;

/* Records an IDR keyframe / full-refresh request. */
- (void)recordKeyframeRequestForProtocol:(K93DeskProtocolKind)protocol
                                  reason:(nullable NSString *)reason;

/* Records a K93MemoryCoordinator memory warning tier event. */
- (void)recordMemoryWarningTier:(NSInteger)tier rssMB:(float)rssMB;

/* Emits clean postmortem summary JSONL record, flushes disk log, clears ephemeral secrets, and returns summary. */
- (NSDictionary<NSString *, id> *)endSessionForProtocol:(K93DeskProtocolKind)protocol
                                                 reason:(nullable NSString *)reason
                                              errorCode:(NSInteger)errorCode
                                             finalStats:(nullable const K93DeskSessionStats *)finalStats;

/* ---- Runtime Secret Redaction ---- */

/* Registers a transient runtime secret (password, token, PIN) to scrub from any error/detail text. */
- (void)registerEphemeralSecret:(nullable NSString *)secret;
- (void)clearEphemeralSecrets;
- (NSString *)redactString:(nullable NSString *)input;

/* ---- Persistence, Export & Optional Read-Only LAN HTTP Server ---- */

- (void)flush;
- (NSArray<NSString *> *)listSessionFiles;
- (nullable NSString *)exportLatestSessionJSONL;

/*
 * Starts an optional read-only LAN HTTP server exposing:
 *   GET /api/telemetry/sessions
 *   GET /api/telemetry/latest
 *   GET /api/telemetry/export/<id>
 * Pass port == 0 for an OS-assigned ephemeral port (ideal for self-tests),
 * or K93_DESK_TELEMETRY_DEFAULT_LAN_PORT (49380) for LAN curl pulls.
 */
- (BOOL)startLANServerOnPort:(uint16_t)port
                       error:(NSError * _Nullable * _Nullable)error;

- (BOOL)startLANServerOnBindAddress:(nullable NSString *)bindAddress
                               port:(uint16_t)port
                              error:(NSError * _Nullable * _Nullable)error;

- (void)stopLANServer;

@end

NS_ASSUME_NONNULL_END
#endif /* __OBJC__ */

#endif /* K93_DESK_TELEMETRY_H */
