/*
 * K93VNCBackend.m
 * K93Desk v1.2.0 - Objective-C ARC VNC / RFB 3.8 & 3.889 (ARD) Turbo Backend (<K93DeskBackend>)
 *
 * Threading, Zero-Leak & Low-Latency Design:
 * - All socket/TLS/RFB reads and writes execute strictly on a single serial
 *   worker queue (_ioQueue) so Mbed TLS SSL state is never accessed concurrently.
 * - EVERY iteration of the _ioQueue worker loop (and every GCD/ImageIO callback)
 *   runs inside an explicit inner @autoreleasepool { ... } so 500+ consecutive
 *   frames produce ZERO Objective-C autorelease accumulation (< 28 MB steady RSS).
 * - Per-rect NSData / heap allocations are eliminated via a fixed pre-allocated
 *   4-slot reusable staging ring (4 x 1.5 MB = 6.0 MB hard cap, allocated once per
 *   session, deterministically freed on disconnect/dealloc). Oversized rects are
 *   band-sliced cleanly across slots with coalesced main-thread glTexSubImage2D
 *   upload and a single present per batch.
 * - Dual pixel format turbo pipeline:
 *     Fast Motion (default): 16-bit RGB565 (K93GLESPixelFormatRGB565) + Tight JPEG
 *       (Q6, C1) / ZRLE / Hextile / CopyRect / Raw + optional 350ms idle 4:4:4 snap.
 *     Crisp 4:4:4 (1-tap toggle): 32-bit RGBA8888 (K93GLESPixelFormatRGBA8) +
 *       lossless ZRLE / Hextile / Zlib / Tight / Raw, switched cleanly mid-session.
 * - Tight 4ms poll slice, TCP_NODELAY, pipelined FramebufferUpdateRequest, real
 *   EMA-smoothed RTT & decode_ms telemetry, and 60 Hz (16ms) pointer coalescing
 *   with immediate pre-click/pre-wheel flush.
 */

#import "backends/vnc/K93VNCBackend.h"
#import "backends/vnc/K93VNCCore.h"
#import "core/K93DeskTelemetry.h"
#import <K93ApplianceKit.h>
#import <CoreGraphics/CoreGraphics.h>
#import <ImageIO/ImageIO.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define K93_VNC_STAGING_SLOTS       4u
#define K93_VNC_STAGING_SLOT_BYTES  (1536u * 1024u) /* 4 x 1.5 MB = 6.0 MB hard cap */
#define K93_VNC_INPUT_QUEUE_CAP     128u
#define K93_VNC_POINTER_COALESCE_US 16000u          /* 60 Hz max outbound pointer rate */
#define K93_VNC_POLL_SLICE_MS       4u              /* Tight 4ms low-latency poll slice */
#define K93_VNC_STATS_INTERVAL_US   250000u         /* 4 Hz live HUD telemetry updates */

typedef enum K93VNCStagingSlotState {
    K93_VNC_SLOT_FREE    = 0,
    K93_VNC_SLOT_WRITING = 1,
    K93_VNC_SLOT_READY   = 2,
    K93_VNC_SLOT_READING = 3
} K93VNCStagingSlotState;

typedef struct K93VNCStagingSlot {
    uint8_t               *pixels;
    size_t                 capacity;
    K93VNCStagingSlotState state;
    uint64_t               gen;
    uint16_t               x;
    uint16_t               y;
    uint16_t               w;
    uint16_t               h;
    uint16_t               fbW;
    uint16_t               fbH;
    size_t                 rowBytes;
    K93GLESPixelFormat     glFormat;
    BOOL                   lossless;
    BOOL                   shouldPresent;
} K93VNCStagingSlot;

static uint64_t k93VNCBackendNowUs(void) {
    struct timeval tv;
    if (gettimeofday(&tv, NULL) != 0) {
        return 0u;
    }
    return (uint64_t)tv.tv_sec * 1000000u + (uint64_t)tv.tv_usec;
}

static struct timespec k93VNCBackendDeadlineMs(uint32_t deltaMs) {
    struct timeval tv;
    memset(&tv, 0, sizeof(tv));
    (void)gettimeofday(&tv, NULL);
    uint64_t nsec = (uint64_t)tv.tv_usec * 1000u + (uint64_t)deltaMs * 1000000u;
    struct timespec ts;
    ts.tv_sec = tv.tv_sec + (time_t)(nsec / 1000000000u);
    ts.tv_nsec = (long)(nsec % 1000000000u);
    return ts;
}

static void k93_vnc_backend_secure_zero(void *ptr, size_t len) {
    if (!ptr || len == 0u) {
        return;
    }
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len-- > 0u) {
        *p++ = 0u;
    }
}

static bool k93_vnc_is_valid_hex_sha256(const char *s) {
    if (!s || strlen(s) != 64u) {
        return false;
    }
    for (size_t i = 0u; i < 64u; i++) {
        unsigned char c = (unsigned char)s[i];
        bool ok = (c >= '0' && c <= '9') ||
                  (c >= 'a' && c <= 'f') ||
                  (c >= 'A' && c <= 'F');
        if (!ok) {
            return false;
        }
    }
    return true;
}

static K93GLESPixelFormat k93VNCGLESFormatFromDeskFormat(K93DeskPixelFormat fmt) {
    if (fmt == K93_DESK_PIXFMT_RGB565) {
        return K93GLESPixelFormatRGB565;
    }
    if (fmt == K93_DESK_PIXFMT_BGRA8) {
        return K93GLESPixelFormatBGRA8;
    }
    return K93GLESPixelFormatRGBA8;
}

static K93DeskErrorCode k93VNCErrorCodeFromStatus(int rc) {
    if (rc == K93_VNC_ERR_CREDS_REQUIRED) {
        return K93DeskErrorCredentialsRequired;
    }
    if (rc == K93_VNC_ERR_AUTH) {
        return K93DeskErrorAuthFailed;
    }
    if (rc == K93_VNC_ERR_TLS) {
        return K93DeskErrorTLSFailed;
    }
    if (rc == K93_VNC_ERR_TIMEOUT) {
        return K93DeskErrorTimeout;
    }
    if (rc == K93_VNC_ERR_OOM) {
        return K93DeskErrorOutOfMemory;
    }
    if (rc == K93_VNC_ERR_UNSUPPORTED || rc == K93_VNC_ERR_PROTOCOL || rc == K93_VNC_ERR_BOUNDS) {
        return K93DeskErrorProtocolViolation;
    }
    return K93DeskErrorConnectionFailed;
}

static const void *kK93VNCIoQueueKey = &kK93VNCIoQueueKey;

/*
 * Zero-leak iOS 8.4.1-safe ImageIO JPEG decoder for Tight JPEG subencoding.
 * Runs inside its own @autoreleasepool, writes directly into caller's reusable
 * RGBA8888 destination/scratch buffer, and deterministically releases every
 * CoreFoundation/ImageIO/CoreGraphics object on every code path.
 */
static int k93VNCBackendDecodeJPEG(const uint8_t *jpegData,
                                   size_t jpegLen,
                                   uint16_t expectedW,
                                   uint16_t expectedH,
                                   uint8_t *outRGBA,
                                   size_t outStride,
                                   void *userCtx) {
    (void)userCtx;
    if (!jpegData || jpegLen == 0u || !outRGBA || expectedW == 0u || expectedH == 0u) {
        return -1;
    }
    if (outStride < (size_t)expectedW * 4u) {
        return -1;
    }

    @autoreleasepool {
        CFDataRef cfData = CFDataCreateWithBytesNoCopy(kCFAllocatorDefault,
                                                       jpegData,
                                                       (CFIndex)jpegLen,
                                                       kCFAllocatorNull);
        if (!cfData) {
            return -1;
        }

        CGImageSourceRef src = CGImageSourceCreateWithData(cfData, NULL);
        CFRelease(cfData);
        if (!src) {
            return -1;
        }

        /* Pre-decode dimension check blocks JPEG decompression bombs before allocation */
        CFDictionaryRef props = CGImageSourceCopyPropertiesAtIndex(src, 0, NULL);
        if (!props) {
            CFRelease(src);
            return -1;
        }
        CFNumberRef wNum = (CFNumberRef)CFDictionaryGetValue(props, kCGImagePropertyPixelWidth);
        CFNumberRef hNum = (CFNumberRef)CFDictionaryGetValue(props, kCGImagePropertyPixelHeight);
        int64_t imgW = 0;
        int64_t imgH = 0;
        BOOL dimsOk = (wNum != NULL && hNum != NULL &&
                       CFNumberGetValue(wNum, kCFNumberSInt64Type, &imgW) &&
                       CFNumberGetValue(hNum, kCFNumberSInt64Type, &imgH));
        CFRelease(props);
        if (!dimsOk || imgW <= 0 || imgH <= 0 ||
            imgW > (int64_t)K93_VNC_MAX_FB_WIDTH ||
            imgH > (int64_t)K93_VNC_MAX_FB_HEIGHT ||
            (uint64_t)imgW * (uint64_t)imgH > (uint64_t)K93_VNC_MAX_FB_WIDTH * (uint64_t)K93_VNC_MAX_FB_HEIGHT) {
            CFRelease(src);
            return -1;
        }

        const void *keys[1] = { kCGImageSourceShouldCache };
        const void *vals[1] = { kCFBooleanFalse };
        CFDictionaryRef opts = CFDictionaryCreate(kCFAllocatorDefault,
                                                  keys,
                                                  vals,
                                                  1,
                                                  &kCFTypeDictionaryKeyCallBacks,
                                                  &kCFTypeDictionaryValueCallBacks);

        CGImageRef image = CGImageSourceCreateImageAtIndex(src, 0, opts);
        if (opts) {
            CFRelease(opts);
        }
        CFRelease(src);
        if (!image) {
            return -1;
        }

        CGColorSpaceRef cs = CGColorSpaceCreateDeviceRGB();
        if (!cs) {
            CGImageRelease(image);
            return -1;
        }

        CGBitmapInfo bmpInfo = kCGImageAlphaNoneSkipLast | kCGBitmapByteOrder32Big;
        CGContextRef ctx = CGBitmapContextCreate(outRGBA,
                                                 (size_t)expectedW,
                                                 (size_t)expectedH,
                                                 8u,
                                                 outStride,
                                                 cs,
                                                 bmpInfo);
        CGColorSpaceRelease(cs);
        if (!ctx) {
            CGImageRelease(image);
            return -1;
        }

        CGContextSetInterpolationQuality(ctx, kCGInterpolationNone);
        CGContextDrawImage(ctx, CGRectMake(0.0, 0.0, (CGFloat)expectedW, (CGFloat)expectedH), image);
        CGContextRelease(ctx);
        CGImageRelease(image);

        for (uint16_t y = 0u; y < expectedH; y++) {
            uint8_t *row = outRGBA + (size_t)y * outStride;
            for (uint16_t x = 0u; x < expectedW; x++) {
                row[(size_t)x * 4u + 3u] = 0xFFu;
            }
        }
        return 0;
    }
}

@interface K93VNCBackend () {
    NSLock *_lock;
    dispatch_queue_t _ioQueue;
    K93VNCClient *_client;
    int _wakePipe[2];
    K93DeskConnectionState _state;
    BOOL _still444Active;
    BOOL _autoStillRefineEnabled;
    BOOL _stopRequested;
    uint64_t _sessionGen;
    BOOL _needsFullGLResync;
    BOOL _pendingPostResizeRefresh;
    K93DeskSessionStats _cachedStats;
    BOOL _isWiredUSB;

    /* Per-session telemetry state (guarded by _lock unless _ioQueue-only) */
    uint64_t _connectStartUs;
    uint64_t _stageStartUs;
    NSString *_currentStageName;
    BOOL _firstFrameLogged;
    float _lastUploadMs;
    uint64_t _still444TilesCount;

    /* Fixed 4-slot reusable staging ring (strictly guarded by _stagingMu, NEVER nested with _lock) */
    pthread_mutex_t _stagingMu;
    pthread_cond_t _stagingCond;
    BOOL _stagingSyncInited;
    BOOL _stagingAllocated;
    BOOL _stagingStop;
    BOOL _stagingDrainScheduled;
    uint64_t _stagingGen;
    uint32_t _stagingWriteIdx;
    uint32_t _stagingReadIdx;
    K93VNCStagingSlot _stagingSlots[K93_VNC_STAGING_SLOTS];

    /* Outbound commands & 60 Hz pointer coalescing drained exclusively on _ioQueue */
    K93DeskInputEvent _inputRing[K93_VNC_INPUT_QUEUE_CAP];
    uint32_t _inputHead;
    uint32_t _inputCount;
    BOOL _hasPendingPointerMove;
    K93DeskInputEvent _pendingPointerMove;
    uint64_t _lastPointerSentUs;
    BOOL _pendingFullRefresh;
    BOOL _pendingLosslessUpdate;
    BOOL _pendingLosslessValue;
    uint64_t _pendingLosslessReqUs;
    BOOL _pendingResize;
    uint16_t _pendingResizeW;
    uint16_t _pendingResizeH;

    __weak K93H264Decoder *_videoDecoder;
    __weak K93GLESFramebufferRenderer *_fbRenderer;
    __weak K93AudioEngine *_audioEngine;
}
- (void)handleCoreDirtyRect:(const K93DeskDirtyRect *)rect;
- (void)handleCoreResizeWidth:(uint16_t)width height:(uint16_t)height;
- (void)handleCoreClipboard:(const char *)utf8Text length:(size_t)len;
- (void)handleCoreStageMessage:(NSString *)stageMsg;
- (void)drainStagingRingOnMainThread;
@end

static void k93VNCCoreDirtyRectCB(const K93DeskDirtyRect *rect, void *userCtx) {
    K93VNCBackend *backend = (__bridge K93VNCBackend *)userCtx;
    if (backend && rect) {
        [backend handleCoreDirtyRect:rect];
    }
}

static void k93VNCCoreResizeCB(uint16_t width, uint16_t height, void *userCtx) {
    K93VNCBackend *backend = (__bridge K93VNCBackend *)userCtx;
    if (backend) {
        [backend handleCoreResizeWidth:width height:height];
    }
}

static void k93VNCCoreClipboardCB(const char *utf8Text, size_t len, void *userCtx) {
    K93VNCBackend *backend = (__bridge K93VNCBackend *)userCtx;
    if (backend && utf8Text) {
        [backend handleCoreClipboard:utf8Text length:len];
    }
}

static void k93VNCCoreStageCB(const char *stageMsg, void *userCtx) {
    K93VNCBackend *backend = (__bridge K93VNCBackend *)userCtx;
    if (backend && stageMsg && stageMsg[0] != '\0') {
        NSString *msg = [NSString stringWithUTF8String:stageMsg];
        if (msg.length > 0) {
            [backend handleCoreStageMessage:msg];
        }
    }
}

@implementation K93VNCBackend

@synthesize delegate = _delegate;

- (instancetype)init {
    self = [super init];
    if (self) {
        _lock = [[NSLock alloc] init];
        _ioQueue = dispatch_queue_create("org.olekkut.k93desk.vnc.io", DISPATCH_QUEUE_SERIAL);
        dispatch_queue_set_specific(_ioQueue, kK93VNCIoQueueKey, (void *)kK93VNCIoQueueKey, NULL);
        _client = NULL;
        _wakePipe[0] = -1;
        _wakePipe[1] = -1;
        _state = K93_DESK_STATE_DISCONNECTED;
        _still444Active = NO;
        _autoStillRefineEnabled = YES;
        _stopRequested = NO;
        _sessionGen = 0u;
        _needsFullGLResync = NO;
        _pendingPostResizeRefresh = NO;
        memset(_stagingSlots, 0, sizeof(_stagingSlots));
        if (pthread_mutex_init(&_stagingMu, NULL) == 0) {
            if (pthread_cond_init(&_stagingCond, NULL) == 0) {
                _stagingSyncInited = YES;
            } else {
                pthread_mutex_destroy(&_stagingMu);
            }
        }
        memset(&_cachedStats, 0, sizeof(_cachedStats));
        _cachedStats.protocol = K93_DESK_PROTO_VNC;
        _cachedStats.state = K93_DESK_STATE_DISCONNECTED;
        _cachedStats.is_still_444 = false;
        snprintf(_cachedStats.mode_name, sizeof(_cachedStats.mode_name), "VNC RGB565 Fast");
        snprintf(_cachedStats.status_message, sizeof(_cachedStats.status_message), "Disconnected");
    }
    return self;
}

- (void)dealloc {
    [self disconnectFromDealloc:YES];
    [self freeStagingRingWaitingForReaders];
    if (_stagingSyncInited) {
        pthread_cond_destroy(&_stagingCond);
        pthread_mutex_destroy(&_stagingMu);
        _stagingSyncInited = NO;
    }
}

#pragma mark - Fixed 4-Slot Reusable Staging Ring (Zero Steady-State Alloc)

- (BOOL)ensureStagingRingAllocatedLocked {
    if (_stagingAllocated) {
        return YES;
    }
    for (uint32_t i = 0u; i < K93_VNC_STAGING_SLOTS; i++) {
        uint8_t *buf = (uint8_t *)malloc(K93_VNC_STAGING_SLOT_BYTES);
        if (!buf) {
            for (uint32_t j = 0u; j < i; j++) {
                free(_stagingSlots[j].pixels);
                _stagingSlots[j].pixels = NULL;
                _stagingSlots[j].capacity = 0u;
                _stagingSlots[j].state = K93_VNC_SLOT_FREE;
            }
            return NO;
        }
        _stagingSlots[i].pixels = buf;
        _stagingSlots[i].capacity = K93_VNC_STAGING_SLOT_BYTES;
        _stagingSlots[i].state = K93_VNC_SLOT_FREE;
        _stagingSlots[i].gen = 0u;
    }
    _stagingWriteIdx = 0u;
    _stagingReadIdx = 0u;
    _stagingAllocated = YES;
    return YES;
}

- (BOOL)anyStagingSlotReadingLocked {
    for (uint32_t i = 0u; i < K93_VNC_STAGING_SLOTS; i++) {
        if (_stagingSlots[i].state == K93_VNC_SLOT_READING) {
            return YES;
        }
    }
    return NO;
}

- (void)freeStagingRingWaitingForReaders {
    if (!_stagingSyncInited) {
        return;
    }
    pthread_mutex_lock(&_stagingMu);
    /* Discard any unread READY slots immediately so main thread skips them cleanly. */
    for (uint32_t i = 0u; i < K93_VNC_STAGING_SLOTS; i++) {
        if (_stagingSlots[i].state == K93_VNC_SLOT_READY) {
            _stagingSlots[i].state = K93_VNC_SLOT_FREE;
        }
    }
    _stagingDrainScheduled = NO;

    /*
     * If main thread is actively inside glTexSubImage2D on a READING slot (only possible
     * when disconnect runs off main thread), wait for it to finish before freeing buffers.
     */
    if (![NSThread isMainThread]) {
        uint32_t waits = 0u;
        while ([self anyStagingSlotReadingLocked] && waits < 100u) {
            struct timespec ts = k93VNCBackendDeadlineMs(10u);
            (void)pthread_cond_timedwait(&_stagingCond, &_stagingMu, &ts);
            waits++;
        }
    }

    if (![self anyStagingSlotReadingLocked]) {
        for (uint32_t i = 0u; i < K93_VNC_STAGING_SLOTS; i++) {
            free(_stagingSlots[i].pixels);
            _stagingSlots[i].pixels = NULL;
            _stagingSlots[i].capacity = 0u;
            _stagingSlots[i].state = K93_VNC_SLOT_FREE;
            _stagingSlots[i].gen = 0u;
        }
        _stagingAllocated = NO;
        _stagingWriteIdx = 0u;
        _stagingReadIdx = 0u;
    }
    pthread_cond_broadcast(&_stagingCond);
    pthread_mutex_unlock(&_stagingMu);
}

- (NSUInteger)queuedStagingSlotsCount {
    if (!_stagingSyncInited) {
        return 0u;
    }
    NSUInteger busy = 0u;
    pthread_mutex_lock(&_stagingMu);
    for (uint32_t i = 0u; i < K93_VNC_STAGING_SLOTS; i++) {
        if (_stagingSlots[i].state != K93_VNC_SLOT_FREE) {
            busy++;
        }
    }
    pthread_mutex_unlock(&_stagingMu);
    return busy;
}

- (void)drainStagingRingOnMainThread {
    @autoreleasepool {
        if (!_stagingSyncInited) {
            return;
        }

        BOOL didUpload = NO;
        BOOL wantPresent = NO;
        K93GLESFramebufferRenderer *presentRenderer = nil;

        for (;;) {
            uint64_t slotGen = 0u;
            uint16_t rx = 0u, ry = 0u, rw = 0u, rh = 0u, fbW = 0u, fbH = 0u;
            size_t rowBytes = 0u;
            K93GLESPixelFormat glFmt = K93GLESPixelFormatRGBA8;
            BOOL lossless = NO;
            BOOL shouldPresent = NO;
            const uint8_t *pxPtr = NULL;
            uint32_t idx = 0u;

            pthread_mutex_lock(&_stagingMu);
            idx = _stagingReadIdx;
            K93VNCStagingSlot *slot = &_stagingSlots[idx];
            if (slot->state != K93_VNC_SLOT_READY) {
                _stagingDrainScheduled = NO;
                pthread_mutex_unlock(&_stagingMu);
                break;
            }
            if (_stagingStop || slot->gen != _stagingGen || slot->pixels == NULL) {
                slot->state = K93_VNC_SLOT_FREE;
                _stagingReadIdx = (_stagingReadIdx + 1u) % K93_VNC_STAGING_SLOTS;
                pthread_cond_broadcast(&_stagingCond);
                pthread_mutex_unlock(&_stagingMu);
                continue;
            }
            slot->state = K93_VNC_SLOT_READING;
            slotGen = slot->gen;
            rx = slot->x;
            ry = slot->y;
            rw = slot->w;
            rh = slot->h;
            fbW = slot->fbW;
            fbH = slot->fbH;
            rowBytes = slot->rowBytes;
            glFmt = slot->glFormat;
            lossless = slot->lossless;
            shouldPresent = slot->shouldPresent;
            pxPtr = slot->pixels;
            pthread_mutex_unlock(&_stagingMu);

            [_lock lock];
            BOOL stale = (_sessionGen != slotGen || _stopRequested);
            K93GLESFramebufferRenderer *r = _fbRenderer;
            [_lock unlock];

            if (!stale && r && r.glesContext && !r.glesContext.backgrounded &&
                pxPtr != NULL && rw > 0u && rh > 0u && fbW > 0u && fbH > 0u) {
                K93GLESFilterMode desiredFilter = (glFmt == K93GLESPixelFormatRGBA8 && lossless)
                                                      ? K93GLESFilterModeNearest
                                                      : K93GLESFilterModeLinear;
                if (r.textureID == 0 ||
                    r.framebufferWidth != (NSInteger)fbW ||
                    r.framebufferHeight != (NSInteger)fbH ||
                    r.pixelFormat != glFmt) {
                    r.filterMode = desiredFilter;
                    (void)[r configureWithWidth:(NSInteger)fbW
                                         height:(NSInteger)fbH
                                    pixelFormat:glFmt];
                } else if (r.filterMode != desiredFilter) {
                    r.filterMode = desiredFilter;
                }

                CGRect dirtyCGRect = CGRectMake((CGFloat)rx, (CGFloat)ry, (CGFloat)rw, (CGFloat)rh);
                uint64_t tUp0 = k93VNCBackendNowUs();
                if ([r updateDirtyRect:dirtyCGRect pixels:pxPtr stride:rowBytes]) {
                    uint64_t tUp1 = k93VNCBackendNowUs();
                    float upMs = (tUp1 >= tUp0) ? (float)((double)(tUp1 - tUp0) / 1000.0) : 0.0f;
                    [_lock lock];
                    _lastUploadMs = (_lastUploadMs <= 0.0f)
                        ? upMs
                        : (_lastUploadMs * 0.75f + upMs * 0.25f);
                    _cachedStats.upload_ms = _lastUploadMs;
                    [_lock unlock];
                    didUpload = YES;
                    presentRenderer = r;
                    if (shouldPresent) {
                        wantPresent = YES;
                    }
                }
            }

            pthread_mutex_lock(&_stagingMu);
            _stagingSlots[idx].state = K93_VNC_SLOT_FREE;
            _stagingReadIdx = (_stagingReadIdx + 1u) % K93_VNC_STAGING_SLOTS;
            pthread_cond_broadcast(&_stagingCond);
            pthread_mutex_unlock(&_stagingMu);
        }

        if (didUpload && wantPresent && presentRenderer) {
            K93GLESContext *ctx = presentRenderer.glesContext;
            if (ctx && !ctx.backgrounded) {
                id layerDel = ctx.layer.delegate;
                if (layerDel && [layerDel isKindOfClass:[K93GLESFramebufferView class]]) {
                    [(K93GLESFramebufferView *)layerDel renderNow];
                } else if ([ctx bindDefaultFramebuffer]) {
                    [presentRenderer renderInViewportSize:CGSizeMake((CGFloat)ctx.drawableWidth,
                                                                     (CGFloat)ctx.drawableHeight)];
                    [ctx present];
                }
            }
        }
    }
}

#pragma mark - Self-Pipe Wake Helpers

- (void)openWakePipe {
    if (_wakePipe[0] >= 0) {
        return;
    }
    if (pipe(_wakePipe) == 0) {
        for (int i = 0; i < 2; i++) {
            int fl = fcntl(_wakePipe[i], F_GETFL, 0);
            if (fl >= 0) {
                (void)fcntl(_wakePipe[i], F_SETFL, fl | O_NONBLOCK);
            }
            int fdfl = fcntl(_wakePipe[i], F_GETFD, 0);
            if (fdfl >= 0) {
                (void)fcntl(_wakePipe[i], F_SETFD, fdfl | FD_CLOEXEC);
            }
        }
    } else {
        _wakePipe[0] = -1;
        _wakePipe[1] = -1;
    }
}

- (void)closeWakePipe {
    if (_wakePipe[0] >= 0) {
        close(_wakePipe[0]);
        _wakePipe[0] = -1;
    }
    if (_wakePipe[1] >= 0) {
        close(_wakePipe[1]);
        _wakePipe[1] = -1;
    }
}

- (void)signalWakePipeLocked {
    if (_wakePipe[1] >= 0) {
        uint8_t b = 1u;
        ssize_t ignored = write(_wakePipe[1], &b, 1u);
        (void)ignored;
    }
}

- (void)drainWakePipe {
    int rfd = -1;
    [_lock lock];
    rfd = _wakePipe[0];
    [_lock unlock];
    if (rfd < 0) {
        return;
    }
    uint8_t buf[32];
    while (read(rfd, buf, sizeof(buf)) > 0) {
    }
}

#pragma mark - K93DeskBackend Properties

- (K93DeskProtocolKind)protocolKind {
    return K93_DESK_PROTO_VNC;
}

- (NSString *)pluginIdentifier {
    return [NSString stringWithUTF8String:k93_desk_protocol_id(K93_DESK_PROTO_VNC)];
}

- (NSString *)displayName {
    return @"VNC / RFB 3.8 (Turbo RGB565 / 4:4:4)";
}

- (K93DeskConnectionState)connectionState {
    [_lock lock];
    K93DeskConnectionState s = _state;
    [_lock unlock];
    return s;
}

- (BOOL)isStill444Active {
    [_lock lock];
    BOOL active = _still444Active;
    [_lock unlock];
    return active;
}

#pragma mark - Pipeline Attachment

- (void)attachVideoDecoder:(nullable K93H264Decoder *)videoDecoder
       framebufferRenderer:(nullable K93GLESFramebufferRenderer *)framebufferRenderer
               audioEngine:(nullable K93AudioEngine *)audioEngine {
    [_lock lock];
    _videoDecoder = videoDecoder;
    _fbRenderer = framebufferRenderer;
    _audioEngine = audioEngine;
    [_lock unlock];
}

#pragma mark - Helpers

- (NSError *)makeErrorWithCode:(K93DeskErrorCode)code message:(NSString *)message {
    return [NSError errorWithDomain:K93DeskErrorDomain
                               code:code
                           userInfo:@{
                               NSLocalizedDescriptionKey: message ? message : @"VNC error"
                           }];
}

- (void)transitionState:(K93DeskConnectionState)newState message:(nullable NSString *)message {
    [_lock lock];
    if (_stopRequested && newState != K93_DESK_STATE_DISCONNECTED) {
        [_lock unlock];
        return;
    }
    _state = newState;
    _cachedStats.state = newState;
    if (message && message.UTF8String != NULL) {
        snprintf(_cachedStats.status_message,
                 sizeof(_cachedStats.status_message),
                 "%s",
                 [message UTF8String]);
    }
    id<K93DeskBackendDelegate> del = _delegate;
    [_lock unlock];

    if (del && [del respondsToSelector:@selector(deskBackend:didChangeState:message:)]) {
        [del deskBackend:self didChangeState:newState message:message];
    }
}

/*
 * Emits exact NSError via didEncounterError: BEFORE didChangeState:ERROR so
 * K93DeskSessionManager preserves specific codes (CredentialsRequired / AuthFailed /
 * Timeout / TLSFailed) without swallowing them on state transition.
 */
- (void)failWithErrorCode:(K93DeskErrorCode)code message:(NSString *)message {
    NSString *safeMsg = (message.length > 0) ? message : @"VNC connection failed";
    [_lock lock];
    if (_stopRequested) {
        [_lock unlock];
        return;
    }
    _state = K93_DESK_STATE_ERROR;
    _cachedStats.state = K93_DESK_STATE_ERROR;
    if (safeMsg.UTF8String != NULL) {
        snprintf(_cachedStats.status_message,
                 sizeof(_cachedStats.status_message),
                 "%s",
                 [safeMsg UTF8String]);
    }
    id<K93DeskBackendDelegate> del = _delegate;
    [_lock unlock];

    NSError *err = [self makeErrorWithCode:code message:safeMsg];
    if (del && [del respondsToSelector:@selector(deskBackend:didEncounterError:)]) {
        [del deskBackend:self didEncounterError:err];
    }

    [_lock lock];
    id<K93DeskBackendDelegate> delAfter = _stopRequested ? nil : _delegate;
    [_lock unlock];
    if (delAfter && [delAfter respondsToSelector:@selector(deskBackend:didChangeState:message:)]) {
        [delAfter deskBackend:self didChangeState:K93_DESK_STATE_ERROR message:safeMsg];
    }
}

#pragma mark - Core Callbacks (Invoked on _ioQueue inside inner @autoreleasepool)

- (void)handleCoreStageMessage:(NSString *)stageMsg {
    if (stageMsg.length == 0) {
        return;
    }
    uint64_t nowUs = k93VNCBackendNowUs();
    double durMs = 0.0;
    [_lock lock];
    BOOL emit = (!_stopRequested && _state == K93_DESK_STATE_CONNECTING);
    if (_stageStartUs > 0u && nowUs >= _stageStartUs) {
        durMs = (double)(nowUs - _stageStartUs) / 1000.0;
    }
    _stageStartUs = nowUs;
    _currentStageName = [stageMsg copy];
    [_lock unlock];

    K93DeskTelemetryStage st = K93_DESK_STAGE_HANDSHAKE;
    if ([stageMsg rangeOfString:@"TLS" options:NSCaseInsensitiveSearch].location != NSNotFound ||
        [stageMsg rangeOfString:@"VeNCrypt" options:NSCaseInsensitiveSearch].location != NSNotFound) {
        st = K93_DESK_STAGE_STARTTLS;
    } else if ([stageMsg rangeOfString:@"ARD" options:NSCaseInsensitiveSearch].location != NSNotFound ||
               [stageMsg rangeOfString:@"DES" options:NSCaseInsensitiveSearch].location != NSNotFound ||
               [stageMsg rangeOfString:@"Auth" options:NSCaseInsensitiveSearch].location != NSNotFound ||
               [stageMsg rangeOfString:@"Security" options:NSCaseInsensitiveSearch].location != NSNotFound) {
        st = K93_DESK_STAGE_AUTH;
    } else if ([stageMsg rangeOfString:@"TCP" options:NSCaseInsensitiveSearch].location != NSNotFound) {
        st = K93_DESK_STAGE_TCP;
    }
    [[K93DeskTelemetry sharedTelemetry] recordStage:st
                                           protocol:K93_DESK_PROTO_VNC
                                         durationMs:durMs
                                            success:YES
                                             detail:stageMsg];

    if (emit) {
        [self transitionState:K93_DESK_STATE_CONNECTING message:stageMsg];
    }
}

- (void)handleCoreResizeWidth:(uint16_t)width height:(uint16_t)height {
    [_lock lock];
    uint64_t gen = _sessionGen;
    BOOL lossless = _still444Active;
    K93VNCClient *c = _client;
    K93GLESFramebufferRenderer *renderer = _fbRenderer;
    _cachedStats.video_width = width;
    _cachedStats.video_height = height;
    if (_state == K93_DESK_STATE_STREAMING) {
        _pendingPostResizeRefresh = YES;
    }
    [_lock unlock];

    if (!renderer || width == 0u || height == 0u) {
        return;
    }

    K93GLESPixelFormat glFmt = c ? k93VNCGLESFormatFromDeskFormat(k93_vnc_fb_pixel_format(c))
                                 : (lossless ? K93GLESPixelFormatRGBA8 : K93GLESPixelFormatRGB565);

    __weak K93VNCBackend *weakSelf = self;
    dispatch_async(dispatch_get_main_queue(), ^{
        @autoreleasepool {
            K93VNCBackend *strongSelf = weakSelf;
            if (!strongSelf) {
                return;
            }
            [strongSelf->_lock lock];
            BOOL stale = (strongSelf->_sessionGen != gen || strongSelf->_stopRequested);
            K93GLESFramebufferRenderer *r = strongSelf->_fbRenderer;
            [strongSelf->_lock unlock];
            if (stale || !r || !r.glesContext || r.glesContext.backgrounded) {
                return;
            }
            r.filterMode = (glFmt == K93GLESPixelFormatRGBA8 && lossless)
                               ? K93GLESFilterModeNearest
                               : K93GLESFilterModeLinear;
            (void)[r configureWithWidth:(NSInteger)width
                                 height:(NSInteger)height
                            pixelFormat:glFmt];
        }
    });
}

- (void)handleCoreDirtyRect:(const K93DeskDirtyRect *)rect {
    if (!rect || !rect->pixels || rect->width == 0u || rect->height == 0u) {
        return;
    }

    size_t bpp = (rect->pixel_format == K93_DESK_PIXFMT_RGB565) ? 2u : 4u;
    size_t rowBytes = (size_t)rect->width * bpp;
    if (rowBytes == 0u || rowBytes > K93_VNC_STAGING_SLOT_BYTES) {
        return;
    }
    size_t srcStride = (rect->stride_bytes >= rowBytes) ? rect->stride_bytes : rowBytes;
    K93GLESPixelFormat glFmt = k93VNCGLESFormatFromDeskFormat(rect->pixel_format);

    [_lock lock];
    BOOL skipGL = (_stopRequested || _fbRenderer == nil);
    uint64_t gen = _sessionGen;
    [_lock unlock];

    if (!skipGL && _stagingSyncInited) {
        uint16_t maxRowsPerSlot = (uint16_t)(K93_VNC_STAGING_SLOT_BYTES / rowBytes);
        if (maxRowsPerSlot == 0u) {
            maxRowsPerSlot = 1u;
        }

        BOOL failedStrip = NO;
        for (uint16_t yOff = 0u; yOff < rect->height; ) {
            uint16_t remH = (uint16_t)(rect->height - yOff);
            uint16_t stripH = (remH > maxRowsPerSlot) ? maxRowsPerSlot : remH;
            BOOL isFinalStrip = ((uint32_t)yOff + (uint32_t)stripH >= (uint32_t)rect->height);

            uint32_t writeIdx = 0u;
            uint8_t *dst = NULL;

            pthread_mutex_lock(&_stagingMu);
            if (_stagingStop || _stagingGen != gen || ![self ensureStagingRingAllocatedLocked]) {
                pthread_mutex_unlock(&_stagingMu);
                failedStrip = YES;
                break;
            }

            /* Wait up to 120ms for the next fixed slot to become FREE on main-thread drain
             * (immediately woken by pthread_cond_broadcast on slot free or disconnect). */
            if (_stagingSlots[_stagingWriteIdx].state != K93_VNC_SLOT_FREE) {
                struct timespec deadline = k93VNCBackendDeadlineMs(120u);
                while (!_stagingStop && _stagingGen == gen &&
                       _stagingSlots[_stagingWriteIdx].state != K93_VNC_SLOT_FREE) {
                    int wrc = pthread_cond_timedwait(&_stagingCond, &_stagingMu, &deadline);
                    if (wrc == ETIMEDOUT) {
                        break;
                    }
                }
            }

            if (_stagingStop || _stagingGen != gen ||
                _stagingSlots[_stagingWriteIdx].state != K93_VNC_SLOT_FREE ||
                _stagingSlots[_stagingWriteIdx].pixels == NULL) {
                pthread_mutex_unlock(&_stagingMu);
                failedStrip = YES;
                break;
            }

            writeIdx = _stagingWriteIdx;
            _stagingSlots[writeIdx].state = K93_VNC_SLOT_WRITING;
            dst = _stagingSlots[writeIdx].pixels;
            pthread_mutex_unlock(&_stagingMu);

            /* Tightly pack strip rows into pre-allocated staging slot (zero malloc / zero NSData) */
            const uint8_t *srcBase = rect->pixels + (size_t)yOff * srcStride;
            if (srcStride == rowBytes) {
                memcpy(dst, srcBase, rowBytes * (size_t)stripH);
            } else {
                for (uint16_t r = 0u; r < stripH; r++) {
                    memcpy(dst + (size_t)r * rowBytes,
                           srcBase + (size_t)r * srcStride,
                           rowBytes);
                }
            }

            BOOL needDispatch = NO;
            pthread_mutex_lock(&_stagingMu);
            if (_stagingStop || _stagingGen != gen) {
                _stagingSlots[writeIdx].state = K93_VNC_SLOT_FREE;
                pthread_cond_broadcast(&_stagingCond);
                pthread_mutex_unlock(&_stagingMu);
                failedStrip = YES;
                break;
            }
            K93VNCStagingSlot *slot = &_stagingSlots[writeIdx];
            slot->gen = gen;
            slot->x = rect->x;
            slot->y = (uint16_t)(rect->y + yOff);
            slot->w = rect->width;
            slot->h = stripH;
            slot->fbW = rect->fb_width;
            slot->fbH = rect->fb_height;
            slot->rowBytes = rowBytes;
            slot->glFormat = glFmt;
            slot->lossless = rect->is_still_refinement ? YES : NO;
            slot->shouldPresent = isFinalStrip;
            slot->state = K93_VNC_SLOT_READY;
            _stagingWriteIdx = (_stagingWriteIdx + 1u) % K93_VNC_STAGING_SLOTS;
            if (!_stagingDrainScheduled) {
                _stagingDrainScheduled = YES;
                needDispatch = YES;
            }
            pthread_mutex_unlock(&_stagingMu);

            if (needDispatch) {
                __weak K93VNCBackend *weakSelf = self;
                dispatch_async(dispatch_get_main_queue(), ^{
                    @autoreleasepool {
                        K93VNCBackend *strongSelf = weakSelf;
                        if (strongSelf) {
                            [strongSelf drainStagingRingOnMainThread];
                        }
                    }
                });
            }

            yOff = (uint16_t)(yOff + stripH);
        }

        if (failedStrip) {
            [_lock lock];
            if (!_stopRequested && _sessionGen == gen) {
                _needsFullGLResync = YES;
            }
            [_lock unlock];
        }
    }

    /* Notify delegate AFTER queuing main-thread GL upload so FIFO order guarantees
     * texture configuration & pixel upload complete before CanvasVC renders/unhides. */
    float upMs = 0.0f;
    [_lock lock];
    BOOL stopped = _stopRequested;
    id<K93DeskBackendDelegate> del = _delegate;
    upMs = _lastUploadMs;
    if (rect->is_still_refinement) {
        _still444TilesCount++;
        _cachedStats.still444_tiles = _still444TilesCount;
    }
    [_lock unlock];
    if (rect->is_still_refinement) {
        [[K93DeskTelemetry sharedTelemetry] recordStill444TileForProtocol:K93_DESK_PROTO_VNC
                                                                    width:rect->width
                                                                   height:rect->height
                                                                 uploadMs:upMs];
    }
    if (!stopped && del && [del respondsToSelector:@selector(deskBackend:didReceiveDirtyRect:)]) {
        [del deskBackend:self didReceiveDirtyRect:rect];
    }
}

- (void)handleCoreClipboard:(const char *)utf8Text length:(size_t)len {
    if (!utf8Text || len == 0u) {
        return;
    }
    NSString *str = [[NSString alloc] initWithBytes:utf8Text
                                             length:len
                                           encoding:NSUTF8StringEncoding];
    if (!str) {
        return;
    }
    [_lock lock];
    BOOL stopped = _stopRequested;
    id<K93DeskBackendDelegate> del = _delegate;
    [_lock unlock];
    if (!stopped && del && [del respondsToSelector:@selector(deskBackend:didReceiveClipboardText:)]) {
        [del deskBackend:self didReceiveClipboardText:str];
    }
}

#pragma mark - Connect & Worker Loop

- (BOOL)connectToHost:(const K93DeskHostProfile *)profile
                error:(NSError * _Nullable * _Nullable)error {
    if (!profile) {
        if (error) {
            *error = [self makeErrorWithCode:K93DeskErrorInvalidProfile
                                     message:@"VNC host profile is nil."];
        }
        return NO;
    }

    const char *addr = k93_desk_effective_host_address(profile);
    uint16_t port = k93_desk_effective_host_port(profile);
    if (!addr || addr[0] == '\0' || port == 0u) {
        if (error) {
            *error = [self makeErrorWithCode:K93DeskErrorInvalidProfile
                                     message:@"VNC host address or port is missing."];
        }
        return NO;
    }

    bool hasPin = (profile->cert_fingerprint_sha256[0] != '\0');
    if (hasPin && !k93_vnc_is_valid_hex_sha256(profile->cert_fingerprint_sha256)) {
        if (error) {
            *error = [self makeErrorWithCode:K93DeskErrorInvalidProfile
                                     message:@"VNC TLS certificate SHA-256 pin must be 64 hex characters."];
        }
        return NO;
    }

    [self disconnect];

    K93VNCConfig cfg;
    k93_vnc_config_init(&cfg);
    snprintf(cfg.host, sizeof(cfg.host), "%s", addr);
    cfg.port = port;
    snprintf(cfg.username, sizeof(cfg.username), "%s", profile->username);
    snprintf(cfg.password, sizeof(cfg.password), "%s", profile->credential_key);
    snprintf(cfg.pinned_cert_sha256_hex,
             sizeof(cfg.pinned_cert_sha256_hex),
             "%s",
             profile->cert_fingerprint_sha256);
    bool isMacOSPreset = (profile->preset == K93_DESK_PRESET_MACOS_SCREEN_SHARING);
    cfg.shared_desktop = true;
    cfg.prefer_tls = profile->tls_enabled || hasPin;
    cfg.allow_self_signed = profile->tls_allow_tofu || hasPin;
    cfg.allow_plain_fallback = (!hasPin && (!profile->tls_enabled || profile->tls_allow_tofu || isMacOSPreset));
    cfg.lossless_444 = profile->still_444_refinement;
    cfg.auto_still_444_refine = (!profile->still_444_refinement && profile->adaptive_idle_dropper);
    cfg.still_refine_delay_ms = K93_VNC_DEFAULT_STILL_REFINE_MS;
    cfg.is_macos_host = isMacOSPreset;
    cfg.compress_level = 1u;
    cfg.jpeg_quality = 6u;
    cfg.timeout_ms = K93_VNC_DEFAULT_TIMEOUT_MS;
    cfg.callbacks.on_dirty_rect = k93VNCCoreDirtyRectCB;
    cfg.callbacks.on_desktop_resize = k93VNCCoreResizeCB;
    cfg.callbacks.on_clipboard = k93VNCCoreClipboardCB;
    cfg.callbacks.on_decode_jpeg = k93VNCBackendDecodeJPEG;
    cfg.callbacks.user_ctx = (__bridge void *)self;
    cfg.callbacks.on_stage = k93VNCCoreStageCB;

    if (profile->credential_key[0] != '\0') {
        NSString *cred = [NSString stringWithUTF8String:profile->credential_key];
        if (cred.length >= 3u) {
            [[K93DeskTelemetry sharedTelemetry] registerEphemeralSecret:cred];
        }
    }

    K93VNCClient *client = k93_vnc_client_create(&cfg);
    k93_vnc_backend_secure_zero(cfg.password, sizeof(cfg.password));
    k93_vnc_backend_secure_zero(cfg.username, sizeof(cfg.username));
    if (!client) {
        if (error) {
            *error = [self makeErrorWithCode:K93DeskErrorOutOfMemory
                                     message:@"Failed to allocate VNC client context."];
        }
        return NO;
    }

    BOOL shouldPreallocStaging = NO;
    uint64_t myGen = 0u;
    uint64_t nowUs = k93VNCBackendNowUs();
    [_lock lock];
    [self openWakePipe];
    k93_vnc_set_wake_fd(client, _wakePipe[0]);
    _client = client;
    _stopRequested = NO;
    _still444Active = profile->still_444_refinement ? YES : NO;
    _autoStillRefineEnabled = profile->adaptive_idle_dropper ? YES : NO;
    _isWiredUSB = profile->wired_usb_loopback ? YES : NO;
    _connectStartUs = nowUs;
    _stageStartUs = nowUs;
    _currentStageName = @"tcp";
    _firstFrameLogged = NO;
    _lastUploadMs = 0.0f;
    _still444TilesCount = 0u;
    _inputHead = 0u;
    _inputCount = 0u;
    _hasPendingPointerMove = NO;
    _lastPointerSentUs = 0u;
    _pendingFullRefresh = NO;
    _pendingLosslessUpdate = NO;
    _pendingLosslessReqUs = 0u;
    _pendingResize = NO;
    _needsFullGLResync = NO;
    _pendingPostResizeRefresh = NO;
    _sessionGen++;
    myGen = _sessionGen;
    _state = K93_DESK_STATE_CONNECTING;
    shouldPreallocStaging = (_fbRenderer != nil);
    [_lock unlock];

    if (_stagingSyncInited) {
        pthread_mutex_lock(&_stagingMu);
        _stagingStop = NO;
        _stagingGen = myGen;
        _stagingDrainScheduled = NO;
        _stagingWriteIdx = 0u;
        _stagingReadIdx = 0u;
        if (shouldPreallocStaging) {
            (void)[self ensureStagingRingAllocatedLocked];
        }
        pthread_mutex_unlock(&_stagingMu);
    }

    [[K93DeskTelemetry sharedTelemetry] recordConnectAttemptForProtocol:K93_DESK_PROTO_VNC
                                                                 preset:profile->preset
                                                                   host:[NSString stringWithUTF8String:addr]
                                                                   port:port
                                                             tlsEnabled:(profile->tls_enabled || hasPin) ? YES : NO];

    NSString *connectMsg = [NSString stringWithFormat:@"Connecting TCP to %s:%u...",
                            addr, (unsigned int)port];
    [self transitionState:K93_DESK_STATE_CONNECTING message:connectMsg];

    uint16_t desiredW = profile->width;
    uint16_t desiredH = profile->height;

    __weak K93VNCBackend *weakSelf = self;
    dispatch_async(_ioQueue, ^{
        @autoreleasepool {
            K93VNCBackend *strongSelf = weakSelf;
            if (!strongSelf) {
                return;
            }
            [strongSelf runWorkerForGeneration:myGen desiredWidth:desiredW desiredHeight:desiredH];
        }
    });
    return YES;
}

/*
 * Drains queued outbound commands on _ioQueue.
 * Returns YES if a mode/format switch already emitted a full non-incremental refresh request.
 */
- (BOOL)flushOutboundCommandsOnIOQueue:(K93VNCClient *)c
                     allowFormatSwitch:(BOOL)allowFormatSwitch {
    [self drainWakePipe];
    BOOL sentFullUpdate = NO;

    for (;;) {
        K93DeskInputEvent ev;
        BOOL hasEv = NO;
        BOOL doRefresh = NO;
        BOOL doLossless = NO;
        BOOL losslessVal = NO;
        BOOL autoRefine = NO;
        BOOL doResize = NO;
        uint16_t rw = 0u;
        uint16_t rh = 0u;
        uint64_t now = k93VNCBackendNowUs();

        [_lock lock];
        if (_pendingLosslessUpdate) {
            BOOL readySwitch = allowFormatSwitch ||
                               !k93_vnc_is_update_in_flight(c) ||
                               (_pendingLosslessReqUs > 0u && now >= _pendingLosslessReqUs + 200000u);
            if (readySwitch) {
                doLossless = YES;
                losslessVal = _pendingLosslessValue;
                autoRefine = _autoStillRefineEnabled;
                _pendingLosslessUpdate = NO;
                _pendingLosslessReqUs = 0u;
            }
        }
        if (!doLossless) {
            if (_pendingResize) {
                doResize = YES;
                rw = _pendingResizeW;
                rh = _pendingResizeH;
                _pendingResize = NO;
            } else if (_pendingFullRefresh) {
                doRefresh = YES;
                _pendingFullRefresh = NO;
            } else if (_inputCount > 0u) {
                ev = _inputRing[_inputHead];
                _inputHead = (_inputHead + 1u) % K93_VNC_INPUT_QUEUE_CAP;
                _inputCount--;
                if (ev.kind == K93_DESK_INPUT_POINTER_ABS ||
                    ev.kind == K93_DESK_INPUT_POINTER_REL ||
                    ev.kind == K93_DESK_INPUT_POINTER_BUTTON ||
                    ev.kind == K93_DESK_INPUT_POINTER_WHEEL) {
                    _lastPointerSentUs = now;
                }
                hasEv = YES;
            } else if (_hasPendingPointerMove &&
                       (_lastPointerSentUs == 0u ||
                        now >= _lastPointerSentUs + K93_VNC_POINTER_COALESCE_US)) {
                ev = _pendingPointerMove;
                _hasPendingPointerMove = NO;
                _lastPointerSentUs = now;
                hasEv = YES;
            }
        }
        [_lock unlock];

        if (doLossless) {
            if (k93_vnc_set_lossless_mode(c, losslessVal ? true : false) == K93_VNC_OK) {
                sentFullUpdate = YES;
            }
            (void)k93_vnc_set_auto_still_refinement(c,
                                                    (!losslessVal && autoRefine) ? true : false,
                                                    K93_VNC_DEFAULT_STILL_REFINE_MS);
        } else if (doResize) {
            (void)k93_vnc_send_set_desktop_size(c, rw, rh);
        } else if (doRefresh) {
            if (k93_vnc_request_update(c, false, 0u, 0u,
                                       k93_vnc_fb_width(c), k93_vnc_fb_height(c)) == K93_VNC_OK) {
                sentFullUpdate = YES;
            }
        } else if (hasEv) {
            (void)k93_vnc_send_input_event(c, &ev);
        } else {
            break;
        }
    }
    return sentFullUpdate;
}

- (void)runWorkerForGeneration:(uint64_t)gen
                  desiredWidth:(uint16_t)desiredW
                 desiredHeight:(uint16_t)desiredH {
    K93VNCClient *c = NULL;
    @autoreleasepool {
        [_lock lock];
        BOOL cancelled = (_stopRequested || _sessionGen != gen || _client == NULL);
        c = _client;
        [_lock unlock];
        if (cancelled) {
            return;
        }

        uint64_t tConnect0 = k93VNCBackendNowUs();
        errno = 0;
        int rc = k93_vnc_connect(c);
        int savedErrno = errno;
        uint64_t tConnect1 = k93VNCBackendNowUs();
        double connectMs = (tConnect1 >= tConnect0) ? ((double)(tConnect1 - tConnect0) / 1000.0) : 0.0;

        if (rc != K93_VNC_OK) {
            [_lock lock];
            BOOL stopped = (_stopRequested || _sessionGen != gen);
            NSString *stageHint = [_currentStageName copy];
            [_lock unlock];
            if (!stopped) {
                const char *errCStr = k93_vnc_last_error(c);
                NSString *msg = (errCStr && errCStr[0] != '\0')
                                    ? ([NSString stringWithUTF8String:errCStr] ?: @"VNC connection failed")
                                    : @"VNC connection failed";
                K93DeskErrorCode ecode = k93VNCErrorCodeFromStatus(rc);
                NSString *errStage = (rc == K93_VNC_ERR_TLS) ? @"starttls"
                                   : ((rc == K93_VNC_ERR_AUTH || rc == K93_VNC_ERR_CREDS_REQUIRED) ? @"auth"
                                   : (stageHint.length > 0 ? stageHint : @"connect"));
                [[K93DeskTelemetry sharedTelemetry] recordStage:K93_DESK_STAGE_HANDSHAKE
                                                       protocol:K93_DESK_PROTO_VNC
                                                     durationMs:connectMs
                                                        success:NO
                                                         detail:msg];
                [[K93DeskTelemetry sharedTelemetry] recordErrorForProtocol:K93_DESK_PROTO_VNC
                                                                 errorCode:ecode
                                                                   osErrno:savedErrno
                                                                     stage:errStage
                                                              serverReason:msg
                                                                   message:msg];
                [self failWithErrorCode:ecode message:msg];
            }
            return;
        }

        uint32_t secType = k93_vnc_negotiated_security(c);
        uint32_t venSub = k93_vnc_negotiated_vencrypt_subtype(c);
        BOOL tlsActive = k93_vnc_is_tls_active(c) ? YES : NO;
        NSString *authMethod = nil;
        if (secType == K93_VNC_SEC_ARD) {
            authMethod = @"ARD_sec30";
        } else if (secType == K93_VNC_SEC_VNCAUTH) {
            authMethod = @"VNCAuth_DES_sec2";
        } else if (secType == K93_VNC_SEC_VENCRYPT) {
            authMethod = [NSString stringWithFormat:@"VeNCrypt_sub%u", (unsigned)venSub];
        } else if (secType == K93_VNC_SEC_NONE) {
            authMethod = @"None_sec1";
        } else {
            authMethod = [NSString stringWithFormat:@"RFB_sec%u", (unsigned)secType];
        }
        [[K93DeskTelemetry sharedTelemetry] recordStage:K93_DESK_STAGE_HANDSHAKE
                                               protocol:K93_DESK_PROTO_VNC
                                             durationMs:connectMs
                                                success:YES
                                                 detail:authMethod];
        [[K93DeskTelemetry sharedTelemetry] recordAuthNegotiatedForProtocol:K93_DESK_PROTO_VNC
                                                                     method:authMethod
                                                               securityCode:(int32_t)secType
                                                                  tlsActive:tlsActive
                                                                     detail:(k93_vnc_is_macos_server(c) ? @"macos_rfb3889" : @"rfb38")];

        /* Dispatch initial full FramebufferUpdateRequest BEFORE entering STREAMING state. */
        errno = 0;
        int initReqRc = k93_vnc_request_update(c, false, 0u, 0u, k93_vnc_fb_width(c), k93_vnc_fb_height(c));
        int initReqErrno = errno;
        if (initReqRc != K93_VNC_OK) {
            [_lock lock];
            BOOL stopped = (_stopRequested || _sessionGen != gen);
            [_lock unlock];
            if (!stopped) {
                const char *errCStr = k93_vnc_last_error(c);
                NSString *msg = (errCStr && errCStr[0] != '\0')
                                    ? ([NSString stringWithUTF8String:errCStr] ?: @"Failed to request initial VNC framebuffer update")
                                    : @"Failed to request initial VNC framebuffer update";
                K93DeskErrorCode ecode = k93VNCErrorCodeFromStatus(initReqRc);
                [[K93DeskTelemetry sharedTelemetry] recordErrorForProtocol:K93_DESK_PROTO_VNC
                                                                 errorCode:ecode
                                                                   osErrno:initReqErrno
                                                                     stage:@"stream_init"
                                                              serverReason:msg
                                                                   message:msg];
                [self failWithErrorCode:ecode message:msg];
            }
            return;
        }

        [_lock lock];
        BOOL cancelledBeforeStream = (_stopRequested || _sessionGen != gen || _client != c);
        BOOL isLossless = _still444Active;
        [_lock unlock];
        if (cancelledBeforeStream) {
            return;
        }

        const char *deskName = k93_vnc_desktop_name(c);
        NSString *deskNS = (deskName && deskName[0] != '\0') ? [NSString stringWithUTF8String:deskName] : nil;
        uint16_t initW = k93_vnc_fb_width(c);
        uint16_t initH = k93_vnc_fb_height(c);
        NSString *readyMsg = (deskNS.length > 0)
                                 ? [NSString stringWithFormat:@"VNC: %@ (%ux%u %s)",
                                    deskNS, (unsigned int)initW, (unsigned int)initH,
                                    isLossless ? "4:4:4" : "RGB565"]
                                 : [NSString stringWithFormat:@"VNC %s Streaming (%ux%u)",
                                    isLossless ? "4:4:4" : "RGB565 Fast",
                                    (unsigned int)initW, (unsigned int)initH];
        [self transitionState:K93_DESK_STATE_STREAMING message:readyMsg];

        if (k93_vnc_supports_extended_desktop_size(c) &&
            desiredW >= K93_DESK_MIN_FRAME_WIDTH &&
            desiredH >= K93_DESK_MIN_FRAME_HEIGHT &&
            (desiredW != initW || desiredH != initH)) {
            (void)k93_vnc_send_set_desktop_size(c, desiredW, desiredH);
        }
    }

    uint64_t lastStatsUs = k93VNCBackendNowUs();
    uint64_t prevFrames = 0u;
    for (;;) {
        @autoreleasepool {
            /* Query staging depth outside _lock to preserve strict non-nested lock ordering. */
            uint32_t queuedSlots = [self queuedStagingSlotsCount];
            [_lock lock];
            BOOL stop = (_stopRequested || _sessionGen != gen || _client != c);
            BOOL doResync = (!stop && _needsFullGLResync && queuedSlots <= 1u);
            if (doResync) {
                _needsFullGLResync = NO;
            }
            [_lock unlock];
            if (stop) {
                break;
            }

            if (doResync) {
                const uint8_t *fbPx = k93_vnc_fb_pixels(c);
                uint16_t fbw = k93_vnc_fb_width(c);
                uint16_t fbh = k93_vnc_fb_height(c);
                uint8_t fbBpp = k93_vnc_fb_bpp_bytes(c);
                K93DeskPixelFormat fbFmt = k93_vnc_fb_pixel_format(c);
                if (fbPx && fbw > 0u && fbh > 0u && (fbBpp == 2u || fbBpp == 4u)) {
                    K93DeskDirtyRect fullRect;
                    memset(&fullRect, 0, sizeof(fullRect));
                    fullRect.x = 0u;
                    fullRect.y = 0u;
                    fullRect.width = fbw;
                    fullRect.height = fbh;
                    fullRect.fb_width = fbw;
                    fullRect.fb_height = fbh;
                    fullRect.pixels = fbPx;
                    fullRect.stride_bytes = (size_t)fbw * (size_t)fbBpp;
                    fullRect.data_len = (size_t)fbw * (size_t)fbh * (size_t)fbBpp;
                    fullRect.pixel_format = fbFmt;
                    fullRect.is_full_frame = true;
                    fullRect.is_still_refinement = (fbFmt == K93_DESK_PIXFMT_RGBA8);
                    [self handleCoreDirtyRect:&fullRect];
                }
            }

            (void)[self flushOutboundCommandsOnIOQueue:c allowFormatSwitch:NO];

            errno = 0;
            int pr = k93_vnc_poll_message(c, K93_VNC_POLL_SLICE_MS);
            int pollErrno = errno;
            if (pr > 0) {
                K93DeskSessionStats curSt;
                k93_vnc_get_stats(c, &curSt);
                if (curSt.frames_received > prevFrames) {
                    prevFrames = curSt.frames_received;

                    /* Keep _cachedStats fresh on every completed frame so currentStats never lags 250ms. */
                    BOOL emitFirstFrame = NO;
                    double firstFrameMs = 0.0;
                    [_lock lock];
                    curSt.upload_ms = _lastUploadMs;
                    curSt.still444_tiles = _still444TilesCount;
                    _cachedStats = curSt;
                    if (!_firstFrameLogged) {
                        _firstFrameLogged = YES;
                        emitFirstFrame = YES;
                        uint64_t ffNow = k93VNCBackendNowUs();
                        if (_connectStartUs > 0u && ffNow >= _connectStartUs) {
                            firstFrameMs = (double)(ffNow - _connectStartUs) / 1000.0;
                        }
                    }
                    [_lock unlock];
                    if (emitFirstFrame) {
                        [[K93DeskTelemetry sharedTelemetry] recordStage:K93_DESK_STAGE_FIRST_FRAME
                                                               protocol:K93_DESK_PROTO_VNC
                                                             durationMs:firstFrameMs
                                                                success:YES
                                                                 detail:[NSString stringWithFormat:@"%ux%u",
                                                                         (unsigned)curSt.video_width,
                                                                         (unsigned)curSt.video_height]];
                    }

                    /* Cleanly apply any pending mode switch or fast-return right between frames (zero desync!) */
                    BOOL modeSwitched = [self flushOutboundCommandsOnIOQueue:c allowFormatSwitch:YES];
                    if (!modeSwitched) {
                        errno = 0;
                        int fastRetRc = k93_vnc_tick_still_refinement(c, k93VNCBackendNowUs());
                        int fastRetErrno = errno;
                        if (fastRetRc < 0) {
                            [_lock lock];
                            BOOL expectedStop = (_stopRequested || _sessionGen != gen);
                            [_lock unlock];
                            if (!expectedStop) {
                                const char *errCStr = k93_vnc_last_error(c);
                                NSString *msg = (errCStr && errCStr[0] != '\0')
                                                    ? ([NSString stringWithUTF8String:errCStr] ?: @"VNC mode switch failed")
                                                    : @"VNC mode switch failed";
                                K93DeskErrorCode ecode = k93VNCErrorCodeFromStatus(fastRetRc);
                                [[K93DeskTelemetry sharedTelemetry] recordErrorForProtocol:K93_DESK_PROTO_VNC
                                                                                 errorCode:ecode
                                                                                   osErrno:fastRetErrno
                                                                                     stage:@"mode_switch"
                                                                              serverReason:msg
                                                                                   message:msg];
                                [self failWithErrorCode:ecode message:msg];
                            }
                            break;
                        }
                        if (k93_vnc_is_update_in_flight(c)) {
                            modeSwitched = YES;
                        }
                    }
                    if (!modeSwitched) {
                        [_lock lock];
                        BOOL needNonInc = _pendingPostResizeRefresh;
                        _pendingPostResizeRefresh = NO;
                        [_lock unlock];
                        errno = 0;
                        int reqRc = k93_vnc_request_update(c,
                                                           needNonInc ? false : true,
                                                           0u,
                                                           0u,
                                                           k93_vnc_fb_width(c),
                                                           k93_vnc_fb_height(c));
                        int reqErrno = errno;
                        if (reqRc != K93_VNC_OK) {
                            [_lock lock];
                            BOOL expectedStop = (_stopRequested || _sessionGen != gen);
                            [_lock unlock];
                            if (!expectedStop) {
                                const char *errCStr = k93_vnc_last_error(c);
                                NSString *msg = (errCStr && errCStr[0] != '\0')
                                                    ? ([NSString stringWithUTF8String:errCStr] ?: @"VNC framebuffer update request failed")
                                                    : @"VNC framebuffer update request failed";
                                K93DeskErrorCode ecode = k93VNCErrorCodeFromStatus(reqRc);
                                [[K93DeskTelemetry sharedTelemetry] recordErrorForProtocol:K93_DESK_PROTO_VNC
                                                                                 errorCode:ecode
                                                                                   osErrno:reqErrno
                                                                                     stage:@"fb_update_req"
                                                                              serverReason:msg
                                                                                   message:msg];
                                [self failWithErrorCode:ecode message:msg];
                            }
                            break;
                        }
                    }
                }
            } else if (pr < 0) {
                [_lock lock];
                BOOL expectedStop = (_stopRequested || _sessionGen != gen);
                [_lock unlock];
                if (!expectedStop) {
                    const char *errCStr = k93_vnc_last_error(c);
                    NSString *msg = (errCStr && errCStr[0] != '\0')
                                        ? ([NSString stringWithUTF8String:errCStr] ?: @"VNC session closed")
                                        : @"VNC session closed";
                    if (pr == K93_VNC_ERR_CLOSED) {
                        [self transitionState:K93_DESK_STATE_DISCONNECTED message:msg];
                    } else {
                        K93DeskErrorCode ecode = k93VNCErrorCodeFromStatus(pr);
                        [[K93DeskTelemetry sharedTelemetry] recordErrorForProtocol:K93_DESK_PROTO_VNC
                                                                         errorCode:ecode
                                                                           osErrno:pollErrno
                                                                             stage:@"stream"
                                                                      serverReason:msg
                                                                           message:msg];
                        [self failWithErrorCode:ecode message:msg];
                    }
                }
                break;
            }

            uint64_t now = k93VNCBackendNowUs();
            errno = 0;
            int refRc = k93_vnc_tick_still_refinement(c, now);
            int refErrno = errno;
            if (refRc < 0) {
                [_lock lock];
                BOOL expectedStop = (_stopRequested || _sessionGen != gen);
                [_lock unlock];
                if (!expectedStop) {
                    const char *errCStr = k93_vnc_last_error(c);
                    NSString *msg = (errCStr && errCStr[0] != '\0')
                                        ? ([NSString stringWithUTF8String:errCStr] ?: @"VNC refinement update failed")
                                        : @"VNC refinement update failed";
                    K93DeskErrorCode ecode = k93VNCErrorCodeFromStatus(refRc);
                    [[K93DeskTelemetry sharedTelemetry] recordErrorForProtocol:K93_DESK_PROTO_VNC
                                                                     errorCode:ecode
                                                                       osErrno:refErrno
                                                                         stage:@"still_refine"
                                                                  serverReason:msg
                                                                       message:msg];
                    [self failWithErrorCode:ecode message:msg];
                }
                break;
            }

            if (now > lastStatsUs && (now - lastStatsUs) >= K93_VNC_STATS_INTERVAL_US) {
                lastStatsUs = now;
                K93DeskSessionStats st;
                k93_vnc_get_stats(c, &st);
                [_lock lock];
                st.is_wired_usb = _isWiredUSB ? true : false;
                st.upload_ms = _lastUploadMs;
                st.still444_tiles = _still444TilesCount;
                _cachedStats = st;
                id<K93DeskBackendDelegate> del = _delegate;
                [_lock unlock];
                [[K93DeskTelemetry sharedTelemetry] recordPerfFromStats:&st
                                                               uploadMs:st.upload_ms
                                                          still444Tiles:st.still444_tiles
                                                                  force:NO];
                if (del && [del respondsToSelector:@selector(deskBackend:didUpdateStats:)]) {
                    [del deskBackend:self didUpdateStats:&st];
                }
            }
        }
    }
}

#pragma mark - Synchronous Zero-Leak Disconnect

- (void)cleanupClientOnIOQueue {
    @autoreleasepool {
        K93VNCClient *toFree = NULL;
        [_lock lock];
        toFree = _client;
        _client = NULL;
        _state = K93_DESK_STATE_DISCONNECTED;
        _inputHead = 0u;
        _inputCount = 0u;
        _hasPendingPointerMove = NO;
        _lastPointerSentUs = 0u;
        _pendingFullRefresh = NO;
        _pendingLosslessUpdate = NO;
        _pendingLosslessReqUs = 0u;
        _pendingResize = NO;
        _needsFullGLResync = NO;
        _pendingPostResizeRefresh = NO;
        [self closeWakePipe];
        memset(&_cachedStats, 0, sizeof(_cachedStats));
        _cachedStats.protocol = K93_DESK_PROTO_VNC;
        _cachedStats.state = K93_DESK_STATE_DISCONNECTED;
        _cachedStats.is_still_444 = _still444Active ? true : false;
        snprintf(_cachedStats.mode_name, sizeof(_cachedStats.mode_name), "%s",
                 _still444Active ? "VNC 4:4:4" : "VNC RGB565 Fast");
        snprintf(_cachedStats.status_message, sizeof(_cachedStats.status_message), "Disconnected");
        [_lock unlock];

        if (toFree != NULL) {
            k93_vnc_client_destroy(toFree);
        }
        [self freeStagingRingWaitingForReaders];
    }
}

- (void)disconnect {
    [self disconnectFromDealloc:NO];
}

- (void)disconnectFromDealloc:(BOOL)fromDealloc {
    K93VNCClient *clientToInterrupt = NULL;
    uint64_t nextGen = 0u;
    [_lock lock];
    _stopRequested = YES;
    _sessionGen++;
    nextGen = _sessionGen;
    clientToInterrupt = _client;
    [self signalWakePipeLocked];
    [_lock unlock];

    if (_stagingSyncInited) {
        pthread_mutex_lock(&_stagingMu);
        _stagingStop = YES;
        _stagingGen = nextGen;
        pthread_cond_broadcast(&_stagingCond);
        pthread_mutex_unlock(&_stagingMu);
    }

    if (clientToInterrupt != NULL) {
        k93_vnc_interrupt(clientToInterrupt);
    }

    /* Drain serial _ioQueue synchronously (with re-entrancy & dealloc ARC-resurrection guards). */
    BOOL onIOQueue = (dispatch_get_specific(kK93VNCIoQueueKey) == kK93VNCIoQueueKey);
    if (fromDealloc) {
        if (onIOQueue) {
            [self cleanupClientOnIOQueue];
        } else if (_ioQueue != NULL) {
            __unsafe_unretained K93VNCBackend *unretainedSelf = self;
            dispatch_sync(_ioQueue, ^{
                [unretainedSelf cleanupClientOnIOQueue];
            });
        }
    } else if (onIOQueue) {
        /* Defer client destroy until current _ioQueue worker frame unwinds (zero UAF). */
        dispatch_async(_ioQueue, ^{
            [self cleanupClientOnIOQueue];
        });
    } else if (_ioQueue != NULL) {
        dispatch_sync(_ioQueue, ^{
            [self cleanupClientOnIOQueue];
        });
    }
    [[K93DeskTelemetry sharedTelemetry] flush];
}

#pragma mark - Input (60 Hz Coalescing), Refresh, 4:4:4 Toggle & Stats

- (void)enqueueInputEventLocked:(const K93DeskInputEvent *)event {
    if (_inputCount >= K93_VNC_INPUT_QUEUE_CAP) {
        _inputHead = (_inputHead + 1u) % K93_VNC_INPUT_QUEUE_CAP;
        _inputCount--;
    }
    uint32_t tail = (_inputHead + _inputCount) % K93_VNC_INPUT_QUEUE_CAP;
    _inputRing[tail] = *event;
    _inputCount++;
}

- (BOOL)sendInputEvent:(const K93DeskInputEvent *)event {
    if (!event) {
        return NO;
    }
    uint64_t now = k93VNCBackendNowUs();
    [_lock lock];
    if (_stopRequested || _state != K93_DESK_STATE_STREAMING || _client == NULL) {
        [_lock unlock];
        return NO;
    }

    if (event->kind == K93_DESK_INPUT_POINTER_ABS) {
        if (_hasPendingPointerMove &&
            (_pendingPointerMove.kind != K93_DESK_INPUT_POINTER_ABS ||
             _pendingPointerMove.button_mask != event->button_mask)) {
            [self enqueueInputEventLocked:&_pendingPointerMove];
        }
        _pendingPointerMove = *event;
        _hasPendingPointerMove = YES;
        if (_lastPointerSentUs == 0u || now >= _lastPointerSentUs + K93_VNC_POINTER_COALESCE_US) {
            [self signalWakePipeLocked];
        }
    } else if (event->kind == K93_DESK_INPUT_POINTER_REL) {
        if (_hasPendingPointerMove &&
            _pendingPointerMove.kind == K93_DESK_INPUT_POINTER_REL &&
            _pendingPointerMove.button_mask == event->button_mask) {
            int64_t sdx = (int64_t)_pendingPointerMove.dx + (int64_t)event->dx;
            int64_t sdy = (int64_t)_pendingPointerMove.dy + (int64_t)event->dy;
            if (sdx > 32767) sdx = 32767;
            if (sdx < -32768) sdx = -32768;
            if (sdy > 32767) sdy = 32767;
            if (sdy < -32768) sdy = -32768;
            _pendingPointerMove.dx = (int32_t)sdx;
            _pendingPointerMove.dy = (int32_t)sdy;
        } else {
            if (_hasPendingPointerMove) {
                [self enqueueInputEventLocked:&_pendingPointerMove];
            }
            _pendingPointerMove = *event;
            _hasPendingPointerMove = YES;
        }
        if (_lastPointerSentUs == 0u || now >= _lastPointerSentUs + K93_VNC_POINTER_COALESCE_US) {
            [self signalWakePipeLocked];
        }
    } else {
        /* Always flush pending pointer position BEFORE clicks, releases, wheels, or keys! */
        if (_hasPendingPointerMove) {
            [self enqueueInputEventLocked:&_pendingPointerMove];
            _hasPendingPointerMove = NO;
        }
        [self enqueueInputEventLocked:event];
        [self signalWakePipeLocked];
    }

    [_lock unlock];
    return YES;
}

- (void)requestKeyframe {
    [_lock lock];
    if (!_stopRequested && _client != NULL) {
        _pendingFullRefresh = YES;
        [self signalWakePipeLocked];
    }
    [_lock unlock];
    [[K93DeskTelemetry sharedTelemetry] recordKeyframeRequestForProtocol:K93_DESK_PROTO_VNC
                                                                  reason:@"full_refresh"];
}

- (BOOL)toggleStill444Mode:(BOOL)enabled {
    uint64_t now = k93VNCBackendNowUs();
    [_lock lock];
    _still444Active = enabled;
    if (!_stopRequested && _client != NULL) {
        _pendingLosslessUpdate = YES;
        _pendingLosslessValue = enabled;
        _pendingLosslessReqUs = now;
        [self signalWakePipeLocked];
    }
    K93GLESFramebufferRenderer *renderer = _fbRenderer;
    id<K93DeskBackendDelegate> del = _delegate;
    [_lock unlock];

    if (renderer) {
        dispatch_async(dispatch_get_main_queue(), ^{
            @autoreleasepool {
                if (renderer.glesContext && !renderer.glesContext.backgrounded) {
                    renderer.filterMode = enabled ? K93GLESFilterModeNearest : K93GLESFilterModeLinear;
                }
            }
        });
    }

    if (del && [del respondsToSelector:@selector(deskBackend:didChangeStill444Mode:)]) {
        [del deskBackend:self didChangeStill444Mode:enabled];
    }
    return YES;
}

- (BOOL)requestRemoteResolutionWidth:(uint16_t)width height:(uint16_t)height {
    if (width < K93_DESK_MIN_FRAME_WIDTH || width > K93_DESK_MAX_FRAME_WIDTH ||
        height < K93_DESK_MIN_FRAME_HEIGHT || height > K93_DESK_MAX_FRAME_HEIGHT) {
        return NO;
    }
    [_lock lock];
    if (_stopRequested || _client == NULL || _state != K93_DESK_STATE_STREAMING) {
        [_lock unlock];
        return NO;
    }
    _pendingResize = YES;
    _pendingResizeW = width;
    _pendingResizeH = height;
    [self signalWakePipeLocked];
    [_lock unlock];
    return YES;
}

- (void)handleMemoryWarningTier:(NSInteger)tier {
    if (tier >= 2) {
        [_lock lock];
        _inputHead = 0u;
        _inputCount = 0u;
        _hasPendingPointerMove = NO;
        [_lock unlock];
    }
}

- (K93DeskSessionStats)currentStats {
    [_lock lock];
    K93DeskSessionStats snap = _cachedStats;
    snap.state = _state;
    snap.is_still_444 = _still444Active ? true : false;
    snap.is_wired_usb = _isWiredUSB ? true : false;
    snap.upload_ms = _lastUploadMs;
    snap.still444_tiles = _still444TilesCount;
    [_lock unlock];
    return snap;
}

@end
