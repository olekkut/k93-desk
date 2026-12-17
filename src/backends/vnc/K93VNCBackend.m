/*
 * K93VNCBackend.m
 * K93Desk v1.1.0 - Objective-C ARC VNC / RFB 3.8 & 3.889 (ARD) Backend (<K93DeskBackend>)
 *
 * Threading & Jetsam safety:
 * - All socket/TLS/RFB reads and writes execute strictly on a single serial
 *   worker queue (_ioQueue) so Mbed TLS SSL state is never accessed concurrently.
 * - Outbound input events, keyframe/refresh requests, lossless 4:4:4 mode
 *   switches, and desktop resize requests are pushed to a bounded ring under
 *   _lock and wake poll() immediately via a non-blocking self-pipe.
 * - Dirty-rect GLES uploads are packed tightly and dispatched asynchronously
 *   to the main queue BEFORE delegate notification, with immediate main-thread
 *   presentation, a generation token, and bounded count/byte backpressure
 *   (with automatic full-frame resync if a burst ever saturates the queue), so
 *   -disconnect joins _ioQueue synchronously with zero deadlock or leaks.
 * - Tight JPEG tiles decode via ImageIO CGImageSourceCreateImageAtIndex into
 *   an RGBA8888 CGBitmapContext (zero [UIImage imageWithData:], zero iOS 9+ APIs).
 */

#import "backends/vnc/K93VNCBackend.h"
#import "backends/vnc/K93VNCCore.h"
#import <K93ApplianceKit.h>
#import <CoreGraphics/CoreGraphics.h>
#import <ImageIO/ImageIO.h>
#include <fcntl.h>
#include <string.h>
#include <sys/time.h>
#include <unistd.h>

static const NSInteger kK93VNCMaxPendingGLUploads = 16;
static const size_t    kK93VNCMaxPendingGLBytes   = (8u * 1024u * 1024u);
#define K93_VNC_INPUT_QUEUE_CAP 128u

static uint64_t k93VNCBackendNowUs(void) {
    struct timeval tv;
    if (gettimeofday(&tv, NULL) != 0) {
        return 0u;
    }
    return (uint64_t)tv.tv_sec * 1000000u + (uint64_t)tv.tv_usec;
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

static const void *kK93VNCIoQueueKey = &kK93VNCIoQueueKey;

/* iOS 8.4.1-safe ImageIO JPEG decoder for Tight JPEG subencoding. */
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

@interface K93VNCBackend () {
    NSLock *_lock;
    dispatch_queue_t _ioQueue;
    K93VNCClient *_client;
    int _wakePipe[2];
    K93DeskConnectionState _state;
    BOOL _still444Active;
    BOOL _stopRequested;
    uint64_t _sessionGen;
    NSInteger _pendingGLUploads;
    size_t _pendingGLBytes;
    BOOL _needsFullGLResync;
    BOOL _pendingPostResizeRefresh;
    K93DeskSessionStats _cachedStats;
    BOOL _isWiredUSB;

    /* Outbound commands drained exclusively on _ioQueue */
    K93DeskInputEvent _inputRing[K93_VNC_INPUT_QUEUE_CAP];
    uint32_t _inputHead;
    uint32_t _inputCount;
    BOOL _pendingFullRefresh;
    BOOL _pendingLosslessUpdate;
    BOOL _pendingLosslessValue;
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
        _still444Active = YES;
        _stopRequested = NO;
        _sessionGen = 0u;
        _pendingGLUploads = 0;
        _pendingGLBytes = 0u;
        _needsFullGLResync = NO;
        _pendingPostResizeRefresh = NO;
        memset(&_cachedStats, 0, sizeof(_cachedStats));
        _cachedStats.protocol = K93_DESK_PROTO_VNC;
        _cachedStats.state = K93_DESK_STATE_DISCONNECTED;
        _cachedStats.is_still_444 = true;
        snprintf(_cachedStats.mode_name, sizeof(_cachedStats.mode_name), "VNC 4:4:4");
        snprintf(_cachedStats.status_message, sizeof(_cachedStats.status_message), "Disconnected");
    }
    return self;
}

- (void)dealloc {
    [self disconnect];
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
    return @"VNC / RFB 3.8 (4:4:4)";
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

- (void)emitErrorCode:(K93DeskErrorCode)code message:(NSString *)message {
    [_lock lock];
    BOOL stopping = _stopRequested;
    id<K93DeskBackendDelegate> del = _delegate;
    [_lock unlock];
    if (stopping) {
        return;
    }
    NSError *err = [self makeErrorWithCode:code message:message];
    if (del && [del respondsToSelector:@selector(deskBackend:didEncounterError:)]) {
        [del deskBackend:self didEncounterError:err];
    }
}

#pragma mark - Core Callbacks (Invoked on _ioQueue)

- (void)handleCoreStageMessage:(NSString *)stageMsg {
    if (stageMsg.length == 0) {
        return;
    }
    [_lock lock];
    BOOL emit = (!_stopRequested && _state == K93_DESK_STATE_CONNECTING);
    [_lock unlock];
    if (emit) {
        [self transitionState:K93_DESK_STATE_CONNECTING message:stageMsg];
    }
}

- (void)handleCoreResizeWidth:(uint16_t)width height:(uint16_t)height {
    [_lock lock];
    uint64_t gen = _sessionGen;
    BOOL lossless = _still444Active;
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

    __weak K93VNCBackend *weakSelf = self;
    dispatch_async(dispatch_get_main_queue(), ^{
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
        r.filterMode = lossless ? K93GLESFilterModeNearest : K93GLESFilterModeLinear;
        (void)[r configureWithWidth:(NSInteger)width
                             height:(NSInteger)height
                        pixelFormat:K93GLESPixelFormatRGBA8];
    });
}

- (void)handleCoreDirtyRect:(const K93DeskDirtyRect *)rect {
    if (!rect || !rect->pixels || rect->width == 0u || rect->height == 0u) {
        return;
    }

    size_t rowBytes = (size_t)rect->width * 4u;
    if ((size_t)rect->height > SIZE_MAX / rowBytes) {
        return;
    }
    size_t totalBytes = rowBytes * (size_t)rect->height;

    [_lock lock];
    BOOL hasRenderer = (_fbRenderer != nil);
    BOOL backpressured = (_pendingGLUploads >= kK93VNCMaxPendingGLUploads ||
                          _pendingGLBytes + totalBytes > kK93VNCMaxPendingGLBytes);
    BOOL skipGL = (_stopRequested || !hasRenderer || backpressured);
    if (!_stopRequested && hasRenderer && backpressured) {
        _needsFullGLResync = YES;
    }
    uint64_t gen = _sessionGen;
    BOOL lossless = _still444Active;
    if (!skipGL) {
        _pendingGLUploads++;
        _pendingGLBytes += totalBytes;
    }
    [_lock unlock];

    if (!skipGL) {
        NSMutableData *packed = [NSMutableData dataWithLength:totalBytes];
        if (!packed) {
            [_lock lock];
            if (_pendingGLUploads > 0) {
                _pendingGLUploads--;
            }
            if (_pendingGLBytes >= totalBytes) {
                _pendingGLBytes -= totalBytes;
            } else {
                _pendingGLBytes = 0u;
            }
            _needsFullGLResync = YES;
            [_lock unlock];
        } else {
            uint8_t *dst = (uint8_t *)packed.mutableBytes;
            const uint8_t *src = rect->pixels;
            size_t srcStride = (rect->stride_bytes >= rowBytes) ? rect->stride_bytes : rowBytes;
            for (uint16_t y = 0u; y < rect->height; y++) {
                memcpy(dst + (size_t)y * rowBytes, src + (size_t)y * srcStride, rowBytes);
            }

            CGRect dirtyCGRect = CGRectMake((CGFloat)rect->x,
                                            (CGFloat)rect->y,
                                            (CGFloat)rect->width,
                                            (CGFloat)rect->height);
            NSInteger fbW = (NSInteger)rect->fb_width;
            NSInteger fbH = (NSInteger)rect->fb_height;

            __weak K93VNCBackend *weakSelf = self;
            dispatch_async(dispatch_get_main_queue(), ^{
                K93VNCBackend *strongSelf = weakSelf;
                if (!strongSelf) {
                    return;
                }
                [strongSelf->_lock lock];
                if (strongSelf->_pendingGLUploads > 0) {
                    strongSelf->_pendingGLUploads--;
                }
                if (strongSelf->_pendingGLBytes >= totalBytes) {
                    strongSelf->_pendingGLBytes -= totalBytes;
                } else {
                    strongSelf->_pendingGLBytes = 0u;
                }
                BOOL stale = (strongSelf->_sessionGen != gen || strongSelf->_stopRequested);
                K93GLESFramebufferRenderer *r = strongSelf->_fbRenderer;
                [strongSelf->_lock unlock];

                if (stale || !r || !r.glesContext || r.glesContext.backgrounded) {
                    return;
                }
                if (r.textureID == 0 ||
                    r.framebufferWidth != fbW ||
                    r.framebufferHeight != fbH ||
                    r.pixelFormat != K93GLESPixelFormatRGBA8) {
                    r.filterMode = lossless ? K93GLESFilterModeNearest : K93GLESFilterModeLinear;
                    if (![r configureWithWidth:fbW height:fbH pixelFormat:K93GLESPixelFormatRGBA8]) {
                        return;
                    }
                }
                if ([r updateDirtyRect:dirtyCGRect pixels:packed.bytes stride:rowBytes]) {
                    K93GLESContext *ctx = r.glesContext;
                    id layerDel = ctx.layer.delegate;
                    if (layerDel && [layerDel isKindOfClass:[K93GLESFramebufferView class]]) {
                        [(K93GLESFramebufferView *)layerDel renderNow];
                    } else if (ctx && !ctx.backgrounded && [ctx bindDefaultFramebuffer]) {
                        [r renderInViewportSize:CGSizeMake((CGFloat)ctx.drawableWidth,
                                                           (CGFloat)ctx.drawableHeight)];
                        [ctx present];
                    }
                }
            });
        }
    }

    /* Notify delegate AFTER queuing main-thread GL upload so FIFO order guarantees
     * texture configuration & pixel upload complete before CanvasVC renders/unhides. */
    [_lock lock];
    BOOL stopped = _stopRequested;
    id<K93DeskBackendDelegate> del = _delegate;
    [_lock unlock];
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
    cfg.compress_level = 6u;
    cfg.jpeg_quality = 8u;
    cfg.timeout_ms = 10000u;
    cfg.callbacks.on_dirty_rect = k93VNCCoreDirtyRectCB;
    cfg.callbacks.on_desktop_resize = k93VNCCoreResizeCB;
    cfg.callbacks.on_clipboard = k93VNCCoreClipboardCB;
    cfg.callbacks.on_decode_jpeg = k93VNCBackendDecodeJPEG;
    cfg.callbacks.user_ctx = (__bridge void *)self;
    cfg.callbacks.on_stage = k93VNCCoreStageCB;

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

    [_lock lock];
    [self openWakePipe];
    k93_vnc_set_wake_fd(client, _wakePipe[0]);
    _client = client;
    _stopRequested = NO;
    _still444Active = profile->still_444_refinement ? YES : NO;
    _isWiredUSB = profile->wired_usb_loopback ? YES : NO;
    _inputHead = 0u;
    _inputCount = 0u;
    _pendingFullRefresh = NO;
    _pendingLosslessUpdate = NO;
    _pendingResize = NO;
    _needsFullGLResync = NO;
    _pendingPostResizeRefresh = NO;
    _sessionGen++;
    uint64_t myGen = _sessionGen;
    _state = K93_DESK_STATE_CONNECTING;
    [_lock unlock];

    NSString *connectMsg = [NSString stringWithFormat:@"Connecting TCP to %s:%u...",
                            addr, (unsigned int)port];
    [self transitionState:K93_DESK_STATE_CONNECTING message:connectMsg];

    uint16_t desiredW = profile->width;
    uint16_t desiredH = profile->height;

    __weak K93VNCBackend *weakSelf = self;
    dispatch_async(_ioQueue, ^{
        K93VNCBackend *strongSelf = weakSelf;
        if (!strongSelf) {
            return;
        }
        [strongSelf runWorkerForGeneration:myGen desiredWidth:desiredW desiredHeight:desiredH];
    });
    return YES;
}

- (void)flushOutboundCommandsOnIOQueue:(K93VNCClient *)c {
    [self drainWakePipe];

    for (;;) {
        K93DeskInputEvent ev;
        BOOL hasEv = NO;
        BOOL doRefresh = NO;
        BOOL doLossless = NO;
        BOOL losslessVal = YES;
        BOOL doResize = NO;
        uint16_t rw = 0u;
        uint16_t rh = 0u;

        [_lock lock];
        if (_pendingLosslessUpdate) {
            doLossless = YES;
            losslessVal = _pendingLosslessValue;
            _pendingLosslessUpdate = NO;
        } else if (_pendingResize) {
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
            hasEv = YES;
        }
        [_lock unlock];

        if (doLossless) {
            (void)k93_vnc_set_lossless_mode(c, losslessVal ? true : false);
        } else if (doResize) {
            (void)k93_vnc_send_set_desktop_size(c, rw, rh);
        } else if (doRefresh) {
            (void)k93_vnc_request_update(c, false, 0u, 0u, k93_vnc_fb_width(c), k93_vnc_fb_height(c));
        } else if (hasEv) {
            (void)k93_vnc_send_input_event(c, &ev);
        } else {
            break;
        }
    }
}

- (void)runWorkerForGeneration:(uint64_t)gen
                  desiredWidth:(uint16_t)desiredW
                 desiredHeight:(uint16_t)desiredH {
    [_lock lock];
    BOOL cancelled = (_stopRequested || _sessionGen != gen || _client == NULL);
    K93VNCClient *c = _client;
    [_lock unlock];
    if (cancelled) {
        return;
    }

    int rc = k93_vnc_connect(c);
    if (rc != K93_VNC_OK) {
        [_lock lock];
        BOOL stopped = (_stopRequested || _sessionGen != gen);
        [_lock unlock];
        if (!stopped) {
            const char *errCStr = k93_vnc_last_error(c);
            NSString *msg = (errCStr && errCStr[0] != '\0')
                                ? ([NSString stringWithUTF8String:errCStr] ?: @"VNC connection failed")
                                : @"VNC connection failed";
            K93DeskErrorCode code = K93DeskErrorConnectionFailed;
            if (rc == K93_VNC_ERR_AUTH) {
                code = K93DeskErrorAuthFailed;
            } else if (rc == K93_VNC_ERR_TLS) {
                code = K93DeskErrorTLSFailed;
            } else if (rc == K93_VNC_ERR_TIMEOUT) {
                code = K93DeskErrorTimeout;
            } else if (rc == K93_VNC_ERR_UNSUPPORTED || rc == K93_VNC_ERR_PROTOCOL || rc == K93_VNC_ERR_BOUNDS) {
                code = K93DeskErrorProtocolViolation;
            }
            [self transitionState:K93_DESK_STATE_ERROR message:msg];
            [self emitErrorCode:code message:msg];
        }
        return;
    }

    /* Dispatch initial full FramebufferUpdateRequest BEFORE entering STREAMING state. */
    int initReqRc = k93_vnc_request_update(c, false, 0u, 0u, k93_vnc_fb_width(c), k93_vnc_fb_height(c));
    if (initReqRc != K93_VNC_OK) {
        [_lock lock];
        BOOL stopped = (_stopRequested || _sessionGen != gen);
        [_lock unlock];
        if (!stopped) {
            const char *errCStr = k93_vnc_last_error(c);
            NSString *msg = (errCStr && errCStr[0] != '\0')
                                ? ([NSString stringWithUTF8String:errCStr] ?: @"Failed to request initial VNC framebuffer update")
                                : @"Failed to request initial VNC framebuffer update";
            K93DeskErrorCode code = (initReqRc == K93_VNC_ERR_TIMEOUT)
                                        ? K93DeskErrorTimeout
                                        : K93DeskErrorConnectionFailed;
            [self transitionState:K93_DESK_STATE_ERROR message:msg];
            [self emitErrorCode:code message:msg];
        }
        return;
    }

    [_lock lock];
    BOOL cancelledBeforeStream = (_stopRequested || _sessionGen != gen || _client != c);
    [_lock unlock];
    if (cancelledBeforeStream) {
        return;
    }

    const char *deskName = k93_vnc_desktop_name(c);
    NSString *deskNS = (deskName && deskName[0] != '\0') ? [NSString stringWithUTF8String:deskName] : nil;
    uint16_t initW = k93_vnc_fb_width(c);
    uint16_t initH = k93_vnc_fb_height(c);
    NSString *readyMsg = (deskNS.length > 0)
                             ? [NSString stringWithFormat:@"VNC: %@ (%ux%u)",
                                deskNS, (unsigned int)initW, (unsigned int)initH]
                             : [NSString stringWithFormat:@"VNC 4:4:4 Streaming (%ux%u)",
                                (unsigned int)initW, (unsigned int)initH];
    [self transitionState:K93_DESK_STATE_STREAMING message:readyMsg];

    if (k93_vnc_supports_extended_desktop_size(c) &&
        desiredW >= K93_DESK_MIN_FRAME_WIDTH &&
        desiredH >= K93_DESK_MIN_FRAME_HEIGHT &&
        (desiredW != initW || desiredH != initH)) {
        (void)k93_vnc_send_set_desktop_size(c, desiredW, desiredH);
    }

    uint64_t lastStatsUs = k93VNCBackendNowUs();
    uint64_t prevFrames = 0u;
    for (;;) {
        [_lock lock];
        BOOL stop = (_stopRequested || _sessionGen != gen || _client != c);
        BOOL doResync = (!stop && _needsFullGLResync && _pendingGLUploads <= 1);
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
            if (fbPx && fbw > 0u && fbh > 0u) {
                K93DeskDirtyRect fullRect;
                memset(&fullRect, 0, sizeof(fullRect));
                fullRect.x = 0u;
                fullRect.y = 0u;
                fullRect.width = fbw;
                fullRect.height = fbh;
                fullRect.fb_width = fbw;
                fullRect.fb_height = fbh;
                fullRect.pixels = fbPx;
                fullRect.stride_bytes = (size_t)fbw * 4u;
                fullRect.data_len = (size_t)fbw * (size_t)fbh * 4u;
                fullRect.pixel_format = K93_DESK_PIXFMT_RGBA8;
                fullRect.is_full_frame = true;
                fullRect.is_still_refinement = _still444Active ? true : false;
                [self handleCoreDirtyRect:&fullRect];
            }
        }

        [self flushOutboundCommandsOnIOQueue:c];

        int pr = k93_vnc_poll_message(c, 50u);
        if (pr > 0) {
            K93DeskSessionStats curSt;
            k93_vnc_get_stats(c, &curSt);
            if (curSt.frames_received > prevFrames) {
                prevFrames = curSt.frames_received;
                [_lock lock];
                BOOL needNonInc = _pendingPostResizeRefresh;
                _pendingPostResizeRefresh = NO;
                [_lock unlock];
                int reqRc = k93_vnc_request_update(c,
                                                   needNonInc ? false : true,
                                                   0u,
                                                   0u,
                                                   k93_vnc_fb_width(c),
                                                   k93_vnc_fb_height(c));
                if (reqRc != K93_VNC_OK) {
                    [_lock lock];
                    BOOL expectedStop = (_stopRequested || _sessionGen != gen);
                    [_lock unlock];
                    if (!expectedStop) {
                        const char *errCStr = k93_vnc_last_error(c);
                        NSString *msg = (errCStr && errCStr[0] != '\0')
                                            ? ([NSString stringWithUTF8String:errCStr] ?: @"VNC framebuffer update request failed")
                                            : @"VNC framebuffer update request failed";
                        [self transitionState:K93_DESK_STATE_ERROR message:msg];
                        [self emitErrorCode:K93DeskErrorConnectionFailed message:msg];
                    }
                    break;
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
                    K93DeskErrorCode code = (pr == K93_VNC_ERR_TIMEOUT)
                                                ? K93DeskErrorTimeout
                                                : K93DeskErrorProtocolViolation;
                    [self transitionState:K93_DESK_STATE_ERROR message:msg];
                    [self emitErrorCode:code message:msg];
                }
            }
            break;
        }

        uint64_t now = k93VNCBackendNowUs();
        if (now > lastStatsUs && (now - lastStatsUs) >= 500000u) {
            lastStatsUs = now;
            K93DeskSessionStats st;
            k93_vnc_get_stats(c, &st);
            [_lock lock];
            st.is_wired_usb = _isWiredUSB ? true : false;
            _cachedStats = st;
            id<K93DeskBackendDelegate> del = _delegate;
            [_lock unlock];
            if (del && [del respondsToSelector:@selector(deskBackend:didUpdateStats:)]) {
                [del deskBackend:self didUpdateStats:&st];
            }
        }
    }
}

#pragma mark - Synchronous Zero-Leak Disconnect

- (void)disconnect {
    K93VNCClient *clientToInterrupt = NULL;
    [_lock lock];
    _stopRequested = YES;
    _sessionGen++;
    clientToInterrupt = _client;
    [self signalWakePipeLocked];
    [_lock unlock];

    if (clientToInterrupt != NULL) {
        k93_vnc_interrupt(clientToInterrupt);
    }

    /* Drain serial _ioQueue synchronously (with re-entrancy guard against self-deadlock). */
    dispatch_block_t cleanupBlock = ^{
        K93VNCClient *toFree = NULL;
        [self->_lock lock];
        toFree = self->_client;
        self->_client = NULL;
        self->_state = K93_DESK_STATE_DISCONNECTED;
        self->_inputHead = 0u;
        self->_inputCount = 0u;
        self->_pendingFullRefresh = NO;
        self->_pendingLosslessUpdate = NO;
        self->_pendingResize = NO;
        self->_needsFullGLResync = NO;
        self->_pendingPostResizeRefresh = NO;
        [self closeWakePipe];
        memset(&self->_cachedStats, 0, sizeof(self->_cachedStats));
        self->_cachedStats.protocol = K93_DESK_PROTO_VNC;
        self->_cachedStats.state = K93_DESK_STATE_DISCONNECTED;
        self->_cachedStats.is_still_444 = self->_still444Active ? true : false;
        snprintf(self->_cachedStats.mode_name, sizeof(self->_cachedStats.mode_name), "VNC 4:4:4");
        snprintf(self->_cachedStats.status_message, sizeof(self->_cachedStats.status_message), "Disconnected");
        [self->_lock unlock];

        if (toFree != NULL) {
            k93_vnc_client_destroy(toFree);
        }
    };
    if (dispatch_get_specific(kK93VNCIoQueueKey) == kK93VNCIoQueueKey) {
        /* Defer client destroy until current _ioQueue worker frame unwinds (zero UAF). */
        dispatch_async(_ioQueue, cleanupBlock);
    } else {
        dispatch_sync(_ioQueue, cleanupBlock);
    }
}

#pragma mark - Input, Refresh, 4:4:4 Toggle & Stats

- (BOOL)sendInputEvent:(const K93DeskInputEvent *)event {
    if (!event) {
        return NO;
    }
    [_lock lock];
    if (_stopRequested || _state != K93_DESK_STATE_STREAMING || _client == NULL) {
        [_lock unlock];
        return NO;
    }
    if (_inputCount >= K93_VNC_INPUT_QUEUE_CAP) {
        /* Drop oldest pointer move if saturated to prevent latency lag */
        _inputHead = (_inputHead + 1u) % K93_VNC_INPUT_QUEUE_CAP;
        _inputCount--;
    }
    uint32_t tail = (_inputHead + _inputCount) % K93_VNC_INPUT_QUEUE_CAP;
    _inputRing[tail] = *event;
    _inputCount++;
    [self signalWakePipeLocked];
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
}

- (BOOL)toggleStill444Mode:(BOOL)enabled {
    [_lock lock];
    _still444Active = enabled;
    if (!_stopRequested && _client != NULL) {
        _pendingLosslessUpdate = YES;
        _pendingLosslessValue = enabled;
        [self signalWakePipeLocked];
    }
    K93GLESFramebufferRenderer *renderer = _fbRenderer;
    id<K93DeskBackendDelegate> del = _delegate;
    [_lock unlock];

    if (renderer) {
        dispatch_async(dispatch_get_main_queue(), ^{
            if (renderer.glesContext && !renderer.glesContext.backgrounded) {
                renderer.filterMode = enabled ? K93GLESFilterModeNearest : K93GLESFilterModeLinear;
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
        /* Drop queued outbound input under pressure without corrupting _pendingGLUploads backpressure. */
        [_lock lock];
        _inputHead = 0u;
        _inputCount = 0u;
        [_lock unlock];
    }
}

- (K93DeskSessionStats)currentStats {
    [_lock lock];
    K93DeskSessionStats snap = _cachedStats;
    snap.state = _state;
    snap.is_still_444 = _still444Active ? true : false;
    snap.is_wired_usb = _isWiredUSB ? true : false;
    [_lock unlock];
    return snap;
}

@end
