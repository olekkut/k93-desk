/*
 * k93beam_macos.m
 * K93Desk v1.3.0 - Native macOS Hardware K93Beam (K93BM1) Wireless Monitor Host
 *
 * Zero third-party dependencies — links ONLY macOS system frameworks:
 *   Foundation, CoreFoundation, CoreGraphics, CoreVideo, CoreMedia,
 *   VideoToolbox, IOSurface, ApplicationServices, Security, CommonCrypto, libz.
 *
 * Targets: macOS 12+ (Monterey / Ventura / Sonoma / Sequoia), Intel x86_64 + Apple Silicon arm64.
 *
 * Pipeline:
 *   1. CGDisplayStream (GPU hardware-scaled BGRA8888 straight to 1024x768 @ 30/60 FPS)
 *      with bounded 2-frame capture->encode backpressure for low latency
 *   2. VTCompressionSession (Intel QuickSync / Apple Silicon H.264 Baseline 3.1,
 *      zero B-frames, RealTime, Annex-B SPS/PPS prepended on every IDR keyframe)
 *   3. Adaptive idle frame dropper (drops to 3 FPS with IDLE_DROP flag on zero pixel diff)
 *   4. Lossless Zlib 4:4:4 BGRA STILL_444_TILE in 512 KiB bands 250 ms after motion stops
 *      (keeps client RSS flat and allows immediate PING/PONG preemption between bands)
 *   5. Exact K93BM1 framing + constant-time mutual HMAC-SHA256 (--token)
 *   6. Optional TLS 1.2+ listener (--tls-cert/--tls-key) + TLS ClientHello mismatch hint
 *   7. Priority immediate PING/PONG (< 25 ms LAN RTT), immediate KEYFRAME_REQ, dynamic MODE_CTRL,
 *      real CGEvent input, Bonjour _k93beam._tcp. advertisement, and --log-file diagnostics
 */

#import <Foundation/Foundation.h>
#import <CoreFoundation/CoreFoundation.h>
#import <CoreGraphics/CoreGraphics.h>
#import <CoreVideo/CoreVideo.h>
#import <CoreMedia/CoreMedia.h>
#import <VideoToolbox/VideoToolbox.h>
#import <IOSurface/IOSurface.h>
#import <ApplicationServices/ApplicationServices.h>
#import <Security/Security.h>

#include <CommonCrypto/CommonDigest.h>
#include "k93beam_wire.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <mach/kern_return.h>
#include <math.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

/* =========================================================================
 * Global Signal State (Async-Signal-Safe Only) & Structured Logger
 * ========================================================================= */

static volatile sig_atomic_t g_stop_requested = 0;
static pthread_mutex_t g_log_mu = PTHREAD_MUTEX_INITIALIZER;
static FILE *g_log_fp = NULL;

static void k93mac_handle_signal(int sig) {
    (void)sig;
    g_stop_requested = 1;
}

static bool k93mac_log_open(const char *path) {
    if (!path || path[0] == '\0') return true;
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0600);
    if (fd < 0) {
        fprintf(stderr, "[k93beam-macos] ERROR: cannot open --log-file '%s': %s\n",
                path, strerror(errno));
        return false;
    }
    FILE *fp = fdopen(fd, "a");
    if (!fp) {
        close(fd);
        fprintf(stderr, "[k93beam-macos] ERROR: fdopen failed for --log-file '%s'\n", path);
        return false;
    }
    (void)setvbuf(fp, NULL, _IOLBF, 0);
    pthread_mutex_lock(&g_log_mu);
    if (g_log_fp != NULL) {
        fclose(g_log_fp);
    }
    g_log_fp = fp;
    pthread_mutex_unlock(&g_log_mu);
    return true;
}

static void k93mac_log_close(void) {
    pthread_mutex_lock(&g_log_mu);
    if (g_log_fp != NULL) {
        fflush(g_log_fp);
        fclose(g_log_fp);
        g_log_fp = NULL;
    }
    pthread_mutex_unlock(&g_log_mu);
}

static void k93mac_logf(bool quiet, const char *level, const char *fmt, ...)
    __attribute__((format(printf, 3, 4)));

static void k93mac_logf(bool quiet, const char *level, const char *fmt, ...) {
    if (!fmt) return;
    const char *lvl = level ? level : "INFO";
    bool forceStderr = (strcmp(lvl, "ERROR") == 0 || strcmp(lvl, "WARN") == 0);

    char msg[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);

    struct timeval tv;
    memset(&tv, 0, sizeof(tv));
    (void)gettimeofday(&tv, NULL);
    struct tm tmv;
    memset(&tmv, 0, sizeof(tmv));
    time_t sec = tv.tv_sec;
    (void)localtime_r(&sec, &tmv);
    int ms = (int)(tv.tv_usec / 1000);

    pthread_mutex_lock(&g_log_mu);
    if (!quiet || forceStderr) {
        fprintf(stderr, "[k93beam-macos] %s%s%s\n",
                forceStderr ? lvl : "",
                forceStderr ? ": " : "",
                msg);
        fflush(stderr);
    }
    if (g_log_fp != NULL) {
        fprintf(g_log_fp, "%04d-%02d-%02dT%02d:%02d:%02d.%03d [%s] %s\n",
                tmv.tm_year + 1900, tmv.tm_mon + 1, tmv.tm_mday,
                tmv.tm_hour, tmv.tm_min, tmv.tm_sec, ms,
                lvl, msg);
        fflush(g_log_fp);
    }
    pthread_mutex_unlock(&g_log_mu);
}

/* =========================================================================
 * CLI Configuration
 * ========================================================================= */

typedef struct K93MacConfig {
    char     bind_addr[128];
    uint16_t port;
    uint16_t width;
    uint16_t height;
    bool     width_explicit;
    bool     height_explicit;
    uint8_t  fps;
    bool     fps_explicit;
    uint8_t  idle_fps;
    uint32_t bitrate_kbps;
    bool     bitrate_explicit;
    uint16_t still_delay_ms;
    bool     still_444;
    bool     preserve_aspect;
    bool     no_input;
    bool     bonjour_enabled;
    char     display_name[128];
    char     log_file[512];
    char     tls_cert_path[512];
    char     tls_key_path[512];
    bool     tls_enabled;
    bool     one_shot;
    bool     quiet;
    bool     self_check;
    bool     list_displays;
    uint32_t display_spec;
    bool     display_explicit;
    char     token[K93W_MAX_TOKEN_LEN + 1u];
    size_t   token_len;
} K93MacConfig;

static void k93mac_default_host_label(char *out, size_t cap) {
    if (!out || cap == 0u) return;
    char hbuf[128];
    memset(hbuf, 0, sizeof(hbuf));
    if (gethostname(hbuf, sizeof(hbuf) - 1u) != 0 || hbuf[0] == '\0') {
        snprintf(out, cap, "k93beam-macos");
        return;
    }
    size_t len = strlen(hbuf);
    if (len > 6u && strcmp(hbuf + len - 6u, ".local") == 0) {
        hbuf[len - 6u] = '\0';
    }
    snprintf(out, cap, "%s", hbuf[0] ? hbuf : "k93beam-macos");
}

static void k93mac_config_init(K93MacConfig *cfg) {
    memset(cfg, 0, sizeof(*cfg));
    snprintf(cfg->bind_addr, sizeof(cfg->bind_addr), "0.0.0.0");
    cfg->port            = K93W_DEFAULT_PORT;
    cfg->width           = K93W_DEFAULT_WIDTH;
    cfg->height          = K93W_DEFAULT_HEIGHT;
    cfg->fps             = K93W_DEFAULT_FPS;
    cfg->idle_fps        = K93W_DEFAULT_IDLE_FPS;
    cfg->bitrate_kbps    = K93W_DEFAULT_BITRATE_KBPS;
    cfg->still_delay_ms  = K93W_DEFAULT_STILL_DELAY_MS;
    cfg->still_444       = true;
    cfg->preserve_aspect = true;
    cfg->bonjour_enabled = true;
    k93mac_default_host_label(cfg->display_name, sizeof(cfg->display_name));

    const char *env_tok = getenv("K93BEAM_TOKEN");
    if (env_tok != NULL && env_tok[0] != '\0') {
        size_t len = strlen(env_tok);
        if (len > K93W_MAX_TOKEN_LEN) {
            len = K93W_MAX_TOKEN_LEN;
        }
        memcpy(cfg->token, env_tok, len);
        cfg->token[len] = '\0';
        cfg->token_len = len;
    }
}

static uint16_t k93mac_clamp_even_dim(uint32_t v, uint16_t fallback) {
    if (v < K93W_MIN_DIM || v > K93W_MAX_DIM) {
        return fallback;
    }
    uint16_t d = (uint16_t)(v & ~1u);
    return (d < K93W_MIN_DIM) ? K93W_MIN_DIM : d;
}

static void k93mac_random_bytes(uint8_t *out, size_t len) {
    if (!out || len == 0u) return;
    if (SecRandomCopyBytes(kSecRandomDefault, len, out) != errSecSuccess) {
        arc4random_buf(out, len);
    }
}

static bool k93mac_ensure_buf(uint8_t **buf, size_t *cap, size_t need, size_t hard_max) {
    if (need == 0u) return true;
    if (need > hard_max) return false;
    if (*buf != NULL && *cap >= need) return true;
    size_t new_cap = (*cap == 0u) ? 65536u : *cap;
    while (new_cap < need) {
        if (new_cap > hard_max / 2u) {
            new_cap = hard_max;
            break;
        }
        new_cap *= 2u;
    }
    if (new_cap < need) new_cap = need;
    uint8_t *nb = (uint8_t *)realloc(*buf, new_cap);
    if (!nb) return false;
    *buf = nb;
    *cap = new_cap;
    return true;
}

/* =========================================================================
 * Optional Zero-External-Dep TLS 1.2+ Identity Loader (Security.framework)
 * ========================================================================= */

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"

typedef struct K93MacTLSIdentity {
    SecKeychainRef tempKeychain;
    char           tempDir[256];
    char           keychainPath[320];
    CFArrayRef     certChain;
    char           fingerprintHex[65];
} K93MacTLSIdentity;

static void k93mac_tls_identity_destroy(K93MacTLSIdentity *ident) {
    if (!ident) return;
    if (ident->certChain != NULL) {
        CFRelease(ident->certChain);
        ident->certChain = NULL;
    }
    if (ident->tempKeychain != NULL) {
        (void)SecKeychainDelete(ident->tempKeychain);
        CFRelease(ident->tempKeychain);
        ident->tempKeychain = NULL;
    }
    if (ident->keychainPath[0] != '\0') {
        (void)unlink(ident->keychainPath);
        ident->keychainPath[0] = '\0';
    }
    if (ident->tempDir[0] != '\0') {
        (void)rmdir(ident->tempDir);
        ident->tempDir[0] = '\0';
    }
}

static bool k93mac_tls_identity_load(const char *certPath,
                                     const char *keyPath,
                                     K93MacTLSIdentity *outIdent) {
    if (!certPath || !keyPath || !outIdent) return false;
    memset(outIdent, 0, sizeof(*outIdent));

    NSString *certPathStr = [NSString stringWithUTF8String:certPath];
    NSString *keyPathStr  = [NSString stringWithUTF8String:keyPath];
    NSData *certData = certPathStr ? [NSData dataWithContentsOfFile:certPathStr] : nil;
    NSData *keyData  = keyPathStr  ? [NSData dataWithContentsOfFile:keyPathStr]  : nil;
    if (certData.length == 0 || keyData.length == 0) {
        k93mac_logf(false, "ERROR", "failed to read --tls-cert or --tls-key PEM file");
        return false;
    }

    uint8_t rnd[16];
    k93mac_random_bytes(rnd, sizeof(rnd));
    char passHex[33];
    static const char kHex[] = "0123456789abcdef";
    for (size_t i = 0u; i < 16u; i++) {
        passHex[i * 2u]      = kHex[(rnd[i] >> 4) & 0x0Fu];
        passHex[i * 2u + 1u] = kHex[rnd[i] & 0x0Fu];
    }
    passHex[32] = '\0';
    snprintf(outIdent->tempDir, sizeof(outIdent->tempDir), "/tmp/k93beam_tls_XXXXXX");
    if (mkdtemp(outIdent->tempDir) == NULL) {
        k93w_secure_zero(passHex, sizeof(passHex));
        k93w_secure_zero(rnd, sizeof(rnd));
        outIdent->tempDir[0] = '\0';
        k93mac_logf(false, "ERROR", "mkdtemp for temporary TLS identity failed (%s)", strerror(errno));
        return false;
    }
    (void)chmod(outIdent->tempDir, 0700);
    snprintf(outIdent->keychainPath, sizeof(outIdent->keychainPath),
             "%s/ident.keychain-db", outIdent->tempDir);

    (void)SecKeychainSetUserInteractionAllowed(false);

    SecKeychainRef kc = NULL;
    OSStatus st = SecKeychainCreate(outIdent->keychainPath,
                                    32u,
                                    passHex,
                                    false,
                                    NULL,
                                    &kc);
    k93w_secure_zero(passHex, sizeof(passHex));
    k93w_secure_zero(rnd, sizeof(rnd));
    if (st != errSecSuccess || kc == NULL) {
        k93mac_logf(false, "ERROR", "SecKeychainCreate for temporary TLS identity failed (%d)", (int)st);
        k93mac_tls_identity_destroy(outIdent);
        return false;
    }
    (void)chmod(outIdent->keychainPath, 0600);
    outIdent->tempKeychain = kc;

    SecExternalFormat certFmt = kSecFormatPEMSequence;
    SecExternalItemType certType = kSecItemTypeCertificate;
    CFArrayRef certItems = NULL;
    st = SecItemImport((__bridge CFDataRef)certData,
                       CFSTR("cert.pem"),
                       &certFmt,
                       &certType,
                       0,
                       NULL,
                       kc,
                       &certItems);
    if (st != errSecSuccess || certItems == NULL || CFArrayGetCount(certItems) < 1) {
        k93mac_logf(false, "ERROR", "SecItemImport failed for --tls-cert (%d)", (int)st);
        if (certItems != NULL) CFRelease(certItems);
        k93mac_tls_identity_destroy(outIdent);
        return false;
    }

    SecExternalFormat keyFmt = kSecFormatPEMSequence;
    SecExternalItemType keyType = kSecItemTypePrivateKey;
    CFArrayRef keyItems = NULL;
    st = SecItemImport((__bridge CFDataRef)keyData,
                       CFSTR("key.pem"),
                       &keyFmt,
                       &keyType,
                       0,
                       NULL,
                       kc,
                       &keyItems);
    if (st != errSecSuccess) {
        keyFmt = kSecFormatUnknown;
        keyType = kSecItemTypePrivateKey;
        if (keyItems != NULL) {
            CFRelease(keyItems);
            keyItems = NULL;
        }
        st = SecItemImport((__bridge CFDataRef)keyData,
                           CFSTR("key.pem"),
                           &keyFmt,
                           &keyType,
                           0,
                           NULL,
                           kc,
                           &keyItems);
    }
    if (keyItems != NULL) {
        CFRelease(keyItems);
        keyItems = NULL;
    }
    if (st != errSecSuccess) {
        k93mac_logf(false, "ERROR", "SecItemImport failed for --tls-key (%d)", (int)st);
        CFRelease(certItems);
        k93mac_tls_identity_destroy(outIdent);
        return false;
    }

    SecCertificateRef leafCert = (SecCertificateRef)CFArrayGetValueAtIndex(certItems, 0);
    CFDataRef derData = SecCertificateCopyData(leafCert);
    if (derData != NULL) {
        uint8_t digest[CC_SHA256_DIGEST_LENGTH];
        CC_SHA256(CFDataGetBytePtr(derData), (CC_LONG)CFDataGetLength(derData), digest);
        for (size_t i = 0u; i < CC_SHA256_DIGEST_LENGTH; i++) {
            outIdent->fingerprintHex[i * 2u]      = kHex[(digest[i] >> 4) & 0x0Fu];
            outIdent->fingerprintHex[i * 2u + 1u] = kHex[digest[i] & 0x0Fu];
        }
        outIdent->fingerprintHex[64] = '\0';
        CFRelease(derData);
    }

    SecIdentityRef identity = NULL;
    st = SecIdentityCreateWithCertificate(kc, leafCert, &identity);
    if (st != errSecSuccess || identity == NULL) {
        k93mac_logf(false, "ERROR", "SecIdentityCreateWithCertificate failed (%d); verify cert matches key", (int)st);
        CFRelease(certItems);
        k93mac_tls_identity_destroy(outIdent);
        return false;
    }

    CFIndex certCount = CFArrayGetCount(certItems);
    CFMutableArrayRef chain = CFArrayCreateMutable(kCFAllocatorDefault, certCount, &kCFTypeArrayCallBacks);
    if (chain == NULL) {
        CFRelease(identity);
        CFRelease(certItems);
        k93mac_tls_identity_destroy(outIdent);
        return false;
    }
    CFArrayAppendValue(chain, identity);
    for (CFIndex i = 1; i < certCount; i++) {
        CFArrayAppendValue(chain, CFArrayGetValueAtIndex(certItems, i));
    }
    CFRelease(identity);
    CFRelease(certItems);

    outIdent->certChain = chain;
    return true;
}

static OSStatus k93mac_ssl_read_func(SSLConnectionRef connection, void *data, size_t *dataLength) {
    int fd = (int)(intptr_t)connection;
    size_t wanted = *dataLength;
    size_t got = 0u;
    uint8_t *dst = (uint8_t *)data;

    while (got < wanted) {
        ssize_t n = recv(fd, dst + got, wanted - got, MSG_DONTWAIT);
        if (n > 0) {
            got += (size_t)n;
            continue;
        }
        if (n == 0) {
            *dataLength = got;
            return (got > 0u) ? noErr : errSSLClosedGraceful;
        }
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            *dataLength = got;
            return errSSLWouldBlock;
        }
        *dataLength = got;
        return errSSLClosedAbort;
    }
    *dataLength = got;
    return noErr;
}

static OSStatus k93mac_ssl_write_func(SSLConnectionRef connection, const void *data, size_t *dataLength) {
    int fd = (int)(intptr_t)connection;
    size_t wanted = *dataLength;
    size_t sent = 0u;
    const uint8_t *src = (const uint8_t *)data;

    while (sent < wanted) {
        ssize_t n = send(fd, src + sent, wanted - sent, MSG_DONTWAIT);
        if (n > 0) {
            sent += (size_t)n;
            continue;
        }
        if (n == 0) {
            *dataLength = sent;
            return errSSLClosedAbort;
        }
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            *dataLength = sent;
            return errSSLWouldBlock;
        }
        *dataLength = sent;
        return errSSLClosedAbort;
    }
    *dataLength = sent;
    return noErr;
}

#pragma clang diagnostic pop

/* =========================================================================
 * Bonjour _k93beam._tcp. Advertiser (Dedicated RunLoop Thread, Zero External Deps)
 * ========================================================================= */

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"

@interface K93MacBonjourAdvertiser : NSObject <NSNetServiceDelegate> {
    NSString    *_serviceName;
    uint16_t     _port;
    uint16_t     _width;
    uint16_t     _height;
    uint8_t      _fps;
    bool         _tlsEnabled;
    bool         _authRequired;
    bool         _quiet;

    NSThread    *_thread;
    NSNetService *_service;
    CFRunLoopRef _runLoop;
    pthread_mutex_t _mu;
    volatile int _stopRequested;
}
- (instancetype)initWithConfig:(const K93MacConfig *)cfg;
- (void)start;
- (void)stop;
@end

@implementation K93MacBonjourAdvertiser

- (instancetype)initWithConfig:(const K93MacConfig *)cfg {
    self = [super init];
    if (!self || !cfg) return nil;
    NSString *svcName = [NSString stringWithUTF8String:cfg->display_name[0] ? cfg->display_name : "k93beam-macos"];
    _serviceName  = svcName ? svcName : @"k93beam-macos";
    _port         = cfg->port;
    _width        = cfg->width;
    _height       = cfg->height;
    _fps          = cfg->fps;
    _tlsEnabled   = cfg->tls_enabled;
    _authRequired = (cfg->token_len > 0u);
    _quiet        = cfg->quiet;
    pthread_mutex_init(&_mu, NULL);
    return self;
}

- (void)dealloc {
    [self stop];
    pthread_mutex_destroy(&_mu);
}

- (void)start {
    if (_thread != nil) return;
    _stopRequested = 0;
    _thread = [[NSThread alloc] initWithTarget:self selector:@selector(runLoopMain) object:nil];
    _thread.name = @"k93beam.bonjour";
    [_thread start];
}

- (void)stop {
    _stopRequested = 1;
    pthread_mutex_lock(&_mu);
    CFRunLoopRef rl = _runLoop;
    if (rl != NULL) {
        CFRetain(rl);
    }
    pthread_mutex_unlock(&_mu);
    if (rl != NULL) {
        CFRunLoopStop(rl);
        CFRelease(rl);
    }
    NSThread *th = _thread;
    _thread = nil;
    if (th != nil) {
        for (int i = 0; i < 40 && !th.isFinished; i++) {
            usleep(10000);
        }
    }
}

- (void)runLoopMain {
    @autoreleasepool {
        NSRunLoop *nsLoop = [NSRunLoop currentRunLoop];
        CFRunLoopRef cfLoop = [nsLoop getCFRunLoop];
        pthread_mutex_lock(&_mu);
        _runLoop = cfLoop;
        pthread_mutex_unlock(&_mu);

        NSNetService *svc = [[NSNetService alloc] initWithDomain:@"local."
                                                            type:[NSString stringWithUTF8String:K93W_BONJOUR_SERVICE_TYPE]
                                                            name:_serviceName
                                                            port:(int)_port];
        if (svc != nil) {
            NSDictionary<NSString *, NSData *> *txt = @{
                @"ver"   : [[NSString stringWithUTF8String:K93W_HOST_VERSION] dataUsingEncoding:NSUTF8StringEncoding],
                @"proto" : [[NSString stringWithUTF8String:K93W_MAGIC_STR] dataUsingEncoding:NSUTF8StringEncoding],
                @"port"  : [[NSString stringWithFormat:@"%u", (unsigned)_port] dataUsingEncoding:NSUTF8StringEncoding],
                @"tls"   : [(_tlsEnabled ? @"1" : @"0") dataUsingEncoding:NSUTF8StringEncoding],
                @"auth"  : [(_authRequired ? @"1" : @"0") dataUsingEncoding:NSUTF8StringEncoding],
                @"w"     : [[NSString stringWithFormat:@"%u", (unsigned)_width] dataUsingEncoding:NSUTF8StringEncoding],
                @"h"     : [[NSString stringWithFormat:@"%u", (unsigned)_height] dataUsingEncoding:NSUTF8StringEncoding],
                @"fps"   : [[NSString stringWithFormat:@"%u", (unsigned)_fps] dataUsingEncoding:NSUTF8StringEncoding],
                @"host"  : [_serviceName dataUsingEncoding:NSUTF8StringEncoding]
            };
            NSData *txtData = [NSNetService dataFromTXTRecordDictionary:txt];
            if (txtData != nil) {
                [svc setTXTRecordData:txtData];
            }
            svc.delegate = self;
            [svc scheduleInRunLoop:nsLoop forMode:NSDefaultRunLoopMode];
            [svc publish];
            _service = svc;
        }

        while (!_stopRequested && !g_stop_requested) {
            @autoreleasepool {
                (void)CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.25, false);
            }
        }

        if (_service != nil) {
            [_service stop];
            [_service removeFromRunLoop:nsLoop forMode:NSDefaultRunLoopMode];
            _service.delegate = nil;
            _service = nil;
        }

        pthread_mutex_lock(&_mu);
        _runLoop = NULL;
        pthread_mutex_unlock(&_mu);
    }
}

- (void)netServiceDidPublish:(NSNetService *)sender {
    k93mac_logf(_quiet, "INFO", "Bonjour published %s (%s port=%u tls=%d auth=%d)",
                sender.name.UTF8String ? sender.name.UTF8String : "k93beam",
                K93W_BONJOUR_SERVICE_TYPE,
                (unsigned)_port,
                _tlsEnabled ? 1 : 0,
                _authRequired ? 1 : 0);
}

- (void)netService:(NSNetService *)sender didNotPublish:(NSDictionary<NSString *, NSNumber *> *)errorDict {
    (void)sender;
    NSNumber *errCode = errorDict[NSNetServicesErrorCode];
    k93mac_logf(_quiet, "WARN", "Bonjour publish failed (code=%ld); LAN direct IP still works",
                errCode ? (long)errCode.integerValue : -1L);
}

@end

#pragma clang diagnostic pop

/* =========================================================================
 * macOS Display Selection & TCC Permission Preflight
 * ========================================================================= */

static void k93mac_print_displays(void) {
    CGDirectDisplayID displays[32];
    uint32_t count = 0u;
    if (CGGetActiveDisplayList(32u, displays, &count) != kCGErrorSuccess || count == 0u) {
        printf("No active macOS displays found.\n");
        return;
    }
    CGDirectDisplayID mainID = CGMainDisplayID();
    printf("Active macOS Displays (%u):\n", (unsigned)count);
    for (uint32_t i = 0u; i < count; i++) {
        CGRect b = CGDisplayBounds(displays[i]);
        size_t pw = CGDisplayPixelsWide(displays[i]);
        size_t ph = CGDisplayPixelsHigh(displays[i]);
        printf("  [%u] id=%u  points=%.0fx%.0f@(%.0f,%.0f)  pixels=%zux%zu%s\n",
               (unsigned)i,
               (unsigned)displays[i],
               (double)b.size.width,
               (double)b.size.height,
               (double)b.origin.x,
               (double)b.origin.y,
               pw,
               ph,
               (displays[i] == mainID) ? "  (main)" : "");
    }
}

static CGDirectDisplayID k93mac_resolve_display(const K93MacConfig *cfg) {
    if (!cfg->display_explicit) {
        return CGMainDisplayID();
    }
    CGDirectDisplayID displays[32];
    uint32_t count = 0u;
    if (CGGetActiveDisplayList(32u, displays, &count) != kCGErrorSuccess || count == 0u) {
        return CGMainDisplayID();
    }
    for (uint32_t i = 0u; i < count; i++) {
        if ((uint32_t)displays[i] == cfg->display_spec) {
            return displays[i];
        }
    }
    if (cfg->display_spec < count) {
        return displays[cfg->display_spec];
    }
    k93mac_logf(cfg->quiet, "WARN", "display '%u' not found; using main display (%u)",
                (unsigned)cfg->display_spec,
                (unsigned)CGMainDisplayID());
    return CGMainDisplayID();
}

static void k93mac_check_permissions(const K93MacConfig *cfg) {
    bool hasScreen = CGPreflightScreenCaptureAccess();
    if (!hasScreen) {
        (void)CGRequestScreenCaptureAccess();
        k93mac_logf(false, "WARN",
                    "macOS Screen Recording permission is NOT granted! "
                    "Grant Screen Recording to Terminal/k93beam-macos in System Preferences/Settings -> Privacy -> Screen Recording.");
    }

    if (!cfg->no_input) {
        Boolean hasAX = AXIsProcessTrusted();
        if (!hasAX) {
            k93mac_logf(false, "WARN",
                        "macOS Accessibility permission is NOT granted! "
                        "Video streams normally, but remote input requires Accessibility permission (or pass --no-input).");
        }
    }
}

/* =========================================================================
 * Per-Frame VT Tag (Tracks IOSurface Use-Count & Backpressure Across Encode)
 * ========================================================================= */

typedef struct K93MacFrameTag {
    IOSurfaceRef surface; /* Retained + IOSurfaceIncrementUseCount, or NULL for idle PB */
    uint64_t     pts_us;
    uint32_t     frame_id;
    uint16_t     width;
    uint16_t     height;
    bool         is_idle;
    bool         tracks_inflight;
} K93MacFrameTag;

/* =========================================================================
 * Per-Client Session Object (ARC-Safe Ownership of GCD Queues & CF Handles)
 * ========================================================================= */

@interface K93MacSession : NSObject {
@public
    const K93MacConfig     *_cfg;
    const K93MacTLSIdentity *_tlsIdentity;
    int                     _clientFd;
    char                    _peerStr[64];
    uint32_t                _sessionId;
    uint64_t                _sessionStartUs;
    char                    _disconnectReason[64];

    /* Optional SecureTransport context (NULL in plaintext open-LAN mode) */
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    SSLContextRef           _tlsCtx;
#pragma clang diagnostic pop
    pthread_mutex_t         _tlsMu;

    /* Negotiated stream parameters */
    CGDirectDisplayID       _displayId;
    CGRect                  _displayBounds;
    uint16_t                _width;
    uint16_t                _height;
    uint8_t                 _fps;
    uint8_t                 _idleFps;
    uint32_t                _bitrateKbps;
    uint16_t                _stillDelayMs;
    bool                    _stillEnabled;
    bool                    _adaptiveIdle;
    bool                    _sendInputAck;
    bool                    _usingHwEncoder;

    /* Synchronization & lifecycle */
    pthread_mutex_t         _txMu;
    pthread_mutex_t         _stateMu;
    pthread_mutex_t         _encodeOutMu;
    volatile int            _stopFlag;
    volatile int            _ctrlTxWaiting;
    volatile int            _inflightEncode;
    volatile int            _motionGen;
    volatile int            _hasFirstFrame;
    bool                    _txClosed;
    uint32_t                _videoSeq;
    uint32_t                _ctrlSeq;
    uint32_t                _nextFrameId;

    /* ARC-managed GCD objects */
    dispatch_queue_t        _captureQueue;
    dispatch_queue_t        _encodeQueue;
    dispatch_source_t       _idleTimer;
    dispatch_semaphore_t    _streamStoppedSem;

    /* CoreGraphics / VideoToolbox / CoreVideo CF handles (explicitly released) */
    CGDisplayStreamRef      _displayStream;
    bool                    _displayStreamStarted;
    VTCompressionSessionRef _vtSession;
    CVPixelBufferRef        _idlePB;
    bool                    _idlePBDirty;

    /* Reusable scratch buffers (zero per-frame malloc in steady state) */
    uint8_t                *_lastBgra;
    size_t                  _lastBgraCap;
    uint8_t                *_zlibBuf;
    size_t                  _zlibBufCap;
    uint8_t                *_annexBBuf;
    size_t                  _annexBBufCap;
    uint8_t                *_avccScratch;
    size_t                  _avccScratchCap;

    /* Adaptive idle & still-4:4:4 tracking */
    bool                    _stillTileSent;
    bool                    _inIdleMode;
    bool                    _forceKeyframe;
    bool                    _forceStillNow;
    bool                    _reconfigPending;
    uint16_t                _pendingWidth;
    uint16_t                _pendingHeight;
    uint8_t                 _pendingFps;
    uint32_t                _pendingBitrateKbps;
    uint64_t                _lastMotionUs;
    uint64_t                _lastEncodeUs;
    uint64_t                _lastForcedKfUs;

    /* Input injection state (accessed exclusively by rx_thread) */
    CGEventSourceRef        _eventSource;
    CGPoint                 _lastMousePt;
    uint8_t                 _heldButtons;
    uint64_t                _lastClickUs;
    CGPoint                 _lastClickPt;
    uint8_t                 _lastClickBtn;
    int64_t                 _clickCount;

    /* Diagnostics counters */
    uint64_t                _framesSent;
    uint64_t                _idrSent;
    uint64_t                _tilesSent;
    uint64_t                _droppedBackpressure;
    uint64_t                _inputsRx;
    uint64_t                _pingsRx;
    uint64_t                _pingReplyTotalUs;
    uint64_t                _pingReplyMaxUs;
    uint64_t                _bytesTx;
}

- (instancetype)initWithClientFd:(int)clientFd
                         peerStr:(const char *)peerStr
                          config:(const K93MacConfig *)cfg
                     tlsIdentity:(const K93MacTLSIdentity *)tlsIdentity;
- (void)runSession;
@end

/* Forward declarations for C callbacks */
static void k93mac_vt_output_callback(void *outputCallbackRefCon,
                                      void *sourceFrameRefCon,
                                      OSStatus status,
                                      VTEncodeInfoFlags infoFlags,
                                      CMSampleBufferRef sampleBuffer);
static void *k93mac_rx_thread_main(void *arg);
static void k93mac_encode_from_cached_bgra(K93MacSession *s,
                                           uint64_t nowUs,
                                           bool forceKeyframe,
                                           bool isIdle);

static void k93mac_set_disconnect_reason(K93MacSession *s, const char *reason) {
    if (!s || !reason) return;
    pthread_mutex_lock(&s->_stateMu);
    if (s->_disconnectReason[0] == '\0') {
        snprintf(s->_disconnectReason, sizeof(s->_disconnectReason), "%s", reason);
    }
    pthread_mutex_unlock(&s->_stateMu);
}

/* =========================================================================
 * Transport Layer (Plaintext Fast-Path + Optional SecureTransport TLS)
 * ========================================================================= */

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"

static bool k93mac_tls_accept_session(K93MacSession *s) {
    if (!s || !s->_tlsIdentity || !s->_tlsIdentity->certChain) return false;
    SSLContextRef ctx = SSLCreateContext(kCFAllocatorDefault, kSSLServerSide, kSSLStreamType);
    if (ctx == NULL) return false;

    OSStatus st = SSLSetIOFuncs(ctx, k93mac_ssl_read_func, k93mac_ssl_write_func);
    if (st == noErr) st = SSLSetConnection(ctx, (SSLConnectionRef)(intptr_t)s->_clientFd);
    if (st == noErr) st = SSLSetProtocolVersionMin(ctx, kTLSProtocol12);
    if (st == noErr) st = SSLSetCertificate(ctx, s->_tlsIdentity->certChain);
    if (st != noErr) {
        CFRelease(ctx);
        return false;
    }

    uint64_t deadlineUs = k93w_now_us() + 5000000ull;
    for (;;) {
        st = SSLHandshake(ctx);
        if (st == noErr) {
            s->_tlsCtx = ctx;
            return true;
        }
        if (st != errSSLWouldBlock) {
            k93mac_logf(s->_cfg->quiet, "WARN",
                        "client %s TLS handshake failed (OSStatus=%d); ensure client has TLS enabled",
                        s->_peerStr, (int)st);
            k93mac_set_disconnect_reason(s, "tls_handshake_failed");
            CFRelease(ctx);
            return false;
        }
        uint64_t nowUs = k93w_now_us();
        if (nowUs >= deadlineUs || s->_stopFlag || g_stop_requested) {
            k93mac_set_disconnect_reason(s, "tls_handshake_timeout");
            CFRelease(ctx);
            return false;
        }
        int remMs = (int)((deadlineUs - nowUs) / 1000ull);
        if (remMs > 20) remMs = 20;
        if (remMs < 1) remMs = 1;
        struct pollfd pfd;
        pfd.fd = s->_clientFd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        (void)poll(&pfd, 1, remMs);
    }
}

static int k93mac_transport_recv_exact(K93MacSession *s,
                                       uint8_t *buf,
                                       size_t len,
                                       int timeout_ms,
                                       bool allow_idle_timeout) {
    if (!s || s->_clientFd < 0) return -1;
    if (s->_tlsCtx == NULL) {
        return k93w_recv_exact(s->_clientFd, buf, len, timeout_ms, allow_idle_timeout);
    }

    size_t got = 0u;
    uint64_t deadlineUs = (timeout_ms >= 0) ? (k93w_now_us() + (uint64_t)timeout_ms * 1000ull) : 0ull;

    while (got < len) {
        size_t processed = 0u;
        pthread_mutex_lock(&s->_tlsMu);
        OSStatus st = SSLRead(s->_tlsCtx, buf + got, len - got, &processed);
        pthread_mutex_unlock(&s->_tlsMu);

        if (processed > 0u) {
            got += processed;
            if (got >= len) return 0;
        }
        if (st == noErr) {
            continue;
        }
        if (st == errSSLWouldBlock) {
            int waitMs = 15;
            if (timeout_ms >= 0) {
                uint64_t nowUs = k93w_now_us();
                if (nowUs >= deadlineUs) {
                    return (got == 0u && allow_idle_timeout) ? 1 : -1;
                }
                int remMs = (int)((deadlineUs - nowUs) / 1000ull);
                if (remMs <= 0) remMs = 1;
                if (remMs < waitMs) waitMs = remMs;
            }
            struct pollfd pfd;
            pfd.fd = s->_clientFd;
            pfd.events = POLLIN;
            pfd.revents = 0;
            int prc = poll(&pfd, 1, waitMs);
            if (prc < 0 && errno != EINTR) return -1;
            if ((pfd.revents & (POLLERR | POLLNVAL)) != 0) return -1;
            continue;
        }
        return -1;
    }
    return 0;
}

static int k93mac_tls_write_all_locked(K93MacSession *s,
                                       const uint8_t *data,
                                       size_t len,
                                       bool allowDuringStop) {
    size_t sent = 0u;
    bool needFlush = false;
    uint64_t timeoutUs = (allowDuringStop && s->_stopFlag) ? 500000ull : 5000000ull;
    uint64_t deadlineUs = k93w_now_us() + timeoutUs;

    while (sent < len || needFlush) {
        size_t processed = 0u;
        /* SecureTransport requires flushing buffered ciphertext via (NULL, 0) until noErr
         * after errSSLWouldBlock before submitting any additional plaintext bytes. */
        const void *ptr = (!needFlush && sent < len) ? (const void *)(data + sent) : NULL;
        size_t chunk = (!needFlush && sent < len) ? (len - sent) : 0u;
        pthread_mutex_lock(&s->_tlsMu);
        OSStatus st = SSLWrite(s->_tlsCtx, ptr, chunk, &processed);
        pthread_mutex_unlock(&s->_tlsMu);

        if (!needFlush && processed > 0u) {
            sent += processed;
        }
        if (st == noErr) {
            needFlush = false;
            continue;
        }
        if (st == errSSLWouldBlock) {
            needFlush = true;
            if (k93w_now_us() >= deadlineUs || (!allowDuringStop && s->_stopFlag)) return -1;
            struct pollfd pfd;
            pfd.fd = s->_clientFd;
            pfd.events = POLLOUT;
            pfd.revents = 0;
            int prc = poll(&pfd, 1, 10);
            if (prc < 0 && errno != EINTR) return -1;
            continue;
        }
        return -1;
    }
    return 0;
}

static int k93mac_transport_send_packet_locked(K93MacSession *s,
                                               const uint8_t raw_hdr[K93W_HEADER_SIZE],
                                               const uint8_t *payload,
                                               size_t payload_len,
                                               bool allowDuringStop) {
    if (s->_tlsCtx == NULL) {
        return k93w_send_packet_fd(s->_clientFd, raw_hdr, payload, payload_len);
    }
    if (payload_len <= 1400u) {
        uint8_t small_pkt[K93W_HEADER_SIZE + 1400u];
        memcpy(small_pkt, raw_hdr, K93W_HEADER_SIZE);
        if (payload_len > 0u && payload != NULL) {
            memcpy(small_pkt + K93W_HEADER_SIZE, payload, payload_len);
        }
        return k93mac_tls_write_all_locked(s, small_pkt, K93W_HEADER_SIZE + payload_len, allowDuringStop);
    }
    int rc = k93mac_tls_write_all_locked(s, raw_hdr, K93W_HEADER_SIZE, allowDuringStop);
    if (rc == 0 && payload_len > 0u && payload != NULL) {
        rc = k93mac_tls_write_all_locked(s, payload, payload_len, allowDuringStop);
    }
    return rc;
}

#pragma clang diagnostic pop

/* =========================================================================
 * Thread-Safe Wire Packet Transmission With Priority Control Preemption
 * ========================================================================= */

static bool k93mac_send_packet_prio(K93MacSession *s,
                                    uint8_t msg_type,
                                    uint16_t flags,
                                    bool is_video,
                                    bool high_priority,
                                    const uint8_t *payload,
                                    size_t payload_len) {
    if (!s || payload_len > K93W_MAX_PAYLOAD_SIZE) return false;
    if (s->_stopFlag && msg_type != K93W_MSG_BYE && msg_type != K93W_MSG_WELCOME) {
        return false;
    }

    if (high_priority) {
        __sync_add_and_fetch(&s->_ctrlTxWaiting, 1);
    } else if (__sync_fetch_and_add(&s->_ctrlTxWaiting, 0) > 0) {
        /* Yield briefly so pending PONG / INPUT_ACK transmits ahead of video/tiles */
        for (int tries = 0; tries < 4 && __sync_fetch_and_add(&s->_ctrlTxWaiting, 0) > 0; tries++) {
            sched_yield();
            usleep(250);
        }
    }

    pthread_mutex_lock(&s->_txMu);
    if (high_priority) {
        __sync_sub_and_fetch(&s->_ctrlTxWaiting, 1);
    }
    if (s->_txClosed || s->_clientFd < 0) {
        pthread_mutex_unlock(&s->_txMu);
        return false;
    }

    uint16_t effFlags = flags;
    if (s->_tlsCtx != NULL) {
        effFlags |= K93W_HDR_FLAG_ENCRYPTED;
    }

    uint32_t seq = is_video ? (++s->_videoSeq) : (++s->_ctrlSeq);
    K93WHeader hdr;
    hdr.version     = K93W_PROTO_VERSION;
    hdr.msg_type    = msg_type;
    hdr.flags       = effFlags;
    hdr.frag_idx    = 0u;
    hdr.frag_count  = 1u;
    hdr.seq         = seq;
    hdr.payload_len = (uint32_t)payload_len;
    hdr.session_id  = s->_sessionId;

    uint8_t raw_hdr[K93W_HEADER_SIZE];
    if (k93w_header_encode(&hdr, raw_hdr) != 0) {
        pthread_mutex_unlock(&s->_txMu);
        return false;
    }

    bool allowDuringStop = (msg_type == K93W_MSG_BYE || msg_type == K93W_MSG_WELCOME);
    int rc = k93mac_transport_send_packet_locked(s, raw_hdr, payload, payload_len, allowDuringStop);
    if (rc == 0) {
        s->_bytesTx += (uint64_t)(K93W_HEADER_SIZE + payload_len);
    } else {
        s->_txClosed = true;
        s->_stopFlag = 1;
        k93mac_set_disconnect_reason(s, "tx_error");
    }
    pthread_mutex_unlock(&s->_txMu);
    return (rc == 0);
}

static bool k93mac_send_packet(K93MacSession *s,
                               uint8_t msg_type,
                               uint16_t flags,
                               bool is_video,
                               const uint8_t *payload,
                               size_t payload_len) {
    bool highPrio = (msg_type == K93W_MSG_PONG ||
                     msg_type == K93W_MSG_INPUT_ACK ||
                     msg_type == K93W_MSG_WELCOME ||
                     msg_type == K93W_MSG_BYE);
    return k93mac_send_packet_prio(s, msg_type, flags, is_video, highPrio, payload, payload_len);
}

/* =========================================================================
 * VideoToolbox H.264 Output Callback (AVCC -> Annex-B + SPS/PPS on IDR)
 * ========================================================================= */

static void k93mac_vt_output_callback(void *outputCallbackRefCon,
                                      void *sourceFrameRefCon,
                                      OSStatus status,
                                      VTEncodeInfoFlags infoFlags,
                                      CMSampleBufferRef sampleBuffer) {
    (void)infoFlags;
    @autoreleasepool {
        K93MacSession *s = (__bridge K93MacSession *)outputCallbackRefCon;
        K93MacFrameTag *tag = (K93MacFrameTag *)sourceFrameRefCon;

        bool isIdle = false;
        bool tracksInflight = false;
        uint32_t frameId = 0u;
        uint16_t frameW = 0u;
        uint16_t frameH = 0u;
        uint64_t ptsUs = 0u;

        if (tag != NULL) {
            isIdle         = tag->is_idle;
            tracksInflight = tag->tracks_inflight;
            frameId        = tag->frame_id;
            frameW         = tag->width;
            frameH         = tag->height;
            ptsUs          = tag->pts_us;
            if (tag->surface != NULL) {
                IOSurfaceDecrementUseCount(tag->surface);
                CFRelease(tag->surface);
            }
            free(tag);
            tag = NULL;
        }
        if (tracksInflight && s != nil) {
            __sync_sub_and_fetch(&s->_inflightEncode, 1);
        }

        if (!s || s->_stopFlag || status != noErr ||
            sampleBuffer == NULL || !CMSampleBufferDataIsReady(sampleBuffer)) {
            return;
        }

        if (ptsUs == 0u) {
            CMTime pts = CMSampleBufferGetPresentationTimeStamp(sampleBuffer);
            if (CMTIME_IS_NUMERIC(pts) && pts.timescale > 0) {
                double secs = CMTimeGetSeconds(pts);
                if (secs > 0.0) {
                    ptsUs = (uint64_t)(secs * 1000000.0);
                }
            }
            if (ptsUs == 0u) {
                ptsUs = k93w_now_us();
            }
        }

        bool isKeyframe = true;
        CFArrayRef attachments = CMSampleBufferGetSampleAttachmentsArray(sampleBuffer, false);
        if (attachments != NULL && CFArrayGetCount(attachments) > 0) {
            CFDictionaryRef dict = (CFDictionaryRef)CFArrayGetValueAtIndex(attachments, 0);
            if (dict != NULL) {
                CFBooleanRef notSync = (CFBooleanRef)CFDictionaryGetValue(dict, kCMSampleAttachmentKey_NotSync);
                if (notSync != NULL && CFBooleanGetValue(notSync)) {
                    isKeyframe = false;
                }
            }
        }

        /* Extract H.264 SPS/PPS parameter sets & AVCC length header size */
        const uint8_t *psPtrs[8];
        size_t psLens[8];
        size_t psCount = 0u;
        size_t psTotalBytes = 0u;
        int nalLenSize = 4;

        CMFormatDescriptionRef fmt = CMSampleBufferGetFormatDescription(sampleBuffer);
        if (fmt != NULL) {
            size_t totalParamSets = 0u;
            OSStatus pErr = CMVideoFormatDescriptionGetH264ParameterSetAtIndex(
                fmt, 0u, NULL, NULL, &totalParamSets, &nalLenSize);
            if (pErr != noErr || (nalLenSize != 1 && nalLenSize != 2 && nalLenSize != 4)) {
                nalLenSize = 4;
            }
            if (isKeyframe && totalParamSets > 0u) {
                size_t limit = (totalParamSets > 8u) ? 8u : totalParamSets;
                for (size_t i = 0u; i < limit; i++) {
                    const uint8_t *ptr = NULL;
                    size_t len = 0u;
                    if (CMVideoFormatDescriptionGetH264ParameterSetAtIndex(
                            fmt, i, &ptr, &len, NULL, NULL) == noErr &&
                        ptr != NULL && len > 0u) {
                        psPtrs[psCount] = ptr;
                        psLens[psCount] = len;
                        psCount++;
                        psTotalBytes += 4u + len;
                    }
                }
            }
        }

        CMBlockBufferRef blockBuf = CMSampleBufferGetDataBuffer(sampleBuffer);
        if (blockBuf == NULL) {
            return;
        }
        size_t avccLen = CMBlockBufferGetDataLength(blockBuf);
        if (avccLen == 0u || avccLen > K93W_MAX_VIDEO_PAYLOAD_SIZE) {
            return;
        }

        pthread_mutex_lock(&s->_encodeOutMu);
        if (s->_stopFlag) {
            pthread_mutex_unlock(&s->_encodeOutMu);
            return;
        }

        const uint8_t *avccPtr = NULL;
        size_t contigLen = 0u;
        char *rawPtr = NULL;
        OSStatus dataRC = CMBlockBufferGetDataPointer(blockBuf, 0u, &contigLen, NULL, &rawPtr);
        if (dataRC == noErr && rawPtr != NULL && contigLen >= avccLen) {
            avccPtr = (const uint8_t *)rawPtr;
        } else {
            if (!k93mac_ensure_buf(&s->_avccScratch, &s->_avccScratchCap,
                                   avccLen, K93W_MAX_VIDEO_PAYLOAD_SIZE)) {
                pthread_mutex_unlock(&s->_encodeOutMu);
                return;
            }
            if (CMBlockBufferCopyDataBytes(blockBuf, 0u, avccLen, s->_avccScratch) != noErr) {
                pthread_mutex_unlock(&s->_encodeOutMu);
                return;
            }
            avccPtr = s->_avccScratch;
        }

        size_t maxOut = K93W_VIDEO_SUBHDR_SIZE + psTotalBytes + avccLen + 4096u;
        if (maxOut > K93W_MAX_VIDEO_PAYLOAD_SIZE) {
            maxOut = K93W_MAX_VIDEO_PAYLOAD_SIZE;
        }
        if (!k93mac_ensure_buf(&s->_annexBBuf, &s->_annexBBufCap,
                               maxOut, K93W_MAX_VIDEO_PAYLOAD_SIZE)) {
            pthread_mutex_unlock(&s->_encodeOutMu);
            return;
        }

        size_t annexbLen = 0u;
        uint16_t nalFlags = K93W_HDR_FLAG_NONE;
        int convRC = k93w_avcc_to_annexb(psPtrs, psLens, psCount, isKeyframe,
                                         avccPtr, avccLen, nalLenSize,
                                         s->_annexBBuf + K93W_VIDEO_SUBHDR_SIZE,
                                         s->_annexBBufCap - K93W_VIDEO_SUBHDR_SIZE,
                                         &annexbLen, &nalFlags);
        if (convRC != 0 || annexbLen == 0u) {
            pthread_mutex_unlock(&s->_encodeOutMu);
            return;
        }

        uint16_t outW = (frameW >= K93W_MIN_DIM) ? frameW : s->_width;
        uint16_t outH = (frameH >= K93W_MIN_DIM) ? frameH : s->_height;
        k93w_video_write_subhdr(s->_annexBBuf, ptsUs, frameId, outW, outH);

        uint16_t hdrFlags = nalFlags;
        if (isKeyframe) hdrFlags |= K93W_HDR_FLAG_KEYFRAME;
        if (isIdle)     hdrFlags |= K93W_HDR_FLAG_IDLE_DROP;

        if (k93mac_send_packet(s, K93W_MSG_VIDEO_H264, hdrFlags, true,
                               s->_annexBBuf, K93W_VIDEO_SUBHDR_SIZE + annexbLen)) {
            s->_framesSent++;
            if ((hdrFlags & K93W_HDR_FLAG_KEYFRAME) != 0u) {
                s->_idrSent++;
            }
        }

        pthread_mutex_unlock(&s->_encodeOutMu);
    }
}

/* =========================================================================
 * VideoToolbox Session Create / Destroy (Called on encode_queue)
 * ========================================================================= */

static void k93mac_destroy_vt_session(K93MacSession *s) {
    if (s->_vtSession != NULL) {
        VTCompressionSessionCompleteFrames(s->_vtSession, kCMTimeInvalid);
        VTCompressionSessionInvalidate(s->_vtSession);
        CFRelease(s->_vtSession);
        s->_vtSession = NULL;
    }
    if (s->_idlePB != NULL) {
        CVPixelBufferRelease(s->_idlePB);
        s->_idlePB = NULL;
    }
    s->_idlePBDirty = true;
}

static VTCompressionSessionRef k93mac_build_vt_with_profile(K93MacSession *s,
                                                            CFStringRef profileLevel) {
    NSDictionary *encSpec = @{
        (__bridge NSString *)kVTVideoEncoderSpecification_EnableHardwareAcceleratedVideoEncoder : @YES
    };
    NSDictionary *srcAttrs = @{
        (__bridge NSString *)kCVPixelBufferPixelFormatTypeKey : @(kCVPixelFormatType_32BGRA),
        (__bridge NSString *)kCVPixelBufferWidthKey : @(s->_width),
        (__bridge NSString *)kCVPixelBufferHeightKey : @(s->_height),
        (__bridge NSString *)kCVPixelBufferIOSurfacePropertiesKey : @{}
    };

    VTCompressionSessionRef vt = NULL;
    OSStatus st = VTCompressionSessionCreate(kCFAllocatorDefault,
                                             (int32_t)s->_width,
                                             (int32_t)s->_height,
                                             kCMVideoCodecType_H264,
                                             (__bridge CFDictionaryRef)encSpec,
                                             (__bridge CFDictionaryRef)srcAttrs,
                                             NULL,
                                             k93mac_vt_output_callback,
                                             (__bridge void *)s,
                                             &vt);
    if (st != noErr || vt == NULL) {
        return NULL;
    }

    VTSessionSetProperty(vt, kVTCompressionPropertyKey_RealTime, kCFBooleanTrue);
    VTSessionSetProperty(vt, kVTCompressionPropertyKey_AllowFrameReordering, kCFBooleanFalse);
    (void)VTSessionSetProperty(vt, kVTCompressionPropertyKey_PrioritizeEncodingSpeedOverQuality, kCFBooleanTrue);
    if (VTSessionSetProperty(vt, kVTCompressionPropertyKey_ProfileLevel, profileLevel) != noErr) {
        VTCompressionSessionInvalidate(vt);
        CFRelease(vt);
        return NULL;
    }

    int32_t bps = (int32_t)(s->_bitrateKbps * 1000u);
    CFNumberRef brNum = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &bps);
    if (brNum != NULL) {
        VTSessionSetProperty(vt, kVTCompressionPropertyKey_AverageBitRate, brNum);
        CFRelease(brNum);
    }

    int64_t peakBytesPerSec = ((int64_t)bps / 8LL) * 3LL / 2LL;
    if (peakBytesPerSec < 125000LL) peakBytesPerSec = 125000LL;
    NSArray *rateLimits = @[ @(peakBytesPerSec), @(1.0) ];
    VTSessionSetProperty(vt, kVTCompressionPropertyKey_DataRateLimits, (__bridge CFArrayRef)rateLimits);

    int32_t fpsVal = (int32_t)s->_fps;
    CFNumberRef fpsNum = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &fpsVal);
    if (fpsNum != NULL) {
        VTSessionSetProperty(vt, kVTCompressionPropertyKey_ExpectedFrameRate, fpsNum);
        CFRelease(fpsNum);
    }

    int32_t gopFrames = (int32_t)((uint32_t)s->_fps * 2u);
    CFNumberRef gopNum = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &gopFrames);
    if (gopNum != NULL) {
        VTSessionSetProperty(vt, kVTCompressionPropertyKey_MaxKeyFrameInterval, gopNum);
        CFRelease(gopNum);
    }

    double gopSec = 2.0;
    CFNumberRef durNum = CFNumberCreate(kCFAllocatorDefault, kCFNumberDoubleType, &gopSec);
    if (durNum != NULL) {
        VTSessionSetProperty(vt, kVTCompressionPropertyKey_MaxKeyFrameIntervalDuration, durNum);
        CFRelease(durNum);
    }

    int32_t maxDelay = 0;
    CFNumberRef delayNum = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &maxDelay);
    if (delayNum != NULL) {
        (void)VTSessionSetProperty(vt, kVTCompressionPropertyKey_MaxFrameDelayCount, delayNum);
        CFRelease(delayNum);
    }

    if (VTCompressionSessionPrepareToEncodeFrames(vt) != noErr) {
        VTCompressionSessionInvalidate(vt);
        CFRelease(vt);
        return NULL;
    }
    return vt;
}

static bool k93mac_create_vt_session(K93MacSession *s) {
    uint64_t t0 = k93w_now_us();
    k93mac_destroy_vt_session(s);

    const char *profileName = "Baseline_3_1";
    VTCompressionSessionRef vt = k93mac_build_vt_with_profile(s, kVTProfileLevel_H264_Baseline_3_1);
    if (vt == NULL) {
        profileName = "Baseline_AutoLevel";
        vt = k93mac_build_vt_with_profile(s, kVTProfileLevel_H264_Baseline_AutoLevel);
    }
    if (vt == NULL) {
        k93mac_logf(false, "ERROR", "VTCompressionSession initialization failed");
        return false;
    }

    bool hwActive = false;
    CFTypeRef hwProp = NULL;
    if (VTSessionCopyProperty(vt,
                              kVTCompressionPropertyKey_UsingHardwareAcceleratedVideoEncoder,
                              kCFAllocatorDefault,
                              &hwProp) == noErr && hwProp != NULL) {
        if (CFGetTypeID(hwProp) == CFBooleanGetTypeID()) {
            hwActive = CFBooleanGetValue((CFBooleanRef)hwProp) ? true : false;
        }
        CFRelease(hwProp);
    }
    s->_usingHwEncoder = hwActive;
    s->_vtSession = vt;

    uint64_t t1 = k93w_now_us();
    double initMs = (t1 >= t0) ? ((double)(t1 - t0) / 1000.0) : 0.0;
    k93mac_logf(s->_cfg->quiet, "INFO",
                "VideoToolbox H.264 ready (profile=%s %ux%u@%uFPS %u kbps hw=%s init_ms=%.1f)",
                profileName,
                (unsigned)s->_width,
                (unsigned)s->_height,
                (unsigned)s->_fps,
                (unsigned)s->_bitrateKbps,
                hwActive ? "YES" : "software",
                initMs);
    return true;
}

/* =========================================================================
 * Submit CVPixelBufferRef to VTCompressionSession (Called on encode_queue)
 * ========================================================================= */

static void k93mac_submit_encode_locked(K93MacSession *s,
                                        CVPixelBufferRef pixelBuf,
                                        IOSurfaceRef retainedSurface,
                                        uint64_t ptsUs,
                                        bool forceKeyframe,
                                        bool isIdle,
                                        bool tracksInflight) {
    if (!s || !s->_vtSession || !pixelBuf || s->_stopFlag) {
        if (tracksInflight && s != nil) {
            __sync_sub_and_fetch(&s->_inflightEncode, 1);
        }
        if (retainedSurface != NULL) {
            IOSurfaceDecrementUseCount(retainedSurface);
            CFRelease(retainedSurface);
        }
        return;
    }

    K93MacFrameTag *tag = (K93MacFrameTag *)calloc(1u, sizeof(K93MacFrameTag));
    if (!tag) {
        if (tracksInflight) {
            __sync_sub_and_fetch(&s->_inflightEncode, 1);
        }
        if (retainedSurface != NULL) {
            IOSurfaceDecrementUseCount(retainedSurface);
            CFRelease(retainedSurface);
        }
        return;
    }
    tag->surface         = retainedSurface;
    tag->pts_us          = ptsUs;
    tag->frame_id        = s->_nextFrameId++;
    tag->width           = s->_width;
    tag->height          = s->_height;
    tag->is_idle         = isIdle;
    tag->tracks_inflight = tracksInflight;

    CFDictionaryRef frameProps = NULL;
    if (forceKeyframe) {
        const void *keys[1] = { kVTEncodeFrameOptionKey_ForceKeyFrame };
        const void *vals[1] = { kCFBooleanTrue };
        frameProps = CFDictionaryCreate(kCFAllocatorDefault,
                                        keys, vals, 1,
                                        &kCFTypeDictionaryKeyCallBacks,
                                        &kCFTypeDictionaryValueCallBacks);
    }

    CMTime pts = CMTimeMake((int64_t)ptsUs, 1000000);
    CMTime dur = CMTimeMake(1, (int32_t)(s->_fps > 0u ? s->_fps : 30u));
    VTEncodeInfoFlags infoFlags = 0;

    OSStatus st = VTCompressionSessionEncodeFrame(s->_vtSession,
                                                  pixelBuf,
                                                  pts,
                                                  dur,
                                                  frameProps,
                                                  tag,
                                                  &infoFlags);
    if (frameProps != NULL) {
        CFRelease(frameProps);
    }

    if (st != noErr) {
        if (tracksInflight) {
            __sync_sub_and_fetch(&s->_inflightEncode, 1);
        }
        if (tag->surface != NULL) {
            IOSurfaceDecrementUseCount(tag->surface);
            CFRelease(tag->surface);
        }
        free(tag);
        return;
    }

    s->_lastEncodeUs = ptsUs;
    if (forceKeyframe) {
        s->_lastForcedKfUs = ptsUs;
    }
}

static void k93mac_encode_from_cached_bgra(K93MacSession *s,
                                           uint64_t nowUs,
                                           bool forceKeyframe,
                                           bool isIdle) {
    if (!s || !s->_hasFirstFrame || !s->_lastBgra || s->_stopFlag) return;

    if (s->_idlePB == NULL) {
        NSDictionary *pbAttrs = @{
            (__bridge NSString *)kCVPixelBufferIOSurfacePropertiesKey : @{}
        };
        CVReturn cr = CVPixelBufferCreate(kCFAllocatorDefault,
                                          (size_t)s->_width,
                                          (size_t)s->_height,
                                          kCVPixelFormatType_32BGRA,
                                          (__bridge CFDictionaryRef)pbAttrs,
                                          &s->_idlePB);
        if (cr != kCVReturnSuccess || s->_idlePB == NULL) {
            return;
        }
        s->_idlePBDirty = true;
    }

    if (s->_idlePBDirty) {
        if (CVPixelBufferLockBaseAddress(s->_idlePB, 0) == kCVReturnSuccess) {
            uint8_t *dst = (uint8_t *)CVPixelBufferGetBaseAddress(s->_idlePB);
            size_t dstStride = CVPixelBufferGetBytesPerRow(s->_idlePB);
            size_t rowBytes = (size_t)s->_width * 4u;
            if (dst != NULL && dstStride >= rowBytes) {
                for (uint16_t y = 0u; y < s->_height; y++) {
                    memcpy(dst + (size_t)y * dstStride,
                           s->_lastBgra + (size_t)y * rowBytes,
                           rowBytes);
                }
            }
            CVPixelBufferUnlockBaseAddress(s->_idlePB, 0);
            s->_idlePBDirty = false;
        }
    }

    k93mac_submit_encode_locked(s, s->_idlePB, NULL, nowUs, forceKeyframe, isIdle, false);
}

/* =========================================================================
 * Lossless Zlib STILL_444_TILE Transmitter (512 KiB Bands, Preemptible by PONG)
 * ========================================================================= */

static bool k93mac_send_still_444(K93MacSession *s, uint64_t nowUs) {
    if (!s || !s->_hasFirstFrame || !s->_lastBgra || s->_stopFlag) return false;

    int startMotionGen = __sync_fetch_and_add(&s->_motionGen, 0);
    size_t rowBytes = (size_t)s->_width * 4u;
    uint16_t bandH = k93w_compute_still_band_height(s->_width,
                                                    s->_height,
                                                    K93W_STILL_BAND_TARGET_BYTES);
    if (bandH == 0u) return false;

    size_t maxBandRaw = rowBytes * (size_t)bandH;
    size_t needZlib = (size_t)compressBound((uLong)maxBandRaw) + K93W_TILE_SUBHDR_SIZE + 64u;
    if (needZlib > K93W_MAX_PAYLOAD_SIZE) {
        needZlib = K93W_MAX_PAYLOAD_SIZE;
    }
    if (!k93mac_ensure_buf(&s->_zlibBuf, &s->_zlibBufCap, needZlib, K93W_MAX_PAYLOAD_SIZE)) {
        return false;
    }

    uint16_t y = 0u;
    while (y < s->_height && !s->_stopFlag) {
        /* Abort sweep immediately if live desktop motion resumed on _captureQueue */
        if (__sync_fetch_and_add(&s->_motionGen, 0) != startMotionGen) {
            return false;
        }
        /* Let pending PONG / INPUT_ACK cut ahead between 512 KiB bands */
        if (__sync_fetch_and_add(&s->_ctrlTxWaiting, 0) > 0) {
            sched_yield();
            usleep(500);
        }

        uint16_t h = (uint16_t)((s->_height - y < bandH) ? (s->_height - y) : bandH);
        bool isLast = ((uint32_t)y + (uint32_t)h >= (uint32_t)s->_height);
        bool isFull = (y == 0u && h == s->_height);
        uint16_t tileFlags = (uint16_t)((isLast ? K93W_TILE_FLAG_FINAL : 0u) |
                                        (isFull ? K93W_TILE_FLAG_FULL_FRAME : 0u));
        size_t bandRaw = rowBytes * (size_t)h;
        size_t outLen = 0u;

        if (k93w_tile_encode_zlib(nowUs, 0u, y, s->_width, h,
                                  K93W_PIXFMT_BGRA8888, tileFlags,
                                  s->_lastBgra + (size_t)y * rowBytes,
                                  bandRaw, Z_BEST_SPEED,
                                  s->_zlibBuf, s->_zlibBufCap,
                                  &outLen) != 0) {
            return false;
        }

        uint16_t hdrFlags = (uint16_t)(K93W_HDR_FLAG_ZLIB |
                                       (isFull ? K93W_HDR_FLAG_FULL_FRAME : 0u));
        if (!k93mac_send_packet_prio(s, K93W_MSG_STILL_444, hdrFlags, false, false,
                                     s->_zlibBuf, outLen)) {
            return false;
        }
        s->_tilesSent++;
        y = (uint16_t)(y + h);
    }
    return (y >= s->_height && !s->_stopFlag);
}

/* =========================================================================
 * CGDisplayStream Capture Start / Stop
 * ========================================================================= */

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"

static void k93mac_stop_display_stream(K93MacSession *s) {
    if (s->_displayStream != NULL) {
        if (s->_displayStreamStarted) {
            CGDisplayStreamStop(s->_displayStream);
            if (s->_streamStoppedSem != nil) {
                (void)dispatch_semaphore_wait(
                    s->_streamStoppedSem,
                    dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1 * NSEC_PER_SEC)));
            }
            s->_displayStreamStarted = false;
        }
        if (s->_captureQueue != nil) {
            dispatch_sync(s->_captureQueue, ^{});
        }
        CFRelease(s->_displayStream);
        s->_displayStream = NULL;
    }
}

static bool k93mac_start_display_stream(K93MacSession *s) {
    k93mac_stop_display_stream(s);

    size_t frameBytes = (size_t)s->_width * (size_t)s->_height * 4u;
    if (!k93mac_ensure_buf(&s->_lastBgra, &s->_lastBgraCap, frameBytes,
                           (size_t)K93W_MAX_DIM * (size_t)K93W_MAX_DIM * 4u)) {
        return false;
    }
    s->_hasFirstFrame = 0;
    s->_stillTileSent = false;
    pthread_mutex_lock(&s->_stateMu);
    s->_inIdleMode = false;
    pthread_mutex_unlock(&s->_stateMu);
    s->_idlePBDirty = true;
    s->_streamStoppedSem = dispatch_semaphore_create(0);

    CGRect latestBounds = CGDisplayBounds(s->_displayId);
    pthread_mutex_lock(&s->_stateMu);
    s->_displayBounds = latestBounds;
    pthread_mutex_unlock(&s->_stateMu);

    CGColorSpaceRef srgb = CGColorSpaceCreateWithName(kCGColorSpaceSRGB);
    NSMutableDictionary *props = [NSMutableDictionary dictionaryWithCapacity:5];
    props[(__bridge NSString *)kCGDisplayStreamMinimumFrameTime] = @(1.0 / (double)(s->_fps ? s->_fps : 30u));
    props[(__bridge NSString *)kCGDisplayStreamShowCursor] = @YES;
    props[(__bridge NSString *)kCGDisplayStreamQueueDepth] = @(4);
    props[(__bridge NSString *)kCGDisplayStreamPreserveAspectRatio] = @(s->_cfg->preserve_aspect ? YES : NO);
    if (srgb != NULL) {
        props[(__bridge NSString *)kCGDisplayStreamColorSpace] = (__bridge id)srgb;
    }

    __weak K93MacSession *weakSess = s;
    CGDisplayStreamRef stream = CGDisplayStreamCreateWithDispatchQueue(
        s->_displayId,
        (size_t)s->_width,
        (size_t)s->_height,
        (int32_t)kCVPixelFormatType_32BGRA,
        (__bridge CFDictionaryRef)props,
        s->_captureQueue,
        ^(CGDisplayStreamFrameStatus status,
          uint64_t displayTime,
          IOSurfaceRef frameSurface,
          CGDisplayStreamUpdateRef updateRef) {
            (void)displayTime;
            @autoreleasepool {
                K93MacSession *sess = weakSess;
                if (!sess) {
                    return;
                }
                if (status == kCGDisplayStreamFrameStatusStopped) {
                    if (sess->_streamStoppedSem != nil) {
                        dispatch_semaphore_signal(sess->_streamStoppedSem);
                    }
                    return;
                }
                if (sess->_stopFlag || status != kCGDisplayStreamFrameStatusFrameComplete ||
                    frameSurface == NULL) {
                    return;
                }

                /* Signal motion immediately on _captureQueue so any in-progress still-4:4:4
                 * band sweep on _encodeQueue aborts between bands instead of finishing stale tiles. */
                if (sess->_hasFirstFrame && updateRef != NULL) {
                    size_t dirtyCount = 0u;
                    (void)CGDisplayStreamUpdateGetRects(updateRef,
                                                        kCGDisplayStreamUpdateDirtyRects,
                                                        &dirtyCount);
                    if (dirtyCount > 0u) {
                        __sync_add_and_fetch(&sess->_motionGen, 1);
                    }
                }

                /* Bounded 2-frame backpressure keeps capture queue fresh & latency low at 60 FPS */
                if (sess->_hasFirstFrame && __sync_fetch_and_add(&sess->_inflightEncode, 0) >= 2) {
                    __sync_add_and_fetch(&sess->_droppedBackpressure, 1);
                    return;
                }

                CFRetain(frameSurface);
                IOSurfaceIncrementUseCount(frameSurface);
                __sync_add_and_fetch(&sess->_inflightEncode, 1);

                dispatch_async(sess->_encodeQueue, ^{
                    @autoreleasepool {
                        if (sess->_stopFlag || sess->_vtSession == NULL) {
                            __sync_sub_and_fetch(&sess->_inflightEncode, 1);
                            IOSurfaceDecrementUseCount(frameSurface);
                            CFRelease(frameSurface);
                            return;
                        }

                        uint64_t nowUs = k93w_now_us();
                        size_t sw = IOSurfaceGetWidth(frameSurface);
                        size_t sh = IOSurfaceGetHeight(frameSurface);
                        size_t stride = IOSurfaceGetBytesPerRow(frameSurface);

                        if (sw != (size_t)sess->_width || sh != (size_t)sess->_height ||
                            stride < (size_t)sess->_width * 4u) {
                            /* Drop stale-resolution surface cleanly during MODE_CTRL reconfiguration. */
                            __sync_sub_and_fetch(&sess->_inflightEncode, 1);
                            IOSurfaceDecrementUseCount(frameSurface);
                            CFRelease(frameSurface);
                            return;
                        }

                        bool changed = false;
                        if (IOSurfaceLock(frameSurface, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                            const uint8_t *base = (const uint8_t *)IOSurfaceGetBaseAddress(frameSurface);
                            if (base != NULL) {
                                changed = k93w_bgra_diff_and_copy(
                                    sess->_lastBgra, base,
                                    sess->_width, sess->_height, stride,
                                    sess->_hasFirstFrame != 0);
                            }
                            IOSurfaceUnlock(frameSurface, kIOSurfaceLockReadOnly, NULL);
                        }

                        pthread_mutex_lock(&sess->_stateMu);
                        bool forceKF = sess->_forceKeyframe;
                        if (forceKF) sess->_forceKeyframe = false;
                        bool adaptiveIdle = sess->_adaptiveIdle;
                        uint8_t idleFps = (sess->_idleFps > 0u) ? sess->_idleFps : 3u;
                        pthread_mutex_unlock(&sess->_stateMu);

                        bool firstFrame = (sess->_hasFirstFrame == 0);
                        if (firstFrame) {
                            sess->_hasFirstFrame = 1;
                            changed = true;
                            forceKF = true;
                        }

                        if (changed) {
                            __sync_add_and_fetch(&sess->_motionGen, 1);
                            sess->_lastMotionUs = nowUs;
                            sess->_stillTileSent = false;
                            pthread_mutex_lock(&sess->_stateMu);
                            sess->_inIdleMode = false;
                            pthread_mutex_unlock(&sess->_stateMu);
                            sess->_idlePBDirty = true;
                        } else if (adaptiveIdle && !forceKF) {
                            /* Adaptive idle frame drop: cap static frames at idle_fps (default 3 FPS) */
                            uint64_t idleIntervalUs = 1000000ull / (uint64_t)idleFps;
                            if (nowUs >= sess->_lastEncodeUs &&
                                (nowUs - sess->_lastEncodeUs) < idleIntervalUs) {
                                __sync_sub_and_fetch(&sess->_inflightEncode, 1);
                                IOSurfaceDecrementUseCount(frameSurface);
                                CFRelease(frameSurface);
                                return;
                            }
                        }

                        pthread_mutex_lock(&sess->_stateMu);
                        bool inIdleNow = sess->_inIdleMode;
                        pthread_mutex_unlock(&sess->_stateMu);
                        bool tagIdle = (!changed && adaptiveIdle && inIdleNow);
                        CVPixelBufferRef pb = NULL;
                        CVReturn cr = CVPixelBufferCreateWithIOSurface(
                            kCFAllocatorDefault, frameSurface, NULL, &pb);
                        if (cr != kCVReturnSuccess || pb == NULL) {
                            __sync_sub_and_fetch(&sess->_inflightEncode, 1);
                            IOSurfaceDecrementUseCount(frameSurface);
                            CFRelease(frameSurface);
                            return;
                        }

                        /* Ownership of frameSurface (CFRetain + UseCount + _inflightEncode) transfers to VT callback */
                        k93mac_submit_encode_locked(sess, pb, frameSurface, nowUs, forceKF, tagIdle, true);
                        CVPixelBufferRelease(pb);
                    }
                });
            }
        });

    if (srgb != NULL) {
        CFRelease(srgb);
    }
    if (stream == NULL) {
        k93mac_logf(false, "ERROR",
                    "CGDisplayStreamCreateWithDispatchQueue returned NULL; verify Screen Recording permission");
        return false;
    }

    CGError startErr = CGDisplayStreamStart(stream);
    if (startErr != kCGErrorSuccess) {
        k93mac_logf(false, "ERROR",
                    "CGDisplayStreamStart failed (%d); verify Screen Recording permission",
                    (int)startErr);
        CFRelease(stream);
        return false;
    }

    s->_displayStream = stream;
    s->_displayStreamStarted = true;
    return true;
}

#pragma clang diagnostic pop

/* =========================================================================
 * Periodic 50 ms Timer (Still 4:4:4 after 250 ms + 3 FPS Idle Keepalive + Reconfig)
 * ========================================================================= */

static void k93mac_on_idle_timer(K93MacSession *s) {
    if (!s || s->_stopFlag) return;

    pthread_mutex_lock(&s->_stateMu);
    bool doReconfig = s->_reconfigPending;
    uint16_t newW = s->_pendingWidth;
    uint16_t newH = s->_pendingHeight;
    uint8_t newFps = s->_pendingFps;
    uint32_t newBr = s->_pendingBitrateKbps;
    if (doReconfig) s->_reconfigPending = false;

    bool stillEnabled = s->_stillEnabled;
    bool forceStill = s->_forceStillNow;
    if (forceStill) s->_forceStillNow = false;
    bool forceKF = s->_forceKeyframe;
    bool adaptiveIdle = s->_adaptiveIdle;
    uint8_t idleFps = (s->_idleFps > 0u) ? s->_idleFps : 3u;
    uint16_t stillDelayMs = (s->_stillDelayMs > 0u) ? s->_stillDelayMs : K93W_DEFAULT_STILL_DELAY_MS;
    pthread_mutex_unlock(&s->_stateMu);

    if (doReconfig) {
        if (s->_stopFlag) return;
        bool geomOrFpsChanged = (newW != s->_width || newH != s->_height || newFps != s->_fps);
        if (geomOrFpsChanged) {
            /* Stop old capture stream BEFORE recreating VT session so no mismatched frames slip in. */
            k93mac_stop_display_stream(s);
        }
        if (s->_stopFlag) return;
        pthread_mutex_lock(&s->_stateMu);
        s->_width = newW;
        s->_height = newH;
        s->_fps = newFps;
        s->_bitrateKbps = newBr;
        pthread_mutex_unlock(&s->_stateMu);

        if (k93mac_create_vt_session(s)) {
            if (geomOrFpsChanged && !s->_stopFlag) {
                (void)k93mac_start_display_stream(s);
            }
            pthread_mutex_lock(&s->_stateMu);
            s->_forceKeyframe = true;
            pthread_mutex_unlock(&s->_stateMu);
        }
        return;
    }

    if (!s->_hasFirstFrame) return;
    uint64_t nowUs = k93w_now_us();

    /* Answer KEYFRAME_REQ promptly even when CGDisplayStream is quiet on a static desktop */
    if (forceKF && (nowUs < s->_lastEncodeUs || (nowUs - s->_lastEncodeUs) >= 15000ull)) {
        pthread_mutex_lock(&s->_stateMu);
        s->_forceKeyframe = false;
        bool inIdleNow = s->_inIdleMode;
        pthread_mutex_unlock(&s->_stateMu);
        k93mac_encode_from_cached_bgra(s, nowUs, true, inIdleNow && stillEnabled);
        return;
    }

    uint64_t idleElapsedUs = (nowUs >= s->_lastMotionUs) ? (nowUs - s->_lastMotionUs) : 0ull;
    uint64_t stillThresholdUs = (uint64_t)stillDelayMs * 1000ull;

    /* 250 ms after motion stops (or on FORCE_NOW): emit lossless Zlib STILL_444_TILE bands */
    if (stillEnabled && (forceStill || (!s->_stillTileSent && idleElapsedUs >= stillThresholdUs))) {
        if (k93mac_send_still_444(s, nowUs)) {
            s->_stillTileSent = true;
            pthread_mutex_lock(&s->_stateMu);
            s->_inIdleMode = true;
            pthread_mutex_unlock(&s->_stateMu);
        }
    }

    /* Adaptive 3 FPS H.264 keepalive while display is static */
    if (adaptiveIdle && idleElapsedUs >= stillThresholdUs) {
        uint64_t idleIntervalUs = 1000000ull / (uint64_t)idleFps;
        if (nowUs >= s->_lastEncodeUs && (nowUs - s->_lastEncodeUs) >= idleIntervalUs) {
            pthread_mutex_lock(&s->_stateMu);
            s->_inIdleMode = true;
            pthread_mutex_unlock(&s->_stateMu);
            k93mac_encode_from_cached_bgra(s, nowUs, false, true);
        }
    }
}

/* =========================================================================
 * Real macOS CGEvent Mouse, Scroll & Keyboard Injection
 * ========================================================================= */

static CGEventFlags k93mac_cg_flags_from_mods(uint8_t mods, bool extraShift) {
    CGEventFlags flags = 0;
    if ((mods & K93W_MOD_SHIFT) != 0u || extraShift) flags |= kCGEventFlagMaskShift;
    if ((mods & K93W_MOD_CTRL) != 0u)                flags |= kCGEventFlagMaskControl;
    if ((mods & K93W_MOD_ALT) != 0u)                 flags |= kCGEventFlagMaskAlternate;
    if ((mods & K93W_MOD_SUPER) != 0u)               flags |= kCGEventFlagMaskCommand;
    if ((mods & K93W_MOD_CAPS) != 0u)                flags |= kCGEventFlagMaskAlphaShift;
    return flags;
}

static void k93mac_post_key_tap(CGEventSourceRef src, uint16_t keyCode, CGEventFlags flags) {
    CGEventRef down = CGEventCreateKeyboardEvent(src, (CGKeyCode)keyCode, true);
    if (down != NULL) {
        if (flags != 0) CGEventSetFlags(down, flags);
        CGEventPost(kCGHIDEventTap, down);
        CFRelease(down);
    }
    CGEventRef up = CGEventCreateKeyboardEvent(src, (CGKeyCode)keyCode, false);
    if (up != NULL) {
        if (flags != 0) CGEventSetFlags(up, flags);
        CGEventPost(kCGHIDEventTap, up);
        CFRelease(up);
    }
}

static uint32_t k93mac_inject_input(K93MacSession *s, const K93WInputEvent *ev) {
    if (!s || !ev || s->_cfg->no_input) {
        return 2u; /* Synthetic/noop */
    }

    pthread_mutex_lock(&s->_stateMu);
    CGRect bounds = s->_displayBounds;
    uint16_t sw = s->_width;
    uint16_t sh = s->_height;
    pthread_mutex_unlock(&s->_stateMu);

    CGEventSourceRef src = s->_eventSource;

    switch (ev->kind) {
        case K93W_INPUT_MOUSE_ABS: {
            double mx = 0.0, my = 0.0;
            k93w_map_stream_to_display((double)ev->x_or_dx, (double)ev->y_or_dy,
                                       sw, sh,
                                       (double)bounds.origin.x, (double)bounds.origin.y,
                                       (double)bounds.size.width, (double)bounds.size.height,
                                       s->_cfg->preserve_aspect, &mx, &my);
            CGPoint pt = CGPointMake((CGFloat)mx, (CGFloat)my);
            s->_lastMousePt = pt;

            uint8_t activeBtns = (uint8_t)(ev->buttons | s->_heldButtons);
            CGEventType et = kCGEventMouseMoved;
            CGMouseButton btn = kCGMouseButtonLeft;
            if ((activeBtns & K93W_BTN_LEFT) != 0u) {
                et = kCGEventLeftMouseDragged;
                btn = kCGMouseButtonLeft;
            } else if ((activeBtns & K93W_BTN_RIGHT) != 0u) {
                et = kCGEventRightMouseDragged;
                btn = kCGMouseButtonRight;
            } else if ((activeBtns & K93W_BTN_MIDDLE) != 0u) {
                et = kCGEventOtherMouseDragged;
                btn = kCGMouseButtonCenter;
            }

            CGEventRef mev = CGEventCreateMouseEvent(src, et, pt, btn);
            if (!mev) return 2u;
            if (ev->modifiers != 0u) {
                CGEventSetFlags(mev, k93mac_cg_flags_from_mods(ev->modifiers, false));
            }
            CGEventPost(kCGHIDEventTap, mev);
            CFRelease(mev);
            return 1u;
        }

        case K93W_INPUT_MOUSE_REL: {
            CGPoint cur = s->_lastMousePt;
            CGEventRef probe = CGEventCreate(NULL);
            if (probe != NULL) {
                cur = CGEventGetLocation(probe);
                CFRelease(probe);
            }
            double scaleX = (sw > 0u) ? ((double)bounds.size.width / (double)sw) : 1.0;
            double scaleY = (sh > 0u) ? ((double)bounds.size.height / (double)sh) : 1.0;
            double nx = (double)cur.x + (double)ev->x_or_dx * scaleX;
            double ny = (double)cur.y + (double)ev->y_or_dy * scaleY;
            double minX = (double)bounds.origin.x;
            double minY = (double)bounds.origin.y;
            double maxX = minX + (double)bounds.size.width - 1.0;
            double maxY = minY + (double)bounds.size.height - 1.0;
            if (nx < minX) nx = minX;
            if (nx > maxX) nx = maxX;
            if (ny < minY) ny = minY;
            if (ny > maxY) ny = maxY;
            CGPoint pt = CGPointMake((CGFloat)nx, (CGFloat)ny);
            s->_lastMousePt = pt;

            uint8_t activeBtns = (uint8_t)(ev->buttons | s->_heldButtons);
            CGEventType et = kCGEventMouseMoved;
            CGMouseButton btn = kCGMouseButtonLeft;
            if ((activeBtns & K93W_BTN_LEFT) != 0u) {
                et = kCGEventLeftMouseDragged;
                btn = kCGMouseButtonLeft;
            } else if ((activeBtns & K93W_BTN_RIGHT) != 0u) {
                et = kCGEventRightMouseDragged;
                btn = kCGMouseButtonRight;
            } else if ((activeBtns & K93W_BTN_MIDDLE) != 0u) {
                et = kCGEventOtherMouseDragged;
                btn = kCGMouseButtonCenter;
            }

            CGEventRef mev = CGEventCreateMouseEvent(src, et, pt, btn);
            if (!mev) return 2u;
            CGEventSetIntegerValueField(mev, kCGMouseEventDeltaX, (int64_t)ev->x_or_dx);
            CGEventSetIntegerValueField(mev, kCGMouseEventDeltaY, (int64_t)ev->y_or_dy);
            CGEventPost(kCGHIDEventTap, mev);
            CFRelease(mev);
            return 1u;
        }

        case K93W_INPUT_MOUSE_BUTTON: {
            uint8_t btnMask = (ev->code != 0u) ? (uint8_t)(ev->code & 0xFFu) : ev->buttons;
            bool isDown = (ev->action == K93W_ACTION_DOWN);

            if (ev->x_or_dx != 0 || ev->y_or_dy != 0) {
                double mx = 0.0, my = 0.0;
                k93w_map_stream_to_display((double)ev->x_or_dx, (double)ev->y_or_dy,
                                           sw, sh,
                                           (double)bounds.origin.x, (double)bounds.origin.y,
                                           (double)bounds.size.width, (double)bounds.size.height,
                                           s->_cfg->preserve_aspect, &mx, &my);
                s->_lastMousePt = CGPointMake((CGFloat)mx, (CGFloat)my);
            }

            if (isDown) {
                s->_heldButtons |= btnMask;
            } else {
                s->_heldButtons = (uint8_t)(s->_heldButtons & (uint8_t)(~btnMask));
            }

            CGEventType et = kCGEventNull;
            CGMouseButton cgBtn = kCGMouseButtonLeft;
            int64_t otherBtnNum = -1;

            if ((btnMask & K93W_BTN_LEFT) != 0u) {
                et = isDown ? kCGEventLeftMouseDown : kCGEventLeftMouseUp;
                cgBtn = kCGMouseButtonLeft;
            } else if ((btnMask & K93W_BTN_RIGHT) != 0u) {
                et = isDown ? kCGEventRightMouseDown : kCGEventRightMouseUp;
                cgBtn = kCGMouseButtonRight;
            } else if ((btnMask & K93W_BTN_MIDDLE) != 0u) {
                et = isDown ? kCGEventOtherMouseDown : kCGEventOtherMouseUp;
                cgBtn = kCGMouseButtonCenter;
            } else if ((btnMask & K93W_BTN_BACK) != 0u) {
                et = isDown ? kCGEventOtherMouseDown : kCGEventOtherMouseUp;
                cgBtn = (CGMouseButton)3;
                otherBtnNum = 3;
            } else if ((btnMask & K93W_BTN_FORWARD) != 0u) {
                et = isDown ? kCGEventOtherMouseDown : kCGEventOtherMouseUp;
                cgBtn = (CGMouseButton)4;
                otherBtnNum = 4;
            } else {
                return 2u;
            }

            uint64_t nowUs = k93w_now_us();
            if (isDown) {
                double dx = (double)s->_lastMousePt.x - (double)s->_lastClickPt.x;
                double dy = (double)s->_lastMousePt.y - (double)s->_lastClickPt.y;
                if (s->_lastClickBtn == btnMask &&
                    nowUs >= s->_lastClickUs && (nowUs - s->_lastClickUs) <= 500000ull &&
                    (dx * dx + dy * dy) <= 36.0) {
                    s->_clickCount = (s->_clickCount < 3) ? (s->_clickCount + 1) : 3;
                } else {
                    s->_clickCount = 1;
                }
                s->_lastClickUs  = nowUs;
                s->_lastClickPt  = s->_lastMousePt;
                s->_lastClickBtn = btnMask;
            }

            CGEventRef mev = CGEventCreateMouseEvent(src, et, s->_lastMousePt, cgBtn);
            if (!mev) return 2u;
            CGEventSetIntegerValueField(mev, kCGMouseEventClickState,
                                        s->_clickCount > 0 ? s->_clickCount : 1);
            if (otherBtnNum >= 0) {
                CGEventSetIntegerValueField(mev, kCGMouseEventButtonNumber, otherBtnNum);
            }
            if (ev->modifiers != 0u) {
                CGEventSetFlags(mev, k93mac_cg_flags_from_mods(ev->modifiers, false));
            }
            CGEventPost(kCGHIDEventTap, mev);
            CFRelease(mev);
            return 1u;
        }

        case K93W_INPUT_SCROLL: {
            CGEventRef sev = CGEventCreateScrollWheelEvent(
                src, kCGScrollEventUnitLine, 2u, (int32_t)ev->y_or_dy, (int32_t)ev->x_or_dx);
            if (!sev) return 2u;
            if (ev->modifiers != 0u) {
                CGEventSetFlags(sev, k93mac_cg_flags_from_mods(ev->modifiers, false));
            }
            CGEventPost(kCGHIDEventTap, sev);
            CFRelease(sev);
            return 1u;
        }

        case K93W_INPUT_KEY: {
            bool isDown = (ev->action == K93W_ACTION_DOWN || ev->action == K93W_ACTION_REPEAT);
            uint16_t vkCode = k93w_i16_to_u16(ev->y_or_dy);
            uint16_t keyCode = 0u;
            bool needShift = false;

            if (k93w_map_key_to_macos(ev->code, vkCode, &keyCode, &needShift)) {
                CGEventRef kev = CGEventCreateKeyboardEvent(src, (CGKeyCode)keyCode, isDown);
                if (!kev) return 2u;
                CGEventFlags flags = k93mac_cg_flags_from_mods(ev->modifiers, needShift);
                if (flags != 0) {
                    CGEventSetFlags(kev, flags);
                }
                if (ev->action == K93W_ACTION_REPEAT) {
                    CGEventSetIntegerValueField(kev, kCGKeyboardEventAutorepeat, 1);
                }
                CGEventPost(kCGHIDEventTap, kev);
                CFRelease(kev);
                return 1u;
            }

            if (ev->code >= 0x80u && ev->code <= 0xFFFFu &&
                !(ev->code >= 0xD800u && ev->code <= 0xDFFFu)) {
                UniChar ch = (UniChar)ev->code;
                CGEventRef kev = CGEventCreateKeyboardEvent(src, 0, isDown);
                if (!kev) return 2u;
                CGEventKeyboardSetUnicodeString(kev, 1, &ch);
                CGEventFlags flags = k93mac_cg_flags_from_mods(ev->modifiers, false);
                if (flags != 0) CGEventSetFlags(kev, flags);
                CGEventPost(kCGHIDEventTap, kev);
                CFRelease(kev);
                return 1u;
            }
            return 2u;
        }

        case K93W_INPUT_UTF32: {
            uint32_t cp = ev->code;
            if (cp == 0u || cp > 0x10FFFFu || (cp >= 0xD800u && cp <= 0xDFFFu)) {
                return 2u;
            }
            CGEventFlags flags = k93mac_cg_flags_from_mods(ev->modifiers, false);
            if (cp == '\n' || cp == '\r') {
                k93mac_post_key_tap(src, 0x24u, flags); /* Return */
                return 1u;
            }
            if (cp == '\t') {
                k93mac_post_key_tap(src, 0x30u, flags); /* Tab */
                return 1u;
            }
            if (cp == 0x08u || cp == 0x7Fu) {
                k93mac_post_key_tap(src, 0x33u, flags); /* Backspace */
                return 1u;
            }
            if (cp < 0x20u) {
                return 2u;
            }

            UniChar chars[2];
            UniCharCount count = 0;
            if (cp <= 0xFFFFu) {
                chars[0] = (UniChar)cp;
                count = 1;
            } else {
                uint32_t v = cp - 0x10000u;
                chars[0] = (UniChar)(0xD800u + (v >> 10));
                chars[1] = (UniChar)(0xDC00u + (v & 0x3FFu));
                count = 2;
            }

            CGEventRef down = CGEventCreateKeyboardEvent(src, 0, true);
            if (down != NULL) {
                CGEventKeyboardSetUnicodeString(down, count, chars);
                if (flags != 0) CGEventSetFlags(down, flags);
                CGEventPost(kCGHIDEventTap, down);
                CFRelease(down);
            }
            CGEventRef up = CGEventCreateKeyboardEvent(src, 0, false);
            if (up != NULL) {
                CGEventKeyboardSetUnicodeString(up, count, chars);
                if (flags != 0) CGEventSetFlags(up, flags);
                CGEventPost(kCGHIDEventTap, up);
                CFRelease(up);
            }
            return 1u;
        }

        case K93W_INPUT_SPECIAL: {
            switch (ev->code) {
                case K93W_SPECIAL_ESC:
                    k93mac_post_key_tap(src, 0x35u, 0);
                    return 1u;
                case K93W_SPECIAL_WINKEY:
                    k93mac_post_key_tap(src, 0x37u, kCGEventFlagMaskCommand);
                    return 1u;
                case K93W_SPECIAL_ALTTAB:
                    k93mac_post_key_tap(src, 0x30u, kCGEventFlagMaskCommand);
                    return 1u;
                case K93W_SPECIAL_CTRL_C:
                    k93mac_post_key_tap(src, 0x08u, kCGEventFlagMaskCommand);
                    return 1u;
                case K93W_SPECIAL_CTRL_V:
                    k93mac_post_key_tap(src, 0x09u, kCGEventFlagMaskCommand);
                    return 1u;
                case K93W_SPECIAL_CAD:
                    k93mac_post_key_tap(src, 0x35u, kCGEventFlagMaskCommand | kCGEventFlagMaskAlternate);
                    return 1u;
                case K93W_SPECIAL_PRINTSCREEN:
                    k93mac_post_key_tap(src, 0x14u, kCGEventFlagMaskCommand | kCGEventFlagMaskShift);
                    return 1u;
                case K93W_SPECIAL_LOCK:
                    k93mac_post_key_tap(src, 0x0Cu, kCGEventFlagMaskControl | kCGEventFlagMaskCommand);
                    return 1u;
                default:
                    return 2u;
            }
        }

        default:
            return 2u;
    }
}

/* =========================================================================
 * Client Handshake & High-Priority Receive Loop
 * ========================================================================= */

static bool k93mac_send_welcome_error(K93MacSession *s,
                                      uint8_t status,
                                      const uint8_t clientNonce[K93W_NONCE_LEN]) {
    K93WWelcome w;
    memset(&w, 0, sizeof(w));
    w.status = status;
    k93mac_random_bytes(w.server_nonce, K93W_NONCE_LEN);

    uint8_t wire[K93W_WELCOME_PAYLOAD_SIZE];
    if (k93w_welcome_encode(&w, clientNonce, s->_cfg->token, s->_cfg->token_len, wire) != 0) {
        return false;
    }
    return k93mac_send_packet(s, K93W_MSG_WELCOME, K93W_HDR_FLAG_NONE, false, wire, sizeof(wire));
}

static bool k93mac_perform_handshake(K93MacSession *s) {
    uint8_t rawHdr[K93W_HEADER_SIZE];
    if (k93mac_transport_recv_exact(s, rawHdr, sizeof(rawHdr), 5000, false) != 0) {
        k93mac_set_disconnect_reason(s, "handshake_eof");
        return false;
    }

    K93WHeader hdr;
    int hrc = k93w_header_decode(rawHdr, &hdr);
    if (hrc != 0) {
        if (s->_tlsCtx == NULL && k93w_is_tls_client_hello(rawHdr, sizeof(rawHdr))) {
            k93mac_logf(s->_cfg->quiet, "WARN",
                        "client %s sent TLS ClientHello to plaintext K93Beam listener "
                        "(disable TLS in K93Desk host profile or launch k93beam-macos with --tls-cert/--tls-key)",
                        s->_peerStr);
            k93mac_set_disconnect_reason(s, "tls_mismatch");
            /* Send recognizable plaintext K93BM1 BYE so client Mbed TLS immediately sees invalid record 'K93BM' */
            uint8_t byeBuf[K93W_BYE_PAYLOAD_SIZE];
            k93w_wr_be32(byeBuf, K93W_BYE_REASON_TLS_MISMATCH);
            (void)k93mac_send_packet(s, K93W_MSG_BYE, K93W_HDR_FLAG_NONE, false, byeBuf, sizeof(byeBuf));
        } else {
            k93mac_logf(s->_cfg->quiet, "WARN",
                        "client %s invalid K93BM1 header (rc=%d, first_bytes=%02x%02x%02x%02x)",
                        s->_peerStr, hrc,
                        (unsigned)rawHdr[0], (unsigned)rawHdr[1],
                        (unsigned)rawHdr[2], (unsigned)rawHdr[3]);
            k93mac_set_disconnect_reason(s, "bad_header");
        }
        return false;
    }

    if (hdr.msg_type != K93W_MSG_HELLO ||
        hdr.payload_len != K93W_HELLO_PAYLOAD_SIZE ||
        (hdr.flags & K93W_HDR_FLAG_FRAGMENTED) != 0u) {
        k93mac_set_disconnect_reason(s, "unexpected_hello");
        return false;
    }

    uint8_t rawHello[K93W_HELLO_PAYLOAD_SIZE];
    if (k93mac_transport_recv_exact(s, rawHello, sizeof(rawHello), 5000, false) != 0) {
        k93mac_set_disconnect_reason(s, "hello_truncated");
        return false;
    }

    K93WHello hello;
    if (k93w_hello_decode_raw(rawHello, sizeof(rawHello), &hello) != 0) {
        k93mac_set_disconnect_reason(s, "hello_decode_failed");
        return false;
    }

    if (k93w_hello_verify(rawHello, sizeof(rawHello), s->_cfg->token, s->_cfg->token_len) != 0) {
        k93mac_logf(s->_cfg->quiet, "WARN",
                    "client %s rejected: HMAC auth failed (auth_mode=%s)",
                    s->_peerStr,
                    (s->_cfg->token_len > 0u) ? "HMAC-token" : "open-LAN");
        k93mac_set_disconnect_reason(s, "auth_failed");
        (void)k93mac_send_welcome_error(s, K93W_WELCOME_AUTH_FAILED, hello.client_nonce);
        return false;
    }

    if (hello.width < K93W_MIN_DIM || hello.width > K93W_MAX_DIM ||
        hello.height < K93W_MIN_DIM || hello.height > K93W_MAX_DIM ||
        hello.fps == 0u || hello.fps > 60u) {
        k93mac_set_disconnect_reason(s, "invalid_params");
        (void)k93mac_send_welcome_error(s, K93W_WELCOME_INVALID_PARAMS, hello.client_nonce);
        return false;
    }

    s->_width = s->_cfg->width_explicit
        ? s->_cfg->width
        : k93mac_clamp_even_dim(hello.width, s->_cfg->width);
    s->_height = s->_cfg->height_explicit
        ? s->_cfg->height
        : k93mac_clamp_even_dim(hello.height, s->_cfg->height);

    if (s->_cfg->fps_explicit) {
        s->_fps = s->_cfg->fps;
    } else {
        s->_fps = (hello.fps < s->_cfg->fps) ? hello.fps : s->_cfg->fps;
    }
    if (s->_fps == 0u) s->_fps = 30u;

    uint8_t reqIdle = (hello.idle_fps > 0u) ? hello.idle_fps : s->_cfg->idle_fps;
    if (reqIdle > s->_fps) reqIdle = s->_fps;
    if (reqIdle == 0u) reqIdle = 1u;
    s->_idleFps = reqIdle;

    uint32_t reqBr = s->_cfg->bitrate_explicit
        ? s->_cfg->bitrate_kbps
        : ((hello.bitrate_kbps >= K93W_MIN_BITRATE_KBPS && hello.bitrate_kbps <= K93W_MAX_BITRATE_KBPS)
               ? hello.bitrate_kbps
               : s->_cfg->bitrate_kbps);
    s->_bitrateKbps = reqBr;

    s->_stillDelayMs = (hello.still_delay_ms >= 50u && hello.still_delay_ms <= 5000u)
        ? hello.still_delay_ms
        : s->_cfg->still_delay_ms;

    s->_stillEnabled = s->_cfg->still_444 && ((hello.cap_flags & K93W_CAP_STILL_444) != 0u);
    s->_adaptiveIdle = ((hello.cap_flags & K93W_CAP_ADAPTIVE_IDLE) != 0u);
    s->_sendInputAck = ((hello.cap_flags & K93W_CAP_INPUT_ACK) != 0u);

    uint32_t sid = 0u;
    k93mac_random_bytes((uint8_t *)&sid, sizeof(sid));
    if (sid == 0u) sid = 1u;
    s->_sessionId = sid;

    uint16_t negCaps = K93W_CAP_H264_ANNEXB;
    if (s->_stillEnabled) negCaps |= K93W_CAP_STILL_444;
    if (s->_adaptiveIdle) negCaps |= K93W_CAP_ADAPTIVE_IDLE;
    if (s->_sendInputAck) negCaps |= K93W_CAP_INPUT_ACK;
    if (s->_tlsCtx != NULL) negCaps |= K93W_CAP_TLS;

    __block bool vtReady = false;
    dispatch_sync(s->_encodeQueue, ^{
        @autoreleasepool {
            vtReady = k93mac_create_vt_session(s);
        }
    });
    if (!vtReady) {
        k93mac_set_disconnect_reason(s, "vt_init_failed");
        (void)k93mac_send_welcome_error(s, K93W_WELCOME_BUSY, hello.client_nonce);
        return false;
    }

    K93WWelcome w;
    memset(&w, 0, sizeof(w));
    w.status          = K93W_WELCOME_OK;
    w.fps             = s->_fps;
    w.idle_fps        = s->_idleFps;
    w.width           = s->_width;
    w.height          = s->_height;
    w.cap_flags       = negCaps;
    w.still_delay_ms  = s->_stillDelayMs;
    w.bitrate_kbps    = s->_bitrateKbps;
    w.session_id      = s->_sessionId;
    w.udp_port        = 0u;
    w.max_tile_dim    = (s->_width > s->_height) ? s->_width : s->_height;
    k93mac_random_bytes(w.server_nonce, K93W_NONCE_LEN);
    w.server_features = (s->_usingHwEncoder ? K93W_SRV_FEAT_HW_ENCODER : 0u) |
                        (!s->_cfg->no_input ? K93W_SRV_FEAT_INPUT_ACTIVE : 0u);

    uint8_t welWire[K93W_WELCOME_PAYLOAD_SIZE];
    if (k93w_welcome_encode(&w, hello.client_nonce, s->_cfg->token, s->_cfg->token_len, welWire) != 0) {
        k93mac_set_disconnect_reason(s, "welcome_encode_failed");
        return false;
    }
    return k93mac_send_packet(s, K93W_MSG_WELCOME, K93W_HDR_FLAG_NONE, false,
                              welWire, sizeof(welWire));
}

static void *k93mac_rx_thread_main(void *arg) {
    (void)pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);
    K93MacSession *s = (__bridge K93MacSession *)arg;
    uint8_t rawHdr[K93W_HEADER_SIZE];
    uint8_t ctrlBuf[K93W_MAX_CTRL_PAYLOAD_SIZE];

    while (!s->_stopFlag && !g_stop_requested) {
        @autoreleasepool {
            int rrc = k93mac_transport_recv_exact(s, rawHdr, sizeof(rawHdr), 100, true);
            if (rrc == 1) {
                continue;
            }
            if (rrc < 0) {
                k93mac_set_disconnect_reason(s, "client_eof");
                break;
            }

            K93WHeader hdr;
            if (k93w_header_decode(rawHdr, &hdr) != 0 ||
                (hdr.flags & K93W_HDR_FLAG_FRAGMENTED) != 0u ||
                hdr.payload_len > K93W_MAX_CTRL_PAYLOAD_SIZE) {
                k93mac_set_disconnect_reason(s, "protocol_error");
                break;
            }

            if (hdr.payload_len > 0u) {
                if (k93mac_transport_recv_exact(s, ctrlBuf, (size_t)hdr.payload_len, 2000, false) != 0) {
                    k93mac_set_disconnect_reason(s, "client_eof");
                    break;
                }
            }

            switch (hdr.msg_type) {
                case K93W_MSG_PING: {
                    uint64_t tRx = k93w_now_us();
                    K93WPingPong pp;
                    if (k93w_ping_decode(ctrlBuf, hdr.payload_len, &pp) == 0) {
                        uint8_t pong[K93W_PING_PAYLOAD_SIZE];
                        k93w_ping_encode(pp.client_ts_us, tRx, pong);
                        (void)k93mac_send_packet_prio(s, K93W_MSG_PONG, K93W_HDR_FLAG_NONE,
                                                      false, true, pong, sizeof(pong));
                        uint64_t tDone = k93w_now_us();
                        uint64_t replyUs = (tDone >= tRx) ? (tDone - tRx) : 0ull;
                        s->_pingsRx++;
                        s->_pingReplyTotalUs += replyUs;
                        if (replyUs > s->_pingReplyMaxUs) {
                            s->_pingReplyMaxUs = replyUs;
                        }
                    }
                    break;
                }

                case K93W_MSG_INPUT: {
                    K93WInputEvent ev;
                    if (k93w_input_decode(ctrlBuf, hdr.payload_len, &ev) == 0) {
                        uint32_t hostFlags = k93mac_inject_input(s, &ev);
                        s->_inputsRx++;
                        if (s->_sendInputAck) {
                            uint8_t ack[K93W_INPUT_ACK_PAYLOAD_SIZE];
                            k93w_input_ack_encode(hdr.seq, ev.client_ts_ms, hostFlags, ack);
                            (void)k93mac_send_packet_prio(s, K93W_MSG_INPUT_ACK, K93W_HDR_FLAG_NONE,
                                                          false, true, ack, sizeof(ack));
                        }
                    }
                    break;
                }

                case K93W_MSG_KEYFRAME_REQ: {
                    K93WKeyframeReq kreq;
                    if (k93w_keyframe_req_decode(ctrlBuf, hdr.payload_len, &kreq) == 0) {
                        pthread_mutex_lock(&s->_stateMu);
                        s->_forceKeyframe = true;
                        pthread_mutex_unlock(&s->_stateMu);

                        /* Immediately serve IDR if display is static instead of waiting 50 ms on _idleTimer */
                        if (!s->_stopFlag) {
                            __weak K93MacSession *weakSess = s;
                            dispatch_async(s->_encodeQueue, ^{
                                @autoreleasepool {
                                    K93MacSession *strongSess = weakSess;
                                    if (!strongSess || strongSess->_stopFlag || !strongSess->_hasFirstFrame) {
                                        return;
                                    }
                                    uint64_t nowUs = k93w_now_us();
                                    if (nowUs < strongSess->_lastForcedKfUs ||
                                        (nowUs - strongSess->_lastForcedKfUs) >= 50000ull) {
                                        pthread_mutex_lock(&strongSess->_stateMu);
                                        bool pending = strongSess->_forceKeyframe;
                                        if (pending) strongSess->_forceKeyframe = false;
                                        bool stillOn = strongSess->_stillEnabled;
                                        bool inIdleNow = strongSess->_inIdleMode;
                                        pthread_mutex_unlock(&strongSess->_stateMu);
                                        if (pending) {
                                            k93mac_encode_from_cached_bgra(strongSess, nowUs, true,
                                                                           inIdleNow && stillOn);
                                        }
                                    }
                                }
                            });
                        }
                    }
                    break;
                }

                case K93W_MSG_MODE_CTRL: {
                    K93WModeCtrl mc;
                    if (k93w_mode_ctrl_decode(ctrlBuf, hdr.payload_len, &mc) == 0) {
                        pthread_mutex_lock(&s->_stateMu);
                        if (mc.still_444_mode == K93W_STILL_CTRL_OFF) {
                            s->_stillEnabled = false;
                            s->_inIdleMode = false;
                            s->_forceKeyframe = true;
                        } else if (mc.still_444_mode == K93W_STILL_CTRL_AUTO) {
                            s->_stillEnabled = s->_cfg->still_444;
                        } else if (mc.still_444_mode == K93W_STILL_CTRL_FORCE_NOW) {
                            s->_stillEnabled = true;
                            s->_forceStillNow = true;
                        }
                        if (mc.idle_fps >= 1u && mc.idle_fps <= 30u) {
                            s->_idleFps = mc.idle_fps;
                        }
                        if (mc.still_delay_ms >= 50u && mc.still_delay_ms <= 5000u) {
                            s->_stillDelayMs = mc.still_delay_ms;
                        }

                        uint16_t wantW = (mc.req_width >= K93W_MIN_DIM && mc.req_width <= K93W_MAX_DIM)
                            ? k93mac_clamp_even_dim(mc.req_width, s->_width) : s->_width;
                        uint16_t wantH = (mc.req_height >= K93W_MIN_DIM && mc.req_height <= K93W_MAX_DIM)
                            ? k93mac_clamp_even_dim(mc.req_height, s->_height) : s->_height;
                        uint8_t wantFps = (mc.target_fps >= 1u && mc.target_fps <= 60u)
                            ? mc.target_fps : s->_fps;
                        uint32_t wantBr = (mc.bitrate_kbps >= K93W_MIN_BITRATE_KBPS &&
                                           mc.bitrate_kbps <= K93W_MAX_BITRATE_KBPS)
                            ? mc.bitrate_kbps : s->_bitrateKbps;

                        if (wantW != s->_width || wantH != s->_height ||
                            wantFps != s->_fps || wantBr != s->_bitrateKbps) {
                            s->_pendingWidth       = wantW;
                            s->_pendingHeight      = wantH;
                            s->_pendingFps         = wantFps;
                            s->_pendingBitrateKbps = wantBr;
                            s->_reconfigPending    = true;
                        }
                        pthread_mutex_unlock(&s->_stateMu);
                    }
                    break;
                }

                case K93W_MSG_BYE:
                    k93mac_set_disconnect_reason(s, "client_bye");
                    s->_stopFlag = 1;
                    return NULL;

                default:
                    break;
            }
        }
    }

    s->_stopFlag = 1;
    return NULL;
}

/* =========================================================================
 * K93MacSession Implementation (Deterministic Zero-Leak Teardown)
 * ========================================================================= */

@implementation K93MacSession

- (instancetype)initWithClientFd:(int)clientFd
                         peerStr:(const char *)peerStr
                          config:(const K93MacConfig *)cfg
                     tlsIdentity:(const K93MacTLSIdentity *)tlsIdentity {
    self = [super init];
    if (!self) {
        return nil;
    }

    _cfg            = cfg;
    _tlsIdentity    = tlsIdentity;
    _clientFd       = clientFd;
    _sessionStartUs = k93w_now_us();
    snprintf(_peerStr, sizeof(_peerStr), "%s", peerStr ? peerStr : "unknown");
    _displayId      = k93mac_resolve_display(cfg);
    _displayBounds  = CGDisplayBounds(_displayId);
    _lastMousePt    = CGPointMake(CGRectGetMidX(_displayBounds), CGRectGetMidY(_displayBounds));

    pthread_mutex_init(&_tlsMu, NULL);
    pthread_mutex_init(&_txMu, NULL);
    pthread_mutex_init(&_stateMu, NULL);
    pthread_mutex_init(&_encodeOutMu, NULL);

    dispatch_queue_attr_t capAttr = dispatch_queue_attr_make_with_qos_class(
        DISPATCH_QUEUE_SERIAL, QOS_CLASS_USER_INTERACTIVE, 0);
    _captureQueue     = dispatch_queue_create("org.olekkut.k93beam.macos.capture", capAttr);
    _encodeQueue      = dispatch_queue_create("org.olekkut.k93beam.macos.encode", capAttr);
    _streamStoppedSem = dispatch_semaphore_create(0);
    if (!cfg->no_input) {
        _eventSource = CGEventSourceCreate(kCGEventSourceStateHIDSystemState);
    }
    return self;
}

- (void)runSession {
    /* Low-latency TCP_NODELAY + SO_NOSIGPIPE + bounded 128 KiB SO_SNDBUF (prevents Wi-Fi bufferbloat) */
    k93w_tune_client_socket(_clientFd, 131072, 5);

    k93mac_logf(_cfg->quiet, "INFO", "client %s connected (transport=%s)",
                _peerStr, (_tlsIdentity != NULL) ? "TLS" : "plaintext");

    bool rxStarted = false;
    pthread_t rxThread;

    if (_tlsIdentity != NULL) {
        if (!k93mac_tls_accept_session(self)) {
            goto cleanup;
        }
    }

    if (!k93mac_perform_handshake(self)) {
        goto cleanup;
    }

    k93mac_logf(_cfg->quiet, "INFO",
                "client %s authenticated (sid=0x%08x %ux%u@%uFPS idle=%uFPS %u kbps still444=%s tls=%s auth=%s hw=%s)",
                _peerStr,
                (unsigned)_sessionId,
                (unsigned)_width,
                (unsigned)_height,
                (unsigned)_fps,
                (unsigned)_idleFps,
                (unsigned)_bitrateKbps,
                _stillEnabled ? "on" : "off",
                (_tlsCtx != NULL) ? "on" : "off",
                (_cfg->token_len > 0u) ? "hmac" : "open-lan",
                _usingHwEncoder ? "YES" : "sw");

    /* Spawn RX/PONG thread IMMEDIATELY after WELCOME (BEFORE CGDisplayStreamStart)
     * so client's initial PING gets answered in < 2 ms instead of waiting for capture init! */
    if (pthread_create(&rxThread, NULL, k93mac_rx_thread_main, (__bridge void *)self) == 0) {
        rxStarted = true;
    } else {
        k93mac_set_disconnect_reason(self, "rx_thread_failed");
        _stopFlag = 1;
        goto cleanup;
    }

    {
        __block bool streamOK = false;
        dispatch_sync(_encodeQueue, ^{
            @autoreleasepool {
                streamOK = k93mac_start_display_stream(self);
            }
        });
        if (!streamOK) {
            k93mac_set_disconnect_reason(self, "display_stream_failed");
            goto cleanup;
        }
    }

    /* 50 ms periodic timer for 250 ms still-4:4:4 refinement + 3 FPS idle keepalive */
    _idleTimer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, _encodeQueue);
    if (_idleTimer != nil) {
        dispatch_source_set_timer(_idleTimer,
                                  dispatch_time(DISPATCH_TIME_NOW, (int64_t)(50 * NSEC_PER_MSEC)),
                                  (uint64_t)(50 * NSEC_PER_MSEC),
                                  (uint64_t)(10 * NSEC_PER_MSEC));
        __weak K93MacSession *weakSelf = self;
        dispatch_source_set_event_handler(_idleTimer, ^{
            @autoreleasepool {
                K93MacSession *strongSelf = weakSelf;
                if (strongSelf) {
                    k93mac_on_idle_timer(strongSelf);
                }
            }
        });
        dispatch_resume(_idleTimer);
    }

    while (!_stopFlag && !g_stop_requested) {
        usleep(50000);
    }
    if (g_stop_requested) {
        k93mac_set_disconnect_reason(self, "signal_stop");
    }

cleanup:
    _stopFlag = 1;

    /* 1. Cancel idle timer first */
    if (_idleTimer != nil) {
        dispatch_source_cancel(_idleTimer);
        _idleTimer = nil;
    }

    /* 2. Stop CGDisplayStream ON _encodeQueue (serialized with k93mac_on_idle_timer reconfig)
     *    so _displayStream/_displayStreamStarted/_streamStoppedSem are never raced,
     *    then drain any capture blocks queued before stop and invalidate VTCompressionSession. */
    if (_encodeQueue != nil) {
        dispatch_sync(_encodeQueue, ^{
            @autoreleasepool {
                k93mac_stop_display_stream(self);
            }
        });
        dispatch_sync(_encodeQueue, ^{
            @autoreleasepool {
                k93mac_destroy_vt_session(self);
            }
        });
    } else {
        k93mac_stop_display_stream(self);
    }

    /* 3. Send graceful BYE (best-effort) & join rx_thread before closing TLS/socket */
    if (!_txClosed && _clientFd >= 0 && _sessionId != 0u) {
        uint8_t byeBuf[K93W_BYE_PAYLOAD_SIZE];
        k93w_wr_be32(byeBuf, g_stop_requested ? K93W_BYE_REASON_SERVER_STOP : K93W_BYE_REASON_NORMAL);
        (void)k93mac_send_packet(self, K93W_MSG_BYE, K93W_HDR_FLAG_NONE, false, byeBuf, sizeof(byeBuf));
    }
    if (_clientFd >= 0) {
        (void)shutdown(_clientFd, SHUT_RDWR);
    }
    if (rxStarted) {
        (void)pthread_join(rxThread, NULL);
    }
    /* 4. Final _encodeQueue barrier after rxThread join so any late KEYFRAME_REQ block finishes */
    if (_encodeQueue != nil) {
        dispatch_sync(_encodeQueue, ^{});
    }
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    if (_tlsCtx != NULL) {
        pthread_mutex_lock(&_tlsMu);
        (void)SSLClose(_tlsCtx);
        CFRelease(_tlsCtx);
        _tlsCtx = NULL;
        pthread_mutex_unlock(&_tlsMu);
    }
#pragma clang diagnostic pop
    if (_clientFd >= 0) {
        close(_clientFd);
        _clientFd = -1;
    }

    uint64_t endUs = k93w_now_us();
    double durSec = (endUs > _sessionStartUs) ? ((double)(endUs - _sessionStartUs) / 1000000.0) : 0.001;
    if (durSec < 0.001) durSec = 0.001;
    double avgFps = (double)_framesSent / durSec;
    double avgMbps = ((double)_bytesTx * 8.0) / (durSec * 1000000.0);
    double pingAvgUs = (_pingsRx > 0u) ? ((double)_pingReplyTotalUs / (double)_pingsRx) : 0.0;
    const char *reasonStr = _disconnectReason[0] ? _disconnectReason : "closed";

    k93mac_logf(_cfg->quiet, "INFO",
                "client %s disconnected (reason=%s dur=%.2fs video=%llu fps=%.1f idr=%llu still444=%llu "
                "drop_bp=%llu inputs=%llu pongs=%llu pong_turnaround_us=%.0f/%.0f tx=%.2fMbps)",
                _peerStr,
                reasonStr,
                durSec,
                (unsigned long long)_framesSent,
                avgFps,
                (unsigned long long)_idrSent,
                (unsigned long long)_tilesSent,
                (unsigned long long)_droppedBackpressure,
                (unsigned long long)_inputsRx,
                (unsigned long long)_pingsRx,
                pingAvgUs,
                (double)_pingReplyMaxUs,
                avgMbps);
}

- (void)dealloc {
    k93mac_stop_display_stream(self);
    k93mac_destroy_vt_session(self);
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    if (_tlsCtx != NULL) {
        CFRelease(_tlsCtx);
        _tlsCtx = NULL;
    }
#pragma clang diagnostic pop
    if (_clientFd >= 0) {
        close(_clientFd);
        _clientFd = -1;
    }
    if (_eventSource != NULL) {
        CFRelease(_eventSource);
        _eventSource = NULL;
    }
    free(_lastBgra);
    free(_zlibBuf);
    free(_annexBBuf);
    free(_avccScratch);

    pthread_mutex_destroy(&_encodeOutMu);
    pthread_mutex_destroy(&_stateMu);
    pthread_mutex_destroy(&_txMu);
    pthread_mutex_destroy(&_tlsMu);
}

@end

/* =========================================================================
 * Listening Socket Helper (IPv4 / IPv6)
 * ========================================================================= */

static int k93mac_open_listen_socket(const char *bindAddr, uint16_t port) {
    char portStr[16];
    snprintf(portStr, sizeof(portStr), "%u", (unsigned)port);

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family   = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags    = AI_PASSIVE;

    const char *node = (bindAddr && bindAddr[0] != '\0' && strcmp(bindAddr, "0.0.0.0") != 0)
        ? bindAddr : NULL;
    if (bindAddr && strcmp(bindAddr, "0.0.0.0") == 0) {
        hints.ai_family = AF_INET;
    }

    struct addrinfo *res = NULL;
    int grc = getaddrinfo(node, portStr, &hints, &res);
    if (grc != 0 || !res) {
        k93mac_logf(false, "ERROR", "getaddrinfo(%s:%u): %s",
                    bindAddr ? bindAddr : "*", (unsigned)port, gai_strerror(grc));
        return -1;
    }

    int lfd = -1;
    for (struct addrinfo *ai = res; ai != NULL; ai = ai->ai_next) {
        int fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;
        int yes = 1;
        (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, (socklen_t)sizeof(yes));
        if (bind(fd, ai->ai_addr, ai->ai_addrlen) == 0 && listen(fd, 4) == 0) {
            lfd = fd;
            break;
        }
        close(fd);
    }
    freeaddrinfo(res);
    if (lfd < 0) {
        k93mac_logf(false, "ERROR", "unable to bind %s:%u: %s",
                    bindAddr ? bindAddr : "0.0.0.0", (unsigned)port, strerror(errno));
    }
    return lfd;
}

/* =========================================================================
 * CLI Usage & Argument Parser
 * ========================================================================= */

static void k93mac_print_usage(const char *prog) {
    printf(
        "k93beam-macos (K93Desk v%s) - Native macOS Hardware K93Beam (K93BM1) Host\n"
        "Zero third-party dependencies: CGDisplayStream + VideoToolbox H.264 + Zlib 4:4:4 + CGEvent + Bonjour\n\n"
        "Usage: %s [options]\n\n"
        "Options:\n"
        "  --bind ADDR            Listen address (default: 0.0.0.0)\n"
        "  --port PORT            TCP listen port (default: 49300)\n"
        "  --width N              Stream width 64..2048 (default: 1024)\n"
        "  --height N             Stream height 64..2048 (default: 768)\n"
        "  --fps N                Target active FPS 1..60 (default: 60)\n"
        "  --idle-fps N           Adaptive idle floor FPS 1..30 (default: 3)\n"
        "  --bitrate KBPS         H.264 bitrate in kbps 500..25000 (default: 8000)\n"
        "  --display INDEX|ID     Display index or CGDirectDisplayID (default: main display)\n"
        "  --list-displays        List active macOS displays and exit\n"
        "  --token SECRET         HMAC-SHA256 shared secret (or K93BEAM_TOKEN env; default: open LAN)\n"
        "  --tls-cert PATH        Optional PEM certificate file to enable TLS 1.2+ listener\n"
        "  --tls-key PATH         Optional PEM private key file (requires --tls-cert)\n"
        "  --name LABEL           Bonjour service display name (default: local hostname)\n"
        "  --no-bonjour           Disable Bonjour %s LAN advertisement\n"
        "  --log-file PATH        Append timestamped structured diagnostics to file (mode 0600)\n"
        "  --still-444 [0|1]      Enable/disable lossless Zlib 4:4:4 still tiles (default: 1)\n"
        "  --no-still-444         Disable lossless Zlib 4:4:4 still tiles\n"
        "  --still-delay-ms MS    Static delay before 4:4:4 tile in ms (default: 250)\n"
        "  --stretch              Stretch display to fill width x height instead of aspect-fit\n"
        "  --no-input             View-only mode (disables CGEvent mouse/keyboard injection)\n"
        "  --one-shot             Serve one client session and exit cleanly\n"
        "  --quiet                Suppress routine console logs\n"
        "  --self-check           Run K93BM1 wire/HMAC/AVCC->Annex-B/Zlib self-check and exit\n"
        "  -h, --help             Show this help message\n",
        K93W_HOST_VERSION,
        prog ? prog : "k93beam-macos",
        K93W_BONJOUR_SERVICE_TYPE);
}

static bool k93mac_parse_u32(const char *s, uint32_t *out) {
    if (!s || s[0] == '\0') return false;
    char *end = NULL;
    unsigned long v = strtoul(s, &end, 10);
    if (!end || *end != '\0' || v > 0xFFFFFFFFul) return false;
    *out = (uint32_t)v;
    return true;
}

static int k93mac_parse_args(int argc, char **argv, K93MacConfig *cfg) {
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0) {
            k93mac_print_usage(argv[0]);
            return 1;
        } else if (strcmp(a, "--self-check") == 0) {
            cfg->self_check = true;
        } else if (strcmp(a, "--list-displays") == 0) {
            cfg->list_displays = true;
        } else if (strcmp(a, "--no-still-444") == 0) {
            cfg->still_444 = false;
        } else if (strcmp(a, "--still-444") == 0) {
            cfg->still_444 = true;
            if (i + 1 < argc && (strcmp(argv[i + 1], "0") == 0 || strcmp(argv[i + 1], "1") == 0 ||
                                 strcmp(argv[i + 1], "false") == 0 || strcmp(argv[i + 1], "true") == 0)) {
                const char *v = argv[++i];
                cfg->still_444 = (strcmp(v, "1") == 0 || strcmp(v, "true") == 0);
            }
        } else if (strncmp(a, "--still-444=", 12) == 0) {
            const char *v = a + 12;
            cfg->still_444 = (strcmp(v, "1") == 0 || strcmp(v, "true") == 0 || strcmp(v, "on") == 0);
        } else if (strcmp(a, "--stretch") == 0) {
            cfg->preserve_aspect = false;
        } else if (strcmp(a, "--no-input") == 0) {
            cfg->no_input = true;
        } else if (strcmp(a, "--no-bonjour") == 0) {
            cfg->bonjour_enabled = false;
        } else if (strcmp(a, "--one-shot") == 0) {
            cfg->one_shot = true;
        } else if (strcmp(a, "--quiet") == 0) {
            cfg->quiet = true;
        } else if (strcmp(a, "--bind") == 0 && i + 1 < argc) {
            snprintf(cfg->bind_addr, sizeof(cfg->bind_addr), "%s", argv[++i]);
        } else if (strcmp(a, "--name") == 0 && i + 1 < argc) {
            snprintf(cfg->display_name, sizeof(cfg->display_name), "%s", argv[++i]);
        } else if (strcmp(a, "--log-file") == 0 && i + 1 < argc) {
            snprintf(cfg->log_file, sizeof(cfg->log_file), "%s", argv[++i]);
        } else if (strcmp(a, "--tls-cert") == 0 && i + 1 < argc) {
            snprintf(cfg->tls_cert_path, sizeof(cfg->tls_cert_path), "%s", argv[++i]);
        } else if (strcmp(a, "--tls-key") == 0 && i + 1 < argc) {
            snprintf(cfg->tls_key_path, sizeof(cfg->tls_key_path), "%s", argv[++i]);
        } else if (strcmp(a, "--port") == 0 && i + 1 < argc) {
            uint32_t v = 0u;
            if (!k93mac_parse_u32(argv[++i], &v) || v == 0u || v > 65535u) {
                fprintf(stderr, "[k93beam-macos] ERROR: invalid --port\n");
                return -1;
            }
            cfg->port = (uint16_t)v;
        } else if (strcmp(a, "--width") == 0 && i + 1 < argc) {
            uint32_t v = 0u;
            if (!k93mac_parse_u32(argv[++i], &v) || v < K93W_MIN_DIM || v > K93W_MAX_DIM) {
                fprintf(stderr, "[k93beam-macos] ERROR: --width must be %u..%u\n",
                        K93W_MIN_DIM, K93W_MAX_DIM);
                return -1;
            }
            cfg->width = k93mac_clamp_even_dim(v, K93W_DEFAULT_WIDTH);
            cfg->width_explicit = true;
        } else if (strcmp(a, "--height") == 0 && i + 1 < argc) {
            uint32_t v = 0u;
            if (!k93mac_parse_u32(argv[++i], &v) || v < K93W_MIN_DIM || v > K93W_MAX_DIM) {
                fprintf(stderr, "[k93beam-macos] ERROR: --height must be %u..%u\n",
                        K93W_MIN_DIM, K93W_MAX_DIM);
                return -1;
            }
            cfg->height = k93mac_clamp_even_dim(v, K93W_DEFAULT_HEIGHT);
            cfg->height_explicit = true;
        } else if (strcmp(a, "--fps") == 0 && i + 1 < argc) {
            uint32_t v = 0u;
            if (!k93mac_parse_u32(argv[++i], &v) || v < 1u || v > 60u) {
                fprintf(stderr, "[k93beam-macos] ERROR: --fps must be 1..60\n");
                return -1;
            }
            cfg->fps = (uint8_t)v;
            cfg->fps_explicit = true;
        } else if (strcmp(a, "--idle-fps") == 0 && i + 1 < argc) {
            uint32_t v = 0u;
            if (!k93mac_parse_u32(argv[++i], &v) || v < 1u || v > 30u) {
                fprintf(stderr, "[k93beam-macos] ERROR: --idle-fps must be 1..30\n");
                return -1;
            }
            cfg->idle_fps = (uint8_t)v;
        } else if (strcmp(a, "--bitrate") == 0 && i + 1 < argc) {
            uint32_t v = 0u;
            if (!k93mac_parse_u32(argv[++i], &v) ||
                v < K93W_MIN_BITRATE_KBPS || v > K93W_MAX_BITRATE_KBPS) {
                fprintf(stderr, "[k93beam-macos] ERROR: --bitrate must be %u..%u kbps\n",
                        K93W_MIN_BITRATE_KBPS, K93W_MAX_BITRATE_KBPS);
                return -1;
            }
            cfg->bitrate_kbps = v;
            cfg->bitrate_explicit = true;
        } else if (strcmp(a, "--still-delay-ms") == 0 && i + 1 < argc) {
            uint32_t v = 0u;
            if (!k93mac_parse_u32(argv[++i], &v) || v < 50u || v > 5000u) {
                fprintf(stderr, "[k93beam-macos] ERROR: --still-delay-ms must be 50..5000\n");
                return -1;
            }
            cfg->still_delay_ms = (uint16_t)v;
        } else if (strcmp(a, "--display") == 0 && i + 1 < argc) {
            uint32_t v = 0u;
            if (!k93mac_parse_u32(argv[++i], &v)) {
                fprintf(stderr, "[k93beam-macos] ERROR: --display expects numeric index or CGDirectDisplayID\n");
                return -1;
            }
            cfg->display_spec = v;
            cfg->display_explicit = true;
        } else if (strcmp(a, "--token") == 0 && i + 1 < argc) {
            const char *tok = argv[++i];
            size_t len = strlen(tok);
            if (len > K93W_MAX_TOKEN_LEN) {
                fprintf(stderr, "[k93beam-macos] ERROR: --token exceeds max length %u\n",
                        K93W_MAX_TOKEN_LEN);
                return -1;
            }
            memcpy(cfg->token, tok, len);
            cfg->token[len] = '\0';
            cfg->token_len = len;
        } else {
            fprintf(stderr, "[k93beam-macos] ERROR: unknown or incomplete option '%s'\n", a);
            k93mac_print_usage(argv[0]);
            return -1;
        }
    }

    bool hasCert = (cfg->tls_cert_path[0] != '\0');
    bool hasKey  = (cfg->tls_key_path[0] != '\0');
    if (hasCert != hasKey) {
        fprintf(stderr, "[k93beam-macos] ERROR: --tls-cert and --tls-key must be specified together\n");
        return -1;
    }
    cfg->tls_enabled = (hasCert && hasKey);
    return 0;
}

/* =========================================================================
 * Main Entry Point
 * ========================================================================= */

int main(int argc, char **argv) {
    @autoreleasepool {
        K93MacConfig cfg;
        k93mac_config_init(&cfg);

        int prc = k93mac_parse_args(argc, argv, &cfg);
        if (prc > 0) {
            k93w_secure_zero(cfg.token, sizeof(cfg.token));
            return 0;
        }
        if (prc < 0) {
            k93w_secure_zero(cfg.token, sizeof(cfg.token));
            return 2;
        }

        if (cfg.self_check) {
            int rc = k93w_run_self_check();
            k93w_secure_zero(cfg.token, sizeof(cfg.token));
            return rc;
        }

        if (cfg.list_displays) {
            k93mac_print_displays();
            k93w_secure_zero(cfg.token, sizeof(cfg.token));
            return 0;
        }

        if (cfg.log_file[0] != '\0' && !k93mac_log_open(cfg.log_file)) {
            k93w_secure_zero(cfg.token, sizeof(cfg.token));
            return 1;
        }

        signal(SIGPIPE, SIG_IGN);
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = k93mac_handle_signal;
        sigemptyset(&sa.sa_mask);
        sigaction(SIGINT, &sa, NULL);
        sigaction(SIGTERM, &sa, NULL);

        K93MacTLSIdentity tlsIdent;
        memset(&tlsIdent, 0, sizeof(tlsIdent));
        const K93MacTLSIdentity *tlsIdentPtr = NULL;
        if (cfg.tls_enabled) {
            if (!k93mac_tls_identity_load(cfg.tls_cert_path, cfg.tls_key_path, &tlsIdent)) {
                k93w_secure_zero(cfg.token, sizeof(cfg.token));
                k93mac_log_close();
                return 1;
            }
            tlsIdentPtr = &tlsIdent;
            k93mac_logf(cfg.quiet, "INFO", "TLS 1.2+ enabled (leaf SHA-256=%s)",
                        tlsIdent.fingerprintHex[0] ? tlsIdent.fingerprintHex : "unknown");
        }

        k93mac_check_permissions(&cfg);

        int lfd = k93mac_open_listen_socket(cfg.bind_addr, cfg.port);
        if (lfd < 0) {
            k93mac_tls_identity_destroy(&tlsIdent);
            k93w_secure_zero(cfg.token, sizeof(cfg.token));
            k93mac_log_close();
            return 1;
        }

        K93MacBonjourAdvertiser *bonjour = nil;
        if (cfg.bonjour_enabled) {
            bonjour = [[K93MacBonjourAdvertiser alloc] initWithConfig:&cfg];
            [bonjour start];
        }

        CGDirectDisplayID disp = k93mac_resolve_display(&cfg);
        CGRect dispBounds = CGDisplayBounds(disp);

        char banner[512];
        snprintf(banner, sizeof(banner),
                 "v%s listening on %s:%u (name=%s display=%u %.0fx%.0f -> %ux%u@%uFPS, "
                 "%u kbps, %s, tls=%s, bonjour=%s, still444=%s, input=%s)",
                 K93W_HOST_VERSION,
                 cfg.bind_addr,
                 (unsigned)cfg.port,
                 cfg.display_name,
                 (unsigned)disp,
                 (double)dispBounds.size.width,
                 (double)dispBounds.size.height,
                 (unsigned)cfg.width,
                 (unsigned)cfg.height,
                 (unsigned)cfg.fps,
                 (unsigned)cfg.bitrate_kbps,
                 (cfg.token_len > 0u) ? "HMAC-token" : "open-LAN",
                 cfg.tls_enabled ? "on" : "off",
                 cfg.bonjour_enabled ? "on" : "off",
                 cfg.still_444 ? "on" : "off",
                 cfg.no_input ? "off" : "CGEvent");
        if (!cfg.quiet) {
            printf("[k93beam-macos] %s\n", banner);
            fflush(stdout);
        }
        k93mac_logf(true, "INFO", "%s", banner);

        while (!g_stop_requested) {
            @autoreleasepool {
                struct pollfd pfd;
                pfd.fd      = lfd;
                pfd.events  = POLLIN;
                pfd.revents = 0;

                int ready = poll(&pfd, 1, 200);
                if (ready <= 0) {
                    continue;
                }
                if ((pfd.revents & POLLIN) == 0) {
                    continue;
                }

                struct sockaddr_storage ss;
                socklen_t sslen = (socklen_t)sizeof(ss);
                int cfd = accept(lfd, (struct sockaddr *)&ss, &sslen);
                if (cfd < 0) {
                    if (errno == EINTR) continue;
                    break;
                }

                char hostStr[INET6_ADDRSTRLEN];
                uint16_t peerPort = 0u;
                hostStr[0] = '\0';
                if (ss.ss_family == AF_INET) {
                    const struct sockaddr_in *sin = (const struct sockaddr_in *)&ss;
                    inet_ntop(AF_INET, &sin->sin_addr, hostStr, sizeof(hostStr));
                    peerPort = ntohs(sin->sin_port);
                } else if (ss.ss_family == AF_INET6) {
                    const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)&ss;
                    inet_ntop(AF_INET6, &sin6->sin6_addr, hostStr, sizeof(hostStr));
                    peerPort = ntohs(sin6->sin6_port);
                }
                char peerBuf[64];
                snprintf(peerBuf, sizeof(peerBuf), "%s:%u",
                         hostStr[0] ? hostStr : "client", (unsigned)peerPort);

                K93MacSession *session = [[K93MacSession alloc] initWithClientFd:cfd
                                                                         peerStr:peerBuf
                                                                          config:&cfg
                                                                     tlsIdentity:tlsIdentPtr];
                if (session) {
                    [session runSession];
                } else {
                    close(cfd);
                }

                if (cfg.one_shot) {
                    break;
                }
            }
        }

        if (bonjour != nil) {
            [bonjour stop];
            bonjour = nil;
        }
        close(lfd);
        k93mac_tls_identity_destroy(&tlsIdent);
        k93w_secure_zero(cfg.token, sizeof(cfg.token));

        k93mac_logf(cfg.quiet, "INFO", "shutdown complete");
        k93mac_log_close();
        return 0;
    }
}
