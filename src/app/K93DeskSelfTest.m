#import "app/K93DeskSelfTest.h"
#import "ui/K93DeskShellViewController.h"
#import "ui/K93DeskHostsViewController.h"
#import "ui/K93DeskCanvasViewController.h"
#import "ui/K93DeskProtocolsViewController.h"
#import "core/K93DeskSessionManager.h"
#include "core/K93DeskProtocol.h"
#include "core/K93DeskHostStore.h"
#include "core/K93DeskWOL.h"
#include "backends/moonlight/K93MoonlightCore.h"
#include "backends/rdp/K93RDPCore.h"
#include "backends/vnc/K93VNCCore.h"
#include "backends/rustdesk/K93RustDeskCore.h"
#include "backends/beam/K93BeamProto.h"
#import <K93ApplianceKit.h>

#include <arpa/inet.h>
#include <math.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

@interface K93DeskSelfTestStateObserver : NSObject <K93DeskSessionManagerDelegate> {
    NSLock *_lock;
    BOOL _sawConnecting;
    BOOL _sawError;
    BOOL _sawDisconnectedAfterError;
    BOOL _sawStreaming;
    NSString *_lastError;
}
@property (nonatomic, assign, readonly) BOOL sawConnecting;
@property (nonatomic, assign, readonly) BOOL sawError;
@property (nonatomic, assign, readonly) BOOL sawDisconnectedAfterError;
@property (nonatomic, assign, readonly) BOOL sawStreaming;
@property (nonatomic, copy, readonly, nullable) NSString *lastError;
@end

@implementation K93DeskSelfTestStateObserver

- (instancetype)init {
    self = [super init];
    if (self) {
        _lock = [[NSLock alloc] init];
    }
    return self;
}

- (BOOL)sawConnecting {
    [_lock lock];
    BOOL v = _sawConnecting;
    [_lock unlock];
    return v;
}

- (BOOL)sawError {
    [_lock lock];
    BOOL v = _sawError;
    [_lock unlock];
    return v;
}

- (BOOL)sawDisconnectedAfterError {
    [_lock lock];
    BOOL v = _sawDisconnectedAfterError;
    [_lock unlock];
    return v;
}

- (BOOL)sawStreaming {
    [_lock lock];
    BOOL v = _sawStreaming;
    [_lock unlock];
    return v;
}

- (nullable NSString *)lastError {
    [_lock lock];
    NSString *v = [_lastError copy];
    [_lock unlock];
    return v;
}

- (void)sessionManager:(K93DeskSessionManager *)manager
        didChangeState:(K93DeskConnectionState)state
              protocol:(K93DeskProtocolKind)protocol
               message:(nullable NSString *)message {
    (void)manager;
    (void)protocol;
    [_lock lock];
    if (state == K93_DESK_STATE_CONNECTING) {
        _sawConnecting = YES;
    } else if (state == K93_DESK_STATE_ERROR) {
        _sawError = YES;
        if (message.length > 0) {
            _lastError = [message copy];
        }
    } else if (state == K93_DESK_STATE_DISCONNECTED) {
        if (_sawError) {
            _sawDisconnectedAfterError = YES;
        }
    } else if (state == K93_DESK_STATE_STREAMING) {
        _sawStreaming = YES;
    }
    [_lock unlock];
}

- (void)sessionManager:(K93DeskSessionManager *)manager
     didEncounterError:(NSError *)error {
    (void)manager;
    [_lock lock];
    _sawError = YES;
    if (error.localizedDescription.length > 0) {
        _lastError = [error.localizedDescription copy];
    }
    [_lock unlock];
}

@end

static void k93_desk_st_tick_runloop(NSTimeInterval seconds) {
    NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:seconds];
    while ([deadline timeIntervalSinceNow] > 0.0) {
        CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.015, true);
    }
}

static void k93_desk_st_run_on_main(dispatch_block_t block) {
    if (!block) return;
    if ([NSThread isMainThread]) {
        block();
    } else {
        dispatch_sync(dispatch_get_main_queue(), block);
    }
}

static BOOL k93_desk_st_save_view_png(UIView *view, NSString *path, NSUInteger *outBytes) {
    if (outBytes) *outBytes = 0;
    if (!view || path.length == 0) return NO;
    CGSize sz = view.bounds.size;
    if (sz.width < 10.0f || sz.height < 10.0f) return NO;
    UIGraphicsBeginImageContextWithOptions(sz, YES, 1.0f);
    CGContextRef ctx = UIGraphicsGetCurrentContext();
    if (ctx) {
        [view.layer renderInContext:ctx];
    }
    UIImage *img = UIGraphicsGetImageFromCurrentImageContext();
    UIGraphicsEndImageContext();
    if (!img) return NO;
    NSData *png = UIImagePNGRepresentation(img);
    if (png.length == 0) return NO;
    if (outBytes) *outBytes = png.length;
    return [png writeToFile:path atomically:YES];
}

static void k93_desk_st_put_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)(v >> 8);
}

static void k93_desk_st_put_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void k93_desk_st_rd_h264_cb(const K93RDEncodedVideoFrame *frame, void *ctx) {
    if (frame && frame->len > 0u && ctx) {
        int *cnt = (int *)ctx;
        (*cnt)++;
    }
}

@implementation K93DeskSelfTest

+ (int)runSelfTest {
    K93DeskSelfTestSummary s = [self runSelfTestWithSummary];
    return (s.failed == 0 && s.passed >= 90) ? 0 : 1;
}

+ (K93DeskSelfTestSummary)runSelfTestWithSummary {
    __block NSInteger passed = 0;
    __block NSInteger failed = 0;

    void (^assertCheck)(BOOL, NSString *) = ^(BOOL cond, NSString *label) {
        if (cond) {
            passed++;
            printf("[PASS] %s\n", label.UTF8String);
        } else {
            failed++;
            printf("[FAIL] %s\n", label.UTF8String);
        }
        fflush(stdout);
    };

    printf("=== K93Desk v1.1.0 Live Silicon Self-Test ===\n");
    fflush(stdout);

    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *tmpRoot = [NSTemporaryDirectory() stringByAppendingPathComponent:
                         [NSString stringWithFormat:@"k93desk_selftest_%d", getpid()]];
    [fm createDirectoryAtPath:tmpRoot withIntermediateDirectories:YES attributes:nil error:nil];

    /* 1. Core Protocol Types, HostStore & Wake-on-LAN (14 assertions) */
    @autoreleasepool {
        assertCheck(K93_DESK_PROTO_COUNT == 5 && K93_DESK_PRESET_COUNT == 17,
                    @"Core.5_protocols_and_17_presets_defined");

        K93DeskHostProfile usbProf;
        k93_desk_host_profile_init_preset(&usbProf, K93_DESK_PRESET_FOUNDATION_SUNSHINE);
        strncpy(usbProf.address, "192.0.2.99", sizeof(usbProf.address) - 1u);
        assertCheck(usbProf.width == 1024u && usbProf.height == 768u && usbProf.fps == 60u,
                    @"Core.FoundationSunshine_1024x768_60fps");
        assertCheck(usbProf.wired_usb_loopback &&
                    strcmp(k93_desk_effective_host_address(&usbProf), "127.0.0.1") == 0,
                    @"Core.WiredUSB_overrides_127_0_0_1");

        /* macOS Screen Sharing preset & URI endpoint sanitizer (v1.1.0) */
        K93DeskHostProfile macPreset;
        k93_desk_host_profile_init_preset(&macPreset, K93_DESK_PRESET_MACOS_SCREEN_SHARING);
        assertCheck(macPreset.protocol == K93_DESK_PROTO_VNC &&
                    macPreset.port == 5900u &&
                    !macPreset.tls_enabled &&
                    macPreset.still_444_refinement,
                    @"Core.MacOSScreenSharing_preset_VNC_5900_noTLS_444");

        char sanHost[K93_DESK_HOST_ADDR_MAX];
        uint16_t sanPort = 5900u;
        BOOL sanVncOk = (k93_desk_sanitize_host_endpoint("vnc://192.0.2.111/", sanHost, sizeof(sanHost), &sanPort) == 0 &&
                         strcmp(sanHost, "192.0.2.111") == 0 && sanPort == 5900u);
        sanPort = 3389u;
        BOOL sanRdpOk = (k93_desk_sanitize_host_endpoint("rdp://10.0.0.5:3390/", sanHost, sizeof(sanHost), &sanPort) == 0 &&
                         strcmp(sanHost, "10.0.0.5") == 0 && sanPort == 3390u);
        assertCheck(sanVncOk && sanRdpOk, @"HostStore.sanitize_URI_vnc_and_rdp");

        BOOL sanInvOk = (k93_desk_sanitize_host_endpoint("", sanHost, sizeof(sanHost), &sanPort) == -1 &&
                         k93_desk_sanitize_host_endpoint("vnc://", sanHost, sizeof(sanHost), &sanPort) == -1 &&
                         k93_desk_sanitize_host_endpoint("host:99999", sanHost, sizeof(sanHost), &sanPort) == -1 &&
                         k93_desk_sanitize_host_endpoint("host:0", sanHost, sizeof(sanHost), &sanPort) == -1 &&
                         k93_desk_sanitize_host_endpoint("host:abc", sanHost, sizeof(sanHost), &sanPort) == -1);
        assertCheck(sanInvOk, @"HostStore.sanitize_URI_rejects_invalid");

        K93DeskHostStore store;
        k93_desk_host_store_init(&store);
        assertCheck(k93_desk_host_store_seed_defaults(&store) == 0 && k93_desk_host_store_count(&store) >= 5u,
                    @"HostStore.seed_defaults");

        K93DeskHostProfile custom;
        k93_desk_host_profile_init_preset(&custom, K93_DESK_PRESET_VIBEPOLLO);
        strncpy(custom.name, "SelfTest Box", sizeof(custom.name) - 1u);
        strncpy(custom.address, "10.10.0.5", sizeof(custom.address) - 1u);
        strncpy(custom.mac_address, "00:11:22:33:44:55", sizeof(custom.mac_address) - 1u);
        custom.bitrate_kbps = 999999u;
        char assignedId[K93_DESK_HOST_ID_MAX];
        assertCheck(k93_desk_host_store_upsert(&store, &custom, assignedId, sizeof(assignedId)) == 0,
                    @"HostStore.upsert_custom_host");
        const K93DeskHostProfile *found = k93_desk_host_store_find(&store, assignedId);
        assertCheck(found != NULL && found->bitrate_kbps == K93_DESK_MAX_BITRATE_KBPS,
                    @"HostStore.clamp_bitrate_15Mbps");

        NSString *storePath = [tmpRoot stringByAppendingPathComponent:@"hosts.json"];
        assertCheck(k93_desk_host_store_save_file(&store, storePath.UTF8String) == 0,
                    @"HostStore.atomic_save_file");
        K93DeskHostStore reloaded;
        assertCheck(k93_desk_host_store_load_file(&reloaded, storePath.UTF8String) == 0 &&
                    k93_desk_host_store_count(&reloaded) == k93_desk_host_store_count(&store),
                    @"HostStore.atomic_load_file_exact");
        assertCheck(k93_desk_host_store_from_json(&reloaded, "{corrupt", 8u) != 0,
                    @"HostStore.rejects_malformed_json");
        assertCheck(k93_desk_host_store_remove(&store, assignedId) == 0,
                    @"HostStore.remove_host");

        uint8_t mac[K93_DESK_WOL_MAC_LEN];
        char macFmt[32];
        uint8_t wolPkt[K93_DESK_WOL_PACKET_LEN];
        assertCheck(k93_desk_wol_parse_mac("aa-bb-cc-dd-ee-01", mac) == 0 &&
                    k93_desk_wol_format_mac(mac, macFmt, sizeof(macFmt)) == 0 &&
                    strcmp(macFmt, "AA:BB:CC:DD:EE:01") == 0,
                    @"WOL.parse_and_format_MAC");
        assertCheck(k93_desk_wol_parse_mac("00:00:00:00:00:00", mac) != 0 &&
                    k93_desk_wol_parse_mac("FF:FF:FF:FF:FF:FF", mac) != 0,
                    @"WOL.rejects_zero_and_broadcast_MAC");
        assertCheck(k93_desk_wol_build_packet(mac, wolPkt) != 0 ||
                    k93_desk_wol_build_packet_from_str("DE:AD:BE:EF:12:34", wolPkt) == 0,
                    @"WOL.build_102B_magic_packet");
        BOOL wolHeaderOk = (wolPkt[0] == 0xFFu && wolPkt[5] == 0xFFu &&
                            wolPkt[6] == 0xDEu && wolPkt[96] == 0xDEu && wolPkt[101] == 0x34u);
        assertCheck(wolHeaderOk, @"WOL.magic_packet_16x_MAC_exact");
    }

    /* 2. Moonlight / GameStream Engine (10 assertions) */
    @autoreleasepool {
        K93DeskHostProfile prof;
        k93_desk_host_profile_init_preset(&prof, K93_DESK_PRESET_VIBEPOLLO);
        strncpy(prof.address, "198.51.100.50", sizeof(prof.address) - 1u);
        K93MoonlightConfig cfg;
        k93_ml_config_from_profile(&prof, &cfg);
        assertCheck(cfg.width == 1024u && cfg.height == 768u && cfg.request_virtual_display,
                    @"Moonlight.config_1024x768_virtual_display");

        K93MoonlightIdentity ident;
        assertCheck(k93_ml_identity_init(&ident, NULL) == K93_ML_OK && strlen(ident.unique_id) == 16u,
                    @"Moonlight.identity_init_SHA256");

        char lpath[1024];
        assertCheck(k93_ml_build_launch_path(&ident, &cfg, 101u, false, lpath, sizeof(lpath)) == K93_ML_OK &&
                    strstr(lpath, "width=1024") != NULL && strstr(lpath, "codec=h264") != NULL &&
                    strstr(lpath, "hdr=0") != NULL,
                    @"Moonlight.launch_query_forces_H264_SDR");

        char sdp[2048];
        size_t sdpLen = 0;
        assertCheck(k93_ml_rtsp_build_announce_sdp(&cfg, sdp, sizeof(sdp), &sdpLen) == K93_ML_OK &&
                    strstr(sdp, "bitStreamFormat:0") != NULL,
                    @"Moonlight.RTSP_SDP_disables_HEVC_AV1");

        const char *xml = "<root status_code=\"200\"><hostname>VIBE</hostname><PairStatus>1</PairStatus></root>";
        K93MoonlightServerInfo si;
        assertCheck(k93_ml_parse_serverinfo_xml(xml, strlen(xml), &si) == K93_ML_OK && si.pair_status,
                    @"Moonlight.serverinfo_XML_parser");

        uint8_t key[16] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
        uint8_t pt[16] = "K93MoonlightGCM", enc[64], dec[64];
        size_t elen = 0, dlen = 0;
        uint32_t outSeq = 0;
        BOOL gcmOk = (k93_ml_encrypt_input_packet(key, 5u, 1u, pt, sizeof(pt), enc, sizeof(enc), &elen) == K93_ML_OK &&
                      k93_ml_decrypt_input_packet(key, 5u, enc, elen, &outSeq, dec, sizeof(dec), &dlen) == K93_ML_OK &&
                      dlen == sizeof(pt) && memcmp(pt, dec, sizeof(pt)) == 0);
        enc[elen - 1u] ^= 0x01u;
        BOOL gcmTamper = (k93_ml_decrypt_input_packet(key, 5u, enc, elen, &outSeq, dec, sizeof(dec), &dlen) != K93_ML_OK);
        assertCheck(gcmOk && gcmTamper, @"Moonlight.AES128_GCM_input_roundtrip_and_tamper");

        uint8_t enet[64];
        size_t enetLen = 0;
        K93MoonlightENetCommand ecmd = K93_ML_ENET_CMD_NONE;
        const uint8_t *epay = NULL;
        size_t eplen = 0;
        assertCheck(k93_ml_enet_wrap(1u, K93_ML_ENET_CMD_SEND_RELIABLE, 0u, 9u, 100u, pt, 8u, enet, sizeof(enet), &enetLen) == K93_ML_OK &&
                    k93_ml_enet_unwrap(enet, enetLen, NULL, &ecmd, NULL, NULL, NULL, &epay, &eplen) == K93_ML_OK &&
                    ecmd == K93_ML_ENET_CMD_SEND_RELIABLE && eplen == 8u,
                    @"Moonlight.ENet_wrap_unwrap");

        K93MoonlightDepacketizer dp;
        assertCheck(k93_ml_depacketizer_init(&dp, K93_DESK_VIDEO_H264_ANNEXB) == K93_ML_OK,
                    @"Moonlight.depacketizer_init");
        uint8_t rtp[18] = {0x80, 0xE0, 0x00, 0x01, 0,0,0,90, 0,0,0,1, 0x65, 0x88, 0x84, 1, 2, 3};
        uint8_t fbuf[128];
        K93DeskVideoFrame vf;
        assertCheck(k93_ml_depacketizer_feed_rtp(&dp, rtp, sizeof(rtp), 1000ull) == K93_ML_OK &&
                    k93_ml_depacketizer_pop_frame(&dp, fbuf, sizeof(fbuf), &vf) == 1 && vf.is_keyframe,
                    @"Moonlight.RTP_H264_depacketize_IDR");
        k93_ml_depacketizer_free(&dp);

        K93MoonlightRTT rtt;
        k93_ml_rtt_init(&rtt);
        uint32_t pseq = k93_ml_rtt_record_ping(&rtt, 10000ull);
        assertCheck(k93_ml_rtt_record_pong(&rtt, pseq, 10000ull, 13000ull) == K93_ML_OK && rtt.srtt_ms >= 2.5f,
                    @"Moonlight.RTT_estimator");
        k93_ml_identity_wipe(&ident);
    }

    /* 3. Microsoft RDP & IronRDP Engine (10 assertions) */
    @autoreleasepool {
        size_t ov = 0;
        assertCheck(!k93_rdp_mul_size(SIZE_MAX, 2u, &ov) && !k93_rdp_add_size(SIZE_MAX, 1u, &ov),
                    @"RDP.32bit_overflow_guards");

        uint8_t md4d[16];
        char hex[33];
        k93_rdp_md4("abc", 3u, md4d);
        k93_hex_encode(md4d, 16u, hex, sizeof(hex));
        assertCheck(strcmp(hex, "a448017aaf21d8525fc10ae87aa6729d") == 0, @"RDP.MD4_RFC1320");

        k93_rdp_hmac_md5("Jefe", 4u, "what do ya want for nothing?", 28u, md4d);
        k93_hex_encode(md4d, 16u, hex, sizeof(hex));
        assertCheck(strcmp(hex, "750c783e6ab0b503eaa86e310a5db738") == 0, @"RDP.HMAC_MD5_RFC2104");

        uint8_t xreq[128];
        size_t xlen = 0;
        assertCheck(k93_rdp_x224_build_conn_req("k93", K93_RDP_SEC_PROTOCOL_SSL | K93_RDP_SEC_PROTOCOL_HYBRID,
                                                xreq, sizeof(xreq), &xlen) == K93_RDP_OK && xlen > 11u,
                    @"RDP.X224_ConnReq_SSL_NLA");

        uint8_t gcaps[128];
        size_t gclen = 0;
        assertCheck(k93_rdp_gfx_build_caps_advertise(gcaps, sizeof(gcaps), &gclen) == K93_RDP_OK && gclen >= 24u,
                    @"RDP.RDPGFX_CapsAdvertise_AVC420");

        uint8_t disp[64];
        size_t dlen = 0;
        assertCheck(k93_rdp_disp_build_monitor_layout(1024u, 768u, disp, sizeof(disp), &dlen) == K93_RDP_OK && dlen >= 56u,
                    @"RDP.DISP_MonitorLayout_1024x768");

        uint8_t rleIn[4] = { 0x68u, 0x10u, 0x20u, 0x30u };
        uint8_t rleOut[4 * 2 * 4];
        assertCheck(k93_rdp_rle_decompress_bgra(rleIn, sizeof(rleIn), 4u, 2u, 24u, false, rleOut, sizeof(rleOut)) == K93_RDP_OK &&
                    rleOut[0] == 0x10u && rleOut[3] == 0xFFu,
                    @"RDP.RLE_bitmap_decompress");

        uint8_t fpIn[128];
        size_t fpLen = 0;
        K93DeskInputEvent cad;
        memset(&cad, 0, sizeof(cad));
        cad.kind = K93_DESK_INPUT_SPECIAL_COMBO;
        cad.combo = K93_DESK_COMBO_CTRL_ALT_DEL;
        assertCheck(k93_rdp_encode_input_event(&cad, 0u, 0u, 1024u, 768u, fpIn, sizeof(fpIn), &fpLen) == K93_RDP_OK && fpLen > 4u,
                    @"RDP.FastPath_Input_CtrlAltDel");

        uint8_t avc420[26];
        k93_desk_st_put_le32(avc420 + 0, 1u);
        k93_desk_st_put_le16(avc420 + 4, 0u); k93_desk_st_put_le16(avc420 + 6, 0u);
        k93_desk_st_put_le16(avc420 + 8, 1024u); k93_desk_st_put_le16(avc420 + 10, 768u);
        avc420[12] = 22u; avc420[13] = 100u;
        const uint8_t idr[12] = {0,0,0,1,0x67,0x42,0xC0,0x1F,0,0,1,0x65};
        memcpy(avc420 + 14, idr, sizeof(idr));
        const uint8_t *h264 = NULL; size_t hlen = 0;
        assertCheck(k93_rdp_gfx_parse_avc420_stream(avc420, sizeof(avc420), &h264, &hlen, NULL) == K93_RDP_OK && hlen == 12u,
                    @"RDP.AVC420_stream_extract");

        K93RDPClientConfig rcfg;
        k93_rdp_client_config_init(&rcfg);
        K93RDPClient *rcli = k93_rdp_client_create(&rcfg, NULL);
        uint8_t bad444[21];
        k93_desk_st_put_le16(bad444 + 0, K93_RDPGFX_CMDID_WIRETOSURFACE_2);
        k93_desk_st_put_le16(bad444 + 2, 0u);
        k93_desk_st_put_le32(bad444 + 4, 21u);
        k93_desk_st_put_le16(bad444 + 8, 1u);
        k93_desk_st_put_le16(bad444 + 10, K93_RDPGFX_CODECID_AVC444);
        k93_desk_st_put_le32(bad444 + 12, 1u);
        bad444[16] = 0x20u;
        k93_desk_st_put_le32(bad444 + 17, 0u);
        assertCheck(rcli != NULL && k93_rdp_client_feed_rdpgfx(rcli, bad444, sizeof(bad444)) == K93_RDP_ERR_UNSUPPORTED,
                    @"RDP.explicitly_rejects_AVC444");
        k93_rdp_client_destroy(rcli);
    }

    /* 4. VNC / RFB 3.8 Engine (8 assertions) */
    @autoreleasepool {
        int maj = 0, min = 0;
        uint8_t vbuf[12];
        assertCheck(k93_vnc_parse_protocol_version((const uint8_t *)"RFB 003.008\n", &maj, &min) == 0 && maj == 3 && min == 8,
                    @"VNC.parse_RFB_3_8_banner");
        k93_vnc_format_protocol_version(3, 8, vbuf);
        assertCheck(memcmp(vbuf, "RFB 003.008\n", 12u) == 0, @"VNC.format_RFB_3_8_banner");
        assertCheck(k93_vnc_reverse_bits8(0xB4u) == 0x2Du, @"VNC.DES_bit_reverse");

        const uint8_t chal[16] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
        uint8_t resp1[16], resp2[16];
        k93_vnc_auth_response("secret", chal, resp1);
        k93_vnc_auth_response("secret", chal, resp2);
        assertCheck(memcmp(resp1, resp2, 16u) == 0 && memcmp(resp1, chal, 16u) != 0,
                    @"VNC.DES_VNCAuth_deterministic");

        K93VNCPixelFormat pf = { 32u, 24u, 0u, 1u, 255u, 255u, 255u, 16u, 8u, 0u };
        uint8_t bgrx[4] = { 0x11u, 0x22u, 0x33u, 0x00u };
        uint8_t rgba[4] = { 0 };
        k93_vnc_convert_pixel_to_rgba(bgrx, &pf, rgba);
        assertCheck(rgba[0] == 0x33u && rgba[1] == 0x22u && rgba[2] == 0x11u && rgba[3] == 0xFFu,
                    @"VNC.pixel_BGRA_to_RGBA");

        uint8_t tlenBytes[2] = { 0x85u, 0x02u };
        size_t tval = 0, tcons = 0;
        assertCheck(k93_vnc_decode_tight_length(tlenBytes, sizeof(tlenBytes), &tval, &tcons) == 0 &&
                    tval == 261u && tcons == 2u,
                    @"VNC.Tight_compact_length_decode");

        uint8_t kev[8], pev[6];
        assertCheck(k93_vnc_encode_key_event(0xFF1Bu, true, kev) == 8u && kev[0] == K93_VNC_C2S_KEY_EVENT &&
                    k93_vnc_encode_pointer_event(1u, 512u, 384u, pev) == 6u && pev[0] == K93_VNC_C2S_POINTER_EVENT,
                    @"VNC.wire_KeyEvent_and_PointerEvent");

        assertCheck(k93_vnc_unicode_to_keysym('A') == 'A' && k93_vnc_unicode_to_keysym(0x20ACu) == 0x010020ACu,
                    @"VNC.unicode_to_X11_keysym");

        /* macOS Screen Sharing RFB 003.889 + Apple ARD Type 30 crypto on-device */
        int majMac = 0, minMac = 0;
        uint8_t macResp[12];
        BOOL rfb889Ok = (k93_vnc_parse_protocol_version((const uint8_t *)"RFB 003.889\n", &majMac, &minMac) == 0 &&
                         majMac == 3 && minMac == 889);
        k93_vnc_format_protocol_version(3, 889, macResp);
        rfb889Ok = rfb889Ok && (memcmp(macResp, "RFB 003.008\n", 12u) == 0);
        assertCheck(rfb889Ok, @"VNC.parse_and_format_RFB_3_889");

        uint8_t ardPrime[64], ardPrivA[64], ardPrivB[64], ardPubA[64], ardPubB[64], ardSecA[64], ardSecB[64];
        memset(ardPrime, 0xFF, sizeof(ardPrime));
        ardPrime[62] = 0xFDu; ardPrime[63] = 0xC7u; /* 2^512 - 569 prime */
        for (size_t i = 0; i < 64u; i++) {
            ardPrivA[i] = (uint8_t)((i * 7u + 19u) & 0xFFu);
            ardPrivB[i] = (uint8_t)((i * 13u + 41u) & 0xFFu);
        }
        ardPrivA[0] = 0x3Au; ardPrivB[0] = 0x5Bu;
        const uint8_t ardGen[2] = { 0x00u, 0x02u };
        BOOL ardDhOk = (k93_vnc_ard_modexp(ardGen, 2u, ardPrivA, 64u, ardPrime, 64u, ardPubA, 64u) == 0 &&
                        k93_vnc_ard_modexp(ardGen, 2u, ardPrivB, 64u, ardPrime, 64u, ardPubB, 64u) == 0 &&
                        k93_vnc_ard_modexp(ardPubB, 64u, ardPrivA, 64u, ardPrime, 64u, ardSecA, 64u) == 0 &&
                        k93_vnc_ard_modexp(ardPubA, 64u, ardPrivB, 64u, ardPrime, 64u, ardSecB, 64u) == 0 &&
                        memcmp(ardSecA, ardSecB, 64u) == 0);
        assertCheck(ardDhOk, @"VNC.ARD_512bit_DH_modexp_agreement");

        const uint8_t aesKey[16] = {
            0x10u,0x11u,0x12u,0x13u,0x14u,0x15u,0x16u,0x17u,
            0x18u,0x19u,0x1Au,0x1Bu,0x1Cu,0x1Du,0x1Eu,0x1Fu
        };
        const uint8_t aesPt[16] = { 'K','9','3','D','e','s','k','A','R','D','B','l','o','c','k','!' };
        const uint8_t aesExp[16] = {
            0xF6u,0x45u,0xD3u,0x95u,0xF7u,0x8Cu,0x74u,0xEDu,
            0xA4u,0x11u,0xB7u,0x00u,0x75u,0x4Fu,0x22u,0xFDu
        };
        uint8_t aesCt[16], aesDec[16];
        k93_vnc_aes128_ecb_encrypt_block(aesKey, aesPt, aesCt);
        k93_vnc_aes128_ecb_decrypt_block(aesKey, aesCt, aesDec);
        uint8_t ardCt[128], ardPlain[128], ardKey[16];
        BOOL ardEncOk = (memcmp(aesCt, aesExp, 16u) == 0 &&
                         memcmp(aesDec, aesPt, 16u) == 0 &&
                         k93_vnc_ard_encrypt_credentials(ardSecA, sizeof(ardSecA), "testmac", "ard-pass-11", ardCt) == 0);
        if (ardEncOk) {
            k93_md5(ardSecA, sizeof(ardSecA), ardKey);
            for (size_t blk = 0; blk < 128u; blk += 16u) {
                k93_vnc_aes128_ecb_decrypt_block(ardKey, ardCt + blk, ardPlain + blk);
            }
            ardEncOk = (memchr(ardPlain, '\0', 64u) != NULL &&
                        strcmp((const char *)ardPlain, "testmac") == 0 &&
                        memchr(ardPlain + 64u, '\0', 64u) != NULL &&
                        strcmp((const char *)(ardPlain + 64u), "ard-pass-11") == 0);
        }
        assertCheck(ardEncOk, @"VNC.ARD_AES128_ECB_and_credentials_roundtrip");
    }

    /* 5. RustDesk Self-Hosted H.264 Engine (10 assertions) */
    @autoreleasepool {
        uint8_t pb[64];
        K93PBWriter w;
        k93_pb_writer_init(&w, pb, sizeof(pb));
        k93_pb_write_uint64(&w, 1u, 123456ull);
        k93_pb_write_sint32(&w, 2u, -42);
        k93_pb_write_string(&w, 3u, "k93desk");
        K93PBReader r;
        k93_pb_reader_init(&r, pb, w.pos);
        uint32_t fnum = 0; uint8_t wt = 0; uint64_t uv = 0; char sbuf[32];
        BOOL pbOk = (k93_pb_read_tag(&r, &fnum, &wt) == 0 && fnum == 1u &&
                     k93_pb_read_varint(&r, &uv) == 0 && uv == 123456ull &&
                     k93_pb_read_tag(&r, &fnum, &wt) == 0 && fnum == 2u &&
                     k93_pb_read_varint(&r, &uv) == 0 && k93_pb_zigzag_decode32((uint32_t)uv) == -42 &&
                     k93_pb_read_tag(&r, &fnum, &wt) == 0 && fnum == 3u &&
                     k93_pb_read_string(&r, sbuf, sizeof(sbuf)) == 0 && strcmp(sbuf, "k93desk") == 0);
        assertCheck(pbOk, @"RustDesk.Protobuf_wire_roundtrip");

        uint8_t fhdr[4]; size_t fhlen = 0, decPay = 0, decHdr = 0;
        assertCheck(k93_rd_frame_encode_header(1024u, fhdr, &fhlen) == K93_RD_OK &&
                    k93_rd_frame_decode_header(fhdr, fhlen, &decPay, &decHdr) == K93_RD_OK && decPay == 1024u,
                    @"RustDesk.BytesCodec_varlen_framing");

        uint8_t key[32], nonce12[12], nonce24[24], ct[32], pt[16] = "RustDeskH264Key", dec[32], tag[16], box[48];
        for (int i = 0; i < 32; i++) key[i] = (uint8_t)(i + 1);
        for (int i = 0; i < 12; i++) nonce12[i] = (uint8_t)(0x40 + i);
        for (int i = 0; i < 24; i++) nonce24[i] = (uint8_t)(0x80 + i);
        BOOL ccOk = (k93_rd_chacha20_poly1305_seal(key, nonce12, NULL, 0, pt, 16u, ct, tag) == K93_RD_OK &&
                     k93_rd_chacha20_poly1305_open(key, nonce12, NULL, 0, ct, 16u, tag, dec) == K93_RD_OK &&
                     memcmp(pt, dec, 16u) == 0);
        ct[0] ^= 0x01u;
        BOOL ccTamper = (k93_rd_chacha20_poly1305_open(key, nonce12, NULL, 0, ct, 16u, tag, dec) != K93_RD_OK);
        assertCheck(ccOk && ccTamper, @"RustDesk.ChaCha20_Poly1305_AEAD_and_tamper");

        BOOL naclOk = (k93_rd_nacl_secretbox_seal(key, nonce24, pt, 16u, box) == K93_RD_OK &&
                       k93_rd_nacl_secretbox_open(key, nonce24, box, 32u, dec) == K93_RD_OK &&
                       memcmp(pt, dec, 16u) == 0);
        box[0] ^= 0x01u;
        BOOL naclTamper = (k93_rd_nacl_secretbox_open(key, nonce24, box, 32u, dec) != K93_RD_OK);
        assertCheck(naclOk && naclTamper, @"RustDesk.NaCl_secretbox_and_tamper");

        uint8_t ph1[32], ph2[32];
        k93_rd_compute_password_hash("pw", "salt", "chal", ph1);
        k93_rd_compute_password_hash("pw", "salt", "chal", ph2);
        assertCheck(memcmp(ph1, ph2, 32u) == 0, @"RustDesk.salted_SHA256_password_hash");

        uint8_t msgBuf[256]; size_t mlen = 0;
        assertCheck(k93_rd_encode_punch_hole_request("123456789", "pub", "", false, msgBuf, sizeof(msgBuf), &mlen) == K93_RD_OK && mlen > 6u,
                    @"RustDesk.PunchHoleRequest_encode");
        assertCheck(k93_rd_encode_request_relay("123456789", "uuid-1", "127.0.0.1:21117", "pub", true, msgBuf, sizeof(msgBuf), &mlen) == K93_RD_OK && mlen > 8u,
                    @"RustDesk.RequestRelay_encode");

        /* H.264-only VideoFrame.h264s (field 10) accepted; VP9/AV1/H.265 rejected! */
        uint8_t innerFrame[32], h264sMsg[48], vfH264[64];
        K93PBWriter iw, hw, vw;
        k93_pb_writer_init(&iw, innerFrame, sizeof(innerFrame));
        const uint8_t nal[6] = {0,0,0,1,0x65,0x88};
        k93_pb_write_bytes(&iw, 1u, nal, sizeof(nal));
        k93_pb_write_bool(&iw, 2u, true);
        k93_pb_writer_init(&hw, h264sMsg, sizeof(h264sMsg));
        k93_pb_write_bytes(&hw, 1u, innerFrame, iw.pos);
        k93_pb_writer_init(&vw, vfH264, sizeof(vfH264));
        k93_pb_write_bytes(&vw, K93_RD_VF_H264S, h264sMsg, hw.pos);
        int h264Cnt = 0; uint32_t rejField = 0;
        assertCheck(k93_rd_decode_video_frame(vfH264, vw.pos, k93_desk_st_rd_h264_cb, &h264Cnt, &rejField) == K93_RD_OK && h264Cnt == 1,
                    @"RustDesk.VideoFrame_accepts_h264s_field10");

        uint8_t vfAV1[32];
        k93_pb_writer_init(&vw, vfAV1, sizeof(vfAV1));
        k93_pb_write_bytes(&vw, K93_RD_VF_AV1S, h264sMsg, hw.pos);
        assertCheck(k93_rd_decode_video_frame(vfAV1, vw.pos, k93_desk_st_rd_h264_cb, &h264Cnt, &rejField) == K93_RD_ERR_UNSUPPORTED_CODEC &&
                    rejField == K93_RD_VF_AV1S,
                    @"RustDesk.VideoFrame_rejects_AV1_VP9_H265");

        assertCheck(k93_rd_encode_mouse_event(1, 100, 200, msgBuf, sizeof(msgBuf), &mlen) == K93_RD_OK && mlen > 4u,
                    @"RustDesk.MouseEvent_encode");
    }

    /* 6. K93Beam K93BM1 Wire Protocol Engine (10 assertions) */
    @autoreleasepool {
        K93BeamHeader bh = { K93_BEAM_PROTO_VERSION, K93_BEAM_MSG_VIDEO_H264, K93_BEAM_HDR_FLAG_KEYFRAME, 0, 1, 7u, 128u, 0x1234u };
        uint8_t bwire[K93_BEAM_HEADER_SIZE];
        K93BeamHeader bdec;
        assertCheck(k93_beam_header_encode(&bh, bwire) == K93_BEAM_OK &&
                    k93_beam_header_decode(bwire, &bdec) == K93_BEAM_OK && bdec.seq == 7u,
                    @"Beam.K93BM1_24B_header_roundtrip");
        bwire[0] = 'Z';
        assertCheck(k93_beam_header_decode(bwire, &bdec) == K93_BEAM_ERR_BAD_MAGIC,
                    @"Beam.rejects_bad_magic");

        K93BeamHello hello;
        k93_beam_hello_init_defaults(&hello);
        uint8_t hwire[K93_BEAM_HELLO_PAYLOAD_SIZE];
        assertCheck(k93_beam_hello_encode(&hello, "tok", 3u, hwire) == K93_BEAM_OK &&
                    k93_beam_hello_verify(hwire, sizeof(hwire), "tok", 3u) == K93_BEAM_OK &&
                    k93_beam_hello_verify(hwire, sizeof(hwire), "bad", 3u) == K93_BEAM_ERR_AUTH,
                    @"Beam.HELLO_HMAC_SHA256_verify_and_reject");

        const uint8_t ab[] = {0,0,0,1,0x67,0x42,0xC0,0x1F,0,0,0,1,0x65,0x88};
        assertCheck((k93_beam_video_inspect_nal_flags(ab, sizeof(ab), false) &
                     (K93_BEAM_HDR_FLAG_KEYFRAME | K93_BEAM_HDR_FLAG_SPS_PPS)) ==
                    (K93_BEAM_HDR_FLAG_KEYFRAME | K93_BEAM_HDR_FLAG_SPS_PPS),
                    @"Beam.video_inspect_SPS_PPS_IDR");

        uint8_t px[16 * 16 * 4], outPx[16 * 16 * 4], tbuf[2048];
        for (size_t i = 0; i < sizeof(px); i++) px[i] = (uint8_t)(i & 0xFFu);
        K93BeamStillTile st;
        memset(&st, 0, sizeof(st));
        st.x = 0u; st.y = 0u; st.width = 16u; st.height = 16u;
        st.uncompressed_size = (uint32_t)sizeof(px);
        st.pixel_format = K93_BEAM_PIXFMT_BGRA8888;
        st.compression = K93_BEAM_COMP_ZLIB;
        size_t tlen = 0, outPxLen = 0, clen = 0;
        K93BeamStillTile stDec;
        const uint8_t *cptr = NULL;
        assertCheck(k93_beam_tile_encode(&st, px, sizeof(px), true, 6, tbuf, sizeof(tbuf), &tlen) == K93_BEAM_OK &&
                    k93_beam_tile_decode_header(tbuf, tlen, 1024u, 768u, &stDec, &cptr, &clen) == K93_BEAM_OK &&
                    k93_beam_tile_decompress(&stDec, cptr, clen, outPx, sizeof(outPx), &outPxLen) == K93_BEAM_OK &&
                    outPxLen == sizeof(px) && memcmp(px, outPx, sizeof(px)) == 0,
                    @"Beam.STILL_444_TILE_Zlib_roundtrip");

        assertCheck(k93_beam_tile_decode_header(tbuf, tlen, 8u, 8u, &stDec, &cptr, &clen) == K93_BEAM_ERR_BOUNDS,
                    @"Beam.STILL_444_TILE_rejects_OOB");

        K93BeamInputEvent bev;
        memset(&bev, 0, sizeof(bev));
        bev.kind = K93_BEAM_INPUT_KEY; bev.code = 0x1Bu;
        uint8_t bkw[K93_BEAM_INPUT_PAYLOAD_SIZE];
        K93BeamInputEvent bdecEv;
        assertCheck(k93_beam_input_encode(&bev, bkw) == K93_BEAM_OK &&
                    k93_beam_input_decode(bkw, sizeof(bkw), &bdecEv) == K93_BEAM_OK && bdecEv.code == 0x1Bu,
                    @"Beam.16B_INPUT_roundtrip");

        K93BeamPingPong pp = { 50000ull, 50200ull }, ppd;
        uint8_t ppw[K93_BEAM_PING_PAYLOAD_SIZE];
        assertCheck(k93_beam_ping_encode(&pp, ppw) == K93_BEAM_OK &&
                    k93_beam_ping_decode(ppw, sizeof(ppw), &ppd) == K93_BEAM_OK &&
                    k93_beam_rtt_us(ppd.client_ts_us, 52000ull) == 2000ull,
                    @"Beam.PING_PONG_RTT");

        K93BeamModeCtrl mc;
        memset(&mc, 0, sizeof(mc));
        mc.still_444_mode = K93_BEAM_STILL_CTRL_FORCE_NOW;
        mc.target_fps = 60u;
        uint8_t mcw[K93_BEAM_MODE_CTRL_SIZE];
        K93BeamModeCtrl mcd;
        assertCheck(k93_beam_mode_ctrl_encode(&mc, mcw) == K93_BEAM_OK &&
                    k93_beam_mode_ctrl_decode(mcw, sizeof(mcw), &mcd) == K93_BEAM_OK &&
                    mcd.still_444_mode == K93_BEAM_STILL_CTRL_FORCE_NOW,
                    @"Beam.MODE_CTRL_roundtrip");

        K93BeamReassembler reasm;
        assertCheck(k93_beam_reasm_init(&reasm, 8192u) == K93_BEAM_OK, @"Beam.UDP_reassembler_init");
        k93_beam_reasm_free(&reasm);
    }

    /* 7. K93DeskSessionManager & K93PluginRegistry Mutual-Exclusion (10 assertions) */
    @autoreleasepool {
        NSString *regPath = [tmpRoot stringByAppendingPathComponent:@"reg.json"];
        K93KVStore *kv = [[K93KVStore alloc] initWithFilePath:regPath];
        K93PluginRegistry *reg = [[K93PluginRegistry alloc] initWithStore:kv];
        K93DeskSessionManager *mgr = [[K93DeskSessionManager alloc] initWithPluginRegistry:reg];

        assertCheck([reg pluginsInCategory:K93DeskPluginCategoryProtocols].count == 5,
                    @"SessionManager.registers_all_5_protocol_plugins");
        BOOL allOn = YES;
        for (int i = 0; i < (int)K93_DESK_PROTO_COUNT; i++) {
            if (![mgr isProtocolEnabled:(K93DeskProtocolKind)i]) allOn = NO;
        }
        assertCheck(allOn, @"SessionManager.all_5_protocols_default_enabled");

        [mgr setProtocol:K93_DESK_PROTO_RDP enabled:NO];
        assertCheck(![mgr isProtocolEnabled:K93_DESK_PROTO_RDP], @"SessionManager.independent_disable_RDP");

        K93DeskHostProfile rdpProf;
        k93_desk_host_profile_init_preset(&rdpProf, K93_DESK_PRESET_WINDOWS_RDP);
        strncpy(rdpProf.name, "Disabled RDP", sizeof(rdpProf.name) - 1u);
        strncpy(rdpProf.address, "127.0.0.1", sizeof(rdpProf.address) - 1u);
        NSError *disErr = nil;
        BOOL blocked = ![mgr connectToHost:&rdpProf error:&disErr];
        assertCheck(blocked && disErr.code == K93DeskErrorProtocolDisabled,
                    @"SessionManager.blocks_disabled_protocol_with_error");
        assertCheck(!mgr.hasActiveSession && mgr.activeBackend == nil,
                    @"SessionManager.zero_active_backend_when_blocked");

        [mgr setProtocol:K93_DESK_PROTO_RDP enabled:YES];
        assertCheck([mgr isProtocolEnabled:K93_DESK_PROTO_RDP], @"SessionManager.reenable_RDP");

        /* Invalid empty-address profile rejected cleanly */
        K93DeskHostProfile emptyProf;
        k93_desk_host_profile_init_preset(&emptyProf, K93_DESK_PRESET_K93BEAM_LAN);
        NSError *invErr = nil;
        assertCheck(![mgr connectToHost:&emptyProf error:&invErr] && invErr.code == K93DeskErrorInvalidProfile,
                    @"SessionManager.rejects_invalid_empty_host");

        /* Disconnected stats return clean defaults */
        K93DeskSessionStats idleStats = [mgr currentStats];
        assertCheck(idleStats.state == K93_DESK_STATE_DISCONNECTED, @"SessionManager.idle_stats_disconnected");

        /* Disconnect is idempotent */
        [mgr disconnectActiveSession];
        assertCheck(mgr.activeBackend == nil && !mgr.hasActiveSession, @"SessionManager.idempotent_disconnect");

        /* Reset restores all 5 enabled */
        [reg resetAllToDefaults];
        assertCheck([mgr isProtocolEnabled:K93_DESK_PROTO_MOONLIGHT] &&
                    [mgr isProtocolEnabled:K93_DESK_PROTO_BEAM],
                    @"PluginRegistry.resetAllToDefaults");

        /* Honest state machine: closed loopback port transitions CONNECTING -> ERROR -> DISCONNECTED, NEVER LIVE */
        uint16_t closedPort = 0u;
        int probeFd = socket(AF_INET, SOCK_STREAM, 0);
        if (probeFd >= 0) {
            struct sockaddr_in saddr;
            memset(&saddr, 0, sizeof(saddr));
            saddr.sin_family = AF_INET;
            saddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            saddr.sin_port = 0;
            if (bind(probeFd, (struct sockaddr *)&saddr, sizeof(saddr)) == 0) {
                socklen_t slen = sizeof(saddr);
                if (getsockname(probeFd, (struct sockaddr *)&saddr, &slen) == 0) {
                    closedPort = ntohs(saddr.sin_port);
                }
            }
            close(probeFd);
        }

        K93DeskSelfTestStateObserver *obs = [[K93DeskSelfTestStateObserver alloc] init];
        mgr.delegate = obs;

        K93DeskHostProfile closedProf;
        k93_desk_host_profile_init_preset(&closedProf, K93_DESK_PRESET_MACOS_SCREEN_SHARING);
        strncpy(closedProf.name, "Closed Loopback", sizeof(closedProf.name) - 1u);
        strncpy(closedProf.address, "127.0.0.1", sizeof(closedProf.address) - 1u);
        closedProf.port = (closedPort != 0u) ? closedPort : 59999u;

        NSError *connErr = nil;
        BOOL started = [mgr connectToHost:&closedProf error:&connErr];
        BOOL notFakeLiveAtStart = (started && !mgr.isStreaming);
        assertCheck(notFakeLiveAtStart, @"SessionManager.connect_never_fake_LIVE_before_handshake");

        NSDate *waitEnd = [NSDate dateWithTimeIntervalSinceNow:3.5];
        while ([waitEnd timeIntervalSinceNow] > 0.0) {
            if (obs.sawError &&
                obs.sawDisconnectedAfterError &&
                mgr.connectionState == K93_DESK_STATE_DISCONNECTED &&
                mgr.activeBackend == nil &&
                !mgr.hasActiveSession) {
                break;
            }
            usleep(15000);
        }

        assertCheck(obs.sawConnecting && obs.sawError && obs.sawDisconnectedAfterError && !obs.sawStreaming,
                    @"SessionManager.closed_port_CONNECTING_ERROR_DISCONNECTED_never_LIVE");
        assertCheck(!mgr.isStreaming && !mgr.isConnecting && !mgr.hasActiveSession &&
                    mgr.activeBackend == nil && mgr.connectionState == K93_DESK_STATE_DISCONNECTED,
                    @"SessionManager.clean_teardown_after_closed_port_error");
        assertCheck(mgr.lastErrorMessage.length > 0 && mgr.recentConnectionLog.count > 0,
                    @"SessionManager.preserves_lastErrorMessage_and_connectionLog");

        K93DeskHostProfile lastAttempted;
        memset(&lastAttempted, 0, sizeof(lastAttempted));
        BOOL gotLast = [mgr getLastAttemptedProfile:&lastAttempted];
        [mgr clearLastError];
        assertCheck(gotLast && lastAttempted.port == closedProf.port && mgr.lastErrorMessage == nil,
                    @"SessionManager.getLastAttemptedProfile_and_clearLastError");
        mgr.delegate = nil;
    }

    /* 8. UI Shell, Hosts, Canvas, Protocols, Diagnostics, GLES2 & VideoToolbox (18 assertions on main thread) */
    k93_desk_st_run_on_main(^{
    @autoreleasepool {
        NSString *uiStorePath = [tmpRoot stringByAppendingPathComponent:@"ui_hosts.json"];
        NSString *uiRegPath = [tmpRoot stringByAppendingPathComponent:@"ui_reg.json"];
        K93PluginRegistry *uiReg = [[K93PluginRegistry alloc] initWithStore:[[K93KVStore alloc] initWithFilePath:uiRegPath]];
        K93DeskSessionManager *uiMgr = [[K93DeskSessionManager alloc] initWithPluginRegistry:uiReg];
        K93Theme *day = [K93Theme themeForMode:K93ThemeModeDay];
        K93Theme *night = [K93Theme themeForMode:K93ThemeModeNight];

        K93DeskShellViewController *shell = [[K93DeskShellViewController alloc] initWithSessionManager:uiMgr
                                                                                         storeFilePath:uiStorePath
                                                                                                 theme:day];
        shell.view.frame = CGRectMake(0.0f, 0.0f, 1024.0f, 768.0f);
        [shell.view setNeedsLayout];
        [shell.view layoutIfNeeded];

        assertCheck(shell.tabItems.count == 4, @"UI.Shell_has_4_tabs");
        assertCheck(fabs(shell.diagnosticsVC.topContentInset - 76.0) < 0.5,
                    @"UI.Diagnostics_topContentInset_76pt");

        /* First-launch Hosts VC starts cleanly empty (zero fake pre-seeded hosts) */
        assertCheck(k93_desk_host_store_count([shell.hostsVC hostStorePointer]) == 0u,
                    @"UI.Hosts_first_launch_cleanly_empty_0_hosts");
        [shell.hostsVC seedDemoHostsIfEmpty];
        assertCheck(k93_desk_host_store_count([shell.hostsVC hostStorePointer]) >= 5u,
                    @"UI.Hosts_seedDemoHostsIfEmpty_populates_previews");

        [shell selectTabAtIndex:1];
        assertCheck(shell.selectedIndex == 1 && shell.selectedViewController == shell.canvasVC,
                    @"UI.Shell_switches_to_Monitor_tab");
        [shell selectTabAtIndex:2];
        assertCheck(shell.selectedIndex == 2 && shell.selectedViewController == shell.protocolsVC,
                    @"UI.Shell_switches_to_Protocols_tab");
        [shell selectTabAtIndex:3];
        assertCheck(shell.selectedIndex == 3 && shell.selectedViewController == shell.diagnosticsVC,
                    @"UI.Shell_switches_to_Diagnostics_tab");
        [shell selectTabAtIndex:0];

        /* Hosts sheets (Preset Menu + Bitrate Number Picker) */
        K93MenuSheetController *presetMenu = [shell.hostsVC buildPresetPickerMenuForTheme:night];
        assertCheck(presetMenu.actions.count >= 18, @"UI.Hosts_preset_menu_all_17_presets");

        K93DeskHostProfile sampleProf;
        k93_desk_host_profile_init_preset(&sampleProf, K93_DESK_PRESET_VIBEPOLLO);
        K93NumberPickerSheetController *brPicker = [shell.hostsVC buildBitratePickerForProfile:&sampleProf theme:night];
        brPicker.view.frame = CGRectMake(0.0f, 0.0f, 1024.0f, 768.0f);
        [brPicker.view layoutIfNeeded];
        [brPicker incrementValue];
        assertCheck(brPicker.currentValue == 11 && brPicker.minimumValue == 2 && brPicker.maximumValue == 15,
                    @"UI.Hosts_Bitrate_NumberPicker_2_to_15_Mbps");

        /* Clipped frosted backdrop capture & 0 KB post-dismiss release */
        [presetMenu.view setFrame:CGRectMake(0.0f, 0.0f, 1024.0f, 768.0f)];
        [presetMenu.view layoutIfNeeded];
        [presetMenu captureBackdropFromView:shell.view];
        BOOL capOk = (presetMenu.frostedBackdropImageView.image != nil);
        [presetMenu releaseFrostedBackdrop];
        BOOL relOk = (presetMenu.frostedBackdropImageView.image == nil);
        assertCheck(capOk && relOk, @"UI.Overlay_frosted_backdrop_0KB_post_dismiss");

        /* Canvas dual hardware pipeline: H264 DisplayLayer + GLES2 4:4:4 surface */
        assertCheck(shell.canvasVC.h264Decoder != nil && shell.canvasVC.h264Decoder.displayLayer != nil,
                    @"Canvas.H264Decoder_AVSampleBufferDisplayLayer_ready");
        assertCheck(shell.canvasVC.framebufferView != nil && shell.canvasVC.framebufferView.renderer != nil,
                    @"Canvas.GLESFramebufferView_ready");

        BOOL patOk = [shell.canvasVC renderSynthetic444TestPattern];
        assertCheck(patOk && shell.canvasVC.showingGLES444Surface &&
                    shell.canvasVC.framebufferView.renderer.framebufferWidth == 1024 &&
                    shell.canvasVC.framebufferView.renderer.framebufferHeight == 768,
                    @"Canvas.GLES2_1024x768_444_dirty_rect_upload");

        /* Background glFinish() pause/resume safety */
        [shell.canvasVC pauseRenderingForBackground];
        BOOL pausedOk = shell.canvasVC.framebufferView.glesContext.isPaused;
        [shell.canvasVC resumeRenderingFromBackground];
        assertCheck(pausedOk, @"Canvas.background_glFinish_pause_safe");

        /* Direct vs Trackpad mode toggle & zoom reset */
        shell.canvasVC.trackpadMode = YES;
        [shell.canvasVC resetZoomAndPan];
        assertCheck(shell.canvasVC.trackpadMode && fabs(shell.canvasVC.currentZoomScale - 1.0) < 0.01,
                    @"Canvas.trackpad_toggle_and_zoom_reset");

        /* KeyboardAccessoryBar & Bluetooth UIKeyCommand router */
        assertCheck(shell.canvasVC.accessoryBar.items.count >= 24,
                    @"Canvas.KeyboardAccessoryBar_has_ESC_TAB_CTRL_ALT_WIN_CAD_F1_F12");
        assertCheck([shell.canvasVC keyCommands].count >= 30,
                    @"Canvas.Bluetooth_UIKeyCommand_router_bindings");

        /* Kiosk fullscreen toggle hides chrome */
        [shell setChromeHidden:YES animated:NO];
        BOOL chromeWasHidden = shell.chromeHidden;
        [shell setChromeHidden:NO animated:NO];
        assertCheck(chromeWasHidden && !shell.chromeHidden, @"UI.Shell_kiosk_chrome_hide_show");

        /* Theme switch across all controllers */
        [shell applyTheme:night];
        assertCheck(shell.currentTheme.mode == K93ThemeModeNight &&
                    shell.hostsVC.theme.mode == K93ThemeModeNight &&
                    shell.protocolsVC.theme.mode == K93ThemeModeNight,
                    @"UI.Shell_live_theme_propagation");

        /* Protocols tab bitrate picker & switchboard */
        K93NumberPickerSheetController *defBr = [shell.protocolsVC buildDefaultBitratePickerForTheme:night];
        assertCheck(defBr != nil && defBr.minimumValue == 2 && defBr.maximumValue == 15,
                    @"UI.Protocols_default_bitrate_picker");
    }
    });

    /* Cleanup temp directory & trim caches before final Peak RSS check */
    [fm removeItemAtPath:tmpRoot error:nil];
    [[K93MemoryCoordinator sharedCoordinator] handleMemoryTier:K93MemoryTier1];
    [K93GlassAssetFactory clearCache];

    /* 9. Final Peak RSS Budget Assertion (< 28.0 MB) */
    K93MemoryCoordinator *mcFinal = [K93MemoryCoordinator sharedCoordinator];
    double curMB = (double)[mcFinal currentRSSBytes] / (1024.0 * 1024.0);
    double peakMB = (double)[mcFinal peakRSSBytes] / (1024.0 * 1024.0);
    assertCheck(peakMB < 28.0,
                [NSString stringWithFormat:@"MemoryBudget.peak_RSS_under_28MB (peak=%.2f MB, cur=%.2f MB)", peakMB, curMB]);

    printf("SELFTEST_SUMMARY passed=%ld failed=%ld current_rss_mb=%.2f peak_rss_mb=%.2f\n",
           (long)passed, (long)failed, curMB, peakMB);
    fflush(stdout);

    K93DeskSelfTestSummary summary;
    summary.passed = passed;
    summary.failed = failed;
    summary.currentRSSMB = curMB;
    summary.peakRSSMB = peakMB;
    return summary;
}

/* =========================================================================
 * Live 1024x768 1x Preview Renderer (6 PNGs)
 * ========================================================================= */

+ (int)renderPreviewsToDirectory:(NSString *)outDir window:(nullable UIWindow *)window {
    if (outDir.length == 0) {
        fprintf(stderr, "RENDER_PREVIEWS_ERROR: missing output directory\n");
        return 1;
    }

    NSFileManager *fm = [NSFileManager defaultManager];
    NSError *dirErr = nil;
    if (![fm createDirectoryAtPath:outDir withIntermediateDirectories:YES attributes:nil error:&dirErr]) {
        fprintf(stderr, "RENDER_PREVIEWS_ERROR: cannot create %s\n", outDir.UTF8String);
        return 1;
    }

    NSString *tmpRoot = [NSTemporaryDirectory() stringByAppendingPathComponent:
                         [NSString stringWithFormat:@"k93desk_previews_%d", getpid()]];
    [fm createDirectoryAtPath:tmpRoot withIntermediateDirectories:YES attributes:nil error:nil];
    NSString *storePath = [tmpRoot stringByAppendingPathComponent:@"hosts.json"];
    NSString *regPath = [tmpRoot stringByAppendingPathComponent:@"reg.json"];

    const CGRect canvasRect = CGRectMake(0.0f, 0.0f, 1024.0f, 768.0f);
    K93Theme *dayTheme = [K93Theme themeForMode:K93ThemeModeDay];
    K93Theme *nightTheme = [K93Theme themeForMode:K93ThemeModeNight];

    __block int okCount = 0;
    __block int failCount = 0;
    void (^recordPNG)(NSString *, BOOL, NSUInteger) = ^(NSString *fname, BOOL ok, NSUInteger bytes) {
        if (ok && bytes > 2048u) {
            okCount++;
            printf("[PREVIEW PASS] %s (%lu bytes, 1024x768)\n", fname.UTF8String, (unsigned long)bytes);
        } else {
            failCount++;
            printf("[PREVIEW FAIL] %s (ok=%d bytes=%lu)\n", fname.UTF8String, ok, (unsigned long)bytes);
        }
        fflush(stdout);
    };

    K93PluginRegistry *reg = [[K93PluginRegistry alloc] initWithStore:[[K93KVStore alloc] initWithFilePath:regPath]];
    K93DeskSessionManager *mgr = [[K93DeskSessionManager alloc] initWithPluginRegistry:reg];

    /* 01_hosts_day.png: Saved Hosts 2-column grid in Day Paper theme */
    @autoreleasepool {
        [K93GlassAssetFactory prebakeAssetsForTheme:dayTheme];
        UIView *stage = [[UIView alloc] initWithFrame:canvasRect];
        stage.backgroundColor = dayTheme.canvasColor;
        if (window) [window addSubview:stage];

        K93DeskShellViewController *shell = [[K93DeskShellViewController alloc] initWithSessionManager:mgr
                                                                                         storeFilePath:storePath
                                                                                                 theme:dayTheme];
        [shell beginAppearanceTransition:YES animated:NO];
        shell.view.frame = canvasRect;
        [stage addSubview:shell.view];
        [shell endAppearanceTransition];
        [shell selectTabAtIndex:0];
        [shell.hostsVC seedDemoHostsIfEmpty];
        [shell.view setNeedsLayout];
        [shell.view layoutIfNeeded];
        k93_desk_st_tick_runloop(0.08);

        NSUInteger bytes = 0;
        NSString *p = [outDir stringByAppendingPathComponent:@"01_hosts_day.png"];
        BOOL ok = k93_desk_st_save_view_png(stage, p, &bytes);
        [shell beginAppearanceTransition:NO animated:NO];
        [shell.view removeFromSuperview];
        [shell endAppearanceTransition];
        [stage removeFromSuperview];
        recordPNG(@"01_hosts_day.png", ok, bytes);
    }

    /* 02_hosts_night_presets.png: Night IPS Hosts grid + frosted Add Host Preset menu */
    @autoreleasepool {
        [K93GlassAssetFactory prebakeAssetsForTheme:nightTheme];
        UIView *stage = [[UIView alloc] initWithFrame:canvasRect];
        stage.backgroundColor = nightTheme.canvasColor;
        if (window) [window addSubview:stage];

        K93DeskShellViewController *shell = [[K93DeskShellViewController alloc] initWithSessionManager:mgr
                                                                                         storeFilePath:storePath
                                                                                                 theme:nightTheme];
        [shell beginAppearanceTransition:YES animated:NO];
        shell.view.frame = canvasRect;
        [stage addSubview:shell.view];
        [shell endAppearanceTransition];
        [shell selectTabAtIndex:0];
        [shell.hostsVC seedDemoHostsIfEmpty];
        [shell.view setNeedsLayout];
        [shell.view layoutIfNeeded];
        k93_desk_st_tick_runloop(0.06);

        K93MenuSheetController *menu = [shell.hostsVC buildPresetPickerMenuForTheme:nightTheme];
        [menu setAnchorView:stage rect:CGRectMake(canvasRect.size.width - 124.0f, 84.0f, 108.0f, 36.0f)];
        [menu beginAppearanceTransition:YES animated:NO];
        menu.view.frame = canvasRect;
        [stage addSubview:menu.view];
        [menu endAppearanceTransition];
        [menu.view setNeedsLayout];
        [menu.view layoutIfNeeded];
        [menu captureBackdropFromView:shell.view];
        menu.scrimControl.alpha = 1.0f;
        menu.cardContainerView.alpha = 1.0f;
        menu.cardContainerView.transform = CGAffineTransformIdentity;
        k93_desk_st_tick_runloop(0.06);

        NSUInteger bytes = 0;
        NSString *p = [outDir stringByAppendingPathComponent:@"02_hosts_night_presets.png"];
        BOOL ok = k93_desk_st_save_view_png(stage, p, &bytes);
        [menu releaseFrostedBackdrop];
        [menu beginAppearanceTransition:NO animated:NO];
        [menu.view removeFromSuperview];
        [menu endAppearanceTransition];
        [shell beginAppearanceTransition:NO animated:NO];
        [shell.view removeFromSuperview];
        [shell endAppearanceTransition];
        [stage removeFromSuperview];
        recordPNG(@"02_hosts_night_presets.png", ok, bytes);
    }

    /* 03_monitor_444_canvas.png: Monitor tab with live GLES2 4:4:4 surface + HUD + Toolbar + KeyBar */
    @autoreleasepool {
        [K93GlassAssetFactory prebakeAssetsForTheme:nightTheme];
        UIView *stage = [[UIView alloc] initWithFrame:canvasRect];
        stage.backgroundColor = nightTheme.canvasColor;
        if (window) [window addSubview:stage];

        K93DeskShellViewController *shell = [[K93DeskShellViewController alloc] initWithSessionManager:mgr
                                                                                         storeFilePath:storePath
                                                                                                 theme:nightTheme];
        [shell beginAppearanceTransition:YES animated:NO];
        shell.view.frame = canvasRect;
        [stage addSubview:shell.view];
        [shell endAppearanceTransition];
        [shell selectTabAtIndex:1];
        [shell.canvasVC renderSynthetic444TestPattern];
        shell.canvasVC.virtualKeyboardVisible = YES;
        shell.canvasVC.accessoryBar.hidden = NO;
        [shell.view setNeedsLayout];
        [shell.view layoutIfNeeded];
        k93_desk_st_tick_runloop(0.08);

        /* Composite live GLES2 glReadPixels image behind UI chrome so CAEAGLLayer is crisp */
        UIImage *glImg = [shell.canvasVC snapshotGLESFramebuffer];
        UIImageView *glOverlay = nil;
        if (glImg) {
            CGRect fbRect = [shell.canvasVC.framebufferView convertRect:shell.canvasVC.framebufferView.bounds toView:stage];
            glOverlay = [[UIImageView alloc] initWithFrame:fbRect];
            glOverlay.image = glImg;
            glOverlay.contentMode = UIViewContentModeScaleToFill;
            [shell.canvasVC.view insertSubview:glOverlay aboveSubview:shell.canvasVC.framebufferView];
        }

        NSUInteger bytes = 0;
        NSString *p = [outDir stringByAppendingPathComponent:@"03_monitor_444_canvas.png"];
        BOOL ok = (glImg != nil) && k93_desk_st_save_view_png(stage, p, &bytes);
        [glOverlay removeFromSuperview];
        [shell.canvasVC pauseRenderingForBackground];
        [shell beginAppearanceTransition:NO animated:NO];
        [shell.view removeFromSuperview];
        [shell endAppearanceTransition];
        [stage removeFromSuperview];
        recordPNG(@"03_monitor_444_canvas.png", ok, bytes);
    }

    /* 04_protocols_switchboard.png: Protocol Switchboard with 5 independent engine switches */
    @autoreleasepool {
        [K93GlassAssetFactory prebakeAssetsForTheme:dayTheme];
        UIView *stage = [[UIView alloc] initWithFrame:canvasRect];
        stage.backgroundColor = dayTheme.canvasColor;
        if (window) [window addSubview:stage];

        K93DeskShellViewController *shell = [[K93DeskShellViewController alloc] initWithSessionManager:mgr
                                                                                         storeFilePath:storePath
                                                                                                 theme:dayTheme];
        [shell beginAppearanceTransition:YES animated:NO];
        shell.view.frame = canvasRect;
        [stage addSubview:shell.view];
        [shell endAppearanceTransition];
        [shell selectTabAtIndex:2];
        [shell.protocolsVC refreshState];
        [shell.view setNeedsLayout];
        [shell.view layoutIfNeeded];
        k93_desk_st_tick_runloop(0.08);

        NSUInteger bytes = 0;
        NSString *p = [outDir stringByAppendingPathComponent:@"04_protocols_switchboard.png"];
        BOOL ok = k93_desk_st_save_view_png(stage, p, &bytes);
        [shell beginAppearanceTransition:NO animated:NO];
        [shell.view removeFromSuperview];
        [shell endAppearanceTransition];
        [stage removeFromSuperview];
        recordPNG(@"04_protocols_switchboard.png", ok, bytes);
    }

    /* 05_bitrate_number_picker.png: Night IPS K93NumberPickerSheetController (2-15 Mbps) */
    @autoreleasepool {
        [K93GlassAssetFactory prebakeAssetsForTheme:nightTheme];
        UIView *stage = [[UIView alloc] initWithFrame:canvasRect];
        stage.backgroundColor = nightTheme.canvasColor;
        if (window) [window addSubview:stage];

        K93DeskShellViewController *shell = [[K93DeskShellViewController alloc] initWithSessionManager:mgr
                                                                                         storeFilePath:storePath
                                                                                                 theme:nightTheme];
        [shell beginAppearanceTransition:YES animated:NO];
        shell.view.frame = canvasRect;
        [stage addSubview:shell.view];
        [shell endAppearanceTransition];
        [shell selectTabAtIndex:2];
        [shell.view setNeedsLayout];
        [shell.view layoutIfNeeded];
        k93_desk_st_tick_runloop(0.06);

        K93NumberPickerSheetController *picker = [shell.protocolsVC buildDefaultBitratePickerForTheme:nightTheme];
        [picker beginAppearanceTransition:YES animated:NO];
        picker.view.frame = canvasRect;
        [stage addSubview:picker.view];
        [picker endAppearanceTransition];
        [picker.view setNeedsLayout];
        [picker.view layoutIfNeeded];
        [picker captureBackdropFromView:shell.view];
        picker.scrimControl.alpha = 1.0f;
        picker.cardContainerView.alpha = 1.0f;
        picker.cardContainerView.transform = CGAffineTransformIdentity;
        k93_desk_st_tick_runloop(0.06);

        NSUInteger bytes = 0;
        NSString *p = [outDir stringByAppendingPathComponent:@"05_bitrate_number_picker.png"];
        BOOL ok = k93_desk_st_save_view_png(stage, p, &bytes);
        [picker releaseFrostedBackdrop];
        [picker beginAppearanceTransition:NO animated:NO];
        [picker.view removeFromSuperview];
        [picker endAppearanceTransition];
        [shell beginAppearanceTransition:NO animated:NO];
        [shell.view removeFromSuperview];
        [shell endAppearanceTransition];
        [stage removeFromSuperview];
        recordPNG(@"05_bitrate_number_picker.png", ok, bytes);
    }

    /* 06_diagnostics_immortal_tls.png: Diagnostics tab with 76pt topContentInset & Mbed TLS CA info */
    @autoreleasepool {
        [K93GlassAssetFactory prebakeAssetsForTheme:dayTheme];
        UIView *stage = [[UIView alloc] initWithFrame:canvasRect];
        stage.backgroundColor = dayTheme.canvasColor;
        if (window) [window addSubview:stage];

        K93DeskShellViewController *shell = [[K93DeskShellViewController alloc] initWithSessionManager:mgr
                                                                                         storeFilePath:storePath
                                                                                                 theme:dayTheme];
        [shell beginAppearanceTransition:YES animated:NO];
        shell.view.frame = canvasRect;
        [stage addSubview:shell.view];
        [shell endAppearanceTransition];
        [shell selectTabAtIndex:3];
        shell.diagnosticsVC.topContentInset = 76.0f;
        [shell.diagnosticsVC refreshMetrics];
        [shell.view setNeedsLayout];
        [shell.view layoutIfNeeded];
        k93_desk_st_tick_runloop(0.08);

        NSUInteger bytes = 0;
        NSString *p = [outDir stringByAppendingPathComponent:@"06_diagnostics_immortal_tls.png"];
        BOOL ok = k93_desk_st_save_view_png(stage, p, &bytes);
        [shell beginAppearanceTransition:NO animated:NO];
        [shell.view removeFromSuperview];
        [shell endAppearanceTransition];
        [stage removeFromSuperview];
        recordPNG(@"06_diagnostics_immortal_tls.png", ok, bytes);
    }

    [fm removeItemAtPath:tmpRoot error:nil];
    [K93GlassAssetFactory clearCache];
    printf("RENDER_PREVIEWS_DONE passed=%d failed=%d dir=%s\n", okCount, failCount, outDir.UTF8String);
    fflush(stdout);
    return (failCount == 0 && okCount == 6) ? 0 : 1;
}

@end
