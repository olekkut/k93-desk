#ifndef K93_DESK_PROTOCOL_H
#define K93_DESK_PROTOCOL_H

/*
 * K93DeskProtocol.h
 * K93Desk v1.3.0 - Shared Pure-C99 & Objective-C Protocol Types
 *
 * Target: Apple iPad 2 (iPad2,4, armv7, iOS 8.4.1, 1024x768 1x IPS LCD)
 * Strict pure-C99 header: zero Apple/ObjC dependencies, safe to include from
 * both host-compiled C99 backends/tests and armv7 Objective-C ARC modules.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * Version & iPad 2 Native Geometry, Stream Envelope & Field Limits
 * ========================================================================= */

#define K93_DESK_VERSION_MAJOR          1u
#define K93_DESK_VERSION_MINOR          3u
#define K93_DESK_VERSION_PATCH          0u
#define K93_DESK_VERSION_STRING         "1.3.0"

#define K93_DESK_DEFAULT_WIDTH          1024u
#define K93_DESK_DEFAULT_HEIGHT         768u
#define K93_DESK_MIN_FRAME_WIDTH        320u
#define K93_DESK_MIN_FRAME_HEIGHT       240u
#define K93_DESK_MAX_FRAME_WIDTH        2048u
#define K93_DESK_MAX_FRAME_HEIGHT       2048u

#define K93_DESK_DEFAULT_FPS            30u
#define K93_DESK_MAX_FPS                60u
#define K93_DESK_DEFAULT_IDLE_FPS       3u

#define K93_DESK_MIN_BITRATE_KBPS       2000u
#define K93_DESK_DEFAULT_BITRATE_KBPS   6000u
#define K93_DESK_MAX_BITRATE_KBPS       15000u

#define K93_DESK_MAX_UTF8_TEXT          64u
#define K93_DESK_MODE_NAME_MAX          48u
#define K93_DESK_STATUS_MSG_MAX         160u

#define K93_DESK_HOST_ID_MAX            48u
#define K93_DESK_HOST_NAME_MAX          64u
#define K93_DESK_HOST_ADDR_MAX          128u
#define K93_DESK_HOST_MAC_MAX           24u
#define K93_DESK_HOST_USER_MAX          64u
#define K93_DESK_HOST_DOMAIN_MAX        64u
#define K93_DESK_HOST_CRED_MAX          128u
#define K93_DESK_HOST_RELAY_MAX         128u
#define K93_DESK_CERT_FP_HEX_MAX        65u

/* Canonical Default Protocol Ports */
#define K93_DESK_PORT_MOONLIGHT         47989u
#define K93_DESK_PORT_MOONLIGHT_HTTPS   47984u
#define K93_DESK_PORT_RDP               3389u
#define K93_DESK_PORT_VNC               5900u
#define K93_DESK_PORT_RUSTDESK_HBBS     21116u
#define K93_DESK_PORT_RUSTDESK_DIRECT   21118u
#define K93_DESK_PORT_BEAM              49300u
#define K93_DESK_PORT_WOL               9u

/* =========================================================================
 * Protocol Kinds, Host Presets & Connection Lifecycle States
 * ========================================================================= */

typedef enum K93DeskProtocolKind {
    K93_DESK_PROTO_MOONLIGHT = 0,
    K93_DESK_PROTO_RDP       = 1,
    K93_DESK_PROTO_VNC       = 2,
    K93_DESK_PROTO_RUSTDESK  = 3,
    K93_DESK_PROTO_BEAM      = 4,
    K93_DESK_PROTO_COUNT     = 5
} K93DeskProtocolKind;

typedef enum K93DeskHostPreset {
    K93_DESK_PRESET_VIBEPOLLO            = 0,
    K93_DESK_PRESET_FOUNDATION_SUNSHINE  = 1,
    K93_DESK_PRESET_SUNSHINE_APOLLO      = 2,
    K93_DESK_PRESET_WOLF                 = 3,
    K93_DESK_PRESET_WINDOWS_RDP          = 4,
    K93_DESK_PRESET_MAC_RDP              = 5,
    K93_DESK_PRESET_CLAWTANK             = 6,
    K93_DESK_PRESET_HYPR_RDP             = 7,
    K93_DESK_PRESET_WAYDESK              = 8,
    K93_DESK_PRESET_WAYSHARE             = 9,
    K93_DESK_PRESET_WAYVNC               = 10,
    K93_DESK_PRESET_PIKVM                = 11,
    K93_DESK_PRESET_TIGERVNC             = 12,
    K93_DESK_PRESET_MACOS_SCREEN_SHARING = 13,
    K93_DESK_PRESET_RUSTDESK_OSS         = 14,
    K93_DESK_PRESET_SUBNETDESK           = 15,
    K93_DESK_PRESET_K93BEAM_LAN          = 16,
    K93_DESK_PRESET_COUNT                = 17
} K93DeskHostPreset;

typedef enum K93DeskConnectionState {
    K93_DESK_STATE_DISCONNECTED  = 0,
    K93_DESK_STATE_CONNECTING    = 1,
    K93_DESK_STATE_PAIRING       = 2,
    K93_DESK_STATE_STREAMING     = 3,
    K93_DESK_STATE_RECONNECTING  = 4,
    K93_DESK_STATE_ERROR         = 5
} K93DeskConnectionState;

/* =========================================================================
 * Video, Dirty-Rect Framebuffer & Audio Payloads
 * ========================================================================= */

typedef enum K93DeskVideoFormat {
    K93_DESK_VIDEO_H264_ANNEXB = 0, /* 0x000001 / 0x00000001 start-code delimited NALUs */
    K93_DESK_VIDEO_H264_AVCC   = 1  /* 4-byte big-endian length-prefixed NALUs */
} K93DeskVideoFormat;

typedef enum K93DeskVideoFrameFlags {
    K93_DESK_VIDEO_FLAG_NONE          = 0u,
    K93_DESK_VIDEO_FLAG_KEYFRAME      = (1u << 0),
    K93_DESK_VIDEO_FLAG_HAS_SPSPPS    = (1u << 1),
    K93_DESK_VIDEO_FLAG_DISCONTINUITY = (1u << 2)
} K93DeskVideoFrameFlags;

typedef struct K93DeskVideoFrame {
    const uint8_t     *data;
    size_t             length;
    K93DeskVideoFormat format;
    uint64_t           pts_us;
    uint32_t           frame_index;
    uint16_t           width;
    uint16_t           height;
    uint32_t           flags;
    bool               is_keyframe;
} K93DeskVideoFrame;

typedef enum K93DeskPixelFormat {
    K93_DESK_PIXFMT_RGBA8  = 0,
    K93_DESK_PIXFMT_BGRA8  = 1,
    K93_DESK_PIXFMT_RGB565 = 2
} K93DeskPixelFormat;

typedef struct K93DeskDirtyRect {
    uint16_t           x;
    uint16_t           y;
    uint16_t           width;
    uint16_t           height;
    uint16_t           fb_width;
    uint16_t           fb_height;
    const uint8_t     *pixels;
    size_t             stride_bytes;
    size_t             data_len;
    K93DeskPixelFormat pixel_format;
    bool               is_full_frame;
    bool               is_still_refinement;
} K93DeskDirtyRect;

typedef struct K93DeskAudioPacket {
    const uint8_t *pcm_bytes;   /* Interleaved signed 16-bit little-endian PCM */
    size_t         byte_length;
    uint32_t       sample_rate; /* 48000 or 44100 Hz */
    uint8_t        channels;    /* 2 (stereo) or 1 (mono) */
    uint64_t       pts_us;
} K93DeskAudioPacket;

/* =========================================================================
 * Unified Input Events (Direct Touch, Trackpad, Keyboard, Accessory Bar)
 * ========================================================================= */

typedef enum K93DeskInputKind {
    K93_DESK_INPUT_POINTER_ABS    = 0,
    K93_DESK_INPUT_POINTER_REL    = 1,
    K93_DESK_INPUT_POINTER_BUTTON = 2,
    K93_DESK_INPUT_POINTER_WHEEL  = 3,
    K93_DESK_INPUT_KEY            = 4,
    K93_DESK_INPUT_TEXT_UTF8      = 5,
    K93_DESK_INPUT_SPECIAL_COMBO  = 6,
    K93_DESK_INPUT_CLIPBOARD      = 7
} K93DeskInputKind;

typedef enum K93DeskMouseButton {
    K93_DESK_BTN_NONE   = 0u,
    K93_DESK_BTN_LEFT   = (1u << 0),
    K93_DESK_BTN_RIGHT  = (1u << 1),
    K93_DESK_BTN_MIDDLE = (1u << 2),
    K93_DESK_BTN_BACK   = (1u << 3),
    K93_DESK_BTN_FWD    = (1u << 4)
} K93DeskMouseButton;

typedef enum K93DeskKeyModifier {
    K93_DESK_MOD_NONE  = 0u,
    K93_DESK_MOD_SHIFT = (1u << 0),
    K93_DESK_MOD_CTRL  = (1u << 1),
    K93_DESK_MOD_ALT   = (1u << 2),
    K93_DESK_MOD_SUPER = (1u << 3),
    K93_DESK_MOD_CAPS  = (1u << 4)
} K93DeskKeyModifier;

typedef enum K93DeskSpecialCombo {
    K93_DESK_COMBO_NONE          = 0,
    K93_DESK_COMBO_CTRL_ALT_DEL  = 1,
    K93_DESK_COMBO_ALT_TAB       = 2,
    K93_DESK_COMBO_WIN_KEY       = 3,
    K93_DESK_COMBO_ESC           = 4,
    K93_DESK_COMBO_PRINT_SCREEN  = 5,
    K93_DESK_COMBO_CTRL_C        = 6,
    K93_DESK_COMBO_CTRL_V        = 7
} K93DeskSpecialCombo;

typedef struct K93DeskInputEvent {
    K93DeskInputKind    kind;
    int32_t             x;              /* Absolute X in desktop coordinates */
    int32_t             y;              /* Absolute Y in desktop coordinates */
    uint16_t            desktop_width;  /* Reference desktop width (0 -> 1024) */
    uint16_t            desktop_height; /* Reference desktop height (0 -> 768) */
    int32_t             dx;             /* Relative delta X (trackpad mode) */
    int32_t             dy;             /* Relative delta Y (trackpad mode) */
    int16_t             wheel_x;        /* Horizontal scroll clicks/units */
    int16_t             wheel_y;        /* Vertical scroll clicks (positive = up) */
    uint8_t             button_mask;    /* Bitmask of K93DeskMouseButton */
    uint8_t             button_changed; /* Single K93DeskMouseButton changed */
    bool                pressed;        /* true = press/down, false = release/up */
    uint16_t            scancode;       /* AT/RDP scan code */
    bool                key_extended;   /* true for E0 extended scancodes */
    uint32_t            keysym;         /* X11 keysym (VNC/RFB & RustDesk) */
    uint16_t            vk_code;        /* Windows Virtual-Key code (Moonlight/RDP) */
    uint8_t             modifiers;      /* Bitmask of K93DeskKeyModifier */
    K93DeskSpecialCombo combo;          /* For K93_DESK_INPUT_SPECIAL_COMBO */
    char                utf8_text[K93_DESK_MAX_UTF8_TEXT];
    uint8_t             utf8_len;
} K93DeskInputEvent;

/* =========================================================================
 * Live Session Telemetry Snapshot
 * ========================================================================= */

typedef struct K93DeskSessionStats {
    K93DeskProtocolKind    protocol;
    K93DeskConnectionState state;
    float                  fps;
    uint32_t               bitrate_kbps;
    float                  rtt_ms;
    uint64_t               dropped_frames;
    float                  decode_ms;
    uint64_t               frames_received;
    uint64_t               frames_decoded;
    uint64_t               dirty_rects_received;
    uint64_t               bytes_received;
    uint64_t               bytes_sent;
    uint16_t               video_width;
    uint16_t               video_height;
    bool                   is_still_444;
    bool                   using_h264;
    bool                   is_wired_usb;
    bool                   is_tls_encrypted;
    char                   mode_name[K93_DESK_MODE_NAME_MAX];
    char                   status_message[K93_DESK_STATUS_MSG_MAX];
    float                  upload_ms;
    uint64_t               still444_tiles;
} K93DeskSessionStats;

/* Pure-C99 mirror of K93DeskErrorCode (K93DeskBackendProtocol.h) */
typedef enum K93DeskErrorCodeC {
    K93_DESK_ERR_INVALID_PROFILE      = 1001,
    K93_DESK_ERR_PROTOCOL_DISABLED    = 1002,
    K93_DESK_ERR_UNSUPPORTED_PROTOCOL = 1003,
    K93_DESK_ERR_CONNECTION_FAILED    = 1004,
    K93_DESK_ERR_TLS_FAILED           = 1005,
    K93_DESK_ERR_AUTH_FAILED          = 1006,
    K93_DESK_ERR_PROTOCOL_VIOLATION   = 1007,
    K93_DESK_ERR_NOT_CONNECTED        = 1008,
    K93_DESK_ERR_OUT_OF_MEMORY        = 1009,
    K93_DESK_ERR_TIMEOUT              = 1010,
    K93_DESK_ERR_CREDENTIALS_REQUIRED = 1011,
    K93_DESK_ERR_PAIRING_REQUIRED     = 1012,
    K93_DESK_ERR_TLS_MISMATCH         = 1013,
    K93_DESK_ERR_STARTTLS_FAILED      = 1014
} K93DeskErrorCodeC;

/* =========================================================================
 * Host Profile & Global Settings Data Models
 * ========================================================================= */

typedef struct K93DeskHostProfile {
    char                id[K93_DESK_HOST_ID_MAX];
    char                name[K93_DESK_HOST_NAME_MAX];
    char                address[K93_DESK_HOST_ADDR_MAX];
    uint16_t            port;
    K93DeskProtocolKind protocol;
    K93DeskHostPreset   preset;
    uint16_t            width;
    uint16_t            height;
    uint8_t             fps;
    uint32_t            bitrate_kbps;
    bool                wired_usb_loopback;
    uint16_t            usb_loopback_port;
    uint16_t            vnc_companion_port;
    char                mac_address[K93_DESK_HOST_MAC_MAX];
    char                username[K93_DESK_HOST_USER_MAX];
    char                domain[K93_DESK_HOST_DOMAIN_MAX];
    char                credential_key[K93_DESK_HOST_CRED_MAX]; /* Never log */
    char                relay_host[K93_DESK_HOST_RELAY_MAX];
    uint16_t            relay_port;
    char                cert_fingerprint_sha256[K93_DESK_CERT_FP_HEX_MAX];
    bool                tls_enabled;
    bool                tls_allow_tofu;
    bool                audio_enabled;
    bool                adaptive_idle_dropper;
    bool                still_444_refinement;
    uint8_t             idle_fps;
    int64_t             last_connected_ts;
    bool                is_favorite;
} K93DeskHostProfile;

typedef struct K93DeskGlobalSettings {
    uint16_t default_width;
    uint16_t default_height;
    uint8_t  default_fps;
    uint32_t default_bitrate_kbps;
    bool     wired_usb_mode;
    bool     adaptive_idle_dropper;
    bool     still_444_enabled;
    bool     tls_tofu_enabled;
    bool     trackpad_mode_default;
    bool     kiosk_fullscreen_default;
    bool     protocol_enabled[K93_DESK_PROTO_COUNT];
} K93DeskGlobalSettings;

/* =========================================================================
 * Pure-C99 Inline Metadata & Preset Helpers (Zero Link Dependencies)
 * ========================================================================= */

#if defined(__GNUC__) || defined(__clang__)
#define K93_DESK_INLINE static inline __attribute__((unused))
#else
#define K93_DESK_INLINE static inline
#endif

K93_DESK_INLINE const char *k93_desk_protocol_name(K93DeskProtocolKind kind) {
    switch (kind) {
        case K93_DESK_PROTO_MOONLIGHT: return "Moonlight";
        case K93_DESK_PROTO_RDP:       return "RDP";
        case K93_DESK_PROTO_VNC:       return "VNC";
        case K93_DESK_PROTO_RUSTDESK:  return "RustDesk";
        case K93_DESK_PROTO_BEAM:      return "K93Beam";
        default:                       return "Unknown";
    }
}

K93_DESK_INLINE const char *k93_desk_protocol_id(K93DeskProtocolKind kind) {
    switch (kind) {
        case K93_DESK_PROTO_MOONLIGHT: return "k93desk.proto.moonlight";
        case K93_DESK_PROTO_RDP:       return "k93desk.proto.rdp";
        case K93_DESK_PROTO_VNC:       return "k93desk.proto.vnc";
        case K93_DESK_PROTO_RUSTDESK:  return "k93desk.proto.rustdesk";
        case K93_DESK_PROTO_BEAM:      return "k93desk.proto.beam";
        default:                       return "k93desk.proto.unknown";
    }
}

K93_DESK_INLINE uint16_t k93_desk_protocol_default_port(K93DeskProtocolKind kind) {
    switch (kind) {
        case K93_DESK_PROTO_MOONLIGHT: return K93_DESK_PORT_MOONLIGHT;
        case K93_DESK_PROTO_RDP:       return K93_DESK_PORT_RDP;
        case K93_DESK_PROTO_VNC:       return K93_DESK_PORT_VNC;
        case K93_DESK_PROTO_RUSTDESK:  return K93_DESK_PORT_RUSTDESK_DIRECT;
        case K93_DESK_PROTO_BEAM:      return K93_DESK_PORT_BEAM;
        default:                       return 0u;
    }
}

K93_DESK_INLINE const char *k93_desk_state_name(K93DeskConnectionState state) {
    switch (state) {
        case K93_DESK_STATE_DISCONNECTED: return "Disconnected";
        case K93_DESK_STATE_CONNECTING:   return "Connecting";
        case K93_DESK_STATE_PAIRING:      return "Pairing";
        case K93_DESK_STATE_STREAMING:    return "Streaming";
        case K93_DESK_STATE_RECONNECTING: return "Reconnecting";
        case K93_DESK_STATE_ERROR:        return "Error";
        default:                          return "Unknown";
    }
}

K93_DESK_INLINE const char *k93_desk_preset_name(K93DeskHostPreset preset) {
    switch (preset) {
        case K93_DESK_PRESET_VIBEPOLLO:            return "Vibepollo";
        case K93_DESK_PRESET_FOUNDATION_SUNSHINE:  return "Foundation-Sunshine (USB)";
        case K93_DESK_PRESET_SUNSHINE_APOLLO:      return "Sunshine / Apollo";
        case K93_DESK_PRESET_WOLF:                 return "Wolf";
        case K93_DESK_PRESET_WINDOWS_RDP:          return "Windows RDP";
        case K93_DESK_PRESET_MAC_RDP:              return "macrdp";
        case K93_DESK_PRESET_CLAWTANK:             return "ClawTank";
        case K93_DESK_PRESET_HYPR_RDP:             return "hypr-rdp";
        case K93_DESK_PRESET_WAYDESK:              return "Waydesk";
        case K93_DESK_PRESET_WAYSHARE:             return "Wayshare";
        case K93_DESK_PRESET_WAYVNC:               return "wayvnc";
        case K93_DESK_PRESET_PIKVM:                return "Pi-KVM";
        case K93_DESK_PRESET_TIGERVNC:             return "TigerVNC";
        case K93_DESK_PRESET_MACOS_SCREEN_SHARING: return "macOS Screen Sharing";
        case K93_DESK_PRESET_RUSTDESK_OSS:         return "RustDesk OSS";
        case K93_DESK_PRESET_SUBNETDESK:           return "SubnetDesk (LAN)";
        case K93_DESK_PRESET_K93BEAM_LAN:          return "K93Beam LAN";
        default:                                   return "Custom";
    }
}

K93_DESK_INLINE K93DeskProtocolKind k93_desk_preset_protocol(K93DeskHostPreset preset) {
    switch (preset) {
        case K93_DESK_PRESET_VIBEPOLLO:
        case K93_DESK_PRESET_FOUNDATION_SUNSHINE:
        case K93_DESK_PRESET_SUNSHINE_APOLLO:
        case K93_DESK_PRESET_WOLF:
            return K93_DESK_PROTO_MOONLIGHT;

        case K93_DESK_PRESET_WINDOWS_RDP:
        case K93_DESK_PRESET_MAC_RDP:
        case K93_DESK_PRESET_CLAWTANK:
        case K93_DESK_PRESET_HYPR_RDP:
        case K93_DESK_PRESET_WAYDESK:
        case K93_DESK_PRESET_WAYSHARE:
            return K93_DESK_PROTO_RDP;

        case K93_DESK_PRESET_WAYVNC:
        case K93_DESK_PRESET_PIKVM:
        case K93_DESK_PRESET_TIGERVNC:
        case K93_DESK_PRESET_MACOS_SCREEN_SHARING:
            return K93_DESK_PROTO_VNC;

        case K93_DESK_PRESET_RUSTDESK_OSS:
        case K93_DESK_PRESET_SUBNETDESK:
            return K93_DESK_PROTO_RUSTDESK;

        case K93_DESK_PRESET_K93BEAM_LAN:
        default:
            return K93_DESK_PROTO_BEAM;
    }
}

K93_DESK_INLINE const char *k93_desk_error_code_name(int code) {
    switch (code) {
        case K93_DESK_ERR_INVALID_PROFILE:      return "invalid_profile";
        case K93_DESK_ERR_PROTOCOL_DISABLED:    return "protocol_disabled";
        case K93_DESK_ERR_UNSUPPORTED_PROTOCOL: return "unsupported_protocol";
        case K93_DESK_ERR_CONNECTION_FAILED:    return "connection_failed";
        case K93_DESK_ERR_TLS_FAILED:           return "tls_failed";
        case K93_DESK_ERR_AUTH_FAILED:          return "auth_failed";
        case K93_DESK_ERR_PROTOCOL_VIOLATION:   return "protocol_violation";
        case K93_DESK_ERR_NOT_CONNECTED:        return "not_connected";
        case K93_DESK_ERR_OUT_OF_MEMORY:        return "out_of_memory";
        case K93_DESK_ERR_TIMEOUT:              return "timeout";
        case K93_DESK_ERR_CREDENTIALS_REQUIRED: return "credentials_required";
        case K93_DESK_ERR_PAIRING_REQUIRED:     return "pairing_required";
        case K93_DESK_ERR_TLS_MISMATCH:         return "tls_mismatch";
        case K93_DESK_ERR_STARTTLS_FAILED:      return "starttls_failed";
        default:                                return "unknown";
    }
}

K93_DESK_INLINE bool k93_desk_protocol_default_tls(K93DeskProtocolKind kind) {
    switch (kind) {
        case K93_DESK_PROTO_BEAM:
            return false;
        case K93_DESK_PROTO_MOONLIGHT:
        case K93_DESK_PROTO_RDP:
        case K93_DESK_PROTO_VNC:
        case K93_DESK_PROTO_RUSTDESK:
        default:
            return true;
    }
}

K93_DESK_INLINE bool k93_desk_preset_default_tls(K93DeskHostPreset preset) {
    switch (preset) {
        case K93_DESK_PRESET_K93BEAM_LAN:
        case K93_DESK_PRESET_MACOS_SCREEN_SHARING:
            return false;
        default:
            return true;
    }
}

K93_DESK_INLINE uint16_t k93_desk_preset_default_port(K93DeskHostPreset preset) {
    if (preset == K93_DESK_PRESET_RUSTDESK_OSS) {
        return K93_DESK_PORT_RUSTDESK_HBBS;
    }
    if (preset == K93_DESK_PRESET_SUBNETDESK) {
        return K93_DESK_PORT_RUSTDESK_DIRECT;
    }
    return k93_desk_protocol_default_port(k93_desk_preset_protocol(preset));
}

K93_DESK_INLINE void k93_desk_host_profile_init_preset(K93DeskHostProfile *out,
                                                       K93DeskHostPreset preset) {
    if (!out) {
        return;
    }
    memset(out, 0, sizeof(*out));
    if ((int)preset < 0 || preset >= K93_DESK_PRESET_COUNT) {
        preset = K93_DESK_PRESET_K93BEAM_LAN;
    }
    out->preset = preset;
    out->protocol = k93_desk_preset_protocol(preset);
    out->port = k93_desk_preset_default_port(preset);
    out->width = K93_DESK_DEFAULT_WIDTH;
    out->height = K93_DESK_DEFAULT_HEIGHT;
    out->fps = K93_DESK_DEFAULT_FPS;
    out->bitrate_kbps = K93_DESK_DEFAULT_BITRATE_KBPS;
    out->idle_fps = K93_DESK_DEFAULT_IDLE_FPS;
    out->tls_enabled = k93_desk_preset_default_tls(preset);
    out->tls_allow_tofu = true;
    out->audio_enabled = true;
    out->adaptive_idle_dropper = true;
    out->still_444_refinement = true;

    if (preset == K93_DESK_PRESET_VIBEPOLLO ||
        preset == K93_DESK_PRESET_SUNSHINE_APOLLO ||
        preset == K93_DESK_PRESET_WOLF ||
        preset == K93_DESK_PRESET_K93BEAM_LAN) {
        out->fps = K93_DESK_MAX_FPS;
        out->bitrate_kbps = 10000u;
    } else if (preset == K93_DESK_PRESET_FOUNDATION_SUNSHINE) {
        out->fps = K93_DESK_MAX_FPS;
        out->bitrate_kbps = 12000u;
        out->wired_usb_loopback = true;
        out->usb_loopback_port = K93_DESK_PORT_MOONLIGHT;
    } else if (out->protocol == K93_DESK_PROTO_VNC) {
        out->audio_enabled = false;
        out->bitrate_kbps = 6000u;
        if (preset == K93_DESK_PRESET_MACOS_SCREEN_SHARING) {
            static const char kMacName[] = "macOS Screen Sharing";
            size_t name_len = sizeof(kMacName) - 1u;
            if (name_len >= sizeof(out->name)) {
                name_len = sizeof(out->name) - 1u;
            }
            out->port = K93_DESK_PORT_VNC;
            out->tls_enabled = false;
            out->still_444_refinement = false;
            memcpy(out->name, kMacName, name_len);
            out->name[name_len] = '\0';
        }
    } else if (preset == K93_DESK_PRESET_RUSTDESK_OSS) {
        out->relay_port = K93_DESK_PORT_RUSTDESK_HBBS;
    }
}

K93_DESK_INLINE void k93_desk_global_settings_init_defaults(K93DeskGlobalSettings *out) {
    if (!out) {
        return;
    }
    memset(out, 0, sizeof(*out));
    out->default_width = K93_DESK_DEFAULT_WIDTH;
    out->default_height = K93_DESK_DEFAULT_HEIGHT;
    out->default_fps = K93_DESK_DEFAULT_FPS;
    out->default_bitrate_kbps = K93_DESK_DEFAULT_BITRATE_KBPS;
    out->wired_usb_mode = false;
    out->adaptive_idle_dropper = true;
    out->still_444_enabled = true;
    out->tls_tofu_enabled = true;
    out->trackpad_mode_default = false;
    out->kiosk_fullscreen_default = false;
    for (int i = 0; i < (int)K93_DESK_PROTO_COUNT; i++) {
        out->protocol_enabled[i] = true;
    }
}

K93_DESK_INLINE const char *k93_desk_effective_host_address(const K93DeskHostProfile *p) {
    if (!p) {
        return "";
    }
    if (p->wired_usb_loopback) {
        return "127.0.0.1";
    }
    return p->address;
}

K93_DESK_INLINE uint16_t k93_desk_effective_host_port(const K93DeskHostProfile *p) {
    if (!p) {
        return 0u;
    }
    if (p->wired_usb_loopback && p->usb_loopback_port != 0u) {
        return p->usb_loopback_port;
    }
    if (p->port != 0u) {
        return p->port;
    }
    return k93_desk_preset_default_port(p->preset);
}

#ifdef __cplusplus
}
#endif

#endif /* K93_DESK_PROTOCOL_H */
