#ifndef __APPLE__
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif

#include "core/K93DeskHostStore.h"
#include "core/K93DeskWOL.h"
#include "core/K93JSON.h"
#include "core/K93SQLite.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define K93_DESK_STORE_MAX_FILE_BYTES (2u * 1024u * 1024u)

static void k93_desk_copy_str(char *dst, size_t dst_cap, const char *src) {
    if (!dst || dst_cap == 0u) {
        return;
    }
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t len = strlen(src);
    if (len >= dst_cap) {
        len = dst_cap - 1u;
    }
    if (len > 0u) {
        memcpy(dst, src, len);
    }
    dst[len] = '\0';
}

static void k93_desk_secure_zero(void *ptr, size_t len) {
    if (!ptr || len == 0u) {
        return;
    }
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len-- > 0u) {
        *p++ = 0u;
    }
}

static void k93_desk_set_err(char *err_buf, size_t err_cap, const char *msg) {
    if (err_buf && err_cap > 0u) {
        k93_desk_copy_str(err_buf, err_cap, msg ? msg : "invalid profile");
    }
}

static bool k93_desk_str_has_visible_chars(const char *s) {
    if (!s) {
        return false;
    }
    for (size_t i = 0u; s[i] != '\0'; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c > 0x20u && c != 0x7Fu) {
            return true;
        }
    }
    return false;
}

static bool k93_desk_str_is_valid_host_token(const char *s) {
    if (!s || s[0] == '\0') {
        return false;
    }
    for (size_t i = 0u; s[i] != '\0'; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c <= 0x20u || c >= 0x7Fu) {
            return false;
        }
    }
    return true;
}

static bool k93_desk_is_hex_sha256(const char *s) {
    if (!s) {
        return false;
    }
    size_t len = strlen(s);
    if (len != 64u) {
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

static bool k93_desk_is_ascii_space(unsigned char c) {
    return (c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f');
}

static unsigned char k93_desk_ascii_lower(unsigned char c) {
    if (c >= 'A' && c <= 'Z') {
        return (unsigned char)(c + ('a' - 'A'));
    }
    return c;
}

static bool k93_desk_has_prefix_ci(const char *s, size_t len, const char *prefix) {
    size_t plen = strlen(prefix);
    if (len < plen) {
        return false;
    }
    for (size_t i = 0u; i < plen; i++) {
        if (k93_desk_ascii_lower((unsigned char)s[i]) != (unsigned char)prefix[i]) {
            return false;
        }
    }
    return true;
}

static bool k93_desk_is_valid_ipv6_token(const char *s, size_t len) {
    if (!s || len < 2u) {
        return false;
    }
    bool saw_colon = false;
    bool in_zone = false;
    size_t zone_len = 0u;
    for (size_t i = 0u; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (!in_zone) {
            if (c == '%') {
                if (!saw_colon) {
                    return false;
                }
                in_zone = true;
                continue;
            }
            if (c == ':') {
                saw_colon = true;
                continue;
            }
            bool hex_or_dot = (c >= '0' && c <= '9') ||
                              (c >= 'a' && c <= 'f') ||
                              (c >= 'A' && c <= 'F') ||
                              (c == '.');
            if (!hex_or_dot) {
                return false;
            }
        } else {
            bool zone_ok = (c >= '0' && c <= '9') ||
                           (c >= 'a' && c <= 'z') ||
                           (c >= 'A' && c <= 'Z') ||
                           (c == '-') || (c == '_') || (c == '.');
            if (!zone_ok) {
                return false;
            }
            zone_len++;
        }
    }
    if (!saw_colon) {
        return false;
    }
    if (in_zone && zone_len == 0u) {
        return false;
    }
    return true;
}

static bool k93_desk_is_valid_sanitized_host(const char *s, size_t len) {
    if (!s || len == 0u) {
        return false;
    }
    for (size_t i = 0u; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c <= 0x20u || c >= 0x7Fu) {
            return false;
        }
        if (c == '/' || c == '\\' || c == '?' || c == '#' ||
            c == '@' || c == '[' || c == ']' || c == '"' ||
            c == '\'' || c == '<' || c == '>' || c == ',' || c == ';') {
            return false;
        }
    }
    return true;
}

int k93_desk_sanitize_host_endpoint(const char *raw_input,
                                    char *out_host,
                                    size_t out_host_cap,
                                    uint16_t *out_port) {
    if (!raw_input || !out_host || out_host_cap < 2u) {
        if (out_host && out_host_cap > 0u && out_host != raw_input) {
            out_host[0] = '\0';
        }
        return -1;
    }

    const char *start = raw_input;
    const char *end = raw_input + strlen(raw_input);

    /* 1. Strip leading and trailing ASCII whitespace. */
    while (start < end && k93_desk_is_ascii_space((unsigned char)*start)) {
        start++;
    }
    while (end > start && k93_desk_is_ascii_space((unsigned char)end[-1])) {
        end--;
    }
    if (start >= end) {
        if (out_host != raw_input) {
            out_host[0] = '\0';
        }
        return -1;
    }

    /* 2. Strip supported URI schemes case-insensitively. */
    static const char * const kSchemes[] = {
        "vnc://",
        "rdp://",
        "moonlight://",
        "rustdesk://",
        "k93beam://",
        "https://",
        "http://"
    };
    for (size_t i = 0u; i < sizeof(kSchemes) / sizeof(kSchemes[0]); i++) {
        size_t slen = strlen(kSchemes[i]);
        if (k93_desk_has_prefix_ci(start, (size_t)(end - start), kSchemes[i])) {
            start += slen;
            break;
        }
    }
    if (start >= end) {
        if (out_host != raw_input) {
            out_host[0] = '\0';
        }
        return -1;
    }

    /* 3. Strip trailing /path, ?query, or #fragment (including lone trailing '/'). */
    for (const char *p = start; p < end; p++) {
        if (*p == '/' || *p == '?' || *p == '#') {
            end = p;
            break;
        }
    }
    if (start >= end) {
        if (out_host != raw_input) {
            out_host[0] = '\0';
        }
        return -1;
    }

    /* 4. Strip optional userinfo@ prefix (using the last '@' in authority). */
    const char *last_at = NULL;
    for (const char *p = start; p < end; p++) {
        if (*p == '@') {
            last_at = p;
        }
    }
    if (last_at != NULL) {
        if (last_at == start || last_at + 1 >= end) {
            if (out_host != raw_input) {
                out_host[0] = '\0';
            }
            return -1;
        }
        start = last_at + 1;
    }

    /* 5. Split host and optional explicit :port (supporting IPv6 [addr]:port). */
    const char *host_start = start;
    const char *host_end = end;
    const char *port_start = NULL;
    const char *port_end = NULL;
    bool has_explicit_port = false;

    if (*start == '[') {
        const char *rbracket = NULL;
        for (const char *p = start + 1; p < end; p++) {
            if (*p == ']') {
                rbracket = p;
                break;
            }
        }
        if (!rbracket || rbracket == start + 1) {
            if (out_host != raw_input) {
                out_host[0] = '\0';
            }
            return -1;
        }
        host_start = start + 1;
        host_end = rbracket;
        if (!k93_desk_is_valid_ipv6_token(host_start, (size_t)(host_end - host_start))) {
            if (out_host != raw_input) {
                out_host[0] = '\0';
            }
            return -1;
        }
        if (rbracket + 1 < end) {
            if (rbracket[1] != ':') {
                if (out_host != raw_input) {
                    out_host[0] = '\0';
                }
                return -1;
            }
            port_start = rbracket + 2;
            port_end = end;
            has_explicit_port = true;
        }
    } else {
        size_t colon_count = 0u;
        const char *first_colon = NULL;
        for (const char *p = start; p < end; p++) {
            if (*p == ':') {
                if (!first_colon) {
                    first_colon = p;
                }
                colon_count++;
            }
        }
        if (colon_count == 1u) {
            host_start = start;
            host_end = first_colon;
            port_start = first_colon + 1;
            port_end = end;
            has_explicit_port = true;
        } else if (colon_count >= 2u) {
            /* Unbracketed bare IPv6 literal (no port suffix). */
            if (!k93_desk_is_valid_ipv6_token(start, (size_t)(end - start))) {
                if (out_host != raw_input) {
                    out_host[0] = '\0';
                }
                return -1;
            }
            host_start = start;
            host_end = end;
        }
    }

    /* 6. Parse & range-check explicit port (1..65535) if present. */
    uint16_t parsed_port = 0u;
    if (has_explicit_port) {
        if (!port_start || !port_end || port_start >= port_end) {
            if (out_host != raw_input) {
                out_host[0] = '\0';
            }
            return -1;
        }
        uint32_t acc = 0u;
        for (const char *p = port_start; p < port_end; p++) {
            if (*p < '0' || *p > '9') {
                if (out_host != raw_input) {
                    out_host[0] = '\0';
                }
                return -1;
            }
            acc = acc * 10u + (uint32_t)(*p - '0');
            if (acc > 65535u) {
                if (out_host != raw_input) {
                    out_host[0] = '\0';
                }
                return -1;
            }
        }
        if (acc == 0u) {
            if (out_host != raw_input) {
                out_host[0] = '\0';
            }
            return -1;
        }
        parsed_port = (uint16_t)acc;
    }

    /* 7. Validate final host token and capacity. */
    size_t host_len = (size_t)(host_end - host_start);
    if (host_len == 0u || host_len >= out_host_cap ||
        !k93_desk_is_valid_sanitized_host(host_start, host_len)) {
        if (out_host != raw_input) {
            out_host[0] = '\0';
        }
        return -1;
    }

    memmove(out_host, host_start, host_len);
    out_host[host_len] = '\0';
    if (has_explicit_port && out_port != NULL) {
        *out_port = parsed_port;
    }
    return 0;
}

void k93_desk_host_profile_clamp(K93DeskHostProfile *profile) {
    if (!profile) {
        return;
    }

    profile->id[K93_DESK_HOST_ID_MAX - 1u] = '\0';
    profile->name[K93_DESK_HOST_NAME_MAX - 1u] = '\0';
    profile->address[K93_DESK_HOST_ADDR_MAX - 1u] = '\0';
    profile->mac_address[K93_DESK_HOST_MAC_MAX - 1u] = '\0';
    profile->username[K93_DESK_HOST_USER_MAX - 1u] = '\0';
    profile->domain[K93_DESK_HOST_DOMAIN_MAX - 1u] = '\0';
    profile->credential_key[K93_DESK_HOST_CRED_MAX - 1u] = '\0';
    profile->relay_host[K93_DESK_HOST_RELAY_MAX - 1u] = '\0';
    profile->cert_fingerprint_sha256[K93_DESK_CERT_FP_HEX_MAX - 1u] = '\0';

    /* Automatically clean raw URIs (e.g. vnc://host/ or rdp://host:3390/) */
    if (profile->address[0] != '\0') {
        char sanitized_host[K93_DESK_HOST_ADDR_MAX];
        uint16_t parsed_port = 0u;
        if (k93_desk_sanitize_host_endpoint(profile->address,
                                            sanitized_host,
                                            sizeof(sanitized_host),
                                            &parsed_port) == 0) {
            /* Zero old buffer first so any stripped userinfo@ secrets never linger past NUL. */
            k93_desk_secure_zero(profile->address, sizeof(profile->address));
            k93_desk_copy_str(profile->address, sizeof(profile->address), sanitized_host);
            if (parsed_port != 0u) {
                profile->port = parsed_port;
            }
        }
    }

    if ((int)profile->preset < 0 || profile->preset >= K93_DESK_PRESET_COUNT) {
        profile->preset = K93_DESK_PRESET_K93BEAM_LAN;
    }
    if ((int)profile->protocol < 0 || profile->protocol >= K93_DESK_PROTO_COUNT) {
        profile->protocol = k93_desk_preset_protocol(profile->preset);
    }

    if (profile->width == 0u) {
        profile->width = K93_DESK_DEFAULT_WIDTH;
    } else if (profile->width < K93_DESK_MIN_FRAME_WIDTH) {
        profile->width = K93_DESK_MIN_FRAME_WIDTH;
    } else if (profile->width > K93_DESK_MAX_FRAME_WIDTH) {
        profile->width = K93_DESK_MAX_FRAME_WIDTH;
    }

    if (profile->height == 0u) {
        profile->height = K93_DESK_DEFAULT_HEIGHT;
    } else if (profile->height < K93_DESK_MIN_FRAME_HEIGHT) {
        profile->height = K93_DESK_MIN_FRAME_HEIGHT;
    } else if (profile->height > K93_DESK_MAX_FRAME_HEIGHT) {
        profile->height = K93_DESK_MAX_FRAME_HEIGHT;
    }

    profile->fps = (profile->fps >= 45u) ? (uint8_t)K93_DESK_MAX_FPS : (uint8_t)K93_DESK_DEFAULT_FPS;

    if (profile->bitrate_kbps == 0u) {
        profile->bitrate_kbps = K93_DESK_DEFAULT_BITRATE_KBPS;
    } else if (profile->bitrate_kbps < K93_DESK_MIN_BITRATE_KBPS) {
        profile->bitrate_kbps = K93_DESK_MIN_BITRATE_KBPS;
    } else if (profile->bitrate_kbps > K93_DESK_MAX_BITRATE_KBPS) {
        profile->bitrate_kbps = K93_DESK_MAX_BITRATE_KBPS;
    }

    if (profile->idle_fps == 0u) {
        profile->idle_fps = (uint8_t)K93_DESK_DEFAULT_IDLE_FPS;
    } else if (profile->idle_fps > 15u) {
        profile->idle_fps = 15u;
    }

    if (profile->port == 0u) {
        if (k93_desk_preset_protocol(profile->preset) == profile->protocol) {
            profile->port = k93_desk_preset_default_port(profile->preset);
        } else {
            profile->port = k93_desk_protocol_default_port(profile->protocol);
        }
    }

    if (profile->protocol == K93_DESK_PROTO_RUSTDESK &&
        profile->relay_host[0] != '\0' &&
        profile->relay_port == 0u) {
        profile->relay_port = K93_DESK_PORT_RUSTDESK_HBBS;
    }
}

void k93_desk_global_settings_clamp(K93DeskGlobalSettings *settings) {
    if (!settings) {
        return;
    }

    if (settings->default_width == 0u) {
        settings->default_width = K93_DESK_DEFAULT_WIDTH;
    } else if (settings->default_width < K93_DESK_MIN_FRAME_WIDTH) {
        settings->default_width = K93_DESK_MIN_FRAME_WIDTH;
    } else if (settings->default_width > K93_DESK_MAX_FRAME_WIDTH) {
        settings->default_width = K93_DESK_MAX_FRAME_WIDTH;
    }

    if (settings->default_height == 0u) {
        settings->default_height = K93_DESK_DEFAULT_HEIGHT;
    } else if (settings->default_height < K93_DESK_MIN_FRAME_HEIGHT) {
        settings->default_height = K93_DESK_MIN_FRAME_HEIGHT;
    } else if (settings->default_height > K93_DESK_MAX_FRAME_HEIGHT) {
        settings->default_height = K93_DESK_MAX_FRAME_HEIGHT;
    }

    settings->default_fps = (settings->default_fps >= 45u)
        ? (uint8_t)K93_DESK_MAX_FPS
        : (uint8_t)K93_DESK_DEFAULT_FPS;

    if (settings->default_bitrate_kbps == 0u) {
        settings->default_bitrate_kbps = K93_DESK_DEFAULT_BITRATE_KBPS;
    } else if (settings->default_bitrate_kbps < K93_DESK_MIN_BITRATE_KBPS) {
        settings->default_bitrate_kbps = K93_DESK_MIN_BITRATE_KBPS;
    } else if (settings->default_bitrate_kbps > K93_DESK_MAX_BITRATE_KBPS) {
        settings->default_bitrate_kbps = K93_DESK_MAX_BITRATE_KBPS;
    }
}

int k93_desk_host_profile_validate(const K93DeskHostProfile *profile,
                                   char *err_buf,
                                   size_t err_cap) {
    if (!profile) {
        k93_desk_set_err(err_buf, err_cap, "profile pointer is NULL");
        return -1;
    }
    if (!k93_desk_str_has_visible_chars(profile->name)) {
        k93_desk_set_err(err_buf, err_cap, "host name is required");
        return -1;
    }
    if ((int)profile->protocol < 0 || profile->protocol >= K93_DESK_PROTO_COUNT) {
        k93_desk_set_err(err_buf, err_cap, "invalid protocol kind");
        return -1;
    }
    if ((int)profile->preset < 0 || profile->preset >= K93_DESK_PRESET_COUNT) {
        k93_desk_set_err(err_buf, err_cap, "invalid host preset");
        return -1;
    }

    if (!profile->wired_usb_loopback) {
        char sanitized_host[K93_DESK_HOST_ADDR_MAX];
        if (k93_desk_sanitize_host_endpoint(profile->address,
                                            sanitized_host,
                                            sizeof(sanitized_host),
                                            NULL) != 0) {
            k93_desk_set_err(err_buf, err_cap, "valid host IP, hostname, or peer ID is required");
            return -1;
        }
    } else if (profile->address[0] != '\0') {
        char sanitized_host[K93_DESK_HOST_ADDR_MAX];
        if (k93_desk_sanitize_host_endpoint(profile->address,
                                            sanitized_host,
                                            sizeof(sanitized_host),
                                            NULL) != 0) {
            k93_desk_set_err(err_buf, err_cap, "host address contains invalid URI, port, or characters");
            return -1;
        }
    }

    if (profile->relay_host[0] != '\0' && !k93_desk_str_is_valid_host_token(profile->relay_host)) {
        k93_desk_set_err(err_buf, err_cap, "relay host contains invalid characters");
        return -1;
    }

    if (profile->mac_address[0] != '\0') {
        uint8_t mac[K93_DESK_WOL_MAC_LEN];
        if (k93_desk_wol_parse_mac(profile->mac_address, mac) != 0) {
            k93_desk_set_err(err_buf, err_cap, "invalid Wake-on-LAN MAC address");
            return -1;
        }
    }

    if (profile->cert_fingerprint_sha256[0] != '\0' &&
        !k93_desk_is_hex_sha256(profile->cert_fingerprint_sha256)) {
        k93_desk_set_err(err_buf, err_cap, "TLS certificate SHA-256 fingerprint must be 64 hex chars");
        return -1;
    }

    return 0;
}

void k93_desk_host_store_init(K93DeskHostStore *store) {
    if (!store) {
        return;
    }
    k93_desk_secure_zero(store, sizeof(*store));
    k93_desk_global_settings_init_defaults(&store->settings);
    store->next_id_seq = 1u;
}

void k93_desk_host_store_clear(K93DeskHostStore *store) {
    if (!store) {
        return;
    }
    k93_desk_secure_zero(store->hosts, sizeof(store->hosts));
    k93_desk_secure_zero(store->preserved_secret_ids, sizeof(store->preserved_secret_ids));
    store->host_count = 0u;
    store->next_id_seq = 1u;
}

typedef struct K93DeskDemoSeedSpec {
    K93DeskHostPreset preset;
    const char       *name;
    const char       *address;
    uint16_t          vnc_companion;
    bool              favorite;
} K93DeskDemoSeedSpec;

static const K93DeskDemoSeedSpec kK93DeskDemoSeeds[] = {
    { K93_DESK_PRESET_K93BEAM_LAN,          "Workstation K93Beam",  "192.0.2.10", 0u,    true  },
    { K93_DESK_PRESET_VIBEPOLLO,            "Gaming Rig Vibepollo", "192.0.2.20", 5900u, true  },
    { K93_DESK_PRESET_WINDOWS_RDP,          "Windows 11 Desktop",   "192.0.2.30", 0u,    false },
    { K93_DESK_PRESET_WAYVNC,               "Linux Wayland 4:4:4",  "192.0.2.40", 0u,    false },
    { K93_DESK_PRESET_SUBNETDESK,           "RustDesk LAN Peer",    "192.0.2.50", 0u,    false },
    { K93_DESK_PRESET_FOUNDATION_SUNSHINE,  "USB Wired iPad Desk",  "127.0.0.1",  5900u, false }
};

int k93_desk_host_store_seed_defaults(K93DeskHostStore *store) {
    if (!store) {
        return -1;
    }
    if (store->host_count > 0u) {
        return 0;
    }

    for (size_t i = 0u; i < sizeof(kK93DeskDemoSeeds) / sizeof(kK93DeskDemoSeeds[0]); i++) {
        K93DeskHostProfile p;
        k93_desk_host_profile_init_preset(&p, kK93DeskDemoSeeds[i].preset);
        k93_desk_copy_str(p.name, sizeof(p.name), kK93DeskDemoSeeds[i].name);
        k93_desk_copy_str(p.address, sizeof(p.address), kK93DeskDemoSeeds[i].address);
        p.vnc_companion_port = kK93DeskDemoSeeds[i].vnc_companion;
        p.is_favorite = kK93DeskDemoSeeds[i].favorite;
        if (k93_desk_host_store_upsert(store, &p, NULL, 0u) != 0) {
            return -1;
        }
    }
    return 0;
}

bool k93_desk_host_profile_is_demo(const K93DeskHostProfile *profile) {
    if (!profile) {
        return false;
    }
    /* Never treat a host with saved credentials, username, or a successful past session as demo. */
    if (profile->credential_key[0] != '\0' ||
        profile->username[0] != '\0' ||
        profile->last_connected_ts != 0) {
        return false;
    }
    for (size_t i = 0u; i < sizeof(kK93DeskDemoSeeds) / sizeof(kK93DeskDemoSeeds[0]); i++) {
        const K93DeskDemoSeedSpec *seed = &kK93DeskDemoSeeds[i];
        if (profile->preset == seed->preset &&
            strcmp(profile->name, seed->name) == 0 &&
            strcmp(profile->address, seed->address) == 0) {
            return true;
        }
    }
    return false;
}

size_t k93_desk_host_store_clear_demo_hosts(K93DeskHostStore *store) {
    if (!store || store->host_count == 0u) {
        return 0u;
    }
    if (store->host_count > K93_DESK_MAX_HOSTS) {
        store->host_count = K93_DESK_MAX_HOSTS;
    }
    size_t write_idx = 0u;
    size_t removed = 0u;
    for (size_t read_idx = 0u; read_idx < store->host_count; read_idx++) {
        if (store->preserved_secret_ids[read_idx][0] == '\0' &&
            k93_desk_host_profile_is_demo(&store->hosts[read_idx])) {
            removed++;
            continue;
        }
        if (write_idx != read_idx) {
            store->hosts[write_idx] = store->hosts[read_idx];
            memcpy(store->preserved_secret_ids[write_idx],
                   store->preserved_secret_ids[read_idx],
                   K93_DESK_HOST_ID_MAX);
        }
        write_idx++;
    }
    if (removed > 0u) {
        k93_desk_secure_zero(&store->hosts[write_idx],
                             (store->host_count - write_idx) * sizeof(K93DeskHostProfile));
        k93_desk_secure_zero(&store->preserved_secret_ids[write_idx],
                             (store->host_count - write_idx) * K93_DESK_HOST_ID_MAX);
        store->host_count = write_idx;
    }
    return removed;
}

const K93DeskHostProfile *k93_desk_host_store_find(const K93DeskHostStore *store,
                                                   const char *id) {
    if (!store || !id || id[0] == '\0') {
        return NULL;
    }
    for (size_t i = 0u; i < store->host_count; i++) {
        if (strcmp(store->hosts[i].id, id) == 0) {
            return &store->hosts[i];
        }
    }
    return NULL;
}

static bool k93_desk_streq_ci(const char *a, const char *b) {
    if (!a || !b) {
        return false;
    }
    while (*a != '\0' && *b != '\0') {
        if (k93_desk_ascii_lower((unsigned char)*a) != k93_desk_ascii_lower((unsigned char)*b)) {
            return false;
        }
        a++;
        b++;
    }
    return (*a == '\0' && *b == '\0');
}

int k93_desk_host_store_find_by_endpoint(const K93DeskHostStore *store,
                                         K93DeskProtocolKind protocol,
                                         const char *address,
                                         uint16_t port,
                                         char *out_id,
                                         size_t out_id_cap) {
    if (out_id && out_id_cap > 0u) {
        out_id[0] = '\0';
    }
    if (!store || !address || address[0] == '\0') {
        return -1;
    }
    char clean_addr[K93_DESK_HOST_ADDR_MAX];
    uint16_t parsed_port = port;
    if (k93_desk_sanitize_host_endpoint(address, clean_addr, sizeof(clean_addr), &parsed_port) != 0) {
        return -1;
    }
    for (size_t i = 0u; i < store->host_count; i++) {
        const K93DeskHostProfile *h = &store->hosts[i];
        if (h->protocol != protocol) {
            continue;
        }
        const char *eff_addr = k93_desk_effective_host_address(h);
        if (!k93_desk_streq_ci(eff_addr, clean_addr)) {
            continue;
        }
        if (parsed_port != 0u && k93_desk_effective_host_port(h) != parsed_port) {
            continue;
        }
        if (out_id && out_id_cap > 0u) {
            k93_desk_copy_str(out_id, out_id_cap, h->id);
        }
        return 0;
    }
    return -1;
}

int k93_desk_host_store_get(const K93DeskHostStore *store,
                            size_t index,
                            K93DeskHostProfile *out_profile) {
    if (!store || !out_profile || index >= store->host_count) {
        return -1;
    }
    *out_profile = store->hosts[index];
    return 0;
}

size_t k93_desk_host_store_count(const K93DeskHostStore *store) {
    return store ? store->host_count : 0u;
}

int k93_desk_host_store_upsert(K93DeskHostStore *store,
                               const K93DeskHostProfile *profile,
                               char *out_id,
                               size_t out_id_cap) {
    if (!store || !profile) {
        return -1;
    }

    K93DeskHostProfile copy = *profile;
    k93_desk_host_profile_clamp(&copy);
    if (k93_desk_host_profile_validate(&copy, NULL, 0u) != 0) {
        k93_desk_secure_zero(&copy, sizeof(copy));
        return -1;
    }

    if (copy.mac_address[0] != '\0') {
        uint8_t mac[K93_DESK_WOL_MAC_LEN];
        if (k93_desk_wol_parse_mac(copy.mac_address, mac) == 0) {
            (void)k93_desk_wol_format_mac(mac, copy.mac_address, sizeof(copy.mac_address));
        }
    }

    /* Update existing entry if ID matches */
    if (copy.id[0] != '\0') {
        for (size_t i = 0u; i < store->host_count; i++) {
            if (strcmp(store->hosts[i].id, copy.id) == 0) {
                store->hosts[i] = copy;
                if (copy.credential_key[0] != '\0') {
                    store->preserved_secret_ids[i][0] = '\0';
                }
                if (out_id && out_id_cap > 0u) {
                    k93_desk_copy_str(out_id, out_id_cap, copy.id);
                }
                k93_desk_secure_zero(&copy, sizeof(copy));
                return 0;
            }
        }
    }

    if (store->host_count >= K93_DESK_MAX_HOSTS) {
        k93_desk_secure_zero(&copy, sizeof(copy));
        return -1;
    }

    if (copy.id[0] == '\0') {
        if (store->next_id_seq == 0u) {
            store->next_id_seq = 1u;
        }
        for (uint32_t tries = 0u; tries < 256u; tries++) {
            uint32_t seq = store->next_id_seq++;
            char candidate[K93_DESK_HOST_ID_MAX];
            (void)snprintf(candidate, sizeof(candidate), "host-%lu", (unsigned long)seq);
            if (k93_desk_host_store_find(store, candidate) == NULL) {
                k93_desk_copy_str(copy.id, sizeof(copy.id), candidate);
                break;
            }
        }
        if (copy.id[0] == '\0') {
            k93_desk_secure_zero(&copy, sizeof(copy));
            return -1;
        }
    }

    store->preserved_secret_ids[store->host_count][0] = '\0';
    store->hosts[store->host_count++] = copy;
    if (out_id && out_id_cap > 0u) {
        k93_desk_copy_str(out_id, out_id_cap, copy.id);
    }
    k93_desk_secure_zero(&copy, sizeof(copy));
    return 0;
}

int k93_desk_host_store_remove(K93DeskHostStore *store, const char *id) {
    if (!store || !id || id[0] == '\0') {
        return -1;
    }
    for (size_t i = 0u; i < store->host_count; i++) {
        if (strcmp(store->hosts[i].id, id) == 0) {
            size_t tail = store->host_count - i - 1u;
            if (tail > 0u) {
                memmove(&store->hosts[i],
                        &store->hosts[i + 1u],
                        tail * sizeof(K93DeskHostProfile));
                memmove(&store->preserved_secret_ids[i],
                        &store->preserved_secret_ids[i + 1u],
                        tail * K93_DESK_HOST_ID_MAX);
            }
            store->host_count--;
            k93_desk_secure_zero(&store->hosts[store->host_count], sizeof(K93DeskHostProfile));
            k93_desk_secure_zero(&store->preserved_secret_ids[store->host_count], K93_DESK_HOST_ID_MAX);
            return 0;
        }
    }
    return -1;
}

int k93_desk_host_store_mark_connected(K93DeskHostStore *store,
                                       const char *id,
                                       int64_t unix_ts) {
    if (!store || !id || id[0] == '\0') {
        return -1;
    }
    for (size_t i = 0u; i < store->host_count; i++) {
        if (strcmp(store->hosts[i].id, id) == 0) {
            store->hosts[i].last_connected_ts = unix_ts;
            return 0;
        }
    }
    return -1;
}

/* =========================================================================
 * Secret-Reference Helpers (Pure C99)
 * ========================================================================= */

bool k93_desk_credential_is_secret_ref(const char *cred) {
    static const size_t kPrefixLen = sizeof(K93_DESK_SECRET_REF_PREFIX) - 1u;
    if (!cred) {
        return false;
    }
    if (strncmp(cred, K93_DESK_SECRET_REF_PREFIX, kPrefixLen) != 0) {
        return false;
    }
    const char *id = cred + kPrefixLen;
    if (strncmp(id, K93_DESK_SECRET_REF_PREFIX, kPrefixLen) == 0) {
        return false;
    }
    return k93_desk_str_is_valid_host_token(id);
}

int k93_desk_secret_ref_format(const char *secret_id, char *out_ref, size_t out_cap) {
    static const size_t kPrefixLen = sizeof(K93_DESK_SECRET_REF_PREFIX) - 1u;
    if (!out_ref || out_cap == 0u) {
        return -1;
    }
    out_ref[0] = '\0';
    if (!k93_desk_str_is_valid_host_token(secret_id) ||
        strncmp(secret_id, K93_DESK_SECRET_REF_PREFIX, kPrefixLen) == 0) {
        return -1;
    }
    size_t id_len = strlen(secret_id);
    if (kPrefixLen + id_len >= out_cap) {
        return -1;
    }
    memcpy(out_ref, K93_DESK_SECRET_REF_PREFIX, kPrefixLen);
    memcpy(out_ref + kPrefixLen, secret_id, id_len);
    out_ref[kPrefixLen + id_len] = '\0';
    return 0;
}

int k93_desk_secret_ref_extract_id(const char *cred, char *out_id, size_t out_cap) {
    static const size_t kPrefixLen = sizeof(K93_DESK_SECRET_REF_PREFIX) - 1u;
    if (!out_id || out_cap == 0u) {
        return -1;
    }
    out_id[0] = '\0';
    if (!k93_desk_credential_is_secret_ref(cred)) {
        return -1;
    }
    const char *id = cred + kPrefixLen;
    size_t id_len = strlen(id);
    if (id_len == 0u || id_len >= out_cap) {
        return -1;
    }
    memcpy(out_id, id, id_len);
    out_id[id_len] = '\0';
    return 0;
}

/* =========================================================================
 * JSON Serialization / Deserialization via K93JSON (yyjson)
 * ========================================================================= */

static bool k93_desk_serialize_host(yyjson_mut_doc *doc,
                                    yyjson_mut_val *arr,
                                    const K93DeskHostProfile *h) {
    yyjson_mut_val *obj = yyjson_mut_obj(doc);
    if (!obj) {
        return false;
    }

    bool ok = true;
    ok = ok && yyjson_mut_obj_add_str(doc, obj, "id", h->id);
    ok = ok && yyjson_mut_obj_add_str(doc, obj, "name", h->name);
    ok = ok && yyjson_mut_obj_add_str(doc, obj, "address", h->address);
    ok = ok && yyjson_mut_obj_add_uint(doc, obj, "port", (uint64_t)h->port);
    ok = ok && yyjson_mut_obj_add_uint(doc, obj, "protocol", (uint64_t)h->protocol);
    ok = ok && yyjson_mut_obj_add_uint(doc, obj, "preset", (uint64_t)h->preset);
    ok = ok && yyjson_mut_obj_add_uint(doc, obj, "width", (uint64_t)h->width);
    ok = ok && yyjson_mut_obj_add_uint(doc, obj, "height", (uint64_t)h->height);
    ok = ok && yyjson_mut_obj_add_uint(doc, obj, "fps", (uint64_t)h->fps);
    ok = ok && yyjson_mut_obj_add_uint(doc, obj, "bitrate_kbps", (uint64_t)h->bitrate_kbps);
    ok = ok && yyjson_mut_obj_add_bool(doc, obj, "wired_usb_loopback", h->wired_usb_loopback);
    ok = ok && yyjson_mut_obj_add_uint(doc, obj, "usb_loopback_port", (uint64_t)h->usb_loopback_port);
    ok = ok && yyjson_mut_obj_add_uint(doc, obj, "vnc_companion_port", (uint64_t)h->vnc_companion_port);
    ok = ok && yyjson_mut_obj_add_str(doc, obj, "mac_address", h->mac_address);
    ok = ok && yyjson_mut_obj_add_str(doc, obj, "username", h->username);
    ok = ok && yyjson_mut_obj_add_str(doc, obj, "domain", h->domain);
    if (k93_desk_credential_is_secret_ref(h->credential_key)) {
        char sec_id[K93_DESK_HOST_ID_MAX];
        if (k93_desk_secret_ref_extract_id(h->credential_key, sec_id, sizeof(sec_id)) == 0) {
            ok = ok && yyjson_mut_obj_add_str(doc, obj, "credential_key", "");
            ok = ok && yyjson_mut_obj_add_strcpy(doc, obj, "credential_secret_id", sec_id);
        } else {
            ok = ok && yyjson_mut_obj_add_str(doc, obj, "credential_key", "");
        }
    } else {
        ok = ok && yyjson_mut_obj_add_str(doc, obj, "credential_key", h->credential_key);
    }
    ok = ok && yyjson_mut_obj_add_str(doc, obj, "relay_host", h->relay_host);
    ok = ok && yyjson_mut_obj_add_uint(doc, obj, "relay_port", (uint64_t)h->relay_port);
    ok = ok && yyjson_mut_obj_add_str(doc, obj, "cert_fingerprint_sha256", h->cert_fingerprint_sha256);
    ok = ok && yyjson_mut_obj_add_bool(doc, obj, "tls_enabled", h->tls_enabled);
    ok = ok && yyjson_mut_obj_add_bool(doc, obj, "tls_allow_tofu", h->tls_allow_tofu);
    ok = ok && yyjson_mut_obj_add_bool(doc, obj, "audio_enabled", h->audio_enabled);
    ok = ok && yyjson_mut_obj_add_bool(doc, obj, "adaptive_idle_dropper", h->adaptive_idle_dropper);
    ok = ok && yyjson_mut_obj_add_bool(doc, obj, "still_444_refinement", h->still_444_refinement);
    ok = ok && yyjson_mut_obj_add_uint(doc, obj, "idle_fps", (uint64_t)h->idle_fps);
    ok = ok && yyjson_mut_obj_add_sint(doc, obj, "last_connected_ts", h->last_connected_ts);
    ok = ok && yyjson_mut_obj_add_bool(doc, obj, "is_favorite", h->is_favorite);

    if (!ok) {
        return false;
    }
    return yyjson_mut_arr_append(arr, obj);
}

char *k93_desk_host_store_to_json(const K93DeskHostStore *store, size_t *out_len) {
    if (out_len) {
        *out_len = 0u;
    }
    if (!store || store->host_count > K93_DESK_MAX_HOSTS) {
        return NULL;
    }

    yyjson_mut_doc *doc = yyjson_mut_doc_new(NULL);
    if (!doc) {
        return NULL;
    }
    yyjson_mut_val *root = yyjson_mut_obj(doc);
    if (!root) {
        yyjson_mut_doc_free(doc);
        return NULL;
    }
    yyjson_mut_doc_set_root(doc, root);

    bool ok = true;
    ok = ok && yyjson_mut_obj_add_uint(doc, root, "schema_version", (uint64_t)K93_DESK_STORE_SCHEMA_VERSION);
    ok = ok && yyjson_mut_obj_add_uint(doc, root, "next_id_seq", (uint64_t)store->next_id_seq);

    yyjson_mut_val *settings_obj = yyjson_mut_obj(doc);
    yyjson_mut_val *proto_arr = yyjson_mut_arr(doc);
    if (!settings_obj || !proto_arr) {
        yyjson_mut_doc_free(doc);
        return NULL;
    }
    ok = ok && yyjson_mut_obj_add_uint(doc, settings_obj, "default_width", (uint64_t)store->settings.default_width);
    ok = ok && yyjson_mut_obj_add_uint(doc, settings_obj, "default_height", (uint64_t)store->settings.default_height);
    ok = ok && yyjson_mut_obj_add_uint(doc, settings_obj, "default_fps", (uint64_t)store->settings.default_fps);
    ok = ok && yyjson_mut_obj_add_uint(doc, settings_obj, "default_bitrate_kbps", (uint64_t)store->settings.default_bitrate_kbps);
    ok = ok && yyjson_mut_obj_add_bool(doc, settings_obj, "wired_usb_mode", store->settings.wired_usb_mode);
    ok = ok && yyjson_mut_obj_add_bool(doc, settings_obj, "adaptive_idle_dropper", store->settings.adaptive_idle_dropper);
    ok = ok && yyjson_mut_obj_add_bool(doc, settings_obj, "still_444_enabled", store->settings.still_444_enabled);
    ok = ok && yyjson_mut_obj_add_bool(doc, settings_obj, "tls_tofu_enabled", store->settings.tls_tofu_enabled);
    ok = ok && yyjson_mut_obj_add_bool(doc, settings_obj, "trackpad_mode_default", store->settings.trackpad_mode_default);
    ok = ok && yyjson_mut_obj_add_bool(doc, settings_obj, "kiosk_fullscreen_default", store->settings.kiosk_fullscreen_default);
    for (int i = 0; i < (int)K93_DESK_PROTO_COUNT; i++) {
        ok = ok && yyjson_mut_arr_add_bool(doc, proto_arr, store->settings.protocol_enabled[i]);
    }
    ok = ok && yyjson_mut_obj_add_val(doc, settings_obj, "protocol_enabled", proto_arr);
    ok = ok && yyjson_mut_obj_add_val(doc, root, "settings", settings_obj);

    yyjson_mut_val *hosts_arr = yyjson_mut_arr(doc);
    if (!hosts_arr) {
        yyjson_mut_doc_free(doc);
        return NULL;
    }
    for (size_t i = 0u; i < store->host_count; i++) {
        ok = ok && k93_desk_serialize_host(doc, hosts_arr, &store->hosts[i]);
    }
    ok = ok && yyjson_mut_obj_add_val(doc, root, "hosts", hosts_arr);

    if (!ok) {
        yyjson_mut_doc_free(doc);
        return NULL;
    }

    size_t len = 0u;
    char *json = yyjson_mut_write(doc, YYJSON_WRITE_PRETTY, &len);
    yyjson_mut_doc_free(doc);
    if (json && out_len) {
        *out_len = len;
    }
    return json;
}

static uint16_t k93_desk_clamp_u16(int64_t val, uint16_t fallback) {
    if (val < 0 || val > 65535) {
        return fallback;
    }
    return (uint16_t)val;
}

static uint32_t k93_desk_clamp_u32(int64_t val, uint32_t fallback) {
    if (val < 0 || val > (int64_t)UINT32_MAX) {
        return fallback;
    }
    return (uint32_t)val;
}

static uint8_t k93_desk_clamp_u8(int64_t val, uint8_t fallback) {
    if (val < 0 || val > 255) {
        return fallback;
    }
    return (uint8_t)val;
}

int k93_desk_host_store_from_json(K93DeskHostStore *store,
                                  const char *json,
                                  size_t len) {
    if (!store || !json || len == 0u || len > K93_DESK_STORE_MAX_FILE_BYTES) {
        return -1;
    }

    yyjson_doc *doc = k93_json_parse(json, len);
    if (!doc) {
        return -1;
    }
    yyjson_val *root = yyjson_doc_get_root(doc);
    if (!root || !yyjson_is_obj(root)) {
        yyjson_doc_free(doc);
        return -1;
    }

    K93DeskHostStore *tmp = (K93DeskHostStore *)calloc(1u, sizeof(K93DeskHostStore));
    if (!tmp) {
        yyjson_doc_free(doc);
        return -1;
    }
    k93_desk_host_store_init(tmp);

    int64_t seq_val = k93_json_get_i64(root, "next_id_seq", 1);
    tmp->next_id_seq = (seq_val > 0 && seq_val <= (int64_t)UINT32_MAX) ? (uint32_t)seq_val : 1u;

    yyjson_val *sobj = yyjson_obj_get(root, "settings");
    if (sobj && yyjson_is_obj(sobj)) {
        tmp->settings.default_width = k93_desk_clamp_u16(
            k93_json_get_i64(sobj, "default_width", (int64_t)K93_DESK_DEFAULT_WIDTH),
            K93_DESK_DEFAULT_WIDTH);
        tmp->settings.default_height = k93_desk_clamp_u16(
            k93_json_get_i64(sobj, "default_height", (int64_t)K93_DESK_DEFAULT_HEIGHT),
            K93_DESK_DEFAULT_HEIGHT);
        tmp->settings.default_fps = k93_desk_clamp_u8(
            k93_json_get_i64(sobj, "default_fps", (int64_t)K93_DESK_DEFAULT_FPS),
            (uint8_t)K93_DESK_DEFAULT_FPS);
        tmp->settings.default_bitrate_kbps = k93_desk_clamp_u32(
            k93_json_get_i64(sobj, "default_bitrate_kbps", (int64_t)K93_DESK_DEFAULT_BITRATE_KBPS),
            K93_DESK_DEFAULT_BITRATE_KBPS);
        tmp->settings.wired_usb_mode = k93_json_get_bool(sobj, "wired_usb_mode", false);
        tmp->settings.adaptive_idle_dropper = k93_json_get_bool(sobj, "adaptive_idle_dropper", true);
        tmp->settings.still_444_enabled = k93_json_get_bool(sobj, "still_444_enabled", true);
        tmp->settings.tls_tofu_enabled = k93_json_get_bool(sobj, "tls_tofu_enabled", true);
        tmp->settings.trackpad_mode_default = k93_json_get_bool(sobj, "trackpad_mode_default", false);
        tmp->settings.kiosk_fullscreen_default = k93_json_get_bool(sobj, "kiosk_fullscreen_default", false);

        yyjson_val *parr = yyjson_obj_get(sobj, "protocol_enabled");
        if (parr && yyjson_is_arr(parr)) {
            size_t idx = 0u;
            size_t max_n = 0u;
            yyjson_val *elem = NULL;
            yyjson_arr_foreach(parr, idx, max_n, elem) {
                if (idx >= (size_t)K93_DESK_PROTO_COUNT) {
                    break;
                }
                if (yyjson_is_bool(elem)) {
                    tmp->settings.protocol_enabled[idx] = yyjson_get_bool(elem);
                }
            }
        }
        k93_desk_global_settings_clamp(&tmp->settings);
    }

    yyjson_val *harr = yyjson_obj_get(root, "hosts");
    if (harr) {
        if (!yyjson_is_arr(harr)) {
            k93_desk_secure_zero(tmp, sizeof(*tmp));
            free(tmp);
            yyjson_doc_free(doc);
            return -1;
        }
        size_t idx = 0u;
        size_t max_n = 0u;
        yyjson_val *item = NULL;
        yyjson_arr_foreach(harr, idx, max_n, item) {
            if (tmp->host_count >= K93_DESK_MAX_HOSTS) {
                break;
            }
            if (!yyjson_is_obj(item)) {
                continue;
            }
            int64_t preset_i = k93_json_get_i64(item, "preset", (int64_t)K93_DESK_PRESET_K93BEAM_LAN);
            K93DeskHostPreset preset = (preset_i >= 0 && preset_i < (int64_t)K93_DESK_PRESET_COUNT)
                ? (K93DeskHostPreset)preset_i
                : K93_DESK_PRESET_K93BEAM_LAN;

            K93DeskHostProfile p;
            k93_desk_host_profile_init_preset(&p, preset);

            k93_desk_copy_str(p.id, sizeof(p.id), k93_json_get_str(item, "id", ""));
            k93_desk_copy_str(p.name, sizeof(p.name), k93_json_get_str(item, "name", ""));
            k93_desk_copy_str(p.address, sizeof(p.address), k93_json_get_str(item, "address", ""));
            p.port = k93_desk_clamp_u16(k93_json_get_i64(item, "port", (int64_t)p.port), p.port);

            int64_t proto_i = k93_json_get_i64(item, "protocol", (int64_t)p.protocol);
            if (proto_i >= 0 && proto_i < (int64_t)K93_DESK_PROTO_COUNT) {
                p.protocol = (K93DeskProtocolKind)proto_i;
            }

            p.width = k93_desk_clamp_u16(k93_json_get_i64(item, "width", (int64_t)p.width), p.width);
            p.height = k93_desk_clamp_u16(k93_json_get_i64(item, "height", (int64_t)p.height), p.height);
            p.fps = k93_desk_clamp_u8(k93_json_get_i64(item, "fps", (int64_t)p.fps), p.fps);
            p.bitrate_kbps = k93_desk_clamp_u32(
                k93_json_get_i64(item, "bitrate_kbps", (int64_t)p.bitrate_kbps),
                p.bitrate_kbps);
            p.wired_usb_loopback = k93_json_get_bool(item, "wired_usb_loopback", p.wired_usb_loopback);
            p.usb_loopback_port = k93_desk_clamp_u16(
                k93_json_get_i64(item, "usb_loopback_port", (int64_t)p.usb_loopback_port),
                p.usb_loopback_port);
            p.vnc_companion_port = k93_desk_clamp_u16(
                k93_json_get_i64(item, "vnc_companion_port", (int64_t)p.vnc_companion_port),
                p.vnc_companion_port);
            k93_desk_copy_str(p.mac_address, sizeof(p.mac_address), k93_json_get_str(item, "mac_address", ""));
            k93_desk_copy_str(p.username, sizeof(p.username), k93_json_get_str(item, "username", ""));
            k93_desk_copy_str(p.domain, sizeof(p.domain), k93_json_get_str(item, "domain", ""));
            const char *raw_cred = k93_json_get_str(item, "credential_key", "");
            const char *sec_id = k93_json_get_str(item, "credential_secret_id", "");
            if (raw_cred && raw_cred[0] != '\0') {
                k93_desk_copy_str(p.credential_key, sizeof(p.credential_key), raw_cred);
            } else if (sec_id && sec_id[0] != '\0') {
                (void)k93_desk_secret_ref_format(sec_id, p.credential_key, sizeof(p.credential_key));
            } else {
                p.credential_key[0] = '\0';
            }
            k93_desk_copy_str(p.relay_host, sizeof(p.relay_host), k93_json_get_str(item, "relay_host", ""));
            p.relay_port = k93_desk_clamp_u16(
                k93_json_get_i64(item, "relay_port", (int64_t)p.relay_port),
                p.relay_port);
            k93_desk_copy_str(p.cert_fingerprint_sha256,
                              sizeof(p.cert_fingerprint_sha256),
                              k93_json_get_str(item, "cert_fingerprint_sha256", ""));
            p.tls_enabled = k93_json_get_bool(item, "tls_enabled", p.tls_enabled);
            p.tls_allow_tofu = k93_json_get_bool(item, "tls_allow_tofu", p.tls_allow_tofu);
            p.audio_enabled = k93_json_get_bool(item, "audio_enabled", p.audio_enabled);
            p.adaptive_idle_dropper = k93_json_get_bool(item, "adaptive_idle_dropper", p.adaptive_idle_dropper);
            p.still_444_refinement = k93_json_get_bool(item, "still_444_refinement", p.still_444_refinement);
            p.idle_fps = k93_desk_clamp_u8(k93_json_get_i64(item, "idle_fps", (int64_t)p.idle_fps), p.idle_fps);
            p.last_connected_ts = k93_json_get_i64(item, "last_connected_ts", 0);
            p.is_favorite = k93_json_get_bool(item, "is_favorite", false);

            (void)k93_desk_host_store_upsert(tmp, &p, NULL, 0u);
            k93_desk_secure_zero(&p, sizeof(p));
        }
    }

    yyjson_doc_free(doc);
    k93_desk_secure_zero(store, sizeof(*store));
    *store = *tmp;
    k93_desk_secure_zero(tmp, sizeof(*tmp));
    free(tmp);
    return 0;
}

int k93_desk_host_store_save_file(const K93DeskHostStore *store, const char *path) {
    if (!store || !path || path[0] == '\0') {
        errno = EINVAL;
        return -1;
    }

    size_t len = 0u;
    char *json = k93_desk_host_store_to_json(store, &len);
    if (!json) {
        return -1;
    }

    int rc = k93_atomic_write_file(path, json, len);
    int saved_errno = errno;
    k93_desk_secure_zero(json, len);
    free(json);
    errno = saved_errno;
    return rc;
}

int k93_desk_host_store_load_file(K93DeskHostStore *store, const char *path) {
    if (!store || !path || path[0] == '\0') {
        errno = EINVAL;
        return -1;
    }

    int flags = O_RDONLY;
#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif
    int fd = open(path, flags);
    if (fd < 0) {
        if (errno == ENOENT) {
            k93_desk_host_store_init(store);
            return 1;
        }
        return -1;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        (void)close(fd);
        errno = EINVAL;
        return -1;
    }
    if (st.st_size <= 0 || (uint64_t)st.st_size > (uint64_t)K93_DESK_STORE_MAX_FILE_BYTES) {
        (void)close(fd);
        errno = EFBIG;
        return -1;
    }

    size_t file_size = (size_t)st.st_size;
    char *buf = (char *)malloc(file_size + 1u);
    if (!buf) {
        (void)close(fd);
        errno = ENOMEM;
        return -1;
    }

    size_t total_read = 0u;
    while (total_read < file_size) {
        ssize_t n = read(fd, buf + total_read, file_size - total_read);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            int saved = errno;
            k93_desk_secure_zero(buf, file_size);
            free(buf);
            (void)close(fd);
            errno = saved;
            return -1;
        }
        if (n == 0) {
            break;
        }
        total_read += (size_t)n;
    }
    (void)close(fd);
    buf[total_read] = '\0';

    int rc = k93_desk_host_store_from_json(store, buf, total_read);
    k93_desk_secure_zero(buf, file_size);
    free(buf);
    return rc;
}

int k93_desk_host_store_save_file_with_secrets(const K93DeskHostStore *store,
                                               const char *path,
                                               const K93DeskSecretCallbacks *cb) {
    if (!store || !path || path[0] == '\0' || store->host_count > K93_DESK_MAX_HOSTS) {
        errno = EINVAL;
        return -1;
    }
    if (!cb || !cb->store_secret) {
        return k93_desk_host_store_save_file(store, path);
    }

    K93DeskHostStore *scrubbed = (K93DeskHostStore *)calloc(1u, sizeof(K93DeskHostStore));
    if (!scrubbed) {
        errno = ENOMEM;
        return -1;
    }
    *scrubbed = *store;

    for (size_t i = 0u; i < scrubbed->host_count; i++) {
        K93DeskHostProfile *h = &scrubbed->hosts[i];
        if (h->id[0] == '\0') {
            k93_desk_secure_zero(scrubbed, sizeof(*scrubbed));
            free(scrubbed);
            errno = EINVAL;
            return -1;
        }
        if (h->credential_key[0] != '\0') {
            if (!k93_desk_credential_is_secret_ref(h->credential_key)) {
                if (cb->store_secret(cb->ctx, h->id, h->credential_key) != 0) {
                    int saved_errno = errno ? errno : EIO;
                    k93_desk_secure_zero(scrubbed, sizeof(*scrubbed));
                    free(scrubbed);
                    errno = saved_errno;
                    return -1;
                }
                k93_desk_secure_zero(h->credential_key, sizeof(h->credential_key));
                if (k93_desk_secret_ref_format(h->id, h->credential_key, sizeof(h->credential_key)) != 0) {
                    k93_desk_secure_zero(scrubbed, sizeof(*scrubbed));
                    free(scrubbed);
                    errno = EINVAL;
                    return -1;
                }
            }
        } else if (scrubbed->preserved_secret_ids[i][0] != '\0') {
            /* Preserve unresolved secret ref across saves when load_secret failed transiently. */
            if (k93_desk_secret_ref_format(scrubbed->preserved_secret_ids[i],
                                           h->credential_key,
                                           sizeof(h->credential_key)) != 0) {
                k93_desk_secure_zero(scrubbed, sizeof(*scrubbed));
                free(scrubbed);
                errno = EINVAL;
                return -1;
            }
        } else if (cb->delete_secret != NULL) {
            (void)cb->delete_secret(cb->ctx, h->id);
        }
    }

    int rc = k93_desk_host_store_save_file(scrubbed, path);
    int saved_errno = errno;
    k93_desk_secure_zero(scrubbed, sizeof(*scrubbed));
    free(scrubbed);
    errno = saved_errno;
    return rc;
}

int k93_desk_host_store_load_file_with_secrets(K93DeskHostStore *store,
                                               const char *path,
                                               const K93DeskSecretCallbacks *cb,
                                               size_t *out_migrated_count) {
    if (out_migrated_count) {
        *out_migrated_count = 0u;
    }
    int rc = k93_desk_host_store_load_file(store, path);
    if (rc != 0 || !cb) {
        return rc;
    }

    size_t count = store->host_count;
    if (count > K93_DESK_MAX_HOSTS) {
        count = K93_DESK_MAX_HOSTS;
    }

    bool scrub_mask[K93_DESK_MAX_HOSTS];
    memset(scrub_mask, 0, sizeof(scrub_mask));
    char (*ref_ids)[K93_DESK_HOST_ID_MAX] =
        (char (*)[K93_DESK_HOST_ID_MAX])calloc(K93_DESK_MAX_HOSTS, K93_DESK_HOST_ID_MAX);

    size_t migrated = 0u;
    for (size_t i = 0u; i < count; i++) {
        K93DeskHostProfile *h = &store->hosts[i];
        if (h->credential_key[0] == '\0') {
            continue;
        }
        if (k93_desk_credential_is_secret_ref(h->credential_key)) {
            char sec_id[K93_DESK_HOST_ID_MAX];
            memset(sec_id, 0, sizeof(sec_id));
            int ext_rc = k93_desk_secret_ref_extract_id(h->credential_key, sec_id, sizeof(sec_id));
            /* Always scrub the reference token out of credential_key so it is never sent as a password. */
            k93_desk_secure_zero(h->credential_key, sizeof(h->credential_key));
            if (ext_rc == 0) {
                if (ref_ids) {
                    k93_desk_copy_str(ref_ids[i], K93_DESK_HOST_ID_MAX, sec_id);
                }
                scrub_mask[i] = true;
                if (cb->load_secret != NULL) {
                    char plain[K93_DESK_HOST_CRED_MAX];
                    memset(plain, 0, sizeof(plain));
                    int lrc = cb->load_secret(cb->ctx, sec_id, plain, sizeof(plain));
                    if (lrc == 0 && plain[0] != '\0') {
                        k93_desk_copy_str(h->credential_key, sizeof(h->credential_key), plain);
                    } else if (lrc < 0) {
                        /* Transient Keychain/vault error: preserve ref so next save won't delete it. */
                        k93_desk_copy_str(store->preserved_secret_ids[i], K93_DESK_HOST_ID_MAX, sec_id);
                    }
                    k93_desk_secure_zero(plain, sizeof(plain));
                } else {
                    k93_desk_copy_str(store->preserved_secret_ids[i], K93_DESK_HOST_ID_MAX, sec_id);
                }
            }
        } else if (cb->store_secret != NULL && h->id[0] != '\0') {
            /* Legacy v1.2.0 plaintext credential on disk: migrate transparently without losing user data. */
            if (cb->store_secret(cb->ctx, h->id, h->credential_key) == 0) {
                migrated++;
                scrub_mask[i] = true;
                if (ref_ids) {
                    k93_desk_copy_str(ref_ids[i], K93_DESK_HOST_ID_MAX, h->id);
                }
            }
        }
    }

    if (migrated > 0u) {
        K93DeskHostStore *scrubbed = (K93DeskHostStore *)calloc(1u, sizeof(K93DeskHostStore));
        if (scrubbed) {
            *scrubbed = *store;
            for (size_t i = 0u; i < count; i++) {
                if (scrub_mask[i]) {
                    const char *target_id = (ref_ids && ref_ids[i][0] != '\0')
                        ? ref_ids[i]
                        : scrubbed->hosts[i].id;
                    if (target_id && target_id[0] != '\0') {
                        k93_desk_secure_zero(scrubbed->hosts[i].credential_key,
                                             sizeof(scrubbed->hosts[i].credential_key));
                        (void)k93_desk_secret_ref_format(target_id,
                                                         scrubbed->hosts[i].credential_key,
                                                         sizeof(scrubbed->hosts[i].credential_key));
                    }
                }
            }
            (void)k93_desk_host_store_save_file(scrubbed, path);
            k93_desk_secure_zero(scrubbed, sizeof(*scrubbed));
            free(scrubbed);
        }
    }

    if (ref_ids) {
        free(ref_ids);
    }
    if (out_migrated_count) {
        *out_migrated_count = migrated;
    }
    return 0;
}
