#ifndef __APPLE__
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif

#include "core/K93DeskWOL.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int k93_wol_hex_nibble(char c) {
    if (c >= '0' && c <= '9') {
        return (int)(c - '0');
    }
    if (c >= 'a' && c <= 'f') {
        return 10 + (int)(c - 'a');
    }
    if (c >= 'A' && c <= 'F') {
        return 10 + (int)(c - 'A');
    }
    return -1;
}

static int k93_wol_is_rejected_mac(const uint8_t mac[K93_DESK_WOL_MAC_LEN]) {
    int all_zero = 1;
    int all_ff = 1;
    for (size_t i = 0u; i < K93_DESK_WOL_MAC_LEN; i++) {
        if (mac[i] != 0x00u) {
            all_zero = 0;
        }
        if (mac[i] != 0xFFu) {
            all_ff = 0;
        }
    }
    return (all_zero || all_ff) ? 1 : 0;
}

int k93_desk_wol_parse_mac(const char *mac_str, uint8_t out_mac[K93_DESK_WOL_MAC_LEN]) {
    if (!mac_str || !out_mac) {
        return -1;
    }

    size_t len = strlen(mac_str);
    uint8_t parsed[K93_DESK_WOL_MAC_LEN];

    if (len == 17u) {
        /* AA:BB:CC:DD:EE:FF or AA-BB-CC-DD-EE-FF */
        char sep = mac_str[2];
        if (sep != ':' && sep != '-') {
            return -1;
        }
        for (size_t i = 0u; i < K93_DESK_WOL_MAC_LEN; i++) {
            size_t pos = i * 3u;
            int hi = k93_wol_hex_nibble(mac_str[pos]);
            int lo = k93_wol_hex_nibble(mac_str[pos + 1u]);
            if (hi < 0 || lo < 0) {
                return -1;
            }
            if (i < 5u && mac_str[pos + 2u] != sep) {
                return -1;
            }
            parsed[i] = (uint8_t)((hi << 4) | lo);
        }
    } else if (len == 14u) {
        /* AABB.CCDD.EEFF (Cisco style) */
        if (mac_str[4] != '.' || mac_str[9] != '.') {
            return -1;
        }
        size_t out_idx = 0u;
        for (size_t grp = 0u; grp < 3u; grp++) {
            size_t base = grp * 5u;
            for (size_t b = 0u; b < 2u; b++) {
                int hi = k93_wol_hex_nibble(mac_str[base + b * 2u]);
                int lo = k93_wol_hex_nibble(mac_str[base + b * 2u + 1u]);
                if (hi < 0 || lo < 0) {
                    return -1;
                }
                parsed[out_idx++] = (uint8_t)((hi << 4) | lo);
            }
        }
    } else if (len == 12u) {
        /* AABBCCDDEEFF (bare hex) */
        for (size_t i = 0u; i < K93_DESK_WOL_MAC_LEN; i++) {
            int hi = k93_wol_hex_nibble(mac_str[i * 2u]);
            int lo = k93_wol_hex_nibble(mac_str[i * 2u + 1u]);
            if (hi < 0 || lo < 0) {
                return -1;
            }
            parsed[i] = (uint8_t)((hi << 4) | lo);
        }
    } else {
        return -1;
    }

    if (k93_wol_is_rejected_mac(parsed)) {
        return -1;
    }

    memcpy(out_mac, parsed, K93_DESK_WOL_MAC_LEN);
    return 0;
}

int k93_desk_wol_format_mac(const uint8_t mac[K93_DESK_WOL_MAC_LEN],
                            char *out_str,
                            size_t out_cap) {
    if (!mac || !out_str || out_cap < 18u) {
        return -1;
    }
    int n = snprintf(out_str,
                     out_cap,
                     "%02X:%02X:%02X:%02X:%02X:%02X",
                     (unsigned)mac[0],
                     (unsigned)mac[1],
                     (unsigned)mac[2],
                     (unsigned)mac[3],
                     (unsigned)mac[4],
                     (unsigned)mac[5]);
    return (n == 17) ? 0 : -1;
}

int k93_desk_wol_build_packet(const uint8_t mac[K93_DESK_WOL_MAC_LEN],
                              uint8_t out_packet[K93_DESK_WOL_PACKET_LEN]) {
    if (!mac || !out_packet || k93_wol_is_rejected_mac(mac)) {
        return -1;
    }

    memset(out_packet, 0xFF, K93_DESK_WOL_MAC_LEN);
    for (size_t i = 0u; i < 16u; i++) {
        memcpy(out_packet + K93_DESK_WOL_MAC_LEN + (i * K93_DESK_WOL_MAC_LEN),
               mac,
               K93_DESK_WOL_MAC_LEN);
    }
    return 0;
}

int k93_desk_wol_build_packet_from_str(const char *mac_str,
                                       uint8_t out_packet[K93_DESK_WOL_PACKET_LEN]) {
    uint8_t mac[K93_DESK_WOL_MAC_LEN];
    if (k93_desk_wol_parse_mac(mac_str, mac) != 0) {
        return -1;
    }
    return k93_desk_wol_build_packet(mac, out_packet);
}

int k93_desk_wol_send(const char *mac_str, const char *broadcast_ip, uint16_t port) {
    uint8_t packet[K93_DESK_WOL_PACKET_LEN];
    if (k93_desk_wol_build_packet_from_str(mac_str, packet) != 0) {
        errno = EINVAL;
        return -1;
    }

    const char *target_ip = (broadcast_ip && broadcast_ip[0] != '\0')
        ? broadcast_ip
        : K93_DESK_WOL_DEFAULT_BCAST;
    uint16_t target_port = (port != 0u) ? port : (uint16_t)K93_DESK_WOL_DEFAULT_PORT;

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons(target_port);
    if (inet_pton(AF_INET, target_ip, &dst.sin_addr) != 1) {
        errno = EINVAL;
        return -1;
    }

    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        return -1;
    }

    int enable_bcast = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &enable_bcast, (socklen_t)sizeof(enable_bcast)) < 0) {
        int saved = errno;
        (void)close(fd);
        errno = saved;
        return -1;
    }

    ssize_t sent = -1;
    for (;;) {
        sent = sendto(fd,
                      packet,
                      K93_DESK_WOL_PACKET_LEN,
                      0,
                      (const struct sockaddr *)&dst,
                      (socklen_t)sizeof(dst));
        if (sent < 0 && errno == EINTR) {
            continue;
        }
        break;
    }

    int saved_errno = errno;
    (void)close(fd);
    if (sent != (ssize_t)K93_DESK_WOL_PACKET_LEN) {
        errno = (sent < 0) ? saved_errno : EIO;
        return -1;
    }
    return 0;
}
