#ifndef __APPLE__
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif

#include "core/K93DeskWOL.h"
#include "net/K93UDPSocket.h"

int k93_desk_wol_parse_mac(const char *mac_str, uint8_t out_mac[K93_DESK_WOL_MAC_LEN]) {
    return (k93_udp_parse_mac(mac_str, out_mac) == K93_UDP_OK) ? 0 : -1;
}

int k93_desk_wol_format_mac(const uint8_t mac[K93_DESK_WOL_MAC_LEN],
                            char *out_str,
                            size_t out_cap) {
    return (k93_udp_format_mac(mac, out_str, out_cap) == K93_UDP_OK) ? 0 : -1;
}

int k93_desk_wol_build_packet(const uint8_t mac[K93_DESK_WOL_MAC_LEN],
                              uint8_t out_packet[K93_DESK_WOL_PACKET_LEN]) {
    return (k93_udp_build_wol_packet(mac, out_packet) == K93_UDP_OK) ? 0 : -1;
}

int k93_desk_wol_build_packet_from_str(const char *mac_str,
                                       uint8_t out_packet[K93_DESK_WOL_PACKET_LEN]) {
    return (k93_udp_build_wol_packet_from_str(mac_str, out_packet) == K93_UDP_OK) ? 0 : -1;
}

int k93_desk_wol_send(const char *mac_str, const char *broadcast_ip, uint16_t port) {
    return (k93_udp_send_wol(mac_str, broadcast_ip, port) == K93_UDP_OK) ? 0 : -1;
}
