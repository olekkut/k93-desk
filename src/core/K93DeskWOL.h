#ifndef K93_DESK_WOL_H
#define K93_DESK_WOL_H

/*
 * K93DeskWOL.h
 * K93Desk v1.3.0 - Pure-C99 Wake-on-LAN Magic Packet Builder & UDP Sender
 *
 * Delegates IEEE 802 MAC parsing, 102-byte AMD/Magic Packet construction
 * (6x 0xFF + 16x MAC), and UDP broadcast transmission to K93ApplianceKit v2.0.0
 * K93UDPSocket (default 255.255.255.255:9).
 */

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define K93_DESK_WOL_MAC_LEN        6u
#define K93_DESK_WOL_PACKET_LEN     102u
#define K93_DESK_WOL_DEFAULT_PORT   9u
#define K93_DESK_WOL_DEFAULT_BCAST  "255.255.255.255"

/*
 * Parse a MAC address string in one of the standard formats:
 *   "AA:BB:CC:DD:EE:FF"
 *   "AA-BB-CC-DD-EE-FF"
 *   "AABB.CCDD.EEFF"
 *   "AABBCCDDEEFF"
 * Rejects all-zero (00:00:00:00:00:00) and all-ones (FF:FF:FF:FF:FF:FF) MACs.
 * Returns 0 on success, -1 on invalid format.
 */
int k93_desk_wol_parse_mac(const char *mac_str, uint8_t out_mac[K93_DESK_WOL_MAC_LEN]);

/*
 * Format 6-byte MAC into uppercase colon-separated string "AA:BB:CC:DD:EE:FF".
 * Requires out_cap >= 18. Returns 0 on success, -1 on error.
 */
int k93_desk_wol_format_mac(const uint8_t mac[K93_DESK_WOL_MAC_LEN],
                            char *out_str,
                            size_t out_cap);

/*
 * Build a 102-byte Wake-on-LAN magic packet into out_packet.
 * Returns 0 on success, -1 on invalid arguments.
 */
int k93_desk_wol_build_packet(const uint8_t mac[K93_DESK_WOL_MAC_LEN],
                              uint8_t out_packet[K93_DESK_WOL_PACKET_LEN]);

/* Convenience wrapper: parse MAC string and build 102-byte magic packet. */
int k93_desk_wol_build_packet_from_str(const char *mac_str,
                                       uint8_t out_packet[K93_DESK_WOL_PACKET_LEN]);

/*
 * Transmit a 102-byte Wake-on-LAN UDP magic packet.
 *   broadcast_ip: IPv4 dotted-quad target (NULL or "" -> "255.255.255.255")
 *   port:         UDP destination port (0 -> 9)
 * Returns 0 on success, -1 on invalid MAC/IP or socket error.
 */
int k93_desk_wol_send(const char *mac_str, const char *broadcast_ip, uint16_t port);

#ifdef __cplusplus
}
#endif

#endif /* K93_DESK_WOL_H */
