#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

#include "core/K93DeskHostStore.h"
#include "core/K93DeskProtocol.h"
#include "core/K93DeskWOL.h"

static int g_passed = 0;
static int g_failed = 0;

#define TEST_ASSERT(cond, msg)                                                      \
    do {                                                                            \
        if (cond) {                                                                 \
            g_passed++;                                                             \
        } else {                                                                    \
            g_failed++;                                                             \
            fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg));       \
        }                                                                           \
    } while (0)

static void test_protocol_helpers_and_presets(void) {
    TEST_ASSERT(K93_DESK_PROTO_COUNT == 5, "5 protocol engines defined");
    TEST_ASSERT(K93_DESK_PRESET_COUNT == 17, "17 host presets defined");

    for (int i = 0; i < (int)K93_DESK_PROTO_COUNT; i++) {
        K93DeskProtocolKind k = (K93DeskProtocolKind)i;
        TEST_ASSERT(k93_desk_protocol_name(k)[0] != '\0', "protocol name non-empty");
        TEST_ASSERT(strncmp(k93_desk_protocol_id(k), "k93desk.proto.", 14) == 0, "protocol id prefix");
        TEST_ASSERT(k93_desk_protocol_default_port(k) > 0u, "protocol default port non-zero");
    }

    for (int p = 0; p < (int)K93_DESK_PRESET_COUNT; p++) {
        K93DeskHostProfile prof;
        k93_desk_host_profile_init_preset(&prof, (K93DeskHostPreset)p);
        TEST_ASSERT(prof.width == 1024u && prof.height == 768u, "preset default 1024x768");
        TEST_ASSERT(prof.port > 0u, "preset default port valid");
        TEST_ASSERT(prof.fps == 30u || prof.fps == 60u, "preset fps 30 or 60");
        TEST_ASSERT(prof.bitrate_kbps >= K93_DESK_MIN_BITRATE_KBPS &&
                    prof.bitrate_kbps <= K93_DESK_MAX_BITRATE_KBPS, "preset bitrate within envelope");
        TEST_ASSERT(k93_desk_preset_name((K93DeskHostPreset)p)[0] != '\0', "preset name non-empty");
    }

    /* Foundation-Sunshine Wired USB loopback override */
    K93DeskHostProfile fs;
    k93_desk_host_profile_init_preset(&fs, K93_DESK_PRESET_FOUNDATION_SUNSHINE);
    strncpy(fs.address, "192.168.1.99", sizeof(fs.address) - 1u);
    TEST_ASSERT(fs.wired_usb_loopback == true, "Foundation-Sunshine enables wired_usb_loopback");
    TEST_ASSERT(strcmp(k93_desk_effective_host_address(&fs), "127.0.0.1") == 0,
                "wired_usb_loopback overrides effective address to 127.0.0.1");
    TEST_ASSERT(k93_desk_effective_host_port(&fs) == K93_DESK_PORT_MOONLIGHT,
                "wired_usb_loopback effective port");

    fs.wired_usb_loopback = false;
    TEST_ASSERT(strcmp(k93_desk_effective_host_address(&fs), "192.168.1.99") == 0,
                "non-USB returns configured host address");

    /* Out-of-range preset safely falls back */
    K93DeskHostProfile fallback;
    k93_desk_host_profile_init_preset(&fallback, (K93DeskHostPreset)999);
    TEST_ASSERT(fallback.preset == K93_DESK_PRESET_K93BEAM_LAN, "out-of-range preset falls back to K93Beam");

    /* Protocol override with port==0 must default to overridden protocol's port, not preset's port */
    K93DeskHostProfile override_prof;
    k93_desk_host_profile_init_preset(&override_prof, K93_DESK_PRESET_VIBEPOLLO);
    override_prof.protocol = K93_DESK_PROTO_RDP;
    override_prof.port = 0u;
    k93_desk_host_profile_clamp(&override_prof);
    TEST_ASSERT(override_prof.port == K93_DESK_PORT_RDP,
                "clamp uses protocol default port when protocol differs from preset");
}

static void test_host_store_crud_and_persistence(void) {
    K93DeskHostStore st;
    k93_desk_host_store_init(&st);
    TEST_ASSERT(k93_desk_host_store_count(&st) == 0u, "fresh store has 0 hosts");
    TEST_ASSERT(st.settings.default_width == 1024u && st.settings.default_height == 768u, "default 1024x768");
    TEST_ASSERT(st.settings.default_fps == 30u, "default 30 fps");
    for (int i = 0; i < (int)K93_DESK_PROTO_COUNT; i++) {
        TEST_ASSERT(st.settings.protocol_enabled[i] == true, "all 5 protocols enabled by default");
    }

    TEST_ASSERT(k93_desk_host_store_seed_defaults(&st) == 0, "seed_defaults succeeds");
    size_t seeded = k93_desk_host_store_count(&st);
    TEST_ASSERT(seeded >= 5u, "seed_defaults populates representative profiles");

    /* Upsert a new custom host */
    K93DeskHostProfile custom;
    k93_desk_host_profile_init_preset(&custom, K93_DESK_PRESET_HYPR_RDP);
    strncpy(custom.name, "Wayland Dev Box", sizeof(custom.name) - 1u);
    strncpy(custom.address, "10.0.0.42", sizeof(custom.address) - 1u);
    strncpy(custom.mac_address, "aa:bb:cc:dd:ee:01", sizeof(custom.mac_address) - 1u);
    strncpy(custom.username, "dev", sizeof(custom.username) - 1u);
    strncpy(custom.credential_key, "s3cr3t-token", sizeof(custom.credential_key) - 1u);
    custom.vnc_companion_port = 5900u;
    custom.bitrate_kbps = 999999u; /* intentionally out-of-range to test clamp */

    char err_buf[128];
    TEST_ASSERT(k93_desk_host_profile_validate(&custom, err_buf, sizeof(err_buf)) == 0, "valid custom host");

    char assigned_id[K93_DESK_HOST_ID_MAX];
    TEST_ASSERT(k93_desk_host_store_upsert(&st, &custom, assigned_id, sizeof(assigned_id)) == 0, "upsert new host");
    TEST_ASSERT(assigned_id[0] != '\0', "auto-generated host id");
    TEST_ASSERT(k93_desk_host_store_count(&st) == seeded + 1u, "host count incremented");

    const K93DeskHostProfile *found = k93_desk_host_store_find(&st, assigned_id);
    TEST_ASSERT(found != NULL, "find newly inserted host");
    TEST_ASSERT(found && found->bitrate_kbps == K93_DESK_MAX_BITRATE_KBPS, "bitrate clamped to 15000 kbps");
    TEST_ASSERT(found && found->vnc_companion_port == 5900u, "vnc companion port preserved");

    /* Update existing host in-place */
    K93DeskHostProfile updated = *found;
    updated.fps = 60u;
    TEST_ASSERT(k93_desk_host_store_upsert(&st, &updated, NULL, 0) == 0, "upsert update existing");
    TEST_ASSERT(k93_desk_host_store_count(&st) == seeded + 1u, "count unchanged on update");
    found = k93_desk_host_store_find(&st, assigned_id);
    TEST_ASSERT(found && found->fps == 60u, "updated fps stored");

    TEST_ASSERT(k93_desk_host_store_mark_connected(&st, assigned_id, 1765800000LL) == 0, "mark_connected");
    found = k93_desk_host_store_find(&st, assigned_id);
    TEST_ASSERT(found && found->last_connected_ts == 1765800000LL, "last_connected_ts updated");

    /* JSON serialize & round-trip */
    st.settings.wired_usb_mode = true;
    st.settings.protocol_enabled[K93_DESK_PROTO_RUSTDESK] = false;
    size_t json_len = 0;
    char *json = k93_desk_host_store_to_json(&st, &json_len);
    TEST_ASSERT(json != NULL && json_len > 32u, "to_json produces payload");

    K93DeskHostStore loaded;
    k93_desk_host_store_init(&loaded);
    TEST_ASSERT(k93_desk_host_store_from_json(&loaded, json, json_len) == 0, "from_json parses cleanly");
    TEST_ASSERT(k93_desk_host_store_count(&loaded) == seeded + 1u, "loaded host count exact");
    TEST_ASSERT(loaded.settings.wired_usb_mode == true, "loaded wired_usb_mode preserved");
    TEST_ASSERT(loaded.settings.protocol_enabled[K93_DESK_PROTO_RUSTDESK] == false, "loaded protocol switch preserved");
    const K93DeskHostProfile *lfound = k93_desk_host_store_find(&loaded, assigned_id);
    TEST_ASSERT(lfound != NULL && strcmp(lfound->credential_key, "s3cr3t-token") == 0, "credential roundtrip");
    free(json);

    /* Adversarial malformed JSON must leave existing store untouched */
    TEST_ASSERT(k93_desk_host_store_from_json(&loaded, "{not valid json!!!", 18u) != 0, "rejects malformed JSON");
    TEST_ASSERT(k93_desk_host_store_from_json(&loaded, "[]", 2u) != 0, "rejects non-object JSON root");
    TEST_ASSERT(k93_desk_host_store_count(&loaded) == seeded + 1u, "store preserved on parse failure");

    /* Atomic save/load file + 0600 permissions */
    char tmp_path[128];
    snprintf(tmp_path, sizeof(tmp_path), "/tmp/k93desk_test_store_%ld.json", (long)getpid());
    unlink(tmp_path);
    TEST_ASSERT(k93_desk_host_store_save_file(&st, tmp_path) == 0, "atomic save_file succeeds");

    struct stat sb;
    TEST_ASSERT(stat(tmp_path, &sb) == 0 && ((sb.st_mode & 0777u) == 0600u), "store file mode is 0600");

    K93DeskHostStore from_disk;
    TEST_ASSERT(k93_desk_host_store_load_file(&from_disk, tmp_path) == 0, "load_file succeeds");
    TEST_ASSERT(k93_desk_host_store_count(&from_disk) == seeded + 1u, "disk reload count exact");
    unlink(tmp_path);

    /* Non-existent file returns 1 and initializes clean defaults */
    K93DeskHostStore missing;
    TEST_ASSERT(k93_desk_host_store_load_file(&missing, tmp_path) == 1, "missing file returns 1");
    TEST_ASSERT(k93_desk_host_store_count(&missing) == 0u, "missing file initializes 0 hosts");

    /* Validation rejection cases */
    K93DeskHostProfile bad;
    k93_desk_host_profile_init_preset(&bad, K93_DESK_PRESET_WINDOWS_RDP);
    bad.name[0] = '\0';
    bad.address[0] = '\0';
    TEST_ASSERT(k93_desk_host_profile_validate(&bad, err_buf, sizeof(err_buf)) != 0, "rejects empty name/addr");

    strncpy(bad.name, "Bad MAC Host", sizeof(bad.name) - 1u);
    strncpy(bad.address, "192.168.1.20", sizeof(bad.address) - 1u);
    strncpy(bad.mac_address, "ZZ:ZZ:ZZ:ZZ:ZZ:ZZ", sizeof(bad.mac_address) - 1u);
    TEST_ASSERT(k93_desk_host_profile_validate(&bad, err_buf, sizeof(err_buf)) != 0, "rejects invalid MAC");

    /* Remove host */
    TEST_ASSERT(k93_desk_host_store_remove(&st, assigned_id) == 0, "remove existing host");
    TEST_ASSERT(k93_desk_host_store_remove(&st, assigned_id) != 0, "remove missing host fails");
    TEST_ASSERT(k93_desk_host_store_count(&st) == seeded, "count decremented after remove");

    /* Clear store */
    k93_desk_host_store_clear(&st);
    TEST_ASSERT(k93_desk_host_store_count(&st) == 0u, "clear empties store");
}

static void test_wol_parse_build_and_loopback_udp(void) {
    uint8_t mac[K93_DESK_WOL_MAC_LEN];
    char formatted[32];

    TEST_ASSERT(k93_desk_wol_parse_mac("aa:bb:cc:dd:ee:ff", mac) == 0, "parse colon MAC");
    TEST_ASSERT(mac[0] == 0xAAu && mac[5] == 0xFFu, "parsed MAC bytes exact");
    TEST_ASSERT(k93_desk_wol_format_mac(mac, formatted, sizeof(formatted)) == 0 &&
                strcmp(formatted, "AA:BB:CC:DD:EE:FF") == 0, "format uppercase colon MAC");

    TEST_ASSERT(k93_desk_wol_parse_mac("00-11-22-33-44-55", mac) == 0 && mac[1] == 0x11u, "parse dash MAC");
    TEST_ASSERT(k93_desk_wol_parse_mac("0123.4567.89ab", mac) == 0 && mac[5] == 0xABu, "parse Cisco dot MAC");
    TEST_ASSERT(k93_desk_wol_parse_mac("0123456789AB", mac) == 0 && mac[0] == 0x01u, "parse bare hex MAC");

    /* Reject invalid, all-zero, and broadcast MACs */
    TEST_ASSERT(k93_desk_wol_parse_mac("00:00:00:00:00:00", mac) != 0, "reject all-zero MAC");
    TEST_ASSERT(k93_desk_wol_parse_mac("FF:FF:FF:FF:FF:FF", mac) != 0, "reject all-ones MAC");
    TEST_ASSERT(k93_desk_wol_parse_mac("AA:BB:CC:DD:EE", mac) != 0, "reject short MAC");
    TEST_ASSERT(k93_desk_wol_parse_mac("GG:11:22:33:44:55", mac) != 0, "reject non-hex MAC");
    TEST_ASSERT(k93_desk_wol_parse_mac(NULL, mac) != 0, "reject NULL MAC");

    /* Build 102-byte magic packet */
    uint8_t pkt[K93_DESK_WOL_PACKET_LEN];
    TEST_ASSERT(k93_desk_wol_build_packet_from_str("DE:AD:BE:EF:12:34", pkt) == 0, "build magic packet");
    int header_ok = 1;
    for (int i = 0; i < 6; i++) {
        if (pkt[i] != 0xFFu) header_ok = 0;
    }
    TEST_ASSERT(header_ok, "magic packet 6x 0xFF header");

    const uint8_t expected_mac[6] = { 0xDEu, 0xADu, 0xBEu, 0xEFu, 0x12u, 0x34u };
    int reps_ok = 1;
    for (int r = 0; r < 16; r++) {
        if (memcmp(pkt + 6 + r * 6, expected_mac, 6u) != 0) {
            reps_ok = 0;
        }
    }
    TEST_ASSERT(reps_ok, "magic packet 16x MAC repetitions");

    /* Real 127.0.0.1 UDP loopback socket round-trip for k93_desk_wol_send */
    int rx_fd = socket(AF_INET, SOCK_DGRAM, 0);
    TEST_ASSERT(rx_fd >= 0, "create UDP loopback socket");
    if (rx_fd >= 0) {
        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        TEST_ASSERT(bind(rx_fd, (struct sockaddr *)&addr, sizeof(addr)) == 0, "bind 127.0.0.1 ephemeral UDP");
        socklen_t alen = sizeof(addr);
        TEST_ASSERT(getsockname(rx_fd, (struct sockaddr *)&addr, &alen) == 0, "getsockname UDP port");
        uint16_t port = ntohs(addr.sin_port);

        struct timeval tv = { 2, 0 };
        setsockopt(rx_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

        TEST_ASSERT(k93_desk_wol_send("DE:AD:BE:EF:12:34", "127.0.0.1", port) == 0, "send WoL over 127.0.0.1 UDP");

        uint8_t rx_buf[256];
        ssize_t n = recv(rx_fd, rx_buf, sizeof(rx_buf), 0);
        TEST_ASSERT(n == (ssize_t)K93_DESK_WOL_PACKET_LEN, "received exact 102-byte magic packet");
        TEST_ASSERT(n == (ssize_t)K93_DESK_WOL_PACKET_LEN && memcmp(rx_buf, pkt, K93_DESK_WOL_PACKET_LEN) == 0,
                    "loopback UDP magic packet matches expected bytes");

        close(rx_fd);
    }
}

int main(void) {
    test_protocol_helpers_and_presets();
    test_host_store_crud_and_persistence();
    test_wol_parse_build_and_loopback_udp();

    printf("test_desk_core: passed=%d failed=%d\n", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
