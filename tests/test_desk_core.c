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
    strncpy(fs.address, "192.0.2.99", sizeof(fs.address) - 1u);
    TEST_ASSERT(fs.wired_usb_loopback == true, "Foundation-Sunshine enables wired_usb_loopback");
    TEST_ASSERT(strcmp(k93_desk_effective_host_address(&fs), "127.0.0.1") == 0,
                "wired_usb_loopback overrides effective address to 127.0.0.1");
    TEST_ASSERT(k93_desk_effective_host_port(&fs) == K93_DESK_PORT_MOONLIGHT,
                "wired_usb_loopback effective port");

    fs.wired_usb_loopback = false;
    TEST_ASSERT(strcmp(k93_desk_effective_host_address(&fs), "192.0.2.99") == 0,
                "non-USB returns configured host address");

    /* macOS Screen Sharing preset v1.1.0 defaults (VNC 5900, ARD/plain allowed, 4:4:4 enabled) */
    K93DeskHostProfile mac_prof;
    k93_desk_host_profile_init_preset(&mac_prof, K93_DESK_PRESET_MACOS_SCREEN_SHARING);
    TEST_ASSERT(mac_prof.protocol == K93_DESK_PROTO_VNC,
                "macOS Screen Sharing preset uses VNC protocol");
    TEST_ASSERT(mac_prof.port == 5900u,
                "macOS Screen Sharing preset defaults to port 5900");
    TEST_ASSERT(mac_prof.tls_enabled == false,
                "macOS Screen Sharing preset sets tls_enabled=false for ARD/VNCAuth on 5900");
    TEST_ASSERT(mac_prof.still_444_refinement == true,
                "macOS Screen Sharing preset enables still_444_refinement");
    TEST_ASSERT(mac_prof.audio_enabled == false,
                "macOS Screen Sharing preset disables audio");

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
    strncpy(bad.address, "198.51.100.20", sizeof(bad.address) - 1u);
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

static void test_host_endpoint_sanitizer(void) {
    char host[K93_DESK_HOST_ADDR_MAX];
    uint16_t port = 0u;

    /* vnc://192.0.2.111/ -> 192.0.2.111, port unchanged */
    port = 5900u;
    TEST_ASSERT(k93_desk_sanitize_host_endpoint("vnc://192.0.2.111/", host, sizeof(host), &port) == 0 &&
                strcmp(host, "192.0.2.111") == 0 && port == 5900u,
                "sanitize vnc://192.0.2.111/ keeps default port 5900");

    /* rdp://10.0.0.5:3390/ -> 10.0.0.5, port 3390 */
    port = 3389u;
    TEST_ASSERT(k93_desk_sanitize_host_endpoint("rdp://10.0.0.5:3390/", host, sizeof(host), &port) == 0 &&
                strcmp(host, "10.0.0.5") == 0 && port == 3390u,
                "sanitize rdp://10.0.0.5:3390/ extracts port 3390");

    /* Leading/trailing whitespace + uppercase scheme + path */
    port = 5900u;
    TEST_ASSERT(k93_desk_sanitize_host_endpoint("  VNC://mac.local:5901/display  ", host, sizeof(host), &port) == 0 &&
                strcmp(host, "mac.local") == 0 && port == 5901u,
                "sanitize whitespace + uppercase VNC://mac.local:5901/display");

    /* moonlight:// without explicit port */
    port = 47989u;
    TEST_ASSERT(k93_desk_sanitize_host_endpoint("moonlight://198.51.100.10", host, sizeof(host), &port) == 0 &&
                strcmp(host, "198.51.100.10") == 0 && port == 47989u,
                "sanitize moonlight://198.51.100.10 preserves port");

    /* rustdesk:// with port + trailing slash */
    port = 21116u;
    TEST_ASSERT(k93_desk_sanitize_host_endpoint("rustdesk://203.0.113.7:21118/", host, sizeof(host), &port) == 0 &&
                strcmp(host, "203.0.113.7") == 0 && port == 21118u,
                "sanitize rustdesk://203.0.113.7:21118/ extracts port 21118");

    /* k93beam:// loopback with port */
    port = 0u;
    TEST_ASSERT(k93_desk_sanitize_host_endpoint("k93beam://127.0.0.1:49300", host, sizeof(host), &port) == 0 &&
                strcmp(host, "127.0.0.1") == 0 && port == 49300u,
                "sanitize k93beam://127.0.0.1:49300 extracts port 49300");

    /* http:// and https:// with query/fragment and userinfo@ */
    port = 80u;
    TEST_ASSERT(k93_desk_sanitize_host_endpoint("http://192.0.2.10:8080/ui?foo=1#top", host, sizeof(host), &port) == 0 &&
                strcmp(host, "192.0.2.10") == 0 && port == 8080u,
                "sanitize http:// with path/query/fragment");
    port = 5900u;
    TEST_ASSERT(k93_desk_sanitize_host_endpoint("vnc://testuser@192.0.2.55:5902/", host, sizeof(host), &port) == 0 &&
                strcmp(host, "192.0.2.55") == 0 && port == 5902u,
                "sanitize strips optional userinfo@ prefix");
    TEST_ASSERT(k93_desk_sanitize_host_endpoint("https://198.51.100.25/", host, sizeof(host), NULL) == 0 &&
                strcmp(host, "198.51.100.25") == 0,
                "sanitize accepts NULL out_port");

    /* Invalid / malformed inputs return -1 */
    port = 5900u;
    TEST_ASSERT(k93_desk_sanitize_host_endpoint("", host, sizeof(host), &port) == -1,
                "sanitize rejects empty string");
    TEST_ASSERT(k93_desk_sanitize_host_endpoint("   ", host, sizeof(host), &port) == -1,
                "sanitize rejects whitespace-only string");
    TEST_ASSERT(k93_desk_sanitize_host_endpoint("vnc://", host, sizeof(host), &port) == -1,
                "sanitize rejects bare scheme vnc://");
    TEST_ASSERT(k93_desk_sanitize_host_endpoint("vnc:///", host, sizeof(host), &port) == -1,
                "sanitize rejects scheme with only slash");
    TEST_ASSERT(k93_desk_sanitize_host_endpoint("host:99999", host, sizeof(host), &port) == -1,
                "sanitize rejects port > 65535");
    TEST_ASSERT(k93_desk_sanitize_host_endpoint("host:0", host, sizeof(host), &port) == -1,
                "sanitize rejects port 0");
    TEST_ASSERT(k93_desk_sanitize_host_endpoint("host:abc", host, sizeof(host), &port) == -1,
                "sanitize rejects non-numeric port");
    TEST_ASSERT(k93_desk_sanitize_host_endpoint(NULL, host, sizeof(host), &port) == -1,
                "sanitize rejects NULL input");

    /* Verify HostStore upsert automatically sanitizes raw URIs & extracts port */
    K93DeskHostStore st;
    k93_desk_host_store_init(&st);
    K93DeskHostProfile mac;
    k93_desk_host_profile_init_preset(&mac, K93_DESK_PRESET_MACOS_SCREEN_SHARING);
    strncpy(mac.name, "Studio Mac", sizeof(mac.name) - 1u);
    strncpy(mac.address, "vnc://192.0.2.111/", sizeof(mac.address) - 1u);
    char id1[K93_DESK_HOST_ID_MAX];
    TEST_ASSERT(k93_desk_host_store_upsert(&st, &mac, id1, sizeof(id1)) == 0,
                "upsert macOS host with vnc:// URI succeeds");
    const K93DeskHostProfile *p1 = k93_desk_host_store_find(&st, id1);
    TEST_ASSERT(p1 != NULL && strcmp(p1->address, "192.0.2.111") == 0 && p1->port == 5900u,
                "upsert sanitized vnc://192.0.2.111/ to 192.0.2.111:5900");

    K93DeskHostProfile rdp;
    k93_desk_host_profile_init_preset(&rdp, K93_DESK_PRESET_WINDOWS_RDP);
    strncpy(rdp.name, "Lab RDP", sizeof(rdp.name) - 1u);
    strncpy(rdp.address, "rdp://10.0.0.5:3390/", sizeof(rdp.address) - 1u);
    char id2[K93_DESK_HOST_ID_MAX];
    TEST_ASSERT(k93_desk_host_store_upsert(&st, &rdp, id2, sizeof(id2)) == 0,
                "upsert RDP host with rdp://host:port/ URI succeeds");
    const K93DeskHostProfile *p2 = k93_desk_host_store_find(&st, id2);
    TEST_ASSERT(p2 != NULL && strcmp(p2->address, "10.0.0.5") == 0 && p2->port == 3390u,
                "upsert sanitized rdp://10.0.0.5:3390/ to 10.0.0.5:3390");

    /* In-place aliasing, IPv6 brackets, bare IPv6, control chars & exact-fit cap */
    {
        char inplace[64];
        snprintf(inplace, sizeof(inplace), "vnc://192.0.2.88:5901/");
        port = 5900u;
        TEST_ASSERT(k93_desk_sanitize_host_endpoint(inplace, inplace, sizeof(inplace), &port) == 0 &&
                    strcmp(inplace, "192.0.2.88") == 0 && port == 5901u,
                    "sanitize handles in-place aliasing raw_input == out_host");

        snprintf(inplace, sizeof(inplace), "vnc:///");
        TEST_ASSERT(k93_desk_sanitize_host_endpoint(inplace, inplace, sizeof(inplace), &port) == -1 &&
                    strcmp(inplace, "vnc:///") == 0,
                    "sanitize in-place aliasing fails cleanly while preserving raw input");
        host[0] = 'X'; host[1] = '\0';
        TEST_ASSERT(k93_desk_sanitize_host_endpoint("vnc:///", host, sizeof(host), &port) == -1 &&
                    host[0] == '\0',
                    "sanitize non-aliased failure clears out_host");

        port = 5900u;
        TEST_ASSERT(k93_desk_sanitize_host_endpoint("[2001:db8::1]:5902", host, sizeof(host), &port) == 0 &&
                    strcmp(host, "2001:db8::1") == 0 && port == 5902u,
                    "sanitize parses bracketed IPv6 with port");

        port = 5900u;
        TEST_ASSERT(k93_desk_sanitize_host_endpoint("vnc://[fe80::1%en0]:5903/", host, sizeof(host), &port) == 0 &&
                    strcmp(host, "fe80::1%en0") == 0 && port == 5903u,
                    "sanitize parses bracketed IPv6 with zone ID");

        port = 5900u;
        TEST_ASSERT(k93_desk_sanitize_host_endpoint("::1", host, sizeof(host), &port) == 0 &&
                    strcmp(host, "::1") == 0 && port == 5900u,
                    "sanitize accepts bare IPv6 ::1 without mangling port");

        TEST_ASSERT(k93_desk_sanitize_host_endpoint("[::1]bad", host, sizeof(host), &port) == -1 &&
                    k93_desk_sanitize_host_endpoint("[::1", host, sizeof(host), &port) == -1 &&
                    k93_desk_sanitize_host_endpoint("[]", host, sizeof(host), &port) == -1,
                    "sanitize rejects malformed IPv6 bracket inputs");

        TEST_ASSERT(k93_desk_sanitize_host_endpoint("192.0.2.1\x01", host, sizeof(host), &port) == -1 &&
                    k93_desk_sanitize_host_endpoint("192.0.2.1 5900", host, sizeof(host), &port) == -1,
                    "sanitize rejects control chars and embedded whitespace");

        char tight[12]; /* "192.0.2.111" is 11 chars + NUL = 12 */
        TEST_ASSERT(k93_desk_sanitize_host_endpoint("vnc://192.0.2.111/", tight, sizeof(tight), NULL) == 0 &&
                    strcmp(tight, "192.0.2.111") == 0,
                    "sanitize succeeds on exact-fit out_host_cap");
        TEST_ASSERT(k93_desk_sanitize_host_endpoint("vnc://192.0.2.111/", tight, 11u, NULL) == -1,
                    "sanitize rejects out_host_cap too small by 1 byte");

        /* Verify clamp scrubs stripped userinfo:secret@ bytes past NUL terminator */
        K93DeskHostProfile scrub_p;
        k93_desk_host_profile_init_preset(&scrub_p, K93_DESK_PRESET_MACOS_SCREEN_SHARING);
        snprintf(scrub_p.name, sizeof(scrub_p.name), "ScrubCheck");
        snprintf(scrub_p.address, sizeof(scrub_p.address), "vnc://alice:SuperSecret99@192.0.2.44:5900/");
        k93_desk_host_profile_clamp(&scrub_p);
        TEST_ASSERT(strcmp(scrub_p.address, "192.0.2.44") == 0,
                    "clamp strips userinfo:secret@ from profile.address");
        int found_residual = 0;
        for (size_t bi = strlen(scrub_p.address); bi < sizeof(scrub_p.address); bi++) {
            if (scrub_p.address[bi] != '\0') {
                found_residual = 1;
                break;
            }
        }
        TEST_ASSERT(found_residual == 0,
                    "clamp zeroes all residual bytes past NUL in profile.address");
    }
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
    test_host_endpoint_sanitizer();
    test_wol_parse_build_and_loopback_udp();

    printf("test_desk_core: passed=%d failed=%d\n", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
