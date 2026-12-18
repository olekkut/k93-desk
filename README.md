# K93Desk v1.2.0

Universal Multi-Protocol Remote Desktop and Wireless Monitor Appliance for Apple iPad 2 (`iPad2,4` / `K93aAP`, 32-bit `armv7`, iOS 8.4.1, 512 MB RAM), built on `K93ApplianceKit v1.1.0`.

## Overview

K93Desk turns an iPad 2 into a fast, low-memory remote workstation client and 1024x768 1x wireless/wired secondary monitor. Instead of bundling bloated browser engines or conflicting background daemons, K93Desk runs five clean-room pure-C99 protocol engines behind a single mutually-exclusive session manager (`K93DeskSessionManager`) and a shared hardware rendering pipeline:

- **Apple A5 Hardware H.264 Decode:** `K93H264Decoder` (`AVSampleBufferDisplayLayer` zero-copy + `VTDecompressionSession` NV12 fallback), forcing 8-bit SDR H.264 (never HEVC/AV1/dual-pass AVC444).
- **PowerVR SGX543MP2 Fast RGB565 & Crisp 4:4:4 Canvas:** `K93GLESFramebufferRenderer` supports both 16-bit **RGB565** (`K93GLESPixelFormatRGB565`, 50% VRAM savings & 2x faster `glTexSubImage2D` uploads) for fluid VNC motion and 32-bit **RGBA8/BGRA8** for razor-sharp 4:4:4 lossless text, backed by a zero-allocation row-packing scratch buffer, pixel-exact letterboxed touch mapping (`renderedContentRectForBounds:`), and mandatory background `glFinish()` safety.
- **Zero-Leak Hardening Across All 5 Backends:** Every background worker loop across VNC, RDP, Moonlight, RustDesk, and K93Beam executes inside inner `@autoreleasepool` scopes with bounded reusable staging rings (4-slot VNC ring capped <= 8 MB), holding sustained streaming RSS flat across hundreds of full-screen frames with real measured `rtt_ms` and `decode_ms` telemetry and 60 Hz pointer-move coalescing.
- **Interactive Credentials, Pairing & Honest State Machine:** `K93DeskSessionManager` strictly separates `isConnecting` from `isStreaming` (`LIVE` appears only after real socket connect + handshake + auth succeed). Missing credentials, auth rejections (`K93DeskErrorAuthFailed` / `K93DeskErrorCredentialsRequired`), and unpaired Moonlight hosts (`K93DeskErrorPairingRequired`) automatically present `K93CredentialsPromptSheet` (or a 4-digit PIN prompt) with the exact server error banner and immediate retry, while `recentConnectionLog` strictly scrubs credentials.
- **Zero-Conflict Protocol Switchboard:** All 5 protocol engines are registered in `K93PluginRegistry` with independent ON/OFF switches. Only one backend can ever be active at a time; switching or disconnecting performs a full teardown and triggers a `K93MemoryCoordinator` Tier 1 trim so inactive backends consume 0 KB RAM and 0% CPU.
- **Hardware-First Ergonomics:** Native 1024x768 1x layout, pixel-exact letterboxed Direct and Trackpad touch input, pinch-to-zoom and pan, Bluetooth 2.1 `UIKeyCommand` hardware keyboard router, on-demand virtual keyboard + `K93KeyboardAccessoryBar` (hidden by default so the remote macOS Dock is never obscured), 1-tap `4:4:4` / `FAST` toggle badge, Fullscreen Kiosk toggle, Wake-on-LAN, Tailscale (`100.x.y.z` / `.ts.net`) support, and a live color-coded Stats HUD (`FPS | Mbps | RTT ms | RSS MB`).

## Supported Protocol Engines (All 5 in One App)

| # | Engine | Transport & Codec | Best For |
| :-: | :--- | :--- | :--- |
| 1 | **Moonlight / GameStream** | HTTPS/TLS + RTSP + UDP RTP H.264 (60 FPS) + Wired USB `127.0.0.1` + 4-digit PIN pairing | Vibepollo, Foundation-Sunshine, Sunshine, Apollo, Wolf, Punktfunk |
| 2 | **Microsoft RDP + IronRDP** | TPKT/X.224 + Mbed TLS 3.6.8 + NLA + RDPGFX AVC420 H.264 + Fast-Path Bitmaps + `DISP` resize | Windows RDP, `macrdp`, `ClawTank`, `hypr-rdp`, `waydesk`, `wayshare` |
| 3 | **VNC / RFB 3.8 & 3.889 Turbo** | RFB 3.8 / 3.889 + Apple ARD Type 30 + VNCAuth DES + VeNCrypt TLS + pipelined 16-bit RGB565/Tight fast motion + 1-tap 32bpp 4:4:4 (`ZRLE`/`Hextile`/`Zlib`/`CopyRect`/`Raw`) | macOS Screen Sharing, `wayvnc`, Pi-KVM, TigerVNC, TightVNC, Proxmox, crisp-text companion |
| 4 | **RustDesk (Self-Hosted)** | Protobuf wire codec + `hbbs`/`hbbr` + Direct LAN TCP 21118 + H.264-only (`VideoFrame.h264s`) | RustDesk v1.1.x / v1.5.x OSS, SubnetDesk direct LAN |
| 5 | **K93Beam LAN** | Custom `K93BM1` 24-byte header + HMAC-SHA256 + H.264 motion + 250 ms Zlib 4:4:4 still-tile refinement | Ultra-lean 1024x768 wireless monitor via native macOS `host/k93beam-host/k93beam_macos.m` or cross-platform `k93beam_host.py` |

See [docs/PROTOCOLS.md](docs/PROTOCOLS.md) for complete per-host configuration guides, port matrices, virtual-display instructions, and troubleshooting.

## Target Hardware & Resource Envelope

- **Device:** Apple iPad 2 (`iPad2,4` / `K93aAP`), Apple A5 dual-core 1.0 GHz Cortex-A9 (`armv7`), PowerVR SGX543MP2 (OpenGL ES 2.0)
- **Display:** 9.7" 1024x768 132 PPI 1x IPS LCD (exact 1:1 pixel mapping with zero scaling blur)
- **OS:** Untethered jailbroken iOS 8.4.1 (`armv7-apple-ios8.0` deployment target)
- **Memory Budget:** Idle < 22 MB RSS, Self-Test Peak < 28 MB RSS, Active Stream < 38 MB Peak RSS (512 MB LPDDR2 Jetsam-safe)
- **Wi-Fi Envelope:** Broadcom BCM4329 802.11n (~45 Mbps practical ceiling; default stream presets target 2-15 Mbps)

## UI Architecture (4-Tab Appliance Shell)

1. **Hosts:** Clean empty-state first launch (zero fake pre-seeded LAN IPs), quick preset ribbon including `macOS Screen Sharing` (defaulting to Fast Motion RGB565/Tight mode with 1-tap 4:4:4 toggle), saved host cards with honest `CONNECTING` / `LIVE` badges, 1-tap Connect/Cancel/Disconnect, Wake-on-LAN trigger, automatic URI sanitization (`vnc://192.0.2.111/`, `rdp://10.0.0.5:3390/`, Tailscale `100.x.y.z` / `.ts.net`), in-place Protocol & Preset editing inside Edit Host, a `"Clear Sample Hosts"` action, automatic `K93CredentialsPromptSheet` on missing or rejected credentials / Moonlight PIN pairing, and all sheets built strictly with `K93OverlayViewController` and `K93NumberPickerSheetController`.
2. **Monitor:** 60-FPS remote display canvas hosting both `K93H264Decoder` (`AVSampleBufferDisplayLayer`) and `K93GLESFramebufferRenderer` (RGB565 fast motion + RGBA8 4:4:4 dirty-rect OpenGL ES 2.0 view), clear Connecting progress & Error recovery overlays (`Retry`, `Edit Host`, `Back to Hosts`), explicit Standby `Local GPU Test Pattern` button, pixel-exact letterboxed Direct vs Trackpad touch input (`renderedContentRect`), pinch-zoom/pan, Bluetooth 2.1 `UIKeyCommand` routing, on-demand virtual keyboard + `K93KeyboardAccessoryBar` (strictly hidden unless virtual keyboard is active), floating collapsible toolbar with `4:4:4` / `FAST` toggle badge, Fullscreen Kiosk toggle, and color-coded Live Stats HUD (`FPS | Mbps | RTT ms | RSS MB`, green `< 30 MB`, amber `30-45 MB`, red `> 45 MB`).
3. **Protocols:** Protocol Switchboard & Global Settings powered by `K93PluginRegistry`. Independently enable/disable each of the 5 protocol engines, view active/inactive non-conflicting status badges, and configure default resolution (`1024x768`), FPS (`30`/`60`), bitrate (`2-15 Mbps`), Wired USB `127.0.0.1` loopback mode, Adaptive Idle Dropper, and TLS TOFU verification policy.
4. **Diagnostics:** `K93DiagnosticsViewController` with live Mach RSS, Peak RSS, Memory Tier 1/2/3 cache purge controls, device/Wi-Fi/battery telemetry, Mbed TLS 3.6.8 updatable Mozilla Root CA bundle manager, and 1-tap live silicon self-test trigger.

## Building & Testing

All builds and host tests should be serialized with `flock /tmp/k93-kit-build.lock`:

```bash
# Run host C99 unit tests (clang + gcc -std=c99 -Wall -Wextra -Werror),
# 127.0.0.1 loopback protocol round-trips (including RGB565, 500-frame leak stress,
# and all 5 backends), and all 10 K93 gates:
flock /tmp/k93-kit-build.lock python3 tests/run_host_tests.py

# Cross-compile armv7-apple-ios8.0 K93Desk.app:
flock /tmp/k93-kit-build.lock make

# Build installable Cydia/dpkg package (~/k93a-out/k93-desk/org.olekkut.k93desk_1.2.0_iphoneos-arm.deb):
flock /tmp/k93-kit-build.lock make deb

# Run all 10 K93ApplianceKit static, ABI, privacy, C99, and armv7 Mach-O binary gates:
flock /tmp/k93-kit-build.lock make gates
```

### On-Device Verification & Hardware Soak Benchmarks (iPad 2)

```bash
# Run 100+ live silicon assertions + Peak RSS < 28 MB check:
/Applications/K93Desk.app/K93Desk --self-test

# Capture 6 live 1024x768 1x UI previews:
/Applications/K93Desk.app/K93Desk --render-previews /tmp/k93desk-previews

# Live VNC / macOS Screen Sharing hardware soak benchmark (Fast RGB565 vs Lossless 4:4:4):
# Reads K93_TEST_USER and K93_TEST_PASS strictly from environment (never logged).
# Fails (exit 1) if frames == 0, peak_rss_mb > 35.0, or leak_mb > 5.0.
K93_TEST_USER=macuser K93_TEST_PASS=macpass \
  /Applications/K93Desk.app/K93Desk --live-vnc-bench 192.0.2.10:5900 --seconds 20 --lossless 0

K93_TEST_USER=macuser K93_TEST_PASS=macpass \
  /Applications/K93Desk.app/K93Desk --live-vnc-bench 192.0.2.10:5900 --seconds 20 --lossless 1

# Live K93Beam hardware VideoToolbox H.264 soak benchmark (optional K93_TEST_TOKEN):
K93_TEST_TOKEN=k93beam-demo \
  /Applications/K93Desk.app/K93Desk --live-beam-bench 192.0.2.10:49300 --seconds 20
```

### K93Beam Companion Host Quickstart

Run either the native zero-dependency macOS hardware VideoToolbox host (`host/k93beam-host/k93beam_macos.m`) or the cross-platform Python 3 companion host (`host/k93beam-host/k93beam_host.py`):

```bash
# Native macOS (Intel QuickSync / Apple Silicon VideoToolbox H.264, macOS 12+):
make -C host/k93beam-host
./host/k93beam-host/k93beam-macos --port 49300 --width 1024 --height 768 --fps 30 --bitrate 6000 --token k93beam-demo

# Instant cross-platform synthetic test pattern (no virtual display required):
python3 host/k93beam-host/k93beam_host.py --test-pattern --port 49300 --token k93beam-demo
```

## Compliance & Quality Gates

K93Desk enforces all 10 `K93ApplianceKit` static, ABI, anti-slop, privacy, and binary verification gates:
- Zero `UIAlertController`, zero `UIPickerView` directly in app UI, zero `UIVisualEffectView` / `UIWebView` / `WKWebView`
- Zero iOS 9+ APIs (`UIStackView`, `NSLayoutAnchor`, `kCGImageSourceSubsampleFactor`, `os_unfair_lock`, etc.)
- Zero CoreAnimation offscreen FBO drop shadows or scroll-cell `cornerRadius + masksToBounds`
- Zero C++ / C++17 `libc++.dylib` ABI traps (100% pure C99 engines + Objective-C ARC UI)
- Strict dual-compiler (`clang` + `gcc`) `-std=c99 -Wall -Wextra -Werror` clean on every `.c` engine under `src/`
- 0 compiler warnings on `armv7-apple-ios8.0` cross-compilation
