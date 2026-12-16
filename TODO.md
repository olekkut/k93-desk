# K93Desk — Roadmap & TODO

> **Current Status:** `v1.0.0` certified on physical Apple iPad 2 (`iPad2,4` / `K93aAP`, iOS 8.4.1) — `91/91` live silicon self-tests PASS (`15.36 MB` Peak RSS, `11.91 MB` steady), `6/6` live 1024×768 previews PASS, `836/836` dual-compiler (`clang` + `gcc`) C99 host tests PASS, `10/10` `K93ApplianceKit` static/ABI/privacy gates PASS, and `host/k93beam-host/k93beam_host.py --self-check` PASS.

---

## Priority 1 — Live Real-Host End-to-End Testing & Tuning
Test each of the 5 protocol backends against real desktop hosts on your LAN and tune latency, input mapping, and reconnect behavior:

- [ ] **Mode 5 (`K93Beam` + `host/k93beam-host/k93beam_host.py`):**
  - [ ] Run `python3 host/k93beam-host/k93beam_host.py --test-pattern` on Windows/Linux and connect from `K93Desk` on the iPad 2 to verify live 60-FPS H.264 + 250 ms lossless 4:4:4 still-tile refinement end-to-end.
  - [ ] Pair with Windows 11 `MttVDD` (`Virtual-Display-Driver`) set to native **`1024x768 @ 60 Hz`** (`1x` zero-scaling blur) and test real desktop extended-monitor usage + touch/trackpad + Win32 `SendInput`.
  - [ ] Measure real glass-to-glass latency, Wi-Fi bitrate (5 GHz vs 2.4 GHz), and iPad 2 Peak RSS under sustained 30-minute streaming.
- [ ] **Mode 1 (`Moonlight / GameStream` — `Nonary/Vibepollo`, `AlkaidLab/foundation-sunshine`, `Sunshine`, `Apollo`, `Wolf`):**
  - [ ] Test live PIN pairing + `1024x768` virtual display auto-creation against `Vibepollo` / `Foundation-Sunshine` on Windows 11.
  - [ ] Test **Wired USB Mode (`127.0.0.1` loopback override)** via `usbmuxd` with `AlkaidLab/foundation-sunshine` for zero-Wi-Fi-jitter desk monitor operation.
  - [ ] Verify audio stream playback (`K93AudioEngine`) and ENet/UDP input smoothness + packet-loss IDR recovery.
- [ ] **Mode 2 (`Microsoft RDP` + 2026 `IronRDP` Servers):**
  - [ ] Test live connection against native Windows 11 RDP (`CredSSP/NLA` + `RDPGFX AVC420` H.264 + Fast-Path bitmap fallback + `DISP` 1024×768 dynamic resize).
  - [ ] Test against 2026 `IronRDP` hosts (`clintcan/macrdp` / `HMAKT99/ClawTank` on macOS, `MuNeNICK/hypr-rdp` / `zhoorta/waydesk` on Linux Wayland).
  - [ ] *(Optional)* Add an opt-in `K93_USE_FREERDP=1` static `FreeRDP >= 3.32.2` (`WITH_MBEDTLS=ON`, `WITH_INTERNAL_RC4/MD4/MD5=ON`) link path for enterprise RD Gateway / smartcard / full channel compatibility.
- [ ] **Mode 3 (`Lossless 4:4:4 VNC / RFB 3.8`):**
  - [ ] Test live connection against `TigerVNC` / `TightVNC` / `wayvnc` / `Pi-KVM` / macOS Screen Sharing (Standard) with VeNCrypt TLS + ZRLE/Tight dirty-rect updates.
  - [ ] Verify the **1-tap Sharp 4:4:4 VNC Companion Toggle** from an active Moonlight/H.264 session (instant switch to pixel-perfect 4:4:4 text for coding/spreadsheets).
- [ ] **Mode 4 (`RustDesk Self-Hosted H.264`):**
  - [ ] Test live connection against a self-hosted `rustdesk/rustdesk` v1.5.x host + `hbbs`/`hbbr` (and direct LAN `SubnetDesk` TCP `21118`) forcing `VideoFrame.h264s` hardware decode.

---

## Priority 2 — UX, Input & Hardware Ergonomics (v1.1.0)
- [ ] **Touch & Trackpad Calibration:** Add configurable trackpad sensitivity slider, natural vs classic scroll toggle, and two-finger drag / right-click hold gesture tuning in `K93DeskCanvasViewController`.
- [ ] **Portrait Monitor Mode (`768x1024`):** Support rotating the iPad 2 vertically as a dedicated portrait coding/docs side-monitor (requesting `768x1024` via `K93Beam` / `DISP` / `Vibepollo`).
- [ ] **Bluetooth 2.1 Keyboard Layout Mapping:** Verify full modifier combinations (`Ctrl+C/V`, `Alt+Tab`, `Win+D`, `Cmd+Space`, arrow keys, `F1..F12`) on a physical Bluetooth keyboard connected to iPad 2.
- [ ] **Two-Way Clipboard Sync:** Add 1-tap `Send iPad Clipboard` / `Pull Remote Clipboard` buttons in the floating Monitor toolbar across VNC, RDP, and K93Beam.
- [ ] **Session Auto-Reconnect:** Wire `K93KioskController`'s exponential backoff (`K93BackoffState`) into `K93DeskSessionManager` for automatic Wi-Fi roam recovery.
- [ ] **GitHub Actions CI:** Add `.github/workflows/host-tests.yml` checking out `k93-appliance-kit` alongside `k93-desk` and running `tests/run_host_tests.py` + `k93beam_host.py --self-check` on every PR.
