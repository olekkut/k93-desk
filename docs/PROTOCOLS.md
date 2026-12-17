# K93Desk v1.1.0 Protocol & Host Setup Guide

This guide covers host configuration, port requirements, virtual display tuning, and Apple A5 (`armv7`, iOS 8.4.1, 1024x768 1x) optimization for all five K93Desk protocol engines.

## Universal iPad 2 Display & Network Rules

Regardless of protocol, follow these rules for razor-sharp visuals and locked 60 FPS on iPad 2 hardware:

1. **Exact 1024x768 1x Virtual Display:** Set the host virtual monitor to native `1024x768` at 100% scaling (`1x`). This maps 1:1 to the iPad 2's 132 PPI IPS LCD panel with zero interpolation blur.
2. **H.264 8-Bit SDR Only:** The Apple A5 VideoToolbox hardware decoder accelerates H.264 (`avc1`, 8-bit SDR, Baseline/Main/High up to Level 4.1). Never force HEVC/H.265, AV1, 10-bit HDR, or dual-pass AVC444.
3. **Wi-Fi Bitrate Envelope:** The iPad 2 BCM4329 radio tops out around ~45 Mbps in clean 5 GHz 802.11n environments. Use **4-8 Mbps at 30 FPS** for desktop coding/reading, or **8-14 Mbps at 60 FPS** for fluid motion.
4. **Crisp Text Option:** H.264 uses 4:2:0 chroma subsampling, which can soften 1-pixel colored syntax highlighting. Use **K93Beam** (automatic 250 ms lossless 4:4:4 still-tile refinement), **VNC 4:4:4**, or configure an optional **VNC companion port** on any H.264 host profile so the canvas toolbar's 1-tap **4:4:4** toggle switches instantaneously.
5. **Security Boundary:** Always expose remote desktop ports strictly on a trusted LAN, WireGuard tunnel, Tailscale tailnet, or USB loopback (`127.0.0.1`) rather than raw public Internet ports.

## Protocol Matrix & Default Ports

| Engine | Default Ports | Codec / Surface | Encryption | Presets Included |
| :--- | :--- | :--- | :--- | :--- |
| **Moonlight / GameStream** | TCP 47984 (HTTPS), 47989 (HTTP), 48010 (RTSP); UDP 47998-48000 | H.264 8-bit SDR (`K93H264Decoder`) | TLS 1.2/1.3 (Mbed TLS 3.6.8) + PIN cert pairing | Vibepollo, Foundation-Sunshine, Sunshine/Apollo, Wolf |
| **Microsoft RDP / IronRDP** | TCP 3389 | RDPGFX AVC420 H.264 + Fast-Path Bitmaps (`K93H264Decoder` + `K93GLESFramebufferRenderer`) | TLS 1.2/1.3 + NLA/CredSSP (TOFU/LAN cert pinning) | Windows RDP, `macrdp`, `ClawTank`, `hypr-rdp`, `waydesk`, `wayshare` |
| **VNC / RFB 3.8 / 3.889** | TCP 5900 | Lossless 4:4:4 Raw/CopyRect/RRE/Hextile/Zlib/ZRLE/Tight (`K93GLESFramebufferRenderer`) | Apple ARD Type 30 (DH + MD5 + AES-128-ECB), VeNCrypt TLS (Mbed TLS 3.6.8), or VNCAuth DES | `wayvnc`, Pi-KVM, TigerVNC, macOS Screen Sharing |
| **RustDesk OSS** | TCP 21116 (`hbbs`), 21117 (`hbbr`), 21118 (Direct LAN) | H.264-only `VideoFrame.h264s` (`K93H264Decoder`) | Session stream cipher + password hash auth | RustDesk OSS, SubnetDesk Direct LAN |
| **K93Beam LAN** | TCP/UDP 49300 | H.264 motion + 250 ms Zlib BGRA 4:4:4 still tiles (dual pipeline) | HMAC-SHA256 token + optional Mbed TLS 3.6.8 | K93Beam LAN |

---

## Mode 1: Moonlight / GameStream H.264 60 FPS

K93Desk implements a clean-room GameStream/Sunshine client that requests explicit `width=1024&height=768&fps=30|60&codec=h264` parameters and forces H.264 8-bit SDR during RTSP `OPTIONS`/`DESCRIBE`/`SETUP`/`ANNOUNCE`/`PLAY` negotiation.

### 1.1 Vibepollo (`Nonary/Vibepollo`) & Apollo / Sunshine
1. Install Vibepollo (Windows or Linux beta) or Sunshine/Apollo on the host PC.
2. Open the host Web UI (default `https://localhost:47990`) and ensure **H.264** encoding is enabled (NVENC, QuickSync, AMF, VA-API, or VideoToolbox).
3. In Vibepollo / Apollo, enable **Client-Matched Virtual Display** so the host creates an exact `1024x768` headless virtual monitor automatically on launch without disturbing your physical monitors.
4. In K93Desk, add a host with preset **Vibepollo** or **Sunshine / Apollo**, enter the host LAN IP (port `47989` HTTP / `47984` HTTPS), set `1024x768`, `60 FPS`, `10 Mbps`, and complete the 4-digit PIN pairing in the host Web UI.

### 1.2 Foundation-Sunshine (`AlkaidLab/foundation-sunshine`) & Wired USB Mode
Foundation-Sunshine includes the Zako virtual display driver and supports wired iPad USB streaming over local loopback tunnels (`usbmuxd` / `iproxy`).
1. Install Foundation-Sunshine on Windows and enable the Zako virtual display adapter.
2. **Wi-Fi Mode:** Connect directly to the host LAN IP on port `47989`/`47984` using the **Foundation-Sunshine** preset.
3. **Wired USB Mode (`127.0.0.1`):**
   - Connect the iPad 2 over 30-pin USB and forward the host Sunshine ports into the iPad's `127.0.0.1` loopback (or via your USB tunnel helper).
   - Enable **Wired USB Mode (127.0.0.1)** in the host profile or in the **Protocols** tab. K93Desk automatically overrides the destination to `127.0.0.1`, avoiding BCM4329 Wi-Fi contention and delivering rock-solid 60 FPS even in congested RF environments.

### 1.3 Games-on-Whales Wolf (`games-on-whales/wolf`)
1. Deploy Wolf via Docker with GPU passthrough (`gst-wayland-display` virtual Wayland compositor).
2. Pair using the standard Moonlight PIN flow via the **Wolf** preset; Wolf spawns an isolated `1024x768` H.264 Wayland desktop container per client.

---

## Mode 2: Microsoft RDP & 2026 IronRDP Servers

K93Desk speaks TPKT (RFC 1006), X.224 (`PROTOCOL_SSL` / `PROTOCOL_HYBRID` NLA), MCS, Fast-Path Bitmap Updates (uncompressed + RLE), `drdynvc` RDPGFX **AVC420 H.264** (single-pass only, never dual-pass AVC444), and `DISP` dynamic display resize. All PDU parsers enforce strict bounds checks and 32-bit overflow guards.

### 2.1 Windows 10 / 11 Pro & Server (Native RDP)
1. Enable **Settings -> System -> Remote Desktop -> Enable Remote Desktop** (TCP port `3389`).
2. For best H.264 AVC420 performance, in Local Group Policy (`gpedit.msc`) under **Computer Configuration -> Administrative Templates -> Windows Components -> Remote Desktop Services -> Remote Desktop Session Host -> Remote Session Environment**:
   - Enable **Prioritize H.264/AVC 444 Graphics mode for Remote Desktop Connections**: set to **Disabled** (ensures single-pass AVC420 instead of dual-pass AVC444).
   - Enable **Use hardware graphics adapters for all Remote Desktop Services sessions**: **Enabled**.
3. In K93Desk, add a host using the **Windows RDP** preset, enter username/password (never logged to disk in plaintext logs), and keep resolution at `1024x768`.

### 2.2 macOS via `clintcan/macrdp` or `HMAKT99/ClawTank`
Both servers embed Rust `IronRDP` + `ScreenCaptureKit` + `VideoToolbox` H.264 to expose macOS natively over TCP `3389`:
1. **`macrdp`:** Install the Homebrew cask or binary, grant Screen Recording and Accessibility permissions in System Settings, and launch `macrdp` with a `1024x768` virtual display (or let K93Desk send a `DISP` resize PDU on connect). Authenticate using your macOS account credentials over TLS + CredSSP/NLA.
2. **`ClawTank`:** Start the ClawTank daemon on LAN or Tailscale with single-monitor H.264 mode enabled. In K93Desk, choose the **macrdp / ClawTank** preset and connect on port `3389`.

### 2.3 Linux Wayland via `MuNeNICK/hypr-rdp`, `zhoorta/waydesk`, or `wesleygrimes/wayshare`
1. **`hypr-rdp` (Hyprland 0.54+):** Configure `hypr-rdp` with VA-API/NVENC H.264 AVC420 and headless virtual output support (`1024x768`). K93Desk connects on TCP `3389` and issues a `DISP` resize PDU matching the iPad 2 panel.
2. **`waydesk` (Multi-user Wayland VDI):** Run `waydesk` behind WireGuard or LAN loopback with Sway/Hyprland/KDE sessions. Point K93Desk at the WireGuard IP on port `3389` with the **hypr-rdp / waydesk** preset.
3. **`wayshare` (Hyprland dual RDP + Apple Screen Sharing):** Enable the IronRDP listener on TCP `3389` and connect with the **Wayshare** preset.

### TLS Certificate Verification (TOFU)
Self-signed LAN RDP certificates are common on Windows, `macrdp`, and Wayland hosts. In the **Protocols** tab, enable **TLS TOFU (Trust On First Use)** for LAN servers; K93Desk pins the server certificate SHA-256 fingerprint on first connection and alerts you if it changes unexpectedly.

---

## Mode 3: Lossless 4:4:4 VNC / RFB 3.8 & macOS Screen Sharing (RFB 3.889)

K93Desk renders RFB 3.8 / 3.889 dirty rectangles (`Raw`, `CopyRect`, `RRE`, `Hextile`, `Zlib`, `ZRLE`, `Tight`) directly onto a persistent 1024x768 RGBA8 OpenGL ES 2.0 texture using `glTexSubImage2D`. After `ServerInit`, K93Desk explicitly negotiates 32-bit RGBA8888 via `SetPixelFormat` while accurately converting arbitrary server pixel formats (including macOS 32bpp BGRA/BGRX, 16bpp RGB565, and 8bpp formats). With 4:4:4 chroma fidelity and nearest-neighbor 1:1 pixel mapping, small 8-10 pt monospace text is as sharp as a native display.

### 3.1 Linux Wayland (`any1/wayvnc`)
1. On Sway, Hyprland, or other wlroots compositors, create a `1024x768` headless output if desired:
   ```bash
   swaymsg create_output
   swaymsg output HEADLESS-1 mode 1024x768@60Hz
   wayvnc 0.0.0.0 5900 --output=HEADLESS-1
   ```
2. Configure VeNCrypt TLS certificates in `~/.config/wayvnc/config` for encrypted transport over Mbed TLS 3.6.8.
3. In K93Desk, select the **wayvnc / Pi-KVM** preset on port `5900`.

### 3.2 Pi-KVM, Proxmox, TigerVNC & TightVNC
- **Pi-KVM:** Enable the built-in VNC server (`kvmd-vnc` on port `5900`) and authenticate with VNCAuth or VeNCrypt TLS.
- **TigerVNC (`x0vncserver` / `Xvnc`):** Start a native `1024x768` session (`Xvnc :2 -geometry 1024x768 -depth 24 -SecurityTypes TLSVnc,VncAuth`) and connect on port `5902`.

### 3.3 macOS Built-In Screen Sharing (`RFB 003.889` + Apple ARD Security Type 30 + Hextile)
K93Desk v1.1.0 natively supports macOS Screen Sharing's `RFB 003.889` handshake, **Apple Remote Desktop (ARD) Security Type 30**, and **Hextile (encoding 5)** tiles without requiring legacy VNC-only workarounds:

1. On the Mac, enable **System Settings -> General -> Sharing -> Screen Sharing** (listens on TCP `5900`).
2. In K93Desk, tap the **macOS Screen Sharing** preset chip (defaults to VNC, port `5900`, `tls_enabled = false`, lossless 4:4:4 enabled).
3. Enter the Mac's hostname, IP address, or paste a macOS Screen Sharing URI such as `vnc://192.0.2.111/` or `vnc://mac.local:5900/`; K93Desk's endpoint sanitizer (`k93_desk_sanitize_host_endpoint`) automatically strips the scheme and trailing slash and extracts any explicit `:port`.
4. Immediately after saving the host, K93Desk opens the **Host Credentials** sheet so you can enter your macOS account username and password in one uninterrupted flow.
5. During connection, K93Desk parses the Mac's `RFB 003.889` greeting, negotiates `RFB 003.008` and Security Type `30` (Apple ARD), performs the Diffie-Hellman (`g^x mod p`) exchange, derives the 128-bit key via `MD5(shared_secret)`, encrypts the 128-byte `[username[64] | password[64]]` credential block with AES-128-ECB (via Mbed TLS `mbedtls_mpi` and `mbedtls_aes_crypt_ecb` on device, securely wiping ephemeral DH private keys, shared secret, AES key, and plaintext buffer immediately), and renders incoming `Hextile`, `Raw`, `CopyRect`, `Zlib`, `ZRLE`, and `Tight` updates directly on the OpenGL ES 2.0 4:4:4 canvas.
6. Legacy VNCAuth (Security Type `2`) remains supported if **VNC viewers may control screen with password** is enabled instead of macOS user login.

### 3.4 Crisp 4:4:4 Companion Mode
Any H.264 host profile (Moonlight, RDP, RustDesk) can specify an optional **VNC Companion Port** (for example `5900`). Tap the **4:4:4** pill in the Monitor canvas toolbar to switch cleanly from H.264 streaming to lossless VNC on the same host when reading dense code or spreadsheets, then tap again to return to 60-FPS H.264.

---

## Mode 4: RustDesk Self-Hosted H.264

K93Desk includes a zero-bloat pure-C99 Protobuf wire codec compatible with RustDesk v1.1.x and v1.5.x (`rendezvous.proto` and `message.proto`). During session setup, K93Desk explicitly negotiates **H.264 only (`VideoFrame.h264s = 10`)** and rejects VP9/AV1/H.265 so the Apple A5 hardware decoder handles 100% of video decode.

### 4.1 Self-Hosted `hbbs` / `hbbr` Server
1. Deploy standard open-source `hbbs` (TCP/UDP `21116`) and `hbbr` (TCP `21117`) on your homelab or VPS.
2. Configure the remote RustDesk client with your ID/Relay server address and public key, and set a permanent password for unattended access.
3. In K93Desk, choose the **RustDesk OSS** preset, set the rendezvous host/port (`21116`), peer ID, and password.

### 4.2 Direct LAN IP Mode (`SubnetDesk` / Direct TCP 21118)
For zero-server LAN use:
1. Enable **Direct IP Access** in RustDesk Settings -> Security (listens on TCP `21118`).
2. In K93Desk, choose the **SubnetDesk / Direct LAN** preset, enter the host's LAN IP and port `21118`, and connect directly with zero rendezvous round-trips.

---

## Mode 5: K93Beam LAN Wireless Monitor

K93Beam is K93Desk's custom ultra-lean wire protocol (`K93BM1` magic, 24-byte header, HMAC-SHA256 authentication) designed specifically for iPad 2's Apple A5 + SGX543MP2 + BCM4329 envelope:

- **During Motion (Scrolling / Video / Window Dragging):** Hardware-decoded H.264 at 30 or 60 FPS via `K93H264Decoder`.
- **Adaptive Idle Dropper:** Drops frame rate to 3 FPS when the desktop is static, conserving Wi-Fi airtime and battery.
- **Automatic 4:4:4 Still Refinement:** 250 ms after motion stops, the host sends lossless Zlib-compressed BGRA dirty tiles (`STILL_444_TILE`) that K93Desk composites directly onto `K93GLESFramebufferRenderer` for crystal-clear 4:4:4 text.

### Quickstart with `host/k93beam-host/k93beam_host.py`

1. **Instant Synthetic Test Pattern (any OS with Python 3):**
   ```bash
   python3 host/k93beam-host/k93beam_host.py --test-pattern --port 49300 --token k93beam-demo
   ```
2. **Windows 10/11 (Virtual Display + Hardware H.264):**
   - Install `MttVDD` or `Parsec VDD` and add a `1024x768@60Hz` virtual display.
   - Run `k93beam_host.py` targeting that display with `ffmpeg` (`h264_nvenc`, `h264_qsv`, `h264_amf`, or `libx264 -preset ultrafast -tune zerolatency`) and native Win32 `SendInput`.
3. **Linux X11 / Wayland:**
   - Create a `1024x768` virtual output (`xrandr`, EVDI, or `krfb-virtualmonitor`) and run `k93beam_host.py` with `h264_vaapi`/`h264_nvenc`/`libx264` and `xdotool`/`ydotool`.
4. **macOS:**
   - Create a `1024x768` 1x virtual display in BetterDisplay and run `k93beam_host.py` with `h264_videotoolbox`.
5. In K93Desk, add a host with the **K93Beam LAN** preset, enter the host IP, port `49300`, and matching auth token, and tap **Connect**.

---

## Endpoint URI Sanitization, Credentials Flow & Honest Connection State

- **Automatic URI Sanitization (`k93_desk_sanitize_host_endpoint`):** You may paste full URIs directly into the Host Address field (for example `vnc://192.0.2.111/`, `rdp://10.0.0.5:3390/`, `moonlight://198.51.100.10`, `rustdesk://203.0.113.7:21118/`, or `k93beam://127.0.0.1:49300`). K93Desk strips leading/trailing whitespace, URI schemes (`vnc://`, `rdp://`, `moonlight://`, `rustdesk://`, `k93beam://`, `http://`, `https://`), optional `userinfo@`, and trailing `/path`, and automatically extracts explicit `:port` overrides while preserving preset default ports when no port is present.
- **Streamlined Credentials Flow:** Creating a new credential-backed host (macOS Screen Sharing, VNC, RDP, or RustDesk) immediately presents the **Host Credentials** sheet (Username + Password with Skip/Save) so authentication details are ready on the first connection attempt. Credentials are never logged to the connection log or disk debug logs.
- **Honest Connection State Machine (Zero Fake LIVE States):** Across all 5 backends, K93Desk strictly distinguishes `CONNECTING` from `STREAMING`:
  - While connecting, the top status pill shows `<PROTO> CONNECTING...`, the host card shows a blue `CONNECTING` badge with a `Cancel` action, and the Monitor tab displays a specular progress card with live handshake stages (for example `"Connecting TCP to host:5900..."`, `"RFB 3.889 handshake..."`, `"Authenticating (Apple ARD Type 30)..."`).
  - The green `LIVE` badge and `<PROTO> LIVE` status pill appear **only** after the real socket connection, protocol handshake, and authentication succeed (`isStreaming == YES`).
  - On any failure (refused/timed-out TCP socket, TLS error, wrong password, or server auth rejection), K93Desk records `lastErrorMessage` and the timestamped `recentConnectionLog` (20-entry ring buffer), displays a clear error card with `Retry`, `Edit Host`, and `Back to Hosts`, and tears down the failed backend cleanly so host cards return to idle.
  - The **Local GPU Test Pattern** remains an explicit labeled action in Standby mode and is never auto-triggered when connecting to a host.

## Wake-on-LAN (WoL)

Add the host's Ethernet MAC address (`AA:BB:CC:DD:EE:FF` or `AA-BB-CC-DD-EE-FF`) in the host editor sheet. Tapping **Wake** on any host card transmits a standard 102-byte IEEE magic packet (`6x 0xFF` followed by 16 repetitions of the 6-byte MAC) via UDP broadcast to `255.255.255.255:9`.

## Keyboard & Input Shortcuts

- **Touch Modes (Monitor Toolbar):**
  - **Direct Touch:** Single tap = left click at exact pixel, long press = right click, two-finger tap = right click, two-finger drag = vertical/horizontal scroll, pinch = smooth zoom (1.0x to 3.0x).
  - **Trackpad Mode:** Relative cursor movement with acceleration, tap-to-click, two-finger tap for right click, and two-finger scroll.
- **Virtual Keyboard + `K93KeyboardAccessoryBar`:** Includes sticky `CTRL`, `ALT`, `WIN/CMD`, plus `ESC`, `TAB`, `Ctrl+Alt+Del`, `Alt+Tab`, arrow keys, and `F1`-`F12`.
- **Bluetooth 2.1 Hardware Keyboard (`UIKeyCommand`):** Automatically forwards arrow keys, Escape, Tab, Ctrl+A..Z, Cmd+1..4 (tab switching when not in kiosk mode), and Cmd+F (fullscreen kiosk toggle).
