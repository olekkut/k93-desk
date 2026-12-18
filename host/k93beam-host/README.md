# K93Beam Companion Hosts (`k93beam-macos` & `k93beam_host.py`)

Ultra-lean wireless monitor companion hosts for **K93Desk v1.3.0** on Apple iPad 2 (`1024x768` 1x IPS LCD, iOS 8.4.1).

Two zero-third-party-dependency hosts are included, both speaking the exact **K93BM1** binary wire protocol:

1. **`k93beam-macos` (`k93beam_macos.m`, v1.3.0)** — Native macOS 12+ hardware server (Intel `x86_64` + Apple Silicon `arm64`). Uses ONLY Apple system frameworks (`CGDisplayStream` GPU scaling + `VideoToolbox` QuickSync/Apple Silicon H.264 Baseline 3.1 + banded lossless Zlib 4:4:4 still tiles + native `CGEvent` mouse/scroll/keyboard + Bonjour `_k93beam._tcp.` LAN discovery + optional TLS 1.2+ listener). Zero Homebrew, zero `ffmpeg`, zero pip packages!
2. **`k93beam_host.py`** — Zero-dependency Python 3 cross-platform companion host for Windows (`MttVDD`/`Parsec VDD`), Linux (`X11`/`Wayland`), macOS, and built-in `--test-pattern` mode.

---

## Why K93Beam?

K93Beam implements the ultra-lean **K93BM1** binary wire protocol engineered specifically for the iPad 2's 32 nm Apple A5 hardware H.264 decoder, PowerVR SGX543MP2 OpenGL ES 2.0 GPU, and 45 Mbps BCM4329 Wi-Fi envelope:

- **24-byte wire header** (`K93BM1` magic, zero JSON/SDP/WebRTC bloat, scatter/gather single-segment `sendmsg` framing)
- **Constant-time mutual HMAC-SHA256 authentication** (`--token` or open LAN, `TCP_NODELAY`, optional `--tls-cert`/`--tls-key`)
- **Bonjour `_k93beam._tcp.` auto-discovery** (publishes version, port, TLS state, auth state, and host name for 1-tap K93Desk LAN discovery)
- **Hardware H.264 30/60 FPS during motion** (Baseline 3.1, zero B-frames, real-time, bounded 2-frame backpressure, Annex-B SPS/PPS prepended on every IDR keyframe)
- **Adaptive idle frame dropper** (drops to `3 FPS` when frame diff is zero to save Wi-Fi airtime and iPad 2 battery)
- **Crisp 4:4:4 still refinement** (sends lossless Zlib-compressed BGRA tiles in `512 KiB` bands `250 ms` after motion stops for razor-sharp 1:1 text with flat client RSS and immediate `PONG` preemption between bands)
- **16-byte compact input** (absolute/relative mouse, multi-click state, scroll wheel, keyboard keysyms/VKs, UTF-32 Unicode text, and macOS/Windows/Linux shortcuts)
- **Priority microsecond `PING`/`PONG` RTT** (`< 25 ms` LAN target, immediate RX thread start + TX preemption) and immediate `KEYFRAME_REQ` / dynamic `MODE_CTRL`
- **Structured session diagnostics** (`--log-file <path>` with connect, auth, hardware/software encoder init, FPS, IDR count, RTT turnaround, and disconnect reason)

---

## Native macOS Hardware Host (`k93beam-macos`)

Compiles cleanly on **macOS 12+ (Monterey / Ventura / Sonoma / Sequoia)** for Intel (`x86_64`, including MacBook Air 2017 / Intel QuickSync HD 6000) and Apple Silicon (`arm64`) using only Xcode Command Line Tools (`/usr/bin/clang`) and macOS system frameworks.

### 1-Command Build & Verify on macOS

```bash
cd host/k93beam-host
make                      # Native build for this Mac (x86_64 or arm64)
# or:
make universal            # Universal 2 fat binary (x86_64 + arm64)

./k93beam-macos --self-check
```

### 1-Command Run on macOS

```bash
# Default: main display GPU-scaled to 1024x768 @ 60 FPS, 8 Mbps, 4:4:4 still + Bonjour enabled, port 49300
./k93beam-macos --token mysecret

# Or open LAN (no token), 30 FPS, 6 Mbps, with structured log file:
./k93beam-macos --fps 30 --bitrate 6000 --log-file /tmp/k93beam.log

# Optional TLS 1.2+ encryption (using Security.framework, zero external libs):
openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
  -keyout beam.key -out beam.crt -subj "/CN=k93beam-macos"
./k93beam-macos --tls-cert beam.crt --tls-key beam.key --token mysecret

# List active displays (or BetterDisplay virtual screen) and target a specific display:
./k93beam-macos --list-displays
./k93beam-macos --display 1 --width 1024 --height 768 --fps 60 --token mysecret
```

### macOS Permission Checklist (TCC)

macOS protects screen capture and synthetic input via TCC. Grant permissions to the terminal app running `k93beam-macos` (e.g., **Terminal.app** or **iTerm2**) or to the `k93beam-macos` binary itself:

1. **Screen Recording (Required for display capture):**
   - **macOS 12 (Monterey):** *System Preferences* -> *Security & Privacy* -> *Privacy* -> **Screen Recording** -> check Terminal (or `k93beam-macos`).
   - **macOS 13+ (Ventura / Sonoma / Sequoia):** *System Settings* -> *Privacy & Security* -> **Screen Recording** -> enable Terminal (or `k93beam-macos`).
   - Quit and reopen Terminal after enabling.
2. **Accessibility (Required for remote mouse, scroll & keyboard control):**
   - **macOS 12 (Monterey):** *System Preferences* -> *Security & Privacy* -> *Privacy* -> **Accessibility** -> check Terminal (or `k93beam-macos`).
   - **macOS 13+ (Ventura / Sonoma / Sequoia):** *System Settings* -> *Privacy & Security* -> **Accessibility** -> enable Terminal (or `k93beam-macos`).
   - For view-only streaming without Accessibility permission, pass `--no-input`.

If either permission is missing at startup, `k93beam-macos` automatically prints an actionable reminder to `stderr` rather than failing silently.

### Connect from K93Desk on iPad 2

1. Open **K93Desk** -> check **Discovered on LAN** for your Mac (`_k93beam._tcp.`) and tap to add/connect automatically with the matching TLS and port settings — or tap **Add Host** -> choose preset **K93Beam LAN** (defaults to `tls_enabled = false`, port `49300`).
2. Enter your Mac's LAN or Tailscale IP (if adding manually).
3. Enter the matching `--token` value in the Token/Credential field (or leave blank if running open-LAN without `--token`).
4. Keep TLS disabled for default open-LAN mode (or enable TLS if you launched `k93beam-macos` with `--tls-cert`/`--tls-key`). If TLS is accidentally enabled against a plaintext host, K93Desk detects the mismatch immediately and offers 1-tap **Disable TLS & Retry**.
5. Tap **Connect**.

### `k93beam-macos` CLI Reference

| Option | Default | Description |
| :--- | :--- | :--- |
| `--bind ADDR` | `0.0.0.0` | Listen address (IPv4 or IPv6) |
| `--port PORT` | `49300` | TCP listen port (matches `K93_DESK_PORT_BEAM`) |
| `--width N` / `--height N` | `1024` / `768` | Output stream dimensions (`64`..`2048`, rounded even for H.264) |
| `--fps N` | `60` | Target active capture/encode FPS (`1`..`60`) |
| `--idle-fps N` | `3` | Adaptive idle keepalive floor FPS (`1`..`30`) |
| `--bitrate KBPS` | `8000` | VideoToolbox H.264 target bitrate in kbps (`500`..`25000`) |
| `--display INDEX\|ID` | main display | Display index from `--list-displays` or `CGDirectDisplayID` |
| `--list-displays` | off | Print active macOS displays and exit |
| `--token SECRET` | env `K93BEAM_TOKEN` | Shared HMAC-SHA256 authentication secret (never logged) |
| `--tls-cert PATH` | disabled | Optional PEM certificate file to enable TLS 1.2+ listener |
| `--tls-key PATH` | disabled | Optional PEM private key file (requires `--tls-cert`) |
| `--name LABEL` | local hostname | Bonjour `_k93beam._tcp.` display name |
| `--no-bonjour` | off (Bonjour on) | Disable Bonjour `_k93beam._tcp.` LAN advertisement |
| `--log-file PATH` | disabled | Append timestamped structured per-session diagnostics to file (`0600`) |
| `--still-444 [0\|1]` | `1` (on) | Enable/disable banded lossless Zlib 4:4:4 still tile refinement |
| `--no-still-444` | off | Disable lossless Zlib 4:4:4 still tiles |
| `--still-delay-ms MS` | `250` | Static delay before sending lossless 4:4:4 bands (`50`..`5000`) |
| `--stretch` | off (aspect-fit) | Fill full `width x height` instead of preserving display aspect ratio |
| `--no-input` | off | View-only mode (disables `CGEvent` injection; no Accessibility permission required) |
| `--one-shot` | off | Serve one client session then exit cleanly |
| `--quiet` | off | Suppress routine console logs (structured `--log-file` still records) |
| `--self-check` | off | Run K93BM1 wire, HMAC-SHA256, AVCC->Annex-B, Zlib & loopback self-check and exit |
| `-h`, `--help` | — | Print usage summary and exit |

---

## Cross-Platform Python Host (`k93beam_host.py`)

### Quick Start (Instant Test Pattern, Zero Dependencies)

Run on Windows, Linux, or macOS with only Python 3.8+:

```bash
python3 k93beam_host.py --test-pattern --token mysecret
```

Verify the wire protocol end-to-end on localhost (and portable C99 wire tests via `make check-wire`):

```bash
python3 k93beam_host.py --self-check
make check-wire
```

### Live Virtual Monitor Setup (Exact 1024x768 1x Pixel Grid)

Configure a dedicated **1024x768** virtual monitor so the iPad 2 displays every pixel 1:1 with zero scaling blur, then install `ffmpeg` on PATH.

#### Windows 10 / 11 (MttVDD or Parsec VDD)

1. Install **Virtual Display Driver (MttVDD)** or **Parsec VDD** and add a `1024x768 @ 60 Hz` mode.
2. Position the virtual display to the right of your main monitor in Windows Display Settings (for example, `offset-x = 1920`, `offset-y = 0` beside a 1080p primary monitor).
3. Start the host (auto-selects `h264_nvenc`, `h264_qsv`, `h264_amf`, or `libx264` + Win32 `SendInput`):

```powershell
python k93beam_host.py --width 1024 --height 768 --fps 60 --offset-x 1920 --offset-y 0 --token mysecret
```

#### Linux (X11 or Wayland)

**Option A - X11 (`xrandr` / `EVDI`):**
```bash
xrandr --newmode "1024x768_60" 63.50 1024 1072 1176 1328 768 771 775 798 -hsync +vsync
xrandr --addmode VIRTUAL1 1024x768_60
xrandr --output VIRTUAL1 --mode 1024x768_60 --right-of eDP1
python3 k93beam_host.py --width 1024 --height 768 --fps 60 --offset-x 1920 --offset-y 0 --token mysecret
```
Install `xdotool` (X11) or `ydotool` (Wayland) for mouse and keyboard injection.

**Option B - KDE Plasma 6 Wayland (`krfb-virtualmonitor`):**
```bash
krfb-virtualmonitor --resolution 1024x768 --name iPad2 --password k93
python3 k93beam_host.py --width 1024 --height 768 --fps 60 --token mysecret
```

Encoder auto-detection tries `h264_vaapi`, `h264_nvenc`, then `libx264` ultrafast zerolatency.

#### macOS Alternative (`k93beam_host.py` + BetterDisplay + ffmpeg)

Prefer the native zero-dependency **`k93beam-macos`** binary above for lowest latency and zero external installs. If you need TLS 1.2/1.3 wrapping or `--test-pattern` on macOS, `k93beam_host.py` also works:

```bash
ffmpeg -f avfoundation -list_devices true -i ""
python3 k93beam_host.py --display "2:none" --width 1024 --height 768 --fps 60 --token mysecret
```

### Optional TLS 1.2/1.3 Encryption (`k93beam_host.py`)

Generate a self-signed LAN certificate (compatible with K93Desk TOFU / SHA-256 certificate pinning over Mbed TLS 3.6.8):

```bash
openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
  -keyout beam.key -out beam.crt -subj "/CN=k93beam-host"
openssl x509 -in beam.crt -noout -fingerprint -sha256
python3 k93beam_host.py --tls-cert beam.crt --tls-key beam.key --token mysecret
```

### `k93beam_host.py` CLI Reference

| Option | Default | Description |
| :--- | :--- | :--- |
| `--bind ADDR` | `0.0.0.0` | Listen address |
| `--port PORT` | `49300` | TCP listen port (matches `K93_DESK_PORT_BEAM`) |
| `--width N` / `--height N` | `1024` / `768` | Framebuffer dimensions |
| `--fps N` / `--idle-fps N` | `60` / `3` | Active motion FPS and adaptive idle floor FPS |
| `--bitrate KBPS` | `8000` | Target H.264 bitrate in kbps (`500`..`25000`) |
| `--still-delay-ms MS` | `250` | Idle delay before sending lossless Zlib 4:4:4 tile |
| `--token SECRET` | env `K93BEAM_TOKEN` | Shared HMAC-SHA256 authentication secret |
| `--tls-cert` / `--tls-key` | disabled | Enable TLS 1.2+ transport encryption |
| `--platform` | `auto` | `auto`, `windows`, `linux`, or `macos` |
| `--encoder` | `auto` | `auto`, `h264_nvenc`, `h264_qsv`, `h264_amf`, `h264_vaapi`, `h264_videotoolbox`, `libx264` |
| `--display SPEC` | auto | OS capture input (`desktop`, `:0.0`, `1:none`) |
| `--offset-x` / `--offset-y` | `0` / `0` | Virtual monitor pixel offset |
| `--test-pattern` | off | Built-in zero-dependency synthetic K93BM1 generator |
| `--ffmpeg-testsrc` | off | Use `ffmpeg` `testsrc2` for animated H.264 test pattern |
| `--test-audio` | off | Include 48 kHz stereo PCM audio test tone |
| `--tile-mode` | `full` | `full` or `dirty` (`256x256`) test tile size |
| `--allow-udp` / `--udp-mtu` | off / `1380` | Enable UDP fragmented video lane when requested |
| `--max-frames N` | `0` | Stop session after `N` frames (`0` = unlimited) |
| `--one-shot` | off | Serve one client then exit cleanly |
| `--print-vdisplay-help` | off | Print virtual display setup commands |
| `--self-check` | off | Run end-to-end K93BM1 loopback self-test |
