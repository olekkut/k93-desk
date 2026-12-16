# K93Beam Companion Host (`k93beam_host.py`)

Zero-dependency Python 3 cross-platform companion host for **K93Desk v1.0.0** on Apple iPad 2 (`1024x768` 1x IPS LCD, iOS 8.4.1).

## Why K93Beam?

K93Beam implements the ultra-lean **K93BM1** binary wire protocol designed specifically for the iPad 2's 32 nm Apple A5 hardware H.264 decoder, PowerVR SGX543MP2 OpenGL ES 2.0 GPU, and 45 Mbps BCM4329 Wi-Fi envelope:

- **24-byte wire header** (`K93BM1` magic, zero JSON/SDP/WebRTC bloat)
- **Mutual HMAC-SHA256 authentication** (constant-time verification, optional TLS 1.2/1.3 or LAN-fast `TCP_NODELAY`)
- **Hardware H.264 30/60 FPS during motion** (strictly 8-bit SDR H.264 for Apple A5 `AVSampleBufferDisplayLayer`)
- **Adaptive idle dropper** (drops to `3 FPS` when static to save Wi-Fi airtime and iPad 2 battery)
- **Crisp 4:4:4 still refinement** (sends lossless Zlib-compressed BGRA tiles `250 ms` after motion stops for razor-sharp 1:1 text on code editors and spreadsheets)
- **16-byte compact input** (absolute/relative mouse, scroll wheel, keyboard scancodes/VK/keysyms, UTF-32 text, and special combos)
- **Built-in `--test-pattern` mode** (no `ffmpeg` or virtual display needed for instant live testing)

---

## Quick Start (Instant Test Pattern, Zero Dependencies)

Run on Windows, Linux, or macOS with only Python 3.8+:

```bash
python3 k93beam_host.py --test-pattern --token mysecret
```

Verify the wire protocol end-to-end on localhost before connecting your iPad 2:

```bash
python3 k93beam_host.py --self-check
```

In **K93Desk** on your iPad 2:
1. Tap **Add Host** -> choose preset **K93Beam LAN**.
2. Enter your computer's LAN IP (default port **49300**).
3. Enter the same token (`mysecret`) in the credential/token field (or leave blank if running without `--token`).
4. Tap **Connect**.

---

## Live Virtual Monitor Setup (Exact 1024x768 1x Pixel Grid)

Configure a dedicated **1024x768** virtual monitor so the iPad 2 displays every pixel 1:1 with zero scaling blur, then install `ffmpeg` on PATH.

### Windows 10 / 11 (MttVDD or Parsec VDD)

1. Install **Virtual Display Driver (MttVDD)** or **Parsec VDD** and add a `1024x768 @ 60 Hz` mode.
2. Position the virtual display to the right of your main monitor in Windows Display Settings (for example, `offset-x = 1920`, `offset-y = 0` beside a 1080p primary monitor).
3. Start the host (auto-selects `h264_nvenc`, `h264_qsv`, `h264_amf`, or `libx264` + Win32 `SendInput`):

```powershell
python k93beam_host.py --width 1024 --height 768 --fps 60 --offset-x 1920 --offset-y 0 --token mysecret
```

### Linux (X11 or Wayland)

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

### macOS (BetterDisplay + VideoToolbox)

1. Create a `1024x768` (1x) Virtual Screen in **BetterDisplay**.
2. Find its AVFoundation screen index:
   ```bash
   ffmpeg -f avfoundation -list_devices true -i ""
   ```
3. Grant Screen Recording and Accessibility permissions to Terminal, then start the host (auto-selects hardware `h264_videotoolbox`):
   ```bash
   python3 k93beam_host.py --display "2:none" --width 1024 --height 768 --fps 60 --token mysecret
   ```

---

## Optional TLS 1.2/1.3 Encryption

Generate a self-signed LAN certificate (compatible with K93Desk TOFU / SHA-256 certificate pinning over Mbed TLS 3.6.8):

```bash
openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
  -keyout beam.key -out beam.crt -subj "/CN=k93beam-host"
openssl x509 -in beam.crt -noout -fingerprint -sha256
python3 k93beam_host.py --tls-cert beam.crt --tls-key beam.key --token mysecret
```

---

## CLI Reference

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
