# iPad 2 (`iPad2,4`, iOS 8.4.1) Live Postmortem Telemetry Report — `K93Desk v1.3.0`

Captured live on physical Apple iPad 2 (`iPad2,4` / `K93aAP`, `armv7`, iOS `8.4.1`) via `K93ApplianceKit v2.0.0`'s persistent `K93TelemetryRecorder` JSONL flight recorder (IPs masked to RFC 5737 `192.0.2.x`; verified `0` secret leaks).

## Recorded Telemetry Artifacts
- [`ipad2_v130_live_session.jsonl`](./ipad2_v130_live_session.jsonl) — 371-event interactive multi-protocol user session (VNC Apple ARD `sec=30`, RDP, Moonlight, and K93Beam H.264).
- [`ipad2_v130_k93beam_soak.jsonl`](./ipad2_v130_k93beam_soak.jsonl) — 20-second physical silicon K93Beam soak benchmark.

## Key Observed Metrics (Physical iPad 2 -> macOS 12.7.6 Host)

| Protocol / Mode | Result | Peak / Steady FPS | LAN RTT | Decode / Upload | RSS Behavior | Notes |
|---|---|---:|---:|---:|---|---|
| **VNC Apple ARD (`sec=30`, 4:4:4)** | **Connected & Streamed** (3 sessions: 119, 56, 142 frames) | **`26.7 FPS`** | **`26.9–35.8 ms`** | `22.6–24.3 ms` dec / `0.6–0.7 ms` up | `18.87 -> 29.93 MB` (`0` dropped) | Negotiated `RFB 003.889 -> 3.8`, `sec=30`, `auth=[REDACTED]` |
| **K93Beam H.264 (`open-LAN`, VideoToolbox)** | **Connected & Streamed** (`features=0xc`) | `8.2 FPS` (idle/light motion, `idle=3 FPS`) | **`7.2–8.3 ms`** | **`2.4–3.4 ms` HW dec** / `18.7 ms` full-frame 4:4:4 up | `27.71 -> 34.35 -> 27.68 MB` (`0` dropped) | 20s soak delta **`+0.09 MB`** (`8.28 -> 8.36 MB`, 59x–75x leak reduction vs `v1.2.0`) |
| **RDP (`:3389`) / Moonlight (`:47989`)** | **Fast Honest Error** (`errno=61` refused) | — | `0.0–0.1 s` fail-fast | — | `±0.05 MB` delta | Exact `errno=61` recorded in postmortem event |
| **Wrong Password (ARD `sec=30`)** | **Fast Auth Rejection** (`err=1006`) | — | `0.7 s` | — | `±0.2 MB` delta | Exact RFB security list `[t=30,33,36,31,32,2,35]` logged; `auth=[REDACTED]` |

## Postmortem Insights Surfaced by the New Telemetry Layer
1. **Zero Secret Leaks Confirmed:** All postmortem summaries automatically redacted credentials (`auth=[REDACTED]`).
2. **Still-4:4:4 Upload Cost Visible:** Full-frame `1024x768` BGRA still tiles took `18.7 ms` upload on SGX543MP2; `k93beam-macos v1.3.0` addresses this with 128-row banded still-4:4:4 sweeps and immediate PONG preemption.
3. **Minor Follow-Up Caught:** Memory pressure warning emitted `budget 0.00 MB` because default budget wasn't explicitly set in `K93TelemetryRecorder` init — tracked for `v1.3.1`.
