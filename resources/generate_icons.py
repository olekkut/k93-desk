#!/usr/bin/env python3
"""
K93Desk v1.0.0 - Zero-Dependency Procedural App Icon Generator

Renders crisp supersampled 24-bit RGB PNG icons for Apple iPad 2 (1x 132 PPI)
and universal iOS 8.4.1 bundles using pure Python standard library (math, struct, zlib).
"""

import math
import struct
import zlib
from pathlib import Path

ICON_SPECS = (
    ("Icon-76.png", 76),
    ("Icon-76@2x.png", 152),
    ("Icon-60@2x.png", 120),
    ("Icon-40.png", 40),
    ("Icon-40@2x.png", 80),
    ("Icon-29.png", 29),
    ("Icon-29@2x.png", 58),
)


def clamp(v: float, lo: float, hi: float) -> float:
    return lo if v < lo else (hi if v > hi else v)


def lerp(a: float, b: float, t: float) -> float:
    return a + (b - a) * t


def smoothstep(edge0: float, edge1: float, x: float) -> float:
    t = clamp((x - edge0) / (edge1 - edge0), 0.0, 1.0)
    return t * t * (3.0 - 2.0 * t)


def blend(bg: tuple[float, float, float], fg: tuple[float, float, float], alpha: float) -> tuple[float, float, float]:
    a = clamp(alpha, 0.0, 1.0)
    return (
        bg[0] * (1.0 - a) + fg[0] * a,
        bg[1] * (1.0 - a) + fg[1] * a,
        bg[2] * (1.0 - a) + fg[2] * a,
    )


def sdf_rounded_box(px: float, py: float, cx: float, cy: float, hw: float, hh: float, r: float) -> float:
    qx = abs(px - cx) - hw + r
    qy = abs(py - cy) - hh + r
    outside = math.hypot(max(qx, 0.0), max(qy, 0.0))
    inside = min(max(qx, qy), 0.0)
    return outside + inside - r


def sdf_circle(px: float, py: float, cx: float, cy: float, r: float) -> float:
    return math.hypot(px - cx, py - cy) - r


def png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


def shade_pixel(u: float, v: float) -> tuple[float, float, float]:
    # Deep calibrated slate-navy vertical gradient with subtle radial glow
    dist_center = math.hypot(u - 0.5, v - 0.44)
    glow = clamp(1.0 - dist_center * 1.45, 0.0, 1.0)
    col = (
        lerp(20.0, 11.0, v) + glow * 14.0,
        lerp(36.0, 20.0, v) + glow * 26.0,
        lerp(54.0, 34.0, v) + glow * 34.0,
    )

    # Outer hairline frame matching K93ApplianceKit precision hardware aesthetic
    frame_d = abs(sdf_rounded_box(u, v, 0.50, 0.50, 0.44, 0.44, 0.10)) - 0.0055
    if frame_d < 0.012:
        a = 1.0 - smoothstep(-0.003, 0.004, frame_d)
        col = blend(col, (164.0, 212.0, 232.0), a * 0.25)

    # Monitor stand neck and base
    neck_d = sdf_rounded_box(u, v, 0.50, 0.755, 0.055, 0.050, 0.012)
    if neck_d < 0.012:
        a = 1.0 - smoothstep(-0.003, 0.004, neck_d)
        col = blend(col, (148.0, 174.0, 196.0), a * 0.92)

    base_d = sdf_rounded_box(u, v, 0.50, 0.810, 0.165, 0.022, 0.014)
    if base_d < 0.012:
        a = 1.0 - smoothstep(-0.003, 0.004, base_d)
        col = blend(col, (186.0, 208.0, 224.0), a * 0.95)

    # 4:3 iPad 2 display chassis bezel
    bezel_d = sdf_rounded_box(u, v, 0.50, 0.455, 0.345, 0.265, 0.055)
    if bezel_d < 0.012:
        a = 1.0 - smoothstep(-0.003, 0.004, bezel_d)
        t_b = clamp((v - 0.19) / 0.53, 0.0, 1.0)
        bcol = (
            lerp(222.0, 152.0, t_b),
            lerp(232.0, 172.0, t_b),
            lerp(240.0, 190.0, t_b),
        )
        col = blend(col, bcol, a)

    # Inner dark bezel lip
    lip_d = sdf_rounded_box(u, v, 0.50, 0.455, 0.320, 0.240, 0.040)
    if lip_d < 0.012:
        a = 1.0 - smoothstep(-0.003, 0.004, lip_d)
        col = blend(col, (14.0, 24.0, 34.0), a)

    # Active 4:3 IPS screen surface (cerulean-teal gradient)
    scr_d = sdf_rounded_box(u, v, 0.50, 0.455, 0.292, 0.214, 0.024)
    if scr_d < 0.012:
        a = 1.0 - smoothstep(-0.003, 0.004, scr_d)
        sx = clamp((u - 0.208) / 0.584, 0.0, 1.0)
        sy = clamp((v - 0.241) / 0.428, 0.0, 1.0)
        scol = (
            lerp(26.0, 48.0, sx * 0.6 + (1.0 - sy) * 0.4),
            lerp(136.0, 186.0, (1.0 - sy) * 0.75 + sx * 0.25),
            lerp(164.0, 214.0, (1.0 - sy) * 0.65 + sx * 0.35),
        )

        # Diagonal glass specular sheen across upper-left of display
        sheen = 1.0 - smoothstep(0.0, 0.42, (sx * 0.65 + sy * 0.85))
        scol = blend(scol, (230.0, 248.0, 255.0), sheen * 0.22)

        # Crisp floating remote desktop window card inside the screen
        win_d = sdf_rounded_box(u, v, 0.455, 0.475, 0.165, 0.115, 0.018)
        if win_d < 0.012:
            wa = 1.0 - smoothstep(-0.003, 0.004, win_d)
            scol = blend(scol, (16.0, 32.0, 48.0), wa * 0.88)

            # Title bar stripe
            if v < 0.402:
                scol = blend(scol, (38.0, 74.0, 102.0), wa * 0.85)
            else:
                # Subtle 4:4:4 crisp code/text lines inside remote window
                for row_y, row_w in ((0.445, 0.105), (0.485, 0.130), (0.525, 0.085)):
                    line_d = sdf_rounded_box(u, v, 0.335 + row_w * 0.5, row_y, row_w * 0.5, 0.009, 0.006)
                    if line_d < 0.010:
                        la = 1.0 - smoothstep(-0.003, 0.004, line_d)
                        scol = blend(scol, (132.0, 232.0, 212.0), la * 0.90)

        # Secondary wireless beam / protocol link badge (upper-right of screen)
        cx_arc, cy_arc = 0.665, 0.365
        dist_arc = math.hypot(u - cx_arc, v - cy_arc)
        if u <= cx_arc + 0.015 and v >= cy_arc - 0.015:
            for r_arc in (0.048, 0.084, 0.120):
                ring_d = abs(dist_arc - r_arc) - 0.0085
                if ring_d < 0.010:
                    ra = 1.0 - smoothstep(-0.003, 0.004, ring_d)
                    scol = blend(scol, (246.0, 248.0, 244.0), ra * 0.92)

        dot_d = sdf_circle(u, v, cx_arc, cy_arc, 0.019)
        if dot_d < 0.010:
            da = 1.0 - smoothstep(-0.003, 0.004, dot_d)
            scol = blend(scol, (255.0, 214.0, 96.0), da)

        col = blend(col, scol, a)

    # Five tiny protocol indicator pips along bottom chin of icon
    for idx in range(5):
        px = 0.36 + idx * 0.07
        py = 0.885
        pip_d = sdf_circle(u, v, px, py, 0.015)
        if pip_d < 0.010:
            pa = 1.0 - smoothstep(-0.003, 0.004, pip_d)
            pip_colors = (
                (92.0, 224.0, 178.0),   # Moonlight
                (108.0, 186.0, 246.0),  # RDP
                (244.0, 198.0, 96.0),   # VNC
                (236.0, 134.0, 114.0),  # RustDesk
                (156.0, 236.0, 244.0),  # K93Beam
            )
            col = blend(col, pip_colors[idx], pa * 0.95)

    return col


def render_icon(size: int, out_path: Path, ss: int = 3) -> None:
    raw = bytearray()
    inv_size = 1.0 / size
    inv_ss = 1.0 / ss
    inv_ss2 = 1.0 / (ss * ss)
    offsets = [(i + 0.5) * inv_ss for i in range(ss)]

    for y in range(size):
        raw.append(0)
        for x in range(size):
            sr = sg = sb = 0.0
            for oy in offsets:
                v = (y + oy) * inv_size
                for ox in offsets:
                    u = (x + ox) * inv_size
                    r, g, b = shade_pixel(u, v)
                    sr += r
                    sg += g
                    sb += b
            raw.append(int(clamp(round(sr * inv_ss2), 0, 255)))
            raw.append(int(clamp(round(sg * inv_ss2), 0, 255)))
            raw.append(int(clamp(round(sb * inv_ss2), 0, 255)))

    ihdr = struct.pack(">IIBBBBB", size, size, 8, 2, 0, 0, 0)
    idat = zlib.compress(bytes(raw), level=9)
    png = b"\x89PNG\r\n\x1a\n" + png_chunk(b"IHDR", ihdr) + png_chunk(b"IDAT", idat) + png_chunk(b"IEND", b"")
    out_path.write_bytes(png)


def main() -> int:
    res_dir = Path(__file__).resolve().parent
    for fname, size in ICON_SPECS:
        out_path = res_dir / fname
        render_icon(size, out_path)
        print(f"Generated {out_path.name} ({size}x{size}, {out_path.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
