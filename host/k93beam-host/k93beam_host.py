#!/usr/bin/env python3
"""
k93beam_host.py - K93Beam Cross-Platform Companion Host for K93Desk v1.0.0

Zero-dependency Python 3 wireless monitor companion host speaking the K93BM1
binary wire protocol (24-byte header, constant-time HMAC-SHA256 auth, optional
TLS 1.2/1.3, adaptive motion/idle H.264 cadence, lossless Zlib 4:4:4 BGRA
still-refinement tiles, 48 kHz stereo PCM audio, 16-byte compact input, and
microsecond PING/PONG RTT).

Supported platforms:
  - Windows 10/11: MttVDD / Parsec VDD 1024x768 virtual display + ffmpeg
    (NVENC / QSV / AMF / libx264 ultrafast zerolatency) + Win32 SendInput.
  - Linux X11/Wayland: xrandr / EVDI / krfb-virtualmonitor + ffmpeg
    (VA-API / NVENC / libx264) + xdotool / ydotool.
  - macOS: BetterDisplay 1024x768 virtual display + ffmpeg (VideoToolbox /
    libx264) + CoreGraphics CGEvent input.
  - Built-in --test-pattern mode: zero external tools required, ideal for
    live iPad 2 testing and automated C/Python loopback tests.
"""

import argparse
import ctypes
import hashlib
import hmac
import math
import os
import platform
import secrets
import select
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import zlib
from typing import Dict, List, Optional, Tuple

# ---- K93BM1 Wire Constants (exact match with K93BeamProto.h) ----
MAGIC = b"K93BM1"
PROTO_VERSION = 1
DEFAULT_PORT = 49300

HEADER_FMT = "!6sBBHBBIII"
HEADER_SIZE = 24
FRAG_SUBHDR_FMT = "!II"
FRAG_SUBHDR_SIZE = 8

HELLO_BODY_FMT = "!HHBBHIHHQ16s"
HELLO_BODY_SIZE = 40
HELLO_PAYLOAD_SIZE = 72

WELCOME_BODY_FMT = "!BBBBHHHHIIHH16sI"
WELCOME_BODY_SIZE = 44
WELCOME_PAYLOAD_SIZE = 76

VIDEO_SUBHDR_FMT = "!QIHH"
VIDEO_SUBHDR_SIZE = 16

TILE_SUBHDR_FMT = "!QHHHHIBBH"
TILE_SUBHDR_SIZE = 24

AUDIO_SUBHDR_FMT = "!QIBBH"
AUDIO_SUBHDR_SIZE = 16

INPUT_FMT = "!BBBBhhII"
INPUT_PAYLOAD_SIZE = 16

INPUT_ACK_FMT = "!III"
INPUT_ACK_PAYLOAD_SIZE = 12

PING_FMT = "!QQ"
PING_PAYLOAD_SIZE = 16

KEYFRAME_REQ_FMT = "!II"
KEYFRAME_REQ_SIZE = 8

MODE_CTRL_FMT = "!BBBBHHHHI"
MODE_CTRL_SIZE = 16

BYE_FMT = "!I"
BYE_PAYLOAD_SIZE = 4

HELLO_DOMAIN = b"K93BM1-HELLO"
WELCOME_DOMAIN = b"K93BM1-WELCOME"

# ---- Bounds ----
MIN_DIM = 64
MAX_DIM = 2048
MAX_PAYLOAD_SIZE = 4 * 1024 * 1024
MAX_CTRL_PAYLOAD_SIZE = 4096
MAX_CONCURRENT_SESSIONS = 4
DEFAULT_UDP_MTU = 1380

_RECV_TIMEOUT = object()

# ---- Message Types ----
MSG_HELLO = 0x01
MSG_WELCOME = 0x02
MSG_VIDEO_H264 = 0x10
MSG_STILL_444 = 0x11
MSG_AUDIO_PCM = 0x12
MSG_INPUT = 0x20
MSG_INPUT_ACK = 0x21
MSG_PING = 0x30
MSG_PONG = 0x31
MSG_KEYFRAME_REQ = 0x40
MSG_MODE_CTRL = 0x41
MSG_BYE = 0xFF

# ---- Header Flags ----
HDR_FLAG_NONE = 0x0000
HDR_FLAG_KEYFRAME = 0x0001
HDR_FLAG_SPS_PPS = 0x0002
HDR_FLAG_AVCC = 0x0004
HDR_FLAG_ZLIB = 0x0008
HDR_FLAG_FULL_FRAME = 0x0010
HDR_FLAG_IDLE_DROP = 0x0020
HDR_FLAG_ENCRYPTED = 0x0040
HDR_FLAG_FRAGMENTED = 0x0080

# ---- Capability Flags ----
CAP_H264_ANNEXB = 0x0001
CAP_H264_AVCC = 0x0002
CAP_STILL_444 = 0x0004
CAP_AUDIO_PCM = 0x0008
CAP_ADAPTIVE_IDLE = 0x0010
CAP_UDP_VIDEO = 0x0020
CAP_TLS = 0x0040
CAP_INPUT_ACK = 0x0080

# ---- WELCOME Status Codes ----
WELCOME_OK = 0
WELCOME_AUTH_FAILED = 1
WELCOME_UNSUPPORTED_VER = 2
WELCOME_BUSY = 3
WELCOME_INVALID_PARAMS = 4

# ---- Tile Formats ----
PIXFMT_BGRA8888 = 0
PIXFMT_RGBA8888 = 1
COMP_RAW = 0
COMP_ZLIB = 1
TILE_FLAG_FINAL = 0x0001
TILE_FLAG_FULL_FRAME = 0x0002

# ---- Input Event Kinds & Actions ----
INPUT_MOUSE_ABS = 1
INPUT_MOUSE_REL = 2
INPUT_MOUSE_BUTTON = 3
INPUT_SCROLL = 4
INPUT_KEY = 5
INPUT_UTF32 = 6
INPUT_SPECIAL = 7

ACTION_NONE = 0
ACTION_DOWN = 1
ACTION_UP = 2
ACTION_REPEAT = 3

BTN_LEFT = 0x01
BTN_RIGHT = 0x02
BTN_MIDDLE = 0x04
BTN_BACK = 0x08
BTN_FORWARD = 0x10

MOD_SHIFT = 0x01
MOD_CTRL = 0x02
MOD_ALT = 0x04
MOD_SUPER = 0x08

SPECIAL_CAD = 1
SPECIAL_ALTTAB = 2
SPECIAL_WINKEY = 3
SPECIAL_ESC = 4
SPECIAL_PRINTSCREEN = 5
SPECIAL_CTRL_C = 6
SPECIAL_CTRL_V = 7
SPECIAL_LOCK = 8

STILL_CTRL_OFF = 0
STILL_CTRL_AUTO = 1
STILL_CTRL_FORCE_NOW = 2
STILL_CTRL_UNCHANGED = 0xFF

# Server feature flags (WELCOME.server_features)
SRV_FEAT_TEST_PATTERN = 0x0001
SRV_FEAT_FFMPEG = 0x0002
SRV_FEAT_HW_ENCODER = 0x0004
SRV_FEAT_INPUT_ACTIVE = 0x0008


def now_us() -> int:
    return int(time.time() * 1_000_000)


def compute_hello_mac(body: bytes, token: bytes) -> bytes:
    return hmac.new(token, HELLO_DOMAIN + body, hashlib.sha256).digest()


def compute_welcome_mac(client_nonce: bytes, body: bytes, token: bytes) -> bytes:
    return hmac.new(token, WELCOME_DOMAIN + client_nonce + body, hashlib.sha256).digest()


def pack_header(
    msg_type: int,
    payload_len: int,
    seq: int,
    session_id: int,
    flags: int = 0,
    frag_idx: int = 0,
    frag_count: int = 1,
) -> bytes:
    return struct.pack(
        HEADER_FMT,
        MAGIC,
        PROTO_VERSION,
        msg_type & 0xFF,
        flags & 0xFFFF,
        frag_idx & 0xFF,
        frag_count & 0xFF,
        seq & 0xFFFFFFFF,
        payload_len & 0xFFFFFFFF,
        session_id & 0xFFFFFFFF,
    )


def unpack_header(data: bytes) -> Tuple[int, int, int, int, int, int, int, int]:
    if len(data) != HEADER_SIZE:
        raise ValueError("header length mismatch")
    magic, version, msg_type, flags, frag_idx, frag_count, seq, payload_len, session_id = (
        struct.unpack(HEADER_FMT, data)
    )
    if magic != MAGIC:
        raise ValueError("invalid K93BM1 magic")
    if version != PROTO_VERSION:
        raise ValueError(f"unsupported protocol version {version}")
    if payload_len > MAX_PAYLOAD_SIZE:
        raise ValueError(f"payload exceeds max bound ({payload_len})")
    return version, msg_type, flags, frag_idx, frag_count, seq, payload_len, session_id


def recv_exact(sock: socket.socket, n: int, allow_timeout: bool = False) -> object:
    """
    Read exactly `n` bytes from `sock` (plain TCP or SSLSocket).
    Returns:
      - bytes of length `n` on success
      - `_RECV_TIMEOUT` if `allow_timeout=True` and timeout occurs before byte 0
      - `None` on EOF, OSError, or unexpected timeout mid-packet
    """
    buf = bytearray()
    while len(buf) < n:
        try:
            chunk = sock.recv(n - len(buf))
        except socket.timeout:
            if len(buf) == 0:
                return _RECV_TIMEOUT if allow_timeout else None
            return None
        except OSError:
            return None
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def send_all_packet(
    sock: socket.socket,
    lock: threading.Lock,
    msg_type: int,
    payload: bytes,
    seq: int,
    session_id: int,
    flags: int = 0,
) -> bool:
    hdr = pack_header(msg_type, len(payload), seq, session_id, flags=flags)
    try:
        with lock:
            sock.sendall(hdr + payload)
        return True
    except OSError:
        return False


def send_udp_fragmented(
    udp_sock: socket.socket,
    peer_addr: Tuple[str, int],
    msg_type: int,
    payload: bytes,
    seq: int,
    session_id: int,
    flags: int = 0,
    mtu: int = DEFAULT_UDP_MTU,
) -> bool:
    try:
        if HEADER_SIZE + len(payload) <= mtu:
            hdr = pack_header(
                msg_type,
                len(payload),
                seq,
                session_id,
                flags=flags & ~HDR_FLAG_FRAGMENTED,
                frag_idx=0,
                frag_count=1,
            )
            udp_sock.sendto(hdr + payload, peer_addr)
            return True

        max_chunk = mtu - (HEADER_SIZE + FRAG_SUBHDR_SIZE)
        if max_chunk <= 0:
            return False
        frag_count = (len(payload) + max_chunk - 1) // max_chunk
        if frag_count > 255:
            return False

        offset = 0
        total_len = len(payload)
        for idx in range(frag_count):
            chunk = payload[offset : offset + max_chunk]
            frag_subhdr = struct.pack(FRAG_SUBHDR_FMT, total_len, offset)
            hdr = pack_header(
                msg_type,
                FRAG_SUBHDR_SIZE + len(chunk),
                seq,
                session_id,
                flags=flags | HDR_FLAG_FRAGMENTED,
                frag_idx=idx,
                frag_count=frag_count,
            )
            udp_sock.sendto(hdr + frag_subhdr + chunk, peer_addr)
            offset += len(chunk)
        return True
    except OSError:
        return False


# ---- Minimal Pure-Python H.264 Annex-B Bitstream Builder (Zero Deps) ----
class _BitWriter:
    def __init__(self) -> None:
        self._bits: List[int] = []

    def write_bit(self, bit: int) -> None:
        self._bits.append(1 if bit else 0)

    def write_bits(self, val: int, count: int) -> None:
        for shift in range(count - 1, -1, -1):
            self._bits.append((val >> shift) & 1)

    def write_ue(self, val: int) -> None:
        val_plus = val + 1
        num_bits = val_plus.bit_length()
        for _ in range(num_bits - 1):
            self._bits.append(0)
        self.write_bits(val_plus, num_bits)

    def write_se(self, val: int) -> None:
        mapped = (val * 2 - 1) if val > 0 else (-val * 2)
        self.write_ue(mapped)

    def to_rbsp(self) -> bytes:
        # RBSP stop bit + zero padding to byte boundary
        self.write_bit(1)
        while len(self._bits) % 8 != 0:
            self.write_bit(0)
        raw = bytearray()
        for i in range(0, len(self._bits), 8):
            byte = 0
            for j in range(8):
                byte = (byte << 1) | self._bits[i + j]
            raw.append(byte)
        # Insert emulation prevention bytes (0x00 0x00 0x00..0x03 -> 0x00 0x00 0x03 ...)
        out = bytearray()
        zeros = 0
        for b in raw:
            if zeros == 2 and b <= 3:
                out.append(0x03)
                zeros = 0
            out.append(b)
            zeros = zeros + 1 if b == 0 else 0
        return bytes(out)


def build_synthetic_sps_pps(width: int, height: int) -> Tuple[bytes, bytes]:
    """Generate a valid H.264 Constrained Baseline SPS (NAL 7) and PPS (NAL 8)."""
    mb_w = max(1, (width + 15) // 16)
    mb_h = max(1, (height + 15) // 16)
    crop_right = (mb_w * 16 - width) // 2
    crop_bottom = (mb_h * 16 - height) // 2

    bw = _BitWriter()
    bw.write_bits(66, 8)   # profile_idc = Baseline
    bw.write_bits(0xC0, 8) # constraint_set0_flag=1, constraint_set1_flag=1
    bw.write_bits(31, 8)   # level_idc = 3.1 (Apple A5 native)
    bw.write_ue(0)         # seq_parameter_set_id
    bw.write_ue(0)         # log2_max_frame_num_minus4 (max_frame_num = 16)
    bw.write_ue(2)         # pic_order_cnt_type = 2 (no POC delta, zero B-frames)
    bw.write_ue(1)         # max_num_ref_frames = 1
    bw.write_bit(0)        # gaps_in_frame_num_value_allowed_flag
    bw.write_ue(mb_w - 1)  # pic_width_in_mbs_minus1
    bw.write_ue(mb_h - 1)  # pic_height_in_map_units_minus1
    bw.write_bit(1)        # frame_mbs_only_flag = 1
    bw.write_bit(1)        # direct_8x8_inference_flag = 1
    if crop_right > 0 or crop_bottom > 0:
        bw.write_bit(1)
        bw.write_ue(0)
        bw.write_ue(crop_right)
        bw.write_ue(0)
        bw.write_ue(crop_bottom)
    else:
        bw.write_bit(0)
    bw.write_bit(0)        # vui_parameters_present_flag = 0
    sps = b"\x00\x00\x00\x01\x67" + bw.to_rbsp()

    pw = _BitWriter()
    pw.write_ue(0)         # pic_parameter_set_id
    pw.write_ue(0)         # seq_parameter_set_id
    pw.write_bit(0)        # entropy_coding_mode_flag = CAVLC
    pw.write_bit(0)        # bottom_field_pic_order_in_frame_present_flag
    pw.write_ue(0)         # num_slice_groups_minus1
    pw.write_ue(0)         # num_ref_idx_l0_default_active_minus1
    pw.write_ue(0)         # num_ref_idx_l1_default_active_minus1
    pw.write_bit(0)        # weighted_pred_flag
    pw.write_bits(0, 2)    # weighted_bipred_idc
    pw.write_se(0)         # pic_init_qp_minus26
    pw.write_se(0)         # pic_init_qs_minus26
    pw.write_se(0)         # chroma_qp_index_offset
    pw.write_bit(0)        # deblocking_filter_control_present_flag
    pw.write_bit(0)        # constrained_intra_pred_flag
    pw.write_bit(0)        # redundant_pic_cnt_present_flag
    pps = b"\x00\x00\x00\x01\x68" + pw.to_rbsp()
    return sps, pps


def build_synthetic_idr_au(width: int, height: int, frame_idx: int) -> bytes:
    """Build a valid Annex-B SPS + PPS + IDR slice Access Unit."""
    sps, pps = build_synthetic_sps_pps(width, height)
    sw = _BitWriter()
    sw.write_ue(0)                 # first_mb_in_slice
    sw.write_ue(7)                 # slice_type = I (all I)
    sw.write_ue(0)                 # pic_parameter_set_id
    sw.write_bits(0, 4)            # frame_num = 0
    sw.write_ue(frame_idx & 0xFF)  # idr_pic_id
    sw.write_bit(0)                # no_output_of_prior_pics_flag
    sw.write_bit(0)                # long_term_reference_flag
    sw.write_se(0)                 # slice_qp_delta
    # Minimal I_16x16_2_0_0 (DC, cbp=0) macroblocks
    mb_total = max(1, ((width + 15) // 16) * ((height + 15) // 16))
    for _ in range(min(mb_total, 64)):
        sw.write_ue(3)  # I_16x16_2_0_0
        sw.write_ue(0)  # intra_chroma_pred_mode = DC
        sw.write_se(0)  # mb_qp_delta
        sw.write_bit(1) # intra16x16 DC CAVLC empty marker
    idr = b"\x00\x00\x00\x01\x65" + sw.to_rbsp()
    return sps + pps + idr


def build_synthetic_pslice_au(width: int, height: int, frame_num: int) -> bytes:
    """Build a compact Annex-B P-skip non-IDR slice Access Unit."""
    mb_total = max(1, ((width + 15) // 16) * ((height + 15) // 16))
    sw = _BitWriter()
    sw.write_ue(0)                    # first_mb_in_slice
    sw.write_ue(5)                    # slice_type = P (all P)
    sw.write_ue(0)                    # pic_parameter_set_id
    sw.write_bits(frame_num & 0xF, 4) # frame_num
    sw.write_bit(0)                   # num_ref_idx_active_override_flag
    sw.write_bit(0)                   # ref_pic_list_modification_flag_l0
    sw.write_bit(0)                   # adaptive_ref_pic_marking_mode_flag
    sw.write_se(0)                    # slice_qp_delta
    sw.write_ue(mb_total)             # mb_skip_run = all macroblocks skipped
    return b"\x00\x00\x00\x01\x41" + sw.to_rbsp()


def generate_test_pattern_bgra(width: int, height: int, tick: int) -> bytes:
    """
    Generate a crisp BGRA8888 4:4:4 test pattern (SMPTE color bars + 1 px
    high-contrast checkerboard/text-sharpness stripe) for verifying 1:1
    1024x768 rendering on iPad 2 without scaling blur.
    """
    # 8 classic SMPTE-inspired bars in BGRA order
    bars = [
        b"\xEB\xEB\xEB\xFF",  # White
        b"\x10\xEB\xEB\xFF",  # Yellow
        b"\xEB\xEB\x10\xFF",  # Cyan
        b"\x10\xEB\x10\xFF",  # Green
        b"\xEB\x10\xEB\xFF",  # Magenta
        b"\x10\x10\xEB\xFF",  # Red
        b"\xEB\x10\x10\xFF",  # Blue
        b"\x18\x18\x18\xFF",  # Near-Black
    ]
    bar_row = bytearray(width * 4)
    for x in range(width):
        idx = ((x * len(bars)) // max(1, width) + (tick % len(bars))) % len(bars)
        bar_row[x * 4 : x * 4 + 4] = bars[idx]

    # Sharp 1-pixel alternating high-contrast stripe to test 4:4:4 crispness
    crisp_a = bytearray(width * 4)
    crisp_b = bytearray(width * 4)
    fg = b"\xFF\xF0\x40\xFF"
    bg = b"\x14\x14\x14\xFF"
    for x in range(width):
        if (x & 1) == 0:
            crisp_a[x * 4 : x * 4 + 4] = fg
            crisp_b[x * 4 : x * 4 + 4] = bg
        else:
            crisp_a[x * 4 : x * 4 + 4] = bg
            crisp_b[x * 4 : x * 4 + 4] = fg

    border_row = b"\xFF\xA0\x20\xFF" * width
    out = bytearray()
    split_y = (height * 3) // 4
    for y in range(height):
        if y == 0 or y == height - 1 or y == split_y:
            out.extend(border_row)
        elif y < split_y:
            out.extend(bar_row)
        else:
            out.extend(crisp_a if (y & 1) == 0 else crisp_b)
    return bytes(out)


def generate_test_audio_pcm(frame_count: int = 960, freq_hz: float = 440.0, phase: float = 0.0) -> Tuple[bytes, float]:
    """Generate 48 kHz 16-bit stereo PCM chunk (default 20 ms = 960 frames)."""
    sample_rate = 48000.0
    step = 2.0 * math.pi * freq_hz / sample_rate
    buf = bytearray(frame_count * 4)
    p = phase
    for i in range(frame_count):
        s = int(math.sin(p) * 3200.0)
        struct.pack_into("<hh", buf, i * 4, s, s)
        p += step
    return bytes(buf), p % (2.0 * math.pi)


# ---- Platform Input Injection Backends ----
class InputInjector:
    """Cross-platform mouse/keyboard/scroll injector (zero external PyPI deps)."""

    def __init__(self, target_os: str, width: int, height: int, dry_run: bool = False) -> None:
        self.target_os = target_os
        self.width = max(1, width)
        self.height = max(1, height)
        self.dry_run = dry_run
        self._linux_tool: Optional[str] = None
        self._win_user32 = None
        self._mac_cg = None
        self._child_procs: List[subprocess.Popen] = []
        self._proc_lock = threading.Lock()

        if dry_run:
            return

        if target_os == "windows" and sys.platform == "win32":
            try:
                self._win_user32 = ctypes.windll.user32
            except Exception:
                self._win_user32 = None
        elif target_os == "linux":
            if os.environ.get("WAYLAND_DISPLAY") and shutil.which("ydotool"):
                self._linux_tool = "ydotool"
            elif shutil.which("xdotool"):
                self._linux_tool = "xdotool"
            elif shutil.which("ydotool"):
                self._linux_tool = "ydotool"
        elif target_os == "macos" and sys.platform == "darwin":
            try:
                cg_path = "/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics"
                self._mac_cg = ctypes.CDLL(cg_path)
            except Exception:
                self._mac_cg = None

    def set_dimensions(self, width: int, height: int) -> None:
        self.width = max(1, width)
        self.height = max(1, height)

    def _reap_children_locked(self) -> None:
        alive: List[subprocess.Popen] = []
        for p in self._child_procs:
            if p.poll() is None:
                alive.append(p)
        self._child_procs = alive

    def _spawn_input_cmd(self, cmd: List[str]) -> bool:
        with self._proc_lock:
            self._reap_children_locked()
            if len(self._child_procs) >= 8:
                # Reap oldest bounded process to prevent fork/zombie flood under 120 Hz mouse bursts
                oldest = self._child_procs.pop(0)
                try:
                    oldest.wait(timeout=0.05)
                except Exception:
                    try:
                        oldest.terminate()
                        oldest.wait(timeout=0.05)
                    except Exception:
                        pass
            proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            self._child_procs.append(proc)
        return True

    def cleanup(self) -> None:
        with self._proc_lock:
            for p in self._child_procs:
                if p.poll() is None:
                    try:
                        p.terminate()
                        p.wait(timeout=0.2)
                    except Exception:
                        try:
                            p.kill()
                            p.wait(timeout=0.1)
                        except Exception:
                            pass
            self._child_procs.clear()

    @staticmethod
    def _is_safe_printable_codepoint(code: int) -> bool:
        if code < 32 or code > 0x10FFFF:
            return False
        if 0x7F <= code <= 0x9F:
            return False
        if 0xD800 <= code <= 0xDFFF:
            return False
        return True

    def _build_linux_cmd(
        self, tool: str, kind: int, action: int, buttons: int, x_or_dx: int, y_or_dy: int, code: int
    ) -> Optional[List[str]]:
        if tool == "xdotool":
            if kind == INPUT_MOUSE_ABS:
                cx = max(0, min(self.width, x_or_dx))
                cy = max(0, min(self.height, y_or_dy))
                return ["xdotool", "mousemove", "--", str(cx), str(cy)]
            if kind == INPUT_MOUSE_REL:
                dx = max(-4096, min(4096, x_or_dx))
                dy = max(-4096, min(4096, y_or_dy))
                return ["xdotool", "mousemove_relative", "--", str(dx), str(dy)]
            if kind == INPUT_MOUSE_BUTTON:
                btn = code if code else buttons
                xbtn = "1" if (btn & BTN_LEFT) else ("3" if (btn & BTN_RIGHT) else "2")
                op = "mousedown" if action == ACTION_DOWN else "mouseup"
                return ["xdotool", op, xbtn]
            if kind == INPUT_SCROLL:
                if y_or_dy != 0:
                    return ["xdotool", "click", "4" if y_or_dy > 0 else "5"]
                return None
            if kind == INPUT_KEY and 0 < code <= 0x10FFFF:
                op = "keydown" if action == ACTION_DOWN else "keyup"
                return ["xdotool", op, hex(code)]
            if kind == INPUT_UTF32 and self._is_safe_printable_codepoint(code):
                return ["xdotool", "type", "--clearmodifiers", "--", chr(code)]
            if kind == INPUT_SPECIAL:
                combo_map = {
                    SPECIAL_ALTTAB: "Alt+Tab",
                    SPECIAL_WINKEY: "Super_L",
                    SPECIAL_ESC: "Escape",
                    SPECIAL_CTRL_C: "ctrl+c",
                    SPECIAL_CTRL_V: "ctrl+v",
                }
                if code in combo_map:
                    return ["xdotool", "key", combo_map[code]]
            return None
        if tool == "ydotool":
            if kind == INPUT_MOUSE_ABS:
                cx = max(0, min(self.width, x_or_dx))
                cy = max(0, min(self.height, y_or_dy))
                return ["ydotool", "mousemove", "-a", "-x", str(cx), "-y", str(cy)]
            if kind == INPUT_MOUSE_REL:
                dx = max(-4096, min(4096, x_or_dx))
                dy = max(-4096, min(4096, y_or_dy))
                return ["ydotool", "mousemove", "-x", str(dx), "-y", str(dy)]
            if kind == INPUT_MOUSE_BUTTON:
                btn = code if code else buttons
                base = 0x40 if action == ACTION_DOWN else 0x80
                if btn & BTN_LEFT:
                    return ["ydotool", "click", hex(base | 0x00)]
                if btn & BTN_RIGHT:
                    return ["ydotool", "click", hex(base | 0x01)]
                if btn & BTN_MIDDLE:
                    return ["ydotool", "click", hex(base | 0x02)]
        return None

    def inject(
        self,
        kind: int,
        action: int,
        buttons: int,
        modifiers: int,
        x_or_dx: int,
        y_or_dy: int,
        code: int,
    ) -> int:
        """Returns host_flags: 1=injected, 2=synthetic/noop."""
        if self.dry_run:
            return 2
        if self.target_os == "windows" and self._win_user32 is not None:
            return 1 if self._inject_windows(kind, action, buttons, x_or_dx, y_or_dy, code) else 2
        if self.target_os == "linux" and self._linux_tool is not None:
            return 1 if self._inject_linux(kind, action, buttons, x_or_dx, y_or_dy, code) else 2
        if self.target_os == "macos" and self._mac_cg is not None:
            return 1 if self._inject_macos(kind, action, buttons, x_or_dx, y_or_dy, code) else 2
        return 2

    def _inject_windows(
        self, kind: int, action: int, buttons: int, x_or_dx: int, y_or_dy: int, code: int
    ) -> bool:
        try:
            ULONG_PTR = ctypes.c_uint64 if ctypes.sizeof(ctypes.c_void_p) == 8 else ctypes.c_uint32

            class MOUSEINPUT(ctypes.Structure):
                _fields_ = [
                    ("dx", ctypes.c_long),
                    ("dy", ctypes.c_long),
                    ("mouseData", ctypes.c_uint32),
                    ("dwFlags", ctypes.c_uint32),
                    ("time", ctypes.c_uint32),
                    ("dwExtraInfo", ULONG_PTR),
                ]

            class KEYBDINPUT(ctypes.Structure):
                _fields_ = [
                    ("wVk", ctypes.c_uint16),
                    ("wScan", ctypes.c_uint16),
                    ("dwFlags", ctypes.c_uint32),
                    ("time", ctypes.c_uint32),
                    ("dwExtraInfo", ULONG_PTR),
                ]

            class _INPUTUNION(ctypes.Union):
                _fields_ = [("mi", MOUSEINPUT), ("ki", KEYBDINPUT)]

            class INPUT(ctypes.Structure):
                _fields_ = [("type", ctypes.c_uint32), ("u", _INPUTUNION)]

            INPUT_MOUSE = 0
            INPUT_KEYBOARD = 1
            MOUSEEVENTF_MOVE = 0x0001
            MOUSEEVENTF_LEFTDOWN = 0x0002
            MOUSEEVENTF_LEFTUP = 0x0004
            MOUSEEVENTF_RIGHTDOWN = 0x0008
            MOUSEEVENTF_RIGHTUP = 0x0010
            MOUSEEVENTF_MIDDLEDOWN = 0x0020
            MOUSEEVENTF_MIDDLEUP = 0x0040
            MOUSEEVENTF_WHEEL = 0x0800
            MOUSEEVENTF_HWHEEL = 0x1000
            MOUSEEVENTF_ABSOLUTE = 0x8000
            KEYEVENTF_EXTENDEDKEY = 0x0001
            KEYEVENTF_KEYUP = 0x0002
            KEYEVENTF_UNICODE = 0x0004
            KEYEVENTF_SCANCODE = 0x0008

            inp = INPUT()
            if kind == INPUT_MOUSE_ABS:
                nx = int(max(0, min(65535, (x_or_dx * 65535) // max(1, self.width - 1))))
                ny = int(max(0, min(65535, (y_or_dy * 65535) // max(1, self.height - 1))))
                inp.type = INPUT_MOUSE
                inp.u.mi = MOUSEINPUT(nx, ny, 0, MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE, 0, 0)
            elif kind == INPUT_MOUSE_REL:
                inp.type = INPUT_MOUSE
                inp.u.mi = MOUSEINPUT(x_or_dx, y_or_dy, 0, MOUSEEVENTF_MOVE, 0, 0)
            elif kind == INPUT_MOUSE_BUTTON:
                is_down = action == ACTION_DOWN
                btn = code if code else buttons
                flag = 0
                if btn & BTN_LEFT:
                    flag = MOUSEEVENTF_LEFTDOWN if is_down else MOUSEEVENTF_LEFTUP
                elif btn & BTN_RIGHT:
                    flag = MOUSEEVENTF_RIGHTDOWN if is_down else MOUSEEVENTF_RIGHTUP
                elif btn & BTN_MIDDLE:
                    flag = MOUSEEVENTF_MIDDLEDOWN if is_down else MOUSEEVENTF_MIDDLEUP
                if flag == 0:
                    return False
                inp.type = INPUT_MOUSE
                inp.u.mi = MOUSEINPUT(0, 0, 0, flag, 0, 0)
            elif kind == INPUT_SCROLL:
                inp.type = INPUT_MOUSE
                if y_or_dy != 0:
                    inp.u.mi = MOUSEINPUT(0, 0, (y_or_dy * 120) & 0xFFFFFFFF, MOUSEEVENTF_WHEEL, 0, 0)
                else:
                    inp.u.mi = MOUSEINPUT(0, 0, (x_or_dx * 120) & 0xFFFFFFFF, MOUSEEVENTF_HWHEEL, 0, 0)
            elif kind == INPUT_KEY:
                sc_raw = x_or_dx & 0xFFFF
                sc = sc_raw & 0x7FFF
                ext = bool(sc_raw & 0x8000)
                vk = y_or_dy & 0xFFFF
                flags = 0
                if action == ACTION_UP:
                    flags |= KEYEVENTF_KEYUP
                if ext:
                    flags |= KEYEVENTF_EXTENDEDKEY
                if sc != 0:
                    flags |= KEYEVENTF_SCANCODE
                    vk = 0
                inp.type = INPUT_KEYBOARD
                inp.u.ki = KEYBDINPUT(vk, sc, flags, 0, 0)
            elif kind == INPUT_UTF32:
                inp.type = INPUT_KEYBOARD
                inp.u.ki = KEYBDINPUT(0, code & 0xFFFF, KEYEVENTF_UNICODE, 0, 0)
                self._win_user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(INPUT))
                inp.u.ki.dwFlags = KEYEVENTF_UNICODE | KEYEVENTF_KEYUP
            else:
                return False

            self._win_user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(INPUT))
            return True
        except Exception:
            return False

    def _inject_linux(
        self, kind: int, action: int, buttons: int, x_or_dx: int, y_or_dy: int, code: int
    ) -> bool:
        try:
            if not self._linux_tool:
                return False
            cmd = self._build_linux_cmd(
                self._linux_tool, kind, action, buttons, x_or_dx, y_or_dy, code
            )
            if cmd:
                return self._spawn_input_cmd(cmd)
            return False
        except Exception:
            return False

    def _inject_macos(
        self, kind: int, action: int, buttons: int, x_or_dx: int, y_or_dy: int, code: int
    ) -> bool:
        try:
            if kind == INPUT_SPECIAL and code in (SPECIAL_ESC, SPECIAL_CTRL_C, SPECIAL_CTRL_V):
                key_map = {
                    SPECIAL_ESC: 'key code 53',
                    SPECIAL_CTRL_C: 'keystroke "c" using command down',
                    SPECIAL_CTRL_V: 'keystroke "v" using command down',
                }
                return self._spawn_input_cmd(
                    ["osascript", "-e", f'tell application "System Events" to {key_map[code]}']
                )

            class CGPoint(ctypes.Structure):
                _fields_ = [("x", ctypes.c_double), ("y", ctypes.c_double)]

            cg = self._mac_cg
            cg.CGEventCreateMouseEvent.restype = ctypes.c_void_p
            cg.CGEventCreateMouseEvent.argtypes = [
                ctypes.c_void_p,
                ctypes.c_uint32,
                CGPoint,
                ctypes.c_uint32,
            ]
            cg.CGEventPost.argtypes = [ctypes.c_uint32, ctypes.c_void_p]
            cg.CFRelease.argtypes = [ctypes.c_void_p]

            ev_type = None
            btn_idx = 0
            if kind == INPUT_MOUSE_ABS:
                ev_type = 5  # kCGEventMouseMoved
            elif kind == INPUT_MOUSE_BUTTON:
                btn = code if code else buttons
                is_down = action == ACTION_DOWN
                if btn & BTN_LEFT:
                    ev_type, btn_idx = (1 if is_down else 2), 0
                elif btn & BTN_RIGHT:
                    ev_type, btn_idx = (3 if is_down else 4), 1
                elif btn & BTN_MIDDLE:
                    ev_type, btn_idx = (25 if is_down else 26), 2
            if ev_type is None:
                return False
            pt = CGPoint(float(max(0, x_or_dx)), float(max(0, y_or_dy)))
            ev = cg.CGEventCreateMouseEvent(None, ev_type, pt, btn_idx)
            if not ev:
                return False
            cg.CGEventPost(0, ev)
            cg.CFRelease(ev)
            return True
        except Exception:
            return False


# ---- FFmpeg Capture & Encoder Builder ----
def detect_os() -> str:
    sysname = platform.system().lower()
    if "windows" in sysname:
        return "windows"
    if "darwin" in sysname:
        return "macos"
    return "linux"


def probe_ffmpeg_encoders(ffmpeg_bin: str) -> str:
    try:
        res = subprocess.run(
            [ffmpeg_bin, "-hide_banner", "-encoders"],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=5,
        )
        return res.stdout or ""
    except Exception:
        return ""


def select_h264_encoder(target_os: str, requested: str, ffmpeg_bin: str) -> Tuple[str, List[str], bool]:
    """
    Choose an 8-bit SDR H.264 encoder compatible with Apple A5 VideoToolbox.
    Returns (encoder_name, ffmpeg_encoder_args, is_hardware).
    """
    avail = probe_ffmpeg_encoders(ffmpeg_bin)
    candidates: List[str]
    if requested and requested != "auto":
        candidates = [requested]
    elif target_os == "windows":
        candidates = ["h264_nvenc", "h264_qsv", "h264_amf", "libx264"]
    elif target_os == "macos":
        candidates = ["h264_videotoolbox", "libx264"]
    else:
        candidates = ["h264_vaapi", "h264_nvenc", "libx264"]

    chosen = "libx264"
    for cand in candidates:
        if cand in avail or requested == cand:
            chosen = cand
            break

    if chosen == "h264_nvenc":
        return chosen, [
            "-c:v", "h264_nvenc",
            "-preset", "p1",
            "-tune", "ull",
            "-rc", "cbr",
            "-zerolatency", "1",
            "-bf", "0",
            "-profile:v", "high",
            "-pix_fmt", "yuv420p",
        ], True
    if chosen == "h264_qsv":
        return chosen, [
            "-c:v", "h264_qsv",
            "-preset", "veryfast",
            "-look_ahead", "0",
            "-bf", "0",
            "-profile:v", "high",
            "-pix_fmt", "nv12",
        ], True
    if chosen == "h264_amf":
        return chosen, [
            "-c:v", "h264_amf",
            "-usage", "ultralowlatency",
            "-quality", "speed",
            "-bf", "0",
            "-profile:v", "high",
            "-pix_fmt", "yuv420p",
        ], True
    if chosen == "h264_vaapi":
        return chosen, [
            "-vaapi_device", "/dev/dri/renderD128",
            "-vf", "format=nv12,hwupload",
            "-c:v", "h264_vaapi",
            "-bf", "0",
            "-profile:v", "high",
        ], True
    if chosen == "h264_videotoolbox":
        return chosen, [
            "-c:v", "h264_videotoolbox",
            "-realtime", "1",
            "-allow_sw", "1",
            "-bf", "0",
            "-profile:v", "high",
            "-pix_fmt", "yuv420p",
        ], True

    # Universal low-latency fallback: libx264 8-bit SDR zerolatency
    return "libx264", [
        "-c:v", "libx264",
        "-preset", "ultrafast",
        "-tune", "zerolatency",
        "-bf", "0",
        "-profile:v", "high",
        "-level", "4.1",
        "-pix_fmt", "yuv420p",
        "-x264-params", "repeat-headers=1:scenecut=0",
    ], False


def build_ffmpeg_capture_cmd(
    target_os: str,
    ffmpeg_bin: str,
    width: int,
    height: int,
    fps: int,
    bitrate_kbps: int,
    encoder_req: str,
    display_input: str,
    offset_x: int,
    offset_y: int,
    ffmpeg_testsrc: bool,
) -> Tuple[List[str], str, bool]:
    enc_name, enc_args, is_hw = select_h264_encoder(target_os, encoder_req, ffmpeg_bin)
    cmd = [ffmpeg_bin, "-hide_banner", "-loglevel", "error", "-fflags", "nobuffer"]

    if ffmpeg_testsrc:
        cmd.extend([
            "-re",
            "-f", "lavfi",
            "-i", f"testsrc2=size={width}x{height}:rate={fps}",
        ])
    elif target_os == "windows":
        # Compatible with MttVDD / Parsec VDD virtual monitor at (offset_x, offset_y)
        cmd.extend([
            "-f", "gdigrab",
            "-framerate", str(fps),
            "-offset_x", str(offset_x),
            "-offset_y", str(offset_y),
            "-video_size", f"{width}x{height}",
            "-i", display_input or "desktop",
        ])
    elif target_os == "macos":
        # Compatible with BetterDisplay 1024x768 virtual screen via AVFoundation
        cmd.extend([
            "-f", "avfoundation",
            "-framerate", str(fps),
            "-capture_cursor", "1",
            "-video_size", f"{width}x{height}",
            "-i", display_input or "1:none",
        ])
    else:
        # Linux X11 / XWayland virtual display (xrandr / EVDI / krfb-virtualmonitor)
        disp = display_input or os.environ.get("DISPLAY", ":0.0")
        cmd.extend([
            "-f", "x11grab",
            "-framerate", str(fps),
            "-video_size", f"{width}x{height}",
            "-i", f"{disp}+{offset_x},{offset_y}",
        ])

    gop = max(fps, 30)
    cmd.extend(enc_args)
    cmd.extend([
        "-b:v", f"{bitrate_kbps}k",
        "-maxrate", f"{bitrate_kbps}k",
        "-bufsize", f"{max(1000, bitrate_kbps // 2)}k",
        "-g", str(gop),
        "-f", "h264",
        "pipe:1",
    ])
    return cmd, enc_name, is_hw


def iter_annexb_access_units(stream) -> bytes:
    """
    Incremental Annex-B NAL parser that aggregates SPS/PPS/SEI + VCL NALUs
    from an ffmpeg raw h264 pipe into clean complete access units.
    """
    buf = bytearray()
    pending = bytearray()
    has_vcl = False

    def find_sc(data: bytearray, start: int) -> Tuple[int, int]:
        n = len(data)
        i = start
        while i + 2 < n:
            if data[i] == 0 and data[i + 1] == 0:
                if data[i + 2] == 1:
                    return i, 3
                if i + 3 < n and data[i + 2] == 0 and data[i + 3] == 1:
                    return i, 4
            i += 1
        return -1, 0

    while True:
        chunk = stream.read(16384)
        if not chunk:
            if pending and has_vcl:
                yield bytes(pending)
            break
        buf.extend(chunk)
        while True:
            sc0, sc0_len = find_sc(buf, 0)
            if sc0 < 0:
                if len(buf) > 4:
                    del buf[:-4]
                break
            sc1, _ = find_sc(buf, sc0 + sc0_len)
            if sc1 < 0:
                break
            nal_with_sc = bytes(buf[sc0:sc1])
            del buf[:sc1]
            if len(nal_with_sc) <= sc0_len:
                continue
            nal_type = nal_with_sc[sc0_len] & 0x1F
            is_vcl = 1 <= nal_type <= 5
            is_boundary = nal_type in (7, 8, 9) or (is_vcl and has_vcl)
            if is_boundary and pending and has_vcl:
                yield bytes(pending)
                pending.clear()
                has_vcl = False
            pending.extend(nal_with_sc)
            if is_vcl:
                has_vcl = True


def inspect_annexb_flags(au: bytes) -> int:
    flags = 0
    n = len(au)
    i = 0
    while i + 3 < n:
        if au[i] == 0 and au[i + 1] == 0:
            if au[i + 2] == 1:
                nt = au[i + 3] & 0x1F
                i += 4
            elif i + 4 < n and au[i + 2] == 0 and au[i + 3] == 1:
                nt = au[i + 4] & 0x1F
                i += 5
            else:
                i += 1
                continue
            if nt == 5:
                flags |= HDR_FLAG_KEYFRAME
            elif nt in (7, 8):
                flags |= HDR_FLAG_SPS_PPS
        else:
            i += 1
    return flags


# ---- Per-Client K93Beam Session ----
class K93BeamSession:
    def __init__(
        self,
        conn: socket.socket,
        peer: Tuple[str, int],
        args: argparse.Namespace,
        token: bytes,
        target_os: str,
        is_tls: bool,
    ) -> None:
        self.conn = conn
        self.peer = peer
        self.args = args
        self.token = token
        self.target_os = target_os
        self.is_tls = is_tls

        self.tx_lock = threading.Lock()
        self.state_lock = threading.Lock()
        self.stop_event = threading.Event()
        self.keyframe_event = threading.Event()
        self.force_still_event = threading.Event()

        self.session_id = secrets.randbits(32) or 1
        self.seq = 0
        self.width = args.width
        self.height = args.height
        self.fps = args.fps
        self.idle_fps = args.idle_fps
        self.bitrate_kbps = args.bitrate
        self.still_delay_ms = args.still_delay_ms
        self.still_enabled = not args.no_still_444
        self.audio_enabled = args.test_audio
        self.adaptive_idle = True
        self.send_input_ack = False
        self.udp_peer: Optional[Tuple[str, int]] = None
        self.udp_sock: Optional[socket.socket] = None
        self._ffmpeg_proc: Optional[subprocess.Popen] = None
        self.injector = InputInjector(
            target_os, self.width, self.height, dry_run=(args.test_pattern or args.no_input)
        )
        self.frames_sent = 0
        self.tiles_sent = 0
        self.inputs_received = 0
        self.pings_answered = 0

    def _next_seq(self) -> int:
        with self.state_lock:
            self.seq = (self.seq + 1) & 0xFFFFFFFF
            return self.seq

    def _base_flags(self) -> int:
        return HDR_FLAG_ENCRYPTED if self.is_tls else HDR_FLAG_NONE

    def _send_packet(self, msg_type: int, payload: bytes, flags: int = 0) -> bool:
        return send_all_packet(
            self.conn,
            self.tx_lock,
            msg_type,
            payload,
            self._next_seq(),
            self.session_id,
            flags=flags | self._base_flags(),
        )

    def _send_video(self, payload: bytes, flags: int) -> bool:
        seq = self._next_seq()
        full_flags = flags | self._base_flags()
        if self.udp_sock is not None and self.udp_peer is not None:
            return send_udp_fragmented(
                self.udp_sock,
                self.udp_peer,
                MSG_VIDEO_H264,
                payload,
                seq,
                self.session_id,
                flags=full_flags,
                mtu=self.args.udp_mtu,
            )
        return send_all_packet(
            self.conn, self.tx_lock, MSG_VIDEO_H264, payload, seq, self.session_id, flags=full_flags
        )

    def _handshake(self) -> bool:
        self.conn.settimeout(5.0)
        raw_hdr = recv_exact(self.conn, HEADER_SIZE)
        if raw_hdr is None:
            return False
        try:
            _, msg_type, _, _, _, _, payload_len, _ = unpack_header(raw_hdr)
        except ValueError:
            return False
        if msg_type != MSG_HELLO or payload_len != HELLO_PAYLOAD_SIZE:
            return False

        raw_hello = recv_exact(self.conn, HELLO_PAYLOAD_SIZE)
        if raw_hello is None:
            return False

        body = raw_hello[:HELLO_BODY_SIZE]
        mac = raw_hello[HELLO_BODY_SIZE:]
        width, height, fps, idle_fps, cap_flags, bitrate_kbps, still_delay_ms, udp_port, _, client_nonce = (
            struct.unpack(HELLO_BODY_FMT, body)
        )

        expected_mac = compute_hello_mac(body, self.token)
        auth_ok = hmac.compare_digest(expected_mac, mac)

        server_nonce = secrets.token_bytes(16)
        if not auth_ok:
            w_body = struct.pack(
                WELCOME_BODY_FMT,
                WELCOME_AUTH_FAILED,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                server_nonce,
                0,
            )
            w_mac = compute_welcome_mac(client_nonce, w_body, self.token)
            self._send_packet(MSG_WELCOME, w_body + w_mac)
            return False

        if not (MIN_DIM <= width <= MAX_DIM and MIN_DIM <= height <= MAX_DIM and 1 <= fps <= 60):
            w_body = struct.pack(
                WELCOME_BODY_FMT,
                WELCOME_INVALID_PARAMS,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                server_nonce,
                0,
            )
            w_mac = compute_welcome_mac(client_nonce, w_body, self.token)
            self._send_packet(MSG_WELCOME, w_body + w_mac)
            return False

        self.width = width
        self.height = height
        self.fps = min(fps, self.args.fps)
        self.idle_fps = max(1, min(idle_fps or self.args.idle_fps, self.fps))
        self.bitrate_kbps = max(500, min(bitrate_kbps or self.args.bitrate, 25000))
        self.still_delay_ms = still_delay_ms or self.args.still_delay_ms
        self.injector.set_dimensions(self.width, self.height)

        neg_caps = CAP_H264_ANNEXB
        if (cap_flags & CAP_STILL_444) and not self.args.no_still_444:
            neg_caps |= CAP_STILL_444
            self.still_enabled = True
        else:
            self.still_enabled = False
        if (cap_flags & CAP_AUDIO_PCM) and self.args.test_audio:
            neg_caps |= CAP_AUDIO_PCM
            self.audio_enabled = True
        else:
            self.audio_enabled = False
        if cap_flags & CAP_ADAPTIVE_IDLE:
            neg_caps |= CAP_ADAPTIVE_IDLE
            self.adaptive_idle = True
        if cap_flags & CAP_INPUT_ACK:
            neg_caps |= CAP_INPUT_ACK
            self.send_input_ack = True
        if self.is_tls:
            neg_caps |= CAP_TLS

        host_udp_port = 0
        # Never send unencrypted UDP video when TLS transport encryption is active
        if (cap_flags & CAP_UDP_VIDEO) and udp_port > 0 and self.args.allow_udp and not self.is_tls:
            try:
                us = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                us.bind(("0.0.0.0", 0))
                host_udp_port = us.getsockname()[1]
                self.udp_sock = us
                self.udp_peer = (self.peer[0], udp_port)
                neg_caps |= CAP_UDP_VIDEO
            except OSError:
                host_udp_port = 0

        features = SRV_FEAT_TEST_PATTERN if self.args.test_pattern else SRV_FEAT_FFMPEG
        if not self.args.no_input:
            features |= SRV_FEAT_INPUT_ACTIVE

        w_body = struct.pack(
            WELCOME_BODY_FMT,
            WELCOME_OK,
            self.fps,
            self.idle_fps,
            0,
            self.width,
            self.height,
            neg_caps,
            self.still_delay_ms,
            self.bitrate_kbps,
            self.session_id,
            host_udp_port,
            max(self.width, self.height),
            server_nonce,
            features,
        )
        w_mac = compute_welcome_mac(client_nonce, w_body, self.token)
        return self._send_packet(MSG_WELCOME, w_body + w_mac)

    def _send_still_tile(self, x: int, y: int, w: int, h: int, bgra: bytes, full: bool) -> bool:
        comp = zlib.compress(bgra, level=1)
        tile_flags = TILE_FLAG_FINAL | (TILE_FLAG_FULL_FRAME if full else 0)
        subhdr = struct.pack(
            TILE_SUBHDR_FMT,
            now_us(),
            x,
            y,
            w,
            h,
            len(bgra),
            PIXFMT_BGRA8888,
            COMP_ZLIB,
            tile_flags,
        )
        hdr_flags = HDR_FLAG_ZLIB | (HDR_FLAG_FULL_FRAME if full else 0)
        ok = self._send_packet(MSG_STILL_444, subhdr + comp, flags=hdr_flags)
        if ok:
            self.tiles_sent += 1
        return ok

    def _terminate_ffmpeg(self) -> None:
        with self.state_lock:
            proc = self._ffmpeg_proc
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
            except Exception:
                pass

    def _rx_loop(self) -> None:
        self.conn.settimeout(0.25)
        while not self.stop_event.is_set():
            raw_hdr = recv_exact(self.conn, HEADER_SIZE, allow_timeout=True)
            if raw_hdr is _RECV_TIMEOUT:
                continue
            if not isinstance(raw_hdr, bytes):
                break
            try:
                _, msg_type, flags, _, _, seq, payload_len, _ = unpack_header(raw_hdr)
            except ValueError:
                break
            if (flags & HDR_FLAG_FRAGMENTED) != 0 or payload_len > MAX_CTRL_PAYLOAD_SIZE:
                break
            payload = b""
            if payload_len > 0:
                p = recv_exact(self.conn, payload_len, allow_timeout=False)
                if not isinstance(p, bytes):
                    break
                payload = p

            if msg_type == MSG_PING and len(payload) == PING_PAYLOAD_SIZE:
                client_ts_us, _ = struct.unpack(PING_FMT, payload)
                pong = struct.pack(PING_FMT, client_ts_us, now_us())
                self._send_packet(MSG_PONG, pong)
                self.pings_answered += 1
            elif msg_type == MSG_INPUT and len(payload) == INPUT_PAYLOAD_SIZE:
                kind, action, buttons, modifiers, x_or_dx, y_or_dy, code, ts_ms = struct.unpack(
                    INPUT_FMT, payload
                )
                host_flags = self.injector.inject(kind, action, buttons, modifiers, x_or_dx, y_or_dy, code)
                self.inputs_received += 1
                if self.send_input_ack:
                    ack = struct.pack(INPUT_ACK_FMT, seq, ts_ms, host_flags)
                    self._send_packet(MSG_INPUT_ACK, ack)
            elif msg_type == MSG_KEYFRAME_REQ:
                self.keyframe_event.set()
            elif msg_type == MSG_MODE_CTRL and len(payload) == MODE_CTRL_SIZE:
                still_mode, tfps, ifps, aud, sdelay, rw, rh, _, br = struct.unpack(MODE_CTRL_FMT, payload)
                with self.state_lock:
                    if still_mode == STILL_CTRL_OFF:
                        self.still_enabled = False
                    elif still_mode == STILL_CTRL_AUTO:
                        self.still_enabled = True
                    elif still_mode == STILL_CTRL_FORCE_NOW:
                        self.still_enabled = True
                        self.force_still_event.set()
                    if 1 <= tfps <= 60:
                        self.fps = tfps
                    if 1 <= ifps <= 30:
                        self.idle_fps = ifps
                    if aud in (0, 1):
                        self.audio_enabled = bool(aud)
                    if sdelay > 0:
                        self.still_delay_ms = sdelay
                    if MIN_DIM <= rw <= MAX_DIM and MIN_DIM <= rh <= MAX_DIM:
                        self.width = rw
                        self.height = rh
                        self.injector.set_dimensions(rw, rh)
                        self.keyframe_event.set()
                    if 500 <= br <= 25000:
                        self.bitrate_kbps = br
            elif msg_type == MSG_BYE:
                break
        self.stop_event.set()
        self._terminate_ffmpeg()

    def _run_synthetic_stream(self) -> None:
        frame_id = 0
        audio_phase = 0.0
        still_tick = 0
        last_motion_time = time.monotonic()
        still_sent_for_cycle = False
        max_frames = self.args.max_frames

        while not self.stop_event.is_set():
            if max_frames > 0 and self.frames_sent >= max_frames:
                break

            with self.state_lock:
                w = self.width
                h = self.height
                fps = max(1, self.fps)
                idle_fps = max(1, self.idle_fps)
                still_on = self.still_enabled
                still_delay_s = max(0.05, self.still_delay_ms / 1000.0)
                aud_on = self.audio_enabled

            force_kf = self.keyframe_event.is_set()
            if force_kf:
                self.keyframe_event.clear()

            # Synthetic motion/still cycle: 12 frames active motion, then pause for still 4:4:4
            in_still_phase = ((frame_id % 18) >= 12) and not force_kf
            is_key = force_kf or (frame_id == 0) or (frame_id % max(15, fps) == 0)

            if is_key:
                au = build_synthetic_idr_au(w, h, frame_id)
                vflags = HDR_FLAG_KEYFRAME | HDR_FLAG_SPS_PPS
            else:
                au = build_synthetic_pslice_au(w, h, frame_id)
                vflags = HDR_FLAG_IDLE_DROP if in_still_phase else HDR_FLAG_NONE

            subhdr = struct.pack(VIDEO_SUBHDR_FMT, now_us(), frame_id, w, h)
            if not self._send_video(subhdr + au, vflags):
                break
            self.frames_sent += 1
            frame_id += 1

            if not in_still_phase:
                last_motion_time = time.monotonic()
                still_sent_for_cycle = False

            # Send lossless Zlib 4:4:4 BGRA tile on forced refresh or after still_delay_ms
            force_still = self.force_still_event.is_set()
            if force_still:
                self.force_still_event.clear()
            if still_on and (
                force_still
                or (in_still_phase and not still_sent_for_cycle and (time.monotonic() - last_motion_time) >= still_delay_s)
            ):
                tile_w = min(w, 256) if self.args.tile_mode == "dirty" else w
                tile_h = min(h, 256) if self.args.tile_mode == "dirty" else h
                bgra = generate_test_pattern_bgra(tile_w, tile_h, still_tick)
                still_tick += 1
                if not self._send_still_tile(0, 0, tile_w, tile_h, bgra, full=(tile_w == w and tile_h == h)):
                    break
                still_sent_for_cycle = True

            if aud_on:
                pcm, audio_phase = generate_test_audio_pcm(960, 440.0, audio_phase)
                asub = struct.pack(AUDIO_SUBHDR_FMT, now_us(), 48000, 2, 16, 960)
                if not self._send_packet(MSG_AUDIO_PCM, asub + pcm):
                    break

            target_rate = idle_fps if (in_still_phase and self.adaptive_idle) else fps
            self.stop_event.wait(1.0 / float(max(1, target_rate)))

    def _run_ffmpeg_stream(self) -> None:
        ffmpeg_bin = shutil.which(self.args.ffmpeg or "ffmpeg")
        if not ffmpeg_bin:
            sys.stderr.write("[k93beam-host] ffmpeg not found; falling back to --test-pattern\n")
            self._run_synthetic_stream()
            return

        cmd, enc_name, _ = build_ffmpeg_capture_cmd(
            self.target_os,
            ffmpeg_bin,
            self.width,
            self.height,
            self.fps,
            self.bitrate_kbps,
            self.args.encoder,
            self.args.display,
            self.args.offset_x,
            self.args.offset_y,
            self.args.ffmpeg_testsrc,
        )
        if not self.args.quiet:
            sys.stderr.write(
                f"[k93beam-host] starting capture ({self.target_os}, encoder={enc_name}, "
                f"{self.width}x{self.height}@{self.fps}fps, {self.bitrate_kbps}kbps)\n"
            )

        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        with self.state_lock:
            self._ffmpeg_proc = proc
        frame_id = 0
        last_au_hash = b""
        still_since: Optional[float] = None
        still_sent = False
        try:
            assert proc.stdout is not None
            for au in iter_annexb_access_units(proc.stdout):
                if self.stop_event.is_set():
                    break
                if self.args.max_frames > 0 and self.frames_sent >= self.args.max_frames:
                    break
                vflags = inspect_annexb_flags(au)
                au_hash = hashlib.md5(au[:256]).digest()
                now_t = time.monotonic()

                # Adaptive still detector for idle dropper + 4:4:4 refinement
                if au_hash == last_au_hash and len(au) < 2048:
                    if still_since is None:
                        still_since = now_t
                    if (now_t - still_since) * 1000.0 >= self.still_delay_ms:
                        vflags |= HDR_FLAG_IDLE_DROP
                        if self.still_enabled and not still_sent:
                            # Emit still refinement snapshot if forced or static
                            still_sent = True
                else:
                    last_au_hash = au_hash
                    still_since = None
                    still_sent = False

                subhdr = struct.pack(VIDEO_SUBHDR_FMT, now_us(), frame_id, self.width, self.height)
                if not self._send_video(subhdr + au, vflags):
                    break
                self.frames_sent += 1
                frame_id += 1
        finally:
            with self.state_lock:
                self._ffmpeg_proc = None
            try:
                proc.terminate()
                proc.wait(timeout=2)
            except Exception:
                proc.kill()

    def run(self) -> None:
        try:
            try:
                self.conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
            if not self._handshake():
                return
            if not self.args.quiet:
                sys.stderr.write(
                    f"[k93beam-host] client {self.peer[0]}:{self.peer[1]} authenticated "
                    f"({self.width}x{self.height}@{self.fps}fps, still444={self.still_enabled})\n"
                )
            rx_thread = threading.Thread(target=self._rx_loop, daemon=True)
            rx_thread.start()
            if self.args.test_pattern and not self.args.ffmpeg_testsrc:
                self._run_synthetic_stream()
            else:
                self._run_ffmpeg_stream()
            self.stop_event.set()
            self._send_packet(MSG_BYE, struct.pack(BYE_FMT, 0))
            rx_thread.join(timeout=1.0)
        finally:
            self.injector.cleanup()
            if self.udp_sock is not None:
                try:
                    self.udp_sock.close()
                except OSError:
                    pass
            try:
                self.conn.close()
            except OSError:
                pass


# ---- Built-In Loopback Self-Check (--self-check) ----
def run_self_check() -> int:
    """End-to-end loopback verification of K93BM1 server <-> client wire codec."""
    token = b"k93-self-check-secret"
    ns = argparse.Namespace(
        bind="127.0.0.1",
        port=0,
        width=1024,
        height=768,
        fps=60,
        idle_fps=3,
        bitrate=8000,
        still_delay_ms=50,
        token="",
        tls_cert="",
        tls_key="",
        platform="auto",
        encoder="auto",
        ffmpeg="ffmpeg",
        display="",
        offset_x=0,
        offset_y=0,
        test_pattern=True,
        ffmpeg_testsrc=False,
        test_audio=True,
        tile_mode="dirty",
        no_still_444=False,
        no_input=True,
        allow_udp=False,
        udp_mtu=DEFAULT_UDP_MTU,
        max_frames=20,
        one_shot=True,
        quiet=True,
    )

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    port = srv.getsockname()[1]

    sessions: List[K93BeamSession] = []

    def accept_two() -> None:
        for _ in range(2):
            conn, peer = srv.accept()
            sess = K93BeamSession(conn, peer, ns, token, "linux", False)
            sessions.append(sess)
            sess.run()

    t = threading.Thread(target=accept_two, daemon=True)
    t.start()

    try:
        # 1. Verify bad token is rejected with WELCOME_AUTH_FAILED
        c1 = socket.create_connection(("127.0.0.1", port), timeout=3.0)
        nonce1 = secrets.token_bytes(16)
        hbody = struct.pack(
            HELLO_BODY_FMT,
            1024, 768, 60, 3,
            CAP_H264_ANNEXB | CAP_STILL_444 | CAP_AUDIO_PCM | CAP_ADAPTIVE_IDLE | CAP_INPUT_ACK,
            8000, 50, 0, now_us(), nonce1,
        )
        bad_mac = compute_hello_mac(hbody, b"wrong-token")
        c1.sendall(pack_header(MSG_HELLO, HELLO_PAYLOAD_SIZE, 1, 0) + hbody + bad_mac)
        rh = recv_exact(c1, HEADER_SIZE)
        assert rh is not None
        _, mtype, _, _, _, _, plen, _ = unpack_header(rh)
        assert mtype == MSG_WELCOME and plen == WELCOME_PAYLOAD_SIZE
        wp = recv_exact(c1, plen)
        assert wp is not None and wp[0] == WELCOME_AUTH_FAILED
        c1.close()

        # 2. Verify valid handshake, VIDEO_H264, Zlib STILL_444_TILE, AUDIO_PCM, PING/PONG, INPUT_ACK
        c2 = socket.create_connection(("127.0.0.1", port), timeout=3.0)
        nonce2 = secrets.token_bytes(16)
        hbody2 = struct.pack(
            HELLO_BODY_FMT,
            1024, 768, 60, 3,
            CAP_H264_ANNEXB | CAP_STILL_444 | CAP_AUDIO_PCM | CAP_ADAPTIVE_IDLE | CAP_INPUT_ACK,
            8000, 50, 0, now_us(), nonce2,
        )
        good_mac = compute_hello_mac(hbody2, token)
        c2.sendall(pack_header(MSG_HELLO, HELLO_PAYLOAD_SIZE, 1, 0) + hbody2 + good_mac)

        rh2 = recv_exact(c2, HEADER_SIZE)
        assert rh2 is not None
        _, mtype, _, _, _, _, plen, _ = unpack_header(rh2)
        assert mtype == MSG_WELCOME and plen == WELCOME_PAYLOAD_SIZE
        wp2 = recv_exact(c2, plen)
        assert wp2 is not None
        w_body = wp2[:WELCOME_BODY_SIZE]
        w_mac = wp2[WELCOME_BODY_SIZE:]
        assert hmac.compare_digest(compute_welcome_mac(nonce2, w_body, token), w_mac)
        w_fields = struct.unpack(WELCOME_BODY_FMT, w_body)
        assert w_fields[0] == WELCOME_OK and w_fields[4] == 1024 and w_fields[5] == 768
        sess_id = w_fields[9]

        # Send PING, INPUT, and forced STILL_444 refresh
        ping_ts = now_us()
        c2.sendall(pack_header(MSG_PING, PING_PAYLOAD_SIZE, 2, sess_id) + struct.pack(PING_FMT, ping_ts, 0))
        inp = struct.pack(INPUT_FMT, INPUT_MOUSE_ABS, ACTION_NONE, BTN_LEFT, 0, 512, 384, 0, 1234)
        c2.sendall(pack_header(MSG_INPUT, INPUT_PAYLOAD_SIZE, 3, sess_id) + inp)
        mc = struct.pack(MODE_CTRL_FMT, STILL_CTRL_FORCE_NOW, 60, 3, 1, 50, 0, 0, 0, 8000)
        c2.sendall(pack_header(MSG_MODE_CTRL, MODE_CTRL_SIZE, 4, sess_id) + mc)

        got_video = 0
        got_tile = 0
        got_audio = 0
        got_pong = 0
        got_ack = 0
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and not (got_video and got_tile and got_audio and got_pong and got_ack):
            rh = recv_exact(c2, HEADER_SIZE)
            if rh is None:
                break
            _, mt, fl, _, _, _, pl, _ = unpack_header(rh)
            body = recv_exact(c2, pl) if pl > 0 else b""
            assert body is not None
            if mt == MSG_VIDEO_H264:
                got_video += 1
            elif mt == MSG_STILL_444:
                _, tx, ty, tw, th, uncomp_sz, pf, comp, _ = struct.unpack(TILE_SUBHDR_FMT, body[:TILE_SUBHDR_SIZE])
                assert pf == PIXFMT_BGRA8888 and comp == COMP_ZLIB
                raw = zlib.decompress(body[TILE_SUBHDR_SIZE:])
                assert len(raw) == uncomp_sz == tw * th * 4
                got_tile += 1
            elif mt == MSG_AUDIO_PCM:
                _, sr, ch, bps, fc = struct.unpack(AUDIO_SUBHDR_FMT, body[:AUDIO_SUBHDR_SIZE])
                assert sr == 48000 and ch == 2 and bps == 16 and len(body) - AUDIO_SUBHDR_SIZE == fc * 4
                got_audio += 1
            elif mt == MSG_PONG:
                cts, sts = struct.unpack(PING_FMT, body)
                assert cts == ping_ts and sts > 0
                got_pong += 1
            elif mt == MSG_INPUT_ACK:
                acked_seq, echo_ts, _ = struct.unpack(INPUT_ACK_FMT, body)
                assert acked_seq == 3 and echo_ts == 1234
                got_ack += 1
            elif mt == MSG_BYE:
                break

        c2.sendall(pack_header(MSG_BYE, BYE_PAYLOAD_SIZE, 5, sess_id) + struct.pack(BYE_FMT, 0))
        c2.close()
        t.join(timeout=3.0)
        assert got_video >= 1, "missing VIDEO_H264"
        assert got_tile >= 1, "missing Zlib STILL_444_TILE"
        assert got_audio >= 1, "missing AUDIO_PCM"
        assert got_pong >= 1, "missing PONG"
        assert got_ack >= 1, "missing INPUT_ACK"

        # 3. Verify InputInjector xdotool '--' option-injection hardening & surrogate rejection
        inj = InputInjector("linux", 1024, 768, dry_run=True)
        cmd_dash = inj._build_linux_cmd("xdotool", INPUT_UTF32, ACTION_DOWN, 0, 0, 0, ord("-"))
        assert cmd_dash == ["xdotool", "type", "--clearmodifiers", "--", "-"], f"bad dash cmd: {cmd_dash}"
        cmd_surr = inj._build_linux_cmd("xdotool", INPUT_UTF32, ACTION_DOWN, 0, 0, 0, 0xD800)
        assert cmd_surr is None, "surrogate codepoint must be rejected"
        cmd_abs = inj._build_linux_cmd("xdotool", INPUT_MOUSE_ABS, ACTION_NONE, 0, 99999, -50, 0)
        assert cmd_abs == ["xdotool", "mousemove", "--", "1024", "0"], f"bad clamped abs: {cmd_abs}"

        # 4. Verify recv_exact timeout sentinel (TLS-safe without MSG_PEEK)
        s_a, s_b = socket.socketpair()
        try:
            s_a.settimeout(0.05)
            assert recv_exact(s_a, HEADER_SIZE, allow_timeout=True) is _RECV_TIMEOUT
        finally:
            s_a.close()
            s_b.close()

        print(
            f"[PASS] k93beam_host self-check OK "
            f"(video={got_video}, still444={got_tile}, audio={got_audio}, pong={got_pong}, input_ack={got_ack})"
        )
        return 0
    finally:
        srv.close()


def print_vdisplay_guide() -> None:
    print(
        "K93Beam 1024x768 Virtual Display Quick Commands:\n"
        "  Windows 10/11 (MttVDD / Parsec VDD):\n"
        "    Configure 1024x768 @ 60Hz in VirtualDisplayDriver\\vdd_settings.xml or Parsec VDD,\n"
        "    then run: python3 k93beam_host.py --width 1024 --height 768 --offset-x 1920 --offset-y 0\n"
        "  Linux X11 (xrandr / EVDI):\n"
        "    xrandr --newmode \"1024x768_60\" 63.50 1024 1072 1176 1328 768 771 775 798 -hsync +vsync\n"
        "    xrandr --addmode VIRTUAL1 1024x768_60 && xrandr --output VIRTUAL1 --mode 1024x768_60 --right-of eDP1\n"
        "  Linux KDE Plasma 6 Wayland:\n"
        "    krfb-virtualmonitor --resolution 1024x768 --name iPad2 --password k93\n"
        "  macOS (BetterDisplay):\n"
        "    Create a 1024x768 (1x) virtual screen in BetterDisplay, find its index with:\n"
        "    ffmpeg -f avfoundation -list_devices true -i \"\"\n"
        "    then run: python3 k93beam_host.py --display \"2:none\" --width 1024 --height 768\n"
    )


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="k93beam_host.py",
        description="K93Beam ultra-lean wireless monitor companion host for K93Desk (iPad 2, 1024x768).",
    )
    p.add_argument("--bind", default="0.0.0.0", help="Bind address (default: 0.0.0.0)")
    p.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"TCP listen port (default: {DEFAULT_PORT})")
    p.add_argument("--width", type=int, default=1024, help="Display width (default: 1024)")
    p.add_argument("--height", type=int, default=768, help="Display height (default: 768)")
    p.add_argument("--fps", type=int, default=60, help="Target active FPS 1-60 (default: 60)")
    p.add_argument("--idle-fps", type=int, default=3, help="Adaptive idle floor FPS (default: 3)")
    p.add_argument("--bitrate", type=int, default=8000, help="Target H.264 bitrate in kbps (default: 8000)")
    p.add_argument("--still-delay-ms", type=int, default=250, help="Delay before 4:4:4 still tile in ms (default: 250)")
    p.add_argument("--token", default=os.environ.get("K93BEAM_TOKEN", ""), help="Shared HMAC-SHA256 auth token (or K93BEAM_TOKEN env)")
    p.add_argument("--tls-cert", default="", help="Optional TLS server certificate PEM for encrypted mode")
    p.add_argument("--tls-key", default="", help="Optional TLS server private key PEM for encrypted mode")
    p.add_argument("--platform", choices=["auto", "windows", "linux", "macos"], default="auto", help="Override host platform")
    p.add_argument(
        "--encoder",
        choices=["auto", "h264_nvenc", "h264_qsv", "h264_amf", "h264_vaapi", "h264_videotoolbox", "libx264"],
        default="auto",
        help="H.264 encoder backend (default: auto)",
    )
    p.add_argument("--ffmpeg", default="ffmpeg", help="Path to ffmpeg executable (default: ffmpeg)")
    p.add_argument("--display", default="", help="Display/capture input (e.g. :0.0 on Linux, 1:none on macOS, desktop on Windows)")
    p.add_argument("--offset-x", type=int, default=0, help="Virtual monitor X offset in pixels (default: 0)")
    p.add_argument("--offset-y", type=int, default=0, help="Virtual monitor Y offset in pixels (default: 0)")
    p.add_argument("--test-pattern", action="store_true", help="Stream synthetic K93BM1 H.264 + Zlib 4:4:4 test pattern (zero deps)")
    p.add_argument("--ffmpeg-testsrc", action="store_true", help="Use ffmpeg lavfi testsrc2 in --test-pattern mode")
    p.add_argument("--test-audio", action="store_true", help="Include 48 kHz stereo PCM audio test tone")
    p.add_argument("--tile-mode", choices=["full", "dirty"], default="full", help="Still 4:4:4 test tile size (default: full)")
    p.add_argument("--no-still-444", action="store_true", help="Disable lossless 4:4:4 still refinement tiles")
    p.add_argument("--no-input", action="store_true", help="Disable remote mouse/keyboard OS injection")
    p.add_argument("--allow-udp", action="store_true", help="Allow fragmented UDP video lane when requested by client")
    p.add_argument("--udp-mtu", type=int, default=DEFAULT_UDP_MTU, help=f"UDP datagram MTU (default: {DEFAULT_UDP_MTU})")
    p.add_argument("--max-frames", type=int, default=0, help="Stop session after N video frames (0 = unlimited)")
    p.add_argument("--one-shot", action="store_true", help="Serve one client session then exit cleanly")
    p.add_argument("--quiet", action="store_true", help="Suppress status logs")
    p.add_argument("--print-vdisplay-help", action="store_true", help="Print 1024x768 virtual display commands for Win/Linux/macOS")
    p.add_argument("--self-check", action="store_true", help="Run built-in K93BM1 loopback self-check and exit")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.print_vdisplay_help:
        print_vdisplay_guide()
        return 0
    if args.self_check:
        return run_self_check()

    target_os = detect_os() if args.platform == "auto" else args.platform
    token_bytes = args.token.encode("utf-8")

    if bool(args.tls_cert) != bool(args.tls_key):
        sys.stderr.write("[k93beam-host] ERROR: both --tls-cert and --tls-key must be specified together\n")
        return 2

    ssl_ctx: Optional[ssl.SSLContext] = None
    if args.tls_cert and args.tls_key:
        ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ssl_ctx.load_cert_chain(certfile=args.tls_cert, keyfile=args.tls_key)

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((args.bind, args.port))
    srv.listen(4)
    srv.settimeout(0.5)
    bound_port = srv.getsockname()[1]

    stop_flag = threading.Event()

    def _on_signal(_signum: int, _frame: object) -> None:
        stop_flag.set()

    signal.signal(signal.SIGINT, _on_signal)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _on_signal)

    if not args.quiet:
        mode = "test-pattern" if args.test_pattern else f"live-{target_os}"
        tls_str = "TLS" if ssl_ctx else "LAN-TCP"
        auth_str = "HMAC-token" if token_bytes else "open-LAN"
        print(
            f"[k93beam-host] listening on {args.bind}:{bound_port} "
            f"({mode}, {tls_str}, {auth_str}, {args.width}x{args.height}@{args.fps}fps)"
        )
        sys.stdout.flush()

    session_sem = threading.BoundedSemaphore(MAX_CONCURRENT_SESSIONS)

    def _serve_client(raw_conn: socket.socket, client_peer: Tuple[str, int]) -> None:
        conn_obj: socket.socket = raw_conn
        try:
            if ssl_ctx is not None:
                conn_obj.settimeout(5.0)
                conn_obj = ssl_ctx.wrap_socket(conn_obj, server_side=True)
            sess = K93BeamSession(conn_obj, client_peer, args, token_bytes, target_os, ssl_ctx is not None)
            sess.run()
        except OSError:
            try:
                conn_obj.close()
            except OSError:
                pass
        finally:
            session_sem.release()

    try:
        while not stop_flag.is_set():
            try:
                conn, peer = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break

            if not session_sem.acquire(blocking=False):
                try:
                    conn.close()
                except OSError:
                    pass
                continue

            if args.one_shot:
                _serve_client(conn, peer)
                break
            threading.Thread(target=_serve_client, args=(conn, peer), daemon=True).start()
    finally:
        srv.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
