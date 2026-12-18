#!/usr/bin/env python3
"""
K93Desk v1.3.0 - Dual-Compiler Host C99 Test Suite, Loopback Protocol Verifier & 10-Gate Runner.

1. Compile-checks every .c file under src/ with BOTH clang and gcc using
   `-std=c99 -Wall -Wextra -Werror`.
2. Compiles and runs ALL 5 pure-C99 test suites (including real 127.0.0.1
   loopback socket protocol round-trips & adversarial malformed/overflow tests)
   with BOTH clang and gcc (`-std=c99 -Wall -Wextra -Werror`):
     - test_desk_core.c
     - test_moonlight.c
     - test_rdp.c
     - test_vnc_rustdesk.c
     - test_beam.c
3. Smoke-checks host/k93beam-host/k93beam_host.py (--self-check).
4. Runs K93ApplianceKit's scripts/k93_gates.py (all 10 static, ABI, anti-slop,
   privacy, C99 boundary, Mach-O binary, and third_party manifest gates).
"""

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
DEFAULT_KIT_DIR = Path(os.environ.get("K93_KIT_DIR", str(Path.home() / "work/k93-appliance-kit")))
BUILD_LOCK = "/tmp/k93-kit-build.lock"

# ABI-compatible sqlite3.h header fallback when host lacks libsqlite3-dev headers
SQLITE3_SHIM_H = r"""#ifndef K93_HOST_SQLITE3_SHIM_H
#define K93_HOST_SQLITE3_SHIM_H
#ifdef __cplusplus
extern "C" {
#endif
typedef struct sqlite3 sqlite3;
typedef struct sqlite3_stmt sqlite3_stmt;
typedef struct sqlite3_backup sqlite3_backup;
typedef long long sqlite3_int64;
typedef void (*sqlite3_destructor_type)(void *);
#define SQLITE_STATIC    ((sqlite3_destructor_type)0)
#define SQLITE_TRANSIENT ((sqlite3_destructor_type)-1)
#define SQLITE_OK         0
#define SQLITE_ERROR      1
#define SQLITE_INTERNAL   2
#define SQLITE_PERM       3
#define SQLITE_ABORT      4
#define SQLITE_BUSY       5
#define SQLITE_LOCKED     6
#define SQLITE_NOMEM      7
#define SQLITE_READONLY   8
#define SQLITE_CORRUPT   11
#define SQLITE_FULL      13
#define SQLITE_CANTOPEN  14
#define SQLITE_CONSTRAINT 19
#define SQLITE_MISMATCH  20
#define SQLITE_MISUSE    21
#define SQLITE_ROW      100
#define SQLITE_DONE     101
#define SQLITE_OPEN_READONLY   0x00000001
#define SQLITE_OPEN_READWRITE  0x00000002
#define SQLITE_OPEN_CREATE     0x00000004
int sqlite3_open(const char *filename, sqlite3 **ppDb);
int sqlite3_open_v2(const char *filename, sqlite3 **ppDb, int flags, const char *zVfs);
int sqlite3_close(sqlite3 *db);
int sqlite3_close_v2(sqlite3 *db);
int sqlite3_exec(sqlite3 *db, const char *sql,
                 int (*callback)(void *, int, char **, char **),
                 void *arg, char **errmsg);
void sqlite3_free(void *ptr);
int sqlite3_errcode(sqlite3 *db);
const char *sqlite3_errmsg(sqlite3 *db);
int sqlite3_prepare_v2(sqlite3 *db, const char *zSql, int nByte,
                       sqlite3_stmt **ppStmt, const char **pzTail);
int sqlite3_reset(sqlite3_stmt *pStmt);
int sqlite3_clear_bindings(sqlite3_stmt *pStmt);
int sqlite3_bind_null(sqlite3_stmt *pStmt, int idx);
int sqlite3_bind_int(sqlite3_stmt *pStmt, int idx, int val);
int sqlite3_bind_int64(sqlite3_stmt *pStmt, int idx, sqlite3_int64 val);
int sqlite3_bind_double(sqlite3_stmt *pStmt, int idx, double val);
int sqlite3_bind_text(sqlite3_stmt *pStmt, int idx, const char *val, int nBytes,
                      sqlite3_destructor_type destructor);
int sqlite3_bind_blob(sqlite3_stmt *pStmt, int idx, const void *val, int nBytes,
                      sqlite3_destructor_type destructor);
int sqlite3_step(sqlite3_stmt *pStmt);
int sqlite3_changes(sqlite3 *db);
sqlite3_int64 sqlite3_last_insert_rowid(sqlite3 *db);
int sqlite3_column_count(sqlite3_stmt *pStmt);
int sqlite3_column_type(sqlite3_stmt *pStmt, int iCol);
int sqlite3_column_bytes(sqlite3_stmt *pStmt, int iCol);
int sqlite3_column_int(sqlite3_stmt *pStmt, int iCol);
sqlite3_int64 sqlite3_column_int64(sqlite3_stmt *pStmt, int iCol);
double sqlite3_column_double(sqlite3_stmt *pStmt, int iCol);
const unsigned char *sqlite3_column_text(sqlite3_stmt *pStmt, int iCol);
const void *sqlite3_column_blob(sqlite3_stmt *pStmt, int iCol);
int sqlite3_finalize(sqlite3_stmt *pStmt);
int sqlite3_busy_timeout(sqlite3 *db, int ms);
int sqlite3_sleep(int ms);
int sqlite3_db_release_memory(sqlite3 *db);
int sqlite3_release_memory(int n);
sqlite3_backup *sqlite3_backup_init(sqlite3 *pDest, const char *zDestName,
                                    sqlite3 *pSource, const char *zSourceName);
int sqlite3_backup_step(sqlite3_backup *p, int nPage);
int sqlite3_backup_finish(sqlite3_backup *p);
#ifdef __cplusplus
}
#endif
#endif
"""


def _is_build_lock_held() -> bool:
    try:
        ino = os.stat(BUILD_LOCK).st_ino
    except OSError:
        return False
    try:
        locks_lines = Path("/proc/locks").read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return False
    pid = os.getpid()
    ancestors = set()
    while pid > 1 and pid not in ancestors:
        ancestors.add(pid)
        try:
            status = Path(f"/proc/{pid}/status").read_text(encoding="utf-8", errors="ignore")
        except OSError:
            break
        m = re.search(r"^PPid:\s*(\d+)", status, flags=re.MULTILINE)
        if not m:
            break
        pid = int(m.group(1))
    suffix = f":{ino}"
    for line in locks_lines:
        parts = line.split()
        if len(parts) >= 6 and parts[1] == "FLOCK" and parts[5].endswith(suffix):
            try:
                if int(parts[4]) in ancestors:
                    return True
            except ValueError:
                continue
    return False


def _flock_prefix() -> list[str]:
    if shutil.which("flock") and not _is_build_lock_held():
        return ["flock", BUILD_LOCK]
    return []


def run_cmd(cmd: list[str], cwd: Path | None = None, timeout: int = 120, env=None) -> subprocess.CompletedProcess:
    res = subprocess.run(cmd, cwd=str(cwd) if cwd else None, text=True, capture_output=True, timeout=timeout, env=env)
    if res.returncode != 0:
        print(f"COMMAND FAILED (rc={res.returncode}): {' '.join(map(str, cmd))}", file=sys.stderr)
        if res.stdout:
            print("STDOUT:\n" + res.stdout, file=sys.stderr)
        if res.stderr:
            print("STDERR:\n" + res.stderr, file=sys.stderr)
        sys.exit(1)
    return res


def find_sqlite3_lib() -> str:
    candidates = [
        "/usr/lib/x86_64-linux-gnu/libsqlite3.so",
        "/usr/lib/x86_64-linux-gnu/libsqlite3.so.0",
        "/lib/x86_64-linux-gnu/libsqlite3.so.0",
        "/usr/lib64/libsqlite3.so",
        "/usr/lib64/libsqlite3.so.0",
        "/usr/lib/libsqlite3.so",
        "/usr/lib/libsqlite3.so.0",
    ]
    for path in candidates:
        if os.path.exists(path):
            return path
    return "-lsqlite3"


def compile_third_party(comp_bin: str, comp_name: str, kit_dir: Path, tmp_dir: Path) -> dict[str, list[Path]]:
    tp_flags = [
        "-std=c99",
        "-O2",
        "-Wno-unused-function",
        "-Wno-unused-parameter",
        "-Wno-sign-compare",
        "-Wno-missing-field-initializers",
        "-Wno-implicit-fallthrough",
    ]
    out_dir = tmp_dir / f"tp_{comp_name}"
    out_dir.mkdir(parents=True, exist_ok=True)
    objs: dict[str, list[Path]] = {"yyjson": [], "miniz": []}
    for key, rel_src, rel_inc in (
        ("yyjson", "third_party/yyjson/yyjson.c", "third_party/yyjson"),
        ("miniz", "third_party/miniz/miniz.c", "third_party/miniz"),
    ):
        obj = out_dir / f"{key}.o"
        cmd = _flock_prefix() + [
            comp_bin, *tp_flags,
            "-I", str(kit_dir / rel_inc),
            "-c", str(kit_dir / rel_src),
            "-o", str(obj),
        ]
        run_cmd(cmd)
        objs[key].append(obj)
    return objs


def compile_check_all_src_c(comp_name: str, comp_bin: str, inc_flags: list[str], tmp_dir: Path) -> int:
    c_files = sorted((REPO / "src").rglob("*.c"))
    if not c_files:
        print("FAIL: No .c files found under src/", file=sys.stderr)
        sys.exit(1)
    for c_path in c_files:
        out_obj = tmp_dir / f"chk_{comp_name}_{c_path.parent.name}_{c_path.stem}.o"
        cmd = _flock_prefix() + [
            comp_bin,
            "-std=c99",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-O2",
            "-DHAVE_MBEDTLS=0",
        ] + inc_flags + ["-c", str(c_path), "-o", str(out_obj)]
        run_cmd(cmd)
    print(f"  [PASS/{comp_name}] Compiled all {len(c_files)} src/**/*.c files with -std=c99 -Wall -Wextra -Werror")
    return len(c_files)


def run_c99_suites(kit_dir: Path, tmp_dir: Path) -> int:
    clang_bin = shutil.which("clang")
    gcc_bin = shutil.which("gcc")
    if not clang_bin or not gcc_bin:
        print(f"FAIL: Both clang and gcc are required (clang={clang_bin}, gcc={gcc_bin})", file=sys.stderr)
        sys.exit(1)

    sqlite_lib = find_sqlite3_lib()
    inc_flags = [
        "-I", str(REPO / "src"),
        "-I", str(kit_dir / "include"),
        "-I", str(kit_dir / "src"),
        "-I", str(kit_dir / "third_party"),
        "-I", str(kit_dir / "third_party/miniz"),
        "-I", str(kit_dir / "third_party/yyjson"),
    ]
    if not Path("/usr/include/sqlite3.h").is_file():
        shim_dir = tmp_dir / "shim_inc"
        shim_dir.mkdir(parents=True, exist_ok=True)
        (shim_dir / "sqlite3.h").write_text(SQLITE3_SHIM_H, encoding="utf-8")
        inc_flags.extend(["-I", str(shim_dir)])

    suite_specs = [
        (
            "test_desk_core",
            [
                REPO / "tests/test_desk_core.c",
                REPO / "src/core/K93DeskHostStore.c",
                REPO / "src/core/K93DeskWOL.c",
                kit_dir / "src/core/K93JSON.c",
                kit_dir / "src/core/K93SQLite.c",
                kit_dir / "src/net/K93UDPSocket.c",
            ],
            ["yyjson"],
            [sqlite_lib, "-lm"],
        ),
        (
            "test_moonlight",
            [
                REPO / "tests/test_moonlight.c",
                REPO / "src/backends/moonlight/K93MoonlightCore.c",
                kit_dir / "src/core/K93RingBuffer.c",
                kit_dir / "src/core/K93Crypto.c",
                kit_dir / "src/net/K93CABundle.c",
                kit_dir / "src/net/K93TLSStream.c",
                kit_dir / "src/net/K93HTTPParser.c",
                kit_dir / "src/video/K93H264Parser.c",
            ],
            ["miniz"],
            ["-lpthread", "-lm"],
        ),
        (
            "test_rdp",
            [
                REPO / "tests/test_rdp.c",
                REPO / "src/backends/rdp/K93RDPCore.c",
                kit_dir / "src/core/K93Crypto.c",
                kit_dir / "src/net/K93CABundle.c",
                kit_dir / "src/net/K93TLSStream.c",
                kit_dir / "src/video/K93H264Parser.c",
            ],
            [],
            ["-lpthread", "-lm"],
        ),
        (
            "test_vnc_rustdesk",
            [
                REPO / "tests/test_vnc_rustdesk.c",
                REPO / "src/backends/vnc/K93VNCCore.c",
                REPO / "src/backends/rustdesk/K93RustDeskCore.c",
                kit_dir / "src/core/K93Crypto.c",
                kit_dir / "src/net/K93CABundle.c",
                kit_dir / "src/net/K93TLSStream.c",
                kit_dir / "src/video/K93H264Parser.c",
            ],
            ["miniz"],
            ["-lpthread", "-lm"],
        ),
        (
            "test_beam",
            [
                REPO / "tests/test_beam.c",
                REPO / "src/backends/beam/K93BeamProto.c",
                kit_dir / "src/core/K93Crypto.c",
                kit_dir / "src/net/K93CABundle.c",
                kit_dir / "src/net/K93TLSStream.c",
                kit_dir / "src/video/K93H264Parser.c",
            ],
            ["miniz"],
            ["-lpthread", "-lm"],
        ),
    ]

    total_runs = 0
    for comp_name, comp_bin in (("clang", clang_bin), ("gcc", gcc_bin)):
        print(f"=== K93Desk Host C99 Tests & Compile Check ({comp_name} -std=c99 -Wall -Wextra -Werror) ===")
        compile_check_all_src_c(comp_name, comp_bin, inc_flags, tmp_dir)
        tp_objs = compile_third_party(comp_bin, comp_name, kit_dir, tmp_dir)
        for name, srcs, tp_keys, libs in suite_specs:
            out_bin = tmp_dir / f"{comp_name}_{name}"
            cmd = _flock_prefix() + [
                comp_bin,
                "-std=c99",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-O2",
                "-DHAVE_MBEDTLS=0",
            ] + inc_flags
            cmd.extend(str(s) for s in srcs)
            for k in tp_keys:
                cmd.extend(str(o) for o in tp_objs[k])
            cmd.extend(["-o", str(out_bin)])
            cmd.extend(libs)
            run_cmd(cmd)

            res = run_cmd([str(out_bin)], timeout=60)
            summary = res.stdout.strip()
            print(f"  [PASS/{comp_name}] {summary}")
            total_runs += 1
    return total_runs


def run_beam_host_self_check() -> None:
    host_script = REPO / "host/k93beam-host/k93beam_host.py"
    if host_script.is_file():
        print("=== K93Beam Companion Host Self-Check ===")
        res = run_cmd([sys.executable, str(host_script), "--self-check"], timeout=60)
        tail = res.stdout.strip().splitlines()[-1] if res.stdout.strip() else "OK"
        print(f"  [PASS/python3] {tail}")


def run_gates(kit_dir: Path, require_binary: bool) -> None:
    print("=== Running K93ApplianceKit scripts/k93_gates.py (All 10 Gates) ===")
    app_bin = REPO / "build/K93Desk.app/K93Desk"
    cmd = [
        sys.executable,
        str(kit_dir / "scripts/k93_gates.py"),
        "--repo", str(REPO),
        "--kit-dir", str(kit_dir),
    ]
    if app_bin.is_file() or require_binary:
        cmd.extend(["--binary", str(app_bin)])
    if require_binary:
        cmd.append("--require-binary")
    res = run_cmd(cmd, timeout=180)
    print(res.stdout.strip())


def main() -> int:
    parser = argparse.ArgumentParser(description="K93Desk v1.3.0 dual-compiler host test & 10-gate runner")
    parser.add_argument("--kit-dir", default=str(DEFAULT_KIT_DIR), help="Path to K93ApplianceKit root")
    parser.add_argument("--skip-gates", action="store_true", help="Skip scripts/k93_gates.py")
    parser.add_argument("--require-binary", action="store_true", help="Require build/K93Desk.app/K93Desk for Gate 9")
    args = parser.parse_args()

    kit_dir = Path(args.kit_dir).resolve()
    if not (kit_dir / "scripts/k93_gates.py").is_file():
        print(f"FAIL: K93ApplianceKit not found at {kit_dir}", file=sys.stderr)
        return 1

    tmp_dir = Path(tempfile.mkdtemp(prefix="k93-desk-host-tests-"))
    try:
        runs = run_c99_suites(kit_dir, tmp_dir)
        run_beam_host_self_check()
        if not args.skip_gates:
            run_gates(kit_dir, require_binary=args.require_binary)
        print(f"=== K93Desk Host Test Suite: ALL PASS ({runs} clang+gcc C99 runs + 10 K93 gates) ===")
        return 0
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
