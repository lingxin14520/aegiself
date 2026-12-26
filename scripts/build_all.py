#!/usr/bin/env python3
"""Build AegisELF loader stubs, VM demo, native test apps and packed demos.

Requirements: Python 3.9+ and a Zig toolchain (zig cc acts as a C cross
compiler with bundled musl/libc headers).  Example:
    python scripts/build_all.py
    python scripts/build_all.py --skip-aarch64
Set ZIG=/path/to/zig to select a compiler that is not on PATH.
"""
from __future__ import annotations

import argparse
import glob
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BUILD = ROOT / "build"
TOOLS = ROOT / "tools"


def find_zig() -> str:
    candidates = [os.environ.get("ZIG"), shutil.which("zig")]
    candidates += sorted(glob.glob(str(TOOLS / "zig*" / "zig.exe")), reverse=True)
    candidates += sorted(glob.glob(str(TOOLS / "zig*" / "zig")), reverse=True)
    for candidate in candidates:
        if candidate and Path(candidate).exists():
            return str(Path(candidate).resolve())
    raise SystemExit("zig not found: install Zig or set ZIG=/path/to/zig")


def run(command: list[str], env: dict[str, str]) -> None:
    print("+ " + " ".join(str(c) for c in command))
    subprocess.run([str(c) for c in command], cwd=ROOT, env=env, check=True)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--skip-aarch64", action="store_true")
    parser.add_argument("--skip-qemu-hint", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()

    zig = find_zig()
    BUILD.mkdir(parents=True, exist_ok=True)
    tools_dir = TOOLS
    tools_dir.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env.setdefault("ZIG_GLOBAL_CACHE_DIR", str(tools_dir / "zig-cache"))
    env.setdefault("ZIG_LOCAL_CACHE_DIR", str(tools_dir / "zig-cache-local"))
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")

    archs = ["x86_64"] + ([] if args.skip_aarch64 else ["aarch64"])
    for arch in archs:
        run([
            zig, "cc", "-target", f"{arch}-linux-musl", "-static", "-nostdlib",
            "-g0", "-fno-stack-protector", "-fno-builtin",
            "-fno-unwind-tables", "-fno-asynchronous-unwind-tables", "-O2",
            "-Wl,-e,_start", "-Wl,--build-id=none", "-Wl,-z,noexecstack",
            "-o", BUILD / f"stub_{arch}.elf", ROOT / "runtime" / "stub.c",
        ], env)

    run([
        sys.executable, "-m", "aegiself", "vmasm",
        "-i", ROOT / "examples" / "license.vm",
        "-o", ROOT / "examples" / "license_vm.c",
        "--header", ROOT / "examples" / "license_vm.h",
    ], env)

    for arch in archs:
        suffix = "" if arch == "x86_64" else "_aarch64"
        app = BUILD / f"license_app{suffix}"
        run([
            zig, "cc", "-target", f"{arch}-linux-musl", "-static", "-O2",
            "-I", ROOT / "runtime", "-I", ROOT / "examples",
            "-o", app,
            ROOT / "examples" / "license_app.c",
            ROOT / "examples" / "license_vm.c",
            ROOT / "runtime" / "aegis_vm.c",
        ], env)
        run([
            sys.executable, "-m", "aegiself", "pack", "-q",
            "-i", app, "-o", BUILD / f"license_app{suffix}.protected",
            "--notice-file", ROOT / "examples" / "notice_zh.txt",
            "--attack-profile", "guard",
            "--sentinel", "AEGIS-DEMO-7F3A",
            "--trigger-ai-env",
            "--author", "Demo Author",
            "--contact", "demo@example.invalid",
            "--manifest", BUILD / f"manifest{suffix}.json",
        ], env)
        print(f"[+] built {arch}: {app.name} and {app.name}.protected")

    print("\nNext (optional, needs QEMU + Linux test assets):")
    print("  python tests/run_demo_qemu.py")
    print("  python tests/run_demo_qemu.py --arch aarch64")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
