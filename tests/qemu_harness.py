"""Run a small initramfs under QEMU TCG and return its serial output.

Used by tests/test_e2e.py and scripts/build_demo.ps1.  The emulator path can be
overridden with AEGIS_QEMU, AEGIS_KERNEL and AEGIS_BUSYBOX.
"""
from __future__ import annotations

import gzip
import io
import os
import shutil
import stat
import struct
import subprocess
import tempfile
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
QEMU_DIR = PROJECT_ROOT / "tools" / "qemu" / "extracted"
ASSETS = {
    "x86_64": {
        "qemu": QEMU_DIR / "qemu-system-x86_64.exe",
        "kernel": PROJECT_ROOT / "tools" / "linux" / "kernel",
        "busybox": PROJECT_ROOT / "tools" / "linux" / "busybox",
        "share": QEMU_DIR / "share",
        "console": "ttyS0",
        "machine": [],
    },
    "aarch64": {
        "qemu": QEMU_DIR / "qemu-system-aarch64.exe",
        "kernel": PROJECT_ROOT / "tools" / "linux-aarch64" / "kernel",
        "busybox": PROJECT_ROOT / "tools" / "linux-aarch64" / "busybox",
        "share": None,
        "console": "ttyAMA0",
        "machine": ["-M", "virt", "-cpu", "max"],
    },
}


def _cpio_entry(name: str, mode: int, data: bytes, ino: int) -> bytes:
    name_bytes = name.encode("utf-8") + b"\x00"
    header = b"070701" + b"".join(f"{value:08x}".encode() for value in (
        ino, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(name_bytes), 0))
    out = bytearray(header + name_bytes)
    out += b"\x00" * ((4 - len(out) % 4) % 4)
    out += data
    out += b"\x00" * ((4 - len(out) % 4) % 4)
    return bytes(out)


def make_initramfs(script: str, files: dict[str, bytes], out_path: Path,
                   busybox_path: Path) -> None:
    """files maps guest absolute path (without leading slash) -> bytes."""
    entries: list[tuple[str, int, bytes]] = []
    dirs = {"bin", "proc", "sys", "dev", "tmp", "tests"}
    for name in files:
        parent = os.path.dirname(name)
        while parent:
            dirs.add(parent)
            parent = os.path.dirname(parent)
    entries.append(("init", 0o100755, script.encode("utf-8")))
    entries.append(("bin/busybox", 0o100755, busybox_path.read_bytes()))
    for name in sorted(files):
        entries.append((name, 0o100755, files[name]))
    blob = bytearray()
    ino = 1
    for directory in sorted(dirs):
        blob += _cpio_entry(directory, stat.S_IFDIR | 0o755, b"", ino)
        ino += 1
    for name, mode, data in entries:
        blob += _cpio_entry(name, stat.S_IFREG | mode, data, ino)
        ino += 1
    blob += _cpio_entry("TRAILER!!!", 0, b"", 0)
    out_path.write_bytes(gzip.compress(bytes(blob), 6))


def run_guest(script: str, files: dict[str, bytes], timeout: int = 240,
              arch: str = "x86_64") -> str:
    if arch not in ASSETS:
        raise ValueError(f"unsupported QEMU test arch: {arch}")
    assets = ASSETS[arch]
    suffix = arch.upper()
    qemu = Path(os.environ.get(f"AEGIS_QEMU_{suffix}", assets["qemu"]))
    kernel = Path(os.environ.get(f"AEGIS_KERNEL_{suffix}", assets["kernel"]))
    busybox = Path(os.environ.get(f"AEGIS_BUSYBOX_{suffix}", assets["busybox"]))
    share = assets["share"]
    for path in (qemu, kernel, busybox):
        if not path.exists():
            raise FileNotFoundError(f"missing QEMU test asset: {path}")
    if share is not None and not share.exists():
        raise FileNotFoundError(f"missing QEMU firmware directory: {share}")

    workdir = Path(tempfile.mkdtemp(prefix="aegis-qemu-"))
    try:
        initrd = workdir / "initrd.cpio.gz"
        make_initramfs(script, files, initrd, busybox)
        kernel_copy = workdir / kernel.name
        shutil.copyfile(kernel, kernel_copy)
        command = [str(qemu)]
        if share is not None:
            # Copy just the firmware QEMU needs into an ASCII-only temp path.
            share_copy = workdir / "share"
            share_copy.mkdir()
            for firmware in ("bios-256k.bin", "bios.bin", "linuxboot_dma.bin",
                             "multiboot_dma.bin", "kvmvapic.bin", "vgabios-stdvga.bin"):
                source = share / firmware
                if source.exists():
                    shutil.copyfile(source, share_copy / firmware)
            command += ["-L", str(share_copy)]
        command += [*assets["machine"], "-m", "384M", "-smp", "2",
                    "-accel", "tcg,thread=multi", "-nographic", "-no-reboot",
                    "-net", "none", "-kernel", str(kernel_copy),
                    "-initrd", str(initrd),
                    "-append", f"console={assets['console']} rdinit=/init panic=-1 quiet"]
        result = subprocess.run(command, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=timeout)
        output = result.stdout.decode("utf-8", "replace")
        # Strip the terminal escape sequences QEMU/SeaBIOS emit.
        output = output.replace("\x1bc", "").replace("\x1b[?7l", "")
        output = output.replace("\x1b[2J", "").replace("\x1b[0m", "")
        return output
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def base_init(body: str) -> str:
    return (
        "#!/bin/busybox sh\n"
        "/bin/busybox --install -s /bin\n"
        "mount -t proc proc /proc\n"
        "mount -t sysfs sys /sys\n"
        "export PATH=/bin:/sbin:/usr/bin:/usr/sbin\n"
        + body.rstrip() + "\n"
        "echo '=== AEGIS TESTS FINISHED ==='\n"
        "poweroff -f\n"
    )
