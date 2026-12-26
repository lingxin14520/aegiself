#!/usr/bin/env python3
"""Create a clean source/release tarball without the local tools/ checkout."""
from __future__ import annotations

import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DIST = ROOT / "dist"
OUT = DIST / "aegiself-0.1.0-src.tar.gz"
INCLUDE_DIRS = ["aegiself", "runtime", "examples", "docs", "tests", "scripts"]
INCLUDE_FILES = ["README.md", ".gitignore"]
BUILD_FILES = [
    "stub_x86_64.elf", "stub_aarch64.elf",
    "license_app", "license_app.protected",
    "license_app_aarch64", "license_app_aarch64.protected",
    "manifest.json", "manifest_aarch64.json",
]
EXEC_SUFFIXES = {".py", ".sh"}


def add_file(tar: tarfile.TarFile, path: Path, arcname: str) -> None:
    info = tar.gettarinfo(str(path), arcname=arcname)
    info.uid = info.gid = 0
    info.uname = info.gname = ""
    if path.suffix in EXEC_SUFFIXES or path.name in {"stub_x86_64.elf", "stub_aarch64.elf"} \
            or path.name.startswith("license_app"):
        info.mode = 0o755
    else:
        info.mode = 0o644
    with path.open("rb") as handle:
        tar.addfile(info, handle)


def main() -> int:
    DIST.mkdir(exist_ok=True)
    with tarfile.open(OUT, "w:gz") as tar:
        for name in INCLUDE_FILES:
            add_file(tar, ROOT / name, f"aegiself/{name}")
        for directory in INCLUDE_DIRS:
            for path in sorted((ROOT / directory).rglob("*")):
                if not path.is_file():
                    continue
                if "__pycache__" in path.parts or path.suffix == ".pyc":
                    continue
                add_file(tar, path, f"aegiself/{path.relative_to(ROOT).as_posix()}")
        for name in BUILD_FILES:
            path = ROOT / "build" / name
            if path.exists():
                add_file(tar, path, f"aegiself/build/{name}")
    print(f"wrote {OUT} ({OUT.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
