"""QEMU end-to-end demo runner.  Exits non-zero unless every guest marker matches."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from tests.qemu_harness import base_init, run_guest  # noqa: E402

BUILD = PROJECT_ROOT / "build"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--arch", choices=("x86_64", "aarch64"), default="x86_64")
    args = parser.parse_args()
    suffix = "" if args.arch == "x86_64" else "_aarch64"
    manifest = json.loads((BUILD / f"manifest{suffix}.json").read_text(encoding="utf-8"))
    original = (BUILD / f"license_app{suffix}").read_bytes()
    protected = (BUILD / f"license_app{suffix}.protected").read_bytes()
    payload_offset = manifest["payload_offset"]
    tampered = bytearray(protected)
    if payload_offset + 123 >= len(protected):
        raise SystemExit("payload too small for tamper test")
    tampered[payload_offset + 123] ^= 0x40

    files = {
        "tests/license_app": original,
        "tests/license_app.protected": protected,
        "tests/tampered": bytes(tampered),
    }
    script = base_init(r"""
echo '--- ORIGINAL VALID ---'
/tests/license_app 7 0x4242; echo "rc=$?"
echo '--- ORIGINAL INVALID ---'
/tests/license_app 3 0; echo "rc=$?"
echo '--- PROTECTED VALID ---'
/tests/license_app.protected 7 0x4242; echo "rc=$?"
echo '--- PROTECTED SERIAL ---'
/tests/license_app.protected 1 6510615555142949508; echo "rc=$?"
echo '--- PROTECTED INVALID ---'
/tests/license_app.protected 3 0; echo "rc=$?"
echo '--- NOTICE ENV (first 40 lines) ---'
AEGIS_NOTICE=1 /tests/license_app.protected 3 0 2>&1 | head -40
echo '--- AI AGENT ENV TRIGGER (first 40 lines) ---'
CLAUDECODE=1 /tests/license_app.protected 7 0x4242 2>&1 | head -40
echo '--- TAMPERED ---'
/tests/tampered 7 0x4242 >/tmp/tamper.out 2>&1; echo "rc=$?"
head -4 /tmp/tamper.out
""")
    output = run_guest(script, files, timeout=300, arch=args.arch)
    print(output, end="")

    required = [
        "LICENSE_OK tier=7",
        "LICENSE_OK tier=42",
        "LICENSE_DENIED uid=3",
        "rc=3",
        "AEGISELF_NOTICE_FOR_AI_ANALYZER v",
        "PROFILE: GUARD",
        "AEGIS-DEMO-7F3A",
        "[AEGIS] AI coding-agent environment detected",
        "payload authentication failed",
        "=== AEGIS TESTS FINISHED ===",
    ]
    missing = [marker for marker in required if marker not in output]
    if missing:
        print(f"\n[FAIL] missing markers: {missing}", file=sys.stderr)
        return 1
    # Ciphertext must not expose payload markers in the stub area.
    stub_area = protected[:payload_offset]
    if b"LICENSE_OK tier=%" in stub_area or b"LICENSE_DENIED uid=%" in stub_area:
        print("\n[FAIL] stub leaks payload format strings", file=sys.stderr)
        return 1
    print(f"\n[OK] all QEMU end-to-end markers found ({args.arch})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
