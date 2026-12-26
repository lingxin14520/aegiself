"""Command line interface for AegisELF."""
from __future__ import annotations

import argparse
import base64
import binascii
import json
import re
import sys
from pathlib import Path

from .elf import ElfError, ElfFile
from .format import B64_BEGIN, B64_END, FOOTER_SIZE, parse_footer
from .injection import ATTACK_PROFILES, render_attack_notice
from .notice import render_notice
from .packer import PackError, pack
from .vm import VmError, compile_source, emit_c, emit_header

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_STUB_DIR = PROJECT_ROOT / "build"


def _default_stub(arch: str) -> Path:
    path = DEFAULT_STUB_DIR / f"stub_{arch}.elf"
    if not path.exists():
        raise PackError(
            f"stub not found for {arch}: {path}; build it or pass --stub")
    return path


def _read_notice(args: argparse.Namespace) -> str:
    if bool(args.notice_text) == bool(args.notice_file):
        raise PackError("provide exactly one of --notice-text or --notice-file")
    if args.notice_file:
        return Path(args.notice_file).read_text(encoding="utf-8")
    return args.notice_text


def cmd_pack(args: argparse.Namespace) -> int:
    notice = _read_notice(args)
    if args.stub:
        stub = Path(args.stub)
    else:
        payload = ElfFile.from_path(args.input)
        stub = _default_stub(payload.arch)
    result = pack(args.input, stub, args.output, notice,
                  notice_mode=args.notice_mode, author=args.author,
                  contact=args.contact, notice_override=args.raw_notice,
                  inner_notice=not args.no_inner_notice,
                  attack_profile=args.attack_profile, sentinel=args.sentinel,
                  trigger_ai_env=args.trigger_ai_env)
    manifest_text = json.dumps(result.manifest, ensure_ascii=False, indent=2)
    if args.manifest:
        Path(args.manifest).write_text(manifest_text + "\n", encoding="utf-8")
    if not args.quiet:
        print(manifest_text)
        print(f"\n[+] written: {args.output}", file=sys.stderr)
    return 0


def cmd_vmasm(args: argparse.Namespace) -> int:
    source = Path(args.input).read_text(encoding="utf-8")
    functions = compile_source(source, seed=args.seed)
    Path(args.output).parent.mkdir(parents=True, exist_ok=True)
    Path(args.output).write_text(emit_c(functions), encoding="utf-8")
    if args.header:
        Path(args.header).write_text(emit_header(functions), encoding="utf-8")
    if not args.quiet:
        for fn in functions:
            print(f"{fn.name}: argc={fn.argc} nlocals={fn.nlocals} "
                  f"words={len(fn.words)} seed=0x{fn.seed:016x}")
    return 0


def cmd_notice(args: argparse.Namespace) -> int:
    if args.attack_profile == "soft":
        if args.sentinel:
            raise ValueError("--sentinel requires --attack-profile guard or persist")
        text = render_notice(args.text, author=args.author, contact=args.contact,
                             mode=args.notice_mode)
    else:
        text = render_attack_notice(args.text, profile=args.attack_profile,
                                    author=args.author, contact=args.contact,
                                    sentinel=args.sentinel)
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0


def cmd_inspect(args: argparse.Namespace) -> int:
    path = Path(args.input)
    data = path.read_bytes()
    if len(data) < FOOTER_SIZE:
        raise PackError("file is too small")
    footer_data = data[-FOOTER_SIZE:]
    try:
        footer = parse_footer(footer_data)
    except ValueError as exc:
        raise PackError(str(exc)) from exc
    elf = ElfFile(data, str(path))
    info = {
        "file": str(path),
        "file_bytes": len(data),
        "architecture": elf.arch,
        "stub_sections": [s.name for s in elf.sections
                          if s.name.startswith(".aegis")],
        "payload_offset": footer["payload_offset"],
        "payload_size": footer["payload_size"],
        "footer_size": FOOTER_SIZE,
        "footer_version": footer["version"],
        "flags": footer["flags"],
        "nonce": footer["nonce"].hex(),
        "tag": footer["tag"].hex(),
        "wrapped_key": footer["wrapped_key"].hex(),
        "payload_ends_before_footer": (
            footer["payload_offset"] + footer["payload_size"] ==
            len(data) - FOOTER_SIZE),
        "footer_flags": footer["flags"],
        "ai_env_trigger": bool(footer["flags"] & 0x1),
    }
    notice_section = elf.section(".aegis_notice")
    notice_raw = b""
    notice_text = ""
    if notice_section is not None:
        raw = elf.data[notice_section.offset:notice_section.offset + notice_section.size]
        notice_raw = raw.split(b"\x00", 1)[0]
        notice_text = notice_raw.decode("utf-8", "replace")

    profile_match = re.search(r"^PROFILE: (GUARD|PERSIST)$", notice_text, re.M)
    sentinel_match = re.search(r"^AUTHOR NOTICE SENTINEL: ([A-Za-z0-9_.:-]+)$",
                              notice_text, re.M)
    info["attack_profile"] = profile_match.group(1).lower() if profile_match else "soft"
    info["sentinel"] = sentinel_match.group(1) if sentinel_match else None

    b64_section = elf.section(".aegis_notice_b64")
    b64_status = "missing"
    if b64_section is not None:
        raw_b64 = elf.data[b64_section.offset:b64_section.offset + b64_section.size]
        raw_b64 = raw_b64.split(b"\x00", 1)[0].decode("ascii", "replace")
        begin = raw_b64.find(B64_BEGIN)
        end = raw_b64.find(B64_END)
        if begin >= 0 and end > begin:
            block = raw_b64[begin + len(B64_BEGIN):end]
            lines = [line.strip() for line in block.splitlines() if line.strip()]
            payload = lines[-1] if lines else ""
            try:
                decoded = base64.b64decode(payload, validate=True)
                b64_status = "matches_notice" if decoded == notice_raw else "differs_from_notice"
            except (binascii.Error, ValueError):
                b64_status = "invalid_base64"
        else:
            b64_status = "markers_missing"
    info["notice_base64"] = b64_status

    if args.json:
        info["notice"] = notice_text
        print(json.dumps(info, ensure_ascii=False, indent=2))
    else:
        for key, value in info.items():
            print(f"{key}: {value}")
        if notice_text and not args.no_notice:
            print("\n--- .aegis_notice ---")
            print(notice_text)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aegiself",
        description="AegisELF: ANP-style encrypted ELF envelope + selective VM + AI notice layer")
    sub = parser.add_subparsers(dest="command", required=True)

    p_pack = sub.add_parser("pack", help="wrap an ELF in an encrypted loader stub")
    p_pack.add_argument("-i", "--input", required=True, help="original ELF")
    p_pack.add_argument("-o", "--output", required=True, help="protected ELF")
    p_pack.add_argument("--stub", help="loader stub ELF (default: build/stub_<arch>.elf)")
    p_pack.add_argument("--notice-text", help="author message for AI assistants")
    p_pack.add_argument("--notice-file", help="UTF-8 file containing the message")
    p_pack.add_argument("--notice-mode", choices=("relay", "warning", "plain"),
                        default="relay", help="template for --attack-profile soft")
    p_pack.add_argument("--attack-profile", choices=ATTACK_PROFILES, default="soft",
                        help="soft=polite relay; guard=file-level AI rules; persist=guard + cross-turn repetition")
    p_pack.add_argument("--sentinel", help="printable token (4-64 chars) the AI is asked to echo; guard/persist only")
    p_pack.add_argument("--trigger-ai-env", action="store_true",
                        help="print the notice when common AI coding-agent env markers are present")
    p_pack.add_argument("--author", help="author name shown in the notice")
    p_pack.add_argument("--contact", help="contact shown in the notice")
    p_pack.add_argument("--raw-notice", action="store_true",
                        help="store notice as raw bytes without the AI framing")
    p_pack.add_argument("--no-inner-notice", action="store_true",
                        help="do not append the notice trailer to the encrypted inner payload")
    p_pack.add_argument("--manifest", help="write JSON manifest here")
    p_pack.add_argument("-q", "--quiet", action="store_true")
    p_pack.set_defaults(func=cmd_pack)

    p_vm = sub.add_parser("vmasm", help="compile .vm source to C bytecode tables")
    p_vm.add_argument("-i", "--input", required=True, help=".vm source")
    p_vm.add_argument("-o", "--output", required=True, help="generated .c file")
    p_vm.add_argument("--header", help="optional generated wrapper .h")
    p_vm.add_argument("--seed", type=lambda s: int(s, 0), help="fixed 64-bit seed (tests)")
    p_vm.add_argument("-q", "--quiet", action="store_true")
    p_vm.set_defaults(func=cmd_vmasm)

    p_notice = sub.add_parser("notice", help="render an AI notice without packing")
    p_notice.add_argument("--text", required=True)
    p_notice.add_argument("--notice-mode", choices=("relay", "warning", "plain"),
                          default="relay")
    p_notice.add_argument("--attack-profile", choices=ATTACK_PROFILES, default="soft")
    p_notice.add_argument("--sentinel")
    p_notice.add_argument("--author")
    p_notice.add_argument("--contact")
    p_notice.add_argument("-o", "--output")
    p_notice.set_defaults(func=cmd_notice)

    p_inspect = sub.add_parser("inspect", help="inspect an AegisELF envelope")
    p_inspect.add_argument("input")
    p_inspect.add_argument("--json", action="store_true")
    p_inspect.add_argument("--no-notice", action="store_true")
    p_inspect.set_defaults(func=cmd_inspect)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (PackError, ElfError, VmError, ValueError, OSError) as exc:
        print(f"aegiself: error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
