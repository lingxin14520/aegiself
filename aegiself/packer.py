"""Outer ANP-style packer: encrypt an ELF and wrap it with a loader stub."""
from __future__ import annotations

import base64
import hashlib
import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .chacha import chacha20_xor
from .elf import ET_DYN, ET_EXEC, ElfFile
from .format import (B64_BEGIN, B64_END, B64_HINT, FOOTER_SIZE,
                     NOTICE_B64_CAPACITY, NOTICE_CAPACITY, SECRET_SIZE,
                     build_footer, payload_tag, wrap_key)
from .injection import ATTACK_PROFILES, render_attack_notice, validate_sentinel
from .notice import render_notice

FLAG_AI_ENV_TRIGGER = 0x1

SECTION_NOTICE = ".aegis_notice"
SECTION_NOTICE_B64 = ".aegis_notice_b64"
SECTION_SECRET = ".aegis_secret"
INNER_NOTICE_BEGIN = "===== AEGISELF INNER PAYLOAD AI NOTICE BEGIN ====="
INNER_NOTICE_END = "===== AEGISELF INNER PAYLOAD AI NOTICE END ====="


def build_inner_notice(notice_text: str) -> bytes:
    """Trailer appended to the *plaintext* payload before encryption.

    ELF loaders ignore bytes after the referenced segments/section table, so
    the protected program keeps running.  After an unpack or memory dump the
    notice sits in plaintext at the end of the inner ELF and is visible to
    strings/AI analysis of the dumped payload as well.
    """
    return ("\n\n" + INNER_NOTICE_BEGIN + "\n" + notice_text.rstrip("\n") +
            "\n" + INNER_NOTICE_END + "\n").encode("utf-8")


class PackError(ValueError):
    pass


@dataclass
class PackResult:
    manifest: dict[str, Any]
    # Kept out of the manifest/CLI output; exposed for tests and tooling.
    secrets: dict[str, bytes] = field(repr=False)
    inner_notice: bytes = field(default=b"", repr=False)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _validate_stub(stub: ElfFile) -> None:
    if stub.e_type not in (ET_EXEC, ET_DYN):
        raise PackError("stub must be an executable ELF")
    if stub.has_interp():
        raise PackError("stub must be statically linked (PT_INTERP found)")
    if stub.arch not in ("x86_64", "aarch64"):
        raise PackError(f"stub architecture {stub.arch} is not supported")
    notice = stub.require_section(SECTION_NOTICE)
    notice_b64 = stub.require_section(SECTION_NOTICE_B64)
    secret = stub.require_section(SECTION_SECRET)
    if notice.size != NOTICE_CAPACITY:
        raise PackError(
            f"stub section {SECTION_NOTICE} must be {NOTICE_CAPACITY} bytes, got {notice.size}")
    if notice_b64.size != NOTICE_B64_CAPACITY:
        raise PackError(
            f"stub section {SECTION_NOTICE_B64} must be {NOTICE_B64_CAPACITY} bytes, got {notice_b64.size}")
    if secret.size != SECRET_SIZE:
        raise PackError(
            f"stub section {SECTION_SECRET} must be {SECRET_SIZE} bytes, got {secret.size}")


def build_notice_b64(notice_raw: bytes) -> bytes:
    blob = ((B64_BEGIN + "\n").encode("ascii") + (B64_HINT + "\n").encode("ascii") +
            base64.b64encode(notice_raw) + b"\n" + (B64_END + "\n").encode("ascii"))
    if len(blob) >= NOTICE_B64_CAPACITY:
        raise PackError(
            f"base64 notice copy is {len(blob)} bytes; capacity is {NOTICE_B64_CAPACITY - 1}")
    return blob


def pack(input_path: str | Path, stub_path: str | Path, output_path: str | Path,
         notice: str, *, notice_mode: str = "relay", author: str | None = None,
         contact: str | None = None, notice_override: bool = False,
         inner_notice: bool = True, attack_profile: str = "soft",
         sentinel: str | None = None,
         trigger_ai_env: bool = False) -> PackResult:
    """Wrap ``input_path`` with the loader stub ``stub_path``.

    ``notice_override`` treats ``notice`` as raw text and skips rendering.
    ``inner_notice`` appends the same notice as a plaintext trailer to the
    payload before encryption, so a dumped/decrypted inner ELF carries it too.
    ``attack_profile`` selects soft (polite relay), guard (file-level rules) or
    persist (guard plus cross-turn repetition).  ``trigger_ai_env`` sets the
    footer flag that makes the stub print the notice when common AI coding
    agent environment markers are present.
    """
    if attack_profile not in ATTACK_PROFILES:
        raise PackError(f"unknown attack profile {attack_profile!r}")
    if attack_profile == "soft" and sentinel:
        raise PackError("--sentinel requires --attack-profile guard or persist")
    sentinel = validate_sentinel(sentinel)
    input_path = Path(input_path)
    stub_path = Path(stub_path)
    output_path = Path(output_path)

    payload = input_path.read_bytes()
    stub = ElfFile.from_path(stub_path)
    original = ElfFile(payload, str(input_path))
    if original.e_type not in (ET_EXEC, ET_DYN):
        raise PackError("input must be an ET_EXEC or ET_DYN ELF")
    if original.arch != stub.arch:
        raise PackError(f"architecture mismatch: payload {original.arch}, stub {stub.arch}")
    _validate_stub(stub)

    if notice_override:
        raw_notice = notice.encode("utf-8")
        if not raw_notice or b"\x00" in raw_notice:
            raise PackError("raw notice is empty or contains NUL")
        if len(raw_notice) >= NOTICE_CAPACITY:
            raise PackError(f"notice exceeds {NOTICE_CAPACITY - 1} bytes")
        notice_text = notice
    elif attack_profile == "soft":
        notice_text = render_notice(notice, author=author, contact=contact, mode=notice_mode)
        raw_notice = notice_text.encode("utf-8")
    else:
        notice_text = render_attack_notice(notice, profile=attack_profile, author=author,
                                           contact=contact, sentinel=sentinel)
        raw_notice = notice_text.encode("utf-8")
    notice_blob = raw_notice + b"\x00" * (NOTICE_CAPACITY - len(raw_notice))
    notice_b64 = build_notice_b64(raw_notice)
    notice_b64_blob = notice_b64 + b"\x00" * (NOTICE_B64_CAPACITY - len(notice_b64))

    stub_bytes = bytearray(stub.data)
    stub.patch_section(stub_bytes, SECTION_NOTICE, notice_blob)
    stub.patch_section(stub_bytes, SECTION_NOTICE_B64, notice_b64_blob)
    stub_secret = secrets.token_bytes(SECRET_SIZE)
    stub.patch_section(stub_bytes, SECTION_SECRET, stub_secret)

    inner = build_inner_notice(notice_text) if inner_notice else b""
    inner_payload = payload + inner
    payload_offset = len(stub_bytes)
    payload_size = len(inner_payload)
    if not payload:
        raise PackError("refusing to pack an empty payload")
    if payload_offset + payload_size + FOOTER_SIZE >= (1 << 58):
        raise PackError("payload is too large for this envelope layout")

    payload_key = secrets.token_bytes(32)
    nonce = secrets.token_bytes(12)
    ciphertext = chacha20_xor(payload_key, nonce, inner_payload)
    tag = payload_tag(payload_key, nonce, ciphertext)
    wrapped = wrap_key(payload_key, stub_secret, nonce, payload_offset, payload_size)
    flags = FLAG_AI_ENV_TRIGGER if trigger_ai_env else 0
    footer = build_footer(payload_offset, payload_size, nonce, tag, wrapped, flags=flags)
    envelope = bytes(stub_bytes) + ciphertext + footer

    output_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = output_path.with_name(output_path.name + ".tmp")
    tmp_path.write_bytes(envelope)
    os.chmod(tmp_path, 0o755)
    os.replace(tmp_path, output_path)

    manifest: dict[str, Any] = {
        "format": "AegisELF v1",
        "architecture": stub.arch,
        "payload_name": input_path.name,
        "input_bytes": len(payload),
        "input_sha256": _sha256(payload),
        "inner_notice_bytes": len(inner),
        "payload_bytes": payload_size,
        "payload_sha256": _sha256(inner_payload),
        "stub_bytes": len(stub_bytes),
        "envelope_bytes": len(envelope),
        "envelope_sha256": _sha256(envelope),
        "payload_offset": payload_offset,
        "nonce": nonce.hex(),
        "tag": tag.hex(),
        "notice_sha256": _sha256(raw_notice),
        "notice_bytes": len(raw_notice),
        "notice_base64_bytes": len(notice_b64),
        "notice_mode": "raw" if notice_override else notice_mode,
        "attack_profile": "raw" if notice_override else attack_profile,
        "sentinel": sentinel if attack_profile != "soft" else None,
        "footer_flags": flags,
        "ai_env_trigger": bool(flags & FLAG_AI_ENV_TRIGGER),
        "inner_notice_enabled": inner_notice,
        "notice_preview": notice_text[:400],
    }
    return PackResult(manifest=manifest, secrets={
        "payload_key": payload_key,
        "stub_secret": stub_secret,
        "nonce": nonce,
    }, inner_notice=inner)
