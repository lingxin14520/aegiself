"""IETF ChaCha20 (RFC 8439, 96-bit nonce, 32-bit block counter).

Only the keystream primitive is needed: AegisELF uses it together with
HMAC-SHA256 (encrypt-then-MAC).  The same layout is implemented by the
freestanding C stub in runtime/stub.c.
"""
from __future__ import annotations

import struct

MASK32 = 0xFFFFFFFF
CONSTANTS = (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)


def _rotl32(value: int, count: int) -> int:
    return ((value << count) | (value >> (32 - count))) & MASK32


def _quarter_round(state: list[int], a: int, b: int, c: int, d: int) -> None:
    state[a] = (state[a] + state[b]) & MASK32
    state[d] = _rotl32(state[d] ^ state[a], 16)
    state[c] = (state[c] + state[d]) & MASK32
    state[b] = _rotl32(state[b] ^ state[c], 12)
    state[a] = (state[a] + state[b]) & MASK32
    state[d] = _rotl32(state[d] ^ state[a], 8)
    state[c] = (state[c] + state[d]) & MASK32
    state[b] = _rotl32(state[b] ^ state[c], 7)


def chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    if len(key) != 32:
        raise ValueError("ChaCha20 key must be 32 bytes")
    if len(nonce) != 12:
        raise ValueError("ChaCha20 nonce must be 12 bytes")
    if not 0 <= counter <= MASK32:
        raise ValueError("ChaCha20 counter out of range")

    state = list(CONSTANTS)
    state.extend(struct.unpack("<8I", key))
    state.append(counter & MASK32)
    state.extend(struct.unpack("<3I", nonce))
    working = state.copy()

    for _ in range(10):
        _quarter_round(working, 0, 4, 8, 12)
        _quarter_round(working, 1, 5, 9, 13)
        _quarter_round(working, 2, 6, 10, 14)
        _quarter_round(working, 3, 7, 11, 15)
        _quarter_round(working, 0, 5, 10, 15)
        _quarter_round(working, 1, 6, 11, 12)
        _quarter_round(working, 2, 7, 8, 13)
        _quarter_round(working, 3, 4, 9, 14)

    out = [(working[i] + state[i]) & MASK32 for i in range(16)]
    return struct.pack("<16I", *out)


def chacha20_xor(key: bytes, nonce: bytes, data: bytes, counter: int = 1) -> bytes:
    """Encrypt/decrypt ``data``.  Block counter starts at 1 (counter 0 is
    reserved by the AegisELF wire format)."""
    if counter + (len(data) + 63) // 64 > MASK32:
        raise ValueError("message too large for the 32-bit ChaCha20 counter")
    out = bytearray(len(data))
    offset = 0
    block_counter = counter
    while offset < len(data):
        stream = chacha20_block(key, block_counter, nonce)
        chunk = data[offset : offset + 64]
        for i, byte in enumerate(chunk):
            out[offset + i] = byte ^ stream[i]
        offset += len(chunk)
        block_counter = (block_counter + 1) & MASK32
    return bytes(out)
