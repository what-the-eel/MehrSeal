"""Reversible text veil for demonstrations.

This module is intentionally not cryptography. It combines compression, a keyed byte mask
and Base85 only to make a text not immediately readable. Serious secret must use container
module instead.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import zlib

from .errors import VeilError

VEIL_MAGIC = b"MV1"
NONCE_SIZE = 8
CHECK_SIZE = 12
MAX_TEXT_BYTES = 1024 * 1024


def _mask_stream(key: bytes, nonce: bytes, size: int) -> bytes:
    """Build deterministic mask blocks by BLAKE2s counter mode.

    This construction is for obfuscation only. We do not call it encryption, because it is
    not reviewed protocol and its parameters are selected for compact demo.
    """
    output = bytearray()
    counter = 0
    while len(output) < size:
        block = hashlib.blake2s(
            nonce + counter.to_bytes(8, "big"),
            key=key,
            digest_size=32,
            person=b"mehrveil",
        ).digest()
        output.extend(block)
        counter += 1
    return bytes(output[:size])


def _key_bytes(key: str) -> bytes:
    if not key:
        raise ValueError("veil key must not be empty")
    return hashlib.sha256(key.encode("utf-8")).digest()


def veil_text(text: str, key: str) -> str:
    """Return ASCII token for UTF-8 text. This is camouflage, not secure storage."""
    raw = text.encode("utf-8")
    if len(raw) > MAX_TEXT_BYTES:
        raise ValueError("text is above veil size limit")

    nonce = os.urandom(NONCE_SIZE)
    packed = zlib.compress(raw, level=9)
    key_raw = _key_bytes(key)
    mask = _mask_stream(key_raw, nonce, len(packed))
    covered = bytes(left ^ right for left, right in zip(packed, mask, strict=True))
    check = hmac.digest(key_raw, VEIL_MAGIC + nonce + covered, "sha256")[:CHECK_SIZE]
    token = VEIL_MAGIC + nonce + check + covered
    return base64.b85encode(token).decode("ascii")


def unveil_text(token: str, key: str) -> str:
    """Reverse a veil token and verify accidental or intentional modification."""
    try:
        raw = base64.b85decode(token.encode("ascii"))
    except (ValueError, UnicodeEncodeError) as exc:
        raise VeilError("token is not valid Base85") from exc

    minimum = len(VEIL_MAGIC) + NONCE_SIZE + CHECK_SIZE
    if len(raw) < minimum or not raw.startswith(VEIL_MAGIC):
        raise VeilError("token marker is invalid")

    cursor = len(VEIL_MAGIC)
    nonce = raw[cursor : cursor + NONCE_SIZE]
    cursor += NONCE_SIZE
    expected_check = raw[cursor : cursor + CHECK_SIZE]
    cursor += CHECK_SIZE
    covered = raw[cursor:]

    key_raw = _key_bytes(key)
    actual_check = hmac.digest(key_raw, VEIL_MAGIC + nonce + covered, "sha256")[:CHECK_SIZE]
    if not hmac.compare_digest(expected_check, actual_check):
        raise VeilError("veil checksum failed: wrong key or changed token")

    mask = _mask_stream(key_raw, nonce, len(covered))
    packed = bytes(left ^ right for left, right in zip(covered, mask, strict=True))
    try:
        clear = zlib.decompress(packed)
        if len(clear) > MAX_TEXT_BYTES:
            raise VeilError("unveiled text is above size limit")
        return clear.decode("utf-8")
    except (zlib.error, UnicodeDecodeError) as exc:
        raise VeilError("token content cannot be decoded") from exc
