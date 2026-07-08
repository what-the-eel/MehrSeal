"""Versioned binary container for authenticated encrypted data."""

from __future__ import annotations

import json
import os
import struct
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .crypto import NONCE_SIZE, SALT_SIZE, TAG_SIZE, decrypt_aead, encrypt_aead
from .errors import ContainerFormatError

MAGIC = b"MSL1"
VERSION = 1
FLAGS_NONE = 0
HEADER = struct.Struct(">4sBBBBIQ")
MAX_METADATA_SIZE = 64 * 1024
MAX_CIPHERTEXT_SIZE = 8 * 1024 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class PublicMetadata:
    """Metadata is public but authenticated with encrypted content."""

    original_name: str
    created_utc: str
    note: str | None = None
    content_type: str = "application/octet-stream"


@dataclass(frozen=True, slots=True)
class ParsedContainer:
    """Parsed container parts. AAD is retained exactly, not reconstructed later."""

    flags: int
    salt: bytes
    nonce: bytes
    metadata: dict[str, Any]
    ciphertext: bytes
    aad: bytes


def _metadata_bytes(metadata: PublicMetadata) -> bytes:
    raw = json.dumps(
        asdict(metadata),
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    if len(raw) > MAX_METADATA_SIZE:
        raise ValueError("metadata is too large")
    return raw


def _build_aad(
    *,
    flags: int,
    salt: bytes,
    nonce: bytes,
    metadata_raw: bytes,
    ciphertext_size: int,
) -> bytes:
    header = HEADER.pack(
        MAGIC,
        VERSION,
        flags,
        len(salt),
        len(nonce),
        len(metadata_raw),
        ciphertext_size,
    )
    return header + salt + nonce + metadata_raw


def encrypt_blob(
    plaintext: bytes,
    password: str,
    *,
    original_name: str = "data.bin",
    note: str | None = None,
    content_type: str = "application/octet-stream",
) -> bytes:
    """Create complete MehrSeal container from plaintext bytes."""
    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    metadata = PublicMetadata(
        original_name=Path(original_name).name,
        created_utc=datetime.now(UTC).replace(microsecond=0).isoformat(),
        note=note,
        content_type=content_type,
    )
    metadata_raw = _metadata_bytes(metadata)

    # AESGCM returns ciphertext plus fixed 16-byte authentication tag.
    ciphertext_size = len(plaintext) + TAG_SIZE
    aad = _build_aad(
        flags=FLAGS_NONE,
        salt=salt,
        nonce=nonce,
        metadata_raw=metadata_raw,
        ciphertext_size=ciphertext_size,
    )
    ciphertext = encrypt_aead(plaintext, password, salt, nonce, aad)
    if len(ciphertext) != ciphertext_size:
        raise RuntimeError("unexpected AEAD output size")
    return aad + ciphertext


def parse_blob(blob: bytes) -> ParsedContainer:
    """Parse and validate lengths before any expensive password derivation."""
    if len(blob) < HEADER.size:
        raise ContainerFormatError("container is shorter than fixed header")

    magic, version, flags, salt_len, nonce_len, metadata_len, ciphertext_len = HEADER.unpack_from(
        blob, 0
    )
    if magic != MAGIC:
        raise ContainerFormatError("bad magic marker")
    if version != VERSION:
        raise ContainerFormatError(f"unsupported container version: {version}")
    if flags != FLAGS_NONE:
        raise ContainerFormatError(f"unsupported flags: 0x{flags:02x}")
    if salt_len != SALT_SIZE:
        raise ContainerFormatError(f"unexpected salt length: {salt_len}")
    if nonce_len != NONCE_SIZE:
        raise ContainerFormatError(f"unexpected nonce length: {nonce_len}")
    if metadata_len > MAX_METADATA_SIZE:
        raise ContainerFormatError("metadata length is above limit")
    if ciphertext_len > MAX_CIPHERTEXT_SIZE:
        raise ContainerFormatError("ciphertext length is above limit")
    if ciphertext_len < TAG_SIZE:
        raise ContainerFormatError("ciphertext cannot contain authentication tag")

    aad_len = HEADER.size + salt_len + nonce_len + metadata_len
    expected_total = aad_len + ciphertext_len
    if expected_total != len(blob):
        raise ContainerFormatError(
            f"length mismatch: header expects {expected_total} bytes, got {len(blob)}"
        )

    cursor = HEADER.size
    salt = blob[cursor : cursor + salt_len]
    cursor += salt_len
    nonce = blob[cursor : cursor + nonce_len]
    cursor += nonce_len
    metadata_raw = blob[cursor : cursor + metadata_len]
    cursor += metadata_len

    try:
        metadata = json.loads(metadata_raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ContainerFormatError("metadata is not valid UTF-8 JSON") from exc
    if not isinstance(metadata, dict):
        raise ContainerFormatError("metadata root must be JSON object")

    return ParsedContainer(
        flags=flags,
        salt=salt,
        nonce=nonce,
        metadata=metadata,
        ciphertext=blob[cursor:],
        aad=blob[:aad_len],
    )


def decrypt_blob(blob: bytes, password: str) -> tuple[bytes, dict[str, Any]]:
    """Decrypt container and return plaintext together with authenticated metadata."""
    parsed = parse_blob(blob)
    plaintext = decrypt_aead(
        parsed.ciphertext,
        password,
        parsed.salt,
        parsed.nonce,
        parsed.aad,
    )
    return plaintext, parsed.metadata


def inspect_blob(blob: bytes) -> dict[str, Any]:
    """Return public metadata and structural values without asking password."""
    parsed = parse_blob(blob)
    return {
        "format": MAGIC.decode("ascii"),
        "version": VERSION,
        "flags": parsed.flags,
        "ciphertext_bytes": len(parsed.ciphertext),
        "metadata": parsed.metadata,
    }
