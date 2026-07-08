"""Cryptographic primitives used by MehrSeal.

Only small wrapper is kept here. It makes audit easier because container parsing does not
mix with primitive selection.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .errors import AuthenticationError

KEY_SIZE = 32
SALT_SIZE = 16
NONCE_SIZE = 12
TAG_SIZE = 16


@dataclass(frozen=True, slots=True)
class ScryptProfile:
    """Parameters for password to AES key derivation.

    Memory is not small by accident. For lab machines it is acceptable and makes cheap
    password guessing more expensive. If profile changes one day, container version must
    also know how previous profile was working.
    """

    n: int = 1 << 15
    r: int = 8
    p: int = 1
    max_memory: int = 128 * 1024 * 1024


DEFAULT_SCRYPT = ScryptProfile()


def derive_key(password: str, salt: bytes, profile: ScryptProfile = DEFAULT_SCRYPT) -> bytes:
    """Derive one AES-256 key from operator password and random salt."""
    if not password:
        raise ValueError("password must not be empty")
    if len(salt) < 16:
        raise ValueError("salt is too short")

    # Encoding is explicit because same visible password must become same bytes everywhere.
    material = password.encode("utf-8", errors="strict")
    return hashlib.scrypt(
        material,
        salt=salt,
        n=profile.n,
        r=profile.r,
        p=profile.p,
        maxmem=profile.max_memory,
        dklen=KEY_SIZE,
    )


def encrypt_aead(plaintext: bytes, password: str, salt: bytes, nonce: bytes, aad: bytes) -> bytes:
    """Encrypt and authenticate bytes by AES-256-GCM."""
    if len(nonce) != NONCE_SIZE:
        raise ValueError(f"nonce must have {NONCE_SIZE} bytes")
    key = derive_key(password, salt)
    return AESGCM(key).encrypt(nonce, plaintext, aad)


def decrypt_aead(ciphertext: bytes, password: str, salt: bytes, nonce: bytes, aad: bytes) -> bytes:
    """Decrypt bytes and convert low-level tag error to project error."""
    key = derive_key(password, salt)
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise AuthenticationError(
            "authentication failed: wrong password or modified container"
        ) from exc
