from __future__ import annotations

import json

import pytest

from mehrseal.container import decrypt_blob, encrypt_blob, inspect_blob, parse_blob
from mehrseal.errors import AuthenticationError, ContainerFormatError, VeilError
from mehrseal.veil import unveil_text, veil_text

PASSWORD = "very correct lab password"


def test_container_roundtrip() -> None:
    clear = b"alpha\x00beta\n" * 50
    blob = encrypt_blob(clear, PASSWORD, original_name="sample.dat", note="unit test")

    recovered, metadata = decrypt_blob(blob, PASSWORD)

    assert recovered == clear
    assert metadata["original_name"] == "sample.dat"
    assert metadata["note"] == "unit test"
    assert inspect_blob(blob)["format"] == "MSL1"


def test_same_input_has_different_container() -> None:
    first = encrypt_blob(b"same", PASSWORD)
    second = encrypt_blob(b"same", PASSWORD)
    assert first != second


def test_wrong_password_is_authentication_error() -> None:
    blob = encrypt_blob(b"secret", PASSWORD)
    with pytest.raises(AuthenticationError):
        decrypt_blob(blob, "wrong password")


def test_modified_metadata_is_detected() -> None:
    blob = bytearray(encrypt_blob(b"secret", PASSWORD, original_name="a.txt"))
    parsed = parse_blob(bytes(blob))
    metadata_start = len(parsed.aad) - len(
        json.dumps(
            parsed.metadata,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
    )
    blob[metadata_start] ^= 1

    with pytest.raises((AuthenticationError, ContainerFormatError)):
        decrypt_blob(bytes(blob), PASSWORD)


def test_truncated_container_is_rejected() -> None:
    blob = encrypt_blob(b"secret", PASSWORD)
    with pytest.raises(ContainerFormatError):
        decrypt_blob(blob[:-1], PASSWORD)


def test_veil_roundtrip() -> None:
    token = veil_text("سلام from lab", "demo-key")
    assert unveil_text(token, "demo-key") == "سلام from lab"


def test_veil_wrong_key() -> None:
    token = veil_text("not important", "demo-key")
    with pytest.raises(VeilError):
        unveil_text(token, "other-key")
