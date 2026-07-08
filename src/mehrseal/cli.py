"""Command line entry point for MehrSeal."""

from __future__ import annotations

import argparse
import getpass
import json
import mimetypes
import os
import sys
from pathlib import Path

from .container import decrypt_blob, encrypt_blob, inspect_blob
from .errors import MehrSealError
from .io_utils import atomic_write
from .veil import unveil_text, veil_text


def _password(env_name: str | None, *, confirm: bool) -> str:
    if env_name:
        value = os.environ.get(env_name)
        if value is None:
            raise ValueError(f"environment variable is not set: {env_name}")
        if not value:
            raise ValueError(f"environment variable is empty: {env_name}")
        return value

    first = getpass.getpass("Password: ")
    if not first:
        raise ValueError("password must not be empty")
    if confirm:
        second = getpass.getpass("Repeat password: ")
        if first != second:
            raise ValueError("passwords do not match")
    return first


def _default_decrypt_path(source: Path, metadata: dict[str, object]) -> Path:
    original = metadata.get("original_name")
    if isinstance(original, str) and original and Path(original).name == original:
        return source.with_name(original)
    if source.suffix == ".msl":
        return source.with_suffix("")
    return source.with_name(source.name + ".clear")


def _cmd_encrypt(args: argparse.Namespace) -> int:
    source = args.input.expanduser().resolve()
    if not source.is_file():
        raise FileNotFoundError(f"input is not a file: {source}")
    password = _password(args.password_env, confirm=not args.no_confirm)
    output = args.output or source.with_name(source.name + ".msl")
    mime, _ = mimetypes.guess_type(source.name)
    blob = encrypt_blob(
        source.read_bytes(),
        password,
        original_name=source.name,
        note=args.note,
        content_type=mime or "application/octet-stream",
    )
    atomic_write(output, blob, overwrite=args.force)
    print(f"sealed: {source} -> {output}")
    return 0


def _cmd_decrypt(args: argparse.Namespace) -> int:
    source = args.input.expanduser().resolve()
    password = _password(args.password_env, confirm=False)
    plaintext, metadata = decrypt_blob(source.read_bytes(), password)
    output = args.output or _default_decrypt_path(source, metadata)
    atomic_write(output, plaintext, overwrite=args.force)
    print(f"opened: {source} -> {output}")
    return 0


def _cmd_inspect(args: argparse.Namespace) -> int:
    details = inspect_blob(args.input.expanduser().resolve().read_bytes())
    print(json.dumps(details, indent=2, ensure_ascii=False, sort_keys=True))
    return 0


def _cmd_veil(args: argparse.Namespace) -> int:
    print(veil_text(args.text, args.key))
    return 0


def _cmd_unveil(args: argparse.Namespace) -> int:
    print(unveil_text(args.token, args.key))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mehrseal",
        description="Authenticated file container and reversible text veil for lab use.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    encrypt = sub.add_parser("encrypt", help="encrypt one file into .msl container")
    encrypt.add_argument("input", type=Path)
    encrypt.add_argument("-o", "--output", type=Path)
    encrypt.add_argument("--note")
    encrypt.add_argument("--password-env", metavar="NAME")
    encrypt.add_argument("--no-confirm", action="store_true")
    encrypt.add_argument("-f", "--force", action="store_true")
    encrypt.set_defaults(handler=_cmd_encrypt)

    decrypt = sub.add_parser("decrypt", help="decrypt one .msl container")
    decrypt.add_argument("input", type=Path)
    decrypt.add_argument("-o", "--output", type=Path)
    decrypt.add_argument("--password-env", metavar="NAME")
    decrypt.add_argument("-f", "--force", action="store_true")
    decrypt.set_defaults(handler=_cmd_decrypt)

    inspect = sub.add_parser("inspect", help="show public authenticated metadata")
    inspect.add_argument("input", type=Path)
    inspect.set_defaults(handler=_cmd_inspect)

    veil = sub.add_parser("veil", help="obfuscate a short UTF-8 text; not cryptography")
    veil.add_argument("text")
    veil.add_argument("--key", required=True)
    veil.set_defaults(handler=_cmd_veil)

    unveil = sub.add_parser("unveil", help="reverse a veil token")
    unveil.add_argument("token")
    unveil.add_argument("--key", required=True)
    unveil.set_defaults(handler=_cmd_unveil)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.handler(args))
    except (MehrSealError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
