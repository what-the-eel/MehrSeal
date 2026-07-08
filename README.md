# MehrSeal

MehrSeal is a small lab project for authenticated file encryption and reversible text
obfuscation. It is made for learning container format, key derivation and command line
program structure. It does not execute hidden code and it does not try bypass security
products.

The project name comes from **mehr**, a Persian word used for kindness, sun and seal in
different contexts. Here it is only a project name.

## Features

- AES-256-GCM encryption with authentication.
- Password key derivation by `scrypt` with random salt.
- Versioned binary container with JSON metadata.
- Atomic output writing, so half file is not replacing good file.
- `inspect` command which reads metadata without decrypting content.
- A reversible text `veil` for demonstrations. This part is **not cryptography**.
- Unit tests for normal and failure situations.

## Installation

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
```

On Windows PowerShell use:

```powershell
.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
```

## Usage

Encrypt a file. Password is requested without terminal echo:

```bash
mehrseal encrypt report.txt
```

It creates `report.txt.msl`. You can also select output and add a note:

```bash
mehrseal encrypt report.txt -o archive.bin --note "week 3 exercise"
```

Decrypt:

```bash
mehrseal decrypt report.txt.msl
```

Inspect public container metadata:

```bash
mehrseal inspect report.txt.msl
```

Use password from environment for automation in local lab:

```bash
export MEHRSEAL_PASSWORD='correct horse battery staple'
mehrseal encrypt report.txt --password-env MEHRSEAL_PASSWORD
```

Text veil:

```bash
mehrseal veil "internal demo string" --key "lab-key"
mehrseal unveil "<token>" --key "lab-key"
```

The veil command is only making text less readable in casual view. It must not be used
for secrets. The AES-GCM container is the security feature.

## Container layout

All integer values are big endian.

| Field | Size | Meaning |
|---|---:|---|
| Magic | 4 | `MSL1` |
| Version | 1 | Container version |
| Flags | 1 | Reserved feature bits |
| Salt length | 1 | KDF salt size |
| Nonce length | 1 | AES-GCM nonce size |
| Metadata length | 4 | JSON metadata bytes |
| Ciphertext length | 8 | Encrypted bytes including GCM tag |
| Salt | variable | Random KDF salt |
| Nonce | variable | Random AEAD nonce |
| Metadata | variable | UTF-8 JSON, authenticated but public |
| Ciphertext | variable | AES-GCM ciphertext and tag |

The fixed header, salt, nonce and metadata are passed as associated data. Because of this,
changing file name or lengths makes authentication failure during decrypt.

## Security notes

This is exercise-quality application design, not an audited product. Important points:

- Password quality is still responsibility of operator.
- Metadata is authenticated but not encrypted.
- Losing password means losing data.
- Do not invent another cipher inside this project. Custom crypto usually creates problem.
- The `veil` module is intentionally not security and has clear marker in its output.

## Development

```bash
pytest
ruff check .
```
