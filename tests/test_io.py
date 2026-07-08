from pathlib import Path

import pytest

from mehrseal.io_utils import atomic_write


def test_atomic_write_refuses_existing_file(tmp_path: Path) -> None:
    target = tmp_path / "value.bin"
    target.write_bytes(b"old")

    with pytest.raises(FileExistsError):
        atomic_write(target, b"new")

    assert target.read_bytes() == b"old"


def test_atomic_write_can_replace_when_forced(tmp_path: Path) -> None:
    target = tmp_path / "value.bin"
    target.write_bytes(b"old")
    atomic_write(target, b"new", overwrite=True)
    assert target.read_bytes() == b"new"
