"""`read_regular`: обычный файл, ограниченное чтение, отказ ссылки, FIFO и каталога."""

from __future__ import annotations

import os
import threading
from pathlib import Path

import pytest

from nulltrace_webcore.files import FileTooLargeError, NotRegularFileError, read_regular


def test_regular_file_within_limit(tmp_path: Path) -> None:
    f = tmp_path / "a.json"
    f.write_bytes(b"x" * 10)
    assert read_regular(f, 10) == b"x" * 10


def test_too_large(tmp_path: Path) -> None:
    f = tmp_path / "a.json"
    f.write_bytes(b"x" * 11)
    with pytest.raises(FileTooLargeError):
        read_regular(f, 10)


def test_directory_refused(tmp_path: Path) -> None:
    with pytest.raises((NotRegularFileError, OSError)):
        read_regular(tmp_path, 10)


def test_missing_is_oserror(tmp_path: Path) -> None:
    with pytest.raises(OSError):
        read_regular(tmp_path / "none", 10)


def test_symlink_refused(tmp_path: Path) -> None:
    target = tmp_path / "t.json"
    target.write_bytes(b"{}")
    link = tmp_path / "l.json"
    try:
        link.symlink_to(target)
    except OSError:
        pytest.skip("символические ссылки недоступны")
    with pytest.raises(NotRegularFileError):
        read_regular(link, 10)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="FIFO только в POSIX")
def test_fifo_refused_without_blocking(tmp_path: Path) -> None:
    fifo = tmp_path / "f.json"
    os.mkfifo(fifo)
    outcome: list[BaseException | bytes] = []
    t = threading.Thread(target=lambda: _capture(outcome, fifo), daemon=True)
    t.start()
    t.join(timeout=5)
    assert not t.is_alive(), "чтение FIFO заблокировалось"
    assert len(outcome) == 1 and isinstance(outcome[0], NotRegularFileError)


def _capture(outcome: list[BaseException | bytes], path: Path) -> None:
    try:
        outcome.append(read_regular(path, 10))
    except BaseException as exc:  # результат проверяется в тесте
        outcome.append(exc)
