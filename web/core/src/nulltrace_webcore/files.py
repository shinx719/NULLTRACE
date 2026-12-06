"""Ограниченное чтение обычного файла (манифест, билет, подтверждение области).

Открытие без следования по ссылке (`O_NOFOLLOW`) и без блокировки (`O_NONBLOCK`: FIFO без писателя
открывается сразу и отклоняется по типу, а не блокирует вызывающего — в исполнителе это блокировка
движка); тип проверяется по открытому дескриптору (`fstat`, не по пути); читается не больше
`limit + 1` байт. Только стандартная библиотека.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path


class FileReadError(ValueError):
    """Файл не обычный или больше лимита (ошибки открытия и чтения — `OSError`)."""


class NotRegularFileError(FileReadError):
    """Ссылка, FIFO, устройство, сокет или каталог."""


class FileTooLargeError(FileReadError):
    """Файл больше лимита."""


def read_regular(path: str | Path, limit: int) -> bytes:
    """Содержимое обычного файла не больше `limit` байт.

    Ссылка, FIFO, устройство, сокет, каталог — `NotRegularFileError`; больше лимита —
    `FileTooLargeError`; ошибка открытия или чтения — `OSError`.
    """
    # Подмену на ссылку после этой проверки в Linux отсекает O_NOFOLLOW (ошибка открытия).
    if Path(path).is_symlink():
        raise NotRegularFileError("не обычный файл")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags | getattr(os, "O_BINARY", 0))
    with os.fdopen(fd, "rb") as fh:
        if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
            raise NotRegularFileError("не обычный файл")
        data = fh.read(limit + 1)
    if len(data) > limit:
        raise FileTooLargeError(f"файл больше {limit} байт")
    return data
