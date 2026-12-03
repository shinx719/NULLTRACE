"""Межпроцессная блокировка управляющего процесса (ревью PR #5, A1).

MVP: **один управляющий процесс backend и один worker** на одну рабочую БД. Блокировка берётся
до восстановления (recovery) и удерживается всё время жизни приложения.

Механизм — блокировка ОС на файле `<путь к БД>.controller.lock`:
- Linux/macOS — `fcntl.flock(LOCK_EX | LOCK_NB)`;
- Windows — `msvcrt.locking(LK_NBLCK)` на первом байте файла.

ОС снимает такую блокировку автоматически при завершении процесса, в том числе аварийном.
Файл блокировки никогда не удаляется: удаление открытого файла могло бы позволить второму процессу
создать новый файл и «обойти» активную блокировку. Чужая активная блокировка не снимается
и не трогается.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

from nulltrace.db.location import resolve_sqlite_database

if sys.platform == "win32":
    import msvcrt
else:
    import fcntl

LOCK_SUFFIX = ".controller.lock"


class ControllerLockError(RuntimeError):
    """Блокировку держит другой процесс (или её не удалось получить)."""


def lock_path_for_database(database_url: str) -> Path:
    """Путь к файлу блокировки рядом с каноническим путём файла SQLite.

    Неподдерживаемый URL → `UnsupportedDatabaseUrlError` (блокировка не обходится).
    """
    database = resolve_sqlite_database(database_url)
    return database.with_name(database.name + LOCK_SUFFIX)


class ControllerLock:
    def __init__(self, path: Path) -> None:
        self.path = path
        self._fd: int | None = None

    @property
    def held(self) -> bool:
        return self._fd is not None

    def acquire(self) -> None:
        if self._fd is not None:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            if sys.platform == "win32":
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            else:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(fd)
            raise ControllerLockError(
                "другой управляющий процесс NULLTRACE уже работает с этой БД"  # noqa: RUF001 - русский текст (кириллица намеренно)
            ) from None
        # Диагностика: PID владельца (без секретов). Пишем только после получения блокировки.
        # Байт 0 на Windows заблокирован этим же дескриптором; PID пишется со смещения 1.
        try:
            os.ftruncate(fd, 1)
            os.lseek(fd, 1, os.SEEK_SET)
            os.write(fd, f"{os.getpid()}\n".encode())
        except OSError:
            pass
        self._fd = fd

    def release(self) -> None:
        fd = self._fd
        if fd is None:
            return
        try:
            if sys.platform == "win32":
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)
            self._fd = None
