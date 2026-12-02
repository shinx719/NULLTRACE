"""Межпроцессная блокировка единственного экземпляра lab-runner (ревью PR #6, C2).

Блокировка ОС (`fcntl.flock`, LOCK_EX | LOCK_NB) на файле `runner.lock` в выделенном volume сокета.
Берётся **до** подготовки Unix-сокета и удерживается до безопасного завершения исполнителя;
при аварийном завершении процесса ОС снимает её автоматически. Файл блокировки не удаляется.

Пока блокировка удерживается этим процессом, другой живой экземпляр невозможен, поэтому оставшийся
файл сокета гарантированно принадлежит завершившемуся процессу и может быть заменён. Ошибка
подключения к сокету сама по себе доказательством завершения процесса не считается.
"""

from __future__ import annotations

import fcntl
import os
from pathlib import Path

LOCK_NAME = "runner.lock"


class RunnerLockError(RuntimeError):
    """Блокировку удерживает другой экземпляр lab-runner."""


class RunnerInstanceLock:
    def __init__(self, directory: Path) -> None:
        self.path = directory / LOCK_NAME
        self._fd: int | None = None

    @property
    def held(self) -> bool:
        return self._fd is not None

    def acquire(self) -> None:
        if self._fd is not None:
            return
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o640)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(fd)
            raise RunnerLockError("другой экземпляр lab-runner уже работает") from None
        self._fd = fd

    def release(self) -> None:
        fd, self._fd = self._fd, None
        if fd is None:
            return
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)
