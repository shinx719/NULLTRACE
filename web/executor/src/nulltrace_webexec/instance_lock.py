"""Межпроцессная блокировка единственного экземпляра web-executor (C2; как lab-runner v1).

`fcntl.flock` (LOCK_EX | LOCK_NB) на файле в каталоге сокета; берётся **до** подготовки сокета и
удерживается до подтверждённой остановки прогона; при аварийном завершении процесса её снимает ОС.
Код v1 (`lab_runner.instance_lock`) не изменяется (протокол v1 заморожен), поэтому здесь — копия
с другим именем файла.
"""

from __future__ import annotations

import fcntl
import os
from pathlib import Path

LOCK_NAME = "executor.lock"  # контракт v2 §1


class InstanceLockError(RuntimeError):
    """Блокировку удерживает другой экземпляр web-executor."""


class InstanceLock:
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
            raise InstanceLockError("другой экземпляр web-executor уже работает") from None
        self._fd = fd

    def release(self) -> None:
        fd, self._fd = self._fd, None
        if fd is None:
            return
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)
