"""Завершение работы lab-runner (ревью PR #6, D2).

Межпроцессная блокировка снимается явно **только** после подтверждённой остановки активного
прогона. Если прогон не остановился за `grace_s`, блокировка удерживается до выхода процесса
(её снимает ОС): иначе новый экземпляр мог бы начать задание, пока прежний ещё обращается
к учебному приложению.
Модуль не импортирует `fcntl`, поэтому проверяется и вне Linux.
"""

from __future__ import annotations

import contextlib
import logging
from pathlib import Path
from typing import Protocol

log = logging.getLogger("lab_runner")


class _Engine(Protocol):
    def begin_shutdown(self) -> None: ...

    def wait_idle(self, timeout: float) -> bool: ...


class _Server(Protocol):
    def server_close(self) -> None: ...


class _Lock(Protocol):
    def release(self) -> None: ...


def finish_shutdown(
    engine: _Engine, server: _Server, socket_path: Path, lock: _Lock, grace_s: float
) -> bool:
    """Остановить приём заданий, дождаться активного прогона, закрыть сокет.

    Возвращает True, если остановка подтверждена (блокировка снята), иначе False (блокировка
    удерживается до завершения процесса).
    """
    engine.begin_shutdown()
    stopped = engine.wait_idle(grace_s)
    server.server_close()
    with contextlib.suppress(OSError):
        socket_path.unlink()
    if stopped:
        lock.release()
        log.info("lab-runner stopped")
    else:
        log.error("active job not confirmed stopped; instance lock kept until process exit")
    return stopped
