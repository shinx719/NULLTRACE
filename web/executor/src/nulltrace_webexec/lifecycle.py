"""Завершение работы web-executor (как lab-runner v1, ревью PR #6 D2; review #5 V2-07).

Блокировка экземпляра снимается явно **только** после подтверждённой остановки активного прогона.
Истечение срока ожидания — не доказательство остановки: тогда блокировка удерживается до выхода
процесса (её снимает ОС), чтобы новый экземпляр не начал задание, пока прежний ещё работает.
Модуль не импортирует `fcntl`, поэтому проверяется и вне Linux.
"""

from __future__ import annotations

import contextlib
import logging
from pathlib import Path
from typing import Protocol

log = logging.getLogger("nulltrace_webexec")


class _Engine(Protocol):
    def begin_shutdown(self) -> None: ...

    def wait_idle(self, timeout_s: float) -> bool: ...


class _Server(Protocol):
    def server_close(self) -> None: ...


class _Lock(Protocol):
    def release(self) -> None: ...


def finish_shutdown(
    engine: _Engine, server: _Server, socket_path: Path, lock: _Lock, grace_s: float
) -> bool:
    """Остановить приём заданий, дождаться активного прогона, закрыть сокет.

    True — остановка подтверждена, блокировка снята; False — прогон не остановился за `grace_s`,
    блокировка удерживается до завершения процесса.
    """
    engine.begin_shutdown()
    stopped = engine.wait_idle(grace_s)
    server.server_close()
    with contextlib.suppress(OSError):
        socket_path.unlink()
    if stopped:
        lock.release()
        log.info("web-executor stopped")
        return True
    log.error("active job not confirmed stopped; instance lock kept until process exit")
    return False
