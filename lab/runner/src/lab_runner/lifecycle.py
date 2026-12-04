"""Завершение работы lab-runner (ревью PR #6, D2).

Межпроцессная блокировка снимается явно **только** после подтверждённой остановки активного
прогона. Если прогон не остановился за `grace_s`, блокировка удерживается до выхода процесса
(её снимает ОС): иначе новый экземпляр мог бы начать задание, пока прежний ещё обращается
к учебному приложению.

То же для фоновых потоков (ревью PR #7, T-020): если поток обслуживания ZAP не завершился, он может
ещё обращаться к сессии движка, поэтому остановка не считается подтверждённой очисткой — блокировка
удерживается до фактического завершения процесса, второй экземпляр не получает сокет и движок.
Модуль не импортирует `fcntl`, поэтому проверяется и вне Linux.
"""

from __future__ import annotations

import contextlib
import logging
from collections.abc import Sequence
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


class _Thread(Protocol):
    @property
    def name(self) -> str: ...

    def is_alive(self) -> bool: ...


def finish_shutdown(
    engine: _Engine,
    server: _Server,
    socket_path: Path,
    lock: _Lock,
    grace_s: float,
    background: Sequence[_Thread] = (),
) -> bool:
    """Остановить приём заданий, дождаться активного прогона, закрыть сокет.

    Возвращает True, если остановка подтверждена (блокировка снята), иначе False (блокировка
    удерживается до завершения процесса). Не подтверждена — если активный прогон не остановился
    за `grace_s` или хотя бы один фоновый поток (`background`) ещё работает.
    """
    engine.begin_shutdown()
    stopped = engine.wait_idle(grace_s)
    server.server_close()
    with contextlib.suppress(OSError):
        socket_path.unlink()
    alive = [t.name for t in background if t.is_alive()]
    if stopped and not alive:
        lock.release()
        log.info("lab-runner stopped")
        return True
    if not stopped:
        log.error("active job not confirmed stopped; instance lock kept until process exit")
    if alive:
        log.error(
            "background threads still running (%s); instance lock kept until process exit",
            ", ".join(sorted(alive)),
        )
    return False
