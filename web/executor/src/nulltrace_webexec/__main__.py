"""Точка входа web-executor (T-027, review #5 п. 2): сервер протокола v2 с **закрытым шлюзом**.

Пока билеты области (`arm`) и HTTP Runner не подключены, шлюз `ClosedGate` отклоняет `admit` и
`submit` (`AREA_UNCONFIRMED`): контейнер участвует в области, отвечает на `ping`/`status`/`stop`/
`result`, но ничего не исполняет. Доступность `ping` — не разрешение исполнения.

Конфигурация (переменные окружения, задаются Compose; запрос изменить их не может):
- `WEB_EXECUTOR_SOCKET` — путь сокета (по умолчанию `/run/nulltrace-web/executor.sock`);
- `WEB_EXECUTOR_STAND_ID` — идентификатор стенда области (обязателен).
"""

from __future__ import annotations

import logging
import os
import signal
import sys
import threading
from pathlib import Path
from types import FrameType

from nulltrace_webcore.protocol import ID_RE, Job, ResultError, State

from nulltrace_webexec.engine import ClosedGate, EngineConfig, RunReport, WebEngine
from nulltrace_webexec.instance_lock import InstanceLock, InstanceLockError
from nulltrace_webexec.lifecycle import finish_shutdown
from nulltrace_webexec.server import WebSocketServer

DEFAULT_SOCKET = "/run/nulltrace-web/executor.sock"
ENGINE_VERSION = "web-executor-0.2.0"
POLICY_VERSIONS = ("web-policy/1",)
STOP_GRACE_S = 10

log = logging.getLogger("nulltrace_webexec")


def refuse_run(_job: Job, _stop: threading.Event, _progress: object) -> RunReport:
    """Исполнение не подключено: при закрытом шлюзе недостижимо; отказ без сетевых операций."""
    return RunReport(State.FAILED, ResultError.INTERNAL, 0, 0)


def main() -> int:
    logging.basicConfig(
        level=logging.INFO,
        stream=sys.stderr,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    socket_path = Path(os.environ.get("WEB_EXECUTOR_SOCKET", DEFAULT_SOCKET))
    stand_id = os.environ.get("WEB_EXECUTOR_STAND_ID", "")
    if ID_RE.fullmatch(stand_id) is None:
        log.error("WEB_EXECUTOR_STAND_ID is not set or invalid")
        return 2

    lock = InstanceLock(socket_path.parent)
    try:
        lock.acquire()  # до подготовки сокета (C2)
    except InstanceLockError:
        log.error("another web-executor instance holds the lock; exiting")
        return 1

    config = EngineConfig(stand_id, POLICY_VERSIONS, ENGINE_VERSION, STOP_GRACE_S)
    engine = WebEngine(config, ClosedGate(), refuse_run)
    server = WebSocketServer(socket_path, engine, lock)
    log.info("web-executor started (gate closed), instance %s", engine.instance)

    def graceful_stop() -> None:
        # Прекратить приём заданий и дождаться прогона, продолжая отвечать на status/stop/result.
        engine.begin_shutdown()
        log.info("shutdown: active job confirmed stopped: %s", engine.wait_idle(STOP_GRACE_S))
        server.shutdown()

    def on_signal(_signum: int, _frame: FrameType | None) -> None:
        threading.Thread(target=graceful_stop, daemon=True).start()

    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        stopped = finish_shutdown(engine, server, socket_path, lock, STOP_GRACE_S)
    return 0 if stopped else 2


if __name__ == "__main__":
    raise SystemExit(main())
