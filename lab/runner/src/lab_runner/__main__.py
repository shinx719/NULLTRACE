"""Точка входа lab-runner.

Конфигурация (переменные окружения, задаются Compose; задание их изменить не может):
- `LAB_SOCKET_PATH` — путь сокета (по умолчанию `/run/nulltrace-lab/runner.sock`);
- `LAB_TARGET_URL` — адрес учебного приложения во внутренней сети lab (по умолчанию
  `http://training-app:8080`);
- `LAB_CREDENTIALS_FILE` — файл секрета с учебными учётными данными (только для GRAY_BOX);
- `LAB_STEP_DELAY_S` — пауза между шагами сценария, 0–2 с (по умолчанию 0).
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import signal
import sys
import threading
from pathlib import Path
from types import FrameType

from lab_runner.engine import LabEngine
from lab_runner.instance_lock import RunnerInstanceLock, RunnerLockError
from lab_runner.scenarios import make_http
from lab_runner.server import LabSocketServer

DEFAULT_SOCKET = "/run/nulltrace-lab/runner.sock"
DEFAULT_TARGET = "http://training-app:8080"
DEFAULT_CREDENTIALS = "/run/secrets/lab_credentials"
STOP_GRACE_S = 10.0

log = logging.getLogger("lab_runner")


def credentials_loader(path: str) -> tuple[str, str] | None:
    try:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    username, password = raw.get("username"), raw.get("password")
    if isinstance(username, str) and isinstance(password, str) and username and password:
        return username, password
    return None


def main() -> int:
    logging.basicConfig(
        level=logging.INFO,
        stream=sys.stderr,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    socket_path = Path(os.environ.get("LAB_SOCKET_PATH", DEFAULT_SOCKET))
    target = os.environ.get("LAB_TARGET_URL", DEFAULT_TARGET).rstrip("/")
    creds_path = os.environ.get("LAB_CREDENTIALS_FILE", DEFAULT_CREDENTIALS)
    step_delay = min(max(float(os.environ.get("LAB_STEP_DELAY_S", "0")), 0.0), 2.0)

    lock = RunnerInstanceLock(socket_path.parent)
    try:
        lock.acquire()  # до подготовки сокета (C2)
    except RunnerLockError:
        log.error("another lab-runner instance holds the lock; exiting")
        return 1

    engine = LabEngine(
        lambda: make_http(target), lambda: credentials_loader(creds_path), step_delay
    )
    server = LabSocketServer(socket_path, engine, lock)
    log.info("lab-runner started, instance %s", engine.instance_id)

    def graceful_stop() -> None:
        # Сначала прекращаем приём заданий и останавливаем активный прогон, продолжая отвечать на
        # status/stop/result, чтобы backend получил подтверждение; затем закрываем сервер.
        engine.begin_shutdown()
        stopped = engine.wait_idle(STOP_GRACE_S)
        log.info("shutdown: active job confirmed stopped: %s", stopped)
        server.shutdown()

    def on_signal(_signum: int, _frame: FrameType | None) -> None:
        threading.Thread(target=graceful_stop, daemon=True).start()

    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        engine.begin_shutdown()
        engine.wait_idle(STOP_GRACE_S)
        server.server_close()
        with contextlib.suppress(OSError):
            socket_path.unlink()
        lock.release()  # после безопасного завершения; при аварии снимает ОС
        log.info("lab-runner stopped")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
