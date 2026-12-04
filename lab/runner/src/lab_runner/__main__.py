"""Точка входа lab-runner.

Конфигурация (переменные окружения, задаются Compose; задание их изменить не может):
- `LAB_SOCKET_PATH` — путь сокета (по умолчанию `/run/nulltrace-lab/runner.sock`);
- `LAB_TARGET_URL` — адрес учебного приложения во внутренней сети lab (по умолчанию
  `http://training-app:8080`);
- `LAB_CREDENTIALS_FILE` — файл секрета с учебными учётными данными (только для GRAY_BOX);
- `LAB_STEP_DELAY_S` — пауза между шагами сценария, 0–2 с (по умолчанию 0);
- `LAB_ZAP_URL` — адрес ZAP во внутренней сети lab (API и прокси, T-015, D-019), обязателен;
- `LAB_ZAP_KEY_FILE` — файл секрета с ключом API ZAP (по умолчанию `/run/secrets/zap_api_key`).
"""

from __future__ import annotations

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
from lab_runner.lifecycle import finish_shutdown
from lab_runner.scenarios import make_http
from lab_runner.server import LabSocketServer
from lab_runner.zap import HttpZapTransport, ZapAnalyzer, load_key

DEFAULT_SOCKET = "/run/nulltrace-lab/runner.sock"
DEFAULT_TARGET = "http://training-app:8080"
DEFAULT_CREDENTIALS = "/run/secrets/lab_credentials"
DEFAULT_ZAP_KEY = "/run/secrets/zap_api_key"
STOP_GRACE_S = 10.0
MAINTENANCE_INTERVAL_S = 5.0
MAINTENANCE_JOIN_S = 15.0  # больше тайм-аута одного запроса к API ZAP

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
    zap_url = os.environ.get("LAB_ZAP_URL", "").rstrip("/")
    if not zap_url:
        log.error("LAB_ZAP_URL is not set; the passive analysis engine is required")
        return 2
    try:
        analyzer = ZapAnalyzer(
            HttpZapTransport(
                zap_url, load_key(os.environ.get("LAB_ZAP_KEY_FILE", DEFAULT_ZAP_KEY))
            ),
            proxy_url=zap_url,
            target_base=target,
        )
    except (OSError, ValueError) as exc:
        log.error("analysis engine configuration invalid: %s", type(exc).__name__)
        return 2

    lock = RunnerInstanceLock(socket_path.parent)
    try:
        lock.acquire()  # до подготовки сокета (C2)
    except RunnerLockError:
        log.error("another lab-runner instance holds the lock; exiting")
        return 1

    engine = LabEngine(
        lambda: make_http(target, zap_url),
        lambda: credentials_loader(creds_path),
        step_delay,
        analyzer=analyzer,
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
    # Готовность ZAP и подтверждённая очистка неопределённого состояния (в т. ч. после старта).
    maintenance_stop = threading.Event()
    maintenance = threading.Thread(
        target=engine.run_maintenance,
        args=(MAINTENANCE_INTERVAL_S, maintenance_stop),
        name="zap-maintenance",
        daemon=True,
    )
    maintenance.start()
    engine.maintain_once()
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        # E2: фоновое обслуживание завершается до финальной проверки; незавершённую очистку ZAP
        # доводит `wait_idle` (обращения к сессии ZAP сериализованы `_zap_lock`).
        maintenance_stop.set()
        maintenance.join(MAINTENANCE_JOIN_S)
        if maintenance.is_alive():
            log.warning("zap maintenance thread did not finish in time")
        # D2: блокировка снимается только при подтверждённой остановке; иначе — ОС при выходе.
        # Незавершившийся поток обслуживания ZAP — тоже неподтверждённая остановка (T-020, PR #7).
        stopped = finish_shutdown(
            engine, server, socket_path, lock, STOP_GRACE_S, background=(maintenance,)
        )
    return 0 if stopped else 2


if __name__ == "__main__":
    raise SystemExit(main())
