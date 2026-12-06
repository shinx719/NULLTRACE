"""Точка входа web-executor (T-027): сервер протокола v2 со шлюзом области `AreaGate`.

Манифест стенда загружается один раз при старте (файл только для чтения) — `stand.TrustedStand`;
`admit` и `submit` проходят независимую сверку по нему и билет области (`area-check.sh arm`,
каталог подтверждений — только чтение). HTTP Runner ещё не подключён: движок сообщает
`available: false`, и `submit`, прошедший сверку и проверку билета, получает `ENGINE_UNAVAILABLE`
(билет не расходуется, сетевого исполнения нет). Доступность `ping` — не разрешение исполнения.

Конфигурация (переменные окружения, задаются Compose; запрос изменить их не может):
- `WEB_EXECUTOR_SOCKET` — путь сокета (по умолчанию `/run/nulltrace-web/executor.sock`);
- `WEB_EXECUTOR_STAND_ID` — идентификатор стенда области (обязателен, совпадает с манифестом);
- `WEB_EXECUTOR_AREA` — имя области (обязательно; билеты `<область>.ticket.json`);
- `WEB_EXECUTOR_MANIFEST` — доверенный манифест (по умолчанию `/etc/nulltrace-web/manifest.json`);
- `WEB_EXECUTOR_ATTEST_DIR` — каталог подтверждений (по умолчанию `/run/nulltrace-attest`).
"""

from __future__ import annotations

import logging
import os
import signal
import socket
import sys
import threading
import uuid
from pathlib import Path
from types import FrameType

from nulltrace_webcore.manifest import ManifestError
from nulltrace_webcore.protocol import ID_RE, Job, ResultError, State

from nulltrace_webexec.engine import EngineConfig, RunReport, Ticket, WebEngine
from nulltrace_webexec.gate import AreaGate, TicketVerifier, netns_isolated
from nulltrace_webexec.instance_lock import InstanceLock, InstanceLockError
from nulltrace_webexec.lifecycle import finish_shutdown
from nulltrace_webexec.server import WebSocketServer
from nulltrace_webexec.stand import TrustedStand

DEFAULT_SOCKET = "/run/nulltrace-web/executor.sock"
DEFAULT_MANIFEST = "/etc/nulltrace-web/manifest.json"
DEFAULT_ATTEST_DIR = "/run/nulltrace-attest"
ENGINE_VERSION = "web-executor-0.2.0"
POLICY_VERSIONS = ("web-policy/1",)
STOP_GRACE_S = 10

log = logging.getLogger("nulltrace_webexec")


def refuse_run(_job: Job, _ticket: Ticket, _stop: threading.Event, _progress: object) -> RunReport:
    """HTTP Runner не подключён: недостижимо (движок не готов); отказ без сетевых операций."""
    return RunReport(State.FAILED, ResultError.INTERNAL, 0, 0)


def own_address() -> str | None:
    """Свой IPv4 в сети области — один раз при старте (из /etc/hosts контейнера, без сети).
    Не определён — None: билеты не принимаются (адрес в билете не совпадёт)."""
    try:
        return socket.gethostbyname(socket.gethostname())
    except OSError:
        return None


def main() -> int:
    logging.basicConfig(
        level=logging.INFO,
        stream=sys.stderr,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    socket_path = Path(os.environ.get("WEB_EXECUTOR_SOCKET", DEFAULT_SOCKET))
    stand_id = os.environ.get("WEB_EXECUTOR_STAND_ID", "")
    area = os.environ.get("WEB_EXECUTOR_AREA", "")
    if ID_RE.fullmatch(stand_id) is None or ID_RE.fullmatch(area) is None:
        log.error("WEB_EXECUTOR_STAND_ID or WEB_EXECUTOR_AREA is not set or invalid")
        return 2
    try:
        stand = TrustedStand.load(
            Path(os.environ.get("WEB_EXECUTOR_MANIFEST", DEFAULT_MANIFEST)), POLICY_VERSIONS
        )
    except (ManifestError, OSError) as exc:
        log.error("trusted manifest not loaded: %s", type(exc).__name__)
        return 2
    if stand.stand_id != stand_id:
        log.error("trusted manifest is for another stand")
        return 2

    lock = InstanceLock(socket_path.parent)
    try:
        lock.acquire()  # до подготовки сокета (C2)
    except InstanceLockError:
        log.error("another web-executor instance holds the lock; exiting")
        return 1

    # HTTP Runner не подключён: движок не готов (submit → ENGINE_UNAVAILABLE после сверки и билета).
    config = EngineConfig(
        stand_id, POLICY_VERSIONS, ENGINE_VERSION, STOP_GRACE_S, available=lambda: False
    )
    instance = uuid.uuid4()  # новый при каждом запуске (C1); билеты привязаны к нему
    own = own_address()
    verifier = TicketVerifier(
        Path(os.environ.get("WEB_EXECUTOR_ATTEST_DIR", DEFAULT_ATTEST_DIR)),
        area=area,
        stand_id=stand_id,
        manifest_digest=stand.manifest_digest,
        instance=instance,
        own_address=lambda: own,
        netns_ok=netns_isolated,
    )
    engine = WebEngine(config, AreaGate(verifier, stand), refuse_run, instance=instance)
    server = WebSocketServer(socket_path, engine, lock)
    log.info("web-executor started (area gate, runner not connected), instance %s", engine.instance)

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
