"""Точка входа web-executor (T-027): сервер протокола v2 со шлюзом области `AreaGate`.

Манифест стенда загружается один раз при старте (файл только для чтения) — `stand.TrustedStand`;
`admit` и `submit` проходят независимую сверку по нему и билет области (`area-check.sh arm`,
каталог подтверждений — только чтение). Принятое задание исполняет `runner.HttpRunner` (BLACK_BOX)
строго по снимку допуска: проверенный план и адрес стенда из потреблённого билета. Доступность
`ping` — не разрешение исполнения: каждое задание проходит сверку и билет.

Конфигурация (переменные окружения, задаются Compose; запрос изменить их не может):
- `WEB_EXECUTOR_SOCKET` — путь сокета (по умолчанию `/run/nulltrace-web/executor.sock`);
- `WEB_EXECUTOR_STAND_ID` — идентификатор стенда области (обязателен, совпадает с манифестом);
- `WEB_EXECUTOR_AREA` — имя области (обязательно; билеты `<область>.ticket.json`);
- `WEB_EXECUTOR_MANIFEST` — доверенный манифест (по умолчанию `/etc/nulltrace-web/manifest.json`);
- `WEB_EXECUTOR_ATTEST_DIR` — каталог подтверждений (по умолчанию `/run/nulltrace-attest`);
- `WEB_EXECUTOR_ZAP_HOST` — имя web-zap в сети области (по умолчанию `zap-proxy`; T-028);
- `WEB_EXECUTOR_ZAP_KEY_FILE` — ключ API ZAP области (по умолчанию `/run/secrets/zap_api_key`);
- `WEB_EXECUTOR_GATE_KEY_FILE` — ключ управления gate (по умолчанию `/run/secrets/gate_key`; T-028
  §28.7.3). Адреса gate — только из потреблённого билета `area-ticket/2`.

T-028 §19.1: экземпляр стартует в состоянии «ZAP не доказан» (`ping.available: false`); снятие —
только по `area-zap-clear/1` этого экземпляра (`zapstate.ZapClearance`, фоновый опрос). Шаг 3 §15:
шаги исполняются через web-zap по адресу из билета; недоказанное прекращение обмена или очистки —
`retire` и задание `STOPPING` до пересоздания области (Q16).
"""

from __future__ import annotations

import logging
import os
import signal
import sys
import threading
import uuid
from pathlib import Path
from types import FrameType

from nulltrace_webcore.manifest import ManifestError
from nulltrace_webcore.protocol import ID_RE

from nulltrace_webexec import egress, zap
from nulltrace_webexec.engine import EngineConfig, WebEngine
from nulltrace_webexec.gate import AreaGate, TicketVerifier, netns_isolated, own_ipv4s
from nulltrace_webexec.instance_lock import InstanceLock, InstanceLockError
from nulltrace_webexec.lifecycle import finish_shutdown
from nulltrace_webexec.runner import HttpRunner, resolve_a
from nulltrace_webexec.seal import AreaSeal
from nulltrace_webexec.server import WebSocketServer
from nulltrace_webexec.stand import TrustedStand
from nulltrace_webexec.zapstate import ZapClearance

DEFAULT_SOCKET = "/run/nulltrace-web/executor.sock"
DEFAULT_MANIFEST = "/etc/nulltrace-web/manifest.json"
DEFAULT_ATTEST_DIR = "/run/nulltrace-attest"
DEFAULT_ZAP_HOST = "zap-proxy"
DEFAULT_ZAP_KEY_FILE = "/run/secrets/zap_api_key"
DEFAULT_GATE_KEY_FILE = "/run/secrets/gate_key"
ENGINE_VERSION = "web-executor-0.2.0"
POLICY_VERSIONS = ("web-policy/1",)
# Q17 (T-028 §24.2): срок ожидания подтверждения остановки, не гарантия физической остановки;
# не подтверждено в срок — backend сохраняет неопределённое состояние (D-017).
STOP_GRACE_S = 40  # завершение обмена, закрытие тестовой сессии (15 с, T-030 §4) и очистка

log = logging.getLogger("nulltrace_webexec")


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
    zap_host = os.environ.get("WEB_EXECUTOR_ZAP_HOST", DEFAULT_ZAP_HOST)
    try:
        zap_key = zap.load_key(os.environ.get("WEB_EXECUTOR_ZAP_KEY_FILE", DEFAULT_ZAP_KEY_FILE))
    except (OSError, ValueError) as exc:
        log.error("zap api key not loaded: %s", type(exc).__name__)
        return 2
    try:
        gate_key = egress.load_key(
            os.environ.get("WEB_EXECUTOR_GATE_KEY_FILE", DEFAULT_GATE_KEY_FILE)
        )
    except (OSError, ValueError) as exc:
        log.error("gate key not loaded: %s", type(exc).__name__)
        return 2

    lock = InstanceLock(socket_path.parent)
    try:
        lock.acquire()  # до подготовки сокета (C2)
    except InstanceLockError:
        log.error("another web-executor instance holds the lock; exiting")
        return 1

    instance = uuid.uuid4()  # новый при каждом запуске (C1); билеты привязаны к нему
    attest_dir = Path(os.environ.get("WEB_EXECUTOR_ATTEST_DIR", DEFAULT_ATTEST_DIR))
    clearance = ZapClearance(
        attest_dir,
        area=area,
        stand_id=stand_id,
        instance=instance,
        zap_host=zap_host,
        api_for=lambda address: zap.HttpZapApi(address, zap_key),
        resolve=resolve_a,
    )
    config = EngineConfig(
        stand_id,
        POLICY_VERSIONS,
        ENGINE_VERSION,
        STOP_GRACE_S,
        available=clearance.available,
        quiesced=clearance.quiesced,  # ZAP-09
        retire=clearance.retire,  # Q16
        seal=AreaSeal(  # T-028 §28.7.14: COMPLETED — только с печатью хоста
            attest_dir,
            area=area,
            stand_id=stand_id,
            instance=instance,
            engine_version=ENGINE_VERSION,
        ),
    )
    verifier = TicketVerifier(
        attest_dir,
        area=area,
        stand_id=stand_id,
        manifest_digest=stand.manifest_digest,
        instance=instance,
        own_addresses=own_ipv4s,  # актуальные адреса при каждой проверке (V2-08)
        netns_ok=netns_isolated,
    )
    # T-028 шаг 3: шаги — через web-zap по адресу из билета; не доказано — `retire` (Q16)
    runner = HttpRunner(
        zap_host=zap_host,
        zap_api=lambda address: zap.HttpZapApi(address, zap_key),
        gate_client=lambda address: egress.GateClient(address, gate_key),  # адрес — из билета /2
        retire=clearance.retire,
        engine_version=ENGINE_VERSION,  # заголовок снимка наблюдений = `ping.engine_version`
    )
    engine = WebEngine(config, AreaGate(verifier, stand), runner, instance=instance)
    server = WebSocketServer(socket_path, engine, lock)
    # ZAP-06, ZAP-09: возврат и снятие флага — под блокировкой движка (атомарно с submit и quiesced)
    clearance.when_idle = engine.when_idle
    clearance_stop = threading.Event()
    clearance.start(clearance_stop)  # до подтверждения `ping.available: false` (T-028 §19.1)
    log.info("web-executor started (area gate, http runner), instance %s", engine.instance)

    def graceful_stop() -> None:
        # Прекратить приём заданий и дождаться прогона, продолжая отвечать на status/stop/result.
        clearance_stop.set()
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
