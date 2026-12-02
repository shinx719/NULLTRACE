"""Клиент lab-runner и исполнитель аудита поверх него (T-014, D-017, D-018).

Транспорт — Unix-сокет в общем volume (только backend и lab-runner). Протокол — `lab/runner`:
одно соединение = один JSON-запрос ≤ 4 КиБ и один ответ, тайм-аут операции 5 с.

Правило D-017 (критическое):
- потеря связи, тайм-аут или ошибка транспорта **не** подтверждают остановку задания;
- `execute` возвращает результат только после того, как исполнитель сообщил конечное состояние
  (COMPLETED/FAILED/STOPPED) или новый экземпляр исполнителя подтвердил, что задание ему неизвестно
  (процесс прежнего экземпляра завершён — задание не выполняется);
- до этого `execute` не возвращается, и слот AuditRunner остаётся занятым.

`LabRunnerExecutor` в рабочей конфигурации T-014 **не подключается**: запуск аудита по-прежнему
отвечает 503 EXECUTOR_UNAVAILABLE до появления движка анализа (T-015). Он проверяется отдельными
тестами и интеграционной проверкой лаборатории.
"""

from __future__ import annotations

import json
import logging
import socket
import threading
import time
import uuid
from collections.abc import Callable
from typing import Any, Protocol

from nulltrace.audits.executor import ExecutionJob, ExecutionOutcome, ExecutionResult
from nulltrace.core.errors import ErrorCode

log = logging.getLogger("nulltrace.lab.runner_client")

DEFAULT_SOCKET_PATH = "/run/nulltrace-lab/runner.sock"
MAX_MESSAGE_BYTES = 4096
OP_TIMEOUT_S = 5.0
POLL_INTERVAL_S = 0.25
STOP_GRACE_S = 10.0
TERMINAL = frozenset({"COMPLETED", "FAILED", "STOPPED"})
ENGINE_VERSION_FALLBACK = "lab-runner"

# Коды прогона исполнителя → коды результата аудита backend.
RUNNER_CODES = {
    "SCENARIO_FAILED": ErrorCode.SCENARIO_FAILED,
    "LAB_TARGET_UNREACHABLE": ErrorCode.LAB_TARGET_UNREACHABLE,
}


class RunnerTransportError(Exception):
    """Связь с исполнителем не установлена или ответ не получен. Не подтверждает остановку."""


class RunnerRejectedError(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class RunnerTransport(Protocol):
    def call(self, request: dict[str, Any]) -> dict[str, Any]: ...


class UnixSocketTransport:
    def __init__(self, path: str = DEFAULT_SOCKET_PATH, timeout_s: float = OP_TIMEOUT_S) -> None:
        self.path = path
        self.timeout_s = timeout_s

    def call(self, request: dict[str, Any]) -> dict[str, Any]:
        af_unix = getattr(socket, "AF_UNIX", None)
        if af_unix is None:
            raise RunnerTransportError("unix sockets unavailable")
        payload = json.dumps({"v": 1, **request}, separators=(",", ":")).encode() + b"\n"
        if len(payload) > MAX_MESSAGE_BYTES:
            raise RunnerTransportError("request too large")
        try:
            with socket.socket(af_unix, socket.SOCK_STREAM) as sock:
                sock.settimeout(self.timeout_s)
                sock.connect(self.path)
                sock.sendall(payload)
                data = bytearray()
                while not data.endswith(b"\n"):
                    chunk = sock.recv(1024)
                    if not chunk:
                        break
                    data.extend(chunk)
                    if len(data) > MAX_MESSAGE_BYTES:
                        raise RunnerTransportError("response too large")
        except OSError as exc:
            raise RunnerTransportError(type(exc).__name__) from None
        try:
            reply = json.loads(bytes(data))
        except ValueError:
            raise RunnerTransportError("malformed response") from None
        if (
            not isinstance(reply, dict)
            or reply.get("v") != 1
            or not isinstance(reply.get("ok"), bool)
        ):
            raise RunnerTransportError("malformed response")
        return reply


class RunnerClient:
    def __init__(self, transport: RunnerTransport) -> None:
        self._transport = transport

    def _ok(self, request: dict[str, Any]) -> dict[str, Any]:
        reply = self._transport.call(request)
        if not reply["ok"]:
            raise RunnerRejectedError(str(reply.get("error", "UNKNOWN")))
        return reply

    def ping(self) -> dict[str, Any]:
        return self._ok({"op": "ping"})

    def submit(self, job: ExecutionJob) -> dict[str, Any]:
        return self._ok(
            {
                "op": "submit",
                "job": {
                    "audit_id": str(job.audit_id),
                    "lab_profile_id": job.lab_profile_id,
                    "mode": job.mode.value,
                    "scenario_version": job.scenario_version,
                },
            }
        )

    def status(self, audit_id: uuid.UUID) -> dict[str, Any]:
        return self._ok({"op": "status", "audit_id": str(audit_id)})

    def stop(self, audit_id: uuid.UUID) -> dict[str, Any]:
        return self._ok({"op": "stop", "audit_id": str(audit_id)})

    def result(self, audit_id: uuid.UUID) -> dict[str, Any]:
        return self._ok({"op": "result", "audit_id": str(audit_id)})


def _to_result(reply: dict[str, Any]) -> ExecutionResult:
    result = reply.get("result")
    if not isinstance(result, dict):
        return ExecutionResult(
            ExecutionOutcome.FAILED, ENGINE_VERSION_FALLBACK, ErrorCode.EXECUTOR_ERROR
        )
    engine = str(result.get("engine_version") or ENGINE_VERSION_FALLBACK)[:64]
    outcome = result.get("outcome")
    if outcome == "COMPLETED":
        return ExecutionResult(ExecutionOutcome.COMPLETED, engine)
    if outcome == "STOPPED":
        return ExecutionResult(ExecutionOutcome.STOPPED, engine)
    code = RUNNER_CODES.get(str(result.get("error_code")), ErrorCode.EXECUTOR_ERROR)
    return ExecutionResult(ExecutionOutcome.FAILED, engine, code)


class LabRunnerExecutor:
    """`AuditExecutor` поверх lab-runner (контракт T-013, правила D-017)."""

    def __init__(
        self,
        client: RunnerClient,
        poll_interval_s: float = POLL_INTERVAL_S,
        stop_grace_s: float = STOP_GRACE_S,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._client = client
        self._poll = poll_interval_s
        self._grace = stop_grace_s
        self._sleep = sleep

    @property
    def engine_version(self) -> str:
        return ENGINE_VERSION_FALLBACK

    @property
    def stop_grace_s(self) -> float:
        return self._grace

    def available(self) -> bool:
        try:
            return bool(self._client.ping().get("available"))
        except (RunnerTransportError, RunnerRejectedError):
            return False

    def execute(self, job: ExecutionJob, stop: threading.Event) -> ExecutionResult:
        instance: str | None = None
        accepted = False
        stop_sent = False
        while True:
            try:
                if not accepted:
                    if stop.is_set():
                        # Задание могло быть принято до потери ответа: нужно подтверждение.
                        status = self._client.status(job.audit_id)
                        if status.get("state") == "UNKNOWN":
                            return ExecutionResult(
                                ExecutionOutcome.STOPPED, ENGINE_VERSION_FALLBACK
                            )
                        accepted = True
                        instance = str(status.get("instance"))
                        continue
                    reply = self._client.submit(job)
                    accepted = True
                    instance = str(reply.get("instance"))
                    continue
                if stop.is_set() and not stop_sent:
                    self._client.stop(job.audit_id)
                    stop_sent = True
                status = self._client.status(job.audit_id)
                state = status.get("state")
                if state in TERMINAL:
                    return _to_result(self._client.result(job.audit_id))
                if state == "UNKNOWN" and status.get("instance") != instance:
                    # Новый экземпляр исполнителя: прежний процесс завершён, задание не выполняется.
                    log.warning("audit %s: runner restarted, job lost", job.audit_id)
                    return ExecutionResult(
                        ExecutionOutcome.FAILED,
                        ENGINE_VERSION_FALLBACK,
                        ErrorCode.AUDIT_INTERRUPTED,
                    )
            except RunnerTransportError as exc:
                # D-017: потеря связи не подтверждает остановку — продолжаем ждать подтверждения.
                log.warning("audit %s: runner transport error: %s", job.audit_id, exc)
            except RunnerRejectedError as exc:
                if not accepted:
                    # Исполнитель отказал в приёме (BUSY, профиль и т. п.): задание не запускалось.
                    log.warning("audit %s: runner rejected job: %s", job.audit_id, exc.code)
                    return ExecutionResult(
                        ExecutionOutcome.FAILED,
                        ENGINE_VERSION_FALLBACK,
                        ErrorCode.EXECUTOR_START_FAILED,
                    )
                log.warning("audit %s: runner rejected request: %s", job.audit_id, exc.code)
            self._sleep(self._poll)

    def confirm_not_running(self, audit_id: uuid.UUID) -> bool:
        """Подтверждение для recovery.

        True, только если исполнитель явно сообщил, что задание не выполняется (неизвестно или
        в конечном состоянии), в том числе после запрошенной остановки.
        """
        deadline = time.monotonic() + self._grace
        stop_sent = False
        while True:
            try:
                state = self._client.status(audit_id).get("state")
                if state == "UNKNOWN" or state in TERMINAL:
                    return True
                if not stop_sent:
                    self._client.stop(audit_id)
                    stop_sent = True
            except (RunnerTransportError, RunnerRejectedError):
                return False  # нет ответа — нет подтверждения
            if time.monotonic() >= deadline:
                return False
            self._sleep(self._poll)
