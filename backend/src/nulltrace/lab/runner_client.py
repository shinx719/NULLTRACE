"""Клиент lab-runner и исполнитель аудита поверх него (T-014, D-017, D-018; ревью PR #6 C1, C3).

Транспорт — Unix-сокет в общем volume (только backend и lab-runner). Протокол — `lab/runner`:
одно соединение = один JSON-запрос ≤ 4 КиБ и один ответ, тайм-аут операции 5 с.

Правило D-017 (критическое):
- потеря связи, тайм-аут, ошибка транспорта и **некорректный ответ** не подтверждают остановку;
- `execute` возвращает результат только после конечного состояния от исполнителя либо после того,
  как ответил **новый** экземпляр (прежний процесс, которому было адресовано задание, завершён —
  задание не выполняется; единственность экземпляра обеспечивает блокировка lab-runner, C2);
- до этого `execute` не возвращается, и слот AuditRunner остаётся занятым.

Привязка к экземпляру (C1):
- перед отправкой клиент получает `instance` через `ping`; `submit` адресуется только ему
  (`INSTANCE_MISMATCH` у любого другого экземпляра) — неопределённый submit не выполнится в новом
  экземпляре как новое задание;
- после неопределённого submit клиент повторяет его **только** тому же экземпляру (идемпотентно по
  `audit_id`); если ответил новый экземпляр — повторной отправки нет;
- отмена при неподтверждённом приёме — `stop`: исполнитель создаёт «надгробие», и запоздавший
  submit с тем же `audit_id` вернёт duplicate/STOPPED без запуска.

Границы идемпотентности: исполнитель помнит `audit_id` (в том числе «надгробия») в памяти текущего
экземпляра, не более 1000 записей (вытесняются только завершённые). Между экземплярами
идемпотентность обеспечивает адресация `instance`, а не память исполнителя.

`LabRunnerExecutor` в рабочей конфигурации T-014 **не подключается**: запуск аудита отвечает
503 EXECUTOR_UNAVAILABLE до движка анализа (T-015).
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
MAX_STEPS = 1000
ENGINE_VERSION_FALLBACK = "lab-runner"

STATES = frozenset({"RUNNING", "STOPPING", "COMPLETED", "FAILED", "STOPPED", "UNKNOWN"})
TERMINAL = frozenset({"COMPLETED", "FAILED", "STOPPED"})
RUNNER_ERRORS = frozenset(
    {
        "BAD_REQUEST",
        "TOO_LARGE",
        "UNKNOWN_PROFILE",
        "SCENARIO_MISMATCH",
        "CREDENTIALS_UNAVAILABLE",
        "BUSY",
        "NOT_FINISHED",
        "INTERNAL",
        "INSTANCE_MISMATCH",
        "SHUTTING_DOWN",
    }
)
REJECTIONS_BEFORE_START = frozenset(
    {
        "BUSY",
        "UNKNOWN_PROFILE",
        "SCENARIO_MISMATCH",
        "CREDENTIALS_UNAVAILABLE",
        "SHUTTING_DOWN",
        "BAD_REQUEST",
    }
)
RUN_ERROR_CODES = frozenset(
    {"SCENARIO_FAILED", "LAB_TARGET_UNREACHABLE", "CREDENTIALS_UNAVAILABLE", "EXECUTOR_ERROR"}
)
# Коды прогона исполнителя → коды результата аудита backend.
RUNNER_CODES = {
    "SCENARIO_FAILED": ErrorCode.SCENARIO_FAILED,
    "LAB_TARGET_UNREACHABLE": ErrorCode.LAB_TARGET_UNREACHABLE,
}


class RunnerTransportError(Exception):
    """Связь не установлена или ответ не получен. Не подтверждает остановку."""


class RunnerProtocolError(RunnerTransportError):
    """Ответ не соответствует схеме. Неопределённое состояние, не подтверждение (C3)."""


class RunnerRejectedError(Exception):
    """Исполнитель отказал с известным кодом ошибки."""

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
                        raise RunnerProtocolError("response too large")
        except OSError as exc:
            raise RunnerTransportError(type(exc).__name__) from None
        try:
            reply = json.loads(bytes(data))
        except (ValueError, RecursionError):
            raise RunnerProtocolError("malformed response") from None
        if not isinstance(reply, dict):
            raise RunnerProtocolError("malformed response")
        return reply


# --- валидация ответов (C3) ---------------------------------------------------------------------


def _is_uuid(value: Any) -> bool:
    if not isinstance(value, str) or len(value) != 36:
        return False
    try:
        return str(uuid.UUID(value)) == value
    except ValueError:
        return False


def _short_str(value: Any, limit: int = 64) -> bool:
    return isinstance(value, str) and len(value) <= limit


def _str_in(value: Any, allowed: frozenset[str]) -> bool:
    """Сначала тип, затем принадлежность (D1): список или словарь не вызывают TypeError."""
    return isinstance(value, str) and value in allowed


def _bad(reason: str) -> RunnerProtocolError:
    return RunnerProtocolError(reason)  # фиксированные описания, без содержимого ответа


def validate_reply(op: str, reply: dict[str, Any], audit_id: uuid.UUID | None) -> dict[str, Any]:
    """Проверить ответ на операцию `op`.

    Нарушение схемы — RunnerProtocolError (неопределённое состояние).
    """
    if type(reply.get("v")) is not int or reply.get("v") != 1:
        raise _bad("version")
    ok = reply.get("ok")
    if not isinstance(ok, bool):
        raise _bad("ok flag")
    if not ok:
        if set(reply) != {"v", "ok", "error"} or not _str_in(reply["error"], RUNNER_ERRORS):
            raise _bad("error reply")
        raise RunnerRejectedError(str(reply["error"]))
    if not _is_uuid(reply.get("instance")):
        raise _bad("instance")
    if op == "ping":
        if set(reply) != {"v", "ok", "instance", "engine_version", "available", "active_audit_id"}:
            raise _bad("ping fields")
        active = reply["active_audit_id"]
        if not isinstance(reply["available"], bool) or not _short_str(reply["engine_version"]):
            raise _bad("ping values")
        if active is not None and not _is_uuid(active):
            raise _bad("ping active")
        return reply
    expected = {"v", "ok", "instance", "audit_id", "state"}
    if op == "submit":
        expected = expected | {"duplicate"}
    if not isinstance(reply.get("state"), str):
        raise _bad("state type")
    if op == "result" and reply.get("state") != "UNKNOWN":
        expected = expected | {"result"}
    if set(reply) != expected:
        raise _bad("fields")
    if reply["audit_id"] != str(audit_id):
        raise _bad("audit_id")
    state = reply["state"]
    if not _str_in(state, STATES):
        raise _bad("state")
    if op == "submit":
        if not isinstance(reply["duplicate"], bool) or state == "UNKNOWN":
            raise _bad("submit")
        if not reply["duplicate"] and state != "RUNNING":
            raise _bad("submit state")
    if op == "result" and state != "UNKNOWN":
        if not _str_in(state, TERMINAL):
            raise _bad("result state")
        _validate_result(reply["result"], state)
    return reply


def _validate_result(result: Any, state: str) -> None:
    keys = {
        "outcome",
        "error_code",
        "engine_version",
        "scenario_version",
        "steps_total",
        "steps_passed",
    }
    if not isinstance(result, dict) or set(result) != keys:
        raise _bad("result fields")
    if not isinstance(result["outcome"], str) or result["outcome"] != state:
        raise _bad("result outcome")
    code = result["error_code"]
    if state == "FAILED":
        if not _str_in(code, RUN_ERROR_CODES):
            raise _bad("result error_code")
    elif code is not None:
        raise _bad("result error_code")
    if not _short_str(result["engine_version"]) or not _short_str(result["scenario_version"]):
        raise _bad("result versions")
    total, passed = result["steps_total"], result["steps_passed"]
    if any(type(x) is not int for x in (total, passed)) or not (0 <= passed <= total <= MAX_STEPS):
        raise _bad("result steps")


class RunnerClient:
    def __init__(self, transport: RunnerTransport) -> None:
        self._transport = transport

    def _call(self, op: str, request: dict[str, Any], audit_id: uuid.UUID | None) -> dict[str, Any]:
        reply = self._transport.call(request)
        try:
            return validate_reply(op, reply, audit_id)
        except (RunnerRejectedError, RunnerProtocolError):
            raise
        except Exception:
            # Защита в глубину (D1): любой непредвиденный сбой проверки — неопределённость.
            raise RunnerProtocolError("invalid reply") from None

    def ping(self) -> dict[str, Any]:
        return self._call("ping", {"op": "ping"}, None)

    def submit(self, job: ExecutionJob, instance: str) -> dict[str, Any]:
        request = {
            "op": "submit",
            "instance": instance,
            "job": {
                "audit_id": str(job.audit_id),
                "lab_profile_id": job.lab_profile_id,
                "mode": job.mode.value,
                "scenario_version": job.scenario_version,
            },
        }
        return self._call("submit", request, job.audit_id)

    def status(self, audit_id: uuid.UUID) -> dict[str, Any]:
        return self._call("status", {"op": "status", "audit_id": str(audit_id)}, audit_id)

    def stop(self, audit_id: uuid.UUID) -> dict[str, Any]:
        return self._call("stop", {"op": "stop", "audit_id": str(audit_id)}, audit_id)

    def result(self, audit_id: uuid.UUID) -> dict[str, Any]:
        return self._call("result", {"op": "result", "audit_id": str(audit_id)}, audit_id)


def _to_result(reply: dict[str, Any]) -> ExecutionResult:
    result = reply["result"]
    engine = str(result["engine_version"] or ENGINE_VERSION_FALLBACK)[:64]
    outcome = result["outcome"]
    if outcome == "COMPLETED":
        return ExecutionResult(ExecutionOutcome.COMPLETED, engine)
    if outcome == "STOPPED":
        return ExecutionResult(ExecutionOutcome.STOPPED, engine)
    code = RUNNER_CODES.get(str(result["error_code"]), ErrorCode.EXECUTOR_ERROR)
    return ExecutionResult(ExecutionOutcome.FAILED, engine, code)


def _interrupted() -> ExecutionResult:
    return ExecutionResult(
        ExecutionOutcome.FAILED, ENGINE_VERSION_FALLBACK, ErrorCode.AUDIT_INTERRUPTED
    )


def _stopped_before_start() -> ExecutionResult:
    return ExecutionResult(ExecutionOutcome.STOPPED, ENGINE_VERSION_FALLBACK)


def _start_failed() -> ExecutionResult:
    return ExecutionResult(
        ExecutionOutcome.FAILED, ENGINE_VERSION_FALLBACK, ErrorCode.EXECUTOR_START_FAILED
    )


class LabRunnerExecutor:
    """`AuditExecutor` поверх lab-runner (контракт T-013, правила D-017, C1, C3)."""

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
            return self._client.ping()["available"] is True
        except Exception:
            return False

    def execute(self, job: ExecutionJob, stop: threading.Event) -> ExecutionResult:
        aid = job.audit_id
        instance: str | None = None  # экземпляр, которому адресовано задание
        accepted = False  # приём подтверждён этим экземпляром
        submit_sent = False  # submit отправлялся (возможно, без ответа)
        stop_sent = False
        while True:
            try:
                if instance is None:
                    if stop.is_set():
                        return _stopped_before_start()  # submit не отправлялся
                    instance = str(self._client.ping()["instance"])
                if not accepted:
                    if stop.is_set():
                        # Отмена при неподтверждённом приёме: stop создаёт у адресата «надгробие»,
                        # запоздавший submit не запустится. Ответ нового экземпляра означает,
                        # что адресат завершён и задание не выполняется.
                        reply = self._client.stop(aid)
                        stop_sent = True
                        if reply["instance"] != instance:
                            return _interrupted() if submit_sent else _stopped_before_start()
                        accepted = True
                        continue
                    submit_sent = True
                    reply = self._client.submit(job, instance)
                    if reply["instance"] != instance:
                        raise RunnerProtocolError("instance changed")
                    accepted = True
                    continue
                if stop.is_set() and not stop_sent:
                    self._client.stop(aid)
                    stop_sent = True
                status = self._client.status(aid)
                if status["instance"] != instance:
                    # Адресат завершён (единственный экземпляр — C2): задание не выполняется.
                    log.warning("audit %s: runner instance changed, job interrupted", aid)
                    return _interrupted()
                if status["state"] in TERMINAL:
                    final = self._client.result(aid)
                    if final["instance"] != instance or final["state"] not in TERMINAL:
                        raise RunnerProtocolError("result mismatch")
                    return _to_result(final)
                # UNKNOWN у того же экземпляра после подтверждённого приёма — несогласованность;
                # это не подтверждение, ожидание продолжается.
            except RunnerTransportError as exc:
                # D-017/C3: потеря связи или некорректный ответ — неопределённое состояние.
                log.warning(
                    "audit %s: runner unavailable or invalid reply: %s", aid, type(exc).__name__
                )
            except RunnerRejectedError as exc:
                if exc.code == "INSTANCE_MISMATCH":
                    # Адресат завершён; повторной отправки новому экземпляру нет (C1).
                    log.warning("audit %s: addressed runner instance is gone", aid)
                    return _interrupted() if submit_sent else _start_failed()
                if not accepted and exc.code in REJECTIONS_BEFORE_START:
                    log.warning("audit %s: runner rejected job: %s", aid, exc.code)
                    return _start_failed()  # явный отказ в приёме: задание не запускалось
                log.warning("audit %s: runner rejected request: %s", aid, exc.code)
            except Exception as exc:
                # D1: неожиданное исключение адаптера не подтверждает остановку и не освобождает
                # слот — состояние считается неопределённым, ожидание продолжается.
                log.warning("audit %s: unexpected adapter error: %s", aid, type(exc).__name__)
            self._sleep(self._poll)

    def confirm_not_running(self, audit_id: uuid.UUID) -> bool:
        """Подтверждение для recovery.

        Сначала `stop`: неизвестное задание получает «надгробие» (запоздавший submit прежнего
        backend не запустится), выполняющееся — запрос остановки. True только при конечном
        состоянии, подтверждённом исполнителем до `stop_grace_s`; без ответа — False.
        """
        deadline = time.monotonic() + self._grace
        try:
            reply = self._client.stop(audit_id)
            instance = reply["instance"]
            while reply["state"] not in TERMINAL:
                if time.monotonic() >= deadline:
                    return False
                self._sleep(self._poll)
                reply = self._client.status(audit_id)
                if reply["instance"] != instance:
                    return True  # исполнитель перезапущен: прежний процесс завершён
            return True
        except Exception:
            # D1: отказ, потеря связи, некорректный ответ или непредвиденный сбой адаптера —
            # не подтверждение остановки.
            return False
