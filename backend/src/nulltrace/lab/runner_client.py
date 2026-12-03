"""Клиент lab-runner и исполнитель аудита поверх него (T-014, D-017, D-018; ревью PR #6 C1, C3).

Транспорт — Unix-сокет в общем volume (только backend и lab-runner). Протокол — `lab/runner`:
одно соединение = один JSON-запрос ≤ 4 КиБ и один ответ, тайм-аут операции 5 с.

Правило D-017 (критическое):
- потеря связи, тайм-аут, ошибка транспорта и **некорректный ответ** не подтверждают остановку;
- `execute` возвращает результат только после конечного состояния от исполнителя либо после того,
  как ответил **новый** экземпляр (прежний процесс, которому было адресовано задание, завершён —
  задание не выполняется; единственность экземпляра обеспечивает блокировка lab-runner, C2)
  **и** этот новый экземпляр подтвердил чистый движок анализа (`ping.available`, ревью PR #7, E1):
  перезапуск lab-runner сам по себе не подтверждает, что ZAP прекратил обработку данных прежнего
  прогона; новый экземпляр становится доступным только после подтверждённой очистки ZAP;
- до этого `execute` не возвращается, и слот AuditRunner остаётся занятым.
- Конечное состояние от lab-runner означает и подтверждённую очистку ZAP: при неподтверждённой
  очистке lab-runner держит задание в RUNNING/STOPPING (D-017 на участке lab-runner → ZAP).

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

Наблюдения анализа (T-015, D-019). `result` содержит сводку `observations`
(`endpoints`, `findings`, `pages`, `digest`) либо null. После конечного COMPLETED клиент получает
страницы операцией `observations` у **того же** экземпляра и проверяет: audit_id, экземпляр, номер
и число страниц, схему каждого элемента, количество элементов, лимиты (REQ-046) и SHA-256 всех
элементов в порядке страниц. Любое несоответствие — FAILED/ANALYSIS_FAILED: задание уже завершено
(остановка подтверждена), поэтому слот освобождается без ложного COMPLETED и без частичных данных.

Семантическая проверка результата (ревью PR #7, E3). Итог COMPLETED принимается, только если:
версия сценария совпадает с версией исходного `ExecutionJob`; профиль зарегистрирован и
поддерживает режим; `steps_total == steps_passed ==` числу обязательных шагов режима; при
обязательном анализе — версия движка равна утверждённой (`APPROVED_ANALYSIS_ENGINE`), а множество
наблюдаемых endpoints (метод, путь, код) в точности равно множеству шагов режима. Иначе —
FAILED (`EXECUTOR_ERROR` для несоответствия заданию/сценарию, `ANALYSIS_FAILED` для движка и
наблюдений); наблюдения не передаются и не сохраняются.

Неоднозначный отказ (ревью PR #6). Если ответ на submit потерян, а повторный submit получил отказ,
первый submit мог быть принят. Слот не освобождается: клиент отправляет `stop` тому же экземпляру
(«надгробие» или остановка прогона) и ждёт конечного состояния; ответ нового экземпляра означает,
что адресат завершён.

`LabRunnerExecutor` подключается при `NULLTRACE_EXECUTOR=lab` (Compose лаборатории). По умолчанию
запуск аудита отвечает 503 EXECUTOR_UNAVAILABLE.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import socket
import threading
import time
import uuid
from collections.abc import Callable
from typing import Any, Protocol

from nulltrace.audits.executor import (
    ExecutionJob,
    ExecutionOutcome,
    ExecutionResult,
    Observations,
    ObservedEndpoint,
    ObservedFinding,
)
from nulltrace.core.errors import ErrorCode
from nulltrace.db.models import Confidence, HttpMethod, Severity
from nulltrace.lab.registry import APPROVED_ANALYSIS_ENGINE, get_profile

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
        "ENGINE_UNAVAILABLE",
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
        "ENGINE_UNAVAILABLE",
    }
)
RUN_ERROR_CODES = frozenset(
    {
        "SCENARIO_FAILED",
        "LAB_TARGET_UNREACHABLE",
        "CREDENTIALS_UNAVAILABLE",
        "EXECUTOR_ERROR",
        "ANALYSIS_FAILED",
        "LIMIT_EXCEEDED",
    }
)
# Коды прогона исполнителя → коды результата аудита backend.
RUNNER_CODES = {
    "SCENARIO_FAILED": ErrorCode.SCENARIO_FAILED,
    "LAB_TARGET_UNREACHABLE": ErrorCode.LAB_TARGET_UNREACHABLE,
    "ANALYSIS_FAILED": ErrorCode.ANALYSIS_FAILED,
    "LIMIT_EXCEEDED": ErrorCode.LIMIT_EXCEEDED,
}

# Наблюдения анализа (T-015): лимиты на аудит (REQ-046) и схема элементов страниц.
MAX_ENDPOINTS = 10000
MAX_FINDINGS = 5000
MAX_PAGES = 10000
FETCH_ATTEMPTS = 20  # попыток получить страницу при потере связи
ANALYSIS_ENGINE = "zap"
PATH_RE = re.compile(r"/[A-Za-z0-9._~/-]{0,511}")
RULE_REF_RE = re.compile(r"[1-9][0-9]{0,9}(-[1-9][0-9]{0,3})?")
DIGEST_RE = re.compile(r"[0-9a-f]{64}")
OBS_METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"})
OBS_SEVERITIES = frozenset({"HIGH", "MEDIUM", "LOW", "INFO"})
OBS_CONFIDENCES = frozenset({"CONFIRMED", "HIGH", "MEDIUM", "LOW"})
ENDPOINT_KEYS = frozenset({"t", "m", "p", "s"})
FINDING_KEYS = frozenset({"t", "r", "pl", "rk", "cf", "cwe", "m", "p", "s"})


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
    if op == "observations" and reply.get("state") != "UNKNOWN":
        expected = expected | {"page", "pages", "items"}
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
    if op == "observations" and state != "UNKNOWN":
        if state != "COMPLETED":
            raise _bad("observations state")
        page, pages, items = reply["page"], reply["pages"], reply["items"]
        if type(page) is not int or type(pages) is not int or not 0 <= page < pages <= MAX_PAGES:
            raise _bad("observations page")
        if not isinstance(items, list):
            raise _bad("observations items")
        for item in items:
            _validate_item(item)
    return reply


def _int_in(value: Any, low: int, high: int) -> bool:
    return type(value) is int and low <= value <= high


def _validate_item(item: Any) -> None:
    """Элемент страницы наблюдений: только перечисления, числа и разрешённые пути."""
    if not isinstance(item, dict):
        raise _bad("item")
    kind = item.get("t")
    keys = ENDPOINT_KEYS if kind == "E" else FINDING_KEYS if kind == "F" else None
    if keys is None or set(item) != keys:
        raise _bad("item fields")
    path = item["p"]
    if (
        not _str_in(item["m"], OBS_METHODS)
        or not isinstance(path, str)
        or not PATH_RE.fullmatch(path)
        or not _int_in(item["s"], 100, 599)
    ):
        raise _bad("item endpoint")
    if kind == "F":
        ref, plugin, cwe = item["r"], item["pl"], item["cwe"]
        if (
            not isinstance(ref, str)
            or not RULE_REF_RE.fullmatch(ref)
            or not _int_in(plugin, 1, 9_999_999_999)
            or ref.split("-")[0] != str(plugin)
            or not _str_in(item["rk"], OBS_SEVERITIES)
            or not _str_in(item["cf"], OBS_CONFIDENCES)
            or not (cwe is None or _int_in(cwe, 1, 999_999))
        ):
            raise _bad("item finding")


def _validate_summary(summary: Any, state: str) -> None:
    if summary is None:
        return
    if state != "COMPLETED":
        raise _bad("observations without completion")
    if not isinstance(summary, dict) or set(summary) != {
        "endpoints",
        "findings",
        "pages",
        "digest",
    }:
        raise _bad("observations fields")
    if (
        not _int_in(summary["endpoints"], 0, MAX_ENDPOINTS)
        or not _int_in(summary["findings"], 0, MAX_FINDINGS)
        or not _int_in(summary["pages"], 1, MAX_PAGES)
        or not isinstance(summary["digest"], str)
        or not DIGEST_RE.fullmatch(summary["digest"])
    ):
        raise _bad("observations values")


def _validate_result(result: Any, state: str) -> None:
    keys = {
        "outcome",
        "error_code",
        "engine_version",
        "scenario_version",
        "steps_total",
        "steps_passed",
        "observations",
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
    _validate_summary(result["observations"], state)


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

    def observations(self, audit_id: uuid.UUID, page: int) -> dict[str, Any]:
        request = {"op": "observations", "audit_id": str(audit_id), "page": page}
        return self._call("observations", request, audit_id)


class ObservationsError(Exception):
    """Наблюдения не получены или не прошли проверку. Задание уже завершено."""

    def __init__(self, code: ErrorCode = ErrorCode.ANALYSIS_FAILED) -> None:
        super().__init__(code.value)
        self.code = code


def _canonical(item: dict[str, Any]) -> bytes:
    """Каноническая форма элемента — как в `lab_runner.results.canonical`."""
    return json.dumps(item, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def _endpoint_of(item: dict[str, Any]) -> ObservedEndpoint:
    return ObservedEndpoint(HttpMethod(item["m"]), item["p"], item["s"])


def build_observations(items: list[dict[str, Any]]) -> Observations:
    """Проверенные элементы → наблюдения. Каждая находка ссылается на наблюдаемый endpoint.

    Элемент находки — наблюдение правила на наблюдении endpoint (метод, путь, код). Одно правило
    на одном пути может прийти с разными кодами или атрибутами: окончательная дедупликация —
    в `nulltrace.analysis` (T-016, D-020). Точный повтор элемента — нарушение контракта.
    """
    endpoints: list[ObservedEndpoint] = []
    findings: list[ObservedFinding] = []
    seen_findings: set[bytes] = set()
    for item in items:
        endpoint = _endpoint_of(item)
        if item["t"] == "E":
            endpoints.append(endpoint)
            continue
        key = _canonical(item)
        if key in seen_findings:
            raise ObservationsError()  # точный повтор наблюдения находки
        seen_findings.add(key)
        findings.append(
            ObservedFinding(
                engine=ANALYSIS_ENGINE,
                rule_ref=item["r"],
                plugin_id=item["pl"],
                severity=Severity(item["rk"]),
                confidence=Confidence(item["cf"]),
                cwe_id=item["cwe"],
                endpoint=endpoint,
            )
        )
    known = set(endpoints)
    if len(known) != len(endpoints) or any(f.endpoint not in known for f in findings):
        raise ObservationsError()
    return Observations(tuple(endpoints), tuple(findings))


def _to_result(reply: dict[str, Any], observations: Observations | None = None) -> ExecutionResult:
    result = reply["result"]
    engine = str(result["engine_version"] or ENGINE_VERSION_FALLBACK)[:64]
    outcome = result["outcome"]
    if outcome == "COMPLETED":
        return ExecutionResult(ExecutionOutcome.COMPLETED, engine, observations=observations)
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
        require_analysis: bool = True,
    ) -> None:
        self._client = client
        self._poll = poll_interval_s
        self._grace = stop_grace_s
        self._sleep = sleep
        # COMPLETED без наблюдений анализа не считается успешным аудитом (T-015). Отключается
        # только в тестах контракта D-017, где имитация исполнителя работает без движка анализа.
        self._require_analysis = require_analysis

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
        submit_uncertain = False  # ответ на отправленный submit не получен
        rejected_ambiguous = False  # отказ после неопределённого submit (ревью PR #6)
        stop_sent = False
        # Адресат завершён; итог возвращается после подтверждения чистого движка новым экземпляром.
        gone: ExecutionResult | None = None
        while True:
            try:
                if gone is not None:
                    assert instance is not None  # noqa: S101 - адресат известен
                    if self._clean_engine_elsewhere(instance):
                        return gone
                    self._sleep(self._poll)
                    continue
                if instance is None:
                    if stop.is_set():
                        return _stopped_before_start()  # submit не отправлялся
                    instance = str(self._client.ping()["instance"])
                if not accepted:
                    if stop.is_set() or rejected_ambiguous:
                        # Отмена при неподтверждённом приёме: stop создаёт у адресата «надгробие»,
                        # запоздавший submit не запустится. Ответ нового экземпляра означает,
                        # что адресат завершён и задание не выполняется.
                        reply = self._client.stop(aid)
                        stop_sent = True
                        if reply["instance"] != instance:
                            if not submit_sent:
                                return _stopped_before_start()
                            gone = _interrupted()
                            continue
                        accepted = True
                        continue
                    submit_sent = True
                    submit_uncertain = True
                    reply = self._client.submit(job, instance)
                    submit_uncertain = False
                    if reply["instance"] != instance:
                        raise RunnerProtocolError("instance changed")
                    accepted = True
                    continue
                if (stop.is_set() or rejected_ambiguous) and not stop_sent:
                    self._client.stop(aid)
                    stop_sent = True
                status = self._client.status(aid)
                if status["instance"] != instance:
                    # Адресат завершён (единственный экземпляр — C2): задание не выполняется.
                    log.warning("audit %s: runner instance changed, job interrupted", aid)
                    gone = _interrupted()
                    continue
                if status["state"] in TERMINAL:
                    final = self._client.result(aid)
                    if final["instance"] != instance or final["state"] not in TERMINAL:
                        raise RunnerProtocolError("result mismatch")
                    if rejected_ambiguous and final["state"] == "STOPPED" and not stop.is_set():
                        return _start_failed()  # остановка подтверждена: задание не выполняется
                    return self._finish(job, instance, final)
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
                    if not submit_sent:
                        return _start_failed()
                    gone = _interrupted()
                    self._sleep(self._poll)
                    continue
                if not accepted and exc.code in REJECTIONS_BEFORE_START:
                    if submit_uncertain or rejected_ambiguous:
                        # Ответ на предыдущий submit потерян: он мог быть принят. Отказ повтора
                        # не доказывает отсутствие прогона — сначала stop тому же экземпляру.
                        log.warning("audit %s: ambiguous rejection: %s", aid, exc.code)
                        rejected_ambiguous = True
                        submit_uncertain = False
                        self._sleep(self._poll)
                        continue
                    log.warning("audit %s: runner rejected job: %s", aid, exc.code)
                    return _start_failed()  # явный отказ в приёме: задание не запускалось
                log.warning("audit %s: runner rejected request: %s", aid, exc.code)
            except Exception as exc:
                # D1: неожиданное исключение адаптера не подтверждает остановку и не освобождает
                # слот — состояние считается неопределённым, ожидание продолжается.
                log.warning("audit %s: unexpected adapter error: %s", aid, type(exc).__name__)
            self._sleep(self._poll)

    def _clean_engine_elsewhere(self, gone_instance: str) -> bool:
        """Новый экземпляр (не адресат) подтверждает чистый движок анализа (E1)."""
        reply = self._client.ping()
        return reply["instance"] != gone_instance and reply["available"] is True

    def _finish(self, job: ExecutionJob, instance: str, final: dict[str, Any]) -> ExecutionResult:
        """Итог конечного состояния. Задание завершено, поэтому любой сбой получения или проверки
        наблюдений — FAILED (без частичных данных), а не ожидание."""
        aid = job.audit_id
        result = final["result"]
        if result["outcome"] != "COMPLETED":
            return _to_result(final)
        summary = result["observations"]
        engine = str(result["engine_version"])[:64]
        expected = self._expected_steps(job, result)
        if expected is None:
            log.warning("audit %s: completed result does not match the job scenario", aid)
            return ExecutionResult(ExecutionOutcome.FAILED, engine, ErrorCode.EXECUTOR_ERROR)
        if self._require_analysis and result["engine_version"] != APPROVED_ANALYSIS_ENGINE:
            log.warning("audit %s: analysis engine version is not approved", aid)
            return ExecutionResult(ExecutionOutcome.FAILED, engine, ErrorCode.ANALYSIS_FAILED)
        if summary is None:
            if not self._require_analysis:
                return _to_result(final)
            log.warning("audit %s: completed without analysis observations", aid)
            return ExecutionResult(ExecutionOutcome.FAILED, engine, ErrorCode.ANALYSIS_FAILED)
        try:
            observations = self._fetch_observations(aid, instance, summary)
            if {(e.method.value, e.path, e.status) for e in observations.endpoints} != expected or (
                len(observations.endpoints) != len(expected)
            ):
                raise ObservationsError()  # наблюдения не соответствуют профилю и режиму
        except ObservationsError as exc:
            log.warning("audit %s: observations rejected: %s", aid, exc.code)
            return ExecutionResult(ExecutionOutcome.FAILED, engine, exc.code)
        return _to_result(final, observations)

    @staticmethod
    def _expected_steps(
        job: ExecutionJob, result: dict[str, Any]
    ) -> set[tuple[str, str, int]] | None:
        """Обязательные шаги режима, если COMPLETED соответствует заданию; иначе None."""
        if result["scenario_version"] != job.scenario_version:
            return None
        profile = get_profile(job.lab_profile_id)
        if profile is None or profile.scenario_version != job.scenario_version:
            return None
        steps = profile.expected_steps(job.mode.value)
        if not steps:
            return None
        if not result["steps_total"] == result["steps_passed"] == len(steps):
            return None
        return {(s.method, s.path, s.status) for s in steps}

    def _fetch_observations(
        self, aid: uuid.UUID, instance: str, summary: dict[str, Any]
    ) -> Observations:
        pages = summary["pages"]
        items: list[dict[str, Any]] = []
        digest = hashlib.sha256()
        for page in range(pages):
            reply = self._fetch_page(aid, page)
            if reply["instance"] != instance or reply["state"] != "COMPLETED":
                raise ObservationsError()  # результаты утрачены (перезапуск или вытеснение)
            if reply["page"] != page or reply["pages"] != pages:
                raise ObservationsError()
            for item in reply["items"]:
                digest.update(_canonical(item) + b"\n")
                items.append(item)
                if len(items) > summary["endpoints"] + summary["findings"]:
                    raise ObservationsError()
        n_endpoints = sum(1 for i in items if i["t"] == "E")
        if (n_endpoints, len(items) - n_endpoints) != (summary["endpoints"], summary["findings"]):
            raise ObservationsError()
        if digest.hexdigest() != summary["digest"]:
            raise ObservationsError()
        return build_observations(items)

    def _fetch_page(self, aid: uuid.UUID, page: int) -> dict[str, Any]:
        for attempt in range(1, FETCH_ATTEMPTS + 1):
            try:
                return self._client.observations(aid, page)
            except (RunnerRejectedError, RunnerProtocolError):
                raise ObservationsError() from None
            except Exception as exc:
                log.warning(
                    "audit %s: observations page %d attempt %d failed: %s",
                    aid,
                    page,
                    attempt,
                    type(exc).__name__,
                )
                self._sleep(self._poll)
        raise ObservationsError()

    def confirm_not_running(self, audit_id: uuid.UUID) -> bool:
        """Подтверждение для recovery.

        Сначала `stop`: неизвестное задание получает «надгробие» (запоздавший submit прежнего
        backend не запустится), выполняющееся — запрос остановки. True только при конечном
        состоянии (или смене экземпляра), подтверждённом исполнителем до `stop_grace_s`, **и**
        подтверждённом чистом движке анализа (`ping.available`, E1): задание могло выполняться
        прежним экземпляром lab-runner, а его перезапуск не подтверждает остановку ZAP. Без
        ответа — False (аудит остаётся RUNNING и блокирует новые запуски).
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
                    break  # исполнитель перезапущен: прежний процесс завершён
            while self._client.ping()["available"] is not True:
                if time.monotonic() >= deadline:
                    return False  # движок анализа не подтвердил чистое состояние
                self._sleep(self._poll)
            return True
        except Exception:
            # D1: отказ, потеря связи, некорректный ответ или непредвиденный сбой адаптера —
            # не подтверждение остановки.
            return False
