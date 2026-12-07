"""Адаптер backend → web-executor: протокол сокета v2 (контракт T-027 §2, §4, §6, §11.1; D-017).

`SocketWebExecutor` реализует `WebAuditExecutor` поверх `nulltrace_webcore.transport` (UDS, один
запрос — один ответ) и классификации `nulltrace_webcore.client`. Правила (как у лабораторного
исполнителя, D-017, C1, C3):

- задание адресуется экземпляру из `ping` (`available: true`, тот же `stand_id`); другому
  экземпляру задание **никогда** не отправляется повторно;
- ошибка транспорта, нарушение протокола, `INTERNAL` — неопределённость: повтор той же операции тому
  же экземпляру; слот занят, аудит RUNNING;
- отказ `submit` (§4 пп. 4–7) на **первую** доставленную попытку — задание не принято
  (`EXECUTOR_START_FAILED`); после неопределённой попытки — сначала `stop` тому же экземпляру и
  конечное состояние («надгробие» или остановка);
- смена экземпляра — адресат завершён (C2): итог возвращается только после `ping` нового
  экземпляра с `available: true` (E1);
- возврат `execute` — подтверждение остановки: только после конечного состояния у адресата или
  подтверждённой смены экземпляра.

`stop_grace_s` — из последнего валидного `ping` (1–60 с), без него — 10 с (контракт §8). `ticket_id`
допуска и запуска записывается в журнал (§7 п. 3). Отказ результата (`FAILED`) сохраняется как
`EXECUTOR_ERROR` (`TIMEOUT` исполнителя — `AUDIT_TIMEOUT`); код исполнителя — в журнале.
"""

from __future__ import annotations

import logging
import threading
import time
import uuid
from collections.abc import Callable
from pathlib import Path

from nulltrace_webcore import transport
from nulltrace_webcore.client import Call, Verdict, classify, recover_stop, safe_call, stop_once
from nulltrace_webcore.protocol import (
    Addressed,
    Admit,
    Job,
    Mode,
    Ping,
    Reply,
    ReplyError,
    Request,
    State,
    Submit,
)
from nulltrace_webcore.protocol import ErrorCode as Wire
from nulltrace_webcore.transport import TransportError

from nulltrace.audits.executor import ExecutionOutcome, ExecutionResult
from nulltrace.core.errors import ErrorCode
from nulltrace.db.models import PlanStepRole
from nulltrace.web.executor import AdmitRequest, AdmitResult, WebExecutionJob

log = logging.getLogger("nulltrace.web.socket_executor")

DEFAULT_SOCKET = Path("/run/nulltrace-web/executor.sock")
DEFAULT_GRACE_S = 10.0  # без валидного ping (контракт §8)
POLL_INTERVAL_S = 0.5
ENGINE_FALLBACK = "web-executor"

# §4 пп. 4–7 и ошибки формы запроса: на первую доставленную попытку — задание не принято.
REFUSED_BEFORE_START = frozenset(
    {
        Wire.BAD_REQUEST,
        Wire.TOO_LARGE,
        Wire.SHUTTING_DOWN,
        Wire.CAPACITY_EXHAUSTED,
        Wire.BUSY,
        Wire.POLICY_UNSUPPORTED,
        Wire.STAND_MISMATCH,
        Wire.MANIFEST_MISMATCH,
        Wire.UNKNOWN_ROUTE,
        Wire.MODE_NOT_SUPPORTED,
        Wire.PLAN_MISMATCH,
        Wire.AREA_UNCONFIRMED,
        Wire.ENGINE_UNAVAILABLE,
    }
)


def wire_job(job: WebExecutionJob) -> Job:
    """Задание протокола v2 из задания backend: только `route_id` маршрутов (§3)."""
    return Job(
        audit_id=job.audit_id,
        mode=Mode(job.mode.value),
        stand_id=job.stand_id,
        manifest_digest=job.manifest_digest,
        policy_version=job.policy_version,
        plan_digest=job.plan_digest,
        route_ids=tuple(
            s.route_id for s in job.steps if s.role is PlanStepRole.ROUTE and s.route_id
        ),
        secret_slot=job.secret_slot,
    )


def socket_call(path: Path) -> Call:
    def call(request: Request, audit_id: uuid.UUID | None) -> Reply:
        try:
            return transport.call(path, request, audit_id)
        except (TransportError, ReplyError):
            raise
        except Exception as exc:  # D1: непредвиденный сбой транспорта — неопределённость
            raise TransportError(type(exc).__name__) from None

    return call


class SocketWebExecutor:
    def __init__(
        self,
        call: Call | None = None,
        socket_path: Path = DEFAULT_SOCKET,
        poll_interval_s: float = POLL_INTERVAL_S,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._call = call or socket_call(socket_path)
        self._poll = poll_interval_s
        self._sleep = sleep
        self._clock = clock
        self._lock = threading.Lock()
        self._grace = DEFAULT_GRACE_S
        self._engine = ENGINE_FALLBACK

    # --- сведения исполнителя ------------------------------------------------------------------

    @property
    def engine_version(self) -> str:
        with self._lock:
            return self._engine

    @property
    def stop_grace_s(self) -> float:
        with self._lock:
            return self._grace

    def _ping(self) -> Reply | None:
        reply = safe_call(self._call, Ping(), None)
        if reply is not None and reply.ok:
            with self._lock:  # значения последнего валидного ping (декодер проверил 1–60)
                self._grace = float(reply.fields["stop_grace_s"])
                self._engine = str(reply.fields["engine_version"])[:64]
        return reply

    def available(self) -> bool:
        reply = self._ping()
        return reply is not None and reply.ok and reply.fields["available"] is True

    # --- допуск ----------------------------------------------------------------------------------

    def admit(self, request: AdmitRequest) -> AdmitResult:
        reply = safe_call(
            self._call,
            Admit(
                revision_id=request.revision_id,
                stand_id=request.stand_id,
                manifest_digest=request.manifest_digest,
                policy_version=request.policy_version,
                route_ids=request.route_ids,
            ),
            None,
        )
        if reply is None or not reply.ok:
            code = "EXECUTOR_UNAVAILABLE" if reply is None else str(reply.error)
            log.warning("revision %s: admit not answered: %s", request.revision_id, code)
            return AdmitResult(admitted=False, reason="EXECUTOR_UNAVAILABLE")
        admitted = reply.fields["admitted"] is True
        log.info(
            "revision %s: admit %s, reason %s, ticket %s",
            request.revision_id,
            "accepted" if admitted else "refused",
            reply.fields["reason"],
            reply.fields["ticket_id"],
        )
        reason = reply.fields["reason"]
        return AdmitResult(admitted=admitted, reason=None if admitted else str(reason))

    # --- выполнение ------------------------------------------------------------------------------

    def _result(self, outcome: ExecutionOutcome, code: ErrorCode | None = None) -> ExecutionResult:
        return ExecutionResult(outcome, self.engine_version, code)

    def execute(self, job: WebExecutionJob, stop: threading.Event) -> ExecutionResult:
        aid = job.audit_id
        wire = wire_job(job)
        instance: uuid.UUID | None = None  # адресат задания
        accepted = False  # адресат сообщил состояние задания (приём, повтор или «надгробие»)
        submit_sent = False
        ever_uncertain = False  # была попытка submit без достоверного ответа
        ambiguous = False  # отказ после неопределённой попытки: сначала stop (ревью PR #6)
        stop_sent = False
        gone: ExecutionResult | None = None  # адресат завершён; ждём чистый новый экземпляр (E1)
        while True:
            if gone is not None:
                assert instance is not None  # noqa: S101 - адресат известен
                if self._clean_elsewhere(instance):
                    return gone
                self._sleep(self._poll)
                continue
            if instance is None:
                if stop.is_set():
                    return self._result(ExecutionOutcome.STOPPED)  # submit не отправлялся
                ping = self._ping()
                if ping is None or not ping.ok or ping.fields["available"] is not True:
                    self._sleep(self._poll)
                    continue
                if ping.fields["stand_id"] != job.stand_id:
                    log.warning("audit %s: executor serves another stand", aid)
                    return self._result(ExecutionOutcome.FAILED, ErrorCode.EXECUTOR_START_FAILED)
                instance = ping.instance
            if not accepted:
                if stop.is_set() or ambiguous:
                    res = stop_once(self._call, instance, aid)
                    if res.verdict is Verdict.INSTANCE_CHANGED:
                        if not submit_sent:
                            return self._result(ExecutionOutcome.STOPPED)
                        gone = self._result(ExecutionOutcome.FAILED, ErrorCode.AUDIT_INTERRUPTED)
                        continue
                    if res.state is not None:  # состояние у адресата: «надгробие» или остановка
                        stop_sent = accepted = True
                        continue
                    self._sleep(self._poll)
                    continue
                submit_sent = True
                reply = safe_call(self._call, Submit(instance, wire), aid)
                if reply is None:
                    ever_uncertain = True
                    self._sleep(self._poll)
                    continue
                if reply.instance != instance:  # адресат завершён; повторной отправки нет (C1)
                    log.warning("audit %s: addressed executor instance is gone", aid)
                    code = ErrorCode.AUDIT_INTERRUPTED if ever_uncertain else None
                    gone = self._result(
                        ExecutionOutcome.FAILED, code or ErrorCode.EXECUTOR_START_FAILED
                    )
                    continue
                if reply.ok:
                    accepted = True
                    log.info(
                        "audit %s: submit %s, ticket %s",
                        aid,
                        "duplicate" if reply.fields["duplicate"] else "accepted",
                        reply.fields["ticket_id"],
                    )
                    continue
                if reply.error is Wire.INTERNAL:  # могло произойти после приёма (V2-05)
                    ever_uncertain = True
                    self._sleep(self._poll)
                    continue
                if reply.error in REFUSED_BEFORE_START and not ever_uncertain:
                    log.warning("audit %s: executor refused job: %s", aid, reply.error)
                    return self._result(ExecutionOutcome.FAILED, ErrorCode.EXECUTOR_START_FAILED)
                log.warning("audit %s: ambiguous refusal: %s", aid, reply.error)
                ambiguous = True
                self._sleep(self._poll)
                continue
            if (stop.is_set() or ambiguous) and not stop_sent:
                res = stop_once(self._call, instance, aid)
                if res.verdict is Verdict.INSTANCE_CHANGED:
                    gone = self._result(ExecutionOutcome.FAILED, ErrorCode.AUDIT_INTERRUPTED)
                    continue
                # V2-12: принятием остановки считается только ответ адресата с состоянием задания;
                # отказ операции (`BAD_REQUEST`, `TOO_LARGE`) и неопределённость — повтор `stop`.
                stop_sent = res.state is not None
                if not stop_sent:
                    log.warning("audit %s: stop not accepted (%s), will retry", aid, res.verdict)
            status = safe_call(self._call, Addressed("status", instance, aid), aid)
            verdict = classify(instance, status)
            if verdict is Verdict.INSTANCE_CHANGED:
                log.warning("audit %s: executor instance changed, job interrupted", aid)
                gone = self._result(ExecutionOutcome.FAILED, ErrorCode.AUDIT_INTERRUPTED)
                continue
            if verdict is Verdict.TERMINAL:
                final = safe_call(self._call, Addressed("result", instance, aid), aid)
                if final is not None and final.instance == instance and final.ok:
                    if (
                        ambiguous
                        and final.fields["outcome"] == State.STOPPED.value
                        and not (stop.is_set())
                    ):
                        return self._result(  # остановка подтверждена: задание не выполнялось
                            ExecutionOutcome.FAILED, ErrorCode.EXECUTOR_START_FAILED
                        )
                    return self._finish(aid, final)
            self._sleep(self._poll)

    def _finish(self, aid: uuid.UUID, final: Reply) -> ExecutionResult:
        outcome = final.fields["outcome"]
        # Итог исполнителя (без данных стенда); COMPLETED до T-028/T-029 — EXECUTOR_ERROR (§9).
        log.info(
            "audit %s: executor result %s/%s, steps %s/%s",
            aid,
            outcome,
            final.fields["error_code"],
            final.fields["steps_done"],
            final.fields["steps_total"],
        )
        if outcome == State.COMPLETED.value:
            return self._result(ExecutionOutcome.COMPLETED)
        if outcome == State.STOPPED.value:
            return self._result(ExecutionOutcome.STOPPED)
        code = final.fields["error_code"]
        mapped = ErrorCode.AUDIT_TIMEOUT if code == "TIMEOUT" else ErrorCode.EXECUTOR_ERROR
        return self._result(ExecutionOutcome.FAILED, mapped)

    def _clean_elsewhere(self, gone_instance: uuid.UUID) -> bool:
        """Новый экземпляр (не адресат) готов и чист (E1)."""
        ping = self._ping()
        return (
            ping is not None
            and ping.ok
            and ping.instance != gone_instance
            and ping.fields["available"] is True
        )

    # --- восстановление ------------------------------------------------------------------------

    def confirm_not_running(self, audit_id: uuid.UUID, stand_id: str) -> bool:
        """Recovery (§11.1): `ping` → `available: true` и стенд аудита → `stop` этому экземпляру;
        True — только конечное состояние у него до `stop_grace_s`. Иной стенд, недоступность,
        неопределённость — False (аудит RUNNING, блокировка сохраняется)."""
        deadline = self._clock() + self.stop_grace_s
        while True:
            result = recover_stop(self._call, audit_id, stand_id)
            if result.confirmed:
                log.info("audit %s: stop confirmed by executor %s", audit_id, result.instance)
                return True
            if self._clock() >= deadline:
                return False
            self._sleep(self._poll)
