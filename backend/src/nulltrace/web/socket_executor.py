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
`EXECUTOR_ERROR` (`TIMEOUT` исполнителя — `AUDIT_TIMEOUT`; `ANALYSIS_FAILED` и `LIMIT_EXCEEDED` —
те же коды, ред. 4 §8.6); код исполнителя — в журнале.

`COMPLETED` (T-028 ред. 4 §6, §8): сводка `result.observations` сверяется с заданием и `ping`
адресата; страницы `observations` 0…P−1 загружаются по порядку только у адресата (сбой обмена и
`INTERNAL` — повтор той же страницы, общий срок `LOAD_DEADLINE_S`); затем `observations.verify`
(схема, байты, жадность, порядок, счётчики, digest) и семантика плана (`S.i` — i-й шаг `ROUTE`
задания: `route_id`, метод, шаблон). Любое нарушение, смена экземпляра, `EXPIRED` —
`FAILED/ANALYSIS_FAILED`; сигнал остановки до следующего запроса — `STOPPED`, загруженное
отбрасывается. Остановка исполнителя уже подтверждена конечным `result` (D-017). Проверенный
снимок возвращается в `WebSnapshot` (T-029: нормализация и запись — `AuditRunner`); в журнал —
только сводка.
"""

from __future__ import annotations

import dataclasses
import logging
import threading
import time
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any, Protocol

from nulltrace_webcore import observations as obs
from nulltrace_webcore import transport
from nulltrace_webcore.client import Verdict, classify, recover_stop, safe_call, stop_once
from nulltrace_webcore.protocol import (
    IO_TIMEOUT_S,
    Addressed,
    Admit,
    FrameError,
    Job,
    Mode,
    ObservationsPage,
    Ping,
    Reply,
    ReplyError,
    Request,
    State,
    Submit,
)
from nulltrace_webcore.protocol import ErrorCode as Wire
from nulltrace_webcore.stopsignal import revoked_event
from nulltrace_webcore.transport import TransportError

from nulltrace.analysis.web_normalization import plan_format
from nulltrace.audits.executor import ExecutionOutcome, ExecutionResult, WebSnapshot
from nulltrace.core.errors import ErrorCode
from nulltrace.db.models import AuditMode, PlanStepRole, SessionState
from nulltrace.web.executor import AdmitRequest, AdmitResult, WebExecutionJob, WebJobStep

log = logging.getLogger("nulltrace.web.socket_executor")

DEFAULT_SOCKET = Path("/run/nulltrace-web/executor.sock")
DEFAULT_GRACE_S = 10.0  # без валидного ping (контракт §8)
POLL_INTERVAL_S = 0.5
ENGINE_FALLBACK = "web-executor"
LOAD_DEADLINE_S = 60.0  # общий срок загрузки страниц `observations` (ред. 4 §6)

# Код `FAILED` исполнителя → код backend (ред. 4 §8.6); прочие — `EXECUTOR_ERROR`.
RESULT_CODES = {
    "TIMEOUT": ErrorCode.AUDIT_TIMEOUT,
    "ANALYSIS_FAILED": ErrorCode.ANALYSIS_FAILED,
    "LIMIT_EXCEEDED": ErrorCode.LIMIT_EXCEEDED,
    "AUTH_FAILED": ErrorCode.AUTH_FAILED,
}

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


def snapshot_steps(job: WebExecutionJob) -> tuple[WebJobStep, ...]:
    """Шаги снимка: `S.i` — позиция здесь. BLACK_BOX — маршруты, GRAY_BOX — весь план (T-030)."""
    return job.steps if job.mode is AuditMode.GRAY_BOX else route_steps(job)


def route_steps(job: WebExecutionJob) -> tuple[WebJobStep, ...]:
    """Шаги `ROUTE` задания в порядке `route_ids` (§3)."""
    return tuple(s for s in job.steps if s.role is PlanStepRole.ROUTE and s.route_id)


def _session(final: Reply) -> SessionState | None:
    """`result.session_state`. «Надгробие» (0 шагов) задание не выполняло — `NOT_OPENED`."""
    value = final.fields["session_state"]
    if value is not None:
        return SessionState(value)
    return SessionState.NOT_OPENED if final.fields["steps_total"] == 0 else None


class _RejectedError(Exception):
    """Снимок не принят (ред. 4 §6, §8): причина — из закрытого перечня, без данных."""


def wire_job(job: WebExecutionJob) -> Job:
    """Задание протокола v2 из задания backend: только `route_id` маршрутов (§3)."""
    return Job(
        audit_id=job.audit_id,
        mode=Mode(job.mode.value),
        stand_id=job.stand_id,
        manifest_digest=job.manifest_digest,
        policy_version=job.policy_version,
        plan_digest=job.plan_digest,
        route_ids=tuple(s.route_id for s in route_steps(job) if s.route_id),
        secret_slot=job.secret_slot,
    )


class TimedCall(Protocol):
    """`Call` с необязательным сроком обмена (WZB-01): `timeout_s` — абсолютный срок всего вызова
    (соединение, отправка, чтение кадра) в транспорте; без него — `IO_TIMEOUT_S`."""

    def __call__(
        self, request: Request, audit_id: uuid.UUID | None, /, timeout_s: float = IO_TIMEOUT_S
    ) -> Reply: ...


def socket_call(path: Path) -> TimedCall:
    def call(
        request: Request, audit_id: uuid.UUID | None, timeout_s: float = IO_TIMEOUT_S
    ) -> Reply:
        try:
            return transport.call(path, request, audit_id, timeout_s=timeout_s)
        except (TransportError, ReplyError):
            raise
        except Exception as exc:  # D1: непредвиденный сбой транспорта — неопределённость
            raise TransportError(type(exc).__name__) from None

    return call


class SocketWebExecutor:
    def __init__(
        self,
        call: TimedCall | None = None,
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

    def _result(
        self,
        outcome: ExecutionOutcome,
        code: ErrorCode | None = None,
        session: SessionState | None = None,
    ) -> ExecutionResult:
        return ExecutionResult(outcome, self.engine_version, code, session_state=session)

    def execute(self, job: WebExecutionJob, stop: threading.Event) -> ExecutionResult:
        """T-030 §4: у GRAY_BOX состояние сессии есть всегда; не доказано — `NOT_TERMINATED`."""
        result = self._execute(job, stop)
        if job.mode is not AuditMode.GRAY_BOX:
            return dataclasses.replace(result, session_state=None)
        if result.session_state is None:
            return dataclasses.replace(result, session_state=SessionState.NOT_TERMINATED)
        return result

    def _execute(self, job: WebExecutionJob, stop: threading.Event) -> ExecutionResult:
        never = SessionState.NOT_OPENED  # задание не принималось: запросов не было
        revoked = revoked_event(stop)
        aid = job.audit_id
        wire = wire_job(job)
        instance: uuid.UUID | None = None  # адресат задания
        engine = ENGINE_FALLBACK  # `ping.engine_version` адресата (ред. 4 §8.1)
        accepted = False  # адресат сообщил состояние задания (приём, повтор или «надгробие»)
        submit_sent = False
        ever_uncertain = False  # была попытка submit без достоверного ответа
        ambiguous = False  # отказ после неопределённой попытки: сначала stop (ревью PR #6)
        stop_sent = ""  # принятая адресатом операция: "stop" или "revoke" (T-030 §4)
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
                    return self._result(ExecutionOutcome.STOPPED, None, never)  # не отправлялся
                ping = self._ping()
                if ping is None or not ping.ok or ping.fields["available"] is not True:
                    self._sleep(self._poll)
                    continue
                if ping.fields["stand_id"] != job.stand_id:
                    log.warning("audit %s: executor serves another stand", aid)
                    return self._result(
                        ExecutionOutcome.FAILED, ErrorCode.EXECUTOR_START_FAILED, never
                    )
                instance, engine = ping.instance, str(ping.fields["engine_version"])
            if not accepted:
                if stop.is_set() or ambiguous:
                    op = "revoke" if revoked.is_set() else "stop"
                    res = stop_once(self._call, instance, aid, op)
                    if res.verdict is Verdict.INSTANCE_CHANGED:
                        if not submit_sent:
                            return self._result(ExecutionOutcome.STOPPED, None, never)
                        gone = self._result(ExecutionOutcome.FAILED, ErrorCode.AUDIT_INTERRUPTED)
                        continue
                    if res.state is not None:  # состояние у адресата: «надгробие» или остановка
                        stop_sent, accepted = op, True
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
                        ExecutionOutcome.FAILED,
                        code or ErrorCode.EXECUTOR_START_FAILED,
                        None if ever_uncertain else never,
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
                    return self._result(
                        ExecutionOutcome.FAILED, ErrorCode.EXECUTOR_START_FAILED, never
                    )
                log.warning("audit %s: ambiguous refusal: %s", aid, reply.error)
                ambiguous = True
                self._sleep(self._poll)
                continue
            op = "revoke" if revoked.is_set() else "stop"  # отзыв может прийти и после stop
            if (stop.is_set() or ambiguous) and stop_sent not in (op, "revoke"):
                res = stop_once(self._call, instance, aid, op)
                if res.verdict is Verdict.INSTANCE_CHANGED:
                    gone = self._result(ExecutionOutcome.FAILED, ErrorCode.AUDIT_INTERRUPTED)
                    continue
                # V2-12: принятием остановки считается только ответ адресата с состоянием задания;
                # отказ операции (`BAD_REQUEST`, `TOO_LARGE`) и неопределённость — повтор `stop`.
                stop_sent = op if res.state is not None else stop_sent
                if res.state is None:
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
                            ExecutionOutcome.FAILED,
                            ErrorCode.EXECUTOR_START_FAILED,
                            _session(final),
                        )
                    return self._finish(job, instance, engine, final, stop)
            self._sleep(self._poll)

    def _finish(
        self,
        job: WebExecutionJob,
        instance: uuid.UUID,
        engine: str,
        final: Reply,
        stop: threading.Event,
    ) -> ExecutionResult:
        aid = job.audit_id
        outcome = final.fields["outcome"]
        # Итог исполнителя (без данных стенда); COMPLETED — после проверки снимка (ред. 4 §6).
        log.info(
            "audit %s: executor result %s/%s, steps %s/%s",
            aid,
            outcome,
            final.fields["error_code"],
            final.fields["steps_done"],
            final.fields["steps_total"],
        )
        session = _session(final)
        if outcome == State.COMPLETED.value:
            try:
                result = self._observations(
                    job, instance, engine, final.fields["observations"], stop, session
                )
                return dataclasses.replace(result, session_state=session)
            except _RejectedError as exc:
                log.warning("audit %s: observations rejected: %s", aid, exc)
                return self._result(ExecutionOutcome.FAILED, ErrorCode.ANALYSIS_FAILED, session)
        if outcome == State.STOPPED.value:
            return self._result(ExecutionOutcome.STOPPED, None, session)
        code = final.fields["error_code"]
        return self._result(
            ExecutionOutcome.FAILED, RESULT_CODES.get(code, ErrorCode.EXECUTOR_ERROR), session
        )

    def _observations(
        self,
        job: WebExecutionJob,
        instance: uuid.UUID,
        engine: str,
        summary: dict[str, Any],
        stop: threading.Event,
        session: SessionState | None,
    ) -> ExecutionResult:
        """Ред. 4 §6, §8.1, §8.4, §8.5: загрузка и проверка снимка; отказ — `_RejectedError`.
        Форма сводки (`format`, `zap_version` 2.17.1, диапазоны, `steps` = `steps_total`) проверена
        декодером `result`."""
        aid = job.audit_id
        planned = snapshot_steps(job)
        fmt = plan_format(s.role for s in job.steps)
        if summary["format"] != fmt:
            raise _RejectedError("format")
        if summary["plan_digest"] != job.plan_digest:
            raise _RejectedError("plan_digest")
        if summary["engine_version"] != engine:
            raise _RejectedError("engine_version")
        if summary["steps"] != len(planned):
            raise _RejectedError("steps")
        deadline = self._clock() + LOAD_DEADLINE_S  # WZB-01: один абсолютный срок загрузки
        pages: list[list[Any]] = []
        for page in range(summary["pages"]):
            while True:
                if stop.is_set():  # §8.5: до следующего запроса; загруженное отбрасывается
                    return self._load_stopped(aid)
                remaining = deadline - self._clock()
                if remaining <= 0:  # срок истёк — очередная операция не начинается
                    raise _RejectedError("load deadline")
                try:
                    reply: Reply | None = self._call(
                        ObservationsPage(aid, page), aid, timeout_s=min(IO_TIMEOUT_S, remaining)
                    )
                except (TransportError, FrameError):
                    reply = None  # сбой обмена — повтор той же страницы тому же экземпляру
                except ReplyError:
                    raise _RejectedError("page schema") from None
                if self._clock() >= deadline:  # ответ после срока не принимается
                    raise _RejectedError("load deadline")
                if reply is None or (not reply.ok and reply.error is Wire.INTERNAL):
                    self._sleep(min(self._poll, max(deadline - self._clock(), 0.0)))
                    continue
                if reply.instance != instance:
                    raise _RejectedError("instance changed")
                if not reply.ok:
                    raise _RejectedError(str(reply.error))  # EXPIRED, NOT_FOUND, NO_OBSERVATIONS, …
                f = reply.fields
                if (f["page"], f["pages"], f["digest"]) != (
                    page,
                    summary["pages"],
                    summary["digest"],
                ):
                    raise _RejectedError("page binding")
                pages.append(f["items"])
                break
            if stop.is_set():  # WZB-02: остановка во время передачи страницы
                return self._load_stopped(aid)
        header = obs.Header(aid, job.plan_digest, engine, format=fmt)
        try:
            items = obs.verify(
                header, summary["steps"], summary["findings"], summary["digest"], pages
            )
        except obs.ObservationsError as exc:
            raise _RejectedError(str(exc)) from None
        for item, step in zip(items, planned, strict=False):  # первые N — `S` (проверено verify)
            if (item.get("rl", obs.ROUTE), item["rid"], item["m"], item["tp"]) != (
                step.role.value,
                step.route_id,
                step.method,
                step.path_template,
            ):
                raise _RejectedError("plan")
            if step.role is PlanStepRole.AUTH_POST_LOGOUT_VERIFY and (
                item["s"] == step.expected_status
            ) != (session is SessionState.TERMINATED):
                raise _RejectedError("session state")
        if stop.is_set():  # WZB-02: непосредственно перед успешным возвратом
            return self._load_stopped(aid)
        log.info(
            "audit %s: observations verified: steps %s, findings %s, pages %s",
            aid,
            summary["steps"],
            summary["findings"],
            summary["pages"],
        )
        snapshot = WebSnapshot(
            job.plan_digest,
            engine,
            obs.ZAP_VERSION,
            summary["digest"],
            tuple(obs.canonical_item(item) for item in items),
            fmt,
        )
        result = self._result(ExecutionOutcome.COMPLETED)
        return dataclasses.replace(result, observations=snapshot)

    def _load_stopped(self, aid: uuid.UUID) -> ExecutionResult:
        """§8.5: загруженное отбрасывается; `stop` исполнителю не нужен (`result` конечен)."""
        log.info("audit %s: observations load stopped", aid)
        return self._result(ExecutionOutcome.STOPPED)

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

    def confirm_not_running(
        self, audit_id: uuid.UUID, stand_id: str, *, revoked: bool = False
    ) -> bool:
        """Recovery (§11.1): `ping` → `available: true` и стенд аудита → `stop` этому экземпляру;
        True — только конечное состояние у него до `stop_grace_s`. Иной стенд, недоступность,
        неопределённость — False (аудит RUNNING, блокировка сохраняется)."""
        deadline = self._clock() + self.stop_grace_s
        while True:
            result = recover_stop(self._call, audit_id, stand_id, "revoke" if revoked else "stop")
            if result.confirmed:
                log.info("audit %s: stop confirmed by executor %s", audit_id, result.instance)
                return True
            if self._clock() >= deadline:
                return False
            self._sleep(self._poll)
