"""Супервизор выполнения аудита внутри управляющего процесса backend.

Слот выполнения один (REQ-004). Главная гарантия «не более одного RUNNING» — частичный уникальный
индекс SQLite; слот в памяти — защита внутри процесса. Межпроцессную защиту даёт блокировка
управляющего процесса (`core.process_lock`): MVP — один управляющий процесс и один worker.

Состояния слота:
- свободен;
- зарезервирован (до запуска супервизора; можно освободить только через `release_unstarted`);
- выполняется;
- финализация (итог выбран; отмена больше невозможна);
- **заблокирован** — итог не удалось надёжно записать или состояние запуска неизвестно.
  Слот не освобождается до перезапуска backend. При перезапуске recovery переводит RUNNING в
  FAILED/AUDIT_INTERRUPTED после подтверждения исполнителя (`ARCHITECTURE.md` §7).

Синхронизация остановки (A4). Под одной блокировкой фиксируются: причина остановки
(CANCEL, TIMEOUT, SHUTDOWN — побеждает первая), факт возврата исполнителя (`done`)
и начало финализации.
Отмена принимается, только пока исполнитель не вернул результат, остановка не запрошена по другой
причине и финализация не началась. Иначе отмена отклоняется, и ложного 202 нет.

Отзыв области веб-цели (T-026, REQ-110). Отзыв, зафиксированный в БД до терминального commit,
приоритетнее любого итога (в том числе отмены): первый оператор транзакции финализации —
`revoked_final_update` (`nulltrace.web.revocation`), он и решает итог под блокировкой записи
SQLite. Признак `StopReason.SCOPE_REVOKED` в памяти нужен только для запроса остановки исполнителя.
Точка допуска запуска веб-задания (ревью T-026 #2, M1a) — непосредственно перед созданием рабочего
потока: runner читает **сохранённый** статус ревизии плана короткой транзакцией (без удержания во
время выполнения). Не APPROVED — исполнитель не вызывается, итог FAILED/SCOPE_REVOKED; ошибка
чтения — fail-closed, исполнитель не вызывается, итог FAILED/EXECUTOR_START_FAILED (зафиксированный
отзыв всё равно победит в транзакции итога). Так закрыт промежуток «REVOKED зафиксирован,
`request_revoke` ещё не вызван». Гонка между этой проверкой и внешней отправкой задания —
транспортная гарантия T-027 (уже выставленный stop, поздний submit, подтверждение остановки,
tombstone по D-017).

Транзакция SQLite во время выполнения не удерживается. Частичные результаты не сохраняются.
Наблюдения анализа (T-015) записываются в той же транзакции, что и переход RUNNING → COMPLETED:
либо аудит COMPLETED вместе со всеми endpoint и находками, либо ничего. Если записать наблюдения
не удалось, аудит завершается FAILED/EXECUTOR_ERROR без данных — успешного аудита без результатов
нет. Веб-аудит (T-029): проверенный снимок сверяется с сохранённым планом и нормализуется
(`nulltrace-norm/2`); снимок, наблюдения шагов и находки записываются той же транзакцией. Нарушение
целостности или плана — FAILED/ANALYSIS_FAILED без данных.
В журналы пишутся только идентификаторы, статусы, коды и имена типов исключений — без их текста.
"""

from __future__ import annotations

import enum
import logging
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime

from nulltrace_webcore.stopsignal import StopSignal
from sqlalchemy import CursorResult, insert, select, update
from sqlalchemy.orm import Session, sessionmaker

from nulltrace.analysis.normalization import NormalizationError, normalize
from nulltrace.analysis.schemas import NormalizedResult
from nulltrace.analysis.web_normalization import normalize_snapshot
from nulltrace.audits.executor import (
    AuditExecutor,
    ExecutionJob,
    ExecutionOutcome,
    ExecutionResult,
    Observations,
    StepEndpoint,
    WebSnapshot,
)
from nulltrace.audits.web_records import plan_steps
from nulltrace.core.errors import AUDIT_RESULT_CODES, AppError, ErrorCode
from nulltrace.db.engine import session_scope
from nulltrace.db.models import (
    Audit,
    AuditMode,
    AuditPlan,
    AuditStatus,
    Base,
    Endpoint,
    Finding,
    FindingOccurrence,
    ScopePolicyRevision,
    ScopeStatus,
    SessionState,
    Target,
    TargetType,
    WebObservationSnapshot,
    WebSessionOutcome,
    WebStepObservation,
)
from nulltrace.db.types import finish_time_expr, utcnow
from nulltrace.lab.registry import get_profile
from nulltrace.web.executor import UnavailableWebExecutor, WebAuditExecutor, WebExecutionJob
from nulltrace.web.revocation import revoked_final_update

log = logging.getLogger("nulltrace.audits.runner")


class StopReason(enum.StrEnum):
    CANCEL = "CANCEL"
    TIMEOUT = "TIMEOUT"
    SHUTDOWN = "SHUTDOWN"
    SCOPE_REVOKED = "SCOPE_REVOKED"  # область веб-цели отозвана (REQ-110, T-026)


class CancelOutcome(enum.StrEnum):
    ACCEPTED = "ACCEPTED"  # запрос остановки принят (или уже был принят ранее)
    TOO_LATE = "TOO_LATE"  # исполнитель уже вернул результат / выбрана другая причина / финализация
    NOT_ACTIVE = "NOT_ACTIVE"  # этот аудит не выполняется в данном процессе


@dataclass
class _ActiveRun:
    audit_id: uuid.UUID
    stop: StopSignal = field(default_factory=StopSignal)
    reason: StopReason | None = None
    launched: bool = False
    done: bool = False
    finalizing: bool = False


@dataclass(frozen=True, slots=True)
class Finalization:
    status: AuditStatus
    error_code: ErrorCode | None


type _RowList = list[dict[str, object]]
type _Rows = list[tuple[type[Base], _RowList]]  # таблицы в порядке вставки


def registered_endpoints(profile_id: str, mode: str) -> frozenset[tuple[str, str]]:
    """Зарегистрированные (метод, путь) шагов профиля и режима; пусто — профиль неизвестен."""
    profile = get_profile(profile_id)
    steps = profile.expected_steps(mode) if profile is not None else None
    return frozenset((st.method, st.path) for st in steps or ())


def decide_final_state(
    reason: StopReason | None, result: ExecutionResult | None, crashed: bool
) -> Finalization:
    """Итоговый статус по зафиксированной причине остановки и результату исполнителя.

    Если причина остановки была зафиксирована до возврата исполнителя, она определяет итог,
    даже если исполнитель параллельно успел вернуть COMPLETED.
    """
    if reason is StopReason.CANCEL:
        return Finalization(AuditStatus.CANCELLED, None)
    if reason is StopReason.TIMEOUT:
        return Finalization(AuditStatus.FAILED, ErrorCode.AUDIT_TIMEOUT)
    if reason is StopReason.SHUTDOWN:
        return Finalization(AuditStatus.FAILED, ErrorCode.AUDIT_INTERRUPTED)
    if reason is StopReason.SCOPE_REVOKED:
        return Finalization(AuditStatus.FAILED, ErrorCode.SCOPE_REVOKED)
    if crashed or result is None:
        return Finalization(AuditStatus.FAILED, ErrorCode.EXECUTOR_ERROR)
    if result.outcome is ExecutionOutcome.COMPLETED:
        return Finalization(AuditStatus.COMPLETED, None)
    if result.outcome is ExecutionOutcome.FAILED and result.error_code in AUDIT_RESULT_CODES:
        return Finalization(AuditStatus.FAILED, result.error_code)
    return Finalization(AuditStatus.FAILED, ErrorCode.EXECUTOR_ERROR)


class AuditRunner:
    def __init__(
        self,
        executor: AuditExecutor,
        factory: sessionmaker[Session],
        timeout_s: float,
        clock: Callable[[], datetime] = utcnow,
        finalize_attempts: int = 3,
        retry_delay_s: float = 0.2,
        web_executor: WebAuditExecutor | None = None,
        web_seal_s: float = 0.0,
    ) -> None:
        self.executor = executor
        # Веб-исполнитель (T-026: только контракт и тестовый исполнитель; реальный — T-027).
        # Веб-задание никогда не передаётся лабораторному исполнителю.
        self.web_executor: WebAuditExecutor = web_executor or UnavailableWebExecutor()
        self._factory = factory
        self._timeout_s = timeout_s
        # S_seal (T-028 §28.7.14): ожидание печати области исполнителем — отдельно от срока прогона.
        self._web_seal_s = web_seal_s
        self._clock = clock
        self._finalize_attempts = finalize_attempts
        self._retry_delay_s = retry_delay_s
        self._lock = threading.Lock()
        self._active: _ActiveRun | None = None
        self._blocked: uuid.UUID | None = None
        self._closing = False
        self._idle = threading.Event()
        self._idle.set()
        # Точки для детерминированных тестов гонок: после выбора итога, до записи в БД;
        # внутри транзакции финализации, после UPDATE, до commit.
        self.before_finalize: Callable[[uuid.UUID], None] | None = None
        self.before_final_commit: Callable[[uuid.UUID], None] | None = None
        # Аудиты, итог которых в транзакции заменён на SCOPE_REVOKED (для журнала итога).
        self._revoked_on_final: set[uuid.UUID] = set()
        # Состояние тестовой сессии GRAY_BOX для транзакции итога (T-030); BLACK_BOX — нет записи.
        self._sessions: dict[uuid.UUID, SessionState] = {}

    # --- состояние ----------------------------------------------------------------------------

    @property
    def blocked_audit_id(self) -> uuid.UUID | None:
        with self._lock:
            return self._blocked

    def active_audit_id(self) -> uuid.UUID | None:
        with self._lock:
            return None if self._active is None else self._active.audit_id

    def wait_idle(self, timeout: float | None = None) -> bool:
        return self._idle.wait(timeout)

    # --- слот ----------------------------------------------------------------------------------

    def reserve(self, audit_id: uuid.UUID) -> None:
        """Зарезервировать слот или поднять AppError с причиной отказа."""
        with self._lock:
            if self._closing:
                raise AppError(ErrorCode.CONTROLLER_NOT_READY)
            if self._blocked is not None:
                raise AppError(ErrorCode.CONTROLLER_BLOCKED)
            if self._active is not None:
                raise AppError(ErrorCode.AUDIT_ALREADY_RUNNING)
            self._active = _ActiveRun(audit_id=audit_id)
            self._idle.clear()

    def release_unstarted(self, audit_id: uuid.UUID) -> None:
        """Освободить слот, когда достоверно известно, что исполнитель не запускался."""
        with self._lock:
            run = self._active
            if run is None or run.audit_id != audit_id or run.launched:
                return
            if self._blocked == audit_id:
                return
            self._active = None
            self._idle.set()

    def mark_blocked(self, audit_id: uuid.UUID) -> None:
        """Состояние задания не подтверждено: слот остаётся занятым до перезапуска backend."""
        with self._lock:
            self._blocked = audit_id
        log.error("audit %s: controller blocked; restart backend to recover", audit_id)

    # --- запуск, отмена, завершение ------------------------------------------------------------

    def launch(self, job: ExecutionJob | WebExecutionJob) -> None:
        """Запустить супервизор. Если поток супервизора не создан, исполнитель точно не запущен."""
        with self._lock:
            run = self._active
            if run is None or run.audit_id != job.audit_id or run.launched:
                raise RuntimeError("slot is not reserved for this audit")
            supervisor = threading.Thread(
                target=self._supervise, args=(run, job), name=f"audit-{job.audit_id}", daemon=True
            )
            self._start_thread(supervisor)  # исключение → launched остаётся False
            run.launched = True

    def request_cancel(self, audit_id: uuid.UUID) -> CancelOutcome:
        with self._lock:
            run = self._active
            if run is None or run.audit_id != audit_id or not run.launched:
                return CancelOutcome.NOT_ACTIVE
            if run.reason is StopReason.CANCEL:
                return CancelOutcome.ACCEPTED
            if run.done or run.finalizing or run.reason is not None:
                return CancelOutcome.TOO_LATE
            run.reason = StopReason.CANCEL
            run.stop.set()
            return CancelOutcome.ACCEPTED

    def request_revoke(self, audit_id: uuid.UUID) -> CancelOutcome:
        """Остановка по отзыву области (REQ-110): итог FAILED/SCOPE_REVOKED после подтверждения.

        Действует и на зарезервированный, но ещё не запущенный слот: исполнитель получит уже
        выставленный запрос остановки. Если причина остановки уже выбрана (отмена, тайм-аут,
        shutdown) или идёт финализация — TOO_LATE, прежняя причина сохраняется.
        """
        with self._lock:
            run = self._active
            if run is None or run.audit_id != audit_id:
                return CancelOutcome.NOT_ACTIVE
            if run.reason is StopReason.SCOPE_REVOKED:
                return CancelOutcome.ACCEPTED
            if run.done or run.finalizing:
                return CancelOutcome.TOO_LATE
            run.stop.revoke()  # T-030 §4: и после отмены — новых запросов к стенду нет
            if run.reason is not None:
                return CancelOutcome.TOO_LATE
            run.reason = StopReason.SCOPE_REVOKED
            return CancelOutcome.ACCEPTED

    def is_cancel_requested(self, audit_id: uuid.UUID) -> bool:
        with self._lock:
            run = self._active
            return run is not None and run.audit_id == audit_id and run.reason is StopReason.CANCEL

    def shutdown(self, grace_s: float) -> bool:
        """Управляемая остановка: новые запуски запрещаются, активному заданию — запрос остановки.

        Возвращает True, если слот свободен (задание завершено и итог записан) за `grace_s`.
        False — остановка не подтверждена или итог не записан: аудит остаётся RUNNING в БД,
        его обработает recovery при следующем старте.
        """
        with self._lock:
            self._closing = True
            run = self._active
            if run is not None and run.launched and not run.finalizing and run.reason is None:
                run.reason = StopReason.SHUTDOWN
                run.stop.set()
            blocked = self._blocked is not None
        if blocked:
            return False
        return self._idle.wait(grace_s)

    # --- супервизор ----------------------------------------------------------------------------

    def _start_thread(self, thread: threading.Thread) -> None:
        """Точка инъекции ошибок создания потоков в тестах."""
        thread.start()

    def _type_matches(self, job: ExecutionJob | WebExecutionJob) -> bool:
        """Сохранённый тип цели — тип исполнителя задания: `EXTERNAL_SITE` не подходит ни одному."""
        web = isinstance(job, WebExecutionJob)
        with session_scope(self._factory) as s:
            stored = s.scalar(
                select(Target.target_type)
                .join(Audit, Audit.target_id == Target.id)
                .where(Audit.id == job.audit_id)
            )
        return stored is (TargetType.WEB_APPLICATION if web else TargetType.TRAINING_LAB)

    def _web_start_allowed(self, audit_id: uuid.UUID) -> bool:
        """Сохранённый статус ревизии плана веб-аудита — APPROVED (короткая транзакция чтения)."""
        with session_scope(self._factory) as s:
            status = s.scalar(
                select(ScopePolicyRevision.status)
                .join(AuditPlan, AuditPlan.revision_id == ScopePolicyRevision.id)
                .where(AuditPlan.audit_id == audit_id)
            )
        return status is ScopeStatus.APPROVED

    def _start_preemption(
        self, run: _ActiveRun, job: ExecutionJob | WebExecutionJob
    ) -> Finalization | None:
        """Точка допуска запуска: итог без вызова исполнителя или None — запускать."""
        if self._revoke_requested(run):
            return Finalization(AuditStatus.FAILED, ErrorCode.SCOPE_REVOKED)
        try:
            if not self._type_matches(job):
                log.error("audit %s: target type does not match the executor", job.audit_id)
                return Finalization(AuditStatus.FAILED, ErrorCode.EXECUTOR_START_FAILED)
            allowed = not isinstance(job, WebExecutionJob) or self._web_start_allowed(job.audit_id)
        except Exception as exc:
            log.warning(
                "audit %s: start admission check failed: %s", job.audit_id, type(exc).__name__
            )
            return Finalization(AuditStatus.FAILED, ErrorCode.EXECUTOR_START_FAILED)
        if not allowed:
            return Finalization(AuditStatus.FAILED, ErrorCode.SCOPE_REVOKED)
        if self._revoke_requested(run):  # запрос остановки мог прийти во время проверки
            return Finalization(AuditStatus.FAILED, ErrorCode.SCOPE_REVOKED)
        return None

    def _revoke_requested(self, run: _ActiveRun) -> bool:
        with self._lock:
            return run.reason is StopReason.SCOPE_REVOKED

    def _supervise(self, run: _ActiveRun, job: ExecutionJob | WebExecutionJob) -> None:
        preempted = self._start_preemption(run, job)
        if preempted is not None:
            # Исполнитель достоверно не запускался: отзыв зафиксирован или допуск не подтверждён.
            with self._lock:
                run.done = True
                run.finalizing = True
            log.info("audit %s: executor not started (%s)", job.audit_id, preempted.error_code)
            self._set_session(job, SessionState.NOT_OPENED)
            hook = self.before_finalize
            if hook is not None:
                hook(job.audit_id)
            self._complete(job.audit_id, preempted, None)
            return

        outcome: dict[str, object] = {}

        def work() -> None:
            try:
                if isinstance(job, WebExecutionJob):
                    outcome["result"] = self.web_executor.execute(job, run.stop)
                else:
                    outcome["result"] = self.executor.execute(job, run.stop)
            except Exception as exc:  # исполнитель не должен ронять супервизор
                outcome["crashed"] = True
                log.warning("audit %s: executor raised %s", job.audit_id, type(exc).__name__)
            finally:
                with self._lock:
                    run.done = True

        worker = threading.Thread(target=work, name=f"audit-worker-{job.audit_id}", daemon=True)
        try:
            self._start_thread(worker)
        except Exception as exc:
            # Рабочий поток не создан — исполнитель достоверно не запускался.
            log.warning("audit %s: worker start failed: %s", job.audit_id, type(exc).__name__)
            with self._lock:
                run.finalizing = True
            fin = Finalization(AuditStatus.FAILED, ErrorCode.EXECUTOR_START_FAILED)
            self._set_session(job, SessionState.NOT_OPENED)
            self._complete(job.audit_id, fin, None)
            return

        web = isinstance(job, WebExecutionJob)
        worker.join(self._timeout_s + (self._web_seal_s if web else 0.0))
        with self._lock:
            if not run.done and run.reason is None:
                run.reason = StopReason.TIMEOUT
                run.stop.set()
                log.warning("audit %s: timeout, stop requested", job.audit_id)
        # Подтверждение остановки — возврат исполнителя. Пока его нет, слот занят.
        worker.join()

        with self._lock:
            run.finalizing = True
            reason = run.reason
        result = outcome.get("result")
        session = result.session_state if isinstance(result, ExecutionResult) else None
        self._set_session(job, session or SessionState.NOT_TERMINATED)
        fin = decide_final_state(
            reason,
            result if isinstance(result, ExecutionResult) else None,
            bool(outcome.get("crashed")),
        )
        engine_version = (
            result.engine_version
            if isinstance(result, ExecutionResult) and result.engine_version
            else None
        )
        observations = (
            result.observations
            if isinstance(result, ExecutionResult) and fin.status is AuditStatus.COMPLETED
            else None
        )
        if (
            isinstance(job, WebExecutionJob)
            and fin.status is AuditStatus.COMPLETED
            and not isinstance(observations, WebSnapshot)
        ):
            # Веб-аудит без проверенного снимка не может быть COMPLETED (T-029): отказ без данных.
            log.error("audit %s: web result without verified snapshot", job.audit_id)
            fin, observations = PERSIST_FAILED, None
        hook = self.before_finalize
        if hook is not None:
            hook(job.audit_id)
        allowed = (
            frozenset()
            if isinstance(job, WebExecutionJob)
            else registered_endpoints(job.lab_profile_id, job.mode.value)
        )
        self._complete(job.audit_id, fin, engine_version, observations, allowed)

    def _set_session(self, job: ExecutionJob | WebExecutionJob, state: SessionState) -> None:
        if isinstance(job, WebExecutionJob) and job.mode is AuditMode.GRAY_BOX:
            with self._lock:
                self._sessions[job.audit_id] = state

    def _complete(
        self,
        audit_id: uuid.UUID,
        fin: Finalization,
        engine_version: str | None,
        observations: Observations | WebSnapshot | None = None,
        allowed: frozenset[tuple[str, str]] | None = None,
    ) -> None:
        if self._finalize(audit_id, fin, engine_version, observations, allowed):
            with self._lock:
                revoked = audit_id in self._revoked_on_final
                self._revoked_on_final.discard(audit_id)
                self._sessions.pop(audit_id, None)
            # Журнал сообщает сохранённый итог: в транзакции он мог быть заменён отзывом.
            stored = Finalization(AuditStatus.FAILED, ErrorCode.SCOPE_REVOKED) if revoked else fin
            log.info("audit %s finished: %s %s", audit_id, stored.status, stored.error_code or "")
            with self._lock:
                self._active = None
                self._idle.set()
        else:
            self.mark_blocked(audit_id)

    # --- финализация ---------------------------------------------------------------------------

    def _write_final(
        self,
        audit_id: uuid.UUID,
        values: dict[str, object],
        rows: _Rows | None = None,
    ) -> int:
        """Один атомарный UPDATE RUNNING → итог и вставка наблюдений в той же транзакции.

        Первый оператор транзакции — приоритет зафиксированного отзыва области (веб-аудит): если
        ревизия плана REVOKED, итог FAILED/SCOPE_REVOKED, наблюдения не записываются.
        Возвращает rowcount после успешного commit.
        """
        with self._lock:
            session = self._sessions.get(audit_id)
        with session_scope(self._factory) as s:
            revoked = s.execute(revoked_final_update(audit_id, self._clock()))
            if not isinstance(revoked, CursorResult):  # pragma: no cover
                raise TypeError("unexpected result type")
            if revoked.rowcount == 1:
                log.info("audit %s: scope revoked before final commit", audit_id)
                if session is not None:
                    s.add(WebSessionOutcome(audit_id=audit_id, session_state=session))
                    s.flush()
                self._before_final_commit(audit_id)
                with self._lock:
                    self._revoked_on_final.add(audit_id)
                return 1
            result = s.execute(
                update(Audit)
                .where(Audit.id == audit_id, Audit.status == AuditStatus.RUNNING)
                .values(**values)
                .execution_options(synchronize_session=False)
            )
            if not isinstance(result, CursorResult):  # pragma: no cover
                raise TypeError("unexpected result type")
            rowcount = result.rowcount
            if rowcount == 1 and session is not None:
                s.add(WebSessionOutcome(audit_id=audit_id, session_state=session))
                s.flush()
            if rowcount == 1 and rows is not None:
                for table, table_rows in rows:
                    if table_rows:
                        s.execute(insert(table), table_rows)
                self.before_commit_observations(audit_id)
            self._before_final_commit(audit_id)
        return rowcount  # commit выполнен: session_scope завершился без исключения

    def _before_final_commit(self, audit_id: uuid.UUID) -> None:
        hook = self.before_final_commit
        if hook is not None:
            hook(audit_id)

    def before_commit_observations(self, audit_id: uuid.UUID) -> None:
        """Точка инъекции сбоя записи наблюдений в тестах (вызывается до commit)."""

    def _normalize_web(self, audit_id: uuid.UUID, snapshot: WebSnapshot) -> NormalizedResult:
        """Семантическая проверка и нормализация v2 по **сохранённому** плану аудита (T-029)."""
        with session_scope(self._factory) as s:
            plan = s.get(AuditPlan, audit_id)
            if plan is None:
                raise NormalizationError("no plan")
            plan_digest = plan.plan_digest
            steps = plan_steps(plan)
        return normalize_snapshot(audit_id, snapshot, plan_digest, steps)

    def _observation_rows(
        self,
        audit_id: uuid.UUID,
        observations: Observations | WebSnapshot,
        allowed: frozenset[tuple[str, str]] | None = None,
    ) -> tuple[_Rows, str]:
        """Нормализованные наблюдения (T-016, D-020; T-029) → строки моделей и версия нормализации.

        Ошибка нормализации — `NormalizationError` (код итога аудита), иначе — исключение.
        """
        if isinstance(observations, WebSnapshot):
            result = self._normalize_web(audit_id, observations)
        else:
            result = normalize(observations, allowed)
        ids = {e: uuid.uuid4() for e in result.endpoints}
        endpoint_rows: _RowList = [
            {
                "id": endpoint_id,
                "audit_id": audit_id,
                "method": e.method,
                "path": e.path,
                "status_code": e.status,
            }
            for e, endpoint_id in ids.items()
        ]
        finding_rows: _RowList = []
        occurrence_rows: _RowList = []
        for f in result.findings:
            finding_id = uuid.uuid4()
            finding_rows.append(
                {
                    "id": finding_id,
                    "audit_id": audit_id,
                    "endpoint_id": ids[f.endpoint],
                    "engine": f.engine,
                    "rule_id": f.rule_id,
                    "fingerprint": f.fingerprint,
                    "title": f.title,
                    "severity": f.severity,
                    "confidence": f.confidence,
                    "cwe_id": f.cwe_id,
                    "remediation": f.remediation,
                }
            )
            occurrence_rows.extend(
                {
                    "id": uuid.uuid4(),
                    "audit_id": audit_id,
                    "finding_id": finding_id,
                    "endpoint_id": ids[o.endpoint],
                    "severity": o.severity,
                    "confidence": o.confidence,
                    "cwe_id": o.cwe_id,
                    "cwe_key": o.cwe_id or 0,
                }
                for o in f.occurrences
            )
        rows: _Rows = [
            (Endpoint, endpoint_rows),
            (Finding, finding_rows),
            (FindingOccurrence, occurrence_rows),
        ]
        if isinstance(observations, WebSnapshot):
            rows.append((WebObservationSnapshot, [_snapshot_row(audit_id, observations)]))
            rows.append(
                (
                    WebStepObservation,
                    [
                        {
                            "audit_id": audit_id,
                            "ordinal": e.ordinal,
                            "endpoint_id": endpoint_id,
                            "redirect_scope": e.redirect,
                        }
                        for e, endpoint_id in ids.items()
                        if isinstance(e, StepEndpoint)
                    ],
                )
            )
        return rows, result.version

    def _finalize(
        self,
        audit_id: uuid.UUID,
        fin: Finalization,
        engine_version: str | None,
        observations: Observations | WebSnapshot | None = None,
        allowed: frozenset[tuple[str, str]] | None = None,
    ) -> bool:
        values: dict[str, object] = {
            "status": fin.status,
            "finished_at": finish_time_expr(Audit.started_at, self._clock()),
            "error_code": fin.error_code.value if fin.error_code else None,
        }
        if engine_version:
            values["engine_version"] = engine_version[:64]
        rows: _Rows | None = None
        if observations is not None:
            try:
                rows, version = self._observation_rows(audit_id, observations, allowed)
            except NormalizationError as exc:
                log.warning("audit %s: observations rejected by normalization", audit_id)
                return self._finalize(
                    audit_id, Finalization(AuditStatus.FAILED, exc.code), engine_version
                )
            except Exception as exc:
                log.warning("audit %s: observations not mapped: %s", audit_id, type(exc).__name__)
                return self._finalize(audit_id, PERSIST_FAILED, engine_version)
            values["normalization_version"] = version
        for attempt in range(1, self._finalize_attempts + 1):
            try:
                rowcount = (
                    self._write_final(audit_id, values)
                    if rows is None
                    else self._write_final(audit_id, values, rows)
                )
            except Exception as exc:
                log.warning(
                    "audit %s: finalize attempt %d/%d failed: %s",
                    audit_id,
                    attempt,
                    self._finalize_attempts,
                    type(exc).__name__,
                )
                if attempt < self._finalize_attempts:
                    time.sleep(self._retry_delay_s * attempt)
                continue
            if rowcount == 1:
                return True
            # Аудит не в RUNNING — состояние расходится с ожидаемым; повтор не поможет.
            log.error("audit %s: finalize rowcount=%d (expected 1)", audit_id, rowcount)
            return False
        if rows is not None:
            # Наблюдения не записаны: аудит не может быть COMPLETED — итог без данных.
            log.error("audit %s: observations not stored; finalizing as failed", audit_id)
            return self._finalize(audit_id, PERSIST_FAILED, engine_version)
        log.error("audit %s: finalize failed after %d attempts", audit_id, self._finalize_attempts)
        return False


def _snapshot_row(audit_id: uuid.UUID, snapshot: WebSnapshot) -> dict[str, object]:
    return {
        "audit_id": audit_id,
        "digest": snapshot.digest,
        "engine_version": snapshot.engine_version,
        "zap_version": snapshot.zap_version,
        "items": b"\n".join(snapshot.items).decode("ascii"),
    }


# Итог, если наблюдения COMPLETED-аудита не удалось сохранить.
PERSIST_FAILED = Finalization(AuditStatus.FAILED, ErrorCode.EXECUTOR_ERROR)
