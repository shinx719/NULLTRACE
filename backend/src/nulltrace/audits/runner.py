"""Супервизор выполнения аудита внутри процесса backend.

- Слот выполнения один (REQ-004). Слот резервируется до перевода аудита в RUNNING и освобождается
  только после того, как рабочий поток исполнителя завершился (подтверждение остановки) и итоговый
  статус записан в БД. Главная гарантия «не более одного RUNNING» — частичный уникальный индекс
  SQLite (`uq_audit_single_running`); слот в памяти — дополнительная защита внутри процесса.
- Тайм-аут (REQ-015): по истечении `timeout_s` runner просит исполнителя остановиться и ждёт
  подтверждения (возврата из `execute`). Только после этого аудит → FAILED/AUDIT_TIMEOUT.
- Отмена RUNNING: запрос остановки; аудит → CANCELLED только после подтверждения.
- Транзакция SQLite не удерживается во время выполнения: в БД пишутся только короткие переходы.
- Частичные результаты не сохраняются: контракт исполнителя возвращает только исход,
  без результатов анализа.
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

from sqlalchemy import update
from sqlalchemy.orm import Session, sessionmaker

from nulltrace.audits.executor import (
    AuditExecutor,
    ExecutionJob,
    ExecutionOutcome,
    ExecutionResult,
)
from nulltrace.core.errors import AUDIT_RESULT_CODES, ErrorCode
from nulltrace.db.engine import session_scope
from nulltrace.db.models import Audit, AuditStatus
from nulltrace.db.types import finish_time_expr, utcnow

log = logging.getLogger("nulltrace.audits.runner")


class StopReason(enum.StrEnum):
    CANCEL = "CANCEL"
    TIMEOUT = "TIMEOUT"


@dataclass
class _ActiveRun:
    audit_id: uuid.UUID
    stop: threading.Event = field(default_factory=threading.Event)
    reason: StopReason | None = None
    thread: threading.Thread | None = None


@dataclass(frozen=True, slots=True)
class Finalization:
    status: AuditStatus
    error_code: ErrorCode | None


def decide_final_state(
    reason: StopReason | None, result: ExecutionResult | None, crashed: bool
) -> Finalization:
    """Итоговый статус по причине остановки и результату исполнителя."""
    if reason is StopReason.CANCEL:
        return Finalization(AuditStatus.CANCELLED, None)
    if reason is StopReason.TIMEOUT:
        return Finalization(AuditStatus.FAILED, ErrorCode.AUDIT_TIMEOUT)
    if crashed or result is None:
        return Finalization(AuditStatus.FAILED, ErrorCode.EXECUTOR_ERROR)
    if result.outcome is ExecutionOutcome.COMPLETED:
        return Finalization(AuditStatus.COMPLETED, None)
    if result.outcome is ExecutionOutcome.FAILED and result.error_code in AUDIT_RESULT_CODES:
        return Finalization(AuditStatus.FAILED, result.error_code)
    # FAILED с недопустимым кодом или самопроизвольный STOPPED без запроса.
    return Finalization(AuditStatus.FAILED, ErrorCode.EXECUTOR_ERROR)


class AuditRunner:
    def __init__(
        self,
        executor: AuditExecutor,
        factory: sessionmaker[Session],
        timeout_s: float,
        clock: Callable[[], datetime] = utcnow,
    ) -> None:
        self.executor = executor
        self._factory = factory
        self._timeout_s = timeout_s
        self._clock = clock
        self._lock = threading.Lock()
        self._active: _ActiveRun | None = None
        self._idle = threading.Event()
        self._idle.set()

    # --- слот ----------------------------------------------------------------------------------

    def try_reserve(self, audit_id: uuid.UUID) -> bool:
        with self._lock:
            if self._active is not None:
                return False
            self._active = _ActiveRun(audit_id=audit_id)
            self._idle.clear()
            return True

    def release(self, audit_id: uuid.UUID) -> None:
        with self._lock:
            if self._active is not None and self._active.audit_id == audit_id:
                self._active = None
                self._idle.set()

    def active_audit_id(self) -> uuid.UUID | None:
        with self._lock:
            return None if self._active is None else self._active.audit_id

    def wait_idle(self, timeout: float | None = None) -> bool:
        return self._idle.wait(timeout)

    # --- запуск, отмена ------------------------------------------------------------------------

    def launch(self, job: ExecutionJob) -> None:
        """Запустить супервизор для зарезервированного аудита (статус в БД уже RUNNING)."""
        with self._lock:
            run = self._active
            if run is None or run.audit_id != job.audit_id:
                raise RuntimeError("slot is not reserved for this audit")
            supervisor = threading.Thread(
                target=self._supervise, args=(run, job), name=f"audit-{job.audit_id}", daemon=True
            )
            run.thread = supervisor
        supervisor.start()

    def request_cancel(self, audit_id: uuid.UUID) -> bool:
        with self._lock:
            run = self._active
            if run is None or run.audit_id != audit_id or run.thread is None:
                return False
            if run.reason is None:
                run.reason = StopReason.CANCEL
            run.stop.set()
            return True

    def is_cancel_requested(self, audit_id: uuid.UUID) -> bool:
        with self._lock:
            run = self._active
            return run is not None and run.audit_id == audit_id and run.reason is StopReason.CANCEL

    # --- супервизор ----------------------------------------------------------------------------

    def _supervise(self, run: _ActiveRun, job: ExecutionJob) -> None:
        outcome: dict[str, object] = {}

        def work() -> None:
            try:
                outcome["result"] = self.executor.execute(job, run.stop)
            except Exception:  # исполнитель не должен ронять супервизор
                outcome["crashed"] = True

        worker = threading.Thread(target=work, name=f"audit-worker-{job.audit_id}", daemon=True)
        worker.start()
        worker.join(self._timeout_s)
        if worker.is_alive():
            with self._lock:
                if run.reason is None:
                    run.reason = StopReason.TIMEOUT
            run.stop.set()
            log.warning("audit %s: timeout, stop requested", job.audit_id)
        # Подтверждение остановки: ждём завершения рабочего потока без ограничения.
        # Пока исполнитель потенциально работает, слот не освобождается.
        worker.join()

        result = outcome.get("result")
        finalization = decide_final_state(
            run.reason,
            result if isinstance(result, ExecutionResult) else None,
            bool(outcome.get("crashed")),
        )
        engine_version = (
            result.engine_version
            if isinstance(result, ExecutionResult) and result.engine_version
            else None
        )
        self._finalize(job.audit_id, finalization, engine_version)

    def _finalize(self, audit_id: uuid.UUID, fin: Finalization, engine_version: str | None) -> None:
        values: dict[str, object] = {
            "status": fin.status,
            "finished_at": finish_time_expr(Audit.started_at, self._clock()),
            "error_code": fin.error_code.value if fin.error_code else None,
        }
        if engine_version:
            values["engine_version"] = engine_version[:64]
        for attempt in range(3):
            try:
                with session_scope(self._factory) as s:
                    s.execute(
                        update(Audit)
                        .where(Audit.id == audit_id, Audit.status == AuditStatus.RUNNING)
                        .values(**values)
                    )
                break
            except Exception:
                log.exception("audit %s: finalize attempt %d failed", audit_id, attempt + 1)
                time.sleep(0.2 * (attempt + 1))
        log.info("audit %s finished: %s %s", audit_id, fin.status, fin.error_code or "")
        self.release(audit_id)
