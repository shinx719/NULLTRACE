"""Прикладная логика: цели и жизненный цикл аудитов (T-013).

Допустимые переходы (REQ-010):
    QUEUED → RUNNING | CANCELLED;  RUNNING → COMPLETED | FAILED | CANCELLED.
Конечные состояния (COMPLETED, FAILED, CANCELLED) неизменяемы; повторный запуск — новая запись.

Атомарность: каждый переход — один `UPDATE ... WHERE status = <ожидаемый>` в короткой транзакции.
Если строка не изменилась, переход отклоняется (кто-то успел раньше). Запуск дополнительно опирается
на частичный уникальный индекс `uq_audit_single_running`: второй RUNNING невозможен
на уровне SQLite, даже при гонке между процессами. UPDATE выполняется первым оператором
транзакции, поэтому блокировка записи берётся сразу и конкурент ждёт `busy_timeout`,
а не получает SQLITE_BUSY.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass

from sqlalchemy import CursorResult, Update, func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from nulltrace.audits.executor import ExecutionJob
from nulltrace.audits.runner import AuditRunner
from nulltrace.core.errors import AppError, ErrorCode
from nulltrace.db.engine import session_scope
from nulltrace.db.models import Audit, AuditMode, AuditStatus, Target
from nulltrace.db.types import finish_time_expr, utcnow
from nulltrace.lab.policy import require_registered_profile, require_runnable

log = logging.getLogger("nulltrace.audits.service")

TERMINAL_STATUSES = frozenset({AuditStatus.COMPLETED, AuditStatus.FAILED, AuditStatus.CANCELLED})


@dataclass(frozen=True, slots=True)
class Page[T]:
    items: list[T]
    total: int
    limit: int
    offset: int


@dataclass(frozen=True, slots=True)
class RecoveryReport:
    interrupted: int
    unconfirmed: int


def _rowcount(session: Session, stmt: Update) -> int:
    """Число изменённых строк атомарного UPDATE."""
    result = session.execute(stmt.execution_options(synchronize_session=False))
    if not isinstance(result, CursorResult):  # pragma: no cover - всегда CursorResult для UPDATE
        raise TypeError("unexpected result type")
    return result.rowcount


class AuditService:
    def __init__(self, factory: sessionmaker[Session], runner: AuditRunner) -> None:
        self._factory = factory
        self._runner = runner

    @property
    def runner(self) -> AuditRunner:
        return self._runner

    # --- цели ----------------------------------------------------------------------------------

    def create_target(self, name: str, lab_profile_id: str) -> Target:
        require_registered_profile(lab_profile_id)
        try:
            with session_scope(self._factory) as s:
                target = Target(name=name, lab_profile_id=lab_profile_id)
                s.add(target)
                s.flush()
                return target
        except IntegrityError:
            raise AppError(ErrorCode.TARGET_NAME_CONFLICT) from None

    def get_target(self, target_id: uuid.UUID) -> Target:
        with session_scope(self._factory) as s:
            target = s.get(Target, target_id)
            if target is None:
                raise AppError(ErrorCode.NOT_FOUND)
            return target

    def list_targets(self, limit: int, offset: int) -> Page[Target]:
        with session_scope(self._factory) as s:
            total = s.scalar(select(func.count()).select_from(Target)) or 0
            items = list(
                s.scalars(
                    select(Target)
                    .order_by(Target.created_at.desc(), Target.id.desc())
                    .limit(limit)
                    .offset(offset)
                )
            )
            return Page(items, total, limit, offset)

    def update_target(
        self, target_id: uuid.UUID, *, name: str | None, enabled: bool | None
    ) -> Target:
        """Меняются только имя и enabled. Учебный профиль цели неизменен."""
        try:
            with session_scope(self._factory) as s:
                target = s.get(Target, target_id)
                if target is None:
                    raise AppError(ErrorCode.NOT_FOUND)
                if name is not None:
                    target.name = name
                if enabled is not None:
                    target.enabled = enabled
                s.flush()
                return target
        except IntegrityError:
            raise AppError(ErrorCode.TARGET_NAME_CONFLICT) from None

    # --- аудиты: чтение ------------------------------------------------------------------------

    def get_audit(self, audit_id: uuid.UUID) -> Audit:
        with session_scope(self._factory) as s:
            audit = s.get(Audit, audit_id)
            if audit is None:
                raise AppError(ErrorCode.NOT_FOUND)
            return audit

    def list_audits(self, limit: int, offset: int) -> Page[Audit]:
        with session_scope(self._factory) as s:
            total = s.scalar(select(func.count()).select_from(Audit)) or 0
            items = list(
                s.scalars(
                    select(Audit)
                    .order_by(Audit.created_at.desc(), Audit.id.desc())
                    .limit(limit)
                    .offset(offset)
                )
            )
            return Page(items, total, limit, offset)

    def cancel_requested(self, audit_id: uuid.UUID) -> bool:
        return self._runner.is_cancel_requested(audit_id)

    # --- аудиты: переходы ----------------------------------------------------------------------

    def create_audit(self, target_id: uuid.UUID, mode: AuditMode) -> Audit:
        with session_scope(self._factory) as s:
            target = s.get(Target, target_id)
            if target is None:
                raise AppError(ErrorCode.NOT_FOUND)
            require_runnable(target.lab_profile_id, target.enabled)
            audit = Audit(target_id=target.id, mode=mode, status=AuditStatus.QUEUED)
            s.add(audit)
            s.flush()
            return audit

    def start_audit(self, audit_id: uuid.UUID) -> Audit:
        # 1. Предварительные проверки (дают понятный код ошибки; гарантию даёт шаг 3).
        with session_scope(self._factory) as s:
            audit = s.get(Audit, audit_id)
            if audit is None:
                raise AppError(ErrorCode.NOT_FOUND)
            if audit.status is not AuditStatus.QUEUED:
                raise AppError(ErrorCode.INVALID_STATE_TRANSITION)
            target = s.get(Target, audit.target_id)
            if target is None:  # pragma: no cover - исключено внешним ключом
                raise AppError(ErrorCode.NOT_FOUND)
            profile = require_runnable(target.lab_profile_id, target.enabled)
            mode = audit.mode

        executor = self._runner.executor
        if not executor.available():
            raise AppError(ErrorCode.EXECUTOR_UNAVAILABLE)

        # 2. Слот внутри процесса: не запускаем, пока прежний исполнитель потенциально работает.
        if not self._runner.try_reserve(audit_id):
            raise AppError(ErrorCode.AUDIT_ALREADY_RUNNING)

        # 3. Атомарный переход QUEUED → RUNNING (+ повторная проверка enabled в том же UPDATE).
        try:
            try:
                with session_scope(self._factory) as s:
                    changed = _rowcount(
                        s,
                        update(Audit)
                        .where(
                            Audit.id == audit_id,
                            Audit.status == AuditStatus.QUEUED,
                            Audit.target_id.in_(select(Target.id).where(Target.enabled.is_(True))),
                        )
                        .values(
                            status=AuditStatus.RUNNING,
                            started_at=utcnow(),
                            engine_version=executor.engine_version[:64],
                            scenario_version=profile.scenario_version,
                        ),
                    )
            except IntegrityError:
                raise AppError(ErrorCode.AUDIT_ALREADY_RUNNING) from None
            if changed != 1:
                raise self._explain_failed_start(audit_id)
        except AppError:
            self._runner.release(audit_id)
            raise

        # 4. Запуск супервизора. Транзакция уже закрыта.
        job = ExecutionJob(
            audit_id=audit_id,
            lab_profile_id=profile.id,
            mode=mode,
            scenario_version=profile.scenario_version,
        )
        try:
            self._runner.launch(job)
        except Exception:
            log.exception("audit %s: executor start failed", audit_id)
            self._fail_running(audit_id, ErrorCode.EXECUTOR_START_FAILED)
            self._runner.release(audit_id)
        return self.get_audit(audit_id)

    def _explain_failed_start(self, audit_id: uuid.UUID) -> AppError:
        with session_scope(self._factory) as s:
            audit = s.get(Audit, audit_id)
            if audit is None:
                return AppError(ErrorCode.NOT_FOUND)
            if audit.status is not AuditStatus.QUEUED:
                return AppError(ErrorCode.INVALID_STATE_TRANSITION)
            return AppError(ErrorCode.TARGET_DISABLED)

    def cancel_audit(self, audit_id: uuid.UUID) -> tuple[Audit, bool]:
        """Возвращает (аудит, завершена_ли_отмена).

        QUEUED → CANCELLED сразу. RUNNING — запрос остановки исполнителю; статус станет CANCELLED
        только после подтверждения остановки (runner).
        """
        with session_scope(self._factory) as s:
            changed = _rowcount(
                s,
                update(Audit)
                .where(Audit.id == audit_id, Audit.status == AuditStatus.QUEUED)
                .values(
                    status=AuditStatus.CANCELLED,
                    finished_at=finish_time_expr(Audit.started_at, utcnow()),
                ),
            )
        if changed == 1:
            return self.get_audit(audit_id), True

        audit = self.get_audit(audit_id)  # 404, если нет
        if audit.status is AuditStatus.RUNNING and self._runner.request_cancel(audit_id):
            return self.get_audit(audit_id), False
        raise AppError(ErrorCode.INVALID_STATE_TRANSITION)

    def _fail_running(self, audit_id: uuid.UUID, code: ErrorCode) -> None:
        with session_scope(self._factory) as s:
            s.execute(
                update(Audit)
                .where(Audit.id == audit_id, Audit.status == AuditStatus.RUNNING)
                .values(
                    status=AuditStatus.FAILED,
                    finished_at=finish_time_expr(Audit.started_at, utcnow()),
                    error_code=code.value,
                )
                .execution_options(synchronize_session=False)
            )

    # --- восстановление после перезапуска ------------------------------------------------------

    def recover_after_restart(self) -> RecoveryReport:
        """RUNNING-аудиты, оставшиеся после аварийного завершения backend.

        Аудит переводится в FAILED/AUDIT_INTERRUPTED только если исполнитель подтверждает, что его
        задание не выполняется. Без подтверждения запись остаётся RUNNING и уникальный индекс
        блокирует новые запуски (внешний исполнитель — T-014). QUEUED не затрагиваются.
        """
        with session_scope(self._factory) as s:
            running_ids = list(
                s.scalars(select(Audit.id).where(Audit.status == AuditStatus.RUNNING))
            )
        interrupted = unconfirmed = 0
        for audit_id in running_ids:
            if self._runner.active_audit_id() == audit_id:
                continue
            if not self._runner.executor.confirm_not_running(audit_id):
                unconfirmed += 1
                log.warning("audit %s: RUNNING after restart, stop not confirmed", audit_id)
                continue
            self._fail_running(audit_id, ErrorCode.AUDIT_INTERRUPTED)
            interrupted += 1
        return RecoveryReport(interrupted=interrupted, unconfirmed=unconfirmed)
