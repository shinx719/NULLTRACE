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
from nulltrace.audits.router import ExecutorRouter
from nulltrace.audits.runner import AuditRunner, CancelOutcome
from nulltrace.core.errors import AppError, ErrorCode
from nulltrace.db.engine import session_scope
from nulltrace.db.models import (
    Audit,
    AuditMode,
    AuditPlan,
    AuditStatus,
    AuthenticationProfile,
    ScopePolicyRevision,
    ScopeStatus,
    SessionState,
    Target,
    TargetType,
    WebSessionOutcome,
)
from nulltrace.db.types import finish_time_expr, utcnow
from nulltrace.lab.policy import require_registered_profile, require_runnable
from nulltrace.web.executor import WebExecutionJob, WebJobStep
from nulltrace.web.manifest import ManifestRegistry
from nulltrace.web.revocation import revoked_final_update
from nulltrace.web.scope import ScopeService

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
    blocked: int = 0  # RUNNING-аудиты типа, исполнитель которого не активен в режиме (T-027 §8)


def _rowcount(session: Session, stmt: Update) -> int:
    """Число изменённых строк атомарного UPDATE."""
    result = session.execute(stmt.execution_options(synchronize_session=False))
    if not isinstance(result, CursorResult):  # pragma: no cover - всегда CursorResult для UPDATE
        raise TypeError("unexpected result type")
    return result.rowcount


def _add_session(s: Session, audit_id: uuid.UUID, state: SessionState) -> None:
    """Состояние тестовой сессии (T-030) — только у веб-аудита GRAY_BOX."""
    plan = s.get(AuditPlan, audit_id)
    if plan is not None and plan.mode is AuditMode.GRAY_BOX:
        s.add(WebSessionOutcome(audit_id=audit_id, session_state=state))


class AuditService:
    def __init__(
        self,
        factory: sessionmaker[Session],
        runner: AuditRunner,
        manifests: ManifestRegistry | None = None,
        router: ExecutorRouter | None = None,
    ) -> None:
        self._factory = factory
        self._runner = runner
        # Режим исполнителя (T-027 §8); None — режим не задан (тесты): блокировки по режиму нет.
        self._router = router
        # Контроль области веб-целей (T-026). Без каталога манифестов веб-стендов нет.
        self.scope = ScopeService(factory, manifests or ManifestRegistry(), runner)
        # True только пока приложение держит блокировку управляющего процесса и выполнило
        # recovery (lifespan). Без этого запуск аудитов запрещён (A1).
        self.controller_ready = False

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

    def create_audit(
        self, target_id: uuid.UUID, mode: AuditMode, auth_profile_id: uuid.UUID | None = None
    ) -> Audit:
        with session_scope(self._factory) as s:
            target = s.get(Target, target_id)
            if target is None:
                raise AppError(ErrorCode.NOT_FOUND)
            target_type = target.target_type
        if target_type is TargetType.EXTERNAL_SITE:
            raise AppError(ErrorCode.EXTERNAL_SITE_DISABLED)
        if target_type is TargetType.WEB_APPLICATION:
            # Веб-аудит создаётся только вместе с неизменяемым планом по APPROVED-ревизии.
            return self.scope.create_web_audit(target_id, mode, auth_profile_id)
        if auth_profile_id is not None:
            raise AppError(ErrorCode.AUTH_PROFILE_INVALID)
        with session_scope(self._factory) as s:
            target = s.get(Target, target_id)
            if target is None:  # pragma: no cover - цели не удаляются
                raise AppError(ErrorCode.NOT_FOUND)
            require_runnable(target.lab_profile_id, target.enabled)
            audit = Audit(target_id=target.id, mode=mode, status=AuditStatus.QUEUED)
            s.add(audit)
            s.flush()
            return audit

    def start_audit(self, audit_id: uuid.UUID) -> Audit:
        """QUEUED → RUNNING и запуск исполнителя.

        Обработка сбоев (A2):
        - ошибка до подтверждённого перехода RUNNING (проверки, резерв, UPDATE откатился) —
          слот освобождается, аудит остаётся QUEUED;
        - неопределённый результат транзакции (исключение не IntegrityError на UPDATE/commit) —
          состояние перечитывается. QUEUED → слот освобождается; RUNNING без запущенного
          исполнителя → FAILED/EXECUTOR_START_FAILED и освобождение. Перечитать не удалось →
          слот блокируется до перезапуска;
        - ошибка после перехода RUNNING при создании потока супервизора — исполнитель достоверно
          не запущен: FAILED/EXECUTOR_START_FAILED, затем освобождение. Если записать FAILED не
          удалось — блокировка;
        - ошибка создания рабочего потока внутри супервизора обрабатывается runner'ом
          (FAILED/EXECUTOR_START_FAILED).
        """
        if not self.controller_ready:
            raise AppError(ErrorCode.CONTROLLER_NOT_READY)

        # 1. Предварительные проверки (понятный код ошибки; гарантию даёт шаг 3).
        with session_scope(self._factory) as s:
            audit = s.get(Audit, audit_id)
            if audit is None:
                raise AppError(ErrorCode.NOT_FOUND)
            if audit.status is not AuditStatus.QUEUED:
                raise AppError(ErrorCode.INVALID_STATE_TRANSITION)
            target = s.get(Target, audit.target_id)
            if target is None:  # pragma: no cover - исключено внешним ключом
                raise AppError(ErrorCode.NOT_FOUND)
            if target.target_type is TargetType.EXTERNAL_SITE:
                raise AppError(ErrorCode.EXTERNAL_SITE_DISABLED)
            if target.target_type is TargetType.WEB_APPLICATION:
                web_job = self._prepare_web_job(s, audit, target)
            else:
                web_job = None
                profile = require_runnable(target.lab_profile_id, target.enabled)
            mode = audit.mode

        if web_job is not None:
            return self._start_web(audit_id, web_job)

        executor = self._runner.executor
        if not executor.available():
            raise AppError(ErrorCode.EXECUTOR_UNAVAILABLE)

        # 2. Слот внутри процесса (AppError при занятом/заблокированном слоте).
        self._runner.reserve(audit_id)

        # 3. Атомарный переход QUEUED → RUNNING (+ повторная проверка enabled в том же UPDATE).
        try:
            changed = self._transition_to_running(
                audit_id, executor.engine_version[:64], profile.scenario_version
            )
        except IntegrityError:
            self._runner.release_unstarted(audit_id)
            raise AppError(ErrorCode.AUDIT_ALREADY_RUNNING) from None
        except Exception as exc:
            log.warning("audit %s: start transition uncertain: %s", audit_id, type(exc).__name__)
            self._resolve_uncertain_start(audit_id)
            raise AppError(ErrorCode.INTERNAL_ERROR) from None
        if changed != 1:
            self._runner.release_unstarted(audit_id)
            raise self._explain_failed_start(audit_id)

        # 4. Запуск супервизора. Транзакция уже закрыта.
        job = ExecutionJob(
            audit_id=audit_id,
            lab_profile_id=profile.id,
            mode=mode,
            scenario_version=profile.scenario_version,
        )
        try:
            self._runner.launch(job)
        except Exception as exc:
            log.warning("audit %s: supervisor start failed: %s", audit_id, type(exc).__name__)
            self._fail_unlaunched(audit_id)
            raise AppError(ErrorCode.INTERNAL_ERROR) from None
        return self.get_audit(audit_id)

    def _prepare_web_job(self, s: Session, audit: Audit, target: Target) -> WebExecutionJob:
        """Проверки до запуска веб-аудита: цель, план, APPROVED-ревизия, digest манифеста."""
        if not target.enabled:
            raise AppError(ErrorCode.TARGET_DISABLED)
        plan = s.get(AuditPlan, audit.id)
        if plan is None:  # pragma: no cover - план создаётся вместе с веб-аудитом
            raise AppError(ErrorCode.INTERNAL_ERROR)
        revision = s.get(ScopePolicyRevision, plan.revision_id)
        if revision is None or revision.status is not ScopeStatus.APPROVED:
            raise AppError(ErrorCode.SCOPE_NOT_APPROVED)
        manifest = self.scope.registry.get(target.stand_id or "")
        if manifest is None or manifest.digest != plan.manifest_digest:
            raise AppError(ErrorCode.MANIFEST_MISMATCH)
        slot: str | None = None
        if plan.auth_profile_id is not None:
            profile = s.get(AuthenticationProfile, plan.auth_profile_id)
            if profile is None:  # pragma: no cover - исключено внешним ключом
                raise AppError(ErrorCode.INTERNAL_ERROR)
            slot = profile.secret_slot
        return WebExecutionJob(
            audit_id=audit.id,
            mode=audit.mode,
            stand_id=manifest.stand_id,
            manifest_digest=plan.manifest_digest,
            plan_digest=plan.plan_digest,
            policy_version=plan.policy_version,
            steps=tuple(
                WebJobStep(
                    st.ordinal,
                    st.role,
                    st.route_id,
                    st.method.value,
                    st.path_template,
                    st.expected_status,
                )
                for st in plan.steps
            ),
            secret_slot=slot,
        )

    def _start_web(self, audit_id: uuid.UUID, job: WebExecutionJob) -> Audit:
        """Запуск веб-аудита только через веб-исполнитель (лабораторному план не передаётся)."""
        executor = self._runner.web_executor
        if not executor.available():
            raise AppError(ErrorCode.EXECUTOR_UNAVAILABLE)
        self._runner.reserve(audit_id)
        try:
            changed = self._transition_to_running(
                audit_id, executor.engine_version[:64], job.policy_version, web=True
            )
        except IntegrityError:
            self._runner.release_unstarted(audit_id)
            raise AppError(ErrorCode.AUDIT_ALREADY_RUNNING) from None
        except Exception as exc:
            log.warning("audit %s: start transition uncertain: %s", audit_id, type(exc).__name__)
            self._resolve_uncertain_start(audit_id)
            raise AppError(ErrorCode.INTERNAL_ERROR) from None
        if changed != 1:
            self._runner.release_unstarted(audit_id)
            raise self._explain_failed_start(audit_id)
        try:
            self._runner.launch(job)
        except Exception as exc:
            log.warning("audit %s: supervisor start failed: %s", audit_id, type(exc).__name__)
            self._fail_unlaunched(audit_id)
            raise AppError(ErrorCode.INTERNAL_ERROR) from None
        return self.get_audit(audit_id)

    def _transition_to_running(
        self, audit_id: uuid.UUID, engine_version: str, scenario_version: str, *, web: bool = False
    ) -> int:
        conditions = [
            Audit.id == audit_id,
            Audit.status == AuditStatus.QUEUED,
            Audit.target_id.in_(
                select(Target.id).where(
                    Target.enabled.is_(True),
                    # Исполнитель получает только цели своего типа (T-036).
                    Target.target_type
                    == (TargetType.WEB_APPLICATION if web else TargetType.TRAINING_LAB),
                )
            ),
        ]
        if web:
            # Ревизия плана должна быть APPROVED в момент перехода (отзыв сериализуется с ним).
            conditions.append(
                Audit.id.in_(
                    select(AuditPlan.audit_id)
                    .join(ScopePolicyRevision, ScopePolicyRevision.id == AuditPlan.revision_id)
                    .where(ScopePolicyRevision.status == ScopeStatus.APPROVED)
                )
            )
        with session_scope(self._factory) as s:
            return _rowcount(
                s,
                update(Audit)
                .where(*conditions)
                .values(
                    status=AuditStatus.RUNNING,
                    started_at=utcnow(),
                    engine_version=engine_version,
                    scenario_version=scenario_version,
                ),
            )

    def _resolve_uncertain_start(self, audit_id: uuid.UUID) -> None:
        try:
            with session_scope(self._factory) as s:
                status = s.scalar(select(Audit.status).where(Audit.id == audit_id))
        except Exception as exc:
            log.warning("audit %s: state re-read failed: %s", audit_id, type(exc).__name__)
            self._runner.mark_blocked(audit_id)
            return
        if status is AuditStatus.RUNNING:
            # Переход записан, исполнитель не запускался.
            self._fail_unlaunched(audit_id)
        else:
            self._runner.release_unstarted(audit_id)

    def _fail_unlaunched(self, audit_id: uuid.UUID) -> None:
        if self._fail_running(audit_id, ErrorCode.EXECUTOR_START_FAILED, SessionState.NOT_OPENED):
            self._runner.release_unstarted(audit_id)
        else:
            self._runner.mark_blocked(audit_id)

    def _explain_failed_start(self, audit_id: uuid.UUID) -> AppError:
        with session_scope(self._factory) as s:
            audit = s.get(Audit, audit_id)
            if audit is None:
                return AppError(ErrorCode.NOT_FOUND)
            if audit.status is not AuditStatus.QUEUED:
                return AppError(ErrorCode.INVALID_STATE_TRANSITION)
            target = s.get(Target, audit.target_id)
            if target is not None and not target.enabled:
                return AppError(ErrorCode.TARGET_DISABLED)
            plan = s.get(AuditPlan, audit_id)
            if plan is not None:
                return AppError(ErrorCode.SCOPE_NOT_APPROVED)
            return AppError(ErrorCode.TARGET_DISABLED)

    def cancel_audit(self, audit_id: uuid.UUID) -> tuple[Audit, bool]:
        """Возвращает (аудит, завершена_ли_отмена).

        QUEUED → CANCELLED сразу (200). RUNNING — запрос остановки (202); статус станет CANCELLED
        только после подтверждения остановки. Если исполнитель уже вернул результат, остановка
        запрошена по другой причине (тайм-аут, shutdown) или финализация началась — 409, без
        ложного подтверждения (A4).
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
        if (
            audit.status is AuditStatus.RUNNING
            and self._runner.request_cancel(audit_id) is CancelOutcome.ACCEPTED
        ):
            return self.get_audit(audit_id), False
        raise AppError(ErrorCode.INVALID_STATE_TRANSITION)

    def _fail_running(self, audit_id: uuid.UUID, code: ErrorCode, session: SessionState) -> bool:
        """RUNNING → FAILED с кодом. True только при успешном commit и rowcount = 1.

        Вызывается, когда исполнитель достоверно не выполняется (не запускался или подтвердил
        остановку). Зафиксированный отзыв области веб-аудита приоритетнее кода: первый оператор
        транзакции — `revoked_final_update` (итог FAILED/SCOPE_REVOKED). `session` — состояние
        тестовой сессии (T-030), записывается у веб-аудита GRAY_BOX в той же транзакции.
        """
        try:
            with session_scope(self._factory) as s:
                if _rowcount(s, revoked_final_update(audit_id, utcnow())) == 1:
                    log.info("audit %s: scope revoked; finalized as SCOPE_REVOKED", audit_id)
                    _add_session(s, audit_id, session)
                    return True
                changed = _rowcount(
                    s,
                    update(Audit)
                    .where(Audit.id == audit_id, Audit.status == AuditStatus.RUNNING)
                    .values(
                        status=AuditStatus.FAILED,
                        finished_at=finish_time_expr(Audit.started_at, utcnow()),
                        error_code=code.value,
                    ),
                )
                if changed == 1:
                    _add_session(s, audit_id, session)
        except Exception as exc:
            log.warning("audit %s: fail transition error: %s", audit_id, type(exc).__name__)
            return False
        return changed == 1

    def _scope_revoked(self, audit_id: uuid.UUID) -> bool:
        with session_scope(self._factory) as s:
            status = s.scalar(
                select(ScopePolicyRevision.status)
                .join(AuditPlan, AuditPlan.revision_id == ScopePolicyRevision.id)
                .where(AuditPlan.audit_id == audit_id)
            )
        return status is ScopeStatus.REVOKED

    # --- восстановление после перезапуска ------------------------------------------------------

    def recover_after_restart(self) -> RecoveryReport:
        """RUNNING-аудиты, оставшиеся после аварийного завершения backend.

        Вызывается только под блокировкой управляющего процесса (A1). Аудит переводится в
        FAILED/AUDIT_INTERRUPTED, только если исполнитель его типа цели подтверждает, что задание не
        выполняется; если ревизия плана веб-аудита отозвана — в FAILED/SCOPE_REVOKED (T-026, M2).
        Без подтверждения запись остаётся RUNNING и уникальный индекс блокирует новые запуски
        (внешний исполнитель — T-014). Недоступность исполнителя подтверждением не является
        (`UnavailableWebExecutor.confirm_not_running` — False). QUEUED не затрагиваются.
        """
        with session_scope(self._factory) as s:
            running = list(
                s.execute(
                    select(Audit.id, Target.target_type, Target.stand_id)
                    .join(Target, Target.id == Audit.target_id)
                    .where(Audit.status == AuditStatus.RUNNING)
                ).all()
            )
        interrupted = unconfirmed = blocked = 0
        for audit_id, target_type, stand_id in running:
            if self._runner.active_audit_id() == audit_id:
                continue
            if target_type is TargetType.EXTERNAL_SITE or (
                self._router is not None and self._router.foreign(target_type)
            ):
                # Исполнитель этого типа не активен в режиме: остановку не подтвердить (§8).
                blocked += 1
                log.error(
                    "audit %s: RUNNING %s audit, executor mode %s is active (CONTROLLER_BLOCKED);"
                    " return the previous mode to confirm the stop",
                    audit_id,
                    target_type.value,
                    self._router.mode if self._router is not None else None,
                )
                self._runner.mark_blocked(audit_id)
                continue
            if target_type is TargetType.WEB_APPLICATION:
                confirmed = self._runner.web_executor.confirm_not_running(
                    audit_id, stand_id or "", revoked=self._scope_revoked(audit_id)
                )
            else:
                confirmed = self._runner.executor.confirm_not_running(audit_id)
            if not confirmed:
                unconfirmed += 1
                log.warning("audit %s: RUNNING after restart, stop not confirmed", audit_id)
                continue
            if self._fail_running(
                audit_id, ErrorCode.AUDIT_INTERRUPTED, SessionState.NOT_TERMINATED
            ):
                interrupted += 1
        return RecoveryReport(interrupted=interrupted, unconfirmed=unconfirmed, blocked=blocked)
