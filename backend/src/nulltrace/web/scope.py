"""Контроль области веб-целей в backend (T-026; D-025, архитектура v0.2.0 §2, §4.2, §4.3, §5).

Регистрация ≠ допуск: создание цели и ревизии (`DRAFT`) ничего не разрешает. Аудит — только по
`APPROVED`-ревизии; утверждение — проверки backend и допуск исполнителя. Декларация пользователя
фиксируется как факт (`declaration = 1`) и не является доказательством разрешения (REQ-104).

Гарантии слоя сервиса (критерии T-026, ревью T-025 #1), в дополнение к ограничениям SQLite:
1. Ревизия и её маршруты создаются одной транзакцией; изменяющих операций над маршрутами и полями
   ревизии нет — единственные переходы `DRAFT → APPROVED` и `APPROVED → REVOKED` (UPDATE с
   условием на текущий статус), поэтому `APPROVED`-ревизия и `ScopeRoute` неизменяемы.
2. `REVOKED → APPROVED` невозможен: утверждение — только из `DRAFT`.
3. План аудита создаётся вместе с аудитом и не изменяется (операций изменения нет).
4. ≤ 200 маршрутов, только маршруты манифеста (`resolve_routes`).
5. digest манифеста ревизии, плана и профиля совпадают с текущим манифестом стенда.
6. Транзакции «прочитать и записать» начинаются с блокирующего UPDATE строки цели (`_lock_target`):
   SQLite берёт блокировку записи сразу, конкурент ждёт `busy_timeout` — утверждение, создание
   аудита и отзыв по одной цели сериализуются.

Ввод пользователя (имя, `stand_id`, `route_id`) не журналируется; в ответах об ошибках значения
не возвращаются.
"""

from __future__ import annotations

import logging
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from sqlalchemy import CursorResult, func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, selectinload, sessionmaker

from nulltrace.audits.runner import AuditRunner, CancelOutcome
from nulltrace.core.errors import AppError, ErrorCode
from nulltrace.db.engine import session_scope
from nulltrace.db.models import (
    Audit,
    AuditMode,
    AuditPlan,
    AuditPlanStep,
    AuditStatus,
    AuthenticationProfile,
    AuthKind,
    HttpMethod,
    ScopePolicyRevision,
    ScopeRoute,
    ScopeStatus,
    Target,
    TargetType,
)
from nulltrace.db.types import utcnow
from nulltrace.web.executor import AdmitRequest
from nulltrace.web.manifest import ManifestRegistry, ManifestRoute, StandManifest
from nulltrace.web.plan import POLICY_VERSION, build_plan, resolve_routes

log = logging.getLogger("nulltrace.web.scope")

REVOCATION_CODE = "REVOKED_BY_USER"


@dataclass(frozen=True, slots=True)
class RevokeResult:
    revision: ScopePolicyRevision
    stop_requested: int  # число RUNNING-аудитов ревизии, которым запрошена остановка


def _lock_target(s: Session, target_id: uuid.UUID) -> None:
    """Первый оператор транзакции — запись: блокировка SQLite берётся сразу (см. модуль)."""
    result = s.execute(
        update(Target)
        .where(Target.id == target_id)
        .values(enabled=Target.enabled)
        .execution_options(synchronize_session=False)
    )
    if not isinstance(result, CursorResult):  # pragma: no cover
        raise TypeError("unexpected result type")
    if result.rowcount != 1:
        raise AppError(ErrorCode.NOT_FOUND)


class ScopeService:
    def __init__(
        self, factory: sessionmaker[Session], registry: ManifestRegistry, runner: AuditRunner
    ) -> None:
        self._factory = factory
        self._registry = registry
        self._runner = runner
        # Точка для детерминированных тестов: после commit отзыва, до запроса остановки (M1a).
        self.after_revoke_commit: Callable[[uuid.UUID], None] | None = None

    @property
    def registry(self) -> ManifestRegistry:
        return self._registry

    # --- стенды --------------------------------------------------------------------------------

    def stands(self) -> tuple[StandManifest, ...]:
        return self._registry.all()

    def _manifest(self, stand_id: str | None) -> StandManifest:
        manifest = self._registry.get(stand_id) if stand_id is not None else None
        if manifest is None:
            raise AppError(ErrorCode.UNKNOWN_STAND)
        return manifest

    # --- регистрация ---------------------------------------------------------------------------

    def register_web_target(
        self, name: str, stand_id: str, route_ids: Sequence[str]
    ) -> tuple[Target, ScopePolicyRevision]:
        """Цель WEB_APPLICATION и ревизия 1 (`DRAFT`) с маршрутами — одной транзакцией."""
        manifest = self._manifest(stand_id)
        routes = resolve_routes(manifest, route_ids)
        try:
            with session_scope(self._factory) as s:
                target = Target(
                    name=name,
                    target_type=TargetType.WEB_APPLICATION,
                    lab_profile_id=None,
                    stand_id=manifest.stand_id,
                )
                s.add(target)
                s.flush()
                revision = self._new_revision(s, target, manifest, 1, routes)
                return target, revision
        except IntegrityError:
            raise AppError(ErrorCode.TARGET_NAME_CONFLICT) from None

    def create_revision(
        self, target_id: uuid.UUID, route_ids: Sequence[str]
    ) -> ScopePolicyRevision:
        """Новая ревизия `DRAFT` по текущему манифесту стенда (например, после изменения digest)."""
        with session_scope(self._factory) as s:
            _lock_target(s, target_id)
            target = self._web_target(s, target_id)
            manifest = self._manifest(target.stand_id)
            routes = resolve_routes(manifest, route_ids)
            last = s.scalar(
                select(func.max(ScopePolicyRevision.revision_no)).where(
                    ScopePolicyRevision.target_id == target_id
                )
            )
            return self._new_revision(s, target, manifest, (last or 0) + 1, routes)

    def _new_revision(
        self,
        s: Session,
        target: Target,
        manifest: StandManifest,
        revision_no: int,
        routes: Sequence[ManifestRoute],
    ) -> ScopePolicyRevision:
        revision = ScopePolicyRevision(
            target_id=target.id,
            target_type=TargetType.WEB_APPLICATION,
            revision_no=revision_no,
            manifest_digest=manifest.digest,
            status=ScopeStatus.DRAFT,
            declaration=True,
            declared_at=utcnow(),
        )
        for r in routes:
            revision.routes.append(
                ScopeRoute(
                    route_id=r.route_id, method=HttpMethod(r.method), path_template=r.path_template
                )
            )
        s.add(revision)
        self._ensure_auth_profile(s, target, manifest)
        s.flush()
        return revision

    def _ensure_auth_profile(self, s: Session, target: Target, manifest: StandManifest) -> None:
        """Профиль аутентификации цели для текущего манифеста (имя слота — из манифеста)."""
        if manifest.auth is None:
            return
        exists = s.scalar(
            select(AuthenticationProfile.id).where(
                AuthenticationProfile.target_id == target.id,
                AuthenticationProfile.manifest_digest == manifest.digest,
            )
        )
        if exists is None:
            s.add(
                AuthenticationProfile(
                    target_id=target.id,
                    target_type=TargetType.WEB_APPLICATION,
                    manifest_digest=manifest.digest,
                    auth_kind=AuthKind(manifest.auth.kind),
                    secret_slot=manifest.auth.secret_slot,
                )
            )

    # --- чтение --------------------------------------------------------------------------------

    @staticmethod
    def _web_target(s: Session, target_id: uuid.UUID) -> Target:
        target = s.get(Target, target_id)
        if target is None:
            raise AppError(ErrorCode.NOT_FOUND)
        if target.target_type is not TargetType.WEB_APPLICATION:
            raise AppError(ErrorCode.NOT_WEB_TARGET)
        return target

    def list_revisions(self, target_id: uuid.UUID) -> list[ScopePolicyRevision]:
        with session_scope(self._factory) as s:
            self._web_target(s, target_id)
            return list(
                s.scalars(
                    select(ScopePolicyRevision)
                    .where(ScopePolicyRevision.target_id == target_id)
                    .options(selectinload(ScopePolicyRevision.routes))
                    .order_by(ScopePolicyRevision.revision_no.desc())
                )
            )

    def get_revision(self, target_id: uuid.UUID, revision_id: uuid.UUID) -> ScopePolicyRevision:
        with session_scope(self._factory) as s:
            return self._revision(s, target_id, revision_id)

    def _revision(
        self, s: Session, target_id: uuid.UUID, revision_id: uuid.UUID
    ) -> ScopePolicyRevision:
        self._web_target(s, target_id)
        revision = s.scalar(
            select(ScopePolicyRevision)
            .where(
                ScopePolicyRevision.id == revision_id,
                ScopePolicyRevision.target_id == target_id,
            )
            .options(selectinload(ScopePolicyRevision.routes))
        )
        if revision is None:
            raise AppError(ErrorCode.NOT_FOUND)
        return revision

    def list_auth_profiles(self, target_id: uuid.UUID) -> list[AuthenticationProfile]:
        with session_scope(self._factory) as s:
            self._web_target(s, target_id)
            return list(
                s.scalars(
                    select(AuthenticationProfile)
                    .where(AuthenticationProfile.target_id == target_id)
                    .order_by(AuthenticationProfile.created_at.desc())
                )
            )

    def get_plan(self, audit_id: uuid.UUID) -> AuditPlan:
        with session_scope(self._factory) as s:
            plan = s.scalar(
                select(AuditPlan)
                .where(AuditPlan.audit_id == audit_id)
                .options(selectinload(AuditPlan.steps))
            )
            if plan is None:
                # Аудит не найден или это аудит учебной цели (плана нет).
                raise AppError(ErrorCode.NOT_FOUND)
            return plan

    # --- допуск и отзыв ------------------------------------------------------------------------

    def approve(self, target_id: uuid.UUID, revision_id: uuid.UUID) -> ScopePolicyRevision:
        """`DRAFT → APPROVED`: проверки backend, допуск исполнителя, атомарный переход."""
        with session_scope(self._factory) as s:
            revision = self._revision(s, target_id, revision_id)
            target = self._web_target(s, target_id)
            self._check_approvable(s, target, revision)
            manifest = self._manifest(target.stand_id)
            ordered = resolve_routes(manifest, [r.route_id for r in revision.routes])
            route_ids = tuple(r.route_id for r in ordered)  # порядок манифеста

        executor = self._runner.web_executor
        if not executor.available():
            raise AppError(ErrorCode.EXECUTOR_UNAVAILABLE)
        admit = executor.admit(
            AdmitRequest(revision_id, manifest.stand_id, manifest.digest, POLICY_VERSION, route_ids)
        )
        if not admit.admitted:
            raise AppError(ErrorCode.ADMISSION_REJECTED)

        try:
            with session_scope(self._factory) as s:
                _lock_target(s, target_id)
                # Повторная проверка под блокировкой: статус, digest, отсутствие другой APPROVED.
                revision = self._revision(s, target_id, revision_id)
                self._check_approvable(s, self._web_target(s, target_id), revision)
                if self._manifest(target.stand_id).digest != revision.manifest_digest:
                    raise AppError(ErrorCode.MANIFEST_MISMATCH)
                revision.status = ScopeStatus.APPROVED
                revision.approved_at = utcnow()
                s.flush()
                return revision
        except IntegrityError:
            # Частичный уникальный индекс: вторая APPROVED-ревизия цели.
            raise AppError(ErrorCode.SCOPE_ALREADY_APPROVED) from None

    def _check_approvable(self, s: Session, target: Target, revision: ScopePolicyRevision) -> None:
        if revision.status is not ScopeStatus.DRAFT:
            raise AppError(ErrorCode.REVISION_STATE_CONFLICT)
        other = s.scalar(
            select(ScopePolicyRevision.id).where(
                ScopePolicyRevision.target_id == target.id,
                ScopePolicyRevision.status == ScopeStatus.APPROVED,
            )
        )
        if other is not None:
            raise AppError(ErrorCode.SCOPE_ALREADY_APPROVED)
        manifest = self._manifest(target.stand_id)
        if manifest.digest != revision.manifest_digest:
            raise AppError(ErrorCode.MANIFEST_MISMATCH)

    def revoke(self, target_id: uuid.UUID, revision_id: uuid.UUID) -> RevokeResult:
        """`APPROVED → REVOKED`; RUNNING-аудитам ревизии — запрос остановки (REQ-110, §5).

        Итог аудита `FAILED`/`SCOPE_REVOKED` записывается runner'ом только после подтверждённой
        остановки исполнителя; результаты не сохраняются. Новые запуски по ревизии отклоняются
        (`SCOPE_NOT_APPROVED`): переход QUEUED → RUNNING проверяет статус ревизии в том же UPDATE.
        """
        with session_scope(self._factory) as s:
            _lock_target(s, target_id)
            revision = self._revision(s, target_id, revision_id)
            if revision.status is not ScopeStatus.APPROVED:
                raise AppError(ErrorCode.REVISION_STATE_CONFLICT)
            now = utcnow()
            revision.status = ScopeStatus.REVOKED
            revision.revoked_at = now
            revision.revocation_code = REVOCATION_CODE
            s.flush()
        hook = self.after_revoke_commit
        if hook is not None:
            hook(revision_id)
        # После фиксации отзыва: ни один новый переход в RUNNING по этой ревизии невозможен.
        with session_scope(self._factory) as s:
            running = list(
                s.scalars(
                    select(Audit.id)
                    .join(AuditPlan, AuditPlan.audit_id == Audit.id)
                    .where(
                        AuditPlan.revision_id == revision_id, Audit.status == AuditStatus.RUNNING
                    )
                )
            )
        stopped = 0
        for audit_id in running:
            outcome = self._runner.request_revoke(audit_id)
            if outcome is CancelOutcome.ACCEPTED:
                stopped += 1
            else:
                log.warning("audit %s: scope revoked, stop request %s", audit_id, outcome.value)
        return RevokeResult(self.get_revision(target_id, revision_id), stopped)

    # --- план аудита ---------------------------------------------------------------------------

    def create_web_audit(
        self, target_id: uuid.UUID, mode: AuditMode, auth_profile_id: uuid.UUID | None
    ) -> Audit:
        """Аудит веб-цели и неизменяемый план — одной транзакцией (критерии T-026 3, 5–8)."""
        with session_scope(self._factory) as s:
            _lock_target(s, target_id)
            target = self._web_target(s, target_id)
            if not target.enabled:
                raise AppError(ErrorCode.TARGET_DISABLED)
            revision = s.scalar(
                select(ScopePolicyRevision)
                .where(
                    ScopePolicyRevision.target_id == target_id,
                    ScopePolicyRevision.status == ScopeStatus.APPROVED,
                )
                .options(selectinload(ScopePolicyRevision.routes))
            )
            if revision is None:
                raise AppError(ErrorCode.SCOPE_NOT_APPROVED)
            manifest = self._manifest(target.stand_id)
            if manifest.digest != revision.manifest_digest:
                raise AppError(ErrorCode.MANIFEST_MISMATCH)
            profile = self._auth_profile_for(s, target, manifest, mode, auth_profile_id)
            routes = resolve_routes(manifest, [r.route_id for r in revision.routes])
            # Маршруты ревизии обязаны совпадать с манифестом и по методу, и по шаблону.
            stored = {(r.route_id, r.method.value, r.path_template) for r in revision.routes}
            if stored != {(r.route_id, r.method, r.path_template) for r in routes}:
                raise AppError(ErrorCode.MANIFEST_MISMATCH)
            audit = Audit(target_id=target.id, mode=mode, status=AuditStatus.QUEUED)
            s.add(audit)
            s.flush()
            built = build_plan(manifest=manifest, mode=mode, routes=routes)
            plan = AuditPlan(
                audit_id=audit.id,
                target_id=target.id,
                mode=mode,
                revision_id=revision.id,
                auth_profile_id=profile.id if profile is not None else None,
                manifest_digest=manifest.digest,
                policy_version=built.policy_version,
                plan_digest=built.plan_digest,
                route_set_digest=built.route_set_digest,
                auth_context_digest=built.auth_context_digest,
            )
            for st in built.steps:
                plan.steps.append(
                    AuditPlanStep(
                        ordinal=st.ordinal,
                        role=st.role,
                        route_id=st.route_id,
                        method=HttpMethod(st.method),
                        path_template=st.path_template,
                        expected_status=st.expected_status,
                    )
                )
            s.add(plan)
            s.flush()
            return audit

    @staticmethod
    def _auth_profile_for(
        s: Session,
        target: Target,
        manifest: StandManifest,
        mode: AuditMode,
        auth_profile_id: uuid.UUID | None,
    ) -> AuthenticationProfile | None:
        if mode is AuditMode.BLACK_BOX:
            if auth_profile_id is not None:
                raise AppError(ErrorCode.AUTH_PROFILE_INVALID)
            return None
        if manifest.auth is None:
            raise AppError(ErrorCode.AUTH_NOT_SUPPORTED)
        if auth_profile_id is None:
            raise AppError(ErrorCode.AUTH_PROFILE_REQUIRED)
        profile = s.get(AuthenticationProfile, auth_profile_id)
        if (
            profile is None
            or profile.target_id != target.id
            or profile.manifest_digest != manifest.digest
            or profile.secret_slot != manifest.auth.secret_slot
        ):
            raise AppError(ErrorCode.AUTH_PROFILE_INVALID)
        return profile
