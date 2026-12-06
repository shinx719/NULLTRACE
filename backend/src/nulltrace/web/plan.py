"""План веб-аудита в backend (T-026; архитектура v0.2.0 §4.2, §6.6, §7, §10).

Построение плана и формула `plan_digest` (`nulltrace-plan/1`) — единая реализация
`nulltrace_webcore.plan` (её же использует веб-исполнитель для независимой сверки). Здесь — адаптер:
роли шагов — `PlanStepRole` БД, режим — `AuditMode`, отказы ядра — ошибки API (`AppError`).
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from nulltrace_webcore import plan as core
from nulltrace_webcore.plan import (
    MAX_PLAN_ROUTES,
    PLAN_FORMAT,
    POLICY_VERSION,
    PlanError,
    PlanErrorCode,
    route_set_digest,
)

from nulltrace.core.errors import AppError, ErrorCode
from nulltrace.db.models import AuditMode, PlanStepRole
from nulltrace.web.manifest import ManifestRoute, StandManifest

__all__ = [
    "MAX_PLAN_ROUTES",
    "PLAN_FORMAT",
    "POLICY_VERSION",
    "BuiltPlan",
    "PlannedStep",
    "auth_context_digest",
    "build_plan",
    "plan_digest",
    "resolve_routes",
    "route_set_digest",
]


@dataclass(frozen=True, slots=True)
class PlannedStep:
    ordinal: int
    role: PlanStepRole
    route_id: str | None
    method: str
    path_template: str
    expected_status: int | None


@dataclass(frozen=True, slots=True)
class BuiltPlan:
    policy_version: str
    route_set_digest: str
    auth_context_digest: str | None
    plan_digest: str
    steps: tuple[PlannedStep, ...]


def _app_error(exc: PlanError) -> AppError:
    match exc.code:
        case PlanErrorCode.DUPLICATE_ROUTE_ID | PlanErrorCode.NO_ROUTES:
            return AppError(ErrorCode.VALIDATION_ERROR, (exc.code.value,))
        case PlanErrorCode.ROUTE_LIMIT_EXCEEDED:
            return AppError(ErrorCode.ROUTE_LIMIT_EXCEEDED)
        case PlanErrorCode.UNKNOWN_ROUTE:
            return AppError(ErrorCode.UNKNOWN_ROUTE)
        case PlanErrorCode.AUTH_NOT_SUPPORTED:
            return AppError(ErrorCode.AUTH_NOT_SUPPORTED)
        case _:  # pragma: no cover - режим задаёт AuditMode
            return AppError(ErrorCode.INTERNAL_ERROR)


def _to_core(s: PlannedStep) -> core.PlannedStep:
    return core.PlannedStep(
        s.ordinal,
        core.StepRole(s.role.value),
        s.route_id,
        s.method,
        s.path_template,
        s.expected_status,
    )


def _from_core(s: core.PlannedStep) -> PlannedStep:
    return PlannedStep(
        s.ordinal,
        PlanStepRole(s.role.value),
        s.route_id,
        s.method,
        s.path_template,
        s.expected_status,
    )


def auth_context_digest(manifest: StandManifest) -> str:
    try:
        return core.auth_context_digest(manifest)
    except PlanError as exc:
        raise _app_error(exc) from None


def resolve_routes(manifest: StandManifest, route_ids: Iterable[str]) -> tuple[ManifestRoute, ...]:
    """Маршруты ревизии в порядке манифеста; неизвестный — UNKNOWN_ROUTE, повтор — ошибка."""
    try:
        return core.resolve_routes(manifest, route_ids)
    except PlanError as exc:
        raise _app_error(exc) from None


def plan_digest(
    *,
    mode: str,
    stand_id: str,
    manifest_digest: str,
    policy_version: str,
    secret_slot: str | None,
    steps: Sequence[PlannedStep],
) -> str:
    return core.plan_digest(
        mode=mode,
        stand_id=stand_id,
        manifest_digest=manifest_digest,
        policy_version=policy_version,
        secret_slot=secret_slot,
        steps=[_to_core(s) for s in steps],
    )


def build_plan(
    *,
    manifest: StandManifest,
    mode: AuditMode,
    routes: tuple[ManifestRoute, ...],
    policy_version: str = POLICY_VERSION,
) -> BuiltPlan:
    try:
        built = core.build_plan(
            manifest=manifest, mode=mode.value, routes=routes, policy_version=policy_version
        )
    except PlanError as exc:
        raise _app_error(exc) from None
    return BuiltPlan(
        built.policy_version,
        built.route_set_digest,
        built.auth_context_digest,
        built.plan_digest,
        tuple(_from_core(s) for s in built.steps),
    )
