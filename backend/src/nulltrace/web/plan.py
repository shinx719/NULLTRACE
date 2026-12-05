"""План веб-аудита (T-026; архитектура v0.2.0 §4.2, §6.6, §7, §10).

План строится из **утверждённой ревизии** (выбранные `route_id`) и **манифеста стенда** с тем же
digest; пользовательского ввода, кроме выбора ревизии и режима, нет. Порядок шагов фиксирован:
GRAY_BOX — `AUTH_LOGIN`, `AUTH_VERIFY`, маршруты, `AUTH_LOGOUT`, `AUTH_POST_LOGOUT_VERIFY`;
BLACK_BOX — только маршруты. Маршруты — в порядке манифеста.

Digest — `"sha256:" + hex(SHA-256(C(doc)))`, где `C(doc)` — UTF-8 от
`json.dumps(doc, ensure_ascii=False, sort_keys=True, separators=(",", ":"))`
(та же канонизация, что у манифеста):
- `route_set_digest` — маршруты ревизии `[[route_id, method, path_template], …]` по `route_id`;
- `auth_context_digest` — вид аутентификации, имя слота и действия манифеста (только GRAY_BOX);
- `plan_digest` (формат `nulltrace-plan/1`; ревью T-026 #1 M3, архитектура §10) — содержательный
  digest:

      {"format": "nulltrace-plan/1", "policy_version": …, "mode": "BLACK_BOX"|"GRAY_BOX",
       "stand_id": …, "manifest_digest": …, "secret_slot": null|…,
       "steps": [[ordinal, role, route_id|null, method, path_template, expected_status|null], …]}

  Идентификатор ревизии и производные digest в него **не входят**: все поля есть в задании
  `WebExecutionJob`, и исполнитель пересчитывает digest сам (`plan_digest_of_job`), а сверку плана
  со своим манифестом делает `verify_job_against_manifest` (перестроение плана, не копирование
  полученного digest). Одинаковый содержательный план — одинаковый digest при любых UUID ревизий.
Значений параметров, источника и секретов в плане нет.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Any

from nulltrace.core.errors import AppError, ErrorCode
from nulltrace.db.models import AuditMode, PlanStepRole
from nulltrace.web.manifest import AuthAction, ManifestRoute, StandManifest

PLAN_FORMAT = "nulltrace-plan/1"
POLICY_VERSION = "web-policy/1"
MAX_PLAN_ROUTES = 200  # web-policy/1, архитектура §6.6
MAX_AUTH_STEPS = 4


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


def _digest(doc: Any) -> str:
    data = json.dumps(doc, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return "sha256:" + hashlib.sha256(data.encode("utf-8")).hexdigest()


def route_set_digest(routes: Iterable[ManifestRoute]) -> str:
    items = sorted([r.route_id, r.method, r.path_template] for r in routes)
    return _digest(items)


def auth_context_digest(manifest: StandManifest) -> str:
    auth = manifest.auth
    if auth is None:  # pragma: no cover - вызывающий проверяет наличие аутентификации
        raise AppError(ErrorCode.INTERNAL_ERROR)

    def act(a: AuthAction) -> list[object]:
        return [a.method, a.path, a.expected_status]

    return _digest(
        {
            "kind": auth.kind,
            "secret_slot": auth.secret_slot,
            "login": act(auth.login),
            "verify": act(auth.verify),
            "logout": act(auth.logout),
            "post_logout_verify": act(auth.post_logout_verify),
        }
    )


def resolve_routes(manifest: StandManifest, route_ids: Iterable[str]) -> tuple[ManifestRoute, ...]:
    """Маршруты ревизии в порядке манифеста; неизвестный — UNKNOWN_ROUTE, повтор — ошибка."""
    wanted = list(route_ids)
    if len(set(wanted)) != len(wanted):
        raise AppError(ErrorCode.VALIDATION_ERROR, ("duplicate_route_id",))
    if not wanted:
        raise AppError(ErrorCode.VALIDATION_ERROR, ("no_routes",))
    if len(wanted) > MAX_PLAN_ROUTES:
        raise AppError(ErrorCode.ROUTE_LIMIT_EXCEEDED)
    chosen = set(wanted)
    known = {r.route_id for r in manifest.routes}
    if not chosen <= known:
        raise AppError(ErrorCode.UNKNOWN_ROUTE)
    return tuple(r for r in manifest.routes if r.route_id in chosen)


def plan_digest(
    *,
    mode: str,
    stand_id: str,
    manifest_digest: str,
    policy_version: str,
    secret_slot: str | None,
    steps: Sequence[PlannedStep],
) -> str:
    """Содержательный digest плана `nulltrace-plan/1` (формула — в документации модуля)."""
    return _digest(
        {
            "format": PLAN_FORMAT,
            "policy_version": policy_version,
            "mode": mode,
            "stand_id": stand_id,
            "manifest_digest": manifest_digest,
            "secret_slot": secret_slot,
            "steps": [
                [s.ordinal, s.role.value, s.route_id, s.method, s.path_template, s.expected_status]
                for s in steps
            ],
        }
    )


def build_plan(
    *,
    manifest: StandManifest,
    mode: AuditMode,
    routes: tuple[ManifestRoute, ...],
    policy_version: str = POLICY_VERSION,
) -> BuiltPlan:
    if not routes or len(routes) > MAX_PLAN_ROUTES:
        raise AppError(ErrorCode.ROUTE_LIMIT_EXCEEDED)
    steps: list[PlannedStep] = []

    def add(
        role: PlanStepRole, route_id: str | None, method: str, path: str, st: int | None
    ) -> None:
        steps.append(PlannedStep(len(steps) + 1, role, route_id, method, path, st))

    def auth_step(role: PlanStepRole, a: AuthAction) -> None:
        add(role, None, a.method, a.path, a.expected_status)

    auth_digest: str | None = None
    if mode is AuditMode.GRAY_BOX:
        auth = manifest.auth
        if auth is None:
            raise AppError(ErrorCode.AUTH_NOT_SUPPORTED)
        auth_digest = auth_context_digest(manifest)
        auth_step(PlanStepRole.AUTH_LOGIN, auth.login)
        auth_step(PlanStepRole.AUTH_VERIFY, auth.verify)
    for r in routes:
        add(PlanStepRole.ROUTE, r.route_id, r.method, r.path_template, None)
    if mode is AuditMode.GRAY_BOX and manifest.auth is not None:
        auth_step(PlanStepRole.AUTH_LOGOUT, manifest.auth.logout)
        auth_step(PlanStepRole.AUTH_POST_LOGOUT_VERIFY, manifest.auth.post_logout_verify)
    if sum(1 for s in steps if s.role is not PlanStepRole.ROUTE) > MAX_AUTH_STEPS:
        raise AppError(ErrorCode.INTERNAL_ERROR)  # pragma: no cover - манифест даёт ровно 4

    secret_slot = manifest.auth.secret_slot if auth_digest and manifest.auth else None
    return BuiltPlan(
        policy_version=policy_version,
        route_set_digest=route_set_digest(routes),
        auth_context_digest=auth_digest,
        plan_digest=plan_digest(
            mode=mode.value,
            stand_id=manifest.stand_id,
            manifest_digest=manifest.digest,
            policy_version=policy_version,
            secret_slot=secret_slot,
            steps=steps,
        ),
        steps=tuple(steps),
    )
