"""План веб-аудита `nulltrace-plan/1` — единая реализация (T-026, T-027; архитектура §4.2, §10).

План строится из выбранных `route_id` и **манифеста стенда**; пользовательского ввода, кроме выбора
маршрутов и режима, нет. Порядок шагов фиксирован: GRAY_BOX — `AUTH_LOGIN`, `AUTH_VERIFY`,
маршруты, `AUTH_LOGOUT`, `AUTH_POST_LOGOUT_VERIFY`; BLACK_BOX — только маршруты (в порядке
манифеста).

Digest — `"sha256:" + hex(SHA-256(C(doc)))`, где `C(doc)` — UTF-8 от
`json.dumps(doc, ensure_ascii=False, sort_keys=True, separators=(",", ":"))`
(та же канонизация, что у манифеста):
- `route_set_digest` — маршруты ревизии `[[route_id, method, path_template], …]` по `route_id`;
- `auth_context_digest` — вид аутентификации, имя слота и действия манифеста (только GRAY_BOX);
- `plan_digest` (ревью T-026 #1 M3, архитектура §10) — содержательный digest:

      {"format": "nulltrace-plan/1", "policy_version": …, "mode": "BLACK_BOX"|"GRAY_BOX",
       "stand_id": …, "manifest_digest": …, "secret_slot": null|…,
       "steps": [[ordinal, role, route_id|null, method, path_template, expected_status|null], …]}

  Идентификатор ревизии и производные digest в него не входят: исполнитель перестраивает план из
  **своего** манифеста, режима, политики и `route_id` задания и сравнивает digest (полученный digest
  не копируется). Одинаковый содержательный план — одинаковый digest при любых UUID ревизий.
Значений параметров, источника и секретов в плане нет. Отказ — `PlanError` с кодом из закрытого
перечня `PlanErrorCode` (backend отображает коды в свои ошибки API). Только стандартная библиотека.
"""

from __future__ import annotations

import enum
import hashlib
import json
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Any

from nulltrace_webcore.manifest import AuthAction, ManifestRoute, StandManifest

PLAN_FORMAT = "nulltrace-plan/1"
POLICY_VERSION = "web-policy/1"
MAX_PLAN_ROUTES = 200  # web-policy/1, архитектура §6.6
MODES = ("BLACK_BOX", "GRAY_BOX")


class StepRole(enum.StrEnum):
    ROUTE = "ROUTE"
    AUTH_LOGIN = "AUTH_LOGIN"
    AUTH_VERIFY = "AUTH_VERIFY"
    AUTH_LOGOUT = "AUTH_LOGOUT"
    AUTH_POST_LOGOUT_VERIFY = "AUTH_POST_LOGOUT_VERIFY"


class PlanErrorCode(enum.StrEnum):
    DUPLICATE_ROUTE_ID = "duplicate_route_id"
    NO_ROUTES = "no_routes"
    ROUTE_LIMIT_EXCEEDED = "route_limit_exceeded"
    UNKNOWN_ROUTE = "unknown_route"
    AUTH_NOT_SUPPORTED = "auth_not_supported"
    UNKNOWN_MODE = "unknown_mode"


class PlanError(ValueError):
    def __init__(self, code: PlanErrorCode) -> None:
        super().__init__(code.value)
        self.code = code


@dataclass(frozen=True, slots=True)
class PlannedStep:
    ordinal: int
    role: StepRole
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
    if auth is None:
        raise PlanError(PlanErrorCode.AUTH_NOT_SUPPORTED)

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
    """Маршруты в порядке манифеста; пусто, повтор, больше лимита или неизвестный — `PlanError`."""
    wanted = list(route_ids)
    if len(set(wanted)) != len(wanted):
        raise PlanError(PlanErrorCode.DUPLICATE_ROUTE_ID)
    if not wanted:
        raise PlanError(PlanErrorCode.NO_ROUTES)
    if len(wanted) > MAX_PLAN_ROUTES:
        raise PlanError(PlanErrorCode.ROUTE_LIMIT_EXCEEDED)
    chosen = set(wanted)
    known = {r.route_id for r in manifest.routes}
    if not chosen <= known:
        raise PlanError(PlanErrorCode.UNKNOWN_ROUTE)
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
    mode: str,
    routes: tuple[ManifestRoute, ...],
    policy_version: str = POLICY_VERSION,
) -> BuiltPlan:
    if mode not in MODES:
        raise PlanError(PlanErrorCode.UNKNOWN_MODE)
    if not routes or len(routes) > MAX_PLAN_ROUTES:
        raise PlanError(PlanErrorCode.ROUTE_LIMIT_EXCEEDED)
    gray = mode == "GRAY_BOX"
    auth = manifest.auth
    if gray and auth is None:
        raise PlanError(PlanErrorCode.AUTH_NOT_SUPPORTED)
    steps: list[PlannedStep] = []

    def add(role: StepRole, route_id: str | None, method: str, path: str, st: int | None) -> None:
        steps.append(PlannedStep(len(steps) + 1, role, route_id, method, path, st))

    def auth_step(role: StepRole, a: AuthAction) -> None:
        add(role, None, a.method, a.path, a.expected_status)

    if gray and auth is not None:
        auth_step(StepRole.AUTH_LOGIN, auth.login)
        auth_step(StepRole.AUTH_VERIFY, auth.verify)
    for r in routes:
        add(StepRole.ROUTE, r.route_id, r.method, r.path_template, None)
    if gray and auth is not None:
        auth_step(StepRole.AUTH_LOGOUT, auth.logout)
        auth_step(StepRole.AUTH_POST_LOGOUT_VERIFY, auth.post_logout_verify)

    secret_slot = auth.secret_slot if gray and auth is not None else None
    return BuiltPlan(
        policy_version=policy_version,
        route_set_digest=route_set_digest(routes),
        auth_context_digest=auth_context_digest(manifest) if gray else None,
        plan_digest=plan_digest(
            mode=mode,
            stand_id=manifest.stand_id,
            manifest_digest=manifest.digest,
            policy_version=policy_version,
            secret_slot=secret_slot,
            steps=steps,
        ),
        steps=tuple(steps),
    )
