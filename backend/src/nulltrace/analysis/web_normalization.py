"""Нормализация наблюдений веб-аудита `nulltrace-norm/2` (T-029; архитектура v0.2.0 §9, §10).

Не зависит от HTTP API и SQLite. Вход — проверенный снимок `nulltrace-obs/1` и шаги сохранённого
плана аудита (`AuditPlanStep`). Любая неоднозначность — отказ, а не преобразование:

- целостность: digest снимка пересчитывается по каноническим элементам, схема каждого элемента
  проверяется повторно (защита в глубину), `plan_digest` снимка равен сохранённому;
- сопоставление: шаг снимка `i` — i-й шаг `ROUTE` плана (ред. 4 §8.2), `route_id`, метод и шаблон
  совпадают. Каждое наблюдение и каждая находка относятся ровно к одному шагу (`ordinal`) — в том
  числе если у шагов `ROUTE` и `AUTH_*` одинаковые метод и шаблон;
- покрытие: каждый шаг плана наблюдался ровно один раз, лишних нет. Код `ROUTE` — 100–599 и с
  ожидаемым не сравнивается; код `AUTH_*` равен `expected_status`, кроме
  `AUTH_POST_LOGOUT_VERIFY` (несоответствие — признак незавершённой сессии, а не отказ).
  Формат снимка определяет план (T-030): с шагами `AUTH_*` — `nulltrace-obs/2` (номер `i` — по всем
  шагам, роль совпадает), без них — `nulltrace-obs/1`; иное сочетание отклоняется;
- fingerprint v2 — правило, метод и шаблон. Находка на нескольких шагах — одна логическая находка с
  вариантами по шагам. Основной вариант выбирается сначала среди шагов `ROUTE`, затем по
  приоритету v1: служебные шаги аутентификации не меняют атрибуты находок обычных маршрутов.

Хранятся только шаблоны маршрутов: конкретных путей и значений параметров на входе нет.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Any

from nulltrace_webcore import observations as obs

from nulltrace.analysis.catalog import remediation_for, title_for
from nulltrace.analysis.deduplication import deduplicate, priority
from nulltrace.analysis.fingerprint import ZAP_ENGINE, fingerprint_v2
from nulltrace.analysis.normalization import MAX_FINDINGS, NormalizationError, validate_finding
from nulltrace.analysis.schemas import NormalizedResult
from nulltrace.audits.executor import ObservedFinding, StepEndpoint, WebSnapshot
from nulltrace.core.errors import ErrorCode
from nulltrace.db.models import Confidence, HttpMethod, PlanStepRole, RedirectScope, Severity

WEB_NORMALIZATION_VERSION = "nulltrace-norm/2"

_SEVERITY = {code: Severity(name) for name, code in obs.RISK.items()}
_CONFIDENCE = {code: Confidence(name) for name, code in obs.CONFIDENCE.items()}


@dataclass(frozen=True, slots=True)
class PlanStep:
    """Шаг сохранённого плана аудита."""

    ordinal: int
    role: PlanStepRole
    route_id: str | None
    method: HttpMethod
    path_template: str
    expected_status: int | None


@dataclass(frozen=True, slots=True)
class StepObservation:
    ordinal: int
    method: HttpMethod
    path_template: str
    status: int
    redirect: RedirectScope | None = None


@dataclass(frozen=True, slots=True)
class StepFinding:
    ordinal: int
    rule_ref: str
    plugin_id: int
    severity: Severity
    confidence: Confidence
    cwe_id: int | None


def plan_format(roles: Iterable[PlanStepRole]) -> str:
    """Формат снимка плана: только `ROUTE` — `nulltrace-obs/1`, с `AUTH_*` — `nulltrace-obs/2`."""
    return obs.FORMAT if all(r is PlanStepRole.ROUTE for r in roles) else obs.FORMAT_V2


def snapshot_digest(audit_id: uuid.UUID, snapshot: WebSnapshot) -> str:
    header = obs.Header(
        audit_id,
        snapshot.plan_digest,
        snapshot.engine_version,
        snapshot.zap_version,
        snapshot.format,
    )
    return obs.digest(header, snapshot.items)


def _items(audit_id: uuid.UUID, snapshot: WebSnapshot) -> list[dict[str, Any]]:
    if snapshot.zap_version != obs.ZAP_VERSION:
        raise NormalizationError("snapshot engine")
    if snapshot_digest(audit_id, snapshot) != snapshot.digest:
        raise NormalizationError("snapshot digest")
    items: list[dict[str, Any]] = []
    for data in snapshot.items:
        try:
            item = json.loads(data)
            canonical = obs.check_item(item, snapshot.format)
        except ValueError:  # включая ObservationsError и ошибки разбора
            raise NormalizationError("snapshot item") from None
        if canonical != data:
            raise NormalizationError("snapshot item")
        items.append(item)
    return items


def normalize_snapshot(
    audit_id: uuid.UUID, snapshot: WebSnapshot, plan_digest: str, plan: Sequence[PlanStep]
) -> NormalizedResult:
    """Снимок + сохранённый план → результат norm/2, иначе отказ."""
    if snapshot.plan_digest != plan_digest:
        raise NormalizationError("snapshot plan")
    planned = sorted(plan, key=lambda s: s.ordinal)
    if snapshot.format != plan_format(s.role for s in planned):
        raise NormalizationError("snapshot format")
    items = _items(audit_id, snapshot)
    steps: list[StepObservation] = []
    findings: list[StepFinding] = []
    for item in items:
        index = item["i"]
        if index >= len(planned):
            raise NormalizationError("step not planned")
        step = planned[index]
        if item["t"] == "S":
            if (item["rid"], item.get("rl", obs.ROUTE)) != (step.route_id, step.role.value):
                raise NormalizationError("step mismatch")
            redirect = None if item["rd"] is None else RedirectScope(item["rd"])
            steps.append(
                StepObservation(
                    step.ordinal, HttpMethod(item["m"]), item["tp"], item["s"], redirect
                )
            )
        else:
            findings.append(
                StepFinding(
                    step.ordinal,
                    item["r"],
                    item["pl"],
                    _SEVERITY[item["rk"]],
                    _CONFIDENCE[item["cf"]],
                    item["cwe"],
                )
            )
    return normalize_steps(plan, steps, findings)


def _endpoint(step: PlanStep, o: StepObservation) -> StepEndpoint:
    if o.method is not step.method or o.path_template != step.path_template:
        raise NormalizationError("step mismatch")
    if type(o.status) is not int or not 100 <= o.status <= 599:
        raise NormalizationError("step status")
    if (
        step.role not in (PlanStepRole.ROUTE, PlanStepRole.AUTH_POST_LOGOUT_VERIFY)
        and o.status != step.expected_status
    ):
        raise NormalizationError("auth step status")
    return StepEndpoint(o.method, o.path_template, o.status, step.ordinal, step.role, o.redirect)


def _step(f: ObservedFinding) -> StepEndpoint:
    if not isinstance(f.endpoint, StepEndpoint):  # pragma: no cover - строится только здесь
        raise NormalizationError("finding step")
    return f.endpoint


def _fingerprint(f: ObservedFinding) -> str:
    return fingerprint_v2(f.engine, f.rule_ref, f.endpoint.method.value, f.endpoint.path)


def _order(f: ObservedFinding) -> tuple[Any, ...]:
    step = _step(f)
    return (step.role is not PlanStepRole.ROUTE, *priority(f), step.ordinal)


def normalize_steps(
    plan: Sequence[PlanStep],
    observations: Iterable[StepObservation],
    findings: Iterable[StepFinding],
) -> NormalizedResult:
    """Наблюдения, отнесённые к шагам плана, → результат norm/2."""
    by_ordinal = {s.ordinal: s for s in plan}
    endpoints: dict[int, StepEndpoint] = {}
    for o in observations:
        step = by_ordinal.get(o.ordinal)
        if step is None:
            raise NormalizationError("step not planned")
        if o.ordinal in endpoints:
            raise NormalizationError("duplicate step observation")
        endpoints[o.ordinal] = _endpoint(step, o)
    if not plan or len(by_ordinal) != len(plan) or endpoints.keys() != by_ordinal.keys():
        raise NormalizationError("plan coverage")
    raw = list(findings)
    if len(raw) > MAX_FINDINGS:
        raise NormalizationError("too many findings", ErrorCode.LIMIT_EXCEEDED)
    known = frozenset(endpoints.values())
    checked: list[ObservedFinding] = []
    for f in raw:
        endpoint = endpoints.get(f.ordinal)
        if endpoint is None:
            raise NormalizationError("finding step")
        finding = ObservedFinding(
            ZAP_ENGINE, f.rule_ref, f.plugin_id, f.severity, f.confidence, f.cwe_id, endpoint
        )
        checked.append(validate_finding(finding, known))
    try:
        logical = deduplicate(checked, title_for, remediation_for, key=_fingerprint, order=_order)
    except NormalizationError:
        raise
    except Exception:
        raise NormalizationError("finding catalog") from None
    ordered = tuple(endpoints[k] for k in sorted(endpoints))
    return NormalizedResult(ordered, logical, WEB_NORMALIZATION_VERSION)
