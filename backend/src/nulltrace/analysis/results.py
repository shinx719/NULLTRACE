"""Агрегирование сохранённых результатов для чтения (T-016). Без HTTP API и SQLite.

Сортировка находок стабильна и не зависит от порядка строк в БД: severity по убыванию →
confidence по убыванию → rule_id → путь → метод → fingerprint.

Метрики веб-аудита считаются только по шагам `ROUTE` (архитектура v0.2.0 §10): наблюдения и находки
служебных шагов аутентификации в сводку не входят.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from nulltrace.analysis.deduplication import CONFIDENCE_RANK, SEVERITY_RANK
from nulltrace.analysis.normalization import aggregate_endpoints
from nulltrace.analysis.schemas import FindingView, ResponseClass, classify_status
from nulltrace.audits.executor import ObservedEndpoint, StepEndpoint
from nulltrace.db.models import Confidence, PlanStepRole, Severity


def finding_order(f: FindingView) -> tuple[int, int, str, str, str, str]:
    return (
        -SEVERITY_RANK[f.severity],
        -CONFIDENCE_RANK[f.confidence],
        f.rule_id,
        f.endpoint.path,
        f.endpoint.method.value,
        f.fingerprint,
    )


def select_findings(
    findings: Iterable[FindingView],
    severities: frozenset[Severity] | None = None,
    confidences: frozenset[Confidence] | None = None,
) -> list[FindingView]:
    selected = [
        f
        for f in findings
        if (not severities or f.severity in severities)
        and (not confidences or f.confidence in confidences)
    ]
    return sorted(selected, key=finding_order)


@dataclass(frozen=True, slots=True)
class ResultSummary:
    http_observations: int
    unique_endpoints: int
    observations_by_class: dict[ResponseClass, int]
    unique_endpoints_by_class: dict[ResponseClass, int]
    findings: int
    findings_by_severity: dict[Severity, int]
    findings_by_confidence: dict[Confidence, int]
    unique_rules: int
    service_endpoints: int = 0  # уникальные endpoints и находки шагов `AUTH_*` (T-031)
    service_findings: int = 0


def is_service(e: ObservedEndpoint) -> bool:
    """Наблюдение служебного шага аутентификации. Находка служебная, если таков её основной
    вариант: при наличии варианта на шаге `ROUTE` основным выбирается он (norm/2)."""
    return isinstance(e, StepEndpoint) and e.role is not PlanStepRole.ROUTE


def summarize(
    endpoints: Sequence[ObservedEndpoint], findings: Sequence[FindingView]
) -> ResultSummary:
    service_endpoints = len(aggregate_endpoints(e for e in endpoints if is_service(e)))
    service_findings = sum(1 for f in findings if is_service(f.endpoint))
    endpoints = [e for e in endpoints if not is_service(e)]
    findings = [f for f in findings if not is_service(f.endpoint)]
    unique = aggregate_endpoints(endpoints)
    by_class = Counter(classify_status(e.status) for e in endpoints)
    unique_by_class = Counter(c for u in unique for c in u.classes)
    severity = Counter(f.severity for f in findings)
    confidence = Counter(f.confidence for f in findings)
    return ResultSummary(
        http_observations=len(endpoints),
        unique_endpoints=len(unique),
        observations_by_class={c: by_class[c] for c in ResponseClass},
        unique_endpoints_by_class={c: unique_by_class[c] for c in ResponseClass},
        findings=len(findings),
        findings_by_severity={s: severity[s] for s in Severity},
        findings_by_confidence={c: confidence[c] for c in Confidence},
        unique_rules=len({(f.engine, f.rule_id) for f in findings}),
        service_endpoints=service_endpoints,
        service_findings=service_findings,
    )
