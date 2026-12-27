"""Дифференциальный анализ двух аудитов (T-017, REQ-025…REQ-027, D-021).

Не зависит от HTTP API, SQLite, ZAP и лаборатории: работает только на снимках сохранённых
нормализованных результатов. Результат детерминирован и не зависит от порядка входа.

Роли направленные: baseline B и candidate C; перестановка меняет разности и относительные метрики.
Отсутствие находки в C **не означает устранения** (REQ-027): группы называются «наблюдается только
в baseline/candidate/в обоих», статусов «устранено/исправлено» нет.

- Endpoint: ключ (метод, путь); код ответа в ключ не входит. Для общих endpoints сравниваются
  наборы кодов, классы ответов, признаки 2xx и 401/403.
- Находка: ключ — fingerprint v1. Для общих находок сравниваются атрибуты основного варианта
  (D-020), коды, число вариантов, согласованность и множество вариантов `finding_occurrence`.

Веб-аудиты (`nulltrace-diff/2`, T-031) — `compare_web`: те же правила отдельно для маршрутов
(`ROUTE`; по ним считаются все метрики) и для служебных действий аутентификации (`AUTH_*`).
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import replace

from nulltrace.analysis.comparison_schemas import (
    ALGORITHM_VERSION_WEB,
    GROUP_ORDER,
    SUPPORTED_NORMALIZATION_VERSIONS,
    AuditMeta,
    AuditSnapshot,
    ComparisonResult,
    DiffGroup,
    EndpointDiff,
    EndpointMetrics,
    EndpointSide,
    FindingDiff,
    FindingMetrics,
    FindingSnapshot,
    IncompatibilityReason,
    SeverityBucket,
    SeverityChange,
)
from nulltrace.analysis.deduplication import SEVERITY_RANK
from nulltrace.analysis.metrics import set_metrics
from nulltrace.analysis.results import is_service
from nulltrace.audits.executor import ObservedEndpoint
from nulltrace.db.models import AuditMode, HttpMethod, Severity, TargetType

EndpointKey = tuple[HttpMethod, str]


class SnapshotError(ValueError):
    """Снимок аудита нарушает инварианты нормализации (дубликаты ключей)."""


# --- совместимость --------------------------------------------------------------------------------


def incompatibility(baseline: AuditMeta, candidate: AuditMeta) -> tuple[IncompatibilityReason, ...]:
    """Причины несовместимости (пусто — аудиты можно сравнивать). Статус проверяется отдельно.

    Режимы аудитов могут различаться (BLACK_BOX ↔ GRAY_BOX); хронологический порядок не требуется.
    """
    reasons: list[IncompatibilityReason] = []
    if baseline.id == candidate.id:
        reasons.append(IncompatibilityReason.SAME_AUDIT)
    if baseline.target_id != candidate.target_id:
        reasons.append(IncompatibilityReason.TARGET_MISMATCH)
    same_type = baseline.target_type is candidate.target_type
    if not same_type:
        reasons.append(IncompatibilityReason.TARGET_TYPE_MISMATCH)
    # У веб-аудита сценария нет: покрытие задаёт план (§10).
    if baseline.target_type is TargetType.TRAINING_LAB and (
        baseline.scenario_version is None or baseline.scenario_version != candidate.scenario_version
    ):
        reasons.append(IncompatibilityReason.SCENARIO_VERSION_MISMATCH)
    if baseline.engine_version is None or baseline.engine_version != candidate.engine_version:
        reasons.append(IncompatibilityReason.ENGINE_VERSION_MISMATCH)
    versions = (baseline.normalization_version, candidate.normalization_version)
    if any(
        a.normalization_version not in SUPPORTED_NORMALIZATION_VERSIONS[a.target_type]
        for a in (baseline, candidate)
    ):
        reasons.append(IncompatibilityReason.NORMALIZATION_VERSION_UNSUPPORTED)
    elif versions[0] != versions[1]:
        reasons.append(IncompatibilityReason.NORMALIZATION_VERSION_MISMATCH)
    if same_type and baseline.target_type is TargetType.WEB_APPLICATION:
        reasons += _web_incompatibility(baseline, candidate)
    return tuple(reasons)


def _web_incompatibility(
    baseline: AuditMeta, candidate: AuditMeta
) -> tuple[IncompatibilityReason, ...]:
    """§10: равные манифест, набор маршрутов и политика; у двух GRAY_BOX — и контекст
    аутентификации. BLACK_BOX ↔ GRAY_BOX сравнимы."""
    b, c = baseline.web, candidate.web
    if b is None or c is None or b.coverage != c.coverage:
        return (IncompatibilityReason.COVERAGE_MISMATCH,)
    if (
        baseline.mode is AuditMode.GRAY_BOX
        and candidate.mode is AuditMode.GRAY_BOX
        and b.auth_context_digest != c.auth_context_digest
    ):
        return (IncompatibilityReason.AUTH_CONTEXT_MISMATCH,)
    return ()


# --- endpoints ------------------------------------------------------------------------------------


def endpoint_statuses(endpoints: Iterable[ObservedEndpoint]) -> dict[EndpointKey, tuple[int, ...]]:
    seen: set[ObservedEndpoint] = set()
    grouped: dict[EndpointKey, set[int]] = {}
    for e in endpoints:
        if e in seen:
            raise SnapshotError("duplicate endpoint observation")
        seen.add(e)
        grouped.setdefault((e.method, e.path), set()).add(e.status)
    return {k: tuple(sorted(v)) for k, v in grouped.items()}


def _endpoint_order(d: EndpointDiff) -> tuple[str, str]:
    return (d.path, d.method.value)


def compare_endpoints(
    baseline: Iterable[ObservedEndpoint], candidate: Iterable[ObservedEndpoint]
) -> tuple[EndpointDiff, ...]:
    b, c = endpoint_statuses(baseline), endpoint_statuses(candidate)
    out: list[EndpointDiff] = []
    for key in b.keys() | c.keys():
        b_side = EndpointSide(b[key]) if key in b else None
        c_side = EndpointSide(c[key]) if key in c else None
        group = _group(b_side is not None, c_side is not None)
        out.append(EndpointDiff(key[0], key[1], group, b_side, c_side))
    return tuple(sorted(out, key=_endpoint_order))


def _group(in_baseline: bool, in_candidate: bool) -> DiffGroup:
    if in_baseline and in_candidate:
        return DiffGroup.COMMON
    return DiffGroup.BASELINE_ONLY if in_baseline else DiffGroup.CANDIDATE_ONLY


# --- находки --------------------------------------------------------------------------------------


def _by_fingerprint(findings: Iterable[FindingSnapshot]) -> dict[str, FindingSnapshot]:
    out: dict[str, FindingSnapshot] = {}
    for f in findings:
        if f.fingerprint in out:
            raise SnapshotError("duplicate fingerprint")
        if not f.variants:
            raise SnapshotError("finding without variants")
        out[f.fingerprint] = f
    return out


def finding_order(d: FindingDiff) -> tuple[int, int, str, str, str, str]:
    """Группа → severity ↓ (в candidate, иначе в baseline) → правило → путь → метод →
    fingerprint."""
    side = d.candidate if d.candidate is not None else d.baseline
    severity = side.severity if side is not None else Severity.UNKNOWN
    return (
        GROUP_ORDER[d.group],
        -SEVERITY_RANK[severity],
        d.rule_id,
        d.path,
        d.method.value,
        d.fingerprint,
    )


def compare_findings(
    baseline: Iterable[FindingSnapshot], candidate: Iterable[FindingSnapshot]
) -> tuple[FindingDiff, ...]:
    b, c = _by_fingerprint(baseline), _by_fingerprint(candidate)
    out: list[FindingDiff] = []
    for fp in b.keys() | c.keys():
        bf, cf = b.get(fp), c.get(fp)
        ref = cf if cf is not None else bf
        if ref is None:  # pragma: no cover - fp из объединения ключей
            raise SnapshotError("fingerprint")
        out.append(
            FindingDiff(
                fingerprint=fp,
                engine=ref.engine,
                rule_id=ref.rule_id,
                title=ref.title,
                group=_group(bf is not None, cf is not None),
                baseline=bf,
                candidate=cf,
            )
        )
    return tuple(sorted(out, key=finding_order))


# --- метрики --------------------------------------------------------------------------------------


def _keys(
    statuses: dict[EndpointKey, tuple[int, ...]], pred: Callable[[EndpointSide], bool]
) -> set[EndpointKey]:
    return {k for k, v in statuses.items() if pred(EndpointSide(v))}


def endpoint_metrics(
    baseline: tuple[ObservedEndpoint, ...],
    candidate: tuple[ObservedEndpoint, ...],
    diffs: tuple[EndpointDiff, ...],
) -> EndpointMetrics:
    b, c = endpoint_statuses(baseline), endpoint_statuses(candidate)
    return EndpointMetrics(
        unique=set_metrics(b, c),
        success=set_metrics(_keys(b, lambda s: s.success), _keys(c, lambda s: s.success)),
        access_denied=set_metrics(
            _keys(b, lambda s: s.access_denied), _keys(c, lambda s: s.access_denied)
        ),
        baseline_observations=len(baseline),
        candidate_observations=len(candidate),
        common_statuses_changed=sum(1 for d in diffs if d.statuses_changed),
    )


def finding_metrics(
    baseline: tuple[FindingSnapshot, ...],
    candidate: tuple[FindingSnapshot, ...],
    diffs: tuple[FindingDiff, ...],
) -> FindingMetrics:
    b_sev = Counter(f.severity for f in baseline)
    c_sev = Counter(f.severity for f in candidate)
    b_only = Counter(
        d.baseline.severity for d in diffs if d.group is DiffGroup.BASELINE_ONLY and d.baseline
    )
    c_only = Counter(
        d.candidate.severity for d in diffs if d.group is DiffGroup.CANDIDATE_ONLY and d.candidate
    )
    transitions: Counter[tuple[Severity, Severity]] = Counter()
    unchanged: Counter[Severity] = Counter()
    for d in diffs:
        if d.baseline is None or d.candidate is None:
            continue
        if d.baseline.severity == d.candidate.severity:
            unchanged[d.baseline.severity] += 1
        else:
            transitions[(d.baseline.severity, d.candidate.severity)] += 1
    buckets = tuple(
        SeverityBucket(
            severity=s,
            baseline=b_sev[s],
            candidate=c_sev[s],
            baseline_only=b_only[s],
            candidate_only=c_only[s],
            common_unchanged=unchanged[s],
            changed_from=sum(n for (frm, _), n in transitions.items() if frm == s),
            changed_to=sum(n for (_, to), n in transitions.items() if to == s),
        )
        for s in Severity
    )
    changes = tuple(
        SeverityChange(frm, to, n)
        for (frm, to), n in sorted(
            transitions.items(), key=lambda kv: (-SEVERITY_RANK[kv[0][0]], -SEVERITY_RANK[kv[0][1]])
        )
    )
    return FindingMetrics(
        findings=set_metrics((f.fingerprint for f in baseline), (f.fingerprint for f in candidate)),
        by_severity=buckets,
        severity_changes=changes,
        common_changed=sum(1 for d in diffs if d.changed_fields),
        unique_rules=set_metrics(
            ((f.engine, f.rule_id) for f in baseline), ((f.engine, f.rule_id) for f in candidate)
        ),
    )


def compare(baseline: AuditSnapshot, candidate: AuditSnapshot) -> ComparisonResult:
    """Сравнение снимков baseline → candidate (направленное)."""
    endpoint_diffs = compare_endpoints(baseline.endpoints, candidate.endpoints)
    finding_diffs = compare_findings(baseline.findings, candidate.findings)
    return ComparisonResult(
        endpoints=endpoint_diffs,
        findings=finding_diffs,
        endpoint_metrics=endpoint_metrics(baseline.endpoints, candidate.endpoints, endpoint_diffs),
        finding_metrics=finding_metrics(baseline.findings, candidate.findings, finding_diffs),
    )


def _by_role(snapshot: AuditSnapshot, service: bool) -> AuditSnapshot:
    return AuditSnapshot(
        tuple(e for e in snapshot.endpoints if is_service(e) is service),
        tuple(f for f in snapshot.findings if is_service(f.endpoint) is service),
    )


def compare_web(baseline: AuditSnapshot, candidate: AuditSnapshot) -> ComparisonResult:
    """`nulltrace-diff/2`: `compare` по шагам `ROUTE`, служебные действия — отдельно, без метрик."""
    b, c = _by_role(baseline, service=True), _by_role(candidate, service=True)
    return replace(
        compare(_by_role(baseline, service=False), _by_role(candidate, service=False)),
        algorithm_version=ALGORITHM_VERSION_WEB,
        service_endpoints=compare_endpoints(b.endpoints, c.endpoints),
        service_findings=compare_findings(b.findings, c.findings),
    )
