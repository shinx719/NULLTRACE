"""Сервис отчётов (T-019, D-023): сборка модели отчёта из сохранённых данных и рендеринг.

Отчёт строится только из сохранённых нормализованных результатов (T-016) и результата сравнения
текущего алгоритма (T-017, `ComparisonService.get` с его проверками). Нормализация и
дифференциальный алгоритм не дублируются; ZAP, лаборатория и новый аудит не вызываются; сетевых
обращений нет. Отчёт не сохраняется: формируется в памяти на каждый запрос и не пишется на диск.

Ограничения (REQ-046, D-023):
- объём данных ограничен лимитами аудита T-015/T-016 (≤ 5 000 находок, ≤ 10 000 наблюдений
  endpoints на аудит; сравнение — объём двух аудитов);
- `MAX_ROWS` — строки отчёта (находки + endpoints) для HTML и JSON: покрывает максимальное
  сравнение двух аудитов в пределах лимитов, поэтому любой допустимый аудит или сравнение
  выгружается целиком;
- `MAX_PDF_UNITS` — для PDF: время генерации растёт линейно по числу выводимых элементов и объёму
  текста (замер D-023 после ревью I1). Единица — строка таблицы с коротким текстом (≈ 2 мс):
  блок находки аудита — 20, сравнения — 28, каждая строка таблицы вариантов — 1, строка
  endpoint — 1, плюс 1 за каждые `PDF_TEXT_CHARS_PER_UNIT` знаков длинных значений (путь, списки
  HTTP-статусов). Предел соответствует расчётному времени ≈ `PDF_TIME_BUDGET_S` — это ориентир для
  выбора предела, а не жёсткий тайм-аут генерации; больший отчёт — в HTML или JSON;
- `MAX_DOCUMENT_BYTES` — проверка размера готового документа: не выдаёт чрезмерно большой
  документ, но не ограничивает пиковую память генерации (её ограничивают предварительные лимиты
  и `MAX_CONCURRENT`);
- `MAX_CONCURRENT` — одновременные генерации; при превышении — 429 `REPORT_BUSY`.
Веб-аудиты (T-031) — `nulltrace-report/2`: метрики и основные списки — по маршрутам области, шаги
`AUTH_*` — отдельной группой; рендереры и лимиты общие.
При превышении лимита отчёт не выдаётся (ни повреждённым, ни усечённым): `REPORT_TOO_LARGE`.
Ошибка экспорта не меняет статус аудита: сервис только читает.
"""

from __future__ import annotations

import enum
import threading
import uuid
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from nulltrace import __version__
from nulltrace.analysis.comparison_schemas import (
    WEB_NOTICES,
    AuditMeta,
    EndpointDiff,
    FindingDiff,
    FindingSnapshot,
    Variant,
    WebScope,
    variant_order,
    web_notices,
)
from nulltrace.analysis.deduplication import SEVERITY_RANK
from nulltrace.analysis.metrics import SetMetrics, to_float
from nulltrace.analysis.normalization import aggregate_endpoints
from nulltrace.analysis.results import is_service, select_findings, summarize
from nulltrace.analysis.schemas import FindingView, ResponseClass
from nulltrace.audits.executor import StepEndpoint
from nulltrace.audits.results import AuditResults, ResultsService
from nulltrace.comparisons.service import ComparisonService, audit_meta
from nulltrace.core.errors import AppError, ErrorCode
from nulltrace.db.engine import session_scope
from nulltrace.db.models import Audit, Finding, Severity, Target
from nulltrace.reports import texts
from nulltrace.reports.report_schemas import (
    AuditInfo,
    AuditReport,
    AuditReportCore,
    AuditSummary,
    ComparisonInfo,
    ComparisonReport,
    ComparisonReportCore,
    ConfidenceCount,
    CoverageItem,
    EndpointDiffItem,
    EndpointItem,
    EndpointMetricsItem,
    FindingDiffItem,
    FindingItem,
    FindingMetricsItem,
    FindingSideItem,
    Notice,
    Recommendation,
    ScopeInfo,
    SetMetricsItem,
    SeverityBucketItem,
    SeverityChangeItem,
    SeverityCount,
    TargetInfo,
    TargetType,
    VariantItem,
    Versions,
    WebAuditInfo,
    WebAuditReport,
    WebComparisonReport,
    WebTargetInfo,
)

MAX_ROWS = 30_000  # 2 × (5 000 находок + 10 000 endpoints)
MAX_PDF_UNITS = 7_000
PDF_FINDING_UNITS = {"audit": 20, "comparison": 28}
PDF_VARIANT_UNITS = 1
PDF_TEXT_CHARS_PER_UNIT = 48
PDF_TIME_BUDGET_S = 15  # расчётный ориентир для MAX_PDF_UNITS (не тайм-аут)
MAX_DOCUMENT_BYTES = 64 * 1024 * 1024
MAX_CONCURRENT = 2


class ReportFormat(enum.StrEnum):
    HTML = "html"
    PDF = "pdf"
    JSON = "json"


MEDIA_TYPE = {
    ReportFormat.HTML: "text/html; charset=utf-8",
    ReportFormat.PDF: "application/pdf",
    ReportFormat.JSON: "application/json",
}


@dataclass(frozen=True, slots=True)
class RenderedReport:
    content: bytes
    media_type: str
    filename: str  # фиксированный префикс + тип + проверенный UUID; без пользовательских строк


def filename_for(kind: str, object_id: uuid.UUID, fmt: ReportFormat) -> str:
    return f"nulltrace-{kind}-report-{object_id}.{fmt.value}"


def _text_units(*values: str) -> int:
    return sum(len(v) for v in values) // PDF_TEXT_CHARS_PER_UNIT


def _statuses_text(values: Iterable[int] | None) -> str:
    return ", ".join(map(str, values or ()))


def _diffs(report: ComparisonReportCore) -> tuple[list[FindingDiffItem], list[EndpointDiffItem]]:
    """Все выводимые строки сравнения, включая группу служебных действий."""
    if isinstance(report, WebComparisonReport):
        return (
            [*report.findings, *report.service_findings],
            [*report.endpoints, *report.service_endpoints],
        )
    return report.findings, report.endpoints


def _audit_findings(report: AuditReportCore) -> list[FindingItem]:
    if isinstance(report, WebAuditReport):
        return [*report.findings, *report.service_findings]
    return report.findings


def report_rows(report: AuditReportCore | ComparisonReportCore) -> int:
    """Строки HTML и JSON: находки, endpoints и шаги покрытия плана."""
    if isinstance(report, ComparisonReportCore):
        findings, endpoints = _diffs(report)
        return len(findings) + len(endpoints)
    coverage = len(report.coverage) if isinstance(report, WebAuditReport) else 0
    return len(_audit_findings(report)) + len(report.endpoints) + coverage


def pdf_units(kind: str, report: AuditReportCore | ComparisonReportCore) -> int:
    """Расчётная стоимость PDF (ревью PR #12, I1): находки, все выводимые строки вариантов,
    endpoints и объём длинного текста. Значения — в D-023 п. 8."""
    if isinstance(report, AuditReportCore):
        findings = _audit_findings(report)
        units = PDF_FINDING_UNITS[kind] * len(findings)
        for f in findings:
            units += PDF_VARIANT_UNITS * len(f.variants)
            units += _text_units(f.path, _statuses_text(f.observed_statuses))
        for e in report.endpoints:
            units += 1 + _text_units(e.path, _statuses_text(e.statuses))
        if isinstance(report, WebAuditReport):
            units += sum(1 + _text_units(x.path) for x in report.coverage)
        return units
    diffs, endpoints = _diffs(report)
    units = PDF_FINDING_UNITS[kind] * len(diffs)
    for d in diffs:
        sides = [s for s in (d.baseline, d.candidate) if s is not None]
        rows = sum(len(s.variants) for s in sides)
        rows += len(d.appeared_variants) + len(d.disappeared_variants)
        units += PDF_VARIANT_UNITS * rows
        units += _text_units(d.path, *(_statuses_text(s.observed_statuses) for s in sides))
    for x in endpoints:
        row = 1 + _text_units(
            x.path, _statuses_text(x.baseline_statuses), _statuses_text(x.candidate_statuses)
        )
        units += 2 * row if x.statuses_changed else row  # строка и в 3.4, и в 4.5
    return units


def _now() -> datetime:
    return datetime.now(UTC).replace(microsecond=0)


def _variant(v: Variant) -> VariantItem:
    return VariantItem(
        status_code=v.status, severity=v.severity, confidence=v.confidence, cwe_id=v.cwe_id
    )


def _audit_info(a: Audit) -> AuditInfo:
    return AuditInfo(
        id=a.id,
        mode=a.mode,
        status=a.status,
        created_at=a.created_at,
        started_at=a.started_at,
        finished_at=a.finished_at,
        engine_version=a.engine_version,
        scenario_version=a.scenario_version,
        normalization_version=a.normalization_version,
    )


def _target_info(t: Target) -> TargetInfo:
    if t.lab_profile_id is None:  # pragma: no cover - CHECK схемы: учебная цель имеет профиль
        raise AppError(ErrorCode.INTERNAL_ERROR)
    return TargetInfo(id=t.id, name=t.name, lab_profile_id=t.lab_profile_id)


def _web_target_info(t: Target) -> WebTargetInfo:
    if t.stand_id is None:  # pragma: no cover - CHECK схемы: веб-цель имеет стенд
        raise AppError(ErrorCode.INTERNAL_ERROR)
    return WebTargetInfo(
        id=t.id, name=t.name, target_type=TargetType(t.target_type), stand_id=t.stand_id
    )


def _web_audit_info(a: Audit, scope: WebScope) -> WebAuditInfo:
    return WebAuditInfo(
        **_audit_info(a).model_dump(),
        session_state=a.session_state,
        scope=ScopeInfo(
            revision_no=scope.revision_no,
            manifest_digest=scope.manifest_digest,
            policy_version=scope.policy_version,
            route_set_digest=scope.route_set_digest,
            plan_digest=scope.plan_digest,
            auth_context_digest=scope.auth_context_digest,
            revoked=scope.revoked,
        ),
    )


def _web_notices(*audits: AuditMeta) -> list[Notice]:
    return [Notice(code=code, message=WEB_NOTICES[code]) for code in web_notices(*audits)]


def _finding_item(f: FindingView, variants: Iterable[Variant]) -> FindingItem:
    return FindingItem(
        fingerprint=f.fingerprint,
        engine=f.engine,
        rule_id=f.rule_id,
        title=f.title,
        severity=f.severity,
        confidence=f.confidence,
        cwe_id=f.cwe_id,
        method=f.endpoint.method,
        path=f.endpoint.path,
        status_code=f.endpoint.status,
        observed_statuses=list(f.observed_statuses),
        occurrences=f.occurrences,
        attributes_consistent=f.attributes_consistent,
        variants=[_variant(v) for v in variants],
        remediation=f.remediation,
    )


def _recommendations(
    items: Iterable[tuple[str, str, str, Severity, str]],
) -> list[Recommendation]:
    """(engine, rule_id, title, severity, remediation) → по одной рекомендации на правило."""
    grouped: dict[tuple[str, str], list[tuple[str, Severity, str]]] = {}
    for engine, rule_id, title, severity, remediation in items:
        grouped.setdefault((engine, rule_id), []).append((title, severity, remediation))
    out = []
    for (engine, rule_id), rows in grouped.items():
        title, _, remediation = rows[0]
        top = max((r[1] for r in rows), key=lambda s: SEVERITY_RANK[s])
        out.append(
            Recommendation(
                engine=engine,
                rule_id=rule_id,
                title=title,
                max_severity=top,
                findings=len(rows),
                remediation=remediation,
            )
        )
    return sorted(out, key=lambda r: (-SEVERITY_RANK[r.max_severity], r.engine, r.rule_id))


def _set(m: SetMetrics) -> SetMetricsItem:
    return SetMetricsItem(
        baseline_count=m.baseline_count,
        candidate_count=m.candidate_count,
        baseline_only_count=m.baseline_only_count,
        candidate_only_count=m.candidate_only_count,
        common_count=m.common_count,
        union_count=m.union_count,
        jaccard_similarity=m.jaccard_similarity,
        relative_change=m.relative_change,
    )


def _side(f: FindingSnapshot | None) -> FindingSideItem | None:
    if f is None:
        return None
    return FindingSideItem(
        severity=f.severity,
        confidence=f.confidence,
        cwe_id=f.cwe_id,
        status_code=f.endpoint.status,
        observed_statuses=list(f.observed_statuses),
        occurrences=f.occurrences,
        attributes_consistent=f.attributes_consistent,
        variants=[_variant(v) for v in sorted(f.variants, key=variant_order)],
    )


def _endpoint_diff(d: EndpointDiff) -> EndpointDiffItem:
    return EndpointDiffItem(
        method=d.method,
        path=d.path,
        group=d.group,
        baseline_statuses=None if d.baseline is None else list(d.baseline.statuses),
        candidate_statuses=None if d.candidate is None else list(d.candidate.statuses),
        appeared_statuses=list(d.appeared_statuses),
        disappeared_statuses=list(d.disappeared_statuses),
        statuses_changed=d.statuses_changed,
    )


def _finding_diff(d: FindingDiff, remediation: str) -> FindingDiffItem:
    return FindingDiffItem(
        fingerprint=d.fingerprint,
        engine=d.engine,
        rule_id=d.rule_id,
        title=d.title,
        method=d.method,
        path=d.path,
        group=d.group,
        baseline=_side(d.baseline),
        candidate=_side(d.candidate),
        changed_fields=list(d.changed_fields),
        appeared_variants=[_variant(v) for v in d.appeared_variants],
        disappeared_variants=[_variant(v) for v in d.disappeared_variants],
        remediation=remediation,
    )


def _versions(meta: AuditInfo | AuditMeta, algorithm: str | None = None) -> Versions:
    return Versions(
        platform=__version__,
        engine=meta.engine_version,
        scenario=meta.scenario_version,
        normalization=meta.normalization_version,
        comparison_algorithm=algorithm,
    )


class ReportService:
    def __init__(
        self,
        factory: sessionmaker[Session],
        results: ResultsService,
        comparisons: ComparisonService,
    ) -> None:
        self._factory = factory
        self._results = results
        self._comparisons = comparisons
        self._slots = threading.BoundedSemaphore(MAX_CONCURRENT)

    # --- модель отчёта -------------------------------------------------------------------------

    def audit_report(self, audit_id: uuid.UUID) -> AuditReport | WebAuditReport:
        results = self._results.load(audit_id)  # 404 / 409 RESULTS_NOT_AVAILABLE
        web = results.web  # область и план прочитаны и сверены вместе с результатами (T-035)
        audit = _audit_info(results.audit)
        summary = summarize(results.endpoints, results.findings)
        limited = audit.normalization_version is None
        findings = self._finding_items(results, service=False)
        endpoints = [
            EndpointItem(
                method=e.method,
                path=e.path,
                statuses=list(e.statuses),
                success=e.success,
                redirect=e.redirect,
                access_denied=e.access_denied,
            )
            for e in aggregate_endpoints(e for e in results.endpoints if not is_service(e))
        ]
        by_class = summary.unique_endpoints_by_class
        notices = [texts.PASSIVE_NOTICE if web is None else texts.WEB_PASSIVE_NOTICE]
        if limited:
            notices.append(texts.HISTORICAL_NOTICE)
        if not findings:
            notices.append(texts.NO_FINDINGS_NOTICE)
        report_summary = AuditSummary(
            http_observations=summary.http_observations,
            unique_endpoints=summary.unique_endpoints,
            endpoints_success=by_class[ResponseClass.SUCCESS],
            endpoints_redirect=by_class[ResponseClass.REDIRECT],
            endpoints_access_denied=by_class[ResponseClass.ACCESS_DENIED],
            endpoints_other=by_class[ResponseClass.OTHER],
            findings=summary.findings,
            unique_rules=summary.unique_rules,
            by_severity=[
                SeverityCount(severity=s, count=n) for s, n in summary.findings_by_severity.items()
            ],
            by_confidence=[
                ConfidenceCount(confidence=c, count=n)
                for c, n in summary.findings_by_confidence.items()
            ],
        )
        recommendations = _recommendations(
            (f.engine, f.rule_id, f.title, f.severity, f.remediation) for f in findings
        )
        if web is None:
            return AuditReport(
                generated_at=_now(),
                versions=_versions(audit),
                target=_target_info(results.target),
                audit=audit,
                limited_data=limited,
                summary=report_summary,
                findings=findings,
                endpoints=endpoints,
                recommendations=recommendations,
                notices=notices,
            )
        info = _web_audit_info(results.audit, web.scope)
        notices += _web_notices(audit_meta(results.audit, results.target, web.scope))
        return WebAuditReport(
            generated_at=_now(),
            versions=_versions(audit),
            target=_web_target_info(results.target),
            audit=info,
            limited_data=limited,
            summary=report_summary,
            findings=findings,
            endpoints=endpoints,
            recommendations=recommendations,
            notices=notices,
            coverage=[
                CoverageItem(
                    ordinal=e.ordinal,
                    role=e.role,
                    route_id=web.expected[e.ordinal][0],
                    method=e.method,
                    path=e.path,
                    expected_status=web.expected[e.ordinal][1],
                    status=e.status,
                    redirect=e.redirect,
                )
                for e in sorted(
                    (x for x in results.endpoints if isinstance(x, StepEndpoint)),
                    key=lambda x: x.ordinal,
                )
            ],
            service_findings=self._finding_items(results, service=True),
        )

    @staticmethod
    def _finding_items(results: AuditResults, service: bool) -> list[FindingItem]:
        return [
            _finding_item(f, results.variants.get(f.id, ()))
            for f in select_findings(results.findings)
            if is_service(f.endpoint) is service
        ]

    def comparison_report(self, comparison_id: uuid.UUID) -> ComparisonReport | WebComparisonReport:
        # 404, 409 COMPARISON_VERSION_UNSUPPORTED, RESULTS_NOT_AVAILABLE, AUDITS_INCOMPATIBLE —
        # проверки T-017; результат — текущий алгоритм на сохранённых данных.
        loaded = self._comparisons.load(comparison_id)
        record, result = loaded.record, loaded.result
        web = None
        if loaded.web is not None:  # только сверенные данные той же транзакции (T-035)
            b, c = loaded.web
            if b.web is None or c.web is None:  # pragma: no cover - веб-результаты с областью
                raise AppError(ErrorCode.INTERNAL_ERROR)
            baseline_info, candidate_info = _audit_info(b.audit), _audit_info(c.audit)
            remediation = {
                (side.audit.id, f.fingerprint): f.remediation
                for side in (b, c)
                for f in side.findings
            }
            web = (
                _web_target_info(b.target),
                _web_audit_info(b.audit, b.web.scope),
                _web_audit_info(c.audit, c.web.scope),
            )
            lab = None
        else:
            with session_scope(self._factory) as s:
                target = s.get(Target, record.target_id)
                baseline = s.get(Audit, record.baseline.id)
                candidate = s.get(Audit, record.candidate.id)
                if target is None or baseline is None or candidate is None:  # pragma: no cover - FK
                    raise AppError(ErrorCode.INTERNAL_ERROR)
                remediation = {
                    (audit_id, fp): text
                    for audit_id, fp, text in s.execute(
                        select(Finding.audit_id, Finding.fingerprint, Finding.remediation).where(
                            Finding.audit_id.in_((baseline.id, candidate.id))
                        )
                    )
                }
                baseline_info, candidate_info = _audit_info(baseline), _audit_info(candidate)
                lab = _target_info(target)

        def remediation_of(d: FindingDiff) -> str:
            key = (
                candidate_info.id if d.candidate is not None else baseline_info.id,
                d.fingerprint,
            )
            text = remediation.get(key)
            if text is None:  # pragma: no cover - находка сравнения есть в БД
                raise AppError(ErrorCode.INTERNAL_ERROR)
            return text

        findings = [_finding_diff(d, remediation_of(d)) for d in result.findings]
        em, fm = result.endpoint_metrics, result.finding_metrics
        versions = _versions(baseline_info, record.algorithm_version)
        comparison = ComparisonInfo(
            id=record.id,
            algorithm_version=record.algorithm_version,
            created_at=record.created_at,
        )
        endpoint_metrics = EndpointMetricsItem(
            unique=_set(em.unique),
            success=_set(em.success),
            access_denied=_set(em.access_denied),
            baseline_observations=em.baseline_observations,
            candidate_observations=em.candidate_observations,
            common_statuses_changed=em.common_statuses_changed,
        )
        finding_metrics = FindingMetricsItem(
            findings=_set(fm.findings),
            by_severity=[
                SeverityBucketItem(
                    severity=b.severity,
                    baseline=b.baseline,
                    candidate=b.candidate,
                    baseline_only=b.baseline_only,
                    candidate_only=b.candidate_only,
                    common_unchanged=b.common_unchanged,
                    changed_from=b.changed_from,
                    changed_to=b.changed_to,
                    relative_change=(
                        None
                        if b.relative_change_exact is None
                        else to_float(b.relative_change_exact)
                    ),
                )
                for b in fm.by_severity
            ],
            severity_changes=[
                SeverityChangeItem(
                    from_severity=c.from_severity, to_severity=c.to_severity, count=c.count
                )
                for c in fm.severity_changes
            ],
            common_changed=fm.common_changed,
            unique_rules=_set(fm.unique_rules),
        )
        endpoints = [_endpoint_diff(d) for d in result.endpoints]
        recommendations = _recommendations(
            (
                f.engine,
                f.rule_id,
                f.title,
                max(
                    (side.severity for side in (f.baseline, f.candidate) if side is not None),
                    key=lambda sev: SEVERITY_RANK[sev],
                ),
                f.remediation,
            )
            for f in findings
        )
        if web is not None:
            return WebComparisonReport(
                generated_at=_now(),
                versions=versions,
                comparison=comparison,
                target=web[0],
                baseline=web[1],
                candidate=web[2],
                endpoint_metrics=endpoint_metrics,
                finding_metrics=finding_metrics,
                endpoints=endpoints,
                findings=findings,
                recommendations=recommendations,
                notices=[
                    texts.ABSENCE_NOTICE,
                    *_web_notices(record.baseline, record.candidate),
                    texts.METRICS_NOTICE,
                    texts.WEB_PASSIVE_NOTICE,
                ],
                service_endpoints=[_endpoint_diff(d) for d in result.service_endpoints],
                service_findings=[
                    _finding_diff(d, remediation_of(d)) for d in result.service_findings
                ],
            )
        if lab is None:  # pragma: no cover - ровно один из двух видов цели
            raise AppError(ErrorCode.INTERNAL_ERROR)
        return ComparisonReport(
            generated_at=_now(),
            versions=versions,
            comparison=comparison,
            target=lab,
            baseline=baseline_info,
            candidate=candidate_info,
            endpoint_metrics=endpoint_metrics,
            finding_metrics=finding_metrics,
            endpoints=endpoints,
            findings=findings,
            recommendations=recommendations,
            notices=[texts.ABSENCE_NOTICE, texts.METRICS_NOTICE, texts.PASSIVE_NOTICE],
        )

    # --- рендеринг -----------------------------------------------------------------------------

    def render(self, kind: str, object_id: uuid.UUID, fmt: ReportFormat) -> RenderedReport:
        """kind: `audit` или `comparison`. Только чтение; при любой ошибке документ не выдаётся."""
        if not self._slots.acquire(blocking=False):
            raise AppError(ErrorCode.REPORT_BUSY)
        try:
            return self._render(kind, object_id, fmt)
        finally:
            self._slots.release()

    def _render(self, kind: str, object_id: uuid.UUID, fmt: ReportFormat) -> RenderedReport:
        # Импорт здесь: рендереры PDF и HTML нужны только при генерации.
        from nulltrace.reports.html import render_html
        from nulltrace.reports.json_export import render_json
        from nulltrace.reports.pdf import render_pdf

        report = (
            self.audit_report(object_id) if kind == "audit" else self.comparison_report(object_id)
        )
        if (
            pdf_units(kind, report) > MAX_PDF_UNITS
            if fmt is ReportFormat.PDF
            else report_rows(report) > MAX_ROWS
        ):
            raise AppError(ErrorCode.REPORT_TOO_LARGE)
        if fmt is ReportFormat.HTML:
            content = render_html(report).encode("utf-8")
        elif fmt is ReportFormat.PDF:
            content = render_pdf(report)
        else:
            content = render_json(report)
        if len(content) > MAX_DOCUMENT_BYTES:
            raise AppError(ErrorCode.REPORT_TOO_LARGE)
        return RenderedReport(content, MEDIA_TYPE[fmt], filename_for(kind, object_id, fmt))
