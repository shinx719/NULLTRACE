"""Маршруты сравнения аудитов `/v1/comparisons` (T-017, D-021).

Сравнение работает только на сохранённых нормализованных результатах: новый аудит, ZAP и лаборатория
не вызываются. Отсутствие в candidate не означает устранения (REQ-027): статусов «устранено» нет,
в ответах — машиночитаемое предупреждение `notice`.
"""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request, Response, status

from nulltrace.analysis.comparison_schemas import (
    ABSENCE_NOTICE_CODE,
    ABSENCE_NOTICE_MESSAGE,
    WEB_NOTICES,
    AuditMeta,
    ComparisonResult,
    DiffGroup,
    EndpointDiff,
    EndpointSide,
    FindingDiff,
    FindingSnapshot,
    Variant,
    variant_order,
    web_notices,
)
from nulltrace.analysis.metrics import SetMetrics, to_float
from nulltrace.api.schemas import (
    DEFAULT_LIMIT,
    MAX_LIMIT,
    MAX_OFFSET,
    AuditRefOut,
    ComparisonCreate,
    ComparisonListItem,
    ComparisonOut,
    ComparisonPage,
    EndpointDiffOut,
    EndpointDiffPage,
    EndpointMetricsOut,
    EndpointSideOut,
    ErrorResponse,
    FindingDiffOut,
    FindingDiffPage,
    FindingMetricsOut,
    FindingSideOut,
    NoticeOut,
    ObservationOut,
    SetMetricsOut,
    SeverityBucketOut,
    SeverityChangeOut,
    VariantOut,
)
from nulltrace.comparisons.service import ComparisonRecord, ComparisonService
from nulltrace.db.models import Severity

ERRORS: dict[int | str, dict[str, object]] = {
    code: {"model": ErrorResponse} for code in (403, 404, 409, 422)
}

router = APIRouter(prefix="/v1", responses=ERRORS, tags=["comparisons"])

NOTICE = NoticeOut(code=ABSENCE_NOTICE_CODE, message=ABSENCE_NOTICE_MESSAGE)


def get_comparisons(request: Request) -> ComparisonService:
    service: ComparisonService = request.app.state.comparison_service
    return service


Comparisons = Annotated[ComparisonService, Depends(get_comparisons)]
Limit = Annotated[int, Query(ge=1, le=MAX_LIMIT)]
Offset = Annotated[int, Query(ge=0, le=MAX_OFFSET)]
Groups = Annotated[list[DiffGroup] | None, Query(max_length=3)]


# --- преобразование в схемы API ------------------------------------------------------------------


def _set(m: SetMetrics) -> SetMetricsOut:
    return SetMetricsOut(
        baseline_count=m.baseline_count,
        candidate_count=m.candidate_count,
        baseline_only_count=m.baseline_only_count,
        candidate_only_count=m.candidate_only_count,
        common_count=m.common_count,
        union_count=m.union_count,
        jaccard_similarity=m.jaccard_similarity,
        relative_change=m.relative_change,
    )


def _audit(meta: AuditMeta) -> AuditRefOut:
    return AuditRefOut(
        id=meta.id,
        mode=meta.mode,
        engine_version=meta.engine_version,
        scenario_version=meta.scenario_version,
        normalization_version=meta.normalization_version,
        session_state=meta.session_state,
        scope_revoked=meta.web is not None and meta.web.revoked,
    )


def _summary(record: ComparisonRecord, result: ComparisonResult) -> ComparisonOut:
    em, fm = result.endpoint_metrics, result.finding_metrics
    return ComparisonOut(
        id=record.id,
        algorithm_version=record.algorithm_version,
        created_at=record.created_at,
        target_id=record.target_id,
        baseline=_audit(record.baseline),
        candidate=_audit(record.candidate),
        endpoints=EndpointMetricsOut(
            unique=_set(em.unique),
            success=_set(em.success),
            access_denied=_set(em.access_denied),
            baseline_observations=em.baseline_observations,
            candidate_observations=em.candidate_observations,
            common_statuses_changed=em.common_statuses_changed,
        ),
        findings=FindingMetricsOut(
            findings=_set(fm.findings),
            by_severity=[
                SeverityBucketOut(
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
                SeverityChangeOut(
                    from_severity=c.from_severity, to_severity=c.to_severity, count=c.count
                )
                for c in fm.severity_changes
            ],
            common_changed=fm.common_changed,
            unique_rules=_set(fm.unique_rules),
        ),
        notice=NOTICE,
        notices=[
            NoticeOut(code=code, message=WEB_NOTICES[code])
            for code in web_notices(record.baseline, record.candidate)
        ],
        service_endpoints=len(result.service_endpoints),
        service_findings=len(result.service_findings),
    )


def _endpoint_side(side: EndpointSide | None) -> EndpointSideOut | None:
    if side is None:
        return None
    return EndpointSideOut(
        statuses=list(side.statuses),
        classes=list(side.classes),
        success=side.success,
        access_denied=side.access_denied,
    )


def _endpoint(d: EndpointDiff) -> EndpointDiffOut:
    return EndpointDiffOut(
        method=d.method,
        path=d.path,
        group=d.group,
        baseline=_endpoint_side(d.baseline),
        candidate=_endpoint_side(d.candidate),
        appeared_statuses=list(d.appeared_statuses),
        disappeared_statuses=list(d.disappeared_statuses),
        statuses_changed=d.statuses_changed,
    )


def _variant(v: Variant) -> VariantOut:
    return VariantOut(
        status_code=v.status, severity=v.severity, confidence=v.confidence, cwe_id=v.cwe_id
    )


def _finding_side(f: FindingSnapshot | None) -> FindingSideOut | None:
    if f is None:
        return None
    return FindingSideOut(
        severity=f.severity,
        confidence=f.confidence,
        cwe_id=f.cwe_id,
        endpoint=ObservationOut(
            method=f.endpoint.method, path=f.endpoint.path, status_code=f.endpoint.status
        ),
        observed_statuses=list(f.observed_statuses),
        occurrences=f.occurrences,
        attributes_consistent=f.attributes_consistent,
        variants=[_variant(v) for v in sorted(f.variants, key=variant_order)],
    )


def _finding(d: FindingDiff) -> FindingDiffOut:
    return FindingDiffOut(
        fingerprint=d.fingerprint,
        engine=d.engine,
        rule_id=d.rule_id,
        title=d.title,
        group=d.group,
        baseline=_finding_side(d.baseline),
        candidate=_finding_side(d.candidate),
        changed_fields=list(d.changed_fields),
        appeared_variants=[_variant(v) for v in d.appeared_variants],
        disappeared_variants=[_variant(v) for v in d.disappeared_variants],
    )


# --- маршруты ------------------------------------------------------------------------------------


@router.post(
    "/comparisons",
    response_model=ComparisonOut,
    status_code=status.HTTP_201_CREATED,
    responses={200: {"model": ComparisonOut, "description": "Сравнение уже существует"}},
)
def create_comparison(
    body: ComparisonCreate, comparisons: Comparisons, response: Response
) -> ComparisonOut:
    record, created = comparisons.create(body.baseline_audit_id, body.candidate_audit_id)
    if not created:
        response.status_code = status.HTTP_200_OK
    record, result = comparisons.get(record.id)
    return _summary(record, result)


@router.get("/comparisons", response_model=ComparisonPage)
def list_comparisons(
    comparisons: Comparisons,
    limit: Limit = DEFAULT_LIMIT,
    offset: Offset = 0,
    audit_id: uuid.UUID | None = None,
    target_id: uuid.UUID | None = None,
) -> ComparisonPage:
    page = comparisons.list(limit, offset, audit_id=audit_id, target_id=target_id)
    return ComparisonPage(
        items=[
            ComparisonListItem(
                id=r.id,
                algorithm_version=r.algorithm_version,
                created_at=r.created_at,
                target_id=r.target_id,
                baseline=_audit(r.baseline),
                candidate=_audit(r.candidate),
            )
            for r in page.items
        ],
        total=page.total,
        limit=page.limit,
        offset=page.offset,
    )


@router.get("/comparisons/{comparison_id}", response_model=ComparisonOut)
def get_comparison(comparison_id: uuid.UUID, comparisons: Comparisons) -> ComparisonOut:
    record, result = comparisons.get(comparison_id)
    return _summary(record, result)


@router.get("/comparisons/{comparison_id}/endpoints", response_model=EndpointDiffPage)
def get_comparison_endpoints(
    comparison_id: uuid.UUID,
    comparisons: Comparisons,
    limit: Limit = DEFAULT_LIMIT,
    offset: Offset = 0,
    group: Groups = None,
    changed: bool | None = None,
    service: bool = False,
) -> EndpointDiffPage:
    """Фильтры: `group` (повторяемый), `changed` — изменился набор кодов общего endpoint;
    `service` — служебные действия аутентификации вместо маршрутов (diff/2)."""
    _, result = comparisons.get(comparison_id)
    groups = frozenset(group) if group else None
    selected = [
        d
        for d in (result.service_endpoints if service else result.endpoints)
        if (groups is None or d.group in groups)
        and (changed is None or d.statuses_changed is changed)
    ]
    return EndpointDiffPage(
        items=[_endpoint(d) for d in selected[offset : offset + limit]],
        total=len(selected),
        limit=limit,
        offset=offset,
        notice=NOTICE,
    )


@router.get("/comparisons/{comparison_id}/findings", response_model=FindingDiffPage)
def get_comparison_findings(
    comparison_id: uuid.UUID,
    comparisons: Comparisons,
    limit: Limit = DEFAULT_LIMIT,
    offset: Offset = 0,
    group: Groups = None,
    severity: Annotated[list[Severity] | None, Query(max_length=5)] = None,
    changed: bool | None = None,
    service: bool = False,
) -> FindingDiffPage:
    """Фильтры: `group` (повторяемый); `severity` (повторяемый) — находка подходит, если её
    severity хотя бы в одном аудите, где она наблюдается, входит в набор; `changed` — у общей
    находки изменились атрибуты; `service` — находки служебных действий (diff/2)."""
    _, result = comparisons.get(comparison_id)
    groups = frozenset(group) if group else None
    severities = frozenset(severity) if severity else None
    selected = [
        d
        for d in (result.service_findings if service else result.findings)
        if (groups is None or d.group in groups)
        and (severities is None or d.severities() & severities)
        and (changed is None or bool(d.changed_fields) is changed)
    ]
    return FindingDiffPage(
        items=[_finding(d) for d in selected[offset : offset + limit]],
        total=len(selected),
        limit=limit,
        offset=offset,
        notice=NOTICE,
    )
