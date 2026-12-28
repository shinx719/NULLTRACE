"""Маршруты `/v1`: цели, аудиты и результаты аудитов (T-016). DELETE не реализуется."""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request, Response, status

from nulltrace.api.schemas import (
    DEFAULT_LIMIT,
    MAX_LIMIT,
    MAX_OFFSET,
    AuditCreate,
    AuditOut,
    AuditPage,
    EndpointResultOut,
    EndpointResultPage,
    ErrorResponse,
    FindingOut,
    FindingPage,
    LabProfileOut,
    ObservationOut,
    ResultSummaryOut,
    TargetCreate,
    TargetOut,
    TargetPage,
    TargetUpdate,
)
from nulltrace.audits.results import ResultsService
from nulltrace.audits.service import AuditService
from nulltrace.db.models import Audit, AuditMode, Confidence, Severity, TargetType
from nulltrace.lab.registry import list_profiles

ERRORS: dict[int | str, dict[str, object]] = {
    code: {"model": ErrorResponse} for code in (403, 404, 409, 422, 503)
}

router = APIRouter(prefix="/v1", responses=ERRORS)


def get_service(request: Request) -> AuditService:
    service: AuditService = request.app.state.audit_service
    return service


Service = Annotated[AuditService, Depends(get_service)]


def get_results(request: Request) -> ResultsService:
    results: ResultsService = request.app.state.results_service
    return results


Results = Annotated[ResultsService, Depends(get_results)]
Limit = Annotated[int, Query(ge=1, le=MAX_LIMIT)]
Offset = Annotated[int, Query(ge=0, le=MAX_OFFSET)]


def _audit_out(service: AuditService, audit: Audit) -> AuditOut:
    out = AuditOut.model_validate(audit)
    out.cancel_requested = service.cancel_requested(audit.id)
    return out


# --- учебные профили -------------------------------------------------------------------------


@router.get("/lab-profiles", response_model=list[LabProfileOut], tags=["lab"])
def get_lab_profiles() -> list[LabProfileOut]:
    return [
        LabProfileOut(
            id=p.id,
            name=p.display_name,
            description=p.description,
            scenario_version=p.scenario_version,
            supported_modes=[AuditMode(m) for m in p.supported_modes],
            available=p.available,
        )
        for p in list_profiles()
    ]


# --- цели --------------------------------------------------------------------------------------


@router.get("/targets", response_model=TargetPage, tags=["targets"])
def list_targets(service: Service, limit: Limit = DEFAULT_LIMIT, offset: Offset = 0) -> TargetPage:
    page = service.list_targets(limit, offset)
    return TargetPage(
        items=[TargetOut.model_validate(t) for t in page.items],
        total=page.total,
        limit=page.limit,
        offset=page.offset,
    )


@router.post(
    "/targets", response_model=TargetOut, status_code=status.HTTP_201_CREATED, tags=["targets"]
)
def create_target(body: TargetCreate, service: Service) -> TargetOut:
    if body.target_type is TargetType.WEB_APPLICATION:
        # Схема гарантирует stand_id, route_ids и declaration = true для веб-цели.
        target, _revision = service.scope.register_web_target(
            body.name, body.stand_id or "", body.route_ids or []
        )
        return TargetOut.model_validate(target)
    return TargetOut.model_validate(service.create_target(body.name, body.lab_profile_id or ""))


@router.get("/targets/{target_id}", response_model=TargetOut, tags=["targets"])
def get_target(target_id: uuid.UUID, service: Service) -> TargetOut:
    return TargetOut.model_validate(service.get_target(target_id))


@router.patch("/targets/{target_id}", response_model=TargetOut, tags=["targets"])
def update_target(target_id: uuid.UUID, body: TargetUpdate, service: Service) -> TargetOut:
    target = service.update_target(target_id, name=body.name, enabled=body.enabled)
    return TargetOut.model_validate(target)


# --- аудиты ------------------------------------------------------------------------------------


@router.get("/audits", response_model=AuditPage, tags=["audits"])
def list_audits(service: Service, limit: Limit = DEFAULT_LIMIT, offset: Offset = 0) -> AuditPage:
    page = service.list_audits(limit, offset)
    return AuditPage(
        items=[_audit_out(service, a) for a in page.items],
        total=page.total,
        limit=page.limit,
        offset=page.offset,
    )


@router.post(
    "/audits", response_model=AuditOut, status_code=status.HTTP_201_CREATED, tags=["audits"]
)
def create_audit(body: AuditCreate, service: Service) -> AuditOut:
    return _audit_out(
        service, service.create_audit(body.target_id, body.mode, body.auth_profile_id)
    )


@router.get("/audits/{audit_id}", response_model=AuditOut, tags=["audits"])
def get_audit(audit_id: uuid.UUID, service: Service) -> AuditOut:
    return _audit_out(service, service.get_audit(audit_id))


@router.post(
    "/audits/{audit_id}/start",
    response_model=AuditOut,
    status_code=status.HTTP_202_ACCEPTED,
    tags=["audits"],
)
def start_audit(audit_id: uuid.UUID, service: Service) -> AuditOut:
    return _audit_out(service, service.start_audit(audit_id))


@router.post(
    "/audits/{audit_id}/cancel",
    response_model=AuditOut,
    responses={202: {"model": AuditOut, "description": "Остановка запрошена, ждём подтверждения"}},
    tags=["audits"],
)
def cancel_audit(audit_id: uuid.UUID, service: Service, response: Response) -> AuditOut:
    audit, done = service.cancel_audit(audit_id)
    response.status_code = status.HTTP_200_OK if done else status.HTTP_202_ACCEPTED
    return _audit_out(service, audit)


# --- результаты аудита (T-016) --------------------------------------------------------------------


@router.get("/audits/{audit_id}/endpoints", response_model=EndpointResultPage, tags=["results"])
def get_audit_endpoints(
    audit_id: uuid.UUID,
    results: Results,
    limit: Limit = DEFAULT_LIMIT,
    offset: Offset = 0,
    service: bool = False,
) -> EndpointResultPage:
    """`service=true` — служебные действия аутентификации веб-аудита вместо маршрутов (T-031)."""
    page, observations = results.endpoints(audit_id, limit, offset, service)
    return EndpointResultPage(
        items=[
            EndpointResultOut(
                method=e.method,
                path=e.path,
                statuses=list(e.statuses),
                classes=list(e.classes),
                success=e.success,
                redirect=e.redirect,
                access_denied=e.access_denied,
            )
            for e in page.items
        ],
        total=page.total,
        limit=page.limit,
        offset=page.offset,
        http_observations=observations,
    )


@router.get("/audits/{audit_id}/findings", response_model=FindingPage, tags=["results"])
def get_audit_findings(
    audit_id: uuid.UUID,
    results: Results,
    limit: Limit = DEFAULT_LIMIT,
    offset: Offset = 0,
    severity: Annotated[list[Severity] | None, Query(max_length=5)] = None,
    confidence: Annotated[list[Confidence] | None, Query(max_length=5)] = None,
    service: bool = False,
) -> FindingPage:
    page = results.findings(
        audit_id,
        limit,
        offset,
        frozenset(severity) if severity else None,
        frozenset(confidence) if confidence else None,
        service,
    )
    return FindingPage(
        items=[
            FindingOut(
                id=uuid.UUID(f.id),
                engine=f.engine,
                rule_id=f.rule_id,
                title=f.title,
                severity=f.severity,
                confidence=f.confidence,
                cwe_id=f.cwe_id,
                remediation=f.remediation,
                fingerprint=f.fingerprint,
                endpoint=ObservationOut(
                    method=f.endpoint.method, path=f.endpoint.path, status_code=f.endpoint.status
                ),
                observed_statuses=list(f.observed_statuses),
                occurrences=f.occurrences,
                attributes_consistent=f.attributes_consistent,
            )
            for f in page.items
        ],
        total=page.total,
        limit=page.limit,
        offset=page.offset,
    )


@router.get("/audits/{audit_id}/summary", response_model=ResultSummaryOut, tags=["results"])
def get_audit_summary(audit_id: uuid.UUID, results: Results) -> ResultSummaryOut:
    audit, summary = results.summary(audit_id)
    return ResultSummaryOut(
        audit_id=audit.id,
        mode=audit.mode,
        engine_version=audit.engine_version,
        scenario_version=audit.scenario_version,
        normalization_version=audit.normalization_version,
        session_state=audit.session_state,
        http_observations=summary.http_observations,
        unique_endpoints=summary.unique_endpoints,
        observations_by_class=summary.observations_by_class,
        unique_endpoints_by_class=summary.unique_endpoints_by_class,
        findings=summary.findings,
        findings_by_severity=summary.findings_by_severity,
        findings_by_confidence=summary.findings_by_confidence,
        unique_rules=summary.unique_rules,
        service_endpoints=summary.service_endpoints,
        service_findings=summary.service_findings,
    )
