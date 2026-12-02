"""Маршруты `/v1`: цели и аудиты. DELETE в T-013 не реализуется."""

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
    ErrorResponse,
    LabProfileOut,
    TargetCreate,
    TargetOut,
    TargetPage,
    TargetUpdate,
)
from nulltrace.audits.service import AuditService
from nulltrace.db.models import Audit, AuditMode
from nulltrace.lab.registry import list_profiles

ERRORS: dict[int | str, dict[str, object]] = {
    code: {"model": ErrorResponse} for code in (403, 404, 409, 422, 503)
}

router = APIRouter(prefix="/v1", responses=ERRORS)


def get_service(request: Request) -> AuditService:
    service: AuditService = request.app.state.audit_service
    return service


Service = Annotated[AuditService, Depends(get_service)]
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
    return TargetOut.model_validate(service.create_target(body.name, body.lab_profile_id))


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
    return _audit_out(service, service.create_audit(body.target_id, body.mode))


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
