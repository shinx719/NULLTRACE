"""Маршруты контроля области веб-целей `/v1` (T-026; архитектура v0.2.0 §4.3, §5).

Регистрация ≠ допуск: `POST /v1/targets` с `WEB_APPLICATION` создаёт цель и ревизию `DRAFT`;
утверждение — `…/approve` (проверки backend и допуск исполнителя), отзыв — `…/revoke`. URL, хосты,
пути и значения параметров API не принимает: только выбор стенда и маршрутов из манифестов.
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, status

from nulltrace.api.routes import ERRORS, Service
from nulltrace.api.schemas import (
    AuditPlanOut,
    AuthProfileOut,
    RevisionCreate,
    RevisionOut,
    RevokeOut,
    ScopeRouteOut,
    WebStandOut,
)
from nulltrace.db.models import HttpMethod

router = APIRouter(prefix="/v1", responses=ERRORS)


@router.get("/web-stands", response_model=list[WebStandOut], tags=["scope"])
def list_web_stands(service: Service) -> list[WebStandOut]:
    return [
        WebStandOut(
            stand_id=m.stand_id,
            display_name=m.display_name,
            manifest_digest=m.digest,
            routes=[
                ScopeRouteOut(
                    route_id=r.route_id, method=HttpMethod(r.method), path_template=r.path_template
                )
                for r in m.routes
            ],
            auth_supported=m.auth is not None,
        )
        for m in service.scope.stands()
    ]


@router.get("/targets/{target_id}/revisions", response_model=list[RevisionOut], tags=["scope"])
def list_revisions(target_id: uuid.UUID, service: Service) -> list[RevisionOut]:
    return [RevisionOut.model_validate(r) for r in service.scope.list_revisions(target_id)]


@router.post(
    "/targets/{target_id}/revisions",
    response_model=RevisionOut,
    status_code=status.HTTP_201_CREATED,
    tags=["scope"],
)
def create_revision(target_id: uuid.UUID, body: RevisionCreate, service: Service) -> RevisionOut:
    return RevisionOut.model_validate(service.scope.create_revision(target_id, body.route_ids))


@router.get(
    "/targets/{target_id}/revisions/{revision_id}", response_model=RevisionOut, tags=["scope"]
)
def get_revision(target_id: uuid.UUID, revision_id: uuid.UUID, service: Service) -> RevisionOut:
    return RevisionOut.model_validate(service.scope.get_revision(target_id, revision_id))


@router.post(
    "/targets/{target_id}/revisions/{revision_id}/approve",
    response_model=RevisionOut,
    tags=["scope"],
)
def approve_revision(target_id: uuid.UUID, revision_id: uuid.UUID, service: Service) -> RevisionOut:
    return RevisionOut.model_validate(service.scope.approve(target_id, revision_id))


@router.post(
    "/targets/{target_id}/revisions/{revision_id}/revoke",
    response_model=RevokeOut,
    tags=["scope"],
)
def revoke_revision(target_id: uuid.UUID, revision_id: uuid.UUID, service: Service) -> RevokeOut:
    result = service.scope.revoke(target_id, revision_id)
    return RevokeOut(
        revision=RevisionOut.model_validate(result.revision), stop_requested=result.stop_requested
    )


@router.get(
    "/targets/{target_id}/auth-profiles", response_model=list[AuthProfileOut], tags=["scope"]
)
def list_auth_profiles(target_id: uuid.UUID, service: Service) -> list[AuthProfileOut]:
    return [AuthProfileOut.model_validate(p) for p in service.scope.list_auth_profiles(target_id)]


@router.get("/audits/{audit_id}/plan", response_model=AuditPlanOut, tags=["scope"])
def get_audit_plan(audit_id: uuid.UUID, service: Service) -> AuditPlanOut:
    return AuditPlanOut.model_validate(service.scope.get_plan(audit_id))
