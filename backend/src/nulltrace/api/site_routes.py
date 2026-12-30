"""Маршруты внешних сайтов `/v1` (T-036): регистрация по манифесту оператора, разрешение, отзыв.

Запуска аудита, пробы и утверждения (`APPROVED`) нет. URL, источник, маршруты, сроки и исход пробы
API не принимает (REQ-202, REQ-203).
"""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Path, Request, status

from nulltrace.api.routes import ERRORS
from nulltrace.api.schemas import (
    EmptyInput,
    ManifestId,
    SiteOut,
    SitePermitIn,
    SitePermitOut,
    SiteRevisionOut,
    SiteRouteOut,
    SiteTargetCreate,
    TargetOut,
)
from nulltrace.db.models import HttpMethod, PermitBasis, SiteRevision
from nulltrace.web.sites import SiteService

router = APIRouter(prefix="/v1", responses=ERRORS, tags=["sites"])


def get_sites(request: Request) -> SiteService:
    sites: SiteService = request.app.state.site_service
    return sites


Sites = Annotated[SiteService, Depends(get_sites)]
SiteId = Annotated[ManifestId, Path()]


def _revision_out(sites: SiteService, r: SiteRevision) -> SiteRevisionOut:
    permit = r.permit
    return SiteRevisionOut(
        id=r.id,
        target_id=r.target_id,
        revision_no=r.revision_no,
        status=sites.status(r),
        origin=r.origin,
        manifest_digest=r.manifest_digest,
        policy_version=r.policy_version,
        route_set_digest=r.route_set_digest,
        plan_digest=r.plan_digest,
        routes=[SiteRouteOut.model_validate(x) for x in r.routes],
        permit=None if permit is None else SitePermitOut.model_validate(permit),
        control_file=f"nulltrace-control/1 {r.control.control_value}",
        control_outcome=r.control.outcome,
        control_checked_at=r.control.checked_at,
        created_at=r.created_at,
        permitted_at=r.permitted_at,
        approved_at=r.approved_at,
        closed_at=r.closed_at,
    )


@router.get("/sites", response_model=list[SiteOut])
def list_sites(sites: Sites) -> list[SiteOut]:
    return [
        SiteOut(
            site_id=m.site_id,
            origin=m.origin,
            manifest_digest=m.digest,
            routes=[
                SiteRouteOut(
                    route_id=r.route_id,
                    method=HttpMethod(r.method),
                    path=r.path,
                    expect_denied=r.expect_denied,
                )
                for r in m.routes
            ],
            permits=[
                SitePermitOut(
                    permit_id=p.permit_id,
                    permit_digest=p.digest,
                    basis=PermitBasis(p.basis),
                    document_sha256=p.document_sha256,
                    valid_from=p.valid_from,
                    valid_until=p.valid_until,
                    utc_offset=p.utc_offset,
                    hours_from=p.hours_from,
                    hours_to=p.hours_to,
                )
                for p in sites.registry.permits_for(m)
            ],
        )
        for m in sites.registry.all()
    ]


@router.post(
    "/sites/{site_id}/targets", response_model=TargetOut, status_code=status.HTTP_201_CREATED
)
def register_site(site_id: SiteId, body: SiteTargetCreate, sites: Sites) -> TargetOut:
    return TargetOut.model_validate(sites.register(body.name, site_id))


@router.get("/targets/{target_id}/site-revisions", response_model=list[SiteRevisionOut])
def list_site_revisions(target_id: uuid.UUID, sites: Sites) -> list[SiteRevisionOut]:
    return [_revision_out(sites, r) for r in sites.revisions(target_id)]


@router.post(
    "/targets/{target_id}/site-revisions",
    response_model=SiteRevisionOut,
    status_code=status.HTTP_201_CREATED,
)
def create_site_revision(target_id: uuid.UUID, body: EmptyInput, sites: Sites) -> SiteRevisionOut:
    return _revision_out(sites, sites.create_revision(target_id))


@router.post(
    "/targets/{target_id}/site-revisions/{revision_id}/permit", response_model=SiteRevisionOut
)
def permit_site_revision(
    target_id: uuid.UUID, revision_id: uuid.UUID, body: SitePermitIn, sites: Sites
) -> SiteRevisionOut:
    return _revision_out(sites, sites.permit(target_id, revision_id, body.permit_id))


@router.post(
    "/targets/{target_id}/site-revisions/{revision_id}/revoke", response_model=SiteRevisionOut
)
def revoke_site_revision(
    target_id: uuid.UUID, revision_id: uuid.UUID, body: EmptyInput, sites: Sites
) -> SiteRevisionOut:
    return _revision_out(sites, sites.revoke(target_id, revision_id))
