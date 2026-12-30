"""План аудита внешнего сайта `nulltrace-plan/ext-1` (T-036; архитектура v0.3.0 §3.3).

Чистая функция: план — все маршруты манифеста по порядку, только BLACK_BOX. К обычному плану
добавлены разрешение, его digest и срок. Сам по себе план ничего не разрешает: исполнителя внешних
сайтов нет, прежние исполнители такой формат не принимают.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from nulltrace_webcore.manifest import ManifestError, digest
from nulltrace_webcore.permit import SitePermit
from nulltrace_webcore.site import POLICY_VERSION, SiteManifest

PLAN_FORMAT = "nulltrace-plan/ext-1"
MODE = "BLACK_BOX"


@dataclass(frozen=True, slots=True)
class SitePlan:
    manifest_digest: str
    policy_version: str
    route_set_digest: str
    plan_digest: str
    permit_id: str
    permit_digest: str
    permit_valid_until: datetime


def _steps(manifest: SiteManifest) -> list[list[object]]:
    return [
        [n, r.route_id, r.method, r.path, r.expect_denied]
        for n, r in enumerate(manifest.routes, start=1)
    ]


def route_set_digest(manifest: SiteManifest) -> str:
    """Набор маршрутов без порядка: от разрешения не зависит."""
    return digest(sorted((step[1:] for step in _steps(manifest)), key=str))


def build(manifest: SiteManifest, permit: SitePermit) -> SitePlan:
    if permit.manifest_digest != manifest.digest:
        raise ManifestError("разрешение выдано на другой манифест")
    until = permit.valid_until.strftime("%Y-%m-%dT%H:%M:%SZ")
    return SitePlan(
        manifest_digest=manifest.digest,
        policy_version=POLICY_VERSION,
        route_set_digest=route_set_digest(manifest),
        plan_digest=digest(
            {
                "format": PLAN_FORMAT,
                "policy_version": POLICY_VERSION,
                "mode": MODE,
                "site_id": manifest.site_id,
                "origin": manifest.origin,
                "manifest_digest": manifest.digest,
                "permit_id": permit.permit_id,
                "permit_digest": permit.digest,
                "permit_valid_until": until,
                "steps": _steps(manifest),
            }
        ),
        permit_id=permit.permit_id,
        permit_digest=permit.digest,
        permit_valid_until=permit.valid_until,
    )
