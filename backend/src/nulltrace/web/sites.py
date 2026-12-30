"""Внешние сайты: регистрация и разрешение (T-036; архитектура v0.3.0 §3, §10).

**Запросов к сайтам здесь нет.** Сервис читает файлы оператора, загруженные при старте, и ведёт
ревизии `DRAFT → PERMITTED → REVOKED | EXPIRED`. Перехода в `APPROVED` нет: для него нужна проба
контроля (T-038), а исход пробы API не принимает. Создание и запуск аудита внешнего сайта
отклоняются в `audits.service` независимо от состояния ревизии.

`PERMITTED` означает: форма, срок и привязка разрешения к манифесту проверены. Подлинность и
юридическую силу разрешения NULLTRACE не проверяет — «оператор заявил о разрешении».

Клиент выбирает только `site_id` и `permit_id`: источник, маршруты, digest и сроки берутся из файлов
оператора. Срок сверяется при каждом чтении; истечение записывается при следующем изменении.
"""

from __future__ import annotations

import logging
import secrets
import uuid
from collections.abc import Callable
from datetime import datetime
from pathlib import Path

from nulltrace_webcore import permit as permits
from nulltrace_webcore import site, siteplan
from nulltrace_webcore.manifest import MAX_MANIFEST_BYTES, ManifestError, decode_json, read_bytes
from nulltrace_webcore.permit import PermitState, SitePermit
from nulltrace_webcore.site import SiteManifest
from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from nulltrace.core.errors import AppError, ErrorCode
from nulltrace.db.engine import session_scope
from nulltrace.db.models import (
    HttpMethod,
    PermitBasis,
    SiteControl,
    SitePermitRecord,
    SiteRevision,
    SiteRouteRecord,
    SiteStatus,
    Target,
    TargetType,
)
from nulltrace.db.types import utcnow
from nulltrace.web.scope import _lock_target

log = logging.getLogger("nulltrace.web.sites")

MAX_FILES = 64
ACTIVE = (SiteStatus.PERMITTED, SiteStatus.APPROVED)


class SiteRegistry:
    """Файлы `*.json` каталога оператора: `web-site/1` и `web-permit/1`, вид задаёт поле `schema`.

    Загрузка всё-или-ничего, как у стендов. Истёкшее разрешение и разрешение на другой манифест
    загружаются: их отклоняет допуск ревизии, а не старт приложения.
    """

    def __init__(
        self, sites: tuple[SiteManifest, ...] = (), permits: tuple[SitePermit, ...] = ()
    ) -> None:
        self._sites = {m.site_id: m for m in sites}
        self._permits = {p.permit_id: p for p in permits}
        if len(self._sites) != len(sites) or len(self._permits) != len(permits):
            raise ManifestError("повтор site_id или permit_id в каталоге сайтов")

    @classmethod
    def from_directory(cls, directory: Path) -> SiteRegistry:
        if not directory.is_dir():
            raise ManifestError("каталог манифестов сайтов не найден")
        files = sorted(p for p in directory.iterdir() if p.suffix == ".json")
        if len(files) > MAX_FILES:
            raise ManifestError(f"больше {MAX_FILES} файлов в каталоге сайтов")
        sites: list[SiteManifest] = []
        found: list[SitePermit] = []
        for path in files:
            data = read_bytes(path, MAX_MANIFEST_BYTES)
            doc = decode_json(data)
            if isinstance(doc, dict) and doc.get("schema") == permits.SCHEMA:
                # Вид файла виден только после разбора: предел — по тем же прочитанным байтам.
                if len(data) > permits.MAX_PERMIT_BYTES:
                    raise ManifestError(f"разрешение больше {permits.MAX_PERMIT_BYTES} байт")
                found.append(permits.parse(doc))
            else:
                sites.append(site.parse(doc))
        log.info("site manifests loaded: %d, permits: %d", len(sites), len(found))
        return cls(tuple(sites), tuple(found))

    def all(self) -> tuple[SiteManifest, ...]:
        return tuple(self._sites[k] for k in sorted(self._sites))

    def site(self, site_id: str | None) -> SiteManifest:
        manifest = self._sites.get(site_id or "")
        if manifest is None:
            raise AppError(ErrorCode.UNKNOWN_SITE)
        return manifest

    def permit(self, permit_id: str) -> SitePermit:
        permit = self._permits.get(permit_id)
        if permit is None:
            raise AppError(ErrorCode.UNKNOWN_PERMIT)
        return permit

    def permits_for(self, manifest: SiteManifest) -> tuple[SitePermit, ...]:
        return tuple(
            p for _, p in sorted(self._permits.items()) if p.manifest_digest == manifest.digest
        )


class SiteService:
    def __init__(
        self,
        factory: sessionmaker[Session],
        registry: SiteRegistry,
        clock: Callable[[], datetime] = utcnow,
    ) -> None:
        self._factory = factory
        self.registry = registry
        self.clock = clock

    # --- чтение --------------------------------------------------------------------------------

    def status(self, revision: SiteRevision) -> SiteStatus:
        """Состояние с учётом срока: истёкшая ревизия не показывается действующей."""
        if (
            revision.status in ACTIVE
            and revision.permit is not None
            and self.clock() >= revision.permit.valid_until
        ):
            return SiteStatus.EXPIRED
        return revision.status

    def revisions(self, target_id: uuid.UUID) -> list[SiteRevision]:
        with session_scope(self._factory) as s:
            self._target(s, target_id)
            return list(
                s.scalars(
                    select(SiteRevision)
                    .where(SiteRevision.target_id == target_id)
                    .order_by(SiteRevision.revision_no.desc())
                )
            )

    @staticmethod
    def _target(s: Session, target_id: uuid.UUID) -> Target:
        target = s.get(Target, target_id)
        if target is None:
            raise AppError(ErrorCode.NOT_FOUND)
        if target.target_type is not TargetType.EXTERNAL_SITE:
            raise AppError(ErrorCode.NOT_SITE_TARGET)
        return target

    @staticmethod
    def _revision(s: Session, target_id: uuid.UUID, revision_id: uuid.UUID) -> SiteRevision:
        revision = s.get(SiteRevision, revision_id)
        if revision is None or revision.target_id != target_id:
            raise AppError(ErrorCode.NOT_FOUND)
        return revision

    # --- регистрация ---------------------------------------------------------------------------

    def register(self, name: str, site_id: str) -> Target:
        """Цель `EXTERNAL_SITE` и ревизия 1 (`DRAFT`) по манифесту оператора."""
        manifest = self.registry.site(site_id)
        with session_scope(self._factory) as s:
            target = Target(
                name=name, target_type=TargetType.EXTERNAL_SITE, site_id=manifest.site_id
            )
            s.add(target)
            try:
                s.flush()
            except IntegrityError:
                raise AppError(ErrorCode.TARGET_NAME_CONFLICT) from None
            self._add_revision(s, target, manifest, 1)
            return target

    def create_revision(self, target_id: uuid.UUID) -> SiteRevision:
        with session_scope(self._factory) as s:
            _lock_target(s, target_id)
            target = self._target(s, target_id)
            manifest = self.registry.site(target.site_id)
            last = s.scalar(
                select(func.max(SiteRevision.revision_no)).where(
                    SiteRevision.target_id == target_id
                )
            )
            return self._add_revision(s, target, manifest, (last or 0) + 1)

    def _add_revision(
        self, s: Session, target: Target, manifest: SiteManifest, revision_no: int
    ) -> SiteRevision:
        revision = SiteRevision(
            target_id=target.id,
            revision_no=revision_no,
            origin=manifest.origin,
            manifest_digest=manifest.digest,
            policy_version=site.POLICY_VERSION,
            route_set_digest=siteplan.route_set_digest(manifest),
            created_at=self.clock(),
            control=SiteControl(control_value=secrets.token_hex(32)),
            routes=[
                SiteRouteRecord(
                    ordinal=n,
                    route_id=r.route_id,
                    method=HttpMethod(r.method),
                    path=r.path,
                    expect_denied=r.expect_denied,
                )
                for n, r in enumerate(manifest.routes, start=1)
            ],
        )
        s.add(revision)
        s.flush()
        s.refresh(revision)  # связи нужны и после закрытия сессии
        return revision

    # --- разрешение и отзыв --------------------------------------------------------------------

    def permit(self, target_id: uuid.UUID, revision_id: uuid.UUID, permit_id: str) -> SiteRevision:
        """`DRAFT → PERMITTED`: манифест не изменился, разрешение выдано на него и действует."""
        self._expire(target_id)
        permit = self.registry.permit(permit_id)
        with session_scope(self._factory) as s:
            _lock_target(s, target_id)
            target = self._target(s, target_id)
            revision = self._revision(s, target_id, revision_id)
            if revision.status is not SiteStatus.DRAFT:
                raise AppError(ErrorCode.REVISION_STATE_CONFLICT)
            manifest = self.registry.site(target.site_id)
            if not _same_scope(revision, manifest):
                raise AppError(ErrorCode.MANIFEST_MISMATCH)
            if permit.manifest_digest != manifest.digest:
                raise AppError(ErrorCode.PERMIT_MISMATCH)
            now = self.clock()  # после ожидания блокировки
            if permit.state(now) is not PermitState.VALID:
                raise AppError(ErrorCode.PERMIT_NOT_VALID)
            active = select(SiteRevision.id).where(
                SiteRevision.target_id == target_id, SiteRevision.status.in_(ACTIVE)
            )
            if s.scalar(active) is not None:
                raise AppError(ErrorCode.SITE_REVISION_ACTIVE)
            revision.permit_ref = self._permit_record(s, target_id, permit, now).id
            revision.plan_digest = siteplan.build(manifest, permit).plan_digest
            revision.status = SiteStatus.PERMITTED
            revision.permitted_at = now
            s.flush()
            s.refresh(revision)
            return revision

    @staticmethod
    def _permit_record(
        s: Session, target_id: uuid.UUID, permit: SitePermit, now: datetime
    ) -> SitePermitRecord:
        record = s.scalar(
            select(SitePermitRecord).where(
                SitePermitRecord.target_id == target_id,
                SitePermitRecord.permit_digest == permit.digest,
            )
        )
        if record is None:
            record = SitePermitRecord(
                target_id=target_id,
                permit_id=permit.permit_id,
                permit_digest=permit.digest,
                manifest_digest=permit.manifest_digest,
                basis=PermitBasis(permit.basis),
                document_sha256=permit.document_sha256,
                valid_from=permit.valid_from,
                valid_until=permit.valid_until,
                utc_offset=permit.utc_offset,
                hours_from=permit.hours_from,
                hours_to=permit.hours_to,
                hosting_rules_ack=True,
                created_at=now,
            )
            s.add(record)
            s.flush()
        return record

    def revoke(self, target_id: uuid.UUID, revision_id: uuid.UUID) -> SiteRevision:
        """`PERMITTED | APPROVED → REVOKED`; останавливать нечего: запусков внешних сайтов нет."""
        self._expire(target_id)
        with session_scope(self._factory) as s:
            _lock_target(s, target_id)
            self._target(s, target_id)
            revision = self._revision(s, target_id, revision_id)
            if revision.status not in ACTIVE:
                raise AppError(ErrorCode.REVISION_STATE_CONFLICT)
            revision.status = SiteStatus.REVOKED
            revision.closed_at = self.clock()
            s.flush()
            return revision

    def _expire(self, target_id: uuid.UUID) -> None:
        """Записать истечение срока отдельной транзакцией: оно сохраняется и при отказе операции."""
        now = self.clock()
        expired = select(SitePermitRecord.id).where(
            SitePermitRecord.target_id == target_id, SitePermitRecord.valid_until <= now
        )
        with session_scope(self._factory) as s:
            s.execute(
                update(SiteRevision)
                .where(
                    SiteRevision.target_id == target_id,
                    SiteRevision.status.in_(ACTIVE),
                    SiteRevision.permit_ref.in_(expired),
                )
                .values(status=SiteStatus.EXPIRED, closed_at=now)
                .execution_options(synchronize_session=False)
            )


def _same_scope(revision: SiteRevision, manifest: SiteManifest) -> bool:
    """Ревизия хранит ровно то, что сейчас в манифесте (сверяются и строки маршрутов в БД)."""
    stored = [(r.route_id, r.method.value, r.path, r.expect_denied) for r in revision.routes]
    return (
        revision.manifest_digest == manifest.digest
        and revision.origin == manifest.origin
        and revision.route_set_digest == siteplan.route_set_digest(manifest)
        and stored == [(r.route_id, r.method, r.path, r.expect_denied) for r in manifest.routes]
    )
