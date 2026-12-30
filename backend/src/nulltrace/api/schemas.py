"""Pydantic-схемы API. Входные модели запрещают неизвестные поля и ограничивают длины строк.

В ответах нет URL, учётных данных, сырых данных и технических деталей (REQ-040).
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StringConstraints,
    field_validator,
    model_validator,
)

from nulltrace.analysis.comparison_schemas import DiffGroup
from nulltrace.analysis.schemas import ResponseClass
from nulltrace.db.models import (
    AuditMode,
    AuditStatus,
    AuthKind,
    Confidence,
    ControlOutcome,
    HttpMethod,
    PermitBasis,
    PlanStepRole,
    ScopeStatus,
    SessionState,
    Severity,
    SiteStatus,
    TargetType,
)

# Имя цели: 1–200 символов, без управляющих символов, пробелы по краям обрезаются.
TargetName = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True, min_length=1, max_length=200, pattern=r"^[^\x00-\x1f\x7f]+$"
    ),
]
LabProfileId = Annotated[
    str, StringConstraints(min_length=1, max_length=64, pattern=r"^[a-z0-9][a-z0-9_-]{0,63}$")
]

# Идентификаторы манифеста `web-stand/1` (стенд, маршрут): только выбор из манифеста, не адреса.
ManifestId = Annotated[
    str, StringConstraints(min_length=1, max_length=32, pattern=r"^[a-z0-9][a-z0-9-]{0,31}$")
]
RouteIds = Annotated[list[ManifestId], Field(min_length=1, max_length=200)]

DECLARATION_NOTE = (
    "Декларация пользователя (наличие разрешения) зафиксирована как факт и не является "
    "доказательством разрешения; технические границы задаёт оператор (манифест и область оценки)."
)

MAX_LIMIT = 200
DEFAULT_LIMIT = 50
MAX_OFFSET = 100_000


class StrictInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=False)


class TargetCreate(StrictInput):
    """Цель. Без `target_type` — `TRAINING_LAB`, как в v0.1.0 (`name`, `lab_profile_id`).

    `WEB_APPLICATION` (T-026): `name`, `stand_id`, `route_ids` (выбор из манифеста оператора) и
    `declaration = true`. URL, хосты, пути и значения параметров API не принимает (REQ-105).
    """

    name: TargetName
    # Внешний сайт регистрируется отдельным маршрутом (`POST /v1/sites/{site_id}/targets`).
    target_type: Literal[TargetType.TRAINING_LAB, TargetType.WEB_APPLICATION] = (
        TargetType.TRAINING_LAB
    )
    lab_profile_id: LabProfileId | None = None
    stand_id: ManifestId | None = None
    route_ids: RouteIds | None = None
    # Только JSON `true`: StrictBool не преобразует 1, 1.0, "true", "yes" (ревью T-026 #1, M4).
    declaration: StrictBool | None = None

    @model_validator(mode="after")
    def _by_type(self) -> TargetCreate:
        if self.target_type is TargetType.TRAINING_LAB:
            if self.lab_profile_id is None:
                raise ValueError("для TRAINING_LAB нужен lab_profile_id")
            if (self.stand_id, self.route_ids, self.declaration) != (None, None, None):
                raise ValueError("stand_id, route_ids и declaration — только для WEB_APPLICATION")
        else:
            if self.lab_profile_id is not None:
                raise ValueError("lab_profile_id — только для TRAINING_LAB")
            if self.stand_id is None or self.route_ids is None:
                raise ValueError("для WEB_APPLICATION нужны stand_id и route_ids")
            if self.declaration is not True:
                raise ValueError("для WEB_APPLICATION нужна декларация (declaration = true)")
        return self


class RevisionCreate(StrictInput):
    route_ids: RouteIds
    # Literal[True] без строгого режима принимает 1 и 1.0; StrictBool + проверка — только `true`.
    declaration: StrictBool

    @field_validator("declaration")
    @classmethod
    def _declared(cls, value: bool) -> bool:
        if value is not True:
            raise ValueError("нужна декларация (declaration = true)")
        return value


class TargetUpdate(StrictInput):
    """PATCH цели: только имя и enabled. lab_profile_id изменить нельзя (поле запрещено)."""

    name: TargetName | None = None
    enabled: bool | None = None

    @model_validator(mode="after")
    def _at_least_one(self) -> TargetUpdate:
        if self.name is None and self.enabled is None:
            raise ValueError("нужно указать name и/или enabled")
        return self


class AuditCreate(StrictInput):
    target_id: uuid.UUID
    mode: AuditMode
    # Только для веб-цели в режиме GRAY_BOX (T-026); для BLACK_BOX и учебных целей запрещён.
    auth_profile_id: uuid.UUID | None = None


class LabProfileOut(BaseModel):
    """Только безопасные данные для интерфейса: без адресов, секретов и путей файлов."""

    id: str
    name: str
    description: str
    scenario_version: str
    supported_modes: list[AuditMode]
    available: bool


class TargetOut(BaseModel):
    """Поля v0.1.0 сохраняются; `target_type` и `stand_id` добавлены (T-026). У веб-цели
    `lab_profile_id` = null, у учебной `stand_id` = null."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    lab_profile_id: str | None
    enabled: bool
    created_at: datetime
    target_type: TargetType
    stand_id: str | None


class ScopeRouteOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    route_id: str
    method: HttpMethod
    path_template: str


class RevisionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    target_id: uuid.UUID
    revision_no: int
    status: ScopeStatus
    manifest_digest: str
    declaration: bool
    declaration_note: str = DECLARATION_NOTE
    declared_at: datetime
    approved_at: datetime | None
    revoked_at: datetime | None
    revocation_code: str | None
    routes: list[ScopeRouteOut]


class RevokeOut(BaseModel):
    revision: RevisionOut
    stop_requested: int  # RUNNING-аудитам ревизии запрошена остановка; итог — после подтверждения


class AuthProfileOut(BaseModel):
    """Профиль аутентификации: только имя слота секрета, значений нет (REQ-112)."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    target_id: uuid.UUID
    manifest_digest: str
    auth_kind: AuthKind
    secret_slot: str
    created_at: datetime


class WebStandOut(BaseModel):
    """Стенд из манифеста оператора: без источника, значений параметров и секретов."""

    stand_id: str
    display_name: str
    manifest_digest: str
    routes: list[ScopeRouteOut]
    auth_supported: bool


PERMIT_NOTE = (
    "Оператор заявил, что разрешение получено. NULLTRACE проверяет форму, срок и привязку "
    "разрешения к манифесту. Подлинность, юридическая сила и контроль сайта не проверяются. "
    "Аудит внешних сайтов не реализован и не запускается."
)


class EmptyInput(StrictInput):
    """Тело без полей: любое поле (URL, маршрут, исход пробы) отклоняется."""


class SiteTargetCreate(StrictInput):
    name: TargetName


class SitePermitIn(StrictInput):
    permit_id: ManifestId


class SiteRouteOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    route_id: str
    method: HttpMethod
    path: str
    expect_denied: bool


class SitePermitOut(BaseModel):
    """Разрешение `web-permit/1`: без имён, адресов и текста документа."""

    model_config = ConfigDict(from_attributes=True)

    permit_id: str
    permit_digest: str
    basis: PermitBasis
    document_sha256: str
    valid_from: datetime
    valid_until: datetime
    utc_offset: str
    hours_from: str
    hours_to: str
    note: str = PERMIT_NOTE


class SiteOut(BaseModel):
    """Манифест `web-site/1` оператора и разрешения, выданные именно на него."""

    site_id: str
    origin: str
    manifest_digest: str
    routes: list[SiteRouteOut]
    permits: list[SitePermitOut]


class SiteRevisionOut(BaseModel):
    """Ревизия внешнего сайта. `control_file` — содержимое файла контроля (не секрет, §3.2)."""

    id: uuid.UUID
    target_id: uuid.UUID
    revision_no: int
    status: SiteStatus
    origin: str
    manifest_digest: str
    policy_version: str
    route_set_digest: str
    plan_digest: str | None
    routes: list[SiteRouteOut]
    permit: SitePermitOut | None
    control_file: str
    control_outcome: ControlOutcome | None  # до T-038 всегда null: пробы нет
    control_checked_at: datetime | None
    created_at: datetime
    permitted_at: datetime | None
    approved_at: datetime | None
    closed_at: datetime | None


class PlanStepOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    ordinal: int
    role: PlanStepRole
    route_id: str | None
    method: HttpMethod
    path_template: str
    expected_status: int | None


class AuditPlanOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    audit_id: uuid.UUID
    target_id: uuid.UUID
    mode: AuditMode
    revision_id: uuid.UUID
    auth_profile_id: uuid.UUID | None
    manifest_digest: str
    policy_version: str
    plan_digest: str
    route_set_digest: str
    auth_context_digest: str | None
    created_at: datetime
    steps: list[PlanStepOut]


class AuditOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    target_id: uuid.UUID
    mode: AuditMode
    status: AuditStatus
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    engine_version: str | None
    scenario_version: str | None
    error_code: str | None
    # Тестовая сессия GRAY_BOX веб-аудита после итога (T-030). NOT_TERMINATED — признак
    # SESSION_NOT_TERMINATED: завершение сессии не доказано; null — не применимо или нет итога.
    session_state: SessionState | None = None
    cancel_requested: bool = False


class TargetPage(BaseModel):
    items: list[TargetOut]
    total: int
    limit: int
    offset: int


class AuditPage(BaseModel):
    items: list[AuditOut]
    total: int
    limit: int
    offset: int


# --- результаты аудита (T-016) --------------------------------------------------------------------


class EndpointResultOut(BaseModel):
    """Уникальный endpoint (метод + путь) и наблюдавшиеся коды ответа.

    `success` — был ответ 2xx; `redirect` — был ответ 3xx (не доказывает доступ к содержимому);
    `access_denied` — был ответ 401/403.
    """

    method: HttpMethod
    path: str
    statuses: list[int]
    classes: list[ResponseClass]
    success: bool
    redirect: bool
    access_denied: bool


class EndpointResultPage(BaseModel):
    items: list[EndpointResultOut]
    total: int  # уникальных endpoints (метод + путь)
    limit: int
    offset: int
    http_observations: int  # наблюдений (метод + путь + код)


class ObservationOut(BaseModel):
    method: HttpMethod
    path: str
    status_code: int


class FindingOut(BaseModel):
    """Нормализованная находка. `confidence` — уверенность движка в признаке, а не
    подтверждение эксплуатируемости; пассивная находка — признак в ответе приложения."""

    id: uuid.UUID
    engine: str
    rule_id: str
    title: str
    severity: Severity
    confidence: Confidence
    cwe_id: int | None
    remediation: str
    fingerprint: str
    endpoint: ObservationOut
    observed_statuses: list[int]
    occurrences: int
    attributes_consistent: bool


class FindingPage(BaseModel):
    items: list[FindingOut]
    total: int
    limit: int
    offset: int


class ResultSummaryOut(BaseModel):
    audit_id: uuid.UUID
    mode: AuditMode
    engine_version: str | None
    scenario_version: str | None
    normalization_version: str | None  # null — наблюдения сохранены до T-016
    http_observations: int
    unique_endpoints: int
    session_state: SessionState | None = None  # T-030; см. AuditOut
    observations_by_class: dict[ResponseClass, int]
    unique_endpoints_by_class: dict[ResponseClass, int]
    findings: int
    findings_by_severity: dict[Severity, int]
    findings_by_confidence: dict[Confidence, int]
    unique_rules: int
    # Служебные действия аутентификации GRAY_BOX (T-031): в показатели выше не входят.
    service_endpoints: int = 0
    service_findings: int = 0


# --- сравнение аудитов (T-017, D-021) -------------------------------------------------------------


class ComparisonCreate(StrictInput):
    """Направленное сравнение: baseline → candidate. Одинаковые идентификаторы недопустимы."""

    baseline_audit_id: uuid.UUID
    candidate_audit_id: uuid.UUID

    @model_validator(mode="after")
    def _distinct(self) -> ComparisonCreate:
        if self.baseline_audit_id == self.candidate_audit_id:
            raise ValueError("baseline и candidate должны различаться")
        return self


class SetMetricsOut(BaseModel):
    """Метрики двух множеств. `jaccard_similarity` = common/union (1 — оба пусты);
    `relative_change` = (candidate − baseline)/baseline дробью (не процентом); `null` — не
    определено (baseline = 0, candidate > 0). Значения округлены до 6 знаков; точные — из
    счётчиков."""

    baseline_count: int
    candidate_count: int
    baseline_only_count: int
    candidate_only_count: int
    common_count: int
    union_count: int
    jaccard_similarity: float
    relative_change: float | None


class AuditRefOut(BaseModel):
    id: uuid.UUID
    mode: AuditMode
    engine_version: str | None
    scenario_version: str | None
    normalization_version: str | None
    # Только веб-аудиты (T-031): состояние тестовой сессии и отзыв ревизии после аудита.
    session_state: SessionState | None = None
    scope_revoked: bool = False


class EndpointMetricsOut(BaseModel):
    unique: SetMetricsOut  # уникальные endpoints (метод + путь)
    success: SetMetricsOut  # endpoints с ответом 2xx (не доказывает нарушение авторизации)
    access_denied: SetMetricsOut  # endpoints с ответом 401/403
    baseline_observations: int  # HTTP-наблюдения (метод + путь + код)
    candidate_observations: int
    common_statuses_changed: int  # общие endpoints с изменившимся набором кодов


class SeverityBucketOut(BaseModel):
    severity: Severity
    baseline: int
    candidate: int
    baseline_only: int
    candidate_only: int
    common_unchanged: int
    changed_from: int
    changed_to: int
    relative_change: float | None


class SeverityChangeOut(BaseModel):
    from_severity: Severity
    to_severity: Severity
    count: int


class FindingMetricsOut(BaseModel):
    findings: SetMetricsOut  # логические находки (fingerprint)
    by_severity: list[SeverityBucketOut]
    severity_changes: list[SeverityChangeOut]  # общие находки со сменой severity
    common_changed: int  # общие находки с изменившимися атрибутами
    unique_rules: SetMetricsOut


class NoticeOut(BaseModel):
    """REQ-027: отсутствие в candidate не означает устранения."""

    code: str
    message: str


class ComparisonOut(BaseModel):
    id: uuid.UUID
    algorithm_version: str
    created_at: datetime
    target_id: uuid.UUID
    baseline: AuditRefOut
    candidate: AuditRefOut
    endpoints: EndpointMetricsOut
    findings: FindingMetricsOut
    notice: NoticeOut
    # Веб-аудиты (T-031): пояснения и размер группы служебных действий аутентификации (вне метрик;
    # строки — `?service=true`).
    notices: list[NoticeOut] = []
    service_endpoints: int = 0
    service_findings: int = 0


class ComparisonListItem(BaseModel):
    id: uuid.UUID
    algorithm_version: str
    created_at: datetime
    target_id: uuid.UUID
    baseline: AuditRefOut
    candidate: AuditRefOut


class ComparisonPage(BaseModel):
    items: list[ComparisonListItem]
    total: int
    limit: int
    offset: int


class EndpointSideOut(BaseModel):
    statuses: list[int]
    classes: list[ResponseClass]
    success: bool
    access_denied: bool


class EndpointDiffOut(BaseModel):
    method: HttpMethod
    path: str
    group: DiffGroup
    baseline: EndpointSideOut | None
    candidate: EndpointSideOut | None
    appeared_statuses: list[int]
    disappeared_statuses: list[int]
    statuses_changed: bool


class EndpointDiffPage(BaseModel):
    items: list[EndpointDiffOut]
    total: int
    limit: int
    offset: int
    notice: NoticeOut


class VariantOut(BaseModel):
    status_code: int
    severity: Severity
    confidence: Confidence
    cwe_id: int | None


class FindingSideOut(BaseModel):
    severity: Severity
    confidence: Confidence
    cwe_id: int | None
    endpoint: ObservationOut
    observed_statuses: list[int]
    occurrences: int
    attributes_consistent: bool
    variants: list[VariantOut]


class FindingDiffOut(BaseModel):
    fingerprint: str
    engine: str
    rule_id: str
    title: str
    group: DiffGroup
    baseline: FindingSideOut | None
    candidate: FindingSideOut | None
    changed_fields: list[str]  # изменившиеся атрибуты общей находки
    appeared_variants: list[VariantOut]
    disappeared_variants: list[VariantOut]


class FindingDiffPage(BaseModel):
    items: list[FindingDiffOut]
    total: int
    limit: int
    offset: int
    notice: NoticeOut


class ErrorDetail(BaseModel):
    loc: list[str | int]
    type: str


class ErrorBody(BaseModel):
    code: str
    message: str
    details: list[ErrorDetail] | None = None


class ErrorResponse(BaseModel):
    error: ErrorBody


class Paging(BaseModel):
    limit: Annotated[int, Field(ge=1, le=MAX_LIMIT)] = DEFAULT_LIMIT
    offset: Annotated[int, Field(ge=0, le=MAX_OFFSET)] = 0
