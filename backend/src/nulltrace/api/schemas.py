"""Pydantic-схемы API. Входные модели запрещают неизвестные поля и ограничивают длины строк.

В ответах нет URL, учётных данных, сырых данных и технических деталей (REQ-040).
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

from nulltrace.analysis.comparison_schemas import DiffGroup
from nulltrace.analysis.schemas import ResponseClass
from nulltrace.db.models import AuditMode, AuditStatus, Confidence, HttpMethod, Severity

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

MAX_LIMIT = 200
DEFAULT_LIMIT = 50
MAX_OFFSET = 100_000


class StrictInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=False)


class TargetCreate(StrictInput):
    name: TargetName
    lab_profile_id: LabProfileId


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


class LabProfileOut(BaseModel):
    """Только безопасные данные для интерфейса: без адресов, секретов и путей файлов."""

    id: str
    name: str
    description: str
    scenario_version: str
    supported_modes: list[AuditMode]
    available: bool


class TargetOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    lab_profile_id: str
    enabled: bool
    created_at: datetime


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
    observations_by_class: dict[ResponseClass, int]
    unique_endpoints_by_class: dict[ResponseClass, int]
    findings: int
    findings_by_severity: dict[Severity, int]
    findings_by_confidence: dict[Confidence, int]
    unique_rules: int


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
