"""Pydantic-схемы API. Входные модели запрещают неизвестные поля и ограничивают длины строк.

В ответах нет URL, учётных данных, сырых данных и технических деталей (REQ-040).
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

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
