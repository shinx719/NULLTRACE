"""Единая типизированная модель отчёта (T-019, D-023).

HTML, PDF и JSON строятся из одного экземпляра этой модели — поэтому все форматы представляют
одинаковые данные. Модель содержит только нормализованные результаты (T-016), результат
дифференциального анализа (T-017) и утверждённые метаданные; сырых HTTP-сообщений, ответов
движка, учётных данных и трассировок в ней нет (REQ-040).

JSON-экспорт (REQ-032) — сериализация этой модели; схема `schema_version` версионируется и
публикуется файлом `docs/schemas/nulltrace-report-1.schema.json` (тест сверяет его с моделью).
NaN и бесконечность запрещены (`allow_inf_nan=False`).

Отчёты веб-аудитов (T-031) — `nulltrace-report/2`: те же разделы плюс цель и область веб-аудита,
состояние сессии, покрытие плана и служебные действия аутентификации. Метрики и основной список —
только по маршрутам. Схема — `nulltrace-report-2.schema.json`; `nulltrace-report/1` не меняется.
"""

from __future__ import annotations

import enum
import uuid
from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

from nulltrace.analysis.comparison_schemas import DiffGroup
from nulltrace.db.models import (
    AuditMode,
    AuditStatus,
    Confidence,
    HttpMethod,
    PlanStepRole,
    RedirectScope,
    SessionState,
    Severity,
)

REPORT_SCHEMA_VERSION = "nulltrace-report/1"
REPORT_SCHEMA_VERSION_WEB = "nulltrace-report/2"


class TargetType(enum.StrEnum):
    """Тип цели (D-025): учебная лаборатория v0.1.0 или собственный синтетический веб-стенд."""

    # Перечисление формата отчёта, а не БД: новый тип цели не меняет выпущенную схему report/2, и
    # отчёт о внешнем сайте по ней построить нельзя (T-036).
    TRAINING_LAB = "TRAINING_LAB"
    WEB_APPLICATION = "WEB_APPLICATION"


class _Model(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", allow_inf_nan=False)


class Notice(_Model):
    """Предупреждение интерпретации: машиночитаемый код и фиксированный текст."""

    code: str
    message: str


class Versions(_Model):
    platform: str  # версия NULLTRACE
    engine: str | None
    scenario: str | None
    normalization: str | None
    comparison_algorithm: str | None = None


class TargetInfo(_Model):
    id: uuid.UUID
    name: str
    lab_profile_id: str


class AuditInfo(_Model):
    id: uuid.UUID
    mode: AuditMode
    status: AuditStatus
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    engine_version: str | None
    scenario_version: str | None
    normalization_version: str | None


class WebTargetInfo(_Model):
    id: uuid.UUID
    name: str
    target_type: TargetType
    stand_id: str


class ScopeInfo(_Model):
    """Область веб-аудита: ревизия и digest-ы сохранённого плана; без источника и значений."""

    revision_no: int
    manifest_digest: str
    policy_version: str
    route_set_digest: str
    plan_digest: str
    auth_context_digest: str | None  # null — BLACK_BOX
    revoked: bool  # ревизия отозвана после завершения аудита


class WebAuditInfo(AuditInfo):
    session_state: SessionState | None  # null — BLACK_BOX
    scope: ScopeInfo


class CoverageItem(_Model):
    """Шаг плана и его наблюдение: запланированное и фактическое покрытие."""

    ordinal: int
    role: PlanStepRole
    route_id: str | None
    method: HttpMethod
    path: str  # шаблон маршрута
    expected_status: int | None
    status: int
    redirect: RedirectScope | None


class SeverityCount(_Model):
    severity: Severity
    count: int


class ConfidenceCount(_Model):
    confidence: Confidence
    count: int


class VariantItem(_Model):
    """Уникальный вариант наблюдения находки (код ответа и атрибуты)."""

    status_code: int
    severity: Severity
    confidence: Confidence
    cwe_id: int | None


class FindingItem(_Model):
    fingerprint: str
    engine: str
    rule_id: str
    title: str
    severity: Severity
    confidence: Confidence
    cwe_id: int | None
    method: HttpMethod
    path: str
    status_code: int  # код основного наблюдения (D-020)
    observed_statuses: list[int]
    occurrences: int
    attributes_consistent: bool
    variants: list[VariantItem]  # пусто для аудитов до T-016
    remediation: str


class EndpointItem(_Model):
    method: HttpMethod
    path: str
    statuses: list[int]
    success: bool  # хотя бы один ответ 2xx
    redirect: bool  # хотя бы один ответ 3xx
    access_denied: bool  # хотя бы один ответ 401/403


class Recommendation(_Model):
    """Рекомендация утверждённого каталога (T-016) по правилу, с числом находок."""

    engine: str
    rule_id: str
    title: str
    max_severity: Severity
    findings: int
    remediation: str


class AuditSummary(_Model):
    http_observations: int
    unique_endpoints: int
    endpoints_success: int
    endpoints_redirect: int
    endpoints_access_denied: int
    endpoints_other: int
    findings: int
    unique_rules: int
    by_severity: list[SeverityCount]
    by_confidence: list[ConfidenceCount]


class AuditReportCore(_Model):
    schema_version: str
    report_type: Literal["audit"] = "audit"
    generated_at: datetime
    versions: Versions
    target: TargetInfo | WebTargetInfo
    audit: AuditInfo
    limited_data: bool  # аудит до T-016: нет вариантов наблюдения
    summary: AuditSummary
    findings: list[FindingItem]
    endpoints: list[EndpointItem]
    recommendations: list[Recommendation]
    notices: list[Notice]


class AuditReport(AuditReportCore):
    schema_version: Literal["nulltrace-report/1"] = "nulltrace-report/1"
    target: TargetInfo


class WebAuditReport(AuditReportCore):
    schema_version: Literal["nulltrace-report/2"] = "nulltrace-report/2"
    target: WebTargetInfo
    audit: WebAuditInfo
    coverage: list[CoverageItem]
    service_findings: list[FindingItem]  # шаги AUTH_*; в summary не входят


# --- сравнение -----------------------------------------------------------------------------------


class SetMetricsItem(_Model):
    baseline_count: int
    candidate_count: int
    baseline_only_count: int
    candidate_only_count: int
    common_count: int
    union_count: int
    jaccard_similarity: float
    relative_change: float | None  # null — не определено (в baseline 0)


class EndpointMetricsItem(_Model):
    unique: SetMetricsItem
    success: SetMetricsItem
    access_denied: SetMetricsItem
    baseline_observations: int
    candidate_observations: int
    common_statuses_changed: int


class SeverityBucketItem(_Model):
    severity: Severity
    baseline: int
    candidate: int
    baseline_only: int
    candidate_only: int
    common_unchanged: int
    changed_from: int
    changed_to: int
    relative_change: float | None


class SeverityChangeItem(_Model):
    from_severity: Severity
    to_severity: Severity
    count: int


class FindingMetricsItem(_Model):
    findings: SetMetricsItem
    by_severity: list[SeverityBucketItem]
    severity_changes: list[SeverityChangeItem]
    common_changed: int
    unique_rules: SetMetricsItem


class EndpointDiffItem(_Model):
    method: HttpMethod
    path: str
    group: DiffGroup
    baseline_statuses: list[int] | None  # None — не наблюдается в baseline
    candidate_statuses: list[int] | None
    appeared_statuses: list[int]
    disappeared_statuses: list[int]
    statuses_changed: bool


class FindingSideItem(_Model):
    severity: Severity
    confidence: Confidence
    cwe_id: int | None
    status_code: int
    observed_statuses: list[int]
    occurrences: int
    attributes_consistent: bool
    variants: list[VariantItem]


class FindingDiffItem(_Model):
    fingerprint: str
    engine: str
    rule_id: str
    title: str
    method: HttpMethod
    path: str
    group: DiffGroup
    baseline: FindingSideItem | None
    candidate: FindingSideItem | None
    changed_fields: list[str]
    appeared_variants: list[VariantItem]
    disappeared_variants: list[VariantItem]
    remediation: str


class ComparisonInfo(_Model):
    id: uuid.UUID
    algorithm_version: str
    created_at: datetime


class ComparisonReportCore(_Model):
    schema_version: str
    report_type: Literal["comparison"] = "comparison"
    generated_at: datetime
    versions: Versions
    comparison: ComparisonInfo
    target: TargetInfo | WebTargetInfo
    baseline: AuditInfo
    candidate: AuditInfo
    endpoint_metrics: EndpointMetricsItem
    finding_metrics: FindingMetricsItem
    endpoints: list[EndpointDiffItem]
    findings: list[FindingDiffItem]
    recommendations: list[Recommendation]
    notices: list[Notice]


class ComparisonReport(ComparisonReportCore):
    schema_version: Literal["nulltrace-report/1"] = "nulltrace-report/1"
    target: TargetInfo


class WebComparisonReport(ComparisonReportCore):
    schema_version: Literal["nulltrace-report/2"] = "nulltrace-report/2"
    target: WebTargetInfo
    baseline: WebAuditInfo
    candidate: WebAuditInfo
    service_endpoints: list[EndpointDiffItem]  # действия аутентификации; в метрики не входят
    service_findings: list[FindingDiffItem]


Report = Annotated[AuditReport | ComparisonReport, Field(discriminator="report_type")]
WebReport = Annotated[WebAuditReport | WebComparisonReport, Field(discriminator="report_type")]
