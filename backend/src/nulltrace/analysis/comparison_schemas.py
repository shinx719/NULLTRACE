"""Типизированные структуры дифференциального анализа (T-017, D-021).

Вход — снимки сохранённых нормализованных результатов двух аудитов (`AuditSnapshot`), выход —
`ComparisonResult`. Идентификаторы строк БД, audit_id и время в сравнении содержимого не участвуют.
"""

from __future__ import annotations

import enum
import uuid
from dataclasses import dataclass
from fractions import Fraction

from nulltrace.analysis.deduplication import CONFIDENCE_RANK, SEVERITY_RANK
from nulltrace.analysis.metrics import SetMetrics, relative_change
from nulltrace.analysis.schemas import ResponseClass, classify_status
from nulltrace.audits.executor import ObservedEndpoint
from nulltrace.db.models import AuditMode, AuditStatus, Confidence, HttpMethod, Severity

# Версия алгоритма сравнения; сохраняется в `Comparison.algorithm_version`.
ALGORITHM_VERSION = "nulltrace-diff/1"
# Версии нормализации, результаты которых алгоритм умеет сравнивать (D-021).
SUPPORTED_NORMALIZATION_VERSIONS = frozenset({"nulltrace-norm/1"})

# Обязательное предупреждение интерпретации сравнения (REQ-027): API (T-017), UI (T-018),
# отчёты (T-019).
ABSENCE_NOTICE_CODE = "ABSENCE_IS_NOT_REMEDIATION"
ABSENCE_NOTICE_MESSAGE = (
    "Отсутствие находки или endpoint в candidate не означает устранения уязвимости: возможны "
    "другой уровень доступа (режим аудита), иное покрытие сценария или недетерминизм анализа. "
    "Сравнение характеризует наблюдаемую поверхность и результаты конкретных сценариев, а не "  # noqa: RUF001 - русский текст (кириллица намеренно)
    "полную безопасность приложения."
)


class DiffGroup(enum.StrEnum):
    BASELINE_ONLY = "BASELINE_ONLY"  # наблюдается только в baseline
    CANDIDATE_ONLY = "CANDIDATE_ONLY"  # наблюдается только в candidate
    COMMON = "COMMON"  # наблюдается в обоих аудитах


GROUP_ORDER = {DiffGroup.BASELINE_ONLY: 0, DiffGroup.CANDIDATE_ONLY: 1, DiffGroup.COMMON: 2}


class IncompatibilityReason(enum.StrEnum):
    """Почему два аудита нельзя сравнить (машиночитаемо, без значений версий)."""

    SAME_AUDIT = "SAME_AUDIT"
    TARGET_MISMATCH = "TARGET_MISMATCH"
    SCENARIO_VERSION_MISMATCH = "SCENARIO_VERSION_MISMATCH"
    ENGINE_VERSION_MISMATCH = "ENGINE_VERSION_MISMATCH"
    NORMALIZATION_VERSION_MISMATCH = "NORMALIZATION_VERSION_MISMATCH"
    NORMALIZATION_VERSION_UNSUPPORTED = "NORMALIZATION_VERSION_UNSUPPORTED"  # в т. ч. NULL


@dataclass(frozen=True, slots=True)
class AuditMeta:
    id: uuid.UUID
    target_id: uuid.UUID
    mode: AuditMode
    status: AuditStatus
    engine_version: str | None
    scenario_version: str | None
    normalization_version: str | None


@dataclass(frozen=True, slots=True)
class Variant:
    """Уникальный вариант наблюдения находки (строка `finding_occurrence` без идентификаторов).

    Метод и путь у всех вариантов одной находки одинаковы (входят в fingerprint), поэтому в
    варианте — только код ответа и атрибуты. Автоматического порядка нет (`cwe_id` может быть
    `None`): сортировка — только по `variant_order` (ревью PR #10, G1).
    """

    status: int
    severity: Severity
    confidence: Confidence
    cwe_id: int | None


def variant_order(v: Variant) -> tuple[int, int, int, bool, int]:
    """Порядок вывода вариантов: код ответа ↑ → severity ↓ → confidence ↓ → сначала с CWE (по
    возрастанию), затем CWE NULL. Влияет только на порядок вывода, не на идентичность вариантов."""
    return (
        v.status,
        -SEVERITY_RANK[v.severity],
        -CONFIDENCE_RANK[v.confidence],
        v.cwe_id is None,
        v.cwe_id or 0,
    )


@dataclass(frozen=True, slots=True)
class FindingSnapshot:
    """Логическая находка аудита для сравнения: атрибуты основного варианта (D-020) и варианты."""

    fingerprint: str
    engine: str
    rule_id: str
    title: str
    severity: Severity
    confidence: Confidence
    cwe_id: int | None
    endpoint: ObservedEndpoint
    variants: frozenset[Variant]

    @property
    def observed_statuses(self) -> tuple[int, ...]:
        return tuple(sorted({v.status for v in self.variants}))

    @property
    def occurrences(self) -> int:
        return len(self.variants)

    @property
    def attributes_consistent(self) -> bool:
        return len({(v.severity, v.confidence, v.cwe_id) for v in self.variants}) <= 1


@dataclass(frozen=True, slots=True)
class AuditSnapshot:
    endpoints: tuple[ObservedEndpoint, ...]  # наблюдения (метод, путь, код)
    findings: tuple[FindingSnapshot, ...]


@dataclass(frozen=True, slots=True)
class EndpointSide:
    """Наблюдаемое поведение уникального endpoint в одном аудите."""

    statuses: tuple[int, ...]

    @property
    def classes(self) -> tuple[ResponseClass, ...]:
        found = {classify_status(s) for s in self.statuses}
        return tuple(c for c in ResponseClass if c in found)

    @property
    def success(self) -> bool:
        return ResponseClass.SUCCESS in self.classes

    @property
    def access_denied(self) -> bool:
        return ResponseClass.ACCESS_DENIED in self.classes


@dataclass(frozen=True, slots=True)
class EndpointDiff:
    method: HttpMethod
    path: str
    group: DiffGroup
    baseline: EndpointSide | None
    candidate: EndpointSide | None

    @property
    def appeared_statuses(self) -> tuple[int, ...]:
        """Коды, наблюдавшиеся только в candidate (для общих endpoints)."""
        if self.baseline is None or self.candidate is None:
            return ()
        return tuple(sorted(set(self.candidate.statuses) - set(self.baseline.statuses)))

    @property
    def disappeared_statuses(self) -> tuple[int, ...]:
        if self.baseline is None or self.candidate is None:
            return ()
        return tuple(sorted(set(self.baseline.statuses) - set(self.candidate.statuses)))

    @property
    def statuses_changed(self) -> bool:
        return bool(self.appeared_statuses or self.disappeared_statuses)


# Сравниваемые атрибуты общей находки, в порядке вывода.
FINDING_FIELDS = (
    "severity",
    "confidence",
    "cwe_id",
    "observed_statuses",
    "occurrences",
    "attributes_consistent",
    "variants",
)


@dataclass(frozen=True, slots=True)
class FindingDiff:
    fingerprint: str
    engine: str
    rule_id: str
    title: str
    group: DiffGroup
    baseline: FindingSnapshot | None
    candidate: FindingSnapshot | None

    @property
    def method(self) -> HttpMethod:
        return self._any.endpoint.method

    @property
    def path(self) -> str:
        return self._any.endpoint.path

    @property
    def _any(self) -> FindingSnapshot:
        side = self.candidate if self.candidate is not None else self.baseline
        if side is None:  # pragma: no cover - инвариант compare_findings
            raise ValueError("finding diff without sides")
        return side

    @property
    def changed_fields(self) -> tuple[str, ...]:
        """Изменившиеся атрибуты общей находки (новую логическую находку не создают)."""
        if self.baseline is None or self.candidate is None:
            return ()
        b, c = self.baseline, self.candidate
        return tuple(name for name in FINDING_FIELDS if getattr(b, name) != getattr(c, name))

    @property
    def appeared_variants(self) -> tuple[Variant, ...]:
        if self.baseline is None or self.candidate is None:
            return ()
        return tuple(sorted(self.candidate.variants - self.baseline.variants, key=variant_order))

    @property
    def disappeared_variants(self) -> tuple[Variant, ...]:
        if self.baseline is None or self.candidate is None:
            return ()
        return tuple(sorted(self.baseline.variants - self.candidate.variants, key=variant_order))

    def severities(self) -> frozenset[Severity]:
        """Severity находки во всех аудитах, где она наблюдается (семантика фильтра API)."""
        return frozenset(s.severity for s in (self.baseline, self.candidate) if s is not None)


@dataclass(frozen=True, slots=True)
class SeverityBucket:
    """Распределение находок одного уровня severity (D-021).

    `baseline`/`candidate` — находки с этим уровнем в аудите; `baseline_only`/`candidate_only` —
    исчезнувшие/появившиеся fingerprints с этим уровнем; `common_unchanged` — общие находки с этим
    уровнем в обоих аудитах. Общие находки со сменой уровня учитываются только в
    `ComparisonResult.severity_changes`, а не как исчезновение и появление.
    """

    severity: Severity
    baseline: int
    candidate: int
    baseline_only: int
    candidate_only: int
    common_unchanged: int
    changed_from: int  # общие: было этим уровнем, стало другим
    changed_to: int  # общие: стало этим уровнем, было другим

    @property
    def relative_change_exact(self) -> Fraction | None:
        return relative_change(self.baseline, self.candidate)


@dataclass(frozen=True, slots=True)
class SeverityChange:
    from_severity: Severity
    to_severity: Severity
    count: int


@dataclass(frozen=True, slots=True)
class EndpointMetrics:
    unique: SetMetrics  # уникальные endpoints (метод + путь)
    success: SetMetrics  # endpoints с хотя бы одним ответом 2xx
    access_denied: SetMetrics  # endpoints с хотя бы одним ответом 401/403
    baseline_observations: int  # наблюдения (метод + путь + код)
    candidate_observations: int
    common_statuses_changed: int


@dataclass(frozen=True, slots=True)
class FindingMetrics:
    findings: SetMetrics  # логические находки (fingerprint)
    by_severity: tuple[SeverityBucket, ...]
    severity_changes: tuple[SeverityChange, ...]
    common_changed: int  # общие находки с изменившимися атрибутами
    unique_rules: SetMetrics  # (engine, rule_id)


@dataclass(frozen=True, slots=True)
class ComparisonResult:
    endpoints: tuple[EndpointDiff, ...]
    findings: tuple[FindingDiff, ...]
    endpoint_metrics: EndpointMetrics
    finding_metrics: FindingMetrics
    algorithm_version: str = ALGORITHM_VERSION
