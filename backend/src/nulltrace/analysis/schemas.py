"""Типизированные аналитические структуры T-016 (D-020).

Наблюдение endpoint и наблюдение находки — существующие доменные структуры контракта исполнителя
(`ObservedEndpoint`, `ObservedFinding`, T-013/T-015): после проверки нормализатором они и есть
нормализованные наблюдения. Здесь — только то, чего в контракте нет: логическая находка после
дедупликации, агрегированный endpoint и результат нормализации.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass

from nulltrace.audits.executor import ObservedEndpoint, ObservedFinding
from nulltrace.db.models import Confidence, HttpMethod, Severity

# Версия алгоритма нормализации, fingerprint и дедупликации (D-020). Сохраняется в аудите.
NORMALIZATION_VERSION = "nulltrace-norm/1"


class ResponseClass(enum.StrEnum):
    """Класс ответа наблюдения. Перенаправление само по себе не доказывает доступ к ресурсу."""

    SUCCESS = "SUCCESS"  # 2xx
    REDIRECT = "REDIRECT"  # 3xx
    ACCESS_DENIED = "ACCESS_DENIED"  # 401, 403
    OTHER = "OTHER"  # прочие коды


def classify_status(status: int) -> ResponseClass:
    if 200 <= status <= 299:
        return ResponseClass.SUCCESS
    if 300 <= status <= 399:
        return ResponseClass.REDIRECT
    if status in (401, 403):
        return ResponseClass.ACCESS_DENIED
    return ResponseClass.OTHER


@dataclass(frozen=True, slots=True)
class NormalizedFinding:
    """Логическая находка аудита: одна запись на fingerprint.

    Атрибуты (`severity`, `confidence`, `cwe_id`, `endpoint`) берутся целиком из одного
    наблюдения — основного (`primary`), выбранного по правилу D-020; комбинации атрибутов разных
    наблюдений не синтезируются. `occurrences` — все уникальные варианты наблюдения находки
    (наблюдение endpoint + severity + confidence + CWE), упорядоченные детерминированно; первое —
    основное.
    """

    engine: str
    rule_id: str
    plugin_id: int
    title: str
    remediation: str
    fingerprint: str
    occurrences: tuple[ObservedFinding, ...]

    @property
    def primary(self) -> ObservedFinding:
        return self.occurrences[0]

    @property
    def severity(self) -> Severity:
        return self.primary.severity

    @property
    def confidence(self) -> Confidence:
        return self.primary.confidence

    @property
    def cwe_id(self) -> int | None:
        return self.primary.cwe_id

    @property
    def endpoint(self) -> ObservedEndpoint:
        return self.primary.endpoint

    @property
    def observed_statuses(self) -> tuple[int, ...]:
        return tuple(sorted({o.endpoint.status for o in self.occurrences}))

    @property
    def attributes_consistent(self) -> bool:
        """Все наблюдения находки имеют одинаковые severity, confidence и CWE."""
        return len({(o.severity, o.confidence, o.cwe_id) for o in self.occurrences}) == 1


@dataclass(frozen=True, slots=True)
class NormalizedResult:
    endpoints: tuple[ObservedEndpoint, ...]  # наблюдения endpoint (метод, путь, код), без повторов
    findings: tuple[NormalizedFinding, ...]
    version: str = NORMALIZATION_VERSION


@dataclass(frozen=True, slots=True)
class EndpointSummary:
    """Уникальный endpoint (метод + путь) с наблюдавшимися кодами ответа."""

    method: HttpMethod
    path: str
    statuses: tuple[int, ...]

    @property
    def classes(self) -> tuple[ResponseClass, ...]:
        found = {classify_status(s) for s in self.statuses}
        return tuple(c for c in ResponseClass if c in found)  # порядок объявления

    @property
    def success(self) -> bool:
        return ResponseClass.SUCCESS in self.classes

    @property
    def redirect(self) -> bool:
        return ResponseClass.REDIRECT in self.classes

    @property
    def access_denied(self) -> bool:
        return ResponseClass.ACCESS_DENIED in self.classes


@dataclass(frozen=True, slots=True)
class FindingView:
    """Логическая находка для чтения (API): атрибуты основного наблюдения и сводка наблюдений."""

    id: str
    engine: str
    rule_id: str
    title: str
    severity: Severity
    confidence: Confidence
    cwe_id: int | None
    remediation: str
    fingerprint: str
    endpoint: ObservedEndpoint
    observed_statuses: tuple[int, ...]
    occurrences: int
    attributes_consistent: bool
