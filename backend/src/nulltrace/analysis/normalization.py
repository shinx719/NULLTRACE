"""Нормализация наблюдений пассивного анализа (T-016, D-020).

Не зависит от HTTP API и SQLite. Вход — наблюдения контракта исполнителя (`Observations`), уже
прошедшие проверку схемы протокола; нормализатор повторно проверяет **содержимое** значений
(защита в глубину, REQ-040) и предпочитает отклонение неоднозначных данных их преобразованию.

Endpoint:
- метод — допустимое перечисление `HttpMethod` (верхний регистр);
- путь — только `[A-Za-z0-9._~/-]`, начинается с `/`, ≤ 512 символов; без query, фрагмента,
  процентного кодирования, пустых сегментов (`//`) и сегментов `.`/`..`. Регистр, завершающий
  слеш и кодирование не изменяются: `/a` и `/a/` — разные пути;
- (метод, путь) — из зарегистрированных шагов учебного профиля и режима;
- код ответа — целое 100–599. Разные коды одного endpoint сохраняются как разные наблюдения;
- уникальный ключ endpoint — метод + путь; ключ наблюдения — метод + путь + код.

Находка: движок `zap`, `alertRef` и `pluginId` согласованы, severity и confidence — допустимые
перечисления, CWE — `None` или 1–999999, endpoint — одно из наблюдений endpoint аудита.
Заголовок и рекомендация — только из проверенного каталога.

Лимиты REQ-046: ≤ 10 000 наблюдений endpoint и ≤ 5 000 наблюдений находок на аудит.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

from nulltrace.analysis.catalog import remediation_for, title_for
from nulltrace.analysis.deduplication import deduplicate
from nulltrace.analysis.fingerprint import ZAP_ENGINE
from nulltrace.analysis.schemas import EndpointSummary, NormalizedResult
from nulltrace.audits.executor import Observations, ObservedEndpoint, ObservedFinding
from nulltrace.core.errors import ErrorCode
from nulltrace.db.models import Confidence, HttpMethod, Severity

MAX_ENDPOINTS = 10_000
MAX_FINDINGS = 5_000
PATH_MAX = 512
PATH_RE = re.compile(r"/[A-Za-z0-9._~/-]{0,511}")
RULE_REF_RE = re.compile(r"[1-9][0-9]{0,9}(-[1-9][0-9]{0,3})?")
CWE_MAX = 999_999


class NormalizationError(Exception):
    """Наблюдения не прошли нормализацию. Сообщение — фиксированная причина, без данных."""

    def __init__(self, reason: str, code: ErrorCode = ErrorCode.ANALYSIS_FAILED) -> None:
        super().__init__(reason)
        self.code = code


def _int(value: object) -> bool:
    return type(value) is int


def validate_path(path: object) -> str:
    if not isinstance(path, str) or len(path) > PATH_MAX or not PATH_RE.fullmatch(path):
        raise NormalizationError("endpoint path")
    segments = path.split("/")[1:]
    # Пустой сегмент допустим только как завершающий слеш (`/a/`) или корень (`/`).
    if any(seg == "" for seg in segments[:-1]) or any(seg in (".", "..") for seg in segments):
        raise NormalizationError("endpoint path")
    return path


def validate_endpoint(e: object) -> ObservedEndpoint:
    if not isinstance(e, ObservedEndpoint) or not isinstance(e.method, HttpMethod):
        raise NormalizationError("endpoint")
    validate_path(e.path)
    if not _int(e.status) or not 100 <= e.status <= 599:
        raise NormalizationError("endpoint status")
    return e


def validate_finding(f: object, endpoints: frozenset[ObservedEndpoint]) -> ObservedFinding:
    if not isinstance(f, ObservedFinding) or f.engine != ZAP_ENGINE:
        raise NormalizationError("finding engine")
    if not isinstance(f.rule_ref, str) or not RULE_REF_RE.fullmatch(f.rule_ref):
        raise NormalizationError("finding rule")
    if not _int(f.plugin_id) or f.rule_ref.split("-")[0] != str(f.plugin_id):
        raise NormalizationError("finding rule")
    if not isinstance(f.severity, Severity) or not isinstance(f.confidence, Confidence):
        raise NormalizationError("finding level")
    if f.cwe_id is not None and (not _int(f.cwe_id) or not 1 <= f.cwe_id <= CWE_MAX):
        raise NormalizationError("finding cwe")
    if f.endpoint not in endpoints:
        raise NormalizationError("finding endpoint")
    return f


def normalize_endpoints(
    endpoints: Iterable[ObservedEndpoint],
    allowed: frozenset[tuple[str, str]] | None = None,
) -> tuple[ObservedEndpoint, ...]:
    items = list(endpoints)
    if len(items) > MAX_ENDPOINTS:
        raise NormalizationError("too many endpoints", ErrorCode.LIMIT_EXCEEDED)
    seen: set[ObservedEndpoint] = set()
    for item in items:
        e = validate_endpoint(item)
        if allowed is not None and (e.method.value, e.path) not in allowed:
            raise NormalizationError("endpoint not registered")
        if e in seen:
            raise NormalizationError("duplicate endpoint observation")
        seen.add(e)
    return tuple(sorted(seen, key=endpoint_order))


def endpoint_order(e: ObservedEndpoint) -> tuple[str, str, int]:
    return (e.path, e.method.value, e.status)


def normalize(
    observations: Observations,
    allowed: frozenset[tuple[str, str]] | None = None,
) -> NormalizedResult:
    """Наблюдения → нормализованный результат. Любое нарушение — `NormalizationError`."""
    endpoints = normalize_endpoints(observations.endpoints, allowed)
    raw = list(observations.findings)
    if len(raw) > MAX_FINDINGS:
        raise NormalizationError("too many findings", ErrorCode.LIMIT_EXCEEDED)
    known = frozenset(endpoints)
    checked = [validate_finding(f, known) for f in raw]
    try:
        findings = deduplicate(checked, title_for, remediation_for)
    except NormalizationError:
        raise
    except Exception:
        raise NormalizationError("finding catalog") from None
    return NormalizedResult(endpoints=endpoints, findings=findings)


def aggregate_endpoints(endpoints: Iterable[ObservedEndpoint]) -> tuple[EndpointSummary, ...]:
    """Уникальные endpoints (метод + путь) с наблюдавшимися кодами, в стабильном порядке."""
    statuses: dict[tuple[str, HttpMethod], set[int]] = {}
    for e in endpoints:
        statuses.setdefault((e.path, e.method), set()).add(e.status)
    return tuple(
        EndpointSummary(method=method, path=path, statuses=tuple(sorted(codes)))
        for (path, method), codes in sorted(statuses.items(), key=lambda kv: (kv[0][0], kv[0][1]))
    )
