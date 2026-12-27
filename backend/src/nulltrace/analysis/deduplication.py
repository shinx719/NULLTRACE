"""Дедупликация наблюдений находок в логические находки (D-020).

Правило:

1. Наблюдения группируются по fingerprint v1 (правило + метод + путь).
2. Внутри группы сохраняются все **уникальные варианты** наблюдения: (наблюдение endpoint,
   severity, confidence, CWE). Точные дубликаты схлопываются; варианты одного наблюдения endpoint
   с разными атрибутами сохраняются (ревью PR #9, F1) — иначе расхождение атрибутов терялось бы, и
   `attributes_consistent` ошибочно становился бы true. Дополнительных логических находок
   варианты не создают.
3. Приоритет наблюдения (детерминированный, не зависит от порядка входа):
   severity по убыванию (HIGH > MEDIUM > LOW > INFO > UNKNOWN) → confidence по убыванию
   (CONFIRMED > HIGH > MEDIUM > LOW > UNKNOWN) → наличие CWE → меньший CWE → меньший код ответа.
   Наивысшая серьёзность выбрана, чтобы не занижать риск; confidence и CWE берутся из **того же**
   наблюдения — комбинации атрибутов разных наблюдений не синтезируются.
4. Основное наблюдение — первое по приоритету; его атрибуты и endpoint становятся атрибутами
   логической находки. Остальные варианты сохраняются (коды ответа, расхождения атрибутов).
   Внутри группы правило, метод и путь одинаковы, поэтому ключ приоритета различает любые два
   варианта: порядок полный и не зависит от порядка входа.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from typing import Any

from nulltrace.analysis.fingerprint import fingerprint
from nulltrace.analysis.schemas import NormalizedFinding
from nulltrace.audits.executor import ObservedFinding
from nulltrace.db.models import Confidence, Severity

SEVERITY_RANK: dict[Severity, int] = {
    Severity.HIGH: 4,
    Severity.MEDIUM: 3,
    Severity.LOW: 2,
    Severity.INFO: 1,
    Severity.UNKNOWN: 0,
}
CONFIDENCE_RANK: dict[Confidence, int] = {
    Confidence.CONFIRMED: 4,
    Confidence.HIGH: 3,
    Confidence.MEDIUM: 2,
    Confidence.LOW: 1,
    Confidence.UNKNOWN: 0,
}


def priority(f: ObservedFinding) -> tuple[int, int, bool, int, int, str, str]:
    """Ключ сортировки: меньший — приоритетнее."""
    return (
        -SEVERITY_RANK[f.severity],
        -CONFIDENCE_RANK[f.confidence],
        f.cwe_id is None,
        f.cwe_id or 0,
        f.endpoint.status,
        f.endpoint.method.value,
        f.endpoint.path,
    )


def finding_fingerprint(f: ObservedFinding) -> str:
    return fingerprint(f.engine, f.rule_ref, f.endpoint.method.value, f.endpoint.path)


def deduplicate(
    findings: Iterable[ObservedFinding],
    title: Callable[[ObservedFinding], str],
    remediation: Callable[[ObservedFinding], str],
    *,
    key: Callable[[ObservedFinding], str] = finding_fingerprint,
    order: Callable[[ObservedFinding], Any] = priority,
) -> tuple[NormalizedFinding, ...]:
    """Логические находки, упорядоченные по fingerprint (порядок входа не влияет).

    `key` и `order` — fingerprint и приоритет версии нормализации; по умолчанию — v1 (D-020).
    """
    groups: dict[str, set[ObservedFinding]] = {}
    for f in findings:
        groups.setdefault(key(f), set()).add(f)  # точные дубликаты схлопываются
    out: list[NormalizedFinding] = []
    for fp in sorted(groups):
        occurrences = tuple(sorted(groups[fp], key=order))
        primary = occurrences[0]
        out.append(
            NormalizedFinding(
                engine=primary.engine,
                rule_id=primary.rule_ref,
                plugin_id=primary.plugin_id,
                title=title(primary),
                remediation=remediation(primary),
                fingerprint=fp,
                occurrences=occurrences,
            )
        )
    return tuple(out)
