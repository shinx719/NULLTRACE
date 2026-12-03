"""Фиксированные тексты отчётов (русский язык, технические термины сохранены).

Общие для HTML и PDF: оба формата выводят одни и те же формулировки. Формулировки соблюдают
REQ-027: разность множеств — «наблюдается только в …», а не «устранено» или «исправлено».
"""

from __future__ import annotations

from datetime import datetime

from nulltrace.analysis.comparison_schemas import (
    ABSENCE_NOTICE_CODE,
    ABSENCE_NOTICE_MESSAGE,
    DiffGroup,
)
from nulltrace.db.models import AuditMode, AuditStatus, Confidence, Severity
from nulltrace.reports.report_schemas import Notice

BRAND = "NULLTRACE"
TAGLINE = "Detect. Analyze. Secure."

PASSIVE_NOTICE = Notice(
    code="PASSIVE_ANALYSIS_SCOPE",
    message=(
        "Отчёт основан на пассивном анализе HTTP-трафика зарегистрированного сценария в "
        "изолированной учебной лаборатории. Пассивная находка — признак в ответе приложения, а не "
        "доказанная эксплуатируемая уязвимость. Активные проверки не выполнялись; покрытие "
        "ограничено маршрутами и действиями сценария."
    ),
)
NO_FINDINGS_NOTICE = Notice(
    code="NO_FINDINGS_IS_NOT_SECURITY",
    message=(
        "Находок не обнаружено. Это не означает, что приложение безопасно: пассивный анализ "
        "видит только ответы, полученные в рамках сценария, и не выполняет активных проверок."
    ),
)
HISTORICAL_NOTICE = Notice(
    code="LIMITED_HISTORICAL_DATA",
    message=(
        "Аудит завершён до введения нормализации T-016 (версия нормализации не указана): "
        "варианты наблюдений находок не сохранялись, для каждой находки известно только одно "
        "наблюдение. Данные отчёта ограничены."
    ),
)
ABSENCE_NOTICE = Notice(code=ABSENCE_NOTICE_CODE, message=ABSENCE_NOTICE_MESSAGE)
METRICS_NOTICE = Notice(
    code="METRICS_ARE_NOT_SECURITY_RATING",
    message=(
        "Коэффициент Жаккара характеризует сходство наблюдаемых множеств, а не уровень "
        "безопасности. Относительное изменение числа находок не является процентом ухудшения "
        "или улучшения защищённости: режимы аудита дают разный уровень доступа и разное покрытие."
    ),
)

MODE = {
    AuditMode.BLACK_BOX: "Black Box",
    AuditMode.GRAY_BOX: "Gray Box",
}
MODE_PURPOSE = {
    AuditMode.BLACK_BOX: (
        "Black Box — анализ без учётных данных: наблюдается поверхность, доступная "
        "неаутентифицированному пользователю."
    ),
    AuditMode.GRAY_BOX: (
        "Gray Box — анализ с учётными данными учебного пользователя: наблюдаются также маршруты, "
        "доступные после аутентификации. Учётные данные лаборатории в отчёт не попадают."
    ),
}
STATUS = {
    AuditStatus.QUEUED: "в очереди",
    AuditStatus.RUNNING: "выполняется",
    AuditStatus.COMPLETED: "завершён",
    AuditStatus.FAILED: "ошибка",
    AuditStatus.CANCELLED: "отменён",
}
SEVERITY = {
    Severity.HIGH: "HIGH (высокий)",
    Severity.MEDIUM: "MEDIUM (средний)",
    Severity.LOW: "LOW (низкий)",
    Severity.INFO: "INFO (информационный)",
    Severity.UNKNOWN: "UNKNOWN (не определён)",
}
CONFIDENCE = {
    Confidence.CONFIRMED: "CONFIRMED",
    Confidence.HIGH: "HIGH",
    Confidence.MEDIUM: "MEDIUM",
    Confidence.LOW: "LOW",
    Confidence.UNKNOWN: "UNKNOWN",
}
GROUP = {
    DiffGroup.BASELINE_ONLY: "Наблюдается только в baseline",
    DiffGroup.CANDIDATE_ONLY: "Наблюдается только в candidate",
    DiffGroup.COMMON: "Наблюдается в обоих аудитах",
}
FIELD = {
    "severity": "severity",
    "confidence": "confidence",
    "cwe_id": "CWE",
    "observed_statuses": "наблюдаемые коды",
    "occurrences": "число вариантов",
    "attributes_consistent": "согласованность атрибутов",
    "variants": "варианты наблюдений",
}

METHODOLOGY = (
    "Аудит выполнен в изолированной учебной лаборатории NULLTRACE по зарегистрированному "
    "сценарию учебного профиля. HTTP-трафик сценария проанализирован пассивными правилами OWASP "
    "ZAP; активные проверки и атаки не выполнялись. Наблюдения нормализованы и "
    "дедуплицированы: одна логическая находка соответствует одному fingerprint "
    "(правило + метод + путь), её варианты — уникальные сочетания кода ответа, severity, "
    "confidence и CWE."
)
COVERAGE_LIMITS = (
    "Ограничения покрытия: анализируются только запросы сценария; маршруты, не вызванные "
    "сценарием, не наблюдаются. Пассивные правила не подтверждают эксплуатируемость. Результат "
    "зависит от режима аудита (уровня доступа) и может различаться между запусками."
)
COMPARISON_METHOD = (
    "Сравниваются сохранённые нормализованные результаты двух завершённых аудитов одной цели с "
    "одинаковыми версиями сценария, движка и нормализации. Новый аудит не запускается, "
    "лаборатория и ZAP не вызываются. Находки сопоставляются по fingerprint, endpoints — по "
    "методу и пути. Направление сравнения: baseline → candidate."
)
JACCARD_DEFINITION = (
    "J(B, C) = |B ∩ C| / |B ∪ C| (1 — множества совпадают; при двух пустых множествах J = 1). "
    "Δ = (|C| − |B|) / |B|; при |B| = 0 и |C| > 0 значение не определено."
)


def fmt_dt(value: datetime | None) -> str:
    if value is None:
        return "—"
    return value.strftime("%Y-%m-%d %H:%M:%S UTC")


def fmt_ratio(value: float) -> str:
    return f"{value:.6f}"


def fmt_relative(value: float | None) -> str:
    """Относительное изменение (REQUIREMENTS.md §7): null → «не определено (в baseline 0)»."""
    if value is None:
        return "не определено (в baseline 0)"
    return f"{value:+.6f} ({value * 100:+.2f} %)"


def fmt_cwe(value: int | None) -> str:
    return "не указан" if value is None else f"CWE-{value}"


def fmt_statuses(values: list[int] | None) -> str:
    if values is None:
        return "не наблюдается"
    return ", ".join(str(v) for v in values) if values else "—"


def fmt_bool(value: bool) -> str:
    return "да" if value else "нет"


def fmt_version(value: str | None) -> str:
    return "не указана" if value is None else value


def fmt_variant(status: int, severity: Severity, confidence: Confidence, cwe: int | None) -> str:
    return f"{status} · {severity.value} · {confidence.value} · {fmt_cwe(cwe)}"
