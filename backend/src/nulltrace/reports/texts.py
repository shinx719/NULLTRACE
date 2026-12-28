"""Фиксированные тексты отчётов (русский язык, технические термины сохранены).

Общие для HTML и PDF: оба формата выводят одни и те же формулировки. Формулировки соблюдают
REQ-027: разность множеств — «наблюдается только в …», а не «устранено» или «исправлено».
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from nulltrace.analysis.comparison_schemas import (
    ABSENCE_NOTICE_CODE,
    ABSENCE_NOTICE_MESSAGE,
    DiffGroup,
)
from nulltrace.db.models import (
    AuditMode,
    AuditStatus,
    Confidence,
    PlanStepRole,
    SessionState,
    Severity,
)
from nulltrace.reports.report_schemas import (
    AuditInfo,
    Notice,
    ScopeInfo,
    TargetInfo,
    WebAuditInfo,
    WebTargetInfo,
)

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


# --- веб-аудиты (nulltrace-report/2, T-031) -------------------------------------------------------

WEB_PASSIVE_NOTICE = Notice(
    code=PASSIVE_NOTICE.code,
    message=(
        "Отчёт основан на пассивном анализе HTTP-трафика утверждённых маршрутов собственного "
        "тестового стенда в изолированной области. Пассивная находка — признак в ответе "
        "приложения, а не доказанная эксплуатируемая уязвимость. Активные проверки не "
        "выполнялись; покрытие ограничено планом аудита."
    ),
)
WEB_MODE_PURPOSE = {
    AuditMode.BLACK_BOX: MODE_PURPOSE[AuditMode.BLACK_BOX],
    AuditMode.GRAY_BOX: (
        "Gray Box — анализ с тестовой сессией стенда: один вход, проверка сессии, маршруты "
        "области, выход и контроль завершения. Учётные данные, cookies и тела запросов в отчёт "
        "не попадают."
    ),
}
WEB_METHODOLOGY = (
    "Аудит выполнен в изолированной области оценки NULLTRACE по неизменяемому плану: маршруты "
    "утверждённой ревизии области, каждый запрошен ровно один раз. HTTP-трафик проанализирован "
    "пассивными правилами OWASP ZAP; активные проверки и атаки не выполнялись. Пути приведены "
    "шаблонами маршрутов, значения параметров не сохраняются. Одна логическая находка "
    "соответствует одному fingerprint (правило + метод + шаблон), её варианты — уникальные "
    "сочетания кода ответа, severity, confidence и CWE."
)
WEB_COVERAGE_LIMITS = (
    "Ограничения покрытия: анализируются только маршруты утверждённой области; остальные "
    "страницы приложения не запрашивались. Пассивные правила не подтверждают "
    "эксплуатируемость. Результат зависит от режима аудита (уровня доступа) и может "
    "различаться между запусками."
)
WEB_COMPARISON_METHOD = (
    "Сравниваются сохранённые результаты двух завершённых аудитов одной веб-цели с одинаковыми "
    "манифестом стенда, набором маршрутов, политикой, движком и нормализацией. Новый аудит не "
    "запускается. Находки сопоставляются по fingerprint, endpoints — по методу и шаблону. "
    "Метрики считаются только по маршрутам области; служебные действия аутентификации показаны "
    "отдельно. Направление сравнения: baseline → candidate."
)
SERVICE_INTRO = (
    "Запросы входа, проверки сессии, выхода и контроля завершения. В метрики отчёта не входят; "
    "успешный вход находкой не является."
)
ROLE = {
    PlanStepRole.ROUTE: "маршрут",
    PlanStepRole.AUTH_LOGIN: "вход",
    PlanStepRole.AUTH_VERIFY: "проверка сессии",
    PlanStepRole.AUTH_LOGOUT: "выход",
    PlanStepRole.AUTH_POST_LOGOUT_VERIFY: "контроль завершения",
}
SESSION = {
    SessionState.TERMINATED: "завершена, подтверждено контрольным запросом",
    SessionState.NOT_TERMINATED: "завершение не доказано",
    SessionState.NOT_OPENED: "не открывалась",
}


@dataclass(frozen=True, slots=True)
class Wording:
    """Формулировки по типу цели; структура разделов общая."""

    passive: Notice
    methodology: str
    coverage_limits: str
    comparison_method: str
    mode_purpose: dict[AuditMode, str]


LAB_WORDING = Wording(PASSIVE_NOTICE, METHODOLOGY, COVERAGE_LIMITS, COMPARISON_METHOD, MODE_PURPOSE)
WEB_WORDING = Wording(
    WEB_PASSIVE_NOTICE,
    WEB_METHODOLOGY,
    WEB_COVERAGE_LIMITS,
    WEB_COMPARISON_METHOD,
    WEB_MODE_PURPOSE,
)


def wording(target: TargetInfo | WebTargetInfo) -> Wording:
    return WEB_WORDING if isinstance(target, WebTargetInfo) else LAB_WORDING


def target_rows(target: TargetInfo | WebTargetInfo) -> list[tuple[str, str]]:
    """Две строки обложки: название цели и профиль или стенд (моноширинно — вторая)."""
    if isinstance(target, WebTargetInfo):
        return [("Веб-цель", target.name), ("Стенд", target.stand_id)]
    return [("Учебная цель", target.name), ("Учебный профиль", target.lab_profile_id)]


def session_rows(audit: AuditInfo, prefix: str = "") -> list[tuple[str, str]]:
    if not isinstance(audit, WebAuditInfo) or audit.session_state is None:
        return []
    return [(f"{prefix}Тестовая сессия", SESSION[audit.session_state])]


def scope_rows(scope: ScopeInfo) -> list[tuple[str, str]]:
    return [
        ("Ревизия области", f"№ {scope.revision_no}{' (отозвана)' if scope.revoked else ''}"),
        ("Политика", scope.policy_version),
        ("Digest манифеста", scope.manifest_digest),
        ("Digest набора маршрутов", scope.route_set_digest),
        ("Digest плана", scope.plan_digest),
    ]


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
