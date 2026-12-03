"""Ограниченный перечень кодов ошибок и прикладное исключение.

Наружу (HTTP API, поле `Audit.error_code`) уходят только коды из этого перечня и фиксированные
сообщения. Тексты исключений, трассировки и детали SQLite не раскрываются (REQ-012).
"""

from __future__ import annotations

import enum
from http import HTTPStatus


class ErrorCode(enum.StrEnum):
    # Ошибки API
    VALIDATION_ERROR = "VALIDATION_ERROR"
    NOT_FOUND = "NOT_FOUND"
    METHOD_NOT_ALLOWED = "METHOD_NOT_ALLOWED"
    UNKNOWN_LAB_PROFILE = "UNKNOWN_LAB_PROFILE"
    LAB_PROFILE_UNAVAILABLE = "LAB_PROFILE_UNAVAILABLE"
    TARGET_NAME_CONFLICT = "TARGET_NAME_CONFLICT"
    TARGET_DISABLED = "TARGET_DISABLED"
    INVALID_STATE_TRANSITION = "INVALID_STATE_TRANSITION"
    AUDIT_ALREADY_RUNNING = "AUDIT_ALREADY_RUNNING"
    EXECUTOR_UNAVAILABLE = "EXECUTOR_UNAVAILABLE"
    FORBIDDEN_ORIGIN = "FORBIDDEN_ORIGIN"
    FORBIDDEN_HOST = "FORBIDDEN_HOST"
    PAYLOAD_TOO_LARGE = "PAYLOAD_TOO_LARGE"
    CONTROLLER_NOT_READY = "CONTROLLER_NOT_READY"
    CONTROLLER_BLOCKED = "CONTROLLER_BLOCKED"
    RESULTS_NOT_AVAILABLE = "RESULTS_NOT_AVAILABLE"  # результаты только у COMPLETED (T-016)
    AUDITS_INCOMPATIBLE = "AUDITS_INCOMPATIBLE"  # аудиты нельзя сравнивать (T-017, D-021)
    COMPARISON_VERSION_UNSUPPORTED = "COMPARISON_VERSION_UNSUPPORTED"  # неизвестный алгоритм
    REPORT_TOO_LARGE = "REPORT_TOO_LARGE"  # отчёт превышает лимит формата (T-019, D-023)
    REPORT_BUSY = "REPORT_BUSY"  # превышено число одновременных генераций отчётов
    INTERNAL_ERROR = "INTERNAL_ERROR"
    # Коды завершения аудита (Audit.error_code)
    AUDIT_TIMEOUT = "AUDIT_TIMEOUT"
    AUDIT_INTERRUPTED = "AUDIT_INTERRUPTED"
    EXECUTOR_ERROR = "EXECUTOR_ERROR"
    EXECUTOR_START_FAILED = "EXECUTOR_START_FAILED"
    SCENARIO_FAILED = "SCENARIO_FAILED"
    LAB_TARGET_UNREACHABLE = "LAB_TARGET_UNREACHABLE"
    ANALYSIS_FAILED = "ANALYSIS_FAILED"  # движок анализа не дал достоверного результата (T-015)
    LIMIT_EXCEEDED = "LIMIT_EXCEEDED"  # превышен лимит данных аудита (REQ-046, T-015)


ERROR_STATUS: dict[ErrorCode, HTTPStatus] = {
    ErrorCode.VALIDATION_ERROR: HTTPStatus.UNPROCESSABLE_ENTITY,
    ErrorCode.NOT_FOUND: HTTPStatus.NOT_FOUND,
    ErrorCode.METHOD_NOT_ALLOWED: HTTPStatus.METHOD_NOT_ALLOWED,
    ErrorCode.UNKNOWN_LAB_PROFILE: HTTPStatus.UNPROCESSABLE_ENTITY,
    ErrorCode.LAB_PROFILE_UNAVAILABLE: HTTPStatus.CONFLICT,
    ErrorCode.TARGET_NAME_CONFLICT: HTTPStatus.CONFLICT,
    ErrorCode.TARGET_DISABLED: HTTPStatus.CONFLICT,
    ErrorCode.INVALID_STATE_TRANSITION: HTTPStatus.CONFLICT,
    ErrorCode.AUDIT_ALREADY_RUNNING: HTTPStatus.CONFLICT,
    ErrorCode.EXECUTOR_UNAVAILABLE: HTTPStatus.SERVICE_UNAVAILABLE,
    ErrorCode.FORBIDDEN_ORIGIN: HTTPStatus.FORBIDDEN,
    ErrorCode.FORBIDDEN_HOST: HTTPStatus.FORBIDDEN,
    ErrorCode.PAYLOAD_TOO_LARGE: HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
    ErrorCode.CONTROLLER_NOT_READY: HTTPStatus.SERVICE_UNAVAILABLE,
    ErrorCode.CONTROLLER_BLOCKED: HTTPStatus.SERVICE_UNAVAILABLE,
    ErrorCode.RESULTS_NOT_AVAILABLE: HTTPStatus.CONFLICT,
    ErrorCode.AUDITS_INCOMPATIBLE: HTTPStatus.CONFLICT,
    ErrorCode.COMPARISON_VERSION_UNSUPPORTED: HTTPStatus.CONFLICT,
    ErrorCode.REPORT_TOO_LARGE: HTTPStatus.UNPROCESSABLE_ENTITY,
    ErrorCode.REPORT_BUSY: HTTPStatus.TOO_MANY_REQUESTS,
    ErrorCode.INTERNAL_ERROR: HTTPStatus.INTERNAL_SERVER_ERROR,
}

ERROR_MESSAGE: dict[ErrorCode, str] = {
    ErrorCode.VALIDATION_ERROR: "Некорректные входные данные.",
    ErrorCode.NOT_FOUND: "Объект не найден.",
    ErrorCode.METHOD_NOT_ALLOWED: "Метод не поддерживается.",
    ErrorCode.UNKNOWN_LAB_PROFILE: "Учебный профиль не зарегистрирован.",
    ErrorCode.LAB_PROFILE_UNAVAILABLE: "Учебный профиль цели недоступен.",
    ErrorCode.TARGET_NAME_CONFLICT: "Цель с таким именем уже существует.",
    ErrorCode.TARGET_DISABLED: "Цель отключена.",
    ErrorCode.INVALID_STATE_TRANSITION: "Недопустимый переход состояния аудита.",
    ErrorCode.AUDIT_ALREADY_RUNNING: "Уже выполняется другой аудит.",
    ErrorCode.EXECUTOR_UNAVAILABLE: "Исполнитель аудита недоступен.",
    ErrorCode.FORBIDDEN_ORIGIN: "Запрос с недоверенного источника отклонён.",
    ErrorCode.FORBIDDEN_HOST: "Недоверенный заголовок Host.",
    ErrorCode.PAYLOAD_TOO_LARGE: "Тело запроса превышает допустимый размер.",
    ErrorCode.CONTROLLER_NOT_READY: "Управляющий процесс не готов.",
    ErrorCode.CONTROLLER_BLOCKED: (
        "Управляющий процесс заблокирован после сбоя финализации; требуется перезапуск backend."
    ),
    ErrorCode.RESULTS_NOT_AVAILABLE: "Результаты доступны только для завершённого аудита.",
    ErrorCode.AUDITS_INCOMPATIBLE: (
        "Аудиты несовместимы для сравнения: нужны два разных завершённых аудита одной цели "
        "с одинаковыми версиями сценария, движка и нормализации."
    ),
    ErrorCode.COMPARISON_VERSION_UNSUPPORTED: (
        "Сравнение создано другой версией алгоритма; текущая версия его не пересчитывает."
    ),
    ErrorCode.REPORT_TOO_LARGE: (
        "Отчёт в выбранном формате превышает допустимый размер; выберите другой формат."
    ),
    ErrorCode.REPORT_BUSY: "Формируется слишком много отчётов одновременно; повторите позже.",
    ErrorCode.INTERNAL_ERROR: "Внутренняя ошибка.",
}

# Коды, допустимые в Audit.error_code (результат выполнения).
AUDIT_RESULT_CODES = frozenset(
    {
        ErrorCode.AUDIT_TIMEOUT,
        ErrorCode.AUDIT_INTERRUPTED,
        ErrorCode.EXECUTOR_ERROR,
        ErrorCode.EXECUTOR_START_FAILED,
        ErrorCode.SCENARIO_FAILED,
        ErrorCode.LAB_TARGET_UNREACHABLE,
        ErrorCode.ANALYSIS_FAILED,
        ErrorCode.LIMIT_EXCEEDED,
    }
)


class AppError(Exception):
    """Прикладная ошибка с безопасным кодом. Текст исключения наружу не передаётся."""

    def __init__(self, code: ErrorCode, reasons: tuple[str, ...] = ()) -> None:
        super().__init__(code.value)
        self.code = code
        self.reasons = reasons  # машиночитаемые причины из закрытого перечня, без значений

    @property
    def status(self) -> HTTPStatus:
        return ERROR_STATUS.get(self.code, HTTPStatus.INTERNAL_SERVER_ERROR)

    @property
    def message(self) -> str:
        return ERROR_MESSAGE.get(self.code, ERROR_MESSAGE[ErrorCode.INTERNAL_ERROR])
