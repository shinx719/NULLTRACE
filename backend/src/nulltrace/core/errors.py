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
    INTERNAL_ERROR = "INTERNAL_ERROR"
    # Коды завершения аудита (Audit.error_code)
    AUDIT_TIMEOUT = "AUDIT_TIMEOUT"
    AUDIT_INTERRUPTED = "AUDIT_INTERRUPTED"
    EXECUTOR_ERROR = "EXECUTOR_ERROR"
    EXECUTOR_START_FAILED = "EXECUTOR_START_FAILED"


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
    ErrorCode.INTERNAL_ERROR: "Внутренняя ошибка.",
}

# Коды, допустимые в Audit.error_code (результат выполнения).
AUDIT_RESULT_CODES = frozenset(
    {
        ErrorCode.AUDIT_TIMEOUT,
        ErrorCode.AUDIT_INTERRUPTED,
        ErrorCode.EXECUTOR_ERROR,
        ErrorCode.EXECUTOR_START_FAILED,
    }
)


class AppError(Exception):
    """Прикладная ошибка с безопасным кодом. Текст исключения наружу не передаётся."""

    def __init__(self, code: ErrorCode) -> None:
        super().__init__(code.value)
        self.code = code

    @property
    def status(self) -> HTTPStatus:
        return ERROR_STATUS.get(self.code, HTTPStatus.INTERNAL_SERVER_ERROR)

    @property
    def message(self) -> str:
        return ERROR_MESSAGE.get(self.code, ERROR_MESSAGE[ErrorCode.INTERNAL_ERROR])
