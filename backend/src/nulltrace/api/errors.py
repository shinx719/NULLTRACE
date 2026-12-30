"""Единый безопасный формат ошибок: `{"error": {"code", "message", "details"?}}`.

Наружу не уходят тексты исключений, traceback, введённые значения, имена неизвестных полей
и детали SQLite. В деталях ошибок валидации — только путь из **известных** элементов
(имена параметров и полей API, индексы) и тип ошибки; всё остальное заменяется на `"*"`.

Неожиданные исключения перехватывает `ApiGuardMiddleware` (security.py) — до Starlette/Uvicorn.
"""

from __future__ import annotations

from http import HTTPStatus

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from nulltrace.core.errors import ERROR_MESSAGE, ERROR_STATUS, AppError, ErrorCode

# Известные элементы пути ошибки: источники параметров и имена полей схем API.
KNOWN_LOC = frozenset(
    {
        "body",
        "query",
        "path",
        "header",
        "name",
        "lab_profile_id",
        "enabled",
        "target_id",
        "mode",
        "limit",
        "offset",
        "audit_id",
        "baseline_audit_id",
        "candidate_audit_id",
        "comparison_id",
        "group",
        "severity",
        "confidence",
        "changed",
        "format",
        "download",
        "site_id",
        "revision_id",
        "permit_id",
    }
)


def error_response(code: ErrorCode, details: list[dict[str, object]] | None = None) -> JSONResponse:
    body: dict[str, object] = {"code": code.value, "message": ERROR_MESSAGE[code]}
    if details is not None:
        body["details"] = details
    status = ERROR_STATUS.get(code, HTTPStatus.INTERNAL_SERVER_ERROR)
    return JSONResponse(status_code=int(status), content={"error": body})


def safe_loc(loc: object) -> list[str | int]:
    parts = loc if isinstance(loc, (list, tuple)) else ()
    out: list[str | int] = []
    for part in parts:
        is_index = isinstance(part, int) and not isinstance(part, bool)
        if is_index or (isinstance(part, str) and part in KNOWN_LOC):
            out.append(part)
        else:
            out.append("*")
    return out


def install_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(AppError)
    async def _app_error(_request: Request, exc: AppError) -> JSONResponse:
        if exc.reasons:
            return error_response(exc.code, [{"loc": [], "type": r} for r in exc.reasons])
        return error_response(exc.code)

    @app.exception_handler(RequestValidationError)
    async def _validation(_request: Request, exc: RequestValidationError) -> JSONResponse:
        details: list[dict[str, object]] = [
            {"loc": safe_loc(err.get("loc", ())), "type": str(err.get("type", "value_error"))}
            for err in exc.errors()
        ]
        return error_response(ErrorCode.VALIDATION_ERROR, details)

    @app.exception_handler(StarletteHTTPException)
    async def _http(_request: Request, exc: StarletteHTTPException) -> JSONResponse:
        if exc.status_code == HTTPStatus.NOT_FOUND:
            return error_response(ErrorCode.NOT_FOUND)
        if exc.status_code == HTTPStatus.METHOD_NOT_ALLOWED:
            return error_response(ErrorCode.METHOD_NOT_ALLOWED)
        if exc.status_code in (HTTPStatus.UNPROCESSABLE_ENTITY, HTTPStatus.BAD_REQUEST):
            return error_response(ErrorCode.VALIDATION_ERROR)
        return error_response(ErrorCode.INTERNAL_ERROR)
