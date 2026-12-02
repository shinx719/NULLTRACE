"""Единый безопасный формат ошибок: `{"error": {"code", "message", "details"?}}`.

Наружу не уходят тексты исключений, traceback, входные значения и детали SQLite.
В деталях ошибок валидации — только путь поля и тип ошибки, без введённых значений.
"""

from __future__ import annotations

import logging
from http import HTTPStatus

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from nulltrace.core.errors import ERROR_MESSAGE, ERROR_STATUS, AppError, ErrorCode

log = logging.getLogger("nulltrace.api")


def error_response(code: ErrorCode, details: list[dict[str, object]] | None = None) -> JSONResponse:
    body: dict[str, object] = {"code": code.value, "message": ERROR_MESSAGE[code]}
    if details is not None:
        body["details"] = details
    status = ERROR_STATUS.get(code, HTTPStatus.INTERNAL_SERVER_ERROR)
    return JSONResponse(status_code=int(status), content={"error": body})


def install_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(AppError)
    async def _app_error(_request: Request, exc: AppError) -> JSONResponse:
        return error_response(exc.code)

    @app.exception_handler(RequestValidationError)
    async def _validation(_request: Request, exc: RequestValidationError) -> JSONResponse:
        details: list[dict[str, object]] = [
            {
                "loc": [str(p) if not isinstance(p, int) else p for p in err.get("loc", ())],
                "type": str(err.get("type", "value_error")),
            }
            for err in exc.errors()
        ]
        return error_response(ErrorCode.VALIDATION_ERROR, details)

    @app.exception_handler(StarletteHTTPException)
    async def _http(_request: Request, exc: StarletteHTTPException) -> JSONResponse:
        if exc.status_code == HTTPStatus.NOT_FOUND:
            return error_response(ErrorCode.NOT_FOUND)
        if exc.status_code == HTTPStatus.METHOD_NOT_ALLOWED:
            return error_response(ErrorCode.METHOD_NOT_ALLOWED)
        if exc.status_code == HTTPStatus.UNPROCESSABLE_ENTITY:
            return error_response(ErrorCode.VALIDATION_ERROR)
        return error_response(ErrorCode.INTERNAL_ERROR)

    @app.exception_handler(Exception)
    async def _unexpected(_request: Request, exc: Exception) -> JSONResponse:
        log.error("unhandled error: %s", type(exc).__name__)
        return error_response(ErrorCode.INTERNAL_ERROR)
