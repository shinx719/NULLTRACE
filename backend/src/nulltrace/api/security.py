"""ASGI-защита API (ревью PR #5, A5/A6). Один слой middleware для всех HTTP-запросов:

1. **Host** проверяется для всех методов, включая GET и OPTIONS (защита от DNS rebinding).
   Допустимы только хосты из `NULLTRACE_ALLOWED_HOSTS` (без порта). Иначе 403 `FORBIDDEN_HOST`.
2. **Origin** для изменяющих методов (всё, кроме GET/HEAD/OPTIONS): точное совпадение со списком
   `NULLTRACE_TRUSTED_ORIGINS`, `Origin: null` отклоняется. Без `Origin` отклоняется
   `Sec-Fetch-Site: cross-site/same-site`. Иначе 403 `FORBIDDEN_ORIGIN`. CORS не включается.
3. **Размер тела** ≤ `MAX_BODY_BYTES` (64 КиБ). Проверяется по `Content-Length` и по фактически
   полученным байтам (в том числе chunked, без `Content-Length`). Иначе 413 `PAYLOAD_TOO_LARGE`.
4. **Неожиданные исключения** перехватываются здесь и не доходят до Starlette/Uvicorn: ответ 500
   `INTERNAL_ERROR`, в журнал — только имя типа исключения, без текста и traceback.
5. **Журнал доступа** (`nulltrace.access`): метод, путь **без query**, код ответа, длительность.
   Журнал доступа Uvicorn отключён (`--no-access-log`), потому что он пишет query.
"""

from __future__ import annotations

import json
import logging
import time
from collections.abc import Awaitable, Callable, MutableMapping
from typing import Any

from nulltrace.core.errors import ERROR_MESSAGE, ERROR_STATUS, ErrorCode

log = logging.getLogger("nulltrace.api")
access_log = logging.getLogger("nulltrace.access")

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
MAX_BODY_BYTES = 64 * 1024

Scope = MutableMapping[str, Any]
Message = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]


class _BodyTooLargeError(Exception):
    pass


def host_without_port(host_header: str) -> str:
    host = host_header.strip().lower()
    if host.startswith("["):  # IPv6 literal
        end = host.find("]")
        return host[: end + 1] if end != -1 else host
    return host.rsplit(":", 1)[0] if ":" in host else host


class ApiGuardMiddleware:
    def __init__(
        self,
        app: ASGIApp,
        trusted_origins: tuple[str, ...],
        allowed_hosts: tuple[str, ...],
        max_body_bytes: int = MAX_BODY_BYTES,
    ) -> None:
        self.app = app
        self._origins = frozenset(o.rstrip("/").lower() for o in trusted_origins)
        self._hosts = frozenset(h.lower() for h in allowed_hosts)
        self._max_body = max_body_bytes

    def check(self, method: str, headers: dict[str, str]) -> ErrorCode | None:
        if host_without_port(headers.get("host", "")) not in self._hosts:
            return ErrorCode.FORBIDDEN_HOST
        if method.upper() in SAFE_METHODS:
            return None
        origin = headers.get("origin")
        if origin is not None:
            if origin.rstrip("/").lower() not in self._origins:
                return ErrorCode.FORBIDDEN_ORIGIN
            return None
        if headers.get("sec-fetch-site", "").lower() in {"cross-site", "same-site"}:
            return ErrorCode.FORBIDDEN_ORIGIN
        return None

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        started = time.monotonic()
        method: str = scope.get("method", "")
        path: str = scope.get("path", "")  # без query_string
        state: dict[str, Any] = {"started": False, "status": 0, "too_large": False}

        async def send_raw(message: Message) -> None:
            if message["type"] == "http.response.start":
                state["started"] = True
                state["status"] = int(message["status"])
            await send(message)

        async def send_tracked(message: Message) -> None:
            # Тело превысило лимит: приложение (FastAPI) могло перехватить исключение из receive
            # и сформировать свой ответ — заменяем его на 413.
            if state["too_large"]:
                if message["type"] == "http.response.start" and not state["started"]:
                    await _send_error(send_raw, ErrorCode.PAYLOAD_TOO_LARGE)
                return
            await send_raw(message)

        try:
            headers = {
                k.decode("latin-1").lower(): v.decode("latin-1")
                for k, v in scope.get("headers", [])
            }
            code = self.check(method, headers)
            if code is None:
                code = self._check_content_length(headers.get("content-length"))
            if code is not None:
                await _send_error(send_raw, code)
                return

            received = 0

            async def limited_receive() -> Message:
                nonlocal received
                message = await receive()
                if message["type"] == "http.request":
                    received += len(message.get("body", b""))
                    if received > self._max_body:
                        state["too_large"] = True
                        raise _BodyTooLargeError
                return message

            await self.app(scope, limited_receive, send_tracked)
        except _BodyTooLargeError:
            if not state["started"]:
                await _send_error(send_raw, ErrorCode.PAYLOAD_TOO_LARGE)
        except Exception as exc:
            log.error("unhandled error in %s %s: %s", method, path, type(exc).__name__)
            if not state["started"]:
                await _send_error(send_raw, ErrorCode.INTERNAL_ERROR)
        finally:
            access_log.info(
                "%s %s %s %.1fms",
                method,
                path,
                state["status"] or "-",
                (time.monotonic() - started) * 1000,
            )

    def _check_content_length(self, value: str | None) -> ErrorCode | None:
        if value is None:
            return None
        if not value.strip().isdigit():
            return ErrorCode.VALIDATION_ERROR
        if int(value) > self._max_body:
            return ErrorCode.PAYLOAD_TOO_LARGE
        return None


async def _send_error(send: Send, code: ErrorCode) -> None:
    status = int(ERROR_STATUS.get(code, 500))
    body = json.dumps(
        {"error": {"code": code.value, "message": ERROR_MESSAGE[code]}}, ensure_ascii=False
    ).encode()
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode()),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body})
