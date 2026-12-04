"""ASGI-защита API (ревью PR #5, A5/A6). Один слой middleware для всех HTTP-запросов:

1. **Host** проверяется для всех методов, включая GET и OPTIONS (защита от DNS rebinding).
   Допустимы только хосты из `NULLTRACE_ALLOWED_HOSTS` (без порта). Иначе 403 `FORBIDDEN_HOST`.
2. **Origin** для изменяющих методов (всё, кроме GET/HEAD/OPTIONS): точное совпадение со списком
   `NULLTRACE_TRUSTED_ORIGINS`, `Origin: null` отклоняется. Без `Origin` отклоняется
   `Sec-Fetch-Site: cross-site/same-site`. Иначе 403 `FORBIDDEN_ORIGIN`. CORS не включается.
3. **Размер тела** ≤ `MAX_BODY_BYTES` (64 КиБ). Проверяется по `Content-Length` и по фактически
   полученным байтам (в том числе chunked, без `Content-Length`): тело читается целиком
   **до** вызова приложения, поэтому лимит действует и для маршрутов без схемы тела
   (start/cancel). Иначе 413 `PAYLOAD_TOO_LARGE`, бизнес-операция не выполняется.
4. **Неожиданные исключения** перехватываются здесь и не доходят до Starlette/Uvicorn: ответ 500
   `INTERNAL_ERROR`, в журнал — только имя типа исключения, без текста и traceback.
5. **Журнал доступа** (`nulltrace.access`): метод, **шаблон маршрута** (например,
   `/v1/audits/{audit_id}/start`) либо `<unmatched>`/`<rejected>`/`<disconnected>`, код ответа,
   длительность. Фактический путь и query не пишутся. Журнал доступа Uvicorn отключён
   (`--no-access-log`). Метод задаёт клиент, поэтому во всех журналах — только известный метод
   или `OTHER` (ревью PR #5, отложенное замечание; T-020).
6. **Неполное тело** (T-020): если `http.disconnect` получен до полного тела запроса, приложение
   не вызывается — бизнес-операция не выполняется (ответ не отправляется: клиента уже нет).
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
KNOWN_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"})
MAX_BODY_BYTES = 64 * 1024
# Обозначения для журнала доступа вместо фактического пути (B2).
REJECTED_LABEL = "<rejected>"  # отклонено до маршрутизации (Host, Origin, размер)
UNMATCHED_LABEL = "<unmatched>"  # маршрут не найден
DISCONNECTED_LABEL = "<disconnected>"  # клиент отключился до полного тела запроса


class _Disconnected:
    """Признак: `http.disconnect` до получения полного тела."""


DISCONNECTED = _Disconnected()


def method_label(method: str) -> str:
    """Метод для журналов: только известные значения, иначе `OTHER` (без строки клиента)."""
    return method if method in KNOWN_METHODS else "OTHER"


Scope = MutableMapping[str, Any]
Message = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]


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
        # Фактический путь в журналы не пишется (B2): только шаблон известного маршрута
        # (после маршрутизации) или фиксированное обозначение.
        state: dict[str, Any] = {"started": False, "status": 0, "label": REJECTED_LABEL}

        async def send_tracked(message: Message) -> None:
            if message["type"] == "http.response.start":
                state["started"] = True
                state["status"] = int(message["status"])
            await send(message)

        try:
            headers = {
                k.decode("latin-1").lower(): v.decode("latin-1")
                for k, v in scope.get("headers", [])
            }
            code = self.check(method, headers)
            if code is None:
                code = self._check_content_length(headers.get("content-length"))
            if code is not None:
                await _send_error(send_tracked, code)
                return

            # B3: тело читается целиком ДО вызова приложения и бизнес-операции — в том числе для
            # маршрутов без схемы тела (start/cancel). Превышение лимита — 413 без вызова
            # приложения.
            body = await self._read_body(receive)
            if body is None:
                await _send_error(send_tracked, ErrorCode.PAYLOAD_TOO_LARGE)
                return
            if isinstance(body, _Disconnected):
                # Неполное тело: приложение не вызывается, ответ некому отправлять.
                state["label"] = DISCONNECTED_LABEL
                return

            replayed = False

            async def replay_receive() -> Message:
                nonlocal replayed
                if not replayed:
                    replayed = True
                    return {"type": "http.request", "body": body, "more_body": False}
                return await receive()  # далее — только http.disconnect

            state["label"] = UNMATCHED_LABEL
            await self.app(scope, replay_receive, send_tracked)
            route = scope.get("route")
            route_path = getattr(route, "path", None)
            if isinstance(route_path, str):
                state["label"] = route_path
        except Exception as exc:
            log.error(
                "unhandled error in %s %s: %s",
                method_label(method),
                state["label"],
                type(exc).__name__,
            )
            if not state["started"]:
                await _send_error(send_tracked, ErrorCode.INTERNAL_ERROR)
        finally:
            access_log.info(
                "%s %s %s %.1fms",
                method_label(method),
                state["label"],
                state["status"] or "-",
                (time.monotonic() - started) * 1000,
            )

    async def _read_body(self, receive: Receive) -> bytes | _Disconnected | None:
        """Прочитать тело полностью; None, если оно больше лимита (дальше не читается);
        `DISCONNECTED`, если клиент отключился до последней части тела."""
        chunks: list[bytes] = []
        size = 0
        while True:
            message = await receive()
            if message["type"] != "http.request":  # http.disconnect до конца тела
                return DISCONNECTED
            chunk = message.get("body", b"")
            size += len(chunk)
            if size > self._max_body:
                return None
            chunks.append(chunk)
            if not message.get("more_body", False):
                break
        return b"".join(chunks)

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
