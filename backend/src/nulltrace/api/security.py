"""Защита изменяющих запросов от запросов со сторонних сайтов (CSRF) и подмены Host.

Для методов, кроме GET/HEAD/OPTIONS:
- `Host` (без порта) должен быть в списке разрешённых (`NULLTRACE_ALLOWED_HOSTS`);
- если есть `Origin`, он должен точно совпадать с доверенным (`NULLTRACE_TRUSTED_ORIGINS`);
  `Origin: null` отклоняется;
- если `Origin` нет, но браузер прислал `Sec-Fetch-Site: cross-site` или `same-site`,
  запрос отклоняется.
  Запросы без этих заголовков (curl, внутренние клиенты) допускаются: API слушает только 127.0.0.1.

CORS не включается (никаких wildcard). GET-маршруты состояние не меняют.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable

from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.types import ASGIApp

from nulltrace.api.errors import error_response
from nulltrace.core.errors import ErrorCode

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


def host_without_port(host_header: str) -> str:
    host = host_header.strip().lower()
    if host.startswith("["):  # IPv6 literal
        end = host.find("]")
        return host[: end + 1] if end != -1 else host
    return host.rsplit(":", 1)[0] if ":" in host else host


class OriginProtectionMiddleware(BaseHTTPMiddleware):
    def __init__(
        self, app: ASGIApp, trusted_origins: tuple[str, ...], allowed_hosts: tuple[str, ...]
    ) -> None:
        super().__init__(app)
        self._origins = frozenset(o.rstrip("/").lower() for o in trusted_origins)
        self._hosts = frozenset(h.lower() for h in allowed_hosts)

    def is_allowed(self, request: Request) -> bool:
        if request.method.upper() in SAFE_METHODS:
            return True
        if host_without_port(request.headers.get("host", "")) not in self._hosts:
            return False
        origin = request.headers.get("origin")
        if origin is not None:
            return origin.rstrip("/").lower() in self._origins
        fetch_site = request.headers.get("sec-fetch-site", "").lower()
        return fetch_site not in {"cross-site", "same-site"}

    async def dispatch(
        self, request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        if not self.is_allowed(request):
            return error_response(ErrorCode.FORBIDDEN_ORIGIN)
        return await call_next(request)
