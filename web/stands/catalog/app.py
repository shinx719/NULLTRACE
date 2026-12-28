"""Синтетический стенд «Каталог» (T-024): собственное тестовое приложение с публичными страницами
для чтения и тестовой сессией (T-030).

Сессия намеренно устроена иначе, чем у helpdesk: другие пути, имена полей, cookie и коды (302,
403) — стенд подключается манифестом, без изменений ядра. Учётные данные —
локальный файл секрета вне Git; их значения, cookies и тела запросов не журналируются.

Только стандартная библиотека, вымышленные данные. Журнал — метод, шаблон маршрута и код (без query
и значений), чтобы будущие проверки T-027 могли считать запросы.
"""

from __future__ import annotations

import hmac
import html
import json
import os
import re
import secrets
import sys
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PRODUCTS = {
    1: ("Учебная кружка", "Керамика, 300 мл"),
    2: ("Учебный блокнот", "А5, 96 листов"),
    3: ("Учебная ручка", "Синяя, шариковая"),
    4: ("Учебный рюкзак", "20 л"),
    5: ("Учебная футболка", "Хлопок, размер M"),
}
PRODUCT_RE = re.compile(r"/products/([1-9][0-9]{0,5})")
MAX_BODY = 65536
MAX_FORM = 1024
COOKIE = "shop.sid"


def load_credentials() -> tuple[str, str]:
    path = os.environ.get("STAND_CREDENTIALS_FILE", "/run/secrets/stand_credentials")
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    return str(data["username"]), str(data["password"])


CREDENTIALS = load_credentials()
SESSIONS: set[str] = set()
LOCK = threading.Lock()
LOGIN_ATTEMPTS = [0]
# Только испытания: стенд отклоняет любой вход (web/areas/negative/login-denied.yaml).
DENY_LOGIN = os.environ.get("STAND_LOGIN") == "deny"


def page(title: str, body: str) -> bytes:
    doc = (
        "<!doctype html><html lang='ru'><head><meta charset='utf-8'>"
        f"<title>{html.escape(title)}</title></head><body><h1>{html.escape(title)}</h1>{body}</body></html>"
    )
    return doc.encode("utf-8")


class Handler(BaseHTTPRequestHandler):
    server_version = "stand-catalog"
    sys_version = ""

    def log_message(self, fmt: str, *args: object) -> None:  # журнал задаётся в _send
        return

    def _send(
        self, status: int, template: str, body: bytes = b"", extra: dict[str, str] | None = None
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        # Пустое тело не пишется: клиент вправе закрыть соединение сразу после заголовков, запись в
        # закрытый сокет сорвала бы строку журнала (T-030).
        if self.command != "HEAD" and body:
            self.wfile.write(body[:MAX_BODY])
        # Источник — для точного исключения штатного healthcheck из независимого счёта (GATE-I02).
        src = self.client_address[0]
        print(f"request {self.command} {template} {status} src={src}", file=sys.stderr, flush=True)

    def _session(self) -> str | None:
        for part in (self.headers.get("Cookie") or "").split(";"):
            name, _, value = part.strip().partition("=")
            if name == COOKIE:
                with LOCK:
                    return value if value in SESSIONS else None
        return None

    def _route(self) -> None:
        path = self.path.split("?", 1)[0].split("#", 1)[0]
        if path == "/healthz":
            self._send(200, "/healthz", b"ok")
        elif path == "/":
            self._send(
                200,
                "/",
                page("Каталог", "<a href='/products'>Товары</a> <a href='/about'>О магазине</a>"),
            )
        elif path == "/about":
            self._send(200, "/about", page("О магазине", "<p>Вымышленный учебный магазин.</p>"))
        elif path == "/orders":
            if self._session() is None:
                self._send(403, "/orders", page("Доступ запрещён", ""))
            else:
                self._send(200, "/orders", page("Мои заказы", "<p>Заказ № 7: учебная кружка</p>"))
        elif path == "/products":
            items = "".join(
                f"<li><a href='/products/{pid}'>{html.escape(name)}</a></li>"
                for pid, (name, _) in PRODUCTS.items()
            )
            self._send(200, "/products", page("Товары", f"<ul>{items}</ul>"))
        elif (m := PRODUCT_RE.fullmatch(path)) and int(m.group(1)) in PRODUCTS:
            name, desc = PRODUCTS[int(m.group(1))]
            self._send(200, "/products/{id:int}", page(name, f"<p>{html.escape(desc)}</p>"))
        else:
            self._send(404, "<unmatched>", page("Не найдено", ""))

    def do_GET(self) -> None:
        self._route()

    def do_HEAD(self) -> None:
        self._route()

    def do_POST(self) -> None:
        path = self.path.split("?", 1)[0].split("#", 1)[0]
        if path == "/session/open":
            self._open()
        elif path == "/session/close":
            token = self._session()
            if token is not None:
                with LOCK:
                    SESSIONS.discard(token)
            expired = f"{COOKIE}=; Path=/; Max-Age=0; HttpOnly"
            self._send(302, "/session/close", b"", {"Location": "/", "Set-Cookie": expired})
        else:
            self._not_allowed()

    def _open(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_FORM:
            self._send(413, "/session/open", page("Слишком большой запрос", ""))
            return
        form = urllib.parse.parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        user = (form.get("customer") or [""])[0].encode()
        phrase = (form.get("pass_phrase") or [""])[0].encode()
        with LOCK:
            LOGIN_ATTEMPTS[0] += 1
            attempts = LOGIN_ATTEMPTS[0]
        ok = hmac.compare_digest(user, CREDENTIALS[0].encode()) & hmac.compare_digest(
            phrase, CREDENTIALS[1].encode()
        )
        ok = ok and not DENY_LOGIN
        print(f"login-attempt {attempts} {'ok' if ok else 'denied'}", file=sys.stderr, flush=True)
        if not ok:
            self._send(403, "/session/open", page("Неверные учётные данные", ""))
            return
        token = secrets.token_urlsafe(24)
        with LOCK:
            SESSIONS.add(token)
        cookie = f"{COOKIE}={token}; Path=/; HttpOnly"
        self._send(302, "/session/open", b"", {"Location": "/orders", "Set-Cookie": cookie})

    def _not_allowed(self) -> None:
        self._send(405, "<method>", page("Метод не поддерживается", ""), {"Allow": "GET, HEAD"})

    do_PUT = do_PATCH = do_DELETE = _not_allowed  # noqa: N815 - имена методов http.server


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()  # noqa: S104 - внутри изолированной сети области


if __name__ == "__main__":
    main()
