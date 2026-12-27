"""Синтетический стенд «Служба поддержки» (T-024): собственное тестовое приложение с тестовой
сессией.

Только стандартная библиотека, вымышленные данные. Учётные данные тестовой сессии — локальный файл
секрета (`STAND_CREDENTIALS_FILE`, вне Git; web/scripts/generate-stand-secrets.sh). Значения учётных
данных, cookies и тела запросов не журналируются: журнал — метод, шаблон маршрута и код; попытки
входа считаются.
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

TICKETS = {
    "0b6f3c1e-7d2a-4e1b-9a55-3c2d1e0f4a01": ("Не работает учебный принтер", "Открыта"),
    "5a9e2d7c-1b3f-4c6d-8e0a-7f6b5c4d3e02": ("Сброс учебного пароля", "Закрыта"),
    "9c1d4e7f-2a5b-4d8e-b3c6-1f0e9d8c7b03": ("Доступ к учебной папке", "В работе"),
}
TICKET_RE = re.compile(r"/tickets/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})")
MAX_FORM = 1024
COOKIE = "hd_session"


def load_credentials() -> tuple[str, str]:
    with open(
        os.environ.get("STAND_CREDENTIALS_FILE", "/run/secrets/stand_credentials"), encoding="utf-8"
    ) as fh:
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
    server_version = "stand-helpdesk"
    sys_version = ""

    def log_message(self, fmt: str, *args: object) -> None:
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
            self.wfile.write(body)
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

    def _path(self) -> str:
        return self.path.split("?", 1)[0].split("#", 1)[0]

    def _read(self) -> None:
        path = self._path()
        authed = self._session() is not None
        if path == "/healthz":
            self._send(200, "/healthz", b"ok")
        elif path == "/":
            self._send(200, "/", page("Служба поддержки", "<a href='/login'>Вход</a>"))
        elif path == "/login":
            form = (
                "<form method='post' action='/login'><input name='username'>"
                "<input name='password' type='password'><button>Войти</button></form>"
            )
            self._send(200, "/login", page("Вход", form))
        elif not authed and (path in ("/account", "/tickets") or TICKET_RE.fullmatch(path)):
            self._send(401, "<denied>", page("Требуется вход", ""))
        elif path == "/account":
            self._send(200, "/account", page("Учётная запись", "<p>Тестовый пользователь</p>"))
        elif path == "/tickets":
            items = "".join(
                f"<li><a href='/tickets/{tid}'>{html.escape(t)}</a></li>"
                for tid, (t, _) in TICKETS.items()
            )
            self._send(200, "/tickets", page("Заявки", f"<ul>{items}</ul>"))
        elif (m := TICKET_RE.fullmatch(path)) and m.group(1) in TICKETS:
            title, status = TICKETS[m.group(1)]
            self._send(200, "/tickets/{id:uuid}", page(title, f"<p>{html.escape(status)}</p>"))
        else:
            self._send(404, "<unmatched>", page("Не найдено", ""))

    def do_GET(self) -> None:
        self._read()

    def do_HEAD(self) -> None:
        self._read()

    def do_POST(self) -> None:
        path = self._path()
        if path == "/login":
            length = int(self.headers.get("Content-Length") or 0)
            if length > MAX_FORM:
                self._send(413, "/login", page("Слишком большой запрос", ""))
                return
            form = urllib.parse.parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
            user = (form.get("username") or [""])[0]
            password = (form.get("password") or [""])[0]
            with LOCK:
                LOGIN_ATTEMPTS[0] += 1
                attempts = LOGIN_ATTEMPTS[0]
            ok = hmac.compare_digest(user, CREDENTIALS[0]) & hmac.compare_digest(
                password, CREDENTIALS[1]
            )
            ok = ok and not DENY_LOGIN
            print(
                f"login-attempt {attempts} {'ok' if ok else 'denied'}", file=sys.stderr, flush=True
            )
            if not ok:
                self._send(401, "/login", page("Неверные учётные данные", ""))
                return
            token = secrets.token_urlsafe(24)
            with LOCK:
                SESSIONS.add(token)
            cookie = f"{COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict"
            self._send(303, "/login", b"", {"Location": "/tickets", "Set-Cookie": cookie})
        elif path == "/logout":
            token = self._session()
            if token is not None:
                with LOCK:
                    SESSIONS.discard(token)
            expired = f"{COOKIE}=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict"
            self._send(303, "/logout", b"", {"Location": "/", "Set-Cookie": expired})
        else:
            self._send(405, "<method>", page("Метод не поддерживается", ""), {"Allow": "GET, HEAD"})

    def _not_allowed(self) -> None:
        self._send(
            405, "<method>", page("Метод не поддерживается", ""), {"Allow": "GET, HEAD, POST"}
        )

    do_PUT = do_PATCH = do_DELETE = _not_allowed  # noqa: N815 - имена методов http.server


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()  # noqa: S104 - внутри изолированной сети области


if __name__ == "__main__":
    main()
