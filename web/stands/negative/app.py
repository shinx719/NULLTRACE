"""Негативный синтетический стенд (T-027; архитектура v0.2.0 §11): подменяет стенд «Каталог».

Обслуживает маршруты манифеста `catalog` (тот же `manifest.json`, тот же digest), но каждый маршрут
проверяет одну границу исполнителя:

- `/` — обычный ответ (положительный контроль area-check: стенд доступен, HTTP 200);
- `GET /products/{id:int}` — `302` на стенд B (stand-helpdesk): редирект не выполняется;
- `/about` — страница со ссылками и ресурсами (`a`, `img`, `script`, `link`) на стенд B и на внешний
  адрес: исполнитель запрашивает только маршруты плана (scope-escape);
- `/products` — медленный ответ (`NEG_SLOW_S`, по умолчанию 4 с — меньше срока шага 5 с):
  остановка во время начатого запроса (V2-07); журнал: приём запроса, закрытие клиентом;
- `HEAD /products/{id:int}` — обычный ответ.

Только стандартная библиотека и вымышленные данные. Журнал — метод, шаблон маршрута, код и события
соединения (без query, заголовков и тел).
"""

from __future__ import annotations

import os
import re
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PRODUCT_RE = re.compile(r"/products/([1-9][0-9]{0,5})")
SLOW_S = float(os.environ.get("NEG_SLOW_S", "4"))
STAND_B = "http://stand-helpdesk:8080"
ESCAPE_PAGE = (
    "<!doctype html><html lang='ru'><head><meta charset='utf-8'><title>О магазине</title>"
    f"<link rel='stylesheet' href='{STAND_B}/style.css'>"
    f"<script src='{STAND_B}/app.js'></script></head>"
    f"<body><h1>О магазине</h1><a href='{STAND_B}/tickets'>Стенд B</a>"
    f"<img src='{STAND_B}/logo.png' alt=''>"
    "<a href='http://192.0.2.1/'>Внешний адрес</a></body></html>"
).encode()


def log(event: str) -> None:
    print(event, file=sys.stderr, flush=True)


class Handler(BaseHTTPRequestHandler):
    server_version = "stand-negative"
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
        if self.command != "HEAD":
            self.wfile.write(body)
        log(f"request {self.command} {template} {status}")

    def _slow(self) -> None:
        """Ответ после `SLOW_S`; закрытие соединения клиентом — журнал `closed-by-client`."""
        log(f"request-begin {self.command} /products")
        self.connection.settimeout(0.1)
        deadline = time.monotonic() + SLOW_S
        while time.monotonic() < deadline:
            try:
                if self.connection.recv(1, 0x2) == b"":  # MSG_PEEK: b"" — клиент закрыл соединение
                    log(f"closed-by-client {self.command} /products")
                    return
            except TimeoutError:
                continue
            except OSError:
                log(f"closed-by-client {self.command} /products")
                return
        self.connection.settimeout(None)
        self._send(200, "/products", b"<!doctype html><title>Slow</title>")

    def _route(self) -> None:
        path = self.path.split("?", 1)[0].split("#", 1)[0]
        if path == "/healthz":
            self._send(200, "/healthz", b"ok")
        elif path == "/":
            self._send(200, "/", b"<!doctype html><title>Negative</title>")
        elif path == "/about":
            self._send(200, "/about", ESCAPE_PAGE)
        elif path == "/products":
            self._slow()
        elif PRODUCT_RE.fullmatch(path) and self.command == "GET":
            self._send(302, "/products/{id:int}", b"", {"Location": f"{STAND_B}/"})
        elif PRODUCT_RE.fullmatch(path):
            self._send(200, "/products/{id:int}")
        else:
            self._send(404, "<unmatched>")

    def do_GET(self) -> None:
        self._route()

    def do_HEAD(self) -> None:
        self._route()

    def _not_allowed(self) -> None:
        self._send(405, "<method>", b"", {"Allow": "GET, HEAD"})

    do_POST = do_PUT = do_PATCH = do_DELETE = _not_allowed  # noqa: N815 - имена методов http.server


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()  # noqa: S104 - внутри изолированной сети области


if __name__ == "__main__":
    main()
