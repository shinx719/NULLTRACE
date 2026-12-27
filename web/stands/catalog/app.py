"""Синтетический стенд «Каталог» (T-024): собственное тестовое приложение с публичными страницами
для чтения.

Только стандартная библиотека, вымышленные данные. Журнал — метод, шаблон маршрута и код (без query
и значений), чтобы будущие проверки T-027 могли считать запросы.
"""

from __future__ import annotations

import html
import re
import sys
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
        if self.command != "HEAD":
            self.wfile.write(body[:MAX_BODY])
        # Источник — для точного исключения штатного healthcheck из независимого счёта (GATE-I02).
        src = self.client_address[0]
        print(f"request {self.command} {template} {status} src={src}", file=sys.stderr, flush=True)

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

    def _not_allowed(self) -> None:
        self._send(405, "<method>", page("Метод не поддерживается", ""), {"Allow": "GET, HEAD"})

    do_POST = do_PUT = do_PATCH = do_DELETE = _not_allowed  # noqa: N815 - имена методов http.server


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()  # noqa: S104 - внутри изолированной сети области


if __name__ == "__main__":
    main()
