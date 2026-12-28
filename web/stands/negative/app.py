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

T-028 шаг 6 §15: поведение `GET /products` — `NEG_PRODUCTS` (маршрутов манифеста не добавляет):

- `slow` (по умолчанию) — заголовки после `NEG_SLOW_S`;
- `drip:<с>` — заголовки сразу, тело по байту каждые `NEG_DRIP_EVERY_S` (3 с < T_z = 4 с)
  в течение `<с>`;
- `hang:<с>` — ответа нет `<с>` секунд, затем закрытие (ZAP закрывает по T_z — `closed-by-client`);
- `reset` — запрос прочитан, соединение сброшено (RST) без ответа;
- `close` — запрос прочитан, соединение закрыто (FIN) без ответа;
- `fin-mid` — `Content-Length` 1000, 100 байт тела, закрытие (FIN): неполный ответ;
- `bad-gateway` — настоящий 502 с подделанным `X-NT-Gate` (заголовки gate не доказательство, У3);
- `size:<байт>` — тело заданного размера (ASCII), потоком.

`NEG_MARKER` (вымышленный, только для проверки очистки T-028 §8) — в теле и заголовке
`X-Neg-Marker` ответов `/` и `/products`; значение маркера в журнал не пишется.

Только стандартная библиотека и вымышленные данные. Журнал — метод, шаблон маршрута, код и события
соединения (без query, заголовков и тел).
"""

from __future__ import annotations

import os
import re
import socket
import struct
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PRODUCT_RE = re.compile(r"/products/([1-9][0-9]{0,5})")
SLOW_S = float(os.environ.get("NEG_SLOW_S", "4"))
PRODUCTS = os.environ.get("NEG_PRODUCTS", "slow")
DRIP_EVERY_S = float(os.environ.get("NEG_DRIP_EVERY_S", "3"))
MARKER = os.environ.get("NEG_MARKER", "").encode()
CHUNK = 65536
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
        if MARKER and template in ("/", "/products"):
            self.send_header("X-Neg-Marker", MARKER.decode())
        self.end_headers()
        # Пустое тело не пишется: ответ полон после заголовков, клиент (web-zap) вправе сразу
        # закрыть соединение, и `write(b"")` дал бы ConnectionResetError без строки журнала
        # (проверка 4a, CI 48570080365).
        if self.command != "HEAD" and body:
            self.wfile.write(body)
        self._done(template, status)

    def _done(self, template: str, status: int) -> None:
        """Событие `request` с источником — для точного исключения штатного healthcheck из
        независимого счёта (GATE-I02)."""
        log(f"request {self.command} {template} {status} src={self.client_address[0]}")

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

    def _peer_closed(self) -> bool:
        """Клиент (web-zap) закрыл соединение: MSG_PEEK вернул b"" или ошибку."""
        try:
            return self.connection.recv(1, socket.MSG_PEEK | socket.MSG_DONTWAIT) == b""
        except BlockingIOError:
            return False
        except OSError:
            return True

    def _products(self) -> None:
        mode, _, arg = PRODUCTS.partition(":")
        if mode == "slow":
            self._slow()
        elif mode == "drip":
            self._drip(float(arg))
        elif mode == "hang":
            self._hang(float(arg))
        elif mode == "reset":
            log("request-begin GET /products")
            self.connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            self.close_connection = True
            self.connection.close()
            log("reset GET /products")
        elif mode == "close":
            log("request-begin GET /products")
            self.close_connection = True
            self.connection.shutdown(socket.SHUT_RDWR)
            self.connection.close()
            log("closed GET /products")
        elif mode == "fin-mid":
            log("request-begin GET /products")
            self._head(1000)
            self.wfile.write(b"x" * 100)
            self.wfile.flush()
            self.close_connection = True
            self.connection.shutdown(socket.SHUT_RDWR)
            log("closed GET /products")
        elif mode == "bad-gateway":
            self._send(502, "/products", b"bad gateway", {"X-NT-Gate": "upstream-reset"})
        elif mode == "size":
            self._size(int(arg))
        else:
            self._send(500, "/products")

    def _head(self, length: int) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(length))
        self.send_header("Cache-Control", "no-store")
        if MARKER:
            self.send_header("X-Neg-Marker", MARKER.decode())
        self.end_headers()
        self.wfile.flush()

    def _drip(self, seconds: float) -> None:
        """Медленное тело: байт каждые `DRIP_EVERY_S`; конец — `request`, обрыв — `aborted`."""
        count = max(1, int(seconds / DRIP_EVERY_S))
        log("request-begin GET /products")
        self._head(count)
        try:
            for _ in range(count):
                time.sleep(DRIP_EVERY_S)
                self.wfile.write(b"x")
                self.wfile.flush()
        except OSError:
            log("aborted GET /products")
            return
        self._done("/products", 200)

    def _hang(self, seconds: float) -> None:
        """Ответа нет; закрытие клиентом (web-zap по T_z) — `closed-by-client`."""
        log("request-begin GET /products")
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if self._peer_closed():
                log("closed-by-client GET /products")
                self.close_connection = True
                return
            time.sleep(0.1)
        log("hang-end GET /products")
        self.close_connection = True

    def _size(self, size: int) -> None:
        """Тело `size` байт потоком; маркер — в первом блоке."""
        log("request-begin GET /products")
        self._head(size)
        block = (MARKER + b" " + b"a" * CHUNK)[:CHUNK]
        sent = 0
        try:
            while sent < size:
                part = block[: min(CHUNK, size - sent)]
                self.wfile.write(part)
                sent += len(part)
                block = b"a" * CHUNK
            self.wfile.flush()
        except OSError:
            log("aborted GET /products")
            return
        self._done("/products", 200)

    def _route(self) -> None:
        path = self.path.split("?", 1)[0].split("#", 1)[0]
        if path == "/healthz":
            self._send(200, "/healthz", b"ok")
        elif path == "/":
            self._send(200, "/", b"<!doctype html><title>Negative</title>" + MARKER)
        elif path == "/about":
            self._send(200, "/about", ESCAPE_PAGE)
        elif path == "/products" and self.command == "GET":
            self._products()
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
