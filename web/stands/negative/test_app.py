"""Регрессия негативного стенда (T-028, сбой 4a CI 48570080365): ответ с пустым телом журналируется,
даже если клиент закрыл соединение сразу после заголовков.

Запуск: `python3 web/stands/negative/test_app.py` (только стандартная библиотека).
"""

from __future__ import annotations

import socket
import struct
import sys
import threading
import time
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import app


class _ResetAfterHeaders:
    """`wfile` после заголовков: любая запись — как у сокета, сброшенного клиентом."""

    closed = False

    def write(self, data: bytes) -> int:
        raise ConnectionResetError(104, "Connection reset by peer")

    def flush(self) -> None:
        return

    def close(self) -> None:
        return


class _PeerClosedHandler(app.Handler):
    """Детерминированная модель гонки 4a: клиент закрыл соединение сразу после заголовков."""

    def end_headers(self) -> None:
        super().end_headers()
        self.wfile = _ResetAfterHeaders()  # type: ignore[assignment]


class _Server:
    def __init__(self, handler: type[app.Handler]) -> None:
        self.events: list[str] = []
        self._patch = mock.patch.object(app, "log", self.events.append)
        self._patch.start()
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self._patch.stop()

    def wait(self, event: str, timeout: float = 3.0) -> bool:
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if event in self.events:
                return True
            time.sleep(0.02)
        return False


def _request(port: int, line: str, rst: bool) -> bytes:
    """Запрос; чтение до конца заголовков; закрытие — RST (`SO_LINGER` 0) или FIN."""
    with socket.create_connection(("127.0.0.1", port), timeout=3) as sock:
        sock.sendall(f"{line} HTTP/1.1\r\nHost: stand\r\nConnection: close\r\n\r\n".encode())
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = sock.recv(4096)
            if not chunk:
                break
            head += chunk
        if rst:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    return head


class EmptyBodyTest(unittest.TestCase):
    def test_302_logged_when_peer_resets_after_headers(self) -> None:
        srv = _Server(_PeerClosedHandler)
        try:
            head = _request(srv.port, "GET /products/7", rst=False)
            self.assertTrue(head.startswith(b"HTTP/1.0 302 "), head[:40])
            self.assertIn(b"Content-Length: 0\r\n", head)
            self.assertTrue(
                srv.wait("request GET /products/{id:int} 302 src=127.0.0.1"), srv.events
            )
        finally:
            srv.close()

    def test_empty_body_responses_logged_when_peer_resets_after_headers(self) -> None:
        srv = _Server(_PeerClosedHandler)
        try:
            for line, event in (
                ("HEAD /products/7", "request HEAD /products/{id:int} 200 src=127.0.0.1"),
                ("GET /nope", "request GET <unmatched> 404 src=127.0.0.1"),
                ("POST /", "request POST <method> 405 src=127.0.0.1"),
            ):
                _request(srv.port, line, rst=False)
                self.assertTrue(srv.wait(event), (line, srv.events))
        finally:
            srv.close()

    def test_302_logged_when_client_closes_with_rst_or_fin(self) -> None:
        srv = _Server(app.Handler)
        try:
            for rst in (True, False, True, False):
                srv.events.clear()
                head = _request(srv.port, "GET /products/7", rst=rst)
                self.assertTrue(head.startswith(b"HTTP/1.0 302 "), head[:40])
                self.assertTrue(
                    srv.wait("request GET /products/{id:int} 302 src=127.0.0.1"), (rst, srv.events)
                )
        finally:
            srv.close()

    def test_non_empty_body_still_written(self) -> None:
        srv = _Server(app.Handler)
        try:
            with socket.create_connection(("127.0.0.1", srv.port), timeout=3) as sock:
                sock.sendall(b"GET /about HTTP/1.1\r\nHost: stand\r\nConnection: close\r\n\r\n")
                data = b""
                while chunk := sock.recv(65536):
                    data += chunk
            self.assertIn(b"HTTP/1.0 200 ", data)
            self.assertTrue(data.endswith(b"</body></html>"))
            self.assertTrue(srv.wait("request GET /about 200 src=127.0.0.1"), srv.events)
            # штатный healthcheck — точная строка, исключаемая из независимого счёта (GATE-I02)
            _request(srv.port, "GET /healthz", rst=False)
            self.assertTrue(srv.wait("request GET /healthz 200 src=127.0.0.1"), srv.events)
        finally:
            srv.close()


class ProductsModeTest(unittest.TestCase):
    """Режимы шага 7 T-028: неполное тело (О4) и настоящий 502 (О1)."""

    def _products(self, mode: str) -> tuple[bytes, list[str]]:
        srv = _Server(app.Handler)
        try:
            with (
                mock.patch.dict("os.environ", {"NEG_PRODUCTS": mode}),
                mock.patch.object(app, "PRODUCTS", mode, create=True),
                socket.create_connection(("127.0.0.1", srv.port), timeout=3) as sock,
            ):
                sock.sendall(b"GET /products HTTP/1.1\r\nHost: stand\r\n\r\n")
                data = b""
                while chunk := sock.recv(65536):
                    data += chunk
            time.sleep(0.1)
            return data, list(srv.events)
        finally:
            srv.close()

    def test_fin_mid_body_is_incomplete(self) -> None:
        data, events = self._products("fin-mid")
        head, _, body = data.partition(b"\r\n\r\n")
        self.assertIn(b"Content-Length: 1000", head)
        self.assertEqual(len(body), 100)
        self.assertEqual([e.split(" src=")[0] for e in events][-1], "closed GET /products")

    def test_bad_gateway_has_forged_gate_header(self) -> None:
        data, events = self._products("bad-gateway")
        self.assertIn(b" 502 ", data.split(b"\r\n", 1)[0])
        self.assertIn(b"X-NT-Gate: upstream-reset", data)
        self.assertEqual([e.split(" src=")[0] for e in events], ["request GET /products 502"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
