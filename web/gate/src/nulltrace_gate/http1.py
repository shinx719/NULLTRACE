"""Минимальный строгий разбор запроса HTTP/1.1 (прокси 3128 и управление 3129) и запись ответов.

Одно соединение — один запрос. Заголовок запроса читается со сроком и пределом размера; строка
запроса — ровно
три части через одиночный пробел; поля — `имя: значение`, имя — токен; `obs-fold`, голый CR или LF
— отказ.
"""

from __future__ import annotations

import contextlib
import re
import socket
import struct
import time

MAX_REQUEST_HEAD = 16 * 1024
# Клиент не прислал заголовок (срок, закрытие, сброс): без ответа и без учёта.
SILENT = frozenset({"timeout", "eof", "reset"})
_TOKEN = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_VALUE = re.compile(r"^[\t\x20-\x7e]*$")


class RequestError(Exception):
    """Запрос не разобран: `reason` — причина отказа, `got` — получено ли хоть что-то."""

    def __init__(self, reason: str, *, got: bool = True) -> None:
        super().__init__(reason)
        self.reason, self.got = reason, got


class Request:
    def __init__(
        self, method: str, target: str, version: str, headers: list[tuple[str, str]], extra: bytes
    ) -> None:
        self.method, self.target, self.version = method, target, version
        self.headers, self.extra = headers, extra

    def values(self, name: str) -> list[str]:
        low = name.lower()
        return [v for k, v in self.headers if k.lower() == low]


def read_head(
    sock: socket.socket, deadline: float, limit: int = MAX_REQUEST_HEAD
) -> tuple[bytes, bytes]:
    """Чтение до `\\r\\n\\r\\n` со сроком (монотонные часы): (заголовок, байты после него)."""
    data = b""
    while True:
        end = data.find(b"\r\n\r\n")
        if end >= 0:
            if end + 4 > limit:
                raise RequestError("head-too-large")
            return data[:end], data[end + 4 :]
        if len(data) > limit:
            raise RequestError("head-too-large")
        left = deadline - time.monotonic()
        if left <= 0:
            raise RequestError("timeout", got=bool(data))
        sock.settimeout(left)
        try:
            chunk = sock.recv(4096)
        except TimeoutError:
            raise RequestError("timeout", got=bool(data)) from None
        except OSError:
            raise RequestError("reset", got=bool(data)) from None
        if not chunk:
            raise RequestError("eof", got=bool(data))
        data += chunk


def read_body(sock: socket.socket, extra: bytes, size: int, deadline: float) -> bytes:
    """Ровно `size` байт тела (часть уже получена с заголовком). Лишние байты, срок, конец потока
    или сброс — `RequestError`."""
    data = extra
    while len(data) < size:
        left = deadline - time.monotonic()
        if left <= 0:
            raise RequestError("body-or-pipeline")
        sock.settimeout(left)
        try:
            chunk = sock.recv(size - len(data))
        except OSError:
            raise RequestError("body-or-pipeline") from None
        if not chunk:
            raise RequestError("body-or-pipeline")
        data += chunk
    if len(data) != size:
        raise RequestError("body-or-pipeline")
    return data


def parse_request(head: bytes, extra: bytes) -> Request:
    text = head.decode("latin-1")
    if "\n" in text.replace("\r\n", "") or "\r" in text.replace("\r\n", ""):
        raise RequestError("bad-request")
    lines = text.split("\r\n")
    parts = lines[0].split(" ")
    if len(parts) != 3 or not all(parts) or not _TOKEN.match(parts[0]):
        raise RequestError("bad-request")
    headers: list[tuple[str, str]] = []
    for ln in lines[1:]:
        if ln[:1] in (" ", "\t"):
            raise RequestError("bad-request")  # obs-fold
        name, sep, value = ln.partition(":")
        value = value.strip(" \t")
        if not sep or not _TOKEN.match(name) or not _VALUE.match(value):
            raise RequestError("bad-request")
        headers.append((name, value))
    return Request(parts[0], parts[1], parts[2], headers, extra)


def rst(sock: socket.socket) -> None:
    """Закрытие сбросом (SO_LINGER 0): без FIN_WAIT2 и TIME_WAIT у gate."""
    with contextlib.suppress(OSError):
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    sock.close()


def send_response(
    sock: socket.socket,
    code: int,
    body: bytes,
    *,
    content_type: str = "text/plain",
    extra_headers: tuple[tuple[str, str], ...] = (),
    timeout: float = 2.0,
) -> bool:
    """Ответ с `Content-Length` и `Connection: close`; срок отправки ограничен. Сокет не
    закрывается."""
    head = [f"HTTP/1.1 {code} {'OK' if code < 300 else 'Gate'}"]
    head += [f"{k}: {v}" for k, v in extra_headers]
    head += [
        f"Content-Type: {content_type}",
        f"Content-Length: {len(body)}",
        "Connection: close",
    ]
    try:
        sock.settimeout(timeout)
        sock.sendall(("\r\n".join(head) + "\r\n\r\n").encode("latin-1") + body)
    except OSError:
        return False
    return True
