"""Строгая разметка ответа стенда (AG-02): таблица случаев E24 и противоречия заголовков."""

from __future__ import annotations

import pytest

from nulltrace_gate.framing import Framing

CASES: list[tuple[str, str, bytes, str, bool, str | None]] = [
    # (имя, метод, байты ответа, framing, complete, error)
    ("length", "GET", b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", "length:5", True, None),
    ("length-0", "GET", b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", "length:0", True, None),
    (
        "chunked",
        "GET",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;x=1\r\nhello\r\n0\r\nA: b\r\n\r\n",
        "chunked",
        True,
        None,
    ),
    ("head", "HEAD", b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n", "none", True, None),
    ("204", "GET", b"HTTP/1.1 204 No Content\r\n\r\n", "none", True, None),
    ("304", "GET", b"HTTP/1.1 304 Not Modified\r\nContent-Length: 9\r\n\r\n", "none", True, None),
    (
        "http10-length",
        "GET",
        b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok",
        "length:2",
        True,
        None,
    ),
    ("no-reason", "GET", b"HTTP/1.1 503\r\nContent-Length: 0\r\n\r\n", "length:0", True, None),
    (
        "1xx-then-200",
        "GET",
        b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early\r\nLink: x\r\n\r\n"
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        "length:2",
        True,
        None,
    ),
    # неоднозначно: полнота недоказуема
    ("until-close", "GET", b"HTTP/1.1 200 OK\r\n\r\nbody", "ambiguous:until-close", False, None),
    ("http10-close", "GET", b"HTTP/1.0 200 OK\r\n\r\nbody", "ambiguous:until-close", False, None),
    (
        "two-cl-equal",
        "GET",
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello",
        "ambiguous:content-length-multiple",
        False,
        None,
    ),
    (
        "cl-and-te",
        "GET",
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\nhello",
        "ambiguous:content-length-and-te",
        False,
        None,
    ),
    (
        "te-gzip",
        "GET",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
        "ambiguous:transfer-encoding",
        False,
        None,
    ),
    (
        "te-twice",
        "GET",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n",
        "ambiguous:transfer-encoding",
        False,
        None,
    ),
    (
        "cl-sign",
        "GET",
        b"HTTP/1.1 200 OK\r\nContent-Length: +5\r\n\r\nhello",
        "ambiguous:content-length",
        False,
        None,
    ),
    (
        "cl-limit",
        "GET",
        b"HTTP/1.1 200 OK\r\nContent-Length: 1048577\r\n\r\n",
        "ambiguous:content-length-limit",
        False,
        None,
    ),
    (
        "obs-fold",
        "GET",
        b"HTTP/1.1 200 OK\r\nX-A: 1\r\n 2\r\nContent-Length: 0\r\n\r\n",
        "ambiguous:obs-fold",
        False,
        None,
    ),
    ("bad-name", "GET", b"HTTP/1.1 200 OK\r\nX A: 1\r\n\r\n", "ambiguous:header", False, None),
    (
        "status",
        "GET",
        b"HTTP/2 200 OK\r\nContent-Length: 0\r\n\r\n",
        "ambiguous:status-line",
        False,
        None,
    ),
    (
        "bare-lf",
        "GET",
        b"HTTP/1.1 200 OK\nContent-Length: 0\r\n\r\n",
        "ambiguous:status-line",
        False,
        None,
    ),
    ("101", "GET", b"HTTP/1.1 101 Switching\r\nUpgrade: x\r\n\r\n", "ambiguous:101", False, None),
    # ошибки разметки
    (
        "extra-length",
        "GET",
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhelloXX",
        "length:5",
        False,
        "extra-bytes",
    ),
    (
        "extra-none",
        "HEAD",
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nX",
        "none",
        False,
        "extra-bytes",
    ),
    (
        "extra-chunked",
        "GET",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nX",
        "chunked",
        False,
        "extra-bytes",
    ),
    (
        "chunk-size-9-hex",
        "GET",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n000000001\r\nx\r\n0\r\n\r\n",
        "chunked",
        False,
        "chunk-size",
    ),
    (
        "chunk-no-crlf",
        "GET",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nokXX0\r\n\r\n",
        "chunked",
        False,
        "chunk-crlf",
    ),
    (
        "chunk-bare-lf",
        "GET",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\nok\r\n0\r\n\r\n",
        "chunked",
        False,
        "chunk-crlf",
    ),
    # неполные: обрыв до конца разметки
    (
        "short-length",
        "GET",
        b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n0123456789",
        "length:100",
        False,
        None,
    ),
    (
        "short-chunked",
        "GET",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\na\r\n0123456789\r\n",
        "chunked",
        False,
        None,
    ),
]


@pytest.mark.parametrize(("name", "method", "data", "label", "complete", "error"), CASES)
def test_framing_cases(
    name: str, method: str, data: bytes, label: str, complete: bool, error: str | None
) -> None:
    whole = Framing(method, 1024 * 1024)
    whole.feed(data)
    assert (whole.label, whole.complete, whole.error) == (label, complete, error), name
    byte = Framing(method, 1024 * 1024)  # побайтовая подача — тот же итог (разбор инкрементальный)
    for i in range(len(data)):
        byte.feed(data[i : i + 1])
    assert (byte.label, byte.complete, byte.error) == (label, complete, error), name


def test_head_too_large_and_status() -> None:
    f = Framing("GET", 1024)
    f.feed(b"HTTP/1.1 200 OK\r\n" + b"X: " + b"a" * 17000)
    assert f.label == "ambiguous:head-too-large" and not f.complete
    g = Framing("GET", 1024)
    g.feed(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
    assert (g.status, g.complete) == (404, True)


def test_trailers_limit() -> None:
    f = Framing("GET", 1024)
    f.feed(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n")
    for _ in range(20):
        f.feed(b"X-T: " + b"a" * 1000 + b"\r\n")
    assert f.error == "trailers" and not f.complete
