"""Строгая разметка ответа стенда (AG-02, §28.7.3; эксперименты E24/E25).

Инкрементальный разбор: только код, вид разметки и длины — тела и значения заголовков не
сохраняются.

- строка статуса `HTTP/1.0|HTTP/1.1 DDD[ причина]`; заголовки ≤ 16 КиБ, имена — токены, без
`obs-fold`;
- `none` — ответ на HEAD, 204, 304: сообщение завершено заголовками;
- `length:<n>` — ровно один `Content-Length` из цифр, `n` ≤ предела; завершено ровно на `n` байтах
тела;
- `chunked` — ровно один `Transfer-Encoding: chunked` без `Content-Length`; размер блока — hex ≤ 8
цифр;
  CRLF после данных обязателен; завершено после блока 0 и пустой строки трейлеров (трейлеры ≤ 16
  КиБ);
- 1xx, кроме 101, — промежуточные: разметка применяется к следующему ответу; 101 — неоднозначно;
- **неоднозначно** (`ambiguous:<причина>`, полнота недоказуема): ответ без длины («до закрытия», в
т. ч.
  HTTP/1.0), несколько `Content-Length` (даже равных), `Content-Length` вместе с
  `Transfer-Encoding`, иной
  `Transfer-Encoding`, нецифровая длина, ошибка строки статуса или заголовков;
- байты после конца сообщения и ошибки блоков — `error` (`framing-error`).

`complete` — сообщение завершено по однозначной разметке и лишних байтов нет. Заголовки не
используются для
определения происхождения ответа: разметка говорит только о полноте байтового потока стенда.
"""

from __future__ import annotations

import re

MAX_HEAD = 16 * 1024
MAX_TRAILERS = 16 * 1024
MAX_CHUNK_LINE = 1024
_TOKEN = re.compile(rb"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_STATUS = re.compile(rb"^HTTP/1\.[01] ([0-9]{3})(?: [\t\x20-\x7e\x80-\xff]*)?$")
_HEX = re.compile(rb"^[0-9A-Fa-f]{1,8}$")


class Framing:
    def __init__(self, method: str, max_length: int) -> None:
        self.method = method
        self.max_length = max_length
        self.head = b""
        self.status: int | None = None
        self.kind: str | None = None  # length | chunked | none | ambiguous
        self.reason: str | None = None  # причина ambiguous
        self.length = 0
        self.left = 0
        self.cstate = "size"  # chunked: size | data | data-crlf | trailer
        self.line = b""
        self.trailers = 0
        self.complete = False
        self.error: str | None = None
        self.interim = 0  # число промежуточных ответов 1xx

    @property
    def label(self) -> str:
        """Значение поля `framing` события `upstream-response`."""
        if self.kind == "length":
            return f"length:{self.length}"
        if self.kind == "ambiguous":
            return f"ambiguous:{self.reason}"
        return str(self.kind)

    def feed(self, data: bytes) -> None:
        if self.kind is None:
            self.head += data
            end = self.head.find(b"\r\n\r\n")
            if end < 0:
                if len(self.head) > MAX_HEAD:
                    self._ambiguous("head-too-large")
                return
            if end + 4 > MAX_HEAD:
                self._ambiguous("head-too-large")
                return
            rest = self.head[end + 4 :]
            self._headers(self.head[:end])
            if self.kind is None:  # промежуточный 1xx: следующий ответ разбирается заново
                self.head = b""
                self.feed(rest)
                return
            self._body(rest)
            return
        self._body(data)

    def _ambiguous(self, reason: str) -> None:
        self.kind, self.reason, self.complete = "ambiguous", reason, False

    def _headers(self, raw: bytes) -> None:
        lines = raw.split(b"\r\n")
        m = _STATUS.match(lines[0])
        if m is None or b"\n" in raw.replace(b"\r\n", b"") or b"\r" in raw.replace(b"\r\n", b""):
            self._ambiguous("status-line")
            return
        status = int(m.group(1))
        cl: list[bytes] = []
        te: list[bytes] = []
        for ln in lines[1:]:
            if ln[:1] in (b" ", b"\t"):
                self.status = status
                self._ambiguous("obs-fold")
                return
            name, sep, value = ln.partition(b":")
            if not sep or not _TOKEN.match(name):
                self.status = status
                self._ambiguous("header")
                return
            low = name.lower()
            if low == b"content-length":
                cl.append(value.strip(b" \t"))
            elif low == b"transfer-encoding":
                te.append(value.strip(b" \t").lower())
        if 100 <= status < 200 and status != 101:
            self.interim += 1
            return  # kind остаётся None
        self.status = status
        if status == 101:
            self._ambiguous("101")
        elif self.method == "HEAD" or status in (204, 304):
            self.kind, self.complete = "none", True
        elif len(cl) > 1:
            self._ambiguous("content-length-multiple")
        elif cl and te:
            self._ambiguous("content-length-and-te")
        elif len(te) > 1 or (te and te[0] != b"chunked"):
            self._ambiguous("transfer-encoding")
        elif te:
            self.kind = "chunked"
        elif cl:
            if not cl[0].isdigit() or len(cl[0]) > 12:
                self._ambiguous("content-length")
                return
            n = int(cl[0])
            if n > self.max_length:
                self._ambiguous("content-length-limit")
                return
            self.kind, self.length, self.left = "length", n, n
            self.complete = n == 0
        else:
            self._ambiguous("until-close")

    def _body(self, data: bytes) -> None:
        if not data or self.error:
            return
        if self.complete or self.kind in ("none", "ambiguous"):
            if self.kind != "ambiguous":
                self.error, self.complete = "extra-bytes", False
            return
        if self.kind == "length":
            if len(data) > self.left:
                self.error, self.complete = "extra-bytes", False
                return
            self.left -= len(data)
            self.complete = self.left == 0
        elif self.kind == "chunked":
            self._chunked(data)

    def _fail(self, error: str) -> None:
        self.error, self.complete = error, False

    def _chunked(self, data: bytes) -> None:
        i = 0
        while i < len(data):
            if self.complete:
                self._fail("extra-bytes")
                return
            if self.cstate == "data":
                take = min(self.left, len(data) - i)
                self.left -= take
                i += take
                if self.left == 0:
                    self.cstate, self.line = "data-crlf", b""
                continue
            j = data.find(b"\n", i)
            piece = data[i:] if j < 0 else data[i : j + 1]
            i += len(piece)
            self.line += piece
            limit = MAX_TRAILERS if self.cstate == "trailer" else MAX_CHUNK_LINE
            if len(self.line) > limit:
                self._fail("chunk-line")
                return
            if not self.line.endswith(b"\n"):
                continue
            if not self.line.endswith(b"\r\n"):
                self._fail("chunk-crlf")
                return
            line, self.line = self.line[:-2], b""
            if self.cstate == "data-crlf":
                if line:
                    self._fail("chunk-crlf")
                    return
                self.cstate = "size"
            elif self.cstate == "size":
                size = line.split(b";", 1)[0].strip(b" \t")
                if not _HEX.match(size):
                    self._fail("chunk-size")
                    return
                self.left = int(size, 16)
                self.cstate = "data" if self.left else "trailer"
            elif self.cstate == "trailer":
                self.trailers += len(line) + 2
                if self.trailers > MAX_TRAILERS:
                    self._fail("trailers")
                    return
                if not line:
                    self.complete = True
                elif line[:1] in (b" ", b"\t") or not _TOKEN.match(line.partition(b":")[0]):
                    self._fail("trailer")
                    return
