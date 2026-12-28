"""Путь данных gate (§28.7.1, §28.7.3–§28.7.4): HTTP-прокси для web-zap, только `zap-net`:3128.

Один запрос на соединение. Запрос ZAP допускается, только если несёт ровно один `X-NT-Permit` с
токеном
неизрасходованного разрешения и точно совпадает с ним (метод, абсолютный URL
`http://<GATE_TARGET><path>`), `Host`
ровно один и равен `GATE_TARGET`, конвейера нет; тело — только у POST действия входа/выхода и точно
совпадает с разрешением (T-030 §2). Разрешение расходуется под блокировкой ядра
**до**
соединения: любой следующий запрос с тем же токеном — `deny` без соединения, т. е. не более одного
физического
обращения к стенду на разрешение. Соединение — только с `GATE_TARGET`.

Обмен ограничен сроком `D_gate` от допуска и размером `B_gate` (весь ответ стенда, включая
заголовки). Ответ
стенда передаётся ZAP только после разбора заголовков окончательного ответа (строгая разметка
`Framing`); по концу
сообщения gate сам завершает обмен (`why=complete`): ZAP — FIN; стенду — FIN, если стенд уже закрыл
соединение,
иначе сброс. Обрыв до первого переданного байта — синтетический 502 (поле `synthetic`). Операция,
допущенная к
соединению, завершается событием `upstream-connect-failed` или `upstream-closed` на любой ветке,
включая исключения
(`GateCore.finish`); оба сокета закрываются всегда. Тела, значения заголовков и токены не
журналируются.
"""

from __future__ import annotations

import contextlib
import errno
import json
import re
import select
import socket
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field

from nulltrace_gate.core import MAX_AUTH_BODY, GateCore, GateError
from nulltrace_gate.framing import Framing
from nulltrace_gate.http1 import (
    SILENT,
    Request,
    RequestError,
    parse_request,
    read_body,
    read_head,
    rst,
    send_response,
)
from nulltrace_gate.netinfo import peer_mac

D_GATE_S = 6.0  # §28.7.7: допущен для испытаний (checkpoint E25)
B_GATE = 16 * 1024 * 1024  # С4: весь ответ стенда, включая заголовки
HEAD_TIMEOUT_S = 5.0
CONNECT_TIMEOUT_S = 2.0
MAX_CONNS = 32
HOP = frozenset(
    {
        "connection",
        "proxy-connection",
        "keep-alive",
        "proxy-authorization",
        "te",
        "upgrade",
        "x-nt-permit",
    }
)
FORM = "application/x-www-form-urlencoded"
_LENGTH_RE = re.compile(r"^(0|[1-9][0-9]{0,3})$")
_TOKEN_RE = re.compile(r"^[0-9a-f]{32}$")
SYNTHETIC_ON = frozenset({"upstream-reset", "upstream-fin", "deadline", "upstream-error"})


@dataclass
class Limits:
    d_gate_s: float = D_GATE_S
    b_gate: int = B_GATE
    head_timeout_s: float = HEAD_TIMEOUT_S
    connect_timeout_s: float = CONNECT_TIMEOUT_S
    max_conns: int = MAX_CONNS


@dataclass
class _Exchange:
    up: int = 0
    down: int = 0
    pending: bytearray = field(default_factory=bytearray)
    reported: bool = False
    stand_closed: bool = False


def token_of(req: Request) -> tuple[str | None, str]:
    """Однозначное извлечение токена (GATE-S03). Вызывается только для запроса, заголовок которого
    получен
    целиком (`\r\n\r\n` в пределах 16 КиБ) и разобран строго (`parse_request`: строка запроса из
    трёх частей,
    поля `имя: значение`, без `obs-fold`, голых CR/LF). Токен однозначен, если поле `X-NT-Permit`
    ровно одно и его
    значение — ровно 32 строчные hex-цифры. Иначе — (None, причина): `no-permit` (поля нет),
    `bad-token` (поле
    повторено или значение иного вида); допуск не создаётся и токен не угадывается."""
    tokens = req.values("X-NT-Permit")
    if not tokens:
        return None, "no-permit"
    if len(tokens) != 1 or not _TOKEN_RE.match(tokens[0]):
        return None, "bad-token"
    return tokens[0], ""


def log(**kw: object) -> None:
    print(json.dumps(kw, ensure_ascii=False, sort_keys=True), flush=True)


def connect_class(e: OSError) -> str:
    if isinstance(e, ConnectionRefusedError):
        return "refused"
    if isinstance(e, TimeoutError):
        return "timeout"
    if e.errno in (errno.EHOSTUNREACH, errno.ENETUNREACH):
        return "unreachable"
    return "error"


class Proxy:
    def __init__(
        self,
        core: GateCore,
        target: str,
        limits: Limits | None = None,
        *,
        mac_of: Callable[[str], str | None] = peer_mac,
        before_connect: Callable[[str], None] | None = None,
        after_closed: Callable[[str], None] | None = None,
    ) -> None:
        self.core, self.target = core, target
        self.ip, port = target.rsplit(":", 1)
        self.port = int(port)
        self.limits = limits or Limits()
        self.mac_of = mac_of
        self.before_connect = before_connect  # только тесты: пауза между допуском и connect()
        self.after_closed = (
            after_closed  # только тесты: пауза между `upstream-closed` и ответом ZAP
        )
        self.slots = threading.BoundedSemaphore(self.limits.max_conns)
        self.conn_seq = 0
        self.overload = 0
        self.handler_errors = 0
        self.handlers = 0  # живые обработчики соединений ZAP (GATE-S02: критерий quiesced)
        self.drain_rejects = 0  # соединения, принятые до закрытия слушателя и сброшенные в DRAINING
        self.lock = threading.Lock()
        self.wake = threading.Condition(self.lock)
        self.listener: socket.socket | None = None
        self.retired: list[socket.socket] = []
        self.addr: tuple[str, int] | None = None
        self.draining = True

    # --- приём: ACCEPTING / DRAINING (GATE-S02) ---
    # Порядок блокировок: `self.lock` → `core.lock` (ядро прокси не вызывает).
    # DRAINING — прогона нет или он CLOSED: слушатель закрыт (`shutdown` — ядро ОС сбрасывает
    # очередь и
    # новые SYN), обработчики не создаются. ACCEPTING — прогон OPEN/CLOSING. Выход из DRAINING —
    # только
    # `resume_locked` из `run/begin` (под той же блокировкой).
    def serve(self, listener: socket.socket, stop: threading.Event) -> None:
        listener.settimeout(0.2)
        with self.lock:
            self.addr = listener.getsockname()[:2]
            self.listener, self.draining = listener, False
            self.drain_if_idle_locked()
        while not stop.is_set():
            with self.lock:
                self._close_retired_locked()
                lst = self.listener
                if lst is None:
                    self.wake.wait(0.2)
                    continue
            try:
                c, _ = lst.accept()
            except TimeoutError:
                continue
            except OSError:  # слушатель закрыт переходом в DRAINING; закрытие — в начале цикла
                continue
            with self.lock:
                if self.listener is not lst or self.drain_if_idle_locked():
                    self.drain_rejects += 1
                    rst(c)  # принят до закрытия слушателя: без чтения запроса и без допуска
                    continue
                if not self.slots.acquire(blocking=False):
                    self.overload += 1
                    rst(c)  # сверх предела: без чтения запроса, без допуска
                    continue
                self.conn_seq += 1
                self.handlers += 1
                conn = self.conn_seq
            threading.Thread(target=self.handle, args=(c, conn), daemon=True).start()
        with self.lock:
            self._drain_locked()
            self._close_retired_locked()

    def _close_retired_locked(self) -> None:
        """Под `self.lock`, только потоком приёма вне `accept()`: закрытие прежних слушателей."""
        for lst in self.retired:
            lst.close()
        self.retired.clear()

    def drain_if_idle_locked(self) -> bool:
        """Под `self.lock`: прогона нет или он CLOSED → DRAINING. Возвращает `draining`."""
        if not self.draining and self.core.run_state() in (None, "CLOSED"):
            self._drain_locked()
        return self.draining

    def _drain_locked(self) -> None:
        self.draining = True
        lst, self.listener = self.listener, None
        if lst is not None:
            with contextlib.suppress(OSError):
                lst.shutdown(socket.SHUT_RDWR)  # Linux: LISTEN → CLOSE, очередь сброшена
            self.retired.append(lst)  # закроет поток приёма (он может ждать в accept() на нём)

    def resume_locked(self) -> None:
        """Под `self.lock`, из `run/begin`: новый слушатель на прежнем адресе. Ошибка —
        `OSError`."""
        if not self.draining:
            return
        if self.addr is None:
            raise OSError("proxy-not-started")
        lst = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            lst.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            lst.bind(self.addr)
            lst.listen(128)
            lst.settimeout(0.2)
        except OSError:
            lst.close()
            raise
        self.listener, self.draining = lst, False
        self.wake.notify_all()

    @property
    def mode(self) -> str:
        return "DRAINING" if self.draining else "ACCEPTING"

    def handle(self, c: socket.socket, conn: int) -> None:
        """Обработка соединения ZAP; сокет ZAP закрыт на любом пути."""
        try:
            self._handle(c, conn)
        except Exception as e:  # любой сбой: учёт завершён в _exchange, здесь — только закрытие
            with self.lock:
                self.handler_errors += 1
            log(ev="handler-error", where="proxy", conn=conn, err=type(e).__name__)
        finally:
            if c.fileno() != -1:
                rst(c)
            with self.lock:
                self.handlers -= 1
                self.drain_if_idle_locked()
            self.slots.release()

    def _deny(self, c: socket.socket, code: int, why: str) -> None:
        send_response(c, code, why.encode(), extra_headers=(("X-NT-Gate", why),))
        c.close()

    def _handle(self, c: socket.socket, conn: int) -> None:
        deadline = time.monotonic() + self.limits.head_timeout_s
        try:
            head, extra = read_head(c, deadline)
            req = parse_request(head, extra)
        except RequestError as e:
            if e.reason not in SILENT:
                self.core.unbound_deny()
                self._deny(c, 400, "bad-request")
            return
        token, why = token_of(req)
        if token is None:
            # токен не извлечён однозначно: допуска нет, разрешение не тронуто
            self.core.unbound_deny()
            self._deny(c, 403, why)
            return
        bad, content = self._check(req), b""
        if bad is None and req.method == "POST":
            try:  # до допуска: тело ≤ 1 КиБ, общий срок заголовка
                content = read_body(c, req.extra, int(req.values("Content-Length")[0]), deadline)
            except RequestError as e:
                bad = e.reason
        try:
            pid = self.core.admit(
                token, req.method, req.target, conn=conn, bad=bad, content=content
            )
        except GateError as e:
            self._deny(c, e.code, e.reason)
            return
        self._exchange(c, pid, req, conn, content)

    def _check(self, req: Request) -> str | None:
        """Причина, по которой запрос с токеном нельзя передать стенду (разрешение расходуется)."""
        if req.version != "HTTP/1.1" or req.method not in ("GET", "HEAD", "POST"):
            return "bad-request"
        if req.values("Host") != [self.target]:
            return "bad-request"
        if req.method == "POST":
            return self._check_post(req)
        if req.extra or req.values("Content-Length") or req.values("Transfer-Encoding"):
            return "body-or-pipeline"
        return None

    @staticmethod
    def _check_post(req: Request) -> str | None:
        """T-030 §2: одна точная длина ≤ 1 024, форма, без `Transfer-Encoding` и `Expect`."""
        length = req.values("Content-Length")
        if (
            len(length) != 1
            or not _LENGTH_RE.match(length[0])
            or int(length[0]) > MAX_AUTH_BODY
            or req.values("Transfer-Encoding")
            or req.values("Expect")
            or (int(length[0]) > 0 and req.values("Content-Type") != [FORM])
        ):
            return "body-or-pipeline"
        return None

    # --- обмен со стендом (после допуска) ---
    def _upstream_request(self, req: Request) -> bytes:
        path = req.target[len(f"http://{self.target}") :]
        lines = [f"{req.method} {path} HTTP/1.1"]
        lines += [f"{k}: {v}" for k, v in req.headers if k.lower() not in HOP]
        lines.append("Connection: close")
        return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")

    def _exchange(
        self, c: socket.socket, pid: str, req: Request, conn: int, content: bytes
    ) -> None:
        t0 = time.monotonic()
        x = _Exchange()
        u: socket.socket | None = None
        done = False
        try:
            if self.before_connect is not None:
                self.before_connect(pid)
            try:
                u = socket.create_connection(
                    (self.ip, self.port), timeout=self.limits.connect_timeout_s
                )
            except OSError as e:
                self.core.connect_failed(pid, connect_class(e), synthetic=502)
                done = True
                self._deny(c, 502, "upstream-connect-failed")
                return
            mac = self._peer_mac(u)
            self.core.connected(pid, conn=conn, peer_mac=mac)
            want = self.core.expected_mac(pid)
            if want is None or mac != want:
                # GATE-I02: сосед этого соединения не стенд билета (иной, нет или недостоверен) —
                # стенду не уходит ни одного байта HTTP; сброс соединения, ZAP — 502.
                rst(u)
                u = None
                self.core.closed(pid, "peer-mac", complete=False, synthetic=502)
                done = True
                c.setblocking(True)
                self._deny(c, 502, "peer-mac")
                return
            why = self._send_request(u, req, content, pid, t0)
            fr = Framing(req.method, self.limits.b_gate)
            if why is None:
                why = self._relay(c, u, pid, fr, x, t0)
            if why == "complete":
                why = self._after_complete(u, fr, x)
            synthetic = 502 if x.down == 0 and why in SYNTHETIC_ON else None
            complete = why == "complete" and fr.complete and not fr.error and x.down == x.up
            self._close_upstream(u, why, x)
            u = None
            self.core.closed(
                pid, why, complete=complete, bytes_up=x.up, bytes_down=x.down, synthetic=synthetic
            )
            done = True
            if self.after_closed is not None:
                self.after_closed(pid)
            self._close_downstream(c, why, synthetic)
        finally:
            if u is not None:
                rst(u)
            if not done:
                self.core.finish(pid, "upstream-error", bytes_up=x.up, bytes_down=x.down)

    def _peer_mac(self, u: socket.socket) -> str | None:
        """MAC соседа **этого** соединения: удалённый адрес сокета — адрес стенда билета, затем
        однозначная разрешённая запись ARP для него. Иной адрес или ошибка — None (fail-closed)."""
        try:
            peer = u.getpeername()
        except OSError:
            return None
        if peer[0] != self.ip or peer[1] != self.port:
            return None
        return self.mac_of(self.ip)

    def _send_request(
        self, u: socket.socket, req: Request, content: bytes, pid: str, t0: float
    ) -> str | None:
        head = self._upstream_request(req)
        left = self.limits.d_gate_s - (time.monotonic() - t0)
        if left <= 0:
            return "deadline"
        u.settimeout(left)
        try:
            u.sendall(head + content)
        except TimeoutError:
            return "deadline"
        except ConnectionResetError:
            return "upstream-reset"
        except OSError:
            return "upstream-error"
        self.core.request_sent(pid, nbytes=len(head))  # длина тела входа не раскрывается
        return None

    def _relay(
        self, c: socket.socket, u: socket.socket, pid: str, fr: Framing, x: _Exchange, t0: float
    ) -> str:
        u.setblocking(False)
        c.setblocking(False)
        while True:
            left = self.limits.d_gate_s - (time.monotonic() - t0)
            if left <= 0:
                return "deadline"
            r, _, _ = select.select([u, c], [], [], left)
            if c in r:
                try:
                    got = c.recv(1)
                except OSError:
                    return "downstream-reset"
                return "downstream-error" if got else "downstream-closed"
            if u not in r:
                continue
            try:
                chunk = u.recv(65536)
            except ConnectionResetError:
                return "upstream-reset"
            except BlockingIOError:
                continue
            except OSError:
                return "upstream-error"
            if not chunk:
                x.stand_closed = True
                return "upstream-fin"
            if x.up + len(chunk) > self.limits.b_gate:
                return "max-bytes"
            x.up += len(chunk)
            fr.feed(chunk)
            x.pending += chunk
            if fr.kind is None:
                # заголовки окончательного ответа ещё не получены: ZAP ничего не передаётся
                continue
            if not x.reported:
                x.reported = True
                self.core.response(pid, fr.status, framing=fr.label)
            why = self._forward(c, x, t0)
            if why is not None:
                return why
            if fr.error:
                return "framing-error"
            if fr.complete:
                return "complete"

    def _forward(self, c: socket.socket, x: _Exchange, t0: float) -> str | None:
        left = self.limits.d_gate_s - (time.monotonic() - t0)
        if left <= 0:
            return "deadline"
        c.settimeout(left)  # ZAP не читает — срок D_gate
        try:
            c.sendall(x.pending)
        except TimeoutError:
            return "deadline"
        except OSError:
            return "downstream-error"
        finally:
            c.setblocking(False)
        x.down += len(x.pending)
        x.pending.clear()
        return None

    def _after_complete(self, u: socket.socket, fr: Framing, x: _Exchange) -> str:
        """Сообщение завершено по разметке: байты стенда, уже полученные ядром после конца
        сообщения (в том же
        или следующем сегменте), — `framing-error` (GATE-S01); иначе — закрыл ли стенд
        соединение."""
        try:
            more = u.recv(1, socket.MSG_PEEK | socket.MSG_DONTWAIT)
        except BlockingIOError:
            return "complete"
        except OSError:
            return (
                "complete"  # сброс стендом после конца сообщения: сообщение уже доставлено целиком
            )
        if more:
            fr.error, fr.complete = "extra-bytes", False
            return "framing-error"
        x.stand_closed = True
        return "complete"

    def _close_upstream(self, u: socket.socket, why: str, x: _Exchange) -> None:
        """Стенду — FIN, если он уже закрыл соединение; иначе сброс (E24: без FIN_WAIT2)."""
        if x.stand_closed:
            u.close()
        else:
            rst(u)

    def _close_downstream(self, c: socket.socket, why: str, synthetic: int | None) -> None:
        if synthetic is not None:
            c.setblocking(True)
            self._deny(c, synthetic, f"upstream-abort:{why}")
        elif why in ("complete", "upstream-fin"):
            c.setblocking(True)
            c.close()  # FIN: ZAP получает то же, что отдал стенд
        else:
            rst(c)
