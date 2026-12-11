"""Путь данных gate (§28.7.1, §28.7.3–§28.7.4): HTTP-прокси для web-zap, только `zap-net`:3128.

Один запрос на соединение. Запрос ZAP допускается, только если несёт ровно один `X-NT-Permit` с
токеном
неизрасходованного разрешения и точно совпадает с ним (метод, абсолютный URL
`http://<GATE_TARGET><path>`), `Host`
ровно один и равен `GATE_TARGET`, тела и конвейера нет. Разрешение расходуется под блокировкой ядра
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
import select
import socket
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field

from nulltrace_gate.core import GateCore, GateError
from nulltrace_gate.framing import Framing
from nulltrace_gate.http1 import (
    SILENT,
    Request,
    RequestError,
    parse_request,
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
    ) -> None:
        self.core, self.target = core, target
        self.ip, port = target.rsplit(":", 1)
        self.port = int(port)
        self.limits = limits or Limits()
        self.mac_of = mac_of
        self.before_connect = before_connect  # только тесты: пауза между допуском и connect()
        self.slots = threading.BoundedSemaphore(self.limits.max_conns)
        self.conn_seq = 0
        self.overload = 0
        self.handler_errors = 0
        self.lock = threading.Lock()

    # --- приём ---
    def serve(self, listener: socket.socket, stop: threading.Event) -> None:
        listener.settimeout(0.2)
        while not stop.is_set():
            try:
                c, _ = listener.accept()
            except TimeoutError:
                continue
            except OSError:
                if stop.is_set():
                    return
                continue
            if not self.slots.acquire(blocking=False):
                with self.lock:
                    self.overload += 1
                rst(c)  # сверх предела: без чтения запроса, без допуска
                continue
            with self.lock:
                self.conn_seq += 1
                conn = self.conn_seq
            threading.Thread(target=self.handle, args=(c, conn), daemon=True).start()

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
            self.slots.release()

    def _deny(self, c: socket.socket, code: int, why: str) -> None:
        send_response(c, code, why.encode(), extra_headers=(("X-NT-Gate", why),))
        c.close()

    def _handle(self, c: socket.socket, conn: int) -> None:
        try:
            head, extra = read_head(c, time.monotonic() + self.limits.head_timeout_s)
            req = parse_request(head, extra)
        except RequestError as e:
            if e.reason not in SILENT:
                self.core.unbound_deny()
                self._deny(c, 400, "bad-request")
            return
        tokens = req.values("X-NT-Permit")
        if len(tokens) != 1 or not tokens[0]:
            self.core.unbound_deny()
            self._deny(c, 403, "no-permit")
            return
        try:
            pid = self.core.admit(
                tokens[0], req.method, req.target, conn=conn, bad=self._check(req)
            )
        except GateError as e:
            self._deny(c, e.code, e.reason)
            return
        self._exchange(c, pid, req, conn)

    def _check(self, req: Request) -> str | None:
        """Причина, по которой запрос с токеном нельзя передать стенду (разрешение расходуется)."""
        if req.version != "HTTP/1.1" or req.method not in ("GET", "HEAD"):
            return "bad-request"
        if req.values("Host") != [self.target]:
            return "bad-request"
        if req.extra or req.values("Content-Length") or req.values("Transfer-Encoding"):
            return "body-or-pipeline"
        return None

    # --- обмен со стендом (после допуска) ---
    def _upstream_request(self, req: Request) -> bytes:
        path = req.target[len(f"http://{self.target}") :]
        lines = [f"{req.method} {path} HTTP/1.1"]
        lines += [f"{k}: {v}" for k, v in req.headers if k.lower() not in HOP]
        lines.append("Connection: close")
        return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")

    def _exchange(self, c: socket.socket, pid: str, req: Request, conn: int) -> None:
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
            self.core.connected(pid, conn=conn, peer_mac=self.mac_of(self.ip))
            why = self._send_request(u, req, pid, t0)
            fr = Framing(req.method, self.limits.b_gate)
            if why is None:
                why = self._relay(c, u, pid, fr, x, t0)
            synthetic = 502 if x.down == 0 and why in SYNTHETIC_ON else None
            complete = why == "complete" and fr.complete and not fr.error and x.down == x.up
            self._close_upstream(u, why, x)
            u = None
            self.core.closed(
                pid, why, complete=complete, bytes_up=x.up, bytes_down=x.down, synthetic=synthetic
            )
            done = True
            self._close_downstream(c, why, synthetic)
        finally:
            if u is not None:
                rst(u)
            if not done:
                self.core.finish(pid, "upstream-error", bytes_up=x.up, bytes_down=x.down)

    def _send_request(self, u: socket.socket, req: Request, pid: str, t0: float) -> str | None:
        data = self._upstream_request(req)
        left = self.limits.d_gate_s - (time.monotonic() - t0)
        if left <= 0:
            return "deadline"
        u.settimeout(left)
        try:
            u.sendall(data)
        except TimeoutError:
            return "deadline"
        except ConnectionResetError:
            return "upstream-reset"
        except OSError:
            return "upstream-error"
        self.core.request_sent(pid, nbytes=len(data))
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

    def _close_upstream(self, u: socket.socket, why: str, x: _Exchange) -> None:
        """Стенду — FIN, если он уже закрыл соединение; иначе сброс (E24: без FIN_WAIT2)."""
        if not x.stand_closed and why == "complete":
            with contextlib.suppress(OSError):
                x.stand_closed = u.recv(1, socket.MSG_PEEK | socket.MSG_DONTWAIT) == b""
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
