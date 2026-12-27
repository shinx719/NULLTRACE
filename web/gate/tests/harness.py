"""Стенд со сценариями, запуск gate на 127.0.0.1 и клиенты управления и прокси для тестов службы.

Вымышленные данные. Стенд — сырой TCP-сервер: каждый путь задаёт поведение (полный ответ, обрыв
FIN/RST,
неоднозначная разметка, удержание соединения, задержка). Счётчики стенда независимы от учёта gate.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import secrets
import socket
import struct
import threading
import time
import uuid
from collections.abc import Callable
from typing import Any

from nulltrace_gate.core import GateCore, body_mac
from nulltrace_gate.ctl import Ctl
from nulltrace_gate.netinfo import downstream_sockets, listening, upstream_sockets
from nulltrace_gate.proxy import Limits, Proxy

OK = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"


def _rst(s: socket.socket) -> None:
    with contextlib.suppress(OSError):
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    s.close()


class Stand:
    """Сценарии по пути запроса. Возвращаемое значение сценария: "fin" | "rst" | "hold"."""

    def __init__(self) -> None:
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(64)
        self.addr = f"127.0.0.1:{self.sock.getsockname()[1]}"
        self.requests: list[str] = []
        self.bodies: list[bytes] = []  # тела POST, полученные стендом
        self.connections = 0
        self.lock = threading.Lock()
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.stop.set()
        self.sock.close()
        # accept() в другом потоке удерживает слушающий сокет до выхода из вызова (срок 0,2 с)
        self.thread.join(2)

    def count(self, path: str) -> int:
        with self.lock:
            return sum(1 for r in self.requests if r.split(" ")[1] == path)

    def _serve(self) -> None:
        self.sock.settimeout(0.2)
        while not self.stop.is_set():
            try:
                c, _ = self.sock.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            with self.lock:
                self.connections += 1
            threading.Thread(target=self._one, args=(c,), daemon=True).start()

    def _one(self, c: socket.socket) -> None:
        c.settimeout(5)
        data = b""
        try:
            while b"\r\n\r\n" not in data:
                chunk = c.recv(4096)
                if not chunk:
                    c.close()
                    return
                data += chunk
        except OSError:
            c.close()
            return
        line = data.split(b"\r\n", 1)[0].decode("latin-1")
        with self.lock:
            self.requests.append(line)
        method, path = line.split(" ")[0], line.split(" ")[1]
        if method == "POST":
            head, _, body = data.partition(b"\r\n\r\n")
            size = int(head.lower().partition(b"content-length:")[2].split(b"\r\n")[0])
            while len(body) < size:
                body += c.recv(4096)
            with self.lock:
                self.bodies.append(body)
        try:
            how = SCENARIOS.get(path, _ok)(c, method)
        except OSError:
            how = "rst"
        if how == "rst":
            _rst(c)
        elif how == "hold":
            time.sleep(3)
            c.close()
        else:
            c.close()


def _send(*parts: bytes, pause: float = 0.0) -> Callable[[socket.socket, str], str]:
    def run(c: socket.socket, method: str) -> str:
        for i, p in enumerate(parts):
            if i and pause:
                time.sleep(pause)
            c.sendall(p)
        return "fin"

    return run


def _ok(c: socket.socket, method: str) -> str:
    c.sendall(OK)
    return "fin"


def _then(how: str, *parts: bytes) -> Callable[[socket.socket, str], str]:
    def run(c: socket.socket, method: str) -> str:
        for p in parts:
            c.sendall(p)
        time.sleep(0.05)
        return how

    return run


def _drip(c: socket.socket, method: str) -> str:
    c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n")
    for _ in range(40):
        time.sleep(0.1)
        c.sendall(b"x")
    return "fin"


SCENARIOS: dict[str, Callable[[socket.socket, str], str]] = {
    "/ok": _ok,
    "/chunked": _send(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
    ),
    "/split": _send(b"HTTP/1.1 200 OK\r\nContent-", b"Length: 5\r\n\r\nhe", b"llo", pause=0.05),
    "/head": _send(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n"),
    "/real502": _send(
        b"HTTP/1.1 502 Bad Gateway\r\nX-NT-Gate: forged\r\nContent-Length: 3\r\n\r\nbad"
    ),
    "/fin-length": _then("fin", b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n0123456789"),
    "/fin-chunked": _then(
        "fin", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\na\r\n0123456789\r\n"
    ),
    "/rst-mid": _then("rst", b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n0123456789"),
    "/rst-before": _then("rst"),
    "/fin-before": _then("fin"),
    "/until-close": _send(b"HTTP/1.1 200 OK\r\n\r\nbody until close"),
    "/http10": _send(b"HTTP/1.0 200 OK\r\n\r\nbody"),
    "/two-cl": _send(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello"),
    "/cl-te": _send(
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\nhello"
    ),
    "/extra": _send(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhelloXX"),
    "/obs-fold": _send(b"HTTP/1.1 200 OK\r\nX-A: 1\r\n  2\r\nContent-Length: 5\r\n\r\nhello"),
    "/continue": _send(
        b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
    ),
    "/switch": _send(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\n\r\n"),
    "/big": _send(b"HTTP/1.1 200 OK\r\nContent-Length: 200000\r\n\r\n" + b"x" * 200000),
    "/hold": _then("hold", OK),
    # GATE-S01: лишние байты после конца сообщения (тот же recv);
    # ошибка разметки после начала передачи
    "/cl0-extra": _send(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\nJUNK"),
    "/head-extra": _send(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"),
    "/204-extra": _send(b"HTTP/1.1 204 No Content\r\n\r\nX"),
    "/304-extra": _send(b"HTTP/1.1 304 Not Modified\r\n\r\nX"),
    "/chunked-extra": _send(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\nX"
    ),
    "/length-extra-split": _send(
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhel", b"loXX", pause=0.1
    ),
    "/chunked-bad-mid": _send(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n",
        b"zz\r\nxx\r\n0\r\n\r\n",
        pause=0.1,
    ),
    "/chunked-crlf-mid": _send(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n",
        b"2\r\nokXX0\r\n\r\n",
        pause=0.1,
    ),
    "/1xx-ambiguous": _send(
        b"HTTP/1.1 100 Continue\r\n\r\n"
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nok"
    ),
    "/big2": _send(b"HTTP/1.1 200 OK\r\nContent-Length: 2097152\r\n\r\n" + b"x" * 2097152),
    "/drip-long": _drip,
    "/drip": _drip,
}


STAND_MAC = "02:00:00:00:00:01"  # loopback без ARP: MAC «стенда» подставляется (GATE-I02)


class Gate:
    """gate на 127.0.0.1: ядро, прокси и управление в потоках (как `__main__`)."""

    def __init__(
        self,
        target: str,
        *,
        limits: Limits | None = None,
        core_kw: dict[str, Any] | None = None,
        ctl_timeout_s: float = 2.0,
        before_connect: Callable[[str], None] | None = None,
        after_closed: Callable[[str], None] | None = None,
        mac_of: Callable[[str], str | None] | None = None,
    ) -> None:
        self.target = target
        self.stand_mac = STAND_MAC  # stand_mac для run/begin (GATE-I02)
        self.key = secrets.token_hex(32)
        self.core = GateCore(target, **(core_kw or {}))
        self.boot = self.core.boot  # expected_boot для run/begin (GATE-I04)
        self.proxy = Proxy(
            self.core,
            target,
            limits or Limits(d_gate_s=1.0, b_gate=64 * 1024),
            before_connect=before_connect,
            after_closed=after_closed,
            mac_of=mac_of or (lambda _ip: STAND_MAC),
        )
        self.stop = threading.Event()
        self.p_sock = socket.socket()
        self.p_sock.bind(("127.0.0.1", 0))
        self.p_sock.listen(64)
        self.c_sock = socket.socket()
        self.c_sock.bind(("127.0.0.1", 0))
        self.c_sock.listen(64)
        self.proxy_port = self.p_sock.getsockname()[1]
        self.ctl_port = self.c_sock.getsockname()[1]
        listen_proxy = f"127.0.0.1:{self.proxy_port}"
        self.ctl = Ctl(
            self.core,
            self.key.encode(),
            lambda: (
                upstream_sockets(target)
                | {
                    "downstream_sockets": downstream_sockets(listen_proxy),
                    "proxy_listening": listening(listen_proxy),
                }
            ),
            proxy=self.proxy,
            timeout_s=ctl_timeout_s,
        )
        self.threads = [
            threading.Thread(target=fn, args=(s, self.stop), daemon=True)
            for fn, s in ((self.proxy.serve, self.p_sock), (self.ctl.serve, self.c_sock))
        ]
        for t in self.threads:
            t.start()
        self.run_id: str | None = None
        self.step = 0

    def close(self) -> None:
        self.stop.set()
        for t in self.threads:  # поток приёма сам переводит прокси в DRAINING и закрывает слушатели
            t.join(5)
        self.p_sock.close()
        self.c_sock.close()

    # --- управление ---
    def call(
        self,
        method: str,
        path: str,
        body: Any = None,
        *,
        key: str | None = None,
        raw: bytes | None = None,
    ) -> tuple[int, dict[str, Any]]:
        if raw is None:
            data = b"" if body is None else json.dumps(body).encode()
            head = [f"{method} {path} HTTP/1.1", "Host: gate"]
            if key != "":
                head.append(f"X-NT-Gate-Key: {self.key if key is None else key}")
            if body is not None:
                head.append(f"Content-Length: {len(data)}")
            raw = ("\r\n".join(head) + "\r\n\r\n").encode() + data
        with socket.create_connection(("127.0.0.1", self.ctl_port), timeout=10) as s:
            s.sendall(raw)
            got = _read_all(s)[0]
        status = int(got.split(b" ", 2)[1])
        return status, json.loads(got.partition(b"\r\n\r\n")[2] or b"{}")

    def begin(self, run_id: str = "r1") -> dict[str, Any]:
        self.run_id = run_id
        code, obj = self.call(
            "POST",
            "/v1/run/begin",
            {
                "op_id": op(),
                "run_id": run_id,
                "target": self.target,
                "expected_boot": self.boot,
                "stand_mac": self.stand_mac,
            },
        )
        assert code == 200, obj
        return obj

    def permit(self, path: str, method: str = "GET", *, step: int | None = None) -> tuple[str, str]:
        """Разрешение на шаг: (токен, permit_id)."""
        token = secrets.token_hex(16)
        s = self.step if step is None else step
        self.step = max(self.step, s) + 1
        code, obj = self.call(
            "POST",
            "/v1/permit",
            {
                "op_id": op(),
                "run_id": self.run_id,
                "step": s,
                "method": method,
                "path": path,
                "token_sha256": hashlib.sha256(token.encode()).hexdigest(),
            },
        )
        assert code == 200, obj
        return token, str(obj["permit_id"])

    def permit_auth(
        self, action: str, path: str, body: bytes, **override: Any
    ) -> tuple[int, dict[str, Any], str]:
        """Разрешение действия аутентификации (T-030): (код, ответ, токен)."""
        token = secrets.token_hex(16)
        self.step += 1
        doc = {
            "op_id": op(),
            "run_id": self.run_id,
            "step": self.step,
            "method": "POST",
            "path": path,
            "token_sha256": hashlib.sha256(token.encode()).hexdigest(),
            "auth": {
                "action": action,
                "body_len": len(body),
                "body_mac": body_mac(token, body),
            },
        } | override
        code, obj = self.call("POST", "/v1/permit", doc)
        return code, obj, token

    def end(self) -> dict[str, Any]:
        code, obj = self.call("POST", "/v1/run/end", {"op_id": op(), "run_id": self.run_id})
        assert code == 200, obj
        return obj

    def state(self) -> dict[str, Any]:
        return self.call("GET", "/v1/state")[1]

    def fetch(self, run_id: str, limit: int = 3) -> Callable[[int, int | None], dict[str, Any]]:
        def f(after: int, upto: int | None) -> dict[str, Any]:
            q = f"run_id={run_id}&after={after}&limit={limit}" + (
                "" if upto is None else f"&upto={upto}"
            )
            code, obj = self.call("GET", f"/v1/ledger?{q}")
            assert code == 200, obj
            return obj

        return f

    def wait_closed(self, timeout: float = 5.0) -> dict[str, Any]:
        t = time.monotonic() + timeout
        while True:
            st = self.state()
            if st["run_state"] == "CLOSED" or time.monotonic() > t:
                return st
            time.sleep(0.02)

    def chain(self, pid: str) -> list[dict[str, Any]]:
        return [e for e in self.core.events if e.get("permit_id") == pid]

    # --- путь данных (как web-zap) ---
    def zap(
        self,
        token: str | None,
        path: str,
        method: str = "GET",
        *,
        host: str | None = None,
        url: str | None = None,
        extra: str = "",
        tail: bytes = b"",
        version: str = "HTTP/1.1",
    ) -> tuple[int | None, bytes, str]:
        """Запрос через прокси: (код или None, ответ целиком, "fin" | "rst" | "refused")."""
        lines = [f"{method} {url or f'http://{self.target}{path}'} {version}"]
        lines.append(f"Host: {self.target if host is None else host}")
        if token is not None:
            lines.append(f"X-NT-Permit: {token}")
        lines.append("Accept: */*")
        raw = ("\r\n".join(lines) + "\r\n" + extra + "\r\n").encode() + tail
        try:
            s = socket.create_connection(("127.0.0.1", self.proxy_port), timeout=10)
        except ConnectionResetError:  # RST перегрузки пришёл до чтения SO_ERROR в connect()
            return None, b"", "rst"
        except ConnectionRefusedError:  # DRAINING: слушатель закрыт, обработчик не создан
            return None, b"", "refused"
        with s:
            try:
                s.sendall(raw)
            except (ConnectionResetError, BrokenPipeError):  # RST gate раньше отправки запроса
                return None, b"", "rst"
            got, how = _read_all(s)
        code = int(got.split(b" ", 2)[1]) if got.startswith(b"HTTP/") else None
        return code, got, how


def _read_all(s: socket.socket) -> tuple[bytes, str]:
    got = b""
    while True:
        try:
            chunk = s.recv(65536)
        except ConnectionResetError:
            return got, "rst"
        if not chunk:
            return got, "fin"
        got += chunk


def op() -> str:
    return str(uuid.uuid4())
