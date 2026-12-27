"""Управляющий API gate (§28.7.3): только `ctl-net`:3129, исполнитель — единственный клиент.

HTTP/1.1, одно соединение — один запрос, `Connection: close`; весь вызов (заголовок и тело) — со
сроком 2 с.
Аутентификация — ровно один заголовок `X-NT-Gate-Key`, сравнение `hmac.compare_digest` с
`gate_key`; нет ключа
или он неверен — 401 до чтения тела, событие учёта не пишется, счётчик `auth_failures`. Тело
изменяющих вызовов —
строгий JSON (`loads_strict`: без повторов ключей и нечисловых констант) ≤ 4 КиБ, точный набор
ключей и типы.
Ответ — JSON ≤ 1 МиБ, всегда с `boot`.
"""

from __future__ import annotations

import hmac
import json
import re
import socket
import threading
import time
import uuid
from collections.abc import Callable
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from nulltrace_webcore.protocol import loads_strict

from nulltrace_gate.core import (
    AUTH_ACTIONS,
    MAX_AUTH_BODY,
    GateCore,
    GateError,
    LedgerFullError,
)
from nulltrace_gate.http1 import SILENT, RequestError, parse_request, read_head, rst, send_response
from nulltrace_gate.proxy import Proxy, log

CALL_TIMEOUT_S = 2.0
MAX_BODY = 4 * 1024
MAX_RESPONSE = 1024 * 1024
MAX_CONNS = 8
_MAC = re.compile(r"^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$")
_RUN_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_SHA = re.compile(r"^[0-9a-f]{64}$")
_PERMIT_ID = re.compile(r"^p[1-9][0-9]{0,8}$")
_UINT = re.compile(r"^(0|[1-9][0-9]{0,8})$")


def quiesced(st: dict[str, Any]) -> bool:
    """GATE-S02: gate прекратил приём и неактивен. Вычисляется под блокировкой прокси, в которой
    прокси
    решает о создании обработчика: после `true` новый обработчик возникнуть не может до `run/begin`
    (прокси в DRAINING, слушатель закрыт). Условия: прогона нет или он CLOSED; DRAINING; слушающих
    сокетов прокси нет (`/proc`); допущенных операций, открытых разрешений, сокетов к стенду,
    принятых
    соединений web-zap и обработчиков прокси нет. Нет `/proc` (`−1`) — `false` (fail-closed)."""
    return (
        st.get("run_state") in (None, "CLOSED")
        and st.get("proxy_mode") == "DRAINING"
        and st.get("proxy_listening") == 0
        and st.get("active") == 0
        and st.get("permits_open") == 0
        and st.get("upstream_sockets") == 0
        and st.get("downstream_sockets") == 0
        and st.get("proxy_handlers") == 0
    )


class BadRequestError(Exception):
    pass


def _op_id(v: Any) -> str:
    if not isinstance(v, str):
        raise BadRequestError("op_id")
    try:
        ok = str(uuid.UUID(v)) == v
    except ValueError:
        ok = False
    if not ok:
        raise BadRequestError("op_id")
    return v


def _match(v: Any, rx: re.Pattern[str], name: str) -> str:
    if not isinstance(v, str) or not rx.match(v):
        raise BadRequestError(name)
    return v


def _stand_mac(v: Any) -> str:
    """GATE-I02: MAC стенда из билета — строчные hex через двоеточие, не нулевой и не групповой."""
    mac = _match(v, _MAC, "stand_mac")
    if mac == "00:00:00:00:00:00" or int(mac[:2], 16) & 1:
        raise BadRequestError("stand_mac")
    return mac


def _str(v: Any, name: str, limit: int) -> str:
    if not isinstance(v, str) or not 0 < len(v) <= limit:
        raise BadRequestError(name)
    return v


def _auth(v: Any) -> dict[str, Any]:
    """T-030 §2: действие аутентификации — точный набор полей."""
    if not isinstance(v, dict) or set(v) != {"action", "body_len", "body_mac"}:
        raise BadRequestError("auth")
    if v["action"] not in AUTH_ACTIONS:
        raise BadRequestError("auth")
    if type(v["body_len"]) is not int or not 0 <= v["body_len"] <= MAX_AUTH_BODY:
        raise BadRequestError("auth")
    _match(v["body_mac"], _SHA, "auth")
    return dict(v)


def _body(doc: Any, keys: set[str]) -> dict[str, Any]:
    if not isinstance(doc, dict) or set(doc) != keys:
        raise BadRequestError("keys")
    return doc


class Ctl:
    def __init__(
        self,
        core: GateCore,
        key: bytes,
        sockets: Callable[[], dict[str, int]],
        *,
        proxy: Proxy,
        timeout_s: float = CALL_TIMEOUT_S,
        max_conns: int = MAX_CONNS,
    ) -> None:
        self.core, self.key, self.sockets, self.timeout_s = core, key, sockets, timeout_s
        self.proxy = proxy
        self.slots = threading.BoundedSemaphore(max_conns)
        self.lock = threading.Lock()
        self.auth_failures = 0
        self.overload = 0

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
                rst(c)
                continue
            threading.Thread(target=self.handle, args=(c,), daemon=True).start()

    def handle(self, c: socket.socket) -> None:
        try:
            self._handle(c, time.monotonic() + self.timeout_s)
        except Exception as e:  # сбой обработчика не оставляет сокет открытым
            log(ev="handler-error", where="ctl", err=type(e).__name__)
        finally:
            if c.fileno() != -1:
                rst(c)
            self.slots.release()

    def _reply(self, c: socket.socket, code: int, obj: dict[str, Any], deadline: float) -> None:
        body = json.dumps(
            {"boot": self.core.boot, **obj}, ensure_ascii=False, sort_keys=True
        ).encode()
        if len(body) > MAX_RESPONSE:
            code, body = 500, json.dumps({"boot": self.core.boot, "error": "too-large"}).encode()
        send_response(
            c,
            code,
            body,
            content_type="application/json",
            timeout=max(deadline - time.monotonic(), 0.01),
        )
        c.close()

    def _handle(self, c: socket.socket, deadline: float) -> None:
        try:
            head, extra = read_head(c, deadline)
            req = parse_request(head, extra)
        except RequestError as e:
            if e.reason not in SILENT:
                self._reply(c, 400, {"error": "bad-request"}, deadline)
            return
        keys = req.values("X-NT-Gate-Key")
        if len(keys) != 1 or not hmac.compare_digest(keys[0].encode("latin-1"), self.key):
            with self.lock:
                self.auth_failures += 1
            self._reply(c, 401, {"error": "unauthorized"}, deadline)
            return
        try:
            code, obj = self._dispatch(c, req.method, req.version, req.target, req, deadline)
        except BadRequestError as e:
            code, obj = 400, {"error": "bad-request", "field": str(e)}
        except GateError as e:
            code, obj = e.code, {"error": e.reason}
        except LedgerFullError:
            code, obj = 500, {"error": "ledger-broken"}
        self._reply(c, code, obj, deadline)

    def _read_body(self, c: socket.socket, req: Any, deadline: float) -> Any:
        if req.values("Transfer-Encoding"):
            raise BadRequestError("transfer-encoding")
        cl = req.values("Content-Length")
        if len(cl) != 1 or not _UINT.match(cl[0]) or int(cl[0]) > MAX_BODY:
            raise BadRequestError("content-length")
        n = int(cl[0])
        data = bytes(req.extra)
        while len(data) < n:
            left = deadline - time.monotonic()
            if left <= 0:
                raise BadRequestError("timeout")
            c.settimeout(left)
            try:
                chunk = c.recv(n - len(data))
            except OSError:
                raise BadRequestError("timeout") from None
            if not chunk:
                raise BadRequestError("eof")
            data += chunk
        if len(data) != n:
            raise BadRequestError("pipeline")
        try:
            return loads_strict(data.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise BadRequestError("json") from None

    def _dispatch(
        self, c: socket.socket, method: str, version: str, target: str, req: Any, deadline: float
    ) -> tuple[int, dict[str, Any]]:
        if version != "HTTP/1.1":
            raise BadRequestError("version")
        url = urlsplit(target)
        if target.startswith("//") or url.scheme or url.netloc or url.fragment:
            raise BadRequestError("target")
        core = self.core
        if method == "GET":
            if req.extra or req.values("Content-Length") or req.values("Transfer-Encoding"):
                raise BadRequestError("body")
            if url.path == "/v1/state" and not url.query:
                return 200, self.state()
            if url.path == "/v1/ledger":
                q = self._query(url.query)
                return 200, core.ledger(q["run_id"], q["after"], q["limit"], q.get("upto"))
            return 404, {"error": "not-found"}
        if method != "POST" or url.query:
            return 405 if method != "POST" else 404, {"error": "not-found"}
        routes = {"/v1/run/begin", "/v1/permit", "/v1/revoke", "/v1/run/end"}
        if url.path not in routes:
            return 404, {"error": "not-found"}
        doc = self._read_body(c, req, deadline)
        if url.path == "/v1/run/begin":
            d = _body(doc, {"op_id", "run_id", "target", "expected_boot", "stand_mac"})
            args = (
                _op_id(d["op_id"]),
                _match(d["run_id"], _RUN_ID, "run_id"),
                _str(d["target"], "target", 64),
                _stand_mac(d["stand_mac"]),
            )
            # GATE-I04: билет прежней загрузки gate не открывает прогон в новой — сверка до
            # любого изменения состояния (слушатель, прогон, кэш op_id, учёт).
            if _str(d["expected_boot"], "expected_boot", 64) != core.boot:
                return 409, {"error": "boot-mismatch"}
            with self.proxy.lock:  # выход из DRAINING и открытие прогона — атомарно для приёма
                try:
                    self.proxy.resume_locked()
                except OSError:
                    return 503, {"error": "proxy-unavailable"}
                try:
                    return 200, core.run_begin(*args)
                finally:  # отказ или повтор op_id закрытого прогона — снова DRAINING
                    self.proxy.drain_if_idle_locked()
        if url.path == "/v1/permit":
            keys = {"op_id", "run_id", "step", "method", "path", "token_sha256"}
            with_auth = isinstance(doc, dict) and "auth" in doc
            d = _body(doc, keys | {"auth"} if with_auth else keys)
            step = d["step"]
            if not isinstance(step, int) or isinstance(step, bool) or not 0 <= step < 1_000_000:
                raise BadRequestError("step")
            return 200, core.permit(
                _op_id(d["op_id"]),
                _match(d["run_id"], _RUN_ID, "run_id"),
                step,
                _str(d["method"], "method", 8),
                _str(d["path"], "path", 2048),
                _match(d["token_sha256"], _SHA, "token_sha256"),
                _auth(d["auth"]) if with_auth else None,
            )
        if url.path == "/v1/revoke":
            d = _body(doc, {"op_id", "run_id", "permit_id"})
            return 200, core.revoke(
                _op_id(d["op_id"]),
                _match(d["run_id"], _RUN_ID, "run_id"),
                _match(d["permit_id"], _PERMIT_ID, "permit_id"),
            )
        d = _body(doc, {"op_id", "run_id"})
        res = core.run_end(_op_id(d["op_id"]), _match(d["run_id"], _RUN_ID, "run_id"))
        with self.proxy.lock:
            self.proxy.drain_if_idle_locked()
        return 200, res

    def state(self) -> dict[str, Any]:
        """`/v1/state`: снимок под блокировкой прокси (атомарно с решением о приёме)."""
        with self.proxy.lock:
            self.proxy.drain_if_idle_locked()
            st = self.core.state() | self.sockets()
            st |= {
                "auth_failures": self.auth_failures,
                "proxy_mode": self.proxy.mode,
                "proxy_handlers": self.proxy.handlers,
                "drain_rejects": self.proxy.drain_rejects,
            }
            return st | {"quiesced": quiesced(st)}

    @staticmethod
    def _query(query: str) -> dict[str, Any]:
        try:
            pairs = parse_qsl(query, keep_blank_values=True, strict_parsing=True)
        except ValueError:
            raise BadRequestError("query") from None
        names = [k for k, _ in pairs]
        if len(set(names)) != len(names) or not {"run_id", "after", "limit"} <= set(names) <= {
            "run_id",
            "after",
            "limit",
            "upto",
        }:
            raise BadRequestError("query")
        q: dict[str, Any] = dict(pairs)
        _match(q["run_id"], _RUN_ID, "run_id")
        for k in ("after", "limit", "upto"):
            if k in q:
                if not _UINT.match(q[k]):
                    raise BadRequestError(k)
                q[k] = int(q[k])
        return q
