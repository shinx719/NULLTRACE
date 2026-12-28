"""Тесты службы gate на настоящих сокетах (127.0.0.1): управление 3129, прокси 3128, стенд со
сценариями.

Только Linux (SO_LINGER, MSG_DONTWAIT, /proc/net/tcp). unittest-совместимы: `python3 -m unittest`
без pytest.
Проверяется: одноразовость разрешения (повторные и конкурентные запросы), точное сопоставление,
ветки О1–О6 с
независимым счётом стенда, гонка `run/end` с CONNECTING, потеря ответов управления и повторы
`op_id`, полный учёт
страницами, закрытие сокетов, перезапуск gate, исчерпание квот, неизменность префикса
доказательства.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import socket
import threading
import time
import unittest
from typing import Any, ClassVar

from nulltrace_webcore.gateledger import outcome, read_ledger, verify_ledger

from nulltrace_gate.core import GateCore, GateError
from nulltrace_gate.netinfo import upstream_sockets
from nulltrace_gate.proxy import Limits
from tests.harness import STAND_MAC, Gate, Stand, op


class Base(unittest.TestCase):
    limits: ClassVar[Limits | None] = None
    core_kw: ClassVar[dict[str, Any] | None] = None

    def setUp(self) -> None:
        self.stand = Stand()
        self.gate = Gate(self.stand.addr, limits=self.limits, core_kw=self.core_kw)
        self.gate.begin()

    def tearDown(self) -> None:
        self.gate.close()
        self.stand.close()

    def finish_run(self) -> list[dict[str, Any]]:
        """`run/end`, ожидание CLOSED, полное чтение страницами по 3 и проверка целостности."""
        g = self.gate
        g.end()
        st = g.wait_closed()
        self.assertEqual((st["run_state"], st["active"]), ("CLOSED", 0))
        got = read_ledger(g.fetch(str(g.run_id), 3))
        self.assertEqual(verify_ledger(got, boot=g.core.boot), [])
        return got.events

    def closed_event(self, pid: str) -> dict[str, Any]:
        evs = [
            e
            for e in self.gate.chain(pid)
            if e["ev"] in ("upstream-closed", "upstream-connect-failed")
        ]
        self.assertEqual(len(evs), 1, self.gate.chain(pid))
        return evs[0]

    def wait_stand_sockets(self) -> dict[str, int]:
        t = time.monotonic() + 3
        while True:
            s = upstream_sockets(self.stand.addr)
            if s["upstream_sockets"] == 0 or time.monotonic() > t:
                return s
            time.sleep(0.02)


class ControlTest(Base):
    def test_auth(self) -> None:
        g = self.gate
        before = len(g.core.events)
        self.assertEqual(g.call("GET", "/v1/state", key="")[0], 401)
        self.assertEqual(g.call("GET", "/v1/state", key="0" * 64)[0], 401)
        code, obj = g.call("POST", "/v1/run/end", {"op_id": op(), "run_id": "r1"}, key="x")
        self.assertEqual((code, obj["error"]), (401, "unauthorized"))
        raw = (
            f"GET /v1/state HTTP/1.1\r\nX-NT-Gate-Key: {g.key}\r\nX-NT-Gate-Key: {g.key}\r\n\r\n"
        ).encode()
        self.assertEqual(g.call("GET", "", raw=raw)[0], 401)  # ключ ровно один
        self.assertEqual(len(g.core.events), before)  # событие учёта не пишется
        st = g.state()
        self.assertEqual((st["auth_failures"], st["run_state"]), (4, "OPEN"))
        self.assertEqual(st["boot"], g.core.boot)

    def test_strict_json_and_schema(self) -> None:
        g = self.gate
        key = g.key

        def raw_post(path: str, body: bytes, extra: str = "") -> int:
            head = f"POST {path} HTTP/1.1\r\nX-NT-Gate-Key: {key}\r\n{extra}"
            return g.call(
                "", "", raw=(head + f"Content-Length: {len(body)}\r\n\r\n").encode() + body
            )[0]

        good = {"op_id": op(), "run_id": "r1"}
        self.assertEqual(
            raw_post("/v1/run/end", b'{"op_id": "a", "op_id": "b", "run_id": "r1"}'), 400
        )
        self.assertEqual(raw_post("/v1/run/end", b'{"op_id": NaN, "run_id": "r1"}'), 400)
        self.assertEqual(raw_post("/v1/run/end", json.dumps(good | {"x": 1}).encode()), 400)
        self.assertEqual(
            raw_post("/v1/run/end", json.dumps({"op_id": "1", "run_id": "r1"}).encode()), 400
        )
        self.assertEqual(raw_post("/v1/run/end", b"[" * 5000), 400)  # > 4 КиБ
        self.assertEqual(raw_post("/v1/run/end", b"\xff"), 400)
        p = {
            "op_id": op(),
            "run_id": "r1",
            "step": True,
            "method": "GET",
            "path": "/p",
            "token_sha256": "a" * 64,
        }
        self.assertEqual(raw_post("/v1/permit", json.dumps(p).encode()), 400)
        for path in ("/p?q=1", "/p#f", "p", "//h/p", "/p x"):
            p2 = p | {"step": 0, "path": path}
            code = raw_post("/v1/permit", json.dumps(p2).encode())
            self.assertIn(code, (400,), path)
        no_cl = f"POST /v1/run/end HTTP/1.1\r\nX-NT-Gate-Key: {key}\r\n\r\n".encode()
        self.assertEqual(g.call("", "", raw=no_cl)[0], 400)
        self.assertEqual(g.call("GET", "/v1/ledger?run_id=r1&after=0")[0], 400)
        self.assertEqual(g.call("GET", "/v1/ledger?run_id=r1&after=0&limit=1&limit=2")[0], 400)
        self.assertEqual(g.call("GET", "/v1/ledger?run_id=r1&after=-1&limit=1")[0], 400)
        self.assertEqual(g.call("GET", "/v1/ledger?run_id=r1&after=0&limit=201")[0], 400)
        self.assertEqual(g.call("GET", "/v1/nope")[0], 404)
        self.assertEqual(g.call("GET", "/v1/ledger?run_id=zz&after=0&limit=1")[0], 404)
        self.assertEqual(
            g.call("POST", "/v1/run/end", good)[0], 200
        )  # прежний прогон по-прежнему доступен

    def test_call_deadline(self) -> None:
        """Медленный клиент управления: соединение закрывается по сроку вызова, без ответа и без
        события."""
        self.gate.close()
        self.gate = Gate(self.stand.addr, ctl_timeout_s=0.3)
        with socket.create_connection(("127.0.0.1", self.gate.ctl_port), timeout=5) as s:
            s.sendall(b"POST /v1/run/end HTTP/1.1\r\n")
            t0 = time.monotonic()
            try:
                got = s.recv(100)
            except ConnectionResetError:
                got = b""
            self.assertLess(time.monotonic() - t0, 2.0)
        self.assertEqual(got, b"")  # без ответа: соединение закрыто по сроку
        self.assertEqual(self.gate.core.events, [])

    def test_target_mismatch_and_run_open(self) -> None:
        g = self.gate
        code, obj = g.call(
            "POST",
            "/v1/run/begin",
            {
                "op_id": op(),
                "run_id": "r2",
                "target": g.target,
                "expected_boot": g.core.boot,
                "stand_mac": STAND_MAC,
            },
        )
        self.assertEqual((code, obj["error"]), (409, "run-open"))
        g.end()
        code, obj = g.call(
            "POST",
            "/v1/run/begin",
            {
                "op_id": op(),
                "run_id": "r2",
                "target": "10.0.0.1:80",
                "expected_boot": g.core.boot,
                "stand_mac": STAND_MAC,
            },
        )
        self.assertEqual((code, obj["error"]), (409, "target-mismatch"))


class OneShotTest(Base):
    def test_full_exchange_o1(self) -> None:
        g = self.gate
        tok, pid = g.permit("/ok")
        code, body, how = g.zap(tok, "/ok")
        self.assertEqual((code, how), (200, "fin"))
        self.assertTrue(body.endswith(b"hello"))
        kinds = [e["ev"] for e in g.chain(pid)]
        self.assertEqual(
            kinds,
            [
                "permit",
                "admit",
                "upstream-connect",
                "upstream-request-sent",
                "upstream-response",
                "upstream-closed",
            ],
        )
        c = self.closed_event(pid)
        self.assertEqual((c["why"], c["complete"], c["synthetic"]), ("complete", True, None))
        self.assertEqual(c["bytes_up"], c["bytes_down"])
        self.assertEqual(g.chain(pid)[4]["framing"], "length:5")
        self.finish_run()
        self.assertEqual(self.stand.count("/ok"), 1)
        self.assertEqual(self.wait_stand_sockets()["upstream_sockets"], 0)

    def test_repeat_token_sequential(self) -> None:
        g = self.gate
        tok, _ = g.permit("/ok")
        self.assertEqual(g.zap(tok, "/ok")[0], 200)
        for _ in range(5):
            code, body, _ = g.zap(tok, "/ok")
            self.assertEqual(code, 403)
            self.assertIn(b"permit-used", body)
        self.finish_run()
        self.assertEqual(self.stand.count("/ok"), 1)

    def test_concurrent_same_token(self) -> None:
        g = self.gate
        tok, _ = g.permit("/ok")
        barrier = threading.Barrier(16)
        codes: list[int | None] = []
        lock = threading.Lock()

        def go() -> None:
            barrier.wait()
            code = g.zap(tok, "/ok")[0]
            with lock:
                codes.append(code)

        ths = [threading.Thread(target=go) for _ in range(16)]
        for t in ths:
            t.start()
        for t in ths:
            t.join(10)
        self.assertEqual(sorted(c or 0 for c in codes), [200] + [403] * 15)
        self.finish_run()
        self.assertEqual(self.stand.count("/ok"), 1)
        self.assertEqual(self.stand.connections, 1)


class MatchTest(Base):
    """Точное сопоставление target/method/path/Host: несовпадение расходует разрешение без
    обращения к стенду."""

    def test_mismatch_consumes_permit(self) -> None:
        g = self.gate
        t = g.target
        cases: list[tuple[str, dict[str, Any], str]] = [
            ("HEAD по разрешению GET", {"method": "HEAD"}, "permit-mismatch"),
            ("иной путь", {"url": f"http://{t}/other"}, "permit-mismatch"),
            ("query", {"url": f"http://{t}/ok?x=1"}, "permit-mismatch"),
            ("origin-form", {"url": "/ok"}, "permit-mismatch"),
            ("иная цель", {"url": "http://10.9.9.9:80/ok"}, "permit-mismatch"),
            ("иной Host", {"host": "evil.example"}, "bad-request"),
            ("Host дважды", {"extra": f"Host: {t}\r\n"}, "bad-request"),
            ("HTTP/1.0", {"version": "HTTP/1.0"}, "bad-request"),
            ("тело", {"extra": "Content-Length: 2\r\n", "tail": b"ab"}, "body-or-pipeline"),
            ("chunked тело", {"extra": "Transfer-Encoding: chunked\r\n"}, "body-or-pipeline"),
            ("конвейер", {"tail": b"GET /ok HTTP/1.1\r\n\r\n"}, "body-or-pipeline"),
        ]
        for name, kw, why in cases:
            with self.subTest(name):
                tok, pid = g.permit("/ok")
                code, body, _ = g.zap(tok, "/ok", **kw)
                self.assertEqual(code, 403, name)
                self.assertIn(why.encode(), body)
                self.assertEqual(g.core.permits[pid]["state"], "DENIED")
                self.assertEqual(
                    g.zap(tok, "/ok")[0], 403
                )  # верный запрос после расходования — отказ
        self.finish_run()
        self.assertEqual(self.stand.connections, 0)

    def test_unbound(self) -> None:
        g = self.gate
        tok, _ = g.permit("/ok")
        self.assertEqual(g.zap(None, "/ok")[0], 403)
        self.assertEqual(g.zap("unknown-token", "/ok")[0], 403)
        self.assertEqual(g.zap(tok, "/ok", extra=f"X-NT-Permit: {tok}\r\n")[0], 403)  # токен дважды
        with socket.create_connection(("127.0.0.1", g.proxy_port), timeout=5) as s:
            s.sendall(b"GET\r\n\r\n")
            self.assertTrue(s.recv(100).startswith(b"HTTP/1.1 400"))
        self.assertEqual(g.state()["unbound_denies"], 4)
        self.assertEqual(
            g.zap(tok, "/ok")[0], 200
        )  # разрешение не израсходовано отказами без токена
        self.finish_run()
        self.assertEqual(self.stand.count("/ok"), 1)


# (путь, метод, код ZAP или None, способ закрытия ZAP, why, complete, есть ли upstream-response,
# synthetic, исход)
BRANCHES: list[tuple[str, str, int | None, str, str, bool, bool, int | None, str]] = [
    ("/ok", "GET", 200, "fin", "complete", True, True, None, "O1"),
    ("/split", "GET", 200, "fin", "complete", True, True, None, "O1"),
    ("/chunked", "GET", 200, "fin", "complete", True, True, None, "O1"),
    ("/head", "HEAD", 200, "fin", "complete", True, True, None, "O1"),
    ("/continue", "GET", 100, "fin", "complete", True, True, None, "O1"),
    ("/real502", "GET", 502, "fin", "complete", True, True, None, "O1"),
    ("/hold", "GET", 200, "fin", "complete", True, True, None, "O1"),
    ("/rst-before", "GET", 502, "fin", "upstream-reset", False, False, 502, "O3"),
    ("/fin-before", "GET", 502, "fin", "upstream-fin", False, False, 502, "O3"),
    ("/fin-length", "GET", 200, "fin", "upstream-fin", False, True, None, "O4"),
    ("/fin-chunked", "GET", 200, "fin", "upstream-fin", False, True, None, "O4"),
    ("/rst-mid", "GET", 200, "rst", "upstream-reset", False, True, None, "O4"),
    ("/until-close", "GET", 200, "fin", "upstream-fin", False, True, None, "O4"),
    ("/http10", "GET", 200, "fin", "upstream-fin", False, True, None, "O4"),
    ("/two-cl", "GET", 200, "fin", "upstream-fin", False, True, None, "O4"),
    ("/cl-te", "GET", 200, "fin", "upstream-fin", False, True, None, "O4"),
    ("/obs-fold", "GET", 200, "fin", "upstream-fin", False, True, None, "O4"),
    ("/switch", "GET", 101, "fin", "upstream-fin", False, True, None, "O4"),
    ("/extra", "GET", 200, "rst", "framing-error", False, True, None, "O4"),
    ("/drip", "GET", 200, "rst", "deadline", False, True, None, "O4"),
    ("/big", "GET", 200, "rst", "max-bytes", False, True, None, "O4"),
]


class BranchTest(Base):
    """Ветки О1–О4 (О2 — ниже): учёт gate, код и закрытие для ZAP, счёт стенда — ровно 1."""

    limits: ClassVar[Limits | None] = Limits(d_gate_s=1.0, b_gate=64 * 1024)

    def test_branches(self) -> None:
        g = self.gate
        for path, method, code, how, why, complete, has_resp, synthetic, label in BRANCHES:
            with self.subTest(f"{label} {path}"):
                tok, pid = g.permit(path, method)
                got_code, got, got_how = g.zap(tok, path, method)
                self.assertEqual(got_code, code, (path, got[:80]))
                if code is not None and how == "fin" and complete:
                    self.assertEqual(got_how, "fin", path)
                c = self.closed_event(pid)
                self.assertEqual(
                    (c["why"], c["complete"], c["synthetic"]), (why, complete, synthetic), c
                )
                kinds = [e["ev"] for e in g.chain(pid)]
                self.assertEqual("upstream-response" in kinds, has_resp, kinds)
                if complete:
                    self.assertEqual(c["bytes_up"], c["bytes_down"])
                if synthetic is not None:
                    self.assertEqual(c["bytes_down"], 0)
                self.assertEqual(self.stand.count(path), 1, path)
                self.assertEqual(g.zap(tok, path, method)[0], 403)  # повтор — без соединения
                self.assertEqual(self.stand.count(path), 1, path)
        self.finish_run()
        self.assertEqual(self.stand.connections, len(BRANCHES))
        self.assertEqual(self.wait_stand_sockets()["upstream_sockets"], 0)

    def test_framing_labels(self) -> None:
        g = self.gate
        want = {
            "/until-close": "ambiguous:until-close",
            "/two-cl": "ambiguous:content-length-multiple",
            "/chunked": "chunked",
            "/head": "none",
            "/switch": "ambiguous:101",
        }
        for path, label in want.items():
            tok, pid = g.permit(path, "HEAD" if path == "/head" else "GET")
            g.zap(tok, path, "HEAD" if path == "/head" else "GET")
            resp = [e for e in g.chain(pid) if e["ev"] == "upstream-response"]
            self.assertEqual(resp[0]["framing"], label)
        self.finish_run()

    def test_stand_down_o2(self) -> None:
        g = self.gate
        self.stand.close()
        tok, pid = g.permit("/ok")
        code, _, _ = g.zap(tok, "/ok")
        self.assertEqual(code, 502)
        c = self.closed_event(pid)
        self.assertEqual(
            (c["ev"], c["cls"], c["synthetic"]), ("upstream-connect-failed", "refused", 502)
        )
        self.assertNotIn("upstream-connect", [e["ev"] for e in g.chain(pid)])
        self.finish_run()


class RunEndRaceTest(Base):
    def test_run_end_while_connecting(self) -> None:
        self.gate.close()
        hold, entered = threading.Event(), threading.Event()

        def pause(_pid: str) -> None:
            entered.set()
            hold.wait(5)

        self.gate = g = Gate(self.stand.addr, before_connect=pause)
        g.begin()
        tok, _pid = g.permit("/ok")
        res: list[int | None] = []
        t = threading.Thread(target=lambda: res.append(g.zap(tok, "/ok")[0]))
        t.start()
        self.assertTrue(entered.wait(5))
        end = g.end()
        self.assertEqual((end["run_state"], end["active"]), ("CLOSING", 1))
        st = g.state()
        self.assertEqual((st["run_state"], st["active"]), ("CLOSING", 1))
        tok2 = "never-issued"
        self.assertEqual(g.zap(tok2, "/ok")[0], 403)
        hold.set()
        t.join(10)
        self.assertEqual(res, [200])
        st = g.wait_closed()
        self.assertEqual((st["run_state"], st["active"]), ("CLOSED", 0))
        evs = read_ledger(g.fetch("r1", 2)).events
        order = [
            e["ev"]
            for e in evs
            if e["ev"] in ("admit", "run-end", "upstream-connect", "upstream-closed", "run-closed")
        ]
        self.assertEqual(
            order, ["admit", "run-end", "upstream-connect", "upstream-closed", "run-closed"]
        )
        self.assertEqual(verify_ledger(read_ledger(g.fetch("r1", 3)), boot=g.core.boot), [])
        code, obj = g.call(
            "POST",
            "/v1/permit",
            {
                "op_id": op(),
                "run_id": "r1",
                "step": 9,
                "method": "GET",
                "path": "/ok",
                "token_sha256": "b" * 64,
            },
        )
        self.assertEqual((code, obj["error"]), (409, "run-closed"))
        self.assertEqual(g.zap(tok, "/ok")[2], "refused")  # CLOSED → DRAINING
        self.assertEqual(self.stand.count("/ok"), 1)

    def test_run_end_before_admit(self) -> None:
        g = self.gate
        tok, pid = g.permit("/ok")
        g.end()
        self.assertEqual(g.zap(tok, "/ok")[2], "refused")  # CLOSED → DRAINING
        self.assertEqual(g.core.permits[pid]["state"], "REVOKED")
        g.begin("r2")  # новый прогон: прежнее разрешение не переиспользуется
        code, body, _ = g.zap(tok, "/ok")
        self.assertEqual(code, 403)
        self.assertIn(b"run-closed", body)
        g.run_id = "r1"
        self.assertEqual(self.stand.connections, 0)
        self.assertEqual(verify_ledger(read_ledger(g.fetch("r1", 3)), boot=g.core.boot), [])


class RecoveryTest(Base):
    """Потеря ответов управления: повтор с тем же `op_id` — тот же результат без нового действия."""

    def lost(self, path: str, body: dict[str, Any]) -> None:
        """Запрос отправлен, соединение закрыто до чтения ответа (ответ потерян)."""
        data = json.dumps(body).encode()
        raw = (
            f"POST {path} HTTP/1.1\r\nX-NT-Gate-Key: {self.gate.key}\r\n"
            f"Content-Length: {len(data)}\r\n\r\n"
        ).encode() + data
        with socket.create_connection(("127.0.0.1", self.gate.ctl_port), timeout=5) as s:
            s.sendall(raw)
        time.sleep(0.05)

    def test_lost_responses_and_op_id(self) -> None:
        g = self.gate
        o = op()
        body = {
            "op_id": o,
            "run_id": "r1",
            "step": 0,
            "method": "GET",
            "path": "/ok",
            "token_sha256": "c" * 64,
        }
        self.lost("/v1/permit", body)
        code, a = g.call("POST", "/v1/permit", body)
        code2, b = g.call("POST", "/v1/permit", body)
        self.assertEqual((code, code2, a["permit_id"]), (200, 200, b["permit_id"]))
        self.assertEqual(
            g.call("POST", "/v1/permit", body | {"path": "/x"})[1]["error"], "op-conflict"
        )
        self.assertEqual(
            g.call("POST", "/v1/permit", body | {"op_id": op()})[1]["error"], "step-exists"
        )
        rv = {"op_id": op(), "run_id": "r1", "permit_id": a["permit_id"]}
        self.lost("/v1/revoke", rv)
        self.assertEqual(g.call("POST", "/v1/revoke", rv)[1]["state"], "REVOKED")
        self.assertEqual(g.call("POST", "/v1/revoke", rv | {"op_id": op()})[1]["state"], "REVOKED")
        end = {"op_id": op(), "run_id": "r1"}
        self.lost("/v1/run/end", end)
        e1 = g.call("POST", "/v1/run/end", end)[1]
        e2 = g.call("POST", "/v1/run/end", end | {"op_id": op()})[1]
        self.assertEqual(e1["rseq_end"], e2["rseq_end"])
        self.assertEqual(
            g.call("POST", "/v1/permit", body)[1]["state"], "REVOKED"
        )  # повтор после run/end
        begin = {
            "op_id": op(),
            "run_id": "r2",
            "target": g.target,
            "expected_boot": g.core.boot,
            "stand_mac": STAND_MAC,
        }
        self.lost("/v1/run/begin", begin)
        b1 = g.call("POST", "/v1/run/begin", begin)
        self.assertEqual((b1[0], b1[1]["rseq_begin"]), (200, 1))
        kinds = [e["ev"] for e in g.core.events if e["run_id"] == "r1"]
        self.assertEqual(kinds.count("permit"), 1)
        self.assertEqual(kinds.count("revoke"), 1)
        self.assertEqual(kinds.count("run-end"), 1)
        self.assertEqual(verify_ledger(read_ledger(g.fetch("r1", 2)), boot=g.core.boot), [])

    def test_concurrent_same_op_id(self) -> None:
        g = self.gate
        body = {
            "op_id": op(),
            "run_id": "r1",
            "step": 0,
            "method": "GET",
            "path": "/ok",
            "token_sha256": "d" * 64,
        }
        out: list[str] = []
        lock = threading.Lock()

        def go() -> None:
            pid = g.call("POST", "/v1/permit", body)[1]["permit_id"]
            with lock:
                out.append(pid)

        ths = [threading.Thread(target=go) for _ in range(8)]
        for t in ths:
            t.start()
        for t in ths:
            t.join(10)
        self.assertEqual(len(set(out)), 1)
        self.assertEqual(len(out), 8)


class LedgerTest(Base):
    core_kw: ClassVar[dict[str, Any] | None] = {"max_deny_events": 4}

    def test_full_ledger_pages_and_prefix_immutable(self) -> None:
        g = self.gate
        tok, _ = g.permit("/ok")
        g.zap(tok, "/ok")
        for _ in range(10):
            g.zap(tok, "/ok")  # 4 отдельных отказа + агрегат
        tok2, _ = g.permit("/fin-before")
        g.zap(tok2, "/fin-before")
        evs = self.finish_run()
        n = next(e["rseq"] for e in evs if e["ev"] == "run-closed")
        ref = evs[:n]
        stop = threading.Event()

        def spam() -> None:  # после CLOSED прокси не принимает: отказы — прямо в ядро
            while not stop.is_set():
                with contextlib.suppress(GateError):
                    g.core.admit(tok, "GET", f"http://{g.target}/ok")

        ths = [threading.Thread(target=spam) for _ in range(3)]
        for t in ths:
            t.start()
        try:
            for k in range(15):
                got = read_ledger(g.fetch("r1", 1 + k % 4))
                self.assertEqual(verify_ledger(got, boot=g.core.boot), [], k)
                self.assertEqual(
                    got.events[:n], ref
                )  # count/why/open/closed_by диапазона не меняются
                self.assertTrue(
                    all(e["open"] for e in got.events[n:] if e["ev"] == "deny-aggregate")
                )
                bad = read_ledger(lambda after, upto: g.fetch("r1", 2)(after, None))
                problems = verify_ledger(bad, boot=g.core.boot)
                if problems:  # граница не соблюдается клиентом: не COMPLETED
                    self.assertEqual(outcome(problems, sent_with_permit=True), "UNPROVEN")
        finally:
            stop.set()
            for t in ths:
                t.join(10)
        self.assertEqual(self.stand.count("/ok"), 1)
        self.assertGreater(g.state()["deny_total"], 10)

    def test_ledger_bounds_via_api(self) -> None:
        g = self.gate
        self.finish_run()
        self.assertEqual(
            g.call("GET", "/v1/ledger?run_id=r1&after=0&limit=5&upto=99")[1]["error"], "bad-upto"
        )
        self.assertEqual(
            g.call("GET", "/v1/ledger?run_id=r1&after=9&limit=5&upto=3")[1]["error"], "bad-after"
        )
        page = g.call("GET", "/v1/ledger?run_id=r1&after=0&limit=2&upto=3")[1]
        self.assertEqual((page["next"], page["bound"], page["final"]), (2, 3, True))


class LifecycleTest(Base):
    def test_restart_new_boot(self) -> None:
        """Перезапуск gate: новый `boot`, пустые разрешения и учёт; старый токен — без обращения."""
        g = self.gate
        tok, _ = g.permit("/ok")
        old_boot = g.core.boot
        g.close()
        self.gate = g2 = Gate(self.stand.addr)
        self.assertNotEqual(g2.state()["boot"], old_boot)
        self.assertEqual(g2.state()["run_id"], None)
        self.assertEqual(
            g2.call("GET", "/v1/ledger?run_id=r1&after=0&limit=1")[1]["error"], "run-unknown"
        )
        self.assertEqual(g2.zap(tok, "/ok")[2], "refused")  # прогона нет — DRAINING
        g2.begin()
        self.assertEqual(g2.zap(tok, "/ok")[0], 403)
        self.assertEqual(self.stand.connections, 0)

    def test_quota_exhaustion_fail_closed(self) -> None:
        self.gate.close()
        self.gate = g = Gate(
            self.stand.addr,
            core_kw={"max_steps": 2, "max_runs": 2, "mandatory_capacity": 3 + 7 * 2},
        )
        g.begin("q1")
        g.permit("/ok")
        code, obj = g.call(
            "POST",
            "/v1/permit",
            {
                "op_id": op(),
                "run_id": "q1",
                "step": 5,
                "method": "GET",
                "path": "/ok",
                "token_sha256": "e" * 64,
            },
        )
        self.assertEqual((code, obj["error"]), (409, "permit-open"))
        g.end()
        g.begin("q2")
        g.permit("/ok", step=0)
        g.call("POST", "/v1/revoke", {"op_id": op(), "run_id": "q2", "permit_id": "p2"})
        g.permit("/ok", step=1)
        g.call("POST", "/v1/revoke", {"op_id": op(), "run_id": "q2", "permit_id": "p3"})
        code, obj = g.call(
            "POST",
            "/v1/permit",
            {
                "op_id": op(),
                "run_id": "q2",
                "step": 2,
                "method": "GET",
                "path": "/ok",
                "token_sha256": "f" * 64,
            },
        )
        self.assertEqual((code, obj["error"]), (409, "steps-limit"))
        g.end()
        code, obj = g.call(
            "POST",
            "/v1/run/begin",
            {
                "op_id": op(),
                "run_id": "q3",
                "target": g.target,
                "expected_boot": g.core.boot,
                "stand_mac": STAND_MAC,
            },
        )
        self.assertEqual((code, obj["error"]), (409, "runs-limit"))
        self.assertEqual(self.stand.connections, 0)

    def test_ledger_full_before_permit(self) -> None:
        self.gate.close()
        self.gate = g = Gate(self.stand.addr, core_kw={"mandatory_capacity": 3 + 7})
        g.begin("f1")
        _tok, pid = g.permit("/ok")
        g.call("POST", "/v1/revoke", {"op_id": op(), "run_id": "f1", "permit_id": pid})
        code, obj = g.call(
            "POST",
            "/v1/permit",
            {
                "op_id": op(),
                "run_id": "f1",
                "step": 1,
                "method": "GET",
                "path": "/ok",
                "token_sha256": "9" * 64,
            },
        )
        self.assertEqual((code, obj["error"]), (507, "ledger-full"))
        self.assertEqual(self.stand.connections, 0)

    def test_overload_rejected_without_admit(self) -> None:
        self.gate.close()
        self.gate = g = Gate(self.stand.addr, limits=Limits(max_conns=2, head_timeout_s=2.0))
        g.begin()
        tok, pid = g.permit("/ok")
        idle = [socket.create_connection(("127.0.0.1", g.proxy_port)) for _ in range(2)]
        time.sleep(0.2)
        code, _, how = g.zap(tok, "/ok")
        self.assertEqual((code, how), (None, "rst"))
        self.assertEqual(g.core.permits[pid]["state"], "ISSUED")
        for s in idle:
            s.close()
        time.sleep(0.3)
        self.assertEqual(g.zap(tok, "/ok")[0], 200)
        self.assertGreaterEqual(g.proxy.overload, 1)

    def test_sockets_and_fds_released(self) -> None:
        """Все ветки закрывают оба сокета: число дескрипторов процесса возвращается к исходному."""
        g = self.gate
        tok, _ = g.permit("/ok")
        g.zap(tok, "/ok")
        time.sleep(0.2)
        base = len(os.listdir("/proc/self/fd"))
        for path, method, *_ in BRANCHES:
            t, _ = g.permit(path, method)
            g.zap(t, path, method)
            g.zap(t, path, method)
        self.finish_run()
        deadline = time.monotonic() + 5
        while len(os.listdir("/proc/self/fd")) > base and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertLessEqual(len(os.listdir("/proc/self/fd")), base)
        st = g.state()
        self.assertEqual((st["active"], st["permits_open"], st["upstream_sockets"]), (0, 0, 0))

    def test_no_secrets_in_output(self) -> None:
        """Журнал службы не содержит токенов, тел и значений заголовков."""
        g = self.gate
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            tok, _ = g.permit("/ok")
            g.zap(tok, "/ok", extra="Cookie: secret-cookie-value\r\n")
            g.zap(tok, "/ok")
            g.call("GET", "/v1/state", key="wrong")
        out = buf.getvalue() + json.dumps(g.core.events)
        for needle in (tok, "hello", "secret-cookie-value", g.key, "wrong"):
            self.assertNotIn(needle, out)


class PeerMacTest(unittest.TestCase):
    """GATE-I02: сосед соединения со стендом сверяется с MAC билета до отправки байтов HTTP."""

    def go(self, mac: str | None) -> tuple[Gate, Stand, str, int | None, bytes]:
        stand = Stand()
        g = Gate(stand.addr, mac_of=lambda _ip: mac)
        self.addCleanup(stand.close)
        self.addCleanup(g.close)
        g.begin()
        tok, pid = g.permit("/ok")
        code, got, _ = g.zap(tok, "/ok")
        return g, stand, pid, code, got

    def check_refused(self, mac: str | None) -> None:
        g, stand, pid, code, got = self.go(mac)
        self.assertEqual(code, 502)
        self.assertIn(b"X-NT-Gate: peer-mac", got)
        time.sleep(0.2)
        self.assertEqual(stand.requests, [])  # ни одного HTTP-запроса стенду
        kinds = [e["ev"] for e in g.chain(pid)]
        self.assertNotIn("upstream-request-sent", kinds)
        connect = [e for e in g.chain(pid) if e["ev"] == "upstream-connect"]
        self.assertEqual([e["peer_mac"] for e in connect], [mac])
        closed = [e for e in g.chain(pid) if e["ev"] == "upstream-closed"]
        self.assertEqual(
            [(e["why"], e["complete"], e["bytes_up"], e["synthetic"]) for e in closed],
            [("peer-mac", False, 0, 502)],
        )
        g.end()
        st = g.wait_closed()
        self.assertEqual((st["run_state"], st["active"]), ("CLOSED", 0))
        got_ledger = read_ledger(g.fetch(str(g.run_id), 3))
        self.assertEqual(verify_ledger(got_ledger, boot=g.core.boot), [])

    def test_other_mac_sends_nothing(self) -> None:
        self.check_refused("02:00:00:00:00:99")  # стенд заменён с сохранением IP

    def test_unknown_mac_sends_nothing(self) -> None:
        self.check_refused(None)  # записи ARP нет / недостоверна — fail-closed

    def test_ticket_mac_passes(self) -> None:
        _g, stand, _pid, code, _ = self.go(STAND_MAC)
        self.assertEqual((code, stand.count("/ok")), (200, 1))

    def test_bad_stand_mac_is_refused_before_state_change(self) -> None:
        stand = Stand()
        g = Gate(stand.addr)
        self.addCleanup(stand.close)
        self.addCleanup(g.close)
        base = {"run_id": "r1", "target": g.target, "expected_boot": g.core.boot}
        for bad in (
            None,
            "",
            "02:00:00:00:00",
            "02:00:00:00:00:0G",
            "02:00:00:00:00:0A",
            "00:00:00:00:00:00",
            "01:00:5e:00:00:01",
            5,
        ):
            body = base | {"op_id": op()} | ({} if bad is None else {"stand_mac": bad})
            code, obj = g.call("POST", "/v1/run/begin", body)
            self.assertEqual((code, obj.get("error")), (400, "bad-request"), bad)
        st = g.state()
        self.assertEqual((st["run_id"], st["proxy_mode"]), (None, "DRAINING"))


class ConfigTest(unittest.TestCase):
    def test_endpoint_and_key(self) -> None:
        import tempfile
        from pathlib import Path

        from nulltrace_gate.__main__ import ConfigError, endpoint, read_key

        self.assertEqual(endpoint("172.30.0.10:8080", "T"), ("172.30.0.10", 8080))
        for bad in (
            "0.0.0.0:80",
            "172.30.0.010:80",
            "172.30.0.10:080",
            "172.30.0.10",
            "host:80",
            "8.8.8.8:80",
            "172.30.0.10:0",
            "172.30.0.10:70000",
        ):
            with self.assertRaises(ConfigError, msg=bad):
                endpoint(bad, "T")
        with self.assertRaises(ConfigError):
            endpoint("0.0.0.0:3128", "L", listen=True)
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "k"
            p.write_text("a" * 64 + "\n")
            self.assertEqual(read_key(p), b"a" * 64)
            p.write_text("short")
            with self.assertRaises(ConfigError):
                read_key(p)
            with self.assertRaises(ConfigError):
                read_key(Path(d) / "missing")

    def test_core_target_is_exact(self) -> None:
        core = GateCore("172.30.0.10:8080")
        self.assertEqual(core.run_begin(op(), "r", "172.30.0.10:8080")["rseq_begin"], 1)


if __name__ == "__main__":
    unittest.main()
