"""Checkpoint изолированной службы: GATE-S01 (строгая классификация), GATE-S02 (завершение операций,
`quiesced`), GATE-S03 (неверный запрос с токеном). Только Linux; unittest-совместимы.
"""

from __future__ import annotations

import json
import os
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any

from nulltrace_gate.proxy import Limits
from nulltrace_gate.verify import read_ledger, verify_ledger
from tests.harness import Gate, Stand, op
from tests.test_service import Base

# GATE-S01: (путь, метод, ожидаемый why, framing события upstream-response)
S01: list[tuple[str, str, str, str]] = [
    ("/cl0-extra", "GET", "framing-error", "length:0"),
    ("/head-extra", "HEAD", "framing-error", "none"),
    ("/204-extra", "GET", "framing-error", "none"),
    ("/304-extra", "GET", "framing-error", "none"),
    ("/chunked-extra", "GET", "framing-error", "chunked"),
    ("/length-extra-split", "GET", "framing-error", "length:5"),
    ("/chunked-bad-mid", "GET", "framing-error", "chunked"),
    ("/chunked-crlf-mid", "GET", "framing-error", "chunked"),
    ("/1xx-ambiguous", "GET", "upstream-fin", "ambiguous:content-length-multiple"),
]


def is_o1(chain: list[dict[str, Any]]) -> bool:
    """Признак О1 по учёту gate (§28.7.5): ответ с однозначной разметкой и `complete` обмена."""
    closed = [e for e in chain if e["ev"] == "upstream-closed"]
    resp = [e for e in chain if e["ev"] == "upstream-response"]
    return bool(
        closed
        and resp
        and closed[0]["why"] == "complete"
        and closed[0]["complete"] is True
        and closed[0]["bytes_up"] == closed[0]["bytes_down"]
        and not resp[0]["framing"].startswith("ambiguous")
    )


class StrictClassificationTest(Base):
    """GATE-S01: лишние байты и ошибки разметки — никогда не `complete = true` и не О1."""

    def test_extra_bytes_and_bad_framing_never_o1(self) -> None:
        g = self.gate
        for path, method, why, framing in S01:
            with self.subTest(path):
                tok, pid = g.permit(path, method)
                code, _, how = g.zap(tok, path, method)
                chain = g.chain(pid)
                c = self.closed_event(pid)
                resp = [e for e in chain if e["ev"] == "upstream-response"]
                self.assertEqual((c["why"], c["complete"]), (why, False), (path, chain))
                self.assertEqual(resp[0]["framing"], framing)
                self.assertFalse(is_o1(chain), path)
                self.assertIsNone(
                    c["synthetic"]
                )  # байты стенда уже переданы ZAP: не синтетический ответ
                self.assertEqual(self.stand.count(path), 1)
                # что получает клиент: заголовки стенда, затем сброс (ошибка разметки) или FIN
                # (неоднозначно)
                self.assertEqual(how, "rst" if why == "framing-error" else "fin", path)
                self.assertIsNotNone(code)
        self.finish_run()
        self.assertEqual(self.wait_stand_sockets()["upstream_sockets"], 0)


class TokenExtractionTest(Base):
    """GATE-S03: токен однозначен только в строго разобранном заголовке с ровно одним `X-NT-Permit`
    вида
    32 hex. Неоднозначный запрос — без допуска; разрешение не расходуется, верный запрос затем
    проходит.
    Однозначный токен при недопустимом остальном запросе — разрешение расходуется."""

    def raw(self, data: bytes) -> bytes:
        with socket.create_connection(("127.0.0.1", self.gate.proxy_port), timeout=10) as s:
            s.sendall(data)
            got = b""
            try:
                while chunk := s.recv(65536):
                    got += chunk
            except ConnectionResetError:
                pass
        return got

    def test_ambiguous_request_does_not_consume(self) -> None:
        g = self.gate
        t = g.target
        tok, pid = g.permit("/ok")
        line = f"GET http://{t}/ok HTTP/1.1\r\nHost: {t}\r\n"
        cases = {
            "obs-fold": f"{line}X-NT-Permit: {tok}\r\nX-A: 1\r\n  2\r\n\r\n",
            "голый LF": f"{line}X-NT-Permit: {tok}\nX-A: 1\r\n\r\n",
            "токен дважды": f"{line}X-NT-Permit: {tok}\r\nX-NT-Permit: {tok}\r\n\r\n",
            "токен и лишний символ": f"{line}X-NT-Permit: {tok}x\r\n\r\n",
            "токен заглавными": f"{line}X-NT-Permit: {tok.upper()}\r\n\r\n",
            "четыре части строки": f"GET http://{t}/ok HTTP/1.1 x\r\nX-NT-Permit: {tok}\r\n\r\n",
            "заголовок > 16 КиБ": f"{line}X-NT-Permit: {tok}\r\nX-Big: {'a' * 17000}\r\n\r\n",
            "имя поля не токен": f"{line}X-NT-Permit: {tok}\r\nX A: 1\r\n\r\n",
        }
        for name, req in cases.items():
            with self.subTest(name):
                got = self.raw(req.encode())
                self.assertTrue(
                    got.startswith((b"HTTP/1.1 400", b"HTTP/1.1 403")), (name, got[:40])
                )
                self.assertEqual(g.core.permits[pid]["state"], "ISSUED", name)
        # незавершённый заголовок (клиент закрыл соединение) — без ответа и без допуска
        with socket.create_connection(("127.0.0.1", g.proxy_port), timeout=5) as s:
            s.sendall(f"{line}X-NT-Permit: {tok}\r\n".encode())
        time.sleep(0.2)
        self.assertEqual(g.core.permits[pid]["state"], "ISSUED")
        self.assertEqual(g.state()["unbound_denies"], len(cases))
        self.assertEqual(g.zap(tok, "/ok")[0], 200)  # тот же токен верным запросом — допуск
        self.assertEqual(self.stand.count("/ok"), 1)
        self.finish_run()

    def test_unambiguous_invalid_consumes(self) -> None:
        g = self.gate
        cases: dict[str, dict[str, Any]] = {
            "HEAD по GET": {"method": "HEAD"},
            "иной Host": {"host": "other.example"},
            "тело": {"extra": "Content-Length: 1\r\n", "tail": b"x"},
        }
        for name, kw in cases.items():
            with self.subTest(name):
                tok, pid = g.permit("/ok")
                self.assertEqual(g.zap(tok, "/ok", **kw)[0], 403)
                self.assertEqual(g.core.permits[pid]["state"], "DENIED")
                self.assertEqual(
                    g.zap(tok, "/ok")[0], 403
                )  # затем верный — permit-used, без обращения
        self.finish_run()
        self.assertEqual(self.stand.connections, 0)


class QuiescedTest(unittest.TestCase):
    """GATE-S02: `run-closed` доказывает отсутствие будущих обращений к стенду, но не завершение
    передачи
    ответа ZAP; признак `quiesced` требует ещё отсутствия обработчиков прокси и принятых
    соединений."""

    def setUp(self) -> None:
        self.stand = Stand()
        self.gates: list[Gate] = []

    def tearDown(self) -> None:
        for g in self.gates:
            g.close()
        self.stand.close()

    def make(self, **kw: Any) -> Gate:
        g = Gate(self.stand.addr, **kw)
        self.gates.append(g)
        g.begin()
        return g

    def wait(self, g: Gate, cond: str, timeout: float = 5.0) -> dict[str, Any]:
        t = time.monotonic() + timeout
        while True:
            st = g.state()
            if st[cond] is True or time.monotonic() > t:
                return st
            time.sleep(0.02)

    def test_run_closed_before_synthetic_reply_sent(self) -> None:
        hold, entered = threading.Event(), threading.Event()

        def pause(_pid: str) -> None:
            entered.set()
            hold.wait(5)

        g = self.make(after_closed=pause)
        tok, _ = g.permit("/rst-before")
        res: list[int | None] = []
        t = threading.Thread(target=lambda: res.append(g.zap(tok, "/rst-before")[0]))
        t.start()
        self.assertTrue(entered.wait(5))
        g.end()
        st = g.state()
        self.assertEqual((st["run_state"], st["active"], st["upstream_sockets"]), ("CLOSED", 0, 0))
        self.assertEqual((st["proxy_handlers"], st["downstream_sockets"]), (1, 1))
        self.assertFalse(st["quiesced"])  # CLOSED, но синтетический 502 ZAP ещё не отправлен
        hold.set()
        t.join(10)
        self.assertEqual(res, [502])
        self.assertTrue(self.wait(g, "quiesced")["quiesced"])

    def test_idle_zap_client_blocks_quiesced(self) -> None:
        g = self.make(limits=Limits(d_gate_s=1.0, b_gate=64 * 1024, head_timeout_s=0.5))
        g.end()
        s = socket.create_connection(("127.0.0.1", g.proxy_port))
        time.sleep(0.1)
        st = g.state()
        self.assertEqual((st["run_state"], st["proxy_handlers"]), ("CLOSED", 1))
        self.assertFalse(st["quiesced"])
        st = self.wait(g, "quiesced")  # обработчик завершается по сроку заголовка
        self.assertTrue(st["quiesced"])
        s.close()

    def test_hung_zap_client_not_reading(self) -> None:
        """ZAP не читает большой ответ: обмен прерывается по `D_gate`, сокеты закрыты,
        `quiesced`."""
        g = self.make(limits=Limits(d_gate_s=1.0, b_gate=4 * 1024 * 1024))
        tok, pid = g.permit("/big2")
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        s.connect(("127.0.0.1", g.proxy_port))
        s.sendall(
            f"GET http://{g.target}/big2 HTTP/1.1\r\nHost: {g.target}\r\n"
            f"X-NT-Permit: {tok}\r\n\r\n".encode()
        )
        t0 = time.monotonic()
        while time.monotonic() - t0 < 5 and not [
            e for e in g.chain(pid) if e["ev"] == "upstream-closed"
        ]:
            time.sleep(0.05)
        c = next(e for e in g.chain(pid) if e["ev"] == "upstream-closed")
        self.assertEqual((c["why"], c["complete"]), ("deadline", False))
        self.assertLess(c["bytes_down"], c["bytes_up"] + 1)
        g.end()
        self.assertTrue(self.wait(g, "quiesced")["quiesced"])
        s.close()
        self.assertEqual(self.stand.count("/big2"), 1)

    def test_lost_run_end_response_while_active(self) -> None:
        g = self.make(limits=Limits(d_gate_s=1.0, b_gate=64 * 1024))
        tok, _ = g.permit("/drip")
        t = threading.Thread(target=lambda: g.zap(tok, "/drip"))
        t.start()
        t0 = time.monotonic()
        while self.stand.count("/drip") == 0 and time.monotonic() - t0 < 5:
            time.sleep(0.02)
        body = {"op_id": op(), "run_id": "r1"}
        data = json.dumps(body).encode()
        with socket.create_connection(("127.0.0.1", g.ctl_port), timeout=5) as s:  # ответ потерян
            s.sendall(
                f"POST /v1/run/end HTTP/1.1\r\nX-NT-Gate-Key: {g.key}\r\n"
                f"Content-Length: {len(data)}\r\n\r\n".encode()
                + data
            )
        code, again = g.call("POST", "/v1/run/end", body)  # повтор с тем же op_id
        self.assertEqual((code, again["run_state"], again["active"]), (200, "CLOSING", 1))
        self.assertFalse(g.state()["quiesced"])
        t.join(10)
        st = self.wait(g, "quiesced")
        self.assertEqual((st["run_state"], st["quiesced"]), ("CLOSED", True))
        self.assertEqual(g.call("POST", "/v1/run/end", body)[1]["rseq_end"], again["rseq_end"])
        self.assertEqual(verify_ledger(read_ledger(g.fetch("r1", 3)), boot=g.core.boot), [])


class ProcessStopTest(unittest.TestCase):
    """GATE-S02: остановка процесса gate (SIGKILL) в CONNECTING и в ACTIVE. Ядро закрывает сокеты
    процесса;
    ZAP не получает полного ответа; после нового запуска — иной `boot`, учёт прежнего прогона
    недоступен
    (исполнитель: прекращение не доказано → `Unproven`); стенд не получает повторного обращения."""

    def setUp(self) -> None:
        self.stand = Stand()
        self.dir = tempfile.TemporaryDirectory()
        self.key = secrets.token_hex(32)
        Path(self.dir.name, "k").write_text(self.key)
        self.procs: list[subprocess.Popen[str]] = []

    def tearDown(self) -> None:
        for p in self.procs:
            if p.poll() is None:
                p.kill()
            p.wait(5)
            if p.stdout is not None:
                p.stdout.close()
        self.stand.close()
        self.dir.cleanup()

    def start(self, **env: str) -> tuple[Gate, str]:
        ports = []
        for _ in range(2):
            with socket.socket() as s:
                s.bind(("127.0.0.1", 0))
                ports.append(s.getsockname()[1])
        e = (
            os.environ
            | {
                "GATE_TEST": "1",
                "GATE_TARGET": self.stand.addr,
                "GATE_PROXY_LISTEN": f"127.0.0.1:{ports[0]}",
                "GATE_CTL_LISTEN": f"127.0.0.1:{ports[1]}",
                "GATE_KEY_FILE": str(Path(self.dir.name, "k")),
                "PYTHONPATH": os.pathsep.join(sys.path),
            }
            | env
        )
        p = subprocess.Popen(
            [sys.executable, "-m", "nulltrace_gate"], env=e, stdout=subprocess.PIPE, text=True
        )
        self.procs.append(p)
        assert p.stdout is not None
        ready = json.loads(p.stdout.readline())
        self.assertEqual(ready["ev"], "ready")
        client = Gate.__new__(Gate)  # только клиентская часть: адреса и ключ живого процесса
        client.target, client.key = self.stand.addr, self.key
        client.proxy_port, client.ctl_port = ports
        client.run_id, client.step = None, 0
        return client, str(ready["boot"])

    def run_case(self, path: str, wait_stand: bool, **env: str) -> None:
        g, boot = self.start(**env)
        self.assertEqual(g.state()["boot"], boot)
        g.begin()
        tok, _ = g.permit(path)
        res: list[tuple[int | None, bytes, str]] = []
        t = threading.Thread(target=lambda: res.append(g.zap(tok, path)))
        t.start()
        t0 = time.monotonic()
        if wait_stand:
            while self.stand.count(path) == 0 and time.monotonic() - t0 < 5:
                time.sleep(0.02)
        else:
            time.sleep(0.5)  # допущен, ждёт перед connect()
        self.procs[-1].send_signal(signal.SIGKILL)
        self.procs[-1].wait(5)
        t.join(10)
        _code, got, _ = res[0]
        self.assertFalse(got.endswith(b"x" * 40), "полный ответ ZAP не получен")
        g2, boot2 = self.start()
        self.assertNotEqual(boot2, boot)
        self.assertEqual(
            g2.call("GET", "/v1/ledger?run_id=r1&after=0&limit=1")[1]["error"], "run-unknown"
        )
        self.assertEqual(g2.zap(tok, path)[0], 403)
        time.sleep(0.3)
        self.assertEqual(self.stand.count(path), 1 if wait_stand else 0)

    def test_kill_in_active(self) -> None:
        self.run_case("/drip-long", True)

    def test_kill_in_connecting(self) -> None:
        self.run_case("/ok", False, GATE_TEST_CONNECT_DELAY_S="3")


if __name__ == "__main__":
    unittest.main()
