"""GATE-02: прототип шлюза `gate.py` закрывает оба сокета на всех путях (только Linux: /proc/net/tcp, /proc/self/fd).

Каждый случай: стенд и «ZAP» — локальные сокеты 127.0.0.1, шлюз — `gate.handle` в потоке. После случая проверяется
не отсутствие FIN_WAIT2, а отсутствие **любых** соединений шлюза: в /proc/net/tcp нет записей с портами стенда или
шлюза в состояниях, кроме LISTEN и TIME_WAIT; число сокетных дескрипторов процесса вернулось к исходному;
`gate.active` = 0; поток обработки завершён не позже `D_gate` + запас.

Запуск (Linux): python3 docs/research/evidence/T-028-zexp/test_gate.py
"""

from __future__ import annotations

import os
import socket
import sys
import threading
import time
import unittest
from collections.abc import Callable
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gate

LINUX = sys.platform.startswith("linux")
DEADLINE = 1.0


def tcp_ports_busy(ports: set[int]) -> list[str]:
    """Записи /proc/net/tcp с локальным или удалённым портом из `ports`, кроме LISTEN (0A) и TIME_WAIT (06)."""
    out = []
    with open("/proc/net/tcp") as f:
        for ln in f.readlines()[1:]:
            x = ln.split()
            lp, rp = int(x[1].split(":")[1], 16), int(x[2].split(":")[1], 16)
            if (lp in ports or rp in ports) and x[3] not in ("0A", "06"):
                out.append(f"{x[1]}->{x[2]} st={x[3]}")
    return out


def socket_fds() -> int:
    n = 0
    for fd in os.listdir("/proc/self/fd"):
        try:
            n += os.readlink(f"/proc/self/fd/{fd}").startswith("socket:")
        except OSError:
            pass
    return n


class Stand:
    """Стенд: один ответ на соединение по сценарию `mode(conn)`; потоки отслеживаются для join."""

    def __init__(self) -> None:
        self.ls = socket.socket()
        self.ls.bind(("127.0.0.1", 0))
        self.ls.listen(16)
        self.port = self.ls.getsockname()[1]
        self.mode: Callable[[socket.socket], None] = lambda c: None
        self.threads: list[threading.Thread] = []
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self) -> None:
        while True:
            try:
                c, _ = self.ls.accept()
            except OSError:
                return
            t = threading.Thread(target=self._one, args=(c,), daemon=True)
            t.start()
            self.threads.append(t)  # после start: join не встретит незапущенный поток

    def _one(self, c: socket.socket) -> None:
        try:
            c.settimeout(5)
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = c.recv(4096)
                if not chunk:
                    return
                data += chunk
            self.mode(c)
        except OSError:
            pass
        finally:
            c.close()


def hold(c: socket.socket, seconds: float) -> None:
    """Удерживать соединение, пока шлюз не закроет его (RST/FIN) или не истечёт время."""
    c.settimeout(0.1)
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            if not c.recv(1):
                return
        except TimeoutError:
            continue
        except OSError:
            return


def m_complete(c: socket.socket) -> None:
    c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
    hold(c, 3)


def m_head_hold(c: socket.socket) -> None:
    c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n")
    hold(c, 3)


def m_framing_error(c: socket.socket) -> None:
    c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhello")
    hold(c, 3)


def m_drip(c: socket.socket) -> None:
    c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n")
    for _ in range(60):
        c.sendall(b"x")
        time.sleep(0.1)


def m_reset_mid_body(c: socket.socket) -> None:
    c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nabc")
    time.sleep(0.1)
    gate.rst(c)


def m_big(c: socket.socket) -> None:
    c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 16777216\r\n\r\n")
    block = b"x" * 65536
    for _ in range(256):
        c.sendall(block)


class GateSocketsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not LINUX:
            raise unittest.SkipTest("нужен Linux (/proc/net/tcp)")
        cls.stand = Stand()
        gate.DEADLINE_S = DEADLINE
        gate.TTL_S = 0
        gate.STAND = f"127.0.0.1:{cls.stand.port}"
        gate.print = lambda *a, **k: None  # учёт не выводится в тест

    def setUp(self) -> None:
        gate.permits.clear()
        gate.ledger.clear()
        self.gl = socket.socket()
        self.gl.bind(("127.0.0.1", 0))
        self.gl.listen(4)
        self.gport = self.gl.getsockname()[1]
        self.base_fds = socket_fds()  # с учётом слушающих сокетов стенда и шлюза

    def tearDown(self) -> None:
        self.gl.close()

    def run_case(self, mode: Callable[[socket.socket], None], *, method: str = "GET", permit: bool = True,
                 client: Callable[[socket.socket], None] | None = None, stand: str | None = None) -> str:
        """Один обмен через `gate.handle`; возвращает `why` события upstream-closed (или ev последнего события)."""
        self.stand.mode = mode
        target = stand or gate.STAND
        url = f"http://{target}/x"
        tok = f"tok{time.monotonic_ns()}"
        if permit:
            gate.permits[tok] = {"method": method, "url": url, "on_abort": "502", "issued": time.monotonic(),
                                 "state": "issued"}
        old = gate.STAND
        gate.STAND = target
        cs = socket.create_connection(("127.0.0.1", self.gport))
        c, _ = self.gl.accept()
        th = threading.Thread(target=gate.handle, args=(c, 1), daemon=True)
        t0 = time.monotonic()
        th.start()
        cs.sendall(f"{method} {url} HTTP/1.1\r\nHost: {target}\r\nX-NT-Permit: {tok}\r\n\r\n".encode())
        if client is not None:
            client(cs)
        else:
            cs.settimeout(5)
            try:
                while cs.recv(65536):
                    pass
            except OSError:
                pass
        cs.close()
        th.join(DEADLINE + 4)
        took = time.monotonic() - t0
        gate.STAND = old
        self.assertFalse(th.is_alive(), "обработка не завершилась")
        self.assertLess(took, DEADLINE + 3.5)
        for t in self.stand.threads:
            t.join(5)
        self.stand.threads.clear()
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline and (tcp_ports_busy({self.stand.port, self.gport}) or
                                               socket_fds() > self.base_fds):
            time.sleep(0.05)
        self.assertEqual(tcp_ports_busy({self.stand.port, self.gport}), [])
        self.assertEqual(socket_fds(), self.base_fds, "утечка сокетных дескрипторов")
        self.assertEqual(gate.active, 0)
        closed = [e for e in gate.ledger if e["ev"] == "upstream-closed"]
        return closed[-1]["why"] if closed else gate.ledger[-1]["ev"]

    def test_complete_stand_holds(self) -> None:
        self.assertEqual(self.run_case(m_complete), "complete")

    def test_head_stand_holds(self) -> None:
        self.assertEqual(self.run_case(m_head_hold, method="HEAD"), "complete")

    def test_framing_error(self) -> None:
        self.assertEqual(self.run_case(m_framing_error), "framing-error")

    def test_deadline_slow_body(self) -> None:
        self.assertEqual(self.run_case(m_drip), "deadline")

    def test_cancel_downstream_closes_mid_body(self) -> None:
        def cancel(cs: socket.socket) -> None:
            cs.recv(64)
            time.sleep(0.2)

        self.assertIn(self.run_case(m_drip, client=cancel), ("downstream-closed", "downstream-reset",
                                                              "downstream-error"))

    def test_upstream_reset_mid_body(self) -> None:
        self.assertEqual(self.run_case(m_reset_mid_body), "upstream-reset")

    def test_downstream_stalls(self) -> None:
        def stall(cs: socket.socket) -> None:
            cs.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
            time.sleep(DEADLINE + 1)  # «ZAP» не читает — отправка шлюза упирается в окно

        self.assertEqual(self.run_case(m_big, client=stall), "deadline")
        ms = [e["ms"] for e in gate.ledger if e["ev"] == "upstream-closed"][-1]
        self.assertLessEqual(ms, DEADLINE * 1000 + 300, "обмен не ограничен D_gate при остановке ZAP")

    def test_connect_refused(self) -> None:
        free = socket.socket()
        free.bind(("127.0.0.1", 0))
        port = free.getsockname()[1]
        free.close()
        why = self.run_case(m_complete, stand=f"127.0.0.1:{port}")
        self.assertTrue(why.startswith("upstream-error"), why)
        self.assertIn("upstream-connect-failed", [e["ev"] for e in gate.ledger])

    def test_no_permit(self) -> None:
        self.assertEqual(self.run_case(m_complete, permit=False), "deny")

    def test_handler_exception_after_connect(self) -> None:
        orig = gate.arp_mac

        def boom(ip: str) -> None:
            raise ValueError("injected")

        gate.arp_mac = boom
        try:
            self.assertEqual(self.run_case(m_complete), "?")
        finally:
            gate.arp_mac = orig
        self.assertIn("handler-error", [e["ev"] for e in gate.ledger])


if __name__ == "__main__":
    unittest.main(verbosity=2)
