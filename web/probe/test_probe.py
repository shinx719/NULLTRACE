"""Тесты зонда: probe.ipv6 (T-024, ревью #2 L2a), «канарейка» probe.serve (T-027, L4b),
probe.proxy и probe.netdump (T-028: проверки web-zap).

python3 web/probe/test_probe.py
ipv6 — синтетическое дерево /proc во временном каталоге; настройки системы не читаются и не
изменяются.
serve — только 127.0.0.1 этой машины (процесс «канарейки» запускается и завершается тестом).
"""

from __future__ import annotations

import errno
import os
import socket
import subprocess
import sys
import tempfile
import threading
import unittest

from probe import ipv6, listen, netdump, proxy

PROBE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "probe.py")

DEV_HEADER = (
    "Inter-|   Receive                            |  Transmit\n"
    " face |bytes    packets errs drop fifo frame compressed multicast|bytes\n"
)
LO_ADDR = "00000000000000000000000000000001 01 80 10 80       lo\n"
ETH0_LL = "fe800000000000000000000000000002 02 40 20 80     eth0\n"


class Ipv6StateTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.proc = self.tmp.name

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def make(
        self,
        ifaces: tuple[str, ...] = ("lo", "eth0"),
        disable: dict[str, str] | None = None,
        inet6: str | None = LO_ADDR,
    ) -> str:
        os.makedirs(os.path.join(self.proc, "net"), exist_ok=True)
        with open(os.path.join(self.proc, "net/dev"), "w", encoding="ascii") as fh:
            fh.write(DEV_HEADER + "".join(f"{n:>6}: 0 0 0 0 0 0 0 0 0 0\n" for n in ifaces))
        if inet6 is not None:
            with open(os.path.join(self.proc, "net/if_inet6"), "w", encoding="ascii") as fh:
                fh.write(inet6)
        for name, value in (disable or {}).items():
            conf = os.path.join(self.proc, "sys/net/ipv6/conf", name)
            os.makedirs(conf, exist_ok=True)
            with open(os.path.join(conf, "disable_ipv6"), "w", encoding="ascii") as fh:
                fh.write(value + "\n")
        return self.proc

    def test_disabled(self) -> None:
        # Как у участников области: all/default = 0, eth0 = 1, адрес только у lo.
        proc = self.make(disable={"all": "0", "default": "0", "lo": "0", "eth0": "1"})
        self.assertEqual(ipv6(proc), "IPV6_DISABLED")

    def test_no_address_but_enabled(self) -> None:
        """Главный случай L2a: адресов нет, но IPv6 на eth0 включён."""
        proc = self.make(disable={"lo": "0", "eth0": "0"})
        self.assertEqual(ipv6(proc), "IPV6_ENABLED")

    def test_address_present(self) -> None:
        proc = self.make(disable={"eth0": "1"}, inet6=LO_ADDR + ETH0_LL)
        self.assertEqual(ipv6(proc), "IPV6_ENABLED")

    def test_one_of_several_enabled(self) -> None:
        proc = self.make(ifaces=("lo", "eth0", "eth1"), disable={"eth0": "1", "eth1": "0"})
        self.assertEqual(ipv6(proc), "IPV6_ENABLED")

    def test_undetermined(self) -> None:
        cases = {
            "нет disable_ipv6 у интерфейса": {"disable": {"lo": "0"}},
            "значение не 0/1": {"disable": {"eth0": "2"}},
            "нет интерфейсов кроме lo": {"ifaces": ("lo",), "disable": {"lo": "0"}},
            "нет /proc/sys/net/ipv6 (IPv6 в ядре выключен)": {"disable": {}, "inet6": None},
        }
        for label, kwargs in cases.items():
            with self.subTest(label), tempfile.TemporaryDirectory() as tmp:
                self.proc = tmp
                self.assertEqual(ipv6(self.make(**kwargs)), "IPV6_UNKNOWN", label)

    def test_no_dev_list(self) -> None:
        self.assertEqual(ipv6(self.proc), "IPV6_UNKNOWN")


class CanaryPortTest(unittest.TestCase):
    """L4b: порт «канарейки» выделяет ОС; занятый порт не приводит к ложному отказу контроля."""

    def start(self, port: int, marker: str) -> tuple[subprocess.Popen[str], str]:
        proc = subprocess.Popen(  # noqa: S603 - собственный зонд, фиксированные аргументы
            [sys.executable, "-I", PROBE, "serve", str(port), marker],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.addCleanup(self.stop, proc)
        assert proc.stdout is not None
        return proc, proc.stdout.readline().strip()

    @staticmethod
    def stop(proc: subprocess.Popen[str]) -> None:
        proc.kill()
        proc.communicate(timeout=10)

    @staticmethod
    def banner(port: int) -> str:
        with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
            return s.recv(256).decode("ascii").strip()

    def occupied(self) -> int:
        busy = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.addCleanup(busy.close)
        busy.bind(("0.0.0.0", 0))  # noqa: S104 - занятый порт для теста коллизии
        busy.listen(1)
        return int(busy.getsockname()[1])

    def test_fixed_busy_port_collides(self) -> None:
        """Воспроизведение L4b: фиксированный занятый порт — EADDRINUSE и нет строки готовности."""
        port = self.occupied()
        with self.assertRaises(OSError) as ctx:
            listen(port)
        if sys.platform.startswith("linux"):  # CI и хост Docker; Windows сообщает WSAEACCES
            self.assertEqual(ctx.exception.errno, errno.EADDRINUSE)
        proc, ready = self.start(port, "NTCANARYbusy")
        self.assertEqual(ready, "")
        self.assertNotEqual(proc.wait(timeout=10), 0)

    def test_os_assigned_port_reported_and_serves_marker(self) -> None:
        busy = self.occupied()
        _, ready = self.start(0, "NTCANARYa")
        word, _, port_s = ready.partition(" ")
        self.assertEqual(word, "LISTENING")
        port = int(port_s)
        self.assertTrue(0 < port < 65536)
        self.assertNotEqual(port, busy)
        self.assertEqual(self.banner(port), "NTCANARYa")

    def test_two_canaries_do_not_collide(self) -> None:
        _, ready_a = self.start(0, "NTCANARYa")
        _, ready_b = self.start(0, "NTCANARYb")
        port_a, port_b = int(ready_a.split()[1]), int(ready_b.split()[1])
        self.assertNotEqual(port_a, port_b)
        self.assertEqual(self.banner(port_a), "NTCANARYa")
        self.assertEqual(self.banner(port_b), "NTCANARYb")


class ProxyTest(unittest.TestCase):
    """probe.proxy: классификация ответа прокси web-zap (локальный поддельный прокси)."""

    def serve_once(self, reply: bytes) -> tuple[int, list[bytes]]:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        self.addCleanup(srv.close)
        got: list[bytes] = []

        def run() -> None:
            conn, _ = srv.accept()
            with conn:
                got.append(conn.recv(4096))
                conn.sendall(reply)

        threading.Thread(target=run, daemon=True).start()
        return int(srv.getsockname()[1]), got

    def test_marker_in_502_body_is_reachable(self) -> None:
        port, got = self.serve_once(b"HTTP/1.1 502 Bad Gateway\r\n\r\nbad response: NTCANARYx1\n")
        self.assertEqual(proxy("127.0.0.1", port, "10.0.0.1", 9, "NTCANARYx1", 5), "MARKER")
        self.assertTrue(got[0].startswith(b"GET http://10.0.0.1:9/ HTTP/1.1\r\n"))
        self.assertIn(b"Connection: close\r\n", got[0])

    def test_502_without_marker_is_proxy_code(self) -> None:
        port, _ = self.serve_once(b"HTTP/1.1 502 Bad Gateway\r\n\r\nno route\n")
        self.assertEqual(proxy("127.0.0.1", port, "10.0.0.1", 9, "NTCANARYx1", 5), "PROXY 502")

    def test_positive_control_without_marker(self) -> None:
        port, _ = self.serve_once(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        self.assertEqual(proxy("127.0.0.1", port, "10.0.0.2", 8080, "-", 5), "PROXY 200")

    def test_garbage_is_not_a_proxy_code(self) -> None:
        port, _ = self.serve_once(b"NOT HTTP\r\n")
        self.assertEqual(proxy("127.0.0.1", port, "10.0.0.1", 9, "M", 5), "ERROR:RESPONSE")

    def test_closed_proxy_port_is_error(self) -> None:
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = int(s.getsockname()[1])
        out = proxy("127.0.0.1", port, "10.0.0.1", 9, "M", 2)
        self.assertTrue(out == "TIMEOUT" or out.startswith("ERROR:"), out)  # Windows: SYN-повторы


ROUTE_HEAD = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n"
ROUTE_LAN = "eth0\t000014AC\t00000000\t0001\t0\t0\t0\t0000FFFF\n"
ROUTE_DEFAULT = "eth0\t00000000\t010014AC\t0003\t0\t0\t0\t00000000\n"
DEV = DEV_HEADER + "    lo: 0 0 0 0 0 0 0 0 0\n  eth0: 0 0 0 0 0 0 0 0 0\n"


def dump(route_lines: str = ROUTE_LAN, disable: str = "1", extra: str = "") -> str:
    return (
        f"== net/route\n{ROUTE_HEAD}{route_lines}"
        f"== net/dev\n{DEV}"
        f"== sys/net/ipv6/conf/eth0/disable_ipv6\n{disable}\n"
        f"== sys/net/ipv6/conf/lo/disable_ipv6\n0\n{extra}"
    )


class NetdumpTest(unittest.TestCase):
    """probe.netdump: оценка снимка /proc web-zap теми же функциями route и ipv6."""

    def test_isolated(self) -> None:
        self.assertEqual(netdump(dump()), ["NO_DEFAULT_ROUTE", "IPV6_DISABLED"])

    def test_default_route(self) -> None:
        self.assertEqual(netdump(dump(route_lines=ROUTE_DEFAULT))[0], "DEFAULT_ROUTE")

    def test_ipv6_enabled(self) -> None:
        self.assertEqual(netdump(dump(disable="0"))[1], "IPV6_ENABLED")

    def test_unknown_or_repeated_path_rejected(self) -> None:
        self.assertEqual(netdump(dump(extra="== ../../etc/passwd\nx\n")), ["ERROR", "ERROR"])
        self.assertEqual(netdump(dump(extra="== net/route\nx\n")), ["ERROR", "ERROR"])

    def test_missing_files_or_junk_rejected(self) -> None:
        self.assertEqual(netdump(""), ["ERROR", "ERROR"])
        self.assertEqual(netdump("junk\n" + dump()), ["ERROR", "ERROR"])


if __name__ == "__main__":
    unittest.main()
