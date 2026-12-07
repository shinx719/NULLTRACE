"""Тесты зонда: probe.ipv6 (T-024, ревью #2 L2a) и «канарейка» probe.serve (T-027, L4b).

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
import unittest

from probe import ipv6, listen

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


if __name__ == "__main__":
    unittest.main()
