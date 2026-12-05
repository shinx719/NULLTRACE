"""Тесты probe.ipv6 (T-024, ревью #2 L2a): отсутствие адреса ≠ отключённый IPv6.

python3 web/probe/test_probe.py
Используется синтетическое дерево /proc во временном каталоге; настройки системы не читаются и не
изменяются.
"""

from __future__ import annotations

import os
import tempfile
import unittest

from probe import ipv6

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


if __name__ == "__main__":
    unittest.main()
