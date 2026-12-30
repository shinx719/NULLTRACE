"""Предохранители стенда и выхода T-037 без root, Docker и сети. Только Linux: python3 <файл>."""

import argparse
import os
import signal
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

import egress_check as ec
import egress_host as eh

HOSTED = {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted"}
BOX = "a" * 64


class Refusal(unittest.TestCase):
    """До первого обращения к Docker: на машине владельца стенд не начинается."""

    def why(self, release: str, env: dict[str, str], uid: int = 0) -> list[str]:
        machine = mock.Mock(release=release)
        with (
            mock.patch.object(ec.os, "geteuid", return_value=uid),
            mock.patch.object(ec.os, "uname", return_value=machine),
            mock.patch.object(ec.os.path, "exists", return_value=False),
            mock.patch.dict(ec.os.environ, env, clear=True),
            mock.patch.object(ec, "docker", side_effect=AssertionError("обращение к Docker")),
        ):
            return ec.refusal("28")

    def test_outside_disposable_machine(self) -> None:
        self.assertTrue(self.why("6.8.0", HOSTED, uid=1000))
        self.assertTrue(self.why("6.6.0-microsoft-standard-WSL2", HOSTED))
        self.assertTrue(self.why("6.8.0", {}))
        self.assertTrue(self.why("6.8.0", HOSTED | {"RUNNER_ENVIRONMENT": "self-hosted"}))


class Parts(unittest.TestCase):
    def test_parts_cover_everything_once(self) -> None:
        def names(**kw) -> list[str]:
            args = argparse.Namespace(**{"repeat": 20, "smoke": False, "part": "1/1"} | kw)
            return [x[0] for x in ec.chosen(args)]

        everything = names()
        self.assertEqual(sorted(everything), sorted([*ec.ONCE, *ec.TIMED, *ec.FROM_END]))
        split = [n for i in range(1, 7) for n in names(part=f"{i}/6")]
        self.assertEqual(sorted(split), sorted(everything))
        self.assertEqual(sorted(names(smoke=True)), sorted(ec.SMOKE))


class Unlink(unittest.TestCase):
    """Удаляется только интерфейс, у которого известны и совпали имя, индекс и мост."""

    def attempt(self, known: int | None, index: int, master: str | None) -> bool:
        stand = mock.Mock(links={"nxaa": known}, bridge="br-own")
        with (
            mock.patch.object(ec.eh, "run") as run,
            mock.patch.object(ec.eh, "index_of", return_value=index),
            mock.patch.object(ec.eh, "master_of", return_value=master),
        ):
            try:
                ec.Stand.remove_link(stand, "nxaa")
            except RuntimeError:
                run.assert_not_called()
                return False
            run.assert_called_once_with("ip", "link", "delete", "nxaa")
            return True

    def test_identity(self) -> None:
        self.assertTrue(self.attempt(7, 7, "br-own"))
        self.assertFalse(self.attempt(None, 7, "br-own"))  # открытие оборвалось до записи индекса
        self.assertFalse(self.attempt(7, 8, "br-own"))
        self.assertFalse(self.attempt(7, 7, None))
        self.assertFalse(self.attempt(7, 7, "br-other"))
        with self.assertRaises(KeyError):
            ec.Stand.remove_link(mock.Mock(links={}), "eth0")


class Halt(unittest.TestCase):
    """Первое отличие запрещает все дальнейшие изменяющие шаги."""

    def test_nothing_runs_after_a_difference(self) -> None:
        stand = ec.Stand.__new__(ec.Stand)
        stand.stopped, stand.before, stand.built, stand.own = False, {}, None, None
        stand.names, stand.save = mock.Mock(), mock.Mock()
        with (
            mock.patch.object(ec, "docker") as docker,
            mock.patch.object(ec.es, "collect", return_value={}),
            mock.patch.object(ec.es, "differences", side_effect=[[], ["sysctl: x"]]) as compare,
        ):
            stand.act("kill", BOX)
            with self.assertRaises(ec.HostChangedError):
                stand.act("start", BOX)
            self.assertEqual((docker.call_count, compare.call_count), (2, 2))
            for step in (
                lambda: stand.act("start", BOX),
                lambda: stand.container("--network", "none", "x"),
                lambda: stand.net("x", "10.0.0.0/28", "10.0.0.1"),
                lambda: ec.raw_link(stand, BOX, ""),
            ):
                with self.assertRaises(ec.HostChangedError):
                    step()
            self.assertEqual(docker.call_count, 2)


def exit_for(port: int = 443) -> eh.Exit:
    area = eh.Area(BOX, {}, "net", "10.0.0.2/28", "10.0.0.1", Path("/nonexistent"))
    return eh.Exit(area, eh.Ticket("203.0.113.4", port, 10, 1), lambda: None)


class Library(unittest.TestCase):
    def test_only_port_443(self) -> None:
        for port in (80, 8443, 0, 65536):
            with self.subTest(port), self.assertRaisesRegex(eh.EgressError, "политикой"):
                exit_for(port).open()

    def test_rules_differ_only_in_counters_and_remaining_time(self) -> None:
        text = "packets 0 bytes 0 { 1.2.3.4 . 443 timeout 60s expires 59s990ms }"
        later = "packets 7 bytes 90 { 1.2.3.4 . 443 timeout 60s expires 12s }"
        self.assertTrue(eh.same_rules(later, text))
        for bad in (
            later.replace("timeout 60s", "timeout 61s"),
            later.replace("443", "80"),
            later.replace("1.2.3.4", "1.2.3.5"),
            later + "\ntable inet foreign {\n}",
            "",
        ):
            with self.subTest(bad):
                self.assertFalse(eh.same_rules(bad, text))
        self.assertFalse(eh.same_rules("", ""))

    def test_stop_reaches_only_the_checked_process(self) -> None:
        out, other = exit_for(), subprocess.Popen([sys.executable, "-c", "input()"], stdin=-1)
        own = subprocess.Popen([sys.executable, "-c", "input()"], stdin=-1)
        try:
            out.pidfd = os.pidfd_open(own.pid)
            again = os.dup(out.pidfd)
            out.stop_egress()
            self.assertEqual(own.wait(5), -signal.SIGKILL)
            out.pidfd = again  # процесс уже завершён: сигналить некому и это не ошибка
            out.stop_egress()
            self.assertIsNone(other.poll())
        finally:
            other.communicate()

    def test_partly_created_link_is_left_in_place(self) -> None:
        out = exit_for()
        with (
            mock.patch.object(eh, "run") as run,
            mock.patch.object(eh.os.path, "lexists", return_value=True),
            mock.patch.object(eh, "index_of", return_value=7),
        ):
            for index in (None, 8):  # команда оборвалась до записи индекса; имя занял другой
                out.index = index
                with self.assertRaisesRegex(eh.EgressError, "не доказано"):
                    out.remove_link()
            run.assert_not_called()
            out.index = 7
            out.remove_link()
            run.assert_called_once()

    def test_unknown_stop_error_is_not_hidden(self) -> None:
        out = exit_for()
        out.pidfd = os.open("/dev/null", os.O_RDONLY)
        with self.assertRaises(OSError):
            out.stop_egress()


if __name__ == "__main__":
    unittest.main()
