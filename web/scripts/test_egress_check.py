"""Предохранители стенда и выхода T-037 без root, Docker и сети. Только Linux: python3 <файл>."""

import argparse
import json
import os
import signal
import subprocess
import sys
import tempfile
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
            return ec.refusal("29.10.1")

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

    def attempt(self, known: int | None, index: int, master: str | None, left=False) -> bool:
        stand = mock.Mock(links={"nxaa": known}, bridge="br-own")
        with (
            mock.patch.object(ec.eh, "run") as run,
            mock.patch.object(ec.eh, "index_of", return_value=index),
            mock.patch.object(ec.eh, "master_of", return_value=master),
            mock.patch.object(ec.os.path, "lexists", return_value=left),
        ):
            try:
                ec.Stand.remove_link(stand, "nxaa")
            except RuntimeError:
                self.assertEqual(run.called, left)
                return False
            run.assert_called_once_with("ip", "link", "delete", "nxaa")
            return True

    def test_identity(self) -> None:
        self.assertTrue(self.attempt(7, 7, "br-own"))
        self.assertFalse(self.attempt(None, 7, "br-own"))  # открытие оборвалось до записи индекса
        self.assertFalse(self.attempt(7, 8, "br-own"))
        self.assertFalse(self.attempt(7, 7, None))
        self.assertFalse(self.attempt(7, 7, "br-other"))
        self.assertFalse(self.attempt(7, 7, "br-own", left=True))  # удаление не подействовало
        with self.assertRaises(KeyError):
            ec.Stand.remove_link(mock.Mock(links={}), "eth0")


def bare_stand() -> ec.Stand:
    stand = ec.Stand.__new__(ec.Stand)
    stand.stopped, stand.before, stand.built, stand.own = False, {}, None, ec.es.Own()
    stand.names, stand.save, stand.record = mock.Mock(), mock.Mock(), mock.Mock()
    stand.unsure, stand.state = None, {"state": "ACTIVE", "revoked": False, "stop": False}
    return stand


class Unconfirmed(unittest.TestCase):
    """Машина не подтверждена - выход не открывается и не продлевается."""

    def setUp(self) -> None:
        self.now = 100.0
        for target, name in ((ec.time, "monotonic"), (eh, "boottime")):
            patch = mock.patch.object(target, name, side_effect=lambda: self.now)
            patch.start()
            self.addCleanup(patch.stop)

    def check(self, stand: ec.Stand, found: list[str] | Exception, seen: list) -> None:
        """Сверка, во время которой источник состояния спрашивают через 0.5 и 1.5 с."""

        def collect() -> dict:
            for _ in range(2):
                self.now += 0.5 if not seen else 1.0
                seen.append(stand.answer()["stop"])
            if isinstance(found, Exception):
                raise found
            return {}

        with (
            mock.patch.object(ec.es, "collect", side_effect=collect),
            mock.patch.object(ec.es, "differences", return_value=found),
        ):
            stand.check("шаг")

    def test_state_source(self) -> None:
        stand, seen = bare_stand(), []
        self.assertFalse(stand.answer()["stop"])
        self.check(stand, [], seen)
        self.assertEqual(seen, [False, True])  # сверка задержалась - «остановиться»
        self.assertFalse(stand.answer()["stop"])  # подтверждена - можно продолжать
        for found, error in ((["sysctl: x"], ec.HostChangedError), (OSError("x"), OSError)):
            stand = bare_stand()
            with self.assertRaises(error):
                self.check(stand, found, [])
            self.assertTrue(stand.answer()["stop"] and stand.stopped)

    def test_stop_is_visible_before_the_snapshot_is_saved(self) -> None:
        stand = bare_stand()
        stand.save = mock.Mock(side_effect=lambda *_: self.assertTrue(stand.answer()["stop"]))
        with self.assertRaises(ec.HostChangedError):
            self.check(stand, ["sysctl: x"], [])
        stand.save.assert_called_once()

    def test_open_exit_closes(self) -> None:
        """Рабочий цикл продления с настоящим ответом стенда при открытом линке."""

        def silent() -> dict:
            raise eh.EgressError("нет ответа")

        for event in ("сверка задержалась", "отличие", "нет ответа"):
            stand, out = bare_stand(), exit_for()
            out.egress, out.companions, out.flows = "e", {}, mock.Mock(lost=0)
            out.flows.read.return_value = []
            out.boot, out.t_end = "b", self.now + 60
            out.boot0 = out.mono0 = self.now
            out.real0 = ec.time.time()
            out.state = lambda s=stand, o=out: {"ticket": o.ticket.id, **s.answer()}
            out.control = lambda _, o=out: {"boot": "b", "ticket": o.ticket.id}
            out.journal_whole, out.note, out.renew = lambda: True, mock.Mock(), mock.Mock()
            out.close = lambda why, o=out: setattr(o, "closed", {"why": why})

            def sleep(_: float, s=stand, o=out, e=event) -> None:
                if o.renew.call_count == 3:  # до события продление идёт
                    if e == "сверка задержалась":
                        s.unsure = self.now - ec.CHECK_S - 0.1
                    elif e == "отличие":
                        s.stopped = True
                    else:
                        o.state = silent

            with (
                self.subTest(event),
                mock.patch.object(eh, "instance", return_value="e"),
                mock.patch.object(eh.time, "sleep", side_effect=sleep),
                mock.patch.object(eh.time, "time", return_value=out.real0),
            ):
                out.watch()
                self.assertEqual(out.renew.call_count, 3)  # после события - ни одного

    def test_waiting_renews_nothing(self) -> None:
        for answers, fine in (([None, None, b"go 1\n"], True), ([None] * 200, False)):
            out = exit_for(kind=ec.Barrier)
            out.leased, out.renew = True, mock.Mock()
            queue = iter(answers)
            box: list[bytes] = []

            def select(*_: object, q=queue, b=box) -> tuple:
                self.now += eh.PERIOD_S
                item = next(q)
                b[:] = [item] if item else []
                return ([0] if item else [], [], [])

            with (
                self.subTest(fine=fine),
                mock.patch.object(ec.select, "select", side_effect=select),
                mock.patch.object(ec.os, "read", side_effect=lambda *_, b=box: b[0]),
                mock.patch("builtins.print"),
            ):
                if fine:
                    out.changed("x")
                else:
                    with self.assertRaisesRegex(eh.EgressError, "не подтверждена"):
                        out.changed("x")
            out.renew.assert_not_called()

    def test_first_lease_is_the_last_command(self) -> None:
        """До подтверждения «линк включён» аренды нет: билет и аренда - только в arm()."""
        calls: list[str] = []
        out = exit_for()
        out.verified, out.t_end = True, self.now + 60
        for name in ("check_conditions", "renew", "verify", "note"):
            setattr(out, name, lambda *a, n=name, **k: calls.append(n))
        reply = {"boot": "b", "ticket": out.ticket.id}
        out.control = lambda request: calls.append(request["cmd"]) or reply
        with (
            mock.patch.object(eh, "run"),
            mock.patch.object(eh, "in_ns"),
            mock.patch.object(eh, "bridge_of", return_value="br-own"),
            mock.patch.object(eh, "index_of", return_value=7),
            mock.patch.object(eh.Path, "read_text", return_value="mac"),
        ):
            out.ns = 5
            out.changed = lambda what: calls.append(what)
            out.add_link()
            self.assertNotIn("renew", calls)
            self.assertEqual(calls[-1], "линк включён")
            out.arm()
        self.assertLess(calls.index("arm"), calls.index("renew"))


class Journal(unittest.TestCase):
    def test_every_check_is_recorded(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            stand = bare_stand()
            del stand.record
            stand.out, stand.steps, stand.before = Path(folder), 0, {"sysctl": ["a = 1"]}
            stand.names = ec.es.Publisher(b"x")
            stand.save = mock.Mock(return_value="host-001.json")
            good, bad = {"sysctl": ["a = 1"]}, {"sysctl": ["a = 2"]}
            with (
                mock.patch.object(ec.es, "collect", side_effect=[good, bad, OSError("alice")]),
                mock.patch.object(ec.es, "absent", return_value=[]),
                mock.patch.object(ec.es.Publisher, "learn"),
                mock.patch.object(eh, "boottime", return_value=1.0),
            ):
                stand.check("один")
                for error in (ec.HostChangedError, OSError):
                    with self.assertRaises(error):
                        stand.check("alice")
            text = (Path(folder) / "steps.jsonl").read_text(encoding="utf-8")
        items = [json.loads(x) for x in text.splitlines()]
        self.assertEqual([x["n"] for x in items], [1, 2, 3])
        self.assertEqual(items[0]["исход"], "совпало")
        self.assertEqual(items[1]["отличаются от исходного"], ["sysctl"])
        self.assertTrue(items[2]["исход"].startswith("ошибка сверки"))
        self.assertNotEqual(items[0]["отпечаток"], items[1]["отпечаток"])
        self.assertNotIn("alice", text)


class Halt(unittest.TestCase):
    """Первое отличие запрещает все дальнейшие изменяющие шаги."""

    def test_nothing_runs_after_a_difference(self) -> None:
        stand = bare_stand()
        with (
            mock.patch.object(eh, "boottime", return_value=1.0),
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


class Steps(unittest.TestCase):
    """Барьер стенда: шаг открытия не выполняется, пока машина не сверена после предыдущего."""

    COMMANDS = ("add", "master", "addr", "up")

    def opening(self, bad_at: int) -> list[str]:
        """Открывает линк рабочим кодом; сверка номер `bad_at` находит отличие."""
        done: list[str] = []
        out = exit_for(kind=ec.Barrier)
        out.verified, out.ns, out.note = True, 5, mock.Mock()
        out.check_conditions = out.renew = mock.Mock()
        answers = [b"" if i == bad_at else f"go {i}\n".encode() for i in range(1, 9)]

        def run(*args: str, **_: object) -> str:
            done.append(next(x for x in self.COMMANDS if x in args))
            return ""

        with (
            mock.patch.object(eh, "run", side_effect=run),
            mock.patch.object(eh, "in_ns", side_effect=lambda *a, **k: done.append("addr")),
            mock.patch.object(eh, "bridge_of", return_value="br-own"),
            mock.patch.object(eh, "index_of", return_value=7),
            mock.patch.object(eh.Path, "read_text", return_value="mac"),
            mock.patch.object(ec.select, "select", return_value=([0], [], [])),
            mock.patch.object(ec.os, "read", side_effect=answers),
            mock.patch("builtins.print"),
        ):
            if bad_at > 4:
                out.add_link()
            else:
                with self.assertRaisesRegex(eh.EgressError, "не подтверждена"):
                    out.add_link()
        return done

    def test_next_step_waits_for_the_check(self) -> None:
        for bad_at in range(1, 5):
            with self.subTest(bad_at):
                self.assertEqual(self.opening(bad_at), list(self.COMMANDS[:bad_at]))
        self.assertEqual(self.opening(9), list(self.COMMANDS))

    def test_no_answer_when_the_machine_differs(self) -> None:
        """Со стороны стенда: отличие - значит, разрешение наблюдателю не отправлено."""
        watcher = ec.Observer.__new__(ec.Observer)
        watcher.stand, watcher.proc, watcher.ticket = mock.Mock(links={}), mock.Mock(), "t"
        watcher.stand.own.interfaces = {}
        line = '{"n": 1, "step": "линк создан", "link": "nxaa", "index": 7}'
        watcher.stand.check.side_effect = ec.HostChangedError("x")
        with self.assertRaises(ec.HostChangedError):
            watcher.step(line)
        watcher.proc.stdin.write.assert_not_called()
        self.assertEqual(watcher.stand.links, {"nxaa": 7})
        watcher.stand.check.side_effect = None
        watcher.step(line)
        watcher.proc.stdin.write.assert_called_once_with(b"go 1\n")

    def test_result_with_residue_is_a_failure(self) -> None:
        good = {"residue": [], "link_removed": 1.0}
        for closed, left, fine in (
            (good, False, True),
            (good, True, False),
            ({"residue": ["линк: x"], "link_removed": 1.0}, False, False),
            ({"residue": []}, False, False),
            (None, False, False),
        ):
            watcher = ec.Observer.__new__(ec.Observer)
            watcher.wait = mock.Mock(return_value={"closed": closed, "link": "nxaa"})
            with self.subTest(closed), mock.patch.object(ec.os.path, "lexists", return_value=left):
                if fine:
                    watcher.finished()
                else:
                    with self.assertRaises(ec.TrialError):
                        watcher.finished()


def exit_for(port: int = 443, kind: type[eh.Exit] = eh.Exit) -> eh.Exit:
    area = eh.Area(BOX, {}, "net", "10.0.0.2/28", "10.0.0.1", Path("/nonexistent"))
    return kind(area, eh.Ticket("203.0.113.4", port, 10, 1), lambda: None)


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

    def removal(self, state: tuple, seen: tuple, exists: list[bool]) -> tuple[bool, bool]:
        """(команда удаления выполнялась, снятие линка записано)."""
        out = exit_for()
        out.index, out.attached, out.bridge = state[0], state[1], "br-own"
        out.closed = {}
        with (
            mock.patch.object(eh, "run") as run,
            mock.patch.object(eh.os.path, "lexists", side_effect=exists),
            mock.patch.object(eh, "boottime", return_value=1.0),
            mock.patch.object(eh, "index_of", return_value=seen[0]),
            mock.patch.object(eh, "master_of", return_value=seen[1]),
        ):
            try:
                out.remove_link()
            except eh.EgressError:
                self.assertNotIn("link_removed", out.closed)
            return run.called, "link_removed" in out.closed

    def test_link_is_removed_only_when_proven_own(self) -> None:
        """Каждое состояние создания: создан, подключается, подключён - и что видно на хосте."""
        both = [True, False]
        self.assertEqual(self.removal((7, True), (7, "br-own"), both), (True, True))
        self.assertEqual(self.removal((7, False), (7, None), both), (True, True))
        for state, seen in (
            ((None, False), (7, None)),  # команда создания оборвалась: индекс неизвестен
            ((7, False), (7, "br-other")),  # не подключали, а мост есть
            ((7, None), (7, "br-own")),  # исход подключения неизвестен
            ((7, None), (7, None)),
            ((7, True), (7, None)),
            ((7, True), (7, "br-other")),
            ((7, True), (8, "br-own")),
        ):
            with self.subTest(state=state, seen=seen):
                self.assertEqual(self.removal(state, seen, [True]), (False, False))

    def test_operator_cleanup_proves_removal(self) -> None:
        for exists, done in (([True, False], True), ([True, True], False)):
            with tempfile.TemporaryDirectory() as folder:
                path = Path(folder) / "t.jsonl"
                path.write_text(
                    '{"ev": "opening", "link": "nteaabbccdd"}\n{"ev": "created", "index": 7}\n'
                )
                area = mock.Mock(run_dir=Path(folder), prefix="nte")
                with (
                    self.subTest(done=done),
                    mock.patch.object(eh, "run"),
                    mock.patch.object(eh, "boottime", return_value=1.0),
                    mock.patch.object(eh, "bridge_of", return_value="br-own"),
                    mock.patch.object(eh, "index_of", return_value=7),
                    mock.patch.object(eh, "master_of", return_value="br-own"),
                    mock.patch.object(eh.os.path, "lexists", side_effect=exists),
                    mock.patch.object(eh.os, "O_CLOEXEC", 0, create=True),
                ):
                    if done:
                        self.assertEqual(eh.cleanup(area), ["nteaabbccdd"])
                    else:
                        with self.assertRaisesRegex(eh.EgressError, "остался"):
                            eh.cleanup(area)
                self.assertEqual('"ev": "closed"' in path.read_text(), done)

    def test_unsuccessful_removal_is_not_recorded(self) -> None:
        self.assertEqual(self.removal((7, True), (7, "br-own"), [True, True]), (True, False))
        self.assertEqual(self.removal((7, True), (7, "br-own"), [False]), (False, True))

    def test_unknown_stop_error_is_not_hidden(self) -> None:
        out = exit_for()
        out.pidfd = os.open("/dev/null", os.O_RDONLY)
        with self.assertRaises(OSError):
            out.stop_egress()


if __name__ == "__main__":
    unittest.main()
