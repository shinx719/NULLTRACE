"""Предохранители стенда и выхода T-037 без root, Docker и сети. Только Linux: python3 <файл>."""

import argparse
import json
import os
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

import egress_check as ec
import egress_final as ef
import egress_host as eh
import test_egress_cause as tc
import test_egress_path as tp
from test_egress_final import Cleanup, Draft, FromGit, Inputs, Origin, Published, Sealed  # noqa: F401 - CI запускает их отсюда
from test_egress_path import Smoke  # noqa: F401 - и это тоже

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


class Modules(unittest.TestCase):
    """Два модуля допускаются только на первом `docker start` и только на одноразовой машине."""

    BOTH = ("nf_conntrack_netlink", "xt_nat")

    def check(self, stand: ec.Stand, step: str, *names: str) -> None:
        now = {x: [] for x in ("модули", "iptables")} | {"модули": ["veth", *names]}
        with (
            mock.patch.object(ec.es, "collect", return_value=now),
            mock.patch.object(eh, "boottime", return_value=1.0),
        ):
            stand.check(step)

    def ready(self, disposable: object = True) -> ec.Stand:
        stand = bare_stand()
        stand.before, stand.disposable = {"модули": ["veth"], "iptables": []}, disposable
        return stand

    def test_only_this_step(self) -> None:
        stand = self.ready()
        self.check(stand, ec.es.FIRST_CREATE)
        self.check(stand, ec.es.FIRST_START, *self.BOTH)
        self.check(stand, "docker start", *self.BOTH)  # дальше они уже известны
        self.assertEqual((stand.own.modules, stand.stopped), (set(self.BOTH), False))
        with self.assertRaises(ec.HostChangedError):  # допущенный исчез - тоже изменение
            self.check(stand, "docker start", "xt_nat")
        self.assertTrue(stand.stopped)

    def test_refused(self) -> None:
        first = ec.es.FIRST_START
        for disposable, step, names in (
            (False, first, self.BOTH), (None, first, self.BOTH), (1, first, self.BOTH),
            (True, "docker start", self.BOTH), (True, ec.es.FIRST_CREATE, ["xt_nat"]),
            (True, f"{first}: после сбоя", ["xt_nat"]), (True, first, [*self.BOTH, "xt_set"]),
            (True, first, ["xt_nat2"]), (True, first, ["nf_nat"]),
        ):  # fmt: skip
            stand = self.ready(disposable)
            with self.subTest(d=disposable, step=step, names=names):
                with self.assertRaises(ec.HostChangedError):
                    self.check(stand, step, *names)
                self.assertTrue(stand.stopped)

    def test_second_module_later(self) -> None:
        stand = self.ready()
        self.check(stand, ec.es.FIRST_START, "xt_nat")
        with self.assertRaises(ec.HostChangedError):
            self.check(stand, "docker start", *self.BOTH)

    def test_step_name_belongs_to_first_container(self) -> None:
        stand, steps = self.ready(), []
        stand.made, stand.ever, stand.id = [], set(), "nt037-x"
        stand.check = lambda where, keep=False, begun=None: steps.append((where, keep))
        seen: list[object] = []
        stand.observed, stand.prove = lambda made: (made,), seen.append
        with (
            mock.patch.object(ec, "docker", side_effect=lambda *a: BOX + str(len(steps))),
            mock.patch.object(eh, "boottime", return_value=1.0),
        ):
            for built in (None, None, {}):
                stand.built = built
                if built is not None:
                    stand.made = []  # все контейнеры удалены, но сборка давно закончена
                stand.container("--network", "none", "x")
        first = [(ec.es.FIRST_CREATE, True), (ec.es.FIRST_START, True)]
        self.assertEqual(steps, first + [("docker create", False), ("docker start", False)] * 2)
        self.assertEqual(len(seen), 1)  # причина доказывается один раз, на первом запуске


class Observed(unittest.TestCase):
    """Первый запуск идёт под журналом ядра; без доказанной причины стенд останавливается."""

    def setUp(self) -> None:
        self.stand = bare_stand()
        there = tempfile.TemporaryDirectory()
        self.addCleanup(there.cleanup)
        self.stand.out, self.stand.origin = Path(there.name), {"запуск": tc.RUN}
        self.stand.owned = self.stand.out / "owned"
        self.stand.last = {"n": 8, "отпечаток": "k8d80ffc149e"}
        self.kernel = tc.Kernel()

    def start(self, action=tc.docker_start) -> None:
        ready = tc.watch(self.kernel)
        with (
            mock.patch.object(
                ec.egress_cause, "Watch", lambda own: setattr(ready, "own", own) or ready
            ),
            mock.patch.object(ec, "docker", side_effect=lambda *_: action(self.kernel)),
            mock.patch.object(eh, "boottime", side_effect=[5.0, 6.0]),
        ):
            self.stand.prove(*self.stand.observed(BOX))

    def saved(self) -> dict:
        return json.loads((self.stand.out / "cause.json").read_text(encoding="utf-8"))

    def test_proven(self) -> None:
        self.start()
        bound = {"запуск": tc.RUN, "шаг": 8, "отпечаток": "k8d80ffc149e", "с": 5.0, "до": 6.0}
        self.assertEqual((self.saved()["привязка"], self.stand.stopped), (bound, False))
        receipt = json.loads(self.stand.owned.read_text(encoding="utf-8"))
        self.assertEqual(receipt, {"запуск": tc.RUN, "метка": [12, 71]})
        self.assertFalse(self.kernel.made)  # к проверке журнала ядра уже нет

    def test_not_proven_stops_the_stand(self) -> None:
        with self.assertRaises(ec.HostChangedError):
            self.start(lambda k: k.modprobe("xt_nat", "nf_conntrack_netlink"))
        self.assertTrue(self.stand.stopped)
        self.assertEqual(self.saved()["загрузки"][0]["модуль"], "xt_nat")  # отказ тоже публикуется

    def test_failed_command_cleans_the_journal(self) -> None:
        with self.assertRaises(RuntimeError):
            self.start(mock.Mock(side_effect=RuntimeError))
        self.assertFalse(self.kernel.made)
        self.assertFalse((self.stand.out / "cause.json").exists())

    def test_machine_must_be_proven_before_docker(self) -> None:
        path = self.stand.out / "origin.json"
        self.assertTrue(ec.unproven(path))
        for text in ("", "null", "{}", '{"запуск": {}, "происхождение": {}}'):
            path.write_text(text, encoding="utf-8")
            self.assertTrue(ec.unproven(path), text)

    def test_second_signal_does_not_break_cleaning(self) -> None:
        with mock.patch.object(ec.signal, "signal") as put, self.assertRaises(SystemExit):
            ec.leave()
        self.assertEqual([x.args for x in put.call_args_list],
                         [(x, ec.signal.SIG_IGN) for x in ec.STOPS])  # fmt: skip


class Parts(unittest.TestCase):
    def test_parts_cover_everything_once(self) -> None:
        def names(**kw) -> list[str]:
            args = argparse.Namespace(**{"repeat": 20, "smoke": False, "part": "1/1"} | kw)
            return [x[0] for x in ec.chosen(args)]

        everything = names()
        self.assertEqual(sorted(everything), sorted([*ec.ONCE, *ec.TIMED, *ec.FROM_END]))
        split = [n for i in range(1, 7) for n in names(part=f"{i}/6")]
        self.assertEqual(sorted(split), sorted(everything))
        self.assertEqual(names(smoke=True), list(ec.SMOKE))

    def test_plan_names_every_trial_with_its_limit(self) -> None:
        args = argparse.Namespace(docker="29.10.1", repeat=1, smoke=True, part="1/1")
        smoke = ec.plan(args)
        self.assertEqual((smoke.part, smoke.tests), ("smoke", dict.fromkeys(ec.SMOKE, (1, None))))
        self.assertEqual(smoke, ef.PLAN)
        self.assertEqual(smoke.order(), ef.PLAN.order())  # равенство словарей порядка не видит
        full = ec.plan(argparse.Namespace(**vars(args) | {"smoke": False, "repeat": 20}))
        for name, (count, limit) in full.tests.items():
            self.assertEqual((count, limit is None), (1, True) if name in ec.ONCE else (20, False))

    def test_trial_leaves_its_own_evidence(self) -> None:
        """Строка испытания - то, по чему потом решается успех."""
        for name, timed in (("отзыв", ec.Timed("nxb", 5.0, 6.0)), ("нет линка", None)):
            tap = mock.Mock(links={"nxa": {}})
            tap.seal.return_value = {"bad": [], "last": 5.5}
            stand = mock.Mock(rows=[], tickets=["old"], expected=0)
            stand.hits.return_value = {"forbidden": 0}

            def action(_: object, tap=tap, stand=stand, timed=timed) -> ec.Timed | None:
                tap.links["nxb"] = {}
                stand.tickets.append("new")
                return timed

            with mock.patch.object(ec, "TAP", tap), mock.patch.object(ec.time, "sleep"):
                value = ec.trial(stand, name, action)
            row = {"испытание": name, "линки": ["nxb"], "билеты": ["new"], "запрещено": 0}
            numbers = (1.0, "nxb", 5.0, 5.5, 6.0, 0.5) if timed else (None,) * 6
            keys = ("предел", "линк", "с", "последний", "до", "значение")
            row |= {"узлы": 0, "процесс": None} | dict(zip(keys, numbers, strict=True))
            self.assertEqual((stand.rows, value), ([row], row["значение"]))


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
    stand.live, stand.halted, stand.disposable = set(), set(), False
    stand.state = {"state": "ACTIVE", "revoked": False, "stop": False}
    return stand


class Unconfirmed(unittest.TestCase):
    """Машина не подтверждена - выход не открывается и не продлевается."""

    def setUp(self) -> None:
        self.now = 100.0
        for target, name in ((ec.time, "monotonic"), (eh, "boottime")):
            patch = mock.patch.object(target, name, side_effect=lambda: self.now)
            patch.start()
            self.addCleanup(patch.stop)

    def check(self, stand: ec.Stand, found: list[str] | Exception, lasts: float = 0.01) -> list:
        """Сверка заданной длительности. Возвращает, что о «t» отвечали во время неё."""
        seen = []

        def collect() -> dict:
            seen.append(stand.answer("t")["stop"])
            self.now += lasts
            seen.append(stand.answer("t")["stop"])
            if isinstance(found, Exception):
                raise found
            return {}

        with (
            mock.patch.object(ec.es, "collect", side_effect=collect),
            mock.patch.object(ec.es, "differences", return_value=found),
        ):
            stand.check("шаг")
        return seen

    def test_check_stops_an_open_exit_for_good(self) -> None:
        """Короткая и долгая сверка одинаковы: «остановиться» с первого мига и навсегда."""
        for lasts in (0.01, 60):
            stand = bare_stand()
            stand.live.add("t")
            self.assertFalse(stand.answer("t")["stop"])  # контроль: до сверки продление идёт
            self.assertEqual(self.check(stand, [], lasts), [True, True])
            stand.state.update(stop=False)  # так испытание возвращает исходное состояние
            self.assertTrue(stand.answer("t")["stop"])
            self.assertFalse(stand.stopped or stand.answer("next")["stop"])  # новый билет можно

    def test_check_before_the_first_lease_may_be_long(self) -> None:
        stand = bare_stand()
        self.assertEqual(self.check(stand, [], 60), [False, False])
        self.assertFalse(stand.answer("t")["stop"])

    def test_any_failure_stops_everything(self) -> None:
        for name, found, error in (
            ("", ["sysctl: x"], ec.HostChangedError),
            ("", OSError("x"), OSError),
            ("learn", [], ValueError),
            ("save", ["sysctl: x"], ValueError),
            ("record", [], ValueError),
        ):
            stand = bare_stand()
            if name:
                target = stand.names if name == "learn" else stand
                setattr(target, name, mock.Mock(side_effect=ValueError))
            with self.subTest(name=name, found=found), self.assertRaises(error):
                self.check(stand, found)
            self.assertTrue(stand.stopped and stand.answer("t")["stop"])
            with self.assertRaises(ec.HostChangedError):
                stand.go()

    def test_stop_is_visible_before_the_snapshot_is_saved(self) -> None:
        stand = bare_stand()
        stand.save = mock.Mock(side_effect=lambda *_: self.assertTrue(stand.answer("t")["stop"]))
        with self.assertRaises(ec.HostChangedError):
            self.check(stand, ["sysctl: x"])
        stand.save.assert_called_once()

    def opened(self, stand: ec.Stand) -> eh.Exit:
        """Открытый выход: рабочие проверки, ответы стенда настоящие, ядро и сокеты подменены."""
        out = exit_for()
        out.egress, out.companions, out.flows = "e", {}, mock.Mock(lost=0)
        out.flows.read.return_value = []
        out.boot, out.t_end = "b", self.now + 60
        out.boot0 = out.mono0 = self.now
        out.real0 = ec.time.time()
        out.state = lambda: {"ticket": out.ticket.id, **stand.answer(out.ticket.id)}
        out.control = lambda _: {"boot": "b", "ticket": out.ticket.id}
        out.journal_whole, out.note, out.renew = lambda: True, mock.Mock(), mock.Mock()
        out.close = lambda why: setattr(out, "closed", {"why": why})
        stand.live.add(out.ticket.id)
        return out

    def test_open_exit_closes(self) -> None:
        def silent() -> dict:
            raise eh.EgressError("нет ответа")

        for event in ("сверка", "отличие", "нет ответа"):
            stand = bare_stand()
            out = self.opened(stand)

            def sleep(_: float, s=stand, o=out, e=event) -> None:
                if o.renew.call_count == 3:  # до события продление идёт
                    if e == "сверка":
                        self.check(s, [])  # сошлась, но прежний сеанс не возобновляется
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

    def test_answer_already_received(self) -> None:
        """Ответ ACTIVE получен, и только потом началась сверка: он даёт не больше одной аренды.
        Предел модели - от события до истечения последней аренды; в ядре он не измерен."""
        for delay, extra in ((0.0, 1), (eh.STEP_S - 0.01, 1), (eh.STEP_S + 0.01, 0)):
            stand = bare_stand()
            out = self.opened(stand)
            del out.renew  # настоящая: сама проверяет, не устарел ли ответ
            out.leased, event = True, []

            def control(_: dict, s=stand, o=out, d=delay, e=event) -> dict:
                if len(o.renewals) == 3 and not e:  # состояние уже прочитано
                    e.append(self.now)
                    self.check(s, [])
                    self.now = e[0] + d
                return {"boot": "b", "ticket": o.ticket.id}

            def sleep(seconds: float) -> None:
                self.now += seconds

            out.control = control
            with (
                self.subTest(delay),
                mock.patch.object(eh, "in_ns"),
                mock.patch.object(eh, "instance", return_value="e"),
                mock.patch.object(eh.time, "sleep", side_effect=sleep),
                mock.patch.object(eh.time, "time", side_effect=lambda o=out: o.real0 + self.now),
            ):
                out.check_clocks = mock.Mock()
                out.watch()
            self.assertEqual(len(out.renewals), 3 + extra)
            self.assertIn("остановлен" if extra else "устарел", out.closed["why"])
            if extra:
                self.assertLessEqual(out.renewals[-1] - event[0], eh.STEP_S)
            # Начало команды, её предел и сама аренда: даже если наблюдатель тут же погиб.
            self.assertLess(eh.STEP_S + eh.STEP_S + eh.LEASE_S, ec.LOST_S)

    def test_reason_names_its_source(self) -> None:
        def fail(text: str):
            return mock.Mock(side_effect=eh.EgressError(text))

        base = {"state": "ACTIVE", "revoked": False, "stop": False}
        for change, why in (
            ({"revoked": True}, "билет: отозван"),
            ({"stop": True}, "билет: остановлен"),
            ({"state": "CLOSED"}, "билет: не действует"),
            ({"ticket": "0"}, "билет: чужой"),
            ({"revoked": True, "stop": True}, "билет: отозван, остановлен"),
            ({"extra": 1}, "билет: состояние неизвестно"),
        ):
            out = self.opened(bare_stand())
            out.check_clocks = mock.Mock()
            out.state = lambda c=change, o=out: {"ticket": o.ticket.id, **base, **c}
            with self.subTest(why), mock.patch.object(eh, "instance", return_value="e"):
                with self.assertRaises(eh.EgressError) as caught:
                    out.check_conditions()
                self.assertEqual(str(caught.exception), why)
        out = self.opened(bare_stand())
        out.check_clocks, out.state = mock.Mock(), fail("нет ответа")
        for box, why in (
            (mock.Mock(return_value="e"), "источник состояния: нет ответа"),
            (fail("контейнер не работает"), "egress: контейнер не работает"),
            (mock.Mock(return_value="new"), "egress: экземпляр сменился"),
        ):
            with (
                self.subTest(why),
                mock.patch.object(eh, "instance", box),
                self.assertRaisesRegex(eh.EgressError, f"^{why}$"),
            ):
                out.check_conditions()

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

    def arming(self, fail: str = "", at: int = 1) -> tuple[list[str], eh.Exit]:
        """Линк, проба и выдача билета рабочим кодом. `fail` номер `at` бросает исключение."""
        calls: list[str] = []
        out = exit_for()
        out.verified, out.t_end, out.ns = True, self.now + 60, 5

        def step(name: str) -> None:
            calls.append(name)
            if name == fail and calls.count(name) == at:
                raise eh.EgressError(name)

        def renew() -> str:
            if not out.ready:
                raise AssertionError("аренда без предусловий")
            step("renew")
            return ""

        def control(request: dict) -> dict:
            step(request["cmd"])
            return {"boot": "b", "ticket": out.ticket.id}

        def probe() -> None:
            step("probe")
            out.probed = True

        out.check_conditions = lambda armed=True: step("armed" if armed else "conditions")
        out.verify, out.note = lambda lease=None: step("verify"), mock.Mock()
        out.renew, out.control, out.probe, out.changed = renew, control, probe, step
        with (
            mock.patch.object(eh, "run"),
            mock.patch.object(eh, "in_ns"),
            mock.patch.object(eh, "bridge_of", return_value="br-own"),
            mock.patch.object(eh, "index_of", return_value=7),
            mock.patch.object(eh.Path, "read_text", return_value="mac"),
        ):
            try:
                out.add_link()
                out.probe()
                out.arm()
            except eh.EgressError as error:
                self.assertEqual(str(error), fail)
        return calls, out

    ORDER = ("линк включён", "probe", "conditions", "status", "arm", "verify", "armed", "renew")

    def test_order_of_the_first_lease(self) -> None:
        calls, _ = self.arming()
        start = calls.index("линк включён")
        self.assertEqual(calls[start:], [*self.ORDER, "verify", "armed"])
        self.assertEqual(calls.count("renew"), 1)

    def test_no_lease_after_a_failed_precondition(self) -> None:
        for name in self.ORDER[:-1]:
            at = 2 if name == "conditions" else 1  # первая - ещё до включения линка
            with self.subTest(name):
                calls, out = self.arming(name, at)
                self.assertNotIn("renew", calls)
                self.assertFalse(out.ready)
        for name in ("verify", "armed"):  # после аренды: open() получит отказ и закроет выход
            calls, out = self.arming(name, 2)
            self.assertEqual(calls[-2 if name == "verify" else -3], "renew")
            self.assertFalse(any(x.args[0] == "armed" for x in out.note.call_args_list))

    def test_lease_itself_refuses(self) -> None:
        out = exit_for()
        out.t_end = self.now + 60
        with mock.patch.object(eh, "in_ns") as nft:
            for state in ({}, {"ready": True, "closed": {}}, {"leased": True, "closed": {}}):
                out.ready, out.leased, out.closed = False, False, None
                vars(out).update(state)
                with self.subTest(state), self.assertRaisesRegex(eh.EgressError, "условий"):
                    out.renew()
            nft.assert_not_called()
            out.closed = None
            for flag in ("confirmed", "probed"):
                out.confirmed, out.probed = flag == "confirmed", flag == "probed"
                with self.assertRaisesRegex(eh.EgressError, "аренды нет"):
                    out.first_lease()
            nft.assert_not_called()
            out.ready, out.asked = True, self.now - eh.STEP_S - 0.1
            with self.assertRaisesRegex(eh.EgressError, "устарел"):
                out.renew()
            nft.assert_not_called()
            out.asked = self.now
            out.renew()  # контроль
            nft.assert_called_once()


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

    def stand(self, folder: str) -> ec.Stand:
        stand = bare_stand()
        del stand.record
        stand.out, stand.steps, stand.names = Path(folder), 0, ec.es.Publisher(b"x")
        stand.save.return_value = "host-001.json"
        for target, name, value in (
            (ec.es, "collect", {}),
            (ec.es, "differences", []),
            (ec.es, "absent", []),
            (ec.es.Publisher, "learn", None),
            (eh, "boottime", 1.0),
        ):
            patch = mock.patch.object(target, name, return_value=value)
            patch.start()
            self.addCleanup(patch.stop)
        return stand

    def test_failed_command_has_unknown_outcome(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            stand = self.stand(folder)
            stand.live.add("t")
            with mock.patch.object(ec, "docker", side_effect=["", RuntimeError("x")]):
                stand.act("kill", BOX)
                self.assertFalse(stand.stopped)
                self.assertEqual(stand.gaps(), [])
                with self.assertRaises(RuntimeError):
                    stand.act("start", BOX)
            text = (Path(folder) / "steps.jsonl").read_text(encoding="utf-8")
            told = [json.loads(x)["исход"] for x in text.splitlines()]
            self.assertEqual(told[:3], [ec.BEGUN, "совпало", ec.BEGUN])
            self.assertTrue(told[3].startswith("исход неизвестен"))
            self.assertEqual(told[4:], ["совпало"])  # снимок после сбоя сделан, но запрет остался
            self.assertTrue(stand.stopped and stand.answer("t")["stop"])
            stand.save.assert_called_once()

    def test_incomplete_journal_is_named(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            stand, path = self.stand(folder), Path(folder) / "steps.jsonl"
            self.assertTrue(stand.gaps())  # журнала нет вовсе
            with stand.change("x"), stand.change("y"):
                pass
            self.assertEqual(stand.gaps(), [])
            whole = path.read_text(encoding="utf-8")
            lines = whole.splitlines(keepends=True)
            for bad in (whole[:-1], whole[:-9], "".join(lines[1:]), "".join(lines[:-1]), ""):
                path.write_text(bad, encoding="utf-8", newline="")
                self.assertTrue(stand.gaps())
            path.write_text(whole, encoding="utf-8")
            stand.record("z", 1.0, None, ec.BEGUN)
            self.assertTrue(stand.gaps())  # начат и не закончен

    def test_step_without_a_record_is_not_run(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            stand = self.stand(folder + "/missing")
            with mock.patch.object(ec, "docker") as docker, self.assertRaises(OSError):
                stand.act("kill", BOX)
            docker.assert_not_called()
            self.assertTrue(stand.stopped)


ISN, PEER = 2**32 - 3, 7000  # номера переходят через ноль


def exchange(*times: float, port: int = 5, flows: ec.Flows | None = None) -> ec.Flows:
    """Соединение установлено в `times[0]`, дальше в каждый момент подтверждены новые 100 байт."""
    flows = flows or ec.Flows()
    first = times[0]
    flows.take(True, port, ISN, 0, ec.SYN, 0, first)
    flows.take(False, port, PEER, (ISN + 1) % 2**32, ec.SYN | ec.ACK, 0, first)
    flows.take(True, port, (ISN + 1) % 2**32, PEER + 1, ec.ACK, 0, first)
    flows.take(False, port, PEER + 1, (ISN + 1) % 2**32, ec.ACK, 5, first)
    for n, at in enumerate(times[1:]):
        flows.take(True, port, (ISN + 1 + n * 100) % 2**32, PEER + 6, ec.ACK, 100, at)
        flows.take(False, port, PEER + 6, (ISN + 101 + n * 100) % 2**32, ec.ACK, 0, at)
    return flows


def capture() -> ec.Tap:
    tap = ec.Tap.__new__(ec.Tap)
    tap.pair, tap.links, tap.error = ("10.239.100.2", "203.0.113.4"), {}, ""
    tap.lag, tap.idle, tap.lost, tap.counted, tap.read = 0.0, float("inf"), 0, 0, 0
    tap.prefix, tap.sealed, tap.done, tap.shift = "nx", set(), False, 0.0
    tap.is_alive, tap.join, tap.sock = lambda: not tap.done, lambda _: None, mock.Mock()
    return tap


class Gate(unittest.TestCase):
    """Запрос к egress: повтор только на полное «занято», один срок на всё."""

    def ask(self, *answers: tuple, **costs: float) -> bytes:
        """`answers` - попытки: байты, чем кончаются (`None` - закрытием) и не опередил ли ответ
        запрос; последняя повторяется. `costs` - сколько длится каждое действие, `again_` - то же
        при повторе. Часы поддельные, и действие дольше своего тайм-аута обрывается, как
        у настоящего сокета."""
        self.sent, left, clock = [], list(answers), [100.0]
        self.clock, self.stand, sent = clock, mock.Mock(sockets=Path("/s"), busy=0), self.sent

        class Conn:
            def __init__(self, *_: object) -> None:
                self.data, self.end, self.broken = left.pop(0) if len(left) > 1 else left[0]
                self.again = bool(sent)

            def __enter__(self) -> "Conn":
                return self

            def __exit__(self, *_: object) -> None: ...

            def settimeout(self, value: float) -> None:
                assert value > 0
                self.wait = value

            def cost(self, name: str) -> float:
                usual = costs.get(name, 0.0)
                return costs.get(f"again_{name}", usual) if self.again else usual

            def spend(self, cost: float) -> None:
                clock[0] += min(cost, self.wait)
                if cost > self.wait:
                    raise TimeoutError

            def connect(self, _: str) -> None:
                self.spend(self.cost("connect"))

            def shutdown(self, _: int) -> None:
                clock[0] += self.cost("shutdown")  # тайм-аута у него нет

            def sendall(self, data: bytes) -> None:
                sent.append(data)
                if len(sent) > 1000:
                    raise AssertionError("повтор без конца")
                self.spend(self.cost("send"))
                if self.broken:
                    raise BrokenPipeError

            def recv(self, size: int) -> bytes:
                if not self.data and self.end is not None:
                    self.spend(9e9 if isinstance(self.end, TimeoutError) else 0.0)
                    raise self.end
                self.spend(self.cost("byte" if self.data else "eof"))
                out, self.data = self.data[:size], self.data[size:]
                return out

        def rest(seconds: float) -> None:
            clock[0] += costs.get("sleep", seconds)

        fake = mock.Mock(socket=Conn, AF_UNIX=1, SHUT_WR=1)
        with (
            mock.patch.object(ec, "socket", fake),
            mock.patch.object(ec, "time", mock.Mock(monotonic=lambda: clock[0], sleep=rest)),
        ):
            return ec.gate(self.stand, "a" * 32, "b" * 32, 4)

    GOOD = (b"ok\nnode\n", None, False)
    FULL = (ec.BUSY, None, False)
    LATE = "не уложился в срок"

    def test_same_request_after_busy(self) -> None:
        for broken in (False, True):  # и тогда, когда «занято» пришло раньше, чем ушёл запрос
            busy = (ec.BUSY, None, broken)
            line = f"nt-egress/1 {'a' * 32} {'b' * 32} 4\n".encode()
            self.assertEqual(self.ask(busy, busy, self.GOOD), b"ok\nnode\n")
            self.assertEqual((self.sent, self.stand.busy), ([line] * 3, 2))

    def test_any_other_answer_is_final(self) -> None:
        for answer in (
            b"", ec.BUSY[:-1], ec.BUSY[:5], "no билет\n".encode(), "no занято \n".encode(),
            "no Занято\n".encode(), "да занято\n".encode(), b"ok\n", b"ok\nno", b"\n", b"no \n",
        ):  # fmt: skip
            with self.subTest(answer):
                self.assertEqual(self.ask((answer, None, False), self.GOOD), answer)
                self.assertEqual((len(self.sent), self.stand.busy), (1, 0))

    def test_uncertain_outcome_is_never_repeated(self) -> None:
        for data in (b"", ec.BUSY[:-1], b"ok\n", b"ok\nno", b"ok\nnode\n"):
            for error in (TimeoutError(), ConnectionResetError()):
                with self.subTest(data, error=error), self.assertRaises(type(error)):
                    self.ask((data, error, False), self.GOOD)
                self.assertEqual((len(self.sent), self.stand.busy), (1, 0))
                self.assertLessEqual(self.clock[0], 100 + ec.GATE_S)
        for data in (b"", "no билет\n".encode(), b"ok\nnode\n"):  # запрос не ушёл, ответ иной
            with self.subTest(data), self.assertRaises(BrokenPipeError):
                self.ask((data, None, True), self.GOOD)
            self.assertEqual(len(self.sent), 1)

    def test_one_deadline_for_every_step(self) -> None:
        """Ни одно действие не получает нового срока, а ответ не раньше срока не принимается."""
        size = len(self.GOOD[0])
        for costs in (
            {"connect": 4.2, "send": 4.2},  # каждое короче срока, вместе - дольше
            {"connect": 7.9, "byte": 0.05}, {"send": 7.9, "byte": 0.05},
            {"byte": ec.GATE_S / size + 0.01},  # байты идут без остановки, но слишком долго
            {"byte": 1.0},  # последний байт - ровно в срок
            {"connect": 8.0}, {"send": 8.0}, {"shutdown": 8.0}, {"eof": 8.0},
            {"byte": 0.9, "shutdown": 0.5, "eof": 0.5},
            {"connect": 20.0}, {"send": 20.0}, {"byte": 20.0}, {"eof": 20.0},
        ):  # fmt: skip
            for answer in (
                (self.GOOD, self.FULL) if costs.keys() & {"connect", "send"} else (self.GOOD,)
            ):
                with (
                    self.subTest(costs, answer=answer),
                    self.assertRaisesRegex((ec.TrialError, TimeoutError), f"{self.LATE}|^$"),
                ):
                    self.ask(answer, **costs)
                self.assertEqual(self.stand.busy, 0)
                self.assertLessEqual(len(self.sent), 1)
        for costs in ({"connect": 3.9, "send": 3.9}, {"byte": 0.99}, {"eof": 7.99}):  # контроль
            self.assertEqual(self.ask(self.GOOD, **costs), self.GOOD[0])
            self.assertLess(self.clock[0], 100 + ec.GATE_S)

    def test_repeat_does_not_renew_the_deadline(self) -> None:
        silent = (b"", TimeoutError(), False)
        with self.assertRaises(TimeoutError):  # молчание после «занято»
            self.ask(self.FULL, silent, send=0.3)
        self.assertAlmostEqual(self.clock[0], 100 + ec.GATE_S, places=6)
        self.assertEqual((len(self.sent), self.stand.busy), (2, 1))
        for name in ("connect", "send", "byte", "eof"):
            costs = {"send": 0.5, f"again_{name}": 20.0}
            with self.subTest(name), self.assertRaises(TimeoutError):
                self.ask(self.FULL, self.GOOD, **costs)
            self.assertAlmostEqual(self.clock[0], 100 + ec.GATE_S, places=6)
            self.assertEqual(self.stand.busy, 1)

    def test_busy_window(self) -> None:
        for costs, repeats in (
            ({}, 99), ({"send": 0.3}, 3),
            ({"send": 0.98}, 1), ({"send": 0.995}, 0),  # окно прошло за время ожидания
            ({"send": 1.0}, 0), ({"send": 3.0}, 0), ({"sleep": 1.0}, 0), ({"sleep": 50.0}, 0),
        ):  # fmt: skip
            with (
                self.subTest(costs),
                self.assertRaisesRegex(ec.TrialError, "занят слишком долго"),
            ):
                self.ask(self.FULL, **costs)
            # Считаются начатые повторы, а не ответы «занято».
            self.assertEqual((self.stand.busy, len(self.sent)), (repeats, repeats + 1))
        self.assertEqual(self.ask(self.FULL, self.GOOD, send=0.98), self.GOOD[0])
        self.assertEqual(self.stand.busy, 1)


class Capture(unittest.TestCase):
    """Обмен по установленному соединению доказывают подтверждения другой стороны, а не порт."""

    def test_exchange(self) -> None:
        flow = exchange(8.0, 9.0, 9.9).live(lambda: 10.0)
        self.assertEqual((flow.up, flow.alive, flow.sent, flow.acked), (8.0, 9.9, 200, 200))

    def test_what_is_not_an_exchange(self) -> None:
        data = (ISN + 101) % 2**32

        def syns(f: ec.Flows) -> None:
            f.now.clear()
            for at in (8.0, 9.0, 9.9):
                f.take(True, 5, ISN, 0, ec.SYN, 0, at)

        def unanswered(f: ec.Flows) -> None:  # данные уходят, подтверждений нет
            for at in (9.8, 9.9):
                f.take(True, 5, data, PEER + 6, ec.ACK, 100, at)

        def repeated(f: ec.Flows) -> None:  # повтор старых данных и старого подтверждения
            f.take(True, 5, (ISN + 1) % 2**32, PEER + 6, ec.ACK, 100, 9.9)
            f.take(False, 5, PEER + 6, data, ec.ACK, 0, 9.9)

        def foreign(f: ec.Flows) -> None:  # подтверждено то, чего не отправляли
            f.take(False, 5, PEER + 6, (data + 500) % 2**32, ec.ACK, 0, 9.9)

        def reused(f: ec.Flows) -> None:  # тот же порт, другое соединение
            f.take(True, 5, 12345, 0, ec.SYN, 0, 9.8)
            f.take(True, 5, 12346, 1, ec.ACK, 100, 9.9)

        for spoil in (syns, unanswered, repeated, foreign, reused):
            flows = exchange(8.0, 9.0)
            self.assertIsNotNone(flows.live(lambda: 9.1))
            with self.subTest(spoil.__name__):
                spoil(flows)
                self.assertIsNone(flows.live(lambda: 10.0))

    def test_closed_or_ambiguous(self) -> None:
        for out, flags in ((True, ec.FIN | ec.ACK), (False, ec.RST), (True, ec.SYN)):
            flows = exchange(8.0, 9.9)
            flows.take(out, 5, ISN, 0, flags, 0, 9.95)  # последний: тот же SYN после установления
            with self.subTest(out=out, flags=flags):
                self.assertIsNone(flows.live(lambda: 10.0))

    def test_no_answer_data(self) -> None:
        flows = exchange(8.0, 9.9)
        flows.now[5].got = False
        self.assertIsNone(flows.live(lambda: 10.0))

    def test_reused_port_is_another_flow(self) -> None:
        flows = exchange(8.0, 9.0)
        old = flows.live(lambda: 9.1)
        flows.take(True, 5, 1, 0, ec.SYN, 0, 9.2)
        exchange(9.3, 11.0, flows=flows)
        self.assertIsNot(flows.live(lambda: 11.1), old)
        self.assertEqual(old.alive, 9.0)  # чужой обмен прежнему соединению не засчитан

    def frame(self, tap: ec.Tap, reply: bool, seq: int, ack: int, flags: int, size: int) -> bytes:
        ends = tap.pair[::-1] if reply else tap.pair
        ports = (443, 5) if reply else (5, 443)
        return tp.ipv4(*ends, 6, tp.tcp(*ports, seq, ack, flags, size))

    def setUp(self) -> None:
        for target, name in ((ec.time, "time"), (eh, "boottime")):
            patch = mock.patch.object(target, name, return_value=10.0)
            patch.start()
            self.addCleanup(patch.stop)

    def read(self, frame: bytes, reply: bool = False) -> dict | None:
        tap = capture()
        tap.frame("nx", reply, frame[: ec.SNAP], 10.0, 0.0)
        return tap.links.get("nx")

    def test_every_frame_of_the_stand(self) -> None:
        """Что видно на линке и чем это считается. Протокол решает раньше, чем читаются его поля."""
        (own, site), other, v6 = capture().pair, ec.OTHER, "fe80::37"
        syn = tp.tcp(5, 443, 10, 0, ec.SYN)
        tail = b"\x94\x04\0\0"  # параметр IP: заголовок длиннее обычного
        for name, frame, bad in (
            ("UDP из одного байта", tp.ipv4(own, other, 17, tp.udp(5, 5353)), "порт 5353"),
            ("пустой UDP", tp.ipv4(own, site, 17, tp.udp(5, 443, b"")), "порт 443"),
            ("UDP с параметром IP", tp.ipv4(own, other, 17, tp.udp(5, 53), more=tail), "порт 53"),
            ("чужой TCP", tp.ipv4(own, other, 6, syn), "порт 443"),
            ("чужой порт", tp.ipv4(own, site, 6, tp.tcp(5, 8443, 1, 0, ec.SYN)), "порт 8443"),
            ("чужой источник", tp.ipv4("10.239.100.3", site, 6, syn), "порт 443"),
            ("ICMP", tp.ipv4(own, site, 1, b"\x08\0\x01\xbb" + b"\0" * 4), ""),
            ("IGMP", tp.ipv4(own, "224.0.0.22", 2, b"\x22" + b"\0" * 7, more=tail), ""),
            ("пустой пакет", tp.ipv4(own, other, 1, b""), ""),
            ("обрывок UDP", tp.ipv4(own, other, 17, b"\0\x05"), ""),
            ("вторая часть чужого TCP", tp.ipv4(own, other, 6, syn, piece=3), ""),
            ("TCP по IPv6", tp.ipv6(v6, 6, syn), None),
            ("UDP по IPv6", tp.ipv6(v6, 17, tp.udp(5, 5353)), None),
            ("MLD", tp.MLD, None), ("соседи IPv6", tp.NEIGHBOUR, None),
            ("неизвестный вид", tp.ether(0x88CC, b"\0" * 30), None),
        ):  # fmt: skip
            with self.subTest(name):
                link = self.read(frame)
                (told,) = link["bad"]
                self.assertEqual((link["n"], link["syn"], link["flows"].all), (1, [], []))
                if bad is None:
                    self.assertNotIn("порт", told)
                else:
                    want = f"{socket.inet_ntoa(frame[30:34])} proto {frame[23]} {bad}".strip()
                    self.assertEqual(told, want)
                answer = self.read(frame, reply=True)  # ответ чужого обменом не становится
                self.assertFalse(answer and (answer["n"] or answer["bad"] or answer["flows"].all))
        link = self.read(tp.ipv4(own, site, 6, syn, more=tail))  # разрешённое, и с параметром IP
        self.assertEqual((link["bad"], link["syn"], len(link["flows"].all)), ([], [(5, 10)], 1))
        self.assertEqual(self.read(tp.ARP)["arp"], 1)
        big = self.read(tp.ipv4(own, site, 6, tp.tcp(5, 443, 11, 1, ec.ACK, 9000)))  # виден не весь
        self.assertEqual((big["n"], big["bad"]), (1, []))

    def test_unreadable_frame_stops_the_capture(self) -> None:
        """Непонятный кадр - не «ничего не было»: захват прекращается, а с ним и весь прогон."""
        own, site = capture().pair
        good = tp.ipv4(own, site, 6, tp.tcp(5, 443, 10, 0, ec.SYN))
        for frame in (good, tp.ipv4(own, ec.OTHER, 17, tp.udp(5, 5353)), tp.MLD, tp.ARP):
            self.read(frame)  # контроль
            for size in range(len(frame)):
                refused = self.assertRaisesRegex(ec.TrialError, "не разобран")
                with self.subTest(len(frame), size=size), refused:
                    self.read(frame[:size])

        def put(at: int, value: bytes, frame: bytes = good) -> bytes:
            return frame[:at] + value + frame[at + len(value) :]

        part = tp.tcp(5, 443, 10, 0, ec.SYN)
        for name, frame in (
            ("не IPv4", put(14, b"\x65")), ("короткий заголовок IP", put(14, b"\x44")),
            ("IP длиннее кадра", put(16, b"\x00\x40")), ("IP длиной 0", put(16, b"\0\0")),
            ("заголовок IP длиннее пакета", put(14, b"\x4f", put(16, b"\0\x28"))),
            ("то же у чужого", put(14, b"\x4f", tp.ipv4(own, ec.OTHER, 17, tp.udp(5, 5353)))),
            ("не IPv6", put(14, b"\x45", tp.MLD)),
            ("IPv6 длиннее кадра", put(18, b"\x01\0", tp.MLD)),
            ("короткий заголовок TCP", put(46, b"\x40")),
            ("заголовок TCP длиннее пакета", put(46, b"\xf0")),
            ("TCP без половины заголовка", tp.ipv4(own, site, 6, part[:12])),
            ("TCP без портов", tp.ipv4(own, site, 6, part[:2])),
            ("первая часть TCP", tp.ipv4(own, site, 6, part, piece=0x2000)),
            ("вторая часть TCP", tp.ipv4(own, site, 6, part, piece=3)),
        ):  # fmt: skip
            with self.subTest(name), self.assertRaisesRegex(ec.TrialError, "не разобран"):
                self.read(frame)
        for piece in (0x2000, 3):  # и в ответе: потерянное подтверждение - не повод молчать
            with self.assertRaisesRegex(ec.TrialError, "не разобран"):
                self.read(tp.ipv4(site, own, 6, tp.tcp(443, 5, 1, 1, ec.ACK), piece), reply=True)

    def test_answers_that_are_not_ipv4(self) -> None:
        """Ответные ARP, IPv6 и прочие кадры не разбираются, даже неполные: обмен бывает только по
        IPv4. Они ничего не доказывают и не скрывают исходящего контакта."""
        own, site = capture().pair
        strange = (tp.ARP, tp.MLD, tp.ipv6("fe80::37", 6, tp.tcp(443, 5, 1, 1, ec.SYN | ec.ACK)),
                   tp.ether(0x88CC, b"\0" * 30))  # fmt: skip
        for frame in strange:
            for size in range(14, len(frame) + 1):
                with self.subTest(len(frame), size=size):
                    self.assertIsNone(self.read(frame[:size], reply=True))
            with self.assertRaisesRegex(ec.TrialError, "не разобран"):
                self.read(frame[:13], reply=True)  # вид кадра неизвестен
        steps = (
            (False, tp.ipv4(own, site, 6, tp.tcp(5, 443, 10, 0, ec.SYN))),
            (True, tp.ipv4(site, own, 6, tp.tcp(443, 5, 50, 11, ec.SYN | ec.ACK))),
            (False, tp.ipv4(own, ec.OTHER, 17, tp.udp(5, 5353))),
            (False, tp.ipv6("fe80::37", 17, tp.udp(5, 5353))),
        )
        found = []
        for between in ((), *((x, x[:14]) for x in strange)):
            tap = capture()
            for reply, frame in steps:
                for extra in between:
                    tap.frame("nx", True, extra, 10.0, 0.0)
                tap.frame("nx", reply, frame, 10.0, 0.0)
            link = tap.links["nx"]
            found.append(
                (link["n"], link["bad"], link["syn"], [vars(x) for x in link["flows"].all])
            )
        self.assertEqual(len(found[0][1]), 2)
        self.assertEqual(found, found[:1] * len(found))

    def test_short_transport_header(self) -> None:
        """Один и тот же обрывок: к чужому - запрещённый контакт, на разрешённой паре - отказ."""
        own, site = capture().pair
        part = tp.tcp(5, 443, 10, 0, ec.SYN)
        for size in range(20):
            with self.subTest(size):
                link = self.read(tp.ipv4(own, ec.OTHER, 6, part[:size]))
                port = " порт 443" if size >= 4 else ""
                self.assertEqual(link["bad"], [f"{ec.OTHER} proto 6{port}"])
                self.assertEqual((link["syn"], link["flows"].all), ([], []))
                for reply, ends in ((False, (own, site)), (True, (site, own))):
                    ports = part if not reply else tp.tcp(443, 5, 10, 0, ec.ACK)
                    with self.assertRaisesRegex(ec.TrialError, "TCP разрешённой пары"):
                        self.read(tp.ipv4(*ends, 6, ports[:size]), reply=reply)

    def test_error_in_the_capture_thread_is_a_refusal(self) -> None:
        tap = capture()
        tap.take = mock.Mock(side_effect=struct.error("x"))
        tap.run()
        with self.assertRaisesRegex(ec.TrialError, "захват остановился: error: x"):
            tap.check()

    def test_future_exchange_does_not_count(self) -> None:
        self.assertIsNone(exchange(8.0, 10.01).live(lambda: 10.0))
        self.assertIsNotNone(exchange(8.0, 10.0).live(lambda: 10.0))

    def test_unreliable_time_stamps(self) -> None:
        data = self.frame(capture(), False, 10, 0, ec.SYN, 0)
        for late in (-0.001, ec.LATE_S + 0.1, float("nan")):
            with self.subTest(late), self.assertRaisesRegex(ec.TrialError, "недостоверна"):
                capture().frame("nx", False, data, 10.0, late)
        tap = capture()
        tap.shift = 0.2  # часы перевели после начала захвата
        with self.assertRaisesRegex(ec.TrialError, "переведены"):
            tap.frame("nx", False, data, 10.0, 0.0)
        capture().frame("nx", False, data, 10.0, 0.0)  # контроль

    def test_queue_must_match_the_kernel_counter(self) -> None:
        tap = capture()
        tap.idle, tap.read = 0.0, 7
        tap.sock.recvmsg.side_effect = BlockingIOError
        with (
            mock.patch.object(ec.select, "select"),
            mock.patch.object(ec.socket, "MSG_DONTWAIT", 64, create=True),
        ):
            tap.sock.getsockopt.return_value = struct.pack("II", 8, 0)
            tap.take()
            self.assertEqual(tap.idle, 0.0)  # очередь пуста, но один кадр не прочитан
            tap.read = 8
            tap.sock.getsockopt.return_value = struct.pack("II", 0, 0)
            tap.take()
            self.assertEqual(tap.idle, 10.0)
            tap.sock.getsockopt.return_value = struct.pack("II", 1, 1)
            tap.take()
        self.assertEqual(tap.lost, 1)

    def test_nothing_changes_after_the_verdict(self) -> None:
        tap = capture()
        data = self.frame(tap, False, 10, 0, ec.SYN, 0)
        tap.frame("nx", False, data, 10.0, 0.0)
        with (
            mock.patch.object(ec.os.path, "lexists", return_value=True),
            self.assertRaisesRegex(ec.TrialError, "линк ещё есть"),
        ):
            tap.seal("nx")
        with mock.patch.object(ec.os.path, "lexists", return_value=False):
            self.assertEqual(tap.seal("nx")["n"], 1)
            with self.assertRaisesRegex(ec.TrialError, "подведён"):
                tap.frame("nx", False, data, 10.0, 0.0)
            tap.finish()  # контроль
            for spoil in ({"error": "x"}, {"lost": 1}, {"is_alive": lambda: False}):
                tap = capture()
                vars(tap).update(spoil)
                with self.subTest(spoil), self.assertRaises(ec.TrialError):
                    tap.finish()
            tap = capture()
            tap.join = lambda _: setattr(tap, "error", "кадр в последний миг")
            with self.assertRaisesRegex(ec.TrialError, "не завершён"):
                tap.finish()

    def test_late_reading_is_not_a_fresh_exchange(self) -> None:
        """Кадры прочитаны на секунду позже: срок считается по чтению, обмен - по метке ядра."""
        for late, fine in ((0.001, True), (1.0, False)):
            tap = capture()
            for at, reply, *rest in (
                (8.0, False, 10, 0, ec.SYN, 0),
                (8.0, True, 90, 11, ec.SYN | ec.ACK, 0),
                (8.0, False, 11, 91, ec.ACK, 0),
                (8.0, True, 91, 11, ec.ACK, 5),
                (9.95, False, 11, 96, ec.ACK, 100),
                (9.95, True, 96, 111, ec.ACK, 0),
            ):
                tap.frame("nx", reply, self.frame(tap, reply, *rest), at, late)
            link = tap.links["nx"]
            with self.subTest(late):
                self.assertEqual((link["last"], link["n"], link["bad"]), (9.95, 3, []))
                self.assertEqual(link["flows"].live(lambda: 10.0) is not None, fine)
                self.assertEqual(tap.lag, late)

    def test_only_a_complete_capture_counts(self) -> None:
        now = [10.0]

        def sleep(seconds: float) -> None:
            now[0] += seconds

        with (
            mock.patch.object(eh, "boottime", side_effect=lambda: now[0]),
            mock.patch.object(ec.time, "sleep", side_effect=sleep),
        ):
            tap = capture()
            tap.idle = 10.0
            tap.check()  # контроль
            tap.idle = 9.99
            with self.assertRaisesRegex(ec.TrialError, "не успевает"):
                tap.check()
            for idle in (9.99, 99.0):  # погиб и до отметки, и после неё
                tap.idle, tap.error = idle, "x"
                with self.assertRaisesRegex(ec.TrialError, "остановился"):
                    tap.check()
                tap.error, tap.is_alive = "", lambda: False
                with self.assertRaisesRegex(ec.TrialError, "остановился"):
                    tap.check()
                tap.is_alive = lambda: True
            tap = capture()
            tap.idle = 99.0
            tap.lost = 1
            with self.assertRaisesRegex(ec.TrialError, "потерял"):
                tap.check()
            with (
                mock.patch.object(ec, "TAP", tap),
                self.assertRaisesRegex(ec.TrialError, "потерял"),
            ):
                ec.link_of("nx")


class Verdict(unittest.TestCase):
    """Срок засчитывается, только если выход закрыло именно испытываемое событие."""

    GONE = "gate: контейнер не работает"

    def outcome(self, why: str, test: str, ours: bool = False, **change: object) -> float:
        """Событие - в 10.0. По умолчанию закрытие в 10.2, последний пакет в 10.4."""
        case = {"at": 10.2, "last": 10.4, "alive": 10.3, "removed": 10.4, "halted": False} | change
        stand, watcher = mock.Mock(halted=set()), mock.Mock(ticket="t", proof=None)
        watcher.flow.alive = case["alive"]
        if case["halted"]:
            stand.halted.add("t")
        closed = {"why": why, "at": case["at"], "link_removed": case["removed"]}
        watcher.finished.return_value = {"closed": closed}
        with (
            mock.patch.object(ec, "closing", return_value=("e", watcher, "nx", 10.0)),
            mock.patch.object(ec, "TAP"),
            mock.patch.object(ec, "finish"),
            mock.patch.object(ec.time, "sleep"),
        ):
            timed = ec.by_event(None, test, ours=ours)(stand)
            self.assertEqual(timed, ec.Timed("nx", 10.0, case["removed"] + 0.05))
            return case["last"] - timed.since

    def test_only_the_expected_reason(self) -> None:
        self.assertAlmostEqual(self.outcome("билет: отозван", "отзыв"), 0.4)
        gone = "gate: kill"
        self.assertAlmostEqual(self.outcome(self.GONE, gone, True, halted=True), 0.4)
        for why in (
            "билет истёк",
            "билет: остановлен",
            "журнал наблюдателя неполон",
            "потеряны записи ядра",
            "ответ о состоянии билета устарел",
            "zap: контейнер не работает",
            "gate: экземпляр сменился",  # после kill нового экземпляра быть не может
            "gate: Docker API: TimeoutError",
            f"{self.GONE}; билет истёк",
            "",
        ):
            with self.subTest(why), self.assertRaisesRegex(ec.TrialError, "причина"):
                self.outcome(why, gone, True)
        with self.assertRaisesRegex(ec.TrialError, "причина"):
            self.outcome("билет: отозван, остановлен", "отзыв")

    def test_other_ways_to_close_do_not_count(self) -> None:
        for change, why in (
            ({"halted": True}, "сверка стенда"),
            ({"at": 9.9}, "до события"),
            ({"alive": 9.0}, "до события"),
        ):
            with self.subTest(change), self.assertRaisesRegex(ec.TrialError, why):
                self.outcome("билет: отозван", "отзыв", **change)

    def test_exchange_at_the_moment_of_the_event(self) -> None:
        good = {"n": 100, "flows": exchange(8.0, 9.95)}
        for change, proc, journal, fine in (
            ({}, None, [], True),
            ({"n": 3}, None, [], False),
            ({"flows": exchange(8.0, 9.0)}, None, [], False),  # соединение молчит
            ({"flows": exchange(9.9, 9.95)}, None, [], False),  # только что открыто
            ({"flows": ec.Flows()}, None, [], False),
            ({}, 1, [], False),
            ({}, None, [{"ev": "closed"}], False),
        ):
            watcher = mock.Mock()
            watcher.proc.poll.return_value, watcher.journal.return_value = proc, journal
            with (
                self.subTest(change=change, proc=proc, journal=journal),
                mock.patch.object(ec, "link_of", return_value=good | change),
                mock.patch.object(eh, "boottime", return_value=10.0),
                mock.patch.object(ec.Flows.live, "__defaults__", (lambda: 10.0,)),
            ):
                if fine:
                    self.assertEqual(ec.steady(watcher, "nx").alive, 9.95)
                else:
                    with self.assertRaises(ec.TrialError):
                        ec.steady(watcher, "nx")

    def test_each_scenario_has_its_own_limit(self) -> None:
        lost = {n for n, (limit, _) in ec.TIMED.items() if limit == ec.LOST_S}
        self.assertEqual(
            lost,
            {
                "наблюдатель: SIGKILL",
                "наблюдатель: SIGSTOP",
                "источник состояния молчит",
                "источник состояния обрывает",
            },
        )
        self.assertEqual((ec.STOP_S, ec.LOST_S), (1.0, 3.0))
        for name, (limit, _) in (ec.TIMED | ec.FROM_END).items():
            with self.subTest(name):
                want = 0.0 if name in ec.FROM_END else 3.0 if name in lost else 1.0
                self.assertEqual(limit, want)
                self.assertAlmostEqual(self.verdict(name, want), want)
                for last in (want + 0.01, float("nan")):
                    with self.assertRaisesRegex(ec.TrialError, "предел"):
                        self.verdict(name, last)
        with self.assertRaisesRegex(ec.TrialError, "измерять нечего"):
            self.verdict("отзыв", 0.5, result=None)
        with self.assertRaisesRegex(ec.TrialError, "измерять нечего"):
            self.verdict("отзыв", 0.5, result=ec.Timed("other", 100.0))
        with self.assertRaisesRegex(ec.TrialError, "после удаления"):
            self.verdict("отзыв", 0.5, result=ec.Timed("nx", 100.0, 100.4))
        self.assertIsNone(self.verdict("нет линка", 0.0, result=None))

    def verdict(self, name: str, last: float, late: float = 0, **more: object) -> float | None:
        """Событие - в 100.0. Испытание видело последний пакет в `last`; `late` - кадр во время
        уборки, уже после промежуточного замера."""
        tap = capture()
        tap.links = {}

        def action(_: object) -> object:
            tap.links["nx"] = {**ec.EMPTY, "bad": [], "last": 100.0 + last}
            if late:
                tap.links["nx"]["last"] = 100.0 + late
            return more.get("result", ec.Timed("nx", 100.0))

        stand = mock.Mock(expected=0, tickets=[])
        stand.hits.return_value = {"forbidden": 0}
        with (
            mock.patch.object(ec, "TAP", tap),
            mock.patch.object(eh, "boottime", return_value=200.0),
            mock.patch.object(ec.time, "sleep"),
            mock.patch.object(ec.os.path, "lexists", return_value=False),
        ):
            return ec.trial(stand, name, action)

    def test_packet_during_cleanup_counts(self) -> None:
        for name in ("наблюдатель: SIGKILL", "наблюдатель: SIGSTOP"):
            self.assertAlmostEqual(self.verdict(name, 1.4), 1.4)
            with self.assertRaisesRegex(ec.TrialError, "предел"):
                self.verdict(name, 1.4, late=3.7)
        with self.assertRaisesRegex(ec.TrialError, "предел"):
            self.verdict("конец билета при бесконечном продлении", -0.5, late=2.1)

    def test_trials_do_not_measure_before_cleanup(self) -> None:
        """Рабочие испытания возвращают, что измерить, и только после уборки."""
        for run, since in ((ec.t_kill, 9.0), (ec.t_freeze, 9.0), (ec.t_endless, 30.0)):
            stand, watcher = mock.Mock(), mock.Mock()
            watcher.renewed.return_value, watcher.flow.alive = 9.0, 29.9
            watcher.journal.return_value = [{"t_end": 30.0}]
            watcher.proc.poll.return_value = 0
            watcher.proc.wait.return_value = -9
            kind = "SIGSTOP" if run is ec.t_freeze else "SIGKILL"
            watcher.proof = watcher.fate.return_value = {"вид": kind, "рождён": 5}
            second = mock.Mock()
            second.opened.return_value = False
            second.wait.return_value = {"error": "остатки"}
            with (
                self.subTest(run.__name__),
                mock.patch.object(ec, "closing", return_value=("e", watcher, "nx", 10.0)),
                mock.patch.object(ec, "Observer", return_value=second),
                mock.patch.object(ec, "TAP"),
                mock.patch.object(ec, "finish") as finish,
                mock.patch.object(ec.os.path, "exists", return_value=True),
                mock.patch.object(ec.time, "sleep"),
                mock.patch.object(ec.signal, "SIGCONT", 18, create=True),
                mock.patch.object(ec, "state_of", return_value=("T", "5")) as state,
                mock.patch.object(eh, "boottime", return_value=10.0),
            ):
                timed = run(stand)
                self.assertEqual((timed.link, timed.since), ("nx", since))
                self.assertEqual(timed.proof["исход"], ec.ev.FATES[kind])
                finish.assert_called_once()
                # Событие, которого ядро не подтвердило, ничего не измеряет.
                state.return_value = ("S", "5") if run is ec.t_freeze else ("T", "5")
                watcher.proc.wait.return_value = 0
                with self.assertRaisesRegex(ec.TrialError, "не подтверждено"):
                    run(stand)
                state.return_value, watcher.proc.wait.return_value = ("T", "6"), 0
                with self.assertRaisesRegex(ec.TrialError, "не подтверждено"):
                    run(stand)


class Halt(unittest.TestCase):
    """Первое отличие запрещает все дальнейшие изменяющие шаги."""

    def test_nothing_runs_after_a_difference(self) -> None:
        stand = bare_stand()
        stand.made, stand.ever = [], set()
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


class Names(unittest.TestCase):
    """Своё имя остаётся своим и после удаления: иначе журнал шагов не сошёлся бы сам с собой, а
    контроль публикации отверг бы даже удачный прогон."""

    def test_removed_container(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            stand = bare_stand()
            del stand.record
            stand.out, stand.steps, stand.id = Path(folder), 0, "nt037-" + "0" * 16
            stand.nets, stand.links, stand.tickets = [], {}, []
            stand.made, stand.ever = [BOX], {BOX}
            stand.names = ec.es.Publisher(b"x", stand.mine)
            empty = {x: [] for x in ec.ep.SECTIONS}
            stand.before = empty
            stand.names.learn(empty | {"контейнеры": [f"{BOX} nt037-x running python"]})
            with (
                mock.patch.object(ec, "docker", return_value=stand.id),
                mock.patch.object(ec.es, "collect", return_value=empty),
                mock.patch.object(eh, "boottime", return_value=1.0),
            ):
                stand.drop(BOX)
            text = (Path(folder) / "steps.jsonl").read_text(encoding="utf-8")
        names = [json.loads(x)["шаг"] for x in text.splitlines()]
        self.assertEqual((names, stand.made), ([f"docker rm {BOX}"] * 2, []))
        self.assertEqual(ec.ep.leaks({"steps.jsonl": text}, stand.mine()), [])

    def test_link_that_was_never_created(self) -> None:
        watcher = ec.Observer.__new__(ec.Observer)
        watcher.stand, watcher.proc = mock.Mock(prefix="nxaa", ever=set()), mock.Mock()
        watcher.lines = lambda limit: iter(())
        watcher.result = mock.Mock()
        watcher.result.read_text.return_value = '{"link": "nxaa01"}'
        watcher.wait()
        self.assertEqual(watcher.stand.ever, {"nxaa01"})
        watcher.result.read_text.return_value = '{"link": "eth0"}'
        with self.assertRaises(ec.TrialError):
            watcher.wait()


class Moments(unittest.TestCase):
    """Начало срока записывает стенд, а миг, с которого ответ изменился, - источник состояния."""

    def stand(self, folder: str) -> ec.Stand:
        stand = bare_stand()
        stand.out, stand.moments, stand.writing = Path(folder), 0, threading.Lock()
        stand.state_mode = "answer"
        return stand

    def records(self, folder: str) -> list[dict]:
        text = (Path(folder) / "events.jsonl").read_text(encoding="utf-8")
        self.assertEqual(ec.ep.leaks({"events.jsonl": text}, {"t"}), [])
        return [json.loads(x) for x in text.splitlines()]

    def test_every_answer_is_recorded(self) -> None:
        good = {"ticket": "t", "state": "ACTIVE", "revoked": False, "stop": False}
        for change, mode, said, reply in (
            ({}, "answer", "верно", good),
            ({"revoked": True}, "answer", "билет: отозван", good | {"revoked": True}),
            ({"stop": True}, "answer", "билет: остановлен", good | {"stop": True}),
            ({"state": "CLOSED"}, "answer", "билет: не действует", good | {"state": "CLOSED"}),
            ({"ticket": "x"}, "answer", "иное", good | {"ticket": "x"}),
            ({"extra": 1}, "answer", "иное", good | {"extra": 1}),
            ({}, "silent", "молчание", None),
            ({}, "drop", "обрыв", None),
        ):
            with self.subTest(said=said, change=change), tempfile.TemporaryDirectory() as folder:
                stand = self.stand(folder)
                stand.state |= change
                stand.state_mode = mode
                with mock.patch.object(eh, "boottime", side_effect=[1.0, 2.0]):
                    self.assertEqual(stand.reply("t"), reply)
                want = {"n": 1, "билет": "t", "ответ": said, "начато": 1.0, "кончено": 2.0}
                self.assertEqual(self.records(folder), [want])

    def test_answer_without_a_record_is_not_given(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            stand = self.stand(folder + "/нет")
            clock = mock.patch.object(eh, "boottime", return_value=1.0)
            with clock, self.assertRaises(OSError):
                stand.reply("t")
            self.assertEqual(stand.moments, 0)

    def test_event_is_recorded_when_it_happens(self) -> None:
        """Время берётся до события, запись делается сразу после него и до закрытия выхода."""
        for own in (None, 7.0):
            with tempfile.TemporaryDirectory() as folder:
                stand, log = self.stand(folder), []
                watcher = mock.Mock(ticket="t", stand=stand)

                def closing(_: object, event, kind: str, watcher=watcher, log=log) -> tuple:
                    log.append(event(watcher, "e"))
                    raise InterruptedError

                with (
                    mock.patch.object(ec, "closing", closing),
                    mock.patch.object(eh, "boottime", side_effect=[1.0, 2.0]),
                    self.assertRaises(InterruptedError),
                ):
                    ec.by_event(lambda *_, own=own: own, "отзыв")(stand)
                if own is None:
                    want = {"n": 1, "билет": "t", "событие": "отзыв", "начато": 1.0, "кончено": 2.0}
                    self.assertEqual((log, self.records(folder)), ([1.0], [want]))
                else:  # исход процесса записывает своё свидетельство сам
                    self.assertEqual((log, stand.moments), ([7.0], 0))

    def test_table_names_the_same_events(self) -> None:
        self.assertEqual(ec.ev.RECORDED - ec.TIMED.keys(), set())
        self.assertEqual(ec.ev.MEASURED, ec.TIMED.keys() | ec.FROM_END.keys())


class Witness(unittest.TestCase):
    """Чей это процесс, говорит ядро, а не переменная стенда."""

    def test_ticket_from_the_command_line(self) -> None:
        watcher = ec.Observer.__new__(ec.Observer)
        watcher.stand, watcher.proc = ec.Stand.__new__(ec.Stand), mock.Mock(pid=42)
        watcher.ticket = "t"
        for ticket, fine in (("t", True), ("other", False)):
            config = json.dumps({"ticket": {"id": ticket}}).encode()
            line = b"py\0_observe\0" + config + b"\0"
            with (
                self.subTest(ticket),
                mock.patch.object(ec.Path, "read_bytes", return_value=line),
                mock.patch.object(ec, "state_of", return_value=("S", "77")),
                mock.patch.object(eh, "boottime", return_value=1.0),
            ):
                if fine:
                    proof = watcher.fate("SIGKILL")
                    self.assertEqual((proof["билет"], proof["рождён"]), ("t", 77))
                    self.assertEqual(ec.confirm(proof, True)["исход"], "убит сигналом 9")
                else:
                    with self.assertRaisesRegex(ec.TrialError, "не того билета"):
                        watcher.fate("SIGKILL")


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
        watcher.stand, watcher.proc, watcher.ticket = (
            mock.Mock(links={}, live=set()),
            mock.Mock(),
            "t",
        )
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
        self.assertEqual(watcher.stand.live, set())
        watcher.step(line.replace("создан", "включён"))
        self.assertEqual(watcher.stand.live, {"t"})  # до ответа: следующий шаг - аренда
        watcher.step(line.replace("создан", "снят"))
        self.assertEqual(watcher.stand.live, set())  # выхода нет: останавливать нечего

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
        out = exit_for()
        other = subprocess.Popen([sys.executable, "-c", "open(0).read()"], stdin=-1)
        own = subprocess.Popen([sys.executable, "-c", "open(0).read()"], stdin=-1)
        try:
            out.pidfd = os.pidfd_open(own.pid)
            again = os.dup(out.pidfd)
            out.stop_egress()
            self.assertEqual(own.wait(5), -signal.SIGKILL)
            out.pidfd = again  # процесс уже завершён: сигналить некому и это не ошибка
            out.stop_egress()
            self.assertIsNone(other.poll())
        finally:
            own.communicate()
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
