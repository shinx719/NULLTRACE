"""Журнал ядра и причина загрузки модулей T-037 на синтетике: ни root, ни tracefs, ни Docker.
Запуск: python3 <файл>. В CI его классы запускает `test_egress_snapshot.py`."""

import copy
import json
import re
import threading
import unittest
from collections.abc import Callable
from typing import Any
from unittest import mock

import egress_cause as ec
import egress_snapshot as es

DOCKERD, CONTAINERD, THREAD, KWORKER = 900, 700, 905, 40
ALIASES = {
    "xt_nat": {"ipt_SNAT", "ipt_DNAT", "ip6t_SNAT", "ip6t_DNAT"},
    "nf_conntrack_netlink": {"ip_conntrack_netlink", "nfnetlink-subsys-1", "nfnetlink-subsys-2"},
}
MODPROBE = "/sbin/modprobe"


def form(kind: str) -> str:
    """Файл `format` в том виде, в каком его печатает ядро v7.0."""
    _, fields, shown = ec.EVENTS[kind]
    common = dict.fromkeys(ec.SHARED, "unsigned char") | {"common_pid": "int"}
    lines = [
        f"\tfield:{kept} {name};\toffset:0;\tsize:1;\tsigned:0;"
        for name, kept in (common | fields).items()
    ]
    return f'name: {kind}\nID: 7\nformat:\n{chr(10).join(lines)}\n\nprint fmt: "{shown}", REC->x\n'


class Kernel(ec.Files):
    """Поддельные /sys и /proc: пишет события так же, как ядро, и только пока запись включена."""

    def __init__(self) -> None:
        self.now, self.made, self.lines, self.pid = 5_000_000, False, [], 2000
        self.stand = threading.get_native_id()
        self.globals = dict.fromkeys(ec.COMMON, "0\n")
        self.own: dict[str, str] = {}
        self.others: list[str] = []
        self.lost = dict.fromkeys(ec.LOSSES, 0)
        self.extra = 0  # записей, которых нет в тексте
        self.starts = {DOCKERD: "111", CONTAINERD: "99"}
        self.exes = {DOCKERD: "/usr/bin/dockerd", CONTAINERD: "/usr/bin/containerd"}
        self.busy = False
        self.inode, self.owned = 70, []
        self.names_of = {k: k for k in ec.EVENTS}

    def tick(self) -> int:
        self.now += 10
        return self.now

    def emit(self, pid: int, kind: str, body: str, comm: str = "some name") -> None:
        at = self.tick()
        if not self.made or self.own.get("tracing_on") != "1":
            return
        self.lines.append(
            f"{comm:>16}-{pid:<7d} [001] ..... {at // 10**6:5d}.{at % 10**6:06d}: {kind}: {body}"
        )

    def fork(self, parent: int) -> int:
        self.pid += 1
        body = f"comm=some name pid={parent} child_comm=other child_pid={self.pid}"
        self.emit(parent, "sched_process_fork", body)
        return self.pid

    def execute(self, pid: int, program: str) -> None:
        if f'"{program}"' in self.own.get("events/sched/sched_process_exec/filter", ""):
            body = f"filename={program} pid={pid} old_pid={pid}"
            self.emit(pid, "sched_process_exec", body)

    def leave(self, pid: int) -> None:
        self.emit(pid, "sched_process_exit", f"comm=x pid={pid} prio=120 group_dead=true")

    def ask(self, pid: int, name: str, wait: int = 1) -> None:
        body = f"{name} wait={wait} call_site=xt_request_find_target [x_tables]"
        self.emit(pid, "module_request", body)

    def load(self, pid: int, name: str) -> None:
        self.emit(pid, "module_load", f"{name} ")

    def modprobe(self, *names: str, parent: int = KWORKER) -> int:
        pid = self.fork(parent)
        self.execute(pid, MODPROBE)
        for name in names:
            self.load(pid, name)
        self.leave(pid)
        return pid

    def check(self, program: str) -> int:
        pid = self.fork(self.stand)
        self.execute(pid, program)
        self.leave(pid)
        return pid

    # То, чем пользуется Watch

    def read(self, path: str) -> str:
        if path == "/proc/sys/kernel/modprobe":
            return MODPROBE + "\n"
        if path.startswith("/proc/"):
            pid = int(path.split("/")[2])
            parent = "2" if pid in (KWORKER, 41) else "1"
            return f"{pid} (a) b) S {parent} " + "0 " * 17 + self.starts.get(pid, "5") + " 0"
        name = path.removeprefix(f"{ec.TRACING}/")
        if name in self.globals:
            return self.globals[name]
        name = name.removeprefix(f"{ec.INSTANCES}/{ec.NAME}/")
        if name.endswith("/format"):
            return form(name.split("/")[2])
        if name.startswith("per_cpu/"):
            count = (len(self.lines) if "cpu1/" in name else 0) + self.extra
            rows = {"entries": count, **self.lost, "bytes": 5, "read events": 0}
            return "".join(f"{k}: {v}\n" for k, v in rows.items()) + "now ts: 12.5\n"
        if name == "trace":
            head = f"# tracer: nop\n#\n# entries-in-buffer/entries-written: {len(self.lines)}/"
            return head + f"{len(self.lines)}   #P:2\n#\n" + "\n".join(self.lines) + "\n"
        return ("local global [mono]" if name == "trace_clock" else self.own[name]) + "\n"

    def write(self, path: str, text: str) -> None:
        self.own[path.removeprefix(f"{ec.TRACING}/{ec.INSTANCES}/{ec.NAME}/")] = text

    def names(self, path: str) -> list[str]:
        if path == "/proc":
            return ["1", "2", str(KWORKER), "41", str(CONTAINERD), str(DOCKERD), "self"]
        if path.endswith("/task"):
            pid = int(path.split("/")[2])
            return [str(pid), str(THREAD)] if pid == DOCKERD else [str(pid)]
        if path.endswith("/per_cpu"):
            return ["cpu0", "cpu1"]
        return [*self.others, *([ec.NAME] if self.made else [])]

    def link(self, path: str) -> str:
        pid = int(path.split("/")[2])
        if pid not in self.exes:
            raise FileNotFoundError
        return self.exes[pid]

    def make(self, path: str) -> None:
        self.made, self.inode = True, self.inode + 1

    def mark(self, path: str) -> list[int]:
        if not self.made:
            raise FileNotFoundError
        return [12, self.inode]

    def remove(self, path: str) -> None:
        if self.busy:
            raise OSError(16, "busy")
        self.made = False


def docker_start(kernel: Kernel) -> None:
    """Верный ход: iptables от dockerd просит xt_nat, сам dockerd - nf_conntrack_netlink."""
    kernel.ask(41, "net-pf-10")  # постороннее, но до цепочек
    kernel.modprobe()
    iptables = kernel.fork(THREAD)
    kernel.ask(iptables, "ipt_DNAT")
    kernel.modprobe("xt_nat")
    kernel.leave(iptables)
    kernel.ask(DOCKERD, "nfnetlink-subsys-1")
    kernel.modprobe("nf_conntrack_netlink")


def watch(kernel: Kernel) -> ec.Watch:
    return ec.Watch(
        kernel.owned.append, kernel, kernel.tick, kernel.check, lambda x: set(ALIASES[x])
    )


def observe(
    action: Callable[[Kernel], None] = docker_start, kernel: Kernel | None = None
) -> dict[str, Any]:
    kernel = kernel or Kernel()
    with watch(kernel) as seen:
        action(kernel)
    assert seen.cause is not None
    return seen.cause


RUN = {"run_id": 123456, "попытка": 1, "активация": "a1" * 20, "код": "b2" * 20}


def good(step: int, stamp: str, since: float) -> dict[str, Any]:
    """`cause.json` успешного прогона, привязанный к своему шагу."""
    cause = observe()
    until = since + cause["окно"]["длилось"] / 1e6
    bound = {"запуск": RUN, "шаг": step, "отпечаток": stamp, "с": since, "до": until}
    return {"привязка": bound, **cause}


class Cause(unittest.TestCase):
    def why(self, action: Callable[[Kernel], None], kernel: Kernel | None = None) -> list[str]:
        return ec.judge(observe(action, kernel))

    def test_docker_is_the_cause(self) -> None:
        cause = observe()
        self.assertEqual(ec.judge(cause), [])
        text = json.dumps(cause, ensure_ascii=False)
        for foreign in ("some name", "net-pf-10", MODPROBE, str(DOCKERD), "call_site"):
            self.assertNotIn(foreign, text)
        self.assertEqual({x["роль"] for x in cause["процессы"]} - {None}, {*ec.ROLES} - {
            "containerd"})  # fmt: skip

    def test_descendant_of_containerd(self) -> None:
        def start(k: Kernel) -> None:
            shim = k.fork(CONTAINERD)
            child = k.fork(k.fork(shim))
            k.leave(shim)  # предок завершился позже рождения ребёнка: цепочка цела
            k.ask(child, "ipt_SNAT")
            k.modprobe("xt_nat")
            k.ask(THREAD, "nfnetlink-subsys-1")
            k.modprobe("nf_conntrack_netlink")

        self.assertEqual(self.why(start), [])

    def test_wrong_cause(self) -> None:
        """Каждый ход отличается от верного одним обстоятельством."""

        def second(k: Kernel) -> None:
            k.ask(DOCKERD, "nfnetlink-subsys-1")
            k.modprobe("nf_conntrack_netlink")

        def case(first: Callable[[Kernel], None]) -> Callable[[Kernel], None]:
            return lambda k: (first(k), second(k))  # type: ignore[func-returns-value]

        def stranger(k: Kernel) -> None:
            k.ask(k.fork(500), "ipt_DNAT")
            k.modprobe("xt_nat")

        def by_stand(k: Kernel) -> None:
            k.ask(k.fork(k.stand), "ipt_DNAT")
            k.modprobe("xt_nat")

        def no_request(k: Kernel) -> None:
            k.modprobe("xt_nat")

        def explicit(k: Kernel) -> None:
            k.modprobe("xt_nat", parent=DOCKERD)

        def asked_and_explicit(k: Kernel) -> None:
            k.ask(DOCKERD, "ipt_DNAT")
            k.modprobe("xt_nat", parent=DOCKERD)

        def concurrent(k: Kernel) -> None:
            k.ask(DOCKERD, "ipt_DNAT")
            pid = k.fork(KWORKER)
            k.execute(pid, MODPROBE)
            k.ask(41, "net-pf-10")
            k.load(pid, "xt_nat")
            k.leave(pid)

        def two_modprobes(k: Kernel) -> None:
            k.ask(DOCKERD, "ipt_DNAT")
            other = k.fork(KWORKER)
            k.execute(other, MODPROBE)
            k.modprobe("xt_nat")
            k.leave(other)

        def older_modprobe(k: Kernel) -> None:
            other = k.fork(KWORKER)
            k.execute(other, MODPROBE)
            k.ask(DOCKERD, "ipt_DNAT")
            k.modprobe("xt_nat")
            k.leave(other)

        def by_other(k: Kernel) -> None:
            k.ask(DOCKERD, "ipt_DNAT")
            k.modprobe()
            k.load(k.fork(KWORKER), "xt_nat")

        def before_request(k: Kernel) -> None:
            k.modprobe("xt_nat")
            k.ask(DOCKERD, "ipt_DNAT")

        def not_waiting(k: Kernel) -> None:
            k.ask(DOCKERD, "ipt_DNAT", 0)
            k.modprobe("xt_nat")

        def wrong_name(k: Kernel) -> None:
            k.ask(DOCKERD, "ipt_REDIRECT")
            k.modprobe("xt_nat")

        def other_alias(k: Kernel) -> None:
            k.ask(DOCKERD, "ip6t_DNAT")
            k.modprobe("xt_nat")

        def crossed(k: Kernel) -> None:
            k.ask(DOCKERD, "nfnetlink-subsys-1")
            k.modprobe("xt_nat")

        def reused(k: Kernel) -> None:
            child = k.fork(DOCKERD)
            k.leave(child)
            k.pid = child - 1
            k.fork(500)  # тот же номер, другой родитель
            k.ask(child, "ipt_DNAT")
            k.modprobe("xt_nat")

        def after_death(k: Kernel) -> None:
            child = k.fork(DOCKERD)
            k.leave(child)
            k.ask(child, "ipt_DNAT")
            k.modprobe("xt_nat")

        def failed_stranger(k: Kernel) -> None:
            k.ask(41, "ipt_SNAT")
            k.modprobe()
            k.ask(DOCKERD, "ipt_DNAT")
            k.modprobe("xt_nat")

        def third(k: Kernel) -> None:
            k.ask(DOCKERD, "ipt_DNAT")
            k.modprobe("xt_nat", "xt_set")

        def twice(k: Kernel) -> None:
            k.ask(DOCKERD, "ipt_DNAT")
            k.modprobe("xt_nat")
            k.ask(DOCKERD, "ipt_DNAT")
            k.modprobe("xt_nat")

        def freed(k: Kernel) -> None:
            k.ask(DOCKERD, "ipt_DNAT")
            k.modprobe("xt_nat")
            k.emit(41, "module_free", "veth")

        def unfinished(k: Kernel) -> None:
            k.ask(DOCKERD, "ipt_DNAT")
            pid = k.fork(KWORKER)
            k.execute(pid, MODPROBE)
            k.load(pid, "xt_nat")

        def failed_other_alias(k: Kernel) -> None:
            k.ask(DOCKERD, "ip6t_SNAT")
            k.modprobe()
            k.ask(DOCKERD, "ipt_DNAT")
            k.modprobe("xt_nat")

        def common_twice(k: Kernel) -> None:
            k.modprobe("veth")
            k.ask(DOCKERD, "ipt_DNAT")
            k.modprobe("veth", "xt_nat")

        def nothing(_: Kernel) -> None:
            pass

        cases = (
            stranger, by_stand, no_request, explicit, asked_and_explicit, concurrent,
            two_modprobes, older_modprobe, by_other, before_request, not_waiting, wrong_name,
            other_alias, crossed, reused, after_death, failed_stranger, third, twice, freed,
            unfinished, failed_other_alias, common_twice, nothing,
        )  # fmt: skip
        for first in cases:
            with self.subTest(first.__name__):
                self.assertTrue(self.why(case(first)))

        def fine(k: Kernel) -> None:
            k.ask(DOCKERD, "ipt_DNAT")
            k.modprobe("veth", "xt_nat")

        def new_kworker(k: Kernel) -> None:
            k.ask(DOCKERD, "ipt_DNAT")
            k.modprobe("xt_nat", parent=k.fork(2))

        self.assertEqual(self.why(case(fine)), [])
        self.assertEqual(self.why(case(new_kworker)), [])
        self.assertTrue(self.why(fine))  # только один из двух

    def test_alias_must_belong_to_the_module_here(self) -> None:
        kernel = Kernel()
        seen = ec.Watch(list, kernel, kernel.tick, kernel.check, lambda _: {"ip6t_SNAT"})
        with seen:
            docker_start(kernel)
        self.assertTrue(ec.judge(seen.cause or {}))

    def test_daemon_restarted(self) -> None:
        def start(k: Kernel) -> None:
            docker_start(k)
            k.starts[DOCKERD] = "222"

        self.assertEqual(self.why(start), ["демоны Docker сменились"])

    def test_losses(self) -> None:
        for name in ec.LOSSES:
            kernel = Kernel()
            kernel.lost[name] = 1
            self.assertEqual(self.why(docker_start, kernel), ["журнал ядра неполон"], name)
        kernel = Kernel()
        kernel.extra = 1
        self.assertEqual(self.why(docker_start, kernel), ["журнал ядра неполон"])

    def test_edges_of_the_window(self) -> None:
        """Запрос в миг начала окна и завершение в миг его конца - уже не внутри него."""

        def start(k: Kernel) -> None:
            k.ask(DOCKERD, "ipt_DNAT")
            k.modprobe("xt_nat")
            k.ask(DOCKERD, "nfnetlink-subsys-1")
            k.modprobe("nf_conntrack_netlink")

        cause = observe(start)
        early, late = copy.deepcopy(cause), copy.deepcopy(cause)
        early["запросы"][0]["в"] = 0
        rows = {x["процесс"]: x for x in cause["процессы"]}
        late["окно"]["длилось"] = max(rows[x["процесс"]]["завершён"] for x in cause["загрузки"])
        self.assertEqual(ec.judge(cause), [])
        for bad in (early, late):
            self.assertEqual(ec.judge(bad), ["загрузка не связана с запросом"])

    def test_forged_records(self) -> None:
        """Запись, подправленная правдоподобным значением, тоже не проходит."""
        cause = observe()
        ask = next(x for x in cause["запросы"] if x["имя"] == "ipt_DNAT")
        ask["имя"] = "nfnetlink-subsys-1"
        self.assertEqual(ec.judge(cause), ["загрузка не связана с запросом"])
        cause = observe()
        for row in cause["процессы"]:
            row["роль"] = ec.KERNEL if row["роль"] == ec.STAND else row["роль"]
        self.assertEqual(ec.judge(cause), ["контрольные процессы не сошлись"])

    def test_lost_record_is_noticed(self) -> None:
        """Запись, вырезанная из готового `cause.json`, видна по количествам."""
        cause = observe()
        for name in ("запросы", "modprobe", "загрузки", "контроль", "процессы", "полнота"):
            for spot in range(len(cause[name])):
                less = copy.deepcopy(cause)
                del less[name][spot]
                self.assertTrue(ec.judge(less), (name, spot))
        for name in cause["событий"]:
            wrong = copy.deepcopy(cause)
            wrong["событий"][name] += 1
            self.assertEqual(ec.judge(wrong), ["журнал ядра неполон"], name)
            if name not in ("sched_process_fork", "sched_process_exit"):  # их записи - не по одной
                wrong["событий"]["sched_process_fork"] -= 1
                self.assertEqual(ec.judge(wrong), ["журнал ядра неполон"], name)
        extra = copy.deepcopy(cause)
        extra["процессы"].append(extra["процессы"][0] | {"процесс": "P999"})
        self.assertEqual(ec.judge(extra), ["журнал ядра неполон"])

    def test_control_program_ran_inside_its_process(self) -> None:
        cause = observe()
        late, swapped = copy.deepcopy(cause), copy.deepcopy(cause)
        late["контроль"][0]["запущен"] = cause["контроль"][0]["после"] + 1
        first, last = swapped["контроль"]
        first["запущен"], last["запущен"] = None, last["до"] + 15
        both = copy.deepcopy(swapped)  # количество прежнее, но фильтр не сработал
        both["контроль"][0]["запущен"] = cause["контроль"][0]["запущен"]
        both["событий"]["sched_process_exec"] += 1
        both["событий"]["sched_process_fork"] -= 1
        for bad in (late, swapped, both):
            self.assertEqual(ec.judge(bad), ["контрольные процессы не сошлись"])

    def test_every_value_is_checked(self) -> None:
        """Подмена времени, связи или счётчика в готовом `cause.json` видна пересчёту."""
        cause = observe()
        rows = {x["процесс"]: i for i, x in enumerate(cause["процессы"])}
        load = next(x for x in cause["загрузки"] if x["модуль"] == "xt_nat")
        who = rows[load["процесс"]]
        ask = next(i for i, x in enumerate(cause["запросы"]) if x["имя"] == "ipt_DNAT")
        ran = next(i for i, x in enumerate(cause["modprobe"]) if x["процесс"] == load["процесс"])
        born, died = cause["процессы"][who]["рождён"], cause["процессы"][who]["завершён"]
        at = cause["запросы"][ask]["в"]
        asker = rows[cause["запросы"][ask]["процесс"]]
        spot = cause["загрузки"].index(load)
        cases: list[tuple[tuple, Any]] = [
            (("процессы", who, "рождён"), at), (("процессы", who, "рождён"), None),
            (("процессы", who, "завершён"), load["в"]), (("процессы", who, "завершён"), None),
            (("процессы", who, "родитель"), None),
            (("процессы", asker, "родитель"), load["процесс"]),
            (("процессы", asker, "родитель"), cause["процессы"][asker]["процесс"]),
            (("процессы", asker, "рождён"), at), (("процессы", asker, "рождён"), None),
            (("процессы", asker, "завершён"), at),
            (("запросы", ask, "в"), born), (("запросы", ask, "в"), 0),
            (("запросы", ask, "ждёт"), False), (("запросы", ask, "ждёт"), 1),
            (("запросы", ask, "имя"), ec.FOREIGN),
            (("modprobe", ran, "запущен"), born), (("modprobe", ran, "запущен"), load["в"]),
            (("загрузки", spot, "в"), died), (("загрузки", spot, "модуль"), "veth"),
            (("окно", "длилось"), died), (("окно", "длилось"), 0), (("выгрузки",), 1),
            (("псевдонимы", "xt_nat"), []), (("полнота",), []),
            (("полнота", 1, "разобрано"), 1), (("полнота", 1, "cpu"), 0),
            (("контроль",), cause["контроль"][:1]), (("контроль", 0, "после"), 1),
            (("контроль", 0, "запущен"), None), (("контроль", 1, "запущен"), 5),
            (("контроль", 1, "до"), 1), (("контроль", 1, "после"), 1),
            (("контроль", 0, "процесс"), load["процесс"]),
            (("демоны", "containerd"), False), (("демоны",), {}),
            (("уборка", "удалён"), False), (("уборка", "общий журнал", "set_event"), False),
            (("уборка", "общий журнал"), {}), (("процессы", who, "процесс"), "P999"),
        ]  # fmt: skip
        for path, bad in cases:
            with self.subTest(path=path, bad=bad):
                out = copy.deepcopy(cause)
                holder: Any = out
                for key in path[:-1]:
                    holder = holder[key]
                holder[path[-1]] = bad
                self.assertTrue(ec.judge(out))
        for name in cause:
            self.assertTrue(ec.judge({k: v for k, v in cause.items() if k != name}), name)
        self.assertEqual(ec.judge(cause), [])


class Trace(unittest.TestCase):
    """Непонятное в журнале - отказ, а текст ошибки не содержит ничего из журнала."""

    def refuse(self, kernel: Kernel, action: Callable[[Kernel], None] = docker_start) -> None:
        with self.assertRaises((ec.UnknownError, OSError)) as caught:
            observe(action, kernel)
        if isinstance(caught.exception, ec.UnknownError):
            self.assertRegex(str(caught.exception), r"\Aжурнал ядра: правило \d+\Z")
        self.assertFalse(kernel.made and not kernel.busy)

    def rule(self, action: Callable[[Kernel], None], kernel: Kernel | None = None) -> str:
        """Номер сработавшего правила: отказ по другой причине ничего бы не доказал."""
        kernel = kernel or Kernel()
        with self.assertRaises(ec.UnknownError) as caught:
            observe(action, kernel)
        self.assertFalse(kernel.made)
        return str(caught.exception).removeprefix("журнал ядра: правило ")

    def test_lines(self) -> None:
        """Чужая строка стоит на своём месте по времени, поэтому отказ - именно из-за неё."""
        secret = "ghp_" + "a1B2" * 9
        fork = f"comm=x pid=41 child_comm={secret} child_pid=77 child_pid=78"
        head = "a-41 [001] ....."
        for number, line in (
            (4, "CPU:1 [LOST 5 EVENTS]"), (4, secret), (4, f"{head} 9.0: module_load: x "),
            (4, "a-1 [000]-41 [001] ..... AT: module_load: x "), (5, f"{head} AT: alien: x"),
            (6, f"{head} AT: module_load:  "),
            (6, f"{head} AT: module_request: x wait=2 call_site=y"),
            (7, f"{head} AT: sched_process_fork: {fork}"),
            (8, f"{head} AT: sched_process_exit: comm=x pid=42 prio=1 group_dead=true"),
            (9, f"{head} 0.000001: module_load: veth "),
            (13, f"{head} AT: sched_process_exec: filename=/bin/sh pid=41 old_pid=41"),
            (22, "a-41 [007] ..... AT: module_load: veth "),
        ):  # fmt: skip

            def put(k: Kernel, line: str = line) -> None:
                at = k.tick()
                k.lines.append(line.replace("AT", f"{at // 10**6}.{at % 10**6:06d}"))

            with self.subTest(line):
                self.assertEqual(self.rule(put), str(number))

    def test_missed_exit(self) -> None:
        def reborn(k: Kernel) -> None:
            k.pid = k.fork(DOCKERD) - 1
            k.fork(500)

        self.assertEqual(self.rule(reborn), "12")

    def test_totals(self) -> None:
        """Число записей в заголовке: в буфере, записанных и разобранных - одно и то же."""
        for number, pattern, shown in (
            (3, r"(\d+)/(\d+)   #P", r"\1/1\2   #P"), (10, r"(\d+)/(\d+)   #P", r"1\1/1\2   #P"),
            (10, r"# entries-in.*", "#"), (3, r"(# entries-in.*)", r"\1\n\1"),
        ):  # fmt: skip
            kernel = Kernel()
            real = kernel.read
            kernel.read = lambda p, real=real, x=(pattern, shown): (  # type: ignore[method-assign]
                re.sub(*x, real(p)) if p.endswith("/trace") else real(p)
            )
            self.assertEqual(self.rule(docker_start, kernel), str(number), pattern)

    def test_thread_born_while_listing(self) -> None:
        """Поток, рождённый до переписи, есть и в журнале, и в переписи - это один поток."""
        kernel = Kernel()
        real, born = kernel.names, []

        def names(path: str) -> list[str]:
            if path == f"/proc/{DOCKERD}/task":
                born.append(kernel.fork(DOCKERD))
                return [*real(path), str(born[0])]
            return real(path)

        def start(k: Kernel) -> None:
            k.ask(born[0], "ipt_DNAT")
            k.modprobe("xt_nat")
            k.ask(DOCKERD, "nfnetlink-subsys-1")
            k.modprobe("nf_conntrack_netlink")

        kernel.names = names  # type: ignore[method-assign]
        self.assertEqual(ec.judge(observe(start, kernel)), [])

    def test_settings_and_formats(self) -> None:
        for change in (
            lambda k: k.others.append("alien"),
            lambda k: k.exes.update({500: "/usr/bin/dockerd", 41: "/usr/bin/dockerd"}),
            lambda k: k.exes.pop(DOCKERD),
        ):
            kernel = Kernel()
            change(kernel)
            self.refuse(kernel)
        for spoil in (
            lambda t: t.replace("print fmt", "print"), lambda t: t.replace("%s", "%d", 1),
            lambda t: t.replace("common_pid", "common_tid"), lambda t: "",
            lambda t: t.replace("\n\nprint", "\n\tfield:int more;\toffset:0;\n\nprint"),
            lambda t: t.replace(ec.TEXT, "char *", 1),
        ):  # fmt: skip
            kernel = Kernel()
            real = kernel.read
            kernel.read = lambda p, real=real, spoil=spoil: (  # type: ignore[method-assign]
                spoil(real(p)) if p.endswith("module_request/format") else real(p)
            )
            self.refuse(kernel)
        for name in ("tracing_on", "trace_clock", "options/overwrite", "buffer_size_kb"):
            kernel = Kernel()
            real = kernel.read
            kernel.read = lambda p, real=real, name=name: (  # type: ignore[method-assign]
                "иначе" if p.endswith(f"{ec.NAME}/{name}") else real(p)
            )
            self.refuse(kernel)

    def test_counters(self) -> None:
        for spoil in (lambda t: "", lambda t: t.replace("overrun", "over"), lambda t: "entries: 5"):
            kernel = Kernel()
            real = kernel.read
            kernel.read = lambda p, real=real, spoil=spoil: (  # type: ignore[method-assign]
                spoil(real(p)) if p.endswith("/stats") else real(p)
            )
            self.refuse(kernel)
        kernel = Kernel()
        real = kernel.read
        kernel.read = lambda p, real=real: real(p).replace("written: ", "written: 1")  # type: ignore[method-assign]
        self.refuse(kernel)

    def test_control_process_is_missing(self) -> None:
        kernel = Kernel()
        seen = ec.Watch(list, kernel, kernel.tick, lambda _: 4321, lambda x: set(ALIASES[x]))
        with self.assertRaises(ec.UnknownError), seen:
            docker_start(kernel)
        self.assertFalse(kernel.made)


class Cleaning(unittest.TestCase):
    """Экземпляр удаляется при любом исходе, а недоказанная уборка - отказ."""

    def test_every_operation_may_fail(self) -> None:
        """Сбой на каждом обращении к ядру по очереди: до удаления - уборка, при удалении -
        ошибка, которую нельзя не заметить."""
        total = 0
        for kind in (OSError, KeyboardInterrupt, SystemExit):
            step, finished = 0, False
            while not finished:
                kernel, count = Kernel(), [0]

                def breaking(real: Callable, count=count, at=step, kind=kind) -> Callable:
                    def call(*args: object) -> object:
                        count[0] += 1
                        if count[0] == at + 1:
                            raise kind
                        return real(*args)

                    return call

                for name in ("read", "write", "make", "mark"):
                    setattr(kernel, name, breaking(getattr(kernel, name)))
                try:
                    cause = observe(docker_start, kernel)
                except BaseException:
                    self.assertFalse(kernel.made, (kind, step))
                else:  # сбой при выключении событий; непрочитанный поток ядра - «не доказано»
                    self.assertFalse(kernel.made)
                    self.assertIn(ec.judge(cause), ([], ["загрузка не связана с запросом"]))
                    finished = count[0] <= step
                step += 1
            total += step
        self.assertGreater(total, 150)

    def test_action_failed_or_interrupted(self) -> None:
        for kind in (RuntimeError, KeyboardInterrupt, SystemExit):
            kernel = Kernel()
            with self.assertRaises(kind):
                observe(mock.Mock(side_effect=kind), kernel)
            self.assertFalse(kernel.made)

    def test_busy_instance_is_an_error(self) -> None:
        kernel = Kernel()
        kernel.busy = True
        with self.assertRaises(OSError):
            observe(docker_start, kernel)

    def test_receipt(self) -> None:
        """Расписка одна и названа до первой настройки; не записалась - журнал сразу убран."""
        kernel = Kernel()
        observe(docker_start, kernel)
        self.assertEqual(kernel.owned, [[12, 71]])
        kernel = Kernel()
        kernel.owned = mock.Mock(append=mock.Mock(side_effect=FileExistsError))  # type: ignore[assignment]
        with self.assertRaises(FileExistsError):
            observe(docker_start, kernel)
        self.assertEqual(
            (kernel.made, kernel.own), (False, {"tracing_on": "0", "events/enable": "0"})
        )

    def test_common_journal_changed(self) -> None:
        for name in ec.COMMON:
            kernel = Kernel()
            with self.assertRaises(ec.UnknownError):
                observe(lambda k, name=name: k.globals.update({name: "1\n"}), kernel)
        kernel = Kernel()
        with self.assertRaises(ec.UnknownError):
            observe(lambda k: k.others.append("alien"), kernel)

    def test_result_has_no_values(self) -> None:
        kernel = Kernel()
        before = ec.common(kernel)
        kernel.globals["set_event"] = "тайна"
        kernel.others.append("чужой")
        done = ec.compare(before, ec.common(kernel))
        self.assertFalse(ec.clean(done))
        self.assertEqual([k for k, v in done["общий журнал"].items() if not v],
                         ["set_event", ec.INSTANCES])  # fmt: skip
        self.assertNotIn("тайна", str(done))
        self.assertNotIn("чужой", str(done))


class Shape(unittest.TestCase):
    def test_lists_agree(self) -> None:
        self.assertEqual(ec.EXPECTED.keys(), es.START_MODULES)
        self.assertEqual({x for v in ec.EXPECTED.values() for x in v} - {
            y for v in ALIASES.values() for y in v}, set())  # fmt: skip


if __name__ == "__main__":
    unittest.main()
