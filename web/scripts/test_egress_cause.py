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
# Новый экземпляр до первой записи, как его печатает ядро. Размер по умолчанию - 1408 КБ.
FRESH = {
    "tracing_on": "1", "options/overwrite": "1", "trace_clock": "local",
    "buffer_size_kb": "1410",
}  # fmt: skip
PAGE_4K = """\
\tfield: u64 timestamp;\toffset:0;\tsize:8;\tsigned:0;
\tfield: local_t commit;\toffset:8;\tsize:8;\tsigned:1;
\tfield: int overwrite;\toffset:8;\tsize:1;\tsigned:1;
\tfield: char data;\toffset:16;\tsize:4080;\tsigned:0;
"""
# Заголовок `trace`, выписан из `print_func_help_header_irq` отдельно от `ec.TOP`.
TRACE_TOP = """\
# tracer: nop
#
# entries-in-buffer/entries-written: %d/%d   #P:2
#
#                                _-----=> irqs-off/BH-disabled
#                               / _----=> need-resched
#                              | / _---=> hardirq/softirq
#                              || / _--=> preempt-depth
#                              ||| / _-=> migrate-disable
#                              |||| /     delay
#           TASK-PID     CPU#  |||||  TIMESTAMP  FUNCTION
#              | |         |   |||||     |         |
"""
CLOCKS = ("local", "global", "counter", "uptime", "perf", "mono", "mono_raw", "boot", "tai")


def rounded(size_kb: int, page: int = 4096) -> int:
    """`ring_buffer_resize` и `ring_buffer_size`: целые страницы без 16 байт заголовка, не меньше
    двух; `tracing_entries_read` печатает килобайты с отбрасыванием остатка."""
    capacity = page - 16
    pages = max(2, -(-size_kb * 1024 // capacity))
    return pages * capacity // 1024


# Файлы `format` шести событий, выписаны из исходников отдельно от `ec.EVENTS`; номер - любой.
SHARED_ROWS = """\
\tfield:unsigned short common_type;\toffset:0;\tsize:2;\tsigned:0;
\tfield:unsigned char common_flags;\toffset:2;\tsize:1;\tsigned:0;
\tfield:unsigned char common_preempt_count;\toffset:3;\tsize:1;\tsigned:0;
\tfield:int common_pid;\toffset:4;\tsize:4;\tsigned:1;
"""
OWN_ROWS = {
    "module_request": """\
\tfield:unsigned long ip;\toffset:8;\tsize:8;\tsigned:0;
\tfield:bool wait;\toffset:16;\tsize:1;\tsigned:0;
\tfield:__data_loc char[] name;\toffset:20;\tsize:4;\tsigned:0;

print fmt: "%s wait=%d call_site=%ps", __get_str(name), (int)REC->wait, (void *)REC->ip
""",
    "module_load": """\
\tfield:unsigned int taints;\toffset:8;\tsize:4;\tsigned:0;
\tfield:__data_loc char[] name;\toffset:12;\tsize:4;\tsigned:0;

print fmt: "%s %s", __get_str(name), __print_flags(REC->taints, "", \
{ (1UL << 0), "P" }, { (1UL << 12), "O" }, { (1UL << 1), "F" }, { (1UL << 10), "C" }, \
{ (1UL << 13), "E" })
""",
    "module_free": """\
\tfield:__data_loc char[] name;\toffset:8;\tsize:4;\tsigned:0;

print fmt: "%s", __get_str(name)
""",
    "sched_process_fork": """\
\tfield:__data_loc char[] parent_comm;\toffset:8;\tsize:4;\tsigned:0;
\tfield:pid_t parent_pid;\toffset:12;\tsize:4;\tsigned:1;
\tfield:__data_loc char[] child_comm;\toffset:16;\tsize:4;\tsigned:0;
\tfield:pid_t child_pid;\toffset:20;\tsize:4;\tsigned:1;

print fmt: "comm=%s pid=%d child_comm=%s child_pid=%d", __get_str(parent_comm), \
REC->parent_pid, __get_str(child_comm), REC->child_pid
""",
    "sched_process_exec": """\
\tfield:__data_loc char[] filename;\toffset:8;\tsize:4;\tsigned:0;
\tfield:pid_t pid;\toffset:12;\tsize:4;\tsigned:1;
\tfield:pid_t old_pid;\toffset:16;\tsize:4;\tsigned:1;

print fmt: "filename=%s pid=%d old_pid=%d", __get_str(filename), REC->pid, REC->old_pid
""",
    "sched_process_exit": """\
\tfield:char comm[16];\toffset:8;\tsize:16;\tsigned:0;
\tfield:pid_t pid;\toffset:24;\tsize:4;\tsigned:1;
\tfield:int prio;\toffset:28;\tsize:4;\tsigned:1;
\tfield:bool group_dead;\toffset:32;\tsize:1;\tsigned:0;

print fmt: "comm=%s pid=%d prio=%d group_dead=%s", REC->comm, REC->pid, REC->prio, \
REC->group_dead ? "true" : "false"
""",
}


def form(kind: str) -> str:
    number = 400 + list(OWN_ROWS).index(kind)
    return f"name: {kind}\nID: {number}\nformat:\n{SHARED_ROWS}\n{OWN_ROWS[kind]}"


class Kernel(ec.Files):
    """Поддельные /sys и /proc: пишет события так же, как ядро, и только пока запись включена."""

    def __init__(self) -> None:
        self.now, self.made, self.lines, self.pid = 5_000_000, False, [], 2000
        self.stand = threading.get_native_id()
        self.globals = dict.fromkeys(ec.COMMON, "0\n")
        self.masks = {"online": "0-1\n", "possible": "0-1\n"}
        self.cpus = ["cpu0", "cpu1"]
        self.own: dict[str, str] = {}
        self.page = 4096
        self.others: list[str] = []
        self.lost = dict.fromkeys(ec.LOSSES, 0)
        self.extra = 0  # записей, которых нет в тексте
        self.taken: dict[str, int] = {}  # процессор -> записей, извлечённых через trace_pipe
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
        if path.startswith("/sys/devices/"):
            return self.masks[path.removeprefix("/sys/devices/system/cpu/")]
        name = path.removeprefix(f"{ec.TRACING}/")
        if name in self.globals:
            return self.globals[name]
        name = name.removeprefix(f"{ec.INSTANCES}/{ec.NAME}/")
        if name.endswith("/format"):
            return form(name.split("/")[2])
        if name.startswith("per_cpu/"):
            count = (len(self.lines) if "cpu1/" in name else 0) + self.extra
            now = f"{self.now // 10**6:5d}.{self.now % 10**6:06d}"
            rows = {
                "entries": count, "overrun": self.lost["overrun"],
                "commit overrun": self.lost["commit overrun"], "bytes": 48 * count,
                "oldest event ts": now if count else "    0.000000", "now ts": now,
                "dropped events": self.lost["dropped events"],
                "read events": self.taken.get(name.split("/")[1], 0),
            }  # fmt: skip
            return "".join(f"{k}: {v}\n" for k, v in rows.items())
        if name == "events/header_page":
            return PAGE_4K.replace("size:4080", f"size:{self.page - 16}")
        if name == "trace":
            count = len(self.lines)
            return TRACE_TOP % (count, count) + "".join(f"{x}\n" for x in self.lines)
        seen = self.own.get(name) or FRESH.get(name) or ("none" if "filter" in name else "0")
        if name == "trace_clock":
            seen = " ".join(f"[{x}]" if x == seen else x for x in CLOCKS)
        return seen + "\n"

    def write(self, path: str, text: str) -> None:
        name = path.removeprefix(f"{ec.TRACING}/{ec.INSTANCES}/{ec.NAME}/")
        if name == "buffer_size_kb":
            text = str(rounded(int(text), self.page))
        elif name == "trace_clock" and text not in CLOCKS:
            raise OSError(22, "invalid")
        elif name.rpartition("/")[2] in ("tracing_on", "overwrite", "enable"):
            text = str(int(text))
        self.own[name] = text

    def names(self, path: str) -> list[str]:
        if path == "/proc":
            return ["1", "2", str(KWORKER), "41", str(CONTAINERD), str(DOCKERD), "self"]
        if path.endswith("/task"):
            pid = int(path.split("/")[2])
            return [str(pid), str(THREAD)] if pid == DOCKERD else [str(pid)]
        if path.endswith("/per_cpu"):
            return list(self.cpus)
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
            self.assertRegex(
                str(caught.exception), r"\Aжурнал ядра: правило \d+(, настройка [a-z_]+)?\Z"
            )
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
        fork = "comm=x pid=41 child_comm=a child_pid=77 child_pid=78"
        head = f"{'a':>16}-41      [001] ....."
        twice = "     a-1 [000]-41      [001] ....."
        for number, line in (
            (4, "CPU:1 [LOST 5 EVENTS]"), (4, secret), (4, f"{head}     9.0: module_load: x "),
            (4, f"{twice} AT: module_load: x "), (5, f"{head} AT: alien: x"),
            (6, f"{head} AT: module_load:  "),
            (6, f"{head} AT: module_request: x wait=2 call_site=y"),
            (7, f"{head} AT: sched_process_fork: {fork}"),
            (8, f"{head} AT: sched_process_exit: comm=x pid=42 prio=1 group_dead=true"),
            (9, f"{head}     0.000001: module_load: veth "),
            (13, f"{head} AT: sched_process_exec: filename=/bin/sh pid=41 old_pid=41"),
            (22, f"{'a':>16}-41      [007] ..... AT: module_load: veth "),
        ):  # fmt: skip

            def put(k: Kernel, line: str = line) -> None:
                at = k.tick()
                k.lines.append(line.replace("AT", f"{at // 10**6:5d}.{at % 10**6:06d}"))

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
            (3, r"# entries-in.*", "#"), (3, r"(# entries-in.*)", r"\1\n\1"),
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
        for name in ("tracing_on", "trace_clock", "options/overwrite", "buffer_size_kb"):
            kernel = Kernel()
            real = kernel.read
            kernel.read = lambda p, real=real, name=name: (  # type: ignore[method-assign]
                "иначе" if p.endswith(f"{ec.NAME}/{name}") else real(p)
            )
            self.refuse(kernel)

    def test_buffer_size(self) -> None:
        """Второй smoke: 4096 КБ ядро превращает в 4099. Числа - из исходников, не из `ec`."""
        self.assertEqual((rounded(4096), rounded(4080), rounded(1408)), (4099, 4080, 1410))
        self.assertEqual(ec.judge(observe()), [])
        kernel = Kernel()
        with mock.patch.object(ec, "BUFFER_KB", 4096):
            self.assertEqual(self.rule(docker_start, kernel), "17, настройка buffer_size_kb")
        self.assertEqual(len(kernel.owned), 1)
        self.assertEqual(kernel.lines, [])

    def test_other_page(self) -> None:
        """Другое устройство страницы - отказ до размера, даже если число случайно совпало."""
        self.assertEqual(Kernel().read(f"{ec.TRACING}/events/header_page"), PAGE_4K)
        self.assertEqual(rounded(4080, 8192), 4080)
        for page in (8192, 16384, 65536):
            kernel = Kernel()
            kernel.page = page
            self.unknown_page(kernel)
        data = "\tfield: char data;\toffset:16;\tsize:4080;"
        cases = {
            "второе описание данных противоречит первому":
                lambda t: t + "\tfield: char data;\toffset:16;\tsize:8176;\tsigned:0;\n",
            "то же, но раньше верного":
                lambda t: "\tfield: char data;\toffset:16;\tsize:8176;\tsigned:0;\n" + t,
            "второе описание другого типа":
                lambda t: t + "\tfield: int data;\toffset:12;\tsize:4;\tsigned:1;\n",
            "только начало верной строки и чужой хвост": lambda t: data + "тайна",
            "чужой хвост в верном файле": lambda t: t[:-1] + "тайна\n",
            "только строка данных": lambda t: t.splitlines(keepends=True)[3],
            "пусто": lambda t: "",
            "повтор": lambda t: t + t,
            "нет последнего перевода строки": lambda t: t[:-1],
            "лишняя строка": lambda t: t + "\n",
            "другой порядок": lambda t: "".join(reversed(t.splitlines(keepends=True))),
            "смещение данных": lambda t: t.replace("offset:16", "offset:12"),
            "размер данных": lambda t: t.replace("size:4080;", "size:40800;"),
            "тип данных": lambda t: t.replace("char", "int"),
            "знак данных": lambda t: t.replace("size:4080;\tsigned:0", "size:4080;\tsigned:1"),
        }  # fmt: skip
        for line in range(4):  # каждая строка обязательна, и каждая - именно такая
            cases[f"нет строки {line}"] = lambda t, n=line: "".join(
                x for i, x in enumerate(t.splitlines(keepends=True)) if i != n
            )
            cases[f"число в строке {line}"] = lambda t, n=line: "".join(
                x.replace("size:", "size:1") if i == n else x
                for i, x in enumerate(t.splitlines(keepends=True))
            )
        for name, spoil in cases.items():
            with self.subTest(name):
                kernel = Kernel()
                real = kernel.read
                self.assertNotEqual(spoil(PAGE_4K), PAGE_4K)
                kernel.read = lambda p, real=real, spoil=spoil: (  # type: ignore[method-assign]
                    spoil(real(p)) if p.endswith("/header_page") else real(p)
                )
                self.unknown_page(kernel)

    def unknown_page(self, kernel: Kernel) -> None:
        """Отказ без прочитанного в тексте: до записи размера и до `docker start`, с уборкой."""
        action = mock.Mock()
        self.assertEqual(self.rule(action, kernel), "24")
        action.assert_not_called()
        self.assertNotIn("buffer_size_kb", kernel.own)
        self.assertEqual((len(kernel.owned), kernel.made, kernel.lines), (1, False, []))

    def test_every_setting_is_read_back(self) -> None:
        """Каждая запись `Watch` по порядку, и каждая обязана прочитаться такой же. Отказ называет
        настройку из закрытого списка, но не путь и не прочитанное."""
        kernel, done = Kernel(), []
        real_write = kernel.write
        kernel.write = lambda p, t: (  # type: ignore[method-assign]
            done.append((p.removeprefix(f"{ec.TRACING}/{ec.INSTANCES}/{ec.NAME}/"), t)),
            real_write(p, t),
        )
        observe(docker_start, kernel)
        exec_filter = "events/sched/sched_process_exec/filter"
        both = f'filename == "{MODPROBE}" || filename == "{ec.SELF_CHECK}"'
        sched = ("sched_process_fork", "sched_process_exec", "sched_process_exit")
        module = ("module_request", "module_load", "module_free")
        checked = [
            ("tracing_on", "0"), ("trace_clock", "mono"), ("options/overwrite", "0"),
            ("buffer_size_kb", "4080"), (exec_filter, both),
            *((f"events/module/{x}/enable", "1") for x in module),
            *((f"events/sched/{x}/enable", "1") for x in sched),
            ("tracing_on", "1"), (exec_filter, f'filename == "{MODPROBE}"'), ("tracing_on", "0"),
        ]  # fmt: skip
        self.assertEqual(done, [*checked, ("tracing_on", "0"), ("events/enable", "0")])
        for at, (name, _) in enumerate(checked):
            for shown in ("тайна\n", "", "1*\n", "X\n", "[local] mono\n"):
                kernel, count = Kernel(), [0]
                real, real_write = kernel.read, kernel.write

                def write(path: str, text: str, count=count, real=real_write) -> None:
                    count[0] += 1
                    real(path, text)

                kernel.write = write  # type: ignore[method-assign]
                kernel.read = lambda p, real=real, at=at, name=name, shown=shown, count=count: (  # type: ignore[method-assign]
                    shown if count[0] == at + 1 and p.endswith(f"{ec.NAME}/{name}") else real(p)
                )
                rule = "18" if name == "trace_clock" else "17"
                short = name.rpartition("/")[2]
                self.assertEqual(self.rule(docker_start, kernel), f"{rule}, настройка {short}")

    def test_message_names_only_known_settings(self) -> None:
        for name in ("тайна", "/sys/x", "buffer_size_kb ", "events/enable"):
            self.assertEqual(str(ec.UnknownError(17, name)), "журнал ядра: правило 17")
        names = es.Publisher(b"salt")
        for name in ec.SETTINGS:
            text = f"журнал ядра: правило 17, настройка {name}"
            self.assertEqual(str(ec.UnknownError(17, name)), text)
            self.assertEqual(names.line(text), text)  # публикация имени не скрывает

    def spoiled(self, mark: str, spoil: Callable[[str], str]) -> Kernel:
        kernel = Kernel()
        real = kernel.read

        def read(path: str) -> str:
            text = real(path)
            if not path.endswith(mark):
                return text
            changed = spoil(text)
            self.assertNotEqual(changed, text)  # искажение обязано что-то изменить
            return changed

        kernel.read = read  # type: ignore[method-assign]
        return kernel

    def test_event_formats(self) -> None:
        """`format` сверяется целиком: отказ до включения событий и до `docker start`, с уборкой."""
        self.assertEqual(OWN_ROWS.keys(), ec.EVENTS.keys())
        for kind in ec.EVENTS:
            for number in (1, 65535):
                ec.check_format(kind, re.sub("ID: .*", f"ID: {number}", form(kind)))
            size = len(form(kind).splitlines())
            cases: dict[str, tuple[str, Callable[[str], str]]] = {
                "хвост": ("2", lambda t: t + "тайна\n"),
                "хвост в последней строке": ("2", lambda t: t[:-1] + ", тайна\n"),
                "нет перевода строки": ("2", lambda t: t[:-1]),
                "второй образец": ("2", lambda t: t + 'print fmt: "%s", REC->x\n'),
                "образец после запятой": ("2", lambda t: re.sub(r'(fmt: ".*?", ).*', r"\1x", t)),
                "весь файл дважды": ("2", lambda t: t + t),
                "пусто": ("1", lambda t: ""),
                "чужое имя": ("1", lambda t: t.replace("name: ", "name: x", 1)),
            }
            for bad in ("0", "65536", "100000", "-1", "007", "+7", "7.0", "", "x", "7 7", "\u0667"):
                cases[f"номер {bad!r}"] = ("1", lambda t, b=bad: re.sub("ID: .*", f"ID: {b}", t))
            for at in range(size):
                rule = "1" if at < 3 else "2"

                def change(text: str, edit: Callable, at: int = at) -> str:
                    rows = text.splitlines(keepends=True)
                    return "".join([*rows[:at], *edit(rows[at]), *rows[at + 1 :]])

                other = {
                    "нет": lambda x: [], "дважды": lambda x: [x, x],
                    "лишняя перед ней": lambda x: ["тайна\n", x], "обрезана": lambda x: [x[:-2]],
                }  # fmt: skip
                if "field:" in form(kind).splitlines()[at]:
                    for a, b in (
                        ("offset:", "offset:9"),
                        ("size:", "size:9"),
                        ("field:", "field:x "),
                    ):
                        other |= {
                            f"иначе {a}": lambda x, a=a, b=b: [x.replace(a, b)],
                            f"спор {a} до": lambda x, a=a, b=b: [x.replace(a, b), x],
                            f"спор {a} после": lambda x, a=a, b=b: [x, x.replace(a, b)],
                        }
                    other["иначе знак"] = lambda x: [x.replace("signed:", "signed:-")]
                for name, edit in other.items():
                    if name == "дважды" and at == 2:
                        continue  # первая `format:` законна, вторая - уже строка полей
                    # Заголовок кончается на `format:`, поэтому лишнее после него - правило 2.
                    cases[f"строка {at}: {name}"] = (rule, lambda t, e=edit, c=change: c(t, e))
            cases["вторая format:"] = ("2", lambda t: t.replace("format:\n", "format:\nformat:\n"))
            for name, (rule, spoil) in cases.items():
                with self.subTest(f"{kind}: {name}"):
                    kernel, action = self.spoiled(f"/{kind}/format", spoil), mock.Mock()
                    self.assertEqual(self.rule(action, kernel), rule)
                    action.assert_not_called()
                    self.assertFalse([x for x in kernel.own if x.endswith("_process_exit/enable")])
                    self.assertEqual((len(kernel.owned), kernel.made, kernel.lines), (1, False, []))

    def test_counters(self) -> None:
        """`stats` сверяется целиком: ни повтор, ни лишняя строка не прячут потерю."""
        good = Kernel()
        observe(docker_start, good)
        rows = (
            "entries", "overrun", "commit overrun", "bytes", "oldest event ts", "now ts",
            "dropped events", "read events",
        )  # fmt: skip
        cases: dict[str, Callable[[str], str]] = {
            "пусто": lambda t: "", "хвост": lambda t: t + "тайна\n",
            "хвост без перевода": lambda t: t + "тайна", "нет перевода": lambda t: t[:-1],
            "лишний перевод": lambda t: t + "\n", "весь файл дважды": lambda t: t + t,
            "неизвестный счётчик": lambda t: t + "lost events: 5\n",
            "он же в начале": lambda t: "lost events: 5\n" + t,
            "обратный порядок": lambda t: "".join(reversed(t.splitlines(keepends=True))),
        }  # fmt: skip
        for row in rows:
            one = re.compile(rf"^{row}: .*\n", re.M)
            moment = row.endswith(" ts")
            values = ["", "-1", "+1", "01", "x", "1 ", "0x1", "\u0661", "1e3", "9" * 20, "[1]"]
            values += (
                ["5", "5.000000", "    5.00000", "    5.0000000", "     5.000000", "00005.000000"]
                if moment
                else ["1.5", " 1"]
            )
            edits: dict[str, str] = {"нет": "", "дважды": r"\g<0>\g<0>", "имя": rf"{row}s: 0\n"}
            lost = f"{row}:    77.000000\n" if moment else f"{row}: 77\n"
            edits |= {"спор до": rf"{lost}\g<0>", "спор после": rf"\g<0>{lost}"}
            edits |= {f"значение {x!r}": f"{row}: {x}\n" for x in values}
            for name, new in edits.items():
                cases[f"{row}: {name}"] = lambda t, one=one, new=new: one.sub(new, t, count=1)
        for name, spoil in cases.items():
            with self.subTest(name):
                kernel = self.spoiled("/stats", spoil)
                self.assertEqual(self.rule(docker_start, kernel), "11")
                self.assertEqual((len(kernel.owned), kernel.made), (1, False))

    def test_hidden_loss(self) -> None:
        """Потеря есть, а рядом с ней стоит нулевая строка: раньше побеждала последняя."""
        for name in ec.LOSSES:
            for shown in (rf"{name}: 0\n\g<0>", rf"\g<0>{name}: 0\n"):
                one = re.compile(rf"^{name}: 5\n", re.M)
                kernel = self.spoiled("/stats", lambda t, one=one, shown=shown: one.sub(shown, t))
                kernel.lost[name] = 5
                self.assertEqual(self.rule(docker_start, kernel), "11")
                self.assertFalse(kernel.made)

    def test_moments(self) -> None:
        """Время печатается как `%5llu.%06lu` и на исход не влияет."""
        for at in (0, 7, 42, 999, 1234, 99999, 1_234_567):
            text = (
                f"entries: 3\noverrun: 1\ncommit overrun: 2\nbytes: 144\n"
                f"oldest event ts: {at:5d}.000001\nnow ts: {at:5d}.999999\n"
                "dropped events: 4\nread events: 0\n"
            )
            seen = {"записей": 3, "overrun": 1, "commit overrun": 2, "dropped events": 4}
            self.assertEqual(ec.losses(text), seen)

    def test_taken_records(self) -> None:
        """Посторонний прочитал `trace_pipe`: записи исчезли и из `trace`, и из `entries`, поэтому
        числа сходятся, а потери нулевые. Остаётся только `read events`."""
        for cpu in ("cpu0", "cpu1"):
            for count in (1, 5, 10**18):
                kernel = Kernel()
                kernel.taken[cpu] = count
                self.assertEqual(self.rule(docker_start, kernel), "25")
                self.assertEqual((len(kernel.owned), kernel.made), (1, False))

        def start(k: Kernel) -> None:
            docker_start(k)
            k.load(41, "veth")  # лишняя загрузка, и именно её запись извлекли
            self.assertIn("veth", k.lines.pop())
            k.taken["cpu1"] = 1

        kernel = Kernel()
        seen = ec.Watch(list, kernel, kernel.tick, kernel.check, lambda x: set(ALIASES[x]))
        with self.assertRaisesRegex(ec.UnknownError, r"правило 25\Z"), seen:
            start(kernel)
        self.assertIsNone(seen.cause)  # принятого свидетельства нет
        self.assertFalse(kernel.made)

    def test_trace_header(self) -> None:
        """Заголовок `trace` сверяется целиком, а после него нет ни пустых строк, ни меток."""
        self.assertEqual(ec.parse(TRACE_TOP % (0, 0)), ([], {}, 2))
        for cpus in ("1", "8", "4096"):
            shown = (TRACE_TOP % (0, 0)).replace("#P:2", f"#P:{cpus}")
            self.assertEqual(ec.parse(shown)[2], int(cpus))
        size = len(TRACE_TOP.splitlines())
        cases: dict[str, tuple[str, Callable[[str], str]]] = {
            "пусто": ("3", lambda t: ""),
            "нет последнего перевода": ("3", lambda t: t[:-1]),
            "другой трассировщик": ("3", lambda t: t.replace("nop", "function", 1)),
            "журнал испорчен": (
                "3", lambda t: t.replace("#\n", "#\n# WARNING: FUNCTION TRACING IS CORRUPTED\n", 1)
            ),
            "написано больше": ("3", lambda t: re.sub(r"written: (\d+)/", r"written: \1/1", t)),
            "число событий": ("10", lambda t: re.sub(r"written: \d+/\d+", "written: 7/7", t)),
            "заголовок дважды": ("4", lambda t: TRACE_TOP % (0, 0) + t),
            "заголовок и в конце": ("4", lambda t: t + TRACE_TOP % (0, 0)),
            "столбец TGID": ("3", lambda t: t.replace("TASK-PID    ", "TASK-PID       TGID   ")),
            "событие до заголовка": ("3", lambda t: t.splitlines()[-1] + "\n" + t),
        }  # fmt: skip
        for bad in ("", "-1", "01", "x", "\u0661", "9" * 20):
            cases[f"счёт {bad!r}"] = (
                "3", lambda t, b=bad: re.sub(r"written: \d+/\d+", f"written: {b}/{b}", t)
            )  # fmt: skip
        for bad in ("", "0", "-1", "02", "x", "99999", "2 "):
            cases[f"процессоров {bad!r}"] = ("3", lambda t, b=bad: t.replace("#P:2", f"#P:{b}"))
        edits: dict[str, Callable[[str], list[str]]] = {
            "нет": lambda x: [], "иначе": lambda x: [x[:-1] + " \n"], "обрезана": lambda x: [x[1:]],
            "лишняя перед ней": lambda x: ["# тайна\n", x], "дважды": lambda x: [x, x],
        }  # fmt: skip
        for at in range(size):
            for name, edit in edits.items():
                rule = "4" if (at, name) == (size - 1, "дважды") else "3"

                def change(text: str, at: int = at, edit: Callable = edit) -> str:
                    rows = text.splitlines(keepends=True)
                    return "".join([*rows[:at], *edit(rows[at]), *rows[at + 1 :]])

                cases[f"строка {at}: {name}"] = (rule, change)
        marks = (
            "##### CPU 1 buffer started ####", "# тайна", "#", "", " ", "CPU:1 [LOST EVENTS]",
            "CPU:1 [LOST 5 EVENTS]", "# entries-in-buffer/entries-written: 0/0   #P:2",
        )  # fmt: skip
        for mark in marks:
            for place, at in (
                ("сразу после заголовка", size),
                ("внутри", size + 2),
                ("в конце", 999),
            ):

                def put(text: str, at: int = at, mark: str = mark) -> str:
                    rows = text.splitlines(keepends=True)
                    return "".join([*rows[:at], f"{mark}\n", *rows[at:]])

                cases[f"{mark!r} {place}"] = ("4", put)
        for name, (rule, spoil) in cases.items():
            with self.subTest(name):
                kernel = self.spoiled(f"{ec.NAME}/trace", spoil)
                self.assertEqual(self.rule(docker_start, kernel), rule)
                self.assertEqual((len(kernel.owned), kernel.made), (1, False))

    def test_settings_at_the_end(self) -> None:
        """Каждая настройка перечитана до остановки записи. Изменённая, пропавшая и нечитаемая -
        отказ с уборкой; запись при этом останавливает уже уборка."""
        enables = {
            f"events/{group}/{kind}/enable": ("0", "1*") for kind, (group, *_) in ec.EVENTS.items()
        }
        changes = {
            "tracing_on": ("2",), "trace_clock": ("local", "boot"), "options/overwrite": ("1",),
            "buffer_size_kb": ("4", "8160", "X"), **enables,
            "events/sched/sched_process_exec/filter": ("none", f'filename == "{ec.SELF_CHECK}"'),
        }  # fmt: skip
        for name, values in changes.items():
            short = name.rpartition("/")[2]
            for value in values:
                with self.subTest(name, value=value):
                    kernel, over = Kernel(), []
                    real = kernel.read

                    def start(
                        k: Kernel, name: str = name, value: str = value, over: list = over
                    ) -> None:
                        docker_start(k)
                        over.append(1)
                        if name != "tracing_on":
                            k.own[name] = value

                    # Выключенная запись потеряла бы второй контрольный процесс, и отказ был бы
                    # по другому правилу, поэтому здесь подменено только прочитанное.
                    kernel.read = lambda p, real=real, over=over, name=name: (  # type: ignore[method-assign]
                        "0\n" if over and name in p and name == "tracing_on" else real(p)
                    )
                    self.assertEqual(self.rule(start, kernel), f"26, настройка {short}")
                    self.assertEqual((len(kernel.owned), kernel.made), (1, False))

            for error in (FileNotFoundError, PermissionError):
                kernel, gone = Kernel(), []
                real = kernel.read

                def read(
                    path: str, real: Callable = real, gone: list = gone, name: str = name,
                    error: type[OSError] = error,
                ) -> str:  # fmt: skip
                    if gone and path.endswith(f"{ec.NAME}/{name}"):
                        raise error
                    return real(path)

                kernel.read = read  # type: ignore[method-assign]
                with self.assertRaises(error):
                    observe(lambda k, gone=gone: (docker_start(k), gone.append(1)), kernel)
                self.assertEqual((len(kernel.owned), kernel.made), (1, False))

    def test_order_at_the_end(self) -> None:
        """Сначала перечитаны все настройки, потом запись остановлена, и это проверено."""
        kernel, done = Kernel(), []
        real, real_write = kernel.read, kernel.write
        here = f"{ec.TRACING}/{ec.INSTANCES}/{ec.NAME}/"
        kernel.read = lambda p: (done.append(("читает", p.removeprefix(here))), real(p))[1]  # type: ignore[method-assign]
        kernel.write = lambda p, x: (done.append(("пишет", p.removeprefix(here))), real_write(p, x))  # type: ignore[method-assign]
        self.assertEqual(ec.judge(observe(lambda k: (docker_start(k), done.clear()), kernel)), [])
        stop = done.index(("пишет", "tracing_on"))
        names = {x for how, x in done[:stop] if how == "читает"}
        self.assertEqual(names, {
            "tracing_on", "trace_clock", "options/overwrite", "buffer_size_kb",
            "events/sched/sched_process_exec/filter",
            *(f"events/{group}/{kind}/enable" for kind, (group, *_) in ec.EVENTS.items()),
        })  # fmt: skip
        self.assertEqual(done[stop + 1 : stop + 3], [("читает", "tracing_on"), ("читает", "trace")])

    def test_processors(self) -> None:
        """Каталоги, возможные и включённые процессоры и `#P` - одно и то же на обеих границах."""

        def made(online: str, possible: str, cpus: list[str], counted: int = 2) -> Kernel:
            kernel = Kernel()
            kernel.masks = {"online": online, "possible": possible}
            kernel.cpus = cpus
            real = kernel.read
            kernel.read = lambda p: real(p).replace("#P:2", f"#P:{counted}")  # type: ignore[method-assign]
            return kernel

        two = ["cpu0", "cpu1"]
        for fine in (
            made("0-1\n", "0-1\n", two), made("1\n", "0-1\n", two, 1),
            made("1,5\n", "1,5\n", ["cpu1", "cpu5"]), made("1\n", "1\n", ["cpu1"], 1),
            made("0-1,4\n", "0-2,4-5\n", ["cpu0", "cpu1", "cpu2", "cpu4", "cpu5"], 3),
            made("0-11\n", "0-11\n", [f"cpu{x}" for x in range(12)], 12),
        ):  # fmt: skip
            self.assertEqual(ec.judge(observe(docker_start, fine)), [])
        bad = {
            "нет cpu0, событий на нём не было": made("0-1\n", "0-1\n", ["cpu1"]),
            "нет cpu1, события на нём были": made("0-1\n", "0-1\n", ["cpu0"]),
            "лишний каталог": made("0-1\n", "0-1\n", [*two, "cpu2"]),
            "повтор каталога": made("0-1\n", "0-1\n", [*two, "cpu1"]),
            "другая запись номера": made("0-1\n", "0-1\n", ["cpu0", "cpu01"]),
            "чужое имя": made("0-1\n", "0-1\n", [*two, "тайна"]),
            "каталогов нет": made("0-1\n", "0-1\n", []),
            "#P больше": made("0-1\n", "0-1\n", two, 9),
            "#P меньше": made("0-1\n", "0-1\n", two, 1),
            "#P считает выключенный": made("1\n", "0-1\n", two, 2),
            "включён невозможный": made("0-2\n", "0-1\n", two, 3),
        }  # fmt: skip
        for text in (
            "", "\n", "0-1", "1-0\n", "0-0\n", "0,1\n", "0-1,1\n", "1,0\n", "0-1,2\n", "00-1\n",
            "0-\n", "-1\n", "0-1,\n", "0 - 1\n", " 0-1\n", "0-1\n\n", "0-1:1/2\n", "0-99999\n",
            "3\n\u0661\n", "тайна\n",
        ):  # fmt: skip
            bad[f"online {text!r}"] = made(text, "0-1\n", two)
            bad[f"possible {text!r}"] = made("0-1\n", text, two)
        for name, kernel in bad.items():
            with self.subTest(name):
                self.assertEqual(self.rule(docker_start, kernel), "27")
                self.assertEqual((len(kernel.owned), kernel.made), (1, False))
        changes: dict[str, Callable[[Kernel], None]] = {
            "выключен": lambda k: k.masks.update(online="1\n"),
            "включён другой": lambda k: k.masks.update(online="0-2\n", possible="0-2\n"),
            "пропал каталог": lambda k: k.cpus.remove("cpu0"),
            "появился каталог": lambda k: k.cpus.append("cpu2"),
        }
        for name, change in changes.items():
            with self.subTest(name):
                kernel = Kernel()
                start = lambda k, change=change: (docker_start(k), change(k))  # noqa: E731
                self.assertEqual(self.rule(start, kernel), "27")
                self.assertEqual((len(kernel.owned), kernel.made), (1, False))
        kernel = made("0\n", "0-1\n", two, 1)  # событие на выключенном процессоре
        self.assertEqual(self.rule(docker_start, kernel), "22")

    def test_line_grammar(self) -> None:
        """Строка события разобрана до конца: ни хвоста, ни чужого столбца, ни другой ширины."""
        name, now = f"{'some name':>16}", "    5.000001"
        rest = f"[001] ..... {now}: module_load: veth "
        good = [
            f"{name}-41      {rest}", f"{'<...>':>16}-4194304 {rest}",
            f"{'<idle>':>16}-0       {rest}",
            f"{'a b-c [000] x':>16}-41      {rest}", f"{'':>16}-41      {rest}",
            f"      процесс-41      {rest}",
        ]  # fmt: skip
        good += [
            f"{name}-41      [{cpu}] {flags} {time}: module_load: veth "
            for cpu, flags, time in (
                ("000", "dNh1.", now), ("1023", "DBZfa", "12345.000001"), ("099", "b.s.9", now),
                ("001", ".pz..", "1234567.999999"), ("001", ".lH..", "   42.000000"),
            )
        ]  # fmt: skip
        bodies = {
            "module_load": ("veth ", "veth POFCE", "veth OE", "x-y_1 0x8000", "veth E0x40000"),
            "module_free": ("veth", "a" * 55),
            "module_request": (
                "crypto-pkcs1pad(rsa,sha256) wait=0 call_site=f.isra.0",
                "x wait=1 call_site=xt_find [x_tables]", "x wait=1 call_site=0xffffffff81000000",
            ),
            "sched_process_fork": (
                "comm= pid=41 child_comm= child_pid=77",
                "comm=a b (c) pid=41 child_comm=fifteen letters child_pid=4194304",
            ),
            "sched_process_exec": ("filename=/usr/bin/kmod pid=41 old_pid=0",),
            "sched_process_exit": tuple(
                f"comm=x pid=41 prio={prio} group_dead={dead}"
                for prio, dead in ((-1, "true"), (0, "false"), (139, "true"), (-101, "false"))
            ),
        }  # fmt: skip
        good += [
            f"{name}-41      [001] ..... {now}: {kind}: {x}"
            for kind, xs in bodies.items()
            for x in xs
        ]
        for line in good:
            with self.subTest(line):
                self.assertEqual(len(ec.parse(f"{TRACE_TOP % (1, 1)}{line}\n")[0]), 1)

        request = "xt_request_find_target [x_tables]"
        cases: dict[str, tuple[str, str, str]] = {
            "хвост загрузки": ("6", r"(module_load: xt_nat )", r"\1тайна"),
            "признаки не по порядку": ("6", r"(module_load: xt_nat )", r"\1EP"),
            "повтор признака": ("6", r"(module_load: xt_nat )", r"\1EE"),
            "остаток ноль": ("6", r"(module_load: xt_nat )", r"\g<1>0x0"),
            "нет пробела": ("6", r"(module_load: xt_nat) ", r"\1"),
            "имя модуля длинное": ("6", r"module_load: xt_nat", "module_load: " + "a" * 56),
            "имя модуля чужое": ("6", r"module_load: xt_nat", "module_load: xt/nat"),
            "хвост запроса": ("6", re.escape(request), request + " тайна"),
            "смещение": ("6", re.escape(request), "find+0x1/0x2 [x_tables]"),
            "вызова нет": ("6", re.escape(request), ""),
            "модуль вызова не закрыт": ("6", re.escape(request), request[:-1]),
            "имя запроса длинное": ("6", r"module_request: \S+", "module_request: " + "a" * 56),
            "имя запроса не ASCII": ("6", r"module_request: \S+", "module_request: имя"),
            "ждёт": ("6", r"wait=1", "wait=01"),
            "длинное имя процесса": ("6", r" comm=some name ", " comm=sixteen  letters "),
            "номер с нулём": ("6", r" child_pid=(\d+)", r" child_pid=0\1"),
            "номер длинный": ("6", r" child_pid=(\d+)", " child_pid=12345678"),
            "хвост завершения": ("6", r"group_dead=true", "group_dead=true тайна"),
            "исход завершения": ("6", r"group_dead=true", "group_dead=1"),
            "приоритет": ("6", r"prio=120", "prio=1200"),
            "хвост запуска": ("6", r" old_pid=(\d+)", r" old_pid=\1 тайна"),
            "путь запуска": ("6", r"filename=/sbin", "filename=sbin"),
            "чужой столбец": ("4", r" \.{5} ", " тайна "), "столбца нет": ("4", r" \.{5} ", " "),
            "столбец короче": ("4", r" \.{5} ", " .... "),
            "столбец длиннее": ("4", r" \.{5} ", " ...... "),
            "неизвестный признак": ("4", r" \.{5} ", " x.... "),
            "ноль": ("4", r" \.{5} ", " ...0. "),
            "столбец TGID": ("4", r" \[001\]", " (  41) [001]"),
            "процессор": ("4", r"\[001\]", "[1]"), "процессор шире": ("4", r"\[001\]", "[0001]"),
            "не ASCII": ("4", r"\[001\]", "[00\u0661]"),
            "номер уже": ("4", r"-(\d+) +\[", r"-\1 ["),
            "номер шире": ("4", r"-(\d+ +)\[", r"-\1 ["),
            "имя уже": ("4", r"^ +some name-", "some name-"),
            "имя шире": ("4", r"^ +some name-", " " * 8 + "some name-"),
            "время уже": ("4", r"\.{5} +", "..... "), "время шире": ("4", r"\.{5} ", ".....  "),
            "доли времени": ("4", r"(\.\d{6}): ", r"\g<1>0: "),
            "вид": ("5", r": module_load: ", ": module_loads: "),
        }  # fmt: skip
        for name, (rule, pattern, new) in cases.items():
            with self.subTest(name):
                one = re.compile(pattern, re.M)

                def spoil(text: str, one: re.Pattern = one, new: str = new) -> str:
                    return TRACE_TOP % ((text.count("\n") - 12,) * 2) + one.sub(
                        new, text.partition("|||||     |         |\n")[2], count=1
                    )

                kernel = self.spoiled(f"{ec.NAME}/trace", spoil)
                self.assertEqual(self.rule(docker_start, kernel), rule)
                self.assertEqual((len(kernel.owned), kernel.made), (1, False))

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
