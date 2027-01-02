"""Кто загрузил два модуля при первом `docker start` стенда T-037. Только одноразовая машина GitHub.

Свидетель - журнал событий ядра в собственном экземпляре tracefs, который живёт один шаг. Сырые
строки не покидают память процесса: `reduce` оставляет от них обезличенные записи `cause.json`,
а `judge` выводит причину только из этих записей, поэтому её может пересчитать кто угодно.
Формы строк и полей - из исходников Linux v7.0 и сборки Ubuntu 7.0.0-1020-azure. Всё незнакомое -
отказ, без содержимого в ошибке."""

# ruff: noqa: RUF001 - сообщения на русском

import contextlib
import os
import re
import subprocess
import threading
import time
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from typing import Any

import egress_snapshot as es

TRACING = "/sys/kernel/tracing"
CPUS = "/sys/devices/system/cpu"
NAME = "nt037-cause"  # одного имени для уборки мало, см. `egress_final.cleanup`
COMMON = ("tracing_on", "current_tracer", "set_event", "trace_clock", "buffer_size_kb")
INSTANCES = "instances"
# Ядро округляет размер вверх до целых страниц журнала и возвращает уже округлённый. Ровно 1024
# страницы по 4080 байт читаются обратно без изменений, 4096 КБ превращаются в 4099.
BUFFER_KB = 4080
# Файл `events/header_page` целиком: `ring_buffer_print_page_header` на amd64 со страницей 4 КБ.
PAGE = (
    "\tfield: u64 timestamp;\toffset:0;\tsize:8;\tsigned:0;\n"
    "\tfield: local_t commit;\toffset:8;\tsize:8;\tsigned:1;\n"
    "\tfield: int overwrite;\toffset:8;\tsize:1;\tsigned:1;\n"
    "\tfield: char data;\toffset:16;\tsize:4080;\tsigned:0;\n"
)
SETTINGS = ("tracing_on", "trace_clock", "overwrite", "buffer_size_kb", "filter", "enable")
KTHREADD = 2
SELF_CHECK = "/usr/bin/true"
DAEMONS = {"dockerd": "/usr/bin/dockerd", "containerd": "/usr/bin/containerd"}
KERNEL, STAND = "ядро", "стенд"
ROLES = (*DAEMONS, KERNEL, STAND)
# Под каким именем ядро запрашивает каждый модуль, если причина - именно та, что в T-037-egress.md.
EXPECTED = {"xt_nat": ("ipt_DNAT", "ipt_SNAT"), "nf_conntrack_netlink": ("nfnetlink-subsys-1",)}
OTHER_ALIAS, FOREIGN = "иной псевдоним", "постороннее"
ASKED = (*(x for names in EXPECTED.values() for x in names), OTHER_ALIAS, FOREIGN)
LOADED = (*sorted(es.MODULES | es.START_MODULES), FOREIGN)
LOSSES = ("overrun", "commit overrun", "dropped events")
# Файл `format` события: группа, свои поля (описание, смещение, размер, знак) и образец печати.
# Поля кладёт `event_define_fields`, печатает `f_show`; `char` в этом ядре без знака.
EVENTS: dict[str, tuple[str, tuple[tuple[str, int, int, int], ...], str]] = {
    "module_request": (
        "module",
        (
            ("unsigned long ip", 8, 8, 0), ("bool wait", 16, 1, 0),
            ("__data_loc char[] name", 20, 4, 0),
        ),
        '"%s wait=%d call_site=%ps", __get_str(name), (int)REC->wait, (void *)REC->ip',
    ),
    "module_load": (
        "module",
        (("unsigned int taints", 8, 4, 0), ("__data_loc char[] name", 12, 4, 0)),
        '"%s %s", __get_str(name), __print_flags(REC->taints, "", { (1UL << 0), "P" }, '
        '{ (1UL << 12), "O" }, { (1UL << 1), "F" }, { (1UL << 10), "C" }, { (1UL << 13), "E" })',
    ),
    "module_free": ("module", (("__data_loc char[] name", 8, 4, 0),), '"%s", __get_str(name)'),
    "sched_process_fork": (
        "sched",
        (
            ("__data_loc char[] parent_comm", 8, 4, 0), ("pid_t parent_pid", 12, 4, 1),
            ("__data_loc char[] child_comm", 16, 4, 0), ("pid_t child_pid", 20, 4, 1),
        ),
        '"comm=%s pid=%d child_comm=%s child_pid=%d", __get_str(parent_comm), REC->parent_pid, '
        "__get_str(child_comm), REC->child_pid",
    ),
    "sched_process_exec": (
        "sched",
        (
            ("__data_loc char[] filename", 8, 4, 0), ("pid_t pid", 12, 4, 1),
            ("pid_t old_pid", 16, 4, 1),
        ),
        '"filename=%s pid=%d old_pid=%d", __get_str(filename), REC->pid, REC->old_pid',
    ),
    "sched_process_exit": (
        "sched",
        (
            ("char comm[16]", 8, 16, 0), ("pid_t pid", 24, 4, 1), ("int prio", 28, 4, 1),
            ("bool group_dead", 32, 1, 0),
        ),
        '"comm=%s pid=%d prio=%d group_dead=%s", REC->comm, REC->pid, REC->prio, '
        'REC->group_dead ? "true" : "false"',
    ),
}  # fmt: skip
SHARED = (
    ("unsigned short common_type", 0, 2, 0), ("unsigned char common_flags", 2, 1, 0),
    ("unsigned char common_preempt_count", 3, 1, 0), ("int common_pid", 4, 4, 1),
)  # fmt: skip
# Файл `stats` целиком: `tracing_stats_read` при часах в наносекундах. Число - `%ld`, время -
# `%5llu.%06lu`, то есть целая часть дополнена пробелами до пяти знаков.
NUMBER = r"(0|[1-9][0-9]{0,18})"
SECONDS = r"(?: {4}[0-9]| {3}[1-9][0-9]| {2}[1-9][0-9]{2}| [1-9][0-9]{3}|[1-9][0-9]{4,13})"
MOMENT = rf"{SECONDS}\.[0-9]{{6}}"
STATS = re.compile(
    f"entries: {NUMBER}\noverrun: {NUMBER}\ncommit overrun: {NUMBER}\nbytes: {NUMBER}\n"
    f"oldest event ts: {MOMENT}\nnow ts: {MOMENT}\n"
    f"dropped events: {NUMBER}\nread events: {NUMBER}\n"
)
# Заголовок файла `trace` целиком: `s_show`, `print_event_info`, `print_func_help_header_irq`.
# Дальше до конца файла идут только события. Любая другая строка с `#` - метка ядра о потере или
# чужая настройка экземпляра.
TOP = re.compile(
    r"# tracer: nop\n#\n"
    rf"# entries-in-buffer/entries-written: {NUMBER}/{NUMBER}   #P:([1-9][0-9]{{0,3}})\n#\n"
    + re.escape(
        "#                                _-----=> irqs-off/BH-disabled\n"
        "#                               / _----=> need-resched\n"
        "#                              | / _---=> hardirq/softirq\n"
        "#                              || / _--=> preempt-depth\n"
        "#                              ||| / _-=> migrate-disable\n"
        "#                              |||| /     delay\n"
        "#           TASK-PID     CPU#  |||||  TIMESTAMP  FUNCTION\n"
        "#              | |         |   |||||     |         |\n"
    )
)
# Строка события: `trace_print_context` (имя `%16s`, номер `%-7d`, процессор `%03d`), пять признаков
# `trace_print_lat_fmt`, время, имя события. Имя короче 16 знаков бывает лишь не в ASCII.
PID = r"(?:0|[1-9][0-9]{0,6})"
COMM = r".{0,15}"
HEAD = re.compile(
    r"(?:[\x00-\x7f]{16}|(?=.{0,15}[^\x00-\x7f]).{1,16})"
    rf"-(?=[0-9 ]{{7}} \[)(?P<pid>{PID}) +\[(?P<cpu>[0-9]{{3}}|[1-9][0-9]{{3}})\] "
    rf"[.dbD][.NnpLlbB][.ZzHhs][.1-9a-f]{{2}} (?P<s>{SECONDS})\.(?P<us>[0-9]{{6}}): "
    r"(?P<kind>[a-z_]+): (?P<body>.*)"
)
# Имя в запросе и у модуля ядро держит в 56 байтах; запрос с пробелом - отказ. Место вызова
# печатает `%ps`: символ без смещения, его модуль, либо адрес. Признаки модуля - в порядке
# `show_module_flags`, остаток - числом.
MODULE = r"[A-Za-z0-9_-]{1,55}"
BODIES = {
    "module_request": re.compile(
        r"(?P<name>[!-~]{1,55}) wait=(?P<wait>[01]) call_site="
        rf"(?:[A-Za-z_.$][A-Za-z0-9_.$]{{0,510}}(?: \[{MODULE}\])?|0x[0-9a-f]{{1,16}})"
    ),
    "module_load": re.compile(rf"(?P<name>{MODULE}) P?O?F?C?E?(?:0x[1-9a-f][0-9a-f]{{0,15}})?"),
    "module_free": re.compile(rf"(?P<name>{MODULE})"),
    "sched_process_fork": re.compile(
        rf"comm={COMM} pid=(?P<pid>{PID}) child_comm={COMM} child_pid=(?P<child>{PID})"
    ),
    "sched_process_exec": re.compile(
        rf"filename=(?P<name>/[A-Za-z0-9_./-]{{1,80}}) pid=(?P<pid>{PID}) old_pid={PID}"
    ),
    "sched_process_exit": re.compile(
        rf"comm={COMM} pid=(?P<pid>{PID}) prio=-?(?:0|[1-9][0-9]{{0,2}}) group_dead=(?:true|false)"
    ),
}


class UnknownError(Exception):
    """Не доказано. В тексте - только номер правила и имя из `SETTINGS`: прочитанное может
    содержать чужие данные."""

    def __init__(self, rule: int, setting: str = "") -> None:
        shown = f", настройка {setting}" if setting in SETTINGS else ""
        super().__init__(f"журнал ядра: правило {rule}{shown}")


def need(condition: object, rule: int, setting: str = "") -> None:
    if not condition:
        raise UnknownError(rule, setting)


# --- Разбор


def check_format(kind: str, text: str) -> None:
    """Файл совпадает с ожидаемым целиком. Свободен только номер события, он помещается в `u16`."""
    _, own, shown = EVENTS[kind]
    head = re.match(rf"name: {kind}\nID: ([1-9][0-9]{{0,4}})\nformat:\n", text)
    need(head and int(head[1]) < 2**16, 1)
    common, fields = (
        "".join(f"\tfield:{x};\toffset:{at};\tsize:{n};\tsigned:{s};\n" for x, at, n, s in rows)
        for rows in (SHARED, own)
    )
    need(text[head.end() :] == f"{common}\n{fields}\nprint fmt: {shown}\n", 2)  # type: ignore[union-attr]


def parse(text: str) -> tuple[list[dict[str, Any]], Counter[int], int]:
    """События по порядку, число строк каждого процессора и число включённых процессоров из
    заголовка. Непонятная строка - отказ."""
    events, lines = [], Counter[int]()
    top = TOP.match(text)
    need(top and top[1] == top[2] and text.endswith("\n"), 3)
    for line in text[top.end() : -1].split("\n") if top.end() < len(text) else ():  # type: ignore[union-attr]
        head = HEAD.fullmatch(line)
        need(head and len(re.findall(r"-\d+\s+\[\d{3,}\]", line)) == 1, 4)
        kind = head["kind"]  # type: ignore[index]
        need(kind in BODIES, 5)
        body = BODIES[kind].fullmatch(head["body"])  # type: ignore[index]
        need(body, 6)
        marks = re.findall(r" (?:pid|child_comm|child_pid|old_pid|prio)=", head["body"])  # type: ignore[index]
        need(len(marks) == len(set(marks)), 7)  # имя процесса подделывает поле
        item = {"kind": kind, "by": int(head["pid"]), **body.groupdict()}  # type: ignore[index,union-attr]
        item["at"] = int(head["s"]) * 10**6 + int(head["us"])  # type: ignore[index]
        need(int(item.get("pid", item["by"])) == item["by"], 8)
        need(not events or events[-1]["at"] <= item["at"], 9)
        events.append(item)
        lines[int(head["cpu"])] += 1  # type: ignore[index]
    need(int(top[1]) == len(events), 10)  # type: ignore[index]
    return events, lines, int(top[3])  # type: ignore[index]


def numbers(text: str) -> list[int]:
    """Список процессоров, как его печатает `cpumap_print_to_pagebuf`: `0-3,5`, по возрастанию."""
    one = r"(?:0|[1-9][0-9]{0,3})"
    need(re.fullmatch(rf"{one}(?:-{one})?(?:,{one}(?:-{one})?)*\n", text), 27)
    found: list[int] = []
    for part in text.strip().split(","):
        low, _, high = part.partition("-")
        first, last = int(low), int(high or low)
        need((not high or first < last) and (not found or found[-1] + 1 < first), 27)
        found += range(first, last + 1)
    return found


def losses(text: str) -> dict[str, int]:
    """Счётчики одного процессора: восемь строк в порядке ядра и ничего кроме них. Извлечённая
    кем-то запись исчезает и из `trace`, и из `entries`, остаётся только в `read events`."""
    found = STATS.fullmatch(text)
    need(found, 11)
    entries, overrun, commit, _, dropped, taken = map(int, found.groups())  # type: ignore[union-attr]
    need(taken == 0, 25)
    return {"записей": entries, **dict(zip(LOSSES, (overrun, commit, dropped), strict=True))}


class Family:
    """Процессы окна. Экземпляр - это номер вместе с рождением: повторный номер - другой процесс."""

    def __init__(self, roots: dict[int, str]) -> None:
        self.all: list[dict[str, Any]] = []
        self.alive: dict[int, dict[str, Any]] = {}
        for pid, role in roots.items():
            self.add(pid, role=role)

    def add(self, pid: int, **known: Any) -> dict[str, Any]:
        item = {"pid": pid, "parent": None, "role": None, "born": None, "died": None, **known}
        self.all.append(item)
        self.alive[pid] = item
        return item

    def of(self, pid: int) -> dict[str, Any]:
        """Процесс без записи о рождении остаётся без роли: цепочка через него не доказана."""
        return self.alive.get(pid) or self.add(pid)


def reduce(
    events: list[dict[str, Any]], roots: dict[int, str], listed: int, start: int,
    modprobe: str, aliases: dict[str, set[str]], checks: list[dict[str, int]],
) -> dict[str, Any]:  # fmt: skip
    """Обезличенные записи. `roots` - номер потока -> роль, прочитаны в миг `listed`, поэтому
    рождённые раньше него уже есть в журнале; `checks` - контрольные процессы стенда."""
    young = {
        int(x["child"]) for x in events if x["kind"] == "sched_process_fork" and x["at"] <= listed
    }
    family = Family({k: v for k, v in roots.items() if k not in young})
    asked, ran, loaded, freed = [], [], [], 0
    trued: list[tuple[dict[str, Any], int]] = []
    names = {x for known in aliases.values() for x in known} | aliases.keys()
    plain = {x for known in EXPECTED.values() for x in known}
    for event in events:
        kind, at, who = event["kind"], event["at"], family.of(event["by"])
        if kind == "sched_process_fork":
            child = int(event["child"])
            need(child not in family.alive, 12)  # его завершение пропущено
            # kthreadd рождает только потоки ядра, в том числе новые kworker посреди окна.
            family.add(child, parent=who, born=at, role=KERNEL if who["pid"] == KTHREADD else None)
        elif kind == "sched_process_exit":
            who["died"] = at
            del family.alive[who["pid"]]
        elif kind == "sched_process_exec":
            need(event["name"] in (modprobe, SELF_CHECK), 13)
            (ran if event["name"] == modprobe else trued).append((who, at))
        elif kind == "module_request":
            name = event["name"]
            shown = name if name in plain else OTHER_ALIAS if name in names else FOREIGN
            asked.append((who, at, event["wait"] == "1", shown))
        elif kind == "module_load":
            loaded.append((who, at, event["name"] if event["name"] in LOADED else FOREIGN))
        else:
            freed += 1
    controls = []
    for check in checks:
        found = [
            x for x in family.all
            if x["pid"] == check["pid"] and x["born"] and check["from"] <= x["born"] <= check["to"]
        ]  # fmt: skip
        need(len(found) == 1, 14)
        controls.append((found[0], check["from"], check["to"]))

    shown_as: dict[int, str] = {}
    rows: list[dict[str, Any]] = []

    def moment(at: int | None) -> int | None:
        return None if at is None else at - start

    def label(item: dict[str, Any] | None) -> str | None:
        if item is None:
            return None
        if id(item) not in shown_as:
            shown_as[id(item)] = f"P{len(shown_as) + 1}"
            row = {"процесс": shown_as[id(item)], "роль": item["role"]}
            rows.append(row)
            row |= {"родитель": label(item["parent"])}
            row |= {"рождён": moment(item["born"]), "завершён": moment(item["died"])}
        return shown_as[id(item)]

    return {
        "запросы": [
            {"процесс": label(p), "в": moment(t), "ждёт": wait, "имя": name}
            for p, t, wait, name in asked
        ],
        "modprobe": [{"процесс": label(p), "запущен": moment(t)} for p, t in ran],
        "загрузки": [
            {"процесс": label(p), "в": moment(t), "модуль": name} for p, t, name in loaded
        ],
        "выгрузки": freed,
        "контроль": [
            {"процесс": label(p), "до": moment(before), "после": moment(after),
             "запущен": next((moment(t) for q, t in trued if q is p), None)}
            for p, before, after in controls
        ],
        "псевдонимы": {
            m: [x for x in EXPECTED[m] if x in aliases.get(m, ())] for m in sorted(EXPECTED)
        },
        "процессы": rows,
        "событий": {k: sum(x["kind"] == k for x in events) for k in EVENTS},
    }  # fmt: skip


# --- Вывод


def judge(cause: dict[str, Any]) -> list[str]:
    """Почему причина не доказана. Пустой список - доказана. Нет поля или не тот тип - отказ."""
    checks: dict[str, Callable[[Proof], bool]] = {
        "журнал ядра неполон": Proof.whole,
        "контрольные процессы не сошлись": Proof.controls,
        "демоны Docker сменились": Proof.daemons,
        "загружены не те модули": Proof.loads,
        "запрос модуля не связан с Docker": Proof.requests,
        "загрузка не связана с запросом": Proof.chains,
        "журнал ядра не убран": Proof.cleaned,
    }
    found = []
    for why, check in checks.items():
        try:
            fine = check(Proof(cause))
        except Exception:
            fine = False
        if fine is not True:
            found.append(why)
    return found


class Proof:
    def __init__(self, cause: dict[str, Any]) -> None:
        self.cause, self.end = cause, cause["окно"]["длилось"]
        self.known = {x["процесс"]: x for x in cause["процессы"]}
        need(len(self.known) == len(cause["процессы"]), 15)

    def whole(self) -> bool:
        rows = self.cause["полнота"]
        return (
            len(rows) > 0
            and len({x["cpu"] for x in rows}) == len(rows)
            and all(x["записей"] == x["разобрано"] and not any(x[k] for k in LOSSES) for x in rows)
            and len(rows) == self.cause["процессоров"]
            and self.end > 0
            and self.counted(sum(x["разобрано"] for x in rows))
        )

    def counted(self, total: int) -> bool:
        """Ни одна запись не пропала уже из самого `cause.json`."""
        cause, kinds = self.cause, self.cause["событий"]
        lists = [cause[x] for x in ("запросы", "modprobe", "загрузки", "контроль")]
        named = {x["процесс"] for rows in lists for x in rows}
        named |= {x["родитель"] for x in cause["процессы"]} - {None}
        execs = len(cause["modprobe"]) + sum(x["запущен"] is not None for x in cause["контроль"])
        return (
            sum(kinds.values()) == total
            and kinds["module_request"] == len(cause["запросы"])
            and kinds["module_load"] == len(cause["загрузки"])
            and kinds["module_free"] == cause["выгрузки"]
            and kinds["sched_process_exec"] == execs
            and named == self.known.keys()
        )

    def controls(self) -> bool:
        """Журнал начал писать до окна и писал после него; его часы - те же, что у стенда."""
        first, last = self.cause["контроль"]
        for item in (first, last):
            row = self.known[item["процесс"]]
            if self.known[row["родитель"]]["роль"] != STAND:
                return False
            if not item["до"] < row["рождён"] < row["завершён"] <= item["после"] + 1:
                return False
        row = self.known[first["процесс"]]
        return (
            row["рождён"] < first["запущен"] < row["завершён"]
            and last["запущен"] is None  # фильтр к этому времени оставил только modprobe
            and first["после"] <= 0
            and last["до"] >= self.end
        )

    def daemons(self) -> bool:
        return self.cause["демоны"] == dict.fromkeys(DAEMONS, True)

    def loads(self) -> bool:
        names = Counter(x["модуль"] for x in self.cause["загрузки"])
        return (
            es.START_MODULES <= names.keys() <= es.START_MODULES | es.MODULES
            and set(names.values()) == {1}
            and self.cause["выгрузки"] == 0
            and self.cause["псевдонимы"] == {k: list(v) for k, v in EXPECTED.items()}
        )

    def docker(self, name: str, at: int) -> bool:
        """Процесс жив в этот миг, и его предки без пропусков ведут к демону Docker.
        Рождения строго убывают, поэтому цикл в записях - тоже отказ."""
        while True:
            row = self.known[name]
            born, died = row["рождён"], row["завершён"]
            if born is not None and born >= at:
                return False
            if died is not None and died <= at:
                return False
            if row["роль"] is not None:
                return row["роль"] in DAEMONS
            if born is None:
                return False
            name, at = row["родитель"], born

    def requests(self) -> bool:
        """Каждый запрос двух модулей, а не только удачный, - от Docker."""
        ours = [x for x in self.cause["запросы"] if x["имя"] != FOREIGN]
        return len(ours) > 0 and all(
            x["имя"] != OTHER_ALIAS and self.docker(x["процесс"], x["в"]) for x in ours
        )

    def chains(self) -> bool:
        return all(self.chain(x) for x in sorted(es.START_MODULES))

    def chain(self, module: str) -> bool:
        """Запрос -> единственный modprobe от ядра -> загрузка этим modprobe. Всё строго по
        порядку, и ничего постороннего от запроса до завершения modprobe."""
        (load,) = [x for x in self.cause["загрузки"] if x["модуль"] == module]
        who = self.known[load["процесс"]]
        (ran,) = [x["запущен"] for x in self.cause["modprobe"] if x["процесс"] == load["процесс"]]
        born, died = who["рождён"], who["завершён"]
        asked = [x for x in self.cause["запросы"] if x["в"] <= died]
        ask = max((x for x in asked if x["в"] < born), key=lambda x: x["в"])
        others = [x for x in asked if x is not ask and x["в"] >= ask["в"]]
        for item in self.cause["modprobe"]:
            if item["процесс"] != load["процесс"]:
                row = self.known[item["процесс"]]
                before = row["завершён"] is not None and row["завершён"] < ask["в"]
                after = row["рождён"] is not None and row["рождён"] > died
                if not (before or after):
                    return False
        return (
            self.known[who["родитель"]]["роль"] == KERNEL
            and ask["имя"] in EXPECTED[module]
            and ask["ждёт"] is True
            and others == []
            and 0 < ask["в"] < born < ran < load["в"] < died < self.end
        )

    def cleaned(self) -> bool:
        return clean(self.cause["уборка"])


def clean(seen: dict[str, Any]) -> bool:
    return seen == {"удалён": True, "общий журнал": dict.fromkeys((*COMMON, INSTANCES), True)}


# --- Ядро


class Files:
    """Всё обращение к /sys и /proc. В тестах подменяется целиком."""

    def read(self, path: str) -> str:
        return Path(path).read_text(encoding="utf-8", errors="replace")

    def write(self, path: str, text: str) -> None:
        with open(path, "w", encoding="utf-8") as file:
            file.write(text)

    def names(self, path: str) -> list[str]:
        return sorted(os.listdir(path))

    def link(self, path: str) -> str:
        return os.readlink(path)

    def make(self, path: str) -> None:
        os.mkdir(path, 0o700)

    def mark(self, path: str) -> list[int]:
        """Каталог, а не его имя: созданный заново под тем же именем - другой."""
        seen = os.lstat(path)
        return [seen.st_dev, seen.st_ino]

    def remove(self, path: str) -> None:
        os.rmdir(path)


def common(files: Files) -> dict[str, object]:
    """Настройки общего журнала. Его содержимое не читается."""
    seen: dict[str, object] = {x: files.read(f"{TRACING}/{x}") for x in COMMON}
    return seen | {INSTANCES: files.names(f"{TRACING}/{INSTANCES}")}


def compare(before: dict[str, object], now: dict[str, object]) -> dict[str, Any]:
    """Итог уборки без единого значения."""
    return {
        "удалён": NAME not in now[INSTANCES],  # type: ignore[operator]
        "общий журнал": {x: now.get(x) == before.get(x) for x in (*COMMON, INSTANCES)},
    }


def sweep(files: Files) -> None:
    """Останавливает запись и удаляет экземпляр. Занят или не удалился - ошибка наверх. Сигнал
    посреди уборки удаления не отменяет."""
    here = f"{TRACING}/{INSTANCES}/{NAME}"
    try:
        for name in ("tracing_on", "events/enable"):
            with contextlib.suppress(OSError):
                files.write(f"{here}/{name}", "0")
    finally:
        files.remove(here)


def spawn(program: str) -> int:
    with subprocess.Popen([program], stdin=subprocess.DEVNULL) as proc:  # noqa: S603
        proc.wait(5)
        return proc.pid


def modinfo(module: str) -> set[str]:
    done = subprocess.run(  # noqa: S603
        ["/usr/sbin/modinfo", "-F", "alias", module], capture_output=True, text=True, timeout=10
    )
    need(done.returncode == 0, 16)
    return set(done.stdout.split())


class Watch:
    """Журнал на время одного шага: `with Watch(...) as watch: docker start`. Уборка - при любом
    исходе; её ошибка не заглушается, поэтому шаг тоже считается сорванным."""

    def __init__(
        self,
        own: Callable[[list[int]], None],
        files: Files | None = None,
        clock: Callable[[], int] = lambda: time.monotonic_ns() // 1000,
        run: Callable[[str], int] = spawn,
        aliases: Callable[[str], set[str]] = modinfo,
    ) -> None:
        self.own = own  # расписка для отдельного шага уборки: этот каталог создан здесь
        self.files, self.clock = files or Files(), clock
        self.run, self.aliases = run, aliases
        self.here = f"{TRACING}/{INSTANCES}/{NAME}"
        self.made = False
        self.checks: list[dict[str, int]] = []
        self.kept: dict[str, str] = {}  # настройка -> как она прочиталась сразу после записи
        self.cause: dict[str, Any] | None = None

    def set(self, name: str, value: str, shown: str | None = None) -> None:
        self.files.write(f"{self.here}/{name}", value)
        seen, short = self.files.read(f"{self.here}/{name}"), name.rpartition("/")[2]
        need(shown is not None or seen.strip() == value, 17, short)
        need(shown is None or shown in seen, 18, short)
        self.kept[name] = seen

    def unchanged(self) -> None:
        """Настройки в конце окна - те же. Что их не меняли и вернули внутри него, не доказывает."""
        for name, seen in self.kept.items():
            same = self.files.read(f"{self.here}/{name}") == seen
            need(same, 26, name.rpartition("/")[2])

    def topology(self) -> tuple[list[int], list[int]]:
        """Включённые и возможные процессоры. Каталог в `per_cpu` ядро создаёт каждому возможному,
        включён он или нет; номера подряд не обязаны идти."""
        online, possible = (numbers(self.files.read(f"{CPUS}/{x}")) for x in ("online", "possible"))
        need(set(online) <= set(possible), 27)
        made = sorted(self.files.names(f"{self.here}/per_cpu"))
        need(made == sorted(f"cpu{x}" for x in possible), 27)
        return online, possible

    def only(self, *programs: str) -> None:
        text = " || ".join(f'filename == "{x}"' for x in programs)
        self.set("events/sched/sched_process_exec/filter", text)

    def stat(self, pid: str) -> list[str]:
        return self.files.read(f"/proc/{pid}/stat").rpartition(")")[2].split()

    def daemons(self) -> dict[str, tuple[str, str]]:
        """Роль -> номер и время старта. Ровно один процесс каждой программы."""
        found: dict[str, list[tuple[str, str]]] = {x: [] for x in DAEMONS}
        for pid in self.files.names("/proc"):
            if not pid.isdigit():
                continue
            with contextlib.suppress(OSError):
                exe = self.files.link(f"/proc/{pid}/exe")
                for role, program in DAEMONS.items():
                    if exe == program:
                        found[role].append((pid, self.stat(pid)[19]))
        need(all(len(x) == 1 for x in found.values()), 19)
        return {role: x[0] for role, x in found.items()}

    def roots(self) -> dict[int, str]:
        """Потоки, жившие до журнала: демоны Docker, ядро и сам стенд."""
        out = {KTHREADD: KERNEL, threading.get_native_id(): STAND}
        for role, (pid, _) in self.before.items():
            out |= {int(x): role for x in self.files.names(f"/proc/{pid}/task")}
        for pid in self.files.names("/proc"):
            if pid.isdigit():
                with contextlib.suppress(OSError):
                    if self.stat(pid)[1] == str(KTHREADD):
                        out[int(pid)] = KERNEL
        return out

    def control(self) -> None:
        since = self.clock()
        pid = self.run(SELF_CHECK)
        self.checks.append({"pid": pid, "from": since, "to": self.clock()})

    def __enter__(self) -> "Watch":
        files = self.files
        self.common = common(files)
        need(self.common[INSTANCES] == [], 20)  # чужой журнал уже идёт
        self.modprobe = files.read("/proc/sys/kernel/modprobe").strip()
        need(re.fullmatch(r"/[\w./-]{1,80}", self.modprobe), 21)
        self.known = {x: self.aliases(x) for x in EXPECTED}
        try:
            files.make(self.here)
            self.made = True
            self.own(files.mark(self.here))
            self.set("tracing_on", "0")
            self.set("trace_clock", "mono", shown="[mono]")
            self.set("options/overwrite", "0")
            # На этом держится BUFFER_KB, поэтому совпасть обязан весь файл, а не одна строка.
            need(self.files.read(f"{self.here}/events/header_page") == PAGE, 24)
            self.set("buffer_size_kb", str(BUFFER_KB))
            for kind, (group, *_) in EVENTS.items():
                check_format(kind, files.read(f"{self.here}/events/{group}/{kind}/format"))
            self.cpus = self.topology()
            self.only(self.modprobe, SELF_CHECK)
            for kind, (group, *_) in EVENTS.items():
                self.set(f"events/{group}/{kind}/enable", "1")
            self.set("tracing_on", "1")
            self.before = self.daemons()
            self.tids = self.roots()
            self.listed = self.clock()
            self.control()
            self.only(self.modprobe)
            self.start = self.clock()
        except BaseException:
            self.leave()
            raise
        return self

    def __exit__(self, kind: object, *_: object) -> None:
        try:
            if kind is None:
                end = self.clock()
                self.control()
                self.unchanged()
                self.set("tracing_on", "0")
                self.read(end)
        finally:
            self.leave()

    def read(self, end: int) -> None:
        online, possible = self.cpus
        events, lines, counted = parse(self.files.read(f"{self.here}/trace"))
        need(lines.keys() <= set(online), 22)
        need(counted == len(online), 27)
        rows = []
        for number in possible:
            seen = losses(self.files.read(f"{self.here}/per_cpu/cpu{number}/stats"))
            rows.append({"cpu": number, "разобрано": lines[number], **seen})
        need(self.topology() == self.cpus, 27)
        now = self.daemons()
        self.cause = reduce(
            events, self.tids, self.listed, self.start, self.modprobe, self.known, self.checks
        ) | {
            "окно": {"длилось": end - self.start},
            "полнота": rows,
            "процессоров": len(rows),
            "демоны": {x: now[x] == self.before[x] for x in DAEMONS},
        }

    def leave(self) -> None:
        """После неё `cause` содержит и итог уборки. Экземпляр остался - ошибка."""
        if not self.made:
            return
        self.made = False
        sweep(self.files)
        done = compare(self.common, common(self.files))
        need(clean(done), 23)
        if self.cause is not None:
            self.cause["уборка"] = done
