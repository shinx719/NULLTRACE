"""Кто загрузил два модуля при первом `docker start` стенда T-037. Только одноразовая машина GitHub.

Свидетель - журнал событий ядра в собственном экземпляре tracefs, который живёт один шаг. Сырые
строки не покидают память процесса: `reduce` оставляет от них обезличенные записи `cause.json`,
а `judge` выводит причину только из этих записей, поэтому её может пересчитать кто угодно.
Формы строк и полей - из исходников Linux v7.0. Всё незнакомое - отказ, без содержимого в ошибке."""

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
NAME = "nt037-cause"  # одного имени для уборки мало, см. `egress_final.cleanup`
COMMON = ("tracing_on", "current_tracer", "set_event", "trace_clock", "buffer_size_kb")
INSTANCES = "instances"
BUFFER_KB = 4096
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
TEXT = "__data_loc char[]"
EVENTS: dict[str, tuple[str, dict[str, str], str]] = {  # событие -> группа, поля, образец печати
    "module_request": (
        "module",
        {"ip": "unsigned long", "wait": "bool", "name": TEXT},
        "%s wait=%d call_site=%ps",
    ),
    "module_load": ("module", {"taints": "unsigned int", "name": TEXT}, "%s %s"),
    "module_free": ("module", {"name": TEXT}, "%s"),
    "sched_process_fork": (
        "sched",
        {"parent_comm": TEXT, "parent_pid": "pid_t", "child_comm": TEXT, "child_pid": "pid_t"},
        "comm=%s pid=%d child_comm=%s child_pid=%d",
    ),
    "sched_process_exec": (
        "sched",
        {"filename": TEXT, "pid": "pid_t", "old_pid": "pid_t"},
        "filename=%s pid=%d old_pid=%d",
    ),
    "sched_process_exit": (
        "sched",
        {"comm[16]": "char", "pid": "pid_t", "prio": "int", "group_dead": "bool"},
        "comm=%s pid=%d prio=%d group_dead=%s",
    ),
}
SHARED = ("common_type", "common_flags", "common_preempt_count", "common_pid")
HEAD = re.compile(
    r"\s*.{0,24}?-(?P<pid>\d+)\s+\[(?P<cpu>\d{3,})\]\s+(?:[^\s\d]\S*\s+)?"
    r"(?P<s>\d+)\.(?P<us>\d{6}): (?P<kind>\w+): (?P<body>.*)"
)
BODIES = {
    "module_request": re.compile(r"(?P<name>\S+) wait=(?P<wait>[01]) call_site=.+"),
    "module_load": re.compile(r"(?P<name>\S+)(?: .*)?"),
    "module_free": re.compile(r"(?P<name>\S+)\s*"),
    "sched_process_fork": re.compile(
        r"comm=.* pid=(?P<pid>\d+) child_comm=.* child_pid=(?P<child>\d+)"
    ),
    "sched_process_exec": re.compile(r"filename=(?P<name>.*) pid=(?P<pid>\d+) old_pid=\d+"),
    "sched_process_exit": re.compile(
        r"comm=.* pid=(?P<pid>\d+) prio=-?\d+ group_dead=(?:true|false)"
    ),
}


class UnknownError(Exception):
    """Не доказано. В тексте - только номер правила: сама строка может содержать чужие данные."""

    def __init__(self, rule: int) -> None:
        super().__init__(f"журнал ядра: правило {rule}")


def need(condition: object, rule: int) -> None:
    if not condition:
        raise UnknownError(rule)


# --- Разбор


def check_format(kind: str, text: str) -> None:
    """Поля события и образец печати - ровно те, на которые рассчитан разбор."""
    fields = dict(
        (name, kept) for kept, name in re.findall(r"^\tfield:(.+?) ([\w\[\]]+);", text, re.M)
    )
    fields = {k.replace("[TASK_COMM_LEN]", "[16]"): v for k, v in fields.items()}
    _, own, shown = EVENTS[kind]
    printed = re.findall(r'^print fmt: "(.*?)", ', text, re.M)
    need(fields.keys() == own.keys() | set(SHARED), 1)
    need(all(fields[k] == v for k, v in own.items()) and printed == [shown], 2)


def parse(text: str) -> tuple[list[dict[str, Any]], Counter[int]]:
    """События по порядку и число строк каждого процессора. Непонятная строка - отказ."""
    events, lines, total = [], Counter[int](), None
    for line in text.splitlines():
        if line.startswith("#") or not line.strip():
            if found := re.match(r"# entries-in-buffer/entries-written: (\d+)/(\d+) ", line):
                need(total is None and found[1] == found[2], 3)
                total = int(found[1])
            continue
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
    need(total == len(events), 10)
    return events, lines


def losses(text: str) -> dict[str, int]:
    """Счётчики одного процессора."""
    found = {k: int(v) for k, v in re.findall(r"^([a-z ]+): (\d+)$", text, re.M)}
    need({"entries", *LOSSES} <= found.keys(), 11)
    return {"записей": found["entries"], **{k: found[k] for k in LOSSES}}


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
        self.cause: dict[str, Any] | None = None

    def set(self, name: str, value: str, shown: str | None = None) -> None:
        self.files.write(f"{self.here}/{name}", value)
        need(self.files.read(f"{self.here}/{name}").strip() == value or shown is not None, 17)
        need(shown is None or shown in self.files.read(f"{self.here}/{name}"), 18)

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
            self.set("buffer_size_kb", str(BUFFER_KB))
            for kind, (group, *_) in EVENTS.items():
                check_format(kind, files.read(f"{self.here}/events/{group}/{kind}/format"))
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
                self.set("tracing_on", "0")
                self.read(end)
        finally:
            self.leave()

    def read(self, end: int) -> None:
        events, lines = parse(self.files.read(f"{self.here}/trace"))
        rows = []
        for name in self.files.names(f"{self.here}/per_cpu"):
            number = int(name.removeprefix("cpu"))
            seen = losses(self.files.read(f"{self.here}/per_cpu/{name}/stats"))
            rows.append({"cpu": number, "разобрано": lines.pop(number, 0), **seen})
        need(not lines, 22)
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
