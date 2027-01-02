"""Контролируемый выход egress на хосте (T-037; архитектура v0.3.0 §6.2, D-029). Нужен root.

Выхода нет, пока хост не добавит линк в сетевое пространство **конкретного** экземпляра
egress. Линк добавляет
только `Exit.open()` и только после сверки правил, прочитанных из ядра. Правила держат два
независимых
предела: конец билета (ставится один раз) и аренду, которую продлевает этот процесс.
Истёкшую аренду ядро
продлить не даёт: транзакция удаляет действующий элемент, а просроченного для ядра нет.

Права владельца (Q-011): правила и линк - только в пространстве своего egress, на хосте -
один интерфейс.
Правила, маршруты и настройки хоста этот код не меняет. Библиотека: команды запуска и
настоящего внешнего
режима нет, вызывают её только испытания (`egress_check.py`).
"""

import contextlib
import ctypes
import fcntl
import http.client
import ipaddress
import json
import os
import re
import secrets
import signal
import socket
import stat
import subprocess
import sys
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import egress_flows

TABLE = "nt_egress"
LEASE_S = 1.4  # проверка условий -> последний пакет: не больше двух аренд, 2.8 с при пределе 3 с
PERIOD_S = 0.35
STEP_S = 0.3  # предел ожидания одного ответа при проверке условий
CLOCK_JUMP_S = 0.5
MAX_TICKET_S = 900
PORT = 443  # единственный разрешённый порт (REQ-210)
COUNTERS = ("denied", "late", "logged", "sent")
SYSCTL = ("all", "default")


class EgressError(Exception):
    """Выход не открыт или закрыт. Текст - причина для оператора."""


def boottime() -> float:
    """Часы, которые идут и во время сна; перевод системного времени на них не влияет."""
    return time.clock_gettime(time.CLOCK_BOOTTIME)


def run(*args: str, fds: tuple[int, ...] = (), text: str | None = None, limit: float = 5) -> str:
    try:
        done = subprocess.run(
            args, input=text, capture_output=True, text=True, timeout=limit, pass_fds=fds,
            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "TZ": "UTC"},
        )  # fmt: skip
    except (OSError, subprocess.TimeoutExpired) as error:
        raise EgressError(f"{args[0]}: {type(error).__name__}") from None
    if done.returncode:
        raise EgressError(f"{args[0]}: {done.stderr.strip()[:300]}")
    return done.stdout


# --- Экземпляры контейнеров


class _DockerHttp(http.client.HTTPConnection):
    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(self.timeout)
        self.sock.connect("/var/run/docker.sock")


def docker(method: str, path: str, limit: float = STEP_S) -> Any:
    conn = _DockerHttp("docker", timeout=limit)
    try:
        conn.request(method, path)
        reply = conn.getresponse()
        body = reply.read()
        if reply.status >= 300:
            raise EgressError(f"Docker API: {reply.status}")
        return json.loads(body) if body else None
    except (OSError, ValueError, http.client.HTTPException) as error:
        raise EgressError(f"Docker API: {type(error).__name__}") from None
    finally:
        conn.close()


@dataclass(frozen=True)
class Instance:
    """Один запуск контейнера. PID без времени старта не годится: номер используется повторно."""

    container: str
    started: str
    pid: int
    born: str
    netns: int
    machine: str  # boot_id ядра: PID и время старта уникальны только в пределах одной загрузки


def boot_id() -> str:
    return Path("/proc/sys/kernel/random/boot_id").read_text().strip()


def instance(container: str) -> Instance:
    if not re.fullmatch(r"[0-9a-f]{64}", container):
        raise EgressError("нужен полный ID контейнера")
    info = docker("GET", f"/containers/{container}/json")
    state = info["State"]
    if info["Id"] != container or not state["Running"] or state["Paused"] or state["Restarting"]:
        raise EgressError("контейнер не работает")
    pid = int(state["Pid"])
    try:
        born = Path(f"/proc/{pid}/stat").read_text().rpartition(")")[2].split()[19]
        netns = os.stat(f"/proc/{pid}/ns/net").st_ino
    except (OSError, IndexError):
        raise EgressError("процесс контейнера исчез") from None
    return Instance(container, state["StartedAt"], pid, born, netns, boot_id())


# --- Сетевое пространство

_setns = ctypes.CDLL(None, use_errno=True).setns


@contextlib.contextmanager
def inside(fd: int) -> Iterator[None]:
    """Текущий поток на время блока - в пространстве `fd`. Только для сокетов и /proc/sys/net."""
    home = os.open("/proc/thread-self/ns/net", os.O_RDONLY | os.O_CLOEXEC)
    try:
        if _setns(fd, 0x40000000):
            raise EgressError("вход в сетевое пространство")
        try:
            yield
        finally:
            if _setns(home, 0x40000000):  # продолжать в чужом пространстве нельзя
                os._exit(70)
    finally:
        os.close(home)


def in_ns(fd: int, *args: str, text: str | None = None, limit: float = 5) -> str:
    return run("nsenter", f"--net=/proc/self/fd/{fd}", *args, fds=(fd,), text=text, limit=limit)


def permitted(address: str) -> bool:
    """Политика адресов T-036. Параметра ослабления нет: стенд подменяет эту функцию в
    своём процессе."""
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "core/src"))
    from nulltrace_webcore.addresses import is_allowed

    return is_allowed(ipaddress.IPv4Address(address))


def ruleset(address: str, port: int, t_end_real: int) -> str:
    """Правила в том виде, в каком их печатает nft: прочитанное сравнивается с этим
    текстом целиком."""
    counters = "".join(f"\tcounter {name} {{\n\t\tpackets 0 bytes 0\n\t}}\n\n" for name in COUNTERS)
    sets = "".join(
        f"\tset {name} {{\n\t\ttype ipv4_addr . inet_service\n\t\tflags timeout\n\t}}\n\n"
        for name in ("ticket", "lease")
    )
    out = "ip daddr . tcp dport"
    back = "ip saddr . tcp sport"
    return f"""table inet {TABLE} {{
{counters}{sets}	chain alive {{
	}}

	chain window {{
		meta time >= {t_end_real} counter name "late" drop
		{out} @ticket {out} @lease jump alive
		counter name "late" drop
	}}

	chain output {{
		type filter hook output priority 0; policy drop;
		tcp flags fin,syn,rst counter name "logged" log group {egress_flows.GROUP}
		ip daddr {address} tcp dport {port} jump window
		counter name "denied" drop
	}}

	chain input {{
		type filter hook input priority 0; policy drop;
		tcp flags fin,syn,rst counter name "logged" log group {egress_flows.GROUP}
		tcp flags & (syn | ack) == syn drop
		ip saddr {address} tcp sport {port} {back} @ticket {back} @lease accept
	}}

	chain forward {{
		type filter hook forward priority 0; policy drop;
	}}
}}
"""


def normal(text: str) -> str:
    """Меняются сами только счётчики и остаток времени элемента; всё остальное обязано совпасть."""
    text = re.sub(r"packets \d+ bytes \d+", "packets 0 bytes 0", text)
    return re.sub(r" expires \w+", "", text)


def same_rules(actual: str, reference: str) -> bool:
    return bool(actual.strip()) and normal(actual) == normal(reference)


LIST = ("nft", "-nn", "-y", "-T", "list", "ruleset")


def reference(text: str) -> str:
    """Как это ядро и этот nft печатают ровно `text`: загрузка в новое пустое пространство, которое
    исчезает вместе с процессом. Угадывать оформление вывода не нужно, сверка остаётся полной."""
    return run("unshare", "--net", "sh", "-ec", "nft -f -; exec " + " ".join(LIST), text=text)


def leftovers(prefix: str, sessions: Path, network: str) -> list[str]:
    """Остатки прошлых запусков (§6.2.2). Непустой список - отказ открывать выход."""
    found = [f"линк {n}" for n in sorted(os.listdir("/sys/class/net")) if n.startswith(prefix)]
    for path in sorted(sessions.glob("*.jsonl")):
        if '"ev": "closed"' not in path.read_text(encoding="utf-8"):
            found.append(f"незакрытый билет {path.stem}")
    members = docker("GET", f"/networks/{network}", 2)["Containers"]
    found += [f"контейнер {m['Name']} в сети выхода" for m in members.values()]
    return found


def bridge_of(network: str) -> str:
    return "br-" + docker("GET", f"/networks/{network}", 2)["Id"][:12]


def index_of(link: str) -> int:
    return int(Path(f"/sys/class/net/{link}/ifindex").read_text())


def master_of(link: str) -> str | None:
    path = Path(f"/sys/class/net/{link}/master")
    return path.resolve().name if path.exists() else None


def holders(inode: int) -> list[str]:
    """Кто ещё удерживает сетевое пространство: процессы и открытые дескрипторы."""
    found = []
    for proc in Path("/proc").iterdir():
        if not proc.name.isdigit():
            continue
        with contextlib.suppress(OSError):
            if os.stat(proc / "ns/net").st_ino == inode:
                found.append(f"процесс {proc.name}")
        with contextlib.suppress(OSError):
            for fd in (proc / "fd").iterdir():
                with contextlib.suppress(OSError):
                    if os.readlink(fd) == f"net:[{inode}]":
                        found.append(f"дескриптор процесса {proc.name}")
    return found


# --- Диалог по unix-сокету


def ask(path: str, request: dict[str, Any], limit: float = STEP_S, pid: int | None = None) -> Any:
    """Один запрос и ответ строками JSON. `pid` - кто обязан быть на другом конце: защита от подмены
    сокета символической ссылкой из контейнера. До этой проверки ничего не отправляется."""
    deadline = time.monotonic() + limit
    with socket.socket(socket.AF_UNIX) as conn:
        try:
            conn.settimeout(limit)
            conn.connect(path)
            peer = int.from_bytes(
                conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)[:4], "little"
            )
            if pid is not None and peer != pid:
                raise EgressError("на сокете отвечает другой процесс")
            conn.sendall(json.dumps(request).encode() + b"\n")
            data = b""
            while not data.endswith(b"\n"):
                conn.settimeout(max(deadline - time.monotonic(), 0.001))
                part = conn.recv(65536)
                if not part or len(data) > 4 << 20:
                    raise EgressError("ответ оборван")
                data += part
            return json.loads(data)
        except (OSError, ValueError) as error:
            raise EgressError(f"нет ответа: {type(error).__name__}") from None


# --- Выход

WHY = {"ticket": "чужой", "state": "не действует", "revoked": "отозван", "stop": "остановлен"}


@contextlib.contextmanager
def named(who: str) -> Iterator[None]:
    """Причина закрытия называет, кто именно её дал."""
    try:
        yield
    except EgressError as error:
        raise EgressError(f"{who}: {error}") from None


@dataclass(frozen=True)
class Area:
    """Что открывается. Контейнеры - полные ID, `network` - сеть выхода без единого участника."""

    egress: str
    companions: dict[str, str]  # gate, executor, zap
    network: str
    link: str  # адрес egress в сети выхода, с длиной префикса
    gateway: str
    run_dir: Path  # /run/..., 0700: блокировка и журналы билетов
    prefix: str = "nte"


@dataclass(frozen=True)
class Ticket:
    address: str
    port: int
    seconds: float
    ops: int
    id: str = field(default_factory=lambda: secrets.token_hex(16))


State = Callable[[], Any]


class Exit:
    """Одно открытие выхода: `open()`, затем `watch()` до закрытия. Повторно объект не
    используется."""

    def __init__(self, area: Area, ticket: Ticket, state: State) -> None:
        self.area, self.ticket, self.state = area, ticket, state
        self.name = area.prefix + secrets.token_hex(4)
        self.lock = self.ns = self.pidfd = -1
        self.flows: egress_flows.FlowLog | None = None
        self.records: list[egress_flows.Record] = []
        self.closed: dict[str, Any] | None = None
        self.renewals: list[float] = []  # время ПЕРЕД командой продления
        self.leased = self.linked = False
        self.asked = float("-inf")  # когда спросили состояние билета, по которому дают аренду
        self.verified = self.confirmed = self.probed = self.ready = False  # предусловия аренды
        self.index: int | None = None  # ifindex линка: вместе с именем и мостом - доказательство
        self.bridge = ""
        self.attached: bool | None = False  # None - команда началась, исход неизвестен
        self.loaded = ""  # правила и билет: то, что обязано быть в ядре, кроме аренды
        self.path = area.run_dir / f"{ticket.id}.jsonl"

    # Журнал: запись на диск до действия. Неполный журнал - причина не продлевать.
    def note(self, event: str, **data: Any) -> None:
        line = json.dumps(
            {"n": self.count, "at": boottime(), "ev": event, **data}, ensure_ascii=False
        )
        with open(self.path, "a", encoding="utf-8") as file:
            file.write(line + "\n")
        self.count += 1
        self.size += len(line.encode()) + 1

    def journal_whole(self) -> bool:
        try:
            return os.stat(self.path, follow_symlinks=False).st_size == self.size
        except OSError:
            return False

    def changed(self, what: str) -> None:
        """Вызывается сразу после каждого изменения, видимого на хосте, до следующего действия.
        Исключение отсюда прекращает открытие. Стенд подставляет сюда сверку всей машины."""

    def open(self) -> None:
        """Порядок §6.2. Сбой на любом шаге закрывает всё, что уже сделано; линк - последний."""
        area, ticket = self.area, self.ticket
        if not permitted(ticket.address) or ticket.port != PORT:
            raise EgressError("адрес или порт запрещён политикой")
        if not 0 < ticket.seconds <= MAX_TICKET_S:
            raise EgressError("срок билета")
        self.start_clocks()
        info = os.lstat(area.run_dir)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
            raise EgressError("каталог сеансов должен принадлежать root и быть закрыт для других")
        self.lock = os.open(area.run_dir / "lock", os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
        try:
            fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(self.lock)
            raise EgressError("другой запуск уже открывает или держит выход") from None
        try:
            left = leftovers(area.prefix, area.run_dir, area.network)
            if left:
                raise EgressError("остатки прошлого запуска: " + "; ".join(left))
        except BaseException:
            os.close(self.lock)
            raise
        self.count = self.size = 0
        try:
            self.t_end = self.boot0 + ticket.seconds
            self.note(
                "opening", ticket=ticket.id, link=self.name, egress=area.egress, t_end=self.t_end
            )
            self.enter()
            self.install()
            self.add_link()
            self.probe()
            self.arm()
        except BaseException as error:
            self.close(f"открытие не удалось: {error}")
            raise

    def start_clocks(self) -> None:
        self.boot0, self.real0, self.mono0 = boottime(), time.time(), time.monotonic()

    def enter(self) -> None:
        """Шаг 1: дескриптор пространства именно этого экземпляра."""
        self.egress = instance(self.area.egress)
        self.companions = {k: instance(v) for k, v in self.area.companions.items()}
        mode = docker("GET", f"/containers/{self.area.egress}/json")["HostConfig"]["NetworkMode"]
        if mode != "none":
            raise EgressError("egress обязан быть без сети")
        self.pidfd = os.pidfd_open(self.egress.pid)
        self.ns = os.open(f"/proc/{self.egress.pid}/ns/net", os.O_RDONLY | os.O_CLOEXEC)
        if (
            os.fstat(self.ns).st_ino != self.egress.netns
            or instance(self.area.egress) != self.egress
        ):
            raise EgressError("egress: экземпляр сменился")
        with inside(self.ns):
            names = sorted(n for _, n in socket.if_nameindex())
        if names != ["lo"]:
            raise EgressError(f"в пространстве egress уже есть интерфейсы: {names}")

    def install(self) -> None:
        """Шаг 2: IPv6 выключен, правила поставлены, прочитаны и сверены. Аренды ещё нет."""
        with inside(self.ns):
            for name in SYSCTL:
                path = Path(f"/proc/sys/net/ipv6/conf/{name}/disable_ipv6")
                path.write_text("1")
                if path.read_text().strip() != "1":
                    raise EgressError("IPv6 не выключен")
        # Округление вниз: правило по системным часам может закрыть раньше билета, но не позже.
        real_end = int(self.real0 + self.ticket.seconds)
        rules = ruleset(self.ticket.address, self.ticket.port, real_end)
        left = int((self.t_end - boottime()) * 1000)
        if left <= 0:
            raise EgressError("билет истёк")
        element = f"add element inet {TABLE} ticket {{ {self.target} timeout {left}ms }}\n"
        self.loaded = rules + element
        in_ns(self.ns, "nft", "-f", "-", text=self.loaded)
        self.changed("правила внутри egress")
        self.verify()
        with inside(self.ns):
            self.flows = egress_flows.FlowLog()

    @property
    def target(self) -> str:
        return f"{self.ticket.address} . {self.ticket.port}"

    def verify(self, lease: str = "") -> None:
        """Полная сверка: правила, адрес, порт, срок билета и аренды, отсутствие чужих таблиц."""
        actual = in_ns(self.ns, *LIST)
        if not same_rules(actual, reference(self.loaded + lease)):
            raise EgressError("правила в ядре не совпали с ожидаемыми")
        self.verified = True

    def renew(self) -> str:
        """Аренда. Первый раз создаётся, дальше только заменяет **действующую**;
        билет здесь не упоминается. Возвращает поставленное - для сверки."""
        if self.closed is not None or not (self.leased or self.ready):
            raise EgressError("аренда без подтверждённых условий")
        if boottime() - self.asked > STEP_S:  # за это время билет могли отозвать
            raise EgressError("ответ о состоянии билета устарел")
        started = boottime()
        length = min(LEASE_S, self.t_end - started)
        if length <= 0:
            raise EgressError("билет истёк")
        # Аренда по системным часам закрывает выход сразу после сна; таймер ядра во сне стоит.
        until = int(time.time() + length) + 1
        element = f"element inet {TABLE} lease {{ {self.target}"
        delete = f"delete {element} }}\n" if self.leased else ""
        lease = (
            f"add {element} timeout {max(int(length * 1000), 1)}ms }}\n"
            f"flush chain inet {TABLE} alive\n"
            f'add rule inet {TABLE} alive meta time < {until} counter name "sent" accept\n'
        )
        in_ns(self.ns, "nft", "-f", "-", limit=STEP_S, text=delete + lease)
        self.leased = True
        self.renewals.append(started)
        return lease

    def add_link(self) -> None:
        """Шаги 3 и 4. Единственное место, где появляется выход; без сверенных
        правил не выполняется."""
        if not self.verified:
            raise EgressError("правила не сверены: линк не создаётся")
        self.bridge = bridge_of(self.area.network)
        peer = f"/proc/self/fd/{self.ns}"
        ip = ("ip", "link")
        self.linked = True  # до команды: оборванная команда могла успеть создать интерфейс
        run(
            *ip,
            "add",
            self.name,
            "type",
            "veth",
            "peer",
            "name",
            "out0",
            "netns",
            peer,
            fds=(self.ns,),
        )
        self.index = index_of(self.name)
        self.note("created", index=self.index)
        self.changed("линк создан")
        self.attached = None
        run(*ip, "set", self.name, "master", self.bridge)
        self.attached = True
        self.note("attached")
        self.changed("линк на мосту")
        mac = Path(f"/sys/class/net/{self.bridge}/address").read_text().strip()
        batch = (
            f"addr add {self.area.link} dev out0\nlink set out0 up\n"
            f"neigh replace {self.area.gateway} lladdr {mac} dev out0 nud permanent\n"
            f"route add default via {self.area.gateway}\n"
        )
        in_ns(self.ns, "ip", "-batch", "-", text=batch)
        self.changed("адрес и маршрут внутри egress")
        self.check_conditions(armed=False)
        self.note("link")
        run(*ip, "set", self.name, "up")  # аренды ещё нет: правила отбрасывают всё, даже сайт
        self.changed("линк включён")
        self.confirmed = True

    def probe(self) -> None:
        """Изнутри: запрет действует на деле, а не только в тексте правил."""
        before = self.counters()["denied"]
        targets = ((self.area.gateway, 9), (self.ticket.address, self.ticket.port))
        with inside(self.ns):
            for target in targets:  # UDP: отказ ядра виден сразу, ответа ждать не нужно
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                    try:
                        sock.sendto(b"x", target)
                    except PermissionError:
                        continue
                    raise EgressError("запрещённый адрес доступен")
            names = sorted(n for _, n in socket.if_nameindex())
            with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as sock:
                try:
                    sock.sendto(b"x", ("2001:db8::1", 9))
                except OSError:
                    pass
                else:
                    raise EgressError("IPv6 доступен")
        self.denied0 = self.counters()["denied"]
        # Процесс внутри мог пробовать и сам, поэтому «не меньше»: отказ ядра уже виден выше.
        if self.denied0 < before + len(targets) or names != ["lo", "out0"]:
            raise EgressError("проверка запрета не подтверждена счётчиком")
        self.probed = True

    def arm(self) -> None:
        """Шаг 5: поколение то же - билет выдаётся именно ему. До первой аренды линк стоит, но ни
        один пакет не проходит."""
        self.check_conditions(armed=False)
        boot = self.control({"cmd": "status"})["boot"]
        ticket = {
            "id": self.ticket.id, "boot": boot, "address": self.ticket.address,
            "port": self.ticket.port, "ops": self.ticket.ops, "t_end": self.t_end,
        }  # fmt: skip
        if self.control({"cmd": "arm", "ticket": ticket}) != {
            "boot": boot,
            "ticket": self.ticket.id,
        }:
            raise EgressError("egress не принял билет")
        self.boot = boot
        self.first_lease()
        self.note("armed", boot=boot)

    def first_lease(self) -> None:
        """Всё, на чём держится выход, подтверждается заново и прямо перед арендой: правила в ядре
        без неё, часы, срок и состояние билета, все поколения, журналы. Перезапуск между проверкой
        и арендой находит вторая проверка: `open()` закрывает выход, не вернув его открытым."""
        if not (self.confirmed and self.probed):
            raise EgressError("линк не сверен или запрет не проверен: аренды нет")
        self.verify()
        self.check_conditions()
        self.ready = True
        self.verify(self.renew())  # с арендой: то же и ничего больше
        self.check_conditions()

    def control(self, request: dict[str, Any], limit: float = STEP_S) -> Any:
        path = f"/proc/{self.egress.pid}/root/run/egress/ctl.sock"
        with named("egress"):
            return ask(path, request, limit, pid=self.egress.pid)

    def counters(self) -> dict[str, int]:
        data = json.loads(in_ns(self.ns, "nft", "-j", "list", "counters", "table", "inet", TABLE))
        found = [x["counter"] for x in data["nftables"] if "counter" in x]
        return {c["name"]: c["packets"] for c in found}

    def check_clocks(self) -> None:
        boot, real, mono = boottime(), time.time(), time.monotonic()
        if boot >= self.t_end:
            raise EgressError("билет истёк")
        if (boot - self.boot0) - (mono - self.mono0) > 0.05:
            raise EgressError("система спала")
        if abs((real - self.real0) - (boot - self.boot0)) > CLOCK_JUMP_S:
            raise EgressError("системное время переведено")

    def check_conditions(self, armed: bool = True) -> None:
        """Условия **каждого** продления (§6.2.1). Любое неизвестное значение -
        исключение, то есть «нет»."""
        self.check_clocks()
        known = {"egress": self.egress, **self.companions}
        for name, container in {"egress": self.area.egress, **self.area.companions}.items():
            with named(name):
                if instance(container) != known[name]:
                    raise EgressError("экземпляр сменился")
        self.asked = boottime()  # до вопроса: ответ не свежее этого
        with named("источник состояния"):
            state = self.state()
        good = {"ticket": self.ticket.id, "state": "ACTIVE", "revoked": False, "stop": False}
        if state != good:
            if not isinstance(state, dict) or state.keys() != good.keys():
                raise EgressError("билет: состояние неизвестно")
            raise EgressError("билет: " + ", ".join(WHY[k] for k in good if state[k] != good[k]))
        if armed:
            status = self.control({"cmd": "status"})
            if status.get("boot") != self.boot or status.get("ticket") != self.ticket.id:
                raise EgressError("egress: отвечает другое поколение")
        if self.flows is None:
            raise EgressError("нет приёмника сетевого свидетельства")
        self.records += self.flows.read()
        if self.flows.lost:
            raise EgressError("потеряны записи ядра")
        if not self.journal_whole():
            raise EgressError("журнал наблюдателя неполон")

    def watch(self) -> str:
        """Продлевает аренду, пока верны все условия. Возвращает причину закрытия."""
        while True:
            try:
                self.check_conditions()
                self.renew()
                self.note("renewed")
            except Exception as error:
                self.close(str(error) or type(error).__name__)
                return self.closed["why"] if self.closed else "?"
            time.sleep(max(min(PERIOD_S, self.t_end - boottime()), 0))

    def close(self, why: str) -> None:
        """§6.2.2: линк - первым; счётчики и записи - после него; дескриптор - последним."""
        if self.closed is not None:
            return
        self.closed = {"why": why, "at": boottime(), "residue": []}
        residue: list[str] = self.closed["residue"]

        def step(name: str, action: Callable[[], Any]) -> Any:
            try:
                return action()
            except Exception as error:
                residue.append(f"{name}: {error}")
                return None

        if self.linked:
            step("линк", self.remove_link)
        if self.flows is not None:
            self.closed["counters"] = step("счётчики", self.counters)
            self.closed["egress_journal"] = step(
                "журнал egress", lambda: self.control({"cmd": "journal"})["journal"]
            )
            logged = (self.closed["counters"] or {}).get("logged", 0)
            self.records += (
                step("записи", lambda: self.flows.drain(len(self.records), logged)) or []
            )
            self.closed["lost"] = self.flows.lost
            self.flows.close()
        if "link_removed" in self.closed:
            step("сверка", lambda: self.changed("линк снят"))
        if self.pidfd >= 0 and self.ns < 0:
            os.close(self.pidfd)
        if self.ns >= 0:
            step("остановка egress", self.stop_egress)
            os.close(self.ns)
            step("сверка", lambda: self.changed("egress остановлен"))
            step("пространство", self.check_released)
        if os.path.lexists(f"/sys/class/net/{self.name}"):
            residue.append(f"остался линк {self.name}")
        if not residue:
            step("журнал", lambda: self.note("closed", why=why))
        os.close(self.lock)

    def remove_link(self) -> None:
        """`link_removed` записывается, только когда линка действительно нет. Удаляется лишь
        доказанно свой: имя и индекс совпали, а мост - тот, который полагается в этом состоянии
        создания."""
        path = f"/sys/class/net/{self.name}"
        if os.path.lexists(path):  # иначе исчез вместе с пространством остановленного контейнера
            master = self.bridge if self.attached else None
            known = self.index is not None and self.attached is not None
            if not known or index_of(self.name) != self.index or master_of(self.name) != master:
                raise EgressError(f"{self.name}: не доказано, что линк создан этим билетом")
            try:
                run("ip", "link", "delete", self.name)
            except EgressError:
                if os.path.lexists(path):
                    raise
            if os.path.lexists(path):
                raise EgressError(f"{self.name}: линк остался после удаления")
        self.index = None
        if self.closed is not None:
            self.closed["link_removed"] = boottime()

    def stop_egress(self) -> None:
        """Сигнал получает только процесс, проверенный при открытии: дескриптор не переходит ни к
        новому
        экземпляру контейнера, ни к чужому процессу с тем же номером. Любая другая ошибка -
        остаток."""
        try:
            signal.pidfd_send_signal(self.pidfd, signal.SIGKILL)
        except ProcessLookupError:
            pass  # этот экземпляр уже завершился
        finally:
            os.close(self.pidfd)

    def check_released(self) -> None:
        deadline = time.monotonic() + 3
        while found := holders(self.egress.netns):
            if time.monotonic() > deadline:
                raise EgressError("пространство удерживают: " + ", ".join(found[:5]))
            time.sleep(0.05)

    def evidence(self) -> egress_flows.Evidence:
        """Сетевое свидетельство закрытого выхода. Сверка с планом и печать - T-038."""
        if self.closed is None or not self.closed.get("counters"):
            raise EgressError("свидетельства нет: выход не закрыт или счётчики не прочитаны")
        logged = self.closed["counters"]["logged"]
        return egress_flows.analyse(
            self.records, logged, self.area.link.partition("/")[0], self.ticket.address,
            self.ticket.port, self.closed["lost"],
        )  # fmt: skip


def cleanup(area: Area) -> list[str]:
    """Явная команда оператора: убрать остатки **своих** незакрытых билетов. Чужого не касается."""
    lock = os.open(area.run_dir / "lock", os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
    try:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise EgressError("выход держит работающий наблюдатель") from None
        done = []
        bridge = bridge_of(area.network)
        for path in sorted(area.run_dir.glob("*.jsonl")):
            text = path.read_text(encoding="utf-8")
            if '"ev": "closed"' in text:
                continue
            events = [json.loads(x) for x in text.splitlines() if x.endswith("}")]
            link, index = events[0]["link"], [x["index"] for x in events if x["ev"] == "created"]
            if not re.fullmatch(re.escape(area.prefix) + r"[0-9a-f]{8}", link):
                raise EgressError("имя линка в журнале не похоже на своё")
            if os.path.lexists(f"/sys/class/net/{link}"):
                if not index or index[0] != index_of(link) or master_of(link) != bridge:
                    raise EgressError(f"{link}: не доказано, что линк создан этим билетом")
                run("ip", "link", "delete", link)
                if os.path.lexists(f"/sys/class/net/{link}"):  # команда - ещё не доказательство
                    raise EgressError(f"{link}: линк остался после удаления")
                done.append(link)
            with open(path, "a", encoding="utf-8") as file:
                file.write(json.dumps({"at": boottime(), "ev": "closed", "why": "cleanup"}) + "\n")
        return done
    finally:
        os.close(lock)
