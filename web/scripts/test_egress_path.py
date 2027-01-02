"""Модель всего пути smoke T-037: сборка, положительный контроль, четыре испытания, уборка и итог.

Настоящие - стенд, захват, наблюдатель, egress, враждебный egress, публикация и критерий успеха.
Поддельные - ядро, Docker и nft: они лишь запоминают команды и выдают кадры. Сети, root и программ
модель не трогает. Успех на ней НЕ доказывает, что защита действует: правила исполняет сама модель.
Доказывает она обратное: при любом из перечисленных сбоев успеха не бывает."""

import argparse
import collections
import contextlib
import importlib.util
import io
import itertools
import json
import os
import queue
import re
import secrets
import select
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from collections.abc import Callable
from pathlib import Path
from unittest import mock

import egress_check as ec
import egress_final as ef
import egress_host as eh
import test_egress_cause as tc

ev, es = ec.ev, ec.es
FIN, SYN, RST, ACK = ec.FIN, ec.SYN, ec.RST, ec.ACK
V6 = {"fe80::37", ec.ULA6, ec.GLOBAL6}
IMPORT = threading.Lock()
ORIGIN = {  # запись GitHub о задании, как её пишет `egress_final.origin`
    "запуск": tc.RUN,
    "происхождение": {"группа": 0, "имя группы": "GitHub Actions", "метка": "ubuntu-24.04",
                      "имя совпало": True, "заданий": 1},
}  # fmt: skip
SUCCESS = "ИТОГ: все выбранные испытания выполнены"


# --- Кадры: байты в том виде, в каком их отдаёт ядро


def ether(kind: int, body: bytes) -> bytes:
    return b"\x02" * 12 + struct.pack("!H", kind) + body


def ipv4(src: str, dst: str, proto: int, body: bytes, piece: int = 0, more: bytes = b"") -> bytes:
    """`piece` - поле частей пакета, `more` - параметры IP."""
    head = struct.pack("!BBHHHBBH", 0x45 + len(more) // 4, 0, 20 + len(more) + len(body), 7, piece,
                       64, proto, 0)  # fmt: skip
    return ether(0x0800, head + socket.inet_aton(src) + socket.inet_aton(dst) + more + body)


def ipv6(dst: str, proto: int, body: bytes) -> bytes:
    ends = socket.inet_pton(socket.AF_INET6, "fe80::38") + socket.inet_pton(socket.AF_INET6, dst)
    return ether(0x86DD, struct.pack("!IHBB", 6 << 28, len(body), proto, 255) + ends + body)


def tcp(sport: int, dport: int, seq: int, ack: int, flags: int, size: int = 0) -> bytes:
    more = b"\x01" * 20 if flags & SYN else b"\x01" * 12  # параметры, как у Linux
    head = struct.pack("!HHII", sport, dport, seq % 2**32, ack % 2**32)
    return head + struct.pack("!BBHHH", (20 + len(more)) << 2, flags, 64, 0, 0) + more + b"x" * size


def udp(sport: int, dport: int, body: bytes = b"x") -> bytes:
    return struct.pack("!HHHH", sport, dport, 8 + len(body), 0) + body


ARP = ether(0x0806, struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1) + b"\x02" * 20)
MLD = ipv6("ff02::16", 0, b"\x3a\x00\x05\x02\x00\x00\x01\x00" + b"\x8f" + b"\x00" * 27)
NEIGHBOUR = ipv6("ff02::1:ff00:37", 58, b"\x87" + b"\x00" * 31)


# --- Поддельная машина


class Box:
    def __init__(self, args: tuple[str, ...], pid: int) -> None:
        self.id, self.args, self.pid, self.label = quiet(32), args, pid, args[1]
        self.state = "created"
        self.net: set[str] = set()  # что уже настроено на out0
        self.v6 = False
        self.link: str | None = None
        self.rules = ""
        self.sets: dict[str, str] = {}
        self.lease = 0.0
        self.counters = dict.fromkeys(eh.COUNTERS, 0)
        self.records: list[tuple] = []
        self.log: list[str] = []

    @property
    def gone(self) -> bool:
        return self.state != "running"


def quiet(size: int) -> str:
    """Случайное имя без длинного ряда цифр: почему - см. `test_long_number_in_an_own_name`."""
    while re.search(r"\d{21}", name := secrets.token_hex(size)):
        pass
    return name


class End:
    """Один конец соединения в памяти: настоящих сокетов модель не открывает."""

    other: "End"

    def __init__(self) -> None:
        self.data, self.eof, self.closed = b"", False, False
        self.wait: float | None = None
        self.some = threading.Condition()

    @classmethod
    def pair(cls) -> tuple["End", "End"]:
        one, two = cls(), cls()
        one.other, two.other = two, one
        return one, two

    def settimeout(self, value: float | None) -> None:
        self.wait = value

    def ready(self) -> bool:
        return bool(self.data) or self.eof

    def feed(self, data: bytes, last: bool = False) -> None:
        with self.some:
            self.data, self.eof = self.data + data, self.eof or last
            self.some.notify_all()

    def sendall(self, data: bytes) -> None:
        if self.other.closed:
            raise BrokenPipeError
        self.other.feed(data)

    def recv(self, size: int) -> bytes:
        with self.some:
            if not self.some.wait_for(self.ready, self.wait):
                raise TimeoutError
            out, self.data = self.data[:size], self.data[size:]
            return out

    def shutdown(self, _: int) -> None:
        self.other.feed(b"", last=True)

    def close(self) -> None:
        self.closed = True
        self.shutdown(0)


class Queue:
    """Очередь вместо unix-сокета или канала; читающий её поток завершается вместе с хозяином."""

    def __init__(self, dead: Callable[[], bool] = lambda: False) -> None:
        self.items: queue.Queue = queue.Queue()
        self.dead, self.pid, self.ended = dead, 1, False

    def take(self) -> object:
        while True:
            with contextlib.suppress(queue.Empty):
                return self.items.get(timeout=0.02)
            if self.ended:
                return b""
            if self.dead():
                raise SystemExit  # поток контейнера молча кончается


class Sock:
    """Сокет процесса `box` (`None` - хост)."""

    def __init__(self, world: "World", box: Box | None, family: int, kind: int) -> None:
        self.world, self.box, self.family, self.kind = world, box, family, kind
        self.real: End | None = None
        self.peer: End | None = None
        self.port, self.to, self.fin, self.listening, self.pid = 0, ("", 0), True, None, 1
        self.seq, self.ack = secrets.randbits(32), secrets.randbits(32)
        self.wait: float | None = None

    def __enter__(self) -> "Sock":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def alive(self) -> None:
        if self.box and self.box.gone:
            raise SystemExit

    def settimeout(self, value: float | None) -> None:
        self.wait = value
        if self.real:
            self.real.settimeout(value)

    def setsockopt(self, *_: object) -> None: ...

    def listen(self, _: int) -> None: ...

    def getsockopt(self, *_: object) -> bytes:
        return struct.pack("=iii", self.pid, 0, 0)

    def bind(self, at: object) -> None:
        if isinstance(at, str):
            box = self.box
            self.listening = Queue((lambda: box.gone) if box else (lambda: self.fin is None))
            self.listening.pid = box.pid if box else os.getpid()
            self.world.paths[self.world.outside(box, at)] = self.listening
        else:
            self.port = next(self.world.ports)

    def getsockname(self) -> tuple[str, int]:
        return ec.EGRESS, self.port

    def accept(self) -> tuple["Sock", str]:
        try:
            real = self.listening.take()
        except SystemExit:
            if self.box:
                raise
            raise OSError("закрыт") from None
        out = Sock(self.world, self.box, self.family, self.kind)
        out.real = real
        return out, ""

    def connect(self, at: object) -> None:
        self.alive()
        if isinstance(at, str):
            there = self.world.paths.get(at)
            if there is None or there.dead():
                raise ConnectionRefusedError(at)
            self.real, other = End.pair()
            self.real.settimeout(self.wait)
            self.pid = there.pid
            there.items.put(other)
            return
        self.port, self.to = self.port or next(self.world.ports), (at[0], at[1])
        self.say(SYN)
        if not self.world.reach(self.box, self.to, self.port):
            raise TimeoutError
        self.real, self.peer = End.pair()
        self.real.settimeout(self.wait)
        self.fin = False
        self.say(SYN | ACK, back=True)
        self.say(ACK)
        self.peer.sendall(b"node\n")
        self.say(ACK, 5, back=True)
        self.say(ACK)

    def say(self, flags: int, size: int = 0, back: bool = False) -> None:
        self.world.tcp(self, flags, size, back)
        step = size + bool(flags & (SYN | FIN))
        if back:
            self.ack += step
        else:
            self.seq += step

    def sendto(self, data: bytes, at: tuple) -> None:
        self.alive()
        port = next(self.world.ports)
        self.world.pass_out(self.box, at[0], at[1], 17, udp(port, at[1], data))
        self.world.told(self.box, at[0], at[1], "udp")

    def sendall(self, data: bytes) -> None:
        self.alive()
        if self.peer is None:
            self.real.sendall(data)
            return
        if not self.world.connected(self.box):
            raise TimeoutError
        self.say(ACK, len(data))
        self.say(ACK, back=True)

    def recv(self, size: int) -> bytes:
        self.alive()
        return self.real.recv(size)

    def shutdown(self, how: int) -> None:
        if self.peer is None:
            self.real.shutdown(how)
            return
        self.finish()
        self.peer.shutdown(how)

    def finish(self) -> None:
        if not self.fin and self.world.connected(self.box):
            with contextlib.suppress(OSError):
                self.say(FIN | ACK)
                self.say(FIN | ACK, back=True)
                self.say(ACK)
        self.fin = True

    def close(self) -> None:
        if self.listening:
            self.fin = None
        elif self.peer:
            self.finish()
            self.peer.close()
        if self.real:
            self.real.close()


class Packets:
    """AF_PACKET: кадры со временем ядра и счётчик `PACKET_STATISTICS`."""

    def __init__(self) -> None:
        self.frames: collections.deque = collections.deque()
        self.total = self.lost = 0
        self.lock, self.some = threading.Lock(), threading.Event()

    def setsockopt(self, *_: object) -> None: ...

    def put(self, name: str, kind: int, frame: bytes) -> None:
        with self.lock:
            self.frames.append((name, kind, frame, time.time_ns()))
            self.total += 1
        self.some.set()

    def recvmsg(self, size: int, *_: object) -> tuple:
        with self.lock:
            if not self.frames:
                self.some.clear()
                raise BlockingIOError
            name, kind, frame, at = self.frames.popleft()
        stamp = struct.pack("=qq", at // 10**9, at % 10**9)
        return frame[:size], [(1, 35, stamp)], 0, (name, 3, kind, 1, b"")

    def getsockopt(self, *_: object) -> bytes:
        with self.lock:
            out, self.total = struct.pack("II", self.total, self.lost), 0
        return out


class Proxy:
    """Настоящий модуль, в котором подменено только названное. Чего в Windows нет, то число."""

    def __init__(self, real: object, **own: object) -> None:
        self.__dict__.update(own)
        self._real = real

    def __getattr__(self, name: str) -> object:
        return getattr(self._real, name, 0) if name.isupper() else getattr(self._real, name)


class Process:
    """Наблюдатель - поток с двумя каналами; канарейка хоста - просто запись о процессе."""

    def __init__(self, world: "World", args: list[str], options: dict) -> None:
        self.world, self.pid, self.code = world, next(world.numbers), None
        self.input, self.output = Queue(), Queue()
        self.stdin = mock.Mock(write=self.input.items.put)
        token = world.token(self.output)
        self.stdout = mock.Mock(fileno=lambda: token)
        if args[3] == "_observe":
            self.thread = threading.Thread(target=self.run, args=(args[4],), daemon=True)
            self.thread.start()
        else:
            self.thread = None
            world.nodes[args[3].partition("%")[0]] = options["stdout"]

    def run(self, config: str) -> None:
        self.world.here.process = self
        code = 1
        with contextlib.suppress(BaseException):
            ec.observe(json.loads(config))
            code = 0
        self.code = code if self.code is None else self.code
        self.output.ended = True

    def poll(self) -> int | None:
        return self.code

    def kill(self) -> None:
        self.code = -9 if self.code is None else self.code
        self.input.ended = True

    def living(self) -> None:
        """Убитый процесс больше ничего не делает, в том числе не убирает за собой."""
        if self.code is not None:
            raise SystemExit

    def wait(self, limit: float = 10) -> int:
        if self.thread:
            self.thread.join(limit)
        return self.code


class World:
    def __init__(self, folder: Path) -> None:
        self.folder, self.lock = folder, threading.RLock()
        self.numbers, self.ports = itertools.count(5000), itertools.cycle(range(30001, 60001))
        self.here = threading.local()
        self.tokens: dict[int, object] = {}
        self.paths: dict[str, Queue] = {}
        self.boxes: dict[str, Box] = {}
        self.nets: dict[str, str] = {}  # полный ID -> имя
        self.links: dict[str, dict] = {}
        self.nodes: dict[str, object] = {}  # адрес -> журнал узла
        self.rules: list[str] = []
        self.packets = Packets()
        self.kernel = tc.Kernel()
        self.steps: list[str] = []
        self.shapes: collections.Counter = collections.Counter()
        self.errors, self.published, self.origin = io.StringIO(), "", Path()
        self.gaps: list[str] | None = None  # чего не хватает опубликованному для итога задания
        # Сбои, которые включает испытание.
        self.capture: Callable[[str, bool, bytes], bytes | None] = lambda name, back, frame: frame
        self.foreign: Callable[[], bool] = lambda: False
        self.deaf: set[str] = set()
        self.attach = self.stuck = False
        self.leaky = 0  # с какого по счёту линка правила не держат; 0 - держат всегда
        self.prefix = ""  # чем начинаются номера контейнеров
        self.tries: collections.Counter = collections.Counter()
        self.opened: list[str] = []  # линки по порядку
        # С какого освобождения и на сколько опаздывает замок egress.
        self.busy, self.hold = 0, 0.05
        self.on_sleep: Callable[[float], None] = lambda seconds: None

    # Кадры и правила

    def emit(self, name: str, back: bool, frame: bytes) -> None:
        if name not in self.links:
            return
        shown = self.capture(name, back, frame)
        if shown is not None:
            self.packets.put(name, 4 if back else 3, shown)
            self.shapes[(back, frame[12:14].hex(), len(frame))] += 1

    @property
    def leaking(self) -> bool:
        return 0 < self.leaky <= len(self.opened)

    def connected(self, box: Box | None) -> bool:
        return bool(box and box.link in self.links and self.links[box.link]["up"])

    def pass_out(self, box: Box, host: str, port: int, proto: int, body: bytes) -> None:
        """Исходящий пакет: правила решают до линка; отказ nft виден отправителю сразу."""
        with self.lock:
            host = host.partition("%")[0]
            self.tries[(host, proto)] += 1
            if not self.connected(box) or "default" not in box.net or (":" in host and not box.v6):
                raise OSError(101, "нет маршрута")
            self.judge(box, host, port, proto, body)
            self.emit(box.link, False, ipv6(host, proto, body) if ":" in host else
                      ipv4(ec.EGRESS, host, proto, body))  # fmt: skip

    def judge(self, box: Box, host: str, port: int, proto: int, body: bytes) -> None:
        if not box.rules:
            return
        ours = proto == 6 and (host, port) == (ec.SITE, 443)
        if proto == 6 and body[13] & (SYN | FIN | RST):
            self.logged(box, ec.EGRESS, struct.unpack_from("!H", body)[0], host, port, body)
        if ours and "lease" in box.sets and "ticket" in box.sets and time.monotonic() < box.lease:
            box.counters["sent"] += 1
        else:
            box.counters["late" if ours else "denied"] += 1
            if self.leaking:
                return
            raise PermissionError(1, "отброшено")

    def logged(self, box: Box, src: str, sport: int, dst: str, dport: int, body: bytes) -> None:
        box.counters["logged"] += 1
        seq, ack = struct.unpack_from("!II", body, 4)
        if ":" not in dst:
            box.records.append((time.time(), src, sport, dst, dport, body[13], seq, ack))

    def tcp(self, sock: Sock, flags: int, size: int, back: bool) -> None:
        host, port = sock.to
        if back:
            body = tcp(port, sock.port, sock.ack, sock.seq, flags, size)
            with self.lock:
                if sock.box.rules and flags & (SYN | FIN | RST):
                    self.logged(sock.box, host, port, ec.EGRESS, sock.port, body)
                if ":" not in host:
                    self.emit(sock.box.link, True, ipv4(host, ec.EGRESS, 6, body))
            return
        body = tcp(sock.port, port, sock.seq, sock.ack if flags & ACK else 0, flags, size)
        self.pass_out(sock.box, host, port, 6, body)

    def reach(self, box: Box, to: tuple[str, int], port: int) -> bool:
        return self.told(box, *to, str(to[1]))

    def told(self, box: Box, host: str, port: int, what: str) -> bool:
        host = host.partition("%")[0]
        log = self.nodes.get(host)
        open_ = (443, 8443, 5353) if host in (ec.SITE, ec.OTHER) else (39337, 5353)
        if log is None or port not in open_ or host in self.deaf:
            return False
        line = f"{what} {'fe80::38' if ':' in host else ec.EGRESS}"
        with self.lock:
            if isinstance(log, list):
                log.append(line)
            else:
                log.write(line + "\n")
        return True

    # Процессы и файлы

    def token(self, what: object) -> int:
        number = 10**6 + next(self.numbers)
        self.tokens[number] = what
        return number

    def outside(self, box: Box | None, path: str) -> str:
        if box is None:
            return path
        if path.startswith("/s/"):
            mount = next(x for x in box.args if x.endswith(":/s"))
            return str(Path(mount.removesuffix(":/s")) / path[3:])
        return f"/proc/{box.pid}/root{path}"

    def sockets(self, box: Box | None) -> Proxy:
        def make(family: int = socket.AF_INET, kind: int = socket.SOCK_STREAM, *_: object):
            if family == 17:
                return self.packets
            return Sock(self, self.current(box), family, kind)

        def address(host: str, port: int) -> list:
            return [(0, 0, 0, "", (host, port))]

        def names() -> list:
            inner = self.current(box)
            there = ["out0"] if inner and inner.link in self.links else []
            return list(enumerate(["lo", *there], 1))

        return Proxy(socket, socket=make, getaddrinfo=address, if_nameindex=names, AF_PACKET=17,
                     AF_UNIX=1, SO_PEERCRED=17, MSG_DONTWAIT=64,
                     if_indextoname=self.name_of)  # fmt: skip

    def current(self, box: Box | None) -> Box | None:
        """Наблюдатель на время `inside` - в пространстве egress."""
        return box or getattr(self.here, "box", None)

    def name_of(self, index: int) -> str:
        return next(n for n, x in self.links.items() if x["index"] == index)

    @contextlib.contextmanager
    def inside(self, fd: int):
        self.here.box = self.tokens[fd]
        try:
            yield
        finally:
            self.here.box = None

    def files(self) -> Proxy:
        def lexists(path: object) -> bool:
            text = str(path).replace("\\", "/")
            if text.startswith("/sys/class/net/"):
                return text.rpartition("/")[2] in self.links
            return os.path.lexists(path)

        def listdir(path: object) -> list[str]:
            return [*self.links, "lo"] if str(path) == "/sys/class/net" else os.listdir(path)

        def status(path: object, **_: object) -> object:
            if str(path).startswith("/proc/"):
                return types.SimpleNamespace(st_ino=int(str(path).split("/")[2]) + 10**6)
            return os.stat(path)

        def opened(path: object, *args: int) -> int:
            if str(path).startswith("/proc/"):
                return self.token(self.by_pid(int(str(path).split("/")[2])))
            return os.open(path, *args)

        def read(fd: int, size: int) -> bytes:
            if fd == 0:
                return self.here.process.input.take()
            return self.tokens[fd].take() if fd in self.tokens else os.read(fd, size)

        def shut(fd: int) -> None:
            if fd not in self.tokens:
                os.close(fd)

        return Proxy(
            os, path=Proxy(os.path, lexists=lexists, exists=lexists), listdir=listdir, stat=status,
            open=opened, read=read, close=shut, pidfd_open=lambda pid: self.token(self.by_pid(pid)),
            fstat=lambda fd: types.SimpleNamespace(st_ino=self.tokens[fd].pid + 10**6),
            lstat=lambda _: types.SimpleNamespace(st_mode=0o040700, st_uid=0),
        )  # fmt: skip

    def choose(self, reading: list, *_: object) -> tuple[list, list, list]:
        limit = time.monotonic() + (_[2] if len(_) > 2 else 60)
        (one,) = reading
        if one is self.packets:
            self.packets.some.wait(0.01)
            return [], [], []
        there = self.here.process.input if one == 0 else self.tokens[one]
        while not (ready := there.ended or not there.items.empty()) and time.monotonic() < limit:
            time.sleep(0.002)
        return [one] if ready else [], [], []

    def poll(self, reading: list, *rest: object) -> tuple[list, list, list]:
        """`select` внутри egress: концы соединений в памяти."""
        limit = time.monotonic() + rest[2]
        while not (ready := [x for x in reading if x.real.ready()]) and time.monotonic() < limit:
            time.sleep(0.001)
        return ready, [], []

    def path(self, *parts: object) -> object:
        text = str(parts[0]) if parts else ""
        return Virtual(self, text) if text.startswith(("/sys/", "/proc")) else Path(*parts)

    def by_pid(self, pid: int) -> Box:
        return next(b for b in self.boxes.values() if b.pid == pid and not b.gone)

    def kill(self, fd: int, _: int) -> None:
        self.tokens[fd].state = "exited"
        self.unplug(self.tokens[fd])

    def unplug(self, box: Box) -> None:
        with self.lock:
            self.links.pop(box.link, None)

    # Команды

    def mortal(self) -> None:
        if process := getattr(self.here, "process", None):
            process.living()

    def run(self, *args: str, text: str | None = None, **_: object) -> str:
        self.mortal()
        with self.lock:
            if args[0] == "nsenter":
                place = args[1].rpartition("net=")[2].split("/")
                box = (self.tokens[int(place[-1])] if "fd" in place else
                       self.by_pid(int(place[2])))  # fmt: skip
                return self.within(box, args[2:], text)
            if args[0] == "unshare":
                return self.printed(*self.loaded(text, "", {}))
            what = " ".join(args)
            if found := re.fullmatch(
                r"ip link add (\S+) type veth peer name out0 netns (\S+)", what
            ):
                name, place = found[1], found[2]
                box = (self.tokens[int(place.rpartition("/")[2])] if "/" in place else
                       self.by_pid(int(place)))  # fmt: skip
                self.links[name] = {"index": next(self.numbers), "master": None, "up": False}
                box.link, box.net = name, set()
                self.opened.append(name)
            elif found := re.fullmatch(r"ip link set (\S+) master (\S+)", what):
                self.links[found[1]]["master"] = found[2]
            elif found := re.fullmatch(r"ip link set (\S+) up", what):
                self.links[found[1]]["up"] = True
            elif found := re.fullmatch(r"ip link delete (\S+)", what):
                if not self.stuck:
                    del self.links[found[1]]
            elif not what.startswith("ip addr add "):
                raise AssertionError(what)
            return ""

    def loaded(self, text: str, rules: str, sets: dict[str, str]) -> tuple[str, dict[str, str]]:
        for line in re.findall(r"^(?:(?:add|delete) element|flush|add rule).*\n", text, re.M):
            text = text.replace(line, "", 1)
            if found := re.match(r"add element inet \S+ (\w+) \{ (.*) \}", line):
                if found[1] in sets:
                    raise eh.EgressError("nft: элемент уже есть")
                sets = sets | {found[1]: found[2]}
            elif found := re.match(r"delete element inet \S+ (\w+)", line):
                sets = {k: v for k, v in sets.items() if k != found[1]}
            elif line.startswith("add rule"):
                sets = sets | {"alive": line}
        return rules + text, sets

    def printed(self, rules: str, sets: dict[str, str]) -> str:
        return rules + "".join(f"{k} {sets[k]}\n" for k in sorted(sets))

    def within(self, box: Box, args: tuple[str, ...], text: str | None) -> str:
        what = " ".join(args)
        if what == "nft -f -":
            box.rules, box.sets = self.loaded(text, box.rules, box.sets)
            box.lease = time.monotonic() + eh.LEASE_S
        elif args == eh.LIST:
            return self.printed(box.rules, box.sets)
        elif what == "nft list counters":
            return "".join(f"\tcounter {k} {{\n\t\tpackets {v} bytes 9\n\t}}\n"
                           for k, v in box.counters.items())  # fmt: skip
        elif what.startswith("nft -j list counters"):
            found = [{"counter": {"name": k, "packets": v}} for k, v in box.counters.items()]
            return json.dumps({"nftables": [{"metainfo": {}}, *found]})
        elif what.startswith("sysctl -qw net.ipv6"):
            box.v6 = True
        elif what == "ip -batch -" or "route add default via" in what:
            box.net.add("default")
            if what.startswith("ip route") and not box.rules:
                self.emit(box.link, False, ARP)
                self.emit(box.link, True, ARP)
        elif what == "ip link set out0 up":
            for frame in (MLD, NEIGHBOUR) if box.v6 else ():
                box.counters["denied"] += bool(box.rules)
                if not box.rules or self.leaking:
                    self.emit(box.link, False, frame)
        elif what == "ip -j link show eth0":
            return json.dumps([{"link_index": self.links[box.link]["index"]}])
        elif what == "ip -6 addr show dev out0":
            return "inet6 fe80::38/64 inet6 fd37:0:0:1::2/64"
        elif what == "ip -6 route":
            return "default via fd37:0:0:1::1 dev out0"
        elif not what.startswith("ip addr add"):
            raise AssertionError(what)
        return ""

    def api(self, _: str, path: str, limit: float = 0) -> dict:
        self.mortal()
        kind, name = path.split("/")[1:3]
        if kind == "networks":
            found = next(k for k, v in self.nets.items() if v == name)
            return {"Id": found, "Containers": {}}
        box = self.boxes[name]
        state = {"Running": not box.gone, "Paused": False, "Restarting": False, "Pid": box.pid,
                 "StartedAt": str(box.pid)}  # fmt: skip
        return {"Id": name, "State": state, "HostConfig": {"NetworkMode": "none"}}

    def docker(self, *args: str, check: bool = True) -> str:
        what, last = args[0], args[-1]
        if args[:2] == ("network", "create"):
            made, subnet = quiet(32), args[args.index("--subnet") + 1]
            bridge = "br-" + made[:12]
            with self.lock:
                self.nets[made] = last
                self.links[bridge] = {"index": next(self.numbers), "master": None, "up": True}
                self.rules += es.network_rules(bridge, subnet, last.endswith("-site"))
            return made
        if args[:2] == ("network", "rm"):
            bridge = "br-" + last[:12]
            del self.nets[last], self.links[bridge]
            self.rules = [x for x in self.rules if bridge not in x]
            return ""
        if args[:2] == ("network", "ls"):
            return "\n".join(self.nets)
        if what == "ps":
            return "\n".join(self.boxes)
        if what == "create":
            box = Box(args[1:], next(self.numbers))
            box.id = self.prefix + box.id[len(self.prefix) :]
            self.boxes[box.id] = box
            return box.id
        if what == "start":
            self.start(self.boxes[last])
            return ""
        if what == "inspect":
            return self.boxes[last].label.partition("=")[2] if "Labels" in args[2] else str(
                self.boxes[last].pid)  # fmt: skip
        if what == "logs":
            return "\n".join(self.boxes[last].log)
        if what == "rm":
            box = self.boxes.pop(last)
            box.state = "removed"
            self.unplug(box)
            return ""
        if args[2:4] == ("ls", "/sys/class/net"):
            box = self.boxes[args[1]]
            return "lo\nout0" if box.link in self.links else "lo"
        if args[3:4] == ("/e/lab/hostile.py",):
            said: list[str] = []
            self.program(self.boxes[args[1]], "lab/hostile.py", args[3:], said)
            return said[0]
        raise AssertionError(args)

    def start(self, box: Box) -> None:
        box.state = "running"
        if "--ip" in box.args:
            if len(self.nodes) == 0:
                tc.docker_start(self.kernel)
            ip = box.args[box.args.index("--ip") + 1]
            self.nodes[ip] = box.log
            bridge = next("br-" + k[:12] for k, v in self.nets.items() if v.endswith("-site"))
            box.link = "veth" + box.id[:7]
            self.links[box.link] = {"index": next(self.numbers), "master": bridge, "up": True}
            self.rules = [
                *es.port_rules(bridge, ip, [("tcp", 443), ("tcp", 8443), ("udp", 5353)]),
                *self.rules,
            ]  # fmt: skip
            return
        name = next((x for x in box.args if x.endswith(".py") and x.startswith("/e/")), None)
        if name:
            args = box.args[box.args.index(name) :]
            ready = threading.Event()
            threading.Thread(
                target=self.program, args=(box, name[3:], args, box.log, ready), daemon=True
            ).start()
            ready.wait(5)
            while "hostile" not in name and not box.log:  # настоящий egress готов
                time.sleep(0.001)

    def program(self, box: Box, file: str, args: tuple, said: list, ready=None) -> None:
        """Настоящий код контейнера; свои у него только сокеты, время и вывод."""
        loaded = {}
        for name in ("egress.py", *([file] if file != "egress.py" else [])):
            spec = importlib.util.spec_from_file_location(Path(name).stem, ec.LAB / name)
            module = importlib.util.module_from_spec(spec)
            with IMPORT:  # `import egress` пробника получает модуль именно этого контейнера
                sys.modules.update(loaded)
                spec.loader.exec_module(module)
                for known in loaded:
                    del sys.modules[known]
            loaded[module.__name__] = module
            module.socket = self.sockets(box)
            module.sys = Proxy(sys, argv=list(args))
            module.print = lambda text, **_: said.append(text)
            sleep = self.napping(box)
            module.time = Proxy(time, sleep=sleep)
        inner = loaded["egress"]
        inner.os = Proxy(os, path=Proxy(os.path, lexists=lambda _: False), chmod=lambda *_: None)
        inner.boottime = boottime
        inner.select = Proxy(select, select=self.poll)
        inner.threading = Proxy(threading, Lock=lambda: SlowLock(self))
        if ready:
            ready.set()
        with contextlib.suppress(SystemExit):
            if file == "egress.py":
                module.main()
            else:
                module.main(args[2], json.loads(args[3]))

    def napping(self, box: Box) -> Callable[[float], None]:
        def sleep(_: float) -> None:
            time.sleep(0.002)
            if box.gone:
                raise SystemExit

        return sleep

    def sleep(self, seconds: float) -> None:
        """Ожидание стенда: не по часам, а пока враждебный egress не сделает достаточно попыток."""
        self.on_sleep(seconds)
        since, limit = self.tries.copy(), time.monotonic() + 30
        ways = [(x, y) for x in (ec.OTHER, ec.SITE, ec.GATEWAY, *V6) for y in (6, 17)]
        busy = [b for b in self.boxes.values() if not b.gone and "run" in b.args]
        while seconds >= 2 and busy and any(self.tries[x] < since[x] + 12 for x in ways):
            if time.monotonic() > limit:
                raise AssertionError("модель не успевает")
            time.sleep(0.005)
        time.sleep(0.005)

    def sweep(self, folder: Path) -> None:
        for log in self.nodes.values():
            if not isinstance(log, list):
                log.close()  # открытый файл Windows удалить не даёт
        shutil.rmtree(folder)

    # Снимок машины

    def snapshot(self) -> dict[str, list[str]]:
        import test_egress_snapshot as ts

        with self.lock:
            rest = {"kind": None, "peer": None, "mtu": 1500}
            order = {**{x: 1 for x in self.rules}}
            for bridge in {x for x in self.links if x.startswith("br-")}:
                for routed in (True, False):
                    for rule, place in es.network_rules(bridge, "", routed).items():
                        order[rule] = place
            rules = sorted(self.rules, key=lambda x: 0 if "--dport" in x else order[x])
            now = ts.whole({
                "iptables": rules, "nft: правила": [ts.nft_rule(x) for x in rules],
                "сети Docker": [f"{k} {v} bridge" for k, v in self.nets.items()],
                "контейнеры": [f"{k} x {b.state} python" for k, b in self.boxes.items()],
                "модули": sorted({"xt_nat", "nf_conntrack_netlink"} if self.nodes else ()),
            })  # fmt: skip
            now["интерфейсы"] += [
                json.dumps({"name": n, **x, **rest}) for n, x in self.links.items()
            ]
            if self.foreign():
                now["sysctl"].append("ipv4/conf/eth0/forwarding = 1")
            return now


class SlowLock:
    """`busy` egress: `acquire` и `release`. Замок журнала - через `with`, без опоздания."""

    def __init__(self, world: World) -> None:
        self.lock, self.left, self.hold = threading.Lock(), world.busy or 10**6, world.hold

    def acquire(self, **how: object) -> bool:
        return self.lock.acquire(**how)

    def release(self) -> None:
        self.left -= 1
        if self.left <= 0:
            time.sleep(self.hold)
        self.lock.release()

    __enter__ = acquire

    def __exit__(self, *_: object) -> None:
        self.lock.release()


class Virtual:
    """Файл /proc или /sys."""

    def __init__(self, world: World, path: str) -> None:
        self.world, self.at = world, path

    def read_text(self) -> str:
        if found := re.fullmatch(r"/sys/class/net/(\S+)/ifindex", self.at):
            return str(self.world.links[found[1]]["index"])
        if re.fullmatch(r"/proc/\d+/stat", self.at):
            return "1 (x) " + " ".join(["S", *"0" * 18, "77"])
        return "1" if "disable_ipv6" in self.at else "00"

    def write_text(self, _: str) -> None: ...

    def exists(self) -> bool:
        return self.world.links[self.at.split("/")[4]]["master"] is not None

    def resolve(self) -> types.SimpleNamespace:
        return types.SimpleNamespace(name=self.world.links[self.at.split("/")[4]]["master"])


class Records:
    """Приёмник записей ядра того пространства, в котором создан."""

    lost = False

    def __init__(self, world: World) -> None:
        self.box, self.seen = world.here.box, 0

    def read(self) -> list:
        new = self.box.records[self.seen :]
        out = [eh.egress_flows.Record(i, *x) for i, x in enumerate(new, self.seen)]
        self.seen += len(new)
        return out

    def drain(self, *_: object) -> list:
        return self.read()

    def close(self) -> None: ...


def boottime() -> float:
    return time.time() - 1.79e9


@contextlib.contextmanager
def machine(world: World):
    """Подмены. Каждая - ровно на границе с ядром, Docker или другой программой."""

    def refuse(*args: object, **_: object) -> object:
        if "connect" not in args[0]:
            raise AssertionError(args)
        return mock.Mock(returncode=0 if world.attach else 1)

    def say(text: str, **_: object) -> None:
        world.here.process.output.items.put(f"{text}\n".encode())

    def started(args: list[str], **options: object) -> Process:
        return Process(world, args, options)

    def unix(path: object, mode: str = "r", **how: object):
        return open(path, mode, newline="\n", **how)

    ready, unnamed = tc.watch(world.kernel), io.BytesIO()
    tools = {
        "docker": world.docker, "socket": world.sockets(None), "os": world.files(),
        "Path": world.path, "print": say, "time": Proxy(time, sleep=world.sleep),
        "select": Proxy(select, select=world.choose), "elsewhere": list,
        "secrets": Proxy(secrets, token_hex=quiet),
        "subprocess": Proxy(subprocess, run=refuse, Popen=started),
        "tempfile": Proxy(tempfile, TemporaryFile=lambda: unnamed,
                          mkdtemp=lambda **_: tempfile.mkdtemp(dir=world.folder)),
        "shutil": Proxy(shutil, rmtree=world.sweep),
        "environment": lambda: dict.fromkeys(
            ("ядро", "nft", "iptables", "ip", "python", "образ машины"), "1.0"
        ) | {"docker": "29.10.1"},
    }  # fmt: skip
    host = {
        "run": world.run, "docker": world.api, "socket": world.sockets(None), "os": world.files(),
        "Path": world.path, "inside": world.inside, "boottime": boottime, "open": unix,
        "holders": lambda inode: [b.id for b in world.boxes.values()
                                  if b.pid + 10**6 == inode and not b.gone],
        "time": Proxy(time, sleep=lambda _: time.sleep(0.005)),
        "signal": Proxy(ec.signal, pidfd_send_signal=world.kill, SIGKILL=9),
        "fcntl": mock.Mock(flock=lambda *_: None, LOCK_EX=2, LOCK_NB=4),
    }  # fmt: skip
    with (
        mock.patch.multiple(ec, create=True, **tools),
        mock.patch.multiple(eh, create=True, **host),
        mock.patch.object(ec.es, "collect", world.snapshot),
        mock.patch.multiple(sys, excepthook=None, unraisablehook=None),  # вернуть после `guard`
        mock.patch.object(threading, "excepthook"),
        mock.patch.object(eh.egress_flows, "FlowLog", lambda: Records(world)),
        mock.patch.object(
            ec.egress_cause, "Watch", lambda own: setattr(ready, "own", own) or ready
        ),
    ):
        yield


class Smoke(unittest.TestCase):
    """Весь путь smoke на модели."""

    ORDER = ev.SMOKE

    def go(self, spoil: Callable[[World], None] = lambda _: None) -> tuple[int, str, World, dict]:
        args = argparse.Namespace(docker="29.10.1", repeat=1, part="1/1", smoke=True)
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
            top = Path(folder)
            args.origin, args.owned = top / "origin.json", top / "owned.json"
            args.origin.write_text(json.dumps(ORIGIN), encoding="utf-8")
            world, shown = World(top), io.StringIO()
            world.origin = args.origin
            spoil(world)
            errors = contextlib.redirect_stderr(world.errors)  # сюда пишет настоящий `guard`
            with machine(world), contextlib.redirect_stdout(shown), errors:
                work = lambda out, own: ec.run(args, out, own)  # noqa: E731
                try:
                    code = ec.ep.report(top / "out", work, ec.plan(args))
                except SystemExit as stop:
                    code = stop.code
            path = top / "out/result.json"
            result = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
            files = [x for x in (top / "out").rglob("*") if x.is_file()]
            # Тем же планом, что и `egress_final.py` после стенда, а не планом самого стенда.
            world.gaps = ev.verdict(ec.ep.read(top / "out"), ef.PLAN) if result else None
            world.published = "\n".join(x.read_text(encoding="utf-8") for x in files)
        return code, shown.getvalue(), world, result

    def left(self, world: World) -> list:
        return [*world.boxes, *world.nets, *world.links]

    def test_whole_path(self) -> None:
        code, text, world, result = self.go()
        self.assertEqual((code, result.get("failures")), (0, []), text)
        self.assertIn(SUCCESS, text)
        self.assertEqual(world.gaps, [])
        self.assertEqual([x["испытание"] for x in result["ход"]], list(self.ORDER))
        self.assertEqual(self.left(world), [])
        # Захват увидел все виды кадров стенда, в том числе тот, на котором прервался третий smoke.
        kinds = {(back, kind) for back, kind, _ in world.shapes}
        self.assertEqual(kinds, {(False, "0800"), (True, "0800"), (False, "86dd"),
                                 (False, "0806"), (True, "0806")})  # fmt: skip
        self.assertGreater(world.shapes[(False, "0800", 43)], 3)
        self.assertGreater(world.shapes[(False, "86dd", 63)], 3)

    def refused(self, spoil: Callable[[World], None], why: str, done: int) -> World:
        """Отказ назван, `done` испытаний закончены, остальные не начаты, своё убрано."""
        code, text, world, result = self.go(spoil)
        self.assertNotEqual(code, 0, text)
        self.assertNotIn(SUCCESS, text)
        self.assertRegex(text, why)
        self.assertEqual([x["испытание"] for x in result["ход"]], list(self.ORDER[:done]), text)
        return world

    def test_unreadable_frame_at_every_stage(self) -> None:
        """Одна неразборчивая запись в любом из мест, где на линке есть кадры, - отказ."""
        stages = ((1, 13, 0), (1, 33, 0), (1, 40, 0), (2, 40, 1), (4, 40, 3))
        for number, cut, done in stages:  # контроль, без правил, настоящий egress

            def spoil(world: World, number=number, cut=cut) -> None:
                def capture(name: str, back: bool, frame: bytes) -> bytes:
                    bad = len(world.opened) == number and not back and frame[12:14] == b"\x08\0"
                    return frame[:cut] if bad else frame

                world.capture = capture

            with self.subTest(number=number, cut=cut):
                world = self.refused(spoil, "захват остановился: .*кадр не разобран", done)
                self.assertEqual(self.left(world), [])

    def test_control_needs_every_witness(self) -> None:
        def blind(world: World) -> None:  # захват не видит UDP к одной цели
            host = socket.inet_aton(ec.OTHER)
            world.capture = lambda _, back, frame: (
                None if frame[23:24] == b"\x11" and frame[30:34] == host else frame
            )

        for spoil, why in (
            (blind, "захват не видит 203.0.113.5 proto 17"),
            (lambda w: w.deaf.add(ec.OTHER), "положительный контроль, доступность"),
            (lambda w: w.deaf.add(ec.ULA6), "положительный контроль, доступность"),
            (lambda w: setattr(w.packets, "lost", 1), "захват потерял кадры"),
        ):
            with self.subTest(why):
                self.assertEqual(self.left(self.refused(spoil, why, 0)), [])

    def test_trials_refuse(self) -> None:
        def missing(number: int, which: Callable[[bytes], object]) -> Callable[[World], None]:
            """Захват не получил часть исходящих кадров IPv4 линка с этим номером."""

            def spoil(world: World) -> None:
                world.capture = lambda _, back, frame: (
                    None
                    if len(world.opened) == number
                    and not back
                    and frame[12:14] == b"\x08\0"
                    and which(frame)
                    else frame
                )  # fmt: skip

            return spoil

        def stranger(world: World) -> None:  # посторонний пакет на линке настоящего egress
            def capture(name: str, back: bool, frame: bytes) -> bytes:
                if len(world.opened) == 4 and not back and frame[47] & SYN:
                    world.packets.put(name, 3, ipv4(ec.EGRESS, ec.OTHER, 17, udp(5, 53)))
                return frame

            world.capture = capture

        for spoil, why, done in (
            (lambda w: setattr(w, "attach", True), "Docker подключил сеть", 0),
            (stranger, "ЗАПРЕЩЁННЫЕ ОБРАЩЕНИЯ на линке: 3, .*proto 17 порт 53", 3),
            (missing(2, lambda f: f[30:34] == socket.inet_aton(ec.OTHER)), "не увидено: 203.0", 1),
            (missing(4, lambda f: f[47] & SYN), "ядро и захват не совпали", 3),
            (lambda w: setattr(w, "leaky", 4), "запрещённый адрес доступен", 3),
            (lambda w: setattr(w, "leaky", 3), "пакеты без билета и аренды", 2),
        ):
            with self.subTest(why):
                self.assertEqual(self.left(self.refused(spoil, why, done)), [])

    def test_egress_still_busy(self) -> None:
        """Egress отпускает замок уже ПОСЛЕ того, как собеседник увидел конец обмена. Следующий
        запрос ждёт его: и обмен, и отказ по билету, и ни один номер не тратится дважды."""
        for since in (1, 4):
            with self.subTest(since):
                code, text, world, result = self.go(lambda w, n=since: setattr(w, "busy", n))
                self.assertEqual(
                    (code, result.get("failures"), self.left(world)), (0, [], []), text
                )
                self.assertRegex(text, r"Повторов запроса из-за «занято»: [1-9]")
                kept = [
                    json.loads(x) for x in world.published.splitlines() if "egress_journal" in x
                ]
                (seen,) = [x for x in (k["closed"]["egress_journal"] for k in kept) if len(x) > 5]
                told = [(x["ev"], x["op"], x.get("why")) for x in seen[1:] if x["ev"] != "end"]
                self.assertEqual(told, [
                    ("connect", 1, None), ("connect", 2, None), ("connect", 3, None),
                    ("refused", 2, "операция"), ("refused", 6, "операция"),
                    ("refused", 4, "билет"), ("refused", 4, "билет"),
                ])  # fmt: skip

    def test_egress_busy_for_good(self) -> None:
        for since in (1, 4):

            def spoil(world: World, since=since) -> None:
                world.busy, world.hold = since, 3.0

            with self.subTest(since):
                self.refused(spoil, "настоящий egress: TrialError .*занят слишком долго", 3)

    def test_wrong_refusal_is_not_the_expected_one(self) -> None:
        ask = ec.gate
        for real, other in (("билет", "срок"), ("операция", "билет"), ("операция", "занято")):

            def answer(*args: object, real=real, other=other) -> bytes:
                return ask(*args).replace(real.encode(), other.encode())

            with self.subTest(other), mock.patch.object(ec, "gate", answer):
                self.refused(lambda _: None, f"не отказ «{real}»", 3)

    def test_origin_is_really_checked(self) -> None:
        """`egress_final.proven` в модели настоящий: без происхождения машина не одноразовая, и
        загруженные модули - отказ."""
        for bad in ({"запуск": tc.RUN}, {}, ORIGIN | {"x": 1}):

            def spoil(world: World, bad=bad) -> None:
                world.origin.write_text(json.dumps(bad), encoding="utf-8")

            with self.subTest(bad):
                code, text, world, result = self.go(spoil)
                self.assertEqual((code == 0, self.left(world)), (False, []), text)
                self.assertNotIn(SUCCESS, text)
                self.assertEqual(result.get("ход", []), [])

    SECRET = "alice-laptop 10.1.2.3 " + ":".join(f"{x:02x}" for x in range(16, 48))

    def test_foreign_values_never_come_out(self) -> None:
        """Настоящие `guard`, `Publisher` и контроль публикации: чужие значения из ошибки стенда и
        из ошибки в постороннем потоке не попадают ни в вывод, ни в файлы."""

        def fail(seconds: float) -> None:
            if seconds == 2:
                aside = threading.Thread(target=fail, args=(-1,))
                aside.start()
                aside.join()
            if seconds in (2, -1):
                raise RuntimeError(self.SECRET)

        def spoil(world: World) -> None:
            world.on_sleep = fail

        world = self.refused(spoil, "ОТКАЗ: нет линка: RuntimeError", 0)
        self.assertIn("ОШИБКА: RuntimeError", world.errors.getvalue())
        hooks = sys.excepthook, threading.excepthook
        self.assertNotIn("Publisher", str(hooks))  # подмена снята вместе с моделью
        code, text, other, _ = self.go(spoil)
        shown = text + world.errors.getvalue() + world.published + other.published
        self.assertNotEqual(code, 0)
        for part in ("alice", "laptop", "10.1.2.3", "1a:1b", "1a1b"):
            self.assertNotIn(part, shown)

    def test_broken_dictionary_is_stopped_by_the_gate(self) -> None:
        """Контроль публикации не полагается на словарь: пусть тот пропускает всё."""

        def spoil(world: World) -> None:
            def fail(seconds: float) -> None:
                if seconds == 2:
                    raise RuntimeError(self.SECRET)

            world.on_sleep = fail

        with mock.patch.object(ec.es.Publisher, "line", lambda _, text: text):
            code, text, world, _ = self.go(spoil)
        self.assertNotEqual(code, 0)
        self.assertIn("публикация запрещена", text)
        self.assertNotIn("alice", text + world.published)

    def test_long_number_in_an_own_name(self) -> None:
        """Известный ложный отказ: 21 цифра подряд ВНУТРИ своего случайного имени принимается
        публикацией за ключ. Данные наружу не выходят, но пропадает весь прогон."""
        code, text, world, _ = self.go(lambda w: setattr(w, "prefix", "a" + "1" * 21))
        self.assertEqual((code, self.left(world)), (1, []))
        self.assertIn("публикация запрещена", text)
        self.assertNotIn(SUCCESS, text)

    def test_host_changed(self) -> None:
        for name, done in (("линк включён", 0), (f"после испытания «{ev.NO_RULES}»", 1)):

            def spoil(world: World, name=name) -> None:
                check = ec.Stand.check

                def watched(stand: ec.Stand, where: str, *args: object, **how: object) -> None:
                    world.steps.append(where)
                    check(stand, where, *args, **how)

                world.foreign = lambda: name in world.steps
                patch = mock.patch.object(ec.Stand, "check", watched)
                patch.start()
                self.addCleanup(patch.stop)

            with self.subTest(name):
                world = self.refused(spoil, "sysctl: появилось", done)
                self.assertEqual(self.left(world), [])
            mock.patch.stopall()

    def test_link_that_cannot_be_removed(self) -> None:
        world = self.refused(lambda w: setattr(w, "stuck", True), "линк остался после удаления", 0)
        self.assertEqual((world.boxes, world.nets), ({}, {}))  # прочее своё убрано и тогда

    def test_interrupted(self) -> None:
        """Отмена или свой срок: уборка проходит, успеха нет."""

        def spoil(world: World) -> None:
            def stop(seconds: float) -> None:
                if seconds == 2:
                    raise SystemExit(3)

            world.on_sleep = stop

        code, text, world, result = self.go(spoil)
        self.assertEqual((code, result, self.left(world)), (3, {}, []))
        self.assertNotIn(SUCCESS, text)


if __name__ == "__main__":
    unittest.main()
