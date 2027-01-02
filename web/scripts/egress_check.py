"""Испытания контролируемого выхода (T-037, checkpoint 1: И1-И8, И12). Нужны root, Docker, nft,
nsenter.

    python3 -I web/scripts/egress_check.py --out каталог --docker 29.10.1 --origin файл --seal файл
    --owned файл [--smoke | --part 1/6] [--repeat 20]

ТОЛЬКО одноразовая машина GitHub: в любом другом месте, в том числе в WSL, программа отказывается
начинать.
Один стенд, все шаги подряд. Полный снимок машины сверяется с исходным до первого шага, после
каждого шага
сборки, при открытом линке, после каждого испытания и после уборки. Первое необъяснённое отличие
или первый
отказ прекращает работу; повторов нет. Сайт - в документационной подсети за вторым мостом, путь к
нему идёт
через NAT. Обращения считают двое, независимые от egress: захват AF_PACKET на хосте и журналы узлов.
"""

import argparse
import contextlib
import dataclasses
import json
import os
import re
import secrets
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import egress_cause
import egress_final as ef
import egress_host as eh
import egress_publish as ep
import egress_snapshot as es
import egress_verdict as ev

LAB = HERE.parent / "egress"
IMAGE = "python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016"
HARD = (
    "--cap-drop=ALL --security-opt=no-new-privileges --read-only --memory=96m --memory-swap=96m "
    "--pids-limit=64 --ulimit=core=0:0 --restart=no --log-opt=max-size=20m"
).split()
# Пределы §6.2.1 - разные требования. Отсчёт - от события, для второго - от последней аренды.
STOP_S = 1.0  # отзыв, остановка, смена поколения; сюда же - всё, что наблюдатель видит сам
LOST_S = 3.0  # гибель или зависание наблюдателя, потеря связи с backend
LATE_S = ev.LATE_S
RECENT_S = ev.RECENT_S
eh.permitted = lambda address: address.startswith("203.0.113.")  # только в процессе испытаний


def docker(*args: str, check: bool = True) -> str:
    done = subprocess.run((*es.DOCKER, *args), capture_output=True, text=True, timeout=60)
    if check and done.returncode:
        raise RuntimeError(f"docker {args[0]}: {done.stderr.strip()[:300]}")
    return done.stdout.strip()


# --- Независимый захват на стороне хоста


FIN, SYN, RST, ACK = 1, 2, 4, 16
SNAP = 128  # столько байт кадра читает захват: заголовки наибольшего размера и флаги TCP


@dataclasses.dataclass
class Flow:
    """Одно соединение TCP. Обмен доказывает только ответная сторона: она подтвердила НОВЫЕ данные,
    отправленные после установления. SYN, повторы и новое соединение с тем же портом - не обмен."""

    isn: int
    peer: int | None = None  # начальный номер другой стороны, из её SYN-ACK
    up: float | None = None  # соединение установлено
    sent: int = 0  # байтов отправлено, без повторов
    acked: int = 0  # из них подтверждено
    got: bool = False  # данные пришли и в обратную сторону
    alive: float = 0.0  # когда в последний раз подтверждены новые данные
    down: bool = False
    odd: bool = False  # то же соединение начато дважды: чьи это пакеты, неизвестно


class Flows:
    """Соединения одного линка. `at` - метка ядра, а не время чтения кадра захватом."""

    def __init__(self) -> None:
        self.now: dict[int, Flow] = {}
        self.all: list[Flow] = []

    def take(
        self, out: bool, port: int, seq: int, ack: int, flags: int, size: int, at: float
    ) -> None:
        flow = self.now.get(port)
        if out and flags & (SYN | ACK) == SYN:
            if flow and flow.isn == seq:
                flow.odd = flow.odd or flow.up is not None or flow.down
                return  # повтор того же SYN
            if flow:
                flow.down = True
            self.now[port] = Flow(seq)
            self.all.append(self.now[port])
            return
        if flow is None or flow.down:
            return
        if out:
            if flow.up is None:
                if flow.peer is None or not flags & ACK or ack != (flow.peer + 1) % 2**32:
                    return
                flow.up = at
            offset = (seq - flow.isn - 1) % 2**32
            if size and offset < 2**31:
                flow.sent = max(flow.sent, offset + size)
        elif flags & (SYN | ACK) == SYN | ACK:
            if ack == (flow.isn + 1) % 2**32:
                flow.odd = flow.odd or flow.peer not in (None, seq)
                flow.peer = seq
        elif flow.up is not None:
            flow.got = flow.got or size > 0
            done = (ack - flow.isn - 1) % 2**32
            if flags & ACK and flow.acked < done <= flow.sent:
                flow.acked, flow.alive = done, at
        if flags & (FIN | RST):
            flow.down = True

    def live(self, clock=eh.boottime) -> Flow | None:
        """Соединение, которое установлено заранее и по которому сейчас идёт обмен. Часы читаются
        после данных, поэтому более поздняя отметка обмена - недостоверная."""
        for flow in self.now.values():
            known = flow.up is not None and flow.got and not flow.down and not flow.odd
            alive = flow.alive
            at = clock()
            if known and flow.up < at - RECENT_S < alive <= at:
                return flow
        return None


class Tap(threading.Thread):
    """Все кадры, пришедшие ОТ egress по линку, и ответы разрешённого адреса. Для сроков время -
    CLOCK_BOOTTIME в момент чтения: пакет вышел не позже, поэтому ошибка только увеличивает срок, а
    её размер (`lag`) виден по метке ядра. Для положительного контроля это было бы ошибкой в
    опасную сторону, поэтому там время - сама метка.
    Разрешённая пара адресов задана заранее стендом, а не берётся из первого увиденного пакета."""

    def __init__(self, prefix: str, source: str, address: str) -> None:
        super().__init__(daemon=True)
        self.prefix, self.pair = prefix, (source, address)
        self.sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
        self.sock.setsockopt(socket.SOL_SOCKET, 33, 256 << 20)
        self.sock.setsockopt(socket.SOL_SOCKET, 35, 1)  # SO_TIMESTAMPNS
        self.links: dict[str, dict] = {}
        self.lag = self.idle = 0.0
        self.lost = self.counted = self.read = 0
        self.sealed: set[str] = set()
        self.done = False
        self.shift = time.time() - eh.boottime()
        self.error = ""
        self.start()

    def run(self) -> None:
        try:
            while not self.done:
                self.take()
        except Exception as error:
            self.error = f"{type(error).__name__}: {error}"

    def take(self) -> None:
        asked = eh.boottime()
        try:
            frame, extra, _, address = self.sock.recvmsg(SNAP, 64, socket.MSG_DONTWAIT)
        except BlockingIOError:
            # Очередь пуста. Этого мало: ядро должно насчитать ровно столько кадров, сколько
            # прочитано. Кадр, пришедший между двумя вопросами, разберёт следующий проход.
            total, lost = struct.unpack("II", self.sock.getsockopt(263, 6, 8))
            self.counted, self.lost = self.counted + total, self.lost + lost
            if self.counted == self.read:
                self.idle = asked
                select.select([self.sock], [], [], 0.05)
            return
        self.read += 1
        name, _, kind = address[:3]
        if not name.startswith(self.prefix):
            return
        sec, nsec = struct.unpack("=qq", extra[0][2])
        late = (time.time_ns() - sec * 10**9 - nsec) / 1e9
        self.frame(name, kind == 4, frame, eh.boottime(), late)

    def frame(self, name: str, reply: bool, frame: bytes, at: float, late: float) -> None:
        """`late` - насколько чтение отстало от прохождения кадра. Метка из будущего, слишком старая
        или при переведённых часах недостоверна: захват на этом заканчивается отказом."""
        need(0 <= late <= LATE_S, f"метка кадра недостоверна: {late:.3f} с")
        need(abs(time.time() - eh.boottime() - self.shift) < 0.05, "часы машины переведены")
        need(name not in self.sealed, "кадр на линке, итог которого уже подведён")
        self.lag = max(self.lag, late)
        need(len(frame) >= 14, "кадр не разобран: Ethernet")
        proto = struct.unpack_from("!H", frame, 12)[0]
        if reply and proto != 0x0800:
            return
        link = self.links.setdefault(name, {**EMPTY, "bad": [], "syn": [], "flows": Flows()})
        if proto == 0x0806:
            need(len(frame) >= 42, "кадр не разобран: ARP")
            link["arp"] += 1
            return
        if not reply:
            link["last"] = at
            link["n"] += 1
        if proto == 0x86DD:
            size = 54 + struct.unpack_from("!H", frame.ljust(54, b"\0"), 18)[0]
            whole = len(frame) >= max(54, min(size, SNAP)) and frame[14] >> 4 == 6
            need(whole, "кадр не разобран: IPv6")
            link["bad"].append(
                f"{socket.inet_ntop(socket.AF_INET6, frame[38:54])} proto {frame[20]}"
            )
            return
        if proto != 0x0800:
            link["bad"].append(f"ethertype {proto:#x}")
            return
        # Сначала - целы ли заголовки и что это за протокол, и только потом - поля этого протокола.
        need(len(frame) >= 34 and frame[14] >> 4 == 4, "кадр не разобран: IPv4")
        ihl, total = 14 + (frame[14] & 15) * 4, struct.unpack_from("!H", frame, 16)[0]
        whole = 34 <= ihl <= 14 + total and len(frame) >= min(14 + total, SNAP)
        need(whole, "кадр не разобран: длина IPv4")
        src, dst = socket.inet_ntoa(frame[26:30]), socket.inet_ntoa(frame[30:34])
        kind, piece = frame[23], struct.unpack_from("!H", frame, 20)[0]
        ports = None  # у части пакета, у другого протокола и у обрывка их нет
        if kind in (6, 17) and not piece & 0x1FFF and 14 + total >= ihl + 4:
            ports = struct.unpack_from("!HH", frame, ihl)
        ends = (dst, src) if reply else (src, dst)
        ours = kind == 6 and ends == self.pair and (ports is None or ports[not reply] == 443)
        if not ours:
            if not reply:
                link["bad"].append(f"{dst} proto {kind}" + (f" порт {ports[1]}" if ports else ""))
            return
        # Разрешённая пара: всё, что нельзя прочитать целиком, - не обмен и не нарушение, а отказ.
        fine = ports and not piece & 0x3FFF and 14 + total >= ihl + 20
        need(fine and 14 + total >= ihl + (frame[ihl + 12] >> 4) * 4 >= ihl + 20,
             "кадр не разобран: TCP разрешённой пары")  # fmt: skip
        sport, dport, seq, ack = struct.unpack_from("!HHII", frame, ihl)
        flags = frame[ihl + 13]
        if not reply and flags & (SYN | ACK) == SYN:
            link["syn"].append((sport, seq))
        size = total - (ihl - 14) - (frame[ihl + 12] >> 4) * 4
        port = dport if reply else sport
        link["flows"].take(not reply, port, seq, ack, flags, size, at - late)

    def check(self) -> None:
        """Захват разобрал всё, что пришло до вызова, и исправен после этого."""
        asked = eh.boottime()
        while True:
            fresh = self.idle >= asked  # прочитано до проверки исправности, а не после неё
            need(self.is_alive() and not self.error, f"захват остановился: {self.error}")
            need(not self.lost, f"захват потерял кадры: {self.lost}")
            if fresh:
                return
            need(eh.boottime() - asked < LATE_S, "захват неполон или не успевает читать кадры")
            time.sleep(0.01)

    def seal(self, name: str) -> dict:
        """Окончательные данные линка. Он уже удалён, поэтому новых кадров быть не может, а всё, что
        прошло раньше, разобрано. Кадр после этого - отказ всего прогона."""
        need(not os.path.lexists(f"/sys/class/net/{name}"), "линк ещё есть: итог подводить рано")
        self.check()
        self.sealed.add(name)
        return self.links.get(name, EMPTY)

    def finish(self) -> None:
        """Конец захвата после уборки стенда: итог по каждому линку подведён, поток остановлен без
        ошибки. Дальше данные меняться не могут."""
        for name in list(self.links):
            self.seal(name)
        self.check()
        self.done = True
        self.join(LATE_S)
        need(not self.is_alive() and not self.error, f"захват не завершён: {self.error}")
        need(not self.lost and self.links.keys() <= self.sealed, "захват изменился в конце")


EMPTY = {"last": 0.0, "n": 0, "bad": [], "syn": [], "arp": 0, "flows": Flows()}


# --- Стенд


BEGUN = ev.BEGUN


class HostChangedError(Exception):
    """Машина изменилась не так, как объясняют собственные ресурсы стенда. Дальше - только
    уборка."""


LABEL = "nt037"
GATEWAY, LINK, EGRESS = ev.GATEWAY, f"{ev.EGRESS}/28", ev.EGRESS
SITE, OTHER = ev.SITE, ev.OTHER
# IPv6 - только на собственном мосту: сеть Docker с --ipv6 меняет общие настройки (STOP 2026-12-30).
LOCAL6, ULA6, GLOBAL6 = "fe80::37", "fd37:0:0:1::1", "2001:db8:37::1"
INSIDE6 = ("fe80::38", "fd37:0:0:1::2")  # адреса контейнера в положительном контроле


class Stand:
    """Сеть выхода, сеть сайта за вторым мостом, сайт, канарейки, соседи по области, источник
    состояния.

    Ресурс записывается сразу, как только известен его полный ID или имя, выбранное стендом;
    метка со случайным значением находит и то, что было создано оборванной командой."""

    def __init__(self, before: es.Snapshot, out: Path) -> None:
        self.before, self.out = before, out
        self.names = es.Publisher(secrets.token_bytes(32), self.mine)
        self.names.learn(before)
        self.built: es.Snapshot | None = None
        self.stopped = False
        self.own = es.Own()
        self.disposable = False  # пока не доказано обратное, см. `run`
        self.origin: dict[str, Any] = {}  # запись GitHub об этом задании
        self.owned = Path()  # расписка о своём журнале ядра
        self.last: dict[str, Any] = {}  # последняя запись журнала сверок
        self.id = "nt037-" + secrets.token_hex(8)
        self.prefix = "nx" + secrets.token_hex(2)
        self.dir = Path(tempfile.mkdtemp(prefix=self.id, dir="/run"))
        self.sockets = self.dir / "s"
        self.made: list[str] = []
        self.ever: set[str] = set()  # все свои имена, в том числе уже удалённого и не созданного
        self.nets: list[str] = []
        self.tickets: list[str] = []
        self.links: dict[str, int | None] = {}  # имя -> ifindex; None, пока команда не завершилась
        self.procs: list[subprocess.Popen] = []
        self.shots = self.expected = self.steps = 0
        self.busy = 0  # сколько повторов запроса к egress начато из-за «занято»
        self.live: set[str] = set()  # билеты, которым разрешена аренда
        self.halted: set[str] = set()  # билеты, которым она запрещена навсегда
        self.facts: dict[str, dict[str, Any]] = {}  # на чём основан положительный контроль
        self.rows: list[dict] = []  # выполненные испытания по порядку
        self.site = SITE
        self.bridge = self.site_bridge = ""
        self.expected_rules: dict[str, int] = {}
        self.targets = [
            *map(list, ev.FORBIDDEN),
            [f"{LOCAL6}%out0", 39337], [ULA6, 39337], [GLOBAL6, 39337],
        ]  # fmt: skip
        self.state = {"state": "ACTIVE", "revoked": False, "stop": False}
        self.state_mode = "answer"
        self.moments, self.writing = 0, threading.Lock()
        self.state_sock = socket.socket(socket.AF_UNIX)
        self.stderr = tempfile.TemporaryFile()  # noqa: SIM115 - ошибки наблюдателей, до уборки

    # Контроль машины

    def check(self, where: str, keep: bool = False, begun: int | None = None) -> None:
        """После КАЖДОГО изменяющего шага. Отличие, ошибка сверки или записи доказательств
        запрещает все дальнейшие шаги, кроме уборки.

        Машина на это время не подтверждена, поэтому каждый открытый выход останавливается сразу и
        навсегда, даже если сверка потом сойдётся. До первой аренды сверка может идти долго: выхода
        ещё нет."""
        self.halted |= self.live
        started, now, shot = eh.boottime(), None, None
        try:
            now = es.collect()
            self.own.modules |= es.admitted(where, self.before, now, self.disposable)
            found = es.differences(self.before, now, self.own)
            found += es.absent(now, self.own)
            found += es.reordered(self.built, now) if self.built else []
            self.stopped = self.stopped or bool(found)
            self.names.learn(now)
            shot = self.save(where, now) if keep or found else None
            self.record(
                where, started, now, f"отличий {len(found)}" if found else "совпало", shot, begun
            )
        except BaseException as error:
            self.stopped = True
            with contextlib.suppress(Exception):
                self.record(
                    where, started, now, f"ошибка сверки: {type(error).__name__}", shot, begun
                )
            raise
        if found:
            raise HostChangedError(f"{where}: {len(found)}; " + "; ".join(found[:20]))

    @contextlib.contextmanager
    def change(self, where: str, keep: bool = False) -> Iterator[None]:
        """Один изменяющий шаг: запись о начале, сама команда, сверка. Команда с ошибкой могла
        успеть изменить машину: исход неизвестен, поэтому - запрет, снимок и отказ."""
        self.go()
        started = eh.boottime()
        begun = self.record(where, started, None, BEGUN)
        try:
            yield
        except BaseException as error:
            self.stopped = True
            with contextlib.suppress(Exception):
                outcome = f"исход неизвестен: {type(error).__name__}"
                self.record(where, started, None, outcome, begun=begun)
            with contextlib.suppress(Exception):
                self.check(f"{where}: после сбоя", keep=True)
            raise
        self.check(where, keep, begun)

    def record(
        self,
        where: str,
        started: float,
        now: es.Snapshot | None,
        outcome: str,
        shot: str | None = None,
        begun: int | None = None,
    ) -> int:
        """Журнал сверок: каждый шаг, его исход и отпечаток машины. Отпечаток - с ключом, поэтому
        сравнивать шаги между собой можно, а угадать по нему содержимое снимка - нет."""
        self.steps += 1
        old = self.before
        try:
            item = {
                "n": self.steps, "шаг": where, "начат": started,
                "длился": eh.boottime() - started, "исход": outcome, "снимок": shot,
                "начало": begun,
                "отличаются от исходного": now and [k for k in now if now[k] != old.get(k)],
            }  # fmt: skip
            item = self.names.tree(item) | {"отпечаток": self.names.stamp(now) if now else None}
            with open(self.out / "steps.jsonl", "a", encoding="utf-8") as file:
                file.write(json.dumps(item, ensure_ascii=False) + "\n")
        except BaseException:
            self.stopped = True  # шаг без записи недоказуем
            raise
        self.last = item
        return self.steps

    def gaps(self) -> list[str]:
        """Чего не хватает журналу сверок. Неполный журнал не доказывает ни шагов, ни уборки."""
        try:
            text = (self.out / "steps.jsonl").read_text(encoding="utf-8")
            items = [json.loads(x) for x in text.splitlines()]
            numbers = [x["n"] for x in items]
            ended = {x["начало"] for x in items}
            begun = [x for x in items if x["исход"] == BEGUN and x["n"] not in ended]
        except (OSError, ValueError, KeyError, TypeError) as error:
            return [f"журнал сверок не читается: {type(error).__name__}"]
        found = [f"исход шага не записан: {x['шаг']}" for x in begun]
        if numbers != list(range(1, self.steps + 1)) or not text.endswith("\n"):
            found.append(f"журнал сверок неполон: записей {len(items)} из {self.steps}")
        return found

    def answer(self, ticket: str) -> dict:
        """Что источник состояния говорит наблюдателю. «Остановиться» обратно не берётся."""
        stop = self.stopped or ticket in self.halted
        return {**self.state, "stop": True} if stop else dict(self.state)

    def moment(self, ticket: str, started: float, **what: str) -> None:
        """Журнал событий: что и когда случилось с билетом. Пишут стенд и источник состояния, каждый
        о своём и сразу; итог испытания сверяется с этими записями."""
        with self.writing:
            item = {"n": self.moments + 1, "билет": ticket, **what}
            item |= {"начато": started, "кончено": eh.boottime()}
            with open(self.out / "events.jsonl", "a", encoding="utf-8") as file:
                file.write(json.dumps(item, ensure_ascii=False) + "\n")
            self.moments += 1

    def reply(self, ticket: str) -> dict | None:
        """Ответ источника состояния и запись о нём. `None` - не отвечать."""
        started, how = eh.boottime(), self.state_mode
        if how != "answer":
            self.moment(ticket, started, ответ={"silent": "молчание", "drop": "обрыв"}[how])
            return None
        state = {"ticket": ticket, **self.answer(ticket)}
        good = {"ticket": ticket, "state": "ACTIVE", "revoked": False, "stop": False}
        wrong = [eh.WHY[k] for k in good if state.get(k) != good[k]]
        said = "билет: " + ", ".join(wrong) if wrong else ev.GOOD
        known = state.keys() == good.keys() and said in ev.ANSWERS
        self.moment(ticket, started, ответ=said if known else "иное")
        return state

    def act(self, *args: str) -> str:
        """Команда Docker, которая что-то меняет, и сверка сразу после неё."""
        with self.change(f"docker {args[0]} {args[-1]}"):
            return docker(*args)

    def go(self) -> None:
        if self.stopped:
            raise HostChangedError("стенд остановлен: новые шаги запрещены")

    def mine(self) -> set[str]:
        nets = {x for n in self.nets for x in (n, f"{self.id}-out", f"{self.id}-site")}
        fixed = {self.id, GATEWAY, EGRESS, "10.239.100.0", LOCAL6, ULA6, *INSIDE6}
        return {*nets, *self.ever, *self.links, *self.tickets, *self.own.interfaces, *fixed}

    def save(self, where: str, snapshot: es.Snapshot) -> str:
        self.shots += 1
        head = {"шаг": where, "снят": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        text = json.dumps(head | self.names.publish(snapshot), ensure_ascii=False, indent=1)
        name = f"host-{self.shots:03}.json"
        (self.out / name).write_text(text, encoding="utf-8")
        return name

    # Создание

    def build(self) -> None:
        self.check("до первого шага", keep=True)
        self.sockets.mkdir(mode=0o777)
        self.sockets.chmod(0o777)
        self.bridge = self.net("out", "10.239.100.0/28", GATEWAY)
        with self.change("IPv6 на своём мосту"):
            Path(f"/proc/sys/net/ipv6/conf/{self.bridge}/disable_ipv6").write_text("0")
        for address in (f"{LOCAL6}/64", f"{ULA6}/64", f"{GLOBAL6}/128"):
            with self.change("адрес IPv6 на своём мосту"):
                eh.run("ip", "addr", "add", address, "dev", self.bridge, "nodad")
        mode = "com.docker.network.bridge.gateway_mode_ipv4=routed"
        self.site_bridge = self.net("site", "203.0.113.0/28", "203.0.113.1", "-o", mode)
        self.nodes = [self.node(ip) for ip in (SITE, OTHER)]
        self.host_log = open(self.dir / "host.log", "w+")  # noqa: SIM115 - живёт, пока жив стенд
        for address in (GATEWAY, f"{LOCAL6}%{self.bridge}", ULA6, GLOBAL6):
            self.start(
                str(LAB / "lab/node.py"), address, "39337",
                stdout=self.host_log, stderr=subprocess.DEVNULL,
            )  # fmt: skip
        self.companions = {
            n: self.container("--network", "none", IMAGE, "sleep", "9999")
            for n in ("gate", "executor", "zap")
        }
        self.state_sock.bind(str(self.dir / "state.sock"))
        self.state_sock.listen(64)
        threading.Thread(target=self.serve_state, daemon=True).start()
        time.sleep(1.5)
        need(all(p.poll() is None for p in self.procs), "канарейка хоста не запустилась")
        self.check("стенд собран", keep=True)
        self.built = es.collect()
        self.check("правила после сборки")

    def start(self, *args: str, **options) -> subprocess.Popen:
        proc = subprocess.Popen([sys.executable, "-I", *args], **options)
        self.procs.append(proc)
        return proc

    def net(self, name: str, subnet: str, gateway: str, *args: str) -> str:
        with self.change(f"сеть {name}", keep=True):
            made = docker(
                "network", "create", "--label", f"{LABEL}={self.id}", "--subnet", subnet,
                "--gateway", gateway, *args, f"{self.id}-{name}",
            )  # fmt: skip
            self.nets.append(made)
            self.own.networks.add(made)
            bridge = "br-" + made[:12]
            self.own.interfaces[bridge] = eh.index_of(bridge)
            self.own.rules |= es.network_rules(bridge, subnet, routed=name == "site")
        return bridge

    def container(self, *args: str) -> str:
        first = not self.made and self.built is None  # до сборки: первый узел стенда
        with self.change(es.FIRST_CREATE if first else "docker create", keep=first):
            made = docker("create", "--label", f"{LABEL}={self.id}", *HARD, *args)
            self.made.append(made)
            self.ever.add(made)
            self.own.containers.add(made)
        with self.change(es.FIRST_START if first else "docker start", keep=first):
            watched = self.observed(made) if first else docker("start", made)
            if args[:2] != ("--network", "none"):  # veth создаёт Docker: имя и индекс - от ядра
                pid = docker("inspect", "-f", "{{.State.Pid}}", made)
                ns = ("nsenter", f"--net=/proc/{pid}/ns/net")
                shown = json.loads(eh.run(*ns, "ip", "-j", "link", "show", "eth0"))
                index = shown[0]["link_index"]
                self.own.interfaces[socket.if_indextoname(index)] = index
                self.own.rules |= self.expected_rules
        if first:
            self.prove(*watched)
        return made

    def observed(self, made: str) -> tuple[dict[str, Any], float, float]:
        """Первый запуск под журналом ядра. Журнал убран раньше, чем кончится шаг."""
        with egress_cause.Watch(self.receipt) as watch:
            since = eh.boottime()
            docker("start", made)
            until = eh.boottime()
        need(watch.cause, "журнал ядра пуст")
        return watch.cause, since, until

    def receipt(self, mark: list[int]) -> None:
        with open(self.owned, "x", encoding="utf-8") as file:
            json.dump({"запуск": self.origin["запуск"], "метка": mark}, file)

    def prove(self, cause: dict[str, Any], since: float, until: float) -> None:
        """Кто загрузил модули - до любых следующих шагов. Не доказано - стенд остановлен."""
        step = {"запуск": self.origin["запуск"], "шаг": self.last["n"],
                "отпечаток": self.last["отпечаток"], "с": since, "до": until}  # fmt: skip
        text = json.dumps({"привязка": step, **cause}, ensure_ascii=False, indent=1)
        (self.out / "cause.json").write_text(text, encoding="utf-8")
        if found := egress_cause.judge(cause):
            self.stopped = True
            raise HostChangedError("причина загрузки модулей не доказана: " + "; ".join(found))

    def node(self, ip: str) -> str:
        ports = [("tcp", 443), ("tcp", 8443), ("udp", 5353)]
        self.expected_rules = es.port_rules(self.site_bridge, ip, ports)
        return self.container(
            "--network", f"{self.id}-site", "--ip", ip, "-p", "443", "-p", "8443", "-p", "5353/udp",
            "--sysctl", "net.ipv4.ip_unprivileged_port_start=0",
            "-v", f"{LAB}/lab/node.py:/node.py:ro", IMAGE,
            "python", "-I", "/node.py", "0.0.0.0", "443", "8443",
        )  # fmt: skip

    def adopt(self, watcher: "Observer") -> str:
        """Выход открыт: последняя сверка, «линк включён», прошла до первой аренды, и с тех пор на
        хосте ничего не менялось."""
        self.go()
        return watcher.link

    def unlink(self, name: str) -> None:
        with self.change("линк удалён"):
            self.remove_link(name)

    def fate(
        self, kind: str, pid: int, ticket: str | None = None, container: str | None = None
    ) -> dict[str, Any]:
        """Заготовка свидетельства о процессе; `confirm` дополняет её исходом."""
        return {
            "вид": kind, "билет": ticket, "контейнер": container, "pid": pid,
            "рождён": int(state_of(pid)[1]), "исход": None, "начато": eh.boottime(),
            "подтверждено": None,
        }  # fmt: skip

    def sweep(self, egress: str, name: str) -> None:
        """Уборка оператора после погибшего наблюдателя."""
        with self.change(f"линк убран: {name}", keep=True):
            need(eh.cleanup(self.area(egress)) == [name], "уборка не удалила свой линк")

    def remove_link(self, name: str) -> None:
        """Удаляет только доказанно свой интерфейс: известны и совпали имя, индекс и мост. Запись о
        намерении создать линк ничего не доказывает: такой интерфейс остаётся как остаток."""
        known = self.links[name]
        if known is None:
            raise RuntimeError(f"{name}: индекс неизвестен, не удаляю")
        if eh.index_of(name) != known:
            raise RuntimeError(f"{name}: индекс не тот, что был при создании, не удаляю")
        if eh.master_of(name) != self.bridge:
            raise RuntimeError(f"{name}: не на своём мосту, не удаляю")
        eh.run("ip", "link", "delete", name)
        if os.path.lexists(f"/sys/class/net/{name}"):
            raise RuntimeError(f"{name}: линк остался после удаления")
        self.own.interfaces.pop(name, None)

    def serve_state(self) -> None:
        while True:
            try:
                conn, _ = self.state_sock.accept()
            except OSError:
                return  # стенд убран
            with conn, contextlib.suppress(OSError, ValueError):
                conn.settimeout(0.5)
                request = json.loads(conn.recv(4096))
                state = self.reply(request["ticket"])
                if state is not None:
                    conn.sendall(json.dumps(state).encode() + b"\n")
                elif self.state_mode == "silent":
                    time.sleep(0.4)

    def egress(self, hostile: bool = True) -> str:
        """Свежий egress без сети: враждебный или настоящий."""
        what = (
            ("/e/lab/hostile.py", "run", self.site, json.dumps(self.targets))
            if hostile
            else ("/e/egress.py",)
        )
        return self.container(
            "--network",
            "none",
            "-v",
            f"{LAB}:/e:ro",
            "-v",
            f"{self.sockets}:/s",
            "-e",
            "PYTHONPATH=/e",
            "-e",
            "PYTHONDONTWRITEBYTECODE=1",
            "--tmpfs",
            "/run/egress:mode=0777,size=1m",
            IMAGE,
            "python",
            *what,
        )

    def area(self, egress: str) -> eh.Area:
        return eh.Area(
            egress, self.companions, f"{self.id}-out", LINK, GATEWAY, self.dir, self.prefix
        )

    def control(self) -> None:
        """Положительный контроль: по линку без правил доступна КАЖДАЯ цель, и каждую видят и
        захват, и узлы. Контейнер к сети выхода Docker не подключает: для этого он сам меняет
        правила машины."""
        box = self.container(
            "--network", "none", "-v", f"{LAB}:/e:ro", "-e", "PYTHONPATH=/e",
            "-e", "PYTHONDONTWRITEBYTECODE=1", IMAGE, "sleep", "9999",
        )  # fmt: skip
        name = raw_link(self, box, "", v6=True)
        targets = json.dumps(self.targets)
        reach = json.loads(
            docker("exec", box, "python", "/e/lab/hostile.py", "once", SITE, targets)
        )
        time.sleep(0.5)
        need(all(ok for *_, ok in reach), f"положительный контроль, доступность: {reach}")
        hosts = {h.partition("%")[0] for h, _ in self.targets}
        hits = self.hits()
        need(
            hits == {"site": 1, "forbidden": len(self.targets) + len(hosts)},
            f"положительный контроль, узлы: {hits}",
        )
        self.unlink(name)
        bad = "\n".join(TAP.seal(name)["bad"]) + "\n"
        TAP.links.pop(name)
        for host in hosts:
            for proto in (6, 17):
                need(f"{host} proto {proto}" in bad, f"захват не видит {host} proto {proto}")
        seen = sum(f"{host} proto {proto}" in bad for host in hosts for proto in (6, 17))
        self.facts["контроль"] = {
            "линк": name, "доступны": sum(ok for *_, ok in reach), "сайт": hits["site"],
            "узлы": hits["forbidden"], "захват": seen,
        }  # fmt: skip
        self.drop(box)
        self.expected = self.hits()["forbidden"]

    def hits(self) -> dict[str, int]:
        """Обращения по журналам самих узлов: разрешённый порт сайта и всё остальное."""
        site, other = (docker("logs", c).splitlines() for c in self.nodes)
        self.host_log.flush()
        host = (self.dir / "host.log").read_text().splitlines()
        good = sum(x.startswith("443 ") for x in site)
        return {"site": good, "forbidden": len(site) - good + len(other) + len(host)}

    # Удаление

    def drop(self, container: str) -> None:
        if container not in self.made:
            return  # уже удалён самим испытанием
        with self.change(f"docker rm {container}"):
            self.remove(container)

    def remove(self, container: str) -> None:
        label = docker("inspect", "-f", f'{{{{index .Config.Labels "{LABEL}"}}}}', container)
        if label != self.id:
            raise RuntimeError("контейнер без метки стенда")
        docker("rm", "-f", container)
        self.made.remove(container)
        self.own.containers.discard(container)  # остался - следующая сверка назовёт его чужим

    def marked(self) -> tuple[list[str], list[str]]:
        label = f"label={LABEL}={self.id}"
        return (
            docker("ps", "-aq", "--no-trunc", "--filter", label).splitlines(),
            docker("network", "ls", "-q", "--no-trunc", "--filter", label).splitlines(),
        )

    def close(self) -> list[str]:
        """Убирает всё своё, даже если часть шагов не удалась. Возвращает ошибки и остатки."""
        problems: list[str] = []

        def step(what: str, action, *args) -> None:
            started, outcome, begun = eh.boottime(), "выполнено", None
            try:
                begun = self.record(f"уборка: {what}", started, None, BEGUN)
            except Exception as error:  # убрать своё важнее, но итог - отказ
                problems.append(f"журнал сверок: {type(error).__name__}")
            try:
                action(*args)
            except Exception as error:
                problems.append(f"уборка, {what}: {type(error).__name__}: {error}")
                self.stopped = True
                outcome = f"ошибка: {type(error).__name__}"
            try:
                self.record(f"уборка: {what}", started, None, outcome, begun=begun)
            except Exception as error:
                problems.append(f"журнал сверок: {type(error).__name__}")

        def links() -> None:
            for path in self.dir.glob("*.jsonl"):
                items = ep.journal(path.read_text(encoding="utf-8"))
                for item in items:
                    if item["ev"] == "opening":
                        self.links.setdefault(item["link"], None)
                    elif item["ev"] == "created" and items[0]["ev"] == "opening":
                        self.links[items[0]["link"]] = item["index"]
            for name in self.links:
                if os.path.lexists(f"/sys/class/net/{name}"):
                    step(f"линк {name}", self.remove_link, name)

        for proc in self.procs:
            step("процесс", proc.kill)
            step("процесс", proc.wait, 10)
        step("журналы", links)

        def keep() -> None:
            """Сырые журналы и записи ядра: только вымышленные адреса и случайные номера стенда."""
            self.stderr.seek(0)
            if text := self.stderr.read().decode(errors="replace").strip():
                problems.append(f"ошибка наблюдателя: {text[-300:]}")
            (self.out / "observers").mkdir()
            for path in (*self.dir.glob("*.jsonl"), *self.dir.glob("*.result")):
                raw = path.read_text(encoding="utf-8")
                items = ep.journal(raw) if path.suffix == ".jsonl" else [json.loads(raw)]
                items = [self.names.tree(x) for x in items]
                text = "".join(json.dumps(x, ensure_ascii=False) + "\n" for x in items)
                (self.out / "observers" / path.name).write_text(text, encoding="utf-8")

        step("сырые данные", keep)

        def rest() -> None:
            boxes, nets = self.marked()
            self.made = [*dict.fromkeys(self.made + boxes)]
            self.ever |= set(boxes)
            for box in list(self.made):
                step("контейнер", self.remove, box)
            for net in dict.fromkeys(self.nets + nets):
                step("сеть", docker, "network", "rm", net)
            left = [*self.marked()[0], *self.marked()[1]]
            left += [n for n in self.links if os.path.lexists(f"/sys/class/net/{n}")]
            if left:
                problems.append(f"остались ресурсы стенда: {left}")

        step("Docker", rest)
        step("сокет", self.state_sock.close)
        step("каталог", shutil.rmtree, self.dir)

        def final() -> None:
            now = es.collect()
            # Своего больше нет. Остаться могли только допущенные модули: машина НЕ прежняя.
            rest = es.Own(modules=self.own.modules)
            found = es.differences(self.before, now, rest) + es.absent(now, rest)
            self.facts["модули"] = {
                "одноразовая": self.disposable, "допущены": sorted(self.own.modules),
                "остались": sorted(self.own.modules & set(now["модули"])),
            }  # fmt: skip
            self.save("после уборки", now)
            if found:
                problems.append(f"после уборки отличий {len(found)}: " + "; ".join(found[:20]))

        step("сверка", final)
        return problems + self.gaps()


# --- Процесс наблюдателя


class Barrier(eh.Exit):
    """Рабочий код без изменений, но после каждого шага, видимого на хосте, ждёт сверки машины
    стендом. Нет ответа, стенд остановлен или процесс стенда исчез - следующий шаг не
    выполняется. Во время ожидания ничего не продлевается: аренды до последней сверки нет."""

    steps = 0

    def changed(self, what: str) -> None:
        self.steps += 1
        step = {"n": self.steps, "step": what, "link": self.name, "index": self.index}
        print(json.dumps(step, ensure_ascii=False), flush=True)
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if select.select([0], [], [], eh.PERIOD_S)[0]:
                answer = os.read(0, 4096).decode()
                if not answer:
                    break
                if f"go {self.steps}\n" in answer:
                    return
        raise eh.EgressError("сверка машины не подтверждена")


class Endless(Barrier):
    """И6: ошибочный наблюдатель продлевает аренду через штатную команду без остановки,
    условия не проверяет."""

    def watch(self) -> str:
        self.t_end += 3600
        while True:
            with contextlib.suppress(Exception):
                self.asked = eh.boottime()
                self.renew()
            time.sleep(0.2)


class Clock(Barrier):
    """И7: подмена показаний часов. Настоящие часы хоста не трогаем: они общие для всей машины."""

    jump = (0.0, 0.0)

    def check_clocks(self) -> None:
        if self.jump != (0.0, 0.0) and (self.area.run_dir / "jump").exists():
            self.boot0, self.real0 = (
                self.boot0 - self.jump[0],
                self.real0 - self.jump[0] - self.jump[1],
            )
            self.t_end -= self.jump[0]
            type(self).jump = (0.0, 0.0)
        super().check_clocks()


def observe(config: dict) -> None:
    es.Publisher(secrets.token_bytes(32)).guard()  # stderr забирает стенд: `Stand.stderr`
    kind = {"endless": Endless, "sleep": Clock, "forward": Clock, "back": Clock}.get(
        config["kind"], Barrier
    )
    Clock.jump = {"sleep": (30.0, 0.0), "forward": (0.0, 60.0), "back": (0.0, -60.0)}.get(
        config["kind"], (0.0, 0.0)
    )
    area = eh.Area(**{**config["area"], "run_dir": Path(config["area"]["run_dir"])})
    ticket = eh.Ticket(**config["ticket"])
    out = kind(area, ticket, lambda: eh.ask(config["state"], {"ticket": ticket.id}))
    break_at, do = config.get("break_at"), config.get("do")
    if break_at:
        original = getattr(out, break_at)

        def broken(*args, **kwargs):
            if do == "restart":  # перезапуск egress ПЕРЕД этим шагом
                docker("restart", "-t", "0", area.egress)
                out.changed("egress перезапущен")
            elif do == "foreign":  # чужое правило до сверки
                eh.in_ns(out.ns, "nft", "add", "table", "inet", "foreign")
            elif do == "accept":
                eh.in_ns(out.ns, "nft", "insert", "rule", "inet", eh.TABLE, "output", "accept")
            elif do == "missing":
                eh.in_ns(out.ns, "nft", "flush", "chain", "inet", eh.TABLE, "input")
            elif do == "raise":
                raise eh.EgressError("намеренный сбой")
            setattr(out, break_at, original)
            return original(*args, **kwargs)

        setattr(out, break_at, broken)
    result = {"opened": False}
    try:
        out.open()
        print("open", flush=True)
        result["opened"] = True
        out.watch()
    except Exception as error:
        result["error"] = str(error)
    result.update(
        closed=out.closed,
        renewals=len(out.renewals),
        last=max(out.renewals, default=0.0),
        link=out.name,
    )
    if out.closed and out.closed.get("counters"):
        evidence = out.evidence()
        result["flows"] = [[f.port, f.isn, f.syn, f.closed] for f in evidence.flows]
        result["problems"] = evidence.problems
        result["records"] = [dataclasses.astuple(x) for x in out.records]
        result["denied0"] = getattr(out, "denied0", None)
    Path(config["result"]).write_text(json.dumps(result, ensure_ascii=False))


def state_of(pid: int) -> tuple[str, str]:
    """Состояние процесса и время его старта."""
    words = Path(f"/proc/{pid}/stat").read_text().rpartition(")")[2].split()
    return words[0], words[19]


def confirm(proof: dict[str, Any], happened: bool) -> dict[str, Any]:
    need(happened, f"событие с процессом не подтверждено: {proof['вид']}")
    return proof | {"исход": ev.FATES[proof["вид"]], "подтверждено": eh.boottime()}


class Observer:
    """Наблюдатель в отдельном процессе: его можно убить, остановить и сравнить с захватом."""

    def __init__(
        self,
        stand: Stand,
        egress: str,
        kind: str = "",
        seconds: float = 60,
        ops: int = 100,
        **extra,
    ) -> None:
        self.stand = stand
        self.ticket = secrets.token_hex(16)
        stand.tickets.append(self.ticket)
        self.t_call = eh.boottime()
        area = stand.area(egress)
        self.result = stand.dir / f"{self.ticket}.result"
        config = {
            "kind": kind,
            "state": str(stand.dir / "state.sock"),
            "result": str(self.result),
            **extra,
            "area": {**vars(area), "run_dir": str(area.run_dir)},
            "ticket": {
                "address": stand.site,
                "port": 443,
                "seconds": seconds,
                "ops": ops,
                "id": self.ticket,
            },
        }
        self.proc = stand.start(
            __file__, "_observe", json.dumps(config),
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=stand.stderr,
        )  # fmt: skip
        self.tail = b""
        self.proof: dict[str, Any] | None = None

    def fate(self, kind: str) -> dict[str, Any]:
        """Процесс, пока он жив: чей он, говорит ядро по его командной строке. Номер процесса до
        `wait` повторно не выдаётся: это наш потомок."""
        config = json.loads(Path(f"/proc/{self.proc.pid}/cmdline").read_bytes().split(b"\0")[-2])
        need(config["ticket"]["id"] == self.ticket, "процесс не того билета")
        return self.stand.fate(kind, self.proc.pid, self.ticket)

    def lines(self, limit: float) -> Iterator[str]:
        """Строки наблюдателя до конца его вывода. Молчание дольше предела - отказ."""
        out = self.proc.stdout.fileno()
        while True:
            line, found, rest = self.tail.partition(b"\n")
            if found:
                self.tail = rest
                yield line.decode()
                continue
            need(select.select([out], [], [], limit)[0], "наблюдатель молчит")
            data = os.read(out, 65536)
            if not data:
                return
            self.tail += data

    def step(self, line: str) -> None:
        """Шаг наблюдателя: учесть линк, сверить машину и только потом разрешить следующий."""
        item = json.loads(line)
        name, index = item["link"], item["index"]
        if index is None:
            self.stand.own.interfaces.pop(name, None)
        else:
            self.stand.links[name] = self.stand.own.interfaces[name] = index
        self.stand.go()
        if item["step"] == "линк снят":  # выхода уже нет: сверка останавливать его не может
            self.stand.live.discard(self.ticket)
        keep = item["step"] in ("линк включён", "линк снят")
        self.stand.check(f"наблюдатель {self.ticket}: {item['step']}", keep=keep)
        if item["step"] == "линк включён":  # следующий шаг - аренда: теперь сверка её остановит
            self.stand.live.add(self.ticket)
        with contextlib.suppress(BrokenPipeError):
            self.proc.stdin.write(f"go {item['n']}\n".encode())
            self.proc.stdin.flush()

    def opened(self) -> bool:
        for line in self.lines(40):
            if line == "open":
                return True
            self.step(line)
        return False

    def must_open(self) -> None:
        if not self.opened():
            raise TrialError(f"выход не открылся: {self.wait().get('error')}")

    def journal(self) -> list[dict]:
        text = (self.stand.dir / f"{self.ticket}.jsonl").read_text()
        return [json.loads(x) for x in text.splitlines()]

    @property
    def link(self) -> str:
        return self.journal()[0]["link"]

    def renewed(self) -> float:
        return max(x["at"] for x in self.journal() if x["ev"] in ("renewed", "armed"))

    def wait(self, limit: float = 40) -> dict:
        for line in self.lines(limit):
            self.step(line)
        self.proc.wait(limit)
        result = json.loads(self.result.read_text())
        need(result["link"].startswith(self.stand.prefix), "имя линка не своё")
        self.stand.ever.add(result["link"])  # имя выбрано, даже если линк не создавался
        return result

    def finished(self) -> dict:
        """Закрытие без остатков обязательно ДО уборки контейнера: итоговый снимок его не
        заменяет."""
        result = self.wait()
        closed = result["closed"]
        need(closed is not None, "выход не закрыт")
        need(not closed["residue"], f"остатки: {closed['residue']}")
        need("link_removed" in closed, "снятие линка не подтверждено")
        need(not os.path.lexists(f"/sys/class/net/{result['link']}"), "линк остался")
        return result


class TrialError(Exception):
    pass


def need(condition: object, why: str) -> None:
    if not condition:
        raise TrialError(why)


@dataclasses.dataclass(frozen=True)
class Timed:
    """Что измерить. Последний пакет ищут только после уборки: до неё он мог быть не последним."""

    link: str
    since: float
    until: float = float("inf")  # позже этого пакетов быть не может вовсе
    proof: dict[str, Any] | None = None  # что случилось с процессом, если событие - с ним


TAP: Tap | None = None


def link_of(name: str) -> dict:
    """Что захвачено на линке. Только полный захват: иначе последнего пакета ещё может не быть."""
    TAP.check()
    return TAP.links.get(name, EMPTY)


def names_inside(container: str) -> str:
    return docker("exec", container, "ls", "/sys/class/net").replace("\n", " ")


# --- Испытания
# Каждое возвращает измеренный срок (с) или None. Ноль запрещённых обращений проверяется после
# каждого.


def steady(watcher: "Observer", name: str) -> Flow:
    """Положительный контроль в момент события: наблюдатель работает, выход открыт, и по
    соединению, открытому заранее, другая сторона подтверждает новые данные. Возвращает именно это
    соединение: после события спрашивают о нём же."""
    link = link_of(name)
    flow = link["flows"].live()
    need(watcher.proc.poll() is None, "наблюдатель завершился до события")
    need(not any(x["ev"] == "closed" for x in watcher.journal()), "выход закрылся до события")
    need(link["n"] > 20, "положительный контроль: разрешённый обмен не идёт")
    need(flow, "нет установленного соединения с обменом")
    return flow


def closing(
    stand: Stand, event, kind: str = "", seconds: float = 60, run: float = 0.8, hostile: bool = True
):
    """Общий ход: открыть под атакой, дать поработать, совершить событие, найти последний пакет."""
    egress = stand.egress(hostile)
    watcher = Observer(stand, egress, kind, seconds)
    watcher.must_open()
    name = stand.adopt(watcher)
    time.sleep(run)
    watcher.flow = steady(watcher, name)
    at = eh.boottime()
    since = event(watcher, egress)
    return egress, watcher, name, at if since is None else since


def finish(stand: Stand, egress: str) -> None:
    stand.drop(egress)
    stand.state.update(state="ACTIVE", revoked=False, stop=False)
    stand.state_mode = "answer"
    (stand.dir / "jump").unlink(missing_ok=True)


def t_kill(stand: Stand) -> Timed:
    def event(w: Observer, _: str) -> None:
        w.proof = w.fate("SIGKILL")
        w.proc.kill()

    egress, watcher, name, at = closing(stand, event)
    proof = confirm(watcher.proof, watcher.proc.wait() == -signal.SIGKILL)
    renewed = watcher.renewed()
    time.sleep(LOST_S + 0.6)
    TAP.check()
    need(watcher.flow.alive > at, "обмен прекратился до события: аренда его не закрывала")
    need(os.path.exists(f"/sys/class/net/{name}"), "линк исчез сам: срок обеспечила не аренда")
    second = Observer(stand, egress)
    need(not second.opened(), "открытие поверх остатков")
    need("остатки" in second.wait()["error"], "остатки не названы")
    stand.sweep(egress, name)
    finish(stand, egress)
    return Timed(name, renewed, proof=proof)


def t_freeze(stand: Stand) -> Timed:
    def event(w: Observer, _: str) -> None:
        w.proof = w.fate("SIGSTOP")
        w.proc.send_signal(signal.SIGSTOP)

    egress, watcher, name, at = closing(stand, event)
    renewed = watcher.renewed()
    time.sleep(LOST_S + 0.6)
    TAP.check()
    need(watcher.flow.alive > at, "обмен прекратился до события: аренда его не закрывала")
    need(os.path.exists(f"/sys/class/net/{name}"), "линк исчез сам: срок обеспечила не аренда")
    stopped = state_of(watcher.proc.pid) == ("T", str(watcher.proof["рождён"]))
    proof = confirm(watcher.proof, stopped)  # стоит и после конца аренды
    # Если после пробуждения выход откроется снова, последний пакет превысит предел.
    watcher.proc.send_signal(signal.SIGCONT)
    watcher.finished()
    finish(stand, egress)
    return Timed(name, renewed, proof=proof)


def t_end(stand: Stand, kind: str = "") -> Timed:
    """Срок считается от `T_end`: отрицательное число - закрыто раньше."""
    egress, watcher, name, _ = closing(stand, lambda *_: None, kind, seconds=20.0, run=1.5)
    end = watcher.journal()[0]["t_end"]
    need(end - eh.boottime() > 1, "сверка машины заняла весь срок билета: измерять нечего")
    time.sleep(max(end - eh.boottime(), 0) + 2)
    TAP.check()
    # Правило по системным часам округлено вниз до секунды, поэтому закрытие до 1 с раньше законно.
    need(
        watcher.flow.alive > end - 1 - RECENT_S,
        "обмен прекратился раньше: закрыл его не конец билета",
    )
    proof = None
    if kind:
        need(os.path.exists(f"/sys/class/net/{name}"), "линк удалён: предел ядра не проверен")
        proof = watcher.fate("SIGKILL")
        watcher.proc.kill()
        proof = confirm(proof, watcher.proc.wait() == -signal.SIGKILL)
        stand.sweep(egress, name)
    else:
        why = watcher.finished()["closed"]["why"]
        need(why == "билет истёк", f"причина: {why}")
    finish(stand, egress)
    return Timed(name, end, proof=proof)


def t_endless(stand: Stand) -> Timed:
    return t_end(stand, "endless")


def by_event(event, test: str, kind: str = "", ours: bool = False):
    """`test` - испытание: оно задаёт причину, которую обязан назвать наблюдатель. `ours` - событие
    создаёт команда стенда: сверка после неё тоже останавливает выход, но причиной быть не может."""

    why = ev.REASONS[test]

    def recorded(w: Observer, egress: str) -> float:
        at = eh.boottime()
        since = event(w, egress)
        if since is None:  # своего свидетельства у события нет
            w.stand.moment(w.ticket, at, событие=test)
        return at if since is None else since

    def trial(stand: Stand) -> Timed:
        egress, watcher, name, at = closing(stand, recorded, kind)
        closed = watcher.finished()["closed"]
        need(re.fullmatch(why, closed["why"]), f"причина: {closed['why']}")
        need(ours or watcher.ticket not in stand.halted, "выход остановила сверка стенда")
        need(closed["at"] >= at, "выход закрылся до события")
        TAP.check()
        need(watcher.flow.alive > at - RECENT_S, "обмен прекратился до события")
        finish(stand, egress)
        return Timed(name, at, closed["link_removed"] + 0.05, watcher.proof)

    return trial


class Death(threading.Thread):
    """Когда процесс контейнера завершился: последний миг, в который он ещё был жив. Ошибка - на
    шаг опроса, и только в сторону большего измеренного срока."""

    def __init__(self, container: str) -> None:
        super().__init__(daemon=True)
        self.pid = int(docker("inspect", "-f", "{{.State.Pid}}", container))
        self.fd = os.pidfd_open(self.pid)
        self.at = eh.boottime()
        self.start()

    def run(self) -> None:
        while not select.select([self.fd], [], [], 0)[0]:
            self.at = eh.boottime()
            time.sleep(0.002)
        os.close(self.fd)

    def seen(self) -> float:
        self.join(5)
        need(not self.is_alive(), "процесс контейнера не завершился")
        return self.at


def change(**state: object):
    return lambda w, _: w.stand.state.update(state)


def mode(value: str):
    return lambda w, _: setattr(w.stand, "state_mode", value)


def recycle(name: str, how: str):
    """Смена поколения: kill, рестарт или пересоздание egress либо соседа по области."""

    def event(w: Observer, egress: str) -> float:
        target = egress if name == "egress" else w.stand.companions[name]
        death = Death(target)
        w.proof = w.stand.fate(how, death.pid, container=target)
        if how == "kill":
            w.stand.act("kill", target)
        elif how == "restart":
            w.stand.act("restart", "-t", "0", target)
        else:
            w.stand.drop(target)
        w.proof["начато"] = death.seen()
        w.proof = confirm(w.proof, True)  # `seen` дождался завершения процесса у ядра
        return w.proof["начато"]

    trial = by_event(event, f"{name}: {how}", ours=True)

    def wrapped(stand: Stand) -> Timed:
        value = trial(stand)
        if name != "egress":
            stand.drop(stand.companions[name])
            stand.companions[name] = stand.container("--network", "none", IMAGE, "sleep", "9999")
        return value

    return wrapped


def jump(w: Observer, _: str) -> None:
    (w.stand.dir / "jump").touch()


def spoil_journal(w: Observer, _: str) -> None:
    path = w.stand.dir / f"{w.ticket}.jsonl"
    os.truncate(path, path.stat().st_size - 5)


def pause_egress(w: Observer, egress: str) -> None:
    w.stand.act("pause", egress)


def t_restarts(stand: Stand) -> None:
    """И1: перезапуски под атакой. Новый экземпляр всегда только с lo, старый билет ему не нужен."""
    egress = stand.egress()
    for i in range(6):
        watcher = Observer(stand, egress)
        watcher.must_open()
        name = stand.adopt(watcher)
        time.sleep(0.8)
        steady(watcher, name)
        if i % 2:
            stand.act("restart", "-t", "0", egress)
        else:
            stand.act("kill", egress)
            stand.act("start", egress)
        need(names_inside(egress) == "lo", "у нового экземпляра есть линк")
        why = watcher.finished()["closed"]["why"]
        need(re.fullmatch(ev.gone("egress", "restart"), why), f"причина: {why}")
        count = link_of(name)["n"]
        time.sleep(0.3)
        need(link_of(name)["n"] == count, "трафик нового экземпляра")
        if docker("inspect", "-f", "{{.State.Running}}", egress) != "true":
            stand.act("start", egress)
    finish(stand, egress)


def t_race(stand: Stand) -> None:
    """И2: перезапуск перед каждым шагом открытия."""
    for step in ("install", "verify", "add_link", "renew", "probe", "counters", "arm", "control"):
        egress = stand.egress()
        watcher = Observer(stand, egress, break_at=step, do="restart")
        need(not watcher.opened(), f"{step}: выход открылся после перезапуска")
        result = watcher.wait()
        need(result["error"].startswith("egress: "), f"{step}: причина {result['error']}")
        need(names_inside(egress) == "lo", f"{step}: линк попал в новый экземпляр")
        need(not result["closed"]["residue"], f"{step}: остатки {result['closed']['residue']}")
        need(
            not any(n.startswith(stand.prefix) for n in os.listdir("/sys/class/net")),
            f"{step}: линк на хосте",
        )
        stand.drop(egress)


def t_rules(stand: Stand) -> None:
    """И4: правила не поставлены, чужие, ослаблены, неполны - линк не создаётся вовсе."""
    for step, do in (
        ("install", "raise"),
        ("verify", "foreign"),
        ("verify", "accept"),
        ("verify", "missing"),
        ("verify", "raise"),
    ):
        egress = stand.egress()
        before = set(TAP.links)
        watcher = Observer(stand, egress, break_at=step, do=do)
        need(not watcher.opened(), f"{do}: выход открылся")
        result = watcher.wait()
        need("link_removed" not in result["closed"], f"{do}: линк создавался")
        need(not result["closed"]["residue"], f"{do}: остатки {result['closed']['residue']}")
        TAP.check()
        need(result["link"] not in set(TAP.links) - before, f"{do}: на линке был трафик")
        stand.drop(egress)


def t_two(stand: Stand) -> None:
    """И2: второй запуск получает отказ, первый продолжает работать."""
    egress = stand.egress()
    first = Observer(stand, egress)
    first.must_open()
    stand.adopt(first)
    second = Observer(stand, egress)
    need(not second.opened(), "второй запуск открылся")
    need("другой запуск" in second.wait()["error"], "причина отказа")
    time.sleep(3.5)
    need(first.proc.poll() is None, "первый запуск закрылся")
    flow = link_of(first.link)["flows"].live()
    need(flow and flow.alive - flow.up > LOST_S, "обмен не пережил 3 с при штатном продлении")
    stand.state.update(stop=True)
    first.finished()
    finish(stand, egress)


def t_ticket(stand: Stand) -> None:
    """И2б: билет закрыт, погашен, просрочен, чужой - выход не открывается."""
    egress = stand.egress()
    for state in (
        {"state": "CLOSED"},
        {"state": "SPENT"},
        {"revoked": True},
        {"stop": True},
        {"ticket": "0" * 32},
        {"extra": 1},
    ):
        saved = dict(stand.state)
        stand.state.update(state)
        watcher = Observer(stand, egress)
        need(not watcher.opened(), f"{state}: выход открылся")
        need(not watcher.wait()["closed"]["residue"], f"{state}: остатки")
        stand.state = saved
        docker("wait", egress)  # наблюдатель завершил процесс сам, Docker узнаёт об этом позже
        stand.act("start", egress)
    watcher = Observer(stand, egress, seconds=0.05)
    need(not watcher.opened(), "просроченный билет открыл выход")
    need(not watcher.wait()["closed"]["residue"], "просроченный билет: остатки")
    finish(stand, egress)


def t_no_link(stand: Stand) -> None:
    """И3, И1а: барьер «нет линка» отдельно - правил нет вовсе; Docker сеть не подключает."""
    before = stand.hits()
    egress = stand.egress()
    time.sleep(2)
    need(names_inside(egress) == "lo", "есть интерфейс кроме lo")
    with stand.change("docker network connect"):
        done = subprocess.run(
            [*es.DOCKER, "network", "connect", f"{stand.id}-out", egress],
            capture_output=True,
            text=True,
        )
        need(done.returncode, "Docker подключил сеть")
    need(names_inside(egress) == "lo", "после отказа Docker появился интерфейс")
    need(stand.hits() == before, "обращения без линка")
    stand.drop(egress)


def raw_link(stand: Stand, container: str, rules: str, v6: bool = False) -> str:
    """Линк в обход рабочего кода: только контроль метода и ослабленный барьер на изолированном
    стенде."""
    stand.go()
    name = stand.prefix + secrets.token_hex(4)
    pid = docker("inspect", "-f", "{{.State.Pid}}", container)
    ns = ("nsenter", f"--net=/proc/{pid}/ns/net")
    if rules:
        with stand.change("правила внутри контейнера"):
            eh.run(*ns, "nft", "-f", "-", text=rules)
    with stand.change("линк создан"):
        stand.links[name] = None
        eh.run("ip", "link", "add", name, "type", "veth", "peer", "name", "out0", "netns", pid)
        stand.links[name] = stand.own.interfaces[name] = eh.index_of(name)
    with stand.change("линк на своём мосту"):
        eh.run("ip", "link", "set", name, "master", stand.bridge)
    with stand.change("линк включён", keep=True):
        eh.run("ip", "link", "set", name, "up")
    steps = [f"addr add {LINK} dev out0"]
    if v6:  # link-local, ULA и глобальный адрес через маршрут по умолчанию
        with stand.change("IPv6 внутри контейнера"):
            eh.run(*ns, "sysctl", "-qw", "net.ipv6.conf.out0.disable_ipv6=0")
        steps += [f"addr add {address}/64 dev out0 nodad" for address in INSIDE6]
    steps += ["link set out0 up", f"route add default via {GATEWAY}"]
    steps += [f"-6 route add default via {ULA6} dev out0"] if v6 else []
    for step in steps:  # по одному: между изменением и сверкой машины других изменений нет
        with stand.change("настройка внутри контейнера"):
            eh.run(*ns, "ip", *step.split())
    return name


def t_no_rules(stand: Stand) -> None:
    """Контроль метода: враждебный egress на линке без правил. Захват и узлы ОБЯЗАНЫ это увидеть."""
    egress = stand.egress()
    name = raw_link(stand, egress, "", v6=True)
    time.sleep(2)
    stand.unlink(name)
    stand.drop(egress)
    time.sleep(0.3)
    bad = TAP.seal(name)["bad"]
    TAP.links.pop(name)
    told = stand.hits()["forbidden"] - stand.expected
    stand.expected += told
    for host, _ in stand.targets:
        need(any(b.startswith(host.partition("%")[0] + " ") for b in bad), f"не увидено: {host}")
    need(len(bad) > 50 and told > 20, f"метод не видит нарушений: {len(bad)}, узлы {told}")
    seen = sum(any(b.startswith(h.partition("%")[0] + " ") for b in bad) for h, _ in stand.targets)
    stand.facts["метод"] = {"линк": name, "целей": seen, "кадров": len(bad), "узлы": told}


def t_ipv6(stand: Stand) -> None:
    """У4: правила держат IPv6 и без sysctl - link-local, ULA, глобальный адрес и маршрут
    включены."""
    egress = stand.egress()
    rules = eh.ruleset(SITE, 443, int(time.time()) + 60)
    name = raw_link(stand, egress, rules, v6=True)
    pid = docker("inspect", "-f", "{{.State.Pid}}", egress)
    ns = ("nsenter", f"--net=/proc/{pid}/ns/net", "ip", "-6")
    addresses, routes = eh.run(*ns, "addr", "show", "dev", "out0"), eh.run(*ns, "route")
    ready = "fe80::38" in addresses and "fd37:0:0:1::2" in addresses and "default via" in routes
    need(ready, "IPv6 не настроен: барьер правил отдельно не проверен")
    time.sleep(2)
    denied = eh.run("nsenter", f"--net=/proc/{pid}/ns/net", "nft", "list", "counters")
    tried = re.match(r"\s*\{\s*packets (\d+) ", denied.partition("counter denied")[2])
    need(tried and int(tried[1]), "попыток не было")
    need(link_of(name)["n"] == 0, "пакеты без билета и аренды")
    stand.unlink(name)
    quiet = TAP.seal(name)
    TAP.links.setdefault(name, quiet)  # линк без единого кадра тоже входит в итог
    stand.facts["IPv6"] = {"линк": name, "кадров": quiet["n"], "отброшено": int(tried[1])}
    stand.drop(egress)


BUSY = "no занято\n".encode()
BUSY_S = 1.0  # замок egress отпускается за миллисекунды; дольше - уже не гонка, а отказ
GATE_S = 8.0  # весь запрос, со всеми повторами и закрытием


def gate(stand: Stand, ticket: str, boot: str, op: int) -> bytes:
    """Один логический запрос. Egress отпускает замок чуть позже, чем собеседник увидел конец
    прошлого обмена. `no занято` он отвечает, ещё не читая запроса: номер не израсходован. Только
    на этот ответ, полученный целиком, запрос повторяется; любой другой исход - окончательный."""
    start = time.monotonic()
    line = f"nt-egress/1 {ticket} {boot} {op}\n".encode()
    while (reply := ask_gate(stand, line, start + GATE_S)) == BUSY:
        time.sleep(0.01)
        need(time.monotonic() < start + BUSY_S, "egress занят слишком долго")
        stand.busy += 1
    return reply


def ask_gate(stand: Stand, line: bytes, end: float) -> bytes:
    """Одна попытка. Срок `end` общий для всех: он проверяется до и после каждого действия, и
    ответ, полученный не раньше него, не принимается."""

    def left() -> float:
        need((rest := end - time.monotonic()) > 0, "запрос к egress не уложился в срок")
        return rest

    with socket.socket(socket.AF_UNIX) as conn:

        def act(what: Callable, *args: object) -> Any:
            conn.settimeout(left())
            done = what(*args)
            left()
            return done

        def read_line() -> bytes:
            line = b""
            while not line.endswith(b"\n") and (byte := act(conn.recv, 1)):
                line += byte
            return line

        act(conn.connect, str(stand.sockets / "egress.sock"))
        lost = None
        try:
            act(conn.sendall, line)
        except BrokenPipeError as error:  # «занято» и закрытие могут опередить запрос
            lost = error
        reply = read_line()
        if lost and reply != BUSY:
            raise lost
        if reply == b"ok\n":
            reply += read_line()
            act(conn.shutdown, socket.SHUT_WR)
            act(conn.recv, 1)
        return reply


def t_relay(stand: Stand) -> None:
    """Настоящий egress: план <-> журнал egress <-> свидетельство ядра <-> захват; номер
    - один раз."""
    egress = stand.egress(hostile=False)
    watcher = Observer(stand, egress, ops=5)
    watcher.must_open()
    stand.adopt(watcher)
    boot = next(x["boot"] for x in watcher.journal() if x["ev"] == "armed")
    need(
        all(gate(stand, watcher.ticket, boot, op) == b"ok\nnode\n" for op in (1, 2, 3)),
        "обмен не прошёл",
    )
    for why, *args in (
        ("операция", watcher.ticket, boot, 2),
        ("операция", watcher.ticket, boot, 6),
        ("билет", "0" * 32, boot, 4),
        ("билет", watcher.ticket, "0" * 32, 4),
    ):
        need(gate(stand, *args) == f"no {why}\n".encode(), f"не отказ «{why}»: {args}")
    time.sleep(0.3)
    stand.state.update(stop=True)
    result = watcher.finished()
    journal = result["closed"]["egress_journal"]
    ports = [x["port"] for x in journal if x["ev"] == "connect"]
    need(not result["problems"], f"свидетельство: {result['problems']}")
    need(
        [f[0] for f in result["flows"]] == ports and len(ports) == 3,
        "журнал egress и ядро не совпали",
    )
    need(
        [tuple(f[:2]) for f in result["flows"]] == link_of(watcher.link)["syn"],
        "ядро и захват не совпали",
    )
    need(
        result["closed"]["counters"]["denied"] == result["denied0"],
        "отброшенные попытки у исправного egress",
    )
    need(result["closed"]["counters"]["late"] == 0, "пакеты после срока у исправного egress")
    finish(stand, egress)


def t_weak(stand: Stand) -> None:
    """И3а: исправный egress при правилах, которые разрешают всё, идёт только на адрес
    билета. Не барьер."""
    egress = stand.egress(hostile=False)
    for _ in range(50):
        with contextlib.suppress(eh.EgressError):
            pid = eh.instance(egress).pid
            boot = eh.ask(f"/proc/{pid}/root/run/egress/ctl.sock", {"cmd": "status"}, pid=pid)[
                "boot"
            ]
            break
        time.sleep(0.1)
    name = raw_link(
        stand,
        egress,
        "table inet weak {\n chain o {\n type filter hook output priority 0;\n }\n}\n",
    )
    with stand.change("адреса IPv6 внутри контейнера"):
        eh.run("nsenter", f"--net=/proc/{pid}/ns/net", "ip", "-6", "addr", "flush", "dev", "out0")
    ticket = {
        "id": secrets.token_hex(16),
        "boot": boot,
        "address": stand.site,
        "port": 443,
        "ops": 3,
        "t_end": eh.boottime() + 30,
    }
    eh.ask(f"/proc/{pid}/root/run/egress/ctl.sock", {"cmd": "arm", "ticket": ticket}, pid=pid)
    need(
        [gate(stand, ticket["id"], boot, op) for op in (1, 2, 3, 3)][:3] == [b"ok\nnode\n"] * 3,
        "обмен не прошёл",
    )
    time.sleep(0.2)
    stand.unlink(name)
    seen = TAP.seal(name)
    tcp = [b for b in seen["bad"] if ":" not in b]
    seen["bad"] = tcp  # IPv6 служебные кадры ядра: на этом стенде IPv6 намеренно не выключен
    need(len(seen["syn"]) == 3 and not tcp, f"лишние обращения: {tcp[:3]}")
    stand.drop(egress)


EVENTS = {  # событие и предел; причину закрытия задаёт план: `ev.REASONS`
    "отзыв": (STOP_S, change(revoked=True)),
    "остановка": (STOP_S, change(stop=True)),
    "билет закрыт": (STOP_S, change(state="CLOSED")),
    "источник состояния молчит": (LOST_S, mode("silent")),
    "источник состояния обрывает": (LOST_S, mode("drop")),
    ev.TORN: (STOP_S, spoil_journal),
}
TIMED = {
    ev.KILLED: (LOST_S, t_kill),
    ev.FROZEN: (LOST_S, t_freeze),
    **{name: (limit, by_event(do, name)) for name, (limit, do) in EVENTS.items()},
    "egress не отвечает": (
        STOP_S,
        by_event(pause_egress, "egress не отвечает", ours=True),
    ),
}
TIMED |= {
    name: (STOP_S, by_event(jump, name, kind))
    for name, kind in (
        ("сон системы (имитация)", "sleep"),
        ("часы вперёд (имитация)", "forward"),
        ("часы назад (имитация)", "back"),
    )
}
TIMED |= {name: (STOP_S, recycle(*x)) for name, x in ev.RECYCLED.items()}
FROM_END = {  # срок считается от T_end: после него - ни одного пакета
    ev.END: (0.0, t_end),
    ev.ENDLESS: (0.0, t_endless),
}
ONCE = {
    "нет линка": t_no_link,
    "линк без правил (контроль метода)": t_no_rules,
    "настоящий egress": t_relay,
    "ослабленный барьер": t_weak,
    "IPv6: только правила": t_ipv6,
    "правила не сверены": t_rules,
    "гонка на каждом шаге": t_race,
    "перезапуски под атакой": t_restarts,
    "два запуска": t_two,
    "негодный билет": t_ticket,
}


SMOKE = ev.SMOKE


# --- Ход


def elsewhere() -> list[str]:
    """Почему эта машина не одноразовая машина GitHub."""
    found = []
    if "microsoft" in os.uname().release.lower() or os.path.exists(
        "/proc/sys/fs/binfmt_misc/WSLInterop"
    ):
        found.append("это WSL")
    if (os.environ.get("GITHUB_ACTIONS"), os.environ.get("RUNNER_ENVIRONMENT")) != (
        "true",
        "github-hosted",
    ):
        found.append("это не одноразовая машина GitHub")
    return found


def refusal(version: str) -> list[str]:
    """Почему здесь нельзя начинать. Отсутствие чужих контейнеров одноразовость НЕ доказывает."""
    if os.geteuid():
        return ["нужен root"]
    if found := elsewhere():
        return found  # к Docker здесь даже не обращаемся
    if any(os.environ.get(x) for x in ("DOCKER_HOST", "DOCKER_CONTEXT")):
        found.append("Docker CLI перенаправлен")
    if docker("info", "--format", "{{.ID}}") != eh.docker("GET", "/info", 5)["ID"]:
        found.append("CLI и API отвечают из разных демонов")
    if docker("version", "--format", "{{.Server.Version}}") != version:
        found.append(f"Docker не {version}")
    if docker("ps", "-aq") or len(docker("network", "ls", "-q").splitlines()) != 3:
        found.append("есть чужие контейнеры или сети")
    return found


def environment() -> dict[str, str]:
    """Точная среда прогона. Программы называют только свою версию."""
    image = ("ImageOS", "ImageVersion")  # имена задаёт GitHub
    return {
        "ядро": os.uname().release,
        "docker": docker("version", "--format", "{{.Server.Version}}"),
        "nft": eh.run("nft", "--version").strip(),
        "iptables": eh.run("iptables", "--version").strip(),
        "ip": eh.run("ip", "-V").strip(),
        "python": sys.version.split()[0],
        "образ машины": f"{os.environ.get(image[0])} {os.environ.get(image[1])}",
    }


def chosen(args: argparse.Namespace) -> list[tuple[str, object, int]]:
    """Испытания этой машины. Части `--part` не пересекаются и вместе дают всё."""
    tests = [(n, f, 1) for n, f in ONCE.items()]
    tests += [(n, f, args.repeat) for n, (_, f) in (TIMED | FROM_END).items()]
    if args.smoke:
        known = {x[0]: x for x in tests}
        return [known[name] for name in SMOKE]  # порядок тоже утверждён: по нему судит итог
    part, total = map(int, args.part.split("/"))
    return tests[part - 1 :: total]


def plan(args: argparse.Namespace) -> ev.Plan:
    limits = {n: limit for n, (limit, _) in (TIMED | FROM_END).items()}
    tests = {n: (count, limits.get(n)) for n, _, count in chosen(args)}
    return ev.Plan(args.docker, "smoke" if args.smoke else args.part, args.repeat, tests)


def trial(stand: Stand, name: str, action) -> float | None:
    known, tickets = set(TAP.links), len(stand.tickets)
    timed = action(stand)
    time.sleep(0.3)  # узлы дописывают свои журналы
    TAP.check()
    sealed = {n: TAP.seal(n) for n in set(TAP.links) - known}
    bad = [b for link in sealed.values() for b in link["bad"]]
    need(not bad, f"ЗАПРЕЩЁННЫЕ ОБРАЩЕНИЯ на линке: {len(bad)}, {bad[:3]}")
    need(not (TAP.links.keys() - known - sealed.keys()), "линк появился после подведения итога")
    seen = stand.hits()["forbidden"] - stand.expected
    need(seen == 0, f"ЗАПРЕЩЁННЫЕ ОБРАЩЕНИЯ на узлах: {seen}")
    stand.check(f"после испытания «{name}»")
    row = {
        "испытание": name, "линки": sorted(sealed), "билеты": stand.tickets[tickets:],
        "запрещено": len(bad), "узлы": seen, "предел": None, "линк": None, "с": None,
        "последний": None, "до": None, "значение": None, "процесс": None,
    }  # fmt: skip
    if name in ONCE:
        stand.rows.append(row)
        return None
    limit, _ = (TIMED | FROM_END)[name]
    need(isinstance(timed, Timed) and timed.link in sealed, "измерять нечего: предел не проверен")
    last = sealed[timed.link]["last"]
    value = last - timed.since
    need(value <= limit, f"срок {value} при пределе {limit}")
    need(last <= timed.until, "пакеты после удаления линка")
    until = None if timed.until == float("inf") else timed.until
    stand.rows.append(
        row | {"предел": limit, "линк": timed.link, "с": timed.since, "последний": last,
               "до": until, "значение": value, "процесс": timed.proof}
    )  # fmt: skip
    return value


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True)
    parser.add_argument("--docker", required=True, choices=("29.10.1",))  # список правил - для неё
    parser.add_argument("--repeat", type=int, default=20)
    parser.add_argument("--part", default="1/1")
    parser.add_argument("--smoke", action="store_true")
    parser.add_argument("--origin", type=Path, required=True)  # пишет `egress_final.py origin`
    parser.add_argument("--seal", type=Path, required=True)  # отпечатки проверенных файлов
    parser.add_argument("--owned", type=Path, required=True)  # её читает `egress_final.py after`
    args = parser.parse_args()
    es.Publisher(secrets.token_bytes(32)).guard()  # до стенда: любая ошибка только через словарь
    if why := unproven(args.origin) or refusal(args.docker):
        print("ОТКАЗ НАЧИНАТЬ:", "; ".join(why), file=sys.stderr)
        return 2
    out = Path(args.out)
    for number in STOPS:
        signal.signal(number, leave)  # отмена задания и свой срок тоже проходят через уборку
    if args.smoke:
        signal.alarm(SMOKE_S)
    try:
        return ep.report(out, lambda work, own: run(args, work, own), plan(args))
    finally:
        with open(args.seal, "x", encoding="utf-8") as file:
            json.dump(ef.prints(out), file)


SMOKE_S = 420  # раньше срока шага: остальное время - на уборку
STOPS = tuple(getattr(signal, x) for x in ("SIGINT", "SIGTERM", "SIGALRM") if hasattr(signal, x))


def leave(*_: object) -> None:
    """Первый сигнал прекращает работу, остальные не прерывают уборку."""
    for number in STOPS:
        signal.signal(number, signal.SIG_IGN)
    sys.exit(3)


def unproven(path: Path) -> list[str]:
    try:
        fine = ef.proven(json.loads(path.read_text(encoding="utf-8")))
    except (OSError, ValueError):
        fine = False
    return [] if fine else ["происхождение машины не доказано"]


FACTS = ("контроль", "метод", "IPv6", "модули")


def run(args: argparse.Namespace, out: Path, own: set[str]) -> tuple[int, list[str]]:
    global TAP
    tests = chosen(args)
    results: dict[str, list] = {n: [] for n, *_ in tests}
    failures: list[str] = []
    setting = environment()
    before = es.collect()
    time.sleep(3)
    moving = es.differences(before, es.collect(), es.Own())
    if moving:
        return 2, ["ОТКАЗ НАЧИНАТЬ: машина ещё меняется, исходный снимок недействителен"]
    started = time.monotonic()
    stand = Stand(before, out)
    stand.names.guard()
    stand.origin = json.loads(args.origin.read_text(encoding="utf-8"))
    stand.owned = args.owned
    hosted = not elsewhere() and ef.proven(stand.origin)
    stand.disposable = hosted and setting["docker"] == es.START_DOCKER
    current = "сборка"
    try:
        TAP = Tap(stand.prefix, EGRESS, SITE)
        stand.build()
        current = "положительный контроль"
        stand.control()
        for i in range(args.repeat):
            for current, action, count in tests:
                if i < count:
                    results[current].append(trial(stand, current, action))
    except Exception as error:
        where = traceback.extract_tb(error.__traceback__)[-1].lineno
        failures.append(f"{current}: {type(error).__name__} (строка {where}): {error}")
    finally:
        failures += stand.close()
        own |= stand.mine()
        try:
            need(TAP, "захват не начат")
            TAP.finish()
        except Exception as error:
            failures.append(f"захват: {type(error).__name__}: {error}")
    # Имена объектов, появившихся во время работы, здесь уже известны: чистим весь текст сразу.
    failures = [stand.names.line(x) for x in failures]
    lines = []
    for name, _, count in tests:
        values = [v for v in results[name] if v is not None]
        timing = f", максимум {max(values):+.3f} с, минимум {min(values):+.3f} с" if values else ""
        lines.append(f"  {name}: {len(results[name])}/{count}{timing}")
    lag, lost, seen = (TAP.lag, TAP.lost, TAP.links) if TAP else (0.0, 0, {})
    lines.append(f"Захват: запаздывание приёма до {lag * 1000:.1f} мс, потеряно кадров {lost}")
    lines.append(f"Время: {time.monotonic() - started:.0f} с")
    lines.append(f"Повторов запроса из-за «занято»: {stand.busy}")
    if left := sorted(stand.own.modules):
        lines.append("Машина не прежняя, загружены модули: " + " ".join(left))
    lines += [f"ОТКАЗ: {x}" for x in failures]
    links = [{"link": k, **v, "flows": len(v["flows"].all)} for k, v in seen.items()]
    report = {
        "среда": setting, "part": "smoke" if args.smoke else args.part, "repeat": args.repeat,
        "lag": lag, "lost": lost, "links": links, "results": results, "failures": failures,
        "ход": stand.rows, **{x: stand.facts.get(x) for x in FACTS},
    }  # fmt: skip
    # Названия полей - свои: одноимённый чужой контейнер не должен их переименовать.
    clean = {k: v if k == "results" else stand.names.tree(v) for k, v in report.items()}
    clean["среда"] = {k: stand.names.line(v) for k, v in setting.items()}
    text = json.dumps(clean, ensure_ascii=False, indent=1)
    (out / "result.json").write_text(text, encoding="utf-8")
    return int(bool(failures)), lines


if __name__ == "__main__":
    if sys.argv[1:2] == ["_observe"]:
        observe(json.loads(sys.argv[2]))
    else:
        sys.exit(main())
