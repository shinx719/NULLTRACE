"""Сетевое свидетельство egress (T-037, архитектура v0.3.0 §6.5): какие TCP-потоки на самом
деле начинались.

Ядро записывает каждый пакет SYN, FIN и RST правилом nftables `log group`; код egress на
запись не влияет. Поток определяют локальный порт
и начальный номер последовательности (ISN): повторный SYN несёт тот же ISN, новое соединение
- другой, даже с того же порта.
Записи пронумерованы ядром, а счётчик того же правила даёт их общее число: пропуск, повтор и
потеря последних записей видны.
Неоднозначность не толкуется: разбор возвращает причину, и свидетельство недействительно.
"""

import errno
import os
import socket
import struct
import time
from collections.abc import Iterable
from dataclasses import dataclass, field

GROUP = 37
FIN, SYN, RST, ACK = 1, 2, 4, 16
_NETFILTER, _ULOG = 12, 4 << 8
_PACKET, _CONFIG = _ULOG, _ULOG | 1
# Больше предела объёма прогона (32 МиБ): дальше номера этого потока уйти не могут.
SPAN = 64 << 20
_REQUEST_ACK = 1 | 4
_COPY = (
    128  # заголовки IPv4 и TCP наибольшего размера; данных потока в пакетах SYN, FIN и RST не ждём
)


class EvidenceError(Exception):
    """Свидетельство неполно или неоднозначно."""


@dataclass(frozen=True)
class Record:
    seq: int  # номер записи, присвоенный ядром
    at: float  # CLOCK_REALTIME ядра или приёма
    src: str
    sport: int
    dst: str
    dport: int
    flags: int
    isn: int  # номер последовательности TCP; у SYN это начальный номер
    ack: int = 0


@dataclass
class Flow:
    port: int
    dst: str
    dport: int
    isn: int
    start: float
    syn: int = 1  # сколько раз отправлен SYN
    peer: int | None = None  # начальный номер другой стороны, из её SYN+ACK
    fin_out: bool = False
    fin_in: bool = False
    reset: bool = False
    end: float | None = None

    @property
    def accepted(self) -> bool:
        return self.peer is not None

    @property
    def closed(self) -> bool:
        return self.reset or (self.fin_out and self.fin_in)

    def owns(self, record: Record, outgoing: bool) -> bool:
        """Номера пакета лежат в пределах ЭТОГО соединения. Совпадения порта недостаточно."""
        acked = bool(record.flags & ACK)
        if self.peer is None:  # соединения ещё нет: возможен только отказ именно на этот SYN
            return (
                not outgoing and acked and record.flags & RST != 0 and _next(self.isn) == record.ack
            )
        mine, theirs = (record.isn, record.ack) if outgoing else (record.ack, record.isn)
        numbers = [(mine, self.isn, outgoing or acked), (theirs, self.peer, acked or not outgoing)]
        return all(_inside(value, start) for value, start, known in numbers if known)


@dataclass
class Evidence:
    flows: list[Flow] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)


def _next(number: int) -> int:
    return (number + 1) % (1 << 32)


def _inside(number: int, start: int) -> bool:
    return 0 < (number - start) % (1 << 32) <= SPAN


def _attr(kind: int, data: bytes) -> bytes:
    raw = struct.pack("=HH", 4 + len(data), kind) + data
    return raw + b"\0" * (-len(raw) % 4)


def _attrs(data: bytes) -> dict[int, bytes]:
    found, at = {}, 0
    while at + 4 <= len(data):
        size, kind = struct.unpack_from("=HH", data, at)
        if size < 4 or at + size > len(data):
            raise EvidenceError("повреждённая запись ядра")
        found[kind & 0x3FFF] = data[at + 4 : at + size]
        at += (size + 3) & ~3
    if at < len(data):
        raise EvidenceError("запись ядра оборвана")
    return found


def _parse(body: bytes) -> Record:
    a = _attrs(body[4:])
    if len(a.get(12, b"")) != 4 or 9 not in a:
        raise EvidenceError("в записи ядра нет номера или пакета")
    ip = a[9]
    if len(ip) < 20 or ip[0] >> 4 != 4 or ip[9] != 6:
        raise EvidenceError("запись не содержит пакет IPv4 TCP")
    ihl = (ip[0] & 15) * 4
    total, fragment = struct.unpack_from("!H", ip, 2)[0], struct.unpack_from("!H", ip, 6)[0]
    if ihl < 20 or len(ip) < ihl + 20 or total < ihl + 20 or fragment & 0x3FFF:
        raise EvidenceError("заголовки усечены или пакет разбит на части")
    sport, dport, isn, ack, size, flags = struct.unpack_from("!HHIIBB", ip, ihl)
    if size >> 4 < 5 or total < ihl + (size >> 4) * 4:
        raise EvidenceError("неверная длина заголовка TCP")
    sec, usec = struct.unpack("!QQ", a[3]) if len(a.get(3, b"")) == 16 else (0, 0)
    at = sec + usec / 1e6 if sec else time.time()
    ends = (socket.inet_ntoa(ip[12:16]), sport, socket.inet_ntoa(ip[16:20]), dport)
    return Record(struct.unpack("!I", a[12])[0], at, *ends, flags, isn, ack)


class FlowLog:
    """Приёмник записей ядра. Создаётся процессом, который находится в сетевом
    пространстве egress; потом из него можно выйти."""

    def __init__(self, group: int = GROUP, buffer: int = 4 << 20) -> None:
        self._sock = socket.socket(
            socket.AF_NETLINK, socket.SOCK_RAW | socket.SOCK_CLOEXEC, _NETFILTER
        )
        self.lost = False
        try:
            self._sock.setsockopt(socket.SOL_SOCKET, getattr(socket, "SO_RCVBUFFORCE", 33), buffer)
            self._sock.bind((0, 0))
            self._group = group
            self._config(_attr(1, b"\x01"))  # занять группу; занятая другим процессом - отказ
            self._config(_attr(2, struct.pack("!IBB", _COPY, 2, 0)))
            self._config(_attr(6, struct.pack("!H", 1)))  # нумеровать записи
            self._config(_attr(5, struct.pack("!I", 1)))  # отдавать каждую запись сразу
        except BaseException:
            self._sock.close()
            raise
        self._sock.setblocking(False)

    def _config(self, attr: bytes) -> None:
        body = struct.pack("!BBH", 0, 0, self._group) + attr
        self._sock.send(struct.pack("=IHHII", 16 + len(body), _CONFIG, _REQUEST_ACK, 1, 0) + body)
        reply = self._sock.recv(65536)
        kind, code = struct.unpack_from("=4xH10xi", reply)
        if kind != 2 or code:
            raise OSError(-code, os.strerror(-code))

    def fileno(self) -> int:
        return self._sock.fileno()

    def read(self) -> list[Record]:
        """Всё, что уже накоплено. Переполнение буфера запоминается: такое
        свидетельство недействительно."""
        records: list[Record] = []
        while True:
            try:
                data = self._sock.recv(1 << 20)
            except BlockingIOError:
                return records
            except OSError as error:
                if error.errno != errno.ENOBUFS:
                    raise
                self.lost = True
                continue
            at = 0
            while at + 16 <= len(data):
                size, kind = struct.unpack_from("=IH", data, at)
                if size < 16 or at + size > len(data):
                    raise EvidenceError("повреждённое сообщение ядра")
                if kind == _PACKET:
                    records.append(_parse(data[at + 16 : at + size]))
                at += (size + 3) & ~3

    def drain(self, have: int, counted: int, limit: float = 1.0) -> list[Record]:
        """После удаления линка: дочитать до числа, которое насчитало правило. Не дождались -
        потеря."""
        records = self.read()
        deadline = time.monotonic() + limit
        while have + len(records) < counted and time.monotonic() < deadline:
            time.sleep(0.01)
            records += self.read()
        return records

    def close(self) -> None:
        self._sock.close()


def analyse(
    records: Iterable[Record],
    counted: int,
    source: str,
    address: str,
    port: int,
    lost: bool = False,
) -> Evidence:
    """Потоки по записям одного поколения: `source` - адрес egress, `address:port` - из билета.

    `counted` - счётчик пакетов у правил записи, прочитанный после удаления линка. Пакет
    засчитывается
    потоку, только если его номера принадлежат ровно одному потоку этого порта; иначе - отказ.
    """
    out = Evidence()
    items = list(records)
    if lost:
        out.problems.append("буфер записей переполнен")
    if [r.seq for r in items] != list(range(len(items))):
        out.problems.append("записи пропущены, повторены или переставлены")
    if len(items) != counted:
        out.problems.append(f"записей {len(items)}, счётчик правила {counted}")
    known: dict[int, list[Flow]] = {}
    for r in items:
        outgoing = (r.src, r.dst, r.dport) == (source, address, port)
        incoming = (r.src, r.sport, r.dst) == (address, port, source)
        if outgoing == incoming:
            out.problems.append(f"чужой пакет: {r.src}:{r.sport} -> {r.dst}:{r.dport}")
            continue
        local = r.sport if outgoing else r.dport
        why = _apply(out, known.setdefault(local, []), r, local, outgoing)
        if why:
            out.problems.append(f"порт {local}: {why}")
    return out


def _apply(out: Evidence, flows: list[Flow], r: Record, local: int, outgoing: bool) -> str | None:
    kind = r.flags & (SYN | FIN | RST)
    if kind not in (SYN, FIN, RST) and kind != FIN | RST:
        return "недопустимое сочетание флагов"
    last = flows[-1] if flows else None
    if kind == SYN and outgoing:
        if r.flags & ACK:
            return "egress отвечает на чужое соединение"
        if last and last.isn == r.isn and not last.closed and not last.accepted:
            last.syn += 1
            return None
        if any(f.isn == r.isn for f in flows) or (last and not last.closed):
            return "новый поток нельзя отличить от прежнего"
        flows.append(Flow(local, r.dst, r.dport, r.isn, r.at))
        out.flows.append(flows[-1])
        return None
    if kind == SYN:
        found = [f for f in flows if r.flags & ACK and r.ack == _next(f.isn)]
        if len(found) != 1 or found[0].peer not in (None, r.isn):
            return "SYN от узла не отвечает ни одному потоку"
        found[0].peer = r.isn
        return None
    found = [f for f in flows if f.owns(r, outgoing)]
    if len(found) != 1:
        return (
            "пакет не принадлежит ни одному потоку" if not found else "пакет подходит двум потокам"
        )
    flow = found[0]
    if kind & FIN:
        if outgoing:
            flow.fin_out = True
        else:
            flow.fin_in = True
    if kind & RST:
        flow.reset = True
    if flow.closed and flow.end is None:
        flow.end = r.at
    return None
