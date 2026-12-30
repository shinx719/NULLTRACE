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
    isn: int


@dataclass
class Flow:
    port: int
    dst: str
    dport: int
    isn: int
    start: float
    syn: int = 1  # сколько раз отправлен SYN
    accepted: bool = False
    fin_out: bool = False
    fin_in: bool = False
    reset: bool = False
    end: float | None = None

    @property
    def closed(self) -> bool:
        return self.reset or (self.fin_out and self.fin_in)


@dataclass
class Evidence:
    flows: list[Flow] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)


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
    return found


def _parse(body: bytes) -> Record:
    a = _attrs(body[4:])
    if 12 not in a or 9 not in a:
        raise EvidenceError("в записи ядра нет номера или пакета")
    ip = a[9]
    ihl = (ip[0] & 15) * 4 if ip else 0
    if len(ip) < 20 or ip[0] >> 4 != 4 or ip[9] != 6 or len(ip) < ihl + 14:
        raise EvidenceError("запись не содержит заголовков IPv4 и TCP")
    sport, dport, isn, _, _, flags = struct.unpack_from("!HHIIBB", ip, ihl)
    sec, usec = struct.unpack("!QQ", a[3]) if 3 in a else (0, 0)
    at = sec + usec / 1e6 if sec else time.time()
    return Record(
        struct.unpack("!I", a[12])[0],
        at,
        socket.inet_ntoa(ip[12:16]),
        sport,
        socket.inet_ntoa(ip[16:20]),
        dport,
        flags,
        isn,
    )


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

    def close(self) -> None:
        self._sock.close()


def analyse(
    records: Iterable[Record], counted: int, address: str, port: int, lost: bool = False
) -> Evidence:
    """Потоки по записям одного поколения. `counted` - счётчик пакетов у правил записи,
    прочитанный после удаления линка."""
    out = Evidence()
    items = list(records)
    if lost:
        out.problems.append("буфер записей переполнен")
    if [r.seq for r in items] != list(range(len(items))):
        out.problems.append("записи пропущены, повторены или переставлены")
    if len(items) != counted:
        out.problems.append(f"записей {len(items)}, счётчик правила {counted}")
    last: dict[int, Flow] = {}
    for r in items:
        outgoing = r.dst == address and r.dport == port
        incoming = r.src == address and r.sport == port
        if not outgoing and not incoming:
            out.problems.append(f"пакет другому узлу: {r.dst}:{r.dport}")
            continue
        flow = last.get(r.sport if outgoing else r.dport)
        if outgoing and r.flags & SYN:
            if flow and flow.isn == r.isn and not flow.closed:
                flow.syn += 1
                continue
            if flow and (flow.isn == r.isn or not flow.closed):
                out.problems.append(f"порт {r.sport}: новый поток нельзя отличить от прежнего")
            flow = Flow(r.sport, r.dst, r.dport, r.isn, r.at)
            last[r.sport] = flow
            out.flows.append(flow)
            continue
        if flow is None:
            out.problems.append(f"порт {r.sport if outgoing else r.dport}: пакет без начала потока")
            continue
        if incoming and r.flags & SYN:
            flow.accepted = True
        if r.flags & FIN:
            if outgoing:
                flow.fin_out = True
            else:
                flow.fin_in = True
        if r.flags & RST:
            flow.reset = True
        if flow.closed and flow.end is None:
            flow.end = r.at
    return out
