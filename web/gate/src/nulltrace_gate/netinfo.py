"""Сведения ядра в сетевом пространстве gate, независимые от учёта: MAC соседа (AG-06) и сокеты к
цели (§28.7.4)."""

from __future__ import annotations

import socket
import struct
from pathlib import Path

ARP = Path("/proc/net/arp")
TCP = Path("/proc/net/tcp")
TCP_STATES = {
    "01": "ESTABLISHED",
    "02": "SYN_SENT",
    "03": "SYN_RECV",
    "04": "FIN_WAIT1",
    "05": "FIN_WAIT2",
    "06": "TIME_WAIT",
    "07": "CLOSE",
    "08": "CLOSE_WAIT",
    "09": "LAST_ACK",
    "0A": "LISTEN",
    "0B": "CLOSING",
}


def _tcp_rows(tcp: Path) -> list[list[str]] | None:
    """Строки `/proc/net/tcp` без заголовка; None — файл недоступен или не похож на таблицу ядра
    (нет заголовка `sl local_address …`, строка короче четырёх полей). GATE-I03: пустой или
    искажённый снимок — не «сокетов нет», а отсутствие доказательства (fail-closed)."""
    try:
        lines = tcp.read_text().splitlines()
    except OSError:
        return None
    if not lines or lines[0].split()[:2] != ["sl", "local_address"]:
        return None
    rows = [ln.split() for ln in lines[1:] if ln.strip()]
    if any(len(x) < 4 for x in rows):
        return None
    return rows


def peer_mac(ip: str, arp: Path = ARP) -> str | None:
    """MAC соседа по `/proc/net/arp` (после соединения запись есть, если сосед ответил на ARP)."""
    try:
        lines = arp.read_text().splitlines()[1:]
    except OSError:
        return None
    for ln in lines:
        x = ln.split()
        if len(x) >= 4 and x[0] == ip and x[3] != "00:00:00:00:00:00":
            return x[3].lower()
    return None


def upstream_sockets(target: str, tcp: Path = TCP) -> dict[str, int]:
    """Сокеты к `target` (IPv4:порт) по состояниям, кроме LISTEN и CLOSE. `TIME_WAIT` данных не
    передаёт и
    считается отдельно: в `upstream_sockets` входят все прочие состояния. Нет `/proc` —
    fail-closed: −1."""
    ip, port = target.rsplit(":", 1)
    want = f"{struct.unpack('<I', socket.inet_aton(ip))[0]:08X}:{int(port):04X}"
    states: dict[str, int] = {}
    rows = _tcp_rows(tcp)
    if rows is None:
        return {"upstream_sockets": -1, "time_wait": -1}
    for x in rows:
        if x[2] == want and x[3] not in ("0A", "07"):
            name = TCP_STATES.get(x[3], x[3])
            states[name] = states.get(name, 0) + 1
    tw = states.pop("TIME_WAIT", 0)
    return {"upstream_sockets": sum(states.values()), "time_wait": tw}


def _hex_addr(addr: str) -> str:
    ip, port = addr.rsplit(":", 1)
    return f"{struct.unpack('<I', socket.inet_aton(ip))[0]:08X}:{int(port):04X}"


def downstream_sockets(listen: str, tcp: Path = TCP) -> int:
    """Принятые соединения прокси (локальный адрес = `listen`) в любом состоянии, кроме LISTEN,
    CLOSE и
    TIME_WAIT: незавершённые обмены с web-zap независимо от счёта обработчиков (GATE-S02). Нет
    `/proc` — −1."""
    want = _hex_addr(listen)
    rows = _tcp_rows(tcp)
    if rows is None:
        return -1
    return sum(1 for x in rows if x[1] == want and x[3] not in ("0A", "07", "06"))


def listening(listen: str, tcp: Path = TCP) -> int:
    """Число слушающих сокетов (LISTEN) на `listen`; нет `/proc` — −1. DRAINING требует 0."""
    want = _hex_addr(listen)
    rows = _tcp_rows(tcp)
    if rows is None:
        return -1
    return sum(1 for x in rows if x[1] == want and x[3] == "0A")
