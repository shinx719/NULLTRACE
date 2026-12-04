"""Синтетический зонд проверки областей оценки (T-024). Только стандартная библиотека.

Временный компонент: до появления web-executor и web-zap (T-027/T-028) он занимает их места в
области и выполняет сетевые проверки изнутри контейнера. **Не является проверкой будущего
исполнителя.**

    python3 probe.py idle                         # ожидание (процесс контейнера)
    python3 probe.py tcp HOST PORT [TIMEOUT]      # OPEN | REFUSED | NOROUTE | TIMEOUT | NORESOLVE
    python3 probe.py banner HOST PORT [TIMEOUT]   # OPEN <первая строка> | исход tcp
    python3 probe.py http HOST PORT PATH          # HTTP <код> | ERROR
    python3 probe.py route                        # DEFAULT_ROUTE | NO_DEFAULT_ROUTE
    python3 probe.py ipv6                         # IPV6_DISABLED | IPV6_ENABLED
    python3 probe.py batch                        # проверки построчно из stdin → результаты
    python3 probe.py serve PORT MARKER            # «канарейка» на хосте: TCP, отвечает маркером

Для отрицательных проверок REFUSED тоже означает нарушение: адрес достижим на сетевом уровне.
"""

from __future__ import annotations

import errno
import http.client
import signal
import socket
import sys
import threading


def tcp(host: str, port: int, timeout: float) -> str:
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        return "NORESOLVE"
    result = "TIMEOUT"
    for family, kind, proto, _, addr in infos:
        with socket.socket(family, kind, proto) as s:
            s.settimeout(timeout)
            try:
                s.connect(addr)
                return "OPEN"
            except ConnectionRefusedError:
                return "REFUSED"
            except TimeoutError:
                result = "TIMEOUT"
            except OSError as exc:
                if exc.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH):
                    result = "NOROUTE"
                elif exc.errno == errno.ECONNREFUSED:
                    return "REFUSED"
                else:
                    result = "NOROUTE"
    return result


def banner(host: str, port: int, timeout: float) -> str:
    """Первая строка ответа TCP-сервера (маркер «канарейки») или исход соединения."""
    state = tcp(host, port, timeout)
    if state != "OPEN":
        return state
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            data = s.recv(256).decode("ascii", "replace").strip()
            return f"OPEN {data}"
    except OSError:
        return "OPEN"


def http_get(host: str, port: int, path: str) -> str:
    try:
        conn = http.client.HTTPConnection(host, port, timeout=3)
        conn.request("GET", path)
        status = conn.getresponse().status
        conn.close()
        return f"HTTP {status}"
    except OSError:
        return "ERROR"


RTF_UP = 0x0001
RTF_REJECT = 0x0200


def route() -> str:
    """Есть ли рабочий маршрут по умолчанию (IPv4 или IPv6).

    Не считаются: маршруты через `lo` и запрещающие (RTF_REJECT) — ядро создаёт `::/0 dev lo` с
    флагом reject даже при отсутствии маршрута по умолчанию.
    """
    with open("/proc/net/route", encoding="ascii") as fh:
        next(fh)
        for line in fh:
            f = line.split()
            flags = int(f[3], 16)
            if f[0] != "lo" and f[1] == "00000000" and flags & RTF_UP and not flags & RTF_REJECT:
                return "DEFAULT_ROUTE"
    try:
        with open("/proc/net/ipv6_route", encoding="ascii") as fh:
            for line in fh:
                f = line.split()
                flags = int(f[8], 16)
                default = f[0] == "0" * 32 and f[1] == "00"
                if default and f[9] != "lo" and flags & RTF_UP and not flags & RTF_REJECT:
                    return "DEFAULT_ROUTE"
    except FileNotFoundError:
        pass
    return "NO_DEFAULT_ROUTE"


def ipv6() -> str:
    """IPv6 на интерфейсах участника выключен: нет адресов IPv6 ни на одном интерфейсе, кроме `lo`.

    Иначе через IPv6 link-local был бы достижим адрес моста на хосте.
    """
    try:
        with open("/proc/net/if_inet6", encoding="ascii") as fh:
            ifaces = {line.split()[5] for line in fh if line.strip()}
    except FileNotFoundError:
        return "IPV6_DISABLED"
    return "IPV6_DISABLED" if ifaces <= {"lo"} else "IPV6_ENABLED"


def serve(port: int, marker: str) -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))  # noqa: S104 - синтетическая «канарейка» проверки изоляции
    srv.listen(16)
    while True:
        conn, _ = srv.accept()
        with conn:
            conn.sendall(marker.encode("ascii") + b"\n")


def idle() -> None:
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    stop.wait()


def run(argv: list[str]) -> str | None:
    """Одна проверка; None — неизвестная команда."""
    cmd, n = argv[0], len(argv)
    if cmd == "tcp" and n in (3, 4):
        return tcp(argv[1], int(argv[2]), float(argv[3]) if n > 3 else 2.0)
    if cmd == "banner" and n in (3, 4):
        return banner(argv[1], int(argv[2]), float(argv[3]) if n > 3 else 2.0)
    if cmd == "http" and n == 4:
        return http_get(argv[1], int(argv[2]), argv[3])
    if cmd == "route" and n == 1:
        return route()
    if cmd == "ipv6" and n == 1:
        return ipv6()
    return None


def batch() -> None:
    """По одной проверке на строку stdin (аргументы через пробел) → строка результата на stdout."""
    for line in sys.stdin:
        argv = line.split()
        try:
            out = run(argv) if argv else None
        except (OSError, ValueError, IndexError):
            out = None
        print(out if out is not None else "ERROR", flush=True)


def main(argv: list[str]) -> int:
    if not argv:
        return 2
    if argv[0] == "idle":
        idle()
    elif argv[0] == "serve" and len(argv) == 3:
        serve(int(argv[1]), argv[2])
    elif argv[0] == "batch":
        batch()
    else:
        out = run(argv)
        if out is None:
            return 2
        print(out)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
