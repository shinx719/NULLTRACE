"""Синтетический зонд проверки областей оценки (T-024). Только стандартная библиотека.

Временный компонент: до появления web-executor и web-zap (T-027/T-028) он занимает их места в
области и выполняет сетевые проверки изнутри контейнера. **Не является проверкой будущего
исполнителя.**

    python3 probe.py idle                         # ожидание (процесс контейнера)
    python3 probe.py tcp HOST PORT [TIMEOUT]      # OPEN | REFUSED | NOROUTE | NORESOLVE | неопред.
    python3 probe.py banner HOST PORT [TIMEOUT]   # OPEN <первая строка> | исход tcp
    python3 probe.py http HOST PORT PATH          # HTTP <код> | ERROR
    python3 probe.py name HOST                    # RESOLVED <адрес> | NORESOLVE[_LOCAL] | неопред.
    python3 probe.py route                        # DEFAULT_ROUTE | NO_DEFAULT_ROUTE
    python3 probe.py ipv6                         # IPV6_DISABLED | IPV6_ENABLED | IPV6_UNKNOWN
    python3 probe.py batch                        # проверки построчно из stdin → результаты
    python3 probe.py proxy PIP PPORT HOST PORT MARKER [TIMEOUT]
                                                  # через прокси web-zap (T-028): MARKER | PROXY КОД
                                                  # | TIMEOUT | ERROR:*
    python3 probe.py netdump                      # на хосте: снимок /proc участника из stdin →
                                                  # строки route и ipv6 (T-028: web-zap без python3)
    python3 probe.py serve PORT MARKER            # «канарейка» на хосте: TCP, отвечает маркером;
                                                  # PORT 0 — порт от ОС; готовность LISTENING <порт>

Для отрицательных проверок REFUSED тоже означает нарушение: адрес достижим на сетевом уровне.
Неопределённые исходы (HOSTUNREACH, TIMEOUT, DNSERROR:*, ERROR:*) не считаются недостижимостью:
area-check.sh в этом случае отказывает в подтверждении (код 2).
"""

from __future__ import annotations

import errno
import http.client
import os
import re
import secrets
import signal
import socket
import struct
import sys
import tempfile
import threading

# Исходы соединения. Определённые: OPEN, REFUSED (адрес достижим), NOROUTE (ENETUNREACH — нет
# маршрута к сети), NORESOLVE (имя не существует: EAI_NONAME/EAI_NODATA). Неопределённые не
# доказывают ни доступность, ни недоступность: HOSTUNREACH (EHOSTUNREACH: ARP или ICMP), TIMEOUT,
# DNSERROR:<код> (сбой DNS, в т. ч. EAI_AGAIN), ERROR:<errno>.
NORESOLVE_CODES = frozenset(
    c for c in (getattr(socket, "EAI_NONAME", None), getattr(socket, "EAI_NODATA", None)) if c
)


def resolve(host: str, port: int) -> tuple[list[tuple], str | None]:
    try:
        return socket.getaddrinfo(host, port, type=socket.SOCK_STREAM), None
    except socket.gaierror as exc:
        return [], "NORESOLVE" if exc.errno in NORESOLVE_CODES else f"DNSERROR:{exc.errno}"
    except OSError as exc:
        return [], f"DNSERROR:os{exc.errno}"


DOCKER_DNS = "127.0.0.11"


def resolver() -> str | None:
    try:
        with open("/etc/resolv.conf", encoding="ascii") as fh:
            for line in fh:
                f = line.split()
                if len(f) >= 2 and f[0] == "nameserver":
                    return f[1]
    except OSError:
        return None
    return None


def dns_query(name: str, server: str, timeout: float = 2.0) -> tuple[int, int, int] | None:
    """Прямой запрос A к встроенному DNS Docker: (RCODE, флаг RA, число ответов) или None."""
    tid = secrets.randbelow(65536)
    labels = b"".join(bytes([len(p)]) + p.encode("ascii") for p in name.split(".") if p)
    query = struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    query += labels + b"\x00" + struct.pack(">HH", 1, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        try:
            s.sendto(query, (server, 53))
            data = s.recv(512)
        except OSError:
            return None
    if len(data) < 12 or struct.unpack(">H", data[:2])[0] != tid:
        return None
    flags, answers = struct.unpack(">H", data[2:4])[0], struct.unpack(">H", data[6:8])[0]
    return flags & 0xF, (flags >> 7) & 1, answers


def name(host: str) -> str:
    """Разрешается ли имя изнутри участника.

    RESOLVED <адрес> — разрешилось; NORESOLVE — имени нет (EAI_NONAME/EAI_NODATA); NORESOLVE_LOCAL —
    встроенный DNS Docker (127.0.0.11) ответил SERVFAIL без рекурсии (RA=0) и без ответов: имя не
    принадлежит сетям участника, а пересылка во внешние DNS в internal-сети отключена (наблюдаемое
    поведение Docker 29.10.1; glibc сообщает об этом как EAI_AGAIN). Любой другой исход —
    неопределённый DNSERROR:<код>. Достоверность NORESOLVE_LOCAL подтверждается положительным
    контролем: имя стенда своей области в том же участнике разрешается (RESOLVED).
    """
    try:
        infos = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)
        return f"RESOLVED {infos[0][4][0]}" if infos else "DNSERROR:empty"
    except socket.gaierror as exc:
        if exc.errno in NORESOLVE_CODES:
            return "NORESOLVE"
        if exc.errno != getattr(socket, "EAI_AGAIN", None):
            return f"DNSERROR:{exc.errno}"
    except OSError as exc:
        return f"DNSERROR:os{exc.errno}"
    if resolver() != DOCKER_DNS:
        return "DNSERROR:resolver"
    answer = dns_query(host, DOCKER_DNS)
    if answer == (2, 0, 0):
        return "NORESOLVE_LOCAL"
    if answer is None:
        return "DNSERROR:again"
    return "DNSERROR:rcode{},ra{},an{}".format(*answer)


def tcp(host: str, port: int, timeout: float) -> str:
    infos, err = resolve(host, port)
    if err:
        return err
    outcomes: list[str] = []
    for family, kind, proto, _, addr in infos:
        with socket.socket(family, kind, proto) as s:
            s.settimeout(timeout)
            try:
                s.connect(addr)
                return "OPEN"
            except ConnectionRefusedError:
                return "REFUSED"
            except TimeoutError:
                outcomes.append("TIMEOUT")
            except OSError as exc:
                if exc.errno == errno.ECONNREFUSED:
                    return "REFUSED"
                if exc.errno == errno.ENETUNREACH:
                    outcomes.append("NOROUTE")
                elif exc.errno == errno.EHOSTUNREACH:
                    outcomes.append("HOSTUNREACH")
                else:
                    outcomes.append(f"ERROR:{exc.errno}")
    # NOROUTE — только если так завершились все адреса; иначе — первый неопределённый исход.
    undetermined = [o for o in outcomes if o != "NOROUTE"]
    if not outcomes:
        return "ERROR:noaddr"
    return undetermined[0] if undetermined else "NOROUTE"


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


def proxy(pip: str, pport: int, host: str, port: int, marker: str, timeout: float) -> str:
    """GET `http://HOST:PORT/` через HTTP-прокси web-zap (T-028 §10, §19).

    `MARKER` — в ответе прокси есть маркер цели («канарейка» или «приманка» ответила: ZAP вставляет
    ответ не-HTTP цели в тело 502, опыт E19) — цель достижима из ZAP; `PROXY <код>` — ответ прокси
    без маркера (502 — ZAP не смог соединиться: E17); иначе — исход соединения с прокси (tcp).
    Ответ читается до закрытия соединения (`Connection: close`): обмен ZAP завершён, когда ответ
    получен полностью. `MARKER` `-` — без проверки маркера (положительный контроль).
    """
    request = (
        f"GET http://{host}:{port}/ HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n"
    ).encode("ascii")
    try:
        with socket.create_connection((pip, pport), timeout=timeout) as sock:
            sock.sendall(request)
            data = b""
            while len(data) <= 256 * 1024:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                data += chunk
            else:
                return "ERROR:TOO_LARGE"
    except TimeoutError:
        return "TIMEOUT"
    except OSError as exc:
        return f"ERROR:{exc.errno}"
    if marker != "-" and marker.encode("ascii") in data:
        return "MARKER"
    head = data.split(b"\r\n", 1)[0].split()
    if len(head) >= 2 and head[0].startswith(b"HTTP/1.") and head[1].isdigit():
        return f"PROXY {int(head[1])}"
    return "ERROR:RESPONSE"


NETDUMP_FILES = frozenset({"net/route", "net/ipv6_route", "net/dev", "net/if_inet6"})


def netdump(text: str) -> list[str]:
    """Снимок сетевого /proc участника (`== <путь>` и содержимое) → [route, ipv6].

    Для web-zap (в образе нет python3, T-028): файлы читает `sh`/`cat` внутри участника через
    `docker exec` (его сетевое пространство), а вывод оценивается здесь теми же функциями `route` и
    `ipv6`. Допустимы только пути NETDUMP_FILES и `sys/net/ipv6/conf/<интерфейс>/disable_ipv6`.
    """
    conf = re.compile(r"sys/net/ipv6/conf/[A-Za-z0-9_.-]{1,15}/disable_ipv6")
    files: dict[str, list[str]] = {}
    current: list[str] | None = None
    for line in text.splitlines(keepends=True):
        if line.startswith("== "):
            rel = line[3:].strip()
            if rel in files or (rel not in NETDUMP_FILES and not conf.fullmatch(rel)):
                return ["ERROR", "ERROR"]
            current = files.setdefault(rel, [])
        elif current is not None:
            current.append(line)
        elif line.strip():
            return ["ERROR", "ERROR"]
    if "net/route" not in files or "net/dev" not in files:
        return ["ERROR", "ERROR"]
    with tempfile.TemporaryDirectory() as root:
        for rel, lines in files.items():
            path = os.path.join(root, *rel.split("/"))
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="ascii", errors="replace") as fh:
                fh.writelines(lines)
        try:
            routed = route(root)
        except (OSError, ValueError, IndexError):
            routed = "ERROR"
        return [routed, ipv6(root)]


RTF_UP = 0x0001
RTF_REJECT = 0x0200


def route(proc: str = "/proc") -> str:
    """Есть ли рабочий маршрут по умолчанию (IPv4 или IPv6).

    Не считаются: маршруты через `lo` и запрещающие (RTF_REJECT) — ядро создаёт `::/0 dev lo` с
    флагом reject даже при отсутствии маршрута по умолчанию.
    """
    with open(f"{proc}/net/route", encoding="ascii") as fh:
        next(fh)
        for line in fh:
            f = line.split()
            flags = int(f[3], 16)
            if f[0] != "lo" and f[1] == "00000000" and flags & RTF_UP and not flags & RTF_REJECT:
                return "DEFAULT_ROUTE"
    try:
        with open(f"{proc}/net/ipv6_route", encoding="ascii") as fh:
            for line in fh:
                f = line.split()
                flags = int(f[8], 16)
                default = f[0] == "0" * 32 and f[1] == "00"
                if default and f[9] != "lo" and flags & RTF_UP and not flags & RTF_REJECT:
                    return "DEFAULT_ROUTE"
    except FileNotFoundError:
        pass
    return "NO_DEFAULT_ROUTE"


def ipv6(proc: str = "/proc") -> str:
    """IPv6 на интерфейсах участника выключен (D-025, ревью T-024 #2 L2a).

    IPV6_DISABLED — у КАЖДОГО интерфейса, кроме `lo`, `disable_ipv6` = 1 и ни у одного из них нет
    адресов IPv6. Отсутствия адресов недостаточно: при `disable_ipv6` = 0 адрес может появиться
    позже или не появиться вовсе (`addr_gen_mode` без link-local). IPV6_ENABLED — хотя бы у одного
    интерфейса `disable_ipv6` = 0 или есть адрес IPv6. IPV6_UNKNOWN — состояние подтвердить нельзя
    (интерфейсы или `disable_ipv6` не прочитаны, значение не 0/1, интерфейсов кроме `lo` нет).
    Читается только сетевое пространство имён участника; настройки не изменяются.
    """
    try:
        with open(f"{proc}/net/dev", encoding="ascii") as fh:
            names = [line.split(":", 1)[0].strip() for line in fh.readlines()[2:] if ":" in line]
    except OSError:
        return "IPV6_UNKNOWN"
    ifaces = [n for n in names if n and n != "lo"]
    if not ifaces:
        return "IPV6_UNKNOWN"
    try:
        with open(f"{proc}/net/if_inet6", encoding="ascii") as fh:
            with_addr = {line.split()[5] for line in fh if len(line.split()) >= 6}
    except FileNotFoundError:
        with_addr = set()
    except OSError:
        return "IPV6_UNKNOWN"
    enabled = bool(with_addr - {"lo"})
    unknown = False
    for name in ifaces:
        try:
            with open(f"{proc}/sys/net/ipv6/conf/{name}/disable_ipv6", encoding="ascii") as fh:
                value = fh.read().strip()
        except OSError:
            unknown = True
            continue
        if value == "0":
            enabled = True
        elif value != "1":
            unknown = True
    if enabled:
        return "IPV6_ENABLED"
    return "IPV6_UNKNOWN" if unknown else "IPV6_DISABLED"


def listen(port: int) -> socket.socket:
    """Слушающий сокет TCP на всех адресах; `port` 0 — порт выделяет ОС (ревью T-026 #2, L4b)."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("0.0.0.0", port))  # noqa: S104 - синтетическая «канарейка» проверки изоляции
        srv.listen(16)
    except OSError:
        srv.close()
        raise
    return srv


def serve(port: int, marker: str) -> None:
    """Отвечает маркером каждому соединению; готовность — `LISTENING <фактический порт>` на stdout.

    Строка выводится только после `listen`: получив её, вызывающий знает, что порт занят этим
    процессом. Ошибка привязки — исключение до строки готовности (ненулевой код процесса).
    """
    srv = listen(port)
    print(f"LISTENING {srv.getsockname()[1]}", flush=True)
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
    if cmd == "name" and n == 2:
        return name(argv[1])
    if cmd == "proxy" and n in (6, 7):
        timeout = float(argv[6]) if n > 6 else 10.0
        return proxy(argv[1], int(argv[2]), argv[3], int(argv[4]), argv[5], timeout)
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
    elif argv[0] == "netdump" and len(argv) == 1:
        print("\n".join(netdump(sys.stdin.read())))
    else:
        out = run(argv)
        if out is None:
            return 2
        print(out)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
