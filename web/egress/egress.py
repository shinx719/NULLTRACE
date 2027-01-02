"""egress (T-037, архитектура v0.3.0 §6.1): передаёт байты между шлюзом и одним адресом из
билета.

Своей сети у контейнера нет (`network_mode: none`): линк добавляет хост, и только после
проверки правил.
Содержимое не разбирается, имена не разрешаются, адрес в запросе не передаётся. Этот код -
не барьер: запрет держат отсутствие линка и правила ядра (§6.2.3).

- `/run/egress/ctl.sock` - управление, доступен только хосту: `status`, `arm` (один раз),
`journal`;
- `/s/egress.sock` - шлюз. Первая строка: `nt-egress/1 <билет> <поколение> <номер
операции>`, ответ
  `ok` или `no <причина>`, затем байты. Один номер - одно соединение; одновременно - одно.
"""

import json
import os
import re
import secrets
import select
import socket
import sys
import threading
import time
from typing import Any

CTL = "/run/egress/ctl.sock"
DATA = "/s/egress.sock"
CONNECT_S = 5.0
EXCHANGE_S = 15.0
MAX_BYTES = 32 << 20
MAX_LINE = 4096
_LINE = re.compile(rb"nt-egress/1 ([0-9a-f]{32}) ([0-9a-f]{32}) ([1-9][0-9]{0,3})\n")


def boottime() -> float:
    return time.clock_gettime(time.CLOCK_BOOTTIME)


def read_line(conn: socket.socket, limit: int = MAX_LINE) -> bytes:
    """Строка до `\\n` включительно, по одному байту: за ней уже могут идти данные обмена."""
    line = b""
    while not line.endswith(b"\n"):
        byte = conn.recv(1)
        if not byte or len(line) >= limit:
            raise ValueError("строка")
        line += byte
    return line


class Egress:
    def __init__(self) -> None:
        self.boot = secrets.token_hex(16)
        self.ticket: dict[str, Any] | None = None
        self.used: set[int] = set()
        self.journal: list[dict[str, Any]] = []
        self.lock = threading.Lock()
        self.busy = threading.Lock()

    def note(self, event: str, **data: Any) -> None:
        with self.lock:
            self.journal.append({"n": len(self.journal), "at": boottime(), "ev": event, **data})

    def control(self, request: Any) -> dict[str, Any]:
        command = request.get("cmd") if isinstance(request, dict) else None
        if command == "status":
            ticket = self.ticket["id"] if self.ticket else None
            return {"boot": self.boot, "ticket": ticket, "journal": len(self.journal)}
        if command == "journal":
            with self.lock:
                return {"boot": self.boot, "journal": list(self.journal)}
        if command == "arm":
            ticket = request["ticket"]
            if self.ticket is not None or ticket["boot"] != self.boot:
                return {"error": "билет отклонён"}
            if boottime() >= ticket["t_end"]:
                return {"error": "билет истёк"}
            self.ticket = ticket
            self.note("armed")
            return {"boot": self.boot, "ticket": ticket["id"]}
        return {"error": "команда"}

    def refusal(self, line: bytes) -> tuple[str | None, int]:
        match = _LINE.fullmatch(line)
        if match is None:
            return "форма", 0
        op = int(match[3])
        ticket = self.ticket
        if ticket is None or match[1].decode() != ticket["id"] or match[2].decode() != self.boot:
            return "билет", op
        if boottime() >= ticket["t_end"]:
            return "срок", op
        with self.lock:
            if op > ticket["ops"] or op in self.used:
                return "операция", op
            self.used.add(op)
        return None, op

    def serve(self, conn: socket.socket) -> None:
        conn.settimeout(CONNECT_S)
        if not self.busy.acquire(blocking=False):
            conn.sendall("no занято\n".encode())
            return
        try:
            reason, op = self.refusal(read_line(conn))
            if reason or self.ticket is None:
                self.note("refused", op=op, why=reason)
                conn.sendall(f"no {reason}\n".encode())
                return
            self.exchange(conn, op, self.ticket)
        finally:
            self.busy.release()

    def exchange(self, conn: socket.socket, op: int, ticket: dict[str, Any]) -> None:
        with socket.socket() as out:
            out.settimeout(CONNECT_S)
            out.bind(("0.0.0.0", 0))  # noqa: S104 - исходящее соединение: порт нужен журналу до SYN
            port = out.getsockname()[1]
            self.note("connect", op=op, port=port)
            sent = received = 0
            why = "closed"
            try:
                out.connect((ticket["address"], ticket["port"]))
                conn.sendall(b"ok\n")
                sent, received = self.relay(conn, out, ticket["t_end"])
            except (OSError, ValueError) as error:
                why = type(error).__name__
            self.note("end", op=op, port=port, sent=sent, received=received, why=why)

    @staticmethod
    def relay(a: socket.socket, b: socket.socket, t_end: float) -> tuple[int, int]:
        deadline = min(boottime() + EXCHANGE_S, t_end)
        total = {a: 0, b: 0}
        open_ = {a, b}
        while open_:
            left = deadline - boottime()
            if left <= 0:
                raise TimeoutError
            for source in select.select(list(open_), [], [], left)[0]:
                target = b if source is a else a
                data = source.recv(65536)
                if not data:
                    open_.discard(source)
                    target.shutdown(socket.SHUT_WR)
                    continue
                total[source] += len(data)
                if sum(total.values()) > MAX_BYTES:
                    raise ValueError("объём")
                target.settimeout(max(deadline - boottime(), 0.001))
                target.sendall(data)
        return total[a], total[b]


def listen(path: str, mode: int) -> socket.socket:
    if os.path.lexists(path):
        os.unlink(path)
    server = socket.socket(socket.AF_UNIX)
    server.bind(path)
    os.chmod(path, mode)
    server.listen(8)
    return server


def control_loop(egress: Egress, server: socket.socket) -> None:
    while True:
        conn, _ = server.accept()
        with conn:
            conn.settimeout(1)
            try:
                reply = egress.control(json.loads(read_line(conn)))
            except (OSError, ValueError, KeyError, TypeError):
                reply = {"error": "запрос"}
            try:
                conn.sendall(json.dumps(reply).encode() + b"\n")
            except OSError:
                continue


def data_connection(egress: Egress, conn: socket.socket) -> None:
    with conn:
        try:
            egress.serve(conn)
        except (OSError, ValueError):
            return


def main() -> None:
    egress = Egress()
    control = listen(CTL, 0o600)
    data = listen(DATA, 0o666)
    threading.Thread(target=control_loop, args=(egress, control), daemon=True).start()
    print(json.dumps({"ev": "ready", "boot": egress.boot}), flush=True)
    while True:
        conn, _ = data.accept()
        threading.Thread(target=data_connection, args=(egress, conn), daemon=True).start()


if __name__ == "__main__":
    sys.exit(main())
