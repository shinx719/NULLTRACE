"""T-028 Q21-A (exp11.sh): прототип шлюза однократного HTTP-обращения (только изолированный эксперимент).

Не интегрируется в область до отдельного архитектурного review. Вымышленные данные, без секретов.

Роль: upstream-прокси ZAP (network/action/setHttpProxy). На каждый шаг исполнитель выдаёт разрешение
(токен, метод, URL). Запрос ZAP принимается, только если он несёт `X-NT-Permit: <токен>` неизрасходованного
разрешения; разрешение расходуется под блокировкой ДО соединения со стендом — любой повтор того же токена
отклоняется локально (403) без исходящего обращения. Один запрос на соединение, `Connection: close` в обе стороны.

Порты: прокси 3128 (сеть ZAP), управление 127.0.0.1:3129 (только изнутри контейнера; в модели — отдельный канал
исполнителя). Окружение: GATE_STAND=<IP:порт> — единственный разрешённый адрес назначения; GATE_DEADLINE_S —
абсолютный срок обмена со стендом (по умолчанию 8); GATE_MAX_BYTES — предел ответа (по умолчанию 32 МиБ).

Учёт: JSON-строки в stdout (docker logs) и в памяти (`ctl ledger`). Значения заголовков, тела и токены
в журнал не пишутся — только строка запроса, имена заголовков, Host, числа и причины.

Управление (внутри контейнера): python3 gate.py ctl permit <токен> <метод> <URL> [502|mirror]
                                  python3 gate.py ctl ledger | ctl active | ctl conns
"""

import hashlib
import json
import os
import select
import socket
import struct
import sys
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

STAND = os.environ.get("GATE_STAND", "")
DEADLINE_S = float(os.environ.get("GATE_DEADLINE_S", "8"))
MAX_BYTES = int(os.environ.get("GATE_MAX_BYTES", str(32 * 1024 * 1024)))
HOP = {"connection", "proxy-connection", "keep-alive", "proxy-authorization", "te", "upgrade", "x-nt-permit"}

lock = threading.Lock()
permits: dict[str, dict] = {}  # токен → {method, url, on_abort, state}
ledger: list[dict] = []
active = 0
seq = 0


def tid(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()[:8]


def rec(**kw) -> None:
    kw["t"] = round(time.time(), 3)
    with lock:
        ledger.append(kw)
    print(json.dumps(kw, ensure_ascii=False), flush=True)


def rst(s: socket.socket) -> None:
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    except OSError:
        pass
    s.close()


def reply(c: socket.socket, code: int, why: str) -> None:
    body = why.encode()
    head = (f"HTTP/1.1 {code} Gate\r\nX-NT-Gate: {why}\r\nContent-Length: {len(body)}\r\n"
            "Connection: close\r\n\r\n")
    try:
        c.sendall(head.encode() + body)
    except OSError:
        pass
    c.close()


def deny(c: socket.socket, conn: int, why: str, **kw) -> None:
    rec(ev="deny", conn=conn, why=why, **kw)
    reply(c, 403, why)


def handle(c: socket.socket, conn: int) -> None:
    global active
    c.settimeout(5)
    data = b""
    try:
        while b"\r\n\r\n" not in data:
            chunk = c.recv(4096)
            if not chunk:
                rec(ev="downstream-empty", conn=conn)
                c.close()
                return
            data += chunk
            if len(data) > 16384:
                return deny(c, conn, "head-too-large")
    except OSError:
        rec(ev="downstream-empty", conn=conn)
        c.close()
        return
    head, _, extra = data.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    parts = lines[0].split(" ")
    hdrs = []
    for ln in lines[1:]:
        k, _, v = ln.partition(":")
        hdrs.append((k.strip(), v.strip()))
    names = [k for k, _ in hdrs]
    hv = {k.lower(): v for k, v in hdrs}
    token = hv.get("x-nt-permit", "")
    host = hv.get("host", "")
    info = {"line": f"{parts[0]} {parts[1]}" if len(parts) == 3 else "?", "host": host, "names": names,
            "permit": tid(token) if token else None}
    # Атомарное расходование: любой запрос с токеном расходует разрешение до проверок и соединения.
    with lock:
        p = permits.get(token)
        state = p["state"] if p else None
        if p and state == "issued":
            p["state"] = "consumed"
    if not token or not p:
        return deny(c, conn, "no-permit", **info)
    if state != "issued":
        return deny(c, conn, "permit-used", **info)
    if len(parts) != 3 or parts[2] != "HTTP/1.1":
        return deny(c, conn, "bad-line", **info)
    method, url = parts[0], parts[1]
    if method != p["method"] or url != p["url"]:
        return deny(c, conn, "permit-mismatch", **info)
    if extra or "content-length" in hv or "transfer-encoding" in hv:
        return deny(c, conn, "body-or-pipeline", **info)
    if not url.startswith(f"http://{STAND}/") or host != STAND:
        return deny(c, conn, "target", **info)
    path = url[len(f"http://{STAND}"):]
    out = [f"{method} {path} HTTP/1.1"] + [f"{k}: {v}" for k, v in hdrs if k.lower() not in HOP]
    out.append("Connection: close")
    ip, port = STAND.rsplit(":", 1)
    with lock:
        active += 1
    t0 = time.monotonic()
    rec(ev="upstream-connect", conn=conn, **info)
    sent = 0
    why = "?"
    u = None
    try:
        u = socket.create_connection((ip, int(port)), timeout=2)
        u.sendall(("\r\n".join(out) + "\r\n\r\n").encode("latin-1"))
        u.setblocking(False)
        c.setblocking(False)
        while True:
            left = DEADLINE_S - (time.monotonic() - t0)
            if left <= 0:
                why = "deadline"
                break
            r, _, _ = select.select([u, c], [], [], left)
            if c in r:
                try:
                    if not c.recv(1):
                        why = "downstream-closed"
                        break
                except OSError:
                    why = "downstream-reset"
                    break
                why = "downstream-extra"
                break
            if u in r:
                try:
                    chunk = u.recv(65536)
                except ConnectionResetError:
                    why = "upstream-reset"
                    break
                if not chunk:
                    why = "upstream-fin"
                    break
                if sent + len(chunk) > MAX_BYTES:
                    why = "max-bytes"
                    break
                c.setblocking(True)
                c.sendall(chunk)
                c.setblocking(False)
                sent += len(chunk)
    except OSError as e:
        why = f"upstream-error:{type(e).__name__}"
    finally:
        if u is not None:
            rst(u) if why not in ("upstream-fin",) else u.close()
        with lock:
            active -= 1
        rec(ev="upstream-closed", conn=conn, permit=info["permit"], why=why, bytes=sent,
            ms=int((time.monotonic() - t0) * 1000))
    # Ответ ZAP: обрыв до первого байта — 502 (или зеркальный RST для проверки отклонения повторов).
    if sent == 0 and why in ("upstream-reset", "upstream-fin", "deadline") or why.startswith("upstream-error"):
        if p["on_abort"] == "mirror":
            rst(c)
        else:
            c.setblocking(True)
            reply(c, 502, f"upstream-abort:{why}")
    elif why == "upstream-fin":
        c.close()
    else:
        rst(c)


class Ctl(BaseHTTPRequestHandler):
    def log_message(self, *a) -> None:
        pass

    def _send(self, obj) -> None:
        b = json.dumps(obj).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_POST(self) -> None:
        q = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        with lock:
            fresh = q["token"] not in permits
            if fresh:
                permits[q["token"]] = {"method": q["method"], "url": q["url"], "on_abort": q.get("on_abort", "502"),
                                       "state": "issued"}
        rec(ev="permit", permit=tid(q["token"]), method=q["method"], url=q["url"], ok=fresh)
        self._send({"ok": fresh})

    def do_GET(self) -> None:
        with lock:
            obj = {"/ledger": list(ledger), "/active": {"active": active}}.get(self.path)
        self._send(obj)


def conns() -> int:
    """Число TCP-сокетов к GATE_STAND в /proc/net/tcp (кроме LISTEN/CLOSE), независимо от учёта шлюза."""
    ip, port = STAND.rsplit(":", 1)
    want = "%08X:%04X" % (struct.unpack("<I", socket.inet_aton(ip))[0], int(port))
    n = 0
    with open("/proc/net/tcp") as f:
        for ln in f.readlines()[1:]:
            x = ln.split()
            if x[2] == want and x[3] not in ("0A", "07"):
                n += 1
    return n


def ctl(argv: list[str]) -> None:
    base = "http://127.0.0.1:3129"
    if argv[0] == "permit":
        body = json.dumps({"token": argv[1], "method": argv[2], "url": argv[3],
                           "on_abort": argv[4] if len(argv) > 4 else "502"}).encode()
        req = urllib.request.Request(base + "/", data=body, method="POST")
        print(urllib.request.urlopen(req, timeout=5).read().decode())
    elif argv[0] == "conns":
        print(conns())
    else:
        print(urllib.request.urlopen(f"{base}/{argv[0]}", timeout=5).read().decode())


def main() -> None:
    global seq
    srv = ThreadingHTTPServer(("127.0.0.1", 3129), Ctl)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", 3128))
    s.listen(64)
    rec(ev="ready", stand=STAND, deadline_s=DEADLINE_S)
    while True:
        c, _ = s.accept()
        seq += 1
        threading.Thread(target=handle, args=(c, seq), daemon=True).start()


if __name__ == "__main__":
    ctl(sys.argv[2:]) if sys.argv[1:2] == ["ctl"] else main()
