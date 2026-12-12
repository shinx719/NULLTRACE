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

exp13 (E25): `admit` (допуск) отдельно от `upstream-connect` (соединение установлено, `peer_mac` — MAC соседа
из /proc/net/arp шлюза); отказ соединения — `upstream-connect-failed` с классом (`refused`, `timeout`,
`unreachable`); по концу сообщения соединение со стендом закрывается сбросом (без FIN_WAIT2); `GATE_TTL_S`,
`GATE_RECV_DELAY_S`; `ctl conns` — состояния сокетов.
GATE-02: оба сокета закрываются на всех путях — `handle` оборачивает обработку и в `finally` сбрасывает
незакрытый сокет ZAP (в т. ч. при исключении не из `OSError`); отправка ZAP — со сроком `D_gate` (остановка ZAP
не удерживает поток дольше срока), ответ шлюза — со сроком 2 с. Тест: `test_gate.py` (Linux).
exp12 (E24): строгая разметка ответа стенда (`Framing`): `length:<n>`, `chunked`, `none` (HEAD, 204, 304) —
обмен завершается шлюзом сразу по концу сообщения (`why=complete`, FIN в обе стороны); `close` (без длины) и любые
противоречия (несколько `Content-Length`, `Content-Length` вместе с `Transfer-Encoding`, иной `Transfer-Encoding`,
1xx, лишние байты) — `ambiguous`: полнота не доказуема. События `upstream-response` (код, разметка) и в
`upstream-closed` — `complete`, `bytes_up` (от стенда), `bytes` (передано ZAP).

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
TTL_S = float(os.environ.get("GATE_TTL_S", "0"))  # exp13: срок разрешения до расходования (0 — без срока)
RECV_DELAY_S = float(os.environ.get("GATE_RECV_DELAY_S", "0"))  # exp13: искусственная задержка доставки запроса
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
        c.settimeout(2)
        c.sendall(head.encode() + body)
    except OSError:
        pass
    c.close()


def deny(c: socket.socket, conn: int, why: str, **kw) -> None:
    rec(ev="deny", conn=conn, why=why, **kw)
    reply(c, 403, why)


class Framing:
    """Инкрементальный разбор ответа стенда: заголовки, затем тело по разметке. Только длины и код."""

    def __init__(self, method: str) -> None:
        self.method = method
        self.head = b""
        self.status: int | None = None
        self.kind: str | None = None  # length | chunked | none | close | ambiguous
        self.length = 0  # length: Content-Length
        self.left = 0  # length: осталось байт тела; chunked: байт текущего блока
        self.cstate = "size"  # chunked: size | data | data-crlf | trailer
        self.line = b""
        self.complete = False
        self.error: str | None = None

    def _headers(self) -> None:
        raw, _, rest = self.head.partition(b"\r\n\r\n")
        lines = raw.decode("latin-1").split("\r\n")
        parts = lines[0].split(" ", 2)
        try:
            self.status = int(parts[1])
        except (IndexError, ValueError):
            self.status, self.kind = None, "ambiguous"
            return
        cl = [v.strip() for k, _, v in (ln.partition(":") for ln in lines[1:]) if k.strip().lower() == "content-length"]
        te = [v.strip().lower() for k, _, v in (ln.partition(":") for ln in lines[1:])
              if k.strip().lower() == "transfer-encoding"]
        if 100 <= self.status < 200:
            self.kind = "ambiguous"  # 1xx в эксперименте не поддерживается
        elif self.method == "HEAD" or self.status in (204, 304):
            self.kind = "none"
        elif te and cl or len(cl) > 1 or len(te) > 1:
            self.kind = "ambiguous"
        elif te:
            self.kind = "chunked" if te == ["chunked"] else "ambiguous"
        elif cl:
            self.kind = "length" if cl[0].isdigit() else "ambiguous"
            self.left = self.length = int(cl[0]) if self.kind == "length" else 0
        else:
            self.kind = "close"
        if self.kind == "none" or self.kind == "length" and self.left == 0:
            self.complete = True
        self.feed_body(rest)

    def feed(self, data: bytes) -> None:
        if self.kind is None:
            self.head += data
            if b"\r\n\r\n" in self.head:
                self._headers()
            elif len(self.head) > 16384:
                self.kind, self.error = "ambiguous", "head-too-large"
            return
        self.feed_body(data)

    def feed_body(self, data: bytes) -> None:
        if not data:
            return
        if self.complete or self.kind in ("none", "ambiguous"):
            self.error = self.error or "extra-bytes"
            self.complete = False
            return
        if self.kind == "length":
            if len(data) > self.left:
                self.error, self.complete = "extra-bytes", False
                return
            self.left -= len(data)
            self.complete = self.left == 0
        elif self.kind == "chunked":
            self._chunked(data)

    def _chunked(self, data: bytes) -> None:
        i = 0
        while i < len(data):
            if self.cstate == "data":
                take = min(self.left, len(data) - i)
                self.left -= take
                i += take
                if self.left == 0:
                    self.cstate, self.line = "data-crlf", b""
                continue
            self.line += data[i : i + 1]
            i += 1
            if not self.line.endswith(b"\r\n"):
                if len(self.line) > 1024:
                    self.kind, self.error = "ambiguous", "chunk-line"
                    return
                continue
            line, self.line = self.line[:-2], b""
            if self.cstate == "data-crlf":
                if line:
                    self.kind, self.error = "ambiguous", "chunk-crlf"
                    return
                self.cstate = "size"
            elif self.cstate == "size":
                try:
                    self.left = int(line.split(b";", 1)[0], 16)
                except ValueError:
                    self.kind, self.error = "ambiguous", "chunk-size"
                    return
                self.cstate = "data" if self.left else "trailer"
            elif self.cstate == "trailer" and not line:
                self.complete = True
                if i < len(data):
                    self.error, self.complete = "extra-bytes", False
                return


def handle(c: socket.socket, conn: int) -> None:
    """Обработка входящего соединения; оба сокета закрыты на любом пути (GATE-02)."""
    try:
        _handle(c, conn)
    except Exception as e:  # noqa: BLE001 - любой сбой обработки: учёт и закрытие, не утечка сокета
        rec(ev="handler-error", conn=conn, err=type(e).__name__)
    finally:
        if c.fileno() != -1:
            rst(c)


def _handle(c: socket.socket, conn: int) -> None:
    global active
    if RECV_DELAY_S:
        time.sleep(RECV_DELAY_S)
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
    if TTL_S and time.monotonic() - p["issued"] > TTL_S:
        return deny(c, conn, "permit-expired", age_ms=int((time.monotonic() - p["issued"]) * 1000), **info)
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
    rec(ev="admit", conn=conn, permit=info["permit"], age_ms=int((time.monotonic() - p["issued"]) * 1000))
    sent = 0
    up = 0
    why = "?"
    u = None
    fr = Framing(method)
    reported = False
    try:
        try:
            u = socket.create_connection((ip, int(port)), timeout=2)
        except OSError as e:
            cls = ("refused" if isinstance(e, ConnectionRefusedError) else
                   "timeout" if isinstance(e, TimeoutError) else
                   "unreachable" if e.errno in (113, 101) else type(e).__name__)
            rec(ev="upstream-connect-failed", conn=conn, permit=info["permit"], cls=cls)
            raise
        rec(ev="upstream-connect", conn=conn, peer_mac=arp_mac(ip), **info)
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
                if up + len(chunk) > MAX_BYTES:
                    why = "max-bytes"
                    break
                up += len(chunk)
                fr.feed(chunk)
                if fr.kind is not None and not reported:
                    reported = True
                    rec(ev="upstream-response", conn=conn, permit=info["permit"], status=fr.status,
                        framing=fr.kind if fr.kind != "length" else f"length:{fr.length}")
                c.settimeout(max(DEADLINE_S - (time.monotonic() - t0), 0.001))  # ZAP не читает — срок D_gate
                try:
                    c.sendall(chunk)
                except TimeoutError:
                    why = "deadline"
                    break
                except OSError:
                    why = "downstream-error"
                    break
                c.setblocking(False)
                sent += len(chunk)
                if fr.error:
                    why = "framing-error"
                    break
                if fr.complete:
                    why = "complete"
                    break
    except OSError as e:
        why = f"upstream-error:{type(e).__name__}"
    finally:
        if u is not None:
            u.close() if why == "upstream-fin" else rst(u)  # по концу сообщения — сброс: нет FIN_WAIT2
        with lock:
            active -= 1
        rec(ev="upstream-closed", conn=conn, permit=info["permit"], why=why, bytes=sent,
            ms=int((time.monotonic() - t0) * 1000), bytes_up=up, complete=fr.complete,
            framing=fr.kind, framing_error=fr.error)
    # Ответ ZAP: обрыв до первого байта — 502 (или зеркальный RST для проверки отклонения повторов).
    if sent == 0 and why in ("upstream-reset", "upstream-fin", "deadline") or why.startswith("upstream-error"):
        if p["on_abort"] == "mirror":
            rst(c)
        else:
            c.setblocking(True)
            reply(c, 502, f"upstream-abort:{why}")
    elif why in ("upstream-fin", "complete"):
        c.setblocking(True)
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
                                       "issued": time.monotonic(),
                                       "state": "issued"}
        rec(ev="permit", permit=tid(q["token"]), method=q["method"], url=q["url"], ok=fresh)
        self._send({"ok": fresh})

    def do_GET(self) -> None:
        with lock:
            obj = {"/ledger": list(ledger), "/active": {"active": active}}.get(self.path)
        self._send(obj)


def arp_mac(ip: str) -> str | None:
    """MAC соседа по /proc/net/arp пространства шлюза (после соединения запись есть, если сосед ответил)."""
    with open("/proc/net/arp") as f:
        for ln in f.readlines()[1:]:
            x = ln.split()
            if x[0] == ip and x[3] != "00:00:00:00:00:00":
                return x[3]
    return None


TCP_STATES = {"01": "ESTABLISHED", "02": "SYN_SENT", "04": "FIN_WAIT1", "05": "FIN_WAIT2", "06": "TIME_WAIT",
              "08": "CLOSE_WAIT", "09": "LAST_ACK", "0B": "CLOSING"}


def conns() -> str:
    """Сокеты к GATE_STAND в /proc/net/tcp (кроме LISTEN/CLOSE), независимо от учёта шлюза: число и состояния.

    TIME_WAIT данных не передаёт; прочие состояния — возможный незавершённый обмен (exp12).
    """
    ip, port = STAND.rsplit(":", 1)
    want = f"{struct.unpack('<I', socket.inet_aton(ip))[0]:08X}:{int(port):04X}"
    states: dict[str, int] = {}
    with open("/proc/net/tcp") as f:
        for ln in f.readlines()[1:]:
            x = ln.split()
            if x[2] == want and x[3] not in ("0A", "07"):
                name = TCP_STATES.get(x[3], x[3])
                states[name] = states.get(name, 0) + 1
    return f"{sum(states.values())} {json.dumps(states, sort_keys=True)}"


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
