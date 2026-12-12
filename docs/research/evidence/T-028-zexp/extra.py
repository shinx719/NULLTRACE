"""T-028 exp16 (checkpoint службы gate, GATE-S01/S02): синтетический стенд — только изолированный эксперимент,
вымышленные данные.

Путь задаёт ответ (каждый — одним `sendall`, кроме *-split/*-mid — две части с паузой 0,2 с; затем FIN):
/cl0extra — `Content-Length: 0` и 4 лишних байта; /headextra — ответ на HEAD с телом 5 байт; /204extra, /304extra —
1 лишний байт; /chextra — полный chunked и 1 лишний байт; /clsplit — `Content-Length: 5`, тело и 2 лишних байта во
второй части; /chbadmid — после первого блока chunked недопустимый размер блока; /chcrlfmid — блок без CRLF;
/amb1xx — 100 Continue, затем два `Content-Length`; /ok — 200 `ok`; /drip — `Content-Length: 100`, по байту в 0,1 с
(10 с); /tok — 200, в журнал — число полей `X-NT-Permit` в запросе (без значений); /host — 200, в журнал —
значения `Host`, полученные стендом.
Журнал: «conn N path» на каждое принятое соединение с запросом.
"""

import socket
import sys
import threading
import time

OK = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
CH = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
R: dict[str, tuple[bytes, ...]] = {
    "/cl0extra": (b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\nJUNK",),
    "/headextra": (b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",),
    "/204extra": (b"HTTP/1.1 204 No Content\r\n\r\nX",),
    "/304extra": (b"HTTP/1.1 304 Not Modified\r\n\r\nX",),
    "/chextra": (CH + b"5\r\nhello\r\n0\r\n\r\nX",),
    "/clsplit": (b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhel", b"loXX"),
    "/chbadmid": (CH + b"5\r\nhello\r\n", b"zz\r\nxx\r\n0\r\n\r\n"),
    "/chcrlfmid": (CH + b"5\r\nhello\r\n", b"2\r\nokXX0\r\n\r\n"),
    "/amb1xx": (
        b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nok",
    ),
    "/ok": (OK,),
    "/tok": (OK,),
    "/host": (OK,),
}
n = 0
lock = threading.Lock()


def log(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


def handle(c: socket.socket) -> None:
    global n
    data = b""
    c.settimeout(10)
    try:
        while b"\r\n\r\n" not in data:
            chunk = c.recv(4096)
            if not chunk:
                c.close()
                return
            data += chunk
    except OSError:
        c.close()
        return
    path = data.split(b" ", 2)[1].decode("ascii", "replace")
    key = "/" + path.rsplit("/", 1)[-1]
    with lock:
        n += 1
        log(f"conn {n} {path}")
        lines = data.split(b"\r\n\r\n")[0].decode("latin-1").split("\r\n")[1:]
        if key == "/tok":
            log(f"tok-fields {sum(ln.lower().startswith('x-nt-permit:') for ln in lines)}")
        if key == "/host":
            log(f"host {[ln.split(':', 1)[1].strip() for ln in lines if ln.lower().startswith('host:')]}")
    try:
        if key == "/drip":
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n")
            for _ in range(100):
                time.sleep(0.1)
                c.sendall(b"x")
        else:
            for i, part in enumerate(R.get(key, (OK,))):
                if i:
                    time.sleep(0.2)
                c.sendall(part)
            time.sleep(0.3)
    except OSError:
        log("aborted")
    c.close()


s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", 8080))  # только internal-сеть стенда
s.listen(64)
log("ready")
while True:
    conn, _ = s.accept()
    threading.Thread(target=handle, args=(conn,), daemon=True).start()
