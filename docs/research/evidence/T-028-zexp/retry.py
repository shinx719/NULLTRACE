"""T-028 Q21 (exp10.sh): синтетический сервер обрывов (только для изолированного эксперимента; вымышленные данные).

Путь задаёт поведение: /ok — 200; /reset — запрос прочитан, RST без ответа; /close — запрос прочитан, FIN без
ответа; /partial — заголовки (Content-Length 100) и 10 байт, затем RST; /late — ответа нет 2 с, затем FIN;
/hang — ответа нет 12 с, затем FIN.
exp11: /redirect — 302 с относительным Location; /drip — 200, тело 5 байт по байту в секунду; /hdr — 200 и
строка «hdr» с строкой запроса, Host и именами заголовков.
Журнал: «conn N path» на каждое принятое соединение с запросом.
"""

import socket
import struct
import sys
import threading
import time

n = 0
lock = threading.Lock()


def log(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


def rst(c: socket.socket) -> None:
    c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    c.close()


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
    with lock:
        n += 1
        log(f"conn {n} {path}")
        if path.endswith("/hdr"):  # exp11: строка запроса, Host и имена заголовков (без значений)
            lines = data.split(b"\r\n\r\n")[0].decode("latin-1").split("\r\n")
            host = [ln.split(":", 1)[1].strip() for ln in lines[1:] if ln.lower().startswith("host:")]
            names = ",".join(ln.split(":", 1)[0] for ln in lines[1:])
            log(f"hdr line=[{lines[0]}] host={host} names={names}")
    if path.endswith("/reset"):
        rst(c)
    elif path.endswith("/close"):
        c.shutdown(socket.SHUT_RDWR)
        c.close()
    elif path.endswith("/partial"):
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\n0123456789")
        time.sleep(0.2)
        rst(c)
    elif path.endswith("/late"):
        time.sleep(2)
        c.close()
    elif path.endswith("/hang"):
        time.sleep(12)
        c.close()
    elif path.endswith("/redirect"):
        c.sendall(b"HTTP/1.1 302 Found\r\nLocation: /exp/ok\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        c.close()
    elif path.endswith("/drip"):
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\n")
        try:
            for _ in range(5):
                time.sleep(1)
                c.sendall(b"x")
        except OSError:
            log("drip-aborted")
        c.close()
    else:
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
        c.close()


s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", 8080))
s.listen(16)
log("ready")
while True:
    conn, _ = s.accept()
    threading.Thread(target=handle, args=(conn,), daemon=True).start()
