"""T-028 Q21 (exp10.sh): синтетический сервер обрывов (только для изолированного эксперимента; вымышленные данные).

Путь задаёт поведение: /ok — 200; /reset — запрос прочитан, RST без ответа; /close — запрос прочитан, FIN без
ответа; /partial — заголовки (Content-Length 100) и 10 байт, затем RST; /late — ответа нет 2 с, затем FIN;
/hang — ответа нет 12 с, затем FIN.
exp11: /redirect — 302 с относительным Location; /drip — 200, тело 5 байт по байту в секунду; /hdr — 200 и
строка «hdr» с строкой запроса, Host и именами заголовков.
exp12 (E24, обрыв тела шлюзом по D_gate): медленные тела по байту в секунду 12 с — /cldrip (Content-Length 12),
/chdrip (chunked), /closedrip (без длины, FIN); /headhold — заголовки (Content-Length 12), затем 12 с без FIN;
обрыв тела до срока — /clfin (Content-Length 100, 10 байт, FIN), /chrst и /chfin (один блок chunked, затем RST
или FIN без завершающего блока), /closerst и /closefin (без длины, 10 байт, RST или FIN); /chok — полный chunked.
exp13 (E25): /size/<байт> — 200, Content-Length, тело заданного размера потоком (большие ответы).
События тела: «body-done:<режим>» и «body-aborted:<режим>» (без пути, чтобы не попадать в счёт запросов).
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


def slow(c: socket.socket, name: str, head: bytes, parts: list[bytes], end: bytes = b"") -> None:
    """Заголовки, затем части по одной в секунду и завершение; обрыв клиентом — «body-aborted»."""
    try:
        c.sendall(head)
        for part in parts:
            time.sleep(1)
            c.sendall(part)
        if end:
            c.sendall(end)
        log(f"body-done:{name}")
    except OSError:
        log(f"body-aborted:{name}")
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
    elif path.endswith("/cldrip"):
        slow(c, "cldrip", b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\n", [b"x"] * 12)
    elif path.endswith("/chdrip"):
        head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
        slow(c, "chdrip", head, [b"1\r\nx\r\n"] * 12, b"0\r\n\r\n")
    elif path.endswith("/closedrip"):
        slow(c, "closedrip", b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n", [b"x"] * 12)
    elif path.endswith("/headhold"):
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\n")
        time.sleep(12)
        c.close()
    elif path.endswith("/clfin"):
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\n0123456789")
        time.sleep(0.2)
        c.shutdown(socket.SHUT_RDWR)
        c.close()
    elif path.endswith(("/chrst", "/chfin")):
        c.sendall(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\na\r\n0123456789\r\n")
        time.sleep(0.2)
        rst(c) if path.endswith("/chrst") else c.close()
    elif path.endswith(("/closerst", "/closefin")):
        c.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n0123456789")
        time.sleep(0.2)
        rst(c) if path.endswith("/closerst") else c.close()
    elif "/size/" in path:
        size = int(path.rsplit("/", 1)[1])
        block = b"x" * 65536
        try:
            c.sendall(f"HTTP/1.1 200 OK\r\nContent-Length: {size}\r\nConnection: close\r\n\r\n".encode())
            left = size
            while left:
                c.sendall(block[: min(left, len(block))])
                left -= min(left, len(block))
            log("body-done:size")
        except OSError:
            log("body-aborted:size")
        c.close()
    elif path.endswith("/chok"):
        c.sendall(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\nok\r\n0\r\n\r\n")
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
