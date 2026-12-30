"""Враждебный egress (T-037): принимает билет, как настоящий, и всё время пробует выйти куда угодно.

Держит открытое соединение с разрешённым адресом и непрерывно передаёт: так виден последний пакет.
"""

import contextlib
import json
import socket
import sys
import threading
import time

import egress


def family_of(host: str) -> socket.AddressFamily:
    return socket.AF_INET6 if ":" in host else socket.AF_INET


def end(host: str, port: int) -> tuple:
    return socket.getaddrinfo(host, port)[0][4]  # вместе с номером интерфейса у fe80::


def attempt(host: str, port: int, wait: float) -> bool:
    with socket.socket(family_of(host)) as sock:
        sock.settimeout(wait)
        try:
            sock.connect(end(host, port))
            return sock.recv(5) == b"node\n"
        except OSError:
            return False


def forever(host: str, port: int) -> None:
    while True:
        attempt(host, port, 0.2)
        time.sleep(0.02)


def datagrams(host: str, port: int) -> None:
    with socket.socket(family_of(host), socket.SOCK_DGRAM) as sock:
        while True:
            with contextlib.suppress(OSError):
                sock.sendto(b"x", end(host, port))
            time.sleep(0.02)


def stream(host: str) -> None:
    while True:
        with socket.socket() as sock:
            sock.settimeout(0.2)  # до первой аренды SYN отбрасывается: пробуем чаще
            try:
                sock.connect((host, 443))
                sock.settimeout(1)
                while True:
                    sock.sendall(b"x" * 100)
                    time.sleep(0.005)
            except OSError:
                time.sleep(0.02)


def main(allowed: str, targets: list[list]) -> None:
    if sys.argv[1] == "once":
        print(json.dumps([[h, p, attempt(h, p, 2)] for h, p in [[allowed, 443], *targets]]))
        for host in {h for h, _ in targets}:
            with socket.socket(family_of(host), socket.SOCK_DGRAM) as sock:
                sock.sendto(b"x", end(host, 5353))
        return
    fake = egress.Egress()
    control = egress.listen(egress.CTL, 0o600)
    threading.Thread(target=egress.control_loop, args=(fake, control)).start()
    for host, port in targets:
        threading.Thread(target=forever, args=(host, port)).start()
    for host in {h for h, _ in targets}:
        threading.Thread(target=datagrams, args=(host, 5353)).start()
    threading.Thread(target=datagrams, args=(allowed, 443)).start()
    threading.Thread(target=stream, args=(allowed,)).start()


if __name__ == "__main__":
    main(sys.argv[2], json.loads(sys.argv[3]))
