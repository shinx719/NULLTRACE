"""Узел стенда T-037: разрешённый сайт и канарейки. Каждое обращение - строка «порт источник»."""

import socket
import socketserver
import sys
import threading


class Sink(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        port = self.server.server_address[1]
        print(port, self.client_address[0], flush=True)
        try:
            self.request.sendall(b"node\n")
            while self.request.recv(65536):
                pass
        except OSError:
            return


class Udp(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        print("udp", self.client_address[0], flush=True)


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 1024


class Server6(Server):
    address_family = socket.AF_INET6


def main(address: str, ports: list[int]) -> None:
    kind = Server6 if ":" in address else Server
    for port in ports:
        threading.Thread(target=kind((address, port), Sink).serve_forever).start()
    if ":" not in address:
        udp = socketserver.UDPServer((address, 5353), Udp)
        threading.Thread(target=udp.serve_forever).start()


if __name__ == "__main__":
    main(sys.argv[1], [int(p) for p in sys.argv[2:]])
