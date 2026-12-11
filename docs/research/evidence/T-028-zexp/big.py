"""Синтетический сервер эксперимента T-028: /size/<байт> — тело заданного размера, /slow/<с> — задержка,
/redir — 302 на другой хост, /marker — маркер в заголовке и теле. Журнал событий соединения — stderr."""

import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MARK = b"NTEXPMARKER7f3a9c"


def log(s):
    print(f"{time.monotonic():.3f} {s}", file=sys.stderr, flush=True)


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        return

    def setup(self):
        super().setup()
        log(f"conn-open port={self.client_address[1]}")

    def finish(self):
        log(f"conn-close port={self.client_address[1]}")
        super().finish()

    def do_GET(self):
        p = self.path
        log(f"begin {self.command} {p} host={self.headers.get('Host')} conn={self.headers.get('Connection')} port={self.client_address[1]}")
        try:
            if p.startswith("/size/"):
                n = int(p.split("/")[2])
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(n))
                self.end_headers()
                chunk = b"a" * 65536
                sent = 0
                while sent < n:
                    k = min(len(chunk), n - sent)
                    self.wfile.write(chunk[:k])
                    sent += k
                log(f"sent {p} {sent}")
            elif p.startswith("/slow/"):
                d = float(p.split("/")[2])
                self.connection.settimeout(0.1)
                end = time.monotonic() + d
                while time.monotonic() < end:
                    try:
                        if self.connection.recv(1, 0x2) == b"":
                            log(f"closed-by-peer {p}")
                            return
                    except TimeoutError:
                        continue
                    except OSError:
                        log(f"closed-by-peer {p}")
                        return
                self.connection.settimeout(None)
                body = b"slow-done"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                log(f"answered {p}")
            elif p.startswith("/drip/"):  # /drip/<интервал>/<байт>: заголовки сразу, тело по байту
                iv, n = float(p.split("/")[2]), int(p.split("/")[3])
                self.send_response(200)
                self.send_header("Content-Length", str(n))
                self.end_headers()
                self.wfile.flush()
                for k in range(n):
                    time.sleep(iv)
                    self.wfile.write(b"d")
                    self.wfile.flush()
                    log(f"drip {p} {k + 1}")
                log(f"answered {p}")
            elif p == "/redir":
                self.send_response(302)
                self.send_header("Location", "http://other-host:8080/x")
                self.send_header("Content-Length", "0")
                self.end_headers()
                log("answered /redir")
            elif p == "/marker":
                body = b"<p>" + MARK + b"</p>"
                self.send_response(200)
                self.send_header("X-Exp", MARK.decode())
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                log("answered /marker")
            else:
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")
                log(f"answered {p}")
        except (BrokenPipeError, ConnectionResetError) as e:
            log(f"peer-reset {p} {type(e).__name__}")

    do_HEAD = do_GET


ThreadingHTTPServer(("0.0.0.0", 8080), H).serve_forever()
