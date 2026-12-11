"""Клиент эксперимента T-028 (внутри сети эксперимента): API ZAP и запросы через прокси."""

import json
import socket
import sys
import time
import urllib.parse
import urllib.request

ZAP = sys.argv[1]  # адрес web-zap (IP)
CRLF = chr(13) + chr(10)
KEY = open("/run/k").read().strip()


def api(path, **params):
    url = f"http://{ZAP}:8090/JSON/{path}/"
    if params:
        url += "?" + urllib.parse.urlencode(params)
    req = urllib.request.Request(url, headers={"X-ZAP-API-Key": KEY})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            raw = r.read()
            return r.status, raw
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def proxy(url, host=None, readmax=65536, abort_s=None):
    t0 = time.monotonic()
    s = socket.create_connection((ZAP, 8090), timeout=10)
    h = host or urllib.parse.urlsplit(url).netloc
    s.sendall(f"{__import__('os').environ.get('M','GET')} {url} HTTP/1.1\r\nHost: {h}\r\nConnection: close\r\n\r\n".encode())
    got = b""
    if abort_s is not None:
        s.settimeout(abort_s)
    try:
        while len(got) < readmax:
            b = s.recv(min(65536, readmax - len(got)))
            if not b:
                break
            got += b
    except TimeoutError:
        pass
    s.close()
    line = got.split(b"\r\n", 1)[0].decode(errors="replace")
    return line, len(got), round(time.monotonic() - t0, 2)


def main():
    cmd = sys.argv[2]
    if cmd == "api":
        params = dict(a.split("=", 1) for a in sys.argv[4:])
        st, raw = api(sys.argv[3], **params)
        print(f"api {sys.argv[3]} -> {st} {len(raw)}B {raw[:600].decode(errors='replace')}")
    elif cmd == "proxy":
        url = sys.argv[3]
        host = sys.argv[4] if len(sys.argv) > 4 and sys.argv[4] != "-" else None
        readmax = int(sys.argv[5]) if len(sys.argv) > 5 else 65536
        abort_s = float(sys.argv[6]) if len(sys.argv) > 6 else None
        print("proxy", url, "->", proxy(url, host, readmax, abort_s))
    elif cmd == "raw":  # сырые байты в прокси: argv[3] — python-литерал bytes, argv[4] — пауза до закрытия
        s = socket.create_connection((ZAP, 8090), timeout=10)
        s.sendall(eval(sys.argv[3]))  # noqa: S307 - литерал из скрипта эксперимента
        time.sleep(float(sys.argv[4]))
        s.close()
        print("raw sent", len(eval(sys.argv[3])))
    elif cmd == "ka":  # два запроса в одном соединении клиента без Connection: close
        u = sys.argv[3]
        s = socket.create_connection((ZAP, 8090), timeout=10)
        for path in ("/k1", "/k2"):
            s.sendall(f"GET {u}{path} HTTP/1.1{CRLF}Host: x{CRLF}{CRLF}".encode())
            time.sleep(1)
            print("ka", path, s.recv(65536).split(CRLF.encode(), 1)[0])
        s.close()
    elif cmd == "msgs":  # сводка сообщений без тел
        st, raw = api("core/view/messages", start="0", count="50")
        d = json.loads(raw)
        print(f"messages reply {len(raw)}B")
        for m in d.get("messages", []):
            rh = m.get("requestHeader", "").split("\r\n")
            sh = m.get("responseHeader", "").split("\r\n")
            host = [x for x in rh if x.lower().startswith(("host:", "connection:"))]
            print(
                f"  id={m.get('id')} type={m.get('type')} req={rh[0][:90]!r} {host} res={sh[0][:40]!r}"
                f" rtt={m.get('rtt')} resBodyLen={len(m.get('responseBody', ''))}"
                f" keys={sorted(m)[:20]}"
            )


main()
