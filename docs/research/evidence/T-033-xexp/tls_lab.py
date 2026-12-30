"""T-033, эксперимент A: синтетический источник HTTPS, шлюз двух видов и клиент ZAP. Только localhost и внутренняя сеть."""
import http.client, json, socket, ssl, sys, threading, time, urllib.parse
C, ZAP, KEY = "/certs/", sys.argv[1], sys.argv[2]
SEEN, UP = [], []

def head(s):
    d = b""
    while b"\r\n\r\n" not in d:
        c = s.recv(4096)
        if not c: break
        d += c
    return d.decode("latin1")

BODY = b"<html><body>synthetic</body></html>"
RESP = (b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: s=1; HttpOnly; SameSite=Lax; Path=/\r\n"
        b"Content-Length: %d\r\nConnection: close\r\n\r\n" % len(BODY)) + BODY

def serve(port, fn, host="127.0.0.1"):
    l = socket.socket(); l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); l.bind((host, port)); l.listen(16)
    def loop():
        while True:
            c, _ = l.accept()
            def run():
                try: fn(c)
                except Exception as e: SEEN.append(("err", type(e).__name__))
                finally: c.close()
            threading.Thread(target=run, daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()

def origin(cert):
    x = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); x.load_cert_chain(C + cert + ".crt", C + cert + ".key")
    def fn(c):
        t = x.wrap_socket(c, server_side=True); head(t); t.sendall(RESP); t.close()
    return fn

def upstream(port, name="site.test"):
    """Закреплённый адрес (127.0.0.1:port), имя - только для SNI и проверки сертификата."""
    x = ssl.create_default_context(cafile=C + "realca.crt")
    try:
        t = x.wrap_socket(socket.create_connection(("127.0.0.1", port), 5), server_hostname=name)
        t.sendall(b"GET / HTTP/1.1\r\nHost: " + name.encode() + b"\r\nConnection: close\r\n\r\n")
        d = b""
        while (b := t.recv(4096)): d += b
        return "ok", d
    except ssl.SSLCertVerificationError as e: return "cert:" + e.verify_message, b""

area = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); area.load_cert_chain(C + "area.crt", C + "area.key")
def gate(c):
    first = head(c).split("\r\n")[0]
    SEEN.append(("proxy", first))
    if first.startswith("CONNECT "):
        c.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
        c = area.wrap_socket(c, server_side=True)
        SEEN.append(("tls", head(c).split("\r\n")[0]))
    r, d = upstream(9443); UP.append(r)
    c.sendall(d or b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"); c.close()

for p, cert in ((9443, "good"), (9444, "wrongname"), (9445, "expired"), (9446, "selfsigned")): serve(p, origin(cert))
serve(3128, gate, "0.0.0.0")
print("A1 проверка TLS шлюзом:", {n: upstream(p)[0] for n, p in (("верный", 9443), ("чужое имя", 9444), ("истёкший", 9445), ("недоверенный", 9446))})

ADDR = socket.gethostbyname(ZAP)
def api(path, **q):
    h = http.client.HTTPConnection(ADDR, 8090, timeout=20)
    h.request("GET", f"/JSON/{path}/?" + urllib.parse.urlencode(q), headers={"X-ZAP-API-Key": KEY, "Host": f"{ADDR}:8090"})
    return json.loads(h.getresponse().read())
for _ in range(60):
    try: print("ZAP", api("core/view/version")); break
    except Exception: time.sleep(1)
me = socket.gethostbyname(socket.gethostname())
print(api("pscan/action/enableAllScanners"), api("network/action/setHttpProxy", host=me, port="3128"), api("network/action/setHttpProxyEnabled", enabled="true"))

def reset(): SEEN.clear(); UP.clear(); api("core/action/newSession", name="", overwrite="true")
def raw(first, tunnel):
    s = socket.create_connection((ZAP, 8090), 20)
    if tunnel:
        s.sendall(b"CONNECT site.test:443 HTTP/1.1\r\nHost: site.test:443\r\n\r\n"); a = head(s).split("\r\n")[0]
        x = ssl._create_unverified_context(); s = x.wrap_socket(s, server_hostname="site.test")
    s.sendall(first.encode() + b" HTTP/1.1\r\nHost: site.test\r\nConnection: close\r\n\r\n")
    r = head(s).split("\r\n")[0]; s.close(); return r
def rules():
    for _ in range(40):
        if api("pscan/view/recordsToScan")["recordsToScan"] == "0": break
        time.sleep(.25)
    time.sleep(1)
    return sorted({(a["pluginId"], a["alert"]) for a in api("core/view/alerts", baseurl="", start="1", count="100")["alerts"]})
for name, first, tunnel in (("B1 http:// через ZAP, TLS только шлюз", "GET http://site.test/", False),
                            ("B2 CONNECT, TLS завершают ZAP и шлюз", "GET /", True),
                            ("B3 https:// без CONNECT к ZAP", "GET https://site.test/", False)):
    reset()
    try: r = raw(first, tunnel)
    except Exception as e: r = type(e).__name__
    print(f"\n{name}\n  клиент: {r}\n  шлюз видит: {SEEN}\n  источник: {UP}")
    m = api("core/view/messages", baseurl="", start="1", count="10")["messages"]
    print("  сообщения ZAP:", [x["requestHeader"].split("\r\n")[0] for x in m]); print("  правила:", rules())
