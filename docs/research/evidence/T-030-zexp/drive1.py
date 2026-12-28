# Внутри контейнера стенда: запросы через ZAP и чтение API. Значения секретов не печатаются.
import json, socket, sys, time, urllib.parse, urllib.request, re
ZAP, STAND, KEY, PW, USER = sys.argv[1], sys.argv[2] + ":8080", *json.loads(sys.stdin.readline())
def api(path, **p):
    q = "?" + urllib.parse.urlencode(p) if p else ""
    r = urllib.request.Request(f"http://{ZAP}:8090/JSON/{path}/{q}", headers={"X-ZAP-API-Key": KEY})
    op = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    return json.load(op.open(r, timeout=20))
def send(method, path, body=None, cookie=None):
    h = [f"{method} http://{STAND}{path} HTTP/1.1", f"Host: {STAND}", "User-Agent: exp", "Accept: */*"]
    if cookie: h.append(f"Cookie: {cookie}")
    if body is not None:
        if body: h.append("Content-Type: application/x-www-form-urlencoded")
        h.append(f"Content-Length: {len(body)}")
    h += ["X-NT-Permit: " + "0" * 32, "Connection: close", "", ""]
    s = socket.create_connection((ZAP, 8090), timeout=10)
    s.sendall("\r\n".join(h).encode() + (body or b""))
    out = b""
    while (c := s.recv(65536)): out += c
    s.close()
    head = out.split(b"\r\n\r\n", 1)[0].decode("latin-1").split("\r\n")
    ck = [l.split(":", 1)[1].strip() for l in head if l.lower().startswith("set-cookie:")]
    return int(head[0].split()[1]), ck
api("core/action/newSession"); api("pscan/action/enableAllScanners"); api("pscan/action/setScanOnlyInScope", onlyInScope="false")
body = urllib.parse.urlencode({"username": USER, "password": PW}).encode()
st, ck = send("POST", "/login", body); cookie = ck[0].split(";")[0]
print("login", st, "set-cookie", len(ck))
seq = [("GET", "/account", None), ("GET", "/account", None), ("GET", "/tickets", None), ("POST", "/logout", b""), ("GET", "/account", None)]
print("codes", [(m, p, send(m, p, b, cookie)[0]) for m, p, b in seq])
time.sleep(3)
while int(api("pscan/view/recordsToScan")["recordsToScan"]): time.sleep(.5)
msgs = [m for m in api("core/view/messages", start="1", count="50")["messages"] if m["type"] == "1"]
ids = {}
for m in msgs:
    l = m["requestHeader"].split("\r\n"); ids[m["id"]] = l[0].split()[0] + " " + l[0].split()[1].split("8080")[1]
    names = [x.split(":")[0] for x in l[1:] if x]
    ckv = [x.split(":",1)[1].strip() for x in l if x.lower().startswith("cookie:")]
    print("msg", m["id"], ids[m["id"]], m["responseHeader"].split()[1], "hdr", names, "body==sent", m["requestBody"].encode() == (body if "/login" in ids[m["id"]] else b""), "cookie==sent", ckv == ([] if "/login" in ids[m["id"]] else [cookie]))
al = api("core/view/alerts", start="1", count="500")["alerts"]
by = {}
for a in al: by.setdefault(a["messageId"], []).append(a["alertRef"])
for i in ids: print("alerts", i, ids[i], sorted(by.get(i, [])))
print("alerts total", len(al), "numberOfAlerts", api("core/view/numberOfAlerts")["numberOfAlerts"])
raw = json.dumps(al); print("alert text has password", PW in raw, "cookie", cookie.split("=")[1] in raw)
open("/tmp/ck", "w").write(cookie.split("=")[1])
if len(sys.argv) > 3: print("newSession", api("core/action/newSession"))
