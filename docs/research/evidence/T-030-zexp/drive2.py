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

def settle():
    time.sleep(1.5)
    while int(api("pscan/view/recordsToScan")["recordsToScan"]) or api("pscan/view/currentTasks")["currentTasks"]: time.sleep(.3)
def show(tag):
    settle()
    ids = {m["id"]: " ".join([m["requestHeader"].split()[0], m["requestHeader"].split()[1].split("8080")[1]]) for m in api("core/view/messages", start="1", count="50")["messages"] if m["type"] == "1"}
    al = api("core/view/alerts", start="1", count="500")["alerts"]
    by = {}
    for a in al: by.setdefault(a["messageId"], []).append(a["alertRef"])
    print(tag, "total", len(al), "messages", len(ids), {f"{i} {ids[i]}": sorted(v) for i, v in by.items()})
def wipe():
    print("deleteAllAlerts", api("alert/action/deleteAllAlerts"), "left", api("core/view/numberOfAlerts"), "messages", api("core/view/numberOfMessages"))
send("GET", "/account", None, cookie); show("phase1 login+verify"); wipe()
send("GET", "/account", None, cookie); send("GET", "/tickets", None, cookie); show("phase2 routes"); wipe()
send("POST", "/logout", b"", cookie); print("after logout", send("GET", "/account", None, cookie)[0]); show("phase3 logout+verify"); wipe()
send("GET", "/login"); send("HEAD", "/login"); show("GET then HEAD same url"); wipe()
send("HEAD", "/login"); send("GET", "/login"); show("HEAD then GET same url")
open("/tmp/ck", "w").write(cookie.split("=")[1])
