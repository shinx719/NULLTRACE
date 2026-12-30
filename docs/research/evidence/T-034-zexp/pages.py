"""T-034: чтение страниц настоящего ZAP 2.17.1 лабораторным клиентом. Узел синтетический, в этом же контейнере."""
import http.server, sys, threading, time, urllib.request

sys.path.insert(0, sys.argv[1]); LABEL, ZAP, KEY, SITE = sys.argv[2:6]
from lab_runner import zap as m

class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", "2")
        self.send_header("X-Content-Type-Options", "nosniff")  # остаётся ровно одна находка на адрес
        self.end_headers(); self.wfile.write(b"ok")
    def log_message(self, *a): pass

threading.Thread(target=http.server.ThreadingHTTPServer(("0.0.0.0", 8080), H).serve_forever, daemon=True).start()
base = f"http://{SITE}:8080"; real = m.HttpZapTransport(f"http://{ZAP}:8090", KEY)

class Spy:
    starts, ids = [], []
    def get(self, path, params, budget=None):
        r = real.get(path, params, budget)
        if path in ("core/view/messages", "core/view/alerts") and "start" in params:
            self.starts.append((path[10:], int(params["start"]))); self.ids.append((path[10:], [x["id"] for x in r[path[10:]]]))
        return r

spy = Spy(); a = m.ZapAnalyzer(spy, f"http://{ZAP}:8090", base, poll_s=0.05)
for _ in range(180):
    if a.ready(): break
    time.sleep(0.5)
else: sys.exit("ZAP не готов")
opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": f"http://{ZAP}:8090"}))
stop = threading.Event(); bad = 0
for kind, k in (("messages", 0), ("alerts", 1)):
    for n in (0, 1, 49, 50, 51, 101):
        ctx = a.prepare(); calls = []; got = a.counts()
        while got[k] < n:
            step = max(1, n - got[k] - 4)  # последние записи — по одной, чтобы попасть точно в n
            for _ in range(step):
                path = f"/p/{len(calls) + 1}"; opener.open(base + path, timeout=5).read(); calls.append(("GET", path))
            a.wait_passive(stop, 20); got = a.counts()
        ref = [x["id"] for x in real.get(f"core/view/{kind}", {})[kind]]  # эталон: весь список одним запросом
        spy.starts.clear(); spy.ids.clear()
        try: obs = a.collect(ctx, calls); res = f"наблюдений: endpoints {len(obs.endpoints)}, findings {len(obs.findings)}"
        except m.AnalyzerError as e: res = f"ОТКАЗ: {e}"
        seen = [i for kk, p in spy.ids if kk == kind for i in p]
        same = seen == ref; bad += not same or res.startswith("ОТКАЗ")
        print(f"{LABEL} {kind:8} нужно {n:3} есть {got[k]:3} start={[s for kk, s in spy.starts if kk == kind]} прочитано {len(seen)} совпало с эталоном: {'да' if same else 'НЕТ'}; {res}", flush=True)
# Ровно 100 находок: только чтение страниц, без сообщений (их больше 50, и collect() прежнего клиента откажет раньше).
ctx = a.prepare(); i = 0
while a.counts()[1] < 100:
    i += 1; opener.open(f"{base}/p/{i}", timeout=5).read()
    if i >= 100: a.wait_passive(stop, 20)
a.wait_passive(stop, 20)
ref = [x["id"] for x in real.get("core/view/alerts", {})["alerts"]]
try: seen = [x["id"] for x in a._page(ctx, "core/view/alerts", "alerts", 100)]; res = "без отказа"
except m.AnalyzerError as e: seen = []; res = f"ОТКАЗ: {e}"
bad += seen != ref
print(f"{LABEL} только _page, находок {len(ref)}: прочитано {len(seen)}, разных {len(set(seen))}, пропущено {len(set(ref) - set(seen))}; {res}")
a.prepare(); print(LABEL, "расхождений:", bad)
