"""Все ответы чтения (результаты, сравнения, отчёты JSON/HTML) для каждой записи БД → файл."""
import json, sys, re
from pathlib import Path
from fastapi.testclient import TestClient
import nulltrace
from nulltrace.config import Settings, sqlite_url_for
from nulltrace.main import create_app
db, out = Path(sys.argv[1]), Path(sys.argv[2])
if "upgrade" in sys.argv:
    from nulltrace.db.migrate import upgrade; upgrade(sqlite_url_for(db))
c = TestClient(create_app(Settings(database_url=sqlite_url_for(db))), base_url="http://localhost", raise_server_exceptions=False)
res = {}
def drop(x):
    if isinstance(x, dict): return {k: drop(v) for k, v in x.items() if k != "generated_at"}
    return [drop(v) for v in x] if isinstance(x, list) else x
def get(u):
    r = c.get(u); ct = r.headers.get("content-type", "")
    res[u] = [r.status_code, drop(r.json()) if "json" in ct else re.sub(r"\d{4}-\d\d-\d\d[ T]\d\d:\d\d(:\d\d)?", "T", r.text)]
    return r
with c:
    def every(p):
        o, items = 0, []
        while True:
            j = get(f"{p}?limit=100&offset={o}").json(); items += j["items"]; o += 100
            if o >= j["total"]: return items
    audits = every("/v1/audits"); web = c.get("/v1/audits?limit=1").status_code
    done = [a for a in audits if a["status"] == "COMPLETED"]
    for a in done:
        b = f"/v1/audits/{a['id']}"
        for u in ("/summary","/endpoints","/findings","/endpoints?service=true","/findings?service=true","/report","/report?format=json"): get(b+u)
    cmp = every("/v1/comparisons")
    for a in cmp:
        b = f"/v1/comparisons/{a['id']}"
        for u in ("","/endpoints","/findings","/endpoints?service=true","/findings?service=true","/report","/report?format=json"): get(b+u)
codes = {}
for s, _ in res.values(): codes[s] = codes.get(s, 0) + 1
print(Path(nulltrace.__file__).parts[-5:-2], "аудитов COMPLETED", len(done), "сравнений", len(cmp), "ответов", len(res), "коды", codes)
out.write_text(json.dumps(res, sort_keys=True, ensure_ascii=False), encoding="utf-8")
