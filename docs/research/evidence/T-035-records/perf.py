"""Время чтения: медиана и разброс, 1 прогрев; число запросов SQL и пик памяти Python на один load."""
import sqlite3, statistics as st, sys, time, tracemalloc, uuid
from pathlib import Path
from fastapi.testclient import TestClient
from sqlalchemy import event
import nulltrace
from nulltrace.config import Settings, sqlite_url_for
from nulltrace.main import create_app
db, name, n = Path(sys.argv[1]), sys.argv[2], int(sys.argv[3])
with sqlite3.connect(db) as c:
    rows = c.execute("SELECT a.id, a.mode, (SELECT count(*) FROM audit_plan_step WHERE audit_id=a.id), (SELECT count(*) FROM finding WHERE audit_id=a.id), (SELECT count(*) FROM finding_occurrence WHERE audit_id=a.id) k FROM audit a WHERE a.mode='GRAY_BOX' ORDER BY k DESC LIMIT 1").fetchone()
    cmp = c.execute("SELECT id FROM comparison LIMIT 1").fetchone()[0]
a, cmp = str(uuid.UUID(rows[0])), str(uuid.UUID(cmp))
print(f"[{Path(nulltrace.__file__).parts[-5]}] {name}: шагов {rows[2]}, находок {rows[3]}, наблюдений {rows[4]}")
app = create_app(Settings(database_url=sqlite_url_for(db)))
with TestClient(app, base_url="http://localhost") as t:
    svc = app.state.results_service; q = []
    event.listen(svc._factory.kw["bind"], "before_cursor_execute", lambda *x: q.append(1))
    svc.load(uuid.UUID(a)); q.clear(); svc.load(uuid.UUID(a)); nq = len(q)
    tracemalloc.start(); svc.load(uuid.UUID(a)); peak = tracemalloc.get_traced_memory()[1]; tracemalloc.stop()
    print(f"  load: запросов SQL {nq}, пик Python {peak/2**20:.1f} МиБ")
    for u in (f"/v1/audits/{a}/summary", f"/v1/audits/{a}/findings?limit=20", f"/v1/audits/{a}/report?format=json", f"/v1/comparisons/{cmp}", f"/v1/comparisons/{cmp}/report?format=json"):
        ts = []
        for i in range(n + 1):
            s = time.perf_counter(); r = t.get(u.replace("limit=20","limit=20")); ts.append(time.perf_counter() - s); code = r.status_code
        first = 1000 * ts[0]; ts = [1000 * x for x in ts[1:]]
        lab = u.replace(a, "A").replace(cmp, "C")
        print(f"  {lab:38} {code}  медиана {st.median(ts):7.1f} мс  мин {min(ts):7.1f}  макс {max(ts):7.1f}  первый {first:7.1f}")
