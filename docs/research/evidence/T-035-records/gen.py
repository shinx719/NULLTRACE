"""Создать БД кодом v0.2.0/base через реальный конвейер backend и имитацию исполнителя. Синтетика."""
import json, sys, shutil
from pathlib import Path
from fastapi.testclient import TestClient
from nulltrace_webcore import observations as obs
import nulltrace
from nulltrace.config import Settings, sqlite_url_for
from nulltrace.db.migrate import upgrade
from nulltrace.db.models import AuditMode, SessionState
from nulltrace.main import create_app
from tests.api_helpers import BASE_URL
from tests.fake_web_executor import FakeWebExecutor, gray_snapshot_for, snapshot_for
from tests.test_t026_scope_api import STANDS, approved_target
from tests.test_t031_web_reports import complete
print("код:", Path(nulltrace.__file__).parts[-5:-2], flush=True)
db, kind = Path(sys.argv[1]), sys.argv[2]
m = db.parent / (db.stem + "-m"); m.mkdir(exist_ok=True)
for st in ("catalog", "helpdesk"): shutil.copyfile(STANDS/st/"manifest.json", m/f"{st}.json")
if kind == "large":
    d = json.loads((m/"helpdesk.json").read_text("utf-8"))
    d["routes"] = [{"route_id": f"r{i}", "method": "GET", "path_template": f"/r/{i}", "params": {}} for i in range(200)]
    (m/"helpdesk.json").write_text(json.dumps(d), encoding="utf-8")
def f(i, r, rk="LOW", cf="MEDIUM", cwe=693): return obs.finding_item(i, r, int(r.split("-")[0]), rk, cf, cwe)
state = {"n": 0}
def snap(job):
    gray = job.mode is AuditMode.GRAY_BOX; n = len(job.steps); state["n"] += 1
    if kind == "large":
        fs = [f(i % n, str(10000 + i // n), ("LOW","MEDIUM","HIGH")[i % 3], "MEDIUM", 1 + i % 900) for i in range(5000)]
    elif state["n"] % 3 == 0: fs = []
    elif gray: fs = [f(0,"10021"), f(1,"10021"), f(3,"10021"), f(3,"10021","MEDIUM","HIGH",16), f(2,"10038-1","MEDIUM","HIGH"), f(2,"10038-1","MEDIUM","HIGH"), f(2,"10020-1","MEDIUM","MEDIUM",None)]
    else: fs = [f(0,"10038-1","MEDIUM","HIGH"), f(1,"10021"), f(1,"10021"), f(0,"10021")]
    return gray_snapshot_for(job, fs) if gray else snapshot_for(job, fs)
upgrade(sqlite_url_for(db))
web = FakeWebExecutor(session=SessionState.TERMINATED, snapshot=snap); web.finish.set()
app = create_app(Settings(database_url=sqlite_url_for(db), audit_timeout_s=120.0, web_manifests_dir=m), web_executor=web)
with TestClient(app, base_url=BASE_URL) as c:
    plans = [("helpdesk", [f"r{i}" for i in range(200)])] if kind == "large" else [("helpdesk", ["home","account"]), ("catalog", ["home","orders"]), ("catalog", ["home","products","product"])]
    for stand, routes in plans:
        t, _ = approved_target(c, stand, routes)
        ids = [complete(c, t["id"], mode) for mode in ("BLACK_BOX","GRAY_BOX","BLACK_BOX","GRAY_BOX")]
        for a, b in ((0,1),(1,3),(0,2)):
            r = c.post("/v1/comparisons", json={"baseline_audit_id": ids[a], "candidate_audit_id": ids[b]}); assert r.status_code == 201, r.text
print("создано", kind)
