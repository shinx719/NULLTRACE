"""Время первого создания веб-сравнения (проверка и запись в одной транзакции) и блокировки записи."""
import sqlite3, sys, time, uuid
from pathlib import Path
from sqlalchemy import event
import nulltrace
from nulltrace.config import Settings, sqlite_url_for
from nulltrace.main import create_app
db = Path(sys.argv[1]); ts = []
with sqlite3.connect(db) as c: b, g = c.execute("SELECT baseline_audit_id, candidate_audit_id FROM comparison LIMIT 1").fetchone()
svc = create_app(Settings(database_url=sqlite_url_for(db))).state.comparison_service
for i in range(6):
    with sqlite3.connect(db) as c: c.execute("DELETE FROM comparison")
    t = time.perf_counter(); assert svc.create(uuid.UUID(b), uuid.UUID(g))[1]; ts.append(1000*(time.perf_counter()-t))
print(Path(nulltrace.__file__).parts[-5], db.stem, "создание, мс:", " ".join(f"{x:.0f}" for x in ts))
