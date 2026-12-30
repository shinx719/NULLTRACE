"""v0.1.0: учебные аудиты после T-016, пустой и имитация аудита до T-016. Синтетика."""
import sqlite3, sys, uuid
from pathlib import Path
from fastapi.testclient import TestClient
import nulltrace
from tests.api_helpers import BASE_URL, build_app, new_target
from tests.test_t015_observations import AnalysisRunner, executor_for
from tests.test_t017_comparisons import BLACK_FINDINGS, GRAY_FINDINGS, Lab
db = Path(sys.argv[1]); url = f"sqlite:///{db.as_posix()}"
r = AnalysisRunner(per_page=500)
with TestClient(build_app(url, executor_for(r), timeout_s=60), base_url=BASE_URL) as c:
    lab = Lab(c, r, url, new_target(c, "Стенд")["id"])
    b, g = lab.run("BLACK_BOX", BLACK_FINDINGS), lab.run("GRAY_BOX", GRAY_FINDINGS)
    lab.run("BLACK_BOX", []); old = lab.run("GRAY_BOX", GRAY_FINDINGS)
    lab.compare(b, g)
with sqlite3.connect(db) as conn:
    h = uuid.UUID(old).hex
    conn.execute("DELETE FROM finding_occurrence WHERE audit_id=?", (h,))
    conn.execute("UPDATE audit SET normalization_version=NULL WHERE id=?", (h,))
print("создано", Path(nulltrace.__file__).parts[-5:-2])
