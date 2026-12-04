"""T-020 §13/§14: синтетическая БД с тяжёлыми допустимыми объектами через реальный конвейер backend.

Только вымышленные данные: имитация исполнителя T-015 (как в тестах T-017/T-019), ZAP не участвует.
Объёмы (сотни и тысячи находок) недостижимы для учебного профиля (≤ 12 endpoints на аудит) — это
замер уровня рендерера отчётов, а не профиля. Выход — файл SQLite и ids.json (ключ → id объекта).

Запуск (из каталога backend/, нужны тестовые помощники):
    PYTHONPATH=. uv run --frozen python ../.github/scripts/perf/seed_reports.py <каталог>
Замер — `measure-reports.sh synthetic <каталог>` (PERFORMANCE.md).
"""

import json
import sys
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
from tests.api_helpers import BASE_URL, build_app, new_target
from tests.test_t015_observations import GRAY_ENDPOINTS, AnalysisRunner, executor_for
from tests.test_t017_comparisons import BLACK_FINDINGS, GRAY_FINDINGS, Lab, item
from tests.test_t019_reports import CWES, account_findings

out = Path(sys.argv[1])
out.mkdir(parents=True, exist_ok=True)
db_file = out / "nulltrace.db"
for suffix in ("", "-wal", "-shm"):
    Path(f"{db_file}{suffix}").unlink(missing_ok=True)
db = f"sqlite:///{db_file.as_posix()}"


def grid(n_rules: int, rk: str, base: int = 20000, endpoints: int = 10) -> list[dict[str, Any]]:
    return [
        item(f"{base + i}", rk, "MEDIUM", 693, e["m"], e["p"], e["s"])
        for i in range(n_rules)
        for e in GRAY_ENDPOINTS[:endpoints]
    ]


ids: dict[str, str] = {}
runner = AnalysisRunner(per_page=500)
with TestClient(build_app(db, executor_for(runner), timeout_s=600), base_url=BASE_URL) as client:
    lab = Lab(client, runner, db, new_target(client, "Учебный стенд NULLTRACE")["id"])
    # E2E-эталон (§16): BLACK и GRAY профиля.
    ids["black"] = lab.run("BLACK_BOX", BLACK_FINDINGS)
    ids["gray"] = lab.run("GRAY_BOX", GRAY_FINDINGS)
    ids["black2"] = lab.run("BLACK_BOX", BLACK_FINDINGS)
    # PDF у предела бюджета: 330 находок аудита.
    ids["pdf_a"] = lab.run("GRAY_BOX", grid(33, "LOW"))
    # Сравнение у предела бюджета PDF: 200 общих находок × 28 единиц.
    ids["cmp_a"] = lab.run("GRAY_BOX", grid(20, "LOW"))
    ids["cmp_b"] = lab.run("GRAY_BOX", grid(20, "MEDIUM"))
    # Много вариантов одной находки: 500 CWE × 3 уровня = 1 500 вариантов.
    ids["variants"] = lab.run(
        "BLACK_BOX",
        account_findings([(401, rk, c) for rk in ("LOW", "MEDIUM", "HIGH") for c in CWES]),
    )
    # HTML/JSON: 4 400 находок (≤ 5 000 — лимит T-015).
    ids["html_a"] = lab.run("GRAY_BOX", grid(400, "LOW", endpoints=11))
    ids["html_b"] = lab.run("GRAY_BOX", grid(400, "MEDIUM", endpoints=11))
    ids["cmp_e2e"] = lab.compare(ids["black"], ids["gray"])["id"]
    ids["cmp_bb"] = lab.compare(ids["black"], ids["black2"])["id"]
    ids["cmp_pdf"] = lab.compare(ids["cmp_a"], ids["cmp_b"])["id"]
    ids["cmp_html"] = lab.compare(ids["html_a"], ids["html_b"])["id"]
(out / "ids.json").write_text(json.dumps(ids, indent=1), encoding="utf-8")
print(json.dumps(ids))
