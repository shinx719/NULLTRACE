"""T-035: производные записи веб-аудита сверяются со снимком и планом до любой выдачи.

Матрица порчи: для каждой таблицы и значимого поля — изменение, удаление, лишняя строка,
перепривязка. Группа `VALID` применяется при включённых внешних ключах и CHECK: такая порча
допустима для БД, и отличить её может только сверка. Группа `FORCED` обходит ограничения схемы.
Каждый случай на одном приложении: выдача 200 → порча → отказ всех путей результатов, сравнения и
отчётов без новых записей. Только синтетические данные.
"""

# ruff: noqa: S608 - SQL порчи собирается из констант этого файла
from __future__ import annotations

import json
import shutil
import sqlite3
import threading
import uuid
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from nulltrace_webcore import observations as obs
from sqlalchemy import event

from nulltrace.audits.executor import WebSnapshot
from nulltrace.comparisons import service as comparison_service
from nulltrace.config import Settings, sqlite_url_for
from nulltrace.db.migrate import upgrade
from nulltrace.db.models import AuditMode, SessionState
from nulltrace.main import create_app
from nulltrace.web.executor import WebExecutionJob
from tests.api_helpers import BASE_URL, assert_error
from tests.fake_web_executor import FakeWebExecutor, gray_snapshot_for, snapshot_for
from tests.test_t026_scope_api import STANDS, approve, approved_target, revisions, revoke
from tests.test_t031_web_reports import complete

ROUTES = ["home", "account"]
# Шаги GRAY_BOX (ordinal): 1 вход, 2 проверка /account, 3 home, 4 account, 5 выход, 6 контроль.
# Проверка и маршрут account имеют одинаковые метод и шаблон на разных шагах.


def f(i: int, rule: str, rk: str = "LOW", cf: str = "MEDIUM", cwe: int | None = 693) -> Any:
    return obs.finding_item(i, rule, int(rule.split("-")[0]), rk, cf, cwe)


GRAY = [
    f(0, "10021"),  # только служебная
    f(1, "10021"),  # тот же fingerprint, что у маршрута account: служебное наблюдение
    f(3, "10021"),
    f(3, "10021", "MEDIUM", "HIGH", 16),  # расхождение атрибутов: основной вариант
    f(2, "10038-1", "MEDIUM", "HIGH"),
    f(2, "10038-1", "MEDIUM", "HIGH"),  # точный повтор
    f(2, "10020-1", "MEDIUM", "MEDIUM", None),
]
BLACK = [f(0, "10038-1", "MEDIUM", "HIGH"), f(1, "10021")]


def snapshot(job: WebExecutionJob) -> WebSnapshot:
    if job.mode is AuditMode.GRAY_BOX:
        return gray_snapshot_for(job, GRAY)
    return snapshot_for(job, BLACK)


@dataclass
class Stand:
    client: TestClient
    web: FakeWebExecutor
    db: Path
    clean: Path
    target: str
    black: str
    gray: str
    comparison: str

    def ids(self) -> dict[str, str]:
        return {"a": uuid.UUID(self.gray).hex, "b": uuid.UUID(self.black).hex}

    def restore(self) -> None:
        with sqlite3.connect(self.clean) as src, sqlite3.connect(self.db) as dst:
            src.backup(dst)

    def urls(self, audit: str) -> list[str]:
        a, c = f"/v1/audits/{audit}", f"/v1/comparisons/{self.comparison}"
        return [
            f"{a}/endpoints", f"{a}/endpoints?service=true", f"{a}/endpoints?limit=1&offset=50",
            f"{a}/findings", f"{a}/findings?service=true", f"{a}/findings?severity=HIGH",
            f"{a}/summary", f"{a}/report", f"{a}/report?format=json",
            c, f"{c}/endpoints", f"{c}/findings", f"{c}/findings?service=true",
            f"{c}/report", f"{c}/report?format=json",
        ]  # fmt: skip


def open_client(db: Path, manifests: Path, web: FakeWebExecutor) -> TestClient:
    upgrade(sqlite_url_for(db))
    app = create_app(
        Settings(
            database_url=sqlite_url_for(db), audit_timeout_s=30.0, web_manifests_dir=manifests
        ),
        web_executor=web,
    )
    return TestClient(app, base_url=BASE_URL)


def compare(client: TestClient, b: str, c: str) -> Any:
    return client.post("/v1/comparisons", json={"baseline_audit_id": b, "candidate_audit_id": c})


def copy_manifests(to: Path) -> Path:
    to.mkdir()
    for stand in ("catalog", "helpdesk"):
        shutil.copyfile(STANDS / stand / "manifest.json", to / f"{stand}.json")
    return to


@pytest.fixture(scope="module")
def built(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Stand]:
    root = tmp_path_factory.mktemp("t035")
    web = FakeWebExecutor(session=SessionState.TERMINATED, snapshot=snapshot)
    web.finish.set()
    db = root / "nulltrace.db"
    with open_client(db, copy_manifests(root / "manifests"), web) as client:
        target, _ = approved_target(client, "helpdesk", ROUTES)
        black = complete(client, target["id"])
        gray = complete(client, target["id"], "GRAY_BOX")
        cmp = compare(client, black, gray)
        assert cmp.status_code == 201, cmp.text
        clean = root / "clean.db"
        stand = Stand(client, web, db, clean, target["id"], black, gray, cmp.json()["id"])
        with sqlite3.connect(db) as src, sqlite3.connect(clean) as dst:
            src.backup(dst)
        yield stand


@pytest.fixture
def stand(built: Stand) -> Iterator[Stand]:
    built.restore()
    yield built
    built.restore()


def dump(db: Path) -> str:
    with sqlite3.connect(db) as conn:
        return "\n".join(conn.iterdump())


def assert_served(stand: Stand, audit: str | None = None) -> None:
    for url in stand.urls(audit or stand.gray):
        assert stand.client.get(url).status_code == 200, url


def assert_refused(stand: Stand, audit: str | None = None) -> None:
    """Ни одного частичного ответа, нового сравнения или изменения БД."""
    before = dump(stand.db)
    for url in stand.urls(audit or stand.gray):
        r = stand.client.get(url)
        assert r.status_code == 500, (url, r.text[:200])
        assert_error(r, 500, "INTERNAL_ERROR")
    for pair in ((stand.black, stand.gray), (stand.gray, stand.black)):
        assert_error(compare(stand.client, *pair), 500, "INTERNAL_ERROR")
    assert dump(stand.db) == before


EP = "(SELECT endpoint_id FROM web_step_observation WHERE audit_id=:a AND ordinal={})"
ROUTE_FINDING = f"(SELECT id FROM finding WHERE audit_id=:a AND endpoint_id={EP.format(4)})"
LOGIN_FINDING = f"(SELECT id FROM finding WHERE audit_id=:a AND endpoint_id={EP.format(1)})"
HOME_FINDING = "(SELECT id FROM finding WHERE audit_id=:a AND rule_id='10038-1')"
NEW = "lower(hex(randomblob(16)))"
OCC = "finding_occurrence (id, audit_id, finding_id, endpoint_id, severity, confidence, cwe_id, cwe_key)"  # noqa: E501
EXTRA_FINDING = (
    "INSERT INTO finding (id, audit_id, endpoint_id, engine, rule_id, fingerprint, title,"
    " severity, confidence, cwe_id, remediation, created_at)"
    f" SELECT 'ee' || substr({NEW}, 3), audit_id, endpoint_id, engine, rule_id, 'zap:v2:extra',"
    f" title, severity, confidence, cwe_id, remediation, created_at FROM finding WHERE id={{}}"
)


def swap_steps(x: int, y: int) -> list[str]:
    """Обмен endpoint двух шагов с сохранением всех ограничений."""
    return [
        "CREATE TEMP TABLE sw AS SELECT * FROM web_step_observation"
        f" WHERE audit_id=:a AND ordinal IN ({x},{y})",
        f"DELETE FROM web_step_observation WHERE audit_id=:a AND ordinal IN ({x},{y})",
        "INSERT INTO web_step_observation (audit_id, ordinal, endpoint_id, redirect_scope)"
        f" SELECT audit_id, {x + y}-ordinal, endpoint_id, redirect_scope FROM sw",
        "DROP TABLE sw",
    ]


REVISION = "(SELECT revision_id FROM audit_plan WHERE audit_id=:a)"
PROFILE = "(SELECT auth_profile_id FROM audit_plan WHERE audit_id=:a)"


def other_revision(manifest: str, routes: str) -> list[str]:
    """Перепривязка плана к другой ревизии той же цели (составной FK это допускает)."""
    return [
        "INSERT INTO scope_policy_revision (id, target_id, target_type, revision_no,"
        " manifest_digest, status, declaration, declared_at)"
        f" SELECT '{OTHER}', target_id, target_type, 2, {manifest}, 'DRAFT', 1, declared_at"
        f" FROM scope_policy_revision WHERE id={REVISION}",
        "INSERT INTO scope_route (revision_id, route_id, method, path_template)"
        f" SELECT '{OTHER}', route_id, method, path_template FROM scope_route"
        f" WHERE revision_id={REVISION} AND {routes}",
        f"UPDATE audit_plan SET revision_id='{OTHER}' WHERE audit_id=:a",
    ]


def update(table: str, assignment: str, where: str = "audit_id=:a") -> list[str]:
    return [f"UPDATE {table} SET {assignment} WHERE {where}"]


OTHER = "ab" * 16
DIGEST0 = "'sha256:" + "0" * 64 + "'"

VALID: dict[str, list[str]] = {
    # endpoint
    "endpoint-status": update("endpoint", "status_code=201", f"id={EP.format(3)}"),
    "endpoint-path": update("endpoint", "path='/other'", f"id={EP.format(3)}"),
    "endpoint-method": update("endpoint", "method='HEAD'", f"id={EP.format(3)}"),
    "endpoint-service-status": update("endpoint", "status_code=200", f"id={EP.format(6)}"),
    "endpoint-deleted": [f"DELETE FROM endpoint WHERE id={EP.format(5)}"],
    "endpoint-extra": [
        "INSERT INTO endpoint (id, audit_id, method, path, status_code)"
        f" VALUES ({NEW}, :a, 'GET', '/', 200)"
    ],
    # web_step_observation
    "step-deleted": ["DELETE FROM web_step_observation WHERE audit_id=:a AND ordinal=3"],
    "step-swap-other-path": swap_steps(3, 4),
    "step-swap-same-path-other-role": swap_steps(2, 4),
    "step-redirect-lost": update(
        "web_step_observation", "redirect_scope=NULL", "audit_id=:a AND ordinal=1"
    ),
    "step-redirect-changed": update(
        "web_step_observation", "redirect_scope='OUT_OF_SCOPE'", "audit_id=:a AND ordinal=1"
    ),
    "step-redirect-invented": update(
        "web_step_observation", "redirect_scope='IN_SCOPE'", "audit_id=:a AND ordinal=3"
    ),
    # finding
    "finding-title": update("finding", "title='Другое'", f"id={ROUTE_FINDING}"),
    "finding-remediation": update("finding", "remediation='Другое'", f"id={ROUTE_FINDING}"),
    "finding-engine": update("finding", "engine='other'", f"id={ROUTE_FINDING}"),
    "finding-rule": update("finding", "rule_id='10022'", f"id={ROUTE_FINDING}"),
    "finding-fingerprint": update("finding", "fingerprint='zap:v2:x'", f"id={ROUTE_FINDING}"),
    "finding-severity": update("finding", "severity='HIGH'", f"id={ROUTE_FINDING}"),
    "finding-confidence": update("finding", "confidence='LOW'", f"id={ROUTE_FINDING}"),
    "finding-cwe": update("finding", "cwe_id=79", f"id={ROUTE_FINDING}"),
    "finding-cwe-lost": update("finding", "cwe_id=NULL", f"id={ROUTE_FINDING}"),
    "finding-cwe-invented": update("finding", "cwe_id=1", "audit_id=:a AND rule_id='10020-1'"),
    "finding-other-variant": update(
        "finding", "severity='LOW', confidence='MEDIUM', cwe_id=693", f"id={ROUTE_FINDING}"
    ),
    "finding-to-service-step": update(
        "finding", f"endpoint_id={EP.format(2)}", f"id={ROUTE_FINDING}"
    ),
    "finding-to-other-step": update("finding", f"endpoint_id={EP.format(4)}", f"id={HOME_FINDING}"),
    "finding-no-endpoint": update("finding", "endpoint_id=NULL", f"id={HOME_FINDING}"),
    "finding-deleted": [f"DELETE FROM finding WHERE id={HOME_FINDING}"],
    "finding-service-deleted": [f"DELETE FROM finding WHERE id={LOGIN_FINDING}"],
    "finding-all-deleted": ["DELETE FROM finding WHERE audit_id=:a"],
    "finding-extra-bare": [EXTRA_FINDING.format(HOME_FINDING)],
    "finding-extra-with-occurrence": [
        EXTRA_FINDING.format(HOME_FINDING),
        f"INSERT INTO {OCC} SELECT {NEW}, audit_id, id, endpoint_id, severity, confidence, cwe_id,"
        " coalesce(cwe_id, 0) FROM finding WHERE fingerprint='zap:v2:extra'",
    ],
    # finding_occurrence
    "occurrence-service-lost": [
        f"DELETE FROM finding_occurrence WHERE finding_id={ROUTE_FINDING}"
        f" AND endpoint_id={EP.format(2)}"
    ],
    "occurrence-service-only-lost": [
        f"DELETE FROM finding_occurrence WHERE finding_id={LOGIN_FINDING}"
    ],
    "occurrence-variant-lost": [
        f"DELETE FROM finding_occurrence WHERE finding_id={ROUTE_FINDING}"
        f" AND endpoint_id={EP.format(4)} AND severity='LOW'"
    ],
    "occurrence-primary-lost": [
        f"DELETE FROM finding_occurrence WHERE finding_id={ROUTE_FINDING} AND severity='MEDIUM'"
    ],
    "occurrence-all-lost": ["DELETE FROM finding_occurrence WHERE audit_id=:a"],
    "occurrence-severity": update(
        "finding_occurrence", "severity='HIGH'", f"finding_id={HOME_FINDING}"
    ),
    "occurrence-confidence": update(
        "finding_occurrence", "confidence='LOW'", f"finding_id={HOME_FINDING}"
    ),
    "occurrence-cwe": update(
        "finding_occurrence", "cwe_id=79, cwe_key=79", f"finding_id={HOME_FINDING}"
    ),
    "occurrence-cwe-lost": update(
        "finding_occurrence", "cwe_id=NULL, cwe_key=0", f"finding_id={HOME_FINDING}"
    ),
    "occurrence-to-other-step": update(
        "finding_occurrence", f"endpoint_id={EP.format(4)}", f"finding_id={HOME_FINDING}"
    ),
    "occurrence-to-same-path-step": update(
        "finding_occurrence",
        f"endpoint_id={EP.format(6)}",
        f"finding_id={ROUTE_FINDING} AND endpoint_id={EP.format(2)}",
    ),
    "occurrence-to-other-finding": update(
        "finding_occurrence", f"finding_id={HOME_FINDING}", f"finding_id={LOGIN_FINDING}"
    ),
    "occurrence-extra": [
        f"INSERT INTO {OCC} VALUES ({NEW}, :a, {ROUTE_FINDING}, {EP.format(6)}, 'LOW', 'MEDIUM',"
        " 693, 693)"
    ],
    # снимок
    "snapshot-deleted": ["DELETE FROM web_observation_snapshot WHERE audit_id=:a"],
    "snapshot-digest": update("web_observation_snapshot", f"digest={DIGEST0}"),
    "snapshot-items": update(
        "web_observation_snapshot", "items=replace(items, '\"s\":200', '\"s\":201')"
    ),
    "snapshot-engine": update("web_observation_snapshot", "engine_version='other/1'"),
    "snapshot-zap": update("web_observation_snapshot", "zap_version='2.16.0'"),
    "snapshot-of-other-audit": [
        "UPDATE web_observation_snapshot SET (digest, items) ="
        " (SELECT digest, items FROM web_observation_snapshot WHERE audit_id=:b)"
        " WHERE audit_id=:a"
    ],
    # план
    "plan-deleted": ["DELETE FROM audit_plan WHERE audit_id=:a"],
    "plan-digest": update("audit_plan", f"plan_digest={DIGEST0}"),
    "plan-manifest": update("audit_plan", f"manifest_digest={DIGEST0}"),
    "plan-policy": update("audit_plan", "policy_version='web-policy/2'"),
    "plan-route-set": update("audit_plan", f"route_set_digest={DIGEST0}"),
    "plan-auth-context": update("audit_plan", f"auth_context_digest={DIGEST0}"),
    "plan-step-deleted": ["DELETE FROM audit_plan_step WHERE audit_id=:a AND ordinal=3"],
    "plan-step-extra": [
        "INSERT INTO audit_plan_step (audit_id, ordinal, role, route_id, method, path_template)"
        " VALUES (:a, 7, 'ROUTE', 'extra', 'GET', '/extra')"
    ],
    "plan-step-route-id": update(
        "audit_plan_step", "route_id='other'", "audit_id=:a AND ordinal=3"
    ),
    "plan-step-path": update(
        "audit_plan_step", "path_template='/other'", "audit_id=:a AND ordinal=3"
    ),
    # Не сравнивается с наблюдением (контроль сессии) — раньше порча была незаметна.
    "plan-step-expected-status": update(
        "audit_plan_step", "expected_status=299", "audit_id=:a AND ordinal=6"
    ),
    "plan-slot": update(
        "authentication_profile",
        "auth_slot='other'",
        "id=(SELECT auth_profile_id FROM audit_plan WHERE audit_id=:a)",
    ),
    # область и профиль, к которым привязан план
    "revision-other-coverage": other_revision("manifest_digest", "route_id='home'"),
    "revision-other-manifest": other_revision(DIGEST0, "1"),
    "revision-manifest": update(
        "scope_policy_revision", f"manifest_digest={DIGEST0}", f"id={REVISION}"
    ),
    "revision-route-lost": [
        f"DELETE FROM scope_route WHERE revision_id={REVISION} AND route_id='home'"
    ],
    "revision-route-extra": [
        f"INSERT INTO scope_route VALUES ({REVISION}, 'extra', 'GET', '/extra')"
    ],
    "revision-route-id": update(
        "scope_route", "route_id='other'", f"revision_id={REVISION} AND route_id='home'"
    ),
    "revision-route-method": update(
        "scope_route", "method='HEAD'", f"revision_id={REVISION} AND route_id='home'"
    ),
    "revision-route-path": update(
        "scope_route", "path_template='/other'", f"revision_id={REVISION} AND route_id='home'"
    ),
    "profile-manifest": update(
        "authentication_profile", f"manifest_digest={DIGEST0}", f"id={PROFILE}"
    ),
    "profile-other": [
        "INSERT INTO authentication_profile (id, target_id, target_type, manifest_digest,"
        f" auth_kind, auth_slot, created_at) SELECT '{OTHER}', target_id, target_type, {DIGEST0},"
        f" auth_kind, auth_slot, created_at FROM authentication_profile WHERE id={PROFILE}",
        f"UPDATE audit_plan SET auth_profile_id='{OTHER}' WHERE audit_id=:a",
    ],
    # версии и цель
    "audit-version-null": update("audit", "normalization_version=NULL", "id=:a"),
    "audit-version-lab": update("audit", "normalization_version='nulltrace-norm/1'", "id=:a"),
    "audit-version-unknown": update("audit", "normalization_version='nulltrace-norm/3'", "id=:a"),
    "audit-engine": update("audit", "engine_version='other/1'", "id=:a"),
    "target-stand": update(
        "target", "stand_id='catalog'", "id=(SELECT target_id FROM audit WHERE id=:a)"
    ),
}

FORCED: dict[str, list[str]] = {
    "endpoint-to-other-audit": update("endpoint", "audit_id=:b", f"id={EP.format(5)}"),
    "endpoint-bad-status": update("endpoint", "status_code='x'", f"id={EP.format(3)}"),
    "endpoint-bad-method": update("endpoint", "method='TRACE'", f"id={EP.format(3)}"),
    "finding-to-other-audit": update("finding", "audit_id=:b", f"id={LOGIN_FINDING}"),
    "finding-endpoint-of-other-audit": update(
        "finding",
        "endpoint_id=(SELECT endpoint_id FROM web_step_observation WHERE audit_id=:b"
        " AND ordinal=1)",
        f"id={HOME_FINDING}",
    ),
    "occurrence-to-other-audit": update(
        "finding_occurrence", "audit_id=:b", f"finding_id={HOME_FINDING}"
    ),
    "occurrence-finding-of-other-audit": update(
        "finding_occurrence",
        "finding_id=(SELECT id FROM finding WHERE audit_id=:b LIMIT 1)",
        f"finding_id={HOME_FINDING}",
    ),
    "occurrence-cwe-key": update("finding_occurrence", "cwe_key=1", f"finding_id={HOME_FINDING}"),
    "occurrence-duplicate": [
        "DROP INDEX uq_finding_occurrence_variant",
        f"INSERT INTO {OCC} SELECT {NEW}, audit_id, finding_id, endpoint_id, severity, confidence,"
        f" cwe_id, cwe_key FROM finding_occurrence WHERE finding_id={HOME_FINDING}",
    ],
    "step-unplanned": [
        "INSERT INTO endpoint (id, audit_id, method, path, status_code)"
        " VALUES ('ffffffffffffffffffffffffffffffff', :a, 'GET', '/x', 200)",
        "INSERT INTO web_step_observation (audit_id, ordinal, endpoint_id)"
        " VALUES (:a, 99, 'ffffffffffffffffffffffffffffffff')",
    ],
    "step-endpoint-of-other-audit": [
        "DELETE FROM web_step_observation WHERE audit_id=:b AND ordinal=1",
        "UPDATE web_step_observation SET endpoint_id=(SELECT id FROM endpoint e WHERE audit_id=:b"
        " AND NOT EXISTS (SELECT 1 FROM web_step_observation o WHERE o.endpoint_id=e.id))"
        " WHERE audit_id=:a AND ordinal=3",
    ],
    "snapshot-blob": update("web_observation_snapshot", "items=CAST(items AS BLOB)"),
    "plan-steps-lost": ["DELETE FROM audit_plan_step WHERE audit_id=:a"],
    "plan-lost": ["DELETE FROM audit_plan WHERE audit_id=:a"],
    "revision-lost": [f"DELETE FROM scope_policy_revision WHERE id={REVISION}"],
    "revision-of-other-target": update(
        "scope_policy_revision", f"target_id='{'0' * 32}'", f"id={REVISION}"
    ),
    "profile-of-other-target": update(
        "authentication_profile", f"target_id='{'0' * 32}'", f"id={PROFILE}"
    ),
    "plan-profile-lost": ["DELETE FROM authentication_profile"],
    "target-became-lab": update(
        "target",
        "target_type='TRAINING_LAB', stand_id=NULL, lab_profile_id='training-lab-v1'",
        "id=(SELECT target_id FROM audit WHERE id=:a)",
    ),
}


def damage(stand: Stand, statements: list[str], *, forced: bool) -> None:
    conn = sqlite3.connect(stand.db)
    try:
        conn.execute(f"PRAGMA foreign_keys = {'OFF' if forced else 'ON'}")
        if forced:
            conn.execute("PRAGMA ignore_check_constraints = ON")
        for sql in statements:
            used = {k: v for k, v in stand.ids().items() if f":{k}" in sql}
            cur = conn.execute(sql, used)
            assert cur.rowcount != 0, f"порча ничего не изменила: {sql}"
        conn.commit()
        if not forced:
            assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
    finally:
        conn.close()


@pytest.mark.parametrize("name", VALID)
def test_damage_allowed_by_schema_is_refused(stand: Stand, name: str) -> None:
    assert_served(stand)
    damage(stand, VALID[name], forced=False)
    assert_refused(stand)


@pytest.mark.parametrize("name", FORCED)
def test_damage_bypassing_schema_is_refused(stand: Stand, name: str) -> None:
    assert_served(stand)
    damage(stand, FORCED[name], forced=True)
    assert_refused(stand)


@pytest.mark.parametrize(
    "statements",
    [
        update("endpoint", "status_code=201", "audit_id=:b"),
        update("finding", "severity='HIGH'", "audit_id=:b"),
        ["DELETE FROM finding_occurrence WHERE audit_id=:b"],
        ["DELETE FROM audit_plan WHERE audit_id=:b"],
    ],
)
def test_black_box_damage_is_refused(stand: Stand, statements: list[str]) -> None:
    assert_served(stand, stand.black)
    damage(stand, statements, forced=False)
    assert_refused(stand, stand.black)
    # Повреждён один аудит: результаты другого доступны.
    assert stand.client.get(f"/v1/audits/{stand.gray}/summary").status_code == 200


def rewrite_snapshot(stand: Stand, edit: Any) -> None:
    """Переписать элементы снимка с верным digest: отличить может только схема или сверка."""
    with sqlite3.connect(stand.db) as conn:
        aid = stand.ids()["a"]
        items, engine, zap, plan = conn.execute(
            "SELECT s.items, s.engine_version, s.zap_version, p.plan_digest"
            " FROM web_observation_snapshot s JOIN audit_plan p USING (audit_id)"
            " WHERE audit_id=?",
            (aid,),
        ).fetchone()
        changed = edit(items.split("\n"))
        assert changed != items.split("\n")
        header = obs.Header(uuid.UUID(stand.gray), plan, engine, zap, obs.FORMAT_V2)
        conn.execute(
            "UPDATE web_observation_snapshot SET items=?, digest=? WHERE audit_id=?",
            ("\n".join(changed), obs.digest(header, [x.encode() for x in changed]), aid),
        )


@pytest.mark.parametrize(
    "edit",
    [
        lambda i: [i[0].replace(":", ": ", 1), *i[1:]],  # не каноническая запись
        lambda i: ["{}", *i[1:]],
        lambda i: ["не JSON", *i[1:]],
        lambda i: [*i, ""],
        lambda i: [*i[:2], *i[3:]],  # нет наблюдения шага
        lambda i: [x.replace('"s":200', '"s":204') for x in i],  # верный снимок, другие записи
        lambda i: i[:-1],  # верный снимок без одной находки
    ],
    ids=["spacing", "empty", "not-json", "blank-line", "no-step", "other-status", "less-findings"],
)
def test_snapshot_with_matching_digest_is_still_checked(stand: Stand, edit: Any) -> None:
    rewrite_snapshot(stand, edit)
    assert_refused(stand)


def test_lab_audit_with_web_version_is_refused(stand: Stand) -> None:
    """Учебная цель не выдаёт веб-результаты, в том числе без плана."""
    damage(stand, FORCED["target-became-lab"], forced=True)
    damage(stand, FORCED["plan-lost"], forced=True)
    assert_error(stand.client.get(f"/v1/audits/{stand.gray}/summary"), 500, "INTERNAL_ERROR")


# --- положительные -------------------------------------------------------------------------------


def test_intact_results(stand: Stand) -> None:
    assert_served(stand)
    assert_served(stand, stand.black)
    get = stand.client.get
    summary = get(f"/v1/audits/{stand.gray}/summary").json()
    assert (summary["findings"], summary["service_findings"]) == (3, 1)
    items = get(f"/v1/audits/{stand.gray}/findings").json()["items"]
    account = next(x for x in items if x["endpoint"]["path"] == "/account")
    # Основной вариант — с маршрута; служебное наблюдение в число вариантов не входит.
    assert (account["severity"], account["cwe_id"], account["occurrences"]) == ("MEDIUM", 16, 2)
    assert account["attributes_consistent"] is False
    with sqlite3.connect(stand.db) as conn:  # но хранится и сверяется
        (n,) = conn.execute(
            "SELECT count(*) FROM finding_occurrence WHERE audit_id=:a", {"a": stand.ids()["a"]}
        ).fetchone()
    assert n == 6


def test_revoked_and_superseded_scope_is_readable(stand: Stand, tmp_path: Path) -> None:
    """Историческому аудиту не нужны ни действующая ревизия, ни текущий манифест."""
    client, target = stand.client, stand.target
    (rev,) = revisions(client, target)
    assert revoke(client, target, rev["id"]).status_code == 200
    r = client.post(
        f"/v1/targets/{target}/revisions", json={"route_ids": ["home"], "declaration": True}
    )
    assert r.status_code == 201, r.text
    assert approve(client, target, r.json()["id"]).status_code == 200
    for audit in (stand.black, stand.gray):
        assert_served(stand, audit)
        report = client.get(f"/v1/audits/{audit}/report?format=json").json()
        scope = report["audit"]["scope"]
        assert (scope["revision_no"], scope["revoked"]) == (1, True)
    assert compare(client, stand.gray, stand.black).status_code == 201
    copy = tmp_path / "copy.db"
    with sqlite3.connect(stand.db) as src, sqlite3.connect(copy) as dst:
        src.backup(dst)
    (tmp_path / "empty").mkdir()
    with open_client(copy, tmp_path / "empty", FakeWebExecutor()) as other:
        for url in stand.urls(stand.gray):
            assert other.get(url).status_code == 200, url


def test_checked_data_cannot_change_before_comparison_is_saved(
    stand: Stand, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Проверка и запись — одна транзакция: между ними другое соединение писать не может."""
    seen: list[str] = []
    original = comparison_service.check_comparable

    def interfere(*args: Any) -> None:
        original(*args)
        with sqlite3.connect(stand.db, timeout=0) as conn:
            try:
                conn.execute("UPDATE finding SET severity='HIGH'")
                seen.append("written")
            except sqlite3.OperationalError as exc:
                seen.append(str(exc))

    with monkeypatch.context() as m:
        m.setattr(comparison_service, "check_comparable", interfere)
        record, created = stand.client.app.state.comparison_service.create(  # type: ignore[attr-defined]
            uuid.UUID(stand.gray), uuid.UUID(stand.black)
        )
    assert seen == ["database is locked"]
    assert created is True
    assert stand.client.get(f"/v1/comparisons/{record.id}").status_code == 200


def test_concurrent_web_comparisons_yield_single_record(stand: Stand) -> None:
    service = stand.client.app.state.comparison_service  # type: ignore[attr-defined]
    barrier = threading.Barrier(6)

    def create(_: int) -> tuple[uuid.UUID, bool]:
        barrier.wait(10)
        record, created = service.create(uuid.UUID(stand.gray), uuid.UUID(stand.black))
        return record.id, created

    with ThreadPoolExecutor(6) as pool:
        results = list(pool.map(create, range(6)))
    assert len({i for i, _ in results}) == 1
    assert [c for _, c in results].count(True) == 1


def test_new_ids_and_times_are_not_compared(stand: Stand) -> None:
    """UUID строк и created_at — метаданные хранения: сверяются связи, а не значения."""
    a = stand.ids()
    with sqlite3.connect(stand.db) as conn:
        conn.execute("PRAGMA defer_foreign_keys = ON")
        conn.execute("PRAGMA foreign_keys = OFF")
        for table, refs in {
            "endpoint": ("finding.endpoint_id", "finding_occurrence.endpoint_id",
                         "web_step_observation.endpoint_id"),
            "finding": ("finding_occurrence.finding_id",),
            "finding_occurrence": (),
        }.items():  # fmt: skip
            for (old,) in conn.execute(
                f"SELECT id FROM {table} WHERE audit_id=:a",
                {"a": a["a"]},
            ).fetchall():
                new = uuid.uuid4().hex
                conn.execute(f"UPDATE {table} SET id=? WHERE id=?", (new, old))
                for ref in refs:
                    t, c = ref.split(".")
                    conn.execute(f"UPDATE {t} SET {c}=? WHERE {c}=?", (new, old))
        conn.execute("UPDATE finding SET created_at='2026-12-01 00:00:00.000000'")
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
    assert_served(stand)


@pytest.mark.parametrize("mode", ["BLACK_BOX", "GRAY_BOX"])
def test_empty_findings(stand: Stand, mode: str) -> None:
    stand.web.snapshot = snapshot_for
    try:
        audit = complete(stand.client, stand.target, mode)
    finally:
        stand.web.snapshot = snapshot
    base = f"/v1/audits/{audit}"
    assert stand.client.get(f"{base}/findings").json()["items"] == []
    assert stand.client.get(f"{base}/report?format=json").status_code == 200


def test_number_of_queries_does_not_depend_on_size(stand: Stand) -> None:
    """Нет N+1: число запросов одинаково для разных объёмов."""
    small = complete(stand.client, stand.target)
    stand.web.snapshot = lambda job: snapshot_for(
        job, [f(i % 2, f"{10000 + i}", "LOW", "MEDIUM", 1 + i) for i in range(1000)]
    )
    try:
        large = complete(stand.client, stand.target)
    finally:
        stand.web.snapshot = snapshot
    service = stand.client.app.state.results_service  # type: ignore[attr-defined]
    engine = service._factory.kw["bind"]
    seen: list[str] = []

    def count(_c: Any, _cur: Any, statement: str, *_: Any) -> None:
        seen.append(statement)

    event.listen(engine, "before_cursor_execute", count)
    try:
        numbers = []
        for audit in (small, large, stand.gray):
            seen.clear()
            service.load(uuid.UUID(audit))
            numbers.append(len(seen))
    finally:
        event.remove(engine, "before_cursor_execute", count)
    assert numbers == [13, 13, 14]  # GRAY_BOX: ещё профиль аутентификации


def test_restored_copy_is_served_identically(stand: Stand, tmp_path: Path) -> None:
    """Копия БД с веб-аудитами, открытая другим экземпляром, выдаёт те же данные."""
    copy = tmp_path / "copy.db"
    with sqlite3.connect(stand.db) as src, sqlite3.connect(copy) as dst:
        src.backup(dst)
    with open_client(copy, copy_manifests(tmp_path / "m"), FakeWebExecutor()) as client:
        for audit in (stand.black, stand.gray):
            for url in stand.urls(audit):
                a, b = stand.client.get(url), client.get(url)
                assert (a.status_code, b.status_code) == (200, 200), url
                if "report" not in url:  # отчёт содержит время формирования
                    assert a.json() == b.json(), url
                elif "json" in url:
                    x, y = json.loads(a.content), json.loads(b.content)
                    x.pop("generated_at"), y.pop("generated_at")
                    assert x == y, url
