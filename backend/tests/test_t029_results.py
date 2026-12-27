"""T-029: сохранение результатов веб-аудита — COMPLETED только вместе со снимком и находками."""

from __future__ import annotations

import dataclasses
import json
import sqlite3
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from nulltrace_webcore import observations as obs

from nulltrace.audits.executor import WebSnapshot
from nulltrace.audits.runner import AuditRunner
from nulltrace.db.migrate import current_revision, downgrade
from nulltrace.web.executor import WebExecutionJob
from tests.api_helpers import assert_error, service_of
from tests.fake_web_executor import FAKE_WEB_ENGINE, FakeWebExecutor, snapshot_for
from tests.test_t026_scope_api import (  # noqa: F401 - фикстуры
    _close_clients,
    approved_target,
    client_for,
    create_audit,
    manifests,
    revoke,
)

TABLES = (
    "endpoint",
    "finding",
    "finding_occurrence",
    "web_observation_snapshot",
    "web_step_observation",
)
FINDINGS = [
    obs.finding_item(0, "10021", 10021, "LOW", "MEDIUM", 693),
    obs.finding_item(2, "10021", 10021, "LOW", "MEDIUM", 693),
    obs.finding_item(2, "10021", 10021, "LOW", "MEDIUM", 693),  # точный повтор
    obs.finding_item(2, "10038-1", 10038, "MEDIUM", "HIGH", 693),
]


def with_findings(job: WebExecutionJob) -> WebSnapshot:
    return snapshot_for(job, FINDINGS)


@pytest.fixture
def db(db_url: str, tmp_path: Path) -> Iterator[Path]:
    yield tmp_path / "test.db"


def run(client: TestClient, web: FakeWebExecutor) -> tuple[dict[str, Any], dict[str, Any]]:
    target, _ = approved_target(client)
    audit = create_audit(client, target["id"]).json()
    r = client.post(f"/v1/audits/{audit['id']}/start")
    assert r.status_code == 202, r.text
    web.finish.set()
    assert service_of(client.app).runner.wait_idle(10)  # type: ignore[arg-type]
    done: dict[str, Any] = client.get(f"/v1/audits/{audit['id']}").json()
    return done, target


def counts(db: Path) -> dict[str, int]:
    with sqlite3.connect(db) as conn:
        return {t: conn.execute(f"SELECT count(*) FROM {t}").fetchone()[0] for t in TABLES}  # noqa: S608


EMPTY = dict.fromkeys(TABLES, 0)


def test_web_audit_completed_with_results(db_url: str, manifests: Path, db: Path) -> None:  # noqa: F811
    web = FakeWebExecutor(snapshot=with_findings)
    client = client_for(db_url, manifests, web)
    done, target = run(client, web)
    assert (done["status"], done["error_code"]) == ("COMPLETED", None)
    assert done["engine_version"] == FAKE_WEB_ENGINE
    aid = done["id"]

    summary = client.get(f"/v1/audits/{aid}/summary").json()
    assert summary["normalization_version"] == "nulltrace-norm/2"
    assert summary["findings"] == 3
    endpoints = client.get(f"/v1/audits/{aid}/endpoints").json()["items"]
    assert sorted(e["path"] for e in endpoints) == ["/", "/products", "/products/{id:int}"]
    findings = client.get(f"/v1/audits/{aid}/findings").json()["items"]
    assert len(findings) == 3
    assert all(f["fingerprint"].startswith("zap:v2:") for f in findings)
    assert counts(db) == {
        "endpoint": 3,
        "finding": 3,
        "finding_occurrence": 3,
        "web_observation_snapshot": 1,
        "web_step_observation": 3,
    }
    # Каждое наблюдение — свой шаг плана с теми же методом и шаблоном.
    with sqlite3.connect(db) as conn:
        rows = conn.execute(
            "SELECT p.ordinal, p.path_template = e.path AND p.method = e.method"
            " FROM audit_plan_step p JOIN web_step_observation o"
            " ON o.audit_id = p.audit_id AND o.ordinal = p.ordinal"
            " JOIN endpoint e ON e.id = o.endpoint_id ORDER BY 1"
        ).fetchall()
        assert rows == [(1, 1), (2, 1), (3, 1)]
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []

    # Отчёт и сравнение веб-аудитов — T-031: явный отказ, а не внутренняя ошибка.
    assert_error(client.get(f"/v1/audits/{aid}/report?format=json"), 409, "REPORT_NOT_SUPPORTED")
    second = create_audit(client, target["id"]).json()
    assert client.post(f"/v1/audits/{second['id']}/start").status_code == 202
    assert service_of(client.app).runner.wait_idle(10)  # type: ignore[arg-type]
    r = client.post(
        "/v1/comparisons", json={"baseline_audit_id": aid, "candidate_audit_id": second["id"]}
    )
    assert_error(r, 409, "AUDITS_INCOMPATIBLE")


def test_downgrade_refused_when_results_exist(db_url: str, manifests: Path, db: Path) -> None:  # noqa: F811
    web = FakeWebExecutor(snapshot=with_findings)
    client = client_for(db_url, manifests, web)
    run(client, web)
    before = counts(db)
    with pytest.raises(RuntimeError, match="понижение 0005"):
        downgrade(db_url, "0004")
    assert current_revision(db_url) != "0004" and counts(db) == before


def _tampered(job: WebExecutionJob) -> WebSnapshot:
    s = with_findings(job)
    return dataclasses.replace(s, items=s.items[:-1])


def _other_plan(job: WebExecutionJob) -> WebSnapshot:
    return snapshot_for(dataclasses.replace(job, plan_digest="sha256:" + "0" * 64))


def _missing_step(job: WebExecutionJob) -> WebSnapshot:
    return snapshot_for(dataclasses.replace(job, steps=job.steps[:-1]))


def _nothing(job: WebExecutionJob) -> None:
    return None


@pytest.mark.parametrize(
    ("snapshot", "code"),
    [
        (_tampered, "ANALYSIS_FAILED"),
        (_other_plan, "ANALYSIS_FAILED"),
        (_missing_step, "ANALYSIS_FAILED"),
        (_nothing, "EXECUTOR_ERROR"),
    ],
)
def test_unverified_result_is_never_completed(
    db_url: str,
    manifests: Path,  # noqa: F811
    db: Path,
    snapshot: Any,
    code: str,
) -> None:
    web = FakeWebExecutor(snapshot=snapshot)
    client = client_for(db_url, manifests, web)
    done, _ = run(client, web)
    assert (done["status"], done["error_code"]) == ("FAILED", code)
    assert counts(db) == EMPTY
    assert_error(client.get(f"/v1/audits/{done['id']}/summary"), 409, "RESULTS_NOT_AVAILABLE")


def test_save_is_atomic(
    db_url: str,
    manifests: Path,  # noqa: F811
    db: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Сбой после вставки всех строк, до commit: ни COMPLETED, ни части данных."""
    seen: list[str] = []

    def broken(self: AuditRunner, audit_id: object) -> None:
        seen.append(str(audit_id))
        raise sqlite3.OperationalError("synthetic")

    monkeypatch.setattr(AuditRunner, "before_commit_observations", broken)
    web = FakeWebExecutor(snapshot=with_findings)
    client = client_for(db_url, manifests, web)
    done, _ = run(client, web)
    assert len(seen) == 3  # все попытки дошли до вставки
    assert (done["status"], done["error_code"]) == ("FAILED", "EXECUTOR_ERROR")
    assert counts(db) == EMPTY


def test_transient_save_error_is_retried(
    db_url: str,
    manifests: Path,  # noqa: F811
    db: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[int] = []

    def once(self: AuditRunner, audit_id: object) -> None:
        calls.append(1)
        if len(calls) == 1:
            raise sqlite3.OperationalError("synthetic")

    monkeypatch.setattr(AuditRunner, "before_commit_observations", once)
    web = FakeWebExecutor(snapshot=with_findings)
    client = client_for(db_url, manifests, web)
    done, _ = run(client, web)
    assert done["status"] == "COMPLETED"
    assert counts(db)["finding"] == 3 and counts(db)["web_observation_snapshot"] == 1


def test_revoked_scope_wins_over_results(db_url: str, manifests: Path, db: Path) -> None:  # noqa: F811
    web = FakeWebExecutor(snapshot=with_findings)
    client = client_for(db_url, manifests, web)
    target, rev = approved_target(client)
    audit = create_audit(client, target["id"]).json()
    runner = service_of(client.app).runner  # type: ignore[arg-type]
    runner.before_finalize = lambda _aid: revoke(client, target["id"], rev["id"]) and None
    assert client.post(f"/v1/audits/{audit['id']}/start").status_code == 202
    web.finish.set()
    assert runner.wait_idle(10)
    done = client.get(f"/v1/audits/{audit['id']}").json()
    assert (done["status"], done["error_code"]) == ("FAILED", "SCOPE_REVOKED")
    assert counts(db) == EMPTY


@pytest.mark.parametrize(
    "damage",
    [
        "UPDATE web_observation_snapshot SET items = replace(items, '200', '201')",
        "DELETE FROM web_observation_snapshot",
        "DELETE FROM web_step_observation WHERE ordinal = 2",
    ],
)
def test_damaged_storage_is_not_served(
    db_url: str,
    manifests: Path,  # noqa: F811
    db: Path,
    damage: str,
) -> None:
    web = FakeWebExecutor(snapshot=with_findings)
    client = client_for(db_url, manifests, web)
    done, _ = run(client, web)
    assert client.get(f"/v1/audits/{done['id']}/summary").status_code == 200
    with sqlite3.connect(db) as conn:
        conn.execute(damage)
    assert_error(client.get(f"/v1/audits/{done['id']}/summary"), 500, "INTERNAL_ERROR")


def test_parameter_values_are_not_stored(db_url: str, manifests: Path, db: Path) -> None:  # noqa: F811
    """REQ-114: в БД — шаблоны; значение параметра манифеста (синтетический маркер) отсутствует."""
    path = manifests / "catalog.json"
    doc = json.loads(path.read_text("utf-8"))
    marker = 918273645
    route = next(r for r in doc["routes"] if r["route_id"] == "product")
    route["params"] = dict.fromkeys(route["params"], str(marker))
    path.write_text(json.dumps(doc), encoding="utf-8")
    web = FakeWebExecutor(snapshot=with_findings)
    client = client_for(db_url, manifests, web)
    done, _ = run(client, web)
    assert done["status"] == "COMPLETED"
    with sqlite3.connect(db) as conn:
        dump = "\n".join(conn.iterdump())
    assert "/products/{id:int}" in dump
    assert str(marker) not in dump
