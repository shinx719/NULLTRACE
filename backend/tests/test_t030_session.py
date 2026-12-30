"""T-030: GRAY_BOX в backend — снимок `nulltrace-obs/2`, состояние сессии, отмена и отзыв."""

from __future__ import annotations

import dataclasses
import sqlite3
import threading
import uuid
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from nulltrace_webcore import observations as obs
from nulltrace_webcore.stopsignal import StopSignal

from nulltrace.audits.executor import ExecutionOutcome, WebSnapshot
from nulltrace.core.errors import ErrorCode
from nulltrace.db.migrate import current_revision, downgrade, head_revision
from nulltrace.db.models import AuditMode, PlanStepRole, SessionState
from nulltrace.web.executor import WebExecutionJob, WebJobStep
from tests.api_helpers import service_of, wait_for
from tests.fake_web_executor import FakeWebExecutor, gray_snapshot_for, snapshot_for
from tests.test_t026_scope_api import (  # noqa: F401 - фикстуры
    _close_clients,
    approved_target,
    client_for,
    create_audit,
    manifests,
    revoke,
)
from tests.test_t027_web_executor import ENGINE, PLAN, FakeV2, adapter, make_job

S = SessionState
FINDINGS = [
    obs.finding_item(
        1, "10021", 10021, "HIGH", "HIGH", 693
    ),  # AUTH_VERIFY: GET защищённой страницы
    obs.finding_item(2, "10021", 10021, "LOW", "MEDIUM", 693),  # ROUTE: та же страница
]


@pytest.fixture
def db(db_url: str, tmp_path: Path) -> Iterator[Path]:
    yield tmp_path / "test.db"


def start_gray(client: TestClient, stand: str = "helpdesk", route: str = "account") -> Any:
    target, rev = approved_target(client, stand, [route])
    (profile,) = client.get(f"/v1/targets/{target['id']}/auth-profiles").json()
    r = create_audit(client, target["id"], "GRAY_BOX", profile["id"])
    assert r.status_code == 201, r.text
    assert r.json()["session_state"] is None
    r = client.post(f"/v1/audits/{r.json()['id']}/start")
    assert r.status_code == 202, r.text
    return r.json(), target, rev


def finish(client: TestClient, audit_id: str) -> dict[str, Any]:
    assert service_of(client.app).runner.wait_idle(10)  # type: ignore[arg-type]
    done: dict[str, Any] = client.get(f"/v1/audits/{audit_id}").json()
    return done


def outcome(audit: dict[str, Any]) -> tuple[Any, Any, Any]:
    return audit["status"], audit["error_code"], audit["session_state"]


# --- сохранение ------------------------------------------------------------------------------


@pytest.mark.parametrize(("stand", "route"), [("helpdesk", "account"), ("catalog", "orders")])
def test_gray_audit_is_stored_with_session(
    db_url: str,
    manifests: Path,  # noqa: F811
    stand: str,
    route: str,
) -> None:
    web = FakeWebExecutor(session=S.TERMINATED, snapshot=lambda j: snapshot_for(j, FINDINGS))
    client = client_for(db_url, manifests, web)
    audit, _, _ = start_gray(client, stand, route)
    web.finish.set()
    done = finish(client, audit["id"])
    assert outcome(done) == ("COMPLETED", None, "TERMINATED")
    summary = client.get(f"/v1/audits/{audit['id']}/summary").json()
    assert (summary["session_state"], summary["http_observations"]) == ("TERMINATED", 1)
    (finding,) = client.get(f"/v1/audits/{audit['id']}/findings").json()["items"]
    assert finding["severity"] == "LOW"  # приоритет ROUTE над AUTH_*
    assert finding["occurrences"] == 1  # T-031: варианты находки маршрута — только с шагов ROUTE


def test_not_terminated_is_a_sign_not_an_error(db_url: str, manifests: Path) -> None:  # noqa: F811
    codes = {"AUTH_POST_LOGOUT_VERIFY": 200}
    web = FakeWebExecutor(
        session=S.NOT_TERMINATED, snapshot=lambda j: gray_snapshot_for(j, codes=codes)
    )
    client = client_for(db_url, manifests, web)
    audit, _, _ = start_gray(client)
    web.finish.set()
    assert outcome(finish(client, audit["id"])) == ("COMPLETED", None, "NOT_TERMINATED")


@pytest.mark.parametrize("codes", [{"AUTH_LOGIN": 200}, {"AUTH_VERIFY": 401}, {"AUTH_LOGOUT": 404}])
def test_wrong_auth_status_stores_no_data(
    db_url: str,
    manifests: Path,  # noqa: F811
    codes: dict[str, int],
) -> None:
    web = FakeWebExecutor(
        session=S.TERMINATED, snapshot=lambda j: gray_snapshot_for(j, codes=codes)
    )
    client = client_for(db_url, manifests, web)
    audit, _, _ = start_gray(client)
    web.finish.set()
    assert outcome(finish(client, audit["id"])) == ("FAILED", "ANALYSIS_FAILED", "TERMINATED")


def test_snapshot_format_must_match_plan(db_url: str, manifests: Path) -> None:  # noqa: F811
    def as_v1(job: WebExecutionJob) -> WebSnapshot:
        return dataclasses.replace(snapshot_for(job), format=obs.FORMAT)

    web = FakeWebExecutor(session=S.TERMINATED, snapshot=as_v1)
    client = client_for(db_url, manifests, web)
    audit, _, _ = start_gray(client)
    web.finish.set()
    assert outcome(finish(client, audit["id"]))[:2] == ("FAILED", "ANALYSIS_FAILED")


def test_black_box_has_no_session_row(db_url: str, manifests: Path, db: Path) -> None:  # noqa: F811
    web = FakeWebExecutor(session=S.TERMINATED)
    client = client_for(db_url, manifests, web)
    target, _ = approved_target(client)
    audit = create_audit(client, target["id"]).json()
    client.post(f"/v1/audits/{audit['id']}/start")
    web.finish.set()
    assert outcome(finish(client, audit["id"])) == ("COMPLETED", None, None)
    with sqlite3.connect(db) as conn:
        assert conn.execute("SELECT count(*) FROM web_session_outcome").fetchone() == (0,)


def test_missing_session_state_is_not_terminated(db_url: str, manifests: Path) -> None:  # noqa: F811
    web = FakeWebExecutor(outcome=ExecutionOutcome.FAILED, session=None)
    client = client_for(db_url, manifests, web)
    audit, _, _ = start_gray(client)
    web.finish.set()
    assert outcome(finish(client, audit["id"])) == ("FAILED", "EXECUTOR_ERROR", "NOT_TERMINATED")


def test_downgrade_keeps_session_outcomes(db_url: str, manifests: Path, db: Path) -> None:  # noqa: F811
    web = FakeWebExecutor(session=S.NOT_TERMINATED, outcome=ExecutionOutcome.FAILED)
    client = client_for(db_url, manifests, web)
    audit, _, _ = start_gray(client)
    web.finish.set()
    finish(client, audit["id"])
    with pytest.raises(RuntimeError, match="понижение 0006"):
        downgrade(db_url, "0005")
    assert current_revision(db_url) == head_revision(db_url)
    with sqlite3.connect(db) as conn:
        rows = conn.execute("SELECT session_state FROM web_session_outcome").fetchall()
    assert rows == [("NOT_TERMINATED",)]


def test_downgrade_of_empty_table(db_url: str, manifests: Path) -> None:  # noqa: F811
    client_for(db_url, manifests, FakeWebExecutor())
    downgrade(db_url, "0005")
    assert current_revision(db_url) == "0005"


# --- отмена и отзыв --------------------------------------------------------------------------


def test_cancel_and_revoke_are_different_signals(db_url: str, manifests: Path) -> None:  # noqa: F811
    web = FakeWebExecutor(session=S.TERMINATED, hold_stop=True)
    client = client_for(db_url, manifests, web)
    audit, target, rev = start_gray(client)
    assert web.started.wait(5)
    assert client.post(f"/v1/audits/{audit['id']}/cancel").status_code == 202
    assert web.stop_seen.wait(5)
    (stop,) = web.stops
    assert isinstance(stop, StopSignal) and not stop.revoked.is_set()  # отмена: выход разрешён
    assert revoke(client, target["id"], rev["id"]).status_code == 200
    wait_for(stop.revoked.is_set)  # отзыв после отмены: новых запросов нет
    web.session = S.NOT_TERMINATED
    web.ack_stop.set()
    assert outcome(finish(client, audit["id"])) == ("FAILED", "SCOPE_REVOKED", "NOT_TERMINATED")


def test_cancelled_audit_stores_session(db_url: str, manifests: Path) -> None:  # noqa: F811
    web = FakeWebExecutor(session=S.TERMINATED)
    client = client_for(db_url, manifests, web)
    audit, _, _ = start_gray(client)
    assert web.started.wait(5)
    client.post(f"/v1/audits/{audit['id']}/cancel")
    assert outcome(finish(client, audit["id"])) == ("CANCELLED", None, "TERMINATED")


# --- адаптер ---------------------------------------------------------------------------------

GRAY = (
    (PlanStepRole.AUTH_LOGIN, None, "POST", "/login", 303),
    (PlanStepRole.AUTH_VERIFY, None, "GET", "/account", 200),
    (PlanStepRole.ROUTE, "home", "GET", "/home", None),
    (PlanStepRole.AUTH_LOGOUT, None, "POST", "/logout", 303),
    (PlanStepRole.AUTH_POST_LOGOUT_VERIFY, None, "GET", "/account", 401),
)


def gray_job() -> WebExecutionJob:
    steps = tuple(WebJobStep(i + 1, *step) for i, step in enumerate(GRAY))
    return dataclasses.replace(
        make_job(),
        mode=AuditMode.GRAY_BOX,
        steps=steps,
        secret_slot="slot",  # noqa: S106 - имя слота
    )


def gray_fake(
    job: WebExecutionJob, session: str | None = "TERMINATED", control: int = 401
) -> FakeV2:
    fake = FakeV2()
    fake.final = ("COMPLETED", None, 5, 5)
    fake.session = session
    items = [
        obs.step_item_v2(i, r.value, rid, m, tp, code or 200, "IN_SCOPE" if code == 303 else None)
        for i, (r, rid, m, tp, code) in enumerate(GRAY[:-1])
    ]
    last = GRAY[-1]
    items.append(obs.step_item_v2(4, last[0].value, None, last[2], last[3], control, None))
    header = obs.Header(job.audit_id, PLAN, ENGINE, format=obs.FORMAT_V2)
    fake.snapshots[job.audit_id] = obs.build(header, items, [])
    return fake


def test_adapter_loads_gray_snapshot() -> None:
    job = gray_job()
    result = adapter(gray_fake(job)).execute(job, threading.Event())
    assert (result.outcome, result.session_state) == (ExecutionOutcome.COMPLETED, S.TERMINATED)
    assert isinstance(result.observations, WebSnapshot)
    assert result.observations.format == obs.FORMAT_V2 and len(result.observations.items) == 5


@pytest.mark.parametrize(("session", "control"), [("TERMINATED", 200), ("NOT_TERMINATED", 401)])
def test_session_state_must_match_control_step(session: str, control: int) -> None:
    job = gray_job()
    result = adapter(gray_fake(job, session, control)).execute(job, threading.Event())
    assert (result.outcome, result.error_code) == (
        ExecutionOutcome.FAILED,
        ErrorCode.ANALYSIS_FAILED,
    )


def test_auth_failed_code() -> None:
    fake, job = FakeV2(), gray_job()
    fake.final, fake.session = ("FAILED", "AUTH_FAILED", 5, 1), "NOT_TERMINATED"
    result = adapter(fake).execute(job, threading.Event())
    assert (result.error_code, result.session_state) == (ErrorCode.AUTH_FAILED, S.NOT_TERMINATED)


def not_submitted(fake: FakeV2) -> None:
    fake.stand = "helpdesk"


def refused(fake: FakeV2) -> None:
    fake.inject["submit"] = ["AREA_UNCONFIRMED"]


def lost(fake: FakeV2) -> None:
    fake.inject["status"] = ["restart"]


@pytest.mark.parametrize(
    ("setup", "expected"),
    [(not_submitted, S.NOT_OPENED), (refused, S.NOT_OPENED), (lost, S.NOT_TERMINATED)],
)
def test_session_without_result(setup: Callable[[FakeV2], None], expected: S) -> None:
    """`NOT_OPENED` — только если задание не принималось; потеря исполнителя — не доказано."""
    fake, job = FakeV2(), gray_job()
    setup(fake)
    assert adapter(fake).execute(job, threading.Event()).session_state is expected


def test_stop_then_revoke_reaches_executor() -> None:
    fake, job, stop = FakeV2(polls_to_finish=100), gray_job(), StopSignal()
    fake.sticky_stop = 4
    ticks = {"n": 0}

    def tick() -> None:
        ticks["n"] += 1
        if ticks["n"] == 1:
            stop.set()
        if ticks["n"] == 3:
            stop.revoke()

    result = adapter(fake, tick).execute(job, stop)
    assert result.outcome is ExecutionOutcome.STOPPED
    assert fake.stop_ops == ["stop", "revoke"]


def test_revoke_alone_is_sent_once() -> None:
    fake, job, stop = FakeV2(polls_to_finish=100), gray_job(), StopSignal()
    fake.sticky_stop = 3
    adapter(fake, stop.revoke).execute(job, stop)
    assert fake.stop_ops == ["revoke"]


def test_recovery_of_revoked_scope_uses_revoke() -> None:
    fake = FakeV2()
    assert adapter(fake).confirm_not_running(uuid.uuid4(), "catalog", revoked=True)
    assert adapter(fake).confirm_not_running(uuid.uuid4(), "catalog")
    assert fake.stop_ops == ["revoke", "stop"]
