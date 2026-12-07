"""T-027 §8: recovery при смене режима исполнителя (`ExecutorRouter`) на реальной БД.

RUNNING-аудит, исполнитель типа которого в текущем режиме не активен, подтвердить нельзя:
аудит остаётся RUNNING, процесс блокируется, неактивный исполнитель не опрашивается.
Возврат прежнего режима даёт подтверждённую остановку.
"""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy import update

from nulltrace.config import Settings
from nulltrace.db.engine import session_scope
from nulltrace.db.migrate import upgrade
from nulltrace.db.models import Audit, AuditStatus
from nulltrace.db.types import utcnow
from nulltrace.main import create_app
from tests.api_helpers import BASE_URL, assert_error, new_target, service_of
from tests.fake_executor import FakeExecutor
from tests.fake_web_executor import FakeWebExecutor
from tests.test_t026_review1 import (  # noqa: F401 — фикстуры
    _audit,
    _close_clients,
    _running_web_audit,
    _stop,
    manifests,
)
from tests.test_t026_scope_api import _OPEN, approved_target, client_for


def client_in_mode(
    mode: str, db_url: str, stands: Path, web: FakeWebExecutor, lab: FakeExecutor
) -> TestClient:
    upgrade(db_url)
    settings = Settings(
        database_url=db_url, audit_timeout_s=30.0, web_manifests_dir=stands, executor=mode
    )
    client = TestClient(create_app(settings, executor=lab, web_executor=web), base_url=BASE_URL)
    client.__enter__()
    _OPEN.append(client)
    return client


def _queued_start_is_blocked(client: Any, target_id: str) -> None:
    """Новый аудит активного типа: 503 `CONTROLLER_BLOCKED`, аудит остаётся QUEUED."""
    created = client.post("/v1/audits", json={"target_id": target_id, "mode": "BLACK_BOX"})
    assert created.status_code == 201, created.text
    assert created.json()["status"] == "QUEUED"
    assert_error(client.post(f"/v1/audits/{created.json()['id']}/start"), 503, "CONTROLLER_BLOCKED")
    assert _audit(client, created.json()["id"])["status"] == "QUEUED"


def _running_lab_audit(db_url: str, stands: Path) -> tuple[str, str]:
    """RUNNING учебный аудит в БД и утверждённая веб-цель для попытки запуска в режиме web."""
    client = client_for(db_url, stands, FakeWebExecutor())
    web_target, _ = approved_target(client)
    lab_audit = client.post(
        "/v1/audits", json={"target_id": new_target(client)["id"], "mode": "BLACK_BOX"}
    ).json()
    with session_scope(service_of(client.app)._factory) as s:  # type: ignore[arg-type]
        s.execute(
            update(Audit)
            .where(Audit.id == uuid.UUID(lab_audit["id"]))
            .values(status=AuditStatus.RUNNING, started_at=utcnow())
        )
    _stop(client)
    return lab_audit["id"], web_target["id"]


def _exit_blocked(client: Any) -> None:
    """Выход заблокированного процесса: блокировка контроллера удерживается до выхода, ОС её
    снимает — в тесте это имитируется явным release()."""
    _stop(client)
    client.app.state.controller_lock.release()


def test_web_audit_in_lab_mode_is_blocked_then_confirmed_in_web_mode(
    db_url: str,
    manifests: Path,  # noqa: F811
) -> None:
    audit_id, _ = _running_web_audit(db_url, manifests, revoked=False)
    web, lab = FakeWebExecutor(not_running=True), FakeExecutor(confirm_not_running_answer=True)
    client = client_in_mode("lab", db_url, manifests, web, lab)
    assert (_audit(client, audit_id)["status"], _audit(client, audit_id)["error_code"]) == (
        "RUNNING",
        None,
    )
    _queued_start_is_blocked(client, new_target(client)["id"])
    assert _audit(client, audit_id)["status"] == "RUNNING"
    # Неактивный веб-исполнитель не опрашивается; новых заданий и допусков нет ни у одного.
    assert (web.confirms, web.jobs, web.admits) == ([], [], [])
    assert (lab.confirms, lab.jobs) == ([], [])
    _exit_blocked(client)

    web, lab = FakeWebExecutor(not_running=True), FakeExecutor()
    client = client_in_mode("web", db_url, manifests, web, lab)
    assert _audit(client, audit_id)["status"] == "FAILED"
    assert _audit(client, audit_id)["error_code"] == "AUDIT_INTERRUPTED"
    assert web.confirms == [uuid.UUID(audit_id)] and lab.confirms == []
    assert (web.jobs, lab.jobs) == ([], [])


def test_lab_audit_in_web_mode_is_blocked_then_confirmed_in_lab_mode(
    db_url: str,
    manifests: Path,  # noqa: F811
) -> None:
    audit_id, web_target_id = _running_lab_audit(db_url, manifests)
    # Лабораторный исполнитель подтвердил бы остановку, но в режиме web он не активен.
    web, lab = FakeWebExecutor(not_running=True), FakeExecutor(confirm_not_running_answer=True)
    client = client_in_mode("web", db_url, manifests, web, lab)
    assert (_audit(client, audit_id)["status"], _audit(client, audit_id)["error_code"]) == (
        "RUNNING",
        None,
    )
    _queued_start_is_blocked(client, web_target_id)
    assert _audit(client, audit_id)["status"] == "RUNNING"
    assert (lab.confirms, lab.jobs) == ([], [])
    assert (web.confirms, web.jobs, web.admits) == ([], [], [])
    _exit_blocked(client)

    web, lab = FakeWebExecutor(), FakeExecutor(confirm_not_running_answer=True)
    client = client_in_mode("lab", db_url, manifests, web, lab)
    assert _audit(client, audit_id)["status"] == "FAILED"
    assert _audit(client, audit_id)["error_code"] == "AUDIT_INTERRUPTED"
    assert lab.confirms == [uuid.UUID(audit_id)] and web.confirms == []
    assert (web.jobs, lab.jobs) == ([], [])
