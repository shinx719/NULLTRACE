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
from tests.api_helpers import BASE_URL, new_target, service_of
from tests.fake_executor import FakeExecutor
from tests.fake_web_executor import FakeWebExecutor
from tests.test_t026_review1 import (  # noqa: F401 — фикстуры
    _audit,
    _close_clients,
    _running_web_audit,
    _stop,
    manifests,
)
from tests.test_t026_scope_api import _OPEN, client_for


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


def _start_blocked(client: Any) -> None:
    other = client.post(
        "/v1/audits", json={"target_id": new_target(client)["id"], "mode": "BLACK_BOX"}
    )
    r = client.post(f"/v1/audits/{other.json()['id']}/start")
    assert r.status_code in (409, 503), r.text


def test_web_audit_in_lab_mode_is_blocked_then_confirmed_in_web_mode(
    db_url: str,
    manifests: Path,  # noqa: F811
) -> None:
    audit_id, _ = _running_web_audit(db_url, manifests, revoked=False)
    web = FakeWebExecutor(not_running=True)
    lab = FakeExecutor()
    client = client_in_mode("lab", db_url, manifests, web, lab)
    assert (_audit(client, audit_id)["status"], web.confirms) == ("RUNNING", [])
    _start_blocked(client)
    assert lab.calls == 0
    _stop(client)
    # Заблокированный процесс держит блокировку контроллера до выхода; выход процесса снимает
    # блокировку ОС — в тесте это имитируется явным release().
    client.app.state.controller_lock.release()  # type: ignore[attr-defined]

    web = FakeWebExecutor(not_running=True)
    client = client_in_mode("web", db_url, manifests, web, FakeExecutor())
    assert _audit(client, audit_id)["error_code"] == "AUDIT_INTERRUPTED"
    assert web.confirms == [uuid.UUID(audit_id)]


def test_lab_audit_in_web_mode_is_blocked(
    db_url: str,
    manifests: Path,  # noqa: F811
) -> None:
    client = client_for(db_url, manifests, FakeWebExecutor())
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

    # Лабораторный исполнитель подтвердил бы остановку, но в режиме web он не активен.
    web = FakeWebExecutor(not_running=True)
    client = client_in_mode(
        "web", db_url, manifests, web, FakeExecutor(confirm_not_running_answer=True)
    )
    assert _audit(client, lab_audit["id"])["status"] == "RUNNING"
    assert web.confirms == []
