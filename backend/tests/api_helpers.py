"""Сборка тестового приложения: временная БД, тестовый исполнитель, доверенный хост."""

from __future__ import annotations

import time
import uuid
from collections.abc import Callable
from typing import Any

from fastapi import FastAPI
from fastapi.testclient import TestClient

from nulltrace.audits.executor import AuditExecutor
from nulltrace.audits.service import AuditService
from nulltrace.config import Settings
from nulltrace.db.migrate import upgrade
from nulltrace.main import create_app

BASE_URL = "http://127.0.0.1"
TRUSTED_ORIGIN = "http://127.0.0.1:8080"
PROFILE = "training-lab-v1"


def build_app(
    db_url: str, executor: AuditExecutor | None = None, timeout_s: float = 30.0
) -> FastAPI:
    upgrade(db_url)
    settings = Settings(database_url=db_url, audit_timeout_s=timeout_s)
    return create_app(settings=settings, executor=executor)


def service_of(app: FastAPI) -> AuditService:
    service: AuditService = app.state.audit_service
    return service


def new_target(client: TestClient, name: str | None = None) -> dict[str, Any]:
    r = client.post(
        "/v1/targets",
        json={"name": name or f"lab-{uuid.uuid4().hex[:8]}", "lab_profile_id": PROFILE},
    )
    assert r.status_code == 201, r.text
    body: dict[str, Any] = r.json()
    return body


def new_audit(client: TestClient, target_id: str, mode: str = "BLACK_BOX") -> dict[str, Any]:
    r = client.post("/v1/audits", json={"target_id": target_id, "mode": mode})
    assert r.status_code == 201, r.text
    body: dict[str, Any] = r.json()
    return body


def wait_for(predicate: Callable[[], bool], timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return predicate()


def status_of(client: TestClient, audit_id: str) -> str:
    status: str = client.get(f"/v1/audits/{audit_id}").json()["status"]
    return status


def assert_error(response: Any, status: int, code: str) -> None:
    assert response.status_code == status, response.text
    body = response.json()
    assert set(body) == {"error"}
    assert body["error"]["code"] == code
    assert set(body["error"]) <= {"code", "message", "details"}
