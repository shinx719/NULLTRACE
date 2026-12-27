"""T-013: жизненный цикл аудитов, конкурентность, тайм-аут, отмена, восстановление."""

from __future__ import annotations

import dataclasses
import threading
import uuid
from collections.abc import Iterator
from types import MappingProxyType
from typing import Any

import pytest
from fastapi.testclient import TestClient

from nulltrace.audits.executor import ExecutionJob, ExecutionOutcome
from nulltrace.audits.runner import AuditRunner
from nulltrace.audits.service import AuditService
from nulltrace.core.errors import AppError, ErrorCode
from nulltrace.db import AuditStatus, make_engine, make_session_factory, session_scope
from nulltrace.lab import registry
from tests.api_helpers import (
    BASE_URL,
    PROFILE,
    assert_error,
    build_app,
    new_audit,
    new_target,
    service_of,
    status_of,
    wait_for,
)
from tests.factories import add_audit, add_target
from tests.fake_executor import FAKE_ENGINE_VERSION, FakeExecutor

AUDIT_KEYS = {
    "id",
    "target_id",
    "mode",
    "status",
    "created_at",
    "started_at",
    "finished_at",
    "engine_version",
    "scenario_version",
    "error_code",
    "cancel_requested",
    "session_state",
}
SCENARIO = registry.REGISTRY[PROFILE].scenario_version


@pytest.fixture
def fake() -> Iterator[FakeExecutor]:
    executor = FakeExecutor()
    yield executor
    # Никаких висящих рабочих потоков после теста.
    executor.finish.set()
    executor.ack_stop.set()


_OPEN_CLIENTS: list[TestClient] = []


@pytest.fixture(autouse=True)
def _close_clients() -> Iterator[None]:
    """Клиенты работают с полным жизненным циклом приложения (блокировка, recovery, shutdown)."""
    yield
    while _OPEN_CLIENTS:
        _OPEN_CLIENTS.pop().__exit__(None, None, None)


def make_client(db_url: str, executor: Any = None, timeout_s: float = 30.0) -> TestClient:
    client = TestClient(build_app(db_url, executor, timeout_s), base_url=BASE_URL)
    client.__enter__()
    _OPEN_CLIENTS.append(client)
    return client


def wait_idle(client: TestClient) -> None:
    assert service_of(client.app).runner.wait_idle(5)  # type: ignore[arg-type]


# --- создание ------------------------------------------------------------------------------------


def test_create_audit_is_queued(db_url: str) -> None:
    client = make_client(db_url)
    target = new_target(client)

    audit = new_audit(client, target["id"], "GRAY_BOX")

    assert set(audit) == AUDIT_KEYS
    assert audit["status"] == "QUEUED"
    assert audit["mode"] == "GRAY_BOX"
    assert audit["started_at"] is None and audit["finished_at"] is None
    assert audit["engine_version"] is None and audit["scenario_version"] is None
    assert audit["error_code"] is None and audit["cancel_requested"] is False


def test_create_audit_validation(db_url: str) -> None:
    client = make_client(db_url)
    target = new_target(client)
    assert_error(
        client.post("/v1/audits", json={"target_id": target["id"], "mode": "WHITE_BOX"}),
        422,
        "VALIDATION_ERROR",
    )
    assert_error(
        client.post("/v1/audits", json={"target_id": "nope", "mode": "BLACK_BOX"}),
        422,
        "VALIDATION_ERROR",
    )
    assert_error(
        client.post(
            "/v1/audits",
            json={"target_id": target["id"], "mode": "BLACK_BOX", "url": "http://x"},
        ),
        422,
        "VALIDATION_ERROR",
    )
    assert_error(
        client.post(
            "/v1/audits",
            json={"target_id": "00000000-0000-4000-8000-000000000000", "mode": "BLACK_BOX"},
        ),
        404,
        "NOT_FOUND",
    )


def test_cannot_create_audit_for_disabled_target(db_url: str) -> None:
    client = make_client(db_url)
    target = new_target(client)
    client.patch(f"/v1/targets/{target['id']}", json={"enabled": False})
    r = client.post("/v1/audits", json={"target_id": target["id"], "mode": "BLACK_BOX"})
    assert_error(r, 409, "TARGET_DISABLED")


# --- запуск: отказы ------------------------------------------------------------------------------


def test_start_rejected_when_executor_unavailable(db_url: str) -> None:
    client = make_client(db_url)  # исполнитель по умолчанию — «недоступен»
    audit = new_audit(client, new_target(client)["id"])

    assert_error(client.post(f"/v1/audits/{audit['id']}/start"), 503, "EXECUTOR_UNAVAILABLE")
    assert status_of(client, audit["id"]) == "QUEUED"


def test_start_rejected_for_disabled_target(db_url: str, fake: FakeExecutor) -> None:
    client = make_client(db_url, fake)
    target = new_target(client)
    audit = new_audit(client, target["id"])
    client.patch(f"/v1/targets/{target['id']}", json={"enabled": False})

    assert_error(client.post(f"/v1/audits/{audit['id']}/start"), 409, "TARGET_DISABLED")
    assert status_of(client, audit["id"]) == "QUEUED"
    assert fake.calls == 0


def test_start_rechecks_profile_registration(
    db_url: str, fake: FakeExecutor, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = make_client(db_url, fake)
    audit = new_audit(client, new_target(client)["id"])
    monkeypatch.setattr(registry, "REGISTRY", MappingProxyType({}))

    assert_error(client.post(f"/v1/audits/{audit['id']}/start"), 409, "LAB_PROFILE_UNAVAILABLE")
    assert fake.calls == 0


def test_start_unknown_audit(db_url: str, fake: FakeExecutor) -> None:
    client = make_client(db_url, fake)
    assert_error(
        client.post("/v1/audits/00000000-0000-4000-8000-000000000000/start"), 404, "NOT_FOUND"
    )


# --- разрешённые переходы ------------------------------------------------------------------------


def test_queued_running_completed(db_url: str, fake: FakeExecutor) -> None:
    client = make_client(db_url, fake)
    audit = new_audit(client, new_target(client)["id"], "GRAY_BOX")

    r = client.post(f"/v1/audits/{audit['id']}/start")
    assert r.status_code == 202
    running = r.json()
    assert running["status"] == "RUNNING"
    assert running["started_at"] is not None and running["finished_at"] is None
    assert running["engine_version"] == FAKE_ENGINE_VERSION
    assert running["scenario_version"] == SCENARIO
    assert fake.started.wait(5)

    fake.finish.set()
    wait_idle(client)
    done = client.get(f"/v1/audits/{audit['id']}").json()
    assert done["status"] == "COMPLETED"
    assert done["finished_at"] >= done["started_at"]
    assert done["error_code"] is None

    # Исполнитель получил только разрешённые поля задания.
    assert [f.name for f in dataclasses.fields(ExecutionJob)] == [
        "audit_id",
        "lab_profile_id",
        "mode",
        "scenario_version",
    ]
    job = fake.jobs[0]
    assert (str(job.audit_id), job.lab_profile_id, job.mode.value, job.scenario_version) == (
        audit["id"],
        PROFILE,
        "GRAY_BOX",
        SCENARIO,
    )


def test_engine_version_reflects_actual_result(db_url: str, fake: FakeExecutor) -> None:
    fake.result_engine_version = "fake-engine/1.0.1-actual"
    client = make_client(db_url, fake)
    audit = new_audit(client, new_target(client)["id"])
    client.post(f"/v1/audits/{audit['id']}/start")
    fake.finish.set()
    wait_idle(client)
    assert client.get(f"/v1/audits/{audit['id']}").json()["engine_version"] == (
        "fake-engine/1.0.1-actual"
    )


def test_running_failed_with_safe_code(db_url: str, fake: FakeExecutor) -> None:
    fake.raise_on_execute = True
    client = make_client(db_url, fake)
    audit = new_audit(client, new_target(client)["id"])

    client.post(f"/v1/audits/{audit['id']}/start")
    wait_idle(client)

    r = client.get(f"/v1/audits/{audit['id']}")
    assert r.json()["status"] == "FAILED"
    assert r.json()["error_code"] == "EXECUTOR_ERROR"
    assert "hunter2" not in r.text and "sqlite" not in r.text.lower()


def test_executor_failure_with_unknown_code_is_sanitized(db_url: str, fake: FakeExecutor) -> None:
    fake.outcome = ExecutionOutcome.FAILED
    fake.error_code = ErrorCode.FORBIDDEN_ORIGIN  # не входит в коды результата аудита
    client = make_client(db_url, fake)
    audit = new_audit(client, new_target(client)["id"])
    client.post(f"/v1/audits/{audit['id']}/start")
    fake.finish.set()
    wait_idle(client)
    assert client.get(f"/v1/audits/{audit['id']}").json()["error_code"] == "EXECUTOR_ERROR"


def test_cancel_queued_is_immediate(db_url: str, fake: FakeExecutor) -> None:
    client = make_client(db_url, fake)
    audit = new_audit(client, new_target(client)["id"])

    r = client.post(f"/v1/audits/{audit['id']}/cancel")

    assert r.status_code == 200
    assert r.json()["status"] == "CANCELLED"
    assert r.json()["finished_at"] is not None
    assert fake.calls == 0


def test_cancel_running_completes_only_after_stop_confirmation(
    db_url: str, fake: FakeExecutor
) -> None:
    fake.hold_stop = True
    client = make_client(db_url, fake)
    target = new_target(client)
    audit = new_audit(client, target["id"])
    other = new_audit(client, target["id"])
    client.post(f"/v1/audits/{audit['id']}/start")
    assert fake.started.wait(5)

    r = client.post(f"/v1/audits/{audit['id']}/cancel")
    assert r.status_code == 202
    assert r.json()["status"] == "RUNNING"
    assert r.json()["cancel_requested"] is True
    assert fake.stop_seen.wait(5)

    # Исполнитель ещё не подтвердил остановку: статус RUNNING, слот занят.
    assert status_of(client, audit["id"]) == "RUNNING"
    assert_error(client.post(f"/v1/audits/{other['id']}/start"), 409, "AUDIT_ALREADY_RUNNING")

    fake.ack_stop.set()
    wait_idle(client)
    final = client.get(f"/v1/audits/{audit['id']}").json()
    assert final["status"] == "CANCELLED"
    assert final["error_code"] is None
    assert final["cancel_requested"] is False


# --- недопустимые переходы -----------------------------------------------------------------------


def test_terminal_states_are_immutable(db_url: str, fake: FakeExecutor) -> None:
    client = make_client(db_url, fake)
    target = new_target(client)

    completed = new_audit(client, target["id"])
    client.post(f"/v1/audits/{completed['id']}/start")
    fake.finish.set()
    wait_idle(client)
    cancelled = new_audit(client, target["id"])
    client.post(f"/v1/audits/{cancelled['id']}/cancel")

    for audit in (completed, cancelled):
        assert_error(
            client.post(f"/v1/audits/{audit['id']}/start"), 409, "INVALID_STATE_TRANSITION"
        )
        assert_error(
            client.post(f"/v1/audits/{audit['id']}/cancel"), 409, "INVALID_STATE_TRANSITION"
        )
    assert status_of(client, completed["id"]) == "COMPLETED"
    assert status_of(client, cancelled["id"]) == "CANCELLED"
    assert fake.calls == 1


def test_failed_is_immutable_and_rerun_needs_new_audit(db_url: str, fake: FakeExecutor) -> None:
    fake.raise_on_execute = True
    client = make_client(db_url, fake)
    target = new_target(client)
    failed = new_audit(client, target["id"])
    client.post(f"/v1/audits/{failed['id']}/start")
    wait_idle(client)

    assert_error(client.post(f"/v1/audits/{failed['id']}/start"), 409, "INVALID_STATE_TRANSITION")
    fake.raise_on_execute = False
    rerun = new_audit(client, target["id"])
    assert rerun["id"] != failed["id"]
    assert client.post(f"/v1/audits/{rerun['id']}/start").status_code == 202


def test_start_of_running_audit_is_conflict(db_url: str, fake: FakeExecutor) -> None:
    client = make_client(db_url, fake)
    audit = new_audit(client, new_target(client)["id"])
    client.post(f"/v1/audits/{audit['id']}/start")
    r = client.post(f"/v1/audits/{audit['id']}/start")
    assert r.status_code == 409
    assert r.json()["error"]["code"] in {"INVALID_STATE_TRANSITION", "AUDIT_ALREADY_RUNNING"}


def test_second_audit_cannot_start_while_one_runs(db_url: str, fake: FakeExecutor) -> None:
    client = make_client(db_url, fake)
    target = new_target(client)
    a1 = new_audit(client, target["id"])
    a2 = new_audit(client, target["id"])

    assert client.post(f"/v1/audits/{a1['id']}/start").status_code == 202
    assert_error(client.post(f"/v1/audits/{a2['id']}/start"), 409, "AUDIT_ALREADY_RUNNING")
    assert status_of(client, a2["id"]) == "QUEUED"

    fake.finish.set()
    wait_idle(client)
    assert client.post(f"/v1/audits/{a2['id']}/start").status_code == 202


# --- конкурентность -----------------------------------------------------------------------------


def _parallel_start(client: TestClient, audit_ids: list[str]) -> list[int]:
    barrier = threading.Barrier(len(audit_ids))
    codes: list[int] = [0] * len(audit_ids)

    def worker(i: int, audit_id: str) -> None:
        barrier.wait()
        codes[i] = client.post(f"/v1/audits/{audit_id}/start").status_code

    threads = [threading.Thread(target=worker, args=(i, a)) for i, a in enumerate(audit_ids)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(10)
    return codes


@pytest.mark.parametrize("round_", range(5))
def test_concurrent_start_of_different_audits(db_url: str, fake: FakeExecutor, round_: int) -> None:
    client = make_client(db_url, fake)
    target = new_target(client)
    ids = [new_audit(client, target["id"])["id"] for _ in range(4)]

    codes = _parallel_start(client, ids)

    assert sorted(codes) == [202, 409, 409, 409]
    assert wait_for(lambda: fake.calls == 1)
    assert sum(status_of(client, a) == "RUNNING" for a in ids) == 1


@pytest.mark.parametrize("round_", range(5))
def test_concurrent_start_of_same_audit(db_url: str, fake: FakeExecutor, round_: int) -> None:
    client = make_client(db_url, fake)
    audit_id = new_audit(client, new_target(client)["id"])["id"]

    codes = _parallel_start(client, [audit_id] * 4)

    assert sorted(codes) == [202, 409, 409, 409]
    assert wait_for(lambda: fake.calls == 1)


def test_db_unique_index_blocks_second_runner(db_url: str, fake: FakeExecutor) -> None:
    """Два независимых runner'а (как два процесса) на одной БД: второй RUNNING отклоняет SQLite."""
    client = make_client(db_url, fake)
    target = new_target(client)
    a1 = new_audit(client, target["id"])
    a2 = new_audit(client, target["id"])

    engine = make_engine(db_url)
    other_factory = make_session_factory(engine)
    other = AuditService(other_factory, AuditRunner(FakeExecutor(), other_factory, 30.0))
    # Имитация второго процесса, обошедшего блокировку управляющего процесса:
    # даже тогда второй RUNNING отклоняет SQLite.
    other.controller_ready = True

    assert client.post(f"/v1/audits/{a1['id']}/start").status_code == 202
    with pytest.raises(AppError) as exc:
        other.start_audit(uuid.UUID(a2["id"]))
    assert exc.value.code is ErrorCode.AUDIT_ALREADY_RUNNING
    assert other.runner.active_audit_id() is None  # слот второго runner освобождён
    engine.dispose()


# --- тайм-аут ------------------------------------------------------------------------------------


def test_timeout_fails_audit_after_stop_confirmation(db_url: str, fake: FakeExecutor) -> None:
    fake.hold_stop = True
    client = make_client(db_url, fake, timeout_s=0.2)
    target = new_target(client)
    audit = new_audit(client, target["id"])
    other = new_audit(client, target["id"])

    client.post(f"/v1/audits/{audit['id']}/start")
    assert fake.stop_seen.wait(5)  # runner запросил остановку по тайм-ауту

    # Подтверждения ещё нет: аудит RUNNING, слот не освобождён.
    assert status_of(client, audit["id"]) == "RUNNING"
    assert_error(client.post(f"/v1/audits/{other['id']}/start"), 409, "AUDIT_ALREADY_RUNNING")

    fake.ack_stop.set()
    wait_idle(client)
    final = client.get(f"/v1/audits/{audit['id']}").json()
    assert final["status"] == "FAILED"
    assert final["error_code"] == "AUDIT_TIMEOUT"
    assert final["finished_at"] is not None


# --- восстановление после перезапуска ------------------------------------------------------------


def _seed_after_crash(db_url: str) -> tuple[str, str, str]:
    """Состояние «после аварии»: один RUNNING, один QUEUED (создано напрямую в БД)."""
    from nulltrace.db.migrate import upgrade

    upgrade(db_url)
    engine = make_engine(db_url)
    with session_scope(make_session_factory(engine)) as s:
        target = add_target(s, lab_profile_id=PROFILE)
        running = add_audit(s, target, status=AuditStatus.RUNNING)
        queued = add_audit(s, target)
        ids = (str(target.id), str(running.id), str(queued.id))
    engine.dispose()
    return ids


def test_recovery_marks_running_as_interrupted(db_url: str, fake: FakeExecutor) -> None:
    _, running_id, queued_id = _seed_after_crash(db_url)

    client = make_client(db_url, fake)  # lifespan выполняет восстановление
    running = client.get(f"/v1/audits/{running_id}").json()
    assert running["status"] == "FAILED"
    assert running["error_code"] == "AUDIT_INTERRUPTED"
    assert running["finished_at"] is not None
    # started_at в тестовых данных позже «сейчас» (расхождение часов):
    # finished_at не раньше него.
    assert running["finished_at"] >= running["started_at"]
    assert status_of(client, queued_id) == "QUEUED"  # QUEUED не теряются
    assert client.post(f"/v1/audits/{queued_id}/start").status_code == 202
    fake.finish.set()
    wait_idle(client)


def test_recovery_without_confirmation_blocks_new_starts(db_url: str, fake: FakeExecutor) -> None:
    fake.confirm_not_running_answer = False
    _, running_id, queued_id = _seed_after_crash(db_url)

    client = make_client(db_url, fake)
    assert status_of(client, running_id) == "RUNNING"
    assert_error(client.post(f"/v1/audits/{queued_id}/start"), 409, "AUDIT_ALREADY_RUNNING")
    assert fake.calls == 0
