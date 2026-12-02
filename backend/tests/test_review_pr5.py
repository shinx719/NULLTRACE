"""Регрессионные тесты по ревью PR #5 (T-013): A1–A7.

Гонки проверяются детерминированно — через threading.Event / Barrier и точку `before_finalize`,
а не многократными прогонами.
"""

from __future__ import annotations

import logging
import subprocess
import sys
import threading
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy.exc import OperationalError

from nulltrace.audits import service as service_module
from nulltrace.audits.runner import AuditRunner
from nulltrace.audits.service import AuditService
from nulltrace.core.process_lock import ControllerLock, ControllerLockError, lock_path_for_database
from nulltrace.db.engine import session_scope as real_session_scope
from tests.api_helpers import BASE_URL, PROFILE, assert_error, build_app, new_audit, new_target
from tests.fake_executor import FakeExecutor

MARKER = "MARKER-SECRET-7f3a"

# --- инфраструктура ------------------------------------------------------------------------------

_OPEN: list[TestClient] = []


@pytest.fixture(autouse=True)
def _close_clients() -> Iterator[None]:
    yield
    while _OPEN:
        _OPEN.pop().__exit__(None, None, None)


@pytest.fixture
def fake() -> Iterator[FakeExecutor]:
    executor = FakeExecutor(grace_s=2.0)
    yield executor
    executor.finish.set()
    executor.ack_stop.set()


def start_client(app: FastAPI) -> TestClient:
    client = TestClient(app, base_url=BASE_URL)
    client.__enter__()
    _OPEN.append(client)
    return client


def runner_of(client: TestClient) -> AuditRunner:
    service: AuditService = client.app.state.audit_service  # type: ignore[attr-defined]
    return service.runner


def service_of(client: TestClient) -> AuditService:
    service: AuditService = client.app.state.audit_service  # type: ignore[attr-defined]
    return service


def get(client: TestClient, audit_id: str) -> dict[str, Any]:
    body: dict[str, Any] = client.get(f"/v1/audits/{audit_id}").json()
    return body


def queued_audit(client: TestClient) -> str:
    return str(new_audit(client, new_target(client)["id"])["id"])


# --- A1: единственный управляющий процесс --------------------------------------------------------


def test_second_instance_is_refused_and_does_not_touch_running_audit(
    db_url: str, fake: FakeExecutor
) -> None:
    client1 = start_client(build_app(db_url, fake))
    audit_id = queued_audit(client1)
    assert client1.post(f"/v1/audits/{audit_id}/start").status_code == 202
    assert fake.started.wait(5)
    before = get(client1, audit_id)

    second_executor = FakeExecutor(confirm_not_running_answer=True)
    client2 = TestClient(build_app(db_url, second_executor), base_url=BASE_URL)
    with pytest.raises(ControllerLockError):
        client2.__enter__()

    after = get(client1, audit_id)
    assert after == before
    assert after["status"] == "RUNNING"
    assert second_executor.calls == 0
    assert runner_of(client1).active_audit_id() == uuid.UUID(audit_id)

    fake.finish.set()
    assert runner_of(client1).wait_idle(5)
    assert get(client1, audit_id)["status"] == "COMPLETED"


def test_lock_released_after_clean_shutdown(db_url: str, fake: FakeExecutor) -> None:
    client1 = start_client(build_app(db_url, fake))
    _OPEN.remove(client1)
    client1.__exit__(None, None, None)

    client2 = start_client(build_app(db_url, FakeExecutor()))
    assert client2.get("/health").status_code == 200


def test_start_requires_controller_lifespan(db_url: str, fake: FakeExecutor) -> None:
    """Без блокировки и recovery (приложение не запущено через lifespan) запуск запрещён."""
    client = TestClient(build_app(db_url, fake), base_url=BASE_URL)  # без __enter__
    audit_id = queued_audit(client)
    assert_error(client.post(f"/v1/audits/{audit_id}/start"), 503, "CONTROLLER_NOT_READY")
    assert fake.calls == 0


_HOLD_LOCK = """
import sys, time
from pathlib import Path
from nulltrace.core.process_lock import ControllerLock
lock = ControllerLock(Path(sys.argv[1]))
lock.acquire()
print("locked", flush=True)
if sys.argv[2] == "crash":
    import os
    os._exit(17)  # аварийное завершение без release()
time.sleep(60)
"""


def test_lock_is_released_by_os_when_holder_crashes(tmp_path: Path) -> None:
    lock_path = tmp_path / "db.sqlite.controller.lock"
    proc = subprocess.run(  # noqa: S603
        [sys.executable, "-c", _HOLD_LOCK, str(lock_path), "crash"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 17
    assert "locked" in proc.stdout

    lock = ControllerLock(lock_path)
    lock.acquire()  # ОС сняла блокировку упавшего процесса
    assert lock.held
    lock.release()
    assert lock_path.exists()  # файл не удаляется


def test_active_lock_of_other_process_is_respected(tmp_path: Path) -> None:
    lock_path = tmp_path / "db.sqlite.controller.lock"
    proc = subprocess.Popen(  # noqa: S603
        [sys.executable, "-c", _HOLD_LOCK, str(lock_path), "hold"],
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        assert proc.stdout is not None
        assert proc.stdout.readline().strip() == "locked"
        with pytest.raises(ControllerLockError):
            ControllerLock(lock_path).acquire()
        assert lock_path.exists()
    finally:
        proc.kill()
        proc.wait(10)
        if proc.stdout is not None:
            proc.stdout.close()
    # ОС может снять блокировку убитого процесса с небольшой задержкой (Windows).
    lock = ControllerLock(lock_path)
    for _ in range(50):
        try:
            lock.acquire()
            break
        except ControllerLockError:
            threading.Event().wait(0.1)
    assert lock.held
    lock.release()


def test_lock_path_is_next_to_database(db_url: str) -> None:
    path = lock_path_for_database(db_url)
    assert path is not None
    assert path.name.endswith(".db.controller.lock")
    # B1: неподдерживаемые URL отклоняются, а не обходят блокировку.
    with pytest.raises(ValueError):
        lock_path_for_database("sqlite:///:memory:")


# --- A2: ошибки при резервировании и запуске -----------------------------------------------------


def test_transition_failure_without_write_releases_slot(
    db_url: str, fake: FakeExecutor, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = start_client(build_app(db_url, fake))
    audit_id = queued_audit(client)

    def fail(*_a: object, **_k: object) -> int:
        raise OperationalError("UPDATE audit", {}, Exception(MARKER))

    monkeypatch.setattr(AuditService, "_transition_to_running", fail)
    assert_error(client.post(f"/v1/audits/{audit_id}/start"), 500, "INTERNAL_ERROR")
    assert get(client, audit_id)["status"] == "QUEUED"
    assert runner_of(client).active_audit_id() is None
    assert runner_of(client).blocked_audit_id is None
    assert fake.calls == 0

    monkeypatch.undo()
    assert client.post(f"/v1/audits/{audit_id}/start").status_code == 202


def test_transition_committed_but_error_reported_fails_audit_and_releases_slot(
    db_url: str, fake: FakeExecutor, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = start_client(build_app(db_url, fake))
    audit_id = queued_audit(client)
    original = AuditService._transition_to_running

    def committed_then_error(self: AuditService, *args: Any) -> int:
        original(self, *args)  # запись выполнена и закоммичена
        raise OperationalError("COMMIT", {}, Exception(MARKER))  # но вызывающий видит ошибку

    monkeypatch.setattr(AuditService, "_transition_to_running", committed_then_error)
    assert_error(client.post(f"/v1/audits/{audit_id}/start"), 500, "INTERNAL_ERROR")

    audit = get(client, audit_id)
    assert audit["status"] == "FAILED"
    assert audit["error_code"] == "EXECUTOR_START_FAILED"
    assert fake.calls == 0
    assert runner_of(client).active_audit_id() is None


def test_uncertain_transition_and_failed_reread_blocks_slot(
    db_url: str, fake: FakeExecutor, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = start_client(build_app(db_url, fake))
    audit_id = queued_audit(client)
    other_id = queued_audit(client)
    broken = {"on": False}
    real_scope = real_session_scope

    def flaky_scope(factory: Any) -> Any:
        if broken["on"]:
            raise OperationalError("SELECT", {}, Exception(MARKER))
        return real_scope(factory)

    def fail(*_a: object, **_k: object) -> int:
        broken["on"] = True
        raise OperationalError("UPDATE", {}, Exception(MARKER))

    monkeypatch.setattr(AuditService, "_transition_to_running", fail)
    monkeypatch.setattr(service_module, "session_scope", flaky_scope)
    assert_error(client.post(f"/v1/audits/{audit_id}/start"), 500, "INTERNAL_ERROR")
    monkeypatch.undo()

    assert runner_of(client).blocked_audit_id == uuid.UUID(audit_id)
    assert_error(client.post(f"/v1/audits/{other_id}/start"), 503, "CONTROLLER_BLOCKED")
    assert fake.calls == 0


def test_supervisor_thread_creation_failure(
    db_url: str, fake: FakeExecutor, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = start_client(build_app(db_url, fake))
    audit_id = queued_audit(client)

    def no_threads(_self: AuditRunner, _thread: threading.Thread) -> None:
        raise RuntimeError(f"can't start new thread {MARKER}")

    monkeypatch.setattr(AuditRunner, "_start_thread", no_threads)
    assert_error(client.post(f"/v1/audits/{audit_id}/start"), 500, "INTERNAL_ERROR")
    monkeypatch.undo()

    audit = get(client, audit_id)
    assert audit["status"] == "FAILED"
    assert audit["error_code"] == "EXECUTOR_START_FAILED"
    assert fake.calls == 0
    assert runner_of(client).active_audit_id() is None
    assert client.post(f"/v1/audits/{queued_audit(client)}/start").status_code == 202


def test_supervisor_failure_with_unwritable_state_blocks_slot(
    db_url: str, fake: FakeExecutor, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = start_client(build_app(db_url, fake))
    audit_id = queued_audit(client)

    def no_threads(_self: AuditRunner, _thread: threading.Thread) -> None:
        raise RuntimeError("thread")

    monkeypatch.setattr(AuditRunner, "_start_thread", no_threads)
    monkeypatch.setattr(AuditService, "_fail_running", lambda *_a, **_k: False)
    assert_error(client.post(f"/v1/audits/{audit_id}/start"), 500, "INTERNAL_ERROR")
    monkeypatch.undo()

    assert runner_of(client).blocked_audit_id == uuid.UUID(audit_id)
    assert get(client, audit_id)["status"] == "RUNNING"  # без ложного итога


def test_worker_thread_creation_failure_inside_supervisor(
    db_url: str, fake: FakeExecutor, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = start_client(build_app(db_url, fake))
    audit_id = queued_audit(client)
    calls = {"n": 0}
    real = AuditRunner._start_thread

    def second_fails(self: AuditRunner, thread: threading.Thread) -> None:
        calls["n"] += 1
        if calls["n"] == 2:  # 1 — супервизор, 2 — рабочий поток исполнителя
            raise RuntimeError("worker thread")
        real(self, thread)

    monkeypatch.setattr(AuditRunner, "_start_thread", second_fails)
    assert client.post(f"/v1/audits/{audit_id}/start").status_code == 202
    assert runner_of(client).wait_idle(5)

    audit = get(client, audit_id)
    assert audit["status"] == "FAILED"
    assert audit["error_code"] == "EXECUTOR_START_FAILED"
    assert fake.calls == 0


# --- A3: надёжная финализация --------------------------------------------------------------------


def test_transient_finalize_error_is_retried(
    db_url: str, fake: FakeExecutor, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = start_client(build_app(db_url, fake))
    runner = runner_of(client)
    runner._retry_delay_s = 0.01
    audit_id = queued_audit(client)
    real = AuditRunner._write_final
    attempts = {"n": 0}

    def flaky(self: AuditRunner, aid: uuid.UUID, values: dict[str, object]) -> int:
        attempts["n"] += 1
        if attempts["n"] == 1:
            raise OperationalError("UPDATE", {}, Exception(MARKER))
        return real(self, aid, values)

    monkeypatch.setattr(AuditRunner, "_write_final", flaky)
    client.post(f"/v1/audits/{audit_id}/start")
    fake.finish.set()
    assert runner.wait_idle(5)
    assert attempts["n"] == 2
    assert get(client, audit_id)["status"] == "COMPLETED"
    assert runner.blocked_audit_id is None


@pytest.mark.parametrize("failure", ["exception", "rowcount0"])
def test_permanent_finalize_failure_blocks_and_recovers_after_restart(
    db_url: str,
    fake: FakeExecutor,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    failure: str,
) -> None:
    caplog.set_level(logging.DEBUG)
    client = start_client(build_app(db_url, fake))
    runner = runner_of(client)
    runner._retry_delay_s = 0.01
    audit_id = queued_audit(client)
    other_id = queued_audit(client)

    def broken(_self: AuditRunner, _aid: uuid.UUID, _values: dict[str, object]) -> int:
        if failure == "exception":
            raise OperationalError("UPDATE", {}, Exception(MARKER))
        return 0

    monkeypatch.setattr(AuditRunner, "_write_final", broken)
    client.post(f"/v1/audits/{audit_id}/start")
    fake.finish.set()
    assert fake.started.wait(5)
    assert not runner.wait_idle(1.0)  # слот не объявлен свободным
    assert runner.blocked_audit_id == uuid.UUID(audit_id)
    assert get(client, audit_id)["status"] == "RUNNING"
    assert not any("finished:" in r.getMessage() for r in caplog.records)
    assert_error(client.post(f"/v1/audits/{other_id}/start"), 503, "CONTROLLER_BLOCKED")

    # Документированное восстановление: перезапуск backend. Завершение процесса снимает
    # блокировку ОС; в тесте это имитируется явным release(), затем новый экземпляр.
    monkeypatch.undo()
    _OPEN.remove(client)
    client.__exit__(None, None, None)
    client.app.state.controller_lock.release()  # type: ignore[attr-defined]

    restarted = start_client(build_app(db_url, FakeExecutor()))
    audit = get(restarted, audit_id)
    assert audit["status"] == "FAILED"
    assert audit["error_code"] == "AUDIT_INTERRUPTED"
    assert get(restarted, other_id)["status"] == "QUEUED"


# --- A4: конкурентная отмена ---------------------------------------------------------------------


def test_cancel_after_executor_returned_is_rejected(db_url: str, fake: FakeExecutor) -> None:
    client = start_client(build_app(db_url, fake))
    runner = runner_of(client)
    at_finalize, release = threading.Event(), threading.Event()

    def hook(_aid: uuid.UUID) -> None:
        at_finalize.set()
        release.wait(5)

    runner.before_finalize = hook
    audit_id = queued_audit(client)
    client.post(f"/v1/audits/{audit_id}/start")
    fake.finish.set()
    assert at_finalize.wait(5)  # итог выбран, запись в БД ещё не выполнена

    r = client.post(f"/v1/audits/{audit_id}/cancel")
    assert_error(r, 409, "INVALID_STATE_TRANSITION")  # нет ложного 202

    release.set()
    assert runner.wait_idle(5)
    assert get(client, audit_id)["status"] == "COMPLETED"


def test_cancel_after_timeout_is_rejected(db_url: str, fake: FakeExecutor) -> None:
    fake.hold_stop = True
    client = start_client(build_app(db_url, fake, timeout_s=0.1))
    audit_id = queued_audit(client)
    client.post(f"/v1/audits/{audit_id}/start")
    assert fake.stop_seen.wait(5)  # остановка запрошена по тайм-ауту

    assert_error(client.post(f"/v1/audits/{audit_id}/cancel"), 409, "INVALID_STATE_TRANSITION")
    assert get(client, audit_id)["cancel_requested"] is False

    fake.ack_stop.set()
    assert runner_of(client).wait_idle(5)
    final = get(client, audit_id)
    assert (final["status"], final["error_code"]) == ("FAILED", "AUDIT_TIMEOUT")


def test_cancel_before_timeout_wins(db_url: str, fake: FakeExecutor) -> None:
    fake.hold_stop = True
    client = start_client(build_app(db_url, fake, timeout_s=0.2))
    audit_id = queued_audit(client)
    client.post(f"/v1/audits/{audit_id}/start")
    assert fake.started.wait(5)

    assert client.post(f"/v1/audits/{audit_id}/cancel").status_code == 202
    assert fake.stop_seen.wait(5)
    # Тайм-аут истекает, пока исполнитель не подтвердил остановку; причина уже CANCEL.
    threading.Event().wait(0.4)
    fake.ack_stop.set()
    assert runner_of(client).wait_idle(5)
    final = get(client, audit_id)
    assert (final["status"], final["error_code"]) == ("CANCELLED", None)


def test_cancel_accepted_wins_over_late_completion(db_url: str, fake: FakeExecutor) -> None:
    fake.complete_on_stop = True  # исполнитель «успел» завершиться, несмотря на остановку
    client = start_client(build_app(db_url, fake))
    audit_id = queued_audit(client)
    client.post(f"/v1/audits/{audit_id}/start")
    assert fake.started.wait(5)

    assert client.post(f"/v1/audits/{audit_id}/cancel").status_code == 202
    assert runner_of(client).wait_idle(5)
    assert get(client, audit_id)["status"] == "CANCELLED"


def test_concurrent_cancel_requests_are_idempotent(db_url: str, fake: FakeExecutor) -> None:
    fake.hold_stop = True
    client = start_client(build_app(db_url, fake))
    audit_id = queued_audit(client)
    client.post(f"/v1/audits/{audit_id}/start")
    assert fake.started.wait(5)

    barrier = threading.Barrier(3)
    codes: list[int] = []

    def cancel() -> None:
        barrier.wait()
        codes.append(client.post(f"/v1/audits/{audit_id}/cancel").status_code)

    threads = [threading.Thread(target=cancel) for _ in range(3)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(10)
    assert codes == [202, 202, 202]
    fake.ack_stop.set()
    assert runner_of(client).wait_idle(5)
    assert get(client, audit_id)["status"] == "CANCELLED"


# --- A5: безопасные журналы ----------------------------------------------------------------------


# Журналы тестового HTTP-клиента (httpx/httpx2) пишет сторона клиента, а не backend.
CLIENT_LOGGERS = ("httpx", "httpx2", "httpcore")


def _assert_no_marker(caplog: pytest.LogCaptureFixture, marker: str = MARKER) -> None:
    for record in caplog.records:
        if record.name.split(".")[0] in CLIENT_LOGGERS:
            continue
        text = " ".join(
            [record.getMessage(), str(record.args), record.exc_text or "", str(record.exc_info)]
        )
        assert marker not in text, record.name


def test_unexpected_exception_never_reaches_server_and_logs_are_clean(
    db_url: str, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)

    def boom(*_a: object, **_k: object) -> None:
        raise RuntimeError(f"sqlite3 error {MARKER} password=hunter2")

    monkeypatch.setattr(AuditService, "list_targets", boom)
    # raise_server_exceptions=True: если исключение дошло бы до уровня сервера, тест упал бы.
    client = TestClient(build_app(db_url), base_url=BASE_URL, raise_server_exceptions=True)
    r = client.get(f"/v1/targets?limit=5&token={MARKER}")

    assert_error(r, 500, "INTERNAL_ERROR")
    assert MARKER not in r.text and "hunter2" not in r.text
    _assert_no_marker(caplog)
    _assert_no_marker(caplog, "hunter2")
    assert any(
        r.name == "nulltrace.api" and "RuntimeError" in r.getMessage() for r in caplog.records
    )


def test_access_log_has_no_query(db_url: str, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO, logger="nulltrace.access")
    client = TestClient(build_app(db_url), base_url=BASE_URL)
    client.get(f"/v1/targets?limit=1&api_key={MARKER}")
    access = [r.getMessage() for r in caplog.records if r.name == "nulltrace.access"]
    assert access and access[-1].startswith("GET /v1/targets 200")
    _assert_no_marker(caplog)


def test_executor_and_finalize_exceptions_are_not_logged_verbatim(
    db_url: str, fake: FakeExecutor, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    fake.raise_on_execute = True  # текст исключения содержит hunter2
    client = start_client(build_app(db_url, fake))
    audit_id = queued_audit(client)
    client.post(f"/v1/audits/{audit_id}/start")
    assert runner_of(client).wait_idle(5)
    assert get(client, audit_id)["error_code"] == "EXECUTOR_ERROR"
    _assert_no_marker(caplog, "hunter2")


def test_validation_errors_do_not_echo_unknown_field_names(
    db_url: str, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    client = TestClient(build_app(db_url), base_url=BASE_URL)
    r = client.post(
        "/v1/targets", json={"name": "x", "lab_profile_id": PROFILE, MARKER: "v", "x" * 50: 1}
    )
    assert_error(r, 422, "VALIDATION_ERROR")
    assert MARKER not in r.text and "x" * 50 not in r.text
    assert {tuple(d["loc"]) for d in r.json()["error"]["details"]} == {("body", "*")}
    _assert_no_marker(caplog)


def test_conflict_errors_do_not_log_sql_parameters(
    db_url: str, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    client = TestClient(build_app(db_url), base_url=BASE_URL)
    new_target(client, MARKER)
    r = client.post("/v1/targets", json={"name": MARKER, "lab_profile_id": PROFILE})
    assert_error(r, 409, "TARGET_NAME_CONFLICT")
    _assert_no_marker(caplog)


# --- A6: Host для всех методов, ограничение тела -------------------------------------------------


@pytest.mark.parametrize("method", ["GET", "HEAD", "OPTIONS", "POST", "PATCH"])
def test_host_checked_for_all_methods(db_url: str, method: str) -> None:
    client = TestClient(build_app(db_url), base_url="http://rebind.attacker.example")
    r = client.request(method, "/v1/targets", headers={"origin": "http://127.0.0.1:8080"})
    assert r.status_code == 403
    if method != "HEAD":
        assert r.json()["error"]["code"] == "FORBIDDEN_HOST"


@pytest.mark.parametrize("host", ["127.0.0.1:8000", "localhost:8080", "backend:8000", "127.0.0.1"])
def test_allowed_hosts(db_url: str, host: str) -> None:
    client = TestClient(build_app(db_url), base_url=BASE_URL)
    assert client.get("/health", headers={"host": host}).status_code == 200


def test_body_limit_with_content_length(db_url: str) -> None:
    client = TestClient(build_app(db_url), base_url=BASE_URL)
    payload = b'{"name": "' + b"a" * (64 * 1024) + b'", "lab_profile_id": "x"}'
    r = client.post("/v1/targets", content=payload, headers={"content-type": "application/json"})
    assert_error(r, 413, "PAYLOAD_TOO_LARGE")


def test_body_limit_without_content_length(db_url: str) -> None:
    client = TestClient(build_app(db_url), base_url=BASE_URL)

    def chunks() -> Iterator[bytes]:
        yield b'{"name": "'
        for _ in range(80):
            yield b"a" * 1024
        yield b'"}'

    r = client.post("/v1/targets", content=chunks(), headers={"content-type": "application/json"})
    assert "content-length" not in {k.lower() for k in r.request.headers}
    assert_error(r, 413, "PAYLOAD_TOO_LARGE")
    assert client.get("/v1/targets").json()["total"] == 0


def test_body_at_limit_is_not_rejected_by_size(db_url: str) -> None:
    client = TestClient(build_app(db_url), base_url=BASE_URL)
    prefix = b'{"name": "x", "lab_profile_id": "' + PROFILE.encode() + b'", "pad": "'
    pad = b"a" * (64 * 1024 - len(prefix) - 2)
    payload = prefix + pad + b'"}'
    assert len(payload) == 64 * 1024
    r = client.post("/v1/targets", content=payload, headers={"content-type": "application/json"})
    assert_error(r, 422, "VALIDATION_ERROR")  # отклонено схемой (лишнее поле), а не размером


# --- A7: завершение приложения -------------------------------------------------------------------


def test_shutdown_stops_running_audit_and_releases_lock(db_url: str, fake: FakeExecutor) -> None:
    client = start_client(build_app(db_url, fake))
    audit_id = queued_audit(client)
    client.post(f"/v1/audits/{audit_id}/start")
    assert fake.started.wait(5)

    _OPEN.remove(client)
    client.__exit__(None, None, None)  # shutdown: запрос остановки, ожидание подтверждения

    restarted = start_client(build_app(db_url, FakeExecutor()))  # блокировка освобождена
    final = get(restarted, audit_id)
    assert (final["status"], final["error_code"]) == ("FAILED", "AUDIT_INTERRUPTED")


def test_unconfirmed_shutdown_keeps_running_and_lock(db_url: str, fake: FakeExecutor) -> None:
    fake.hold_stop = True
    fake.grace_s = 0.2
    client = start_client(build_app(db_url, fake))
    audit_id = queued_audit(client)
    client.post(f"/v1/audits/{audit_id}/start")
    assert fake.started.wait(5)

    _OPEN.remove(client)
    client.__exit__(None, None, None)  # исполнитель не подтвердил остановку за grace

    with pytest.raises(ControllerLockError):  # блокировка не снята
        TestClient(build_app(db_url, FakeExecutor()), base_url=BASE_URL).__enter__()
    probe = TestClient(build_app(db_url), base_url=BASE_URL)
    assert probe.get(f"/v1/audits/{audit_id}").json()["status"] == "RUNNING"  # без ложного итога

    fake.ack_stop.set()  # исполнитель наконец остановился
    assert runner_of(client).wait_idle(5)
    assert probe.get(f"/v1/audits/{audit_id}").json()["status"] == "FAILED"
    client.app.state.controller_lock.release()  # type: ignore[attr-defined]  # «завершение процесса»
