"""T-014: клиент lab-runner и LabRunnerExecutor — правило D-017 и интеграция с управляющим ядром.

Имитация исполнителя (`FakeRunner`) повторяет семантику протокола lab-runner и позволяет
детерминированно моделировать потерю связи, потерю ответа, перезапуск и зависшую остановку.
"""

from __future__ import annotations

import json
import socket
import threading
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from nulltrace.audits.executor import ExecutionJob, ExecutionOutcome
from nulltrace.core.errors import ErrorCode
from nulltrace.db.models import AuditMode
from nulltrace.lab.runner_client import (
    LabRunnerExecutor,
    RunnerClient,
    RunnerTransportError,
    UnixSocketTransport,
)
from tests.api_helpers import BASE_URL, build_app, new_audit, new_target

ENGINE = "lab-runner/0.1.0+scenario-only"


class FakeRunner:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.instance = str(uuid.uuid4())
        self.jobs: dict[str, dict[str, Any]] = {}
        self.runs = 0
        self.down = False
        self.lose_next_response = False
        self.auto_finish = True  # задание завершается при первом status
        self.stop_ack = True  # остановка подтверждается при следующем status
        self.busy = False

    def restart(self) -> None:
        with self.lock:
            self.instance = str(uuid.uuid4())
            self.jobs.clear()

    def call(self, request: dict[str, Any]) -> dict[str, Any]:
        with self.lock:
            if self.down:
                raise RunnerTransportError("ConnectionRefusedError")
            reply = self._handle(request)
            if self.lose_next_response:
                self.lose_next_response = False
                raise RunnerTransportError("TimeoutError")  # обработано, но ответ потерян
            return reply

    def _handle(self, req: dict[str, Any]) -> dict[str, Any]:
        base = {"v": 1, "ok": True, "instance": self.instance}
        op = req["op"]
        if op == "ping":
            return {**base, "available": True}
        if op == "submit":
            aid = req["job"]["audit_id"]
            if aid in self.jobs:
                return {**base, "state": self.jobs[aid]["state"], "duplicate": True}
            if self.busy:
                return {"v": 1, "ok": False, "error": "BUSY"}
            self.jobs[aid] = {"state": "RUNNING"}
            self.runs += 1
            return {**base, "state": "RUNNING", "duplicate": False}
        aid = req["audit_id"]
        job = self.jobs.get(aid)
        if job is None:
            return {**base, "state": "UNKNOWN"}
        if op == "stop":
            if job["state"] == "RUNNING":
                job["state"] = "STOPPING"
            return {**base, "state": job["state"]}
        if op == "status":
            if job["state"] == "RUNNING" and self.auto_finish:
                job["state"] = "COMPLETED"
            elif job["state"] == "STOPPING" and self.stop_ack:
                job["state"] = "STOPPED"
            return {**base, "state": job["state"]}
        if op == "result":
            if job["state"] not in ("COMPLETED", "FAILED", "STOPPED"):
                return {"v": 1, "ok": False, "error": "NOT_FINISHED"}
            outcome = job["state"]
            return {
                **base,
                "state": outcome,
                "result": {
                    "outcome": outcome,
                    "error_code": job.get("error_code"),
                    "engine_version": ENGINE,
                    "scenario_version": "training-lab-v1/scenario-1",
                    "steps_total": 8,
                    "steps_passed": 8,
                },
            }
        return {"v": 1, "ok": False, "error": "BAD_REQUEST"}


def make_executor(runner: FakeRunner, grace: float = 0.3) -> LabRunnerExecutor:
    return LabRunnerExecutor(RunnerClient(runner), poll_interval_s=0.01, stop_grace_s=grace)


def job(mode: AuditMode = AuditMode.BLACK_BOX) -> ExecutionJob:
    return ExecutionJob(uuid.uuid4(), "training-lab-v1", mode, "training-lab-v1/scenario-1")


def wait_accepted(runner: FakeRunner, count: int = 1) -> None:
    """Дождаться, пока исполнитель примет задание (вместо фиксированной паузы)."""
    for _ in range(500):
        with runner.lock:
            if runner.runs >= count:
                return
        threading.Event().wait(0.01)
    raise AssertionError("задание не принято исполнителем")


def run_async(
    executor: LabRunnerExecutor, j: ExecutionJob, stop: threading.Event
) -> dict[str, Any]:
    box: dict[str, Any] = {}

    def target() -> None:
        box["result"] = executor.execute(j, stop)

    t = threading.Thread(target=target, daemon=True)
    t.start()
    box["thread"] = t
    return box


# --- выполнение ----------------------------------------------------------------------------------


def test_execute_completes_with_runner_engine_version() -> None:
    runner = FakeRunner()
    result = make_executor(runner).execute(job(), threading.Event())
    assert result.outcome is ExecutionOutcome.COMPLETED
    assert result.engine_version == ENGINE
    assert runner.runs == 1


def test_lost_submit_response_does_not_cause_second_run() -> None:
    runner = FakeRunner()
    runner.lose_next_response = True  # исполнитель принял задание, ответ потерян
    result = make_executor(runner).execute(job(), threading.Event())
    assert result.outcome is ExecutionOutcome.COMPLETED
    assert runner.runs == 1  # повторная отправка вернула duplicate


def test_transport_loss_never_produces_false_completion() -> None:
    runner = FakeRunner()
    runner.auto_finish = False
    stop = threading.Event()
    j = job()
    box = run_async(make_executor(runner), j, stop)
    wait_accepted(runner)
    runner.down = True  # связь потеряна
    threading.Event().wait(0.1)
    assert box["thread"].is_alive()  # нет ложного завершения
    stop.set()  # запрос остановки при отсутствии связи
    threading.Event().wait(0.1)
    assert box["thread"].is_alive()  # потеря связи ≠ подтверждение остановки
    runner.down = False  # связь восстановлена: остановка подтверждается исполнителем
    box["thread"].join(5)
    assert box["result"].outcome is ExecutionOutcome.STOPPED


def test_stop_confirmed_only_by_runner() -> None:
    runner = FakeRunner()
    runner.auto_finish = False
    runner.stop_ack = False
    stop = threading.Event()
    j = job()
    box = run_async(make_executor(runner), j, stop)
    wait_accepted(runner)
    stop.set()
    threading.Event().wait(0.1)
    assert runner.jobs[str(j.audit_id)]["state"] == "STOPPING"
    assert box["thread"].is_alive()  # исполнитель ещё не подтвердил
    runner.stop_ack = True
    box["thread"].join(5)
    assert box["result"].outcome is ExecutionOutcome.STOPPED


def test_runner_restart_is_confirmed_interruption() -> None:
    runner = FakeRunner()
    runner.auto_finish = False
    box = run_async(make_executor(runner), job(), threading.Event())
    wait_accepted(runner)
    runner.restart()  # новый экземпляр: задание ему неизвестно
    box["thread"].join(5)
    result = box["result"]
    assert (result.outcome, result.error_code) == (
        ExecutionOutcome.FAILED,
        ErrorCode.AUDIT_INTERRUPTED,
    )


def test_rejected_submit_is_start_failure() -> None:
    runner = FakeRunner()
    runner.busy = True
    result = make_executor(runner).execute(job(), threading.Event())
    assert (result.outcome, result.error_code) == (
        ExecutionOutcome.FAILED,
        ErrorCode.EXECUTOR_START_FAILED,
    )


def test_stop_before_acceptance_with_unknown_job_is_confirmed() -> None:
    runner = FakeRunner()
    stop = threading.Event()
    stop.set()
    result = make_executor(runner).execute(job(), stop)
    assert result.outcome is ExecutionOutcome.STOPPED
    assert runner.runs == 0


def test_runner_failure_codes_are_mapped() -> None:
    runner = FakeRunner()
    runner.auto_finish = False
    j = job()
    box = run_async(make_executor(runner), j, threading.Event())
    wait_accepted(runner)
    with runner.lock:
        runner.jobs[str(j.audit_id)].update(state="FAILED", error_code="SCENARIO_FAILED")
    box["thread"].join(5)
    assert box["result"].error_code is ErrorCode.SCENARIO_FAILED


# --- подтверждение для recovery и доступность ----------------------------------------------------


def test_confirm_not_running() -> None:
    runner = FakeRunner()
    executor = make_executor(runner)
    assert executor.confirm_not_running(uuid.uuid4()) is True  # неизвестно исполнителю

    runner.down = True
    assert executor.confirm_not_running(uuid.uuid4()) is False  # нет ответа — нет подтверждения
    runner.down = False

    runner.auto_finish = False
    j = job()
    runner.call({"op": "submit", "job": {"audit_id": str(j.audit_id)}})
    assert executor.confirm_not_running(j.audit_id) is True  # остановлено и подтверждено
    assert runner.jobs[str(j.audit_id)]["state"] == "STOPPED"

    runner.stop_ack = False
    j2 = job()
    runner.jobs.clear()
    runner.call({"op": "submit", "job": {"audit_id": str(j2.audit_id)}})
    assert executor.confirm_not_running(j2.audit_id) is False  # остановка не подтверждена


def test_available_reflects_transport() -> None:
    runner = FakeRunner()
    executor = make_executor(runner)
    assert executor.available() is True
    runner.down = True
    assert executor.available() is False
    assert executor.stop_grace_s == 0.3


# --- интеграция с управляющим ядром (через API, без рабочей конфигурации) ------------------------


@pytest.fixture
def lab_client(db_url: str) -> Iterator[tuple[TestClient, FakeRunner]]:
    runner = FakeRunner()
    runner.auto_finish = False
    client = TestClient(build_app(db_url, make_executor(runner, grace=0.5)), base_url=BASE_URL)
    client.__enter__()
    yield client, runner
    runner.down = False
    runner.stop_ack = True
    runner.auto_finish = True
    client.__exit__(None, None, None)


def _runner_of(client: TestClient) -> Any:
    return client.app.state.audit_service.runner  # type: ignore[attr-defined]


def test_api_lifecycle_through_lab_executor(lab_client: tuple[TestClient, FakeRunner]) -> None:
    client, runner = lab_client
    audit_id = new_audit(client, new_target(client)["id"], "GRAY_BOX")["id"]
    assert client.post(f"/v1/audits/{audit_id}/start").status_code == 202
    runner.auto_finish = True
    assert _runner_of(client).wait_idle(5)
    audit = client.get(f"/v1/audits/{audit_id}").json()
    assert (audit["status"], audit["engine_version"]) == ("COMPLETED", ENGINE)


def test_api_cancel_through_lab_executor(lab_client: tuple[TestClient, FakeRunner]) -> None:
    client, _runner = lab_client
    audit_id = new_audit(client, new_target(client)["id"])["id"]
    client.post(f"/v1/audits/{audit_id}/start")
    assert client.post(f"/v1/audits/{audit_id}/cancel").status_code == 202
    assert _runner_of(client).wait_idle(5)
    assert client.get(f"/v1/audits/{audit_id}").json()["status"] == "CANCELLED"


def test_api_connection_loss_keeps_slot_and_no_false_final_state(
    lab_client: tuple[TestClient, FakeRunner],
) -> None:
    client, runner = lab_client
    target_id = new_target(client)["id"]
    audit_id = new_audit(client, target_id)["id"]
    other_id = new_audit(client, target_id)["id"]
    client.post(f"/v1/audits/{audit_id}/start")
    runner.down = True
    client.post(f"/v1/audits/{audit_id}/cancel")
    assert not _runner_of(client).wait_idle(0.3)
    assert client.get(f"/v1/audits/{audit_id}").json()["status"] == "RUNNING"
    # Второй запуск отклоняется: исполнитель недоступен (503) — слот к тому же занят.
    assert client.post(f"/v1/audits/{other_id}/start").status_code == 503
    # Связь восстановлена, но исполнитель ещё не подтвердил остановку: слот по-прежнему занят.
    runner.stop_ack = False
    runner.down = False
    assert client.post(f"/v1/audits/{other_id}/start").status_code == 409
    assert client.get(f"/v1/audits/{audit_id}").json()["status"] == "RUNNING"
    assert client.get(f"/v1/audits/{other_id}").json()["status"] == "QUEUED"
    runner.stop_ack = True
    assert _runner_of(client).wait_idle(5)
    assert client.get(f"/v1/audits/{audit_id}").json()["status"] == "CANCELLED"


# --- реальный Unix-сокет (только Linux/macOS) ----------------------------------------------------


@pytest.mark.skipif(not hasattr(socket, "AF_UNIX"), reason="нужны Unix-сокеты")
def test_unix_socket_transport_roundtrip_and_limits(tmp_path: Path) -> None:
    path = tmp_path / "r.sock"
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)  # type: ignore[attr-defined,unused-ignore]
    srv.bind(str(path))
    srv.listen(4)
    replies = [
        b'{"v":1,"ok":true,"available":true}\n',
        b'{"v":1,"ok":true,"x":"' + b"a" * 5000 + b'"}\n',
    ]

    def serve() -> None:
        for reply in replies:
            conn, _ = srv.accept()
            with conn:
                conn.recv(4096)
                conn.sendall(reply)

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    transport = UnixSocketTransport(str(path), timeout_s=2)
    assert transport.call({"op": "ping"})["available"] is True
    with pytest.raises(RunnerTransportError):
        transport.call({"op": "ping"})  # ответ больше 4 КиБ
    t.join(5)
    srv.close()
    with pytest.raises(RunnerTransportError):
        UnixSocketTransport(str(tmp_path / "missing.sock"), timeout_s=1).call({"op": "ping"})


def test_transport_rejects_oversized_request() -> None:
    with pytest.raises(RunnerTransportError):
        UnixSocketTransport("/nonexistent", timeout_s=1).call({"op": "x" * 5000})


def test_transport_message_format() -> None:
    payload = json.dumps({"v": 1, "op": "ping"}, separators=(",", ":"))
    assert payload == '{"v":1,"op":"ping"}'
