"""T-014: клиент lab-runner и LabRunnerExecutor — правило D-017 и интеграция с управляющим ядром.

Имитация исполнителя (`FakeRunner`) повторяет семантику протокола lab-runner и позволяет
детерминированно моделировать потерю связи, потерю ответа, перезапуск и зависшую остановку.
"""

from __future__ import annotations

import json
import logging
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
    RunnerProtocolError,
    RunnerRejectedError,
    RunnerTransportError,
    UnixSocketTransport,
    validate_reply,
)
from tests.api_helpers import BASE_URL, build_app, new_audit, new_target, wait_for

ENGINE = "lab-runner/0.1.0+scenario-only"
STEPS = {"BLACK_BOX": 8, "GRAY_BOX": 12}  # обязательные шаги сценария training-lab-v1/scenario-1


class FakeRunner:
    """Имитация lab-runner с полной схемой ответов протокола v1.

    Моделирует: привязку submit к экземпляру (INSTANCE_MISMATCH), «надгробия» при stop до submit,
    потерю связи, потерю ответа после обработки, задержанную доставку submit, перезапуск.
    """

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.instance = str(uuid.uuid4())
        self.jobs: dict[str, dict[str, Any]] = {}
        self.runs = 0
        self.down = False
        self.lose_next_response = False  # следующий запрос обработан, но ответ потерян
        self.lose_submit_response = False  # следующий submit обработан, но ответ потерян
        # Следующий submit «застрял» в транспорте (см. deliver_late), связь при этом обрывается.
        self.drop_next_submit = False
        self.delayed: list[dict[str, Any]] = []
        self.auto_finish = True  # задание завершается при первом status
        self.stop_ack = True  # остановка подтверждается при следующем status
        self.busy = False
        self.corrupt: str | None = None  # имя поля ответа, которое будет испорчено
        self.corrupt_value: Any = "garbage-MARKER-c3"  # чем испортить (любой тип JSON)
        self.raise_unexpected: BaseException | None = None  # непредвиденное исключение адаптера
        self.available = True  # движок анализа подтверждён чистым (ping.available)

    def restart(self) -> None:
        with self.lock:
            self.instance = str(uuid.uuid4())
            self.jobs.clear()

    def deliver_late(self) -> dict[str, Any]:
        """Доставить ранее «застрявший» submit (запоздавший запрос)."""
        with self.lock:
            return self._handle(self.delayed.pop(0))

    def call(self, request: dict[str, Any]) -> dict[str, Any]:
        with self.lock:
            if self.down:
                raise RunnerTransportError("ConnectionRefusedError")
            if self.raise_unexpected is not None:
                raise self.raise_unexpected
            if request["op"] == "submit" and self.drop_next_submit:
                self.drop_next_submit = False
                self.down = True
                self.delayed.append(request)
                raise RunnerTransportError("TimeoutError")  # не доставлен (пока)
            reply = self._handle(request)
            if self.lose_next_response or (request["op"] == "submit" and self.lose_submit_response):
                self.lose_next_response = False
                self.lose_submit_response = False
                raise RunnerTransportError("TimeoutError")  # обработано, но ответ потерян
            if self.corrupt is not None and self.corrupt in reply:
                reply = {**reply, self.corrupt: self.corrupt_value}
            return reply

    def _reply(self, aid: str, state: str, **extra: Any) -> dict[str, Any]:
        return {
            "v": 1,
            "ok": True,
            "instance": self.instance,
            "audit_id": aid,
            "state": state,
            **extra,
        }

    def _handle(self, req: dict[str, Any]) -> dict[str, Any]:
        op = req["op"]
        if op == "ping":
            return {
                "v": 1,
                "ok": True,
                "instance": self.instance,
                "engine_version": ENGINE,
                "available": self.available,
                "active_audit_id": None,
            }
        if op == "submit":
            if req.get("instance") != self.instance:
                return {"v": 1, "ok": False, "error": "INSTANCE_MISMATCH"}
            aid = req["job"]["audit_id"]
            if aid in self.jobs:
                return self._reply(aid, self.jobs[aid]["state"], duplicate=True)
            if self.busy:
                return {"v": 1, "ok": False, "error": "BUSY"}
            self.jobs[aid] = {"state": "RUNNING", "mode": req["job"].get("mode", "BLACK_BOX")}
            self.runs += 1
            return self._reply(aid, "RUNNING", duplicate=False)
        aid = req["audit_id"]
        job = self.jobs.get(aid)
        if op == "stop" and job is None:
            self.jobs[aid] = {"state": "STOPPED", "tombstone": True}  # «надгробие»
            return self._reply(aid, "STOPPED")
        if job is None:
            return self._reply(aid, "UNKNOWN")
        if op == "stop":
            if job["state"] == "RUNNING":
                job["state"] = "STOPPING"
            return self._reply(aid, job["state"])
        if op == "status":
            if job["state"] == "RUNNING" and self.auto_finish:
                job["state"] = "COMPLETED"
            elif job["state"] == "STOPPING" and self.stop_ack:
                job["state"] = "STOPPED"
            return self._reply(aid, job["state"])
        if op == "result":
            if job["state"] not in ("COMPLETED", "FAILED", "STOPPED"):
                return {"v": 1, "ok": False, "error": "NOT_FINISHED"}
            outcome = job["state"]
            steps = 0 if job.get("tombstone") else STEPS[job.get("mode", "BLACK_BOX")]
            return self._reply(
                aid,
                outcome,
                result={
                    "outcome": outcome,
                    "error_code": job.get("error_code"),
                    "engine_version": ENGINE,
                    "scenario_version": "training-lab-v1/scenario-1",
                    "steps_total": steps,
                    "steps_passed": steps,
                    "observations": None,  # T-015: имитация без движка анализа
                },
            )
        return {"v": 1, "ok": False, "error": "BAD_REQUEST"}


def make_executor(runner: FakeRunner, grace: float = 0.3) -> LabRunnerExecutor:
    return LabRunnerExecutor(
        RunnerClient(runner), poll_interval_s=0.01, stop_grace_s=grace, require_analysis=False
    )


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


def test_restart_waits_for_clean_engine_before_interruption() -> None:
    """E1: перезапуск lab-runner не подтверждает остановку ZAP — слот занят, пока новый экземпляр
    не подтвердит чистый движок анализа."""
    runner = FakeRunner()
    runner.auto_finish = False
    box = run_async(make_executor(runner), job(), threading.Event())
    wait_accepted(runner)
    runner.available = False  # новый экземпляр: очистка ZAP ещё не подтверждена
    runner.restart()
    threading.Event().wait(0.2)
    assert box["thread"].is_alive()
    runner.down = True  # потеря связи во время ожидания — тоже не подтверждение
    threading.Event().wait(0.1)
    assert box["thread"].is_alive()
    runner.down = False
    threading.Event().wait(0.1)
    assert box["thread"].is_alive()
    runner.available = True  # очистка подтверждена новым экземпляром
    box["thread"].join(5)
    assert (box["result"].outcome, box["result"].error_code) == (
        ExecutionOutcome.FAILED,
        ErrorCode.AUDIT_INTERRUPTED,
    )


def test_cancel_with_restart_waits_for_clean_engine() -> None:
    """E1: отмена, на которую ответил новый экземпляр, не освобождает слот до чистого движка."""
    runner = FakeRunner()
    runner.auto_finish = False
    runner.stop_ack = False
    stop = threading.Event()
    box = run_async(make_executor(runner), job(), stop)
    wait_accepted(runner)
    stop.set()
    threading.Event().wait(0.1)
    runner.available = False
    runner.restart()
    threading.Event().wait(0.2)
    assert box["thread"].is_alive()
    runner.available = True
    box["thread"].join(5)
    assert box["result"].error_code is ErrorCode.AUDIT_INTERRUPTED


def test_instance_mismatch_after_submit_waits_for_clean_engine() -> None:
    runner = FakeRunner()
    runner.lose_submit_response = True  # submit принят, ответ потерян
    runner.auto_finish = False
    j = job()
    executor = make_executor(runner)
    original = runner._handle

    def handle(req: dict[str, Any]) -> dict[str, Any]:
        reply = original(req)
        if req["op"] == "submit" and runner.runs == 1 and runner.instance == first:
            runner.available = False
            runner.instance = str(uuid.uuid4())  # перезапуск сразу после приёма
            runner.jobs.clear()
        return reply

    first = runner.instance
    runner._handle = handle  # type: ignore[method-assign]
    box = run_async(executor, j, threading.Event())
    threading.Event().wait(0.2)
    assert box["thread"].is_alive()
    runner.available = True
    box["thread"].join(5)
    assert box["result"].error_code is ErrorCode.AUDIT_INTERRUPTED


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
    runner.call({"op": "submit", "instance": runner.instance, "job": {"audit_id": str(j.audit_id)}})
    assert executor.confirm_not_running(j.audit_id) is True  # остановлено и подтверждено
    assert runner.jobs[str(j.audit_id)]["state"] == "STOPPED"

    runner.stop_ack = False
    j2 = job()
    runner.jobs.clear()
    runner.call(
        {"op": "submit", "instance": runner.instance, "job": {"audit_id": str(j2.audit_id)}}
    )
    assert executor.confirm_not_running(j2.audit_id) is False  # остановка не подтверждена

    # E1: движок анализа не подтвердил чистое состояние (новый экземпляр после перезапуска).
    runner.restart()
    runner.available = False
    assert executor.confirm_not_running(uuid.uuid4()) is False
    runner.available = True
    assert executor.confirm_not_running(uuid.uuid4()) is True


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
    runner.auto_finish = False
    client.post(f"/v1/audits/{audit_id}/start")
    # Обрыв — только после приёма задания исполнителем: до submit запуска не было, слот свободен.
    assert wait_for(lambda: audit_id in runner.jobs)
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


# --- ревью PR #6, C1: неопределённый submit ----------------------------------------------


def test_lost_submit_response_then_runner_restart_is_not_rerun() -> None:
    """submit принят, ответ потерян, исполнитель перезапущен: повторного выполнения нет."""
    runner = FakeRunner()
    runner.auto_finish = False
    runner.lose_submit_response = True
    orig_call = runner.call
    state = {"restarted": False}

    def call(request: dict[str, Any]) -> dict[str, Any]:
        try:
            return orig_call(request)
        except RunnerTransportError:
            if request["op"] == "submit" and not state["restarted"]:
                runner.restart()  # исполнитель перезапущен до повторной попытки
                state["restarted"] = True
            raise

    runner.call = call  # type: ignore[method-assign]
    result = make_executor(runner).execute(job(), threading.Event())
    assert (result.outcome, result.error_code) == (
        ExecutionOutcome.FAILED,
        ErrorCode.AUDIT_INTERRUPTED,
    )
    assert runner.runs == 1  # в новом экземпляре задание не запускалось
    assert runner.jobs == {}


def test_cancel_with_unconfirmed_submit_and_late_submit() -> None:
    """Отмена при неподтверждённом submit; запоздалый submit после остановки не запускается."""
    runner = FakeRunner()
    runner.drop_next_submit = True  # submit «застрял» в транспорте
    stop = threading.Event()
    j = job(AuditMode.GRAY_BOX)
    box = run_async(make_executor(runner), j, stop)
    for _ in range(500):
        if runner.delayed:
            break
        threading.Event().wait(0.01)
    assert runner.delayed  # submit отправлен, ответа нет, связь потеряна
    stop.set()  # отмена до подтверждения приёма
    threading.Event().wait(0.05)
    assert box["thread"].is_alive()  # без связи отмена не подтверждена
    runner.down = False  # связь восстановлена: stop создаёт «надгробие»
    box["thread"].join(5)
    assert box["result"].outcome is ExecutionOutcome.STOPPED
    late = runner.deliver_late()  # запоздалый submit дошёл после stop
    assert late["duplicate"] is True and late["state"] == "STOPPED"
    assert runner.runs == 0  # прогон не запускался


def test_retry_after_lost_response_goes_to_same_instance_only() -> None:
    runner = FakeRunner()
    runner.lose_submit_response = True
    seen: list[str | None] = []
    orig_call = runner.call

    def call(request: dict[str, Any]) -> dict[str, Any]:
        if request["op"] == "submit":
            seen.append(request.get("instance"))
        return orig_call(request)

    runner.call = call  # type: ignore[method-assign]
    result = make_executor(runner).execute(job(), threading.Event())
    assert result.outcome is ExecutionOutcome.COMPLETED
    assert len(seen) >= 2 and len(set(seen)) == 1 and seen[0] == runner.instance
    assert runner.runs == 1


def test_transport_error_on_unconfirmed_submit_keeps_slot(db_url: str) -> None:
    runner = FakeRunner()
    runner.drop_next_submit = True
    runner.auto_finish = False
    client = TestClient(build_app(db_url, make_executor(runner, grace=0.5)), base_url=BASE_URL)
    client.__enter__()
    try:
        target_id = new_target(client)["id"]
        audit_id = new_audit(client, target_id)["id"]
        other_id = new_audit(client, target_id)["id"]
        assert client.post(f"/v1/audits/{audit_id}/start").status_code == 202
        # submit «застрял», связь потеряна: ответа нет
        assert not _runner_of(client).wait_idle(0.3)  # слот не освобождён
        assert (
            client.post(f"/v1/audits/{other_id}/start").status_code == 503
        )  # исполнитель недоступен
        assert client.get(f"/v1/audits/{audit_id}").json()["status"] == "RUNNING"
        runner.down = False
        assert client.post(f"/v1/audits/{other_id}/start").status_code == 409  # второго прогона нет
        assert client.get(f"/v1/audits/{audit_id}").json()["status"] == "RUNNING"
    finally:
        runner.down = False
        runner.auto_finish = True
        runner.delayed.clear()
        client.__exit__(None, None, None)


def test_runner_busy_means_no_second_active_run() -> None:
    runner = FakeRunner()
    runner.busy = True
    result = make_executor(runner).execute(job(), threading.Event())
    assert result.error_code is ErrorCode.EXECUTOR_START_FAILED
    assert runner.runs == 0


# --- ревью PR #6, C3: строгая валидация ответов ---------------------------------------------------

AID = uuid.uuid4()
INST = str(uuid.uuid4())


def _status(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "v": 1,
        "ok": True,
        "instance": INST,
        "audit_id": str(AID),
        "state": "RUNNING",
    }
    base.update(over)
    return base


@pytest.mark.parametrize(
    "reply",
    [
        _status(v=True),
        _status(v=2),
        _status(ok="yes"),
        _status(instance="not-a-uuid"),
        _status(instance=INST.upper()),
        _status(audit_id=str(uuid.uuid4())),
        _status(state="DONE"),
        _status(extra="field"),
        {"v": 1, "ok": True, "audit_id": str(AID), "state": "RUNNING"},
        {"v": 1, "ok": False, "error": "SOMETHING_NEW"},
        {"v": 1, "ok": False, "error": "BUSY", "detail": "x"},
    ],
)
def test_invalid_status_replies_are_protocol_errors(reply: dict[str, Any]) -> None:
    with pytest.raises(RunnerProtocolError):
        validate_reply("status", reply, AID)


def test_known_error_reply_is_rejection() -> None:
    with pytest.raises(RunnerRejectedError) as exc:
        validate_reply("submit", {"v": 1, "ok": False, "error": "BUSY"}, AID)
    assert exc.value.code == "BUSY"


def _result(**over: Any) -> dict[str, Any]:
    res: dict[str, Any] = {
        "outcome": "COMPLETED",
        "error_code": None,
        "engine_version": ENGINE,
        "scenario_version": "training-lab-v1/scenario-1",
        "steps_total": 8,
        "steps_passed": 8,
        "observations": None,
    }
    res.update(over)
    return _status(state=res["outcome"], result=res)


@pytest.mark.parametrize(
    "reply",
    [
        _status(state="COMPLETED", result={"outcome": "COMPLETED"}),
        {**_result(), "state": "FAILED"},  # исход не совпадает с состоянием
        _result(outcome="FAILED", error_code="RM_RF"),  # неизвестный код
        _result(error_code="SCENARIO_FAILED"),  # код при COMPLETED
        _result(steps_passed=9),
        _result(steps_total=True),
        _result(engine_version="x" * 65),
        {**_result(), "state": "RUNNING"},
    ],
)
def test_invalid_result_replies_are_protocol_errors(reply: dict[str, Any]) -> None:
    with pytest.raises(RunnerProtocolError):
        validate_reply("result", reply, AID)


def test_submit_and_ping_schema() -> None:
    ok_submit = _status(duplicate=False)
    assert validate_reply("submit", ok_submit, AID) is ok_submit
    with pytest.raises(RunnerProtocolError):
        validate_reply("submit", _status(), AID)  # нет duplicate
    with pytest.raises(RunnerProtocolError):
        validate_reply("submit", _status(duplicate=False, state="COMPLETED"), AID)
    with pytest.raises(RunnerProtocolError):
        validate_reply("ping", {"v": 1, "ok": True, "instance": INST}, None)


def test_invalid_replies_are_uncertainty_not_confirmation(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    runner = FakeRunner()
    runner.auto_finish = False
    stop = threading.Event()
    box = run_async(make_executor(runner), job(), stop)
    wait_accepted(runner)
    runner.corrupt = "state"  # исполнитель отвечает мусором
    stop.set()
    threading.Event().wait(0.15)
    assert box["thread"].is_alive()  # некорректный ответ ≠ подтверждение
    runner.corrupt = None
    box["thread"].join(5)
    assert box["result"].outcome is ExecutionOutcome.STOPPED
    for record in caplog.records:
        assert "MARKER-c3" not in record.getMessage()  # сырые ответы не журналируются


# --- D1: тип значения проверяется до принадлежности множеству ------------------------------------

WRONG_TYPES: list[Any] = [["RUNNING"], {"RUNNING": 1}, None, 1, 1.5, True, {"a": [1, {"b": None}]}]


@pytest.mark.parametrize("value", WRONG_TYPES)
@pytest.mark.parametrize("op", ["status", "stop", "submit", "result"])
def test_wrong_type_state_is_protocol_error(op: str, value: Any) -> None:
    reply = _status(state=value)
    if op == "submit":
        reply["duplicate"] = False
    with pytest.raises(RunnerProtocolError):  # не TypeError/KeyError
        validate_reply(op, reply, AID)


@pytest.mark.parametrize("value", WRONG_TYPES)
@pytest.mark.parametrize("op", ["ping", "status", "submit", "result"])
def test_wrong_type_error_is_protocol_error(op: str, value: Any) -> None:
    with pytest.raises(RunnerProtocolError):
        validate_reply(op, {"v": 1, "ok": False, "error": value}, AID)


@pytest.mark.parametrize("value", WRONG_TYPES)
def test_wrong_type_error_code_is_protocol_error(value: Any) -> None:
    with pytest.raises(RunnerProtocolError):
        validate_reply("result", _result(outcome="FAILED", error_code=value), AID)


@pytest.mark.parametrize(
    "reply",
    [
        _result(outcome=["COMPLETED"]),
        _result(outcome={"COMPLETED": 1}),
        _result(outcome=None),
        _result(steps_total=[8]),
        _result(steps_passed={"n": 8}),
        _result(engine_version=["x"]),
        _status(state="COMPLETED", result=["COMPLETED"]),
        _status(state="COMPLETED", result=None),
        _status(instance=[INST]),
        _status(audit_id={"id": str(AID)}),
        _status(v=[1]),
        _status(ok=None),
    ],
)
def test_wrong_type_fields_are_protocol_errors(reply: dict[str, Any]) -> None:
    with pytest.raises(RunnerProtocolError):
        validate_reply("result", reply, AID)


def _ping(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "v": 1,
        "ok": True,
        "instance": INST,
        "engine_version": ENGINE,
        "available": True,
        "active_audit_id": None,
    }
    base.update(over)
    return base


@pytest.mark.parametrize(
    "reply",
    [
        _ping(available="yes"),
        _ping(available=None),
        _ping(engine_version=[ENGINE]),
        _ping(active_audit_id=[str(AID)]),
        _ping(active_audit_id={"id": str(AID)}),
    ],
)
def test_wrong_type_ping_is_protocol_error(reply: dict[str, Any]) -> None:
    with pytest.raises(RunnerProtocolError):
        validate_reply("ping", reply, None)


class _RawTransport:
    def __init__(self, reply: Any) -> None:
        self.reply = reply

    def call(self, request: dict[str, Any]) -> Any:
        return self.reply


@pytest.mark.parametrize("raw", [[], ["ok"], None, "x", 1, {"v": 1, "ok": True, "instance": []}])
def test_client_wraps_any_validation_failure(raw: Any) -> None:
    client = RunnerClient(_RawTransport(raw))
    with pytest.raises(RunnerProtocolError):
        client.status(AID)
    with pytest.raises(RunnerProtocolError):
        client.ping()


def _start_two(client: TestClient, runner: FakeRunner) -> tuple[str, str]:
    target_id = new_target(client)["id"]
    audit_id = new_audit(client, target_id)["id"]
    other_id = new_audit(client, target_id)["id"]
    assert client.post(f"/v1/audits/{audit_id}/start").status_code == 202
    wait_accepted(runner)
    return audit_id, other_id


def _assert_slot_held(client: TestClient, audit_id: str, other_id: str) -> None:
    client.post(f"/v1/audits/{audit_id}/cancel")
    assert not _runner_of(client).wait_idle(0.3)  # не подтверждение остановки
    assert client.get(f"/v1/audits/{audit_id}").json()["status"] == "RUNNING"
    assert client.post(f"/v1/audits/{other_id}/start").status_code in (409, 503)
    assert client.get(f"/v1/audits/{other_id}").json()["status"] == "QUEUED"


@pytest.mark.parametrize("value", [["STOPPED"], {"STOPPED": 1}, None, 1])
def test_api_wrong_type_state_during_active_job_keeps_slot(
    lab_client: tuple[TestClient, FakeRunner], value: Any
) -> None:
    client, runner = lab_client
    audit_id, other_id = _start_two(client, runner)
    runner.corrupt_value = value
    runner.corrupt = "state"
    _assert_slot_held(client, audit_id, other_id)
    runner.corrupt = None
    assert _runner_of(client).wait_idle(5)
    assert client.get(f"/v1/audits/{audit_id}").json()["status"] == "CANCELLED"


@pytest.mark.parametrize("exc", [KeyError("state"), TypeError("x"), RuntimeError("x")])
def test_api_unexpected_adapter_exception_keeps_slot(
    lab_client: tuple[TestClient, FakeRunner], exc: BaseException
) -> None:
    client, runner = lab_client
    audit_id, other_id = _start_two(client, runner)
    runner.raise_unexpected = exc
    _assert_slot_held(client, audit_id, other_id)
    runner.raise_unexpected = None
    assert _runner_of(client).wait_idle(5)
    assert client.get(f"/v1/audits/{audit_id}").json()["status"] == "CANCELLED"


def test_unexpected_adapter_exception_is_not_stop_confirmation() -> None:
    runner = FakeRunner()
    executor = make_executor(runner, grace=0.2)
    runner.raise_unexpected = KeyError("state")
    assert executor.confirm_not_running(uuid.uuid4()) is False
    assert executor.available() is False
    runner.raise_unexpected = None
    runner.corrupt_value = ["STOPPED"]
    runner.corrupt = "state"
    assert executor.confirm_not_running(uuid.uuid4()) is False
