"""Сценарии и движок исполнителя: детерминированность, один активный прогон, идемпотентность,
подтверждаемая остановка, отсутствие учётных данных в результатах и журналах."""

from __future__ import annotations

import logging
import threading
import uuid
from collections.abc import Iterator

import pytest

from lab_runner.engine import LabEngine
from lab_runner.protocol import ErrorCode, Job, JobState, ProtocolError
from lab_runner.scenarios import TRAINING_LAB_V1, HttpCall, run_scenario

PROFILE = "training-lab-v1"
SCENARIO = "training-lab-v1/scenario-1"
CREDS = ("fixture-user", "fixture-password-not-secret")


class FakeTarget:
    """Имитация учебного приложения: те же коды ответов, что ожидают сценарии."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []
        self.gate = threading.Event()
        self.gate.set()
        self.lock = threading.Lock()

    def http(self) -> HttpCall:
        logged_in = {"v": False}

        def call(method: str, path: str, body: bytes | None) -> int:
            self.gate.wait(10)
            with self.lock:
                self.calls.append((method, path))
            if method == "POST" and path == "/login":
                ok = body is not None and b"fixture-password-not-secret" in body
                logged_in["v"] = ok
                return 303 if ok else 401
            if method == "POST" and path == "/logout":
                logged_in["v"] = False
                return 303
            if path.startswith("/account"):
                return 200 if logged_in["v"] else 401
            return 200

        return call


def job(mode: str = "BLACK_BOX", audit_id: uuid.UUID | None = None, **kw: str) -> Job:
    return Job(
        audit_id or uuid.uuid4(),
        kw.get("profile", PROFILE),
        mode,
        kw.get("scenario", SCENARIO),
    )


@pytest.fixture
def target() -> FakeTarget:
    return FakeTarget()


@pytest.fixture
def engine(target: FakeTarget) -> Iterator[LabEngine]:
    eng = LabEngine(target.http, lambda: CREDS)
    yield eng
    target.gate.set()
    eng.stop_all()
    eng.wait_idle(5)


def finish(engine: LabEngine, j: Job) -> dict[str, object]:
    assert engine.wait_idle(5)
    return engine.result(j.audit_id)


@pytest.mark.parametrize("mode", ["BLACK_BOX", "GRAY_BOX"])
def test_scenarios_complete_and_are_deterministic(
    engine: LabEngine, target: FakeTarget, mode: str
) -> None:
    runs = []
    for _ in range(2):
        target.calls.clear()
        j = job(mode)
        engine.submit(j, engine.instance_id)
        res = finish(engine, j)
        assert res["state"] == "COMPLETED"
        runs.append(list(target.calls))
    assert runs[0] == runs[1]  # детерминированность и независимость прогонов
    expected = [(s.method, s.path) for s in TRAINING_LAB_V1.steps(mode)]
    assert runs[0] == expected


def test_black_box_never_logs_in(engine: LabEngine, target: FakeTarget) -> None:
    j = job("BLACK_BOX")
    engine.submit(j, engine.instance_id)
    finish(engine, j)
    assert ("POST", "/login") not in target.calls


def test_result_is_safe(engine: LabEngine) -> None:
    j = job("GRAY_BOX")
    engine.submit(j, engine.instance_id)
    res = finish(engine, j)
    result = res["result"]
    assert isinstance(result, dict)
    assert set(result) == {
        "outcome",
        "error_code",
        "engine_version",
        "scenario_version",
        "steps_total",
        "steps_passed",
        "observations",  # T-015: сводка наблюдений анализа (без анализатора — None)
    }
    assert result["outcome"] == "COMPLETED"
    assert result["observations"] is None
    assert "scenario-only" in str(result["engine_version"])
    assert CREDS[1] not in repr(res)


def test_unknown_profile_and_scenario_mismatch(engine: LabEngine) -> None:
    with pytest.raises(ProtocolError) as e1:
        engine.submit(job(profile="juice-shop"), engine.instance_id)
    assert e1.value.code is ErrorCode.UNKNOWN_PROFILE
    with pytest.raises(ProtocolError) as e2:
        engine.submit(job(scenario="training-lab-v1/scenario-9"), engine.instance_id)
    assert e2.value.code is ErrorCode.SCENARIO_MISMATCH


def test_duplicate_submit_does_not_run_twice(engine: LabEngine, target: FakeTarget) -> None:
    target.gate.clear()
    j = job()
    first = engine.submit(j, engine.instance_id)
    second = engine.submit(j, engine.instance_id)
    assert first["duplicate"] is False and second["duplicate"] is True
    target.gate.set()
    finish(engine, j)
    third = engine.submit(j, engine.instance_id)  # и после завершения повтор не запускает прогон
    assert third["duplicate"] is True and third["state"] == "COMPLETED"
    assert target.calls.count(("GET", "/")) == 1


def test_same_audit_id_with_different_job_rejected(engine: LabEngine) -> None:
    j = job()
    engine.submit(j, engine.instance_id)
    with pytest.raises(ProtocolError):
        engine.submit(Job(j.audit_id, PROFILE, "GRAY_BOX", SCENARIO), engine.instance_id)


def test_only_one_active_run(engine: LabEngine, target: FakeTarget) -> None:
    target.gate.clear()
    engine.submit(job(), engine.instance_id)
    with pytest.raises(ProtocolError) as exc:
        engine.submit(job(), engine.instance_id)
    assert exc.value.code is ErrorCode.BUSY


def test_stop_is_confirmed_only_after_thread_ends(engine: LabEngine, target: FakeTarget) -> None:
    target.gate.clear()  # прогон «завис» на шаге
    j = job()
    engine.submit(j, engine.instance_id)
    assert engine.stop(j.audit_id)["state"] == "STOPPING"
    assert engine.status(j.audit_id)["state"] == "STOPPING"  # поток ещё работает
    with pytest.raises(ProtocolError) as exc:
        engine.result(j.audit_id)
    assert exc.value.code is ErrorCode.NOT_FINISHED
    target.gate.set()
    res = finish(engine, j)
    assert res["state"] == "STOPPED"


def test_unknown_audit_and_instance_id(engine: LabEngine) -> None:
    other = uuid.uuid4()
    assert engine.status(other) == {
        "ok": True,
        "instance": engine.instance_id,
        "audit_id": str(other),
        "state": "UNKNOWN",
    }
    assert LabEngine(lambda: lambda m, p, b: 200, lambda: None).instance_id != engine.instance_id


def test_gray_box_without_credentials_rejected(target: FakeTarget) -> None:
    eng = LabEngine(target.http, lambda: None)
    with pytest.raises(ProtocolError) as exc:
        eng.submit(job("GRAY_BOX"), eng.instance_id)
    assert exc.value.code is ErrorCode.CREDENTIALS_UNAVAILABLE


def test_scenario_failure_codes() -> None:
    stop = threading.Event()
    wrong = run_scenario(TRAINING_LAB_V1, "BLACK_BOX", lambda m, p, b: 500, None, stop)
    assert (wrong.outcome, wrong.error_code, wrong.steps_passed) == ("FAILED", "SCENARIO_FAILED", 0)

    def unreachable(m: str, p: str, b: bytes | None) -> int:
        raise ConnectionRefusedError

    down = run_scenario(TRAINING_LAB_V1, "BLACK_BOX", unreachable, None, stop)
    assert down.error_code == "LAB_TARGET_UNREACHABLE"
    stop.set()
    stopped = run_scenario(TRAINING_LAB_V1, "BLACK_BOX", lambda m, p, b: 200, None, stop)
    assert stopped.outcome == "STOPPED"


def test_credentials_not_logged(engine: LabEngine, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    j = job("GRAY_BOX")
    engine.submit(j, engine.instance_id)
    finish(engine, j)
    for record in caplog.records:
        assert CREDS[0] not in record.getMessage() and CREDS[1] not in record.getMessage()


def test_states_enum_complete() -> None:
    assert {s.value for s in JobState} == {
        "RUNNING",
        "STOPPING",
        "COMPLETED",
        "FAILED",
        "STOPPED",
        "UNKNOWN",
    }


def test_step_delay_is_interrupted_by_stop() -> None:
    stop = threading.Event()
    calls: list[str] = []

    def http(m: str, p: str, b: bytes | None) -> int:
        calls.append(p)
        stop.set()  # остановка запрошена во время первого шага
        return 200

    out = run_scenario(TRAINING_LAB_V1, "BLACK_BOX", http, None, stop, step_delay_s=5.0)
    assert out.outcome == "STOPPED" and calls == ["/"]


# --- ревью PR #6: C1, C2, сессия ------------------------------------------------------------------


def test_submit_to_other_instance_is_rejected(engine: LabEngine, target: FakeTarget) -> None:
    with pytest.raises(ProtocolError) as exc:
        engine.submit(job(), str(uuid.uuid4()))
    assert exc.value.code is ErrorCode.INSTANCE_MISMATCH
    assert target.calls == []


def test_stop_before_submit_leaves_tombstone(engine: LabEngine, target: FakeTarget) -> None:
    j = job("GRAY_BOX")
    stopped = engine.stop(j.audit_id)  # отмена при неподтверждённом submit
    assert stopped["state"] == "STOPPED"
    late = engine.submit(j, engine.instance_id)  # запоздалый submit после запроса остановки
    assert late["duplicate"] is True and late["state"] == "STOPPED"
    assert target.calls == []  # прогон не запускался
    assert engine.ping()["active_audit_id"] is None
    res = engine.result(j.audit_id)["result"]
    assert isinstance(res, dict) and res["outcome"] == "STOPPED" and res["steps_total"] == 0


def test_shutdown_rejects_new_jobs_but_answers_status(
    engine: LabEngine, target: FakeTarget
) -> None:
    target.gate.clear()
    j = job()
    engine.submit(j, engine.instance_id)
    engine.begin_shutdown()
    with pytest.raises(ProtocolError) as exc:
        engine.submit(job(), engine.instance_id)
    assert exc.value.code is ErrorCode.SHUTTING_DOWN
    assert engine.status(j.audit_id)["state"] == "STOPPING"
    target.gate.set()
    assert engine.wait_idle(5)
    assert engine.status(j.audit_id)["state"] == "STOPPED"


def test_gray_box_cancel_closes_lab_session() -> None:
    stop = threading.Event()
    calls: list[tuple[str, str]] = []

    def http(m: str, p: str, b: bytes | None) -> int:
        calls.append((m, p))
        if p == "/login" and m == "POST":
            return 303
        if p == "/account":
            stop.set()  # отмена после входа
            return 200
        return 200

    out = run_scenario(TRAINING_LAB_V1, "GRAY_BOX", http, CREDS, stop)
    assert out.outcome == "STOPPED"
    assert calls[-1] == ("POST", "/logout")  # сессия закрыта на сервере


def test_gray_box_failure_after_login_closes_session() -> None:
    calls: list[tuple[str, str]] = []

    def http(m: str, p: str, b: bytes | None) -> int:
        calls.append((m, p))
        if (m, p) == ("POST", "/login"):
            return 303
        if p == "/account/profile":
            return 500
        return 200

    out = run_scenario(TRAINING_LAB_V1, "GRAY_BOX", http, CREDS, threading.Event())
    assert out.error_code == "SCENARIO_FAILED"
    assert calls[-1] == ("POST", "/logout")
