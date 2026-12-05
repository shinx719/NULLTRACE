"""Таблица заданий и конечный автомат (контракт v2 §4, §6, §11.1) — через фактический кодек."""

from __future__ import annotations

import threading
import tracemalloc
import uuid
from collections.abc import Callable
from typing import Any

import pytest
from nulltrace_webcore import protocol as p

from nulltrace_webexec.dispatch import handle_raw
from nulltrace_webexec.engine import (
    ClosedGate,
    EngineConfig,
    Gate,
    RunReport,
    WebEngine,
)

DIGEST = "sha256:" + "a" * 64
TIMEOUT = 5.0


def make_job(audit_id: uuid.UUID | None = None, **changes: Any) -> p.Job:
    fields: dict[str, Any] = {
        "audit_id": audit_id or uuid.uuid4(),
        "mode": p.Mode.BLACK_BOX,
        "stand_id": "catalog",
        "manifest_digest": DIGEST,
        "policy_version": "web-policy/1",
        "plan_digest": "sha256:" + "b" * 64,
        "route_ids": ("home", "item"),
        "secret_slot": None,
    }
    fields.update(changes)
    return p.Job(**fields)


class FakeGate:
    """Шлюз пп. 5–6: отказ `reason`; учёт выданных билетов (потребление — только при запуске)."""

    def __init__(self, reason: p.ErrorCode | None = None) -> None:
        self.reason = reason
        self.committed: list[uuid.UUID] = []

    def check(self, job: p.Job) -> p.ErrorCode | None:
        return self.reason

    def commit(self, job: p.Job) -> str:
        self.committed.append(job.audit_id)
        return f"{len(self.committed):032x}"

    def admit(self, request: p.Admit) -> tuple[p.ErrorCode | None, str | None]:
        return self.reason, None if self.reason else "f" * 32


class FakeRunner:
    """Прогон, который ждёт разрешения `release` или остановки; считает запуски по audit_id."""

    def __init__(self, report: RunReport | None = None, hold: bool = True) -> None:
        self.release = threading.Event()
        self.started: list[uuid.UUID] = []
        self.report = report or RunReport(p.State.COMPLETED, None, 2, 2)
        self.hold = hold
        self.lock = threading.Lock()

    def __call__(
        self, job: p.Job, stop: threading.Event, progress: Callable[[int, int], None]
    ) -> RunReport:
        with self.lock:
            self.started.append(job.audit_id)
        progress(0, self.report.steps_total)
        while self.hold and not self.release.is_set() and not stop.is_set():
            stop.wait(0.01)
        return self.report


def engine_with(
    gate: Gate | None = None, runner: FakeRunner | None = None, **config: Any
) -> tuple[WebEngine, FakeRunner]:
    run = runner or FakeRunner()
    cfg = EngineConfig("catalog", ("web-policy/1",), "web-executor-0.2.0", 10, **config)
    return WebEngine(cfg, gate or FakeGate(), run), run


def rt(engine: WebEngine, request: p.Request, audit_id: uuid.UUID | None = None) -> p.Reply:
    """Запрос через фактический кодек и обработчик; ответ проверяется клиентским декодером."""
    raw = handle_raw(engine, p.encode_request(request))
    reply = p.decode_reply(request.op, raw, audit_id)
    assert reply.instance == engine.instance
    return reply


def submit(engine: WebEngine, job: p.Job) -> p.Reply:
    return rt(engine, p.Submit(engine.instance, job), job.audit_id)


def op(engine: WebEngine, name: str, audit_id: uuid.UUID) -> p.Reply:
    return rt(engine, p.Addressed(name, engine.instance, audit_id), audit_id)


def finish(engine: WebEngine, runner: FakeRunner) -> None:
    runner.release.set()
    assert engine.wait_idle(TIMEOUT)


# --- жизненный цикл задания ----------------------------------------------------------------------


def test_submit_runs_once_and_completes() -> None:
    engine, runner = engine_with()
    job = make_job()
    reply = submit(engine, job)
    assert reply.ok and reply.fields["state"] == "RUNNING" and not reply.fields["duplicate"]
    assert reply.fields["ticket_id"] == f"{1:032x}"
    assert op(engine, "status", job.audit_id).fields["state"] == "RUNNING"
    assert op(engine, "result", job.audit_id).error is p.ErrorCode.NOT_FINISHED
    finish(engine, runner)
    result = op(engine, "result", job.audit_id).fields
    assert result == {
        "audit_id": str(job.audit_id),
        "state": "COMPLETED",
        "outcome": "COMPLETED",
        "error_code": None,
        "steps_total": 2,
        "steps_done": 2,
    }
    assert runner.started == [job.audit_id]


def test_duplicate_submit_never_restarts() -> None:
    engine, runner = engine_with()
    job = make_job()
    submit(engine, job)
    again = submit(engine, job)
    assert again.fields["duplicate"] and again.fields["ticket_id"] is None
    finish(engine, runner)
    after = submit(engine, job)
    assert after.fields == {
        "audit_id": str(job.audit_id),
        "state": "COMPLETED",
        "duplicate": True,
        "tombstone": False,
        "ticket_id": None,
    }
    assert runner.started == [job.audit_id]


def test_conflicting_content_is_job_conflict_without_state_change() -> None:
    engine, runner = engine_with()
    job = make_job()
    submit(engine, job)
    other = make_job(job.audit_id, route_ids=("home",))
    assert submit(engine, other).error is p.ErrorCode.JOB_CONFLICT
    assert op(engine, "status", job.audit_id).fields["state"] == "RUNNING"
    finish(engine, runner)


def test_stop_before_submit_leaves_tombstone_and_late_submit_never_runs() -> None:
    engine, runner = engine_with()
    job = make_job()
    stop = op(engine, "stop", job.audit_id)
    assert stop.fields == {"audit_id": str(job.audit_id), "state": "STOPPED", "tombstone": True}
    late = submit(engine, job)
    assert late.fields["duplicate"] and late.fields["tombstone"]
    assert late.fields["state"] == "STOPPED"
    result = op(engine, "result", job.audit_id).fields
    assert (result["outcome"], result["steps_total"]) == ("STOPPED", 0)
    assert runner.started == []


def test_stop_running_job_is_confirmed_after_runner_exits() -> None:
    engine, _ = engine_with()
    job = make_job()
    submit(engine, job)
    stopping = op(engine, "stop", job.audit_id)
    assert stopping.fields == {
        "audit_id": str(job.audit_id),
        "state": "STOPPING",
        "tombstone": False,
    }
    assert engine.wait_idle(TIMEOUT)
    assert op(engine, "stop", job.audit_id).fields["state"] == "STOPPED"
    result = op(engine, "result", job.audit_id).fields
    assert (result["outcome"], result["error_code"]) == ("STOPPED", None)


def test_unknown_audit_status_and_result() -> None:
    engine, _ = engine_with()
    audit = uuid.uuid4()
    assert op(engine, "status", audit).fields["state"] == "UNKNOWN"
    assert op(engine, "result", audit).fields["state"] == "UNKNOWN"


# --- порядок проверок §4 -----------------------------------------------------------------------


def test_known_audit_id_is_answered_before_busy_shutdown_and_gate() -> None:
    gate = FakeGate()
    engine, runner = engine_with(gate)
    job = make_job()
    submit(engine, job)
    gate.reason = p.ErrorCode.AREA_UNCONFIRMED
    assert submit(engine, job).fields["duplicate"]  # проверка области не влияет на известный
    assert submit(engine, make_job()).error is p.ErrorCode.AREA_UNCONFIRMED
    gate.reason = None
    assert submit(engine, make_job()).error is p.ErrorCode.BUSY
    engine.begin_shutdown()
    assert submit(engine, job).fields["duplicate"]
    assert submit(engine, make_job()).error is p.ErrorCode.SHUTTING_DOWN
    assert engine.wait_idle(TIMEOUT)
    assert runner.started == [job.audit_id]


@pytest.mark.parametrize(
    "reason",
    [
        p.ErrorCode.POLICY_UNSUPPORTED,
        p.ErrorCode.STAND_MISMATCH,
        p.ErrorCode.MANIFEST_MISMATCH,
        p.ErrorCode.UNKNOWN_ROUTE,
        p.ErrorCode.MODE_NOT_SUPPORTED,
        p.ErrorCode.PLAN_MISMATCH,
        p.ErrorCode.AREA_UNCONFIRMED,
    ],
)
def test_gate_rejection_starts_nothing_and_consumes_no_ticket(reason: p.ErrorCode) -> None:
    gate = FakeGate(reason)
    engine, runner = engine_with(gate)
    job = make_job()
    assert submit(engine, job).error is reason
    assert op(engine, "status", job.audit_id).fields["state"] == "UNKNOWN"  # записи нет
    assert (runner.started, gate.committed) == ([], [])


def test_busy_and_unavailable_consume_no_ticket() -> None:
    gate = FakeGate()
    ready = {"value": True}
    engine, runner = engine_with(gate, available=lambda: ready["value"])
    submit(engine, make_job())
    assert submit(engine, make_job()).error is p.ErrorCode.BUSY
    finish(engine, runner)
    ready["value"] = False
    assert submit(engine, make_job()).error is p.ErrorCode.ENGINE_UNAVAILABLE
    assert not rt(engine, p.Ping()).fields["available"]
    assert len(gate.committed) == 1


def test_closed_gate_is_default_fail_closed() -> None:
    engine, runner = engine_with(ClosedGate())
    assert submit(engine, make_job()).error is p.ErrorCode.AREA_UNCONFIRMED
    admit = rt(engine, p.Admit(uuid.uuid4(), "catalog", DIGEST, "web-policy/1", ("home",)))
    assert admit.fields == {"admitted": False, "reason": "AREA_UNCONFIRMED", "ticket_id": None}
    assert runner.started == []


def test_admit_creates_no_job_record() -> None:
    engine, runner = engine_with()
    before = rt(engine, p.Ping()).fields["capacity_left"]
    admit = rt(engine, p.Admit(uuid.uuid4(), "catalog", DIGEST, "web-policy/1", ("home",)))
    assert admit.fields["admitted"] and admit.fields["ticket_id"] == "f" * 32
    assert rt(engine, p.Ping()).fields["capacity_left"] == before
    assert runner.started == []


# --- адресация экземпляру (§11.1) --------------------------------------------------------------


@pytest.mark.parametrize("name", ["status", "stop", "result"])
def test_foreign_instance_does_nothing(name: str) -> None:
    engine, runner = engine_with()
    audit = uuid.uuid4()
    other = uuid.uuid4()
    reply = rt(engine, p.Addressed(name, other, audit), audit)
    assert (reply.ok, reply.error, reply.instance) == (
        False,
        p.ErrorCode.INSTANCE_MISMATCH,
        engine.instance,
    )
    assert op(engine, "status", audit).fields["state"] == "UNKNOWN"  # «надгробие» не создано
    assert rt(engine, p.Submit(other, make_job(audit)), audit).error is (
        p.ErrorCode.INSTANCE_MISMATCH
    )
    assert runner.started == []


def test_instances_differ_after_restart_and_old_job_is_not_resent() -> None:
    first, runner1 = engine_with()
    job = make_job()
    submit(first, job)
    second, runner2 = engine_with()  # новый процесс: новый экземпляр, пустая таблица
    assert second.instance != first.instance
    # задание, адресованное прежнему экземпляру, новый не выполняет
    stale = rt(second, p.Submit(first.instance, job), job.audit_id)
    assert stale.error is p.ErrorCode.INSTANCE_MISMATCH and stale.instance == second.instance
    assert runner2.started == []
    finish(first, runner1)


# --- итог прогона ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("report", "outcome", "error"),
    [
        (RunReport(p.State.COMPLETED, None, 3, 2), "FAILED", "INTERNAL"),  # неполный COMPLETED
        (RunReport(p.State.COMPLETED, None, 0, 0), "FAILED", "INTERNAL"),
        (RunReport(p.State.FAILED, p.ResultError.AREA_CHANGED, 3, 1), "FAILED", "AREA_CHANGED"),
        (RunReport(p.State.FAILED, None, 3, 1), "FAILED", "INTERNAL"),
        (RunReport(p.State.STOPPED, None, 3, 1), "FAILED", "INTERNAL"),  # не итог Runner
    ],
)
def test_run_report_is_normalized(report: RunReport, outcome: str, error: str) -> None:
    engine, _ = engine_with(runner=FakeRunner(report, hold=False))
    job = make_job()
    submit(engine, job)
    assert engine.wait_idle(TIMEOUT)
    result = op(engine, "result", job.audit_id).fields
    assert (result["outcome"], result["error_code"]) == (outcome, error)


def test_runner_exception_is_failed_internal_and_slot_is_released() -> None:
    def boom(job: p.Job, stop: threading.Event, progress: Callable[[int, int], None]) -> RunReport:
        raise RuntimeError("boom")

    cfg = EngineConfig("catalog", ("web-policy/1",), "web-executor-0.2.0", 10)
    engine = WebEngine(cfg, FakeGate(), boom)
    job = make_job()
    submit(engine, job)
    assert engine.wait_idle(TIMEOUT)
    assert op(engine, "result", job.audit_id).fields["error_code"] == "INTERNAL"
    assert submit(engine, make_job()).ok  # слот освобождён


def test_shutdown_stops_active_job() -> None:
    engine, _ = engine_with()
    job = make_job()
    submit(engine, job)
    engine.begin_shutdown()
    assert engine.wait_idle(TIMEOUT)
    assert op(engine, "result", job.audit_id).fields["outcome"] == "STOPPED"
    assert not rt(engine, p.Ping()).fields["available"]
    admit = rt(engine, p.Admit(uuid.uuid4(), "catalog", DIGEST, "web-policy/1", ("home",)))
    assert admit.error is p.ErrorCode.SHUTTING_DOWN


# --- одновременные stop и submit одного audit_id (§6) ------------------------------------------


def test_concurrent_stop_and_submit_never_run_after_tombstone() -> None:
    for _ in range(200):
        engine, runner = engine_with()
        job = make_job()
        replies: dict[str, p.Reply] = {}
        barrier = threading.Barrier(2)

        def do(
            name: str,
            engine: WebEngine = engine,
            job: p.Job = job,
            barrier: threading.Barrier = barrier,
            replies: dict[str, p.Reply] = replies,
        ) -> None:
            barrier.wait()
            replies[name] = (
                submit(engine, job) if name == "submit" else op(engine, "stop", job.audit_id)
            )

        threads = [threading.Thread(target=do, args=(n,)) for n in ("submit", "stop")]
        for t in threads:
            t.start()
        for t in threads:
            t.join(TIMEOUT)
        assert engine.wait_idle(TIMEOUT)
        if replies["stop"].fields["tombstone"]:  # stop первым: запуска нет
            assert replies["submit"].fields["tombstone"] and runner.started == []
        else:  # submit первым: stop переводит прогон в STOPPING
            assert replies["stop"].fields["state"] in ("STOPPING", "STOPPED")
            assert runner.started == [job.audit_id]
        assert op(engine, "result", job.audit_id).fields["outcome"] == "STOPPED"


# --- ёмкость без вытеснения и память (V2-02, §11.1) ---------------------------------------------


def test_full_table_refuses_new_but_serves_known() -> None:
    engine, runner = engine_with(max_records=3)
    job = make_job()
    submit(engine, job)
    tombs = [uuid.uuid4(), uuid.uuid4()]
    for audit in tombs:
        op(engine, "stop", audit)
    assert rt(engine, p.Ping()).fields["capacity_left"] == 0
    assert submit(engine, make_job()).error is p.ErrorCode.CAPACITY_EXHAUSTED
    new = uuid.uuid4()
    assert op(engine, "stop", new).error is p.ErrorCode.CAPACITY_EXHAUSTED
    assert op(engine, "status", new).fields["state"] == "UNKNOWN"  # «надгробие» не создано
    # известные записи обслуживаются
    assert submit(engine, job).fields["duplicate"]
    assert op(engine, "stop", tombs[0]).fields["tombstone"]
    assert op(engine, "stop", job.audit_id).fields["state"] == "STOPPING"
    assert engine.wait_idle(TIMEOUT)
    assert op(engine, "result", job.audit_id).fields["outcome"] == "STOPPED"
    assert runner.started == [job.audit_id]


def test_memory_of_full_table_of_10000_records() -> None:
    """Фактическая память таблицы 10 000 записей — худший случай: все записи — завершённые задания
    (запись задания больше «надгробия»). Измерено 2026-12-06: ≈ 3,6 МБ (359 Б/запись); «надгробия» —
    ≈ 2,3 МБ (228 Б/запись). Порог теста — 4 МиБ."""
    engine, runner = engine_with(runner=FakeRunner(hold=False))
    tracemalloc.start()
    try:
        before, _ = tracemalloc.get_traced_memory()
        for _ in range(p.MAX_RECORDS):
            assert submit(engine, make_job()).ok
            assert engine.wait_idle(TIMEOUT)
        after, _ = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    used = after - before
    print(f"\nmemory of {p.MAX_RECORDS} job records: {used} B ({used // p.MAX_RECORDS} B/record)")
    assert rt(engine, p.Ping()).fields["capacity_left"] == 0
    assert submit(engine, make_job()).error is p.ErrorCode.CAPACITY_EXHAUSTED
    assert op(engine, "stop", uuid.uuid4()).error is p.ErrorCode.CAPACITY_EXHAUSTED
    assert used < 4 * 1024 * 1024
    assert len(runner.started) == p.MAX_RECORDS
