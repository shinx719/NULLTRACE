"""Таблица заданий и конечный автомат (контракт v2 §4, §6, §11.1) — через фактический кодек."""

from __future__ import annotations

import dataclasses
import json
import threading
import time
import tracemalloc
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from nulltrace_webcore import observations as obs
from nulltrace_webcore import protocol as p
from nulltrace_webcore.stopsignal import StopSignal

from nulltrace_webexec.dispatch import handle_raw
from nulltrace_webexec.engine import (
    ClosedGate,
    EngineConfig,
    Gate,
    RunReport,
    Ticket,
    Unproven,
    WebEngine,
)
from nulltrace_webexec.lifecycle import finish_shutdown

DIGEST = "sha256:" + "a" * 64
TIMEOUT = 5.0
ENGINE = "web-executor-0.2.0"


def snap_for(job: p.Job, findings: int = 0, engine: str = ENGINE) -> obs.Snapshot:
    """Снимок наблюдений, привязанный к заданию (ред. 4 §8.1)."""
    steps = [
        obs.step_item(i, rid, "GET", f"/{rid}", 200, None) for i, rid in enumerate(job.route_ids)
    ]
    found = [obs.finding_item(0, "10020-1", 10020, "LOW", "HIGH", 1021)] * findings
    return obs.build(obs.Header(job.audit_id, job.plan_digest, engine), steps, found)


def with_snapshot(report: RunReport, job: p.Job) -> RunReport:
    """COMPLETED фиктивного прогона — со снимком задания (иначе движок отклоняет итог)."""
    if report.state is p.State.COMPLETED and report.snapshot is None and job.route_ids:
        return dataclasses.replace(report, snapshot=snap_for(job))
    return report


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
    """Шлюз пп. 5–6: отказ `reason`; текущий билет `current`; потребление — только при запуске.

    `commit` потребляет именно проверенный снимок: если билет заменён после `check` (`replace`),
    запуск отклоняется; потреблённый снимок повторно не принимается.
    """

    def __init__(self, reason: p.ErrorCode | None = None) -> None:
        self.reason = reason
        self.issued = 0
        self.current = self._issue()
        self.committed: list[uuid.UUID] = []
        self.consumed: set[str] = set()
        self.on_check: Callable[[], None] | None = None

    def _issue(self) -> Ticket:
        self.issued += 1
        return Ticket(f"{self.issued:032x}", f"snapshot-{self.issued}")

    def replace(self) -> None:
        self.current = self._issue()

    def check(self, job: p.Job) -> p.ErrorCode | Ticket:
        result = self.reason if self.reason is not None else self.current
        if self.on_check is not None:
            self.on_check()  # событие сразу после проверки (до commit)
        return result

    def commit(self, job: p.Job, ticket: Ticket) -> p.ErrorCode | None:
        if ticket != self.current or ticket.snapshot in self.consumed:
            return p.ErrorCode.AREA_UNCONFIRMED
        self.consumed.add(ticket.snapshot)
        self.committed.append(job.audit_id)
        self.replace()  # билет одноразовый: следующий запуск — новый билет
        return None

    def admit(self, request: p.Admit) -> tuple[p.ErrorCode | None, str | None]:
        return self.reason, None if self.reason else "f" * 32


def sealed(*_: Any) -> bool:
    """Печать области подтверждена сразу (само ожидание — test_seal.py)."""
    return True


class LeanGate:
    """Шлюз без учёта билетов: замер памяти относится только к таблице заданий."""

    TICKET = Ticket("0" * 32, "snapshot")

    def check(self, job: p.Job) -> p.ErrorCode | Ticket:
        return self.TICKET

    def commit(self, job: p.Job, ticket: Ticket) -> p.ErrorCode | None:
        return None

    def admit(self, request: p.Admit) -> tuple[p.ErrorCode | None, str | None]:
        return None, self.TICKET.ticket_id


class FakeRunner:
    """Прогон, который ждёт разрешения `release` или остановки; считает запуски по audit_id."""

    def __init__(
        self, report: RunReport | None = None, hold: bool = True, snapshot: bool = True
    ) -> None:
        self.snapshot = snapshot  # приложить снимок задания к COMPLETED
        self.release = threading.Event()
        self.started: list[uuid.UUID] = []
        self.tickets: list[Ticket] = []
        self.report = report or RunReport(p.State.COMPLETED, None, 2, 2)
        self.hold = hold
        self.lock = threading.Lock()

    def __call__(
        self,
        job: p.Job,
        ticket: Ticket,
        stop: threading.Event,
        progress: Callable[[int, int], None],
    ) -> RunReport:
        with self.lock:
            self.started.append(job.audit_id)
            self.tickets.append(ticket)
        progress(0, self.report.steps_total)
        while self.hold and not self.release.is_set() and not stop.is_set():
            stop.wait(0.01)
        return with_snapshot(self.report, job) if self.snapshot else self.report


def engine_with(
    gate: Gate | None = None, runner: FakeRunner | None = None, **config: Any
) -> tuple[WebEngine, FakeRunner]:
    run = runner or FakeRunner()
    config.setdefault("seal", sealed)
    cfg = EngineConfig("catalog", ("web-policy/1",), ENGINE, 10, **config)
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
    assert reply.fields["ticket_id"] == f"{1:032x}"  # потреблён проверенный билет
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
        "observations": snap_for(job).summary(),
        "session_state": None,
    }
    assert runner.started == [job.audit_id]


def test_runner_gets_the_checked_and_committed_snapshot() -> None:
    """Review #7: Runner получает тот же снимок допуска, что проверен и потреблён, без подмены."""
    gate = FakeGate()
    checked = gate.current
    engine, runner = engine_with(gate)
    job = make_job()
    assert submit(engine, job).ok
    gate.replace()  # опубликован новый билет — прогон его не видит
    finish(engine, runner)
    assert runner.tickets == [checked] and runner.tickets[0] is checked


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


def test_when_idle_acts_only_without_active_job() -> None:
    """T-028 ZAP-06, ZAP-09: действие под блокировкой движка — только без активного прогона;
    результат — результат действия."""
    engine, runner = engine_with()
    calls: list[int] = []

    def act(n: int) -> bool:
        calls.append(n)
        return True

    submit(engine, make_job())
    assert not engine.when_idle(lambda: act(1))
    finish(engine, runner)
    assert engine.when_idle(lambda: act(2))
    assert not engine.when_idle(lambda: False)
    assert calls == [2]


def test_quiesced_requires_no_active_job() -> None:
    """T-028 ZAP-09: `quiesced` (через кодек) — нет активного прогона и подтверждение состояния
    под блокировкой движка; без источника состояния — отказ (fail-closed)."""
    state = {"value": True}
    engine, runner = engine_with(quiesced=lambda: state["value"])
    assert rt(engine, p.Quiesced()).fields == {"quiesced": True}
    submit(engine, make_job())
    assert rt(engine, p.Quiesced()).fields == {"quiesced": False}
    finish(engine, runner)
    assert rt(engine, p.Quiesced()).fields == {"quiesced": True}
    state["value"] = False
    assert rt(engine, p.Quiesced()).fields == {"quiesced": False}
    assert rt(engine_with()[0], p.Quiesced()).fields == {"quiesced": False}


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


@pytest.mark.parametrize("name", ["status", "stop", "revoke", "result"])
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
    ("report", "outcome", "error", "done"),
    [
        (RunReport(p.State.COMPLETED, None, 2, 2), "COMPLETED", None, 2),
        (RunReport(p.State.COMPLETED, None, 2, 1), "FAILED", "INTERNAL", 0),  # неполный
        (RunReport(p.State.COMPLETED, None, 2, 3), "FAILED", "INTERNAL", 0),  # done > total
        (RunReport(p.State.COMPLETED, None, 3, 3), "FAILED", "INTERNAL", 0),  # не по плану (2)
        (RunReport(p.State.COMPLETED, None, 0, 0), "FAILED", "INTERNAL", 0),
        (RunReport(p.State.COMPLETED, p.ResultError.TIMEOUT, 2, 2), "FAILED", "INTERNAL", 0),
        (RunReport(p.State.FAILED, p.ResultError.AREA_CHANGED, 2, 1), "FAILED", "AREA_CHANGED", 1),
        (RunReport(p.State.FAILED, None, 2, 1), "FAILED", "INTERNAL", 0),  # FAILED без кода
        (RunReport(p.State.FAILED, p.ResultError.STEP_FAILED, 2, -1), "FAILED", "INTERNAL", 0),
        (RunReport(p.State.STOPPED, None, 2, 1), "FAILED", "INTERNAL", 0),  # без запроса stop
        (RunReport(p.State.COMPLETED, None, True, True), "FAILED", "INTERNAL", 0),  # bool
    ],
)
def test_run_report_is_validated_not_normalized(
    report: RunReport, outcome: str, error: str | None, done: int
) -> None:
    """V2-07: некорректный итог — FAILED/INTERNAL; счётчики не нормализуются в успешный исход."""
    engine, _ = engine_with(runner=FakeRunner(report, hold=False))
    job = make_job()  # 2 маршрута: план из 2 шагов
    submit(engine, job)
    assert engine.wait_idle(TIMEOUT)
    result = op(engine, "result", job.audit_id).fields
    assert (result["outcome"], result["error_code"]) == (outcome, error)
    assert (result["steps_total"], result["steps_done"]) == (2, done)


def test_invalid_report_after_stop_is_not_hidden_as_stopped() -> None:
    engine, runner = engine_with(runner=FakeRunner(RunReport(p.State.COMPLETED, None, 2, 9)))
    job = make_job()
    submit(engine, job)
    op(engine, "stop", job.audit_id)
    assert engine.wait_idle(TIMEOUT)
    assert op(engine, "result", job.audit_id).fields["outcome"] == "FAILED"
    assert runner.started == [job.audit_id]


class Unprovable:
    """Runner Q16: исход `Unproven` (после `retire`) или исключение после начала отправки."""

    def __init__(self, events: list[str], *, raise_error: bool = False) -> None:
        self.events = events
        self.raise_error = raise_error

    def __call__(
        self,
        job: p.Job,
        ticket: Ticket,
        stop: threading.Event,
        progress: Callable[[int, int], None],
    ) -> RunReport | Unproven:
        progress(1, 2)
        if self.raise_error:
            self.events.append("raise")
            raise RuntimeError("boom")  # неопределённое исключение после отправки
        self.events.append("return")  # Runner вызвал `retire` (проверено в test_runner)
        return Unproven(2, 1)


@pytest.mark.parametrize("raise_error", [False, True])
def test_unproven_or_runner_exception_is_not_terminal(raise_error: bool) -> None:
    """Q16: `Unproven` и исключение Runner — не итог: `STOPPING`, `NOT_FINISHED`, слот занят,
    повторный `stop` не завершает, `available`/`quiesced` — false, `retire` вызван движком."""
    events: list[str] = []
    cfg = EngineConfig(
        "catalog",
        ("web-policy/1",),
        "web-executor-0.2.0",
        10,
        quiesced=lambda: True,
        retire=lambda: events.append("retire"),
    )
    engine = WebEngine(cfg, FakeGate(), Unprovable(events, raise_error=raise_error))
    job = make_job()
    assert submit(engine, job).fields["state"] == "RUNNING"
    deadline = time.monotonic() + TIMEOUT
    while "retire" not in events and time.monotonic() < deadline:
        time.sleep(0.01)
    time.sleep(0.05)
    assert events == ["raise" if raise_error else "return", "retire"]  # повтор — движком
    assert op(engine, "status", job.audit_id).fields["state"] == "STOPPING"
    assert op(engine, "result", job.audit_id).error is p.ErrorCode.NOT_FINISHED
    for _ in range(3):
        assert op(engine, "stop", job.audit_id).fields["state"] == "STOPPING"
    assert op(engine, "result", job.audit_id).error is p.ErrorCode.NOT_FINISHED
    assert rt(engine, p.Ping()).fields["available"] is False
    assert rt(engine, p.Quiesced()).fields["quiesced"] is False
    assert submit(engine, make_job()).error is p.ErrorCode.BUSY  # новые задания не запускаются
    assert not engine.when_idle(lambda: True)  # снятие флага zap_unproven невозможно
    started = time.monotonic()
    assert not engine.wait_idle(TIMEOUT)  # поток завершён, но остановка ZAP не доказана
    assert time.monotonic() - started < 0.5  # без ожидания срока
    engine.begin_shutdown()
    assert not engine.wait_idle(TIMEOUT)
    assert op(engine, "status", job.audit_id).fields["state"] == "STOPPING"


def test_shutdown_with_unproven_job_keeps_lock(tmp_path: Path) -> None:
    """Q16 п. 11: завершение работы при удержанном слоте — без бесконечного ожидания и без
    ложного подтверждения остановки: блокировка экземпляра не снимается."""
    events: list[str] = []
    cfg = EngineConfig("catalog", ("web-policy/1",), "web-executor-0.2.0", 10, seal=sealed)
    engine = WebEngine(cfg, FakeGate(), Unprovable(events))
    job = make_job()
    submit(engine, job)
    deadline = time.monotonic() + TIMEOUT
    while "return" not in events and time.monotonic() < deadline:
        time.sleep(0.01)
    time.sleep(0.05)
    released: list[str] = []

    class Server:
        def server_close(self) -> None:
            released.append("server")

    class Lock:
        def release(self) -> None:
            released.append("lock")

    started = time.monotonic()
    assert not finish_shutdown(engine, Server(), tmp_path / "x.sock", Lock(), 10)
    assert time.monotonic() - started < 1
    assert released == ["server"]  # блокировка удерживается до выхода процесса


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
    ≈ 2,3 МБ (228 Б/запись). T-028 шаг 4 (2026-12-09): записи COMPLETED хранят сводку снимка
    (`obs.Summary`, ред. 4 §8.1) и 8 снимков — ≈ 6,9 МБ (689 Б/запись). Порог теста — 8 МиБ."""
    engine, runner = engine_with(LeanGate(), FakeRunner(hold=False))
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
    assert used < 8 * 1024 * 1024
    assert len(runner.started) == p.MAX_RECORDS


# --- V2-05: отказ запуска потока и исключение после принятия задания -----------------------------


def test_thread_start_failure_is_failed_without_rerun(monkeypatch: pytest.MonkeyPatch) -> None:
    gate = FakeGate()
    engine, runner = engine_with(gate)
    real_start = threading.Thread.start

    def failing_start(self: threading.Thread) -> None:
        if self.name.startswith("web-job-"):
            raise RuntimeError("can't start new thread")
        real_start(self)

    monkeypatch.setattr(threading.Thread, "start", failing_start)
    job = make_job()
    reply = submit(engine, job)
    assert reply.error is p.ErrorCode.INTERNAL  # для клиента — неопределённость (§6)
    monkeypatch.setattr(threading.Thread, "start", real_start)
    result = op(engine, "result", job.audit_id).fields
    assert (result["outcome"], result["error_code"]) == ("FAILED", "INTERNAL")
    again = submit(engine, job)  # повтор: запуска нет
    assert again.fields["duplicate"] and again.fields["state"] == "FAILED"
    assert op(engine, "stop", job.audit_id).fields["state"] == "FAILED"  # конечное: подтверждено
    assert runner.started == []
    assert gate.committed == [job.audit_id]  # билет потреблён и повторно не используется
    assert submit(engine, make_job()).ok  # слот освобождён: запуск доказанно не начинался


def test_exception_after_acceptance_keeps_job_running(monkeypatch: pytest.MonkeyPatch) -> None:
    """Ошибка после принятия, до доставки ответа: INTERNAL — не отказ; задание выполняется,
    повтор `submit` не запускает его второй раз, слот занят до конечного состояния."""
    engine, runner = engine_with()
    job = make_job()
    real = p.encode_reply
    calls = {"n": 0}

    def fail_first(instance: uuid.UUID, fields: dict[str, Any]) -> bytes:
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("reply lost")
        return real(instance, fields)

    monkeypatch.setattr("nulltrace_webexec.dispatch.encode_reply", fail_first)
    assert submit(engine, job).error is p.ErrorCode.INTERNAL
    assert op(engine, "status", job.audit_id).fields["state"] == "RUNNING"
    again = submit(engine, job)  # повтор после неопределённости
    assert again.fields["duplicate"] and again.fields["state"] == "RUNNING"
    assert submit(engine, make_job()).error is p.ErrorCode.BUSY  # слот занят
    finish(engine, runner)
    assert runner.started == [job.audit_id]


def test_ticket_replaced_between_check_and_commit_is_refused() -> None:
    """Условие шлюза (review #4): проверка одного билета и потребление другого невозможны."""
    gate = FakeGate()
    engine, runner = engine_with(gate)
    gate.on_check = gate.replace  # новый билет опубликован сразу после проверки
    job = make_job()
    assert submit(engine, job).error is p.ErrorCode.AREA_UNCONFIRMED
    assert op(engine, "status", job.audit_id).fields["state"] == "UNKNOWN"
    assert (runner.started, gate.committed) == ([], [])
    gate.on_check = None
    assert submit(engine, job).ok  # с действующим билетом — запуск
    finish(engine, runner)


def test_busy_does_not_consume_ticket_and_known_audit_needs_no_ticket() -> None:
    gate = FakeGate()
    engine, runner = engine_with(gate)
    job = make_job()
    submit(engine, job)
    before = gate.current
    assert submit(engine, make_job()).error is p.ErrorCode.BUSY
    assert gate.current == before and before.snapshot not in gate.consumed
    gate.reason = p.ErrorCode.AREA_UNCONFIRMED  # билета нет
    assert submit(engine, job).fields["duplicate"]  # известный audit_id без билета
    finish(engine, runner)


class SteppingRunner:
    """Выполняет шаги плана по одному; при остановке — STOPPED с фактическим числом шагов."""

    def __init__(self, stop_after: int, report_state: p.State = p.State.STOPPED) -> None:
        self.stop_after = stop_after
        self.reached = threading.Event()
        self.report_state = report_state

    def __call__(
        self,
        job: p.Job,
        ticket: Ticket,
        stop: threading.Event,
        progress: Callable[[int, int], None],
    ) -> RunReport:
        total = len(job.route_ids)
        done = 0
        for _ in job.route_ids:
            if stop.is_set():
                break
            done += 1
            progress(done, total)
            if done == self.stop_after:
                self.reached.set()
                stop.wait(TIMEOUT)  # ждёт запроса остановки
        if stop.is_set():
            error = p.ResultError.STEP_FAILED if self.report_state is p.State.FAILED else None
            return RunReport(self.report_state, error, total, done)
        return RunReport(p.State.COMPLETED, None, total, done, snap_for(job))


def test_stop_after_some_routes_reports_actual_counters() -> None:
    """Review #5: штатная досрочная остановка — STOPPED с фактическими счётчиками."""
    runner = SteppingRunner(stop_after=2)
    cfg = EngineConfig("catalog", ("web-policy/1",), "web-executor-0.2.0", 10, seal=sealed)
    engine = WebEngine(cfg, FakeGate(), runner)
    job = make_job(route_ids=("a", "b", "c", "d"))
    submit(engine, job)
    assert runner.reached.wait(TIMEOUT)
    assert op(engine, "status", job.audit_id).fields["state"] == "RUNNING"
    op(engine, "stop", job.audit_id)
    assert engine.wait_idle(TIMEOUT)
    result = op(engine, "result", job.audit_id).fields
    assert result == {
        "audit_id": str(job.audit_id),
        "state": "STOPPED",
        "outcome": "STOPPED",
        "error_code": None,
        "steps_total": 4,
        "steps_done": 2,
        "observations": None,
        "session_state": None,
    }


def test_failure_during_stop_is_not_hidden() -> None:
    runner = SteppingRunner(stop_after=1, report_state=p.State.FAILED)
    cfg = EngineConfig("catalog", ("web-policy/1",), "web-executor-0.2.0", 10, seal=sealed)
    engine = WebEngine(cfg, FakeGate(), runner)
    job = make_job(route_ids=("a", "b"))
    submit(engine, job)
    assert runner.reached.wait(TIMEOUT)
    op(engine, "stop", job.audit_id)
    assert engine.wait_idle(TIMEOUT)
    result = op(engine, "result", job.audit_id).fields
    assert (result["outcome"], result["error_code"], result["steps_done"]) == (
        "FAILED",
        "STEP_FAILED",
        1,
    )


# --- T-028 шаг 4: снимок наблюдений (ред. 4 §3–§5) -----------------------------------------------


def page(engine: WebEngine, audit_id: uuid.UUID, number: int) -> p.Reply:
    return rt(engine, p.ObservationsPage(audit_id, number), audit_id)


def raw_page(engine: WebEngine, audit_id: uuid.UUID, number: int) -> bytes:
    return handle_raw(engine, p.encode_request(p.ObservationsPage(audit_id, number)))


def completed(engine: WebEngine, job: p.Job) -> None:
    assert submit(engine, job).ok
    assert engine.wait_idle(TIMEOUT)
    assert op(engine, "result", job.audit_id).fields["state"] == "COMPLETED"


def test_observations_pages_are_the_same_bytes_and_verify() -> None:
    """Страницы — из сохранённых байтов: повторный запрос возвращает те же байты; клиент
    проверяет схему, разбиение, порядок и digest с заголовком из `result.observations`."""
    big = make_job(route_ids=tuple(f"r{i}" for i in range(30)))
    snapshot = snap_for(big, findings=200)
    runner = FakeRunner(RunReport(p.State.COMPLETED, None, 30, 30, snapshot), hold=False)
    engine, _ = engine_with(runner=runner)
    completed(engine, big)
    summary = op(engine, "result", big.audit_id).fields["observations"]
    assert summary == snapshot.summary() and summary["pages"] == len(snapshot.pages) == 2
    first = [raw_page(engine, big.audit_id, k) for k in range(2)]
    assert first == [raw_page(engine, big.audit_id, k) for k in range(2)]  # те же байты
    assert all(snapshot.page_json(k) in first[k] for k in range(2))
    replies = [page(engine, big.audit_id, k) for k in range(2)]
    assert all(r.fields["digest"] == summary["digest"] for r in replies)
    header = obs.Header(
        big.audit_id, summary["plan_digest"], summary["engine_version"], summary["zap_version"]
    )
    items = obs.verify(
        header,
        summary["steps"],
        summary["findings"],
        summary["digest"],
        [r.fields["items"] for r in replies],
    )
    assert len(items) == 230
    assert page(engine, big.audit_id, 2).error is p.ErrorCode.PAGE_OUT_OF_RANGE


def test_observations_error_codes_by_state() -> None:
    engine, runner = engine_with()
    running = make_job()
    assert page(engine, running.audit_id, 0).error is p.ErrorCode.NOT_FOUND  # неизвестно
    submit(engine, running)
    assert page(engine, running.audit_id, 0).error is p.ErrorCode.NOT_FINISHED
    finish(engine, runner)
    assert page(engine, running.audit_id, 0).ok
    tomb = uuid.uuid4()
    op(engine, "stop", tomb)
    assert page(engine, tomb, 0).error is p.ErrorCode.NOT_FOUND  # «надгробие» без задания


@pytest.mark.parametrize(
    "report",
    [
        RunReport(p.State.FAILED, p.ResultError.TIMEOUT, 2, 1),
        RunReport(p.State.FAILED, p.ResultError.ANALYSIS_FAILED, 2, 2),
    ],
)
def test_failed_job_has_no_observations(report: RunReport) -> None:
    engine, _ = engine_with(runner=FakeRunner(report, hold=False))
    job = make_job()
    submit(engine, job)
    assert engine.wait_idle(TIMEOUT)
    assert op(engine, "result", job.audit_id).fields["observations"] is None
    assert page(engine, job.audit_id, 0).error is p.ErrorCode.NO_OBSERVATIONS


def test_stop_turns_completed_into_stopped_without_observations() -> None:
    engine, _ = engine_with()
    job = make_job()
    submit(engine, job)
    op(engine, "stop", job.audit_id)  # Runner вернёт COMPLETED со снимком — после stop
    assert engine.wait_idle(TIMEOUT)
    result = op(engine, "result", job.audit_id).fields
    assert (result["state"], result["observations"]) == ("STOPPED", None)
    assert page(engine, job.audit_id, 0).error is p.ErrorCode.NO_OBSERVATIONS


@pytest.mark.parametrize(
    "snapshot",
    [
        None,  # COMPLETED без снимка
        "audit",  # снимок другого аудита
        "plan",
        "engine",
        "steps",
    ],
)
def test_completed_requires_snapshot_bound_to_job(snapshot: str | None) -> None:
    """Ред. 4 §5, §8.1: COMPLETED без снимка этого задания — FAILED/INTERNAL, страниц нет."""
    job = make_job()
    bound = {
        None: None,
        "audit": snap_for(make_job(route_ids=job.route_ids)),
        "plan": snap_for(make_job(job.audit_id, plan_digest="sha256:" + "c" * 64)),
        "engine": snap_for(job, engine="web-executor-9.9.9"),
        "steps": snap_for(make_job(job.audit_id, route_ids=("home",))),
    }[snapshot]
    report = RunReport(p.State.COMPLETED, None, 2, 2, bound)
    engine, _ = engine_with(runner=FakeRunner(report, hold=False, snapshot=False))
    submit(engine, job)
    assert engine.wait_idle(TIMEOUT)
    result = op(engine, "result", job.audit_id).fields
    assert (result["outcome"], result["error_code"], result["observations"]) == (
        "FAILED",
        "INTERNAL",
        None,
    )
    assert page(engine, job.audit_id, 0).error is p.ErrorCode.NO_OBSERVATIONS


def test_snapshot_on_non_completed_report_is_invalid() -> None:
    job = make_job()
    report = RunReport(p.State.FAILED, p.ResultError.TIMEOUT, 2, 1, snap_for(job))
    engine, _ = engine_with(runner=FakeRunner(report, hold=False))
    submit(engine, job)
    assert engine.wait_idle(TIMEOUT)
    assert op(engine, "result", job.audit_id).fields["error_code"] == "INTERNAL"


def test_only_last_8_snapshots_are_kept_and_summary_stays() -> None:
    """Ред. 4 §5: девятый COMPLETED вытесняет страницы первого (`EXPIRED`); запись задания и
    сводка `result.observations` остаются."""
    engine, _ = engine_with(runner=FakeRunner(hold=False))
    jobs = [make_job() for _ in range(9)]
    for job in jobs:
        completed(engine, job)
    assert page(engine, jobs[0].audit_id, 0).error is p.ErrorCode.EXPIRED
    assert all(page(engine, job.audit_id, 0).ok for job in jobs[1:])
    first = op(engine, "result", jobs[0].audit_id).fields
    assert first["state"] == "COMPLETED" and first["observations"] == snap_for(jobs[0]).summary()


def test_observations_needs_no_instance_and_unproven_is_not_finished() -> None:
    """Запрос без `instance` (ред. 4 §4); Q16: удержанное задание — NOT_FINISHED, страниц нет."""
    engine = WebEngine(
        EngineConfig("catalog", ("web-policy/1",), ENGINE, 10), FakeGate(), Unprovable([])
    )
    job = make_job()
    submit(engine, job)
    deadline = time.monotonic() + TIMEOUT
    while op(engine, "status", job.audit_id).fields["state"] != "STOPPING":
        assert time.monotonic() < deadline
        time.sleep(0.01)
    assert page(engine, job.audit_id, 0).error is p.ErrorCode.NOT_FINISHED


def test_observations_frame_carries_no_raw_http_data() -> None:
    """Кадр страницы — только поля схемы: конкретных путей, заголовков и текста ZAP нет."""
    engine, _ = engine_with(runner=FakeRunner(hold=False))
    job = make_job()
    completed(engine, job)
    frame = json.loads(raw_page(engine, job.audit_id, 0))
    assert set(frame) == {"v", "ok", "instance", "audit_id", "page", "pages", "digest", "items"}
    assert all(set(i) in (obs.STEP_KEYS, obs.FINDING_KEYS) for i in frame["items"])


# --- GRAY_BOX и отзыв области (T-030) ---------------------------------------------------------


def gray_report(job: p.Job, session: p.SessionState | None, fmt: str = obs.FORMAT_V2) -> RunReport:
    """COMPLETED GRAY_BOX: четыре действия и маршруты задания."""
    roles = list(obs.AUTH_METHODS.items())
    n = len(job.route_ids)
    steps = [
        *(obs.step_item_v2(i, r, None, m, "/a", 200, None) for i, (r, m) in enumerate(roles[:2])),
        *(
            obs.step_item_v2(i + 2, "ROUTE", rid, "GET", f"/{rid}", 200, None)
            for i, rid in enumerate(job.route_ids)
        ),
        *(
            obs.step_item_v2(i + n + 2, r, None, m, "/a", 200, None)
            for i, (r, m) in enumerate(roles[2:])
        ),
    ]
    header = obs.Header(job.audit_id, job.plan_digest, ENGINE, format=fmt)
    snapshot = obs.build(header, steps, [])
    return RunReport(p.State.COMPLETED, None, n + 4, n + 4, snapshot, session=session)


def gray_result(session: p.SessionState | None) -> dict[str, Any]:
    job = make_job(mode=p.Mode.GRAY_BOX, secret_slot="slot")  # noqa: S106
    cfg = EngineConfig("catalog", ("web-policy/1",), ENGINE, 10, seal=sealed)
    engine = WebEngine(cfg, FakeGate(), lambda *_: gray_report(job, session))
    submit(engine, job)
    assert engine.wait_idle(TIMEOUT)
    return op(engine, "result", job.audit_id).fields


def test_gray_result_carries_session_state() -> None:
    fields = gray_result(p.SessionState.NOT_TERMINATED)
    assert (fields["state"], fields["steps_total"]) == ("COMPLETED", 6)
    assert fields["session_state"] == "NOT_TERMINATED"
    assert fields["observations"]["format"] == "nulltrace-obs/2"


def test_gray_result_without_session_state_is_refused() -> None:
    fields = gray_result(None)
    assert (fields["state"], fields["error_code"]) == ("FAILED", "INTERNAL")
    assert fields["session_state"] == "NOT_TERMINATED"  # не доказано


def test_revoke_after_stop_reaches_the_run() -> None:
    seen: list[tuple[bool, bool]] = []
    stopping, revoked = threading.Event(), threading.Event()

    def runner(job: p.Job, _t: Ticket, stop: threading.Event, _p: Any) -> RunReport:
        assert isinstance(stop, StopSignal)
        assert stop.wait(TIMEOUT)
        seen.append((stop.is_set(), stop.revoked.is_set()))
        stopping.set()
        assert stop.revoked.wait(TIMEOUT)
        revoked.set()
        return RunReport(p.State.STOPPED, None, 2, 0)

    cfg = EngineConfig("catalog", ("web-policy/1",), ENGINE, 10, seal=sealed)
    engine = WebEngine(cfg, FakeGate(), runner)
    job = make_job()
    submit(engine, job)
    op(engine, "stop", job.audit_id)
    assert stopping.wait(TIMEOUT)
    assert op(engine, "revoke", job.audit_id).fields["state"] == "STOPPING"
    assert revoked.wait(TIMEOUT) and engine.wait_idle(TIMEOUT)
    assert seen == [(True, False)]
    assert op(engine, "revoke", job.audit_id).fields["state"] == "STOPPED"
