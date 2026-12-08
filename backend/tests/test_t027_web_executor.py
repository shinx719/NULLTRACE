"""T-027: адаптер протокола v2 (`SocketWebExecutor`) и `ExecutorRouter`.

Контракт §4, §6, §8, §11.1.

Исполнитель имитируется: ответы собираются как кадры протокола и проходят клиентский декодер
(`decode_reply`), поэтому проверяется и схема ответов. Сокета и сети нет.
"""

from __future__ import annotations

import json
import threading
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from nulltrace_webcore.protocol import TERMINAL, Addressed, Reply, Request, decode_reply
from nulltrace_webcore.transport import TransportError

from nulltrace.audits.executor import ExecutionOutcome, UnavailableExecutor
from nulltrace.audits.router import ExecutorRouter
from nulltrace.config import Settings, load_settings
from nulltrace.core.errors import ErrorCode
from nulltrace.db.models import AuditMode, PlanStepRole, TargetType
from nulltrace.web.executor import (
    AdmitRequest,
    UnavailableWebExecutor,
    WebExecutionJob,
    WebJobStep,
)
from nulltrace.web.socket_executor import DEFAULT_GRACE_S, SocketWebExecutor, wire_job

DIGEST = "sha256:" + "a" * 64
PLAN = "sha256:" + "b" * 64
TICKET = "c" * 32
MAX_CALLS = 500


class FakeV2:
    """Имитация web-executor: таблица заданий, экземпляр, инъекция отказов по операциям."""

    def __init__(self, stand: str = "catalog", polls_to_finish: int = 2) -> None:
        self.instance = uuid.uuid4()
        self.available = True
        self.stand = stand
        self.grace = 7
        self.polls_to_finish = polls_to_finish
        self.final: tuple[str, str | None, int, int] = ("COMPLETED", None, 2, 2)
        self.jobs: dict[uuid.UUID, str] = {}
        self.polls: dict[uuid.UUID, int] = {}
        self.submits: list[tuple[uuid.UUID, uuid.UUID]] = []  # (instance, audit_id)
        self.stops: list[tuple[uuid.UUID, uuid.UUID]] = []
        self.admits: list[dict[str, Any]] = []
        self.inject: dict[str, list[str]] = {}  # op → ["transport" | "<КОД>" | "restart"]
        # T-028 Q16: прекращение не доказано — задание остаётся STOPPING, `available: false`
        self.unproven_at: int | None = None
        self.calls = 0

    def restart(self) -> None:
        self.instance = uuid.uuid4()
        self.jobs.clear()
        self.polls.clear()

    def _reply(self, op: str, aid: uuid.UUID | None, ok: bool, **fields: Any) -> Reply:
        doc = {"v": 2, "ok": ok, "instance": str(self.instance), **fields}
        return decode_reply(op, json.dumps(doc).encode() + b"\n", aid)

    def _err(self, op: str, aid: uuid.UUID | None, code: str) -> Reply:
        return self._reply(op, aid, False, error=code)

    def __call__(self, request: Request, audit_id: uuid.UUID | None) -> Reply:
        self.calls += 1
        assert self.calls < MAX_CALLS, "адаптер зациклился"
        op = request.op
        pending = self.inject.get(op)
        if pending:
            action = pending.pop(0)
            if action == "transport":
                raise TransportError("ConnectionRefusedError")
            if action == "restart":
                self.restart()
            else:
                return self._err(op, audit_id, action)
        if op == "ping":
            return self._reply(
                op,
                None,
                True,
                available=self.available,
                engine_version="web-executor-0.2.0",
                policy_versions=["web-policy/1"],
                stop_grace_s=self.grace,
                stand_id=self.stand,
                capacity_left=100,
            )
        if op == "admit":
            routes = getattr(request, "route_ids", None)
            self.admits.append(
                {"revision_id": getattr(request, "revision_id", None), "routes": routes}
            )
            return self._reply(op, None, True, admitted=True, reason=None, ticket_id=TICKET)
        if getattr(request, "instance", None) != self.instance:
            return self._err(op, audit_id, "INSTANCE_MISMATCH")
        assert audit_id is not None
        if op == "submit":
            if audit_id in self.jobs:
                state = self.jobs[audit_id]
                return self._reply(
                    op,
                    audit_id,
                    True,
                    audit_id=str(audit_id),
                    state=state,
                    duplicate=True,
                    tombstone=state == "STOPPED" and audit_id not in {a for _, a in self.submits},
                    ticket_id=None,
                )
            self.jobs[audit_id] = "RUNNING"
            self.submits.append((self.instance, audit_id))
            return self._reply(
                op,
                audit_id,
                True,
                audit_id=str(audit_id),
                state="RUNNING",
                duplicate=False,
                tombstone=False,
                ticket_id=TICKET,
            )
        if op == "stop":
            self.stops.append((self.instance, audit_id))
            if audit_id not in self.jobs:
                self.jobs[audit_id] = "STOPPED"
                return self._reply(
                    op, audit_id, True, audit_id=str(audit_id), state="STOPPED", tombstone=True
                )
            if self.jobs[audit_id] == "RUNNING":
                self.jobs[audit_id] = "STOPPING"
            state = self.jobs[audit_id]
            return self._reply(
                op, audit_id, True, audit_id=str(audit_id), state=state, tombstone=False
            )
        state = self.jobs.get(audit_id, "UNKNOWN")
        if op == "status":
            if state in ("RUNNING", "STOPPING") and self.unproven_at is not None:
                self.polls[audit_id] = self.polls.get(audit_id, 0) + 1
                if self.polls[audit_id] >= self.unproven_at:
                    self.jobs[audit_id] = state = "STOPPING"  # Q16: retire, не конечное
                    self.available = False
            elif state == "STOPPING":
                self.jobs[audit_id] = state = "STOPPED"
            elif state == "RUNNING":
                self.polls[audit_id] = self.polls.get(audit_id, 0) + 1
                if self.polls[audit_id] >= self.polls_to_finish:
                    self.jobs[audit_id] = state = self.final[0]
            return self._reply(op, audit_id, True, audit_id=str(audit_id), state=state)
        if state not in {s.value for s in TERMINAL}:
            return self._err(op, audit_id, "NOT_FINISHED")
        outcome, code, total, done = (
            self.final if state == self.final[0] else ("STOPPED", None, 2, 0)
        )
        return self._reply(
            op,
            audit_id,
            True,
            audit_id=str(audit_id),
            state=state,
            outcome=outcome,
            error_code=code,
            steps_total=total,
            steps_done=done,
            observations=summary(total) if outcome == "COMPLETED" else None,
        )


def summary(steps: int) -> dict[str, object]:
    """`result.observations` ред. 4 §8.1 (T-028 шаг 4): загрузка страниц — шаг 5 §15."""
    return {
        "format": "nulltrace-obs/1",
        "plan_digest": "sha256:" + "b" * 64,
        "engine_version": "web-executor-0.2.0",
        "zap_version": "2.17.1",
        "steps": steps,
        "findings": 0,
        "pages": 1,
        "digest": "sha256:" + "d" * 64,
    }


def make_job(stand: str = "catalog") -> WebExecutionJob:
    steps = tuple(
        WebJobStep(i + 1, PlanStepRole.ROUTE, rid, "GET", f"/{rid}", None)
        for i, rid in enumerate(("home", "about"))
    )
    return WebExecutionJob(
        audit_id=uuid.uuid4(),
        mode=AuditMode.BLACK_BOX,
        stand_id=stand,
        manifest_digest=DIGEST,
        plan_digest=PLAN,
        policy_version="web-policy/1",
        steps=steps,
        secret_slot=None,
    )


def adapter(fake: FakeV2, on_sleep: Callable[[], None] | None = None) -> SocketWebExecutor:
    clock = {"t": 0.0}

    def sleep(seconds: float) -> None:
        clock["t"] += seconds
        if on_sleep is not None:
            on_sleep()

    return SocketWebExecutor(fake, poll_interval_s=0.5, sleep=sleep, clock=lambda: clock["t"])


# --- выполнение -----------------------------------------------------------------------------------


def test_wire_job_contains_only_route_ids() -> None:
    job = make_job()
    wire = wire_job(job)
    assert wire.route_ids == ("home", "about") and wire.audit_id == job.audit_id
    assert wire.mode.value == "BLACK_BOX" and wire.secret_slot is None


def test_completed() -> None:
    fake = FakeV2()
    job = make_job()
    result = adapter(fake).execute(job, threading.Event())
    assert result.outcome is ExecutionOutcome.COMPLETED and result.error_code is None
    assert fake.submits == [(fake.instance, job.audit_id)]
    assert result.engine_version == "web-executor-0.2.0"


def test_stop_before_start_sends_nothing() -> None:
    fake = FakeV2()
    stop = threading.Event()
    stop.set()
    result = adapter(fake).execute(make_job(), stop)
    assert result.outcome is ExecutionOutcome.STOPPED
    assert fake.calls == 0


def test_executor_of_another_stand_is_not_addressed() -> None:
    fake = FakeV2(stand="helpdesk")
    result = adapter(fake).execute(make_job("catalog"), threading.Event())
    assert (result.outcome, result.error_code) == (
        ExecutionOutcome.FAILED,
        ErrorCode.EXECUTOR_START_FAILED,
    )
    assert fake.submits == []


@pytest.mark.parametrize(
    "code", ["AREA_UNCONFIRMED", "BUSY", "PLAN_MISMATCH", "ENGINE_UNAVAILABLE"]
)
def test_first_refusal_means_not_started(code: str) -> None:
    fake = FakeV2()
    fake.inject["submit"] = [code]
    result = adapter(fake).execute(make_job(), threading.Event())
    assert (result.outcome, result.error_code) == (
        ExecutionOutcome.FAILED,
        ErrorCode.EXECUTOR_START_FAILED,
    )
    assert fake.stops == []  # первая доставленная попытка: stop не нужен


def test_refusal_after_uncertain_submit_requires_stop() -> None:
    """Ответ на submit потерян, повтор отклонён: сначала stop и конечное состояние (PR #6)."""
    fake = FakeV2()
    fake.inject["submit"] = ["transport", "BUSY"]
    job = make_job()
    result = adapter(fake).execute(job, threading.Event())
    assert (result.outcome, result.error_code) == (
        ExecutionOutcome.FAILED,
        ErrorCode.EXECUTOR_START_FAILED,
    )
    assert fake.stops == [(fake.instance, job.audit_id)]  # «надгробие» до освобождения слота


def test_internal_then_duplicate_is_not_restarted() -> None:
    fake = FakeV2()
    job = make_job()

    def accept_then_internal(request: Request, aid: uuid.UUID | None) -> Reply:
        reply = fake(request, aid)
        if request.op == "submit" and len(fake.submits) == 1 and not hasattr(fake, "_lost"):
            fake._lost = True  # type: ignore[attr-defined]
            return fake._err("submit", aid, "INTERNAL")  # принято, ответ — INTERNAL (V2-05)
        return reply

    ex = SocketWebExecutor(accept_then_internal, sleep=lambda _s: None)
    result = ex.execute(job, threading.Event())
    assert result.outcome is ExecutionOutcome.COMPLETED
    assert len(fake.submits) == 1  # повтор — duplicate, повторного запуска нет


def test_transport_loss_while_running_keeps_waiting() -> None:
    fake = FakeV2(polls_to_finish=1)
    fake.inject["status"] = ["transport"] * 5
    result = adapter(fake).execute(make_job(), threading.Event())
    assert result.outcome is ExecutionOutcome.COMPLETED


def test_instance_change_interrupts_without_resubmit() -> None:
    fake = FakeV2(polls_to_finish=10)
    fake.inject["status"] = ["restart"]
    job = make_job()
    result = adapter(fake).execute(job, threading.Event())
    assert (result.outcome, result.error_code) == (
        ExecutionOutcome.FAILED,
        ErrorCode.AUDIT_INTERRUPTED,
    )
    assert len(fake.submits) == 1  # новому экземпляру задание не отправлено (C1)


def test_instance_change_waits_for_clean_new_instance() -> None:
    class Restarting(FakeV2):
        def restart(self) -> None:
            super().restart()
            self.available = False  # новый экземпляр ещё не готов

    fake = Restarting(polls_to_finish=10)
    fake.inject["status"] = ["restart"]
    sleeps = {"n": 0}

    def ready_after_three() -> None:
        sleeps["n"] += 1
        fake.available = sleeps["n"] >= 3

    result = adapter(fake, ready_after_three).execute(make_job(), threading.Event())
    assert result.error_code is ErrorCode.AUDIT_INTERRUPTED
    assert sleeps["n"] >= 3  # итог — только после available: true нового экземпляра (E1)


def test_stop_during_run() -> None:
    fake = FakeV2(polls_to_finish=100)
    stop = threading.Event()
    job = make_job()
    result = adapter(fake, stop.set).execute(job, stop)
    assert result.outcome is ExecutionOutcome.STOPPED
    assert fake.stops == [(fake.instance, job.audit_id)]


@pytest.mark.parametrize("refusal", ["BAD_REQUEST", "TOO_LARGE", "INTERNAL", "transport"])
def test_refused_stop_is_retried(refusal: str) -> None:
    """V2-12: отказ или неопределённый ответ на `stop` — не принятие: `stop` повторяется."""
    fake = FakeV2(polls_to_finish=100)
    fake.inject["stop"] = [refusal]
    stop = threading.Event()
    job = make_job()
    result = adapter(fake, stop.set).execute(job, stop)
    assert result.outcome is ExecutionOutcome.STOPPED  # не COMPLETED после 100 опросов
    assert fake.stops == [(fake.instance, job.audit_id)]  # принят повторный stop
    assert fake.inject["stop"] == []  # первый stop получил отказ


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        ("TIMEOUT", ErrorCode.AUDIT_TIMEOUT),
        ("STEP_FAILED", ErrorCode.EXECUTOR_ERROR),
        ("AREA_CHANGED", ErrorCode.EXECUTOR_ERROR),
        ("INTERNAL", ErrorCode.EXECUTOR_ERROR),
        ("ANALYSIS_FAILED", ErrorCode.EXECUTOR_ERROR),  # T-028 ред. 4 §1; сопоставление — шаг 5
        ("LIMIT_EXCEEDED", ErrorCode.EXECUTOR_ERROR),
    ],
)
def test_failed_result_codes(code: str, expected: ErrorCode) -> None:
    fake = FakeV2(polls_to_finish=1)
    fake.final = ("FAILED", code, 2, 1)
    result = adapter(fake).execute(make_job(), threading.Event())
    assert (result.outcome, result.error_code) == (ExecutionOutcome.FAILED, expected)


# --- T-028 Q16: недоказанное прекращение -------------------------------------------------------


class HaltError(Exception):
    """Тест прерывает бесконечное (по D-017) ожидание адаптера."""


@pytest.mark.parametrize("stopped", [False, True])
def test_unproven_job_keeps_audit_running(stopped: bool) -> None:
    """Q16, D-017: задание исполнителя остаётся `STOPPING` (`result` — `NOT_FINISHED`) — адаптер
    не завершает аудит ни сам, ни после `stop`; повторной отправки задания нет."""
    fake = FakeV2(polls_to_finish=100)
    fake.unproven_at = 2
    stop = threading.Event()
    sleeps = {"n": 0}

    def tick() -> None:
        sleeps["n"] += 1
        if stopped and sleeps["n"] == 3:
            stop.set()
        if sleeps["n"] >= 40:
            raise HaltError

    job = make_job()
    with pytest.raises(HaltError):
        adapter(fake, tick).execute(job, stop)  # итога нет: аудит остаётся RUNNING
    assert fake.jobs[job.audit_id] == "STOPPING"
    assert len(fake.submits) == 1
    assert fake.stops == ([(fake.instance, job.audit_id)] if stopped else [])  # stop не повторяется


def test_unproven_executor_does_not_confirm_recovery() -> None:
    """Q16: recovery на том же экземпляре (`available: false`, задание `STOPPING`) — не
    подтверждение; `stop` не отправляется, аудит остаётся RUNNING."""
    fake = FakeV2(polls_to_finish=100)
    fake.unproven_at = 1
    job = make_job()
    ex = adapter(fake)
    fake.jobs[job.audit_id] = "RUNNING"
    fake.submits.append((fake.instance, job.audit_id))
    status = fake(Addressed("status", fake.instance, job.audit_id), job.audit_id)
    assert status.fields["state"] == "STOPPING" and fake.available is False
    assert not ex.confirm_not_running(job.audit_id, "catalog")
    assert fake.stops == []


def test_recovery_after_area_recreation() -> None:
    """Q16, D-017: восстановление — новый экземпляр после пересоздания области; подтверждение
    только после `available: true` (`area-zap-clear/1`), задание прежнего экземпляра ему
    неизвестно — «надгробие»."""
    fake = FakeV2()
    job = make_job()
    fake.jobs[job.audit_id] = "STOPPING"
    fake.available = False
    old = fake.instance
    fake.restart()  # пересоздание области: новый экземпляр с поднятым zap_unproven
    sleeps = {"n": 0}

    def cleared_after_three() -> None:
        sleeps["n"] += 1
        fake.available = sleeps["n"] >= 3

    assert adapter(fake, cleared_after_three).confirm_not_running(job.audit_id, "catalog")
    assert sleeps["n"] >= 3
    assert fake.stops == [(fake.instance, job.audit_id)] and fake.instance != old
    assert fake.jobs[job.audit_id] == "STOPPED" and fake.submits == []


# --- допуск, grace, recovery ----------------------------------------------------------------------


def test_admit_sends_revision_and_routes() -> None:
    fake = FakeV2()
    rev = uuid.uuid4()
    result = adapter(fake).admit(AdmitRequest(rev, "catalog", DIGEST, "web-policy/1", ("home",)))
    assert result.admitted and result.reason is None
    assert fake.admits == [{"revision_id": rev, "routes": ("home",)}]


def test_admit_without_answer_is_refusal() -> None:
    fake = FakeV2()
    fake.inject["admit"] = ["transport"]
    result = adapter(fake).admit(AdmitRequest(uuid.uuid4(), "catalog", DIGEST, "web-policy/1", ()))
    assert (result.admitted, result.reason) == (False, "EXECUTOR_UNAVAILABLE")


def test_grace_from_last_valid_ping() -> None:
    fake = FakeV2()
    ex = adapter(fake)
    assert ex.stop_grace_s == DEFAULT_GRACE_S  # без ping — 10 с
    assert ex.available()
    assert ex.stop_grace_s == 7
    fake.inject["ping"] = ["transport"]
    assert not ex.available()
    assert ex.stop_grace_s == 7  # последнее валидное значение


def test_confirm_not_running_tombstone() -> None:
    fake = FakeV2()
    aid = uuid.uuid4()
    assert adapter(fake).confirm_not_running(aid, "catalog")
    assert fake.jobs[aid] == "STOPPED"  # «надгробие»: поздний submit не запустится


def test_confirm_not_running_other_stand_is_not_proof() -> None:
    fake = FakeV2(stand="helpdesk")
    assert not adapter(fake).confirm_not_running(uuid.uuid4(), "catalog")
    assert fake.stops == []


def test_confirm_not_running_unavailable_until_grace() -> None:
    fake = FakeV2()
    fake.available = False
    assert not adapter(fake).confirm_not_running(uuid.uuid4(), "catalog")


# --- ExecutorRouter -------------------------------------------------------------------------------


def test_router_foreign_types_and_grace() -> None:
    web = UnavailableWebExecutor()
    lab = UnavailableExecutor()
    assert ExecutorRouter("web", lab, web).foreign(TargetType.TRAINING_LAB)
    assert not ExecutorRouter("web", lab, web).foreign(TargetType.WEB_APPLICATION)
    assert ExecutorRouter("lab", lab, web).foreign(TargetType.WEB_APPLICATION)
    assert not ExecutorRouter("unavailable", lab, web).foreign(TargetType.TRAINING_LAB)
    sock = SocketWebExecutor(FakeV2(), sleep=lambda _s: None)
    assert ExecutorRouter("web", lab, sock).stop_grace_s == DEFAULT_GRACE_S
    with pytest.raises(ValueError, match="mode"):
        ExecutorRouter("both", lab, web)


def test_settings_web_mode() -> None:
    s = load_settings({"NULLTRACE_DATABASE_URL": "sqlite:///x.db", "NULLTRACE_EXECUTOR": "web"})
    assert s.executor == "web" and s.web_executor_socket == Path("/run/nulltrace-web/executor.sock")
    with pytest.raises(ValueError):
        load_settings({"NULLTRACE_DATABASE_URL": "sqlite:///x.db", "NULLTRACE_EXECUTOR": "zap"})


def test_web_mode_app_uses_socket_executor_and_no_lab(tmp_path: Path) -> None:
    from nulltrace.main import create_app

    url = f"sqlite:///{(tmp_path / 'db.sqlite').as_posix()}"
    app = create_app(
        Settings(database_url=url, executor="web", web_executor_socket=tmp_path / "none.sock")
    )
    runner = app.state.audit_service.runner
    assert isinstance(runner.web_executor, SocketWebExecutor)
    assert isinstance(runner.executor, UnavailableExecutor)
    assert not runner.web_executor.available()  # сокета нет — недоступен, без исключения
