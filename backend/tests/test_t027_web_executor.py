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
from nulltrace_webcore import observations as obs
from nulltrace_webcore.protocol import (
    IO_TIMEOUT_S,
    TERMINAL,
    Addressed,
    FrameError,
    Ping,
    Reply,
    Request,
    decode_reply,
)
from nulltrace_webcore.transport import TransportError

from nulltrace.audits.executor import ExecutionOutcome, UnavailableExecutor, WebSnapshot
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
from nulltrace.web.socket_executor import (
    DEFAULT_GRACE_S,
    SocketWebExecutor,
    socket_call,
    wire_job,
)

DIGEST = "sha256:" + "a" * 64
PLAN = "sha256:" + "b" * 64
TICKET = "c" * 32
MAX_CALLS = 500
ENGINE = "web-executor-0.2.0"
ROUTES = (("home", "GET", "/home"), ("about", "GET", "/about"))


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
        self.stop_ops: list[str] = []  # "stop" | "revoke" (T-030 §4)
        self.session: str | None = None  # `result.session_state`
        self.sticky_stop = 0  # сколько опросов задание остаётся STOPPING
        self.admits: list[dict[str, Any]] = []
        self.inject: dict[str, list[str]] = {}  # op → ["transport" | "<КОД>" | "restart"]
        # T-028 Q16: прекращение не доказано — задание остаётся STOPPING, `available: false`
        self.unproven_at: int | None = None
        self.calls = 0
        # T-028 шаг 5: снимок наблюдений (ред. 4 §5) и подмены для негативных тестов
        self.routes: tuple[tuple[str, str, str], ...] = ROUTES  # шаги `S` снимка (план `make_job`)
        self.findings: list[dict[str, Any]] = []
        self.snapshots: dict[uuid.UUID, obs.Snapshot] = {}
        self.pages_of: Callable[[obs.Snapshot], list[list[Any]]] | None = None  # подмена страниц
        self.summary_patch: dict[str, Any] = {}
        self.page_patch: dict[str, Any] = {}
        self.on_page: Callable[[int], None] | None = None
        self.pages_served: list[tuple[uuid.UUID, int]] = []
        self.clock = {"t": 0.0}  # общие часы с адаптером (`adapter`)
        self.timeouts: list[tuple[float, float]] = []  # (момент вызова, timeout_s) запросов страниц
        self.delays: list[tuple[float, bool]] = []  # (длительность обмена, ответ есть)

    def restart(self) -> None:
        self.instance = uuid.uuid4()
        self.jobs.clear()
        self.polls.clear()

    def _reply(self, op: str, aid: uuid.UUID | None, ok: bool, **fields: Any) -> Reply:
        doc = {"v": 2, "ok": ok, "instance": str(self.instance), **fields}
        return decode_reply(op, json.dumps(doc).encode() + b"\n", aid)

    def _err(self, op: str, aid: uuid.UUID | None, code: str) -> Reply:
        return self._reply(op, aid, False, error=code)

    def __call__(
        self, request: Request, audit_id: uuid.UUID | None, timeout_s: float = IO_TIMEOUT_S
    ) -> Reply:
        self.calls += 1
        assert self.calls < MAX_CALLS, "адаптер зациклился"
        op = request.op
        if op == "observations":
            self.timeouts.append((self.clock["t"], timeout_s))
            if self.delays:  # WZB-01: обмен длится `delay`; транспорт обрывает его по `timeout_s`
                delay, answers = self.delays.pop(0)
                self.clock["t"] += min(delay, timeout_s)
                if delay > timeout_s or not answers:
                    raise TransportError("TimeoutError" if delay > timeout_s else "Refused")
        pending = self.inject.get(op)
        if pending:
            action = pending.pop(0)
            if action == "transport":
                raise TransportError("ConnectionRefusedError")
            if action == "frame":
                raise FrameError("frame: BAD_REQUEST")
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
        if op == "observations":
            return self._observations(getattr(request, "page", -1), audit_id)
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
        if op in ("stop", "revoke"):
            self.stops.append((self.instance, audit_id))
            self.stop_ops.append(op)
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
            elif state == "STOPPING" and self.sticky_stop > 0:
                self.sticky_stop -= 1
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
            observations=self._summary(audit_id) if outcome == "COMPLETED" else None,
            session_state=self.session,
        )

    def snapshot(self, aid: uuid.UUID) -> obs.Snapshot:
        if aid not in self.snapshots:
            steps = [
                obs.step_item(i, rid, m, tp, 200, None)
                for i, (rid, m, tp) in enumerate(self.routes)
            ]
            self.snapshots[aid] = obs.build(obs.Header(aid, PLAN, ENGINE), steps, self.findings)
        return self.snapshots[aid]

    def _summary(self, aid: uuid.UUID) -> dict[str, Any]:
        return {**self.snapshot(aid).summary(), **self.summary_patch}

    def pages(self, aid: uuid.UUID) -> list[list[Any]]:
        snap = self.snapshot(aid)
        if self.pages_of is not None:
            return self.pages_of(snap)
        return [json.loads(snap.page_json(p)) for p in range(len(snap.pages))]

    def _observations(self, page: int, aid: uuid.UUID | None) -> Reply:
        assert aid is not None
        self.pages_served.append((self.instance, page))
        state = self.jobs.get(aid)
        if state is None:
            return self._err("observations", aid, "NOT_FOUND")
        if state != "COMPLETED":
            return self._err("observations", aid, "NO_OBSERVATIONS")
        pages = self.pages(aid)
        if page >= len(pages):
            return self._err("observations", aid, "PAGE_OUT_OF_RANGE")
        doc = {
            "audit_id": str(aid),
            "page": page,
            "pages": len(pages),
            "digest": self.snapshot(aid).digest,
            "items": pages[page],
            **self.page_patch,
        }
        reply = self._reply("observations", aid, True, **doc)
        if self.on_page is not None:
            self.on_page(page)
        return reply


def make_job(stand: str = "catalog") -> WebExecutionJob:
    steps = tuple(
        WebJobStep(i + 1, PlanStepRole.ROUTE, rid, method, template, None)
        for i, (rid, method, template) in enumerate(ROUTES)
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
    clock = fake.clock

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

    def accept_then_internal(
        request: Request, aid: uuid.UUID | None, timeout_s: float = IO_TIMEOUT_S
    ) -> Reply:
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
        ("ANALYSIS_FAILED", ErrorCode.ANALYSIS_FAILED),  # T-028 ред. 4 §8.6
        ("LIMIT_EXCEEDED", ErrorCode.LIMIT_EXCEEDED),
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


# --- T-028 шаг 5 §15: загрузка и проверка снимка наблюдений (ред. 4 §6, §8) ----------------------


def finding(i: int, plugin: int) -> dict[str, Any]:
    return obs.finding_item(i, str(plugin), plugin, "LOW", "MEDIUM", 693)


def many(fake: FakeV2, count: int = 400) -> None:
    """Находки на несколько страниц (элемент `F` ≈ 70 байт: 400 — три страницы)."""
    fake.findings = [finding(n % 2, 10000 + n) for n in range(count)]


def run_completed(fake: FakeV2, stop: threading.Event | None = None) -> Any:
    return adapter(fake).execute(make_job(), stop or threading.Event())


def failed(result: Any) -> bool:
    return (result.outcome, result.error_code) == (
        ExecutionOutcome.FAILED,
        ErrorCode.ANALYSIS_FAILED,
    )


def test_snapshot_loaded_and_verified(caplog: pytest.LogCaptureFixture) -> None:
    """Страницы 0…P−1 по порядку, только адресату; в журнале — только сводка."""
    caplog.set_level("INFO", logger="nulltrace.web.socket_executor")
    fake = FakeV2()
    many(fake)
    fake.findings.append(dict(fake.findings[0]))  # Q19: точный повтор — тоже находка
    result = run_completed(fake)
    assert result.outcome is ExecutionOutcome.COMPLETED and result.error_code is None
    snap = next(iter(fake.snapshots.values()))
    assert len(snap.pages) == 3 and snap.findings == 401
    # T-029: результат несёт ровно проверенные байты снимка.
    assert isinstance(result.observations, WebSnapshot)
    assert result.observations.digest == snap.digest
    assert result.observations.items == tuple(data for page in snap.pages for data in page)
    assert fake.pages_served == [(fake.instance, p) for p in range(3)]
    assert "observations verified: steps 2, findings 401, pages 3" in caplog.text
    for leaked in ("/home", "/about", snap.digest.removeprefix("sha256:"), '"rid"'):
        assert leaked not in caplog.text


@pytest.mark.parametrize(
    "patch",
    [
        {"plan_digest": "sha256:" + "e" * 64},  # чужой план
        {"engine_version": "web-executor-9.9.9"},  # не `ping` адресата
        {"digest": "sha256:" + "f" * 64},  # digest сводки ≠ элементам
        {"findings": 1},  # счётчик ≠ элементам
        {"pages": 2},  # страниц больше, чем есть
    ],
)
def test_summary_binding_violation_is_analysis_failed(patch: dict[str, Any]) -> None:
    fake = FakeV2()
    fake.summary_patch = patch
    assert failed(run_completed(fake))


@pytest.mark.parametrize(
    "code",
    [
        "EXPIRED",
        "NOT_FOUND",
        "NO_OBSERVATIONS",
        "NOT_FINISHED",
        "PAGE_OUT_OF_RANGE",
        "BAD_REQUEST",
        "TOO_LARGE",
    ],
)
def test_page_refusal_is_analysis_failed(code: str) -> None:
    """Отказ операции после `COMPLETED` — снимок утрачен или недоступен, без повторов."""
    fake = FakeV2()
    fake.inject["observations"] = [code]
    assert failed(run_completed(fake))
    assert len(fake.pages_served) == 0  # отказ инъекцией: исполнитель страницу не выдавал


def test_instance_change_during_load_is_analysis_failed() -> None:
    """Смена экземпляра: ответ другого `instance` — `ANALYSIS_FAILED`, страница не повторяется."""
    fake = FakeV2()
    many(fake)
    fake.on_page = lambda page: fake.restart() if page == 0 else None
    assert failed(run_completed(fake))
    assert [p for _, p in fake.pages_served] == [0, 1]
    assert fake.pages_served[1][0] == fake.instance  # ответ уже нового экземпляра


def test_transport_loss_retries_same_page_same_instance() -> None:
    fake = FakeV2()
    many(fake)
    fake.inject["observations"] = ["transport", "frame", "INTERNAL", "transport"]
    result = run_completed(fake)
    assert result.outcome is ExecutionOutcome.COMPLETED
    assert fake.pages_served == [(fake.instance, p) for p in range(3)]
    assert fake.submits == [(fake.instance, fake.submits[0][1])]  # задание не отправлялось повторно


def test_load_deadline_is_analysis_failed() -> None:
    """Связь не восстановилась за 60 с — `ANALYSIS_FAILED`; повторов не больше срока/интервала."""
    fake = FakeV2()
    fake.inject["observations"] = ["transport"] * 400
    assert failed(run_completed(fake))
    left = len(fake.inject["observations"])
    assert 400 - left == 120  # попытки в моменты 0; 0,5; …; 59,5 с (срок 60 с, интервал 0,5 с)


def _move_last(snap: obs.Snapshot) -> list[list[Any]]:
    """Последний элемент страницы 0 — на страницу 1: digest и порядок те же, разбиение не жадное."""
    pages = [json.loads(snap.page_json(p)) for p in range(len(snap.pages))]
    pages[1].insert(0, pages[0].pop())
    return pages


def _swap(snap: obs.Snapshot) -> list[list[Any]]:
    pages = [json.loads(snap.page_json(p)) for p in range(len(snap.pages))]
    return [pages[1], pages[0], *pages[2:]]


def _tamper_status(snap: obs.Snapshot) -> list[list[Any]]:
    pages = [json.loads(snap.page_json(p)) for p in range(len(snap.pages))]
    pages[0][0]["s"] = 201  # допустимое значение схемы, но иные байты — digest
    return pages


def _drop_finding(snap: obs.Snapshot) -> list[list[Any]]:
    pages = [json.loads(snap.page_json(p)) for p in range(len(snap.pages))]
    pages[-1].pop()
    return pages


@pytest.mark.parametrize(
    "pages_of",
    [
        pytest.param(_move_last, id="not-greedy"),
        pytest.param(_swap, id="pages-swapped"),
        pytest.param(_tamper_status, id="item-changed"),
        pytest.param(_drop_finding, id="finding-dropped"),
    ],
)
def test_substituted_pages_are_analysis_failed(
    pages_of: Callable[[obs.Snapshot], list[list[Any]]],
) -> None:
    fake = FakeV2()
    many(fake)
    fake.pages_of = pages_of
    assert failed(run_completed(fake))


@pytest.mark.parametrize(
    "patch",
    [
        pytest.param({"page": 1}, id="other-page-number"),
        pytest.param({"digest": "sha256:" + "f" * 64}, id="other-digest"),
        pytest.param({"pages": 4}, id="other-pages"),
    ],
)
def test_page_binding_violation_is_analysis_failed(patch: dict[str, Any]) -> None:
    fake = FakeV2()
    many(fake)
    fake.page_patch = patch
    assert failed(run_completed(fake))


def test_page_schema_violation_is_analysis_failed_without_retry() -> None:
    """Полный кадр с элементом вне схемы ред. 4 §2 — нарушение, а не сбой обмена: без повтора."""
    fake = FakeV2()

    def extra_key(snap: obs.Snapshot) -> list[list[Any]]:
        return [[{**json.loads(snap.page_json(0))[0], "path": "/items/7"}]]

    fake.pages_of = extra_key
    assert failed(run_completed(fake))
    assert len(fake.pages_served) == 1


@pytest.mark.parametrize(
    "routes",
    [
        pytest.param((("home", "GET", "/home"), ("other", "GET", "/about")), id="route-id"),
        pytest.param((("home", "GET", "/home"), ("about", "HEAD", "/about")), id="method"),
        pytest.param((("home", "GET", "/home"), ("about", "GET", "/{id:int}")), id="template"),
        pytest.param((("about", "GET", "/about"), ("home", "GET", "/home")), id="order"),
    ],
)
def test_consistent_digest_with_other_plan_is_analysis_failed(
    routes: tuple[tuple[str, str, str], ...],
) -> None:
    """Снимок самосогласован (digest совпадает с элементами), но `S` не соответствует сохранённому
    плану — не принимается по одному digest."""
    fake = FakeV2()
    fake.routes = routes
    assert failed(run_completed(fake))
    snap = next(iter(fake.snapshots.values()))
    assert len(fake.pages_served) == len(snap.pages)  # загружено полностью, отказ — семантика


def test_stop_during_load_discards_and_is_stopped() -> None:
    """§8.5: остановка — до следующего запроса страницы; `stop` исполнителю не отправляется."""
    fake = FakeV2()
    many(fake)
    stop = threading.Event()
    fake.on_page = lambda page: stop.set() if page == 1 else None
    result = run_completed(fake, stop)
    assert (result.outcome, result.error_code) == (ExecutionOutcome.STOPPED, None)
    assert [p for _, p in fake.pages_served] == [0, 1]
    assert fake.stops == []


def test_stop_during_retry_is_stopped() -> None:
    fake = FakeV2()
    stop = threading.Event()
    fake.inject["observations"] = ["transport"] * 10
    result = adapter(
        fake,
        on_sleep=lambda: (
            stop.set() if fake.pages_served == [] and len(fake.inject["observations"]) < 8 else None
        ),
    ).execute(make_job(), stop)
    assert result.outcome is ExecutionOutcome.STOPPED
    assert fake.pages_served == []


# --- WZB-01: абсолютный срок загрузки; WZB-02: остановка в конце загрузки ------------------------


def test_last_attempt_with_small_remainder_does_not_exceed_load_deadline() -> None:
    """Каждая попытка получает `timeout_s = min(IO_TIMEOUT_S, остаток)`: после 39 быстрых отказов
    (1 с + интервал 0,5 с) остаток 1,5 с; медленный ответ (3 с) обрывается транспортом по сроку —
    загрузка заканчивается ровно в момент срока, ответ после срока не принимается."""
    fake = FakeV2()
    fake.delays = [(1.0, False)] * 39 + [(3.0, True)]
    result = run_completed(fake)
    assert failed(result)
    start = fake.timeouts[0][0]
    assert [t for _, t in fake.timeouts] == [
        min(IO_TIMEOUT_S, start + 60.0 - at) for at, _ in fake.timeouts
    ]
    assert fake.timeouts[-1] == (start + 58.5, 1.5)  # последняя попытка — с остатком срока
    assert all(at + t <= start + 60.0 for at, t in fake.timeouts)
    assert fake.clock["t"] == start + 60.0 and len(fake.timeouts) == 40 and fake.pages_served == []


def test_answer_received_after_deadline_is_not_accepted() -> None:
    """Ответ готов ровно к сроку — исполнитель страницу выдал, но адаптер её не принимает."""
    fake = FakeV2()
    fake.delays = [(1.0, False)] * 39 + [(1.5, True)]
    assert failed(run_completed(fake))
    assert fake.pages_served and fake.clock["t"] == fake.timeouts[0][0] + 60.0


def test_socket_call_passes_timeout_to_transport(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[float] = []

    def fake_call(path: Path, request: Request, aid: Any, timeout_s: float = 0) -> Reply:
        seen.append(timeout_s)
        raise TransportError("x")

    monkeypatch.setattr("nulltrace.web.socket_executor.transport.call", fake_call)
    call = socket_call(Path("/nonexistent"))
    for args in ((), (1.25,)):
        with pytest.raises(TransportError):
            call(Ping(), None, *args)
    assert seen == [IO_TIMEOUT_S, 1.25]


@pytest.mark.parametrize("pages", [1, 3])
def test_stop_during_last_page_is_stopped(pages: int) -> None:
    """WZB-02: сигнал остановки во время передачи последней страницы — `STOPPED`, загруженное
    отбрасывается, `stop` исполнителю не отправляется."""
    fake = FakeV2()
    if pages == 3:
        many(fake)
    stop = threading.Event()
    fake.on_page = lambda page: stop.set() if page == pages - 1 else None
    result = run_completed(fake, stop)
    assert (result.outcome, result.error_code) == (ExecutionOutcome.STOPPED, None)
    assert [p for _, p in fake.pages_served] == list(range(pages))
    assert fake.stops == []


def test_stop_before_completed_return_is_stopped(monkeypatch: pytest.MonkeyPatch) -> None:
    """WZB-02: остановка во время проверки (после всех страниц) — `STOPPED`, не `COMPLETED`."""
    fake = FakeV2()
    stop = threading.Event()
    verify = obs.verify

    def verify_then_stop(*args: Any) -> Any:
        items = verify(*args)
        stop.set()
        return items

    monkeypatch.setattr("nulltrace.web.socket_executor.obs.verify", verify_then_stop)
    result = run_completed(fake, stop)
    assert (result.outcome, result.error_code) == (ExecutionOutcome.STOPPED, None)
    assert fake.stops == []
