"""Ожидание печати `area-seal/1` движком (T-028 §28.7.14, GATE-I02): без действительной печати нет
`COMPLETED`; до неё состояние — RUNNING, слот занят. Печать — настоящий файл каталога."""

from __future__ import annotations

import os
import threading
import time
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from nulltrace_webcore import protocol as p
from nulltrace_webcore.seal import SealBinding, build_seal

from nulltrace_webexec.engine import (
    AreaBinding,
    EngineConfig,
    GateBinding,
    RunReport,
    Ticket,
    WebEngine,
)
from nulltrace_webexec.seal import AreaSeal
from tests.test_engine import ENGINE, TIMEOUT, FakeGate, make_job, op, page, rt, snap_for, submit

BOOT = "0b0b0b0b-1111-4222-8333-444444444444"
OTHER = "0c0c0c0c-1111-4222-8333-444444444444"


def dg(char: str) -> str:
    return "sha256:" + char * 64


class SealArea:
    """Каталог подтверждений, движок с настоящим `AreaSeal` и мгновенный прогон COMPLETED."""

    def __init__(self, directory: Path, wait_s: float = TIMEOUT) -> None:
        self.dir = directory
        self.instance = uuid.uuid4()
        self.runs: list[str] = []
        self.issued = int(time.time())
        ticket = Ticket(
            "a" * 32,
            "snapshot",
            gate=GateBinding("10.0.0.1", "10.0.0.2", BOOT, 8080, "02:42:0a:e7:28:12"),
            area=AreaBinding(dg("1"), dg("2"), dg("3"), self.issued),
        )
        gate = FakeGate()
        gate.current = ticket
        gate.replace = lambda: gate.consumed.clear()  # type: ignore[method-assign]
        seal = AreaSeal(
            directory,
            area="catalog",
            stand_id="catalog",
            instance=self.instance,
            engine_version=ENGINE,
            wait_s=wait_s,
            poll_s=0.01,
        )
        cfg = EngineConfig("catalog", ("web-policy/1",), ENGINE, 10, seal=seal)
        self.engine = WebEngine(cfg, gate, self.run, instance=self.instance)

    def run(
        self,
        job: p.Job,
        ticket: Ticket,
        stop: threading.Event,
        progress: Callable[[int, int], None],
    ) -> RunReport:
        self.runs.append(str(uuid.uuid4()))
        n = len(job.route_ids)
        return RunReport(p.State.COMPLETED, None, n, n, snap_for(job), self.runs[-1])

    def pending(self) -> dict[str, str] | None:
        value = rt(self.engine, p.SealPending()).fields["pending"]
        assert value is None or isinstance(value, dict)
        return value

    def start(self) -> tuple[p.Job, SealBinding]:
        job = make_job()
        assert submit(self.engine, job).fields["state"] == "RUNNING"
        deadline = time.monotonic() + TIMEOUT
        while (doc := self.pending()) is None:
            assert time.monotonic() < deadline
            time.sleep(0.005)
        return job, SealBinding(**doc)

    def publish(self, binding: SealBinding, reason: str | None = None, **times: int) -> None:
        now = int(time.time())
        kwargs: dict[str, Any] = {
            "observed_from_ms": (self.issued - 1) * 1000,
            "observed_to_ms": now * 1000,
            "issued_at": now,
            **times,
        }
        self.raw(build_seal(binding, reason=reason, **kwargs))

    def raw(self, data: bytes) -> None:
        tmp = self.dir / ".seal.tmp"
        tmp.write_bytes(data)
        os.replace(tmp, self.dir / "catalog.seal.json")

    def outcome(self, job: p.Job) -> tuple[Any, Any]:
        assert self.engine.wait_idle(TIMEOUT)
        res = op(self.engine, "result", job.audit_id).fields
        return res["outcome"], res["error_code"]


@pytest.fixture
def area(tmp_path: Path) -> SealArea:
    return SealArea(tmp_path)


REFUSED = ("FAILED", "AREA_CHANGED")


def test_valid_seal_publishes_completed(area: SealArea) -> None:
    job, binding = area.start()
    assert binding.audit_id == str(job.audit_id)
    assert (binding.run_id, binding.gate_boot) == (area.runs[-1], BOOT)
    assert binding.identity_digest == dg("3")
    area.publish(binding)
    assert area.outcome(job) == ("COMPLETED", None)
    assert area.pending() is None
    assert page(area.engine, job.audit_id, 0).ok


def test_awaiting_is_running_and_keeps_the_area(area: SealArea) -> None:
    """До печати: RUNNING, результата и наблюдений нет, область другому заданию не отдаётся."""
    job, binding = area.start()
    assert op(area.engine, "status", job.audit_id).fields["state"] == "RUNNING"
    assert op(area.engine, "result", job.audit_id).error is p.ErrorCode.NOT_FINISHED
    assert page(area.engine, job.audit_id, 0).error is p.ErrorCode.NOT_FINISHED
    assert submit(area.engine, make_job()).error is p.ErrorCode.BUSY
    assert rt(area.engine, p.Quiesced()).fields["quiesced"] is False
    area.publish(binding)
    assert area.outcome(job) == ("COMPLETED", None)


def test_missing_seal_forbids_completed(tmp_path: Path) -> None:
    area = SealArea(tmp_path, wait_s=0.2)
    job, binding = area.start()
    assert area.outcome(job) == REFUSED
    assert page(area.engine, job.audit_id, 0).error is p.ErrorCode.NO_OBSERVATIONS
    area.publish(binding)  # поздняя печать итог не меняет
    assert area.outcome(job) == REFUSED
    assert rt(area.engine, p.Ping()).fields["available"] is True  # не О6: слот свободен


def test_expired_seal_forbids_completed(area: SealArea) -> None:
    job, binding = area.start()
    then = int(time.time()) - 121
    area.issued = then - 60
    area.publish(binding, observed_to_ms=then * 1000, issued_at=then)
    assert area.outcome(job) == REFUSED


@pytest.mark.parametrize("field", sorted(p.SEAL_BINDING))
def test_any_mismatch_is_refused(area: SealArea, field: str) -> None:
    job, binding = area.start()
    rx = p.SEAL_BINDING[field]
    value = "helpdesk" if rx is p.ID_RE else OTHER if rx is p.UUID_RE else dg("9")
    area.publish(SealBinding(**{**binding.to_json(), field: value}))
    assert area.outcome(job) == REFUSED


def test_negative_seal_is_refused(area: SealArea) -> None:
    job, binding = area.start()
    area.publish(binding, reason="area-event")
    assert area.outcome(job) == REFUSED


@pytest.mark.parametrize("raw", [b"", b"{}", b"x" * 5000])
def test_garbage_is_refused(area: SealArea, raw: bytes) -> None:
    job, _ = area.start()
    area.raw(raw)
    assert area.outcome(job) == REFUSED


def test_observation_must_cover_the_ticket_and_the_result(area: SealArea) -> None:
    job, binding = area.start()
    late = (area.issued + 1) * 1000
    area.publish(binding, observed_from_ms=late, observed_to_ms=late, issued_at=area.issued + 1)
    assert area.outcome(job) == REFUSED
    (area.dir / "catalog.seal.json").unlink()
    job, binding = area.start()
    area.publish(binding, observed_to_ms=(int(time.time()) - 10) * 1000, observed_from_ms=1)
    assert area.outcome(job) == REFUSED


def test_seal_is_not_reusable(area: SealArea) -> None:
    """Печать прежнего задания для следующего — отказ, хотя билет и область те же."""
    job, binding = area.start()
    area.publish(binding)
    assert area.outcome(job) == ("COMPLETED", None)
    job2 = make_job()
    submit(area.engine, job2)
    assert area.outcome(job2) == REFUSED


@pytest.mark.parametrize("shutdown", [False, True])
def test_stop_while_awaiting_is_not_completed(area: SealArea, shutdown: bool) -> None:
    job, binding = area.start()
    if shutdown:
        area.engine.begin_shutdown()
    else:
        assert op(area.engine, "stop", job.audit_id).fields["state"] in ("STOPPING", "STOPPED")
    area.publish(binding)  # поздняя печать
    assert area.outcome(job) == ("STOPPED", None)
    assert area.pending() is None


def test_stop_racing_with_a_valid_seal_is_not_completed(area: SealArea) -> None:
    """Остановка после принятия печати, но до публикации — STOPPED."""
    accept = area.engine._config.seal
    entered, leave = threading.Event(), threading.Event()

    def slow(*args: Any) -> bool:
        ok = accept(*args)
        entered.set()
        leave.wait(TIMEOUT)
        return ok

    area.engine._config.seal = slow
    job, binding = area.start()
    area.publish(binding)
    assert entered.wait(TIMEOUT)
    op(area.engine, "stop", job.audit_id)
    leave.set()
    assert area.outcome(job) == ("STOPPED", None)


def test_restart_forgets_the_job(area: SealArea, tmp_path: Path) -> None:
    """Новый экземпляр: прежнее задание неизвестно, прежняя печать ему не подходит."""
    job, binding = area.start()
    fresh = SealArea(tmp_path)
    area.publish(binding)
    assert op(fresh.engine, "status", job.audit_id).fields["state"] == "UNKNOWN"
    submit(fresh.engine, job)
    assert fresh.outcome(job) == REFUSED


def test_default_config_and_seal_error_are_fail_closed(area: SealArea) -> None:
    def broken(*_: Any) -> bool:
        raise RuntimeError("x")

    for seal in (EngineConfig("catalog", (), ENGINE, 10).seal, broken):
        area.engine._config.seal = seal
        job = make_job()
        submit(area.engine, job)
        assert area.outcome(job) == REFUSED


def test_seal_budget_is_separate() -> None:
    from nulltrace_webexec.runner import RunnerLimits
    from nulltrace_webexec.seal import S_SEAL_S

    assert (RunnerLimits().total_timeout_s, S_SEAL_S) == (900.0, 120.0)
