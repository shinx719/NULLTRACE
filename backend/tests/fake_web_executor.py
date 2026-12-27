"""Тестовый веб-исполнитель (T-026): допуск и выполнение без сети, синтетически.

Реальный веб-исполнитель — T-027. Этот класс реализует `WebAuditExecutor` только для тестов
контроля области: управляемый допуск, удержание задания, подтверждение остановки.
"""

from __future__ import annotations

import threading
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from nulltrace_webcore import observations as obs

from nulltrace.audits.executor import ExecutionOutcome, ExecutionResult, WebSnapshot
from nulltrace.db.models import PlanStepRole
from nulltrace.web.executor import AdmitRequest, AdmitResult, WebExecutionJob

FAKE_WEB_ENGINE = "fake-web-engine/1.0"


def snapshot_for(
    job: WebExecutionJob, findings: list[dict[str, Any]] | None = None, status: int = 200
) -> WebSnapshot:
    """Синтетический снимок `nulltrace-obs/1` по шагам `ROUTE` задания (как у исполнителя)."""
    steps = [
        obs.step_item(i, s.route_id or "", s.method, s.path_template, status, None)
        for i, s in enumerate(s for s in job.steps if s.role is PlanStepRole.ROUTE)
    ]
    header = obs.Header(job.audit_id, job.plan_digest, FAKE_WEB_ENGINE)
    built = obs.build(header, steps, findings or [])
    items = tuple(data for page in built.pages for data in page)
    return WebSnapshot(job.plan_digest, FAKE_WEB_ENGINE, obs.ZAP_VERSION, built.digest, items)


@dataclass
class FakeWebExecutor:
    is_available: bool = True
    admit_answer: bool = True
    outcome: ExecutionOutcome = ExecutionOutcome.COMPLETED
    hold_stop: bool = False  # подтверждение остановки ждёт ack_stop
    not_running: bool = True  # ответ confirm_not_running при восстановлении
    grace_s: float = 2.0
    # Снимок итога COMPLETED; None — исполнитель вернул итог без снимка.
    snapshot: Callable[[WebExecutionJob], WebSnapshot | None] = snapshot_for

    started: threading.Event = field(default_factory=threading.Event)
    finish: threading.Event = field(default_factory=threading.Event)
    ack_stop: threading.Event = field(default_factory=threading.Event)
    stop_seen: threading.Event = field(default_factory=threading.Event)
    admits: list[AdmitRequest] = field(default_factory=list)
    jobs: list[WebExecutionJob] = field(default_factory=list)
    confirms: list[uuid.UUID] = field(default_factory=list)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    @property
    def engine_version(self) -> str:
        return FAKE_WEB_ENGINE

    @property
    def stop_grace_s(self) -> float:
        return self.grace_s

    def available(self) -> bool:
        return self.is_available

    def admit(self, request: AdmitRequest) -> AdmitResult:
        with self._lock:
            self.admits.append(request)
        return AdmitResult(self.admit_answer, None if self.admit_answer else "STAND_MISMATCH")

    def execute(self, job: WebExecutionJob, stop: threading.Event) -> ExecutionResult:
        with self._lock:
            self.jobs.append(job)
        self.started.set()
        while True:
            if stop.wait(0.01):
                self.stop_seen.set()
                if self.hold_stop:
                    self.ack_stop.wait(10)
                return ExecutionResult(ExecutionOutcome.STOPPED, FAKE_WEB_ENGINE)
            if self.finish.is_set():
                done = self.outcome is ExecutionOutcome.COMPLETED
                return ExecutionResult(
                    self.outcome,
                    FAKE_WEB_ENGINE,
                    observations=self.snapshot(job) if done else None,
                )

    def confirm_not_running(self, audit_id: uuid.UUID, stand_id: str) -> bool:
        with self._lock:
            self.confirms.append(audit_id)
        return self.not_running
