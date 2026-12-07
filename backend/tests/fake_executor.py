"""Управляемый тестовый исполнитель (только для тестов; к сети не обращается).

Позволяет без длительных ожиданий проверить завершение, ошибку, тайм-аут, отмену и задержку
подтверждения остановки.
"""

from __future__ import annotations

import threading
import uuid
from dataclasses import dataclass, field

from nulltrace.audits.executor import ExecutionJob, ExecutionOutcome, ExecutionResult
from nulltrace.core.errors import ErrorCode

FAKE_ENGINE_VERSION = "fake-engine/1.0"


@dataclass
class FakeExecutor:
    is_available: bool = True
    # Что вернуть при штатном завершении (после finish.set()).
    outcome: ExecutionOutcome = ExecutionOutcome.COMPLETED
    error_code: ErrorCode | None = None
    result_engine_version: str = FAKE_ENGINE_VERSION
    raise_on_execute: bool = False
    # Подтверждение остановки задерживается, пока не выставлен ack_stop (если hold_stop=True).
    hold_stop: bool = False
    confirm_not_running_answer: bool = True
    grace_s: float = 2.0
    # Игнорировать смысл остановки: вернуть COMPLETED даже после запроса остановки (гонка).
    complete_on_stop: bool = False

    started: threading.Event = field(default_factory=threading.Event)
    finish: threading.Event = field(default_factory=threading.Event)
    ack_stop: threading.Event = field(default_factory=threading.Event)
    stop_seen: threading.Event = field(default_factory=threading.Event)
    jobs: list[ExecutionJob] = field(default_factory=list)
    confirms: list[uuid.UUID] = field(default_factory=list)  # вызовы confirm_not_running
    _lock: threading.Lock = field(default_factory=threading.Lock)

    @property
    def engine_version(self) -> str:
        return FAKE_ENGINE_VERSION

    @property
    def stop_grace_s(self) -> float:
        return self.grace_s

    def available(self) -> bool:
        return self.is_available

    def execute(self, job: ExecutionJob, stop: threading.Event) -> ExecutionResult:
        with self._lock:
            self.jobs.append(job)
        self.started.set()
        if self.raise_on_execute:
            raise RuntimeError("secret internal detail: /var/lib/sqlite password=hunter2")
        while True:
            if stop.wait(0.01):
                self.stop_seen.set()
                if self.hold_stop:
                    self.ack_stop.wait(10)
                if self.complete_on_stop:
                    return ExecutionResult(ExecutionOutcome.COMPLETED, self.result_engine_version)
                return ExecutionResult(ExecutionOutcome.STOPPED, self.result_engine_version)
            if self.finish.is_set():
                return ExecutionResult(self.outcome, self.result_engine_version, self.error_code)

    def confirm_not_running(self, audit_id: uuid.UUID) -> bool:
        with self._lock:
            self.confirms.append(audit_id)
        return self.confirm_not_running_answer

    @property
    def calls(self) -> int:
        with self._lock:
            return len(self.jobs)
