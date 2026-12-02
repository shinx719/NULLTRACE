"""Движок исполнителя: один активный прогон, идемпотентный приём заданий, подтверждаемая остановка.

- Задание с уже известным `audit_id` повторно не запускается: возвращается текущее состояние.
- Пока есть активный прогон, другие задания отклоняются (`BUSY`).
- Состояние отражает реальное выполнение: STOPPING — остановка запрошена, но поток прогона ещё
  работает; STOPPED/COMPLETED/FAILED — поток завершён (подтверждение).
- `instance_id` меняется при каждом старте процесса: так backend отличает «задание неизвестно этому
  экземпляру после перезапуска» (процесс прежнего экземпляра завершён, задание не выполняется).
- Учётные данные читаются из файла секрета только на время прогона GRAY_BOX и не журналируются
  (D-012).
"""

from __future__ import annotations

import logging
import threading
import uuid
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass, field

from lab_runner import ENGINE_VERSION
from lab_runner.protocol import TERMINAL_STATES, ErrorCode, Job, JobState, ProtocolError
from lab_runner.scenarios import SCENARIOS, HttpCall, ScenarioOutcome, run_scenario

log = logging.getLogger("lab_runner.engine")

MAX_RECORDS = 1000


@dataclass
class JobRecord:
    audit_id: uuid.UUID
    job: Job | None  # None — «надгробие»: stop пришёл раньше submit, прогон не запускался
    state: JobState = JobState.RUNNING
    stop: threading.Event = field(default_factory=threading.Event)
    outcome: ScenarioOutcome | None = None
    thread: threading.Thread | None = None


class LabEngine:
    def __init__(
        self,
        http_factory: Callable[[], HttpCall],
        credentials_loader: Callable[[], tuple[str, str] | None],
        step_delay_s: float = 0.0,
    ) -> None:
        self.instance_id = str(uuid.uuid4())
        self._step_delay_s = step_delay_s
        self._http_factory = http_factory
        self._credentials_loader = credentials_loader
        self._lock = threading.Lock()
        self._records: OrderedDict[uuid.UUID, JobRecord] = OrderedDict()
        self._active: uuid.UUID | None = None
        self._closing = False

    # --- запросы -------------------------------------------------------------------------------

    def ping(self) -> dict[str, object]:
        with self._lock:
            active = self._active
        return {
            "ok": True,
            "instance": self.instance_id,
            "engine_version": ENGINE_VERSION,
            "available": True,
            "active_audit_id": str(active) if active else None,
        }

    def submit(self, job: Job, instance: str | None) -> dict[str, object]:
        # C1: задание адресовано конкретному экземпляру. Неопределённый submit, отправленный
        # прежнему экземпляру, не выполнится в новом как новое задание.
        if instance != self.instance_id:
            raise ProtocolError(ErrorCode.INSTANCE_MISMATCH)
        scenario = SCENARIOS.get(job.lab_profile_id)
        if scenario is None:
            raise ProtocolError(ErrorCode.UNKNOWN_PROFILE)
        if scenario.version != job.scenario_version:
            raise ProtocolError(ErrorCode.SCENARIO_MISMATCH)
        with self._lock:
            existing = self._records.get(job.audit_id)
            if existing is not None:
                if existing.job is not None and existing.job != job:
                    raise ProtocolError(ErrorCode.BAD_REQUEST)
                return self._state_reply(existing, duplicate=True)  # в т. ч. «надгробие»
            if self._closing:
                raise ProtocolError(ErrorCode.SHUTTING_DOWN)
            if self._active is not None:
                raise ProtocolError(ErrorCode.BUSY)
            credentials: tuple[str, str] | None = None
            if job.mode == "GRAY_BOX":
                credentials = self._credentials_loader()
                if credentials is None:
                    raise ProtocolError(ErrorCode.CREDENTIALS_UNAVAILABLE)
            record = JobRecord(audit_id=job.audit_id, job=job)
            thread = threading.Thread(
                target=self._run,
                args=(record, credentials),
                name=f"lab-job-{job.audit_id}",
                daemon=True,
            )
            self._records[job.audit_id] = record
            self._evict()
            self._active = job.audit_id
            record.thread = thread
            thread.start()
            log.info("job %s accepted (%s)", job.audit_id, job.mode)
            return self._state_reply(record, duplicate=False)

    def _unknown(self, audit_id: uuid.UUID) -> dict[str, object]:
        return {
            "ok": True,
            "instance": self.instance_id,
            "audit_id": str(audit_id),
            "state": JobState.UNKNOWN.value,
        }

    def status(self, audit_id: uuid.UUID) -> dict[str, object]:
        with self._lock:
            record = self._records.get(audit_id)
            if record is None:
                return self._unknown(audit_id)
            return self._state_reply(record)

    def stop(self, audit_id: uuid.UUID) -> dict[str, object]:
        with self._lock:
            record = self._records.get(audit_id)
            if record is None:
                # «Надгробие»: прогон не запускался и уже не запустится в этом экземпляре —
                # запоздавший submit с этим audit_id вернёт duplicate/STOPPED (согласованность
                # принятия задания и отмены, C1).
                record = JobRecord(
                    audit_id=audit_id,
                    job=None,
                    state=JobState.STOPPED,
                    outcome=ScenarioOutcome("STOPPED", None, 0, 0),
                )
                self._records[audit_id] = record
                self._evict()
                log.info("job %s stop before submit (tombstone)", audit_id)
                return self._state_reply(record)
            if record.state is JobState.RUNNING:
                record.state = JobState.STOPPING
                record.stop.set()
                log.info("job %s stop requested", audit_id)
            return self._state_reply(record)

    def result(self, audit_id: uuid.UUID) -> dict[str, object]:
        with self._lock:
            record = self._records.get(audit_id)
            if record is None:
                return self._unknown(audit_id)
            if record.state not in TERMINAL_STATES or record.outcome is None:
                raise ProtocolError(ErrorCode.NOT_FINISHED)
            out = record.outcome
            reply = self._state_reply(record)
            reply["result"] = {
                "outcome": out.outcome,
                "error_code": out.error_code,
                "engine_version": ENGINE_VERSION,
                "scenario_version": record.job.scenario_version if record.job else "",
                "steps_total": out.steps_total,
                "steps_passed": out.steps_passed,
            }
            return reply

    def wait_idle(self, timeout: float) -> bool:
        with self._lock:
            active = self._records.get(self._active) if self._active else None
            thread = active.thread if active else None
        if thread is None:
            return True
        thread.join(timeout)
        return not thread.is_alive()

    def begin_shutdown(self) -> None:
        """Прекратить приём новых заданий (C2); остановить активный прогон."""
        with self._lock:
            self._closing = True
        self.stop_all()

    def stop_all(self) -> None:
        with self._lock:
            for record in self._records.values():
                if record.state is JobState.RUNNING:
                    record.state = JobState.STOPPING
                    record.stop.set()

    # --- внутреннее ----------------------------------------------------------------------------

    def _state_reply(self, record: JobRecord, duplicate: bool | None = None) -> dict[str, object]:
        reply: dict[str, object] = {
            "ok": True,
            "instance": self.instance_id,
            "audit_id": str(record.audit_id),
            "state": record.state.value,
        }
        if duplicate is not None:
            reply["duplicate"] = duplicate
        return reply

    def _evict(self) -> None:
        while len(self._records) > MAX_RECORDS:
            for key, rec in self._records.items():
                if rec.state in TERMINAL_STATES:
                    del self._records[key]
                    break
            else:
                return

    def _run(self, record: JobRecord, credentials: tuple[str, str] | None) -> None:
        job = record.job
        if job is None:  # pragma: no cover - «надгробия» не запускаются
            return
        try:
            scenario = SCENARIOS[job.lab_profile_id]
            outcome = run_scenario(
                scenario,
                job.mode,
                self._http_factory(),
                credentials,
                record.stop,
                self._step_delay_s,
            )
        except Exception as exc:  # прогон не должен ронять исполнитель
            log.warning("job %s failed: %s", record.audit_id, type(exc).__name__)
            outcome = ScenarioOutcome("FAILED", "EXECUTOR_ERROR", 0, 0)
        finally:
            credentials = None  # не держать учётные данные дольше прогона
        with self._lock:
            if record.stop.is_set() and outcome.outcome != "FAILED":
                outcome = ScenarioOutcome(
                    "STOPPED", None, outcome.steps_total, outcome.steps_passed
                )
            record.outcome = outcome
            record.state = JobState(outcome.outcome)
            if self._active == record.audit_id:
                self._active = None
        log.info(
            "job %s finished: %s %s", record.audit_id, outcome.outcome, outcome.error_code or ""
        )
