"""Таблица заданий и конечный автомат web-executor (контракт v2 §4, §6, §11.1).

- Одна блокировка `_lock`: решение по `submit` (пп. 3–7 §4), создание записи и запуск потока —
  атомарно (п. 8); `stop` атомарен. Сетевые операции под блокировкой не выполняются.
- Записи (задания и «надгробия») в пределах экземпляра **не вытесняются**: при заполнении новый
  `submit` и `stop` неизвестного `audit_id` — `CAPACITY_EXHAUSTED` без изменения состояния;
  операции над известными записями работают.
- Пп. 5–6 (проверка задания по манифесту, политика, подтверждение области, билет) выполняет `Gate`
  в два шага: `check` без побочных эффектов, затем `commit` (потребление билета) — только если
  задание действительно запускается, в той же критической секции.
"""

from __future__ import annotations

import logging
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Protocol

from nulltrace_webcore.protocol import (
    MAX_RECORDS,
    TERMINAL,
    Admit,
    ErrorCode,
    Job,
    Ping,
    ProtocolError,
    Request,
    ResultError,
    State,
    Submit,
)

log = logging.getLogger("nulltrace_webexec.engine")


@dataclass(frozen=True, slots=True)
class RunReport:
    """Итог `Runner`: `COMPLETED` или `FAILED` (остановку учитывает движок)."""

    state: State
    error: ResultError | None
    steps_total: int
    steps_done: int


# Прогон задания: (задание, событие остановки, отчёт о ходе (done, total)) → итог. Выполняется в
# отдельном потоке без блокировки движка; обязан завершиться вскоре после выставления остановки.
Runner = Callable[[Job, threading.Event, Callable[[int, int], None]], RunReport]


class Gate(Protocol):
    """Пп. 5–6 §4 и `admit`. Вызывается под блокировкой движка; сетевых операций не выполняет."""

    def check(self, job: Job) -> ErrorCode | None:
        """Причина отказа или `None`; без побочных эффектов."""

    def commit(self, job: Job) -> str:
        """Потребить билет исполнения (вызывается только при запуске); возвращает `ticket_id`."""

    def admit(self, request: Admit) -> tuple[ErrorCode | None, str | None]:
        """(причина отказа или `None`, `ticket_id` или `None`)."""


class ClosedGate:
    """Закрытый по умолчанию шлюз: пока проверка области и билеты не подключены, всё отклоняется."""

    def check(self, job: Job) -> ErrorCode | None:
        return ErrorCode.AREA_UNCONFIRMED

    def commit(self, job: Job) -> str:  # pragma: no cover - `check` всегда отказывает
        raise AssertionError("closed gate")

    def admit(self, request: Admit) -> tuple[ErrorCode | None, str | None]:
        return ErrorCode.AREA_UNCONFIRMED, None


@dataclass(slots=True)
class Record:
    """Запись экземпляра. `digest is None` — «надгробие»: прогон не запускался и не запустится."""

    digest: str | None
    state: State
    steps_total: int = 0
    steps_done: int = 0
    error: ResultError | None = None
    stop: threading.Event | None = None
    thread: threading.Thread | None = None

    @property
    def tombstone(self) -> bool:
        return self.digest is None


@dataclass
class EngineConfig:
    stand_id: str
    policy_versions: tuple[str, ...]
    engine_version: str
    stop_grace_s: int
    max_records: int = MAX_RECORDS
    available: Callable[[], bool] = field(default=lambda: True)  # движок готов, сессия чиста (E1)


class WebEngine:
    def __init__(self, config: EngineConfig, gate: Gate, runner: Runner) -> None:
        self.instance = uuid.uuid4()
        self._config = config
        self._gate = gate
        self._runner = runner
        self._lock = threading.Lock()
        self._records: dict[uuid.UUID, Record] = {}
        self._active: uuid.UUID | None = None
        self._closing = False

    # --- операции ------------------------------------------------------------------------------

    def handle(self, request: Request) -> dict[str, Any]:
        """Поля ответа `ok: true`; отказ — `ProtocolError`. Адресованные операции — §11.1."""
        if isinstance(request, Ping):
            return self.ping()
        if isinstance(request, Admit):
            return self.admit(request)
        if request.instance != self.instance:
            raise ProtocolError(ErrorCode.INSTANCE_MISMATCH)  # ничего не делает (C1, §11.1)
        if isinstance(request, Submit):
            return self.submit(request.job)
        if request.op == "status":
            return self.status(request.audit_id)
        if request.op == "stop":
            return self.stop(request.audit_id)
        return self.result(request.audit_id)

    def ping(self) -> dict[str, Any]:
        with self._lock:
            available = not self._closing and self._config.available()  # как v1: занятость — BUSY
            left = self._config.max_records - len(self._records)
        return {
            "available": available,
            "engine_version": self._config.engine_version,
            "policy_versions": list(self._config.policy_versions),
            "stop_grace_s": self._config.stop_grace_s,
            "stand_id": self._config.stand_id,
            "capacity_left": left,
        }

    def admit(self, request: Admit) -> dict[str, Any]:
        with self._lock:
            if self._closing:
                raise ProtocolError(ErrorCode.SHUTTING_DOWN)
            reason, ticket = self._gate.admit(request)
        return {"admitted": reason is None, "reason": reason, "ticket_id": ticket}

    def submit(self, job: Job) -> dict[str, Any]:
        digest = job.digest
        with self._lock:
            known = self._records.get(job.audit_id)
            if known is not None:  # п. 3 §4: до занятости, готовности и проверок; запуска нет
                if known.tombstone:
                    return self._submit_reply(job.audit_id, known, duplicate=True)
                if known.digest != digest:
                    raise ProtocolError(ErrorCode.JOB_CONFLICT)
                return self._submit_reply(job.audit_id, known, duplicate=True)
            if self._closing:
                raise ProtocolError(ErrorCode.SHUTTING_DOWN)
            if len(self._records) >= self._config.max_records:
                raise ProtocolError(ErrorCode.CAPACITY_EXHAUSTED)
            reason = self._gate.check(job)
            if reason is not None:
                raise ProtocolError(reason)
            if self._active is not None:
                raise ProtocolError(ErrorCode.BUSY)
            if not self._config.available():
                raise ProtocolError(ErrorCode.ENGINE_UNAVAILABLE)
            ticket = self._gate.commit(job)
            record = Record(digest=digest, state=State.RUNNING, stop=threading.Event())
            record.thread = threading.Thread(
                target=self._run, args=(job, record), name=f"web-job-{job.audit_id}", daemon=True
            )
            self._records[job.audit_id] = record
            self._active = job.audit_id
            record.thread.start()
            log.info("job %s accepted", job.audit_id)
            return self._submit_reply(job.audit_id, record, duplicate=False, ticket=ticket)

    def status(self, audit_id: uuid.UUID) -> dict[str, Any]:
        with self._lock:
            record = self._records.get(audit_id)
            state = record.state if record is not None else State.UNKNOWN
        return {"audit_id": str(audit_id), "state": state.value}

    def stop(self, audit_id: uuid.UUID) -> dict[str, Any]:
        with self._lock:
            record = self._records.get(audit_id)
            if record is None:
                if len(self._records) >= self._config.max_records:
                    raise ProtocolError(ErrorCode.CAPACITY_EXHAUSTED)  # не подтверждение (§6)
                record = Record(digest=None, state=State.STOPPED)
                self._records[audit_id] = record
                log.info("job %s stop before submit (tombstone)", audit_id)
            elif record.state is State.RUNNING and record.stop is not None:
                record.state = State.STOPPING
                record.stop.set()
                log.info("job %s stop requested", audit_id)
            return {
                "audit_id": str(audit_id),
                "state": record.state.value,
                "tombstone": record.tombstone,
            }

    def result(self, audit_id: uuid.UUID) -> dict[str, Any]:
        with self._lock:
            record = self._records.get(audit_id)
            if record is None:
                return {
                    "audit_id": str(audit_id),
                    "state": State.UNKNOWN.value,
                    "outcome": None,
                    "error_code": None,
                    "steps_total": 0,
                    "steps_done": 0,
                }
            if record.state not in TERMINAL:
                raise ProtocolError(ErrorCode.NOT_FINISHED)
            return {
                "audit_id": str(audit_id),
                "state": record.state.value,
                "outcome": record.state.value,
                "error_code": record.error.value if record.error is not None else None,
                "steps_total": record.steps_total,
                "steps_done": record.steps_done,
            }

    # --- завершение работы ---------------------------------------------------------------------

    def begin_shutdown(self) -> None:
        """Прекратить приём заданий и остановить активный прогон."""
        with self._lock:
            self._closing = True
            for record in self._records.values():
                if record.state is State.RUNNING and record.stop is not None:
                    record.state = State.STOPPING
                    record.stop.set()

    def wait_idle(self, timeout_s: float) -> bool:
        """True — активного прогона нет (поток завершён); иначе False: слот не освобождается."""
        deadline = time.monotonic() + timeout_s
        while True:
            with self._lock:
                record = self._records.get(self._active) if self._active is not None else None
                thread = record.thread if record is not None else None
            if thread is None:
                return True
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            thread.join(remaining)

    # --- внутреннее ----------------------------------------------------------------------------

    def _submit_reply(
        self, audit_id: uuid.UUID, record: Record, duplicate: bool, ticket: str | None = None
    ) -> dict[str, Any]:
        return {
            "audit_id": str(audit_id),
            "state": record.state.value,
            "duplicate": duplicate,
            "tombstone": record.tombstone,
            "ticket_id": ticket,
        }

    def _run(self, job: Job, record: Record) -> None:
        stop = record.stop
        assert stop is not None  # noqa: S101 - запись задания всегда со событием остановки

        def progress(done: int, total: int) -> None:
            with self._lock:
                record.steps_done, record.steps_total = done, total

        try:
            report = self._runner(job, stop, progress)
        except Exception as exc:  # прогон не должен ронять исполнитель
            log.warning("job %s failed: %s", job.audit_id, type(exc).__name__)
            report = RunReport(State.FAILED, ResultError.INTERNAL, record.steps_total, 0)
        with self._lock:
            self._finalize(record, report, stop.is_set())
            if self._active == job.audit_id:
                self._active = None
        log.info("job %s finished: %s", job.audit_id, record.state.value)

    @staticmethod
    def _finalize(record: Record, report: RunReport, stopped: bool) -> None:
        """Конечное состояние (под `_lock`). COMPLETED — только при выполнении всех шагов."""
        total, done = report.steps_total, min(report.steps_done, report.steps_total)
        state, error = report.state, report.error
        if state is State.COMPLETED and not (total >= 1 and done == total):
            state, error = State.FAILED, ResultError.INTERNAL
        if state not in (State.COMPLETED, State.FAILED):
            state, error = State.FAILED, ResultError.INTERNAL
        if stopped and state is not State.FAILED:
            state, error = State.STOPPED, None
        if state is State.FAILED and error is None:
            error = ResultError.INTERNAL
        record.state, record.error = state, error
        record.steps_total, record.steps_done = total, done
        record.stop, record.thread = None, None  # освободить ресурсы завершённого прогона
