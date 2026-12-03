"""Движок исполнителя: один активный прогон, идемпотентный приём заданий, подтверждаемая остановка.

- Задание с уже известным `audit_id` повторно не запускается: возвращается текущее состояние.
- Пока есть активный прогон, другие задания отклоняются (`BUSY`).
- Состояние отражает реальное выполнение: STOPPING — остановка запрошена, но поток прогона ещё
  работает; STOPPED/COMPLETED/FAILED — поток завершён (подтверждение).
- `instance_id` меняется при каждом старте процесса: так backend отличает «задание неизвестно этому
  экземпляру после перезапуска» (процесс прежнего экземпляра завершён, задание не выполняется).
- Учётные данные читаются из файла секрета только на время прогона GRAY_BOX и не журналируются
  (D-012).

Пассивный анализ ZAP (T-015, D-019), если анализатор настроен:

- Состояние ZAP считается **неопределённым** («грязным») при старте экземпляра, с начала каждого
  прогона и после любой неподтверждённой очистки. Пока оно неопределённо, движок не готов
  (`available: false`) и новые задания отклоняются (`ENGINE_UNAVAILABLE`). Перевести его в «чистое»
  может только фактически подтверждённая очистка (`maintain_once` или конец прогона). Перезапуск
  lab-runner сам по себе не подтверждает, что прежняя работа ZAP завершена.
- Прогон: подготовка пустой сессии → сценарий через прокси → ожидание пассивного анализа → сбор
  наблюдений с лимитами → очистка с подтверждением. Окончание HTTP-сценария — не окончание анализа.
- Остановка: сценарий прерывается, очередь анализа очищается, затем очистка с подтверждением.
- Различаются два исхода (ревью PR #7, E1; D-017 на участке lab-runner → ZAP):
  * очистка **подтверждена**, но анализ/остановка завершились ошибкой — прогон конечен
    (FAILED/ANALYSIS_FAILED, STOPPED, ...), слот освобождается;
  * очистка **не подтверждена** (ZAP недоступен, сессия не пуста) — прогон **не** переходит в
    конечное состояние: запись остаётся RUNNING/STOPPING с отложенным итогом, слот занят
    (`active_audit_id`), `available: false`. Только фактически подтверждённая очистка
    (`maintain_once`, в т. ч. из `wait_idle` при завершении работы) переводит прогон в конечное
    состояние. Успешным такой прогон не бывает.
- Сериализация (E2): все обращения к сессии ZAP — прогон (от подготовки до очистки) и
  обслуживание — выполняются под `_zap_lock`; обслуживание не ждёт блокировку, а пропускает такт.
  Результат проверки готовности применяется, только если с её начала не принято новое задание
  (`_epoch`): устаревший результат не перезаписывает состояние нового аудита.
"""

from __future__ import annotations

import logging
import re
import threading
import time
import uuid
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from lab_runner import ENGINE_VERSION, SCENARIO_ONLY_VERSION
from lab_runner.protocol import TERMINAL_STATES, ErrorCode, Job, JobState, ProtocolError
from lab_runner.results import Paged, paginate
from lab_runner.scenarios import SCENARIOS, HttpCall, ScenarioOutcome, run_scenario
from lab_runner.zap import AnalyzerError, LimitExceededError, ZapAnalyzer

_REASON_RE = re.compile(r"[a-z][a-z -]{0,63}")


def _reason(exc: Exception) -> str:
    """Причина сбоя анализатора для журнала: только фиксированные описания из `zap.py`
    (строчные латинские буквы), иначе — имя типа. Данные ответов ZAP в журнал не попадают."""
    text = exc.args[0] if exc.args and isinstance(exc.args[0], str) else ""
    return text if _REASON_RE.fullmatch(text) else type(exc).__name__


log = logging.getLogger("lab_runner.engine")

MAX_RECORDS = 1000
KEEP_OBSERVATIONS = 8  # наблюдения хранятся в памяти только для последних завершённых прогонов
PASSIVE_TIMEOUT_S = 120.0
CLEANUP_TIMEOUT_S = 30.0


@dataclass
class JobRecord:
    audit_id: uuid.UUID
    job: Job | None  # None — «надгробие»: stop пришёл раньше submit, прогон не запускался
    state: JobState = JobState.RUNNING
    stop: threading.Event = field(default_factory=threading.Event)
    outcome: ScenarioOutcome | None = None
    thread: threading.Thread | None = None
    engine_version: str = ""
    paged: Paged | None = None
    # Итог прогона, ожидающий подтверждённой очистки ZAP (E1): запись не конечна, слот занят.
    pending: ScenarioOutcome | None = None


class _CountingHttp:
    """Учитывает запросы сценария, на которые получен ответ (для сверки с сессией ZAP)."""

    def __init__(self, http: HttpCall) -> None:
        self._http = http
        self.sent: list[tuple[str, str]] = []

    def __call__(self, method: str, path: str, body: bytes | None) -> int:
        status = self._http(method, path, body)
        self.sent.append((method, path))
        return status


class LabEngine:
    def __init__(
        self,
        http_factory: Callable[[], HttpCall],
        credentials_loader: Callable[[], tuple[str, str] | None],
        step_delay_s: float = 0.0,
        analyzer: ZapAnalyzer | None = None,
        passive_timeout_s: float = PASSIVE_TIMEOUT_S,
        cleanup_timeout_s: float = CLEANUP_TIMEOUT_S,
    ) -> None:
        self.instance_id = str(uuid.uuid4())
        self._step_delay_s = step_delay_s
        self._http_factory = http_factory
        self._credentials_loader = credentials_loader
        self._analyzer = analyzer
        self._passive_timeout_s = passive_timeout_s
        self._cleanup_timeout_s = cleanup_timeout_s
        self._lock = threading.Lock()
        # Порядок блокировок: `_zap_lock` → `_lock` (не наоборот).
        self._zap_lock = threading.Lock()
        self._epoch = 0  # увеличивается при каждом принятом задании
        self._records: OrderedDict[uuid.UUID, JobRecord] = OrderedDict()
        self._active: uuid.UUID | None = None
        self._closing = False
        # Состояние ZAP неизвестно, пока очистка не подтверждена фактически.
        self._dirty = analyzer is not None
        self._ready = analyzer is None

    # --- готовность движка анализа -------------------------------------------------------------

    @property
    def analysis_ready(self) -> bool:
        with self._lock:
            return self._analyzer is None or (self._ready and not self._dirty)

    def maintain_once(self) -> bool:
        """Проверить готовность ZAP; при неопределённом состоянии — очистка с подтверждением.

        Если активный прогон ждёт подтверждённой очистки (E1), успешная очистка переводит его в
        конечное состояние и освобождает слот. Во время выполняющегося прогона ничего не делает.
        """
        analyzer = self._analyzer
        if analyzer is None:
            return True
        with self._lock:
            held = self._records.get(self._active) if self._active is not None else None
            if held is not None and held.pending is None:
                return False  # прогон выполняется: сессия ZAP принадлежит ему
            if self._closing and held is None:
                return False
            dirty = self._dirty
            epoch = self._epoch
        if not self._zap_lock.acquire(blocking=False):
            return False  # сессию ZAP сейчас использует прогон или другой вызов обслуживания
        try:
            cleaned = False
            try:
                if dirty:
                    analyzer.check_engine()
                    analyzer.cleanup()
                    cleaned = True
                ready = analyzer.ready()
            except AnalyzerError as exc:
                log.warning("analysis engine not ready: %s", _reason(exc))
                ready = False
            with self._lock:
                if self._epoch != epoch:
                    return False  # принято новое задание: результат проверки устарел
                if cleaned:
                    self._dirty = False
                    if (
                        held is not None
                        and held.pending is not None
                        and self._active == held.audit_id
                    ):
                        log.info("job %s: zap cleanup confirmed", held.audit_id)
                        self._finalize(held, held.pending, None, held.engine_version)
                self._ready = ready
                return self._ready and not self._dirty and self._active is None
        finally:
            self._zap_lock.release()

    def run_maintenance(self, interval_s: float, stop: threading.Event) -> None:
        while not stop.wait(interval_s):
            self.maintain_once()

    # --- запросы -------------------------------------------------------------------------------

    def ping(self) -> dict[str, object]:
        with self._lock:
            active = self._active
            available = not self._closing and (
                self._analyzer is None or (self._ready and not self._dirty)
            )
        return {
            "ok": True,
            "instance": self.instance_id,
            "engine_version": ENGINE_VERSION,
            "available": available,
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
            if self._analyzer is not None and (self._dirty or not self._ready):
                raise ProtocolError(ErrorCode.ENGINE_UNAVAILABLE)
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
            self._epoch += 1
            if self._analyzer is not None:
                self._dirty = True  # с начала прогона состояние ZAP занято данными этого аудита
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
                "engine_version": record.engine_version or self._fallback_version(),
                "scenario_version": record.job.scenario_version if record.job else "",
                "steps_total": out.steps_total,
                "steps_passed": out.steps_passed,
                "observations": record.paged.summary() if record.paged else None,
            }
            return reply

    def observations(self, audit_id: uuid.UUID, page: int) -> dict[str, object]:
        with self._lock:
            record = self._records.get(audit_id)
            if record is None:
                return self._unknown(audit_id)
            if record.state not in TERMINAL_STATES:
                raise ProtocolError(ErrorCode.NOT_FINISHED)
            paged = record.paged
            if paged is None or page >= len(paged.pages):
                raise ProtocolError(ErrorCode.BAD_REQUEST)
            reply = self._state_reply(record)
            reply["page"] = page
            reply["pages"] = len(paged.pages)
            reply["items"] = list(paged.pages[page])
            return reply

    def wait_idle(self, timeout: float) -> bool:
        """Дождаться, пока активного прогона не будет (поток завершён и очистка ZAP подтверждена).

        Прогон, ожидающий подтверждённой очистки, доводится здесь вызовами `maintain_once`
        (в т. ч. при завершении работы, когда фоновое обслуживание уже остановлено). Без
        подтверждения возвращает False: слот и межпроцессная блокировка не освобождаются (E1, D2).
        """
        deadline = time.monotonic() + timeout
        while True:
            with self._lock:
                record = self._records.get(self._active) if self._active is not None else None
                thread = record.thread if record is not None else None
                pending = record is not None and record.pending is not None
            if record is None:
                return True
            remaining = deadline - time.monotonic()
            if not pending and thread is not None and thread.is_alive():
                if remaining <= 0:
                    return False
                thread.join(remaining)
                continue
            if pending:
                self.maintain_once()
                with self._lock:
                    if self._active is None:
                        return True
            if remaining <= 0:
                return False
            time.sleep(min(0.2, remaining))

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

    def _fallback_version(self) -> str:
        return SCENARIO_ONLY_VERSION if self._analyzer is None else ENGINE_VERSION

    def _state_reply(self, record: JobRecord, duplicate: bool | None = None) -> dict[str, Any]:
        reply: dict[str, Any] = {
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
        kept = 0
        for rec in reversed(self._records.values()):
            if rec.paged is not None:
                kept += 1
                if kept > KEEP_OBSERVATIONS:
                    rec.paged = None

    def _run(self, record: JobRecord, credentials: tuple[str, str] | None) -> None:
        job = record.job
        if job is None:  # pragma: no cover - «надгробия» не запускаются
            return
        paged: Paged | None = None
        engine_version = ""
        cleaned = True
        try:
            if self._analyzer is None:
                outcome = self._scenario(job, record, credentials, self._http_factory())
            else:
                outcome, paged, engine_version, cleaned = self._analyzed_run(
                    job, record, credentials
                )
        except Exception as exc:  # прогон не должен ронять исполнитель
            log.warning("job %s failed: %s", record.audit_id, type(exc).__name__)
            outcome = ScenarioOutcome("FAILED", "EXECUTOR_ERROR", 0, 0)
            paged = None
            cleaned = self._analyzer is None  # очистка ZAP не подтверждена
        finally:
            credentials = None  # не держать учётные данные дольше прогона
        with self._lock:
            if not cleaned:
                # E1: остановка/очистка ZAP не подтверждена — прогон не конечен, слот занят.
                record.pending = outcome
                record.engine_version = engine_version
                self._dirty = True
                log.warning(
                    "job %s: zap cleanup not confirmed; job held until confirmed", record.audit_id
                )
                return
            self._finalize(record, outcome, paged, engine_version)

    def _finalize(
        self,
        record: JobRecord,
        outcome: ScenarioOutcome,
        paged: Paged | None,
        engine_version: str,
    ) -> None:
        """Перевести прогон в конечное состояние и освободить слот (вызывается под `_lock`)."""
        if record.stop.is_set() and outcome.outcome != "FAILED":
            outcome = ScenarioOutcome("STOPPED", None, outcome.steps_total, outcome.steps_passed)
        if outcome.outcome != "COMPLETED":
            paged = None  # частичные результаты не передаются
        record.pending = None
        record.outcome = outcome
        record.paged = paged
        record.engine_version = engine_version
        record.state = JobState(outcome.outcome)
        if self._active == record.audit_id:
            self._active = None
        self._evict()
        log.info(
            "job %s finished: %s %s", record.audit_id, outcome.outcome, outcome.error_code or ""
        )

    def _scenario(
        self,
        job: Job,
        record: JobRecord,
        credentials: tuple[str, str] | None,
        http: HttpCall,
    ) -> ScenarioOutcome:
        scenario = SCENARIOS[job.lab_profile_id]
        return run_scenario(scenario, job.mode, http, credentials, record.stop, self._step_delay_s)

    def _analyzed_run(
        self, job: Job, record: JobRecord, credentials: tuple[str, str] | None
    ) -> tuple[ScenarioOutcome, Paged | None, str, bool]:
        """Прогон с анализом под `_zap_lock`; последний элемент — подтверждена ли очистка."""
        with self._zap_lock:
            return self._analyzed_run_locked(job, record, credentials)

    def _analyzed_run_locked(
        self, job: Job, record: JobRecord, credentials: tuple[str, str] | None
    ) -> tuple[ScenarioOutcome, Paged | None, str, bool]:
        analyzer = self._analyzer
        assert analyzer is not None  # noqa: S101 - вызывается только с анализатором
        paged: Paged | None = None
        outcome = ScenarioOutcome("FAILED", "ANALYSIS_FAILED", 0, 0)
        engine_version = ""
        try:
            ctx = analyzer.prepare()
            engine_version = analyzer.engine_version
            http = _CountingHttp(self._http_factory())
            outcome = self._scenario(job, record, credentials, http)
            if (
                outcome.outcome == "COMPLETED"
                and not record.stop.is_set()
                and analyzer.wait_passive(record.stop, self._passive_timeout_s)
            ):
                paged = paginate(analyzer.collect(ctx, http.sent))
        except LimitExceededError:
            log.warning("job %s: analysis limit exceeded", record.audit_id)
            outcome = ScenarioOutcome(
                "FAILED", "LIMIT_EXCEEDED", outcome.steps_total, outcome.steps_passed
            )
        except AnalyzerError as exc:
            log.warning("job %s: analysis failed: %s", record.audit_id, _reason(exc))
            outcome = ScenarioOutcome(
                "FAILED", "ANALYSIS_FAILED", outcome.steps_total, outcome.steps_passed
            )
        cleaned = self._cleanup_confirmed(analyzer, record)
        if not cleaned:
            # Временные данные ZAP не удалены подтверждённо: успешным прогон быть не может.
            paged = None
            if outcome.outcome == "COMPLETED":
                outcome = ScenarioOutcome(
                    "FAILED", "ANALYSIS_FAILED", outcome.steps_total, outcome.steps_passed
                )
        if paged is None and outcome.outcome == "COMPLETED" and not record.stop.is_set():
            outcome = ScenarioOutcome(
                "FAILED", "ANALYSIS_FAILED", outcome.steps_total, outcome.steps_passed
            )
        return outcome, paged, engine_version, cleaned

    def _cleanup_confirmed(self, analyzer: ZapAnalyzer, record: JobRecord) -> bool:
        deadline = time.monotonic() + self._cleanup_timeout_s
        while True:
            try:
                analyzer.cleanup()
            except AnalyzerError as exc:
                log.warning("job %s: cleanup not confirmed: %s", record.audit_id, _reason(exc))
            else:
                with self._lock:
                    self._dirty = False
                return True
            with self._lock:
                closing = self._closing
            if closing or time.monotonic() >= deadline:
                return False  # состояние ZAP остаётся неопределённым (self._dirty)
            time.sleep(1.0)
