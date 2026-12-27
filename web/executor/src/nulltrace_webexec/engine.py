"""Таблица заданий и конечный автомат web-executor (контракт v2 §4, §6, §11.1).

- Одна блокировка `_lock`: решение по `submit` (пп. 3–7 §4), создание записи и запуск потока —
  атомарно (п. 8); `stop` атомарен. Сетевые операции под блокировкой не выполняются.
- Записи (задания и «надгробия») в пределах экземпляра **не вытесняются**: при заполнении новый
  `submit` и `stop` неизвестного `audit_id` — `CAPACITY_EXHAUSTED` без изменения состояния;
  операции над известными записями работают.
- Пп. 5–6 (проверка задания по манифесту, политика, подтверждение области, билет) выполняет `Gate`
  в два шага: `check` без побочных эффектов, затем `commit` (потребление билета) — только если
  задание действительно запускается, в той же критической секции.
- T-028 шаг 4 §15 (ред. 4 §5): `COMPLETED` публикуется только со снимком наблюдений, привязанным к
  заданию (аудит, план, версия движка); снимок неизменяем, хранится в памяти для последних
  `SNAPSHOTS_KEPT` заданий `COMPLETED`, страницы отдаются из сохранённых байтов. Более ранние —
  `EXPIRED`; запись задания и сводка `result.observations` остаются.
- T-028 Q16: исход `Unproven` (прекращение сетевых операций или очистка ZAP не доказаны) и
  исключение Runner — не итог: запись остаётся `STOPPING` (`result` — `NOT_FINISHED`), слот не
  освобождается до конца процесса, `ping.available: false`; восстановление — пересоздание области
  (новый экземпляр, `area-zap-clear/1`, D-017).
- T-028 §28.7.14 (GATE-I02): `COMPLETED` Runner — предварительный. Слот и состояние `RUNNING`
  сохраняются, пока `EngineConfig.seal` не подтвердит печать `area-seal/1` (внутренняя фаза
  ожидания, `seal_pending`); без неё — `FAILED/AREA_CHANGED`, при остановке — `STOPPED`.
"""

from __future__ import annotations

import logging
import threading
import time
import uuid
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Protocol

from nulltrace_webcore import observations as obs
from nulltrace_webcore.protocol import (
    MAX_RECORDS,
    TERMINAL,
    Admit,
    ErrorCode,
    Job,
    Mode,
    ObservationsPage,
    Ping,
    ProtocolError,
    Quiesced,
    RawJson,
    Request,
    ResultError,
    SealPending,
    SessionState,
    State,
    Submit,
)
from nulltrace_webcore.seal import SealBinding
from nulltrace_webcore.stopsignal import StopSignal

# Только для проверки типов: во время выполнения движок не зависит от модуля стенда (review #8).
if TYPE_CHECKING:
    from nulltrace_webexec.stand import VerifiedPlan

log = logging.getLogger("nulltrace_webexec.engine")

SNAPSHOTS_KEPT = 8  # ред. 4 §5: ≤ 8 × 64 × 12 КиБ в памяти


@dataclass(frozen=True, slots=True)
class RunReport:
    """Итог `Runner`: `COMPLETED`, `FAILED` или `STOPPED` (только после запрошенной остановки)."""

    state: State
    error: ResultError | None
    steps_total: int
    steps_done: int
    snapshot: obs.Snapshot | None = None  # только при COMPLETED (ред. 4 §5)
    # прогон gate: привязка печати (§28.7.14); в сравнении итогов не участвует (случайный)
    run_id: str | None = field(default=None, compare=False)
    session: SessionState | None = None  # T-030 §4: только GRAY_BOX и всегда у него


@dataclass(frozen=True, slots=True)
class Ticket:
    """Снимок допуска: `commit` потребляет именно его (не опубликованный позже билет), Runner
    получает этот же объект — проверенный план и адрес стенда без повторного чтения (review #7)."""

    ticket_id: str
    snapshot: str  # отпечаток проверенного содержимого билета
    stand_address: str | None = None  # ожидаемый IPv4 стенда из проверенного билета
    plan: VerifiedPlan | None = None  # проверенный шлюзом план (review #8: тип без цикла импорта)
    zap_address: str | None = None  # IPv4 web-zap из проверенного билета (T-028 §3)
    gate: GateBinding | None = None  # gate из проверенного `area-ticket/2` (T-028 §28.7.2)
    area: AreaBinding | None = None  # digest билета и подтверждения для печати (§28.7.14)


@dataclass(frozen=True, slots=True)
class AreaBinding:
    """Что из потреблённого билета обязана повторить печать `area-seal/1`."""

    ticket_digest: str
    attestation_digest: str
    identity_digest: str  # `fingerprint_digest` билета
    issued_at: int  # наблюдение области обязано начаться не позже выпуска билета


@dataclass(frozen=True, slots=True)
class GateBinding:
    """Привязка прогона к экземпляру gate из потреблённого билета `/2` (AG-01, AG-04, AG-06)."""

    ctl_address: str  # `ctl-net.gate` — управление, порт 3129
    proxy_address: str  # `zap-net.gate` — upstream-прокси web-zap, порт 3128
    boot: str  # `gate_boot`: каждый ответ управления обязан нести его
    stand_port: int  # порт стенда (= порт манифеста); цель gate — `stand_address:stand_port`
    stand_mac: str  # MAC стенда в `stand-net`: `peer_mac` каждого обмена


@dataclass(frozen=True, slots=True)
class Unproven:
    """T-028 Q16 (§4.4, §6, §8): прекращение сетевых операций прогона (обмен ZAP со стендом) или
    очистка ZAP не доказаны. Не итог: Runner возвращает его только после `retire()`; задание
    остаётся `STOPPING`, слот не освобождается. Полей состояния и кода нет — противоречивых
    сочетаний с `RunReport` не бывает."""

    steps_total: int
    steps_done: int


# Прогон задания: (задание, потреблённый снимок допуска, событие остановки, отчёт о ходе (done,
# total)) → `RunReport` или `Unproven`. Выполняется в отдельном потоке без блокировки движка;
# обязан завершиться вскоре после выставления остановки (без бесконечного ожидания). `RunReport` —
# только после завершения или подтверждённой отмены **всех** своих сетевых операций и закрытия
# ресурсов: после конечного состояния фоновых задач не остаётся (V2-07). Не доказано — `Unproven`;
# исключение Runner движок считает тем же (Q16 п. 9).
Runner = Callable[[Job, Ticket, threading.Event, Callable[[int, int], None]], RunReport | Unproven]


# Ожидание печати (§28.7.14): (задание, снимок допуска, предварительный COMPLETED, остановка,
# публикация привязки для `seal_pending`) → печать действительна. Вызывается в потоке прогона без
# блокировки движка; ограничено S_seal; остановка прерывает ожидание. Исключение — печати нет.
SealWait = Callable[
    [Job, Ticket, RunReport, threading.Event, Callable[[SealBinding], None]],
    bool,
]


class Gate(Protocol):
    """Пп. 5–6 §4 и `admit`. Вызывается под блокировкой движка; сетевых операций не выполняет."""

    def check(self, job: Job) -> ErrorCode | Ticket:
        """Причина отказа или снимок проверенного билета; без побочных эффектов."""

    def commit(self, job: Job, ticket: Ticket) -> ErrorCode | None:
        """Потребить **этот** снимок (только при запуске): повторно проверить срок и критические
        условия; `None` — потреблён, иначе причина отказа (запуска нет). Потреблённый или
        отклонённый билет повторно не используется."""

    def admit(self, request: Admit) -> tuple[ErrorCode | None, str | None]:
        """(причина отказа или `None`, `ticket_id` или `None`)."""


class ClosedGate:
    """Закрытый по умолчанию шлюз: пока проверка области и билеты не подключены, всё отклоняется."""

    def check(self, job: Job) -> ErrorCode | Ticket:
        return ErrorCode.AREA_UNCONFIRMED

    def commit(self, job: Job, ticket: Ticket) -> ErrorCode | None:  # pragma: no cover
        return ErrorCode.AREA_UNCONFIRMED  # `check` всегда отказывает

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
    stop: StopSignal | None = None
    thread: threading.Thread | None = None
    unproven: bool = False  # Q16: остановка не доказана — `STOPPING` до конца процесса
    summary: obs.Summary | None = None  # `result.observations` при COMPLETED (ред. 4 §8.1)
    gray: bool = False
    session: SessionState | None = None  # `result.session_state` (T-030 §4); BLACK_BOX — None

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
    # Движок готов, сессия чиста (E1); с T-028 — `ZapClearance.available` (§19.1): вызывается под
    # блокировкой движка, только чтение флага.
    available: Callable[[], bool] = field(default=lambda: True)
    # T-028 ZAP-09: `ZapClearance.quiesced` — под блокировкой движка, без обращения к ZAP; без него
    # подтверждения нет (fail-closed).
    quiesced: Callable[[], bool] = field(default=lambda: False)
    # T-028 Q16: `ZapClearance.retire` — окончательный `zap_unproven` (идемпотентно, без ZAP).
    retire: Callable[[], None] = field(default=lambda: None)
    # T-028 §28.7.14: печать области; без него COMPLETED не публикуется (fail-closed).
    seal: SealWait = field(default=lambda *_: False)


class WebEngine:
    def __init__(
        self,
        config: EngineConfig,
        gate: Gate,
        runner: Runner,
        instance: uuid.UUID | None = None,
    ) -> None:
        self.instance = instance or uuid.uuid4()  # новый при каждом запуске процесса (C1)
        self._config = config
        self._gate = gate
        self._runner = runner
        self._lock = threading.Lock()
        self._records: dict[uuid.UUID, Record] = {}
        self._active: uuid.UUID | None = None
        self._closing = False
        self._held = False  # Q16: слот удерживается записью `unproven`
        self._snapshots: OrderedDict[uuid.UUID, obs.Snapshot] = OrderedDict()
        self._sealing: SealBinding | None = None  # активный прогон ждёт печати (§28.7.14)

    # --- операции ------------------------------------------------------------------------------

    def handle(self, request: Request) -> dict[str, Any]:
        """Поля ответа `ok: true`; отказ — `ProtocolError`. Адресованные операции — §11.1."""
        if isinstance(request, Ping):
            return self.ping()
        if isinstance(request, Quiesced):
            return self.quiesced()
        if isinstance(request, SealPending):
            return self.seal_pending()
        if isinstance(request, Admit):
            return self.admit(request)
        if isinstance(request, ObservationsPage):  # ред. 4 §4: без `instance` в запросе
            return self.observations(request.audit_id, request.page)
        if request.instance != self.instance:
            raise ProtocolError(ErrorCode.INSTANCE_MISMATCH)  # ничего не делает (C1, §11.1)
        if isinstance(request, Submit):
            return self.submit(request.job)
        if request.op == "status":
            return self.status(request.audit_id)
        if request.op in ("stop", "revoke"):
            return self.stop(request.audit_id, revoke=request.op == "revoke")
        return self.result(request.audit_id)

    def ping(self) -> dict[str, Any]:
        with self._lock:
            # как v1: занятость — BUSY; Q16: удержанный слот — недоступен
            available = not self._closing and not self._held and self._config.available()
            left = self._config.max_records - len(self._records)
        return {
            "available": available,
            "engine_version": self._config.engine_version,
            "policy_versions": list(self._config.policy_versions),
            "stop_grace_s": self._config.stop_grace_s,
            "stand_id": self._config.stand_id,
            "capacity_left": left,
        }

    def quiesced(self) -> dict[str, Any]:
        """T-028 ZAP-09: под блокировкой движка — активного прогона нет и запуск невозможен, пока
        есть маркер области (`ZapClearance.quiesced`). `ping.available: false` этого не доказывает
        (флаг поднят `retire` при активном прогоне, завершение работы). Только чтение."""
        with self._lock:
            quiet = self._active is None and not self._held and self._config.quiesced()
            return {"quiesced": quiet}

    def seal_pending(self) -> dict[str, Any]:
        """T-028 §28.7.14: привязка печати, которой ждёт активный прогон, иначе null. Для хоста."""
        with self._lock:
            return {"pending": self._sealing.to_json() if self._sealing is not None else None}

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
            ticket = self._gate.check(job)
            if isinstance(ticket, ErrorCode):
                raise ProtocolError(ticket)
            if self._active is not None:  # билет не расходуется
                raise ProtocolError(ErrorCode.BUSY)
            if not self._config.available():
                raise ProtocolError(ErrorCode.ENGINE_UNAVAILABLE)
            reason = self._gate.commit(job, ticket)  # тот же снимок; срок — непосредственно здесь
            if reason is not None:
                raise ProtocolError(reason)
            record = Record(
                digest=digest,
                state=State.RUNNING,
                steps_total=expected_steps(job),
                stop=StopSignal(),
                gray=job.mode is Mode.GRAY_BOX,
            )
            record.thread = threading.Thread(
                target=self._run,
                args=(job, ticket, record),
                name=f"web-job-{job.audit_id}",
                daemon=True,
            )
            self._records[job.audit_id] = record
            self._active = job.audit_id
            try:
                record.thread.start()
            except Exception as exc:  # поток не создан: прогон доказанно не начинался (V2-05)
                log.error("job %s not started: %s", job.audit_id, type(exc).__name__)
                record.state, record.error = State.FAILED, ResultError.INTERNAL
                record.stop, record.thread = None, None
                self._active = None
                raise ProtocolError(ErrorCode.INTERNAL) from None  # запись FAILED: повтора нет
            log.info("job %s accepted", job.audit_id)
            return self._submit_reply(
                job.audit_id, record, duplicate=False, ticket=ticket.ticket_id
            )

    def status(self, audit_id: uuid.UUID) -> dict[str, Any]:
        with self._lock:
            record = self._records.get(audit_id)
            state = record.state if record is not None else State.UNKNOWN
        return {"audit_id": str(audit_id), "state": state.value}

    def stop(self, audit_id: uuid.UUID, *, revoke: bool = False) -> dict[str, Any]:
        """`revoke` (T-030 §4) — область отозвана: действует и на уже останавливаемый прогон,
        прерывая закрытие тестовой сессии."""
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
            if revoke and record.state is State.STOPPING and record.stop is not None:
                record.stop.revoke()
                log.info("job %s area revoked: no further requests", audit_id)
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
                    "observations": None,
                    "session_state": None,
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
                "observations": (
                    record.summary.to_json()
                    if record.state is State.COMPLETED and record.summary is not None
                    else None
                ),
                "session_state": record.session.value if record.session is not None else None,
            }

    def observations(self, audit_id: uuid.UUID, page: int) -> dict[str, Any]:
        """Ред. 4 §4: страница неизменяемого снимка — те же байты при каждом запросе, без ZAP."""
        with self._lock:
            record = self._records.get(audit_id)
            if record is None or record.tombstone:
                raise ProtocolError(ErrorCode.NOT_FOUND)
            if record.state not in TERMINAL:
                raise ProtocolError(ErrorCode.NOT_FINISHED)
            if record.state is not State.COMPLETED:
                raise ProtocolError(ErrorCode.NO_OBSERVATIONS)
            snapshot = self._snapshots.get(audit_id)
            if snapshot is None:
                raise ProtocolError(ErrorCode.EXPIRED)
        if page >= len(snapshot.pages):
            raise ProtocolError(ErrorCode.PAGE_OUT_OF_RANGE)
        return {
            "audit_id": str(audit_id),
            "page": page,
            "pages": len(snapshot.pages),
            "digest": snapshot.digest,
            "items": RawJson(snapshot.page_json(page)),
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

    def when_idle(self, action: Callable[[], bool]) -> bool:
        """Под блокировкой движка: без активного прогона — результат `action`, иначе False (T-028
        ZAP-06, ZAP-09). `submit` и `quiesced` читают состояние под той же блокировкой, поэтому
        прогон не начнётся между проверкой и действием."""
        with self._lock:
            return self._active is None and action()

    def wait_idle(self, timeout_s: float) -> bool:
        """True — активного прогона нет (поток завершён); иначе False: слот не освобождается.
        Q16: удержанный слот — сразу False, без ожидания: завершившийся поток Runner не
        доказательство остановки ZAP."""
        deadline = time.monotonic() + timeout_s
        while True:
            with self._lock:
                if self._held:
                    return False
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

    def _run(self, job: Job, ticket: Ticket, record: Record) -> None:
        stop = record.stop
        assert stop is not None  # noqa: S101 - запись задания всегда со событием остановки
        expected = record.steps_total

        def progress(done: int, total: int) -> None:
            if total == expected and _count(done, total):  # иное не принимается
                with self._lock:
                    record.steps_done = done

        try:
            outcome = self._runner(job, ticket, stop, progress)
        except Exception as exc:  # Q16 п. 9: сетевые операции могли начаться — не доказано
            log.error("job %s: runner error %s", job.audit_id, type(exc).__name__)
            outcome = Unproven(record.steps_total, record.steps_done)
        if isinstance(outcome, Unproven):
            self._config.retire()  # Runner уже вызвал; повтор безвреден
            with self._lock:
                self._hold(record)
            log.error("job %s: network shutdown not proven, job stays STOPPING", job.audit_id)
            return
        outcome = self._sealed(job, ticket, record, outcome, stop)
        with self._lock:
            self._sealing = None
            snapshot = self._finalize(job, record, outcome, stop.is_set())
            if snapshot is not None:
                self._keep(job.audit_id, snapshot)
            if self._active == job.audit_id:
                self._active = None
        log.info("job %s finished: %s", job.audit_id, record.state.value)

    def _sealed(
        self, job: Job, ticket: Ticket, record: Record, report: RunReport, stop: threading.Event
    ) -> RunReport:
        """§28.7.14: допустимый предварительный `COMPLETED` остаётся собой только с печатью.
        Прекращение сети уже доказано Runner, поэтому отсутствие печати — не О6 и не `Unproven`."""
        if (
            not isinstance(report, RunReport)
            or report.state is not State.COMPLETED
            or not _valid_report(report, record.steps_total, stop.is_set())
            or not self._bound(job, report.snapshot)
        ):
            return report

        def announce(binding: SealBinding) -> None:
            with self._lock:
                self._sealing = binding

        try:
            sealed = self._config.seal(job, ticket, report, stop, announce) is True
        except Exception as exc:
            log.error("job %s: seal check error %s", job.audit_id, type(exc).__name__)
            sealed = False
        if sealed:
            return report
        total, done = report.steps_total, report.steps_done
        if stop.is_set():
            return RunReport(State.STOPPED, None, total, done, session=report.session)
        log.warning("job %s: area seal not confirmed", job.audit_id)
        return RunReport(
            State.FAILED, ResultError.AREA_CHANGED, total, done, session=report.session
        )

    def _hold(self, record: Record) -> None:
        """Q16 (под `_lock`): запись не конечная, слот (`_active`) не освобождается; `stop`
        состояния не меняет, `result` — `NOT_FINISHED`, `wait_idle` — False."""
        record.state, record.unproven = State.STOPPING, True
        record.stop, record.thread = None, None
        self._held = True

    def _finalize(
        self, job: Job, record: Record, report: object, stopped: bool
    ) -> obs.Snapshot | None:
        """Конечное состояние (под `_lock`). Некорректный итог — FAILED/INTERNAL, без нормализации
        счётчиков в успешный исход (V2-07); остановка не скрывает FAILED. `COMPLETED` — только со
        снимком этого задания (ред. 4 §5, §8.1); возвращается снимок для хранения."""
        snapshot = report.snapshot if isinstance(report, RunReport) else None
        if (
            isinstance(report, RunReport)
            and _valid_report(report, record.steps_total, stopped)
            and (report.session is not None) == record.gray
            and (report.state is not State.COMPLETED or self._bound(job, report.snapshot))
        ):
            state, error, done = report.state, report.error, report.steps_done
            record.session = report.session
        else:
            state, error, done, snapshot = (
                State.FAILED,
                ResultError.INTERNAL,
                record.steps_done,
                None,
            )
            record.session = SessionState.NOT_TERMINATED if record.gray else None  # не доказано
        if stopped and state is State.COMPLETED:
            state, snapshot = State.STOPPED, None
        record.state, record.error, record.steps_done = state, error, done
        record.summary = snapshot.brief() if snapshot is not None else None
        record.stop, record.thread = None, None  # освободить ресурсы завершённого прогона
        return snapshot

    def _bound(self, job: Job, snapshot: obs.Snapshot | None) -> bool:
        """Снимок относится к этому заданию и экземпляру (ред. 4 §8.1)."""
        return (
            snapshot is not None
            and snapshot.header.audit_id == job.audit_id
            and snapshot.header.plan_digest == job.plan_digest
            and snapshot.header.engine_version == self._config.engine_version
            and snapshot.header.zap_version == obs.ZAP_VERSION
            and snapshot.header.format
            == (obs.FORMAT_V2 if job.mode is Mode.GRAY_BOX else obs.FORMAT)
            and snapshot.steps == expected_steps(job)
        )

    def _keep(self, audit_id: uuid.UUID, snapshot: obs.Snapshot) -> None:
        """Под `_lock`: последние `SNAPSHOTS_KEPT` снимков; ранние вытесняются (`EXPIRED`)."""
        self._snapshots[audit_id] = snapshot
        while len(self._snapshots) > SNAPSHOTS_KEPT:
            expired, _ = self._snapshots.popitem(last=False)
            log.info("job %s: observations snapshot expired", expired)


def expected_steps(job: Job) -> int:
    """Число шагов плана `nulltrace-plan/1`: по одному на маршрут и четыре `AUTH_*` у GRAY_BOX."""
    return len(job.route_ids) + (len(obs.AUTH_METHODS) if job.mode is Mode.GRAY_BOX else 0)


def _count(done: object, total: object) -> bool:
    return type(done) is int and type(total) is int and 0 <= done <= total


def _valid_report(report: RunReport, expected: int, stopped: bool) -> bool:
    """Итог допустим: COMPLETED — все шаги, без кода; FAILED — с кодом; STOPPED — только после
    запрошенной остановки, без кода, с фактическим числом шагов; счётчики — по плану (review #5)."""
    if report.steps_total != expected or not _count(report.steps_done, report.steps_total):
        return False
    if report.state is not State.COMPLETED and report.snapshot is not None:
        return False  # снимок — только у COMPLETED
    if report.state is State.COMPLETED:
        return report.error is None and report.steps_done == report.steps_total >= 1
    if report.state is State.STOPPED:
        return stopped and report.error is None
    return report.state is State.FAILED and isinstance(report.error, ResultError)
