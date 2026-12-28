"""HTTP Runner через web-zap (контракт v2 §7 п. 4, §9; T-027 §6.5, §6.6; T-028 §4, §6,
§9, §19.2, §19.4, Q16).

Исполняет **только** проверенный снимок допуска (`engine.Ticket`): план `VerifiedPlan` из
доверенного манифеста, адреса стенда и web-zap из потреблённого билета. Манифест и билет повторно
не читаются; задание (`Job`) используется только для сверки со снимком.

- DNS: до первого шага имя web-zap разрешается встроенным DNS Docker (127.0.0.11) с проверкой
  ответа (идентификатор, флаги, вопрос, ровно одна запись A IN); адрес должен совпасть с билетом,
  иначе `FAILED/AREA_CHANGED` без обращений к ZAP и стенду. После шагов проверка повторяется.
  Имя стенда не разрешается (T-028 AG-06: исполнитель вне `stand-net`; адрес стенда — из билета,
  идентичность конечной точки — `peer_mac` учёта gate).
- gate (T-028 §28.7.3–§28.7.5): после DNS — `run/begin` с целью `<стенд>:<порт>` из билета;
  `boot` ≠ `gate_boot` — `FAILED/AREA_CHANGED`, иной отказ — `FAILED/ANALYSIS_FAILED` (к ZAP и
  стенду не обращались). Каждый шаг — своё разрешение (`permit`, срок 5 с в gate) и один запрос с
  токеном `X-NT-Permit`; после записи ZAP — `revoke`. Нет разрешения — запрос не отправляется. После
  шагов (в любом исходе) — `run/end`, подтверждение `quiesced` того же `boot` и `run_id`
  (≤ `gate_end_s`), чтение учёта страницами и критерии 1–9; затем исход каждого шага О1–О6
  (`egress.classify`). Прекращение или учёт не доказаны после отправки запроса с разрешением —
  `Unproven` (О6); нарушение целостности (изменённый запрос, `peer_mac` ≠ `stand_mac`, код,
  противоречащий учёту) — `ANALYSIS_FAILED`; О2–О4 — `STEP_FAILED`; `COMPLETED` — только если
  каждый шаг О1, а запись ZAP шага несёт код стенда по учёту. Успешный код ZAP не заменяет учёт.
- ZAP (T-028 §4.1): после DNS — `ZapAnalyzer.init` (версия, дополнения, T_z, чистая сессия,
  контекст); отказ — `FAILED/ANALYSIS_FAILED` без запросов к стенду.
- HTTP: соединение только с **IP web-zap из билета** (порт прокси), запрос в абсолютной форме
  `http://<IP стенда>:<порт><путь>` — ZAP получает IP-литерал (DNS и перенаправлений нет), `Host` —
  `<IP стенда>:<порт>`, `Connection: close`; 3xx — обычный ответ шага; тело не передаётся.
- §19.2: запрос — один `sendall`; начатый `sendall` заносит запрос в журнал (без установленного
  соединения — нет). Для каждого запроса журнала — запись ZAP (`ZapAnalyzer.await_record`, ≤ D_drain
  от отправки) до следующего шага и до любого решения; пауза отсчитывается от найденной записи.
  Ответ 504 (тайм-аут прокси) — `FAILED/STEP_FAILED`.
- Затем пассивный анализ, сбор и строгая проверка §5, DNS после прогона, очистка §8; итог
  возвращается только после подтверждённой очистки. Срок стадий — `T_end − R_clean`; `COMPLETED`
  только если после очистки `now < T_end` (§19.4).
- Шаг 4 §15 (ред. 4 §5): сразу после строгой проверки §5 проверенные результаты один раз
  преобразуются в неизменяемый снимок `nulltrace-obs/1` (`nulltrace_webcore.observations`):
  `S` — индекс, `route_id`, метод и шаблон шага плана, код и класс `rd`; `F` — атрибуты правила.
  Конкретных путей, значений параметров, заголовков, тел, `Location` и текста ZAP в снимке нет.
  Нарушение схемы — `ANALYSIS_FAILED`, лимиты (`F` > 5 000, > 64 страниц) — `LIMIT_EXCEEDED`.
  Снимок возвращается только с `COMPLETED` (после DNS, очистки и проверки `T_end`).
- Q16: запись не найдена, очистка не доказана, ZAP недоступен или любое неожиданное исключение
  после обращения к ZAP — `retire()` (окончательный `zap_unproven`) **до** возврата и исход
  `engine.Unproven` (задание остаётся `STOPPING`). Бесконечного ожидания нет: каждое ожидание
  ограничено D_drain или сроком.
- Лимиты `web-policy/1`: тайм-аут запроса 5 с (абсолютный срок шага), пауза между запросами ≥ 0,25 с
  (не больше одного запроса одновременно), чтение ответа ≤ 64 КиБ (чтение прекращается, код
  сохраняется), общий срок прогона — `TIMEOUT`.
- Остановка: событие `stop` проверяется до каждого шага, в паузе, при установке соединения
  (неблокирующий connect), после неё непосредственно перед отправкой запроса и при каждом ожидании
  сокета (не реже `poll_s`; review #12, V2-10); прогон возвращает `STOPPED` после закрытия сокета,
  доказательства записи ZAP для отправленного запроса и очистки (T-028 §4.3).
- Единый абсолютный срок прогона (V2-11): ограничивает DNS до и после прогона, паузы и шаги;
  `COMPLETED` после его истечения не возвращается (`TIMEOUT`).
- Промежуточные ответы 1xx (кроме 101) пропускаются, учитывается конечный ответ 2xx–5xx; 101 и
  ответ, состоящий только из 1xx, — отказ шага (review #12).
- DNS и срок (V2-11, review #13): `TIMEOUT` — только фактическое исчерпание общего срока (до
  запроса DNS, без ответа за срок, урезанный остатком, или после верного ответа); немедленная
  ошибка, неверный или отказной ответ и тайм-аут полного срока DNS — `AREA_CHANGED`.
- V2-07: все сетевые операции выполняются в потоке прогона, сокеты закрываются до возврата итога;
  фоновых потоков и операций после конечного состояния нет.
- Ответы стенда (заголовки, тела) не журналируются и не сохраняются: проверяется только строка
  статуса. Проверенные наблюдения ZAP до шага 4 §15 (снимок, протокол ред. 4) не передаются — в
  журнал только их число.

T-030, GRAY_BOX: тестовая сессия (`session.py`) — `AUTH_LOGIN`, `AUTH_VERIFY`, маршруты с cookies
входа, `AUTH_LOGOUT`, `AUTH_POST_LOGOUT_VERIFY` (с прежними cookies). Слот секрета читается до
обращения к ZAP; отказ слота, входа, проверки или выхода — `FAILED/AUTH_FAILED` без повторов.
Закрытие сессии выполняется и при ошибке, и при остановке (≤ `close_reserve_s`). Секреты, тело и
cookies не журналируются и в снимок (`nulltrace-obs/2`) не входят.

Ошибка транспорта, тайм-аут шага, некорректная строка статуса — `FAILED/STEP_FAILED`; прогон
прекращается на первом отказе (без частичных результатов).
"""

from __future__ import annotations

import dataclasses
import errno
import ipaddress
import logging
import re
import secrets
import select
import socket
import struct
import threading
import time
from collections.abc import Callable, Sequence
from contextlib import closing
from dataclasses import dataclass, field

from nulltrace_webcore import observations as obs
from nulltrace_webcore.plan import StepRole
from nulltrace_webcore.protocol import Job, Mode, ResultError, SessionState, State
from nulltrace_webcore.stopsignal import revoked_event

from nulltrace_webexec import egress, session, zap
from nulltrace_webexec.engine import GateBinding, RunReport, Ticket, Unproven, expected_steps
from nulltrace_webexec.stand import PlannedRequest, VerifiedPlan

log = logging.getLogger("nulltrace_webexec.runner")

DOCKER_DNS = ("127.0.0.11", 53)
USER_AGENT = "nulltrace-web-executor/0.2.0"
STATUS_RE = re.compile(rb"HTTP/1\.[01] ([1-5][0-9]{2})(?: [\x20-\x7e]*)?\r?\n")
LABEL_RE = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")
SAFE_PATH_RE = re.compile(r"/[\x21-\x7e]*")  # путь из манифеста: печатный ASCII без пробелов
METHODS = frozenset({"GET", "HEAD"})
GATE_ACTIONS = {StepRole.AUTH_LOGIN: "login", StepRole.AUTH_LOGOUT: "logout"}


@dataclass(frozen=True, slots=True)
class RunnerLimits:
    request_timeout_s: float = 5.0  # абсолютный срок одного шага (соединение, отправка, чтение)
    pause_s: float = 0.25  # пауза между запросами
    max_read_bytes: int = 65536  # чтение ответа исполнителем
    total_timeout_s: float = 900.0  # общий срок прогона
    dns_timeout_s: float = 2.0
    poll_s: float = 0.25  # период проверки остановки при ожидании сокета и опроса ZAP
    drain_s: float = zap.D_DRAIN_S  # предел ожидания записи ZAP от отправки запроса (§6)
    clean_reserve_s: float = 30.0  # R_clean: резерв очистки до T_end (§19.4)
    cleanup_s: float = 60.0  # ZAP-11: бюджет очистки §8 (отдельно от срока стадий, и за T_end)
    api_timeout_s: float = zap.API_TIMEOUT_S  # тайм-аут вызова ZAP API (≤ 10 с), урезается остатком
    # T-028 §28.7.4, GATE-I01: фаза gate после шагов — run/end и quiesced (D_gate + 2), затем учёт.
    # Фаза начинается не позже `work_end`, поэтому gate_end_s + gate_ledger_s ≤ clean_reserve_s:
    # она укладывается в R_clean до T_end (очистка ZAP — свой бюджет `cleanup_s`).
    gate_end_s: float = egress.END_WAIT_S
    gate_ledger_s: float = egress.LEDGER_WAIT_S
    close_reserve_s: float = 15.0  # T-030 §4: закрытие сессии GRAY_BOX внутри срока стадий


# Разрешение имени: (имя, срок, с) → IPv4 или None (неверное имя или ответ, ошибка сокета, не одна
# запись); `TimeoutError` — ответа нет за срок (V2-11: отличается от отказа).
Resolver = Callable[[str, float], str | None]
SocketFactory = Callable[[], socket.socket]
# Неблокирующее соединение ещё устанавливается (POSIX; Windows — WSAEWOULDBLOCK 10035).
CONNECT_PENDING = frozenset({errno.EINPROGRESS, errno.EWOULDBLOCK, errno.EALREADY, 10035})


def _tcp_socket() -> socket.socket:
    return socket.socket(socket.AF_INET, socket.SOCK_STREAM)


# --- DNS -----------------------------------------------------------------------------------------


def _qname(name: str) -> bytes | None:
    labels = name.split(".")
    if not name.isascii() or not 0 < len(name) <= 253:
        return None
    if any(LABEL_RE.fullmatch(label) is None for label in labels):
        return None
    return b"".join(bytes([len(x)]) + x.encode() for x in labels) + b"\x00"


def parse_a_response(packet: bytes, query_id: int, question: bytes) -> str | None:
    """IPv4 из ответа DNS или None: идентификатор, QR, opcode 0, без усечения, RCODE 0, вопрос
    совпадает с запросом, ровно одна запись ответа — A IN, длина 4, имя — указатель на вопрос или
    то же имя."""
    if len(packet) < 12:
        return None
    pid, flags, qd, an, _ns, _ar = struct.unpack(">HHHHHH", packet[:12])
    if pid != query_id or not flags & 0x8000 or flags & 0x7800 or flags & 0x0200:
        return None
    if flags & 0x000F or qd != 1 or an != 1:
        return None
    end = 12 + len(question)
    if packet[12:end].lower() != question.lower():
        return None
    qname = question[:-4]
    pos = end
    if packet[pos : pos + 2] == b"\xc0\x0c":
        pos += 2
    elif packet[pos : pos + len(qname)].lower() == qname.lower():
        pos += len(qname)
    else:
        return None
    if len(packet) < pos + 10:
        return None
    rtype, rclass, _ttl, rdlen = struct.unpack(">HHIH", packet[pos : pos + 10])
    if rtype != 1 or rclass != 1 or rdlen != 4 or len(packet) < pos + 14:
        return None
    return socket.inet_ntoa(packet[pos + 10 : pos + 14])


def resolve_a(name: str, timeout: float, server: tuple[str, int] = DOCKER_DNS) -> str | None:
    """Один запрос A к встроенному DNS Docker; первый полученный ответ должен пройти проверку.

    Нет ответа за `timeout` — `TimeoutError`; прочие отказы — None."""
    qname = _qname(name.lower())
    if qname is None:
        return None
    query_id = secrets.randbits(16)
    question = qname + struct.pack(">HH", 1, 1)
    query = struct.pack(">HHHHHH", query_id, 0x0100, 1, 0, 0, 0) + question
    try:
        with closing(socket.socket(socket.AF_INET, socket.SOCK_DGRAM)) as sock:
            sock.settimeout(timeout)
            sock.connect(server)
            sock.send(query)
            packet = sock.recv(512)
    except TimeoutError:
        raise
    except OSError:
        return None
    return parse_a_response(packet, query_id, question)


# --- HTTP ----------------------------------------------------------------------------------------


class _StopRequestedError(Exception):
    """Остановка запрошена во время шага."""


class _StepFailedError(Exception):
    """Шаг не выполнен: транспорт, срок шага, некорректная строка статуса."""


def _ipv4(value: str | None) -> bool:
    """IPv4 в канонической десятичной записи (ZAP получает IP-литерал, §19.2)."""
    if value is None:
        return False
    try:
        return str(ipaddress.IPv4Address(value)) == value
    except ValueError:
        return False


Outcome = tuple[State, ResultError | None]


@dataclass
class _Run:
    """Состояние одного прогона (поток прогона)."""

    job: Job
    plan: VerifiedPlan
    stand: str  # IPv4 стенда из билета
    zap_address: str  # IPv4 web-zap из билета
    stop: threading.Event
    progress: Callable[[int, int], None]
    t_end: float  # абсолютный срок прогона (§9)
    work_end: float  # T_end − R_clean: срок всех стадий до очистки (§19.4)
    gate: egress.GateRun
    binding: GateBinding
    done: int = 0
    journal: list[zap.SentRequest] = field(default_factory=list)
    attempts: list[egress.StepAttempt] = field(default_factory=list)  # шаги с разрешением
    snapshot: obs.Snapshot | None = None  # ред. 4 §5: строится один раз после §5
    form: bytes = field(default=b"", repr=False)  # тело AUTH_LOGIN
    jar: session.Jar | None = None  # cookies входа; None — закрывать нечего
    session: SessionState | None = None  # GRAY_BOX — всегда задано

    @property
    def total(self) -> int:
        return len(self.plan.requests)

    def phases(
        self,
    ) -> tuple[list[PlannedRequest], list[PlannedRequest], list[PlannedRequest]]:
        """Вход и проверка, маршруты, выход и контроль (у BLACK_BOX — только маршруты)."""
        opening = (StepRole.AUTH_LOGIN, StepRole.AUTH_VERIFY)
        steps = self.plan.requests
        return (
            [s for s in steps if s.role in opening],
            [s for s in steps if s.role is StepRole.ROUTE],
            [s for s in steps if s.role is not StepRole.ROUTE and s.role not in opening],
        )


def _plan_ok(job: Job, plan: VerifiedPlan) -> bool:
    """Шаги снимка: маршруты задания по порядку (GET, HEAD); у GRAY_BOX — ещё четыре действия
    в порядке плана, у BLACK_BOX действий и формы нет."""
    roles = [r.role.value for r in plan.requests]
    routes = [StepRole.ROUTE.value] * len(job.route_ids)
    actions = list(obs.AUTH_METHODS)
    gray = job.mode is Mode.GRAY_BOX
    return (
        roles == ([*actions[:2], *routes, *actions[2:]] if gray else routes)
        and (plan.auth is not None) == gray
        and (plan.auth.secret_slot if plan.auth is not None else None) == job.secret_slot
        and all(
            SAFE_PATH_RE.fullmatch(r.path) is not None
            and (
                r.method in METHODS
                if r.role is StepRole.ROUTE
                else r.method == obs.AUTH_METHODS[r.role] and r.expected_status is not None
            )
            for r in plan.requests
        )
    )


class HttpRunner:
    """`engine.Runner` через web-zap. Вызывается движком в отдельном потоке."""

    def __init__(
        self,
        limits: RunnerLimits | None = None,
        resolve: Resolver = resolve_a,
        new_socket: SocketFactory = _tcp_socket,
        clock: Callable[[], float] = time.monotonic,
        *,
        zap_host: str,
        zap_api: Callable[[str], zap.ZapApi],
        gate_client: Callable[[str], egress.GateClient],
        retire: Callable[[], None],
        engine_version: str,
        zap_port: int = zap.ZAP_PORT,
        slots: session.SlotReader = session.slot_reader(session.DEFAULT_SLOTS_DIR),  # noqa: B008
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._limits = limits or RunnerLimits()
        self._resolve = resolve
        self._new_socket = new_socket
        self._clock = clock
        self._zap_host = zap_host
        self._zap_api = zap_api  # IPv4 web-zap из билета → клиент API (без перенаправлений)
        self._gate_client = gate_client  # IPv4 gate в ctl-net из билета → клиент управления
        self._retire = retire  # `ZapClearance.retire` (Q16)
        self._engine_version = engine_version  # заголовок снимка = `ping.engine_version` (§8.1)
        self._zap_port = zap_port
        self._slots = slots
        self._sleep = sleep

    def __call__(
        self,
        job: Job,
        ticket: Ticket,
        stop: threading.Event,
        progress: Callable[[int, int], None],
    ) -> RunReport | Unproven:
        report = self._run(job, ticket, stop, progress)
        if (
            isinstance(report, RunReport)
            and job.mode is Mode.GRAY_BOX
            and report.session is None  # отказ до входа
        ):
            return dataclasses.replace(report, session=SessionState.NOT_OPENED)
        return report

    def _run(
        self,
        job: Job,
        ticket: Ticket,
        stop: threading.Event,
        progress: Callable[[int, int], None],
    ) -> RunReport | Unproven:
        total = expected_steps(job)
        plan, address, zap_address = ticket.plan, ticket.stand_address, ticket.zap_address
        binding = ticket.gate
        if (
            plan is None
            or address is None
            or zap_address is None
            or binding is None
            or not _ipv4(address)
            or not _ipv4(zap_address)
            or not _ipv4(binding.ctl_address)
            or not _ipv4(binding.proxy_address)
            or binding.stand_port != plan.port
            or plan.audit_id != str(job.audit_id)
            or plan.plan_digest != job.plan_digest
            or plan.stand_id != job.stand_id
            or plan.manifest_digest != job.manifest_digest
            or plan.scheme != "http"
            or not 1 <= plan.port <= 65535
            or not _plan_ok(job, plan)
            or _qname(plan.host) is None
        ):
            log.error("job %s: admission snapshot does not match the job", job.audit_id)
            return RunReport(State.FAILED, ResultError.INTERNAL, total, 0)
        start = self._clock()
        t_end = start + self._limits.total_timeout_s
        gate_run = egress.GateRun(
            self._gate_client(binding.ctl_address),
            boot=binding.boot,
            target=f"{address}:{plan.port}",
            stand_mac=binding.stand_mac,
            end_wait_s=self._limits.gate_end_s,
            ledger_wait_s=self._limits.gate_ledger_s,
            clock=self._clock,
            sleep=self._sleep,
        )
        run = _Run(
            job,
            plan,
            address,
            zap_address,
            stop,
            progress,
            t_end,
            t_end - self._limits.clean_reserve_s,
            gate_run,
            binding,
        )
        if stop.is_set():
            return RunReport(State.STOPPED, None, total, 0)
        if plan.auth is not None:  # T-030 §3: до обращений к gate, ZAP и стенду
            run.session = SessionState.NOT_OPENED
            try:
                run.form = session.form_body(
                    plan.auth.username_field,
                    plan.auth.password_field,
                    self._slots(plan.auth.secret_slot),
                )
            except session.SessionError as exc:
                log.warning("job %s: secret slot refused (%s)", job.audit_id, exc)
                return RunReport(State.FAILED, ResultError.AUTH_FAILED, total, 0)
        before = self._dns(run)
        if before is not None:
            if before is ResultError.AREA_CHANGED:
                log.warning("job %s: area addresses not confirmed before the run", job.audit_id)
            return RunReport(State.FAILED, before, total, 0)
        if stop.is_set():
            return RunReport(State.STOPPED, None, total, 0)  # к ZAP и стенду не обращались
        begun = self._gate_begin(run)
        if begun is not None:
            return RunReport(State.FAILED, begun, total, 0)  # к ZAP и стенду не обращались
        try:
            api = zap.StageApi(self._zap_api(zap_address), self._clock, self._limits.api_timeout_s)
            analyzer = zap.ZapAnalyzer(
                api,
                stand=address,
                port=plan.port,
                host=plan.host,
                upstream=(binding.proxy_address, egress.GATE_PROXY_PORT),
                sleep=self._sleep,
                clock=self._clock,
                poll_s=self._limits.poll_s,
            )
            state, error = self._audit(run, analyzer, api)
        except zap.ZapUnprovenError as exc:
            self._gate_close_quietly(run)
            return self._unproven(run, str(exc))
        except Exception as exc:  # Q16 п. 9: состояние ZAP и обменов не определено
            self._gate_close_quietly(run)
            return self._unproven(run, type(exc).__name__)
        snapshot = run.snapshot if state is State.COMPLETED else None
        if state is State.COMPLETED and snapshot is None:  # недостижимо: COMPLETED — после снимка
            return RunReport(
                State.FAILED, ResultError.INTERNAL, total, run.done, session=run.session
            )
        return RunReport(state, error, total, run.done, snapshot, run.gate.run_id, run.session)

    # --- стадии -----------------------------------------------------------------------------------

    def _unproven(self, run: _Run, reason: str) -> Unproven:
        """Q16: окончательный `zap_unproven` до возврата; ZAP больше не трогается (без
        `newSession`: поздняя запись не должна попасть в «чистую» сессию, §6)."""
        self._retire()
        log.error("job %s: zap unproven (%s), recreate the area", run.job.audit_id, reason)
        return Unproven(run.total, run.done)

    def _audit(self, run: _Run, analyzer: zap.ZapAnalyzer, api: zap.StageApi) -> Outcome:
        """§4.1–§4.3, §8: инициализация, шаги, анализ, очистка. `ZapUnprovenError` — наружу.

        ZAP-11, фазы срока вызовов API: обычные стадии — `work_end`; доказательство прекращения —
        отправка + D_drain (`_steps`); очистка — собственный бюджет `cleanup_s` от её начала, даже
        если срок стадий исчерпан (§19.4)."""
        api.limit(run.work_end)
        outcome: Outcome | None
        try:
            analyzer.init()
        except zap.AnalysisFailedError:
            log.warning("job %s: zap initialization failed", run.job.audit_id)
            outcome = State.FAILED, ResultError.ANALYSIS_FAILED  # запросов не было
        except zap.DeadlineExceededError:
            outcome = State.FAILED, ResultError.TIMEOUT  # запросов к стенду не было
        else:
            outcome = self._steps(run, analyzer, api)
        gate = self._gate_finish(run)  # всегда после шагов: run/end, quiesced, учёт, О1–О6
        if gate is not None and (gate[1] is ResultError.ANALYSIS_FAILED or outcome is None):
            outcome = gate  # нарушение целостности важнее исхода шагов; иначе О2–О4
        if outcome is None:
            outcome = self._analyze(run, analyzer, api)
        api.limit(self._clock() + self._limits.cleanup_s)
        analyzer.cleanup()  # прекращение доказано для всего журнала (§6, §8)
        if outcome[0] is State.COMPLETED and self._clock() >= run.t_end:
            return State.FAILED, ResultError.TIMEOUT  # §19.4: точка публикации после очистки
        return outcome

    def _steps(self, run: _Run, analyzer: zap.ZapAnalyzer, api: zap.StageApi) -> Outcome | None:
        """Шаги через прокси; None — все шаги выполнены. GRAY_BOX (T-030 §4, §5): вход и проверка →
        маршруты → выход и контроль, находки ZAP — по фазам. Если вход мог открыть сессию, она
        закрывается при любом исходе, в том числе при отмене: одна попытка, резерв времени. При
        отзыве области или смене её состояния новых запросов нет, в том числе выхода."""
        opening, routes, closing = run.phases()
        if not closing:
            return self._sequence(run, analyzer, api, routes, run.work_end)
        end = run.work_end - self._limits.close_reserve_s
        outcome = self._sequence(run, analyzer, api, opening, end, phase=True)
        if outcome is None:
            outcome = self._sequence(run, analyzer, api, routes, end, phase=True)
        revoked = revoked_event(run.stop)
        changed = outcome is not None and outcome[1] is ResultError.AREA_CHANGED
        if run.jar is None or revoked.is_set() or changed:
            return outcome
        end = min(self._clock() + self._limits.close_reserve_s, run.work_end)
        closed = self._sequence(run, analyzer, api, closing, end, stop=revoked)
        return outcome if outcome is not None else closed

    def _sequence(
        self,
        run: _Run,
        analyzer: zap.ZapAnalyzer,
        api: zap.StageApi,
        steps: Sequence[PlannedRequest],
        end: float,
        *,
        stop: threading.Event | None = None,
        phase: bool = False,
    ) -> Outcome | None:
        """Шаги одной фазы до `end`. `stop` — событие остановки (у закрытия сессии — своё: отмена
        аудита его не прерывает). `phase` — затем собрать и удалить находки фазы. Шаг выхода с иным
        кодом не отменяет контрольный запрос: состояние сессии определяет он."""
        halt = stop if stop is not None else run.stop
        outcome: Outcome | None = None
        for step in steps:
            failure = self._step(run, analyzer, api, step, end, halt)
            if failure is not None:
                outcome = outcome or failure
                if step.role is not StepRole.AUTH_LOGOUT:
                    return outcome
        if outcome is None and phase:
            api.limit(end)
            return self._analysis(run, lambda: self._close_phase(run, analyzer, end))
        return outcome

    def _close_phase(self, run: _Run, analyzer: zap.ZapAnalyzer, end: float) -> Outcome | None:
        if not analyzer.wait_passive(run.stop, end):
            return self._interrupted(run)
        analyzer.close_phase()
        return None

    @staticmethod
    def _interrupted(run: _Run) -> Outcome:
        if run.stop.is_set():
            return State.STOPPED, None
        return State.FAILED, ResultError.TIMEOUT

    def _step(
        self,
        run: _Run,
        analyzer: zap.ZapAnalyzer,
        api: zap.StageApi,
        step: PlannedRequest,
        end: float,
        stop: threading.Event,
    ) -> Outcome | None:
        """Один шаг; None — выполнен. Каждый отправленный запрос доказан записью ZAP до следующего
        шага и до возврата (§19.2)."""
        limits = self._limits
        if run.journal:  # пауза — от найденной записи предыдущего шага
            left = max(end - self._clock(), 0.0)
            if stop.wait(min(limits.pause_s, left)):
                return State.STOPPED, None
            if left <= limits.pause_s:  # полная пауза не укладывается в срок: шага нет
                return State.FAILED, ResultError.TIMEOUT
        if stop.is_set():
            return State.STOPPED, None
        if end - self._clock() <= 0:
            return State.FAILED, ResultError.TIMEOUT
        content = run.form if step.role is StepRole.AUTH_LOGIN else b""
        cookie = run.jar.header(step.path) if run.jar is not None else None
        try:  # своё разрешение на шаг; без него запрос не отправляется (§28.7.4)
            permit = run.gate.permit(
                step.ordinal,
                step.method,
                step.path,
                action=GATE_ACTIONS.get(step.role),
                content=content,
            )
        except egress.BootChangedError:
            log.warning("job %s: gate boot changed before step %d", run.job.audit_id, step.ordinal)
            return State.FAILED, ResultError.AREA_CHANGED
        except egress.GateError as exc:
            log.warning(
                "job %s: no gate permit for step %d (%s)",
                run.job.audit_id,
                step.ordinal,
                type(exc).__name__,
            )
            return State.FAILED, ResultError.ANALYSIS_FAILED
        authority = f"{run.stand}:{run.plan.port}"
        head = (
            f"{step.method} http://{authority}{step.path} HTTP/1.1\r\nHost: {authority}\r\n"
            f"User-Agent: {USER_AGENT}\r\nAccept: */*\r\nX-NT-Permit: {permit.token}\r\n"
        )
        if cookie is not None:
            head += f"Cookie: {cookie}\r\n"
        if step.method == "POST":
            head += f"Content-Type: {session.FORM}\r\nContent-Length: {len(content)}\r\n"
        request = (head + "Connection: close\r\n\r\n").encode("ascii") + content
        sent_at: list[float] = []
        received: list[bytes] = []
        code: int | None = None
        failure: Outcome | None = None
        try:
            code = self._exchange(
                (run.zap_address, self._zap_port), request, stop, end, sent_at, received
            )
        except _StopRequestedError:
            failure = State.STOPPED, None
        except _StepFailedError:
            timed_out = end - self._clock() <= 0
            failure = State.FAILED, ResultError.TIMEOUT if timed_out else ResultError.STEP_FAILED
        if sent_at:
            run.gate.sent_with_permit = True  # токен мог дойти до gate: обмен мог начаться
            if step.role is StepRole.AUTH_LOGIN:
                run.session = SessionState.NOT_TERMINATED  # пока не доказано обратное
        run.attempts.append(egress.StepAttempt(step.ordinal, permit.permit_id, bool(sent_at), code))
        if sent_at:  # `sendall` начат: запрос в журнале, запись ZAP обязательна
            entry = zap.SentRequest(
                step.ordinal,
                step.method,
                step.path,
                step.template,
                code,
                step.role is not StepRole.ROUTE,
                content.decode("ascii"),
                cookie,
            )
            run.journal.append(entry)
            drain_end = sent_at[0] + limits.drain_s  # не урезается сроком стадий (§6)
            api.limit(drain_end)
            analyzer.await_record(entry, drain_end)
            api.limit(end)
        if code is not None and step.role is not StepRole.ROUTE:
            failure = self._auth_result(run, step, code, received[0])
        revoked = self._gate_revoke(run, permit)
        if failure is None and revoked is not None:
            failure = revoked
        if failure is not None:
            if failure[1] in (ResultError.STEP_FAILED, ResultError.AUTH_FAILED):
                log.warning(
                    "job %s: step %d failed (%s)", run.job.audit_id, step.ordinal, failure[1]
                )
            return failure
        run.done += 1
        run.progress(run.done, run.total)
        if code == 504:  # §5 п. 7: тайм-аут прокси неотличим от ответа стенда
            log.warning("job %s: step %d proxy timeout", run.job.audit_id, step.ordinal)
            return State.FAILED, ResultError.STEP_FAILED
        return None

    def _auth_result(
        self, run: _Run, step: PlannedRequest, code: int, head: bytes
    ) -> Outcome | None:
        """T-030 §4: код действия и состояние сессии. Повторов нет. Ответ прокси или gate вместо
        ответа стенда (502, 504) о сессии ничего не доказывает."""
        if code in egress.SYNTHETIC_CODES and code != step.expected_status:
            return State.FAILED, ResultError.STEP_FAILED
        matched = code == step.expected_status
        if step.role is StepRole.AUTH_POST_LOGOUT_VERIFY:
            if matched:
                run.session = SessionState.TERMINATED
            else:
                log.warning("job %s: session not terminated", run.job.audit_id)
            return None  # `SESSION_NOT_TERMINATED` — признак результата, а не ошибка
        if step.role is StepRole.AUTH_LOGIN:
            try:
                jar = session.parse_login(
                    head, step.path, frozenset({run.stand, run.plan.host.lower()})
                )
            except session.SessionError as exc:  # сессия могла открыться: закрыть её нечем
                log.warning("job %s: login cookies refused (%s)", run.job.audit_id, exc)
                return State.FAILED, ResultError.AUTH_FAILED
            if jar.cookies:
                run.jar = jar
            else:  # закрывать нечем; отсутствие сессии на стенде этим не доказано
                matched = False
        return None if matched else (State.FAILED, ResultError.AUTH_FAILED)

    # --- gate (T-028 §28.7.3–§28.7.5) ---------------------------------------------------------

    def _gate_begin(self, run: _Run) -> ResultError | None:
        """`run/begin`: иной `boot` — `AREA_CHANGED`, иной отказ или нет ответа — `ANALYSIS_FAILED`
        (прогон, возможно открытый без ответа, закрывается попыткой `run/end`)."""
        try:
            run.gate.begin()
        except egress.BootChangedError:
            log.warning("job %s: gate boot differs from the ticket", run.job.audit_id)
            return ResultError.AREA_CHANGED
        except egress.GateError as exc:
            log.warning("job %s: gate run/begin failed (%s)", run.job.audit_id, exc)
            self._gate_close_quietly(run)
            return ResultError.ANALYSIS_FAILED
        return None

    def _gate_close_quietly(self, run: _Run) -> None:
        """Попытка закрыть прогон в gate без решения об итоге (прогон уже не будет успешным)."""
        if run.gate.ended:
            return
        try:
            run.gate.end()
        except Exception:  # только попытка; итог определяется вызывающим
            log.warning("job %s: gate run/end attempt failed", run.job.audit_id)

    def _gate_revoke(self, run: _Run, permit: egress.Permit) -> Outcome | None:
        """Отзыв разрешения шага после записи ZAP: разрешение не может быть использовано позже.
        Нет ответа или состояние не конечное — прогон прекращается (решение — `_gate_finish`)."""
        try:
            state = run.gate.revoke(permit)
        except egress.BootChangedError:
            return State.FAILED, ResultError.AREA_CHANGED
        except egress.GateError:
            return State.FAILED, ResultError.ANALYSIS_FAILED
        if state not in egress.FINAL_STATES:
            log.warning("job %s: gate permit not final after step", run.job.audit_id)
            return State.FAILED, ResultError.ANALYSIS_FAILED
        return None

    def _gate_finish(self, run: _Run) -> Outcome | None:
        """`run/end`, `quiesced`, учёт и исход шагов (§28.7.4, §28.7.5). None — каждый шаг О1
        (коды стенда по учёту переносятся в журнал: запись ZAP шага обязана нести их же).
        Прекращение или учёт не доказаны после отправки с разрешением — `ZapUnprovenError` (О6)."""
        gate, sent = run.gate, run.gate.sent_with_permit
        if not gate.end():
            if sent:
                raise zap.ZapUnprovenError("gate: termination not proven")
            return State.FAILED, ResultError.ANALYSIS_FAILED
        try:
            read, problems = gate.ledger()
        except (egress.GateError, KeyError, TypeError, ValueError):
            read, problems = None, ["ledger-unavailable"]
        if problems or read is None:
            log.warning("job %s: gate ledger incomplete (%s)", run.job.audit_id, problems[0])
            if sent:
                raise zap.ZapUnprovenError("gate: ledger incomplete")
            return State.FAILED, ResultError.ANALYSIS_FAILED
        verdicts = egress.classify(read.events, run.attempts, run.binding.stand_mac)
        for v in verdicts:
            if v.cls is not None:
                log.info("job %s: step %d gate %s (%s)", run.job.audit_id, v.ordinal, v.cls, v.why)
        classes = {v.cls for v in verdicts}
        control = run.plan.requests[-1].ordinal
        if run.session is SessionState.TERMINATED and (
            egress.StepClass.INTEGRITY in classes
            or not any(v.ordinal == control and v.cls is egress.StepClass.O1 for v in verdicts)
        ):
            run.session = SessionState.NOT_TERMINATED  # контрольный ответ стенда не доказан
        if egress.StepClass.INTEGRITY in classes:
            return State.FAILED, ResultError.ANALYSIS_FAILED
        if classes & {egress.StepClass.O2, egress.StepClass.O3, egress.StepClass.O4}:
            return State.FAILED, ResultError.STEP_FAILED
        status = {v.ordinal: v.status for v in verdicts if v.cls is egress.StepClass.O1}
        run.journal = [dataclasses.replace(e, code=status[e.step]) for e in run.journal]
        return None

    def _analyze(self, run: _Run, analyzer: zap.ZapAnalyzer, api: zap.StageApi) -> Outcome:
        """§4.2 пп. 3–5: пассивный анализ, строгая проверка, DNS после прогона — до `work_end`."""
        api.limit(run.work_end)

        def verified() -> Outcome | None:
            if not analyzer.wait_passive(run.stop, run.work_end):
                return self._interrupted(run)
            templates = [r.template for r in run.plan.requests if r.role is StepRole.ROUTE]
            run.snapshot = self._snapshot(run, analyzer.collect(run.journal, templates))
            return None

        failure = self._analysis(run, verified)
        if failure is not None:
            return failure
        assert run.snapshot is not None  # noqa: S101 - verified() без отказа строит снимок
        after = self._dns(run)
        if after is not None:
            if after is ResultError.AREA_CHANGED:
                log.warning("job %s: area addresses not confirmed after the run", run.job.audit_id)
            return State.FAILED, after
        log.info(
            "job %s: observations verified: steps %d, findings %d, pages %d",
            run.job.audit_id,
            run.snapshot.steps,
            run.snapshot.findings,
            len(run.snapshot.pages),
        )
        return State.COMPLETED, None

    def _analysis(self, run: _Run, stage: Callable[[], Outcome | None]) -> Outcome | None:
        """Стадия анализа ZAP: отказы → исход. `ZapUnprovenError` — наружу."""
        try:
            return stage()
        except zap.ZapUnprovenError:
            raise
        except zap.DeadlineExceededError:
            log.warning("job %s: analysis deadline exceeded", run.job.audit_id)
            return State.FAILED, ResultError.TIMEOUT
        except zap.ProxyTimeoutError:
            return State.FAILED, ResultError.STEP_FAILED
        except (zap.LimitExceededError, obs.ObservationsLimitError):
            return State.FAILED, ResultError.LIMIT_EXCEEDED
        except obs.ObservationsError:  # элемент вне схемы ред. 4 §2
            log.warning("job %s: observations outside the schema", run.job.audit_id)
            return State.FAILED, ResultError.ANALYSIS_FAILED
        except zap.ZapError:  # нарушение §5, отказ API при анализе
            log.warning("job %s: zap analysis failed", run.job.audit_id)
            return State.FAILED, ResultError.ANALYSIS_FAILED

    def _snapshot(self, run: _Run, observations: zap.Observations) -> obs.Snapshot:
        """Ред. 4 §2, §5, §8: проверенные результаты → неизменяемый снимок (один раз). Описание
        шага — из проверенного плана (индекс, `route_id`, метод, шаблон), без конкретного пути."""
        # §8.2: `i` — позиция шага в плане (у BLACK_BOX — в `route_ids` задания), а журнал и
        # результаты §5 нумеруют шаги по `ordinal` плана (с 1). GRAY_BOX — `nulltrace-obs/2`.
        gray = run.job.mode is Mode.GRAY_BOX
        routes = [r.route_id for r in run.plan.requests if r.role is StepRole.ROUTE]
        index = {req.ordinal: i for i, req in enumerate(run.plan.requests)}
        if routes != list(run.job.route_ids):
            raise obs.ObservationsError("plan order")
        steps = []
        for st in observations.steps:
            i = index.get(st.step)
            if i is None:
                raise obs.ObservationsError("step outside the plan")
            planned = run.plan.requests[i]
            rd = st.rd.value if st.rd is not None else None
            method, template = planned.method, planned.template
            if gray:
                role = planned.role.value
                item = obs.step_item_v2(i, role, planned.route_id, method, template, st.status, rd)
            else:
                item = obs.step_item(i, planned.route_id or "", method, template, st.status, rd)
            steps.append(item)
        findings = []
        for f in observations.findings:
            i = index.get(f.step)
            if i is None:
                raise obs.ObservationsError("finding outside the plan")
            findings.append(
                obs.finding_item(i, f.rule_ref, f.plugin_id, f.risk, f.confidence, f.cwe)
            )
        header = obs.Header(
            run.job.audit_id,
            run.job.plan_digest,
            self._engine_version,
            zap.EXPECTED_VERSION,
            obs.FORMAT_V2 if gray else obs.FORMAT,
        )
        return obs.build(header, steps, findings)

    # --- DNS --------------------------------------------------------------------------------------

    def _dns(self, run: _Run) -> ResultError | None:
        """Имя web-zap → адрес билета (§3, §4.1 п. 1). Имя стенда не разрешается: исполнитель вне
        `stand-net` (AG-06), стенд — только через gate по адресу из билета."""
        return self._dns_check(self._zap_host, run.zap_address, run.work_end)

    def _dns_check(self, name: str, expected: str, end: float) -> ResultError | None:
        """None — адрес подтверждён в срок; `TIMEOUT` — срок исчерпан до ответа DNS или после
        верного ответа; `AREA_CHANGED` — ответ получен, но не подтверждает адрес, либо ответа нет
        за полный (не урезанный) срок DNS (V2-11, review #13)."""
        limits = self._limits
        budget = end - self._clock()
        if budget <= 0:
            return ResultError.TIMEOUT
        capped = budget < limits.dns_timeout_s  # срок запроса DNS урезан сроком прогона
        try:
            answer = self._resolve(name, min(limits.dns_timeout_s, budget))
        except TimeoutError:
            if capped or end - self._clock() <= 0:
                return ResultError.TIMEOUT
            return ResultError.AREA_CHANGED
        if answer != expected:
            return ResultError.AREA_CHANGED
        return ResultError.TIMEOUT if end - self._clock() <= 0 else None

    # --- HTTP -------------------------------------------------------------------------------------

    def _exchange(
        self,
        address: tuple[str, int],
        request: bytes,
        stop: threading.Event,
        run_deadline: float,
        sent: list[float],
        received: list[bytes],
    ) -> int:
        """Один запрос и ответ; код статуса, в `received` — заголовок ответа. В `sent` —
        время начала `sendall` (только после установленного соединения). Сокет закрывается до
        возврата в любом исходе."""
        limits = self._limits
        end = min(self._clock() + limits.request_timeout_s, run_deadline)

        def remaining() -> float:
            left = end - self._clock()
            if left <= 0:
                raise _StepFailedError
            return left

        sock = self._new_socket()
        with closing(sock):
            try:
                self._open(sock, address, stop, remaining)
                if stop.is_set():  # соединение установлено — до отправки (V2-10)
                    raise _StopRequestedError
                sock.settimeout(remaining())
                sent.append(self._clock())  # §19.2: отправлен с начала sendall
                sock.sendall(request)
                buf = b""
                while len(buf) < limits.max_read_bytes:
                    if stop.is_set():
                        raise _StopRequestedError
                    sock.settimeout(min(limits.poll_s, remaining()))
                    try:
                        chunk = sock.recv(min(16384, limits.max_read_bytes - len(buf)))
                    except TimeoutError:
                        continue
                    if not chunk:
                        break
                    buf += chunk
            except OSError:
                raise _StepFailedError from None
        code, head = final_response(buf)
        received.append(head)
        return code

    def _open(
        self,
        sock: socket.socket,
        address: tuple[str, int],
        stop: threading.Event,
        remaining: Callable[[], float],
    ) -> None:
        """Неблокирующее соединение: остановка и срок шага проверяются не реже `poll_s`."""
        sock.setblocking(False)
        err = sock.connect_ex(address)
        while err != 0:
            if err not in CONNECT_PENDING:
                raise _StepFailedError
            if stop.is_set():
                raise _StopRequestedError
            if self._ready(sock, min(self._limits.poll_s, remaining())):
                err = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                if err != 0:
                    raise _StepFailedError
                break

    @staticmethod
    def _ready(sock: socket.socket, timeout: float) -> bool:
        """Соединение завершено (успех или ошибка — SO_ERROR); Windows: ошибка в exceptfds."""
        _r, writable, failed = select.select([], [sock], [sock], timeout)
        return bool(writable or failed)


def final_status(buf: bytes) -> int:
    return final_response(buf)[0]


def final_response(buf: bytes) -> tuple[int, bytes]:
    """Код и заголовок конечного ответа: промежуточные 1xx (кроме 101) пропускаются; 101,
    только 1xx, неверная строка статуса — отказ шага."""
    pos = 0
    while True:
        match = STATUS_RE.match(buf, pos)
        if match is None:
            raise _StepFailedError
        code = int(match.group(1))
        if code >= 200:
            return code, buf[pos:].partition(b"\r\n\r\n")[0]
        if code == 101:
            raise _StepFailedError  # смена протокола не запрашивалась
        end = buf.find(b"\r\n\r\n", match.start())
        if end < 0:
            raise _StepFailedError
        pos = end + 4
