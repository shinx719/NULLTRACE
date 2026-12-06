"""HTTP Runner BLACK_BOX (контракт v2 §7 п. 4, §9; архитектура §6.5, §6.6; review #8, #11).

Исполняет **только** проверенный снимок допуска (`engine.Ticket`): план `VerifiedPlan` из
доверенного манифеста и адрес стенда из потреблённого билета. Манифест и билет повторно не
читаются; задание (`Job`) используется только для сверки со снимком.

- DNS: до первого шага имя стенда из манифеста разрешается встроенным DNS Docker (127.0.0.11) с
  проверкой ответа (идентификатор, флаги, вопрос, ровно одна запись A IN); адрес должен совпасть с
  адресом стенда из билета, иначе `FAILED/AREA_CHANGED` без запросов. После последнего шага проверка
  повторяется (расхождение — `FAILED/AREA_CHANGED`).
- HTTP: соединение с **проверенным IP** (без повторного разрешения), `Host` — из манифеста,
  `Connection: close`; редиректы не выполняются (3xx — обычный ответ шага); тело не передаётся.
- Лимиты `web-policy/1`: тайм-аут запроса 5 с (абсолютный срок шага), пауза между запросами ≥ 0,25 с
  (не больше одного запроса одновременно), чтение ответа ≤ 64 КиБ (чтение прекращается, код
  сохраняется), общий срок прогона — `TIMEOUT`.
- Остановка: событие `stop` проверяется до каждого шага, в паузе и при каждом ожидании сокета (не
  реже `poll_s`); прогон возвращает `STOPPED` после закрытия сокета.
- V2-07: все сетевые операции выполняются в потоке прогона, сокеты закрываются до возврата итога;
  фоновых потоков и операций после конечного состояния нет.
- Ответы стенда (заголовки, тела) не журналируются и не сохраняются: проверяется только строка
  статуса. Наблюдения передаются в T-028.

Ошибка транспорта, тайм-аут шага, некорректная строка статуса — `FAILED/STEP_FAILED`; прогон
прекращается на первом отказе (без частичных результатов).
"""

from __future__ import annotations

import logging
import re
import secrets
import socket
import struct
import threading
import time
from collections.abc import Callable
from contextlib import closing
from dataclasses import dataclass

from nulltrace_webcore.protocol import Job, ResultError, State

from nulltrace_webexec.engine import RunReport, Ticket

log = logging.getLogger("nulltrace_webexec.runner")

DOCKER_DNS = ("127.0.0.11", 53)
USER_AGENT = "nulltrace-web-executor/0.2.0"
STATUS_RE = re.compile(rb"HTTP/1\.[01] ([1-5][0-9]{2})(?: [\x20-\x7e]*)?\r?\n")
LABEL_RE = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")
SAFE_PATH_RE = re.compile(r"/[\x21-\x7e]*")  # путь из манифеста: печатный ASCII без пробелов
METHODS = frozenset({"GET", "HEAD"})


@dataclass(frozen=True, slots=True)
class RunnerLimits:
    request_timeout_s: float = 5.0  # абсолютный срок одного шага (соединение, отправка, чтение)
    pause_s: float = 0.25  # пауза между запросами
    max_read_bytes: int = 65536  # чтение ответа исполнителем
    total_timeout_s: float = 900.0  # общий срок прогона
    dns_timeout_s: float = 2.0
    poll_s: float = 0.25  # период проверки остановки при ожидании сокета


# Разрешение имени: (имя, срок, с) → IPv4 или None (нет ответа, неверный ответ, не одна запись).
Resolver = Callable[[str, float], str | None]
Connector = Callable[[tuple[str, int], float], socket.socket]


def _connect(address: tuple[str, int], timeout: float) -> socket.socket:
    return socket.create_connection(address, timeout=timeout)  # IP-литерал: без DNS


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
    """Один запрос A к встроенному DNS Docker; первый полученный ответ должен пройти проверку."""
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
    except OSError:
        return None
    return parse_a_response(packet, query_id, question)


# --- HTTP ----------------------------------------------------------------------------------------


class _StopRequestedError(Exception):
    """Остановка запрошена во время шага."""


class _StepFailedError(Exception):
    """Шаг не выполнен: транспорт, срок шага, некорректная строка статуса."""


class HttpRunner:
    """`engine.Runner` для BLACK_BOX. Вызывается движком в отдельном потоке прогона."""

    def __init__(
        self,
        limits: RunnerLimits | None = None,
        resolve: Resolver = resolve_a,
        connect: Connector = _connect,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._limits = limits or RunnerLimits()
        self._resolve = resolve
        self._connect = connect
        self._clock = clock

    def __call__(
        self,
        job: Job,
        ticket: Ticket,
        stop: threading.Event,
        progress: Callable[[int, int], None],
    ) -> RunReport:
        total = len(job.route_ids)
        plan, address = ticket.plan, ticket.stand_address
        if (
            plan is None
            or address is None
            or plan.audit_id != str(job.audit_id)
            or plan.plan_digest != job.plan_digest
            or plan.stand_id != job.stand_id
            or plan.manifest_digest != job.manifest_digest
            or plan.scheme != "http"
            or len(plan.requests) != total
            or any(
                r.method not in METHODS or not SAFE_PATH_RE.fullmatch(r.path) for r in plan.requests
            )
            or _qname(plan.host) is None
        ):
            log.error("job %s: admission snapshot does not match the job", job.audit_id)
            return RunReport(State.FAILED, ResultError.INTERNAL, total, 0)
        limits = self._limits
        deadline = self._clock() + limits.total_timeout_s

        def report(state: State, error: ResultError | None, done: int) -> RunReport:
            return RunReport(state, error, total, done)

        if stop.is_set():
            return report(State.STOPPED, None, 0)
        if self._resolve(plan.host, limits.dns_timeout_s) != address:
            log.warning("job %s: stand address changed before the run", job.audit_id)
            return report(State.FAILED, ResultError.AREA_CHANGED, 0)
        host_header = plan.host if plan.port == 80 else f"{plan.host}:{plan.port}"
        done = 0
        for step in plan.requests:
            if done and stop.wait(limits.pause_s):
                return report(State.STOPPED, None, done)
            if stop.is_set():
                return report(State.STOPPED, None, done)
            if self._clock() >= deadline:
                return report(State.FAILED, ResultError.TIMEOUT, done)
            request = (
                f"{step.method} {step.path} HTTP/1.1\r\nHost: {host_header}\r\n"
                f"User-Agent: {USER_AGENT}\r\nAccept: */*\r\nConnection: close\r\n\r\n"
            ).encode("ascii")
            try:
                self._exchange((address, plan.port), request, stop, deadline)
            except _StopRequestedError:
                return report(State.STOPPED, None, done)
            except _StepFailedError:
                if self._clock() >= deadline:
                    return report(State.FAILED, ResultError.TIMEOUT, done)
                log.warning("job %s: step %d failed", job.audit_id, step.ordinal)
                return report(State.FAILED, ResultError.STEP_FAILED, done)
            done += 1
            progress(done, total)
        if self._resolve(plan.host, limits.dns_timeout_s) != address:
            log.warning("job %s: stand address changed during the run", job.audit_id)
            return report(State.FAILED, ResultError.AREA_CHANGED, done)
        return report(State.COMPLETED, None, done)

    def _exchange(
        self,
        address: tuple[str, int],
        request: bytes,
        stop: threading.Event,
        run_deadline: float,
    ) -> int:
        """Один запрос и ответ; код статуса. Сокет закрывается до возврата в любом исходе."""
        limits = self._limits
        end = min(self._clock() + limits.request_timeout_s, run_deadline)

        def remaining() -> float:
            left = end - self._clock()
            if left <= 0:
                raise _StepFailedError
            return left

        try:
            sock = self._connect(address, remaining())
        except OSError:
            raise _StepFailedError from None
        with closing(sock):
            try:
                sock.settimeout(remaining())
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
        match = STATUS_RE.match(buf)
        if match is None:
            raise _StepFailedError
        return int(match.group(1))
