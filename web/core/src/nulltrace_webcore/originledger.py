"""Учёт бюджета источника `origin-ledger/1` (T-036; архитектура v0.3.0 §3.4, REQ-214).

Один файл на хосте для всех стеков; ключ — канонический источник `https://имя:443`, а не `site_id`,
ревизия или база. Место резервируется **до** выдачи билета; вернуть его нельзя. Модуль билетов не
выдаёт и сетью не пользуется: его вызовет сценарий оператора (T-037, T-038).

Файл — один канонический JSON с digest. Запись — новый файл, `fsync`, замена, `fsync` каталога, под
блокировкой соседнего файла `.lock`: после сбоя остаётся прежняя или новая версия целиком. Файла
нет, он повреждён, неполон или время ушло назад — отказ. Создание — отдельное действие `init`.

Граница: digest обнаруживает порчу, а не злой умысел. От оператора, который сам удалит, подменит
файл или переведёт часы вперёд, защиты нет.
"""

from __future__ import annotations

import contextlib
import enum
import os
import re
import secrets
import sys
import time
from collections.abc import Iterator
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from nulltrace_webcore.files import FileReadError, read_regular
from nulltrace_webcore.manifest import ManifestError, _keys, canonical, digest, loads
from nulltrace_webcore.site import canonical_origin

if sys.platform == "win32":  # только локальные тесты; рабочий путь — Linux
    import msvcrt
else:
    import fcntl

SCHEMA = "origin-ledger/1"
WINDOW_S = 24 * 3600
MAX_TICKETS = 10
MAX_FAILED_PROBES = 3
MIN_PAUSE_S = 5 * 60
MIN_AUDIT_PAUSE_S = 15 * 60
MAX_LEDGER_BYTES = 1024 * 1024
LOCK_TIMEOUT_S = 5.0

TOP_KEYS = frozenset({"schema", "last_time", "tickets", "digest"})
TICKET_KEYS = frozenset({"ticket_id", "origin", "kind", "reserved_at", "outcome"})
TICKET_ID_RE = re.compile(r"[0-9a-f]{32}")


class TicketKind(enum.StrEnum):
    CONTROL = "control"
    AUDIT = "audit"


class ProbeOutcome(enum.StrEnum):
    CONFIRMED = "CONFIRMED"
    FAILED = "FAILED"  # любой иной исход пробы, в том числе тайм-аут и неясный
    NOT_SENT = "NOT_SENT"  # доказано: проба не отправлялась; билет остаётся учтённым


class LedgerReason(enum.StrEnum):
    MISSING = "MISSING"
    EXISTS = "EXISTS"
    CORRUPT = "CORRUPT"
    BUSY = "BUSY"
    CLOCK_BACKWARDS = "CLOCK_BACKWARDS"
    WRITE_FAILED = "WRITE_FAILED"
    TICKET_LIMIT = "TICKET_LIMIT"
    PROBE_LIMIT = "PROBE_LIMIT"
    TOO_SOON = "TOO_SOON"
    UNKNOWN_TICKET = "UNKNOWN_TICKET"
    OUTCOME_RECORDED = "OUTCOME_RECORDED"


class LedgerError(RuntimeError):
    def __init__(self, reason: LedgerReason) -> None:
        super().__init__(reason.value)
        self.reason = reason


@dataclass(frozen=True, slots=True)
class LedgerTicket:
    ticket_id: str
    origin: str
    kind: TicketKind
    reserved_at: int  # секунды Unix, UTC
    outcome: ProbeOutcome | None = None  # None — исход неизвестен: считается неудачной пробой


def _parse_ticket(raw: Any, last_time: int) -> LedgerTicket:
    t = _keys(raw, TICKET_KEYS, "ticket")
    origin, at = t["origin"], t["reserved_at"]
    if not isinstance(t["ticket_id"], str) or TICKET_ID_RE.fullmatch(t["ticket_id"]) is None:
        raise ManifestError("ticket_id")
    if not isinstance(origin, str) or not origin.startswith("https://"):
        raise ManifestError("origin")
    if canonical_origin(origin[len("https://") :].removesuffix(":443")) != origin:
        raise ManifestError("origin")
    if type(at) is not int or not 0 <= at <= last_time:
        raise ManifestError("reserved_at")
    outcome = None if t["outcome"] is None else ProbeOutcome(t["outcome"])
    return LedgerTicket(t["ticket_id"], origin, TicketKind(t["kind"]), at, outcome)


def _document(tickets: list[LedgerTicket], last_time: int) -> bytes:
    body: dict[str, Any] = {
        "schema": SCHEMA,
        "last_time": last_time,
        "tickets": [
            {
                "ticket_id": t.ticket_id,
                "origin": t.origin,
                "kind": t.kind.value,
                "reserved_at": t.reserved_at,
                "outcome": None if t.outcome is None else t.outcome.value,
            }
            for t in tickets
        ],
    }
    return canonical({**body, "digest": digest(body)})


def _parse(data: bytes) -> tuple[list[LedgerTicket], int]:
    try:
        doc = _keys(loads(data.decode("utf-8")), TOP_KEYS, "ledger")
        last_time = doc["last_time"]
        if doc["schema"] != SCHEMA or type(last_time) is not int or last_time < 0:
            raise ManifestError("header")
        if not isinstance(doc["tickets"], list):
            raise ManifestError("tickets")
        tickets = [_parse_ticket(t, last_time) for t in doc["tickets"]]
        if len({t.ticket_id for t in tickets}) != len(tickets):
            raise ManifestError("ticket_id")
        if _document(tickets, last_time) != data:  # канонический вид и digest
            raise ManifestError("digest")
    except ValueError:  # ManifestError, UnicodeDecodeError, неизвестное значение перечисления
        raise LedgerError(LedgerReason.CORRUPT) from None
    return tickets, last_time


class OriginLedger:
    def __init__(self, path: Path, lock_timeout_s: float = LOCK_TIMEOUT_S) -> None:
        self._path = path
        self._lock_timeout_s = lock_timeout_s

    def init(self, now: int) -> None:
        """Явное первое создание. Существующий файл (любой) не заменяется."""
        with self._locked():
            if os.path.lexists(self._path):
                raise LedgerError(LedgerReason.EXISTS)
            self._write([], _seconds(now))

    def reserve(self, host: str, kind: TicketKind, now: int) -> LedgerTicket:
        """Занять место для одного билета. Возврат — только после прочной записи."""
        origin, now = canonical_origin(host), _seconds(now)
        with self._locked():
            tickets = [t for t in self._read(now) if now - t.reserved_at < WINDOW_S]
            _check_budget([t for t in tickets if t.origin == origin], kind, now)
            ticket = LedgerTicket(secrets.token_hex(16), origin, kind, now)
            self._write([*tickets, ticket], now)
        return ticket

    def record(self, ticket_id: str, outcome: ProbeOutcome, now: int) -> None:
        """Исход пробы — один раз. Место билета не освобождается ни при каком исходе."""
        now = _seconds(now)
        with self._locked():
            tickets = self._read(now)
            index = next((i for i, t in enumerate(tickets) if t.ticket_id == ticket_id), None)
            if index is None:
                raise LedgerError(LedgerReason.UNKNOWN_TICKET)
            if tickets[index].outcome is not None:
                raise LedgerError(LedgerReason.OUTCOME_RECORDED)
            tickets[index] = replace(tickets[index], outcome=outcome)
            self._write(tickets, now)

    def tickets(self, now: int) -> tuple[LedgerTicket, ...]:
        with self._locked():
            return tuple(self._read(_seconds(now)))

    # --- файл ----------------------------------------------------------------------------------

    def _read(self, now: int) -> list[LedgerTicket]:
        try:
            data = read_regular(self._path, MAX_LEDGER_BYTES)
        except FileNotFoundError:
            raise LedgerError(LedgerReason.MISSING) from None
        except (FileReadError, OSError):
            raise LedgerError(LedgerReason.CORRUPT) from None
        tickets, last_time = _parse(data)
        if now < last_time:
            raise LedgerError(LedgerReason.CLOCK_BACKWARDS)
        return tickets

    def _write(self, tickets: list[LedgerTicket], now: int) -> None:
        data = _document(tickets, now)
        if len(data) > MAX_LEDGER_BYTES:
            raise LedgerError(LedgerReason.WRITE_FAILED)
        tmp = self._path.with_name(self._path.name + ".tmp")
        try:
            tmp.unlink(missing_ok=True)  # остаток прерванной записи; пишем только под блокировкой
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
            with os.fdopen(os.open(tmp, flags, 0o600), "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self._path)
            if os.name == "posix":
                fd = os.open(self._path.parent, os.O_RDONLY)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
        except OSError:
            # Запись могла состояться (сбой после замены): билет не выдан, место занято.
            raise LedgerError(LedgerReason.WRITE_FAILED) from None

    @contextlib.contextmanager
    def _locked(self) -> Iterator[None]:
        """Файл блокировки не удаляется: иначе второй процесс заблокировал бы другой файл."""
        flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(self._path.with_name(self._path.name + ".lock"), flags, 0o600)
        except OSError:
            raise LedgerError(LedgerReason.WRITE_FAILED) from None
        try:
            deadline = time.monotonic() + self._lock_timeout_s
            while not _try_lock(fd):
                if time.monotonic() >= deadline:
                    raise LedgerError(LedgerReason.BUSY)
                time.sleep(0.01)
            yield
        finally:
            os.close(fd)  # закрытие снимает блокировку


def _try_lock(fd: int) -> bool:
    try:
        if sys.platform == "win32":
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        else:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return False
    return True


def _seconds(now: int) -> int:
    if type(now) is not int or now < 0:
        raise ValueError("время: целые секунды Unix")
    return now


def _check_budget(tickets: list[LedgerTicket], kind: TicketKind, now: int) -> None:
    """Пределы §3.4 для одного источника за последние 24 часа."""
    if len(tickets) >= MAX_TICKETS:
        raise LedgerError(LedgerReason.TICKET_LIMIT)
    passed = (ProbeOutcome.CONFIRMED, ProbeOutcome.NOT_SENT)
    if sum(t.outcome not in passed for t in tickets) >= MAX_FAILED_PROBES:
        raise LedgerError(LedgerReason.PROBE_LIMIT)
    if any(now - t.reserved_at < MIN_PAUSE_S for t in tickets):
        raise LedgerError(LedgerReason.TOO_SOON)
    if kind is TicketKind.AUDIT and any(
        t.kind is TicketKind.AUDIT and now - t.reserved_at < MIN_AUDIT_PAUSE_S for t in tickets
    ):
        raise LedgerError(LedgerReason.TOO_SOON)
