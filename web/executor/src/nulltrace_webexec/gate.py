"""Шлюз исполнителя: сверка задания, билет `area-ticket/2` и подтверждение области (§4, §7, §11.2;
T-028 §28.7.2).

Каталог подтверждений смонтирован только для чтения; билет выпускает оператор (`area-check.sh arm`).
Все операции — чтение небольших файлов с ограничением размера: под блокировкой движка нет сетевых и
неограниченных по времени операций (review #5). Билет и подтверждение — только обычные файлы
(`nulltrace_webcore.files.read_regular`: ссылка, FIFO, каталог — отказ; FIFO не блокирует
движок; review #8).
Свои адреса — актуальные IPv4 из таблицы локальных адресов ядра при каждой проверке (`own_ipv4s`,
V2-08), не кэш и не `/etc/hosts`; с gate их ровно два: `zap-net.executor` и `ctl-net.executor`
(§28.7.2 п. 6). Билет `/1` не принимается (совместимость fail-closed, §28.7.2 п. 5). `gate_boot`
билета равен `gate_boot` подтверждения области (AG-04: подтверждение записано после сверки `boot`
по журналу контейнера и `/v1/state`).

`verify` — проверка без побочных эффектов, результат — снимок (`Ticket.snapshot`: SHA-256 файла
билета и файла подтверждения). `consume` повторяет все проверки непосредственно перед запуском,
сравнивает снимок (замена файла между `check` и `commit` — отказ) и запоминает `ticket_id` до
истечения его срока (не более `MAX_USED` записей; при заполнении — отказ).
"""

from __future__ import annotations

import dataclasses
import datetime
import ipaddress
import os
import time
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol

from nulltrace_webcore.files import FileReadError, read_regular
from nulltrace_webcore.protocol import Admit, ErrorCode, Job, loads_strict
from nulltrace_webcore.ticket import GatedTicket, TicketError, file_digest, parse_ticket_v2

from nulltrace_webexec.engine import AreaBinding, GateBinding, Ticket

if TYPE_CHECKING:
    from nulltrace_webexec.stand import VerifiedPlan

ATTEST_FRESH_S = 900  # подтверждение для допуска и исполнения — не старше (контракт §7 п. 1)
MAX_USED = 1000
MAX_ATTEST_BYTES = 64 * 1024
MAX_TICKET_BYTES = 4096
CLOCK_SKEW_S = 5  # билет выпущен на том же хосте: допуск расхождения часов контейнера и хоста
MARKER_PREFIXES = ("unclean-", "pending-")  # неподтверждённая очистка / незавершённая операция
UNCONFIRMED = ErrorCode.AREA_UNCONFIRMED


def _read(path: Path, limit: int) -> bytes | None:
    """Файл `/proc` (псевдофайл) не больше лимита; ошибка — None."""
    try:
        with path.open("rb") as fh:
            data = fh.read(limit + 1)
    except OSError:
        return None
    return data if len(data) <= limit else None


def _read_file(path: Path, limit: int) -> bytes | None:
    """Билет или подтверждение: только обычный файл не больше лимита; иначе None (fail-closed)."""
    try:
        return read_regular(path, limit)
    except (OSError, FileReadError):
        return None


def _iso(value: Any) -> float | None:
    if not isinstance(value, str):
        return None
    try:
        moment = datetime.datetime.fromisoformat(value)
    except ValueError:
        return None
    if moment.tzinfo is None:
        return None
    return moment.timestamp()


class TicketVerifier:
    def __init__(
        self,
        directory: Path,
        *,
        area: str,
        stand_id: str,
        manifest_digest: str,
        instance: uuid.UUID,
        own_addresses: Callable[[], frozenset[str] | None],
        netns_ok: Callable[[], bool],
        now: Callable[[], float] = time.time,
    ) -> None:
        self._dir = directory
        self._area = area
        self._stand_id = stand_id
        self._manifest_digest = manifest_digest
        self._instance = instance
        self._own_addresses = own_addresses
        self._netns_ok = netns_ok
        self._now = now
        self._used: dict[str, int] = {}  # ticket_id → expires_at

    def verify(self, purpose: str, subject: tuple[str, str]) -> ErrorCode | Ticket:
        """Снимок действительного билета или `AREA_UNCONFIRMED`; без побочных эффектов."""
        found = self._load(purpose, subject)
        if found is None:
            return UNCONFIRMED
        ticket, snapshot = found
        return Ticket(
            ticket.ticket_id,
            snapshot,
            stand_address=ticket.stand_address,
            zap_address=ticket.zap_address,
            gate=GateBinding(
                ctl_address=ticket.gate_ctl_address,
                proxy_address=ticket.gate_proxy_address,
                boot=ticket.gate_boot,
                stand_port=ticket.stand_port,
                stand_mac=ticket.stand_mac,
            ),
            area=AreaBinding(
                ticket_digest=snapshot.split("|")[0],
                attestation_digest=ticket.attestation_digest,
                identity_digest=ticket.fingerprint_digest,
                issued_at=ticket.issued_at,
            ),
        )

    def consume(self, ticket: Ticket, purpose: str, subject: tuple[str, str]) -> ErrorCode | None:
        """Повторная проверка непосредственно перед запуском и потребление **этого** снимка."""
        found = self._load(purpose, subject)
        if found is None or found[1] != ticket.snapshot or found[0].ticket_id != ticket.ticket_id:
            return UNCONFIRMED
        self._purge()
        if len(self._used) >= MAX_USED:
            return UNCONFIRMED
        self._used[ticket.ticket_id] = found[0].expires_at
        return None

    # --- внутреннее ----------------------------------------------------------------------------

    def _purge(self) -> None:
        now = self._now()
        for key in [k for k, exp in self._used.items() if exp <= now]:
            del self._used[key]

    def _markers_present(self) -> bool:
        try:
            names = os.listdir(self._dir)
        except OSError:
            return True  # каталог не читается — fail-closed
        return any(n.startswith(MARKER_PREFIXES) for n in names)

    def _load(self, purpose: str, subject: tuple[str, str]) -> tuple[GatedTicket, str] | None:
        if self._markers_present():
            return None
        raw = _read_file(self._dir / f"{self._area}.ticket.json", MAX_TICKET_BYTES)
        attest = _read_file(self._dir / f"{self._area}.json", MAX_ATTEST_BYTES)
        if raw is None or attest is None:
            return None
        try:
            ticket = parse_ticket_v2(raw)
        except TicketError:
            return None
        now = self._now()
        self._purge()
        if (
            ticket.purpose != purpose
            or ticket.subject != subject
            or ticket.instance != self._instance
            or ticket.area != self._area
            or ticket.stand_id != self._stand_id
            or ticket.manifest_digest != self._manifest_digest
            or not ticket.issued_at <= now + CLOCK_SKEW_S
            or not now < ticket.expires_at
            or ticket.ticket_id in self._used
            or ticket.attestation_digest != file_digest(attest)
            or not self._attestation_ok(attest, ticket, now)
            or ticket.executor_addresses != self._own_addresses()
            or not self._netns_ok()
        ):
            return None
        return ticket, f"{file_digest(raw)}|{ticket.attestation_digest}"

    def _attestation_ok(self, raw: bytes, ticket: GatedTicket, now: float) -> bool:
        try:
            doc = loads_strict(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError):
            return False
        if not isinstance(doc, dict):
            return False
        checked, expires = _iso(doc.get("checked_at")), _iso(doc.get("expires_at"))
        return (
            doc.get("schema") == "area-attestation/1"
            and doc.get("area") == self._area
            and doc.get("manifest_digest") == self._manifest_digest
            and doc.get("fingerprint_digest") == ticket.fingerprint_digest
            and doc.get("gate_boot") == ticket.gate_boot
            and checked is not None
            and expires is not None
            and checked - CLOCK_SKEW_S <= now <= checked + ATTEST_FRESH_S
            and now < expires
        )


def own_ipv4s(proc: Path = Path("/proc")) -> frozenset[str] | None:
    """Актуальные IPv4 исполнителя в сетях области (V2-08): все локальные адреса вне 127.0.0.0/8.

    Источник — таблица маршрутизации ядра своего сетевого пространства (`/proc/net/fib_trie`, записи
    `/32 host LOCAL`), читается при каждой проверке. Нет адресов или таблица не прочитана —
    неопределённость, None (билет не принимается); билет требует точного равенства множеств.
    """
    data = _read(proc / "net/fib_trie", 256 * 1024)
    if data is None:
        return None
    found: set[ipaddress.IPv4Address] = set()
    last: str | None = None
    for line in data.decode("ascii", "replace").splitlines():
        text = line.strip()
        if text.startswith("|-- "):
            last = text[4:]
        elif text == "/32 host LOCAL" and last is not None:
            try:
                addr = ipaddress.IPv4Address(last)
            except ValueError:
                return None
            if not addr.is_loopback:
                found.add(addr)
    return frozenset(str(a) for a in found) if found else None


def netns_isolated(proc: Path = Path("/proc")) -> bool:
    """Проверка своего сетевого пространства по критерию area-check (`probe.py route`, `ipv6`).

    Нет маршрута IPv4 по умолчанию; у **каждого** интерфейса, кроме `lo`, `disable_ipv6` = 1 и ни у
    одного из них нет адресов IPv6 (`conf/all` не используется: у `lo` IPv6 остаётся включённым).
    Не прочитано, значение не 1 или интерфейсов кроме `lo` нет — не подтверждено (False).
    """
    routes = _read(proc / "net/route", 64 * 1024)
    dev = _read(proc / "net/dev", 64 * 1024)
    if routes is None or dev is None:
        return False
    for line in routes.decode("ascii", "replace").splitlines()[1:]:
        fields = line.split()
        if len(fields) > 1 and fields[1] == "00000000":
            return False
    lines = dev.decode("ascii", "replace").splitlines()[2:]
    names = (ln.split(":", 1)[0].strip() for ln in lines if ":" in ln)
    ifaces = [n for n in names if n and n != "lo"]
    if not ifaces:
        return False
    inet6_path = proc / "net/if_inet6"
    inet6 = _read(inet6_path, 64 * 1024) if inet6_path.exists() else b""
    if inet6 is None:
        return False
    rows = (ln.split() for ln in inet6.decode("ascii", "replace").splitlines())
    with_addr = {row[5] for row in rows if len(row) >= 6}
    if with_addr - {"lo"}:
        return False
    for name in ifaces:
        flag = _read(proc / "sys/net/ipv6/conf" / name / "disable_ipv6", 16)
        if flag is None or flag.strip() != b"1":
            return False
    return True


class StandChecks(Protocol):
    """Независимая сверка по своему манифесту (`stand.TrustedStand`)."""

    def check_job(self, job: Job) -> ErrorCode | VerifiedPlan: ...

    def check_admit(self, request: Admit) -> ErrorCode | str: ...


class AreaGate:
    """Пп. 5–6 §4: сверка задания по своему манифесту, затем билет области. Реализует `engine.Gate`.

    `check` возвращает снимок билета вместе с проверенным планом; `commit` потребляет этот снимок,
    Runner получает его же — план и адрес стенда не перечитываются и не подменяются (review #7).
    """

    def __init__(self, verifier: TicketVerifier, stand: StandChecks) -> None:
        self._verifier = verifier
        self._stand = stand

    def check(self, job: Job) -> ErrorCode | Ticket:
        plan = self._stand.check_job(job)
        if isinstance(plan, ErrorCode):
            return plan
        ticket = self._verifier.verify("execute", (str(job.audit_id), job.plan_digest))
        if isinstance(ticket, ErrorCode):
            return ticket
        return dataclasses.replace(ticket, plan=plan)

    def commit(self, job: Job, ticket: Ticket) -> ErrorCode | None:
        if ticket.plan is None:
            return UNCONFIRMED  # снимок не из `check` этого шлюза
        return self._verifier.consume(ticket, "execute", (str(job.audit_id), job.plan_digest))

    def admit(self, request: Admit) -> tuple[ErrorCode | None, str | None]:
        digest = self._stand.check_admit(request)
        if isinstance(digest, ErrorCode):
            return digest, None
        subject = (str(request.revision_id), digest)
        ticket = self._verifier.verify("admit", subject)
        if isinstance(ticket, ErrorCode):
            return ticket, None
        reason = self._verifier.consume(ticket, "admit", subject)
        return (reason, None) if reason is not None else (None, ticket.ticket_id)
