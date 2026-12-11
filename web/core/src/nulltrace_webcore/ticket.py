"""Билет области `area-ticket/1` (контракт v2 §7, §11.2): единая схема для `arm` и исполнителя.

Билет выпускает только оператор командой `area-check.sh arm` после host-side `verify`; исполнитель
читает его из каталога подтверждений (только чтение). Билет одноразовый, срок ≤ 120 с, привязан к
экземпляру исполнителя (`instance`), области, стенду, манифесту, подтверждению области (SHA-256
файла), отпечатку развёртывания, адресам участников, назначению и конкретному допуску:

- `execute` — `audit_id` и `plan_digest`;
- `admit` — `revision_id` и `route_set_digest`.

`addresses` — IPv4 всех трёх участников по `docker inspect`; с T-028 адрес `zap` (web-zap)
обязателен и отличен от адресов стенда и исполнителя (T-028 §3, Q3: версия билета прежняя).
Совместимость — fail-closed: билет T-027 (`zap` = null) исполнитель T-028 не принимает.

Только стандартная библиотека: модуль выполняется и в хостовом `arm` (системный python3).
"""

from __future__ import annotations

import hashlib
import ipaddress
import uuid
from dataclasses import dataclass
from typing import Any

from nulltrace_webcore.protocol import DIGEST_RE, ID_RE, TICKET_RE, UUID_RE, canonical, loads_strict

FORMAT = "area-ticket/1"
TTL_S = 120
MAX_TICKET_BYTES = 4096
PURPOSES = ("admit", "execute")
_COMMON = (
    "format",
    "ticket_id",
    "purpose",
    "area",
    "instance",
    "stand_id",
    "manifest_digest",
    "attestation_digest",
    "fingerprint_digest",
    "addresses",
    "issued_at",
    "expires_at",
)
_SUBJECT = {"execute": ("audit_id", "plan_digest"), "admit": ("revision_id", "route_set_digest")}
ADDRESS_ROLES = ("stand", "executor", "zap")  # все обязательны (T-028 §3)


class TicketError(ValueError):
    """Билет отсутствует в допустимом виде: для исполнителя — `AREA_UNCONFIRMED`."""


@dataclass(frozen=True, slots=True)
class AreaTicket:
    ticket_id: str
    purpose: str
    area: str
    instance: uuid.UUID
    stand_id: str
    manifest_digest: str
    attestation_digest: str
    fingerprint_digest: str
    stand_address: str
    executor_address: str
    zap_address: str
    issued_at: int
    expires_at: int
    subject: tuple[str, str]  # (audit_id, plan_digest) | (revision_id, route_set_digest)


def _ipv4(value: Any) -> str:
    if not isinstance(value, str):
        raise TicketError("address")
    try:
        addr = ipaddress.IPv4Address(value)
    except ValueError:
        raise TicketError("address") from None
    if str(addr) != value or not addr.is_private:  # каноническая запись, только частные адреса
        raise TicketError("address")
    return value


def _str(doc: dict[str, Any], key: str, pattern: Any) -> str:
    value = doc[key]
    if not isinstance(value, str) or pattern.fullmatch(value) is None:
        raise TicketError(key)
    return value


def _time(value: Any) -> int:
    if type(value) is not int or value <= 0:
        raise TicketError("time")
    return value


def parse_ticket(raw: bytes) -> AreaTicket:
    """Строгий разбор: размер, строгий JSON, точный набор полей назначения, форматы, срок ≤ TTL."""
    if len(raw) > MAX_TICKET_BYTES:
        raise TicketError("size")
    try:
        doc = loads_strict(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise TicketError("json") from None
    if not isinstance(doc, dict) or doc.get("format") != FORMAT:
        raise TicketError("format")
    purpose = doc.get("purpose")
    if not isinstance(purpose, str) or purpose not in _SUBJECT:
        raise TicketError("purpose")
    if set(doc) != {*_COMMON, *_SUBJECT[purpose]}:
        raise TicketError("fields")
    addresses = doc["addresses"]
    if not isinstance(addresses, dict) or set(addresses) != set(ADDRESS_ROLES):
        raise TicketError("addresses")
    stand, executor, zap = (_ipv4(addresses[role]) for role in ADDRESS_ROLES)
    if len({stand, executor, zap}) != len(ADDRESS_ROLES):
        raise TicketError("addresses: not distinct")
    issued, expires = _time(doc["issued_at"]), _time(doc["expires_at"])
    if not 0 < expires - issued <= TTL_S:
        raise TicketError("ttl")
    first, second = _SUBJECT[purpose]
    subject = (
        _str(doc, first, UUID_RE),
        _str(doc, second, DIGEST_RE),
    )
    return AreaTicket(
        ticket_id=_str(doc, "ticket_id", TICKET_RE),
        purpose=purpose,
        area=_str(doc, "area", ID_RE),
        instance=uuid.UUID(_str(doc, "instance", UUID_RE)),
        stand_id=_str(doc, "stand_id", ID_RE),
        manifest_digest=_str(doc, "manifest_digest", DIGEST_RE),
        attestation_digest=_str(doc, "attestation_digest", DIGEST_RE),
        fingerprint_digest=_str(doc, "fingerprint_digest", DIGEST_RE),
        stand_address=stand,
        executor_address=executor,
        zap_address=zap,
        issued_at=issued,
        expires_at=expires,
        subject=subject,
    )


def build_ticket(
    *,
    ticket_id: str,
    purpose: str,
    area: str,
    instance: str,
    stand_id: str,
    manifest_digest: str,
    attestation_digest: str,
    fingerprint_digest: str,
    stand_address: str,
    executor_address: str,
    zap_address: str,
    issued_at: int,
    subject: tuple[str, str],
) -> bytes:
    """Содержимое билета для `arm`; проверяется тем же разбором, что и у исполнителя."""
    if purpose not in _SUBJECT:
        raise TicketError("purpose")
    first, second = _SUBJECT[purpose]
    doc: dict[str, Any] = {
        "format": FORMAT,
        "ticket_id": ticket_id,
        "purpose": purpose,
        "area": area,
        "instance": instance,
        "stand_id": stand_id,
        "manifest_digest": manifest_digest,
        "attestation_digest": attestation_digest,
        "fingerprint_digest": fingerprint_digest,
        "addresses": {"stand": stand_address, "executor": executor_address, "zap": zap_address},
        "issued_at": issued_at,
        "expires_at": issued_at + TTL_S,
        first: subject[0],
        second: subject[1],
    }
    raw = canonical(doc) + b"\n"
    parse_ticket(raw)
    return raw


def file_digest(raw: bytes) -> str:
    """SHA-256 содержимого файла (подтверждения или билета)."""
    return "sha256:" + hashlib.sha256(raw).hexdigest()
