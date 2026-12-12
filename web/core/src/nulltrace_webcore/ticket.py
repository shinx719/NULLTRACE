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

`area-ticket/2` (T-028 §28.7.2) — билет области со службой gate: адреса по сетям (`stand-net`,
`zap-net`, `ctl-net`), порт стенда, MAC стенда в `stand-net`, `gate_boot` и Id контейнера gate.
Совместимость fail-closed в обе стороны: исполнитель со шлюзом принимает только `/2`
(`parse_ticket_v2`), разбор `/1` (`parse_ticket`) отклоняет `/2` проверкой `format`.

Только стандартная библиотека: модуль выполняется и в хостовом `arm` (системный python3).
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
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


# --- area-ticket/2 (T-028 §28.7.2) ----------------------------------------------------------------

FORMAT_V2 = "area-ticket/2"
# Сеть → роли (ровно эти): executor вне `stand-net` (AG-06), стенд только в `stand-net`.
NETWORK_ROLES: dict[str, tuple[str, ...]] = {
    "stand-net": ("stand", "gate"),
    "zap-net": ("executor", "zap", "gate"),
    "ctl-net": ("executor", "gate"),
}
_V2_EXTRA = ("stand_port", "stand_mac", "gate_boot", "gate_container")
MAC_RE = re.compile(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}")
CONTAINER_RE = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True, slots=True)
class GatedTicket:
    """Проверенный `area-ticket/2`: адреса по сетям; `gate_*` — привязка к экземпляру gate."""

    ticket_id: str
    purpose: str
    area: str
    instance: uuid.UUID
    stand_id: str
    manifest_digest: str
    attestation_digest: str
    fingerprint_digest: str
    addresses: dict[str, dict[str, str]]
    stand_port: int
    stand_mac: str
    gate_boot: str
    gate_container: str
    issued_at: int
    expires_at: int
    subject: tuple[str, str]

    @property
    def stand_address(self) -> str:
        return self.addresses["stand-net"]["stand"]

    @property
    def zap_address(self) -> str:
        return self.addresses["zap-net"]["zap"]

    @property
    def gate_proxy_address(self) -> str:
        return self.addresses["zap-net"]["gate"]

    @property
    def gate_ctl_address(self) -> str:
        return self.addresses["ctl-net"]["gate"]

    @property
    def executor_addresses(self) -> frozenset[str]:
        """`own_ipv4` исполнителя — ровно эти два адреса (§28.7.2 п. 6)."""
        return frozenset(
            {self.addresses["zap-net"]["executor"], self.addresses["ctl-net"]["executor"]}
        )


def _addresses_v2(value: Any) -> dict[str, dict[str, str]]:
    if not isinstance(value, dict) or set(value) != set(NETWORK_ROLES):
        raise TicketError("addresses")
    out: dict[str, dict[str, str]] = {}
    for net, roles in NETWORK_ROLES.items():
        item = value[net]
        if not isinstance(item, dict) or set(item) != set(roles):
            raise TicketError("addresses")
        out[net] = {role: _ipv4(item[role]) for role in roles}
    flat = [ip for item in out.values() for ip in item.values()]
    if len(set(flat)) != len(flat):  # все семь адресов попарно различны
        raise TicketError("addresses: not distinct")
    return out


def _mac(value: Any) -> str:
    if not isinstance(value, str) or MAC_RE.fullmatch(value) is None:
        raise TicketError("stand_mac")
    if int(value[:2], 16) & 1 or value == "00:00:00:00:00:00":  # групповой или нулевой
        raise TicketError("stand_mac")
    return value


def parse_ticket_v2(raw: bytes) -> GatedTicket:
    """Строгий разбор `/2` (§28.7.2 пп. 1–4): точный набор ключей, семь различных частных адресов,
    `stand_port`, `stand_mac`, `gate_boot`, `gate_container`, срок ≤ TTL. `/1` — отказ."""
    if len(raw) > MAX_TICKET_BYTES:
        raise TicketError("size")
    try:
        doc = loads_strict(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise TicketError("json") from None
    if not isinstance(doc, dict) or doc.get("format") != FORMAT_V2:
        raise TicketError("format")
    purpose = doc.get("purpose")
    if not isinstance(purpose, str) or purpose not in _SUBJECT:
        raise TicketError("purpose")
    if set(doc) != {*_COMMON, *_V2_EXTRA, *_SUBJECT[purpose]}:
        raise TicketError("fields")
    addresses = _addresses_v2(doc["addresses"])
    port = doc["stand_port"]
    if type(port) is not int or not 1 <= port <= 65535:
        raise TicketError("stand_port")
    issued, expires = _time(doc["issued_at"]), _time(doc["expires_at"])
    if not 0 < expires - issued <= TTL_S:
        raise TicketError("ttl")
    first, second = _SUBJECT[purpose]
    return GatedTicket(
        ticket_id=_str(doc, "ticket_id", TICKET_RE),
        purpose=purpose,
        area=_str(doc, "area", ID_RE),
        instance=uuid.UUID(_str(doc, "instance", UUID_RE)),
        stand_id=_str(doc, "stand_id", ID_RE),
        manifest_digest=_str(doc, "manifest_digest", DIGEST_RE),
        attestation_digest=_str(doc, "attestation_digest", DIGEST_RE),
        fingerprint_digest=_str(doc, "fingerprint_digest", DIGEST_RE),
        addresses=addresses,
        stand_port=port,
        stand_mac=_mac(doc["stand_mac"]),
        gate_boot=_str(doc, "gate_boot", UUID_RE),
        gate_container=_str(doc, "gate_container", CONTAINER_RE),
        issued_at=issued,
        expires_at=expires,
        subject=(_str(doc, first, UUID_RE), _str(doc, second, DIGEST_RE)),
    )


def build_ticket_v2(
    *,
    ticket_id: str,
    purpose: str,
    area: str,
    instance: str,
    stand_id: str,
    manifest_digest: str,
    attestation_digest: str,
    fingerprint_digest: str,
    addresses: dict[str, dict[str, str]],
    stand_port: int,
    stand_mac: str,
    gate_boot: str,
    gate_container: str,
    issued_at: int,
    subject: tuple[str, str],
) -> bytes:
    """Содержимое `/2` для `arm`; проверяется тем же разбором, что и у исполнителя."""
    if purpose not in _SUBJECT:
        raise TicketError("purpose")
    first, second = _SUBJECT[purpose]
    doc: dict[str, Any] = {
        "format": FORMAT_V2,
        "ticket_id": ticket_id,
        "purpose": purpose,
        "area": area,
        "instance": instance,
        "stand_id": stand_id,
        "manifest_digest": manifest_digest,
        "attestation_digest": attestation_digest,
        "fingerprint_digest": fingerprint_digest,
        "addresses": addresses,
        "stand_port": stand_port,
        "stand_mac": stand_mac,
        "gate_boot": gate_boot,
        "gate_container": gate_container,
        "issued_at": issued_at,
        "expires_at": issued_at + TTL_S,
        first: subject[0],
        second: subject[1],
    }
    raw = canonical(doc) + b"\n"
    parse_ticket_v2(raw)
    return raw
