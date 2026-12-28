"""Подтверждение чистоты ZAP `area-zap-clear/1` (T-028 §19.1, ZAP-02a): единая схема для хостового
`area-check.sh check` и исполнителя.

Любой экземпляр исполнителя стартует в состоянии «ZAP не доказан» (`ping.available: false`).
Снять его может только этот файл, выпущенный полным `check` области после проверки на хосте, что
web-zap запущен **после** исполнителя и ни один из них не перезапускался: трафик прокси прежних
экземпляров исполнителя пережить такой web-zap не мог. Файл привязан к экземпляру (`instance`),
области, стенду, адресу web-zap и подтверждению области (SHA-256 файла); срок — не больше 900 с.
С билетом аудита (`area-ticket/1`) не связан.

Только стандартная библиотека: модуль выполняется и на хосте (системный python3).
"""

from __future__ import annotations

import ipaddress
import uuid
from dataclasses import dataclass
from typing import Any

from nulltrace_webcore.protocol import DIGEST_RE, ID_RE, UUID_RE, canonical, loads_strict

FORMAT = "area-zap-clear/1"
TTL_S = 900
MAX_BYTES = 4096
FIELDS = frozenset(
    {
        "format",
        "area",
        "stand_id",
        "instance",
        "zap",
        "attestation_digest",
        "issued_at",
        "expires_at",
    }
)


class ZapClearError(ValueError):
    """Файл недействителен: состояние «ZAP не доказан» не снимается."""


@dataclass(frozen=True, slots=True)
class ZapClear:
    area: str
    stand_id: str
    instance: uuid.UUID
    zap_address: str
    attestation_digest: str
    issued_at: int
    expires_at: int


def _str(doc: dict[str, Any], key: str, pattern: Any) -> str:
    value = doc[key]
    if not isinstance(value, str) or pattern.fullmatch(value) is None:
        raise ZapClearError(key)
    return value


def _time(value: Any) -> int:
    if type(value) is not int or value <= 0:
        raise ZapClearError("time")
    return value


def _ipv4(value: Any) -> str:
    if not isinstance(value, str):
        raise ZapClearError("zap")
    try:
        addr = ipaddress.IPv4Address(value)
    except ValueError:
        raise ZapClearError("zap") from None
    if str(addr) != value or not addr.is_private:  # каноническая запись, только частные адреса
        raise ZapClearError("zap")
    return value


def parse_zap_clear(raw: bytes) -> ZapClear:
    """Строгий разбор: размер, строгий JSON, точный набор полей, форматы, срок ≤ TTL."""
    if len(raw) > MAX_BYTES:
        raise ZapClearError("size")
    try:
        doc = loads_strict(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise ZapClearError("json") from None
    if not isinstance(doc, dict) or doc.get("format") != FORMAT:
        raise ZapClearError("format")
    if set(doc) != FIELDS:
        raise ZapClearError("fields")
    issued, expires = _time(doc["issued_at"]), _time(doc["expires_at"])
    if not 0 < expires - issued <= TTL_S:
        raise ZapClearError("ttl")
    return ZapClear(
        area=_str(doc, "area", ID_RE),
        stand_id=_str(doc, "stand_id", ID_RE),
        instance=uuid.UUID(_str(doc, "instance", UUID_RE)),
        zap_address=_ipv4(doc["zap"]),
        attestation_digest=_str(doc, "attestation_digest", DIGEST_RE),
        issued_at=issued,
        expires_at=expires,
    )


def build_zap_clear(
    *,
    area: str,
    stand_id: str,
    instance: str,
    zap_address: str,
    attestation_digest: str,
    issued_at: int,
) -> bytes:
    """Содержимое файла для `check`; проверяется тем же разбором, что и у исполнителя."""
    doc = {
        "format": FORMAT,
        "area": area,
        "stand_id": stand_id,
        "instance": instance,
        "zap": zap_address,
        "attestation_digest": attestation_digest,
        "issued_at": issued_at,
        "expires_at": issued_at + TTL_S,
    }
    raw = canonical(doc) + b"\n"
    parse_zap_clear(raw)
    return raw
