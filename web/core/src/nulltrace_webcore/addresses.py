"""Политика наборов DNS и адресов внешнего сайта (T-036; архитектура v0.3.0 §6.3, REQ-211).

Чистая функция над **предоставленными** ответами: имён не разрешает и соединений не открывает.
Каждый адрес A и AAAA обязан быть глобальным; один запрещённый — отказ всему набору. Параметра,
который ослабляет политику (например, для документационных подсетей в тестах), нет.
"""

from __future__ import annotations

import enum
import ipaddress
from collections.abc import Iterable
from dataclasses import dataclass

MAX_ADDRESSES = 64

# IANA Special-Purpose Address Registries. `is_global` недостаточно (опыт C): список явный.
FORBIDDEN_V4 = tuple(
    ipaddress.IPv4Network(n)
    for n in (
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
        "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.31.196.0/24", "192.52.193.0/24",
        "192.88.99.0/24", "192.168.0.0/16", "192.175.48.0/24", "198.18.0.0/15", "198.51.100.0/24",
        "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
    )
)  # fmt: skip
GLOBAL_V6 = ipaddress.IPv6Network("2000::/3")  # вне её: loopback, ULA, link-local, NAT64, mapped
FORBIDDEN_V6 = tuple(
    ipaddress.IPv6Network(n)
    for n in ("2001::/23", "2001:db8::/32", "2002::/16", "2620:4f:8000::/48", "3fff::/20")
)

Address = ipaddress.IPv4Address | ipaddress.IPv6Address


class AnswerStatus(enum.StrEnum):
    OK = "OK"  # есть записи запрошенного типа
    NODATA = "NODATA"  # достоверный ответ: имя есть, записей этого типа нет
    ERROR = "ERROR"
    EMPTY = "EMPTY"  # пустой или неразборчивый ответ
    TRUNCATED = "TRUNCATED"
    TIMEOUT = "TIMEOUT"
    AMBIGUOUS = "AMBIGUOUS"


@dataclass(frozen=True, slots=True)
class Answer:
    status: AnswerStatus
    addresses: tuple[str, ...] = ()


class AddressReason(enum.StrEnum):
    ANSWER_INVALID = "ANSWER_INVALID"
    HOST_ADDRESSES_UNKNOWN = "HOST_ADDRESSES_UNKNOWN"
    ADDRESS_FORBIDDEN = "ADDRESS_FORBIDDEN"
    NO_IPV4 = "NO_IPV4"
    ADDRESS_CHANGED = "ADDRESS_CHANGED"


class AddressError(ValueError):
    """Отказ политики; адрес в сообщение не попадает."""

    def __init__(self, reason: AddressReason) -> None:
        super().__init__(reason.value)
        self.reason = reason


@dataclass(frozen=True, slots=True)
class AddressSet:
    a: frozenset[ipaddress.IPv4Address]
    aaaa: frozenset[ipaddress.IPv6Address]
    pinned: ipaddress.IPv4Address  # наименьший адрес набора A


def _parse(text: str) -> Address:
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        raise AddressError(AddressReason.ANSWER_INVALID) from None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        # Отказ до сравнения записи: `str()` такого адреса зависит от версии Python. Для адреса
        # хоста это тоже отказ: иначе соответствующий IPv4 остался бы вне запрета.
        raise AddressError(AddressReason.ADDRESS_FORBIDDEN)
    if str(address) != text:  # только каноническая запись; зона (`%eth0`) отсекается политикой
        raise AddressError(AddressReason.ANSWER_INVALID)
    return address


def is_allowed(address: Address) -> bool:
    if not address.is_global or address.is_multicast:
        return False
    if isinstance(address, ipaddress.IPv4Address):
        return not any(address in n for n in FORBIDDEN_V4)
    return (
        address.scope_id is None
        and address in GLOBAL_V6
        and not any(address in n for n in FORBIDDEN_V6)
    )


def _records[T: Address](answer: Answer, kind: type[T], host: frozenset[Address]) -> frozenset[T]:
    ok = answer.status is AnswerStatus.OK
    if not ok and answer.status is not AnswerStatus.NODATA:
        raise AddressError(AddressReason.ANSWER_INVALID)
    if ok is not bool(answer.addresses) or len(answer.addresses) > MAX_ADDRESSES:
        raise AddressError(AddressReason.ANSWER_INVALID)
    out: set[T] = set()
    for text in answer.addresses:
        address = _parse(text)
        if not isinstance(address, kind):
            raise AddressError(AddressReason.ANSWER_INVALID)
        if not is_allowed(address) or address in host:
            raise AddressError(AddressReason.ADDRESS_FORBIDDEN)
        out.add(address)
    return frozenset(out)


def evaluate(a: Answer, aaaa: Answer, host_addresses: Iterable[str]) -> AddressSet:
    """Проверить оба набора и выбрать адрес. `host_addresses` — все адреса самого хоста; пустой
    список означает, что они не определены: отказ."""
    host = frozenset(_parse(x) for x in host_addresses)
    if not host:
        raise AddressError(AddressReason.HOST_ADDRESSES_UNKNOWN)
    v4 = _records(a, ipaddress.IPv4Address, host)
    v6 = _records(aaaa, ipaddress.IPv6Address, host)
    if not v4:
        raise AddressError(AddressReason.NO_IPV4)
    return AddressSet(v4, v6, min(v4))


def require_unchanged(
    before: AddressSet, a: Answer, aaaa: Answer, host_addresses: Iterable[str]
) -> None:
    """Повторная проверка перед печатью: наборы A и AAAA в точности равны; порядок не важен."""
    after = evaluate(a, aaaa, host_addresses)
    if (after.a, after.aaaa) != (before.a, before.aaaa):
        raise AddressError(AddressReason.ADDRESS_CHANGED)
