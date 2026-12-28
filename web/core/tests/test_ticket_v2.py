"""Строгая схема билета области со службой gate `area-ticket/2` (T-028 §28.7.2)."""

from __future__ import annotations

import copy
import json
from typing import Any

import pytest

from nulltrace_webcore.ticket import (
    FORMAT,
    FORMAT_V2,
    MAX_TICKET_BYTES,
    TicketError,
    build_ticket,
    build_ticket_v2,
    parse_ticket,
    parse_ticket_v2,
)

D1 = "sha256:" + "1" * 64
D2 = "sha256:" + "2" * 64
AUDIT = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
INSTANCE = "abcdef01-2222-4333-8444-555555555555"
BOOT = "0b0b0b0b-1111-4222-8333-444444444444"
ADDRESSES = {
    "stand-net": {"stand": "10.231.41.18", "gate": "10.231.41.19"},
    "zap-net": {"executor": "10.231.41.2", "zap": "10.231.41.3", "gate": "10.231.41.4"},
    "ctl-net": {"executor": "10.231.41.34", "gate": "10.231.41.35"},
}


def args(**changes: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "ticket_id": "f" * 32,
        "purpose": "execute",
        "area": "catalog",
        "instance": INSTANCE,
        "stand_id": "catalog",
        "manifest_digest": D1,
        "attestation_digest": D2,
        "fingerprint_digest": D1,
        "addresses": copy.deepcopy(ADDRESSES),
        "stand_port": 8080,
        "stand_mac": "02:42:0a:e7:29:12",
        "gate_boot": BOOT,
        "gate_container": "c" * 64,
        "issued_at": 1_800_000_000,
        "subject": (AUDIT, D2),
    }
    base.update(changes)
    return base


def doc(**changes: Any) -> dict[str, Any]:
    d: dict[str, Any] = json.loads(build_ticket_v2(**args()))
    d.update(changes)
    return d


def raw(d: dict[str, Any]) -> bytes:
    return json.dumps(d).encode()


def test_build_and_parse() -> None:
    t = parse_ticket_v2(build_ticket_v2(**args()))
    assert t.stand_address == "10.231.41.18"
    assert t.zap_address == "10.231.41.3"
    assert t.gate_proxy_address == "10.231.41.4"
    assert t.gate_ctl_address == "10.231.41.35"
    assert t.executor_addresses == {"10.231.41.2", "10.231.41.34"}
    assert (t.stand_port, t.stand_mac, t.gate_boot) == (8080, "02:42:0a:e7:29:12", BOOT)
    assert t.expires_at - t.issued_at == 120
    assert t.subject == (AUDIT, D2)


def test_admit_purpose() -> None:
    a = args(purpose="admit")
    t = parse_ticket_v2(build_ticket_v2(**a))
    assert t.purpose == "admit"
    assert set(json.loads(build_ticket_v2(**a))) >= {"revision_id", "route_set_digest"}


def _without(net: str, role: str) -> dict[str, Any]:
    a = copy.deepcopy(ADDRESSES)
    del a[net][role]
    return a


def _with(net: str, role: str, ip: str) -> dict[str, Any]:
    a = copy.deepcopy(ADDRESSES)
    a[net][role] = ip
    return a


@pytest.mark.parametrize(
    "changes",
    [
        {"format": FORMAT},
        {"format": "area-ticket/3"},
        {"extra": 1},
        {"stand_port": 0},
        {"stand_port": 65536},
        {"stand_port": "8080"},
        {"stand_port": True},
        {"stand_mac": "02:42:0A:E7:29:12"},  # только нижний регистр
        {"stand_mac": "03:42:0a:e7:29:12"},  # групповой
        {"stand_mac": "00:00:00:00:00:00"},
        {"stand_mac": "02-42-0a-e7-29-12"},
        {"gate_boot": "not-a-uuid"},
        {"gate_boot": BOOT.upper()},
        {"gate_container": "c" * 63},
        {"gate_container": "C" * 64},
        {"addresses": _without("ctl-net", "executor")},
        {
            "addresses": _with("stand-net", "executor", "10.231.41.20")
        },  # AG-06: executor ∉ stand-net
        {"addresses": {**copy.deepcopy(ADDRESSES), "area": {"stand": "10.231.41.50"}}},
        {"addresses": _with("zap-net", "zap", "10.231.41.18")},  # совпадает с адресом стенда
        {"addresses": _with("ctl-net", "gate", "10.231.41.4")},  # один адрес gate в двух сетях
        {"addresses": _with("zap-net", "zap", "8.8.8.8")},  # не частный
        {"addresses": _with("zap-net", "zap", "10.231.041.3")},  # не каноническая запись
        {"expires_at": 1_800_000_121},
        {"expires_at": 1_800_000_000},
    ],
)
def test_invalid_rejected(changes: dict[str, Any]) -> None:
    with pytest.raises(TicketError):
        parse_ticket_v2(raw(doc(**changes)))


def test_missing_field_rejected() -> None:
    for key in ("stand_port", "stand_mac", "gate_boot", "gate_container", "addresses"):
        d = doc()
        del d[key]
        with pytest.raises(TicketError):
            parse_ticket_v2(raw(d))


def test_size_limit() -> None:
    with pytest.raises(TicketError):
        parse_ticket_v2(b" " * (MAX_TICKET_BYTES + 1))


def test_compatibility_fail_closed_both_ways() -> None:
    """§28.7.2 п. 5: `/1` не принимается разбором `/2`, `/2` — разбором `/1`."""
    v1 = build_ticket(
        ticket_id="f" * 32,
        purpose="execute",
        area="catalog",
        instance=INSTANCE,
        stand_id="catalog",
        manifest_digest=D1,
        attestation_digest=D2,
        fingerprint_digest=D1,
        stand_address="172.30.0.2",
        executor_address="172.30.0.3",
        zap_address="172.30.0.4",
        issued_at=1_800_000_000,
        subject=(AUDIT, D2),
    )
    with pytest.raises(TicketError, match="format"):
        parse_ticket_v2(v1)
    with pytest.raises(TicketError, match="format"):
        parse_ticket(build_ticket_v2(**args()))
    assert json.loads(build_ticket_v2(**args()))["format"] == FORMAT_V2


def test_build_refuses_invalid() -> None:
    with pytest.raises(TicketError):
        build_ticket_v2(**args(stand_mac="ff:ff:ff:ff:ff:ff"))
    with pytest.raises(TicketError):
        build_ticket_v2(**args(purpose="other"))
