"""Строгая схема билета области `area-ticket/1` (контракт §7, §11.2)."""

from __future__ import annotations

import json
from typing import Any

import pytest

from nulltrace_webcore.ticket import (
    FORMAT,
    MAX_TICKET_BYTES,
    TTL_S,
    TicketError,
    build_ticket,
    file_digest,
    parse_ticket,
)

D1 = "sha256:" + "1" * 64
D2 = "sha256:" + "2" * 64
AUDIT = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
INSTANCE = "abcdef01-2222-4333-8444-555555555555"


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
        "stand_address": "172.30.0.2",
        "executor_address": "172.30.0.3",
        "zap_address": "172.30.0.4",
        "issued_at": 1_800_000_000,
        "subject": (AUDIT, D2),
    }
    base.update(changes)
    return base


def doc(**changes: Any) -> dict[str, Any]:
    d: dict[str, Any] = json.loads(build_ticket(**args()))
    d.update(changes)
    return d


def raw(d: dict[str, Any]) -> bytes:
    return json.dumps(d).encode()


def test_build_and_parse_execute() -> None:
    data = build_ticket(**args())
    ticket = parse_ticket(data)
    assert (ticket.purpose, ticket.subject) == ("execute", (AUDIT, D2))
    assert ticket.expires_at - ticket.issued_at == TTL_S
    assert json.loads(data)["format"] == FORMAT
    assert json.loads(data)["addresses"]["zap"] == "172.30.0.4"
    assert ticket.zap_address == "172.30.0.4"
    assert file_digest(data).startswith("sha256:")


def test_build_and_parse_admit() -> None:
    data = build_ticket(**args(purpose="admit", subject=(AUDIT, D1)))
    parsed = json.loads(data)
    assert parsed["revision_id"] == AUDIT and parsed["route_set_digest"] == D1
    assert "audit_id" not in parsed
    assert parse_ticket(data).subject == (AUDIT, D1)


@pytest.mark.parametrize(
    "changes",
    [
        {"format": "area-ticket/2"},
        {"purpose": "scan"},
        {"purpose": "admit"},  # поля допуска другого назначения
        {"ticket_id": "F" * 32},
        {"ticket_id": "f" * 31},
        {"area": "Catalog"},
        {"instance": INSTANCE.upper()},
        {"stand_id": ""},
        {"manifest_digest": "sha256:" + "z" * 64},
        {"attestation_digest": D2.upper()},
        {"audit_id": "not-a-uuid"},
        {"plan_digest": None},
        {"addresses": {"stand": "172.30.0.2", "executor": "172.30.0.3"}},
        # T-028 §3: адрес web-zap обязателен; билет T-027 (zap = null) не принимается (fail-closed).
        {"addresses": {"stand": "172.30.0.2", "executor": "172.30.0.3", "zap": None}},
        {"addresses": {"stand": "172.30.0.2", "executor": "172.30.0.3"}},
        {"addresses": {"stand": "172.30.0.2", "executor": "172.30.0.3", "zap": "8.8.8.8"}},
        {"addresses": {"stand": "172.30.0.2", "executor": "172.30.0.3", "zap": "172.30.0.3"}},
        {"addresses": {"stand": "172.30.0.2", "executor": "172.30.0.3", "zap": "172.30.0.2"}},
        {"addresses": {"stand": "172.30.0.2", "executor": "172.30.0.3", "zap": "172.30.0.04"}},
        {"addresses": {"stand": "8.8.8.8", "executor": "172.30.0.3", "zap": "172.30.0.4"}},
        {"addresses": {"stand": "172.030.0.2", "executor": "172.30.0.3", "zap": "172.30.0.4"}},
        {"addresses": {"stand": ["172.30.0.2"], "executor": "172.30.0.3", "zap": "172.30.0.4"}},
        {"issued_at": True},
        {"issued_at": 1_800_000_000.5},
        {"expires_at": 1_800_000_000 + TTL_S + 1},  # срок больше 120 с
        {"expires_at": 1_800_000_000},
        {"url": "http://example.invalid/"},  # лишнее поле
    ],
)
def test_invalid_tickets_rejected(changes: dict[str, Any]) -> None:
    with pytest.raises(TicketError):
        parse_ticket(raw(doc(**changes)))


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"[]",
        b"{" * 3000,
        b'{"format":"area-ticket/1","format":"area-ticket/1"}',
        b"\xff",
        b"x" * (MAX_TICKET_BYTES + 1),
    ],
)
def test_malformed_ticket_files_rejected(data: bytes) -> None:
    with pytest.raises(TicketError):
        parse_ticket(data)


def test_build_refuses_invalid_values() -> None:
    with pytest.raises(TicketError):
        build_ticket(**args(stand_address="10.0.0.300"))
    with pytest.raises(TicketError):
        build_ticket(**args(zap_address="172.30.0.2"))  # совпадает с адресом стенда
    with pytest.raises(TicketError):
        build_ticket(**args(purpose="other"))
