"""Схема `area-seal/1` (T-028 §28.7.14, GATE-I02): выпуск, строгий разбор, digest результата."""

from __future__ import annotations

import json
from typing import Any

import pytest

from nulltrace_webcore import protocol as p
from nulltrace_webcore import seal as s

U = "0b6f2f6e-7f6a-4c1b-9a43-3f1d2b8c9e1"
BINDING = s.SealBinding(
    area="catalog",
    stand_id="catalog",
    instance=U + "0",
    audit_id=U + "1",
    ticket_digest="sha256:" + "a" * 64,
    attestation_digest="sha256:" + "b" * 64,
    identity_digest="sha256:" + "c" * 64,
    gate_boot=U + "2",
    run_id=U + "3",
    result_digest="sha256:" + "d" * 64,
)
NOW = 1_800_000_000


def build(reason: str | None = None) -> bytes:
    return s.build_seal(
        BINDING,
        reason=reason,
        observed_from_ms=(NOW - 60) * 1000,
        observed_to_ms=NOW * 1000,
        issued_at=NOW,
    )


def doc(**changes: Any) -> bytes:
    d: dict[str, Any] = json.loads(build())
    d.update(changes)
    return json.dumps(d).encode()


def test_build_and_parse() -> None:
    seal = s.parse_seal(build())
    assert seal.binding == BINDING
    assert (seal.verdict, seal.reason) == ("PASS", None)
    assert seal.expires_at - seal.issued_at == s.TTL_S == 120
    failed = s.parse_seal(build("area-event"))
    assert (failed.verdict, failed.reason) == ("FAIL", "area-event")


@pytest.mark.parametrize(
    "changes",
    [
        {"format": "area-seal/2"},
        {"verdict": "FAIL"},  # без причины
        {"reason": "area-event"},  # PASS с причиной
        {"verdict": "OK"},
        {"verdict": True},
        {"verdict": "FAIL", "reason": "Причина"},
        {"extra": 1},
        {"run_id": None},
        {"run_id": BINDING.run_id.upper()},
        {"ticket_digest": "a" * 64},
        {"observed_from_ms": NOW * 1000 + 1},  # начало позже конца
        {"observed_to_ms": (NOW + 1) * 1000},  # конец позже выпуска
        {"observed_from_ms": 1.0},
        {"observed_from_ms": True},
        {"issued_at": 0},
        {"expires_at": NOW},
        {"expires_at": NOW + s.TTL_S + 1},
    ],
)
def test_invalid_rejected(changes: dict[str, Any]) -> None:
    with pytest.raises(s.SealError):
        s.parse_seal(doc(**changes))


@pytest.mark.parametrize("field", sorted(s.FIELDS))
def test_every_field_is_required(field: str) -> None:
    d = json.loads(build())
    del d[field]
    with pytest.raises(s.SealError):
        s.parse_seal(json.dumps(d).encode())


@pytest.mark.parametrize("raw", [b"", b"[]", b"{", b"\xff", b" " * (s.MAX_BYTES + 1)])
def test_garbage_rejected(raw: bytes) -> None:
    with pytest.raises(s.SealError):
        s.parse_seal(raw)


def test_duplicate_keys_rejected() -> None:
    raw = build().replace(b'{"area"', b'{"verdict":"FAIL","area"', 1)
    with pytest.raises(s.SealError):
        s.parse_seal(raw)


def test_result_digest_depends_on_every_field() -> None:
    base: dict[str, Any] = {
        "instance": U + "0",
        "audit_id": U + "1",
        "plan_digest": "sha256:" + "e" * 64,
        "ticket_id": "f" * 32,
        "run_id": U + "3",
        "steps_total": 2,
        "steps_done": 2,
        "engine_version": "web-executor-0.2.0",
        "observations_digest": "sha256:" + "1" * 64,
        "session_state": "TERMINATED",
    }
    seen = {s.result_digest(**base)}
    for key, value in base.items():
        changed = value + 1 if isinstance(value, int) else value[:-1] + "9"
        seen.add(s.result_digest(**{**base, key: changed}))
    seen.add(s.result_digest(**{**base, "session_state": None}))  # BLACK_BOX
    assert len(seen) == len(base) + 2


def test_seal_pending_reply() -> None:
    import uuid

    inst = uuid.UUID(U + "0")
    for pending in (None, BINDING.to_json()):
        raw = p.encode_reply(inst, {"pending": pending})
        assert p.decode_reply("seal_pending", raw).fields["pending"] == pending
    bad: list[Any] = [
        {},
        "x",
        1,
        {**BINDING.to_json(), "run_id": "x"},
        {**BINDING.to_json(), "x": 1},
    ]
    for pending in bad:
        with pytest.raises(p.ReplyError):
            p.decode_reply("seal_pending", p.encode_reply(inst, {"pending": pending}))
