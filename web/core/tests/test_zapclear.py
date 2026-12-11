"""Схема `area-zap-clear/1` (T-028 §19.1): выпуск и строгий разбор."""

from __future__ import annotations

import json
from typing import Any

import pytest

from nulltrace_webcore.zapclear import (
    FORMAT,
    MAX_BYTES,
    TTL_S,
    ZapClearError,
    build_zap_clear,
    parse_zap_clear,
)

INSTANCE = "0b6f2f6e-7f6a-4c1b-9a43-3f1d2b8c9e10"
D1 = "sha256:" + "a" * 64


def args(**changes: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "area": "catalog",
        "stand_id": "catalog",
        "instance": INSTANCE,
        "zap_address": "172.30.0.4",
        "attestation_digest": D1,
        "issued_at": 1_800_000_000,
    }
    base.update(changes)
    return base


def doc(**changes: Any) -> dict[str, Any]:
    d: dict[str, Any] = json.loads(build_zap_clear(**args()))
    d.update(changes)
    return d


def test_build_and_parse() -> None:
    clear = parse_zap_clear(build_zap_clear(**args()))
    assert str(clear.instance) == INSTANCE
    assert (clear.area, clear.stand_id, clear.zap_address) == ("catalog", "catalog", "172.30.0.4")
    assert clear.expires_at - clear.issued_at == TTL_S


@pytest.mark.parametrize(
    "changes",
    [
        {"format": "area-zap-clear/2"},
        {"format": "area-ticket/1"},
        {"instance": "not-a-uuid"},
        {"instance": INSTANCE.upper()},
        {"zap": None},
        {"zap": "8.8.8.8"},
        {"zap": "172.030.0.4"},
        {"zap": ["172.30.0.4"]},
        {"area": "Catalog"},
        {"stand_id": ""},
        {"attestation_digest": "sha256:" + "A" * 64},
        {"issued_at": True},
        {"issued_at": 1.5},
        {"expires_at": 1_800_000_000},
        {"expires_at": 1_800_000_000 + TTL_S + 1},
        {"extra": 1},
    ],
)
def test_invalid_rejected(changes: dict[str, Any]) -> None:
    with pytest.raises(ZapClearError):
        parse_zap_clear(json.dumps(doc(**changes)).encode())


def test_missing_field_rejected() -> None:
    d = doc()
    del d["zap"]
    with pytest.raises(ZapClearError):
        parse_zap_clear(json.dumps(d).encode())


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"[]",
        b'{"format":"' + FORMAT.encode() + b'","format":"' + FORMAT.encode() + b'"}',
        b"\xff",
        b"x" * (MAX_BYTES + 1),
    ],
)
def test_malformed_rejected(data: bytes) -> None:
    with pytest.raises(ZapClearError):
        parse_zap_clear(data)
