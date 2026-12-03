"""Строгая валидация сообщений протокола (D-018)."""

from __future__ import annotations

import json
import uuid

import pytest

from lab_runner.protocol import (
    MAX_MESSAGE_BYTES,
    ErrorCode,
    ProtocolError,
    decode_request,
    encode,
)

AID = str(uuid.uuid4())
INST = str(uuid.uuid4())
JOB = {
    "audit_id": AID,
    "lab_profile_id": "training-lab-v1",
    "mode": "BLACK_BOX",
    "scenario_version": "training-lab-v1/scenario-1",
}


def raw(obj: object) -> bytes:
    return json.dumps(obj).encode()


def code_of(data: bytes) -> ErrorCode:
    with pytest.raises(ProtocolError) as exc:
        decode_request(data)
    return exc.value.code


def test_valid_requests() -> None:
    assert decode_request(raw({"v": 1, "op": "ping"})).op == "ping"
    req = decode_request(raw({"v": 1, "op": "submit", "instance": INST, "job": JOB}))
    assert req.job is not None and str(req.job.audit_id) == AID
    for op in ("status", "stop", "result"):
        assert decode_request(raw({"v": 1, "op": op, "audit_id": AID})).audit_id == uuid.UUID(AID)


@pytest.mark.parametrize(
    "extra",
    [
        {"url": "http://example.com"},
        {"command": "sh -c id"},
        {"script": "x"},
        {"path": "/etc/passwd"},
        {"target": "10.0.0.1"},
    ],
)
def test_unknown_fields_in_job_rejected(extra: dict[str, str]) -> None:
    assert (
        code_of(raw({"v": 1, "op": "submit", "instance": INST, "job": {**JOB, **extra}}))
        is ErrorCode.BAD_REQUEST
    )


@pytest.mark.parametrize("extra", [{"url": "x"}, {"cmd": "x"}])
def test_unknown_top_level_fields_rejected(extra: dict[str, str]) -> None:
    assert code_of(raw({"v": 1, "op": "ping", **extra})) is ErrorCode.BAD_REQUEST
    assert code_of(raw({"v": 1, "op": "status", "audit_id": AID, **extra})) is ErrorCode.BAD_REQUEST


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("audit_id", "not-a-uuid"),
        ("audit_id", AID.upper()),
        ("audit_id", 123),
        ("lab_profile_id", "http://evil"),
        ("lab_profile_id", "../x"),
        ("lab_profile_id", "A"),
        ("mode", "WHITE_BOX"),
        ("mode", "black_box"),
        ("scenario_version", "x y"),
        ("scenario_version", ""),
    ],
)
def test_invalid_job_values(field: str, value: object) -> None:
    job = {**JOB, field: value}
    assert (
        code_of(raw({"v": 1, "op": "submit", "instance": INST, "job": job}))
        is ErrorCode.BAD_REQUEST
    )


def test_missing_fields_and_bad_envelope() -> None:
    job = dict(JOB)
    del job["mode"]
    assert (
        code_of(raw({"v": 1, "op": "submit", "instance": INST, "job": job}))
        is ErrorCode.BAD_REQUEST
    )
    assert code_of(raw({"v": 2, "op": "ping"})) is ErrorCode.BAD_REQUEST
    assert code_of(raw({"v": 1, "op": "exec"})) is ErrorCode.BAD_REQUEST
    assert code_of(raw([1, 2])) is ErrorCode.BAD_REQUEST
    assert code_of(b"\xff\xfe") is ErrorCode.BAD_REQUEST
    assert code_of(b"{not json") is ErrorCode.BAD_REQUEST


def test_size_limit() -> None:
    big = raw({"v": 1, "op": "ping", "pad": "a" * MAX_MESSAGE_BYTES})
    assert code_of(big) is ErrorCode.TOO_LARGE


def test_encode_is_single_line_and_bounded() -> None:
    data = encode({"ok": True, "x": "строка\nс переводом"})  # noqa: RUF001 - русский текст (кириллица намеренно)
    assert data.endswith(b"\n") and data.count(b"\n") == 1
    huge = encode({"ok": True, "x": "a" * (MAX_MESSAGE_BYTES * 2)})
    assert len(huge) <= MAX_MESSAGE_BYTES and b"TOO_LARGE" in huge


@pytest.mark.parametrize(
    "envelope",
    [
        {"v": True, "op": "ping"},
        {"v": 1.0, "op": "ping"},
        {"v": "1", "op": "ping"},
        {"v": 1, "op": 5},
        {"v": 1, "op": "status", "audit_id": None},
        {"v": 1, "op": "submit", "job": JOB},  # нет instance
        {"v": 1, "op": "submit", "instance": "not-uuid", "job": JOB},
        {"v": 1, "op": "submit", "instance": INST, "job": [JOB]},
    ],
)
def test_wrong_types_and_versions_are_bad_request(envelope: dict[str, object]) -> None:
    assert code_of(raw(envelope)) is ErrorCode.BAD_REQUEST
