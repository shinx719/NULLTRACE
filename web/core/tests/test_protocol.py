"""Протокол v2 (T-027): фактический сериализатор, размеры кадра, строгий разбор, схемы ответов."""

from __future__ import annotations

import json
import uuid
from typing import Any

import pytest

from nulltrace_webcore import protocol as p

INSTANCE = uuid.UUID("11111111-2222-4333-8444-555555555555")
AUDIT = uuid.UUID("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee")
DIGEST = "sha256:" + "a" * 64
TICKET = "0" * 32


def max_routes() -> tuple[str, ...]:
    return tuple(f"r{i:031d}" for i in range(p.MAX_ROUTES))  # 200 × 32 символа


def job(**changes: Any) -> p.Job:
    fields: dict[str, Any] = {
        "audit_id": AUDIT,
        "mode": p.Mode.BLACK_BOX,
        "stand_id": "s" * 32,
        "manifest_digest": DIGEST,
        "policy_version": "web-policy/1",
        "plan_digest": "sha256:" + "b" * 64,
        "route_ids": max_routes(),
        "secret_slot": None,
    }
    fields.update(changes)
    return p.Job(**fields)


def frame(doc: Any) -> bytes:
    return json.dumps(doc, separators=(",", ":")).encode() + b"\n"


# --- размеры (V2-01: фактический сериализатор) ----------------------------------------------------


def test_max_submit_fits_and_size_is_reported() -> None:
    data = p.encode_request(p.Submit(INSTANCE, job()))
    assert data.endswith(b"\n") and len(data) <= p.MAX_FRAME_BYTES
    assert len(data) == 7440  # BLACK_BOX, 200 × 32 символа: фактический размер кадра
    assert p.decode_request(data) == p.Submit(INSTANCE, job())


def test_max_gray_box_job_format_fits() -> None:
    """Будущий GRAY_BOX: `secret_slot` максимальной длины укладывается (без аутентификации)."""
    data = p.encode_request(p.Submit(INSTANCE, job(mode=p.Mode.GRAY_BOX, secret_slot="x" * 32)))
    assert (
        len(data) == 7469
    )  # максимум формата задания (оценка редакции 1 относилась к этому случаю)
    assert p.decode_request(data).job.secret_slot == "x" * 32  # type: ignore[union-attr]


def test_max_admit_fits() -> None:
    req = p.Admit(AUDIT, "s" * 32, DIGEST, "web-policy/1", max_routes())
    data = p.encode_request(req)
    assert len(data) <= p.MAX_FRAME_BYTES
    assert p.decode_request(data) == req


def test_frame_limit_counts_newline() -> None:
    body = b'{"v":2,"op":"ping"}'
    exact = body + b" " * (p.MAX_FRAME_BYTES - len(body) - 1) + b"\n"
    assert len(exact) == 16384
    assert p.decode_request(exact) == p.Ping()
    over = body + b" " * (p.MAX_FRAME_BYTES - len(body)) + b"\n"
    assert len(over) == 16385
    with pytest.raises(p.ProtocolError) as exc:
        p.decode_request(over)
    assert exc.value.code is p.ErrorCode.TOO_LARGE


def test_encoder_refuses_oversized_frames() -> None:
    with pytest.raises(p.FrameTooLargeError):
        p.encode_reply(INSTANCE, {"engine_version": "x" * p.MAX_FRAME_BYTES})
    with pytest.raises(p.FrameTooLargeError):
        p._frame({"pad": "x" * (p.MAX_FRAME_BYTES - 10)})  # 16385 байт с `\n`
    assert len(p._frame({"pad": "x" * (p.MAX_FRAME_BYTES - 11)})) == p.MAX_FRAME_BYTES


MAX_REPLIES: dict[str, dict[str, Any]] = {
    "ping": {
        "available": True,
        "engine_version": "e" * 64,
        "policy_versions": [f"{'p' * 32}/{1000 + i}" for i in range(p.MAX_POLICIES)],
        "stop_grace_s": 60,
        "stand_id": "s" * 32,
        "capacity_left": p.MAX_RECORDS,
    },
    "quiesced": {"quiesced": True},  # T-028 ZAP-09
    "seal_pending": {  # T-028 GATE-I02
        "pending": {
            k: "s" * 32
            if rx is p.ID_RE
            else (str(AUDIT) if rx is p.UUID_RE else "sha256:" + "f" * 64)
            for k, rx in p.SEAL_BINDING.items()
        }
    },
    "admit": {"admitted": False, "reason": "AREA_UNCONFIRMED", "ticket_id": TICKET},
    "submit": {
        "audit_id": str(AUDIT),
        "state": "RUNNING",
        "duplicate": False,
        "tombstone": False,
        "ticket_id": TICKET,
    },
    "status": {"audit_id": str(AUDIT), "state": "STOPPING"},
    "stop": {"audit_id": str(AUDIT), "state": "STOPPED", "tombstone": True},
    "revoke": {"audit_id": str(AUDIT), "state": "STOPPED", "tombstone": True},
    "result": {
        "audit_id": str(AUDIT),
        "state": "FAILED",
        "outcome": "FAILED",
        "error_code": "AREA_CHANGED",
        "steps_total": p.MAX_STEPS,
        "steps_done": p.MAX_STEPS,
        "observations": None,  # ред. 4 §3: не COMPLETED — null
        "session_state": None,
    },
}


def summary(steps: int = 5, **changes: Any) -> dict[str, Any]:
    """`result.observations` при COMPLETED (ред. 4 §8.1)."""
    out: dict[str, Any] = {
        "format": "nulltrace-obs/1",
        "plan_digest": "sha256:" + "b" * 64,
        "engine_version": "web-executor-0.2.0",
        "zap_version": "2.17.1",
        "steps": steps,
        "findings": 0,
        "pages": 1,
        "digest": DIGEST,
    }
    out.update(changes)
    return out


@pytest.mark.parametrize("op", sorted(MAX_REPLIES))
def test_max_replies_fit_and_validate(op: str) -> None:
    data = p.encode_reply(INSTANCE, MAX_REPLIES[op])
    assert len(data) <= p.MAX_FRAME_BYTES
    reply = p.decode_reply(op, data, AUDIT)
    assert reply.ok and reply.instance == INSTANCE and reply.fields == MAX_REPLIES[op]


def test_error_reply_carries_instance() -> None:
    reply = p.decode_reply("status", p.encode_error(INSTANCE, p.ErrorCode.INSTANCE_MISMATCH))
    assert not reply.ok and reply.instance == INSTANCE
    assert reply.error is p.ErrorCode.INSTANCE_MISMATCH


# --- строгий разбор запросов ----------------------------------------------------------------------


@pytest.mark.parametrize(
    "raw",
    [
        b'{"v":2,"op":"ping","op":"ping"}\n',  # повторный ключ
        b'{"v":2,"op":"ping","x":NaN}\n',
        b'{"v":2,"op":"ping","x":Infinity}\n',
        b"[2]\n",
        b'{"v":true,"op":"ping"}\n',
        b'{"v":"2","op":"ping"}\n',
        b'{"v":1,"op":"ping"}\n',
        b'{"v":2.0,"op":"ping"}\n',
        b'{"v":2,"op":"ping","url":"http://x"}\n',  # неизвестное поле (URL в протоколе нет)
        b'{"v":2,"op":"observations","audit_id":"' + str(AUDIT).encode() + b'","page":64}\n',
        b'{"v":2,"op":"observations","audit_id":"' + str(AUDIT).encode() + b'","page":true}\n',
        b'{"v":2,"op":"observations","audit_id":"' + str(AUDIT).encode() + b'","page":-1}\n',
        b'{"v":2,"op":"observations","audit_id":"' + str(AUDIT).encode() + b'"}\n',
        b'{"v":2,"op":"observations","instance":"'
        + str(INSTANCE).encode()
        + b'","audit_id":"'
        + str(AUDIT).encode()
        + b'","page":0}\n',
        b'{"v":2,"op":"shell"}\n',
        b'{"v":2,"op":"quiesced","instance":"' + str(INSTANCE).encode() + b'"}\n',
        b'{"v":2,"op":"ping"}',  # без `\n`
        b'{"v":2,"op":"ping"}\n{"v":2,"op":"ping"}\n',  # два сообщения
        b'\xff{"v":2,"op":"ping"}\n',
    ],
)
def test_malformed_requests_rejected(raw: bytes) -> None:
    with pytest.raises(p.ProtocolError) as exc:
        p.decode_request(raw)
    assert exc.value.code is p.ErrorCode.BAD_REQUEST


def submit_doc(**job_changes: Any) -> dict[str, Any]:
    doc = job().to_json()
    doc.update(job_changes)
    return {"v": 2, "op": "submit", "instance": str(INSTANCE), "job": doc}


@pytest.mark.parametrize(
    "changes",
    [
        {"audit_id": str(AUDIT).upper()},
        {"audit_id": "{" + str(AUDIT) + "}"},
        {"mode": "WHITE_BOX"},
        {"stand_id": "Bad"},
        {"manifest_digest": "sha256:" + "A" * 64},
        {"policy_version": "web-policy/01"},
        {"route_ids": []},
        {"route_ids": ["home", "home"]},
        {"route_ids": [f"r{i}" for i in range(201)]},
        {"route_ids": ["/admin"]},
        {"secret_slot": ""},
        {"path_template": "/"},  # шаблонов в задании нет
    ],
)
def test_invalid_jobs_rejected(changes: dict[str, Any]) -> None:
    with pytest.raises(p.ProtocolError) as exc:
        p.decode_request(frame(submit_doc(**changes)))
    assert exc.value.code is p.ErrorCode.BAD_REQUEST


def test_addressed_ops_require_instance() -> None:
    for op in ("status", "stop", "revoke", "result"):
        req = p.Addressed(op, INSTANCE, AUDIT)
        assert p.decode_request(p.encode_request(req)) == req
        with pytest.raises(p.ProtocolError):
            p.decode_request(frame({"v": 2, "op": op, "audit_id": str(AUDIT)}))


def test_unknown_policy_is_parsed_for_executor_to_reject() -> None:
    """Формат версии политики проверяет разбор; поддержку — исполнитель (POLICY_UNSUPPORTED)."""
    req = p.decode_request(frame(submit_doc(policy_version="web-policy/9")))
    assert req.job.policy_version == "web-policy/9"  # type: ignore[union-attr]


def test_job_digest_is_canonical_and_content_bound() -> None:
    assert job().digest == job().digest
    assert job().digest != job(route_ids=max_routes()[:-1]).digest
    assert job().digest != job(plan_digest=DIGEST).digest


# --- ответы: связи полей --------------------------------------------------------------------------


def reply(op: str, **changes: Any) -> bytes:
    fields = dict(MAX_REPLIES[op])
    fields.update(changes)
    return p.encode_reply(INSTANCE, fields)


@pytest.mark.parametrize(
    ("op", "changes"),
    [
        ("submit", {"tombstone": True}),  # «надгробие» только duplicate/STOPPED
        ("submit", {"duplicate": True}),  # повтор без нового билета
        ("submit", {"ticket_id": None}),  # новое задание без билета
        ("submit", {"state": "UNKNOWN"}),
        ("submit", {"audit_id": str(uuid.uuid4())}),  # чужой audit_id
        ("stop", {"state": "RUNNING"}),  # tombstone с RUNNING
        ("stop", {"state": "UNKNOWN", "tombstone": False}),
        ("admit", {"admitted": True}),  # допущено с причиной отказа
        ("admit", {"reason": "BUSY"}),  # не причина допуска
        ("ping", {"stop_grace_s": True}),
        ("ping", {"stop_grace_s": 61}),
        ("ping", {"policy_versions": []}),
        ("result", {"error_code": None}),  # FAILED без кода
        ("result", {"outcome": "COMPLETED"}),
        ("result", {"steps_done": p.MAX_STEPS + 1}),
        ("status", {"state": "DONE"}),
        ("status", {"extra": 1}),
        ("quiesced", {"quiesced": 1}),
        ("quiesced", {"quiesced": None}),
        ("quiesced", {"available": True}),
    ],
)
def test_inconsistent_replies_rejected(op: str, changes: dict[str, Any]) -> None:
    with pytest.raises(p.ReplyError):
        p.decode_reply(op, reply(op, **changes), AUDIT)


def test_valid_submit_variants() -> None:
    dup = reply("submit", duplicate=True, state="COMPLETED", ticket_id=None)
    assert p.decode_reply("submit", dup, AUDIT).fields["duplicate"] is True
    tomb = reply("submit", duplicate=True, tombstone=True, state="STOPPED", ticket_id=None)
    assert p.decode_reply("submit", tomb, AUDIT).fields["tombstone"] is True


def test_unknown_result_and_error_codes() -> None:
    unknown = reply(
        "result",
        state="UNKNOWN",
        outcome=None,
        error_code=None,
        steps_total=0,
        steps_done=0,
        observations=None,
    )
    assert p.decode_reply("result", unknown, AUDIT).fields["state"] == "UNKNOWN"
    bad = frame({"v": 2, "ok": False, "instance": str(INSTANCE), "error": "PWNED"})
    with pytest.raises(p.ReplyError):
        p.decode_reply("status", bad)


@pytest.mark.parametrize(
    "raw",
    [
        b"not json\n",
        frame(
            {
                "v": 2,
                "ok": True,
                "instance": str(AUDIT).upper(),
                "audit_id": str(AUDIT),
                "state": "RUNNING",
            }
        ),
        frame(
            {
                "v": 1,
                "ok": True,
                "instance": str(INSTANCE),
                "audit_id": str(AUDIT),
                "state": "RUNNING",
            }
        ),
        frame(
            {"v": 2, "ok": 1, "instance": str(INSTANCE), "audit_id": str(AUDIT), "state": "RUNNING"}
        ),
        b" " * p.MAX_FRAME_BYTES + b"\n",
    ],
)
def test_malformed_replies_are_protocol_violations(raw: bytes) -> None:
    with pytest.raises(p.ReplyError):
        p.decode_reply("status", raw, AUDIT)


# --- V2-04: неверные типы JSON и вложенность (checkpoint review #3) -------------------------------

WRONG_TYPES = [["BLACK_BOX"], {"BLACK_BOX": 1}, 1, True, None]
NESTED = b"[" * 8000 + b"]" * 8000 + b"\n"  # 16 001 байт: в пределах кадра, глубже предела рекурсии


@pytest.mark.parametrize("value", WRONG_TYPES)
def test_wrong_type_mode_is_bad_request(value: Any) -> None:
    with pytest.raises(p.ProtocolError) as exc:
        p.decode_request(frame(submit_doc(mode=value)))
    assert exc.value.code is p.ErrorCode.BAD_REQUEST


@pytest.mark.parametrize("value", WRONG_TYPES)
@pytest.mark.parametrize(
    ("op", "field", "base"),
    [
        ("admit", "reason", {}),
        ("result", "error_code", {}),
        ("result", "state", {}),
        ("submit", "state", {}),
        ("status", "state", {}),
    ],
)
def test_wrong_type_reply_fields_are_reply_errors(
    value: Any, op: str, field: str, base: dict[str, Any]
) -> None:
    with pytest.raises(p.ReplyError):
        p.decode_reply(op, reply(op, **{field: value}, **base), AUDIT)


@pytest.mark.parametrize("value", WRONG_TYPES)
def test_wrong_type_error_code_is_reply_error(value: Any) -> None:
    raw = frame({"v": 2, "ok": False, "instance": str(INSTANCE), "error": value})
    with pytest.raises(p.ReplyError):
        p.decode_reply("stop", raw, AUDIT)


def test_excessive_nesting_is_rejected_and_codec_stays_usable() -> None:
    assert len(NESTED) <= p.MAX_FRAME_BYTES
    nested_obj = b'{"v":2,"op":"ping","x":' + b"[" * 5000 + b"]" * 5000 + b"}\n"
    for raw in (NESTED, nested_obj):
        with pytest.raises(p.ProtocolError) as exc:
            p.decode_request(raw)
        assert exc.value.code is p.ErrorCode.BAD_REQUEST
        with pytest.raises(p.ReplyError):
            p.decode_reply("stop", raw, AUDIT)
    # после некорректных сообщений кодек обрабатывает следующие без изменений
    assert p.decode_request(p.encode_request(p.Ping())) == p.Ping()
    assert p.decode_request(p.encode_request(p.Quiesced())) == p.Quiesced()  # ZAP-09
    assert p.decode_request(p.encode_request(p.SealPending())) == p.SealPending()  # GATE-I02
    assert p.decode_reply("stop", reply("stop"), AUDIT).fields["state"] == "STOPPED"


@pytest.mark.parametrize("raw", [NESTED, b"not json\n", frame({"v": 2, "ok": True})])
def test_undecodable_stop_reply_is_never_confirmation(raw: bytes) -> None:
    """Исключение декодирования — `ReplyError` (неизвестно, D-018 C3), не ответ о состоянии."""
    with pytest.raises(p.ReplyError):
        p.decode_reply("stop", raw, AUDIT)


# --- коды по операциям, служебные поля, полнота COMPLETED ----------------------------------------


@pytest.mark.parametrize(
    ("op", "code"),
    [
        ("status", p.ErrorCode.NOT_FINISHED),
        ("status", p.ErrorCode.BUSY),
        ("stop", p.ErrorCode.JOB_CONFLICT),
        ("stop", p.ErrorCode.BUSY),
        ("result", p.ErrorCode.CAPACITY_EXHAUSTED),
        ("ping", p.ErrorCode.INSTANCE_MISMATCH),
        ("admit", p.ErrorCode.AREA_UNCONFIRMED),  # отказ проверки — поле `reason`, не `error`
        ("submit", p.ErrorCode.NOT_FINISHED),
    ],
)
def test_error_code_not_allowed_for_op(op: str, code: p.ErrorCode) -> None:
    with pytest.raises(p.ReplyError):
        p.decode_reply(op, p.encode_error(INSTANCE, code), AUDIT)


def test_every_op_error_code_is_accepted() -> None:
    for op, codes in p.OP_ERRORS.items():
        for code in codes:
            assert p.decode_reply(op, p.encode_error(INSTANCE, code), AUDIT).error is code


@pytest.mark.parametrize("field", ["v", "ok", "instance"])
def test_encode_reply_refuses_reserved_fields(field: str) -> None:
    with pytest.raises(ValueError, match="reserved"):
        p.encode_reply(INSTANCE, {**MAX_REPLIES["status"], field: 1})


@pytest.mark.parametrize(("total", "done"), [(0, 0), (5, 4)])
def test_completed_requires_all_steps(total: int, done: int) -> None:
    raw = reply(
        "result",
        state="COMPLETED",
        outcome="COMPLETED",
        error_code=None,
        steps_total=total,
        steps_done=done,
        observations=summary(max(total, 1)),
    )
    with pytest.raises(p.ReplyError):
        p.decode_reply("result", raw, AUDIT)
    ok = reply(
        "result",
        state="COMPLETED",
        outcome="COMPLETED",
        error_code=None,
        steps_total=5,
        steps_done=5,
        observations=summary(5),
    )
    assert p.decode_reply("result", ok, AUDIT).ok


# --- истинные максимумы формата (policy_version 37 символов) -------------------------------------

MAX_POLICY = "p" * 32 + "/9999"


def test_true_format_maximums() -> None:
    assert p.POLICY_RE.fullmatch(MAX_POLICY) and len(MAX_POLICY) == 37
    submit_max = p.encode_request(
        p.Submit(
            INSTANCE,
            job(mode=p.Mode.GRAY_BOX, secret_slot="x" * 32, policy_version=MAX_POLICY),
        )
    )
    admit_max = p.encode_request(p.Admit(AUDIT, "s" * 32, DIGEST, MAX_POLICY, max_routes()))
    assert (len(submit_max), len(admit_max)) == (7494, 7283)
    assert max(len(submit_max), len(admit_max)) * 2 < p.MAX_FRAME_BYTES
    assert p.decode_request(submit_max).job.policy_version == MAX_POLICY  # type: ignore[union-attr]
