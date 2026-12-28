"""Транспорт (лимит чтения на уровне сокета) и классификация ответов клиентом (§6, §11.1)."""

from __future__ import annotations

import socket
import threading
import uuid
from collections.abc import Callable, Iterator
from contextlib import suppress
from typing import Any

import pytest

from nulltrace_webcore import protocol as p
from nulltrace_webcore import transport
from nulltrace_webcore.client import (
    Verdict,
    classify,
    recover_stop,
    safe_call,
    stop_once,
)
from nulltrace_webcore.transport import TransportError, read_frame

OLD = uuid.UUID("11111111-2222-4333-8444-555555555555")
NEW = uuid.UUID("99999999-2222-4333-8444-555555555555")
AUDIT = uuid.UUID("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee")


# --- read_frame ---------------------------------------------------------------------------------


@pytest.fixture
def pair() -> Iterator[tuple[socket.socket, socket.socket]]:
    a, b = socket.socketpair()
    a.settimeout(5)
    b.settimeout(5)
    try:
        yield a, b
    finally:
        a.close()
        b.close()


class CountingSocket:
    """Обёртка: учитывает, сколько байт запрошено у сокета (лимит — до накопления данных)."""

    def __init__(self, sock: socket.socket) -> None:
        self.sock = sock
        self.requested: list[int] = []
        self.received = 0

    def recv(self, size: int) -> bytes:
        self.requested.append(size)
        data = self.sock.recv(size)
        self.received += len(data)
        return data


def test_read_frame_exact_limit(pair: tuple[socket.socket, socket.socket]) -> None:
    a, b = pair
    frame = b"x" * (p.MAX_FRAME_BYTES - 1) + b"\n"
    a.sendall(frame)
    assert read_frame(b) == frame


def test_read_frame_never_reads_beyond_limit(pair: tuple[socket.socket, socket.socket]) -> None:
    a, b = pair
    a.sendall(b"x" * (p.MAX_FRAME_BYTES + 4096))  # больше лимита, без `\n`
    counting = CountingSocket(b)
    with pytest.raises(p.ProtocolError) as exc:
        read_frame(counting)  # type: ignore[arg-type]
    assert exc.value.code is p.ErrorCode.TOO_LARGE
    assert counting.received == p.MAX_FRAME_BYTES
    assert all(0 < size <= p.MAX_FRAME_BYTES for size in counting.requested)


@pytest.mark.parametrize(
    ("data", "code"),
    [
        (b"", p.ErrorCode.BAD_REQUEST),  # конец потока без данных
        (b'{"v":2,"op":"ping"}', p.ErrorCode.BAD_REQUEST),  # конец потока без `\n`
        (b'{"v":2,"op":"ping"}\n{"v":2}\n', p.ErrorCode.BAD_REQUEST),  # второе сообщение
    ],
)
def test_read_frame_rejects(
    pair: tuple[socket.socket, socket.socket], data: bytes, code: p.ErrorCode
) -> None:
    a, b = pair
    a.sendall(data)
    a.shutdown(socket.SHUT_WR)
    with pytest.raises(p.ProtocolError) as exc:
        read_frame(b)
    assert exc.value.code is code


def test_read_frame_assembles_chunks(pair: tuple[socket.socket, socket.socket]) -> None:
    a, b = pair
    for part in (b'{"v":2,', b'"op":', b'"ping"}', b"\n"):
        a.sendall(part)
    assert p.decode_request(read_frame(b)) == p.Ping()


# --- классификация ------------------------------------------------------------------------------


def ok(instance: uuid.UUID, **fields: Any) -> p.Reply:
    return p.Reply(True, instance, fields)


def err(instance: uuid.UUID, code: p.ErrorCode) -> p.Reply:
    return p.Reply(False, instance, {}, code)


@pytest.mark.parametrize(
    ("reply", "verdict"),
    [
        (None, Verdict.UNKNOWN),
        (ok(OLD, state="RUNNING"), Verdict.EXPECTED),
        (ok(OLD, state="STOPPING"), Verdict.EXPECTED),
        (ok(OLD, state="STOPPED"), Verdict.TERMINAL),
        (ok(OLD, state="COMPLETED"), Verdict.TERMINAL),
        (ok(OLD, state="FAILED"), Verdict.TERMINAL),
        (ok(OLD, state="UNKNOWN"), Verdict.UNKNOWN),
        (err(OLD, p.ErrorCode.CAPACITY_EXHAUSTED), Verdict.UNKNOWN),
        (err(OLD, p.ErrorCode.INSTANCE_MISMATCH), Verdict.UNKNOWN),
        (err(OLD, p.ErrorCode.BUSY), Verdict.EXPECTED),
        (err(OLD, p.ErrorCode.INTERNAL), Verdict.UNKNOWN),  # мог произойти после принятия
        (ok(NEW, state="STOPPED"), Verdict.INSTANCE_CHANGED),
        (err(NEW, p.ErrorCode.INSTANCE_MISMATCH), Verdict.INSTANCE_CHANGED),
    ],
)
def test_classify(reply: p.Reply | None, verdict: Verdict) -> None:
    assert classify(OLD, reply) is verdict


# --- остановка и восстановление через фактический кодек ----------------------------------------


class FakeExecutor:
    """Отвечает кадрами через `encode_reply`/`encode_error`; клиент разбирает их `decode_reply`."""

    def __init__(self, instance: uuid.UUID, handler: Callable[[p.Request], bytes]) -> None:
        self.instance = instance
        self.handler = handler
        self.sent: list[p.Request] = []

    def __call__(self, request: p.Request, audit_id: uuid.UUID | None) -> p.Reply:
        self.sent.append(request)
        return p.decode_reply(request.op, self.handler(request), audit_id)


def stop_reply(instance: uuid.UUID, state: str, tombstone: bool = False) -> bytes:
    return p.encode_reply(
        instance, {"audit_id": str(AUDIT), "state": state, "tombstone": tombstone}
    )


def ping_reply(instance: uuid.UUID, available: bool = True, stand: str = "catalog") -> bytes:
    return p.encode_reply(
        instance,
        {
            "available": available,
            "engine_version": "web-executor-0.2.0",
            "policy_versions": ["web-policy/1"],
            "stop_grace_s": 10,
            "stand_id": stand,
            "capacity_left": 10,
        },
    )


def test_stop_once_terminal_is_confirmed() -> None:
    ex = FakeExecutor(OLD, lambda r: stop_reply(OLD, "STOPPED"))
    result = stop_once(ex, OLD, AUDIT)
    assert result.confirmed and result.instance == OLD and result.state is p.State.STOPPED


def test_stop_once_stopping_is_not_confirmed() -> None:
    ex = FakeExecutor(OLD, lambda r: stop_reply(OLD, "STOPPING"))
    result = stop_once(ex, OLD, AUDIT)
    assert not result.confirmed and result.verdict is Verdict.EXPECTED


@pytest.mark.parametrize(
    "fail",
    [
        TransportError("ConnectionRefusedError"),
        p.ReplyError("frame"),
    ],
)
def test_stop_once_transport_or_protocol_error_is_unknown(fail: Exception) -> None:
    def call(request: p.Request, audit_id: uuid.UUID | None) -> p.Reply:
        raise fail

    result = stop_once(call, OLD, AUDIT)
    assert result.verdict is Verdict.UNKNOWN and not result.confirmed


@pytest.mark.parametrize(
    "raw",
    [
        b"[" * 8000 + b"]" * 8000 + b"\n",  # чрезмерная вложенность
        b"not json\n",
        p.encode_reply(OLD, {"audit_id": str(AUDIT), "state": ["STOPPED"], "tombstone": True}),
        p.encode_reply(OLD, {"audit_id": str(uuid.uuid4()), "state": "STOPPED", "tombstone": True}),
        p.encode_error(OLD, p.ErrorCode.NOT_FINISHED),  # недопустимый для stop код
    ],
)
def test_undecodable_stop_reply_is_never_confirmation(raw: bytes) -> None:
    ex = FakeExecutor(OLD, lambda r: raw)
    result = stop_once(ex, OLD, AUDIT)
    assert result.verdict is Verdict.UNKNOWN and not result.confirmed


def test_capacity_exhausted_stop_is_not_confirmation() -> None:
    ex = FakeExecutor(OLD, lambda r: p.encode_error(OLD, p.ErrorCode.CAPACITY_EXHAUSTED))
    assert stop_once(ex, OLD, AUDIT).verdict is Verdict.UNKNOWN


def test_instance_change_then_recovery_on_new_instance() -> None:
    def handler(request: p.Request) -> bytes:
        if isinstance(request, p.Ping):
            return ping_reply(NEW)
        assert isinstance(request, p.Addressed)
        if request.instance != NEW:
            return p.encode_error(NEW, p.ErrorCode.INSTANCE_MISMATCH)
        return stop_reply(NEW, "STOPPED", tombstone=True)

    ex = FakeExecutor(NEW, handler)
    first = stop_once(ex, OLD, AUDIT)
    assert first.verdict is Verdict.INSTANCE_CHANGED and first.instance == NEW
    recovered = recover_stop(ex, AUDIT, "catalog")
    assert recovered.confirmed and recovered.instance == NEW
    ops = [(r.op, getattr(r, "instance", None)) for r in ex.sent]
    assert ops == [("stop", OLD), ("ping", None), ("stop", NEW)]
    assert not any(isinstance(r, p.Submit) for r in ex.sent)  # задание не отправляется повторно


@pytest.mark.parametrize(
    "ping",
    [
        ping_reply(NEW, available=False),
        ping_reply(NEW, stand="helpdesk"),  # другой стенд
        p.encode_error(NEW, p.ErrorCode.SHUTTING_DOWN),
        b"garbage\n",
    ],
)
def test_recovery_requires_available_ping_for_expected_stand(ping: bytes) -> None:
    ex = FakeExecutor(NEW, lambda r: ping if isinstance(r, p.Ping) else stop_reply(NEW, "STOPPED"))
    result = recover_stop(ex, AUDIT, "catalog")
    assert result.verdict is Verdict.UNKNOWN and not result.confirmed
    assert [r.op for r in ex.sent] == ["ping"]  # stop не отправлен


def test_recovery_instance_change_between_ping_and_stop_is_unknown() -> None:
    third = uuid.uuid4()

    def handler(request: p.Request) -> bytes:
        if isinstance(request, p.Ping):
            return ping_reply(NEW)
        return p.encode_error(third, p.ErrorCode.INSTANCE_MISMATCH)

    result = recover_stop(FakeExecutor(NEW, handler), AUDIT, "catalog")
    assert result.verdict is Verdict.UNKNOWN and result.instance == third


def test_safe_call_maps_errors_to_none() -> None:
    def call(request: p.Request, audit_id: uuid.UUID | None) -> p.Reply:
        raise TransportError("TimeoutError")

    assert safe_call(call, p.Ping(), None) is None


# --- FrameError: ошибка кадрирования — сбой обмена (T-028 шаг 5, ред. 4 §6) ----------------------


@pytest.mark.skipif(not hasattr(socket, "AF_UNIX"), reason="UDS — только POSIX")
@pytest.mark.parametrize(
    ("answer", "error"),
    [
        pytest.param(b'{"v": 2, "ok": tr', p.FrameError, id="incomplete"),
        pytest.param(b"x" * p.MAX_FRAME_BYTES, p.FrameError, id="overflow"),
        pytest.param(b'{"v": 2}' + bytes([10]) + b"{", p.FrameError, id="data-after-frame"),
        pytest.param(b'{"v": 2, "ok": true}' + bytes([10]), p.ReplyError, id="schema"),
    ],
)
def test_transport_call_frame_error_only_for_framing(
    tmp_path: Any, answer: bytes, error: type[Exception]
) -> None:
    path = tmp_path / "s.sock"
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(str(path))
    server.listen(1)

    def serve() -> None:
        conn, _ = server.accept()
        with conn:
            conn.recv(4096)
            with suppress(OSError):  # клиент может закрыть соединение раньше (переполнение)
                conn.sendall(answer)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        with pytest.raises(p.ReplyError) as caught:
            transport.call(path, p.Ping(), None, timeout_s=5)
        assert type(caught.value) is error
    finally:
        thread.join(5)
        server.close()
