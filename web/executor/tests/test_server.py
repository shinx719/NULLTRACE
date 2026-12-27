"""Сервер на Unix-сокете (только Linux: на Windows AF_UNIX в Python недоступен)."""

from __future__ import annotations

import functools
import os
import socket
import stat
import tempfile
import threading
import time
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import pytest
from nulltrace_webcore import protocol as p
from nulltrace_webcore.client import Verdict, recover_stop, stop_once
from nulltrace_webcore.transport import TransportError, call

from tests.test_engine import FakeGate, FakeRunner, make_job, sealed

pytestmark = pytest.mark.skipif(not hasattr(socket, "AF_UNIX"), reason="нужны Unix-сокеты")

if hasattr(socket, "AF_UNIX"):
    from nulltrace_webexec.engine import EngineConfig, WebEngine
    from nulltrace_webexec.instance_lock import InstanceLock, InstanceLockError
    from nulltrace_webexec.server import SocketInUseError, WebSocketServer


@dataclass
class Running:
    engine: WebEngine
    runner: FakeRunner
    server: WebSocketServer
    lock: InstanceLock
    thread: threading.Thread

    def close(self) -> None:
        self.runner.release.set()
        self.engine.begin_shutdown()
        assert self.engine.wait_idle(5)
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(5)
        self.lock.release()


@pytest.fixture
def sockdir() -> Iterator[Path]:
    with tempfile.TemporaryDirectory(prefix="ntw-") as tmp:  # короткий путь (лимит sun_path)
        yield Path(tmp)


def start(directory: Path, **server_options: float) -> Running:
    lock = InstanceLock(directory)
    lock.acquire()
    runner = FakeRunner()
    cfg = EngineConfig("catalog", ("web-policy/1",), "web-executor-0.2.0", 10, seal=sealed)
    engine = WebEngine(cfg, FakeGate(), runner)
    server = WebSocketServer(directory / "web.sock", engine, lock, **server_options)  # type: ignore[arg-type]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return Running(engine, runner, server, lock, thread)


def raw_exchange(path: Path, data: bytes, close_write: bool = True) -> bytes:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(10)
        sock.connect(str(path))
        sock.sendall(data)
        if close_write:
            sock.shutdown(socket.SHUT_WR)
        out = b""
        while chunk := sock.recv(65536):
            out += chunk
        return out


def test_ping_and_socket_mode(sockdir: Path) -> None:
    run = start(sockdir)
    try:
        path = sockdir / "web.sock"
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o660
        reply = call(path, p.Ping())
        assert reply.ok and reply.instance == run.engine.instance
        assert reply.fields["stand_id"] == "catalog"
    finally:
        run.close()


@pytest.mark.parametrize(
    ("data", "code"),
    [
        (b"x" * (p.MAX_FRAME_BYTES + 1000), p.ErrorCode.TOO_LARGE),  # без `\n`, сверх лимита
        (b"[" * 8000 + b"]" * 8000 + b"\n", p.ErrorCode.BAD_REQUEST),  # вложенность
        (b'{"v":2,"op":"submit","instance":"x","job":{"mode":[1]}}\n', p.ErrorCode.BAD_REQUEST),
        (b'{"v":2,"op":"ping"}', p.ErrorCode.BAD_REQUEST),  # конец потока без `\n`
    ],
)
def test_malformed_input_is_answered_and_server_keeps_serving(
    sockdir: Path, data: bytes, code: p.ErrorCode
) -> None:
    run = start(sockdir)
    try:
        path = sockdir / "web.sock"
        raw = raw_exchange(path, data, close_write=code is not p.ErrorCode.TOO_LARGE)
        reply = p.decode_reply("ping", raw)
        assert (reply.ok, reply.error) == (False, code)
        raw_exchange(path, b"", close_write=True)  # пустое соединение
        assert call(path, p.Ping()).ok  # сервер работоспособен
    finally:
        run.close()


def test_flood_beyond_drain_limit_does_not_break_server(sockdir: Path) -> None:
    """Поток сверх лимита отбрасывания: соединение может быть сброшено, сервер продолжает работу."""
    run = start(sockdir)
    try:
        path = sockdir / "web.sock"
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(10)
            sock.connect(str(path))
            try:
                sock.sendall(b"x" * (1024 * 1024))
                sock.recv(65536)
            except OSError:
                pass  # сброс соединения допустим: запрос отклонён, данные не накоплены
        assert call(path, p.Ping()).ok
    finally:
        run.close()


def test_full_job_cycle_over_socket(sockdir: Path) -> None:
    run = start(sockdir)
    try:
        path = sockdir / "web.sock"
        rpc = functools.partial(call, path)
        job = make_job()
        inst = run.engine.instance
        sub = rpc(p.Submit(inst, job), job.audit_id)
        assert sub.fields["state"] == "RUNNING"
        assert stop_once(rpc, inst, job.audit_id).verdict is Verdict.EXPECTED  # STOPPING
        assert run.engine.wait_idle(5)
        final = stop_once(rpc, inst, job.audit_id)
        assert final.confirmed and final.state is p.State.STOPPED
        result = rpc(p.Addressed("result", inst, job.audit_id), job.audit_id)
        assert result.fields["outcome"] == "STOPPED"
    finally:
        run.close()


def test_restart_changes_instance_and_recovery_confirms_on_new_one(sockdir: Path) -> None:
    first = start(sockdir)
    path = sockdir / "web.sock"
    rpc = functools.partial(call, path)
    job = make_job()
    old = first.engine.instance
    assert rpc(p.Submit(old, job), job.audit_id).ok
    first.close()  # прежний экземпляр завершён: прогон остановлен, блокировка снята

    second = start(sockdir)
    try:
        changed = stop_once(rpc, old, job.audit_id)
        assert changed.verdict is Verdict.INSTANCE_CHANGED
        assert changed.instance == second.engine.instance
        # повторная отправка задания прежнему экземпляру новым не выполняется
        stale = rpc(p.Submit(old, job), job.audit_id)
        assert stale.error is p.ErrorCode.INSTANCE_MISMATCH
        recovered = recover_stop(rpc, job.audit_id, "catalog")
        assert recovered.confirmed and recovered.instance == second.engine.instance
        assert second.runner.started == []
    finally:
        second.close()


def test_second_instance_cannot_take_lock_or_socket(sockdir: Path) -> None:
    run = start(sockdir)
    try:
        other = InstanceLock(sockdir)
        with pytest.raises(InstanceLockError):
            other.acquire()
        cfg = EngineConfig("catalog", ("web-policy/1",), "web-executor-0.2.0", 10, seal=sealed)
        with pytest.raises(SocketInUseError):
            WebSocketServer(sockdir / "web.sock", WebEngine(cfg, FakeGate(), FakeRunner()), other)
        assert call(sockdir / "web.sock", p.Ping()).instance == run.engine.instance
    finally:
        run.close()


def test_unknown_audit_after_restart_is_unknown_not_confirmation(sockdir: Path) -> None:
    run = start(sockdir)
    try:
        rpc = functools.partial(call, sockdir / "web.sock")
        audit = uuid.uuid4()
        status = rpc(p.Addressed("status", run.engine.instance, audit), audit)
        assert status.fields["state"] == "UNKNOWN"
    finally:
        run.close()


# --- V2-06: абсолютный срок соединения и число обработчиков ----------------------------------


def open_partial(path: Path) -> socket.socket:
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(10)
    sock.connect(str(path))
    sock.sendall(b'{"v":2,')  # незавершённый кадр
    return sock


def test_slow_sender_is_cut_by_absolute_deadline(sockdir: Path) -> None:
    """По байту чаще тайм-аута операции, но дольше срока соединения: соединение закрывается."""
    run = start(sockdir, deadline_s=1.0)
    try:
        path = sockdir / "web.sock"
        frame = p.encode_request(p.Ping())
        began = time.monotonic()
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(10)
            sock.connect(str(path))
            closed = False
            for byte in frame:
                try:
                    sock.sendall(bytes([byte]))
                except OSError:
                    closed = True
                    break
                time.sleep(0.2)  # каждые 0,2 с: тайм-аут операции не срабатывает
            if not closed:
                try:
                    closed = sock.recv(65536) == b""
                except OSError:
                    closed = True
        assert closed
        assert time.monotonic() - began < 1.0 + len(frame) * 0.2  # не дольше передачи
        assert call(path, p.Ping()).ok
    finally:
        run.close()


def test_handler_limit_refuses_excess_and_stop_is_served_within_deadline(sockdir: Path) -> None:
    run = start(sockdir, deadline_s=1.0, max_handlers=4)
    path = sockdir / "web.sock"
    held = [open_partial(path) for _ in range(4)]
    try:
        time.sleep(0.2)
        # сверх лимита — соединение закрывается сразу (неопределённость для клиента, повтор)
        with pytest.raises((TransportError, p.ReplyError)):
            call(path, p.Ping())
        audit = uuid.uuid4()
        inst = run.engine.instance
        deadline = time.monotonic() + 3.0  # срок соединения 1 с: обработчики освобождаются
        reply = None
        while reply is None and time.monotonic() < deadline:
            try:
                reply = call(path, p.Addressed("stop", inst, audit), audit)
            except (TransportError, p.ReplyError):
                time.sleep(0.1)
        assert reply is not None and reply.fields["state"] == "STOPPED"
        assert call(path, p.Addressed("status", inst, audit), audit).fields["state"] == "STOPPED"
    finally:
        for sock in held:
            sock.close()
        run.close()


def test_lost_submit_reply_then_retry_runs_once(sockdir: Path) -> None:
    """Ответ на успешный submit потерян (клиент закрыл соединение): повтор не запускает снова."""
    run = start(sockdir)
    try:
        path = sockdir / "web.sock"
        job = make_job()
        inst = run.engine.instance
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(5)
            sock.connect(str(path))
            sock.sendall(p.encode_request(p.Submit(inst, job)))
        deadline = time.monotonic() + 5
        while not run.runner.started and time.monotonic() < deadline:
            time.sleep(0.05)
        again = call(path, p.Submit(inst, job), job.audit_id)
        assert again.fields["duplicate"] and again.fields["state"] == "RUNNING"
        assert run.runner.started == [job.audit_id]
    finally:
        run.close()
