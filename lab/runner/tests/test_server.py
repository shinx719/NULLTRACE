"""Сервер на Unix-сокете (только Linux/macOS: на Windows AF_UNIX в Python недоступен)."""

from __future__ import annotations

import json
import os
import socket
import stat
import threading
import uuid
from collections.abc import Iterator
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(not hasattr(socket, "AF_UNIX"), reason="нужны Unix-сокеты")

from lab_runner.engine import LabEngine  # noqa: E402
from lab_runner.protocol import MAX_MESSAGE_BYTES  # noqa: E402


def call(path: Path, payload: bytes) -> dict[str, object]:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(5)
        s.connect(str(path))
        s.sendall(payload)
        data = b""
        while not data.endswith(b"\n"):
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
    result: dict[str, object] = json.loads(data)
    return result


@pytest.fixture
def server_path(tmp_path: Path) -> Iterator[Path]:
    from lab_runner.instance_lock import RunnerInstanceLock
    from lab_runner.server import LabSocketServer

    path = tmp_path / "runner.sock"
    lock = RunnerInstanceLock(tmp_path)
    lock.acquire()
    engine = LabEngine(
        lambda: lambda m, p, b: 401 if p.startswith("/account") else 200, lambda: None
    )
    server = LabSocketServer(path, engine, lock)
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
    )
    thread.start()
    yield path
    server.shutdown()
    server.server_close()
    thread.join(5)
    lock.release()


def test_socket_mode_is_0660(server_path: Path) -> None:
    assert stat.S_IMODE(os.stat(server_path).st_mode) == 0o660


def _req(obj: dict[str, object]) -> bytes:
    return json.dumps(obj).encode() + b"\n"


def test_ping_and_job_roundtrip(server_path: Path) -> None:
    pong = call(server_path, b'{"v":1,"op":"ping"}\n')
    assert pong["ok"] is True and pong["available"] is True
    aid = str(uuid.uuid4())
    job = {
        "audit_id": aid,
        "lab_profile_id": "training-lab-v1",
        "mode": "BLACK_BOX",
        "scenario_version": "training-lab-v1/scenario-1",
    }
    sub = call(
        server_path, _req({"v": 1, "op": "submit", "instance": pong["instance"], "job": job})
    )
    assert sub["ok"] is True
    for _ in range(100):
        st = call(server_path, _req({"v": 1, "op": "status", "audit_id": aid}))
        if st["state"] == "COMPLETED":
            break
        threading.Event().wait(0.02)
    res = call(server_path, _req({"v": 1, "op": "result", "audit_id": aid}))
    assert res["state"] == "COMPLETED"
    wrong = call(
        server_path,
        _req(
            {
                "v": 1,
                "op": "submit",
                "instance": str(uuid.uuid4()),
                "job": {**job, "audit_id": str(uuid.uuid4())},
            }
        ),
    )
    assert wrong == {"v": 1, "ok": False, "error": "INSTANCE_MISMATCH"}


def test_oversized_and_invalid_messages(server_path: Path) -> None:
    big = call(server_path, b"{" + b"a" * (MAX_MESSAGE_BYTES + 10) + b"\n")
    assert big == {"v": 1, "ok": False, "error": "TOO_LARGE"}
    bad = call(server_path, b'{"v":1,"op":"exec","cmd":"id"}\n')
    assert bad["error"] == "BAD_REQUEST"
    boolean_version = call(server_path, b'{"v":true,"op":"ping"}\n')
    assert boolean_version["error"] == "BAD_REQUEST"


def test_second_instance_is_refused_by_lock(server_path: Path) -> None:
    from lab_runner.instance_lock import RunnerInstanceLock, RunnerLockError
    from lab_runner.server import LabSocketServer, SocketInUseError

    second = RunnerInstanceLock(server_path.parent)
    with pytest.raises(RunnerLockError):
        second.acquire()
    # Без блокировки сервер не создаётся и активный сокет первого экземпляра не трогает.
    with pytest.raises(SocketInUseError):
        LabSocketServer(server_path, LabEngine(lambda: lambda m, p, b: 200, lambda: None), second)
    assert server_path.exists()
    assert call(server_path, b'{"v":1,"op":"ping"}\n')["ok"] is True


_CRASH = """
import os, sys
from pathlib import Path
from lab_runner.instance_lock import RunnerInstanceLock
lock = RunnerInstanceLock(Path(sys.argv[1]))
lock.acquire()
print("locked", flush=True)
os._exit(9)  # аварийное завершение без release()
"""


def test_lock_released_by_os_after_crash_and_stale_socket_replaced(tmp_path: Path) -> None:
    import subprocess
    import sys

    from lab_runner.instance_lock import RunnerInstanceLock
    from lab_runner.server import LabSocketServer

    env = {**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src")}
    proc = subprocess.run(  # noqa: S603
        [sys.executable, "-c", _CRASH, str(tmp_path)],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
        env=env,
    )
    assert proc.returncode == 9 and "locked" in proc.stdout
    stale = tmp_path / "runner.sock"
    dead = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    dead.bind(str(stale))  # «мёртвый» сокет упавшего экземпляра
    dead.close()

    lock = RunnerInstanceLock(tmp_path)
    lock.acquire()  # ОС сняла блокировку упавшего процесса
    server = LabSocketServer(stale, LabEngine(lambda: lambda m, p, b: 200, lambda: None), lock)
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
    )
    thread.start()
    try:
        assert call(stale, b'{"v":1,"op":"ping"}\n')["ok"] is True
    finally:
        server.shutdown()
        server.server_close()
        thread.join(5)
        lock.release()
    assert (tmp_path / "runner.lock").exists()  # файл блокировки не удаляется


def test_non_socket_path_is_not_removed(tmp_path: Path) -> None:
    from lab_runner.instance_lock import RunnerInstanceLock
    from lab_runner.server import LabSocketServer, SocketInUseError

    regular = tmp_path / "runner.sock"
    regular.write_text("not a socket")
    lock = RunnerInstanceLock(tmp_path)
    lock.acquire()
    try:
        with pytest.raises(SocketInUseError):
            LabSocketServer(regular, LabEngine(lambda: lambda m, p, b: 200, lambda: None), lock)
        assert regular.read_text() == "not a socket"
    finally:
        lock.release()
