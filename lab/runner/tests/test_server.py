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
    from lab_runner.server import LabSocketServer

    path = tmp_path / "runner.sock"
    engine = LabEngine(
        lambda: lambda m, p, b: 401 if p.startswith("/account") else 200, lambda: None
    )
    server = LabSocketServer(path, engine)
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
    )
    thread.start()
    yield path
    server.shutdown()
    server.server_close()
    thread.join(5)


def test_socket_mode_is_0660(server_path: Path) -> None:
    assert stat.S_IMODE(os.stat(server_path).st_mode) == 0o660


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
    sub = call(server_path, json.dumps({"v": 1, "op": "submit", "job": job}).encode() + b"\n")
    assert sub["ok"] is True
    for _ in range(100):
        st = call(
            server_path, json.dumps({"v": 1, "op": "status", "audit_id": aid}).encode() + b"\n"
        )
        if st["state"] == "COMPLETED":
            break
        threading.Event().wait(0.02)
    res = call(server_path, json.dumps({"v": 1, "op": "result", "audit_id": aid}).encode() + b"\n")
    assert res["state"] == "COMPLETED"


def test_oversized_and_invalid_messages(server_path: Path) -> None:
    big = call(server_path, b"{" + b"a" * (MAX_MESSAGE_BYTES + 10) + b"\n")
    assert big == {"v": 1, "ok": False, "error": "TOO_LARGE"}
    bad = call(server_path, b'{"v":1,"op":"exec","cmd":"id"}\n')
    assert bad["error"] == "BAD_REQUEST"


def test_second_server_on_live_socket_is_refused(server_path: Path) -> None:
    from lab_runner.server import LabSocketServer, SocketInUseError

    with pytest.raises(SocketInUseError):
        LabSocketServer(server_path, LabEngine(lambda: lambda m, p, b: 200, lambda: None))
    assert server_path.exists()
