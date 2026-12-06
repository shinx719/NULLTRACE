"""Завершение работы: блокировка снимается только при подтверждённой остановке (V2-07)."""

from __future__ import annotations

import threading
from pathlib import Path

import pytest
from nulltrace_webcore.protocol import ResultError, State

from nulltrace_webexec.engine import Ticket
from nulltrace_webexec.lifecycle import finish_shutdown
from tests.test_engine import make_job


class Probe:
    def __init__(self, idle: bool) -> None:
        self.idle = idle
        self.calls: list[str] = []

    def begin_shutdown(self) -> None:
        self.calls.append("begin")

    def wait_idle(self, timeout_s: float) -> bool:
        self.calls.append(f"wait {timeout_s}")
        return self.idle

    def server_close(self) -> None:
        self.calls.append("close")

    def release(self) -> None:
        self.calls.append("release")


def test_confirmed_stop_releases_lock_and_removes_socket(tmp_path: Path) -> None:
    sock = tmp_path / "executor.sock"
    sock.write_bytes(b"")
    p = Probe(idle=True)
    assert finish_shutdown(p, p, sock, p, 3)
    assert p.calls == ["begin", "wait 3", "close", "release"]
    assert not sock.exists()


def test_unconfirmed_stop_keeps_lock(tmp_path: Path) -> None:
    p = Probe(idle=False)
    assert not finish_shutdown(p, p, tmp_path / "missing.sock", p, 3)
    assert "release" not in p.calls  # срок истёк — не доказательство остановки


def test_refuse_run_executes_nothing() -> None:
    pytest.importorskip("fcntl")  # точка входа импортирует блокировку экземпляра (только Linux)
    from nulltrace_webexec.__main__ import refuse_run

    report = refuse_run(make_job(), Ticket("0" * 32, "s"), threading.Event(), lambda _d, _t: None)
    assert (report.state, report.error) == (State.FAILED, ResultError.INTERNAL)
    assert report.steps_total == 0
