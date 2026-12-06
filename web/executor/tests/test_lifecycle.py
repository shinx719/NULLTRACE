"""Завершение работы: блокировка снимается только при подтверждённой остановке (V2-07)."""

from __future__ import annotations

from pathlib import Path

from nulltrace_webexec.lifecycle import finish_shutdown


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
