"""Завершение lab-runner (D2): блокировка экземпляра не снимается без подтверждённой остановки."""

from __future__ import annotations

import socket
import threading
import uuid
from pathlib import Path

import pytest

from lab_runner.engine import LabEngine
from lab_runner.lifecycle import finish_shutdown
from lab_runner.protocol import Job
from lab_runner.scenarios import HttpCall


class FakeServer:
    def __init__(self) -> None:
        self.closed = False

    def server_close(self) -> None:
        self.closed = True


class FakeLock:
    def __init__(self) -> None:
        self.released = False

    def release(self) -> None:
        self.released = True


class FakeEngine:
    def __init__(self, stops: bool) -> None:
        self.stops = stops
        self.closing = False
        self.waited: float | None = None

    def begin_shutdown(self) -> None:
        self.closing = True

    def wait_idle(self, timeout: float) -> bool:
        self.waited = timeout
        return self.stops


@pytest.mark.parametrize("stops", [True, False])
def test_lock_released_only_after_confirmed_stop(tmp_path: Path, stops: bool) -> None:
    sock = tmp_path / "runner.sock"
    sock.write_bytes(b"")
    engine, server, lock = FakeEngine(stops), FakeServer(), FakeLock()
    assert finish_shutdown(engine, server, sock, lock, 0.5) is stops
    assert engine.closing and engine.waited == 0.5
    assert server.closed and not sock.exists()
    assert lock.released is stops


class StuckTarget:
    """Учебное приложение «зависло»: прогон не реагирует на остановку до открытия ворот."""

    def __init__(self) -> None:
        self.gate = threading.Event()
        self.entered = threading.Event()

    def http(self) -> HttpCall:
        def call(method: str, path: str, body: bytes | None) -> int:
            self.entered.set()
            self.gate.wait(10)
            return 200

        return call


def _start_stuck(target: StuckTarget) -> LabEngine:
    engine = LabEngine(target.http, lambda: None)
    job = Job(uuid.uuid4(), "training-lab-v1", "BLACK_BOX", "training-lab-v1/scenario-1")
    engine.submit(job, engine.instance_id)
    assert target.entered.wait(5)
    return engine


def test_executor_not_confirming_within_grace_keeps_lock(tmp_path: Path) -> None:
    target = StuckTarget()
    engine = _start_stuck(target)
    lock = FakeLock()
    try:
        assert finish_shutdown(engine, FakeServer(), tmp_path / "s.sock", lock, 0.2) is False
        assert lock.released is False  # прогон не подтвердил остановку за grace
    finally:
        target.gate.set()
        assert engine.wait_idle(5)


@pytest.mark.skipif(not hasattr(socket, "AF_UNIX"), reason="нужна блокировка fcntl (Linux)")
def test_unconfirmed_shutdown_blocks_second_instance(tmp_path: Path) -> None:
    from lab_runner.instance_lock import RunnerInstanceLock, RunnerLockError

    target = StuckTarget()
    engine = _start_stuck(target)
    lock = RunnerInstanceLock(tmp_path)
    lock.acquire()
    try:
        assert finish_shutdown(engine, FakeServer(), tmp_path / "s.sock", lock, 0.2) is False
        assert lock.held
        with pytest.raises(RunnerLockError):
            RunnerInstanceLock(tmp_path).acquire()  # второй экземпляр не стартует
    finally:
        target.gate.set()
        assert engine.wait_idle(5)
        lock.release()
    second = RunnerInstanceLock(tmp_path)
    second.acquire()  # после освобождения (у процесса — при выходе) блокировка доступна
    second.release()


# --- T-020 (ревью PR #7): незавершившийся поток обслуживания ZAP ---------------------------------


class FakeThread:
    def __init__(self, alive: bool, name: str = "zap-maintenance") -> None:
        self.alive = alive
        self.name = name

    def is_alive(self) -> bool:
        return self.alive


@pytest.mark.parametrize("alive", [True, False])
def test_alive_background_thread_keeps_lock(
    tmp_path: Path, alive: bool, caplog: pytest.LogCaptureFixture
) -> None:
    engine, server, lock = FakeEngine(True), FakeServer(), FakeLock()
    result = finish_shutdown(
        engine, server, tmp_path / "s.sock", lock, 0.1, background=(FakeThread(alive),)
    )
    assert result is not alive  # прогон остановлен, но живой поток не даёт подтвердить остановку
    assert lock.released is not alive
    assert server.closed
    assert ("zap-maintenance" in caplog.text) is alive


class HangingAnalyzer:
    """ZAP «завис» во время обслуживания: проверка готовности не возвращается до открытия ворот."""

    def __init__(self) -> None:
        self.gate = threading.Event()
        self.entered = threading.Event()

    def check_engine(self) -> None: ...

    def cleanup(self) -> None: ...

    def ready(self) -> bool:
        self.entered.set()
        self.gate.wait(10)
        return True


def _hung_maintenance() -> tuple[LabEngine, HangingAnalyzer, threading.Thread, threading.Event]:
    analyzer = HangingAnalyzer()
    engine = LabEngine(StuckTarget().http, lambda: None, analyzer=analyzer)  # type: ignore[arg-type]
    stop = threading.Event()
    thread = threading.Thread(
        target=engine.run_maintenance, args=(0.01, stop), name="zap-maintenance", daemon=True
    )
    thread.start()
    assert analyzer.entered.wait(5)  # поток обслуживания держит сессию ZAP
    return engine, analyzer, thread, stop


def test_hung_maintenance_is_not_confirmed_cleanup(tmp_path: Path) -> None:
    engine, analyzer, thread, stop = _hung_maintenance()
    lock = FakeLock()
    try:
        stop.set()
        thread.join(0.1)
        assert thread.is_alive()
        # Активного прогона нет — wait_idle подтверждает простой, но поток ещё обращается к ZAP.
        assert engine.wait_idle(0.1) is True
        assert (
            finish_shutdown(engine, FakeServer(), tmp_path / "s.sock", lock, 0.1, (thread,))
            is False
        )
        assert lock.released is False
    finally:
        analyzer.gate.set()
        thread.join(5)
    assert not thread.is_alive()


@pytest.mark.skipif(not hasattr(socket, "AF_UNIX"), reason="нужна блокировка fcntl (Linux)")
def test_hung_maintenance_blocks_second_instance(tmp_path: Path) -> None:
    from lab_runner.instance_lock import RunnerInstanceLock, RunnerLockError

    engine, analyzer, thread, stop = _hung_maintenance()
    lock = RunnerInstanceLock(tmp_path)
    lock.acquire()
    try:
        stop.set()
        assert (
            finish_shutdown(engine, FakeServer(), tmp_path / "s.sock", lock, 0.1, (thread,))
            is False
        )
        assert lock.held
        with pytest.raises(RunnerLockError):
            RunnerInstanceLock(tmp_path).acquire()  # второй runner не получает сокет и движок
    finally:
        analyzer.gate.set()
        thread.join(5)
        lock.release()  # у процесса блокировку снимает ОС при фактическом завершении
    second = RunnerInstanceLock(tmp_path)
    second.acquire()
    second.release()
