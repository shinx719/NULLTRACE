"""`zapstate.ZapClearance` (T-028 §19.1, ZAP-02a): начальное `available: false` и снятие только по
`area-zap-clear/1` этого экземпляра с проверкой web-zap."""

from __future__ import annotations

import os
import threading
import time
import uuid
from pathlib import Path
from typing import Any

import pytest
from nulltrace_webcore import protocol as p
from nulltrace_webcore.ticket import file_digest
from nulltrace_webcore.zapclear import build_zap_clear

from nulltrace_webexec import zap
from nulltrace_webexec.engine import ClosedGate, EngineConfig, WebEngine
from nulltrace_webexec.zapstate import ZapClearance
from tests.fakezap import FakeZap, alert, proxied, service
from tests.test_engine import FakeRunner, engine_with, finish, make_job, rt, submit

ZAP_IP = "172.30.0.4"
T0 = 1_800_000_000.0


def check_traffic(fz: FakeZap) -> None:
    """Записи проверочного трафика `check` в сессии до снятия флага (E17: `type` 1 и 0)."""
    fz.messages = [proxied(1, "/"), service(2)]
    fz.alerts = [alert(0, 1)]
    fz.queue = 1


class Env:
    def __init__(self, directory: Path) -> None:
        self.dir = directory
        self.instance = uuid.uuid4()
        self.t = T0
        self.zap = FakeZap()
        check_traffic(self.zap)
        self.dns: str | None = ZAP_IP
        self.dns_timeout = False
        self.addresses: list[str] = []
        (directory / "catalog.json").write_bytes(b'{"schema": "area-attestation/1"}\n')
        self.clearance = ZapClearance(
            directory,
            area="catalog",
            stand_id="catalog",
            instance=self.instance,
            zap_host="zap-proxy",
            api_for=self.api_for,
            resolve=self.resolve,
            now=lambda: self.t,
            sleep=lambda _s: None,
        )

    def api_for(self, address: str) -> zap.ZapApi:
        self.addresses.append(address)
        return self.zap

    def resolve(self, name: str, _timeout: float) -> str | None:
        assert name == "zap-proxy"
        if self.dns_timeout:
            raise TimeoutError
        return self.dns

    def publish(self, **changes: Any) -> None:
        args: dict[str, Any] = {
            "area": "catalog",
            "stand_id": "catalog",
            "instance": str(self.instance),
            "zap_address": ZAP_IP,
            "attestation_digest": file_digest((self.dir / "catalog.json").read_bytes()),
            "issued_at": int(self.t) + 1,
        }
        args.update(changes)
        (self.dir / "catalog.zap-clear.json").write_bytes(build_zap_clear(**args))


@pytest.fixture
def env(tmp_path: Path) -> Env:
    return Env(tmp_path)


def test_unavailable_at_start_without_file(env: Env) -> None:
    assert not env.clearance.available()
    assert env.clearance.try_clear() == "no-file"
    assert not env.clearance.available()
    assert env.addresses == []  # к ZAP без подтверждения не обращается


def test_cleared_by_own_file_with_zap_checks(env: Env) -> None:
    env.publish()
    assert env.clearance.try_clear() is None
    assert env.clearance.available()
    assert env.addresses == [ZAP_IP]  # адрес — из подтверждения, проверенный DNS
    calls = env.zap.paths()
    new_session = calls.index("core/action/newSession")
    assert calls.index("pscan/action/clearQueue") < new_session
    # ZAP-07: до newSession — простой и неизменная сессия в двух чтениях, после — пустота в двух.
    assert calls[:new_session].count("pscan/view/currentTasks") == 2
    assert calls[:new_session].count("core/view/numberOfMessages") == 2
    assert calls[new_session:].count("core/view/numberOfMessages") == 2
    assert env.zap.messages == [] and env.zap.alerts == []


def test_clear_is_one_time(env: Env) -> None:
    env.publish()
    assert env.clearance.try_clear() is None
    (env.dir / "catalog.zap-clear.json").unlink()
    assert env.clearance.try_clear() is None and env.clearance.available()


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        ({"instance": str(uuid.uuid4())}, "other-binding"),  # файл прежнего экземпляра
        ({"area": "helpdesk"}, "other-binding"),
        ({"stand_id": "helpdesk"}, "other-binding"),
        ({"issued_at": int(T0) - 6}, "time"),  # выпущен до запуска экземпляра
        ({"issued_at": int(T0) + 10}, "time"),  # из будущего
        ({"attestation_digest": "sha256:" + "0" * 64}, "attestation"),
    ],
)
def test_wrong_file_does_not_clear(env: Env, changes: dict[str, Any], reason: str) -> None:
    env.publish(**changes)
    assert env.clearance.try_clear() == reason
    assert not env.clearance.available()
    assert env.addresses == []


def test_expired_file_does_not_clear(env: Env) -> None:
    env.publish()
    env.t += 901
    assert env.clearance.try_clear() == "time"
    assert not env.clearance.available()


def test_attestation_replaced_does_not_clear(env: Env) -> None:
    env.publish()
    (env.dir / "catalog.json").write_bytes(b'{"schema": "area-attestation/1", "x": 1}\n')
    assert env.clearance.try_clear() == "attestation"


def test_attestation_missing_does_not_clear(env: Env) -> None:
    env.publish()
    (env.dir / "catalog.json").unlink()
    assert env.clearance.try_clear() == "attestation"


@pytest.mark.parametrize("marker", ["unclean-x.txt", "pending-y.txt"])
def test_markers_block_clear(env: Env, marker: str) -> None:
    env.publish()
    (env.dir / marker).write_text("x")
    assert env.clearance.try_clear() == "markers"
    assert not env.clearance.available()


def test_corrupt_file_does_not_clear(env: Env) -> None:
    (env.dir / "catalog.zap-clear.json").write_bytes(b'{"format": "area-zap-clear/1"}')
    assert env.clearance.try_clear() == "invalid-file"


@pytest.mark.skipif(os.name != "posix", reason="символическая ссылка — POSIX")
def test_symlink_file_does_not_clear(env: Env) -> None:
    env.publish()
    target = env.dir / "real.json"
    (env.dir / "catalog.zap-clear.json").rename(target)
    (env.dir / "catalog.zap-clear.json").symlink_to(target)
    assert env.clearance.try_clear() == "no-file"


@pytest.mark.parametrize("dns", [None, "172.30.0.9"])
def test_dns_mismatch_does_not_clear(env: Env, dns: str | None) -> None:
    env.publish()
    env.dns = dns
    assert env.clearance.try_clear() == "dns"
    assert env.addresses == []


def test_dns_timeout_does_not_clear(env: Env) -> None:
    env.publish()
    env.dns_timeout = True
    assert env.clearance.try_clear() == "dns"


def test_zap_engine_mismatch_does_not_clear(env: Env) -> None:
    env.publish()
    env.zap.version = "2.16.0"
    assert env.clearance.try_clear() == "zap"
    env.zap.version = zap.EXPECTED_VERSION
    env.zap.scanners = [{"id": "40012"}]
    assert env.clearance.try_clear() == "zap"
    assert not env.clearance.available()


def test_late_record_after_new_session_does_not_clear(env: Env) -> None:
    """E11: запись, появившаяся после newSession, — сессия не пуста во втором чтении."""
    env.publish()
    reads: list[str] = []

    def late(fz: FakeZap, path: str, _params: dict[str, str]) -> None:
        if "core/action/newSession" in fz.paths() and path == "core/view/numberOfMessages":
            reads.append(path)
            if len(reads) == 2:
                fz.messages = [proxied(1, "/")]

    env.zap.hooks.append(late)
    assert env.clearance.try_clear() == "zap-session"
    assert not env.clearance.available()


def test_passive_task_finishing_then_clears(env: Env) -> None:
    """ZAP-07: выполняющаяся пассивная задача — ожидание её завершения до newSession."""
    env.publish()
    env.zap.tasks = [[{"id": "1"}], [{"id": "1"}]]
    assert env.clearance.try_clear() is None
    calls = env.zap.paths()
    new_session = calls.index("core/action/newSession")
    assert calls[:new_session].count("pscan/view/currentTasks") == 4


def test_passive_task_not_finishing_keeps_flag(env: Env) -> None:
    """ZAP-07: завершение пассивной задачи не доказано — newSession не выполняется, флаг поднят."""
    env.publish()
    env.zap.tasks = [[{"id": "1"}]] * 1000
    assert env.clearance.try_clear() == "zap-session"
    assert "core/action/newSession" not in env.zap.paths()
    assert not env.clearance.available()
    env.zap.tasks = []  # задача завершилась: следующая попытка (тот же файл) снимает флаг
    assert env.clearance.try_clear() is None and env.clearance.available()


def test_check_exchange_still_recording_keeps_flag(env: Env) -> None:
    """ZAP-07: число записей растёт между двумя чтениями (проверочный обмен не завершён) —
    newSession не выполняется, флаг поднят."""
    env.publish()

    def grow(fz: FakeZap, path: str, _params: dict[str, str]) -> None:
        if path == "core/view/numberOfMessages":
            fz.messages.append(service(len(fz.messages) + 1, f"/n{len(fz.messages)}"))

    env.zap.hooks.append(grow)
    assert env.clearance.try_clear() == "zap-session"
    assert "core/action/newSession" not in env.zap.paths()
    assert not env.clearance.available()


def test_retire_is_final(env: Env) -> None:
    env.publish()
    assert env.clearance.try_clear() is None
    env.clearance.retire()
    assert not env.clearance.available()
    env.publish()
    assert env.clearance.try_clear() == "retired"
    assert not env.clearance.available()


def test_background_run_clears_when_file_appears(env: Env) -> None:
    stop = threading.Event()
    thread = env.clearance.start(stop)
    try:
        env.publish()
        for _ in range(500):
            if env.clearance.available():
                break
            time.sleep(0.01)
        assert env.clearance.available() and thread.is_alive()  # опрос продолжается (ZAP-06)
    finally:
        stop.set()
        thread.join(5)
    assert not thread.is_alive()


def test_marker_revokes_clearance_when_idle_and_needs_newer_file(env: Env) -> None:
    """ZAP-06: маркер операции области без активного прогона возвращает флаг; к ZAP исполнитель
    при маркере не обращается; снятие — только по новому area-zap-clear/1."""
    env.publish()
    assert env.clearance.try_clear() is None
    calls = len(env.zap.calls)
    (env.dir / "pending-check.txt").write_text("x")
    assert env.clearance.try_clear() == "revoked"
    assert not env.clearance.available()
    assert env.clearance.try_clear() == "markers"
    assert len(env.zap.calls) == calls
    (env.dir / "pending-check.txt").unlink()
    assert env.clearance.try_clear() == "used-file"  # прежний файл повторно не принимается
    env.t += 60
    env.publish()
    assert env.clearance.try_clear() is None and env.clearance.available()


def test_marker_does_not_revoke_during_active_run(env: Env) -> None:
    """ZAP-06: возврат флага ждёт окончания прогона и атомарен с submit (блокировка движка)."""
    engine, runner = engine_with(available=env.clearance.available)
    env.clearance.when_idle = engine.when_idle
    env.publish()
    assert env.clearance.try_clear() is None
    job = make_job()
    assert submit(engine, job).ok
    (env.dir / "unclean-x.txt").write_text("x")
    assert env.clearance.try_clear() is None and env.clearance.available()
    finish(engine, runner)
    assert env.clearance.try_clear() == "revoked"
    assert engine.handle(p.Ping())["available"] is False
    assert submit(engine, make_job()).error is p.ErrorCode.ENGINE_UNAVAILABLE


def test_engine_ping_follows_clearance(env: Env) -> None:
    engine = WebEngine(
        EngineConfig(
            "catalog",
            ("web-policy/1",),
            "web-executor-0.2.0",
            10,
            available=env.clearance.available,
        ),
        ClosedGate(),
        lambda *a: None,  # type: ignore[arg-type]
        instance=env.instance,
    )
    assert engine.handle(p.Ping())["available"] is False
    env.publish()
    assert env.clearance.try_clear() is None
    assert engine.handle(p.Ping())["available"] is True
    env.clearance.retire()
    assert engine.handle(p.Ping())["available"] is False


# --- ZAP-09: атомарное подтверждение отсутствия прогона -----------------------------------------


def wired(env: Env) -> tuple[WebEngine, FakeRunner]:
    """Движок, связанный с `ZapClearance`, как в `__main__`."""
    engine, runner = engine_with(available=env.clearance.available, quiesced=env.clearance.quiesced)
    env.clearance.when_idle = engine.when_idle
    return engine, runner


def quiesced(engine: WebEngine) -> bool:
    return rt(engine, p.Quiesced()).fields["quiesced"] is True


def test_retire_during_active_run_blocks_check_traffic(env: Env) -> None:
    """ZAP-09: активный Runner, `retire()`, затем `check` (маркер pending): `ping.available` уже
    false, но подтверждения `quiesced` нет ни во время прогона, ни после него — трафик `check`
    через ZAP не начинается (нужно пересоздание области)."""
    engine, runner = wired(env)
    env.publish()
    assert env.clearance.try_clear() is None
    assert submit(engine, make_job()).ok
    env.clearance.retire()
    (env.dir / "pending-check.txt").write_text("x")
    assert rt(engine, p.Ping()).fields["available"] is False  # прежний критерий check выполнен бы
    assert not quiesced(engine)
    assert env.clearance.try_clear() == "retired"
    finish(engine, runner)
    assert not quiesced(engine)
    assert submit(engine, make_job()).error is p.ErrorCode.ENGINE_UNAVAILABLE


def test_active_run_with_marker_quiesced_only_after_revoke(env: Env) -> None:
    """ZAP-09: при маркере `check` подтверждение — только после окончания прогона и возврата флага;
    затем прогон не начинается, пока маркер есть."""
    engine, runner = wired(env)
    env.publish()
    assert env.clearance.try_clear() is None
    assert submit(engine, make_job()).ok
    (env.dir / "pending-check.txt").write_text("x")
    assert not quiesced(engine)
    assert env.clearance.try_clear() is None  # прогон идёт — флаг не возвращается
    assert not quiesced(engine)
    finish(engine, runner)
    assert not quiesced(engine)  # флаг ещё снят: возможен запуск
    assert env.clearance.try_clear() == "revoked"
    assert quiesced(engine)
    assert submit(engine, make_job()).error is p.ErrorCode.ENGINE_UNAVAILABLE
    assert env.clearance.try_clear() == "markers" and quiesced(engine)
    (env.dir / "pending-check.txt").unlink()
    assert not quiesced(engine)  # без маркера подтверждения нет


def test_marker_during_zap_check_prevents_clearing(env: Env) -> None:
    """ZAP-09: маркер, появившийся во время проверки ZAP при снятии флага, снятия не допускает
    (повторная проверка маркеров под блокировкой движка); подтверждение `quiesced` сохраняется."""
    engine, _runner = wired(env)
    env.publish()

    def late_marker(_f: FakeZap, path: str, _a: dict[str, str]) -> None:
        if path == "core/action/newSession":
            (env.dir / "pending-check.txt").write_text("x")

    env.zap.hooks.append(late_marker)
    assert env.clearance.try_clear() == "markers"
    assert not env.clearance.available()
    assert quiesced(engine)
    assert submit(engine, make_job()).error is p.ErrorCode.ENGINE_UNAVAILABLE
    (env.dir / "pending-check.txt").unlink()
    assert env.clearance.try_clear() == "used-file"  # нужен новый area-zap-clear/1


def test_fresh_instance_with_marker_is_quiesced(env: Env) -> None:
    """ZAP-09: новый экземпляр (флаг не снимался, прогонов не было) при маркере `check`."""
    engine, _runner = wired(env)
    assert not quiesced(engine)  # без маркера — нет
    (env.dir / "pending-check.txt").write_text("x")
    assert quiesced(engine)
