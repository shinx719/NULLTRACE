"""`zapstate.ZapClearance` (T-028 §19.1, ZAP-02a): начальное `available: false` и снятие только по
`area-zap-clear/1` этого экземпляра с проверкой web-zap."""

from __future__ import annotations

import os
import threading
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

ZAP_IP = "172.30.0.4"
T0 = 1_800_000_000.0
ADDONS = [{"id": k, "version": v} for k, v in zap.EXPECTED_ADDONS.items()]


class FakeZap:
    """ZAP API: ответы по путям; счётчики сессии задаются последовательностью."""

    def __init__(self) -> None:
        self.version = zap.EXPECTED_VERSION
        self.scanners: list[Any] = []
        self.after_new_session = [(0, 0, 0), (0, 0, 0)]
        self.calls: list[str] = []
        self._reads = 0

    def get(self, path: str, params: dict[str, str] | None = None) -> Any:
        self.calls.append(path)
        if path == "core/view/version":
            return {"version": self.version}
        if path == "autoupdate/view/installedAddons":
            return {"installedAddons": ADDONS}
        if path == "ascan/view/scanners":
            return {"scanners": self.scanners}
        if path in ("pscan/action/clearQueue", "core/action/newSession"):
            return {"Result": "OK"}
        m, a, q = self.after_new_session[min(self._reads // 3, len(self.after_new_session) - 1)]
        self._reads += 1
        key = {
            "core/view/numberOfMessages": ("numberOfMessages", m),
            "core/view/numberOfAlerts": ("numberOfAlerts", a),
            "pscan/view/recordsToScan": ("recordsToScan", q),
        }[path]
        return {key[0]: str(key[1])}


class Env:
    def __init__(self, directory: Path) -> None:
        self.dir = directory
        self.instance = uuid.uuid4()
        self.t = T0
        self.zap = FakeZap()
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
    calls = env.zap.calls
    assert calls.index("pscan/action/clearQueue") < calls.index("core/action/newSession")
    assert calls.count("core/view/numberOfMessages") == 2  # пустота — в двух чтениях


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
    env.zap.after_new_session = [(0, 0, 0), (1, 0, 0)]
    assert env.clearance.try_clear() == "zap-session"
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
        thread.join(5)
        assert not thread.is_alive() and env.clearance.available()
    finally:
        stop.set()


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
