"""Пассивный анализ ZAP в исполнителе (T-015, D-019): жизненный цикл, изоляция данных аудитов,
лимиты, остановка, сбои связи, безопасность результатов.

`FakeZap` — имитация операций ZAP API, которые использует анализатор, и прокси (сообщения сессии
и находки появляются при запросах сценария через `http_factory`). Реальный ZAP проверяется в
лабораторной проверке Compose (`lab/scripts/lab-check.sh`).
"""

from __future__ import annotations

import http.server
import json
import socket
import threading
import uuid
from collections.abc import Iterator
from typing import Any, ClassVar

import pytest

from lab_runner import zap as zap_mod
from lab_runner.engine import LabEngine
from lab_runner.protocol import MAX_MESSAGE_BYTES, ErrorCode, Job, ProtocolError, encode
from lab_runner.results import canonical, paginate
from lab_runner.scenarios import HttpCall
from lab_runner.zap import (
    AnalyzerError,
    EndpointObs,
    FindingObs,
    HttpZapTransport,
    LimitExceededError,
    Observations,
    ZapAnalyzer,
)

TARGET = "http://training-app:8080"
CREDS = ("fixture-user", "fixture-password-not-secret")
EVIDENCE = "EVIDENCE-MARKER-must-not-leak"
SCENARIO = "training-lab-v1/scenario-1"


class FakeZap:
    """Имитация ZAP: сессия (сообщения и находки), очередь пассивного анализа, версии."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.version = "2.17.1"
        self.addons = dict(zap_mod.EXPECTED_ADDONS)
        self.active_rules: list[dict[str, str]] = []
        self.messages: list[dict[str, Any]] = []
        self.alerts: list[dict[str, Any]] = []
        self.queue = 0
        self.stuck = False  # очередь пассивного анализа не уменьшается
        self.down = False  # API недоступен
        self.fail_new_session = False  # новая сессия не очищает данные
        self.calls: list[str] = []
        self.pages: list[tuple[str, int, int]] = []  # (вид, start, count) каждой страницы
        self.sessions = 0

    # --- API ----------------------------------------------------------------------------------

    def get(self, path: str, params: dict[str, str], budget: Any = None) -> Any:
        with self.lock:
            self.calls.append(path)
            if self.down:
                raise AnalyzerError("zap api unavailable")
            reply = self._handle(path, params)
        if budget is not None:
            budget.take(len(json.dumps(reply)))
        return reply

    def _handle(self, path: str, params: dict[str, str]) -> Any:
        if path == "core/view/version":
            return {"version": self.version}
        if path == "ascan/view/scanners":
            return {"scanners": self.active_rules}
        if path == "autoupdate/view/installedAddons":
            return {"installedAddons": [{"id": k, "version": v} for k, v in self.addons.items()]}
        if path == "pscan/view/recordsToScan":
            if self.queue and not self.stuck:
                self.queue -= 1
            return {"recordsToScan": str(self.queue)}
        if path == "pscan/view/currentTasks":
            return {"currentTasks": []}
        if path == "core/view/numberOfMessages":
            return {"numberOfMessages": str(len(self.messages))}
        if path == "core/view/numberOfAlerts":
            return {"numberOfAlerts": str(len(self.alerts))}
        if path == "core/action/newSession":
            self.sessions += 1
            if not self.fail_new_session:
                self.messages, self.alerts, self.queue = [], [], 0
            return {"Result": "OK"}
        if path == "context/action/newContext":
            return {"contextId": "2"}
        if path in (
            "pscan/action/setEnabled",
            "pscan/action/enableAllScanners",
            "pscan/action/setScanOnlyInScope",
            "context/action/includeInContext",
            "context/action/setContextInScope",
        ):
            return {"Result": "OK"}
        if path == "pscan/action/clearQueue":
            self.queue = 0
            return {"Result": "OK"}
        if path in ("core/view/messages", "core/view/alerts"):
            kind = path.rsplit("/", 1)[1]
            items = self.messages if kind == "messages" else self.alerts
            start, count = int(params["start"]), int(params["count"])
            self.pages.append((kind, start, count))
            # Нумерация ZAP 2.17.1 — с 1; start=0 равнозначен start=1 (E20, T-028; T-034).
            first = max(start, 1) - 1
            return {kind: items[first : first + count]}
        return {"code": "no_implementor"}

    # --- прокси -------------------------------------------------------------------------------

    def record(self, method: str, path: str, status: int, host: str = TARGET) -> None:
        with self.lock:
            msg_id = str(len(self.messages) + 1)
            self.messages.append(
                {
                    "id": msg_id,
                    "type": "1",
                    "requestHeader": f"{method} {host}{path} HTTP/1.1\r\nHost: x\r\n\r\n",
                    "responseHeader": f"HTTP/1.1 {status} X\r\nSet-Cookie: s=secret\r\n\r\n",
                    "requestBody": "password=" + CREDS[1],
                    "responseBody": "<html>body</html>",
                }
            )
            self.queue += 2
            alert = {
                "pluginId": "10020",
                "alertRef": "10020-1",
                "risk": "Medium",
                "confidence": "Medium",
                "cweid": "1021",
                "messageId": msg_id,
                "name": "Missing Anti-clickjacking Header",
                "evidence": EVIDENCE,
                "param": "x-frame-options",
                "other": EVIDENCE,
                "description": EVIDENCE,
            }
            self.alerts.append(alert)
            self.alerts.append({**alert, "pluginId": "10021", "alertRef": "10021", "risk": "Low"})
            if status == 200:  # повтор по тому же endpoint — дедупликация
                self.alerts.append(dict(alert))

    def http(self) -> HttpCall:
        expectations = {
            ("POST", "/login"): 303,
            ("POST", "/logout"): 303,
        }
        state = {"logged_in": False}

        def call(method: str, path: str, body: bytes | None) -> int:
            if (method, path) in expectations:
                state["logged_in"] = path == "/login"
                status = expectations[(method, path)]
            elif path.startswith("/account"):
                status = 200 if state["logged_in"] else 401
            else:
                status = 200
            self.record(method, path, status)
            return status

        return call


def job(mode: str = "BLACK_BOX") -> Job:
    return Job(uuid.uuid4(), "training-lab-v1", mode, SCENARIO)


@pytest.fixture
def fz() -> FakeZap:
    return FakeZap()


def make_engine(fz: FakeZap, **kw: Any) -> LabEngine:
    analyzer = ZapAnalyzer(fz, proxy_url="http://zap:8080", target_base=TARGET, poll_s=0.001)
    return LabEngine(fz.http, lambda: CREDS, analyzer=analyzer, cleanup_timeout_s=0.0, **kw)


@pytest.fixture
def engine(fz: FakeZap) -> Iterator[LabEngine]:
    eng = make_engine(fz, passive_timeout_s=2.0)
    assert eng.maintain_once()
    yield eng
    fz.down = False
    fz.stuck = False
    eng.stop_all()
    eng.wait_idle(5)


def run(engine: LabEngine, j: Job) -> dict[str, Any]:
    engine.submit(j, engine.instance_id)
    assert engine.wait_idle(10)
    return engine.result(j.audit_id)


def thread_done(engine: LabEngine, j: Job) -> None:
    """Дождаться окончания потока прогона (не конечного состояния: оно может ждать очистки)."""
    thread = engine._records[j.audit_id].thread
    assert thread is not None
    thread.join(10)
    assert not thread.is_alive()


def assert_held(engine: LabEngine, j: Job) -> None:
    """E1: очистка ZAP не подтверждена — прогон не конечен, итога нет, слот занят."""
    assert engine.status(j.audit_id)["state"] in ("RUNNING", "STOPPING")
    with pytest.raises(ProtocolError) as exc:
        engine.result(j.audit_id)
    assert exc.value.code is ErrorCode.NOT_FINISHED
    ping = engine.ping()
    assert ping["available"] is False and ping["active_audit_id"] == str(j.audit_id)
    with pytest.raises(ProtocolError) as exc:
        engine.submit(job(), engine.instance_id)
    assert exc.value.code is ErrorCode.BUSY


def fetch(engine: LabEngine, j: Job, summary: dict[str, Any]) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for page in range(summary["pages"]):
        reply: dict[str, Any] = engine.observations(j.audit_id, page)
        assert reply["pages"] == summary["pages"] and reply["page"] == page
        assert len(encode(reply)) <= MAX_MESSAGE_BYTES
        items.extend(reply["items"])
    return items


# --- полный цикл -------------------------------------------------------------------------------


def test_black_box_run_with_passive_analysis(engine: LabEngine, fz: FakeZap) -> None:
    j = job()
    res = run(engine, j)
    result = res["result"]
    assert result["outcome"] == "COMPLETED"
    assert result["engine_version"] == "zap/2.17.1 pscan/0.6.0 pscanrules/79.0.0"
    summary = result["observations"]
    assert summary["endpoints"] == 8 and summary["findings"] == 16
    items = fetch(engine, j, summary)
    endpoints = {(i["m"], i["p"], i["s"]) for i in items if i["t"] == "E"}
    assert ("GET", "/account", 401) in endpoints and ("GET", "/", 200) in endpoints
    findings = [i for i in items if i["t"] == "F"]
    assert {f["r"] for f in findings} == {"10020-1", "10021"}
    assert all(f["cwe"] == 1021 and f["cf"] == "MEDIUM" for f in findings if f["r"] == "10020-1")
    # Сессия очищена после прогона и подтверждена (0 сообщений, 0 находок).
    assert (len(fz.messages), len(fz.alerts)) == (0, 0)
    assert engine.ping()["available"] is True


def test_gray_box_distinguishes_visited_from_accessible(engine: LabEngine) -> None:
    j = job("GRAY_BOX")
    res = run(engine, j)
    items = fetch(engine, j, res["result"]["observations"])
    endpoints = {(i["m"], i["p"], i["s"]) for i in items if i["t"] == "E"}
    assert ("GET", "/account", 200) in endpoints and ("GET", "/account", 401) in endpoints
    assert ("POST", "/login", 303) in endpoints
    obs = {EndpointObs(m, p, s) for m, p, s in endpoints}
    assert EndpointObs("GET", "/account", 401) in obs
    assert not EndpointObs("GET", "/account", 401).accessible
    assert EndpointObs("GET", "/account", 200).accessible
    assert not EndpointObs("POST", "/login", 303).accessible  # перенаправление ≠ доступ (T-016)


def test_findings_keep_every_status_and_attribute_variant(engine: LabEngine, fz: FakeZap) -> None:
    """T-016: lab-runner не уничтожает наблюдения до backend — одно правило на одном пути с
    кодами 200 и 401 и с разными атрибутами передаётся полностью; точные повторы схлопываются."""
    original = fz.record

    def record(method: str, path: str, status: int, host: str = TARGET) -> None:
        original(method, path, status, host)
        if path == "/account/profile":
            with fz.lock:  # то же правило, то же сообщение, другой риск
                fz.alerts.append({**fz.alerts[-1], "risk": "High"})

    fz.record = record  # type: ignore[method-assign]
    j = job("GRAY_BOX")
    res = run(engine, j)
    items = fetch(engine, j, res["result"]["observations"])
    findings = [i for i in items if i["t"] == "F"]
    account = {(f["r"], f["s"]) for f in findings if f["p"] == "/account"}
    assert {("10020-1", 200), ("10020-1", 401), ("10021", 200), ("10021", 401)} <= account
    profile = {f["rk"] for f in findings if f["p"] == "/account/profile" and f["r"] == "10020-1"}
    assert profile == {"MEDIUM", "HIGH"}  # расхождение атрибутов не скрыто
    keys = [json.dumps(f, sort_keys=True) for f in findings]
    assert len(keys) == len(set(keys))  # точных повторов нет


def test_results_carry_no_raw_data_or_free_text(engine: LabEngine) -> None:
    j = job("GRAY_BOX")
    res = run(engine, j)
    pages = [
        engine.observations(j.audit_id, p) for p in range(res["result"]["observations"]["pages"])
    ]
    blob = json.dumps([res, *pages])
    for marker in (EVIDENCE, CREDS[1], "secret", "Anti-clickjacking", "<html>", "x-frame-options"):
        assert marker not in blob


def test_digest_and_reproducibility(engine: LabEngine) -> None:
    j1, j2 = job("GRAY_BOX"), job("GRAY_BOX")
    s1 = run(engine, j1)["result"]["observations"]
    s2 = run(engine, j2)["result"]["observations"]
    assert s1 == s2  # повторный прогон воспроизводим
    import hashlib

    h = hashlib.sha256()
    for item in fetch(engine, j1, s1):
        h.update(canonical(item) + b"\n")
    assert h.hexdigest() == s1["digest"]


def test_sequential_audits_do_not_mix(engine: LabEngine, fz: FakeZap) -> None:
    j1, j2 = job("GRAY_BOX"), job("BLACK_BOX")
    run(engine, j1)
    sessions_after_first = fz.sessions
    s2 = run(engine, j2)["result"]["observations"]
    assert fz.sessions > sessions_after_first  # новая сессия на каждый прогон
    endpoints = {(i["m"], i["p"]) for i in fetch(engine, j2, s2) if i["t"] == "E"}
    assert ("POST", "/login") not in endpoints  # данные GRAY_BOX не попали в BLACK_BOX


def test_foreign_traffic_in_session_fails_analysis(engine: LabEngine, fz: FakeZap) -> None:
    original = fz.http

    def mixed() -> HttpCall:
        call = original()

        def wrapped(method: str, path: str, body: bytes | None) -> int:
            status = call(method, path, body)
            if path == "/about":
                fz.record("GET", "/services", 200)  # чужое сообщение в сессии
            return status

        return wrapped

    fz.http = mixed  # type: ignore[method-assign]
    engine._http_factory = mixed
    res = run(engine, job())
    assert (res["result"]["outcome"], res["result"]["error_code"]) == ("FAILED", "ANALYSIS_FAILED")
    assert res["result"]["observations"] is None


# --- готовность и неопределённое состояние ------------------------------------------------------


def test_new_instance_does_not_assume_zap_clean(fz: FakeZap) -> None:
    fz.record("GET", "/", 200)  # данные прежнего прогона в ZAP
    eng = make_engine(fz)
    assert eng.ping()["available"] is False
    with pytest.raises(ProtocolError) as exc:
        eng.submit(job(), eng.instance_id)
    assert exc.value.code is ErrorCode.ENGINE_UNAVAILABLE
    assert eng.maintain_once()  # подтверждённая очистка
    assert (len(fz.messages), len(fz.alerts)) == (0, 0)
    assert eng.ping()["available"] is True


@pytest.mark.parametrize("change", ["version", "addon", "missing_addon", "active_rule"])
def test_engine_version_or_addons_mismatch_not_ready(fz: FakeZap, change: str) -> None:
    if change == "version":
        fz.version = "2.18.0"
    elif change == "active_rule":
        fz.active_rules = [{"id": "40012", "name": "x"}]
    elif change == "addon":
        fz.addons["ascanrules"] = "84.0.0"
    else:
        del fz.addons["pscanrules"]
    eng = make_engine(fz)
    assert eng.maintain_once() is False
    assert eng.ping()["available"] is False


def test_zap_down_engine_not_ready(fz: FakeZap) -> None:
    fz.down = True
    eng = make_engine(fz)
    assert eng.maintain_once() is False
    assert eng.ping()["available"] is False
    fz.down = False
    assert eng.maintain_once() is True


def test_unconfirmed_session_cleanup_blocks_new_jobs(fz: FakeZap) -> None:
    fz.record("GET", "/", 200)
    fz.fail_new_session = True
    eng = make_engine(fz)
    assert eng.maintain_once() is False
    assert eng.ping()["available"] is False
    fz.fail_new_session = False
    assert eng.maintain_once() is True


# --- сбои во время прогона ----------------------------------------------------------------------


def test_cleanup_failure_is_not_success(engine: LabEngine, fz: FakeZap) -> None:
    original = fz._handle

    def handle(path: str, params: dict[str, str]) -> Any:
        if path == "core/action/newSession" and fz.messages:
            fz.fail_new_session = True  # очистка после прогона не удаётся
        return original(path, params)

    fz._handle = handle  # type: ignore[method-assign]
    j = job()
    engine.submit(j, engine.instance_id)
    thread_done(engine, j)
    assert_held(engine, j)  # состояние ZAP неопределённо: слот не освобождён
    assert engine.maintain_once() is False  # очистка снова не подтверждена
    assert_held(engine, j)
    fz.fail_new_session = False
    fz._handle = original  # type: ignore[method-assign]
    assert engine.maintain_once()  # подтверждённая очистка завершает прогон
    res: dict[str, Any] = engine.result(j.audit_id)
    assert (res["result"]["outcome"], res["result"]["error_code"]) == ("FAILED", "ANALYSIS_FAILED")
    assert res["result"]["observations"] is None
    assert engine.ping()["available"] is True


def test_zap_connection_loss_is_never_completed(engine: LabEngine, fz: FakeZap) -> None:
    original = fz.http

    def failing() -> HttpCall:
        call = original()

        def wrapped(method: str, path: str, body: bytes | None) -> int:
            status = call(method, path, body)
            if path == "/account/stats":
                fz.down = True  # связь с API ZAP потеряна в конце сценария
            return status

        return wrapped

    engine._http_factory = failing
    j = job()
    engine.submit(j, engine.instance_id)
    thread_done(engine, j)
    assert_held(engine, j)  # потеря связи с ZAP — не подтверждение остановки (D-017)
    assert engine.wait_idle(0.3) is False
    fz.down = False
    assert engine.maintain_once()
    res: dict[str, Any] = engine.result(j.audit_id)
    assert res["result"]["outcome"] == "FAILED"
    assert res["result"]["error_code"] == "ANALYSIS_FAILED"
    assert engine.ping()["available"] is True


def zap_lost_during(fz: FakeZap, path: str, gate: threading.Event | None = None) -> Any:
    """Фабрика HTTP сценария: после шага `path` связь с API ZAP теряется."""
    original = fz.http

    def factory() -> HttpCall:
        call = original()

        def wrapped(method: str, p: str, body: bytes | None) -> int:
            status = call(method, p, body)
            if p == path:
                fz.down = True
                if gate is not None:
                    gate.wait(5)
            return status

        return wrapped

    return factory


def test_cancel_during_unconfirmed_analysis_keeps_slot(fz: FakeZap) -> None:
    """E1: отмена при недоступном ZAP подтверждается только после подтверждённой очистки."""
    gate = threading.Event()
    eng = make_engine(fz)
    assert eng.maintain_once()
    eng._http_factory = zap_lost_during(fz, "/about", gate)
    j = job()
    eng.submit(j, eng.instance_id)
    for _ in range(500):
        if fz.down:
            break
        threading.Event().wait(0.01)
    assert eng.stop(j.audit_id)["state"] == "STOPPING"
    gate.set()
    thread_done(eng, j)
    assert_held(eng, j)
    assert eng.status(j.audit_id)["state"] == "STOPPING"  # не STOPPED: ZAP не подтвердил
    fz.down = False
    assert eng.maintain_once()
    res: dict[str, Any] = eng.result(j.audit_id)
    assert res["state"] == "STOPPED" and res["result"]["observations"] is None
    assert (len(fz.messages), len(fz.alerts)) == (0, 0)


def test_confirmed_cleanup_after_analysis_error_frees_slot(fz: FakeZap) -> None:
    """E1: подтверждённая очистка + ошибка анализа — конечное FAILED, слот свободен сразу."""
    eng = make_engine(fz)
    assert eng.maintain_once()
    original = fz._handle

    def handle(path: str, params: dict[str, str]) -> Any:
        if path == "core/view/alerts":
            raise AnalyzerError("zap api unavailable")  # сбой сбора, очистка проходит
        return original(path, params)

    fz._handle = handle  # type: ignore[method-assign]
    res = run(eng, job())
    assert (res["result"]["outcome"], res["result"]["error_code"]) == ("FAILED", "ANALYSIS_FAILED")
    assert eng.ping()["available"] is True and eng.ping()["active_audit_id"] is None


def test_restart_during_unconfirmed_analysis_does_not_confirm_zap(fz: FakeZap) -> None:
    """E1: новый экземпляр lab-runner не считает ZAP остановленным и чистым без проверки."""
    old = make_engine(fz)
    assert old.maintain_once()
    old._http_factory = zap_lost_during(fz, "/services")
    j = job()
    old.submit(j, old.instance_id)
    thread_done(old, j)
    assert_held(old, j)
    # Процесс прежнего экземпляра «завершён»; в ZAP остались данные прогона.
    assert fz.messages
    new = make_engine(fz)
    assert new.ping()["available"] is False
    assert new.status(j.audit_id)["state"] == "UNKNOWN"
    assert new.maintain_once() is False  # ZAP всё ещё недоступен
    assert new.ping()["available"] is False
    fz.down = False
    assert new.maintain_once() is True
    assert (len(fz.messages), len(fz.alerts)) == (0, 0)
    assert new.ping()["available"] is True


def test_shutdown_waits_for_confirmed_cleanup(fz: FakeZap) -> None:
    """E1/E2: при завершении работы незавершённая очистка доводится `wait_idle`; без
    подтверждения остановка не подтверждается."""
    eng = make_engine(fz)
    assert eng.maintain_once()
    eng._http_factory = zap_lost_during(fz, "/login")
    j = job()
    eng.submit(j, eng.instance_id)
    thread_done(eng, j)
    eng.begin_shutdown()
    assert eng.wait_idle(0.3) is False
    assert eng.status(j.audit_id)["state"] == "STOPPING"  # остановка не подтверждена
    fz.down = False
    assert eng.wait_idle(5) is True
    res: dict[str, Any] = eng.result(j.audit_id)
    assert (res["state"], res["result"]["error_code"]) == ("FAILED", "ANALYSIS_FAILED")
    assert (len(fz.messages), len(fz.alerts)) == (0, 0)


# --- E2: сериализация обслуживания и прогонов ---------------------------------------------------


def test_maintenance_does_not_touch_zap_during_run(fz: FakeZap) -> None:
    gate = threading.Event()
    original = fz.http

    def slow() -> HttpCall:
        call = original()

        def wrapped(method: str, path: str, body: bytes | None) -> int:
            status = call(method, path, body)
            if path == "/about":
                gate.wait(5)
            return status

        return wrapped

    eng = make_engine(fz)
    assert eng.maintain_once()
    eng._http_factory = slow
    j = job()
    eng.submit(j, eng.instance_id)
    for _ in range(500):
        if len(fz.messages) >= 2:
            break
        threading.Event().wait(0.01)
    calls = len(fz.calls)
    assert eng.maintain_once() is False
    assert len(fz.calls) == calls  # обслуживание не обращалось к ZAP во время прогона
    gate.set()
    assert run_result(eng, j)["result"]["outcome"] == "COMPLETED"


def run_result(eng: LabEngine, j: Job) -> dict[str, Any]:
    assert eng.wait_idle(10)
    return eng.result(j.audit_id)


def test_maintenance_skips_when_zap_session_is_busy(fz: FakeZap) -> None:
    fz.record("GET", "/", 200)
    eng = make_engine(fz)
    with eng._zap_lock:  # сессию ZAP держит другой участник
        assert eng.maintain_once() is False
        assert fz.calls == []
    assert eng.maintain_once() is True


def test_stale_readiness_does_not_overwrite_new_audit(fz: FakeZap) -> None:
    """Задание, принятое во время проверки готовности, не видит её устаревший результат, а его
    прогон не начинает работу с ZAP, пока проверка не завершилась."""
    eng = make_engine(fz)
    assert eng.maintain_once()
    analyzer = eng._analyzer
    assert analyzer is not None
    j = job()
    seen: dict[str, Any] = {}
    original_ready = analyzer.ready

    def ready() -> bool:
        eng.submit(j, eng.instance_id)  # задание принято во время проверки
        threading.Event().wait(0.1)
        seen["calls"] = list(fz.calls)
        return False  # устаревший результат «не готов»

    analyzer.ready = ready  # type: ignore[method-assign]
    assert eng.maintain_once() is False
    analyzer.ready = original_ready  # type: ignore[method-assign]
    assert "context/action/newContext" not in seen["calls"]  # прогон ждал `_zap_lock`
    res = run_result(eng, j)
    assert res["result"]["outcome"] == "COMPLETED"
    assert eng.ping()["available"] is True  # «не готов» из устаревшей проверки не применён


def test_maintenance_thread_stops_on_event(fz: FakeZap) -> None:
    eng = make_engine(fz)
    stop = threading.Event()
    thread = threading.Thread(target=eng.run_maintenance, args=(0.01, stop))
    thread.start()
    for _ in range(500):
        if eng.ping()["available"]:
            break
        threading.Event().wait(0.01)
    assert eng.ping()["available"] is True
    stop.set()
    thread.join(5)
    assert not thread.is_alive()


def test_passive_scan_timeout_fails(fz: FakeZap) -> None:
    eng = make_engine(fz, passive_timeout_s=0.05)
    assert eng.maintain_once()
    fz.stuck = True
    original = fz._handle

    def handle(path: str, params: dict[str, str]) -> Any:
        if path == "pscan/action/clearQueue":
            fz.stuck = False
        return original(path, params)

    fz._handle = handle  # type: ignore[method-assign]
    res = run(eng, job())
    assert (res["result"]["outcome"], res["result"]["error_code"]) == ("FAILED", "ANALYSIS_FAILED")
    assert "pscan/action/clearQueue" in fz.calls


def test_stop_clears_queue_and_confirms_cleanup(fz: FakeZap) -> None:
    gate = threading.Event()
    original = fz.http

    def slow() -> HttpCall:
        call = original()

        def wrapped(method: str, path: str, body: bytes | None) -> int:
            status = call(method, path, body)
            if path == "/about":
                gate.wait(5)
            return status

        return wrapped

    eng = make_engine(fz)
    eng._http_factory = slow
    assert eng.maintain_once()
    j = job()
    eng.submit(j, eng.instance_id)
    for _ in range(500):
        if fz.messages:
            break
        threading.Event().wait(0.01)
    eng.stop(j.audit_id)
    gate.set()
    assert eng.wait_idle(10)
    res: dict[str, Any] = eng.result(j.audit_id)
    assert res["result"]["outcome"] == "STOPPED"
    assert res["result"]["observations"] is None  # частичные результаты не передаются
    assert "pscan/action/clearQueue" in fz.calls
    assert (len(fz.messages), len(fz.alerts)) == (0, 0)
    assert eng.ping()["available"] is True


def test_findings_limit_exceeded(engine: LabEngine, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(zap_mod, "MAX_FINDINGS", 3)
    res = run(engine, job())
    assert (res["result"]["outcome"], res["result"]["error_code"]) == ("FAILED", "LIMIT_EXCEEDED")
    assert res["result"]["observations"] is None


def test_endpoints_limit_exceeded(engine: LabEngine, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(zap_mod, "MAX_ENDPOINTS", 2)
    res = run(engine, job())
    assert res["result"]["error_code"] == "LIMIT_EXCEEDED"


def test_raw_bytes_limit_exceeded(engine: LabEngine, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(zap_mod, "MAX_RAW_BYTES", 2000)
    res = run(engine, job())
    assert res["result"]["error_code"] == "LIMIT_EXCEEDED"
    assert engine.ping()["available"] is True  # очистка после превышения лимита подтверждена


@pytest.mark.parametrize(
    "bad",
    [
        {"host": "http://other:8080"},  # вне профиля
        {"path": "/doc%20x"},  # недопустимые символы пути
        {"status": "0"},
    ],
)
def test_invalid_message_fails_analysis(fz: FakeZap, bad: dict[str, str]) -> None:
    analyzer = ZapAnalyzer(fz, proxy_url="http://zap:8080", target_base=TARGET)
    ctx = analyzer.prepare()
    host = bad.get("host", TARGET)
    path = bad.get("path", "/")
    fz.record("GET", path, 200, host=host)
    if "status" in bad:
        fz.messages[-1]["responseHeader"] = "HTTP/1.1 0 X\r\n\r\n"
    with pytest.raises(AnalyzerError):
        analyzer.collect(ctx, [("GET", path)])


@pytest.mark.parametrize(
    "field,value",
    [
        ("alertRef", "10020-1; DROP"),
        ("alertRef", "99999-1"),  # не совпадает с pluginId
        ("risk", "Critical"),
        ("confidence", "Certain"),
        ("cweid", "abc"),
        ("messageId", "999"),
        ("pluginId", ["10020"]),
    ],
)
def test_invalid_alert_fails_analysis(fz: FakeZap, field: str, value: Any) -> None:
    analyzer = ZapAnalyzer(fz, proxy_url="http://zap:8080", target_base=TARGET)
    ctx = analyzer.prepare()
    fz.record("GET", "/", 200)
    fz.alerts[0][field] = value
    with pytest.raises(AnalyzerError):
        analyzer.collect(ctx, [("GET", "/")])


def test_internal_zap_entries_are_not_scenario_traffic(fz: FakeZap) -> None:
    analyzer = ZapAnalyzer(fz, proxy_url="http://zap:8080", target_base=TARGET)
    ctx = analyzer.prepare()
    fz.record("GET", "/", 200)
    # Служебная запись ZAP: узел дерева сайта без пути и с ответом «HTTP/1.0 0».
    fz.messages.append(
        {
            "id": "99",
            "type": "0",
            "requestHeader": f"GET {TARGET} HTTP/1.1\r\n\r\n",
            "responseHeader": "HTTP/1.0 0\r\n\r\n",
        }
    )
    obs = analyzer.collect(ctx, [("GET", "/")])
    assert [(e.method, e.path) for e in obs.endpoints] == [("GET", "/")]
    fz.messages[-1]["type"] = 1  # не строка — ответ не по схеме
    with pytest.raises(AnalyzerError):
        analyzer.collect(analyzer.prepare(), [])


def test_false_positive_and_negative_cwe(fz: FakeZap) -> None:
    analyzer = ZapAnalyzer(fz, proxy_url="http://zap:8080", target_base=TARGET)
    ctx = analyzer.prepare()
    fz.record("GET", "/", 200)
    for alert in fz.alerts:
        if alert["alertRef"] == "10020-1":
            alert["confidence"] = "False Positive"
    fz.alerts[1]["cweid"] = "-1"
    obs = analyzer.collect(ctx, [("GET", "/")])
    assert [f.rule_ref for f in obs.findings] == ["10021"]
    assert obs.findings[0].cwe is None


# --- чтение страниц ZAP (Q13, T-034) --------------------------------------------------------------

# 100 — особый случай: при чтении с 0 количество сходилось, а запись 100 терялась молча.
PAGE_STARTS = {0: [], 1: [1], 49: [1], 50: [1], 51: [1, 51], 100: [1, 51], 101: [1, 51, 101]}


def _paged(
    fz: FakeZap, messages: int, alerts: int
) -> tuple[ZapAnalyzer, zap_mod.AnalysisContext, list[tuple[str, str]]]:
    """Сессия, где у каждого сообщения свой путь, а у каждой находки — своё правило."""
    analyzer = ZapAnalyzer(fz, proxy_url="http://zap:8080", target_base=TARGET)
    ctx = analyzer.prepare()
    calls = [("GET", f"/p/{i}") for i in range(1, messages + 1)]
    for method, path in calls:
        fz.record(method, path, 200)
    template = fz.alerts[0] if fz.alerts else {}
    fz.alerts = [
        {
            **template,
            "pluginId": str(20000 + i),
            "alertRef": str(20000 + i),
            "messageId": str(i % messages + 1),
        }
        for i in range(alerts)
    ]
    return analyzer, ctx, calls


def _starts(fz: FakeZap, kind: str) -> list[int]:
    assert all(count == zap_mod.PAGE_SIZE for _, _, count in fz.pages)
    return [start for k, start, _ in fz.pages if k == kind]


@pytest.mark.parametrize("n", PAGE_STARTS)
def test_every_message_is_read_once(fz: FakeZap, n: int) -> None:
    analyzer, ctx, calls = _paged(fz, n, 0)
    obs = analyzer.collect(ctx, calls)
    assert _starts(fz, "messages") == PAGE_STARTS[n] and _starts(fz, "alerts") == []
    assert sorted(e.path for e in obs.endpoints) == sorted(path for _, path in calls)


@pytest.mark.parametrize("n", PAGE_STARTS)
def test_every_finding_is_read_once(fz: FakeZap, n: int) -> None:
    analyzer, ctx, calls = _paged(fz, 1, n)
    obs = analyzer.collect(ctx, calls)
    assert _starts(fz, "alerts") == PAGE_STARTS[n]
    # Совпадение списков исключает пропуск и повтор первой, последней и пограничных записей.
    assert [f.plugin_id for f in obs.findings] == [20000 + i for i in range(n)]


@pytest.mark.parametrize("kind", ["messages", "alerts"])
@pytest.mark.parametrize("bad", [[], None, {}, "x"])
def test_invalid_second_page_fails(fz: FakeZap, kind: str, bad: Any) -> None:
    analyzer, ctx, calls = _paged(fz, 101, 101)
    original = fz._handle

    def handle(path: str, params: dict[str, str]) -> Any:
        reply = original(path, params)
        return {kind: bad} if path == f"core/view/{kind}" and params["start"] == "51" else reply

    fz._handle = handle  # type: ignore[method-assign]
    with pytest.raises(AnalyzerError, match="invalid page"):
        analyzer.collect(ctx, calls)


@pytest.mark.parametrize("kind", ["messages", "alerts"])
@pytest.mark.parametrize("delta,error", [(1, "invalid page"), (-1, "count mismatch")])
def test_page_total_must_match_exactly(fz: FakeZap, kind: str, delta: int, error: str) -> None:
    """Записей меньше заявленного — пустая страница; больше — переполнение total."""
    analyzer, ctx, calls = _paged(fz, 51, 51)
    original = fz._handle
    counter = {"messages": "numberOfMessages", "alerts": "numberOfAlerts"}[kind]

    def handle(path: str, params: dict[str, str]) -> Any:
        if path == f"core/view/{counter}":
            return {counter: str(51 + delta)}
        reply = original(path, params)
        if delta < 0 and path == f"core/view/{kind}" and params["start"] == "1":
            return {kind: reply[kind] + [getattr(fz, kind)[50]]}  # страница длиннее total
        return reply

    fz._handle = handle  # type: ignore[method-assign]
    with pytest.raises(AnalyzerError, match=error):
        analyzer.collect(ctx, calls)


def test_repeated_message_on_page_boundary_fails(fz: FakeZap) -> None:
    analyzer, ctx, calls = _paged(fz, 51, 0)
    fz.messages[50] = dict(fz.messages[49])
    with pytest.raises(AnalyzerError, match="message invalid"):
        analyzer.collect(ctx, calls)


def test_foreign_message_on_second_page_fails(fz: FakeZap) -> None:
    analyzer, ctx, calls = _paged(fz, 51, 0)
    with pytest.raises(AnalyzerError, match="traffic mismatch"):
        analyzer.collect(ctx, calls[:50])


@pytest.mark.parametrize("name,kind", [("MAX_ENDPOINTS", "messages"), ("MAX_FINDINGS", "alerts")])
def test_limits_are_checked_before_paging(
    fz: FakeZap, monkeypatch: pytest.MonkeyPatch, name: str, kind: str
) -> None:
    monkeypatch.setattr(zap_mod, name, 100)
    analyzer, ctx, calls = _paged(fz, 101 if kind == "messages" else 1, 101)
    with pytest.raises(LimitExceededError):
        analyzer.collect(ctx, calls)
    assert fz.pages == []


def test_raw_budget_counts_every_page(fz: FakeZap) -> None:
    analyzer, ctx, calls = _paged(fz, 101, 0)
    first = len(json.dumps({"messages": fz.messages[:50]}))
    ctx.budget.limit = first + 1  # первая страница помещается, вторая — нет
    with pytest.raises(LimitExceededError):
        analyzer.collect(ctx, calls)
    assert _starts(fz, "messages") == [1, 51]


# --- постраничная передача ----------------------------------------------------------------------


def test_pagination_fits_messages_and_digest_covers_all() -> None:
    ep = EndpointObs("GET", "/" + "a" * 500, 200)
    findings = tuple(
        FindingObs(f"{10000 + i}", 10000 + i, "LOW", "HIGH", 693, ep) for i in range(5000)
    )
    paged = paginate(Observations((ep,), findings))
    assert paged.findings == 5000 and paged.endpoints == 1
    assert sum(len(p) for p in paged.pages) == 5001
    for page in paged.pages:
        reply = {
            "ok": True,
            "instance": str(uuid.uuid4()),
            "audit_id": str(uuid.uuid4()),
            "state": "COMPLETED",
            "page": 9999,
            "pages": 9999,
            "items": list(page),
        }
        assert len(encode(reply)) <= MAX_MESSAGE_BYTES


def test_observations_page_errors(engine: LabEngine) -> None:
    j = job()
    run(engine, j)
    with pytest.raises(ProtocolError):
        engine.observations(j.audit_id, 99)
    assert engine.observations(uuid.uuid4(), 0)["state"] == "UNKNOWN"


# --- HTTP-транспорт ZAP -------------------------------------------------------------------------


class _Capture(http.server.BaseHTTPRequestHandler):
    seen: ClassVar[list[tuple[str, str | None]]] = []
    body = b'{"version":"2.17.1"}'

    def do_GET(self) -> None:
        _Capture.seen.append((self.path, self.headers.get("X-ZAP-API-Key")))
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(_Capture.body)

    def log_message(self, *args: object) -> None:
        return


@pytest.fixture
def capture() -> Iterator[str]:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Capture)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    _Capture.seen = []
    _Capture.body = b'{"version":"2.17.1"}'
    yield f"http://localhost:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


def test_transport_sends_key_in_header_not_url(capture: str) -> None:
    key = "a" * 48
    t = HttpZapTransport(capture, key)
    assert t.get("core/view/version", {}) == {"version": "2.17.1"}
    path, header = _Capture.seen[0]
    assert header == key and key not in path
    assert path == "/JSON/core/view/version/"


@pytest.mark.parametrize(
    "path", ["ascan/action/scan", "spider/action/scan", "core/action/shutdown", "core/other/x"]
)
def test_transport_refuses_operations_outside_allowlist(capture: str, path: str) -> None:
    with pytest.raises(AnalyzerError):
        HttpZapTransport(capture, "a" * 48).get(path, {})
    assert _Capture.seen == []  # запрос не отправлялся


def test_transport_limits_response_size(capture: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(zap_mod, "MAX_RESPONSE_BYTES", 10)
    with pytest.raises(LimitExceededError):
        HttpZapTransport(capture, "a" * 48).get("core/view/version", {})


def _closed_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port: int = s.getsockname()[1]
    return port


def test_transport_invalid_json_and_unreachable(capture: str) -> None:
    _Capture.body = b"not json"
    with pytest.raises(AnalyzerError):
        HttpZapTransport(capture, "a" * 48).get("core/view/version", {})
    with pytest.raises(AnalyzerError):
        HttpZapTransport(f"http://localhost:{_closed_port()}", "a" * 48, timeout_s=1).get(
            "core/view/version", {}
        )


@pytest.mark.parametrize(
    "url,key",
    [
        ("https://zap:8080", "a" * 48),
        ("http://zap:8080/x", "a" * 48),
        ("http://zap:8080", "short"),
        ("http://zap:8080", "a" * 40 + "-+/="),
    ],
)
def test_transport_config_validation(url: str, key: str) -> None:
    with pytest.raises(ValueError):
        HttpZapTransport(url, key)
