"""`nulltrace_webexec.zap` (T-028 шаг 2 §15): транспорт без перенаправлений (ZAP-08), очистка
сессии после доказанного простоя (ZAP-07), инициализация §4.1, доказательство записи §6/§19.2,
строгая проверка L5 §5 и классификация `Location` §19.3 — на фиктивном ZAP API."""

from __future__ import annotations

import http.server
import select
import socket
import threading
import time
from collections.abc import Callable, Iterator, Sequence
from typing import Any

import pytest

from nulltrace_webexec import zap
from nulltrace_webexec.zap import Redirect, SentRequest, StepObs, ZapAnalyzer
from tests.fakezap import GATE, ORIGIN, PORT, STAND, FakeZap, alert, message, proxied, service

KEY = "k" * 40
TEMPLATES = ("/", "/items/{id:int}", "/about")


class Clock:
    """Монотонные часы, которые двигает только `sleep`."""

    def __init__(self) -> None:
        self.t = 0.0

    def __call__(self) -> float:
        return self.t

    def sleep(self, s: float) -> None:
        self.t += s


def analyzer(fz: FakeZap, clock: Clock | None = None) -> ZapAnalyzer:
    c = clock or Clock()
    return ZapAnalyzer(
        fz, stand=STAND, port=PORT, host="catalog", upstream=GATE, sleep=c.sleep, clock=c
    )


def sent(
    step: int, path: str, template: str, method: str = "GET", code: int | None = 200
) -> SentRequest:
    return SentRequest(step, method, path, template, code)


JOURNAL = (sent(0, "/items/7", "/items/{id:int}"), sent(1, "/about", "/about", "HEAD", 302))


def session(fz: FakeZap) -> None:
    """Запись прогона JOURNAL в формате ZAP (E9: узлы дерева — после первого порождающего)."""
    fz.messages = [
        proxied(1, "/items/7"),
        service(2),
        service(3, "/items"),
        proxied(4, "/about", "HEAD", 302, locations=["/next"]),
    ]
    fz.alerts = [
        alert(0, 1, "10020-1"),
        alert(1, 4, "10038", risk="Low", cwe="693"),
        alert(2, 1, "10020-1"),  # точный повтор — отдельная находка (ред. 4 §2, Q19)
        alert(3, 4, "10021", confidence="False Positive"),  # не находка
        alert(4, 4, "10015", risk="Informational", confidence="Low", cwe="-1"),
    ]


def run(fz: FakeZap, journal: tuple[SentRequest, ...] = JOURNAL) -> zap.Observations:
    an = analyzer(fz)
    for entry in journal:
        an.await_record(entry, stop_at=5.0)
    return an.collect(journal, TEMPLATES)


# --- ZAP-08: транспорт ---------------------------------------------------------------------------


class _Server:
    def __init__(self, handler: type[http.server.BaseHTTPRequestHandler]) -> None:
        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(5)


def _handler(
    log: list[tuple[str, str | None]], reply: Any
) -> type[http.server.BaseHTTPRequestHandler]:
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            log.append((self.path, self.headers.get("X-ZAP-API-Key")))
            status, headers, body = reply(self.path)
            self.send_response(status)
            for name, value in headers:
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            pass

    return Handler


@pytest.fixture
def target() -> Iterator[tuple[_Server, list[tuple[str, str | None]]]]:
    log: list[tuple[str, str | None]] = []
    server = _Server(_handler(log, lambda _p: (200, [], b'{"version": "2.17.1"}')))
    yield server, log
    server.close()


def test_api_reads_json_with_key_in_header(
    target: tuple[_Server, list[tuple[str, str | None]]],
) -> None:
    server, log = target
    api = zap.HttpZapApi("127.0.0.1", KEY, port=server.port)
    assert api.get("core/view/version") == {"version": "2.17.1"}
    assert log == [("/JSON/core/view/version/", KEY)]


@pytest.mark.parametrize("code", [301, 302, 303, 307, 308])
@pytest.mark.parametrize("same_server", [False, True])
def test_api_does_not_follow_redirects(
    target: tuple[_Server, list[tuple[str, str | None]]], code: int, same_server: bool
) -> None:
    """ZAP-08: 3xx — отказ; запрос с ключом по `Location` не повторяется (ни к чужому адресу,
    ни к самому web-zap)."""
    other, other_log = target
    log: list[tuple[str, str | None]] = []
    location = (
        "/JSON/core/view/version/?again=1"
        if same_server
        else (f"http://127.0.0.1:{other.port}/JSON/core/view/version/")
    )
    redirecting = _Server(_handler(log, lambda _p: (code, [("Location", location)], b"")))
    try:
        api = zap.HttpZapApi("127.0.0.1", KEY, port=redirecting.port)
        with pytest.raises(zap.ZapError, match="zap api refused"):
            api.get("core/view/version")
    finally:
        redirecting.close()
    assert log == [("/JSON/core/view/version/", KEY)]
    assert other_log == []


def test_api_rejects_operations_outside_allowed_set() -> None:
    api = zap.HttpZapApi("127.0.0.1", KEY, port=9)
    for path in ("ascan/action/scan", "spider/action/scan", "core/action/shutdown"):
        with pytest.raises(zap.ZapError, match="not allowed"):
            api.get(path)


# --- ZAP-07: очистка сессии ----------------------------------------------------------------------


def test_clean_session_waits_for_running_passive_task() -> None:
    fz = FakeZap()
    session(fz)
    fz.queue = 3
    fz.tasks = [[{"id": "1"}], [{"id": "1"}], [{"id": "1"}]]
    clock = Clock()
    zap.clean_session(fz, clock.sleep)
    calls = fz.paths()
    new_session = calls.index("core/action/newSession")
    assert calls.index("pscan/action/clearQueue") < new_session
    assert calls[:new_session].count("pscan/view/currentTasks") == 5  # 3 занятых + 2 чтения простоя
    assert fz.messages == [] and fz.alerts == []
    assert clock.t == pytest.approx(3 * zap.POLL_S + 2 * zap.SETTLE_S)


def test_clean_session_unproven_without_new_session_when_task_runs() -> None:
    fz = FakeZap()
    session(fz)
    fz.tasks = [[{"id": "1"}]] * 1000
    with pytest.raises(zap.ZapUnprovenError, match="not idle"):
        zap.clean_session(fz, Clock().sleep)
    assert "core/action/newSession" not in fz.paths()
    assert len(fz.messages) == 4  # данные не удалены — и не смешаны с новой сессией


def test_clean_session_unproven_when_traffic_still_recorded() -> None:
    fz = FakeZap()
    session(fz)
    fz.hooks.append(
        lambda f, p, _a: f.messages.append(service(99, "/late")) if p.endswith("Messages") else None
    )
    with pytest.raises(zap.ZapUnprovenError, match="not settled"):
        zap.clean_session(fz, Clock().sleep)
    assert "core/action/newSession" not in fz.paths()


def _late_alert(fz: FakeZap) -> None:
    """Ложный простой: находка последнего ответа появляется после второго чтения простоя."""

    def late(f: FakeZap, path: str, _a: dict[str, str]) -> None:
        if path == "pscan/view/currentTasks" and f.paths().count(path) == 2:
            f.alerts.append(alert(9, 1))

    fz.hooks.append(late)


def test_clean_session_waits_for_late_alert_after_false_idle() -> None:
    fz = FakeZap()
    session(fz)
    _late_alert(fz)
    clock = Clock()
    zap.clean_session(fz, clock.sleep)
    assert fz.messages == [] and fz.alerts == []
    assert clock.t == pytest.approx(3 * zap.SETTLE_S)  # лишний интервал ожидания, затем очистка


def test_clean_session_unproven_on_late_record_in_new_session() -> None:
    fz = FakeZap()
    session(fz)

    def late(f: FakeZap, path: str, _a: dict[str, str]) -> None:
        if path == "core/view/numberOfAlerts" and "core/action/newSession" in f.paths():
            f.alerts = [alert(0, 1)]

    fz.hooks.append(late)
    with pytest.raises(zap.ZapUnprovenError, match="not empty"):
        zap.clean_session(fz, Clock().sleep)


# --- §4.1 ----------------------------------------------------------------------------------------


def test_init_order_timeout_session_and_scope() -> None:
    fz = FakeZap()
    session(fz)
    analyzer(fz).init()
    calls = fz.paths()
    assert calls[:3] == [
        "core/view/version",
        "autoupdate/view/installedAddons",
        "ascan/view/scanners",
    ]
    assert fz.calls[3] == ("core/action/setOptionTimeoutInSecs", {"Integer": "4"})
    assert calls[4] == "core/view/optionTimeoutInSecs"
    assert calls.index("core/action/newSession") < calls.index("context/action/newContext")
    assert fz.messages == []
    scope = dict(fz.calls)["context/action/includeInContext"]
    assert scope == {"contextName": "nulltrace", "regex": r"^http://172\.30\.0\.2:8080/.*$"}
    assert dict(fz.calls)["pscan/action/setScanOnlyInScope"] == {"onlyInScope": "true"}


def test_init_sets_and_reads_back_gate_upstream() -> None:
    """§4.1 п. 6: upstream-прокси — gate; настройка проверяется обратным чтением до сессии."""
    fz = FakeZap()
    session(fz)
    analyzer(fz).init()
    calls = fz.paths()
    assert dict(fz.calls)["network/action/setHttpProxy"] == {"host": GATE[0], "port": "3128"}
    assert dict(fz.calls)["network/action/setHttpProxyEnabled"] == {"enabled": "true"}
    for read in ("getHttpProxy", "isHttpProxyEnabled", "getHttpProxyExclusions"):
        assert calls.index(f"network/view/{read}") < calls.index("core/action/newSession")


@pytest.mark.parametrize(
    "spoil",
    [
        lambda f: setattr(f, "proxy", {"host": "172.31.0.9", "port": 3128}),
        lambda f: setattr(f, "proxy", {"host": GATE[0], "port": 3129}),
        lambda f: setattr(f, "proxy_enabled", "false"),
        lambda f: setattr(f, "proxy_exclusions", [".*"]),
    ],
)
def test_init_fails_when_upstream_not_applied(spoil: Callable[[FakeZap], None]) -> None:
    """Сброс или подмена настройки прокси (тестовый вызов API в обход исполнителя) — отказ до
    сессии и запросов к стенду (§28.7.8 негатив 9)."""
    fz = FakeZap()

    def hook(f: FakeZap, path: str, _a: dict[str, str]) -> None:
        if path.startswith("network/view/"):
            spoil(f)

    fz.hooks.append(hook)
    with pytest.raises(zap.AnalysisFailedError, match="upstream"):
        analyzer(fz).init()
    assert "core/action/newSession" not in fz.paths()


def test_init_fails_when_timeout_not_applied() -> None:
    fz = FakeZap()
    fz.hooks.append(
        lambda f, p, _a: setattr(f, "timeout", "20") if p.startswith("core/view/opt") else None
    )
    with pytest.raises(zap.AnalysisFailedError, match="timeout"):
        analyzer(fz).init()
    assert "core/action/newSession" not in fz.paths()


def test_init_fails_on_engine_mismatch_without_new_session() -> None:
    fz = FakeZap()
    fz.version = "2.16.0"
    with pytest.raises(zap.AnalysisFailedError):
        analyzer(fz).init()
    assert "core/action/newSession" not in fz.paths()


def test_init_unproven_when_passive_scan_busy() -> None:
    fz = FakeZap()
    fz.tasks = [[{"id": "1"}]] * 1000
    with pytest.raises(zap.ZapUnprovenError):
        analyzer(fz).init()


# --- §6, §19.2 -----------------------------------------------------------------------------------


def test_observations_from_session() -> None:
    fz = FakeZap()
    session(fz)
    obs = run(fz)
    assert obs.steps == (StepObs(0, 200, None), StepObs(1, 302, Redirect.IN_SCOPE))
    assert [(f.step, f.rule_ref, f.risk, f.confidence, f.cwe) for f in obs.findings] == [
        (0, "10020-1", "MEDIUM", "MEDIUM", 1021),
        (0, "10020-1", "MEDIUM", "MEDIUM", 1021),  # Q19: точный повтор сохранён
        (1, "10015", "INFO", "LOW", None),
        (1, "10038", "LOW", "MEDIUM", 693),
    ]
    assert obs.raw_bytes > 0
    # Чтение по одной записи, `start` с 1 (E20).
    starts = [a["start"] for p, a in fz.calls if p == "core/view/messages"]
    assert starts == ["1", "2", "3", "4"]


def test_record_awaited_until_it_appears() -> None:
    fz = FakeZap()
    clock = Clock()
    an = analyzer(fz, clock)

    def appear(f: FakeZap, path: str, _a: dict[str, str]) -> None:
        if path == "core/view/numberOfMessages" and clock.t >= 1.0 and not f.messages:
            f.messages = [proxied(1, "/items/7"), service(2), service(3, "/items")]

    fz.hooks.append(appear)
    an.await_record(JOURNAL[0], stop_at=zap.D_DRAIN_S)
    assert clock.t == pytest.approx(1.0)


@pytest.mark.parametrize(
    "record",
    [
        proxied(
            1, "/items/7", close=False
        ),  # E13: без Connection: close соединение остаётся в пуле
        proxied(1, "/items/7", host="catalog:8080"),  # Host ≠ адреса билета
        proxied(1, "/items/7", "HEAD"),
        proxied(1, "/items/8"),
        proxied(1, "/items/7", url="http://172.30.0.3:8080/items/7"),
        message(
            1,
            request_line=f"GET {ORIGIN}/items/7 HTTP/1.1",
            request_headers=[f"Host: {STAND}:{PORT}", f"Host: {STAND}:{PORT}", "Connection: close"],
            status_line="HTTP/1.1 200 OK",
        ),
    ],
)
def test_unmatched_record_leaves_termination_unproven(record: dict[str, Any]) -> None:
    """Запись не сопоставлена по §5 п. 4 / §19.2 — прекращение не доказано до D_drain."""
    fz = FakeZap()
    fz.messages = [record]
    clock = Clock()
    with pytest.raises(zap.ZapUnprovenError, match="not found"):
        analyzer(fz, clock).await_record(JOURNAL[0], stop_at=zap.D_DRAIN_S)
    assert clock.t >= zap.D_DRAIN_S
    assert "core/action/newSession" not in fz.paths()


def test_await_unproven_when_zap_unavailable() -> None:
    class Down(FakeZap):
        def get(
            self,
            path: str,
            params: dict[str, str] | None = None,
            budget: Any = None,
            timeout_s: float | None = None,
        ) -> Any:
            raise zap.ZapError("zap api unavailable")

    with pytest.raises(zap.ZapUnprovenError):
        analyzer(Down()).await_record(JOURNAL[0], stop_at=1.0)


def test_await_unproven_over_message_limits(monkeypatch: pytest.MonkeyPatch) -> None:
    fz = FakeZap()
    session(fz)
    monkeypatch.setattr(zap, "MAX_MESSAGES", 3)
    with pytest.raises(zap.ZapUnprovenError):
        analyzer(fz).await_record(JOURNAL[0], stop_at=1.0)
    monkeypatch.setattr(zap, "MAX_MESSAGES", 10000)
    monkeypatch.setattr(zap, "MAX_RAW_BYTES", 100)
    with pytest.raises(zap.ZapUnprovenError):
        analyzer(fz).await_record(JOURNAL[0], stop_at=1.0)


def test_collect_requires_every_record_proven() -> None:
    fz = FakeZap()
    session(fz)
    an = analyzer(fz)
    an.await_record(JOURNAL[0], stop_at=1.0)
    with pytest.raises(zap.ZapUnprovenError):
        an.collect(JOURNAL, TEMPLATES)


def test_interrupted_step_without_code_is_matched() -> None:
    """Запрос, прерванный сроком шага или `stop` (код не прочитан), требует записи; код — из ZAP."""
    fz = FakeZap()
    session(fz)
    journal = (JOURNAL[0], sent(1, "/about", "/about", "HEAD", None))
    assert run(fz, journal).steps[1] == StepObs(1, 302, Redirect.IN_SCOPE)


# --- §5: нарушения -------------------------------------------------------------------------------


def _renumber(msg: dict[str, Any], shift: int) -> dict[str, Any]:
    return {**msg, "id": str(int(msg["id"]) + shift)}


def _with(fz: FakeZap, index: int, **changes: Any) -> None:
    fz.messages[index] = {**fz.messages[index], **changes}


@pytest.mark.parametrize(
    "mutate",
    [
        pytest.param(lambda f: _with(f, 1, id="1"), id="id-repeat"),
        pytest.param(lambda f: _with(f, 2, id="2"), id="id-repeat-service"),
        pytest.param(lambda f: _with(f, 2, id="03"), id="id-leading-zero"),
        pytest.param(
            lambda f: setattr(
                f,
                "messages",
                [service(1), *(_renumber(m, 1) for m in f.messages[:1]), *f.messages[2:]],
            ),
            id="service-before-generating-request",
        ),
        pytest.param(lambda f: _with(f, 1, type="2"), id="unknown-type"),
        pytest.param(lambda f: _with(f, 1, extra="x"), id="extra-key"),
        pytest.param(lambda f: f.messages[1].pop("rtt"), id="missing-key"),
        pytest.param(
            lambda f: f.messages.__setitem__(2, service(3, "/item")), id="not-segment-prefix"
        ),
        pytest.param(
            lambda f: f.messages.__setitem__(2, service(3, "/items/7")), id="node-is-request"
        ),
        pytest.param(lambda f: f.messages.__setitem__(2, service(3)), id="node-repeated"),
        pytest.param(lambda f: _with(f, 1, rtt="3"), id="service-rtt"),
        pytest.param(lambda f: _with(f, 1, responseBody="x"), id="service-body"),
        pytest.param(
            lambda f: _with(f, 1, responseHeader="HTTP/1.1 200 OK\r\n\r\n"), id="service-status"
        ),
        pytest.param(lambda f: f.messages.append(proxied(5, "/items/9")), id="extra-proxy-after"),
        pytest.param(
            lambda f: setattr(
                f, "messages", [proxied(1, "/items/1"), *(_renumber(m, 1) for m in f.messages)]
            ),
            id="extra-proxy-before",
        ),
        pytest.param(lambda f: f.alerts.append(alert(9, 2)), id="finding-on-service-record"),
        pytest.param(lambda f: f.alerts.append(alert(9, 77)), id="finding-unknown-message"),
        pytest.param(  # ZAP-10: ложное срабатывание не освобождает от проверки messageId
            lambda f: f.alerts.append(alert(9, 77, confidence="False Positive")),
            id="false-positive-unknown-message",
        ),
        pytest.param(
            lambda f: f.alerts.append(alert(9, 2, confidence="False Positive")),
            id="false-positive-on-service-record",
        ),
        pytest.param(lambda f: f.alerts.append(alert(9, 1, "10020-1", risk="Critical")), id="risk"),
        pytest.param(lambda f: f.alerts.append(alert(9, 1, "x1")), id="alert-ref"),
        pytest.param(
            lambda f: f.alerts.append({**alert(9, 1, "10020-1"), "pluginId": "10021"}),
            id="ref-plugin-mismatch",
        ),
        pytest.param(lambda f: f.alerts.append(alert(9, 1, cwe="1.5")), id="cwe"),
    ],
)
def test_strict_check_violations(mutate: Any) -> None:
    fz = FakeZap()
    session(fz)
    mutate(fz)
    with pytest.raises(zap.AnalysisFailedError):
        run(fz)


def test_status_mismatch_with_executor_code() -> None:
    fz = FakeZap()
    session(fz)
    journal = (sent(0, "/items/7", "/items/{id:int}", code=500), JOURNAL[1])
    with pytest.raises(zap.AnalysisFailedError, match="status"):
        run(fz, journal)


@pytest.mark.parametrize("code", [504, None])
def test_any_504_is_step_failure(code: int | None) -> None:
    fz = FakeZap()
    session(fz)
    fz.messages[0] = proxied(1, "/items/7", status=504)
    journal = (sent(0, "/items/7", "/items/{id:int}", code=code), JOURNAL[1])
    with pytest.raises(zap.ProxyTimeoutError):
        run(fz, journal)


def test_path_matching_several_templates_is_violation() -> None:
    fz = FakeZap()
    session(fz)
    with pytest.raises(zap.AnalysisFailedError, match="template"):
        an = analyzer(fz)
        for entry in JOURNAL:
            an.await_record(entry, stop_at=1.0)
        an.collect(JOURNAL, (*TEMPLATES, "/items/{slug:slug}"))


def test_record_added_during_read_is_violation() -> None:
    fz = FakeZap()
    session(fz)
    fz.hooks.append(
        lambda f, p, _a: f.messages.append(service(9, "/x")) if p == "core/view/alerts" else None
    )
    with pytest.raises(zap.AnalysisFailedError, match="changed"):
        run(fz)


def test_location_out_of_scope_value_not_in_observations() -> None:
    fz = FakeZap()
    session(fz)
    fz.messages[3] = proxied(4, "/about", "HEAD", 302, locations=["http://evil-marker.test/x"])
    obs = run(fz)
    assert obs.steps[1].rd is Redirect.OUT_OF_SCOPE
    assert "evil-marker" not in repr(obs)


def test_alert_pages_start_from_one() -> None:
    """E20: страницы находок — `start` = 1, 51, 101; все 120 находок без повторов и пропусков."""
    fz = FakeZap()
    session(fz)
    fz.alerts = [alert(i, 1, str(10000 + i)) for i in range(120)]
    obs = run(fz)
    assert len(obs.findings) == 120
    starts = [a["start"] for p, a in fz.calls if p == "core/view/alerts"]
    assert starts == ["1", "51", "101"]


def test_collect_limits_after_proven_termination(monkeypatch: pytest.MonkeyPatch) -> None:
    fz = FakeZap()
    session(fz)
    an = analyzer(fz)
    for entry in JOURNAL:
        an.await_record(entry, stop_at=1.0)
    monkeypatch.setattr(zap, "MAX_FINDINGS", 2)
    with pytest.raises(zap.LimitExceededError):
        an.collect(JOURNAL, TEMPLATES)


def test_wait_passive_and_cleanup() -> None:
    fz = FakeZap()
    session(fz)
    fz.queue = 2
    clock = Clock()
    an = analyzer(fz, clock)
    fz.hooks.append(lambda f, _p, _a: setattr(f, "queue", 0) if clock.t >= 0.5 else None)
    assert an.wait_passive(threading.Event(), stop_at=5.0)
    stop = threading.Event()
    stop.set()
    assert not an.wait_passive(stop, stop_at=5.0)
    an.cleanup()
    assert fz.messages == [] and fz.alerts == []


def test_wait_passive_deadline_and_cleanup_unproven() -> None:
    fz = FakeZap()
    fz.tasks = [[{"id": "1"}]] * 1000
    an = analyzer(fz)
    assert not an.wait_passive(threading.Event(), stop_at=2.0)
    with pytest.raises(zap.ZapUnprovenError):
        an.cleanup()


# --- §19.3 ---------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("values", "expected"),
    [
        ([], Redirect.NONE),
        (["/next"], Redirect.IN_SCOPE),
        (["next"], Redirect.IN_SCOPE),
        (["../x"], Redirect.IN_SCOPE),
        (["?q=1"], Redirect.IN_SCOPE),
        (["#f"], Redirect.IN_SCOPE),
        (["http://172.30.0.2:8080/x"], Redirect.IN_SCOPE),
        (["HTTP://CATALOG:8080/x"], Redirect.IN_SCOPE),
        (["//catalog:8080/y"], Redirect.IN_SCOPE),
        (["http://catalog:8080"], Redirect.IN_SCOPE),
        (["https://catalog:8080/x"], Redirect.OUT_OF_SCOPE),
        (["javascript:alert(1)"], Redirect.OUT_OF_SCOPE),
        (["data:text/html,x"], Redirect.OUT_OF_SCOPE),
        (["http://other:8080/"], Redirect.OUT_OF_SCOPE),
        (["http://catalog/x"], Redirect.OUT_OF_SCOPE),  # порт 80 ≠ порта стенда
        (["http://catalog:8081/"], Redirect.OUT_OF_SCOPE),
        (["http://172.30.0.3:8080/"], Redirect.OUT_OF_SCOPE),
        (["//other:8080/"], Redirect.OUT_OF_SCOPE),
        (["http://catalog.:8080/"], Redirect.OUT_OF_SCOPE),
        (["/a", "/b"], Redirect.AMBIGUOUS),
        ([""], Redirect.AMBIGUOUS),
        (["/a b"], Redirect.AMBIGUOUS),
        (["/a\\b"], Redirect.AMBIGUOUS),
        (["/caf\u00e9"], Redirect.AMBIGUOUS),
        (["http://user@catalog:8080/"], Redirect.AMBIGUOUS),
        (["http://[::1]:8080/"], Redirect.AMBIGUOUS),
        (["http://:8080/"], Redirect.AMBIGUOUS),
        (["http://catalog:80x/"], Redirect.AMBIGUOUS),
        (["http://catalog:08080/"], Redirect.AMBIGUOUS),
        (["http://catalog:/"], Redirect.AMBIGUOUS),
        (["http://0x7f.1:8080/"], Redirect.AMBIGUOUS),
        (["http://127.1:8080/"], Redirect.AMBIGUOUS),
        (["http://172.030.0.2:8080/"], Redirect.AMBIGUOUS),
        (["http:catalog"], Redirect.AMBIGUOUS),
        (["ht%74p://catalog:8080/"], Redirect.AMBIGUOUS),
        (["http://cat%61log:8080/"], Redirect.AMBIGUOUS),
    ],
)
def test_classify_location(values: list[str], expected: Redirect) -> None:
    got = zap.classify_location(values, False, stand=STAND, port=PORT, names=frozenset({"catalog"}))
    assert got is expected


def test_folded_location_is_ambiguous() -> None:
    fz = FakeZap()
    session(fz)
    rec = proxied(4, "/about", "HEAD", 302, locations=["/next"])
    rec["responseHeader"] = rec["responseHeader"].replace("/next\r\n", "/next\r\n http://x\r\n")
    fz.messages[3] = rec
    assert run(fz).steps[1].rd is Redirect.AMBIGUOUS


# --- ZAP-11: срок вызовов ZAP API (`StageApi`, управляемые часы) --------------------------------


def tick(clock: Clock, seconds: float) -> Any:
    """Хук фиктивного ZAP: каждый вызов занимает `seconds` по управляемым часам."""

    def hook(_fz: FakeZap, _path: str, _params: dict[str, str]) -> None:
        clock.t += seconds

    return hook


def staged(fz: FakeZap, clock: Clock, end: float, cap: float = zap.API_TIMEOUT_S) -> zap.StageApi:
    api = zap.StageApi(fz, clock, cap)
    api.limit(end)
    return api


def test_stage_api_timeout_is_capped_by_remaining_budget() -> None:
    fz, clock = FakeZap(), Clock()
    api = staged(fz, clock, end=100.0)
    api.get("core/view/version")
    clock.t = 99.7  # короткий остаток перед вызовом
    api.get("core/view/version")
    assert fz.timeouts == [zap.API_TIMEOUT_S, pytest.approx(0.3)]


def test_stage_api_no_call_after_deadline_or_without_limit() -> None:
    fz, clock = FakeZap(), Clock()
    api = zap.StageApi(fz, clock)
    with pytest.raises(zap.DeadlineExceededError):
        api.get("core/view/version")  # срок фазы не задан — fail-closed
    api.limit(1.0)
    clock.t = 1.0
    with pytest.raises(zap.DeadlineExceededError):
        api.get("core/view/version")
    assert fz.calls == []  # вызова после исчерпания срока нет


def test_stage_api_deadline_during_call() -> None:
    fz, clock = FakeZap(), Clock()
    fz.hooks.append(tick(clock, 2.0))
    api = staged(fz, clock, end=1.5)
    with pytest.raises(zap.DeadlineExceededError):
        api.get("core/view/version")  # ответ получен после срока
    assert len(fz.calls) == 1


def test_stage_api_sequential_calls_shrink_timeout_and_stop() -> None:
    fz, clock = FakeZap(), Clock()
    fz.hooks.append(tick(clock, 1.0))
    api = staged(fz, clock, end=3.5)
    for _ in range(3):
        api.get("core/view/version")
    with pytest.raises(zap.DeadlineExceededError):
        api.get("core/view/version")  # остаток 0,5 с: вызов выполнен, срок истёк во время него
    with pytest.raises(zap.DeadlineExceededError):
        api.get("core/view/version")  # срок исчерпан: вызова нет
    assert fz.timeouts == [3.5, 2.5, 1.5, 0.5]  # min(5 с, остаток) перед каждым вызовом
    assert len(fz.calls) == 4


@pytest.mark.parametrize("cap", [0.0, 10.5])
def test_stage_api_cap_bounds(cap: float) -> None:
    with pytest.raises(ValueError, match="timeout"):
        zap.StageApi(FakeZap(), Clock(), cap)


@pytest.mark.parametrize("timeout", [0.0, -1.0, 10.5])
def test_http_api_rejects_timeout_out_of_range(timeout: float) -> None:
    api = zap.HttpZapApi("10.255.255.1", KEY)
    with pytest.raises(zap.ZapError, match="timeout"):
        api.get("core/view/version", timeout_s=timeout)  # отказ до соединения


def test_collect_deadline_inside_is_deadline_not_analysis_failed() -> None:
    fz, clock = FakeZap(), Clock()
    session(fz)
    api = staged(fz, clock, end=100.0)
    an = ZapAnalyzer(
        api, stand=STAND, port=PORT, host="catalog", upstream=GATE, sleep=clock.sleep, clock=clock
    )
    for entry in JOURNAL:
        an.await_record(entry, stop_at=5.0)
    calls = len(fz.calls)
    api.limit(clock.t + 2.5)
    fz.hooks.append(tick(clock, 1.0))
    with pytest.raises(zap.DeadlineExceededError):
        an.collect(JOURNAL, TEMPLATES)  # третий вызов (остаток 0,5 с) закончился после срока
    assert len(fz.calls) - calls == 3 and fz.timeouts[-1] == pytest.approx(0.5)


def test_init_deadline_is_deadline_not_analysis_failed() -> None:
    fz, clock = FakeZap(), Clock()
    fz.hooks.append(tick(clock, 1.0))
    api = staged(fz, clock, end=2.5)
    an = ZapAnalyzer(
        api, stand=STAND, port=PORT, host="catalog", upstream=GATE, sleep=clock.sleep, clock=clock
    )
    with pytest.raises(zap.DeadlineExceededError):
        an.init()
    assert "core/action/newSession" not in fz.paths()


def test_drain_and_cleanup_budget_exhausted_are_unproven() -> None:
    fz, clock = FakeZap(), Clock()
    fz.hooks.append(tick(clock, 1.0))
    api = staged(fz, clock, end=1.5)
    an = ZapAnalyzer(
        api, stand=STAND, port=PORT, host="catalog", upstream=GATE, sleep=clock.sleep, clock=clock
    )
    with pytest.raises(zap.ZapUnprovenError):
        an.await_record(JOURNAL[0], stop_at=1.5)  # срок D_drain — не доказано
    api.limit(clock.t + 2.5)
    with pytest.raises(zap.ZapUnprovenError):
        an.cleanup()  # бюджет очистки исчерпан — не доказано
    assert "core/action/newSession" not in fz.paths()


# --- ZAP-12: абсолютный срок вызова на сетевом уровне --------------------------------------------


class _RawServer:
    """TCP-сервер теста: на каждое соединение читает запрос и выдаёт ответ по сценарию
    `(пауза, байты)`; между частями через `select` фиксирует закрытие соединения клиентом."""

    def __init__(self, script: Sequence[tuple[float, bytes]], eof: bool = False) -> None:
        self._script = script
        self._eof = eof  # после сценария закрыть соединение (тело без длины)
        self._sock = socket.create_server(("127.0.0.1", 0))
        self._sock.settimeout(0.1)
        self.port = self._sock.getsockname()[1]
        self.accepted = 0
        self.requests: list[bytes] = []
        self.closed_at: list[float] = []  # момент, когда сервер увидел закрытие клиентом
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except TimeoutError:
                continue
            self.accepted += 1
            with conn:
                self._one(conn)

    def _one(self, conn: socket.socket) -> None:
        conn.settimeout(5)
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = conn.recv(4096)
            if not chunk:
                return
            data += chunk
        self.requests.append(data)
        # Сокет блокирующий (тайм-аут 5 с): на Linux неблокирующий `sendall` 8 МиБ давал
        # `BlockingIOError` и обрывал ответ; `recv` вызывается только после `select`.
        tail = [] if self._eof else [(10.0, b"")]
        for pause, part in [*self._script, *tail]:
            readable, _, _ = select.select([conn], [], [], pause)
            if readable and self._client_closed(conn):
                return
            try:
                conn.sendall(part)
            except OSError:
                self.closed_at.append(time.monotonic())
                return

    def _client_closed(self, conn: socket.socket) -> bool:
        try:
            closed = conn.recv(1) == b""  # сокет готов к чтению (`select`): без блокировки
        except OSError:
            closed = True
        if closed:
            self.closed_at.append(time.monotonic())
        return closed

    def close(self) -> None:
        self._stop.set()
        self._thread.join(15)
        self._sock.close()


def _served(script: Sequence[tuple[float, bytes]]) -> Iterator[_RawServer]:
    server = _RawServer(script)
    try:
        yield server
    finally:
        server.close()


HEAD = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
BODY = b'{"version": "2.17.1"}'


def _bounded_failure(script: Sequence[tuple[float, bytes]], timeout: float = 0.6) -> None:
    """Вызов прекращается по абсолютному сроку; после отказа клиент соединение закрыл, повторных
    соединений нет, фоновых потоков клиента нет."""
    for server in _served(script):
        api = zap.HttpZapApi("127.0.0.1", KEY, port=server.port)
        threads = threading.active_count()
        started = time.monotonic()
        with pytest.raises(zap.ZapError, match="timeout"):
            api.get("core/view/version", timeout_s=timeout)
        returned = time.monotonic()
        assert timeout - 0.05 <= returned - started <= timeout + 0.35
        assert threading.active_count() == threads
        deadline = returned + 2.0
        while not server.closed_at and time.monotonic() < deadline:
            time.sleep(0.02)
        assert server.closed_at, "клиент не закрыл соединение"
        assert server.closed_at[0] - returned < 0.5  # сетевая работа клиента прекращена
        time.sleep(0.3)
        assert server.accepted == 1 and len(server.requests) == 1


def test_http_api_delayed_headers_bounded() -> None:
    _bounded_failure([(3.0, HEAD + b"Content-Length: 21\r\n\r\n" + BODY)])


def test_http_api_slow_headers_bounded() -> None:
    """Заголовки по байту каждые 50 мс: тайм-аут сокета на каждое чтение срок не продлевает."""
    trickle = [(0.05, bytes([c])) for c in b"X-Slow: " + b"a" * 200]
    _bounded_failure([(0.0, b"HTTP/1.1 200 OK\r\n"), *trickle])


def test_http_api_slow_body_bounded() -> None:
    trickle = [(0.05, b"x")] * 200
    _bounded_failure([(0.0, HEAD + b"Content-Length: 200\r\n\r\n"), *trickle])


def test_http_api_slow_chunked_body_bounded() -> None:
    trickle = [(0.05, b"1\r\nx\r\n")] * 200
    _bounded_failure([(0.0, HEAD + b"Transfer-Encoding: chunked\r\n\r\n"), *trickle])


@pytest.mark.parametrize(
    "script",
    [
        [  # Content-Length: заголовки и тело несколькими частями
            (0.0, b"HTTP/1.1 200 OK\r\nContent-"),
            (0.05, b"Length: 21\r\n\r\n"),
            (0.05, BODY[:5]),
            (0.05, BODY[5:12]),
            (0.05, BODY[12:]),
        ],
        [  # chunked, части разной длины
            (0.0, HEAD + b"Transfer-Encoding: chunked\r\n\r\n"),
            (0.05, b"5\r\n" + BODY[:5] + b"\r\n"),
            (0.05, b"10\r\n" + BODY[5:21] + b"\r\n"),
            (0.05, b"0\r\n\r\n"),
        ],
        [(0.0, HEAD + b"\r\n" + BODY[:9]), (0.05, BODY[9:]), (0.05, b"")],  # без длины, до EOF
    ],
    ids=["content-length", "chunked", "until-eof"],
)
def test_http_api_reads_multi_part_reply(script: list[tuple[float, bytes]]) -> None:
    eof = script[-1][1] == b""  # без длины: тело завершается закрытием соединения сервером
    server = _RawServer(script[:-1] if eof else script, eof=eof)
    try:
        api = zap.HttpZapApi("127.0.0.1", KEY, port=server.port)
        assert api.get("core/view/version", timeout_s=2.0) == {"version": "2.17.1"}
        request = server.requests[0]
        assert request.startswith(b"GET /JSON/core/view/version/ HTTP/1.1\r\n")
        assert f"X-ZAP-API-Key: {KEY}\r\n".encode() in request
        assert b"Connection: close\r\n" in request and KEY.encode() not in request.split(b"\r\n")[0]
    finally:
        server.close()


def test_http_api_body_until_eof_reads_at_most_limit_plus_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Тело без длины больше 8 МиБ — `ZapUnprovenError`; прочитано не больше лимита + 1 байт."""
    buffered: list[int] = []
    real = zap._Reader._fill

    def counting(self: Any, size: int = zap.READ_CHUNK) -> None:
        real(self, size)
        buffered.append(len(self._buf))

    monkeypatch.setattr(zap._Reader, "_fill", counting)
    body = b"x" * (zap.MAX_RESPONSE_BYTES + zap.READ_CHUNK)
    for server in _served([(0.0, HEAD + b"\r\n" + body)]):
        api = zap.HttpZapApi("127.0.0.1", KEY, port=server.port)
        with pytest.raises(zap.ZapUnprovenError, match="too large"):
            api.get("core/view/version", timeout_s=5.0)
    assert max(buffered) == zap.MAX_RESPONSE_BYTES + 1  # не дальше лимита + 1 байт


@pytest.mark.parametrize(
    "head",
    [
        b"Content-Length: %d\r\n\r\n" % (zap.MAX_RESPONSE_BYTES + 1),
        b"Transfer-Encoding: chunked\r\n\r\n%x\r\n" % (zap.MAX_RESPONSE_BYTES + 1),
    ],
    ids=["content-length", "chunked"],
)
def test_http_api_response_over_limit_is_unproven(head: bytes) -> None:
    for server in _served([(0.0, HEAD + head)]):
        api = zap.HttpZapApi("127.0.0.1", KEY, port=server.port)
        with pytest.raises(zap.ZapUnprovenError, match="too large"):
            api.get("core/view/version", timeout_s=2.0)


@pytest.mark.parametrize(
    "reply",
    [
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}",
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n{}",
        b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 2\r\n\r\n{}",
        b"HTTP/1.1 200 OK\r\n folded: x\r\nContent-Length: 2\r\n\r\n{}",
        b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
    ],
    ids=["dup-length", "length-and-chunked", "gzip", "folded", "interim", "bad-chunk"],
)
def test_http_api_rejects_ambiguous_framing(reply: bytes) -> None:
    for server in _served([(0.0, reply)]):
        api = zap.HttpZapApi("127.0.0.1", KEY, port=server.port)
        with pytest.raises(zap.ZapError) as exc:
            api.get("core/view/version", timeout_s=2.0)
        assert not isinstance(exc.value, zap.ZapUnprovenError)


def test_http_api_ignores_system_proxy(
    target: tuple[_Server, list[tuple[str, str | None]]], monkeypatch: pytest.MonkeyPatch
) -> None:
    server, log = target
    for name in ("HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.setenv(name, "http://127.0.0.1:9")
    monkeypatch.delenv("NO_PROXY", raising=False)
    monkeypatch.delenv("no_proxy", raising=False)
    api = zap.HttpZapApi("127.0.0.1", KEY, port=server.port)
    assert api.get("core/view/version") == {"version": "2.17.1"}
    assert log == [("/JSON/core/view/version/", KEY)]


def test_http_api_budget_counts_body() -> None:
    for server in _served([(0.0, HEAD + b"Content-Length: 21\r\n\r\n" + BODY)]):
        api = zap.HttpZapApi("127.0.0.1", KEY, port=server.port)
        budget = zap.Budget(limit=20)
        with pytest.raises(zap.LimitExceededError):
            api.get("core/view/version", budget=budget, timeout_s=2.0)
        assert budget.used == 21
