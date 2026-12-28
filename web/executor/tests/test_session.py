"""GRAY_BOX (T-030): слот секрета, cookies, вход, фазы находок и закрытие сессии.

Стенд — поддельный прокси `tests.test_runner.Stand` с сессией на стороне сервера. Секреты —
синтетические маркеры; каждый прогон проверяется на их отсутствие в журнале и снимке.
"""

from __future__ import annotations

import base64
import dataclasses
import json
import logging
import threading
import urllib.parse
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from nulltrace_webcore import observations as obs
from nulltrace_webcore import protocol as p
from nulltrace_webcore.plan import StepRole
from nulltrace_webcore.stopsignal import StopSignal

from nulltrace_webexec import runner as r
from nulltrace_webexec import session
from nulltrace_webexec.engine import RunReport, Ticket, Unproven
from nulltrace_webexec.stand import AuthForm, PlannedRequest
from tests.fakezap import FakeZap, alert
from tests.test_engine import make_job
from tests.test_runner import FAST, Stand, build, run, snapshot

USER, PASSWORD, SID = "tester-MARKER", "p&ss=MARKER word", "sid-MARKER-1"
BODY = "login_name=tester-MARKER&login_secret=p%26ss%3DMARKER+word"
GRAY = p.State.COMPLETED


class App:
    """Стенд с сессией: 303/200/303/401; `quirk` меняет поведение одного действия."""

    def __init__(self) -> None:
        self.open = False
        self.logins = 0
        self.quirk: dict[str, bytes] = {}
        self.on: dict[str, Callable[[], None]] = {}
        self.keep_session = False

    def __call__(self, head: bytes) -> bytes | None:
        line = head.split(b"\r\n")[0].decode()
        method, url, _ = line.split(" ")
        path = "/" + url.split("/", 3)[3]
        if path in self.on:
            self.on[path]()
        cookie = f"Cookie: app_sid={SID}\r\n".encode() in head
        if path in self.quirk:
            return self.quirk[path]
        if (method, path) == ("POST", "/login"):
            self.logins += 1
            self.open = head.endswith(BODY.encode())
            if not self.open:
                return reply(200)
            return reply(303, f"Set-Cookie: app_sid={SID}; Path=/; HttpOnly; SameSite=Lax")
        if (method, path) == ("POST", "/logout"):
            self.open = self.open and self.keep_session
            return reply(303, "Set-Cookie: app_sid=; Path=/; Max-Age=0")
        if path == "/account":
            return reply(200 if self.open and cookie else 401)
        return reply(200)


def reply(code: int, *headers: str) -> bytes:
    lines = [f"HTTP/1.1 {code} X", "Content-Length: 0", *headers]
    return ("\r\n".join(lines) + "\r\n\r\n").encode()


@pytest.fixture
def app() -> App:
    return App()


@pytest.fixture
def stand(app: App) -> Iterator[Stand]:
    s = Stand(app)
    yield s
    s.close_server()


def gray_job(routes: tuple[str, ...] = ("home", "account")) -> p.Job:
    return make_job(mode=p.Mode.GRAY_BOX, route_ids=routes, secret_slot="test-session")  # noqa: S106


def gray_ticket(job: p.Job, port: int) -> Ticket:
    ticket = snapshot(job, port)
    assert ticket.plan is not None
    n = len(job.route_ids)

    def act(i: int, role: StepRole, method: str, path: str, code: int) -> PlannedRequest:
        return PlannedRequest(i, None, method, path, path, role, code)

    requests = (
        act(1, StepRole.AUTH_LOGIN, "POST", "/login", 303),
        act(2, StepRole.AUTH_VERIFY, "GET", "/account", 200),
        *(dataclasses.replace(q, ordinal=q.ordinal + 2) for q in ticket.plan.requests),
        act(n + 3, StepRole.AUTH_LOGOUT, "POST", "/logout", 303),
        act(n + 4, StepRole.AUTH_POST_LOGOUT_VERIFY, "GET", "/account", 401),
    )
    form = AuthForm("test-session", "login_name", "login_secret")
    return dataclasses.replace(
        ticket, plan=dataclasses.replace(ticket.plan, requests=requests, auth=form)
    )


def creds(_slot: str) -> session.Credentials:
    return session.Credentials(USER, PASSWORD)


def execute(
    s: Stand,
    *,
    slots: session.SlotReader = creds,
    stop: threading.Event | None = None,
    limits: r.RunnerLimits = FAST,
) -> tuple[RunReport | Unproven, p.Job]:
    job = gray_job()
    runner = build(limits, port=s.port, api=s.zap, gate=s.gate, slots=slots)
    report, _ = run(runner, job, gray_ticket(job, s.port), stop)
    return report, job


def lines(s: Stand) -> list[str]:
    out = []
    for h in s.requests:
        method, url, _ = h.split(b"\r\n")[0].decode().split(" ")
        out.append(f"{method} /{url.split('/', 3)[3]}")
    return out


ALL = [
    "POST /login",
    "GET /account",
    "GET /home",
    "GET /account",
    "POST /logout",
    "GET /account",
]


def outcome(report: RunReport | Unproven) -> tuple[Any, ...]:
    assert isinstance(report, RunReport)
    return report.state, report.error, report.session


def test_full_session(stand: Stand, app: App, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    report, _ = execute(stand)
    assert outcome(report) == (GRAY, None, p.SessionState.TERMINATED)
    assert isinstance(report, RunReport) and report.snapshot is not None
    assert (report.steps_total, report.steps_done) == (6, 6)
    assert lines(stand) == ALL and app.logins == 1
    # cookies — только после входа, в том числе у контрольного запроса после выхода
    with_cookie = [b"Cookie: app_sid=" + SID.encode() in h for h in stand.requests]
    assert with_cookie == [False, True, True, True, True, True]
    snap = report.snapshot
    assert snap.header.format == obs.FORMAT_V2
    items = [json.loads(x) for page in snap.pages for x in page]
    assert [(i["i"], i["rl"], i["rid"], i["m"], i["s"]) for i in items if i["t"] == "S"] == [
        (0, "AUTH_LOGIN", None, "POST", 303),
        (1, "AUTH_VERIFY", None, "GET", 200),
        (2, "ROUTE", "home", "GET", 200),
        (3, "ROUTE", "account", "GET", 200),
        (4, "AUTH_LOGOUT", None, "POST", 303),
        (5, "AUTH_POST_LOGOUT_VERIFY", None, "GET", 401),
    ]
    out = caplog.text + repr(report) + repr(stand.gate.runs) + str(items)
    for value in (USER, PASSWORD, SID, BODY):
        for form in (value, urllib.parse.quote(value), base64.b64encode(value.encode()).decode()):
            assert form not in out
    assert any(SID.encode() in h for h in stand.requests)  # положительный контроль поиска


def test_findings_belong_to_their_phase(stand: Stand) -> None:
    """Z2: ZAP не повторяет находку для того же метода и URL — `GET /account` на маршруте получает
    свою находку только потому, что находки фазы входа удалены."""
    seen: set[tuple[str, str]] = set()

    def raise_alerts(fz: FakeZap, path: str, _params: dict[str, str]) -> None:
        if path == "alert/action/deleteAllAlerts":
            seen.clear()
        if path != "pscan/view/recordsToScan":
            return
        for m in fz.messages[raise_alerts.done :]:  # type: ignore[attr-defined]
            line = m["requestHeader"].split(" HTTP/")[0]
            if (line, "10020-1") not in seen:
                seen.add((line, "10020-1"))
                fz.alerts.append(alert(len(fz.alerts) + 1, int(m["id"])))
        raise_alerts.done = len(fz.messages)  # type: ignore[attr-defined]

    raise_alerts.done = 0  # type: ignore[attr-defined]
    stand.zap.hooks.append(raise_alerts)
    report, _ = execute(stand)
    assert isinstance(report, RunReport) and report.snapshot is not None
    items = [json.loads(x) for page in report.snapshot.pages for x in page]
    assert [i["i"] for i in items if i["t"] == "F"] == [0, 1, 2, 3, 4, 5]
    assert stand.zap.paths().count("alert/action/deleteAllAlerts") == 2


def test_slot_refused_without_any_request(stand: Stand) -> None:
    def broken(_slot: str) -> session.Credentials:
        raise session.SessionError("slot not readable")

    report, _ = execute(stand, slots=broken)
    assert outcome(report) == (
        p.State.FAILED,
        p.ResultError.AUTH_FAILED,
        p.SessionState.NOT_OPENED,
    )
    assert not stand.requests and not stand.zap.calls and not stand.gate.calls


@pytest.mark.parametrize(
    ("path", "answer", "state", "requests"),
    [
        # вход не принят, cookies нет: закрывать нечем, отсутствие сессии не доказано, повтора нет
        ("/login", reply(200), "NOT_TERMINATED", 1),
        ("/login", reply(303), "NOT_TERMINATED", 1),
        # код иной, но сессия выдана: закрывается
        ("/login", reply(200, f"Set-Cookie: app_sid={SID}; Path=/"), "TERMINATED", 3),
        # cookies непригодны: сессия могла открыться
        ("/login", reply(303, "Set-Cookie: a=b; Secure"), "NOT_TERMINATED", 1),
        ("/login", reply(303, "Set-Cookie: a=b; Domain=evil.example"), "NOT_TERMINATED", 1),
        # выход вернул иной код: контрольный запрос всё равно выполнен
        ("/logout", reply(200), "NOT_TERMINATED", 6),
    ],
)
def test_auth_failed(
    stand: Stand, app: App, path: str, answer: bytes, state: str, requests: int
) -> None:
    app.quirk[path] = answer
    report, _ = execute(stand)
    assert outcome(report) == (
        p.State.FAILED,
        p.ResultError.AUTH_FAILED,
        p.SessionState(state),
    )
    assert len(stand.requests) == requests
    assert lines(stand).count("POST /login") == 1


def test_session_not_terminated_is_completed_with_mark(stand: Stand, app: App) -> None:
    app.keep_session = True
    report, _ = execute(stand)
    assert outcome(report) == (GRAY, None, p.SessionState.NOT_TERMINATED)
    assert isinstance(report, RunReport) and report.snapshot is not None


def test_stop_during_route_closes_session(stand: Stand, app: App) -> None:
    stop = threading.Event()
    app.on["/home"] = stop.set
    report, _ = execute(stand, stop=stop)
    assert outcome(report) == (p.State.STOPPED, None, p.SessionState.TERMINATED)
    assert lines(stand) == [*ALL[:3], "POST /logout", "GET /account"]
    assert not app.open


@pytest.mark.parametrize("path", ["/home", "/logout"])
def test_revoked_area_sends_nothing_more(stand: Stand, app: App, path: str) -> None:
    """Отзыв области во время маршрута или уже во время закрытия: новых запросов нет."""
    stop = StopSignal()
    if path == "/logout":  # сначала обычная отмена, затем отзыв
        app.on["/home"] = stop.set
    app.on[path] = stop.revoke
    report, _ = execute(stand, stop=stop)
    assert outcome(report) == (p.State.STOPPED, None, p.SessionState.NOT_TERMINATED)
    assert lines(stand) == ([*ALL[:3], "POST /logout"] if path == "/logout" else ALL[:3])


def test_changed_gate_sends_nothing_more(stand: Stand, app: App) -> None:
    def restarted() -> None:
        stand.gate.boot_after["/v1/permit"] = "0c0c0c0c-1111-4222-8333-444444444444"

    app.on["/home"] = restarted
    report, _ = execute(stand)
    assert outcome(report)[2] is p.SessionState.NOT_TERMINATED
    assert "POST /logout" not in lines(stand)


def test_route_failure_closes_session(stand: Stand, app: App) -> None:
    app.quirk["/home"] = b"garbage\r\n\r\n"
    report, _ = execute(stand)
    assert outcome(report) == (
        p.State.FAILED,
        p.ResultError.STEP_FAILED,
        p.SessionState.TERMINATED,
    )
    assert lines(stand)[-2:] == ["POST /logout", "GET /account"]


def test_login_without_response_is_not_terminated(stand: Stand) -> None:
    stand.gate.no_response = True
    report, _ = execute(stand)
    assert outcome(report) == (
        p.State.FAILED,
        p.ResultError.STEP_FAILED,
        p.SessionState.NOT_TERMINATED,
    )
    assert len(stand.requests) == 1


def test_unproven_exchange_does_not_close(stand: Stand) -> None:
    """О6: запись ZAP не найдена — закрытие сессии не выполняется, область пересоздаётся."""
    stand.record = False
    report, _ = execute(stand, limits=dataclasses.replace(FAST, drain_s=0.3))
    assert isinstance(report, Unproven) and len(stand.requests) == 1


@pytest.mark.parametrize("field", ["requestBody", "requestHeader"])
def test_recorded_content_must_match(stand: Stand, field: str) -> None:
    def spoil(fz: FakeZap, path: str, _params: dict[str, str]) -> None:
        if path == "core/view/messages":
            for m in fz.messages:
                m[field] = m[field].replace("MARKER", "OTHER")

    stand.zap.hooks.append(spoil)
    report, _ = execute(stand)
    assert outcome(report)[:2] == (p.State.FAILED, p.ResultError.ANALYSIS_FAILED)


def test_plan_shape_is_checked(stand: Stand) -> None:
    """Снимок допуска BLACK_BOX с заданием GRAY_BOX (и наоборот) — отказ без обращений."""
    job = gray_job()
    runner = build(port=stand.port, api=stand.zap, gate=stand.gate, slots=creds)
    black = snapshot(job, stand.port)
    assert outcome(run(runner, job, black)[0])[:2] == (p.State.FAILED, p.ResultError.INTERNAL)
    other = make_job(route_ids=job.route_ids)
    assert outcome(run(runner, other, gray_ticket(other, stand.port))[0]) == (
        p.State.FAILED,
        p.ResultError.INTERNAL,
        None,
    )
    assert not stand.requests


# --- слот и cookies -------------------------------------------------------------------------


def test_slot_reader(tmp_path: Path) -> None:
    read = session.slot_reader(tmp_path)
    good = json.dumps({"username": USER, "password": PASSWORD})
    (tmp_path / "ok.json").write_text(good, "utf-8")
    value = read("ok")
    assert (value.username, value.password) == (USER, PASSWORD) and "MARKER" not in repr(value)
    bad = {
        "extra": json.dumps({"username": "a", "password": "b", "x": 1}),
        "empty": json.dumps({"username": "", "password": "b"}),
        "type": json.dumps({"username": 1, "password": "b"}),
        "twice": '{"username":"a","username":"b","password":"c"}',
        "large": good + " " * 1024,
    }
    for name, text in bad.items():
        (tmp_path / f"{name}.json").write_text(text, "utf-8")
    for name in [*bad, "missing", "../ok"]:
        with pytest.raises(session.SessionError) as exc:
            read(name)
        assert "MARKER" not in str(exc.value)


def test_form_body_is_encoded_and_limited() -> None:
    body = session.form_body("login_name", "login_secret", session.Credentials(USER, PASSWORD))
    assert body.decode() == BODY
    with pytest.raises(session.SessionError):
        session.form_body("u", "p", session.Credentials("a", "b" * 1024))


def head(*cookies: str) -> bytes:
    return "\r\n".join(["HTTP/1.1 303 X", *(f"Set-Cookie: {c}" for c in cookies)]).encode()


def test_cookie_scope() -> None:
    jar = session.parse_login(
        head("a=1; Path=/", "b=2; Path=/app", "c=3", "gone=; Max-Age=0"),
        "/app/login",
        frozenset({"stand"}),
    )
    assert jar.header("/app/x") == "a=1; b=2; c=3"
    assert jar.header("/application") == "a=1"
    assert "a=1" not in repr(jar)
    assert session.parse_login(head(), "/login", frozenset()).cookies == ()


@pytest.mark.parametrize(
    "cookies",
    [
        ["a=1; Secure"],
        ["a=1; Domain=other"],
        ["novalue"],
        ["a b=1"],
        ['a="x y"'],
        [f"c{i}=1" for i in range(9)],
        ["a=" + "x" * 4096],
    ],
)
def test_cookies_refused(cookies: list[str]) -> None:
    with pytest.raises(session.SessionError):
        session.parse_login(head(*cookies), "/login", frozenset({"stand"}))
