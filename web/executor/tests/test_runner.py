"""HTTP Runner BLACK_BOX через web-zap: снимок допуска, DNS, лимиты, остановка, закрытие ресурсов
(review #11), доказательство прекращения обмена по каждому запросу и Q16 (T-028 шаг 3 §15).

Прокси web-zap — собственный TCP-сервер теста на 127.0.0.1 (внешних адресов нет), отвечающий за
стенд; после завершения обмена он записывает сообщение в фиктивный ZAP API (`FakeZap`) так, как это
делает ZAP 2.17.1 (запись после обмена со стендом, E3, E10; неполный запрос не записывается, E14).
DNS — поддельный распознаватель или собственный UDP-сервер теста.
"""

from __future__ import annotations

import dataclasses
import errno
import itertools
import json
import socket
import struct
import threading
import time
import uuid
from collections.abc import Callable, Iterator
from contextlib import closing, suppress
from typing import Any

import pytest
from nulltrace_webcore import observations as obs
from nulltrace_webcore import protocol as p

from nulltrace_webexec import runner as r
from nulltrace_webexec import session, zap
from nulltrace_webexec.dispatch import handle_raw
from nulltrace_webexec.engine import (
    EngineConfig,
    GateBinding,
    RunReport,
    Ticket,
    Unproven,
    WebEngine,
)
from nulltrace_webexec.stand import PlannedRequest, VerifiedPlan
from tests.fakegate import BOOT, STAND_MAC, FakeGate
from tests.fakezap import FakeZap, alert, proxied
from tests.test_engine import make_job, op, rt, sealed, submit

LOCAL = "127.0.0.1"
ZAP_HOST = "zap-proxy"
FAST = r.RunnerLimits(
    request_timeout_s=1.0, pause_s=0.05, poll_s=0.05, dns_timeout_s=0.5, drain_s=1.0
)
OK = b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok"
DENIED = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
SYNTHETIC = b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"


class Stand:
    """Прокси web-zap со стендом за ним: записывает запросы; `reply(head) -> bytes | None` (None —
    не отвечать, ждать закрытия клиентом). Завершённый обмен записывается в `zap` (если `record`);
    `late` — код записи, которую ZAP сделал бы по своему тайм-ауту после закрытия клиентом (E7).
    Между ZAP и стендом — поддельный gate (`gate`): без допуска по токену стенд не вызывается,
    ответ — 403 gate (T-028 §28.7.3); `hits` — запросы, дошедшие до стенда."""

    def __init__(self, reply: Callable[[bytes], bytes | None] = lambda _h: OK) -> None:
        self.reply = reply
        self.zap = FakeZap()
        self.record = True
        self.record_delay = 0.0
        self.late: int | None = None
        self.close = True  # ZAP сохраняет `Connection: close` запроса (E16)
        self.requests: list[bytes] = []
        self.events: list[str] = []
        self.closed_by_client = threading.Event()
        self.gate = FakeGate()
        self.hits = 0
        self.replays = 0
        self.replayed: list[str | None] = []
        self._ids = itertools.count(1)
        self._srv = socket.create_server((LOCAL, 0))
        self._srv.settimeout(0.1)
        self.port = self._srv.getsockname()[1]
        self._done = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._done.is_set():
            try:
                conn, _ = self._srv.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            with closing(conn):
                conn.settimeout(5)
                head = b""
                while b"\r\n\r\n" not in head:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    head += chunk
                top, sep, content = head.partition(b"\r\n\r\n")
                size = next(
                    (
                        int(x.split(b":")[1])
                        for x in top.split(b"\r\n")
                        if x.startswith(b"Content-L")
                    ),
                    0,
                )
                while sep and len(content) < size:
                    more = conn.recv(4096)
                    head, content = head + more, content + more
                self.requests.append(head)
                self.events.append("request " + head.split(b" ")[1].decode() if head else "empty")
                pid = self.gate.admit(head) if b"\r\n\r\n" in head else None
                for _ in range(self.replays):  # повтор ZAP тем же запросом (тот же токен)
                    self.replayed.append(self.gate.admit(head))
                if pid is None:  # gate: отказ без соединения (403) или стенд недоступен (502)
                    code = 502 if self.gate.connect_failed or self.gate.peer_mac_refused else 403
                    with suppress(OSError):
                        conn.sendall(SYNTHETIC if code == 502 else DENIED)
                    self._log(head, code)
                    continue
                self.hits += 1
                if self.gate.no_response:  # обрыв стенда до ответа: синтетический 502 gate
                    self.gate.finish(pid, None, 0)
                    with suppress(OSError):
                        conn.sendall(SYNTHETIC)
                    self._log(head, 502)
                    continue
                answer = self.reply(head)
                self.gate.finish(pid, _status(answer) if answer is not None else None, 2)
                if answer is None:  # не отвечать: ждать закрытия клиентом
                    try:
                        if conn.recv(1) == b"":
                            self.closed_by_client.set()
                    except OSError:
                        self.closed_by_client.set()
                    if self.late is not None:
                        self._log(head, self.late)
                    continue
                with suppress(OSError):
                    conn.sendall(answer)
            self._log(head, _status(answer))

    def _log(self, head: bytes, status: int) -> None:
        if not self.record or b"\r\n\r\n" not in head:
            return  # неполный запрос ZAP не передаёт и не записывает (E14)
        if self.record_delay:
            time.sleep(self.record_delay)
        top, _, body = head.decode("ascii").partition("\r\n\r\n")
        lines = top.split("\r\n")
        cookie = next((x[8:] for x in lines if x.startswith("Cookie: ")), None)
        method, url, _ = lines[0].split(" ")
        host = next(v.strip() for n, _, v in (x.partition(":") for x in lines[1:]) if n == "Host")
        path = url.split("/", 3)[3] if url.startswith("http://") else url
        self.zap.messages.append(
            proxied(
                next(self._ids),
                "/" + path,
                method,
                status,
                host=host,
                close=self.close,
                url=url,
                cookie=cookie,
                body=body,
            )
        )
        self.events.append("record " + url)

    def close_server(self) -> None:
        self._done.set()
        self._thread.join(5)
        self._srv.close()


def _status(answer: bytes) -> int:
    try:
        return r.final_status(answer)
    except r._StepFailedError:
        return 200  # исполнитель не разобрал ответ, ZAP записал обмен


@pytest.fixture
def stand() -> Iterator[Stand]:
    s = Stand()
    yield s
    s.close_server()


def snapshot(job: p.Job, port: int, paths: tuple[tuple[str, str], ...] | None = None) -> Ticket:
    paths = paths or tuple(("GET", f"/{rid}") for rid in job.route_ids)
    plan = VerifiedPlan(
        audit_id=str(job.audit_id),
        plan_digest=job.plan_digest,
        stand_id=job.stand_id,
        manifest_digest=job.manifest_digest,
        scheme="http",
        host="stand-catalog",
        port=port,
        max_response_bytes=65536,
        requests=tuple(
            PlannedRequest(i + 1, rid, m, path, path)
            for i, (rid, (m, path)) in enumerate(zip(job.route_ids, paths, strict=True))
        ),
    )
    gate = GateBinding(
        ctl_address=LOCAL, proxy_address=LOCAL, boot=BOOT, stand_port=port, stand_mac=STAND_MAC
    )
    return Ticket("a" * 32, "s", stand_address=LOCAL, plan=plan, zap_address=LOCAL, gate=gate)


class Sockets:
    """Подключение с учётом сокетов: после итога все должны быть закрыты (V2-07)."""

    def __init__(self) -> None:
        self.opened: list[socket.socket] = []

    def __call__(self) -> socket.socket:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.opened.append(sock)
        return sock

    def all_closed(self) -> bool:
        return all(s.fileno() == -1 for s in self.opened)


def fast_sleep(seconds: float) -> None:
    time.sleep(min(seconds, 0.01))  # интервалы ZAP (1 с, §8) в тесте укорочены


class Retire:
    def __init__(self) -> None:
        self.calls = 0

    def __call__(self) -> None:
        self.calls += 1


ENGINE = "web-executor-0.2.0"


def completed(report: RunReport | Unproven, n: int) -> obs.Snapshot:
    """COMPLETED со всеми шагами и снимком этого прогона (ред. 4 §5)."""
    assert isinstance(report, RunReport) and report.snapshot is not None
    assert dataclasses.replace(report, snapshot=None) == RunReport(p.State.COMPLETED, None, n, n)
    assert report.snapshot.steps == n
    return report.snapshot


def build(
    limits: r.RunnerLimits = FAST,
    *,
    cls: type[r.HttpRunner] = r.HttpRunner,
    port: int,
    api: zap.ZapApi | None = None,
    resolve: r.Resolver | None = None,
    new_socket: r.SocketFactory | None = None,
    retire: Callable[[], None] | None = None,
    gate: FakeGate | None = None,
    slots: session.SlotReader | None = None,
) -> r.HttpRunner:
    fake_gate = gate if gate is not None else FakeGate()
    return cls(
        limits,
        resolve=resolve or (lambda _n, _t: LOCAL),
        new_socket=new_socket or Sockets(),
        zap_host=ZAP_HOST,
        zap_api=lambda _address: api if api is not None else FakeZap(),
        gate_client=lambda _address: fake_gate,
        retire=retire or Retire(),
        engine_version=ENGINE,
        zap_port=port,
        slots=slots or session.slot_reader("/nonexistent"),
        sleep=fast_sleep,
    )


def make_runner(
    s: Stand, limits: r.RunnerLimits = FAST, resolve: r.Resolver | None = None
) -> tuple[r.HttpRunner, Sockets, list[str], Retire]:
    sockets, asked, retire = Sockets(), [], Retire()

    def fixed(name: str, _timeout: float) -> str | None:
        asked.append(name)
        return LOCAL

    runner = build(
        limits,
        port=s.port,
        api=s.zap,
        gate=s.gate,
        resolve=resolve or fixed,
        new_socket=sockets,
        retire=retire,
    )
    return runner, sockets, asked, retire


def run(
    runner: r.HttpRunner, job: p.Job, ticket: Ticket, stop: threading.Event | None = None
) -> tuple[RunReport | Unproven, list[tuple[int, int]]]:
    seen: list[tuple[int, int]] = []
    report = runner(job, ticket, stop or threading.Event(), lambda d, t: seen.append((d, t)))
    return report, seen


def sessions(fz: FakeZap) -> int:
    return fz.paths().count("core/action/newSession")


# --- исполнение по снимку через прокси ------------------------------------------------------------


def test_completed_requests_only_planned_paths_via_proxy(stand: Stand) -> None:
    job = make_job()
    runner, sockets, asked, retire = make_runner(stand)
    ticket = snapshot(job, stand.port, (("GET", "/"), ("HEAD", "/p/4")))
    report, seen = run(runner, job, ticket)
    completed(report, 2)
    assert seen == [(1, 2), (2, 2)]
    origin = f"http://{LOCAL}:{stand.port}"
    lines = [h.split(b"\r\n")[0] for h in stand.requests]
    assert lines == [f"GET {origin}/ HTTP/1.1".encode(), f"HEAD {origin}/p/4 HTTP/1.1".encode()]
    assert all(f"Host: {LOCAL}:{stand.port}\r\n".encode() in h for h in stand.requests)
    assert all(b"Connection: close\r\n" in h for h in stand.requests)
    assert asked == [ZAP_HOST, ZAP_HOST]  # DNS до и после; имя стенда не разрешается (AG-06)
    assert stand.hits == 2 and stand.gate.exchanges == 2  # одно разрешение — одно обращение
    assert sessions(stand.zap) == 2  # §4.1 и очистка §8
    assert sockets.all_closed() and retire.calls == 0


def test_next_step_only_after_record_of_previous(stand: Stand) -> None:
    """§19.2: шаг k+1 — только после найденной записи шага k; пауза — от записи."""
    stand.record_delay = 0.3  # ZAP записывает обмен позже ответа клиенту
    job = make_job(route_ids=("a", "b", "c"))
    runner, *_ = make_runner(stand)
    report, _ = run(runner, job, snapshot(job, stand.port))
    completed(report, 3)
    kinds = [e.split(" ")[0] for e in stand.events]
    assert kinds == ["request", "record"] * 3


def test_no_redirect_follow() -> None:
    s = Stand(lambda _h: b"HTTP/1.0 302 Found\r\nLocation: http://other:8080/x\r\n\r\n")
    try:
        job = make_job(route_ids=("home",))
        report, _ = run(make_runner(s)[0], job, snapshot(job, s.port))
        assert isinstance(report, RunReport)
        assert report.state is p.State.COMPLETED  # 3xx — обычный ответ шага
        assert len(s.requests) == 1  # перехода по Location нет
    finally:
        s.close_server()


def _with(t: Ticket, **changes: object) -> Ticket:
    assert t.plan is not None
    fields = {k: getattr(t.plan, k) for k in VerifiedPlan.__slots__}
    fields.update(changes)
    plan = VerifiedPlan(**fields)
    return Ticket(t.ticket_id, t.snapshot, t.stand_address, plan, t.zap_address)


def _steps(*steps: tuple[str, str]) -> tuple[PlannedRequest, ...]:
    return tuple(PlannedRequest(i + 1, f"r{i}", m, path, path) for i, (m, path) in enumerate(steps))


@pytest.mark.parametrize(
    "broken",
    [
        lambda t: Ticket(t.ticket_id, t.snapshot, t.stand_address, None, t.zap_address),
        lambda t: Ticket(t.ticket_id, t.snapshot, None, t.plan, t.zap_address),
        lambda t: Ticket(t.ticket_id, t.snapshot, t.stand_address, t.plan, None),
        lambda t: Ticket(t.ticket_id, t.snapshot, t.stand_address, t.plan, "zap-proxy"),
        lambda t: Ticket(t.ticket_id, t.snapshot, "127.000.0.1", t.plan, t.zap_address),
        lambda t: _with(t, audit_id=str(uuid.uuid4())),
        lambda t: _with(t, plan_digest="sha256:" + "c" * 64),
        lambda t: _with(t, stand_id="helpdesk"),
        lambda t: _with(t, manifest_digest="sha256:" + "d" * 64),
        lambda t: _with(t, scheme="https"),
        lambda t: _with(t, port=0),
        lambda t: _with(t, requests=_steps(("GET", "/"))),
        lambda t: _with(t, host="bad host"),
        lambda t: _with(t, requests=_steps(("POST", "/"), ("GET", "/"))),
        lambda t: _with(t, requests=_steps(("GET", "/ x"), ("GET", "/"))),
        lambda t: _with(t, requests=_steps(("GET", "/\r\nX: y"), ("GET", "/"))),
    ],
)
def test_snapshot_mismatch_is_internal_without_network(
    stand: Stand, broken: Callable[[Ticket], Ticket]
) -> None:
    job = make_job()
    runner, sockets, asked, _ = make_runner(stand)
    report, _ = run(runner, job, broken(snapshot(job, stand.port)))
    assert report == RunReport(p.State.FAILED, p.ResultError.INTERNAL, 2, 0)
    assert stand.requests == [] and sockets.opened == [] and asked == []
    assert stand.zap.calls == []


# --- DNS-привязка -------------------------------------------------------------------------------


@pytest.mark.parametrize("wrong", [ZAP_HOST])
def test_dns_mismatch_before_run_no_zap_no_requests(stand: Stand, wrong: str) -> None:
    job = make_job()
    runner, sockets, _, _ = make_runner(
        stand, resolve=lambda n, _t: "172.20.0.9" if n == wrong else LOCAL
    )
    report, _ = run(runner, job, snapshot(job, stand.port))
    assert report == RunReport(p.State.FAILED, p.ResultError.AREA_CHANGED, 2, 0)
    assert stand.requests == [] and sockets.opened == [] and stand.zap.calls == []


def test_dns_unresolved_before_run_no_requests(stand: Stand) -> None:
    job = make_job()
    report, _ = run(
        make_runner(stand, resolve=lambda _n, _t: None)[0], job, snapshot(job, stand.port)
    )
    assert isinstance(report, RunReport)
    assert (report.state, report.error, report.steps_done) == (
        p.State.FAILED,
        p.ResultError.AREA_CHANGED,
        0,
    )
    assert stand.requests == []


def test_dns_changed_during_run(stand: Stand) -> None:
    answers = iter([LOCAL, "172.20.0.9"])
    job = make_job()
    runner = make_runner(stand, resolve=lambda _n, _t: next(answers))[0]
    report, _ = run(runner, job, snapshot(job, stand.port))
    assert report == RunReport(p.State.FAILED, p.ResultError.AREA_CHANGED, 2, 2)
    assert sessions(stand.zap) == 2  # очистка и при отказе


# --- лимиты и ошибки транспорта ---------------------------------------------------------------


def test_proxy_connection_refused_is_step_failed_without_journal() -> None:
    """Соединение с прокси не установлено — байты не передавались, записи не требуется (§19.2)."""
    with closing(socket.create_server((LOCAL, 0))) as tmp:
        port = tmp.getsockname()[1]  # порт закрыт после выхода
    fz, retire, sockets = FakeZap(), Retire(), Sockets()
    job = make_job()
    runner = build(port=port, api=fz, retire=retire, new_socket=sockets)
    report, _ = run(runner, job, snapshot(job, port))
    assert report == RunReport(p.State.FAILED, p.ResultError.STEP_FAILED, 2, 0)
    assert sockets.all_closed() and retire.calls == 0 and sessions(fz) == 2


def test_step_timeout_with_late_zap_record_is_step_failed() -> None:
    """Срок шага истёк; ZAP записал обмен по своему тайм-ауту (504, E7) — прекращение доказано."""
    s = Stand(lambda _h: None)
    s.late = 504
    try:
        job = make_job()
        limits = r.RunnerLimits(request_timeout_s=0.3, poll_s=0.05, drain_s=3)
        runner, sockets, _, retire = make_runner(s, limits)
        report, _ = run(runner, job, snapshot(job, s.port))
        assert report == RunReport(p.State.FAILED, p.ResultError.STEP_FAILED, 2, 0)
        assert sockets.all_closed() and s.closed_by_client.wait(2)
        assert len(s.requests) == 1 and retire.calls == 0  # прогон прекращён на первом отказе
        assert sessions(s.zap) == 2
    finally:
        s.close_server()


def test_unfinished_exchange_is_unproven_and_retired() -> None:
    """Незавершённый обмен: записи нет за D_drain — `retire()` до возврата, итога нет, следующий
    шаг не отправлен, `newSession` после запроса не выполняется (§6, Q16)."""
    s = Stand(lambda _h: None)
    try:
        job = make_job()
        limits = r.RunnerLimits(request_timeout_s=0.3, poll_s=0.05, drain_s=0.5)
        runner, sockets, _, retire = make_runner(s, limits)
        started = time.monotonic()
        report, _ = run(runner, job, snapshot(job, s.port))
        assert report == Unproven(2, 0)
        assert retire.calls == 1 and time.monotonic() - started < 3  # без бесконечного ожидания
        assert len(s.requests) == 1 and sockets.all_closed()
        assert sessions(s.zap) == 1  # только §4.1, до запроса
    finally:
        s.close_server()


def test_total_timeout(stand: Stand) -> None:
    s = Stand(lambda _h: None)
    s.late = 504
    try:
        job = make_job()
        limits = r.RunnerLimits(
            request_timeout_s=5, poll_s=0.05, total_timeout_s=0.5, clean_reserve_s=0, drain_s=3
        )
        report, _ = run(make_runner(s, limits)[0], job, snapshot(job, s.port))
        assert report == RunReport(p.State.FAILED, p.ResultError.TIMEOUT, 2, 0)
    finally:
        s.close_server()


def test_read_limit_stops_reading_keeps_status() -> None:
    body = b"x" * 300_000
    s = Stand(lambda _h: b"HTTP/1.0 200 OK\r\n\r\n" + body)
    try:
        job = make_job(route_ids=("home",))
        limits = r.RunnerLimits(max_read_bytes=1024, pause_s=0.05, poll_s=0.05)
        received: list[int] = []
        sockets = Sockets()

        class Spy(r.HttpRunner):
            def _exchange(
                self,
                address: tuple[str, int],
                request: bytes,
                stop: threading.Event,
                end: float,
                sent: list[float],
                received_head: list[bytes],
            ) -> int:
                code = super()._exchange(address, request, stop, end, sent, received_head)
                received.append(code)
                return code

        runner = build(limits, cls=Spy, port=s.port, api=s.zap, gate=s.gate, new_socket=sockets)
        report, _ = run(runner, job, snapshot(job, s.port))
        assert isinstance(report, RunReport)
        assert report.state is p.State.COMPLETED and received == [200]
        assert sockets.all_closed()
    finally:
        s.close_server()


@pytest.mark.parametrize(
    "answer", [b"garbage\r\n\r\n", b"", b"HTTP/2 200\r\n\r\n", b"HTTP/1.1 999 X\r\n"]
)
def test_bad_status_line_is_step_failed(answer: bytes) -> None:
    s = Stand(lambda _h: answer)
    try:
        job = make_job(route_ids=("home",))
        report, _ = run(make_runner(s)[0], job, snapshot(job, s.port))
        assert report == RunReport(p.State.FAILED, p.ResultError.STEP_FAILED, 1, 0)
        assert sessions(s.zap) == 2
    finally:
        s.close_server()


def test_proxy_504_is_step_failed_and_run_ends(stand: Stand) -> None:
    """§5 п. 7: 504 прокси неотличим от ответа стенда — `STEP_FAILED`, следующего шага нет."""
    stand.reply = lambda _h: b"HTTP/1.1 504 Gateway Timeout\r\n\r\n"
    job = make_job()
    report, seen = run(make_runner(stand)[0], job, snapshot(job, stand.port))
    assert report == RunReport(p.State.FAILED, p.ResultError.STEP_FAILED, 2, 1)
    assert len(stand.requests) == 1 and seen == [(1, 2)] and sessions(stand.zap) == 2


def test_pause_between_requests_counts_from_record(stand: Stand) -> None:
    stamps: list[float] = []

    def stamped(_head: bytes) -> bytes:
        stamps.append(time.monotonic())
        return OK

    stand.reply = stamped
    stand.record_delay = 0.2
    job = make_job(route_ids=("a", "b", "c"))
    limits = r.RunnerLimits(pause_s=0.25, poll_s=0.05)
    report, _ = run(make_runner(stand, limits)[0], job, snapshot(job, stand.port))
    assert isinstance(report, RunReport)
    assert report.state is p.State.COMPLETED
    assert all(b - a >= 0.45 for a, b in itertools.pairwise(stamps))  # запись + пауза


# --- ZAP: инициализация, доказательство, анализ, очистка ------------------------------------------


def test_zap_init_failure_is_analysis_failed_without_requests(stand: Stand) -> None:
    stand.zap.version = "2.16.0"
    job = make_job()
    runner, sockets, _, retire = make_runner(stand)
    report, _ = run(runner, job, snapshot(job, stand.port))
    assert report == RunReport(p.State.FAILED, p.ResultError.ANALYSIS_FAILED, 2, 0)
    assert stand.requests == [] and sockets.opened == [] and retire.calls == 0
    assert sessions(stand.zap) == 1  # §4.1 прервана до `newSession`; очистка §8 выполнена


def test_zap_init_session_not_clean_is_unproven(stand: Stand) -> None:
    def busy(fz: FakeZap, path: str, _params: dict[str, str]) -> None:
        if path == "core/view/numberOfMessages":
            fz.messages.append(proxied(len(fz.messages) + 1, "/x"))  # сессия не стабильна

    stand.zap.hooks.append(busy)
    job = make_job()
    runner, sockets, _, retire = make_runner(stand)
    report, _ = run(runner, job, snapshot(job, stand.port))
    assert report == Unproven(2, 0) and retire.calls == 1
    assert stand.requests == [] and sockets.opened == []
    assert sessions(stand.zap) == 0  # `newSession` без доказанного простоя не выполняется


def test_record_without_connection_close_is_unproven(stand: Stand) -> None:
    """§19.2, Q14: запись без `Connection: close` не доказывает закрытия соединения со стендом."""
    stand.close = False
    job = make_job()
    runner, _, _, retire = make_runner(stand)
    report, _ = run(runner, job, snapshot(job, stand.port))
    assert report == Unproven(2, 0) and retire.calls == 1
    assert len(stand.requests) == 1 and sessions(stand.zap) == 1


def test_zap_unavailable_after_request_is_unproven(stand: Stand) -> None:
    def down(_fz: FakeZap, path: str, _params: dict[str, str]) -> None:
        if path == "core/view/numberOfMessages" and stand.requests:
            raise zap.ZapError("zap api unavailable")

    stand.zap.hooks.append(down)
    job = make_job()
    runner, _, _, retire = make_runner(stand)
    report, _ = run(runner, job, snapshot(job, stand.port))
    assert report == Unproven(2, 0) and retire.calls == 1 and len(stand.requests) == 1


def test_unexpected_exception_after_send_is_unproven(stand: Stand) -> None:
    """Q16 п. 9: неопределённое исключение после начала отправки не обходит `retire`."""

    def boom(_fz: FakeZap, path: str, _params: dict[str, str]) -> None:
        if path == "core/view/messages":
            raise RuntimeError("boom")

    stand.zap.hooks.append(boom)
    job = make_job()
    runner, sockets, _, retire = make_runner(stand)
    report, _ = run(runner, job, snapshot(job, stand.port))
    assert report == Unproven(2, 0) and retire.calls == 1 and sockets.all_closed()


def test_cleanup_not_proven_is_unproven(stand: Stand) -> None:
    def busy_after_run(fz: FakeZap, path: str, _params: dict[str, str]) -> None:
        if path == "pscan/action/clearQueue" and fz.paths().count(path) == 2:
            fz.tasks = [["task"]] * 1000  # пассивный анализ не простаивает при очистке

    stand.zap.hooks.append(busy_after_run)
    job = make_job()
    runner, _, _, retire = make_runner(stand)
    report, seen = run(runner, job, snapshot(job, stand.port))
    assert report == Unproven(2, 2) and retire.calls == 1 and seen == [(1, 2), (2, 2)]
    assert sessions(stand.zap) == 1


def test_extra_proxy_message_is_analysis_failed(stand: Stand) -> None:
    """§5 п. 11: лишнее сообщение прокси — `ANALYSIS_FAILED`; прекращение доказано, очистка."""

    def extra(fz: FakeZap, path: str, _params: dict[str, str]) -> None:
        if path == "pscan/view/recordsToScan" and len(fz.messages) == 2:
            fz.messages.append(proxied(99, "/other"))

    stand.zap.hooks.append(extra)
    job = make_job()
    runner, _, _, retire = make_runner(stand)
    report, _ = run(runner, job, snapshot(job, stand.port))
    assert report == RunReport(p.State.FAILED, p.ResultError.ANALYSIS_FAILED, 2, 2)
    assert retire.calls == 0 and sessions(stand.zap) == 2


def test_findings_limit_is_limit_exceeded(stand: Stand, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(zap, "MAX_FINDINGS", 0)

    def finding(fz: FakeZap, path: str, _params: dict[str, str]) -> None:
        if path == "pscan/view/recordsToScan" and len(fz.messages) == 2 and not fz.alerts:
            fz.alerts.append(alert(1, 1))

    stand.zap.hooks.append(finding)
    job = make_job()
    report, _ = run(make_runner(stand)[0], job, snapshot(job, stand.port))
    assert report == RunReport(p.State.FAILED, p.ResultError.LIMIT_EXCEEDED, 2, 2)
    assert sessions(stand.zap) == 2


def test_no_completed_after_deadline_at_publication(stand: Stand) -> None:
    """§19.4: срок истёк во время очистки — `COMPLETED` не публикуется (`FAILED/TIMEOUT`)."""

    def slow_cleanup(fz: FakeZap, path: str, _params: dict[str, str]) -> None:
        if path == "core/action/newSession" and sessions(fz) == 2:
            time.sleep(1.6)  # дольше T_end: стадии до очистки уложились в срок

    stand.zap.hooks.append(slow_cleanup)
    job = make_job()
    limits = r.RunnerLimits(pause_s=0.05, poll_s=0.05, total_timeout_s=1.5, clean_reserve_s=0.5)
    report, _ = run(make_runner(stand, limits)[0], job, snapshot(job, stand.port))
    assert report == RunReport(p.State.FAILED, p.ResultError.TIMEOUT, 2, 2)


# --- остановка и V2-07 --------------------------------------------------------------------------


def test_stop_before_run_no_network(stand: Stand) -> None:
    job = make_job()
    stop = threading.Event()
    stop.set()
    runner, sockets, asked, _ = make_runner(stand)
    report, _ = run(runner, job, snapshot(job, stand.port), stop)
    assert report == RunReport(p.State.STOPPED, None, 2, 0)
    assert stand.requests == [] and sockets.opened == [] and asked == []
    assert stand.zap.calls == []


def test_stop_during_request_stopped_only_after_record() -> None:
    """§4.3: `stop` во время шага — `STOPPED` только после записи ZAP отправленного запроса."""
    s = Stand(lambda _h: None)
    s.late = 504
    s.record_delay = 0.3
    try:
        job = make_job()
        stop = threading.Event()
        runner, sockets, _, retire = make_runner(
            s, r.RunnerLimits(request_timeout_s=5, poll_s=0.05)
        )
        threading.Timer(0.2, stop.set).start()
        report, _ = run(runner, job, snapshot(job, s.port), stop)
        assert report == RunReport(p.State.STOPPED, None, 2, 0)
        assert sockets.all_closed() and s.closed_by_client.is_set()
        assert [e.split(" ")[0] for e in s.events] == ["request", "record"]
        assert retire.calls == 0 and sessions(s.zap) == 2
    finally:
        s.close_server()


def test_stop_during_request_without_record_is_unproven() -> None:
    s = Stand(lambda _h: None)
    try:
        job = make_job()
        stop = threading.Event()
        limits = r.RunnerLimits(request_timeout_s=5, poll_s=0.05, drain_s=0.5)
        runner, sockets, _, retire = make_runner(s, limits)
        threading.Timer(0.2, stop.set).start()
        report, _ = run(runner, job, snapshot(job, s.port), stop)
        assert report == Unproven(2, 0) and retire.calls == 1
        assert sockets.all_closed() and sessions(s.zap) == 1
    finally:
        s.close_server()


def test_stop_during_pause(stand: Stand) -> None:
    job = make_job()
    stop = threading.Event()
    runner, *_ = make_runner(stand, r.RunnerLimits(pause_s=5, poll_s=0.05))
    threading.Timer(0.3, stop.set).start()
    report, seen = run(runner, job, snapshot(job, stand.port), stop)
    assert report == RunReport(p.State.STOPPED, None, 2, 1)
    assert seen == [(1, 2)] and len(stand.requests) == 1 and sessions(stand.zap) == 2


class SnapshotGate:
    """Шлюз теста: отдаёт снимок для Runner (сверка и билет проверены в test_gate)."""

    def __init__(self, port: int) -> None:
        self.port = port

    def check(self, job: p.Job) -> p.ErrorCode | Ticket:
        return snapshot(job, self.port)

    def commit(self, job: p.Job, ticket: Ticket) -> p.ErrorCode | None:
        return None

    def admit(self, request: p.Admit) -> tuple[p.ErrorCode | None, str | None]:
        return p.ErrorCode.AREA_UNCONFIRMED, None


class Clearance:
    """`ZapClearance` теста: `available` и `retire` (Q16)."""

    def __init__(self) -> None:
        self.retired = False
        self.events: list[str] = []

    def available(self) -> bool:
        return not self.retired

    def retire(self) -> None:
        self.retired = True
        self.events.append("retire")


def engine_for(s: Stand, limits: r.RunnerLimits = FAST) -> tuple[WebEngine, Sockets, Clearance]:
    sockets, clearance = Sockets(), Clearance()
    runner = build(
        limits, port=s.port, api=s.zap, gate=s.gate, new_socket=sockets, retire=clearance.retire
    )

    def traced(job: p.Job, ticket: Ticket, stop: threading.Event, progress: Any) -> Any:
        outcome = runner(job, ticket, stop, progress)
        clearance.events.append("return")
        return outcome

    config = EngineConfig(
        "catalog",
        ("web-policy/1",),
        ENGINE,
        10,
        available=clearance.available,
        quiesced=lambda: True,
        retire=clearance.retire,
        seal=sealed,
    )
    return WebEngine(config, SnapshotGate(s.port), traced), sockets, clearance


def test_report_carries_the_gate_run(stand: Stand) -> None:
    """§28.7.14: печать привязана к фактическому прогону gate этого задания."""
    job = make_job()
    runner = build(port=stand.port, api=stand.zap, gate=stand.gate)
    report = runner(job, snapshot(job, stand.port), threading.Event(), lambda *_: None)
    assert isinstance(report, RunReport) and report.state is p.State.COMPLETED
    assert report.run_id is not None and report.run_id == stand.gate.current


def test_engine_completed_result(stand: Stand) -> None:
    engine, sockets, _ = engine_for(stand)
    job = make_job()
    assert submit(engine, job).fields["state"] == "RUNNING"
    assert engine.wait_idle(10)
    res = op(engine, "result", job.audit_id).fields
    assert (res["outcome"], res["error_code"], res["steps_total"], res["steps_done"]) == (
        "COMPLETED",
        None,
        2,
        2,
    )
    assert sockets.all_closed() and len(stand.requests) == 2


def test_engine_stop_terminal_after_record_and_sockets_closed() -> None:
    s = Stand(lambda _h: None)
    s.late = 504
    try:
        engine, sockets, _ = engine_for(s, r.RunnerLimits(request_timeout_s=5, poll_s=0.05))
        job = make_job()
        assert submit(engine, job).fields["state"] == "RUNNING"
        deadline = time.monotonic() + 2
        while not s.requests and time.monotonic() < deadline:
            time.sleep(0.01)
        op(engine, "stop", job.audit_id)
        assert engine.wait_idle(5)
        res = op(engine, "result", job.audit_id).fields
        assert (res["outcome"], res["steps_done"]) == ("STOPPED", 0)
        # конечное состояние — после закрытия сокета, записи ZAP и очистки; фоновых операций нет
        assert sockets.all_closed() and s.closed_by_client.is_set() and sessions(s.zap) == 2
        assert f"web-job-{job.audit_id}" not in {t.name for t in threading.enumerate()}
        count = len(s.requests)
        time.sleep(0.3)
        assert len(s.requests) == count
    finally:
        s.close_server()


def test_engine_unproven_keeps_stopping_and_slot() -> None:
    """Q16 пп. 1–8, 11: незавершённый обмен — `retire()` до возврата Runner; задание `STOPPING`,
    `result` — `NOT_FINISHED`, повторный `stop` не завершает, слот занят, `ping.available` и
    `quiesced` — false, `wait_idle` — False без ожидания."""
    s = Stand(lambda _h: None)
    try:
        limits = r.RunnerLimits(request_timeout_s=0.3, poll_s=0.05, drain_s=0.5)
        engine, _, clearance = engine_for(s, limits)
        job = make_job()
        assert submit(engine, job).fields["state"] == "RUNNING"
        deadline = time.monotonic() + 5
        while "return" not in clearance.events and time.monotonic() < deadline:
            time.sleep(0.02)
        time.sleep(0.1)  # движок обработал исход
        assert clearance.events == ["retire", "return", "retire"][: len(clearance.events)]
        assert clearance.events[:2] == ["retire", "return"]  # retire — до возврата Runner
        assert op(engine, "status", job.audit_id).fields["state"] == "STOPPING"
        assert op(engine, "result", job.audit_id).error is p.ErrorCode.NOT_FINISHED
        for _ in range(2):
            assert op(engine, "stop", job.audit_id).fields["state"] == "STOPPING"
        assert op(engine, "result", job.audit_id).error is p.ErrorCode.NOT_FINISHED
        assert rt(engine, p.Ping()).fields["available"] is False
        assert engine.quiesced() == {"quiesced": False}
        assert submit(engine, make_job()).error is p.ErrorCode.BUSY  # новые не запускаются
        started = time.monotonic()
        assert not engine.wait_idle(5)  # завершившийся поток — не доказательство
        assert time.monotonic() - started < 0.5
        engine.begin_shutdown()
        assert not engine.wait_idle(5)
        assert op(engine, "result", job.audit_id).error is p.ErrorCode.NOT_FINISHED
    finally:
        s.close_server()


# --- DNS: разбор ответа ------------------------------------------------------------------------


QUESTION = b"\x0dstand-catalog\x00" + struct.pack(">HH", 1, 1)


def dns_answer(
    qid: int = 7,
    flags: int = 0x8180,
    qd: int = 1,
    an: int = 1,
    question: bytes = QUESTION,
    rtype: int = 1,
    rdata: bytes = bytes([172, 20, 0, 3]),
    name: bytes = b"\xc0\x0c",
) -> bytes:
    head = struct.pack(">HHHHHH", qid, flags, qd, an, 0, 0)
    rr = name + struct.pack(">HHIH", rtype, 1, 600, len(rdata)) + rdata
    return head + question + rr * an


def test_parse_valid_answer() -> None:
    assert r.parse_a_response(dns_answer(), 7, QUESTION) == "172.20.0.3"
    assert r.parse_a_response(dns_answer(name=QUESTION[:-4]), 7, QUESTION) == "172.20.0.3"


@pytest.mark.parametrize(
    "packet",
    [
        dns_answer(qid=8),  # чужой идентификатор
        dns_answer(flags=0x0180),  # не ответ
        dns_answer(flags=0x8380),  # усечён
        dns_answer(flags=0x8183),  # NXDOMAIN
        dns_answer(flags=0x8980),  # opcode ≠ 0
        dns_answer(an=0),
        dns_answer(an=2),  # больше одной записи
        dns_answer(qd=2),
        dns_answer(rtype=28, rdata=bytes(16)),  # AAAA
        dns_answer(rdata=bytes(5)),
        dns_answer(question=b"\x05other\x00" + struct.pack(">HH", 1, 1)),
        dns_answer(name=b"\xc0\x20"),
        dns_answer()[:20],
        b"",
    ],
)
def test_parse_rejects(packet: bytes) -> None:
    assert r.parse_a_response(packet, 7, QUESTION) is None


@pytest.mark.parametrize("name", ["", "Stand catalog", "stand_catalog", "-x", "x" * 64, "стенд"])
def test_resolve_rejects_bad_names(name: str) -> None:
    assert r.resolve_a(name, 0.1, ("127.0.0.1", 9)) is None


def test_resolve_against_local_dns() -> None:
    with closing(socket.socket(socket.AF_INET, socket.SOCK_DGRAM)) as srv:
        srv.bind((LOCAL, 0))
        srv.settimeout(5)

        def answer() -> None:
            query, peer = srv.recvfrom(512)
            qid = struct.unpack(">H", query[:2])[0]
            srv.sendto(dns_answer(qid=qid, question=query[12:]), peer)

        t = threading.Thread(target=answer)
        t.start()
        assert r.resolve_a("stand-catalog", 2, srv.getsockname()) == "172.20.0.3"
        t.join(5)


def test_resolve_timeout_raises() -> None:
    """V2-11: нет ответа за срок — `TimeoutError`, а не None (отличается от отказа)."""
    with closing(socket.socket(socket.AF_INET, socket.SOCK_DGRAM)) as srv:
        srv.bind((LOCAL, 0))  # не отвечает
        with pytest.raises(TimeoutError):
            r.resolve_a("stand-catalog", 0.2, srv.getsockname())


def test_resolve_malformed_answer_is_none() -> None:
    """V2-11: полученный неверный ответ — None (отказ), а не тайм-аут."""
    with closing(socket.socket(socket.AF_INET, socket.SOCK_DGRAM)) as srv:
        srv.bind((LOCAL, 0))
        srv.settimeout(5)

        def answer() -> None:
            query, peer = srv.recvfrom(512)
            srv.sendto(dns_answer(qid=struct.unpack(">H", query[:2])[0] ^ 1), peer)

        t = threading.Thread(target=answer)
        t.start()
        assert r.resolve_a("stand-catalog", 2, srv.getsockname()) is None
        t.join(5)


# --- V2-10: остановка при установке соединения и перед отправкой ---------------------------------


class PendingSocket(socket.socket):
    """connect_ex всегда «в процессе»; `real` — сначала выполнить настоящее соединение."""

    real = False

    def connect_ex(self, address: object) -> int:
        if self.real:
            self.settimeout(2)
            self.connect(address)  # type: ignore[arg-type]
            self.setblocking(False)
        return errno.EINPROGRESS


class PendingSockets(Sockets):
    def __init__(self, real: bool) -> None:
        super().__init__()
        self.real = real

    def __call__(self) -> socket.socket:
        sock = PendingSocket(socket.AF_INET, socket.SOCK_STREAM)
        sock.real = self.real
        self.opened.append(sock)
        return sock


def test_stop_during_connect() -> None:
    class Hanging(r.HttpRunner):
        @staticmethod
        def _ready(sock: socket.socket, timeout: float) -> bool:
            time.sleep(timeout)  # соединение не устанавливается
            return False

    job = make_job()
    stop = threading.Event()
    sockets, fz, retire = PendingSockets(real=False), FakeZap(), Retire()
    runner = build(
        r.RunnerLimits(request_timeout_s=5, poll_s=0.05),
        cls=Hanging,
        port=9,
        api=fz,
        new_socket=sockets,
        retire=retire,
    )
    threading.Timer(0.2, stop.set).start()
    started = time.monotonic()
    report, _ = run(runner, job, snapshot(job, 9), stop)
    assert report == RunReport(p.State.STOPPED, None, 2, 0)  # запрос не отправлен — записи нет
    assert time.monotonic() - started < 1.5
    assert len(sockets.opened) == 1 and sockets.all_closed() and retire.calls == 0


def test_stop_after_connect_before_send(stand: Stand) -> None:
    stop = threading.Event()

    class StopOnConnect(r.HttpRunner):
        @staticmethod
        def _ready(sock: socket.socket, timeout: float) -> bool:
            stop.set()  # остановка пришла, пока устанавливалось соединение
            return True

    job = make_job()
    sockets = PendingSockets(real=True)
    runner = build(
        cls=StopOnConnect, port=stand.port, api=stand.zap, gate=stand.gate, new_socket=sockets
    )
    report, _ = run(runner, job, snapshot(job, stand.port), stop)
    assert report == RunReport(p.State.STOPPED, None, 2, 0)
    assert sockets.all_closed()
    deadline = time.monotonic() + 2
    while not stand.requests and time.monotonic() < deadline:
        time.sleep(0.01)
    assert stand.requests == [b""]  # соединение было, запрос не отправлен
    assert stand.zap.messages == []


# --- V2-11: единый абсолютный срок -------------------------------------------------------------


def slow_dns(delays: list[float], seen: list[float]) -> r.Resolver:
    def resolve(_name: str, timeout: float) -> str | None:
        seen.append(timeout)
        delay = delays.pop(0)
        if delay >= timeout:  # как resolve_a: ответа нет за срок
            time.sleep(timeout)
            raise TimeoutError
        time.sleep(delay)
        return LOCAL

    return resolve


def dns_limits(**changes: float) -> r.RunnerLimits:
    fields: dict[str, float] = {"poll_s": 0.05, "pause_s": 0.05, "clean_reserve_s": 0}
    fields.update(changes)
    return r.RunnerLimits(**fields)  # type: ignore[arg-type]


def test_deadline_covers_dns_before(stand: Stand) -> None:
    seen: list[float] = []
    job = make_job()
    limits = dns_limits(total_timeout_s=0.3, dns_timeout_s=2)
    runner = build(
        limits, port=stand.port, api=stand.zap, gate=stand.gate, resolve=slow_dns([5, 0], seen)
    )
    report, _ = run(runner, job, snapshot(job, stand.port))
    assert report == RunReport(p.State.FAILED, p.ResultError.TIMEOUT, 2, 0)
    assert seen[0] <= 0.3 + 1e-6 and stand.requests == []


def test_no_completed_after_deadline_in_dns_after(stand: Stand) -> None:
    seen: list[float] = []
    job = make_job()
    limits = dns_limits(total_timeout_s=1.0, dns_timeout_s=5)
    runner = build(
        limits,
        port=stand.port,
        api=stand.zap,
        gate=stand.gate,
        resolve=slow_dns([0, 5], seen),
    )
    report, _ = run(runner, job, snapshot(job, stand.port))
    assert report == RunReport(p.State.FAILED, p.ResultError.TIMEOUT, 2, 2)
    assert seen[1] <= 1.0 + 1e-6


def refused_dns(seen: list[float]) -> r.Resolver:
    """Ответ получен, но не подтверждает адрес (неверный или отказной ответ)."""

    def resolve(_name: str, timeout: float) -> str | None:
        seen.append(timeout)
        return None

    return resolve


def test_refused_dns_under_capped_budget_is_area_changed(stand: Stand) -> None:
    """V2-11: отказной ответ при урезанном сроке DNS — `AREA_CHANGED`, не `TIMEOUT`."""
    seen: list[float] = []
    job = make_job()
    limits = dns_limits(total_timeout_s=0.5, dns_timeout_s=2)
    runner = build(
        limits, port=stand.port, api=stand.zap, gate=stand.gate, resolve=refused_dns(seen)
    )
    report, _ = run(runner, job, snapshot(job, stand.port))
    assert report == RunReport(p.State.FAILED, p.ResultError.AREA_CHANGED, 2, 0)
    assert seen[0] <= 0.5 + 1e-6 and stand.requests == []


def test_dns_timeout_with_full_budget_is_area_changed(stand: Stand) -> None:
    """V2-11: нет ответа за полный (не урезанный) срок DNS — `AREA_CHANGED`."""
    seen: list[float] = []
    job = make_job()
    limits = dns_limits(total_timeout_s=10, dns_timeout_s=0.1)
    runner = build(
        limits, port=stand.port, api=stand.zap, gate=stand.gate, resolve=slow_dns([5], seen)
    )
    report, _ = run(runner, job, snapshot(job, stand.port))
    assert report == RunReport(p.State.FAILED, p.ResultError.AREA_CHANGED, 2, 0)
    assert seen == [0.1] and stand.requests == []


def test_valid_dns_after_deadline_is_timeout(stand: Stand) -> None:
    """V2-11: верный ответ, полученный после истечения общего срока, — `TIMEOUT`."""
    job = make_job()
    limits = dns_limits(total_timeout_s=0.2, dns_timeout_s=2)

    def late(_name: str, _timeout: float) -> str | None:
        time.sleep(0.3)  # разрешатель, не соблюдающий срок
        return LOCAL

    report, _ = run(build(limits, port=stand.port, resolve=late), job, snapshot(job, stand.port))
    assert report == RunReport(p.State.FAILED, p.ResultError.TIMEOUT, 2, 0)
    assert stand.requests == []


def test_deadline_caps_pause(stand: Stand) -> None:
    job = make_job()
    limits = dns_limits(total_timeout_s=0.6, pause_s=5)
    started = time.monotonic()
    report, _ = run(
        build(limits, port=stand.port, api=stand.zap, gate=stand.gate),
        job,
        snapshot(job, stand.port),
    )
    assert report == RunReport(p.State.FAILED, p.ResultError.TIMEOUT, 2, 1)
    assert time.monotonic() - started < 2


def test_stage_deadline_keeps_clean_reserve(stand: Stand) -> None:
    """§19.4: стадии до очистки — до `T_end − R_clean`; срок шага урезан им."""
    stand.reply = lambda _h: None
    stand.late = 504
    job = make_job()
    limits = r.RunnerLimits(
        request_timeout_s=5, poll_s=0.05, total_timeout_s=1.2, clean_reserve_s=0.8, drain_s=3
    )
    started = time.monotonic()
    report, _ = run(make_runner(stand, limits)[0], job, snapshot(job, stand.port))
    assert report == RunReport(p.State.FAILED, p.ResultError.TIMEOUT, 2, 0)
    assert stand.closed_by_client.is_set() and time.monotonic() - started < 2


# --- промежуточные ответы 1xx -------------------------------------------------------------------


@pytest.mark.parametrize(
    ("buf", "code"),
    [
        (b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n\r\n", 200),
        (b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.0 404 Not Found\r\n\r\n", 404),
        (b"HTTP/1.1 102 P\r\n\r\nHTTP/1.1 100 C\r\n\r\nHTTP/1.1 503 U\r\n\r\n", 503),
        (b"HTTP/1.1 302 Found\r\nLocation: /x\r\n\r\n", 302),
    ],
)
def test_final_status_skips_interim(buf: bytes, code: int) -> None:
    assert r.final_status(buf) == code


@pytest.mark.parametrize(
    "buf",
    [
        b"HTTP/1.1 100 Continue\r\n\r\n",  # только промежуточный
        b"HTTP/1.1 100 Continue\r\n",  # заголовки не завершены
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\n\r\n",
        b"HTTP/1.1 100 Continue\r\n\r\ngarbage",
    ],
)
def test_final_status_refuses(buf: bytes) -> None:
    with pytest.raises(r._StepFailedError):
        r.final_status(buf)


def test_interim_then_final_over_network() -> None:
    s = Stand(lambda _h: b"HTTP/1.1 100 Continue\r\n\r\n" + OK)
    try:
        job = make_job(route_ids=("home",))
        report, _ = run(make_runner(s)[0], job, snapshot(job, s.port))
        completed(report, 1)
    finally:
        s.close_server()


# --- ZAP-11: срок вызовов ZAP API и стадий (монотонные часы) ------------------------------------


def test_api_timeouts_within_cap(stand: Stand) -> None:
    job = make_job()
    report, _ = run(make_runner(stand)[0], job, snapshot(job, stand.port))
    completed(report, 2)
    assert all(t is not None and 0 < t <= zap.API_TIMEOUT_S for t in stand.zap.timeouts)


def test_deadline_inside_collect_is_timeout_after_cleanup(stand: Stand) -> None:
    analyzing: list[bool] = []
    slowed: list[int] = []

    def slow_collect(fz: FakeZap, path: str, _params: dict[str, str]) -> None:
        if path == "pscan/view/currentTasks" and len(fz.messages) == 2 and sessions(fz) == 1:
            analyzing.append(True)  # `wait_passive`: обе записи прогона уже есть
        collect = fz.paths()[-3:] == [
            "core/view/numberOfAlerts",  # `idle` в `wait_passive`
            "core/view/numberOfMessages",
            "core/view/numberOfAlerts",  # `totals` в начале `collect`
        ]
        if collect and analyzing and not slowed:
            slowed.append(len(fz.calls) - 1)
            time.sleep(1.6)  # `work_end` = 1.5 с истекает во время вызова `collect`

    stand.zap.hooks.append(slow_collect)
    job = make_job()
    limits = r.RunnerLimits(pause_s=0.05, poll_s=0.05, total_timeout_s=2.0, clean_reserve_s=0.5)
    runner, _, _, retire = make_runner(stand, limits)
    report, _ = run(runner, job, snapshot(job, stand.port))
    assert report == RunReport(p.State.FAILED, p.ResultError.TIMEOUT, 2, 2)
    assert retire.calls == 0 and sessions(stand.zap) == 2  # очистка — в своём бюджете
    assert len(slowed) == 1
    at = slowed[0]
    timeout = stand.zap.timeouts[at]
    assert timeout is not None and timeout < 1.5  # тайм-аут вызова урезан остатком `work_end`
    # после исчерпания срока обычных вызовов нет: следующий — уже очистка
    assert stand.zap.paths()[at + 1] == "pscan/action/clearQueue"


def test_deadline_before_cleanup_still_cleans(stand: Stand) -> None:
    """Стадии исчерпали срок (пассивный анализ не простаивает) — очистка выполняется после
    `T_end − R_clean` и даже после `T_end`; итог — `FAILED/TIMEOUT`, не `Unproven`."""

    def busy_until_cleanup(fz: FakeZap, path: str, _params: dict[str, str]) -> None:
        if path == "pscan/view/currentTasks" and len(fz.messages) == 2:
            fz.tasks = [["task"]]
        if path == "pscan/action/clearQueue" and fz.paths().count(path) == 2:
            fz.hooks.remove(busy_until_cleanup)
            fz.tasks = []

    stand.zap.hooks.append(busy_until_cleanup)
    job = make_job()
    limits = r.RunnerLimits(pause_s=0.05, poll_s=0.05, total_timeout_s=1.0, clean_reserve_s=0)
    runner, _, _, retire = make_runner(stand, limits)
    started = time.monotonic()
    report, _ = run(runner, job, snapshot(job, stand.port))
    assert report == RunReport(p.State.FAILED, p.ResultError.TIMEOUT, 2, 2)
    assert retire.calls == 0 and sessions(stand.zap) == 2
    assert time.monotonic() - started >= 1.0  # очистка — за сроком T_end


def test_stop_during_analysis_is_stopped_after_cleanup(stand: Stand) -> None:
    def busy(fz: FakeZap, path: str, _params: dict[str, str]) -> None:
        if path == "pscan/view/currentTasks" and len(fz.messages) == 2:
            fz.tasks = [["task"]]
        if path == "pscan/action/clearQueue" and fz.paths().count(path) == 2:
            fz.hooks.remove(busy)
            fz.tasks = []

    stand.zap.hooks.append(busy)
    job = make_job()
    stop = threading.Event()
    runner, _, _, retire = make_runner(stand)
    threading.Timer(0.6, stop.set).start()
    report, _ = run(runner, job, snapshot(job, stand.port), stop)
    assert report == RunReport(p.State.STOPPED, None, 2, 2)
    assert retire.calls == 0 and sessions(stand.zap) == 2


def test_cleanup_budget_exhausted_is_unproven(stand: Stand) -> None:
    def slow_cleanup(fz: FakeZap, path: str, _params: dict[str, str]) -> None:
        if path == "pscan/action/clearQueue" and fz.paths().count(path) == 2:
            time.sleep(0.5)  # дольше бюджета очистки

    stand.zap.hooks.append(slow_cleanup)
    job = make_job()
    limits = r.RunnerLimits(pause_s=0.05, poll_s=0.05, cleanup_s=0.3)
    runner, _, _, retire = make_runner(stand, limits)
    report, _ = run(runner, job, snapshot(job, stand.port))
    assert report == Unproven(2, 2) and retire.calls == 1
    assert sessions(stand.zap) == 1  # `newSession` очистки не выполнен


def test_drain_proof_not_cut_by_stage_deadline(stand: Stand) -> None:
    """Запись ZAP появилась после `T_end − R_clean`, но в пределах D_drain: прекращение доказано
    (не `Unproven`), итог — `FAILED/TIMEOUT` после очистки."""
    stand.record_delay = 0.8
    job = make_job()
    limits = r.RunnerLimits(
        pause_s=0.05, poll_s=0.05, total_timeout_s=0.9, clean_reserve_s=0.3, drain_s=3
    )
    runner, _, _, retire = make_runner(stand, limits)
    report, _ = run(runner, job, snapshot(job, stand.port))
    assert report == RunReport(p.State.FAILED, p.ResultError.TIMEOUT, 2, 1)
    assert retire.calls == 0 and len(stand.requests) == 1 and sessions(stand.zap) == 2


# --- T-028 шаг 4: снимок наблюдений (ред. 4 §2, §5, §8) ------------------------------------------


def templated(job: p.Job, port: int) -> Ticket:
    """План с шаблоном, отличным от конкретного пути (как у манифеста с параметрами)."""
    ticket = snapshot(job, port, (("GET", "/"), ("HEAD", "/items/7")))
    assert ticket.plan is not None
    first, second = ticket.plan.requests
    plan = dataclasses.replace(
        ticket.plan, requests=(first, dataclasses.replace(second, template="/items/{id:int}"))
    )
    return dataclasses.replace(ticket, plan=plan)


def add_findings(fz: FakeZap, path: str, _params: dict[str, str]) -> None:
    """После обеих записей прогона — находки на сообщениях шагов (в т. ч. ложное срабатывание)."""
    if path == "pscan/view/recordsToScan" and len(fz.messages) == 2 and not fz.alerts:
        first, second = (int(m["id"]) for m in fz.messages)
        fz.alerts += [
            alert(1, second, "10038", risk="Low", confidence="High", cwe="693"),
            alert(2, first, "10020-1"),
            alert(3, second, "10021", confidence="False Positive"),
            alert(4, first, "10015", risk="Informational", confidence="Low", cwe="-1"),
        ]


def test_snapshot_from_verified_results_without_raw_data(stand: Stand) -> None:
    """S — индекс, `route_id`, метод и шаблон шага плана; F — атрибуты правила на шаге; конкретного
    пути, заголовков, тел и текста ZAP нет; digest проверяется клиентом с заголовком задания."""
    stand.zap.hooks.append(add_findings)
    job = make_job(route_ids=("home", "item"))
    report, _ = run(make_runner(stand)[0], job, templated(job, stand.port))
    snap = completed(report, 2)
    items = obs.verify(
        obs.Header(job.audit_id, job.plan_digest, ENGINE),
        snap.steps,
        snap.findings,
        snap.digest,
        [[json_item(c) for c in page] for page in snap.pages],
    )
    assert items == [
        {"t": "S", "i": 0, "rid": "home", "m": "GET", "tp": "/", "s": 200, "rd": None},
        {
            "t": "S",
            "i": 1,
            "rid": "item",
            "m": "HEAD",
            "tp": "/items/{id:int}",
            "s": 200,
            "rd": None,
        },
        {"t": "F", "i": 0, "r": "10015", "pl": 10015, "rk": 0, "cf": 1, "cwe": None},
        {"t": "F", "i": 0, "r": "10020-1", "pl": 10020, "rk": 2, "cf": 2, "cwe": 1021},
        {"t": "F", "i": 1, "r": "10038", "pl": 10038, "rk": 1, "cf": 3, "cwe": 693},
    ]
    raw = b"".join(c for page in snap.pages for c in page)
    for leaked in (b"/items/7", LOCAL.encode(), b"Synthetic", b"Host", b"HTTP/1.1"):
        assert leaked not in raw


def json_item(data: bytes) -> dict[str, Any]:
    item: dict[str, Any] = json.loads(data)
    return item


@pytest.mark.parametrize("mode", ["schema", "limit"])
def test_snapshot_failure_is_failed_after_cleanup(
    stand: Stand, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    """Снимок не построен — `COMPLETED` не публикуется: `ANALYSIS_FAILED` (элемент вне схемы ред. 4)
    или `LIMIT_EXCEEDED` (> 64 страниц); очистка выполнена, `retire` нет."""
    if mode == "schema":
        stand.zap.hooks.append(
            lambda fz, path, _p: (
                fz.alerts.append(alert(1, int(fz.messages[0]["id"]), cwe="100000"))
                if path == "pscan/view/recordsToScan" and len(fz.messages) == 2 and not fz.alerts
                else None
            )
        )
        expected = p.ResultError.ANALYSIS_FAILED
    else:
        monkeypatch.setattr(obs, "MAX_PAGES", 0)
        expected = p.ResultError.LIMIT_EXCEEDED
    job = make_job()
    runner, _, _, retire = make_runner(stand)
    report, _ = run(runner, job, snapshot(job, stand.port))
    assert report == RunReport(p.State.FAILED, expected, 2, 2)
    assert retire.calls == 0 and sessions(stand.zap) == 2  # очистка подтверждена


def test_no_snapshot_when_cleanup_misses_deadline(stand: Stand) -> None:
    """Снимок построен, но срок истёк во время очистки — `FAILED/TIMEOUT` без снимка."""

    def slow_cleanup(fz: FakeZap, path: str, _params: dict[str, str]) -> None:
        if path == "core/action/newSession" and sessions(fz) == 2:
            time.sleep(1.6)

    stand.zap.hooks.append(slow_cleanup)
    job = make_job()
    limits = r.RunnerLimits(pause_s=0.05, poll_s=0.05, total_timeout_s=1.5, clean_reserve_s=0.5)
    report, _ = run(make_runner(stand, limits)[0], job, snapshot(job, stand.port))
    assert isinstance(report, RunReport) and report.snapshot is None
    assert (report.state, report.error) == (p.State.FAILED, p.ResultError.TIMEOUT)


def test_no_snapshot_when_cleanup_unproven(stand: Stand) -> None:
    """Q16: очистка не доказана — `Unproven`, снимка и итога нет."""

    def broken(fz: FakeZap, path: str, _params: dict[str, str]) -> None:
        if path == "core/action/newSession" and sessions(fz) == 2:
            raise zap.ZapError("down")

    stand.zap.hooks.append(broken)
    job = make_job()
    runner, _, _, retire = make_runner(stand)
    report, _ = run(runner, job, snapshot(job, stand.port))
    assert isinstance(report, Unproven) and retire.calls == 1


def test_engine_serves_runner_snapshot_pages(stand: Stand) -> None:
    """Сквозь движок и кодек: `result.observations` и страницы — из снимка Runner, те же байты."""
    stand.zap.hooks.append(add_findings)
    engine, _, _ = engine_for(stand)
    job = make_job()
    submit(engine, job)
    assert engine.wait_idle(10)
    summary = op(engine, "result", job.audit_id).fields["observations"]
    assert (summary["steps"], summary["findings"], summary["pages"]) == (2, 3, 1)
    request = p.encode_request(p.ObservationsPage(job.audit_id, 0))
    calls = len(stand.zap.calls)
    first = handle_raw(engine, request)
    assert first == handle_raw(engine, request)
    assert len(stand.zap.calls) == calls  # выдача страниц к ZAP не обращается
    reply = p.decode_reply("observations", first, job.audit_id)
    header = obs.Header(job.audit_id, summary["plan_digest"], summary["engine_version"])
    items = obs.verify(header, 2, 3, summary["digest"], [reply.fields["items"]])
    assert [i["rid"] for i in items if i["t"] == "S"] == list(job.route_ids)


# --- Q19: точные повторы F сохраняются (ред. 4 §2) -----------------------------------------------


def add_duplicates(fz: FakeZap, path: str, _params: dict[str, str]) -> None:
    """Две полностью совпадающие записи ZAP вперемешку с другими находками того же шага."""
    if path == "pscan/view/recordsToScan" and len(fz.messages) == 2 and not fz.alerts:
        first = int(fz.messages[0]["id"])
        fz.alerts += [
            alert(1, first, "10020-1"),
            alert(2, first, "10038", risk="Low", cwe="693"),
            alert(3, first, "10020-1"),  # точный повтор записи 1 (кроме id записи ZAP)
            alert(4, first, "10015", risk="Informational", confidence="Low", cwe="-1"),
        ]


def test_exact_duplicates_are_separate_findings(stand: Stand) -> None:
    """Q19, тесты 1 и 4: два одинаковых F подряд в каноническом порядке; digest учитывает оба
    (без одного повтора — другой digest), страница выдаётся повторно байт-в-байт без ZAP."""
    stand.zap.hooks.append(add_duplicates)
    engine, _, _ = engine_for(stand)
    job = make_job()
    submit(engine, job)
    assert engine.wait_idle(10)
    summary = op(engine, "result", job.audit_id).fields["observations"]
    assert (summary["steps"], summary["findings"], summary["pages"]) == (2, 4, 1)
    request = p.encode_request(p.ObservationsPage(job.audit_id, 0))
    calls = len(stand.zap.calls)
    first = handle_raw(engine, request)
    assert first == handle_raw(engine, request)
    assert len(stand.zap.calls) == calls
    reply = p.decode_reply("observations", first, job.audit_id)
    header = obs.Header(job.audit_id, summary["plan_digest"], summary["engine_version"])
    items = obs.verify(header, 2, 4, summary["digest"], [reply.fields["items"]])
    found = [(i["i"], i["r"]) for i in items if i["t"] == "F"]
    assert found == [(0, "10015"), (0, "10020-1"), (0, "10020-1"), (0, "10038")]
    encoded = [obs.canonical_item(i) for i in items]
    assert encoded[3] == encoded[4]
    assert obs.digest(header, encoded[:3] + encoded[4:]) != summary["digest"]
    assert obs.digest(header, encoded) == summary["digest"]


def _many(count: int) -> Callable[[FakeZap, str, dict[str, str]], None]:
    def hook(fz: FakeZap, path: str, _params: dict[str, str]) -> None:
        if path == "pscan/view/recordsToScan" and len(fz.messages) == 2 and not fz.alerts:
            first = int(fz.messages[0]["id"])
            fz.alerts += [alert(n, first, "10020-1") for n in range(count)]

    return hook


@pytest.mark.parametrize("count", [zap.MAX_FINDINGS, zap.MAX_FINDINGS + 1])
def test_duplicates_count_towards_findings_limit(stand: Stand, count: int) -> None:
    """Q19, тест 2: 5000 точных повторов — `COMPLETED` (5000 F); 5001 — `LIMIT_EXCEEDED` после
    подтверждённой очистки, без снимка и `retire`."""
    stand.zap.hooks.append(_many(count))
    job = make_job()
    runner, _, _, retire = make_runner(stand)
    report, _ = run(runner, job, snapshot(job, stand.port))
    if count == zap.MAX_FINDINGS:
        assert completed(report, 2).findings == zap.MAX_FINDINGS
    else:
        assert report == RunReport(p.State.FAILED, p.ResultError.LIMIT_EXCEEDED, 2, 2)
    assert retire.calls == 0 and sessions(stand.zap) == 2


def test_false_positive_outside_proxy_is_analysis_failed(stand: Stand) -> None:
    """Q19, тест 3 (ZAP-10): ложное срабатывание с посторонним `messageId` — `ANALYSIS_FAILED`."""

    def foreign(fz: FakeZap, path: str, _params: dict[str, str]) -> None:
        if path == "pscan/view/recordsToScan" and len(fz.messages) == 2 and not fz.alerts:
            fz.alerts.append(alert(1, 777, confidence="False Positive"))

    stand.zap.hooks.append(foreign)
    job = make_job()
    runner, _, _, retire = make_runner(stand)
    report, _ = run(runner, job, snapshot(job, stand.port))
    assert report == RunReport(p.State.FAILED, p.ResultError.ANALYSIS_FAILED, 2, 2)
    assert retire.calls == 0 and sessions(stand.zap) == 2
