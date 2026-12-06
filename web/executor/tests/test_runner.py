"""HTTP Runner BLACK_BOX: снимок допуска, DNS, лимиты, остановка, закрытие ресурсов (review #11).

Стенд — собственный TCP-сервер теста на 127.0.0.1 (внешних адресов нет); DNS — поддельный
распознаватель или собственный UDP-сервер теста.
"""

from __future__ import annotations

import errno
import itertools
import socket
import struct
import threading
import time
import uuid
from collections.abc import Callable, Iterator
from contextlib import closing, suppress

import pytest
from nulltrace_webcore import protocol as p

from nulltrace_webexec import runner as r
from nulltrace_webexec.engine import EngineConfig, RunReport, Ticket, WebEngine
from nulltrace_webexec.stand import PlannedRequest, VerifiedPlan
from tests.test_engine import make_job, op, submit

LOCAL = "127.0.0.1"
FAST = r.RunnerLimits(request_timeout_s=1.0, pause_s=0.05, poll_s=0.05, dns_timeout_s=0.5)
OK = b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok"


class Stand:
    """TCP-стенд теста: записывает запросы; `reply(head) -> bytes | None` (None — не отвечать)."""

    def __init__(self, reply: Callable[[bytes], bytes | None] = lambda _h: OK) -> None:
        self.reply = reply
        self.requests: list[bytes] = []
        self.closed_by_client = threading.Event()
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
                self.requests.append(head)
                answer = self.reply(head)
                if answer is None:  # не отвечать: ждать закрытия клиентом
                    try:
                        if conn.recv(1) == b"":
                            self.closed_by_client.set()
                    except OSError:
                        self.closed_by_client.set()
                    continue
                with suppress(OSError):
                    conn.sendall(answer)

    def close(self) -> None:
        self._done.set()
        self._thread.join(5)
        self._srv.close()


@pytest.fixture
def stand() -> Iterator[Stand]:
    s = Stand()
    yield s
    s.close()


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
            PlannedRequest(i + 1, rid, m, path)
            for i, (rid, (m, path)) in enumerate(zip(job.route_ids, paths, strict=True))
        ),
    )
    return Ticket("a" * 32, "s", stand_address=LOCAL, plan=plan)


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


def make_runner(
    limits: r.RunnerLimits = FAST, resolve: r.Resolver | None = None
) -> tuple[r.HttpRunner, Sockets, list[str]]:
    sockets, asked = Sockets(), []

    def fixed(name: str, _timeout: float) -> str | None:
        asked.append(name)
        return LOCAL

    return r.HttpRunner(limits, resolve=resolve or fixed, new_socket=sockets), sockets, asked


def run(
    runner: r.HttpRunner, job: p.Job, ticket: Ticket, stop: threading.Event | None = None
) -> tuple[RunReport, list[tuple[int, int]]]:
    seen: list[tuple[int, int]] = []
    report = runner(job, ticket, stop or threading.Event(), lambda d, t: seen.append((d, t)))
    return report, seen


# --- исполнение по снимку ---------------------------------------------------------------------


def test_completed_requests_only_planned_paths(stand: Stand) -> None:
    job = make_job()
    runner, sockets, asked = make_runner()
    report, seen = run(runner, job, snapshot(job, stand.port, (("GET", "/"), ("HEAD", "/p/4"))))
    assert report == RunReport(p.State.COMPLETED, None, 2, 2)
    assert seen == [(1, 2), (2, 2)]
    lines = [h.split(b"\r\n")[0] for h in stand.requests]
    assert lines == [b"GET / HTTP/1.1", b"HEAD /p/4 HTTP/1.1"]
    assert all(f"Host: stand-catalog:{stand.port}".encode() in h for h in stand.requests)
    assert asked == ["stand-catalog", "stand-catalog"]  # DNS до и после прогона
    assert sockets.all_closed()


def test_no_redirect_follow() -> None:
    s = Stand(lambda _h: b"HTTP/1.0 302 Found\r\nLocation: http://other:8080/x\r\n\r\n")
    try:
        job = make_job(route_ids=("home",))
        report, _ = run(make_runner()[0], job, snapshot(job, s.port))
        assert report.state is p.State.COMPLETED  # 3xx — обычный ответ шага
        assert len(s.requests) == 1  # перехода по Location нет
    finally:
        s.close()


def _with(t: Ticket, **changes: object) -> Ticket:
    assert t.plan is not None
    fields = {k: getattr(t.plan, k) for k in VerifiedPlan.__slots__}
    fields.update(changes)
    plan = VerifiedPlan(**fields)
    return Ticket(t.ticket_id, t.snapshot, t.stand_address, plan)


def _steps(*steps: tuple[str, str]) -> tuple[PlannedRequest, ...]:
    return tuple(PlannedRequest(i + 1, f"r{i}", m, path) for i, (m, path) in enumerate(steps))


@pytest.mark.parametrize(
    "broken",
    [
        lambda t: Ticket(t.ticket_id, t.snapshot, t.stand_address, None),
        lambda t: Ticket(t.ticket_id, t.snapshot, None, t.plan),
        lambda t: _with(t, audit_id=str(uuid.uuid4())),
        lambda t: _with(t, plan_digest="sha256:" + "c" * 64),
        lambda t: _with(t, stand_id="helpdesk"),
        lambda t: _with(t, manifest_digest="sha256:" + "d" * 64),
        lambda t: _with(t, scheme="https"),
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
    runner, sockets, asked = make_runner()
    report, _ = run(runner, job, broken(snapshot(job, stand.port)))
    assert report == RunReport(p.State.FAILED, p.ResultError.INTERNAL, 2, 0)
    assert stand.requests == [] and sockets.opened == [] and asked == []


# --- DNS-привязка -------------------------------------------------------------------------------


def test_dns_mismatch_before_run_no_requests(stand: Stand) -> None:
    job = make_job()
    runner, sockets, _ = make_runner(resolve=lambda _n, _t: "172.20.0.9")
    report, _ = run(runner, job, snapshot(job, stand.port))
    assert report == RunReport(p.State.FAILED, p.ResultError.AREA_CHANGED, 2, 0)
    assert stand.requests == [] and sockets.opened == []


def test_dns_unresolved_before_run_no_requests(stand: Stand) -> None:
    job = make_job()
    report, _ = run(make_runner(resolve=lambda _n, _t: None)[0], job, snapshot(job, stand.port))
    assert (report.state, report.error, report.steps_done) == (
        p.State.FAILED,
        p.ResultError.AREA_CHANGED,
        0,
    )
    assert stand.requests == []


def test_dns_changed_during_run(stand: Stand) -> None:
    answers = iter([LOCAL, "172.20.0.9"])
    job = make_job()
    runner = make_runner(resolve=lambda _n, _t: next(answers))[0]
    report, _ = run(runner, job, snapshot(job, stand.port))
    assert report == RunReport(p.State.FAILED, p.ResultError.AREA_CHANGED, 2, 2)


# --- лимиты и ошибки транспорта ---------------------------------------------------------------


def test_connection_refused_is_step_failed() -> None:
    with closing(socket.create_server((LOCAL, 0))) as tmp:
        port = tmp.getsockname()[1]  # порт закрыт после выхода
    job = make_job()
    runner, sockets, _ = make_runner()
    report, _ = run(runner, job, snapshot(job, port))
    assert report == RunReport(p.State.FAILED, p.ResultError.STEP_FAILED, 2, 0)
    assert sockets.all_closed()


def test_request_timeout_is_step_failed_and_socket_closed() -> None:
    s = Stand(lambda _h: None)
    try:
        job = make_job()
        runner, sockets, _ = make_runner(r.RunnerLimits(request_timeout_s=0.3, poll_s=0.05))
        started = time.monotonic()
        report, _ = run(runner, job, snapshot(job, s.port))
        assert report == RunReport(p.State.FAILED, p.ResultError.STEP_FAILED, 2, 0)
        assert time.monotonic() - started < 2
        assert sockets.all_closed() and s.closed_by_client.wait(2)
        assert len(s.requests) == 1  # прогон прекращён на первом отказе
    finally:
        s.close()


def test_total_timeout(stand: Stand) -> None:
    s = Stand(lambda _h: None)
    try:
        job = make_job()
        limits = r.RunnerLimits(request_timeout_s=5, poll_s=0.05, total_timeout_s=0.3)
        report, _ = run(make_runner(limits)[0], job, snapshot(job, s.port))
        assert report == RunReport(p.State.FAILED, p.ResultError.TIMEOUT, 2, 0)
    finally:
        s.close()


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
                self, address: tuple[str, int], request: bytes, stop: threading.Event, end: float
            ) -> int:
                code = super()._exchange(address, request, stop, end)
                received.append(code)
                return code

        runner = Spy(limits, resolve=lambda _n, _t: LOCAL, new_socket=sockets)
        report, _ = run(runner, job, snapshot(job, s.port))
        assert report.state is p.State.COMPLETED and received == [200]
        assert sockets.all_closed()
    finally:
        s.close()


@pytest.mark.parametrize(
    "answer", [b"garbage\r\n\r\n", b"", b"HTTP/2 200\r\n\r\n", b"HTTP/1.1 999 X\r\n"]
)
def test_bad_status_line_is_step_failed(answer: bytes) -> None:
    s = Stand(lambda _h: answer)
    try:
        job = make_job(route_ids=("home",))
        report, _ = run(make_runner()[0], job, snapshot(job, s.port))
        assert report == RunReport(p.State.FAILED, p.ResultError.STEP_FAILED, 1, 0)
    finally:
        s.close()


def test_pause_between_requests(stand: Stand) -> None:
    stamps: list[float] = []

    def stamped(_head: bytes) -> bytes:
        stamps.append(time.monotonic())
        return OK

    stand.reply = stamped
    job = make_job(route_ids=("a", "b", "c"))
    limits = r.RunnerLimits(pause_s=0.25, poll_s=0.05)
    report, _ = run(make_runner(limits)[0], job, snapshot(job, stand.port))
    assert report.state is p.State.COMPLETED
    assert all(b - a >= 0.25 for a, b in itertools.pairwise(stamps))


# --- остановка и V2-07 --------------------------------------------------------------------------


def test_stop_before_run_no_network(stand: Stand) -> None:
    job = make_job()
    stop = threading.Event()
    stop.set()
    runner, sockets, asked = make_runner()
    report, _ = run(runner, job, snapshot(job, stand.port), stop)
    assert report == RunReport(p.State.STOPPED, None, 2, 0)
    assert stand.requests == [] and sockets.opened == [] and asked == []


def test_stop_during_request_closes_socket() -> None:
    s = Stand(lambda _h: None)
    try:
        job = make_job()
        stop = threading.Event()
        runner, sockets, _ = make_runner(r.RunnerLimits(request_timeout_s=5, poll_s=0.05))
        threading.Timer(0.2, stop.set).start()
        started = time.monotonic()
        report, _ = run(runner, job, snapshot(job, s.port), stop)
        assert report == RunReport(p.State.STOPPED, None, 2, 0)
        assert time.monotonic() - started < 1.5
        assert sockets.all_closed() and s.closed_by_client.wait(2)
    finally:
        s.close()


def test_stop_during_pause(stand: Stand) -> None:
    job = make_job()
    stop = threading.Event()
    runner, _, _ = make_runner(r.RunnerLimits(pause_s=5, poll_s=0.05))
    threading.Timer(0.3, stop.set).start()
    report, seen = run(runner, job, snapshot(job, stand.port), stop)
    assert report == RunReport(p.State.STOPPED, None, 2, 1)
    assert seen == [(1, 2)] and len(stand.requests) == 1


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


def engine_for(port: int, limits: r.RunnerLimits = FAST) -> tuple[WebEngine, Sockets]:
    sockets = Sockets()
    runner = r.HttpRunner(limits, resolve=lambda _n, _t: LOCAL, new_socket=sockets)
    config = EngineConfig("catalog", ("web-policy/1",), "test", 10)
    return WebEngine(config, SnapshotGate(port), runner), sockets


def test_engine_completed_result(stand: Stand) -> None:
    engine, sockets = engine_for(stand.port)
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


def test_engine_stop_terminal_after_sockets_closed() -> None:
    s = Stand(lambda _h: None)
    try:
        engine, sockets = engine_for(s.port, r.RunnerLimits(request_timeout_s=5, poll_s=0.05))
        job = make_job()
        assert submit(engine, job).fields["state"] == "RUNNING"
        deadline = time.monotonic() + 2
        while not s.requests and time.monotonic() < deadline:
            time.sleep(0.01)
        op(engine, "stop", job.audit_id)
        assert engine.wait_idle(3)
        res = op(engine, "result", job.audit_id).fields
        assert (res["outcome"], res["steps_done"]) == ("STOPPED", 0)
        # конечное состояние — после закрытия сокета; фоновых операций нет
        assert sockets.all_closed() and s.closed_by_client.wait(2)
        assert f"web-job-{job.audit_id}" not in {t.name for t in threading.enumerate()}
        count = len(s.requests)
        time.sleep(0.3)
        assert len(s.requests) == count
    finally:
        s.close()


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
    sockets = PendingSockets(real=False)
    runner = Hanging(
        r.RunnerLimits(request_timeout_s=5, poll_s=0.05),
        resolve=lambda _n, _t: LOCAL,
        new_socket=sockets,
    )
    threading.Timer(0.2, stop.set).start()
    started = time.monotonic()
    report, _ = run(runner, job, snapshot(job, 9), stop)
    assert report == RunReport(p.State.STOPPED, None, 2, 0)
    assert time.monotonic() - started < 1
    assert len(sockets.opened) == 1 and sockets.all_closed()


def test_stop_after_connect_before_send(stand: Stand) -> None:
    stop = threading.Event()

    class StopOnConnect(r.HttpRunner):
        @staticmethod
        def _ready(sock: socket.socket, timeout: float) -> bool:
            stop.set()  # остановка пришла, пока устанавливалось соединение
            return True

    job = make_job()
    sockets = PendingSockets(real=True)
    runner = StopOnConnect(FAST, resolve=lambda _n, _t: LOCAL, new_socket=sockets)
    report, _ = run(runner, job, snapshot(job, stand.port), stop)
    assert report == RunReport(p.State.STOPPED, None, 2, 0)
    assert sockets.all_closed()
    deadline = time.monotonic() + 2
    while not stand.requests and time.monotonic() < deadline:
        time.sleep(0.01)
    assert stand.requests == [b""]  # соединение было, запрос не отправлен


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


def test_deadline_covers_dns_before(stand: Stand) -> None:
    seen: list[float] = []
    job = make_job()
    limits = r.RunnerLimits(total_timeout_s=0.3, dns_timeout_s=2, poll_s=0.05)
    runner = r.HttpRunner(limits, resolve=slow_dns([5, 0], seen), new_socket=Sockets())
    report, _ = run(runner, job, snapshot(job, stand.port))
    assert report == RunReport(p.State.FAILED, p.ResultError.TIMEOUT, 2, 0)
    assert seen[0] <= 0.3 + 1e-6 and stand.requests == []


def test_no_completed_after_deadline_in_dns_after(stand: Stand) -> None:
    seen: list[float] = []
    job = make_job()
    limits = r.RunnerLimits(total_timeout_s=1.0, dns_timeout_s=5, pause_s=0.05, poll_s=0.05)
    runner = r.HttpRunner(limits, resolve=slow_dns([0, 5], seen), new_socket=Sockets())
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
    limits = r.RunnerLimits(total_timeout_s=0.5, dns_timeout_s=2, poll_s=0.05)
    runner = r.HttpRunner(limits, resolve=refused_dns(seen), new_socket=Sockets())
    report, _ = run(runner, job, snapshot(job, stand.port))
    assert report == RunReport(p.State.FAILED, p.ResultError.AREA_CHANGED, 2, 0)
    assert seen[0] <= 0.5 + 1e-6 and stand.requests == []


def test_dns_timeout_with_full_budget_is_area_changed(stand: Stand) -> None:
    """V2-11: нет ответа за полный (не урезанный) срок DNS — `AREA_CHANGED`."""
    seen: list[float] = []
    job = make_job()
    limits = r.RunnerLimits(total_timeout_s=10, dns_timeout_s=0.1, poll_s=0.05)
    runner = r.HttpRunner(limits, resolve=slow_dns([5], seen), new_socket=Sockets())
    report, _ = run(runner, job, snapshot(job, stand.port))
    assert report == RunReport(p.State.FAILED, p.ResultError.AREA_CHANGED, 2, 0)
    assert seen == [0.1] and stand.requests == []


def test_valid_dns_after_deadline_is_timeout(stand: Stand) -> None:
    """V2-11: верный ответ, полученный после истечения общего срока, — `TIMEOUT`."""
    job = make_job()
    limits = r.RunnerLimits(total_timeout_s=0.2, dns_timeout_s=2, poll_s=0.05)

    def late(_name: str, _timeout: float) -> str | None:
        time.sleep(0.3)  # разрешатель, не соблюдающий срок
        return LOCAL

    report, _ = run(r.HttpRunner(limits, resolve=late), job, snapshot(job, stand.port))
    assert report == RunReport(p.State.FAILED, p.ResultError.TIMEOUT, 2, 0)
    assert stand.requests == []


def test_deadline_caps_pause(stand: Stand) -> None:
    job = make_job()
    limits = r.RunnerLimits(total_timeout_s=0.4, pause_s=5, poll_s=0.05)
    started = time.monotonic()
    report, _ = run(make_runner(limits)[0], job, snapshot(job, stand.port))
    assert report == RunReport(p.State.FAILED, p.ResultError.TIMEOUT, 2, 1)
    assert time.monotonic() - started < 1.5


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
        report, _ = run(make_runner()[0], job, snapshot(job, s.port))
        assert report == RunReport(p.State.COMPLETED, None, 1, 1)
    finally:
        s.close()
