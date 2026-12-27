"""Клиент управления gate и исход шагов по учёту (T-028 §28.7.3–§28.7.5): повтор с тем же `op_id`,
`boot`, отказы, О1–О6; негативы Runner с поддельным gate (`tests.fakegate`).

Отдельно проверяется, что ни успешный код ZAP, ни заголовки ответа стенда (поддельный `X-NT-Gate`)
не заменяют учёт gate; число обращений к стенду считается стороной теста (`Stand.hits`).
"""

from __future__ import annotations

import json
import socket
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import closing, suppress
from typing import Any

import pytest
from nulltrace_webcore import protocol as p

from nulltrace_webexec import egress
from nulltrace_webexec.egress import StepAttempt, StepClass
from nulltrace_webexec.engine import RunReport, Unproven
from tests.fakegate import BOOT, STAND_MAC, FakeGate
from tests.test_engine import make_job
from tests.test_runner import Stand, make_runner, run, snapshot

KEY = "f" * 64


# --- GateClient: транспорт и повтор с тем же телом ---------------------------------------------


class CtlServer:
    """TCP-сервер управления на 127.0.0.1: `script` — ответы по порядку (None — без ответа;
    функция — своё поведение на соединении: медленная передача, поздний ответ)."""

    def __init__(self, script: list[Any]) -> None:
        self.script = script
        self.bodies: list[bytes] = []
        self.heads: list[bytes] = []
        self._srv = socket.create_server(("127.0.0.1", 0))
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
                conn.settimeout(2)
                buf = b""
                while b"\r\n\r\n" not in buf:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    buf += chunk
                head, _, body = buf.partition(b"\r\n\r\n")
                length = next(
                    (
                        int(ln.split(b":")[1])
                        for ln in head.split(b"\r\n")
                        if ln.lower().startswith(b"content-length:")
                    ),
                    0,
                )
                while len(body) < length:
                    body += conn.recv(4096)
                self.heads.append(head)
                self.bodies.append(body)
                answer = self.script.pop(0) if self.script else None
                if callable(answer):
                    with suppress(OSError):
                        answer(conn)
                elif answer is not None:
                    with suppress(OSError):
                        conn.sendall(answer)

    def close(self) -> None:
        self._done.set()
        self._thread.join(5)
        self._srv.close()


def reply(status: int, doc: dict[str, Any]) -> bytes:
    body = json.dumps(doc).encode()
    return f"HTTP/1.1 {status} X\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body


@pytest.fixture
def ctl() -> Iterator[Callable[[list[bytes | None]], CtlServer]]:
    servers: list[CtlServer] = []

    def make(script: list[bytes | None]) -> CtlServer:
        servers.append(CtlServer(script))
        return servers[-1]

    yield make
    for s in servers:
        s.close()


def client(srv: CtlServer) -> egress.GateClient:
    return egress.GateClient("127.0.0.1", KEY, port=srv.port)


def test_retry_after_lost_reply_resends_same_op_id(ctl: Any) -> None:
    """AG-05: ответ потерян — повтор тем же телом (тот же `op_id`), действие не удваивается."""
    srv = ctl([None, reply(200, {"boot": BOOT, "rseq_begin": 1})])
    doc = client(srv).call("POST", "/v1/run/begin", {"op_id": "o1", "run_id": "r", "target": "t"})
    assert doc["rseq_begin"] == 1
    assert len(srv.bodies) == 2 and srv.bodies[0] == srv.bodies[1]
    assert all(f"X-NT-Gate-Key: {KEY}".encode() in h for h in srv.heads)


@pytest.mark.parametrize(
    "bad",
    [
        b"HTTP/1.1 200 X\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}",  # два CL
        b"HTTP/1.1 200 X\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n",  # без CL
        b"HTTP/1.1 200 X\r\nContent-Length: 9\r\n\r\n{}",  # тело короче
        reply(200, {"state": "x"}),  # нет boot
        b"HTTP/1.0 200 X\r\nContent-Length: 2\r\n\r\n{}",  # не HTTP/1.1
    ],
)
def test_malformed_reply_is_retried_then_unavailable(ctl: Any, bad: bytes) -> None:
    srv = ctl([bad, bad, bad])
    with pytest.raises(egress.GateUnavailableError):
        client(srv).call("POST", "/v1/run/end", {"op_id": "e", "run_id": "r"})
    assert len(srv.bodies) == egress.ATTEMPTS and len(set(srv.bodies)) == 1


def test_refusal_is_not_retried(ctl: Any) -> None:
    srv = ctl([reply(409, {"boot": BOOT, "error": "run-open"})])
    with pytest.raises(egress.GateRefusedError) as exc:
        client(srv).call("POST", "/v1/run/begin", {"op_id": "o", "run_id": "r", "target": "t"})
    assert (exc.value.status, exc.value.reason) == (409, "run-open") and len(srv.bodies) == 1


def test_load_key_requires_64_hex(tmp_path: Any) -> None:
    good, bad = tmp_path / "k", tmp_path / "b"
    good.write_text(KEY + "\n")
    bad.write_text("F" * 64)
    assert egress.load_key(str(good)) == KEY
    with pytest.raises(ValueError):
        egress.load_key(str(bad))


# --- GateRun: boot, run/end, quiesced -----------------------------------------------------------


def gate_run(g: FakeGate, **kw: Any) -> egress.GateRun:
    clock = [0.0]

    def tick(s: float) -> None:
        clock[0] += s

    return egress.GateRun(
        g,
        boot=BOOT,
        target="127.0.0.1:8080",
        stand_mac=STAND_MAC,
        clock=lambda: clock[0],
        sleep=tick,
        **kw,
    )


def test_begin_with_other_boot_is_boot_changed() -> None:
    g = FakeGate()
    g.boot = "other-boot"  # GATE-I04: перезапуск gate между arm и run/begin
    with pytest.raises(egress.BootChangedError):
        gate_run(g).begin()
    assert g.runs == {} and g.ops == {}  # gate отказал до изменения состояния


def test_permit_token_only_as_sha256() -> None:
    g = FakeGate()
    gr = gate_run(g)
    gr.begin()
    a, b = gr.permit(1, "GET", "/"), gr.permit(2, "GET", "/")
    assert a.token != b.token and len(a.token) == 32
    stored = {v["sha"] for v in g.runs[gr.run_id]["permits"].values()}
    assert stored == {egress.token_sha256(a.token), egress.token_sha256(b.token)}
    assert all(a.token not in raw for _, raw, _ in g.ops.values())


def test_end_retries_same_op_id_and_confirms_quiesced() -> None:
    g = FakeGate()
    gr = gate_run(g)
    gr.begin()
    calls = {"n": 0}
    real = g.call

    def flaky(
        method: str, target: str, body: dict[str, Any] | None = None, **kw: Any
    ) -> dict[str, Any]:
        if target == "/v1/run/end" and calls["n"] == 0:
            calls["n"] += 1
            real(method, target, body, **kw)  # выполнено, ответ потерян
            raise egress.GateUnavailableError(target)
        return real(method, target, body, **kw)

    g.call = flaky  # type: ignore[method-assign]
    assert gr.end() is True
    assert g.calls.count("/v1/run/end") == 2
    ends = [e for e in g.runs[gr.run_id]["events"] if e["ev"] == "run-end"]
    assert len(ends) == 1  # повтор с тем же op_id не создал второго run/end


@pytest.mark.parametrize(
    "spoil",
    [
        lambda g: setattr(g, "quiesced", False),  # не подтверждено до срока
        lambda g: g.boot_after.update({"/v1/run/end": "new-boot"}),  # SIGKILL gate: новый boot
        lambda g: g.boot_after.update({"/v1/state": "new-boot"}),
        lambda g: g.fail.add("/v1/run/end"),  # потеря ctl-net
        lambda g: g.fail.add("/v1/state"),
        lambda g: g.refuse.update({"/v1/run/end": (410, "run-gone")}),
    ],
)
def test_end_not_proven(spoil: Callable[[FakeGate], None]) -> None:
    g = FakeGate()
    gr = gate_run(g, end_wait_s=0.5)
    gr.begin()
    spoil(g)
    assert gr.end() is False


# --- GATE-I01: абсолютный срок вызова и подтверждения ---------------------------------------------


def trickle(data: bytes, every: float) -> Callable[[socket.socket], None]:
    """Ответ по одному байту с паузой: каждая операция чтения успевает, весь ответ — нет."""

    def send(conn: socket.socket) -> None:
        for i in range(len(data)):
            conn.sendall(data[i : i + 1])
            time.sleep(every)

    return send


def late(data: bytes, after: float) -> Callable[[socket.socket], None]:
    def send(conn: socket.socket) -> None:
        time.sleep(after)
        conn.sendall(data)

    return send


def test_slow_chunked_reply_does_not_extend_deadline(ctl: Any) -> None:
    """Медленная передача частями: срок абсолютный, а не на каждую операцию чтения."""
    ok = reply(200, {"boot": BOOT})
    srv = ctl([trickle(ok, 0.05)] * 3)  # весь ответ ≈ 0,05 × len > 1 с; каждый байт — 0,05 с
    gc = egress.GateClient("127.0.0.1", KEY, port=srv.port, timeout_s=0.6)
    t0 = time.monotonic()
    with pytest.raises(egress.GateUnavailableError):
        gc.call("GET", "/v1/state")
    assert time.monotonic() - t0 < 0.6 + 0.3
    assert len(srv.bodies) == 1  # повтора нет: срок исчерпан первой попыткой


def test_late_reply_is_not_accepted(ctl: Any) -> None:
    srv = ctl([late(reply(200, {"boot": BOOT}), 0.8)])
    gc = egress.GateClient("127.0.0.1", KEY, port=srv.port, timeout_s=0.4)
    t0 = time.monotonic()
    with pytest.raises(egress.GateUnavailableError):
        gc.call("POST", "/v1/run/end", {"op_id": "e", "run_id": "r"})
    assert time.monotonic() - t0 < 0.7


def test_caller_deadline_caps_call_timeout(ctl: Any) -> None:
    """Срок фазы (`deadline`) раньше собственного срока вызова — действует срок фазы."""
    srv = ctl([late(reply(200, {"boot": BOOT}), 0.6)])
    gc = egress.GateClient("127.0.0.1", KEY, port=srv.port, timeout_s=5.0)
    t0 = time.monotonic()
    with pytest.raises(egress.GateUnavailableError):
        gc.call("GET", "/v1/state", deadline=time.monotonic() + 0.25)
    assert time.monotonic() - t0 < 0.55


def test_budget_exhausted_between_retries(ctl: Any) -> None:
    """Попытка съела бюджет — следующей нет (не 3 попытки по полному сроку)."""

    def hang(conn: socket.socket) -> None:
        time.sleep(0.35)  # закрывает без ответа

    srv = ctl([hang, hang, hang])
    gc = egress.GateClient("127.0.0.1", KEY, port=srv.port, timeout_s=0.5)
    t0 = time.monotonic()
    with pytest.raises(egress.GateUnavailableError):
        gc.call("POST", "/v1/run/end", {"op_id": "e", "run_id": "r"})
    assert time.monotonic() - t0 < 0.5 + 0.25
    assert len(srv.bodies) <= 2


def test_late_refusal_is_not_accepted_as_refusal(ctl: Any) -> None:
    """Отказ после срока — итог вызова неизвестен (недоступность), а не отказ gate."""
    srv = ctl([late(reply(409, {"boot": BOOT, "error": "run-open"}), 0.6)])
    gc = egress.GateClient("127.0.0.1", KEY, port=srv.port, timeout_s=0.3)
    with pytest.raises(egress.GateUnavailableError):
        gc.call("POST", "/v1/run/begin", {"op_id": "o", "run_id": "r", "target": "t"})


class SlowGate(FakeGate):
    """Поддельный gate с общими часами: каждый вызов (и неудачный) занимает `cost[path]` секунд.
    `honor_deadline` — как настоящий клиент: вызов не длится дольше срока (иначе — недоступность);
    False — ответ приходит после срока (проверка, что поздний ответ не принимается выше)."""

    def __init__(
        self, clock: list[float], cost: dict[str, float], honor_deadline: bool = True
    ) -> None:
        super().__init__()
        self.clock, self.cost, self.honor = clock, cost, honor_deadline

    def call(
        self,
        method: str,
        target: str,
        body: dict[str, Any] | None = None,
        *,
        deadline: float | None = None,
    ) -> dict[str, Any]:
        cost = self.cost.get(target.split("?", 1)[0], 0.0)
        if self.honor and deadline is not None and self.clock[0] + cost > deadline:
            self.clock[0] = max(self.clock[0], deadline)
            raise egress.GateUnavailableError(target)
        self.clock[0] += cost
        return super().call(method, target, body, deadline=deadline)


def slow_run(
    cost: dict[str, float], honor: bool = True, **kw: Any
) -> tuple[SlowGate, egress.GateRun, list[float]]:
    clock = [0.0]
    g = SlowGate(clock, cost, honor)

    def tick(s: float) -> None:
        assert s >= 0
        clock[0] += s

    gr = egress.GateRun(
        g,
        boot=BOOT,
        target="127.0.0.1:8080",
        stand_mac=STAND_MAC,
        clock=lambda: clock[0],
        sleep=tick,
        **kw,
    )
    return g, gr, clock


def test_end_late_quiesced_is_not_accepted() -> None:
    """`/v1/state` с `quiesced = true` получен после срока `END_WAIT_S` — не доказано."""
    _, gr, _ = slow_run({"/v1/state": 9.0}, honor=False, end_wait_s=8.0)
    gr.begin()
    assert gr.end() is False


def test_end_calls_carry_one_absolute_deadline() -> None:
    g, gr, clock = slow_run({"/v1/run/end": 1.0, "/v1/state": 0.5}, end_wait_s=8.0)
    gr.begin()
    start = clock[0]
    assert gr.end() is True
    used = {d for path, d in g.deadlines if path in {"/v1/run/end", "/v1/state"}}
    assert used == {start + 8.0}  # каждый вызов ограничен остатком того же срока


def test_end_retries_stop_at_deadline() -> None:
    """Потеря ctl-net: повторы `run/end` с паузами не выходят за срок."""
    g, gr, clock = slow_run({"/v1/run/end": 0.7}, end_wait_s=2.0)
    gr.begin()
    g.fail.add("/v1/run/end")
    start = clock[0]
    assert gr.end() is False
    assert clock[0] - start <= 2.0 + 1e-9
    assert 1 < g.calls.count("/v1/run/end") <= 3  # 0,7 с вызов + 0,2 с пауза


def test_ledger_pages_share_one_deadline() -> None:
    g, gr, clock = slow_run({}, ledger_wait_s=4.0)
    gr.begin()
    assert gr.end() is True
    start = clock[0]
    gr.ledger()
    assert {d for path, d in g.deadlines if path == "/v1/ledger"} == {start + 4.0}


def test_await_quiesced_rejects_state_after_deadline() -> None:
    from nulltrace_webcore import gateledger

    clock = [0.0]
    doc = {"boot": BOOT, "run_id": "r", "run_state": "CLOSED", "quiesced": True}

    def get_state() -> dict[str, Any]:
        clock[0] += 3.0  # ответ пришёл после срока
        return doc

    verdict = gateledger.await_quiesced(
        get_state,
        boot=BOOT,
        run_id="r",
        timeout_s=2.0,
        clock=lambda: clock[0],
        sleep=lambda s: None,
    )
    assert verdict == "UNPROVEN"


def test_gate_phase_fits_clean_reserve() -> None:
    """GATE-I01: фаза gate после шагов (run/end, quiesced, учёт) укладывается в R_clean до T_end."""
    from nulltrace_webexec.runner import RunnerLimits

    lim = RunnerLimits()
    assert lim.gate_end_s + lim.gate_ledger_s <= lim.clean_reserve_s
    assert lim.gate_end_s >= egress.D_GATE_S  # обмен, начатый до run/end, успевает закончиться


def test_ledger_gap_is_reported() -> None:
    g = FakeGate()
    g.spoil_ledger = True
    gr = gate_run(g)
    gr.begin()
    assert gr.end() is True
    _, problems = gr.ledger()
    assert "rseq-gap" in problems


# --- classify: О1–О4 и целостность --------------------------------------------------------------


def events(*kinds: tuple[str, dict[str, Any]], pid: str = "p1") -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = [{"ev": "permit", "permit_id": pid, "step": 1}]
    out += [{"ev": k, "permit_id": pid, **kw} for k, kw in kinds]
    return out


ADMIT = ("admit", {"conn": 1})
CONNECT = ("upstream-connect", {"conn": 1, "peer_mac": STAND_MAC})
SENT = ("upstream-request-sent", {"bytes": 80})


def response(status: int = 200, framing: str = "length:2") -> tuple[str, dict[str, Any]]:
    return ("upstream-response", {"status": status, "framing": framing})


def closed(why: str = "complete", **kw: Any) -> tuple[str, dict[str, Any]]:
    base = {"why": why, "complete": why == "complete", "bytes_up": 42, "bytes_down": 42}
    return ("upstream-closed", {**base, "synthetic": None, **kw})


def one(evs: list[dict[str, Any]], *, sent: bool = True, code: int | None = 200) -> Any:
    (v,) = egress.classify(evs, [StepAttempt(1, "p1", sent, code)], STAND_MAC)
    return v.cls, v.status


CASES = [
    ("O1 complete", events(ADMIT, CONNECT, SENT, response(), closed()), 200, (StepClass.O1, 200)),
    (
        "O1 stand 502",
        events(ADMIT, CONNECT, SENT, response(502), closed()),
        502,
        (StepClass.O1, 502),
    ),
    (
        "O1 code unread",
        events(ADMIT, CONNECT, SENT, response(), closed()),
        None,
        (StepClass.O1, 200),
    ),
    ("O2 no admit", events(), 502, (StepClass.O2, None)),
    (
        "O2 connect failed",
        events(ADMIT, ("upstream-connect-failed", {"cls": "refused"})),
        502,
        (StepClass.O2, None),
    ),
    (
        "O3 reset before response",
        events(
            ADMIT, CONNECT, SENT, closed("upstream-reset", bytes_up=0, bytes_down=0, synthetic=502)
        ),
        502,
        (StepClass.O3, None),
    ),
    (
        "O4 FIN mid-body, ZAP 200",
        events(
            ADMIT, CONNECT, SENT, response(), closed("upstream-fin", complete=False, bytes_down=30)
        ),
        200,
        (StepClass.O4, 200),
    ),
    (
        "O4 ambiguous framing",
        events(ADMIT, CONNECT, SENT, response(framing="eof"), closed()),
        200,
        (StepClass.O4, 200),
    ),
    (
        "O4 synthetic after partial",
        events(ADMIT, CONNECT, SENT, response(), closed("upstream-fin", complete=False)),
        502,
        (StepClass.O4, 200),
    ),
    (
        "integrity: ZAP code ≠ stand",
        events(ADMIT, CONNECT, SENT, response(500), closed()),
        200,
        (StepClass.INTEGRITY, 500),
    ),
    (
        "integrity: forged 200 without admit",
        events(),
        200,
        (StepClass.INTEGRITY, None),
    ),
    (
        "integrity: response without upstream response",
        events(ADMIT, CONNECT, SENT, closed("upstream-reset", bytes_up=0, bytes_down=0)),
        200,
        (StepClass.INTEGRITY, None),
    ),
    (
        "integrity: peer_mac differs (stand replaced)",
        events(
            ADMIT,
            ("upstream-connect", {"peer_mac": "02:42:0a:e7:28:99"}),
            SENT,
            response(),
            closed(),
        ),
        200,
        (StepClass.INTEGRITY, None),
    ),
    (
        "integrity: request changed in transit",
        events(("deny", {"transition": True, "why": "permit-mismatch"})),
        403,
        (StepClass.INTEGRITY, None),
    ),
]


@pytest.mark.parametrize(("name", "evs", "code", "want"), CASES, ids=[c[0] for c in CASES])
def test_classify(name: str, evs: list[dict[str, Any]], code: int | None, want: Any) -> None:
    assert one(evs, code=code) == want, name


def test_not_sent_and_unseen_is_none() -> None:
    assert one(events(), sent=False, code=None) == (None, None)


def test_admit_without_send_is_integrity() -> None:
    assert one(events(ADMIT, CONNECT, SENT, response(), closed()), sent=False) == (
        StepClass.INTEGRITY,
        None,
    )


def test_foreign_permit_is_integrity() -> None:
    evs = events(ADMIT, CONNECT, SENT, response(), closed())
    evs += events(ADMIT, pid="p9")
    verdicts = egress.classify(evs, [StepAttempt(1, "p1", True, 200)], STAND_MAC)
    assert [v.cls for v in verdicts] == [StepClass.O1, StepClass.INTEGRITY]


# --- Runner с поддельным gate: негативы интеграции ---------------------------------------------


@pytest.fixture
def stand() -> Iterator[Stand]:
    s = Stand()
    yield s
    s.close_server()


def go(s: Stand, steps: int = 2) -> RunReport | Unproven:
    job = make_job()
    runner = make_runner(s)[0]
    ticket = snapshot(job, s.port)
    assert job.route_ids and len(job.route_ids) == steps
    return run(runner, job, ticket)[0]


def outcome(report: RunReport | Unproven) -> tuple[Any, Any]:
    assert isinstance(report, RunReport)
    return report.state, report.error


def test_each_step_own_permit_single_token(stand: Stand) -> None:
    report = go(stand)
    assert outcome(report) == (p.State.COMPLETED, None)
    tokens = [
        [ln for ln in h.split(b"\r\n") if ln.startswith(b"X-NT-Permit:")] for h in stand.requests
    ]
    assert [len(t) for t in tokens] == [1, 1] and tokens[0] != tokens[1]
    assert stand.hits == stand.gate.exchanges == 2
    assert stand.gate.calls.count("/v1/permit") == 2 and stand.gate.calls.count("/v1/revoke") == 2


def test_zap_retry_with_same_token_gets_no_second_access(stand: Stand) -> None:
    """Повтор ZAP тем же запросом: разрешение уже использовано — gate не соединяется со стендом."""
    stand.replays = 2
    report = go(stand)
    assert outcome(report) == (p.State.COMPLETED, None)
    assert stand.replayed == [None] * 4 and stand.hits == 2 and stand.gate.exchanges == 2


def test_begin_other_boot_area_changed_without_requests(stand: Stand) -> None:
    stand.gate.boot = "other-boot"
    assert outcome(go(stand)) == (p.State.FAILED, p.ResultError.AREA_CHANGED)
    assert stand.requests == [] and stand.zap.calls == []


@pytest.mark.parametrize(
    "spoil",
    [
        lambda g: g.fail.add("/v1/run/begin"),  # нет ctl-net до прогона
        lambda g: g.refuse.update({"/v1/run/begin": (503, "proxy-unavailable")}),
        lambda g: g.refuse.update({"/v1/run/begin": (409, "run-open")}),
    ],
)
def test_begin_failure_analysis_failed_without_requests(
    stand: Stand, spoil: Callable[[FakeGate], None]
) -> None:
    spoil(stand.gate)
    assert outcome(go(stand)) == (p.State.FAILED, p.ResultError.ANALYSIS_FAILED)
    assert stand.requests == [] and stand.zap.calls == [] and stand.hits == 0


@pytest.mark.parametrize(
    "refusal", [(507, "ledger-full"), (409, "steps-limit"), (409, "run-closed")]
)
def test_permit_refused_no_request_sent(stand: Stand, refusal: tuple[int, str]) -> None:
    """Квота gate (переполнение учёта, лимит шагов): без разрешения запрос не отправляется."""
    stand.gate.refuse["/v1/permit"] = refusal
    assert outcome(go(stand)) == (p.State.FAILED, p.ResultError.ANALYSIS_FAILED)
    assert stand.requests == [] and stand.hits == 0
    assert "/v1/run/end" in stand.gate.calls


@pytest.mark.parametrize(
    "spoil",
    [
        lambda g: setattr(g, "quiesced", False),
        lambda g: g.boot_after.update({"/v1/run/end": "new-boot"}),  # SIGKILL gate
        lambda g: g.fail.add("/v1/run/end"),  # потеря ctl-net после отправки
        lambda g: setattr(g, "spoil_ledger", True),  # разрыв учёта
        lambda g: g.fail.add("/v1/ledger"),
    ],
)
def test_not_proven_after_send_is_unproven(stand: Stand, spoil: Callable[[FakeGate], None]) -> None:
    """После отправки с разрешением нет доказательства прекращения или учёта — Unproven (О6),
    не ложный COMPLETED."""
    spoil(stand.gate)
    report = go(stand)
    assert isinstance(report, Unproven)
    assert stand.hits == 2


def test_peer_mac_mismatch_analysis_failed(stand: Stand) -> None:
    """Замена контейнера стенда с сохранением IP: gate отклоняет соединение до отправки байтов
    (GATE-I02), стенд запроса не получает; иной MAC в учёте — нарушение целостности."""
    stand.gate.mac = "02:42:0a:e7:28:99"
    assert outcome(go(stand)) == (p.State.FAILED, p.ResultError.ANALYSIS_FAILED)
    assert stand.hits == 0
    assert stand.gate.peer_mac_refused >= 1  # каждый шаг отклонён gate до отправки


def test_begin_carries_ticket_stand_mac() -> None:
    """GATE-I02: run/begin передаёт MAC стенда из билета."""
    g = FakeGate()
    gate_run(g).begin()
    (run,) = g.runs.values()
    assert run["stand_mac"] == STAND_MAC


def test_incomplete_body_with_zap_200_is_step_failed(stand: Stand) -> None:
    """FIN посреди тела: ZAP и исполнитель видят 200, учёт — неполный ответ (О4)."""
    stand.gate.incomplete = True
    assert outcome(go(stand)) == (p.State.FAILED, p.ResultError.STEP_FAILED)


def test_gate_synthetic_502_is_step_failed(stand: Stand) -> None:
    stand.gate.no_response = True
    assert outcome(go(stand)) == (p.State.FAILED, p.ResultError.STEP_FAILED)


def test_stand_unreachable_is_step_failed_without_access(stand: Stand) -> None:
    stand.gate.connect_failed = True
    assert outcome(go(stand)) == (p.State.FAILED, p.ResultError.STEP_FAILED)
    assert stand.hits == 0


def test_stand_502_with_forged_gate_header_is_stand_response() -> None:
    """502 стенда с поддельным `X-NT-Gate`: заголовки не используются, учёт — ответ стенда."""
    forged = b"HTTP/1.0 502 Bad Gateway\r\nX-NT-Gate: synthetic\r\nContent-Length: 2\r\n\r\nok"
    s = Stand(lambda _h: forged)
    try:
        report = go(s)
        assert outcome(report) == (p.State.COMPLETED, None)
        statuses = [
            e["status"]
            for run in s.gate.runs.values()
            for e in run["events"]
            if e["ev"] == "upstream-response"
        ]
        assert statuses == [502, 502]
    finally:
        s.close_server()


def test_revoke_boot_change_mid_run_is_area_changed(stand: Stand) -> None:
    stand.gate.boot_after["/v1/revoke"] = "new-boot"
    assert outcome(go(stand)) == (p.State.FAILED, p.ResultError.AREA_CHANGED)
    assert stand.hits == 1  # следующий шаг не начат
