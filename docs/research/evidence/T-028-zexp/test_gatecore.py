"""Тесты модели шлюза `gatecore.py` (AG-03, AG-05, GATE-01, GATE-04, TTL_permit = 5 с). Только стандартная библиотека; сети нет.

Запуск: python3 docs/research/evidence/T-028-zexp/test_gatecore.py
"""

from __future__ import annotations

import hashlib
import random
import sys
import threading
import tracemalloc
import unittest
from pathlib import Path
from typing import ClassVar

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gatecore
from gatecore import (
    GateCore,
    GateError,
    LedgerFullError,
    LedgerRead,
    outcome,
    read_ledger,
    snapshot,
    verify_ledger,
)

T = "172.21.0.2:8080"
URL = f"http://{T}/p"


def sha(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class Clock:
    def __init__(self) -> None:
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t


class Stand:
    """Счётчик физических соединений со стендом (вызовов connect)."""

    def __init__(self) -> None:
        self.connects = 0
        self.lock = threading.Lock()

    def connect(self) -> None:
        with self.lock:
            self.connects += 1


def exchange(core: GateCore, stand: Stand, token: str, *, after_admit: threading.Event | None = None,
             admitted: threading.Event | None = None, fail: bool = False) -> str:
    """Путь данных gate: допуск → (пауза) → connect → закрытие. Возвращает исход."""
    try:
        pid = core.admit(token, "GET", URL)
    except GateError as e:
        return e.reason
    if admitted is not None:
        admitted.set()
    if after_admit is not None:
        after_admit.wait(5)
    if fail:
        core.connect_failed(pid, "refused")
        return "connect-failed"
    stand.connect()
    core.connected(pid)
    core.request_sent(pid)
    core.response(pid, 200)
    core.closed(pid, "complete")
    return "ok"


def seqs(core: GateCore, ev: str, run_id: str = "r1") -> list[int]:
    return [e["seq"] for e in core.events if e["ev"] == ev and e.get("run_id") == run_id]


class RunEndRaceTest(unittest.TestCase):
    """AG-03: run/end конкурирует с операцией в CONNECTING."""

    def setUp(self) -> None:
        self.core, self.stand = GateCore(T), Stand()
        self.core.run_begin("o0", "r1", T)

    def test_run_end_while_connecting(self) -> None:
        core, stand = self.core, self.stand
        core.permit("o1", "r1", 0, "GET", "/p", sha("tok1"))
        gate_open, admitted = threading.Event(), threading.Event()
        out: list[str] = []
        th = threading.Thread(target=lambda: out.append(exchange(core, stand, "tok1", after_admit=gate_open,
                                                                 admitted=admitted)))
        th.start()
        self.assertTrue(admitted.wait(5))  # поток остановлен между CONNECTING и connect()
        self.assertEqual(stand.connects, 0)
        end = core.run_end("o2", "r1")
        self.assertEqual((end["run_state"], end["active"]), ("CLOSING", 1))  # CLOSED нельзя подтвердить
        self.assertEqual(core.state()["run_state"], "CLOSING")
        gate_open.set()
        th.join(5)
        self.assertEqual(out, ["ok"])
        self.assertEqual(stand.connects, 1)  # операция допущена до run/end — завершается
        self.assertEqual(core.state()["run_state"], "CLOSED")
        (admit,), (seq_end,) = seqs(core, "admit"), seqs(core, "run-end")
        (connect,), (closed,), (run_closed,) = (seqs(core, "upstream-connect"), seqs(core, "upstream-closed"),
                                                 seqs(core, "run-closed"))
        self.assertLess(admit, seq_end)
        self.assertLess(seq_end, connect)
        self.assertLess(connect, closed)
        self.assertLess(closed, run_closed)
        # После CLOSED физическое обращение невозможно: новых разрешений нет, токен израсходован.
        with self.assertRaises(GateError) as cm:
            core.permit("o3", "r1", 1, "GET", "/p", sha("tok2"))
        self.assertEqual(cm.exception.reason, "run-closed")
        self.assertEqual(exchange(core, stand, "tok1"), "permit-used")
        self.assertEqual(stand.connects, 1)

    def test_run_end_before_admit(self) -> None:
        core, stand = self.core, self.stand
        core.permit("o1", "r1", 0, "GET", "/p", sha("tok1"))
        end = core.run_end("o2", "r1")
        self.assertEqual((end["run_state"], end["active"]), ("CLOSED", 0))
        self.assertEqual(exchange(core, stand, "tok1"), "run-closed")
        self.assertEqual(stand.connects, 0)
        self.assertEqual(seqs(core, "admit"), [])

    def test_connect_failed_while_closing(self) -> None:
        core, stand = self.core, self.stand
        core.permit("o1", "r1", 0, "GET", "/p", sha("tok1"))
        gate_open, admitted = threading.Event(), threading.Event()
        out: list[str] = []
        th = threading.Thread(target=lambda: out.append(exchange(core, stand, "tok1", after_admit=gate_open,
                                                                 admitted=admitted, fail=True)))
        th.start()
        self.assertTrue(admitted.wait(5))
        self.assertEqual(core.run_end("o2", "r1")["run_state"], "CLOSING")
        gate_open.set()
        th.join(5)
        self.assertEqual(out, ["connect-failed"])
        self.assertEqual(core.state()["run_state"], "CLOSED")
        self.assertLess(seqs(core, "upstream-connect-failed")[0], seqs(core, "run-closed")[0])

    def test_random_interleavings(self) -> None:
        """200 прогонов: допуск и run/end конкурируют; инварианты линеаризации."""
        rnd = random.Random(28)
        for i in range(200):
            core, stand = GateCore(T), Stand()
            core.run_begin("b", "r1", T)
            core.permit("p", "r1", 0, "GET", "/p", sha(f"t{i}"))
            barrier = threading.Barrier(2)
            pause = threading.Event()
            threading.Timer(rnd.random() * 0.002, pause.set).start()

            def data(core: GateCore = core, stand: Stand = stand, tok: str = f"t{i}",
                     barrier: threading.Barrier = barrier, pause: threading.Event = pause) -> None:
                barrier.wait()
                exchange(core, stand, tok, after_admit=pause)

            def end(core: GateCore = core, barrier: threading.Barrier = barrier) -> None:
                barrier.wait()
                core.run_end("e", "r1")

            ths = [threading.Thread(target=data), threading.Thread(target=end)]
            rnd.shuffle(ths)
            for th in ths:
                th.start()
            for th in ths:
                th.join(5)
            self.assertEqual(core.state()["run_state"], "CLOSED")
            (seq_end,) = seqs(core, "run-end")
            admits = seqs(core, "admit")
            self.assertTrue(all(a < seq_end for a in admits), core.events)
            self.assertEqual(stand.connects, len(admits))
            (run_closed,) = seqs(core, "run-closed")
            self.assertTrue(all(s < run_closed for s in seqs(core, "upstream-closed")))
            late = [e["ev"] for e in core.events if e["seq"] > run_closed]
            self.assertTrue(set(late) <= {"deny", "deny-aggregate"}, late)  # после CLOSED — только отказы
            got = read_ledger(lambda after, upto, c=core: c.ledger("r1", after, 3, upto))
            self.assertEqual(verify_ledger(got, boot=core.boot), [])  # GATE-04


class IdempotencyTest(unittest.TestCase):
    """AG-05: повтор изменяющих вызовов после потери ответа и конкурентные повторы."""

    def setUp(self) -> None:
        self.clock = Clock()
        self.core = GateCore(T, clock=self.clock)
        self.core.run_begin("o0", "r1", T)

    def test_permit_lost_response_retry(self) -> None:
        a = self.core.permit("o1", "r1", 0, "GET", "/p", sha("tok"))
        b = self.core.permit("o1", "r1", 0, "GET", "/p", sha("tok"))
        self.assertEqual(a["permit_id"], b["permit_id"])
        self.assertEqual(len(seqs(self.core, "permit")), 1)

    def test_permit_concurrent_retries(self) -> None:
        res: list[str] = []
        barrier = threading.Barrier(16)

        def call() -> None:
            barrier.wait()
            res.append(self.core.permit("o1", "r1", 0, "GET", "/p", sha("tok"))["permit_id"])

        ths = [threading.Thread(target=call) for _ in range(16)]
        for th in ths:
            th.start()
        for th in ths:
            th.join(5)
        self.assertEqual(len(res), 16)
        self.assertEqual(len(set(res)), 1)
        self.assertEqual(len(seqs(self.core, "permit")), 1)

    def test_no_second_permit_for_step(self) -> None:
        self.core.permit("o1", "r1", 0, "GET", "/p", sha("tok"))
        for op, tok in (("o2", "tok"), ("o3", "other")):
            with self.assertRaises(GateError) as cm:
                self.core.permit(op, "r1", 0, "GET", "/p", sha(tok))
            self.assertEqual(cm.exception.reason, "step-exists")
        with self.assertRaises(GateError) as cm:
            self.core.permit("o1", "r1", 0, "HEAD", "/p", sha("tok"))
        self.assertEqual(cm.exception.reason, "op-conflict")
        self.assertEqual(len(seqs(self.core, "permit")), 1)

    def test_revoke_and_run_end_retries(self) -> None:
        pid = self.core.permit("o1", "r1", 0, "GET", "/p", sha("tok"))["permit_id"]
        self.assertEqual(self.core.revoke("o2", "r1", pid)["state"], "REVOKED")
        self.assertEqual(self.core.revoke("o2", "r1", pid)["state"], "REVOKED")
        self.assertEqual(self.core.revoke("o3", "r1", pid)["state"], "REVOKED")
        self.assertEqual(len(seqs(self.core, "revoke")), 1)
        e1, e2 = self.core.run_end("o4", "r1"), self.core.run_end("o4", "r1")
        self.assertEqual(e1["rseq_end"], e2["rseq_end"])
        self.assertEqual(e2["run_state"], "CLOSED")
        self.assertEqual(self.core.run_end("o5", "r1")["rseq_end"], e1["rseq_end"])  # новый op_id — тот же итог
        self.assertEqual(len(seqs(self.core, "run-end")), 1)

    def test_retries_after_run_end(self) -> None:
        a = self.core.permit("o1", "r1", 0, "GET", "/p", sha("tok"))
        self.core.run_end("o2", "r1")
        b = self.core.permit("o1", "r1", 0, "GET", "/p", sha("tok"))  # повтор после run/end — тот же результат
        self.assertEqual((a["permit_id"], b["state"]), (b["permit_id"], "REVOKED"))
        with self.assertRaises(GateError) as cm:
            self.core.permit("o3", "r1", 1, "GET", "/p", sha("tok2"))
        self.assertEqual(cm.exception.reason, "run-closed")
        self.assertEqual(len(seqs(self.core, "permit")), 1)

    def test_op_cache_lifetime(self) -> None:
        self.core.permit("o1", "r1", 0, "GET", "/p", sha("tok"))
        self.core.run_end("o2", "r1")
        self.clock.t += 899
        self.assertEqual(self.core.run_end("o2", "r1")["run_state"], "CLOSED")  # кэш жив ≤ OP_TTL_S
        self.core.run_begin("n0", "r2", T)  # следующий прогон не стирает кэш прежнего
        self.assertEqual(self.core.permit("o1", "r1", 0, "GET", "/p", sha("tok"))["state"], "REVOKED")
        self.clock.t += 2
        with self.assertRaises(GateError) as cm:
            self.core.permit("o1", "r1", 0, "GET", "/p", sha("tok"))
        self.assertEqual(cm.exception.reason, "run-gone")  # после OP_TTL_S — 404, не новое разрешение
        self.assertEqual(seqs(self.core, "permit"), [])  # учёт r1 собран вместе с прогоном (GATE-01)
        self.assertEqual([p for p in self.core.permits.values() if p["run_id"] == "r1"], [])

    def test_run_begin_requires_closed_and_exact_target(self) -> None:
        with self.assertRaises(GateError) as cm:
            self.core.run_begin("x", "r2", T)
        self.assertEqual(cm.exception.reason, "run-open")
        self.assertEqual(self.core.run_begin("o0", "r1", T)["run_state"], "OPEN")  # повтор — тот же прогон
        self.core.run_end("o9", "r1")
        with self.assertRaises(GateError) as cm:
            self.core.run_begin("y", "r2", "172.21.0.3:8080")
        self.assertEqual(cm.exception.reason, "target-mismatch")


class TtlTest(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = Clock()
        self.core, self.stand = GateCore(T, clock=self.clock), Stand()
        self.core.run_begin("o0", "r1", T)
        self.core.permit("o1", "r1", 0, "GET", "/p", sha("tok"))

    def test_consume_before_ttl(self) -> None:
        self.clock.t += 4.9
        self.assertEqual(exchange(self.core, self.stand, "tok"), "ok")

    def test_expired_before_consume(self) -> None:
        self.clock.t += 5.1
        self.assertEqual(exchange(self.core, self.stand, "tok"), "permit-expired")
        self.assertEqual(self.stand.connects, 0)
        with self.assertRaises(GateError) as cm:
            self.core.permit("o2", "r1", 0, "GET", "/p", sha("tok3"))
        self.assertEqual(cm.exception.reason, "step-exists")  # истёкшее разрешение не заменяется вторым


class GcTest(unittest.TestCase):
    """GATE-01: сборка завершённых прогонов удаляет всё их состояние; объём памяти не растёт."""

    def one_run(self, core: GateCore, clock: Clock, stand: Stand, n: int, steps: int = 3) -> None:
        rid = f"r{n}"
        core.run_begin(f"b{n}", rid, T)
        for k in range(steps):
            tok = f"t{n}-{k}"
            core.permit(f"p{n}-{k}", rid, k, "GET", "/p", sha(tok))
            self.assertEqual(exchange(core, stand, tok), "ok")
            exchange(core, stand, tok)  # повтор токена — отказ, событие deny
            exchange(core, stand, f"x{n}-{k}")  # токен без разрешения — отказ вне прогона
        core.run_end(f"e{n}", rid)
        clock.t += gatecore.OP_TTL_S + 1  # следующий прогон — после истечения OP_TTL

    def test_gc_removes_permits_tokens_ops_events(self) -> None:
        clock, stand = Clock(), Stand()
        core = GateCore(T, clock=clock)
        self.one_run(core, clock, stand, 1)
        old = set(core.permits)
        self.one_run(core, clock, stand, 2)
        core.state()
        core.run_begin("b3", "r3", T)  # сборка r1, r2 (CLOSED дольше OP_TTL)
        self.assertEqual(set(core.runs), {"r3"})
        self.assertEqual(core.permits, {})
        self.assertEqual(core.by_token, {})
        self.assertFalse(old & set(core.permits))
        self.assertEqual([e for e in core.events if e.get("run_id") in ("r1", "r2")], [])
        with self.assertRaises(GateError) as cm:
            core.permit("p1-0", "r1", 0, "GET", "/p", sha("t1-0"))
        self.assertEqual(cm.exception.reason, "run-gone")  # не новое разрешение
        self.assertEqual(exchange(core, stand, "t1-0"), "no-permit")  # токен собранного прогона не допускается

    def test_permit_ids_and_seq_not_reused(self) -> None:
        clock, stand = Clock(), Stand()
        core = GateCore(T, clock=clock)
        ids: set[str] = set()
        last = 0
        for n in range(1, 6):
            self.one_run(core, clock, stand, n)
            ids |= set(core.permits)
            seq = core.state()["seq"]
            self.assertGreater(seq, last)
            last = seq
        self.assertEqual(len(ids), 5 * 3)

    def test_sequential_runs_bounded_memory(self) -> None:
        clock, stand = Clock(), Stand()
        core = GateCore(T, clock=clock)
        for n in range(1, 51):  # прогрев
            self.one_run(core, clock, stand, n)
        tracemalloc.start()
        base = tracemalloc.take_snapshot()
        peak = core.sizes()
        for n in range(51, 551):
            self.one_run(core, clock, stand, n)
            peak = {k: max(v, core.sizes()[k]) for k, v in peak.items()}
        grown = sum(st.size_diff for st in tracemalloc.take_snapshot().compare_to(base, "filename"))
        tracemalloc.stop()
        self.assertLessEqual(peak["runs"], 2)
        self.assertLessEqual(peak["permits"], 6)
        self.assertLessEqual(peak["tokens"], 6)
        self.assertLessEqual(peak["events"], 2 * 40)
        self.assertLess(grown, 256 * 1024, f"рост памяти за 500 прогонов: {grown} Б")

    def test_limits_fail_closed(self) -> None:
        clock = Clock()
        core = GateCore(T, clock=clock)
        core.run_begin("b", "r1", T)
        for k in range(gatecore.MAX_STEPS):  # допустимый план целиком: 204 шага
            core.permit(f"p{k}", "r1", k, "GET", "/p", sha(f"t{k}"))
            core.revoke(f"v{k}", "r1", f"p{k + 1}")
        with self.assertRaises(GateError) as cm:
            core.permit("px", "r1", 999, "GET", "/p", sha("tx"))
        self.assertEqual(cm.exception.reason, "steps-limit")
        core.run_end("e", "r1")
        self.assertEqual(verify_ledger(snapshot(core.events, core.boot), boot=core.boot), [])
        # предел хранимых прогонов: досрочно кэш не стирается, run/begin отклоняется
        core2 = GateCore(T, clock=clock, max_runs=4)
        for n in range(4):
            core2.run_begin(f"b{n}", f"q{n}", T)
            core2.run_end(f"e{n}", f"q{n}")
        with self.assertRaises(GateError) as cm:
            core2.run_begin("bx", "qx", T)
        self.assertEqual(cm.exception.reason, "runs-limit")
        clock.t += gatecore.OP_TTL_S + 1
        core2.run_begin("bx", "qx", T)
        # собранный прогон не создаётся заново и его операции не выполняются повторно
        with self.assertRaises(GateError) as cm:
            core2.run_begin("b0", "q0", T)
        self.assertEqual(cm.exception.reason, "run-exists")
        with self.assertRaises(GateError) as cm:
            core2.run_end("e0", "q0")
        self.assertEqual(cm.exception.reason, "run-gone")
        # предел run_id на загрузку gate
        core3 = GateCore(T, clock=clock, runs_per_boot=3)
        for n in range(3):
            core3.run_begin(f"b{n}", f"z{n}", T)
            core3.run_end(f"e{n}", f"z{n}")
            clock.t += gatecore.OP_TTL_S + 1
        with self.assertRaises(GateError) as cm:
            core3.run_begin("bx", "zx", T)
        self.assertEqual(cm.exception.reason, "boot-exhausted")

    def test_full_plan_memory_budget(self) -> None:
        """Наибольший прогон (204 шага, повторы токенов) и окно MAX_RUNS: оценка памяти в пределах бюджета."""
        clock, stand = Clock(), Stand()
        core = GateCore(T, clock=clock)
        tracemalloc.start()
        base = tracemalloc.take_snapshot()
        core.run_begin("b", "r1", T)
        for k in range(gatecore.MAX_STEPS):
            tok = f"t{k}"
            core.permit(f"p{k}", "r1", k, "GET", f"/p{k}", sha(tok))
            core.admit(tok, "GET", f"http://{T}/p{k}") and None
            pid = f"p{k + 1}"
            core.connected(pid)
            core.request_sent(pid)
            core.response(pid, 200)
            core.closed(pid, "complete")
        for _ in range(2000):
            exchange(core, stand, "t0")  # повторяемые отказы → агрегат
        core.run_end("e", "r1")
        per_run = sum(st.size_diff for st in tracemalloc.take_snapshot().compare_to(base, "filename"))
        tracemalloc.stop()
        self.assertLess(per_run, 1024 * 1024, f"память наибольшего прогона: {per_run} Б")
        per_step = per_run // gatecore.MAX_STEPS
        bound = per_step * gatecore.MAX_RETAINED_STEPS
        print(f"\n  наибольший прогон: {per_run} Б ({per_step} Б/шаг); предел MAX_RETAINED_STEPS="
              f"{gatecore.MAX_RETAINED_STEPS}: ≈ {bound / 1024 / 1024:.1f} МиБ", file=sys.stderr)
        self.assertLess(bound, 32 * 1024 * 1024)

    def test_retained_steps_limit(self) -> None:
        clock, stand = Clock(), Stand()
        core = GateCore(T, clock=clock, max_retained_steps=5)
        core.run_begin("b1", "r1", T)
        for k in range(3):
            core.permit(f"p{k}", "r1", k, "GET", "/p", sha(f"a{k}"))
            exchange(core, stand, f"a{k}")
        core.run_end("e1", "r1")
        core.run_begin("b2", "r2", T)
        for k in range(2):
            core.permit(f"q{k}", "r2", k, "GET", "/p", sha(f"b{k}"))
            exchange(core, stand, f"b{k}")
        with self.assertRaises(GateError) as cm:
            core.permit("q2", "r2", 2, "GET", "/p", sha("b2"))
        self.assertEqual(cm.exception.reason, "retained-limit")  # fail-closed до разрешения
        core.run_end("e2", "r2")
        clock.t += gatecore.OP_TTL_S + 1
        core.run_begin("b3", "r3", T)  # сборка освобождает место
        core.permit("z0", "r3", 0, "GET", "/p", sha("c0"))


class LedgerTest(unittest.TestCase):
    """GATE-04: полнота учёта — резерв обязательных событий, агрегирование отказов, страницы, восстановление."""

    def setUp(self) -> None:
        self.clock, self.stand = Clock(), Stand()
        self.core = GateCore(T, clock=self.clock, max_deny_events=8)
        self.core.run_begin("b", "r1", T)

    def full(self, run_id: str = "r1", limit: int = 200) -> tuple[list[dict], list[str]]:
        got = read_ledger(lambda after, upto: self.core.ledger(run_id, after, limit, upto))
        return got.events, verify_ledger(got, boot=self.core.boot)

    def step(self, k: int) -> str:
        tok = f"t{k}"
        self.core.permit(f"p{k}", "r1", k, "GET", "/p", sha(tok))
        return tok

    def test_overflow_denies_aggregated_exactly(self) -> None:
        tok = self.step(0)
        self.assertEqual(exchange(self.core, self.stand, tok), "ok")
        for _ in range(5000):
            self.assertEqual(exchange(self.core, self.stand, tok), "permit-used")
        tok1 = self.step(1)
        for _ in range(300):
            exchange(self.core, self.stand, tok1 + "x")  # неизвестный токен — только счётчик шлюза
        self.assertEqual(exchange(self.core, self.stand, tok1), "ok")
        for _ in range(700):
            exchange(self.core, self.stand, tok1)
        self.core.run_end("e", "r1")
        events, problems = self.full()
        self.assertEqual(problems, [])
        aggs = [e for e in events if e["ev"] == "deny-aggregate"]
        self.assertEqual(len(aggs), 2)  # закрыт событием permit шага 1, затем run-closed
        self.assertEqual([a["count"] for a in aggs], [5000 - 8, 700])
        self.assertEqual(sum(1 for e in events if e["ev"] == "deny"), 8)
        self.assertEqual(events[-1]["deny_total"], 5700)
        self.assertEqual(self.core.state()["unbound_denies"], 300)
        self.assertLess(len(events), 40)  # 5700 отказов — ограниченный учёт
        self.assertNotIn(0, [e["seq"] for e in events])

    def test_concurrent_denies_during_exchange(self) -> None:
        tok = self.step(0)
        self.assertEqual(exchange(self.core, self.stand, tok), "ok")
        tok1 = self.step(1)
        go = threading.Event()

        def spam() -> None:
            go.wait()
            for _ in range(500):
                exchange(self.core, self.stand, tok)

        ths = [threading.Thread(target=spam) for _ in range(16)]
        for t in ths:
            t.start()
        go.set()
        self.assertEqual(exchange(self.core, self.stand, tok1), "ok")
        for t in ths:
            t.join()
        self.core.run_end("e", "r1")
        events, problems = self.full(limit=7)
        self.assertEqual(problems, [])
        self.assertEqual(events[-1]["deny_total"], 16 * 500)
        self.assertEqual(self.stand.connects, 2)

    def test_denies_after_closed_do_not_change_proof_range(self) -> None:
        tok = self.step(0)
        exchange(self.core, self.stand, tok)
        self.core.run_end("e", "r1")
        before, problems = self.full()
        self.assertEqual(problems, [])
        for _ in range(50):
            exchange(self.core, self.stand, tok)  # после CLOSED: отказы дописываются за run-closed
        after, problems = self.full(limit=3)
        self.assertEqual(problems, [])
        n = before[-1]["rseq"]
        self.assertEqual(after[:n], before)  # диапазон доказательства неизменен
        self.assertTrue(all(e["ev"] in ("deny", "deny-aggregate") for e in after[n:]))

    def test_paged_read_and_lost_page_retry(self) -> None:
        for k in range(5):
            exchange(self.core, self.stand, self.step(k))
            for _ in range(20):
                exchange(self.core, self.stand, f"t{k}")
        self.core.run_end("e", "r1")
        whole = self.core.ledger("r1", 0, 200)["events"]
        for limit in (1, 2, 7, 13, 200):
            events, problems = self.full(limit=limit)
            self.assertEqual(problems, [])
            self.assertEqual(events, whole)
        page = self.core.ledger("r1", 10, 5)
        self.assertEqual(self.core.ledger("r1", 10, 5), page)  # потерянный ответ: повтор страницы идентичен
        with self.assertRaises(GateError):
            self.core.ledger("r1", 0, 201)

    def test_incomplete_or_ambiguous_ledger_never_completed(self) -> None:
        tok = self.step(0)
        exchange(self.core, self.stand, tok)
        for _ in range(30):
            exchange(self.core, self.stand, tok)
        self.core.run_end("e", "r1")
        good, problems = self.full()
        self.assertEqual(problems, [])
        b = self.core.boot

        rc = good[-1]["rseq"] if good[-1]["ev"] == "run-closed" else None

        def bad(evs: list[dict], boots: set[str] | None = None, final: bool = True) -> list[str]:
            return verify_ledger(LedgerRead(evs, boots or {b}, final, rc, [], False), boot=b)

        i_admit = next(i for i, e in enumerate(good) if e["ev"] == "admit")
        i_closed_ex = next(i for i, e in enumerate(good) if e["ev"] == "upstream-closed")
        i_agg = next(i for i, e in enumerate(good) if e["ev"] == "deny-aggregate")
        cases = {
            "пропуск admit": good[:i_admit] + good[i_admit + 1:],
            "пропуск upstream-closed": good[:i_closed_ex] + good[i_closed_ex + 1:],
            "повтор события": good[:3] + [good[2]] + good[3:],
            "перестановка": good[:2] + [good[3], good[2]] + good[4:],
            "агрегат открыт": [dict(e, open=True, closed_by=None) if i == i_agg else e for i, e in enumerate(good)],
            "агрегат: число ≠ разбивке": [dict(e, count=e["count"] + 1) if i == i_agg else e
                                          for i, e in enumerate(good)],
            "отказ без класса": [dict(e, transition=None) if e["ev"] == "deny" else e for e in good],
            "seq = 0": [dict(e, seq=0) if i == 4 else e for i, e in enumerate(good)],
            "нет run-closed": good[:-1],
        }
        for name, evs in cases.items():
            with self.subTest(name):
                problems = bad(evs)
                self.assertNotEqual(problems, [])
                self.assertEqual(outcome(problems, sent_with_permit=True), "UNPROVEN")
        self.assertNotEqual(bad(good, boots={b, "other"}), [])  # перезапуск gate между страницами
        self.assertNotEqual(bad(good, final=False), [])  # прогон не CLOSED
        self.assertEqual(outcome(["boot"], sent_with_permit=False), "FAILED/ANALYSIS_FAILED")
        self.assertEqual(outcome([], sent_with_permit=True), "COMPLETED")

    def test_mandatory_capacity_exhausted_fail_closed_before_contact(self) -> None:
        core = GateCore(T, clock=self.clock, mandatory_capacity=gatecore.RUN_EVENTS + 2 * gatecore.STEP_EVENTS)
        core.run_begin("b", "r9", T)
        for k in range(2):
            tok = f"c{k}"
            core.permit(f"p{k}", "r9", k, "GET", "/p", sha(tok))
            self.assertEqual(exchange(core, self.stand, tok), "ok")
        connects = self.stand.connects
        with self.assertRaises(GateError) as cm:
            core.permit("p2", "r9", 2, "GET", "/p", sha("c2"))
        self.assertEqual(cm.exception.reason, "ledger-full")  # до разрешения: обращения невозможны
        self.assertEqual(exchange(core, self.stand, "c2"), "no-permit")
        self.assertEqual(self.stand.connects, connects)
        core.run_end("e", "r9")  # резерв run-end/run-closed сохранён
        self.assertEqual(verify_ledger(read_ledger(lambda after, upto: core.ledger("r9", after, 200, upto)), boot=core.boot), [])

    def test_mandatory_event_without_reserve_is_error_not_gap(self) -> None:
        run = self.core.runs["r1"]
        run["m_used"] = run["m_reserved"]  # дефект резерва: запись обязательного события невозможна
        with self.assertRaises(LedgerFullError):
            self.core.run_end("e", "r1")
        problems = verify_ledger(read_ledger(lambda after, upto: self.core.ledger("r1", after, 200, upto)), boot=self.core.boot)
        self.assertIn("ledger-broken", problems)  # сбой учёта после изменения состояния исключает успех
        self.assertEqual(outcome(problems, sent_with_permit=True), "UNPROVEN")

    def test_recovery_after_gc_and_restart(self) -> None:
        exchange(self.core, self.stand, self.step(0))
        self.core.run_end("e", "r1")
        events, problems = self.full()
        self.assertEqual(problems, [])
        self.clock.t += gatecore.OP_TTL_S + 1
        self.core.state()
        with self.assertRaises(GateError) as cm:
            self.core.ledger("r1", 0, 200)  # учёт собран: чтение — 410, не пустой «полный» учёт
        self.assertEqual(cm.exception.reason, "run-gone")
        restarted = GateCore(T, clock=self.clock)  # перезапуск gate: новый boot, учёта нет
        with self.assertRaises(GateError) as cm:
            restarted.ledger("r1", 0, 200)
        self.assertEqual(cm.exception.reason, "run-unknown")
        moved = snapshot(events, self.core.boot)._replace(boots={restarted.boot})
        self.assertIn("boot", verify_ledger(moved, boot=self.core.boot))

def run_one(core: GateCore, run_id: str, tok: str, path: list[str]) -> str:
    """Шаг с заданной ветвью пути данных: допуск и события `path` (имена методов модели)."""
    core.permit(f"o-{tok}", run_id, len(core.runs[run_id]["steps"]), "GET", "/p", sha(tok))
    pid = core.admit(tok, "GET", URL)
    for step in path:
        {"connect": lambda: core.connected(pid), "failed": lambda: core.connect_failed(pid, "refused"),
         "sent": lambda: core.request_sent(pid), "response": lambda: core.response(pid, 200),
         "closed": lambda: core.closed(pid, "complete")}[step]()
    return pid


class ChainTest(unittest.TestCase):
    """GATE-04a: строгий автомат цепочки по permit_id; целостность отделена от классификации О1–О6."""

    BRANCHES: ClassVar[dict[str, list[str]]] = {
        "полный обмен": ["connect", "sent", "response", "closed"],
        "отказ соединения (без response)": ["failed"],
        "обрыв после соединения до отправки": ["connect", "closed"],
        "обрыв после отправки без ответа": ["connect", "sent", "closed"],
    }

    def ledger_for(self, path: list[str]) -> tuple[GateCore, list[dict]]:
        core = GateCore(T, clock=Clock())
        core.run_begin("b", "r1", T)
        run_one(core, "r1", "tok", path)
        core.run_end("e", "r1")
        got = read_ledger(lambda after, upto: core.ledger("r1", after, 200, upto))
        self.assertEqual(verify_ledger(got, boot=core.boot), [])
        return core, got.events

    def test_valid_branches(self) -> None:
        for name, path in self.BRANCHES.items():
            with self.subTest(name):
                self.ledger_for(path)

    def test_model_rejects_impossible_transitions(self) -> None:
        core = GateCore(T, clock=Clock())
        core.run_begin("b", "r1", T)
        core.permit("o", "r1", 0, "GET", "/p", sha("tok"))
        pid = core.admit("tok", "GET", URL)
        before = len(core.events)
        for call in (lambda: core.response(pid, 200), lambda: core.request_sent(pid), lambda: core.closed(pid, "x")):
            with self.assertRaises(GateError) as cm:
                call()
            self.assertEqual(cm.exception.reason, "bad-transition")
        core.connected(pid)
        for call in (lambda: core.connected(pid), lambda: core.connect_failed(pid, "refused"),
                     lambda: core.response(pid, 200)):
            with self.assertRaises(GateError):
                call()
        core.closed(pid, "complete")
        with self.assertRaises(GateError):
            core.closed(pid, "complete")
        self.assertEqual(len(core.events), before + 2)  # только connect и closed
        self.assertEqual(core.state()["run_state"], "OPEN")
        self.assertEqual(core.runs["r1"]["inflight"], 0)

    def test_tampered_chains_rejected(self) -> None:
        core, good = self.ledger_for(self.BRANCHES["полный обмен"])
        b = core.boot
        idx = {e["ev"]: i for i, e in enumerate(good)}

        def renum(evs: list[dict]) -> list[dict]:  # перенумерация: rseq/seq сами по себе корректны
            return [dict(e, rseq=i + 1, seq=i + 1) for i, e in enumerate(evs)]

        def check(evs: list[dict]) -> list[str]:
            evs = renum(evs)
            rc = next((e["rseq"] for e in evs if e["ev"] == "run-closed"), None)
            return verify_ledger(LedgerRead(evs, {b}, True, rc, [], False), boot=b)

        def swap(i: int, j: int) -> list[dict]:
            evs = list(good)
            evs[i], evs[j] = evs[j], evs[i]
            return evs

        def dup(i: int) -> list[dict]:
            return good[: i + 1] + [good[i]] + good[i + 1:]

        def drop(i: int) -> list[dict]:
            return good[:i] + good[i + 1:]

        cases = {
            "response раньше request-sent": swap(idx["upstream-request-sent"], idx["upstream-response"]),
            "connect раньше admit": swap(idx["admit"], idx["upstream-connect"]),
            "повтор upstream-connect": dup(idx["upstream-connect"]),
            "повтор upstream-closed": dup(idx["upstream-closed"]),
            "повтор admit": dup(idx["admit"]),
            "повтор permit": dup(idx["permit"]),
            "пропуск upstream-connect": drop(idx["upstream-connect"]),
            "пропуск upstream-closed (цепочка открыта)": drop(idx["upstream-closed"]),
            "connect-failed после connect": good[: idx["upstream-connect"] + 1]
            + [dict(good[idx["upstream-connect"]], ev="upstream-connect-failed", cls="refused")]
            + good[idx["upstream-connect"] + 1:],
            "событие чужого разрешения": [dict(e, permit_id="p99") if e["ev"] == "upstream-response" else e
                                          for e in good],
            "событие без permit_id": [{k: v for k, v in e.items() if k != "permit_id"}
                                      if e["ev"] == "upstream-request-sent" else e for e in good],
        }
        for name, evs in cases.items():
            with self.subTest(name):
                self.assertNotEqual(check(evs), [])

    def test_repeat_deny_reason_must_match_phase(self) -> None:
        core = GateCore(T, clock=Clock())
        core.run_begin("b", "r1", T)
        run_one(core, "r1", "tok", ["connect", "sent", "response", "closed"])
        exchange(core, Stand(), "tok")  # permit-used
        core.run_end("e", "r1")
        got = read_ledger(lambda after, upto: core.ledger("r1", after, 200, upto))
        self.assertEqual(verify_ledger(got, boot=core.boot), [])
        wrong = [dict(e, why="permit-expired") if e["ev"] == "deny" else e for e in got.events]
        self.assertTrue(any(p.startswith("deny-repeat") for p in verify_ledger(got._replace(events=wrong),
                                                                                boot=core.boot)))


class PagesTailTest(unittest.TestCase):
    """GATE-04b/c: согласованность страниц, `closed_by` агрегатов, хвост после CLOSED."""

    def setUp(self) -> None:
        self.core = GateCore(T, clock=Clock(), max_deny_events=2)
        self.core.run_begin("b", "r1", T)
        tok = "tok"
        run_one(self.core, "r1", tok, ["connect", "sent", "response", "closed"])
        for _ in range(10):
            exchange(self.core, Stand(), tok)
        run_one(self.core, "r1", "tok2", ["failed"])
        self.core.run_end("e", "r1")
        for _ in range(5):
            exchange(self.core, Stand(), tok)  # хвост: отказы после CLOSED

    def read(self, fetch=None, limit: int = 4) -> LedgerRead:
        return read_ledger(fetch or (lambda after, upto: self.core.ledger("r1", after, limit, upto)))

    def test_good_and_repeatable(self) -> None:
        a, b = self.read(limit=3), self.read(limit=3)
        self.assertEqual(verify_ledger(a, boot=self.core.boot), [])
        self.assertEqual(a, b)  # повтор полного чтения после CLOSED — те же данные
        page = self.core.ledger("r1", 4, 4)
        self.assertEqual(self.core.ledger("r1", 4, 4)["events"], page["events"])
        self.assertEqual(page["rseq_closed"], a.rseq_closed)
        self.assertEqual(a.events[a.rseq_closed - 1]["ev"], "run-closed")

    def test_inconsistent_pages_rejected(self) -> None:
        def tamper(mut):
            def fetch(after: int, upto: int | None) -> dict:
                page = self.core.ledger("r1", after, 4, upto)
                return mut(after, page) or page
            return verify_ledger(self.read(fetch), boot=self.core.boot)

        cases = {
            "next неверен": lambda a, p: dict(p, next=p["next"] + 1) if a == 0 else None,
            "total меньше next": lambda a, p: dict(p, total=p["next"] - 1) if a == 4 else None,
            "rseq_closed различается": lambda a, p: dict(p, rseq_closed=(p["rseq_closed"] or 0) + 1) if a == 8 else None,
            "final снят": lambda a, p: dict(p, final=False) if a == 8 else None,
            "страница с пропуском rseq": lambda a, p: dict(p, events=p["events"][1:]) if a == 4 else None,
            "страница повторяет предыдущую": lambda a, p: dict(p, events=self.core.ledger("r1", 0, 4)["events"])
            if a == 4 else None,
            "сбой учёта": lambda a, p: dict(p, broken=True) if a == 0 else None,
        }
        for name, mut in cases.items():
            with self.subTest(name):
                self.assertNotEqual(tamper(mut), [])

    def test_aggregate_closed_by(self) -> None:
        got = self.read()
        i = next(i for i, e in enumerate(got.events) if e["ev"] == "deny-aggregate")
        agg = got.events[i]
        self.assertEqual(agg["closed_by"], agg["rseq"] + 1)
        self.assertEqual(got.events[agg["closed_by"] - 1]["ev"], "permit")  # закрыт следующим событием иного вида

        def with_agg(**kw: object) -> list[str]:
            evs = [dict(e, **kw) if j == i else e for j, e in enumerate(got.events)]
            return verify_ledger(got._replace(events=evs), boot=self.core.boot)

        self.assertNotEqual(with_agg(closed_by=agg["rseq"] + 2), [])  # не следующее событие
        self.assertNotEqual(with_agg(closed_by=10_000), [])  # несуществующее событие
        self.assertNotEqual(with_agg(open=True, closed_by=None), [])
        # закрывающее событие — повторяемый отказ: агрегат им не закрывается
        evs = list(got.events)
        evs[i + 1] = dict(evs[i + 1], ev="deny", transition=False, why="permit-used")
        self.assertNotEqual(verify_ledger(got._replace(events=evs), boot=self.core.boot), [])

    def test_tail_only_repeatable(self) -> None:
        got = self.read()
        n = got.rseq_closed
        tail = got.events[n:]
        self.assertTrue(tail and all(e["ev"] in ("deny", "deny-aggregate") for e in tail))
        last = got.events[-1]
        extra = dict(got.events[1], rseq=last["rseq"] + 1, seq=last["seq"] + 1)  # permit после run-closed
        for ev in ("permit", "admit", "upstream-connect", "revoke", "run-end"):
            with self.subTest(ev):
                bad = got.events + [dict(extra, ev=ev)]
                problems = verify_ledger(got._replace(events=bad), boot=self.core.boot)
                want = "run-end/closed" if ev == "run-end" else "tail-event"  # второй run-end — раньше
                self.assertTrue(any(p.startswith(want) for p in problems), problems)
        # хвостовой агрегат — только последний и открытый
        agg = next(e for e in tail if e["ev"] == "deny-aggregate")
        closed_agg = [dict(e, open=False, closed_by=e["rseq"] + 1) if e is agg else e for e in got.events]
        self.assertNotEqual(verify_ledger(got._replace(events=closed_agg), boot=self.core.boot), [])
        # диапазон доказательства неизменен при росте хвоста
        for _ in range(100):
            exchange(self.core, Stand(), "tok")
        again = self.read()
        self.assertEqual(again.events[:n], got.events[:n])
        self.assertEqual(verify_ledger(again, boot=self.core.boot), [])


class ReachabilityTest(unittest.TestCase):
    """Резерв STEP_EVENTS: перебор всех достижимых последовательностей операций над одним разрешением и
    конкурентные гонки revoke/expire/run-end/admit."""

    OPS = ("admit", "admit_bad", "revoke", "end", "tick", "connect", "failed", "sent", "response", "closed")

    @staticmethod
    def replay(seq: tuple[str, ...]) -> GateCore | None:
        clock = Clock()
        core = GateCore(T, clock=clock)
        core.run_begin("b", "r1", T)
        core.permit("o", "r1", 0, "GET", "/p", sha("tok"))
        for n, op in enumerate(seq):
            try:
                if op == "admit":
                    core.admit("tok", "GET", URL)
                elif op == "admit_bad":
                    core.admit("tok", "GET", URL + "x")
                elif op == "revoke":
                    core.revoke(f"v{n}", "r1", "p1")
                elif op == "end":
                    core.run_end(f"e{n}", "r1")
                elif op == "tick":
                    clock.t += gatecore.TTL_PERMIT_S + 1
                    with core.lock:
                        core._expire()
                else:
                    {"connect": core.connected, "sent": core.request_sent, "closed": lambda p: core.closed(p, "x"),
                     "failed": lambda p: core.connect_failed(p, "refused"),
                     "response": lambda p: core.response(p, 200)}[op]("p1")
            except GateError:
                if op in ("admit", "admit_bad"):
                    continue  # отказ допуска — допустимое наблюдаемое событие (повторяемый или переход)
                return None  # недопустимый вызов: модель его отклонила, ветвь не порождает состояний
        return core

    @staticmethod
    def chain(core: GateCore) -> tuple[str, ...]:
        return tuple(e["ev"] + ("" if e["ev"] != "deny" else ("!" if e["transition"] else "~"))
                     for e in core.events if e.get("permit_id") == "p1")

    def test_exhaustive_step_reserve(self) -> None:
        seen: dict[tuple, tuple[str, ...]] = {}
        frontier: list[tuple[str, ...]] = [()]
        worst = 0
        while frontier:
            nxt = []
            for seq in frontier:
                for op in self.OPS:
                    cand = (*seq, op)
                    core = self.replay(cand)
                    if core is None:
                        continue
                    mand = [k for k in self.chain(core) if k != "deny~"]
                    key = (tuple(mand), "deny~" in self.chain(core), core.runs["r1"]["state"],
                           core.permits["p1"]["phase"])
                    if key in seen:
                        continue
                    seen[key] = cand
                    worst = max(worst, len(mand))
                    self.assertLessEqual(len(mand), gatecore.STEP_EVENTS, cand)
                    self.assertFalse(core.runs["r1"]["broken"], cand)
                    nxt.append(cand)
            frontier = nxt
        # Каждое достижимое состояние, доведённое до CLOSED, даёт полный учёт.
        for cand in seen.values():
            core = self.replay(cand)
            assert core is not None
            ph = core.permits["p1"]["phase"]
            if ph == "admitted":
                core.connect_failed("p1", "refused")
            elif ph in ("connected", "sent", "responded"):
                core.closed("p1", "x")
            core.run_end("fin", "r1")
            got = read_ledger(lambda after, upto, c=core: c.ledger("r1", after, 5, upto))
            self.assertEqual(verify_ledger(got, boot=core.boot), [], cand)
        self.assertEqual(worst, 6)  # permit, admit, connect, request-sent, response, closed
        print(f"\n  достижимых состояний: {len(seen)}; наибольшая цепочка: {worst} ≤ STEP_EVENTS = "
              f"{gatecore.STEP_EVENTS}", file=sys.stderr)

    def test_concurrent_revoke_expire_end_admit(self) -> None:
        rnd = random.Random(7)
        for it in range(300):
            clock, stand = Clock(), Stand()
            core = GateCore(T, clock=clock)
            core.run_begin("b", "r1", T)
            core.permit("o", "r1", 0, "GET", "/p", sha("tok"))
            barrier = threading.Barrier(4)

            def data(core: GateCore = core, stand: Stand = stand, barrier: threading.Barrier = barrier) -> None:
                barrier.wait()
                exchange(core, stand, "tok")
                exchange(core, stand, "tok")

            def rev(core: GateCore = core, barrier: threading.Barrier = barrier) -> None:
                barrier.wait()
                core.revoke("v", "r1", "p1")

            def end(core: GateCore = core, barrier: threading.Barrier = barrier) -> None:
                barrier.wait()
                core.run_end("e", "r1")

            def tick(core: GateCore = core, clock: Clock = clock, barrier: threading.Barrier = barrier) -> None:
                barrier.wait()
                with core.lock:
                    clock.t += gatecore.TTL_PERMIT_S + 1
                    core._expire()

            ths = [threading.Thread(target=f) for f in (data, rev, end, tick)]
            rnd.shuffle(ths)
            for th in ths:
                th.start()
            for th in ths:
                th.join(5)
            core.run_end("e2", "r1")
            self.assertEqual(core.state()["run_state"], "CLOSED", it)
            mand = [k for k in self.chain(core) if k != "deny~"]
            self.assertLessEqual(len(mand), 6, mand)
            self.assertLessEqual(stand.connects, 1)
            got = read_ledger(lambda after, upto, c=core: c.ledger("r1", after, 4, upto))
            self.assertEqual(verify_ledger(got, boot=core.boot), [], it)


class PaginationTest(unittest.TestCase):
    """GATE-04d: конец чтения только при `next == bound`; фиксированная граница; рост хвоста; негативы.
    GATE-04e: неизменность диапазона доказательства при конкурентных отказах и чтении."""

    def setUp(self) -> None:
        self.core = GateCore(T, clock=Clock(), max_deny_events=2)
        self.core.run_begin("b", "r1", T)
        run_one(self.core, "r1", "tok", ["connect", "sent", "response", "closed"])
        for _ in range(10):
            exchange(self.core, Stand(), "tok")  # 2 отдельных отказа + агрегат в диапазоне доказательства
        run_one(self.core, "r1", "tok2", ["failed"])
        self.core.run_end("e", "r1")
        for _ in range(5):
            exchange(self.core, Stand(), "tok")  # хвост: открытый агрегат
        self.ref = read_ledger(self.fetch(3))
        self.assertEqual(verify_ledger(self.ref, boot=self.core.boot), [])
        self.n = self.ref.rseq_closed

    def fetch(self, limit: int, mut=None):
        def f(after: int, upto: int | None) -> dict:
            page = self.core.ledger("r1", after, limit, upto)
            return (mut(after, upto, page) if mut else None) or page
        return f

    def judge(self, mut, limit: int = 3) -> list[str]:
        problems = verify_ledger(read_ledger(self.fetch(limit, mut)), boot=self.core.boot)
        self.assertEqual(outcome(problems, sent_with_permit=True), "UNPROVEN" if problems else "COMPLETED")
        return problems

    def test_bounded_read_ignores_tail_growth(self) -> None:
        def grow(after: int, upto: int | None, page: dict) -> None:
            for _ in range(7):
                exchange(self.core, Stand(), "tok")  # хвост растёт между страницами
        got = read_ledger(self.fetch(2, grow))
        self.assertEqual(verify_ledger(got, boot=self.core.boot), [])
        self.assertEqual(got.events[: self.n], self.ref.events[: self.n])
        a = self.core.ledger("r1", 3, 2, self.n)
        tail_a = self.core.ledger("r1", self.n, 200)["events"][-1]
        for _ in range(20):
            exchange(self.core, Stand(), "tok")
        b = self.core.ledger("r1", 3, 2, self.n)
        self.assertEqual(a["events"], b["events"])  # повтор страницы с той же границей идентичен
        self.assertEqual((a["next"], a["bound"]), (b["next"], b["bound"]))
        tail_b = self.core.ledger("r1", self.n, 200)["events"][-1]
        self.assertEqual(tail_b["ev"], "deny-aggregate")
        self.assertEqual(tail_b["count"], tail_a["count"] + 20)  # хвостовой агрегат изменяем и вне диапазона
        self.assertTrue(tail_b["open"])

    def test_premature_empty_page(self) -> None:
        def empty(after: int, upto: int | None, page: dict) -> dict | None:
            return dict(page, events=[], next=after) if after == 3 and upto == self.n else None
        self.assertTrue(any(p.startswith("page-empty") for p in self.judge(empty)))

    def test_total_or_bound_changes(self) -> None:
        def bound_shift(after: int, upto: int | None, page: dict) -> dict | None:
            return dict(page, bound=page["bound"] + 1) if after == 3 and upto == self.n else None
        self.assertTrue(any(p.startswith("page-bound") for p in self.judge(bound_shift)))

        def total_drop(after: int, upto: int | None, page: dict) -> dict | None:
            return dict(page, total=self.n - 1) if after == 3 and upto == self.n else None
        self.assertTrue(any(p.startswith("page-total") for p in self.judge(total_drop)))

        def unbounded(after: int, upto: int | None, page: dict) -> dict:  # граница проигнорирована
            for _ in range(3):
                exchange(self.core, Stand(), "tok")
            return self.core.ledger("r1", after, 3)
        self.assertNotEqual(self.judge(unbounded), [])

    def test_lost_page(self) -> None:
        def skip(after: int, upto: int | None, page: dict) -> dict | None:
            return self.core.ledger("r1", after + 3, 3, upto) if after == 3 and upto == self.n else None
        self.assertTrue(any(p.startswith("page-") for p in self.judge(skip)))

    def test_run_closed_correct_but_tail_unread(self) -> None:
        def tail_empty(after: int, upto: int | None, page: dict) -> dict | None:
            return dict(page, events=[], next=after) if after >= self.n and upto is not None else None
        problems = self.judge(tail_empty)
        self.assertTrue(any(p.startswith("tail-page-empty") for p in problems), problems)

        def tail_short(after: int, upto: int | None, page: dict) -> dict | None:
            return dict(page, bound=self.n - 1) if after == self.n and upto is None else None
        self.assertIn("tail-bound", self.judge(tail_short))

    def test_proof_range_immutable_under_concurrent_denies(self) -> None:
        ref_proof = self.ref.events[: self.n]
        aggs = [e for e in ref_proof if e["ev"] == "deny-aggregate"]
        self.assertTrue(aggs and all(a["open"] is False for a in aggs))
        stop = threading.Event()

        def spam() -> None:
            while not stop.is_set():
                exchange(self.core, Stand(), "tok")
                exchange(self.core, Stand(), "tok2")

        ths = [threading.Thread(target=spam) for _ in range(4)]
        for t in ths:
            t.start()
        try:
            for k in range(60):
                got = read_ledger(self.fetch(1 + k % 5))
                self.assertEqual(verify_ledger(got, boot=self.core.boot), [], k)
                self.assertEqual(got.rseq_closed, self.n)
                self.assertEqual(got.events[: self.n], ref_proof, k)  # count/why/open/closed_by не меняются
                tail = got.events[self.n:]
                open_aggs = [e for e in tail if e["ev"] == "deny-aggregate"]
                self.assertTrue(all(e["rseq"] > self.n for e in open_aggs))
                self.assertTrue(all(e["open"] for e in open_aggs))
                # неоднозначная пагинация в тех же условиях — не COMPLETED
                bad = read_ledger(lambda after, upto: self.core.ledger("r1", after, 2))
                problems = verify_ledger(bad, boot=self.core.boot)  # граница не соблюдена сервером
                self.assertNotEqual(problems, [])
                self.assertEqual(outcome(problems, sent_with_permit=True), "UNPROVEN")
        finally:
            stop.set()
            for t in ths:
                t.join()
        self.assertGreater(self.core.state()["deny_total"], self.ref.events[self.n - 1]["deny_total"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
