"""Тесты модели шлюза `gatecore.py` (AG-03, AG-05, GATE-01, TTL_permit = 5 с). Только стандартная библиотека; сети нет.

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

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gatecore
from gatecore import GateCore, GateError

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
            self.assertTrue(set(late) <= {"deny"}, late)  # после CLOSED — только отказы, без допусков и соединений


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
        self.assertEqual(e1["seq_end"], e2["seq_end"])
        self.assertEqual(e2["run_state"], "CLOSED")
        self.assertEqual(self.core.run_end("o5", "r1")["seq_end"], e1["seq_end"])  # новый op_id — тот же итог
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
        self.assertEqual(cm.exception.reason, "run-unknown")  # после OP_TTL_S — 404, не новое разрешение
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
        self.assertEqual(cm.exception.reason, "run-unknown")  # не новое разрешение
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
        self.assertLessEqual(peak["events"], 2 * 40 + gatecore.MAX_UNBOUND)
        self.assertLess(grown, 256 * 1024, f"рост памяти за 500 прогонов: {grown} Б")

    def test_limits_fail_closed(self) -> None:
        clock = Clock()
        core = GateCore(T, clock=clock)
        core.run_begin("b", "r1", T)
        for k in range(gatecore.MAX_STEPS):
            core.permit(f"p{k}", "r1", k, "GET", "/p", sha(f"t{k}"))
            core.revoke(f"v{k}", "r1", f"p{k + 1}")
        with self.assertRaises(GateError) as cm:
            core.permit("px", "r1", 999, "GET", "/p", sha("tx"))
        self.assertIn(cm.exception.reason, ("steps-limit", "op-limit"))
        for _ in range(gatecore.MAX_DENY_EVENTS + 50):  # повтор израсходованного/отозванного токена
            exchange(core, Stand(), "t0")
        st = core.state()
        self.assertEqual(st["deny_suppressed"], 50)
        before = len(core.events)
        for _ in range(gatecore.MAX_UNBOUND * 3):
            exchange(core, Stand(), "nope")
        self.assertLessEqual(len(core.events) - before, gatecore.MAX_UNBOUND)
        self.assertEqual(core.state()["unbound_denies"], gatecore.MAX_UNBOUND * 3)
        # предел хранимых прогонов: досрочно кэш не стирается, run/begin отклоняется
        core2 = GateCore(T, clock=clock)
        for n in range(gatecore.MAX_RUNS):
            core2.run_begin(f"b{n}", f"q{n}", T)
            core2.run_end(f"e{n}", f"q{n}")
        with self.assertRaises(GateError) as cm:
            core2.run_begin("bx", "qx", T)
        self.assertEqual(cm.exception.reason, "runs-limit")
        clock.t += gatecore.OP_TTL_S + 1
        core2.run_begin("bx", "qx", T)


if __name__ == "__main__":
    unittest.main(verbosity=2)
