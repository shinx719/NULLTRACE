"""Синхронность `nulltrace_gate.verify` с эталоном `gatecore.py` модели (checkpoint службы).

`verify.py` — копия правил проверки учёта модели. Тест подаёт одинаковые журналы (полученные от
ядра службы,
целые и повреждённые) в `read_ledger`, `verify_ledger` и `outcome` обеих реализаций и требует
совпадения
результатов. Расхождение копии с эталоном — падение теста.
"""

from __future__ import annotations

import contextlib
import copy
import importlib.util
import unittest
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

from nulltrace_webcore import gateledger as verify

from nulltrace_gate.core import GateCore, GateError

MODEL = Path(__file__).resolve().parents[3] / "docs/research/evidence/T-028-zexp/gatecore.py"
_spec = importlib.util.spec_from_file_location("gatecore_reference", MODEL)
assert _spec is not None and _spec.loader is not None
ref = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ref)

TARGET = "10.0.0.10:8080"
Events = list[dict[str, Any]]


class Clock:
    def __init__(self) -> None:
        self.t = 0.0

    def __call__(self) -> float:
        return self.t


def op() -> str:
    return str(uuid.uuid4())


def tok(i: int) -> str:
    return f"{i:032x}"


def build(*, close: bool = True) -> tuple[GateCore, str]:
    """Прогон со всеми видами цепочек: О1, отказ по несовпадению, отзыв, истечение, connect-failed,
    незавершённый обмен (`finish`), агрегаты повторяемых отказов."""
    clk = Clock()
    g = GateCore(TARGET, clk, max_deny_events=3)
    g.run_begin(op(), "r1", TARGET)
    url = f"http://{TARGET}"

    def permit(step: int, path: str = "/a", method: str = "GET") -> str:
        t = tok(step)
        res = g.permit(op(), "r1", step, method, path, verify_sha(t))
        return str(res["permit_id"])

    p0 = permit(0)  # О1
    g.admit(tok(0), "GET", url + "/a", conn=1)
    g.connected(p0, conn=1, peer_mac="02:00:00:00:00:01")
    g.request_sent(p0, nbytes=40)
    g.response(p0, 200, framing="length:2")
    g.closed(p0, "complete", complete=True, bytes_up=60, bytes_down=60)
    for _ in range(6):  # повторы токена: отдельные события, затем агрегат
        with contextlib.suppress(GateError):  # ожидаемый отказ permit-used
            g.admit(tok(0), "GET", url + "/a")
    permit(1, "/b")  # отказ по несовпадению пути (переход DENIED)
    with contextlib.suppress(GateError):
        g.admit(tok(1), "GET", url + "/other")
    p2 = permit(2, "/c")
    g.revoke(op(), "r1", p2)
    permit(3, "/d")
    clk.t += 10  # истечение TTL
    p4 = permit(4, "/e")
    g.admit(tok(4), "GET", url + "/e")
    g.connect_failed(p4, "refused", synthetic=502)
    p5 = permit(5, "/f", "HEAD")
    g.admit(tok(5), "HEAD", url + "/f")
    g.connected(p5)
    g.request_sent(p5, nbytes=30)
    g.finish(p5, "upstream-error", bytes_up=10, bytes_down=0)
    for _ in range(5):
        g.unbound_deny()
    if close:
        g.run_end(op(), "r1")
    return g, g.boot


def verify_sha(t: str) -> str:
    import hashlib

    return hashlib.sha256(t.encode()).hexdigest()


def pages(g: GateCore, limit: int) -> Callable[[int, int | None], dict[str, Any]]:
    return lambda after, upto: g.ledger("r1", after, limit, upto)


def mutations(evs: Events) -> dict[str, Callable[[Events], object]]:
    """Повреждения журнала: удаление, перестановка, подмена полей, дубли, усечение."""
    n = len(evs)
    idx = {e["ev"]: i for i, e in reversed(list(enumerate(evs)))}

    def setf(i: int, k: str, v: Any) -> Callable[[Events], object]:
        return lambda x: x[i].__setitem__(k, v)

    def drop(i: int) -> Callable[[Events], object]:
        return lambda x: x.pop(i)

    m: dict[str, Callable[[Events], object]] = {
        "без изменений": lambda x: None,
        "удалено первое": lambda x: x.pop(0),
        "удалено последнее": lambda x: x.pop(),
        "удалено среднее": lambda x: x.pop(n // 2),
        "переставлены 2 и 3": lambda x: x.__setitem__(slice(2, 4), [x[3], x[2]]),
        "дубль события": lambda x: x.insert(5, copy.deepcopy(x[5])),
        "усечено вдвое": lambda x: x.__delitem__(slice(n // 2, None)),
        "иной boot": setf(3, "boot", "other"),
        "иной run_id": setf(4, "run_id", "r2"),
        "rseq сдвинут": setf(6, "rseq", 999),
        "seq назад": setf(7, "seq", 0),
    }
    for ev, i in idx.items():
        m[f"{ev}: удалено"] = drop(i)
        for field in ("why", "complete", "permit_id", "step", "status", "bytes_down", "count"):
            if field in evs[i]:
                v = evs[i][field]
                bad = (
                    (not v)
                    if isinstance(v, bool)
                    else (v + 1 if isinstance(v, int) else f"{v}-x" if v else "x")
                )
                m[f"{ev}.{field} изменён"] = setf(i, field, bad)
        m[f"{ev}: удалено поле ev"] = setf(i, "ev", None)
    return m


class VerifySyncTest(unittest.TestCase):
    def compare(self, evs: Events, boot: str, name: str) -> None:
        a = ref.verify_ledger(ref.snapshot(copy.deepcopy(evs), boot), boot=boot)
        b = verify.verify_ledger(verify.snapshot(copy.deepcopy(evs), boot), boot=boot)
        self.assertEqual(a, b, name)
        for sent in (True, False):
            self.assertEqual(
                ref.outcome(a, sent_with_permit=sent),
                verify.outcome(b, sent_with_permit=sent),
                name,
            )

    def test_snapshot_valid_and_corrupted(self) -> None:
        g, boot = build()
        evs = verify.read_ledger(pages(g, 200)).events
        self.assertEqual(verify.verify_ledger(verify.snapshot(evs, boot), boot=boot), [])
        found_problem = 0
        for name, mut in mutations(evs).items():
            with self.subTest(name):
                x = copy.deepcopy(evs)
                try:
                    mut(x)
                except (IndexError, KeyError):
                    continue
                self.compare(x, boot, name)
                found_problem += bool(verify.verify_ledger(verify.snapshot(x, boot), boot=boot))
        self.assertGreater(found_problem, 20)  # повреждения действительно обнаруживаются

    def test_paged_read_open_and_closed(self) -> None:
        for close in (True, False):
            g, boot = build(close=close)
            for limit in (1, 3, 7, 200):
                with self.subTest(close=close, limit=limit):
                    a = ref.read_ledger(pages(g, limit))
                    b = verify.read_ledger(pages(g, limit))
                    self.assertEqual(tuple(a), tuple(b))
                    self.assertEqual(
                        ref.verify_ledger(a, boot=boot), verify.verify_ledger(b, boot=boot)
                    )

    def test_paged_read_broken_fetch(self) -> None:
        g, boot = build()
        good = pages(g, 3)

        def variants() -> dict[str, Callable[[int, int | None], dict[str, Any]]]:
            def drop(after: int, upto: int | None) -> dict[str, Any]:
                p = copy.deepcopy(good(after, upto))
                if p["events"] and after == 6:
                    p["events"].pop()
                return p

            def other_boot(after: int, upto: int | None) -> dict[str, Any]:
                p = copy.deepcopy(good(after, upto))
                if after == 9:
                    p["boot"] = "other"
                return p

            def bound_moves(after: int, upto: int | None) -> dict[str, Any]:
                p = copy.deepcopy(good(after, upto))
                if after == 3:
                    p["bound"] = p.get("bound", 0) + 1
                return p

            return {"пропуск": drop, "иной boot": other_boot, "граница сдвинута": bound_moves}

        for name, fetch in variants().items():
            with self.subTest(name):
                outs: list[tuple[Any, ...]] = []
                for impl in (ref, verify):
                    try:
                        r = impl.read_ledger(fetch)
                        outs.append(("ok", tuple(r), impl.verify_ledger(r, boot=boot)))
                    except Exception as e:
                        outs.append(("error", type(e).__name__, str(e)))
                self.assertEqual(outs[0], outs[1], name)


if __name__ == "__main__":
    unittest.main()
