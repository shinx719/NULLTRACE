"""Проверка gray_boundary.py: запрос, начатый после остановки, не принимается за начатый раньше."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gray_boundary as gb

STANDS = Path(__file__).resolve().parents[1] / "stands"
FULL = ("admit", "upstream-connect", "upstream-request-sent", "upstream-response")


class Ledger:
    def __init__(self) -> None:
        self.events: list[dict[str, Any]] = []
        self.n = 0

    def add(self, ev: str, **kw: Any) -> None:
        self.events.append({"seq": len(self.events) + 1, "ev": ev, **kw})

    def permit(self, method: str, path: str) -> str:
        self.n += 1
        pid = f"p{self.n}"
        self.add("permit", permit_id=pid, method=method, path_sha256=gb._sha(path))
        return pid

    def request(self, method: str, path: str, kinds: tuple[str, ...] = FULL) -> str:
        pid = self.permit(method, path)
        for ev in kinds:
            self.add(ev, permit_id=pid)
        if kinds == FULL:
            self.add("upstream-closed", permit_id=pid)
        return pid


class BoundaryTest(unittest.TestCase):
    def setUp(self) -> None:
        self.ledger = Ledger()

    def held(self, stand: str) -> tuple[dict[str, Any], list[dict[str, Any]], str]:
        """Вход, проверка и один начатый маршрут; возвращает манифест, снимок и разрешение."""
        m = json.loads((STANDS / stand / "manifest.json").read_text(encoding="utf-8"))
        self.ledger = Ledger()
        self.ledger.add("run-begin")
        self.ledger.request("POST", m["auth"]["login"]["path"])
        self.ledger.request("GET", m["auth"]["verify"]["path"])
        pid = self.ledger.request("GET", m["routes"][0]["path_template"], FULL[:3])
        return m, list(self.ledger.events), pid

    def finish(self, pid: str, *, answered: bool = True) -> None:
        if answered:
            self.ledger.add("upstream-response", permit_id=pid)
        self.ledger.add("upstream-closed", permit_id=pid)

    def verify(self, m: dict[str, Any], before: Any, kind: str, stand: list[str]) -> str:
        closing = ("POST /out 302", "GET /check 403")
        return gb.verify(before, self.ledger.events, m, kind, closing, stand)

    def close_session(self, m: dict[str, Any]) -> None:
        self.ledger.request("POST", m["auth"]["logout"]["path"])
        self.ledger.request("GET", m["auth"]["post_logout_verify"]["path"])

    def test_begun_exchange_is_accepted(self) -> None:
        for stand in ("catalog", "helpdesk"):
            with self.subTest(stand=stand):
                m, before, pid = self.held(stand)
                line = f"GET {m['routes'][0]['path_template']} 200"
                self.finish(pid)
                self.assertIn("новых запросов 0", self.verify(m, before, "revoke", [line]))
                self.close_session(m)
                closing = ["POST /out 302", "GET /check 403"]
                self.assertIn(
                    "новых запросов 2", self.verify(m, before, "cancel", [line, *closing])
                )

    def test_aborted_begun_exchange(self) -> None:
        m, before, pid = self.held("catalog")
        self.finish(pid, answered=False)
        self.verify(m, before, "revoke", [])
        self.verify(m, before, "revoke", ["GET / 200"])

    def test_single_new_route_is_not_taken_for_begun(self) -> None:
        """Одна строка маршрута после остановки: прежний счётчик её принимал."""
        for stand in ("catalog", "helpdesk"):
            for kind in ("revoke", "cancel"):
                with self.subTest(stand=stand, kind=kind):
                    m, before, pid = self.held(stand)
                    self.finish(pid, answered=False)
                    route = m["routes"][1]
                    self.ledger.request(route["method"], route["path_template"])
                    lines = [f"{route['method']} {route['path_template']} 200"]
                    if kind == "cancel":
                        self.close_session(m)
                        lines += ["POST /out 302", "GET /check 403"]
                    with self.assertRaisesRegex(gb.BoundaryError, "новых запросов"):
                        self.verify(m, before, kind, lines)

    def test_logout_after_revoke_is_rejected(self) -> None:
        m, before, pid = self.held("catalog")
        self.finish(pid)
        self.ledger.request("POST", m["auth"]["logout"]["path"])
        with self.assertRaises(gb.BoundaryError):
            self.verify(m, before, "revoke", ["GET / 200", "POST /out 302"])

    def test_stand_log_disagrees(self) -> None:
        m, before, pid = self.held("catalog")
        self.finish(pid)
        for lines in ([], ["GET /about 200"], ["GET / 200", "GET /about 200"]):
            with self.subTest(lines=lines), self.assertRaises(gb.BoundaryError):
                self.verify(m, before, "revoke", lines)

    def test_snapshot_without_begun_exchange(self) -> None:
        _, before, _ = self.held("catalog")
        for cut in (before[:-4], before[:-3], before[:-1], []):  # нет обмена; только разрешение; …
            with self.subTest(events=len(cut)), self.assertRaises((gb.BoundaryError, IndexError)):
                gb.open_exchange(cut)
        self.ledger.add("upstream-response", permit_id="p3")
        with self.assertRaises(gb.BoundaryError):
            gb.open_exchange(self.ledger.events)

    def test_foreign_snapshot(self) -> None:
        m, before, pid = self.held("catalog")
        self.finish(pid)
        before[0] = {**before[0], "run_id": "other"}
        with self.assertRaises(gb.BoundaryError):
            self.verify(m, before, "revoke", ["GET / 200"])

    def test_cancel_requires_logout_and_control(self) -> None:
        m, before, pid = self.held("catalog")
        self.finish(pid)
        with self.assertRaises(gb.BoundaryError):
            self.verify(m, before, "cancel", ["GET / 200"])


if __name__ == "__main__":
    unittest.main()
