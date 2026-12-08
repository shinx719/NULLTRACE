"""Тесты area_inspect: порядок запуска web-zap и executor, перезапуски, образ (T-028 §19.1).

python3 web/scripts/test_area_inspect.py — без Docker (синтетические ответы docker inspect).
"""

from __future__ import annotations

import unittest
from typing import Any

from area_inspect import ZAP_IMAGE, started_ns, zap_problems


def box(started: str, restarts: Any = 0, image: str = ZAP_IMAGE) -> dict[str, Any]:
    return {"RestartCount": restarts, "Config": {"Image": image}, "State": {"StartedAt": started}}


def roles(ex: str, zap: str, **zap_kw: Any) -> dict[str, list[dict[str, Any]]]:
    return {
        "stand": [box("2026-12-08T10:00:00Z", image="nulltrace-stand-catalog:v02dev")],
        "executor": [box(ex, image="nulltrace-web-executor:v02dev")],
        "zap": [box(zap, **zap_kw)],
    }


class StartedNsTest(unittest.TestCase):
    def test_fraction_is_numeric_not_lexicographic(self) -> None:
        a, b = started_ns("2026-12-08T10:00:05.1Z"), started_ns("2026-12-08T10:00:05.12Z")
        assert a is not None and b is not None
        self.assertLess(a, b)  # строки сравнились бы наоборот
        self.assertEqual(b - a, 20_000_000)

    def test_whole_seconds_and_nanoseconds(self) -> None:
        a, b = started_ns("2026-12-08T10:00:05Z"), started_ns("2026-12-08T10:00:05.000000001Z")
        assert a is not None and b is not None
        self.assertEqual(b - a, 1)

    def test_invalid(self) -> None:
        too_precise = "2026-12-08T10:00:05.1234567890Z"
        for value in ("", None, "0001-01-01", "2026-12-08T10:00:05+00:00", too_precise):
            with self.subTest(value=value):
                self.assertIsNone(started_ns(value))


class ZapProblemsTest(unittest.TestCase):
    def test_zap_after_executor_ok(self) -> None:
        found = zap_problems(roles("2026-12-08T10:00:05.9Z", "2026-12-08T10:00:06.05Z"))
        self.assertEqual(found, [])

    def test_zap_before_or_same_time_refused(self) -> None:
        for zap in ("2026-12-08T10:00:05.1Z", "2026-12-08T10:00:05.12Z"):
            with self.subTest(zap=zap):
                found = zap_problems(roles("2026-12-08T10:00:05.12Z", zap))
                self.assertTrue(any("запущен не после executor" in p for p in found), found)

    def test_restart_count_refused(self) -> None:
        found = zap_problems(roles("2026-12-08T10:00:05Z", "2026-12-08T10:00:06Z", restarts=1))
        self.assertIn("участник zap: перезапускался (RestartCount 1)", found)
        found = zap_problems(roles("2026-12-08T10:00:05Z", "2026-12-08T10:00:06Z", restarts=None))
        self.assertTrue(any("перезапускался" in p for p in found), found)

    def test_wrong_image_refused(self) -> None:
        found = zap_problems(
            roles("2026-12-08T10:00:05Z", "2026-12-08T10:00:06Z", image="nulltrace-zap:dev")
        )
        self.assertIn(f"участник zap: образ не {ZAP_IMAGE}", found)

    def test_undetermined_start_refused(self) -> None:
        found = zap_problems(roles("0001-01-01T00:00:00", "2026-12-08T10:00:06Z"))
        self.assertIn("участники zap/executor: время запуска не определено", found)


if __name__ == "__main__":
    unittest.main()
