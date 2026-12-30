"""Тесты проверки отслеживаемых манифестов внешних сайтов (T-036, REQ-219).

Временные репозитории с вымышленными данными: рабочий репозиторий и его индекс не изменяются.
"""

from __future__ import annotations

import contextlib
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

import site_guard


def manifest(host: str = "shop.test") -> dict:
    return {
        "schema": "web-site/1",
        "site_id": "shop",
        "origin": {"scheme": "https", "host": host, "port": 443},
        "routes": [
            {
                "route_id": "home",
                "method": "GET",
                "path": "/",
                "read_only_ack": True,
                "expect_denied": False,
            }
        ],
        "limits": {
            "max_header_bytes": 16384,
            "max_body_bytes": 1048576,
            "max_run_bytes": 33554432,
            "connect_timeout_s": 5,
            "exchange_timeout_s": 15,
            "run_timeout_s": 900,
            "min_interval_s": 1,
        },
    }


class SiteGuardTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.git("init", "-q")

    def git(self, *args: str) -> None:
        subprocess.run(["git", "-C", str(self.root), *args], check=True, capture_output=True)

    def add(self, name: str, content: object) -> None:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        text = content if isinstance(content, str) else json.dumps(content)
        path.write_text(text, encoding="utf-8")
        self.git("add", "-f", name)

    def run_guard(self) -> tuple[int, str]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = site_guard.main([str(self.root)])
        return rc, out.getvalue()

    def assert_refused(self, name: str, content: object) -> str:
        self.add(name, content)
        rc, out = self.run_guard()
        self.assertEqual(rc, 1, out)
        self.assertIn(name, out)
        return out

    def test_synthetic_manifest_and_other_files_are_accepted(self) -> None:
        self.add("docs/example.json", manifest())
        self.add("docs/schema.json", {"properties": {"schema": {"const": "web-site/1"}}})
        self.add("docs/note.md", "Формат web-site/1 описан здесь.")
        self.add("broken.json", "{не json, но и формат не назван")
        self.assertEqual(self.run_guard(), (0, "проверено файлов: 4, отклонено: 0\n"))

    def test_real_host_is_refused_and_not_printed(self) -> None:
        for host in ("example.com", "test.example.com", "shop.test.", "192.0.2.1"):
            with self.subTest(host=host):
                self.assertNotIn(host, self.assert_refused("a.json", manifest(host)))

    def test_extension_and_nesting_do_not_hide(self) -> None:
        self.assert_refused("notes.txt", manifest("example.com"))
        self.git("rm", "-q", "--cached", "notes.txt")
        self.assert_refused("deep.json", {"x": [{"y": manifest("example.com")}]})
        self.git("rm", "-q", "--cached", "deep.json")
        escaped = json.dumps(manifest("example.com")).replace("web-site/1", "web-site\\u002f1")
        self.assert_refused("escaped.json", escaped)

    def test_duplicate_key_is_refused(self) -> None:
        text = json.dumps(manifest()).replace('"host"', '"host": "example.com", "host"')
        self.assert_refused("dup.json", text)

    def test_any_permit_is_refused(self) -> None:
        self.assert_refused("p.json", {"schema": "web-permit/1", "permit_id": "x"})

    def test_operator_directory_is_refused(self) -> None:
        self.assert_refused("web/.sites/readme.txt", "пусто")

    def test_index_is_checked_not_working_copy(self) -> None:
        self.add("a.json", manifest("example.com"))
        (self.root / "a.json").write_text(json.dumps(manifest()), encoding="utf-8")
        self.assertEqual(self.run_guard()[0], 1)

    def test_untracked_is_ignored_and_empty_index_is_refused(self) -> None:
        self.assertEqual(self.run_guard()[0], 1)
        (self.root / "local.json").write_text(json.dumps(manifest("example.com")), encoding="utf-8")
        self.add("a.txt", "x")
        self.assertEqual(self.run_guard()[0], 0)


if __name__ == "__main__":
    unittest.main()
