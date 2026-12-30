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

    def add_bytes(self, name: str, content: bytes) -> None:
        (self.root / name).write_bytes(content)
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
        self.add("docs/list.md", "[ссылка] web-site/1, web-permit/1")
        self.add("code.py", '{"schema": "web-site/1", "host": HOST}')
        self.add("empty.txt", "")
        self.add("site.txt", manifest())
        self.add_bytes("image.png", b"\x89PNG\r\n\x00\xff\xfe{web-site/1")
        self.assertEqual(self.run_guard(), (0, "проверено файлов: 8, отклонено: 0\n"))

    def test_real_host_is_refused_and_not_printed(self) -> None:
        for host in ("example.com", "test.example.com", "shop.test.", "192.0.2.1"):
            with self.subTest(host=host):
                self.assertNotIn(host, self.assert_refused("a.json", manifest(host)))

    def test_extension_nesting_and_escaping_do_not_hide(self) -> None:
        """Каждое сочетание расширения, вложенности и экранирования ключа и значения."""
        permit = {"schema": "web-permit/1", "permit_id": "x"}
        for doc in (manifest("example.com"), permit):
            for nested in (False, True):
                plain = json.dumps({"x": [{"y": doc}]} if nested else doc)
                for text in (
                    plain,
                    plain.replace("/1", "\\/1"),
                    plain.replace("/1", "\\u002f1"),
                    plain.replace('"web-', '"\\u0077eb-').replace('"schema"', '"\\u0073chema"'),
                ):
                    for name in ("a.json", "a.JSON", "notes.txt", "data.yaml", "noext"):
                        with self.subTest(schema=doc["schema"], nested=nested, name=name):
                            reason = site_guard.problem(name, text.encode())
                            self.assertIsNotNone(reason)
                            self.assertNotIn("example.com", str(reason))
        escaped = json.dumps({"x": [manifest("example.com")]}).replace("/1", "\\u002f1")
        self.assertNotIn("example.com", self.assert_refused("notes.txt", escaped))

    def test_encodings_and_document_sequence_do_not_hide(self) -> None:
        real, fine = json.dumps(manifest("example.com")), json.dumps(manifest())
        for encoding in ("utf-8-sig", "utf-16", "utf-16-le", "utf-32"):
            self.assertIsNotNone(site_guard.problem("a.txt", real.encode(encoding)), encoding)
            self.assertIsNone(site_guard.problem("a.txt", fine.encode(encoding)), encoding)
        for text in (f"{{}}\n{real}\n", f"{fine}\n{real}", f"1 {real}", f"{real} хвост"):
            self.assertIsNotNone(site_guard.problem("a.jsonl", text.encode()))

    def test_search_is_complete_or_refused(self) -> None:
        many = [0] * 200_000  # больше прежнего предела обхода
        for doc in (manifest("example.com"), {"schema": "web-permit/1"}):
            text = json.dumps([doc, many, doc])
            self.assertIsNotNone(site_guard.problem("a.txt", text.encode()))
        self.assertIsNone(site_guard.problem("a.txt", json.dumps([manifest(), many]).encode()))
        long_number = json.dumps({**manifest("example.com"), "n": 1}).replace(
            "1}", "1" * 5000 + "}"
        )
        self.assertIsNotNone(site_guard.problem("a.txt", long_number.encode()))
        deep = b"[" * 200_000 + b"]" * 200_000
        for name in ("a.txt", "a.json"):
            self.assertEqual(site_guard.problem(name, deep), "JSON не проверен целиком")
        limit = site_guard.MAX_JSON_BYTES
        self.assertIsNone(site_guard.problem("a.txt", b"[]".ljust(limit)))
        self.assertIsNotNone(site_guard.problem("a.txt", b"[]".ljust(limit + 1)))
        self.assertIsNone(site_guard.problem("a.bin", b"x" * (limit + 1)))

    def test_broken_json_file_is_refused(self) -> None:
        for data in (b"{", b"", b'{"a": 1} x', b'{"a": "\xff"}'):
            expected = None if data == b"" else "JSON не проверен целиком"
            self.assertEqual(site_guard.problem("a.json", data), expected)
            self.assertIsNone(site_guard.problem("a.txt", data))

    def test_duplicate_key_is_refused(self) -> None:
        text = json.dumps(manifest()).replace('"host"', '"host": "example.com", "host"')
        first = json.dumps({"schema": "web-permit/1"})[:-1] + ', "schema": "other"}'
        for name in ("dup.json", "dup.txt"):
            self.assertIsNotNone(site_guard.problem(name, text.encode()))
            self.assertIsNotNone(site_guard.problem(name, first.encode()))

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
