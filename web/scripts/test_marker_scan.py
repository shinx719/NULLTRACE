"""Проверка marker_scan.py: кодировки, положительный контроль, пустая поверхность."""

from __future__ import annotations

import base64
import contextlib
import io
import json
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import marker_scan

VALUE = "p+ss/word=Ünit&1"  # вымышленное значение со знаками, меняющимися в кодировках


class MarkerScanTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def run_main(self, markers: dict[str, str] | None = None) -> tuple[int, str]:
        out = io.StringIO()
        doc = json.dumps(markers if markers is not None else {"password": VALUE})
        with unittest.mock.patch("sys.stdin", io.StringIO(doc)), contextlib.redirect_stdout(out):
            return marker_scan.main([f"surface={self.dir}"]), out.getvalue()

    def test_clean_surface(self) -> None:
        (self.dir / "log").write_bytes(b"request POST /login 303\n")
        code, out = self.run_main()
        self.assertEqual(code, 0, out)

    def test_every_encoding_is_found_and_value_not_printed(self) -> None:
        for kind, planted in marker_scan.variants(VALUE).items():
            with self.subTest(kind=kind):
                (self.dir / "log").write_bytes(b"x" + planted + b"y")
                code, out = self.run_main()
                self.assertEqual(code, 1)
                self.assertIn(kind, out)
                self.assertNotIn(VALUE, out)

    def test_base64_inside_longer_text(self) -> None:
        for prefix in ("", "a", "ab", "user:"):
            for suffix in ("", "z", "zz"):
                with self.subTest(prefix=prefix, suffix=suffix):
                    text = base64.b64encode(f"{prefix}{VALUE}{suffix}".encode())
                    (self.dir / "log").write_bytes(text)
                    self.assertEqual(self.run_main()[0], 1)

    def test_empty_surface_is_not_a_proof(self) -> None:
        code, out = self.run_main()
        self.assertEqual(code, 1)
        self.assertIn("данных нет", out)
        (self.dir / "empty").touch()
        self.assertEqual(self.run_main()[0], 1)

    def test_broken_search_is_detected_by_control(self) -> None:
        (self.dir / "log").write_bytes(b"clean")
        with unittest.mock.patch.object(marker_scan, "scan", return_value=set()):
            code, out = self.run_main()
        self.assertEqual(code, 1)
        self.assertIn("контроль не сработал", out)

    def test_bad_input(self) -> None:
        for markers in ({}, {"password": "short"}):
            with self.subTest(markers=markers), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(self.run_main(markers)[0], 2)


if __name__ == "__main__":
    unittest.main()
