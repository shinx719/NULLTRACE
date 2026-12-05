"""Тесты проверки манифеста web-stand/1 (T-024).

python3 -m unittest discover -s web/tools -p 'test_*.py'
"""

from __future__ import annotations

import copy
import json
import pathlib
import tempfile
import unittest

from stand_manifest import ManifestError, digest, load, validate

ROOT = pathlib.Path(__file__).resolve().parents[2]
STANDS = sorted((ROOT / "web" / "stands").glob("*/manifest.json"))
SCHEMA_DOC = ROOT / "docs" / "schemas" / "web-stand-1.schema.json"


def base() -> dict:
    return json.loads(
        (ROOT / "web" / "stands" / "helpdesk" / "manifest.json").read_text(encoding="utf-8")
    )


def mutated(fn) -> dict:  # type: ignore[no-untyped-def]
    doc = copy.deepcopy(base())
    fn(doc)
    return doc


RAW_VARIANTS = [
    ("dup-top", '"stand_id": "helpdesk",', '"stand_id": "other", "stand_id": "helpdesk",'),
    (
        "dup-origin-host",
        '"host": "stand-helpdesk"',
        '"host": "169.254.169.254", "host": "stand-helpdesk"',
    ),
    (
        "dup-route-method",
        '{"route_id": "home", "method": "GET"',
        '{"route_id": "home", "method": "POST", "method": "GET"',
    ),
    ("dup-auth-status", '"expected_status": 401', '"expected_status": 200, "expected_status": 401'),
    ("nan", "65536", "NaN"),
    ("infinity", "65536", "Infinity"),
    ("minus-infinity", "65536", "-Infinity"),
    ("bom", "{", "\ufeff{"),
]


class StandManifestTest(unittest.TestCase):
    def test_two_distinct_stands_valid(self) -> None:
        docs = [load(str(p)) for p in STANDS]
        self.assertGreaterEqual(len(docs), 2)
        self.assertEqual(len({d["stand_id"] for d in docs}), len(docs))
        self.assertEqual(len({digest(d) for d in docs}), len(docs))
        self.assertEqual(len({(d["origin"]["host"]) for d in docs}), len(docs))

    def test_digest_canonical(self) -> None:
        doc = base()
        reordered = json.loads(json.dumps(doc, sort_keys=False))
        self.assertEqual(digest(doc), digest(dict(reversed(list(reordered.items())))))
        changed = mutated(lambda d: d["routes"][0].__setitem__("route_id", "start"))
        self.assertNotEqual(digest(doc), digest(changed))

    def test_rejections(self) -> None:
        def host(v):  # type: ignore[no-untyped-def]
            return lambda d: d["origin"].__setitem__("host", v)

        def tmpl(v, params=None):  # type: ignore[no-untyped-def]
            def f(d):  # type: ignore[no-untyped-def]
                d["routes"][0]["path_template"] = v
                d["routes"][0]["params"] = params or {}

            return f

        cases = {
            "unknown field": lambda d: d.__setitem__("url", "http://x"),
            "scheme": lambda d: d["origin"].__setitem__("scheme", "ftp"),
            "userinfo": host("user@stand"),
            "ipv4": host("127.0.0.1"),
            "decimal ipv4": host("2130706433"),
            "hex ipv4": host("0x7f000001"),
            "ipv6": host("[::1]"),
            "trailing dot": host("stand-catalog."),
            "idn": host("стенд"),
            "upper": host("Stand"),
            "localhost": host("localhost"),
            "nulltrace service": host("backend"),
            "port zero": lambda d: d["origin"].__setitem__("port", 0),
            "port string": lambda d: d["origin"].__setitem__("port", "8080"),
            "post route": lambda d: d["routes"][0].__setitem__("method", "POST"),
            "query": tmpl("/tickets?id=1"),
            "fragment": tmpl("/tickets#x"),
            "percent": tmpl("/a%2Fb"),
            "dotdot": tmpl("/a/../b"),
            "empty segment": tmpl("/a//b"),
            "email segment": tmpl("/users/ivan@example.org"),
            "long number": tmpl("/orders/1234567"),
            "hex token": tmpl("/s/deadbeefdeadbeef"),
            "jwt": tmpl("/t/eyJhbGciOiJIUzI1NiJ9.e30.x"),
            "param missing value": tmpl("/x/{id:int}"),
            "param bad value": tmpl("/x/{id:int}", {"id": "abc"}),
            "param unknown type": tmpl("/x/{id:any}", {"id": "1"}),
            "extra param value": lambda d: d["routes"][0].__setitem__("params", {"x": "1"}),
            "duplicate route id": lambda d: d["routes"][1].__setitem__(
                "route_id", d["routes"][0]["route_id"]
            ),
            "overlap static/param": lambda d: d["routes"].append(
                {
                    "route_id": "t2",
                    "method": "GET",
                    "path_template": "/{s:slug}",
                    "params": {"s": "abc"},
                }
            ),
            "overlap uuid/slug": lambda d: d["routes"].append(
                {
                    "route_id": "t3",
                    "method": "GET",
                    "path_template": "/tickets/{x:slug}",
                    "params": {"x": "a-1"},
                }
            ),
            "auth kind": lambda d: d["auth"].__setitem__("kind", "BASIC"),
            "auth login get": lambda d: d["auth"]["login"].__setitem__("method", "GET"),
            "auth param path": lambda d: d["auth"]["verify"].__setitem__("path", "/u/{id:int}"),
            "auth slot": lambda d: d["auth"].__setitem__("secret_slot", "../x"),
            "limit": lambda d: d["limits"].__setitem__("max_response_bytes", 0),
        }
        for label, fn in cases.items():
            with self.subTest(label), self.assertRaises(ManifestError):
                validate(mutated(fn))

    def test_allowed_non_overlap(self) -> None:
        doc = mutated(
            lambda d: d["routes"].append(
                {
                    "route_id": "by-num",
                    "method": "GET",
                    "path_template": "/n/{id:int}",
                    "params": {"id": "7"},
                }
            )
        )
        doc["routes"].append(
            {
                "route_id": "by-uuid",
                "method": "GET",
                "path_template": "/n/{u:uuid}",
                "params": {"u": "0b6f3c1e-7d2a-4e1b-9a55-3c2d1e0f4a01"},
            }
        )
        validate(doc)  # int и uuid не пересекаются

    def test_error_messages_have_no_values(self) -> None:
        marker = "SECRET-MARKER-t024"
        for fn in (
            lambda d: d["origin"].__setitem__("host", marker),
            lambda d: d["routes"][0].__setitem__("path_template", f"/{marker}?x"),
            lambda d: d["auth"].__setitem__("secret_slot", marker),
        ):
            with self.assertRaises(ManifestError) as ctx:
                validate(mutated(fn))
            self.assertNotIn(marker, str(ctx.exception))

    def test_schema_document_matches_validator(self) -> None:
        schema = json.loads(SCHEMA_DOC.read_text(encoding="utf-8"))
        self.assertEqual(set(schema["required"]), set(base()))
        self.assertFalse(schema["additionalProperties"])
        self.assertEqual(
            set(schema["properties"]["origin"]["required"]), {"scheme", "host", "port"}
        )
        route = schema["$defs"]["route"]
        self.assertEqual(set(route["required"]), {"route_id", "method", "path_template", "params"})
        self.assertEqual(route["properties"]["method"]["enum"], ["GET", "HEAD"])


class RawJsonTest(unittest.TestCase):
    """Повторяющиеся ключи и NaN/Infinity отклоняются (T-026, ревью #1 M4)."""

    def test_raw_variants_rejected(self) -> None:
        text = (ROOT / "web" / "stands" / "helpdesk" / "manifest.json").read_text(encoding="utf-8")
        for what, old, new in RAW_VARIANTS:
            with self.subTest(what), tempfile.TemporaryDirectory() as tmp:
                path = pathlib.Path(tmp) / "m.json"
                path.write_text(text.replace(old, new, 1), encoding="utf-8")
                with self.assertRaises(ManifestError):
                    load(str(path))


if __name__ == "__main__":
    unittest.main()
