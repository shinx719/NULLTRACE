"""`web-site/1`, линтер путей, `web-permit/1`, план (T-036; У1, У9, У10, REQ-201…203, 206, 214)."""

from __future__ import annotations

import copy
import json
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from nulltrace_webcore import permit, site, siteplan
from nulltrace_webcore.manifest import ManifestError, digest
from nulltrace_webcore.manifest import parse as parse_stand
from site_docs import permit_doc, route, site_doc

Doc = dict[str, Any]
Mutation = Callable[[Doc], object]


def test_valid_manifest_and_canonical_digest() -> None:
    m = site.parse(site_doc())
    assert (m.site_id, m.host, m.origin) == ("shop", "shop.test", "https://shop.test:443")
    assert [(r.route_id, r.method, r.path) for r in m.routes] == [
        ("home", "GET", "/"),
        ("about", "HEAD", "/about"),
    ]
    assert m.limits == site.POLICY_LIMITS
    reordered = json.loads(json.dumps(site_doc(), sort_keys=True, indent=3))
    assert site.parse(reordered).digest == m.digest == digest(site_doc())
    # Закреплённый вектор: формула digest не меняется незаметно.
    assert m.digest == VECTOR_SITE


VECTOR_SITE = "sha256:ca872f98bc36ea1c46e6e30c57253dff53f40e13a0316e7c76ba64f2d00183d6"
VECTOR_PERMIT = "sha256:8da177707a7a03c919bab6a80967fee6acd64a5e988de9be22caadf379d416b7"
VECTOR_PLAN = "sha256:4896100fab2d97d4dcd28e17169916cd79fb8e04227df9afff64a1c7024e6665"


@pytest.mark.parametrize(
    "host",
    [
        "example.com", "shop.test.example.com", "test", ".test", "shop.test.", "SHOP.test",
        "shop..test", "-a.test", "a-.test", "a_b.test", "127.0.0.1", "[::1]", "2130706433",
        "0x7f.1", "shop.test:443", "user@shop.test", "shop.test/x", "магазин.test", "sh op.test",
        "*.test", "a" * 64 + ".test", "a." * 125 + "test", "", None, 1, ["shop.test"],
    ],
)  # fmt: skip
def test_host_outside_contract_is_refused(host: Any) -> None:
    with pytest.raises(ManifestError):
        site.parse(site_doc(host=host))


@pytest.mark.parametrize("host", ["a.test", "www.shop.test", "x--y.a-1.test", "a" * 63 + ".test"])
def test_host_inside_contract(host: str) -> None:
    assert site.parse(site_doc(host=host)).origin == f"https://{host}:443"


MUTATIONS: dict[str, Mutation] = {
    "schema": lambda d: d.update(schema="web-stand/1"),
    "extra-field": lambda d: d.update(url="https://other.test"),
    "no-limits": lambda d: d.pop("limits"),
    "site-id": lambda d: d.update(site_id="Shop"),
    "http": lambda d: d["origin"].update(scheme="http"),
    "scheme-case": lambda d: d["origin"].update(scheme="HTTPS"),
    "port": lambda d: d["origin"].update(port=8443),
    "port-float": lambda d: d["origin"].update(port=443.0),
    "port-bool": lambda d: d["origin"].update(port=True),
    "origin-path": lambda d: d["origin"].update(path="/x"),
    "no-routes": lambda d: d.update(routes=[]),
    "too-many-routes": lambda d: d.update(routes=[route(f"r{i}", f"/r{i}") for i in range(51)]),
    "duplicate-id": lambda d: d.update(routes=[route("a", "/a"), route("a", "/b")]),
    "duplicate-path": lambda d: d.update(routes=[route("a", "/a"), route("b", "/a")]),
    "post": lambda d: d["routes"][0].update(method="POST"),
    "method-case": lambda d: d["routes"][0].update(method="get"),
    "no-ack": lambda d: d["routes"][0].pop("read_only_ack"),
    "ack-false": lambda d: d["routes"][0].update(read_only_ack=False),
    "ack-one": lambda d: d["routes"][0].update(read_only_ack=1),
    "expect-denied-null": lambda d: d["routes"][0].update(expect_denied=None),
    "route-headers": lambda d: d["routes"][0].update(headers={"Cookie": "x"}),
    "limit-body": lambda d: d["limits"].update(max_body_bytes=1048577),
    "limit-header": lambda d: d["limits"].update(max_header_bytes=16385),
    "limit-run-bytes": lambda d: d["limits"].update(max_run_bytes=33554433),
    "limit-connect": lambda d: d["limits"].update(connect_timeout_s=6),
    "limit-exchange": lambda d: d["limits"].update(exchange_timeout_s=16),
    "limit-run": lambda d: d["limits"].update(run_timeout_s=901),
    "limit-interval": lambda d: d["limits"].update(min_interval_s=0),
    "limit-zero": lambda d: d["limits"].update(max_body_bytes=0),
    "limit-bool": lambda d: d["limits"].update(connect_timeout_s=True),
    "limit-surrogate": lambda d: d["limits"].update(connect_timeout_s="\ud800"),
    "limit-order": lambda d: d["limits"].update(exchange_timeout_s=4),
    "limit-missing": lambda d: d["limits"].pop("run_timeout_s"),
}


@pytest.mark.parametrize("name", MUTATIONS)
def test_manifest_mutation_is_refused(name: str) -> None:
    doc = copy.deepcopy(site_doc())
    MUTATIONS[name](doc)
    with pytest.raises(ManifestError):
        site.parse(doc)


def test_limits_may_only_be_stricter() -> None:
    limits = dict.fromkeys(site_doc()["limits"], 1) | {"min_interval_s": 60}
    assert site.parse(site_doc(limits=limits)).limits.max_body_bytes == 1
    fifty = [route(f"r{i}", f"/r{i}", expect_denied=True) for i in range(50)]
    assert len(site.parse(site_doc(routes=fifty)).routes) == 50


@pytest.mark.parametrize(
    "path",
    [
        "", "about", "/a?b=1", "/a#b", "/a%2fb", "/%2e%2e/x", "//a", "/a//b", "/a//", "/.", "/..",
        "/a/../b", "/a/./b", "/a b", "/a\\b", "/a;v=1", "/a:b", "/a@b", "/a\n", "/{id}", "/ä",
        "https://other.test/", "/" + "a" * 129, "/" + "a/" * 256, None, 1,
    ],
)  # fmt: skip
def test_path_syntax_is_refused(path: Any) -> None:
    with pytest.raises(ManifestError):
        site.lint_path(path)


@pytest.mark.parametrize(
    "path",
    [
        "/logout", "/log-out", "/Log_Out", "/user/signOut", "/userlogout", "/cart/delete/1",
        "/deleteAccount", "/deleteaccount", "/items/remove", "/unsubscribe.html", "/order.confirm",
        "/password-policy", "/reset", "/cancel", "/pay", "/pay/now", "/checkout", "/api/v1/update",
        "/delete2", "/DELETE",
    ],
)  # fmt: skip
def test_action_words_are_refused(path: str) -> None:
    with pytest.raises(ManifestError):
        site.lint_path(path)


@pytest.mark.parametrize(
    "path",
    [
        "/token/x", "/apiKey", "/users/123456", "/tel/701-123-45-67", "/f/0123456789abcdef",
        "/u/1b4e28ba-2fa1-11d2-883f-0016d3cca427", "/s/eyJhbGciOi.x", "/k/abcdefghij0123456789",
    ],
)  # fmt: skip
def test_secret_like_paths_are_refused(path: str) -> None:
    with pytest.raises(ManifestError):
        site.lint_path(path)


@pytest.mark.parametrize(
    "path",
    [
        "/", "/about", "/about/", "/robots.txt", "/news/2026-12-30", "/terms-and-conditions-of-use",
        "/payment-methods", "/cancellation-policy", "/preset", "/v1/status", "/~docs/a_b.html",
    ],
)  # fmt: skip
def test_ordinary_paths_pass(path: str) -> None:
    site.lint_path(path)


def test_files_are_read_strictly(tmp_path: Path) -> None:
    good = tmp_path / "s.json"
    good.write_text(json.dumps(site_doc()), encoding="utf-8")
    assert site.load_file(good).digest == VECTOR_SITE
    text = json.dumps(site_doc())
    for name, data in {
        "dup": text.replace('"port": 443', '"port": 1, "port": 443').encode(),
        "nan": text.replace("443", "NaN").encode(),
        "bom": b"\xef\xbb\xbf" + text.encode(),
        "utf16": text.encode("utf-16"),
        "empty": b"",
        "deep": b"[" * 100_000,
        "large": text.encode() + b" " * 262_144,
    }.items():
        bad = tmp_path / f"{name}.json"
        bad.write_bytes(data)
        with pytest.raises(ManifestError):
            site.load_file(bad)
        with pytest.raises(ManifestError):
            permit.load_file(bad)


def test_formats_are_not_interchangeable() -> None:
    for parse, doc in ((site.parse, permit_doc()), (permit.parse, site_doc())):
        with pytest.raises(ManifestError):
            parse(doc)
    with pytest.raises(ManifestError):
        parse_stand(site_doc())


# --- разрешение ---


def test_valid_permit() -> None:
    p = permit.parse(permit_doc())
    assert p.digest == VECTOR_PERMIT
    assert p.valid_until - p.valid_from == timedelta(days=62)
    longest = permit_doc(valid_from="2027-01-01T00:00:00Z", valid_until="2027-04-01T00:00:00Z")
    assert permit.parse(longest).valid_until - permit.parse(longest).valid_from == timedelta(90)


PERMIT_CHANGES: dict[str, Doc] = {
    "schema": {"schema": "web-permit/2"},
    "name-of-person": {"signed_by": "x"},
    "basis": {"basis": "VERBAL"},
    "digest-case": {"manifest_digest": "sha256:" + "AB" * 32},
    "digest-short": {"document_sha256": "ab" * 32},
    "hosting": {"hosting_rules_ack": False},
    "hosting-one": {"hosting_rules_ack": 1},
    "id": {"permit_id": "Permit"},
    "id-surrogate": {"permit_id": "\ud800"},
    "91-days": {"valid_from": "2027-01-01T00:00:00Z", "valid_until": "2027-04-01T00:00:01Z"},
    "zero": {"valid_until": "2026-12-01T00:00:00Z"},
    "reversed": {"valid_until": "2026-11-01T00:00:00Z"},
    "no-zone": {"valid_from": "2026-12-01T00:00:00"},
    "offset-time": {"valid_from": "2026-12-01T00:00:00+05:00"},
    "date-only": {"valid_from": "2026-12-01"},
    "fraction": {"valid_from": "2026-12-01T00:00:00.5Z"},
    "no-such-day": {"valid_from": "2026-11-31T00:00:00Z"},
    "leap-second": {"valid_from": "2026-12-01T00:00:60Z"},
    "number": {"valid_from": 1796083200},
}


@pytest.mark.parametrize("name", PERMIT_CHANGES)
def test_permit_mutation_is_refused(name: str) -> None:
    with pytest.raises(ManifestError):
        permit.parse(permit_doc(**PERMIT_CHANGES[name]))


@pytest.mark.parametrize(
    ("offset", "start", "end"),
    [
        ("+15:00", "09:00", "18:00"), ("+14:15", "09:00", "18:00"), ("-00:00", "09:00", "18:00"),
        ("+5:00", "09:00", "18:00"), ("Z", "09:00", "18:00"), ("Asia/Almaty", "09:00", "18:00"),
        ("+05:00", "9:00", "18:00"), ("+05:00", "09:00", "24:01"), ("+05:00", "24:00", "09:00"),
        ("+05:00", "09:00", "09:00"), ("+05:00", "09:60", "18:00"), ("+05:00", 9, "18:00"),
    ],
)  # fmt: skip
def test_hours_outside_contract(offset: Any, start: Any, end: Any) -> None:
    with pytest.raises(ManifestError):
        permit.parse(permit_doc(hours={"utc_offset": offset, "from": start, "to": end}))


def _at(text: str) -> datetime:
    return datetime.fromisoformat(text)


@pytest.mark.parametrize(
    ("now", "until"),
    [
        ("2026-12-01T03:59:59+00:00", None),  # 08:59:59 местного
        ("2026-12-01T04:00:00+00:00", "2026-12-01T13:00:00+00:00"),  # начало включается
        ("2026-12-01T12:59:59+00:00", "2026-12-01T13:00:00+00:00"),
        ("2026-12-01T13:00:00+00:00", None),  # конец не включается
        ("2026-12-01T10:00:00+05:00", "2026-12-01T13:00:00+00:00"),  # тот же миг, другой пояс
        ("2026-11-30T10:00:00+00:00", None),  # ещё не действует
        ("2027-02-01T05:00:00+00:00", None),  # истекло
    ],
)
def test_allowed_hours_boundaries(now: str, until: str | None) -> None:
    p = permit.parse(permit_doc())
    assert p.allowed_until(_at(now)) == (None if until is None else _at(until))


def test_night_window_full_day_and_expiry() -> None:
    night = permit.parse(permit_doc(hours={"utc_offset": "+00:00", "from": "22:00", "to": "04:00"}))
    assert night.allowed_until(_at("2026-12-10T23:00:00Z")) == _at("2026-12-11T04:00:00Z")
    assert night.allowed_until(_at("2026-12-11T03:59:59Z")) == _at("2026-12-11T04:00:00Z")
    assert night.allowed_until(_at("2026-12-11T04:00:00Z")) is None
    assert night.allowed_until(_at("2027-01-31T23:00:00Z")) == night.valid_until  # срок раньше
    day = permit.parse(permit_doc(hours={"utc_offset": "-03:30", "from": "00:00", "to": "24:00"}))
    assert day.allowed_until(_at("2026-12-10T23:00:00Z")) == day.valid_until


def test_state_boundaries_and_naive_time() -> None:
    p = permit.parse(permit_doc())
    second = timedelta(seconds=1)
    assert p.state(p.valid_from - second) is permit.PermitState.NOT_YET_VALID
    assert p.state(p.valid_from) is permit.PermitState.VALID
    assert p.state(p.valid_until - second) is permit.PermitState.VALID
    assert p.state(p.valid_until) is permit.PermitState.EXPIRED
    with pytest.raises(ValueError, match="часового пояса"):
        p.state(datetime(2026, 12, 10))


# --- план ---


def test_plan_binds_manifest_and_permit() -> None:
    m, p = site.parse(site_doc()), permit.parse(permit_doc())
    plan = siteplan.build(m, p)
    assert plan.plan_digest == VECTOR_PLAN
    assert (plan.manifest_digest, plan.permit_digest) == (m.digest, p.digest)
    assert plan.permit_valid_until == datetime(2027, 2, 1, tzinfo=UTC)
    renewed = permit.parse(permit_doc(permit_id="permit-2"))
    other = siteplan.build(m, renewed)
    assert other.route_set_digest == plan.route_set_digest  # сравнимость не зависит от разрешения
    assert other.plan_digest != plan.plan_digest


@pytest.mark.parametrize(
    "changed",
    [
        site_doc(host="www.shop.test"),
        site_doc(site_id="shop2"),
        site_doc(routes=[route("home", "/")]),
        site_doc(routes=[route("home", "/", method="HEAD"), route("about", "/about")]),
    ],
)
def test_permit_for_other_manifest_is_refused(changed: Doc) -> None:
    with pytest.raises(ManifestError):
        siteplan.build(site.parse(changed), permit.parse(permit_doc()))


# --- документальные схемы ---


def test_documented_schemas_match_validation() -> None:
    """Схемы `docs/schemas/` описывают ровно те поля и пределы, что проверяет код."""
    docs = Path(__file__).resolve().parents[3] / "docs" / "schemas"

    def schema(name: str) -> dict[str, Any]:
        loaded: dict[str, Any] = json.loads((docs / name).read_text(encoding="utf-8"))
        return loaded

    def closed(node: dict[str, Any], keys: frozenset[str]) -> None:
        assert set(node["required"]) == set(node["properties"]) == keys
        assert node["additionalProperties"] is False

    s = schema("web-site-1.schema.json")
    routes, limits = s["properties"]["routes"], s["properties"]["limits"]
    closed(s, site.TOP_KEYS)
    closed(s["properties"]["origin"], site.ORIGIN_KEYS)
    closed(routes["items"], site.ROUTE_KEYS)
    closed(limits, site.LIMIT_KEYS)
    assert routes["maxItems"] == site.MAX_ROUTES
    for name, node in limits["properties"].items():
        low = name == "min_interval_s"
        assert node["minimum" if low else "maximum"] == getattr(site.POLICY_LIMITS, name)
    assert limits["properties"]["min_interval_s"]["maximum"] == site.MAX_INTERVAL_S
    q = schema("web-permit-1.schema.json")
    closed(q, permit.TOP_KEYS)
    closed(q["properties"]["hours"], permit.HOURS_KEYS)
    assert q["properties"]["basis"]["enum"] == list(permit.BASES)
