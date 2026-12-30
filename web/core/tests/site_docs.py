"""Синтетические `web-site/1` и `web-permit/1` для тестов (имена только `.test`)."""

from __future__ import annotations

from typing import Any

from nulltrace_webcore.manifest import digest


def site_doc(host: str = "shop.test", **changes: Any) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "schema": "web-site/1",
        "site_id": "shop",
        "origin": {"scheme": "https", "host": host, "port": 443},
        "routes": [route("home", "/"), route("about", "/about", method="HEAD")],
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
    return {**doc, **changes}


def route(route_id: str, path: str, **changes: Any) -> dict[str, Any]:
    base = {"route_id": route_id, "method": "GET", "path": path}
    return {**base, "read_only_ack": True, "expect_denied": False, **changes}


def permit_doc(site: dict[str, Any] | None = None, **changes: Any) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "schema": "web-permit/1",
        "permit_id": "permit-1",
        "manifest_digest": digest(site or site_doc()),
        "basis": "OWNER",
        "document_sha256": "sha256:" + "ab" * 32,
        "valid_from": "2026-12-01T00:00:00Z",
        "valid_until": "2027-02-01T00:00:00Z",
        "hours": {"utc_offset": "+05:00", "from": "09:00", "to": "18:00"},
        "hosting_rules_ack": True,
    }
    return {**doc, **changes}
