"""Синтетические файлы оператора `web-site/1` и `web-permit/1` (T-036): имена только `.test`."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from nulltrace_webcore.manifest import digest

NOW = datetime(2026, 12, 10, 6, 0, tzinfo=UTC)


def site_doc(
    site_id: str = "shop", host: str = "shop.test", path: str = "/about"
) -> dict[str, Any]:
    def route(route_id: str, method: str, path: str) -> dict[str, Any]:
        ids = {"route_id": route_id, "method": method, "path": path}
        return {**ids, "read_only_ack": True, "expect_denied": False}

    return {
        "schema": "web-site/1",
        "site_id": site_id,
        "origin": {"scheme": "https", "host": host, "port": 443},
        "routes": [route("home", "GET", "/"), route("about", "HEAD", path)],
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


def permit_doc(site: dict[str, Any], permit_id: str = "main", **changes: Any) -> dict[str, Any]:
    return {
        "schema": "web-permit/1",
        "permit_id": permit_id,
        "manifest_digest": digest(site),
        "basis": "WRITTEN_PERMISSION",
        "document_sha256": "sha256:" + "ab" * 32,
        "valid_from": "2026-12-01T00:00:00Z",
        "valid_until": "2027-01-01T00:00:00Z",
        "hours": {"utc_offset": "+05:00", "from": "09:00", "to": "18:00"},
        "hosting_rules_ack": True,
        **changes,
    }


def write(directory: Path, **docs: dict[str, Any]) -> Path:
    directory.mkdir(exist_ok=True)
    for name, doc in docs.items():
        (directory / f"{name}.json").write_text(json.dumps(doc), encoding="utf-8")
    return directory
