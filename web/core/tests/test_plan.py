"""`nulltrace_webcore.manifest` и `nulltrace_webcore.plan`: golden vectors T-026 и отказы.

Эталоны совпадают с `backend/tests/test_t026_plan_digest.py` (формат `nulltrace-plan/1`,
`web-policy/1`): изменение формулы или канонизации — новый формат. Данные вымышленные.
"""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from nulltrace_webcore.manifest import (
    MAX_MANIFEST_BYTES,
    ManifestError,
    StandManifest,
    load_file,
    parse,
    read_document,
)
from nulltrace_webcore.plan import (
    BuiltPlan,
    PlanError,
    PlanErrorCode,
    StepRole,
    build_plan,
    resolve_routes,
)

GOLDEN_MANIFEST: dict[str, Any] = {
    "schema": "web-stand/1",
    "stand_id": "golden",
    "display_name": "Синтетический эталонный стенд",
    "origin": {"scheme": "http", "host": "stand-golden", "port": 8080},
    "routes": [
        {"route_id": "home", "method": "GET", "path_template": "/", "params": {}},
        {"route_id": "items", "method": "GET", "path_template": "/items", "params": {}},
        {
            "route_id": "item",
            "method": "HEAD",
            "path_template": "/items/{id:int}",
            "params": {"id": "7"},
        },
    ],
    "auth": {
        "kind": "FORM_TEST_SESSION",
        "secret_slot": "golden-session",
        "form_fields": {"username": "username", "password": "password"},
        "login": {"method": "POST", "path": "/login", "expected_status": 303},
        "verify": {"method": "GET", "path": "/me", "expected_status": 200},
        "logout": {"method": "POST", "path": "/logout", "expected_status": 303},
        "post_logout_verify": {"method": "GET", "path": "/me", "expected_status": 401},
    },
    "limits": {"max_response_bytes": 65536},
}
GOLDEN_MANIFEST_DIGEST = "sha256:02385465a6903fc51dd711a0783c78c9056c8b71c9a70c839288ba5cfce55d6c"
GOLDEN_BLACK_BOX = "sha256:1b55ab818eeaaf84be4c62c0924dd1953191923131a0f05585c98b81e8490a9d"
GOLDEN_GRAY_BOX = "sha256:2c1b142ec9bef4030d8e5a161af3681dec0d8dc5182ddde21d7041a98ba95af0"

ROOT = Path(__file__).resolve().parents[3]


def manifest(doc: dict[str, Any] | None = None) -> StandManifest:
    return parse(copy.deepcopy(doc or GOLDEN_MANIFEST))


def plan(
    mode: str = "BLACK_BOX", route_ids: tuple[str, ...] = ("home", "items", "item")
) -> BuiltPlan:
    m = manifest()
    return build_plan(manifest=m, mode=mode, routes=resolve_routes(m, route_ids))


def test_golden_vectors() -> None:
    assert manifest().digest == GOLDEN_MANIFEST_DIGEST
    assert plan().plan_digest == GOLDEN_BLACK_BOX
    assert plan("GRAY_BOX").plan_digest == GOLDEN_GRAY_BOX


def test_gray_box_steps_and_formula() -> None:
    built = plan("GRAY_BOX", ("item", "home", "items"))  # порядок задаёт манифест
    steps = [
        [s.ordinal, s.role.value, s.route_id, s.method, s.path_template, s.expected_status]
        for s in built.steps
    ]
    assert steps == [
        [1, "AUTH_LOGIN", None, "POST", "/login", 303],
        [2, "AUTH_VERIFY", None, "GET", "/me", 200],
        [3, "ROUTE", "home", "GET", "/", None],
        [4, "ROUTE", "items", "GET", "/items", None],
        [5, "ROUTE", "item", "HEAD", "/items/{id:int}", None],
        [6, "AUTH_LOGOUT", None, "POST", "/logout", 303],
        [7, "AUTH_POST_LOGOUT_VERIFY", None, "GET", "/me", 401],
    ]
    doc = {
        "format": "nulltrace-plan/1",
        "policy_version": "web-policy/1",
        "mode": "GRAY_BOX",
        "stand_id": "golden",
        "manifest_digest": GOLDEN_MANIFEST_DIGEST,
        "secret_slot": "golden-session",
        "steps": steps,
    }
    data = json.dumps(doc, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    assert built.plan_digest == "sha256:" + hashlib.sha256(data.encode("utf-8")).hexdigest()
    assert built.auth_context_digest is not None
    assert plan().auth_context_digest is None
    assert all(s.role is StepRole.ROUTE for s in plan().steps)


@pytest.mark.parametrize(
    ("route_ids", "code"),
    [
        (("home", "home"), PlanErrorCode.DUPLICATE_ROUTE_ID),
        ((), PlanErrorCode.NO_ROUTES),
        (("home", "admin"), PlanErrorCode.UNKNOWN_ROUTE),
        (tuple(f"r{i}" for i in range(201)), PlanErrorCode.ROUTE_LIMIT_EXCEEDED),
    ],
)
def test_resolve_routes_refusals(route_ids: tuple[str, ...], code: PlanErrorCode) -> None:
    with pytest.raises(PlanError) as exc:
        resolve_routes(manifest(), route_ids)
    assert exc.value.code is code


def test_build_plan_refusals() -> None:
    m = manifest()
    routes = resolve_routes(m, ("home",))
    with pytest.raises(PlanError) as exc:
        build_plan(manifest=m, mode="WHITE_BOX", routes=routes)
    assert exc.value.code is PlanErrorCode.UNKNOWN_MODE
    with pytest.raises(PlanError) as exc:
        build_plan(manifest=m, mode="BLACK_BOX", routes=())
    assert exc.value.code is PlanErrorCode.ROUTE_LIMIT_EXCEEDED
    no_auth = copy.deepcopy(GOLDEN_MANIFEST)
    no_auth["auth"] = None
    with pytest.raises(PlanError) as exc:
        build_plan(manifest=manifest(no_auth), mode="GRAY_BOX", routes=routes)
    assert exc.value.code is PlanErrorCode.AUTH_NOT_SUPPORTED


def test_read_document_is_strict(tmp_path: Path) -> None:
    path = tmp_path / "m.json"
    path.write_text(json.dumps(GOLDEN_MANIFEST), "utf-8")
    assert load_file(path).digest == GOLDEN_MANIFEST_DIGEST
    assert read_document(str(path))["origin"]["host"] == "stand-golden"
    cases = {
        "dup": '{"a": 1, "a": 2}',
        "nan": '{"a": NaN}',
        "not json": "{",
    }
    for text in cases.values():
        path.write_text(text, "utf-8")
        with pytest.raises(ManifestError):
            read_document(path)
    path.write_bytes(b"\xff\xfe{}")
    with pytest.raises(ManifestError):
        read_document(path)
    path.write_bytes(b" " * (MAX_MANIFEST_BYTES + 1))
    with pytest.raises(ManifestError):
        read_document(path)
    path.write_text("[" * 100_000 + "]" * 100_000, "utf-8")  # вложенность глубже предела
    with pytest.raises(ManifestError):
        read_document(path)
    with pytest.raises((ManifestError, OSError)):
        read_document(tmp_path)  # каталог — не обычный файл


@pytest.mark.parametrize("stand", ["catalog", "helpdesk"])
def test_project_stands_load(stand: str) -> None:
    m = load_file(ROOT / "web" / "stands" / stand / "manifest.json")
    assert m.stand_id == stand
