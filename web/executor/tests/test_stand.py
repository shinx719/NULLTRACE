"""Доверенный стенд исполнителя: независимая сверка задания и `admit` (контракт §4 п. 5; review #7).

Ожидаемые digest вычисляются здесь по документированной формуле (`nulltrace-plan/1`), а не через
проверяемый код. Манифест — синтетический стенд проекта `web/stands/catalog`.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import sys
import uuid
from pathlib import Path
from typing import Any

import pytest
from nulltrace_webcore import protocol as p
from nulltrace_webcore.manifest import MAX_MANIFEST_BYTES, ManifestError

from nulltrace_webexec.stand import TrustedStand, VerifiedPlan

ROOT = Path(__file__).resolve().parents[3]
CATALOG = ROOT / "web" / "stands" / "catalog" / "manifest.json"
POLICIES = ("web-policy/1",)


def doc() -> dict[str, Any]:
    data: dict[str, Any] = json.loads(CATALOG.read_text("utf-8"))
    return data


def canon_digest(value: Any) -> str:
    data = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return "sha256:" + hashlib.sha256(data.encode("utf-8")).hexdigest()


MANIFEST_DIGEST = canon_digest(doc())
ROUTES = {r["route_id"]: r for r in doc()["routes"]}
ORDER = [r["route_id"] for r in doc()["routes"]]


def expected_plan(route_ids: tuple[str, ...], policy: str = "web-policy/1") -> str:
    chosen = [rid for rid in ORDER if rid in route_ids]  # порядок манифеста
    steps = [
        [i, "ROUTE", rid, ROUTES[rid]["method"], ROUTES[rid]["path_template"], None]
        for i, rid in enumerate(chosen, 1)
    ]
    return canon_digest(
        {
            "format": "nulltrace-plan/1",
            "policy_version": policy,
            "mode": "BLACK_BOX",
            "stand_id": "catalog",
            "manifest_digest": MANIFEST_DIGEST,
            "secret_slot": None,
            "steps": steps,
        }
    )


def job(route_ids: tuple[str, ...] = ("product-head", "home", "product"), **changes: Any) -> p.Job:
    fields: dict[str, Any] = {
        "audit_id": uuid.uuid4(),
        "mode": p.Mode.BLACK_BOX,
        "stand_id": "catalog",
        "manifest_digest": MANIFEST_DIGEST,
        "policy_version": "web-policy/1",
        "plan_digest": expected_plan(route_ids),
        "route_ids": route_ids,
        "secret_slot": None,
    }
    fields.update(changes)
    return p.Job(**fields)


@pytest.fixture
def stand() -> TrustedStand:
    return TrustedStand.load(CATALOG, POLICIES)


def test_valid_job_yields_plan_from_the_same_document(stand: TrustedStand) -> None:
    j = job()
    plan = stand.check_job(j)
    assert isinstance(plan, VerifiedPlan)
    assert (plan.audit_id, plan.plan_digest) == (str(j.audit_id), j.plan_digest)
    assert (plan.stand_id, plan.manifest_digest) == ("catalog", MANIFEST_DIGEST)
    assert (plan.scheme, plan.host, plan.port) == ("http", "stand-catalog", 8080)
    assert plan.max_response_bytes == 65536
    assert [(r.ordinal, r.route_id, r.method, r.path, r.template) for r in plan.requests] == [
        (1, "home", "GET", "/", ROUTES["home"]["path_template"]),
        (2, "product", "GET", "/products/3", ROUTES["product"]["path_template"]),
        (3, "product-head", "HEAD", "/products/4", ROUTES["product-head"]["path_template"]),
    ]


@pytest.mark.parametrize(
    ("changes", "code"),
    [
        # Каждая строка нарушает и следующую проверку: ответ — первая по порядку контракта.
        ({"policy_version": "web-policy/9", "stand_id": "other"}, p.ErrorCode.POLICY_UNSUPPORTED),
        (
            {"stand_id": "other", "manifest_digest": "sha256:" + "0" * 64},
            p.ErrorCode.STAND_MISMATCH,
        ),
        (
            {"manifest_digest": "sha256:" + "0" * 64, "route_ids": ("admin",)},
            p.ErrorCode.MANIFEST_MISMATCH,
        ),
        ({"route_ids": ("admin",), "mode": p.Mode.GRAY_BOX}, p.ErrorCode.UNKNOWN_ROUTE),
        ({"route_ids": ("home", "home")}, p.ErrorCode.UNKNOWN_ROUTE),
        ({"route_ids": ()}, p.ErrorCode.UNKNOWN_ROUTE),
        ({"route_ids": ("home",) * 201}, p.ErrorCode.UNKNOWN_ROUTE),
        (
            {"mode": p.Mode.GRAY_BOX, "secret_slot": None, "plan_digest": "sha256:" + "0" * 64},
            p.ErrorCode.PLAN_MISMATCH,
        ),
        ({"secret_slot": "catalog-session"}, p.ErrorCode.MODE_NOT_SUPPORTED),
        ({"plan_digest": "sha256:" + "0" * 64}, p.ErrorCode.PLAN_MISMATCH),
    ],
)
def test_checks_follow_contract_order(
    stand: TrustedStand, changes: dict[str, Any], code: p.ErrorCode
) -> None:
    assert stand.check_job(job(**changes)) is code


def test_copied_digest_is_not_proof(stand: TrustedStand) -> None:
    """Digest другого набора маршрутов или другой политики — PLAN_MISMATCH."""
    assert stand.check_job(job(plan_digest=expected_plan(("home",)))) is p.ErrorCode.PLAN_MISMATCH
    two = TrustedStand.load(CATALOG, ("web-policy/1", "web-policy/2"))
    other_policy = job(policy_version="web-policy/2")  # digest посчитан для web-policy/1
    assert two.check_job(other_policy) is p.ErrorCode.PLAN_MISMATCH
    fixed = job(
        policy_version="web-policy/2",
        plan_digest=expected_plan(("home", "product", "product-head"), "web-policy/2"),
    )
    assert isinstance(two.check_job(fixed), VerifiedPlan)


def test_admit_computes_route_set_digest(stand: TrustedStand) -> None:
    rev = uuid.uuid4()
    req = p.Admit(rev, "catalog", MANIFEST_DIGEST, "web-policy/1", ("products", "home"))
    expected = canon_digest(
        sorted([rid, ROUTES[rid]["method"], ROUTES[rid]["path_template"]] for rid in req.route_ids)
    )
    assert stand.check_admit(req) == expected
    bad = {
        p.ErrorCode.POLICY_UNSUPPORTED: p.Admit(rev, "x", "sha256:0", "web-policy/9", ("home",)),
        p.ErrorCode.STAND_MISMATCH: p.Admit(rev, "x", "sha256:0", "web-policy/1", ("home",)),
        p.ErrorCode.MANIFEST_MISMATCH: p.Admit(rev, "catalog", "sha256:0", "web-policy/1", ()),
        p.ErrorCode.UNKNOWN_ROUTE: p.Admit(rev, "catalog", MANIFEST_DIGEST, "web-policy/1", ("x",)),
    }
    for code, request in bad.items():
        assert stand.check_admit(request) is code


def test_document_is_snapshotted(tmp_path: Path) -> None:
    """Исполнитель не перечитывает манифест: изменение файла или исходного словаря не влияет."""
    path = tmp_path / "manifest.json"
    path.write_text(CATALOG.read_text("utf-8"), "utf-8")
    stand = TrustedStand.load(path, POLICIES)
    changed = doc()
    changed["origin"]["host"] = "stand-elsewhere"
    path.write_text(json.dumps(changed), "utf-8")
    plan = stand.check_job(job())
    assert isinstance(plan, VerifiedPlan) and plan.host == "stand-catalog"
    source = doc()
    from_dict = TrustedStand(source, POLICIES)
    source["routes"][3]["params"]["id"] = "999"
    plan = from_dict.check_job(job())
    assert isinstance(plan, VerifiedPlan) and plan.requests[1].path == "/products/3"


def test_invalid_document_is_refused(tmp_path: Path) -> None:
    broken = copy.deepcopy(doc())
    broken["routes"][0]["method"] = "POST"
    with pytest.raises(ManifestError):
        TrustedStand(broken, POLICIES)
    path = tmp_path / "m.json"
    path.write_text("[" * 100_000 + "]" * 100_000, "utf-8")  # глубина больше предела интерпретатора
    with pytest.raises(ManifestError):
        TrustedStand.load(path, POLICIES)
    path.write_bytes(b" " * (MAX_MANIFEST_BYTES + 1))
    with pytest.raises(ManifestError):
        TrustedStand.load(path, POLICIES)
    with pytest.raises(OSError):
        TrustedStand.load(tmp_path / "missing.json", POLICIES)
    with pytest.raises((ManifestError, OSError)):
        TrustedStand.load(tmp_path, POLICIES)  # каталог


def test_symlink_is_refused(tmp_path: Path) -> None:
    link = tmp_path / "link.json"
    try:
        link.symlink_to(CATALOG)
    except OSError:
        pytest.skip("символические ссылки недоступны")
    with pytest.raises(ManifestError):
        TrustedStand.load(link, POLICIES)


@pytest.mark.skipif(sys.platform == "win32", reason="FIFO — только POSIX")
def test_fifo_is_refused_without_blocking(tmp_path: Path) -> None:
    fifo = tmp_path / "manifest.json"
    os.mkfifo(fifo)
    with pytest.raises(ManifestError):
        TrustedStand.load(fifo, POLICIES)


def test_gray_box_plan_from_own_manifest() -> None:
    """T-030 §3: действия `AUTH_*` — из манифеста; слот задания обязан совпасть с манифестом."""
    document = json.loads((ROOT / "web/stands/helpdesk/manifest.json").read_text("utf-8"))
    own = TrustedStand(document, POLICIES)
    auth, first = document["auth"], document["routes"][0]["route_id"]
    from nulltrace_webcore.manifest import parse
    from nulltrace_webcore.plan import build_plan, resolve_routes

    manifest = parse(copy.deepcopy(document))
    built = build_plan(manifest=manifest, mode="GRAY_BOX", routes=resolve_routes(manifest, [first]))
    request = job(
        stand_id="helpdesk",
        manifest_digest=manifest.digest,
        mode=p.Mode.GRAY_BOX,
        route_ids=(first,),
        plan_digest=built.plan_digest,
        secret_slot=auth["secret_slot"],
    )
    plan = own.check_job(request)
    assert isinstance(plan, VerifiedPlan) and plan.auth is not None
    assert plan.auth.username_field == auth["form_fields"]["username"]
    assert [(r.role.value, r.method, r.path, r.expected_status) for r in plan.requests] == [
        ("AUTH_LOGIN", "POST", auth["login"]["path"], auth["login"]["expected_status"]),
        ("AUTH_VERIFY", "GET", auth["verify"]["path"], auth["verify"]["expected_status"]),
        ("ROUTE", document["routes"][0]["method"], plan.requests[2].path, None),
        ("AUTH_LOGOUT", "POST", auth["logout"]["path"], auth["logout"]["expected_status"]),
        (
            "AUTH_POST_LOGOUT_VERIFY",
            "GET",
            auth["post_logout_verify"]["path"],
            auth["post_logout_verify"]["expected_status"],
        ),
    ]
    import dataclasses

    for slot in (None, "other-slot"):
        assert (
            own.check_job(dataclasses.replace(request, secret_slot=slot))
            is p.ErrorCode.PLAN_MISMATCH
        )


def test_gray_box_needs_auth_in_manifest() -> None:
    document = json.loads(CATALOG.read_text("utf-8"))
    document["auth"] = None
    own = TrustedStand(document, POLICIES)
    request = job(mode=p.Mode.GRAY_BOX, manifest_digest=own.manifest_digest)
    assert own.check_job(request) is p.ErrorCode.MODE_NOT_SUPPORTED
