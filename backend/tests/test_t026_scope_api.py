"""Контроль области веб-целей через API (T-026; D-025, REQ-103…REQ-105, REQ-110, критерии T-026).

Только синтетические манифесты проекта и тестовый веб-исполнитель (без сети). Реальные веб-аудиты
не выполняются.
"""

from __future__ import annotations

import json
import logging
import shutil
import threading
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from nulltrace.config import Settings
from nulltrace.db.migrate import upgrade
from nulltrace.main import create_app
from nulltrace.web.manifest import ManifestRegistry
from nulltrace.web.plan import build_plan
from tests.api_helpers import BASE_URL, PROFILE, assert_error, new_target, service_of, wait_for
from tests.fake_executor import FakeExecutor
from tests.fake_web_executor import FakeWebExecutor

ROOT = Path(__file__).resolve().parents[2]
STANDS = ROOT / "web" / "stands"
CATALOG_ROUTES = ["home", "products", "product"]
HELPDESK_ROUTES = ["home", "tickets", "ticket"]

_OPEN: list[TestClient] = []


@pytest.fixture(autouse=True)
def _close_clients() -> Iterator[None]:
    yield
    while _OPEN:
        _OPEN.pop().__exit__(None, None, None)


@pytest.fixture
def manifests(tmp_path: Path) -> Path:
    d = tmp_path / "manifests"
    d.mkdir()
    for stand in ("catalog", "helpdesk"):
        shutil.copyfile(STANDS / stand / "manifest.json", d / f"{stand}.json")
    return d


@pytest.fixture
def web() -> Iterator[FakeWebExecutor]:
    executor = FakeWebExecutor()
    yield executor
    executor.finish.set()
    executor.ack_stop.set()


def client_for(
    db_url: str,
    manifests: Path | None,
    web: FakeWebExecutor | None = None,
    lab: FakeExecutor | None = None,
) -> TestClient:
    upgrade(db_url)
    app = create_app(
        Settings(database_url=db_url, audit_timeout_s=30.0, web_manifests_dir=manifests),
        executor=lab,
        web_executor=web,
    )
    client = TestClient(app, base_url=BASE_URL)
    client.__enter__()
    _OPEN.append(client)
    return client


def register(
    client: TestClient, stand: str = "catalog", routes: list[str] | None = None, name: str = ""
) -> dict[str, Any]:
    r = client.post(
        "/v1/targets",
        json={
            "name": name or f"web-{uuid.uuid4().hex[:8]}",
            "target_type": "WEB_APPLICATION",
            "stand_id": stand,
            "route_ids": routes or CATALOG_ROUTES,
            "declaration": True,
        },
    )
    assert r.status_code == 201, r.text
    body: dict[str, Any] = r.json()
    return body


def revisions(client: TestClient, target_id: str) -> list[dict[str, Any]]:
    r = client.get(f"/v1/targets/{target_id}/revisions")
    assert r.status_code == 200, r.text
    body: list[dict[str, Any]] = r.json()
    return body


def approve(client: TestClient, target_id: str, rev_id: str) -> Any:
    return client.post(f"/v1/targets/{target_id}/revisions/{rev_id}/approve")


def revoke(client: TestClient, target_id: str, rev_id: str) -> Any:
    return client.post(f"/v1/targets/{target_id}/revisions/{rev_id}/revoke")


def approved_target(
    client: TestClient, stand: str = "catalog", routes: list[str] | None = None
) -> tuple[dict[str, Any], dict[str, Any]]:
    target = register(client, stand, routes)
    rev = revisions(client, target["id"])[0]
    r = approve(client, target["id"], rev["id"])
    assert r.status_code == 200, r.text
    approved: dict[str, Any] = r.json()
    return target, approved


def create_audit(
    client: TestClient, target_id: str, mode: str = "BLACK_BOX", profile: str | None = None
) -> Any:
    body: dict[str, Any] = {"target_id": target_id, "mode": mode}
    if profile is not None:
        body["auth_profile_id"] = profile
    return client.post("/v1/audits", json=body)


# --- стенды и регистрация --------------------------------------------------------------------


def test_web_stands_listing_has_no_origin_or_values(db_url: str, manifests: Path) -> None:
    client = client_for(db_url, manifests)
    stands = client.get("/v1/web-stands").json()
    assert [s["stand_id"] for s in stands] == ["catalog", "helpdesk"]
    assert {s["stand_id"]: s["auth_supported"] for s in stands} == {
        "catalog": True,
        "helpdesk": True,
    }
    text = json.dumps(stands)
    for stand in ("catalog", "helpdesk"):
        doc = json.loads((STANDS / stand / "manifest.json").read_text("utf-8"))
        assert doc["origin"]["host"] not in text
        assert "origin" not in stands[0] and "params" not in stands[0]["routes"][0]


def test_no_manifests_means_no_web_stands(db_url: str) -> None:
    client = client_for(db_url, None)
    assert client.get("/v1/web-stands").json() == []
    r = client.post(
        "/v1/targets",
        json={
            "name": "web",
            "target_type": "WEB_APPLICATION",
            "stand_id": "catalog",
            "route_ids": ["home"],
            "declaration": True,
        },
    )
    assert_error(r, 422, "UNKNOWN_STAND")


def test_register_web_target_creates_draft_revision(db_url: str, manifests: Path) -> None:
    client = client_for(db_url, manifests)
    target = register(client, routes=["product", "home"])
    assert target["target_type"] == "WEB_APPLICATION"
    assert target["stand_id"] == "catalog" and target["lab_profile_id"] is None
    assert client.get(f"/v1/targets/{target['id']}").json() == target
    (rev,) = revisions(client, target["id"])
    assert rev["status"] == "DRAFT" and rev["revision_no"] == 1
    assert rev["declaration"] is True and "не является доказательством" in rev["declaration_note"]
    # Маршруты — множество (выдача по route_id), только шаблоны (без значений параметров).
    assert [r["route_id"] for r in rev["routes"]] == ["home", "product"]
    assert rev["routes"][1]["path_template"] == "/products/{id:int}"
    assert rev["approved_at"] is None and rev["revoked_at"] is None
    registry = ManifestRegistry.from_directory(manifests)
    catalog = registry.get("catalog")
    assert catalog is not None and rev["manifest_digest"] == catalog.digest
    # У цели — один профиль со слотом из манифеста своего стенда.
    (own,) = client.get(f"/v1/targets/{target['id']}/auth-profiles").json()
    assert own["secret_slot"] == "catalog-session"  # noqa: S105
    hd = register(client, "helpdesk", HELPDESK_ROUTES)
    (profile,) = client.get(f"/v1/targets/{hd['id']}/auth-profiles").json()
    # Имя слота у исполнителя, не секрет.
    assert profile["secret_slot"] == "test-session"  # noqa: S105
    assert profile["auth_kind"] == "FORM_TEST_SESSION"


def test_lab_target_api_unchanged(db_url: str, manifests: Path) -> None:
    """Критерий T-026 10: тело v0.1.0 создаёт TRAINING_LAB; новые поля только добавлены."""
    client = client_for(db_url, manifests)
    target = new_target(client)
    assert target["lab_profile_id"] == PROFILE
    assert target["target_type"] == "TRAINING_LAB" and target["stand_id"] is None
    assert_error(client.get(f"/v1/targets/{target['id']}/revisions"), 409, "NOT_WEB_TARGET")
    assert_error(
        client.post(
            f"/v1/targets/{target['id']}/revisions",
            json={"route_ids": ["home"], "declaration": True},
        ),
        409,
        "NOT_WEB_TARGET",
    )
    assert_error(client.get(f"/v1/targets/{target['id']}/auth-profiles"), 409, "NOT_WEB_TARGET")
    audit = client.post("/v1/audits", json={"target_id": target["id"], "mode": "BLACK_BOX"})
    assert audit.status_code == 201
    assert_error(client.get(f"/v1/audits/{audit.json()['id']}/plan"), 404, "NOT_FOUND")
    assert_error(
        create_audit(client, target["id"], "GRAY_BOX", str(uuid.uuid4())),
        422,
        "AUTH_PROFILE_INVALID",
    )


BASE_WEB = {
    "name": "web",
    "target_type": "WEB_APPLICATION",
    "stand_id": "catalog",
    "route_ids": ["home"],
    "declaration": True,
}


@pytest.mark.parametrize(
    "change",
    [
        {"declaration": False},
        {"declaration": None},
        {"url": "http://stand-catalog:8080/"},  # API не принимает URL (REQ-105)
        {"origin": {"scheme": "http", "host": "stand-catalog", "port": 8080}},
        {"host": "stand-catalog"},
        {"path_template": "/admin"},
        {"params": {"id": "1"}},
        {"route_ids": []},
        {"route_ids": ["home", "home"]},
        {"route_ids": [f"r{i}" for i in range(201)]},
        {"route_ids": ["../etc"]},
        {"stand_id": "http://evil.invalid"},
        {"lab_profile_id": PROFILE},
        {"target_type": "EXTERNAL_SITE"},
    ],
)
def test_register_rejects_invalid_input(
    db_url: str, manifests: Path, change: dict[str, Any]
) -> None:
    client = client_for(db_url, manifests)
    body = {**BASE_WEB, **change}
    r = client.post("/v1/targets", json={k: v for k, v in body.items() if v is not None})
    assert r.status_code == 422, r.text
    assert client.get("/v1/targets").json()["total"] == 0


@pytest.mark.parametrize(
    ("change", "code"),
    [
        ({"stand_id": "nosuch"}, "UNKNOWN_STAND"),
        ({"route_ids": ["home", "nosuch"]}, "UNKNOWN_ROUTE"),
    ],
)
def test_register_rejects_unknown_manifest_items(
    db_url: str, manifests: Path, change: dict[str, Any], code: str
) -> None:
    client = client_for(db_url, manifests)
    assert_error(client.post("/v1/targets", json={**BASE_WEB, **change}), 422, code)
    assert client.get("/v1/targets").json()["total"] == 0


def test_lab_body_cannot_carry_web_fields(db_url: str, manifests: Path) -> None:
    client = client_for(db_url, manifests)
    r = client.post(
        "/v1/targets", json={"name": "lab", "lab_profile_id": PROFILE, "stand_id": "catalog"}
    )
    assert r.status_code == 422


# --- жизненный цикл ревизии ------------------------------------------------------------------


def test_audit_requires_approved_revision(db_url: str, manifests: Path, web: Any) -> None:
    """REQ-103: регистрация не разрешает аудит."""
    client = client_for(db_url, manifests, web)
    target = register(client)
    assert_error(create_audit(client, target["id"]), 409, "SCOPE_NOT_APPROVED")
    assert client.get("/v1/audits").json()["total"] == 0


def test_approve_requires_executor_admission(db_url: str, manifests: Path) -> None:
    unavailable = client_for(db_url, manifests)
    target = register(unavailable)
    rev = revisions(unavailable, target["id"])[0]
    assert_error(approve(unavailable, target["id"], rev["id"]), 503, "EXECUTOR_UNAVAILABLE")
    assert revisions(unavailable, target["id"])[0]["status"] == "DRAFT"
    unavailable.__exit__(None, None, None)
    _OPEN.remove(unavailable)

    rejecting = FakeWebExecutor(admit_answer=False)
    client = client_for(db_url, manifests, rejecting)
    assert_error(approve(client, target["id"], rev["id"]), 409, "ADMISSION_REJECTED")
    assert revisions(client, target["id"])[0]["status"] == "DRAFT"
    (request,) = rejecting.admits
    assert request.stand_id == "catalog" and request.route_ids == ("home", "products", "product")
    assert request.manifest_digest == rev["manifest_digest"]


def test_revision_lifecycle(db_url: str, manifests: Path, web: FakeWebExecutor) -> None:
    client = client_for(db_url, manifests, web)
    target, rev1 = approved_target(client)
    tid = target["id"]
    assert rev1["status"] == "APPROVED" and rev1["approved_at"] is not None
    assert_error(approve(client, tid, rev1["id"]), 409, "REVISION_STATE_CONFLICT")

    # Вторая ревизия создаётся, но не утверждается, пока первая APPROVED.
    r = client.post(
        f"/v1/targets/{tid}/revisions", json={"route_ids": ["home"], "declaration": True}
    )
    assert r.status_code == 201, r.text
    rev2 = r.json()
    assert rev2["revision_no"] == 2 and rev2["status"] == "DRAFT"
    assert_error(approve(client, tid, rev2["id"]), 409, "SCOPE_ALREADY_APPROVED")

    # Отзыв; повторный отзыв и утверждение отозванной (REVOKED → APPROVED) невозможны.
    r = revoke(client, tid, rev1["id"])
    assert r.status_code == 200, r.text
    assert r.json()["revision"]["status"] == "REVOKED"
    assert r.json()["revision"]["revocation_code"] == "REVOKED_BY_USER"
    assert r.json()["stop_requested"] == 0
    assert_error(revoke(client, tid, rev1["id"]), 409, "REVISION_STATE_CONFLICT")
    assert_error(approve(client, tid, rev1["id"]), 409, "REVISION_STATE_CONFLICT")
    assert_error(revoke(client, tid, rev2["id"]), 409, "REVISION_STATE_CONFLICT")

    assert approve(client, tid, rev2["id"]).status_code == 200
    statuses = {r["revision_no"]: r["status"] for r in revisions(client, tid)}
    assert statuses == {1: "REVOKED", 2: "APPROVED"}
    # Маршруты ревизий не изменились.
    by_no = {r["revision_no"]: r for r in revisions(client, tid)}
    assert [x["route_id"] for x in by_no[1]["routes"]] == ["home", "product", "products"]
    assert [x["route_id"] for x in by_no[2]["routes"]] == ["home"]

    assert_error(client.get(f"/v1/targets/{tid}/revisions/{uuid.uuid4()}"), 404, "NOT_FOUND")
    other = register(client)
    assert_error(client.get(f"/v1/targets/{other['id']}/revisions/{rev2['id']}"), 404, "NOT_FOUND")


def test_manifest_change_invalidates_revisions_and_plans(
    db_url: str, manifests: Path, web: FakeWebExecutor
) -> None:
    client = client_for(db_url, manifests, web)
    target, rev1 = approved_target(client)
    queued = create_audit(client, target["id"]).json()
    r = client.post(
        f"/v1/targets/{target['id']}/revisions", json={"route_ids": ["home"], "declaration": True}
    )
    draft = r.json()
    client.__exit__(None, None, None)
    _OPEN.remove(client)

    # Оператор изменил манифест (новый digest) и перезапустил backend.
    doc = json.loads((manifests / "catalog.json").read_text("utf-8"))
    doc["display_name"] = "Синтетический стенд «Каталог», редакция 2"
    (manifests / "catalog.json").write_text(json.dumps(doc, ensure_ascii=False), "utf-8")
    client = client_for(db_url, manifests, web)
    assert_error(create_audit(client, target["id"]), 409, "MANIFEST_MISMATCH")
    assert_error(client.post(f"/v1/audits/{queued['id']}/start"), 409, "MANIFEST_MISMATCH")
    # Отзыв не зависит от манифеста: утверждённую ревизию со старым digest можно отозвать.
    assert revoke(client, target["id"], rev1["id"]).status_code == 200
    assert_error(approve(client, target["id"], draft["id"]), 409, "MANIFEST_MISMATCH")
    r = client.post(
        f"/v1/targets/{target['id']}/revisions", json={"route_ids": ["home"], "declaration": True}
    )
    fresh = r.json()
    assert fresh["manifest_digest"] != rev1["manifest_digest"]
    assert approve(client, target["id"], fresh["id"]).status_code == 200
    assert web.admits[-1].manifest_digest == fresh["manifest_digest"]


# --- план аудита -----------------------------------------------------------------------------


def test_black_box_plan_routes_only(db_url: str, manifests: Path, web: FakeWebExecutor) -> None:
    client = client_for(db_url, manifests, web)
    target, rev = approved_target(client)
    r = create_audit(client, target["id"])
    assert r.status_code == 201, r.text
    plan = client.get(f"/v1/audits/{r.json()['id']}/plan").json()
    assert plan["revision_id"] == rev["id"] and plan["mode"] == "BLACK_BOX"
    assert plan["auth_profile_id"] is None and plan["auth_context_digest"] is None
    assert plan["policy_version"] == "web-policy/1"
    assert [(s["ordinal"], s["role"], s["route_id"]) for s in plan["steps"]] == [
        (1, "ROUTE", "home"),
        (2, "ROUTE", "products"),
        (3, "ROUTE", "product"),
    ]
    assert all(s["expected_status"] is None for s in plan["steps"])
    # plan_digest воспроизводим из манифеста и ревизии.
    manifest = ManifestRegistry.from_directory(manifests).get("catalog")
    assert manifest is not None
    from nulltrace.db.models import AuditMode

    built = build_plan(
        manifest=manifest,
        mode=AuditMode.BLACK_BOX,
        routes=tuple(r for r in manifest.routes if r.route_id in CATALOG_ROUTES),
    )
    assert plan["plan_digest"] == built.plan_digest
    assert plan["route_set_digest"] == built.route_set_digest


def test_gray_box_plan_and_auth_profile_rules(
    db_url: str, manifests: Path, web: FakeWebExecutor
) -> None:
    doc = json.loads((manifests / "catalog.json").read_text(encoding="utf-8"))
    doc["auth"] = None  # стенд без тестовой сессии
    (manifests / "catalog.json").write_text(json.dumps(doc), encoding="utf-8")
    client = client_for(db_url, manifests, web)
    catalog, _ = approved_target(client)
    assert client.get(f"/v1/targets/{catalog['id']}/auth-profiles").json() == []
    assert_error(create_audit(client, catalog["id"], "GRAY_BOX"), 422, "AUTH_NOT_SUPPORTED")

    hd, _ = approved_target(client, "helpdesk", HELPDESK_ROUTES)
    (profile,) = client.get(f"/v1/targets/{hd['id']}/auth-profiles").json()
    assert_error(create_audit(client, hd["id"], "GRAY_BOX"), 422, "AUTH_PROFILE_REQUIRED")
    assert_error(
        create_audit(client, hd["id"], "BLACK_BOX", profile["id"]), 422, "AUTH_PROFILE_INVALID"
    )
    other, _ = approved_target(client, "helpdesk", ["home"])
    (foreign,) = client.get(f"/v1/targets/{other['id']}/auth-profiles").json()
    assert_error(
        create_audit(client, hd["id"], "GRAY_BOX", foreign["id"]), 422, "AUTH_PROFILE_INVALID"
    )
    assert_error(
        create_audit(client, hd["id"], "GRAY_BOX", str(uuid.uuid4())), 422, "AUTH_PROFILE_INVALID"
    )
    assert client.get("/v1/audits").json()["total"] == 0

    r = create_audit(client, hd["id"], "GRAY_BOX", profile["id"])
    assert r.status_code == 201, r.text
    plan = client.get(f"/v1/audits/{r.json()['id']}/plan").json()
    assert plan["auth_profile_id"] == profile["id"] and plan["auth_context_digest"] is not None
    assert [
        (s["role"], s["route_id"], s["method"], s["expected_status"]) for s in plan["steps"]
    ] == [
        ("AUTH_LOGIN", None, "POST", 303),
        ("AUTH_VERIFY", None, "GET", 200),
        ("ROUTE", "home", "GET", None),
        ("ROUTE", "tickets", "GET", None),
        ("ROUTE", "ticket", "GET", None),
        ("AUTH_LOGOUT", None, "POST", 303),
        ("AUTH_POST_LOGOUT_VERIFY", None, "GET", 401),
    ]


def test_plan_is_immutable_snapshot(db_url: str, manifests: Path, web: FakeWebExecutor) -> None:
    client = client_for(db_url, manifests, web)
    target, rev = approved_target(client)
    audit = create_audit(client, target["id"]).json()
    before = client.get(f"/v1/audits/{audit['id']}/plan").json()
    assert revoke(client, target["id"], rev["id"]).status_code == 200
    r = client.post(
        f"/v1/targets/{target['id']}/revisions", json={"route_ids": ["home"], "declaration": True}
    )
    assert approve(client, target["id"], r.json()["id"]).status_code == 200
    after = client.get(f"/v1/audits/{audit['id']}/plan").json()
    assert after == before
    # Ревизию, на которую ссылается план, нельзя удалить (FK RESTRICT) — проверено в T-025;
    # API удаления ревизий и изменения плана нет.


# --- запуск, отзыв (REQ-110) -----------------------------------------------------------------


def test_web_audit_never_goes_to_lab_executor(db_url: str, manifests: Path) -> None:
    lab = FakeExecutor()
    approving = FakeWebExecutor()
    client = client_for(db_url, manifests, approving, lab)
    target, _ = approved_target(client)
    audit = create_audit(client, target["id"]).json()
    client.__exit__(None, None, None)
    _OPEN.remove(client)

    unavailable = FakeWebExecutor(is_available=False)
    client = client_for(db_url, manifests, unavailable, lab)
    assert_error(client.post(f"/v1/audits/{audit['id']}/start"), 503, "EXECUTOR_UNAVAILABLE")
    assert lab.calls == 0 and unavailable.jobs == []
    assert client.get(f"/v1/audits/{audit['id']}").json()["status"] == "QUEUED"


def test_web_job_contains_only_templates(
    db_url: str, manifests: Path, web: FakeWebExecutor
) -> None:
    client = client_for(db_url, manifests, web)
    hd, _ = approved_target(client, "helpdesk", HELPDESK_ROUTES)
    (profile,) = client.get(f"/v1/targets/{hd['id']}/auth-profiles").json()
    audit = create_audit(client, hd["id"], "GRAY_BOX", profile["id"]).json()
    r = client.post(f"/v1/audits/{audit['id']}/start")
    assert r.status_code == 202, r.text
    assert web.started.wait(5)
    (job,) = web.jobs
    assert job.stand_id == "helpdesk"
    assert job.secret_slot == "test-session"  # noqa: S105  (имя слота, не секрет)
    assert len(job.steps) == 7 and job.steps[3].path_template == "/tickets"
    doc = json.loads((STANDS / "helpdesk" / "manifest.json").read_text("utf-8"))
    text = repr(job)
    assert doc["origin"]["host"] not in text
    assert not any(f"'{v}'" in text for r in doc["routes"] for v in r["params"].values())
    web.finish.set()
    assert service_of(client.app).runner.wait_idle(5)  # type: ignore[arg-type]
    done = client.get(f"/v1/audits/{audit['id']}").json()
    assert (done["status"], done["error_code"]) == ("COMPLETED", None)
    assert done["scenario_version"] == "web-policy/1"


def test_revoke_during_running_fails_after_confirmed_stop(db_url: str, manifests: Path) -> None:
    """REQ-110: FAILED/SCOPE_REVOKED только после подтверждённой остановки, без результатов."""
    web = FakeWebExecutor(hold_stop=True)
    try:
        client = client_for(db_url, manifests, web)
        target, rev = approved_target(client)
        audit = create_audit(client, target["id"]).json()
        queued = create_audit(client, target["id"]).json()
        assert client.post(f"/v1/audits/{audit['id']}/start").status_code == 202
        assert web.started.wait(5)

        r = revoke(client, target["id"], rev["id"])
        assert r.status_code == 200 and r.json()["stop_requested"] == 1
        assert web.stop_seen.wait(5)
        # Остановка не подтверждена — аудит остаётся RUNNING, итог не записан.
        still = client.get(f"/v1/audits/{audit['id']}").json()
        assert still["status"] == "RUNNING" and still["error_code"] is None
        # Новые запуски по отозванной ревизии отклоняются.
        # (проверка области выполняется раньше проверки занятого слота).
        assert_error(client.post(f"/v1/audits/{queued['id']}/start"), 409, "SCOPE_NOT_APPROVED")

        web.ack_stop.set()
        assert wait_for(
            lambda: client.get(f"/v1/audits/{audit['id']}").json()["status"] == "FAILED"
        )
        done = client.get(f"/v1/audits/{audit['id']}").json()
        assert done["error_code"] == "SCOPE_REVOKED"
        assert_error(client.get(f"/v1/audits/{audit['id']}/summary"), 409, "RESULTS_NOT_AVAILABLE")
        assert_error(client.post(f"/v1/audits/{queued['id']}/start"), 409, "SCOPE_NOT_APPROVED")
    finally:
        web.ack_stop.set()
        web.finish.set()


# --- конкурентность --------------------------------------------------------------------------


def test_concurrent_approvals_leave_single_approved(
    db_url: str, manifests: Path, web: FakeWebExecutor
) -> None:
    client = client_for(db_url, manifests, web)
    target = register(client)
    tid = target["id"]
    rev_ids = [revisions(client, tid)[0]["id"]]
    for _ in range(3):
        r = client.post(
            f"/v1/targets/{tid}/revisions", json={"route_ids": ["home"], "declaration": True}
        )
        rev_ids.append(r.json()["id"])
    scope = service_of(client.app).scope  # type: ignore[arg-type]
    barrier = threading.Barrier(len(rev_ids))
    outcomes: list[str] = []
    lock = threading.Lock()

    def worker(rev_id: str) -> None:
        barrier.wait()
        try:
            scope.approve(uuid.UUID(tid), uuid.UUID(rev_id))
            result = "OK"
        except Exception as exc:
            result = getattr(getattr(exc, "code", None), "value", type(exc).__name__)
        with lock:
            outcomes.append(result)

    threads = [threading.Thread(target=worker, args=(r,)) for r in rev_ids]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert sorted(outcomes) == ["OK"] + ["SCOPE_ALREADY_APPROVED"] * (len(rev_ids) - 1)
    assert [r["status"] for r in revisions(client, tid)].count("APPROVED") == 1


def test_concurrent_revoke_and_audit_creation_are_consistent(
    db_url: str, manifests: Path, web: FakeWebExecutor
) -> None:
    """Аудит либо создан до отзыва (план есть, запуск затем отклоняется), либо отклонён."""
    client = client_for(db_url, manifests, web)
    service = service_of(client.app)  # type: ignore[arg-type]
    for _ in range(5):
        target, rev = approved_target(client)
        created, errors = _race_create_and_revoke(
            service, uuid.UUID(target["id"]), uuid.UUID(rev["id"])
        )
        assert len(created) + len(errors) == 1
        assert errors in ([], ["SCOPE_NOT_APPROVED"])
        for audit_id in created:
            assert_error(client.post(f"/v1/audits/{audit_id}/start"), 409, "SCOPE_NOT_APPROVED")


def _race_create_and_revoke(
    service: Any, tid: uuid.UUID, rid: uuid.UUID
) -> tuple[list[str], list[str]]:
    from nulltrace.core.errors import AppError
    from nulltrace.db.models import AuditMode

    barrier = threading.Barrier(2)
    created: list[str] = []
    errors: list[str] = []

    def make() -> None:
        barrier.wait()
        try:
            created.append(str(service.create_audit(tid, AuditMode.BLACK_BOX).id))
        except AppError as exc:
            errors.append(exc.code.value)

    def kill() -> None:
        barrier.wait()
        service.scope.revoke(tid, rid)

    threads = [threading.Thread(target=make), threading.Thread(target=kill)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    return created, errors


# --- ввод не журналируется -------------------------------------------------------------------


def test_input_values_not_logged_or_echoed(
    db_url: str, manifests: Path, caplog: pytest.LogCaptureFixture
) -> None:
    marker = "zz-marker-" + uuid.uuid4().hex[:8]
    client = client_for(db_url, manifests)
    caplog.set_level(logging.DEBUG)
    responses = [
        client.post("/v1/targets", json={**BASE_WEB, "name": f"web {marker}", "stand_id": marker}),
        client.post("/v1/targets", json={**BASE_WEB, "route_ids": [marker]}),
        client.post("/v1/targets", json={**BASE_WEB, "url": f"http://{marker}.invalid/"}),
    ]
    for r in responses:
        assert r.status_code == 422
        assert marker not in r.text
    assert marker not in caplog.text


def test_seal_budget_extends_web_audit_timeout(
    db_url: str, manifests: Path, web: FakeWebExecutor
) -> None:
    """T-028 §28.7.14: срок аудита web = срок прогона + S_seal (120 с из `area-seal/1`)."""
    client = client_for(db_url, manifests, web)
    runner = service_of(client.app)._runner  # type: ignore[arg-type]
    assert (runner._timeout_s, runner._web_seal_s) == (30.0, 120.0)
    runner._timeout_s, runner._web_seal_s = 0.05, 1.0
    target, _ = approved_target(client)
    audit = create_audit(client, target["id"]).json()
    assert client.post(f"/v1/audits/{audit['id']}/start").status_code == 202
    assert not web.stop_seen.wait(0.5)  # срок прогона истёк, бюджет печати — нет
    assert web.stop_seen.wait(5)
