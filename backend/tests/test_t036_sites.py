"""Внешние сайты (T-036): регистрация, разрешение, отзыв, истечение и невозможность запуска.

У1 (без разрешения — ничего), У9, У12, У15; REQ-201…203, 205. Файлы синтетические, сети нет: любая
попытка разрешить имя или открыть соединение в этих тестах — ошибка.
"""

from __future__ import annotations

import logging
import socket
import sqlite3
import uuid
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from nulltrace_webcore.manifest import MAX_MANIFEST_BYTES, ManifestError
from nulltrace_webcore.originledger import LedgerError, LedgerReason, OriginLedger, TicketKind
from nulltrace_webcore.permit import MAX_PERMIT_BYTES

from nulltrace.audits.executor import ExecutionJob
from nulltrace.audits.router import MODES, ExecutorRouter
from nulltrace.config import SITE_MANIFESTS_DIR_ENV, Settings, load_settings
from nulltrace.db.migrate import upgrade
from nulltrace.db.models import AuditMode, SiteStatus, TargetType
from nulltrace.main import create_app
from nulltrace.reports import report_schemas
from nulltrace.web.executor import WebExecutionJob
from nulltrace.web.sites import SiteRegistry, SiteService
from tests.api_helpers import BASE_URL, assert_error, new_audit, new_target, wait_for
from tests.fake_executor import FakeExecutor
from tests.fake_web_executor import FakeWebExecutor
from tests.site_files import NOW, permit_doc, site_doc, write

SHOP = site_doc()
TS = "2026-12-10 06:00:00.000000"
DISABLED = "EXTERNAL_SITE_DISABLED"


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("обращение к сети")

    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)


class Env:
    """Приложение на временной БД с условными часами и обоими прежними исполнителями."""

    def __init__(self, db: Path, sites: Path | None) -> None:
        self.db, self.sites_dir = db, sites
        self.now = NOW
        self.lab, self.web = FakeExecutor(), FakeWebExecutor()
        self.start()

    def start(self) -> None:
        url = f"sqlite:///{self.db.as_posix()}"
        upgrade(url)
        settings = Settings(database_url=url, site_manifests_dir=self.sites_dir)
        self.app = create_app(settings, executor=self.lab, web_executor=self.web)
        self.sites: SiteService = self.app.state.site_service
        self.sites.clock = lambda: self.now
        self.client = TestClient(self.app, base_url=BASE_URL)
        self.client.__enter__()

    def stop(self) -> None:
        self.client.__exit__(None, None, None)

    def restart(self) -> None:
        self.stop()
        self.start()

    def post(self, path: str, body: dict[str, Any] | None = None) -> Any:
        return self.client.post(path, json=body or {})

    def register(self, name: str = "Сайт", site_id: str = "shop") -> str:
        r = self.post(f"/v1/sites/{site_id}/targets", {"name": name})
        assert r.status_code == 201, r.text
        assert r.json()["target_type"] == "EXTERNAL_SITE"
        target: str = r.json()["id"]
        return target

    def revisions(self, target: str) -> list[dict[str, Any]]:
        body: list[dict[str, Any]] = self.client.get(f"/v1/targets/{target}/site-revisions").json()
        return body

    def act(self, target: str, action: str, body: dict[str, Any] | None = None, no: int = 0) -> Any:
        revision = self.revisions(target)[no]["id"]
        return self.post(f"/v1/targets/{target}/site-revisions/{revision}/{action}", body)

    def permitted(self) -> str:
        target = self.register()
        r = self.act(target, "permit", {"permit_id": "main"})
        assert r.status_code == 200, r.text
        return target

    def sql(self, *statements: tuple[str, tuple[object, ...]], fk: bool = True) -> None:
        with sqlite3.connect(self.db) as conn:
            conn.execute(f"PRAGMA foreign_keys = {'ON' if fk else 'OFF'}")
            for statement, params in statements:
                conn.execute(statement, params)

    def tamper_approved(self, target: str) -> None:
        """Подмена состояния в БД: проба «удалась», ревизия APPROVED."""
        hexid = uuid.UUID(target).hex
        self.sql(
            (
                "UPDATE site_control SET outcome = 'CONFIRMED', checked_at = ? WHERE revision_id IN"
                " (SELECT id FROM site_revision WHERE target_id = ?)",
                (TS, hexid),
            ),
            (
                "UPDATE site_revision SET status = 'APPROVED', approved_at = ? WHERE target_id = ?",
                (TS, hexid),
            ),
        )

    def insert_audit(self, target: str, status: str) -> str:
        """Аудит внешнего сайта, которого API не создаёт: прямая запись в БД."""
        audit = uuid.uuid4()
        started = None if status == "QUEUED" else TS
        finished = TS if status == "COMPLETED" else None
        self.sql(
            (
                "INSERT INTO audit (id, target_id, mode, status, created_at, started_at,"
                " finished_at, engine_version, scenario_version, normalization_version)"
                " VALUES (?, ?, 'BLACK_BOX', ?, ?, ?, ?, 'e', 's', 'nulltrace-norm/1')",
                (audit.hex, uuid.UUID(target).hex, status, TS, started, finished),
            )
        )
        return str(audit)

    def assert_executors_untouched(self) -> None:
        assert (self.lab.jobs, self.lab.confirms) == ([], [])
        assert (self.web.jobs, self.web.confirms, self.web.admits) == ([], [], [])


@pytest.fixture
def make(tmp_path: Path) -> Iterator[Callable[..., Env]]:
    opened: list[Env] = []

    def build(**docs: dict[str, Any]) -> Env:
        files = docs or {"shop": SHOP, "permit": permit_doc(SHOP)}
        n = len(opened)
        env = Env(tmp_path / f"t036-{n}.db", write(tmp_path / f"sites-{n}", **files))
        opened.append(env)
        return env

    yield build
    for env in opened:
        env.lab.finish.set()
        env.web.finish.set()
        env.stop()


@pytest.fixture
def env(make: Callable[..., Env]) -> Env:
    return make()


# --- загрузка файлов ---


def test_disabled_by_default(tmp_path: Path) -> None:
    assert load_settings({}).site_manifests_dir is None
    assert load_settings({SITE_MANIFESTS_DIR_ENV: "/x"}).site_manifests_dir == Path("/x")
    empty = Env(tmp_path / "off.db", None)
    try:
        assert empty.client.get("/v1/sites").json() == []
        assert_error(empty.post("/v1/sites/shop/targets", {"name": "x"}), 422, "UNKNOWN_SITE")
    finally:
        empty.stop()


@pytest.mark.parametrize(
    "bad",
    [
        {"real": site_doc("other", "example.com")},
        {"twice": site_doc(host="www.shop.test")},
        {"permit2": permit_doc(SHOP)},
        {"stand": {"schema": "web-stand/1"}},
        {"list": []},
        {"long": permit_doc(SHOP, "long", valid_until="2027-06-01T00:00:00Z")},
    ],
)
def test_any_bad_file_refuses_startup(tmp_path: Path, bad: dict[str, Any]) -> None:
    good = {"shop": SHOP, "permit": permit_doc(SHOP)}
    assert len(SiteRegistry.from_directory(write(tmp_path / "s", **good)).all()) == 1
    with pytest.raises(ManifestError):
        SiteRegistry.from_directory(write(tmp_path / "s", **bad))


@pytest.mark.parametrize(
    ("name", "limit"), [("permit", MAX_PERMIT_BYTES), ("shop", MAX_MANIFEST_BYTES)]
)
def test_file_size_limit_counts_actual_bytes(tmp_path: Path, name: str, limit: int) -> None:
    """Предел каждого вида — по байтам файла, включая незначащие пробелы JSON."""
    directory = write(tmp_path / "s", shop=SHOP, permit=permit_doc(SHOP))
    path = directory / f"{name}.json"
    path.write_bytes(path.read_bytes().ljust(limit))
    registry = SiteRegistry.from_directory(directory)  # ровно предел
    assert len(registry.permits_for(registry.site("shop"))) == 1
    path.write_bytes(path.read_bytes() + b" ")
    with pytest.raises(ManifestError, match=str(limit)):
        SiteRegistry.from_directory(directory)


def test_same_origin_under_two_sites_shares_budget(tmp_path: Path) -> None:
    """Повтор источника допустим: бюджет считается по источнику, а не по `site_id`."""
    other = site_doc("shop-2")
    registry = SiteRegistry.from_directory(write(tmp_path / "s", a=SHOP, b=other))
    first, second = registry.all()
    assert first.origin == second.origin
    ledger = OriginLedger(tmp_path / "ledger.json")
    ledger.init(1_000_000)
    ledger.reserve(first.host, TicketKind.CONTROL, 1_000_000)
    with pytest.raises(LedgerError) as err:
        ledger.reserve(second.host, TicketKind.CONTROL, 1_000_299)
    assert err.value.reason is LedgerReason.TOO_SOON


def test_missing_directory_refuses_startup(tmp_path: Path) -> None:
    with pytest.raises(ManifestError):
        SiteRegistry.from_directory(tmp_path / "нет")


# --- регистрация и допуск ---


def test_register_and_permit(env: Env) -> None:
    [listed] = env.client.get("/v1/sites").json()
    assert (listed["site_id"], listed["origin"]) == ("shop", "https://shop.test:443")
    assert [p["permit_id"] for p in listed["permits"]] == ["main"]

    target = env.register()
    [draft] = env.revisions(target)
    assert (draft["status"], draft["permit"], draft["plan_digest"]) == ("DRAFT", None, None)
    assert draft["control_file"].startswith("nulltrace-control/1 ")
    assert len(draft["control_file"].split()[1]) == 64

    r = env.act(target, "permit", {"permit_id": "main"})
    assert r.status_code == 200, r.text
    [permitted] = env.revisions(target)
    assert permitted == r.json()
    assert permitted["status"] == "PERMITTED"
    assert permitted["plan_digest"].startswith("sha256:")
    assert permitted["permit"]["basis"] == "WRITTEN_PERMISSION"
    assert "Подлинность" in permitted["permit"]["note"]
    # Контроль разрешением не подтверждается.
    assert (permitted["control_outcome"], permitted["approved_at"]) == (None, None)


def test_registration_accepts_only_name(env: Env) -> None:
    extras: tuple[dict[str, Any], ...] = (
        {"origin": "https://other.test"}, {"url": "https://other.test"}, {"routes": []},
        {"manifest_digest": "x"}, {"control_outcome": "CONFIRMED"},
    )  # fmt: skip
    for extra in extras:
        body = {"name": "x", **extra}
        assert_error(env.post("/v1/sites/shop/targets", body), 422, "VALIDATION_ERROR")
    assert_error(env.post("/v1/sites/other/targets", {"name": "x"}), 422, "UNKNOWN_SITE")
    assert_error(env.post("/v1/sites/Shop.test/targets", {"name": "x"}), 422, "VALIDATION_ERROR")
    generic = {"name": "x", "target_type": "EXTERNAL_SITE", "stand_id": "shop"}
    assert_error(env.post("/v1/targets", generic), 422, "VALIDATION_ERROR")
    assert env.client.get("/v1/targets").json()["total"] == 0
    env.register("Одно имя")
    second = env.post("/v1/sites/shop/targets", {"name": "Одно имя"})
    assert_error(second, 409, "TARGET_NAME_CONFLICT")


def test_revision_bodies_accept_nothing_else(env: Env) -> None:
    target = env.register()
    permit = {"permit_id": "main"}
    extras: tuple[dict[str, Any], ...] = (
        {"valid_until": "2030-01-01T00:00:00Z"},
        {"outcome": "CONFIRMED"},
    )
    for extra in extras:
        assert_error(env.act(target, "permit", {**permit, **extra}), 422, "VALIDATION_ERROR")
        assert_error(env.act(target, "revoke", extra), 422, "VALIDATION_ERROR")
        r = env.post(f"/v1/targets/{target}/site-revisions", extra)
        assert_error(r, 422, "VALIDATION_ERROR")
    for action in ("approve", "confirm", "control", "probe", "start"):
        assert env.act(target, action).status_code == 404
    assert [r["status"] for r in env.revisions(target)] == ["DRAFT"]


@pytest.mark.parametrize(
    ("changes", "code"),
    [
        ({"valid_until": "2026-12-10T06:00:00Z"}, "PERMIT_NOT_VALID"),  # истекает ровно сейчас
        ({"valid_from": "2026-12-10T06:00:01Z"}, "PERMIT_NOT_VALID"),
        ({"manifest_digest": "sha256:" + "0" * 64}, "PERMIT_MISMATCH"),
        ({"valid_until": "2026-12-10T06:00:01Z"}, None),
        ({"valid_from": "2026-12-10T06:00:00Z"}, None),
    ],
)
def test_permit_boundaries(
    make: Callable[..., Env], changes: dict[str, Any], code: str | None
) -> None:
    env = make(shop=SHOP, permit=permit_doc(SHOP, **changes))
    target = env.register()
    r = env.act(target, "permit", {"permit_id": "main"})
    if code is None:
        assert r.json()["status"] == "PERMITTED"
        return
    assert_error(r, 409, code)
    assert env.revisions(target)[0]["status"] == "DRAFT"
    with sqlite3.connect(env.db) as conn:
        assert conn.execute("SELECT count(*) FROM site_permit").fetchone() == (0,)


def test_unknown_permit_foreign_revision_and_wrong_target(env: Env) -> None:
    target, other = env.register("a"), env.register("b")
    assert_error(env.act(target, "permit", {"permit_id": "none"}), 422, "UNKNOWN_PERMIT")
    foreign = env.revisions(other)[0]["id"]
    path = f"/v1/targets/{target}/site-revisions/{foreign}/permit"
    assert_error(env.post(path, {"permit_id": "main"}), 404, "NOT_FOUND")
    lab = new_target(env.client)["id"]
    assert_error(env.client.get(f"/v1/targets/{lab}/site-revisions"), 409, "NOT_SITE_TARGET")
    assert_error(env.post(f"/v1/targets/{lab}/site-revisions"), 409, "NOT_SITE_TARGET")
    # Маршруты стендов внешний сайт не принимают.
    assert_error(env.client.get(f"/v1/targets/{target}/revisions"), 409, "NOT_WEB_TARGET")
    body = {"route_ids": ["home"], "declaration": True}
    assert_error(env.post(f"/v1/targets/{target}/revisions", body), 409, "NOT_WEB_TARGET")


def test_changed_manifest_needs_new_revision_and_permit(env: Env) -> None:
    target = env.register()
    changed = site_doc(path="/contacts")
    assert env.sites_dir is not None
    write(env.sites_dir, shop=changed, permit2=permit_doc(changed, "second"))
    env.restart()
    assert_error(env.act(target, "permit", {"permit_id": "main"}), 409, "MANIFEST_MISMATCH")
    assert env.post(f"/v1/targets/{target}/site-revisions").status_code == 201
    assert_error(env.act(target, "permit", {"permit_id": "main"}), 409, "PERMIT_MISMATCH")
    assert env.act(target, "permit", {"permit_id": "second"}).status_code == 200


def test_tampered_routes_are_not_permitted(env: Env) -> None:
    target = env.register()
    env.sql(("UPDATE site_route SET path = '/other' WHERE route_id = 'about'", ()))
    assert_error(env.act(target, "permit", {"permit_id": "main"}), 409, "MANIFEST_MISMATCH")


# --- отзыв и истечение ---


def test_single_active_revision_revoke_and_renew(env: Env) -> None:
    target = env.permitted()
    assert_error(env.act(target, "permit", {"permit_id": "main"}), 409, "REVISION_STATE_CONFLICT")
    first_control = env.revisions(target)[0]["control_file"]
    second = env.post(f"/v1/targets/{target}/site-revisions").json()
    assert (second["revision_no"], second["status"]) == (2, "DRAFT")
    assert second["control_file"] != first_control  # значение своё у каждой ревизии
    assert_error(env.act(target, "permit", {"permit_id": "main"}), 409, "SITE_REVISION_ACTIVE")
    assert_error(env.act(target, "revoke"), 409, "REVISION_STATE_CONFLICT")  # DRAFT
    r = env.act(target, "revoke", no=1)
    assert (r.json()["status"], r.json()["closed_at"] is None) == ("REVOKED", False)
    assert_error(env.act(target, "revoke", no=1), 409, "REVISION_STATE_CONFLICT")
    assert_error(
        env.act(target, "permit", {"permit_id": "main"}, no=1), 409, "REVISION_STATE_CONFLICT"
    )
    assert env.act(target, "permit", {"permit_id": "main"}).json()["status"] == "PERMITTED"


def test_concurrent_permits_leave_one_active(env: Env) -> None:
    target = env.register()
    for _ in range(3):
        assert env.post(f"/v1/targets/{target}/site-revisions").status_code == 201
    base = f"/v1/targets/{target}/site-revisions"
    paths = [f"{base}/{r['id']}/permit" for r in env.revisions(target)]
    with ThreadPoolExecutor(4) as pool:
        codes = [
            r.status_code for r in pool.map(lambda p: env.post(p, {"permit_id": "main"}), paths)
        ]
    assert sorted(codes) == [200, 409, 409, 409]
    assert [r["status"] for r in env.revisions(target)].count("PERMITTED") == 1


def test_expiry_is_shown_then_recorded_and_not_undone_by_clock(env: Env) -> None:
    target = env.permitted()
    until = datetime.fromisoformat(env.revisions(target)[0]["permit"]["valid_until"])
    env.now = until - timedelta(seconds=1)
    assert env.revisions(target)[0]["status"] == "PERMITTED"
    env.now = until
    assert env.revisions(target)[0]["status"] == "EXPIRED"
    assert_error(env.act(target, "revoke"), 409, "REVISION_STATE_CONFLICT")
    env.now = NOW  # часы вернули назад: записанное истечение остаётся
    assert env.revisions(target)[0]["status"] == "EXPIRED"


def test_state_survives_restart(env: Env) -> None:
    target = env.permitted()
    before = env.revisions(target)
    env.restart()
    assert env.revisions(target) == before


# --- запуск невозможен ---


@pytest.mark.parametrize("state", ["DRAFT", "PERMITTED", "APPROVED"])
def test_audit_cannot_be_created_or_started(env: Env, state: str) -> None:
    target = env.register() if state == "DRAFT" else env.permitted()
    if state == "APPROVED":
        env.tamper_approved(target)
        assert env.revisions(target)[0]["status"] == "APPROVED"
    for mode in ("BLACK_BOX", "GRAY_BOX"):
        r = env.post("/v1/audits", {"target_id": target, "mode": mode})
        assert_error(r, 409, DISABLED)
    body = {"target_id": target, "mode": "GRAY_BOX", "auth_profile_id": str(uuid.uuid4())}
    assert_error(env.post("/v1/audits", body), 409, DISABLED)
    assert env.client.get("/v1/audits").json()["total"] == 0
    audit = env.insert_audit(target, "QUEUED")
    assert_error(env.post(f"/v1/audits/{audit}/start"), 409, DISABLED)
    assert env.client.get(f"/v1/audits/{audit}").json()["status"] == "QUEUED"
    env.assert_executors_untouched()


def test_internal_start_paths_refuse(env: Env) -> None:
    """Внутренние пути в обход API: переход состояния и запуск задания прямо в runner."""
    target = env.permitted()
    env.tamper_approved(target)
    service = env.app.state.audit_service
    queued = uuid.UUID(env.insert_audit(target, "QUEUED"))
    for web in (False, True):
        assert service._transition_to_running(queued, "e", "s", web=web) == 0
    env.sql(("DELETE FROM audit", ()))

    def job(web: bool, audit: uuid.UUID) -> ExecutionJob | WebExecutionJob:
        if not web:
            return ExecutionJob(audit, "training-lab-v1", AuditMode.BLACK_BOX, "s")
        zero = "sha256:" + "0" * 64
        return WebExecutionJob(
            audit, AuditMode.BLACK_BOX, "shop", zero, zero, "web-policy/1", (), None
        )

    for web in (False, True):
        audit = uuid.UUID(env.insert_audit(target, "RUNNING"))
        service._runner.reserve(audit)
        service._runner.launch(job(web, audit))
        assert service._runner.wait_idle(10)
        row = env.client.get(f"/v1/audits/{audit}").json()
        assert (row["status"], row["error_code"]) == ("FAILED", "EXECUTOR_START_FAILED")
    env.assert_executors_untouched()


def test_type_swap_does_not_reach_other_executor(env: Env) -> None:
    """Аудит стенда или лаборатории, у цели которого подменён тип, не запускается."""
    target = new_target(env.client)["id"]
    audit = new_audit(env.client, target)["id"]
    env.sql(
        (
            "UPDATE target SET target_type = 'EXTERNAL_SITE', lab_profile_id = NULL,"
            " site_id = 'shop' WHERE id = ?",
            (uuid.UUID(target).hex,),
        )
    )
    assert_error(env.post(f"/v1/audits/{audit}/start"), 409, DISABLED)
    env.assert_executors_untouched()


def test_lab_audit_still_runs(env: Env) -> None:
    """Положительный контроль: те же пути запускают учебный аудит."""
    env.permitted()
    audit = new_audit(env.client, new_target(env.client)["id"])["id"]
    assert env.post(f"/v1/audits/{audit}/start").status_code == 202
    env.lab.finish.set()
    done = lambda: env.client.get(f"/v1/audits/{audit}").json()["status"] == "COMPLETED"  # noqa: E731
    assert wait_for(done)
    assert env.lab.calls == 1


def test_running_audit_after_restart_blocks_and_asks_nobody(env: Env) -> None:
    target = env.permitted()
    audit = env.insert_audit(target, "RUNNING")
    env.restart()
    assert env.client.get(f"/v1/audits/{audit}").json()["status"] == "RUNNING"
    env.assert_executors_untouched()
    lab = new_audit(env.client, new_target(env.client)["id"])["id"]
    assert_error(env.post(f"/v1/audits/{lab}/start"), 503, "CONTROLLER_BLOCKED")
    env.assert_executors_untouched()


@pytest.mark.parametrize("mode", MODES)
def test_router_has_no_executor_for_sites(mode: str) -> None:
    assert ExecutorRouter(mode, FakeExecutor(), FakeWebExecutor()).foreign(TargetType.EXTERNAL_SITE)


def test_results_comparison_and_report_refuse(env: Env) -> None:
    target = env.permitted()
    a, b = env.insert_audit(target, "COMPLETED"), env.insert_audit(target, "COMPLETED")
    for path in ("summary", "endpoints", "findings", "report", "report?format=json"):
        assert_error(env.client.get(f"/v1/audits/{a}/{path}"), 409, DISABLED)
    assert_error(env.client.get(f"/v1/audits/{a}/plan"), 404, "NOT_FOUND")
    pair = {"baseline_audit_id": a, "candidate_audit_id": b}
    assert_error(env.post("/v1/comparisons", pair), 409, DISABLED)
    comparison = uuid.uuid4()
    env.sql(
        (
            "INSERT INTO comparison (id, baseline_audit_id, candidate_audit_id, algorithm_version,"
            " created_at) VALUES (?, ?, ?, 'nulltrace-diff/1', ?)",
            (comparison.hex, uuid.UUID(a).hex, uuid.UUID(b).hex, TS),
        )
    )
    for path in ("", "/endpoints", "/findings", "/report", "/report?format=json"):
        assert_error(env.client.get(f"/v1/comparisons/{comparison}{path}"), 409, DISABLED)


def test_report_format_does_not_know_sites() -> None:
    assert [t.value for t in report_schemas.TargetType] == ["TRAINING_LAB", "WEB_APPLICATION"]
    with pytest.raises(ValueError, match="EXTERNAL_SITE"):
        report_schemas.TargetType(TargetType.EXTERNAL_SITE)


# --- данные ---


def test_logs_and_errors_hold_no_input(env: Env, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    marker = "marker-7f3a"
    target = env.register()
    for r in (
        env.post(f"/v1/sites/{marker}/targets", {"name": marker}),
        env.act(target, "permit", {"permit_id": marker}),
        env.act(target, "permit", {"permit_id": "main", marker: marker}),
    ):
        assert r.status_code == 422
        assert marker not in r.text
    ours = [r.getMessage() for r in caplog.records if r.name.startswith("nulltrace")]
    assert marker not in "\n".join(ours)
    assert "shop.test" not in "\n".join(ours)


def test_every_status_is_reachable_or_documented() -> None:
    """`APPROVED` объявлен контрактом, но сервис его не записывает (T-038)."""
    source = Path(SiteService.__init__.__code__.co_filename).read_text(encoding="utf-8")
    assert "status = SiteStatus.APPROVED" not in source
    assert "ControlOutcome" not in source
    assert SiteStatus.APPROVED.value == "APPROVED"
