"""Ограничения целостности схемы 0004 (T-025): веб-цели, ревизии области, профили, планы.

Проверка на уровне SQLite (FK включены) — ограничения действуют и для записей в обход ORM.
Неизменяемость ревизий и планов — слой сервиса (T-026), здесь не проверяется. Данные вымышленные.
"""

from __future__ import annotations

import importlib.util
import sqlite3
import uuid
from collections.abc import Iterator
from pathlib import Path
from types import ModuleType

import pytest
from sqlalchemy.orm import Session, sessionmaker

from nulltrace.config import sqlite_url_for
from nulltrace.core.errors import AppError, ErrorCode
from nulltrace.db import (
    Audit,
    AuditPlan,
    AuditPlanStep,
    AuthenticationProfile,
    AuthKind,
    PlanStepRole,
    ScopePolicyRevision,
    ScopeRoute,
    ScopeStatus,
    Target,
    TargetType,
)
from nulltrace.db.migrate import current_revision, head_revision, upgrade
from nulltrace.db.restore import restore
from nulltrace.lab.policy import require_runnable

TS = "2026-12-04 10:00:00.000000"
LATER = "2026-12-04 11:00:00.000000"
D1 = "sha256:" + "a" * 64
D2 = "sha256:" + "b" * 64
FIXTURES = Path(__file__).resolve().parents[2] / ".github" / "scripts" / "restore_fixtures.py"


def _hex() -> str:
    return uuid.uuid4().hex


@pytest.fixture
def db(tmp_path: Path) -> Iterator[sqlite3.Connection]:
    path = tmp_path / "head.db"
    upgrade(sqlite_url_for(path))
    conn = sqlite3.connect(path, isolation_level=None)
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        yield conn
    finally:
        conn.close()


def _web_target(conn: sqlite3.Connection, stand: str = "catalog") -> str:
    tid = _hex()
    conn.execute(
        "INSERT INTO target (id, name, target_type, stand_id, enabled, created_at)"
        " VALUES (?, ?, 'WEB_APPLICATION', ?, 1, ?)",
        (tid, f"Web-цель {stand}", stand, TS),
    )
    return tid


def _lab_target(conn: sqlite3.Connection) -> str:
    tid = _hex()
    conn.execute(
        "INSERT INTO target (id, name, target_type, lab_profile_id, enabled, created_at)"
        " VALUES (?, 'Учебная цель', 'TRAINING_LAB', 'training-lab-v1', 1, ?)",
        (tid, TS),
    )
    return tid


def _revision(
    conn: sqlite3.Connection,
    target_id: str,
    no: int = 1,
    status: str = "DRAFT",
    *,
    target_type: str = "WEB_APPLICATION",
    approved_at: str | None = None,
    revoked_at: str | None = None,
    revocation_code: str | None = None,
    digest: str = D1,
    declaration: int = 1,
) -> str:
    rid = _hex()
    conn.execute(
        "INSERT INTO scope_policy_revision (id, target_id, target_type, revision_no,"
        " manifest_digest, status, declaration, declared_at, approved_at, revoked_at,"
        " revocation_code) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            rid,
            target_id,
            target_type,
            no,
            digest,
            status,
            declaration,
            TS,
            approved_at,
            revoked_at,
            revocation_code,
        ),
    )
    return rid


def _profile(conn: sqlite3.Connection, target_id: str, target_type: str = "WEB_APPLICATION") -> str:
    pid = _hex()
    conn.execute(
        "INSERT INTO authentication_profile (id, target_id, target_type, manifest_digest,"
        " auth_kind, auth_slot, created_at) VALUES (?, ?, ?, ?, 'FORM_TEST_SESSION',"
        " 'catalog-test-user', ?)",
        (pid, target_id, target_type, D1, TS),
    )
    return pid


def _audit(conn: sqlite3.Connection, target_id: str, mode: str = "BLACK_BOX") -> str:
    aid = _hex()
    conn.execute(
        "INSERT INTO audit (id, target_id, mode, status, created_at) VALUES (?, ?, ?, 'QUEUED', ?)",
        (aid, target_id, mode, TS),
    )
    return aid


def _plan(
    conn: sqlite3.Connection,
    audit_id: str,
    target_id: str,
    revision_id: str,
    mode: str = "BLACK_BOX",
    auth_profile_id: str | None = None,
    auth_context_digest: str | None = None,
) -> None:
    conn.execute(
        "INSERT INTO audit_plan (audit_id, target_id, mode, revision_id, auth_profile_id,"
        " manifest_digest, policy_version, plan_digest, route_set_digest, auth_context_digest,"
        " created_at) VALUES (?, ?, ?, ?, ?, ?, 'web-policy/1', ?, ?, ?, ?)",
        (
            audit_id,
            target_id,
            mode,
            revision_id,
            auth_profile_id,
            D1,
            D2,
            D1,
            auth_context_digest,
            TS,
        ),
    )


def _step(
    conn: sqlite3.Connection,
    audit_id: str,
    ordinal: int,
    role: str = "ROUTE",
    route_id: str | None = "catalog-list",
    method: str = "GET",
    path: str = "/catalog/{item_id}",
    expected_status: int | None = None,
) -> None:
    conn.execute(
        "INSERT INTO audit_plan_step (audit_id, ordinal, role, route_id, method, path_template,"
        " expected_status) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (audit_id, ordinal, role, route_id, method, path, expected_status),
    )


def _rejected(conn: sqlite3.Connection, sql: str, params: tuple[object, ...] = ()) -> None:
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(sql, params)


# --- target -----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("target_type", "lab", "stand"),
    [
        ("TRAINING_LAB", None, None),
        ("TRAINING_LAB", "training-lab-v1", "catalog"),
        ("WEB_APPLICATION", None, None),
        ("WEB_APPLICATION", "training-lab-v1", "catalog"),
        ("WEB_APPLICATION", None, "Bad_Stand"),
        ("WEB_APPLICATION", None, "-catalog"),
        ("OTHER", None, "catalog"),
    ],
)
def test_target_type_consistency(
    db: sqlite3.Connection, target_type: str, lab: str | None, stand: str | None
) -> None:
    _rejected(
        db,
        "INSERT INTO target (id, name, target_type, lab_profile_id, stand_id, enabled, created_at)"
        " VALUES (?, 'x', ?, ?, ?, 1, ?)",
        (_hex(), target_type, lab, stand, TS),
    )


def test_valid_targets_of_both_types(db: sqlite3.Connection) -> None:
    _lab_target(db)
    _web_target(db)
    assert db.execute("SELECT count(*) FROM target").fetchone() == (2,)


# --- scope_policy_revision ----------------------------------------------------------------------


def test_revision_only_for_web_target(db: sqlite3.Connection) -> None:
    lab = _lab_target(db)
    # Тип ревизии фиксирован CHECK; ложная пара (lab, WEB_APPLICATION) отклоняется составным FK.
    with pytest.raises(sqlite3.IntegrityError):
        _revision(db, lab)
    with pytest.raises(sqlite3.IntegrityError):
        _revision(db, lab, target_type="TRAINING_LAB")


def test_revision_formats_and_status(db: sqlite3.Connection) -> None:
    tid = _web_target(db)
    bad: list[dict[str, object]] = [
        {"no": 0},
        {"digest": "sha256:" + "A" * 64},
        {"digest": "sha256:" + "a" * 63},
        {"declaration": 0},
        {"status": "APPROVED"},  # без approved_at
        {"status": "DRAFT", "approved_at": LATER},
        {"status": "REVOKED", "revoked_at": LATER},  # без кода отзыва
        {"status": "REVOKED", "revoked_at": LATER, "revocation_code": "bad code"},
        {"status": "APPROVED", "approved_at": "2026-12-03 10:00:00.000000"},  # раньше декларации
        {"status": "UNKNOWN"},
    ]
    for n, kwargs in enumerate(bad, start=1):
        kwargs.setdefault("no", n)
        with pytest.raises(sqlite3.IntegrityError):
            _revision(db, tid, **kwargs)  # type: ignore[arg-type]
    _revision(db, tid, 1)
    _revision(db, tid, 2, "APPROVED", approved_at=LATER)
    _revision(
        db, tid, 3, "REVOKED", approved_at=LATER, revoked_at=LATER, revocation_code="SCOPE_REVOKED"
    )
    with pytest.raises(sqlite3.IntegrityError):  # повтор номера ревизии цели
        _revision(db, tid, 1)


def test_single_approved_revision_per_target(db: sqlite3.Connection) -> None:
    tid, other = _web_target(db), _web_target(db, "shop")
    _revision(db, tid, 1, "APPROVED", approved_at=LATER)
    with pytest.raises(sqlite3.IntegrityError):
        _revision(db, tid, 2, "APPROVED", approved_at=LATER)
    _revision(db, other, 1, "APPROVED", approved_at=LATER)
    _revision(db, tid, 2, "DRAFT")


def test_web_target_with_revision_cannot_be_deleted(db: sqlite3.Connection) -> None:
    tid = _web_target(db)
    _revision(db, tid)
    _rejected(db, "DELETE FROM target WHERE id = ?", (tid,))


# --- scope_route ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("route_id", "method", "path"),
    [
        ("catalog-list", "POST", "/catalog"),
        ("catalog-list", "DELETE", "/catalog"),
        ("Catalog", "GET", "/catalog"),
        ("", "GET", "/catalog"),
        ("a" * 33, "GET", "/catalog"),
        ("catalog-list", "GET", "catalog"),
        ("catalog-list", "GET", "/catalog?id=1"),
        ("catalog-list", "GET", "/catalog#top"),
    ],
)
def test_scope_route_rejects(db: sqlite3.Connection, route_id: str, method: str, path: str) -> None:
    rid = _revision(db, _web_target(db))
    _rejected(
        db,
        "INSERT INTO scope_route (revision_id, route_id, method, path_template)"
        " VALUES (?, ?, ?, ?)",
        (rid, route_id, method, path),
    )


def test_scope_route_cascade_with_revision(db: sqlite3.Connection) -> None:
    rid = _revision(db, _web_target(db))
    for route, method in (("catalog-list", "GET"), ("catalog-head", "HEAD")):
        db.execute(
            "INSERT INTO scope_route (revision_id, route_id, method, path_template)"
            " VALUES (?, ?, ?, '/catalog')",
            (rid, route, method),
        )
    _rejected(
        db,
        "INSERT INTO scope_route (revision_id, route_id, method, path_template)"
        " VALUES (?, 'catalog-list', 'GET', '/other')",
        (rid,),
    )
    db.execute("DELETE FROM scope_policy_revision WHERE id = ?", (rid,))
    assert db.execute("SELECT count(*) FROM scope_route").fetchone() == (0,)


# --- authentication_profile -------------------------------------------------------------------


def test_auth_profile_only_for_web_target(db: sqlite3.Connection) -> None:
    lab = _lab_target(db)
    with pytest.raises(sqlite3.IntegrityError):
        _profile(db, lab)
    with pytest.raises(sqlite3.IntegrityError):
        _profile(db, lab, "TRAINING_LAB")
    web = _web_target(db)
    _profile(db, web)
    _rejected(
        db,
        "INSERT INTO authentication_profile (id, target_id, target_type, manifest_digest,"
        " auth_kind, auth_slot, created_at) VALUES (?, ?, 'WEB_APPLICATION', ?, 'PASSWORD',"
        " 'slot', ?)",
        (_hex(), web, D1, TS),
    )
    _rejected(
        db,
        "INSERT INTO authentication_profile (id, target_id, target_type, manifest_digest,"
        " auth_kind, auth_slot, created_at) VALUES (?, ?, 'WEB_APPLICATION', ?,"
        " 'FORM_TEST_SESSION', 'Secret Slot', ?)",
        (_hex(), web, D1, TS),
    )


# --- audit_plan -------------------------------------------------------------------------------


def test_plan_black_and_gray_box(db: sqlite3.Connection) -> None:
    tid = _web_target(db)
    rid = _revision(db, tid, 1, "APPROVED", approved_at=LATER)
    pid = _profile(db, tid)
    black, gray = _audit(db, tid), _audit(db, tid, "GRAY_BOX")
    with pytest.raises(sqlite3.IntegrityError):  # BLACK_BOX с профилем
        _plan(db, black, tid, rid, auth_profile_id=pid, auth_context_digest=D2)
    with pytest.raises(sqlite3.IntegrityError):  # GRAY_BOX без профиля
        _plan(db, gray, tid, rid, "GRAY_BOX")
    with pytest.raises(sqlite3.IntegrityError):  # GRAY_BOX без контекста аутентификации
        _plan(db, gray, tid, rid, "GRAY_BOX", pid)
    _plan(db, black, tid, rid)
    _plan(db, gray, tid, rid, "GRAY_BOX", pid, D2)
    assert db.execute("SELECT count(*) FROM audit_plan").fetchone() == (2,)


def test_plan_mode_must_match_audit(db: sqlite3.Connection) -> None:
    tid = _web_target(db)
    rid = _revision(db, tid)
    pid = _profile(db, tid)
    black = _audit(db, tid)
    with pytest.raises(sqlite3.IntegrityError):
        _plan(db, black, tid, rid, "GRAY_BOX", pid, D2)


def test_plan_rejects_foreign_target_objects(db: sqlite3.Connection) -> None:
    tid, other = _web_target(db), _web_target(db, "shop")
    own_rev, foreign_rev = _revision(db, tid), _revision(db, other)
    foreign_profile = _profile(db, other)
    audit = _audit(db, tid)
    with pytest.raises(sqlite3.IntegrityError):  # target_id плана не совпадает с аудитом
        _plan(db, audit, other, foreign_rev)
    with pytest.raises(sqlite3.IntegrityError):  # ревизия другой цели
        _plan(db, audit, tid, foreign_rev)
    gray = _audit(db, tid, "GRAY_BOX")
    with pytest.raises(sqlite3.IntegrityError):  # профиль другой цели
        _plan(db, gray, tid, own_rev, "GRAY_BOX", foreign_profile, D2)
    with pytest.raises(sqlite3.IntegrityError):  # несуществующий аудит
        _plan(db, _hex(), tid, own_rev)


def test_plan_restrict_and_cascade(db: sqlite3.Connection) -> None:
    tid = _web_target(db)
    rid = _revision(db, tid)
    pid = _profile(db, tid)
    audit = _audit(db, tid, "GRAY_BOX")
    _plan(db, audit, tid, rid, "GRAY_BOX", pid, D2)
    _step(db, audit, 1)
    _rejected(db, "DELETE FROM scope_policy_revision WHERE id = ?", (rid,))
    _rejected(db, "DELETE FROM authentication_profile WHERE id = ?", (pid,))
    db.execute("DELETE FROM audit WHERE id = ?", (audit,))
    assert db.execute("SELECT count(*) FROM audit_plan").fetchone() == (0,)
    assert db.execute("SELECT count(*) FROM audit_plan_step").fetchone() == (0,)
    db.execute("DELETE FROM scope_policy_revision WHERE id = ?", (rid,))


# --- audit_plan_step --------------------------------------------------------------------------


def test_plan_step_role_consistency(db: sqlite3.Connection) -> None:
    tid = _web_target(db)
    rid = _revision(db, tid)
    audit = _audit(db, tid)
    _plan(db, audit, tid, rid)
    bad: list[dict[str, object]] = [
        {"route_id": None},
        {"method": "POST"},
        {"expected_status": 200},
        {"route_id": "Bad_Route"},
        {"path": "/catalog?x=1"},
        {"role": "AUTH_LOGIN", "method": "POST", "path": "/login", "expected_status": 302},
        {"role": "UNKNOWN", "route_id": None, "expected_status": 200},
    ]
    for n, kwargs in enumerate(bad, start=10):
        with pytest.raises(sqlite3.IntegrityError):
            _step(db, audit, n, **kwargs)  # type: ignore[arg-type]
    _step(db, audit, 1, "AUTH_LOGIN", None, "POST", "/login", 302)
    _step(db, audit, 2, "AUTH_VERIFY", None, "GET", "/account", 200)
    _step(db, audit, 3)
    _step(db, audit, 4, route_id="catalog-head", method="HEAD")
    _step(db, audit, 5, "AUTH_LOGOUT", None, "POST", "/logout", 302)
    _step(db, audit, 6, "AUTH_POST_LOGOUT_VERIFY", None, "GET", "/account", 302)
    with pytest.raises(sqlite3.IntegrityError):  # маршрут дважды в плане
        _step(db, audit, 7)
    with pytest.raises(sqlite3.IntegrityError):  # повтор порядкового номера
        _step(db, audit, 3, route_id="catalog-other")


# Ревью T-025 #1, M1: каждый отрицательный случай отличается от корректной строки одним полем и
# отклоняется именно ожидаемым CHECK (имя ограничения в сообщении SQLite). NULL в CHECK SQLite
# считается выполненным условием, дробные значения столбца INTEGER сохраняются как REAL.

AUTH_STEP: dict[str, object] = {
    "ordinal": 1,
    "role": "AUTH_VERIFY",
    "route_id": None,
    "method": "GET",
    "path_template": "/account",
    "expected_status": 200,
}
ROUTE_STEP: dict[str, object] = {
    "ordinal": 1,
    "role": "ROUTE",
    "route_id": "catalog-list",
    "method": "GET",
    "path_template": "/catalog",
    "expected_status": None,
}
ROLE = "ck_audit_plan_step_role_consistency"
ORDINAL = "ck_audit_plan_step_ordinal_positive"


@pytest.fixture
def plan_audit(db: sqlite3.Connection) -> str:
    tid = _web_target(db)
    audit = _audit(db, tid)
    _plan(db, audit, tid, _revision(db, tid))
    return audit


def _insert_step(conn: sqlite3.Connection, audit_id: str, row: dict[str, object]) -> None:
    conn.execute(
        "INSERT INTO audit_plan_step (audit_id, ordinal, role, route_id, method, path_template,"
        " expected_status) VALUES (:audit_id, :ordinal, :role, :route_id, :method,"
        " :path_template, :expected_status)",
        {"audit_id": audit_id, **row},
    )


def _accepted_then_removed(conn: sqlite3.Connection, audit_id: str, row: dict[str, object]) -> None:
    """Базовая строка корректна: вставка проходит (затем удаляется, чтобы не мешать)."""
    _insert_step(conn, audit_id, row)
    conn.execute("DELETE FROM audit_plan_step WHERE audit_id = ?", (audit_id,))


@pytest.mark.parametrize(
    ("base", "change", "constraint"),
    [
        (AUTH_STEP, {"expected_status": None}, ROLE),
        (AUTH_STEP, {"expected_status": 200.5}, ROLE),
        (AUTH_STEP, {"expected_status": "abc"}, ROLE),
        (AUTH_STEP, {"expected_status": 99}, ROLE),
        (AUTH_STEP, {"expected_status": 600}, ROLE),
        (AUTH_STEP, {"route_id": "catalog-list"}, ROLE),
        (AUTH_STEP, {"method": "DELETE"}, ROLE),
        ({**AUTH_STEP, "role": "AUTH_LOGIN", "method": "POST"}, {"expected_status": None}, ROLE),
        (ROUTE_STEP, {"expected_status": 200}, ROLE),
        (ROUTE_STEP, {"route_id": None}, ROLE),
        (ROUTE_STEP, {"method": "POST"}, ROLE),
        (ROUTE_STEP, {"ordinal": 1.5}, ORDINAL),
        (ROUTE_STEP, {"ordinal": 0}, ORDINAL),
        (ROUTE_STEP, {"ordinal": -1}, ORDINAL),
        (ROUTE_STEP, {"ordinal": "x"}, ORDINAL),
    ],
)
def test_plan_step_single_field_rejected_by_expected_check(
    db: sqlite3.Connection,
    plan_audit: str,
    base: dict[str, object],
    change: dict[str, object],
    constraint: str,
) -> None:
    _accepted_then_removed(db, plan_audit, base)
    with pytest.raises(sqlite3.IntegrityError, match=f"CHECK constraint failed: {constraint}$"):
        _insert_step(db, plan_audit, {**base, **change})


@pytest.mark.parametrize("status", [100, 200, 302, 599, 200.0, "302"])
def test_plan_step_auth_expected_status_valid(
    db: sqlite3.Connection, plan_audit: str, status: object
) -> None:
    """Границы диапазона; 200.0 и '302' приводятся SQLite к INTEGER (affinity) и допустимы."""
    _insert_step(db, plan_audit, {**AUTH_STEP, "expected_status": status})
    row = db.execute("SELECT typeof(expected_status) FROM audit_plan_step").fetchone()
    assert row == ("integer",)


@pytest.mark.parametrize(
    ("change", "constraint"),
    [
        ({"no": 1.5}, "ck_scope_policy_revision_revision_no_positive"),
        ({"no": 0}, "ck_scope_policy_revision_revision_no_positive"),
        ({"no": "x"}, "ck_scope_policy_revision_revision_no_positive"),
    ],
)
def test_revision_no_must_be_positive_integer(
    db: sqlite3.Connection, change: dict[str, object], constraint: str
) -> None:
    tid = _web_target(db)
    rid = _revision(db, tid, 1)
    db.execute("DELETE FROM scope_policy_revision WHERE id = ?", (rid,))
    with pytest.raises(sqlite3.IntegrityError, match=f"CHECK constraint failed: {constraint}$"):
        _revision(db, tid, **change)  # type: ignore[arg-type]


# --- ORM и совместимость -----------------------------------------------------------------------


def test_orm_round_trip(tmp_path: Path) -> None:
    from nulltrace.db import make_engine

    path = tmp_path / "orm.db"
    url = sqlite_url_for(path)
    upgrade(url)
    engine = make_engine(url)
    factory = sessionmaker(engine)
    try:
        with factory() as s:
            target = Target(
                name="Web-цель ORM",
                target_type=TargetType.WEB_APPLICATION,
                lab_profile_id=None,
                stand_id="catalog",
                enabled=True,
            )
            s.add(target)
            s.flush()
            revision = ScopePolicyRevision(
                target_id=target.id, revision_no=1, manifest_digest=D1, declaration=True
            )
            revision.routes.append(
                ScopeRoute(route_id="catalog-list", method="GET", path_template="/catalog")
            )
            profile = AuthenticationProfile(
                target_id=target.id,
                manifest_digest=D1,
                auth_kind=AuthKind.FORM_TEST_SESSION,
                secret_slot="catalog-test-user",  # noqa: S106 - имя слота, не секрет
            )
            audit = Audit(target_id=target.id, mode="GRAY_BOX")
            s.add_all([revision, profile, audit])
            s.flush()
            plan = AuditPlan(
                audit_id=audit.id,
                target_id=target.id,
                mode="GRAY_BOX",
                revision_id=revision.id,
                auth_profile_id=profile.id,
                manifest_digest=D1,
                policy_version="web-policy/1",
                plan_digest=D2,
                route_set_digest=D1,
                auth_context_digest=D2,
            )
            plan.steps.append(
                AuditPlanStep(
                    ordinal=1,
                    role=PlanStepRole.ROUTE,
                    route_id="catalog-list",
                    method="GET",
                    path_template="/catalog",
                )
            )
            s.add(plan)
            s.commit()
            ids = (target.id, audit.id)
        with factory() as s2:
            _check_loaded(s2, *ids)
    finally:
        engine.dispose()


def _check_loaded(s: Session, target_id: uuid.UUID, audit_id: uuid.UUID) -> None:
    target = s.get(Target, target_id)
    assert target is not None and target.target_type is TargetType.WEB_APPLICATION
    assert target.lab_profile_id is None and target.stand_id == "catalog"
    plan = s.get(AuditPlan, audit_id)
    assert plan is not None
    assert [st.route_id for st in plan.steps] == ["catalog-list"]
    revision = s.get(ScopePolicyRevision, plan.revision_id)
    assert revision is not None and revision.status is ScopeStatus.DRAFT
    assert [r.route_id for r in revision.routes] == ["catalog-list"]


def test_require_runnable_rejects_web_target_without_profile() -> None:
    with pytest.raises(AppError) as exc:
        require_runnable(None, True)
    assert exc.value.code is ErrorCode.LAB_PROFILE_UNAVAILABLE


def _fixtures() -> ModuleType:
    spec = importlib.util.spec_from_file_location("restore_fixtures_t025", FIXTURES)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_restore_of_v010_copy_migrates_to_head(tmp_path: Path) -> None:
    fixtures = _fixtures()
    data = tmp_path / "data"
    data.mkdir()
    working = data / "nulltrace.db"
    fixtures.build("current", working, "WORKING")
    backup = tmp_path / "backup-v010.db"
    fixtures.build("v010", backup, "BACKUP-v010")
    result = restore(backup, working)
    assert result.check.source_revision == "0003" and result.check.needs_migration
    url = sqlite_url_for(working)
    assert current_revision(url) == head_revision(url) == "0004"
    conn = sqlite3.connect(working)
    try:
        rows = conn.execute("SELECT name, target_type, stand_id FROM target").fetchall()
    finally:
        conn.close()
    assert rows == [("Цель восстановления BACKUP-v010", "TRAINING_LAB", None)]
