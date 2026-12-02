"""Проверки по ревью PR #4 (T-012).

- Правила форматов в Python-валидаторах и CHECK SQLite совпадают (lab_profile_id, error_code, path).
- Аудит, участвующий в сравнении, удалить нельзя (RESTRICT), в роли и baseline, и candidate.
- Имена ограничений и индексов в схеме из миграции совпадают со схемой из моделей.
"""

from __future__ import annotations

import re
import sqlite3
import uuid
from collections.abc import Callable
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from nulltrace.config import sqlite_url_for
from nulltrace.db import AuditStatus, Base, Comparison, session_scope
from nulltrace.db.migrate import upgrade
from nulltrace.db.models import ERROR_CODE_RE, LAB_PROFILE_ID_RE, PATH_MAX
from tests.factories import add_audit, add_target

TS = "2026-12-02 10:00:00.000000"


def _db_accepts(factory: sessionmaker[Session], sql: str, params: dict[str, object]) -> bool:
    try:
        with session_scope(factory) as s:
            s.execute(text(sql), params)
    except IntegrityError as exc:
        assert "CHECK" in str(exc.orig)
        return False
    return True


# --- совпадение правил Python и SQLite -----------------------------------------------------------

LAB_PROFILE_SAMPLES = [
    "juice-shop",
    "lab_1",
    "a",
    "0day",
    "a" * 64,
    "a" * 65,
    "-leading-dash",
    "_leading_underscore",
    "Upper",
    "has space",
    "dot.ted",
    "../etc",
    "",
    "кириллица",
]


@pytest.mark.parametrize("value", LAB_PROFILE_SAMPLES)
def test_lab_profile_id_python_and_sqlite_agree(factory: sessionmaker[Session], value: str) -> None:
    py_ok = LAB_PROFILE_ID_RE.fullmatch(value) is not None
    db_ok = _db_accepts(
        factory,
        "INSERT INTO target (id, name, lab_profile_id, enabled, created_at)"
        " VALUES (:id, :name, :p, 1, :ts)",
        {"id": uuid.uuid4().hex, "name": uuid.uuid4().hex, "p": value, "ts": TS},
    )
    assert py_ok == db_ok, f"{value!r}: python={py_ok} sqlite={db_ok}"


ERROR_CODE_SAMPLES = [
    "ENGINE_TIMEOUT",
    "A",
    "A1_B2",
    "A" * 64,
    "A" * 65,
    "lower",
    "_LEADING",
    "1DIGIT",
    "WITH-DASH",
    "WITH SPACE",
    "",
]


@pytest.mark.parametrize("value", ERROR_CODE_SAMPLES)
def test_error_code_python_and_sqlite_agree(factory: sessionmaker[Session], value: str) -> None:
    with session_scope(factory) as s:
        target_id = add_target(s).id
    py_ok = ERROR_CODE_RE.fullmatch(value) is not None
    db_ok = _db_accepts(
        factory,
        "INSERT INTO audit (id, target_id, mode, status, created_at, finished_at, error_code)"
        " VALUES (:id, :t, 'BLACK_BOX', 'FAILED', :ts, :ts, :code)",
        {"id": uuid.uuid4().hex, "t": target_id.hex, "ts": TS, "code": value},
    )
    assert py_ok == db_ok, f"{value!r}: python={py_ok} sqlite={db_ok}"


def _py_path_ok(value: str) -> bool:
    return (
        value.startswith("/") and "?" not in value and "#" not in value and len(value) <= PATH_MAX
    )


PATH_SAMPLES = [
    "/",
    "/rest/products",
    "/a/b/c.json",
    "/" + "a" * (PATH_MAX - 1),
    "/" + "a" * PATH_MAX,
    "/login?user=x",
    "/page#frag",
    "relative",
    "",
    "http://lab/x",
]


@pytest.mark.parametrize("value", PATH_SAMPLES)
def test_endpoint_path_python_and_sqlite_agree(factory: sessionmaker[Session], value: str) -> None:
    with session_scope(factory) as s:
        audit_id = add_audit(s, add_target(s)).id
    db_ok = _db_accepts(
        factory,
        "INSERT INTO endpoint (id, audit_id, method, path, status_code)"
        " VALUES (:id, :a, 'GET', :p, 200)",
        {"id": uuid.uuid4().hex, "a": audit_id.hex, "p": value},
    )
    assert _py_path_ok(value) == db_ok, f"{value!r}"


# --- политика удаления аудитов в сравнениях ------------------------------------------------------


@pytest.mark.parametrize("role", ["baseline", "candidate"])
def test_audit_used_in_comparison_cannot_be_deleted(
    factory: sessionmaker[Session], role: str
) -> None:
    with session_scope(factory) as s:
        target = add_target(s)
        baseline = add_audit(s, target, status=AuditStatus.COMPLETED)
        candidate = add_audit(s, target, status=AuditStatus.COMPLETED)
        s.add(
            Comparison(
                baseline_audit_id=baseline.id,
                candidate_audit_id=candidate.id,
                algorithm_version="1",
            )
        )
        victim = baseline.id if role == "baseline" else candidate.id

    with pytest.raises(IntegrityError, match="FOREIGN KEY"), session_scope(factory) as s:
        s.execute(text("DELETE FROM audit WHERE id = :id"), {"id": victim.hex})

    with session_scope(factory) as s:
        assert s.execute(text("SELECT count(*) FROM audit")).scalar_one() == 2
        assert s.execute(text("SELECT count(*) FROM comparison")).scalar_one() == 1


def test_audit_can_be_deleted_after_its_comparison_is_removed(
    factory: sessionmaker[Session],
) -> None:
    with session_scope(factory) as s:
        target = add_target(s)
        a1 = add_audit(s, target, status=AuditStatus.COMPLETED)
        a2 = add_audit(s, target, status=AuditStatus.COMPLETED)
        comparison = Comparison(
            baseline_audit_id=a1.id, candidate_audit_id=a2.id, algorithm_version="1"
        )
        s.add(comparison)
    with session_scope(factory) as s:
        s.execute(text("DELETE FROM comparison"))
        s.execute(text("DELETE FROM audit WHERE id = :id"), {"id": a1.id.hex})
        assert s.execute(text("SELECT count(*) FROM audit")).scalar_one() == 1


# --- имена ограничений и индексов: миграция = модели --------------------------------------------


def _schema_names(db_file: Path) -> dict[str, set[str]]:
    conn = sqlite3.connect(db_file)
    try:
        rows = conn.execute(
            "SELECT type, name, sql FROM sqlite_master"
            " WHERE name NOT LIKE 'sqlite_%' AND name != 'alembic_version'"
        ).fetchall()
    finally:
        conn.close()
    constraints: set[str] = set()
    indexes: set[str] = set()
    for kind, name, sql in rows:
        if kind == "table":
            constraints.update(f"{name}.{c}" for c in re.findall(r"CONSTRAINT (\w+)", sql))
        elif kind == "index":
            indexes.add(name)
    return {"constraints": constraints, "indexes": indexes}


def test_constraint_and_index_names_match_models(tmp_path: Path) -> None:
    models_db = tmp_path / "models.db"
    engine = create_engine(sqlite_url_for(models_db))
    Base.metadata.create_all(engine)
    engine.dispose()

    migrated_db = tmp_path / "migrated.db"
    upgrade(sqlite_url_for(migrated_db))

    from_models = _schema_names(models_db)
    from_migration = _schema_names(migrated_db)
    assert from_migration == from_models
    # Ограничения перечислений названы по naming convention, а не просто именем перечисления.
    assert {"audit.ck_audit_mode", "audit.ck_audit_status"} <= from_migration["constraints"]


def test_every_check_constraint_is_named(tmp_path: Path) -> None:
    migrated_db = tmp_path / "migrated.db"
    upgrade(sqlite_url_for(migrated_db))
    conn = sqlite3.connect(migrated_db)
    try:
        sqls: list[str] = [
            r[0]
            for r in conn.execute(
                "SELECT sql FROM sqlite_master WHERE type = 'table' AND name != 'alembic_version'"
            )
        ]
    finally:
        conn.close()
    checks: Callable[[str], int] = lambda sql: len(re.findall(r"\bCHECK\s*\(", sql))  # noqa: E731
    named: Callable[[str], int] = lambda sql: len(  # noqa: E731
        re.findall(r"CONSTRAINT \w+ CHECK\s*\(", sql)
    )
    assert all(checks(sql) == named(sql) for sql in sqls)
