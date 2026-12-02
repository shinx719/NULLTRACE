"""Транзакции, UTC, сохранность данных, конфигурация, отсутствие чувствительных полей."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from sqlalchemy import inspect, text
from sqlalchemy.exc import IntegrityError, StatementError
from sqlalchemy.orm import Session, sessionmaker

from nulltrace.config import DATA_DIR_ENV, DATABASE_URL_ENV, load_settings, sqlite_url_for
from nulltrace.db import Base, Target, make_engine, make_session_factory, session_scope
from nulltrace.db.migrate import upgrade
from tests.factories import add_audit, add_finding, add_target

# --- транзакции ----------------------------------------------------------------------------------


def test_exception_rolls_back_whole_transaction(factory: sessionmaker[Session]) -> None:
    class BoomError(Exception):
        pass

    with pytest.raises(BoomError), session_scope(factory) as s:
        add_target(s, name="will-be-rolled-back")
        raise BoomError

    with session_scope(factory) as s:
        assert s.query(Target).count() == 0


def test_integrity_error_rolls_back_earlier_writes(factory: sessionmaker[Session]) -> None:
    with pytest.raises(IntegrityError), session_scope(factory) as s:
        audit = add_audit(s, add_target(s, name="first"))
        add_finding(s, audit, fingerprint="dup")
        add_finding(s, audit, fingerprint="dup")

    with session_scope(factory) as s:
        assert s.query(Target).count() == 0


def test_raw_sql_runs_inside_explicit_transaction(factory: sessionmaker[Session]) -> None:
    """Явный BEGIN: даже запись через сырой SQL откатывается."""
    with pytest.raises(RuntimeError), session_scope(factory) as s:
        s.execute(
            text(
                "INSERT INTO target (id, name, lab_profile_id, enabled, created_at)"
                " VALUES ('0123456789abcdef0123456789abcdef', 'raw', 'lab', 1,"
                " '2026-12-02 10:00:00.000000')"
            )
        )
        raise RuntimeError

    with session_scope(factory) as s:
        assert s.query(Target).count() == 0


def test_committed_data_survives_engine_restart(db_url: str) -> None:
    upgrade(db_url)
    engine = make_engine(db_url)
    with session_scope(make_session_factory(engine)) as s:
        add_target(s, name="persistent")
    engine.dispose()

    engine2 = make_engine(db_url)
    try:
        with session_scope(make_session_factory(engine2)) as s:
            assert [t.name for t in s.query(Target)] == ["persistent"]
    finally:
        engine2.dispose()


# --- UTC -----------------------------------------------------------------------------------------


def test_naive_datetime_is_rejected(factory: sessionmaker[Session]) -> None:
    with pytest.raises(StatementError, match="часовым поясом"), session_scope(factory) as s:
        add_target(s, created_at=datetime(2026, 12, 2, 10, 0, 0))


def test_datetimes_are_stored_and_returned_in_utc(factory: sessionmaker[Session]) -> None:
    almaty = timezone(timedelta(hours=5))
    local = datetime(2026, 12, 2, 15, 0, 0, tzinfo=almaty)
    with session_scope(factory) as s:
        target_id = add_target(s, created_at=local).id

    with session_scope(factory) as s:
        raw = s.execute(
            text("SELECT created_at FROM target WHERE id = :id"), {"id": target_id.hex}
        ).scalar_one()
        assert raw.startswith("2026-12-02 10:00:00")
        loaded = s.get(Target, target_id)
        assert loaded is not None
        assert loaded.created_at.utcoffset() == timedelta(0)
        assert loaded.created_at == local


def test_default_timestamps_are_utc(factory: sessionmaker[Session]) -> None:
    with session_scope(factory) as s:
        target_id = add_target(s).id
    with session_scope(factory) as s:
        target = s.get(Target, target_id)
        assert target is not None
        assert target.created_at.utcoffset() == timedelta(0)


# --- конфигурация --------------------------------------------------------------------------------


def test_settings_default_to_data_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(DATA_DIR_ENV, str(tmp_path / "store"))
    assert load_settings().database_url == sqlite_url_for(tmp_path / "store" / "nulltrace.db")


def test_database_url_override(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(DATABASE_URL_ENV, "sqlite:///:memory:")
    assert load_settings().database_url == "sqlite:///:memory:"


def test_non_sqlite_url_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(DATABASE_URL_ENV, "postgresql://user@host/db")
    with pytest.raises(ValueError, match="SQLite"):
        load_settings()


# --- REQ-040: в схеме нет полей для секретов и сырых HTTP-сообщений ------------------------------
# Важно: этот тест проверяет только ИМЕНА колонок. Отсутствие «чувствительных» колонок
# не гарантирует, что секреты не попадут в строковые поля (title, remediation, path, rule_id).
# Проверка содержимого — в нормализации (T-016) и в сканере маркерных значений по БД, логам
# и отчётам (T-020).

FORBIDDEN_COLUMN_FRAGMENTS = (
    "password",
    "passwd",
    "secret",
    "token",
    "cookie",
    "authorization",
    "header",
    "credential",
    "url",
    "query",
    "request",
    "response",
    "body",
    "raw",
)


def test_schema_has_no_sensitive_columns() -> None:
    columns = [f"{t.name}.{c.name}" for t in Base.metadata.sorted_tables for c in t.columns]
    offending = [c for c in columns if any(f in c.lower() for f in FORBIDDEN_COLUMN_FRAGMENTS)]
    assert offending == []


def test_migrated_schema_has_no_sensitive_columns(db_url: str) -> None:
    upgrade(db_url)
    engine = make_engine(db_url)
    try:
        insp = inspect(engine)
        columns = [f"{t}.{c['name']}" for t in insp.get_table_names() for c in insp.get_columns(t)]
    finally:
        engine.dispose()
    offending = [c for c in columns if any(f in c.lower() for f in FORBIDDEN_COLUMN_FRAGMENTS)]
    assert offending == []
