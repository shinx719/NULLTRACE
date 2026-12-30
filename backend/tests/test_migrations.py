from __future__ import annotations

from pathlib import Path

import pytest
from alembic.autogenerate import compare_metadata
from alembic.runtime.migration import MigrationContext
from sqlalchemy import inspect

from nulltrace.config import DATABASE_URL_ENV, sqlite_url_for
from nulltrace.db import Base, make_engine
from nulltrace.db.migrate import current_revision, downgrade, head_revision, main, upgrade

EXPECTED_TABLES = {
    "target",
    "audit",
    "endpoint",
    "finding",
    "finding_occurrence",
    "comparison",
    # T-025 (миграция 0004, D-025): веб-цели — области, профили аутентификации, планы аудита.
    "scope_policy_revision",
    "scope_route",
    "authentication_profile",
    "audit_plan",
    "audit_plan_step",
    # T-029 (миграция 0005): снимок наблюдений веб-аудита и наблюдения шагов плана.
    "web_observation_snapshot",
    "web_step_observation",
    # T-030 (миграция 0006): состояние тестовой сессии GRAY_BOX.
    "web_session_outcome",
    # T-036 (миграция 0007): внешние сайты — разрешения, ревизии, маршруты, контроль.
    "site_permit",
    "site_revision",
    "site_route",
    "site_control",
    "alembic_version",
}


def _tables(db_url: str) -> set[str]:
    engine = make_engine(db_url)
    try:
        return set(inspect(engine).get_table_names())
    finally:
        engine.dispose()


def test_clean_database_is_created_by_migration(db_url: str, tmp_path: Path) -> None:
    db_file = tmp_path / "test.db"
    assert not db_file.exists()

    upgrade(db_url)

    assert db_file.exists()
    assert _tables(db_url) == EXPECTED_TABLES
    head = head_revision(db_url)
    assert head is not None
    assert current_revision(db_url) == head


def test_repeated_upgrade_is_noop(db_url: str) -> None:
    upgrade(db_url)
    first = current_revision(db_url)
    upgrade(db_url)

    assert current_revision(db_url) == first == head_revision(db_url)
    assert _tables(db_url) == EXPECTED_TABLES


def test_downgrade_and_upgrade_again(db_url: str) -> None:
    upgrade(db_url)
    downgrade(db_url, "base")
    assert _tables(db_url) == {"alembic_version"}
    assert current_revision(db_url) is None

    upgrade(db_url)
    assert _tables(db_url) == EXPECTED_TABLES


def test_models_match_migrations(db_url: str) -> None:
    """Схема после миграций совпадает с моделями (нет забытой миграции)."""
    upgrade(db_url)
    engine = make_engine(db_url)
    try:
        with engine.connect() as conn:
            ctx = MigrationContext.configure(conn, opts={"compare_type": True})
            diff = compare_metadata(ctx, Base.metadata)
    finally:
        engine.dispose()
    assert diff == []


def test_migrate_cli_uses_configured_url(
    db_url: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv(DATABASE_URL_ENV, db_url)

    head = head_revision(db_url)
    assert main(["--check"]) == 1
    assert f"current=None head={head}" in capsys.readouterr().out
    assert main([]) == 0
    assert main(["--check"]) == 0
    assert f"current={head} head={head}" in capsys.readouterr().out


def test_tests_never_touch_working_storage(tmp_path: Path) -> None:
    from nulltrace.config import load_settings

    url = load_settings().database_url
    assert url == sqlite_url_for(tmp_path / "data" / "nulltrace.db")
