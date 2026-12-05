"""Восстановление: копия с ослабленным частичным индексом отклоняется (ревью T-025 #1, M2).

На закреплённых версиях (Alembic 1.20.1, SQLAlchemy 2.1.9) `compare_metadata` не сравнивает
условие WHERE частичного индекса, а `integrity_check` его не проверяет: копия, в которой индекс
«одна APPROVED-ревизия на цель», «маршрут в плане один раз» или «один RUNNING-аудит» заменён
индексом с тем же именем и столбцами, но другим условием, проходила проверку T-020. Проверка
восстановления сравнивает полный текст определений индексов с эталоном head. Данные вымышленные.
"""

from __future__ import annotations

import importlib.util
import sqlite3
from pathlib import Path
from types import ModuleType

import pytest
from alembic.autogenerate import compare_metadata
from alembic.runtime.migration import MigrationContext

from nulltrace.config import sqlite_url_for
from nulltrace.db import Base, make_engine
from nulltrace.db.restore import (
    CHECK_PREFIX,
    PENDING_MARKER,
    ROLLBACK_PREFIX,
    STAGE_PREFIX,
    RestoreError,
    check_only,
    restore,
)

FIXTURES = Path(__file__).resolve().parents[2] / ".github" / "scripts" / "restore_fixtures.py"
WEAKENED = ("ixapproved", "ixroute", "ixrunning")


def _load_fixtures() -> ModuleType:
    spec = importlib.util.spec_from_file_location("restore_fixtures_t025_ix", FIXTURES)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


fixtures = _load_fixtures()


def _file_bytes(path: Path) -> bytes:
    return path.read_bytes()


@pytest.fixture
def working(tmp_path: Path) -> Path:
    data = tmp_path / "data"
    data.mkdir()
    path = data / "nulltrace.db"
    fixtures.build("current", path, "WORKING")
    return path


@pytest.mark.parametrize("kind", WEAKENED)
def test_weakened_index_is_invisible_to_compare_metadata(tmp_path: Path, kind: str) -> None:
    """Доказательство дефекта на закреплённых версиях: без новой проверки копия не отличима."""
    path = tmp_path / f"{kind}.db"
    fixtures.build(kind, path, "X")
    name, definition = fixtures.WEAKENED_INDEXES[kind]
    conn = sqlite3.connect(path)
    try:
        sql = conn.execute("SELECT sql FROM sqlite_master WHERE name = ?", (name,)).fetchone()[0]
        assert definition.split(" WHERE ")[1] in sql
        assert conn.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
    finally:
        conn.close()
    engine = make_engine(sqlite_url_for(path))
    try:
        with engine.connect() as c:
            ctx = MigrationContext.configure(c, opts={"compare_type": True})
            assert compare_metadata(ctx, Base.metadata) == []
    finally:
        engine.dispose()


@pytest.mark.parametrize("kind", WEAKENED)
def test_restore_rejects_weakened_partial_index(tmp_path: Path, working: Path, kind: str) -> None:
    data = working.parent
    before = _file_bytes(working)
    backup = tmp_path / f"backup-{kind}.db"
    fixtures.build(kind, backup, f"BACKUP-{kind}")
    with pytest.raises(RestoreError, match="индексы не совпадают"):
        restore(backup, working)
    # Рабочая БД не изменилась побайтно; временных файлов, копии для отката и маркера нет.
    assert _file_bytes(working) == before
    leftovers = [
        p.name
        for p in data.iterdir()
        if p.name.startswith((STAGE_PREFIX, CHECK_PREFIX, ROLLBACK_PREFIX))
        or p.name.endswith(PENDING_MARKER)
    ]
    assert leftovers == []
    with pytest.raises(RestoreError, match="индексы не совпадают"):
        check_only(backup, working)
    assert _file_bytes(working) == before


def test_weakened_approved_index_allows_two_approved(tmp_path: Path) -> None:
    """Последствие дефекта: при ослабленном индексе SQLite принимает две APPROVED-ревизии цели."""
    path = tmp_path / "ixapproved.db"
    fixtures.build("ixapproved", path, "X")
    conn = sqlite3.connect(path)
    try:
        conn.execute("PRAGMA foreign_keys = ON")
        tid = "0" * 31 + "1"
        conn.execute(
            "INSERT INTO target (id, name, target_type, stand_id, enabled, created_at)"
            " VALUES (?, 'Web-цель', 'WEB_APPLICATION', 'catalog', 1, ?)",
            (tid, fixtures.TS),
        )
        for no in (1, 2):
            conn.execute(
                "INSERT INTO scope_policy_revision (id, target_id, target_type, revision_no,"
                " manifest_digest, status, declaration, declared_at, approved_at)"
                " VALUES (?, ?, 'WEB_APPLICATION', ?, ?, 'APPROVED', 1, ?, ?)",
                (f"{no:032x}", tid, no, "sha256:" + "a" * 64, fixtures.TS, fixtures.TS_END),
            )
        count = conn.execute(
            "SELECT count(*) FROM scope_policy_revision WHERE status = 'APPROVED'"
        ).fetchone()
    finally:
        conn.close()
    assert count == (2,)
