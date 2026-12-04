"""Восстановление SQLite из резервной копии (T-020, ревью PR #13 J1).

Проверяется сохранность исходных данных (содержимое рабочей БД до и после), а не только код
завершения. Копии строятся `.github/scripts/restore_fixtures.py` (вымышленные данные). Все БД —
во временном каталоге теста.
"""

from __future__ import annotations

import importlib.util
import os
import sqlite3
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest

from nulltrace.config import sqlite_url_for
from nulltrace.core.process_lock import ControllerLock, lock_path_for_database
from nulltrace.db.migrate import head_revision, upgrade
from nulltrace.db.restore import (
    FAULT_ENV,
    ROLLBACK_PREFIX,
    STAGE_PREFIX,
    RestoreError,
    check_only,
    main,
    restore,
)

FIXTURES = Path(__file__).resolve().parents[2] / ".github" / "scripts" / "restore_fixtures.py"


def _load_fixtures() -> ModuleType:
    spec = importlib.util.spec_from_file_location("restore_fixtures", FIXTURES)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


fixtures = _load_fixtures()


def _snapshot(path: Path) -> dict[str, list[tuple[object, ...]]]:
    """Содержимое всех таблиц (кроме служебных SQLite) — для сравнения «до/после»."""
    conn = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)
    try:
        tables = [
            r[0]
            for r in conn.execute(
                "SELECT name FROM sqlite_master"
                " WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
            )
        ]
        snapshot: dict[str, list[tuple[object, ...]]] = {}
        for t in tables:
            query = f'SELECT * FROM "{t}"'  # noqa: S608 - имена таблиц из sqlite_master
            snapshot[t] = sorted(conn.execute(query).fetchall(), key=repr)
        return snapshot
    finally:
        conn.close()


def _target_names(path: Path) -> list[str]:
    conn = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)
    try:
        return [str(r[0]) for r in conn.execute("SELECT name FROM target ORDER BY name")]
    finally:
        conn.close()


@pytest.fixture
def data_dir(tmp_path: Path) -> Path:
    d = tmp_path / "data"
    d.mkdir(exist_ok=True)
    return d


@pytest.fixture
def working(data_dir: Path) -> Path:
    """Рабочая БД с данными «до восстановления» (маркер WORKING)."""
    path = data_dir / "nulltrace.db"
    fixtures.build("current", path, "WORKING")
    return path


def _copy(tmp_path: Path, kind: str) -> Path:
    path = tmp_path / f"backup-{kind}.db"
    fixtures.build(kind, path, f"BACKUP-{kind}")
    return path


def _leftovers(data_dir: Path) -> list[str]:
    return sorted(p.name for p in data_dir.iterdir() if p.name.startswith(STAGE_PREFIX))


def test_restore_current_schema(tmp_path: Path, working: Path, data_dir: Path) -> None:
    before = _snapshot(working)
    result = restore(_copy(tmp_path, "current"), working)
    assert not result.check.needs_migration
    assert _target_names(working) == ["Цель восстановления BACKUP-current"]
    # Копия для отката — проверенное прежнее состояние.
    assert result.rollback is not None and result.rollback.name.startswith(ROLLBACK_PREFIX)
    assert _snapshot(result.rollback) == before
    assert _leftovers(data_dir) == []


def test_restore_older_supported_schema_is_migrated(tmp_path: Path, working: Path) -> None:
    result = restore(_copy(tmp_path, "old"), working)
    assert result.check.source_revision == fixtures.OLD_REVISION
    assert result.check.needs_migration
    url = sqlite_url_for(working)
    conn = sqlite3.connect(working)
    try:
        assert conn.execute("SELECT version_num FROM alembic_version").fetchone()[
            0
        ] == head_revision(url)
        indexes = {r[1] for r in conn.execute("PRAGMA index_list(comparison)")}
    finally:
        conn.close()
    assert "uq_comparison_pair_version" in indexes
    assert _target_names(working) == ["Цель восстановления BACKUP-old"]
    assert len(_snapshot(working)["audit"]) == 2


@pytest.mark.parametrize(
    ("kind", "message"),
    [
        ("unknown", "неизвестна этой версии"),
        ("newer", "неизвестна этой версии"),
        ("corrupt", "копия:"),
        ("fk", "нарушений внешних ключей: 1"),
        ("migfail", "миграция копии 0002"),
        ("vtab", "виртуальная таблица в схеме"),
        ("trigger", "недопустимый объект схемы"),
    ],
)
def test_rejected_backup_leaves_working_db_intact(
    tmp_path: Path, working: Path, data_dir: Path, kind: str, message: str
) -> None:
    before = _snapshot(working)
    with pytest.raises(RestoreError, match=message):
        restore(_copy(tmp_path, kind), working)
    assert _snapshot(working) == before
    assert _leftovers(data_dir) == []
    # Отказ до замены: копии для отката не создаётся только если отказ был до неё (все эти случаи).
    assert not list(data_dir.glob(f"{ROLLBACK_PREFIX}*"))
    # Прежние аудиты открываются тем же способом, что и backend (FK включены, данные на месте).
    conn = sqlite3.connect(working)
    try:
        conn.execute("PRAGMA foreign_keys = ON")
        assert (
            conn.execute("SELECT count(*) FROM audit WHERE status = 'COMPLETED'").fetchone()[0] == 2
        )
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
    finally:
        conn.close()


def test_check_only_never_writes_working_db(tmp_path: Path, working: Path, data_dir: Path) -> None:
    before = _snapshot(working)
    assert check_only(_copy(tmp_path, "old"), working).needs_migration
    with pytest.raises(RestoreError):
        check_only(_copy(tmp_path, "unknown"), working)
    assert _snapshot(working) == before
    assert _leftovers(data_dir) == []


def test_restore_refused_while_controller_lock_is_held(tmp_path: Path, working: Path) -> None:
    before = _snapshot(working)
    lock = ControllerLock(lock_path_for_database(sqlite_url_for(working)))
    lock.acquire()
    try:
        with pytest.raises(RestoreError, match="работающий backend или другое восстановление"):
            restore(_copy(tmp_path, "current"), working)
    finally:
        lock.release()
    assert _snapshot(working) == before


def test_failed_post_commit_verification_rolls_back(
    tmp_path: Path, working: Path, data_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    before = _snapshot(working)
    monkeypatch.setenv(FAULT_ENV, "post-commit-verify")
    with pytest.raises(RestoreError, match="возвращена к прежнему состоянию"):
        restore(_copy(tmp_path, "current"), working)
    assert _snapshot(working) == before
    assert _leftovers(data_dir) == []


def test_abrupt_exit_before_commit_keeps_working_db(
    tmp_path: Path, working: Path, data_dir: Path
) -> None:
    """Аварийное завершение процесса (без finally) непосредственно перед заменой."""
    before = _snapshot(working)
    source = _copy(tmp_path, "current")
    env = {
        **os.environ,
        FAULT_ENV: "before-commit",
        "NULLTRACE_DATABASE_URL": sqlite_url_for(working),
    }
    proc = subprocess.run(  # noqa: S603 - фиксированная команда, интерпретатор теста
        [sys.executable, "-m", "nulltrace.db.restore", "restore", str(source)],
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert proc.returncode == 137
    assert "OK" not in proc.stdout
    assert _snapshot(working) == before
    # Блокировку сняла ОС; следующий запуск убирает оставшуюся временную БД и восстанавливает.
    assert _leftovers(data_dir) != []
    restore(source, working)
    assert _leftovers(data_dir) == []
    assert _target_names(working) == ["Цель восстановления BACKUP-current"]


def test_restore_into_empty_volume(tmp_path: Path, data_dir: Path) -> None:
    working = data_dir / "nulltrace.db"
    result = restore(_copy(tmp_path, "old"), working)
    assert result.rollback is None
    assert _target_names(working) == ["Цель восстановления BACKUP-old"]


def test_unreadable_working_db_is_not_replaced(tmp_path: Path, data_dir: Path) -> None:
    working = data_dir / "nulltrace.db"
    working.write_bytes(b"not a database" * 100)
    with pytest.raises(RestoreError, match="проверенную копию для отката сделать нельзя"):
        restore(_copy(tmp_path, "current"), working)
    assert working.read_bytes() == b"not a database" * 100
    assert not list(data_dir.glob(f"{ROLLBACK_PREFIX}*"))


def test_source_equal_to_working_is_refused(working: Path) -> None:
    with pytest.raises(RestoreError, match="совпадает с рабочей БД"):
        restore(working, working)


def test_cli_reports_failure_without_success_message(
    tmp_path: Path,
    working: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("NULLTRACE_DATABASE_URL", sqlite_url_for(working))
    source = _copy(tmp_path, "corrupt")
    assert main(["restore", str(source), "--remove-source"]) == 1
    out = capsys.readouterr()
    assert "OK" not in out.out and out.err.startswith("ОТКАЗ:")
    assert not source.exists()
    assert main(["restore", str(_copy(tmp_path, "current"))]) == 0
    printed = capsys.readouterr().out
    assert "OK: данные восстановлены" in printed and "ROLLBACK=" in printed and "SHA256=" in printed


def test_fixture_kinds_are_what_they_claim(tmp_path: Path) -> None:
    """Самопроверка генератора: «старая» копия действительно на 0002 и мигрирует штатно."""
    old = _copy(tmp_path, "old")
    url = sqlite_url_for(old)
    conn = sqlite3.connect(old)
    try:
        assert conn.execute("SELECT version_num FROM alembic_version").fetchone()[0] == "0002"
    finally:
        conn.close()
    upgrade(url)
    with pytest.raises(Exception):  # noqa: B017 - любая ошибка миграции
        upgrade(sqlite_url_for(_copy(tmp_path, "migfail")))
