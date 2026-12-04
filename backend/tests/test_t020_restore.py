"""Восстановление SQLite из резервной копии (T-020, ревью PR #13 J1).

Проверяется сохранность исходных данных (содержимое рабочей БД до и после), а не только код
завершения. Копии строятся `.github/scripts/restore_fixtures.py` (вымышленные данные). Все БД —
во временном каталоге теста.
"""

from __future__ import annotations

import hashlib
import importlib.util
import os
import re
import sqlite3
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest
from alembic.util.exc import CommandError
from sqlalchemy.exc import OperationalError as SAOperationalError

import nulltrace.db.restore as restore_module
from nulltrace.config import sqlite_url_for
from nulltrace.core.process_lock import ControllerLock, lock_path_for_database
from nulltrace.db.migrate import head_revision, upgrade
from nulltrace.db.restore import (
    CHECK_PREFIX,
    EXIT_UNDETERMINED,
    FAULT_ENV,
    PENDING_MARKER,
    ROLLBACK_PREFIX,
    STAGE_PREFIX,
    RestoreError,
    RestoreUndeterminedError,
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
    return sorted(
        p.name for p in data_dir.iterdir() if p.name.startswith((STAGE_PREFIX, CHECK_PREFIX))
    )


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
        ("check", "CHECK-ограничения не совпадают с эталоном"),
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


def test_restore_keeps_active_check_stage(tmp_path: Path, working: Path, data_dir: Path) -> None:
    """J1a: временная БД идущей проверки (без блокировки) не удаляется восстановлением."""
    active_check = data_dir / f"{CHECK_PREFIX}{'0' * 32}.db"
    fixtures.build("current", active_check, "CHECK-IN-PROGRESS")
    stale_stage = data_dir / f"{STAGE_PREFIX}{'1' * 32}.db"
    stale_stage.write_bytes(b"stale")
    restore(_copy(tmp_path, "current"), working)
    assert active_check.exists()
    assert _target_names(active_check) == ["Цель восстановления CHECK-IN-PROGRESS"]
    assert not stale_stage.exists()


def test_check_only_uses_own_namespace(
    tmp_path: Path, working: Path, data_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[str] = []
    real = restore_module.prepare_stage

    def spy(source: Path, stage: Path) -> object:
        seen.append(stage.name)
        return real(source, stage)

    monkeypatch.setattr(restore_module, "prepare_stage", spy)
    check_only(_copy(tmp_path, "current"), working)
    assert len(seen) == 1 and seen[0].startswith(CHECK_PREFIX)
    assert not seen[0].startswith(STAGE_PREFIX)
    assert _leftovers(data_dir) == []


def _raise_after_commit(monkeypatch: pytest.MonkeyPatch, exc: BaseException) -> None:
    real = restore_module._verify_migrated

    def verify(path: Path, head: str, what: str) -> None:
        if what.startswith("рабочая БД после замены"):
            # Замена уже выполнена — убеждаемся, что рабочая БД действительно изменилась.
            assert _target_names(path) == ["Цель восстановления BACKUP-current"]
            raise exc
        real(path, head, what)

    monkeypatch.setattr(restore_module, "_verify_migrated", verify)


@pytest.mark.parametrize(
    "exc",
    [
        sqlite3.OperationalError("disk I/O error"),
        sqlite3.DatabaseError("database disk image is malformed"),
        SAOperationalError("SELECT 1", {}, Exception("locked")),
        CommandError("Can't locate revision"),
        ValueError("неожиданное"),
    ],
    ids=["sqlite-operational", "sqlite-database", "sqlalchemy", "alembic", "other"],
)
def test_unexpected_post_commit_error_rolls_back(
    tmp_path: Path,
    working: Path,
    data_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
    exc: Exception,
) -> None:
    """J1b: непредвиденное исключение после замены — откат, прежние данные целы."""
    before = _snapshot(working)
    _raise_after_commit(monkeypatch, exc)
    with pytest.raises(RestoreError) as info:
        restore(_copy(tmp_path, "current"), working)
    assert "непредвиденная ошибка" in str(info.value)
    assert "возвращена к прежнему состоянию" in str(info.value)
    assert _snapshot(working) == before
    assert _leftovers(data_dir) == []
    # Копия для отката сохраняется для оператора.
    assert len(list(data_dir.glob(f"{ROLLBACK_PREFIX}*"))) == 1


def test_interrupt_after_commit_rolls_back_and_propagates(
    tmp_path: Path, working: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    before = _snapshot(working)
    _raise_after_commit(monkeypatch, KeyboardInterrupt())
    with pytest.raises(KeyboardInterrupt):
        restore(_copy(tmp_path, "current"), working)
    assert _snapshot(working) == before


def test_error_during_commit_rolls_back(
    tmp_path: Path, working: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Сбой на шаге замены после записи (например, ошибка ввода-вывода) — откат."""
    before = _snapshot(working)
    real = restore_module._copy_into
    calls: list[str] = []

    def copy_into(src_path: Path, dst: Path) -> None:
        calls.append(src_path.name)
        real(src_path, dst)
        if len(calls) == 1:
            raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(restore_module, "_copy_into", copy_into)
    with pytest.raises(RestoreError, match="возвращена к прежнему состоянию"):
        restore(_copy(tmp_path, "current"), working)
    assert calls[1].startswith(ROLLBACK_PREFIX)
    assert _snapshot(working) == before


def test_post_commit_error_fault_via_cli(
    tmp_path: Path,
    working: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    before = _snapshot(working)
    monkeypatch.setenv("NULLTRACE_DATABASE_URL", sqlite_url_for(working))
    monkeypatch.setenv(FAULT_ENV, "post-commit-error")
    assert main(["restore", str(_copy(tmp_path, "current"))]) == 1
    out = capsys.readouterr()
    assert "OK" not in out.out
    assert "OperationalError" in out.err and "возвращена к прежнему состоянию" in out.err
    assert _snapshot(working) == before


def test_unexpected_error_into_empty_volume_leaves_no_db(
    tmp_path: Path, data_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    working = data_dir / "nulltrace.db"
    _raise_after_commit(monkeypatch, sqlite3.OperationalError("disk I/O error"))
    with pytest.raises(RestoreError, match="до восстановления её не было"):
        restore(_copy(tmp_path, "current"), working)
    assert not working.exists()


def test_failed_rollback_is_reported_not_hidden(
    tmp_path: Path, working: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Если и откат не удался — явное сообщение с именем копии для отката, без «OK»."""
    _raise_after_commit(monkeypatch, sqlite3.OperationalError("disk I/O error"))
    real = restore_module._copy_into

    def copy_into(src_path: Path, dst: Path) -> None:
        if src_path.name.startswith(ROLLBACK_PREFIX):
            raise sqlite3.OperationalError("disk full")
        real(src_path, dst)

    monkeypatch.setattr(restore_module, "_copy_into", copy_into)
    with pytest.raises(RestoreUndeterminedError, match=f"ОТКАТ НЕ ВЫПОЛНЕН .*{ROLLBACK_PREFIX}"):
        restore(_copy(tmp_path, "current"), working)
    assert (working.parent / PENDING_MARKER).exists()


def _marker(data_dir: Path) -> str | None:
    path = data_dir / PENDING_MARKER
    return path.read_text(encoding="ascii") if path.exists() else None


def test_marker_cleared_on_success_and_safe_rollback(
    tmp_path: Path, working: Path, data_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    restore(_copy(tmp_path, "current"), working)
    assert _marker(data_dir) is None
    monkeypatch.setenv(FAULT_ENV, "post-commit-verify")
    with pytest.raises(RestoreError) as info:
        restore(_copy(tmp_path, "current"), working)
    assert not isinstance(info.value, RestoreUndeterminedError)
    assert _marker(data_dir) is None


def test_failed_rollback_cli_exit_code_and_marker(
    tmp_path: Path,
    working: Path,
    data_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Сбой возврата: код 3, «СОСТОЯНИЕ НЕ ОПРЕДЕЛЕНО», маркер с именем и SHA-256 копии отката."""
    before = _snapshot(working)
    monkeypatch.setenv("NULLTRACE_DATABASE_URL", sqlite_url_for(working))
    monkeypatch.setenv(FAULT_ENV, "rollback-fail")
    assert main(["restore", str(_copy(tmp_path, "current"))]) == EXIT_UNDETERMINED
    out = capsys.readouterr()
    assert "OK" not in out.out
    assert "СОСТОЯНИЕ НЕ ОПРЕДЕЛЕНО" in out.err and "ОТКАТ НЕ ВЫПОЛНЕН" in out.err
    marker = _marker(data_dir)
    assert marker is not None
    match = re.fullmatch(r"ROLLBACK=(nulltrace-rollback-\S+\.db) SHA256=([0-9a-f]{64})\n", marker)
    assert match is not None
    rollback = data_dir / match.group(1)
    assert hashlib.sha256(rollback.read_bytes()).hexdigest() == match.group(2)
    # Проверенная копия прежнего состояния доступна и содержит данные до восстановления.
    assert _snapshot(rollback) == before
    # Восстановление из неё возвращает прежние данные и снимает маркер.
    monkeypatch.delenv(FAULT_ENV)
    assert main(["restore", str(rollback)]) == 0
    assert _snapshot(working) == before
    assert _marker(data_dir) is None


def test_interrupt_with_failed_rollback_is_reported(
    tmp_path: Path,
    working: Path,
    data_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """J1b: в ветке BaseException результат возврата не игнорируется."""
    _raise_after_commit(monkeypatch, KeyboardInterrupt())
    real = restore_module._copy_into

    def copy_into(src_path: Path, dst: Path) -> None:
        if src_path.name.startswith(ROLLBACK_PREFIX):
            raise sqlite3.OperationalError("disk full")
        real(src_path, dst)

    monkeypatch.setattr(restore_module, "_copy_into", copy_into)
    with pytest.raises(KeyboardInterrupt):
        restore(_copy(tmp_path, "current"), working)
    assert "СОСТОЯНИЕ НЕ ОПРЕДЕЛЕНО" in capsys.readouterr().err
    assert _marker(data_dir) is not None


def test_kill_after_commit_leaves_marker_and_rollback(
    tmp_path: Path, working: Path, data_dir: Path
) -> None:
    """SIGKILL после завершённой транзакции: прежнее состояние не гарантируется, но маркер и
    проверенная копия для отката остаются."""
    before = _snapshot(working)
    env = {
        **os.environ,
        FAULT_ENV: "post-commit-kill",
        "NULLTRACE_DATABASE_URL": sqlite_url_for(working),
    }
    proc = subprocess.run(  # noqa: S603 - фиксированная команда, интерпретатор теста
        [sys.executable, "-m", "nulltrace.db.restore", "restore", str(_copy(tmp_path, "current"))],
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert proc.returncode == 137
    assert "OK" not in proc.stdout
    assert _target_names(working) == ["Цель восстановления BACKUP-current"]  # замена состоялась
    marker = _marker(data_dir)
    assert marker is not None and marker.startswith(f"ROLLBACK={ROLLBACK_PREFIX}")
    rollback = data_dir / marker.split()[0].removeprefix("ROLLBACK=")
    assert _snapshot(rollback) == before


def _leave_undetermined(tmp_path: Path, working: Path, monkeypatch: pytest.MonkeyPatch) -> str:
    """Первая попытка со сбоем возврата: маркер указывает на исходную копию для отката."""
    monkeypatch.setenv(FAULT_ENV, "rollback-fail")
    with pytest.raises(RestoreUndeterminedError):
        restore(_copy(tmp_path, "current"), working)
    monkeypatch.delenv(FAULT_ENV)
    marker = _marker(working.parent)
    assert marker is not None
    return marker


def test_retry_with_safe_own_rollback_keeps_original_marker(
    tmp_path: Path, working: Path, data_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """J1b: повторная попытка с отказом постпроверки и успешным собственным возвратом —
    неопределённое состояние не снимается, ссылка на исходную копию не теряется."""
    before = _snapshot(working)
    original = _leave_undetermined(tmp_path, working, monkeypatch)
    monkeypatch.setenv(FAULT_ENV, "post-commit-verify")
    with pytest.raises(RestoreUndeterminedError, match="возвращена к состоянию до этой попытки"):
        restore(_copy(tmp_path, "old"), working)
    monkeypatch.delenv(FAULT_ENV)
    assert _marker(data_dir) == original
    rollback = data_dir / original.split()[0].removeprefix("ROLLBACK=")
    assert _snapshot(rollback) == before
    # Полностью успешное восстановление из исходной копии снимает маркер.
    restore(rollback, working)
    assert _marker(data_dir) is None
    assert _snapshot(working) == before


def test_retry_refused_before_commit_stays_undetermined(
    tmp_path: Path,
    working: Path,
    data_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    original = _leave_undetermined(tmp_path, working, monkeypatch)
    monkeypatch.setenv("NULLTRACE_DATABASE_URL", sqlite_url_for(working))
    assert main(["restore", str(_copy(tmp_path, "corrupt"))]) == EXIT_UNDETERMINED
    assert "неопределённом состоянии предыдущего восстановления" in capsys.readouterr().err
    assert _marker(data_dir) == original


def test_retry_success_clears_marker(
    tmp_path: Path, working: Path, data_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _leave_undetermined(tmp_path, working, monkeypatch)
    restore(_copy(tmp_path, "old"), working)
    assert _marker(data_dir) is None
    assert _target_names(working) == ["Цель восстановления BACKUP-old"]
