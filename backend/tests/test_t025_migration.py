"""Миграция 0004 (T-025, D-025, архитектура v0.2.0 §4.4): веб-цели, пересоздание `target`.

Проверяется на синтетической копии схемы выпуска v0.1.0 (ревизия 0003, вымышленные данные во
временном каталоге): сохранность всех исторических данных, целостность и внешние ключи, совпадение
схемы с моделями и эталоном CHECK, отказ при нарушенных ключах, откат при внедрённом отказе после
каждого шага пересоздания (исключение и аварийное завершение процесса), понижение и повтор.
"""

from __future__ import annotations

import os
import sqlite3
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

from nulltrace.config import sqlite_url_for
from nulltrace.db.migrate import current_revision, downgrade, head_revision, upgrade
from nulltrace.db.restore import _verify_migrated

V010 = "0003"
HEAD = "0007"  # 0005 и 0006 только добавляют таблицы; 0007 (T-036) пересоздаёт target
FAULT_ENV = "NULLTRACE_MIGRATION_FAULT"
STEPS = ("created", "copied", "dropped", "renamed", "indexed", "tables")
OLD_TABLES = ("audit", "endpoint", "finding", "finding_occurrence", "comparison")
TS = "2026-12-04 10:00:00.000000"
TS_END = "2026-12-04 10:05:00.000000"


def _hex() -> str:
    return uuid.uuid4().hex


def _seed_v010(path: Path) -> None:
    """Синтетическая БД схемы v0.1.0: цели, аудиты во всех статусах, наблюдения, сравнение."""
    conn = sqlite3.connect(path)
    try:
        conn.execute("PRAGMA foreign_keys = ON")
        targets = []
        for i, enabled in enumerate((1, 0)):
            tid = _hex()
            targets.append(tid)
            conn.execute(
                "INSERT INTO target (id, name, lab_profile_id, enabled, created_at)"
                " VALUES (?, ?, 'training-lab-v1', ?, ?)",
                (tid, f"Учебная цель {i}", enabled, TS),
            )
        audits = {}
        rows = (
            ("COMPLETED", TS, TS_END, None, "nulltrace-norm/1"),
            ("COMPLETED", TS, TS_END, None, None),  # до T-016: normalization_version NULL
            ("FAILED", TS, TS_END, "SCENARIO_FAILED", None),
            ("CANCELLED", None, TS_END, None, None),
            ("RUNNING", TS, None, None, None),
            ("QUEUED", None, None, None, None),
        )
        for n, (status, started, finished, err, norm) in enumerate(rows):
            aid = _hex()
            audits[n] = aid
            conn.execute(
                "INSERT INTO audit (id, target_id, mode, status, created_at, started_at,"
                " finished_at, engine_version, scenario_version, error_code,"
                " normalization_version) VALUES (?, ?, ?, ?, ?, ?, ?, 'zap-2.17.1',"
                " 'training-lab-v1/1', ?, ?)",
                (
                    aid,
                    targets[n % 2],
                    "GRAY_BOX" if n % 2 else "BLACK_BOX",
                    status,
                    TS,
                    started,
                    finished,
                    err,
                    norm,
                ),
            )
        a0 = audits[0]
        eid = _hex()
        conn.execute(
            "INSERT INTO endpoint (id, audit_id, method, path, status_code)"
            " VALUES (?, ?, 'GET', '/catalog/items', 200)",
            (eid, a0),
        )
        for fp, endpoint in (("fp-with-endpoint", eid), ("fp-global", None)):
            fid = _hex()
            conn.execute(
                "INSERT INTO finding (id, audit_id, endpoint_id, engine, rule_id, fingerprint,"
                " title, severity, confidence, cwe_id, remediation, created_at)"
                " VALUES (?, ?, ?, 'zap', '10038', ?, 'Вымышленная находка', 'MEDIUM', 'HIGH',"
                " 693, 'Вымышленная рекомендация', ?)",
                (fid, a0, endpoint, fp, TS),
            )
            if endpoint:
                conn.execute(
                    "INSERT INTO finding_occurrence (id, audit_id, finding_id, endpoint_id,"
                    " severity, confidence, cwe_id, cwe_key)"
                    " VALUES (?, ?, ?, ?, 'MEDIUM', 'HIGH', 693, 693)",
                    (_hex(), a0, fid, endpoint),
                )
        conn.execute(
            "INSERT INTO comparison (id, baseline_audit_id, candidate_audit_id,"
            " algorithm_version, created_at) VALUES (?, ?, ?, 'diff-1', ?)",
            (_hex(), audits[0], audits[1], TS),
        )
        conn.commit()
    finally:
        conn.close()


def _connect(path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def _rows(path: Path, table: str, columns: str = "*") -> list[tuple[object, ...]]:
    conn = sqlite3.connect(path)
    try:
        query = f'SELECT {columns} FROM "{table}"'  # noqa: S608 - имена из констант теста
        return sorted(conn.execute(query).fetchall(), key=repr)
    finally:
        conn.close()


def _snapshot(path: Path) -> dict[str, list[tuple[object, ...]]]:
    conn = sqlite3.connect(path)
    try:
        tables = [
            r[0]
            for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
                " AND name NOT LIKE 'sqlite_%' ORDER BY name"
            )
        ]
    finally:
        conn.close()
    return {t: _rows(path, t) for t in tables}


def _schema(path: Path) -> list[tuple[object, ...]]:
    conn = sqlite3.connect(path)
    try:
        return conn.execute(
            "SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY type, name"
        ).fetchall()
    finally:
        conn.close()


def _integrity(path: Path) -> tuple[list[tuple[object, ...]], list[tuple[object, ...]]]:
    conn = sqlite3.connect(path)
    try:
        return (
            conn.execute("PRAGMA integrity_check").fetchall(),
            conn.execute("PRAGMA foreign_key_check").fetchall(),
        )
    finally:
        conn.close()


@pytest.fixture
def v010(tmp_path: Path) -> Path:
    path = tmp_path / "v010.db"
    upgrade(sqlite_url_for(path), V010)
    _seed_v010(path)
    return path


def test_v010_copy_migrates_without_changing_data(v010: Path) -> None:
    url = sqlite_url_for(v010)
    before = _snapshot(v010)
    old_targets = _rows(v010, "target", "id, name, lab_profile_id, enabled, created_at")

    upgrade(url)

    head = head_revision(url)
    assert head == HEAD
    assert current_revision(url) == head
    after = _snapshot(v010)
    for table in OLD_TABLES:
        assert after[table] == before[table], table
    assert _rows(v010, "target", "id, name, lab_profile_id, enabled, created_at") == old_targets
    assert set(_rows(v010, "target", "target_type, stand_id")) == {("TRAINING_LAB", None)}
    for table in (
        "scope_policy_revision",
        "scope_route",
        "authentication_profile",
        "audit_plan",
        "audit_plan_step",
    ):
        assert after[table] == []
    assert _integrity(v010) == ([("ok",)], [])
    # Схема = модели (compare_metadata) и эталон CHECK head; только таблицы и индексы.
    _verify_migrated(v010, head, "копия v0.1.0 после миграции")


def test_index_set_after_migration(v010: Path) -> None:
    upgrade(sqlite_url_for(v010))
    conn = sqlite3.connect(v010)
    try:
        target_idx = {r[1] for r in conn.execute("PRAGMA index_list(target)")}
        audit_idx = {r[1] for r in conn.execute("PRAGMA index_list(audit)")}
        leftovers = conn.execute(
            "SELECT name FROM sqlite_master WHERE name LIKE '%target_000%'"
        ).fetchall()
    finally:
        conn.close()
    assert "ix_target_lab_profile_id" in target_idx
    assert {"uq_audit_single_running", "uq_audit_id_target_id_mode"} <= audit_idx
    assert leftovers == []


def test_existing_foreign_key_violation_blocks_migration(v010: Path) -> None:
    """Перед фиксацией foreign_key_check обязан быть пуст: иначе откат, ревизия прежняя."""
    conn = sqlite3.connect(v010)
    try:
        conn.execute("PRAGMA foreign_keys = OFF")
        conn.execute(
            "INSERT INTO audit (id, target_id, mode, status, created_at)"
            " VALUES (?, ?, 'BLACK_BOX', 'QUEUED', ?)",
            (_hex(), _hex(), TS),
        )
        conn.commit()
    finally:
        conn.close()
    before = _snapshot(v010)
    with pytest.raises(RuntimeError, match="нарушены внешние ключи"):
        upgrade(sqlite_url_for(v010))
    assert current_revision(sqlite_url_for(v010)) == V010
    assert _snapshot(v010) == before


@pytest.mark.parametrize("step", STEPS)
def test_fault_after_each_step_rolls_back(
    step: str, v010: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    url = sqlite_url_for(v010)
    before, schema = _snapshot(v010), _schema(v010)
    monkeypatch.setenv(FAULT_ENV, f"0004:{step}")
    with pytest.raises(RuntimeError, match=f"после шага {step}"):
        upgrade(url)
    assert current_revision(url) == V010
    assert _snapshot(v010) == before
    assert _schema(v010) == schema
    assert _integrity(v010) == ([("ok",)], [])
    monkeypatch.delenv(FAULT_ENV)
    upgrade(url)
    assert current_revision(url) == HEAD


@pytest.mark.parametrize("step", STEPS)
def test_process_crash_after_each_step_leaves_db_intact(step: str, v010: Path) -> None:
    """Аварийное завершение процесса посередине: при следующем открытии SQLite откатывает журнал."""
    url = sqlite_url_for(v010)
    before, schema = _snapshot(v010), _schema(v010)
    env = {**os.environ, FAULT_ENV: f"0004:{step}:exit"}
    code = "import sys; from nulltrace.db.migrate import upgrade; upgrade(sys.argv[1])"
    proc = subprocess.run(  # noqa: S603 - собственный интерпретатор и код теста
        [sys.executable, "-c", code, url], env=env, capture_output=True, timeout=120, check=False
    )
    assert proc.returncode == 70, proc.stderr.decode(errors="replace")[-400:]
    assert current_revision(url) == V010
    assert _snapshot(v010) == before
    assert _schema(v010) == schema
    assert _integrity(v010) == ([("ok",)], [])
    upgrade(url)
    assert current_revision(url) == HEAD
    _verify_migrated(v010, HEAD, "копия после повторной миграции")


def test_downgrade_restores_v010_schema_and_data(v010: Path, tmp_path: Path) -> None:
    url = sqlite_url_for(v010)
    before = _snapshot(v010)
    upgrade(url)
    downgrade(url, V010)
    assert current_revision(url) == V010
    assert _snapshot(v010) == before
    assert _integrity(v010) == ([("ok",)], [])
    # Схема target после понижения эквивалентна схеме 0003 (колонки и CHECK).
    reference = tmp_path / "ref.db"
    upgrade(sqlite_url_for(reference), V010)
    conn_a, conn_b = sqlite3.connect(v010), sqlite3.connect(reference)
    try:
        cols = [conn.execute("PRAGMA table_info(target)").fetchall() for conn in (conn_a, conn_b)]
    finally:
        conn_a.close()
        conn_b.close()
    assert cols[0] == cols[1]
    upgrade(url)
    assert current_revision(url) == HEAD


def test_downgrade_refused_when_web_target_exists(v010: Path) -> None:
    url = sqlite_url_for(v010)
    upgrade(url)
    conn = _connect(v010)
    try:
        conn.execute(
            "INSERT INTO target (id, name, target_type, stand_id, enabled, created_at)"
            " VALUES (?, 'Web-цель', 'WEB_APPLICATION', 'catalog', 1, ?)",
            (_hex(), TS),
        )
        conn.commit()
    finally:
        conn.close()
    before = _snapshot(v010)
    with pytest.raises(RuntimeError, match="понижение 0004"):
        downgrade(url, V010)
    assert current_revision(url) == HEAD
    assert _snapshot(v010) == before


def test_v010_insert_without_target_type_is_training_lab(v010: Path) -> None:
    """Код и скрипты v0.1.0, не знающие target_type, создают цели TRAINING_LAB."""
    upgrade(sqlite_url_for(v010))
    conn = _connect(v010)
    try:
        conn.execute(
            "INSERT INTO target (id, name, lab_profile_id, enabled, created_at)"
            " VALUES (?, 'Цель как в v0.1.0', 'training-lab-v1', 1, ?)",
            (_hex(), TS),
        )
        row = conn.execute(
            "SELECT target_type, stand_id FROM target WHERE name = 'Цель как в v0.1.0'"
        ).fetchone()
    finally:
        conn.close()
    assert row == ("TRAINING_LAB", None)


@pytest.mark.parametrize(
    ("revisions", "action"), [("0003:0004", "upgrade"), ("0004:0003", "downgrade")]
)
def test_offline_sql_mode_refused_for_0004(
    tmp_path: Path, revisions: str, action: str, capsys: pytest.CaptureFixture[str]
) -> None:
    """Ревью T-025 #1, п. 6: offline-режим не обходит проверки FK, строк и запрета понижения."""
    from alembic import command

    from nulltrace.db.migrate import alembic_config

    path = tmp_path / "offline.db"
    cfg = alembic_config(sqlite_url_for(path))
    with pytest.raises(RuntimeError, match="не поддерживает offline-режим"):
        getattr(command, action)(cfg, revisions, sql=True)
    assert "DROP TABLE target" not in capsys.readouterr().out
    assert not path.exists()  # offline-режим к БД не подключается


def test_model_schema_matches_migrated_schema(tmp_path: Path) -> None:
    """CHECK и индексы (включая условия частичных индексов) моделей = результат миграций."""
    from nulltrace.db import Base, make_engine
    from nulltrace.db.restore import _check_constraints, _index_definitions

    migrated, created = tmp_path / "migrated.db", tmp_path / "created.db"
    upgrade(sqlite_url_for(migrated))
    engine = make_engine(sqlite_url_for(created))
    try:
        Base.metadata.create_all(engine)
    finally:
        engine.dispose()
    assert _check_constraints(created) == {
        t: c for t, c in _check_constraints(migrated).items() if t != "alembic_version"
    }
    assert _index_definitions(created) == [
        ix for ix in _index_definitions(migrated) if ix[0] != "alembic_version"
    ]
