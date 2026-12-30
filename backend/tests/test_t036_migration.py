"""Миграция 0007 (T-036, D-025 пп. 7–8): пересоздание `target`, таблицы внешних сайтов.

Схемы выпусков v0.1.0 (0003) и v0.2.0 (0006) с вымышленными данными: сохранность строк, сбой на
каждом шаге (исключение и гибель процесса), повтор, понижение, восстановление копии. Копии,
созданные самими выпусками, проверены отдельно — `docs/research/evidence/T-036-contracts/`.
"""

from __future__ import annotations

import os
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

from nulltrace.config import sqlite_url_for
from nulltrace.db.migrate import current_revision, downgrade, head_revision, upgrade
from nulltrace.db.restore import _verify_migrated, restore
from tests.test_t025_migration import (
    FAULT_ENV,
    TS,
    _connect,
    _hex,
    _integrity,
    _rows,
    _schema,
    _seed_v010,
    _snapshot,
)

HEAD = "0007"
RELEASES = {"v0.1.0": "0003", "v0.2.0": "0006"}
NEW_TABLES = ("site_permit", "site_revision", "site_route", "site_control")
STEPS = ("created", "copied", "dropped", "renamed", "indexed", *NEW_TABLES)
TARGET_V010 = "id, name, lab_profile_id, enabled, created_at"
D = "sha256:" + "0" * 64


def _seed_web(path: Path) -> None:
    """Веб-цель v0.2.0: отозванная и действующая ревизии, профиль, аудит GRAY_BOX со снимком."""
    target, revoked, revision, profile, audit = (_hex() for _ in range(5))
    endpoint = _hex()
    rows: list[tuple[str, tuple[object, ...]]] = [
        ("target (id, name, target_type, stand_id, enabled, created_at)",
         (target, "Стенд каталога", "WEB_APPLICATION", "catalog", 0, TS)),
        ("scope_policy_revision", (revoked, target, "WEB_APPLICATION", 1, D, "REVOKED", 1, TS, TS,
                                   TS, "REVOKED_BY_USER")),
        ("scope_policy_revision", (revision, target, "WEB_APPLICATION", 2, D, "APPROVED", 1, TS, TS,
                                   None, None)),
        ("scope_route", (revision, "home", "GET", "/")),
        ("authentication_profile", (profile, target, "WEB_APPLICATION", D, "FORM_TEST_SESSION",
                                    "slot", TS)),
        ("audit (id, target_id, mode, status, created_at, started_at, finished_at)",
         (audit, target, "GRAY_BOX", "COMPLETED", TS, TS, TS)),
        ("audit_plan", (audit, target, "GRAY_BOX", revision, profile, D, "web-policy/1", D, D, D,
                        TS)),
        ("audit_plan_step", (audit, 1, "ROUTE", "home", "GET", "/", None)),
        ("endpoint", (endpoint, audit, "GET", "/", 200)),
        ("web_observation_snapshot", (audit, D, "e", "z", "{}")),
        ("web_step_observation", (audit, 1, endpoint, None)),
        ("web_session_outcome", (audit, "TERMINATED")),
    ]  # fmt: skip
    with _connect(path) as conn:
        for table, values in rows:
            marks = ", ".join("?" * len(values))
            conn.execute(f"INSERT INTO {table} VALUES ({marks})", values)  # noqa: S608 - константы


def _release(path: Path, name: str) -> Path:
    upgrade(sqlite_url_for(path), RELEASES[name])
    _seed_v010(path)
    if name == "v0.2.0":
        _seed_web(path)
    return path


@pytest.fixture(params=RELEASES)
def old(request: pytest.FixtureRequest, tmp_path: Path) -> Path:
    return _release(tmp_path / "old.db", request.param)


@pytest.fixture
def v020(tmp_path: Path) -> Path:
    return _release(tmp_path / "v020.db", "v0.2.0")


def _add_site(path: Path) -> str:
    """Внешний сайт с допущенной ревизией; возвращает id ревизии."""
    target, permit, revision = (_hex() for _ in range(3))
    rows: list[tuple[str, tuple[object, ...]]] = [
        ("target (id, name, target_type, site_id, enabled, created_at)",
         (target, "Сайт", "EXTERNAL_SITE", "shop", 1, TS)),
        ("site_permit", (permit, target, "EXTERNAL_SITE", "main", D, D, "OWNER", D, TS,
                         "2027-01-01 00:00:00.000000", "+05:00", "09:00", "18:00", 1, TS)),
        ("site_revision", (revision, target, "EXTERNAL_SITE", 1, "https://shop.test:443", D,
                           "web-policy/ext-1", D, "PERMITTED", permit, D, TS, TS, None, None)),
        ("site_route", (revision, "home", 1, "GET", "/", 0)),
        ("site_control", (revision, "a" * 64, None, None)),
    ]  # fmt: skip
    with _connect(path) as conn:
        for table, values in rows:
            marks = ", ".join("?" * len(values))
            conn.execute(f"INSERT INTO {table} VALUES ({marks})", values)  # noqa: S608 - константы
    return revision


def test_released_data_is_unchanged(old: Path) -> None:
    url = sqlite_url_for(old)
    before = _snapshot(old)
    columns = [c[1] for c in sqlite3.connect(old).execute("PRAGMA table_info(target)")]
    targets = _rows(old, "target", ", ".join(columns))
    upgrade(url)
    assert current_revision(url) == head_revision(url) == HEAD
    after = _snapshot(old)
    for table in before.keys() - {"target", "alembic_version"}:
        assert after[table] == before[table], table
    assert _rows(old, "target", ", ".join(columns)) == targets
    assert set(_rows(old, "target", "site_id")) == {(None,)}
    assert all(after[t] == [] for t in NEW_TABLES)
    assert _integrity(old) == ([("ok",)], [])
    _verify_migrated(old, HEAD, "копия выпуска")
    schema = _schema(old)
    upgrade(url)  # повтор ничего не меняет
    assert (_schema(old), _snapshot(old)) == (schema, after)


def test_other_tables_are_not_recreated(v020: Path) -> None:
    def others() -> list[tuple[object, ...]]:
        return [r for r in _schema(v020) if r[2] != "target" and r[2] not in NEW_TABLES]

    before = others()
    upgrade(sqlite_url_for(v020))
    assert others() == before
    assert not [r for r in _schema(v020) if "_target_0007" in str(r)]


@pytest.mark.parametrize("step", STEPS)
def test_fault_after_each_step_rolls_back(
    step: str, old: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    url = sqlite_url_for(old)
    before, schema, revision = _snapshot(old), _schema(old), current_revision(url)
    monkeypatch.setenv(FAULT_ENV, f"0007:{step}")
    with pytest.raises(RuntimeError, match=f"0007 после шага {step}"):
        upgrade(url)
    assert (current_revision(url), _snapshot(old), _schema(old)) == (revision, before, schema)
    assert _integrity(old) == ([("ok",)], [])
    monkeypatch.delenv(FAULT_ENV)
    upgrade(url)
    _verify_migrated(old, HEAD, "копия после повтора")


@pytest.mark.parametrize("step", STEPS)
def test_process_crash_after_each_step(step: str, v020: Path) -> None:
    url = sqlite_url_for(v020)
    before, schema = _snapshot(v020), _schema(v020)
    code = "import sys; from nulltrace.db.migrate import upgrade; upgrade(sys.argv[1])"
    proc = subprocess.run(  # noqa: S603 - собственный интерпретатор и код теста
        [sys.executable, "-c", code, url],
        env={**os.environ, FAULT_ENV: f"0007:{step}:exit"},
        capture_output=True,
        timeout=120,
        check=False,
    )
    assert proc.returncode == 70, proc.stderr.decode(errors="replace")[-400:]
    assert (current_revision(url), _snapshot(v020), _schema(v020)) == ("0006", before, schema)
    assert _integrity(v020) == ([("ok",)], [])
    upgrade(url)
    _verify_migrated(v020, HEAD, "копия после повтора")


def test_foreign_key_violation_blocks_migration(v020: Path) -> None:
    conn = sqlite3.connect(v020)
    conn.execute(
        "INSERT INTO audit (id, target_id, mode, status, created_at)"
        " VALUES (?, ?, 'BLACK_BOX', 'QUEUED', ?)",
        (_hex(), _hex(), TS),
    )
    conn.commit()
    conn.close()
    before = _snapshot(v020)
    with pytest.raises(RuntimeError, match="нарушены внешние ключи"):
        upgrade(sqlite_url_for(v020))
    assert _snapshot(v020) == before


def test_downgrade_without_sites_returns_v020(v020: Path, tmp_path: Path) -> None:
    url = sqlite_url_for(v020)
    before = _snapshot(v020)
    upgrade(url)
    downgrade(url, "0006")
    assert _snapshot(v020) == before
    assert _integrity(v020) == ([("ok",)], [])
    reference = tmp_path / "ref.db"
    upgrade(sqlite_url_for(reference), "0006")
    info = [
        [conn.execute(f"PRAGMA {p}(target)").fetchall() for p in ("table_info", "index_list")]
        for conn in (sqlite3.connect(v020), sqlite3.connect(reference))
    ]
    assert info[0] == info[1]
    upgrade(url)
    _verify_migrated(v020, HEAD, "копия после понижения и повтора")


def test_downgrade_refuses_to_lose_sites(v020: Path) -> None:
    url = sqlite_url_for(v020)
    upgrade(url)
    _add_site(v020)
    before = _snapshot(v020)
    with pytest.raises(RuntimeError, match="понижение 0007"):
        downgrade(url, "0006")
    assert (current_revision(url), _snapshot(v020)) == (HEAD, before)


def test_restore_of_copy_made_before_migration(old: Path, tmp_path: Path) -> None:
    """Откат: копия прежней схемы восстанавливается, новые данные остаются в файле отката."""
    working = tmp_path / "data" / "nulltrace.db"
    working.parent.mkdir()
    with sqlite3.connect(old) as src, sqlite3.connect(working) as dst:
        src.backup(dst)
    before = _snapshot(old)
    upgrade(sqlite_url_for(working))
    _add_site(working)
    migrated = _snapshot(working)
    result = restore(old, working)
    assert result.check.needs_migration
    assert current_revision(sqlite_url_for(working)) == HEAD
    after = _snapshot(working)
    for table in before.keys() - {"target", "alembic_version"}:
        assert after[table] == before[table], table
    assert _rows(working, "target", TARGET_V010) == _rows(old, "target", TARGET_V010)
    assert all(after[t] == [] for t in NEW_TABLES)
    assert result.rollback is not None
    assert _snapshot(result.rollback) == migrated
    # И обратно: файл отката текущей схемы принимается со всеми данными сайта.
    restore(result.rollback, working)
    assert _snapshot(working) == migrated


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE target SET site_id = NULL WHERE site_id = 'shop'",
        "UPDATE target SET stand_id = 'x' WHERE site_id = 'shop'",
        "UPDATE target SET site_id = 'Shop.test' WHERE site_id = 'shop'",
        "UPDATE target SET site_id = 'x' WHERE target_type = 'TRAINING_LAB'",
        "UPDATE target SET target_type = 'OTHER'",
        "UPDATE site_revision SET status = 'APPROVED'",
        "UPDATE site_revision SET status = 'DRAFT'",
        "UPDATE site_revision SET status = 'REVOKED'",
        "UPDATE site_revision SET permit_ref = NULL",
        "UPDATE site_revision SET plan_digest = NULL",
        "UPDATE site_revision SET manifest_digest = 'sha256:' || printf('%064d', 1)",
        "UPDATE site_revision SET origin = 'http://shop.test:443'",
        "UPDATE site_revision SET origin = 'https://shop.test:8443'",
        "UPDATE site_revision SET origin = 'https://u@shop.test:443'",
        "UPDATE site_revision SET target_type = 'WEB_APPLICATION'",
        "UPDATE site_permit SET hosting_rules_ack = 0",
        "UPDATE site_permit SET valid_until = valid_from",
        "UPDATE site_permit SET basis = 'VERBAL'",
        "UPDATE site_route SET method = 'POST'",
        "UPDATE site_route SET path = '/a?b'",
        "UPDATE site_route SET path = '/a//b'",
        "UPDATE site_route SET ordinal = 51",
        "UPDATE site_control SET outcome = 'CONFIRMED'",
        "UPDATE site_control SET outcome = 'YES', checked_at = '2026-12-30'",
        "UPDATE site_control SET control_value = 'x'",
        "DELETE FROM site_permit",
        "DELETE FROM target WHERE site_id = 'shop'",
    ],
)
def test_constraints_refuse(tmp_path: Path, statement: str) -> None:
    path = _release(tmp_path / "c.db", "v0.1.0")
    upgrade(sqlite_url_for(path))
    _add_site(path)
    conn = _connect(path)
    try:
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(statement)
    finally:
        conn.close()


def test_second_active_revision_is_refused(v020: Path) -> None:
    upgrade(sqlite_url_for(v020))
    revision = _add_site(v020)
    columns = "target_id, target_type, 2, origin, manifest_digest, policy_version, route_set_digest"
    tail = "permit_ref, plan_digest, created_at, permitted_at, NULL"
    with _connect(v020) as conn:
        for status, closed, ok in (("REVOKED", "created_at", True), ("PERMITTED", "NULL", False)):
            sql = (
                f"INSERT INTO site_revision SELECT ?, {columns}, '{status}', {tail}, {closed}"  # noqa: S608 - константы
                " FROM site_revision WHERE id = ?"
            )
            if ok:
                conn.execute(sql, (_hex(), revision))
                conn.execute("DELETE FROM site_revision WHERE revision_no = 2")
            else:
                with pytest.raises(sqlite3.IntegrityError, match="target_id"):
                    conn.execute(sql, (_hex(), revision))
