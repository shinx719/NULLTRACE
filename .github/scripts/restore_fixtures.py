"""Вымышленные резервные копии SQLite для проверки восстановления (T-020, ревью PR #13 J1).

Используется тестами backend (`tests/test_t020_restore.py`) и изолированной проверкой Compose
(`compose-persistence-check.sh`, раздел 6 — скрипт передаётся в одноразовый контейнер migrate
через stdin).
Нужен установленный пакет `nulltrace` (миграции Alembic). Все данные вымышленные.

    python restore_fixtures.py <вид> <путь.db> [маркер]

Виды: current, old, v010 (схема выпуска v0.1.0, ревизия 0003), unknown, newer, corrupt, fk, migfail,
vtab, trigger, check (ослабленное CHECK-ограничение), ixapproved, ixroute, ixrunning (изменённое
условие частичного уникального индекса, T-025).
"""

from __future__ import annotations

import sqlite3
import sys
import uuid
from pathlib import Path

from nulltrace.config import sqlite_url_for
from nulltrace.db.migrate import upgrade

KINDS = (
    "current",
    "old",
    "v010",
    "unknown",
    "newer",
    "corrupt",
    "fk",
    "migfail",
    "vtab",
    "trigger",
    "check",
    "ixapproved",
    "ixroute",
    "ixrunning",
)
# Ослабленные частичные уникальные индексы (ревью T-025 #1, M2): то же имя и те же столбцы,
# другое условие WHERE — compare_metadata и integrity_check такую копию не отличают от эталона.
WEAKENED_INDEXES = {
    "ixapproved": (
        "uq_scope_policy_revision_single_approved",
        "scope_policy_revision (target_id) WHERE status = 'REVOKED'",
    ),
    "ixroute": (
        "uq_audit_plan_step_route",
        "audit_plan_step (audit_id, route_id) WHERE role = 'AUTH_LOGIN'",
    ),
    "ixrunning": ("uq_audit_single_running", "audit (status) WHERE status = 'QUEUED'"),
}
OLD_REVISION = "0002"
V010_REVISION = "0003"  # схема выпуска v0.1.0 (тег v0.1.0)
# Ревизия «из будущей версии»: неизвестна ни одной выпущенной версии (с 0004 прежнее значение
# '0004' стало известной ревизией — T-025).
NEWER_REVISION = "9999"
TS = "2026-12-04 10:00:00.000000"
TS_END = "2026-12-04 10:01:00.000000"


def _target(conn: sqlite3.Connection, name: str) -> str:
    tid = uuid.uuid4().hex
    conn.execute(
        "INSERT INTO target (id, name, lab_profile_id, enabled, created_at)"
        " VALUES (?, ?, 'training-lab-v1', 1, ?)",
        (tid, name, TS),
    )
    return tid


def _audit(conn: sqlite3.Connection, target_id: str, mode: str) -> str:
    aid = uuid.uuid4().hex
    conn.execute(
        "INSERT INTO audit (id, target_id, mode, status, created_at, started_at, finished_at,"
        " engine_version, scenario_version)"
        " VALUES (?, ?, ?, 'COMPLETED', ?, ?, ?, 'zap-2.17.1', 'training-lab-v1/1')",
        (aid, target_id, mode, TS, TS, TS_END),
    )
    return aid


def _comparison(conn: sqlite3.Connection, baseline: str, candidate: str) -> None:
    conn.execute(
        "INSERT INTO comparison"
        " (id, baseline_audit_id, candidate_audit_id, algorithm_version, created_at)"
        " VALUES (?, ?, ?, 'diff-1', ?)",
        (uuid.uuid4().hex, baseline, candidate, TS),
    )


def _seed(path: Path, marker: str, *, duplicate_comparison: bool = False) -> None:
    conn = sqlite3.connect(path)
    try:
        tid = _target(conn, f"Цель восстановления {marker}")
        black = _audit(conn, tid, "BLACK_BOX")
        gray = _audit(conn, tid, "GRAY_BOX")
        _comparison(conn, black, gray)
        if duplicate_comparison:
            _comparison(conn, black, gray)
        conn.commit()
    finally:
        conn.close()


def build(kind: str, path: Path, marker: str = "RESTORE-FIXTURE") -> None:
    if kind not in KINDS:
        raise ValueError(f"неизвестный вид: {kind}")
    path.unlink(missing_ok=True)
    url = sqlite_url_for(path)
    if kind == "v010":
        upgrade(url, V010_REVISION)
        _seed(path, marker)
        return
    if kind in ("old", "migfail"):
        upgrade(url, OLD_REVISION)
        # До 0003 дубликат пары допустим; миграция 0003 (уникальный индекс) на нём падает.
        _seed(path, marker, duplicate_comparison=kind == "migfail")
        return
    upgrade(url)
    _seed(path, marker)
    conn = sqlite3.connect(path)
    try:
        if kind == "unknown":
            conn.execute("UPDATE alembic_version SET version_num = 'ffffdead'")
        elif kind == "newer":
            # Копия «из будущей версии»: лишняя таблица и ревизия-потомок текущего head.
            conn.execute("CREATE TABLE future_feature (id INTEGER PRIMARY KEY)")
            conn.execute("UPDATE alembic_version SET version_num = ?", (NEWER_REVISION,))
        elif kind == "vtab":
            # Виртуальная таблица FTS5 (модуль с уязвимостями без исправления в Debian 13).
            conn.execute("CREATE VIRTUAL TABLE note_search USING fts5(body)")
            conn.execute("INSERT INTO note_search (body) VALUES ('вымышленный текст')")
        elif kind == "trigger":
            conn.execute("CREATE TRIGGER audit_touch AFTER UPDATE ON audit BEGIN SELECT 1; END")
        elif kind == "check":
            # Ослабленное CHECK-ограничение (длина имени цели до 100 000 вместо 200) при тех же
            # таблицах, колонках, индексах и ключах: compare_metadata такую разницу не видит.
            conn.execute("PRAGMA writable_schema = ON")
            changed = conn.execute(
                "UPDATE sqlite_master SET sql = replace(sql, 'BETWEEN 1 AND 200', "
                "'BETWEEN 1 AND 100000') WHERE type = 'table' AND name = 'target'"
            ).rowcount
            conn.execute("PRAGMA writable_schema = OFF")
            if changed != 1:
                raise RuntimeError("CHECK-ограничение длины имени цели не найдено")
        elif kind in WEAKENED_INDEXES:
            name, definition = WEAKENED_INDEXES[kind]
            conn.execute(f"DROP INDEX {name}")
            conn.execute(f"CREATE UNIQUE INDEX {name} ON {definition}")
        elif kind == "fk":
            conn.execute("PRAGMA foreign_keys = OFF")
            _audit(conn, uuid.uuid4().hex, "BLACK_BOX")
        conn.commit()
        page_size = int(conn.execute("PRAGMA page_size").fetchone()[0])
        pages = int(conn.execute("PRAGMA page_count").fetchone()[0])
    finally:
        conn.close()
    if kind == "corrupt":
        # Порча страниц b-tree в середине файла: заголовок цел — файл открывается,
        # integrity_check падает.
        with path.open("r+b") as fh:
            for page in range(2, min(pages, 6)):
                fh.seek(page * page_size + 8)
                fh.write(b"\xa5" * 64)


def main(argv: list[str]) -> int:
    if len(argv) not in (2, 3):
        print(__doc__, file=sys.stderr)
        return 2
    build(argv[0], Path(argv[1]), *(argv[2:]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
