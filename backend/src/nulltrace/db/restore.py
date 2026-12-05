"""Проверенное восстановление SQLite из резервной копии (T-020, ревью PR #13 J1).

Использование (в одноразовом контейнере `migrate`, см. `scripts/db-restore.sh`):

    python -m nulltrace.db.restore check   <копия.db>   # только проверка
    python -m nulltrace.db.restore restore <копия.db> [--remove-source]

Порядок `restore` (рабочая БД изменяется только на шаге 6):

1. Берётся межпроцессная блокировка управляющего процесса (`<БД>.controller.lock`, D-016).
   Пока она удерживается, backend не может стартовать, а второе восстановление — начаться;
   если её держит работающий backend или другое восстановление — отказ без изменений.
2. Копия открывается только для чтения (`trusted_schema = OFF`): в схеме только таблицы и
   индексы (виртуальные таблицы, представления, триггеры — отказ до чтения данных), затем
   `integrity_check`, `foreign_key_check`, ровно одна ревизия Alembic. Ревизия должна быть
   известна этой версии NULLTRACE (`ScriptDirectory`): неизвестная или более новая — отказ.
3. Копия переносится SQLite Online Backup API во **временную** БД в том же каталоге; к временной
   БД применяются недостающие миграции Alembic (рабочая БД не мигрируется).
4. Временная БД проверяется повторно: целостность, внешние ключи, ревизия = head, схема
   совпадает с моделями (`compare_metadata`: таблицы, колонки, типы, NOT NULL, индексы,
   UNIQUE, внешние ключи) и CHECK-ограничения совпадают с эталонной пустой БД, созданной
   миграциями до head (`compare_metadata` CHECK-ограничения не сравнивает).
5. Текущая рабочая БД копируется (Online Backup API — с учётом журнала) в
   `nulltrace-rollback-<время>.db`; копия для отката проверяется (`integrity_check`, ревизия).
6. Содержимое временной БД переносится в рабочую одним шагом Online Backup API — одна
   транзакция SQLite (файлы -journal/-wal/-shm вручную не удаляются, их обрабатывает SQLite).
7. Рабочая БД проверяется как в п. 4. При любом отказе после начала шага 6 (в том числе при
   неожиданных исключениях SQLite, SQLAlchemy, Alembic и прерывании процесса через
   `KeyboardInterrupt`/`SystemExit`) содержимое возвращается из копии для отката.

Временные БД: `restore` — `.restore-stage-*` (под блокировкой; оставшиеся после аварии удаляет
следующее восстановление), `check` — `.restore-check-*` (без блокировки, удаляются самой
проверкой; `restore` их не трогает, поэтому параллельная проверка не теряет свой файл).

Коды выхода `main`: 0 — восстановлено; 1 — безопасный отказ (рабочая БД не изменялась или
возвращена из копии для отката и проверена); 3 — **состояние не определено** (возврат не удался
или не подтверждён). Сообщение об успехе выводится только при 0. Сообщения не содержат данных
из БД (только имена проверок, ревизии и типы ошибок).

Маркер `.restore-commit-pending` (рядом с рабочей БД) создаётся с синхронизацией на диск
непосредственно перед шагом 6 и содержит `ROLLBACK=<имя> SHA256=<хэш>` (или `ROLLBACK=-`, если
рабочей БД не было). Удаляется только после успешной проверки шага 7 или подтверждённого
возврата. Если процесс завершён аварийно (SIGKILL) после начала шага 6 или возврат не удался,
маркер остаётся: по нему `scripts/db-restore.sh` распознаёт неопределённое состояние, не
запускает backend и выгружает копию для отката.

Повторная попытка при существующем маркере: маркер не перезаписывается (ссылка на исходную
проверенную копию сохраняется) и снимается только после полностью успешного восстановления
(в том числе из исходной копии — возврат к подтверждённому состоянию). Неудачная повторная
попытка — всегда код 3, даже если её собственный возврат успешен: он возвращает лишь прежнее
неопределённое состояние.

Гарантии при сбое: файл маркера и копия для отката синхронизируются (`fsync`) вместе с записью
каталога (POSIX) до начала замены. При аварийном завершении процесса маркер и копия гарантированно
на месте. При сбое питания или ВМ гарантия зависит от того, выполняет ли файловая система и
виртуальный диск (Docker Desktop/WSL2) запросы `fsync`; это не проверялось.

`NULLTRACE_RESTORE_FAULT` — внедрение отказов **только для изолированных тестов**:
`before-commit` (аварийное завершение процесса перед шагом 6, без обработчиков),
`post-commit-verify` (отказ проверки после шага 6 — проверка отката),
`post-commit-error` (неожиданное исключение `sqlite3.OperationalError` после шага 6),
`rollback-fail` (отказ проверки после шага 6 и сбой возврата — неопределённое состояние),
`post-commit-kill` (аварийное завершение процесса после завершённой транзакции шага 6).
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import os
import re
import sqlite3
import sys
import tempfile
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import cache
from pathlib import Path

from alembic.autogenerate import compare_metadata
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import inspect

from nulltrace.config import load_settings, sqlite_url_for
from nulltrace.core.process_lock import ControllerLock, ControllerLockError, lock_path_for_database
from nulltrace.db.engine import make_engine
from nulltrace.db.location import resolve_sqlite_database
from nulltrace.db.migrate import alembic_config, upgrade
from nulltrace.db.models import Base

STAGE_PREFIX = ".restore-stage-"
CHECK_PREFIX = ".restore-check-"
PENDING_MARKER = ".restore-commit-pending"
EXIT_UNDETERMINED = 3
ROLLBACK_PREFIX = "nulltrace-rollback-"
FAULT_ENV = "NULLTRACE_RESTORE_FAULT"
_SAFE_REVISION = re.compile(r"^[0-9A-Za-z_]{1,32}$")


class RestoreError(RuntimeError):
    """Восстановление отклонено или не выполнено; текст безопасен для вывода."""


class RestoreUndeterminedError(RestoreError):
    """Рабочая БД изменена, а возврат к прежнему состоянию не выполнен или не подтверждён."""


@dataclass(frozen=True)
class CheckResult:
    source_revision: str
    head_revision: str

    @property
    def needs_migration(self) -> bool:
        return self.source_revision != self.head_revision


@dataclass(frozen=True)
class RestoreResult:
    check: CheckResult
    rollback: Path | None
    rollback_sha256: str | None


def _connect_ro(path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)
    # Функции и виртуальные таблицы из схемы чужого файла не исполняются (SUPPLY_CHAIN.md §4).
    conn.execute("PRAGMA trusted_schema = OFF")
    return conn


@contextlib.contextmanager
def _closing(conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    try:
        yield conn
    finally:
        conn.close()


def _shown(revision: str) -> str:
    return revision if _SAFE_REVISION.match(revision) else "<некорректный идентификатор>"


def _check_schema_objects(conn: sqlite3.Connection, what: str) -> None:
    """Только обычные таблицы и индексы — до любого чтения данных.

    Схема NULLTRACE не содержит виртуальных таблиц, представлений и триггеров. Копия с ними
    отклоняется до `integrity_check`: проверка целостности вызывает код модулей виртуальных
    таблиц (например, FTS5 с известными уязвимостями без исправления в Debian 13 —
    SUPPLY_CHAIN.md §4). Чтение `sqlite_master` модули виртуальных таблиц не подключает.
    """
    try:
        rows = conn.execute("SELECT type, coalesce(sql, '') FROM sqlite_master").fetchall()
    except sqlite3.DatabaseError as exc:
        raise RestoreError(
            f"{what}: файл повреждён или не является БД SQLite ({type(exc).__name__})"
        ) from None
    for kind, sql in rows:
        if kind not in ("table", "index"):
            raise RestoreError(f"{what}: недопустимый объект схемы ({kind}) — это не БД NULLTRACE")
        if kind == "table" and " ".join(str(sql).split()).upper().startswith("CREATE VIRTUAL"):
            raise RestoreError(f"{what}: виртуальная таблица в схеме — это не БД NULLTRACE")


def _check_integrity(conn: sqlite3.Connection, what: str) -> None:
    try:
        result = conn.execute("PRAGMA integrity_check").fetchall()
        violations = conn.execute("PRAGMA foreign_key_check").fetchall()
    except sqlite3.DatabaseError as exc:
        raise RestoreError(
            f"{what}: файл повреждён или не является БД SQLite ({type(exc).__name__})"
        ) from None
    if result != [("ok",)]:
        raise RestoreError(f"{what}: integrity_check не пройден (сообщений: {len(result)})")
    if violations:
        raise RestoreError(f"{what}: нарушений внешних ключей: {len(violations)}")


def _revision_of(conn: sqlite3.Connection, what: str) -> str:
    try:
        rows = conn.execute("SELECT version_num FROM alembic_version").fetchall()
    except sqlite3.DatabaseError:
        raise RestoreError(f"{what}: нет таблицы alembic_version — это не БД NULLTRACE") from None
    if len(rows) != 1 or not isinstance(rows[0][0], str):
        raise RestoreError(f"{what}: ожидалась ровно одна ревизия схемы (найдено: {len(rows)})")
    return str(rows[0][0])


def _scripts() -> ScriptDirectory:
    return ScriptDirectory.from_config(alembic_config("sqlite://"))


def _check_revision_supported(revision: str) -> str:
    scripts = _scripts()
    head = scripts.get_current_head()
    if head is None:
        raise RestoreError("в образе нет миграций")
    known = {script.revision for script in scripts.walk_revisions()}
    if revision not in known:
        raise RestoreError(
            f"ревизия схемы копии {_shown(revision)} неизвестна этой версии NULLTRACE "
            f"(head {head}): "
            "копия создана более новой или другой версией — восстановление невозможно"
        )
    return head


def check_source(source: Path) -> CheckResult:
    """Шаг 2: проверка копии только для чтения."""
    if not source.is_file():
        raise RestoreError("файл резервной копии не найден")
    try:
        conn = _connect_ro(source)
    except sqlite3.Error as exc:
        raise RestoreError(f"копия: не открывается ({type(exc).__name__})") from None
    with _closing(conn):
        _check_schema_objects(conn, "копия")
        _check_integrity(conn, "копия")
        revision = _revision_of(conn, "копия")
    head = _check_revision_supported(revision)
    return CheckResult(source_revision=revision, head_revision=head)


_Checks = dict[str, list[tuple[str, str]]]


def _check_constraints(path: Path) -> _Checks:
    """CHECK-ограничения по таблицам (имя, текст без различий в пробелах)."""
    engine = make_engine(sqlite_url_for(path))
    try:
        insp = inspect(engine)
        return {
            table: sorted(
                (str(c.get("name")), " ".join(str(c["sqltext"]).split()))
                for c in insp.get_check_constraints(table)
            )
            for table in insp.get_table_names()
        }
    finally:
        engine.dispose()


_Indexes = list[tuple[str, str, str]]


def _index_definitions(path: Path) -> _Indexes:
    """Индексы: (таблица, имя, текст CREATE без различий в пробелах) — вместе с предикатом WHERE.

    `compare_metadata` сравнивает у индексов только имена, столбцы и уникальность: копия с
    изменённым условием частичного индекса (например, `WHERE status = 'APPROVED'` →
    `'REVOKED'`) проходит его и `integrity_check` (ревью T-025 #1, M2). Поэтому сравнивается
    полный текст определения; автоматические индексы ограничений UNIQUE/PK (без текста) — по имени.
    """
    with _closing(_connect_ro(path)) as conn:
        rows = conn.execute(
            "SELECT tbl_name, name, coalesce(sql, '') FROM sqlite_master WHERE type = 'index'"
        ).fetchall()
    return sorted((str(t), str(n), " ".join(str(sql).split())) for t, n, sql in rows)


@cache
def _reference_schema() -> tuple[_Checks, _Indexes]:
    """Эталон: пустая БД, созданная миграциями этой версии до head (во временном каталоге)."""
    with tempfile.TemporaryDirectory(prefix="nulltrace-restore-ref-") as tmp:
        reference = Path(tmp) / "reference.db"
        upgrade(sqlite_url_for(reference))
        return _check_constraints(reference), _index_definitions(reference)


def _verify_migrated(path: Path, head: str, what: str) -> None:
    with _closing(_connect_ro(path)) as conn:
        _check_schema_objects(conn, what)
        _check_integrity(conn, what)
        revision = _revision_of(conn, what)
    if revision != head:
        raise RestoreError(f"{what}: ревизия {_shown(revision)} вместо head {head}")
    engine = make_engine(sqlite_url_for(path))
    try:
        with engine.connect() as conn2:
            ctx = MigrationContext.configure(conn2, opts={"compare_type": True})
            diff = compare_metadata(ctx, Base.metadata)
    finally:
        engine.dispose()
    if diff:
        raise RestoreError(
            f"{what}: схема не совпадает с моделями NULLTRACE (различий: {len(diff)})"
        )
    reference, reference_indexes = _reference_schema()
    checks = _check_constraints(path)
    if checks != reference:
        differ = sorted(
            t for t in checks.keys() | reference.keys() if checks.get(t) != reference.get(t)
        )
        raise RestoreError(
            f"{what}: CHECK-ограничения не совпадают с эталоном схемы head "
            f"(таблиц с различиями: {len(differ)})"
        )
    indexes = _index_definitions(path)
    if indexes != reference_indexes:
        differ_ix = set(indexes) ^ set(reference_indexes)
        raise RestoreError(
            f"{what}: индексы не совпадают с эталоном схемы head "
            f"(различающихся определений: {len(differ_ix)})"
        )


def prepare_stage(source: Path, stage: Path) -> CheckResult:
    """Шаги 2–4: временная БД из копии, миграции, повторная проверка (рабочая БД не трогается)."""
    result = check_source(source)
    with _closing(_connect_ro(source)) as src, _closing(sqlite3.connect(stage)) as dst:
        src.backup(dst)
    if result.needs_migration:
        try:
            upgrade(sqlite_url_for(stage))
        except Exception as exc:
            raise RestoreError(
                f"миграция копии {result.source_revision} → {result.head_revision} не выполнена "
                f"({type(exc).__name__}); рабочая БД не изменялась"
            ) from None
    _verify_migrated(stage, result.head_revision, "временная БД после миграции")
    return result


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _make_rollback(working: Path) -> Path:
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
    rollback = working.with_name(f"{ROLLBACK_PREFIX}{stamp}.db")
    # Обычное соединение (не только чтение): при «горячем» журнале SQLite сначала откатит
    # незавершённую транзакцию.
    try:
        with _closing(sqlite3.connect(working)) as src, _closing(sqlite3.connect(rollback)) as dst:
            src.backup(dst)
        with _closing(_connect_ro(rollback)) as conn:
            if conn.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
                raise RestoreError("копия для отката: integrity_check не пройден")
            _revision_of(conn, "текущая рабочая БД")
    except sqlite3.DatabaseError as exc:
        rollback.unlink(missing_ok=True)
        raise RestoreError(
            f"текущая рабочая БД не читается ({type(exc).__name__}): "
            "проверенную копию для отката сделать "
            "нельзя — восстановление отменено (см. OPERATIONS.md, «Неполадки»)"
        ) from None
    except RestoreError:
        rollback.unlink(missing_ok=True)
        raise
    return rollback


def _copy_into(src_path: Path, working: Path) -> None:
    # Один шаг Online Backup API (pages=-1) — одна транзакция записи в рабочей БД.
    with _closing(_connect_ro(src_path)) as src, _closing(sqlite3.connect(working)) as dst:
        src.backup(dst)


def _fault(point: str) -> bool:
    return os.environ.get(FAULT_ENV) == point


def _remove_db_files(path: Path) -> None:
    for suffix in ("", "-journal", "-wal", "-shm"):
        Path(f"{path}{suffix}").unlink(missing_ok=True)


def _remove_stale_stages(directory: Path) -> None:
    # Только временные БД восстановления и только под блокировкой контроллера: активной чужой
    # `.restore-stage-*` быть не может. Файлы проверки (`.restore-check-*`) создаются без
    # блокировки и могут принадлежать идущей проверке — их не трогаем (ревью PR #13 J1a).
    for stale in directory.glob(f"{STAGE_PREFIX}*"):
        stale.unlink(missing_ok=True)


def _pending_path(working: Path) -> Path:
    return working.with_name(PENDING_MARKER)


def _fsync_file(path: Path, *, directory: bool = False) -> None:
    # Каталог (POSIX) — только для чтения; файл — для записи (на Windows fsync требует запись).
    fd = os.open(path, os.O_RDONLY if directory else os.O_RDWR)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _fsync_dir(directory: Path) -> None:
    """Синхронизировать запись каталога (создание, rename, удаление) — только POSIX.

    На Windows каталог открыть для fsync нельзя; NULLTRACE восстанавливается в контейнере Linux.
    """
    if os.name == "posix":
        _fsync_file(directory, directory=True)


def _read_pending(working: Path) -> str | None:
    path = _pending_path(working)
    if not path.exists():
        return None
    return path.read_text(encoding="ascii", errors="replace").strip() or "ROLLBACK=?"


def _write_pending(working: Path, rollback: Path | None, rollback_sha: str | None) -> None:
    text = f"ROLLBACK={rollback.name} SHA256={rollback_sha}\n" if rollback else "ROLLBACK=-\n"
    tmp = working.with_name(f"{PENDING_MARKER}.tmp")
    with tmp.open("w", encoding="ascii") as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())
    tmp.replace(_pending_path(working))
    # fsync файла не гарантирует сохранность записи каталога после rename — синхронизируем каталог.
    _fsync_dir(working.parent)


def _clear_pending(working: Path) -> None:
    _pending_path(working).unlink(missing_ok=True)
    _fsync_dir(working.parent)


def _roll_back(
    working: Path,
    rollback: Path | None,
    reason: str,
    prior: str | None = None,
    *,
    keep_marker: bool = False,
) -> RestoreError:
    """Вернуть рабочую БД к состоянию до шага 6 этой попытки.

    Результат — ошибка для вызывающего: `RestoreError`, если прежнее состояние восстановлено и
    проверено (маркер снимается), иначе `RestoreUndeterminedError` (маркер остаётся). Если до
    попытки уже был маркер (`prior`: предыдущее восстановление оставило неопределённое
    состояние), успешный возврат этой попытки возвращает именно неопределённое состояние —
    маркер не снимается, результат — `RestoreUndeterminedError`.
    """
    if prior is not None:
        outcome = _roll_back(working, rollback, reason, keep_marker=True)
        if isinstance(outcome, RestoreUndeterminedError):
            return outcome
        return RestoreUndeterminedError(
            f"{reason}; рабочая БД возвращена к состоянию до этой попытки, но оно не подтверждено "
            f"(маркер предыдущего восстановления сохранён: {_shown_marker(prior)})"
        )
    if rollback is None:
        try:
            _remove_db_files(working)
        except OSError as exc:
            return RestoreUndeterminedError(
                f"{reason}; ОТКАТ НЕ ВЫПОЛНЕН ({type(exc).__name__}): рабочую БД, которой до "
                "восстановления не было, удалить не удалось"
            )
        if not keep_marker:
            _clear_pending(working)
        return RestoreError(f"{reason}; рабочая БД удалена (до восстановления её не было)")
    try:
        if _fault("rollback-fail"):
            raise sqlite3.OperationalError("внедрённый сбой возврата (тест)")
        _copy_into(rollback, working)
        with _closing(_connect_ro(working)) as conn:
            ok = conn.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
            _revision_of(conn, "рабочая БД после отката")
    except Exception as exc:  # любой сбой отката — сообщить, копию для отката не удалять
        return RestoreUndeterminedError(
            f"{reason}; ОТКАТ НЕ ВЫПОЛНЕН ({type(exc).__name__}) — "
            f"используйте копию {rollback.name}"
        )
    if not ok:
        return RestoreUndeterminedError(
            f"{reason}; ОТКАТ НЕ ПОДТВЕРЖДЁН — используйте копию {rollback.name}"
        )
    if not keep_marker:
        _clear_pending(working)
    return RestoreError(f"{reason}; рабочая БД возвращена к прежнему состоянию")


def _shown_marker(marker: str) -> str:
    return (
        marker
        if re.fullmatch(r"ROLLBACK=[0-9A-Za-z._-]{1,80}( SHA256=[0-9a-f]{64})?", marker)
        else "?"
    )


def _ensure_distinct(source: Path, working: Path) -> None:
    if source.resolve() == working.resolve():
        raise RestoreError("файл копии совпадает с рабочей БД")


def restore(source: Path, working: Path) -> RestoreResult:
    """Шаги 1–7. Вызывать только при остановленных backend и frontend."""
    _ensure_distinct(source, working)
    lock = ControllerLock(lock_path_for_database(sqlite_url_for(working)))
    try:
        lock.acquire()
    except ControllerLockError:
        raise RestoreError(
            "рабочую БД использует работающий backend или другое восстановление — "
            "остановите backend"
        ) from None
    stage = working.with_name(f"{STAGE_PREFIX}{uuid.uuid4().hex}.db")
    # Маркер предыдущей попытки (ревью PR #13, J1b): рабочая БД уже в неопределённом состоянии,
    # маркер указывает на исходную проверенную копию для отката. Он не перезаписывается и
    # снимается только после полностью успешного восстановления.
    prior = _read_pending(working)
    try:
        return _restore_locked(source, working, stage, prior)
    except RestoreUndeterminedError:
        raise
    except RestoreError as exc:
        if prior is None:
            raise
        raise RestoreUndeterminedError(
            f"{exc}; рабочая БД остаётся в неопределённом состоянии предыдущего восстановления "
            f"(маркер сохранён: {_shown_marker(prior)})"
        ) from None
    finally:
        _remove_db_files(stage)
        lock.release()


def _restore_locked(source: Path, working: Path, stage: Path, prior: str | None) -> RestoreResult:
    """Шаги 2–7 под блокировкой (вызывает `restore`)."""
    _remove_stale_stages(working.parent)
    result = prepare_stage(source, stage)
    rollback = _make_rollback(working) if working.exists() else None
    rollback_sha = _sha256(rollback) if rollback else None
    if rollback is not None:
        _fsync_file(rollback)
        _fsync_dir(working.parent)
    if _fault("before-commit"):
        os._exit(137)  # имитация аварийного завершения (SIGKILL): без finally и очистки
    if prior is None:
        _write_pending(working, rollback, rollback_sha)
    # Шаги 6–7: с начала замены любой отказ (не только RestoreError: sqlite3, SQLAlchemy,
    # Alembic, KeyboardInterrupt/SystemExit) приводит к откату (ревью PR #13 J1b).
    try:
        _copy_into(stage, working)
        if _fault("post-commit-kill"):
            os._exit(137)  # SIGKILL после завершённой транзакции: маркер остаётся
        if _fault("post-commit-verify") or _fault("rollback-fail"):
            raise RestoreError("внедрённый отказ проверки после замены (тест)")
        if _fault("post-commit-error"):
            raise sqlite3.OperationalError("внедрённое исключение после замены (тест)")
        _verify_migrated(working, result.head_revision, "рабочая БД после замены")
    except RestoreError as exc:
        raise _roll_back(working, rollback, str(exc), prior) from None
    except Exception as exc:
        reason = f"рабочая БД после замены: непредвиденная ошибка ({type(exc).__name__})"
        raise _roll_back(working, rollback, reason, prior) from None
    except BaseException:
        outcome = _roll_back(working, rollback, "прерывание после замены", prior)
        # Прерывание передаётся дальше, но неопределённое состояние не скрывается:
        # сообщение в stderr, маркер остаётся, код выхода процесса не 0.
        if isinstance(outcome, RestoreUndeterminedError):
            print(f"СОСТОЯНИЕ НЕ ОПРЕДЕЛЕНО: {outcome}", file=sys.stderr)
        raise
    _clear_pending(working)
    return RestoreResult(check=result, rollback=rollback, rollback_sha256=rollback_sha)


def check_only(source: Path, working: Path) -> CheckResult:
    """Шаги 2–4 без блокировки и без изменения рабочей БД."""
    _ensure_distinct(source, working)
    stage = working.with_name(f"{CHECK_PREFIX}{uuid.uuid4().hex}.db")
    try:
        return prepare_stage(source, stage)
    finally:
        _remove_db_files(stage)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m nulltrace.db.restore")
    parser.add_argument("action", choices=["check", "restore"])
    parser.add_argument("source", type=Path)
    parser.add_argument(
        "--remove-source", action="store_true", help="удалить файл копии по завершении"
    )
    args = parser.parse_args(argv)
    working = resolve_sqlite_database(load_settings().database_url)
    try:
        if args.action == "check":
            result = check_only(args.source, working)
            print(
                f"OK: копия пригодна: ревизия {result.source_revision}, head {result.head_revision}"
            )
            return 0
        restored = restore(args.source, working)
    except RestoreUndeterminedError as exc:
        print(f"ОТКАЗ: {exc}", file=sys.stderr)
        print("СОСТОЯНИЕ НЕ ОПРЕДЕЛЕНО: рабочая БД могла быть изменена", file=sys.stderr)
        return EXIT_UNDETERMINED
    except RestoreError as exc:
        print(f"ОТКАЗ: {exc}", file=sys.stderr)
        return 1
    finally:
        if args.remove_source:
            _remove_db_files(args.source)
    migrated = " (миграции применены)" if restored.check.needs_migration else ""
    print(f"OK: данные восстановлены: ревизия копии {restored.check.source_revision}{migrated}")
    if restored.rollback is not None:
        print(f"ROLLBACK={restored.rollback.name} SHA256={restored.rollback_sha256}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
