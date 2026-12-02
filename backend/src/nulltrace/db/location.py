"""Канонический путь к файлу SQLite (ревью PR #5, B1).

Управляющий процесс идентифицирует рабочую БД по **каноническому** пути к её файлу:
абсолютному, с раскрытыми `..` и символическими ссылками (`Path.resolve`). Этот же путь используют
и движок SQLAlchemy, и межпроцессная блокировка (`<путь>.controller.lock`). Поэтому разные
поддерживаемые записи пути к одной БД — относительный/абсолютный путь, `..`, символическая ссылка,
`sqlite://` и `sqlite+pysqlite://` — приводят к одной и той же блокировке.

Поддерживается только URL вида `sqlite[+pysqlite]:///<путь к файлу>` без параметров. Отклоняются
(при старте, без обхода блокировки):
- БД в памяти (`:memory:`, пустой путь, `sqlite://`);
- URI-режим SQLite (`file:...`, `?uri=true`, `mode=memory`) и любые query-параметры;
- имя пользователя, пароль, хост, порт;
- путь, указывающий на существующий каталог.

Ограничение MVP: жёсткие ссылки на один файл БД под разными путями не распознаются как одна БД.
Такая конфигурация не поддерживается.
"""

from __future__ import annotations

from pathlib import Path

from sqlalchemy.engine import make_url
from sqlalchemy.exc import ArgumentError

SUPPORTED_DRIVERS = frozenset({"sqlite", "sqlite+pysqlite"})


class UnsupportedDatabaseUrlError(ValueError):
    """URL базы данных не поддерживается управляющим процессом."""


def resolve_sqlite_database(database_url: str) -> Path:
    try:
        url = make_url(database_url)
    except ArgumentError:
        raise UnsupportedDatabaseUrlError("некорректный URL базы данных") from None
    if url.drivername not in SUPPORTED_DRIVERS:
        raise UnsupportedDatabaseUrlError("поддерживается только SQLite (sqlite:///<файл>)")
    if url.username or url.password or url.host or url.port:
        raise UnsupportedDatabaseUrlError(
            "URL SQLite не должен содержать пользователя, хост и порт"
        )
    if url.query:
        raise UnsupportedDatabaseUrlError("параметры в URL SQLite не поддерживаются")
    database = url.database
    if not database or database == ":memory:" or database.startswith("file:"):
        raise UnsupportedDatabaseUrlError(
            "нужен путь к файлу БД (память и URI-режим не поддерживаются)"
        )
    path = Path(database).resolve()
    if path.is_dir():
        raise UnsupportedDatabaseUrlError("путь к БД указывает на каталог")
    return path


def canonical_sqlite_url(path: Path) -> str:
    return f"sqlite:///{path.as_posix()}"
