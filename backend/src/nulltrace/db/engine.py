"""Подключение к SQLite, сессии и транзакции.

Особенности SQLite, которые здесь учитываются:
- `PRAGMA foreign_keys` по умолчанию выключен. Он включается на каждом новом соединении (REQ-042).
- Драйвер `sqlite3` сам управляет транзакциями неочевидно: не начинает транзакцию перед DDL и
  SELECT. Эта логика отключена (`isolation_level = None`), и `BEGIN` выдаётся явно в начале каждой
  транзакции SQLAlchemy. Так откат работает предсказуемо, а миграции выполняются транзакционно.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.engine import Connection
from sqlalchemy.orm import Session, sessionmaker

from nulltrace.config import Settings, load_settings

BUSY_TIMEOUT_MS = 5000


def _on_connect(dbapi_connection: Any, _record: Any) -> None:
    dbapi_connection.isolation_level = None
    cursor = dbapi_connection.cursor()
    try:
        cursor.execute("PRAGMA foreign_keys = ON")
        cursor.execute(f"PRAGMA busy_timeout = {BUSY_TIMEOUT_MS}")
    finally:
        cursor.close()


def _on_begin(connection: Connection) -> None:
    connection.exec_driver_sql("BEGIN")


def make_engine(database_url: str) -> Engine:
    if not database_url.startswith("sqlite"):
        raise ValueError("Поддерживается только SQLite (D-011)")
    engine = create_engine(database_url)
    event.listen(engine, "connect", _on_connect)
    event.listen(engine, "begin", _on_begin)
    return engine


def engine_from_settings(settings: Settings | None = None) -> Engine:
    return make_engine((settings or load_settings()).database_url)


def make_session_factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(bind=engine, expire_on_commit=False)


@contextmanager
def session_scope(factory: sessionmaker[Session]) -> Iterator[Session]:
    """Одна транзакция: commit при успехе, rollback при любом исключении.

    Исключение пробрасывается дальше.
    """
    session = factory()
    try:
        yield session
        session.commit()
    except BaseException:
        session.rollback()
        raise
    finally:
        session.close()
