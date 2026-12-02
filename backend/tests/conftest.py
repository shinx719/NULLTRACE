"""Общие фикстуры.

Каждый тест работает с отдельной временной БД, рабочее хранилище не используется.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from sqlalchemy import Engine
from sqlalchemy.orm import Session, sessionmaker

from nulltrace.config import DATA_DIR_ENV, DATABASE_URL_ENV, sqlite_url_for
from nulltrace.db import make_engine, make_session_factory
from nulltrace.db.migrate import upgrade


@pytest.fixture(autouse=True)
def _isolate_storage(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Даже случайный вызов load_settings() попадёт во временный каталог теста."""
    monkeypatch.delenv(DATABASE_URL_ENV, raising=False)
    monkeypatch.setenv(DATA_DIR_ENV, str(tmp_path / "data"))


@pytest.fixture
def db_url(tmp_path: Path) -> str:
    return sqlite_url_for(tmp_path / "test.db")


@pytest.fixture
def engine(db_url: str) -> Iterator[Engine]:
    upgrade(db_url)
    eng = make_engine(db_url)
    yield eng
    eng.dispose()


@pytest.fixture
def factory(engine: Engine) -> sessionmaker[Session]:
    return make_session_factory(engine)
