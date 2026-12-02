"""Настройки приложения из переменных окружения `NULLTRACE_*`.

Секреты здесь не хранятся. Путь к БД задаётся каталогом данных (рабочее хранилище) или,
для тестов и особых случаев, полным URL SQLAlchemy.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

DATA_DIR_ENV = "NULLTRACE_DATA_DIR"
DATABASE_URL_ENV = "NULLTRACE_DATABASE_URL"
DEFAULT_DATA_DIR = Path("data")
DATABASE_FILENAME = "nulltrace.db"


@dataclass(frozen=True, slots=True)
class Settings:
    database_url: str


def sqlite_url_for(path: Path) -> str:
    """URL SQLAlchemy для файла SQLite (абсолютный путь, прямые слэши)."""
    return f"sqlite:///{path.resolve().as_posix()}"


def load_settings(environ: dict[str, str] | None = None) -> Settings:
    env = os.environ if environ is None else environ
    url = env.get(DATABASE_URL_ENV)
    if url:
        if not url.startswith("sqlite"):
            raise ValueError(f"{DATABASE_URL_ENV}: поддерживается только SQLite (D-011)")
        return Settings(database_url=url)
    data_dir = Path(env.get(DATA_DIR_ENV) or DEFAULT_DATA_DIR)
    return Settings(database_url=sqlite_url_for(data_dir / DATABASE_FILENAME))
