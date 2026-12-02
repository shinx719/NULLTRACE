"""Применение миграций Alembic без alembic.ini (конфигурация собирается программно).

Использование:
    nulltrace-migrate              # upgrade head для БД из настроек
                                   # (NULLTRACE_DATA_DIR или NULLTRACE_DATABASE_URL)
    nulltrace-migrate --check      # код выхода 1, если БД не на последней ревизии
"""

from __future__ import annotations

import argparse
from pathlib import Path

from alembic import command
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory

from nulltrace.config import load_settings
from nulltrace.db.engine import make_engine

MIGRATIONS_DIR = Path(__file__).resolve().parent / "migrations"


def alembic_config(database_url: str) -> Config:
    cfg = Config()
    cfg.set_main_option("script_location", str(MIGRATIONS_DIR))
    # '%' в URL экранируется для configparser.
    cfg.set_main_option("sqlalchemy.url", database_url.replace("%", "%%"))
    return cfg


def upgrade(database_url: str, revision: str = "head") -> None:
    _ensure_parent_dir(database_url)
    command.upgrade(alembic_config(database_url), revision)


def downgrade(database_url: str, revision: str = "base") -> None:
    command.downgrade(alembic_config(database_url), revision)


def current_revision(database_url: str) -> str | None:
    engine = make_engine(database_url)
    try:
        with engine.connect() as conn:
            return MigrationContext.configure(conn).get_current_revision()
    finally:
        engine.dispose()


def head_revision(database_url: str) -> str | None:
    return ScriptDirectory.from_config(alembic_config(database_url)).get_current_head()


def _ensure_parent_dir(database_url: str) -> None:
    prefix = "sqlite:///"
    if database_url.startswith(prefix) and ":memory:" not in database_url:
        Path(database_url[len(prefix) :]).parent.mkdir(parents=True, exist_ok=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="nulltrace-migrate")
    parser.add_argument("--check", action="store_true", help="только проверить, что БД на head")
    args = parser.parse_args(argv)
    url = load_settings().database_url
    if args.check:
        current, head = current_revision(url), head_revision(url)
        print(f"current={current} head={head}")
        return 0 if current == head else 1
    upgrade(url)
    print(f"migrated to {current_revision(url)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
