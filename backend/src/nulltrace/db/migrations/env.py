"""Окружение Alembic.

Используется движок NULLTRACE (FK включены, явный BEGIN) и метаданные моделей.
"""

from __future__ import annotations

from alembic import context

from nulltrace.db.engine import make_engine
from nulltrace.db.models import Base

target_metadata = Base.metadata


def _url() -> str:
    url = context.config.get_main_option("sqlalchemy.url")
    if not url:
        raise RuntimeError("sqlalchemy.url не задан")
    return url


def run_migrations_offline() -> None:
    """Offline-режим Alembic (генерация SQL) — вне контракта NULLTRACE.

    Штатный путь — online (`nulltrace.db.migrate`, скрипты обновления и восстановления). Ревизия
    0004 в offline-режиме отказывает: без соединения невозможны проверка числа скопированных строк,
    `foreign_key_check` перед фиксацией и запрет понижения при наличии веб-данных (T-025).
    """
    context.configure(
        url=_url(),
        target_metadata=target_metadata,
        literal_binds=True,
        render_as_batch=True,
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """Миграции в одной транзакции с выключенными на время миграции внешними ключами (T-025).

    Пересоздание таблицы в SQLite (миграция 0004, `target`) требует `PRAGMA foreign_keys = OFF`:
    при включённых ключах `DROP TABLE` родительской таблицы выполняет неявное удаление строк и
    нарушает FK. Переключить PRAGMA внутри транзакции нельзя, поэтому ключи выключаются на
    соединении до `BEGIN`; перед фиксацией `PRAGMA foreign_key_check` обязан быть пуст (иначе
    откат), после транзакции ключи включаются снова. Сбой на любом шаге — откат всей транзакции:
    БД остаётся на прежней ревизии с прежними данными.
    """
    engine = make_engine(_url())
    try:
        with engine.connect() as connection:
            raw = connection.connection.driver_connection
            if raw is None:
                raise RuntimeError("соединение SQLite недоступно")
            raw.execute("PRAGMA foreign_keys = OFF")
            try:
                context.configure(
                    connection=connection,
                    target_metadata=target_metadata,
                    render_as_batch=True,
                    compare_type=True,
                    # Диалект SQLite в Alembic объявляет transactional_ddl=False: тогда каждая
                    # ревизия фиксируется отдельно и проверка ключей ниже шла бы после фиксации.
                    # SQLite поддерживает DDL в транзакции — весь переход выполняется атомарно.
                    transactional_ddl=True,
                )
                with context.begin_transaction():
                    context.run_migrations()
                    violations = connection.exec_driver_sql("PRAGMA foreign_key_check").fetchall()
                    if violations:
                        raise RuntimeError(
                            f"после миграции нарушены внешние ключи: {len(violations)}; откат"
                        )
            finally:
                raw.execute("PRAGMA foreign_keys = ON")
    finally:
        engine.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
