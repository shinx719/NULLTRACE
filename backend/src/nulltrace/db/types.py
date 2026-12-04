"""Типы колонок."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import DateTime, case, literal
from sqlalchemy.engine import Dialect
from sqlalchemy.types import TypeDecorator


def utcnow() -> datetime:
    return datetime.now(UTC)


class UTCDateTime(TypeDecorator[datetime]):
    """Дата-время только в UTC (REQ-011).

    При записи требуется значение с часовым поясом; оно приводится к UTC и хранится без tzinfo
    (SQLite не хранит часовые пояса). При чтении всегда возвращается значение с tzinfo=UTC.
    Значения без часового пояса отклоняются, чтобы локальное время не попало в БД незаметно.
    """

    impl = DateTime(timezone=False)
    cache_ok = True

    def process_bind_param(self, value: datetime | None, dialect: Dialect) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("Ожидается datetime с часовым поясом (UTC)")  # noqa: RUF001 - русский текст (кириллица намеренно)
        return value.astimezone(UTC).replace(tzinfo=None)

    def process_result_value(self, value: datetime | None, dialect: Dialect) -> datetime | None:
        if value is None:
            return None
        return value.replace(tzinfo=UTC)


def finish_time_expr(started_at: Any, now: datetime) -> Any:
    """`finished_at` для финализирующего UPDATE: не раньше `started_at`.

    Защищает CHECK `finished_at >= started_at` от расхождения часов (например, после перезапуска
    с переведёнными часами): тогда `finished_at = started_at`.
    Для QUEUED (`started_at IS NULL`) — `now`.
    """
    now_param = literal(now, UTCDateTime())
    return case((started_at > now_param, started_at), else_=now_param)
