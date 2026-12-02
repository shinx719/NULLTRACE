"""Типы колонок."""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import DateTime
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
            raise ValueError("Ожидается datetime с часовым поясом (UTC)")
        return value.astimezone(UTC).replace(tzinfo=None)

    def process_result_value(self, value: datetime | None, dialect: Dialect) -> datetime | None:
        if value is None:
            return None
        return value.replace(tzinfo=UTC)
