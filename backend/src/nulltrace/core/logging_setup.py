"""Вывод журналов NULLTRACE (ревью PR #5, B2).

Логгеры `nulltrace.*` (в том числе журнал доступа `nulltrace.access`) пишут в stderr процесса,
откуда их забирает `docker compose logs`. Конфигурация Uvicorn их не затрагивает.

Содержимое журналов безопасно по построению: идентификаторы, статусы, коды, имена типов исключений,
шаблоны маршрутов. Фактические пути, query, тексты исключений и введённые значения не пишутся.
"""

from __future__ import annotations

import logging
import sys

_HANDLER_NAME = "nulltrace-stderr"
FORMAT = "%(asctime)s %(levelname)s %(name)s %(message)s"


def configure_logging(level: int = logging.INFO) -> None:
    """Идемпотентно подключить обработчик stderr к логгеру `nulltrace`."""
    root = logging.getLogger("nulltrace")
    root.setLevel(level)
    if any(h.get_name() == _HANDLER_NAME for h in root.handlers):
        return
    handler = logging.StreamHandler(sys.stderr)
    handler.set_name(_HANDLER_NAME)
    handler.setFormatter(logging.Formatter(FORMAT))
    root.addHandler(handler)
    root.propagate = False
