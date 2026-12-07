"""Манифесты стендов `web-stand/1` в backend (T-026; D-025, архитектура v0.2.0 §4.1, §6.5).

Проверка, канонический digest и разбор — единая реализация `nulltrace_webcore.manifest` (общая с
инструментом оператора `web/tools/stand_manifest.py` и веб-исполнителем). Здесь — только реестр
манифестов backend, загружаемый при старте из каталога оператора.

Наружу (API, БД, журналы) из манифеста попадают только идентификаторы, методы, шаблоны путей,
ожидаемые коды и имя слота секрета. Источник (`origin`) и синтетические значения параметров в
backend не используются: их применяет только исполнитель (T-027).
"""

from __future__ import annotations

import logging
from pathlib import Path

from nulltrace_webcore.manifest import (
    AuthAction,
    ManifestAuth,
    ManifestError,
    ManifestRoute,
    StandManifest,
    digest,
    load_file,
    loads,
    parse,
    validate,
)

__all__ = [
    "MAX_MANIFESTS",
    "AuthAction",
    "ManifestAuth",
    "ManifestError",
    "ManifestRegistry",
    "ManifestRoute",
    "StandManifest",
    "digest",
    "load_file",
    "loads",
    "parse",
    "validate",
]

log = logging.getLogger("nulltrace.web.manifest")

MAX_MANIFESTS = 32


class ManifestRegistry:
    """Манифесты, загруженные при старте из каталога оператора (`*.json`, без вложенных каталогов).

    Загрузка всё-или-ничего: любой некорректный файл, повтор `stand_id` или превышение числа
    манифестов — отказ загрузки (ManifestError), а не пропуск файла. Пустой реестр — стендов нет.
    """

    def __init__(self, manifests: tuple[StandManifest, ...] = ()) -> None:
        by_id: dict[str, StandManifest] = {}
        for m in manifests:
            if m.stand_id in by_id:
                raise ManifestError("повтор stand_id в каталоге манифестов")
            by_id[m.stand_id] = m
        self._by_id = by_id

    @classmethod
    def from_directory(cls, directory: Path) -> ManifestRegistry:
        if not directory.is_dir():
            raise ManifestError("каталог манифестов не найден")
        files = sorted(p for p in directory.iterdir() if p.suffix == ".json")
        if len(files) > MAX_MANIFESTS:
            raise ManifestError(f"больше {MAX_MANIFESTS} манифестов")
        manifests = []
        for path in files:
            if not path.is_file() or path.is_symlink():
                raise ManifestError("манифест должен быть обычным файлом")
            manifests.append(load_file(path))
        registry = cls(tuple(manifests))
        log.info("web stand manifests loaded: %d", len(manifests))
        return registry

    def get(self, stand_id: str) -> StandManifest | None:
        return self._by_id.get(stand_id)

    def all(self) -> tuple[StandManifest, ...]:
        return tuple(self._by_id[k] for k in sorted(self._by_id))
