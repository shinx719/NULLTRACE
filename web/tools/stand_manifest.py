"""Проверка манифеста стенда `web-stand/1` (T-024; D-025, архитектура v0.2.0 §4.1, §6.5, §9).

Манифест — доверенная конфигурация оператора: источник стенда, маршруты для чтения (GET/HEAD) с
шаблонами и синтетическими значениями параметров, действия тестовой сессии. Проверка строгая:
неизвестные поля, неоднозначные адреса и пересекающиеся шаблоны отклоняются, а не исправляются.
Документальная схема — `docs/schemas/web-stand-1.schema.json`; исполняемая проверка — единая
реализация `nulltrace_webcore.manifest` (web/core, только стандартная библиотека), общая с backend и
веб-исполнителем. Инструмент подключает её из дерева репозитория, без установки пакета.

Эвристики «похоже на секрет или персональные данные» для статических сегментов — только линтер
оператора; гарантией обезличивания не являются (архитектура §9).

    python3 web/tools/stand_manifest.py check ФАЙЛ...     # OK <stand_id> <digest> | FAIL <причина>
    python3 web/tools/stand_manifest.py digest ФАЙЛ       # sha256 канонического JSON
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core" / "src"))

from nulltrace_webcore.manifest import (
    ManifestError,
    canonical,
    digest,
    loads,
    validate,
)
from nulltrace_webcore.manifest import read_document as load

__all__ = ["ManifestError", "canonical", "digest", "load", "loads", "main", "validate"]


def main(argv: list[str]) -> int:
    if len(argv) < 2 or argv[0] not in ("check", "digest"):
        print(__doc__, file=sys.stderr)
        return 2
    rc = 0
    for path in argv[1:]:
        try:
            doc = load(path)
        except (ManifestError, OSError) as exc:
            msg = str(exc) if isinstance(exc, ManifestError) else "файл не прочитан"
            print(f"FAIL {path}: {msg}")
            rc = 1
            continue
        print(digest(doc) if argv[0] == "digest" else f"OK {doc['stand_id']} {digest(doc)}")
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
