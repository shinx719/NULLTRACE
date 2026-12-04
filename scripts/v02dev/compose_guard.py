"""Проверка итоговой конфигурации Compose разработки v0.2.0 (T-024, REQ-117).

Вход — вывод `docker compose config --format json` (stdin). Отказ (код 1), если конфигурация может
затронуть ресурсы стабильной v0.1.0:
- имя проекта не `nulltrace-v02dev` (иначе общие volume, сети и контейнеры проекта `nulltrace`);
- образ сервиса не с тегом `:v02dev` (иначе `docker compose build` перезапишет образы
  `nulltrace-*:dev`);
- опубликованный порт не на 127.0.0.1 или не из 28000/28080 (рабочие 8000/8080 и тестовые
  18000/18080 заняты);
- файл секрета вне каталогов `*.secrets-v02dev` (иначе используются или перезаписываются секреты
  v0.1.0);
- volume или сеть с явным внешним именем (`external`/`name`) — обход префикса проекта.
Вывод — только описание нарушения, без значений секретов.
"""

from __future__ import annotations

import json
import sys
from typing import Any

PROJECT = "nulltrace-v02dev"
TAG = ":v02dev"
ALLOWED_PORTS = frozenset({"28000", "28080"})
SECRETS_MARK = ".secrets-v02dev"


def problems(config: dict[str, Any]) -> list[str]:
    out: list[str] = []
    if config.get("name") != PROJECT:
        out.append(f"имя проекта должно быть {PROJECT}")
    for name, svc in sorted((config.get("services") or {}).items()):
        image = svc.get("image")
        if not isinstance(image, str) or not image.endswith(TAG):
            out.append(f"сервис {name}: образ должен иметь тег {TAG}")
        for port in svc.get("ports") or []:
            if (
                port.get("host_ip") != "127.0.0.1"
                or str(port.get("published")) not in ALLOWED_PORTS
            ):
                out.append(f"сервис {name}: публикация порта только 127.0.0.1:28000/28080")
    for name, sec in sorted((config.get("secrets") or {}).items()):
        path = str(sec.get("file", ""))
        if SECRETS_MARK not in path.replace("\\", "/").split("/"):
            out.append(f"секрет {name}: файл должен лежать в каталоге {SECRETS_MARK}")
    for kind in ("volumes", "networks"):
        for name, item in sorted((config.get(kind) or {}).items()):
            item = item or {}
            explicit = item.get("name")
            if item.get("external") or (explicit and not str(explicit).startswith(f"{PROJECT}_")):
                out.append(f"{kind} {name}: внешнее или явное имя вне проекта {PROJECT}")
    return out


def main() -> int:
    try:
        config = json.load(sys.stdin)
    except ValueError:
        print("FAIL: конфигурация Compose не прочитана", file=sys.stderr)
        return 1
    found = problems(config)
    for p in found:
        print(f"FAIL: {p}", file=sys.stderr)
    if found:
        print("ОТКАЗ: конфигурация может затронуть ресурсы v0.1.0", file=sys.stderr)
        return 1
    print(f"OK:   конфигурация изолирована (проект {PROJECT}, теги {TAG})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
