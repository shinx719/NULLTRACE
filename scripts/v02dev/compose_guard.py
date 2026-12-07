"""Проверка изоляции разработки v0.2.0 от стабильной v0.1.0 (T-024, REQ-117).

Защищает от СЛУЧАЙНОЙ сборки или запуска с ресурсами v0.1.0. Не защищает от намеренного обхода
пользователем с правами администратора Docker (прямые вызовы docker, правка файлов проверки).

python3 compose_guard.py config --root КОРЕНЬ < конфигурация.json
    Вход — `docker compose config --format json`. Отказ (код 1), если конфигурация может
    затронуть ресурсы v0.1.0: проект не `nulltrace-v02dev`; образ без тега `:v02dev`; порт не
    127.0.0.1:28000/28080; файл секрета (по каноническому пути, после разрешения ссылок) вне
    КОРЕНЬ/lab/.secrets-v02dev или КОРЕНЬ/web/.secrets-v02dev; bind mount вне КОРНЯ или Docker
    socket; именованный volume с внешним/явным именем, драйвером или driver_opts (в т. ч. bind
    каталога хоста; исключение — внешний volume web-socket с именем сокета области разработки
    nulltrace-v02dev-area-{catalog|helpdesk}_web-socket, только у backend); сеть с внешним/явным
    именем; явное container_name вне префикса проекта;
    network_mode host/container:, pid/ipc host, volumes_from контейнера, privileged.
python3 compose_guard.py args КОНФИГУРАЦИЯ.json -- АРГУМЕНТЫ...
    Отказ, если аргументы команды Compose могут изменить проект, файлы, каталог проекта,
    окружение или привязки ресурсов после проверки: разрешены только перечисленные команды и
    флаги; глобальные флаги (-p, -f, --project-directory, --env-file, --profile, ...) запрещены
    в любой позиции; имена сервисов — только из проверенной конфигурации.
python3 compose_guard.py path --root КОРЕНЬ --base КАТАЛОГ ПУТЬ
    Отказ, если канонический ПУТЬ (после разрешения ссылок) не совпадает с КОРЕНЬ/КАТАЛОГ и не
    лежит внутри него, либо сам КОРЕНЬ/КАТАЛОГ — символическая ссылка.
Вывод — только описание нарушения, без значений секретов.
"""

from __future__ import annotations

import json
import os
import sys
from typing import Any

PROJECT = "nulltrace-v02dev"
TAG = ":v02dev"
ALLOWED_PORTS = frozenset({"28000", "28080"})
SECRET_DIRS = ("lab/.secrets-v02dev", "web/.secrets-v02dev")
# Режим web (T-027 §8, compose.web.v02dev.yaml): единственное допустимое внешнее имя — сокет
# web-executor области разработки; volume web-socket монтирует только backend.
WEB_SOCKET_VOLUME = "web-socket"
WEB_SOCKET_NAMES = frozenset(
    f"{PROJECT}-area-{area}_web-socket" for area in ("catalog", "helpdesk")
)
WEB_SOCKET_USERS = frozenset({"backend"})

# Команды Compose: флаги без значения, флаги со значением, принимаются ли имена сервисов.
READ_ONLY = {
    "ps": ({"-a", "--all", "-q", "--quiet", "--services"}, {"--format", "--status"}, True),
    "logs": ({"-f", "--follow", "-t", "--timestamps", "--no-color"}, {"--tail", "--since"}, True),
    "images": ({"-q", "--quiet"}, {"--format"}, True),
    "config": ({"-q", "--quiet", "--images", "--services", "--volumes"}, {"--format"}, False),
    "top": (set(), set(), True),
    "version": ({"--short"}, {"--format"}, False),
}
MUTATING = {
    "build": ({"--no-cache", "--pull", "-q", "--quiet"}, set(), True),
    "up": (
        {
            "-d",
            "--detach",
            "--build",
            "--no-build",
            "--wait",
            "--force-recreate",
            "--no-recreate",
            "--remove-orphans",
            "--no-deps",
            "--quiet-pull",
            "--no-start",
        },
        {"--wait-timeout", "-t", "--timeout"},
        True,
    ),
    "down": ({"--remove-orphans", "-v", "--volumes"}, {"-t", "--timeout"}, False),
    "stop": (set(), {"-t", "--timeout"}, True),
    "start": (set(), set(), True),
    "restart": ({"--no-deps"}, {"-t", "--timeout"}, True),
}
COMMANDS = {**READ_ONLY, **MUTATING}


def under(path: str, base: str) -> bool:
    return path == base or path.startswith(base.rstrip("/") + "/")


def canonical_base(root: str, rel: str) -> tuple[str, str | None]:
    """Канонический КОРЕНЬ/rel и ошибка, если каталог — ссылка или выходит за канонический корень.

    Ссылки в родительских компонентах пути (например, КОРЕНЬ/lab → каталог вне worktree) разрешаются
    realpath; результат обязан лежать внутри канонического корня (ревью T-024 #2 L1a).
    """
    real_root = os.path.realpath(root)
    literal = os.path.join(real_root, rel)
    if os.path.islink(literal):
        return literal, f"каталог {rel} — символическая ссылка"
    base = os.path.realpath(literal)
    if not under(base, real_root):
        return base, f"каталог {rel} вне корня разработки (символическая ссылка в пути)"
    return base, None


def problems(config: dict[str, Any], root: str | None = None) -> list[str]:
    out: list[str] = []
    real_root = os.path.realpath(root) if root else None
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
        cname = svc.get("container_name")
        if cname and not str(cname).startswith(f"{PROJECT}-"):
            out.append(f"сервис {name}: container_name вне префикса проекта")
        mode = str(svc.get("network_mode") or "")
        if mode == "host" or mode.startswith("container:"):
            out.append(f"сервис {name}: network_mode {mode.split(':')[0]}")
        if svc.get("pid") == "host" or svc.get("ipc") == "host" or svc.get("privileged"):
            out.append(f"сервис {name}: pid/ipc host или privileged")
        if any(str(v).startswith("container:") for v in svc.get("volumes_from") or []):
            out.append(f"сервис {name}: volumes_from чужого контейнера")
        for vol in svc.get("volumes") or []:
            if (
                vol.get("type") == "volume"
                and vol.get("source") == WEB_SOCKET_VOLUME
                and name not in WEB_SOCKET_USERS
            ):
                out.append(f"сервис {name}: volume {WEB_SOCKET_VOLUME} — только backend")
            if vol.get("type") != "bind":
                continue
            src = str(vol.get("source", ""))
            if "docker.sock" in src:
                out.append(f"сервис {name}: смонтирован Docker socket")
            elif real_root and not under(os.path.realpath(src), real_root):
                out.append(f"сервис {name}: bind mount вне каталога разработки")
    allowed = []
    if real_root:
        for rel in SECRET_DIRS:
            base, err = canonical_base(real_root, rel)
            if err:
                out.append(err)
            allowed.append(base)
    for name, sec in sorted((config.get("secrets") or {}).items()):
        path = str(sec.get("file", ""))
        if real_root:
            if not any(under(os.path.realpath(path), b) for b in allowed):
                out.append(f"секрет {name}: файл вне {' / '.join(SECRET_DIRS)} (канонический путь)")
        elif ".secrets-v02dev" not in path.replace("\\", "/").split("/"):
            out.append(f"секрет {name}: файл должен лежать в каталоге .secrets-v02dev")
    for kind in ("volumes", "networks"):
        for name, item in sorted((config.get(kind) or {}).items()):
            item = item or {}
            explicit = item.get("name")
            if kind == "volumes" and name == WEB_SOCKET_VOLUME and explicit in WEB_SOCKET_NAMES:
                pass  # сокет области разработки (режим web); драйвер проверяется ниже
            elif item.get("external") or (explicit and not str(explicit).startswith(f"{PROJECT}_")):
                out.append(f"{kind} {name}: внешнее или явное имя вне проекта {PROJECT}")
            if kind == "volumes" and (
                item.get("driver_opts") or item.get("driver") not in (None, "local")
            ):
                out.append(
                    f"volumes {name}: драйвер или driver_opts (возможен bind каталога хоста)"
                )
    return out


def arg_problems(config: dict[str, Any], args: list[str]) -> list[str]:
    services = set((config.get("services") or {}).keys())
    if not args:
        return ["команда не указана"]
    cmd, rest = args[0], args[1:]
    if cmd.startswith("-"):
        return [
            f"глобальный флаг {cmd.split('=')[0]} запрещён (проект, файлы и окружение фиксированы)"
        ]
    if cmd not in COMMANDS:
        return [f"команда {cmd} не разрешена обёрткой"]
    flags, valued, takes_services = COMMANDS[cmd]
    out: list[str] = []
    i = 0
    while i < len(rest):
        a = rest[i]
        key = a.split("=", 1)[0]
        if a.startswith("-"):
            if key in flags and "=" not in a:
                pass
            elif key in valued:
                if "=" not in a:
                    i += 1
                    if i >= len(rest) or rest[i].startswith("-"):
                        out.append(f"{cmd}: у флага {key} нет значения")
            else:
                out.append(f"{cmd}: флаг {key} не разрешён обёрткой")
        elif not takes_services:
            out.append(f"{cmd}: позиционные аргументы не разрешены")
        elif a not in services:
            out.append(f"{cmd}: сервиса {a} нет в проверенной конфигурации")
        i += 1
    return out


def path_problems(root: str, base: str, path: str) -> list[str]:
    real_root = os.path.realpath(root)
    canon_base, err = canonical_base(real_root, base)
    if err:
        return [err]
    if not under(os.path.realpath(os.path.join(real_root, path)), canon_base):
        return [f"путь вне {base} (канонический путь, после разрешения ссылок)"]
    return []


def report(found: list[str], ok: str) -> int:
    for p in found:
        print(f"FAIL: {p}", file=sys.stderr)
    if found:
        print("ОТКАЗ: возможно затрагивание ресурсов v0.1.0", file=sys.stderr)
        return 1
    print(f"OK:   {ok}")
    return 0


def main(argv: list[str]) -> int:
    try:
        if len(argv) == 3 and argv[0] == "config" and argv[1] == "--root":
            try:
                config = json.load(sys.stdin)
            except ValueError:
                return report(["конфигурация Compose не прочитана"], "")
            return report(problems(config, argv[2]), f"конфигурация изолирована ({PROJECT}, {TAG})")
        if len(argv) >= 3 and argv[0] == "args" and argv[2] == "--":
            with open(argv[1], encoding="utf-8") as fh:
                config = json.load(fh)
            return report(arg_problems(config, argv[3:]), "аргументы команды допустимы")
        if len(argv) == 6 and argv[0] == "path" and argv[1] == "--root" and argv[3] == "--base":
            return report(path_problems(argv[2], argv[4], argv[5]), f"путь внутри {argv[4]}")
    except (OSError, ValueError):
        return report(["входные данные проверки не прочитаны"], "")
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
