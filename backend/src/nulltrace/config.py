"""Настройки приложения из переменных окружения `NULLTRACE_*`.

Секреты здесь не хранятся. Путь к БД задаётся каталогом данных (рабочее хранилище) или,
для тестов и особых случаев, полным URL SQLAlchemy.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

DATA_DIR_ENV = "NULLTRACE_DATA_DIR"
DATABASE_URL_ENV = "NULLTRACE_DATABASE_URL"
AUDIT_TIMEOUT_ENV = "NULLTRACE_AUDIT_TIMEOUT_S"
TRUSTED_ORIGINS_ENV = "NULLTRACE_TRUSTED_ORIGINS"
ALLOWED_HOSTS_ENV = "NULLTRACE_ALLOWED_HOSTS"
EXECUTOR_ENV = "NULLTRACE_EXECUTOR"
# Каталог манифестов стендов `web-stand/1` (T-026): файлы оператора, только чтение. Не задан — веб-
# стендов нет (регистрация веб-целей отклоняется UNKNOWN_STAND).
WEB_MANIFESTS_DIR_ENV = "NULLTRACE_WEB_MANIFESTS_DIR"
# Каталог манифестов `web-site/1` и разрешений `web-permit/1` (T-036), только чтение. Не задан —
# внешних сайтов нет. Каталог разрешает лишь регистрацию: запуска аудита внешнего сайта нет.
SITE_MANIFESTS_DIR_ENV = "NULLTRACE_SITE_MANIFESTS_DIR"

# Исполнитель аудита: по умолчанию «недоступен» (503); `lab` — lab-runner в Compose лаборатории;
# `web` — web-executor области (протокол v2, T-027). `lab` и `web` взаимоисключающие (контракт §8).
EXECUTORS = ("unavailable", "lab", "web")
# Сокет web-executor (volume `web-socket`, T-027 §1); путь задаёт оператор, запрос — нет.
WEB_EXECUTOR_SOCKET_ENV = "NULLTRACE_WEB_EXECUTOR_SOCKET"
DEFAULT_WEB_EXECUTOR_SOCKET = Path("/run/nulltrace-web/executor.sock")

DEFAULT_DATA_DIR = Path("data")
DATABASE_FILENAME = "nulltrace.db"

# REQ-015: значение по умолчанию — предложение архитектора; допустимый диапазон ограничен.
DEFAULT_AUDIT_TIMEOUT_S = 900.0
MIN_AUDIT_TIMEOUT_S = 1.0
MAX_AUDIT_TIMEOUT_S = 6 * 3600.0

# Origin фронтенда (nginx) и dev-сервера Vite. Только localhost.
DEFAULT_TRUSTED_ORIGINS = (
    "http://127.0.0.1:8080",
    "http://localhost:8080",
    "http://127.0.0.1:5173",
    "http://localhost:5173",
)
# Имена хостов (без порта), допустимые в заголовке Host изменяющих запросов.
# `backend` — имя сервиса в сети Compose. Запросы от nginx фронтенда приходят
# с Host исходного запроса.
DEFAULT_ALLOWED_HOSTS = ("127.0.0.1", "localhost", "backend")


@dataclass(frozen=True, slots=True)
class Settings:
    database_url: str
    audit_timeout_s: float = DEFAULT_AUDIT_TIMEOUT_S
    trusted_origins: tuple[str, ...] = field(default=DEFAULT_TRUSTED_ORIGINS)
    allowed_hosts: tuple[str, ...] = field(default=DEFAULT_ALLOWED_HOSTS)
    executor: str = "unavailable"
    web_manifests_dir: Path | None = None
    site_manifests_dir: Path | None = None
    web_executor_socket: Path = DEFAULT_WEB_EXECUTOR_SOCKET


def sqlite_url_for(path: Path) -> str:
    """URL SQLAlchemy для файла SQLite (абсолютный путь, прямые слэши)."""
    return f"sqlite:///{path.resolve().as_posix()}"


def _parse_timeout(raw: str | None) -> float:
    if raw is None or raw.strip() == "":
        return DEFAULT_AUDIT_TIMEOUT_S
    try:
        value = float(raw)
    except ValueError:
        raise ValueError(f"{AUDIT_TIMEOUT_ENV}: ожидается число секунд") from None
    if not (MIN_AUDIT_TIMEOUT_S <= value <= MAX_AUDIT_TIMEOUT_S):
        raise ValueError(
            f"{AUDIT_TIMEOUT_ENV}: допустимо от {MIN_AUDIT_TIMEOUT_S:g}"
            f" до {MAX_AUDIT_TIMEOUT_S:g} с"  # noqa: RUF001 - русский текст (кириллица намеренно)
        )
    return value


def _parse_list(raw: str | None, default: tuple[str, ...], env_name: str) -> tuple[str, ...]:
    if raw is None or raw.strip() == "":
        return default
    items = tuple(item.strip() for item in raw.split(",") if item.strip())
    if not items or any(item == "*" for item in items):
        raise ValueError(f"{env_name}: нужен явный список, '*' запрещён")
    return items


def _parse_executor(raw: str | None) -> str:
    if raw is None or raw.strip() == "":
        return "unavailable"
    value = raw.strip()
    if value not in EXECUTORS:
        raise ValueError(f"{EXECUTOR_ENV}: допустимо {', '.join(EXECUTORS)}")
    return value


def load_settings(environ: Mapping[str, str] | None = None) -> Settings:
    env = os.environ if environ is None else environ
    url = env.get(DATABASE_URL_ENV)
    if url:
        if not url.startswith("sqlite"):
            raise ValueError(f"{DATABASE_URL_ENV}: поддерживается только SQLite (D-011)")
    else:
        data_dir = Path(env.get(DATA_DIR_ENV) or DEFAULT_DATA_DIR)
        url = sqlite_url_for(data_dir / DATABASE_FILENAME)
    return Settings(
        database_url=url,
        audit_timeout_s=_parse_timeout(env.get(AUDIT_TIMEOUT_ENV)),
        trusted_origins=_parse_list(
            env.get(TRUSTED_ORIGINS_ENV), DEFAULT_TRUSTED_ORIGINS, TRUSTED_ORIGINS_ENV
        ),
        allowed_hosts=_parse_list(
            env.get(ALLOWED_HOSTS_ENV), DEFAULT_ALLOWED_HOSTS, ALLOWED_HOSTS_ENV
        ),
        executor=_parse_executor(env.get(EXECUTOR_ENV)),
        web_manifests_dir=Path(raw_dir) if (raw_dir := env.get(WEB_MANIFESTS_DIR_ENV)) else None,
        site_manifests_dir=Path(sites) if (sites := env.get(SITE_MANIFESTS_DIR_ENV)) else None,
        web_executor_socket=Path(env.get(WEB_EXECUTOR_SOCKET_ENV) or DEFAULT_WEB_EXECUTOR_SOCKET),
    )
