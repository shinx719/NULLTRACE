"""Манифест внешнего сайта `web-site/1` и политика `web-policy/ext-1` (T-036; архитектура v0.3.0
§3.1, §4, §7; контракт — `docs/architecture/T-036-external-contracts.md`).

Файл оператора, только для чтения. Проверка строгая: точный набор полей, ничего не исправляется.
Канонизация и digest — те же, что у `web-stand/1` (канонический JSON, SHA-256). До отдельного
решения о пилоте принимаются только имена зоны `.test` (REQ-201).

Линтер путей — **не гарантия** отсутствия побочных эффектов и обезличивания (RFC 9110 §9.2.1): он
отклоняет известные слова действий и похожее на секреты или персональные данные. Решение о каждом
маршруте принимает оператор (`read_only_ack`). Модуль сетью не пользуется.
"""

from __future__ import annotations

import itertools
import re
from dataclasses import dataclass, fields
from pathlib import Path
from typing import Any

from nulltrace_webcore.manifest import (
    HOST_LABEL_RE,
    ID_RE,
    MAX_MANIFEST_BYTES,
    ManifestError,
    _keys,
    digest,
    read_json,
)

SCHEMA = "web-site/1"
POLICY_VERSION = "web-policy/ext-1"
MAX_ROUTES = 50
MAX_PATH = 512
TEST_ZONE = "test"

TOP_KEYS = frozenset({"schema", "site_id", "origin", "routes", "limits"})
ORIGIN_KEYS = frozenset({"scheme", "host", "port"})
ROUTE_KEYS = frozenset({"route_id", "method", "path", "read_only_ack", "expect_denied"})

SEGMENT_RE = re.compile(r"[A-Za-z0-9._~-]{1,128}")
WORD_RE = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|[0-9]+")
# Слова действий (§4 п. 2): отдельное слово пути или два соседних слова вместе (`log-out`).
ACTION_WORDS = frozenset(
    {
        "logout", "logoff", "signout", "signoff", "delete", "del", "remove", "destroy", "erase",
        "purge", "drop", "unsubscribe", "subscribe", "confirm", "reset", "cancel", "pay",
        "checkout", "purchase", "buy", "refund", "transfer", "withdraw", "activate", "deactivate",
        "enable", "disable", "approve", "reject", "revoke", "submit", "send", "execute", "exec",
        "install", "uninstall", "restart", "reboot", "shutdown", "upload", "import", "create",
        "update", "edit", "save", "vote", "accept", "decline",
    }
)  # fmt: skip
# Однозначные слова ищутся и внутри слитного написания (`userlogout`, `deleteaccount`).
ACTION_PARTS = ("logout", "logoff", "signout", "delete", "remove", "unsubscribe", "checkout")
SECRET_WORDS = frozenset(
    {"token", "secret", "password", "passwd", "apikey", "sessionid", "jwt", "otp"}
)
SENSITIVE = (
    re.compile(r"[0-9]{6}"),  # длинный номер
    re.compile(r"(?:[0-9][-._~]?){9}"),  # телефон, ИИН с разделителями
    re.compile(r"[0-9A-Fa-f]{16}"),  # шестнадцатеричное значение
    re.compile(r"[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}"),  # UUID
    re.compile(r"eyJ[A-Za-z0-9_-]+\."),  # JWT
    re.compile(r"(?=[A-Za-z]*[0-9])[A-Za-z0-9]{20}"),  # base64-подобное: буквы и цифры подряд
)


@dataclass(frozen=True, slots=True)
class SiteLimits:
    """Пределы §7. Значения по умолчанию — политика; манифест их только ужесточает."""

    max_header_bytes: int = 16 * 1024
    max_body_bytes: int = 1024 * 1024
    max_run_bytes: int = 32 * 1024 * 1024
    connect_timeout_s: int = 5
    exchange_timeout_s: int = 15
    run_timeout_s: int = 15 * 60
    min_interval_s: int = 1  # пауза между запросами: здесь строже — больше


POLICY_LIMITS = SiteLimits()
LIMIT_KEYS = frozenset(f.name for f in fields(SiteLimits))
MAX_INTERVAL_S = 60


@dataclass(frozen=True, slots=True)
class SiteRoute:
    route_id: str
    method: str
    path: str
    expect_denied: bool


@dataclass(frozen=True, slots=True)
class SiteManifest:
    site_id: str
    host: str
    digest: str
    routes: tuple[SiteRoute, ...]
    limits: SiteLimits

    @property
    def origin(self) -> str:
        return canonical_origin(self.host)


def canonical_origin(host: str) -> str:
    """Источник — `https://имя:443`: ключ бюджета (§3.4). Имя проверяется, а не исправляется."""
    check_host(host)
    return f"https://{host}:443"


def check_host(host: Any) -> None:
    if not isinstance(host, str) or not 1 <= len(host) <= 253:
        raise ManifestError("origin.host: строка 1–253 символа")
    labels = host.split(".")
    # Только нижний регистр ASCII LDH; завершающая точка даёт пустую метку, IP-литерал — не `.test`.
    if not all(HOST_LABEL_RE.fullmatch(label) for label in labels):
        raise ManifestError("origin.host: метки [a-z0-9-] в нижнем регистре, без завершающей точки")
    if len(labels) < 2 or labels[-1] != TEST_ZONE:
        raise ManifestError("origin.host: до решения о пилоте допустима только зона .test")


def lint_path(path: Any) -> None:
    """Неизменяемый путь: без query, фрагмента, `%`, `//`, dot-сегментов, действий и секретов.

    Один завершающий `/` допустим: `/about` и `/about/` — разные пути, ничего не исправляется.
    """
    if not isinstance(path, str) or not path.startswith("/") or len(path) > MAX_PATH:
        raise ManifestError(f"route.path: начинается с '/', не длиннее {MAX_PATH}")
    if path == "/":
        return
    for segment in path[1:].removesuffix("/").split("/"):
        if not SEGMENT_RE.fullmatch(segment) or segment in (".", ".."):
            raise ManifestError(
                "route.path: недопустимый сегмент (пустой, '.', '..', %, query, фрагмент, символы)"
            )
        words = [w.lower() for w in WORD_RE.findall(segment)]
        joined = {a + b for a, b in itertools.pairwise(words)}
        found = {*words, *joined}
        if found & ACTION_WORDS or any(part in w for w in found for part in ACTION_PARTS):
            raise ManifestError("route.path: слово действия — маршрут может менять состояние")
        if found & SECRET_WORDS or any(p.search(segment) for p in SENSITIVE):
            raise ManifestError("route.path: похоже на секрет или персональные данные")


def _check_limits(raw: Any) -> SiteLimits:
    limits = _keys(raw, LIMIT_KEYS, "limits")
    for name, value in limits.items():
        cap = getattr(POLICY_LIMITS, name)
        low, high = (cap, MAX_INTERVAL_S) if name == "min_interval_s" else (1, cap)
        if type(value) is not int or not low <= value <= high:
            raise ManifestError(f"limits.{name}: целое {low}–{high} (не мягче политики)")
    parsed = SiteLimits(**limits)
    if not parsed.connect_timeout_s <= parsed.exchange_timeout_s <= parsed.run_timeout_s:
        raise ManifestError("limits: соединение ≤ обмен ≤ прогон")
    return parsed


def parse(doc: Any) -> SiteManifest:
    """Проверить документ целиком и вернуть манифест; отказ — `ManifestError` без значений."""
    d = _keys(doc, TOP_KEYS, "manifest")
    if d["schema"] != SCHEMA:
        raise ManifestError(f"schema: ожидается {SCHEMA}")
    if not isinstance(d["site_id"], str) or not ID_RE.fullmatch(d["site_id"]):
        raise ManifestError("site_id: [a-z0-9-], до 32 символов")
    origin = _keys(d["origin"], ORIGIN_KEYS, "origin")
    if origin["scheme"] != "https":
        raise ManifestError("origin.scheme: только https")
    if type(origin["port"]) is not int or origin["port"] != 443:
        raise ManifestError("origin.port: только 443")
    check_host(origin["host"])
    raw_routes = d["routes"]
    if not isinstance(raw_routes, list) or not 1 <= len(raw_routes) <= MAX_ROUTES:
        raise ManifestError(f"routes: 1–{MAX_ROUTES} маршрутов")
    routes: list[SiteRoute] = []
    for raw in raw_routes:
        r = _keys(raw, ROUTE_KEYS, "route")
        if not isinstance(r["route_id"], str) or not ID_RE.fullmatch(r["route_id"]):
            raise ManifestError("route_id: [a-z0-9-], до 32 символов")
        if r["method"] not in ("GET", "HEAD"):
            raise ManifestError("route.method: только GET или HEAD")
        lint_path(r["path"])
        if r["read_only_ack"] is not True:
            raise ManifestError("route.read_only_ack: нужно подтверждение оператора (true)")
        if type(r["expect_denied"]) is not bool:
            raise ManifestError("route.expect_denied: true или false")
        routes.append(SiteRoute(r["route_id"], r["method"], r["path"], r["expect_denied"]))
    if len({r.route_id for r in routes}) != len(routes):
        raise ManifestError("routes: повтор route_id")
    if len({(r.method, r.path) for r in routes}) != len(routes):
        raise ManifestError("routes: повтор метода и пути")
    limits = _check_limits(d["limits"])
    return SiteManifest(d["site_id"], origin["host"], digest(d), tuple(routes), limits)


def load_file(path: str | Path) -> SiteManifest:
    return parse(read_json(path, MAX_MANIFEST_BYTES))
