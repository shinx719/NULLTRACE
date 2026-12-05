"""Манифесты стендов `web-stand/1` в backend (T-026; D-025, архитектура v0.2.0 §4.1, §6.5).

Манифест — доверенная конфигурация оператора (файл только для чтения). Проверка строгая: неизвестные
поля, неоднозначные адреса и пересекающиеся шаблоны отклоняются, а не исправляются. Правила проверки
и канонический digest совпадают с инструментом оператора `web/tools/stand_manifest.py` (T-024) —
совпадение проверяется тестом `tests/test_t026_manifest.py`. Эвристики «похоже на секрет или ПДн» —
линтер оператора, не гарантия обезличивания (архитектура §9).

Наружу (API, БД, журналы) из манифеста попадают только идентификаторы, методы, шаблоны путей,
ожидаемые коды и имя слота секрета. Источник (`origin`) и синтетические значения параметров в
backend не используются: их применяет только исполнитель (T-027).
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

log = logging.getLogger("nulltrace.web.manifest")

SCHEMA = "web-stand/1"
TOP_KEYS = frozenset({"schema", "stand_id", "display_name", "origin", "routes", "auth", "limits"})
ORIGIN_KEYS = frozenset({"scheme", "host", "port"})
ROUTE_KEYS = frozenset({"route_id", "method", "path_template", "params"})
AUTH_KEYS = frozenset(
    {"kind", "secret_slot", "form_fields", "login", "verify", "logout", "post_logout_verify"}
)
ACTION_KEYS = frozenset({"method", "path", "expected_status"})
LIMIT_KEYS = frozenset({"max_response_bytes"})
AUTH_ACTIONS = {"login": "POST", "verify": "GET", "logout": "POST", "post_logout_verify": "GET"}

ID_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,31}")
HOST_LABEL_RE = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")
STATIC_SEG_RE = re.compile(r"[A-Za-z0-9._~-]{1,128}")
PARAM_SEG_RE = re.compile(r"\{([a-z][a-z0-9_]{0,31}):(int|uuid|slug)\}")
FIELD_RE = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,31}")
TYPE_RE = {
    "int": re.compile(r"[1-9][0-9]{0,17}"),
    "uuid": re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"),
    "slug": re.compile(r"[a-z0-9-]{1,64}"),
}
# Имена служб NULLTRACE и зарезервированные имена: стенд не может ими называться.
RESERVED_HOSTS = frozenset(
    {
        "localhost",
        "backend",
        "frontend",
        "migrate",
        "lab-runner",
        "zap",
        "training-app",
        "web-executor",
        "web-zap",
    }
)
MAX_ROUTES = 200
MAX_RESPONSE_BYTES = 1024 * 1024

# Линтер статических сегментов (не гарантия): e-mail, длинные числа, hex/base64-подобные
# строки, JWT.
SUSPICIOUS = (
    re.compile(r".*@.*"),
    re.compile(r".*[0-9]{6,}.*"),
    re.compile(r"[0-9A-Fa-f]{16,}"),
    re.compile(r"[A-Za-z0-9_-]{24,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]+\..*"),
)


class ManifestError(ValueError):
    """Манифест отклонён; сообщение — фиксированное описание без значений из манифеста."""


@dataclass(frozen=True, slots=True)
class Segment:
    static: str | None
    kind: str | None  # int | uuid | slug для параметра
    name: str | None


def _keys(obj: Any, allowed: frozenset[str], where: str) -> dict[str, Any]:
    if not isinstance(obj, dict) or set(obj) != allowed:
        raise ManifestError(f"{where}: ожидаются ровно поля {sorted(allowed)}")
    return obj


def check_origin(origin: Any) -> None:
    o = _keys(origin, ORIGIN_KEYS, "origin")
    if o["scheme"] not in ("http", "https"):
        raise ManifestError("origin.scheme: только http или https")
    host = o["host"]
    if not isinstance(host, str) or not 1 <= len(host) <= 253 or host != host.lower():
        raise ManifestError("origin.host: ASCII, нижний регистр")
    labels = host.split(".")
    if not all(HOST_LABEL_RE.fullmatch(label) for label in labels):
        raise ManifestError("origin.host: допустимы только метки [a-z0-9-] без завершающей точки")
    numeric = re.compile(
        r"[0-9]+|0x[0-9a-f]*"
    )  # десятичная, восьмеричная, шестнадцатеричная записи IPv4
    if any(numeric.fullmatch(label) for label in labels):
        raise ManifestError("origin.host: IP-литералы и числовые имена запрещены")
    if host in RESERVED_HOSTS or labels[0] in RESERVED_HOSTS:
        raise ManifestError("origin.host: имя зарезервировано за службами NULLTRACE")
    port = o["port"]
    if type(port) is not int or not 1 <= port <= 65535:
        raise ManifestError("origin.port: целое 1–65535")


def parse_template(template: Any) -> tuple[Segment, ...]:
    if not isinstance(template, str) or not template.startswith("/") or len(template) > 512:
        raise ManifestError("path_template: начинается с '/', не длиннее 512")
    if template == "/":
        return ()
    parts = template[1:].split("/")
    out: list[Segment] = []
    names: set[str] = set()
    for part in parts:
        if (m := PARAM_SEG_RE.fullmatch(part)) is not None:
            if m.group(1) in names:
                raise ManifestError("path_template: повтор имени параметра")
            names.add(m.group(1))
            out.append(Segment(None, m.group(2), m.group(1)))
        elif STATIC_SEG_RE.fullmatch(part) and part not in (".", ".."):
            if any(p.fullmatch(part) for p in SUSPICIOUS):
                raise ManifestError(
                    "path_template: статический сегмент похож на секрет или ПДн — нужен параметр"
                )
            out.append(Segment(part, None, None))
        else:
            raise ManifestError(
                "path_template: недопустимый сегмент (пустой, '.', '..', %, query или фрагмент)"
            )
    return tuple(out)


def _seg_overlap(a: Segment, b: Segment) -> bool:
    if a.static is not None and b.static is not None:
        return a.static == b.static
    if a.static is not None:
        return bool(TYPE_RE[b.kind or ""].fullmatch(a.static))
    if b.static is not None:
        return bool(TYPE_RE[a.kind or ""].fullmatch(b.static))
    # Оба параметра: int ∩ uuid пусто; остальные пары пересекаются (цифры и uuid подходят под slug).
    return {a.kind, b.kind} != {"int", "uuid"}


def templates_overlap(a: tuple[Segment, ...], b: tuple[Segment, ...]) -> bool:
    return len(a) == len(b) and all(_seg_overlap(x, y) for x, y in zip(a, b, strict=True))


def check_route(route: Any) -> tuple[str, tuple[Segment, ...]]:
    r = _keys(route, ROUTE_KEYS, "route")
    if not isinstance(r["route_id"], str) or not ID_RE.fullmatch(r["route_id"]):
        raise ManifestError("route_id: [a-z0-9-], до 32 символов")
    if r["method"] not in ("GET", "HEAD"):
        raise ManifestError("route.method: только GET или HEAD (маршруты для чтения)")
    segs = parse_template(r["path_template"])
    params = r["params"]
    expected = {s.name: s.kind for s in segs if s.name is not None}
    if not isinstance(params, dict) or set(params) != set(expected):
        raise ManifestError("route.params: значения ровно для параметров шаблона")
    for name, kind in expected.items():
        value = params[name]
        if not isinstance(value, str) or not TYPE_RE[kind or ""].fullmatch(value):
            raise ManifestError("route.params: значение не соответствует типу параметра")
    return r["method"], segs


def check_auth(auth: Any) -> None:
    if auth is None:
        return
    a = _keys(auth, AUTH_KEYS, "auth")
    if a["kind"] != "FORM_TEST_SESSION":
        raise ManifestError("auth.kind: только FORM_TEST_SESSION")
    if not isinstance(a["secret_slot"], str) or not ID_RE.fullmatch(a["secret_slot"]):
        raise ManifestError("auth.secret_slot: имя слота [a-z0-9-]")
    fields = _keys(a["form_fields"], frozenset({"username", "password"}), "auth.form_fields")
    if not all(isinstance(v, str) and FIELD_RE.fullmatch(v) for v in fields.values()):
        raise ManifestError("auth.form_fields: имена полей формы")
    for action, method in AUTH_ACTIONS.items():
        act = _keys(a[action], ACTION_KEYS, f"auth.{action}")
        if act["method"] != method:
            raise ManifestError(f"auth.{action}.method: ожидается {method}")
        if any(s.static is None for s in parse_template(act["path"])):
            raise ManifestError(f"auth.{action}.path: без параметров")
        status = act["expected_status"]
        if type(status) is not int or not 100 <= status <= 599:
            raise ManifestError(f"auth.{action}.expected_status: 100–599")


def validate(doc: Any) -> dict[str, Any]:
    d = _keys(doc, TOP_KEYS, "manifest")
    if d["schema"] != SCHEMA:
        raise ManifestError(f"schema: ожидается {SCHEMA}")
    if not isinstance(d["stand_id"], str) or not ID_RE.fullmatch(d["stand_id"]):
        raise ManifestError("stand_id: [a-z0-9-], до 32 символов")
    if not isinstance(d["display_name"], str) or not 1 <= len(d["display_name"]) <= 200:
        raise ManifestError("display_name: 1–200 символов")
    check_origin(d["origin"])
    routes = d["routes"]
    if not isinstance(routes, list) or not 1 <= len(routes) <= MAX_ROUTES:
        raise ManifestError(f"routes: 1–{MAX_ROUTES} маршрутов")
    seen_ids: set[str] = set()
    parsed: list[tuple[str, tuple[Segment, ...]]] = []
    for route in routes:
        method, segs = check_route(route)
        if route["route_id"] in seen_ids:
            raise ManifestError("routes: повтор route_id")
        seen_ids.add(route["route_id"])
        if any(m == method and templates_overlap(segs, other) for m, other in parsed):
            raise ManifestError("routes: шаблоны одного метода пересекаются")
        parsed.append((method, segs))
    check_auth(d["auth"])
    limits = _keys(d["limits"], LIMIT_KEYS, "limits")
    size = limits["max_response_bytes"]
    if type(size) is not int or not 1 <= size <= MAX_RESPONSE_BYTES:
        raise ManifestError(f"limits.max_response_bytes: 1–{MAX_RESPONSE_BYTES}")
    return d


def canonical(doc: Any) -> bytes:
    return json.dumps(doc, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )


def digest(doc: Any) -> str:
    return "sha256:" + hashlib.sha256(canonical(doc)).hexdigest()


MAX_MANIFEST_BYTES = 256 * 1024
MAX_MANIFESTS = 32


@dataclass(frozen=True, slots=True)
class ManifestRoute:
    route_id: str
    method: str
    path_template: str


@dataclass(frozen=True, slots=True)
class AuthAction:
    method: str
    path: str
    expected_status: int


@dataclass(frozen=True, slots=True)
class ManifestAuth:
    kind: str
    secret_slot: str
    login: AuthAction
    verify: AuthAction
    logout: AuthAction
    post_logout_verify: AuthAction


@dataclass(frozen=True, slots=True)
class StandManifest:
    """Проверенный манифест: только используемое backend (без origin и значений параметров)."""

    stand_id: str
    display_name: str
    digest: str
    routes: tuple[ManifestRoute, ...]
    auth: ManifestAuth | None

    def route(self, route_id: str) -> ManifestRoute | None:
        return next((r for r in self.routes if r.route_id == route_id), None)


def _action(raw: Mapping[str, Any]) -> AuthAction:
    return AuthAction(str(raw["method"]), str(raw["path"]), int(raw["expected_status"]))


def parse(doc: Any) -> StandManifest:
    """Проверить документ и вернуть типизированный манифест (ManifestError при отказе)."""
    d = validate(doc)
    auth = d["auth"]
    return StandManifest(
        stand_id=d["stand_id"],
        display_name=d["display_name"],
        digest=digest(d),
        routes=tuple(
            ManifestRoute(r["route_id"], r["method"], r["path_template"]) for r in d["routes"]
        ),
        auth=None
        if auth is None
        else ManifestAuth(
            kind=auth["kind"],
            secret_slot=auth["secret_slot"],
            login=_action(auth["login"]),
            verify=_action(auth["verify"]),
            logout=_action(auth["logout"]),
            post_logout_verify=_action(auth["post_logout_verify"]),
        ),
    )


def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ManifestError("повторяющийся ключ JSON")
        obj[key] = value
    return obj


def _constant(_name: str) -> Any:
    raise ManifestError("NaN и Infinity в JSON не допускаются")


def loads(text: str) -> Any:
    """Строгий разбор JSON манифеста — как `loads` инструмента оператора (паритет, T-026 M4):
    повторяющиеся ключи (обычный json.loads молча оставляет последний) и NaN/Infinity — отказ."""
    try:
        return json.loads(text, object_pairs_hook=_pairs, parse_constant=_constant)
    except ManifestError:
        raise
    except ValueError:
        raise ManifestError("файл не является JSON") from None


def load_file(path: Path) -> StandManifest:
    data = path.read_bytes()
    if len(data) > MAX_MANIFEST_BYTES:
        raise ManifestError(f"файл больше {MAX_MANIFEST_BYTES} байт")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise ManifestError("файл не является JSON в UTF-8") from None
    return parse(loads(text))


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
