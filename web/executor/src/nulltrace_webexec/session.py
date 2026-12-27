"""Тестовая сессия GRAY_BOX (T-030 §3, §4): слот секрета, тело формы входа, cookies.

Секрет и cookies живут только в памяти прогона: у объектов нет `repr` значений, исключения несут
фиксированный текст, журнала здесь нет. Сетевых операций нет.
"""

from __future__ import annotations

import re
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from nulltrace_webcore.files import FileReadError, read_regular
from nulltrace_webcore.protocol import ID_RE, loads_strict

DEFAULT_SLOTS_DIR = "/run/secrets/slots"
MAX_SLOT_BYTES = 1024
MAX_BODY = 1024  # предел тела действия аутентификации в gate (T-030 §2)
MAX_COOKIES = 8
MAX_COOKIE_BYTES = 4096
FORM = "application/x-www-form-urlencoded"
COOKIE_NAME_RE = re.compile(r"[A-Za-z0-9!#$%&'*+.^_`|~-]{1,128}")
COOKIE_VALUE_RE = re.compile(r"[\x21\x23-\x2b\x2d-\x3a\x3c-\x5b\x5d-\x7e]*")  # cookie-octet


class SessionError(Exception):
    """Слот или cookies не приняты → `FAILED/AUTH_FAILED`. Текст — без значений."""


@dataclass(frozen=True, slots=True)
class Credentials:
    username: str = field(repr=False)
    password: str = field(repr=False)


SlotReader = Callable[[str], Credentials]


def slot_reader(directory: str | Path) -> SlotReader:
    """Чтение слота `<каталог>/<slot>.json` (≤ 1 КиБ, строгий JSON, ровно два поля)."""

    def read(slot: str) -> Credentials:
        if ID_RE.fullmatch(slot) is None:
            raise SessionError("slot name")
        try:
            doc = loads_strict(
                read_regular(Path(directory) / f"{slot}.json", MAX_SLOT_BYTES).decode("utf-8")
            )
        except (OSError, FileReadError, ValueError, RecursionError):
            raise SessionError("slot not readable") from None
        if not isinstance(doc, dict) or set(doc) != {"username", "password"}:
            raise SessionError("slot format")
        if not all(isinstance(v, str) and v for v in doc.values()):
            raise SessionError("slot format")
        return Credentials(doc["username"], doc["password"])

    return read


def form_body(username_field: str, password_field: str, credentials: Credentials) -> bytes:
    body = urllib.parse.urlencode(
        {username_field: credentials.username, password_field: credentials.password}
    ).encode("ascii")
    if len(body) > MAX_BODY:
        raise SessionError("form too large")
    return body


@dataclass(frozen=True, slots=True)
class _Cookie:
    path: str
    pair: str = field(repr=False)  # `имя=значение`


@dataclass(frozen=True, slots=True)
class Jar:
    """Cookies ответа `AUTH_LOGIN`; `Set-Cookie` других шагов не используется (§4)."""

    cookies: tuple[_Cookie, ...] = field(repr=False)

    def header(self, path: str) -> str | None:
        """Значение `Cookie` для пути (RFC 6265 §5.1.4) или None."""
        pairs = [c.pair for c in self.cookies if _covers(c.path, path)]
        return "; ".join(pairs) if pairs else None


def _covers(cookie_path: str, path: str) -> bool:
    return path == cookie_path or path.startswith(
        cookie_path if cookie_path.endswith("/") else cookie_path + "/"
    )


def parse_login(head: bytes, login_path: str, domains: frozenset[str]) -> Jar:
    """Cookies из заголовка ответа на вход; нет — пустой `Jar`. `Secure`, чужой `Domain`, более 8
    cookies или 4 096 байт, искажённая запись — `SessionError`: сессия могла открыться."""
    found: dict[tuple[str, str], _Cookie] = {}
    for line in head.decode("latin-1").split("\r\n")[1:]:
        name, sep, value = line.partition(":")
        if not sep or name.lower() != "set-cookie":
            continue
        cookie = _cookie(value.strip(" \t"), login_path, domains)
        if cookie is not None:
            found[(cookie.pair.partition("=")[0], cookie.path)] = cookie
    cookies = tuple(found.values())
    if len(cookies) > MAX_COOKIES or sum(len(c.pair) + 2 for c in cookies) > MAX_COOKIE_BYTES:
        raise SessionError("cookie limits")
    return Jar(cookies)


def _cookie(value: str, login_path: str, domains: frozenset[str]) -> _Cookie | None:
    pair, *raw = (part.strip(" \t") for part in value.split(";"))
    name, sep, content = pair.partition("=")
    if (
        not sep
        or COOKIE_NAME_RE.fullmatch(name) is None
        or COOKIE_VALUE_RE.fullmatch(content) is None
    ):
        raise SessionError("cookie format")
    attrs = {k.strip().lower(): v.strip() for k, _, v in (a.partition("=") for a in raw)}
    if attrs.get("max-age", "").startswith(("0", "-")) or not content:
        return None  # удаление cookie, а не выдача
    if "secure" in attrs:
        raise SessionError("cookie secure over http")
    domain = attrs.get("domain", "").removeprefix(".").lower()
    if domain and domain not in domains:
        raise SessionError("cookie domain")
    path = attrs.get("path", "")
    if not path.startswith("/"):
        path = login_path.rpartition("/")[0] or "/"  # RFC 6265 §5.1.4: каталог запроса
    return _Cookie(path, f"{name}={content}")
