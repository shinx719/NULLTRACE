"""Клиент ZAP API web-executor (T-028; перенос транспорта и проверки движка T-015, Q1).

Шаг 1 §15: только операции, нужные для подтверждения чистоты ZAP (§19.1): версия, дополнения,
отсутствие правил активного анализа, очистка очереди, новая сессия, счётчики сообщений и находок.
Перенос `ZapAnalyzer` (сбор наблюдений) и тест сверки с `lab_runner.zap` — шаг 2.

- Соединение — только с IPv4 web-zap из подтверждённого источника (билет или `area-zap-clear/1`),
  без разрешения имён и без системных прокси.
- Ключ API — в заголовке `X-ZAP-API-Key`, не в URL; значение и сырые ответы не журналируются.
- Операции ограничены `ALLOWED_API_PATHS` независимо от состава образа; размер ответа ограничен.
"""

from __future__ import annotations

import ipaddress
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Protocol

EXPECTED_VERSION = "2.17.1"
EXPECTED_ADDONS = {
    "callhome": "0.23.0",
    "commonlib": "1.45.0",
    "database": "0.9.0",
    "network": "0.33.0",
    "pscan": "0.6.0",
    "pscanrules": "79.0.0",
}
ZAP_PORT = 8090
API_TIMEOUT_S = 5.0
MAX_RESPONSE_BYTES = 8 * 1024 * 1024
KEY_RE = re.compile(r"[A-Za-z0-9]{32,128}")
# Подмножество `lab_runner.zap.ALLOWED_API_PATHS` (пассивный набор T-015).
ALLOWED_API_PATHS = frozenset(
    {
        "core/view/version",
        "autoupdate/view/installedAddons",
        "ascan/view/scanners",
        "core/view/numberOfMessages",
        "core/view/numberOfAlerts",
        "core/action/newSession",
        "pscan/view/recordsToScan",
        "pscan/view/currentTasks",
        "pscan/action/clearQueue",
    }
)


class ZapError(Exception):
    """Сбой или неопределённое состояние ZAP. Сообщение — фиксированное, без данных ZAP."""


class ZapApi(Protocol):
    def get(self, path: str, params: dict[str, str] | None = None) -> Any: ...


class HttpZapApi:
    """GET к ZAP API по IPv4 без прокси, с ключом в заголовке и ограничением размера ответа."""

    def __init__(self, address: str, key: str, timeout_s: float = API_TIMEOUT_S) -> None:
        try:
            ip = ipaddress.IPv4Address(address)
        except ValueError:
            raise ValueError("ZAP address: ожидается IPv4") from None
        if str(ip) != address or not ip.is_private:
            raise ValueError("ZAP address: ожидается частный IPv4 в канонической записи")
        if KEY_RE.fullmatch(key) is None:
            raise ValueError("ZAP API key: недопустимый формат")
        self._base = f"http://{address}:{ZAP_PORT}"
        self._key = key
        self._timeout = timeout_s
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def get(self, path: str, params: dict[str, str] | None = None) -> Any:
        if path not in ALLOWED_API_PATHS:
            raise ZapError("zap api operation not allowed")
        query = urllib.parse.urlencode(params or {})
        url = f"{self._base}/JSON/{path}/" + (f"?{query}" if query else "")
        req = urllib.request.Request(url, method="GET")  # noqa: S310 - адрес из подтверждения
        req.add_header("X-ZAP-API-Key", self._key)
        try:
            with self._opener.open(req, timeout=self._timeout) as resp:
                data = resp.read(MAX_RESPONSE_BYTES + 1)
        except (urllib.error.URLError, OSError, ValueError):
            raise ZapError("zap api unavailable") from None
        if len(data) > MAX_RESPONSE_BYTES:
            raise ZapError("zap response too large")
        try:
            return json.loads(data)
        except (ValueError, RecursionError):
            raise ZapError("zap api invalid reply") from None


def load_key(path: str) -> str:
    """Ключ API из файла секрета (одна строка). Значение не журналируется."""
    with open(path, encoding="ascii") as fh:
        key = fh.read(256).strip()
    if KEY_RE.fullmatch(key) is None:
        raise ValueError("ZAP API key file: недопустимый формат")
    return key


def _field(reply: Any, name: str) -> Any:
    if not isinstance(reply, dict) or name not in reply:
        raise ZapError("zap api invalid reply")
    return reply[name]


def _int(value: Any) -> int:
    if not isinstance(value, str) or not value.isdigit() or len(value) > 10:
        raise ZapError("zap api invalid number")
    return int(value)


def _ok(reply: Any) -> None:
    if _field(reply, "Result") != "OK":
        raise ZapError("zap api action failed")


def check_engine(api: ZapApi) -> None:
    """Версия ядра и набор дополнений — закреплённые; правил активного анализа нет (как T-015)."""
    if _field(api.get("core/view/version"), "version") != EXPECTED_VERSION:
        raise ZapError("zap version mismatch")
    addons = _field(api.get("autoupdate/view/installedAddons"), "installedAddons")
    if not isinstance(addons, list):
        raise ZapError("zap api invalid reply")
    installed: dict[str, str] = {}
    for item in addons:
        if not isinstance(item, dict):
            raise ZapError("zap api invalid reply")
        installed[str(item.get("id"))] = str(item.get("version"))
    if installed != EXPECTED_ADDONS:
        raise ZapError("zap add-ons mismatch")
    if _field(api.get("ascan/view/scanners"), "scanners") != []:
        raise ZapError("zap active scan rules present")


def counts(api: ZapApi) -> tuple[int, int, int]:
    """(сообщения, находки, записи в очереди пассивного анализа) текущей сессии."""
    messages = _int(_field(api.get("core/view/numberOfMessages"), "numberOfMessages"))
    alerts = _int(_field(api.get("core/view/numberOfAlerts"), "numberOfAlerts"))
    queue = _int(_field(api.get("pscan/view/recordsToScan"), "recordsToScan"))
    return messages, alerts, queue


def new_empty_session(api: ZapApi) -> None:
    """Очистка очереди и новая сессия с фактической проверкой пустоты (T-015, T-028 §8)."""
    _ok(api.get("pscan/action/clearQueue"))
    _ok(api.get("core/action/newSession"))
    if counts(api) != (0, 0, 0):
        raise ZapError("zap session not empty")
