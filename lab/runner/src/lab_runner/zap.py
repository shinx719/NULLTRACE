"""Пассивный анализ ZAP для прогона учебного сценария (T-015, D-019).

Только пассивный цикл через ZAP API (Automation Framework не используется):

1. `ready()` — ZAP доступен, версия и набор дополнений совпадают с закреплёнными, очередь
   пассивного анализа пуста и нет выполняющихся пассивных задач;
2. `prepare()` — новая временная сессия, проверка, что она пуста (нет сообщений и находок),
   область — только адрес учебного профиля, пассивный анализ только в области;
3. сценарий выполняется через прокси ZAP (`proxy_url`);
4. `wait_passive()` — ожидание пустой очереди и отсутствия пассивных задач (окончание
   HTTP-сценария — не окончание анализа);
5. `collect()` — сообщения и находки сессии с проверкой лимитов до и во время загрузки;
   из сообщений берутся только метод, путь и код ответа, из находок — идентификаторы, уровни и CWE;
6. `cleanup()` — очистка очереди и новая пустая сессия с фактической проверкой
   (0 сообщений, 0 находок).

Ключ API передаётся в заголовке `X-ZAP-API-Key` (не в URL) и нигде не журналируется. Сырые
ответы, тела сообщений и свободные текстовые поля ZAP за пределы этого модуля не передаются и не
журналируются.
"""

from __future__ import annotations

import json
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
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
API_TIMEOUT_S = 5.0
MESSAGE_TYPE_PROXIED = "1"
# Единственные операции ZAP API, которые выполняет исполнитель (D-019). Операции активного анализа,
# обхода и сценариев недоступны клиенту независимо от состава образа.
ALLOWED_API_PATHS = frozenset(
    {
        "core/view/version",
        "autoupdate/view/installedAddons",
        "ascan/view/scanners",
        "core/view/numberOfMessages",
        "core/view/numberOfAlerts",
        "core/view/messages",
        "core/view/alerts",
        "core/action/newSession",
        "context/action/newContext",
        "context/action/includeInContext",
        "context/action/setContextInScope",
        "pscan/view/recordsToScan",
        "pscan/view/currentTasks",
        "pscan/action/setEnabled",
        "pscan/action/enableAllScanners",
        "pscan/action/setScanOnlyInScope",
        "pscan/action/clearQueue",
    }
)
PAGE_SIZE = 50
MAX_RESPONSE_BYTES = 8 * 1024 * 1024

# Лимиты на аудит (REQ-046, утверждены в T-015).
MAX_RAW_BYTES = 50 * 1024 * 1024
MAX_FINDINGS = 5000
MAX_ENDPOINTS = 10000

PATH_RE = re.compile(r"/[A-Za-z0-9._~/-]{0,511}")
RULE_REF_RE = re.compile(r"[1-9][0-9]{0,9}(-[1-9][0-9]{0,3})?")
METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"})
RISKS = {"High": "HIGH", "Medium": "MEDIUM", "Low": "LOW", "Informational": "INFO"}
CONFIDENCES = {"Confirmed": "CONFIRMED", "High": "HIGH", "Medium": "MEDIUM", "Low": "LOW"}
STATUS_LINE_RE = re.compile(r"HTTP/[0-9](?:\.[0-9])? ([1-5][0-9]{2})(?: |\r|\n|$)")
REQUEST_LINE_RE = re.compile(r"([A-Z]{3,7}) (\S{1,4096}) HTTP/[0-9](?:\.[0-9])?(?:\r|\n|$)")


class AnalyzerError(Exception):
    """Сбой анализа или неопределённое состояние ZAP. Сообщение — фиксированное, без данных ZAP."""


class LimitExceededError(AnalyzerError):
    """Превышен лимит данных аудита (REQ-046)."""


# --- транспорт API ----------------------------------------------------------------------------


class ZapTransport(Protocol):
    def get(self, path: str, params: dict[str, str], budget: Budget | None = None) -> Any: ...


@dataclass
class Budget:
    """Общий бюджет байтов ответов ZAP на один аудит."""

    limit: int = field(default_factory=lambda: MAX_RAW_BYTES)
    used: int = 0

    def take(self, n: int) -> None:
        self.used += n
        if self.used > self.limit:
            raise LimitExceededError("raw data limit")


class HttpZapTransport:
    """GET к ZAP API без прокси, с ключом в заголовке и ограничением размера ответа."""

    def __init__(self, base_url: str, key: str, timeout_s: float = API_TIMEOUT_S) -> None:
        if not re.fullmatch(r"http://[a-z0-9.-]{1,63}:[0-9]{2,5}", base_url):
            raise ValueError("ZAP URL: ожидается http://<имя>:<порт>")
        if not re.fullmatch(r"[A-Za-z0-9]{32,128}", key):
            raise ValueError("ZAP API key: недопустимый формат")
        self._base = base_url
        self._key = key
        self._timeout = timeout_s
        # Прямое соединение с ZAP: системные прокси не используются.
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def get(self, path: str, params: dict[str, str], budget: Budget | None = None) -> Any:
        if path not in ALLOWED_API_PATHS:
            raise AnalyzerError("zap api operation not allowed")
        query = urllib.parse.urlencode(params)
        url = f"{self._base}/JSON/{path}/" + (f"?{query}" if query else "")
        req = urllib.request.Request(url, method="GET")  # noqa: S310 - адрес из конфигурации
        req.add_header("X-ZAP-API-Key", self._key)
        try:
            with self._opener.open(req, timeout=self._timeout) as resp:
                data = resp.read(MAX_RESPONSE_BYTES + 1)
        except (urllib.error.URLError, OSError, ValueError):
            raise AnalyzerError("zap api unavailable") from None
        if len(data) > MAX_RESPONSE_BYTES:
            raise LimitExceededError("zap response too large")
        if budget is not None:
            budget.take(len(data))
        try:
            return json.loads(data)
        except (ValueError, RecursionError):
            raise AnalyzerError("zap api invalid reply") from None


def load_key(path: str) -> str:
    """Ключ API из файла секрета (одна строка). Значение не журналируется."""
    with open(path, encoding="ascii") as fh:
        key = fh.read(256).strip()
    if not re.fullmatch(r"[A-Za-z0-9]{32,128}", key):
        raise ValueError("ZAP API key file: недопустимый формат")
    return key


# --- наблюдения ---------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True, order=True)
class EndpointObs:
    method: str
    path: str
    status: int

    @property
    def accessible(self) -> bool:
        """Успешный ответ (2xx). Перенаправление само по себе не доказывает доступ (T-016)."""
        return 200 <= self.status < 300


@dataclass(frozen=True, slots=True)
class FindingObs:
    rule_ref: str  # alertRef ZAP, например 10020-1
    plugin_id: int
    risk: str
    confidence: str
    cwe: int | None
    endpoint: EndpointObs


@dataclass(frozen=True, slots=True)
class Observations:
    endpoints: tuple[EndpointObs, ...]
    findings: tuple[FindingObs, ...]
    raw_bytes: int = 0


@dataclass
class AnalysisContext:
    """Состояние анализа одного прогона."""

    base_url: str
    budget: Budget = field(default_factory=Budget)


def _finding_order(f: FindingObs) -> tuple[str, str, str, int, str, str, int]:
    return (
        f.rule_ref,
        f.endpoint.path,
        f.endpoint.method,
        f.endpoint.status,
        f.risk,
        f.confidence,
        -1 if f.cwe is None else f.cwe,
    )


# --- анализатор ---------------------------------------------------------------------------------


def _int(value: Any) -> int:
    if not isinstance(value, str) or not value.isdigit() or len(value) > 10:
        raise AnalyzerError("zap api invalid number")
    return int(value)


def _field(reply: Any, name: str) -> Any:
    if not isinstance(reply, dict) or name not in reply:
        raise AnalyzerError("zap api invalid reply")
    return reply[name]


def _ok(reply: Any) -> None:
    if _field(reply, "Result") != "OK":
        raise AnalyzerError("zap api action failed")


class ZapAnalyzer:
    def __init__(
        self,
        transport: ZapTransport,
        proxy_url: str,
        target_base: str,
        sleep: Callable[[float], None] = time.sleep,
        poll_s: float = 0.25,
    ) -> None:
        self._api = transport
        self.proxy_url = proxy_url
        self._target = target_base.rstrip("/")
        parsed = urllib.parse.urlsplit(self._target)
        if parsed.scheme != "http" or not parsed.hostname or parsed.path or parsed.query:
            raise ValueError("target base: ожидается http://<имя>:<порт>")
        self._sleep = sleep
        self._poll = poll_s
        self.engine_version = ""

    # --- состояние ZAP ----------------------------------------------------------------------

    def check_engine(self) -> str:
        """Версия ядра и набор дополнений совпадают с закреплёнными. Возвращает engine_version."""
        version = _field(self._api.get("core/view/version", {}), "version")
        if version != EXPECTED_VERSION:
            raise AnalyzerError("zap version mismatch")
        addons = _field(self._api.get("autoupdate/view/installedAddons", {}), "installedAddons")
        if not isinstance(addons, list):
            raise AnalyzerError("zap api invalid reply")
        installed: dict[str, str] = {}
        for item in addons:
            if not isinstance(item, dict):
                raise AnalyzerError("zap api invalid reply")
            installed[str(item.get("id"))] = str(item.get("version"))
        if installed != EXPECTED_ADDONS:
            raise AnalyzerError("zap add-ons mismatch")
        # Механизм активного анализа входит в ядро ZAP; правил активного анализа быть не должно.
        if _field(self._api.get("ascan/view/scanners", {}), "scanners") != []:
            raise AnalyzerError("zap active scan rules present")
        self.engine_version = (
            f"zap/{version} pscan/{installed['pscan']} pscanrules/{installed['pscanrules']}"
        )
        return self.engine_version

    def idle(self) -> bool:
        """Очередь пассивного анализа пуста и нет выполняющихся пассивных задач."""
        records = _int(_field(self._api.get("pscan/view/recordsToScan", {}), "recordsToScan"))
        tasks = _field(self._api.get("pscan/view/currentTasks", {}), "currentTasks")
        if not isinstance(tasks, list):
            raise AnalyzerError("zap api invalid reply")
        return records == 0 and not tasks

    def counts(self) -> tuple[int, int]:
        msgs = _int(_field(self._api.get("core/view/numberOfMessages", {}), "numberOfMessages"))
        alerts = _int(_field(self._api.get("core/view/numberOfAlerts", {}), "numberOfAlerts"))
        return msgs, alerts

    def ready(self) -> bool:
        try:
            self.check_engine()
            return self.idle()
        except AnalyzerError:
            return False

    # --- жизненный цикл прогона -------------------------------------------------------------

    def _new_empty_session(self) -> None:
        _ok(self._api.get("core/action/newSession", {}))
        if self.counts() != (0, 0):
            raise AnalyzerError("zap session not empty")

    def prepare(self) -> AnalysisContext:
        """Новая пустая сессия и область анализа только для учебного профиля."""
        self.check_engine()
        if not self.idle():
            raise AnalyzerError("zap busy")
        self._new_empty_session()
        _ok(self._api.get("pscan/action/setEnabled", {"enabled": "true"}))
        _ok(self._api.get("pscan/action/enableAllScanners", {}))
        _ok(self._api.get("pscan/action/setScanOnlyInScope", {"onlyInScope": "true"}))
        _field(
            self._api.get("context/action/newContext", {"contextName": "nulltrace"}), "contextId"
        )
        regex = "^" + re.escape(self._target) + "/.*$"
        _ok(
            self._api.get(
                "context/action/includeInContext", {"contextName": "nulltrace", "regex": regex}
            )
        )
        _ok(
            self._api.get(
                "context/action/setContextInScope",
                {"contextName": "nulltrace", "booleanInScope": "true"},
            )
        )
        return AnalysisContext(base_url=self._target)

    def wait_passive(self, stop: threading.Event, timeout_s: float) -> bool:
        """True — анализ завершён; False — запрошена остановка. Тайм-аут — AnalyzerError."""
        deadline = time.monotonic() + timeout_s
        while True:
            if stop.is_set():
                return False
            if self.idle():
                return True
            if time.monotonic() >= deadline:
                raise AnalyzerError("passive scan timeout")
            self._sleep(self._poll)

    def collect(self, ctx: AnalysisContext, expected: Iterable[tuple[str, str]]) -> Observations:
        """Наблюдения сессии.

        `expected` — запросы, фактически выполненные сценарием (метод, путь).
        """
        n_msgs, n_alerts = self.counts()
        if n_msgs > MAX_ENDPOINTS:
            raise LimitExceededError("too many messages")
        if n_alerts > MAX_FINDINGS:
            raise LimitExceededError("too many findings")
        expected_list = sorted(expected)
        by_id = self._messages(ctx, n_msgs)
        # Сессия содержит ровно трафик этого прогона: иначе данные аудитов смешались бы.
        if sorted((m.method, m.path) for m in by_id.values()) != expected_list:
            raise AnalyzerError("session traffic mismatch")
        findings = self._alerts(ctx, n_alerts, by_id)
        endpoints = tuple(sorted(set(by_id.values())))
        if len(endpoints) > MAX_ENDPOINTS or len(findings) > MAX_FINDINGS:
            raise LimitExceededError("too many observations")
        return Observations(endpoints, findings, ctx.budget.used)

    def _page(self, ctx: AnalysisContext, path: str, key: str, total: int) -> Iterable[Any]:
        done = 0
        while done < total:
            # `start` в ZAP API считается с 1 (E20; Q13, T-034): следующая непрочитанная — done + 1.
            reply = self._api.get(
                path, {"start": str(done + 1), "count": str(PAGE_SIZE)}, budget=ctx.budget
            )
            items = _field(reply, key)
            if not isinstance(items, list) or not items:
                raise AnalyzerError("zap api invalid page")
            yield from items
            done += len(items)
        if done != total:
            raise AnalyzerError("zap api count mismatch")

    def _endpoint(self, ctx: AnalysisContext, msg: Any) -> EndpointObs:
        req = _field(msg, "requestHeader")
        res = _field(msg, "responseHeader")
        if not isinstance(req, str) or not isinstance(res, str):
            raise AnalyzerError("zap message invalid")
        m = REQUEST_LINE_RE.match(req)
        s = STATUS_LINE_RE.match(res)
        if m is None or s is None or m.group(1) not in METHODS:
            raise AnalyzerError("zap message invalid")
        url = m.group(2)
        if not url.startswith(ctx.base_url + "/"):
            raise AnalyzerError("zap message outside profile")
        path = urllib.parse.urlsplit(url).path  # без query и фрагмента (REQ-024)
        if not PATH_RE.fullmatch(path):
            raise AnalyzerError("zap message path not allowed")
        return EndpointObs(m.group(1), path, int(s.group(1)))

    def _messages(self, ctx: AnalysisContext, total: int) -> dict[str, EndpointObs]:
        by_id: dict[str, EndpointObs] = {}
        seen: set[str] = set()
        for msg in self._page(ctx, "core/view/messages", "messages", total):
            msg_id = _field(msg, "id")
            kind = _field(msg, "type")
            if not isinstance(msg_id, str) or not msg_id.isdigit() or msg_id in seen:
                raise AnalyzerError("zap message invalid")
            if not isinstance(kind, str) or not kind.isdigit():
                raise AnalyzerError("zap message invalid")
            seen.add(msg_id)
            # Только сообщения, прошедшие через прокси (HistoryReference.TYPE_PROXIED = 1).
            # Служебные записи ZAP (например, узел дерева сайта с ответом «HTTP/1.0 0») —
            # не трафик сценария.
            if kind != MESSAGE_TYPE_PROXIED:
                continue
            by_id[msg_id] = self._endpoint(ctx, msg)
        return by_id

    def _alerts(
        self, ctx: AnalysisContext, total: int, by_id: dict[str, EndpointObs]
    ) -> tuple[FindingObs, ...]:
        # Только точные повторы (одно правило, одно наблюдение endpoint, одни и те же атрибуты)
        # схлопываются: разные коды ответа и расхождения атрибутов передаются backend, где
        # выполняется документированная дедупликация (T-016, D-020).
        found: set[FindingObs] = set()
        for alert in self._page(ctx, "core/view/alerts", "alerts", total):
            ref = _field(alert, "alertRef")
            plugin = _field(alert, "pluginId")
            if not isinstance(ref, str) or not RULE_REF_RE.fullmatch(ref):
                raise AnalyzerError("zap alert invalid")
            plugin_id = _int(plugin)
            if ref.split("-")[0] != str(plugin_id):
                raise AnalyzerError("zap alert invalid")
            confidence = _field(alert, "confidence")
            if confidence == "False Positive":
                continue  # ложное срабатывание — не находка
            risk = RISKS.get(_field(alert, "risk"))
            conf = CONFIDENCES.get(confidence)
            if risk is None or conf is None:
                raise AnalyzerError("zap alert invalid")
            cwe_raw = _field(alert, "cweid")
            if not isinstance(cwe_raw, str) or not re.fullmatch(r"-?[0-9]{1,6}", cwe_raw):
                raise AnalyzerError("zap alert invalid")
            cwe = int(cwe_raw) if int(cwe_raw) > 0 else None
            endpoint = by_id.get(str(_field(alert, "messageId")))
            if endpoint is None:
                raise AnalyzerError("zap alert without message")
            found.add(FindingObs(ref, plugin_id, risk, conf, cwe, endpoint))
        return tuple(sorted(found, key=_finding_order))

    def abort(self) -> None:
        """Остановка прогона: очередь пассивного анализа очищается."""
        _ok(self._api.get("pscan/action/clearQueue", {}))

    def cleanup(self) -> None:
        """Удалить временные данные прогона и подтвердить: очередь пуста, новая сессия пуста."""
        _ok(self._api.get("pscan/action/clearQueue", {}))
        for _ in range(40):
            if self.idle():
                break
            self._sleep(self._poll)
        else:
            raise AnalyzerError("zap not idle")
        self._new_empty_session()
