"""Клиент ZAP API и пассивный анализ web-executor (T-028; перенос T-015 `lab_runner.zap`, Q1).

Транспорт (§12, ZAP-08):

- соединение — только с IPv4 web-zap из подтверждённого источника (билет или `area-zap-clear/1`),
  без разрешения имён, без системных прокси и **без перенаправлений**: ответ 3xx — отказ, запрос
  с ключом по `Location` не повторяется;
- ключ API — в заголовке `X-ZAP-API-Key`, не в URL; значение и сырые ответы не журналируются;
- операции ограничены `ALLOWED_API_PATHS` независимо от состава образа; ответ ≤ 8 МиБ;
- ZAP-11: тайм-аут вызова — не больше `API_TIMEOUT_MAX_S` (10 с); `StageApi` урезает его остатком
  срока текущей фазы прогона и проверяет срок до и после каждого вызова;
- ZAP-12: тайм-аут вызова — абсолютный срок всего обмена (соединение, запрос, заголовки, тело):
  `HttpZapApi` ограничивает каждую блокирующую операцию сокета остатком этого срока.

Очистка сессии (§8, ZAP-07) — `clean_session`: `newSession` выполняется только после доказанного
простоя (очередь пассивного анализа пуста, выполняющихся задач нет, число сообщений и находок
неизменно в двух чтениях с интервалом); затем пустая сессия — в двух чтениях. Не доказано —
`ZapUnprovenError`, флаг `zap_unproven` остаётся поднятым.

Анализ прогона — `ZapAnalyzer` (шаг 2 §15): инициализация §4.1, запись каждого запроса журнала
как доказательство завершения обмена (§6, §19.2), ожидание пассивного анализа, строгая проверка
L5 (§5, §19.3) и находки. Записи ZAP читаются по одной, `start` — с 1 (E20: `start=0` и `start=1`
возвращают первую запись). Наружу выходят только индекс шага, код, `rd` и атрибуты находок;
конкретные пути, заголовки, тела и `Location` остаются в памяти проверки и не журналируются.
"""

from __future__ import annotations

import enum
import ipaddress
import json
import re
import socket
import threading
import time
import urllib.parse
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field
from typing import Any, Protocol

from nulltrace_webcore.manifest import TYPE_RE, Segment, parse_template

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
API_TIMEOUT_S = 5.0  # тайм-аут вызова по умолчанию (≤ API_TIMEOUT_MAX_S)
API_TIMEOUT_MAX_S = 10.0  # §9: тайм-аут вызова API = min(10 с, остаток)
READ_CHUNK = 65536
MAX_RESPONSE_BYTES = 8 * 1024 * 1024
HEADER_LINE_MAX = 8192  # строка статуса, заголовка, размера части
HEADER_COUNT_MAX = 100
HEADER_NAME_RE = re.compile(r"[a-z0-9!#$%&'*+.^_`|~-]{1,64}")
CHUNK_SIZE_RE = re.compile(rb"[0-9A-Fa-f]{1,8}")
KEY_RE = re.compile(r"[A-Za-z0-9]{32,128}")
# `lab_runner.zap.ALLOWED_API_PATHS` (пассивный набор T-015) плюс тайм-аут ZAP к стенду (§4.1, §12).
ALLOWED_API_PATHS = frozenset(
    {
        "core/view/version",
        "autoupdate/view/installedAddons",
        "ascan/view/scanners",
        "core/view/numberOfMessages",
        "core/view/numberOfAlerts",
        "core/view/messages",
        "core/view/alerts",
        "alert/action/deleteAllAlerts",  # T-030 §5: находки по фазам GRAY_BOX
        "core/view/optionTimeoutInSecs",
        "core/action/setOptionTimeoutInSecs",
        # T-028 §4.1 п. 6, §28.7.8 п. 6: upstream-прокси web-zap — gate (`zap-net.gate`:3128).
        "network/action/setHttpProxy",
        "network/action/setHttpProxyEnabled",
        "network/view/getHttpProxy",
        "network/view/isHttpProxyEnabled",
        "network/view/getHttpProxyExclusions",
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

T_Z_S = 4  # тайм-аут простоя ZAP к стенду (§4.1 п. 3)
D_DRAIN_S = 60.0  # предел ожидания записи запроса от его отправки (§6)
POLL_S = 0.25
SETTLE_S = 1.0  # интервал двух чтений (§8)
QUIET_S = 0.5  # интервал двух чтений, подтверждающих завершение анализа фазы (T-030 §5)
IDLE_WAIT_S = 10.0  # предел ожидания простоя пассивного анализа при очистке (ZAP-07)
CONTEXT = "nulltrace"

# Лимиты T-015 (REQ-046).
PAGE_SIZE = 50
MAX_RAW_BYTES = 50 * 1024 * 1024
MAX_MESSAGES = 10000
MAX_FINDINGS = 5000

MESSAGE_TYPE_PROXIED = "1"
MESSAGE_TYPE_SERVICE = "0"
MESSAGE_KEYS = frozenset(
    {
        "cookieParams",
        "id",
        "note",
        "requestBody",
        "requestHeader",
        "responseBody",
        "responseHeader",
        "rtt",
        "tags",
        "timestamp",
        "type",
    }
)
RISKS = {"High": "HIGH", "Medium": "MEDIUM", "Low": "LOW", "Informational": "INFO"}
CONFIDENCES = {"Confirmed": "CONFIRMED", "High": "HIGH", "Medium": "MEDIUM", "Low": "LOW"}
ID_RE = re.compile(r"[1-9][0-9]{0,9}")
ALERT_REF_RE = re.compile(r"[0-9]{1,6}(-[0-9]{1,3})?")
CWE_RE = re.compile(r"-?[0-9]{1,6}")
REQUEST_LINE_RE = re.compile(r"([A-Z]{3,7}) ([\x21-\x7e]{1,4096}) HTTP/1\.1")
STATUS_LINE_RE = re.compile(r"HTTP/1\.[01] ([1-5][0-9]{2})(?: [\x20-\x7e]*)?")
SERVICE_STATUS_LINE = "HTTP/1.0 0"
SCHEME_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*")
PORT_RE = re.compile(r"[1-9][0-9]{0,4}")
LDH_LABEL_RE = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")
NUMERIC_LABEL_RE = re.compile(r"[0-9]+|0x[0-9a-f]*")


class ZapError(Exception):
    """Сбой или неопределённое состояние ZAP. Сообщение — фиксированное, без данных ZAP."""


class ZapUnprovenError(ZapError):
    """Прекращение трафика прокси или чистота сессии не доказаны (§6, §8, §9) → `zap_unproven`."""


class AnalysisFailedError(ZapError):
    """Отказ инициализации §4.1 или нарушение строгой проверки §5 → `FAILED/ANALYSIS_FAILED`."""


class ProxyTimeoutError(ZapError):
    """Запись с кодом 504 (§5 п. 7: тайм-аут прокси неотличим от ответа стенда) → `STEP_FAILED`."""


class LimitExceededError(ZapError):
    """Лимит данных T-015 (§9; при доказанном прекращении) → `FAILED/LIMIT_EXCEEDED`."""


class DeadlineExceededError(ZapError):
    """ZAP-11: срок фазы исчерпан до или во время вызова API. Обычные стадии → `FAILED/TIMEOUT`;
    в доказательстве прекращения (D_drain) и очистке — `ZapUnprovenError`."""


@dataclass
class Budget:
    """Общий бюджет байтов ответов ZAP на один прогон (T-015)."""

    limit: int = MAX_RAW_BYTES
    used: int = 0

    def take(self, n: int) -> None:
        self.used += n
        if self.used > self.limit:
            raise LimitExceededError("raw data limit")


class ZapApi(Protocol):
    def get(
        self,
        path: str,
        params: dict[str, str] | None = None,
        budget: Budget | None = None,
        timeout_s: float | None = None,
    ) -> Any: ...


class StageApi:
    """ZAP-11: вызовы ZAP API прогона в пределах срока текущей фазы (`limit`).

    Фазы задаёт Runner: обычные стадии (§4.1, анализ, сбор) — `T_end − R_clean`; доказательство
    прекращения — отправка + D_drain; очистка — собственный бюджет. До вызова: срок не исчерпан
    (иначе вызова нет); тайм-аут вызова = min(`cap`, остаток); после вызова срок проверяется
    повторно. Исчерпан — `DeadlineExceededError`. Без заданного срока вызовов нет (fail-closed)."""

    def __init__(
        self,
        api: ZapApi,
        clock: Callable[[], float] = time.monotonic,
        cap: float = API_TIMEOUT_S,
    ) -> None:
        if not 0 < cap <= API_TIMEOUT_MAX_S:
            raise ValueError("ZAP API timeout: 0 < cap <= 10")
        self._api = api
        self._clock = clock
        self._cap = cap
        self._end: float | None = None

    def limit(self, end: float) -> None:
        """Срок следующих вызовов (монотонные часы)."""
        self._end = end

    def get(
        self,
        path: str,
        params: dict[str, str] | None = None,
        budget: Budget | None = None,
        timeout_s: float | None = None,
    ) -> Any:
        end = self._end
        if end is None:
            raise DeadlineExceededError("zap api: no phase deadline")
        left = end - self._clock()
        if left <= 0:
            raise DeadlineExceededError("zap api: deadline before call")
        cap = self._cap if timeout_s is None else min(self._cap, timeout_s)
        reply = self._api.get(path, params, budget, timeout_s=min(cap, left))
        if self._clock() >= end:
            raise DeadlineExceededError("zap api: deadline during call")
        return reply


# --- транспорт ----------------------------------------------------------------------------------


class _Deadline:
    """ZAP-12: абсолютный срок полного вызова API (монотонные часы)."""

    def __init__(self, timeout_s: float) -> None:
        self._end = time.monotonic() + timeout_s

    def left(self) -> float:
        """Остаток срока для следующей блокирующей операции; исчерпан — `ZapError`."""
        left = self._end - time.monotonic()
        if left <= 0:
            raise ZapError("zap api timeout")
        return left


class _Reader:
    """Чтение ответа: каждый `recv` ждёт не дольше остатка срока вызова (ZAP-12)."""

    def __init__(self, sock: socket.socket, deadline: _Deadline) -> None:
        self._sock = sock
        self._deadline = deadline
        self._buf = bytearray()
        self.eof = False

    def _fill(self, size: int = READ_CHUNK) -> None:
        self._sock.settimeout(self._deadline.left())
        chunk = self._sock.recv(size)
        if not chunk:
            self.eof = True
        self._buf += chunk

    def line(self, limit: int) -> bytes:
        """Строка до CRLF (без него) не длиннее `limit`."""
        while (i := self._buf.find(b"\r\n", 0, limit + 2)) < 0:
            if len(self._buf) >= limit + 2 or self.eof:
                raise ZapError("zap api invalid reply")
            self._fill()
        out = bytes(self._buf[:i])
        del self._buf[: i + 2]
        return out

    def exact(self, n: int) -> bytes:
        while len(self._buf) < n:
            if self.eof:
                raise ZapError("zap api invalid reply")
            self._fill()
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def until_eof(self, limit: int) -> bytes:
        """Тело без длины (`Connection: close`): до закрытия соединения, не больше `limit` + 1."""
        while not self.eof and len(self._buf) <= limit:
            self._fill(min(READ_CHUNK, limit + 1 - len(self._buf)))  # не больше лимита + 1
        out = bytes(self._buf[: limit + 1])
        self._buf.clear()
        return out


def _headers(reader: _Reader) -> tuple[int, dict[str, str]]:
    status = STATUS_LINE_RE.fullmatch(reader.line(HEADER_LINE_MAX).decode("latin-1"))
    if status is None:
        raise ZapError("zap api invalid reply")
    headers: dict[str, str] = {}
    for _ in range(HEADER_COUNT_MAX + 1):
        raw = reader.line(HEADER_LINE_MAX)
        if not raw:
            return int(status.group(1)), headers
        name, sep, value = raw.decode("latin-1").partition(":")
        name = name.lower()
        if not sep or HEADER_NAME_RE.fullmatch(name) is None or name in headers:
            raise ZapError("zap api invalid reply")  # в т. ч. повтор Content-Length
        headers[name] = value.strip(" \t")
    raise ZapError("zap api invalid reply")


def _body(reader: _Reader, headers: dict[str, str]) -> bytes:
    """Тело ответа ≤ `MAX_RESPONSE_BYTES`; больше — `ZapUnprovenError` (§9: запись не прочитать)."""
    if headers.get("content-encoding", "identity").lower() != "identity":
        raise ZapError("zap api invalid reply")
    coding = headers.get("transfer-encoding")
    length = headers.get("content-length")
    if coding is not None:
        if coding.lower() != "chunked" or length is not None:
            raise ZapError("zap api invalid reply")
        body = bytearray()
        while True:
            size_hex = reader.line(HEADER_LINE_MAX).split(b";", 1)[0].strip()
            if CHUNK_SIZE_RE.fullmatch(size_hex) is None:
                raise ZapError("zap api invalid reply")
            size = int(size_hex, 16)
            if size == 0:
                for _ in range(HEADER_COUNT_MAX + 1):  # трейлер
                    if not reader.line(HEADER_LINE_MAX):
                        return bytes(body)
                raise ZapError("zap api invalid reply")
            if len(body) + size > MAX_RESPONSE_BYTES:
                raise ZapUnprovenError("zap response too large")
            body += reader.exact(size)
            if reader.line(0) != b"":
                raise ZapError("zap api invalid reply")
    if length is not None:
        if not length.isdigit() or len(length) > 12:
            raise ZapError("zap api invalid reply")
        if int(length) > MAX_RESPONSE_BYTES:
            raise ZapUnprovenError("zap response too large")
        return reader.exact(int(length))
    data = reader.until_eof(MAX_RESPONSE_BYTES)
    if len(data) > MAX_RESPONSE_BYTES:
        raise ZapUnprovenError("zap response too large")
    return data


class HttpZapApi:
    """GET к ZAP API по IPv4 без прокси и перенаправлений, с ключом в заголовке и лимитом ответа.

    ZAP-12: собственный минимальный клиент HTTP/1.1 на сокете (без `urllib`): абсолютный срок
    вызова охватывает соединение, отправку запроса, заголовки и тело — перед каждой блокирующей
    операцией тайм-аут сокета равен остатку срока, поэтому медленная выдача по частям срок не
    продлевает. Фоновых потоков нет; при любом исходе соединение закрывается до возврата.
    Системные прокси не используются (прямое соединение), перенаправления не выполняются
    (ответ не 2xx — отказ, ZAP-08)."""

    def __init__(
        self, address: str, key: str, timeout_s: float = API_TIMEOUT_S, port: int = ZAP_PORT
    ) -> None:
        try:
            ip = ipaddress.IPv4Address(address)
        except ValueError:
            raise ValueError("ZAP address: ожидается IPv4") from None
        if str(ip) != address or not ip.is_private:
            raise ValueError("ZAP address: ожидается частный IPv4 в канонической записи")
        if KEY_RE.fullmatch(key) is None:
            raise ValueError("ZAP API key: недопустимый формат")
        self._address = (address, port)
        self._host = f"{address}:{port}"
        self._key = key
        self._timeout = timeout_s

    def get(
        self,
        path: str,
        params: dict[str, str] | None = None,
        budget: Budget | None = None,
        timeout_s: float | None = None,
    ) -> Any:
        if path not in ALLOWED_API_PATHS:
            raise ZapError("zap api operation not allowed")
        timeout = self._timeout if timeout_s is None else timeout_s
        if not 0 < timeout <= API_TIMEOUT_MAX_S:
            raise ZapError("zap api timeout out of range")
        query = urllib.parse.urlencode(params or {})
        target = f"/JSON/{path}/" + (f"?{query}" if query else "")
        request = (
            f"GET {target} HTTP/1.1\r\nHost: {self._host}\r\nX-ZAP-API-Key: {self._key}\r\n"
            "Accept: application/json\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
        ).encode("ascii")
        deadline = _Deadline(timeout)
        try:
            with socket.create_connection(self._address, timeout=deadline.left()) as sock:
                sock.settimeout(deadline.left())
                sock.sendall(request)  # тайм-аут sendall — на всю отправку (Python ≥ 3.5)
                reader = _Reader(sock, deadline)
                status, headers = _headers(reader)
                if not 200 <= status < 300:  # в т. ч. 3xx (ZAP-08) и 1xx
                    raise ZapError("zap api refused")
                data = _body(reader, headers)
        except ZapError:
            raise
        except TimeoutError:
            raise ZapError("zap api timeout") from None
        except (OSError, ValueError):
            raise ZapError("zap api unavailable") from None
        if budget is not None:
            budget.take(len(data))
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


# --- движок и сессия ----------------------------------------------------------------------------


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


def totals(api: ZapApi) -> tuple[int, int]:
    """(сообщения, находки) текущей сессии."""
    messages = _int(_field(api.get("core/view/numberOfMessages"), "numberOfMessages"))
    alerts = _int(_field(api.get("core/view/numberOfAlerts"), "numberOfAlerts"))
    return messages, alerts


def idle(api: ZapApi) -> bool:
    """Очередь пассивного анализа пуста и нет выполняющихся пассивных задач."""
    queue = _int(_field(api.get("pscan/view/recordsToScan"), "recordsToScan"))
    tasks = _field(api.get("pscan/view/currentTasks"), "currentTasks")
    if not isinstance(tasks, list):
        raise ZapError("zap api invalid reply")
    return queue == 0 and not tasks


def _await_idle(api: ZapApi, sleep: Callable[[float], None], wait_s: float) -> float | None:
    """Время ожидания простоя (не больше `wait_s`); None — не дождались."""
    waited = 0.0
    while not idle(api):
        if waited >= wait_s:
            return None
        sleep(POLL_S)
        waited += POLL_S
    return waited


def _await_settled(api: ZapApi, sleep: Callable[[float], None]) -> None:
    """Простой и неизменные счётчики в двух чтениях с интервалом `SETTLE_S`.

    Одиночного простоя мало: между выборкой записи из очереди и регистрацией задачи ZAP сообщает
    пустую очередь без задач, а находка появляется позже (T-030, наблюдалось после отмены). Тогда
    ожидание повторяется, всего не дольше `IDLE_WAIT_S`."""
    left = IDLE_WAIT_S
    while True:
        waited = _await_idle(api, sleep, left)
        if waited is None:
            raise ZapUnprovenError("zap passive scan not idle")
        before = totals(api)
        sleep(SETTLE_S)
        if idle(api) and totals(api) == before:
            return
        left -= waited + SETTLE_S
        if left <= 0:
            raise ZapUnprovenError("zap session not settled")


def clean_session(api: ZapApi, sleep: Callable[[float], None] = time.sleep) -> None:
    """§8, ZAP-07: удалить данные сессии только после доказанного простоя.

    1. `clearQueue`, затем простой пассивного анализа не дольше `IDLE_WAIT_S`: выполняющаяся задача
       могла бы записать находку уже в новую сессию;
    2. простой и неизменные числа сообщений и находок в двух чтениях с интервалом `SETTLE_S`
       (`_await_settled`): записанные обмены прокси (проверочные или прогона) завершены, новых нет;
    3. `newSession`; 0 сообщений, 0 находок и простой — в двух чтениях с интервалом `SETTLE_S`
       (поздняя запись в новой сессии, E11).

    Не доказано — `ZapUnprovenError`; до п. 2 `newSession` не выполняется.
    """
    _ok(api.get("pscan/action/clearQueue"))
    _await_settled(api, sleep)
    _ok(api.get("core/action/newSession"))
    for attempt in range(2):
        if attempt:
            sleep(SETTLE_S)
        if totals(api) != (0, 0) or not idle(api):
            raise ZapUnprovenError("zap session not empty")


# --- перенаправления (§5 п. 8, §19.3) -----------------------------------------------------------


class Redirect(enum.StrEnum):
    IN_SCOPE = "IN_SCOPE"
    OUT_OF_SCOPE = "OUT_OF_SCOPE"
    AMBIGUOUS = "AMBIGUOUS"
    NONE = "NONE"


def _canonical_ipv4(host: str) -> bool:
    try:
        return str(ipaddress.IPv4Address(host)) == host
    except ValueError:
        return False


def _authority(auth: str, stand: str, port: int, names: frozenset[str]) -> Redirect:
    if not auth or any(c in auth for c in "%@["):
        return Redirect.AMBIGUOUS
    host, sep, port_s = auth.partition(":")
    if sep and (not PORT_RE.fullmatch(port_s) or int(port_s) > 65535):
        return Redirect.AMBIGUOUS
    target_port = int(port_s) if sep else 80
    host = host.lower()
    if not host:
        return Redirect.AMBIGUOUS
    if _canonical_ipv4(host):
        same = host == stand
    elif NUMERIC_LABEL_RE.fullmatch(host.rstrip(".").rsplit(".", 1)[-1]):
        return Redirect.AMBIGUOUS  # неканонический IPv4: 127.1, 0x7f.1, ведущие нули
    elif all(LDH_LABEL_RE.fullmatch(x) for x in host.removesuffix(".").split(".")):
        same = host in names  # имя с завершающей точкой — иной хост
    else:
        return Redirect.AMBIGUOUS
    return Redirect.IN_SCOPE if same and target_port == port else Redirect.OUT_OF_SCOPE


def classify_location(
    values: Sequence[str], folded: bool, *, stand: str, port: int, names: frozenset[str]
) -> Redirect:
    """Признак `rd` по значениям `Location` записи ZAP (§19.3). Значение не сохраняется."""
    if not values:
        return Redirect.NONE
    if len(values) > 1 or folded:
        return Redirect.AMBIGUOUS
    value = values[0]
    if not value or "\\" in value or any(not 0x21 <= ord(c) <= 0x7E for c in value):
        return Redirect.AMBIGUOUS
    if value.startswith("//"):
        rest = value[2:]
    else:
        head = re.split(r"[/?#]", value, maxsplit=1)[0]
        if ":" not in head:
            return Redirect.IN_SCOPE  # относительная ссылка: тот же источник (RFC 3986 §5.2)
        scheme, _, tail = value.partition(":")
        if not SCHEME_RE.fullmatch(scheme):
            return Redirect.AMBIGUOUS  # в т. ч. `%` в схеме
        if scheme.lower() != "http":
            return Redirect.OUT_OF_SCOPE
        if not tail.startswith("//"):
            return Redirect.AMBIGUOUS
        rest = tail[2:]
    return _authority(re.split(r"[/?#]", rest, maxsplit=1)[0], stand, port, names)


# --- записи ZAP ---------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _Header:
    first: str
    fields: tuple[tuple[str, str, bool], ...]  # имя (нижний регистр), значение, за ним obs-fold
    malformed: bool


def _header(block: str) -> _Header:
    lines = block.split("\r\n")
    fields: list[tuple[str, str, bool]] = []
    malformed = False
    for line in lines[1:]:
        if not line:
            break
        if line[0] in " \t":
            if not fields:
                malformed = True
            else:
                name, value, _ = fields[-1]
                fields[-1] = (name, value, True)
            continue
        name, sep, value = line.partition(":")
        if not sep or not name or name != name.strip():
            malformed = True
            continue
        fields.append((name.lower(), value.strip(" \t"), False))
    return _Header(lines[0], tuple(fields), malformed)


@dataclass(frozen=True, slots=True)
class _Record:
    msg_id: int
    proxied: bool
    method: str = ""
    url: str = ""
    host: str | None = None  # единственный `Host` запроса
    close: bool = False  # `Connection: close` в `requestHeader` (§19.2, E16)
    status: int | None = None
    rd: Redirect | None = None  # только для 3xx
    service_ok: bool = False  # формат служебной записи (E1, E9)
    problem: str | None = None
    body: str = field(default="", repr=False)  # T-030 §5: сверка в памяти, без вывода
    cookies: tuple[str, ...] = field(default=(), repr=False)


@dataclass(frozen=True, slots=True)
class SentRequest:
    """Запись журнала прогона (§4.2 п. 1): запрос, отправленный в прокси (в т. ч. прерванный)."""

    step: int  # индекс шага плана
    method: str
    path: str  # конкретный путь
    template: str  # шаблон этого шага
    code: int | None  # конечный код, прочитанный исполнителем; None — не прочитан
    auth: bool = False  # действие аутентификации (T-030): шаблон = путь
    body: str = field(default="", repr=False)
    cookie: str | None = field(default=None, repr=False)


@dataclass(frozen=True, slots=True)
class StepObs:
    step: int
    status: int
    rd: Redirect | None  # None — не 3xx (контракт ред. 4: `rd` null)


@dataclass(frozen=True, slots=True)
class FindingObs:
    rule_ref: str  # alertRef ZAP, например 10020-1
    plugin_id: int
    risk: str
    confidence: str
    cwe: int | None
    step: int  # шаг, на сообщении которого правило сработало


@dataclass(frozen=True, slots=True)
class Observations:
    steps: tuple[StepObs, ...]
    findings: tuple[FindingObs, ...]
    raw_bytes: int


def _finding_order(f: FindingObs) -> tuple[int, str, int, str, str, int]:
    return (f.step, f.rule_ref, f.plugin_id, f.risk, f.confidence, -1 if f.cwe is None else f.cwe)


def _template_matches(segments: tuple[Segment, ...], path: str) -> bool:
    if not segments:
        return path == "/"
    parts = path[1:].split("/")
    if not path.startswith("/") or len(parts) != len(segments):
        return False
    for seg, part in zip(segments, parts, strict=True):
        if seg.static is not None:
            if part != seg.static:
                return False
        elif (kind := TYPE_RE.get(seg.kind or "")) is None or not kind.fullmatch(part):
            return False
    return True


# --- анализатор ---------------------------------------------------------------------------------


class ZapAnalyzer:
    """Пассивный анализ одного прогона через web-zap (§4.1, §5, §6, §8). Поток прогона, без
    блокировок движка; каждая стадия вызывается Runner (шаг 3 §15)."""

    def __init__(
        self,
        api: ZapApi,
        *,
        stand: str,
        port: int,
        host: str,
        upstream: tuple[str, int],
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
        poll_s: float = POLL_S,
    ) -> None:
        if not _canonical_ipv4(stand) or not 1 <= port <= 65535:
            raise ValueError("stand: ожидается IPv4 в канонической записи и порт")
        if not _canonical_ipv4(upstream[0]) or not 1 <= upstream[1] <= 65535:
            raise ValueError("upstream: ожидается IPv4 gate в канонической записи и порт")
        self._upstream = upstream
        self._api = api
        self._stand = stand
        self._port = port
        self._names = frozenset({host.lower()})
        self._origin = f"http://{stand}:{port}"
        self._host_header = f"{stand}:{port}"
        self._sleep = sleep
        self._clock = clock
        self._poll = poll_s
        self._budget = Budget(MAX_RAW_BYTES)
        self._records: list[_Record] = []
        self._problems: list[str] = []
        self._matched = 0  # запросов журнала с доказанной записью
        self._next = 0  # индекс записи, с которой ищется следующая запись журнала
        self._last_id = 0
        self._phase: dict[int, int] = {}  # сообщение текущей фазы → шаг (T-030 §5)
        self._found: list[FindingObs] = []  # находки закрытых фаз

    # --- §4.1 ---------------------------------------------------------------------------------

    def init(self) -> None:
        """§4.1 пп. 2–6 (DNS п. 1 — Runner). Отказ — `AnalysisFailedError` (запросов к стенду не
        было) или `ZapUnprovenError` (простой ZAP не доказан, §8).

        п. 6 (T-028 §28.7.8): upstream-прокси — gate (`setHttpProxy`, `setHttpProxyEnabled`) и
        обратное чтение: адрес и порт точно, включён, исключений нет. Обхода нет и без этой
        настройки (у web-zap нет маршрута к стенду), но без неё шаг закончился бы 502 ZAP."""
        api = self._api
        try:
            check_engine(api)
            _ok(api.get("core/action/setOptionTimeoutInSecs", {"Integer": str(T_Z_S)}))
            if _field(api.get("core/view/optionTimeoutInSecs"), "TimeoutInSecs") != str(T_Z_S):
                raise AnalysisFailedError("zap timeout option")
            host, port = self._upstream
            _ok(api.get("network/action/setHttpProxy", {"host": host, "port": str(port)}))
            _ok(api.get("network/action/setHttpProxyEnabled", {"enabled": "true"}))
            proxy = _field(api.get("network/view/getHttpProxy"), "getHttpProxy")
            if (
                not isinstance(proxy, dict)
                or proxy.get("host") != host
                or proxy.get("port") not in (port, str(port))
                or any(proxy.get(k) not in ("", None) for k in ("realm", "username", "password"))
            ):
                raise AnalysisFailedError("zap upstream proxy")
            if _field(api.get("network/view/isHttpProxyEnabled"), "isHttpProxyEnabled") != "true":
                raise AnalysisFailedError("zap upstream proxy disabled")
            if (
                _field(api.get("network/view/getHttpProxyExclusions"), "getHttpProxyExclusions")
                != []
            ):
                raise AnalysisFailedError("zap upstream proxy exclusions")
            clean_session(api, self._sleep)
            _ok(api.get("pscan/action/setEnabled", {"enabled": "true"}))
            _ok(api.get("pscan/action/enableAllScanners"))
            _ok(api.get("pscan/action/setScanOnlyInScope", {"onlyInScope": "true"}))
            context = api.get("context/action/newContext", {"contextName": CONTEXT})
            _int(_field(context, "contextId"))
            scope = {"contextName": CONTEXT, "regex": "^" + re.escape(self._origin) + "/.*$"}
            _ok(api.get("context/action/includeInContext", scope))
            _ok(
                api.get(
                    "context/action/setContextInScope",
                    {"contextName": CONTEXT, "booleanInScope": "true"},
                )
            )
        except (AnalysisFailedError, ZapUnprovenError, DeadlineExceededError):
            raise
        except ZapError:
            raise AnalysisFailedError("zap init failed") from None

    # --- §6, §19.2 ----------------------------------------------------------------------------

    def await_record(self, entry: SentRequest, stop_at: float) -> None:
        """Запись `type` = 1 этого запроса (метод, конкретный путь, `Host`, `Connection: close`) —
        доказательство завершения обмена ZAP со стендом. Записи журнала ищутся по порядку;
        лишние записи пропускаются здесь и нарушают §5 в `collect`. Ожидание — до `stop_at`
        (монотонные часы). Не найдена, ZAP недоступен, лимиты — `ZapUnprovenError`."""
        try:
            while True:
                total = totals(self._api)[0]
                if total > MAX_MESSAGES:
                    raise ZapUnprovenError("too many messages")
                while len(self._records) < total:
                    self._read()
                while self._next < len(self._records):
                    rec = self._records[self._next]
                    self._next += 1
                    if self._is(rec, entry):
                        self._matched += 1
                        self._phase[rec.msg_id] = entry.step
                        return
                if self._clock() >= stop_at:
                    raise ZapUnprovenError("zap record not found")
                self._sleep(self._poll)
        except ZapUnprovenError:
            raise
        except ZapError:  # в т. ч. лимит загрузки: сообщения не дочитаны
            raise ZapUnprovenError("zap record not proven") from None

    def wait_passive(self, stop: threading.Event, stop_at: float) -> bool:
        """§4.2 п. 3: True — пассивный анализ завершён; False — остановка или срок `stop_at`.

        Завершён — простой и неизменные счётчики в двух чтениях с интервалом `QUIET_S`: одиночный
        простой бывает ложным (`_await_settled`), и поздняя находка потерялась бы."""
        while not stop.is_set():
            if idle(self._api):
                before = totals(self._api)
                self._sleep(QUIET_S)
                if idle(self._api) and totals(self._api) == before:
                    return True
            if self._clock() >= stop_at:
                return False
            self._sleep(self._poll)
        return False

    def close_phase(self) -> None:
        """T-030 §5: после простоя пассивного анализа — находки фазы (каждая относится к её
        сообщению), затем `deleteAllAlerts` и 0 находок. ZAP не повторяет находку для того же
        метода и URL (Z2): без удаления находка маршрута приписалась бы шагу `AUTH_*`."""
        try:
            before = totals(self._api)
            if not idle(self._api):  # простой подтверждается и здесь: поздних находок нет
                raise AnalysisFailedError("zap passive scan not idle")
            if before[1] > MAX_FINDINGS:
                raise LimitExceededError("too many findings")
            self._found.extend(self._alerts(before[1], self._phase))
            if len(self._found) > MAX_FINDINGS:
                raise LimitExceededError("too many findings")
            if not idle(self._api) or totals(self._api) != before:
                raise AnalysisFailedError("zap session changed")
            _ok(self._api.get("alert/action/deleteAllAlerts"))
            if totals(self._api) != (before[0], 0):
                raise AnalysisFailedError("zap alerts not cleared")
            self._phase = {}
        except (AnalysisFailedError, LimitExceededError, DeadlineExceededError):
            raise
        except ZapError:
            raise AnalysisFailedError("zap api failure") from None

    # --- §5 -----------------------------------------------------------------------------------

    def collect(self, journal: Sequence[SentRequest], templates: Sequence[str]) -> Observations:
        """Строгая проверка среза сессии (§5) после доказательства §6 для всего журнала и простоя
        пассивного анализа. `templates` — шаблоны всех шагов ROUTE плана. Находки ZAP — только
        последней фазы (у BLACK_BOX она единственная), остальные собраны `close_phase`."""
        if self._matched != len(journal):
            raise ZapUnprovenError("zap records not proven")
        try:
            before = totals(self._api)
            if before[0] > MAX_MESSAGES:
                raise LimitExceededError("too many messages")
            if before[1] > MAX_FINDINGS:
                raise LimitExceededError("too many findings")
            while len(self._records) < before[0]:
                self._read()
            if len(self._records) != before[0]:
                raise AnalysisFailedError("zap session changed")
            steps, by_id = self._verify(journal, templates)
            last = {m: s for m, s in by_id.items() if m in self._phase}
            found = [*self._found, *self._alerts(before[1], last)]
            if len(found) > MAX_FINDINGS:
                raise LimitExceededError("too many findings")
            findings = tuple(sorted(found, key=_finding_order))
            if totals(self._api) != before:  # п. 10: запись появилась во время чтения
                raise AnalysisFailedError("zap session changed")
        except (
            AnalysisFailedError,
            LimitExceededError,
            ProxyTimeoutError,
            ZapUnprovenError,
            DeadlineExceededError,
        ):
            raise
        except ZapError:
            raise AnalysisFailedError("zap api failure") from None
        return Observations(steps, findings, self._budget.used)

    # --- §8 -----------------------------------------------------------------------------------

    def cleanup(self) -> None:
        """Очистка после прогона (после доказательства §6): не доказана — `ZapUnprovenError`."""
        try:
            clean_session(self._api, self._sleep)
        except ZapUnprovenError:
            raise
        except ZapError:
            raise ZapUnprovenError("zap cleanup not proven") from None

    # --- внутреннее ---------------------------------------------------------------------------

    def _is(self, rec: _Record, entry: SentRequest) -> bool:
        return (
            rec.problem is None
            and rec.proxied
            and rec.method == entry.method
            and rec.url == self._origin + entry.path
            and rec.host == self._host_header
            and rec.close
        )

    def _read(self) -> None:
        """Следующая запись (`start` — с 1, E20); нарушения формата — в список нарушений §5."""
        k = len(self._records) + 1
        reply = self._api.get(
            "core/view/messages", {"start": str(k), "count": "1"}, budget=self._budget
        )
        items = _field(reply, "messages")
        if not isinstance(items, list) or len(items) != 1:
            raise ZapError("zap api invalid page")
        rec = self._parse(items[0])
        if rec.problem is None and rec.msg_id <= self._last_id:
            rec = _Record(rec.msg_id, rec.proxied, problem="message order")  # п. 2
        if rec.problem is not None:
            self._problems.append(rec.problem)
        self._last_id = max(self._last_id, rec.msg_id)
        self._records.append(rec)

    def _parse(self, msg: Any) -> _Record:
        if not isinstance(msg, dict) or set(msg) != MESSAGE_KEYS:
            return _Record(0, False, problem="message keys")  # п. 1
        msg_id, kind = msg["id"], msg["type"]
        if not isinstance(msg_id, str) or not ID_RE.fullmatch(msg_id):
            return _Record(0, False, problem="message id")
        if kind not in (MESSAGE_TYPE_PROXIED, MESSAGE_TYPE_SERVICE):
            return _Record(int(msg_id), False, problem="message type")  # п. 3
        texts = [msg[k] for k in ("requestHeader", "responseHeader", "requestBody", "responseBody")]
        if not all(isinstance(t, str) for t in texts) or not isinstance(msg["rtt"], str):
            return _Record(int(msg_id), False, problem="message fields")
        req, res = _header(texts[0]), _header(texts[1])
        line = REQUEST_LINE_RE.fullmatch(req.first)
        if line is None or req.malformed:
            return _Record(int(msg_id), False, problem="request header")
        hosts = [v for n, v, _ in req.fields if n == "host"]
        close = any(
            "close" in (t.strip(" \t").lower() for t in v.split(","))
            for n, v, _ in req.fields
            if n == "connection"
        )
        method, url, host = line.group(1), line.group(2), hosts[0] if len(hosts) == 1 else None
        if kind == MESSAGE_TYPE_SERVICE:
            service_ok = (
                method == "GET"
                and res.first == SERVICE_STATUS_LINE
                and msg["rtt"] == "0"
                and texts[2] == ""
                and texts[3] == ""
            )
            return _Record(int(msg_id), False, method, url, host, close, service_ok=service_ok)
        status = STATUS_LINE_RE.fullmatch(res.first)
        if status is None or res.malformed:
            return _Record(int(msg_id), True, problem="response header")
        code = int(status.group(1))
        rd = None
        if 300 <= code <= 399:
            locations = [(v, f) for n, v, f in res.fields if n == "location"]
            rd = classify_location(
                [v for v, _ in locations],
                any(f for _, f in locations),
                stand=self._stand,
                port=self._port,
                names=self._names,
            )
        cookies = tuple(v for n, v, _ in req.fields if n == "cookie")
        return _Record(
            int(msg_id), True, method, url, host, close, code, rd, body=texts[2], cookies=cookies
        )

    def _nodes(self, url: str) -> set[str]:
        """Узлы дерева сайта, которые порождает запись прокси (E1, E9): источник и собственные
        префиксы пути по границе сегмента."""
        if not url.startswith(self._origin + "/"):
            return set()
        parts = url[len(self._origin) + 1 :].split("/")
        return {self._origin} | {
            self._origin + "/" + "/".join(parts[:i]) for i in range(1, len(parts))
        }

    def _verify(
        self, journal: Sequence[SentRequest], templates: Sequence[str]
    ) -> tuple[tuple[StepObs, ...], dict[int, int]]:
        if self._problems:
            raise AnalysisFailedError(self._problems[0])
        proxied = [r for r in self._records if r.proxied]
        if len(proxied) != len(journal):
            raise AnalysisFailedError("unexpected proxy message")  # пп. 4, 11
        parsed = {t: parse_template(t) for t in set(templates)}
        for rec, entry in zip(proxied, journal, strict=True):
            if not self._is(rec, entry):
                raise AnalysisFailedError("proxy message mismatch")  # п. 4
            if rec.body != entry.body or rec.cookies != (
                (entry.cookie,) if entry.cookie is not None else ()
            ):
                raise AnalysisFailedError("proxy message content")  # T-030 §5
            matched = (
                {entry.path}
                if entry.auth
                else {t for t, s in parsed.items() if _template_matches(s, entry.path)}
            )
            if matched != {entry.template}:
                raise AnalysisFailedError("path template mismatch")
            if entry.code is not None and rec.status != entry.code:
                raise AnalysisFailedError("status mismatch")  # п. 6
        generated: set[str] = set()
        nodes: set[str] = set()
        for rec in self._records:  # п. 5
            if rec.proxied:
                generated |= self._nodes(rec.url)
            elif not rec.service_ok or rec.url not in generated or rec.url in nodes:
                raise AnalysisFailedError("service record")
            else:
                nodes.add(rec.url)
        if any(rec.status == 504 for rec in proxied):
            raise ProxyTimeoutError("proxy timeout")  # п. 7
        steps = tuple(
            StepObs(e.step, r.status or 0, r.rd) for r, e in zip(proxied, journal, strict=True)
        )  # у записи прокси без нарушений код есть всегда (строка статуса разобрана)
        return steps, {r.msg_id: e.step for r, e in zip(proxied, journal, strict=True)}

    def _pages(self, path: str, key: str, total: int) -> Iterator[Any]:
        done = 0
        while done < total:
            reply = self._api.get(
                path, {"start": str(done + 1), "count": str(PAGE_SIZE)}, budget=self._budget
            )
            items = _field(reply, key)
            if not isinstance(items, list) or not items or len(items) > PAGE_SIZE:
                raise AnalysisFailedError("zap api invalid page")
            yield from items
            done += len(items)
        if done != total:
            raise AnalysisFailedError("zap api count mismatch")

    def _alerts(self, total: int, by_id: dict[int, int]) -> tuple[FindingObs, ...]:
        """п. 9. Каждая допустимая запись ZAP после исключения False Positive — отдельная находка:
        точные повторы сохраняются (ред. 4 §2, Q19), порядок канонический."""
        found: list[FindingObs] = []
        for alert in self._pages("core/view/alerts", "alerts", total):
            ref = _field(alert, "alertRef")
            if not isinstance(ref, str) or not ALERT_REF_RE.fullmatch(ref):
                raise AnalysisFailedError("zap alert invalid")
            plugin_id = _int(_field(alert, "pluginId"))
            if ref.split("-")[0] != str(plugin_id):
                raise AnalysisFailedError("zap alert invalid")
            # ZAP-10: принадлежность записи прокси этого аудита — до фильтра ложных срабатываний.
            msg_id = _field(alert, "messageId")
            valid = isinstance(msg_id, str) and ID_RE.fullmatch(msg_id) is not None
            step = by_id.get(int(msg_id)) if valid else None
            if step is None:
                raise AnalysisFailedError("zap alert outside proxy messages")
            confidence = _field(alert, "confidence")
            if confidence == "False Positive":
                continue  # ложное срабатывание — не находка
            risk_raw = _field(alert, "risk")
            risk = RISKS.get(risk_raw) if isinstance(risk_raw, str) else None
            conf = CONFIDENCES.get(confidence) if isinstance(confidence, str) else None
            if risk is None or conf is None:
                raise AnalysisFailedError("zap alert invalid")
            cwe_raw = _field(alert, "cweid")
            if not isinstance(cwe_raw, str) or not CWE_RE.fullmatch(cwe_raw):
                raise AnalysisFailedError("zap alert invalid")
            cwe = int(cwe_raw) if int(cwe_raw) > 0 else None
            found.append(FindingObs(ref, plugin_id, risk, conf, cwe, step))
        if len(found) > MAX_FINDINGS:
            raise LimitExceededError("too many findings")
        return tuple(sorted(found, key=_finding_order))
