"""Версионируемые детерминированные сценарии учебных профилей (T-014).

Сценарий — фиксированный список шагов: метод, путь в пределах профиля, ожидаемый код ответа.
Адрес учебного приложения задаётся конфигурацией исполнителя, а не заданием, поэтому выйти
за пределы профиля нельзя. Перебора адресов, активных проверок и произвольных URL нет.

Каждый прогон использует новое хранилище cookies; GRAY_BOX завершает сессию (`POST /logout`)
и проверяет, что закрытая область снова недоступна. Состояние одного прогона на следующий не влияет.
"""

from __future__ import annotations

import contextlib
import threading
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from http.cookiejar import CookieJar

STEP_TIMEOUT_S = 5.0


@dataclass(frozen=True, slots=True)
class Step:
    method: str
    path: str
    expect: int
    login: bool = False  # тело запроса — учётные данные лаборатории (только GRAY_BOX)


@dataclass(frozen=True, slots=True)
class Scenario:
    profile_id: str
    version: str
    black_box: tuple[Step, ...]
    gray_box: tuple[Step, ...]

    def steps(self, mode: str) -> tuple[Step, ...]:
        return self.gray_box if mode == "GRAY_BOX" else self.black_box


_PUBLIC = (
    Step("GET", "/", 200),
    Step("GET", "/about", 200),
    Step("GET", "/services", 200),
    Step("GET", "/login", 200),
)
_PRIVATE_DENIED = (
    Step("GET", "/account", 401),
    Step("GET", "/account/profile", 401),
    Step("GET", "/account/documents", 401),
    Step("GET", "/account/stats", 401),
)

TRAINING_LAB_V1 = Scenario(
    profile_id="training-lab-v1",
    version="training-lab-v1/scenario-1",
    black_box=_PUBLIC + _PRIVATE_DENIED,
    gray_box=(
        *_PUBLIC,
        Step("POST", "/login", 303, login=True),
        Step("GET", "/account", 200),
        Step("GET", "/account/profile", 200),
        Step("GET", "/account/documents", 200),
        Step("GET", "/account/documents/doc-001", 200),
        Step("GET", "/account/stats", 200),
        Step("POST", "/logout", 303),
        Step("GET", "/account", 401),
    ),
)

SCENARIOS: dict[str, Scenario] = {TRAINING_LAB_V1.profile_id: TRAINING_LAB_V1}


@dataclass(frozen=True, slots=True)
class ScenarioOutcome:
    outcome: str  # COMPLETED | FAILED | STOPPED
    error_code: str | None
    steps_total: int
    steps_passed: int


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: object, **kwargs: object) -> None:
        return None  # коды 3xx проверяются как есть


HttpCall = Callable[[str, str, bytes | None], int]


def make_http(base_url: str, proxy_url: str | None = None) -> HttpCall:
    """HTTP-клиент одного прогона: новые cookies, без редиректов, с тайм-аутом.

    `proxy_url` — прокси ZAP из конфигурации исполнителя (T-015); без него системные прокси не
    используются.
    """
    proxies = {"http": proxy_url} if proxy_url else {}
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler(proxies),
        urllib.request.HTTPCookieProcessor(CookieJar()),
        _NoRedirect(),
    )

    def call(method: str, path: str, body: bytes | None) -> int:
        if not path.startswith("/") or "//" in path:
            raise ValueError("path outside profile")
        req = urllib.request.Request(base_url + path, data=body, method=method)  # noqa: S310
        if body is not None:
            req.add_header("Content-Type", "application/x-www-form-urlencoded")
        try:
            with opener.open(req, timeout=STEP_TIMEOUT_S) as resp:
                status: int = resp.status
                resp.read(65536)
                return status
        except urllib.error.HTTPError as exc:
            exc.read(65536)
            code: int = exc.code
            exc.close()
            return code

    return call


def run_scenario(
    scenario: Scenario,
    mode: str,
    http: HttpCall,
    credentials: tuple[str, str] | None,
    stop: threading.Event,
    step_delay_s: float = 0.0,
) -> ScenarioOutcome:
    """Выполнить шаги по порядку.

    `step_delay_s` — пауза перед каждым шагом (прерывается остановкой); задаётся конфигурацией
    исполнителя, а не заданием.
    """
    steps = scenario.steps(mode)
    session = {"open": False}
    try:
        return _run_steps(steps, http, credentials, stop, step_delay_s, session)
    finally:
        if session["open"]:
            # Остановка или ошибка GRAY_BOX после входа: учебная сессия закрывается на сервере,
            # чтобы состояние прогона не влияло на следующий (лучшая попытка, с тайм-аутом).
            with contextlib.suppress(OSError):
                http("POST", "/logout", b"")


def _run_steps(
    steps: tuple[Step, ...],
    http: HttpCall,
    credentials: tuple[str, str] | None,
    stop: threading.Event,
    step_delay_s: float,
    session: dict[str, bool],
) -> ScenarioOutcome:
    passed = 0
    for step in steps:
        if stop.is_set() or (step_delay_s > 0 and stop.wait(step_delay_s)):
            return ScenarioOutcome("STOPPED", None, len(steps), passed)
        body: bytes | None = None
        if step.login:
            if credentials is None:
                return ScenarioOutcome("FAILED", "CREDENTIALS_UNAVAILABLE", len(steps), passed)
            body = urllib.parse.urlencode(
                {"username": credentials[0], "password": credentials[1]}
            ).encode()
        elif step.method == "POST":
            body = b""
        try:
            status = http(step.method, step.path, body)
        except OSError:
            return ScenarioOutcome("FAILED", "LAB_TARGET_UNREACHABLE", len(steps), passed)
        if status != step.expect:
            return ScenarioOutcome("FAILED", "SCENARIO_FAILED", len(steps), passed)
        if step.login:
            session["open"] = True
        elif step.method == "POST" and step.path == "/logout":
            session["open"] = False
        passed += 1
    if stop.is_set():
        return ScenarioOutcome("STOPPED", None, len(steps), passed)
    return ScenarioOutcome("COMPLETED", None, len(steps), passed)
