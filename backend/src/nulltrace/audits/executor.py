"""Контракт исполнителя аудита (D-013).

Исполнитель получает **только** задание `ExecutionJob`: идентификатор аудита, идентификатор
зарегистрированного профиля, режим и версию сценария. URL, команды, скрипты и учётные данные
в контракт не входят.

Протокол (синхронный, вызывается в рабочем потоке `AuditRunner`):

- `available()` — готов ли исполнитель принимать задания;
- `execute(job, stop)` — выполнить задание; блокирует поток до завершения. Исполнитель обязан
  периодически проверять `stop.is_set()` и при запросе остановки прекратить работу.
  **Возврат из `execute` — подтверждение остановки**: после него исполнитель не работает
  по этому заданию;
- остановка — `stop.set()` (выставляет runner при отмене или тайм-ауте); отзыв области —
  `StopSignal.revoke()`: новых запросов к стенду нет, включая выход из тестовой сессии (T-030);
- `stop_grace_s` — ограниченное время (с), за которое исполнитель обязан подтвердить остановку
  после запроса; используется при завершении приложения (shutdown);
- `confirm_not_running(audit_id)` — подтверждение, что задание аудита не выполняется
  (используется при восстановлении после перезапуска backend);
- результат — `ExecutionResult`: исход, безопасный код ошибки, фактическая версия движка и
  (T-015) наблюдения анализа `Observations` — только перечисления, идентификаторы правил, числа и
  разрешённые пути. Сырых HTTP-данных, свободного текста движка и текстов исключений нет.

Реальный исполнитель и транспорт обмена — T-014/T-015. Здесь — контракт и исполнитель
«недоступен», который используется по умолчанию.
"""

from __future__ import annotations

import enum
import threading
import uuid
from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from nulltrace_webcore import observations as obs

from nulltrace.core.errors import ErrorCode
from nulltrace.db.models import (
    AuditMode,
    Confidence,
    HttpMethod,
    PlanStepRole,
    RedirectScope,
    SessionState,
    Severity,
)


@dataclass(frozen=True, slots=True)
class ExecutionJob:
    audit_id: uuid.UUID
    lab_profile_id: str
    mode: AuditMode
    scenario_version: str


class ExecutionOutcome(enum.StrEnum):
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    STOPPED = "STOPPED"  # остановлен по запросу (отмена или тайм-аут)


@dataclass(frozen=True, slots=True, order=True)
class ObservedEndpoint:
    """Запрос сценария, наблюдавшийся движком: метод, путь (без query) и код ответа.

    Посещение не означает доступность ресурса: 401/403 — посещён, но не доступен.
    """

    method: HttpMethod
    path: str
    status: int


@dataclass(frozen=True, slots=True)
class StepEndpoint(ObservedEndpoint):
    """Наблюдение шага плана веб-аудита (T-029): `path` — шаблон маршрута, не конкретный путь.

    `ordinal` однозначно связывает наблюдение с `AuditPlanStep`, в том числе при совпадении метода и
    шаблона у шагов разных ролей.
    """

    ordinal: int
    role: PlanStepRole
    redirect: RedirectScope | None


@dataclass(frozen=True, slots=True)
class ObservedFinding:
    """Находка пассивного анализа: идентификатор правила, уровни и endpoint — без текста движка."""

    engine: str
    rule_ref: str  # alertRef ZAP: `<pluginId>` или `<pluginId>-<n>`
    plugin_id: int
    severity: Severity
    confidence: Confidence
    cwe_id: int | None
    endpoint: ObservedEndpoint


@dataclass(frozen=True, slots=True)
class Observations:
    endpoints: tuple[ObservedEndpoint, ...] = ()
    findings: tuple[ObservedFinding, ...] = ()


@dataclass(frozen=True, slots=True)
class WebSnapshot:
    """Снимок наблюдений веб-аудита, проверенный адаптером (T-028 ред. 4 §6, §8); `format` —
    `nulltrace-obs/1` у BLACK_BOX, `nulltrace-obs/2` у GRAY_BOX (T-030).

    `items` — канонические элементы (шаги, затем находки): только шаблоны, `route_id`, коды и
    перечисления. `digest` связывает их с аудитом, планом и версиями движков.
    """

    plan_digest: str
    engine_version: str
    zap_version: str
    digest: str
    items: tuple[bytes, ...]
    format: str = obs.FORMAT


@dataclass(frozen=True, slots=True)
class ExecutionResult:
    outcome: ExecutionOutcome
    engine_version: str
    error_code: ErrorCode | None = None
    # Только при COMPLETED с движком анализа; веб-исполнитель возвращает WebSnapshot (T-029).
    observations: Observations | WebSnapshot | None = None
    session_state: SessionState | None = None  # веб-аудит GRAY_BOX; None — неизвестно


@runtime_checkable
class AuditExecutor(Protocol):
    @property
    def engine_version(self) -> str: ...

    @property
    def stop_grace_s(self) -> float: ...

    def available(self) -> bool: ...

    def execute(self, job: ExecutionJob, stop: threading.Event) -> ExecutionResult: ...

    def confirm_not_running(self, audit_id: uuid.UUID) -> bool: ...


class UnavailableExecutor:
    """Исполнитель по умолчанию, пока реальный не подключён (T-014/T-015).

    Запуск отклоняется с HTTP 503 EXECUTOR_UNAVAILABLE.
    """

    @property
    def engine_version(self) -> str:
        return "unavailable"

    @property
    def stop_grace_s(self) -> float:
        return 1.0

    def available(self) -> bool:
        return False

    def execute(self, job: ExecutionJob, stop: threading.Event) -> ExecutionResult:
        raise RuntimeError("executor is not available")

    def confirm_not_running(self, audit_id: uuid.UUID) -> bool:
        # Внутри процесса заданий нет и не было: после перезапуска ничего не выполняется.
        return True
