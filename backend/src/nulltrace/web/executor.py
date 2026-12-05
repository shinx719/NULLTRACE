"""Контракт веб-исполнителя в backend (T-026; архитектура v0.2.0 §4.5, §5, §7).

Реальный веб-исполнитель, протокол сокета v2, `area_attestation` и `ExecutorRouter` — T-027. Здесь —
только контракт, исполнитель «недоступен» по умолчанию и точка подключения тестового исполнителя.
План веб-аудита никогда не передаётся лабораторному исполнителю: веб-задание `WebExecutionJob` —
отдельный тип, и backend запускает его только через `WebAuditExecutor`.

- `admit(request)` — допуск ревизии исполнителем при утверждении (`DRAFT → APPROVED`): исполнитель
  сверяет стенд, digest своего манифеста и маршруты. Отказ или недоступность — ревизия в DRAFT.
- `execute(job, stop)` — как у `AuditExecutor`: возврат — подтверждение остановки.
- Задание содержит только шаблоны путей и `route_id`; источник, значения параметров и секреты
  исполнитель берёт из своего манифеста и слотов (T-027/T-030).
"""

from __future__ import annotations

import threading
import uuid
from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from nulltrace.audits.executor import ExecutionResult
from nulltrace.db.models import AuditMode, PlanStepRole


@dataclass(frozen=True, slots=True)
class WebJobStep:
    ordinal: int
    role: PlanStepRole
    route_id: str | None
    method: str
    path_template: str
    expected_status: int | None


@dataclass(frozen=True, slots=True)
class WebExecutionJob:
    audit_id: uuid.UUID
    mode: AuditMode
    stand_id: str
    manifest_digest: str
    plan_digest: str
    policy_version: str
    steps: tuple[WebJobStep, ...]
    secret_slot: str | None  # только GRAY_BOX


@dataclass(frozen=True, slots=True)
class AdmitRequest:
    stand_id: str
    manifest_digest: str
    route_ids: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class AdmitResult:
    admitted: bool
    reason: str | None = None  # машиночитаемая причина отказа из закрытого перечня исполнителя


@runtime_checkable
class WebAuditExecutor(Protocol):
    @property
    def engine_version(self) -> str: ...

    @property
    def stop_grace_s(self) -> float: ...

    def available(self) -> bool: ...

    def admit(self, request: AdmitRequest) -> AdmitResult: ...

    def execute(self, job: WebExecutionJob, stop: threading.Event) -> ExecutionResult: ...

    def confirm_not_running(self, audit_id: uuid.UUID) -> bool: ...


class UnavailableWebExecutor:
    """Веб-исполнитель по умолчанию до T-027: допуск и запуск отклоняются (503)."""

    @property
    def engine_version(self) -> str:
        return "unavailable"

    @property
    def stop_grace_s(self) -> float:
        return 1.0

    def available(self) -> bool:
        return False

    def admit(self, request: AdmitRequest) -> AdmitResult:
        return AdmitResult(admitted=False, reason="EXECUTOR_UNAVAILABLE")

    def execute(self, job: WebExecutionJob, stop: threading.Event) -> ExecutionResult:
        raise RuntimeError("web executor is not available")

    def confirm_not_running(self, audit_id: uuid.UUID) -> bool:
        return True
