"""Контракт веб-исполнителя в backend (T-026; архитектура v0.2.0 §4.5, §5, §7).

Реализация протокола сокета v2 — `nulltrace.web.socket_executor` (T-027), выбор исполнителя по
режиму — `nulltrace.audits.router`. Здесь — контракт и исполнитель «недоступен» по умолчанию.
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
from nulltrace.core.errors import AppError
from nulltrace.db.models import AuditMode, PlanStepRole
from nulltrace.web.manifest import StandManifest
from nulltrace.web.plan import PlannedStep, build_plan, plan_digest, resolve_routes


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


def _planned(steps: tuple[WebJobStep, ...]) -> tuple[PlannedStep, ...]:
    return tuple(
        PlannedStep(s.ordinal, s.role, s.route_id, s.method, s.path_template, s.expected_status)
        for s in steps
    )


def plan_digest_of_job(job: WebExecutionJob) -> str:
    """Digest плана, пересчитанный только из полей задания (`nulltrace-plan/1`)."""
    return plan_digest(
        mode=job.mode.value,
        stand_id=job.stand_id,
        manifest_digest=job.manifest_digest,
        policy_version=job.policy_version,
        secret_slot=job.secret_slot,
        steps=_planned(job.steps),
    )


def verify_job_against_manifest(job: WebExecutionJob, manifest: StandManifest) -> bool:
    """Независимая проверка задания исполнителем по **своему** манифесту (для T-027).

    План перестраивается из манифеста исполнителя, режима, политики и `route_id` шагов задания;
    совпасть должны стенд, digest манифеста, все шаги и `plan_digest`. Полученный digest не
    копируется: он сравнивается с пересчитанным.
    """
    if job.stand_id != manifest.stand_id or job.manifest_digest != manifest.digest:
        return False
    route_ids = [s.route_id for s in job.steps if s.role is PlanStepRole.ROUTE and s.route_id]
    try:
        rebuilt = build_plan(
            manifest=manifest,
            mode=job.mode,
            routes=resolve_routes(manifest, route_ids),
            policy_version=job.policy_version,
        )
    except AppError:
        return False
    return (
        rebuilt.steps == _planned(job.steps)
        and rebuilt.plan_digest == job.plan_digest
        and plan_digest_of_job(job) == job.plan_digest
    )


@dataclass(frozen=True, slots=True)
class AdmitRequest:
    revision_id: uuid.UUID  # субъект билета `admit` (контракт T-027 §11.2)
    stand_id: str
    manifest_digest: str
    policy_version: str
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

    def confirm_not_running(
        self, audit_id: uuid.UUID, stand_id: str, *, revoked: bool = False
    ) -> bool:
        """Подтверждение остановки задания на стенде аудита (`stand_id` цели): ответ исполнителя
        другого стенда (другой области) подтверждением не является (T-027 §11.1). `revoked` —
        область аудита отозвана (T-030 §4)."""
        ...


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

    def confirm_not_running(
        self, audit_id: uuid.UUID, stand_id: str, *, revoked: bool = False
    ) -> bool:
        # Недоступность — не доказательство остановки (ревью T-026 #1, M2): неизвестное
        # RUNNING-веб-задание остаётся RUNNING, глобальная блокировка сохраняется.
        return False
