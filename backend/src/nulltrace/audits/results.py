"""Чтение сохранённых результатов аудита (T-016): endpoints, находки, сводка.

Результаты возвращаются только для аудита в состоянии COMPLETED: наблюдения записываются в той же
транзакции, что переход в COMPLETED, поэтому частичных данных незавершённого аудита нет. Для
другого состояния — `RESULTS_NOT_AVAILABLE` (409).

Аудиты, завершённые до T-016 (`normalization_version IS NULL`), читаются как есть: у их находок
нет строк `finding_occurrence`, наблюдаемый код — код основного endpoint. Задним числом они не
изменяются.

Веб-аудит (T-029): наблюдения endpoint связаны с шагами плана, а digest сохранённого снимка
пересчитывается при чтении. Нет снимка, есть не все шаги или digest не совпал — целостность
нарушена, результаты не выдаются (`INTERNAL_ERROR`).

Маршруты и служебные действия (T-031): находка, наблюдавшаяся хотя бы на одном шаге `ROUTE`, —
находка маршрута, и её варианты — только с шагов `ROUTE`; остальные находки веб-аудита — служебные
(`AUTH_*`). Списки и сводка по умолчанию — по маршрутам, служебная группа выдаётся отдельно.
"""

from __future__ import annotations

import uuid
from collections import defaultdict
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from nulltrace.analysis.comparison_schemas import Variant, WebScope, variant_order
from nulltrace.analysis.normalization import aggregate_endpoints, endpoint_order
from nulltrace.analysis.results import ResultSummary, is_service, select_findings, summarize
from nulltrace.analysis.schemas import EndpointSummary, FindingView
from nulltrace.analysis.web_normalization import plan_format, snapshot_digest
from nulltrace.audits.executor import ObservedEndpoint, StepEndpoint, WebSnapshot
from nulltrace.audits.service import Page
from nulltrace.core.errors import AppError, ErrorCode
from nulltrace.db.engine import session_scope
from nulltrace.db.models import (
    Audit,
    AuditPlan,
    AuditPlanStep,
    AuditStatus,
    Confidence,
    Endpoint,
    Finding,
    FindingOccurrence,
    ScopePolicyRevision,
    ScopeStatus,
    Severity,
    Target,
    WebObservationSnapshot,
    WebStepObservation,
)


@dataclass(frozen=True, slots=True)
class AuditResults:
    audit: Audit
    target: Target
    endpoints: list[ObservedEndpoint]
    findings: list[FindingView]
    # Уникальные варианты наблюдения по id находки (T-016); пусто для аудитов до T-016.
    variants: dict[str, tuple[Variant, ...]]


def read_web_scope(s: Session, audit_id: uuid.UUID) -> WebScope | None:
    """Контекст веб-аудита; None — у аудита нет плана (учебная цель)."""
    plan = s.get(AuditPlan, audit_id)
    if plan is None:
        return None
    revision = s.get(ScopePolicyRevision, plan.revision_id)
    if revision is None:  # pragma: no cover - FK RESTRICT
        raise AppError(ErrorCode.INTERNAL_ERROR)
    return WebScope(
        revision_no=revision.revision_no,
        manifest_digest=plan.manifest_digest,
        policy_version=plan.policy_version,
        route_set_digest=plan.route_set_digest,
        plan_digest=plan.plan_digest,
        auth_context_digest=plan.auth_context_digest,
        revoked=revision.status is ScopeStatus.REVOKED,
    )


def _web_endpoints(
    s: Session, plan: AuditPlan, rows: dict[uuid.UUID, ObservedEndpoint]
) -> dict[uuid.UUID, ObservedEndpoint]:
    """Наблюдения веб-аудита с шагами плана; снимок и полнота проверяются."""
    saved = s.get(WebObservationSnapshot, plan.audit_id)
    if saved is None:
        raise AppError(ErrorCode.INTERNAL_ERROR)
    snapshot = WebSnapshot(
        plan.plan_digest,
        saved.engine_version,
        saved.zap_version,
        saved.digest,
        tuple(saved.items.encode("utf-8").split(b"\n")),
        plan_format(step.role for step in plan.steps),
    )
    if snapshot_digest(plan.audit_id, snapshot) != saved.digest:
        raise AppError(ErrorCode.INTERNAL_ERROR)
    out: dict[uuid.UUID, ObservedEndpoint] = {}
    for o, step in s.execute(
        select(WebStepObservation, AuditPlanStep)
        .join(
            AuditPlanStep,
            (AuditPlanStep.audit_id == WebStepObservation.audit_id)
            & (AuditPlanStep.ordinal == WebStepObservation.ordinal),
        )
        .where(WebStepObservation.audit_id == plan.audit_id)
    ):
        e = rows[o.endpoint_id]
        out[o.endpoint_id] = StepEndpoint(
            e.method, e.path, e.status, step.ordinal, step.role, o.redirect_scope
        )
    if out.keys() != rows.keys() or len(out) != len(plan.steps):
        raise AppError(ErrorCode.INTERNAL_ERROR)
    return out


class ResultsService:
    def __init__(self, factory: sessionmaker[Session]) -> None:
        self._factory = factory

    def load(self, audit_id: uuid.UUID) -> AuditResults:
        """Все сохранённые результаты завершённого аудита (используется и отчётами, и сравнением
        веб-аудитов)."""
        with session_scope(self._factory) as s:
            audit = s.get(Audit, audit_id)
            if audit is None:
                raise AppError(ErrorCode.NOT_FOUND)
            target = s.get(Target, audit.target_id)
            if target is None:  # pragma: no cover - FK RESTRICT
                raise AppError(ErrorCode.INTERNAL_ERROR)
            if audit.status is not AuditStatus.COMPLETED:
                raise AppError(ErrorCode.RESULTS_NOT_AVAILABLE)
            rows = s.scalars(select(Endpoint).where(Endpoint.audit_id == audit_id)).all()
            by_id: dict[uuid.UUID, ObservedEndpoint] = {
                r.id: ObservedEndpoint(r.method, r.path, r.status_code) for r in rows
            }
            plan = s.get(AuditPlan, audit_id)
            if plan is not None:
                by_id = _web_endpoints(s, plan, by_id)
            occurrences: dict[uuid.UUID, list[FindingOccurrence]] = defaultdict(list)
            for row in s.scalars(
                select(FindingOccurrence).where(FindingOccurrence.audit_id == audit_id)
            ):
                occurrences[row.finding_id].append(row)
            findings: list[FindingView] = []
            variants: dict[str, tuple[Variant, ...]] = {}
            for f in s.scalars(select(Finding).where(Finding.audit_id == audit_id)):
                if f.endpoint_id is None or f.endpoint_id not in by_id:
                    raise AppError(ErrorCode.INTERNAL_ERROR)  # нарушена целостность данных
                endpoint = by_id[f.endpoint_id]
                occ = occurrences.get(f.id, [])
                if not is_service(endpoint):
                    occ = [o for o in occ if not is_service(by_id[o.endpoint_id])]
                if occ:
                    statuses = tuple(sorted({by_id[o.endpoint_id].status for o in occ}))
                    consistent = len({(o.severity, o.confidence, o.cwe_id) for o in occ}) == 1
                    variants[str(f.id)] = tuple(
                        sorted(
                            {
                                Variant(by_id[o.endpoint_id].status, o.severity, o.confidence,
                                        o.cwe_id)
                                for o in occ
                            },
                            key=variant_order,
                        )
                    )  # fmt: skip
                else:  # сохранено до T-016: одно наблюдение
                    statuses, consistent = (endpoint.status,), True
                findings.append(
                    FindingView(
                        id=str(f.id),
                        engine=f.engine,
                        rule_id=f.rule_id,
                        title=f.title,
                        severity=f.severity,
                        confidence=f.confidence,
                        cwe_id=f.cwe_id,
                        remediation=f.remediation,
                        fingerprint=f.fingerprint,
                        endpoint=endpoint,
                        observed_statuses=statuses,
                        occurrences=max(len(occ), 1),
                        attributes_consistent=consistent,
                    )
                )
            s.expunge(audit)
            s.expunge(target)
            endpoints = sorted(by_id.values(), key=endpoint_order)
            return AuditResults(audit, target, endpoints, findings, variants)

    def endpoints(
        self, audit_id: uuid.UUID, limit: int, offset: int, service: bool = False
    ) -> tuple[Page[EndpointSummary], int]:
        """Уникальные endpoints (метод + путь) и число HTTP-наблюдений; `service` — служебные
        действия аутентификации вместо маршрутов."""
        observed = [e for e in self.load(audit_id).endpoints if is_service(e) is service]
        unique = aggregate_endpoints(observed)
        page = Page(list(unique[offset : offset + limit]), len(unique), limit, offset)
        return page, len(observed)

    def findings(
        self,
        audit_id: uuid.UUID,
        limit: int,
        offset: int,
        severities: frozenset[Severity] | None = None,
        confidences: frozenset[Confidence] | None = None,
        service: bool = False,
    ) -> Page[FindingView]:
        found = [f for f in self.load(audit_id).findings if is_service(f.endpoint) is service]
        selected = select_findings(found, severities, confidences)
        return Page(selected[offset : offset + limit], len(selected), limit, offset)

    def summary(self, audit_id: uuid.UUID) -> tuple[Audit, ResultSummary]:
        results = self.load(audit_id)
        return results.audit, summarize(results.endpoints, results.findings)
