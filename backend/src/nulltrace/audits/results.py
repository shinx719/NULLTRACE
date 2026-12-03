"""Чтение сохранённых результатов аудита (T-016): endpoints, находки, сводка.

Результаты возвращаются только для аудита в состоянии COMPLETED: наблюдения записываются в той же
транзакции, что переход в COMPLETED, поэтому частичных данных незавершённого аудита нет. Для
другого состояния — `RESULTS_NOT_AVAILABLE` (409).

Аудиты, завершённые до T-016 (`normalization_version IS NULL`), читаются как есть: у их находок
нет строк `finding_occurrence`, наблюдаемый код — код основного endpoint. Задним числом они не
изменяются.
"""

from __future__ import annotations

import uuid
from collections import defaultdict
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from nulltrace.analysis.normalization import aggregate_endpoints, endpoint_order
from nulltrace.analysis.results import ResultSummary, select_findings, summarize
from nulltrace.analysis.schemas import EndpointSummary, FindingView
from nulltrace.audits.executor import ObservedEndpoint
from nulltrace.audits.service import Page
from nulltrace.core.errors import AppError, ErrorCode
from nulltrace.db.engine import session_scope
from nulltrace.db.models import (
    Audit,
    AuditStatus,
    Confidence,
    Endpoint,
    Finding,
    FindingOccurrence,
    Severity,
)


@dataclass(frozen=True, slots=True)
class AuditResults:
    audit: Audit
    endpoints: list[ObservedEndpoint]
    findings: list[FindingView]


class ResultsService:
    def __init__(self, factory: sessionmaker[Session]) -> None:
        self._factory = factory

    def _load(self, audit_id: uuid.UUID) -> AuditResults:
        with session_scope(self._factory) as s:
            audit = s.get(Audit, audit_id)
            if audit is None:
                raise AppError(ErrorCode.NOT_FOUND)
            if audit.status is not AuditStatus.COMPLETED:
                raise AppError(ErrorCode.RESULTS_NOT_AVAILABLE)
            rows = s.scalars(select(Endpoint).where(Endpoint.audit_id == audit_id)).all()
            by_id = {r.id: ObservedEndpoint(r.method, r.path, r.status_code) for r in rows}
            occurrences: dict[uuid.UUID, list[FindingOccurrence]] = defaultdict(list)
            for row in s.scalars(
                select(FindingOccurrence).where(FindingOccurrence.audit_id == audit_id)
            ):
                occurrences[row.finding_id].append(row)
            findings: list[FindingView] = []
            for f in s.scalars(select(Finding).where(Finding.audit_id == audit_id)):
                if f.endpoint_id is None or f.endpoint_id not in by_id:
                    raise AppError(ErrorCode.INTERNAL_ERROR)  # нарушена целостность данных
                endpoint = by_id[f.endpoint_id]
                occ = occurrences.get(f.id, [])
                if occ:
                    statuses = tuple(sorted({by_id[o.endpoint_id].status for o in occ}))
                    consistent = len({(o.severity, o.confidence, o.cwe_id) for o in occ}) == 1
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
            endpoints = sorted(by_id.values(), key=endpoint_order)
            return AuditResults(audit, endpoints, findings)

    def endpoints(
        self, audit_id: uuid.UUID, limit: int, offset: int
    ) -> tuple[Page[EndpointSummary], int]:
        """Уникальные endpoints (метод + путь) и число HTTP-наблюдений."""
        results = self._load(audit_id)
        unique = aggregate_endpoints(results.endpoints)
        page = Page(list(unique[offset : offset + limit]), len(unique), limit, offset)
        return page, len(results.endpoints)

    def findings(
        self,
        audit_id: uuid.UUID,
        limit: int,
        offset: int,
        severities: frozenset[Severity] | None = None,
        confidences: frozenset[Confidence] | None = None,
    ) -> Page[FindingView]:
        results = self._load(audit_id)
        selected = select_findings(results.findings, severities, confidences)
        return Page(selected[offset : offset + limit], len(selected), limit, offset)

    def summary(self, audit_id: uuid.UUID) -> tuple[Audit, ResultSummary]:
        results = self._load(audit_id)
        return results.audit, summarize(results.endpoints, results.findings)
