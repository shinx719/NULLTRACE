"""Сервис сравнений (T-017, D-021): загрузка снимков, проверка совместимости, хранение Comparison.

Сравнение работает только на сохранённых нормализованных результатах завершённых аудитов: ZAP и
лаборатория не вызываются, новый аудит не запускается.

Хранится только запись `Comparison` (пара аудитов, `algorithm_version`, время). Оба аудита
завершены и неизменяемы, поэтому результат детерминированно вычисляется при чтении текущим
алгоритмом — только если `algorithm_version` совпадает с ним; иначе 409
`COMPARISON_VERSION_UNSUPPORTED` (не пересчитывать молча). Повторное создание той же направленной
пары с той же версией возвращает существующее сравнение; конкурентные дубликаты исключает
уникальный индекс (миграция 0003).
"""

from __future__ import annotations

import threading
import uuid
from collections import OrderedDict, defaultdict
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, aliased, sessionmaker

from nulltrace.analysis.comparison_schemas import (
    ALGORITHM_BY_TYPE,
    AuditMeta,
    AuditSnapshot,
    ComparisonResult,
    FindingSnapshot,
    Variant,
    WebScope,
)
from nulltrace.analysis.differential import SnapshotError, compare, compare_web, incompatibility
from nulltrace.audits.executor import ObservedEndpoint
from nulltrace.audits.results import AuditResults, ResultsService, read_web_scope
from nulltrace.audits.service import Page
from nulltrace.audits.web_records import reject_web_as_lab
from nulltrace.core.errors import AppError, ErrorCode
from nulltrace.db.engine import session_scope
from nulltrace.db.models import (
    Audit,
    AuditStatus,
    Comparison,
    Endpoint,
    Finding,
    FindingOccurrence,
    Target,
    TargetType,
)

# Результатов сравнения учебных аудитов в памяти (аудиты неизменяемы). Веб-сравнения не кэшируются:
# кэш обошёл бы сверку записей при чтении (T-035).
CACHE_SIZE = 8

type WebSides = tuple[AuditResults, AuditResults]  # baseline, candidate


@dataclass(frozen=True, slots=True)
class LoadedComparison:
    record: ComparisonRecord
    result: ComparisonResult
    web: WebSides | None  # стороны веб-сравнения, прочитанные той же транзакцией


@dataclass(frozen=True, slots=True)
class ComparisonRecord:
    id: uuid.UUID
    algorithm_version: str
    created_at: datetime
    target_id: uuid.UUID
    baseline: AuditMeta
    candidate: AuditMeta


def audit_meta(audit: Audit, target: Target, web: WebScope | None) -> AuditMeta:
    return AuditMeta(
        id=audit.id,
        target_id=audit.target_id,
        mode=audit.mode,
        status=audit.status,
        engine_version=audit.engine_version,
        scenario_version=audit.scenario_version,
        normalization_version=audit.normalization_version,
        target_type=target.target_type,
        web=web,
        session_state=audit.session_state,
    )


def _meta(s: Session, audit: Audit) -> AuditMeta:
    target = s.get(Target, audit.target_id)
    if target is None:  # pragma: no cover - FK RESTRICT
        raise AppError(ErrorCode.INTERNAL_ERROR)
    return audit_meta(audit, target, read_web_scope(s, audit.id))


def _record(s: Session, c: Comparison, baseline: Audit, candidate: Audit) -> ComparisonRecord:
    return ComparisonRecord(
        id=c.id,
        algorithm_version=c.algorithm_version,
        created_at=c.created_at,
        target_id=baseline.target_id,
        baseline=_meta(s, baseline),
        candidate=_meta(s, candidate),
    )


def _sides(s: Session, c: Comparison) -> tuple[Audit, Audit]:
    baseline, candidate = s.get(Audit, c.baseline_audit_id), s.get(Audit, c.candidate_audit_id)
    if baseline is None or candidate is None:  # pragma: no cover - FK RESTRICT
        raise AppError(ErrorCode.INTERNAL_ERROR)
    return baseline, candidate


def check_comparable(baseline: AuditMeta, candidate: AuditMeta) -> None:
    """Статус, затем совместимость. Несовместимые версии молча не сравниваются."""
    if (
        baseline.status is not AuditStatus.COMPLETED
        or candidate.status is not AuditStatus.COMPLETED
    ):
        raise AppError(ErrorCode.RESULTS_NOT_AVAILABLE)
    reasons = incompatibility(baseline, candidate)
    if reasons:
        raise AppError(ErrorCode.AUDITS_INCOMPATIBLE, tuple(r.value for r in reasons))


def load_snapshot(s: Session, audit_id: uuid.UUID) -> AuditSnapshot:
    """Сохранённые нормализованные результаты аудита (без идентификаторов строк и времени)."""
    rows = s.scalars(select(Endpoint).where(Endpoint.audit_id == audit_id)).all()
    by_id = {r.id: ObservedEndpoint(r.method, r.path, r.status_code) for r in rows}
    variants: dict[uuid.UUID, set[Variant]] = defaultdict(set)
    for o in s.scalars(select(FindingOccurrence).where(FindingOccurrence.audit_id == audit_id)):
        endpoint = by_id.get(o.endpoint_id)
        if endpoint is None:
            raise AppError(ErrorCode.INTERNAL_ERROR)  # нарушена целостность
        variants[o.finding_id].add(Variant(endpoint.status, o.severity, o.confidence, o.cwe_id))
    findings: list[FindingSnapshot] = []
    for f in s.scalars(select(Finding).where(Finding.audit_id == audit_id)):
        if f.endpoint_id is None or f.endpoint_id not in by_id or not variants.get(f.id):
            raise AppError(ErrorCode.INTERNAL_ERROR)  # нормализованная находка без вариантов
        findings.append(
            FindingSnapshot(
                fingerprint=f.fingerprint,
                engine=f.engine,
                rule_id=f.rule_id,
                title=f.title,
                severity=f.severity,
                confidence=f.confidence,
                cwe_id=f.cwe_id,
                endpoint=by_id[f.endpoint_id],
                variants=frozenset(variants[f.id]),
            )
        )
    return AuditSnapshot(tuple(by_id.values()), tuple(findings))


def web_snapshot(r: AuditResults) -> AuditSnapshot:
    """Сверенные результаты веб-аудита (T-035) с ролями шагов."""
    return AuditSnapshot(
        tuple(r.endpoints),
        tuple(
            FindingSnapshot(
                fingerprint=f.fingerprint,
                engine=f.engine,
                rule_id=f.rule_id,
                title=f.title,
                severity=f.severity,
                confidence=f.confidence,
                cwe_id=f.cwe_id,
                endpoint=f.endpoint,
                variants=frozenset(r.variants[f.id]),
            )
            for f in r.findings
        ),
    )


def _load_web(s: Session, baseline: Audit, candidate: Audit) -> WebSides | None:
    """Сверенные результаты сторон, если обе — завершённые веб-аудиты; иначе решает
    `check_comparable`. Сверка — до проверки совместимости: повреждённый план не должен выглядеть
    как другое покрытие."""
    web = True
    for audit in (baseline, candidate):
        target = s.get(Target, audit.target_id)
        if target is None or target.target_type is not TargetType.WEB_APPLICATION:
            reject_web_as_lab(s, audit)
            web = False
        elif audit.status is not AuditStatus.COMPLETED:
            web = False
    if not web:
        return None
    return ResultsService.load_in(s, baseline.id), ResultsService.load_in(s, candidate.id)


class ComparisonService:
    def __init__(self, factory: sessionmaker[Session]) -> None:
        self._factory = factory
        self._cache: OrderedDict[uuid.UUID, ComparisonResult] = OrderedDict()
        self._lock = threading.Lock()

    # --- создание ------------------------------------------------------------------------------

    def create(
        self, baseline_id: uuid.UUID, candidate_id: uuid.UUID
    ) -> tuple[ComparisonRecord, bool]:
        """Создать сравнение или вернуть существующее для той же пары и версии.

        Возвращает (запись, создано ли новое).
        """
        if baseline_id == candidate_id:
            raise AppError(ErrorCode.VALIDATION_ERROR)
        with session_scope(self._factory) as s:
            baseline, candidate = s.get(Audit, baseline_id), s.get(Audit, candidate_id)
            if baseline is None or candidate is None:
                raise AppError(ErrorCode.NOT_FOUND)
            _load_web(s, baseline, candidate)  # запись не создаётся по повреждённым данным
            meta = _meta(s, baseline)
            check_comparable(meta, _meta(s, candidate))
        algorithm = ALGORITHM_BY_TYPE[meta.target_type]
        existing = self._find(baseline_id, candidate_id, algorithm)
        if existing is not None:
            return existing, False
        try:
            with session_scope(self._factory) as s:
                s.add(
                    Comparison(
                        baseline_audit_id=baseline_id,
                        candidate_audit_id=candidate_id,
                        algorithm_version=algorithm,
                    )
                )
        except IntegrityError:
            pass  # конкурентное создание той же пары: вернуть запись победителя
        else:
            created = self._find(baseline_id, candidate_id, algorithm)
            if created is None:  # pragma: no cover - запись только что зафиксирована
                raise AppError(ErrorCode.INTERNAL_ERROR)
            return created, True
        existing = self._find(baseline_id, candidate_id, algorithm)
        if existing is None:  # IntegrityError не из-за дубликата
            raise AppError(ErrorCode.INTERNAL_ERROR)
        return existing, False

    def _find(
        self, baseline_id: uuid.UUID, candidate_id: uuid.UUID, algorithm: str
    ) -> ComparisonRecord | None:
        with session_scope(self._factory) as s:
            c = s.scalar(
                select(Comparison).where(
                    Comparison.baseline_audit_id == baseline_id,
                    Comparison.candidate_audit_id == candidate_id,
                    Comparison.algorithm_version == algorithm,
                )
            )
            return None if c is None else self._to_record(s, c)

    @staticmethod
    def _to_record(s: Session, c: Comparison) -> ComparisonRecord:
        return _record(s, c, *_sides(s, c))

    # --- чтение --------------------------------------------------------------------------------

    def get(self, comparison_id: uuid.UUID) -> tuple[ComparisonRecord, ComparisonResult]:
        loaded = self.load(comparison_id)
        return loaded.record, loaded.result

    def load(self, comparison_id: uuid.UUID) -> LoadedComparison:
        with session_scope(self._factory) as s:
            c = s.get(Comparison, comparison_id)
            if c is None:
                raise AppError(ErrorCode.NOT_FOUND)
            web = _load_web(s, *_sides(s, c))
            record = self._to_record(s, c)
            if record.algorithm_version != ALGORITHM_BY_TYPE[record.baseline.target_type]:
                raise AppError(ErrorCode.COMPARISON_VERSION_UNSUPPORTED)
            # Защита в глубину: аудиты неизменяемы, но совместимость проверяется и при чтении.
            check_comparable(record.baseline, record.candidate)
            try:
                if web is not None:
                    result = compare_web(web_snapshot(web[0]), web_snapshot(web[1]))
                    return LoadedComparison(record, result, web)
                with self._lock:
                    cached = self._cache.get(comparison_id)
                    if cached is not None:
                        self._cache.move_to_end(comparison_id)
                        return LoadedComparison(record, cached, None)
                result = compare(
                    load_snapshot(s, record.baseline.id), load_snapshot(s, record.candidate.id)
                )
            except SnapshotError:
                raise AppError(ErrorCode.INTERNAL_ERROR) from None
        with self._lock:
            self._cache[comparison_id] = result
            while len(self._cache) > CACHE_SIZE:
                self._cache.popitem(last=False)
        return LoadedComparison(record, result, None)

    def list(
        self,
        limit: int,
        offset: int,
        audit_id: uuid.UUID | None = None,
        target_id: uuid.UUID | None = None,
    ) -> Page[ComparisonRecord]:
        """Сравнения: новые сначала (created_at ↓, id ↓). Фильтры: аудит (в любой роли), цель."""
        base = aliased(Audit)
        query = select(Comparison).join(base, base.id == Comparison.baseline_audit_id)
        if audit_id is not None:
            query = query.where(
                or_(
                    Comparison.baseline_audit_id == audit_id,
                    Comparison.candidate_audit_id == audit_id,
                )
            )
        if target_id is not None:
            query = query.where(base.target_id == target_id)
        with session_scope(self._factory) as s:
            total = s.scalar(select(func.count()).select_from(query.subquery())) or 0
            rows = s.scalars(
                query.order_by(Comparison.created_at.desc(), Comparison.id.desc())
                .limit(limit)
                .offset(offset)
            ).all()
            return Page([self._to_record(s, c) for c in rows], total, limit, offset)
