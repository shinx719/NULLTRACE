"""Сверка производных записей веб-аудита со снимком и планом (T-035).

Источник истины — сохранённый план и снимок наблюдений. Ожидаемые данные строит тот же
нормализатор, что и при записи (`normalize_snapshot`, `nulltrace-norm/2`), и они сравниваются со
всеми строками аудита до фильтрации, пагинации и выдачи. Самим производным строкам не доверяют.

Выводится из снимка и плана и сверяется целиком (множества с кратностью и связи):
- `endpoint` + `web_step_observation` — метод, путь, код, шаг (`ordinal`, роль), `redirect_scope`;
- `finding` — fingerprint, движок, правило, название и рекомендация каталога, основной шаг и его
  severity, confidence, CWE;
- `finding_occurrence` — находка, шаг, severity, confidence, `cwe_id`, `cwe_key`, включая служебные
  наблюдения, которые выдача затем отфильтрует;
- `audit.normalization_version` и `audit.engine_version`.

План перестраивается той же функцией, что при создании аудита (`build_plan`): совпасть должны шаги
и три digest. Поэтому сверяются и поля, которых нет в снимке (`expected_status`, имя слота, стенд).
С планом сверяются его ревизия области (цель, digest манифеста, маршруты) и профиль аутентификации
(цель, digest манифеста) — те же условия, что при создании аудита. Текущий манифест и статус
`APPROVED` не требуются: аудит отозванной ревизии читается.

Метаданные хранения не выводятся из снимка и не сверяются: UUID строк (сверяются связи), время,
номер и статус ревизии, `session_state`, имя цели. Ревизии или профили с одинаковым содержанием
неразличимы: перепривязка плана между ними не обнаруживается.

Предел доказательства: digest — не подпись. Сверка обнаруживает рассогласование записей, но не
согласованную подмену плана, снимка, digest и производных строк тем, кто может писать в БД.
"""

from __future__ import annotations

import logging
import uuid
from collections import Counter
from collections.abc import Sequence

from nulltrace_webcore.manifest import AuthAction, ManifestAuth, ManifestRoute, StandManifest
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, selectinload

from nulltrace.analysis.schemas import NormalizedResult
from nulltrace.analysis.web_normalization import (
    WEB_NORMALIZATION_VERSION,
    PlanStep,
    normalize_snapshot,
    plan_format,
)
from nulltrace.audits.executor import StepEndpoint, WebSnapshot
from nulltrace.core.errors import AppError, ErrorCode
from nulltrace.db.models import (
    Audit,
    AuditMode,
    AuditPlan,
    AuthenticationProfile,
    Endpoint,
    Finding,
    FindingOccurrence,
    PlanStepRole,
    ScopePolicyRevision,
    Target,
    WebObservationSnapshot,
    WebStepObservation,
)
from nulltrace.web.plan import PlannedStep, build_plan

log = logging.getLogger(__name__)


class _MismatchError(Exception):
    """Записи не соответствуют снимку или плану. Сообщение — фиксированная причина, без данных."""


def _require(condition: bool, reason: str) -> None:
    if not condition:
        raise _MismatchError(reason)


def plan_steps(plan: AuditPlan) -> list[PlanStep]:
    """Шаги сохранённого плана для нормализатора (запись и чтение используют одно и то же)."""
    return [
        PlanStep(st.ordinal, st.role, st.route_id, st.method, st.path_template, st.expected_status)
        for st in plan.steps
    ]


def _manifest_auth(s: Session, plan: AuditPlan) -> ManifestAuth | None:
    if plan.mode is not AuditMode.GRAY_BOX:
        return None
    profile = s.get(AuthenticationProfile, plan.auth_profile_id)
    if profile is None:
        raise _MismatchError("auth profile")
    _require(
        (profile.target_id, profile.manifest_digest) == (plan.target_id, plan.manifest_digest),
        "auth profile binding",
    )
    actions = {
        st.role: AuthAction(st.method.value, st.path_template, st.expected_status)
        for st in plan.steps
        if st.expected_status is not None
    }
    return ManifestAuth(
        kind=profile.auth_kind.value,
        secret_slot=profile.secret_slot,
        login=actions[PlanStepRole.AUTH_LOGIN],
        verify=actions[PlanStepRole.AUTH_VERIFY],
        logout=actions[PlanStepRole.AUTH_LOGOUT],
        post_logout_verify=actions[PlanStepRole.AUTH_POST_LOGOUT_VERIFY],
        username_field="",  # в план и его digest не входят
        password_field="",
    )


def _check_revision(s: Session, plan: AuditPlan, routes: tuple[ManifestRoute, ...]) -> None:
    """Ревизия плана — та же область, что при создании аудита (`create_web_audit`): цель, манифест и
    маршруты. Статус не проверяется: аудит отозванной ревизии остаётся читаемым."""
    revision = s.get(
        ScopePolicyRevision, plan.revision_id, options=[selectinload(ScopePolicyRevision.routes)]
    )
    if revision is None:
        raise _MismatchError("no revision")
    _require(
        (revision.target_id, revision.manifest_digest) == (plan.target_id, plan.manifest_digest),
        "revision binding",
    )
    saved = {ManifestRoute(r.route_id, r.method.value, r.path_template) for r in revision.routes}
    _require(saved == set(routes), "revision routes")


def _check_plan(s: Session, audit: Audit, target: Target, plan: AuditPlan) -> None:
    """План перестраивается из сохранённых полей: шаги и digest обязаны совпасть."""
    _require((plan.target_id, plan.mode) == (audit.target_id, audit.mode), "plan binding")
    routes = tuple(
        ManifestRoute(st.route_id or "", st.method.value, st.path_template)
        for st in plan.steps
        if st.role is PlanStepRole.ROUTE
    )
    _check_revision(s, plan, routes)
    manifest = StandManifest(
        stand_id=target.stand_id or "",
        display_name="",  # в план и его digest не входит
        digest=plan.manifest_digest,
        routes=routes,
        auth=_manifest_auth(s, plan),
    )
    built = build_plan(
        manifest=manifest, mode=plan.mode, routes=routes, policy_version=plan.policy_version
    )
    saved = tuple(
        PlannedStep(
            st.ordinal,
            st.role,
            st.route_id,
            st.method.value,
            st.path_template,
            st.expected_status,
        )
        for st in plan.steps
    )
    _require(built.steps == saved, "plan steps")
    _require(
        (built.plan_digest, built.route_set_digest, built.auth_context_digest)
        == (plan.plan_digest, plan.route_set_digest, plan.auth_context_digest),
        "plan digest",
    )


def _expected(s: Session, audit: Audit, plan: AuditPlan) -> NormalizedResult:
    """Результат нормализации, восстановленный только из снимка и плана."""
    saved = s.get(WebObservationSnapshot, plan.audit_id)
    if saved is None:
        raise _MismatchError("no snapshot")
    _require(audit.engine_version == saved.engine_version, "engine version")
    steps = plan_steps(plan)
    snapshot = WebSnapshot(
        plan.plan_digest,
        saved.engine_version,
        saved.zap_version,
        saved.digest,
        tuple(saved.items.encode("utf-8").split(b"\n")),
        plan_format(step.role for step in steps),
    )
    return normalize_snapshot(plan.audit_id, snapshot, plan.plan_digest, steps)


def _check_endpoints(
    s: Session, plan: AuditPlan, rows: Sequence[Endpoint], expected: NormalizedResult
) -> dict[uuid.UUID, StepEndpoint]:
    roles = {st.ordinal: st.role for st in plan.steps}
    by_id = {r.id: r for r in rows}
    actual: dict[uuid.UUID, StepEndpoint] = {}
    observed = s.scalars(
        select(WebStepObservation).where(WebStepObservation.audit_id == plan.audit_id)
    ).all()
    for o in observed:
        e = by_id[o.endpoint_id]
        actual[e.id] = StepEndpoint(
            e.method, e.path, e.status_code, o.ordinal, roles[o.ordinal], o.redirect_scope
        )
    _require(len(rows) == len(observed) == len(actual), "endpoint rows")
    _require(Counter(actual.values()) == Counter(expected.endpoints), "endpoints")
    return actual


def _check_findings(
    endpoints: dict[uuid.UUID, StepEndpoint],
    findings: Sequence[Finding],
    occurrences: Sequence[FindingOccurrence],
    expected: NormalizedResult,
) -> None:
    fingerprints = {f.id: f.fingerprint for f in findings}
    _require(
        Counter(
            (
                f.fingerprint, f.engine, f.rule_id, f.title, f.remediation, f.severity,
                f.confidence, f.cwe_id, None if f.endpoint_id is None else endpoints[f.endpoint_id],
            )
            for f in findings
        )
        == Counter(
            (
                f.fingerprint, f.engine, f.rule_id, f.title, f.remediation, f.severity,
                f.confidence, f.cwe_id, f.endpoint,
            )
            for f in expected.findings
        ),
        "findings",
    )  # fmt: skip
    _require(
        Counter(
            (
                fingerprints[o.finding_id], endpoints[o.endpoint_id], o.severity, o.confidence,
                o.cwe_id, o.cwe_key,
            )
            for o in occurrences
        )
        == Counter(
            (f.fingerprint, o.endpoint, o.severity, o.confidence, o.cwe_id, o.cwe_id or 0)
            for f in expected.findings
            for o in f.occurrences
        ),
        "occurrences",
    )  # fmt: skip


def verify_web_records(
    s: Session,
    audit: Audit,
    target: Target,
    endpoints: Sequence[Endpoint],
    findings: Sequence[Finding],
    occurrences: Sequence[FindingOccurrence],
) -> tuple[AuditPlan, dict[uuid.UUID, StepEndpoint]]:
    """Сверить все прочитанные строки завершённого веб-аудита.

    Возвращает план и наблюдения шагов по id строки `endpoint` — для выдачи из тех же данных. Любое
    расхождение или неразборчивая запись — `INTERNAL_ERROR`; в журнал — только причина или тип.
    """
    try:
        plan = s.get(AuditPlan, audit.id)
        if plan is None:
            raise _MismatchError("no plan")
        _require(audit.normalization_version == WEB_NORMALIZATION_VERSION, "version")
        _check_plan(s, audit, target, plan)
        expected = _expected(s, audit, plan)
        steps = _check_endpoints(s, plan, endpoints, expected)
        _check_findings(steps, findings, occurrences, expected)
    except SQLAlchemyError:
        raise  # сбой чтения БД, а не порча записей
    except Exception as exc:
        # Порча может нарушить любое предположение кода (KeyError, LookupError перечисления, …).
        reason = str(exc) if isinstance(exc, _MismatchError) else type(exc).__name__
        log.error("audit %s: stored records rejected: %s", audit.id, reason)
        raise AppError(ErrorCode.INTERNAL_ERROR) from None
    return plan, steps


def reject_web_as_lab(s: Session, audit: Audit) -> None:
    """Аудит учебной цели не имеет плана и версии веб-нормализации: веб-аудит, у которого пропал
    план или изменён тип цели, не выдаётся за учебный."""
    if (
        audit.normalization_version == WEB_NORMALIZATION_VERSION
        or s.get(AuditPlan, audit.id) is not None
    ):
        log.error("audit %s: stored records rejected: target type", audit.id)
        raise AppError(ErrorCode.INTERNAL_ERROR)
