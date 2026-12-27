"""Доверенный стенд исполнителя: снимок манифеста, независимая сверка (контракт §4 п. 5, review #7).

Манифест загружается исполнителем **один раз** при старте из файла, смонтированного только для
чтения (`nulltrace_webcore.manifest.read_document`), и больше не перечитывается. Из этого же
проверенного документа берутся digest, маршруты, источник (`origin`), синтетические значения
параметров и лимит ответа: всё, что получит Runner, соответствует digest, сверенному при допуске.

Проверка задания — в порядке контракта §4 п. 5: `policy_version` (до любых digest) →
`stand_id` → `manifest_digest` → `route_ids` по своему манифесту → `mode` и `secret_slot` (BLACK_BOX
— null; GRAY_BOX — слот манифеста, T-030 §3) → пересчитанный `plan_digest`. Полученный digest не
копируется. Ошибки ядра
(`PlanError`) отображаются только в коды протокола v2. Сетевых операций нет.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from nulltrace_webcore.manifest import StandManifest, parse, parse_template, read_document
from nulltrace_webcore.plan import (
    PlanError,
    PlanErrorCode,
    StepRole,
    build_plan,
    resolve_routes,
    route_set_digest,
)
from nulltrace_webcore.protocol import Admit, ErrorCode, Job, Mode


@dataclass(frozen=True, slots=True)
class PlannedRequest:
    """Шаг плана. ROUTE: конкретный путь — шаблон манифеста с его синтетическими значениями;
    `AUTH_*` (T-030): путь действия манифеста, `route_id` нет, есть ожидаемый код."""

    ordinal: int
    route_id: str | None
    method: str
    path: str
    template: str  # `path_template` манифеста (T-028 §5: сверка записи ZAP)
    role: StepRole = StepRole.ROUTE
    expected_status: int | None = None


@dataclass(frozen=True, slots=True)
class AuthForm:
    """Форма входа из манифеста; значений секретов здесь нет."""

    secret_slot: str
    username_field: str
    password_field: str


@dataclass(frozen=True, slots=True)
class VerifiedPlan:
    """Проверенный план задания; Runner получает именно его (без повторного чтения манифеста)."""

    audit_id: str
    plan_digest: str
    stand_id: str
    manifest_digest: str
    scheme: str
    host: str
    port: int
    max_response_bytes: int
    requests: tuple[PlannedRequest, ...]
    auth: AuthForm | None = None  # только GRAY_BOX


def _concrete_path(template: str, params: dict[str, str]) -> str:
    """Шаблон с подставленными значениями: значения уже проверены по типу (int/uuid/slug)."""
    segments = parse_template(template)
    if not segments:
        return "/"
    parts = [s.static if s.static is not None else params[s.name or ""] for s in segments]
    return "/" + "/".join(parts)


class TrustedStand:
    def __init__(self, document: dict[str, Any], policy_versions: tuple[str, ...]) -> None:
        doc = copy.deepcopy(document)
        self._manifest: StandManifest = parse(doc)  # проверка и digest этого же документа
        self._policies = policy_versions
        origin = doc["origin"]
        self._origin = (str(origin["scheme"]), str(origin["host"]), int(origin["port"]))
        self._max_response = int(doc["limits"]["max_response_bytes"])
        self._paths = {
            r["route_id"]: _concrete_path(r["path_template"], r["params"]) for r in doc["routes"]
        }

    @classmethod
    def load(cls, path: Path, policy_versions: tuple[str, ...]) -> TrustedStand:
        return cls(read_document(path), policy_versions)

    @property
    def stand_id(self) -> str:
        return self._manifest.stand_id

    @property
    def manifest_digest(self) -> str:
        return self._manifest.digest

    def _common(self, policy: str, stand_id: str, manifest_digest: str) -> ErrorCode | None:
        if policy not in self._policies:
            return ErrorCode.POLICY_UNSUPPORTED
        if stand_id != self._manifest.stand_id:
            return ErrorCode.STAND_MISMATCH
        if manifest_digest != self._manifest.digest:
            return ErrorCode.MANIFEST_MISMATCH
        return None

    def check_job(self, job: Job) -> ErrorCode | VerifiedPlan:
        reason = self._common(job.policy_version, job.stand_id, job.manifest_digest)
        if reason is not None:
            return reason
        try:
            routes = resolve_routes(self._manifest, job.route_ids)
        except PlanError:
            return ErrorCode.UNKNOWN_ROUTE  # пусто, повтор, больше 200, нет в манифесте (§4 п. 5)
        if job.mode is Mode.BLACK_BOX and job.secret_slot is not None:
            return ErrorCode.MODE_NOT_SUPPORTED
        try:
            built = build_plan(
                manifest=self._manifest,
                mode=job.mode.value,
                routes=routes,
                policy_version=job.policy_version,
            )
        except PlanError as exc:
            if exc.code is PlanErrorCode.AUTH_NOT_SUPPORTED:
                return ErrorCode.MODE_NOT_SUPPORTED
            return ErrorCode.PLAN_MISMATCH
        auth = self._manifest.auth if job.mode is Mode.GRAY_BOX else None
        if auth is not None and job.secret_slot != auth.secret_slot:
            return ErrorCode.PLAN_MISMATCH
        if built.plan_digest != job.plan_digest:
            return ErrorCode.PLAN_MISMATCH
        scheme, host, port = self._origin
        requests = tuple(
            PlannedRequest(
                s.ordinal,
                s.route_id,
                s.method,
                self._paths[s.route_id] if s.route_id is not None else s.path_template,
                s.path_template,
                s.role,
                s.expected_status,
            )
            for s in built.steps
        )
        return VerifiedPlan(
            audit_id=str(job.audit_id),
            plan_digest=built.plan_digest,
            stand_id=self._manifest.stand_id,
            manifest_digest=self._manifest.digest,
            scheme=scheme,
            host=host,
            port=port,
            max_response_bytes=self._max_response,
            requests=requests,
            auth=(
                AuthForm(auth.secret_slot, auth.username_field, auth.password_field)
                if auth is not None
                else None
            ),
        )

    def check_admit(self, request: Admit) -> ErrorCode | str:
        """Причина отказа или `route_set_digest`, вычисленный по своему манифесту."""
        reason = self._common(request.policy_version, request.stand_id, request.manifest_digest)
        if reason is not None:
            return reason
        try:
            return route_set_digest(resolve_routes(self._manifest, request.route_ids))
        except PlanError:
            return ErrorCode.UNKNOWN_ROUTE
