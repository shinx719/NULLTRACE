"""Воспроизводимость `plan_digest` (`nulltrace-plan/1`; ревью T-026 #1, M3; архитектура §4.5, §10).

Digest вычисляется только из данных, которые есть у исполнителя: задание `WebExecutionJob` и его
собственный манифест. Эталонный вектор зафиксирован на синтетическом манифесте этого файла.
"""

from __future__ import annotations

import copy
import dataclasses
import hashlib
import json
import uuid
from typing import Any

import pytest

from nulltrace.db.models import AuditMode, PlanStepRole
from nulltrace.web.executor import (
    WebExecutionJob,
    WebJobStep,
    plan_digest_of_job,
    verify_job_against_manifest,
)
from nulltrace.web.manifest import StandManifest, parse
from nulltrace.web.plan import BuiltPlan, build_plan, resolve_routes

GOLDEN_MANIFEST: dict[str, Any] = {
    "schema": "web-stand/1",
    "stand_id": "golden",
    "display_name": "Синтетический эталонный стенд",
    "origin": {"scheme": "http", "host": "stand-golden", "port": 8080},
    "routes": [
        {"route_id": "home", "method": "GET", "path_template": "/", "params": {}},
        {"route_id": "items", "method": "GET", "path_template": "/items", "params": {}},
        {
            "route_id": "item",
            "method": "HEAD",
            "path_template": "/items/{id:int}",
            "params": {"id": "7"},
        },
    ],
    "auth": {
        "kind": "FORM_TEST_SESSION",
        "secret_slot": "golden-session",
        "form_fields": {"username": "username", "password": "password"},
        "login": {"method": "POST", "path": "/login", "expected_status": 303},
        "verify": {"method": "GET", "path": "/me", "expected_status": 200},
        "logout": {"method": "POST", "path": "/logout", "expected_status": 303},
        "post_logout_verify": {"method": "GET", "path": "/me", "expected_status": 401},
    },
    "limits": {"max_response_bytes": 65536},
}

# Эталон (`nulltrace-plan/1`, `web-policy/1`). Изменение формулы или канонизации — новый формат.
GOLDEN_MANIFEST_DIGEST = "sha256:02385465a6903fc51dd711a0783c78c9056c8b71c9a70c839288ba5cfce55d6c"
GOLDEN_BLACK_BOX = "sha256:1b55ab818eeaaf84be4c62c0924dd1953191923131a0f05585c98b81e8490a9d"
GOLDEN_GRAY_BOX = "sha256:2c1b142ec9bef4030d8e5a161af3681dec0d8dc5182ddde21d7041a98ba95af0"


def manifest(doc: dict[str, Any] | None = None) -> StandManifest:
    return parse(copy.deepcopy(doc or GOLDEN_MANIFEST))


def plan(
    m: StandManifest | None = None,
    mode: AuditMode = AuditMode.BLACK_BOX,
    route_ids: tuple[str, ...] = ("home", "items", "item"),
    policy: str = "web-policy/1",
) -> BuiltPlan:
    m = m or manifest()
    return build_plan(
        manifest=m, mode=mode, routes=resolve_routes(m, route_ids), policy_version=policy
    )


def job_for(built: BuiltPlan, m: StandManifest, mode: AuditMode) -> WebExecutionJob:
    return WebExecutionJob(
        audit_id=uuid.uuid4(),
        mode=mode,
        stand_id=m.stand_id,
        manifest_digest=m.digest,
        plan_digest=built.plan_digest,
        policy_version=built.policy_version,
        steps=tuple(
            WebJobStep(s.ordinal, s.role, s.route_id, s.method, s.path_template, s.expected_status)
            for s in built.steps
        ),
        secret_slot=(m.auth.secret_slot if mode is AuditMode.GRAY_BOX and m.auth else None),
    )


def test_golden_vector() -> None:
    m = manifest()
    assert m.digest == GOLDEN_MANIFEST_DIGEST
    assert plan(m).plan_digest == GOLDEN_BLACK_BOX
    assert plan(m, AuditMode.GRAY_BOX).plan_digest == GOLDEN_GRAY_BOX


def test_formula_is_documented_canonical_json() -> None:
    """Формула из `nulltrace.web.plan`: SHA-256 канонического JSON фиксированного документа."""
    m = manifest()
    built = plan(m, AuditMode.GRAY_BOX)
    doc = {
        "format": "nulltrace-plan/1",
        "policy_version": "web-policy/1",
        "mode": "GRAY_BOX",
        "stand_id": "golden",
        "manifest_digest": m.digest,
        "secret_slot": "golden-session",
        "steps": [
            [1, "AUTH_LOGIN", None, "POST", "/login", 303],
            [2, "AUTH_VERIFY", None, "GET", "/me", 200],
            [3, "ROUTE", "home", "GET", "/", None],
            [4, "ROUTE", "items", "GET", "/items", None],
            [5, "ROUTE", "item", "HEAD", "/items/{id:int}", None],
            [6, "AUTH_LOGOUT", None, "POST", "/logout", 303],
            [7, "AUTH_POST_LOGOUT_VERIFY", None, "GET", "/me", 401],
        ],
    }
    data = json.dumps(doc, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    assert built.plan_digest == "sha256:" + hashlib.sha256(data.encode("utf-8")).hexdigest()


@pytest.mark.parametrize("mode", [AuditMode.BLACK_BOX, AuditMode.GRAY_BOX])
def test_executor_recomputes_digest_from_job_and_manifest(mode: AuditMode) -> None:
    m = manifest()
    built = plan(m, mode)
    job = job_for(built, m, mode)
    assert plan_digest_of_job(job) == built.plan_digest
    assert verify_job_against_manifest(job, m)


def test_copied_digest_is_not_proof() -> None:
    """Задание с изменённым шагом и скопированным digest исполнитель отклоняет."""
    m = manifest()
    built = plan(m, AuditMode.GRAY_BOX)
    job = job_for(built, m, AuditMode.GRAY_BOX)
    tampered_steps = list(job.steps)
    tampered_steps[2] = dataclasses.replace(tampered_steps[2], path_template="/admin")
    tampered = dataclasses.replace(job, steps=tuple(tampered_steps))
    assert tampered.plan_digest == job.plan_digest  # digest просто скопирован
    assert plan_digest_of_job(tampered) != tampered.plan_digest
    assert not verify_job_against_manifest(tampered, m)
    # Пересчитанный digest не спасает: шаги не совпадают с манифестом исполнителя.
    recomputed = dataclasses.replace(tampered, plan_digest=plan_digest_of_job(tampered))
    assert not verify_job_against_manifest(recomputed, m)
    # Чужой манифест (другой digest) — отказ.
    other = copy.deepcopy(GOLDEN_MANIFEST)
    other["display_name"] = "Другой синтетический стенд"
    assert not verify_job_against_manifest(job, manifest(other))
    # Лишний секретный слот в BLACK_BOX — отказ.
    bb = job_for(plan(m), m, AuditMode.BLACK_BOX)
    assert not verify_job_against_manifest(dataclasses.replace(bb, secret_slot="x"), m)  # noqa: S106


def _changed_auth() -> dict[str, Any]:
    doc = copy.deepcopy(GOLDEN_MANIFEST)
    doc["auth"]["verify"]["path"] = "/account"
    return doc


def _changed_manifest() -> dict[str, Any]:
    doc = copy.deepcopy(GOLDEN_MANIFEST)
    doc["limits"]["max_response_bytes"] = 4096
    return doc


def test_digest_changes_with_content() -> None:
    base = plan(manifest(), AuditMode.GRAY_BOX).plan_digest
    variants = {
        "mode": plan(manifest(), AuditMode.BLACK_BOX).plan_digest,
        "route": plan(manifest(), AuditMode.GRAY_BOX, ("home", "items")).plan_digest,
        "auth action": plan(manifest(_changed_auth()), AuditMode.GRAY_BOX).plan_digest,
        "manifest": plan(manifest(_changed_manifest()), AuditMode.GRAY_BOX).plan_digest,
        "policy": plan(manifest(), AuditMode.GRAY_BOX, policy="web-policy/2").plan_digest,
    }
    assert base not in variants.values()
    assert len(set(variants.values())) == len(variants)


def test_digest_independent_of_revision_and_route_order() -> None:
    m = manifest()
    a = plan(m, AuditMode.GRAY_BOX, ("item", "home", "items"))
    b = plan(m, AuditMode.GRAY_BOX, ("home", "items", "item"))
    assert a.plan_digest == b.plan_digest  # порядок шагов задаёт манифест
    assert a.steps[0].role is PlanStepRole.AUTH_LOGIN
