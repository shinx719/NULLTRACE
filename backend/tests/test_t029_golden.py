"""T-029: golden-тесты `nulltrace-norm/2` и fingerprint v2 (REQ-114).

Входы — синтетические планы и наблюдения (`tests/golden/t029/*.json`, schema 1): шаблоны маршрутов,
коды, идентификаторы правил. Golden v1 (`t016`) не меняются. Обновление `expected` — только после
осознанного изменения алгоритма с повышением версии:

    NULLTRACE_REGEN_GOLDEN=1 uv run pytest tests/test_t029_golden.py
"""

from __future__ import annotations

import hashlib
import json
import os
import random
import uuid
from pathlib import Path
from typing import Any, cast

import pytest
from nulltrace_webcore import observations as obs

from nulltrace.analysis.fingerprint import FingerprintError, fingerprint, fingerprint_v2
from nulltrace.analysis.normalization import MAX_FINDINGS, NormalizationError
from nulltrace.analysis.results import summarize
from nulltrace.analysis.schemas import NormalizedResult
from nulltrace.analysis.web_normalization import (
    PlanStep,
    StepFinding,
    StepObservation,
    normalize_snapshot,
    normalize_steps,
)
from nulltrace.audits.executor import ObservedEndpoint, StepEndpoint, WebSnapshot
from nulltrace.core.errors import ErrorCode
from nulltrace.db.models import Confidence, HttpMethod, PlanStepRole, RedirectScope, Severity

GOLDEN = Path(__file__).parent / "golden" / "t029"
CASES = sorted(GOLDEN.glob("*.json"))
REGEN = os.environ.get("NULLTRACE_REGEN_GOLDEN") == "1"


def _plan(data: dict[str, Any]) -> list[PlanStep]:
    return [
        PlanStep(
            s["ordinal"],
            PlanStepRole(s["role"]),
            s["route_id"],
            HttpMethod(s["method"]),
            s["path_template"],
            s["expected_status"],
        )
        for s in data["plan"]
    ]


def _step(e: ObservedEndpoint) -> list[Any]:
    assert isinstance(e, StepEndpoint)
    redirect = None if e.redirect is None else e.redirect.value
    return [e.ordinal, e.role.value, e.method.value, e.path, e.status, redirect]


def render(result: NormalizedResult) -> dict[str, Any]:
    summary = summarize(result.endpoints, cast(Any, result.findings))
    return {
        "version": result.version,
        "steps": [_step(e) for e in result.endpoints],
        "findings": [
            {
                "fingerprint": f.fingerprint,
                "rule_id": f.rule_id,
                "title": f.title,
                "severity": f.severity.value,
                "confidence": f.confidence.value,
                "cwe_id": f.cwe_id,
                "step": _step(f.endpoint)[0],
                "attributes_consistent": f.attributes_consistent,
                "occurrences": [
                    [_step(o.endpoint)[0], o.severity.value, o.confidence.value, o.cwe_id]
                    for o in f.occurrences
                ],
            }
            for f in result.findings
        ],
        "route_metrics": {
            "http_observations": summary.http_observations,
            "unique_endpoints": summary.unique_endpoints,
            "findings": summary.findings,
            "by_severity": {s.value: n for s, n in summary.findings_by_severity.items() if n},
        },
    }


def run_case(data: dict[str, Any], order: int = 0) -> dict[str, Any]:
    steps = [
        StepObservation(o, HttpMethod(m), p, s, None if rd is None else RedirectScope(rd))
        for o, m, p, s, rd in data["input"]["steps"]
    ]
    findings = [
        StepFinding(f["step"], f["r"], f["pl"], Severity(f["rk"]), Confidence(f["cf"]), f["cwe"])
        for f in data["input"]["findings"]
    ]
    if order:
        rng = random.Random(order)  # noqa: S311 - фиксированное зерно: воспроизводимые перестановки
        rng.shuffle(steps)
        rng.shuffle(findings)
    try:
        return render(normalize_steps(_plan(data), steps, findings))
    except NormalizationError as exc:
        return {"error": exc.code.value, "reason": str(exc)}


@pytest.mark.parametrize("path", CASES, ids=[p.stem for p in CASES])
def test_golden(path: Path) -> None:
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["schema"] == 1
    actual = run_case(data)
    if REGEN:
        data["expected"] = actual
        path.write_text(
            json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n"
        )
    assert actual == data["expected"]
    assert ("error" in actual) == path.stem.startswith("invalid_")
    for order in range(1, 6):  # порядок входа не влияет
        assert run_case(data, order) == actual


def test_fingerprint_v2_formula_and_separation() -> None:
    template = "/products/{id:int}"
    key = f"v2|10021|GET|{template}".encode("ascii")
    value = fingerprint_v2("zap", "10021", "GET", template)
    assert value == "zap:v2:" + hashlib.sha256(key).hexdigest()
    assert value != fingerprint("zap", "10021", "GET", template)
    with pytest.raises(FingerprintError):
        fingerprint_v2("other", "10021", "GET", template)


def test_findings_limit() -> None:
    plan = [PlanStep(1, PlanStepRole.ROUTE, "home", HttpMethod.GET, "/", None)]
    steps = [StepObservation(1, HttpMethod.GET, "/", 200)]
    one = StepFinding(1, "10021", 10021, Severity.LOW, Confidence.MEDIUM, 693)
    with pytest.raises(NormalizationError) as exc:
        normalize_steps(plan, steps, [one] * (MAX_FINDINGS + 1))
    assert exc.value.code is ErrorCode.LIMIT_EXCEEDED


# --- снимок nulltrace-obs/1 -----------------------------------------------------------------

AUDIT = uuid.UUID("6f1d3a52-0b0f-4c37-9d0e-2f7a1c9b8e11")
DIGEST = "sha256:" + "a" * 64
PLAN = [
    PlanStep(1, PlanStepRole.ROUTE, "home", HttpMethod.GET, "/", None),
    PlanStep(2, PlanStepRole.ROUTE, "product", HttpMethod.GET, "/products/{id:int}", None),
]


def _snapshot(
    route: str = "product", template: str = "/products/{id:int}", steps: int = 2
) -> WebSnapshot:
    items = [
        obs.step_item(0, "home", "GET", "/", 302, "IN_SCOPE"),
        obs.step_item(1, route, "GET", template, 200, None),
        obs.step_item(2, "extra", "GET", "/extra", 200, None),
    ][:steps]
    finding = obs.finding_item(0, "10021", 10021, "LOW", "MEDIUM", 693)
    built = obs.build(obs.Header(AUDIT, DIGEST, "engine/1"), items, [finding])
    data = tuple(d for page in built.pages for d in page)
    return WebSnapshot(DIGEST, "engine/1", obs.ZAP_VERSION, built.digest, data)


def test_snapshot_maps_to_plan_steps() -> None:
    result = normalize_snapshot(AUDIT, _snapshot(), DIGEST, list(reversed(PLAN)))
    assert result.version == "nulltrace-norm/2"
    assert [_step(e)[0] for e in result.endpoints] == [1, 2]
    assert _step(result.endpoints[0])[-1] == "IN_SCOPE"
    (finding,) = result.findings
    assert (finding.severity, finding.confidence, finding.cwe_id) == (
        Severity.LOW,
        Confidence.MEDIUM,
        693,
    )


def _replace(snapshot: WebSnapshot, **kw: Any) -> WebSnapshot:
    fields = {
        "plan_digest": snapshot.plan_digest,
        "engine_version": snapshot.engine_version,
        "zap_version": snapshot.zap_version,
        "digest": snapshot.digest,
        "items": snapshot.items,
    }
    return WebSnapshot(**(fields | kw))


def _resigned(items: tuple[bytes, ...]) -> WebSnapshot:
    digest = obs.digest(obs.Header(AUDIT, DIGEST, "engine/1"), items)
    return _replace(_snapshot(), items=items, digest=digest)


@pytest.mark.parametrize(
    ("snapshot", "reason"),
    [
        (_replace(_snapshot(), items=_snapshot().items[:-1]), "snapshot digest"),
        (_replace(_snapshot(), digest="sha256:" + "0" * 64), "snapshot digest"),
        (_replace(_snapshot(), engine_version="engine/2"), "snapshot digest"),
        (_replace(_snapshot(), zap_version="0.0.0"), "snapshot engine"),
        (_replace(_snapshot(), plan_digest="sha256:" + "b" * 64), "snapshot plan"),
        (_resigned((b"{}",)), "snapshot item"),
        (_resigned((b"not json",)), "snapshot item"),
        (_resigned((_snapshot().items[0] + b" ",)), "snapshot item"),
        (_snapshot(route="other"), "step mismatch"),
        (_snapshot(template="/products"), "step mismatch"),
        (_snapshot(steps=1), "plan coverage"),
        (_snapshot(steps=3), "step not planned"),
    ],
)
def test_snapshot_rejected(snapshot: WebSnapshot, reason: str) -> None:
    with pytest.raises(NormalizationError, match=f"^{reason}$") as exc:
        normalize_snapshot(AUDIT, snapshot, DIGEST, PLAN)
    assert exc.value.code is ErrorCode.ANALYSIS_FAILED


def test_snapshot_of_other_audit_rejected() -> None:
    with pytest.raises(NormalizationError, match="snapshot digest"):
        normalize_snapshot(uuid.uuid4(), _snapshot(), DIGEST, PLAN)


def test_gray_box_plan_is_not_covered_by_snapshot() -> None:
    login = PlanStep(3, PlanStepRole.AUTH_LOGIN, None, HttpMethod.POST, "/login", 303)
    with pytest.raises(NormalizationError, match="snapshot format"):
        normalize_snapshot(AUDIT, _snapshot(), DIGEST, [*PLAN, login])
