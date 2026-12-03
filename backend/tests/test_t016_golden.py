"""T-016: golden-тесты нормализации, fingerprint и дедупликации (D-020).

Входы — синтетические версионируемые наблюдения (`tests/golden/t016/*.json`, schema 1): только
перечисления, идентификаторы правил, коды и зарегистрированные пути. Сырых отчётов ZAP и HTTP-данных
нет. Ожидаемый результат хранится в том же файле (`expected`).

Обновление ожидаемых результатов после осознанного изменения алгоритма (с повышением
`NORMALIZATION_VERSION` и записью в D-020):

    NULLTRACE_REGEN_GOLDEN=1 uv run pytest tests/test_t016_golden.py
"""

from __future__ import annotations

import json
import os
import random
from pathlib import Path
from typing import Any

import pytest

from nulltrace.analysis.normalization import NormalizationError, aggregate_endpoints, normalize
from nulltrace.analysis.schemas import NORMALIZATION_VERSION, NormalizedResult
from nulltrace.audits.executor import Observations, ObservedEndpoint, ObservedFinding
from nulltrace.audits.runner import registered_endpoints
from nulltrace.db.models import Confidence, HttpMethod, Severity

GOLDEN = Path(__file__).parent / "golden" / "t016"
CASES = sorted(GOLDEN.glob("*.json"))
REGEN = os.environ.get("NULLTRACE_REGEN_GOLDEN") == "1"


def _enum(cls: Any, value: Any) -> Any:
    """Допустимое значение → перечисление; недопустимое передаётся как есть (проверка
    нормализатора должна его отклонить)."""
    try:
        return cls(value)
    except ValueError:
        return value


def _endpoint(raw: list[Any]) -> ObservedEndpoint:
    m, p, s = raw
    return ObservedEndpoint(_enum(HttpMethod, m), p, s)


def _finding(raw: dict[str, Any]) -> ObservedFinding:
    return ObservedFinding(
        engine=raw.get("engine", "zap"),
        rule_ref=raw["r"],
        plugin_id=raw["pl"],
        severity=_enum(Severity, raw["rk"]),
        confidence=_enum(Confidence, raw["cf"]),
        cwe_id=raw["cwe"],
        endpoint=_endpoint([raw["m"], raw["p"], raw["s"]]),
    )


def _observations(data: dict[str, Any], order: int = 0) -> Observations:
    endpoints = [_endpoint(e) for e in data["input"]["endpoints"]]
    findings = [_finding(f) for f in data["input"]["findings"]]
    if order:
        rng = random.Random(order)  # noqa: S311 - фиксированное зерно: воспроизводимые перестановки
        rng.shuffle(endpoints)
        rng.shuffle(findings)
    return Observations(tuple(endpoints), tuple(findings))


def _allowed(data: dict[str, Any]) -> frozenset[tuple[str, str]] | None:
    profile, mode = data["allowed"].split("/")
    return registered_endpoints(profile, mode)


def _ep(e: ObservedEndpoint) -> list[Any]:
    return [e.method.value, e.path, e.status]


def render(result: NormalizedResult) -> dict[str, Any]:
    return {
        "version": result.version,
        "endpoints": [_ep(e) for e in result.endpoints],
        "unique_endpoints": [
            {
                "method": u.method.value,
                "path": u.path,
                "statuses": list(u.statuses),
                "classes": [c.value for c in u.classes],
            }
            for u in aggregate_endpoints(result.endpoints)
        ],
        "findings": [
            {
                "fingerprint": f.fingerprint,
                "engine": f.engine,
                "rule_id": f.rule_id,
                "title": f.title,
                "severity": f.severity.value,
                "confidence": f.confidence.value,
                "cwe_id": f.cwe_id,
                "endpoint": _ep(f.endpoint),
                "observed_statuses": list(f.observed_statuses),
                "attributes_consistent": f.attributes_consistent,
                "occurrences": [
                    [*_ep(o.endpoint), o.severity.value, o.confidence.value, o.cwe_id]
                    for o in f.occurrences
                ],
                "remediation": f.remediation,
            }
            for f in result.findings
        ],
    }


def run_case(data: dict[str, Any], order: int = 0) -> dict[str, Any]:
    try:
        return render(normalize(_observations(data, order), _allowed(data)))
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
    if "error" not in actual:
        assert actual["version"] == NORMALIZATION_VERSION


@pytest.mark.parametrize("path", CASES, ids=[p.stem for p in CASES])
@pytest.mark.parametrize("order", [1, 2, 3, 42])
def test_result_does_not_depend_on_input_order(path: Path, order: int) -> None:
    data = json.loads(path.read_text(encoding="utf-8"))
    assert run_case(data, order) == run_case(data)


def test_golden_cases_cover_required_scenarios() -> None:
    names = {p.stem for p in CASES}
    required = {
        "identical_findings",
        "different_alert_refs",
        "different_methods_same_path",
        "endpoint_200_and_401",
        "conflicting_attributes",
        "unknown_rule",
        "empty",
        "marker_in_path",
        "invalid_rule_marker",
        "same_status_different_severity",
        "same_status_different_confidence",
        "same_status_different_cwe",
        "same_status_exact_duplicates_and_variant",
    }
    assert required <= names
    assert len([n for n in names if n.startswith("invalid_")]) >= 10


def test_golden_files_carry_no_raw_http_data() -> None:
    for path in CASES:
        text = path.read_text(encoding="utf-8")
        for marker in ("HTTP/1.", "Set-Cookie", "Cookie:", "Authorization", "password=", "<html"):
            assert marker not in text, (path.name, marker)
