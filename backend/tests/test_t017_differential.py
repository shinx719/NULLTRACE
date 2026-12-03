"""T-017: дифференциальный анализ — golden-тесты и метрики (REQ-025, REQ-026, D-021).

Golden-файлы `tests/golden/t017/*.json` содержат синтетические снимки двух аудитов и **вручную
рассчитанные** ожидания (точные дроби в виде строк `"8/11"`, `null` — не определено). Режима
перегенерации нет: ожидания не получаются из тестируемого алгоритма.
"""

from __future__ import annotations

import json
import random
import time
import uuid
from fractions import Fraction
from pathlib import Path
from typing import Any

import pytest

from nulltrace.analysis.comparison_schemas import (
    ALGORITHM_VERSION,
    AuditMeta,
    AuditSnapshot,
    DiffGroup,
    FindingSnapshot,
    IncompatibilityReason,
    Variant,
    variant_order,
)
from nulltrace.analysis.differential import SnapshotError, compare, incompatibility
from nulltrace.analysis.metrics import PRECISION, SetMetrics, jaccard, relative_change, to_float
from nulltrace.analysis.normalization import MAX_ENDPOINTS, MAX_FINDINGS
from nulltrace.audits.executor import ObservedEndpoint
from nulltrace.db.models import AuditMode, AuditStatus, Confidence, HttpMethod, Severity

GOLDEN = Path(__file__).parent / "golden" / "t017"
CASES = sorted(GOLDEN.glob("*.json"))


def _ep(raw: list[Any]) -> ObservedEndpoint:
    return ObservedEndpoint(HttpMethod(raw[0]), raw[1], raw[2])


def _variant(raw: list[Any]) -> Variant:
    return Variant(raw[0], Severity(raw[1]), Confidence(raw[2]), raw[3])


def _finding(raw: dict[str, Any]) -> FindingSnapshot:
    return FindingSnapshot(
        fingerprint=raw["fp"],
        engine="zap",
        rule_id=raw["rule"],
        title=f"rule {raw['rule']}",
        severity=Severity(raw["sev"]),
        confidence=Confidence(raw["conf"]),
        cwe_id=raw["cwe"],
        endpoint=_ep(raw["ep"]),
        variants=frozenset(_variant(v) for v in raw["variants"]),
    )


def snapshot(raw: dict[str, Any], seed: int = 0) -> AuditSnapshot:
    endpoints = [_ep(e) for e in raw["endpoints"]]
    findings = [_finding(f) for f in raw["findings"]]
    if seed:
        rng = random.Random(seed)  # noqa: S311 - воспроизводимые перестановки
        rng.shuffle(endpoints)
        rng.shuffle(findings)
    return AuditSnapshot(tuple(endpoints), tuple(findings))


def _frac(value: str | None) -> Fraction | None:
    return None if value is None else Fraction(value)


def check_set(m: SetMetrics, expected: list[Any]) -> None:
    counts = [
        m.baseline_count,
        m.candidate_count,
        m.baseline_only_count,
        m.candidate_only_count,
        m.common_count,
        m.union_count,
    ]
    assert counts == expected[:6]
    assert m.jaccard_exact == _frac(expected[6])
    assert m.relative_change_exact == _frac(expected[7])
    # Округлённые значения API — из точных дробей, без NaN/inf.
    assert m.jaccard_similarity == round(float(Fraction(expected[6])), PRECISION)
    if expected[7] is None:
        assert m.relative_change is None
    else:
        assert m.relative_change == float(round(Fraction(expected[7]), PRECISION))


def run_case(data: dict[str, Any], seed: int = 0, swap: bool = False) -> None:
    b, c = snapshot(data["baseline"], seed), snapshot(data["candidate"], seed + 1 if seed else 0)
    result = compare(b, c)
    exp = data["expected"]
    assert result.algorithm_version == ALGORITHM_VERSION == "nulltrace-diff/1"

    groups: dict[str, list[str]] = {g.value: [] for g in DiffGroup}
    changed: dict[str, list[list[int]]] = {}
    for d in result.endpoints:
        key = f"{d.method.value} {d.path}"
        groups[d.group.value].append(key)
        if d.statuses_changed:
            changed[key] = [list(d.appeared_statuses), list(d.disappeared_statuses)]
    for g in DiffGroup:
        assert sorted(groups[g.value]) == sorted(exp["endpoints"][g.value]), g
    assert changed == {k: v for k, v in exp["endpoints"]["changed"].items()}

    em = exp["endpoint_metrics"]
    check_set(result.endpoint_metrics.unique, em["unique"])
    check_set(result.endpoint_metrics.success, em["success"])
    check_set(result.endpoint_metrics.access_denied, em["access_denied"])
    assert [
        result.endpoint_metrics.baseline_observations,
        result.endpoint_metrics.candidate_observations,
    ] == em["observations"]
    assert result.endpoint_metrics.common_statuses_changed == len(exp["endpoints"]["changed"])

    fgroups: dict[str, list[str]] = {g.value: [] for g in DiffGroup}
    fchanged: dict[str, list[str]] = {}
    for f in result.findings:
        fgroups[f.group.value].append(f.fingerprint)
        if f.changed_fields:
            fchanged[f.fingerprint] = list(f.changed_fields)
    for g in DiffGroup:
        assert sorted(fgroups[g.value]) == sorted(exp["findings"][g.value]), g
    assert fchanged == exp["findings"]["changed"]
    for fp, variants in exp.get("variants", {}).items():
        diff = next(f for f in result.findings if f.fingerprint == fp)
        assert [list(_raw(v)) for v in diff.appeared_variants] == variants["appeared"]
        assert [list(_raw(v)) for v in diff.disappeared_variants] == variants["disappeared"]

    fm = exp["finding_metrics"]
    check_set(result.finding_metrics.findings, fm["findings"])
    assert result.finding_metrics.common_changed == len(exp["findings"]["changed"])
    for bucket in result.finding_metrics.by_severity:
        row = fm["severity"].get(bucket.severity.value, [0, 0, 0, 0, 0, 0, 0, "0"])
        assert [
            bucket.baseline,
            bucket.candidate,
            bucket.baseline_only,
            bucket.candidate_only,
            bucket.common_unchanged,
            bucket.changed_from,
            bucket.changed_to,
        ] == row[:7], bucket.severity
        assert bucket.relative_change_exact == _frac(row[7]), bucket.severity
        # Тождество: baseline = исчезнувшие + общие без смены + сменившие уровень.
        assert (
            bucket.baseline == bucket.baseline_only + bucket.common_unchanged + bucket.changed_from
        )
        assert bucket.candidate == (
            bucket.candidate_only + bucket.common_unchanged + bucket.changed_to
        )
    assert [
        [c.from_severity.value, c.to_severity.value, c.count]
        for c in result.finding_metrics.severity_changes
    ] == fm["severity_changes"]


def _raw(v: Variant) -> tuple[Any, ...]:
    return (v.status, v.severity.value, v.confidence.value, v.cwe_id)


@pytest.mark.parametrize("path", CASES, ids=[p.stem for p in CASES])
def test_golden(path: Path) -> None:
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["schema"] == 1
    run_case(data)


@pytest.mark.parametrize("path", CASES, ids=[p.stem for p in CASES])
@pytest.mark.parametrize("seed", [1, 7, 42])
def test_golden_does_not_depend_on_input_order(path: Path, seed: int) -> None:
    data = json.loads(path.read_text(encoding="utf-8"))
    run_case(data, seed=seed)
    ordered = compare(snapshot(data["baseline"]), snapshot(data["candidate"]))
    shuffled = compare(snapshot(data["baseline"], seed), snapshot(data["candidate"], seed + 1))
    assert ordered == shuffled  # включая порядок элементов (стабильная сортировка)


@pytest.mark.parametrize("path", CASES, ids=[p.stem for p in CASES])
def test_swap_mirrors_differences(path: Path) -> None:
    """Перестановка ролей меняет местами разности; J и пересечение не меняются."""
    data = json.loads(path.read_text(encoding="utf-8"))
    b, c = snapshot(data["baseline"]), snapshot(data["candidate"])
    fwd, rev = compare(b, c), compare(c, b)
    mirror = {
        DiffGroup.BASELINE_ONLY: DiffGroup.CANDIDATE_ONLY,
        DiffGroup.CANDIDATE_ONLY: DiffGroup.BASELINE_ONLY,
        DiffGroup.COMMON: DiffGroup.COMMON,
    }
    assert {(d.method, d.path, mirror[d.group]) for d in fwd.endpoints} == {
        (d.method, d.path, d.group) for d in rev.endpoints
    }
    assert {(d.fingerprint, mirror[d.group]) for d in fwd.findings} == {
        (d.fingerprint, d.group) for d in rev.findings
    }
    for f, r in (
        (fwd.endpoint_metrics.unique, rev.endpoint_metrics.unique),
        (fwd.finding_metrics.findings, rev.finding_metrics.findings),
    ):
        assert (f.jaccard_exact, f.common_count, f.union_count) == (
            r.jaccard_exact,
            r.common_count,
            r.union_count,
        )
        assert (f.baseline_only_count, f.candidate_only_count) == (
            r.candidate_only_count,
            r.baseline_only_count,
        )


def test_golden_cases_cover_required_scenarios() -> None:
    names = {p.stem for p in CASES}
    assert {
        "identical",
        "disjoint",
        "partial",
        "partial_swapped",
        "both_empty",
        "baseline_empty",
        "candidate_empty",
        "same_endpoint_different_status",
        "transition_401_to_200_401",
        "severity_changed",
        "confidence_and_cwe_changed",
        "secondary_variant_changed",
        "severity_distribution",
    } <= names


def test_golden_files_carry_no_raw_http_data() -> None:
    for path in CASES:
        text = path.read_text(encoding="utf-8")
        for marker in ("HTTP/1.", "Set-Cookie", "Cookie:", "Authorization", "password=", "<html"):
            assert marker not in text, (path.name, marker)


# --- метрики --------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("common", "union", "expected"),
    [(0, 0, Fraction(1)), (0, 3, Fraction(0)), (8, 11, Fraction(8, 11)), (5, 5, Fraction(1))],
)
def test_jaccard(common: int, union: int, expected: Fraction) -> None:
    assert jaccard(common, union) == expected


@pytest.mark.parametrize(
    ("baseline", "candidate", "expected"),
    [
        (0, 0, Fraction(0)),
        (0, 3, None),
        (4, 0, Fraction(-1)),
        (8, 11, Fraction(3, 8)),
        (17, 28, Fraction(11, 17)),
        (3, 3, Fraction(0)),
    ],
)
def test_relative_change(baseline: int, candidate: int, expected: Fraction | None) -> None:
    assert relative_change(baseline, candidate) == expected


@pytest.mark.parametrize("bad", [(-1, 1), (2, 1)])
def test_jaccard_rejects_impossible_counts(bad: tuple[int, int]) -> None:
    with pytest.raises(ValueError):
        jaccard(*bad)


def test_rounding_policy_is_documented_precision() -> None:
    assert PRECISION == 6
    assert to_float(Fraction(8, 11)) == 0.727273
    assert to_float(Fraction(11, 17)) == 0.647059
    assert to_float(Fraction(1, 3)) == 0.333333
    assert to_float(Fraction(1, 8_000_000)) == 0.0  # половина к чётному: 0.000000125 → 0.0
    assert to_float(Fraction(3, 2_000_000)) == 0.000002  # 0.0000015 → 0.000002 (к чётному)


def test_metrics_at_maximum_volumes() -> None:
    """Лимиты REQ-046: 10 000 наблюдений endpoints и 5 000 находок на аудит."""
    n_e, n_f = MAX_ENDPOINTS, MAX_FINDINGS
    b_eps = tuple(ObservedEndpoint(HttpMethod.GET, f"/p{i}", 200) for i in range(n_e))
    c_eps = tuple(
        ObservedEndpoint(HttpMethod.GET, f"/p{i}", 200) for i in range(n_e // 2, n_e + n_e // 2)
    )

    def finding(i: int, sev: Severity) -> FindingSnapshot:
        ep = ObservedEndpoint(HttpMethod.GET, f"/p{i}", 200)
        return FindingSnapshot(
            f"zap:v1:{i:064x}",
            "zap",
            "10021",
            "t",
            sev,
            Confidence.MEDIUM,
            693,
            ep,
            frozenset({Variant(200, sev, Confidence.MEDIUM, 693)}),
        )

    b_f = tuple(finding(i, Severity.LOW) for i in range(n_f))
    c_f = tuple(finding(i, Severity.MEDIUM) for i in range(n_f // 2, n_f + n_f // 2))
    started = time.monotonic()
    result = compare(AuditSnapshot(b_eps, b_f), AuditSnapshot(c_eps, c_f))
    elapsed = time.monotonic() - started
    u = result.endpoint_metrics.unique
    # Вручную: общих 5 000, объединение 15 000, J = 1/3, Δ = 0.
    assert (u.common_count, u.union_count, u.baseline_only_count, u.candidate_only_count) == (
        5_000,
        15_000,
        5_000,
        5_000,
    )
    assert (u.jaccard_exact, u.relative_change_exact, u.jaccard_similarity) == (
        Fraction(1, 3),
        Fraction(0),
        0.333333,
    )
    f = result.finding_metrics.findings
    assert (f.common_count, f.union_count, f.jaccard_exact) == (2_500, 7_500, Fraction(1, 3))
    changes = result.finding_metrics.severity_changes
    assert [(c.from_severity, c.to_severity, c.count) for c in changes] == [
        (Severity.LOW, Severity.MEDIUM, 2_500)
    ]
    assert len(result.endpoints) == 15_000 and len(result.findings) == 7_500
    assert elapsed < 10, elapsed


# --- совместимость и инварианты снимков -----------------------------------------------------------


def meta(**over: Any) -> AuditMeta:
    values: dict[str, Any] = {
        "id": uuid.uuid4(),
        "target_id": uuid.UUID(int=1),
        "mode": AuditMode.BLACK_BOX,
        "status": AuditStatus.COMPLETED,
        "engine_version": "zap/2.17.1 pscan/0.6.0 pscanrules/79.0.0",
        "scenario_version": "training-lab-v1/scenario-1",
        "normalization_version": "nulltrace-norm/1",
    }
    values.update(over)
    return AuditMeta(**values)


def test_modes_may_differ_and_order_is_not_chronological() -> None:
    assert incompatibility(meta(), meta(mode=AuditMode.GRAY_BOX)) == ()
    assert incompatibility(meta(mode=AuditMode.GRAY_BOX), meta()) == ()


@pytest.mark.parametrize(
    ("candidate", "reason"),
    [
        ({"target_id": None}, IncompatibilityReason.TARGET_MISMATCH),
        (
            {"scenario_version": "training-lab-v1/scenario-2"},
            IncompatibilityReason.SCENARIO_VERSION_MISMATCH,
        ),
        ({"engine_version": "zap/2.18.0"}, IncompatibilityReason.ENGINE_VERSION_MISMATCH),
        ({"normalization_version": None}, IncompatibilityReason.NORMALIZATION_VERSION_UNSUPPORTED),
        (
            {"normalization_version": "nulltrace-norm/2"},
            IncompatibilityReason.NORMALIZATION_VERSION_UNSUPPORTED,
        ),
    ],
)
def test_incompatibility_reasons(candidate: dict[str, Any], reason: IncompatibilityReason) -> None:
    if "target_id" in candidate:
        candidate = {"target_id": uuid.UUID(int=2)}
    assert incompatibility(meta(), meta(**candidate)) == (reason,)


def test_same_audit_and_missing_versions_are_incompatible() -> None:
    a = meta()
    assert IncompatibilityReason.SAME_AUDIT in incompatibility(a, a)
    both_none = incompatibility(meta(engine_version=None), meta(engine_version=None))
    assert both_none == (IncompatibilityReason.ENGINE_VERSION_MISMATCH,)


def test_snapshot_invariants_are_enforced() -> None:
    e = ObservedEndpoint(HttpMethod.GET, "/", 200)
    f = FindingSnapshot(
        "fp", "zap", "10021", "t", Severity.LOW, Confidence.LOW, None, e,
        frozenset({Variant(200, Severity.LOW, Confidence.LOW, None)}),
    )  # fmt: skip
    with pytest.raises(SnapshotError):
        compare(AuditSnapshot((e, e), ()), AuditSnapshot((), ()))
    with pytest.raises(SnapshotError):
        compare(AuditSnapshot((e,), (f, f)), AuditSnapshot((), ()))
    empty = FindingSnapshot(
        "fp", "zap", "10021", "t", Severity.LOW, Confidence.LOW, None, e, frozenset()
    )
    with pytest.raises(SnapshotError):
        compare(AuditSnapshot((e,), (empty,)), AuditSnapshot((), ()))


# --- G1 (ревью PR #10): варианты с CWE NULL и числовым CWE ----------------------------------------

V_NULL = Variant(200, Severity.LOW, Confidence.MEDIUM, None)
V_693 = Variant(200, Severity.LOW, Confidence.MEDIUM, 693)
V_401 = Variant(401, Severity.LOW, Confidence.MEDIUM, 693)


def _snap(variants: list[Variant]) -> AuditSnapshot:
    e200 = ObservedEndpoint(HttpMethod.GET, "/account", 200)
    e401 = ObservedEndpoint(HttpMethod.GET, "/account", 401)
    f = FindingSnapshot(
        "fp-g1", "zap", "10021", "t", Severity.LOW, Confidence.MEDIUM, 693, e200,
        frozenset(variants),
    )  # fmt: skip
    return AuditSnapshot((e200, e401), (f,))


def test_variant_has_no_implicit_order() -> None:
    """Автоматический порядок dataclass не используется: сравнение None и int недопустимо."""
    with pytest.raises(TypeError):
        _ = V_NULL < V_693  # type: ignore[operator]


def test_variant_order_puts_numeric_cwe_before_null() -> None:
    assert sorted([V_NULL, V_693, V_401], key=variant_order) == [V_693, V_NULL, V_401]
    assert sorted([V_401, V_693, V_NULL], key=variant_order) == [V_693, V_NULL, V_401]


@pytest.mark.parametrize("order", [[V_NULL, V_693], [V_693, V_NULL]])
def test_null_and_numeric_cwe_variants_appear_and_disappear(order: list[Variant]) -> None:
    baseline, candidate = _snap([V_401]), _snap([V_401, *order])
    (diff,) = compare(baseline, candidate).findings
    assert diff.group is DiffGroup.COMMON
    assert diff.appeared_variants == (V_693, V_NULL)
    assert diff.disappeared_variants == ()
    assert diff.changed_fields == (
        "observed_statuses",
        "occurrences",
        "attributes_consistent",
        "variants",
    )
    (rev,) = compare(candidate, baseline).findings  # перестановка ролей
    assert rev.appeared_variants == ()
    assert rev.disappeared_variants == (V_693, V_NULL)
    # Оба варианта исчезают, ни одного не остаётся у candidate.
    (gone,) = compare(_snap([V_NULL, V_693]), _snap([V_401])).findings
    assert gone.disappeared_variants == (V_693, V_NULL)
    assert gone.appeared_variants == (V_401,)


def test_unchanged_common_finding_with_null_and_numeric_cwe() -> None:
    a, b = _snap([V_NULL, V_693]), _snap([V_693, V_NULL])
    (diff,) = compare(a, b).findings
    assert diff.group is DiffGroup.COMMON
    assert (diff.changed_fields, diff.appeared_variants, diff.disappeared_variants) == ((), (), ())
    assert diff.candidate is not None
    assert sorted(diff.candidate.variants, key=variant_order) == [V_693, V_NULL]
