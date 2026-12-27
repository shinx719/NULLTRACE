"""T-016: хранение нормализованных результатов и API чтения результатов аудита.

Наблюдения поступают через имитацию исполнителя T-015 (`AnalysisRunner`), значения — только
синтетические: перечисления, идентификаторы правил, коды и зарегистрированные пути учебного стенда.
"""

from __future__ import annotations

import hashlib
import logging
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from nulltrace.analysis.normalization import (
    MAX_ENDPOINTS,
    MAX_FINDINGS,
    NormalizationError,
    normalize,
)
from nulltrace.analysis.schemas import NORMALIZATION_VERSION
from nulltrace.audits.executor import Observations, ObservedEndpoint, ObservedFinding
from nulltrace.audits.runner import AuditRunner
from nulltrace.config import sqlite_url_for
from nulltrace.core.errors import ErrorCode
from nulltrace.db.engine import make_engine, make_session_factory
from nulltrace.db.migrate import downgrade, upgrade
from nulltrace.db.models import (
    Audit,
    Confidence,
    Endpoint,
    Finding,
    FindingOccurrence,
    HttpMethod,
    Severity,
)
from tests.api_helpers import BASE_URL, build_app, new_audit, new_target
from tests.test_t015_observations import (
    GRAY_ENDPOINTS,
    AnalysisRunner,
    endpoints_of,
    executor_for,
    summary_of,
)

MARKER = "SECRET-MARKER-t016"


def item(ref: str, rk: str, cf: str, cwe: int | None, m: str, p: str, s: int) -> dict[str, Any]:
    return {"t": "F", "r": ref, "pl": int(ref.split("-")[0]), "rk": rk, "cf": cf, "cwe": cwe,
            "m": m, "p": p, "s": s}  # fmt: skip


# GRAY_BOX: 12 наблюдений endpoint, 11 уникальных (GET /account — 200 и 401).
# 10020-1 на GET /account наблюдается с кодами 200 и 401 и разными атрибутами (D-020).
GRAY_ITEMS: list[dict[str, Any]] = [
    *GRAY_ENDPOINTS,
    item("10020-1", "MEDIUM", "MEDIUM", 1021, "GET", "/", 200),
    item("10020-1", "MEDIUM", "MEDIUM", 1021, "GET", "/account", 200),
    item("10020-1", "LOW", "HIGH", 1021, "GET", "/account", 401),
    item("10021", "LOW", "MEDIUM", 693, "GET", "/", 200),
    item("10038-1", "MEDIUM", "HIGH", 693, "GET", "/about", 200),
    item("10202", "INFO", "LOW", 352, "GET", "/login", 200),
]


@pytest.fixture
def app(db_url: str) -> Iterator[tuple[TestClient, AnalysisRunner]]:
    runner = AnalysisRunner(GRAY_ITEMS, per_page=4)
    client = TestClient(build_app(db_url, executor_for(runner)), base_url=BASE_URL)
    client.__enter__()
    yield client, runner
    client.__exit__(None, None, None)


def _audit_runner(client: TestClient) -> AuditRunner:
    runner: AuditRunner = client.app.state.audit_service.runner  # type: ignore[attr-defined]
    return runner


def _factory(db_url: str) -> sessionmaker[Session]:
    return make_session_factory(make_engine(db_url))


def _run(client: TestClient, mode: str = "GRAY_BOX") -> str:
    audit_id: str = new_audit(client, new_target(client)["id"], mode)["id"]
    assert client.post(f"/v1/audits/{audit_id}/start").status_code == 202
    assert _audit_runner(client).wait_idle(5)
    return audit_id


def _get(client: TestClient, url: str, status: int = 200) -> Any:
    r = client.get(url)
    assert r.status_code == status, r.text
    return r.json()


def _counts(db_url: str) -> tuple[int, int, int]:
    with _factory(db_url)() as s:
        return (
            s.scalar(select(func.count()).select_from(Endpoint)) or 0,
            s.scalar(select(func.count()).select_from(Finding)) or 0,
            s.scalar(select(func.count()).select_from(FindingOccurrence)) or 0,
        )


# --- хранение ------------------------------------------------------------------------------------


def test_completed_audit_stores_logical_findings_and_occurrences(
    app: tuple[TestClient, AnalysisRunner], db_url: str
) -> None:
    client, _ = app
    audit_id = _run(client)
    assert _get(client, f"/v1/audits/{audit_id}")["status"] == "COMPLETED"
    # 12 наблюдений endpoint; 6 наблюдений находок → 5 логических находок, 6 наблюдений.
    assert _counts(db_url) == (12, 5, 6)
    with _factory(db_url)() as s:
        audit = s.get(Audit, uuid.UUID(audit_id))
        assert audit is not None and audit.normalization_version == NORMALIZATION_VERSION


def test_fingerprint_is_compatible_with_t015_formula(
    app: tuple[TestClient, AnalysisRunner], db_url: str
) -> None:
    client, _ = app
    _run(client)
    with _factory(db_url)() as s:
        for f in s.scalars(select(Finding)):
            assert f.endpoint is not None
            key = f"{f.rule_id}|{f.endpoint.method.value}|{f.endpoint.path}"
            assert f.fingerprint == "zap:v1:" + hashlib.sha256(key.encode()).hexdigest()


def test_normalization_failure_writes_nothing(
    app: tuple[TestClient, AnalysisRunner], db_url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, _ = app

    def reject(*_: Any, **__: Any) -> Any:
        raise NormalizationError("too many findings", ErrorCode.LIMIT_EXCEEDED)

    monkeypatch.setattr("nulltrace.audits.runner.normalize", reject)
    audit_id = _run(client)
    audit = _get(client, f"/v1/audits/{audit_id}")
    assert (audit["status"], audit["error_code"]) == ("FAILED", "LIMIT_EXCEEDED")
    assert _counts(db_url) == (0, 0, 0)
    _get(client, f"/v1/audits/{audit_id}/summary", 409)


def test_rule_plugin_mismatch_fails_analysis_without_partial_write(db_url: str) -> None:
    items = [
        *GRAY_ENDPOINTS,
        {**item("10020-1", "MEDIUM", "MEDIUM", 1021, "GET", "/", 200), "pl": 10021},
    ]
    runner = AnalysisRunner(items)
    with TestClient(build_app(db_url, executor_for(runner)), base_url=BASE_URL) as client:
        audit = _get(client, f"/v1/audits/{_run(client)}")
    assert (audit["status"], audit["error_code"]) == ("FAILED", "ANALYSIS_FAILED")
    assert _counts(db_url) == (0, 0, 0)


@pytest.mark.parametrize(
    "item",
    [
        {**item("10020-1", "MEDIUM", "MEDIUM", 1021, "GET", "/", 200), "r": MARKER},
        item("10020-1", "MEDIUM", "MEDIUM", 1021, "GET", f"/{MARKER}", 200),
    ],
    ids=["rule", "path"],
)
def test_marker_values_do_not_reach_storage_logs_or_api(
    db_url: str, tmp_path: Path, caplog: pytest.LogCaptureFixture, item: dict[str, Any]
) -> None:
    caplog.set_level(logging.DEBUG)
    runner = AnalysisRunner([*GRAY_ENDPOINTS, item])
    with TestClient(build_app(db_url, executor_for(runner)), base_url=BASE_URL) as client:
        audit_id = _run(client)
        bodies = [
            client.get(f"/v1/audits/{audit_id}").text,
            client.get("/v1/audits").text,
            *(
                client.get(f"/v1/audits/{audit_id}/{r}").text
                for r in ("endpoints", "findings", "summary")
            ),
        ]
    assert all(MARKER not in b for b in bodies)
    assert MARKER not in caplog.text
    assert _counts(db_url) == (0, 0, 0)
    for path in tmp_path.rglob("*"):
        if path.is_file():
            assert MARKER.encode() not in path.read_bytes(), path.name


# --- лимиты REQ-046 -------------------------------------------------------------------------------


def test_normalization_limits() -> None:
    ep = ObservedEndpoint(HttpMethod.GET, "/", 200)
    many = tuple(ObservedEndpoint(HttpMethod.GET, f"/p{i}", 200) for i in range(MAX_ENDPOINTS + 1))
    with pytest.raises(NormalizationError) as exc:
        normalize(Observations(many, ()))
    assert exc.value.code is ErrorCode.LIMIT_EXCEEDED
    f = ObservedFinding("zap", "10021", 10021, Severity.LOW, Confidence.MEDIUM, 693, ep)
    with pytest.raises(NormalizationError) as exc:
        normalize(Observations((ep,), (f,) * (MAX_FINDINGS + 1)))
    assert exc.value.code is ErrorCode.LIMIT_EXCEEDED
    # На границе лимита — одна логическая находка.
    assert len(normalize(Observations((ep,), (f,) * MAX_FINDINGS)).findings) == 1


# --- API ------------------------------------------------------------------------------------------


def test_endpoints_api_distinguishes_observations_and_unique_endpoints(
    app: tuple[TestClient, AnalysisRunner],
) -> None:
    client, _ = app
    audit_id = _run(client)
    page = _get(client, f"/v1/audits/{audit_id}/endpoints?limit=200")
    assert (page["total"], page["http_observations"]) == (11, 12)
    by_key = {(e["method"], e["path"]): e for e in page["items"]}
    account = by_key[("GET", "/account")]
    assert account["statuses"] == [200, 401]
    assert account["classes"] == ["SUCCESS", "ACCESS_DENIED"]
    assert (account["success"], account["redirect"], account["access_denied"]) == (
        True,
        False,
        True,
    )
    login = by_key[("POST", "/login")]
    assert login["statuses"] == [303]
    assert (login["success"], login["redirect"], login["access_denied"]) == (False, True, False)
    # Пагинация: страницы складываются в полный стабильный список.
    pages = [
        _get(client, f"/v1/audits/{audit_id}/endpoints?limit=4&offset={o}")["items"]
        for o in (0, 4, 8)
    ]
    assert [e for p in pages for e in p] == page["items"]


def test_findings_api_dedup_filters_and_stable_sort(
    app: tuple[TestClient, AnalysisRunner],
) -> None:
    client, _ = app
    audit_id = _run(client)
    url = f"/v1/audits/{audit_id}/findings"
    page = _get(client, url)
    assert page["total"] == 5
    order = [
        (f["severity"], f["confidence"], f["rule_id"], f["endpoint"]["path"]) for f in page["items"]
    ]
    assert order == [
        ("MEDIUM", "HIGH", "10038-1", "/about"),
        ("MEDIUM", "MEDIUM", "10020-1", "/"),
        ("MEDIUM", "MEDIUM", "10020-1", "/account"),
        ("LOW", "MEDIUM", "10021", "/"),
        ("INFO", "LOW", "10202", "/login"),
    ]
    account = page["items"][2]
    assert account["endpoint"] == {"method": "GET", "path": "/account", "status_code": 200}
    assert account["observed_statuses"] == [200, 401]
    assert (account["occurrences"], account["attributes_consistent"]) == (2, False)
    assert "не доказанная эксплуатируемая уязвимость" in account["remediation"]
    assert page["items"][0]["attributes_consistent"] is True
    assert _get(client, url)["items"] == page["items"]  # повторное чтение — тот же порядок

    medium = _get(client, f"{url}?severity=MEDIUM")
    assert medium["total"] == 3
    both = _get(client, f"{url}?severity=LOW&severity=INFO")
    assert [f["rule_id"] for f in both["items"]] == ["10021", "10202"]
    assert _get(client, f"{url}?severity=MEDIUM&confidence=HIGH")["total"] == 1
    assert _get(client, f"{url}?confidence=CONFIRMED")["total"] == 0
    second = _get(client, f"{url}?limit=2&offset=2")
    assert (second["total"], second["items"]) == (5, page["items"][2:4])

    for bad in ("severity=CRITICAL", "confidence=certain", "limit=0", "offset=-1", "limit=10000"):
        _get(client, f"{url}?{bad}", 422)


def test_summary_api(app: tuple[TestClient, AnalysisRunner]) -> None:
    client, _ = app
    audit_id = _run(client)
    summary = _get(client, f"/v1/audits/{audit_id}/summary")
    assert summary == {
        "audit_id": audit_id,
        "mode": "GRAY_BOX",
        "engine_version": "zap/2.17.1 pscan/0.6.0 pscanrules/79.0.0",
        "scenario_version": summary["scenario_version"],
        "normalization_version": NORMALIZATION_VERSION,
        "session_state": None,
        "http_observations": 12,
        "unique_endpoints": 11,
        "observations_by_class": {"SUCCESS": 9, "REDIRECT": 2, "ACCESS_DENIED": 1, "OTHER": 0},
        "unique_endpoints_by_class": {"SUCCESS": 9, "REDIRECT": 2, "ACCESS_DENIED": 1, "OTHER": 0},
        "findings": 5,
        "findings_by_severity": {"HIGH": 0, "MEDIUM": 3, "LOW": 1, "INFO": 1, "UNKNOWN": 0},
        "findings_by_confidence": {
            "CONFIRMED": 0,
            "HIGH": 1,
            "MEDIUM": 3,
            "LOW": 1,
            "UNKNOWN": 0,
        },
        "unique_rules": 4,
        "service_endpoints": 0,
        "service_findings": 0,
    }
    assert summary["scenario_version"]


def test_black_box_results(db_url: str) -> None:
    runner = AnalysisRunner(endpoints_of("BLACK_BOX"))
    with TestClient(build_app(db_url, executor_for(runner)), base_url=BASE_URL) as client:
        audit_id = _run(client, "BLACK_BOX")
        summary = _get(client, f"/v1/audits/{audit_id}/summary")
        assert (summary["http_observations"], summary["unique_endpoints"]) == (8, 8)
        assert summary["findings"] == 0
        assert summary["observations_by_class"]["ACCESS_DENIED"] == 4
        assert _get(client, f"/v1/audits/{audit_id}/findings")["items"] == []


def test_results_only_for_completed_audits(app: tuple[TestClient, AnalysisRunner]) -> None:
    client, runner = app
    queued = new_audit(client, new_target(client)["id"])["id"]
    for r in ("endpoints", "findings", "summary"):
        body = _get(client, f"/v1/audits/{queued}/{r}", 409)
        assert body["error"]["code"] == "RESULTS_NOT_AVAILABLE"
        _get(client, f"/v1/audits/{uuid.uuid4()}/{r}", 404)
        _get(client, f"/v1/audits/not-a-uuid/{r}", 422)

    runner.auto_finish = False
    running = new_audit(client, new_target(client)["id"])["id"]
    client.post(f"/v1/audits/{running}/start")
    assert _get(client, f"/v1/audits/{running}")["status"] == "RUNNING"
    _get(client, f"/v1/audits/{running}/summary", 409)
    client.post(f"/v1/audits/{running}/cancel")
    assert _audit_runner(client).wait_idle(5)
    assert _get(client, f"/v1/audits/{running}")["status"] == "CANCELLED"
    _get(client, f"/v1/audits/{running}/findings", 409)


def test_two_audits_results_do_not_mix(app: tuple[TestClient, AnalysisRunner]) -> None:
    client, runner = app
    first = _run(client)
    runner.items = list(GRAY_ENDPOINTS)
    runner.summary = summary_of(runner.items, runner.per_page)
    second = _run(client)
    assert _get(client, f"/v1/audits/{first}/summary")["findings"] == 5
    assert _get(client, f"/v1/audits/{second}/summary")["findings"] == 0


# --- миграция и целостность -----------------------------------------------------------------------


def test_upgrade_preserves_completed_audit_as_legacy(db_url: str) -> None:
    """0002 → 0001 → 0002: строки аудита сохраняются, normalization_version = NULL (наблюдения
    без finding_occurrence читаются как аудит до T-016, задним числом не изменяются)."""
    runner = AnalysisRunner(GRAY_ITEMS)
    with TestClient(build_app(db_url, executor_for(runner)), base_url=BASE_URL) as client:
        audit_id = _run(client)
        before = _get(client, f"/v1/audits/{audit_id}/findings")
    downgrade(db_url, "0001")
    upgrade(db_url)
    assert _counts(db_url) == (12, 5, 0)
    with TestClient(build_app(db_url, executor_for(runner)), base_url=BASE_URL) as client:
        summary = _get(client, f"/v1/audits/{audit_id}/summary")
        after = _get(client, f"/v1/audits/{audit_id}/findings")
    assert summary["normalization_version"] is None
    assert (summary["http_observations"], summary["findings"]) == (12, 5)
    assert [f["id"] for f in after["items"]] == [f["id"] for f in before["items"]]
    account = after["items"][2]
    assert (account["observed_statuses"], account["occurrences"]) == ([200], 1)
    assert account["attributes_consistent"] is True


def test_occurrence_must_reference_same_audit(db_url: str) -> None:
    runner = AnalysisRunner(GRAY_ITEMS)
    with TestClient(build_app(db_url, executor_for(runner)), base_url=BASE_URL) as client:
        first, second = uuid.UUID(_run(client)), uuid.UUID(_run(client))
    factory = _factory(db_url)
    with factory() as s:
        finding = s.scalars(select(Finding).where(Finding.audit_id == first)).first()
        other = s.scalars(select(Endpoint).where(Endpoint.audit_id == second)).first()
        assert finding is not None and other is not None
        s.add(
            FindingOccurrence(
                id=uuid.uuid4(),
                audit_id=first,
                finding_id=finding.id,
                endpoint_id=other.id,
                severity=Severity.LOW,
                confidence=Confidence.LOW,
                cwe_id=None,
                cwe_key=0,
            )
        )
        with pytest.raises(IntegrityError):
            s.commit()
    with factory() as s:
        assert s.execute(text("PRAGMA foreign_keys")).scalar() == 1


# --- F1 (ревью PR #9): варианты атрибутов одного наблюдения endpoint ------------------------------

VARIANTS: list[dict[str, Any]] = [
    item("10021", "LOW", "MEDIUM", 693, "GET", "/", 200),
    item("10021", "MEDIUM", "MEDIUM", 693, "GET", "/", 200),  # другая severity
    item("10021", "LOW", "HIGH", 693, "GET", "/", 200),  # другая confidence
    item("10021", "LOW", "MEDIUM", None, "GET", "/", 200),  # CWE NULL
    item("10038-1", "MEDIUM", "HIGH", 693, "GET", "/about", 200),  # согласованная находка
]


def _variant_results(db_url: str, findings: list[dict[str, Any]]) -> tuple[Any, Any]:
    runner = AnalysisRunner([*GRAY_ENDPOINTS, *findings])
    with TestClient(build_app(db_url, executor_for(runner)), base_url=BASE_URL) as client:
        audit_id = _run(client)
        assert _get(client, f"/v1/audits/{audit_id}")["status"] == "COMPLETED"
        page = _get(client, f"/v1/audits/{audit_id}/findings")
        summary = _get(client, f"/v1/audits/{audit_id}/summary")
    return page, summary


@pytest.mark.parametrize("order", ["forward", "reversed"])
def test_attribute_variants_survive_storage_and_api(db_url: str, order: str) -> None:
    findings = VARIANTS if order == "forward" else VARIANTS[::-1]
    page, summary = _variant_results(db_url, findings)
    assert (page["total"], summary["findings"]) == (2, 2)  # варианты не создают новых находок
    by_rule = {f["rule_id"]: f for f in page["items"]}
    varied, stable = by_rule["10021"], by_rule["10038-1"]
    # Основной вариант по D-020: наивысшая severity → confidence → наличие CWE.
    assert (varied["severity"], varied["confidence"], varied["cwe_id"]) == ("MEDIUM", "MEDIUM", 693)
    assert varied["endpoint"] == {"method": "GET", "path": "/", "status_code": 200}
    assert varied["observed_statuses"] == [200]
    assert (varied["occurrences"], varied["attributes_consistent"]) == (4, False)
    assert (stable["occurrences"], stable["attributes_consistent"]) == (1, True)
    with _factory(db_url)() as s:
        rows = s.scalars(select(FindingOccurrence)).all()
        variants = {(r.severity.value, r.confidence.value, r.cwe_id, r.cwe_key) for r in rows}
    assert variants == {
        ("LOW", "MEDIUM", 693, 693),
        ("MEDIUM", "MEDIUM", 693, 693),
        ("LOW", "HIGH", 693, 693),
        ("LOW", "MEDIUM", None, 0),
        ("MEDIUM", "HIGH", 693, 693),
    }


def test_attribute_variants_do_not_depend_on_input_order(tmp_path: Path) -> None:
    results = []
    for n, findings in enumerate((VARIANTS, VARIANTS[::-1], VARIANTS[2:] + VARIANTS[:2])):
        page, summary = _variant_results(sqlite_url_for(tmp_path / f"order{n}.db"), findings)
        items = [{k: v for k, v in f.items() if k != "id"} for f in page["items"]]
        results.append((items, {k: v for k, v in summary.items() if k != "audit_id"}))
    assert results[0] == results[1] == results[2]


def _occurrence_row(s: Session, **over: Any) -> FindingOccurrence:
    finding = s.scalars(select(Finding)).first()
    assert finding is not None and finding.endpoint_id is not None
    values: dict[str, Any] = {
        "id": uuid.uuid4(),
        "audit_id": finding.audit_id,
        "finding_id": finding.id,
        "endpoint_id": finding.endpoint_id,
        "severity": Severity.INFO,
        "confidence": Confidence.UNKNOWN,
        "cwe_id": None,
        "cwe_key": 0,
    }
    values.update(over)
    return FindingOccurrence(**values)


@pytest.mark.parametrize(
    "rows",
    [
        [{}, {}],  # точный дубликат варианта с CWE NULL
        [{"cwe_id": 79, "cwe_key": 79}, {"cwe_id": 79, "cwe_key": 79}],  # точный дубликат с CWE
        [{"cwe_id": 79, "cwe_key": 0}],  # cwe_key не равен coalesce(cwe_id, 0)
        [{"cwe_id": None, "cwe_key": 79}],
    ],
    ids=["dup-null-cwe", "dup-cwe", "key-mismatch", "key-for-null"],
)
def test_occurrence_variant_integrity_in_sqlite(db_url: str, rows: list[dict[str, Any]]) -> None:
    _variant_results(db_url, VARIANTS)
    with _factory(db_url)() as s, pytest.raises(IntegrityError):
        for over in rows:
            s.add(_occurrence_row(s, **over))
            s.flush()


def test_distinct_variant_rows_are_allowed(db_url: str) -> None:
    _variant_results(db_url, VARIANTS)
    with _factory(db_url)() as s:
        s.add(_occurrence_row(s))
        s.add(_occurrence_row(s, cwe_id=79, cwe_key=79))
        s.commit()
