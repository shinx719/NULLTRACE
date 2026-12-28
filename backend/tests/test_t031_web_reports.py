"""T-031: `nulltrace-diff/2`, `nulltrace-report/2` и списки результатов веб-аудитов.

Аудиты выполняются имитацией исполнителя (снимки `nulltrace-obs/1` и `/2`). Golden-файлы
`golden/t031/*.json` — синтетические снимки и вручную рассчитанные ожидания, без перегенерации.
"""

from __future__ import annotations

import io
import json
import re
import sqlite3
import uuid
from collections.abc import Callable
from fractions import Fraction
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from nulltrace_webcore import observations as obs
from pypdf import PdfReader

from nulltrace.analysis.comparison_schemas import (
    ALGORITHM_VERSION_WEB,
    AuditMeta,
    AuditSnapshot,
    DiffGroup,
    FindingSnapshot,
    IncompatibilityReason,
    Variant,
    WebScope,
    web_notices,
)
from nulltrace.analysis.differential import compare_web, incompatibility
from nulltrace.audits.executor import ObservedEndpoint, StepEndpoint
from nulltrace.db.models import (
    AuditMode,
    AuditStatus,
    Confidence,
    HttpMethod,
    PlanStepRole,
    SessionState,
    Severity,
    TargetType,
)
from nulltrace.reports import service as report_service
from nulltrace.reports.json_export import parse_web_json, report_json_schema_text
from nulltrace.reports.report_schemas import WebAuditReport, WebComparisonReport
from nulltrace.web.executor import WebExecutionJob
from tests.api_helpers import BASE_URL, assert_error, service_of
from tests.fake_web_executor import FakeWebExecutor, gray_snapshot_for, snapshot_for
from tests.test_t026_scope_api import (  # noqa: F401 - фикстуры
    _close_clients,
    approve,
    approved_target,
    client_for,
    create_audit,
    manifests,
    revoke,
)

GOLDEN = sorted((Path(__file__).parent / "golden" / "t031").glob("*.json"))
DOCS = Path(__file__).resolve().parents[2] / "docs" / "schemas"
ROUTES = {"helpdesk": ["home", "account"], "catalog": ["home", "orders"]}
SECURED = {"helpdesk": "/account", "catalog": "/orders"}


# --- golden diff/2 --------------------------------------------------------------------------------


def _endpoint(raw: list[Any]) -> StepEndpoint:
    ordinal, role, method, path, status = raw
    return StepEndpoint(HttpMethod(method), path, status, ordinal, PlanStepRole(role), None)


def _snapshot(raw: dict[str, Any]) -> AuditSnapshot:
    steps = {e[0]: _endpoint(e) for e in raw["steps"]}
    findings = tuple(
        FindingSnapshot(
            fingerprint=f["fp"],
            engine="zap",
            rule_id=f["rule"],
            title=f["rule"],
            severity=Severity(f["sev"]),
            confidence=Confidence.MEDIUM,
            cwe_id=693,
            endpoint=steps[f["step"]],
            variants=frozenset(
                Variant(steps[s].status, Severity(sev), Confidence.MEDIUM, 693)
                for s, sev in f["variants"]
            ),
        )
        for f in raw["findings"]
    )
    return AuditSnapshot(tuple(steps.values()), findings)


def _groups(items: Any, key: Callable[[Any], str]) -> dict[str, list[str]]:
    return {g.value: sorted(key(d) for d in items if d.group is g) for g in DiffGroup}


@pytest.mark.parametrize("path", GOLDEN, ids=[p.stem for p in GOLDEN])
def test_golden(path: Path) -> None:
    data = json.loads(path.read_text(encoding="utf-8"))
    expected = data["expected"]
    result = compare_web(_snapshot(data["baseline"]), _snapshot(data["candidate"]))
    assert result.algorithm_version == ALGORITHM_VERSION_WEB == "nulltrace-diff/2"
    em, fm = result.endpoint_metrics, result.finding_metrics
    actual = {
        "endpoints": _groups(result.endpoints, lambda d: f"{d.method.value} {d.path}"),
        "findings": _groups(result.findings, lambda d: d.fingerprint),
        "service_endpoints": _groups(
            result.service_endpoints, lambda d: f"{d.method.value} {d.path}"
        ),
        "service_findings": _groups(result.service_findings, lambda d: d.fingerprint),
        "statuses_changed": em.common_statuses_changed,
        "observations": [em.baseline_observations, em.candidate_observations],
        "success": [em.success.baseline_count, em.success.candidate_count],
        "access_denied": [em.access_denied.baseline_count, em.access_denied.candidate_count],
        "finding_counts": [fm.findings.baseline_count, fm.findings.candidate_count],
        "changed_findings": {
            d.fingerprint: list(d.changed_fields) for d in result.findings if d.changed_fields
        },
    }
    jaccard = [expected.pop("endpoint_jaccard"), expected.pop("finding_jaccard")]
    assert actual == expected
    assert [em.unique.jaccard_exact, fm.findings.jaccard_exact] == [Fraction(x) for x in jaccard]


def test_golden_cases_exist() -> None:
    assert [p.stem for p in GOLDEN] == ["black_to_gray", "gray_to_gray", "service_only_finding"]


# --- совместимость --------------------------------------------------------------------------------

TARGET = uuid.uuid4()


def _scope(**kw: Any) -> WebScope:
    values: dict[str, Any] = {
        "revision_no": 1,
        "manifest_digest": "sha256:m",
        "policy_version": "web-policy/1",
        "route_set_digest": "sha256:r",
        "plan_digest": "sha256:p",
        "auth_context_digest": None,
        "revoked": False,
    }
    return WebScope(**{**values, **kw})


def _meta(mode: AuditMode = AuditMode.BLACK_BOX, **kw: Any) -> AuditMeta:
    gray = "sha256:a" if mode is AuditMode.GRAY_BOX else None
    values: dict[str, Any] = {
        "id": uuid.uuid4(),
        "target_id": TARGET,
        "mode": mode,
        "status": AuditStatus.COMPLETED,
        "engine_version": "e",
        "scenario_version": None,
        "normalization_version": "nulltrace-norm/2",
        "target_type": TargetType.WEB_APPLICATION,
        "web": _scope(auth_context_digest=gray),
    }
    return AuditMeta(**{**values, **kw})


R, BLACK, GRAY = IncompatibilityReason, AuditMode.BLACK_BOX, AuditMode.GRAY_BOX


@pytest.mark.parametrize(
    ("baseline", "candidate", "reasons"),
    [
        (_meta(), _meta(), []),
        (_meta(), _meta(GRAY), []),
        (_meta(GRAY), _meta(), []),
        (_meta(GRAY), _meta(GRAY), []),
        (_meta(), _meta(web=_scope(plan_digest="sha256:other")), []),
        (_meta(), _meta(web=_scope(manifest_digest="x")), [R.COVERAGE_MISMATCH]),
        (_meta(), _meta(web=_scope(route_set_digest="x")), [R.COVERAGE_MISMATCH]),
        (_meta(), _meta(web=_scope(policy_version="x")), [R.COVERAGE_MISMATCH]),
        (_meta(), _meta(GRAY, web=_scope(route_set_digest="x")), [R.COVERAGE_MISMATCH]),
        (
            _meta(GRAY),
            _meta(GRAY, web=_scope(auth_context_digest="b")),
            [R.AUTH_CONTEXT_MISMATCH],
        ),
        (_meta(), _meta(engine_version="other"), [R.ENGINE_VERSION_MISMATCH]),
        (_meta(), _meta(target_id=uuid.uuid4()), [R.TARGET_MISMATCH]),
        (
            _meta(),
            _meta(normalization_version="nulltrace-norm/1"),
            [R.NORMALIZATION_VERSION_UNSUPPORTED],
        ),
        (
            _meta(),
            _meta(
                target_id=uuid.uuid4(),
                target_type=TargetType.TRAINING_LAB,
                normalization_version="nulltrace-norm/1",
                scenario_version="s/1",
                web=None,
            ),
            [R.TARGET_MISMATCH, R.TARGET_TYPE_MISMATCH, R.NORMALIZATION_VERSION_MISMATCH],
        ),
    ],
)
def test_incompatibility(
    baseline: AuditMeta, candidate: AuditMeta, reasons: list[IncompatibilityReason]
) -> None:
    assert list(incompatibility(baseline, candidate)) == reasons


def test_notices() -> None:
    assert web_notices(_meta(), _meta()) == ()
    revoked = _meta(GRAY, web=_scope(revoked=True), session_state=SessionState.NOT_TERMINATED)
    assert web_notices(_meta(), revoked) == (
        "ACCESS_LEVEL_DIFFERENCE",
        "SCOPE_REVOKED_AFTER_AUDIT",
        "SESSION_NOT_TERMINATED",
    )


# --- сквозь API -----------------------------------------------------------------------------------


def web_snapshot(job: WebExecutionJob) -> Any:
    """BLACK_BOX: защищённый маршрут — 403; GRAY_BOX — 200. Находка на главной — всегда; на
    защищённом маршруте — в GRAY_BOX; на входе — только служебная."""

    def finding(i: int, rule: int) -> dict[str, Any]:
        return obs.finding_item(i, str(rule), rule, "LOW", "MEDIUM", 693)

    last_route = max(i for i, s in enumerate(job.steps) if s.role is PlanStepRole.ROUTE)
    home = next(i for i, s in enumerate(job.steps) if s.route_id == "home")
    if job.mode is AuditMode.BLACK_BOX:
        return snapshot_for(job, [finding(home, 10021)])
    return gray_snapshot_for(
        job,
        [finding(0, 10021), finding(1, 10021), finding(home, 10021), finding(last_route, 10021)],
    )


def complete(client: TestClient, target_id: str, mode: str = "BLACK_BOX") -> str:
    profile = None
    if mode == "GRAY_BOX":
        (p,) = client.get(f"/v1/targets/{target_id}/auth-profiles").json()
        profile = p["id"]
    r = create_audit(client, target_id, mode, profile)
    assert r.status_code == 201, r.text
    audit_id: str = r.json()["id"]
    assert client.post(f"/v1/audits/{audit_id}/start").status_code == 202
    assert service_of(client.app).runner.wait_idle(10)  # type: ignore[arg-type]
    done = client.get(f"/v1/audits/{audit_id}").json()
    assert done["status"] == "COMPLETED", done
    return audit_id


def web_client(db_url: str, manifests: Path) -> tuple[TestClient, FakeWebExecutor]:  # noqa: F811
    web = FakeWebExecutor(session=SessionState.TERMINATED, snapshot=web_snapshot)
    web.finish.set()
    return client_for(db_url, manifests, web), web


def post_comparison(client: TestClient, b: str, c: str) -> Any:
    return client.post("/v1/comparisons", json={"baseline_audit_id": b, "candidate_audit_id": c})


def get_json(client: TestClient, url: str) -> Any:
    r = client.get(url)
    assert r.status_code == 200, r.text
    return r.json()


@pytest.mark.parametrize("stand", ["helpdesk", "catalog"])
def test_black_and_gray_on_both_stands(db_url: str, manifests: Path, stand: str) -> None:  # noqa: F811
    client, _ = web_client(db_url, manifests)
    target, rev = approved_target(client, stand, ROUTES[stand])
    black, gray = complete(client, target["id"]), complete(client, target["id"], "GRAY_BOX")

    # Списки и сводка — по маршрутам; служебная группа — отдельно.
    summary = get_json(client, f"/v1/audits/{gray}/summary")
    routes = get_json(client, f"/v1/audits/{gray}/endpoints")
    service = get_json(client, f"/v1/audits/{gray}/endpoints?service=true")
    assert (summary["unique_endpoints"], routes["total"], routes["http_observations"]) == (2, 2, 2)
    assert (summary["service_endpoints"], service["total"]) == (3, 3)
    assert service["http_observations"] == 4
    assert {e["method"] for e in service["items"]} == {"GET", "POST"}
    assert (summary["findings"], summary["service_findings"]) == (2, 1)
    findings = get_json(client, f"/v1/audits/{gray}/findings")["items"]
    assert {f["endpoint"]["path"] for f in findings} == {"/", SECURED[stand]}
    assert {f["occurrences"] for f in findings} == {1}
    (login,) = get_json(client, f"/v1/audits/{gray}/findings?service=true")["items"]
    assert login["endpoint"]["method"] == "POST"

    # Сравнение BLACK → GRAY.
    r = post_comparison(client, black, gray)
    assert r.status_code == 201, r.text
    cmp = r.json()
    assert post_comparison(client, black, gray).status_code == 200  # та же пара — та же запись
    assert cmp["algorithm_version"] == "nulltrace-diff/2"
    assert cmp["notice"]["code"] == "ABSENCE_IS_NOT_REMEDIATION"
    assert [n["code"] for n in cmp["notices"]] == ["ACCESS_LEVEL_DIFFERENCE"]
    assert (cmp["service_endpoints"], cmp["service_findings"]) == (3, 1)
    assert cmp["endpoints"]["baseline_observations"] == 2
    assert cmp["endpoints"]["candidate_observations"] == 2
    url = f"/v1/comparisons/{cmp['id']}"
    only = get_json(client, f"{url}/findings?group=CANDIDATE_ONLY")["items"]
    assert [f["candidate"]["endpoint"]["path"] for f in only] == [SECURED[stand]]
    assert get_json(client, f"{url}/findings?service=true")["total"] == 1
    assert get_json(client, f"{url}/endpoints?service=true")["total"] == 3

    # Отчёты: одна модель, три формата.
    audit_report = parse_web_json(client.get(f"/v1/audits/{gray}/report?format=json").content)
    assert isinstance(audit_report, WebAuditReport)
    assert audit_report.schema_version == "nulltrace-report/2"
    assert audit_report.target.stand_id == stand
    assert audit_report.audit.session_state is SessionState.TERMINATED
    assert [c.role.value for c in audit_report.coverage] == [
        "AUTH_LOGIN", "AUTH_VERIFY", "ROUTE", "ROUTE", "AUTH_LOGOUT", "AUTH_POST_LOGOUT_VERIFY",
    ]  # fmt: skip
    assert audit_report.summary.findings == len(audit_report.findings) == 2
    assert len(audit_report.service_findings) == 1
    diff_report = parse_web_json(client.get(f"{url}/report?format=json").content)
    assert isinstance(diff_report, WebComparisonReport)
    assert diff_report.versions.comparison_algorithm == "nulltrace-diff/2"
    assert (len(diff_report.service_endpoints), len(diff_report.service_findings)) == (3, 1)
    assert [n.code for n in diff_report.notices][:2] == [
        "ABSENCE_IS_NOT_REMEDIATION",
        "ACCESS_LEVEL_DIFFERENCE",
    ]
    for path, parts in {
        f"/v1/audits/{gray}/report": ["2.1. Область аудита", "4.1. Покрытие плана",
                                      "4.2. Находки служебных действий", "Стенд",
                                      "подтверждено контрольным запросом", "nulltrace-norm/2"],
        f"{url}/report": ["4.6. Служебные действия аутентификации", "ACCESS_LEVEL_DIFFERENCE",
                          "ABSENCE_IS_NOT_REMEDIATION", "nulltrace-diff/2", "Стенд"],
    }.items():  # fmt: skip
        html = client.get(path).text
        pdf = client.get(f"{path}?format=pdf")
        assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF")
        text = "\n".join(p.extract_text() or "" for p in PdfReader(io.BytesIO(pdf.content)).pages)
        for part in parts:
            assert part in html, part
            assert re.sub(r"\s+", "", part) in re.sub(r"\s+", "", text), part
        for body in (html, text):  # тексты лаборатории и ложные выводы в отчёт не попадают
            assert "учебной лаборатории" not in body and "Учебный профиль" not in body
            assert "устранена" not in body.replace("не считается устранённой", "")

    # Отзыв после аудита: сравнение остаётся, появляется пометка.
    assert revoke(client, target["id"], rev["id"]).status_code == 200
    codes = [n["code"] for n in get_json(client, url)["notices"]]
    assert codes == ["ACCESS_LEVEL_DIFFERENCE", "SCOPE_REVOKED_AFTER_AUDIT"]
    assert get_json(client, url)["candidate"]["scope_revoked"] is True
    report = parse_web_json(client.get(f"/v1/audits/{gray}/report?format=json").content)
    assert "SCOPE_REVOKED_AFTER_AUDIT" in [n.code for n in report.notices]


def test_black_box_report_has_no_session_section(db_url: str, manifests: Path) -> None:  # noqa: F811
    client, _ = web_client(db_url, manifests)
    target, _ = approved_target(client, "catalog", ["home"])
    audit = complete(client, target["id"])
    html = client.get(f"/v1/audits/{audit}/report").text
    assert "Тестовая сессия" not in html and "4.2." not in html
    assert "4.1. Покрытие плана" in html and "Версия сценария" not in html


def test_incompatible_web_audits_are_refused(db_url: str, manifests: Path) -> None:  # noqa: F811
    client, _ = web_client(db_url, manifests)
    target, first_rev = approved_target(client, "catalog", ["home"])
    first = complete(client, target["id"])
    # Новая ревизия с другим набором маршрутов.
    assert revoke(client, target["id"], first_rev["id"]).status_code == 200
    r = client.post(
        f"/v1/targets/{target['id']}/revisions",
        json={"route_ids": ["home", "about"], "declaration": True},
    )
    assert r.status_code == 201, r.text
    assert approve(client, target["id"], r.json()["id"]).status_code == 200
    second = complete(client, target["id"])
    r = post_comparison(client, first, second)
    assert_error(r, 409, "AUDITS_INCOMPATIBLE")
    assert [d["type"] for d in r.json()["error"]["details"]] == ["COVERAGE_MISMATCH"]
    # Другая цель.
    other, _ = approved_target(client, "helpdesk", ["home"])
    r = post_comparison(client, first, complete(client, other["id"]))
    assert [d["type"] for d in r.json()["error"]["details"]] == ["TARGET_MISMATCH",
                                                                 "COVERAGE_MISMATCH"]  # fmt: skip


def test_tampered_snapshot_is_refused_in_comparison_and_report(
    db_url: str,
    manifests: Path,  # noqa: F811
    tmp_path: Path,
) -> None:
    """Digest защищает исходный снимок; производные записи им полностью не покрываются."""
    client, _ = web_client(db_url, manifests)
    target, _ = approved_target(client, "catalog", ["home"])
    a, b = complete(client, target["id"]), complete(client, target["id"])
    with sqlite3.connect(tmp_path / "test.db") as conn:
        conn.execute("UPDATE web_observation_snapshot SET items = replace(items, '200', '201')")
    # Сбой целостности — ошибка сервера, а не отчёт или сравнение по повреждённым данным.
    quiet = TestClient(client.app, base_url=BASE_URL, raise_server_exceptions=False)
    r = quiet.get(f"/v1/audits/{a}/report?format=json")
    assert_error(r, 500, "INTERNAL_ERROR")
    r = quiet.post(
        "/v1/comparisons",
        json={"baseline_audit_id": a, "candidate_audit_id": b},
        headers=dict(client.headers),
    )
    assert_error(r, 500, "INTERNAL_ERROR")


def test_json_schema_files_match_models() -> None:
    for web, name in ((False, "nulltrace-report-1"), (True, "nulltrace-report-2")):
        text = (DOCS / f"{name}.schema.json").read_text(encoding="utf-8")
        assert text == report_json_schema_text(web)


def test_limits_count_service_rows(
    db_url: str,
    manifests: Path,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client, _ = web_client(db_url, manifests)
    target, _ = approved_target(client, "helpdesk", ROUTES["helpdesk"])
    gray = complete(client, target["id"], "GRAY_BOX")
    # 2 находки + 1 служебная + 2 endpoints + 6 шагов покрытия.
    monkeypatch.setattr(report_service, "MAX_ROWS", 11)
    assert client.get(f"/v1/audits/{gray}/report?format=json").status_code == 200
    monkeypatch.setattr(report_service, "MAX_ROWS", 10)
    r = client.get(f"/v1/audits/{gray}/report?format=json")
    assert_error(r, 422, "REPORT_TOO_LARGE")


def test_plain_endpoint_is_not_service() -> None:
    from nulltrace.analysis.results import is_service

    assert not is_service(ObservedEndpoint(HttpMethod.GET, "/", 200))
