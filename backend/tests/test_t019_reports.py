"""T-019: отчёты по аудиту и сравнению — HTML, PDF, JSON (D-023).

Аудиты выполняются имитацией исполнителя T-015 (как в тестах T-017); перед формированием отчётов
лаборатория «отключается»: отчёт не должен к ней обращаться и не запускает аудитов. Метрики
сверяются с API T-016/T-017, а не с константами.
"""

# Фикстуры `lab` и `pair` импортируются из тестов T-017; параметры тестов с теми же именами —
# штатный механизм pytest, а не переопределение.
# ruff: noqa: F811

from __future__ import annotations

import io
import json
import re
import socket
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from pypdf import PdfReader
from sqlalchemy import update

from nulltrace.db.models import AuditMode, AuditStatus, Comparison, Confidence, HttpMethod, Severity
from nulltrace.reports import service as report_service
from nulltrace.reports.json_export import parse_json, report_json_schema_text
from nulltrace.reports.report_schemas import AuditReport, ComparisonReport
from tests.api_helpers import assert_error, new_audit, new_target
from tests.factories import add_audit, add_endpoint, add_finding, add_target
from tests.test_t015_observations import GRAY_ENDPOINTS
from tests.test_t017_comparisons import (  # noqa: F401 - фикстуры pytest
    BLACK_ENDPOINTS,
    BLACK_FINDINGS,
    GRAY_FINDINGS,
    Lab,
    item,
    lab,
    pair,
)

SCHEMA_FILE = (
    Path(__file__).resolve().parents[2] / "docs" / "schemas" / "nulltrace-report-1.schema.json"
)
UUID_RE = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


@pytest.fixture
def no_network(monkeypatch: pytest.MonkeyPatch) -> Iterator[list[object]]:
    """Любая попытка сетевого соединения во время формирования отчёта — ошибка теста."""
    attempts: list[object] = []

    def deny(*args: object, **_kw: object) -> None:
        attempts.append(args)
        raise AssertionError("network access during report generation")

    monkeypatch.setattr(socket.socket, "connect", deny)
    monkeypatch.setattr(socket.socket, "connect_ex", deny)
    monkeypatch.setattr(socket, "create_connection", deny)
    yield attempts
    assert attempts == []


@pytest.fixture
def compared(lab: Lab, pair: tuple[str, str]) -> tuple[str, str, str]:
    black, gray = pair
    comparison_id: str = lab.compare(black, gray)["id"]
    return black, gray, comparison_id


def get(lab: Lab, url: str, status: int = 200) -> Any:
    r = lab.client.get(url)
    assert r.status_code == status, r.text[:500]
    return r


def report_json(lab: Lab, kind: str, object_id: str) -> AuditReport | ComparisonReport:
    return parse_json(get(lab, f"/v1/{kind}/{object_id}/report?format=json").content)


def pdf_text(content: bytes) -> tuple[str, int]:
    reader = PdfReader(io.BytesIO(content))
    return "\n".join(page.extract_text() or "" for page in reader.pages), len(reader.pages)


def all_pages(lab: Lab, url: str) -> list[Any]:
    items: list[Any] = []
    offset = 0
    while True:
        page = lab.get(f"{url}{'&' if '?' in url else '?'}limit=200&offset={offset}")
        items += page["items"]
        offset += 200
        if offset >= page["total"]:
            return items


# --- отчёт по аудиту ------------------------------------------------------------------------------


def test_audit_html_report_content_and_headers(
    lab: Lab, pair: tuple[str, str], no_network: list[object]
) -> None:
    black, gray = pair
    r = get(lab, f"/v1/audits/{gray}/report")  # формат по умолчанию — html
    assert r.headers["content-type"] == "text/html; charset=utf-8"
    assert (
        r.headers["content-disposition"] == f'inline; filename="nulltrace-audit-report-{gray}.html"'
    )
    assert r.headers["cache-control"] == "no-store"
    assert r.headers["x-content-type-options"] == "nosniff"
    csp = r.headers["content-security-policy"]
    assert re.fullmatch(
        r"default-src 'none'; style-src 'sha256-[A-Za-z0-9+/=]+'; img-src data:; "
        r"base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        csp,
    )
    html = r.text
    for text in ("NULLTRACE", "Detect. Analyze. Secure.", "Отчёт по аудиту", gray, "GRAY_BOX",
                 "1. Резюме", "2. Методология", "3. Детальные находки", "4. Endpoints",
                 "5. Рекомендации", "6. Заключение", "nulltrace-norm/1",
                 "PASSIVE_ANALYSIS_SCOPE"):  # fmt: skip
        assert text in html, text
    summary = lab.get(f"/v1/audits/{gray}/summary")
    findings = all_pages(lab, f"/v1/audits/{gray}/findings")
    assert set(re.findall(r'data-fingerprint="([^"]+)"', html)) == {
        f["fingerprint"] for f in findings
    }
    assert len(findings) == summary["findings"]
    # Ни скриптов, ни внешних ресурсов, ни обработчиков событий, ни атрибутов style.
    assert not re.search(
        r"<script|<link|<img|<iframe|<object|\son\w+=|\sstyle=|\ssrc=|\shref=", html, re.I
    )
    download = get(lab, f"/v1/audits/{gray}/report?format=html&download=true")
    assert download.headers["content-disposition"].startswith("attachment; ")
    assert lab.client.get(f"/v1/audits/{black}").json()["status"] == "COMPLETED"


def test_audit_json_matches_results_api(lab: Lab, pair: tuple[str, str]) -> None:
    _, gray = pair
    r = get(lab, f"/v1/audits/{gray}/report?format=json&download=true")
    assert r.headers["content-type"] == "application/json"
    assert (
        r.headers["content-disposition"]
        == f'attachment; filename="nulltrace-audit-report-{gray}.json"'
    )
    raw = r.content.decode("utf-8")
    assert "NaN" not in raw and "Infinity" not in raw
    report = parse_json(r.content)
    assert isinstance(report, AuditReport)
    assert (report.schema_version, report.report_type) == ("nulltrace-report/1", "audit")
    summary = lab.get(f"/v1/audits/{gray}/summary")
    s = report.summary
    assert s.http_observations == summary["http_observations"]
    assert s.unique_endpoints == summary["unique_endpoints"]
    assert s.findings == summary["findings"]
    assert s.unique_rules == summary["unique_rules"]
    assert {c.severity.value: c.count for c in s.by_severity} == summary["findings_by_severity"]
    assert {c.confidence.value: c.count for c in s.by_confidence} == summary[
        "findings_by_confidence"
    ]
    by_class = summary["unique_endpoints_by_class"]
    assert (s.endpoints_success, s.endpoints_redirect, s.endpoints_access_denied,
            s.endpoints_other) == (by_class["SUCCESS"], by_class["REDIRECT"],
                                   by_class["ACCESS_DENIED"], by_class["OTHER"])  # fmt: skip
    # Полный набор находок с теми же атрибутами, что в API (порядок — порядок API).
    api = all_pages(lab, f"/v1/audits/{gray}/findings")
    assert [f.fingerprint for f in report.findings] == [f["fingerprint"] for f in api]
    for mine, theirs in zip(report.findings, api, strict=True):
        assert (mine.severity, mine.confidence, mine.cwe_id) == (
            theirs["severity"], theirs["confidence"], theirs["cwe_id"])  # fmt: skip
        assert mine.observed_statuses == theirs["observed_statuses"]
        assert mine.occurrences == theirs["occurrences"] == len(mine.variants)
        assert mine.remediation == theirs["remediation"]
    endpoints = all_pages(lab, f"/v1/audits/{gray}/endpoints")
    assert [(e.method.value, e.path, e.statuses) for e in report.endpoints] == [
        (e["method"], e["path"], e["statuses"]) for e in endpoints
    ]
    assert report.versions.normalization == "nulltrace-norm/1"
    assert report.recommendations and all(r.remediation for r in report.recommendations)


def test_all_observation_variants_preserved(lab: Lab, pair: tuple[str, str]) -> None:
    """F1/G1: варианты наблюдения находки (два кода ответа у 10038-1 на /account) сохранены."""
    _, gray = pair
    report = report_json(lab, "audits", gray)
    assert isinstance(report, AuditReport)
    account = next(f for f in report.findings if f.rule_id == "10038-1")
    assert [(v.status_code, v.severity, v.confidence) for v in account.variants] == [
        (200, Severity.LOW, Confidence.HIGH),
        (401, Severity.MEDIUM, Confidence.HIGH),
    ]
    assert account.attributes_consistent is False
    html = get(lab, f"/v1/audits/{gray}/report").text
    assert "200 · LOW · HIGH · CWE-693" in html and "401 · MEDIUM · HIGH · CWE-693" in html
    _, flat = pdf_flat(get(lab, f"/v1/audits/{gray}/report?format=pdf").content)
    # В PDF варианты — отдельная таблица (ревью PR #12, I1): строка на вариант.
    assert "Варианты наблюдений: 2" in flat
    assert all(occurrences_of(flat, variant_text(v)) == 1 for v in account.variants)


def test_audit_pdf_report(lab: Lab, pair: tuple[str, str], no_network: list[object]) -> None:
    _, gray = pair
    r = get(lab, f"/v1/audits/{gray}/report?format=pdf&download=true")
    assert r.headers["content-type"] == "application/pdf"
    assert (
        r.headers["content-disposition"]
        == f'attachment; filename="nulltrace-audit-report-{gray}.pdf"'
    )
    assert r.headers["cache-control"] == "no-store"
    assert r.content.startswith(b"%PDF-") and r.content.rstrip().endswith(b"%%EOF")
    text, pages = pdf_text(r.content)
    assert pages >= 2
    for needle in ("NULLTRACE", "Detect. Analyze. Secure.", "Отчёт по аудиту", gray,
                   "1. Резюме", "3. Детальные находки", "6. Заключение", "Стр. 2"):  # fmt: skip
        assert needle in text, needle
    report = report_json(lab, "audits", gray)
    for f in report.findings:
        assert f.fingerprint in text  # те же находки, что в JSON и HTML
    reader = PdfReader(io.BytesIO(r.content))
    assert reader.pages[0].mediabox.width == pytest.approx(595.28, abs=0.5)  # A4
    assert reader.metadata is not None and reader.metadata.title == f"Отчёт по аудиту {gray}"


def test_empty_audit_is_not_declared_secure(lab: Lab) -> None:
    audit_id = lab.run("BLACK_BOX", [])
    report = report_json(lab, "audits", audit_id)
    assert isinstance(report, AuditReport)
    assert report.findings == [] and report.recommendations == []
    assert "NO_FINDINGS_IS_NOT_SECURITY" in {n.code for n in report.notices}
    html = get(lab, f"/v1/audits/{audit_id}/report").text
    assert "NO_FINDINGS_IS_NOT_SECURITY" in html and "Находок нет." in html
    assert "безопасно" not in html.replace("не означает, что приложение безопасно", "")
    text, _ = pdf_text(get(lab, f"/v1/audits/{audit_id}/report?format=pdf").content)
    assert "NO_FINDINGS_IS_NOT_SECURITY" in text


def test_report_contains_every_finding_beyond_ui_pagination(lab: Lab) -> None:
    """Отчёт — полный результат аудита, а не страница API (> 200 находок)."""
    rules = [f"{10100 + i}" for i in range(25)]
    findings = [item(ref, "LOW", "MEDIUM", 693, e["m"], e["p"], e["s"])
                for ref in rules for e in GRAY_ENDPOINTS[:10]]  # fmt: skip
    audit_id = lab.run("GRAY_BOX", findings)
    total = lab.get(f"/v1/audits/{audit_id}/findings?limit=1")["total"]
    assert total == 250
    report = report_json(lab, "audits", audit_id)
    assert len(report.findings) == 250
    html = get(lab, f"/v1/audits/{audit_id}/report").text
    assert len(re.findall(r'class="finding" data-fingerprint=', html)) == 250


def test_historical_audit_report_is_marked_limited(lab: Lab) -> None:
    factory = lab.factory()
    with factory.begin() as s:
        target = add_target(s, name="историческая цель", lab_profile_id="training-lab-v1")
        audit = add_audit(s, target, status=AuditStatus.COMPLETED, mode=AuditMode.BLACK_BOX,
                          engine_version="zap-old", scenario_version="s-old")  # fmt: skip
        endpoint = add_endpoint(s, audit, method=HttpMethod.GET, path="/", status_code=200)
        add_finding(s, audit, endpoint_id=endpoint.id, rule_id="10021",
                    remediation="Добавьте X-Content-Type-Options: nosniff.")  # fmt: skip
        audit_id = str(audit.id)
    report = report_json(lab, "audits", audit_id)
    assert isinstance(report, AuditReport)
    assert report.limited_data is True and report.audit.normalization_version is None
    assert "LIMITED_HISTORICAL_DATA" in {n.code for n in report.notices}
    assert report.findings[0].variants == [] and report.findings[0].occurrences == 1
    html = get(lab, f"/v1/audits/{audit_id}/report").text
    assert "LIMITED_HISTORICAL_DATA" in html and "не сохранены (аудит до T-016)" in html
    text, _ = pdf_text(get(lab, f"/v1/audits/{audit_id}/report?format=pdf").content)
    assert "LIMITED_HISTORICAL_DATA" in text and "историческая цель" in text


@pytest.mark.parametrize("fmt", ["html", "pdf", "json"])
def test_incomplete_audit_has_no_report(lab: Lab, fmt: str) -> None:
    audit_id = new_audit(lab.client, lab.target_id)["id"]
    r = lab.client.get(f"/v1/audits/{audit_id}/report?format={fmt}")
    assert_error(r, 409, "RESULTS_NOT_AVAILABLE")
    assert r.headers["content-type"] == "application/json"
    assert lab.client.get(f"/v1/audits/{audit_id}").json()["status"] == "QUEUED"


def test_missing_resources_and_invalid_parameters(lab: Lab, pair: tuple[str, str]) -> None:
    _, gray = pair
    missing = uuid.uuid4()
    assert_error(lab.client.get(f"/v1/audits/{missing}/report"), 404, "NOT_FOUND")
    assert_error(lab.client.get(f"/v1/comparisons/{missing}/report"), 404, "NOT_FOUND")
    assert_error(lab.client.get("/v1/audits/not-a-uuid/report"), 422, "VALIDATION_ERROR")
    r = lab.client.get(f"/v1/audits/{gray}/report?format=docx")
    assert_error(r, 422, "VALIDATION_ERROR")
    assert r.json()["error"]["details"][0]["loc"] == ["query", "format"]
    assert_error(
        lab.client.get(f"/v1/audits/{gray}/report?download=maybe"), 422, "VALIDATION_ERROR"
    )
    assert lab.client.post(f"/v1/audits/{gray}/report").status_code == 405


# --- отчёт по сравнению ---------------------------------------------------------------------------


def test_comparison_reports_match_t017_metrics(
    lab: Lab, compared: tuple[str, str, str], no_network: list[object]
) -> None:
    black, gray, cid = compared
    api = lab.get(f"/v1/comparisons/{cid}")
    report = report_json(lab, "comparisons", cid)
    assert isinstance(report, ComparisonReport)
    assert (report.baseline.id, report.candidate.id) == (uuid.UUID(black), uuid.UUID(gray))
    em, fm = report.endpoint_metrics, report.finding_metrics
    assert em.unique.model_dump() == api["endpoints"]["unique"]
    assert em.success.model_dump() == api["endpoints"]["success"]
    assert em.access_denied.model_dump() == api["endpoints"]["access_denied"]
    assert (em.baseline_observations, em.candidate_observations, em.common_statuses_changed) == (
        api["endpoints"]["baseline_observations"],
        api["endpoints"]["candidate_observations"],
        api["endpoints"]["common_statuses_changed"],
    )
    assert fm.findings.model_dump() == api["findings"]["findings"]
    assert fm.common_changed == api["findings"]["common_changed"]
    assert [b.model_dump(mode="json") for b in fm.by_severity] == api["findings"]["by_severity"]
    assert report.versions.comparison_algorithm == api["algorithm_version"] == "nulltrace-diff/1"
    # Полные списки различий — как в постраничном API.
    api_findings = all_pages(lab, f"/v1/comparisons/{cid}/findings")
    assert [(f.fingerprint, f.group.value) for f in report.findings] == [
        (f["fingerprint"], f["group"]) for f in api_findings
    ]
    api_endpoints = all_pages(lab, f"/v1/comparisons/{cid}/endpoints")
    assert [(e.method.value, e.path, e.group.value) for e in report.endpoints] == [
        (e["method"], e["path"], e["group"]) for e in api_endpoints
    ]
    notices = [n.code for n in report.notices]
    assert (
        notices[0] == "ABSENCE_IS_NOT_REMEDIATION" and "METRICS_ARE_NOT_SECURITY_RATING" in notices
    )
    assert {n.message for n in report.notices if n.code == "ABSENCE_IS_NOT_REMEDIATION"} == {
        api["notice"]["message"]
    }
    # Варианты общей находки: появившийся вариант (200 LOW) у 10038-1 на /account.
    account = next(f for f in report.findings if f.rule_id == "10038-1")
    assert [(v.status_code, v.severity) for v in account.appeared_variants] == [(200, Severity.LOW)]
    assert "variants" in account.changed_fields

    html = get(lab, f"/v1/comparisons/{cid}/report").text
    for needle in ("Отчёт по дифференциальному сравнению", cid, black, gray,
                   "ABSENCE_IS_NOT_REMEDIATION", api["notice"]["message"],
                   "METRICS_ARE_NOT_SECURITY_RATING", "3.1. Метрики множеств",
                   "4.1. Находки, наблюдаемые только в baseline",
                   "4.2. Находки, наблюдаемые только в candidate", "4.5. Различия endpoints",
                   f"{to_float_str(api['endpoints']['unique']['jaccard_similarity'])}",
                   "Наблюдается только в candidate"):  # fmt: skip
        assert needle in html, needle
    for word in ("устранен", "устранён", "исправлен", "FIXED", "RESOLVED", "REMEDIATED"):
        assert word not in html.replace("не означает устранения", "").replace(
            "не считается устранённой", ""
        ), word
    assert set(re.findall(r'data-fingerprint="([^"]+)"', html)) == {
        f.fingerprint for f in report.findings
    }

    pdf = get(lab, f"/v1/comparisons/{cid}/report?format=pdf")
    assert (
        pdf.headers["content-disposition"]
        == f'inline; filename="nulltrace-comparison-report-{cid}.pdf"'
    )
    text, pages = pdf_text(pdf.content)
    assert pages >= 2
    for needle in ("ABSENCE_IS_NOT_REMEDIATION", "Отчёт по дифференциальному сравнению", cid,
                   to_float_str(api["findings"]["findings"]["jaccard_similarity"])):  # fmt: skip
        assert needle in text, needle
    for f in report.findings:
        assert f.fingerprint in text


def to_float_str(value: float) -> str:
    return f"{value:.6f}"


def test_relative_change_null_is_rendered_as_undefined(
    lab: Lab, compared: tuple[str, str, str]
) -> None:
    """INFO: в baseline 0 находок, в candidate 1 → Δ = null, «не определено (в baseline 0)»."""
    _, _, cid = compared
    raw = json.loads(get(lab, f"/v1/comparisons/{cid}/report?format=json").content)
    info = next(b for b in raw["finding_metrics"]["by_severity"] if b["severity"] == "INFO")
    assert (info["baseline"], info["candidate"], info["relative_change"]) == (0, 1, None)
    assert "не определено (в baseline 0)" in get(lab, f"/v1/comparisons/{cid}/report").text
    text, _ = pdf_text(get(lab, f"/v1/comparisons/{cid}/report?format=pdf").content)
    assert "не определено (в baseline 0)" in text


def test_unsupported_comparison_version(lab: Lab, compared: tuple[str, str, str]) -> None:
    _, _, cid = compared
    with lab.factory().begin() as s:
        s.execute(update(Comparison).values(algorithm_version="nulltrace-diff/0"))
    for fmt in ("html", "pdf", "json"):
        r = lab.client.get(f"/v1/comparisons/{cid}/report?format={fmt}")
        assert_error(r, 409, "COMPARISON_VERSION_UNSUPPORTED")


# --- безопасность и ограничения -------------------------------------------------------------------


def test_untrusted_strings_are_escaped_and_long_cyrillic_text_fits(lab: Lab) -> None:
    hostile = '<script>alert("x")</script> & <img src=x onerror=y> "кавычки" \'апостроф\''
    target = new_target(lab.client, hostile)["id"]
    audit_id = lab.run("BLACK_BOX", BLACK_FINDINGS, target_id=target)
    html = get(lab, f"/v1/audits/{audit_id}/report").text
    assert "<script" not in html and "<img" not in html and "onerror=y>" not in html
    assert (
        "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt; &amp; &lt;img src=x onerror=y&gt;"
        in html
    )
    report = report_json(lab, "audits", audit_id)
    assert report.target.name == hostile  # JSON — исходная строка (экранирование JSON)
    text, _ = pdf_text(get(lab, f"/v1/audits/{audit_id}/report?format=pdf").content)
    assert "<script>alert" in text  # в PDF — только текст

    long_name = "Учебная цель с очень длинным названием " * 5  # noqa: RUF001 - русский текст (кириллица намеренно)
    long_target = new_target(lab.client, long_name.strip()[:200])["id"]
    audit2 = lab.run("BLACK_BOX", BLACK_FINDINGS, target_id=long_target)
    text, _ = pdf_text(get(lab, f"/v1/audits/{audit2}/report?format=pdf").content)
    assert "Учебная цель с очень длинным" in text  # noqa: RUF001 - русский текст (кириллица намеренно)
    assert audit2 in text  # длинный UUID не обрезан


def test_report_and_logs_hold_no_raw_or_secret_data(
    lab: Lab, compared: tuple[str, str, str], caplog: pytest.LogCaptureFixture
) -> None:
    black, gray, cid = compared
    caplog.set_level("DEBUG")
    bodies = [
        get(lab, f"/v1/{kind}/{oid}/report?format={fmt}").content
        for kind, oid in (("audits", black), ("audits", gray), ("comparisons", cid))
        for fmt in ("html", "json")
    ]
    for body in bodies:
        text = body.decode("utf-8")
        for marker in ("Authorization:", "Set-Cookie:", "Cookie:", "Bearer ", "HTTP/1.1",
                       "Traceback", "password=", "evidence", "\"other\""):  # fmt: skip
            assert marker not in text, marker
    logged = "\n".join(r.getMessage() for r in caplog.records)
    report = report_json(lab, "comparisons", cid)
    for f in report.findings:
        assert f.fingerprint not in logged  # содержимое отчётов не журналируется


def test_size_limits_reject_instead_of_truncating(
    lab: Lab, pair: tuple[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    _, gray = pair
    report = report_json(lab, "audits", gray)
    assert isinstance(report, AuditReport)
    rows = len(report.findings) + len(report.endpoints)
    units = report_service.pdf_units("audit", report)
    assert units == (
        report_service.PDF_FINDING_UNITS["audit"] * len(report.findings)
        + sum(len(f.variants) for f in report.findings)
        + len(report.endpoints)
    )  # короткие пути и списки статусов учебного профиля не добавляют текстовых единиц
    monkeypatch.setattr(report_service, "MAX_PDF_UNITS", units - 1)
    assert_error(lab.client.get(f"/v1/audits/{gray}/report?format=pdf"), 422, "REPORT_TOO_LARGE")
    assert get(lab, f"/v1/audits/{gray}/report?format=html").status_code == 200
    monkeypatch.setattr(report_service, "MAX_ROWS", rows - 1)
    for fmt in ("html", "json"):
        assert_error(
            lab.client.get(f"/v1/audits/{gray}/report?format={fmt}"), 422, "REPORT_TOO_LARGE"
        )
    monkeypatch.setattr(report_service, "MAX_ROWS", rows)
    monkeypatch.setattr(report_service, "MAX_DOCUMENT_BYTES", 1024)
    assert_error(lab.client.get(f"/v1/audits/{gray}/report?format=json"), 422, "REPORT_TOO_LARGE")
    assert lab.client.get(f"/v1/audits/{gray}").json()["status"] == "COMPLETED"


def test_concurrent_generation_limit(lab: Lab, pair: tuple[str, str]) -> None:
    _, gray = pair
    service = lab.client.app.state.report_service  # type: ignore[attr-defined]
    held = [service._slots.acquire(blocking=False) for _ in range(report_service.MAX_CONCURRENT)]
    assert all(held)
    try:
        r = lab.client.get(f"/v1/audits/{gray}/report")
        assert_error(r, 429, "REPORT_BUSY")
    finally:
        for _ in held:
            service._slots.release()
    assert get(lab, f"/v1/audits/{gray}/report").status_code == 200


def test_json_schema_file_matches_model() -> None:
    """Опубликованная схема JSON-экспорта совпадает с моделью (версионируемый контракт)."""
    assert SCHEMA_FILE.read_text(encoding="utf-8") == report_json_schema_text()


def test_json_export_rejects_nan() -> None:
    from pydantic import ValidationError

    from nulltrace.reports.report_schemas import SetMetricsItem

    with pytest.raises(ValidationError):
        SetMetricsItem(baseline_count=0, candidate_count=1, baseline_only_count=0,
                       candidate_only_count=1, common_count=0, union_count=1,
                       jaccard_similarity=float("nan"), relative_change=None)  # fmt: skip


def test_report_service_reads_only_stored_data(lab: Lab, compared: tuple[str, str, str]) -> None:
    """Генерация не запускает аудитов и не меняет данных (число аудитов и статусы прежние)."""
    black, gray, cid = compared
    before = lab.get("/v1/audits?limit=200")
    for kind, oid in (("audits", black), ("audits", gray), ("comparisons", cid)):
        for fmt in ("html", "pdf", "json"):
            get(lab, f"/v1/{kind}/{oid}/report?format={fmt}")
    assert lab.get("/v1/audits?limit=200") == before
    assert lab.get("/v1/comparisons?limit=200")["total"] == 1


def test_endpoint_status_classes_in_audit_report(lab: Lab, pair: tuple[str, str]) -> None:
    black, _ = pair
    report = report_json(lab, "audits", black)
    assert isinstance(report, AuditReport)
    s = report.summary
    assert s.endpoints_success == sum(e.success for e in report.endpoints)
    assert s.endpoints_access_denied == sum(e.access_denied for e in report.endpoints)
    assert (
        s.unique_endpoints
        == len(report.endpoints)
        == len({(e["m"], e["p"]) for e in BLACK_ENDPOINTS})
    )
    assert sum(c.count for c in s.by_severity) == s.findings == len(BLACK_FINDINGS)


# --- ревью PR #12, I1: многостраничные варианты и взвешенный лимит PDF ----------------------------

ACCOUNT = ("GET", "/account")
CWES: list[int | None] = [None, *range(1, 500)]  # 500 значений, включая NULL


def account_findings(variants: list[tuple[int, str, int | None]]) -> list[dict[str, Any]]:
    """Одна логическая находка 10038-1 на GET /account; каждый элемент — наблюдение с уникальным
    вариантом (код ответа профиля, severity, CWE). Коды ответа — только наблюдаемые профилем:
    лаборатория принимает лишь endpoints сценария, поэтому варианты различаются атрибутами."""
    return [item("10038-1", rk, "HIGH", cwe, *ACCOUNT, s) for s, rk, cwe in variants]


def pdf_flat(content: bytes) -> tuple[int, str]:
    reader = PdfReader(io.BytesIO(content))
    text = " ".join(page.extract_text() for page in reader.pages)
    return len(reader.pages), re.sub(r"\s+", " ", text)


def variant_text(v: Any) -> str:
    from nulltrace.reports.pdf import _variant_row

    return " ".join(_variant_row(v))


def occurrences_of(text: str, needle: str) -> int:
    return len(re.findall(rf"(?<![\d-]){re.escape(needle)}(?!\d)", text))


def test_pdf_finding_with_many_variants_spans_pages_and_keeps_all(
    lab: Lab, no_network: list[object]
) -> None:
    variants = [(s, "MEDIUM", cwe) for s in (200, 401) for cwe in CWES]
    audit_id = lab.run("GRAY_BOX", account_findings(variants))
    before = get(lab, f"/v1/audits/{audit_id}").json()
    report = report_json(lab, "audits", audit_id)
    assert isinstance(report, AuditReport)
    finding = next(f for f in report.findings if f.rule_id == "10038-1")
    assert len(finding.variants) == len(variants) == 1000  # уникальные варианты одной находки
    assert any(v.cwe_id is None for v in finding.variants)
    api = get(lab, f"/v1/audits/{audit_id}/findings?limit=200").json()["items"]
    entry = next(f for f in api if f["rule_id"] == "10038-1")
    assert entry["occurrences"] == len(finding.variants)  # число вариантов по API T-016
    assert entry["fingerprint"] == finding.fingerprint

    pages, text = pdf_flat(get(lab, f"/v1/audits/{audit_id}/report?format=pdf").content)
    assert pages > 20  # таблица вариантов одной находки занимает много страниц
    assert "Варианты наблюдений: 1000" in text
    for v in finding.variants:  # каждый вариант выведен, включая CWE «не указан»
        assert occurrences_of(text, variant_text(v)) == 1, variant_text(v)
    html = get(lab, f"/v1/audits/{audit_id}/report?format=html").text
    for v in finding.variants:
        assert e_variant(v) in html
    assert get(lab, f"/v1/audits/{audit_id}").json() == before  # исходный аудит не изменён


def e_variant(v: Any) -> str:
    from nulltrace.reports import texts

    return texts.fmt_variant(v.status_code, v.severity, v.confidence, v.cwe_id)


def test_pdf_comparison_with_many_appeared_and_disappeared_variants(
    lab: Lab, no_network: list[object]
) -> None:
    black = lab.run("BLACK_BOX", account_findings([(401, "MEDIUM", cwe) for cwe in CWES]))
    common = [(401, "MEDIUM", cwe) for cwe in CWES[:100]]
    gray = lab.run(
        "GRAY_BOX",
        account_findings([*common, *((s, "LOW", cwe) for s in (200, 401) for cwe in CWES)]),
    )
    before = [get(lab, f"/v1/audits/{a}").json() for a in (black, gray)]
    cid = lab.compare(black, gray)["id"]
    report = report_json(lab, "comparisons", cid)
    assert isinstance(report, ComparisonReport)
    f = next(x for x in report.findings if x.rule_id == "10038-1")
    assert f.baseline is not None and f.candidate is not None
    assert len(f.disappeared_variants) == 400 and len(f.appeared_variants) == 1000
    assert {v.severity for v in f.appeared_variants} == {Severity.LOW}
    assert {v.severity for v in f.disappeared_variants} == {Severity.MEDIUM}
    assert any(v.cwe_id is None for v in f.appeared_variants)
    api = get(lab, f"/v1/comparisons/{cid}/findings?limit=200").json()["items"]
    entry = next(x for x in api if x["rule_id"] == "10038-1")
    assert [v.model_dump(mode="json") for v in f.appeared_variants] == entry["appeared_variants"]
    assert [v.model_dump(mode="json") for v in f.disappeared_variants] == entry[
        "disappeared_variants"
    ]

    pages, text = pdf_flat(get(lab, f"/v1/comparisons/{cid}/report?format=pdf").content)
    assert pages > 40
    for caption, n in (
        ("Baseline: варианты наблюдений", len(f.baseline.variants)),
        ("Candidate: варианты наблюдений", len(f.candidate.variants)),
        ("Варианты только в candidate", len(f.appeared_variants)),
        ("Варианты только в baseline", len(f.disappeared_variants)),
    ):
        assert f"{caption}: {n}" in text
    expected: dict[str, int] = {}
    for group in (f.baseline.variants, f.candidate.variants, f.appeared_variants,
                  f.disappeared_variants):  # fmt: skip
        for v in group:
            expected[variant_text(v)] = expected.get(variant_text(v), 0) + 1
    for row, count in expected.items():  # каждая строка каждой из четырёх таблиц выведена
        assert occurrences_of(text, row) == count, row

    again = report_json(lab, "comparisons", cid)  # JSON повторного запроса — те же данные
    assert again.model_dump(exclude={"generated_at"}) == report.model_dump(exclude={"generated_at"})
    html = get(lab, f"/v1/comparisons/{cid}/report?format=html").text
    assert all(e_variant(v) in html for v in [*f.appeared_variants, *f.disappeared_variants])
    assert [get(lab, f"/v1/audits/{a}").json() for a in (black, gray)] == before


def test_pdf_budget_counts_variants_and_rejects_without_truncation(
    lab: Lab, monkeypatch: pytest.MonkeyPatch
) -> None:
    audit_id = lab.run("GRAY_BOX", account_findings([(401, "LOW", cwe) for cwe in CWES]))
    report = report_json(lab, "audits", audit_id)
    assert isinstance(report, AuditReport)
    variants = sum(len(f.variants) for f in report.findings)
    assert variants >= len(CWES)
    units = report_service.pdf_units("audit", report)
    base = report_service.PDF_FINDING_UNITS["audit"] * len(report.findings) + len(report.endpoints)
    assert units == base + variants  # каждая выводимая строка варианта учитывается
    monkeypatch.setattr(report_service, "MAX_PDF_UNITS", units - 1)
    r = lab.client.get(f"/v1/audits/{audit_id}/report?format=pdf")
    assert_error(r, 422, "REPORT_TOO_LARGE")
    assert not r.content.startswith(b"%PDF")
    for fmt in ("html", "json"):  # данные доступны в других форматах целиком
        assert get(lab, f"/v1/audits/{audit_id}/report?format={fmt}").status_code == 200
    monkeypatch.setattr(report_service, "MAX_PDF_UNITS", units)
    assert get(lab, f"/v1/audits/{audit_id}/report?format=pdf").content.startswith(b"%PDF")
    assert get(lab, f"/v1/audits/{audit_id}").json()["status"] == "COMPLETED"


def test_pdf_variant_units_cover_comparison_tables() -> None:
    """Сравнение: учитываются варианты обеих сторон и обе разности, а не только число находок."""
    sample = Path(__file__).resolve().parents[2] / "docs" / "reports" / "examples"
    data = json.loads((sample / "comparison.json").read_text(encoding="utf-8"))
    before = report_service.pdf_units("comparison", parse_json(json.dumps(data).encode()))
    common = next(f for f in data["findings"] if f["group"] == "COMMON")
    extra = [
        {"status_code": 401, "severity": "LOW", "confidence": "HIGH", "cwe_id": cwe}
        for cwe in [None, *range(1, 100)]
    ]
    for key in ("appeared_variants", "disappeared_variants"):
        common[key] = [*common[key], *extra]
    for side in ("baseline", "candidate"):
        common[side]["variants"] = [*common[side]["variants"], *extra]
    after = report_service.pdf_units("comparison", parse_json(json.dumps(data).encode()))
    assert after - before == 4 * len(extra) * report_service.PDF_VARIANT_UNITS


def test_pdf_splits_tall_cells_and_counts_long_text() -> None:
    """Контракт хранения допускает endpoint с сотнями кодов ответа и путь до 2 048 знаков: такая
    ячейка не помещается на страницу A4 и делится на строки-продолжения без потери текста."""
    from nulltrace.reports.pdf import render_pdf

    sample = Path(__file__).resolve().parents[2] / "docs" / "reports" / "examples"
    data = json.loads((sample / "audit-gray.json").read_text(encoding="utf-8"))
    long_path = ("/" + "/".join(f"seg{i:05d}" for i in range(300)))[:2048]
    data["endpoints"][0]["statuses"] = list(range(100, 600))
    data["endpoints"][1]["path"] = long_path
    data["findings"][0]["observed_statuses"] = list(range(100, 600))
    report = parse_json(json.dumps(data).encode())
    assert isinstance(report, AuditReport)
    _, text = pdf_flat(render_pdf(report))
    # Части длинной ячейки идут в строках-продолжениях: сегменты пути — все и по порядку.
    # pypdf извлекает остальные ячейки той же строки таблицы между частями пути — убираем их.
    from nulltrace.reports import texts

    row = data["endpoints"][1]
    others = texts.fmt_statuses(row["statuses"]) + "".join(
        texts.fmt_bool(row[k]) for k in ("success", "redirect", "access_denied")
    )
    compact = text.replace(" ", "")
    assert compact.count(others.replace(" ", "")) >= 1
    segments = re.findall(r"seg\d{5}", compact.replace(others.replace(" ", ""), ""))
    assert segments == re.findall(r"seg\d{5}", long_path)
    for code in range(100, 600):  # список кодов endpoint и наблюдаемые статусы находки
        assert len(re.findall(rf"(?<![\w.:-]){code}(?![\w:])", text)) >= 2, code
    plain = report_service.pdf_units("audit", parse_json((sample / "audit-gray.json").read_bytes()))
    assert report_service.pdf_units("audit", report) > plain + 40  # длинный текст учтён


def test_pdf_cell_split_preserves_every_line() -> None:
    from nulltrace.reports import pdf as pdf_module

    doc = pdf_module._Pdf("t")
    doc.add_page()
    value = ", ".join(str(c) for c in range(100, 600))
    cols, fonts = [20.0, 30.0], [(pdf_module.SANS, 8.0), (pdf_module.SANS, 8.0)]
    lines = doc._lines(value, cols[1], fonts[1])
    assert len(lines) > 2 * pdf_module.MAX_CELL_LINES
    parts = doc._fit(["метка", value], cols, fonts)
    assert len(parts) == -(-len(lines) // pdf_module.MAX_CELL_LINES)
    assert all(len(p[1].split("\n")) <= pdf_module.MAX_CELL_LINES for p in parts)
    assert "\n".join(p[1] for p in parts).split("\n") == lines
    assert "".join(lines).replace(" ", "") == value.replace(" ", "")
    assert doc._fit(["a", "b"], cols, fonts) == [["a", "b"]]
    doc.output()  # закрывает файлы шрифтов: иначе ResourceWarning всплывает в случайном тесте
