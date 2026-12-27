"""T-015: наблюдения анализа — постраничное получение с проверкой целостности, строгая схема,
атомарное сохранение с итогом аудита, каталог правил, неоднозначный отказ после потери submit.

Имитация исполнителя расширяет `FakeRunner` из тестов T-014 операцией `observations`.
"""

from __future__ import annotations

import hashlib
import json
import threading
import uuid
from collections.abc import Iterator
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from nulltrace.analysis.catalog import (
    fingerprint_for,
    passive_rules,
    remediation_for,
    title_for,
)
from nulltrace.audits.executor import (
    ExecutionJob,
    ExecutionOutcome,
    Observations,
    ObservedEndpoint,
    ObservedFinding,
    UnavailableExecutor,
)
from nulltrace.audits.runner import AuditRunner
from nulltrace.config import load_settings
from nulltrace.core.errors import ErrorCode
from nulltrace.db.engine import make_engine, make_session_factory
from nulltrace.db.models import AuditMode, Confidence, Endpoint, Finding, HttpMethod, Severity
from nulltrace.lab.registry import REGISTRY
from nulltrace.lab.runner_client import (
    LabRunnerExecutor,
    RunnerClient,
    RunnerProtocolError,
    RunnerTransportError,
    validate_reply,
)
from nulltrace.main import _default_executor
from tests.api_helpers import BASE_URL, build_app, new_audit, new_target
from tests.test_lab_runner_client import FakeRunner
from tests.test_lab_runner_client import job as _job

ENGINE = "zap/2.17.1 pscan/0.6.0 pscanrules/79.0.0"


def job(mode: AuditMode = AuditMode.GRAY_BOX) -> ExecutionJob:
    return _job(mode)


def endpoints_of(mode: str) -> list[dict[str, Any]]:
    """Endpoints, которые наблюдает движок при обязательных шагах режима (реестр профиля)."""
    steps = REGISTRY["training-lab-v1"].expected_steps(mode) or ()
    return [{"t": "E", "m": st.method, "p": st.path, "s": st.status} for st in steps]


GRAY_ENDPOINTS = endpoints_of("GRAY_BOX")
FINDING: dict[str, Any] = {"t": "F", "r": "10020-1", "pl": 10020, "rk": "MEDIUM", "cf": "MEDIUM",
                           "cwe": 1021, "m": "GET", "p": "/", "s": 200}  # fmt: skip
ITEMS: list[dict[str, Any]] = [
    *GRAY_ENDPOINTS,
    FINDING,
    {"t": "F", "r": "10021", "pl": 10021, "rk": "LOW", "cf": "MEDIUM", "cwe": 693,
     "m": "GET", "p": "/account", "s": 401},
    {"t": "F", "r": "99999", "pl": 99999, "rk": "INFO", "cf": "LOW", "cwe": None,
     "m": "POST", "p": "/login", "s": 303},
]  # fmt: skip


def canonical(item: dict[str, Any]) -> bytes:
    return json.dumps(item, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def summary_of(items: list[dict[str, Any]], per_page: int) -> dict[str, Any]:
    h = hashlib.sha256()
    for item in items:
        h.update(canonical(item) + b"\n")
    endpoints = sum(1 for i in items if i["t"] == "E")
    return {
        "endpoints": endpoints,
        "findings": len(items) - endpoints,
        "pages": max(1, -(-len(items) // per_page)),
        "digest": h.hexdigest(),
    }


class AnalysisRunner(FakeRunner):
    """Исполнитель с движком анализа: результат содержит сводку, страницы — по запросу."""

    def __init__(self, items: list[dict[str, Any]] | None = None, per_page: int = 3) -> None:
        super().__init__()
        self.items = list(ITEMS if items is None else items)
        self.per_page = per_page
        self.summary: dict[str, Any] | None = summary_of(self.items, per_page)
        self.page_hook: Any = None  # (page, reply) -> reply
        self.page_calls = 0

    def _handle(self, req: dict[str, Any]) -> dict[str, Any]:
        if req["op"] == "observations":
            return self._page(req)
        reply = super()._handle(req)
        if req["op"] == "result" and "result" in reply and reply["state"] == "COMPLETED":
            reply["result"] = {
                **reply["result"],
                "engine_version": ENGINE,
                "observations": self.summary,
            }
        return reply

    def _page(self, req: dict[str, Any]) -> dict[str, Any]:
        self.page_calls += 1
        aid, page = req["audit_id"], req["page"]
        job_ = self.jobs.get(aid)
        if job_ is None:
            return self._reply(aid, "UNKNOWN")
        pages = summary_of(self.items, self.per_page)["pages"]
        if page >= pages:
            return {"v": 1, "ok": False, "error": "BAD_REQUEST"}
        chunk = self.items[page * self.per_page : (page + 1) * self.per_page]
        reply = self._reply(aid, job_["state"], page=page, pages=pages, items=list(chunk))
        if self.page_hook is not None:
            reply = self.page_hook(page, reply)
        return reply


def executor_for(runner: FakeRunner) -> LabRunnerExecutor:
    return LabRunnerExecutor(RunnerClient(runner), poll_interval_s=0.01, stop_grace_s=0.3)


# --- получение и проверка страниц ----------------------------------------------------------------


def test_completed_with_observations() -> None:
    runner = AnalysisRunner()
    result = executor_for(runner).execute(job(), threading.Event())
    assert (result.outcome, result.engine_version) == (ExecutionOutcome.COMPLETED, ENGINE)
    obs = result.observations
    assert isinstance(obs, Observations)
    assert len(obs.endpoints) == 12 and len(obs.findings) == 3
    assert runner.page_calls == 5
    statuses = {e.status for e in obs.endpoints if e.path == "/account"}
    assert statuses == {200, 401}  # посещение и доступность различаются
    f = obs.findings[0]
    assert (f.rule_ref, f.severity, f.confidence, f.cwe_id) == (
        "10020-1",
        Severity.MEDIUM,
        Confidence.MEDIUM,
        1021,
    )


def test_completed_without_observations_is_analysis_failed() -> None:
    runner = AnalysisRunner()
    runner.summary = None
    result = executor_for(runner).execute(job(), threading.Event())
    assert (result.outcome, result.error_code) == (
        ExecutionOutcome.FAILED,
        ErrorCode.ANALYSIS_FAILED,
    )
    assert result.observations is None


def _tamper(kind: str) -> Any:
    def hook(page: int, reply: dict[str, Any]) -> dict[str, Any]:
        if page != 1:
            return reply
        if kind == "digest":
            item = dict(reply["items"][0])
            item["s"] = 204  # подмена данных — не совпадает SHA-256
            return {**reply, "items": [item, *reply["items"][1:]]}
        if kind == "drop":
            return {**reply, "items": reply["items"][:-1]}
        if kind == "page":
            return {**reply, "page": 0}
        if kind == "pages":
            return {**reply, "pages": reply["pages"] + 1}
        if kind == "instance":
            return {**reply, "instance": str(uuid.uuid4())}
        if kind == "unknown":
            return {k: v for k, v in reply.items() if k not in ("page", "pages", "items")} | {
                "state": "UNKNOWN"
            }
        if kind == "extra":
            return {**reply, "items": [*reply["items"], {"t": "E", "m": "GET", "p": "/x", "s": 1}]}
        raise AssertionError(kind)

    return hook


@pytest.mark.parametrize(
    "kind", ["digest", "drop", "page", "pages", "instance", "unknown", "extra"]
)
def test_tampered_pages_fail_without_partial_results(kind: str) -> None:
    runner = AnalysisRunner()
    runner.page_hook = _tamper(kind)
    result = executor_for(runner).execute(job(), threading.Event())
    assert (result.outcome, result.error_code) == (
        ExecutionOutcome.FAILED,
        ErrorCode.ANALYSIS_FAILED,
    )
    assert result.observations is None


def test_summary_counts_must_match() -> None:
    runner = AnalysisRunner()
    assert runner.summary is not None
    runner.summary = {**runner.summary, "findings": 2, "endpoints": 5}  # тот же digest
    result = executor_for(runner).execute(job(), threading.Event())
    assert result.error_code is ErrorCode.ANALYSIS_FAILED


def test_finding_must_reference_observed_endpoint() -> None:
    items = [
        *GRAY_ENDPOINTS,
        {"t": "F", "r": "10021", "pl": 10021, "rk": "LOW", "cf": "LOW", "cwe": None,
         "m": "GET", "p": "/other", "s": 200},
    ]  # fmt: skip
    result = executor_for(AnalysisRunner(items)).execute(job(), threading.Event())
    assert result.error_code is ErrorCode.ANALYSIS_FAILED


def test_exact_duplicate_finding_rejected() -> None:
    items = [*GRAY_ENDPOINTS, FINDING, dict(FINDING)]
    result = executor_for(AnalysisRunner(items)).execute(job(), threading.Event())
    assert result.error_code is ErrorCode.ANALYSIS_FAILED


def test_finding_variants_reach_backend_for_deduplication() -> None:
    """T-016: одно правило на одном пути с разными атрибутами или кодами — не нарушение контракта;
    окончательная дедупликация выполняется в `nulltrace.analysis`."""
    items = [
        *GRAY_ENDPOINTS,
        FINDING,
        {**FINDING, "rk": "LOW"},
        {**FINDING, "p": "/account", "s": 200},
        {**FINDING, "p": "/account", "s": 401},
    ]
    result = executor_for(AnalysisRunner(items)).execute(job(), threading.Event())
    assert result.outcome is ExecutionOutcome.COMPLETED
    assert isinstance(result.observations, Observations) and len(result.observations.findings) == 4


def test_transient_page_loss_is_retried() -> None:
    runner = AnalysisRunner()
    state = {"failed": 0}
    orig = runner.call

    def call(request: dict[str, Any]) -> dict[str, Any]:
        if request["op"] == "observations" and request["page"] == 1 and state["failed"] < 2:
            state["failed"] += 1
            raise RunnerTransportError("TimeoutError")
        return orig(request)

    runner.call = call  # type: ignore[method-assign]
    result = executor_for(runner).execute(job(), threading.Event())
    assert result.outcome is ExecutionOutcome.COMPLETED and state["failed"] == 2


def test_persistent_page_loss_fails_and_returns() -> None:
    runner = AnalysisRunner()
    orig = runner.call

    def call(request: dict[str, Any]) -> dict[str, Any]:
        if request["op"] == "observations":
            raise RunnerTransportError("ConnectionRefusedError")
        return orig(request)

    runner.call = call  # type: ignore[method-assign]
    result = executor_for(runner).execute(job(), threading.Event())
    assert result.error_code is ErrorCode.ANALYSIS_FAILED  # задание завершено: слот свободен


def _page_reply(**over: Any) -> dict[str, Any]:
    aid = uuid.UUID(int=1)
    base: dict[str, Any] = {
        "v": 1,
        "ok": True,
        "instance": str(uuid.UUID(int=2)),
        "audit_id": str(aid),
        "state": "COMPLETED",
        "page": 0,
        "pages": 1,
        "items": [dict(ITEMS[0]), dict(FINDING)],
    }
    base.update(over)
    return base


BAD_ITEMS: list[Any] = [
    {"t": "E", "m": "GET", "p": "/?q=1", "s": 200},  # query в пути
    {"t": "E", "m": "GET", "p": "/a b", "s": 200},
    {"t": "E", "m": "TRACE", "p": "/", "s": 200},
    {"t": "E", "m": "GET", "p": "/", "s": 99},
    {"t": "E", "m": "GET", "p": "/", "s": True},
    {"t": "E", "m": "GET", "p": "/", "s": 200, "evidence": "x"},  # лишнее поле
    {"t": "X", "m": "GET", "p": "/", "s": 200},
    {**FINDING, "r": "10020-1; drop"},
    {**FINDING, "pl": 10021},  # alertRef не соответствует pluginId
    {**FINDING, "rk": "CRITICAL"},
    {**FINDING, "cf": "FALSE_POSITIVE"},
    {**FINDING, "cwe": 0},
    {**FINDING, "cwe": "1021"},
    {**FINDING, "name": "Anti-clickjacking"},  # свободный текст движка
    ["E", "GET", "/", 200],
    None,
]


@pytest.mark.parametrize("item", BAD_ITEMS)
def test_invalid_items_are_protocol_errors(item: Any) -> None:
    with pytest.raises(RunnerProtocolError):
        validate_reply("observations", _page_reply(items=[item]), uuid.UUID(int=1))


@pytest.mark.parametrize(
    "over",
    [
        {"state": "FAILED"},
        {"page": 1},
        {"page": -1},
        {"pages": 10001},
        {"items": {"0": 1}},
        {"page": True},
    ],
)
def test_invalid_page_envelope(over: dict[str, Any]) -> None:
    with pytest.raises(RunnerProtocolError):
        validate_reply("observations", _page_reply(**over), uuid.UUID(int=1))


@pytest.mark.parametrize(
    "summary",
    [
        {"endpoints": 1, "findings": 1, "pages": 1},
        {"endpoints": 10001, "findings": 0, "pages": 1, "digest": "a" * 64},
        {"endpoints": 1, "findings": 5001, "pages": 1, "digest": "a" * 64},
        {"endpoints": 1, "findings": 1, "pages": 0, "digest": "a" * 64},
        {"endpoints": 1, "findings": 1, "pages": 1, "digest": "A" * 64},
        [],
    ],
)
def test_invalid_summary(summary: Any) -> None:
    reply = {
        "v": 1,
        "ok": True,
        "instance": str(uuid.UUID(int=2)),
        "audit_id": str(uuid.UUID(int=1)),
        "state": "COMPLETED",
        "result": {
            "outcome": "COMPLETED",
            "error_code": None,
            "engine_version": ENGINE,
            "scenario_version": "training-lab-v1/scenario-1",
            "steps_total": 8,
            "steps_passed": 8,
            "observations": summary,
        },
    }
    with pytest.raises(RunnerProtocolError):
        validate_reply("result", reply, uuid.UUID(int=1))


def test_observations_only_with_completed() -> None:
    reply = {
        "v": 1,
        "ok": True,
        "instance": str(uuid.UUID(int=2)),
        "audit_id": str(uuid.UUID(int=1)),
        "state": "FAILED",
        "result": {
            "outcome": "FAILED",
            "error_code": "ANALYSIS_FAILED",
            "engine_version": ENGINE,
            "scenario_version": "training-lab-v1/scenario-1",
            "steps_total": 8,
            "steps_passed": 8,
            "observations": summary_of(ITEMS, 3),
        },
    }
    with pytest.raises(RunnerProtocolError):
        validate_reply("result", reply, uuid.UUID(int=1))


@pytest.mark.parametrize(
    "code,expected",
    [
        ("ANALYSIS_FAILED", ErrorCode.ANALYSIS_FAILED),
        ("LIMIT_EXCEEDED", ErrorCode.LIMIT_EXCEEDED),
    ],
)
def test_runner_failure_codes_are_mapped(code: str, expected: ErrorCode) -> None:
    runner = AnalysisRunner()
    runner.auto_finish = False
    orig = runner._handle

    def handle(req: dict[str, Any]) -> dict[str, Any]:
        if req["op"] == "status" and req["audit_id"] in runner.jobs:
            runner.jobs[req["audit_id"]].update(state="FAILED", error_code=code)
        return orig(req)

    runner._handle = handle  # type: ignore[method-assign]
    result = executor_for(runner).execute(job(), threading.Event())
    assert (result.outcome, result.error_code) == (ExecutionOutcome.FAILED, expected)


def test_engine_unavailable_rejection_is_start_failure() -> None:
    runner = AnalysisRunner()
    orig = runner._handle

    def handle(req: dict[str, Any]) -> dict[str, Any]:
        if req["op"] == "submit":
            return {"v": 1, "ok": False, "error": "ENGINE_UNAVAILABLE"}
        return orig(req)

    runner._handle = handle  # type: ignore[method-assign]
    result = executor_for(runner).execute(job(), threading.Event())
    assert result.error_code is ErrorCode.EXECUTOR_START_FAILED
    assert runner.runs == 0


# --- неоднозначный отказ после потери ответа на submit (ревью PR #6) ------------------------------


def test_ambiguous_rejection_stops_accepted_job_before_release() -> None:
    """Первый submit принят, ответ потерян; повтор получает отказ. Слот не освобождается,
    пока исполнитель не подтвердит остановку принятого задания."""
    runner = AnalysisRunner()
    runner.auto_finish = False
    runner.lose_submit_response = True
    orig = runner._handle
    ops: list[str] = []

    def handle(req: dict[str, Any]) -> dict[str, Any]:
        ops.append(req["op"])
        if req["op"] == "submit" and runner.runs >= 1:
            return {"v": 1, "ok": False, "error": "BUSY"}  # повтор: отказ
        return orig(req)

    runner._handle = handle  # type: ignore[method-assign]
    result = executor_for(runner).execute(job(), threading.Event())
    assert result.error_code is ErrorCode.EXECUTOR_START_FAILED
    assert "stop" in ops and ops.index("stop") > ops.index("submit")
    assert all(j["state"] == "STOPPED" for j in runner.jobs.values())  # прогон остановлен


def test_ambiguous_rejection_waits_while_stop_unconfirmed() -> None:
    runner = AnalysisRunner()
    runner.auto_finish = False
    runner.lose_submit_response = True
    runner.stop_ack = False
    orig = runner._handle

    def handle(req: dict[str, Any]) -> dict[str, Any]:
        if req["op"] == "submit" and runner.runs >= 1:
            return {"v": 1, "ok": False, "error": "ENGINE_UNAVAILABLE"}
        return orig(req)

    runner._handle = handle  # type: ignore[method-assign]
    box: dict[str, Any] = {}
    t = threading.Thread(
        target=lambda: box.update(r=executor_for(runner).execute(job(), threading.Event())),
        daemon=True,
    )
    t.start()
    t.join(0.3)
    assert t.is_alive()  # отказ повтора — не подтверждение: исполнение не возвращается
    runner.stop_ack = True
    t.join(5)
    assert box["r"].error_code is ErrorCode.EXECUTOR_START_FAILED


# --- каталог правил ------------------------------------------------------------------------------


def _finding(ref: str = "10020-1", plugin: int = 10020, path: str = "/") -> ObservedFinding:
    return ObservedFinding(
        "zap",
        ref,
        plugin,
        Severity.MEDIUM,
        Confidence.MEDIUM,
        1021,
        ObservedEndpoint(HttpMethod.GET, path, 200),
    )


def test_catalog_has_vetted_passive_rules() -> None:
    rules = passive_rules()
    assert len(rules) == 56
    assert rules[10020] == "Anti-clickjacking Header"
    assert title_for(_finding()) == "Anti-clickjacking Header"
    assert title_for(_finding("99999", 99999)) == "ZAP passive rule 99999"
    assert remediation_for(_finding()).endswith("https://www.zaproxy.org/docs/alerts/10020-1/")


def test_fingerprint_is_stable_and_bounded() -> None:
    a, b = fingerprint_for(_finding()), fingerprint_for(_finding())
    assert a == b and a.startswith("zap:v1:") and len(a) <= 128
    assert fingerprint_for(_finding(path="/about")) != a
    assert fingerprint_for(_finding("10020-2")) != a


# --- сохранение вместе с итогом аудита -----------------------------------------------------------


@pytest.fixture
def lab_app(db_url: str) -> Iterator[tuple[TestClient, AnalysisRunner]]:
    runner = AnalysisRunner()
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


def test_completed_audit_stores_endpoints_and_findings(
    lab_app: tuple[TestClient, AnalysisRunner], db_url: str
) -> None:
    client, _ = lab_app
    audit_id = _run(client)
    audit = client.get(f"/v1/audits/{audit_id}").json()
    assert (audit["status"], audit["engine_version"]) == ("COMPLETED", ENGINE)
    with _factory(db_url)() as s:
        aid = uuid.UUID(audit_id)
        endpoints = s.scalars(select(Endpoint).where(Endpoint.audit_id == aid)).all()
        findings = s.scalars(select(Finding).where(Finding.audit_id == aid)).all()
        assert len(endpoints) == 12 and len(findings) == 3
        by_ref = {f.rule_id: f for f in findings}
        f = by_ref["10020-1"]
        assert (f.engine, f.title, f.severity, f.cwe_id) == (
            "zap",
            "Anti-clickjacking Header",
            Severity.MEDIUM,
            1021,
        )
        assert f.endpoint is not None and (f.endpoint.path, f.endpoint.status_code) == ("/", 200)
        assert by_ref["99999"].cwe_id is None
        assert by_ref["10021"].endpoint is not None
        assert by_ref["10021"].endpoint.status_code == 401


def test_two_audits_do_not_mix(lab_app: tuple[TestClient, AnalysisRunner], db_url: str) -> None:
    client, _ = lab_app
    first, second = _run(client), _run(client)
    with _factory(db_url)() as s:
        for aid in (first, second):
            n = s.scalar(
                select(func.count()).select_from(Finding).where(Finding.audit_id == uuid.UUID(aid))
            )
            assert n == 3


def test_persist_failure_is_not_completed_and_stores_nothing(
    lab_app: tuple[TestClient, AnalysisRunner], db_url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, _ = lab_app

    def boom(self: AuditRunner, audit_id: uuid.UUID) -> None:
        raise RuntimeError("disk full")

    monkeypatch.setattr(AuditRunner, "before_commit_observations", boom)
    _audit_runner(client)._retry_delay_s = 0.01
    audit_id = _run(client)
    audit = client.get(f"/v1/audits/{audit_id}").json()
    assert (audit["status"], audit["error_code"]) == ("FAILED", "EXECUTOR_ERROR")
    with _factory(db_url)() as s:
        assert s.scalar(select(func.count()).select_from(Endpoint)) == 0
        assert s.scalar(select(func.count()).select_from(Finding)) == 0
    assert _audit_runner(client).blocked_audit_id is None


def test_cancelled_audit_stores_no_observations(
    lab_app: tuple[TestClient, AnalysisRunner], db_url: str
) -> None:
    client, runner = lab_app
    runner.auto_finish = False
    audit_id = new_audit(client, new_target(client)["id"])["id"]
    client.post(f"/v1/audits/{audit_id}/start")
    assert client.post(f"/v1/audits/{audit_id}/cancel").status_code == 202
    assert _audit_runner(client).wait_idle(5)
    assert client.get(f"/v1/audits/{audit_id}").json()["status"] == "CANCELLED"
    with _factory(db_url)() as s:
        assert s.scalar(select(func.count()).select_from(Finding)) == 0


def test_analysis_failure_through_api(
    lab_app: tuple[TestClient, AnalysisRunner], db_url: str
) -> None:
    client, runner = lab_app
    runner.page_hook = _tamper("digest")
    audit_id = _run(client)
    audit = client.get(f"/v1/audits/{audit_id}").json()
    assert (audit["status"], audit["error_code"]) == ("FAILED", "ANALYSIS_FAILED")
    with _factory(db_url)() as s:
        assert s.scalar(select(func.count()).select_from(Endpoint)) == 0


# --- выбор исполнителя ----------------------------------------------------------------------------


def test_executor_selection() -> None:
    assert load_settings({"NULLTRACE_DATABASE_URL": "sqlite:///x.db"}).executor == "unavailable"
    lab = load_settings({"NULLTRACE_DATABASE_URL": "sqlite:///x.db", "NULLTRACE_EXECUTOR": "lab"})
    assert isinstance(_default_executor(lab), LabRunnerExecutor)
    default = load_settings({"NULLTRACE_DATABASE_URL": "sqlite:///x.db"})
    assert isinstance(_default_executor(default), UnavailableExecutor)
    with pytest.raises(ValueError):
        load_settings({"NULLTRACE_DATABASE_URL": "sqlite:///x.db", "NULLTRACE_EXECUTOR": "zap"})


# --- E3: семантическая проверка результата (ревью PR #7) ------------------------------------------


def _result_override(runner: AnalysisRunner, **fields: Any) -> None:
    orig = runner._handle

    def handle(req: dict[str, Any]) -> dict[str, Any]:
        reply = orig(req)
        if req["op"] == "result" and "result" in reply:
            reply["result"] = {**reply["result"], **fields}
        return reply

    runner._handle = handle  # type: ignore[method-assign]


@pytest.mark.parametrize(
    ("fields", "code"),
    [
        ({"scenario_version": "training-lab-v1/scenario-2"}, ErrorCode.EXECUTOR_ERROR),
        ({"steps_total": 11, "steps_passed": 11}, ErrorCode.EXECUTOR_ERROR),
        ({"steps_total": 12, "steps_passed": 11}, ErrorCode.EXECUTOR_ERROR),
        ({"steps_total": 8, "steps_passed": 8}, ErrorCode.EXECUTOR_ERROR),  # шаги другого режима
        ({"engine_version": "zap/2.18.0 pscan/0.6.0 pscanrules/79.0.0"}, ErrorCode.ANALYSIS_FAILED),
        ({"engine_version": "lab-runner/0.2.0"}, ErrorCode.ANALYSIS_FAILED),
    ],
)
def test_completed_result_must_match_job_and_approved_engine(
    fields: dict[str, Any], code: ErrorCode
) -> None:
    runner = AnalysisRunner()
    _result_override(runner, **fields)
    result = executor_for(runner).execute(job(), threading.Event())
    assert (result.outcome, result.error_code) == (ExecutionOutcome.FAILED, code)
    assert result.observations is None
    assert runner.page_calls == 0  # наблюдения несоответствующего результата не запрашиваются


@pytest.mark.parametrize(
    "items",
    [
        [*endpoints_of("BLACK_BOX"), FINDING],  # наблюдения другого режима
        GRAY_ENDPOINTS[:-1],  # обязательный шаг не наблюдался
        [*GRAY_ENDPOINTS, {"t": "E", "m": "GET", "p": "/admin", "s": 200}],  # вне сценария
        [*GRAY_ENDPOINTS[:-1], {"t": "E", "m": "GET", "p": "/account", "s": 200}],  # дубликат
        [{**e, "s": 200} if e["s"] == 401 else e for e in GRAY_ENDPOINTS],  # 401 → 200
    ],
)
def test_observations_must_match_profile_and_mode(items: list[dict[str, Any]]) -> None:
    result = executor_for(AnalysisRunner(items)).execute(job(), threading.Event())
    assert (result.outcome, result.error_code) == (
        ExecutionOutcome.FAILED,
        ErrorCode.ANALYSIS_FAILED,
    )
    assert result.observations is None


def test_black_box_observations_accepted_for_black_box_job() -> None:
    items = [*endpoints_of("BLACK_BOX"), FINDING]
    result = executor_for(AnalysisRunner(items)).execute(
        job(AuditMode.BLACK_BOX), threading.Event()
    )
    assert result.outcome is ExecutionOutcome.COMPLETED
    assert isinstance(result.observations, Observations) and len(result.observations.endpoints) == 8


def test_registry_steps_match_lab_runner_scenario() -> None:
    """Копия шагов в реестре backend совпадает со сценарием lab-runner той же версии."""
    import importlib.util
    from pathlib import Path

    path = Path(__file__).resolve().parents[2] / "lab/runner/src/lab_runner/scenarios.py"
    if not path.is_file():
        pytest.skip("lab-runner sources not available")
    spec = importlib.util.spec_from_file_location("_lab_scenarios", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    import sys

    sys.modules["_lab_scenarios"] = module
    try:
        spec.loader.exec_module(module)
    finally:
        sys.modules.pop("_lab_scenarios", None)
    scenario = module.SCENARIOS["training-lab-v1"]
    profile = REGISTRY["training-lab-v1"]
    assert scenario.version == profile.scenario_version
    for mode in profile.supported_modes:
        runner_steps = [(st.method, st.path, st.expect) for st in scenario.steps(mode)]
        registry_steps = [
            (st.method, st.path, st.status) for st in profile.expected_steps(mode) or ()
        ]
        assert runner_steps == registry_steps
