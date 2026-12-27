"""Интеграционная проверка лаборатории изнутри контейнера backend (T-014, CI и ручной запуск).

Обращается к lab-runner **только** через Unix-сокет (backend не подключён к сети lab).
В работе приложения не участвует. Выводит JSON-строки без секретов.

    python -m nulltrace.lab.lab_check scenarios   # BLACK_BOX и GRAY_BOX, идемпотентность, отказы
    python -m nulltrace.lab.lab_check stop        # остановка подтверждается исполнителем
    python -m nulltrace.lab.lab_check timeout     # тайм-аут через управляющее ядро (временная БД)
    python -m nulltrace.lab.lab_check orphan      # «осиротевшее» задание останавливается
    python -m nulltrace.lab.lab_check hold        # потеря связи: ждёт подтверждения (CI)
    python -m nulltrace.lab.lab_check audits      # T-015: реальные аудиты через API backend и ZAP
    python -m nulltrace.lab.lab_check analysis_loss  # T-015: потеря ZAP во время прогона
    python -m nulltrace.lab.lab_check ready       # готовность движка анализа (ping available)
"""

from __future__ import annotations

import json
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import Any, NoReturn

from sqlalchemy import func, select

from nulltrace.analysis.schemas import NORMALIZATION_VERSION
from nulltrace.audits.executor import ExecutionJob, ExecutionOutcome, Observations
from nulltrace.audits.runner import AuditRunner
from nulltrace.audits.service import AuditService
from nulltrace.config import load_settings, sqlite_url_for
from nulltrace.db.engine import make_engine, make_session_factory
from nulltrace.db.migrate import upgrade
from nulltrace.db.models import AuditMode, AuditStatus, Endpoint, Finding
from nulltrace.lab.registry import REGISTRY
from nulltrace.lab.runner_client import (
    LabRunnerExecutor,
    RunnerClient,
    RunnerRejectedError,
    UnixSocketTransport,
)

PROFILE = REGISTRY["training-lab-v1"]


def emit(**fields: Any) -> None:
    print(json.dumps(fields, ensure_ascii=False), flush=True)


def fail(message: str) -> NoReturn:
    emit(check="FAIL", message=message)
    raise SystemExit(1)


def new_job(mode: AuditMode) -> ExecutionJob:
    return ExecutionJob(uuid.uuid4(), PROFILE.id, mode, PROFILE.scenario_version)


def wait_state(client: RunnerClient, audit_id: uuid.UUID, states: set[str], timeout: float) -> str:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        state = str(client.status(audit_id).get("state"))
        if state in states:
            return state
        time.sleep(0.05)
    return str(client.status(audit_id).get("state"))


def cmd_scenarios(client: RunnerClient, executor: LabRunnerExecutor) -> None:
    if not executor.available():
        fail("runner unavailable")
    for mode in (AuditMode.BLACK_BOX, AuditMode.GRAY_BOX):
        job = new_job(mode)
        result = executor.execute(job, threading.Event())
        reply = client.result(job.audit_id)["result"]
        if result.outcome is not ExecutionOutcome.COMPLETED or not isinstance(
            result.observations, Observations
        ):
            fail(f"{mode.value}: outcome {result.outcome} {result.error_code}")
        emit(
            check="scenario",
            mode=mode.value,
            outcome=result.outcome.value,
            steps=f"{reply['steps_passed']}/{reply['steps_total']}",
            engine_version=result.engine_version,
            endpoints=len(result.observations.endpoints),
            findings=len(result.observations.findings),
        )
        again = client.submit(job, str(client.ping()["instance"]))
        if again.get("duplicate") is not True or again.get("state") != "COMPLETED":
            fail("resubmit started a second run")
        emit(check="idempotent_resubmit", mode=mode.value, duplicate=True)
    for name, bad in (
        (
            "unknown_profile",
            ExecutionJob(uuid.uuid4(), "juice-shop", AuditMode.BLACK_BOX, PROFILE.scenario_version),
        ),
        (
            "scenario_mismatch",
            ExecutionJob(
                uuid.uuid4(), PROFILE.id, AuditMode.BLACK_BOX, "training-lab-v1/scenario-9"
            ),
        ),
    ):
        try:
            client.submit(bad, str(client.ping()["instance"]))
            fail(f"{name} accepted")
        except RunnerRejectedError as exc:
            emit(check="rejected", case=name, code=exc.code)
    instance = str(client.ping()["instance"])
    raw = UnixSocketTransport(client_path()).call(
        {
            "op": "submit",
            "instance": instance,
            "job": {
                "audit_id": str(uuid.uuid4()),
                "lab_profile_id": PROFILE.id,
                "mode": "BLACK_BOX",
                "scenario_version": PROFILE.scenario_version,
                "url": "http://example.invalid/",
            },
        }
    )
    if raw.get("ok") is not False or raw.get("error") != "BAD_REQUEST":
        fail("arbitrary url accepted")
    emit(check="rejected", case="arbitrary_url_field", code=raw["error"])
    # C1: submit, адресованный другому экземпляру, отклоняется и не запускается.
    other = new_job(AuditMode.BLACK_BOX)
    try:
        client.submit(other, str(uuid.uuid4()))
        fail("submit to another instance accepted")
    except RunnerRejectedError as exc:
        emit(check="rejected", case="instance_mismatch", code=exc.code)
    if client.status(other.audit_id)["state"] != "UNKNOWN":
        fail("instance-mismatched job was recorded")
    # C1: stop до submit оставляет «надгробие»; запоздавший submit не запускает прогон.
    late = new_job(AuditMode.GRAY_BOX)
    if client.stop(late.audit_id)["state"] != "STOPPED":
        fail("tombstone not created")
    dup = client.submit(late, instance)
    if (
        dup["duplicate"] is not True
        or dup["state"] != "STOPPED"
        or client.ping()["active_audit_id"]
    ):
        fail("late submit after stop started a run")
    emit(check="tombstone", late_submit="duplicate", state="STOPPED")


def cmd_stop(client: RunnerClient, executor: LabRunnerExecutor) -> None:
    job = new_job(AuditMode.GRAY_BOX)
    stop = threading.Event()
    box: dict[str, Any] = {}
    worker = threading.Thread(target=lambda: box.update(r=executor.execute(job, stop)))
    worker.start()
    if wait_state(client, job.audit_id, {"RUNNING"}, 5) != "RUNNING":
        fail("job not running")
    stop.set()
    worker.join(20)
    result = box.get("r")
    if result is None or result.outcome is not ExecutionOutcome.STOPPED:
        fail(f"stop not confirmed: {result}")
    if client.status(job.audit_id)["state"] != "STOPPED" or client.ping()["active_audit_id"]:
        fail("runner still active after stop")
    emit(check="stop_confirmed", outcome=result.outcome.value)


def cmd_timeout(client: RunnerClient, executor: LabRunnerExecutor) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        url = sqlite_url_for(Path(tmp) / "lab-check.db")
        upgrade(url)
        engine = make_engine(url)
        factory = make_session_factory(engine)
        runner = AuditRunner(executor, factory, timeout_s=0.5)
        service = AuditService(factory, runner)
        service.controller_ready = True
        target = service.create_target("lab-check", PROFILE.id)
        audit = service.create_audit(target.id, AuditMode.GRAY_BOX)
        service.start_audit(audit.id)
        if not runner.wait_idle(30):
            fail("timeout stop not confirmed")
        final = service.get_audit(audit.id)
        if (final.status, final.error_code) != (AuditStatus.FAILED, "AUDIT_TIMEOUT"):
            fail(f"unexpected final state {final.status} {final.error_code}")
        if client.status(audit.id)["state"] != "STOPPED":
            fail("runner did not confirm stop")
        emit(
            check="timeout",
            status=final.status.value,
            error_code=final.error_code,
            runner_state="STOPPED",
        )
        engine.dispose()


def cmd_orphan(client: RunnerClient, executor: LabRunnerExecutor) -> None:
    job = new_job(AuditMode.GRAY_BOX)
    client.submit(job, str(client.ping()["instance"]))  # задание «прежнего backend»
    if wait_state(client, job.audit_id, {"RUNNING"}, 5) != "RUNNING":
        fail("orphan not running")
    if not executor.confirm_not_running(job.audit_id):
        fail("orphan stop not confirmed")
    if client.ping()["active_audit_id"] is not None:
        fail("second active run remains")
    emit(check="orphan_recovery", confirmed=True, runner_state=client.status(job.audit_id)["state"])


def cmd_hold(client: RunnerClient, executor: LabRunnerExecutor) -> None:
    job = new_job(AuditMode.GRAY_BOX)
    box: dict[str, Any] = {}
    worker = threading.Thread(
        target=lambda: box.update(r=executor.execute(job, threading.Event())), daemon=True
    )
    worker.start()
    if wait_state(client, job.audit_id, {"RUNNING"}, 5) != "RUNNING":
        fail("job not running")
    emit(check="hold", phase="SUBMITTED")
    deadline = time.monotonic() + 120
    while worker.is_alive() and time.monotonic() < deadline:
        emit(check="hold", phase="WAITING")
        worker.join(1.0)
    result = box.get("r")
    if result is None:
        fail("no result")
    emit(
        check="hold",
        phase="RESULT",
        outcome=result.outcome.value,
        error_code=result.error_code.value if result.error_code else None,
    )


def wait_ready(client: RunnerClient, want: bool, timeout: float) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            if client.ping()["available"] is want:
                return True
        except Exception:  # noqa: S110 — недоступность исполнителя: повтор до срока
            pass
        time.sleep(0.25)
    return False


def cmd_ready(client: RunnerClient, executor: LabRunnerExecutor) -> None:
    if not wait_ready(client, True, 120):
        fail("analysis engine not ready")
    emit(check="engine_ready", available=True, engine=client.ping()["engine_version"])


API = "http://127.0.0.1:8000"


def api(method: str, path: str, body: dict[str, Any] | None = None) -> tuple[int, Any]:
    data = None if body is None else json.dumps(body).encode()
    # Адрес фиксирован (API backend в этом контейнере): схема http, не из внешних данных.
    request = urllib.request.Request(API + path, data=data, method=method)  # noqa: S310
    request.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(request, timeout=10) as response:  # noqa: S310
            return response.status, json.loads(response.read() or b"null")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"null")


def run_api_audit(target_id: str, mode: str) -> dict[str, Any]:
    code, audit = api("POST", "/v1/audits", {"target_id": target_id, "mode": mode})
    if code != 201:
        fail(f"create audit: {code}")
    deadline = time.monotonic() + 60
    while True:  # запуск разрешён только при готовом движке анализа
        code, _ = api("POST", f"/v1/audits/{audit['id']}/start")
        if code == 202:
            break
        if code != 503 or time.monotonic() > deadline:
            fail(f"start audit: {code}")
        time.sleep(0.5)
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        _, current = api("GET", f"/v1/audits/{audit['id']}")
        if current["status"] not in ("QUEUED", "RUNNING"):
            return dict(current)
        time.sleep(0.5)
    fail("audit did not finish")


def stored(audit_id: str) -> tuple[set[tuple[str, str, int]], list[tuple[str, str, str, str]]]:
    """Сохранённые наблюдения аудита (только чтение рабочей БД backend)."""
    engine = make_engine(load_settings().database_url)
    try:
        with make_session_factory(engine)() as s:
            aid = uuid.UUID(audit_id)
            endpoints = {
                (e.method.value, e.path, e.status_code)
                for e in s.scalars(select(Endpoint).where(Endpoint.audit_id == aid))
            }
            findings = [
                (f.rule_id, f.severity.value, f.endpoint.method.value, f.endpoint.path)
                for f in s.scalars(select(Finding).where(Finding.audit_id == aid))
                if f.endpoint is not None
            ]
            total = s.scalar(
                select(func.count()).select_from(Finding).where(Finding.audit_id == aid)
            )
            if total != len(findings):
                fail("finding without endpoint")
    finally:
        engine.dispose()
    return endpoints, sorted(findings)


def api_results(audit_id: str) -> dict[str, Any]:
    """Результаты аудита через API T-016: сводка, все уникальные endpoints и находки."""
    out: dict[str, Any] = {}
    for name in ("summary", "endpoints", "findings"):
        query = "" if name == "summary" else "?limit=200"
        code, body = api("GET", f"/v1/audits/{audit_id}/{name}{query}")
        if code != 200:
            fail(f"results {name}: {code}")
        out[name] = body
    summary, endpoints, findings = out["summary"], out["endpoints"], out["findings"]
    if summary["normalization_version"] != NORMALIZATION_VERSION:
        fail("results: normalization version")
    if (endpoints["total"], endpoints["http_observations"]) != (
        summary["unique_endpoints"],
        summary["http_observations"],
    ) or findings["total"] != summary["findings"]:
        fail("results: summary does not match pages")
    return out


def results_key(results: dict[str, Any]) -> list[Any]:
    """Воспроизводимая часть результатов (без идентификаторов строк)."""
    return [
        results["endpoints"]["items"],
        [{k: v for k, v in f.items() if k != "id"} for f in results["findings"]["items"]],
        {k: v for k, v in results["summary"].items() if k != "audit_id"},
    ]


def cmd_audits(client: RunnerClient, executor: LabRunnerExecutor) -> None:
    """Реальные аудиты BLACK_BOX и GRAY_BOX через HTTP API backend (NULLTRACE_EXECUTOR=lab)."""
    code, target = api(
        "POST",
        "/v1/targets",
        {"name": f"lab-check-{uuid.uuid4().hex[:8]}", "lab_profile_id": PROFILE.id},
    )
    if code != 201:
        fail(f"create target: {code}")
    results: dict[str, list[Any]] = {}
    audit_ids: dict[str, list[str]] = {}
    for mode in ("BLACK_BOX", "GRAY_BOX", "BLACK_BOX"):
        audit = run_api_audit(target["id"], mode)
        audit_ids.setdefault(mode, []).append(audit["id"])
        if audit["status"] != "COMPLETED":
            fail(f"{mode}: {audit['status']} {audit['error_code']}")
        endpoints, findings = stored(audit["id"])
        if not findings:
            fail(f"{mode}: no passive findings")
        api_view = api_results(audit["id"])
        summary = api_view["summary"]
        if (summary["http_observations"], summary["findings"]) != (len(endpoints), len(findings)):
            fail(f"{mode}: API results do not match stored observations")
        results.setdefault(mode, []).append((endpoints, findings, results_key(api_view)))
        emit(
            check="api_audit",
            mode=mode,
            status=audit["status"],
            engine_version=audit["engine_version"],
            endpoints=len(endpoints),
            findings=len(findings),
            rules=sorted({f[0] for f in findings}),
            not_accessible=sorted(f"{m} {p} {s}" for m, p, s in endpoints if s >= 400),
        )
        emit(
            check="api_results",
            mode=mode,
            normalization_version=summary["normalization_version"],
            http_observations=summary["http_observations"],
            unique_endpoints=summary["unique_endpoints"],
            observations_by_class=summary["observations_by_class"],
            findings=summary["findings"],
            findings_by_severity=summary["findings_by_severity"],
            unique_rules=summary["unique_rules"],
            multi_status_findings=sum(
                1 for f in api_view["findings"]["items"] if len(f["observed_statuses"]) > 1
            ),
        )
    black, gray = results["BLACK_BOX"], results["GRAY_BOX"][0]
    if black[0][:2] != black[1][:2] or black[0][2] != black[1][2]:
        fail("BLACK_BOX results not reproducible")
    gray_summary = gray[2][2]
    if (gray_summary["http_observations"], gray_summary["unique_endpoints"]) != (12, 11):
        fail("GRAY_BOX: observations vs unique endpoints")
    black_summary = black[0][2][2]
    if (black_summary["http_observations"], black_summary["unique_endpoints"]) != (8, 8):
        fail("BLACK_BOX: observations vs unique endpoints")
    if any(m == "POST" and p == "/login" for m, p, _ in black[0][0]):
        fail("GRAY_BOX traffic in BLACK_BOX audit")
    if ("GET", "/account", 200) not in gray[0] or ("GET", "/account", 401) not in gray[0]:
        fail("GRAY_BOX: visited vs accessible not distinguished")
    emit(check="audits_isolated_and_reproducible", black_box_repeat_equal=True)
    check_comparisons(audit_ids["BLACK_BOX"], audit_ids["GRAY_BOX"][0])


def api_comparison(baseline: str, candidate: str, expected: int = 201) -> dict[str, Any]:
    """Сравнение уже выполненных аудитов через API T-017 (новый аудит не запускается)."""
    body = {"baseline_audit_id": baseline, "candidate_audit_id": candidate}
    code, summary = api("POST", "/v1/comparisons", body)
    if code != expected:
        fail(f"comparison create: {code}")
    out: dict[str, Any] = {"summary": summary}
    for name in ("endpoints", "findings"):
        code, page = api("GET", f"/v1/comparisons/{summary['id']}/{name}?limit=200")
        if code != 200 or page["total"] > 200:
            fail(f"comparison {name}: {code}")
        out[name] = page["items"]
    return out


def _metrics(m: dict[str, Any]) -> dict[str, Any]:
    keys = ("baseline_count", "candidate_count", "baseline_only_count", "candidate_only_count")
    return {
        **{k: m[k] for k in keys},
        "common": m["common_count"],
        "union": m["union_count"],
        "jaccard": f"{m['common_count']}/{m['union_count']} = {m['jaccard_similarity']}",
        "relative_change": m["relative_change"],
    }


def check_comparisons(black: list[str], gray: str) -> None:
    """BLACK_BOX → GRAY_BOX и BLACK_BOX → повторный BLACK_BOX (T-017, REQ-025…REQ-027)."""
    code, before = api("GET", "/v1/audits?limit=1")
    if code != 200:
        fail("audits list")
    bg = api_comparison(black[0], gray)
    s = bg["summary"]
    e, f = s["endpoints"]["unique"], s["findings"]["findings"]
    # Endpoints определяются реестром сценария: B 8 уникальных, C 11; общих 8.
    expected_e = (8, 11, 0, 3, 8, 11)
    actual_e = tuple(
        e[k]
        for k in (
            "baseline_count",
            "candidate_count",
            "baseline_only_count",
            "candidate_only_count",
            "common_count",
            "union_count",
        )
    )
    if actual_e != expected_e or e["jaccard_similarity"] != round(8 / 11, 6):
        fail(f"BLACK_BOX → GRAY_BOX endpoints: {actual_e}")
    if e["relative_change"] != 0.375:  # 3/8
        fail("BLACK_BOX → GRAY_BOX endpoints relative change")
    if (s["endpoints"]["baseline_observations"], s["endpoints"]["candidate_observations"]) != (
        8,
        12,
    ):
        fail("BLACK_BOX → GRAY_BOX observations")
    b_n, c_n = f["baseline_count"], f["candidate_count"]
    if b_n == 0 or f["relative_change"] != round((c_n - b_n) / b_n, 6):
        fail("BLACK_BOX → GRAY_BOX findings relative change")
    if f["common_count"] + f["baseline_only_count"] != b_n:
        fail("BLACK_BOX → GRAY_BOX findings partition")
    if s["notice"]["code"] != "ABSENCE_IS_NOT_REMEDIATION":
        fail("REQ-027 notice")
    status_changes = sorted(
        f"{i['method']} {i['path']}: {i['baseline']['statuses']} -> {i['candidate']['statuses']}"
        for i in bg["endpoints"]
        if i["statuses_changed"]
    )
    emit(
        check="comparison",
        pair="BLACK_BOX -> GRAY_BOX",
        algorithm_version=s["algorithm_version"],
        endpoints=_metrics(e),
        success_endpoints=_metrics(s["endpoints"]["success"]),
        candidate_only_endpoints=sorted(
            f"{i['method']} {i['path']}" for i in bg["endpoints"] if i["group"] == "CANDIDATE_ONLY"
        ),
        status_changes=status_changes,
        findings=_metrics(f),
        findings_common_changed=s["findings"]["common_changed"],
        changed_findings=sorted(
            f"{i['rule_id']} {i['candidate']['endpoint']['method']} "
            f"{i['candidate']['endpoint']['path']}: {','.join(i['changed_fields'])} "
            f"{i['baseline']['observed_statuses']} -> {i['candidate']['observed_statuses']}"
            for i in bg["findings"]
            if i["changed_fields"]
        ),
        severity_changes=s["findings"]["severity_changes"],
        by_severity={
            b["severity"]: [b["baseline"], b["candidate"], b["baseline_only"], b["candidate_only"]]
            for b in s["findings"]["by_severity"]
            if b["baseline"] or b["candidate"]
        },
    )
    if not any(c.startswith("GET /account:") for c in status_changes):
        fail("closed route status change not detected")

    bb = api_comparison(black[0], black[1])
    s = bb["summary"]
    for name, m in (
        ("endpoints", s["endpoints"]["unique"]),
        ("findings", s["findings"]["findings"]),
    ):
        if (m["jaccard_similarity"], m["relative_change"]) != (1.0, 0.0):
            fail(f"BLACK_BOX repeat: {name} metrics")
        if m["baseline_only_count"] or m["candidate_only_count"]:
            fail(f"BLACK_BOX repeat: {name} differences")
    if any(i["statuses_changed"] for i in bb["endpoints"]) or any(
        i["changed_fields"] for i in bb["findings"]
    ):
        fail("BLACK_BOX repeat: attribute differences")
    again = api_comparison(black[0], black[1], expected=200)
    if again["summary"]["id"] != s["id"] or again["findings"] != bb["findings"]:
        fail("comparison not reproducible")
    code, after = api("GET", "/v1/audits?limit=1")
    if code != 200 or after["total"] != before["total"]:
        fail("comparison started an audit")
    emit(
        check="comparison",
        pair="BLACK_BOX -> BLACK_BOX",
        endpoints=_metrics(s["endpoints"]["unique"]),
        findings=_metrics(s["findings"]["findings"]),
        repeat_returns_existing=True,
        audits_started=0,
    )


def cmd_analysis_loss(client: RunnerClient, executor: LabRunnerExecutor) -> None:
    """Потеря ZAP во время прогона (ZAP останавливает и возвращает проверка снаружи, E1).

    Пока очистка ZAP не подтверждена: итога нет, задание у lab-runner не конечно, слот занят
    (`active_audit_id`), движок не готов — каждая такая проверка печатается как HELD. После
    возврата ZAP и подтверждённой очистки итог — не COMPLETED, слот свободен.
    """
    job = new_job(AuditMode.GRAY_BOX)
    box: dict[str, Any] = {}
    worker = threading.Thread(
        target=lambda: box.update(r=executor.execute(job, threading.Event())), daemon=True
    )
    worker.start()
    if wait_state(client, job.audit_id, {"RUNNING"}, 5) != "RUNNING":
        fail("job not running")
    emit(check="analysis_loss", phase="SUBMITTED")
    deadline = time.monotonic() + 300
    while worker.is_alive() and time.monotonic() < deadline:
        worker.join(2.0)
        if not worker.is_alive():
            break
        try:
            ping = client.ping()
            state = client.status(job.audit_id)["state"]
        except Exception:  # noqa: S112 - lab-runner может быть занят; это не подтверждение
            continue
        if state in ("RUNNING", "STOPPING") and ping["active_audit_id"] == str(job.audit_id):
            if ping["available"] is not False:
                fail("engine reported ready while ZAP state is uncertain")
            emit(check="analysis_loss", phase="HELD", runner_state=state)
    result = box.get("r")
    if result is None:
        fail("no result")
    if result.outcome is ExecutionOutcome.COMPLETED:
        fail("false COMPLETED after analysis engine loss")
    if client.ping()["active_audit_id"] is not None:
        fail("slot not released after confirmed cleanup")
    emit(
        check="analysis_loss",
        phase="RESULT",
        outcome=result.outcome.value,
        error_code=result.error_code.value if result.error_code else None,
    )


def client_path() -> str:
    return "/run/nulltrace-lab/runner.sock"


COMMANDS = {
    "scenarios": cmd_scenarios,
    "stop": cmd_stop,
    "timeout": cmd_timeout,
    "orphan": cmd_orphan,
    "hold": cmd_hold,
    "audits": cmd_audits,
    "analysis_loss": cmd_analysis_loss,
    "ready": cmd_ready,
}


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1 or args[0] not in COMMANDS:
        print(f"usage: lab_check {{{','.join(COMMANDS)}}}", file=sys.stderr)
        return 2
    client = RunnerClient(UnixSocketTransport(client_path()))
    executor = LabRunnerExecutor(client, poll_interval_s=0.1)
    COMMANDS[args[0]](client, executor)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
