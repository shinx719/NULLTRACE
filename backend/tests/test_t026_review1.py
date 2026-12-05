"""Регрессии по ревью архитектора T-026 #1 (PR #18): M1 (отзыв и финализация), M2 (восстановление),
M3 (воспроизводимость `plan_digest` через API), M4 (строгая декларация), доп. регрессии §7.

Только синтетические манифесты проекта и тестовые исполнители, без сети.
"""

from __future__ import annotations

import logging
import shutil
import threading
import uuid
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import func, select, update

from nulltrace.db.engine import session_scope
from nulltrace.db.models import (
    Audit,
    AuditPlan,
    AuditPlanStep,
    AuditStatus,
    Endpoint,
    PlanStepRole,
)
from nulltrace.db.types import utcnow
from nulltrace.web import scope as scope_module
from nulltrace.web.plan import BuiltPlan, PlannedStep
from tests.api_helpers import assert_error, new_target, service_of, wait_for
from tests.fake_executor import FakeExecutor
from tests.fake_web_executor import FakeWebExecutor
from tests.test_t026_scope_api import (
    _OPEN,
    BASE_WEB,
    HELPDESK_ROUTES,
    STANDS,
    approved_target,
    client_for,
    create_audit,
    register,
    revisions,
    revoke,
)


@pytest.fixture(autouse=True)
def _close_clients() -> Iterator[None]:
    yield
    while _OPEN:
        _OPEN.pop().__exit__(None, None, None)


@pytest.fixture
def manifests(tmp_path: Path) -> Path:
    d = tmp_path / "manifests"
    d.mkdir()
    for stand in ("catalog", "helpdesk"):
        shutil.copyfile(STANDS / stand / "manifest.json", d / f"{stand}.json")
    return d


def _audit(client: Any, audit_id: str) -> dict[str, Any]:
    body: dict[str, Any] = client.get(f"/v1/audits/{audit_id}").json()
    return body


def _final(client: Any, audit_id: str) -> tuple[str, str | None]:
    assert wait_for(lambda: _audit(client, audit_id)["status"] != "RUNNING", 10)
    a = _audit(client, audit_id)
    return a["status"], a["error_code"]


def _hold_hook(runner: Any, name: str) -> tuple[threading.Event, threading.Event]:
    """Точка остановки runner'а: `entered` — поток дошёл, `release` — продолжить."""
    entered, release = threading.Event(), threading.Event()

    def hook(_audit_id: uuid.UUID) -> None:
        entered.set()
        release.wait(15)

    setattr(runner, name, hook)
    return entered, release


def _stop(client: Any) -> None:
    _OPEN.remove(client)
    client.__exit__(None, None, None)


def _endpoints(client: Any, audit_id: str) -> int:
    with session_scope(service_of(client.app)._factory) as s:
        return int(
            s.scalar(
                select(func.count())
                .select_from(Endpoint)
                .where(Endpoint.audit_id == uuid.UUID(audit_id))
            )
            or 0
        )


# --- M1: отзыв и финализация -----------------------------------------------------------------


def test_revoke_after_executor_return_before_final_write(db_url: str, manifests: Path) -> None:
    """Отзыв зафиксирован после возврата исполнителя, до записи итога → FAILED/SCOPE_REVOKED."""
    web = FakeWebExecutor()
    lab = FakeExecutor()
    client = client_for(db_url, manifests, web, lab)
    runner = service_of(client.app).runner  # type: ignore[arg-type]
    entered, release = _hold_hook(runner, "before_finalize")
    try:
        target, rev = approved_target(client)
        audit = create_audit(client, target["id"]).json()
        lab_audit = client.post(
            "/v1/audits", json={"target_id": new_target(client)["id"], "mode": "BLACK_BOX"}
        ).json()
        assert client.post(f"/v1/audits/{audit['id']}/start").status_code == 202
        web.finish.set()  # исполнитель вернул результат
        assert entered.wait(5)

        r = revoke(client, target["id"], rev["id"])
        assert r.status_code == 200 and r.json()["stop_requested"] == 0
        # Итог ещё не записан: аудит RUNNING, глобальный слот занят.
        assert _audit(client, audit["id"])["status"] == "RUNNING"
        assert runner.active_audit_id() == uuid.UUID(audit["id"])
        assert_error(
            client.post(f"/v1/audits/{lab_audit['id']}/start"), 409, "AUDIT_ALREADY_RUNNING"
        )

        release.set()
        assert _final(client, audit["id"]) == ("FAILED", "SCOPE_REVOKED")
        assert _endpoints(client, audit["id"]) == 0
        assert_error(client.get(f"/v1/audits/{audit['id']}/summary"), 409, "RESULTS_NOT_AVAILABLE")
        assert runner.wait_idle(5)
        assert lab.calls == 0
    finally:
        release.set()
        web.finish.set()


def test_revoke_waits_for_final_transaction(db_url: str, manifests: Path) -> None:
    """Отзыв, начатый во время транзакции финализации, сериализуется после неё: итог не меняется."""
    web = FakeWebExecutor()
    client = client_for(db_url, manifests, web)
    runner = service_of(client.app).runner  # type: ignore[arg-type]
    entered, release = _hold_hook(runner, "before_final_commit")
    try:
        target, rev = approved_target(client)
        audit = create_audit(client, target["id"]).json()
        assert client.post(f"/v1/audits/{audit['id']}/start").status_code == 202
        web.finish.set()
        assert entered.wait(5), "точка внутри транзакции финализации не достигнута"

        result: dict[str, Any] = {}
        t = threading.Thread(
            target=lambda: result.update(r=revoke(client, target["id"], rev["id"]))
        )
        t.start()
        t.join(0.5)
        assert t.is_alive(), "отзыв не должен завершиться, пока открыта транзакция финализации"
        release.set()
        t.join(10)
        assert result["r"].status_code == 200
        # Итог зафиксирован раньше отзыва — исторический итог не переписывается.
        assert _final(client, audit["id"]) == ("FAILED", "EXECUTOR_ERROR")
        assert revisions(client, target["id"])[0]["status"] == "REVOKED"
    finally:
        release.set()
        web.finish.set()


def test_completion_before_revoke_is_kept(db_url: str, manifests: Path) -> None:
    web = FakeWebExecutor()
    client = client_for(db_url, manifests, web)
    target, rev = approved_target(client)
    audit = create_audit(client, target["id"]).json()
    assert client.post(f"/v1/audits/{audit['id']}/start").status_code == 202
    web.finish.set()
    assert _final(client, audit["id"]) == ("FAILED", "EXECUTOR_ERROR")
    before = _audit(client, audit["id"])
    r = revoke(client, target["id"], rev["id"])
    assert r.status_code == 200 and r.json()["stop_requested"] == 0
    assert _audit(client, audit["id"]) == before


def test_revoke_after_running_before_worker_start(db_url: str, manifests: Path) -> None:
    """Отзыв после перехода в RUNNING, до запуска исполнителя: исполнитель не вызывается."""
    web = FakeWebExecutor()
    try:
        client = client_for(db_url, manifests, web)
        service = service_of(client.app)  # type: ignore[arg-type]
        target, rev = approved_target(client)
        audit = create_audit(client, target["id"]).json()
        original = service.runner.launch
        outcome: dict[str, Any] = {}

        def launch_after_revoke(job: Any) -> None:
            outcome["revoke"] = service.scope.revoke(uuid.UUID(target["id"]), uuid.UUID(rev["id"]))
            original(job)

        service.runner.launch = launch_after_revoke  # type: ignore[method-assign]
        assert client.post(f"/v1/audits/{audit['id']}/start").status_code == 202
        assert outcome["revoke"].stop_requested == 1
        assert _final(client, audit["id"]) == ("FAILED", "SCOPE_REVOKED")
        assert web.jobs == []  # исполнитель достоверно не запускался
        assert service.runner.wait_idle(5)
    finally:
        web.finish.set()


def test_revoke_has_priority_over_pending_cancel(db_url: str, manifests: Path) -> None:
    """Отзыв, зафиксированный до терминального commit, приоритетнее отмены (ревью T-026 #1, §3)."""
    web = FakeWebExecutor(hold_stop=True)
    try:
        client = client_for(db_url, manifests, web)
        target, rev = approved_target(client)
        audit = create_audit(client, target["id"]).json()
        assert client.post(f"/v1/audits/{audit['id']}/start").status_code == 202
        assert web.started.wait(5)
        assert client.post(f"/v1/audits/{audit['id']}/cancel").status_code == 202
        r = revoke(client, target["id"], rev["id"])
        # Остановка уже запрошена отменой; новая не запрашивается, но итог решает отзыв.
        assert r.status_code == 200 and r.json()["stop_requested"] == 0
        assert _audit(client, audit["id"])["status"] == "RUNNING"  # остановка не подтверждена
        web.ack_stop.set()
        assert _final(client, audit["id"]) == ("FAILED", "SCOPE_REVOKED")
    finally:
        web.ack_stop.set()
        web.finish.set()


def test_lab_cancel_semantics_unchanged(db_url: str, manifests: Path) -> None:
    lab = FakeExecutor()
    client = client_for(db_url, manifests, FakeWebExecutor(), lab)
    target = new_target(client)
    audit = client.post("/v1/audits", json={"target_id": target["id"], "mode": "BLACK_BOX"}).json()
    assert client.post(f"/v1/audits/{audit['id']}/start").status_code == 202
    assert lab.started.wait(5)
    assert client.post(f"/v1/audits/{audit['id']}/cancel").status_code == 202
    assert _final(client, audit["id"]) == ("CANCELLED", None)


def test_concurrent_start_and_revoke(db_url: str, manifests: Path) -> None:
    """Старт и отзыв одновременно: либо старт отклонён (QUEUED), либо FAILED/SCOPE_REVOKED."""
    web = FakeWebExecutor()  # без finish: задание завершается только остановкой
    try:
        client = client_for(db_url, manifests, web)
        service = service_of(client.app)  # type: ignore[arg-type]
        for _ in range(6):
            target, rev = approved_target(client)
            audit = create_audit(client, target["id"]).json()
            gate = threading.Barrier(2)
            codes: list[str] = []

            def start(
                aid: str = audit["id"], out: list[str] = codes, gate: threading.Barrier = gate
            ) -> None:
                gate.wait()
                r = client.post(f"/v1/audits/{aid}/start")
                out.append(
                    str(r.status_code) if r.status_code == 202 else r.json()["error"]["code"]
                )

            def kill(
                tid: str = target["id"], rid: str = rev["id"], gate: threading.Barrier = gate
            ) -> None:
                gate.wait()
                service.scope.revoke(uuid.UUID(tid), uuid.UUID(rid))

            threads = [threading.Thread(target=start), threading.Thread(target=kill)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(15)
            if codes == ["202"]:
                assert _final(client, audit["id"]) == ("FAILED", "SCOPE_REVOKED")
            else:
                assert codes == ["SCOPE_NOT_APPROVED"]
                assert _audit(client, audit["id"])["status"] == "QUEUED"
            assert service.runner.wait_idle(5)
    finally:
        web.finish.set()


# --- M2: восстановление после перезапуска ----------------------------------------------------


def _running_web_audit(
    db_url: str, manifests: Path, *, revoked: bool, stand: str = "catalog"
) -> tuple[str, str]:
    """Состояние после аварии: веб-аудит RUNNING в БД, исполнитель не известен процессу.

    При `revoked` ревизия отозвана после перехода в RUNNING, до запроса остановки (сбой между
    commit отзыва и `request_revoke`): runner нового процесса задания не знает.
    """
    client = client_for(db_url, manifests, FakeWebExecutor())
    routes = HELPDESK_ROUTES if stand == "helpdesk" else None
    target, rev = approved_target(client, stand, routes)
    audit = create_audit(client, target["id"]).json()
    with session_scope(service_of(client.app)._factory) as s:  # type: ignore[arg-type]
        s.execute(
            update(Audit)
            .where(Audit.id == uuid.UUID(audit["id"]))
            .values(status=AuditStatus.RUNNING, started_at=utcnow())
        )
    if revoked:
        r = revoke(client, target["id"], rev["id"])
        assert r.status_code == 200 and r.json()["stop_requested"] == 0  # процесс задания не знает
    _stop(client)
    return audit["id"], target["id"]


@pytest.mark.parametrize(
    ("revoked", "confirmed", "expected"),
    [
        (True, True, ("FAILED", "SCOPE_REVOKED")),
        (True, False, ("RUNNING", None)),
        (False, True, ("FAILED", "AUDIT_INTERRUPTED")),
        (False, False, ("RUNNING", None)),
    ],
)
def test_recovery_respects_revision_state(
    db_url: str,
    manifests: Path,
    revoked: bool,
    confirmed: bool,
    expected: tuple[str, str | None],
) -> None:
    audit_id, _ = _running_web_audit(db_url, manifests, revoked=revoked)
    web = FakeWebExecutor(not_running=confirmed)
    lab = FakeExecutor()
    client = client_for(db_url, manifests, web, lab)
    a = _audit(client, audit_id)
    assert (a["status"], a["error_code"]) == expected
    assert web.confirms == [uuid.UUID(audit_id)]  # спрошен веб-исполнитель
    if not confirmed:
        # Глобальная блокировка RUNNING сохраняется: новые запуски невозможны.
        lab_target = new_target(client)
        other = client.post("/v1/audits", json={"target_id": lab_target["id"], "mode": "BLACK_BOX"})
        assert_error(
            client.post(f"/v1/audits/{other.json()['id']}/start"), 409, "AUDIT_ALREADY_RUNNING"
        )
        assert lab.calls == 0


def test_recovery_with_unavailable_web_executor_keeps_running(
    db_url: str,
    manifests: Path,
) -> None:
    """Недоступность исполнителя не доказывает остановку: запись остаётся RUNNING."""
    audit_id, _ = _running_web_audit(db_url, manifests, revoked=True)
    client = client_for(db_url, manifests, None, FakeExecutor())
    a = _audit(client, audit_id)
    assert (a["status"], a["error_code"]) == ("RUNNING", None)


def test_recovery_selects_executor_by_target_type(db_url: str, manifests: Path) -> None:
    audit_id, _ = _running_web_audit(db_url, manifests, revoked=False)
    lab = FakeExecutor(confirm_not_running_answer=False)
    web = FakeWebExecutor(not_running=True)
    client = client_for(db_url, manifests, web, lab)
    assert _audit(client, audit_id)["error_code"] == "AUDIT_INTERRUPTED"
    assert web.confirms == [uuid.UUID(audit_id)]
    _stop(client)

    # Учебный RUNNING-аудит: решает лабораторный исполнитель, веб-исполнитель не спрашивается.
    client = client_for(db_url, manifests, FakeWebExecutor())
    lab_audit = client.post(
        "/v1/audits", json={"target_id": new_target(client)["id"], "mode": "BLACK_BOX"}
    ).json()
    with session_scope(service_of(client.app)._factory) as s:  # type: ignore[arg-type]
        s.execute(
            update(Audit)
            .where(Audit.id == uuid.UUID(lab_audit["id"]))
            .values(status=AuditStatus.RUNNING, started_at=utcnow())
        )
    _stop(client)
    web = FakeWebExecutor(not_running=False)
    client = client_for(db_url, manifests, web, FakeExecutor(confirm_not_running_answer=True))
    assert _audit(client, lab_audit["id"])["error_code"] == "AUDIT_INTERRUPTED"
    assert web.confirms == []


def test_recovery_after_failed_finalization_of_revoked_audit(
    db_url: str,
    manifests: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    web = FakeWebExecutor(hold_stop=True)
    try:
        client = client_for(db_url, manifests, web)
        runner = service_of(client.app).runner  # type: ignore[arg-type]
        target, rev = approved_target(client)
        audit = create_audit(client, target["id"]).json()
        assert client.post(f"/v1/audits/{audit['id']}/start").status_code == 202
        assert web.started.wait(5)

        def broken(*_a: Any, **_k: Any) -> int:
            raise RuntimeError("synthetic finalize failure")

        monkeypatch.setattr(runner, "_write_final", broken)
        monkeypatch.setattr(runner, "_retry_delay_s", 0.0)
        assert revoke(client, target["id"], rev["id"]).json()["stop_requested"] == 1
        web.ack_stop.set()
        assert wait_for(lambda: runner.blocked_audit_id == uuid.UUID(audit["id"]))
        assert _audit(client, audit["id"])["status"] == "RUNNING"
        monkeypatch.undo()
        _stop(client)
        client.app.state.controller_lock.release()  # type: ignore[attr-defined]  # «завершение процесса»

        restarted = client_for(db_url, manifests, FakeWebExecutor(not_running=True))
        a = _audit(restarted, audit["id"])
        assert (a["status"], a["error_code"]) == ("FAILED", "SCOPE_REVOKED")
    finally:
        web.ack_stop.set()
        web.finish.set()


def test_shutdown_grace_covers_both_executors(db_url: str, manifests: Path) -> None:
    web = FakeWebExecutor(grace_s=7.5)
    client = client_for(db_url, manifests, web, FakeExecutor(grace_s=1.5))
    runner = service_of(client.app).runner  # type: ignore[arg-type]
    seen: list[float] = []
    original = runner.shutdown

    def record(grace_s: float) -> bool:
        seen.append(grace_s)
        return original(grace_s)

    runner.shutdown = record  # type: ignore[method-assign]
    _stop(client)
    assert seen == [7.5]


# --- M3: plan_digest не зависит от идентификатора ревизии ------------------------------------


def test_plan_digest_independent_of_revision(db_url: str, manifests: Path) -> None:
    web = FakeWebExecutor()
    client = client_for(db_url, manifests, web)
    plans = []
    for _ in range(2):
        target, _rev = approved_target(client)
        audit = create_audit(client, target["id"]).json()
        plans.append(client.get(f"/v1/audits/{audit['id']}/plan").json())
    assert plans[0]["revision_id"] != plans[1]["revision_id"]
    assert plans[0]["plan_digest"] == plans[1]["plan_digest"]
    target, _ = approved_target(client, routes=["home"])
    other = client.get(f"/v1/audits/{create_audit(client, target['id']).json()['id']}/plan").json()
    assert other["plan_digest"] != plans[0]["plan_digest"]


# --- M4: декларация — только JSON true -------------------------------------------------------

BAD_DECLARATIONS = [1, 1.0, "true", "yes", None, False, "missing"]


@pytest.mark.parametrize("value", BAD_DECLARATIONS, ids=repr)
def test_target_declaration_must_be_json_true(
    db_url: str,
    manifests: Path,
    value: Any,
) -> None:
    client = client_for(db_url, manifests)
    body = {k: v for k, v in BASE_WEB.items() if k != "declaration"}
    if value != "missing":
        body["declaration"] = value
    assert client.post("/v1/targets", json=body).status_code == 422
    assert client.get("/v1/targets").json()["total"] == 0


@pytest.mark.parametrize("value", BAD_DECLARATIONS, ids=repr)
def test_revision_declaration_must_be_json_true(
    db_url: str,
    manifests: Path,
    value: Any,
) -> None:
    client = client_for(db_url, manifests)
    target = register(client)
    body: dict[str, Any] = {"route_ids": ["home"]}
    if value != "missing":
        body["declaration"] = value
    r = client.post(f"/v1/targets/{target['id']}/revisions", json=body)
    assert r.status_code == 422
    assert len(revisions(client, target["id"])) == 1


# --- §7: атомарность создания аудита и плана --------------------------------------------------


def _counts(client: Any) -> tuple[int, int, int]:
    with session_scope(service_of(client.app)._factory) as s:
        return (
            int(s.scalar(select(func.count()).select_from(Audit)) or 0),
            int(s.scalar(select(func.count()).select_from(AuditPlan)) or 0),
            int(s.scalar(select(func.count()).select_from(AuditPlanStep)) or 0),
        )


def _broken_plan(**_kw: Any) -> BuiltPlan:
    """План, второй шаг которого нарушает CHECK `role_consistency` (ROUTE с ожидаемым кодом)."""
    ok = PlannedStep(1, PlanStepRole.ROUTE, "home", "GET", "/", None)
    bad = PlannedStep(2, PlanStepRole.ROUTE, "products", "GET", "/products", 200)
    return BuiltPlan("web-policy/1", "sha256:" + "0" * 64, None, "sha256:" + "1" * 64, (ok, bad))


@pytest.mark.parametrize(
    "fault",
    [
        pytest.param(lambda **_kw: (_ for _ in ()).throw(RuntimeError("synthetic")), id="raise"),
        pytest.param(_broken_plan, id="step-check-violation"),
    ],
)
def test_audit_and_plan_are_atomic(
    db_url: str,
    manifests: Path,
    monkeypatch: pytest.MonkeyPatch,
    fault: Callable[..., BuiltPlan],
) -> None:
    web = FakeWebExecutor()
    client = client_for(db_url, manifests, web)
    target, _ = approved_target(client)
    monkeypatch.setattr(scope_module, "build_plan", fault)
    r = create_audit(client, target["id"])
    assert r.status_code == 500
    assert _counts(client) == (0, 0, 0)
    monkeypatch.undo()
    assert create_audit(client, target["id"]).status_code == 201
    assert _counts(client) == (1, 1, 3)


def test_training_lab_api_unchanged_with_web_executor(db_url: str, manifests: Path) -> None:
    lab = FakeExecutor()
    client = client_for(db_url, manifests, FakeWebExecutor(), lab)
    target = new_target(client)
    assert set(target) == {
        "id",
        "name",
        "target_type",
        "lab_profile_id",
        "stand_id",
        "enabled",
        "created_at",
    }
    audit = client.post("/v1/audits", json={"target_id": target["id"], "mode": "BLACK_BOX"}).json()
    assert client.post(f"/v1/audits/{audit['id']}/start").status_code == 202
    lab.finish.set()
    assert _final(client, audit["id"])[0] == "COMPLETED"
    assert_error(client.get(f"/v1/audits/{audit['id']}/plan"), 404, "NOT_FOUND")


# --- ревью #2, M1a: отзыв зафиксирован, запрос остановки ещё не дошёл до runner'а -------------


def test_revoke_committed_before_request_does_not_start_executor(
    db_url: str, manifests: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """commit REVOKED → поток отзыва остановлен до `request_revoke` → запуск продолжается.

    Перед передачей задания исполнителю runner сверяет сохранённый статус ревизии: исполнитель не
    вызывается, итог FAILED/SCOPE_REVOKED, результатов нет, слот занят до записи итога.
    """
    caplog.set_level(logging.INFO, logger="nulltrace.audits.runner")
    web = FakeWebExecutor()
    lab = FakeExecutor()
    client = client_for(db_url, manifests, web, lab)
    service = service_of(client.app)  # type: ignore[arg-type]
    runner = service.runner
    committed, resume = threading.Event(), threading.Event()

    def hold_after_commit(_revision_id: uuid.UUID) -> None:
        committed.set()
        resume.wait(15)

    service.scope.after_revoke_commit = hold_after_commit
    fin_entered, fin_release = _hold_hook(runner, "before_finalize")
    revoked: dict[str, Any] = {}
    try:
        target, rev = approved_target(client)
        audit = create_audit(client, target["id"]).json()
        lab_audit = client.post(
            "/v1/audits", json={"target_id": new_target(client)["id"], "mode": "BLACK_BOX"}
        ).json()
        original = runner.launch
        revoker = threading.Thread(
            target=lambda: revoked.update(
                r=service.scope.revoke(uuid.UUID(target["id"]), uuid.UUID(rev["id"]))
            )
        )

        def launch_after_revoke_commit(job: Any) -> None:
            revoker.start()
            assert committed.wait(5)  # REVOKED зафиксирован, request_revoke ещё не вызван
            original(job)

        runner.launch = launch_after_revoke_commit  # type: ignore[method-assign]
        assert client.post(f"/v1/audits/{audit['id']}/start").status_code == 202
        assert fin_entered.wait(5)
        # Итог ещё не записан: слот занят, аудит RUNNING.
        assert _audit(client, audit["id"])["status"] == "RUNNING"
        assert runner.active_audit_id() == uuid.UUID(audit["id"])
        assert_error(
            client.post(f"/v1/audits/{lab_audit['id']}/start"), 409, "AUDIT_ALREADY_RUNNING"
        )
        fin_release.set()
        assert _final(client, audit["id"]) == ("FAILED", "SCOPE_REVOKED")
        assert web.jobs == []  # executor.execute не вызывался
        assert _endpoints(client, audit["id"]) == 0
        assert runner.wait_idle(5)
        resume.set()
        revoker.join(10)
        assert revoked["r"].stop_requested == 0  # задание уже завершено runner'ом
        assert lab.calls == 0
        assert any("finished: FAILED SCOPE_REVOKED" in r.getMessage() for r in caplog.records)
    finally:
        resume.set()
        fin_release.set()
        web.finish.set()


def test_start_admission_check_fails_closed(
    db_url: str, manifests: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Сбой чтения статуса ревизии перед запуском — исполнитель не вызывается (fail-closed)."""
    web = FakeWebExecutor()
    client = client_for(db_url, manifests, web)
    runner = service_of(client.app).runner  # type: ignore[arg-type]
    target, _ = approved_target(client)
    audit = create_audit(client, target["id"]).json()

    def broken(_audit_id: uuid.UUID) -> bool:
        raise RuntimeError("synthetic db failure")

    monkeypatch.setattr(runner, "_web_start_allowed", broken, raising=False)
    assert client.post(f"/v1/audits/{audit['id']}/start").status_code == 202
    assert _final(client, audit["id"]) == ("FAILED", "EXECUTOR_START_FAILED")
    assert web.jobs == []
    assert runner.wait_idle(5)


def test_final_log_reports_stored_status(
    db_url: str, manifests: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """Итог заменён на SCOPE_REVOKED в транзакции — журнал сообщает сохранённый статус."""
    caplog.set_level(logging.INFO, logger="nulltrace.audits.runner")
    web = FakeWebExecutor()
    client = client_for(db_url, manifests, web)
    runner = service_of(client.app).runner  # type: ignore[arg-type]
    entered, release = _hold_hook(runner, "before_finalize")
    try:
        target, rev = approved_target(client)
        audit = create_audit(client, target["id"]).json()
        assert client.post(f"/v1/audits/{audit['id']}/start").status_code == 202
        web.finish.set()
        assert entered.wait(5)
        assert revoke(client, target["id"], rev["id"]).status_code == 200
        release.set()
        assert _final(client, audit["id"]) == ("FAILED", "SCOPE_REVOKED")
        messages = [r.getMessage() for r in caplog.records if "finished:" in r.getMessage()]
        assert messages == [f"audit {audit['id']} finished: FAILED SCOPE_REVOKED"]
    finally:
        release.set()
        web.finish.set()
