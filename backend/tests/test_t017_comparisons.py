"""T-017: сервис и API сравнений — хранение Comparison, совместимость, фильтры, конкурентность.

Аудиты выполняются имитацией исполнителя T-015 с синтетическими наблюдениями учебного профиля.
Перед сравнением исполнитель «отключается»: сравнение не должно обращаться к лаборатории.
"""

from __future__ import annotations

import logging
import threading
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select, text, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from nulltrace.audits.runner import AuditRunner
from nulltrace.comparisons.service import ComparisonService
from nulltrace.db.engine import make_engine, make_session_factory
from nulltrace.db.migrate import downgrade, upgrade
from nulltrace.db.models import Audit, Comparison
from tests.api_helpers import BASE_URL, TRUSTED_ORIGIN, build_app, new_audit, new_target
from tests.test_t015_observations import (
    GRAY_ENDPOINTS,
    AnalysisRunner,
    endpoints_of,
    executor_for,
    summary_of,
)

BLACK_ENDPOINTS = endpoints_of("BLACK_BOX")


def item(ref: str, rk: str, cf: str, cwe: int | None, m: str, p: str, s: int) -> dict[str, Any]:
    return {"t": "F", "r": ref, "pl": int(ref.split("-")[0]), "rk": rk, "cf": cf, "cwe": cwe,
            "m": m, "p": p, "s": s}  # fmt: skip


# BLACK_BOX: 8 endpoints (4 закрытых — 401), 3 находки.
BLACK_FINDINGS = [
    item("10020-1", "MEDIUM", "MEDIUM", 1021, "GET", "/", 200),
    item("10021", "LOW", "MEDIUM", 693, "GET", "/about", 200),
    item("10038-1", "MEDIUM", "HIGH", 693, "GET", "/account", 401),
]
# GRAY_BOX: 12 наблюдений, 11 уникальных; общие с BLACK_BOX: 10020-1 на / (без изменений),
# 10038-1 на GET /account (MEDIUM/HIGH → варианты 200 и 401, LOW на 200); новая 10202.
GRAY_FINDINGS = [
    item("10020-1", "MEDIUM", "MEDIUM", 1021, "GET", "/", 200),
    item("10038-1", "MEDIUM", "HIGH", 693, "GET", "/account", 401),
    item("10038-1", "LOW", "HIGH", 693, "GET", "/account", 200),
    item("10202", "INFO", "LOW", 352, "GET", "/login", 200),
]


@dataclass
class Lab:
    client: TestClient
    runner: AnalysisRunner
    db_url: str
    target_id: str

    def run(self, mode: str, findings: list[dict[str, Any]], target_id: str | None = None) -> str:
        endpoints = GRAY_ENDPOINTS if mode == "GRAY_BOX" else BLACK_ENDPOINTS
        self.runner.items = [*endpoints, *findings]
        self.runner.summary = summary_of(self.runner.items, self.runner.per_page)
        audit_id: str = new_audit(self.client, target_id or self.target_id, mode)["id"]
        assert self.client.post(f"/v1/audits/{audit_id}/start").status_code == 202
        runner: AuditRunner = self.client.app.state.audit_service.runner  # type: ignore[attr-defined]
        assert runner.wait_idle(30)  # T-020: запас под нагрузкой (возврат сразу по завершении)
        assert self.client.get(f"/v1/audits/{audit_id}").json()["status"] == "COMPLETED"
        return audit_id

    def compare(self, baseline: str, candidate: str, status: int = 201) -> Any:
        r = self.client.post(
            "/v1/comparisons",
            json={"baseline_audit_id": baseline, "candidate_audit_id": candidate},
        )
        assert r.status_code == status, r.text
        return r.json()

    def get(self, url: str, status: int = 200) -> Any:
        r = self.client.get(url)
        assert r.status_code == status, r.text
        return r.json()

    def factory(self) -> sessionmaker[Session]:
        return make_session_factory(make_engine(self.db_url))


@pytest.fixture
def lab(db_url: str) -> Iterator[Lab]:
    runner = AnalysisRunner(per_page=4)
    client = TestClient(build_app(db_url, executor_for(runner)), base_url=BASE_URL)
    client.__enter__()
    yield Lab(client, runner, db_url, new_target(client)["id"])
    client.__exit__(None, None, None)


@pytest.fixture
def pair(lab: Lab) -> Iterator[tuple[str, str]]:
    black, gray = lab.run("BLACK_BOX", BLACK_FINDINGS), lab.run("GRAY_BOX", GRAY_FINDINGS)
    lab.runner.down = True  # дальше лаборатория недоступна: сравнение её не вызывает
    runs = lab.runner.runs
    yield black, gray
    assert lab.runner.runs == runs


# --- создание и чтение ----------------------------------------------------------------------------


def test_black_to_gray_comparison(lab: Lab, pair: tuple[str, str]) -> None:
    black, gray = pair
    out = lab.compare(black, gray)
    assert out["algorithm_version"] == "nulltrace-diff/1"
    assert (out["baseline"]["id"], out["baseline"]["mode"]) == (black, "BLACK_BOX")
    assert (out["candidate"]["id"], out["candidate"]["mode"]) == (gray, "GRAY_BOX")
    assert out["target_id"] == lab.target_id
    assert out["baseline"]["normalization_version"] == "nulltrace-norm/1"
    e = out["endpoints"]
    assert (e["baseline_observations"], e["candidate_observations"]) == (8, 12)
    assert e["unique"] == {
        "baseline_count": 8,
        "candidate_count": 11,
        "baseline_only_count": 0,
        "candidate_only_count": 3,
        "common_count": 8,
        "union_count": 11,
        "jaccard_similarity": 0.727273,  # 8/11
        "relative_change": 0.375,  # 3/8
    }
    # 2xx: BLACK {/, /about, /services, /login}; GRAY — 8 из 11 (кроме POST /login, POST /logout).
    assert (e["success"]["baseline_count"], e["success"]["candidate_count"]) == (4, 9)
    assert e["common_statuses_changed"] == 4  # закрытые маршруты: 401 → 200 (+401 у /account)
    f = out["findings"]
    assert f["findings"] == {
        "baseline_count": 3,
        "candidate_count": 3,
        "baseline_only_count": 1,  # 10021 на /about
        "candidate_only_count": 1,  # 10202 на /login
        "common_count": 2,
        "union_count": 4,
        "jaccard_similarity": 0.5,
        "relative_change": 0.0,
    }
    assert f["common_changed"] == 1  # 10038-1 на GET /account: появился вариант 200
    assert f["severity_changes"] == []
    assert out["notice"]["code"] == "ABSENCE_IS_NOT_REMEDIATION"
    assert "не означает устранения" in out["notice"]["message"]
    for word in ("FIXED", "RESOLVED", "REMEDIATED", "устранено", "исправлено"):
        assert word not in lab.client.get(f"/v1/comparisons/{out['id']}").text

    # Чтение возвращает то же (детерминированно, при недоступной лаборатории).
    assert lab.get(f"/v1/comparisons/{out['id']}") == out


def test_repeated_create_returns_existing(lab: Lab, pair: tuple[str, str]) -> None:
    black, gray = pair
    first = lab.compare(black, gray)
    again = lab.compare(black, gray, status=200)
    assert again == first
    reverse = lab.compare(gray, black)  # направленная пара: другая запись
    assert reverse["id"] != first["id"]
    r = reverse["endpoints"]["unique"]
    assert (r["baseline_only_count"], r["candidate_only_count"], r["relative_change"]) == (
        3,
        0,
        -0.272727,  # (8 − 11)/11 = −3/11
    )
    assert r["jaccard_similarity"] == first["endpoints"]["unique"]["jaccard_similarity"]
    with lab.factory()() as s:
        assert s.scalar(select(func.count()).select_from(Comparison)) == 2


def test_concurrent_create_yields_single_record(lab: Lab, pair: tuple[str, str]) -> None:
    black, gray = pair
    service: ComparisonService = lab.client.app.state.comparison_service  # type: ignore[attr-defined]
    barrier = threading.Barrier(8)
    results: list[tuple[uuid.UUID, bool]] = []
    errors: list[BaseException] = []

    def worker() -> None:
        try:
            barrier.wait()
            record, created = service.create(uuid.UUID(black), uuid.UUID(gray))
            results.append((record.id, created))
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(10)
    assert errors == []
    assert len({rid for rid, _ in results}) == 1
    assert sum(created for _, created in results) == 1
    with lab.factory()() as s:
        assert s.scalar(select(func.count()).select_from(Comparison)) == 1


def test_list_pagination_and_filters(lab: Lab, pair: tuple[str, str]) -> None:
    black, gray = pair
    ids = [lab.compare(black, gray)["id"], lab.compare(gray, black)["id"]]
    page = lab.get("/v1/comparisons")
    assert page["total"] == 2
    assert {i["id"] for i in page["items"]} == set(ids)
    first = lab.get("/v1/comparisons?limit=1&offset=0")["items"]
    second = lab.get("/v1/comparisons?limit=1&offset=1")["items"]
    assert [i["id"] for i in first + second] == [i["id"] for i in page["items"]]
    assert lab.get(f"/v1/comparisons?audit_id={black}")["total"] == 2
    assert lab.get(f"/v1/comparisons?target_id={lab.target_id}")["total"] == 2
    assert lab.get(f"/v1/comparisons?target_id={uuid.uuid4()}")["total"] == 0
    assert lab.get(f"/v1/comparisons?audit_id={uuid.uuid4()}")["total"] == 0
    for bad in ("limit=0", "limit=201", "offset=-1", "audit_id=x"):
        lab.get(f"/v1/comparisons?{bad}", 422)


def test_endpoint_items_filters_and_pagination(lab: Lab, pair: tuple[str, str]) -> None:
    black, gray = pair
    cid = lab.compare(black, gray)["id"]
    url = f"/v1/comparisons/{cid}/endpoints"
    full = lab.get(f"{url}?limit=200")
    assert full["total"] == 11
    assert full["notice"]["code"] == "ABSENCE_IS_NOT_REMEDIATION"
    keys = [(i["path"], i["method"]) for i in full["items"]]
    assert keys == sorted(keys)  # стабильная сортировка: путь, метод
    new = lab.get(f"{url}?group=CANDIDATE_ONLY")["items"]
    assert {(i["method"], i["path"]) for i in new} == {
        ("POST", "/login"),
        ("GET", "/account/documents/doc-001"),
        ("POST", "/logout"),
    }
    assert all(i["baseline"] is None and i["candidate"] is not None for i in new)
    assert lab.get(f"{url}?group=BASELINE_ONLY")["total"] == 0
    assert lab.get(f"{url}?group=BASELINE_ONLY&group=CANDIDATE_ONLY")["total"] == 3
    changed = {i["path"]: i for i in lab.get(f"{url}?changed=true")["items"]}
    assert set(changed) == {"/account", "/account/profile", "/account/documents", "/account/stats"}
    account = changed["/account"]
    assert account["group"] == "COMMON"
    assert account["baseline"] == {
        "statuses": [401],
        "classes": ["ACCESS_DENIED"],
        "success": False,
        "access_denied": True,
    }
    assert account["candidate"]["statuses"] == [200, 401]
    assert (account["appeared_statuses"], account["disappeared_statuses"]) == ([200], [])
    profile = changed["/account/profile"]
    assert (profile["appeared_statuses"], profile["disappeared_statuses"]) == ([200], [401])
    assert lab.get(f"{url}?changed=false&group=COMMON")["total"] == 4
    pages = [lab.get(f"{url}?limit=4&offset={o}")["items"] for o in (0, 4, 8)]
    assert [i for p in pages for i in p] == full["items"]
    for bad in ("group=FIXED", "group=RESOLVED", "changed=maybe", "limit=500"):
        lab.get(f"{url}?{bad}", 422)


def test_finding_items_match_stored_audits(lab: Lab, pair: tuple[str, str]) -> None:
    black, gray = pair
    cid = lab.compare(black, gray)["id"]
    url = f"/v1/comparisons/{cid}/findings"
    full = lab.get(url)
    stored = {
        a: {f["fingerprint"]: f for f in lab.get(f"/v1/audits/{a}/findings")["items"]}
        for a in (black, gray)
    }
    by_group: dict[str, set[str]] = {}
    for i in full["items"]:
        by_group.setdefault(i["group"], set()).add(i["fingerprint"])
    assert by_group["BASELINE_ONLY"] == set(stored[black]) - set(stored[gray])
    assert by_group["CANDIDATE_ONLY"] == set(stored[gray]) - set(stored[black])
    assert by_group["COMMON"] == set(stored[black]) & set(stored[gray])
    for i in full["items"]:
        for side, audit in (("baseline", black), ("candidate", gray)):
            if i[side] is None:
                continue
            s = stored[audit][i["fingerprint"]]
            assert (i[side]["severity"], i[side]["confidence"], i[side]["cwe_id"]) == (
                s["severity"],
                s["confidence"],
                s["cwe_id"],
            )
            assert i[side]["observed_statuses"] == s["observed_statuses"]
            assert i[side]["occurrences"] == s["occurrences"]
            assert i[side]["attributes_consistent"] == s["attributes_consistent"]
    groups = [i["group"] for i in full["items"]]
    assert groups == sorted(groups, key=["BASELINE_ONLY", "CANDIDATE_ONLY", "COMMON"].index)

    changed = lab.get(f"{url}?changed=true")["items"]
    assert len(changed) == 1
    csp = changed[0]
    assert csp["rule_id"] == "10038-1"
    assert csp["changed_fields"] == [
        "observed_statuses",
        "occurrences",
        "attributes_consistent",
        "variants",
    ]
    assert csp["appeared_variants"] == [
        {"status_code": 200, "severity": "LOW", "confidence": "HIGH", "cwe_id": 693}
    ]
    assert csp["disappeared_variants"] == []
    # severity: находка подходит, если уровень совпадает хотя бы в одном аудите.
    assert {i["rule_id"] for i in lab.get(f"{url}?severity=INFO")["items"]} == {"10202"}
    assert lab.get(f"{url}?severity=MEDIUM")["total"] == 2
    assert lab.get(f"{url}?severity=HIGH")["total"] == 0
    assert lab.get(f"{url}?severity=LOW&group=BASELINE_ONLY")["total"] == 1
    assert lab.get(f"{url}?limit=1&offset=1")["items"] == full["items"][1:2]
    lab.get(f"{url}?severity=CRITICAL", 422)


# --- ошибки и совместимость -----------------------------------------------------------------------


def _error(body: Any) -> tuple[str, list[str]]:
    return body["error"]["code"], [d["type"] for d in body["error"].get("details") or []]


def test_missing_resources(lab: Lab, pair: tuple[str, str]) -> None:
    black, _ = pair
    assert _error(lab.compare(black, str(uuid.uuid4()), 404))[0] == "NOT_FOUND"
    assert _error(lab.compare(str(uuid.uuid4()), black, 404))[0] == "NOT_FOUND"
    for suffix in ("", "/endpoints", "/findings"):
        assert _error(lab.get(f"/v1/comparisons/{uuid.uuid4()}{suffix}", 404))[0] == "NOT_FOUND"
        lab.get(f"/v1/comparisons/not-a-uuid{suffix}", 422)


def test_same_audit_is_validation_error(lab: Lab, pair: tuple[str, str]) -> None:
    black, _ = pair
    assert _error(lab.compare(black, black, 422))[0] == "VALIDATION_ERROR"
    r = lab.client.post("/v1/comparisons", json={"baseline_audit_id": black})
    assert r.status_code == 422
    r = lab.client.post(
        "/v1/comparisons",
        json={"baseline_audit_id": black, "candidate_audit_id": black, "extra": 1},
    )
    assert r.status_code == 422


def test_incomplete_audit_is_rejected(lab: Lab, pair: tuple[str, str]) -> None:
    black, _ = pair
    queued = new_audit(lab.client, lab.target_id)["id"]
    assert _error(lab.compare(black, queued, 409)) == ("RESULTS_NOT_AVAILABLE", [])
    assert _error(lab.compare(queued, black, 409)) == ("RESULTS_NOT_AVAILABLE", [])


def test_different_targets_are_incompatible(lab: Lab) -> None:
    black = lab.run("BLACK_BOX", BLACK_FINDINGS)
    other = lab.run("BLACK_BOX", BLACK_FINDINGS, new_target(lab.client)["id"])
    assert _error(lab.compare(black, other, 409)) == ("AUDITS_INCOMPATIBLE", ["TARGET_MISMATCH"])


@pytest.mark.parametrize(
    ("values", "reason"),
    [
        ({"normalization_version": None}, "NORMALIZATION_VERSION_UNSUPPORTED"),
        ({"normalization_version": "nulltrace-norm/0"}, "NORMALIZATION_VERSION_UNSUPPORTED"),
        ({"engine_version": "zap/2.18.0 pscan/0.6.0 pscanrules/80.0.0"}, "ENGINE_VERSION_MISMATCH"),
        ({"scenario_version": "training-lab-v1/scenario-0"}, "SCENARIO_VERSION_MISMATCH"),
    ],
)
def test_version_mismatch_is_incompatible(
    lab: Lab, pair: tuple[str, str], values: dict[str, Any], reason: str
) -> None:
    black, gray = pair
    with lab.factory().begin() as s:
        s.execute(update(Audit).where(Audit.id == uuid.UUID(gray)).values(**values))
    assert _error(lab.compare(black, gray, 409)) == ("AUDITS_INCOMPATIBLE", [reason])
    with lab.factory()() as s:
        assert s.scalar(select(func.count()).select_from(Comparison)) == 0


def test_unknown_algorithm_version_is_not_recomputed(lab: Lab, pair: tuple[str, str]) -> None:
    black, gray = pair
    cid = lab.compare(black, gray)["id"]
    with lab.factory().begin() as s:
        s.execute(
            update(Comparison)
            .where(Comparison.id == uuid.UUID(cid))
            .values(algorithm_version="nulltrace-diff/0")
        )
    lab.client.app.state.comparison_service._cache.clear()  # type: ignore[attr-defined]
    for suffix in ("", "/endpoints", "/findings"):
        body = lab.get(f"/v1/comparisons/{cid}{suffix}", 409)
        assert _error(body)[0] == "COMPARISON_VERSION_UNSUPPORTED"
    # Список показывает запись с её версией, а повторное создание даёт запись текущей версии.
    assert lab.get("/v1/comparisons")["items"][0]["algorithm_version"] == "nulltrace-diff/0"
    assert lab.compare(black, gray)["algorithm_version"] == "nulltrace-diff/1"


def test_guards_still_apply(lab: Lab, pair: tuple[str, str]) -> None:
    black, gray = pair
    body = {"baseline_audit_id": black, "candidate_audit_id": gray}
    r = lab.client.post("/v1/comparisons", json=body, headers={"Origin": "http://evil.test"})
    assert r.status_code == 403
    r = lab.client.post("/v1/comparisons", json=body, headers={"Host": "evil.test"})
    assert r.status_code == 403
    r = lab.client.post(
        "/v1/comparisons",
        content=b'{"baseline_audit_id": "' + b"x" * 70_000 + b'"}',
        headers={"Content-Type": "application/json"},
    )
    assert r.status_code == 413
    r = lab.client.post("/v1/comparisons", json=body, headers={"Origin": TRUSTED_ORIGIN})
    assert r.status_code == 201


def test_no_secrets_or_audit_content_in_responses_and_logs(
    lab: Lab, pair: tuple[str, str], caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    black, gray = pair
    cid = lab.compare(black, gray)["id"]
    marker = "SECRET-MARKER-t017"
    bodies = [
        lab.client.get(f"/v1/comparisons/{cid}").text,
        lab.client.get(f"/v1/comparisons/{cid}/endpoints?limit=200").text,
        lab.client.get(f"/v1/comparisons/{cid}/findings?limit=200").text,
        lab.client.get(f"/v1/comparisons/{cid}/findings?group={marker}").text,
        lab.client.get(f"/v1/comparisons?audit_id={marker}").text,
        lab.client.post("/v1/comparisons", json={"baseline_audit_id": marker}).text,
    ]
    for body in bodies:
        assert marker not in body
        for raw in ("HTTP/1.", "Set-Cookie", "Authorization", "password", "<html", "127.0.0.1"):
            assert raw not in body
    # Журналы приложения (клиент тестов httpx сам печатает URL запроса — это не журнал backend).
    app_logs = [r.getMessage() for r in caplog.records if r.name.startswith("nulltrace")]
    assert app_logs and all(marker not in m for m in app_logs)


# --- хранение и миграция --------------------------------------------------------------------------


def test_sqlite_integrity_of_comparison(lab: Lab, pair: tuple[str, str]) -> None:
    black, gray = uuid.UUID(pair[0]), uuid.UUID(pair[1])
    lab.compare(str(black), str(gray))
    factory = lab.factory()
    for values in (
        {"baseline_audit_id": black, "candidate_audit_id": gray},  # дубликат пары и версии
        {"baseline_audit_id": black, "candidate_audit_id": black},  # CHECK distinct_audits
        {"baseline_audit_id": black, "candidate_audit_id": uuid.uuid4()},  # FK
    ):
        with factory() as s, pytest.raises(IntegrityError):
            s.add(Comparison(algorithm_version="nulltrace-diff/1", **values))
            s.commit()
    with factory() as s:
        s.add(
            Comparison(
                baseline_audit_id=black,
                candidate_audit_id=gray,
                algorithm_version="nulltrace-diff/2",
            )
        )
        s.commit()  # другая версия алгоритма — отдельная запись
        assert s.execute(text("PRAGMA foreign_keys")).scalar() == 1


def test_migration_0003_keeps_data(lab: Lab, pair: tuple[str, str]) -> None:
    black, gray = pair
    cid = lab.compare(black, gray)["id"]
    lab.client.__exit__(None, None, None)
    downgrade(lab.db_url, "0002")
    upgrade(lab.db_url)
    with lab.factory()() as s:
        assert s.get(Comparison, uuid.UUID(cid)) is not None
    lab.client.__enter__()
    lab.runner.down = True
    assert lab.get(f"/v1/comparisons/{cid}")["id"] == cid


# --- G1 (ревью PR #10): CWE NULL и числовой CWE через T-016, SQLite и REST API -------------------

G1_BLACK = [item("10038-1", "MEDIUM", "HIGH", 693, "GET", "/account", 401)]
G1_GRAY = [
    item("10038-1", "MEDIUM", "HIGH", None, "GET", "/account", 200),
    item("10038-1", "MEDIUM", "HIGH", 693, "GET", "/account", 200),
]
V693 = {"status_code": 200, "severity": "MEDIUM", "confidence": "HIGH", "cwe_id": 693}
VNULL = {"status_code": 200, "severity": "MEDIUM", "confidence": "HIGH", "cwe_id": None}
V401 = {"status_code": 401, "severity": "MEDIUM", "confidence": "HIGH", "cwe_id": 693}


def _single_finding(lab: Lab, cid: str) -> Any:
    page = lab.get(f"/v1/comparisons/{cid}/findings")
    assert page["total"] == 1
    return page["items"][0]


@pytest.mark.parametrize("gray_order", ["null-first", "numeric-first"])
def test_null_and_numeric_cwe_variants_end_to_end(lab: Lab, gray_order: str) -> None:
    gray_findings = G1_GRAY if gray_order == "null-first" else G1_GRAY[::-1]
    black = lab.run("BLACK_BOX", G1_BLACK)
    gray = lab.run("GRAY_BOX", gray_findings)
    gray2 = lab.run("GRAY_BOX", gray_findings[::-1])
    lab.runner.down = True

    # Нормализация T-016 сохранила оба варианта (одинаковые код, severity и confidence).
    stored = lab.get(f"/v1/audits/{gray}/findings")["items"][0]
    assert (stored["occurrences"], stored["attributes_consistent"]) == (2, False)

    # BLACK → GRAY: оба варианта появляются в candidate; вариант 401 исчезает.
    f = _single_finding(lab, lab.compare(black, gray)["id"])
    assert f["group"] == "COMMON"
    assert f["candidate"]["variants"] == [V693, VNULL]
    assert f["baseline"]["variants"] == [V401]
    assert f["appeared_variants"] == [V693, VNULL]
    assert f["disappeared_variants"] == [V401]

    # Перестановка ролей: оба варианта исчезают из candidate.
    r = _single_finding(lab, lab.compare(gray, black)["id"])
    assert (r["appeared_variants"], r["disappeared_variants"]) == ([V401], [V693, VNULL])
    assert r["baseline"]["variants"] == [V693, VNULL]

    # Неизменившаяся общая находка (повторный GRAY_BOX, другой порядок входа).
    u = _single_finding(lab, lab.compare(gray, gray2)["id"])
    assert (u["changed_fields"], u["appeared_variants"], u["disappeared_variants"]) == ([], [], [])
    assert u["baseline"]["variants"] == u["candidate"]["variants"] == [V693, VNULL]
