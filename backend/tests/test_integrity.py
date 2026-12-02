"""Ограничения целостности на уровне БД (REQ-004, REQ-010, REQ-023, REQ-024, REQ-042).

Часть проверок пишет напрямую через SQL, в обход ORM и его валидаторов: так видно, что
ограничение действует именно в базе данных.
"""

from __future__ import annotations

import uuid
from datetime import timedelta

import pytest
from sqlalchemy import Engine, text
from sqlalchemy.exc import IntegrityError, StatementError
from sqlalchemy.orm import Session, sessionmaker

from nulltrace.db import Audit, AuditStatus, Comparison, Endpoint, Finding, session_scope
from tests.factories import T0, add_audit, add_endpoint, add_finding, add_target

TS = "2026-12-02 10:00:00.000000"


def _hex() -> str:
    return uuid.uuid4().hex


def _raw_target(conn_session: Session) -> str:
    tid = _hex()
    conn_session.execute(
        text(
            "INSERT INTO target (id, name, lab_profile_id, enabled, created_at)"
            " VALUES (:id, :name, 'juice-shop', 1, :ts)"
        ),
        {"id": tid, "name": f"raw-{tid[:8]}", "ts": TS},
    )
    return tid


def _raw_audit(session: Session, target_id: str, **overrides: object) -> None:
    values: dict[str, object] = {
        "id": _hex(),
        "target_id": target_id,
        "mode": "BLACK_BOX",
        "status": "QUEUED",
        "created_at": TS,
        "started_at": None,
        "finished_at": None,
        "error_code": None,
    }
    values.update(overrides)
    session.execute(
        text(
            "INSERT INTO audit (id, target_id, mode, status, created_at, started_at, finished_at,"
            " error_code) VALUES (:id, :target_id, :mode, :status, :created_at, :started_at,"
            " :finished_at, :error_code)"
        ),
        values,
    )


# --- внешние ключи -----------------------------------------------------------------------------


def test_sqlite_foreign_keys_are_enabled(factory: sessionmaker[Session]) -> None:
    with session_scope(factory) as s:
        assert s.execute(text("PRAGMA foreign_keys")).scalar_one() == 1


def test_foreign_keys_enabled_on_every_new_connection(engine: Engine) -> None:
    for _ in range(3):
        with engine.connect() as conn:
            assert conn.execute(text("PRAGMA foreign_keys")).scalar_one() == 1
        engine.dispose()


def test_audit_with_unknown_target_is_rejected(factory: sessionmaker[Session]) -> None:
    with pytest.raises(IntegrityError, match="FOREIGN KEY"), session_scope(factory) as s:
        _raw_audit(s, target_id=_hex())


def test_target_with_audits_cannot_be_deleted(factory: sessionmaker[Session]) -> None:
    with session_scope(factory) as s:
        target_id = add_audit(s, add_target(s)).target_id
    with pytest.raises(IntegrityError, match="FOREIGN KEY"), session_scope(factory) as s:
        s.execute(text("DELETE FROM target WHERE id = :id"), {"id": target_id.hex})


def test_deleting_audit_cascades_to_endpoints_and_findings(factory: sessionmaker[Session]) -> None:
    with session_scope(factory) as s:
        audit = add_audit(s, add_target(s))
        endpoint = add_endpoint(s, audit)
        add_finding(s, audit, endpoint_id=endpoint.id)
        audit_id = audit.id
    with session_scope(factory) as s:
        s.execute(text("DELETE FROM audit WHERE id = :id"), {"id": audit_id.hex})
    with session_scope(factory) as s:
        assert s.query(Endpoint).count() == 0
        assert s.query(Finding).count() == 0


# --- Finding: уникальность fingerprint и принадлежность endpoint ---------------------------------


def test_duplicate_fingerprint_in_same_audit_is_rejected(factory: sessionmaker[Session]) -> None:
    with pytest.raises(IntegrityError, match="UNIQUE"), session_scope(factory) as s:
        audit = add_audit(s, add_target(s))
        add_finding(s, audit, fingerprint="fp-1")
        add_finding(s, audit, fingerprint="fp-1")


def test_same_fingerprint_in_different_audits_is_allowed(factory: sessionmaker[Session]) -> None:
    with session_scope(factory) as s:
        target = add_target(s)
        a1 = add_audit(s, target)
        a2 = add_audit(s, target)
        add_finding(s, a1, fingerprint="fp-1")
        add_finding(s, a2, fingerprint="fp-1")
    with session_scope(factory) as s:
        assert s.query(Finding).filter_by(fingerprint="fp-1").count() == 2


def test_finding_endpoint_must_belong_to_same_audit(factory: sessionmaker[Session]) -> None:
    with pytest.raises(IntegrityError, match="FOREIGN KEY"), session_scope(factory) as s:
        target = add_target(s)
        a1 = add_audit(s, target)
        a2 = add_audit(s, target)
        foreign_endpoint = add_endpoint(s, a2)
        add_finding(s, a1, endpoint_id=foreign_endpoint.id)


def test_finding_without_endpoint_is_allowed(factory: sessionmaker[Session]) -> None:
    with session_scope(factory) as s:
        add_finding(s, add_audit(s, add_target(s)), endpoint_id=None)


@pytest.mark.parametrize("column", ["severity", "confidence"])
def test_finding_enum_columns_checked_in_db(factory: sessionmaker[Session], column: str) -> None:
    with session_scope(factory) as s:
        finding_id = add_finding(s, add_audit(s, add_target(s))).id
    with pytest.raises(IntegrityError, match="CHECK"), session_scope(factory) as s:
        s.execute(
            text(f"UPDATE finding SET {column} = 'CRITICAL' WHERE id = :id"),  # noqa: S608
            {"id": finding_id.hex},
        )


def test_cwe_id_must_be_positive(factory: sessionmaker[Session]) -> None:
    with pytest.raises(IntegrityError, match="CHECK"), session_scope(factory) as s:
        add_finding(s, add_audit(s, add_target(s)), cwe_id=0)


# --- Audit: режимы, статусы, согласованность, один RUNNING ---------------------------------------


@pytest.mark.parametrize(
    ("column", "value"), [("mode", "WHITE_BOX"), ("status", "PAUSED"), ("mode", "black_box")]
)
def test_invalid_mode_or_status_rejected_by_db(
    factory: sessionmaker[Session], column: str, value: str
) -> None:
    with pytest.raises(IntegrityError, match="CHECK"), session_scope(factory) as s:
        _raw_audit(s, _raw_target(s), **{column: value})


def test_invalid_mode_rejected_by_orm(factory: sessionmaker[Session]) -> None:
    with pytest.raises(StatementError), session_scope(factory) as s:
        target = add_target(s)
        s.add(Audit(target=target, mode="WHITE_BOX"))
        s.flush()


def test_only_one_running_audit(factory: sessionmaker[Session]) -> None:
    with session_scope(factory) as s:
        target = add_target(s)
        add_audit(s, target, status=AuditStatus.RUNNING)
        add_audit(s, target, status=AuditStatus.QUEUED)
        add_audit(s, target, status=AuditStatus.COMPLETED)
    with pytest.raises(IntegrityError, match="UNIQUE"), session_scope(factory) as s:
        add_audit(s, add_target(s), status=AuditStatus.RUNNING)


def test_running_audit_requires_started_at(factory: sessionmaker[Session]) -> None:
    with pytest.raises(IntegrityError, match="CHECK"), session_scope(factory) as s:
        _raw_audit(s, _raw_target(s), status="RUNNING")


def test_finished_before_started_is_rejected(factory: sessionmaker[Session]) -> None:
    with pytest.raises(IntegrityError, match="CHECK"), session_scope(factory) as s:
        add_audit(
            s,
            add_target(s),
            status=AuditStatus.COMPLETED,
            started_at=T0,
            finished_at=T0 - timedelta(seconds=1),
        )


@pytest.mark.parametrize(
    "code", ["Traceback (most recent call last)", "lower_case", "1STARTS_WITH_DIGIT", "A" * 65]
)
def test_error_code_must_be_safe_code(factory: sessionmaker[Session], code: str) -> None:
    with pytest.raises(IntegrityError, match="CHECK"), session_scope(factory) as s:
        _raw_audit(s, _raw_target(s), status="FAILED", finished_at=TS, error_code=code)
    with pytest.raises(ValueError, match="error_code"):
        Audit(error_code=code)


def test_safe_error_code_is_accepted(factory: sessionmaker[Session]) -> None:
    with session_scope(factory) as s:
        add_audit(s, add_target(s), status=AuditStatus.FAILED, error_code="ENGINE_TIMEOUT")


# --- Target --------------------------------------------------------------------------------------


@pytest.mark.parametrize("profile", ["Juice-Shop", "../etc", "http://example.com", ""])
def test_lab_profile_id_format(factory: sessionmaker[Session], profile: str) -> None:
    with pytest.raises(IntegrityError, match="CHECK"), session_scope(factory) as s:
        s.execute(
            text(
                "INSERT INTO target (id, name, lab_profile_id, enabled, created_at)"
                " VALUES (:id, 'x', :p, 1, :ts)"
            ),
            {"id": _hex(), "p": profile, "ts": TS},
        )


def test_target_name_is_unique(factory: sessionmaker[Session]) -> None:
    with pytest.raises(IntegrityError, match="UNIQUE"), session_scope(factory) as s:
        add_target(s, name="lab")
        add_target(s, name="lab")


# --- Endpoint ------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "path", ["/login?user=admin", "/page#section", "relative/path", "http://lab/x", ""]
)
def test_endpoint_path_without_query_or_fragment(factory: sessionmaker[Session], path: str) -> None:
    with session_scope(factory) as s:
        audit_id = add_audit(s, add_target(s)).id
    with pytest.raises(IntegrityError, match="CHECK"), session_scope(factory) as s:
        s.execute(
            text(
                "INSERT INTO endpoint (id, audit_id, method, path, status_code)"
                " VALUES (:id, :a, 'GET', :p, 200)"
            ),
            {"id": _hex(), "a": audit_id.hex, "p": path},
        )
    with pytest.raises(ValueError, match="path"):
        Endpoint(path=path)


@pytest.mark.parametrize("status_code", [99, 600])
def test_endpoint_status_code_range(factory: sessionmaker[Session], status_code: int) -> None:
    with pytest.raises(IntegrityError, match="CHECK"), session_scope(factory) as s:
        add_endpoint(s, add_audit(s, add_target(s)), status_code=status_code)


def test_endpoint_method_checked_in_db(factory: sessionmaker[Session]) -> None:
    with session_scope(factory) as s:
        audit_id = add_audit(s, add_target(s)).id
    with pytest.raises(IntegrityError, match="CHECK"), session_scope(factory) as s:
        s.execute(
            text(
                "INSERT INTO endpoint (id, audit_id, method, path, status_code)"
                " VALUES (:id, :a, 'get', '/', 200)"
            ),
            {"id": _hex(), "a": audit_id.hex},
        )


# --- Comparison ----------------------------------------------------------------------------------


def test_comparison_requires_two_distinct_existing_audits(factory: sessionmaker[Session]) -> None:
    with session_scope(factory) as s:
        target = add_target(s)
        a1 = add_audit(s, target, status=AuditStatus.COMPLETED)
        a2 = add_audit(s, target, status=AuditStatus.COMPLETED)
        s.add(Comparison(baseline_audit_id=a1.id, candidate_audit_id=a2.id, algorithm_version="1"))
    with pytest.raises(IntegrityError, match="CHECK"), session_scope(factory) as s:
        s.add(Comparison(baseline_audit_id=a1.id, candidate_audit_id=a1.id, algorithm_version="1"))
    with pytest.raises(IntegrityError, match="FOREIGN KEY"), session_scope(factory) as s:
        s.add(
            Comparison(
                baseline_audit_id=a1.id, candidate_audit_id=uuid.uuid4(), algorithm_version="1"
            )
        )
