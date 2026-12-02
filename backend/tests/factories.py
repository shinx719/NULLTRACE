"""Построители тестовых объектов с допустимыми значениями по умолчанию."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy.orm import Session

from nulltrace.db import (
    Audit,
    AuditMode,
    AuditStatus,
    Confidence,
    Endpoint,
    Finding,
    HttpMethod,
    Severity,
    Target,
)

T0 = datetime(2026, 12, 2, 10, 0, 0, tzinfo=UTC)


def add_target(session: Session, **kw: Any) -> Target:
    target = Target(
        name=kw.pop("name", f"target-{uuid.uuid4().hex[:8]}"),
        lab_profile_id=kw.pop("lab_profile_id", "juice-shop"),
        **kw,
    )
    session.add(target)
    session.flush()
    return target


def add_audit(session: Session, target: Target, **kw: Any) -> Audit:
    status = kw.pop("status", AuditStatus.QUEUED)
    defaults: dict[str, Any] = {}
    if status in (AuditStatus.RUNNING, AuditStatus.COMPLETED):
        defaults["started_at"] = T0
    if status in (AuditStatus.COMPLETED, AuditStatus.FAILED, AuditStatus.CANCELLED):
        defaults["finished_at"] = T0 + timedelta(minutes=5)
    defaults.update(kw)
    audit = Audit(
        target=target,
        mode=defaults.pop("mode", AuditMode.BLACK_BOX),
        status=status,
        **defaults,
    )
    session.add(audit)
    session.flush()
    return audit


def add_endpoint(session: Session, audit: Audit, **kw: Any) -> Endpoint:
    endpoint = Endpoint(
        audit=audit,
        method=kw.pop("method", HttpMethod.GET),
        path=kw.pop("path", "/rest/products"),
        status_code=kw.pop("status_code", 200),
        **kw,
    )
    session.add(endpoint)
    session.flush()
    return endpoint


def add_finding(session: Session, audit: Audit, **kw: Any) -> Finding:
    finding = Finding(
        audit=audit,
        engine=kw.pop("engine", "zap"),
        rule_id=kw.pop("rule_id", "10038"),
        fingerprint=kw.pop("fingerprint", uuid.uuid4().hex),
        title=kw.pop("title", "Content Security Policy Header Not Set"),
        severity=kw.pop("severity", Severity.MEDIUM),
        confidence=kw.pop("confidence", Confidence.HIGH),
        remediation=kw.pop("remediation", "Set a Content-Security-Policy header."),
        **kw,
    )
    session.add(finding)
    session.flush()
    return finding
