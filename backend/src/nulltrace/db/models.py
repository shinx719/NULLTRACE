"""Модели данных MVP (T-012, D-011).

Ограничения целостности объявлены на уровне БД (CHECK, UNIQUE, FK), а не только в Python:
данные защищены и при записи в обход ORM.

В моделях намеренно нет полей для сырых URL, учётных данных, cookie, заголовков
и HTTP-сообщений (REQ-040).
Endpoint хранит только метод и путь без query-строки и фрагмента (REQ-024).
"""

from __future__ import annotations

import enum
import re
import uuid
from datetime import datetime

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Enum,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    MetaData,
    String,
    Text,
    UniqueConstraint,
    Uuid,
    text,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship, validates

from nulltrace.db.types import UTCDateTime, utcnow

NAMING_CONVENTION = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_N_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_N_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


class Base(DeclarativeBase):
    metadata = MetaData(naming_convention=NAMING_CONVENTION)


class AuditMode(enum.StrEnum):
    BLACK_BOX = "BLACK_BOX"
    GRAY_BOX = "GRAY_BOX"


class AuditStatus(enum.StrEnum):
    QUEUED = "QUEUED"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"


class Severity(enum.StrEnum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"
    UNKNOWN = "UNKNOWN"


class Confidence(enum.StrEnum):
    """Достоверность находки. Набор значений — предложение T-012, вынесено на ревью (HANDOFF)."""

    CONFIRMED = "CONFIRMED"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    UNKNOWN = "UNKNOWN"


class HttpMethod(enum.StrEnum):
    GET = "GET"
    HEAD = "HEAD"
    POST = "POST"
    PUT = "PUT"
    PATCH = "PATCH"
    DELETE = "DELETE"
    OPTIONS = "OPTIONS"
    TRACE = "TRACE"
    CONNECT = "CONNECT"


def _enum(cls: type[enum.StrEnum], name: str) -> Enum:
    """Строковое перечисление с CHECK-ограничением в БД (SQLite не имеет нативных ENUM)."""
    return Enum(
        cls,
        name=name,
        native_enum=False,
        create_constraint=True,
        validate_strings=True,
        values_callable=lambda members: [m.value for m in members],
        length=max(len(m.value) for m in cls),
    )


LAB_PROFILE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
ERROR_CODE_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")
VERSION_MAX = 64
NORMALIZATION_VERSION_MAX = 32
PATH_MAX = 2048


def _new_uuid() -> uuid.UUID:
    return uuid.uuid4()


class Target(Base):
    """Цель аудита — только зарегистрированный учебный профиль лаборатории (REQ-001)."""

    __tablename__ = "target"
    __table_args__ = (
        UniqueConstraint("name"),
        CheckConstraint("length(name) BETWEEN 1 AND 200", name="name_length"),
        CheckConstraint(
            # Тот же формат, что LAB_PROFILE_ID_RE: первый символ [a-z0-9], далее [a-z0-9_-], до 64.
            "length(lab_profile_id) BETWEEN 1 AND 64"
            " AND substr(lab_profile_id, 1, 1) GLOB '[a-z0-9]'"
            " AND lab_profile_id NOT GLOB '*[^a-z0-9_-]*'",
            name="lab_profile_id_format",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_new_uuid)
    name: Mapped[str] = mapped_column(String(200))
    lab_profile_id: Mapped[str] = mapped_column(String(64), index=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, server_default=text("1"))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)

    audits: Mapped[list[Audit]] = relationship(back_populates="target")

    @validates("lab_profile_id")
    def _validate_lab_profile_id(self, _key: str, value: str) -> str:
        if not LAB_PROFILE_ID_RE.fullmatch(value):
            raise ValueError("lab_profile_id: допустимы [a-z0-9_-], до 64 символов")
        return value


class Audit(Base):
    __tablename__ = "audit"
    __table_args__ = (
        CheckConstraint(
            "finished_at IS NULL OR started_at IS NULL OR finished_at >= started_at",
            name="finished_after_started",
        ),
        # Согласованность статуса и отметок времени (предложение T-012, см. HANDOFF).
        CheckConstraint(
            "(status = 'QUEUED' AND started_at IS NULL AND finished_at IS NULL)"
            " OR (status = 'RUNNING' AND started_at IS NOT NULL AND finished_at IS NULL)"
            " OR (status = 'COMPLETED' AND started_at IS NOT NULL AND finished_at IS NOT NULL)"
            " OR (status IN ('FAILED', 'CANCELLED') AND finished_at IS NOT NULL)",
            name="status_timestamps",
        ),
        CheckConstraint(
            "error_code IS NULL OR (length(error_code) BETWEEN 1 AND 64"
            " AND error_code GLOB '[A-Z]*' AND error_code NOT GLOB '*[^A-Z0-9_]*')",
            name="error_code_format",
        ),
        CheckConstraint(
            f"engine_version IS NULL OR length(engine_version) BETWEEN 1 AND {VERSION_MAX}",
            name="engine_version_length",
        ),
        CheckConstraint(
            f"scenario_version IS NULL OR length(scenario_version) BETWEEN 1 AND {VERSION_MAX}",
            name="scenario_version_length",
        ),
        # T-016 (D-020): версия алгоритма нормализации; NULL — наблюдения сохранены до T-016.
        CheckConstraint(
            "normalization_version IS NULL OR length(normalization_version)"
            f" BETWEEN 1 AND {NORMALIZATION_VERSION_MAX}",
            name="normalization_version_length",
        ),
        # REQ-004: одновременно не более одного выполняющегося аудита.
        Index(
            "uq_audit_single_running",
            "status",
            unique=True,
            sqlite_where=text("status = 'RUNNING'"),
        ),
        Index("ix_audit_target_id_created_at", "target_id", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_new_uuid)
    target_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("target.id", ondelete="RESTRICT"))
    mode: Mapped[AuditMode] = mapped_column(_enum(AuditMode, "mode"))
    status: Mapped[AuditStatus] = mapped_column(
        _enum(AuditStatus, "status"), default=AuditStatus.QUEUED
    )
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    started_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    engine_version: Mapped[str | None] = mapped_column(String(VERSION_MAX))
    scenario_version: Mapped[str | None] = mapped_column(String(VERSION_MAX))
    error_code: Mapped[str | None] = mapped_column(String(64))
    normalization_version: Mapped[str | None] = mapped_column(String(NORMALIZATION_VERSION_MAX))

    target: Mapped[Target] = relationship(back_populates="audits")
    endpoints: Mapped[list[Endpoint]] = relationship(
        back_populates="audit", cascade="all, delete-orphan", passive_deletes=True
    )
    findings: Mapped[list[Finding]] = relationship(
        back_populates="audit", cascade="all, delete-orphan", passive_deletes=True
    )

    @validates("error_code")
    def _validate_error_code(self, _key: str, value: str | None) -> str | None:
        if value is not None and not ERROR_CODE_RE.fullmatch(value):
            raise ValueError("error_code: безопасный код вида UPPER_SNAKE_CASE, до 64 символов")
        return value


class Endpoint(Base):
    """Наблюдаемый endpoint: метод и путь без query-строки и фрагмента (REQ-024)."""

    __tablename__ = "endpoint"
    __table_args__ = (
        # Нужен как цель составного FK из finding (endpoint принадлежит тому же аудиту).
        UniqueConstraint("id", "audit_id"),
        CheckConstraint(
            f"length(path) BETWEEN 1 AND {PATH_MAX} AND substr(path, 1, 1) = '/'"
            " AND instr(path, '?') = 0 AND instr(path, '#') = 0",
            name="path_format",
        ),
        CheckConstraint("status_code BETWEEN 100 AND 599", name="status_code_range"),
        Index("ix_endpoint_audit_id_method_path", "audit_id", "method", "path"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_new_uuid)
    audit_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("audit.id", ondelete="CASCADE"))
    method: Mapped[HttpMethod] = mapped_column(_enum(HttpMethod, "method"))
    path: Mapped[str] = mapped_column(String(PATH_MAX))
    status_code: Mapped[int] = mapped_column(Integer)

    audit: Mapped[Audit] = relationship(back_populates="endpoints")

    @validates("path")
    def _validate_path(self, _key: str, value: str) -> str:
        if not value.startswith("/") or "?" in value or "#" in value or len(value) > PATH_MAX:
            raise ValueError("path: только путь, начинающийся с '/', без query и фрагмента")  # noqa: RUF001 - русский текст (кириллица намеренно)
        return value


class Finding(Base):
    __tablename__ = "finding"
    __table_args__ = (
        UniqueConstraint("audit_id", "fingerprint"),
        # Цель составного FK из finding_occurrence (наблюдение принадлежит тому же аудиту, T-016).
        # Уникальный индекс, а не ограничение: миграция 0002 не пересоздаёт таблицу finding.
        Index("uq_finding_id_audit_id", "id", "audit_id", unique=True),
        # Endpoint находки должен принадлежать тому же аудиту.
        # При endpoint_id = NULL ограничение не действует.
        ForeignKeyConstraint(
            ["endpoint_id", "audit_id"],
            ["endpoint.id", "endpoint.audit_id"],
            name="fk_finding_endpoint_same_audit",
            ondelete="RESTRICT",
        ),
        CheckConstraint("length(fingerprint) BETWEEN 1 AND 128", name="fingerprint_length"),
        CheckConstraint("length(engine) BETWEEN 1 AND 32", name="engine_length"),
        CheckConstraint("length(rule_id) BETWEEN 1 AND 64", name="rule_id_length"),
        CheckConstraint("length(title) BETWEEN 1 AND 500", name="title_length"),
        CheckConstraint("cwe_id IS NULL OR cwe_id > 0", name="cwe_id_positive"),
        Index("ix_finding_fingerprint", "fingerprint"),
        Index("ix_finding_endpoint_id", "endpoint_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_new_uuid)
    audit_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("audit.id", ondelete="CASCADE"))
    endpoint_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    engine: Mapped[str] = mapped_column(String(32))
    rule_id: Mapped[str] = mapped_column(String(64))
    fingerprint: Mapped[str] = mapped_column(String(128))
    title: Mapped[str] = mapped_column(String(500))
    severity: Mapped[Severity] = mapped_column(_enum(Severity, "severity"))
    confidence: Mapped[Confidence] = mapped_column(_enum(Confidence, "confidence"))
    cwe_id: Mapped[int | None] = mapped_column(Integer)
    remediation: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)

    audit: Mapped[Audit] = relationship(back_populates="findings")
    endpoint: Mapped[Endpoint | None] = relationship(
        foreign_keys=[endpoint_id],
        primaryjoin="Finding.endpoint_id == Endpoint.id",
        viewonly=True,
    )


class FindingOccurrence(Base):
    """Наблюдение логической находки на конкретном наблюдении endpoint (T-016, D-020).

    Одна строка на уникальный вариант (находка, наблюдение endpoint, severity, confidence, CWE):
    сохраняет коды ответа и расхождения атрибутов (ревью PR #9, F1). Атрибуты находки — атрибуты
    основного варианта. Уникальность — по `cwe_key = coalesce(cwe_id, 0)` (CHECK): NULL в SQLite не
    равен NULL, а CWE > 0 по CHECK, поэтому 0 не совпадает с реальным CWE. Отдельная колонка вместо
    индекса по выражению — чтобы схема сравнивалась с миграциями (Alembic не отражает такие
    индексы). Находка и endpoint принадлежат тому же аудиту (составные FK). Свободного текста и
    сырых данных нет.
    """

    __tablename__ = "finding_occurrence"
    __table_args__ = (
        ForeignKeyConstraint(
            ["finding_id", "audit_id"],
            ["finding.id", "finding.audit_id"],
            name="fk_finding_occurrence_finding_same_audit",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["endpoint_id", "audit_id"],
            ["endpoint.id", "endpoint.audit_id"],
            name="fk_finding_occurrence_endpoint_same_audit",
            ondelete="RESTRICT",
        ),
        CheckConstraint("cwe_id IS NULL OR cwe_id > 0", name="cwe_id_positive"),
        CheckConstraint("cwe_key = coalesce(cwe_id, 0)", name="cwe_key_matches"),
        Index("ix_finding_occurrence_audit_id", "audit_id"),
        Index("ix_finding_occurrence_endpoint_id", "endpoint_id"),
        Index(
            "uq_finding_occurrence_variant",
            "finding_id",
            "endpoint_id",
            "severity",
            "confidence",
            "cwe_key",
            unique=True,
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_new_uuid)
    audit_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("audit.id", ondelete="CASCADE"))
    finding_id: Mapped[uuid.UUID] = mapped_column(Uuid)
    endpoint_id: Mapped[uuid.UUID] = mapped_column(Uuid)
    severity: Mapped[Severity] = mapped_column(_enum(Severity, "severity"))
    confidence: Mapped[Confidence] = mapped_column(_enum(Confidence, "confidence"))
    cwe_id: Mapped[int | None] = mapped_column(Integer)
    cwe_key: Mapped[int] = mapped_column(Integer)  # coalesce(cwe_id, 0), ключ уникальности


class Comparison(Base):
    __tablename__ = "comparison"
    __table_args__ = (
        CheckConstraint("baseline_audit_id <> candidate_audit_id", name="distinct_audits"),
        CheckConstraint(
            "length(algorithm_version) BETWEEN 1 AND 32", name="algorithm_version_length"
        ),
        Index("ix_comparison_pair", "baseline_audit_id", "candidate_audit_id"),
        # Одна запись на направленную пару и версию алгоритма (T-017, миграция 0003).
        Index(
            "uq_comparison_pair_version",
            "baseline_audit_id",
            "candidate_audit_id",
            "algorithm_version",
            unique=True,
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_new_uuid)
    baseline_audit_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("audit.id", ondelete="RESTRICT")
    )
    candidate_audit_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("audit.id", ondelete="RESTRICT"), index=True
    )
    algorithm_version: Mapped[str] = mapped_column(String(32))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
