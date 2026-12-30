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


class RedirectScope(enum.StrEnum):
    """Куда указывает `Location` ответа 3xx (T-028 ред. 4 §8.3); сам адрес не сохраняется."""

    IN_SCOPE = "IN_SCOPE"
    OUT_OF_SCOPE = "OUT_OF_SCOPE"
    AMBIGUOUS = "AMBIGUOUS"
    NONE = "NONE"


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


class TargetType(enum.StrEnum):
    """Тип цели (D-025): учебная лаборатория v0.1.0, собственный синтетический веб-стенд или внешний
    сайт по разрешению (T-036; аудит таких целей не реализован и не запускается)."""

    TRAINING_LAB = "TRAINING_LAB"
    WEB_APPLICATION = "WEB_APPLICATION"
    EXTERNAL_SITE = "EXTERNAL_SITE"


class StandTargetType(enum.StrEnum):
    """Типы цели в CHECK таблиц ревизий и профилей стендов: миграция 0007 их не пересоздаёт."""

    TRAINING_LAB = "TRAINING_LAB"
    WEB_APPLICATION = "WEB_APPLICATION"


class ScopeStatus(enum.StrEnum):
    """Состояние ревизии области (D-025): регистрация отделена от допуска (REQ-103)."""

    DRAFT = "DRAFT"
    APPROVED = "APPROVED"
    REVOKED = "REVOKED"


class AuthKind(enum.StrEnum):
    FORM_TEST_SESSION = "FORM_TEST_SESSION"


class PlanStepRole(enum.StrEnum):
    ROUTE = "ROUTE"
    AUTH_LOGIN = "AUTH_LOGIN"
    AUTH_VERIFY = "AUTH_VERIFY"
    AUTH_LOGOUT = "AUTH_LOGOUT"
    AUTH_POST_LOGOUT_VERIFY = "AUTH_POST_LOGOUT_VERIFY"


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
# Идентификаторы манифеста `web-stand/1` (stand_id, route_id, secret_slot):
# web/tools/stand_manifest.py.
MANIFEST_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
DIGEST_LEN = 71  # "sha256:" + 64 шестнадцатеричных символа в нижнем регистре
POLICY_VERSION_MAX = 32
MAX_SCOPE_ROUTES = 200  # на ревизию (D-025 §4.2); проверяется слоем сервиса (T-026)
ERROR_CODE_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")
VERSION_MAX = 64
NORMALIZATION_VERSION_MAX = 32
PATH_MAX = 2048


def _new_uuid() -> uuid.UUID:
    return uuid.uuid4()


def _manifest_id_check(column: str) -> str:
    """CHECK формата идентификатора манифеста: [a-z0-9][a-z0-9-]{0,31}."""
    return (
        f"length({column}) BETWEEN 1 AND 32"
        f" AND substr({column}, 1, 1) GLOB '[a-z0-9]'"
        f" AND {column} NOT GLOB '*[^a-z0-9-]*'"
    )


def _digest_check(column: str, *, nullable: bool = False) -> str:
    """CHECK формата digest: 'sha256:' и 64 символа [0-9a-f]."""
    body = (
        f"length({column}) = {DIGEST_LEN} AND substr({column}, 1, 7) = 'sha256:'"
        f" AND substr({column}, 8) NOT GLOB '*[^0-9a-f]*'"
    )
    return f"{column} IS NULL OR ({body})" if nullable else body


def _path_template_check(column: str) -> str:
    """Шаблон пути манифеста: начинается с '/', без query и фрагмента (значений параметров нет)."""
    return (
        f"length({column}) BETWEEN 1 AND {PATH_MAX} AND substr({column}, 1, 1) = '/'"
        f" AND instr({column}, '?') = 0 AND instr({column}, '#') = 0"
    )


class Target(Base):
    """Цель аудита (REQ-001, D-025).

    `TRAINING_LAB` — зарегистрированный учебный профиль лаборатории (как в v0.1.0): задан
    `lab_profile_id`, `stand_id` пуст. `WEB_APPLICATION` — собственный синтетический стенд по
    манифесту оператора: задан `stand_id`, `lab_profile_id` пуст. `EXTERNAL_SITE` (T-036) — задан
    только `site_id` манифеста `web-site/1`. Согласованность — CHECK в БД (миграции 0004 и 0007
    пересоздают таблицу: SQLite не меняет NOT NULL и CHECK существующего столбца).
    """

    __tablename__ = "target"
    __table_args__ = (
        UniqueConstraint("name"),
        # Цель составных FK: ревизии области и профили аутентификации — только для веб-целей.
        UniqueConstraint("id", "target_type"),
        CheckConstraint("length(name) BETWEEN 1 AND 200", name="name_length"),
        CheckConstraint(
            # Тот же формат, что LAB_PROFILE_ID_RE: первый символ [a-z0-9], далее [a-z0-9_-], до 64.
            "lab_profile_id IS NULL OR (length(lab_profile_id) BETWEEN 1 AND 64"
            " AND substr(lab_profile_id, 1, 1) GLOB '[a-z0-9]'"
            " AND lab_profile_id NOT GLOB '*[^a-z0-9_-]*')",
            name="lab_profile_id_format",
        ),
        CheckConstraint(
            f"stand_id IS NULL OR ({_manifest_id_check('stand_id')})", name="stand_id_format"
        ),
        CheckConstraint(
            f"site_id IS NULL OR ({_manifest_id_check('site_id')})", name="site_id_format"
        ),
        CheckConstraint(
            "(target_type = 'TRAINING_LAB' AND lab_profile_id IS NOT NULL AND stand_id IS NULL"
            " AND site_id IS NULL)"
            " OR (target_type = 'WEB_APPLICATION' AND stand_id IS NOT NULL"
            " AND lab_profile_id IS NULL AND site_id IS NULL)"
            " OR (target_type = 'EXTERNAL_SITE' AND site_id IS NOT NULL"
            " AND lab_profile_id IS NULL AND stand_id IS NULL)",
            name="target_type_consistency",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_new_uuid)
    name: Mapped[str] = mapped_column(String(200))
    target_type: Mapped[TargetType] = mapped_column(
        _enum(TargetType, "target_type"),
        default=TargetType.TRAINING_LAB,
        server_default=text("'TRAINING_LAB'"),
    )
    lab_profile_id: Mapped[str | None] = mapped_column(String(64), index=True)
    stand_id: Mapped[str | None] = mapped_column(String(32))
    site_id: Mapped[str | None] = mapped_column(String(32))
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, server_default=text("1"))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)

    audits: Mapped[list[Audit]] = relationship(back_populates="target")

    @validates("lab_profile_id")
    def _validate_lab_profile_id(self, _key: str, value: str | None) -> str | None:
        if value is not None and not LAB_PROFILE_ID_RE.fullmatch(value):
            raise ValueError("lab_profile_id: допустимы [a-z0-9_-], до 64 символов")
        return value

    @validates("stand_id", "site_id")
    def _validate_manifest_id(self, key: str, value: str | None) -> str | None:
        if value is not None and not MANIFEST_ID_RE.fullmatch(value):
            raise ValueError(f"{key}: допустимы [a-z0-9-], до 32 символов")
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
        # Цель составного FK из audit_plan: план относится к аудиту той же цели и того же режима.
        # Уникальный индекс, а не ограничение: миграция 0004 не пересоздаёт таблицу audit.
        Index("uq_audit_id_target_id_mode", "id", "target_id", "mode", unique=True),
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
    session_outcome: Mapped[WebSessionOutcome | None] = relationship(
        primaryjoin="Audit.id == foreign(WebSessionOutcome.audit_id)",
        lazy="joined",
        viewonly=True,
        uselist=False,
    )

    @property
    def session_state(self) -> SessionState | None:
        """Только завершённый GRAY_BOX веб-аудита (T-030); у нового объекта связи ещё нет."""
        outcome = self.__dict__.get("session_outcome")
        return outcome.session_state if isinstance(outcome, WebSessionOutcome) else None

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


class ScopePolicyRevision(Base):
    """Ревизия области веб-цели (D-025 §4.2): маршруты манифеста, декларация, допуск, отзыв.

    В БД: формат полей, согласованность статуса и отметок времени, не более одной `APPROVED` на
    цель (частичный уникальный индекс), только веб-цели (составной FK с `target_type`).
    Неизменяемость после `APPROVED` (кроме перехода в `REVOKED`) обеспечивает слой сервиса
    (T-026): триггеры в схеме не используются — восстановление отклоняет их (T-020).
    Декларация пользователя фиксируется как факт и не является доказательством (REQ-104).
    """

    __tablename__ = "scope_policy_revision"
    __table_args__ = (
        UniqueConstraint("target_id", "revision_no"),
        # Цель составных FK из audit_plan и scope_route.
        UniqueConstraint("id", "target_id"),
        ForeignKeyConstraint(
            ["target_id", "target_type"],
            ["target.id", "target.target_type"],
            name="fk_scope_policy_revision_web_target",
            ondelete="RESTRICT",
        ),
        CheckConstraint("target_type = 'WEB_APPLICATION'", name="web_target_only"),
        CheckConstraint(
            "typeof(revision_no) = 'integer' AND revision_no >= 1", name="revision_no_positive"
        ),
        CheckConstraint(_digest_check("manifest_digest"), name="manifest_digest_format"),
        CheckConstraint("declaration = 1", name="declaration_given"),
        CheckConstraint(
            "(status = 'DRAFT' AND approved_at IS NULL AND revoked_at IS NULL"
            " AND revocation_code IS NULL)"
            " OR (status = 'APPROVED' AND approved_at IS NOT NULL AND revoked_at IS NULL"
            " AND revocation_code IS NULL)"
            " OR (status = 'REVOKED' AND revoked_at IS NOT NULL AND revocation_code IS NOT NULL)",
            name="status_timestamps",
        ),
        CheckConstraint(
            "(approved_at IS NULL OR approved_at >= declared_at)"
            " AND (revoked_at IS NULL OR revoked_at >= coalesce(approved_at, declared_at))",
            name="timestamps_order",
        ),
        CheckConstraint(
            "revocation_code IS NULL OR (length(revocation_code) BETWEEN 1 AND 64"
            " AND revocation_code GLOB '[A-Z]*' AND revocation_code NOT GLOB '*[^A-Z0-9_]*')",
            name="revocation_code_format",
        ),
        # Не более одной утверждённой ревизии на цель.
        Index(
            "uq_scope_policy_revision_single_approved",
            "target_id",
            unique=True,
            sqlite_where=text("status = 'APPROVED'"),
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_new_uuid)
    target_id: Mapped[uuid.UUID] = mapped_column(Uuid)
    target_type: Mapped[StandTargetType] = mapped_column(
        _enum(StandTargetType, "target_type"), default=StandTargetType.WEB_APPLICATION
    )
    revision_no: Mapped[int] = mapped_column(Integer)
    manifest_digest: Mapped[str] = mapped_column(String(DIGEST_LEN))
    status: Mapped[ScopeStatus] = mapped_column(
        _enum(ScopeStatus, "scope_status"), default=ScopeStatus.DRAFT
    )
    declaration: Mapped[bool] = mapped_column(Boolean)
    declared_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    approved_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    revoked_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    revocation_code: Mapped[str | None] = mapped_column(String(64))

    # Маршруты ревизии — множество; порядок выдачи детерминирован (по route_id). Порядок шагов
    # плана и запроса допуска задаёт манифест (T-026).
    routes: Mapped[list[ScopeRoute]] = relationship(
        back_populates="revision",
        cascade="all, delete-orphan",
        passive_deletes=True,
        order_by="ScopeRoute.route_id",
    )


class ScopeRoute(Base):
    """Маршрут ревизии — ссылка на маршрут манифеста; значений параметров нет (REQ-105, REQ-114).

    Не более MAX_SCOPE_ROUTES на ревизию — проверка слоя сервиса (T-026).
    """

    __tablename__ = "scope_route"
    __table_args__ = (
        CheckConstraint(_manifest_id_check("route_id"), name="route_id_format"),
        CheckConstraint("method IN ('GET', 'HEAD')", name="read_only_method"),
        CheckConstraint(_path_template_check("path_template"), name="path_template_format"),
    )

    revision_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("scope_policy_revision.id", ondelete="CASCADE"), primary_key=True
    )
    route_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    method: Mapped[HttpMethod] = mapped_column(_enum(HttpMethod, "method"))
    path_template: Mapped[str] = mapped_column(String(PATH_MAX))

    revision: Mapped[ScopePolicyRevision] = relationship(back_populates="routes")


class AuthenticationProfile(Base):
    """Профиль аутентификации веб-цели: только имя слота секрета у исполнителя (REQ-112).

    Значений секретов, имён пользователей, cookie и токенов в БД нет.
    """

    __tablename__ = "authentication_profile"
    __table_args__ = (
        # Цель составного FK из audit_plan: профиль принадлежит той же цели, что и аудит.
        UniqueConstraint("id", "target_id"),
        ForeignKeyConstraint(
            ["target_id", "target_type"],
            ["target.id", "target.target_type"],
            name="fk_authentication_profile_web_target",
            ondelete="RESTRICT",
        ),
        CheckConstraint("target_type = 'WEB_APPLICATION'", name="web_target_only"),
        CheckConstraint(_digest_check("manifest_digest"), name="manifest_digest_format"),
        CheckConstraint(_manifest_id_check("auth_slot"), name="auth_slot_format"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_new_uuid)
    target_id: Mapped[uuid.UUID] = mapped_column(Uuid)
    target_type: Mapped[StandTargetType] = mapped_column(
        _enum(StandTargetType, "target_type"), default=StandTargetType.WEB_APPLICATION
    )
    manifest_digest: Mapped[str] = mapped_column(String(DIGEST_LEN))
    auth_kind: Mapped[AuthKind] = mapped_column(_enum(AuthKind, "auth_kind"))
    # Столбец `auth_slot`: имена столбцов БД не содержат «secret» (tests/test_storage.py v0.1.0).
    secret_slot: Mapped[str] = mapped_column("auth_slot", String(32))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)


class AuditPlan(Base):
    """Неизменяемый снимок плана веб-аудита (D-025 §4.2, REQ-115); 1:1 с аудитом.

    В БД: аудит, ревизия и профиль относятся к одной цели (составные FK), режим плана совпадает с
    режимом аудита; BLACK_BOX — без профиля и контекста аутентификации, GRAY_BOX — с ними. Ревизию
    нельзя удалить, пока на неё ссылается план (RESTRICT). Запрет изменения — слой сервиса (T-026).
    У аудитов `TRAINING_LAB` плана нет.
    """

    __tablename__ = "audit_plan"
    __table_args__ = (
        ForeignKeyConstraint(
            ["audit_id", "target_id", "mode"],
            ["audit.id", "audit.target_id", "audit.mode"],
            name="fk_audit_plan_audit_same_target_mode",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["revision_id", "target_id"],
            ["scope_policy_revision.id", "scope_policy_revision.target_id"],
            name="fk_audit_plan_revision_same_target",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["auth_profile_id", "target_id"],
            ["authentication_profile.id", "authentication_profile.target_id"],
            name="fk_audit_plan_auth_profile_same_target",
            ondelete="RESTRICT",
        ),
        CheckConstraint(_digest_check("manifest_digest"), name="manifest_digest_format"),
        CheckConstraint(_digest_check("plan_digest"), name="plan_digest_format"),
        CheckConstraint(_digest_check("route_set_digest"), name="route_set_digest_format"),
        CheckConstraint(
            _digest_check("auth_context_digest", nullable=True),
            name="auth_context_digest_format",
        ),
        CheckConstraint(
            f"length(policy_version) BETWEEN 1 AND {POLICY_VERSION_MAX}",
            name="policy_version_length",
        ),
        CheckConstraint(
            "(mode = 'BLACK_BOX' AND auth_profile_id IS NULL AND auth_context_digest IS NULL)"
            " OR (mode = 'GRAY_BOX' AND auth_profile_id IS NOT NULL"
            " AND auth_context_digest IS NOT NULL)",
            name="mode_auth_consistency",
        ),
        Index("ix_audit_plan_revision_id", "revision_id"),
        Index("ix_audit_plan_auth_profile_id", "auth_profile_id"),
    )

    audit_id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True)
    target_id: Mapped[uuid.UUID] = mapped_column(Uuid)
    mode: Mapped[AuditMode] = mapped_column(_enum(AuditMode, "mode"))
    revision_id: Mapped[uuid.UUID] = mapped_column(Uuid)
    auth_profile_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    manifest_digest: Mapped[str] = mapped_column(String(DIGEST_LEN))
    policy_version: Mapped[str] = mapped_column(String(POLICY_VERSION_MAX))
    plan_digest: Mapped[str] = mapped_column(String(DIGEST_LEN))
    route_set_digest: Mapped[str] = mapped_column(String(DIGEST_LEN))
    auth_context_digest: Mapped[str | None] = mapped_column(String(DIGEST_LEN))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)

    steps: Mapped[list[AuditPlanStep]] = relationship(
        back_populates="plan",
        cascade="all, delete-orphan",
        passive_deletes=True,
        order_by="AuditPlanStep.ordinal",
    )


class AuditPlanStep(Base):
    """Шаг плана: запланированное покрытие (маршрут манифеста или действие аутентификации).

    Только шаблоны путей, без значений параметров. `ROUTE` — GET/HEAD маршрута манифеста, без
    ожидаемого кода; `AUTH_*` — действие аутентификации манифеста (без `route_id`) с ожидаемым
    кодом ответа.
    """

    __tablename__ = "audit_plan_step"
    __table_args__ = (
        CheckConstraint("typeof(ordinal) = 'integer' AND ordinal >= 1", name="ordinal_positive"),
        CheckConstraint(
            f"route_id IS NULL OR ({_manifest_id_check('route_id')})", name="route_id_format"
        ),
        CheckConstraint(_path_template_check("path_template"), name="path_template_format"),
        CheckConstraint(
            "(role = 'ROUTE' AND route_id IS NOT NULL AND expected_status IS NULL"
            " AND method IN ('GET', 'HEAD'))"
            " OR (role <> 'ROUTE' AND route_id IS NULL AND expected_status IS NOT NULL"
            " AND typeof(expected_status) = 'integer' AND expected_status BETWEEN 100 AND 599"
            " AND method IN ('GET', 'HEAD', 'POST'))",
            name="role_consistency",
        ),
        # Маршрут манифеста входит в план не более одного раза.
        Index(
            "uq_audit_plan_step_route",
            "audit_id",
            "route_id",
            unique=True,
            sqlite_where=text("role = 'ROUTE'"),
        ),
    )

    audit_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("audit_plan.audit_id", ondelete="CASCADE"), primary_key=True
    )
    ordinal: Mapped[int] = mapped_column(Integer, primary_key=True)
    role: Mapped[PlanStepRole] = mapped_column(_enum(PlanStepRole, "role"))
    route_id: Mapped[str | None] = mapped_column(String(32))
    method: Mapped[HttpMethod] = mapped_column(_enum(HttpMethod, "method"))
    path_template: Mapped[str] = mapped_column(String(PATH_MAX))
    expected_status: Mapped[int | None] = mapped_column(Integer)

    plan: Mapped[AuditPlan] = relationship(back_populates="steps")


class WebObservationSnapshot(Base):
    """Проверенный снимок наблюдений веб-аудита (T-029); 1:1 с планом. Формат определяет режим
    аудита: BLACK_BOX — `nulltrace-obs/1`, GRAY_BOX — `nulltrace-obs/2` (T-030).

    Записывается в одной транзакции с переходом в COMPLETED. `items` — канонические элементы снимка
    через перевод строки: по ним `digest` пересчитывается при чтении. Только шаблоны маршрутов,
    `route_id`, коды и перечисления (REQ-114).
    """

    __tablename__ = "web_observation_snapshot"
    __table_args__ = (
        CheckConstraint(_digest_check("digest"), name="digest_format"),
        CheckConstraint(
            f"length(engine_version) BETWEEN 1 AND {VERSION_MAX}", name="engine_version_length"
        ),
        CheckConstraint(
            f"length(zap_version) BETWEEN 1 AND {VERSION_MAX}", name="zap_version_length"
        ),
        CheckConstraint("length(items) >= 1", name="items_not_empty"),
    )

    audit_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("audit_plan.audit_id", ondelete="CASCADE"), primary_key=True
    )
    digest: Mapped[str] = mapped_column(String(DIGEST_LEN))
    engine_version: Mapped[str] = mapped_column(String(VERSION_MAX))
    zap_version: Mapped[str] = mapped_column(String(VERSION_MAX))
    items: Mapped[str] = mapped_column(Text)


class SessionState(enum.StrEnum):
    """Тестовая сессия GRAY_BOX после конечного итога (T-030 §4)."""

    NOT_OPENED = "NOT_OPENED"  # доказано: запрос входа не отправлялся
    TERMINATED = "TERMINATED"
    NOT_TERMINATED = "NOT_TERMINATED"  # завершение сессии не доказано


class WebSessionOutcome(Base):
    """Состояние тестовой сессии GRAY_BOX (T-030); пишется в транзакции конечного итога аудита."""

    __tablename__ = "web_session_outcome"

    audit_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("audit_plan.audit_id", ondelete="CASCADE"), primary_key=True
    )
    session_state: Mapped[SessionState] = mapped_column(_enum(SessionState, "session_state"))


class WebStepObservation(Base):
    """Наблюдение шага плана (T-029): ровно одна строка на `AuditPlanStep` (первичный ключ и FK).

    Метод, шаблон и код — в `endpoint` того же аудита; у каждого шага — своя строка `endpoint`.
    """

    __tablename__ = "web_step_observation"
    __table_args__ = (
        ForeignKeyConstraint(
            ["audit_id", "ordinal"],
            ["audit_plan_step.audit_id", "audit_plan_step.ordinal"],
            name="fk_web_step_observation_plan_step",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["endpoint_id", "audit_id"],
            ["endpoint.id", "endpoint.audit_id"],
            name="fk_web_step_observation_endpoint_same_audit",
            ondelete="CASCADE",
        ),
        Index("uq_web_step_observation_endpoint_id", "endpoint_id", unique=True),
    )

    audit_id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True)
    ordinal: Mapped[int] = mapped_column(Integer, primary_key=True)
    endpoint_id: Mapped[uuid.UUID] = mapped_column(Uuid)
    redirect_scope: Mapped[RedirectScope | None] = mapped_column(
        _enum(RedirectScope, "redirect_scope")
    )


class SiteStatus(enum.StrEnum):
    """Ревизия внешнего сайта (T-036, архитектура v0.3.0 §3.3)."""

    DRAFT = "DRAFT"
    PERMITTED = "PERMITTED"  # разрешение проверено по форме, сроку и привязке; контроль — нет
    APPROVED = "APPROVED"  # проба контроля удалась; перехода в это состояние нет до T-038
    REVOKED = "REVOKED"
    EXPIRED = "EXPIRED"


class PermitBasis(enum.StrEnum):
    OWNER = "OWNER"
    WRITTEN_PERMISSION = "WRITTEN_PERMISSION"


class ControlOutcome(enum.StrEnum):
    """Исход пробы контроля (§3.2). Записывать его будет только T-038."""

    CONFIRMED = "CONFIRMED"
    MISSING = "MISSING"
    MISMATCH = "MISMATCH"
    REFUSED = "REFUSED"
    TLS_FAILED = "TLS_FAILED"
    UNAVAILABLE = "UNAVAILABLE"


class SitePermitRecord(Base):
    """Неизменяемый снимок разрешения `web-permit/1`, по которому допущена ревизия (T-036).

    Имён, адресов и текста документа нет — только SHA-256. Запись подтверждает, что **оператор
    заявил о разрешении**, а не его подлинность.
    """

    __tablename__ = "site_permit"
    __table_args__ = (
        UniqueConstraint("target_id", "permit_digest"),
        # Цель составного FK: ревизия допускается только разрешением на свой манифест.
        UniqueConstraint("id", "target_id", "manifest_digest"),
        ForeignKeyConstraint(
            ["target_id", "target_type"],
            ["target.id", "target.target_type"],
            name="fk_site_permit_site_target",
            ondelete="RESTRICT",
        ),
        CheckConstraint("target_type = 'EXTERNAL_SITE'", name="site_target_only"),
        CheckConstraint(_manifest_id_check("permit_id"), name="permit_id_format"),
        CheckConstraint(_digest_check("permit_digest"), name="permit_digest_format"),
        CheckConstraint(_digest_check("manifest_digest"), name="manifest_digest_format"),
        CheckConstraint(_digest_check("document_sha256"), name="document_sha256_format"),
        CheckConstraint("valid_until > valid_from", name="validity_order"),
        CheckConstraint("hosting_rules_ack = 1", name="hosting_rules_ack_given"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_new_uuid)
    target_id: Mapped[uuid.UUID] = mapped_column(Uuid)
    target_type: Mapped[TargetType] = mapped_column(
        _enum(TargetType, "target_type"), default=TargetType.EXTERNAL_SITE
    )
    permit_id: Mapped[str] = mapped_column(String(32))
    permit_digest: Mapped[str] = mapped_column(String(DIGEST_LEN))
    manifest_digest: Mapped[str] = mapped_column(String(DIGEST_LEN))
    basis: Mapped[PermitBasis] = mapped_column(_enum(PermitBasis, "basis"))
    document_sha256: Mapped[str] = mapped_column(String(DIGEST_LEN))
    valid_from: Mapped[datetime] = mapped_column(UTCDateTime)
    valid_until: Mapped[datetime] = mapped_column(UTCDateTime)
    utc_offset: Mapped[str] = mapped_column(String(6))
    hours_from: Mapped[str] = mapped_column(String(5))
    hours_to: Mapped[str] = mapped_column(String(5))
    hosting_rules_ack: Mapped[bool] = mapped_column(Boolean)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)


class SiteRevision(Base):
    """Ревизия внешнего сайта: манифест, все его маршруты и, после допуска, план с разрешением.

    Отдельно от `ScopePolicyRevision`: правила стендов не ослабляются общими условиями (§10).
    """

    __tablename__ = "site_revision"
    __table_args__ = (
        UniqueConstraint("target_id", "revision_no"),
        ForeignKeyConstraint(
            ["target_id", "target_type"],
            ["target.id", "target.target_type"],
            name="fk_site_revision_site_target",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["permit_ref", "target_id", "manifest_digest"],
            ["site_permit.id", "site_permit.target_id", "site_permit.manifest_digest"],
            name="fk_site_revision_permit_same_manifest",
            ondelete="RESTRICT",
        ),
        CheckConstraint("target_type = 'EXTERNAL_SITE'", name="site_target_only"),
        CheckConstraint(
            "typeof(revision_no) = 'integer' AND revision_no >= 1", name="revision_no_positive"
        ),
        CheckConstraint(
            "length(origin) BETWEEN 13 AND 265 AND substr(origin, 1, 8) = 'https://'"
            " AND substr(origin, -4) = '\\:443'"
            " AND substr(origin, 9, length(origin) - 12) NOT GLOB '*[^a-z0-9.-]*'",
            name="origin_format",
        ),
        CheckConstraint(_digest_check("manifest_digest"), name="manifest_digest_format"),
        CheckConstraint(_digest_check("route_set_digest"), name="route_set_digest_format"),
        CheckConstraint(_digest_check("plan_digest", nullable=True), name="plan_digest_format"),
        CheckConstraint("length(policy_version) BETWEEN 1 AND 32", name="policy_version_length"),
        CheckConstraint(
            "(permit_ref IS NULL) = (status = 'DRAFT')"
            " AND (plan_digest IS NULL) = (status = 'DRAFT')"
            " AND (permitted_at IS NULL) = (status = 'DRAFT')"
            " AND (status <> 'APPROVED' OR approved_at IS NOT NULL)"
            " AND (status NOT IN ('DRAFT', 'PERMITTED') OR approved_at IS NULL)"
            " AND (closed_at IS NOT NULL) = (status IN ('REVOKED', 'EXPIRED'))",
            name="status_consistency",
        ),
        # Не более одной действующей ревизии на цель.
        Index(
            "uq_site_revision_single_active",
            "target_id",
            unique=True,
            sqlite_where=text("status IN ('PERMITTED', 'APPROVED')"),
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_new_uuid)
    target_id: Mapped[uuid.UUID] = mapped_column(Uuid)
    target_type: Mapped[TargetType] = mapped_column(
        _enum(TargetType, "target_type"), default=TargetType.EXTERNAL_SITE
    )
    revision_no: Mapped[int] = mapped_column(Integer)
    origin: Mapped[str] = mapped_column(String(265))
    manifest_digest: Mapped[str] = mapped_column(String(DIGEST_LEN))
    policy_version: Mapped[str] = mapped_column(String(POLICY_VERSION_MAX))
    route_set_digest: Mapped[str] = mapped_column(String(DIGEST_LEN))
    status: Mapped[SiteStatus] = mapped_column(
        _enum(SiteStatus, "site_status"), default=SiteStatus.DRAFT
    )
    permit_ref: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    plan_digest: Mapped[str | None] = mapped_column(String(DIGEST_LEN))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    permitted_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    approved_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    closed_at: Mapped[datetime | None] = mapped_column(UTCDateTime)

    permit: Mapped[SitePermitRecord | None] = relationship(
        primaryjoin="foreign(SiteRevision.permit_ref) == SitePermitRecord.id",
        viewonly=True,
        lazy="joined",
    )
    control: Mapped[SiteControl] = relationship(lazy="joined")
    routes: Mapped[list[SiteRouteRecord]] = relationship(
        order_by="SiteRouteRecord.ordinal", lazy="selectin"
    )


class SiteRouteRecord(Base):
    """Маршрут ревизии в порядке плана: неизменяемый путь, только GET и HEAD."""

    __tablename__ = "site_route"
    __table_args__ = (
        UniqueConstraint("revision_id", "ordinal"),
        CheckConstraint(
            "typeof(ordinal) = 'integer' AND ordinal BETWEEN 1 AND 50", name="ordinal_range"
        ),
        CheckConstraint(_manifest_id_check("route_id"), name="route_id_format"),
        CheckConstraint("method IN ('GET', 'HEAD')", name="read_only_method"),
        CheckConstraint(
            "length(path) BETWEEN 1 AND 512 AND substr(path, 1, 1) = '/'"
            " AND path NOT GLOB '*[^A-Za-z0-9/._~-]*' AND instr(path, '//') = 0",
            name="path_format",
        ),
    )

    revision_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("site_revision.id", ondelete="RESTRICT"), primary_key=True
    )
    route_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    ordinal: Mapped[int] = mapped_column(Integer)
    method: Mapped[HttpMethod] = mapped_column(_enum(HttpMethod, "method"))
    path: Mapped[str] = mapped_column(String(512))
    expect_denied: Mapped[bool] = mapped_column(Boolean)


class SiteControl(Base):
    """Подтверждение контроля ревизии (§3.2): значение для файла контроля (не секрет) и исход пробы.

    До T-038 исход всегда пуст: пробы нет, а клиент записать его не может.
    """

    __tablename__ = "site_control"
    __table_args__ = (
        UniqueConstraint("control_value"),
        CheckConstraint(
            "length(control_value) = 64 AND control_value NOT GLOB '*[^0-9a-f]*'",
            name="control_value_format",
        ),
        CheckConstraint("(outcome IS NULL) = (checked_at IS NULL)", name="outcome_with_time"),
    )

    revision_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("site_revision.id", ondelete="RESTRICT"), primary_key=True
    )
    control_value: Mapped[str] = mapped_column(String(64))
    outcome: Mapped[ControlOutcome | None] = mapped_column(_enum(ControlOutcome, "outcome"))
    checked_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
