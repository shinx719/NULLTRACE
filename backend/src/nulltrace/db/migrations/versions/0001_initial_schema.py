"""initial schema (T-012)

Даты хранятся как DATETIME без часового пояса и всегда означают UTC (см. nulltrace.db.types.UTCDateTime).
Миграция не импортирует код приложения, чтобы оставаться неизменной при его развитии.

Revision ID: 0001
Revises:
Create Date: 2026-12-02
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0001"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "target",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column("lab_profile_id", sa.String(length=64), nullable=False),
        sa.Column("enabled", sa.Boolean(), server_default=sa.text("1"), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.CheckConstraint(
            "length(lab_profile_id) BETWEEN 1 AND 64 AND substr(lab_profile_id, 1, 1) GLOB '[a-z0-9]' AND lab_profile_id NOT GLOB '*[^a-z0-9_-]*'",
            name=op.f("ck_target_lab_profile_id_format"),
        ),
        sa.CheckConstraint("length(name) BETWEEN 1 AND 200", name=op.f("ck_target_name_length")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_target")),
        sa.UniqueConstraint("name", name=op.f("uq_target_name")),
    )
    with op.batch_alter_table("target", schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f("ix_target_lab_profile_id"), ["lab_profile_id"], unique=False
        )

    op.create_table(
        "audit",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("target_id", sa.Uuid(), nullable=False),
        sa.Column(
            "mode",
            sa.Enum(
                "BLACK_BOX", "GRAY_BOX", name="mode", native_enum=False, create_constraint=True
            ),
            nullable=False,
        ),
        sa.Column(
            "status",
            sa.Enum(
                "QUEUED",
                "RUNNING",
                "COMPLETED",
                "FAILED",
                "CANCELLED",
                name="status",
                native_enum=False,
                create_constraint=True,
            ),
            nullable=False,
        ),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("started_at", sa.DateTime(), nullable=True),
        sa.Column("finished_at", sa.DateTime(), nullable=True),
        sa.Column("engine_version", sa.String(length=64), nullable=True),
        sa.Column("scenario_version", sa.String(length=64), nullable=True),
        sa.Column("error_code", sa.String(length=64), nullable=True),
        sa.CheckConstraint(
            "(status = 'QUEUED' AND started_at IS NULL AND finished_at IS NULL) OR (status = 'RUNNING' AND started_at IS NOT NULL AND finished_at IS NULL) OR (status = 'COMPLETED' AND started_at IS NOT NULL AND finished_at IS NOT NULL) OR (status IN ('FAILED', 'CANCELLED') AND finished_at IS NOT NULL)",
            name=op.f("ck_audit_status_timestamps"),
        ),
        sa.CheckConstraint(
            "error_code IS NULL OR (length(error_code) BETWEEN 1 AND 64 AND error_code GLOB '[A-Z]*' AND error_code NOT GLOB '*[^A-Z0-9_]*')",
            name=op.f("ck_audit_error_code_format"),
        ),
        sa.CheckConstraint(
            "engine_version IS NULL OR length(engine_version) BETWEEN 1 AND 64",
            name=op.f("ck_audit_engine_version_length"),
        ),
        sa.CheckConstraint(
            "finished_at IS NULL OR started_at IS NULL OR finished_at >= started_at",
            name=op.f("ck_audit_finished_after_started"),
        ),
        sa.CheckConstraint(
            "scenario_version IS NULL OR length(scenario_version) BETWEEN 1 AND 64",
            name=op.f("ck_audit_scenario_version_length"),
        ),
        sa.ForeignKeyConstraint(
            ["target_id"],
            ["target.id"],
            name=op.f("fk_audit_target_id_target"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_audit")),
    )
    with op.batch_alter_table("audit", schema=None) as batch_op:
        batch_op.create_index(
            "ix_audit_target_id_created_at", ["target_id", "created_at"], unique=False
        )
        batch_op.create_index(
            "uq_audit_single_running",
            ["status"],
            unique=True,
            sqlite_where=sa.text("status = 'RUNNING'"),
        )

    op.create_table(
        "comparison",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("baseline_audit_id", sa.Uuid(), nullable=False),
        sa.Column("candidate_audit_id", sa.Uuid(), nullable=False),
        sa.Column("algorithm_version", sa.String(length=32), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.CheckConstraint(
            "baseline_audit_id <> candidate_audit_id", name=op.f("ck_comparison_distinct_audits")
        ),
        sa.CheckConstraint(
            "length(algorithm_version) BETWEEN 1 AND 32",
            name=op.f("ck_comparison_algorithm_version_length"),
        ),
        sa.ForeignKeyConstraint(
            ["baseline_audit_id"],
            ["audit.id"],
            name=op.f("fk_comparison_baseline_audit_id_audit"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["candidate_audit_id"],
            ["audit.id"],
            name=op.f("fk_comparison_candidate_audit_id_audit"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_comparison")),
    )
    with op.batch_alter_table("comparison", schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f("ix_comparison_candidate_audit_id"), ["candidate_audit_id"], unique=False
        )
        batch_op.create_index(
            "ix_comparison_pair", ["baseline_audit_id", "candidate_audit_id"], unique=False
        )

    op.create_table(
        "endpoint",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("audit_id", sa.Uuid(), nullable=False),
        sa.Column(
            "method",
            sa.Enum(
                "GET",
                "HEAD",
                "POST",
                "PUT",
                "PATCH",
                "DELETE",
                "OPTIONS",
                "TRACE",
                "CONNECT",
                name="method",
                native_enum=False,
                create_constraint=True,
            ),
            nullable=False,
        ),
        sa.Column("path", sa.String(length=2048), nullable=False),
        sa.Column("status_code", sa.Integer(), nullable=False),
        sa.CheckConstraint(
            "length(path) BETWEEN 1 AND 2048 AND substr(path, 1, 1) = '/' AND instr(path, '?') = 0 AND instr(path, '#') = 0",
            name=op.f("ck_endpoint_path_format"),
        ),
        sa.CheckConstraint(
            "status_code BETWEEN 100 AND 599", name=op.f("ck_endpoint_status_code_range")
        ),
        sa.ForeignKeyConstraint(
            ["audit_id"], ["audit.id"], name=op.f("fk_endpoint_audit_id_audit"), ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_endpoint")),
        sa.UniqueConstraint("id", "audit_id", name=op.f("uq_endpoint_id_audit_id")),
    )
    with op.batch_alter_table("endpoint", schema=None) as batch_op:
        batch_op.create_index(
            "ix_endpoint_audit_id_method_path", ["audit_id", "method", "path"], unique=False
        )

    op.create_table(
        "finding",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("audit_id", sa.Uuid(), nullable=False),
        sa.Column("endpoint_id", sa.Uuid(), nullable=True),
        sa.Column("engine", sa.String(length=32), nullable=False),
        sa.Column("rule_id", sa.String(length=64), nullable=False),
        sa.Column("fingerprint", sa.String(length=128), nullable=False),
        sa.Column("title", sa.String(length=500), nullable=False),
        sa.Column(
            "severity",
            sa.Enum(
                "HIGH",
                "MEDIUM",
                "LOW",
                "INFO",
                "UNKNOWN",
                name="severity",
                native_enum=False,
                create_constraint=True,
            ),
            nullable=False,
        ),
        sa.Column(
            "confidence",
            sa.Enum(
                "CONFIRMED",
                "HIGH",
                "MEDIUM",
                "LOW",
                "UNKNOWN",
                name="confidence",
                native_enum=False,
                create_constraint=True,
            ),
            nullable=False,
        ),
        sa.Column("cwe_id", sa.Integer(), nullable=True),
        sa.Column("remediation", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.CheckConstraint("cwe_id IS NULL OR cwe_id > 0", name=op.f("ck_finding_cwe_id_positive")),
        sa.CheckConstraint(
            "length(engine) BETWEEN 1 AND 32", name=op.f("ck_finding_engine_length")
        ),
        sa.CheckConstraint(
            "length(fingerprint) BETWEEN 1 AND 128", name=op.f("ck_finding_fingerprint_length")
        ),
        sa.CheckConstraint(
            "length(rule_id) BETWEEN 1 AND 64", name=op.f("ck_finding_rule_id_length")
        ),
        sa.CheckConstraint("length(title) BETWEEN 1 AND 500", name=op.f("ck_finding_title_length")),
        sa.ForeignKeyConstraint(
            ["audit_id"], ["audit.id"], name=op.f("fk_finding_audit_id_audit"), ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["endpoint_id", "audit_id"],
            ["endpoint.id", "endpoint.audit_id"],
            name="fk_finding_endpoint_same_audit",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_finding")),
        sa.UniqueConstraint(
            "audit_id", "fingerprint", name=op.f("uq_finding_audit_id_fingerprint")
        ),
    )
    with op.batch_alter_table("finding", schema=None) as batch_op:
        batch_op.create_index("ix_finding_endpoint_id", ["endpoint_id"], unique=False)
        batch_op.create_index("ix_finding_fingerprint", ["fingerprint"], unique=False)


def downgrade() -> None:
    with op.batch_alter_table("finding", schema=None) as batch_op:
        batch_op.drop_index("ix_finding_fingerprint")
        batch_op.drop_index("ix_finding_endpoint_id")

    op.drop_table("finding")
    with op.batch_alter_table("endpoint", schema=None) as batch_op:
        batch_op.drop_index("ix_endpoint_audit_id_method_path")

    op.drop_table("endpoint")
    with op.batch_alter_table("comparison", schema=None) as batch_op:
        batch_op.drop_index("ix_comparison_pair")
        batch_op.drop_index(batch_op.f("ix_comparison_candidate_audit_id"))

    op.drop_table("comparison")
    with op.batch_alter_table("audit", schema=None) as batch_op:
        batch_op.drop_index("uq_audit_single_running", sqlite_where=sa.text("status = 'RUNNING'"))
        batch_op.drop_index("ix_audit_target_id_created_at")

    op.drop_table("audit")
    with op.batch_alter_table("target", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_target_lab_profile_id"))

    op.drop_table("target")
