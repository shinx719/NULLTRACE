"""normalization: finding_occurrence, audit.normalization_version (T-016, D-020)

Изменения только добавляют объекты и не пересоздают существующие таблицы (при `PRAGMA
foreign_keys = ON` пересоздание `audit` каскадно удалило бы наблюдения):

- `audit.normalization_version` — nullable-колонка с CHECK (ADD COLUMN). Для аудитов, завершённых
  до T-016, остаётся NULL: завершённые аудиты задним числом не изменяются;
- уникальный индекс `finding(id, audit_id)` — цель составного FK;
- таблица `finding_occurrence` — наблюдения логической находки по наблюдениям endpoint.

Миграция не импортирует код приложения.

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-03
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0002"
down_revision: str | None = "0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "audit",
        sa.Column(
            "normalization_version",
            sa.String(length=32),
            sa.CheckConstraint(
                "normalization_version IS NULL OR length(normalization_version) BETWEEN 1 AND 32",
                name=op.f("ck_audit_normalization_version_length"),
            ),
            nullable=True,
        ),
    )
    op.create_index("uq_finding_id_audit_id", "finding", ["id", "audit_id"], unique=True)
    op.create_table(
        "finding_occurrence",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("audit_id", sa.Uuid(), nullable=False),
        sa.Column("finding_id", sa.Uuid(), nullable=False),
        sa.Column("endpoint_id", sa.Uuid(), nullable=False),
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
        sa.Column("cwe_key", sa.Integer(), nullable=False),
        sa.CheckConstraint(
            "cwe_id IS NULL OR cwe_id > 0", name=op.f("ck_finding_occurrence_cwe_id_positive")
        ),
        sa.CheckConstraint(
            "cwe_key = coalesce(cwe_id, 0)", name=op.f("ck_finding_occurrence_cwe_key_matches")
        ),
        sa.ForeignKeyConstraint(
            ["audit_id"],
            ["audit.id"],
            name="fk_finding_occurrence_audit_id_audit",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["finding_id", "audit_id"],
            ["finding.id", "finding.audit_id"],
            name="fk_finding_occurrence_finding_same_audit",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["endpoint_id", "audit_id"],
            ["endpoint.id", "endpoint.audit_id"],
            name="fk_finding_occurrence_endpoint_same_audit",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_finding_occurrence"),
    )
    # Уникальный вариант наблюдения (ревью PR #9, F1): cwe_key = coalesce(cwe_id, 0), CWE > 0 по CHECK.
    op.create_index(
        "uq_finding_occurrence_variant",
        "finding_occurrence",
        ["finding_id", "endpoint_id", "severity", "confidence", "cwe_key"],
        unique=True,
    )
    op.create_index("ix_finding_occurrence_audit_id", "finding_occurrence", ["audit_id"])
    op.create_index("ix_finding_occurrence_endpoint_id", "finding_occurrence", ["endpoint_id"])


def downgrade() -> None:
    op.drop_index("uq_finding_occurrence_variant", table_name="finding_occurrence")
    op.drop_index("ix_finding_occurrence_endpoint_id", table_name="finding_occurrence")
    op.drop_index("ix_finding_occurrence_audit_id", table_name="finding_occurrence")
    op.drop_table("finding_occurrence")
    op.drop_index("uq_finding_id_audit_id", table_name="finding")
    op.drop_column("audit", "normalization_version")
