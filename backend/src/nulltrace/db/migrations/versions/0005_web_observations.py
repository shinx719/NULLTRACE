"""web observations: web_observation_snapshot, web_step_observation (T-029)

Только новые таблицы: существующие не изменяются и не пересоздаются, данные v0.1.0 не затрагиваются.

- `web_observation_snapshot` — проверенный снимок `nulltrace-obs/1` веб-аудита с digest;
- `web_step_observation` — ровно одно наблюдение на шаг `audit_plan_step`, связь с `endpoint`.

Миграция не импортирует код приложения.

Revision ID: 0005
Revises: 0004
Create Date: 2026-12-27
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0005"
down_revision: str | None = "0004"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "web_observation_snapshot",
        sa.Column("audit_id", sa.Uuid(), nullable=False),
        sa.Column("digest", sa.String(length=71), nullable=False),
        sa.Column("engine_version", sa.String(length=64), nullable=False),
        sa.Column("zap_version", sa.String(length=64), nullable=False),
        sa.Column("items", sa.Text(), nullable=False),
        sa.CheckConstraint(
            "length(digest) = 71 AND substr(digest, 1, 7) = 'sha256:'"
            " AND substr(digest, 8) NOT GLOB '*[^0-9a-f]*'",
            name=op.f("ck_web_observation_snapshot_digest_format"),
        ),
        sa.CheckConstraint(
            "length(engine_version) BETWEEN 1 AND 64",
            name=op.f("ck_web_observation_snapshot_engine_version_length"),
        ),
        sa.CheckConstraint(
            "length(zap_version) BETWEEN 1 AND 64",
            name=op.f("ck_web_observation_snapshot_zap_version_length"),
        ),
        sa.CheckConstraint(
            "length(items) >= 1", name=op.f("ck_web_observation_snapshot_items_not_empty")
        ),
        sa.ForeignKeyConstraint(
            ["audit_id"],
            ["audit_plan.audit_id"],
            name=op.f("fk_web_observation_snapshot_audit_id_audit_plan"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("audit_id", name=op.f("pk_web_observation_snapshot")),
    )
    op.create_table(
        "web_step_observation",
        sa.Column("audit_id", sa.Uuid(), nullable=False),
        sa.Column("ordinal", sa.Integer(), nullable=False),
        sa.Column("endpoint_id", sa.Uuid(), nullable=False),
        sa.Column(
            "redirect_scope",
            sa.Enum(
                "IN_SCOPE",
                "OUT_OF_SCOPE",
                "AMBIGUOUS",
                "NONE",
                name="redirect_scope",
                native_enum=False,
                create_constraint=True,
            ),
            nullable=True,
        ),
        sa.ForeignKeyConstraint(
            ["audit_id", "ordinal"],
            ["audit_plan_step.audit_id", "audit_plan_step.ordinal"],
            name="fk_web_step_observation_plan_step",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["endpoint_id", "audit_id"],
            ["endpoint.id", "endpoint.audit_id"],
            name="fk_web_step_observation_endpoint_same_audit",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("audit_id", "ordinal", name=op.f("pk_web_step_observation")),
    )
    op.create_index(
        "uq_web_step_observation_endpoint_id", "web_step_observation", ["endpoint_id"], unique=True
    )


def downgrade() -> None:
    # Понижение не удаляет результаты завершённых веб-аудитов: сначала — резервная копия.
    if op.get_bind().scalar(sa.text("SELECT count(*) FROM web_observation_snapshot")):
        raise RuntimeError("понижение 0005 невозможно: есть результаты веб-аудитов")
    op.drop_index("uq_web_step_observation_endpoint_id", table_name="web_step_observation")
    op.drop_table("web_step_observation")
    op.drop_table("web_observation_snapshot")
