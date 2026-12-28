"""web session outcome: web_session_outcome (T-030)

Только новая таблица: существующие не изменяются и не пересоздаются.

`web_session_outcome` — состояние тестовой сессии GRAY_BOX после конечного итога аудита, в том числе
`FAILED` и `CANCELLED`, у которых наблюдений нет.

Миграция не импортирует код приложения.

Revision ID: 0006
Revises: 0005
Create Date: 2026-12-27
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0006"
down_revision: str | None = "0005"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "web_session_outcome",
        sa.Column("audit_id", sa.Uuid(), nullable=False),
        sa.Column(
            "session_state",
            sa.Enum(
                "NOT_OPENED",
                "TERMINATED",
                "NOT_TERMINATED",
                name="session_state",
                native_enum=False,
                create_constraint=True,
            ),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["audit_id"],
            ["audit_plan.audit_id"],
            name=op.f("fk_web_session_outcome_audit_id_audit_plan"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("audit_id", name=op.f("pk_web_session_outcome")),
    )


def downgrade() -> None:
    # Понижение не удаляет сохранённые состояния сессий: сначала — резервная копия.
    if op.get_bind().scalar(sa.text("SELECT count(*) FROM web_session_outcome")):
        raise RuntimeError("понижение 0006 невозможно: есть итоги аудитов GRAY_BOX")
    op.drop_table("web_session_outcome")
