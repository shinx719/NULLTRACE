"""comparison: уникальность направленной пары аудитов и версии алгоритма (T-017, D-021)

Повторное создание сравнения той же пары (baseline → candidate) с той же `algorithm_version`
возвращает существующую запись; уникальный индекс исключает конкурентные дубликаты. Миграция только
добавляет индекс: таблица `comparison` не пересоздаётся, выпущенные миграции 0001 и 0002 не
меняются. До T-017 записи `comparison` не создавались, поэтому дубликатов, мешающих индексу, нет.

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-03
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0003"
down_revision: str | None = "0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_index(
        "uq_comparison_pair_version",
        "comparison",
        ["baseline_audit_id", "candidate_audit_id", "algorithm_version"],
        unique=True,
    )


def downgrade() -> None:
    op.drop_index("uq_comparison_pair_version", table_name="comparison")
