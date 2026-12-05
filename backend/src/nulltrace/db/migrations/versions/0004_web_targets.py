"""web targets: target_type, scope revisions, authentication profiles, audit plans (T-025, D-025)

Миграция **не чисто аддитивная** (архитектура v0.2.0 §4.4): `target.lab_profile_id` становится
nullable, добавляются `target_type`, `stand_id` и CHECK согласованности типа. SQLite не меняет
NOT NULL и CHECK существующего столбца, поэтому таблица `target` пересоздаётся по процедуре SQLite
(новая таблица → копирование → удаление старой → переименование → индексы). Отдельная таблица
`web_target` 1:1 отклонена: `lab_profile_id` веб-цели пришлось бы заполнять обходным значением, и
CHECK «тип ⇔ поля» на уровне БД был бы невозможен.

Условия (обеспечивает `env.py`): вся миграция — одна транзакция; внешние ключи выключены до её
начала (иначе `DROP TABLE target` нарушит FK `audit.target_id`), перед фиксацией
`PRAGMA foreign_key_check` пуст. Миграция сама проверяет, что ключи выключены, и сверяет число строк
после копирования. Существующие цели получают `target_type = 'TRAINING_LAB'`, `stand_id = NULL`;
остальные данные (аудиты, наблюдения, находки, сравнения) не изменяются. Таблицы `audit`, `endpoint`,
`finding`, `finding_occurrence`, `comparison` не пересоздаются; к `audit` добавляется только
уникальный индекс (цель составного FK из `audit_plan`).

`NULLTRACE_MIGRATION_FAULT` — внедрение отказа **только для изолированных тестов**:
`0004:<шаг>` — исключение после шага (откат транзакции), `0004:<шаг>:exit` — аварийное завершение
процесса без обработчиков (откат по журналу SQLite при следующем открытии). Шаги: `created`,
`copied`, `dropped`, `renamed`, `indexed`, `tables`.

Понижение до 0003 возможно, только если веб-объектов нет (иначе отказ без изменений).

Миграция не импортирует код приложения.

Revision ID: 0004
Revises: 0003
Create Date: 2026-12-05
"""

import os
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import context, op

revision: str = "0004"
down_revision: str | None = "0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

FAULT_ENV = "NULLTRACE_MIGRATION_FAULT"
TMP_TARGET = "_target_0004"

MANIFEST_ID = (
    "length({c}) BETWEEN 1 AND 32 AND substr({c}, 1, 1) GLOB '[a-z0-9]'"
    " AND {c} NOT GLOB '*[^a-z0-9-]*'"
)
DIGEST = (
    "length({c}) = 71 AND substr({c}, 1, 7) = 'sha256:' AND substr({c}, 8) NOT GLOB '*[^0-9a-f]*'"
)
PATH_TEMPLATE = (
    "length({c}) BETWEEN 1 AND 2048 AND substr({c}, 1, 1) = '/'"
    " AND instr({c}, '?') = 0 AND instr({c}, '#') = 0"
)
LAB_PROFILE_FORMAT = (
    "length(lab_profile_id) BETWEEN 1 AND 64 AND substr(lab_profile_id, 1, 1) GLOB '[a-z0-9]'"
    " AND lab_profile_id NOT GLOB '*[^a-z0-9_-]*'"
)
METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "CONNECT")


def _fault(step: str) -> None:
    value = os.environ.get(FAULT_ENV, "")
    if value == f"0004:{step}":
        raise RuntimeError(f"внедрённый отказ миграции 0004 после шага {step}")
    if value == f"0004:{step}:exit":
        os._exit(70)


def _scalar(sql: str) -> int:
    return int(op.get_bind().exec_driver_sql(sql).scalar_one())


def _require_fk_off() -> None:
    """Только online-режим `nulltrace.db.migrate` с выключенными внешними ключами.

    Offline-режим Alembic (генерация SQL, `--sql`) не входит в контракт NULLTRACE: в нём нельзя
    проверить число скопированных строк, `foreign_key_check` перед фиксацией и запрет понижения
    при наличии веб-данных (ревью T-025 #1, п. 6) — миграция 0004 в нём отказывает.
    """
    if context.is_offline_mode():
        raise RuntimeError(
            "миграция 0004 не поддерживает offline-режим (генерацию SQL): обязательные проверки "
            "данных и внешних ключей в нём невозможны; используйте nulltrace.db.migrate"
        )
    if _scalar("PRAGMA foreign_keys") != 0:
        raise RuntimeError(
            "миграция 0004 пересоздаёт таблицу target: внешние ключи должны быть выключены "
            "(nulltrace.db.migrations.env)"
        )


def _enum(name: str, *values: str) -> sa.Enum:
    return sa.Enum(*values, name=name, native_enum=False, create_constraint=True)


def _target_type(final_name: str | None = None) -> sa.Enum:
    """Тип цели. `final_name` — окончательное имя CHECK (для временной таблицы при пересоздании)."""
    if final_name is None:
        return _enum("target_type", "TRAINING_LAB", "WEB_APPLICATION")
    return sa.Enum(
        "TRAINING_LAB",
        "WEB_APPLICATION",
        name=op.f(final_name),
        native_enum=False,
        create_constraint=True,
    )


def _check_rows(expected: int, table: str) -> None:
    copied = _scalar(f'SELECT count(*) FROM "{table}"')  # noqa: S608 - имя из констант
    if copied != expected:
        raise RuntimeError(f"миграция 0004: скопировано строк target {copied} из {expected}")


def _rebuild_target_new() -> None:
    before = _scalar("SELECT count(*) FROM target")
    op.create_table(
        TMP_TARGET,
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column(
            "target_type",
            _target_type("ck_target_target_type"),
            server_default=sa.text("'TRAINING_LAB'"),
            nullable=False,
        ),
        sa.Column("lab_profile_id", sa.String(length=64), nullable=True),
        sa.Column("stand_id", sa.String(length=32), nullable=True),
        sa.Column("enabled", sa.Boolean(), server_default=sa.text("1"), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.CheckConstraint(
            f"lab_profile_id IS NULL OR ({LAB_PROFILE_FORMAT})",
            name=op.f("ck_target_lab_profile_id_format"),
        ),
        sa.CheckConstraint("length(name) BETWEEN 1 AND 200", name=op.f("ck_target_name_length")),
        sa.CheckConstraint(
            f"stand_id IS NULL OR ({MANIFEST_ID.format(c='stand_id')})",
            name=op.f("ck_target_stand_id_format"),
        ),
        sa.CheckConstraint(
            "(target_type = 'TRAINING_LAB' AND lab_profile_id IS NOT NULL AND stand_id IS NULL)"
            " OR (target_type = 'WEB_APPLICATION' AND stand_id IS NOT NULL"
            " AND lab_profile_id IS NULL)",
            name=op.f("ck_target_target_type_consistency"),
        ),
        sa.PrimaryKeyConstraint("id", name="pk_target"),
        sa.UniqueConstraint("name", name="uq_target_name"),
        sa.UniqueConstraint("id", "target_type", name="uq_target_id_target_type"),
    )
    _fault("created")
    op.execute(
        f'INSERT INTO "{TMP_TARGET}"'  # noqa: S608 - имя из констант
        " (id, name, target_type, lab_profile_id, stand_id, enabled, created_at)"
        " SELECT id, name, 'TRAINING_LAB', lab_profile_id, NULL, enabled, created_at FROM target"
    )
    _check_rows(before, TMP_TARGET)
    _fault("copied")
    op.execute("DROP TABLE target")
    _fault("dropped")
    op.execute(f'ALTER TABLE "{TMP_TARGET}" RENAME TO target')
    _check_rows(before, "target")
    _fault("renamed")
    op.create_index("ix_target_lab_profile_id", "target", ["lab_profile_id"], unique=False)
    _fault("indexed")


def _create_web_tables() -> None:
    op.create_index("uq_audit_id_target_id_mode", "audit", ["id", "target_id", "mode"], unique=True)
    op.create_table(
        "scope_policy_revision",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("target_id", sa.Uuid(), nullable=False),
        sa.Column("target_type", _target_type(), nullable=False),
        sa.Column("revision_no", sa.Integer(), nullable=False),
        sa.Column("manifest_digest", sa.String(length=71), nullable=False),
        sa.Column("status", _enum("scope_status", "DRAFT", "APPROVED", "REVOKED"), nullable=False),
        sa.Column("declaration", sa.Boolean(), nullable=False),
        sa.Column("declared_at", sa.DateTime(), nullable=False),
        sa.Column("approved_at", sa.DateTime(), nullable=True),
        sa.Column("revoked_at", sa.DateTime(), nullable=True),
        sa.Column("revocation_code", sa.String(length=64), nullable=True),
        sa.CheckConstraint(
            "target_type = 'WEB_APPLICATION'", name=op.f("ck_scope_policy_revision_web_target_only")
        ),
        sa.CheckConstraint(
            "typeof(revision_no) = 'integer' AND revision_no >= 1",
            name=op.f("ck_scope_policy_revision_revision_no_positive"),
        ),
        sa.CheckConstraint(
            DIGEST.format(c="manifest_digest"),
            name=op.f("ck_scope_policy_revision_manifest_digest_format"),
        ),
        sa.CheckConstraint(
            "declaration = 1", name=op.f("ck_scope_policy_revision_declaration_given")
        ),
        sa.CheckConstraint(
            "(status = 'DRAFT' AND approved_at IS NULL AND revoked_at IS NULL"
            " AND revocation_code IS NULL)"
            " OR (status = 'APPROVED' AND approved_at IS NOT NULL AND revoked_at IS NULL"
            " AND revocation_code IS NULL)"
            " OR (status = 'REVOKED' AND revoked_at IS NOT NULL AND revocation_code IS NOT NULL)",
            name=op.f("ck_scope_policy_revision_status_timestamps"),
        ),
        sa.CheckConstraint(
            "(approved_at IS NULL OR approved_at >= declared_at)"
            " AND (revoked_at IS NULL OR revoked_at >= coalesce(approved_at, declared_at))",
            name=op.f("ck_scope_policy_revision_timestamps_order"),
        ),
        sa.CheckConstraint(
            "revocation_code IS NULL OR (length(revocation_code) BETWEEN 1 AND 64"
            " AND revocation_code GLOB '[A-Z]*' AND revocation_code NOT GLOB '*[^A-Z0-9_]*')",
            name=op.f("ck_scope_policy_revision_revocation_code_format"),
        ),
        sa.ForeignKeyConstraint(
            ["target_id", "target_type"],
            ["target.id", "target.target_type"],
            name="fk_scope_policy_revision_web_target",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_scope_policy_revision"),
        sa.UniqueConstraint(
            "target_id", "revision_no", name="uq_scope_policy_revision_target_id_revision_no"
        ),
        sa.UniqueConstraint("id", "target_id", name="uq_scope_policy_revision_id_target_id"),
    )
    op.create_index(
        "uq_scope_policy_revision_single_approved",
        "scope_policy_revision",
        ["target_id"],
        unique=True,
        sqlite_where=sa.text("status = 'APPROVED'"),
    )
    op.create_table(
        "scope_route",
        sa.Column("revision_id", sa.Uuid(), nullable=False),
        sa.Column("route_id", sa.String(length=32), nullable=False),
        sa.Column("method", _enum("method", *METHODS), nullable=False),
        sa.Column("path_template", sa.String(length=2048), nullable=False),
        sa.CheckConstraint(
            MANIFEST_ID.format(c="route_id"), name=op.f("ck_scope_route_route_id_format")
        ),
        sa.CheckConstraint(
            "method IN ('GET', 'HEAD')", name=op.f("ck_scope_route_read_only_method")
        ),
        sa.CheckConstraint(
            PATH_TEMPLATE.format(c="path_template"),
            name=op.f("ck_scope_route_path_template_format"),
        ),
        sa.ForeignKeyConstraint(
            ["revision_id"],
            ["scope_policy_revision.id"],
            name="fk_scope_route_revision_id_scope_policy_revision",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("revision_id", "route_id", name="pk_scope_route"),
    )
    op.create_table(
        "authentication_profile",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("target_id", sa.Uuid(), nullable=False),
        sa.Column("target_type", _target_type(), nullable=False),
        sa.Column("manifest_digest", sa.String(length=71), nullable=False),
        sa.Column("auth_kind", _enum("auth_kind", "FORM_TEST_SESSION"), nullable=False),
        sa.Column("auth_slot", sa.String(length=32), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.CheckConstraint(
            "target_type = 'WEB_APPLICATION'",
            name=op.f("ck_authentication_profile_web_target_only"),
        ),
        sa.CheckConstraint(
            DIGEST.format(c="manifest_digest"),
            name=op.f("ck_authentication_profile_manifest_digest_format"),
        ),
        sa.CheckConstraint(
            MANIFEST_ID.format(c="auth_slot"),
            name=op.f("ck_authentication_profile_auth_slot_format"),
        ),
        sa.ForeignKeyConstraint(
            ["target_id", "target_type"],
            ["target.id", "target.target_type"],
            name="fk_authentication_profile_web_target",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_authentication_profile"),
        sa.UniqueConstraint("id", "target_id", name="uq_authentication_profile_id_target_id"),
    )
    op.create_table(
        "audit_plan",
        sa.Column("audit_id", sa.Uuid(), nullable=False),
        sa.Column("target_id", sa.Uuid(), nullable=False),
        sa.Column("mode", _enum("mode", "BLACK_BOX", "GRAY_BOX"), nullable=False),
        sa.Column("revision_id", sa.Uuid(), nullable=False),
        sa.Column("auth_profile_id", sa.Uuid(), nullable=True),
        sa.Column("manifest_digest", sa.String(length=71), nullable=False),
        sa.Column("policy_version", sa.String(length=32), nullable=False),
        sa.Column("plan_digest", sa.String(length=71), nullable=False),
        sa.Column("route_set_digest", sa.String(length=71), nullable=False),
        sa.Column("auth_context_digest", sa.String(length=71), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.CheckConstraint(
            DIGEST.format(c="manifest_digest"), name=op.f("ck_audit_plan_manifest_digest_format")
        ),
        sa.CheckConstraint(
            DIGEST.format(c="plan_digest"), name=op.f("ck_audit_plan_plan_digest_format")
        ),
        sa.CheckConstraint(
            DIGEST.format(c="route_set_digest"), name=op.f("ck_audit_plan_route_set_digest_format")
        ),
        sa.CheckConstraint(
            f"auth_context_digest IS NULL OR ({DIGEST.format(c='auth_context_digest')})",
            name=op.f("ck_audit_plan_auth_context_digest_format"),
        ),
        sa.CheckConstraint(
            "length(policy_version) BETWEEN 1 AND 32",
            name=op.f("ck_audit_plan_policy_version_length"),
        ),
        sa.CheckConstraint(
            "(mode = 'BLACK_BOX' AND auth_profile_id IS NULL AND auth_context_digest IS NULL)"
            " OR (mode = 'GRAY_BOX' AND auth_profile_id IS NOT NULL"
            " AND auth_context_digest IS NOT NULL)",
            name=op.f("ck_audit_plan_mode_auth_consistency"),
        ),
        sa.ForeignKeyConstraint(
            ["audit_id", "target_id", "mode"],
            ["audit.id", "audit.target_id", "audit.mode"],
            name="fk_audit_plan_audit_same_target_mode",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["revision_id", "target_id"],
            ["scope_policy_revision.id", "scope_policy_revision.target_id"],
            name="fk_audit_plan_revision_same_target",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["auth_profile_id", "target_id"],
            ["authentication_profile.id", "authentication_profile.target_id"],
            name="fk_audit_plan_auth_profile_same_target",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("audit_id", name="pk_audit_plan"),
    )
    op.create_index("ix_audit_plan_revision_id", "audit_plan", ["revision_id"])
    op.create_index("ix_audit_plan_auth_profile_id", "audit_plan", ["auth_profile_id"])
    op.create_table(
        "audit_plan_step",
        sa.Column("audit_id", sa.Uuid(), nullable=False),
        sa.Column("ordinal", sa.Integer(), nullable=False),
        sa.Column(
            "role",
            _enum(
                "role",
                "ROUTE",
                "AUTH_LOGIN",
                "AUTH_VERIFY",
                "AUTH_LOGOUT",
                "AUTH_POST_LOGOUT_VERIFY",
            ),
            nullable=False,
        ),
        sa.Column("route_id", sa.String(length=32), nullable=True),
        sa.Column("method", _enum("method", *METHODS), nullable=False),
        sa.Column("path_template", sa.String(length=2048), nullable=False),
        sa.Column("expected_status", sa.Integer(), nullable=True),
        sa.CheckConstraint(
            "typeof(ordinal) = 'integer' AND ordinal >= 1",
            name=op.f("ck_audit_plan_step_ordinal_positive"),
        ),
        sa.CheckConstraint(
            f"route_id IS NULL OR ({MANIFEST_ID.format(c='route_id')})",
            name=op.f("ck_audit_plan_step_route_id_format"),
        ),
        sa.CheckConstraint(
            PATH_TEMPLATE.format(c="path_template"),
            name=op.f("ck_audit_plan_step_path_template_format"),
        ),
        sa.CheckConstraint(
            "(role = 'ROUTE' AND route_id IS NOT NULL AND expected_status IS NULL"
            " AND method IN ('GET', 'HEAD'))"
            " OR (role <> 'ROUTE' AND route_id IS NULL AND expected_status IS NOT NULL"
            " AND typeof(expected_status) = 'integer' AND expected_status BETWEEN 100 AND 599"
            " AND method IN ('GET', 'HEAD', 'POST'))",
            name=op.f("ck_audit_plan_step_role_consistency"),
        ),
        sa.ForeignKeyConstraint(
            ["audit_id"],
            ["audit_plan.audit_id"],
            name="fk_audit_plan_step_audit_id_audit_plan",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("audit_id", "ordinal", name="pk_audit_plan_step"),
    )
    op.create_index(
        "uq_audit_plan_step_route",
        "audit_plan_step",
        ["audit_id", "route_id"],
        unique=True,
        sqlite_where=sa.text("role = 'ROUTE'"),
    )
    _fault("tables")


def upgrade() -> None:
    _require_fk_off()
    _rebuild_target_new()
    _create_web_tables()


def downgrade() -> None:
    _require_fk_off()
    web = _scalar("SELECT count(*) FROM target WHERE target_type <> 'TRAINING_LAB'")
    plans = _scalar("SELECT count(*) FROM audit_plan")
    if web or plans:
        raise RuntimeError(
            "понижение 0004 → 0003 невозможно: в БД есть веб-цели или планы аудита; "
            "используйте резервную копию, сделанную до обновления"
        )
    op.drop_index("uq_audit_plan_step_route", table_name="audit_plan_step")
    op.drop_table("audit_plan_step")
    op.drop_index("ix_audit_plan_auth_profile_id", table_name="audit_plan")
    op.drop_index("ix_audit_plan_revision_id", table_name="audit_plan")
    op.drop_table("audit_plan")
    op.drop_table("authentication_profile")
    op.drop_table("scope_route")
    op.drop_index("uq_scope_policy_revision_single_approved", table_name="scope_policy_revision")
    op.drop_table("scope_policy_revision")
    op.drop_index("uq_audit_id_target_id_mode", table_name="audit")

    before = _scalar("SELECT count(*) FROM target")
    op.create_table(
        "_target_0003",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column("lab_profile_id", sa.String(length=64), nullable=False),
        sa.Column("enabled", sa.Boolean(), server_default=sa.text("1"), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.CheckConstraint(LAB_PROFILE_FORMAT, name=op.f("ck_target_lab_profile_id_format")),
        sa.CheckConstraint("length(name) BETWEEN 1 AND 200", name=op.f("ck_target_name_length")),
        sa.PrimaryKeyConstraint("id", name="pk_target"),
        sa.UniqueConstraint("name", name="uq_target_name"),
    )
    op.execute(
        'INSERT INTO "_target_0003" (id, name, lab_profile_id, enabled, created_at)'
        " SELECT id, name, lab_profile_id, enabled, created_at FROM target"
    )
    _check_rows(before, "_target_0003")
    op.execute("DROP TABLE target")
    op.execute('ALTER TABLE "_target_0003" RENAME TO target')
    op.create_index("ix_target_lab_profile_id", "target", ["lab_profile_id"], unique=False)
