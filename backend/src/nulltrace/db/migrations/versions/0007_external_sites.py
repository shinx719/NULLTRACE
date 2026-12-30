"""external sites: target_type EXTERNAL_SITE, permits, revisions, control records (T-036)

`target` пересоздаётся по правилам D-025 пп. 7–8, как в 0004: SQLite не меняет CHECK существующей
таблицы. Добавляются `site_id`, тип `EXTERNAL_SITE` и таблицы `site_permit`, `site_revision`,
`site_route`, `site_control`. Прежние строки копируются без изменений; остальные таблицы не
пересоздаются — CHECK их `target_type` по-прежнему допускает только прежние типы.

Условия (обеспечивает `env.py`): одна транзакция, внешние ключи выключены до её начала, перед
фиксацией `PRAGMA foreign_key_check` пуст.

`NULLTRACE_MIGRATION_FAULT` — внедрение отказа только для изолированных тестов: `0007:<шаг>` —
исключение после шага, `0007:<шаг>:exit` — аварийное завершение процесса. Шаги: `created`, `copied`,
`dropped`, `renamed`, `indexed` и имя каждой новой таблицы.

Откат после появления данных — только восстановление копии, сделанной до обновления: понижение
отказывает, если есть хотя бы одна цель `EXTERNAL_SITE`. Миграция не импортирует код приложения.

Revision ID: 0007
Revises: 0006
Create Date: 2026-12-30
"""

import os
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import context, op

revision: str = "0007"
down_revision: str | None = "0006"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

FAULT_ENV = "NULLTRACE_MIGRATION_FAULT"
TMP_TARGET = "_target_0007"
OLD_TYPES = ("TRAINING_LAB", "WEB_APPLICATION")
TYPES = (*OLD_TYPES, "EXTERNAL_SITE")
OLD_COLUMNS = "id, name, target_type, lab_profile_id, stand_id, enabled, created_at"
METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "CONNECT")

MANIFEST_ID = (
    "length({c}) BETWEEN 1 AND 32 AND substr({c}, 1, 1) GLOB '[a-z0-9]'"
    " AND {c} NOT GLOB '*[^a-z0-9-]*'"
)
DIGEST = (
    "length({c}) = 71 AND substr({c}, 1, 7) = 'sha256:' AND substr({c}, 8) NOT GLOB '*[^0-9a-f]*'"
)
LAB_PROFILE_FORMAT = (
    "length(lab_profile_id) BETWEEN 1 AND 64 AND substr(lab_profile_id, 1, 1) GLOB '[a-z0-9]'"
    " AND lab_profile_id NOT GLOB '*[^a-z0-9_-]*'"
)
OLD_CONSISTENCY = (
    "(target_type = 'TRAINING_LAB' AND lab_profile_id IS NOT NULL AND stand_id IS NULL)"
    " OR (target_type = 'WEB_APPLICATION' AND stand_id IS NOT NULL AND lab_profile_id IS NULL)"
)
CONSISTENCY = (
    "(target_type = 'TRAINING_LAB' AND lab_profile_id IS NOT NULL AND stand_id IS NULL"
    " AND site_id IS NULL)"
    " OR (target_type = 'WEB_APPLICATION' AND stand_id IS NOT NULL"
    " AND lab_profile_id IS NULL AND site_id IS NULL)"
    " OR (target_type = 'EXTERNAL_SITE' AND site_id IS NOT NULL"
    " AND lab_profile_id IS NULL AND stand_id IS NULL)"
)


def _fault(step: str) -> None:
    value = os.environ.get(FAULT_ENV, "")
    if value == f"0007:{step}":
        raise RuntimeError(f"внедрённый отказ миграции 0007 после шага {step}")
    if value == f"0007:{step}:exit":
        os._exit(70)


def _scalar(sql: str) -> int:
    return int(op.get_bind().exec_driver_sql(sql).scalar_one())


def _require_fk_off() -> None:
    if context.is_offline_mode():
        raise RuntimeError(
            "миграция 0007 не поддерживает offline-режим (генерацию SQL): обязательные проверки "
            "данных и внешних ключей в нём невозможны; используйте nulltrace.db.migrate"
        )
    if _scalar("PRAGMA foreign_keys") != 0:
        raise RuntimeError(
            "миграция 0007 пересоздаёт таблицу target: внешние ключи должны быть выключены "
            "(nulltrace.db.migrations.env)"
        )


def _enum(name: str, *values: str) -> sa.Enum:
    return sa.Enum(*values, name=name, native_enum=False, create_constraint=True)


def _check(name: str, sql: str) -> sa.CheckConstraint:
    return sa.CheckConstraint(sql, name=op.f(name))


def _rebuild_target(*, external: bool) -> None:
    before = _scalar("SELECT count(*) FROM target")
    items: list[sa.schema.SchemaItem] = [
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column(
            "target_type",
            sa.Enum(
                *(TYPES if external else OLD_TYPES),
                name=op.f("ck_target_target_type"),
                native_enum=False,
                create_constraint=True,
            ),
            server_default=sa.text("'TRAINING_LAB'"),
            nullable=False,
        ),
        sa.Column("lab_profile_id", sa.String(length=64), nullable=True),
        sa.Column("stand_id", sa.String(length=32), nullable=True),
    ]
    if external:
        items += [
            sa.Column("site_id", sa.String(length=32), nullable=True),
            _check(
                "ck_target_site_id_format",
                f"site_id IS NULL OR ({MANIFEST_ID.format(c='site_id')})",
            ),
        ]
    items += [
        sa.Column("enabled", sa.Boolean(), server_default=sa.text("1"), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        _check(
            "ck_target_lab_profile_id_format",
            f"lab_profile_id IS NULL OR ({LAB_PROFILE_FORMAT})",
        ),
        _check("ck_target_name_length", "length(name) BETWEEN 1 AND 200"),
        _check(
            "ck_target_stand_id_format",
            f"stand_id IS NULL OR ({MANIFEST_ID.format(c='stand_id')})",
        ),
        _check("ck_target_target_type_consistency", CONSISTENCY if external else OLD_CONSISTENCY),
        sa.PrimaryKeyConstraint("id", name="pk_target"),
        sa.UniqueConstraint("name", name="uq_target_name"),
        sa.UniqueConstraint("id", "target_type", name="uq_target_id_target_type"),
    ]
    op.create_table(TMP_TARGET, *items)
    _fault("created")
    op.execute(
        f'INSERT INTO "{TMP_TARGET}" ({OLD_COLUMNS}) SELECT {OLD_COLUMNS} FROM target'  # noqa: S608 - имена из констант
    )
    _check_copy(TMP_TARGET, before)
    _fault("copied")
    op.execute("DROP TABLE target")
    _fault("dropped")
    op.execute(f'ALTER TABLE "{TMP_TARGET}" RENAME TO target')
    _check_rows("target", before)
    _fault("renamed")
    op.create_index("ix_target_lab_profile_id", "target", ["lab_profile_id"], unique=False)
    _fault("indexed")


def _check_rows(table: str, expected: int) -> None:
    copied = _scalar(f'SELECT count(*) FROM "{table}"')  # noqa: S608 - имя из констант
    if copied != expected:
        raise RuntimeError(f"миграция 0007: скопировано строк target {copied} из {expected}")


def _check_copy(table: str, expected: int) -> None:
    _check_rows(table, expected)
    differ = _scalar(
        f"SELECT count(*) FROM (SELECT {OLD_COLUMNS} FROM target"  # noqa: S608 - имена из констант
        f' EXCEPT SELECT {OLD_COLUMNS} FROM "{table}")'
    )
    if differ:
        raise RuntimeError(f"миграция 0007: строки target изменились при копировании: {differ}")


def _site_target_fk(table: str) -> sa.ForeignKeyConstraint:
    return sa.ForeignKeyConstraint(
        ["target_id", "target_type"],
        ["target.id", "target.target_type"],
        name=f"fk_{table}_site_target",
        ondelete="RESTRICT",
    )


def _create_permit() -> None:
    t = "site_permit"
    op.create_table(
        t,
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("target_id", sa.Uuid(), nullable=False),
        sa.Column("target_type", _enum("target_type", *TYPES), nullable=False),
        sa.Column("permit_id", sa.String(length=32), nullable=False),
        sa.Column("permit_digest", sa.String(length=71), nullable=False),
        sa.Column("manifest_digest", sa.String(length=71), nullable=False),
        sa.Column("basis", _enum("basis", "OWNER", "WRITTEN_PERMISSION"), nullable=False),
        sa.Column("document_sha256", sa.String(length=71), nullable=False),
        sa.Column("valid_from", sa.DateTime(), nullable=False),
        sa.Column("valid_until", sa.DateTime(), nullable=False),
        sa.Column("utc_offset", sa.String(length=6), nullable=False),
        sa.Column("hours_from", sa.String(length=5), nullable=False),
        sa.Column("hours_to", sa.String(length=5), nullable=False),
        sa.Column("hosting_rules_ack", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        _check(f"ck_{t}_site_target_only", "target_type = 'EXTERNAL_SITE'"),
        _check(f"ck_{t}_permit_id_format", MANIFEST_ID.format(c="permit_id")),
        _check(f"ck_{t}_permit_digest_format", DIGEST.format(c="permit_digest")),
        _check(f"ck_{t}_manifest_digest_format", DIGEST.format(c="manifest_digest")),
        _check(f"ck_{t}_document_sha256_format", DIGEST.format(c="document_sha256")),
        _check(f"ck_{t}_validity_order", "valid_until > valid_from"),
        _check(f"ck_{t}_hosting_rules_ack_given", "hosting_rules_ack = 1"),
        _site_target_fk(t),
        sa.PrimaryKeyConstraint("id", name=f"pk_{t}"),
        sa.UniqueConstraint("target_id", "permit_digest", name=f"uq_{t}_target_id_permit_digest"),
        sa.UniqueConstraint(
            "id", "target_id", "manifest_digest", name=f"uq_{t}_id_target_id_manifest_digest"
        ),
    )
    _fault(t)


def _create_revision() -> None:
    t = "site_revision"
    op.create_table(
        t,
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("target_id", sa.Uuid(), nullable=False),
        sa.Column("target_type", _enum("target_type", *TYPES), nullable=False),
        sa.Column("revision_no", sa.Integer(), nullable=False),
        sa.Column("origin", sa.String(length=265), nullable=False),
        sa.Column("manifest_digest", sa.String(length=71), nullable=False),
        sa.Column("policy_version", sa.String(length=32), nullable=False),
        sa.Column("route_set_digest", sa.String(length=71), nullable=False),
        sa.Column(
            "status",
            _enum("site_status", "DRAFT", "PERMITTED", "APPROVED", "REVOKED", "EXPIRED"),
            nullable=False,
        ),
        sa.Column("permit_ref", sa.Uuid(), nullable=True),
        sa.Column("plan_digest", sa.String(length=71), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("permitted_at", sa.DateTime(), nullable=True),
        sa.Column("approved_at", sa.DateTime(), nullable=True),
        sa.Column("closed_at", sa.DateTime(), nullable=True),
        _check(f"ck_{t}_site_target_only", "target_type = 'EXTERNAL_SITE'"),
        _check(
            f"ck_{t}_revision_no_positive", "typeof(revision_no) = 'integer' AND revision_no >= 1"
        ),
        _check(
            f"ck_{t}_origin_format",
            "length(origin) BETWEEN 13 AND 265 AND substr(origin, 1, 8) = 'https://'"
            " AND substr(origin, -4) = '\\:443'"
            " AND substr(origin, 9, length(origin) - 12) NOT GLOB '*[^a-z0-9.-]*'",
        ),
        _check(f"ck_{t}_manifest_digest_format", DIGEST.format(c="manifest_digest")),
        _check(f"ck_{t}_route_set_digest_format", DIGEST.format(c="route_set_digest")),
        _check(
            f"ck_{t}_plan_digest_format",
            f"plan_digest IS NULL OR ({DIGEST.format(c='plan_digest')})",
        ),
        _check(f"ck_{t}_policy_version_length", "length(policy_version) BETWEEN 1 AND 32"),
        _check(
            f"ck_{t}_status_consistency",
            "(permit_ref IS NULL) = (status = 'DRAFT')"
            " AND (plan_digest IS NULL) = (status = 'DRAFT')"
            " AND (permitted_at IS NULL) = (status = 'DRAFT')"
            " AND (status <> 'APPROVED' OR approved_at IS NOT NULL)"
            " AND (status NOT IN ('DRAFT', 'PERMITTED') OR approved_at IS NULL)"
            " AND (closed_at IS NOT NULL) = (status IN ('REVOKED', 'EXPIRED'))",
        ),
        _site_target_fk(t),
        sa.ForeignKeyConstraint(
            ["permit_ref", "target_id", "manifest_digest"],
            ["site_permit.id", "site_permit.target_id", "site_permit.manifest_digest"],
            name=f"fk_{t}_permit_same_manifest",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=f"pk_{t}"),
        sa.UniqueConstraint("target_id", "revision_no", name=f"uq_{t}_target_id_revision_no"),
    )
    op.create_index(
        f"uq_{t}_single_active",
        t,
        ["target_id"],
        unique=True,
        sqlite_where=sa.text("status IN ('PERMITTED', 'APPROVED')"),
    )
    _fault(t)


def _revision_fk(table: str) -> sa.ForeignKeyConstraint:
    return sa.ForeignKeyConstraint(
        ["revision_id"],
        ["site_revision.id"],
        name=f"fk_{table}_revision_id_site_revision",
        ondelete="RESTRICT",
    )


def _create_route() -> None:
    t = "site_route"
    op.create_table(
        t,
        sa.Column("revision_id", sa.Uuid(), nullable=False),
        sa.Column("route_id", sa.String(length=32), nullable=False),
        sa.Column("ordinal", sa.Integer(), nullable=False),
        sa.Column("method", _enum("method", *METHODS), nullable=False),
        sa.Column("path", sa.String(length=512), nullable=False),
        sa.Column("expect_denied", sa.Boolean(), nullable=False),
        _check(f"ck_{t}_ordinal_range", "typeof(ordinal) = 'integer' AND ordinal BETWEEN 1 AND 50"),
        _check(f"ck_{t}_route_id_format", MANIFEST_ID.format(c="route_id")),
        _check(f"ck_{t}_read_only_method", "method IN ('GET', 'HEAD')"),
        _check(
            f"ck_{t}_path_format",
            "length(path) BETWEEN 1 AND 512 AND substr(path, 1, 1) = '/'"
            " AND path NOT GLOB '*[^A-Za-z0-9/._~-]*' AND instr(path, '//') = 0",
        ),
        _revision_fk(t),
        sa.PrimaryKeyConstraint("revision_id", "route_id", name=f"pk_{t}"),
        sa.UniqueConstraint("revision_id", "ordinal", name=f"uq_{t}_revision_id_ordinal"),
    )
    _fault(t)


def _create_control() -> None:
    t = "site_control"
    op.create_table(
        t,
        sa.Column("revision_id", sa.Uuid(), nullable=False),
        sa.Column("control_value", sa.String(length=64), nullable=False),
        sa.Column(
            "outcome",
            _enum(
                "outcome",
                "CONFIRMED",
                "MISSING",
                "MISMATCH",
                "REFUSED",
                "TLS_FAILED",
                "UNAVAILABLE",
            ),
            nullable=True,
        ),
        sa.Column("checked_at", sa.DateTime(), nullable=True),
        _check(
            f"ck_{t}_control_value_format",
            "length(control_value) = 64 AND control_value NOT GLOB '*[^0-9a-f]*'",
        ),
        _check(f"ck_{t}_outcome_with_time", "(outcome IS NULL) = (checked_at IS NULL)"),
        _revision_fk(t),
        sa.PrimaryKeyConstraint("revision_id", name=f"pk_{t}"),
        sa.UniqueConstraint("control_value", name=f"uq_{t}_control_value"),
    )
    _fault(t)


def upgrade() -> None:
    _require_fk_off()
    _rebuild_target(external=True)
    _create_permit()
    _create_revision()
    _create_route()
    _create_control()


def downgrade() -> None:
    _require_fk_off()
    if _scalar("SELECT count(*) FROM target WHERE target_type = 'EXTERNAL_SITE'"):
        raise RuntimeError(
            "понижение 0007 невозможно: в БД есть внешние сайты; "
            "используйте резервную копию, сделанную до обновления"
        )
    for table in ("site_control", "site_route", "site_revision", "site_permit"):
        op.drop_table(table)
    _rebuild_target(external=False)
