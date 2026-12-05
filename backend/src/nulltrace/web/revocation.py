"""Приоритет отзыва области над итогом веб-аудита (T-026, ревью #1 M1/M2; REQ-110).

Отзыв ревизии фиксируется отдельной транзакцией (`ScopeService.revoke`). Чтобы итог аудита был
согласован с отзывом без TOCTOU, **каждая** запись терминального состояния RUNNING-аудита
(финализация runner'а, отказ запуска, восстановление после перезапуска) первым оператором своей
транзакции выполняет `revoked_final_update`:

    UPDATE audit SET status = FAILED, error_code = SCOPE_REVOKED, finished_at = …
    WHERE id = :id AND status = RUNNING
      AND id IN (SELECT plan.audit_id FROM audit_plan JOIN scope_policy_revision
                 WHERE revision.status = REVOKED)

SQLite сериализует пишущие транзакции; оператор UPDATE — первый в транзакции, поэтому блокировка
записи берётся вместе с чтением статуса ревизии. Отсюда два исхода, оба согласованные:
- отзыв зафиксирован раньше — UPDATE изменяет строку, итог `FAILED/SCOPE_REVOKED`, результаты не
  записываются (вызывающий не выполняет обычный UPDATE и вставку наблюдений);
- итог зафиксирован раньше — аудит уже не RUNNING, отзыв исторический итог не переписывает.

Вызывающий выполняет это только после подтверждённой остановки исполнителя (его возврата),
достоверного отсутствия запуска или подтверждения `confirm_not_running` при восстановлении.
У учебных аудитов плана нет — оператор их не затрагивает (семантика v0.1.0 не меняется).
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import Update, select, update

from nulltrace.core.errors import ErrorCode
from nulltrace.db.models import Audit, AuditPlan, AuditStatus, ScopePolicyRevision, ScopeStatus
from nulltrace.db.types import finish_time_expr


def revoked_final_update(audit_id: uuid.UUID, now: datetime) -> Update:
    revoked_plans = (
        select(AuditPlan.audit_id)
        .join(ScopePolicyRevision, ScopePolicyRevision.id == AuditPlan.revision_id)
        .where(ScopePolicyRevision.status == ScopeStatus.REVOKED)
    )
    return (
        update(Audit)
        .where(
            Audit.id == audit_id,
            Audit.status == AuditStatus.RUNNING,
            Audit.id.in_(revoked_plans),
        )
        .values(
            status=AuditStatus.FAILED,
            error_code=ErrorCode.SCOPE_REVOKED.value,
            finished_at=finish_time_expr(Audit.started_at, now),
        )
        .execution_options(synchronize_session=False)
    )
