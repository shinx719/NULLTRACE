"""Классификация ответов исполнителя и подтверждение остановки в backend (контракт §6, §11.1).

Транспорт передаётся параметром (`Call`), чтобы логика проверялась без сокета. Задание никогда не
отправляется повторно другому экземпляру; восстановление на новом экземпляре — отдельная операция
`recover_stop`: `ping` → `available: true` и ожидаемый стенд → `stop` новому экземпляру.
"""

from __future__ import annotations

import enum
import uuid
from collections.abc import Callable
from dataclasses import dataclass

from nulltrace_webcore.protocol import (
    TERMINAL,
    Addressed,
    ErrorCode,
    Ping,
    Reply,
    ReplyError,
    Request,
    State,
)
from nulltrace_webcore.transport import TransportError

Call = Callable[
    [Request, uuid.UUID | None], Reply
]  # (запрос, audit_id запроса) → проверенный ответ


# Отказы, которые не доказывают отсутствие действия: INTERNAL — ошибка могла произойти после
# принятия задания (V2-05); CAPACITY_EXHAUSTED — не подтверждение остановки (§6);
# INSTANCE_MISMATCH от самого адресата — противоречие.
_UNCERTAIN_ERRORS = frozenset(
    {ErrorCode.INTERNAL, ErrorCode.CAPACITY_EXHAUSTED, ErrorCode.INSTANCE_MISMATCH}
)


class Verdict(enum.StrEnum):
    EXPECTED = "EXPECTED"  # ответ адресата; состояние не конечное или отказ операции
    TERMINAL = "TERMINAL"  # ответ адресата, конечное состояние: остановка подтверждена
    INSTANCE_CHANGED = (
        "INSTANCE_CHANGED"  # валидный ответ другого экземпляра: прежний завершён (C2)
    )
    UNKNOWN = "UNKNOWN"  # не подтверждение: повтор той же операции тому же экземпляру


def classify(addressed: uuid.UUID, reply: Reply | None) -> Verdict:
    """Класс ответа (таблица §6). `reply is None` — ошибка транспорта или нарушение протокола."""
    if reply is None:
        return Verdict.UNKNOWN
    if reply.instance != addressed:
        return Verdict.INSTANCE_CHANGED
    if not reply.ok:
        if reply.error in _UNCERTAIN_ERRORS:
            return Verdict.UNKNOWN
        return Verdict.EXPECTED
    state = State(reply.fields["state"]) if "state" in reply.fields else None
    if state is State.UNKNOWN:
        return Verdict.UNKNOWN
    if state in TERMINAL:
        return Verdict.TERMINAL
    return Verdict.EXPECTED


def safe_call(call: Call, request: Request, audit_id: uuid.UUID | None) -> Reply | None:
    """Вызов, где ошибка транспорта или протокола — `None` (неопределённость), не исключение."""
    try:
        return call(request, audit_id)
    except (TransportError, ReplyError):
        return None


@dataclass(frozen=True, slots=True)
class StopResult:
    """Итог одной попытки остановки: `confirmed` — конечное состояние у `instance`."""

    verdict: Verdict
    instance: uuid.UUID  # экземпляр, к которому относится итог
    state: State | None = None

    @property
    def confirmed(self) -> bool:
        return self.verdict is Verdict.TERMINAL


def stop_once(call: Call, instance: uuid.UUID, audit_id: uuid.UUID, op: str = "stop") -> StopResult:
    """Одна попытка `stop` (при отзыве области — `revoke`) экземпляру `instance`.
    Ответ другого экземпляра — `INSTANCE_CHANGED`."""
    reply = safe_call(call, Addressed(op, instance, audit_id), audit_id)
    verdict = classify(instance, reply)
    if verdict is Verdict.INSTANCE_CHANGED and reply is not None:
        return StopResult(verdict, reply.instance)
    state = State(reply.fields["state"]) if reply is not None and reply.ok else None
    return StopResult(verdict, instance, state)


def recover_stop(
    call: Call, audit_id: uuid.UUID, expected_stand_id: str, op: str = "stop"
) -> StopResult:
    """Восстановление на новом экземпляре (§11.1): `ping` → проверка → `stop` новому `instance`.

    Подтверждение — только конечное состояние от того же экземпляра, что ответил на `ping` с
    `available: true` для ожидаемого стенда. Иначе — `UNKNOWN` (повтор позже), задание не
    отправляется.
    """
    ping = safe_call(call, Ping(), None)
    if (
        ping is None
        or not ping.ok
        or ping.fields["available"] is not True
        or ping.fields["stand_id"] != expected_stand_id
    ):
        return StopResult(Verdict.UNKNOWN, ping.instance if ping is not None else _NIL)
    result = stop_once(call, ping.instance, audit_id, op)
    if result.verdict is Verdict.INSTANCE_CHANGED:  # экземпляр сменился между ping и stop
        return StopResult(Verdict.UNKNOWN, result.instance)
    return result


_NIL = uuid.UUID(int=0)
