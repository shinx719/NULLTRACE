"""Печать области `area-seal/1` (T-028 §28.7.14, GATE-I02): единая схема для хостового
`area-check.sh seal` и исполнителя.

Предварительный `COMPLETED` исполнителя становится публичным только по печати: её выпускает хост
после доказанного конца сетевой активности прогона, подтвердив, что от `arm` до формирования печати
область не менялась (непрерывное наблюдение событий Docker и сверка состояния). Печать привязана к
заданию, билету, подтверждению, отпечатку развёртывания, загрузке gate, прогону gate и digest
предварительного результата; интервал наблюдения — в миллисекундах эпохи. `FAIL` — отрицательный
итог с кодом причины: исполнитель отказывает сразу, не дожидаясь срока.

Подписи нет: доверие — к каталогу подтверждений, который исполнителю доступен только для чтения.
Только стандартная библиотека: модуль выполняется и на хосте (системный python3).
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import asdict, dataclass
from typing import Any

from nulltrace_webcore.protocol import SEAL_BINDING, canonical, loads_strict, seal_binding_ok

FORMAT = "area-seal/1"
TTL_S = 120  # S_seal: отдельный бюджет подтверждения и публикации
MAX_BYTES = 4096
PASS, FAIL = "PASS", "FAIL"
REASON_RE = re.compile(r"[a-z][a-z0-9-]{0,63}")
_OWN = ("format", "verdict", "reason", "observed_from_ms", "observed_to_ms")
FIELDS = frozenset({*SEAL_BINDING, *_OWN, "issued_at", "expires_at"})


class SealError(ValueError):
    """Файл не является печатью: публикация по нему невозможна."""


@dataclass(frozen=True, slots=True)
class SealBinding:
    """К чему относится печать; сравнивается целиком, частичного совпадения нет."""

    area: str
    stand_id: str
    instance: str
    audit_id: str
    ticket_digest: str
    attestation_digest: str
    identity_digest: str
    gate_boot: str
    run_id: str
    result_digest: str

    def to_json(self) -> dict[str, str]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class Seal:
    binding: SealBinding
    verdict: str
    reason: str | None
    observed_from_ms: int
    observed_to_ms: int
    issued_at: int
    expires_at: int


def result_digest(
    *,
    instance: str,
    audit_id: str,
    plan_digest: str,
    ticket_id: str,
    run_id: str,
    steps_total: int,
    steps_done: int,
    engine_version: str,
    observations_digest: str,
    session_state: str | None = None,
) -> str:
    """SHA-256 канонической записи предварительного `COMPLETED` (снимок — своим digest).
    `session_state` (T-030) — у GRAY_BOX; запись BLACK_BOX прежняя, поля в ней нет."""
    doc = {
        "outcome": "COMPLETED",
        "instance": instance,
        "audit_id": audit_id,
        "plan_digest": plan_digest,
        "ticket_id": ticket_id,
        "run_id": run_id,
        "steps_total": steps_total,
        "steps_done": steps_done,
        "engine_version": engine_version,
        "observations_digest": observations_digest,
    }
    if session_state is not None:
        doc["session_state"] = session_state
    return "sha256:" + hashlib.sha256(canonical(doc)).hexdigest()


def parse_binding(doc: Any) -> SealBinding:
    if not seal_binding_ok(doc):
        raise SealError("binding")
    return SealBinding(**doc)


def _int(value: Any, name: str) -> int:
    if type(value) is not int or value <= 0:
        raise SealError(name)
    return value


def parse_seal(raw: bytes) -> Seal:
    """Строгий разбор: размер, строгий JSON, точный набор полей, форматы, интервал, срок ≤ TTL."""
    if len(raw) > MAX_BYTES:
        raise SealError("size")
    try:
        doc = loads_strict(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise SealError("json") from None
    if not isinstance(doc, dict) or doc.get("format") != FORMAT:
        raise SealError("format")
    if set(doc) != FIELDS:
        raise SealError("fields")
    verdict, reason = doc["verdict"], doc["reason"]
    if verdict == PASS:
        if reason is not None:
            raise SealError("reason")
    elif verdict != FAIL or not isinstance(reason, str) or REASON_RE.fullmatch(reason) is None:
        raise SealError("verdict")
    start = _int(doc["observed_from_ms"], "observed_from_ms")
    end = _int(doc["observed_to_ms"], "observed_to_ms")
    issued, expires = _int(doc["issued_at"], "time"), _int(doc["expires_at"], "time")
    if start > end or end // 1000 > issued:
        raise SealError("interval")
    if not 0 < expires - issued <= TTL_S:
        raise SealError("ttl")
    binding = parse_binding({k: doc[k] for k in SEAL_BINDING})
    return Seal(binding, verdict, reason, start, end, issued, expires)


def build_seal(
    binding: SealBinding,
    *,
    reason: str | None,
    observed_from_ms: int,
    observed_to_ms: int,
    issued_at: int,
) -> bytes:
    """Содержимое файла печати (`reason` None — PASS); проверяется тем же разбором, что и у
    исполнителя."""
    doc = {
        **binding.to_json(),
        "format": FORMAT,
        "verdict": PASS if reason is None else FAIL,
        "reason": reason,
        "observed_from_ms": observed_from_ms,
        "observed_to_ms": observed_to_ms,
        "issued_at": issued_at,
        "expires_at": issued_at + TTL_S,
    }
    raw = canonical(doc) + b"\n"
    parse_seal(raw)
    return raw
