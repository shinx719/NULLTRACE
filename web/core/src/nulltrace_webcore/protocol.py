"""Протокол сокета v2 backend ↔ web-executor (T-027).

Контракт — `docs/architecture/T-027-web-transport-v2.md`. Единственный кодек для обеих сторон:
сервер разбирает запросы (`decode_request`) и кодирует ответы (`encode_reply`), клиент кодирует
запросы (`encode_request`) и проверяет ответы (`decode_reply`).

Кадр — один JSON-объект UTF-8 и перевод строки, **не длиннее 16 384 байт включая перевод строки**, в
обе стороны. Разбор строгий: повторные ключи, `NaN`/`Infinity`, не-объект, неизвестные и недостающие
поля, `v`, не равное целому 2, — ошибка. В протоколе нет URL, хостов, портов, шаблонов, тел,
заголовков, команд и секретов: таких полей нет в схемах, поэтому они отклоняются как неизвестные.
"""

from __future__ import annotations

import enum
import hashlib
import json
import re
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from nulltrace_webcore import observations as obs

VERSION = 2
MAX_FRAME_BYTES = 16384  # включая завершающий `\n`
IO_TIMEOUT_S = 5.0
MAX_ROUTES = 200
MAX_STEPS = MAX_ROUTES + 4  # маршруты + действия аутентификации (web-policy/1)
MAX_RECORDS = 10000  # записи заданий и «надгробий» экземпляра (без вытеснения, §6)
MAX_POLICIES = 8

UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
ID_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,31}")  # stand_id, route_id, secret_slot (как web-stand/1)
DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")
POLICY_RE = re.compile(r"[a-z][a-z0-9-]{0,31}/[1-9][0-9]{0,3}")
TICKET_RE = re.compile(r"[0-9a-f]{32}")
ENGINE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,63}")


class State(enum.StrEnum):
    RUNNING = "RUNNING"
    STOPPING = "STOPPING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    STOPPED = "STOPPED"
    UNKNOWN = "UNKNOWN"


TERMINAL = frozenset({State.COMPLETED, State.FAILED, State.STOPPED})


class Mode(enum.StrEnum):
    BLACK_BOX = "BLACK_BOX"
    GRAY_BOX = "GRAY_BOX"  # формат допускает; исполнитель T-027 отклоняет (MODE_NOT_SUPPORTED)


class ErrorCode(enum.StrEnum):
    BAD_REQUEST = "BAD_REQUEST"
    TOO_LARGE = "TOO_LARGE"
    INTERNAL = "INTERNAL"
    INSTANCE_MISMATCH = "INSTANCE_MISMATCH"
    SHUTTING_DOWN = "SHUTTING_DOWN"
    BUSY = "BUSY"
    NOT_FINISHED = "NOT_FINISHED"
    ENGINE_UNAVAILABLE = "ENGINE_UNAVAILABLE"
    CAPACITY_EXHAUSTED = "CAPACITY_EXHAUSTED"
    JOB_CONFLICT = "JOB_CONFLICT"
    POLICY_UNSUPPORTED = "POLICY_UNSUPPORTED"
    STAND_MISMATCH = "STAND_MISMATCH"
    MANIFEST_MISMATCH = "MANIFEST_MISMATCH"
    UNKNOWN_ROUTE = "UNKNOWN_ROUTE"
    MODE_NOT_SUPPORTED = "MODE_NOT_SUPPORTED"
    PLAN_MISMATCH = "PLAN_MISMATCH"
    AREA_UNCONFIRMED = "AREA_UNCONFIRMED"
    # T-028 ред. 4 §4: отказы операции `observations`
    NOT_FOUND = "NOT_FOUND"
    NO_OBSERVATIONS = "NO_OBSERVATIONS"
    EXPIRED = "EXPIRED"
    PAGE_OUT_OF_RANGE = "PAGE_OUT_OF_RANGE"


# Причины отказа `admit` (поле `reason`).
ADMIT_REASONS = frozenset(
    {
        ErrorCode.ENGINE_UNAVAILABLE,
        ErrorCode.POLICY_UNSUPPORTED,
        ErrorCode.STAND_MISMATCH,
        ErrorCode.MANIFEST_MISMATCH,
        ErrorCode.UNKNOWN_ROUTE,
        ErrorCode.MODE_NOT_SUPPORTED,
        ErrorCode.PLAN_MISMATCH,
        ErrorCode.AREA_UNCONFIRMED,
    }
)


class ResultError(enum.StrEnum):
    """`error_code` результата FAILED."""

    AREA_CHANGED = "AREA_CHANGED"
    STEP_FAILED = "STEP_FAILED"
    TIMEOUT = "TIMEOUT"
    INTERNAL = "INTERNAL"
    ANALYSIS_FAILED = "ANALYSIS_FAILED"  # T-028 ред. 4 §1: отказ §4.1 или нарушение §5
    LIMIT_EXCEEDED = "LIMIT_EXCEEDED"  # T-028 ред. 4 §1: лимиты T-015 при доказанном прекращении
    AUTH_FAILED = "AUTH_FAILED"  # T-030 §4: слот, вход, проверка или выход не соответствуют плану


class SessionState(enum.StrEnum):
    """`result.session_state` (T-030 §4): тестовая сессия GRAY_BOX; BLACK_BOX — null."""

    NOT_OPENED = "NOT_OPENED"  # доказано: запрос входа не отправлялся
    TERMINATED = "TERMINATED"  # контрольный запрос с прежними cookies получил ожидаемый отказ
    NOT_TERMINATED = "NOT_TERMINATED"  # завершение сессии не доказано


# Коды отказа (`ok: false`), допустимые для операции (контракт §4–§6); иной — нарушение протокола.
_COMMON_ERRORS = frozenset({ErrorCode.BAD_REQUEST, ErrorCode.TOO_LARGE, ErrorCode.INTERNAL})
_ADDRESSED_ERRORS = _COMMON_ERRORS | {ErrorCode.INSTANCE_MISMATCH}
OP_ERRORS: dict[str, frozenset[ErrorCode]] = {
    "ping": _COMMON_ERRORS | {ErrorCode.SHUTTING_DOWN},
    "quiesced": _COMMON_ERRORS,  # T-028 ZAP-09: только хост (`area-check.sh check`)
    "seal_pending": _COMMON_ERRORS,  # T-028 GATE-I02: только хост (`area-check.sh seal`)
    "admit": _COMMON_ERRORS | {ErrorCode.SHUTTING_DOWN},  # отказы проверки — поле `reason`
    "submit": _ADDRESSED_ERRORS
    | ADMIT_REASONS
    | {
        ErrorCode.JOB_CONFLICT,
        ErrorCode.SHUTTING_DOWN,
        ErrorCode.CAPACITY_EXHAUSTED,
        ErrorCode.BUSY,
    },
    "status": _ADDRESSED_ERRORS,
    "stop": _ADDRESSED_ERRORS | {ErrorCode.CAPACITY_EXHAUSTED},
    "revoke": _ADDRESSED_ERRORS | {ErrorCode.CAPACITY_EXHAUSTED},
    "result": _ADDRESSED_ERRORS | {ErrorCode.NOT_FINISHED},
    # ред. 4 §4: без `instance` в запросе — без INSTANCE_MISMATCH
    "observations": _COMMON_ERRORS
    | {
        ErrorCode.NOT_FINISHED,
        ErrorCode.NOT_FOUND,
        ErrorCode.NO_OBSERVATIONS,
        ErrorCode.EXPIRED,
        ErrorCode.PAGE_OUT_OF_RANGE,
    },
}
RESERVED_REPLY_FIELDS = frozenset({"v", "ok", "instance"})


def _member[E: enum.StrEnum](value: Any, kind: type[E]) -> E | None:
    """Член перечисления или `None`; не-строка (массив, объект, число) — `None`, без исключения."""
    if not isinstance(value, str):
        return None
    try:
        return kind(value)
    except ValueError:
        return None


class ProtocolError(Exception):
    """Запрос отклоняется сервером с кодом `code`."""

    def __init__(self, code: ErrorCode) -> None:
        super().__init__(code.value)
        self.code = code


class ReplyError(Exception):
    """Нарушение протокола в ответе: для клиента — неопределённость, не подтверждение (D-018 C3)."""


class FrameError(ReplyError):
    """Ошибка кадрирования ответа (`transport.call`): неполный кадр (конец потока до `\\n`),
    переполненный (лимит без `\\n`) или некорректно ограниченный (данные после `\\n`). Сбой
    обмена, а не содержимое: при загрузке `observations` (ред. 4 §6) — повтор, как ошибка
    транспорта. Полный корректно ограниченный кадр с нарушением схемы — `ReplyError`, без повтора.
    """


class FrameTooLargeError(Exception):
    """Сообщение не укладывается в кадр: не отправляется."""


# --- строгий JSON ---------------------------------------------------------------------------------


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate key")
        out[key] = value
    return out


def _no_constants(name: str) -> Any:
    raise ValueError(f"non-finite number {name}")


def loads_strict(text: str) -> Any:
    return json.loads(text, object_pairs_hook=_no_duplicates, parse_constant=_no_constants)


def canonical(doc: Any) -> bytes:
    return json.dumps(doc, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def _frame(doc: dict[str, Any]) -> bytes:
    data = (
        json.dumps(doc, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode() + b"\n"
    )
    if len(data) > MAX_FRAME_BYTES:
        raise FrameTooLargeError(len(data))
    return data


def _unframe(raw: bytes) -> Any:
    """Кадр (с `\\n`) → объект; размер проверяется до разбора."""
    if len(raw) > MAX_FRAME_BYTES:
        raise ProtocolError(ErrorCode.TOO_LARGE)
    if not raw.endswith(b"\n") or b"\n" in raw[:-1]:
        raise ProtocolError(ErrorCode.BAD_REQUEST)
    try:
        return loads_strict(raw[:-1].decode("utf-8"))
    except (
        UnicodeDecodeError,
        ValueError,
        RecursionError,
    ):  # RecursionError — чрезмерная вложенность
        raise ProtocolError(ErrorCode.BAD_REQUEST) from None


# --- проверки значений ----------------------------------------------------------------------------


def _is_str(value: Any, pattern: re.Pattern[str]) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _is_int(value: Any, low: int, high: int) -> bool:
    return type(value) is int and low <= value <= high  # bool — подкласс int: исключается


def _keys(obj: dict[str, Any], keys: Sequence[str]) -> bool:
    return set(obj) == set(keys)


# Привязка печати `area-seal/1` (T-028 §28.7.14): поля и форматы — здесь и в `seal.py`.
SEAL_BINDING: dict[str, re.Pattern[str]] = {
    "area": ID_RE,
    "stand_id": ID_RE,
    "instance": UUID_RE,
    "audit_id": UUID_RE,
    "ticket_digest": DIGEST_RE,
    "attestation_digest": DIGEST_RE,
    "identity_digest": DIGEST_RE,  # отпечаток развёртывания (`fingerprint_digest` билета)
    "gate_boot": UUID_RE,
    "run_id": UUID_RE,
    "result_digest": DIGEST_RE,
}


def seal_binding_ok(doc: Any) -> bool:
    return (
        isinstance(doc, dict)
        and _keys(doc, tuple(SEAL_BINDING))
        and all(_is_str(doc[k], rx) for k, rx in SEAL_BINDING.items())
    )


def _route_ids(value: Any) -> tuple[str, ...] | None:
    if not isinstance(value, list) or not 1 <= len(value) <= MAX_ROUTES:
        return None
    if not all(_is_str(r, ID_RE) for r in value) or len(set(value)) != len(value):
        return None
    return tuple(value)


# --- запросы --------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Job:
    audit_id: uuid.UUID
    mode: Mode
    stand_id: str
    manifest_digest: str
    policy_version: str
    plan_digest: str
    route_ids: tuple[str, ...]
    secret_slot: str | None

    def to_json(self) -> dict[str, Any]:
        return {
            "audit_id": str(self.audit_id),
            "mode": self.mode.value,
            "stand_id": self.stand_id,
            "manifest_digest": self.manifest_digest,
            "policy_version": self.policy_version,
            "plan_digest": self.plan_digest,
            "route_ids": list(self.route_ids),
            "secret_slot": self.secret_slot,
        }

    @property
    def digest(self) -> str:
        """`job_digest`: SHA-256 канонического JSON задания (сравнение повторов `submit`)."""
        return "sha256:" + hashlib.sha256(canonical(self.to_json())).hexdigest()


JOB_FIELDS = (
    "audit_id",
    "mode",
    "stand_id",
    "manifest_digest",
    "policy_version",
    "plan_digest",
    "route_ids",
    "secret_slot",
)


@dataclass(frozen=True, slots=True)
class Ping:
    op = "ping"


@dataclass(frozen=True, slots=True)
class Quiesced:
    """T-028 ZAP-09: нет активного прогона, и запуск невозможен, пока есть маркер области."""

    op = "quiesced"


@dataclass(frozen=True, slots=True)
class SealPending:
    """T-028 GATE-I02: привязка печати `area-seal/1`, которой ждёт активный прогон, или null.
    Публичное состояние задания при этом — RUNNING."""

    op = "seal_pending"


@dataclass(frozen=True, slots=True)
class Admit:
    revision_id: uuid.UUID
    stand_id: str
    manifest_digest: str
    policy_version: str
    route_ids: tuple[str, ...]
    op = "admit"


@dataclass(frozen=True, slots=True)
class Submit:
    instance: uuid.UUID
    job: Job
    op = "submit"


@dataclass(frozen=True, slots=True)
class Addressed:
    """`status`, `stop`, `revoke`, `result` — адресованы экземпляру (§11.1). `revoke` (T-030 §4) —
    остановка по отзыву области: ответ как у `stop`, но новых запросов к стенду нет, в том числе
    для выхода из тестовой сессии; действует и после `stop`."""

    op: str
    instance: uuid.UUID
    audit_id: uuid.UUID


@dataclass(frozen=True, slots=True)
class ObservationsPage:
    """Ред. 4 §4: страница снимка наблюдений; `instance` в запросе нет (сверяет клиент)."""

    audit_id: uuid.UUID
    page: int
    op = "observations"


Request = Ping | Quiesced | SealPending | Admit | Submit | Addressed | ObservationsPage
ADDRESSED_OPS = frozenset({"status", "stop", "revoke", "result"})


def _uuid(value: Any) -> uuid.UUID:
    if not _is_str(value, UUID_RE):  # только каноническая запись в нижнем регистре
        raise ProtocolError(ErrorCode.BAD_REQUEST)
    return uuid.UUID(value)


def _job(obj: Any) -> Job:
    if not isinstance(obj, dict) or not _keys(obj, JOB_FIELDS):
        raise ProtocolError(ErrorCode.BAD_REQUEST)
    routes = _route_ids(obj["route_ids"])
    slot = obj["secret_slot"]
    if (
        _member(obj["mode"], Mode) is None
        or not _is_str(obj["stand_id"], ID_RE)
        or not _is_str(obj["manifest_digest"], DIGEST_RE)
        or not _is_str(obj["policy_version"], POLICY_RE)
        or not _is_str(obj["plan_digest"], DIGEST_RE)
        or routes is None
        or not (slot is None or _is_str(slot, ID_RE))
    ):
        raise ProtocolError(ErrorCode.BAD_REQUEST)
    return Job(
        _uuid(obj["audit_id"]),
        Mode(obj["mode"]),
        obj["stand_id"],
        obj["manifest_digest"],
        obj["policy_version"],
        obj["plan_digest"],
        routes,
        slot,
    )


def decode_request(raw: bytes) -> Request:
    """Сервер: кадр запроса → запрос; `ProtocolError` — отказ с кодом."""
    obj = _unframe(raw)
    if not isinstance(obj, dict):
        raise ProtocolError(ErrorCode.BAD_REQUEST)
    version, op = obj.get("v"), obj.get("op")
    if type(version) is not int or version != VERSION or not isinstance(op, str):
        raise ProtocolError(ErrorCode.BAD_REQUEST)
    if op == "ping" and _keys(obj, ("v", "op")):
        return Ping()
    if op == "quiesced" and _keys(obj, ("v", "op")):
        return Quiesced()
    if op == "seal_pending" and _keys(obj, ("v", "op")):
        return SealPending()
    if op == "admit" and _keys(
        obj,
        ("v", "op", "revision_id", "stand_id", "manifest_digest", "policy_version", "route_ids"),
    ):
        routes = _route_ids(obj["route_ids"])
        if (
            routes is None
            or not _is_str(obj["stand_id"], ID_RE)
            or not _is_str(obj["manifest_digest"], DIGEST_RE)
            or not _is_str(obj["policy_version"], POLICY_RE)
        ):
            raise ProtocolError(ErrorCode.BAD_REQUEST)
        return Admit(
            _uuid(obj["revision_id"]),
            obj["stand_id"],
            obj["manifest_digest"],
            obj["policy_version"],
            routes,
        )
    if op == "submit" and _keys(obj, ("v", "op", "instance", "job")):
        return Submit(_uuid(obj["instance"]), _job(obj["job"]))
    if op in ADDRESSED_OPS and _keys(obj, ("v", "op", "instance", "audit_id")):
        return Addressed(op, _uuid(obj["instance"]), _uuid(obj["audit_id"]))
    if op == "observations" and _keys(obj, ("v", "op", "audit_id", "page")):
        if not _is_int(obj["page"], 0, obs.MAX_PAGES - 1):
            raise ProtocolError(ErrorCode.BAD_REQUEST)
        return ObservationsPage(_uuid(obj["audit_id"]), obj["page"])
    raise ProtocolError(ErrorCode.BAD_REQUEST)  # неизвестные операции и наборы полей


def encode_request(request: Request) -> bytes:
    """Клиент: запрос → кадр; `FrameTooLargeError` — не отправляется."""
    doc: dict[str, Any] = {"v": VERSION, "op": request.op}
    if isinstance(request, Admit):
        doc |= {
            "revision_id": str(request.revision_id),
            "stand_id": request.stand_id,
            "manifest_digest": request.manifest_digest,
            "policy_version": request.policy_version,
            "route_ids": list(request.route_ids),
        }
    elif isinstance(request, Submit):
        doc |= {"instance": str(request.instance), "job": request.job.to_json()}
    elif isinstance(request, Addressed):
        doc |= {"instance": str(request.instance), "audit_id": str(request.audit_id)}
    elif isinstance(request, ObservationsPage):
        doc |= {"audit_id": str(request.audit_id), "page": request.page}
    return _frame(doc)


# --- ответы ---------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class RawJson:
    """Готовый JSON поля ответа (ред. 4 §5): байты снимка вставляются в кадр как есть, без повторной
    сериализации — повторная выдача страницы даёт те же байты."""

    data: bytes


def encode_reply(instance: uuid.UUID, fields: dict[str, Any]) -> bytes:
    """Сервер: ответ `ok: true` → кадр; больше кадра — `FrameTooLargeError` (не отправляется).

    Служебные поля `v`, `ok`, `instance` задаёт только кодек: попытка их передать — `ValueError`.
    Значения `RawJson` дописываются в конец объекта как готовые байты.
    """
    if RESERVED_REPLY_FIELDS & fields.keys():
        raise ValueError("reserved reply field")
    plain = {k: v for k, v in fields.items() if not isinstance(v, RawJson)}
    doc = {"v": VERSION, "ok": True, "instance": str(instance), **plain}
    raw = [(k, v.data) for k, v in fields.items() if isinstance(v, RawJson)]
    if not raw:
        return _frame(doc)
    head = json.dumps(doc, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()
    tail = b"".join(b"," + json.dumps(k).encode() + b":" + data for k, data in raw)
    frame = head[:-1] + tail + b"}\n"
    if len(frame) > MAX_FRAME_BYTES:
        raise FrameTooLargeError(len(frame))
    return frame


def encode_error(instance: uuid.UUID, code: ErrorCode) -> bytes:
    return _frame({"v": VERSION, "ok": False, "instance": str(instance), "error": code.value})


@dataclass(frozen=True, slots=True)
class Reply:
    """Проверенный ответ: `ok`, экземпляр отвечающего и поля операции (или `error`)."""

    ok: bool
    instance: uuid.UUID
    fields: dict[str, Any]
    error: ErrorCode | None = None


REPLY_FIELDS: dict[str, tuple[str, ...]] = {
    "ping": (
        "available",
        "engine_version",
        "policy_versions",
        "stop_grace_s",
        "stand_id",
        "capacity_left",
    ),
    "quiesced": ("quiesced",),
    "seal_pending": ("pending",),
    "admit": ("admitted", "reason", "ticket_id"),
    "submit": ("audit_id", "state", "duplicate", "tombstone", "ticket_id"),
    "status": ("audit_id", "state"),
    "stop": ("audit_id", "state", "tombstone"),
    "revoke": ("audit_id", "state", "tombstone"),
    "result": (
        "audit_id",
        "state",
        "outcome",
        "error_code",
        "steps_total",
        "steps_done",
        "observations",  # ред. 4 §3, §8.1
        "session_state",  # T-030 §6
    ),
    "observations": ("audit_id", "page", "pages", "digest", "items"),  # ред. 4 §4
}
SUMMARY_FIELDS = (
    "format",
    "plan_digest",
    "engine_version",
    "zap_version",
    "steps",
    "findings",
    "pages",
    "digest",
)


def _bad(reason: str) -> ReplyError:
    return ReplyError(reason)


def _state(value: Any) -> State:
    state = _member(value, State)
    if state is None:
        raise _bad("state")
    return state


def _check_ping(f: dict[str, Any]) -> None:
    pol = f["policy_versions"]
    if (
        type(f["available"]) is not bool
        or not _is_str(f["engine_version"], ENGINE_RE)
        or not isinstance(pol, list)
        or not 1 <= len(pol) <= MAX_POLICIES
        or not all(_is_str(p, POLICY_RE) for p in pol)
        or len(set(pol)) != len(pol)
        or not _is_int(f["stop_grace_s"], 1, 60)
        or not _is_str(f["stand_id"], ID_RE)
        or not _is_int(f["capacity_left"], 0, MAX_RECORDS)
    ):
        raise _bad("ping")


def _check_quiesced(f: dict[str, Any]) -> None:
    if type(f["quiesced"]) is not bool:
        raise _bad("quiesced")


def _check_seal_pending(f: dict[str, Any]) -> None:
    if f["pending"] is not None and not seal_binding_ok(f["pending"]):
        raise _bad("pending")


def _check_admit(f: dict[str, Any]) -> None:
    admitted, reason, ticket = f["admitted"], f["reason"], f["ticket_id"]
    if type(admitted) is not bool:
        raise _bad("admit")
    if admitted:
        if reason is not None or not _is_str(ticket, TICKET_RE):
            raise _bad("admit")
    elif _member(reason, ErrorCode) not in ADMIT_REASONS or not (
        ticket is None or _is_str(ticket, TICKET_RE)
    ):
        raise _bad("admit")


def _check_submit(f: dict[str, Any]) -> None:
    state, dup, tomb, ticket = _state(f["state"]), f["duplicate"], f["tombstone"], f["ticket_id"]
    if type(dup) is not bool or type(tomb) is not bool or state is State.UNKNOWN:
        raise _bad("submit")
    if tomb and not (dup and state is State.STOPPED):
        raise _bad("submit: tombstone")
    if dup and ticket is not None:
        raise _bad("submit: duplicate")
    if not dup and (state is not State.RUNNING or not _is_str(ticket, TICKET_RE)):
        raise _bad("submit: new job")


def _check_stop(f: dict[str, Any]) -> None:
    state, tomb = _state(f["state"]), f["tombstone"]
    if type(tomb) is not bool or state is State.UNKNOWN or (tomb and state is not State.STOPPED):
        raise _bad("stop")


def _check_result(f: dict[str, Any]) -> None:
    state, outcome, err = _state(f["state"]), f["outcome"], f["error_code"]
    total, done = f["steps_total"], f["steps_done"]
    if not _is_int(total, 0, MAX_STEPS) or not _is_int(done, 0, MAX_STEPS) or done > total:
        raise _bad("result: steps")
    if state is State.UNKNOWN:
        if outcome is not None or err is not None or total or done or f["session_state"]:
            raise _bad("result: unknown")
        return
    if state not in TERMINAL or outcome != state.value:
        raise _bad("result: outcome")
    if state is State.FAILED:
        if _member(err, ResultError) is None:
            raise _bad("result: error_code")
    elif err is not None:
        raise _bad("result: error_code")
    if state is State.COMPLETED and not (total >= 1 and done == total):
        raise _bad("result: incomplete COMPLETED")  # выполнены все шаги плана
    session = f["session_state"]
    if session is not None and _member(session, SessionState) is None:
        raise _bad("result: session_state")
    summary = f["observations"]
    if state is not State.COMPLETED:
        if summary is not None:
            raise _bad("result: observations without COMPLETED")
        return
    if (
        not isinstance(summary, dict)
        or not _keys(summary, SUMMARY_FIELDS)
        or summary["format"] not in obs.FORMATS
        or (summary["format"] == obs.FORMAT_V2) != (session is not None)  # GRAY_BOX ⇔ сессия
        or not _is_str(summary["plan_digest"], DIGEST_RE)
        or not _is_str(summary["engine_version"], ENGINE_RE)
        or summary["zap_version"] != obs.ZAP_VERSION
        or summary["steps"] != total
        or not _is_int(summary["steps"], 1, obs.max_steps(session is not None))
        or not _is_int(summary["findings"], 0, obs.MAX_FINDINGS)
        or not _is_int(summary["pages"], 1, obs.MAX_PAGES)
        or not _is_str(summary["digest"], DIGEST_RE)
    ):
        raise _bad("result: observations")


def _check_observations(f: dict[str, Any]) -> None:
    page, pages = f["page"], f["pages"]
    if (
        not _is_int(pages, 1, obs.MAX_PAGES)
        or not _is_int(page, 0, obs.MAX_PAGES - 1)
        or page >= pages
        or not _is_str(f["digest"], DIGEST_RE)
    ):
        raise _bad("observations")
    try:
        obs.check_page(f["items"])
    except obs.ObservationsError as exc:
        raise _bad(f"observations: {exc}") from None


_CHECKS = {
    "ping": _check_ping,
    "quiesced": _check_quiesced,
    "seal_pending": _check_seal_pending,
    "admit": _check_admit,
    "submit": _check_submit,
    "status": lambda f: _state(f["state"]),
    "stop": _check_stop,
    "revoke": _check_stop,
    "result": _check_result,
    "observations": _check_observations,
}


def decode_reply(op: str, raw: bytes, audit_id: uuid.UUID | None = None) -> Reply:
    """Клиент: кадр ответа на операцию `op` → проверенный ответ; `ReplyError` — нарушение протокола.

    Проверяются размер, строгий JSON, версия, `instance`, точный набор полей, значения и связи
    полей, совпадение `audit_id` с запросом. Сопоставление `instance` с адресатом — задача клиента
    (§6, §11.1).
    """
    try:
        obj = _unframe(raw)
    except ProtocolError as exc:
        raise _bad(f"frame: {exc.code.value}") from None
    if not isinstance(obj, dict) or type(obj.get("v")) is not int or obj.get("v") != VERSION:
        raise _bad("version")
    ok, inst = obj.get("ok"), obj.get("instance")
    if type(ok) is not bool or not _is_str(inst, UUID_RE):
        raise _bad("envelope")
    instance = uuid.UUID(inst)
    if op not in REPLY_FIELDS:
        raise _bad("op")
    if not ok:
        code = _member(obj.get("error"), ErrorCode)
        if not _keys(obj, ("v", "ok", "instance", "error")) or code not in OP_ERRORS[op]:
            raise _bad("error")
        return Reply(False, instance, {}, code)
    fields = {k: v for k, v in obj.items() if k not in ("v", "ok", "instance")}
    if not _keys(fields, REPLY_FIELDS[op]):
        raise _bad("fields")
    if "audit_id" in fields and (
        not _is_str(fields["audit_id"], UUID_RE)
        or (audit_id is not None and fields["audit_id"] != str(audit_id))
    ):
        raise _bad("audit_id")
    _CHECKS[op](fields)
    return Reply(True, instance, fields)
