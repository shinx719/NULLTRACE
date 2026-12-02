"""Протокол обмена backend ↔ lab-runner (D-018).

Транспорт — Unix Domain Socket. Одно соединение — один запрос и один ответ. Сообщение — один
JSON-объект в UTF-8, завершённый `\\n`, не длиннее `MAX_MESSAGE_BYTES`.

Запросы (все поля обязательны, неизвестные поля запрещены):
- `{"v": 1, "op": "ping"}`
- `{"v": 1, "op": "submit", "instance", "job": {...}}` — `job`: `audit_id`, `lab_profile_id`,
  `mode`, `scenario_version`;
  — `instance` — экземпляр исполнителя, полученный клиентом через `ping`. Если он не совпадает с
  текущим, задание отклоняется (`INSTANCE_MISMATCH`): неопределённый submit не может выполниться
  в новом экземпляре как новое задание (C1).
- `{"v": 1, "op": "status", "audit_id"}`
- `{"v": 1, "op": "stop", "audit_id"}`
- `{"v": 1, "op": "result", "audit_id"}`
- `{"v": 1, "op": "observations", "audit_id", "page"}` — страница наблюдений анализа (T-015,
  см. `results.py`); `page` — целое ≥ 0.

Ответы: `{"v": 1, "ok": true, ...}` либо `{"v": 1, "ok": false, "error": "<КОД>"}`.
`stop` для неизвестного `audit_id` создаёт запись-«надгробие» (STOPPED, прогон не запускался):
запоздавший `submit` с этим `audit_id` вернёт `duplicate` и не выполнится.
URL, команды, пути файлов и скрипты в протоколе отсутствуют и отклоняются как неизвестные поля.
"""

from __future__ import annotations

import enum
import json
import re
import uuid
from dataclasses import dataclass
from typing import Any

VERSION = 1
MAX_MESSAGE_BYTES = 4096
IO_TIMEOUT_S = 5.0

PROFILE_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
SCENARIO_RE = re.compile(r"^[a-z0-9][a-z0-9_./-]{0,63}$")
MODES = frozenset({"BLACK_BOX", "GRAY_BOX"})
OPS = frozenset({"ping", "submit", "status", "stop", "result", "observations"})
MAX_PAGES = 10000
JOB_FIELDS = frozenset({"audit_id", "lab_profile_id", "mode", "scenario_version"})


class JobState(enum.StrEnum):
    RUNNING = "RUNNING"
    STOPPING = "STOPPING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    STOPPED = "STOPPED"
    UNKNOWN = "UNKNOWN"


TERMINAL_STATES = frozenset({JobState.COMPLETED, JobState.FAILED, JobState.STOPPED})


class ErrorCode(enum.StrEnum):
    BAD_REQUEST = "BAD_REQUEST"
    TOO_LARGE = "TOO_LARGE"
    UNKNOWN_PROFILE = "UNKNOWN_PROFILE"
    SCENARIO_MISMATCH = "SCENARIO_MISMATCH"
    CREDENTIALS_UNAVAILABLE = "CREDENTIALS_UNAVAILABLE"
    BUSY = "BUSY"
    NOT_FINISHED = "NOT_FINISHED"
    INTERNAL = "INTERNAL"
    INSTANCE_MISMATCH = "INSTANCE_MISMATCH"
    SHUTTING_DOWN = "SHUTTING_DOWN"
    ENGINE_UNAVAILABLE = "ENGINE_UNAVAILABLE"  # движок анализа не готов: задание не принято (T-015)


class ProtocolError(Exception):
    def __init__(self, code: ErrorCode) -> None:
        super().__init__(code.value)
        self.code = code


@dataclass(frozen=True, slots=True)
class Job:
    audit_id: uuid.UUID
    lab_profile_id: str
    mode: str
    scenario_version: str


@dataclass(frozen=True, slots=True)
class Request:
    op: str
    audit_id: uuid.UUID | None = None
    job: Job | None = None
    instance: str | None = None  # submit: экземпляр, которому адресовано задание (C1)
    page: int | None = None  # observations: номер страницы


def _require_keys(obj: dict[str, Any], keys: frozenset[str]) -> None:
    if set(obj) != keys:
        raise ProtocolError(ErrorCode.BAD_REQUEST)


def _uuid(value: Any) -> uuid.UUID:
    if not isinstance(value, str) or len(value) != 36:
        raise ProtocolError(ErrorCode.BAD_REQUEST)
    try:
        parsed = uuid.UUID(value)
    except ValueError:
        raise ProtocolError(ErrorCode.BAD_REQUEST) from None
    if str(parsed) != value:  # только каноническая запись в нижнем регистре
        raise ProtocolError(ErrorCode.BAD_REQUEST)
    return parsed


def parse_job(obj: Any) -> Job:
    if not isinstance(obj, dict):
        raise ProtocolError(ErrorCode.BAD_REQUEST)
    _require_keys(obj, JOB_FIELDS)
    profile, mode, scenario = obj["lab_profile_id"], obj["mode"], obj["scenario_version"]
    if not isinstance(profile, str) or not PROFILE_RE.fullmatch(profile):
        raise ProtocolError(ErrorCode.BAD_REQUEST)
    if mode not in MODES:
        raise ProtocolError(ErrorCode.BAD_REQUEST)
    if not isinstance(scenario, str) or not SCENARIO_RE.fullmatch(scenario):
        raise ProtocolError(ErrorCode.BAD_REQUEST)
    return Job(_uuid(obj["audit_id"]), profile, str(mode), scenario)


def decode_request(raw: bytes) -> Request:
    if len(raw) > MAX_MESSAGE_BYTES:
        raise ProtocolError(ErrorCode.TOO_LARGE)
    try:
        obj = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ProtocolError(ErrorCode.BAD_REQUEST) from None
    if not isinstance(obj, dict):
        raise ProtocolError(ErrorCode.BAD_REQUEST)
    version, op = obj.get("v"), obj.get("op")
    # bool — подкласс int в Python: `true` не должно считаться версией 1.
    if type(version) is not int or version != VERSION or not isinstance(op, str) or op not in OPS:
        raise ProtocolError(ErrorCode.BAD_REQUEST)
    if op == "ping":
        _require_keys(obj, frozenset({"v", "op"}))
        return Request(op)
    if op == "submit":
        _require_keys(obj, frozenset({"v", "op", "instance", "job"}))
        instance = _uuid(obj["instance"])
        return Request(op, job=parse_job(obj["job"]), instance=str(instance))
    if op == "observations":
        _require_keys(obj, frozenset({"v", "op", "audit_id", "page"}))
        page = obj["page"]
        if type(page) is not int or not 0 <= page < MAX_PAGES:
            raise ProtocolError(ErrorCode.BAD_REQUEST)
        return Request(op, audit_id=_uuid(obj["audit_id"]), page=page)
    _require_keys(obj, frozenset({"v", "op", "audit_id"}))
    return Request(op, audit_id=_uuid(obj["audit_id"]))


def encode(message: dict[str, Any]) -> bytes:
    data = json.dumps({"v": VERSION, **message}, ensure_ascii=False, separators=(",", ":")).encode()
    if len(data) + 1 > MAX_MESSAGE_BYTES:
        data = json.dumps({"v": VERSION, "ok": False, "error": ErrorCode.TOO_LARGE.value}).encode()
    return data + b"\n"


def error(code: ErrorCode) -> dict[str, Any]:
    return {"ok": False, "error": code.value}
