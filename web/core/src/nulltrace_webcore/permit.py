"""Разрешение на проверку сайта `web-permit/1` (T-036; архитектура v0.3.0 §3.1; контракт —
`docs/architecture/T-036-external-contracts.md`).

Проверяются форма, срок и привязка к digest манифеста, но **не подлинность и не юридическая сила**:
«оператор заявил о разрешении». Имён, адресов и текста документа в файле нет — только SHA-256.

Время — только UTC с точностью до секунды; часы — местные с постоянным смещением от UTC (без базы
часовых поясов и перехода на летнее время). Начало включается, конец — нет.
"""

from __future__ import annotations

import enum
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from nulltrace_webcore.manifest import ID_RE, ManifestError, _keys, digest, read_json

SCHEMA = "web-permit/1"
MAX_PERMIT_BYTES = 16 * 1024
MAX_VALIDITY = timedelta(days=90)
BASES = ("OWNER", "WRITTEN_PERMISSION")

TOP_KEYS = frozenset(
    {
        "schema", "permit_id", "manifest_digest", "basis", "document_sha256", "valid_from",
        "valid_until", "hours", "hosting_rules_ack",
    }
)  # fmt: skip
HOURS_KEYS = frozenset({"utc_offset", "from", "to"})
DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")
TIME_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
OFFSET_RE = re.compile(r"([+-])(0[0-9]|1[0-4]):(00|15|30|45)")
CLOCK_RE = re.compile(r"([01][0-9]|2[0-3]):([0-5][0-9])|24:00")
DAY = timedelta(days=1)


class PermitState(enum.StrEnum):
    VALID = "VALID"
    NOT_YET_VALID = "NOT_YET_VALID"
    EXPIRED = "EXPIRED"


@dataclass(frozen=True, slots=True)
class SitePermit:
    permit_id: str
    digest: str
    manifest_digest: str
    basis: str
    document_sha256: str
    valid_from: datetime
    valid_until: datetime
    utc_offset: str
    hours_from: str
    hours_to: str

    def state(self, now: datetime) -> PermitState:
        """Срок действия без учёта часов: начало включается, конец — нет."""
        now = _aware(now)
        if now < self.valid_from:
            return PermitState.NOT_YET_VALID
        return PermitState.VALID if now < self.valid_until else PermitState.EXPIRED

    def allowed_until(self, now: datetime) -> datetime | None:
        """Момент, до которого разрешение и часы действуют непрерывно; None — сейчас нельзя."""
        now = _aware(now)
        if self.state(now) is not PermitState.VALID:
            return None
        local = now.astimezone(_offset(self.utc_offset))
        midnight = local.replace(hour=0, minute=0, second=0, microsecond=0)
        start, end = _clock(self.hours_from), _clock(self.hours_to)
        if end <= start:
            end += DAY  # окно через полночь
        for base in (midnight - DAY, midnight):
            if base + start <= local < base + end:
                if end - start == DAY:
                    return self.valid_until  # круглосуточно
                return min((base + end).astimezone(UTC), self.valid_until)
        return None


def _aware(now: datetime) -> datetime:
    if now.tzinfo is None:
        raise ValueError("время без часового пояса")
    return now.astimezone(UTC)


def _offset(text: str) -> timezone:
    m = OFFSET_RE.fullmatch(text)
    if m is None or text == "-00:00":
        raise ManifestError("hours.utc_offset: ±ЧЧ:ММ, от -14:00 до +14:00")
    delta = timedelta(hours=int(m[2]), minutes=int(m[3]))
    if delta > timedelta(hours=14):
        raise ManifestError("hours.utc_offset: ±ЧЧ:ММ, от -14:00 до +14:00")
    return timezone(-delta if m[1] == "-" else delta)


def _clock(text: str) -> timedelta:
    if CLOCK_RE.fullmatch(text) is None:
        raise ManifestError("hours: ЧЧ:ММ")
    return timedelta(hours=int(text[:2]), minutes=int(text[3:]))


def _time(value: Any, where: str) -> datetime:
    if isinstance(value, str) and TIME_RE.fullmatch(value):
        try:
            return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
        except ValueError:
            pass
    raise ManifestError(f"{where}: ГГГГ-ММ-ДДTЧЧ:ММ:ССZ (UTC)")


def _match(value: Any, pattern: re.Pattern[str], where: str) -> str:
    if not isinstance(value, str) or pattern.fullmatch(value) is None:
        raise ManifestError(f"{where}: недопустимое значение")
    return value


def parse(doc: Any) -> SitePermit:
    d = _keys(doc, TOP_KEYS, "permit")
    if d["schema"] != SCHEMA:
        raise ManifestError(f"schema: ожидается {SCHEMA}")
    if d["basis"] not in BASES:
        raise ManifestError("basis: OWNER или WRITTEN_PERMISSION")
    if d["hosting_rules_ack"] is not True:
        raise ManifestError("hosting_rules_ack: нужна отметка о правилах хостинга и CDN (true)")
    since, until = _time(d["valid_from"], "valid_from"), _time(d["valid_until"], "valid_until")
    if not timedelta(0) < until - since <= MAX_VALIDITY:
        raise ManifestError(f"срок разрешения: больше 0 и не больше {MAX_VALIDITY.days} дней")
    hours = _keys(d["hours"], HOURS_KEYS, "hours")
    if not all(isinstance(v, str) for v in hours.values()):
        raise ManifestError("hours: строки")
    _offset(hours["utc_offset"])
    if _clock(hours["from"]) == DAY or _clock(hours["from"]) == _clock(hours["to"]):
        raise ManifestError("hours: начало не 24:00 и не равно концу; круглосуточно — 00:00–24:00")
    permit_id = _match(d["permit_id"], ID_RE, "permit_id")
    manifest_digest = _match(d["manifest_digest"], DIGEST_RE, "manifest_digest")
    document_sha256 = _match(d["document_sha256"], DIGEST_RE, "document_sha256")
    return SitePermit(
        permit_id=permit_id,
        digest=digest(d),
        manifest_digest=manifest_digest,
        basis=d["basis"],
        document_sha256=document_sha256,
        valid_from=since,
        valid_until=until,
        utc_offset=hours["utc_offset"],
        hours_from=hours["from"],
        hours_to=hours["to"],
    )


def load_file(path: str | Path) -> SitePermit:
    return parse(read_json(path, MAX_PERMIT_BYTES))
