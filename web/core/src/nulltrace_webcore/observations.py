"""Снимок наблюдений `nulltrace-obs/1` (T-028 §7; контракт v2 ред. 4 §2, §5, §8) и `nulltrace-obs/2`
(T-030 §6: GRAY_BOX — шаги `AUTH_*` и роль шага `rl`; BLACK_BOX остаётся на `/1` теми же байтами).

Один модуль для обеих сторон:

- исполнитель строит неизменяемый снимок (`build`): элементы проверяются по схеме, канонизируются
  один раз, упорядочиваются, жадно разбиваются на страницы; digest связывает элементы с аудитом,
  планом и версиями движков (заголовок §8.1). Ответы `observations` собираются из сохранённых
  байтов (`Snapshot.page_json`) — повторная выдача возвращает те же байты без обращения к ZAP;
- клиент (backend, шаг 5 §15) проверяет загруженные страницы (`verify`): схема и длина каждого
  элемента, байты страницы, жадность разбиения (§8.4), канонический порядок, счётчики, `F.i` < N
  и digest.

В элементах нет конкретных путей, значений параметров, заголовков, тел, `Location` и свободного
текста ZAP: схема перечисляет поля исчерпывающе, остальное — нарушение.
"""

from __future__ import annotations

import hashlib
import itertools
import json
import re
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from nulltrace_webcore.manifest import ID_RE, ManifestError, parse_template

FORMAT = "nulltrace-obs/1"  # BLACK_BOX: `i` — номер среди шагов ROUTE
FORMAT_V2 = "nulltrace-obs/2"  # GRAY_BOX: `i` — номер шага всего плана, есть роль `rl`
FORMATS = frozenset({FORMAT, FORMAT_V2})
ZAP_VERSION = "2.17.1"  # ред. 4 §8.1: единственная допустимая версия ZAP
MAX_STEPS = 200  # = шагов плана (MAX_ROUTES)
MAX_STEPS_V2 = 204  # маршруты и четыре действия аутентификации
ROUTE = "ROUTE"
AUTH_METHODS = {  # роль `AUTH_*` → единственный допустимый метод (web-stand/1)
    "AUTH_LOGIN": "POST",
    "AUTH_VERIFY": "GET",
    "AUTH_LOGOUT": "POST",
    "AUTH_POST_LOGOUT_VERIFY": "GET",
}
MAX_FINDINGS = 5000  # T-015
MAX_ITEM_BYTES = 1024
MAX_PAGE_BYTES = 12288  # сумма (длина элемента + 1) на странице
MAX_PAGES = 64
MAX_TEMPLATE = 512

METHODS = frozenset({"GET", "HEAD"})
REDIRECTS = frozenset({"IN_SCOPE", "OUT_OF_SCOPE", "AMBIGUOUS", "NONE"})  # §8.3
RISK = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3}  # `rk`
CONFIDENCE = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CONFIRMED": 4}  # `cf`
ALERT_REF_RE = re.compile(r"[0-9]{1,6}(-[0-9]{1,3})?")
STEP_KEYS = frozenset({"t", "i", "rid", "m", "tp", "s", "rd"})
STEP_KEYS_V2 = STEP_KEYS | {"rl"}
FINDING_KEYS = frozenset({"t", "i", "r", "pl", "rk", "cf", "cwe"})


class ObservationsError(ValueError):
    """Нарушение схемы, порядка, разбиения или digest: исполнитель — `ANALYSIS_FAILED`, клиент —
    нарушение протокола (`ANALYSIS_FAILED` backend)."""


class ObservationsLimitError(ObservationsError):
    """`F` > 5 000 или > 64 страниц: исполнитель — `LIMIT_EXCEEDED` (ред. 4 §2)."""


# --- элементы ------------------------------------------------------------------------------------


def _is_int(value: Any, low: int, high: int) -> bool:
    return type(value) is int and low <= value <= high  # bool — подкласс int: исключается


def _template_ok(value: Any) -> bool:
    try:
        parse_template(value)
    except ManifestError:
        return False
    return True


def _step_ok(item: dict[str, Any]) -> bool:
    status, rd = item["s"], item["rd"]
    if not _is_int(status, 200, 599) or status == 504:
        return False
    redirect_ok = rd in REDIRECTS if 300 <= status <= 399 else rd is None
    role = item.get("rl", ROUTE)  # `/1` роли не содержит: все шаги — ROUTE
    if role == ROUTE:
        kind_ok = (
            isinstance(item["rid"], str)
            and ID_RE.fullmatch(item["rid"]) is not None
            and item["m"] in METHODS
        )
    else:
        kind_ok = (
            isinstance(role, str)
            and role in AUTH_METHODS
            and item["rid"] is None
            and item["m"] == AUTH_METHODS[role]
        )
    return (
        redirect_ok
        and kind_ok
        and _is_int(item["i"], 0, max_steps("rl" in item) - 1)
        and _template_ok(item["tp"])
    )


def max_steps(v2: bool) -> int:
    return MAX_STEPS_V2 if v2 else MAX_STEPS


def _finding_ok(item: dict[str, Any], limit: int) -> bool:
    ref, plugin, cwe = item["r"], item["pl"], item["cwe"]
    return (
        _is_int(item["i"], 0, limit - 1)
        and isinstance(ref, str)
        and ALERT_REF_RE.fullmatch(ref) is not None
        and _is_int(plugin, 0, 999999)
        and ref.split("-", 1)[0] == str(plugin)  # числовая часть `r` до `-` = `pl`
        and _is_int(item["rk"], 0, 3)
        and _is_int(item["cf"], 1, 4)
        and (cwe is None or _is_int(cwe, 1, 99999))
    )


def canonical_item(item: dict[str, Any]) -> bytes:
    """Каноническая форма (§2): ключи по алфавиту, без пробелов, только ASCII."""
    return json.dumps(item, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "ascii"
    )


def check_item(item: Any, fmt: str | None = None) -> bytes:
    """Элемент по схеме §2 → каноническая форма ≤ 1 024 байт; иначе `ObservationsError`.

    `fmt` — формат снимка; None — любой из известных (кадр ответа `observations` формата не несёт,
    точную сверку выполняет `verify` по заголовку)."""
    if fmt is not None and fmt not in FORMATS:
        raise ObservationsError("item: format")
    if not isinstance(item, dict):
        raise ObservationsError("item: not an object")
    kind = item.get("t")
    if kind == "S":
        schemas = {FORMAT: (STEP_KEYS,), FORMAT_V2: (STEP_KEYS_V2,)}
        allowed = schemas[fmt] if fmt is not None else (STEP_KEYS, STEP_KEYS_V2)
        ok = any(set(item) == keys for keys in allowed) and _step_ok(item)
    elif kind == "F":
        ok = set(item) == FINDING_KEYS and _finding_ok(item, max_steps(fmt != FORMAT))
    else:
        ok = False
    if not ok:
        raise ObservationsError(f"item: schema ({kind!r})")
    data = canonical_item(item)
    if len(data) > MAX_ITEM_BYTES:
        raise ObservationsError("item: too long")
    return data


def finding_key(item: dict[str, Any]) -> tuple[int, int, str, int, int, int]:
    """Порядок `F` (§2): (`i`, `pl`, `r`, `rk`, `cf`, `cwe`), `null` < любого целого."""
    cwe = item["cwe"]
    return item["i"], item["pl"], item["r"], item["rk"], item["cf"], -1 if cwe is None else cwe


def step_item(
    i: int, rid: str, method: str, template: str, status: int, rd: str | None
) -> dict[str, Any]:
    return {"t": "S", "i": i, "rid": rid, "m": method, "tp": template, "s": status, "rd": rd}


def step_item_v2(
    i: int, role: str, rid: str | None, method: str, template: str, status: int, rd: str | None
) -> dict[str, Any]:
    return {
        "t": "S",
        "i": i,
        "rl": role,
        "rid": rid,
        "m": method,
        "tp": template,
        "s": status,
        "rd": rd,
    }


def finding_item(
    i: int, ref: str, plugin: int, risk: str, confidence: str, cwe: int | None
) -> dict[str, Any]:
    """Находка; `risk`/`confidence` — значения `RISK`/`CONFIDENCE` (иначе `ObservationsError`)."""
    if risk not in RISK or confidence not in CONFIDENCE:
        raise ObservationsError("item: risk or confidence")
    return {
        "t": "F",
        "i": i,
        "r": ref,
        "pl": plugin,
        "rk": RISK[risk],
        "cf": CONFIDENCE[confidence],
        "cwe": cwe,
    }


# --- заголовок, digest, страницы ------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Header:
    """Привязка снимка (§8.1): не передаётся страницами, клиент строит его сам."""

    audit_id: uuid.UUID
    plan_digest: str
    engine_version: str
    zap_version: str = ZAP_VERSION
    format: str = FORMAT

    def canonical(self) -> bytes:
        return canonical_item(
            {
                "audit_id": str(self.audit_id),
                "engine_version": self.engine_version,
                "format": self.format,
                "plan_digest": self.plan_digest,
                "zap_version": self.zap_version,
            }
        )


def digest(header: Header, items: Sequence[bytes]) -> str:
    """`sha256:` + SHA-256(`h` + `\\n` + `c_1` + `\\n` + … + `c_K` + `\\n`) (§8.1)."""
    h = hashlib.sha256(header.canonical() + b"\n")
    for data in items:
        h.update(data + b"\n")
    return "sha256:" + h.hexdigest()


def paginate(items: Sequence[bytes]) -> tuple[tuple[bytes, ...], ...]:
    """Жадное разбиение (§2): сумма (длина + 1) на странице ≤ 12 288; страниц 1…64."""
    pages: list[tuple[bytes, ...]] = []
    page: list[bytes] = []
    size = 0
    for data in items:
        need = len(data) + 1
        if page and size + need > MAX_PAGE_BYTES:
            pages.append(tuple(page))
            page, size = [], 0
        page.append(data)
        size += need
    if page:
        pages.append(tuple(page))
    if not 1 <= len(pages) <= MAX_PAGES:
        raise ObservationsLimitError("pages")
    return tuple(pages)


# --- снимок исполнителя ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Summary:
    """Сводка снимка для `result.observations` (§8.1): остаётся в записи задания и после
    вытеснения страниц (`EXPIRED`); компактна — записей до 10 000 (T-027 §6)."""

    plan_digest: str
    engine_version: str
    zap_version: str
    steps: int
    findings: int
    pages: int
    digest: str
    format: str = FORMAT

    def to_json(self) -> dict[str, Any]:
        return {
            "format": self.format,
            "plan_digest": self.plan_digest,
            "engine_version": self.engine_version,
            "zap_version": self.zap_version,
            "steps": self.steps,
            "findings": self.findings,
            "pages": self.pages,
            "digest": self.digest,
        }


@dataclass(frozen=True, slots=True)
class Snapshot:
    """Неизменяемый снимок (§5): готовые канонические элементы по страницам и сводка."""

    header: Header
    steps: int
    findings: int
    pages: tuple[tuple[bytes, ...], ...]
    digest: str

    def brief(self) -> Summary:
        h = self.header
        return Summary(
            h.plan_digest,
            h.engine_version,
            h.zap_version,
            self.steps,
            self.findings,
            len(self.pages),
            self.digest,
            h.format,
        )

    def summary(self) -> dict[str, Any]:
        """`result.observations` при `COMPLETED` (§8.1)."""
        return self.brief().to_json()

    def page_json(self, page: int) -> bytes:
        """JSON-массив `items` страницы из сохранённых байтов (без повторной канонизации)."""
        return b"[" + b",".join(self.pages[page]) + b"]"


def build(
    header: Header, steps: Sequence[dict[str, Any]], findings: Sequence[dict[str, Any]]
) -> Snapshot:
    """Снимок из проверенных результатов (§5). `S` — по одному на шаг плана, `i` = 0…N−1 по порядку;
    `F` упорядочиваются канонически (совпадающие сохраняются подряд). Нарушение —
    `ObservationsError`, лимиты — `ObservationsLimitError`."""
    n = len(steps)
    if not 1 <= n <= max_steps(header.format != FORMAT):
        raise ObservationsError("steps count")
    if len(findings) > MAX_FINDINGS:
        raise ObservationsLimitError("findings")
    items = [check_item(s, header.format) for s in steps]
    if [s["i"] for s in steps] != list(range(n)):
        raise ObservationsError("steps order")
    checked = [(check_item(f, header.format), f) for f in findings]
    if any(f["i"] >= n for _, f in checked):
        raise ObservationsError("finding step")
    items += [data for data, _ in sorted(checked, key=lambda pair: finding_key(pair[1]))]
    return Snapshot(header, n, len(findings), paginate(items), digest(header, items))


# --- проверка клиента -----------------------------------------------------------------------------


def check_page(items: Any, fmt: str | None = None) -> tuple[bytes, ...]:
    """Страница ответа `observations`: непустой список элементов по схеме, байты ≤ 12 288."""
    if not isinstance(items, list) or not items:
        raise ObservationsError("page: empty")
    out = tuple(check_item(item, fmt) for item in items)
    if sum(len(data) + 1 for data in out) > MAX_PAGE_BYTES:
        raise ObservationsError("page: too large")
    return out


def verify(
    header: Header, steps: int, findings: int, digest_value: str, pages: Sequence[Sequence[Any]]
) -> list[dict[str, Any]]:
    """Клиент (§6, §8.1, §8.4): страницы 0…P−1 → элементы в каноническом порядке. Проверяются
    схема, байты и жадность разбиения, порядок (`S` с `i` = 0…N−1, затем `F` по ключу), счётчики,
    `F.i` < N и digest с заголовком. Любое нарушение — `ObservationsError`. Семантика плана
    (`rid`, `m`, `tp` шага `i` — сохранённый `AuditPlan`) — у вызывающего (backend, шаг 5)."""
    if not 1 <= len(pages) <= MAX_PAGES:
        raise ObservationsError("pages count")
    encoded = [check_page(list(page), header.format) for page in pages]
    for p in range(len(encoded) - 1):  # §8.4: первый элемент следующей страницы не помещался
        used = sum(len(data) + 1 for data in encoded[p])
        if used + len(encoded[p + 1][0]) + 1 <= MAX_PAGE_BYTES:
            raise ObservationsError("pages: not greedy")
    items = [item for page in pages for item in page]
    data = [c for page in encoded for c in page]
    count_s = sum(1 for item in items if item["t"] == "S")
    head = items[:count_s]
    if (
        count_s != steps
        or any(item["t"] != "S" for item in head)
        or [item["i"] for item in head] != list(range(steps))
    ):
        raise ObservationsError("steps")
    tail = items[count_s:]
    if len(tail) != findings or any(item["t"] != "F" or item["i"] >= steps for item in tail):
        raise ObservationsError("findings")
    keys = [finding_key(item) for item in tail]
    if any(a > b for a, b in itertools.pairwise(keys)):
        raise ObservationsError("findings order")
    if digest(header, data) != digest_value:
        raise ObservationsError("digest")
    return items
