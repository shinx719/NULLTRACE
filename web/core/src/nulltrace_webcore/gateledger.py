"""Проверка учёта gate исполнителем (T-028 §28.7.3, критерии 1–9; GATE-04a–e): чтение страницами с
фиксированной границей, целостность цепочек, итог по учёту и подтверждение `quiesced` (GATE-S02).

Перенос из модели `docs/research/evidence/T-028-zexp/gatecore.py` без изменения правил
(синхронность — `web/gate/tests/test_verify_sync.py`). Потребитель — исполнитель
(`nulltrace_webexec.egress`); модуль в `nulltrace_webcore`, потому что его используют и исполнитель,
и тесты службы gate.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Any, NamedTuple


# --- проверка исполнителем ---
class LedgerRead(NamedTuple):
    events: list[dict[str, Any]]
    boots: set[str]
    final: bool
    rseq_closed: int | None
    page_problems: list[str]
    broken: bool


Fetch = Callable[[int, int | None], dict[str, Any]]


def _read_range(
    fetch: Fetch, start: int, bound: int, tag: str, st: dict[str, Any], max_pages: int
) -> list[dict[str, Any]]:
    """Чтение `(start, bound]` с фиксированной границей. Конец — только `next == bound`; пустая
    страница раньше
    границы, иная граница в ответе, `total < bound`, пропуск или повтор `rseq` — нарушение (учёт
    неполон)."""
    out: list[dict[str, Any]] = []
    after = start
    for _ in range(max_pages):
        if after == bound:
            return out
        page = fetch(after, bound)
        st["boots"].add(page["boot"])
        st["broken"] = st["broken"] or bool(page.get("broken"))
        evs = page["events"]
        problems = st["problems"]
        if page.get("bound") != bound:
            problems.append(f"{tag}page-bound:{after}")
        if not isinstance(page.get("total"), int) or page["total"] < bound:
            problems.append(f"{tag}page-total:{after}")
        if [e.get("rseq") for e in evs] != list(range(after + 1, after + len(evs) + 1)):
            problems.append(f"{tag}page-rseq:{after}")
        if page.get("next") != after + len(evs) or page["next"] > bound:
            problems.append(f"{tag}page-next:{after}")
        if st["final"] and not page["final"]:
            problems.append(f"{tag}page-final:{after}")
        if page["final"]:
            st["final"] = True
            st["closed"].add(page["rseq_closed"])
        out.extend(evs)
        if not evs:
            problems.append(
                f"{tag}page-empty:{after}"
            )  # преждевременная пустая страница: next < bound
            return out
        if problems:
            return out
        after = page["next"]
    st["problems"].append(f"{tag}pages-unbounded")
    return out


def read_ledger(fetch: Fetch, max_pages: int = 10_000) -> LedgerRead:
    """Полное чтение учёта (GATE-04b, GATE-04d): `fetch(after, upto)` → страница.

    1. Граница доказательства: первый запрос без границы даёт `rseq_closed` (прогон CLOSED) — он и
    есть
       граница; до CLOSED граница — текущее число событий (справочное чтение, учёт не `final`).
    2. Диапазон доказательства `(0, rseq_closed]` читается с `upto = rseq_closed`: неизменен, рост
    хвоста на чтение
       не влияет, повтор страницы идентичен.
    3. Хвост `(rseq_closed, T]` — с границей `T` = `bound` одного запроса без границы (снимок длины
    хвоста). Хвост
       содержит только повторяемые отказы; открытый агрегат хвоста изменяем и в неизменяемый
       диапазон не входит.
    Конец каждого диапазона — только `next == bound`; иначе учёт неполон."""
    st: dict[str, Any] = {
        "boots": set(),
        "problems": [],
        "final": False,
        "closed": set(),
        "broken": False,
    }
    head = fetch(0, None)
    st["boots"].add(head["boot"])
    st["broken"] = bool(head.get("broken"))
    final = bool(head["final"])
    bound = head["rseq_closed"] if final else head["bound"]
    if final and not isinstance(bound, int):
        st["problems"].append("page-rseq-closed")
        bound = head["bound"]
    events = _read_range(fetch, 0, bound, "", st, max_pages)
    st["final"] = st["final"] or final
    if final and not st["problems"]:
        meta = fetch(bound, None)
        st["boots"].add(meta["boot"])
        tail_bound = meta["bound"]
        if not isinstance(tail_bound, int) or tail_bound < bound:
            st["problems"].append("tail-bound")
        else:
            events += _read_range(fetch, bound, tail_bound, "tail-", st, max_pages)
    closed = st["closed"] | ({head["rseq_closed"]} if final else set())
    if final and (len(closed) != 1 or None in closed):
        st["problems"].append("page-rseq-closed")
    rseq_closed = next(iter(closed)) if final and len(closed) == 1 else None
    return LedgerRead(events, st["boots"], st["final"], rseq_closed, st["problems"], st["broken"])


def snapshot(events: list[dict[str, Any]], boot: str) -> LedgerRead:
    """Учёт, полученный не страницами (тесты): одна загрузка, прогон закрыт, `rseq_closed` — по
    событию."""
    rc = next((e["rseq"] for e in events if e.get("ev") == "run-closed"), None)
    return LedgerRead(list(events), {boot}, True, rc, [], False)


REPEATABLE = ("permit-used", "permit-expired", "run-closed")
# Автомат цепочки разрешения (GATE-04a): фаза → событие → фаза. Конечные: revoked, expired, denied,
# failed, closed.
CHAIN: dict[str | None, dict[str, str]] = {
    None: {"permit": "issued"},
    "issued": {
        "revoke": "revoked",
        "expire": "expired",
        "admit": "admitted",
        "deny-transition": "denied",
    },
    "admitted": {"upstream-connect": "connected", "upstream-connect-failed": "failed"},
    "connected": {"upstream-request-sent": "sent", "upstream-closed": "closed"},
    "sent": {"upstream-response": "responded", "upstream-closed": "closed"},
    "responded": {"upstream-closed": "closed"},
}
TERMINAL = {"revoked", "expired", "denied", "failed", "closed"}
# Причина повторяемого отказа однозначно следует из фазы разрешения.
REPEAT_WHY = {"revoked": "run-closed", "expired": "permit-expired"}


def _repeatable(e: dict[str, Any]) -> bool:
    return e.get("ev") == "deny-aggregate" or (
        e.get("ev") == "deny" and e.get("transition") is False
    )


def verify_ledger(r: LedgerRead, *, boot: str) -> list[str]:
    """Целостность учёта прогона (§28.7.3, критерии 1–9). Пустой список — учёт полон. Классификация
    исходов
    О1–О6 (§28.7.5) — отдельно и только по полному учёту."""
    ev = r.events
    problems = list(r.page_problems)
    if r.boots != {boot}:
        problems.append("boot")
    if not r.final:
        problems.append("not-closed")
    if r.broken:
        problems.append("ledger-broken")
    if [e.get("rseq") for e in ev] != list(range(1, len(ev) + 1)):
        problems.append("rseq-gap")
    seqs = [e.get("seq") for e in ev]
    ints = [x for x in seqs if isinstance(x, int) and x > 0]
    if len(ints) != len(seqs) or ints != sorted(set(ints)):
        problems.append("seq-order")
    kinds = [e.get("ev") for e in ev]
    if not kinds or kinds[0] != "run-begin" or kinds.count("run-begin") != 1:
        problems.append("run-begin")
    if kinds.count("run-end") != 1 or kinds.count("run-closed") != 1:
        problems.append("run-end/closed")
        return problems
    i_end, i_closed = kinds.index("run-end"), kinds.index("run-closed")
    if i_end > i_closed:
        problems.append("closed-before-end")
    if r.rseq_closed != i_closed + 1:
        problems.append("rseq-closed")
    # GATE-04c: после run-closed — только повторяемые отказы и их агрегаты.
    tail = ev[i_closed + 1 :]
    for e in tail:
        if not _repeatable(e):
            problems.append(f"tail-event:{e.get('rseq')}")
    # Агрегаты: диапазон и закрывающее событие (GATE-04b).
    seen_agg = False
    for i, e in enumerate(ev):
        if e.get("ev") == "deny" and e.get("transition") is False and seen_agg:
            problems.append(f"deny-after-aggregate:{e.get('rseq')}")
        if e.get("ev") != "deny-aggregate":
            continue
        seen_agg = True
        n, why = e.get("count"), e.get("why")
        if (
            not isinstance(n, int)
            or n < 1
            or not isinstance(why, dict)
            or set(why) - set(REPEATABLE)
            or sum(why.values()) != n
        ):
            problems.append(f"aggregate-count:{e.get('rseq')}")
        if i < i_closed:
            cb = e.get("closed_by")
            if (
                e.get("open") is not False
                or cb != e.get("rseq", 0) + 1
                or cb > len(ev)
                or _repeatable(ev[cb - 1])
            ):
                problems.append(f"aggregate-range:{e.get('rseq')}")
        elif not (e.get("open") is True and e.get("closed_by") is None and i == len(ev) - 1):
            problems.append(
                f"aggregate-tail:{e.get('rseq')}"
            )  # хвостовой агрегат — только последний и открытый
    # GATE-04a: автомат цепочки каждого разрешения в диапазоне доказательства.
    phase: dict[Any, str] = {}
    steps: set[Any] = set()
    admits = deny_sum = 0
    for i, e in enumerate(ev[: i_closed + 1]):
        k, pid = e.get("ev"), e.get("permit_id")
        if k in ("run-begin", "run-end", "run-closed", "deny-aggregate"):
            if k == "deny-aggregate" and isinstance(e.get("count"), int):
                deny_sum += e["count"]
            continue
        if k == "deny" and e.get("transition") is False:
            deny_sum += 1
            want = REPEAT_WHY.get(phase.get(pid, ""), "permit-used")
            if pid not in phase or phase[pid] == "issued" or e.get("why") != want:
                problems.append(f"deny-repeat:{e.get('rseq')}")
            continue
        if k == "deny" and e.get("transition") is not True:
            problems.append(f"deny-kind:{e.get('rseq')}")
            continue
        key = "deny-transition" if k == "deny" else str(k)
        cur: str | None = phase.get(pid) if pid is not None else "?"
        nxt = CHAIN.get(cur, {}).get(key)
        if nxt is None:
            problems.append(f"chain:{pid}:{key}@{cur}:{e.get('rseq')}")
            continue
        if key == "permit":
            if e.get("step") in steps:
                problems.append(f"step-twice:{e.get('rseq')}")
            steps.add(e.get("step"))
            if i > i_end:
                problems.append(f"permit-after-end:{e.get('rseq')}")
        if key == "admit":
            admits += 1
            if i > i_end:
                problems.append(f"admit-after-end:{e.get('rseq')}")
        phase[pid] = nxt
    for pid, ph in phase.items():
        if ph not in TERMINAL:
            problems.append(f"chain-open:{pid}:{ph}")
    closed = ev[i_closed]
    if closed.get("admits") != admits:
        problems.append("admits-count")
    if closed.get("deny_total") != deny_sum:
        problems.append("deny-total")
    return problems


def outcome(problems: list[str], *, sent_with_permit: bool, completed: str = "COMPLETED") -> str:
    """Итог по учёту. Полный учёт — исход шагов. Неполный: если исполнитель отправил в ZAP хотя бы
    один запрос с
    разрешением, обмен со стендом мог начаться — `Unproven` (о допусках по неполному учёту не
    судим); иначе токены
    стенду не передавались — `FAILED/ANALYSIS_FAILED`."""
    if not problems:
        return completed
    return "UNPROVEN" if sent_with_permit else "FAILED/ANALYSIS_FAILED"


def confirm_quiesced(st: dict[str, Any], *, boot: str, run_id: str) -> bool:
    """GATE-S02, сторона исполнителя: прекращение приёма доказано для прогона `run_id` этой
    загрузки gate —
    тот же `boot` и `run_id`, прогон CLOSED, `quiesced = true`. Иная загрузка (перезапуск gate) или
    иной
    прогон не подтверждают прежний прогон."""
    return (
        st.get("boot") == boot
        and st.get("run_id") == run_id
        and st.get("run_state") == "CLOSED"
        and st.get("quiesced") is True
    )


def await_quiesced(
    get_state: Callable[[], dict[str, Any]],
    *,
    boot: str,
    run_id: str,
    timeout_s: float,
    interval_s: float = 0.05,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> str:
    """Опрос `/v1/state` до срока: `QUIESCED` или `UNPROVEN` (fail-closed). Сразу `UNPROVEN` — иной
    `boot`
    или иной текущий прогон: подтвердить прежний прогон больше нельзя. Ошибка чтения состояния —
    повтор
    до срока. GATE-I01: состояние, полученное после срока, не подтверждает прекращение; пауза не
    выходит за срок."""
    deadline = clock() + timeout_s
    while True:
        try:
            st: dict[str, Any] | None = get_state()
        except Exception:
            st = None
        if clock() > deadline:
            return "UNPROVEN"
        if st is not None:
            if confirm_quiesced(st, boot=boot, run_id=run_id):
                return "QUIESCED"
            if st.get("boot") != boot or st.get("run_id") != run_id:
                return "UNPROVEN"
        left = deadline - clock()
        if left <= 0:
            return "UNPROVEN"
        sleep(min(interval_s, left))
