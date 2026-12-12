"""T-028 §28.7.3–§28.7.4 (AG-03, AG-05, GATE-01, GATE-04): модель состояний шлюза — прогон, разрешения, допуск,
идемпотентность, учёт с доказуемой полнотой.

Прототип для проверки модели (только изолированные тесты, `test_gatecore.py`); в область не интегрирован. Сеть
не используется: соединение со стендом выполняет вызывающий код между `admit` и `connected`/`connect_failed`.

Линеаризация (AG-03). Все переходы — под одной блокировкой, каждый пишет событие учёта:
- `admit` — допуск запроса к соединению: разрешение ISSUED → CONNECTING, `inflight += 1`. Допуск возможен только в
  прогоне OPEN. CONNECTING — активная незавершённая операция до `upstream-closed` или `upstream-connect-failed`.
- `run_end` — OPEN → CLOSING: новые допуски запрещены, все ISSUED → REVOKED; фиксируется `run-end`.
- CLOSING → CLOSED (событие `run-closed`) — только когда `inflight = 0`. После CLOSED допуск невозможен.

Идемпотентность (AG-05). Изменяющие вызовы несут `op_id`; кэш `(run_id, op_id)` живёт, пока прогон хранится
(не меньше `OP_TTL_S` после CLOSED). Повтор с тем же `op_id` и телом — сохранённый результат без нового действия;
тот же `op_id` с иным телом — `op-conflict`; второе разрешение на шаг не создаётся (`step-exists`). После сборки
прогона его `run_id` остаётся в списке использованных (до `MAX_RUNS_PER_BOOT` на загрузку): любой вызов по нему —
410 `run-gone`, `run/begin` с ним — 409 `run-exists`; прежняя операция не выполняется повторно никогда.

Учёт (GATE-04). У каждого прогона — собственная последовательность `rseq` = 1, 2, … без пропусков (и общий
монотонный `seq` для порядка между прогонами). Классы событий:
- **обязательные** — `run-begin`, `permit`, `revoke`, `expire`, `admit`, `deny` с переходом разрешения
  (CONSUMED → DENIED), `upstream-connect`, `upstream-connect-failed`, `upstream-request-sent`, `upstream-response`,
  `upstream-closed`, `run-end`, `run-closed`. Не подавляются никогда. Место резервируется заранее: при `run/begin` —
  под `run-begin`, `run-end`, `run-closed`; при выдаче разрешения — `STEP_EVENTS` под все события шага. Нет места —
  разрешение не выдаётся (`ledger-full`) до любого физического обращения; запись обязательного события без резерва —
  исключение (дефект), а не тихий пропуск.
- **повторяемые отказы** — `deny` без перехода разрешения (`no-permit` по токену прогона, `permit-used`,
  `permit-expired`, `run-closed` для отозванного). Первые `MAX_DENY_EVENTS` — отдельными событиями; далее —
  событие `deny-aggregate` с собственным `rseq`: точное число `count`, разбивка `why`, диапазон
  [`rseq`, `closed_by`) — агрегат закрывается следующим событием прогона любого другого вида (и всегда `run-closed`).
  Число агрегатов ≤ числа прочих событий + 1, поэтому учёт ограничен.
- Отказ без разрешения (токен неизвестен) прогону не принадлежит: только точные счётчики шлюза (`unbound`).

Полнота проверяется исполнителем (`verify_ledger`) по страницам `ledger(run_id, after, limit)` после CLOSED:
непрерывный `rseq`, единый `boot`, порядок и парность событий, все агрегаты диапазона закрыты, точная сумма отказов =
`deny_total` события `run-closed`. `COMPLETED` — только при полном учёте; иначе после хотя бы одного `admit` — `Unproven`,
без допусков — `FAILED/ANALYSIS_FAILED` (`outcome`).
"""

from __future__ import annotations

import hashlib
import json
import threading
import time
import uuid
from collections.abc import Callable
from typing import Any, NamedTuple

TTL_PERMIT_S = 5.0  # checkpoint E25: 5 с, монотонные часы gate
OP_TTL_S = 900.0  # ≥ T_end: кэш op_id живёт всё окно аудита и восстановления
MAX_STEPS = 204  # = protocol.MAX_STEPS (MAX_ROUTES 200 + 4 действия аутентификации)
OPS_PER_STEP = 3  # permit, revoke, revoke с новым op_id после потери ответа (§28.7.4)
MAX_OPS = OPS_PER_STEP * MAX_STEPS + 8  # + run/begin, run/end и запас на их повторы с новым op_id
STEP_EVENTS = 7  # permit, revoke|expire, admit|deny-перехода, connect|connect-failed, request-sent, response, closed
RUN_EVENTS = 3  # run-begin, run-end, run-closed
MAX_DENY_EVENTS = 64  # отдельных повторяемых отказов на прогон, далее — агрегаты
MAX_RUNS = 128  # хранимых прогонов (окно OP_TTL); сверх — run/begin отклоняется (fail-closed)
MAX_RETAINED_STEPS = 8192  # шагов во всех хранимых прогонах (ограничивает память); см. §28.7.3
MAX_RUNS_PER_BOOT = 4096  # использованных run_id на загрузку gate; сверх — run/begin отклоняется
LEDGER_PAGE = 200

MANDATORY = frozenset({"run-begin", "permit", "revoke", "expire", "admit", "deny-transition", "upstream-connect",
                       "upstream-connect-failed", "upstream-request-sent", "upstream-response", "upstream-closed",
                       "run-end", "run-closed"})


# Допустимые переходы пути данных (GATE-04a): фаза разрешения → событие → новая фаза. Иной вызов — 409
# `bad-transition` без события и без изменения состояния.
DATA_STEPS = {
    "upstream-connect": ({"admitted"}, "connected", "ACTIVE"),
    "upstream-connect-failed": ({"admitted"}, "closed", "CLOSED"),
    "upstream-request-sent": ({"connected"}, "sent", None),
    "upstream-response": ({"sent"}, "responded", None),
    "upstream-closed": ({"connected", "sent", "responded"}, "closed", "CLOSED"),
}


class GateError(Exception):
    def __init__(self, code: int, reason: str) -> None:
        super().__init__(f"{code} {reason}")
        self.code, self.reason = code, reason


class LedgerFullError(RuntimeError):
    """Запись обязательного события без резерва — дефект модели; никогда не подавляется молча."""


class GateCore:
    def __init__(self, target: str, clock: Callable[[], float] = time.monotonic, ttl_s: float = TTL_PERMIT_S,
                 op_ttl_s: float = OP_TTL_S, *, max_steps: int = MAX_STEPS, max_runs: int = MAX_RUNS,
                 max_deny_events: int = MAX_DENY_EVENTS, runs_per_boot: int = MAX_RUNS_PER_BOOT,
                 mandatory_capacity: int | None = None, max_retained_steps: int = MAX_RETAINED_STEPS) -> None:
        self.target, self.clock, self.ttl_s, self.op_ttl_s = target, clock, ttl_s, op_ttl_s
        self.max_steps, self.max_runs, self.max_deny_events = max_steps, max_runs, max_deny_events
        self.runs_per_boot, self.max_retained_steps = runs_per_boot, max_retained_steps
        self.retained_steps = 0
        self.max_ops = OPS_PER_STEP * max_steps + 8
        # Место обязательного учёта на прогон; по умолчанию — ровно под допустимый план (тест переполнения — меньше).
        self.capacity = mandatory_capacity if mandatory_capacity is not None else RUN_EVENTS + STEP_EVENTS * max_steps
        self.boot = str(uuid.uuid4())
        self.lock = threading.Lock()
        self.seq = 0
        self.permit_seq = 0
        self.runs: dict[str, dict[str, Any]] = {}
        self.used_run_ids: set[str] = set()
        self.current: str | None = None
        self.permits: dict[str, dict[str, Any]] = {}
        self.by_token: dict[str, str] = {}
        self.unbound: dict[str, int] = {"total": 0}

    # --- просмотр (тесты, состояние) ---
    @property
    def events(self) -> list[dict[str, Any]]:
        """Учёт всех хранимых прогонов по возрастанию `seq` (копии)."""
        with self.lock:
            out = [dict(e) for run in self.runs.values() for e in run["events"]]
        return sorted(out, key=lambda e: e["seq"])

    def sizes(self) -> dict[str, int]:
        with self.lock:
            return {"runs": len(self.runs), "permits": len(self.permits), "tokens": len(self.by_token),
                    "ops": sum(len(r["ops"]) for r in self.runs.values()),
                    "events": sum(len(r["events"]) for r in self.runs.values()), "used_run_ids": len(self.used_run_ids)}

    # --- учёт (под блокировкой) ---
    def _append(self, run: dict[str, Any], ev: str, **kw: Any) -> dict[str, Any]:
        agg = run["open_agg"]
        rseq = len(run["events"]) + 1
        if agg is not None and ev != "deny-aggregate":
            agg["open"], agg["closed_by"] = False, rseq  # агрегат закрывается следующим событием иного вида
            run["open_agg"] = None
        self.seq += 1
        e = {"seq": self.seq, "rseq": rseq, "ev": ev, "run_id": run["run_id"], **kw}
        run["events"].append(e)
        return e

    def _mandatory(self, run: dict[str, Any], ev: str, kind: str | None = None, **kw: Any) -> int:
        """Обязательное событие: только в пределах резерва, иначе исключение (не пропуск)."""
        assert (kind or ev) in MANDATORY
        if run["m_used"] >= run["m_reserved"]:
            run["broken"] = True  # состояние уже могло измениться: успешный результат по прогону исключён
            raise LedgerFullError(f"{run['run_id']}: {ev} без резерва")
        run["m_used"] += 1
        return self._append(run, ev, **kw)["rseq"]

    def _deny(self, run: dict[str, Any], why: str, **kw: Any) -> None:
        """Повторяемый отказ: отдельным событием до предела, далее — в агрегат с точным счётом."""
        run["deny_total"] += 1
        if run["deny_events"] < self.max_deny_events:
            run["deny_events"] += 1
            self._append(run, "deny", why=why, transition=False, **kw)
            return
        agg = run["open_agg"]
        if agg is None:
            agg = self._append(run, "deny-aggregate", count=0, why={}, open=True, closed_by=None)
            run["open_agg"] = agg
            run["aggregates"] += 1
        agg["count"] += 1
        agg["why"][why] = agg["why"].get(why, 0) + 1

    def _reserve(self, run: dict[str, Any], n: int) -> None:
        if run["m_reserved"] + n > self.capacity:
            raise GateError(507, "ledger-full")  # до выдачи разрешения: физических обращений не будет
        run["m_reserved"] += n

    # --- служебное ---
    def _gc(self) -> None:
        now = self.clock()
        for rid in [r for r, run in self.runs.items()
                    if run["state"] == "CLOSED" and now - run["closed_at"] > self.op_ttl_s]:
            run = self.runs.pop(rid)
            self.retained_steps -= len(run["steps"])
            for pid in run["steps"].values():
                p = self.permits.pop(pid)
                self.by_token.pop(p["token_sha256"], None)
            if self.current == rid:
                self.current = None

    def _run(self, run_id: str) -> dict[str, Any]:
        self._gc()
        run = self.runs.get(run_id)
        if run is None:
            # Собранный прогон: прежняя операция не выполняется повторно (не новое действие, не новое разрешение).
            raise GateError(410, "run-gone") if run_id in self.used_run_ids else GateError(404, "run-unknown")
        return run

    def _cached(self, run: dict[str, Any], op_id: str, call: str, body: dict[str, Any]) -> dict[str, Any] | None:
        hit = run["ops"].get(op_id)
        if hit is None:
            if len(run["ops"]) >= self.max_ops:  # до действия: новый вызов без места в кэше не выполняется
                raise GateError(409, "op-limit")
            return None
        if hit[0] != call or hit[1] != json.dumps(body, sort_keys=True):
            raise GateError(409, "op-conflict")
        return dict(hit[2])

    def _remember(self, run: dict[str, Any], op_id: str, call: str, body: dict[str, Any],
                  result: dict[str, Any]) -> None:
        run["ops"][op_id] = (call, json.dumps(body, sort_keys=True), dict(result))

    def _expire(self) -> None:
        now = self.clock()
        for pid, p in self.permits.items():
            if p["state"] == "ISSUED" and now - p["issued_at"] > self.ttl_s:
                p["state"] = "EXPIRED"
                self._mandatory(self.runs[p["run_id"]], "expire", permit_id=pid)

    def _maybe_closed(self, run: dict[str, Any]) -> None:
        if run["state"] == "CLOSING" and run["inflight"] == 0:
            run["state"], run["closed_at"] = "CLOSED", self.clock()
            run["rseq_closed"] = self._mandatory(run, "run-closed", deny_total=run["deny_total"],
                                                 admits=run["admits"])

    def _view(self, run: dict[str, Any]) -> dict[str, Any]:
        return {"boot": self.boot, "run_state": run["state"], "active": run["inflight"]}

    # --- управление (исполнитель) ---
    def run_begin(self, op_id: str, run_id: str, target: str) -> dict[str, Any]:
        body = {"run_id": run_id, "target": target}
        with self.lock:
            self._gc()
            if run_id in self.runs:
                cached = self._cached(self.runs[run_id], op_id, "begin", body)
                if cached is not None:
                    return cached | self._view(self.runs[run_id])
                raise GateError(409, "run-exists")
            if run_id in self.used_run_ids:
                raise GateError(409, "run-exists")  # собранный прогон не создаётся заново
            if target != self.target:
                raise GateError(409, "target-mismatch")
            if self.current is not None and self.runs.get(self.current, {}).get("state") != "CLOSED":
                raise GateError(409, "run-open")
            if len(self.runs) >= self.max_runs:
                raise GateError(409, "runs-limit")
            if len(self.used_run_ids) >= self.runs_per_boot:
                raise GateError(409, "boot-exhausted")
            run = {"run_id": run_id, "state": "OPEN", "inflight": 0, "ops": {}, "steps": {}, "closed_at": 0.0,
                   "events": [], "m_reserved": 0, "m_used": 0, "deny_total": 0, "deny_events": 0,
                   "aggregates": 0, "open_agg": None, "admits": 0, "broken": False}
            self._reserve(run, RUN_EVENTS)
            self.runs[run_id], self.current = run, run_id
            self.used_run_ids.add(run_id)
            run["rseq_begin"] = self._mandatory(run, "run-begin", target=target)
            result = {"rseq_begin": run["rseq_begin"]}
            self._remember(run, op_id, "begin", body, result)
            return result | self._view(run)

    def permit(self, op_id: str, run_id: str, step: int, method: str, path: str, token_sha256: str) -> dict[str, Any]:
        body = {"step": step, "method": method, "path": path, "token_sha256": token_sha256}
        with self.lock:
            run = self._run(run_id)
            self._expire()
            cached = self._cached(run, op_id, "permit", body)
            if cached is not None:
                return cached | {"state": self.permits[cached["permit_id"]]["state"]}
            if run["state"] != "OPEN":
                raise GateError(409, "run-closed")
            if step in run["steps"]:
                raise GateError(409, "step-exists")
            if len(run["steps"]) >= self.max_steps:
                raise GateError(409, "steps-limit")
            if self.retained_steps >= self.max_retained_steps:
                raise GateError(409, "retained-limit")
            if any(p["run_id"] == run_id and p["state"] in ("ISSUED", "CONSUMED", "CONNECTING", "ACTIVE")
                   for p in self.permits.values()):
                raise GateError(409, "permit-open")
            if method not in ("GET", "HEAD") or token_sha256 in self.by_token:
                raise GateError(400, "bad-permit")
            self._reserve(run, STEP_EVENTS)  # всё обязательное шага — заранее
            self.permit_seq += 1
            pid = f"p{self.permit_seq}"
            self.permits[pid] = {"run_id": run_id, "step": step, "method": method, "token_sha256": token_sha256,
                                 "url": f"http://{self.target}{path}", "state": "ISSUED",
                                 "issued_at": self.clock(), "phase": "issued"}
            self.by_token[token_sha256] = pid
            run["steps"][step] = pid
            self.retained_steps += 1
            self._mandatory(run, "permit", permit_id=pid, step=step)
            result = {"permit_id": pid, "ttl_ms": int(self.ttl_s * 1000)}
            self._remember(run, op_id, "permit", body, result)
            return result | {"state": "ISSUED"}

    def revoke(self, op_id: str, run_id: str, permit_id: str) -> dict[str, Any]:
        body = {"permit_id": permit_id}
        with self.lock:
            run = self._run(run_id)
            self._expire()
            cached = self._cached(run, op_id, "revoke", body)
            if cached is None:
                p = self.permits.get(permit_id)
                if p is None or p["run_id"] != run_id:
                    raise GateError(404, "permit-unknown")
                if p["state"] == "ISSUED":
                    p["state"] = "REVOKED"
                    self._mandatory(run, "revoke", permit_id=permit_id)
                cached = {}
                self._remember(run, op_id, "revoke", body, cached)
            return cached | {"state": self.permits[permit_id]["state"]}

    def run_end(self, op_id: str, run_id: str) -> dict[str, Any]:
        body: dict[str, Any] = {}
        with self.lock:
            run = self._run(run_id)
            cached = self._cached(run, op_id, "end", body)
            if cached is not None:
                return cached | self._view(run)
            if run["state"] == "OPEN":
                run["state"] = "CLOSING"
                for pid, p in self.permits.items():
                    if p["run_id"] == run_id and p["state"] == "ISSUED":
                        p["state"] = "REVOKED"
                        self._mandatory(run, "revoke", permit_id=pid)
                run["rseq_end"] = self._mandatory(run, "run-end", active=run["inflight"])
                self._maybe_closed(run)
            result = {"rseq_end": run["rseq_end"]}
            self._remember(run, op_id, "end", body, result)
            return result | self._view(run)

    def state(self) -> dict[str, Any]:
        with self.lock:
            run = self.runs.get(self.current) if self.current else None
            return {"boot": self.boot, "run_id": self.current, "run_state": run["state"] if run else None,
                    "active": run["inflight"] if run else 0, "seq": self.seq,
                    "rseq": len(run["events"]) if run else 0, "deny_total": run["deny_total"] if run else 0,
                    "unbound_denies": self.unbound["total"]}

    def ledger(self, run_id: str, after: int = 0, limit: int = LEDGER_PAGE, upto: int | None = None) -> dict[str, Any]:
        """Страница учёта прогона (GATE-04d): события с `after < rseq ≤ min(after + limit, bound)` (копии).
        `bound` — граница чтения: `upto`, если задан (1 ≤ `upto` ≤ `total`), иначе текущее число событий. Чтение с
        фиксированной границей не зависит от роста хвоста; `total` — текущее число событий (справочно). После CLOSED
        события с `rseq ≤ rseq_closed` неизменны: повтор страницы с той же границей идентичен."""
        if not 1 <= limit <= LEDGER_PAGE:
            raise GateError(400, "bad-limit")
        with self.lock:
            run = self._run(run_id)
            total = len(run["events"])
            if upto is not None and not 0 <= upto <= total:
                raise GateError(400, "bad-upto")
            bound = total if upto is None else upto
            if not 0 <= after <= bound:
                raise GateError(400, "bad-after")
            page = [dict(e, why=dict(e["why"])) if e["ev"] == "deny-aggregate" else dict(e)
                    for e in run["events"][after:min(after + limit, bound)]]
            return {"boot": self.boot, "run_state": run["state"], "events": page,
                    "next": after + len(page), "bound": bound, "total": total,
                    "rseq_closed": run.get("rseq_closed"), "final": run["state"] == "CLOSED",
                    "broken": run["broken"]}

    # --- путь данных (запрос web-zap) ---
    def admit(self, token: str, method: str, url: str) -> str:
        """Допуск к соединению: расходует разрешение под блокировкой; иначе GateError (403, причина)."""
        sha = hashlib.sha256(token.encode()).hexdigest()
        with self.lock:
            self._expire()
            pid = self.by_token.get(sha)
            p = self.permits.get(pid) if pid else None
            if p is None:
                self.unbound["total"] += 1  # токен не принадлежит хранимому прогону: только счётчик
                raise GateError(403, "no-permit")
            run = self.runs[p["run_id"]]
            if p["state"] != "ISSUED":
                why = {"EXPIRED": "permit-expired", "REVOKED": "run-closed"}.get(p["state"], "permit-used")
                self._deny(run, why, permit_id=pid)  # повторяемый отказ: состояние разрешения не меняется
                raise GateError(403, why)
            if run["state"] != "OPEN" or method != p["method"] or url != p["url"]:
                why = "run-closed" if run["state"] != "OPEN" else "permit-mismatch"
                p["state"] = "DENIED"  # расходование до соединения — fail-closed
                self._mandatory(run, "deny", kind="deny-transition", permit_id=pid, why=why, transition=True)
                raise GateError(403, why)
            p["state"], p["phase"] = "CONNECTING", "admitted"
            run["inflight"] += 1
            run["admits"] += 1
            self._mandatory(run, "admit", permit_id=pid)
            return pid

    def _data(self, pid: str, ev: str, **kw: Any) -> None:
        p = self.permits[pid]
        run = self.runs[p["run_id"]]
        allowed, phase, state = DATA_STEPS[ev]
        if p["phase"] not in allowed:
            raise GateError(409, "bad-transition")
        p["phase"] = phase
        if state:
            p["state"] = state
        self._mandatory(run, ev, permit_id=pid, **kw)
        if phase == "closed":
            run["inflight"] -= 1
            self._maybe_closed(run)

    def connected(self, pid: str) -> None:
        with self.lock:
            self._data(pid, "upstream-connect")

    def request_sent(self, pid: str) -> None:
        with self.lock:
            self._data(pid, "upstream-request-sent")

    def response(self, pid: str, status: int) -> None:
        with self.lock:
            self._data(pid, "upstream-response", status=status)

    def connect_failed(self, pid: str, cls: str) -> None:
        with self.lock:
            self._data(pid, "upstream-connect-failed", cls=cls)

    def closed(self, pid: str, why: str) -> None:
        with self.lock:
            self._data(pid, "upstream-closed", why=why)


# --- проверка исполнителем ---
class LedgerRead(NamedTuple):
    events: list[dict[str, Any]]
    boots: set[str]
    final: bool
    rseq_closed: int | None
    page_problems: list[str]
    broken: bool


Fetch = Callable[[int, int | None], dict[str, Any]]


def _read_range(fetch: Fetch, start: int, bound: int, tag: str, st: dict[str, Any], max_pages: int) -> list[dict]:
    """Чтение `(start, bound]` с фиксированной границей. Конец — только `next == bound`; пустая страница раньше
    границы, иная граница в ответе, `total < bound`, пропуск или повтор `rseq` — нарушение (учёт неполон)."""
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
            problems.append(f"{tag}page-empty:{after}")  # преждевременная пустая страница: next < bound
            return out
        if problems:
            return out
        after = page["next"]
    st["problems"].append(f"{tag}pages-unbounded")
    return out


def read_ledger(fetch: Fetch, max_pages: int = 10_000) -> LedgerRead:
    """Полное чтение учёта (GATE-04b, GATE-04d): `fetch(after, upto)` → страница.

    1. Граница доказательства: первый запрос без границы даёт `rseq_closed` (прогон CLOSED) — он и есть
       граница; до CLOSED граница — текущее число событий (справочное чтение, учёт не `final`).
    2. Диапазон доказательства `(0, rseq_closed]` читается с `upto = rseq_closed`: неизменен, рост хвоста на чтение
       не влияет, повтор страницы идентичен.
    3. Хвост `(rseq_closed, T]` — с границей `T` = `bound` одного запроса без границы (снимок длины хвоста). Хвост
       содержит только повторяемые отказы; открытый агрегат хвоста изменяем и в неизменяемый диапазон не входит.
    Конец каждого диапазона — только `next == bound`; иначе учёт неполон."""
    st: dict[str, Any] = {"boots": set(), "problems": [], "final": False, "closed": set(), "broken": False}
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
    """Учёт, полученный не страницами (тесты): одна загрузка, прогон закрыт, `rseq_closed` — по событию."""
    rc = next((e["rseq"] for e in events if e.get("ev") == "run-closed"), None)
    return LedgerRead(list(events), {boot}, True, rc, [], False)


REPEATABLE = ("permit-used", "permit-expired", "run-closed")
# Автомат цепочки разрешения (GATE-04a): фаза → событие → фаза. Конечные: revoked, expired, denied, failed, closed.
CHAIN = {
    None: {"permit": "issued"},
    "issued": {"revoke": "revoked", "expire": "expired", "admit": "admitted", "deny-transition": "denied"},
    "admitted": {"upstream-connect": "connected", "upstream-connect-failed": "failed"},
    "connected": {"upstream-request-sent": "sent", "upstream-closed": "closed"},
    "sent": {"upstream-response": "responded", "upstream-closed": "closed"},
    "responded": {"upstream-closed": "closed"},
}
TERMINAL = {"revoked", "expired", "denied", "failed", "closed"}
# Причина повторяемого отказа однозначно следует из фазы разрешения.
REPEAT_WHY = {"revoked": "run-closed", "expired": "permit-expired"}


def _repeatable(e: dict[str, Any]) -> bool:
    return e.get("ev") == "deny-aggregate" or (e.get("ev") == "deny" and e.get("transition") is False)


def verify_ledger(r: LedgerRead, *, boot: str) -> list[str]:
    """Целостность учёта прогона (§28.7.3, критерии 1–9). Пустой список — учёт полон. Классификация исходов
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
    if any(not isinstance(x, int) or x <= 0 for x in seqs) or seqs != sorted(set(seqs)):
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
    tail = ev[i_closed + 1:]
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
        if (not isinstance(n, int) or n < 1 or not isinstance(why, dict) or set(why) - set(REPEATABLE)
                or sum(why.values()) != n):
            problems.append(f"aggregate-count:{e.get('rseq')}")
        if i < i_closed:
            cb = e.get("closed_by")
            if e.get("open") is not False or cb != e.get("rseq", 0) + 1 or cb > len(ev) or _repeatable(ev[cb - 1]):
                problems.append(f"aggregate-range:{e.get('rseq')}")
        elif not (e.get("open") is True and e.get("closed_by") is None and i == len(ev) - 1):
            problems.append(f"aggregate-tail:{e.get('rseq')}")  # хвостовой агрегат — только последний и открытый
    # GATE-04a: автомат цепочки каждого разрешения в диапазоне доказательства.
    phase: dict[str, str] = {}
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
        key = "deny-transition" if k == "deny" else k
        cur = phase.get(pid) if pid is not None else "?"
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
    """Итог по учёту. Полный учёт — исход шагов. Неполный: если исполнитель отправил в ZAP хотя бы один запрос с
    разрешением, обмен со стендом мог начаться — `Unproven` (о допусках по неполному учёту не судим); иначе токены
    стенду не передавались — `FAILED/ANALYSIS_FAILED`."""
    if not problems:
        return completed
    return "UNPROVEN" if sent_with_permit else "FAILED/ANALYSIS_FAILED"
