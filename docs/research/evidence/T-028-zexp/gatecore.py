"""T-028 §28.7.4 (AG-03, AG-05): модель состояний шлюза — прогон, разрешения, допуск, идемпотентность.

Прототип для проверки модели (только изолированные тесты, `test_gatecore.py`); в область не интегрирован. Сеть
не используется: соединение со стендом выполняет вызывающий код между `admit` и `connected`/`connect_failed`.

Линеаризация (AG-03). Все переходы — под одной блокировкой, каждый пишет событие с монотонным `seq`:
- `admit` — допуск запроса к соединению: разрешение ISSUED → CONNECTING, `inflight += 1`. Допуск возможен только в
  прогоне OPEN. CONNECTING — активная незавершённая операция до `upstream-connect` + `upstream-closed` или
  `upstream-connect-failed`.
- `run_end` — OPEN → CLOSING: новые допуски запрещены, все ISSUED → REVOKED; фиксируется `seq_end`.
- CLOSING → CLOSED (событие `run-closed`) — только когда `inflight = 0`, то есть завершены все операции, допущенные
  до `run_end`. После CLOSED допуск невозможен, поэтому физическое обращение к стенду по этому прогону невозможно.
Инварианты: `seq(admit) < seq_end` для каждого допуска прогона; `seq(run-closed)` больше `seq` любого
`upstream-closed`/`upstream-connect-failed` прогона; ни одного `admit` после `run-end`.

Идемпотентность (AG-05). Изменяющие вызовы несут `op_id`. Кэш `(run_id, op_id) → (вызов, тело, результат)` живёт
всё время существования прогона и ещё `OP_TTL_S` после его CLOSED (не меньше `T_end` = 900 с). Повтор с тем же
`op_id` и тем же телом возвращает сохранённый результат и текущее состояние, без нового действия — в том числе после
`run_end`. Тот же `op_id` с иным телом — `op-conflict`. Второе разрешение на шаг не создаётся (`step-exists`).
Токен — только `token_sha256` (генерирует исполнитель).

Память (GATE-01). Всё состояние прогона — разрешения, индекс токенов, кэш `op_id`, события — принадлежит прогону и
удаляется целиком при сборке (CLOSED + `OP_TTL_S`). Объём ограничен: шагов на прогон ≤ `MAX_STEPS`, записей кэша
≤ `MAX_OPS`, событий отказа на прогон ≤ `MAX_DENY_EVENTS` (сверх — только счётчик `deny_suppressed`), хранимых
прогонов ≤ `MAX_RUNS` (сверх — `run/begin` отклоняется, fail-closed: досрочно кэш не стирается). Отказы без
разрешения (`no-permit`) не принадлежат прогону: последние `MAX_UNBOUND` событий и общий счётчик. Номера `seq` и
`permit_id` — монотонные счётчики, не длины коллекций (после сборки не повторяются).
"""

from __future__ import annotations

import hashlib
import json
import threading
import time
import uuid
from collections import deque
from collections.abc import Callable
from typing import Any

TTL_PERMIT_S = 5.0  # решение checkpoint E25: 5 с, монотонные часы gate
OP_TTL_S = 900.0
MAX_STEPS = 64
MAX_OPS = 4 * MAX_STEPS + 8
MAX_DENY_EVENTS = 256
MAX_RUNS = 32
MAX_UNBOUND = 256


class GateError(Exception):
    def __init__(self, code: int, reason: str) -> None:
        super().__init__(f"{code} {reason}")
        self.code, self.reason = code, reason


class GateCore:
    def __init__(self, target: str, clock: Callable[[], float] = time.monotonic, ttl_s: float = TTL_PERMIT_S,
                 op_ttl_s: float = OP_TTL_S) -> None:
        self.target, self.clock, self.ttl_s, self.op_ttl_s = target, clock, ttl_s, op_ttl_s
        self.boot = str(uuid.uuid4())
        self.lock = threading.Lock()
        self.seq = 0
        self.permit_seq = 0
        self.runs: dict[str, dict[str, Any]] = {}
        self.current: str | None = None
        self.permits: dict[str, dict[str, Any]] = {}
        self.by_token: dict[str, str] = {}
        self.unbound: deque[dict[str, Any]] = deque(maxlen=MAX_UNBOUND)
        self.unbound_total = 0

    @property
    def events(self) -> list[dict[str, Any]]:
        """Учёт по возрастанию `seq` (события хранимых прогонов и последние отказы без разрешения)."""
        with self.lock:
            out = [e for run in self.runs.values() for e in run["events"]] + list(self.unbound)
        return sorted(out, key=lambda e: e["seq"])

    def sizes(self) -> dict[str, int]:
        """Объём состояния (регрессия GATE-01)."""
        with self.lock:
            return {"runs": len(self.runs), "permits": len(self.permits), "tokens": len(self.by_token),
                    "ops": sum(len(r["ops"]) for r in self.runs.values()),
                    "events": sum(len(r["events"]) for r in self.runs.values()) + len(self.unbound)}

    # --- служебное (под блокировкой) ---
    def _ev(self, ev: str, **kw: Any) -> int:
        run = self.runs.get(kw.get("run_id") or "")
        if run is None:  # отказ без разрешения: не принадлежит прогону
            self.unbound_total += 1
            self.seq += 1
            self.unbound.append({"seq": self.seq, "ev": ev, **kw})
            return self.seq
        if ev == "deny":
            if run["denies"] >= MAX_DENY_EVENTS:
                run["deny_suppressed"] += 1
                return 0
            run["denies"] += 1
        self.seq += 1
        run["events"].append({"seq": self.seq, "ev": ev, **kw})
        return self.seq

    def _gc(self) -> None:
        now = self.clock()
        for rid in [r for r, run in self.runs.items()
                    if run["state"] == "CLOSED" and now - run["closed_at"] > self.op_ttl_s]:
            run = self.runs.pop(rid)
            for pid in run["steps"].values():
                p = self.permits.pop(pid)
                self.by_token.pop(p["token_sha256"], None)
            if self.current == rid:
                self.current = None

    def _run(self, run_id: str) -> dict[str, Any]:
        self._gc()
        run = self.runs.get(run_id)
        if run is None:
            raise GateError(404, "run-unknown")
        return run

    def _cached(self, run: dict[str, Any], op_id: str, call: str, body: dict[str, Any]) -> dict[str, Any] | None:
        hit = run["ops"].get(op_id)
        if hit is None:
            if len(run["ops"]) >= MAX_OPS:  # до действия: новый вызов без места в кэше не выполняется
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
                self._ev("expire", run_id=p["run_id"], permit_id=pid)

    def _maybe_closed(self, run: dict[str, Any]) -> None:
        if run["state"] == "CLOSING" and run["inflight"] == 0:
            run["state"], run["closed_at"] = "CLOSED", self.clock()
            run["seq_closed"] = self._ev("run-closed", run_id=run["run_id"])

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
            if target != self.target:
                raise GateError(409, "target-mismatch")
            if self.current is not None and self.runs.get(self.current, {}).get("state") != "CLOSED":
                raise GateError(409, "run-open")
            if len(self.runs) >= MAX_RUNS:
                raise GateError(409, "runs-limit")
            run = {"run_id": run_id, "state": "OPEN", "inflight": 0, "ops": {}, "steps": {}, "closed_at": 0.0,
                   "events": [], "denies": 0, "deny_suppressed": 0}
            self.runs[run_id], self.current = run, run_id
            run["seq_begin"] = self._ev("run-begin", run_id=run_id, target=target)
            result = {"seq_begin": run["seq_begin"]}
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
            if len(run["steps"]) >= MAX_STEPS:
                raise GateError(409, "steps-limit")
            if any(p["run_id"] == run_id and p["state"] in ("ISSUED", "CONNECTING", "ACTIVE")
                   for p in self.permits.values()):
                raise GateError(409, "permit-open")
            if method not in ("GET", "HEAD") or token_sha256 in self.by_token:
                raise GateError(400, "bad-permit")
            self.permit_seq += 1
            pid = f"p{self.permit_seq}"
            self.permits[pid] = {"run_id": run_id, "step": step, "method": method, "token_sha256": token_sha256,
                                 "url": f"http://{self.target}{path}", "state": "ISSUED",
                                 "issued_at": self.clock(), "seq_admit": None}
            self.by_token[token_sha256] = pid
            run["steps"][step] = pid
            self._ev("permit", run_id=run_id, permit_id=pid, step=step)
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
                    self._ev("revoke", run_id=run_id, permit_id=permit_id)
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
                        self._ev("revoke", run_id=run_id, permit_id=pid)
                run["seq_end"] = self._ev("run-end", run_id=run_id, active=run["inflight"])
                self._maybe_closed(run)
            result = {"seq_end": run["seq_end"]}
            self._remember(run, op_id, "end", body, result)
            return result | self._view(run)

    def state(self) -> dict[str, Any]:
        with self.lock:
            run = self.runs.get(self.current) if self.current else None
            return {"boot": self.boot, "run_id": self.current, "run_state": run["state"] if run else None,
                    "active": run["inflight"] if run else 0, "seq": self.seq,
                    "deny_suppressed": run["deny_suppressed"] if run else 0, "unbound_denies": self.unbound_total}

    # --- путь данных (запрос web-zap) ---
    def admit(self, token: str, method: str, url: str) -> str:
        """Допуск к соединению: расходует разрешение под блокировкой; иначе GateError (403, причина)."""
        sha = hashlib.sha256(token.encode()).hexdigest()
        with self.lock:
            self._expire()
            pid = self.by_token.get(sha)
            p = self.permits.get(pid) if pid else None
            if p is None:
                self._ev("deny", permit_id=None, why="no-permit")
                raise GateError(403, "no-permit")
            if p["state"] != "ISSUED":
                why = {"EXPIRED": "permit-expired", "REVOKED": "run-closed"}.get(p["state"], "permit-used")
                self._ev("deny", run_id=p["run_id"], permit_id=pid, why=why)
                raise GateError(403, why)
            run = self.runs[p["run_id"]]
            p["state"] = "CONSUMED"  # расходование до проверок — fail-closed
            if run["state"] != "OPEN":
                p["state"] = "DENIED"
                self._ev("deny", run_id=p["run_id"], permit_id=pid, why="run-closed")
                raise GateError(403, "run-closed")
            if method != p["method"] or url != p["url"]:
                p["state"] = "DENIED"
                self._ev("deny", run_id=p["run_id"], permit_id=pid, why="permit-mismatch")
                raise GateError(403, "permit-mismatch")
            p["state"] = "CONNECTING"
            run["inflight"] += 1
            p["seq_admit"] = self._ev("admit", run_id=p["run_id"], permit_id=pid)
            return pid

    def connected(self, pid: str) -> None:
        with self.lock:
            self.permits[pid]["state"] = "ACTIVE"
            self._ev("upstream-connect", run_id=self.permits[pid]["run_id"], permit_id=pid)

    def connect_failed(self, pid: str, cls: str) -> None:
        with self.lock:
            p = self.permits[pid]
            p["state"] = "CLOSED"
            self._ev("upstream-connect-failed", run_id=p["run_id"], permit_id=pid, cls=cls)
            run = self.runs[p["run_id"]]
            run["inflight"] -= 1
            self._maybe_closed(run)

    def closed(self, pid: str, why: str) -> None:
        with self.lock:
            p = self.permits[pid]
            p["state"] = "CLOSED"
            self._ev("upstream-closed", run_id=p["run_id"], permit_id=pid, why=why)
            run = self.runs[p["run_id"]]
            run["inflight"] -= 1
            self._maybe_closed(run)
