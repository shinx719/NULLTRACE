"""Состояние gate: прогон, разрешения, допуск, идемпотентность `op_id`, учёт (§28.7.3–§28.7.4).

Перенос модели `docs/research/evidence/T-028-zexp/gatecore.py` (GATE-01…GATE-04, checkpoint GATE-04
— CLOSED) без
изменения автомата и правил учёта. Отличия от модели — только поля событий по таблице §28.7.3
(`t_ms`, `method`,
`path_sha256`, `ttl_ms`, `conn`, `age_ms`, поля пути данных), допуск с причиной отказа разбора
запроса
(`bad`, переход ISSUED → DENIED) и `finish` — завершение незавершённой операции на любой ветке
исключения.

Линеаризация (AG-03): все переходы — под одной блокировкой, каждый пишет событие учёта.
- `admit` — ISSUED → CONNECTING, `inflight += 1`; только в прогоне OPEN. CONNECTING — активная
операция до
  `upstream-closed` или `upstream-connect-failed`.
- `run_end` — OPEN → CLOSING, все ISSUED → REVOKED, событие `run-end`.
- CLOSING → CLOSED (`run-closed`) — только при `inflight = 0`.

Учёт (GATE-04): `rseq` прогона без пропусков, общий `seq` > 0; обязательные события — только в
пределах резерва
(`run/begin` — 3, `permit` — `STEP_EVENTS`); нет места — 507 `ledger-full` до выдачи разрешения;
запись без
резерва — `LedgerFullError` и `broken` (успех по прогону исключён). Повторяемые отказы — первые
`MAX_DENY_EVENTS` отдельно, далее агрегаты с точным счётом.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import threading
import time
import uuid
from collections.abc import Callable
from typing import Any

TTL_PERMIT_S = 5.0  # checkpoint E25: 5 с, монотонные часы gate
OP_TTL_S = 900.0  # ≥ T_end: кэш op_id живёт всё окно аудита и восстановления
MAX_STEPS = 204  # = protocol.MAX_STEPS (MAX_ROUTES 200 + 4 действия аутентификации)
OPS_PER_STEP = 3  # permit, revoke, revoke с новым op_id после потери ответа (§28.7.4)
# permit, revoke|expire, admit|deny-перехода, connect|connect-failed, request-sent, response, closed
STEP_EVENTS = 7
RUN_EVENTS = 3  # run-begin, run-end, run-closed
MAX_DENY_EVENTS = 64  # отдельных повторяемых отказов на прогон, далее — агрегаты
MAX_RUNS = 128  # хранимых прогонов (окно OP_TTL); квота, fail-closed
MAX_RETAINED_STEPS = 8192  # шагов во всех хранимых прогонах (квота памяти), fail-closed
MAX_RUNS_PER_BOOT = 4096  # использованных run_id на загрузку gate
LEDGER_PAGE = 200
MAX_PATH = 2048
AUTH_ACTIONS = ("login", "logout")  # T-030 §2: единственные действия с методом POST
MAX_AUTH_BODY = 1024

MANDATORY = frozenset(
    {
        "run-begin",
        "permit",
        "revoke",
        "expire",
        "admit",
        "deny-transition",
        "upstream-connect",
        "upstream-connect-failed",
        "upstream-request-sent",
        "upstream-response",
        "upstream-closed",
        "run-end",
        "run-closed",
    }
)

# Допустимые переходы пути данных (GATE-04a): событие → (фазы, из которых допустимо, новая фаза,
# состояние).
# Иной вызов — 409 `bad-transition` без события и без изменения состояния.
DATA_STEPS: dict[str, tuple[frozenset[str], str, str | None]] = {
    "upstream-connect": (frozenset({"admitted"}), "connected", "ACTIVE"),
    "upstream-connect-failed": (frozenset({"admitted"}), "closed", "CLOSED"),
    "upstream-request-sent": (frozenset({"connected"}), "sent", None),
    "upstream-response": (frozenset({"sent"}), "responded", None),
    "upstream-closed": (frozenset({"connected", "sent", "responded"}), "closed", "CLOSED"),
}
OPEN_STATES = frozenset({"ISSUED", "CONNECTING", "ACTIVE"})


class GateError(Exception):
    def __init__(self, code: int, reason: str) -> None:
        super().__init__(f"{code} {reason}")
        self.code, self.reason = code, reason


class LedgerFullError(RuntimeError):
    """Запись обязательного события без резерва — дефект; никогда не подавляется молча."""


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def valid_path(path: str) -> bool:
    """Путь разрешения: начинается с `/`, без query, фрагмента, пробелов и управляющих символов (§5
    п. 4)."""
    return (
        0 < len(path) <= MAX_PATH
        and path.startswith("/")
        and not path.startswith("//")
        and all(33 <= ord(ch) < 127 and ch not in "?#\\" for ch in path)
    )


def body_mac(token: str, body: bytes) -> str:
    """T-030 §2: HMAC-SHA256 тела с ключом-токеном разрешения. Обычный SHA-256 позволил бы
    подбирать пароль по значению; токен случаен, одноразов и в учёт не попадает."""
    return hmac.new(token.encode("ascii"), body, hashlib.sha256).hexdigest()


class GateCore:
    def __init__(
        self,
        target: str,
        clock: Callable[[], float] = time.monotonic,
        ttl_s: float = TTL_PERMIT_S,
        op_ttl_s: float = OP_TTL_S,
        *,
        max_steps: int = MAX_STEPS,
        max_runs: int = MAX_RUNS,
        max_deny_events: int = MAX_DENY_EVENTS,
        runs_per_boot: int = MAX_RUNS_PER_BOOT,
        mandatory_capacity: int | None = None,
        max_retained_steps: int = MAX_RETAINED_STEPS,
        auth_actions: dict[str, str] | None = None,
    ) -> None:
        # Действие → путь из конфигурации области (T-030 §2); пусто — POST запрещён полностью.
        self.auth_actions = dict(auth_actions or {})
        self.target, self.clock, self.ttl_s, self.op_ttl_s = target, clock, ttl_s, op_ttl_s
        self.max_steps, self.max_runs, self.max_deny_events = max_steps, max_runs, max_deny_events
        self.runs_per_boot, self.max_retained_steps = runs_per_boot, max_retained_steps
        self.retained_steps = 0
        self.max_ops = OPS_PER_STEP * max_steps + 8
        self.capacity = (
            mandatory_capacity
            if mandatory_capacity is not None
            else RUN_EVENTS + STEP_EVENTS * max_steps
        )
        self.boot = str(uuid.uuid4())
        self.started = clock()
        self.lock = threading.Lock()
        self.seq = 0
        self.permit_seq = 0
        self.runs: dict[str, dict[str, Any]] = {}
        self.used_run_ids: set[str] = set()
        self.current: str | None = None
        self.permits: dict[str, dict[str, Any]] = {}
        self.by_token: dict[str, str] = {}
        self.unbound: dict[str, int] = {"total": 0}

    # --- просмотр ---
    @property
    def events(self) -> list[dict[str, Any]]:
        """Учёт всех хранимых прогонов по возрастанию `seq` (копии)."""
        with self.lock:
            out = [dict(e) for run in self.runs.values() for e in run["events"]]
        return sorted(out, key=lambda e: int(e["seq"]))

    def sizes(self) -> dict[str, int]:
        with self.lock:
            return {
                "runs": len(self.runs),
                "permits": len(self.permits),
                "tokens": len(self.by_token),
                "ops": sum(len(r["ops"]) for r in self.runs.values()),
                "events": sum(len(r["events"]) for r in self.runs.values()),
                "used_run_ids": len(self.used_run_ids),
            }

    # --- учёт (под блокировкой) ---
    def _append(self, run: dict[str, Any], ev: str, **kw: Any) -> dict[str, Any]:
        agg = run["open_agg"]
        rseq = len(run["events"]) + 1
        if agg is not None and ev != "deny-aggregate":
            agg["open"], agg["closed_by"] = (
                False,
                rseq,
            )  # агрегат закрывается следующим событием иного вида
            run["open_agg"] = None
        self.seq += 1
        t_ms = int((self.clock() - self.started) * 1000)
        e = {"seq": self.seq, "rseq": rseq, "ev": ev, "run_id": run["run_id"], "t_ms": t_ms, **kw}
        run["events"].append(e)
        return e

    def _mandatory(self, run: dict[str, Any], ev: str, kind: str | None = None, **kw: Any) -> int:
        if (kind or ev) not in MANDATORY:
            raise AssertionError(ev)
        if run["m_used"] >= run["m_reserved"]:
            run["broken"] = (
                True  # состояние уже могло измениться: успешный результат по прогону исключён
            )
            raise LedgerFullError(f"{run['run_id']}: {ev} без резерва")
        run["m_used"] += 1
        return int(self._append(run, ev, **kw)["rseq"])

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
            raise GateError(
                507, "ledger-full"
            )  # до выдачи разрешения: физических обращений не будет
        run["m_reserved"] += n

    # --- служебное ---
    def _gc(self) -> None:
        now = self.clock()
        expired = [
            rid
            for rid, run in self.runs.items()
            if run["state"] == "CLOSED" and now - run["closed_at"] > self.op_ttl_s
        ]
        for rid in expired:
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
            if run_id in self.used_run_ids:
                raise GateError(
                    410, "run-gone"
                )  # собранный прогон: прежняя операция не повторяется
            raise GateError(404, "run-unknown")
        return run

    def _cached(
        self, run: dict[str, Any], op_id: str, call: str, body: dict[str, Any]
    ) -> dict[str, Any] | None:
        hit = run["ops"].get(op_id)
        if hit is None:
            if (
                len(run["ops"]) >= self.max_ops
            ):  # до действия: без места в кэше вызов не выполняется
                raise GateError(409, "op-limit")
            return None
        if hit[0] != call or hit[1] != json.dumps(body, sort_keys=True):
            raise GateError(409, "op-conflict")
        return dict(hit[2])

    def _remember(
        self,
        run: dict[str, Any],
        op_id: str,
        call: str,
        body: dict[str, Any],
        result: dict[str, Any],
    ) -> None:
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
            run["rseq_closed"] = self._mandatory(
                run, "run-closed", deny_total=run["deny_total"], admits=run["admits"]
            )

    def _view(self, run: dict[str, Any]) -> dict[str, Any]:
        return {"boot": self.boot, "run_state": run["state"], "active": run["inflight"]}

    # --- управление (исполнитель) ---
    def run_begin(
        self, op_id: str, run_id: str, target: str, stand_mac: str | None = None
    ) -> dict[str, Any]:
        """`stand_mac` — ожидаемый MAC стенда из билета (GATE-I02): прокси сверяет с ним соседа
        каждого соединения до отправки байтов; None — ожидания нет, любой обмен отклоняется."""
        body = {"run_id": run_id, "target": target, "stand_mac": stand_mac}
        with self.lock:
            self._gc()
            if run_id in self.runs:
                cached = self._cached(self.runs[run_id], op_id, "begin", body)
                if cached is not None:
                    return cached | self._view(self.runs[run_id])
                raise GateError(409, "run-exists")
            if run_id in self.used_run_ids:
                raise GateError(409, "run-exists")
            if target != self.target:
                raise GateError(409, "target-mismatch")
            cur = self.runs.get(self.current) if self.current is not None else None
            if cur is not None and (cur["state"] != "CLOSED" or cur["inflight"] != 0):
                raise GateError(409, "run-open")
            if len(self.runs) >= self.max_runs:
                raise GateError(409, "runs-limit")
            if len(self.used_run_ids) >= self.runs_per_boot:
                raise GateError(409, "boot-exhausted")
            run: dict[str, Any] = {
                "run_id": run_id,
                "state": "OPEN",
                "stand_mac": stand_mac,
                "inflight": 0,
                "ops": {},
                "steps": {},
                "closed_at": 0.0,
                "events": [],
                "m_reserved": 0,
                "m_used": 0,
                "deny_total": 0,
                "deny_events": 0,
                "aggregates": 0,
                "open_agg": None,
                "admits": 0,
                "broken": False,
            }
            self._reserve(run, RUN_EVENTS)
            self.runs[run_id], self.current = run, run_id
            self.used_run_ids.add(run_id)
            run["rseq_begin"] = self._mandatory(run, "run-begin", target=target)
            result = {"rseq_begin": run["rseq_begin"]}
            self._remember(run, op_id, "begin", body, result)
            return result | self._view(run)

    def permit(
        self,
        op_id: str,
        run_id: str,
        step: int,
        method: str,
        path: str,
        token_sha256: str,
        auth: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """`auth` (T-030 §2) — только для POST: `action`, `body_len`, `body_mac`. Путь — из
        `auth_actions`; за прогон не более одного `login` и одного `logout`, `logout` — только
        после допуска `login`."""
        body = {"step": step, "method": method, "path": path, "token_sha256": token_sha256}
        if auth is not None:
            body["auth"] = auth
        with self.lock:
            run = self._run(run_id)
            self._expire()
            cached = self._cached(run, op_id, "permit", body)
            if cached is not None:
                return cached | self._permit_view(cached["permit_id"])
            if run["state"] != "OPEN":
                raise GateError(409, "run-closed")
            if step in run["steps"]:
                raise GateError(409, "step-exists")
            if len(run["steps"]) >= self.max_steps:
                raise GateError(409, "steps-limit")
            if self.retained_steps >= self.max_retained_steps:
                raise GateError(409, "retained-limit")
            if any(
                p["run_id"] == run_id and p["state"] in (*OPEN_STATES, "CONSUMED")
                for p in self.permits.values()
            ):
                raise GateError(409, "permit-open")
            action = auth["action"] if auth is not None else None
            allowed = (
                method in ("GET", "HEAD")
                if action is None
                else method == "POST" and self.auth_actions.get(action) == path
            )
            if not allowed or not valid_path(path) or token_sha256 in self.by_token:
                raise GateError(400, "bad-permit")
            if action is not None:
                self._auth_order(run, action)
            self._reserve(run, STEP_EVENTS)  # всё обязательное шага — заранее
            self.permit_seq += 1
            pid = f"p{self.permit_seq}"
            self.permits[pid] = {
                "run_id": run_id,
                "step": step,
                "method": method,
                "token_sha256": token_sha256,
                "url": f"http://{self.target}{path}",
                "state": "ISSUED",
                "issued_at": self.clock(),
                "phase": "issued",
                "auth": dict(auth) if auth is not None else None,
            }
            self.by_token[token_sha256] = pid
            run["steps"][step] = pid
            self.retained_steps += 1
            self._mandatory(
                run,
                "permit",
                permit_id=pid,
                step=step,
                method=method,
                path_sha256=sha256_hex(path),
                ttl_ms=int(self.ttl_s * 1000),
                **({"action": action} if action is not None else {}),
            )
            result = {"permit_id": pid}
            self._remember(run, op_id, "permit", body, result)
            return result | self._permit_view(pid)

    def _auth_order(self, run: dict[str, Any], action: str) -> None:
        """REQ-113 на стороне gate: разрешение действия выдаётся один раз за прогон."""
        used = {
            p["auth"]["action"]: p["phase"]
            for pid in run["steps"].values()
            if (p := self.permits[pid])["auth"] is not None
        }
        if action in used:
            raise GateError(409, "auth-used")
        if action == "logout" and used.get("login", "issued") == "issued":
            raise GateError(409, "auth-order")

    def _permit_view(self, pid: str) -> dict[str, Any]:
        p = self.permits[pid]
        left = 0
        if p["state"] == "ISSUED":
            left = max(0, int((self.ttl_s - (self.clock() - p["issued_at"])) * 1000))
        return {"boot": self.boot, "state": p["state"], "expires_in_ms": left}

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
            return cached | {"boot": self.boot, "state": self.permits[permit_id]["state"]}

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

    def run_state(self) -> str | None:
        """Состояние текущего прогона (None — прогона нет); для решения прокси о приёме."""
        with self.lock:
            run = self.runs.get(self.current) if self.current else None
            return str(run["state"]) if run else None

    def state(self) -> dict[str, Any]:
        with self.lock:
            self._expire()
            run = self.runs.get(self.current) if self.current else None
            open_permits = sum(
                1
                for p in self.permits.values()
                if p["run_id"] == self.current and p["state"] in OPEN_STATES
            )
            return {
                "boot": self.boot,
                "run_id": self.current,
                "run_state": run["state"] if run else None,
                "active": run["inflight"] if run else 0,
                "permits_open": open_permits,
                "seq": self.seq,
                "rseq": len(run["events"]) if run else 0,
                "deny_total": run["deny_total"] if run else 0,
                "unbound_denies": self.unbound["total"],
            }

    def ledger(
        self, run_id: str, after: int = 0, limit: int = LEDGER_PAGE, upto: int | None = None
    ) -> dict[str, Any]:
        """Страница учёта (GATE-04d): события с `after < rseq ≤ min(after + limit, bound)` (копии);
        `bound` —
        `upto`, если задан, иначе текущее число событий. После CLOSED диапазон [1, `rseq_closed`]
        неизменен:
        повтор страницы с той же границей идентичен; открытый агрегат хвоста изменяем."""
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
            page = [
                dict(e, why=dict(e["why"])) if e["ev"] == "deny-aggregate" else dict(e)
                for e in run["events"][after : min(after + limit, bound)]
            ]
            return {
                "boot": self.boot,
                "run_state": run["state"],
                "events": page,
                "next": after + len(page),
                "bound": bound,
                "total": total,
                "rseq_closed": run.get("rseq_closed"),
                "final": run["state"] == "CLOSED",
                "broken": run["broken"],
            }

    # --- путь данных (запрос web-zap) ---
    def unbound_deny(self) -> None:
        """Отказ запросу без токена или неразобранному запросу: прогону не принадлежит, только
        счётчик."""
        with self.lock:
            self.unbound["total"] += 1

    def admit(
        self,
        token: str,
        method: str,
        url: str,
        *,
        conn: int = 0,
        bad: str | None = None,
        content: bytes = b"",
    ) -> str:
        """Допуск к соединению: расходует разрешение под блокировкой; иначе `GateError(403,
        причина)`.

        `bad` — причина отказа разбора запроса (`bad-request`, `body-or-pipeline`): запрос с
        токеном разрешения,
        который нельзя передать стенду, расходует разрешение (ISSUED → DENIED, fail-closed).
        `content` — тело запроса: у действия аутентификации совпадают длина и `body_mac`, у
        остальных разрешений тела нет (T-030 §2)."""
        sha = sha256_hex(token)
        with self.lock:
            self._expire()
            pid = self.by_token.get(sha)
            p = self.permits.get(pid) if pid else None
            if pid is None or p is None:
                self.unbound["total"] += 1  # токен не принадлежит хранимому прогону: только счётчик
                raise GateError(403, "no-permit")
            run = self.runs[p["run_id"]]
            if p["state"] != "ISSUED":
                why = {"EXPIRED": "permit-expired", "REVOKED": "run-closed"}.get(
                    p["state"], "permit-used"
                )
                self._deny(run, why, permit_id=pid, conn=conn)  # повторяемый: состояние не меняется
                raise GateError(403, why)
            if (
                run["state"] != "OPEN"
                or bad is not None
                or method != p["method"]
                or url != p["url"]
                or not self._content_ok(p["auth"], token, content)
            ):
                why = "run-closed" if run["state"] != "OPEN" else bad or "permit-mismatch"
                p["state"] = "DENIED"  # расходование до соединения — fail-closed
                self._mandatory(
                    run,
                    "deny",
                    kind="deny-transition",
                    permit_id=pid,
                    conn=conn,
                    why=why,
                    transition=True,
                )
                raise GateError(403, why)
            p["state"], p["phase"] = "CONNECTING", "admitted"
            run["inflight"] += 1
            run["admits"] += 1
            age_ms = int((self.clock() - p["issued_at"]) * 1000)
            self._mandatory(run, "admit", permit_id=pid, conn=conn, age_ms=age_ms)
            return pid

    @staticmethod
    def _content_ok(auth: dict[str, Any] | None, token: str, content: bytes) -> bool:
        if auth is None:
            return not content
        return len(content) == auth["body_len"] and hmac.compare_digest(
            body_mac(token, content), auth["body_mac"]
        )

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

    def expected_mac(self, pid: str) -> str | None:
        """Ожидаемый MAC стенда прогона, к которому относится разрешение (GATE-I02)."""
        with self.lock:
            run = self.runs.get(self.permits[pid]["run_id"])
            mac = run.get("stand_mac") if run is not None else None
            return mac if isinstance(mac, str) else None

    def connected(self, pid: str, *, conn: int = 0, peer_mac: str | None = None) -> None:
        with self.lock:
            self._data(pid, "upstream-connect", conn=conn, peer_mac=peer_mac)

    def request_sent(self, pid: str, *, nbytes: int = 0) -> None:
        with self.lock:
            self._data(pid, "upstream-request-sent", bytes=nbytes)

    def response(self, pid: str, status: int | None, *, framing: str = "length:0") -> None:
        with self.lock:
            self._data(pid, "upstream-response", status=status, framing=framing)

    def connect_failed(self, pid: str, cls: str, *, synthetic: int | None = None) -> None:
        with self.lock:
            self._data(pid, "upstream-connect-failed", cls=cls, synthetic=synthetic)

    def closed(
        self,
        pid: str,
        why: str,
        *,
        complete: bool = False,
        bytes_up: int = 0,
        bytes_down: int = 0,
        synthetic: int | None = None,
    ) -> None:
        with self.lock:
            self._data(
                pid,
                "upstream-closed",
                why=why,
                complete=complete,
                bytes_up=bytes_up,
                bytes_down=bytes_down,
                synthetic=synthetic,
            )

    def phase(self, pid: str) -> str:
        with self.lock:
            return str(self.permits[pid]["phase"])

    def finish(self, pid: str, why: str, *, bytes_up: int = 0, bytes_down: int = 0) -> bool:
        """Завершение незавершённой операции на любой ветке исключения: из `admitted` —
        `connect-failed`, из
        `connected`/`sent`/`responded` — `closed` с `complete = false`. Возвращает, было ли что
        завершать."""
        with self.lock:
            ph = self.permits[pid]["phase"]
            if ph == "admitted":
                self._data(pid, "upstream-connect-failed", cls=why, synthetic=None)
            elif ph in ("connected", "sent", "responded"):
                self._data(
                    pid,
                    "upstream-closed",
                    why=why,
                    complete=False,
                    bytes_up=bytes_up,
                    bytes_down=bytes_down,
                    synthetic=None,
                )
            else:
                return False
            return True
