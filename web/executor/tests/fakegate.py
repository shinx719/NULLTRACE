"""Поддельный gate для тестов исполнителя (T-028 §28.7.3–§28.7.5): управление в памяти и учёт,
проходящий критерии 1–9 (`nulltrace_webcore.gateledger.verify_ledger`).

`FakeGate` подменяет `egress.GateClient` (те же `call` и `state`). Путь данных моделирует тестовый
прокси (`tests.test_runner.Stand`): для каждого полученного запроса он вызывает `exchange` — допуск
по токену `X-NT-Permit` (метод и путь — как у разрешения), затем события обмена со стендом. Отказы
внедряются полями (`fail`, `refuse`, `boot_after`, `incomplete`, `mac`, `spoil_ledger`, `quiesced`).
"""

from __future__ import annotations

import hashlib
import json
import uuid
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from nulltrace_webexec import egress

BOOT = "0b0b0b0b-1111-4222-8333-444444444444"
STAND_MAC = "02:42:0a:e7:28:12"
PHASE_STATE = {
    "issued": "ISSUED",
    "revoked": "REVOKED",
    "expired": "EXPIRED",
    "denied": "DENIED",
    "admitted": "CONNECTING",
    "connected": "ACTIVE",
    "sent": "ACTIVE",
    "responded": "ACTIVE",
    "closed": "CLOSED",
    "failed": "CLOSED",
}


class FakeGate(egress.GateClient):
    def __init__(self) -> None:
        super().__init__("127.0.0.1", "0" * 64)
        self.boot = BOOT
        self.seq = 0
        self.runs: dict[str, dict[str, Any]] = {}
        self.current: str | None = None
        self.ops: dict[str, tuple[str, str, dict[str, Any]]] = {}  # op_id → (путь, тело, ответ)
        self.calls: list[str] = []
        self.deadlines: list[tuple[str, float | None]] = []  # срок каждого вызова (GATE-I01)
        self.fail: set[str] = set()  # пути без ответа (GateUnavailableError)
        self.refuse: dict[str, tuple[int, str]] = {}  # путь → отказ
        self.boot_after: dict[str, str] = {}  # путь → иной boot в ответе
        self.incomplete = False  # обмен оборван посреди тела (О4)
        self.no_response = False  # обрыв до ответа (О3)
        self.connect_failed = False  # стенд недоступен (О2)
        self.mac = STAND_MAC
        self.peer_mac_refused = 0
        self.spoil_ledger = False  # пропуск события в учёте (учёт неполон)
        self.quiesced = True
        self.exchanges = 0  # допущенные обмены = физические обращения к стенду

    # --- управление -------------------------------------------------------------------------

    def call(
        self,
        method: str,
        target: str,
        body: dict[str, Any] | None = None,
        *,
        deadline: float | None = None,
    ) -> dict[str, Any]:
        path = urlsplit(target).path
        self.calls.append(path)
        self.deadlines.append((path, deadline))
        if path in self.fail:
            raise egress.GateUnavailableError(path)
        if path in self.refuse:
            raise egress.GateRefusedError(*self.refuse[path])
        if body is not None:
            op = body.get("op_id")
            if not isinstance(op, str) or str(uuid.UUID(op)) != op:  # как gate: канонический UUID
                raise egress.GateRefusedError(400, "bad-request")
            if path == "/v1/run/begin" and body.get("expected_boot") != self.boot:
                raise egress.GateRefusedError(409, "boot-mismatch")  # GATE-I04: до изменений
            raw = json.dumps(body, sort_keys=True)
            if op in self.ops:
                prev_path, prev_raw, reply = self.ops[op]
                if (prev_path, prev_raw) != (path, raw):
                    raise egress.GateRefusedError(409, "op-conflict")
                return self._boot(path, reply)
            reply = self._do(path, body)
            self.ops[str(op)] = (path, raw, reply)
            return self._boot(path, reply)
        if path == "/v1/state":
            return self._boot(path, self._state())
        if path == "/v1/ledger":
            q = dict(parse_qsl(urlsplit(target).query))
            return self._boot(path, self._ledger(q))
        raise AssertionError(path)

    def state(self, deadline: float | None = None) -> dict[str, Any]:
        return self.call("GET", "/v1/state", deadline=deadline)

    def _boot(self, path: str, reply: dict[str, Any]) -> dict[str, Any]:
        return {**reply, "boot": self.boot_after.get(path, self.boot)}

    def _event(self, run: dict[str, Any], ev: str, **kw: Any) -> None:
        self.seq += 1
        run["events"].append(
            {"ev": ev, "seq": self.seq, "rseq": len(run["events"]) + 1, "run_id": run["id"], **kw}
        )

    def _do(self, path: str, body: dict[str, Any]) -> dict[str, Any]:
        if path == "/v1/run/begin":
            run = {
                "id": body["run_id"],
                "state": "OPEN",
                "events": [],
                "permits": {},
                "stand_mac": body["stand_mac"],
            }
            self.runs[body["run_id"]] = run
            self.current = body["run_id"]
            self._event(run, "run-begin", target=body["target"])
            return {"rseq_begin": 1}
        run = self.runs[body["run_id"]]
        if path == "/v1/permit":
            if run["state"] != "OPEN":
                raise egress.GateRefusedError(409, "run-closed")
            pid = f"p{len(run['permits']) + 1}"
            run["permits"][pid] = {
                "sha": body["token_sha256"],
                "method": body["method"],
                "path": body["path"],
                "step": body["step"],
                "phase": "issued",
                "auth": body.get("auth"),
            }
            self._event(
                run,
                "permit",
                permit_id=pid,
                step=body["step"],
                method=body["method"],
                path_sha256=hashlib.sha256(body["path"].encode()).hexdigest(),
                ttl_ms=5000,
            )
            return {"permit_id": pid, "state": "ISSUED", "expires_in_ms": 5000}
        if path == "/v1/revoke":
            p = run["permits"][body["permit_id"]]
            if p["phase"] == "issued":
                p["phase"] = "revoked"
                self._event(run, "revoke", permit_id=body["permit_id"])
            return {"state": PHASE_STATE[p["phase"]]}
        if path == "/v1/run/end":
            for pid, p in run["permits"].items():
                if p["phase"] == "issued":
                    p["phase"] = "revoked"
                    self._event(run, "revoke", permit_id=pid)
            run["state"] = "CLOSED"
            self._event(run, "run-end", active=0)
            rseq_end = len(run["events"])
            admits = sum(1 for e in run["events"] if e["ev"] == "admit")
            self._event(run, "run-closed", deny_total=0, admits=admits)
            if self.spoil_ledger:
                del run["events"][1]
            return {"rseq_end": rseq_end, "active": 0}
        raise AssertionError(path)

    def _state(self) -> dict[str, Any]:
        run = self.runs.get(self.current or "")
        state = run["state"] if run else None
        return {
            "run_id": self.current,
            "run_state": state,
            "active": 0,
            "permits_open": 0,
            "quiesced": self.quiesced and state in (None, "CLOSED"),
        }

    def _ledger(self, q: dict[str, str]) -> dict[str, Any]:
        run = self.runs[q["run_id"]]
        evs = run["events"]
        after, limit = int(q["after"]), int(q["limit"])
        bound = int(q["upto"]) if "upto" in q else len(evs)
        page = [dict(e) for e in evs[after : min(after + limit, bound)]]
        closed = next((e["rseq"] for e in evs if e["ev"] == "run-closed"), None)
        return {
            "run_state": run["state"],
            "events": page,
            "next": after + len(page),
            "bound": bound,
            "total": len(evs),
            "rseq_closed": closed,
            "final": run["state"] == "CLOSED",
            "broken": False,
        }

    # --- путь данных (вызывает тестовый прокси) -------------------------------------------------

    def admit(self, head: bytes) -> str | None:
        """Запрос web-zap: допуск по токену (метод и путь — как у разрешения) — `permit_id`; иначе
        None: отказ без соединения со стендом."""
        lines = head.decode("ascii", "replace").split("\r\n")
        method, url = lines[0].split(" ")[:2]
        fields = (x.partition(":") for x in lines[1:])
        tokens = [v.strip() for n, _, v in fields if n == "X-NT-Permit"]
        run = self.runs.get(self.current or "")
        if run is None or run["state"] != "OPEN" or len(tokens) != 1:
            return None
        sha = egress.token_sha256(tokens[0])
        found = [(pid, p) for pid, p in run["permits"].items() if p["sha"] == sha]
        if not found or found[0][1]["phase"] != "issued":
            return None
        pid: str = found[0][0]
        p = found[0][1]
        path = "/" + url.split("/", 3)[3] if url.startswith("http://") else url
        content = head.partition(b"\r\n\r\n")[2]
        auth = p["auth"]
        body_ok = (
            not content
            if auth is None
            else (auth["body_len"], auth["body_mac"])
            == (len(content), egress.body_mac(tokens[0], content))
        )
        if (method, path) != (p["method"], p["path"]) or not body_ok:
            p["phase"] = "denied"
            self._event(run, "deny", permit_id=pid, conn=1, transition=True, why="permit-mismatch")
            return None
        self.exchanges += 1
        p["phase"] = "admitted"
        self._event(run, "admit", permit_id=pid, conn=1, age_ms=1)
        if self.connect_failed:
            p["phase"] = "failed"
            self._event(run, "upstream-connect-failed", permit_id=pid, cls="refused")
            return None
        self._event(run, "upstream-connect", permit_id=pid, conn=1, peer_mac=self.mac)
        if self.mac != run["stand_mac"]:  # GATE-I02: как gate — ни байта стенду, ZAP 502
            p["phase"] = "failed"
            self._event(
                run,
                "upstream-closed",
                permit_id=pid,
                why="peer-mac",
                complete=False,
                bytes_up=0,
                bytes_down=0,
                synthetic=502,
            )
            self.peer_mac_refused += 1
            return None
        self._event(run, "upstream-request-sent", permit_id=pid, bytes=len(head))
        return pid

    def finish(self, pid: str, status: int | None, size: int) -> None:
        """События ответа и закрытия обмена (`status` None — стенд не ответил)."""
        run = self.runs[self.current or ""]
        if status is None or self.no_response:
            self._event(
                run,
                "upstream-closed",
                permit_id=pid,
                why="upstream-reset" if self.no_response else "downstream-closed",
                complete=False,
                bytes_up=0,
                bytes_down=0,
                synthetic=502 if self.no_response else None,
            )
        else:
            framing = f"length:{size}"
            self._event(run, "upstream-response", permit_id=pid, status=status, framing=framing)
            self._event(
                run,
                "upstream-closed",
                permit_id=pid,
                why="upstream-fin" if self.incomplete else "complete",
                complete=not self.incomplete,
                bytes_up=size + 40,
                bytes_down=size + (30 if self.incomplete else 40),
                synthetic=None,
            )
        run["permits"][pid]["phase"] = "closed"


def new_run_id() -> str:
    return str(uuid.uuid4())
