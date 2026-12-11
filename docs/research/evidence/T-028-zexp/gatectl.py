"""T-028 exp15: клиент управления gate в роли исполнителя (только изолированная проверка; вымышленные данные).

Запуск внутри контейнера-эмулятора исполнителя (ctl-net): python3 /w/gatectl.py <команда> [аргументы].
Ключ — /run/secrets/gate_key (временный, создаётся exp15.sh и удаляется). Токен разрешения генерирует клиент;
печатается только для передачи в curl внутри ZAP и в отчёт не записывается.
"""

import hashlib
import http.client
import json
import os
import secrets
import sys
import uuid

sys.path[:0] = ["/src/gate/src", "/src/core/src"]
from nulltrace_gate.verify import outcome, read_ledger, verify_ledger

_h, _p = os.environ.get("GATE_CTL", "10.231.34.5:3129").rsplit(":", 1)
CTL = (_h, int(_p))  # exp15 — по умолчанию; exp16 — GATE_CTL
KEY = open("/run/secrets/gate_key").read().strip()  # noqa: SIM115


def call(method: str, path: str, body: object = None, key: str | None = KEY) -> tuple[int, dict]:
    c = http.client.HTTPConnection(*CTL, timeout=5)
    data = None if body is None else json.dumps(body).encode()
    c.request(method, path, body=data, headers={} if key is None else {"X-NT-Gate-Key": key})
    r = c.getresponse()
    out = r.status, json.loads(r.read() or b"{}")
    c.close()
    return out


def op() -> str:
    return str(uuid.uuid4())


def full(run: str) -> list[dict]:
    def fetch(after: int, upto: int | None) -> dict:
        q = f"/v1/ledger?run_id={run}&after={after}&limit=3" + ("" if upto is None else f"&upto={upto}")
        return call("GET", q)[1]

    return read_ledger(fetch).events


def main(argv: list[str]) -> None:
    cmd = argv[0]
    if cmd == "state":
        print(json.dumps(call("GET", "/v1/state")[1], sort_keys=True))
    elif cmd == "auth":
        print(call("GET", "/v1/state", key=None)[0], call("GET", "/v1/state", key="0" * 64)[0])
    elif cmd == "begin":
        code, obj = call("POST", "/v1/run/begin", {"op_id": op(), "run_id": argv[1], "target": argv[2]})
        print(code, obj.get("rseq_begin"), obj.get("error"))
    elif cmd == "permit":
        token = secrets.token_hex(16)
        body = {"op_id": op(), "run_id": argv[1], "step": int(argv[2]), "method": argv[3], "path": argv[4],
                "token_sha256": hashlib.sha256(token.encode()).hexdigest()}
        code, obj = call("POST", "/v1/permit", body)
        code2, obj2 = call("POST", "/v1/permit", body)  # повтор с тем же op_id (потеря ответа)
        same = code == code2 == 200 and obj["permit_id"] == obj2["permit_id"]
        print(token, obj.get("permit_id"), "replay-same" if same else "replay-DIFF")
    elif cmd == "end":
        code, obj = call("POST", "/v1/run/end", {"op_id": op(), "run_id": argv[1]})
        print(code, obj.get("run_state"), obj.get("active"))
    elif cmd == "chain":
        keep = ("ev", "why", "complete", "synthetic", "status", "framing", "cls", "peer_mac")
        for e in full(argv[1]):
            if e.get("permit_id") == argv[2]:
                print(" ".join(f"{k}={e[k]}" for k in keep if k in e and e[k] is not None))
    elif cmd == "verify":
        def fetch(after: int, upto: int | None) -> dict:
            q = f"/v1/ledger?run_id={argv[1]}&after={after}&limit=3" + ("" if upto is None else f"&upto={upto}")
            return call("GET", q)[1]

        r = read_ledger(fetch)
        boot = call("GET", "/v1/state")[1]["boot"]
        problems = verify_ledger(r, boot=boot)
        kinds = [e["ev"] for e in r.events]
        print(f"events={len(r.events)} rseq_closed={r.rseq_closed} admits={kinds.count('admit')} "
              f"connects={kinds.count('upstream-connect')} connect_failed={kinds.count('upstream-connect-failed')} "
              f"closed={kinds.count('upstream-closed')} problems={problems} "
              f"outcome={outcome(problems, sent_with_permit=True)}")
    elif cmd == "ledger-code":
        code, obj = call("GET", f"/v1/ledger?run_id={argv[1]}&after=0&limit=1")
        print(code, obj.get("error"))


if __name__ == "__main__":
    main(sys.argv[1:])
