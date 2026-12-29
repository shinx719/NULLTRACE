"""Управление gate для area-check и интеграционных проверок (T-028 §28.7). Выполняется **внутри
исполнителя** (`docker exec -i <executor> python3 - КОМАНДА ... < gate_probe.py`): ключи
`gate_key` и `zap_api_key` контейнер не покидают; используются клиенты исполнителя
(`nulltrace_webexec.egress`, `nulltrace_webexec.zap`). Вывод — строка JSON (без секретов и тел).

    state                                   # /v1/state: boot, режим прокси, quiesced, прогон
    begin RUN TARGET BOOT MAC [OP]          # run/begin: expected_boot, stand_mac (повтор OP)
    upstream ZAP_IP GATE_IP                  # upstream web-zap = gate:3128 (как init §4.1 п. 6)
    noupstream ZAP_IP                        # upstream-прокси web-zap выключен
    fetch RUN STEP ZAP_IP HOST PORT PATH MODE  # запрос через web-zap; MODE: token | notoken | twice
                                            # | badpath | badmethod | twotokens | badhost
    end RUN BOOT                             # run/end и подтверждение quiesced (≤ 8 с)
    ledger RUN BOOT                          # учёт: критерии 1–9 и счётчики допусков
    events                                   # учёт последнего прогона полностью (T-030)
    held SECONDS                             # учёт открытого прогона, когда стенду отправлен запрос
                                            # без ответа (стенд удержан); нет такого — отказ
    permit RUN STEP METHOD PATH              # разрешение без запроса (истечение, квоты)
    cycle N PREFIX TARGET BOOT MAC           # до N пар run/begin + run/end — до первого отказа
                                            # (заполнение квоты прогонов gate)
    raw RUN STEP GATE_IP HOST PORT PATH KIND  # напрямую в gate:3128 (кадрирование): ok | te | cl
                                            # | clte | cldup | badhost

Коды: 0 — выполнено (результат в JSON), 2 — отказ или сбой (причина в JSON, поле `error`).
"""

from __future__ import annotations

import json
import os
import secrets
import socket
import sys
import time
import uuid
from typing import Any

from nulltrace_webexec import egress, zap

GATE_KEY_FILE = "/run/secrets/gate_key"
ZAP_KEY_FILE = "/run/secrets/zap_api_key"
ZAP_PROXY_PORT = 8090


def _ctl_address() -> str:
    """Адрес gate в ctl-net (из inspect области) — окружением `GATE_CTL`, не через DNS."""
    address = os.environ.get("GATE_CTL", "")
    if not address:
        raise ValueError("GATE_CTL")
    return address


def _op(*parts: str) -> str:
    """`op_id` (канонический UUID): детерминирован по операции — повтор команды — тот же op_id."""
    return str(uuid.uuid5(uuid.NAMESPACE_URL, "nulltrace-gate-probe:" + ":".join(parts)))


def _out(doc: dict[str, Any], code: int = 0) -> int:
    print(json.dumps(doc, sort_keys=True))
    return code


def _client() -> egress.GateClient:
    return egress.GateClient(_ctl_address(), egress.load_key(GATE_KEY_FILE))


def _zap(zap_ip: str) -> zap.HttpZapApi:
    return zap.HttpZapApi(zap_ip, zap.load_key(ZAP_KEY_FILE))


RAW = {
    "ok": ([], b""),
    "te": (["Transfer-Encoding: chunked"], b"0\r\n\r\n"),
    "cl": (["Content-Length: 5"], b"hello"),
    "clte": (["Content-Length: 5", "Transfer-Encoding: chunked"], b"0\r\n\r\n"),
    "cldup": (["Content-Length: 0", "Content-Length: 0"], b""),
    "badhost": ([], b""),  # Host ≠ цель (через ZAP недостижимо: ZAP заменяет Host по URL)
}


def _send(
    zap_ip: str, request: bytes, timeout: float = 15.0, port: int = ZAP_PROXY_PORT
) -> int | None:
    """Один обмен через прокси (Connection: close), код ответа или None."""
    with socket.create_connection((zap_ip, port), timeout=timeout) as s:
        s.sendall(request)
        buf = b""
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
    line = buf.split(b"\r\n", 1)[0].split(b" ")
    return int(line[1]) if len(line) >= 2 and line[1].isdigit() else None


def _request(
    method: str, host: str, port: str, path: str, tokens: list[str], host_hdr: str
) -> bytes:
    lines = [f"{method} http://{host}:{port}{path} HTTP/1.1", f"Host: {host_hdr}"]
    lines += [f"X-NT-Permit: {t}" for t in tokens]
    lines += ["User-Agent: nulltrace-area-check", "Connection: close", "", ""]
    return "\r\n".join(lines).encode("ascii")


def main(argv: list[str]) -> int:
    cmd, args = (argv[0], argv[1:]) if argv else ("", [])
    try:
        if cmd == "state" and not args:
            return _out(_client().state())
        if cmd == "begin" and len(args) in (4, 5):
            body = {
                "op_id": args[4] if len(args) == 5 else _op("begin", args[0]),
                "run_id": args[0],
                "target": args[1],
                "expected_boot": args[2],  # GATE-I04: сверка загрузки на стороне gate
                "stand_mac": args[3],  # GATE-I02: MAC стенда из билета
            }
            return _out(_client().call("POST", "/v1/run/begin", body))
        if cmd == "upstream" and len(args) == 2:
            api = _zap(args[0])
            api.get("network/action/setHttpProxy", {"host": args[1], "port": "3128"})
            api.get("network/action/setHttpProxyEnabled", {"enabled": "true"})
            return _out({"proxy": api.get("network/view/getHttpProxy").get("getHttpProxy")})
        if cmd == "noupstream" and len(args) == 1:
            api = _zap(args[0])
            api.get("network/action/setHttpProxyEnabled", {"enabled": "false"})
            return _out({"enabled": api.get("network/view/isHttpProxyEnabled")})
        if cmd == "permit" and len(args) == 4:
            client = _client()
            token = secrets.token_bytes(16).hex()
            body = {
                "op_id": _op("permit", args[0], args[1]),
                "run_id": args[0],
                "step": int(args[1]),
                "method": args[2],
                "path": args[3],
                "token_sha256": egress.token_sha256(token),
            }
            doc = client.call("POST", "/v1/permit", body)
            return _out({k: doc.get(k) for k in ("boot", "permit_id", "state", "expires_in_ms")})
        if cmd == "fetch" and len(args) == 7:
            run, step, zap_ip, host, port, path, mode = args
            client = _client()
            token = secrets.token_bytes(16).hex()
            codes: list[int | None] = []
            permit_id = None
            if mode != "notoken":
                body = {
                    "op_id": _op("permit", run, step),
                    "run_id": run,
                    "step": int(step),
                    "method": "GET",
                    "path": path,
                    "token_sha256": egress.token_sha256(token),
                }
                permit_id = client.call("POST", "/v1/permit", body).get("permit_id")
            method = "HEAD" if mode == "badmethod" else "GET"
            req_path = path + "x" if mode == "badpath" else path
            tokens = [] if mode == "notoken" else [token] * (2 if mode == "twotokens" else 1)
            host_hdr = "evil.example:80" if mode == "badhost" else f"{host}:{port}"
            req = _request(method, host, port, req_path, tokens, host_hdr)
            codes.append(_send(zap_ip, req))
            if mode == "twice":  # повтор тем же токеном (как повтор ZAP)
                codes.append(_send(zap_ip, req))
            state = None
            if permit_id:
                revoke = {"op_id": _op("revoke", run, step), "run_id": run, "permit_id": permit_id}
                state = client.call("POST", "/v1/revoke", revoke).get("state")
            return _out({"codes": codes, "permit_id": permit_id, "permit_state": state})
        if cmd == "raw" and len(args) == 7:
            run, step, gate_ip, host, port, path, kind = args
            client = _client()
            token = secrets.token_bytes(16).hex()
            body = {
                "op_id": _op("permit", run, step),
                "run_id": run,
                "step": int(step),
                "method": "GET",
                "path": path,
                "token_sha256": egress.token_sha256(token),
            }
            permit_id = client.call("POST", "/v1/permit", body).get("permit_id")
            extra, payload = RAW[kind]
            host_hdr = "evil.example:80" if kind == "badhost" else f"{host}:{port}"
            lines = [f"GET http://{host}:{port}{path} HTTP/1.1", f"Host: {host_hdr}"]
            lines += [f"X-NT-Permit: {token}", *extra, "Connection: close", "", ""]
            code = _send(gate_ip, "\r\n".join(lines).encode("ascii") + payload, port=3128)
            revoke = {"op_id": _op("revoke", run, step), "run_id": run, "permit_id": permit_id}
            state = client.call("POST", "/v1/revoke", revoke).get("state")
            return _out({"codes": [code], "permit_id": permit_id, "permit_state": state})
        if cmd == "cycle" and len(args) == 5:
            client, done, err = _client(), 0, None
            for i in range(int(args[0])):
                run = f"{args[1]}-{i}"
                body = {"op_id": _op("cycle", run), "run_id": run, "target": args[2]}
                try:
                    extra = {"expected_boot": args[3], "stand_mac": args[4]}
                    client.call("POST", "/v1/run/begin", body | extra)
                    client.call(
                        "POST", "/v1/run/end", {"op_id": _op("cycle-end", run), "run_id": run}
                    )
                except egress.GateRefusedError as exc:
                    err = f"{exc.status} {exc.reason}"
                    break
                done += 1
            return _out({"cycles": done, "refused": err})
        if cmd == "end" and len(args) == 2:
            gr = egress.GateRun(_client(), boot=args[1], target="-", stand_mac="-", run_id=args[0])
            t0 = time.monotonic()
            ok = gr.end()
            return _out({"quiesced": ok, "seconds": round(time.monotonic() - t0, 2)})
        if cmd == "held" and len(args) == 1:
            client, end = _client(), time.monotonic() + float(args[0])
            while time.monotonic() < end:
                st = client.state()
                if st["active"] == 1:
                    gr = egress.GateRun(
                        client, boot=st["boot"], target="-", stand_mac="-", run_id=st["run_id"]
                    )
                    events = gr.ledger()[0].events
                    if events and events[-1].get("ev") == "upstream-request-sent":
                        return _out({"events": events})
                time.sleep(0.05)
            return _out({"error": "no-exchange"}, 2)
        if cmd == "events" and not args:
            st = _client().state()
            boot, run = str(st["boot"]), str(st["run_id"])
            gr = egress.GateRun(_client(), boot=boot, target="-", stand_mac="-", run_id=run)
            read, problems = gr.ledger()
            return _out({"problems": problems, "events": read.events})
        if cmd == "ledger" and len(args) == 2:
            gr = egress.GateRun(_client(), boot=args[1], target="-", stand_mac="-", run_id=args[0])
            read, problems = gr.ledger()
            ev = read.events
            kinds = [e.get("ev") for e in ev]
            return _out(
                {
                    "problems": problems,
                    "events": len(ev),
                    "admits": kinds.count("admit"),
                    "connects": kinds.count("upstream-connect"),
                    "complete": sum(
                        1 for e in ev if e.get("ev") == "upstream-closed" and e.get("complete")
                    ),
                    "denies": [e.get("why") for e in ev if e.get("ev") == "deny"],
                    "deny_aggregates": [
                        e.get("why") for e in ev if e.get("ev") == "deny-aggregate"
                    ],
                    "peer_macs": sorted(
                        {str(e.get("peer_mac")) for e in ev if e.get("ev") == "upstream-connect"}
                    ),
                    "statuses": [e.get("status") for e in ev if e.get("ev") == "upstream-response"],
                    "upstream_closed": [
                        e.get("why") for e in ev if e.get("ev") == "upstream-closed"
                    ],
                    "upstream_sent": kinds.count("upstream-request-sent"),
                }
            )
    except egress.GateRefusedError as exc:
        return _out({"error": "refused", "status": exc.status, "reason": exc.reason}, 2)
    except (egress.GateError, zap.ZapError, OSError, ValueError, KeyError) as exc:
        return _out({"error": type(exc).__name__}, 2)
    return _out({"error": "usage"}, 2)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
