"""Фиктивный ZAP API для тестов T-028: состояние сессии, страницы `start` с 1 (E20), записи
в формате ZAP 2.17.1 (E1, E9, E16)."""

from __future__ import annotations

import json
from collections.abc import Callable, Sequence
from typing import Any

from nulltrace_webexec import zap

ADDONS = [{"id": k, "version": v} for k, v in zap.EXPECTED_ADDONS.items()]
STAND = "172.30.0.2"
PORT = 8080
ORIGIN = f"http://{STAND}:{PORT}"
GATE = ("172.31.0.4", 3128)  # upstream-прокси web-zap (gate в zap-net)
OK = {"Result": "OK"}
ACTIONS = frozenset(
    {
        "context/action/includeInContext",
        "context/action/setContextInScope",
        "pscan/action/setEnabled",
        "pscan/action/enableAllScanners",
        "pscan/action/setScanOnlyInScope",
    }
)

Hook = Callable[["FakeZap", str, dict[str, str]], None]


def message(
    msg_id: int,
    *,
    kind: str = "1",
    request_line: str,
    request_headers: Sequence[str],
    status_line: str,
    response_headers: Sequence[str] = (),
    rtt: str = "5",
    request_body: str = "",
    response_body: str = "ok",
) -> dict[str, Any]:
    crlf = "\r\n"
    return {
        "cookieParams": "",
        "id": str(msg_id),
        "note": "",
        "requestBody": request_body,
        "requestHeader": crlf.join([request_line, *request_headers]) + crlf + crlf,
        "responseBody": response_body,
        "responseHeader": crlf.join([status_line, *response_headers]) + crlf + crlf,
        "rtt": rtt,
        "tags": [],
        "timestamp": "1800000000000",
        "type": kind,
    }


def proxied(
    msg_id: int,
    path: str,
    method: str = "GET",
    status: int = 200,
    *,
    host: str = f"{STAND}:{PORT}",
    close: bool = True,
    locations: Sequence[str] = (),
    url: str | None = None,
    cookie: str | None = None,
    body: str = "",
) -> dict[str, Any]:
    """Запись прокси (`type` = 1): запрос исполнителя в абсолютной форме, `Host` переписан ZAP."""
    headers = [f"Host: {host}", "User-Agent: nulltrace-web-executor/0.2.0", "Accept: */*"]
    if cookie is not None:
        headers.append(f"Cookie: {cookie}")
    if close:
        headers.append("Connection: close")
    return message(
        msg_id,
        request_line=f"{method} {url or ORIGIN + path} HTTP/1.1",
        request_headers=headers,
        status_line=f"HTTP/1.1 {status} X",
        response_headers=["Content-Length: 2", *(f"Location: {v}" for v in locations)],
        request_body=body,
    )


def service(msg_id: int, path: str = "") -> dict[str, Any]:
    """Служебная запись ZAP (`type` = 0) — узел дерева сайта (E1, E9)."""
    return message(
        msg_id,
        kind="0",
        request_line=f"GET {ORIGIN}{path} HTTP/1.1",
        request_headers=[f"Host: {STAND}:{PORT}"],
        status_line="HTTP/1.0 0",
        rtt="0",
        response_body="",
    )


def alert(
    alert_id: int,
    message_id: int,
    ref: str = "10020-1",
    *,
    risk: str = "Medium",
    confidence: str = "Medium",
    cwe: str = "1021",
) -> dict[str, Any]:
    return {
        "id": str(alert_id),
        "alertRef": ref,
        "pluginId": ref.split("-")[0],
        "risk": risk,
        "confidence": confidence,
        "cweid": cwe,
        "messageId": str(message_id),
        "name": "Synthetic",
        "evidence": "",
    }


class FakeZap:
    """ZAP API с состоянием сессии; `hooks` вызываются перед каждым ответом."""

    def __init__(self) -> None:
        self.version = zap.EXPECTED_VERSION
        self.scanners: list[Any] = []
        self.messages: list[dict[str, Any]] = []
        self.alerts: list[dict[str, Any]] = []
        self.queue = 0
        self.tasks: list[list[Any]] = []  # ответы currentTasks по очереди; затем []
        self.timeout = "20"
        self.calls: list[tuple[str, dict[str, str]]] = []
        self.hooks: list[Hook] = []
        self.timeouts: list[float | None] = []  # ZAP-11: тайм-аут каждого вызова
        self.proxy: dict[str, Any] = {"host": "localhost", "port": 8090}
        self.proxy_enabled = "false"
        self.proxy_exclusions: list[Any] = []

    def paths(self) -> list[str]:
        return [path for path, _ in self.calls]

    def get(
        self,
        path: str,
        params: dict[str, str] | None = None,
        budget: zap.Budget | None = None,
        timeout_s: float | None = None,
    ) -> Any:
        args = dict(params or {})
        self.calls.append((path, args))
        self.timeouts.append(timeout_s)
        for hook in list(self.hooks):
            hook(self, path, args)
        reply = self._reply(path, args)
        if budget is not None:
            budget.take(len(json.dumps(reply)))
        return reply

    def _reply(self, path: str, params: dict[str, str]) -> Any:
        if path == "core/view/version":
            return {"version": self.version}
        if path == "autoupdate/view/installedAddons":
            return {"installedAddons": ADDONS}
        if path == "ascan/view/scanners":
            return {"scanners": self.scanners}
        if path == "core/view/numberOfMessages":
            return {"numberOfMessages": str(len(self.messages))}
        if path == "core/view/numberOfAlerts":
            return {"numberOfAlerts": str(len(self.alerts))}
        if path == "pscan/view/recordsToScan":
            return {"recordsToScan": str(self.queue)}
        if path == "pscan/view/currentTasks":
            return {"currentTasks": self.tasks.pop(0) if self.tasks else []}
        if path in ("core/view/messages", "core/view/alerts"):
            key = path.rsplit("/", 1)[1]
            items = self.messages if key == "messages" else self.alerts
            start = max(int(params.get("start", "0")), 1)  # E20: start=0 ≡ start=1
            count = int(params.get("count", str(len(items))))
            return {key: items[start - 1 : start - 1 + count]}
        if path == "core/action/newSession":
            self.messages, self.alerts = [], []
            return OK
        if path == "alert/action/deleteAllAlerts":
            self.alerts = []
            return OK
        if path == "pscan/action/clearQueue":
            self.queue = 0
            return OK
        if path == "core/action/setOptionTimeoutInSecs":
            self.timeout = params["Integer"]
            return OK
        if path == "core/view/optionTimeoutInSecs":
            return {"TimeoutInSecs": self.timeout}
        if path == "network/action/setHttpProxy":
            self.proxy = {"host": params["host"], "port": int(params["port"])}
            return OK
        if path == "network/action/setHttpProxyEnabled":
            self.proxy_enabled = params["enabled"]
            return OK
        if path == "network/view/getHttpProxy":
            return {"getHttpProxy": {**self.proxy, "realm": "", "username": "", "password": ""}}
        if path == "network/view/isHttpProxyEnabled":
            return {"isHttpProxyEnabled": self.proxy_enabled}
        if path == "network/view/getHttpProxyExclusions":
            return {"getHttpProxyExclusions": self.proxy_exclusions}
        if path == "context/action/newContext":
            return {"contextId": "1"}
        if path in ACTIONS:
            return OK
        raise AssertionError(f"unexpected ZAP API path {path}")
