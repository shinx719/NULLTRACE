"""T-020: отложенные замечания ревью PR #5 к ASGI-защите API.

6.2 — метод, заданный клиентом, не попадает в журналы как неконтролируемая строка, в том числе в
ветке неожиданных исключений middleware.
6.3 — при `http.disconnect` до полного тела запроса бизнес-операция не выполняется (проверка на
реальном приложении: цель не создаётся); положительный контроль — тот же запрос с полным телом.
"""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any

import pytest
from fastapi.testclient import TestClient

from nulltrace.api.security import ApiGuardMiddleware, method_label
from tests.api_helpers import BASE_URL, PROFILE, TRUSTED_ORIGIN, build_app

MARKER = "METHODMARKER7c1e"
HOST = BASE_URL.split("://", 1)[1].split("/")[0]


def scope(method: str, path: str = "/v1/targets", host: str = HOST) -> dict[str, Any]:
    return {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "root_path": "",
        "server": ("127.0.0.1", 8000),
        "client": ("127.0.0.1", 50000),
        "headers": [
            (b"host", host.encode()),
            (b"origin", TRUSTED_ORIGIN.encode()),
            (b"content-type", b"application/json"),
        ],
    }


def run(app: Any, scope_: dict[str, Any], messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Вызвать ASGI-приложение с заданной последовательностью входящих сообщений."""
    sent: list[dict[str, Any]] = []
    queue = list(messages)

    async def receive() -> dict[str, Any]:
        if queue:
            return queue.pop(0)
        return {"type": "http.disconnect"}

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    asyncio.run(app(scope_, receive, send))
    return sent


def test_method_label_accepts_only_known_methods() -> None:
    assert method_label("POST") == "POST"
    for raw in (MARKER, "get", "POST\r\nX: 1", "", "GET " + MARKER):
        assert method_label(raw) == "OTHER"


def test_unexpected_exception_logs_normalized_method(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)

    async def boom(_scope: Any, receive: Any, _send: Any) -> None:
        await receive()
        raise RuntimeError(f"failure {MARKER}")

    guard = ApiGuardMiddleware(boom, (TRUSTED_ORIGIN,), (HOST.split(":")[0],))
    sent = run(guard, scope(f"X{MARKER}"), [{"type": "http.request", "body": b""}])
    assert sent[0]["status"] == 500
    errors = [r.getMessage() for r in caplog.records if r.name == "nulltrace.api"]
    assert errors == ["unhandled error in OTHER <unmatched>: RuntimeError"]
    for record in caplog.records:
        assert MARKER not in record.getMessage() + str(record.args), record.name
    access = [r.getMessage() for r in caplog.records if r.name == "nulltrace.access"]
    assert access and access[-1].startswith("OTHER <unmatched> 500")


def test_disconnect_before_full_body_does_not_call_application(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.INFO, logger="nulltrace.access")
    calls: list[bytes] = []

    async def app(_scope: Any, receive: Any, _send: Any) -> None:
        calls.append((await receive())["body"])

    guard = ApiGuardMiddleware(app, (TRUSTED_ORIGIN,), (HOST.split(":")[0],))
    partial = [{"type": "http.request", "body": b'{"name": "x', "more_body": True}]
    assert run(guard, scope("POST"), [*partial, {"type": "http.disconnect"}]) == []
    assert calls == []
    access = [r.getMessage() for r in caplog.records if r.name == "nulltrace.access"]
    assert access[-1].startswith("POST <disconnected> -")
    # Положительный контроль: то же тело, полученное полностью, передаётся приложению.
    complete = [*partial, {"type": "http.request", "body": b'"}', "more_body": False}]
    run(guard, scope("POST"), complete)
    assert calls == [b'{"name": "x"}']


def test_disconnect_before_full_body_does_not_create_target(db_url: str) -> None:
    app = build_app(db_url)
    body = json.dumps({"name": "partial body target", "lab_profile_id": PROFILE}).encode()
    with TestClient(app, base_url=BASE_URL) as client:
        before = client.get("/v1/targets").json()["total"]
        half = len(body) // 2
        sent = run(
            app,
            scope("POST"),
            [
                {"type": "http.request", "body": body[:half], "more_body": True},
                {"type": "http.disconnect"},
            ],
        )
        assert sent == []  # ответ не отправляется: клиент отключился
        assert client.get("/v1/targets").json()["total"] == before  # состояние не изменилось
        # Положительный контроль: полное тело в тех же условиях создаёт цель.
        sent = run(
            app,
            scope("POST"),
            [
                {"type": "http.request", "body": body[:half], "more_body": True},
                {"type": "http.request", "body": body[half:], "more_body": False},
            ],
        )
        assert sent[0]["status"] == 201
        assert client.get("/v1/targets").json()["total"] == before + 1
