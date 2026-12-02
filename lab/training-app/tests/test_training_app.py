"""Учебное приложение training-lab-v1: публичная и закрытая область, сессии, отсутствие утечек."""

from __future__ import annotations

import json
import logging
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from training_app.app import (
    SESSION_COOKIE,
    LabCredentials,
    SessionStore,
    create_app,
    load_credentials,
)

# Фиктивные значения только для тестов (не настоящие учётные данные).
USER = "test-user-fixture"
PASSWORD = "fixture-password-not-secret"  # noqa: S105
PUBLIC = ["/", "/about", "/services", "/login"]
PRIVATE = [
    "/account",
    "/account/profile",
    "/account/documents",
    "/account/documents/doc-001",
    "/account/stats",
]


@pytest.fixture
def client() -> TestClient:
    return TestClient(create_app(LabCredentials(USER, PASSWORD)))


def login(client: TestClient, user: str = USER, password: str = PASSWORD) -> int:
    r = client.post(
        "/login",
        content=f"username={user}&password={password}",
        headers={"content-type": "application/x-www-form-urlencoded"},
        follow_redirects=False,
    )
    return r.status_code


@pytest.mark.parametrize("path", PUBLIC)
def test_public_pages_available(client: TestClient, path: str) -> None:
    r = client.get(path)
    assert r.status_code == 200
    assert "вымышлен" in r.text.lower()


@pytest.mark.parametrize("path", PRIVATE)
def test_private_area_requires_session(client: TestClient, path: str) -> None:
    assert client.get(path).status_code == 401
    client.cookies.set(SESSION_COOKIE, "forged-token")
    assert client.get(path).status_code == 401


def test_login_logout_flow(client: TestClient) -> None:
    assert login(client) == 303
    for path in PRIVATE:
        assert client.get(path).status_code == 200, path
    r = client.post("/logout", follow_redirects=False)
    assert r.status_code == 303
    for path in PRIVATE:
        assert client.get(path).status_code == 401, path


def test_session_cookie_attributes(client: TestClient) -> None:
    r = client.post(
        "/login",
        content=f"username={USER}&password={PASSWORD}",
        headers={"content-type": "application/x-www-form-urlencoded"},
        follow_redirects=False,
    )
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie and "path=/" in cookie


@pytest.mark.parametrize(
    ("user", "password"), [(USER, "wrong"), ("other", PASSWORD), ("", ""), (USER, "")]
)
def test_wrong_credentials_rejected(client: TestClient, user: str, password: str) -> None:
    assert login(client, user, password) == 401
    assert client.get("/account").status_code == 401


def test_logout_invalidates_server_session(client: TestClient) -> None:
    login(client)
    token = client.cookies.get(SESSION_COOKIE)
    client.post("/logout")
    client.cookies.set(SESSION_COOKIE, token or "")
    assert client.get("/account").status_code == 401


def test_session_expiry() -> None:
    now = [100.0]
    store = SessionStore(ttl_s=10, clock=lambda: now[0])
    token = store.create("u")
    assert store.user(token) == "u"
    now[0] = 111.0
    assert store.user(token) is None


def test_independent_sessions(client: TestClient) -> None:
    """Состояние одного прогона не влияет на другой: новая сессия без cookie не авторизована."""
    login(client)
    fresh = TestClient(client.app)
    assert fresh.get("/account").status_code == 401


def test_oversized_login_form_rejected(client: TestClient) -> None:
    r = client.post(
        "/login",
        content="username=" + "a" * 5000,
        headers={"content-type": "application/x-www-form-urlencoded"},
    )
    assert r.status_code == 413


def test_unknown_document_404(client: TestClient) -> None:
    login(client)
    assert client.get("/account/documents/doc-999").status_code == 404


def test_no_api_docs_exposed(client: TestClient) -> None:
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert client.get(path).status_code == 404


def test_credentials_not_logged(client: TestClient, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    login(client)
    login(client, USER, "wrong-attempt")
    for record in caplog.records:
        if record.name.split(".")[0] in ("httpx", "httpx2", "httpcore"):
            continue
        assert PASSWORD not in record.getMessage()
        assert "wrong-attempt" not in record.getMessage()


def test_load_credentials(tmp_path: Path) -> None:
    good = tmp_path / "c.json"
    good.write_text(json.dumps({"username": "u", "password": "p"}), encoding="utf-8")
    assert load_credentials(good) == LabCredentials("u", "p")
    bad = tmp_path / "b.json"
    bad.write_text(json.dumps({"username": "", "password": "p"}), encoding="utf-8")
    with pytest.raises(ValueError, match="некорректен"):
        load_credentials(bad)


@pytest.mark.parametrize(
    ("body", "content_type"),
    [
        (b"a=1&b=2&c=3&d=4&e=5&f=6", "application/x-www-form-urlencoded"),  # слишком много полей
        (b"username=\xff\xfe&password=x", "application/x-www-form-urlencoded"),  # не UTF-8
        (b"username=a&username=b&password=x", "application/x-www-form-urlencoded"),  # повтор
        (b"garbage-without-equals", "application/x-www-form-urlencoded"),
        (b'{"username": "a", "password": "b"}', "application/json"),
        (b"username=a&password=b", "text/plain"),
    ],
)
def test_malformed_login_body_is_400(client: TestClient, body: bytes, content_type: str) -> None:
    r = client.post("/login", content=body, headers={"content-type": content_type})
    assert r.status_code == 400
    assert client.get("/account").status_code == 401
