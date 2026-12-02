"""T-013: безопасный формат ошибок, отсутствие утечек, защита изменяющих запросов, конфигурация."""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from nulltrace.audits.service import AuditService
from nulltrace.config import load_settings
from tests.api_helpers import BASE_URL, PROFILE, TRUSTED_ORIGIN, assert_error, build_app, new_target

FORBIDDEN_RESPONSE_KEYS = {"url", "host", "password", "token", "cookie", "secret", "credentials"}


@pytest.fixture
def client(db_url: str) -> TestClient:
    return TestClient(build_app(db_url), base_url=BASE_URL)


def _all_keys(value: object) -> set[str]:
    if isinstance(value, dict):
        keys = set(value)
        for v in value.values():
            keys |= _all_keys(v)
        return keys
    if isinstance(value, list):
        out: set[str] = set()
        for v in value:
            out |= _all_keys(v)
        return out
    return set()


# --- формат ошибок и утечки ----------------------------------------------------------------------


def test_internal_error_is_generic(db_url: str, monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_args: object, **_kwargs: object) -> None:
        raise RuntimeError("sqlite3.OperationalError at /data/nulltrace.db password=hunter2")

    monkeypatch.setattr(AuditService, "list_targets", boom)
    client = TestClient(build_app(db_url), base_url=BASE_URL, raise_server_exceptions=False)

    r = client.get("/v1/targets")

    assert_error(r, 500, "INTERNAL_ERROR")
    assert r.json() == {"error": {"code": "INTERNAL_ERROR", "message": "Внутренняя ошибка."}}
    for leak in ("sqlite", "hunter2", "/data", "Traceback", "RuntimeError"):
        assert leak not in r.text


def test_validation_details_do_not_echo_input(client: TestClient) -> None:
    r = client.post(
        "/v1/targets", json={"name": "x" * 500 + "MARKER", "lab_profile_id": "Bad Value MARKER"}
    )
    assert_error(r, 422, "VALIDATION_ERROR")
    assert "MARKER" not in r.text
    assert all(set(d) == {"loc", "type"} for d in r.json()["error"]["details"])


def test_malformed_json_is_validation_error(client: TestClient) -> None:
    r = client.post(
        "/v1/targets", content=b"{not json", headers={"content-type": "application/json"}
    )
    assert_error(r, 422, "VALIDATION_ERROR")


def test_responses_contain_no_sensitive_fields(client: TestClient) -> None:
    target = new_target(client)
    audit = client.post("/v1/audits", json={"target_id": target["id"], "mode": "GRAY_BOX"}).json()
    payloads = [
        client.get("/v1/targets").json(),
        client.get(f"/v1/targets/{target['id']}").json(),
        client.get("/v1/audits").json(),
        client.get(f"/v1/audits/{audit['id']}").json(),
    ]
    for payload in payloads:
        assert not (_all_keys(payload) & FORBIDDEN_RESPONSE_KEYS)
        assert "http://" not in json.dumps(payload) and "https://" not in json.dumps(payload)


# --- защита изменяющих запросов ------------------------------------------------------------------


def _create(client: TestClient, headers: dict[str, str]) -> int:
    return client.post(
        "/v1/targets", json={"name": "x", "lab_profile_id": PROFILE}, headers=headers
    ).status_code


@pytest.mark.parametrize(
    "headers",
    [
        {"origin": "http://evil.example"},
        {"origin": "null"},
        {"origin": "http://127.0.0.1:8080.evil.example"},
        {"origin": "http://127.0.0.1:9999"},
        {"sec-fetch-site": "cross-site"},
        {"sec-fetch-site": "same-site"},
    ],
)
def test_mutating_requests_from_untrusted_sources_are_rejected(
    client: TestClient, headers: dict[str, str]
) -> None:
    r = client.post("/v1/targets", json={"name": "x", "lab_profile_id": PROFILE}, headers=headers)
    assert_error(r, 403, "FORBIDDEN_ORIGIN")
    assert client.get("/v1/targets").json()["total"] == 0


def test_untrusted_host_is_rejected_for_mutations(db_url: str) -> None:
    evil = TestClient(build_app(db_url), base_url="http://evil.example")
    r = evil.post("/v1/targets", json={"name": "x", "lab_profile_id": PROFILE})
    assert_error(r, 403, "FORBIDDEN_ORIGIN")


@pytest.mark.parametrize("path", ["/start", "/cancel"])
def test_audit_actions_protected(client: TestClient, path: str) -> None:
    target = new_target(client)
    audit = client.post("/v1/audits", json={"target_id": target["id"], "mode": "BLACK_BOX"}).json()
    r = client.post(f"/v1/audits/{audit['id']}{path}", headers={"origin": "http://evil.example"})
    assert_error(r, 403, "FORBIDDEN_ORIGIN")
    assert client.get(f"/v1/audits/{audit['id']}").json()["status"] == "QUEUED"


def test_patch_protected(client: TestClient) -> None:
    target = new_target(client)
    r = client.patch(
        f"/v1/targets/{target['id']}",
        json={"enabled": False},
        headers={"origin": "http://evil.example"},
    )
    assert_error(r, 403, "FORBIDDEN_ORIGIN")
    assert client.get(f"/v1/targets/{target['id']}").json()["enabled"] is True


def test_trusted_origin_and_same_origin_are_allowed(client: TestClient) -> None:
    assert _create(client, {"origin": TRUSTED_ORIGIN}) == 201
    r = client.post(
        "/v1/targets",
        json={"name": "y", "lab_profile_id": PROFILE},
        headers={"sec-fetch-site": "same-origin"},
    )
    assert r.status_code == 201


def test_get_is_not_blocked_and_no_cors_headers(client: TestClient) -> None:
    r = client.get("/v1/targets", headers={"origin": "http://evil.example"})
    assert r.status_code == 200
    assert "access-control-allow-origin" not in {k.lower() for k in r.headers}
    preflight = client.options(
        "/v1/targets",
        headers={"origin": "http://evil.example", "access-control-request-method": "POST"},
    )
    assert "access-control-allow-origin" not in {k.lower() for k in preflight.headers}


# --- конфигурация --------------------------------------------------------------------------------


@pytest.mark.parametrize("value", ["abc", "0", "0.5", "-1", "999999", "nan"])
def test_invalid_timeout_config_rejected(value: str) -> None:
    with pytest.raises(ValueError, match="NULLTRACE_AUDIT_TIMEOUT_S"):
        load_settings(
            {"NULLTRACE_DATABASE_URL": "sqlite:///:memory:", "NULLTRACE_AUDIT_TIMEOUT_S": value}
        )


def test_timeout_config_default_and_override() -> None:
    assert load_settings({"NULLTRACE_DATABASE_URL": "sqlite:///:memory:"}).audit_timeout_s == 900
    settings = load_settings(
        {"NULLTRACE_DATABASE_URL": "sqlite:///:memory:", "NULLTRACE_AUDIT_TIMEOUT_S": "60"}
    )
    assert settings.audit_timeout_s == 60


@pytest.mark.parametrize("env", ["NULLTRACE_TRUSTED_ORIGINS", "NULLTRACE_ALLOWED_HOSTS"])
def test_wildcards_rejected_in_origin_and_host_config(env: str) -> None:
    with pytest.raises(ValueError, match="запрещён"):
        load_settings({"NULLTRACE_DATABASE_URL": "sqlite:///:memory:", env: "*"})
