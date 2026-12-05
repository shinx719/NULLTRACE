"""T-013: API целей — реестр профилей, валидация, PATCH, пагинация, безопасность ответов."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from tests.api_helpers import BASE_URL, PROFILE, assert_error, build_app, new_target

# Поля v0.1.0 + `target_type`, `stand_id` (T-026, аддитивно; у учебной цели — TRAINING_LAB и null).
TARGET_KEYS = {"id", "name", "lab_profile_id", "enabled", "created_at", "target_type", "stand_id"}


@pytest.fixture
def client(db_url: str) -> TestClient:
    return TestClient(build_app(db_url), base_url=BASE_URL)


def test_create_registered_target(client: TestClient) -> None:
    r = client.post("/v1/targets", json={"name": "  Учебная цель  ", "lab_profile_id": PROFILE})

    assert r.status_code == 201
    body = r.json()
    assert set(body) == TARGET_KEYS
    assert body["name"] == "Учебная цель"
    assert body["lab_profile_id"] == PROFILE
    assert body["enabled"] is True
    assert body["created_at"].endswith("Z") or body["created_at"].endswith("+00:00")
    assert client.get(f"/v1/targets/{body['id']}").json() == body


def test_unknown_profile_is_rejected(client: TestClient) -> None:
    r = client.post("/v1/targets", json={"name": "x", "lab_profile_id": "juice-shop"})
    assert_error(r, 422, "UNKNOWN_LAB_PROFILE")
    assert client.get("/v1/targets").json()["total"] == 0


@pytest.mark.parametrize(
    "profile",
    [
        "http://example.com",
        "https://10.0.0.1/admin",
        "10.0.0.1",
        "example.com",
        "../../etc/passwd",
        "rm -rf /",
        "TRAINING-LAB-V1",
        "",
    ],
)
def test_urls_hosts_and_commands_are_not_accepted_as_profile(
    client: TestClient, profile: str
) -> None:
    r = client.post("/v1/targets", json={"name": "x", "lab_profile_id": profile})
    assert_error(r, 422, "VALIDATION_ERROR")


@pytest.mark.parametrize(
    "extra",
    [
        {"url": "http://example.com"},
        {"host": "10.0.0.1"},
        {"command": "curl evil"},
        {"script": "x"},
        {"username": "admin", "password": "SECRET-MARKER-42"},
        {"token": "SECRET-MARKER-42"},
    ],
)
def test_unknown_fields_are_rejected_and_not_echoed(
    client: TestClient, extra: dict[str, str]
) -> None:
    r = client.post("/v1/targets", json={"name": "x", "lab_profile_id": PROFILE, **extra})
    assert_error(r, 422, "VALIDATION_ERROR")
    assert "SECRET-MARKER-42" not in r.text
    assert "example.com" not in r.text
    for detail in r.json()["error"]["details"]:
        assert set(detail) == {"loc", "type"}


@pytest.mark.parametrize("name", ["", "   ", "a" * 201, "line\nbreak", "tab\there"])
def test_target_name_validation(client: TestClient, name: str) -> None:
    r = client.post("/v1/targets", json={"name": name, "lab_profile_id": PROFILE})
    assert_error(r, 422, "VALIDATION_ERROR")


def test_duplicate_target_name_conflict(client: TestClient) -> None:
    new_target(client, "dup")
    r = client.post("/v1/targets", json={"name": "dup", "lab_profile_id": PROFILE})
    assert_error(r, 409, "TARGET_NAME_CONFLICT")


def test_get_unknown_and_malformed_target_id(client: TestClient) -> None:
    assert_error(client.get("/v1/targets/00000000-0000-4000-8000-000000000000"), 404, "NOT_FOUND")
    assert_error(client.get("/v1/targets/not-a-uuid"), 422, "VALIDATION_ERROR")


def test_patch_changes_only_name_and_enabled(client: TestClient) -> None:
    target = new_target(client, "before")

    r = client.patch(f"/v1/targets/{target['id']}", json={"name": "after", "enabled": False})
    assert r.status_code == 200
    assert r.json()["name"] == "after"
    assert r.json()["enabled"] is False
    assert r.json()["lab_profile_id"] == PROFILE

    r = client.patch(f"/v1/targets/{target['id']}", json={"lab_profile_id": "other"})
    assert_error(r, 422, "VALIDATION_ERROR")
    r = client.patch(f"/v1/targets/{target['id']}", json={})
    assert_error(r, 422, "VALIDATION_ERROR")
    r = client.patch(f"/v1/targets/{target['id']}", json={"enabled": "yes please"})
    assert_error(r, 422, "VALIDATION_ERROR")
    assert client.get(f"/v1/targets/{target['id']}").json()["lab_profile_id"] == PROFILE


def test_patch_unknown_target_and_name_conflict(client: TestClient) -> None:
    a = new_target(client, "a")
    new_target(client, "b")
    assert_error(
        client.patch("/v1/targets/00000000-0000-4000-8000-000000000000", json={"enabled": True}),
        404,
        "NOT_FOUND",
    )
    assert_error(
        client.patch(f"/v1/targets/{a['id']}", json={"name": "b"}), 409, "TARGET_NAME_CONFLICT"
    )


def test_delete_is_not_supported(client: TestClient) -> None:
    target = new_target(client)
    assert_error(client.delete(f"/v1/targets/{target['id']}"), 405, "METHOD_NOT_ALLOWED")


def test_pagination_is_stable_and_bounded(client: TestClient) -> None:
    created = [new_target(client, f"t{i}")["id"] for i in range(7)]

    seen: list[str] = []
    for offset in range(0, 8, 3):
        page = client.get("/v1/targets", params={"limit": 3, "offset": offset}).json()
        assert page["total"] == 7
        assert page["limit"] == 3
        assert page["offset"] == offset
        seen.extend(item["id"] for item in page["items"])
    assert sorted(seen) == sorted(created)
    assert len(seen) == len(set(seen)) == 7

    first = client.get("/v1/targets", params={"limit": 200}).json()["items"]
    second = client.get("/v1/targets", params={"limit": 200}).json()["items"]
    assert [t["id"] for t in first] == [t["id"] for t in second]
    keys = [(t["created_at"], t["id"]) for t in first]
    assert keys == sorted(keys, reverse=True)

    assert_error(client.get("/v1/targets", params={"limit": 201}), 422, "VALIDATION_ERROR")
    assert_error(client.get("/v1/targets", params={"limit": 0}), 422, "VALIDATION_ERROR")
    assert_error(client.get("/v1/targets", params={"offset": -1}), 422, "VALIDATION_ERROR")
