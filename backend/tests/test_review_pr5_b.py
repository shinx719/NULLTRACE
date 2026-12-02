"""Регрессионные тесты по повторному ревью PR #5 (T-013): B1–B3."""

from __future__ import annotations

import logging
import os
import uuid
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from nulltrace.config import Settings
from nulltrace.core.logging_setup import configure_logging
from nulltrace.core.process_lock import ControllerLockError, lock_path_for_database
from nulltrace.db.location import (
    UnsupportedDatabaseUrlError,
    canonical_sqlite_url,
    resolve_sqlite_database,
)
from nulltrace.db.migrate import upgrade
from nulltrace.main import create_app
from tests.api_helpers import BASE_URL, assert_error, build_app, new_audit, new_target
from tests.fake_executor import FakeExecutor

MARKER = "MARKER-SECRET-b2c9"
LIMIT = 64 * 1024

_OPEN: list[TestClient] = []


@pytest.fixture(autouse=True)
def _close_clients() -> Iterator[None]:
    yield
    while _OPEN:
        _OPEN.pop().__exit__(None, None, None)


@pytest.fixture
def fake() -> Iterator[FakeExecutor]:
    executor = FakeExecutor()
    yield executor
    executor.finish.set()
    executor.ack_stop.set()


def start_client(app: object) -> TestClient:
    client = TestClient(app, base_url=BASE_URL)  # type: ignore[arg-type]
    client.__enter__()
    _OPEN.append(client)
    return client


# --- B1: канонический путь к БД ------------------------------------------------------------------


def test_equivalent_urls_resolve_to_one_database_and_one_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "data").mkdir()
    (tmp_path / "other").mkdir()
    monkeypatch.chdir(tmp_path)
    absolute = (tmp_path / "data" / "nt.db").resolve()
    variants = [
        "sqlite:///data/nt.db",
        "sqlite:///./data/nt.db",
        "sqlite:///other/../data/nt.db",
        f"sqlite:///{absolute.as_posix()}",
        f"sqlite+pysqlite:///{absolute.as_posix()}",
    ]
    paths = {resolve_sqlite_database(v) for v in variants}
    locks = {lock_path_for_database(v) for v in variants}
    assert paths == {absolute}
    assert locks == {absolute.with_name("nt.db.controller.lock")}


def test_symlinked_path_shares_the_lock(tmp_path: Path) -> None:
    real_dir = tmp_path / "real"
    real_dir.mkdir()
    link_dir = tmp_path / "link"
    try:
        os.symlink(real_dir, link_dir, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("символические ссылки недоступны в этой среде")
    via_link = resolve_sqlite_database(f"sqlite:///{(link_dir / 'nt.db').as_posix()}")
    direct = resolve_sqlite_database(f"sqlite:///{(real_dir / 'nt.db').as_posix()}")
    assert via_link == direct


def test_second_instance_with_different_spelling_is_refused(
    tmp_path: Path, fake: FakeExecutor, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "data").mkdir()
    (tmp_path / "x").mkdir()
    monkeypatch.chdir(tmp_path)
    absolute_url = canonical_sqlite_url((tmp_path / "data" / "nt.db").resolve())
    upgrade(absolute_url)
    first = start_client(create_app(Settings(database_url=absolute_url), fake))
    assert first.get("/health").status_code == 200

    other_spelling = "sqlite:///x/../data/nt.db"  # относительный путь с `..`
    second = TestClient(create_app(Settings(database_url=other_spelling), FakeExecutor()))
    with pytest.raises(ControllerLockError):
        second.__enter__()


@pytest.mark.parametrize(
    "url",
    [
        "sqlite://",
        "sqlite:///",
        "sqlite:///:memory:",
        "sqlite:///file:nt.db?mode=memory&uri=true",
        "sqlite:///nt.db?uri=true",
        "sqlite:///nt.db?timeout=5",
        "sqlite://user:pw@host/nt.db",
        "postgresql://u@h/db",
        "not a url",
    ],
)
def test_unsupported_urls_are_rejected_at_startup(url: str) -> None:
    with pytest.raises(UnsupportedDatabaseUrlError):
        resolve_sqlite_database(url)
    with pytest.raises(UnsupportedDatabaseUrlError):
        lock_path_for_database(url)
    with pytest.raises(UnsupportedDatabaseUrlError):
        create_app(Settings(database_url=url))


def test_directory_path_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(UnsupportedDatabaseUrlError):
        resolve_sqlite_database(f"sqlite:///{tmp_path.as_posix()}")


# --- B3: тело запроса проверяется до бизнес-операции ---------------------------------------------


def _big_chunks() -> Iterator[bytes]:
    for _ in range(80):
        yield b"a" * 1024


@pytest.mark.parametrize("action", ["start", "cancel"])
def test_oversized_body_without_content_length_on_bodyless_route(
    db_url: str, fake: FakeExecutor, action: str
) -> None:
    client = start_client(build_app(db_url, fake))
    audit_id = new_audit(client, new_target(client)["id"])["id"]

    r = client.post(f"/v1/audits/{audit_id}/{action}", content=_big_chunks())

    assert "content-length" not in {k.lower() for k in r.request.headers}
    assert_error(r, 413, "PAYLOAD_TOO_LARGE")
    assert client.get(f"/v1/audits/{audit_id}").json()["status"] == "QUEUED"
    assert fake.calls == 0


@pytest.mark.parametrize("action", ["start", "cancel"])
def test_oversized_content_length_on_bodyless_route(
    db_url: str, fake: FakeExecutor, action: str
) -> None:
    client = start_client(build_app(db_url, fake))
    audit_id = new_audit(client, new_target(client)["id"])["id"]
    r = client.post(f"/v1/audits/{audit_id}/{action}", content=b"a" * (LIMIT + 1))
    assert_error(r, 413, "PAYLOAD_TOO_LARGE")
    assert client.get(f"/v1/audits/{audit_id}").json()["status"] == "QUEUED"
    assert fake.calls == 0


def test_small_body_on_bodyless_route_still_works(db_url: str, fake: FakeExecutor) -> None:
    """Предварительное чтение тела не ломает обработку: тело повторно передаётся приложению."""
    client = start_client(build_app(db_url, fake))
    audit_id = new_audit(client, new_target(client)["id"])["id"]
    r = client.post(f"/v1/audits/{audit_id}/start", content=b"{}")
    assert r.status_code == 202
    fake.finish.set()


def test_body_exactly_at_limit_passes_guard_on_create(db_url: str) -> None:
    client = TestClient(build_app(db_url), base_url=BASE_URL)
    r = client.post(
        "/v1/targets", content=b" " * LIMIT, headers={"content-type": "application/json"}
    )
    assert_error(r, 422, "VALIDATION_ERROR")  # не 413


# --- B2: журнал доступа backend ------------------------------------------------------------------


def _access(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [r.getMessage() for r in caplog.records if r.name == "nulltrace.access"]


def test_access_log_uses_route_template_not_actual_path(
    db_url: str, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO, logger="nulltrace.access")
    client = TestClient(build_app(db_url), base_url=BASE_URL)
    some_id = uuid.uuid4()

    client.get(f"/v1/audits/{some_id}?token={MARKER}")
    client.get(f"/{MARKER}/admin?x={MARKER}")
    client.request("MARKERMETHOD", "/v1/targets")
    TestClient(build_app(db_url), base_url="http://attacker.example").get(f"/{MARKER}")

    lines = _access(caplog)
    assert lines[0].startswith("GET /v1/audits/{audit_id} 404 ")
    assert lines[1].startswith("GET <unmatched> 404 ")
    assert lines[2].startswith("OTHER /v1/targets 405 ")
    assert lines[3].startswith("GET <rejected> 403 ")
    joined = "\n".join(lines)
    assert MARKER not in joined
    assert str(some_id) not in joined


def test_configure_logging_outputs_nulltrace_logs_once(capfd: pytest.CaptureFixture[str]) -> None:
    root = logging.getLogger("nulltrace")
    before = list(root.handlers)
    try:
        configure_logging()
        configure_logging()  # идемпотентно
        added = [h for h in root.handlers if h not in before]
        assert len(added) == 1
        logging.getLogger("nulltrace.access").info("GET /v1/targets 200 1.0ms")
        err = capfd.readouterr().err
        assert "nulltrace.access GET /v1/targets 200" in err
    finally:
        for handler in list(root.handlers):
            if handler not in before:
                root.removeHandler(handler)
        root.propagate = True
        root.setLevel(logging.NOTSET)
