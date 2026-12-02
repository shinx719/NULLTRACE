from fastapi.testclient import TestClient

from nulltrace import __version__
from nulltrace.main import create_app


def test_health_returns_ok() -> None:
    client = TestClient(create_app())

    response = client.get("/health")

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/json")
    assert response.json() == {
        "status": "ok",
        "service": "nulltrace-backend",
        "version": __version__,
    }


def test_health_rejects_post() -> None:
    client = TestClient(create_app())

    response = client.post("/health")

    assert response.status_code == 405


def test_route_inventory_is_explicit() -> None:
    """Фиксирует полный список маршрутов, включая служебные маршруты FastAPI.

    Новый маршрут должен появляться осознанно: этот тест придётся обновить вместе с README.
    """
    paths = {getattr(route, "path", None) for route in create_app().routes}

    assert paths == {"/health", "/openapi.json", "/docs", "/docs/oauth2-redirect", "/redoc"}


def test_unknown_route_returns_404() -> None:
    client = TestClient(create_app())

    assert client.get("/scan").status_code == 404
