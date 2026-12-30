from fastapi.testclient import TestClient

from nulltrace import __version__
from nulltrace.main import create_app

# Доверенный хост (защита Host действует для всех методов, включая GET — ревью PR #5, A6).
TRUSTED_BASE_URL = "http://127.0.0.1"


def test_health_returns_ok() -> None:
    client = TestClient(create_app(), base_url=TRUSTED_BASE_URL)

    response = client.get("/health")

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/json")
    assert response.json() == {
        "status": "ok",
        "service": "nulltrace-backend",
        "version": __version__,
    }


def test_health_rejects_post() -> None:
    client = TestClient(create_app(), base_url=TRUSTED_BASE_URL)

    response = client.post("/health")

    assert response.status_code == 405
    assert response.json()["error"]["code"] == "METHOD_NOT_ALLOWED"


# Полный реестр маршрутов: (метод, путь). Служебные маршруты FastAPI (/openapi.json, /docs,
# /docs/oauth2-redirect, /redoc) создаются автоматически. Новый маршрут добавляется осознанно:
# вместе с этим списком обновляются README и docs/API.md.
EXPECTED_API_ROUTES = {
    ("GET", "/health"),
    ("GET", "/v1/lab-profiles"),
    ("GET", "/v1/targets"),
    ("POST", "/v1/targets"),
    ("GET", "/v1/targets/{target_id}"),
    ("PATCH", "/v1/targets/{target_id}"),
    ("GET", "/v1/audits"),
    ("POST", "/v1/audits"),
    ("GET", "/v1/audits/{audit_id}"),
    ("POST", "/v1/audits/{audit_id}/start"),
    ("POST", "/v1/audits/{audit_id}/cancel"),
    ("GET", "/v1/audits/{audit_id}/endpoints"),
    ("GET", "/v1/audits/{audit_id}/findings"),
    ("GET", "/v1/audits/{audit_id}/summary"),
    ("GET", "/v1/comparisons"),
    ("POST", "/v1/comparisons"),
    ("GET", "/v1/comparisons/{comparison_id}"),
    ("GET", "/v1/comparisons/{comparison_id}/endpoints"),
    ("GET", "/v1/comparisons/{comparison_id}/findings"),
    # T-019: отчёты (D-023)
    ("GET", "/v1/audits/{audit_id}/report"),
    ("GET", "/v1/comparisons/{comparison_id}/report"),
    # T-026: контроль области веб-целей (D-025, архитектура v0.2.0 §4.3)
    ("GET", "/v1/web-stands"),
    ("GET", "/v1/targets/{target_id}/revisions"),
    ("POST", "/v1/targets/{target_id}/revisions"),
    ("GET", "/v1/targets/{target_id}/revisions/{revision_id}"),
    ("POST", "/v1/targets/{target_id}/revisions/{revision_id}/approve"),
    ("POST", "/v1/targets/{target_id}/revisions/{revision_id}/revoke"),
    ("GET", "/v1/targets/{target_id}/auth-profiles"),
    ("GET", "/v1/audits/{audit_id}/plan"),
    # T-036: внешние сайты — регистрация, разрешение, отзыв; запуска и пробы нет
    ("GET", "/v1/sites"),
    ("POST", "/v1/sites/{site_id}/targets"),
    ("GET", "/v1/targets/{target_id}/site-revisions"),
    ("POST", "/v1/targets/{target_id}/site-revisions"),
    ("POST", "/v1/targets/{target_id}/site-revisions/{revision_id}/permit"),
    ("POST", "/v1/targets/{target_id}/site-revisions/{revision_id}/revoke"),
}
EXPECTED_SERVICE_PATHS = {"/openapi.json", "/docs", "/docs/oauth2-redirect", "/redoc"}


def test_route_inventory_is_explicit() -> None:
    app = create_app()
    schema_paths = app.openapi()["paths"]
    api_routes = {(method.upper(), path) for path, ops in schema_paths.items() for method in ops}
    service_paths = {getattr(r, "path", None) for r in app.routes} - {None, "/health"}

    assert api_routes == EXPECTED_API_ROUTES
    assert service_paths == EXPECTED_SERVICE_PATHS
    # DELETE в T-013 не реализуется.
    assert not any(method == "DELETE" for method, _ in api_routes)


def test_unknown_route_returns_404() -> None:
    client = TestClient(create_app(), base_url=TRUSTED_BASE_URL)

    response = client.get("/scan")

    assert response.status_code == 404
    assert response.json() == {"error": {"code": "NOT_FOUND", "message": "Объект не найден."}}
