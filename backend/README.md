# NULLTRACE backend

Каркас (T-009): FastAPI-приложение, в котором есть только `GET /health`. Функционала сканирования нет.

## Маршруты

| Маршрут | Происхождение | Назначение |
|---|---|---|
| `GET /health` | код проекта | проверка работоспособности: `{"status":"ok","service":"nulltrace-backend","version":"…"}` |
| `GET /openapi.json` | FastAPI, создаётся автоматически | OpenAPI-схема |
| `GET /docs` | FastAPI, создаётся автоматически | Swagger UI |
| `GET /docs/oauth2-redirect` | FastAPI, создаётся автоматически | служебная страница Swagger UI |
| `GET /redoc` | FastAPI, создаётся автоматически | ReDoc |

Для всех GET-маршрутов также работает `HEAD`. Полный список зафиксирован тестом `test_route_inventory_is_explicit`.

Примечания:
- `/docs` и `/redoc` подгружают JS и CSS Swagger UI и ReDoc с внешнего CDN в браузере. Через nginx фронтенда
  (`/api/docs`) их блокирует CSP, при прямом обращении к `127.0.0.1:8000/docs` они работают.
- Отключать ли эти маршруты в релизной конфигурации, решается в T-002. Пока они раскрывают только схему с `/health`.

Команды выполняются из каталога `backend/`. Нужен [uv](https://docs.astral.sh/uv/) и Python 3.12, установленный через uv.

```bash
uv sync --locked                       # окружение .venv из uv.lock
uv run pytest                          # тесты
uv run ruff check .                    # линтер
uv run ruff format --check .           # проверка форматирования
uv run mypy                            # проверка типов
uv run uvicorn nulltrace.main:app --host 127.0.0.1 --port 8000
```
