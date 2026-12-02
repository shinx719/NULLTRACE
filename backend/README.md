# NULLTRACE backend

Каркас (T-009): FastAPI-приложение, в котором есть только `GET /health`. Функционала сканирования нет.

## Хранение данных (T-012)

- SQLite + SQLAlchemy 2.x, миграции Alembic (`src/nulltrace/db/migrations`), начальная ревизия `0001`.
- Путь к БД: `NULLTRACE_DATA_DIR` (по умолчанию `./data`) → `<dir>/nulltrace.db`; для особых случаев
  `NULLTRACE_DATABASE_URL` (только `sqlite…`).
- `uv run nulltrace-migrate` — применить миграции; `uv run nulltrace-migrate --check` — код 1, если БД не на head.
- Внешние ключи SQLite включаются на каждом соединении; транзакции начинаются явным `BEGIN`.
- Все даты — UTC (`UTCDateTime`: значения без часового пояса отклоняются).
- Новая миграция: `uv run python -c "from alembic import command; from nulltrace.db.migrate import alembic_config;
  command.revision(alembic_config('sqlite:///./data/dev.db'), message='...', autogenerate=True)"` на БД,
  приведённой к head; тест `test_models_match_migrations` ловит забытые миграции.

## Маршруты

| Маршрут | Происхождение | Назначение |
|---|---|---|
| `GET /health` | код проекта | проверка работоспособности: `{"status":"ok","service":"nulltrace-backend","version":"…"}` |
| `GET /openapi.json` | FastAPI, создаётся автоматически | OpenAPI-схема |
| `GET /docs` | FastAPI, создаётся автоматически | Swagger UI |
| `GET /docs/oauth2-redirect` | FastAPI, создаётся автоматически | служебная страница Swagger UI |
| `GET /redoc` | FastAPI, создаётся автоматически | ReDoc |
| `/v1/targets`, `/v1/targets/{id}` (GET, POST, PATCH) | код проекта (T-013) | цели — см. `docs/API.md` |
| `/v1/audits`, `/v1/audits/{id}`, `/v1/audits/{id}/start`, `/v1/audits/{id}/cancel` | код проекта (T-013) | аудиты — см. `docs/API.md` |

Список (метод, путь) зафиксирован тестом `test_route_inventory_is_explicit`.

Примечания:
- `/docs` и `/redoc` подгружают JS и CSS Swagger UI и ReDoc с внешнего CDN в браузере. Через nginx фронтенда
  (`/api/docs`) их блокирует CSP, при прямом обращении к `127.0.0.1:8000/docs` они работают.
- Отключать ли эти маршруты в релизной конфигурации, решается до релиза v0.1.0. Схема раскрывает
  только описание API `/v1`, без данных.

Команды выполняются из каталога `backend/`. Нужен [uv](https://docs.astral.sh/uv/) и Python 3.12, установленный через uv.

```bash
uv sync --locked                       # окружение .venv из uv.lock
uv run pytest                          # тесты
uv run ruff check .                    # линтер
uv run ruff format --check .           # проверка форматирования
uv run mypy                            # проверка типов
uv run uvicorn --factory nulltrace.main:app_factory --host 127.0.0.1 --port 8000
```
