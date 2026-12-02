# NULLTRACE backend

Каркас (T-009): FastAPI-приложение, в котором есть только `GET /health`. Функционала сканирования нет.

Команды выполняются из каталога `backend/`. Нужен [uv](https://docs.astral.sh/uv/) и Python 3.12, установленный через uv.

```bash
uv sync --locked                       # окружение .venv из uv.lock
uv run pytest                          # тесты
uv run ruff check .                    # линтер
uv run ruff format --check .           # проверка форматирования
uv run mypy                            # проверка типов
uv run uvicorn nulltrace.main:app --host 127.0.0.1 --port 8000
```
