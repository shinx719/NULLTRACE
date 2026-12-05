# web-executor (T-027)

Сервер протокола сокета v2 (`docs/architecture/T-027-web-transport-v2.md`) и таблица заданий
веб-исполнителя. Кодек и транспорт — общий пакет `web/core` (`nulltrace_webcore`).

```
uv run --locked ruff check . && uv run --locked ruff format --check . && uv run --locked mypy && uv run --locked pytest
```

Тесты сервера на Unix-сокете выполняются только в Linux (на Windows `AF_UNIX` в Python недоступен).
