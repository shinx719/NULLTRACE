# nulltrace-webcore

Общий код backend и web-executor (T-027): протокол сокета v2 (`nulltrace_webcore.protocol`). Только стандартная
библиотека. Контракт — `docs/architecture/T-027-web-transport-v2.md`.

```
uv run --locked pytest
uv run --locked ruff check . && uv run --locked mypy
```
