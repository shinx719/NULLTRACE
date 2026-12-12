# web-executor (T-027)

Сервер протокола сокета v2 (`docs/architecture/T-027-web-transport-v2.md`) и таблица заданий
веб-исполнителя. Кодек и транспорт — общий пакет `web/core` (`nulltrace_webcore`).

```
uv run --locked ruff check . && uv run --locked ruff format --check . && uv run --locked mypy && uv run --locked pytest
```

Тесты сервера на Unix-сокете выполняются только в Linux (на Windows `AF_UNIX` в Python недоступен).

Билет области — `area-ticket/2` (T-028 §28.7.2): адреса по сетям, `stand_port`, `stand_mac`, `gate_boot`.
Стенд доступен только через gate (`egress.py`, §28.7.3–§28.7.5): `run/begin` до инициализации ZAP, на каждый шаг
своё разрешение и токен `X-NT-Permit`, `revoke` после записи ZAP, `run/end` и `quiesced`, учёт
(`nulltrace_webcore.gateledger`) и исход шагов О1–О6. Имя стенда исполнитель не разрешает (AG-06).
Ключ управления — `WEB_EXECUTOR_GATE_KEY_FILE` (по умолчанию `/run/secrets/gate_key`).
