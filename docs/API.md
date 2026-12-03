# HTTP API NULLTRACE (v1)

> Статус: реализовано в T-013 (REVIEW, исправления по ревью PR #5). Машиночитаемая схема — `/openapi.json`, интерактивная — `/docs`.

## Адреса

| Откуда | Базовый адрес |
|---|---|
| Напрямую к backend | `http://127.0.0.1:8000/v1/...` |
| Через nginx фронтенда | `http://127.0.0.1:8080/api/v1/...` |

Оба адреса слушают только `127.0.0.1`. CORS не включён. Тело запроса — не больше **64 КиБ**
(413 `PAYLOAD_TOO_LARGE`; проверяются и `Content-Length`, и фактический объём, в том числе chunked).
Тело читается целиком до выполнения операции, поэтому лимит действует и для `start`/`cancel`, у которых
нет тела по схеме: при превышении состояние аудита не меняется.

## Маршруты

| Метод | Путь | Успех | Описание |
|---|---|---|---|
| GET | `/v1/lab-profiles` | 200 | Зарегистрированные учебные профили: `id`, `name`, `description`, `scenario_version`, `supported_modes`, `available` (без адресов, секретов и путей) — T-014 |
| GET | `/v1/targets?limit=&offset=` | 200 | Список целей |
| POST | `/v1/targets` | 201 | Создать цель: `{"name", "lab_profile_id"}` |
| GET | `/v1/targets/{id}` | 200 | Цель |
| PATCH | `/v1/targets/{id}` | 200 | Изменить `name` и/или `enabled`. Профиль цели неизменен |
| GET | `/v1/audits?limit=&offset=` | 200 | Список аудитов |
| POST | `/v1/audits` | 201 | Создать аудит в статусе `QUEUED`: `{"target_id", "mode"}` |
| GET | `/v1/audits/{id}` | 200 | Аудит |
| POST | `/v1/audits/{id}/start` | 202 | Запуск: `QUEUED → RUNNING` |
| POST | `/v1/audits/{id}/cancel` | 200 / 202 | Отмена: `QUEUED` → `CANCELLED` (200); для `RUNNING` — запрос остановки (202, `cancel_requested: true`), статус станет `CANCELLED` после подтверждения исполнителем. Если исполнитель уже вернул результат, остановка уже запрошена по тайм-ауту или при завершении приложения либо начата финализация — 409 `INVALID_STATE_TRANSITION` |
| GET | `/health` | 200 | Проверка работоспособности |

DELETE не реализован. Служебные маршруты FastAPI: `/openapi.json`, `/docs`, `/docs/oauth2-redirect`, `/redoc`.

## Входные данные

- Неизвестные поля запрещены (422). URL, хосты, команды, скрипты и учётные данные не принимаются.
- `lab_profile_id` — только зарегистрированный профиль (сейчас `training-lab-v1`), формат `^[a-z0-9][a-z0-9_-]{0,63}$`.
- `name` — 1–200 символов без управляющих символов; пробелы по краям обрезаются; имя уникально.
- `mode` — `BLACK_BOX` | `GRAY_BOX`. Идентификаторы — UUID.
- Пагинация: `limit` 1–200 (по умолчанию 50), `offset` 0–100 000. Сортировка стабильна: `created_at` по убыванию, затем `id`.

## Ответы

Цель: `id, name, lab_profile_id, enabled, created_at`.
Аудит: `id, target_id, mode, status, created_at, started_at, finished_at, engine_version, scenario_version,
error_code, cancel_requested`. Все даты — UTC (ISO 8601). Списки: `{items, total, limit, offset}`.

## Ошибки

Единый формат, без текстов исключений, traceback, введённых значений и деталей SQLite:

```json
{"error": {"code": "AUDIT_ALREADY_RUNNING", "message": "Уже выполняется другой аудит."}}
```

У ошибок валидации есть `details: [{"loc": [...], "type": "..."}]`. В `loc` попадают только известные
имена параметров и полей API и индексы, всё остальное (в том числе имена неизвестных полей) заменяется на `"*"`.
Введённые значения не возвращаются.

| HTTP | Коды |
|---|---|
| 403 | `FORBIDDEN_HOST`, `FORBIDDEN_ORIGIN` |
| 404 | `NOT_FOUND` |
| 405 | `METHOD_NOT_ALLOWED` |
| 409 | `TARGET_NAME_CONFLICT`, `TARGET_DISABLED`, `LAB_PROFILE_UNAVAILABLE`, `INVALID_STATE_TRANSITION`, `AUDIT_ALREADY_RUNNING` |
| 413 | `PAYLOAD_TOO_LARGE` |
| 422 | `VALIDATION_ERROR`, `UNKNOWN_LAB_PROFILE` |
| 500 | `INTERNAL_ERROR` |
| 503 | `EXECUTOR_UNAVAILABLE`, `CONTROLLER_NOT_READY`, `CONTROLLER_BLOCKED` |

Коды завершения аудита (`Audit.error_code`): `AUDIT_TIMEOUT`, `AUDIT_INTERRUPTED`, `EXECUTOR_ERROR`, `EXECUTOR_START_FAILED`.

## Защита API

Для **всех** методов, включая GET и OPTIONS (защита от DNS rebinding):
- `Host` (без порта) должен входить в `NULLTRACE_ALLOWED_HOSTS` (по умолчанию `127.0.0.1, localhost, backend`),
  иначе 403 `FORBIDDEN_HOST`.

Для изменяющих методов (POST, PATCH):
- `Origin`, если он есть, должен точно совпадать с одним из `NULLTRACE_TRUSTED_ORIGINS` (по умолчанию
  `http://127.0.0.1:8080`, `http://localhost:8080`, `http://127.0.0.1:5173`, `http://localhost:5173`);
  `Origin: null` отклоняется;
- без `Origin` отклоняются запросы с `Sec-Fetch-Site: cross-site` или `same-site`.

GET-запросы состояние не меняют. `*` в настройках запрещён.

## Исполнитель

По умолчанию исполнитель не подключён: `start` возвращает `503 EXECUTOR_UNAVAILABLE`. В лабораторной
конфигурации (`NULLTRACE_EXECUTOR=lab`, `compose.lab.yaml`) аудит выполняет lab-runner с пассивным анализом ZAP
(T-015). `start` разрешён, только когда движок анализа готов (`ping.available`); иначе — 503
`EXECUTOR_UNAVAILABLE`. Регистрация профиля в `/v1/lab-profiles` готовность движка не означает.

Коды завершения аудита T-015: `ANALYSIS_FAILED` (нет достоверного результата анализа: сбой ZAP, несовпадение
трафика сессии, некорректные или неполные наблюдения, наблюдения не соответствуют профилю и режиму,
неутверждённая версия движка), `LIMIT_EXCEEDED` (превышен лимит REQ-046), `EXECUTOR_ERROR` (результат не
соответствует заданию: версия сценария, число обязательных шагов). Во всех случаях endpoints и находки не
сохраняются. Пока lab-runner не подтвердил очистку ZAP (ZAP недоступен), аудит остаётся `RUNNING`, слот занят
(D-017): итог появляется только после подтверждённой очистки. Наблюдения (endpoints, находки) записываются
в БД вместе с итогом `COMPLETED`; маршрутов для их чтения в API пока нет (T-016 и далее).
Тестовый исполнитель используется только в автотестах и в рабочей конфигурации недоступен.

## Управляющий процесс

Запуск аудитов возможен только после старта приложения: блокировка управляющего процесса взята,
восстановление выполнено. Иначе — 503 `CONTROLLER_NOT_READY`. Если итог аудита не удалось надёжно записать
или неизвестно, был ли запущен исполнитель, управляющий процесс блокируется: 503 `CONTROLLER_BLOCKED`
до перезапуска backend (см. `ARCHITECTURE.md` §7).
