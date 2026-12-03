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
| GET | `/v1/audits/{id}/endpoints?limit=&offset=` | 200 | Уникальные endpoints (метод + путь) завершённого аудита с кодами ответа — T-016 |
| GET | `/v1/audits/{id}/findings?limit=&offset=&severity=&confidence=` | 200 | Логические находки завершённого аудита — T-016 |
| GET | `/v1/audits/{id}/summary` | 200 | Сводка результатов завершённого аудита — T-016 |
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
| 409 | `TARGET_NAME_CONFLICT`, `TARGET_DISABLED`, `LAB_PROFILE_UNAVAILABLE`, `INVALID_STATE_TRANSITION`, `AUDIT_ALREADY_RUNNING`, `RESULTS_NOT_AVAILABLE` |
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
в БД вместе с итогом `COMPLETED` и читаются маршрутами результатов (T-016, ниже).
Тестовый исполнитель используется только в автотестах и в рабочей конфигурации недоступен.

## Результаты аудита (T-016, D-020)

Результаты возвращаются **только** для аудита в статусе `COMPLETED` (наблюдения записываются в той же транзакции,
что переход в `COMPLETED`). Для `QUEUED`, `RUNNING`, `FAILED`, `CANCELLED` — 409 `RESULTS_NOT_AVAILABLE`
(«Результаты доступны только для завершённого аудита.»), для неизвестного аудита — 404 `NOT_FOUND`.
Сырых HTTP-данных, свободного текста движка, query, хостов и учётных данных в ответах нет.

- **`/endpoints`** — уникальные endpoints (метод + путь), сортировка по пути, затем методу. `statuses` — все
  наблюдавшиеся коды, `classes` — их классы: `SUCCESS` (2xx), `REDIRECT` (3xx), `ACCESS_DENIED` (401/403), `OTHER`.
  `success` — был ответ 2xx; `redirect` — был ответ 3xx (**не** доказывает доступ к содержимому);
  `access_denied` — был ответ 401/403. `total` — число уникальных endpoints, `http_observations` — число
  наблюдений (метод + путь + код). Пагинация — как у списков (`limit` 1–200, `offset`).
- **`/findings`** — логические находки (одна на fingerprint). Фильтры: `severity` и `confidence`, повторяемые
  (`?severity=HIGH&severity=MEDIUM`), значения — перечисления (иначе 422). Сортировка стабильна: severity ↓ →
  confidence ↓ → `rule_id` → путь → метод → fingerprint. `endpoint` — основное наблюдение (D-020),
  `observed_statuses` — коды всех наблюдений находки, `occurrences` — число уникальных вариантов наблюдения
  (наблюдение endpoint + severity + confidence + CWE), `attributes_consistent = false` — варианты сообщили разные
  severity/confidence/CWE, в том числе на одном и том же коде ответа. `confidence` — уверенность движка в признаке, а не
  подтверждение эксплуатируемости.
- **`/summary`** — `http_observations`, `unique_endpoints`, распределения по классам кода (наблюдений и
  уникальных endpoints; endpoint с кодами 200 и 401 учитывается в обоих классах), `findings`, распределения по
  severity и confidence, `unique_rules`, версии `engine_version`, `scenario_version`, `normalization_version`
  (`null` — аудит завершён до T-016).

Примеры (синтетические наблюдения автотестов, GRAY_BOX; `remediation` сокращён):

```json
GET /v1/audits/{id}/summary
{"audit_id": "d89ea723-0f6e-421c-b15e-02fa7ab0c1ba", "mode": "GRAY_BOX",
 "engine_version": "zap/2.17.1 pscan/0.6.0 pscanrules/79.0.0", "scenario_version": "training-lab-v1/scenario-1",
 "normalization_version": "nulltrace-norm/1", "http_observations": 12, "unique_endpoints": 11,
 "observations_by_class": {"SUCCESS": 9, "REDIRECT": 2, "ACCESS_DENIED": 1, "OTHER": 0},
 "unique_endpoints_by_class": {"SUCCESS": 9, "REDIRECT": 2, "ACCESS_DENIED": 1, "OTHER": 0},
 "findings": 5, "findings_by_severity": {"HIGH": 0, "MEDIUM": 3, "LOW": 1, "INFO": 1, "UNKNOWN": 0},
 "findings_by_confidence": {"CONFIRMED": 0, "HIGH": 1, "MEDIUM": 3, "LOW": 1, "UNKNOWN": 0}, "unique_rules": 4}

GET /v1/audits/{id}/endpoints?limit=2&offset=1
{"items": [
  {"method": "GET", "path": "/about", "statuses": [200], "classes": ["SUCCESS"],
   "success": true, "redirect": false, "access_denied": false},
  {"method": "GET", "path": "/account", "statuses": [200, 401], "classes": ["SUCCESS", "ACCESS_DENIED"],
   "success": true, "redirect": false, "access_denied": true}],
 "total": 11, "limit": 2, "offset": 1, "http_observations": 12}

GET /v1/audits/{id}/findings?limit=1&offset=2
{"items": [{"id": "848837b3-1c58-437b-a067-f8f1d62c15cb", "engine": "zap", "rule_id": "10020-1",
  "title": "Anti-clickjacking Header", "severity": "MEDIUM", "confidence": "MEDIUM", "cwe_id": 1021,
  "remediation": "Ответ не запрещает встраивание страницы во фрейм … Описание правила: https://www.zaproxy.org/docs/alerts/10020-1/",
  "fingerprint": "zap:v1:c35a0c9f44fed980b04212cdb94048684b89011fa9ef7704a9a8ec3ef3eb1ec8",
  "endpoint": {"method": "GET", "path": "/account", "status_code": 200},
  "observed_statuses": [200, 401], "occurrences": 2, "attributes_consistent": false}],
 "total": 5, "limit": 1, "offset": 2}

GET /v1/audits/{id}/summary   (аудит RUNNING)
409 {"error": {"code": "RESULTS_NOT_AVAILABLE", "message": "Результаты доступны только для завершённого аудита."}}
```

## Управляющий процесс

Запуск аудитов возможен только после старта приложения: блокировка управляющего процесса взята,
восстановление выполнено. Иначе — 503 `CONTROLLER_NOT_READY`. Если итог аудита не удалось надёжно записать
или неизвестно, был ли запущен исполнитель, управляющий процесс блокируется: 503 `CONTROLLER_BLOCKED`
до перезапуска backend (см. `ARCHITECTURE.md` §7).
