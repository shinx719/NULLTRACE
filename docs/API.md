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
| POST | `/v1/targets` | 201 | Создать цель: учебная `{"name", "lab_profile_id"}` (как в v0.1.0) или веб-цель `{"name", "target_type": "WEB_APPLICATION", "stand_id", "route_ids", "declaration": true}` — T-026 |
| GET | `/v1/targets/{id}` | 200 | Цель |
| PATCH | `/v1/targets/{id}` | 200 | Изменить `name` и/или `enabled`. Профиль цели неизменен |
| GET | `/v1/audits?limit=&offset=` | 200 | Список аудитов |
| POST | `/v1/audits` | 201 | Создать аудит в статусе `QUEUED`: `{"target_id", "mode"}`; для веб-цели в режиме `GRAY_BOX` — ещё `auth_profile_id` (T-026) |
| GET | `/v1/audits/{id}` | 200 | Аудит |
| POST | `/v1/audits/{id}/start` | 202 | Запуск: `QUEUED → RUNNING` |
| POST | `/v1/audits/{id}/cancel` | 200 / 202 | Отмена: `QUEUED` → `CANCELLED` (200); для `RUNNING` — запрос остановки (202, `cancel_requested: true`), статус станет `CANCELLED` после подтверждения исполнителем. Если исполнитель уже вернул результат, остановка уже запрошена по тайм-ауту или при завершении приложения либо начата финализация — 409 `INVALID_STATE_TRANSITION` |
| GET | `/v1/audits/{id}/endpoints?limit=&offset=` | 200 | Уникальные endpoints (метод + путь) завершённого аудита с кодами ответа — T-016 |
| GET | `/v1/audits/{id}/findings?limit=&offset=&severity=&confidence=` | 200 | Логические находки завершённого аудита — T-016 |
| GET | `/v1/audits/{id}/summary` | 200 | Сводка результатов завершённого аудита — T-016 |
| POST | `/v1/comparisons` | 201 / 200 | Сравнение двух аудитов: `{"baseline_audit_id", "candidate_audit_id"}`; 200 — сравнение этой пары и версии уже существует — T-017 |
| GET | `/v1/comparisons?limit=&offset=&audit_id=&target_id=` | 200 | Список сравнений (новые сначала); `audit_id` — в любой роли — T-017 |
| GET | `/v1/comparisons/{id}` | 200 | Метаданные аудитов, версии, агрегированные метрики, предупреждение REQ-027 — T-017 |
| GET | `/v1/comparisons/{id}/endpoints?group=&changed=&limit=&offset=` | 200 | Элементы сравнения endpoints — T-017 |
| GET | `/v1/comparisons/{id}/findings?group=&severity=&changed=&limit=&offset=` | 200 | Элементы сравнения находок — T-017 |
| GET | `/v1/audits/{id}/report?format=&download=` | 200 | Отчёт по завершённому аудиту: HTML, PDF или JSON — T-019 |
| GET | `/v1/comparisons/{id}/report?format=&download=` | 200 | Отчёт по сравнению: HTML, PDF или JSON — T-019 |
| GET | `/v1/web-stands` | 200 | Стенды из манифестов оператора: `stand_id`, `display_name`, `manifest_digest`, маршруты (`route_id`, метод, шаблон пути), `auth_supported`. Без источника, значений параметров и секретов — T-026 |
| GET | `/v1/targets/{id}/revisions` | 200 | Ревизии области веб-цели (новые сначала) — T-026 |
| POST | `/v1/targets/{id}/revisions` | 201 | Новая ревизия `DRAFT`: `{"route_ids", "declaration": true}` — T-026 |
| GET | `/v1/targets/{id}/revisions/{rev}` | 200 | Ревизия — T-026 |
| POST | `/v1/targets/{id}/revisions/{rev}/approve` | 200 | `DRAFT → APPROVED` после допуска веб-исполнителем — T-026 |
| POST | `/v1/targets/{id}/revisions/{rev}/revoke` | 200 | `APPROVED → REVOKED`; ответ `{revision, stop_requested}` — T-026 |
| GET | `/v1/targets/{id}/auth-profiles` | 200 | Профили аутентификации веб-цели: только имя слота — T-026 |
| GET | `/v1/audits/{id}/plan` | 200 | Неизменяемый план веб-аудита (`AuditPlan` и шаги); у учебного аудита — 404 — T-026 |
| GET | `/v1/sites` | 200 | Внешние сайты из файлов оператора: источник, маршруты, digest, разрешения; без каталога — пустой список — T-036 |
| POST | `/v1/sites/{site_id}/targets` | 201 | Цель `EXTERNAL_SITE` и ревизия `DRAFT`: только `{"name"}` — T-036 |
| GET | `/v1/targets/{id}/site-revisions` | 200 | Ревизии внешнего сайта (новые сначала) — T-036 |
| POST | `/v1/targets/{id}/site-revisions` | 201 | Новая ревизия `DRAFT` по текущему манифесту: `{}` — T-036 |
| POST | `/v1/targets/{id}/site-revisions/{rev}/permit` | 200 | `DRAFT → PERMITTED`: `{"permit_id"}` — T-036 |
| POST | `/v1/targets/{id}/site-revisions/{rev}/revoke` | 200 | `PERMITTED → REVOKED`: `{}` — T-036 |
| GET | `/health` | 200 | Проверка работоспособности |

DELETE не реализован. Служебные маршруты FastAPI: `/openapi.json`, `/docs`, `/docs/oauth2-redirect`, `/redoc`.

## Входные данные

- Неизвестные поля запрещены (422). URL, хосты, команды, скрипты и учётные данные не принимаются.
- `lab_profile_id` — только зарегистрированный профиль (сейчас `training-lab-v1`), формат `^[a-z0-9][a-z0-9_-]{0,63}$`.
- `name` — 1–200 символов без управляющих символов; пробелы по краям обрезаются; имя уникально.
- `mode` — `BLACK_BOX` | `GRAY_BOX`. Идентификаторы — UUID.
- Пагинация: `limit` 1–200 (по умолчанию 50), `offset` 0–100 000. Сортировка стабильна: `created_at` по убыванию, затем `id`.

## Ответы

Цель: `id, name, target_type, lab_profile_id, stand_id, enabled, created_at` (`target_type` и `stand_id`
добавлены в T-026; у учебной цели `stand_id = null`, у веб-цели `lab_profile_id = null`).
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
| 409 | `TARGET_NAME_CONFLICT`, `TARGET_DISABLED`, `LAB_PROFILE_UNAVAILABLE`, `INVALID_STATE_TRANSITION`, `AUDIT_ALREADY_RUNNING`, `RESULTS_NOT_AVAILABLE`, `AUDITS_INCOMPATIBLE`, `COMPARISON_VERSION_UNSUPPORTED`, `NOT_WEB_TARGET`, `EXTERNAL_SITE_DISABLED`, `NOT_SITE_TARGET`, `PERMIT_MISMATCH`, `PERMIT_NOT_VALID`, `SITE_REVISION_ACTIVE`, `REVISION_STATE_CONFLICT`, `SCOPE_ALREADY_APPROVED`, `SCOPE_NOT_APPROVED`, `MANIFEST_MISMATCH`, `ADMISSION_REJECTED` |
| 413 | `PAYLOAD_TOO_LARGE` |
| 422 | `VALIDATION_ERROR`, `UNKNOWN_LAB_PROFILE`, `UNKNOWN_STAND`, `UNKNOWN_ROUTE`, `ROUTE_LIMIT_EXCEEDED`, `AUTH_NOT_SUPPORTED`, `AUTH_PROFILE_REQUIRED`, `AUTH_PROFILE_INVALID` |
| 500 | `INTERNAL_ERROR` |
| 503 | `EXECUTOR_UNAVAILABLE`, `CONTROLLER_NOT_READY`, `CONTROLLER_BLOCKED` |

Коды завершения аудита (`Audit.error_code`): `AUDIT_TIMEOUT`, `AUDIT_INTERRUPTED`, `EXECUTOR_ERROR`, `EXECUTOR_START_FAILED`,
`SCOPE_REVOKED` (T-026; ставит только backend после подтверждённой остановки, исполнитель вернуть его не может).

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

Режим `web` (T-027, `NULLTRACE_EXECUTOR=web`, разработка v0.2.0 — `compose.web.v02dev.yaml`): веб-аудиты выполняет
web-executor области оценки через Unix-сокет (`NULLTRACE_WEB_EXECUTOR_SOCKET`). Режимы `lab` и `web` взаимоисключающие:
в режиме `web` запуск учебного аудита — 503 `EXECUTOR_UNAVAILABLE`, в режиме `lab` — веб-аудита. Если после смены
режима остался RUNNING-аудит другого типа, управляющий процесс блокируется: запуск — 503 `CONTROLLER_BLOCKED`, аудит
остаётся RUNNING до возврата прежнего режима (ARCHITECTURE.md §14).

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

## Сравнение аудитов (T-017, D-021)

Сравнение строится только по сохранённым нормализованным результатам: новый аудит не запускается, lab-runner и ZAP
не вызываются. Роли направленные: baseline → candidate.

**Условия** (`POST`): оба аудита существуют (иначе 404 `NOT_FOUND`), `baseline_audit_id ≠ candidate_audit_id`
(иначе 422 `VALIDATION_ERROR`), оба `COMPLETED` (иначе 409 `RESULTS_NOT_AVAILABLE`), совместимы (иначе 409
`AUDITS_INCOMPATIBLE`, причины — в `details[].type`): `TARGET_MISMATCH`, `SCENARIO_VERSION_MISMATCH`,
`ENGINE_VERSION_MISMATCH`, `NORMALIZATION_VERSION_UNSUPPORTED` (в т. ч. аудиты до T-016 с `normalization_version =
null`), `NORMALIZATION_VERSION_MISMATCH`. Режимы аудитов могут различаться. Повторный `POST` той же пары → 200 и
существующее сравнение (конкурентные дубликаты исключены уникальным индексом). Сравнение, созданное другой
`algorithm_version`, не пересчитывается: чтение — 409 `COMPARISON_VERSION_UNSUPPORTED`.

**Метрики** (`SetMetrics`): `baseline_count`, `candidate_count`, `baseline_only_count`, `candidate_only_count`,
`common_count`, `union_count`, `jaccard_similarity` = common/union (1 — оба множества пусты), `relative_change` =
(candidate − baseline)/baseline **дробью**, не процентом (0 — оба 0; `null` — не определено, baseline = 0 и
candidate > 0; −1 — candidate = 0). Значения округлены до 6 знаков (половина к чётному); точное значение — из
счётчиков. Для endpoints: `unique` (метод + путь), `success` (есть ответ 2xx — не доказательство нарушения
авторизации), `access_denied` (есть ответ 401/403), число HTTP-наблюдений, `common_statuses_changed`. Для находок:
`findings` (fingerprint), `unique_rules`, `by_severity` (по каждому уровню: в baseline, в candidate, только в
baseline, только в candidate, общие без смены уровня, `changed_from`/`changed_to`, `relative_change`),
`severity_changes` (переходы уровня общих находок — не исчезновение и появление), `common_changed`.

**Элементы** — только постранично (`limit` 1–200). `group`: `BASELINE_ONLY` (наблюдается только в baseline),
`CANDIDATE_ONLY` (только в candidate), `COMMON` (в обоих); параметр повторяемый. `changed`: для endpoints — изменился
набор кодов общего endpoint, для находок — изменились атрибуты общей находки (`changed_fields`: `severity`,
`confidence`, `cwe_id`, `observed_statuses`, `occurrences`, `attributes_consistent`, `variants`). `severity`
(повторяемый): находка подходит, если её severity хотя бы в одном аудите, где она наблюдается, входит в набор.
Варианты (`variants`, `appeared_variants`, `disappeared_variants`) упорядочены: код ответа ↑ → severity ↓ →
confidence ↓ → сначала с CWE (по возрастанию), затем `cwe_id: null`.
Сортировка: endpoints — путь, метод; находки — группа → severity ↓ (в candidate, иначе в baseline) → правило → путь →
метод → fingerprint.

**REQ-027.** Статусов «устранено/исправлено» нет. Сводка и страницы содержат `notice`:
`{"code": "ABSENCE_IS_NOT_REMEDIATION", "message": "Отсутствие находки или endpoint в candidate не означает
устранения уязвимости: …"}` — возможны другой уровень доступа, покрытие сценария, недетерминизм анализа.

Примеры (синтетические наблюдения автотестов: BLACK_BOX → GRAY_BOX; сокращены):

```json
POST /v1/comparisons  {"baseline_audit_id": "e2778179-…", "candidate_audit_id": "1914a39a-…"}
201 {"id": "443eabb7-f66b-430d-8544-36ed035202fb", "algorithm_version": "nulltrace-diff/1",
 "created_at": "2026-12-03T07:30:20.169975Z", "target_id": "36de93aa-28d2-4610-9f2f-d6cf4c90f9f8",
 "baseline": {"id": "e2778179-b967-458d-9236-329b0dc36a50", "mode": "BLACK_BOX",
   "engine_version": "zap/2.17.1 pscan/0.6.0 pscanrules/79.0.0", "scenario_version": "training-lab-v1/scenario-1",
   "normalization_version": "nulltrace-norm/1"},
 "candidate": {"id": "1914a39a-e1f2-470a-9135-e8ecddd6388a", "mode": "GRAY_BOX", "…": "…"},
 "endpoints": {
   "unique": {"baseline_count": 8, "candidate_count": 11, "baseline_only_count": 0, "candidate_only_count": 3,
              "common_count": 8, "union_count": 11, "jaccard_similarity": 0.727273, "relative_change": 0.375},
   "success": {"baseline_count": 4, "candidate_count": 9, "baseline_only_count": 0, "candidate_only_count": 5,
               "common_count": 4, "union_count": 9, "jaccard_similarity": 0.444444, "relative_change": 1.25},
   "access_denied": {"baseline_count": 4, "candidate_count": 1, "baseline_only_count": 3, "candidate_only_count": 0,
                     "common_count": 1, "union_count": 4, "jaccard_similarity": 0.25, "relative_change": -0.75},
   "baseline_observations": 8, "candidate_observations": 12, "common_statuses_changed": 4},
 "findings": {
   "findings": {"baseline_count": 3, "candidate_count": 3, "baseline_only_count": 1, "candidate_only_count": 1,
                "common_count": 2, "union_count": 4, "jaccard_similarity": 0.5, "relative_change": 0.0},
   "by_severity": [{"severity": "MEDIUM", "baseline": 2, "candidate": 2, "baseline_only": 0, "candidate_only": 0,
                    "common_unchanged": 2, "changed_from": 0, "changed_to": 0, "relative_change": 0.0}, "…"],
   "severity_changes": [], "common_changed": 1, "unique_rules": {"…": "…"}},
 "notice": {"code": "ABSENCE_IS_NOT_REMEDIATION", "message": "Отсутствие находки или endpoint в candidate …"}}

GET /v1/comparisons/{id}/endpoints?changed=true&limit=1
{"items": [{"method": "GET", "path": "/account", "group": "COMMON",
   "baseline": {"statuses": [401], "classes": ["ACCESS_DENIED"], "success": false, "access_denied": true},
   "candidate": {"statuses": [200, 401], "classes": ["SUCCESS", "ACCESS_DENIED"], "success": true,
                 "access_denied": true},
   "appeared_statuses": [200], "disappeared_statuses": [], "statuses_changed": true}],
 "total": 4, "limit": 1, "offset": 0, "notice": {"code": "ABSENCE_IS_NOT_REMEDIATION", "message": "…"}}

GET /v1/comparisons/{id}/findings?changed=true
{"items": [{"fingerprint": "zap:v1:91462883cd88cbb3e6aa3fc917b5e58c496923975df38a767fe248f798b22508",
   "engine": "zap", "rule_id": "10038-1", "title": "Content Security Policy (CSP) Header Not Set", "group": "COMMON",
   "baseline": {"severity": "MEDIUM", "confidence": "HIGH", "cwe_id": 693,
     "endpoint": {"method": "GET", "path": "/account", "status_code": 401}, "observed_statuses": [401],
     "occurrences": 1, "attributes_consistent": true,
     "variants": [{"status_code": 401, "severity": "MEDIUM", "confidence": "HIGH", "cwe_id": 693}]},
   "candidate": {"severity": "MEDIUM", "confidence": "HIGH", "cwe_id": 693,
     "endpoint": {"method": "GET", "path": "/account", "status_code": 401}, "observed_statuses": [200, 401],
     "occurrences": 2, "attributes_consistent": false,
     "variants": [{"status_code": 200, "severity": "LOW", "confidence": "HIGH", "cwe_id": 693},
                  {"status_code": 401, "severity": "MEDIUM", "confidence": "HIGH", "cwe_id": 693}]},
   "changed_fields": ["observed_statuses", "occurrences", "attributes_consistent", "variants"],
   "appeared_variants": [{"status_code": 200, "severity": "LOW", "confidence": "HIGH", "cwe_id": 693}],
   "disappeared_variants": []}],
 "total": 1, "limit": 50, "offset": 0, "notice": {"code": "ABSENCE_IS_NOT_REMEDIATION", "message": "…"}}

POST /v1/comparisons  (аудиты разных целей)
409 {"error": {"code": "AUDITS_INCOMPATIBLE", "message": "Аудиты несовместимы для сравнения: …",
     "details": [{"loc": [], "type": "TARGET_MISMATCH"}]}}
```

## Отчёты (T-019, D-023)

Отчёт формируется из сохранённых результатов при каждом запросе (не хранится, сеть не используется) и содержит
полный результат объекта, а не текущую страницу списка.

| Параметр | Значения | По умолчанию |
|---|---|---|
| `format` | `html`, `pdf`, `json` | `html` |
| `download` | `true` — `Content-Disposition: attachment`, иначе `inline` | `false` |

| Формат | `Content-Type` | Особенности |
|---|---|---|
| `html` | `text/html; charset=utf-8` | самодостаточный документ без JavaScript и внешних ресурсов |
| `pdf` | `application/pdf` | A4, вложенные шрифты DejaVu (кириллица), номера страниц |
| `json` | `application/json` | учебные цели — `nulltrace-report/1`, веб-цели — `nulltrace-report/2` (`schema_version`); схемы — `docs/schemas/nulltrace-report-{1,2}.schema.json` |

Заголовки ответа: `Content-Disposition: inline|attachment; filename="nulltrace-{audit|comparison}-report-{uuid}.{html|pdf|json}"`,
`Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `Content-Security-Policy` (HTML: `default-src 'none';
style-src 'sha256-…'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`; JSON:
`default-src 'none'; frame-ancestors 'none'`; PDF — без CSP).

Ошибки:

| Статус | Код | Когда |
|---|---|---|
| 404 | `NOT_FOUND` | аудит или сравнение не найдено |
| 409 | `RESULTS_NOT_AVAILABLE` | аудит не `COMPLETED` |
| 409 | `COMPARISON_VERSION_UNSUPPORTED` | сравнение построено неподдерживаемой версией алгоритма |
| 422 | `VALIDATION_ERROR` | неизвестный `format`, неверный `download` или идентификатор |
| 422 | `REPORT_TOO_LARGE` | отчёт превышает лимит выбранного формата (D-023 п. 8); выберите другой формат |
| 429 | `REPORT_BUSY` | одновременно формируется максимальное число отчётов (2); повторите позже |

Обязательные предупреждения JSON (`notices[].code`): `PASSIVE_ANALYSIS_SCOPE`; для аудита без находок —
`NO_FINDINGS_IS_NOT_SECURITY`; для аудитов, сохранённых до T-016, — `LIMITED_HISTORICAL_DATA`; в сравнении первым —
`ABSENCE_IS_NOT_REMEDIATION` (REQ-027) и `METRICS_ARE_NOT_SECURITY_RATING`.

```text
GET /v1/audits/{id}/report?format=pdf&download=true
200 application/pdf; Content-Disposition: attachment; filename="nulltrace-audit-report-{id}.pdf"

GET /v1/audits/{id}/report?format=docx
422 {"error": {"code": "VALIDATION_ERROR", …, "details": [{"loc": ["query", "format"], …}]}}
```

Примеры отчётов (синтетические данные тестовой имитации): `docs/reports/examples/`.

## Управляющий процесс

Запуск аудитов возможен только после старта приложения: блокировка управляющего процесса взята,
восстановление выполнено. Иначе — 503 `CONTROLLER_NOT_READY`. Если итог аудита не удалось надёжно записать
или неизвестно, был ли запущен исполнитель, управляющий процесс блокируется: 503 `CONTROLLER_BLOCKED`
до перезапуска backend (см. `ARCHITECTURE.md` §7).

## Веб-цели и область аудита (T-026, D-025)

Реализован backend-контроль области. Без режима `web` утверждение ревизии и запуск веб-аудита возвращают
`503 EXECUTOR_UNAVAILABLE`. В режиме `web` (T-027) утверждение ревизии требует допуска исполнителем (`admit`, билет
области от оператора — `area-check.sh arm AREA admit`): отказ — 409 `ADMISSION_REJECTED`; запуск требует билета
`arm AREA execute` — без него исполнитель отказывает и аудит завершается `FAILED/EXECUTOR_START_FAILED`.
После запуска оператор выполняет `area-check.sh seal AREA AUDIT_ID`: без печати области `area-seal/1` в течение 120 с
после прогона успешного итога нет (`FAILED/EXECUTOR_ERROR`, до печати аудит `RUNNING`).

- **Манифесты.** Оператор кладёт манифесты `web-stand/1` в каталог `NULLTRACE_WEB_MANIFESTS_DIR`
  (не больше 32 файлов `*.json`, по 256 КиБ). Загрузка «всё или ничего»: ошибка любого манифеста
  останавливает запуск backend. Без переменной веб-стендов нет (`/v1/web-stands` — пустой список).
- **API не принимает URL.** Цель задаётся только `stand_id` и `route_ids` из манифеста; поля `url`,
  `origin`, `host`, шаблоны путей и значения параметров отклоняются (422, введённые значения не
  возвращаются и не журналируются). Маршрутов в ревизии — от 1 до 200, без повторов.
- **Декларация.** `declaration: true` обязательна — только JSON `true` (`1`, `1.0`, `"true"`, `"yes"`,
  `null`, `false` — 422); это заявление пользователя, а не доказательство права на проверку
  (`declaration_note` в ответе). Манифесты разбираются строго: повторяющиеся ключи JSON и
  `NaN`/`Infinity` — ошибка загрузки.
- **Ревизии.** `DRAFT → APPROVED → REVOKED`; `REVOKED → APPROVED` невозможен. У цели не больше одной
  `APPROVED`-ревизии. Утверждение требует допуска веб-исполнителем (стенд, digest манифеста, маршруты);
  отказ — `409 ADMISSION_REJECTED`, недоступность — `503`, ревизия остаётся `DRAFT`. Маршруты ревизии
  выдаются в порядке `route_id`.
- **Аудит веб-цели** создаётся только при `APPROVED`-ревизии (`409 SCOPE_NOT_APPROVED`) и совпадении
  digest манифеста (`409 MANIFEST_MISMATCH`). Вместе с аудитом в одной транзакции создаётся неизменяемый
  план: `BLACK_BOX` — маршруты в порядке манифеста; `GRAY_BOX` — `AUTH_LOGIN`, `AUTH_VERIFY`, маршруты,
  `AUTH_LOGOUT`, `AUTH_POST_LOGOUT_VERIFY` (нужен `auth_profile_id` этой цели; у стенда без
  аутентификации — `422 AUTH_NOT_SUPPORTED`).
- **Запуск** проверяет `APPROVED`-ревизию плана в той же транзакции, что и переход `QUEUED → RUNNING`.
  Веб-задание передаётся только веб-исполнителю, никогда — лабораторному.
- **Отзыв** (REQ-110): `RUNNING`-аудитам ревизии запрашивается остановка (`stop_requested` — число новых
  запросов остановки). Отзыв, зафиксированный до записи итога аудита, приоритетнее любого итога, в том
  числе отмены: `FAILED / SCOPE_REVOKED` записывается только после подтверждения остановки (или если
  исполнитель достоверно не запускался), результатов нет. Итог, записанный раньше отзыва, не меняется.
  Аудиты `QUEUED` по отозванной ревизии не запускаются. После перезапуска backend RUNNING-веб-аудит
  отозванной ревизии получает `SCOPE_REVOKED` только при подтверждении исполнителя; без подтверждения
  (в том числе если исполнитель недоступен) он остаётся RUNNING и блокирует новые запуски.
- **Сессия GRAY_BOX** (T-030). `session_state` в аудите и сводке: `TERMINATED` — выход подтверждён контрольным запросом;
  `NOT_TERMINATED` — завершение не доказано (признак `SESSION_NOT_TERMINATED`, а не ошибка аудита); `NOT_OPENED` — вход
  не отправлялся; `null` — BLACK_BOX и учебные аудиты. Отклонённый вход или проверка — `FAILED / AUTH_FAILED`.
- **Результаты** (T-029): `COMPLETED` записывается одной транзакцией с проверенным снимком наблюдений и находками.
  `endpoints`, `findings`, `summary` — как у учебных аудитов, но `path` — шаблон маршрута (`/products/{id:int}`),
  `normalization_version` = `nulltrace-norm/2`, `fingerprint` — `zap:v2:…`. Снимок не прошёл проверку целостности или не
  соответствует плану — `FAILED / ANALYSIS_FAILED` без данных. При
  чтении все строки результатов сверяются со снимком и планом (T-035); расхождение — `500 INTERNAL_ERROR` для результатов,
  сравнения (в том числе создания) и отчётов, без частичного ответа.
- **Служебные действия** (T-031). `endpoints`, `findings` и показатели `summary` — только маршруты области. Шаги `AUTH_*`
  возвращаются при `?service=true` (аудит и сравнение), их число — `service_endpoints`, `service_findings`. Находка,
  наблюдавшаяся и на маршруте, и на служебном шаге, относится к маршруту.
- **Сравнение** (T-031): `nulltrace-diff/2`. Обязательны одна цель, движок и нормализация. Дополнительные причины
  `AUDITS_INCOMPATIBLE`: `TARGET_TYPE_MISMATCH`; `COVERAGE_MISMATCH` — разные манифест, набор маршрутов или политика;
  `AUTH_CONTEXT_MISMATCH` — GRAY_BOX с разным контекстом аутентификации. BLACK_BOX и GRAY_BOX сравнимы. `notices` —
  пояснения без влияния на метрики: `ACCESS_LEVEL_DIFFERENCE`, `SCOPE_REVOKED_AFTER_AUDIT`, `SESSION_NOT_TERMINATED`;
  `notice` (`ABSENCE_IS_NOT_REMEDIATION`) обязателен, как и в v0.1.0.
- **Отчёт** (T-031): `nulltrace-report/2` — разделы v1 плюс стенд, область (ревизия и digest-ы плана), состояние сессии,
  покрытие плана по шагам и служебные действия отдельной группой. Источник, значения параметров и секреты не выводятся.

## Внешние сайты: регистрация и разрешение (T-036)

**Аудита внешних сайтов нет**: создание, запуск, результаты, сравнение и отчёт для цели `EXTERNAL_SITE` — `409 EXTERNAL_SITE_DISABLED` при
любом состоянии ревизии. Ни один маршрут к сайту не обращается. Контракт — `docs/architecture/T-036-external-contracts.md`.

- Сайты и разрешения берутся только из файлов оператора (`NULLTRACE_SITE_MANIFESTS_DIR`, чтение при старте). Клиент передаёт `name` и
  `permit_id`; URL, источник, маршруты, сроки и исход проверки контроля — `422`. `POST /v1/targets` этот тип не создаёт.
- `DRAFT → PERMITTED → REVOKED | EXPIRED`. Отказы допуска: `422 UNKNOWN_PERMIT`, `409 PERMIT_MISMATCH` (другой манифест), `409
  PERMIT_NOT_VALID` (срок), `409 MANIFEST_MISMATCH` (файл изменился), `409 SITE_REVISION_ACTIVE`, `409 REVISION_STATE_CONFLICT`.
- `PERMITTED` — оператор заявил о разрешении. Подлинность, юридическая сила и технический контроль сайта не подтверждены (`note`).
- `APPROVED`, `control_outcome` и `control_checked_at` описаны для T-038 и сейчас не заполняются.
