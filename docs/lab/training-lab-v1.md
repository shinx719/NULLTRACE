# Учебный профиль `training-lab-v1` (NULLTRACE Training Lab)

> T-014. Собственное учебное приложение вымышленной компании «Пример-Т». Все данные синтетические.
> Механизмов эксплуатации, исполнения кода и доступа к хосту нет. Приложение доступно только во внутренней
> сети `lab` (`internal: true`), порты на хосте не публикуются.

## Компоненты

| Компонент | Каталог | Назначение |
|---|---|---|
| training-app | `lab/training-app` | Учебное веб-приложение (FastAPI), профиль `training-lab-v1` |
| lab-runner | `lab/runner` | Исполнитель сценариев (стандартная библиотека Python), Unix-сокет (D-018) |
| Compose | `compose.lab.yaml` | Сеть `lab`, volume сокета, секрет, лимиты |
| Секрет | `lab/.secrets/lab_credentials.json` | Учебные учётные данные (вне Git), `lab/scripts/generate-lab-secrets.sh` |

## Маршруты training-app

| Метод | Путь | Без сессии | С сессией | Назначение |
|---|---|---|---|---|
| GET | `/` | 200 | 200 | Главная страница |
| GET | `/about` | 200 | 200 | О компании |
| GET | `/services` | 200 | 200 | Каталог услуг |
| GET | `/login` | 200 | 200 | Форма входа |
| POST | `/login` | 303 → `/account` при верных данных, 401 при неверных, 400 при некорректном теле (не form-urlencoded, не UTF-8, лишние или повторные поля), 413 при теле > 4 КиБ | — | Вход (form-urlencoded) |
| POST | `/logout` | 303 → `/` | 303 → `/`, сессия удаляется на сервере | Выход |
| GET | `/account` | 401 | 200 | Личный кабинет |
| GET | `/account/profile` | 401 | 200 | Профиль вымышленного сотрудника |
| GET | `/account/documents` | 401 | 200 | Список синтетических документов |
| GET | `/account/documents/{doc_id}` | 401 | 200 (`doc-001`, `doc-002`), 404 | Синтетический документ |
| GET | `/account/stats` | 401 | 200 | Внутренняя статистика |
| GET | `/healthz` | 200 | 200 | Служебная проверка (healthcheck) |

Сессия: cookie `nt_lab_session` (случайный токен, `HttpOnly`, `SameSite=Strict`, `Path=/`, TTL 15 мин),
хранится только в памяти процесса. `/docs`, `/redoc`, `/openapi.json` отключены. Журнал доступа Uvicorn отключён.

## Сценарии `training-lab-v1/scenario-1`

Детерминированные, версионируемые, без перебора адресов и активных проверок. Адрес приложения задаёт
конфигурация исполнителя (`LAB_TARGET_URL`), а не задание. Пауза между шагами `LAB_STEP_DELAY_S` (0,25 с в
`compose.lab.yaml`) прерывается остановкой. Каждый прогон использует новое хранилище cookies.

**BLACK_BOX** (8 шагов): `GET /` 200 → `GET /about` 200 → `GET /services` 200 → `GET /login` 200 →
`GET /account` 401 → `GET /account/profile` 401 → `GET /account/documents` 401 → `GET /account/stats` 401.

**GRAY_BOX** (12 шагов): четыре публичных шага → `POST /login` (учебная учётная запись) 303 →
`GET /account` 200 → `GET /account/profile` 200 → `GET /account/documents` 200 →
`GET /account/documents/doc-001` 200 → `GET /account/stats` 200 → `POST /logout` 303 → `GET /account` 401.

При остановке или ошибке GRAY_BOX после входа исполнитель выполняет `POST /logout` (сессия закрывается на сервере).

Результат прогона: `outcome` (COMPLETED/FAILED/STOPPED), `error_code` (`SCENARIO_FAILED`,
`LAB_TARGET_UNREACHABLE`, `CREDENTIALS_UNAVAILABLE`, `EXECUTOR_ERROR`), `engine_version`
(`lab-runner/0.1.0+scenario-only`), `scenario_version`, `steps_total`, `steps_passed`.
**Успешный сценарий — не аудит безопасности:** движка анализа нет до T-015.

## Ожидаемые наблюдения для T-015/T-020

| Наблюдение | BLACK_BOX | GRAY_BOX |
|---|---|---|
| Уникальные endpoints (метод + путь) | 8 | 11 (`/account` встречается дважды) |
| Закрытая область | только ответы 401 | ответы 200 для `/account*`, 401 после выхода |
| Cookie сессии | не выдаётся | выдаётся при входе: `HttpOnly`, `SameSite=Strict`, без `Secure` (HTTP внутри лаборатории) |
| Формы | форма входа (GET `/login`) | форма входа + отправка формы |
| Заголовки безопасности | не настраивались специально (CSP, X-Frame-Options и др. отсутствуют) — ожидаемые пассивные находки на всех страницах | те же, плюс страницы закрытой области |

Эти наблюдения — ожидания для дифференциального сравнения (REQ-025…REQ-027); отсутствие находки в одном
из режимов не означает её устранения.

### Фактические результаты пассивного анализа ZAP (T-015, `lab-check.sh`)

| | BLACK_BOX | GRAY_BOX |
|---|---|---|
| Наблюдения endpoints (метод + путь + код) | 8 (8 уникальных пар метод + путь); недоступны: `GET /account`, `/account/profile`, `/account/stats`, `/account/documents` — 401 | 12 наблюдений, **11 уникальных пар метод + путь** (`GET /account` — 200 и 401 после выхода) |
| Находки (правило + endpoint) | 17 | 28 |
| Правила | `10020-1` (Anti-clickjacking Header), `10021` (X-Content-Type-Options Header Missing), `10038-1` (Content Security Policy Header Not Set), `10202` (Absence of Anti-CSRF Tokens) | те же |

Число наблюдений endpoints не равно числу уникальных endpoints: в GRAY_BOX `GET /account` наблюдается дважды
(200 и 401). Разность 28 − 17 не является числом дополнительных находок GRAY_BOX: это другие endpoints сценария,
а сравнение аудитов — T-017.

### Нормализованные результаты (T-016, API результатов, `lab-check.sh`, 2026-12-03)

| | BLACK_BOX | GRAY_BOX |
|---|---|---|
| `http_observations` / `unique_endpoints` | 8 / 8 | 12 / 11 |
| По классам кода (наблюдения) | SUCCESS 4, ACCESS_DENIED 4 | SUCCESS 9, REDIRECT 2 (`POST /login`, `POST /logout` — 303), ACCESS_DENIED 1 |
| Логические находки (fingerprint) | 17 (MEDIUM 13, LOW 4) | 28 (MEDIUM 19, LOW 9) |
| Уникальные правила | 4 | 4 |
| Находки с несколькими кодами ответа | 0 | 0 |

Фактически ZAP не сообщает на `GET /account` (401, после выхода) правил, которые совпали бы с правилами того же
endpoint с кодом 200, поэтому объединений по коду ответа в реальном прогоне нет; число находок совпадает с T-015.
Объединение 200 + 401 и расхождение атрибутов проверяются синтетическими golden-тестами (`endpoint_200_and_401`,
`conflicting_attributes`, `gray_box_lab`). Повторный BLACK_BOX через API даёт те же endpoints, находки (без `id`)
и сводку (без `audit_id`).

### Сравнение аудитов (T-017, API сравнений, `lab-check.sh`, 2026-12-03)

| | BLACK_BOX → GRAY_BOX | BLACK_BOX → повторный BLACK_BOX |
|---|---|---|
| Endpoints (метод + путь): B / C / только B / только C / общие / объединение | 8 / 11 / 0 / 3 / 8 / 11 | 8 / 8 / 0 / 0 / 8 / 8 |
| Endpoints: J; Δ | 8/11 = 0.727273; 3/8 = 0.375 | 1; 0 |
| HTTP-наблюдения B / C | 8 / 12 | 8 / 8 |
| Только в candidate | `POST /login`, `POST /logout`, `GET /account/documents/doc-001` | — |
| Изменение кодов общих endpoints | `GET /account` [401] → [200, 401]; `/account/profile`, `/account/documents`, `/account/stats` [401] → [200] | нет |
| Endpoints с ответом 2xx: B / C; J; Δ | 4 / 9; 4/9 = 0.444444; 5/4 = 1.25 | — |
| Находки (fingerprint): B / C / только B / только C / общие / объединение | 17 / 28 / 0 / 11 / 17 / 28 | 17 / 17 / 0 / 0 / 17 / 17 |
| Находки: J; Δ | 17/28 = 0.607143; 11/17 = 0.647059 | 1; 0 |
| Общие находки с изменёнными атрибутами | 4: `10038-1` на `GET /account`, `/account/profile`, `/account/documents`, `/account/stats` — `observed_statuses`, `variants` ([401] → [200]) | 0 |
| По severity (B / C / только B / только C) | MEDIUM 13 / 19 / 0 / 6; LOW 4 / 9 / 0 / 5; смен уровня нет | — |

Все 17 находок BLACK_BOX наблюдаются и в GRAY_BOX (fingerprint без кода ответа): правило `10038-1` на закрытых
маршрутах в BLACK_BOX сообщено для ответа 401, в GRAY_BOX — для ответа 200; это общие находки с изменившимися кодами,
а не новые. 11 fingerprint наблюдаются только в GRAY_BOX. Отсутствие находки в candidate не означает устранения (REQ-027). Повторное создание сравнения
возвращает ту же запись, число аудитов не меняется (сравнение не запускает аудит).

Повторный BLACK_BOX даёт те же endpoints и находки. Версия движка —
`zap/2.17.1 pscan/0.6.0 pscanrules/79.0.0`.
