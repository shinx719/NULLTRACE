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
(200 и 401). Окончательный подсчёт уникальных endpoints и дедупликация находок — T-016/T-017. Разность 28 − 17
не является числом уникальных дополнительных находок GRAY_BOX: находки привязаны к наблюдениям endpoints и
частично повторяют те же правила на тех же путях с другим кодом ответа.

Повторный BLACK_BOX даёт те же endpoints и находки. Версия движка —
`zap/2.17.1 pscan/0.6.0 pscanrules/79.0.0`.
