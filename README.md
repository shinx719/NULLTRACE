# NULLTRACE

Платформа автоматизированного аудита информационной безопасности веб-приложений.

**Статус:** каркас приложения (T-009). Функционала аудита и сканирования **пока нет**.
Требования и архитектура утверждаются в T-002. Начни с [`START_HERE.md`](START_HERE.md).

> Платформа предназначена для аудита только собственных систем и систем,
> на проверку которых есть явное разрешение.

## Состав

| Каталог | Что внутри |
|---|---|
| `backend/` | Python 3.12, FastAPI; собственный endpoint один — `GET /health`, плюс служебные маршруты, которые FastAPI создаёт автоматически: `/openapi.json`, `/docs`, `/docs/oauth2-redirect`, `/redoc` (см. [`backend/README.md`](backend/README.md)); зависимости зафиксированы в `uv.lock` |
| `frontend/` | React + TypeScript + Vite + Tailwind CSS; зависимости зафиксированы в `package-lock.json` |
| `compose.yaml` | backend и frontend (nginx), порты только на `127.0.0.1` |
| `.github/workflows/ci.yml` | Gitleaks, ruff/mypy/pytest, eslint/prettier/tsc/build, сборка Compose и smoke-тест |
| `infra/wsl/` | установка и проверка WSL2 + Docker Engine для локальной лаборатории |

## Требования

- [uv](https://docs.astral.sh/uv/) 0.13+ и Python 3.12 (`uv python install 3.12`). Системный Python не используется.
- Node.js 26 LTS и npm.
- Docker Engine с плагином Compose. На Windows — внутри WSL2, см. [`infra/wsl/README.md`](infra/wsl/README.md).

## Запуск для разработки

Backend (из каталога `backend/`):

```bash
uv sync --locked
uv run nulltrace-migrate          # создать/обновить SQLite в ./data (NULLTRACE_DATA_DIR)
uv run uvicorn --factory nulltrace.main:app_factory --host 127.0.0.1 --port 8000
```

Frontend (из каталога `frontend/`, в другом терминале):

```bash
npm ci
npm run dev
```

Откройте http://127.0.0.1:5173. Запросы `/api/*` dev-сервер проксирует на backend.

Проверки frontend: `npm run lint`, `npm run typecheck`, `npm test` (Vitest), `npm run build`.

## Пользовательский интерфейс (T-018)

После запуска через Docker Compose откройте http://127.0.0.1:8080. Демонстрационный сценарий выполняется в UI:
«Цели» → новая цель учебного профиля → «Аудиты» → BLACK_BOX → «Запустить» → результаты → GRAY_BOX → «Сравнить»
(baseline — BLACK_BOX). Для запуска аудитов нужна лабораторная конфигурация (`compose.lab.yaml`, раздел ниже);
в основной конфигурации запуск отклоняется с кодом `EXECUTOR_UNAVAILABLE`.

Браузерные E2E (Playwright) — против развёрнутого стека, из каталога `frontend/`:

```bash
npx playwright install chromium      # или PW_CHANNEL=msedge / chrome — установленный браузер
npx playwright test --grep @smoke    # основная конфигурация (без исполнителя)
npx playwright test --grep @lab      # лаборатория: полный сценарий BLACK_BOX → GRAY_BOX → сравнение
```

`E2E_BASE_URL` (по умолчанию `http://127.0.0.1:8080`, только локальный адрес), `E2E_SCREENSHOT_DIR` — сохранить
скриншоты. Скриншоты реального сценария: [`docs/ui/t018/`](docs/ui/t018/).

## Отчёты (T-019)

Раздел «Отчёты» в UI (или кнопки на страницах аудита и сравнения): «Открыть HTML» и скачивание HTML, PDF, JSON
полного отчёта по завершённому аудиту или сравнению. API: `GET /v1/audits/{id}/report?format=html|pdf|json` и
`GET /v1/comparisons/{id}/report?format=…` (см. [`docs/API.md`](docs/API.md)). Отчёты формируются без сети и не
сохраняются. Примеры на синтетических данных: [`docs/reports/examples/`](docs/reports/examples/), JSON Schema:
[`docs/schemas/nulltrace-report-1.schema.json`](docs/schemas/nulltrace-report-1.schema.json), скриншоты:
[`docs/ui/t019/`](docs/ui/t019/).

## Запуск через Docker Compose

Из корня репозитория (на Windows — в WSL от root, см. D-009):

```bash
docker compose up --build --detach --wait
curl http://127.0.0.1:8000/health        # backend
curl http://127.0.0.1:8080/api/health    # через nginx frontend
docker compose down                      # данные SQLite остаются в volume nulltrace_data
```

Frontend доступен по адресу http://127.0.0.1:8080.

Сервис `migrate` при каждом запуске применяет миграции Alembic к БД в volume `data` и завершается;
backend стартует только после его успешного завершения. `docker compose down --volumes` **удаляет** БД.

Проверка хранения и hardening запускается в **отдельном** тестовом проекте и не затрагивает рабочую БД:
`bash .github/scripts/compose-persistence-check.sh` (уникальный проект `nulltrace-test-…`, override
`compose.test.yaml`, порты `127.0.0.1:18000/18080`, собственный volume; по завершении скрипт удаляет только
свои ресурсы и проверяет, что ничего не осталось).

## Учебная лаборатория (T-014)

```bash
bash lab/scripts/generate-lab-secrets.sh                                   # локальные учебные учётные данные (вне Git)
docker compose -f compose.yaml -f compose.lab.yaml up --build --detach --wait
bash lab/scripts/lab-check.sh                                              # изоляция, транспорт, сценарии
docker compose -f compose.yaml -f compose.lab.yaml down --volumes
```

Описание профиля и сценариев — [`docs/lab/training-lab-v1.md`](docs/lab/training-lab-v1.md). Лаборатория работает
только во внутренней сети без выхода наружу; запуск аудита из API до T-015 отвечает 503.

## API

Описание маршрутов, ошибок и защиты — [`docs/API.md`](docs/API.md). Пока исполнитель аудита не
подключён (T-014/T-015), запуск аудита отвечает `503 EXECUTOR_UNAVAILABLE`.

## Проверки (то же самое выполняет CI)

```bash
# backend/
uv run ruff check . && uv run ruff format --check . && uv run mypy && uv run pytest
# frontend/
npm run lint && npm run format:check && npm run typecheck && npm run build
```

## Безопасность каркаса

- Сервисы публикуются только на `127.0.0.1`.
- Docker socket в контейнеры не передаётся, privileged не используется.
- Сброшены все capabilities, включены `no-new-privileges` и `read_only`, процессы работают не от root.
- В CI Gitleaks проверяет всю историю с `--redact`. Версия бинарника закреплена, SHA256 проверяется (D-008).
  Перед сканированием выполняется отрицательный self-test: во временном репозитории со случайным фиктивным секретом
  проверяется, что Gitleaks его находит и маскирует.
- Bridge-сеть Compose подходит для каркаса, но для будущих учебных стендов её недостаточно (см. `docs/SECURITY.md` §2a).
- Базовые Docker-образы пока закреплены по тегу, до v0.1.0 будут закреплены по digest (T-010).
- Секреты в репозиторий не коммитятся, локальные значения хранятся в `.env` (файл в `.gitignore`).
