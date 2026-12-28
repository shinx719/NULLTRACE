# NULLTRACE

Платформа автоматизированного аудита информационной безопасности веб-приложений.

**Версия:** [0.2.0](https://github.com/shinx719/NULLTRACE/releases/tag/v0.2.0) (выпущена 28.12.2026; предыдущий выпуск — 0.1.0). Начни с [`START_HERE.md`](START_HERE.md).

NULLTRACE — учебная платформа: запускает аудит **собственной изолированной учебной лаборатории** и собственных
синтетических веб-стендов, описанных манифестом (v0.2.0), в режимах
Black Box (без учётных данных) и Gray Box (с учебной учётной записью), нормализует и дедуплицирует находки,
сравнивает аудиты (что видно только с учётными данными) и формирует отчёты HTML, PDF, JSON.

> Платформа предназначена для аудита только собственных систем и систем,
> на проверку которых есть явное разрешение. Цели — только учебный профиль `training-lab-v1` и веб-стенды из
> манифестов оператора; произвольный URL ввести нельзя.

**Это не промышленный сканер уязвимостей.** Выполняется только пассивный анализ заранее известных запросов;
отсутствие находок не означает защищённость. Ограничения — [`docs/release/KNOWN_LIMITATIONS.md`](docs/release/KNOWN_LIMITATIONS.md).

## Архитектура

Модульный монолит ([`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)):

- **Собственное ядро NULLTRACE** (backend, Python/FastAPI): цели, аудиты и их жизненный цикл, нормализация и
  дедупликация находок, дифференциальный анализ, отчёты, хранение в SQLite; веб-интерфейс (React, nginx).
- **Внешний движок анализа — OWASP ZAP** 2.17.1, только пассивные правила, внутри лаборатории. ZAP наблюдает трафик
  фиксированного сценария, который выполняет lab-runner; backend управляет lab-runner через Unix-сокет и получает
  только нормализованные наблюдения — сырые HTTP-сообщения и учётные данные не сохраняются.
- **Учебная лаборатория** (`compose.lab.yaml`): учебное приложение, lab-runner, ZAP — во внутренней сети без
  выхода наружу.
- **Области оценки веб-стендов** (`web/`): стенд, веб-исполнитель, gate и ZAP в раздельных внутренних сетях; запуск — по
  одноразовому билету оператора, результат — после печати области. Архитектура — [`docs/architecture/V0.2.0.md`](docs/architecture/V0.2.0.md).

Форматы: отчёты HTML / PDF / JSON (`nulltrace-report/1` — лаборатория, `nulltrace-report/2` — веб-стенды; схемы — [`docs/schemas/`](docs/schemas/)),
API — [`docs/API.md`](docs/API.md).

## Документация выпуска

| Документ | Содержание |
|---|---|
| [`docs/release/RELEASE_NOTES_v0.2.0.md`](docs/release/RELEASE_NOTES_v0.2.0.md) | что нового в v0.2.0 |
| [`docs/release/OPERATOR_GUIDE.md`](docs/release/OPERATOR_GUIDE.md) | веб-аудит: check, arm, seal |
| [`docs/release/DEMO_v0.2.0.md`](docs/release/DEMO_v0.2.0.md) | демонстрация на catalog и helpdesk |
| [`docs/release/ACCEPTANCE_v0.2.0.md`](docs/release/ACCEPTANCE_v0.2.0.md) | матрица MUST, безопасность, обновление и откат |
| [`docs/release/OPERATIONS.md`](docs/release/OPERATIONS.md) | требования, запуск, остановка, офлайн, резервное копирование, обновление и откат, неполадки |
| [`docs/release/RELEASE_NOTES_v0.1.0.md`](docs/release/RELEASE_NOTES_v0.1.0.md), [`CHANGELOG.md`](CHANGELOG.md) | что входит в выпуск |
| [`docs/release/KNOWN_LIMITATIONS.md`](docs/release/KNOWN_LIMITATIONS.md) | известные ограничения |
| [`docs/release/INTEGRATION_REPORT.md`](docs/release/INTEGRATION_REPORT.md), [`SECURITY_REVIEW.md`](docs/release/SECURITY_REVIEW.md), [`SUPPLY_CHAIN.md`](docs/release/SUPPLY_CHAIN.md), [`PERFORMANCE.md`](docs/release/PERFORMANCE.md) | результаты релизных проверок |
| [`docs/release/INVENTORY.md`](docs/release/INVENTORY.md), [`RELEASE_CHECKLIST.md`](docs/release/RELEASE_CHECKLIST.md) | требования, доказательства, порядок выпуска |
| [`LICENSE`](LICENSE) (Apache-2.0), [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) | лицензии |

## Состав

| Каталог | Что внутри |
|---|---|
| `backend/` | Python 3.12, FastAPI: API целей, аудитов, результатов, сравнений и отчётов (см. [`backend/README.md`](backend/README.md)); зависимости зафиксированы в `uv.lock` |
| `frontend/` | React + TypeScript + Vite + Tailwind CSS; зависимости зафиксированы в `package-lock.json` |
| `compose.yaml` | migrate, backend и frontend (nginx), порты только на `127.0.0.1` |
| `compose.lab.yaml` | учебная лаборатория: training-app, lab-runner, ZAP |
| `web/` | веб-стенды, манифесты, области оценки, веб-исполнитель, gate, скрипты оператора |
| `compose.v02dev.yaml`, `compose.web.v02dev.yaml`, `scripts/v02dev/` | отдельный стек веб-аудита (порты 28000 и 28080) |
| `lab/` | учебное приложение, lab-runner, образ ZAP, скрипты лаборатории |
| `scripts/` | резервное копирование и восстановление SQLite |
| `.github/workflows/ci.yml`, `.github/scripts/` | CI и релизные проверки |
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
только во внутренней сети без выхода наружу. Лимиты лаборатории — до 6,5 CPU и ≈ 4 ГиБ памяти.

Релизные проверки (на стенде лаборатории; то же выполняет CI): `python3 .github/scripts/hardening_check.py`,
`bash .github/scripts/release-e2e-check.sh`, `bash .github/scripts/security-probe.sh compose.yaml compose.lab.yaml`,
`bash .github/scripts/offline-check.sh` — см. [`docs/release/INTEGRATION_REPORT.md`](docs/release/INTEGRATION_REPORT.md).

## API

Описание маршрутов, ошибок и защиты — [`docs/API.md`](docs/API.md). В основной конфигурации (без лаборатории)
исполнитель не подключён, запуск аудита отвечает `503 EXECUTOR_UNAVAILABLE`.

## Проверки (то же самое выполняет CI)

```bash
# backend/
uv run ruff check . && uv run ruff format --check . && uv run mypy && uv run pytest
# frontend/
npm run lint && npm run format:check && npm run typecheck && npm run build
```

## Безопасность

- Сервисы публикуются только на `127.0.0.1`.
- Docker socket в контейнеры не передаётся, privileged не используется.
- Сброшены все capabilities, включены `no-new-privileges` и `read_only`, процессы работают не от root.
- В CI Gitleaks проверяет всю историю с `--redact`. Версия бинарника закреплена, SHA256 проверяется (D-008).
  Перед сканированием выполняется отрицательный self-test: во временном репозитории со случайным фиктивным секретом
  проверяется, что Gitleaks его находит и маскирует.
- Лаборатория — во внутренней сети без выхода наружу (`docs/SECURITY.md` §1c).
- Базовые Docker-образы закреплены по digest (T-010), обновления безопасности ОС ставятся при сборке (D-024).
- Лимиты CPU, памяти, PID и размера tmpfs для всех сервисов; проверка — `hardening_check.py`.
- Секреты в репозиторий не коммитятся, локальные значения хранятся в `.env` (файл в `.gitignore`).
