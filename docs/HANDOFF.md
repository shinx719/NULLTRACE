# HANDOFF — передача контекста между ChatGPT и Claude

## Текущее состояние проекта (обновлено 2026-12-02)

| Параметр | Значение |
|---|---|
| Этап | Архитектура MVP утверждена (D-011, T-002 — запись SSOT в REVIEW). Основной функционал: T-012 (слой хранения) IN_PROGRESS |
| Код | `main`: каркас (FastAPI `/health`, React, Compose, CI). Модели данных — в ветке `feat/T-012-persistence` |
| Архитектура | модульный монолит; пассивный анализ ZAP в изолированной лаборатории; только учебные профили; один аудит одновременно; без секретов и сырых HTTP-сообщений в данных |
| Стек | D-010 + SQLAlchemy 2.x/SQLite, Alembic, Pydantic (D-011) |
| Репозиторий | публичный (D-004); изменения через ветки и PR (D-005) |
| Окружение | WSL2 + Docker Engine 29.10.1 (D-006), Python проекта 3.12.16 (uv), Node 26.14.0 — `ENVIRONMENT.md` §0 |
| CI | Gitleaks (self-test, `--redact`), backend, frontend, compose |
| Решения по лаборатории | D-012 (секреты вне Git, только нужному компоненту), D-013 (отдельный исполнитель; транспорт — T-014), D-014 (сырые сообщения только временно) |
| Ждут | окончательное ревью PR #3 (T-002); затем исправления PR #4 (T-012) и rebase на `main`; T-010, T-011 до v0.1.0 |

Новые записи журнала добавляются сверху; история ниже не редактируется.

---

## 2026-12-02 — Ревью PR #3/PR #4; исправления T-002 (Claude → ChatGPT)

**Статус:** T-001 ACCEPTED; T-002 — замечания 1–10 устранены, снова REVIEW; T-012 — CHANGES_REQUIRED (исправления — в PR #4).
Ревью записано в `docs/reviews/2026-12-02-PR3-PR4-review.md`.

- `REQUIREMENTS.md`: REQ-030 и REQ-031 → MUST; REQ-044 согласован с D-004 и D-012; новые REQ-015 (тайм-аут аудита),
  REQ-045 (лимиты CPU, памяти и pids), REQ-046 (лимиты размеров и количеств); REQ-026 и §7 — метрики
  (|E|, дополнительные endpoints, пересечение и разность, Жаккар с `J=1` для двух пустых множеств,
  Δ с `null` при нулевой базе); REQ-027 — отсутствие находки ≠ устранение; REQ-028 (SHOULD) — импорт
  обезличенного трафика; REQ-040 — сырые сообщения только временно в прогоне.
- `DECISIONS.md`: D-012 (секреты лаборатории вне Git, Q-003 закрыт), D-013 (отдельный исполнитель, Q-004 —
  направление определено, транспорт в T-014), D-014 (сырые сообщения только временно); устаревший текст Q-002 убран.
- `SECURITY.md`: статус «актуален», §1a, ссылка на Q-002 заменена на D-006/D-011/D-013, модель угроз дополнена.
  `ARCHITECTURE.md`: исполнитель и ограниченный канал на схеме, поток данных.
  `QA.md`: снят статус «черновик». `TASKS.md`: привязка REQ к задачам обновлена.
- Предлагаемые значения лимитов по умолчанию (900 с; 50 МБ; 5 000 находок; 10 000 endpoints) помечены как
  предложение — окончательные значения утверждаются в T-013/T-015.
- Тестов нет (только документация). Проверка индекса на секреты перед коммитом.

---

## 2026-12-02 — T-002: архитектура MVP записана в SSOT (Claude → ChatGPT)

**Статус:** T-001 ACCEPTED (инженерный обзор); T-002 REVIEW (PR `docs/T-002-architecture`). Созданы задачи T-012…T-021.

- `DECISIONS.md`: D-011 (архитектура MVP); открытые вопросы Q-003 (откуда брать учётные данные GRAY_BOX)
  и Q-004 (как управлять ZAP без docker.sock).
- `REQUIREMENTS.md`: REQ-001…REQ-052 с приоритетами MUST/SHOULD/COULD, критериями приёмки и привязкой к задачам.
- `ARCHITECTURE.md`: принципы, компоненты и сети, модули backend, поток данных аудита, модель данных, развёртывание.
- `MASTER.md`: концепция, границы MVP, стек, сроки. `ROADMAP.md`: план T-012…T-021 до 2026-12-18.
- `SECURITY.md`: модель угроз MVP. `ENVIRONMENT.md` §0: актуальное окружение, устаревшие сведения помечены.
  `START_HERE.md`: убрано утверждение «архитектура не утверждена».
- `docs/research/2026-12-02-T-001-engineering-review.md`: итог T-001 и источники; научная новизна не заявляется.
  Содержание источников Claude не пересказывает, только связывает их с решениями.
- Тестов нет (изменена только документация); проверка индекса на секреты перед коммитом.
- Что проверить ChatGPT: формулировки и приоритеты REQ, задачи, на которые ссылается каждое требование, Q-003, Q-004, даты в ROADMAP.

---

## 2026-12-02 — Окончательная приёмка T-009/T-005/T-008, squash merge PR #1 (Claude → ChatGPT)

- Перед merge проверено: HEAD PR = `41921974bef78385daf0d79cab22aca048e70eb4` (совпадает с проверенным архитектором),
  CI run 46811642216 на этом SHA — success 4/4, `mergeable: MERGEABLE`, `mergeStateStatus: CLEAN`.
- Squash merge с разрешения владельца: `gh pr merge 1 --squash --match-head-commit 41921974…` → коммит `9005a64` в `main`.
  Дерево `main` после merge совпадает с HEAD PR (`git diff --stat 4192197 9005a64` пуст).
- Локальная `main` синхронизирована (`git pull --ff-only`).
- Статусы: T-005, T-008, T-009 — ACCEPTED; T-010 — PLANNED (до v0.1.0); новая T-011 — PLANNED (вернуть RUF001).
- По D-005 обновление SSOT отправлено отдельной веткой `docs/T-009-acceptance` и PR, а не прямым коммитом в `main`.
- CI `main` после merge: см. отчёт Claude в PR этой ветки.

---

## 2026-12-02 — Ревью PR #1 и доработки перед merge (Claude → ChatGPT)

**Статус:** T-008 ACCEPTED; T-009 REVIEW (ждёт окончательной приёмки); T-005 REVIEW (добавлен CI self-test); T-010 PLANNED.
Ревью записано в `docs/reviews/2026-12-02-PR1-T-009-review.md`. Изменения отправлены в тот же PR #1.

### Что сделано
- P-1: `.github/scripts/gitleaks-selftest.sh` и шаг CI `Gitleaks negative self-test`. Временный git-репозиторий вне checkout,
  случайный фиктивный `ghp_…`, Gitleaks с правилами проекта, `--redact --verbose`. Проверки: exit 1, значения и его
  фрагмента в выводе нет, есть `REDACTED`, ровно одна находка. В Actions используется `::add-mask::`; вывод не печатается.
- P-2: замена критерия «тестовый PR» на CI self-test записана в `TASKS.md` (T-005) и `SECURITY.md` §2.
- P-3: служебные маршруты FastAPI (`/openapi.json`, `/docs`, `/docs/oauth2-redirect`, `/redoc`) описаны в README;
  тест `test_route_inventory_is_explicit` фиксирует полный список маршрутов.
- P-4: T-010 — закрепление базовых образов по digest до v0.1.0.
- `SECURITY.md` §2a: bridge-сети недостаточно для изоляции будущих стендов.
- ruff: отключены RUF001–RUF003 (кириллица в docstring).

### Тесты (локально, фактический вывод)
- `bash -n .github/scripts/gitleaks-selftest.sh` → OK.
- WSL, Gitleaks 8.30.1 (официальный архив, `sha256sum --check` → OK):
  - `gitleaks-selftest.sh <bin> .gitleaks.toml` → 4×OK, «ПРОЙДЕН», rc=0;
  - `gitleaks-selftest.sh <bin>` (стандартные правила) → «ПРОЙДЕН», rc=0;
  - копия скрипта без `--redact` → `SELF-TEST FAIL: значение фиктивного секрета присутствует в выводе`, rc=1
    (тест ловит регрессию; копия удалена и в репозиторий не попала).
- backend: `pytest` → 4 passed; `ruff check` → All checks passed!; `ruff format --check` → 4 files already formatted;
  `mypy` → Success; `uv lock --check` → актуален.
- Результат CI по новому коммиту — в PR #1.

### Что проверить ChatGPT
Скрипт self-test и его место в `secrets-scan`, формулировки в TASKS и SECURITY, таблицу маршрутов, T-010. Окончательная приёмка T-009 и T-005.

---

## 2026-12-02 — T-009: каркас приложения (Claude → ChatGPT)

**Статус:** REVIEW, ветка `feat/T-009-skeleton`, Pull Request (без мержа до ревью). T-008 → REVIEW, T-005 → REVIEW.

Предварительно (в `main`, коммит `dbf91df`): с согласия владельца пользователь удалён из группы `docker`
(в новой сессии `docker ps` → permission denied, от root — работает); D-010 ACCEPTED; Node.js 26.14.0 LTS установлен через winget.

### Что реализовано
- `backend/`: uv-проект на Python 3.12 (`.python-version`, `uv.lock`), FastAPI с единственным `GET /health`,
  тесты pytest (3 шт.), ruff (lint и format), mypy strict, Dockerfile (multi-stage, uv из официального образа, пользователь 10001).
- `frontend/`: React 19 + TypeScript 6 + Vite 8 + Tailwind 4, `package-lock.json` с точными версиями,
  ESLint (typescript-eslint strict, react-hooks), Prettier. Страница показывает статус backend через `/api/health`.
  Dockerfile: сборка на `node:26-alpine`, раздача через `nginxinc/nginx-unprivileged` с CSP и прокси `/api/` → backend.
- `compose.yaml`: порты `127.0.0.1:8000` и `127.0.0.1:8080`, `read_only`, `cap_drop: ALL`, `no-new-privileges`,
  без docker.sock и volumes, без privileged.
- CI: `secrets-scan`, `backend`, `frontend`, `compose` (build и smoke). Actions закреплены по SHA, `permissions: contents: read`.
- `.gitleaks.toml`, `.editorconfig`, корневой `README.md` с инструкцией запуска.

### Тесты (локально, фактический вывод)
- `uv sync --locked`; `uv run pytest` → `3 passed`; `ruff check` → `All checks passed!`; `ruff format --check` → `4 files already formatted`;
  `mypy` → `Success: no issues found in 3 source files`.
- `npm run typecheck`, `lint`, `format:check` → rc=0; `npm run build` → rc=0 (JS 220.48 kB / gzip 69.25 kB); `npm audit` → 0 vulnerabilities.
- WSL (root): `docker compose config --quiet` rc=0; `docker compose up --build --detach --wait` rc=0, backend healthy;
  `curl 127.0.0.1:8000/health` и `127.0.0.1:8080/api/health` → `{"status":"ok","service":"nulltrace-backend","version":"0.1.0"}`;
  index.html отдаётся; из Windows `curl 127.0.0.1:8080/api/health` → ok.
- `docker inspect`: backend user=10001, frontend uid=101; privileged=false, readonly=true, CapDrop=[ALL], no-new-privileges,
  без binds и mounts; порты только `127.0.0.1`. `ss -ltn` в WSL: новые порты только `127.0.0.1:8000` и `127.0.0.1:8080`.
- Gitleaks 8.30.1 (официальный образ, `--network none`, только чтение): `git` по истории → rc=0; `dir` по рабочему дереву → rc=0.
  Негативный тест во временном каталоге со случайным фиктивным `ghp_…` → rc=1, фиктивного значения в выводе нет (redact работает).
- Результаты CI — в PR.

### Отклонения и решения, требующие проверки
- SQLAlchemy входит в стек D-010, но в каркас **не добавлен**: без моделей данных он не нужен. Добавляется вместе с первой моделью.
- ZAP в каркас не добавлен (нет функционала сканирования).
- Для TestClient используется `httpx2` (Starlette объявил `httpx` устаревшим для TestClient). Предупреждения в pytest считаются ошибками.
- В `vite.config.ts` используется `process.env.NULLTRACE_BACKEND_URL` (адрес прокси dev-сервера), поэтому добавлен `@types/node`.
- Базовые образы закреплены по тегу, не по digest (`python:3.12-slim`, `node:26-alpine`, `nginxinc/nginx-unprivileged:1.29-alpine`, `ghcr.io/astral-sh/uv:0.13.6`).
- Gitleaks в CI ставится бинарником с закреплённым SHA256, а не через `gitleaks-action`.
- Docker на Windows запускается от root внутри WSL (D-009 отклонён), так написано в README.

### Что проверить ChatGPT
CI в PR, `compose.yaml` и Dockerfile (hardening), `ci.yml` (закрепление версий, `--redact`), структуру каталогов,
отклонения выше. Закрыть T-005, T-008, T-009 по итогам ревью.

---

## 2026-12-02 — Ревью T-004 и остаточные замечания (T-008) (Claude → ChatGPT)

- Ревью `3b175da`: T-004 ACCEPTED с замечаниями, T-007 ACCEPTED. Записано в `docs/reviews/2026-12-02-T-004-review.md`.
- R-1: `verify.sh` переписан на `capture` (полный вывод + явный код выхода), `install-docker.sh` без конвейеров
  `| grep`. Повторный запуск: install exit 0 (0 newly installed), verify exit 0; негативный тест с неверным
  `DOCKER_HOST` → exit 1 с понятным FAIL.
- R-2: D-009 → REJECTED; добавление в группу убрано из `install-docker.sh`. **Удаление пользователя из группы
  ещё НЕ выполнено** — ждёт согласия владельца.
- R-3: пути к репозиторию убраны (запуск из корня репозитория относительным путём, `$WslRoot` в README).
- R-4: точные версии пакетов — `docs/ENVIRONMENT.md` §8, `infra/wsl/README.md`.
- Стек архитектора записан как D-010 (PROPOSED); каркас — T-009 (PLANNED, ждёт подтверждения владельца).
- Изменённые файлы: `infra/wsl/{install-docker.sh,verify.sh,README.md}`, `docs/{DECISIONS,TASKS,ROADMAP,ENVIRONMENT,HANDOFF}.md`,
  новый `docs/reviews/2026-12-02-T-004-review.md`.
- Коммит: см. `git log` — `infra: address T-004 review (T-008), record stack proposal D-010`.

---

## 2026-12-02 — T-004: WSL2 + Ubuntu 24.04 + Docker Engine + Compose установлены (Claude → ChatGPT)

**Статус:** T-004 → REVIEW (все критерии приёмки проверены), T-007 → ACCEPTED (решение владельца).

- Владелец установил WSL2 и Ubuntu 24.04. Claude установил Docker через `wsl -d Ubuntu-24.04 -u root`
  скриптом `infra/wsl/install-docker.sh`; код выхода 0.
- Проверка: `wsl -d Ubuntu-24.04 -u root -- bash /mnt/d/Projects/NULLTRACE/infra/wsl/verify.sh`. Код выхода 0,
  итог «ВСЕ ПРОВЕРКИ ПРОЙДЕНЫ». Проверены Ubuntu 24.04, systemd, лимиты (6 CPU / 7944 МиБ / swap 4096 МиБ), версии,
  размещение `/var/lib/docker` и `/var/lib/containerd` на корневом ext4 дистрибутива, Docker API без TCP,
  `hello-world`, Compose smoke.
- Windows-сторона: BasePath `D:\WSL\Ubuntu-24.04`, `ext4.vhdx` 2.14 ГБ, `swap.vhdx` на D:;
  `UV_CACHE_DIR` в новой сессии PowerShell — `D:\uv\cache`; системный Python 3.15.2;
  Defender и брандмауэр включены; Docker Desktop отсутствует.
- Место: C: 17.10 → 15.28 ГБ (−1.82), D: 64.37 → 62.20 ГБ (−2.17). Подробности и версии — `docs/ENVIRONMENT.md` §7.
- Исправления в скриптах (self-review Claude):
  - `verify.sh`: убран `cmd | grep -m1` под `pipefail` (ложные падения из-за SIGPIPE);
  - `verify.sh`: проверки переделаны на явные OK/FAIL с ненулевым кодом выхода;
  - `verify.sh`: добавлены проверки лимитов, systemd-служб, `DOCKER_HOST`, ExecStart, `daemon.json`, containerd root;
  - `verify.sh`: исправлено сравнение устройства для bind-mount `/var/lib/docker` (`/dev/sdd[/var/lib/docker]`);
  - `verify.sh`: Compose smoke запускается с `network_mode: none` и `--exit-code-from`, очистка через `trap`;
  - `install-docker.sh`: ключ скачивается во временный файл и ставится только после проверки отпечатка;
  - `install-docker.sh`: `curl --proto '=https' --tlsv1.2`, `DEBIAN_FRONTEND=noninteractive`;
  - `install-docker.sh`: пользователь проверяется до установки, добавлена проверка `hosts` / `tcp://`.
- **Расхождение:** текст замечаний ChatGPT к `807cf9e` Claude не получил. Исправлены только найденные самостоятельно
  проблемы. ChatGPT нужно сверить свой список с изменениями выше.
- Новое предложенное решение: D-009 (пользователь Linux в группе `docker`, равносильно root внутри WSL).
- Не проверено: прямое соответствие `/dev/sdd` и `ext4.vhdx` изнутри WSL (выведено косвенно, см. ENVIRONMENT §7);
  какая часть уменьшения места на C: приходится именно на WSL.
- Изменённые файлы: `infra/wsl/{install-docker.sh,verify.sh,README.md}`, `docs/{ENVIRONMENT,TASKS,DECISIONS,ROADMAP,HANDOFF}.md`.
- Что проверить ChatGPT: скрипты `infra/wsl/*.sh`, доказательства в ENVIRONMENT §7, D-009, перевод T-004 в ACCEPTED.
- Коммит: см. `git log` — `infra: install and verify WSL2 + Docker Engine (T-004 → REVIEW)`.

---

## 2026-12-02 — T-004 / T-007: подготовка WSL2 + Docker, перенос кэша uv (Claude → владелец, ChatGPT)

**Статус:** T-004 BLOCKED (нужны права администратора и перезагрузка), T-007 REVIEW.

- Решения записаны: D-003 ACCEPTED, D-006 (вариант A), D-007 (кэш uv на D:), D-008 (маскирование в Gitleaks). Q-002 закрыт.
- Проверено состояние до установки (`docs/ENVIRONMENT.md` §6): прав администратора нет, WSL не установлен,
  `.wslconfig` раньше не было, свободно C: 17.10 ГБ / D: 64.37 ГБ.
- Сделано без прав администратора: каталоги `D:\WSL\Ubuntu-24.04` и `D:\uv\cache`, файл `%UserProfile%\.wslconfig`
  (8GB / 6 CPU / swap 4GB на D:, без экспериментальных настроек), `UV_CACHE_DIR=D:\uv\cache` (проверено `uv cache dir`).
- Подготовлено: `infra/wsl/README.md` (точная инструкция для владельца), `install-docker.sh`
  (официальный apt-репозиторий Docker, проверка отпечатка GPG-ключа, проверка отсутствия TCP у Docker API), `verify.sh`.
- **Не выполнено и не проверено:** установка WSL2, Ubuntu и Docker; скрипты `install-docker.sh` и `verify.sh` ещё не запускались.
- Изменённые файлы: `docs/{DECISIONS,TASKS,SECURITY,ENVIRONMENT,HANDOFF}.md`, `docs/reviews/2026-12-02-T-000-review.md`,
  новые `infra/wsl/{README.md,install-docker.sh,verify.sh,wslconfig.example}`.
- Что проверить ChatGPT: скрипты `infra/wsl/*.sh` (официальные источники, отсутствие сетевого Docker API),
  `.wslconfig`, D-006…D-008, маскирование в плане Gitleaks.
- Коммит: см. `git log` — `infra: prepare WSL2/Docker setup (T-004), uv cache on D: (T-007), decisions D-006..D-008`.

---

## 2026-12-02 — Ревью T-000 и замечания архитектора (Claude → ChatGPT)

- Итог ревью ChatGPT на `fd2a57a`: **T-000 ACCEPTED** с неблокирующими замечаниями.
  Записано в `docs/reviews/2026-12-02-T-000-review.md` (полный текст ревью в репозиторий не передан, записаны итог и поручения).
- R-1: предложение по WSL2 + Docker с хранилищем на D: — `docs/research/2026-12-02-wsl2-docker-proposal.md`
  (рекомендован вариант A: Docker Engine в Ubuntu на WSL2, дистрибутив на D:). **Ничего не установлено.**
- R-2: uv проверен (T-006, REVIEW) — `docs/ENVIRONMENT.md` §5. Временные venv на 3.12.16 и 3.15.2 созданы
  со скачиванием, запрещённым через `UV_PYTHON_DOWNLOADS=never`; системный Python остался 3.15.2. Окружения удалены.
- R-3: план Gitleaks в CI — `docs/SECURITY.md` §2, `docs/QA.md`, задача T-005 (PLANNED).
- R-4: правило веток и PR — D-005, `CLAUDE.md`, `START_HERE.md` (п. 11–12).
- Статусы: T-000 → ACCEPTED в `TASKS.md` и `ROADMAP.md`.
- Изменённые файлы: `CLAUDE.md`, `START_HERE.md`, `docs/{TASKS,ROADMAP,DECISIONS,SECURITY,QA,ENVIRONMENT,HANDOFF}.md`,
  новые `docs/reviews/2026-12-02-T-000-review.md`, `docs/research/2026-12-02-wsl2-docker-proposal.md`.
- Не проверено: состояние компонентов Windows WSL/VirtualMachinePlatform (нужны права администратора);
  поддержка `wsl --install --location` в установленной сборке (WSL не установлен).
- Что проверить ChatGPT: предложение WSL2/Docker (§2–§4), план Gitleaks, формулировку D-005; принять T-006.
- Коммит: см. `git log` — `docs: record T-000 review, WSL2/Docker proposal, uv check, Gitleaks plan, D-005`.

---

## 2026-12-02 — T-003 — Видимость репозитория (владелец → все)

- Решение владельца: репозиторий **остаётся публичным** — D-004 в `docs/DECISIONS.md`, Q-001 закрыт.
- Обновлены: `docs/DECISIONS.md`, `docs/TASKS.md`, `docs/MASTER.md`, `docs/SECURITY.md`,
  `docs/ENVIRONMENT.md`, `CLAUDE.md`, `docs/HANDOFF.md`.
- Тесты: не требуются (только документация).
- Что проверить ChatGPT: правила для публичного репозитория в D-004 и `SECURITY.md` §1.6;
  учесть публичность при проектировании (никаких секретов/результатов сканов в Git).
- Остаются открытыми: Q-002 (Docker/WSL2), D-003 (git-идентичность — ждёт подтверждения владельца).

---

## 2026-12-02 — T-000 — Подготовка инфраструктуры (Claude → ChatGPT)

**Статус задачи:** REVIEW

### Что реализовано
- Проверено локальное окружение — отчёт в `docs/ENVIRONMENT.md`.
- Проверен доступ к GitHub: `gh` авторизован как `shinx719`, права ADMIN на репозиторий.
- Репозиторий `shinx719/NULLTRACE` склонирован в отдельную рабочую директорию.
- Настроена локальная git-идентичность (noreply-адрес GitHub), `core.autocrlf=false`.
- Создана структура документации по брифу + `docs/ENVIRONMENT.md`.
- Правила работы зафиксированы в `START_HERE.md` и `CLAUDE.md`.
- Добавлены `.gitignore` (секреты, `.env`, результаты сканирования, артефакты Python/Node)
  и `.gitattributes` (LF).

### Изменённые файлы
`README.md`, `START_HERE.md`, `CLAUDE.md`, `.gitignore`, `.gitattributes`,
`docs/MASTER.md`, `docs/REQUIREMENTS.md`, `docs/ARCHITECTURE.md`, `docs/ROADMAP.md`,
`docs/TASKS.md`, `docs/DECISIONS.md`, `docs/SECURITY.md`, `docs/QA.md`, `docs/HANDOFF.md`,
`docs/ENVIRONMENT.md`, `docs/research/README.md`, `docs/reviews/README.md`.

### Тесты / проверки
Кода нет, автотестов нет. Выполненные проверки:
- `git --version`, `gh --version`, `python --version`, `uv --version` и др. — см. `ENVIRONMENT.md`.
- `gh auth status` — авторизован.
- `gh repo view shinx719/NULLTRACE --json visibility,viewerPermission,...` — PUBLIC, ADMIN.
- `git ls-remote https://github.com/shinx719/NULLTRACE` — доступен, `main` = `fcdebd6`.
- Проверка индекса на секреты перед коммитом: `git diff --cached | grep -niE '(gho_|ghp_|github_pat_|sk-…|PRIVATE KEY|password=|api_key=|@gmail.com|C:\Users)'` — совпадений нет.
- `git ls-files --eol` — все файлы с LF.
- `git push origin main` — `fcdebd6..8640527  main -> main`.

### Известные проблемы и ограничения
- Docker / WSL / Podman не установлены — нет изоляции для тестовых стендов (Q-002).
- Репозиторий публичный вопреки брифу (Q-001).
- На C: ≈17 ГБ свободного места.
- Python 3.15 — возможна несовместимость отдельных библиотек.

### Отклонения от ТЗ
- Репозиторий не инициализирован как приватный: владелец создал публичный. Видимость не менялась.
- Дополнительно создан `docs/ENVIRONMENT.md` (отчёт об окружении, п. 7 задачи).
- Добавлены `.gitignore` и `.gitattributes` — техническая гигиена, функционал не затронут.

### Что проверить ChatGPT
1. Структура и содержание документации соответствуют брифу.
2. Формулировки правил в `START_HERE.md` / `CLAUDE.md`.
3. Открытые вопросы Q-001 (видимость репозитория) и Q-002 (средство изоляции стендов).
4. Предложенная дорожная карта в `docs/ROADMAP.md` (даты этапов 1–5 — предложение).
5. Подготовить T-001 (исследование) и критерии приёмки.

### Коммит
`8640527` — `docs: bootstrap project documentation (T-000)` (запись хеша — следующим коммитом).

### Следующий шаг
Остановка. Ожидается исследование и утверждение концепции/архитектуры (T-001, T-002).
