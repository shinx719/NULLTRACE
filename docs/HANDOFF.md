# HANDOFF — передача контекста между ChatGPT и Claude

## Текущее состояние проекта (обновлено 2026-12-02)

| Параметр | Значение |
|---|---|
| Этап | 0 «Инфраструктура» завершён (T-000 ACCEPTED). Следующий: исследование и проектирование (T-001, T-002 — ChatGPT) |
| Код | отсутствует; сканер не начат (так и должно быть) |
| Стек / архитектура | не утверждены |
| Репозиторий | публичный (D-004), ветка `main`, защита ветки не настроена |
| Работа с ветками | до начала разработки — документы прямо в `main`; затем ветки + PR (D-005) |
| Изоляция стендов | решено D-006 (WSL2 + Ubuntu 24.04 + Docker Engine, всё на D:). T-004 **BLOCKED**: ждёт шагов 1–2 владельца (права администратора, перезагрузка) из `infra/wsl/README.md` |
| Python | системный 3.15.2 (не менялся); uv создаёт venv с другой версией без изменения системной (T-006 ACCEPTED) |
| Кэш uv | `UV_CACHE_DIR=D:\uv\cache` (D-007, T-007 REVIEW); старый кэш на C: (≈185 МБ) не удалён |
| CI / Gitleaks | CI нет; Gitleaks запланирован (T-005), `--redact` обязателен (D-008) |
| Ждут владельца | выполнить шаги 1–2 из `infra/wsl/README.md` и сообщить Claude |

Новые записи журнала добавляются сверху; история ниже не редактируется.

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
