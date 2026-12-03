# NULLTRACE v0.1.0 — эксплуатация: запуск, остановка, офлайн, резервное копирование, неполадки

Все команды выполняются из корня репозитория в Linux-окружении с Docker (проверено: WSL2 Ubuntu 24.04,
Docker Engine 29.10.1, Compose 5.8.1, amd64). NULLTRACE — локальное однопользовательское приложение: порты
публикуются только на `127.0.0.1`, аутентификации нет (D-010). Не публикуйте порты на внешние интерфейсы.

## 1. Требования

| Ресурс | Минимум | Примечание |
|---|---|---|
| Docker Engine / Compose | 24+ / 2.24+ (`!override` в compose.test.yaml) | проверено на 29.10.1 / 5.8.1 |
| Архитектура | linux/amd64 | ZAP закреплён по digest образа одной платформы (amd64) |
| CPU / память для Docker | 4 CPU / 6 ГБ (полная лаборатория) | сумма лимитов: backend 2 CPU/1 ГиБ, frontend 1/0,25, ZAP 2/2, lab-runner 1/0,5, training-app 0,5/0,25 |
| Диск | ≈ 3 ГБ образов + данные | крупнейший образ — ZAP |
| Свободные порты | 127.0.0.1:8000, 127.0.0.1:8080 | |

## 2. Запуск

Без лаборатории (просмотр сохранённых результатов, отчёты; запуск аудитов отклоняется 503 `EXECUTOR_UNAVAILABLE`):

```bash
docker compose up --build --detach --wait
```

Полная конфигурация с учебной лабораторией (аудиты BLACK_BOX/GRAY_BOX):

```bash
bash lab/scripts/generate-lab-secrets.sh          # локальные синтетические учётные данные и ключ ZAP (вне Git)
docker compose -f compose.yaml -f compose.lab.yaml up --build --detach --wait --wait-timeout 300
```

Интерфейс: http://127.0.0.1:8080. API: http://127.0.0.1:8080/api (через nginx) или http://127.0.0.1:8000.
Готовность: `curl -fsS http://127.0.0.1:8080/api/health`.

## 3. Остановка

```bash
docker compose -f compose.yaml -f compose.lab.yaml down          # данные (volume nulltrace_data) сохраняются
bash lab/scripts/generate-lab-secrets.sh --remove                # по желанию: удалить локальные секреты лаборатории
```

`down --volumes` **удаляет все данные** (цели, аудиты, результаты) — перед ним сделайте резервную копию (п. 5).
Остановка во время аудита: lab-runner останавливает прогон и очищает сессию ZAP; при следующем запуске backend
переводит прерванный аудит в `FAILED/AUDIT_INTERRUPTED` (частичные результаты не сохраняются).

## 4. Офлайн-работа

После однократной сборки всех образов (нужна сеть: базовые образы, пакеты ОС, зависимости Python и npm) NULLTRACE
работает без внешней сети: зависимости и шрифты вложены в образы, внешних запросов приложение не выполняет,
сеть лаборатории `internal: true` не имеет выхода наружу.

Запуск без сборки и без загрузки образов:

```bash
docker compose -f compose.yaml -f compose.lab.yaml up --detach --wait --pull never --no-build
```

Проверка офлайн-режима в T-020 — `docs/release/INTEGRATION_REPORT.md` («Офлайн»). Пересборка образов офлайн
невозможна (обновления безопасности ОС и зависимости загружаются при сборке).

## 5. Резервное копирование и восстановление SQLite

Данные — один файл SQLite в volume `<project>_data` (`/data/nulltrace.db`). Копия создаётся SQLite Online Backup
API с проверкой `PRAGMA integrity_check`; на время копирования backend и frontend останавливаются.

```bash
bash scripts/db-backup.sh backups/              # → backups/nulltrace-<UTC-время>.db
bash scripts/db-restore.sh backups/nulltrace-<UTC-время>.db
```

- Для другого проекта или набора файлов: `PROJECT=... COMPOSE_FILES="compose.yaml compose.lab.yaml"`.
- Восстановление **заменяет** текущие данные; копия проверяется до замены. Копия более старой схемы обновляется
  сервисом `migrate` при запуске; копия более новой схемы, чем у образа, не запускается (откатите образ).
- Копия содержит все данные NULLTRACE: не публикуйте её и не добавляйте в Git (каталог `backups/` в `.gitignore`).
- Проверка процедуры — `.github/scripts/compose-persistence-check.sh`, раздел 6 (выполняется в CI в отдельном
  Compose project).

## 6. Обновление

```bash
bash scripts/db-backup.sh backups/
git pull && docker compose -f compose.yaml -f compose.lab.yaml up --build --detach --wait
```

Миграции применяются автоматически сервисом `migrate` до запуска backend (`docker compose logs migrate`).

## 7. Неполадки

| Симптом | Причина и действие |
|---|---|
| `up --wait` завершается ошибкой, `migrate` exited ≠ 0 | ошибка миграции или БД новее образа: `docker compose logs migrate`; восстановите копию (п. 5) |
| Запуск аудита — 503 `EXECUTOR_UNAVAILABLE` | запущен `compose.yaml` без `compose.lab.yaml` или ZAP ещё не готов (`docker compose ps`, start_period ZAP до 90 с) |
| Запуск аудита — 409 (идёт другой аудит) | одновременно выполняется один аудит; дождитесь завершения или отмените |
| Аудит `RUNNING` не завершается после аварии backend | recovery ждёт подтверждения исполнителя: перезапустите lab-runner, затем backend |
| Отчёт PDF — 422 `REPORT_TOO_LARGE` | превышен бюджет PDF (D-023): выберите HTML или JSON — в них данные выгружаются целиком |
| Отчёт — 429 `REPORT_BUSY` | одновременно формируются 2 отчёта; повторите позже |
| Изменение данных — 403 `FORBIDDEN_ORIGIN`/`FORBIDDEN_HOST` | запрос не с http://127.0.0.1:8080 или http://localhost:8080; см. `NULLTRACE_TRUSTED_ORIGINS` в `docs/ENVIRONMENT.md` |
| Порт 8000/8080 занят | освободите порт; для параллельного тестового стека используйте `compose.test.yaml` и отдельный `-p` |
| Диагностика без утечки секретов лаборатории | `bash lab/scripts/safe-logs.sh` (журналы с маскированием учебных значений) |
