# Журнал изменений

Формат — [Keep a Changelog](https://keepachangelog.com/ru/1.1.0/), версии — [SemVer](https://semver.org/lang/ru/).

## [Unreleased]

## [0.1.0] — не выпущено (ожидает ревью T-020)

Первый выпуск MVP. Примечания к выпуску — `docs/release/RELEASE_NOTES_v0.1.0.md`.

### Добавлено

- T-009: каркас — backend (FastAPI), frontend (React), Compose, CI с Gitleaks.
- T-012: модели данных и хранение — SQLAlchemy, SQLite, Alembic, постоянный volume.
- T-013: управление аудитами — API, жизненный цикл, один аудит одновременно, управляющий процесс.
- T-014: учебная лаборатория `training-lab-v1` и lab-runner (Unix-сокет).
- T-015: пассивный анализ OWASP ZAP в лаборатории.
- T-016: нормализация, дедупликация, API результатов.
- T-017: дифференциальный анализ (сравнение аудитов).
- T-018: пользовательский интерфейс.
- T-019: отчёты HTML, PDF, JSON (`nulltrace-report/1`).
- T-020: релизные проверки — `hardening_check.py`, `security-probe.sh`, `release-e2e-check.sh`,
  `offline-check.sh` (+ `compose.offline.yaml`); резервное копирование и восстановление SQLite
  (`scripts/db-backup.sh`, `scripts/db-restore.sh`); документация релиза `docs/release/`; лицензия Apache-2.0,
  `THIRD_PARTY_NOTICES.md`, SBOM.

### Изменено (T-020)

- frontend: официальный `nginx:1.30.8-alpine` вместо `nginxinc/nginx-unprivileged:1.29-alpine` (nginx 1.29.8
  уязвим по официальным advisories); непривилегированный режим — `frontend/nginx-main.conf`, uid 101.
- Восстановление SQLite переписано (`nulltrace.db.restore`): проверки до замены, миграции на временной БД,
  проверенная копия для отката, замена одной транзакцией; `CHECK_ONLY=1` — только проверка копии.
- Базовые образы закреплены по digest (T-010); в runtime-стадиях — обновления безопасности ОС при сборке (D-024).
- RUF001 снова включён (T-011).
- Лимиты CPU, памяти, PID и размера tmpfs для backend, frontend, migrate.
- Ожидание фиктивного аудита в тестах T-017/T-019 — до 30 с.

### Исправлено (T-020)

- Дублирующийся заголовок `X-Content-Type-Options` в ответах отчётов через nginx (F-1).
- Отложенные замечания ревью PR #5 (нормализация метода в журналах, отказ от операции при обрыве клиента) и PR #7
  (удержание блокировки lab-runner при незавершённом потоке).

### Безопасность

- Исправимые HIGH/CRITICAL в пакетах ОС образов устранены обновлением при сборке; остаток без исправлений оценён
  как неприменимый — `docs/release/SUPPLY_CHAIN.md`.
