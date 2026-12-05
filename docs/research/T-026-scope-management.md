# T-026. Контроль области веб-целей в backend

> Статус: **ACCEPTED** (ревью архитектора T-026 #3 по HEAD `94ca3ac`, CI 47534140949 — 8/8; согласование владельца 2026-12-05). Ревью #1, #2 — CHANGES_REQUIRED; M1–M4, M1a — CLOSED
> (`docs/reviews/2026-12-05-PR18-T-026-review.md`). Основание: D-025, архитектура v0.2.0 §4.5, §5, §7,
> roadmap T-026 (критерии ревью T-025 #1), модель данных T-025. Реальный веб-исполнитель, протокол сокета v2,
> `area_attestation`, `ExecutorRouter` — T-027; приём результатов веб-аудита — T-028/T-029. Реальные веб-аудиты не
> выполнялись. Стабильная v0.1.0 не изменялась. T-027, T-021, v0.1.1 не начаты.

## 1. Объём

| Часть | Модуль | Что сделано |
|---|---|---|
| Манифесты | `nulltrace/web/manifest.py` | Строгая проверка `web-stand/1` (правила и digest — как у инструмента оператора `web/tools/stand_manifest.py`, T-024); реестр `ManifestRegistry`: каталог `NULLTRACE_WEB_MANIFESTS_DIR`, ≤ 32 файла `*.json` по ≤ 256 КиБ, без ссылок и не-регулярных файлов, без повторов `stand_id`; загрузка «всё или ничего» — ошибка останавливает запуск backend. В памяти — только `stand_id`, имя, digest, маршруты (id, метод, шаблон), действия аутентификации и имя слота; источника и значений параметров нет |
| План | `nulltrace/web/plan.py` | `nulltrace-plan/1`, `web-policy/1`; выбор маршрутов (≤ 200, без повторов, только из манифеста, порядок манифеста); шаги `BLACK_BOX` — маршруты; `GRAY_BOX` — `AUTH_LOGIN`, `AUTH_VERIFY`, маршруты, `AUTH_LOGOUT`, `AUTH_POST_LOGOUT_VERIFY` (методы и ожидаемые коды — из манифеста); `route_set_digest`, `auth_context_digest`, `plan_digest` — SHA-256 канонического JSON |
| Контракт исполнителя | `nulltrace/web/executor.py` | `WebAuditExecutor` (`available`, `admit`, `execute`, `confirm_not_running`), задание `WebExecutionJob` (только шаблоны и `route_id`), по умолчанию `UnavailableWebExecutor` (503) |
| Сервис области | `nulltrace/web/scope.py` | Регистрация веб-цели с ревизией 1 (`DRAFT`), новые ревизии, утверждение с допуском исполнителя, отзыв, создание веб-аудита с планом, чтение ревизий/профилей/плана |
| Интеграция | `audits/service.py`, `audits/runner.py` | Веб-аудит создаётся через сервис области; запуск — только через веб-исполнитель; `QUEUED → RUNNING` проверяет `APPROVED`-ревизию плана в том же `UPDATE`; отзыв → остановка → `FAILED / SCOPE_REVOKED` после подтверждения; восстановление после перезапуска выбирает исполнителя по типу цели |
| API | `api/scope_routes.py`, `api/routes.py`, `api/schemas.py` | 8 маршрутов (см. `docs/API.md`), расширение `POST /v1/targets`, `POST /v1/audits` (`auth_profile_id`), `TargetOut` (`target_type`, `stand_id`) |

## 2. Критерии roadmap → проверки

| # | Критерий | Как обеспечено | Тесты (`backend/tests/`) |
|---|---|---|---|
| 1 | Неизменяемость `APPROVED`-ревизий и `ScopeRoute` | В API и сервисе нет операций изменения маршрутов ревизии; изменение области — только новой ревизией; разрешены лишь переходы статуса | `test_revision_lifecycle` (маршруты ревизий не меняются после новой ревизии и отзыва) |
| 2 | `REVOKED → APPROVED` запрещён | Утверждение только из `DRAFT` (`REVISION_STATE_CONFLICT`) | `test_revision_lifecycle` |
| 3 | Неизменяемость `AuditPlan`/`AuditPlanStep` | План создаётся один раз вместе с аудитом; операций изменения нет | `test_plan_is_immutable_snapshot` |
| 4 | ≤ 200 маршрутов, только из манифеста | Схема API (1–200, формат id) + `resolve_routes` (`UNKNOWN_ROUTE`, `ROUTE_LIMIT_EXCEEDED`) | `test_register_rejects_invalid_input`, `test_register_rejects_unknown_manifest_items` |
| 5 | Совпадение `manifest_digest` ревизии, плана, профиля | Утверждение, создание аудита и запуск сверяют digest с загруженным манифестом (`MANIFEST_MISMATCH`); профиль — та же цель, digest и слот | `test_manifest_change_invalidates_revisions_and_plans`, `test_gray_box_plan_and_auth_profile_rules` |
| 6 | Атомарное создание `Audit` и `AuditPlan` | Одна транзакция; при любой ошибке аудита нет | `test_gray_box_plan_and_auth_profile_rules` (после отказов `total == 0`), `test_audit_requires_approved_revision` |
| 7 | Нет веб-аудита без утверждённой ревизии (REQ-103) | `SCOPE_NOT_APPROVED` при создании и запуске | `test_audit_requires_approved_revision`, `test_revoke_during_running_fails_after_confirmed_stop` |
| 8 | Роли `AUTH_*` согласованы с режимом и манифестом | `build_plan`; `BLACK_BOX` с профилем → `AUTH_PROFILE_INVALID`; `GRAY_BOX` без аутентификации в манифесте → `AUTH_NOT_SUPPORTED` | `test_gray_box_plan_and_auth_profile_rules`, `test_black_box_plan_routes_only` |
| 9 | Конкурентное утверждение, создание аудита, отзыв | Транзакции чтение-запись начинаются блокирующим `UPDATE target` (`_lock_target`); частичный уникальный индекс T-025 — вторая линия; запуск проверяет ревизию в `UPDATE` перехода | `test_concurrent_approvals_leave_single_approved`, `test_concurrent_revoke_and_audit_creation_are_consistent` |
| 10 | API `TRAINING_LAB` сохранён | Тело v0.1.0 создаёт учебную цель; поля `TargetOut` только добавлены | `test_lab_target_api_unchanged`, `test_lab_body_cannot_carry_web_fields`, весь набор тестов v0.1.0 |

Прочие требования roadmap:
- **API не принимает URL** (REQ-105): `url`, `origin`, `host`, шаблоны, значения параметров — 422 (`test_register_rejects_invalid_input`).
- **Ввод не журналируется** (маркеры): `test_input_values_not_logged_or_echoed` — маркер не возвращается в ответе и не попадает в журнал.
- **Веб-план не уходит в лабораторный исполнитель**: `test_web_audit_never_goes_to_lab_executor`; задание содержит только шаблоны — `test_web_job_contains_only_templates`.
- **REQ-104** (допуск исполнителя при утверждении): `test_approve_requires_executor_admission`.
- **REQ-110** (отзыв во время выполнения): `test_revoke_during_running_fails_after_confirmed_stop` — до подтверждения остановки аудит `RUNNING`, затем `FAILED / SCOPE_REVOKED`, результатов нет; `test_cancel_reason_is_kept_when_revoked_later` — отмена пользователя не перезаписывается отзывом.
- **Манифест**: 31 тест в `test_t026_manifest.py` (паритет с инструментом оператора на стендах проекта, 21 отклоняемый вариант, «всё или ничего», отказ запуска приложения).

## 3. Гарантии: БД и сервис

БД (T-025) обеспечивает: тип цели и согласованность полей, «не более одной `APPROVED` на цель», ревизию/профиль
той же цели в плане, согласованность режима и аутентификации плана, формат шагов. Сервис (T-026) обеспечивает
критерии 1–9 из §2; триггеры не используются (решение ревью T-025 #1). Прямой доступ к SQLite в обход сервиса эти
гарантии не соблюдает — это допущение модели угроз v0.2.0 (БД доступна только backend).

**Отзыв и итог аудита (ревью #1, M1/M2).** Любая запись терминального состояния RUNNING-аудита (финализация,
отказ запуска, восстановление) первым оператором транзакции выполняет `revoked_final_update`
(`nulltrace/web/revocation.py`): если план ссылается на REVOKED-ревизию — `FAILED/SCOPE_REVOKED` без результатов.
Сериализация пишущих транзакций SQLite делает итог согласованным с моментом фиксации отзыва без TOCTOU; итог,
записанный раньше отзыва, не меняется. Отзыв приоритетнее отмены (D-025 п. 13, утверждено в ревью #2). Перед передачей задания исполнителю runner
читает сохранённый статус ревизии (точка допуска запуска, M1a): не APPROVED — исполнитель не вызывается; ошибка
чтения — fail-closed.
Недоступный веб-исполнитель остановку не подтверждает (`confirm_not_running` → False).

**`plan_digest` (ревью #1, M3)** — содержательный digest `nulltrace-plan/1` без идентификатора ревизии; формула —
в `nulltrace/web/plan.py`, эталонный вектор — `test_t026_plan_digest.py`. Исполнитель пересчитывает его из задания
(`plan_digest_of_job`) и проверяет по своему манифесту (`verify_job_against_manifest`).

`SCOPE_REVOKED` не входит в `AUDIT_RESULT_CODES`: исполнитель не может сам сообщить отзыв, итог ставит backend.
Итог веб-исполнителя `COMPLETED` до T-028/T-029 записывается как `FAILED / EXECUTOR_ERROR` (результаты не принимаются).

## 4. Отклонения и технический долг

1. **Изменены существующие тесты** (намеренно): `test_api_targets.py` — набор полей `TargetOut` дополнен
   `target_type`, `stand_id`; `test_health.py` — инвентарь маршрутов дополнен 8 маршрутами T-026.
2. **Проверка манифеста продублирована** в backend (`nulltrace/web/manifest.py`) и в инструменте оператора; расхождение
   ловит тест паритета. Объединение в общий пакет — технический долг (кандидат: T-027, когда появится веб-исполнитель).
3. **Маршруты ревизии выдаются в порядке `route_id`** (у `ScopeRoute` нет порядкового номера; в ORM добавлен
   `order_by`, схема БД не менялась). Порядок шагов плана и запроса допуска задаёт манифест.
4. **Типы фронтенда не обновлены** (`target_type`, `stand_id`, новые маршруты) — T-031.
5. `ruff`: `RUF001` отключён для `nulltrace/web/manifest.py` (кириллица в сообщениях, как в инструменте оператора).
6. **Ревью #1:** тест `test_cancel_reason_is_kept_when_revoked_later` (first-stop-wins) заменён
   `test_revoke_has_priority_over_pending_cancel`; `build_plan` больше не принимает `revision_id`; в инструменте
   оператора `web/tools/stand_manifest.py` (T-024) добавлен строгий разбор JSON (`loads`) — паритет с backend.

## 5. Не проверено

- Реальный веб-исполнитель, `admit` по сокету, `area_attestation`, сеть стендов — T-027 (L4a должен быть исправлен до приёмки T-027).
- Конкурентность проверена на SQLite в одном процессе (несколько потоков, `TestClient`); многопроцессный backend не поддерживается архитектурой.
