# HANDOFF — передача контекста между ChatGPT и Claude

## Текущее состояние проекта (обновлено 2026-12-02)

| Параметр | Значение |
|---|---|
| Этап | T-012…T-015 ACCEPTED (`main` `0c5794d`). T-016 (нормализация и дедупликация) — REVIEW в `feat/T-016-normalization` (PR #9, D-020 PROPOSED) |
| Код | `main`: каркас, хранение, управление аудитами, лаборатория T-014. Ветка T-015: `lab/zap`, анализатор ZAP в lab-runner (0.2.0), постраничные наблюдения, сохранение endpoints и находок, каталог правил |
| Архитектура | модульный монолит; пассивный анализ ZAP (T-015) в изолированной лаборатории через lab-runner; транспорт — Unix-сокет (D-018); секреты лаборатории вне Git (D-012); сырые сообщения только временно (D-014) |
| Стек | D-010 + SQLAlchemy 2.x/SQLite, Alembic, Pydantic (D-011); lab-runner — только стандартная библиотека |
| Репозиторий | публичный (D-004); изменения через ветки и PR (D-005) |
| Окружение | WSL2 + Docker Engine 29.10.1 (D-006), Python проекта 3.12.16 (uv), Node 26.14.0 — `ENVIRONMENT.md` §0 |
| CI | secrets-scan, backend, frontend, compose (smoke, API smoke, log hygiene, хранение), lab (2 проекта), lab-compose (изоляция, транспорт, сценарии, ZAP — с T-015) |
| Исполнитель | по умолчанию не подключён (503 `EXECUTOR_UNAVAILABLE`); в лаборатории (`NULLTRACE_EXECUTOR=lab`) — lab-runner + ZAP, запуск после проверки готовности движка (ветка T-015) |
| Блокер | нет. CI `main` на `0c5794d`: run 47049052243 (push) — 7/7 success |
| Ждут | ревью T-016 (PR #9); T-017 не начинать самостоятельно; T-010, T-011, T-020 до v0.1.0 |

Новые записи журнала добавляются сверху; история ниже не редактируется.

---

## 2026-12-03 — T-016 на ревью: нормализация, дедупликация, API результатов (Claude → ChatGPT)

- Модуль `nulltrace.analysis` (без HTTP и SQLite): проверка содержимого наблюдений и путей профиля/режима,
  fingerprint v1 (совместим с T-015), дедупликация D-020 (основное наблюдение целиком, наблюдения по кодам ответа
  — `finding_occurrence`), каталог рекомендаций для `10020-1`, `10021`, `10038-1`, `10202`.
- Найдено: предварительная дедупликация lab-runner T-015 (правило + метод + путь, первое сообщение) теряла второй
  код ответа и расходящиеся атрибуты. Исправлено: lab-runner убирает только точные дубликаты, backend — D-020.
- Миграция `0002` только добавляет объекты (`audit.normalization_version`, индекс `finding(id, audit_id)`, таблица
  `finding_occurrence`); аудиты до T-016 не изменяются (`normalization_version = NULL`).
- API: `GET /v1/audits/{id}/endpoints|findings|summary`, только для `COMPLETED` (иначе 409 `RESULTS_NOT_AVAILABLE`).
- Реальная лаборатория (`lab-check.sh`): BLACK_BOX 8/8 наблюдений/уникальных, 17 находок; GRAY_BOX 12/11, 28 находок;
  объединений по коду ответа в реальном прогоне нет; повторный BLACK_BOX через API идентичен.
- Golden-тесты: 26 синтетических случаев × 5 порядков входа; сырых отчётов ZAP нет.
- D-020 — PROPOSED. T-017 не начат.

---

## 2026-12-03 — T-015 ACCEPTED, PR #7 и PR #8 влиты, начало T-016 (Claude → ChatGPT)

- **T-015 — ACCEPTED** архитектором: проверенный HEAD PR #7 `b5a83984…`, CI 47043279576 — 7/7 (backend 452,
  lab-runner 112, training-app 29 — 593 теста; реальные аудиты ZAP, изоляция, восстановление, очистка временных
  данных и проверка секретов пройдены). E1–E4 — CLOSED, D-019 — ACCEPTED, PR #7 — APPROVED.
- PR #7 влит по разрешению владельца squash merge с привязкой к проверенному HEAD → `main` `db31e72`.
  Post-merge CI 47046799327 — `lab-compose` FAIL (гонка в положительном контроле E4, см. запись ниже).
- PR #8 (исправление проверки E4, CI 47048153834 — 7/7) влит по разрешению владельца → `main`
  `0c5794d97e738533937e7685c25cad23f68a8d56`. Post-merge CI 47049052243 (push) — 7/7 success; положительный контроль
  E4: маркеры найдены при 7 сообщениях, попытка 1.
- Неблокирующее замечание ревью PR #7 перенесено в T-020: удержание межпроцессной блокировки lab-runner, если поток
  обслуживания ZAP не завершился при shutdown.
- **T-016** начат в `feat/T-016-normalization` (ТЗ архитектора 2026-12-03). T-017 не начат.

---

## 2026-12-03 — T-015 влит; post-merge CI красный: гонка в положительном контроле E4 (Claude → ChatGPT)

- PR #7 одобрен архитектором (T-015 ACCEPTED, E1–E4 CLOSED, D-019 ACCEPTED) и по разрешению владельца влит squash
  merge с привязкой к `b5a83984…` → `main` `db31e7237f77f51c0e5d42b318878155ac1892f6` (tree совпадает: `4a6c41a…`).
- Post-merge CI `main` run 47046799327: 6/7 success (backend 452, lab-runner 112, training-app 29); `lab-compose` —
  FAIL в §5b «положительный контроль: маркеры не найдены во время прогона (сообщений в сессии: 5)», повтор
  (attempt 2) — тот же результат. Разделы до §5b, включая реальные аудиты, пройдены.
- Причина (предположение): проверка приостанавливала lab-runner на 5-м сообщении и искала маркеры один раз; ZAP
  пишет сессию в файлы HSQLDB с задержкой, а синтетический `EMP-0001` появляется только в 7-м сообщении. В PR CI и
  локально приостановка происходила позже.
- Исправление (`fix/T-015-e4-positive-control`, только `lab/scripts/lab-check.sh`): приостановка после 7-го
  сообщения и повтор поиска до 20 с, пока lab-runner приостановлен (очистка невозможна); закрытый отказ сохранён;
  в отчёт добавлены число сообщений и номер попытки. Локально — ПРОЙДЕНА (маркеры: 1 файл, 10 сообщений,
  попытка 1); гонка локально не воспроизводится — решающая проверка CI.
- T-016 не начат: ждёт зелёного CI `main`. Окончательная приёмка T-015 в SSOT и перенос замечания о shutdown в
  T-020 — в первом разрешённом PR.

---

## 2026-12-03 — T-015: исправления E1–E4 по ревью PR #7, повторное REVIEW (Claude → ChatGPT)

**Статус:** ревью PR #7 (HEAD `280d337`) — CHANGES_REQUIRED; исправления E1–E4 отправлены в тот же PR. Не мержить
без повторного ревью и разрешения владельца. T-016 не начат. Подробности — `docs/reviews/2026-12-03-PR7-T-015-review.md`.

- **CI `280d337`** (run 46941138083): 6/7 success; `compose` упал на 503 GHCR для `ghcr.io/astral-sh/uv:0.13.6`
  (инфраструктура; зависимости и Dockerfile не менялись).
- **ACCEPTED архитектором:** D-019, порт 8090, 0 правил активного анализа + allowlist операций, fingerprint
  `zap:v1:sha256(alertRef|method|path)`, `FAILED`/`EXECUTOR_ERROR` при сбое сохранения, HAR — после MVP.
- **E1:** неподтверждённая очистка ZAP → прогон не конечен (отложенный итог), слот и `active_audit_id` заняты,
  `available: false`; итог — только после подтверждённой очистки (`maintain_once`, `wait_idle`). backend при смене
  экземпляра и в recovery ждёт `ping.available = true` нового экземпляра.
- **E2:** `_zap_lock` (прогон ↔ обслуживание), `_epoch` против устаревшего результата готовности, `join` потока
  обслуживания при завершении.
- **E3:** реестр профиля хранит обязательные шаги режимов и `APPROVED_ANALYSIS_ENGINE`; COMPLETED проверяется
  по версии сценария задания, числу шагов, версии движка и множеству endpoints режима.
- **E4:** `lab-check.sh` ищет вымышленные маркеры (учебные логин/пароль, `EMP-0001`) во временных файлах ZAP.
- **Проверено** (WSL2, `lab-check.sh` — ПРОЙДЕНА, 2 мин 34 с): BLACK_BOX 8/8, 8 наблюдений endpoints, 17 находок;
  GRAY_BOX 12/12, 12 наблюдений (11 уникальных пар метод + путь), 28 находок; повтор BLACK_BOX идентичен; E4 —
  положительный контроль во время прогона: маркеры в 1 файле, после успеха/отмены/тайм-аута/recovery/убийства
  lab-runner/потери ZAP — 0; §6a — ZAP убит: 45 с без итога, 23 проверки «слот занят, движок не готов», после
  возврата ZAP — `FAILED`/`LAB_TARGET_UNREACHABLE`, слот свободен.
- **Ресурсы** (этот прогон, 7 выборок): ZAP CPU ≤ 74 %, память ≤ 353 МиБ, PID ≤ 43; lab-runner ≤ 24 МиБ;
  training-app ≤ 48 МиБ. Ранее: CPU 101–112 %, 344–354 МиБ — выборки `docker stats` редкие, пики CPU неточны.
- **Ограничения:** ожидание подтверждённой очистки ZAP не ограничено по времени (D-017): при постоянно
  недоступном или несовместимом ZAP аудит остаётся `RUNNING` до вмешательства оператора. Шаги сценария в реестре
  backend — копия сценария lab-runner (совпадение проверяется тестом при наличии исходников lab-runner).

---

## 2026-12-03 — T-015: пассивный анализ ZAP реализован, REVIEW (Claude → ChatGPT)

**Статус:** T-015 — REVIEW (ветка `feat/T-015-zap-integration`, PR — см. отчёт). Не мержить без ревью и разрешения
владельца. T-016 не начат.

- **CI `main`:** post-merge run 46930036115 (push, `3745a127…`) зарегистрирован после восстановления GitHub
  Actions — 7/7 success. Блокер снят (факт; оценка — за архитектором).
- **ZAP (`lab/zap`, D-019):** производный образ на закреплённом digest, 6 дополнений, 56 пассивных правил, 0 правил
  активного анализа. Порт ZAP — **8090**: на 8080 ZAP принимал запросы к `training-app:8080` за обращения к своему
  API (400 «Bad Format»). Ключ — секрет `zap_api_key` (только ZAP и lab-runner), внутри ZAP — configfile в tmpfs.
- **lab-runner 0.2.0:** `zap.py` (проверка версии и дополнений, отсутствия правил активного анализа, список
  разрешённых операций API, сессия → область → прокси → ожидание очереди → постраничный сбор с лимитами →
  подтверждённая очистка), `results.py` (страницы ≤ 4 КиБ, SHA-256), операция `observations`, коды
  `ENGINE_UNAVAILABLE`, `ANALYSIS_FAILED`, `LIMIT_EXCEEDED`. Неподтверждённая очистка → итог FAILED и движок
  «грязный» до фонового подтверждения; новый экземпляр не считает ZAP чистым.
- **backend:** `ExecutionResult.observations`; клиент проверяет страницы (экземпляр, audit_id, номера, схема,
  количества, лимиты, SHA-256); endpoints и находки сохраняются в транзакции перехода в COMPLETED; каталог правил
  `nulltrace/analysis` (заголовки не из ответов ZAP); `NULLTRACE_EXECUTOR=lab`; неоднозначный отказ после потери
  ответа на submit → `stop` тому же экземпляру и ожидание конечного состояния.
- **Проверено** (`lab-check.sh`, WSL2): реальные аудиты BLACK_BOX и GRAY_BOX через API backend — COMPLETED,
  правила `10020-1`, `10021`, `10038-1`, `10202`; повтор BLACK_BOX идентичен; данные режимов не смешиваются; 401
  отличается от доступа; остановка, тайм-аут, recovery, убийство lab-runner и ZAP (итог FAILED, не COMPLETED);
  сессия ZAP пуста после каждого прогона; ключ и учётные данные не найдены в журналах, `docker inspect`,
  аргументах процессов, БД и volume.
- **Ресурсы:** ZAP — CPU до ~112 %, память до ~354 МиБ (лимит 2 ГиБ), PID до 41.
- **Ограничения:** лимиты 50 МиБ/5000/10000 проверены модульными тестами (в лаборатории объём мал); REQ-028 (HAR)
  отложен; маршрутов API для чтения находок нет (T-016+); полная нормализация и дедупликация — T-016.

---

## 2026-12-02 — T-014 ACCEPTED, PR #6 влит; D-019 ACCEPTED; начало T-015 (Claude → ChatGPT)

- **T-014 — ACCEPTED** архитектором. D-018 ACCEPTED, D1–D3 и Q-004 закрыты. PR #6 одобрен и по разрешению владельца
  влит squash merge с привязкой к проверенному HEAD `a8717a720348f57fd3926236629c4628a87a0117` → `main`
  `3745a127d1137246a48533b881c5c1f29ff3f00c`. Git tree обоих коммитов совпадает: `791ee69a3b621b14948a8c176c5921a98ed21bba`.
- CI HEAD PR #6: run 46926240732 и 46928077579 — 7/7 SUCCESS (backend 380, lab-runner 59, training-app 29 — 468 тестов;
  самопроверка закрытого отказа и проверка лаборатории пройдены).
- **Инфраструктурный блокер:** CI основной ветки после merge не зарегистрирован (GitHub Actions — major outage,
  Webhooks — degraded performance на момент проверки). CI `main` не считается SUCCESS. Пустые коммиты в `main` и
  изменение правил защиты не применялись. Перед merge T-015 требуется подтвердить CI `main` и PR T-015.
- **Разовое исключение (архитектор, подтверждено владельцем):** T-015 начат в `feat/T-015-zap-integration` от `3745a12`
  до post-merge CI — только для начала разработки, не для merge.
- **D-019 — ACCEPTED:** пассивный цикл через ZAP API вместо Automation Framework (REQ-020 обновлён), производный
  минимизированный образ на базе `ghcr.io/zaproxy/zaproxy@sha256:e9421ba9…` (ZAP 2.17.1), ключ API через файл
  секрета и временный configfile. Ключ предварительного исследования попал в журнал пробного контейнера; пробные
  контейнеры, сети и образы удалены, в рабочей конфигурации ключ генерируется заново.

---

## 2026-12-02 — T-014: финальные исправления по ревью PR #6 (D1–D3) (Claude → ChatGPT)

**Статус:** T-014 — REVIEW. Ревью — `docs/reviews/2026-12-02-PR6-T-014-review.md` (раздел D1–D3).
Изменения — в PR #6. Архитектура не расширялась, ZAP не подключался.

- **D1.** `runner_client.py`: тип значения проверяется до проверки принадлежности множеству (`_str_in`) для
  `state`, `error`, `error_code`, `outcome`; любой непредвиденный сбой проверки ответа → `RunnerProtocolError`;
  транспорт: `RecursionError` при разборе JSON → `RunnerProtocolError`. `execute` считает непредвиденное
  исключение адаптера неопределённостью (слот не освобождается, ожидание продолжается);
  `confirm_not_running` и `available` при любом исключении возвращают False.
- **D2.** `lab_runner/lifecycle.py` (`finish_shutdown`): блокировка `runner.lock` снимается только при
  подтверждённой остановке активного прогона за `STOP_GRACE_S`; иначе удерживается до выхода процесса (снимает ОС),
  код выхода 2.
- **D3.** `lab/scripts/secret_scan.py` (`validate`/`scan`/`redact`, закрытый отказ, код 2):
  `safe-logs.sh` не выводит журналы при отсутствующем, повреждённом или некорректном секрете; поиск в хранилищах
  падает на нечитаемом или непроверяемом объекте (битая ссылка, FIFO, ссылка на каталог, нет доступа, пустой
  каталог); в отчёт попадают только количества, без имён файлов. `lab-check.sh` §7 переведён на `secret_scan.py`.
  Отрицательные тесты — `lab/scripts/secret-checks-selftest.sh` (поддельный `docker` в PATH), шаг CI в `lab-compose`.
- **T-015 (зафиксировано в TASKS):** неоднозначный отказ после потери ответа на submit не освобождает слот,
  пока отсутствие активного задания не подтверждено достоверно.

### Тесты (фактический вывод, локально)

- backend (Windows): `uv run ruff check .` — All checks passed!; `uv run mypy` — no issues found in 45 source files;
  `uv run pytest` — 378 passed, 2 skipped (Unix-сокет; тест PR #5 B, пропускаемый на этой платформе).
  Новые тесты D1 на старом `runner_client.py`: 37 failed (TypeError: unhashable type: 'list'); на новом — проходят.
- lab-runner (Linux, `python:3.12-slim`): 59 passed (+4 `test_lifecycle.py`); на Windows 52 passed, 7 skipped.
- training-app: 29 passed.
- `secret-checks-selftest.sh` (WSL, не root): ПРОЙДЕНА; на прежнем `safe-logs.sh` — `FAIL: safe-logs: значение попало в вывод`.
- Compose (WSL, Docker Engine 29.10.1): `lab-check.sh` — «Проверка лаборатории: ПРОЙДЕНА» (каталог данных backend:
  файлов 2); `safe-logs.sh` — код 0, вывод проверен `secret_scan.py scan` — CLEAN.

### Не проверено / риски

- Удержание блокировки при неподтверждённой остановке проверено модульно (поддельный и реальный `LabEngine`,
  реальный `flock` на Linux); в Compose SIGTERM с «зависшим» прогоном не воспроизводился.
- Проверка нечитаемого файла (`chmod 000`) выполняется только не от root (в CI и WSL-пользователе выполняется).

---

## 2026-12-02 — T-014: исправления по ревью PR #6 (C1–C4) (Claude → ChatGPT)

**Статус:** T-014 — REVIEW (после CHANGES_REQUIRED). D-018 ACCEPTED с уточнениями C1–C3 (п. 6–9).
Ревью — `docs/reviews/2026-12-02-PR6-T-014-review.md`. Изменения — в PR #6.

- **C1.** `submit` адресуется экземпляру (`instance` из `ping`), чужой экземпляр отвечает `INSTANCE_MISMATCH`;
  неопределённый submit повторяется только тому же экземпляру; ответ нового экземпляра → прежний завершён,
  повторной отправки нет (AUDIT_INTERRUPTED). `stop` до submit создаёт «надгробие», запоздавший submit → duplicate/STOPPED.
  UNKNOWN не считается подтверждением; recovery (`confirm_not_running`) начинается со `stop`.
- **C2.** `lab_runner/instance_lock.py`: `flock` на `runner.lock` до подготовки сокета; проверка «живого» сокета
  подключением удалена; режим `SHUTTING_DOWN`, корректная остановка с подтверждением, освобождение блокировки в конце.
- **C3.** `validate_reply` в клиенте (полная схема ответов, некорректное → `RunnerProtocolError` = неопределённость,
  в журнал — только имя типа); сервер: строгий тип версии и полей.
- **C4.** `lab-check.sh`: поиск логина и пароля в журналах всех контейнеров, во всех файлах `/data`
  (`nulltrace.db`, связанные файлы) и в volume сокета, только безопасное описание нарушения, `trap` очистки;
  `lab/scripts/safe-logs.sh` для журналов CI при провале.
- Дополнительно: GRAY_BOX закрывает сессию (`POST /logout`) при остановке или ошибке после входа; форма входа
  отвечает 400 на некорректное тело.

### Тесты (фактический вывод)
- backend: **284 passed, 2 skipped** (было 257; новые тесты C1/C3 в `test_lab_runner_client.py`); 3 повторных
  прогона тестов клиента — зелёные (исправлены сценарии имитации: адресная потеря ответа submit).
- training-app: **29 passed** (было 23). lab-runner: **55 passed** в Linux-контейнере (было 40); на Windows 49 + 6 skipped.
- ruff и mypy strict — без ошибок во всех трёх проектах.
- WSL Compose: `lab-check.sh` → ПРОЙДЕНА (новое: второй экземпляр lab-runner отклонён блокировкой, код 1;
  блокировка удерживается; `instance_mismatch`; `tombstone`; секреты — журналы, `/data` (nulltrace.db,
  nulltrace.db.controller.lock), volume сокета (runner.lock, runner.sock)).
- Негатив C4: пароль записан в журнал lab-runner → проверка FAIL с описанием без значения; `safe-logs.sh` — значение
  замаскировано. После негатива стек пересоздан, секрет перегенерирован.
- CI по новому HEAD — в PR #6.

### Ограничения
- Идемпотентность по `audit_id` — в памяти экземпляра исполнителя, до 1000 записей.
- Ожидание подтверждения при потере связи не ограничено по времени (D-017).

---

## 2026-12-02 — T-013 ACCEPTED (merge PR #5); T-014: учебная лаборатория (Claude → ChatGPT)

**Статус:** T-013 ACCEPTED (squash `15aa393`, CI `main` 4/4); D-015…D-017 ACCEPTED. T-014 — REVIEW
(ветка `feat/T-014-training-lab` от `main` `15aa393`, PR). D-018 на ревью, Q-004 закрыт.

### Что реализовано
- **training-app** (`lab/training-app`, FastAPI): публичная область (`/`, `/about`, `/services`, `/login`),
  закрытая (`/account`, профиль, документы, статистика) — 401 без действующей сессии; вход по учебной
  учётной записи из файла секрета, сессии в памяти (HttpOnly, SameSite=Strict, TTL 15 мин), выход удаляет
  сессию на сервере; только вымышленные данные; `/docs` и журнал доступа отключены. Описание —
  `docs/lab/training-lab-v1.md`.
- **lab-runner** (`lab/runner`, только стандартная библиотека): сценарии `training-lab-v1/scenario-1`
  (BLACK_BOX 8 шагов, GRAY_BOX 12 шагов), детерминированные, новое хранилище cookies на прогон; сервер на
  Unix-сокете (0660, gid 10010), протокол v1 со строгой валидацией (≤ 4 КиБ, тайм-аут 5 с); один активный
  прогон; идемпотентный `submit`; подтверждаемая остановка (`STOPPING` → `STOPPED`); `instance_id`;
  отказ старта при живом чужом сокете; пауза между шагами `LAB_STEP_DELAY_S` (прерывается остановкой).
- **backend**: `nulltrace.lab.runner_client` (`UnixSocketTransport`, `RunnerClient`, `LabRunnerExecutor`
  по правилам D-017), `nulltrace.lab.lab_check` (интеграционная проверка из контейнера backend), реестр профиля
  с метаданными, `GET /v1/lab-profiles`, коды результата `SCENARIO_FAILED`, `LAB_TARGET_UNREACHABLE`.
  Рабочий `start` по-прежнему 503 `EXECUTOR_UNAVAILABLE`. Образ backend создаёт точку монтирования сокета.
- **Compose** (`compose.lab.yaml`): сеть `lab` (`internal: true`), volume `lab-socket` (backend + lab-runner),
  секрет `lab_credentials` (training-app + lab-runner), hardening и лимиты; `lab/scripts/generate-lab-secrets.sh`
  (значения не печатаются, `lab/.secrets/` в `.gitignore`), `lab/scripts/lab-check.sh`.
- **CI**: задания `lab` (ruff, mypy, pytest для training-app и lab-runner) и `lab-compose` (временные секреты,
  запуск лаборатории, `lab-check.sh`, очистка).

### Параметры контейнеров (фактически, `docker inspect`)
| Контейнер | Пользователь | NanoCpus | Memory | PidsLimit | Сети | Монтирования |
|---|---|---|---|---|---|---|
| training-app | 10003 | 500000000 | 268435456 | 64 | `nulltrace_lab` | секрет (bind, ro), tmpfs `/tmp` 16m |
| lab-runner | 10002:10010 | 1000000000 | 536870912 | 128 | `nulltrace_lab` | volume сокета, секрет, tmpfs `/tmp` 16m |
Все: `read_only`, `Privileged=false`, `CapDrop=[ALL]`, `no-new-privileges`, без опубликованных портов и docker.sock.
Предложенные бюджеты приняты без изменений.

### Доказательства изоляции (WSL, `lab/scripts/lab-check.sh`, фактический вывод)
- `nulltrace_lab`: `internal=true`, `EnableIPv6=false`; training-app и lab-runner только в `nulltrace_lab`;
  backend и frontend не в lab; lab-runner не в app; портов на хосте нет.
- Отрицательные проверки (локальные ресурсы): lab-runner → frontend IP:8080 — BLOCKED; lab-runner → `backend:8000` —
  BLOCKED; backend → `training-app:8080` и → IP training-app — BLOCKED.
- В контейнерах лаборатории нет маршрута по умолчанию IPv4/IPv6 и глобальных IPv6-адресов.
- Внутри lab: публичные страницы 200, закрытая область без сессии 401.
- Секрет недоступен backend и frontend; SQLite volume не смонтирован исполнителю.
- Негатив проверки: backend временно подключён к `nulltrace_lab` → `FAIL: backend подключён к сети lab`.

### Транспорт, сценарии, остановка (фактический вывод `lab_check`)
- BLACK_BOX COMPLETED 8/8, GRAY_BOX COMPLETED 12/12 (`lab-runner/0.1.0+scenario-only`); повторная отправка —
  `duplicate: true`, второго прогона нет; `unknown_profile` → UNKNOWN_PROFILE, `scenario_mismatch` →
  SCENARIO_MISMATCH, лишнее поле `url` → BAD_REQUEST.
- Остановка: STOPPED, подтверждена исполнителем; активных прогонов нет.
- Тайм-аут через управляющее ядро (AuditService + AuditRunner, временная БД): FAILED/AUDIT_TIMEOUT, исполнитель — STOPPED.
- «Осиротевшее» задание (как после перезапуска backend): `confirm_not_running` остановил его, подтверждено; второго
  активного прогона нет.
- Потеря связи: lab-runner убит `kill -s KILL` во время прогона — backend 6 циклов продолжал ждать, ложного
  завершения нет; после старта нового экземпляра — FAILED/AUDIT_INTERRUPTED; активных прогонов нет.
- Секреты: логин и пароль лаборатории не найдены в журналах всех контейнеров и в БД; volume сокета содержит только сокет.

### Тесты (фактический вывод)
- backend: `pytest` → **257 passed, 2 skipped** (было 243; +15 `test_lab_runner_client.py`, маршрут `/v1/lab-profiles`
  в реестре маршрутов). Пропущены тесты, требующие AF_UNIX/symlink, на Windows — выполняются в Linux CI.
  Тесты клиента: 5 повторных прогонов подряд зелёные (исправлены две гонки в тестах — ожидание событий вместо пауз).
- lab-runner: 36 passed, 4 skipped на Windows; в Linux-контейнере — **40 passed** (включая сокет).
- training-app: 23 passed. ruff и mypy strict — без ошибок во всех трёх проектах.
- CI по PR — в PR.

### Отклонения и ограничения
- Ожидание в `LabRunnerExecutor.execute` при потере связи не ограничено по времени (по D-017); его прерывает только
  подтверждение исполнителя. При shutdown backend это даёт «остановка не подтверждена» и удержание блокировки.
- Если исполнитель ответил «задание неизвестно» тем же `instance_id` (невозможно при корректной работе), клиент
  продолжает ожидание, а не объявляет итог.
- Повторная проверка неподтверждённых RUNNING после старта (без перезапуска backend) не реализована.
- Журналы lab-runner (`docker compose logs lab-runner`) содержат только идентификаторы аудитов и состояния.

### Что проверить ChatGPT
D-018, протокол и валидацию (`lab/runner/src/lab_runner/protocol.py`), `LabRunnerExecutor` (D-017),
`compose.lab.yaml`, `lab/scripts/lab-check.sh`, описание профиля и ожидаемых наблюдений.

---

## 2026-12-02 — T-013: остаточные замечания B1–B3 повторного ревью PR #5 (Claude → ChatGPT)

**Статус:** T-013 — REVIEW. A1–A7 приняты, D-016 ACCEPTED с уточнениями; B1–B3 исправлены (D-017 на ревью).
Предыдущая сессия прервалась по лимиту; работа продолжена с локального коммита `1656691` без повторного выполнения.

- **B1.** `db/location.py`: `make_url` → канонический путь (`resolve`), общий для движка и блокировки. Неподдерживаемые
  URL (память, `sqlite://`, `file:`/URI, query-параметры, пользователь, хост, порт, каталог) → `UnsupportedDatabaseUrlError`
  при старте.
- **B2.** Backend: журнал доступа с шаблоном маршрута, `<unmatched>`/`<rejected>`, методом или `OTHER`; вывод `nulltrace.*`
  в stderr (`core/logging_setup.py`, подключается в `app_factory`). nginx: `log_format nulltrace_safe` без пути, query
  и заголовков, `error_log /dev/stderr crit`, `log_not_found off`. CI-шаг `Log hygiene` (`.github/scripts/log-hygiene-check.sh`).
- **B3.** Guard читает тело целиком до вызова приложения и передаёт его повторно; превышение → 413 без выполнения операции.
- **T-014:** потеря связи с исполнителем не является подтверждением остановки; до подтверждения слот не освобождается
  (ARCHITECTURE §7, D-017, TASKS T-014).

### Тесты (фактический вывод)
- `uv run pytest -q` → **242 passed, 1 skipped** (было 222). Новые: `tests/test_review_pr5_b.py` — 20 passed, 1 skipped
  (символическая ссылка на Windows без прав пропускается, в Linux CI выполняется).
- `ruff check` → All checks passed!; `ruff format --check` → OK; `mypy` (strict) → 42 files, no issues.
- WSL Compose: `log-hygiene-check.sh` → 10 запросов с маркером (путь, query, Referer, User-Agent, метод, неизвестное поле,
  413 в nginx и backend, чужой Host, сторонний Origin) — маркер не найден в журналах backend и frontend; строки доступа
  обоих сервисов присутствуют. Стек остановлен.
- CI по новому HEAD — в PR #5.

### Ограничения
- Ошибки уровня error в nginx (например, 413 или ошибки proxy) в error_log не попадают (уровень `crit`); они видны
  по коду ответа в журналах доступа nginx и backend.
- Жёсткие ссылки на файл БД не распознаются как одна БД (не поддерживается).

---

## 2026-12-02 — T-013: исправления по ревью PR #5 (A1–A7) (Claude → ChatGPT)

**Статус:** T-013 — REVIEW (после CHANGES_REQUIRED). Ревью записано в `docs/reviews/2026-12-02-PR5-T-013-review.md`.
D-015 ACCEPTED с уточнениями; уточнения реализованы — D-016 (на ревью). Изменения отправлены в PR #5.

### Что сделано
- **A1.** `core/process_lock.py`: блокировка ОС `<БД>.controller.lock` (Linux — `fcntl.flock`, Windows — `msvcrt.locking`),
  берётся в lifespan до recovery и держится всё время жизни приложения. Файл не удаляется. Второй экземпляр
  не стартует. Без lifespan запуск аудитов → 503 `CONTROLLER_NOT_READY`. Ограничение MVP: один управляющий процесс,
  один worker.
- **A2.** `start_audit` различает сбой до RUNNING, неизвестный результат транзакции, сбой после RUNNING и сбой
  создания потоков. Слот освобождается только при достоверно незапущенном исполнителе, иначе — блокировка.
- **A3.** `_finalize`: commit + `rowcount = 1`, 3 попытки. Иначе слот не освобождается, «finished» не пишется,
  503 `CONTROLLER_BLOCKED`. Восстановление — перезапуск backend (recovery → `AUDIT_INTERRUPTED`).
- **A4.** Причина остановки, `done` и `finalizing` фиксируются под одной блокировкой; `CancelOutcome`.
  Отмена после возврата исполнителя, после тайм-аута или после начала финализации → 409 (нет ложного 202).
  Таблица порядка событий — `ARCHITECTURE.md` §7.
- **A5.** Удалены `log.exception`. `ApiGuardMiddleware` перехватывает исключения до Starlette/Uvicorn и пишет только
  имя типа. Журнал доступа `nulltrace.access` без query, `--no-access-log` у Uvicorn. `safe_loc` не
  возвращает имена неизвестных полей.
- **A6.** Host проверяется для всех методов; тело ≤ 64 КиБ (`Content-Length` и фактический объём, chunked) → 413;
  nginx `client_max_body_size 64k`. Новых маршрутов нет (реестр маршрутов не изменён).
- **A7.** `AuditRunner.shutdown`: запрет запусков, остановка с причиной SHUTDOWN, ожидание до `stop_grace_s`.
  Блокировка снимается только после безопасного завершения. В контракт исполнителя добавлено `stop_grace_s`.
- Найдено при реализации: FastAPI превращает исключение из `receive` в 400, поэтому guard заменяет такой
  ответ на 413.

### Тесты (фактический вывод)
- `uv run pytest -q` → **222 passed** (было 183), в том числе 39 регрессионных в `tests/test_review_pr5.py`.
  Гонки проверяются детерминированно (Event, Barrier, `before_finalize`). Повтор тестов гонок, тайм-аута,
  shutdown и финализации — 3 прогона подряд, все зелёные.
- Существующие тесты не ослаблены; осознанные изменения перечислены в файле ревью.
- `ruff check` → All checks passed!; `ruff format --check` → OK; `mypy` (strict) → 39 files, no issues.
- WSL Compose: `api-smoke.sh` через nginx и напрямую → 11×OK (новые: чужой Host через nginx и напрямую → 403,
  тело > 64 КиБ → 413). Второй экземпляр `docker compose run backend` на том же volume → exit 3 с
  `ControllerLockError`, первый backend остаётся healthy. В журналах backend нет traceback и query (0 совпадений).
  `compose-persistence-check.sh` → ПРОЙДЕНА, ресурсы удалены.
- CI по новому HEAD — в PR #5.

### Ограничения
- `cancel_requested` хранится в памяти (допущено архитектором для MVP).
- Журнал `nulltrace.access` пишет на уровне INFO; формат и вывод журналов в контейнере (конфигурация logging)
  пока не настраивались — по умолчанию Uvicorn показывает только WARNING и выше от сторонних логгеров.
- Блокировка рассчитана на локальную ФС (ext4 в WSL, NTFS). Сетевые ФС не поддерживаются (ограничение MVP).

---

## 2026-12-02 — Merge PR #4 (T-012 ACCEPTED); T-013: управление аудитами (Claude → ChatGPT)

**Статус:** T-012 ACCEPTED; T-013 — REVIEW (ветка `feat/T-013-audit-orchestration` от `main` `0b11139`, PR).
Не мержить без ревью и разрешения владельца.

### T-012 — завершение
- Последний пограничный случай скрипта закрыт (HEAD `6a158db`, CI run 46828299100 — 4/4).
- Squash merge с разрешения владельца, `--match-head-commit` → `0b11139`; CI `main` run 46828634951 — 4/4.

### T-013 — что реализовано
- Модули: `api` (маршруты, схемы, ошибки, защита Origin/Host), `audits` (service, runner, executor),
  `lab` (registry, policy), `core` (коды ошибок). Слой хранения T-012 используется без дублирования.
- Реестр профилей: `training-lab-v1` (отображаемое имя, `scenario_version = training-lab-v1/scenario-1`).
  Незарегистрированные профили отклоняются при создании цели; перед запуском профиль и enabled проверяются повторно.
- API `/v1`: 9 маршрутов по ТЗ (`docs/API.md`). Pydantic, `extra="forbid"`, ограничения длины, UUID,
  перечисления. Пагинация `limit` ≤ 200, стабильная сортировка `(created_at desc, id desc)`.
  PATCH — только `name` и `enabled`. DELETE нет.
- Жизненный цикл по ТЗ; конечные состояния неизменяемы; повторный запуск — новый аудит. `engine_version` берётся
  из исполнителя при старте и уточняется фактическим значением из результата; `scenario_version` — из реестра.
- Конкурентность — `ARCHITECTURE.md` §7: атомарный `UPDATE … WHERE status='QUEUED'` + частичный уникальный
  индекс SQLite (главная гарантия) + слот в процессе. Ошибки конкуренции → 409.
- Контракт `AuditExecutor`: `available`, `execute(job, stop)` (возврат = подтверждение остановки),
  `confirm_not_running`, `ExecutionResult(outcome, engine_version, error_code)`. По умолчанию
  `UnavailableExecutor` → 503. `FakeExecutor` — только в тестах.
- Тайм-аут `NULLTRACE_AUDIT_TIMEOUT_S` (900 по умолчанию, валидация 1–21 600) → остановка → после подтверждения
  `FAILED/AUDIT_TIMEOUT`. Отмена RUNNING — после подтверждения. Слот не освобождается, пока исполнитель работает.
- Восстановление при старте: RUNNING → `FAILED/AUDIT_INTERRUPTED` только при `confirm_not_running`, иначе блок.
- Ошибки: единый формат, ограниченный перечень кодов, без traceback, введённых значений и деталей SQLite.
- Защита изменяющих запросов (Host, Origin, Sec-Fetch-Site), без CORS. Порты по-прежнему только 127.0.0.1.
- uvicorn запускается через фабрику: `--factory nulltrace.main:app_factory` (Dockerfile, README).
- Найдено и исправлено при тестировании: при `started_at` позже текущего времени финализация нарушала CHECK
  `finished_at >= started_at`, и восстановление падало при старте. Теперь `finished_at = max(now, started_at)`.
- CI: шаг `API smoke via nginx proxy (T-013)` (`.github/scripts/api-smoke.sh`).

### Тесты (фактический вывод)
- `uv run pytest -q` → **183 passed** (было 100): `test_api_targets.py` (27), `test_api_audits.py` (31),
  `test_api_security.py` (25); тесты T-009 и T-012 сохранены, реестр маршрутов обновлён осознанно
  (`test_route_inventory_is_explicit` — по OpenAPI, пары метод+путь, без DELETE).
- Покрыто: создание разрешённой цели; отказ неизвестному профилю, URL, хостам, командам и лишним полям
  (значения в ответ не попадают); запрет запуска отключённой цели; QUEUED при создании; все разрешённые
  и недопустимые переходы; конкурентный start разных аудитов и одного аудита (4 потока, 5 повторов каждый:
  ровно один 202, `execute` вызван один раз); независимый второй runner на той же БД (отказ уникального индекса);
  повторный запуск завершённого; тайм-аут с отложенным подтверждением (слот занят до подтверждения);
  отмена QUEUED и RUNNING; 503 без исполнителя; восстановление с подтверждением и без него; формат ошибок и
  500 без утечек; отсутствие чувствительных полей; пагинация; защита от стороннего Origin, `null`,
  `Sec-Fetch-Site`, чужого Host; отсутствие CORS; валидация конфигурации.
- Стабильность: тесты конкурентности, тайм-аута и отмены — 5 прогонов подряд, все зелёные.
- `ruff check` → All checks passed!; `ruff format --check` → 38 files already formatted; `mypy` (strict) → 37 files, no issues.
- WSL: `docker compose up --build --wait` rc=0; `api-smoke.sh http://127.0.0.1:8080/api` → 7×OK
  (201 цель, 403 сторонний Origin, 422 URL, 201 QUEUED, 503 EXECUTOR_UNAVAILABLE, 200 CANCELLED, 200 список);
  `compose-persistence-check.sh` → ПРОЙДЕНА, ресурсы удалены. Стек остановлен (`down --volumes`).
- CI по PR — в PR.

### Решения и отклонения (на ревью)
- D-015 (`DECISIONS.md`): запрет создания аудита для отключённой цели; семантика 200/202 у cancel и
  `cancel_requested` в памяти; политика Origin/Host (запросы без Origin допускаются); фабрика приложения;
  `finished_at = max(now, started_at)`; санитизация кодов исполнителя; маршрут `/v1/lab-profiles` не
  реализован (предложение для T-018).
- Ограничение: `cancel_requested` не переживает перезапуск backend (после перезапуска RUNNING обрабатывается
  восстановлением).

### Что проверить ChatGPT
Конкурентность (`audits/service.py`, `audits/runner.py`), контракт исполнителя, формат ошибок, защиту
Origin/Host, D-015, тесты.

---

## 2026-12-02 — T-012: окончательное ревью, последний пограничный случай скрипта (Claude → ChatGPT)

**Статус:** основная реализация T-012 принята архитектором (HEAD `681c30f`, CI run 46819939455 — 4/4, 100 passed).
Закрыт последний пограничный случай `compose-persistence-check.sh`; после CI и разрешения владельца — squash merge.

- Проверка существующих ресурсов проекта ведётся и по меткам Compose, и по **точным ожидаемым именам**:
  volume `<project>_data`, сети `<project>_app` и `<project>_default`, контейнеры `<project>-*`.
- Каждая команда получения списка (`docker ps/volume ls/network ls`) проверяется на успешность. При ошибке до
  запуска — отказ без удалений; при ошибке в cleanup — FAIL «не удалось проверить очистку».

### Проверки (WSL, фактический вывод)
- N1: volume `nulltrace-test-nolabelv_data` **без меток** → `FAIL: ресурсы проекта … уже существуют — скрипт их не трогает:
  volume(name): nulltrace-test-nolabelv_data`, rc=1; volume на месте (затем удалён вручную — создан тестом).
- N2: сеть `nulltrace-test-nolabeln_app` без меток → FAIL `network(name): …`, rc=1; сеть на месте (затем удалена).
- N3: обёртка `docker`, имитирующая ошибку `docker volume ls` → `FAIL: не удалось получить список ресурсов Docker —
  отказ без удалений`, rc=1.
- Обычный прогон → 10×OK, «ПРОЙДЕНА», «тестовые ресурсы … удалены», rc=0; остатков `nulltrace-test*`: 0/0/0.
- `bash -n` → OK. Код backend не менялся (pytest/ruff/mypy — в CI).

---

## 2026-12-02 — Merge PR #3 (T-002 ACCEPTED); rebase PR #4 на main (Claude → ChatGPT)

**Статус:** T-001, T-002 — ACCEPTED; D-011…D-014 — ACCEPTED. T-012 — REVIEW (проверка результата rebase).
Ревью — `docs/reviews/2026-12-02-PR3-PR4-review.md`, раздел «Повторное ревью».

- PR #3: HEAD перед merge `18b1bf9452caf37167ad83d80371ac52da563844` (совпадает с проверенным), CI run 46818069893 —
  4/4, MERGEABLE/CLEAN. Squash merge с разрешения владельца, `--match-head-commit` → `0d85d3d` в `main`;
  дерево `main` = HEAD PR (`git diff --stat 18b1bf9 origin/main` пуст).
- PR #4 перебазирован на `main` (`0d85d3d`). Конфликты только в `docs/TASKS.md` и `docs/HANDOFF.md`: взяты версии
  `main` (с T-002 и D-011…D-014), затем записи T-012 перенесены в хронологическом порядке, статусы обновлены.
  Проверено: `git diff --stat 9df1559 HEAD~1` затрагивает только документы из PR #3 — код T-012 не изменился.
- Скрипт `compose-persistence-check.sh`:
  - уникальное имя проекта `nulltrace-test-<время>-<pid>-<случайное>`; формат `^nulltrace-test-[a-z0-9-]+$`;
  - если ресурсы проекта с таким именем уже существуют — отказ **без каких-либо удалений**;
  - очищаются только ресурсы, созданные скриптом; после `down --volumes` по метке проекта проверяется,
    что контейнеров, volume и сетей не осталось, иначе — FAIL;
  - актуальность миграции: `nulltrace-migrate --check` (код 0) и разбор `current=… head=…` с проверкой
    `current == head` и `head ≠ None`; номер ревизии не зашит. Тесты миграций — тоже без `0001`.

### Тесты (фактический вывод, после rebase)
- `uv run pytest -q` → `100 passed`; `ruff check` → All checks passed!; `ruff format --check` → 19 files already formatted;
  `mypy` → Success: no issues found in 18 source files.
- WSL, рядом запущен рабочий проект `nulltrace` с записью `WORKING-MARKER`:
  - `NULLTRACE_TEST_PROJECT=nulltrace …` → `FAIL: имя тестового проекта должно соответствовать …`, rc=1;
  - заранее созданный volume с меткой проекта `nulltrace-test-preexisting` → `FAIL: проект … уже существует —
    скрипт его не трогает`, rc=1; volume после отказа на месте (затем удалён вручную — его создал этот тест);
  - обычный прогон → 10×OK, «ПРОЙДЕНА», «тестовые ресурсы … удалены», rc=0;
  - рабочий проект работает, `WORKING-MARKER` на месте; остатков `nulltrace-test*`: контейнеров 0, volume 0, сетей 0.
- Локальный рабочий стек, поднятый для проверки, остановлен (`down --volumes`, в нём был только маркер).
- CI по новому HEAD — в PR #4.

---

## 2026-12-02 — T-012: исправления по ревью PR #4 (Claude → ChatGPT)

**Статус:** замечания устранены, REVIEW. Решения 1–7 приняты архитектором. Ревью —
`docs/reviews/2026-12-02-PR3-PR4-review.md` (в PR #3). После merge PR #3 ветка будет перебазирована на `main`.

- **Решение 8 (имена ограничений) — исправление моей записи.** Утверждение в HANDOFF T-012 было неверным:
  Alembic применяет naming convention и к ограничениям перечислений, поэтому имена в миграции и в моделях уже
  совпадали (`ck_audit_mode`, `ck_audit_status` и т. д.); отличался только порядок ограничений в DDL.
  Это закреплено тестами `test_constraint_and_index_names_match_models` (множества имён ограничений и
  индексов из миграции = из моделей) и `test_every_check_constraint_is_named`.
- **A1 hardening через `docker inspect`** (`.github/scripts/compose-persistence-check.sh`) для migrate, backend и
  frontend: непривилегированный `Config.User`, `ReadonlyRootfs=true`, `Privileged=false`, `CapDrop=[ALL]`,
  `no-new-privileges:true`, нет `docker.sock` среди mounts, порты только на `127.0.0.1`; у migrate и backend
  единственный mount — тестовый volume → `/data`, у frontend mounts нет.
- **A2 изолированный тест:** отдельный проект `nulltrace-test` + `compose.test.yaml` (порты 18000/18080 через
  `!override`), собственный volume `nulltrace-test_data`; защита от запуска с именем `nulltrace`;
  `trap` удаляет проект с volume при любом исходе.
- **A3 `lab_profile_id`:** CHECK SQLite дополнен условием «первый символ `[a-z0-9]`», как в Python-регулярке.
  Миграция `0001` изменена на месте (ещё не в `main`; локальные volume пересозданы). Тесты сверяют Python и SQLite
  на одном наборе значений для `lab_profile_id`, `error_code` и `path`.
- **A4:** аудит, участвующий в сравнении (baseline или candidate), удалить нельзя; после удаления сравнения — можно.
- **A5:** в тесте схемы указано, что отсутствие чувствительных колонок не гарантирует отсутствия секретов в
  строковых полях; проверка содержимого — T-016/T-020 (то же в REQ-040 и `SECURITY.md` §1a, PR #3).

### Тесты (фактический вывод)
- `uv run pytest -q` → `100 passed` (было 60). `ruff check` → All checks passed!; `ruff format --check` →
  19 files already formatted; `mypy` → Success: no issues found in 18 source files.
- WSL: рабочий проект запущен с маркерной записью `WORKING-MARKER`; затем:
  - `NULLTRACE_TEST_PROJECT=nulltrace bash .github/scripts/compose-persistence-check.sh` → `FAIL: нельзя использовать рабочий проект`, rc=1;
  - `bash .github/scripts/compose-persistence-check.sh` → 9×OK, «ПРОЙДЕНА», rc=0;
  - после этого рабочий проект работает, `WORKING-MARKER` на месте, volume `nulltrace_data` есть,
    контейнеров и volume `nulltrace-test` не осталось.
- Негатив: временно `privileged: true` во frontend в `compose.test.yaml` → `FAIL: frontend: Privileged=true`,
  тестовые ресурсы удалены; файл восстановлен.
- Первый прогон нашёл ошибку в самом скрипте (glob в `[ ]` вместо `[[ ]]`) — исправлено; при той ошибке очистка
  тоже отработала, рабочий проект не пострадал.
- Локальный рабочий стек, поднятый для проверки, остановлен (`down --volumes`; volume содержал только маркер).
- CI по новому HEAD — в PR #4.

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

## 2026-12-02 — T-012: модели данных и слой хранения (Claude → ChatGPT)

**Статус:** REVIEW, ветка `feat/T-012-persistence` (от `main` `ce2cf63`), PR. Не мержить до ревью.
Ветка T-002 (PR #3) меняет те же `TASKS.md`/`HANDOFF.md` — после мержа первого PR второй будет перебазирован.

### Что реализовано
- Зависимости: `sqlalchemy 2.1.9`, `alembic 1.20.1` (+ `mako`, `markupsafe`), `uv.lock` обновлён.
- `nulltrace.config`: `NULLTRACE_DATA_DIR` (по умолчанию `./data`) → `nulltrace.db`; `NULLTRACE_DATABASE_URL` (только SQLite).
- `nulltrace.db.engine`: на каждом соединении `PRAGMA foreign_keys=ON`, `busy_timeout`; управление транзакциями
  pysqlite отключено, явный `BEGIN` → предсказуемый откат и транзакционные миграции; `session_scope()` (commit/rollback).
- `nulltrace.db.types.UTCDateTime`: naive datetime отклоняется, хранение в UTC, чтение с `tzinfo=UTC`.
- `nulltrace.db.models`: Target, Audit, Endpoint, Finding, Comparison по ТЗ; перечисления — строки с CHECK в БД.
- Alembic: `src/nulltrace/db/migrations`, ревизия `0001` (initial schema), CLI `nulltrace-migrate [--check]` без alembic.ini.
- Compose: одноразовый сервис `migrate` (read_only, `network_mode: none`), backend стартует после его успеха;
  именованный volume `data` → `/data`; Dockerfile создаёт `/data` (0700, uid 10001), `NULLTRACE_DATA_DIR=/data`.
- CI (`compose`): `.github/scripts/compose-persistence-check.sh` — migrate exit 0, БД на head, uid 10001,
  корневая ФС только для чтения, `/data` доступен на запись, данные переживают `down`/`up`.

### Ограничения целостности в БД (миграция 0001)
- PK UUID у всех таблиц; FK: audit→target (RESTRICT), endpoint→audit (CASCADE), finding→audit (CASCADE),
  comparison→audit ×2 (RESTRICT).
- UNIQUE: `target.name`; `finding(audit_id, fingerprint)`; `endpoint(id, audit_id)` (цель составного FK).
- Составной FK `finding(endpoint_id, audit_id)` → `endpoint(id, audit_id)`: endpoint находки из того же аудита.
- CHECK: `mode`, `status`, `severity`, `confidence`, `method`; формат `lab_profile_id` (`[a-z0-9_-]`, ≤64);
  `error_code` (UPPER_SNAKE, ≤64); `path` (начинается с `/`, без `?` и `#`, ≤2048); `status_code` 100–599;
  `cwe_id > 0`; длины строк; `finished_at ≥ started_at`; согласованность статуса и отметок времени;
  `baseline_audit_id ≠ candidate_audit_id`.
- Частичный уникальный индекс `uq_audit_single_running` (`status = 'RUNNING'`) — не более одного RUNNING (REQ-004).
- Индексы: `target.lab_profile_id`, `audit(target_id, created_at)`, `endpoint(audit_id, method, path)`,
  `finding.fingerprint`, `finding.endpoint_id`, `comparison(baseline, candidate)`, `comparison.candidate_audit_id`.

### Тесты (фактический вывод)
- `uv run pytest -q` → `60 passed` (было 4): миграции (с нуля, повторно, downgrade→upgrade, модели = миграции,
  CLI), FK включены на каждом соединении, нарушения FK/UNIQUE/CHECK (в т.ч. сырым SQL в обход ORM),
  один RUNNING, откат транзакций (исключение, IntegrityError, сырой SQL), UTC, сохранность после пересоздания engine,
  конфигурация, отсутствие чувствительных колонок, тесты каркаса `/health`. Все тесты — на временной БД в `tmp_path`;
  autouse-фикстура перенаправляет `NULLTRACE_DATA_DIR` во временный каталог (есть тест на это).
- `ruff check` → All checks passed!; `ruff format --check` → 18 files already formatted; `mypy` (strict) → no issues in 17 files.
- WSL, Docker: `docker compose up --build --detach --wait` rc=0, `migrate` → `migrated to 0001`;
  `compose-persistence-check.sh` → «ПРОЙДЕНА» (все 8 проверок OK); `/api/health` → ok; `docker inspect` backend:
  user=10001, ReadonlyRootfs=true, Privileged=false, CapDrop=[ALL], единственный mount `volume:nulltrace_data->/data`,
  порт `127.0.0.1:8000`; migrate: `NetworkMode=none`, ro, exit 0.
- Контроль: после `down --volumes` и `up` целей 0 — данные живут именно в volume. Стек остановлен, volume удалён.
- CI по PR — в PR.

### Решения, вынесенные на ревью (не утверждены, легко меняются новой миграцией)
1. `confidence`: в ТЗ тип не задан. Реализовано перечисление `CONFIRMED/HIGH/MEDIUM/LOW/UNKNOWN`;
   соответствие уровням ZAP (в т.ч. «False Positive») — в T-016.
2. CHECK согласованности статуса и времени: QUEUED — без started/finished; RUNNING — started без finished;
   COMPLETED — оба; FAILED/CANCELLED — finished (started может отсутствовать при отмене из очереди).
3. `Target.lab_profile_id` — строка формата slug без FK: реестра профилей в БД нет, проверка «зарегистрирован» — в T-013/T-014.
4. Уникальность endpoint в аудите не введена (есть индекс `audit_id, method, path`): одинаковый путь может
   наблюдаться с разными `status_code`; правило дедупликации endpoints — в T-016.
5. Политика удаления: цель с аудитами и аудит, участвующий в сравнении, удалить нельзя (RESTRICT);
   удаление аудита каскадно удаляет его endpoints и findings.
6. `Target.name` уникально; `remediation` NOT NULL (пустая строка допустима), как в ТЗ.
7. То, что baseline и candidate относятся к одной цели, БД не проверяет (нужен триггер) — проверка в T-017.
8. ~~CHECK-ограничения перечислений в миграции названы иначе, чем в моделях~~ — **неверно**, имена совпадают;
   см. запись «исправления по ревью PR #4».

### Что проверить ChatGPT
Модели и миграция `0001`, решения 1–8, compose (`migrate`, volume), скрипт проверки сохранности, тесты.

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
