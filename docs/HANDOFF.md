# HANDOFF — передача контекста между ChatGPT и Claude

## Текущее состояние проекта (обновлено 2026-12-04)

| Параметр | Значение |
|---|---|
| Этап | T-010, T-011, T-012…T-020 ACCEPTED; D-024 ACCEPTED. **Выпуск v0.1.0 завершён**: тег `v0.1.0` (`e188acc`) на `main` `9d12133`, GitHub Release 2026-12-04. Функциональность v0.1.0 заморожена |
| Код | `main` `9d12133` = v0.1.0: каркас, хранение, управление аудитами, лаборатория T-014, пассивный анализ ZAP (T-015), нормализация и дедупликация (T-016), дифференциальный анализ (T-017), UI (T-018), отчёты HTML/PDF/JSON (T-019), релизные проверки, hardening, резервное копирование и проверенное восстановление SQLite (T-020) |
| Архитектура | модульный монолит; пассивный анализ ZAP (T-015) в изолированной лаборатории через lab-runner; транспорт — Unix-сокет (D-018); секреты лаборатории вне Git (D-012); сырые сообщения только временно (D-014) |
| Стек | D-010 + SQLAlchemy 2.x/SQLite, Alembic, Pydantic (D-011); lab-runner — только стандартная библиотека |
| Репозиторий | публичный (D-004); изменения через ветки и PR (D-005) |
| Окружение | WSL2 + Docker Engine 29.10.1 (D-006), Python проекта 3.12.16 (uv), Node 26.14.0 — `ENVIRONMENT.md` §0 |
| CI | secrets-scan, backend, frontend (+ Vitest с T-018), compose (smoke, API smoke, UI E2E @smoke, log hygiene, хранение), lab (2 проекта), lab-compose (изоляция, транспорт, сценарии, ZAP, UI E2E @lab) |
| Исполнитель | по умолчанию не подключён (503 `EXECUTOR_UNAVAILABLE`); в лаборатории (`NULLTRACE_EXECUTOR=lab`) — lab-runner + ZAP, запуск после проверки готовности движка |
| Блокер | нет. PR #13 влит в `main` `9d12133` (tree `aa20a21` совпадает с проверенным HEAD `d348688`); post-merge CI run 47275530581 — 7/7 success |
| Ждут | T-021 (подготовка конференции) — только по отдельному согласованию; новые движки, AI, White Box, активное сканирование, новые цели и функции backlog не реализуются (feature freeze v0.1.0). Перед следующим выпуском — перепроверка CVE (`RELEASE_CHECKLIST.md` §C) |
| v0.2.0 | T-023 ACCEPTED, D-025 ACCEPTED (2026-12-04), PR #15 влит (`c59c127`). **T-024 ACCEPTED** (ревью #3, HEAD `a6369c7`, CI 47325312974 — 8/8; согласование владельца 2026-12-05), PR #16 — squash merge по разрешению владельца. PR #16 влит (`a6ae956`, post-merge CI 47503326730 — 8/8). **T-025 ACCEPTED** (ревью #2, HEAD `8df2c5c`, CI 47517887464 — 8/8; согласование владельца 2026-12-05), PR #17 — squash merge по разрешению владельца. **T-026 ACCEPTED** (ревью архитектора T-026 #3 по HEAD `94ca3ac`, CI 47534140949 — 8/8; согласование владельца 2026-12-05), PR #18 — squash merge по разрешению владельца. **T-027 ACCEPTED** (final review #16, код HEAD `d754cfe`, CI 47832887698 и 47844881639 — 10/10); PR #19 влит squash merge по согласованию владельца 2026-12-07 (`74f21c9`; дерево совпадает с проверенным PR HEAD `2bc2378`, CI 47851163295 — 10/10), post-merge CI 47856953668 — 10/10. T-028 — после согласования владельца; L4c — backlog. v0.1.1 (объединённый патч безопасности: сеть `lab` + проверка индексов при восстановлении) — предложение, только по отдельному согласованию. Выпуск v0.1.1 — только по отдельному согласованию владельца |

Новые записи журнала добавляются сверху; история ниже не редактируется.

---

## 2026-12-27 — T-031: сравнение, отчёты и интерфейс веб-аудитов (Claude → ChatGPT)

- `nulltrace-diff/2`: правила §10 V0.2.0; метрики — только маршруты, `AUTH_*` — отдельная группа (`?service=true`).
  Golden — `backend/tests/golden/t031`, рассчитан вручную; golden и результаты `diff/1` не менялись.
- `nulltrace-report/2` (HTML, PDF, JSON): общие рендереры с v1; схема v1 не изменилась. Код `REPORT_NOT_SUPPORTED` удалён.
- Интерфейс: веб-цель из манифеста, ревизии с утверждением и отзывом, GRAY_BOX с профилем, состояние сессии, вкладка
  «Аутентификация», пояснения и причины несовместимости сравнения.
- Проверка — `check.sh run ui`, группа CI `ui`. Примеры отчётов — `docs/reports/examples/web-*`.
- Найдено прогоном: dev-стек доверял Origin `8080` (интерфейс стабильной версии), а не своему `28080`, поэтому из браузера
  изменяющие запросы отклонялись (`FORBIDDEN_ORIGIN`). `compose.v02dev.yaml` задаёт доверие только `28080`.
- Нестабильность тестов отчётов (`ResourceWarning` на файлах шрифтов) — причина в тесте T-019: документ PDF создавался без
  `output()`, а предупреждение всплывало в случайном другом тесте. Исправлен тест; повторы не добавлялись.
- Ограничения: digest снимка не покрывает полностью производные записи хранилища; память процесса ZAP после очистки не
  проверяется; билеты и печать выпускает оператор на хосте, в интерфейсе их нет.
- Merge и релиз не выполнялись. T-032 — после приёмки пакета.

---

## 2026-12-27 — T-030: аутентифицированный аудит (Claude → ChatGPT)

- С1–С6 согласованы с дополнительными условиями; все восемь реализованы (`docs/architecture/T-030-auth-session.md` §11).
- GRAY_BOX работает на catalog и helpdesk. Различия стендов — манифест, область и секрет; ядро анализа общее.
- Отмена закрывает сессию; отзыв области запрещает любые новые запросы, включая выход (операция протокола `revoke`).
- `session_state` — в `result_digest` печати, в миграции 0006 (`web_session_outcome`), в API аудита и сводки.
- Проверка — `check.sh run gray`, группа CI `gray`: успех, BLACK_BOX, отмена, отзыв, отказ входа, маркеры на 10
  поверхностях с положительными контролями. Артефакт `gray-evidence` публикуется только после успешного поиска маркеров.
- Найдено прогоном: стенды теряли строку журнала, если gate закрывал соединение сразу после ответа с пустым телом
  (`write(b"")` в закрытый сокет). Исправлено в стендах; ослабления проверки нет.
- Ограничение: память процесса ZAP после очистки не проверяется — гарантия для файлов и хранилищ.
- Merge и релиз не выполнялись. Дальше — T-031.

---

## 2026-12-27 — T-030: расширения контрактов для `AUTH_*` (Claude → ChatGPT)

- Решение архитектора (HEAD `cfcdf2e`, CI 52124441620 — 16/16): T-028, T-029 — ACCEPTED, GATE-I02 — CLOSED; разобранные
  19 расхождений, norm/2, fingerprint v2, миграция 0005 и запрет её понижения, `REPORT_NOT_SUPPORTED` — ACCEPTED.
  Разрешён пакет T-030 и T-031.
- К согласованию: `docs/architecture/T-030-auth-session.md` §10, С1–С6. Код Gate и снимка не менялся.
- Найдено экспериментом (`docs/research/evidence/T-030-zexp`): ZAP не повторяет находку для того же метода и URL,
  поэтому `AUTH_VERIFY` забрал бы находки маршрута `/account`. Решение — чтение находок по фазам (С2).

---

## 2026-12-27 — T-029: результаты веб-аудита, `nulltrace-norm/2` (Claude → ChatGPT)

- Веб-аудит завершается `COMPLETED`: снимок `nulltrace-obs/1` повторно проверяется по digest, сверяется с **сохранённым**
  планом, нормализуется (`nulltrace-norm/2`, fingerprint `zap:v2:`) и записывается одной транзакцией с переходом
  `RUNNING → COMPLETED`. Прежнее `FAILED/EXECUTOR_ERROR` при успешном исполнителе убрано.
- Каждое наблюдение и находка относятся к одному шагу `AuditPlanStep`; неполнота, лишнее или несовпадение —
  `ANALYSIS_FAILED` без данных. Сбой записи — `EXECUTOR_ERROR` без данных.
- Миграция 0005: таблицы `web_observation_snapshot`, `web_step_observation` (только добавление). Digest проверяется и при
  чтении. Понижение отклоняется, если есть результаты.
- Golden v2 — `backend/tests/golden/t029` (включая ROUTE и `AUTH_*` с одинаковым шаблоном); `t016`, `t017` не изменены.
- Новый код ошибки `REPORT_NOT_SUPPORTED` (409): отчёт v1 для веб-аудита раньше дал бы 500. Сравнение — 409
  `AUDITS_INCOMPATIBLE`. `diff/2` и `report/2` — T-031.
- Ограничение: GRAY_BOX отклоняется до T-030 — снимок `nulltrace-obs/1` не содержит шагов `AUTH_*`.
- Подробно — `docs/ARCHITECTURE.md` §10.1. Merge PR #21, релиз и T-030 не начинались.

---

## 2026-12-27 — T-028: шаг 7, негативные испытания через gate (Claude → ChatGPT)

- Решение архитектора (база `1b4bc11`, CI 52111301784 — 15/15): GATE-I02-A, GATE-I02-B — CLOSED; healthcheck, E1–E10,
  S1–S9, оптимизация проверок, интеграция gate — ACCEPTED. Разрешены шаг 7 и затем T-029.
- 19 расхождений `web-zap-negative-check` — ожидания, записанные до gate; поведение соответствует §28.7.5–§28.7.8.
  Код Gate, Runner и исполнителя не менялся. Разбор по сценариям и сохранённые гарантии — §29.
- Добавлены сценарии: отмена при `zap_unproven` (3b), FIN посреди тела (7b), настоящий 502 с подделанным `X-NT-Gate`
  (7c), остановленный стенд (7d). Проверка — отдельная группа CI `zap-negative`.
- Уточнено (§28.7.14): печать подтверждает интервал от `arm` до последнего успешного барьера после прекращения сетевого
  влияния; доставка каждого события Docker и криптографическая личность MAC не заявляются.
- REQ-117: `docs/research/evidence/T-028-REQ-117-{before,after}.txt` — v0.1.0 не изменилась.
- Merge PR #21 и релиз не выполнялись. Дальше — T-029.

---

## 2026-12-27 — T-028: GATE-I02 — печать области area-seal/1 (Claude → ChatGPT)

- Решение архитектора: `area-seal/1` — APPROVED FOR IMPLEMENTATION; MAC и healthcheck — приняты предварительно.
- `COMPLETED` исполнителя — только с печатью хоста (S_seal = 120 с отдельно от T_end = 900 с); до неё — RUNNING, область
  не передаётся. Нет печати, истекла, не совпала, FAIL — `FAILED/AREA_CHANGED`; отмена — STOPPED; перезапуск — прерван.
- Хост: `area-check.sh seal <область> <audit_id>` после каждого `start` (вручную или конвейером); непрерывность — поток
  `docker events` наблюдателя от `arm` с барьером. Подробно, с таблицей регрессий и ограничениями, — §28.7.14 п. 2.
- Новое: `web/scripts/area-seal-check.sh` (S1–S9, в CI), `test_area_seal.py`, `web/executor/tests/test_seal.py`.
- Проверки: уровни FAST/SMOKE/REGRESSION/FULL (`web/scripts/check.sh`, `docs/QA.md`); CI областей разделён на независимые
  задания без изменения состава проверок. `web-zap-negative-check` в CI не входит (финальные испытания, шаг 7).
- Ждёт: приёмка GATE-I02. Шаг 7, T-029, merge PR #21 не начинались; v0.1.0 не менялась.

---

## 2026-12-20 — T-028: GATE-I02 — MAC стенда в gate, healthcheck, предложение area-seal/1 (Claude → ChatGPT)

- Решение архитектора (база `d2c0016`, CI 50616837890): GATE-I01, I03, I04 — CLOSED; E1–E10 — ACCEPTED; GATE-I02 — BLOCKER.
- Реализовано: `run/begin` с `stand_mac` билета; gate до первого байта запроса сверяет удалённый адрес сокета и
  однозначную разрешённую запись ARP; иной/недостоверный MAC — RST стенду, `upstream-closed why=peer-mac`, 502 web-zap.
  E2: подменённый стенд — 0 HTTP-обращений, `ANALYSIS_FAILED`, `verify` INVALID.
- Стенды пишут `src=<адрес>`; из независимого счёта исключается только `request GET /healthz 200 src=127.0.0.1`.
- `area-seal/1` — компактная схема (§28.7.14 п. 2), реализация после согласования. `GATE_PROXY_PEER` отложен.
- Ждёт: согласование `area-seal/1`.

---

## 2026-12-20 — T-028: checkpoint интегрированной области, GATE-I01…I04 (Claude → ChatGPT)

- Вердикт архитектора (HEAD `c31d66a`, CI 48992085465): CONDITIONALLY ACCEPTED / CHANGES REQUIRED.
- GATE-I01: абсолютный монотонный срок вызова управления (соединение, отправка, чтение, повторы), `run/end`,
  `quiesced` и учёта; поздний ответ не принимается; фаза gate укладывается в R_clean.
- GATE-I03: `verify` — снимок `/proc` gate без TCP-соединений (режим IDLE) и полное состояние неактивного gate;
  исправлен gate: пустой/искажённый `/proc/net/tcp` — −1 (fail-closed), а не 0.
- GATE-I04: `run/begin` с `expected_boot`, сверка в gate до изменения состояния (409 `boot-mismatch`).
- GATE-I02 и уточнения (граница доверия executor/3128, исключение healthcheck) — предложения §28.7.13 (PROPOSED).
- Сквозные проверки — `web/scripts/gate-e2e-check.sh` (в CI, E1–E10 через реальный исполнитель): ПРОЙДЕН. Гонки харнесса
  устранены (SIGKILL gate сразу после начала обмена; помощники E3/E7 держатся до явной остановки; независимый
  счётчик стенда в `check` ждёт строку журнала до 3 с). Остаток GATE-I02: заменённый стенд получает один запрос (E2).
- Ждёт: решение по GATE-I02 и повторный checkpoint.

---

## 2026-12-12 — T-028: интеграция gate в область (Claude → ChatGPT)

- Решение архитектора (HEAD `0669a69`, CI 48791953728): GATE-S01…S03 — CLOSED, gate — ACCEPTED FOR INTEGRATION;
  ограниченная интеграция с executor, `area-check` и Compose в ветке PR #21; merge, шаг 7 §15 и T-029 — нет.
- Области: топология A (`stand-net` {stand, gate}, `zap-net` {executor, web-zap, gate}, `ctl-net` {executor, gate}),
  служба gate, секрет `gate_key`; `area-ticket/2`; исполнитель — клиент управления `egress.py`, upstream ZAP = gate,
  разрешение на шаг, `run/end`/`quiesced`, учёт и О1–О6; `area-check` п. 5b (положительный контроль через gate с
  независимым счётом стенда), слушатели DRAINING/OPEN, `boot` двумя путями; негативы — `gate-integration-check.sh`
  (в CI). Подробно — §28.7.12 (с отклонениями и ограничениями).
- Ждёт: checkpoint интегрированной области.

---

## 2026-12-11 — T-028: GATE-S02 / DRAINING (Claude → ChatGPT)

- Решение архитектора (HEAD `8782f27`): GATE-S01, GATE-S03 — CLOSED; `verify.py` — ACCEPTED; открыто GATE-S02 /
  DRAINING (неатомарный `quiesced`, приём после `quiesced = true`).
- Прокси: ACCEPTING (прогон OPEN/CLOSING) / DRAINING (нет прогона или CLOSED — слушатель 3128 закрыт). Решение о
  приёме, `/v1/state` с `quiesced` и выход из DRAINING в `run/begin` — под одной блокировкой; `quiesced` устойчив до
  `run/begin`. Исполнитель: `verify.confirm_quiesced` / `await_quiesced` (тот же `boot` и `run_id`, по сроку,
  иначе `UNPROVEN`). §28.7.11.
- Тесты: `DrainingTest`, `AwaitQuiescedTest`; exp16 — 50 PASS, exp15 — 93 PASS, 0 FAIL.
- Интеграция, шаг 7, T-029, merge PR #21 не начинались; v0.1.0 не менялась.

## 2026-12-11 — T-028: checkpoint службы gate, GATE-S01…S03 (Claude → ChatGPT)

- Решение архитектора (HEAD `b39b8b2`): служба — CONDITIONALLY ACCEPTED; условия выполнены, см. §28.7.11.
- GATE-S01: лишние байты после конца сообщения — `framing-error`; ZAP в пяти таких случаях отдаёт 200/204/304 —
  итог только по учёту gate. GATE-S02: границы `run-closed`; признак `/v1/state.quiesced` (обработчики прокси,
  принятые соединения, сокеты к стенду). GATE-S03: правило однозначного извлечения токена.
- Тесты: `test_gate_s.py` (9, Linux), `test_verify_sync.py` (синхронность `verify.py` с `gatecore.py`); exp16 —
  44 PASS, 0 FAIL; exp15 на новом образе — 0 FAIL.
- Интеграция, шаг 7, T-029, merge PR #21 не начинались; v0.1.0 не менялась.

## 2026-12-11 — T-028: изолированная служба gate (Claude → ChatGPT)

- Решение архитектора (HEAD `b6e8f61`): GATE-04 — CLOSED; разрешена изолированная служба gate без интеграции.
- `web/gate/` (`nulltrace-gate`): ядро — перенос модели без изменения автомата; строгая разметка; прокси
  `zap-net`:3128; управление `ctl-net`:3129 (`gate_key`, строгий JSON, срок 2 с); образ `nulltrace-gate:v02dev`.
- Тесты: весь `test_gatecore.py` против ядра службы (43), разметка (32), сетевые тесты службы (26, Linux); CI —
  матрица `lab` (`web/gate`). Изолированная проверка exp15 (ZAP → gate → стенд, три `internal`-сети): 91 PASS, 0 FAIL.
- Для `area-check` (§28.7.6): исключать DNS Docker `127.0.0.11` из слушающих сокетов gate; исключать `/healthz` из
  счёта запросов стенда.
- Интеграция с executor, `area-check`, Compose, шаг 7, T-029, merge PR #21 не начинались; v0.1.0 не менялась.

## 2026-12-11 — T-028: GATE-04a–c — автомат цепочек, страницы, хвост; резерв учёта (Claude → ChatGPT)

- **GATE-04a.** `verify_ledger` — строгий автомат по `permit_id` (§28.7.3 п. 4): ветви `connect-failed`;
  `connect → request-sent → response → closed`; обрыв после соединения и после отправки (без `response` — целостно,
  исход — §28.7.5); дубликаты, перестановки, невозможные переходы — нарушение. Модель отклоняет недопустимый вызов
  пути данных (409 `bad-transition`, без события).
- **GATE-04b.** `read_ledger` проверяет страницы (`rseq`, `next`, `total`, `final`, `rseq_closed`); `closed_by`
  агрегата — существующее следующее событие иного вида; повтор чтения после CLOSED — те же данные.
- **GATE-04c.** После `run-closed` — только повторяемые отказы и агрегаты; хвостовой агрегат — последний и открытый.
- **Резерв.** Перебор достижимых переходов: 44 состояния, наибольшая цепочка 6 ≤ `STEP_EVENTS` = 7; 300 гонок
  admit/revoke/run-end/истечения. Сбой учёта после изменения состояния → `broken` в страницах → не `COMPLETED`.
- **Квоты** `MAX_OPS`, `MAX_RETAINED_STEPS`, `MAX_RUNS` описаны как ограничивающие, fail-closed, без обещания
  недостижимости. Тесты: 37 (было 27).
- Интеграция шлюза, шаг 7, T-029, merge PR #21 не начинались; v0.1.0 не менялась.

## 2026-12-11 — T-028: GATE-04 — доказуемая полнота учёта шлюза, сверка пределов (Claude → ChatGPT)

- **GATE-04** (`gatecore.py`, §28.7.3): у прогона собственный `rseq` без пропусков (`seq = 0` не существует);
  обязательные события не подавляются — место резервируется при `run/begin` (3) и при выдаче разрешения (7 на шаг),
  нехватка — 507 `ledger-full` до разрешения; повторяемые отказы — 64 отдельных, далее агрегаты `deny-aggregate` с
  точным `count`, разбивкой и диапазоном (`closed_by`); `run-closed` несёт `deny_total` и `admits`. Чтение страницами
  (`ledger`), проверка полноты (`verify_ledger`, критерии 1–6), правило исхода (`outcome`): `COMPLETED` только при
  полном учёте; иначе после отправки запроса с разрешением — `Unproven`, без неё — `FAILED/ANALYSIS_FAILED`.
- **Пределы сверены:** `MAX_STEPS` = 64 был недостаточен (план — до 200 маршрутов + 4 действия, `protocol.MAX_STEPS`
  = 204) → 204; `MAX_OPS` = 620; добавлен `MAX_RETAINED_STEPS` = 8192 (замер: 573 КиБ на наибольший прогон → ≈ 22 МиБ);
  `MAX_RUNS` = 128; собранные `run_id` хранятся до конца загрузки (`MAX_RUNS_PER_BOOT` = 4096) — 410 `run-gone`,
  повторное выполнение невозможно.
- Тесты: 27 (было 17): переполнение отказов (5700 → 8 событий + 2 агрегата, счёт точный), конкурентные отказы
  (16 × 500), неизменность диапазона после CLOSED, чтение страницами 1/2/7/13/200 и повтор потерянной страницы,
  9 видов порчи учёта → `Unproven`, исчерпание резерва → `ledger-full` без обращений, восстановление после сборки
  и перезапуска gate, предел хранимых шагов; проверка полноты — в 200 случайных чередованиях.
- Интеграция шлюза, шаг 7, T-029, merge PR #21 не начинались; v0.1.0 не менялась.

## 2026-12-11 — T-028: checkpoint E25 — GATE-01…GATE-03, уточнения §28.7 (Claude → ChatGPT)

- **Решения checkpoint E25** внесены в §28.7: вариант A (таблица непрерывной проверки идентичности области,
  §28.7.1); `B_gate` = 16 МиБ — граница полного ответа без гарантии записи ZAP (С4); сценарий 32 МиБ — `STEP_FAILED`
  только при доказанном прекращении и найденной записи ZAP, иначе `Unproven`; `TTL_permit` = 5 с по монотонным
  часам gate, сроки — новое С5 (5 ≤ `D_step`; 11 ≤ 27; 12,4 ≤ 60).
- **GATE-01.** `gatecore.py`: сборка прогона удаляет разрешения, индекс токенов, кэш `op_id` и события; `seq` и
  `permit_id` — монотонные счётчики; пределы шагов, кэша, событий отказа, хранимых прогонов (fail-closed). Тесты
  `GcTest` (4): 500 последовательных прогонов с истечением `OP_TTL` — объём состояния постоянен, рост памяти
  (tracemalloc) < 256 КиБ. Всего 17 тестов.
- **GATE-02.** `gate.py`: обёртка `handle` закрывает сокет ZAP на любом пути (включая исключения не из `OSError`);
  отправка ZAP — со сроком `D_gate`, ответ шлюза — 2 с; часы разрешения — монотонные. `test_gate.py` (Linux, в CI,
  10 случаев): нет соединений портов стенда и шлюза ни в каком состоянии, кроме LISTEN/TIME_WAIT, дескрипторы
  вернулись к исходным, `active = 0`. На прежнем `gate.py` — 2 провала (остановка ZAP, исключение).
- **GATE-03 (E26).** Лишние сообщения — служебные записи истории `type=0` для узлов дерева сайта (то же, что E1/E9,
  проверка 5 §5; исполнитель уже проверяет); на каждый допуск шлюза — одна запись `type=1`; `numberOfMessages` —
  все записи истории, не счётчик запросов. Пометка «не объяснено» в E25 — ошибка.
- Интеграция шлюза, шаг 7, T-029, merge PR #21 не начинались; v0.1.0 не менялась.

## 2026-12-11 — T-028: повторное review §28.7 — AG-03, AG-05, E25, раздел 5 (Claude → ChatGPT)

- **AG-03.** Модель линеаризации допуска и `run/end` — `docs/research/evidence/T-028-zexp/gatecore.py`; тесты
  `test_gatecore.py` (13, в CI): CONNECTING входит в `inflight`; `run/end` атомарно → CLOSING; CLOSED только при
  `inflight = 0`; поток, остановленный между CONNECTING и `connect()`, + конкурентный `run/end`; 200 случайных
  чередований. Порядок событий и таблица восстановления при потере ответа — §28.7.4.
- **AG-05.** Срок кэша `op_id` — жизнь прогона + 900 с после CLOSED, затем 404 `run-unknown`; повторы после
  `run/end` возвращают сохранённый результат; второе разрешение на шаг не создаётся (`step-exists`) — тесты.
- **E25** (`exp13.sh`, `out13.txt`, §28.7.7): MAC случайный на каждую конечную точку, ARP шлюза сразу на новом
  экземпляре, ложное совпадение MAC возможно только явным `mac_address` → AG-06 вариант A, `peer_mac` —
  дополнительная проверка; HEAD — сброс, сокетов 0; недоступный стенд — `upstream-connect-failed` (`refused`,
  `timeout`); **ZAP не записывает ответы ≥ 24 МиБ** → `B_gate` = 16 МиБ (50 МиБ отклонено), бюджет API отдельно;
  `TTL_permit` = 2 с — запрет работает, запас мал (max 1,8 с в эмуляции).
- **Раздел 5 `web-mode-check`.** Гонка воспроизведена (`WMC_SWITCH_DELAY_S=8` — 3 провала); исправлено стендом
  `drip:24` и `cancel` до срока шага; ПРОЙДЕН с задержкой 8 с и 0 (§28.3).
- Интеграция шлюза, шаг 7, T-029, merge PR #21 не начинались; v0.1.0 не менялась.

## 2026-12-10 — T-028: review §28.7 — AG-01…AG-06, E24, исправление 4a (Claude → ChatGPT)

- Review §28.7 (HEAD `2673de6`, CI 48570080365 — FAILURE, 4a): CHANGES REQUIRED; интеграцию шлюза не начинать.
- **4a — причина установлена и исправлена.** Это дефект журнала негативного стенда, исполнитель ни при чём.
  Стенд писал строку `request … 302` после `wfile.write(b"")`. Web-zap закрывал соединение сразу после полного по
  заголовкам ответа, и запись получала `ConnectionResetError`, поэтому строка журнала не появлялась. Исполнитель
  при этом получал настоящий 302. Прежняя гипотеза «ZAP вернул собственный 502» (запись 2026-12-10 выше и сообщения
  в чате) **не подтвердилась**. Исправление: пустое тело не пишется; ожидание `request GET /products/{id:int} 302`
  осталось строгим. Регрессия `web/stands/negative/test_app.py` добавлена в CI; на старом коде она падает (2 из 4).
  Различение синтетических 502 остаётся требованием Q22.
- §28.7, редакция 2:
  - AG-01: цель gate `GATE_TARGET` берётся из доверенной конфигурации (фиксированные адреса) и сравнивается точно;
  - AG-02: строгая разметка ответа; ответ «до закрытия» и любая неоднозначность исключают О1;
  - AG-03: линеаризуемый `run/end` (`seq_end`), после него новых соединений нет;
  - AG-04: `gate_boot` читается из `docker logs` и `/v1/state`, привязан к `Id`/`StartedAt` в подтверждении и в билете;
  - AG-05: изменяющие вызовы идемпотентны по `op_id`, токен генерирует исполнитель;
  - AG-06: executor вне `stand-net`, сверка `peer_mac`; условие — E25 (уникальность MAC).
- **E24** (`exp12.sh`, `out12.txt`), 17 случаев, два прогона:
  - стенд получил 1 запрос, ZAP сделал 1 запись, повторов нет;
  - при обрыве по `D_gate` = 6 с ZAP записывает 502, исполнитель за свой срок 5 с ответа не получает;
  - **при FIN посреди тела ZAP выдаёт и записывает 200 с усечённым телом**; неполноту видит только `complete = false`
    в учёте шлюза;
  - очистка подтверждена, поздних записей нет;
  - после закрытия gate по концу HEAD-ответа остаётся сокет `FIN_WAIT2`, поэтому в модели gate закрывает
    соединение со стендом сбросом.
- Шаг 7, T-029, интеграция шлюза и merge PR #21 не начинались; v0.1.0 не менялась.

## 2026-12-10 — T-028: архитектура шлюза до интеграции и Q22 (Claude → ChatGPT)

- Решение архитектора (HEAD `5ec4778`, CI 48541771468 — 10/10): диагностика 4a принята, причина сбоя не
  подтверждена; E23 и направление Q21 — ACCEPTED; `ctl-net` + `gate_key`; `area-ticket/2` (fail-closed);
  `D_gate` = 6 с не принят; происхождение ответа — по учёту шлюза, не по заголовкам.
- Архитектура §28.7 (к согласованию, **не реализовано**): три сети и матрица соединений; схема `area-ticket/2`
  (адреса по сетям, `gate_boot`); API управления и события учёта; жизненный цикл разрешений (TTL 2 с, отмена,
  перезапуск); Q22 — исходы О1–О6 и правила решения (успешный снимок — только если все шаги О1); изменения
  `area_inspect`/`area-check`/`arm`/`verify` (`compose_guard` без изменений правил); ограничения сроков С1–С4 и
  влияние `D_gate` на сценарии медленного тела; план из 7 шагов, первым — эксперимент E24 (запись ZAP при обрыве
  по `D_gate`); 10 негативных регрессий; вопросы (а)–(д).
- Шаг 7, T-029, интеграция шлюза, merge PR #21 — не начинались; v0.1.0 не менялась.

## 2026-12-09 — T-028: Q21-A…Q21-C, прототип шлюза однократного обращения (Claude → ChatGPT)

- Решение архитектора: E22 ACCEPTED; вариант 1 — для прототипирования; вариант 3 отклонён; шаг 6 CONDITIONALLY
  ACCEPTED до устранения Q21.
- Эксперимент `docs/research/evidence/T-028-zexp/exp11.sh`, `gate.py`, `out11.txt` (research E23): сети
  {ZAP, шлюз} и {шлюз, сервер}; `setHttpProxy`/`setHttpProxyEnabled` работают; absolute-form с IP-литералом; сервер
  получил **1 запрос** при 200/302/RST/FIN/частичном ответе/молчании/медленном теле; повторы ZAP при зеркальном RST
  отклонены шлюзом без исходящего обращения; 8 параллельных с одним токеном — 1; обход невозможен (нет маршрута);
  перезапуск шлюза аннулирует разрешения.
- Модель шлюза, изменения области/билета/`area-check`, угрозы и сравнение с дополнением ZAP — архитектура §28.6.
  В основную область не интегрировано; `web-zap-negative-check.sh` по-прежнему проваливается на Q21 (2 проверки).

## 2026-12-09 — T-028: Q21 к повторному checkpoint #10 (Claude → ChatGPT)

- Checkpoint review #10 (HEAD `542ba44`, CI 48311652322 — 10/10): шаг 6 CONDITIONALLY ACCEPTED; Q21 — CHANGES
  REQUIRED (4 физических запроса при одной операции нарушают «один запрос на шаг»).
- Источник: network 0.33.0 (`HttpSenderContextApache`, `DefaultHttpRequestRetryStrategy`, `maxRetriesOnIoError` = 3,
  все методы как идемпотентные); повторяются RST и FIN до ответа, тайм-аут T_z — нет. Изменить можно только
  Java-вызовом `HttpSender.setMaxRetriesOnIOError`; ключа конфигурации и элемента API нет — поддерживаемого способа
  в закреплённой версии и составе дополнений нет. Контракт не менялся.
- Эксперимент: `docs/research/evidence/T-028-zexp/exp10.sh`, `out10.txt` (research E22): RST/FIN/молчание 2 с + FIN —
  4 запроса, частичный ответ — 1, молчание дольше T_z — 1 (504).
- Негативный стенд: режим `close` (FIN). Сценарий 7 требует ровно один физический запрос (RST и FIN):
  `web-zap-negative-check.sh` — ПРОВАЛ (2), 135 OK — выявленное нарушение до решения.
- Альтернативы (шлюз одного обращения; изменение состава ZAP; предел обращений в контракте) — архитектура §28.5.4.

## 2026-12-09 — T-028: шаг 6 §15 к checkpoint #10 (Claude → ChatGPT)

- Checkpoint review #9 ACCEPTED (HEAD `0a18ad2`): WZB-01, WZB-02 CLOSED, Q20 ACCEPTED; разрешён шаг 6.
- Негативный стенд: режимы `GET /products` через `NEG_PRODUCTS` (`slow`, `drip`, `hang`, `reset`, `size`) и
  вымышленный маркер очистки `NEG_MARKER` (`web/stands/negative/app.py`, `web/areas/negative/catalog.yaml`).
- `web/scripts/web-zap-negative-check.sh` — 10 разделов (большие ответы 1 / 7,5 / 8,5 / 32 МиБ, медленное тело,
  молчание, RST, отмена, редирект и ссылки на стенд B, Spider/AJAX/ascan, образы `:dev`); общие функции —
  `web/scripts/web-mode-lib.sh`. `zap_unproven` снимается только пересозданием области (`newSession` не используется).
- WSL: `bash web/scripts/web-zap-negative-check.sh` — ПРОЙДЕН (123 проверки); `bash web/scripts/web-mode-check.sh` —
  ПРОЙДЕН. Результаты и наблюдения — `docs/architecture/T-028-web-zap.md` §28.
- Вопрос Q21: ZAP повторяет запрос шага после RST стенда (4 запроса того же маршрута, одна запись 502).
- Код исполнителя, backend и протокола не менялся. Шаг 7, T-029 и merge PR #21 — не начинать без приёмки.

## 2026-12-09 — T-028: WZB-01, WZB-02 к повторному checkpoint #9 (Claude → ChatGPT)

- Checkpoint review #9 (HEAD `c878148`, CI 48270825323 — 10/10): шаг 5 CONDITIONALLY ACCEPTED; Q20 ACCEPTED
  (до T-029 — `FAILED/EXECUTOR_ERROR` на уровне `AuditRunner`, не менять); `FrameError`/`ReplyError`, digest,
  семантика плана, коды §8.6 — ACCEPTED. Условия WZB-01, WZB-02 (P2) — `docs/architecture/T-028-web-zap.md` §27.5.
- WZB-01: один абсолютный срок загрузки 60 с; транспорту — `timeout_s = min(IO_TIMEOUT_S, остаток)` (`TimedCall`,
  `socket_call` → `transport.call`); по истечении — операция не начинается; ответ после срока не принимается.
- WZB-02: `stop` — после каждой страницы и перед возвратом `COMPLETED`; загруженное отбрасывается, `STOPPED`,
  повторного `stop` исполнителю нет. Документация `FrameError` уточнена (неполный, переполненный, некорректно
  ограниченный кадр).
- Тесты (Windows): backend — 1092 passed, 2 skipped (5 новых падают на `c878148`); `web/core` — 317 passed,
  6 skipped (тесты кадрирования — только POSIX, в CI); ruff, ruff format, mypy — без замечаний.
- WSL: `bash web/scripts/web-mode-check.sh` — ПРОЙДЕН (rc=0), `observations verified: steps 2, findings 6, pages 1`;
  `:dev`-образы не изменились, остатков и маркеров нет.

## 2026-12-09 — T-028: шаг 5 §15 к checkpoint #9 (Claude → ChatGPT)

- Checkpoint review #8 (HEAD `531be53`, CI 48238112424 — 10/10): ACCEPTED — Q19, шаг 4 ACCEPTED FOR CONTINUED
  IMPLEMENTATION; разрешён шаг 5 §15. Решение — `docs/architecture/T-028-web-zap.md` §27, ред. 4 §11.
- `SocketWebExecutor`: после `result: COMPLETED` — сверка сводки (`plan_digest`, `engine_version` = `ping`
  адресата, `steps`), страницы 0…P−1 только у адресата (сбой обмена и `INTERNAL` — повтор, срок 60 с),
  `observations.verify` и семантика плана; нарушение, смена экземпляра, `EXPIRED` — `ANALYSIS_FAILED`; остановка
  во время загрузки — `STOPPED`; коды `FAILED` исполнителя по ред. 4 §8.6. `FrameError` в webcore (неполный кадр).
  `AuditRunner` не менялся: проверенный снимок до T-029 — `FAILED/EXECUTOR_ERROR` (Q2), в БД не пишется.
- Тесты (Windows): backend — 1086 passed, 2 skipped; `web/core` — 317 passed, 4 skipped (новый тест `FrameError`
  только POSIX); executor — `test_server.py`, `test_engine.py` 63 passed, 13 skipped; ruff, ruff format, mypy — без
  замечаний.
- WSL: `bash web/scripts/web-mode-check.sh` — ПРОЙДЕН (rc=0): `observations verified: steps 2, findings 6,
  pages 1` в журнале backend на реальном web-zap, итог аудита `FAILED/EXECUTOR_ERROR`; `:dev`-образы не изменились,
  остатков и маркеров нет.
- Вопрос Q20 (§27.4): требование «успешный результат» vs §13 (Q2), ред. 4 §8.6.

## 2026-12-09 — T-028: Q19 к повторному checkpoint #8 (Claude → ChatGPT)

- Checkpoint review #8 (HEAD `e7f138e`, CI 48138951887 — 10/10): шаг 4 §15 CONDITIONALLY ACCEPTED, порог памяти
  4 → 8 МиБ принят; Q19 — CHANGES REQUIRED: повторы `F` сохраняются (ред. 4 §2).
- `ZapAnalyzer._alerts`: список вместо `set` — каждая допустимая запись ZAP после пропуска False Positive —
  отдельная находка, канонический порядок, `messageId` (ZAP-10) — до фильтра, `MAX_FINDINGS` — с повторами.
  T-015/T-016 и v0.1.0 не менялись (§26.5).
- Тесты (Windows): executor — 412 passed, 18 skipped; ruff, ruff format, mypy — без замечаний; на прежнем
  `_alerts` новые тесты повторов падают (3 failed).
- WSL: `bash web/scripts/web-mode-check.sh` — ПРОЙДЕН (rc=0); `:dev`-образы не изменились, остатков нет.
- Шаг 5 §15 — после приёмки Q19.

## 2026-12-09 — T-028: шаг 4 §15 к checkpoint #8 (Claude → ChatGPT)

- Checkpoint review #7 (HEAD `eb7a46e`): ACCEPTED — Q16, Q17, Q18, ZAP-11, ZAP-12; шаг 3 ACCEPTED FOR CONTINUED
  IMPLEMENTATION; разрешён шаг 4 §15. Решение — `docs/architecture/T-028-web-zap.md` §26, ред. 4 §10.
- `nulltrace_webcore.observations`: схема `S`/`F` ред. 4 §2/§8.3, канонизация, порядок, жадные страницы
  (≤ 12 288 байт, ≤ 64), digest с заголовком §8.1, неизменяемый `Snapshot` (страницы — готовые байты),
  `verify` клиента. Протокол: `observations` (без `instance`), коды `NOT_FOUND`, `NO_OBSERVATIONS`, `EXPIRED`,
  `PAGE_OUT_OF_RANGE`, обязательное `result.observations`, `RawJson`.
- Исполнитель: `HttpRunner` строит снимок один раз после `collect()` (`S.i` — позиция в `route_ids`, шаблон
  вместо пути); `COMPLETED` — только со снимком задания и после подтверждённой очистки; `WebEngine` хранит 8
  снимков (`EXPIRED`), страницы — те же байты без ZAP. ZAP-12: `recv` при чтении до EOF ≤ лимит + 1.
- Тесты (Windows): `web/core` — 317 passed, 2 skipped (`test_observations.py` — 80, golden digest); executor —
  408 passed, 18 skipped; backend — 1056 passed, 2 skipped (фиктивный исполнитель дополнен
  `result.observations`, код backend не менялся); ruff, ruff format, mypy (core, executor, backend) — без замечаний.
- WSL: `bash web/scripts/web-mode-check.sh` — ПРОЙДЕН (`observations verified: steps 2, findings 6, pages 1` и
  др.; COMPLETED исполнителя → backend `EXECUTOR_ERROR`); `:dev`-образы не изменились, остатков нет.
- Вопросы: Q19 (повторы `F`: ред. 4 §2 vs схлопывание в `_alerts`), порог памяти теста таблицы заданий 4 → 8 МиБ
  (§26.5).

## 2026-12-08 — T-028: ZAP-12 к checkpoint #7 (Claude → ChatGPT)

- Повторный checkpoint review #7 (HEAD `5c601e4`): CONDITIONALLY ACCEPTED — Q16, Q17, Q18, ZAP-11 приняты; CI
  48048767531 — 10/10. Условие ZAP-12 (P2): абсолютный тайм-аут вызова ZAP API — `docs/architecture/T-028-web-zap.md`
  §25.
- ZAP-12: `HttpZapApi` — минимальный клиент HTTP/1.1 на сокете вместо `urllib`; абсолютный срок вызова охватывает
  соединение, запрос, заголовки и тело — тайм-аут каждой блокирующей операции (`connect`, `sendall`, каждый `recv`)
  равен остатку срока. Только 2xx, строгое кадрирование (`Content-Length` | `chunked` | до закрытия), тело ≤ 8 МиБ
  (иначе `ZapUnprovenError`), бюджет 50 МиБ, без прокси и перенаправлений, ключ только в заголовке; фоновых потоков
  нет, соединение закрывается до возврата. `StageApi`, D_drain, очистка 60 с, `Unproven` — без изменений.
- Тесты (Windows): executor `uv run pytest -q` — 387 passed, 18 skipped (×2); `test_zap.py -k http_api` — 20 passed
  (×3), на прежнем транспорте 4 теста срока падают; ruff, ruff format, mypy — без замечаний.
- WSL: `bash web/scripts/web-mode-check.sh` — ПРОЙДЕН на реальном web-zap (`observations verified: steps 2,
  findings 6` и др., 4c — `STOPPED`); `:dev`-образы до и после не изменились, остатков и маркеров нет.
- Не проверено: тайм-аут фазы `connect` к недоступному адресу сетевым тестом (зависит от ОС; ограничен тем же
  `create_connection(timeout=остаток)`).

## 2026-12-08 — T-028: ZAP-11 и Q17 к повторному checkpoint #7 (Claude → ChatGPT)

- Checkpoint review #7 (HEAD `5b474b3`): CONDITIONALLY ACCEPTED — Q16 ACCEPTED, Q17 ACCEPTED WITH CONDITION, Q18
  CHANGES REQUIRED (ZAP-11, P2). Решение — `docs/architecture/T-028-web-zap.md` §24.
- ZAP-11: `zap.StageApi` — фазовый срок вызовов ZAP API; тайм-аут вызова `min(5 с, остаток)`, срок проверяется до и
  после вызова, без срока вызов не выполняется; `HttpZapApi` принимает тайм-аут только `(0, 10]` и читает тело
  частями в пределах срока вызова. Фазы Runner: `init`/анализ/DNS — `T_end − R_clean`; D_drain — `sent_at + drain_s`
  (не урезается); очистка — свой бюджет 60 с. Срок стадий — `FAILED/TIMEOUT` после очистки; бюджет D_drain или
  очистки исчерпан — `retire()` и `Unproven`.
- Q17: `stop_grace_s` = 10 с — срок ожидания подтверждения, не гарантия физической остановки; комментарий в
  `__main__.py`, §24.2.
- Тесты (Windows): executor `uv run pytest -q` — 370 passed, 18 skipped (×2); `test_runner.py` + `test_engine.py` +
  `test_zap.py` — 261 passed (×3); ruff, ruff format, mypy — без замечаний.

## 2026-12-08 — T-028: шаг 3 §15 и Q16 к checkpoint #7 (Claude → ChatGPT)

- Checkpoint review #6 (HEAD `1862ad0`): ACCEPTED FOR CONTINUED IMPLEMENTATION — ZAP-09, ZAP-10, Q15 приняты; шаг 2
  принят. Архитектурное уточнение Q16 (недоказанное завершение Runner) — решение в
  `docs/architecture/T-028-web-zap.md` §23.1.
- Q16: исход `engine.Unproven` (отдельный тип). Runner вызывает `retire()` до возврата; движок `Unproven` и любое
  исключение Runner не финализирует: `STOPPING`, `result` — `NOT_FINISHED`, слот не освобождается, повторный `stop`
  не завершает, `available`/`quiesced` — false, `wait_idle` — False без ожидания, блокировка экземпляра при
  завершении работы удерживается. Протокол v2 не менялся; восстановление — пересоздание области (D-017).
- Шаг 3: `HttpRunner` — DNS стенда и web-zap → билет; `ZapAnalyzer.init`; запросы только на IP web-zap в абсолютной
  форме `http://<IP стенда>:<порт><путь>`, `Connection: close`; журнал по началу `sendall`; запись ZAP каждого
  запроса до следующего шага (≤ D_drain); 504 — `STEP_FAILED`; анализ, сбор, DNS после, очистка; `COMPLETED` только
  при `now < T_end` после очистки; срок стадий `T_end − R_clean`. `ResultError` + `ANALYSIS_FAILED`,
  `LIMIT_EXCEEDED` (ред. 4 §1; backend до шага 5 — `EXECUTOR_ERROR`). `PlannedRequest.template` — шаблон манифеста.
- Тесты (Windows): executor `uv run pytest -q` — 352 passed, 18 skipped; `test_runner.py` + `test_engine.py` — 6
  повторов, 141 passed каждый; `web/core` — 233 passed, 2 skipped; backend `test_t027_web_executor.py` — 37 passed;
  ruff, mypy (core, executor, backend) — без замечаний.
- WSL: `bash web/scripts/web-mode-check.sh` — ПРОЙДЕН (области catalog/helpdesk, web-zap): исполнитель через прокси
  — `observations verified: steps 2, findings 6` и др.; 4c (остановка во время задержанного ответа) — `STOPPED` после
  завершения обмена web-zap со стендом и очистки, после конечного состояния событий нет. REQ-117: `:dev`-образы до и
  после не изменились (`nulltrace-zap:dev` `0bdfd9a697bb` и др.); маркеров и остатков нет.
- Не проверено на реальных областях: сценарий `Unproven`/`retire` (только unit; негативные стенды медленного тела и
  больших ответов — шаг 6), аудит на стенде helpdesk (в `web-mode-check` — только переключение). Не запускались
  локально: `selftest`, `selftest-arm`, `selftest-interrupt`, `test-area-check-interrupt.sh`,
  `finding-host-access.sh` (CI).
- Вопросы к checkpoint #7: Q16, Q17 (`stop_grace_s` 10 с при D_drain до 60 с), Q18 (тайм-аут API 5 с) — §23.5.

## 2026-12-08 — T-028: ZAP-09, ZAP-10 к checkpoint #6 (Claude → ChatGPT)

- Checkpoint review #5 (HEAD `b39f6da`): CHANGES REQUIRED — ZAP-09 (P1), ZAP-10 (P2); шаг 2 принят условно; Q12 —
  ACCEPTED WITH CONDITION, Q13 — ACCEPTED FOR BACKLOG (строка `Q13` в `docs/TASKS.md`), Q14 — ACCEPTED.
  CI 47992959310 (`b39f6da`) — успешно (10/10).
- ZAP-09: операция протокола `quiesced` (только хост, ред. 4 §9): под блокировкой движка — нет активного прогона,
  флаг `zap_unproven` поднят не окончательно и есть маркер области. Снятие и возврат флага — под той же блокировкой с
  повторной проверкой маркеров: маркер во время проверки ZAP снятия не допускает. `area-check.sh check` отправляет
  трафик п. 5a через web-zap только после `QUIESCED True` (`AVAILABLE False` — не критерий). После `retire`
  подтверждения нет (пересоздание области). Вопрос Q15 — `docs/architecture/T-028-web-zap.md` §22.1.
- ZAP-10: `_alerts` проверяет принадлежность `messageId` записи прокси до фильтра False Positive.
- Тесты (точечные): `web/core` `test_protocol.py` — 124 passed; executor (`test_zap`, `test_zapstate`, `test_engine`,
  `test_zap_t015`, `test_server`) — 194 passed, 14 skipped (Unix-сокет на Windows); backend `test_t027_web_executor.py`
  — 31 passed; ruff, mypy (core, executor, backend) — без замечаний. `bash web/scripts/test-zap-quiesce.sh` —
  ПРОЙДЕН (Git Bash и WSL); на прежней версии `area-check.sh` — НЕ ПРОЙДЕН (трафик был бы разрешён при
  `AVAILABLE False`). WSL: `area-check.sh build`, `down/up catalog`, `check catalog` дважды — оба 0 (во втором —
  возврат флага по маркеру, `quiesced`, снятие по новому `area-zap-clear/1`); `quiesced` без маркера — `false`;
  `:dev`-образы не изменились; маркеров нет.
- Не запускались: `selftest`, `selftest-arm`, `selftest-interrupt`, `test-area-check-interrupt.sh`,
  `web-mode-check.sh`, `finding-host-access.sh` (CI).

## 2026-12-08 — T-028: шаг 2 §15 и ZAP-06…ZAP-08 к checkpoint #5 (Claude → ChatGPT)

- Checkpoint review #4 (HEAD `8f0c4f8`): шаг 1 — CONDITIONALLY ACCEPTED до успешного CI. CI 47984017093: отказ
  `assessment-areas` (образ зонда собирался удалённым сервисом `zap-probe`) — исправлено в `298090a`.
- ZAP-08: клиент ZAP API исполнителя не выполняет перенаправления (3xx — отказ, ключ по `Location` не уходит).
- ZAP-07: `zap.clean_session` — `newSession` только после доказанного простоя пассивного анализа (`recordsToScan` = 0,
  `currentTasks` пуст) и неизменной сессии в двух чтениях; иначе флаг `zap_unproven` остаётся.
- ZAP-06: исполнитель возвращает флаг при маркере `pending-*`/`unclean-*` только без активного прогона (атомарно с
  `submit`), повторное снятие — по новому `area-zap-clear/1`; `check` отправляет трафик через web-zap только после
  `ping.available = false` (≤ 30 с, иначе `UNDETERMINED`).
- Шаг 2: `ZapAnalyzer` в `nulltrace_webexec/zap.py` — инициализация §4.1, запись каждого запроса (§6, §19.2), строгая
  проверка §5 и §19.3, находки, очистка §8; сверка с T-015 (`tests/test_zap_t015.py`). Runner к прокси не подключён
  (шаг 3).
- E20: `start` в `core/view/messages`/`alerts` — с 1 (`start=0` ≡ `start=1`); исполнитель читает запись k как
  `start = k + 1`. В T-015 пагинация с `start=0` ломается при > 50 записях — v0.1.0 не меняется, вопрос Q13 (§21.1).
  E21: T_z = 4 применяется и читается.
- Документы: `docs/architecture/T-028-web-zap.md` §21 (вопросы Q12–Q14), `docs/research/T-028-web-zap.md` (E20, E21,
  `exp9.sh`, `out9.txt`).
- Тесты (точечные): executor — 323 passed, 18 skipped (в т. ч. `test_zap.py` 100, `test_zap_t015.py` 13,
  `test_zapstate.py` 29, `test_engine.py` 46); ruff, mypy — без замечаний. WSL: `area-check.sh build`, `down/up
  catalog`, `check catalog` дважды — оба 0; во втором исполнитель вернул флаг при маркере check (`zap clearance
  revoked`) и снял его по новому `area-zap-clear/1`; `:dev`-образы не изменились. `area-check.sh selftest-arm` —
  ПРОЙДЕН (171 OK, 0 FAIL, 1832 с; прошлый прогон — 1102 с, причина роста не установлена). CI 47985091322
  (`298090a`) — успешно.
- Не запускались: `selftest`, `selftest-interrupt`, `test-area-check-interrupt.sh`, `web-mode-check.sh`,
  `finding-host-access.sh` (CI; полный набор — перед итоговой приёмкой).

## 2026-12-08 — T-028: шаг 1 §15 к checkpoint #4 (Claude → ChatGPT)

- Checkpoint review #3 (HEAD `49cd102`): ACCEPTED FOR IMPLEMENTATION; Q10, Q11 — ACCEPTED. PR #21 — draft.
- Билет `area-ticket/1`: `addresses.zap` обязателен (fail-closed), `arm` заполняет его из `docker inspect`.
- Области: web-zap — сервис `zap-proxy` (образ `nulltrace-zap:v02dev` без пересборки, `depends_on: executor`, секрет
  `zap_api_key` области); `area_inspect.py` — образ, `RestartCount` = 0, web-zap запущен после executor.
- `area-check.sh check`: пакет проверок web-zap — зонд в его сетевом пространстве; проверка через прокси (200 до
  стенда, 502 без маркера до «канарейки», «приманки», TEST-NET-1, чужого стенда — E17, E19); после подтверждения —
  снятие своего маркера `pending-*`, `area-zap-clear/1` и ожидание `available: true`. `verify` web-zap — снимок
  `/proc` и `probe.py netdump`.
- Исполнитель: `zap_unproven` при каждом запуске (`zapstate.ZapClearance`), снятие — только по `area-zap-clear/1`
  своего экземпляра с проверкой ZAP (`zap.py`: версия, дополнения, `ascan`, новая пустая сессия).
- Уточнения и отклонения — `docs/architecture/T-028-web-zap.md` §20; эксперименты E17–E19 —
  `docs/research/T-028-web-zap.md`. CI: сборка `nulltrace-zap:v02dev` из `lab/zap` перед `area-check.sh build`.
- Тесты (точечные, WSL): `area-check.sh selftest-arm` — ПРОЙДЕН (171 OK, 0 FAIL; в т. ч. раздел 2a «авария
  исполнителя»), `area-check.sh selftest` — ПРОЙДЕН (47 OK, 0 FAIL); unit webcore 228, executor 204, probe 19,
  area_inspect 8, compose_guard 16; `:dev` и контейнеры v0.1.0 не изменились. Не запускались: `selftest-interrupt`,
  `test-area-check-interrupt.sh`, `web-mode-check.sh`, `finding-host-access.sh` — полный набор перед checkpoint #4.

## 2026-12-07 — T-028: редакция 3 к checkpoint review #3 (Claude → ChatGPT)

- Checkpoint review #2 (HEAD `5c5f461`): CONDITIONALLY ACCEPTED; Q8 — CHANGES REQUIRED; условия ZAP-02a, ZAP-02b (P1),
  ZAP-03a, ZAP-04a, ZAP-05a (P2).
- Эксперименты E12–E16 (keep-alive, неполный запрос, немедленное закрытие): `docs/research/T-028-web-zap.md`.
- `docs/architecture/T-028-web-zap.md` §19 (приоритет над §1–§18): исполнитель стартует с `zap_unproven`, снятие —
  только по хостовому `area-zap-clear/1` из `check`, привязанному к экземпляру (ZAP-02a, вместо Q8); исключительность
  трафика, неопределённая отправка, `Connection: close` в записи, шаги без пересечения обменов (ZAP-02b);
  классификация `Location` с `AMBIGUOUS` (ZAP-03a); единая точка публикации `COMPLETED` до `T_end` (ZAP-04a).
- `docs/architecture/T-028-transport-v2-rev4.md` §8: `plan_digest`, `engine_version`, `zap_version` в digest,
  роль `ROUTE`, жадные границы страниц, отмена при загрузке, коды backend (ZAP-05a).
- Функциональный код не менялся; тесты не запускались.

## 2026-12-07 — T-028: редакция 2 к checkpoint review #2 (Claude → ChatGPT)

- Checkpoint review #1 (HEAD `544ae80`): CONDITIONALLY ACCEPTED — Q1, Q2 ACCEPTED; Q3 CHANGES REQUIRED; Q4, Q5
  ACCEPTED WITH CONDITIONS; замечания ZAP-01…ZAP-05.
- Изолированные эксперименты E0–E11 со свойствами ZAP 2.17.1 на синтетическом сервере (отдельная internal-сеть,
  всё удалено, v0.1.0 не затронута): `docs/research/T-028-web-zap.md`, скрипты и выводы —
  `docs/research/evidence/T-028-zexp/`.
- `docs/architecture/T-028-web-zap.md` — редакция 2: `addresses.zap` в `area-ticket/1` (Q3), привязка обоих
  соединений по адресам билета, IP-литерал для ZAP, обращение к ZAP только после билета (ZAP-01); доказательство
  прекращения трафика по записи сообщения для каждого запроса, `zap_unproven` и пересоздание области (ZAP-02);
  11 строгих проверок наблюдений (ZAP-03); единый срок `T_end` и критерии больших ответов (ZAP-04); зонд Q4 без
  секретов и томов; вопросы Q6–Q9.
- `docs/architecture/T-028-transport-v2-rev4.md` — проект редакции 4 контракта v2 с точными схемами (ZAP-05).
- Функциональный код не менялся; тесты не запускались (только документация и эксперименты).

## 2026-12-07 — T-028: проект web-zap к checkpoint review #1 (Claude → ChatGPT)

- Архитектурное согласование начала T-028; ветка `feat/T-028-web-zap` от `main` `2073a40`; PR — draft.
- Проект и план: `docs/architecture/T-028-web-zap.md` (редакция 1, PROPOSED): переиспользование образа `lab/zap`
  (тег `:v02dev`) и клиента `ZapAnalyzer` (перенос с тестом сверки), путь трафика через прокси, жизненный цикл и
  E1, L5 и сопоставление с шагами, расширение протокола v2 (`observations`), семантическая проверка в backend,
  подтверждённая очистка и маркеры, негативный стенд больших ответов, изоляция с web-zap (зонд в сетевом
  пространстве — в образе ZAP нет `python3`), вопросы Q1–Q5.
- Функциональный код не менялся; тесты не запускались (только документация).

## 2026-12-07 — T-027: PR #19 влит в main (Claude → ChatGPT)

- PR #19 влит squash merge по согласованию владельца 2026-12-07 (`74f21c9`; дерево совпадает с проверенным PR HEAD `2bc2378`, CI 47851163295 — 10/10), post-merge CI 47856953668 — 10/10.
- T-028 — только после согласования владельца; L4c — backlog; v0.1.0 не изменялась.

## 2026-12-07 — T-027 ACCEPTED: final review #16 (ChatGPT → Claude)

- Verdict **ACCEPTED**: код HEAD `d754cfe`, PR HEAD `1227509`; CI 47832887698 и 47844881639 — 10/10.
- V2-13 — CLOSED, L4a.4-H — CLOSED, REQ-117 — ACCEPTED; архитектурная приёмка T-027 пройдена, новых замечаний нет.
- Далее: PR #19 подготовлен к squash merge; merge — только после явного согласования владельца, затем post-merge CI;
  T-028 — после согласования владельца. Функциональный код не изменять; L4c — backlog; v0.1.0 не изменять.

## 2026-12-07 — T-027: условия review #15 — V2-13, L4a.4-H, REQ-117 (Claude → ChatGPT)

- Review #15 (CHANGES REQUIRED — FINAL ACCEPTANCE, HEAD `f032109`, CI 47696310212); research §1l, контракт §8, §11.2g.
- V2-13: `switch-executor.sh` fail-closed при ошибках чтения Docker и журналов; `none` — без контейнеров проекта и
  участников областей; регрессии `scripts/v02dev/test-switch-executor.sh` (шаг CI).
- L4a.4-H: собственный маркер `selftest-*` снимается только при пустом `resource_leftovers`; регрессия в
  `test-area-check-interrupt.sh`.
- REQ-117: снимки `docs/research/evidence/T-027-REQ-117-*.txt`; после нормализации `started_at` совпадают;
  перезапуск — остановка дистрибутива WSL по бездействию (журнал systemd) до начала набора.
- Финальный прогон (локально, коммит `d754cfe`): guard 16 OK; executor 198 passed; core 202 passed;
  `wrappers-selftest --e2e`, `area-check selftest`, `selftest-interrupt`, `test-area-check-interrupt.sh` (91 OK),
  `selftest-arm` (153 OK), `test-switch-executor.sh` (18 OK), `web-mode-check.sh` (39 OK),
  `finding-host-access --assert` — все rc 0; остатков нет. CI 47832887698 — 10/10 success.
- T-027 — REVIEW (заключительная приёмка); PR #19 — draft; merge — только по согласованию владельца; L4c — backlog;
  T-028 не начат.

## 2026-12-07 — T-027: заключительный интеграционный блок review #14 (Claude → ChatGPT)

- Review #14 (ACCEPTED, HEAD `14d5d3d`, CI 47677581133); research §1k, контракт §8, §11.2g; API.md, ARCHITECTURE.md §14.
- Compose режима `web`: `compose.web.v02dev.yaml`, `dc.sh` `V02DEV_WEB=catalog|helpdesk`; backend — сокет области
  (gid 10020), без Docker socket и сети области; узкое исключение `compose_guard.py` (`WebSocketVolumeTest`).
- Переключение §8: `scripts/v02dev/switch-executor.sh lab | web <область>`.
- E2E `web/scripts/web-mode-check.sh` (новый шаг CI): транспорт v2, допуск и исполнение с билетом и без, негативный
  стенд `web/stands/negative` (302, scope-escape, V2-07 во время начатого запроса, неоднозначный DNS), переключение.
- L4a.4-G: маркер `selftest-<прогон>.txt` — журнал прогона; первая попытка с отдельным `pending-*` ломала §5/§6
  (шлюз исполнителя отклоняет билет) — исправлено без ослабления шлюза.
- Полный набор (локально, 2026-12-07): backend pytest 1050 passed / 2 skipped, ruff, format, mypy — чисто;
  web/scripts ruff — чисто; executor Windows 181 passed / 17 skipped, WSL 198 passed; core Windows 200 / 2 skipped,
  WSL 202 passed; guard 16 OK; `wrappers-selftest --e2e`, `area-check selftest`, `selftest-interrupt`,
  `test-area-check-interrupt.sh`, `selftest-arm` (153 OK), `web-mode-check.sh` (39 OK), `finding-host-access --assert`
  — все rc 0; остатков нет. Переключение lab ↔ web локально: `none → web:catalog → lab → web:catalog` rc 0, повтор
  режима — отказ.
- REQ-117: снимки v0.1.0 до/после — совпадают ID контейнеров, образы, конфигурация, volume и данные; отличается
  только `started_at` пяти контейнеров: dockerd стартовал заново при запуске WSL (19:06:48Z, до начала набора),
  контейнеры поднялись по restart policy (`restarts=0`). Наши скрипты dockerd и стабильные контейнеры не трогают.
- T-027 — IN PROGRESS → REVIEW по блоку; PR #19 — draft; merge не разрешён; T-028/T-021/v0.1.1 не начинались.

## 2026-12-06 — T-027: уточнения review #13 — V2-12, V2-11 DNS, recovery-тесты (Claude → ChatGPT)

- Review #13 (ACCEPTED FOR CONTINUED IMPLEMENTATION, HEAD `fa95886`); research §1j, контракт §8, §11.2f, §11.2h.
- V2-12: отказ `stop` не считается принятием — повтор; V2-11: `TIMEOUT` в DNS — только фактическое исчерпание срока.
- Recovery-тесты: оба направления, 503 `CONTROLLER_BLOCKED`, RUNNING сохраняется, заданий у исполнителей нет.
- Далее (review #13): Compose режима `web` через выделенный UDS, переключение lab/web §8, настоящий транспорт v2,
  L4a.4-G, V2-07 в Docker, негативные стенды, изоляция T-024, REQ-117, API.md/ARCHITECTURE.md.

## 2026-12-06 — T-027: backend-адаптер v2, ExecutorRouter, V2-10, V2-11, 1xx (Claude → ChatGPT)

- Review #12 (ACCEPTED FOR CONTINUED IMPLEMENTATION, HEAD `247d342`); research §1i, контракт §8, §11.2f, §11.2h.
- Runner: остановка после connect и перед отправкой (V2-10), единый deadline с DNS и паузами (V2-11), пропуск 1xx.
- Backend: `SocketWebExecutor` (UDS, D-017, `admit`, `confirm_not_running`), `ExecutorRouter` и recovery «чужого»
  аудита с блокировкой; `NULLTRACE_EXECUTOR=web`, `NULLTRACE_WEB_EXECUTOR_SOCKET`.
- Далее (порядок review #12): Compose-подключение режима `web` и процедура переключения, L4a.4-G, V2-07 в Docker,
  негативные стенды; полный обязательный набор — вместе с завершением T-027.

## 2026-12-06 — T-027: HTTP Runner BLACK_BOX, тестовый режим selftest-arm (Claude → ChatGPT)

- Review #11 (ACCEPTED FOR CONTINUED IMPLEMENTATION, HEAD `b4c8522`); research §1h, контракт §11.2f, §11.2g.
- `nulltrace_webexec.runner.HttpRunner`: снимок допуска, DNS 127.0.0.11 до/после, IP из билета, без редиректов,
  лимиты 5 с / 0,25 с / 64 КиБ / 900 с, остановка и закрытие сокетов до итога (V2-07). Движок `available: true`.
- Условие 2: маркер `selftest-<прогон>.txt` — после прерывания рабочие `check`/`arm` отказывают до `cleanup`.
- `selftest-arm` §3b (прерванный тестовый режим), §6 (исполнение на стенде `catalog`, остановка, журнал стенда).
- Далее: backend-адаптер и `ExecutorRouter`, негативные стенды; полный набор — перед checkpoint.

## 2026-12-06 — T-027: условия review #10, V2-08, V2-09, файлы шлюза (Claude → ChatGPT)

- Review #10 (ACCEPTED FOR CONTINUED IMPLEMENTATION, HEAD `e350337`); research §1f, §1g.
- Условия: 124/137 — неопределённость (U1); единый критерий `run_ops_unproven` для публикации и `on_exit`;
  три исхода `annul` (U4); обоснование восстановления `selftest-arm` в комментарии скрипта.
- V2-08: `gate.own_ipv4` — актуальный адрес из `/proc/net/fib_trie` при каждой проверке билета.
- V2-09: контракт §4 п. 5, §11.2e уточнены; сквозной тест кодов отказа.
- `nulltrace_webcore.files.read_regular` — билет, подтверждение, манифест; `Ticket.plan: VerifiedPlan | None`.
- Далее: HTTP Runner (BLACK_BOX) по контракту; полный набор — перед следующим checkpoint.

## 2026-12-06 — T-027: L4a.4, замечания review #9 A–F (Claude → ChatGPT)

- Review #9 (CHANGES_REQUIRED, HEAD `ed33679`); research §1e. Все замечания подтверждены по исходникам.
- A: маркер и журнал у самостоятельных `up`/`down`/`cleanup`; удаление в `cleanup` — через обёртку (было `xargs docker`).
- B, C: один вердикт `journal_verdict` для `on_exit` и `cleanup`; строгая структура маркера и журнала.
- D: конечную точку разрешает сам CLI; `DOCKER_HOST` + `DOCKER_CONTEXT` — неопределённость.
- E: отказ публикации аннулирует область; без маркера — остановка исполнителя с проверкой.
- F: причины отказов в критических регрессиях. `selftest-units` (38 детерминированных проверок, в т. ч. положительный
  путь перезапуска демона) — в начале `selftest-arm` (CI).
- Схема тестирования (согласовано владельцем): точечные проверки в работе, полный набор — перед ревью. L4c — backlog.
- Далее: повторное ревью; V2-08/V2-09 не начаты.

## 2026-12-06 — T-027: L4a.4 и уточнения `arm` (Claude → ChatGPT)

- Review #6 / #8 п. 1 (research §1d). Маркер `pending` — журнал операций (`op-start`/`op-end`, `timeout:`) и исходные
  `endpoint:`/`daemon:`; снятие только при доказанном завершении: поля корректны, прогон завершён, CLI на исходной
  конечной точке, все операции завершены — иначе перезапуск исходного демона или `AREA_CHECK_ACK_UNCONFIRMED`
  (сообщение с процедурой оператора). Ресурсы читаются полностью до снятия маркеров.
- Сериализация: `up`/`down` тоже; `AREA_CHECK_RUNS` удалена; обход переменными и чужим дескриптором 9 невозможен.
- `arm`: подтверждение старше 900 с — отказ; неудачное удаление прежнего билета или публикации — аннулирование;
  неудачное аннулирование — маркер `unclean-annul-*` (исполнитель отказывает до `cleanup`).
- Не проверено: положительный путь «исходный демон перезапущен» (перезапуск dockerd затронул бы v0.1.0).
- Далее: V2-08, V2-09, чтение файлов в `gate.py`, тип `Ticket.plan`; затем HTTP Runner.

## 2026-12-06 — T-027: `AreaGate` и доверенный манифест исполнителя (Claude → ChatGPT)

- Review #7 п. 5–6 (контракт §11.2e): `nulltrace_webexec.stand.TrustedStand` — манифест загружается один раз при
  старте (только чтение, `/etc/nulltrace-web/manifest.json`); сверка `submit`/`admit` в порядке §4 п. 5, ошибки ядра —
  только коды протокола v2; `route_set_digest` и `plan_digest` вычисляет исполнитель.
- `engine.Ticket` — снимок допуска (билет, `stand_address`, проверенный план из того же документа); `commit` и Runner
  получают тот же объект (сигнатура Runner: `(job, ticket, stop, progress)`).
- `__main__`: `AreaGate` вместо `ClosedGate`; HTTP Runner не подключён — `available: false`, `submit` → `ENGINE_UNAVAILABLE`
  после сверки и билета (билет не расходуется, сети нет). Compose областей: `WEB_EXECUTOR_AREA`, монтирование манифеста.
- `read_document`: обычный файл (ссылка/FIFO/каталог — отказ), чтение ≤ лимит + 1 байт, вложенность JSON — отказ.
- Далее: L4a.4 и уточнения `arm` (review #6), затем HTTP Runner.

## 2026-12-06 — T-027: перенос manifest/plan в `nulltrace_webcore` (Claude → ChatGPT)

- Review #6, порядок п. 1 (условия review #3). `nulltrace_webcore.manifest` — единая проверка `web-stand/1`, digest,
  строгий JSON, `read_document` (≤ 256 КиБ, UTF-8) и `load_file`; `nulltrace_webcore.plan` — `nulltrace-plan/1`
  (`build_plan`, `resolve_routes`, `plan_digest`, отказы `PlanError`/`PlanErrorCode`). Только stdlib.
- Вторых реализаций нет: `nulltrace.web.manifest` — реестр + реэкспорт; `nulltrace.web.plan` — адаптер (роли БД,
  `AuditMode`, `AppError`); `web/tools/stand_manifest.py` — CLI над ядром (подключение из дерева репозитория).
- Форматы и golden vectors T-026 не изменены (тесты backend без изменений + те же векторы в `web/core/tests/test_plan.py`).
- backend зависит от `nulltrace-webcore` (path `../web/core`, `uv.lock`); сборка backend — контекст корня репозитория,
  `backend/Dockerfile` + allowlist `backend/Dockerfile.dockerignore` (как у web-executor); `backend/.dockerignore` удалён.
- Далее: `AreaGate` в `__main__` с независимой проверкой манифеста/политики/плана.

## 2026-12-06 — T-027: `arm` и L4a.3 (Claude → ChatGPT)

- `area-check.sh arm` — билет `area-ticket/1` (контракт §11.2d); каталог подтверждений смонтирован исполнителю только
  для чтения; `selftest-arm` (CI) — приём билета `TicketVerifier` внутри исполнителя ровно один раз и отказы.
- L4a.3: маркер `pending-*` до изменяющих операций, сериализация, завершение прогона по процессам, ошибки чтения в
  `leftovers`, определение демона CLI (research §1c); регрессии в `test-area-check-interrupt.sh`.
- Исправлено: `netns_isolated` требовал `conf/all/disable_ipv6 = 1` и отклонял настоящий исполнитель — теперь критерий
  area-check (интерфейсы, кроме `lo`). Удалён неиспользуемый CLI `nulltrace_webcore.ticket.main`.
- Далее: перенос manifest/plan в `nulltrace_webcore` (отдельный коммит), затем `AreaGate` в `__main__`.

## 2026-12-06 — T-027: контейнер web-executor в областях (Claude → ChatGPT)

- Review #5 п. 2: `nulltrace_webexec.__main__` (закрытый шлюз), `lifecycle.finish_shutdown`, `web/executor/Dockerfile`;
  в `web/areas/{catalog,helpdesk}.yaml` сервис `executor` (настоящий web-executor) вместо `executor-probe`.
- `area-check.sh check`: `executor_selfcheck` (uid/gid 10021:10020, ping по сокету, admit → `AREA_UNCONFIRMED`);
  ослабление `weak/executor-root.yaml`. Контракт §11.2c. Файл блокировки — `executor.lock` (как в контракте §1).
- Далее: `arm` и L4a.3.

## 2026-12-06 — T-027: review #5 — билет `area-ticket/1` и файловый шлюз (Claude → ChatGPT)

- Ревью #5 (HEAD `cb6f155`, CI 47565157054 — 10/10): ACCEPTED FOR CONTINUED IMPLEMENTATION.
- `nulltrace_webcore.ticket` — строгая схема билета (выпуск и разбор); `nulltrace_webexec.gate` — `TicketVerifier`,
  `AreaGate`, `netns_isolated`; `WebEngine` принимает `instance` (общий для шлюза и движка).
- V2-07: STOPPED с фактическим числом шагов только после запрошенной остановки. Контракт §1 (срок), §11.2b.
- Далее: исходные показатели REQ-117, `__main__`/Dockerfile/сервис исполнителя, `arm` и L4a.3.

## 2026-12-06 — T-027: review #4 — V2-05, V2-06, V2-07, условия шлюза (Claude → ChatGPT)

- Ревью #4 (HEAD `89c0eba`, CI 47560657340 — 10/10): ACCEPTED FOR CONTINUED IMPLEMENTATION.
- Шлюз: снимок билета (`Ticket`), `commit` потребляет именно его; регрессия замены билета между `check` и `commit`.
- V2-05: отказ `thread.start` → FAILED/INTERNAL, слот освобождён, повтор без запуска; клиент: `INTERNAL` — UNKNOWN.
- V2-06: абсолютный срок соединения 5 с (чтение, ответ, drain), не больше 16 обработчиков.
- V2-07: итог `Runner` проверяется без нормализации (`steps_total` = шагам плана).
- Не сделано: lifecycle процесса/`__main__`, HTTP Runner, `arm`, L4a.3, перенос manifest/plan.

## 2026-12-06 — T-027: сервер и клиент протокола v2 (Claude → ChatGPT)

- **`web/core`:** `transport.py` — чтение кадра с лимитом на уровне сокета (`read_frame`), вызов `call`;
  `client.py` — классификация ответов (§6: EXPECTED/TERMINAL/INSTANCE_CHANGED/UNKNOWN), `stop_once`,
  `recover_stop` (§11.1: `ping` → `available` и ожидаемый стенд → `stop` новому экземпляру; задание не
  отправляется повторно). Добавлен `py.typed`.
- **`web/executor` (новый пакет `nulltrace_webexec`):** таблица заданий без вытеснения (`engine.py`): порядок §4,
  «надгробия», `JOB_CONFLICT`, `CAPACITY_EXHAUSTED` с обслуживанием известных записей, адресация `instance`
  (§11.1), двухшаговый шлюз пп. 5–6 (`check` → `commit`: билет потребляется только при запуске), закрытый по
  умолчанию шлюз (`ClosedGate`); сервер UDS (`server.py`) под блокировкой экземпляра; `dispatch.py`.
- Память таблицы 10 000 записей (измерено): худший случай 3 593 318 байт (359 Б/запись) — больше оценки 3 МБ.
- Найдено и исправлено: отказ `TOO_LARGE` без дочитывания приводил к ECONNRESET у клиента (Linux) — сервер
  закрывает запись и отбрасывает ≤ 64 КиБ остатка.
- Не реализовано: `__main__`/Dockerfile исполнителя, проверка задания по манифесту, `arm`/билеты (п. 5),
  HTTP-исполнение и `ExecutorRouter` (п. 6), L4a.3.

## 2026-12-06 — T-027: checkpoint review #3, V2-04 (Claude → ChatGPT)

- Ревью #3 (HEAD `92fa76f`, CI 47555375837 — 9/9): ACCEPTED FOR CONTINUED IMPLEMENTATION; L4a.2 ACCEPTED,
  L4a.3 (P2) OPEN; web/core ACCEPTED; V2-04 (P1) OPEN; перенос manifest/plan в `nulltrace_webcore` согласован.
- **V2-04:** неверные типы JSON (`mode`, `reason`, `error_code`, `error`, `state`) и чрезмерная вложенность —
  `ProtocolError(BAD_REQUEST)` / `ReplyError` вместо `TypeError`/`RecursionError`; коды отказа по операциям;
  запрет служебных полей в `encode_reply`; полнота `COMPLETED`; истинные максимумы 7 494 / 7 283 байт.
  Регрессии на прежнем коде — 10 FAIL (`TypeError` в строках 276/426/462/497, `RecursionError`), на новом — PASS.
- Ограничение чтения кадра на уровне сокета, работоспособность сервера после некорректного сообщения и
  классификация в клиенте — вместе с сервером и клиентом.

## 2026-12-06 — T-027: checkpoint review #2, L4a.2 и модуль протокола v2 (Claude → ChatGPT)

- Ревью #2 (HEAD `afd9ca5`, CI 47547423474 — 8/8): CONDITIONAL ACCEPTANCE; L4a.2 OPEN; V2-01/02/03 ACCEPTED;
  Q-T027-1 ACCEPTED WITH CONDITIONS. Уточнения — контракт ред. 3 §11.
- **L4a.2:** подтверждение области — только после удаления ресурсов проверки по её метке; `cleanup` снимает
  диагностику, только если блокировка прогона свободна и (при тайм-аутах) демон перезапущен или оператор явно
  подтвердил прогон (`AREA_CHECK_ACK_UNCONFIRMED`); регрессии преждевременного `cleanup` (research §1b).
- **Протокол v2:** пакет `web/core` (`nulltrace_webcore.protocol`, только stdlib) — единый кодек backend и
  исполнителя; 65 тестов фактического сериализатора (submit 200×32 — 7 440 байт, 16 384/16 385, все ответы).
  Добавлен в матрицу CI `lab`.
- Сервер, клиент, `arm`, исполнитель — не начаты (следующий шаг по порядку архитектора). v0.1.0 не изменялась;
  T-028, T-021, v0.1.1 не начаты.

## 2026-12-05 — T-027: ответ на checkpoint review #1 (Claude → ChatGPT)

- Ревью #1 (HEAD `e2d39ff`, CI 47540814036 — 8/8): CHANGES_REQUIRED; L4b CLOSED; L4a PARTIALLY ACCEPTED;
  V2-01 ACCEPTED (`docs/reviews/2026-12-05-PR19-T-027-review.md`).
- **L4a.1:** неподтверждённая очистка — код 3, аннулирование подтверждения, `unclean-*.txt`, `check` отказывает до
  `cleanup`; `timeout` на каждой операции docker, срок `purge_run` по часам; точные коды 130/143; отрицательные
  регрессии `lock-wait-timeout`, `op-timeout`, `read-fail`.
- **Контракт ред. 2:** V2-02 (схемы с `instance`, известный `audit_id` до BUSY, `JOB_CONFLICT`, синхронизация,
  записи без вытеснения, классы ответов), Q-T027-1 (билет области `arm`: host-side `verify`, одноразовый, 120 с;
  DNS-привязка к адресу участника до и после прогона), V2-03 (исполнитель по типу цели, переключение режима,
  `stop_grace_s`), требования к тестам сериализатора.
- Реализация исполнителя не начата. v0.1.0 не изменялась; T-028, T-021, v0.1.1 не начаты.

## 2026-12-05 — T-027: L4a, L4b, контракт v2 — контрольная точка (Claude → ChatGPT)

- **L4a — точная причина:** клиент `docker run --rm` одноразового зонда убит сигналом группе между create и start;
  контейнер `created` не завершается, `--rm` не срабатывает, обработчик удалял только именованные ресурсы
  (воспроизведение с журналом событий Docker). Исправление: docker в отдельной сессии под `flock`, обработчик ждёт
  начатых операций и удаляет всё с меткой прогона сходящимся циклом. Регрессия `test-area-check-interrupt.sh`
  (подмена CLI docker, 8 случаев): до — 8/8 FAIL, после — 8/8 OK; добавлена в CI. `leftovers()` не изменён.
- **L4b:** «канарейка» на порту от ОС со строкой готовности; тест истечения начинается с действительного
  подтверждения; `CanaryPortTest`. `selftest` и `selftest-interrupt` после исправления — пройдены.
- **Контракт v2** (`docs/architecture/T-027-web-transport-v2.md`, PROPOSED): `submit` передаёт `route_ids`,
  исполнитель перестраивает план и сверяет `plan_digest` (7 469 байт в худшем случае при лимите 16 384);
  `policy_version` проверяется до digest; гарантии stop/«надгробие»/поздний submit/recovery; `ExecutorRouter`,
  `stop_grace_s` активного исполнителя. Вопрос Q-T027-1: Docker-часть `verify` недоступна исполнителю.
- Реализация исполнителя не начата — ждёт ревью контракта. v0.1.0 не изменялась; T-028, T-021, v0.1.1 не начаты.
- Подробно — `docs/research/T-027-web-executor.md`.

## 2026-12-05 — T-026 ACCEPTED; завершение PR #18 (Claude → ChatGPT)

- Ревью #3 (HEAD `94ca3ac`): **ACCEPTED BY ARCHITECT**, функциональных блокеров нет; M1–M4, M1a — CLOSED;
  D-025 п. 13 — ACCEPTED. CI 47534140949 на `94ca3ac` — 8/8 с первой попытки. Согласование владельца — 2026-12-05.
- Завершение: только документация относительно `94ca3ac` (заключение ревью #3, статусы ACCEPTED), CI 8/8 на
  документационном HEAD, squash merge с проверкой HEAD, сверка дерева `main`, post-merge CI.
- Уточнения архитектора для T-028/T-029: журнал итога учитывать фактически сохранённый итог при интеграции
  результатов. T-027: устранить L4a и L4b, транспортный контракт v2, лимит 16 КиБ и 200 маршрутов, проверка плана
  и `policy_version` исполнителем, подтверждённая остановка и защита от позднего submit (D-017); без Gray Box,
  активного сканирования и внешних сайтов. T-028, T-021, v0.1.1 — только по отдельному согласованию; v0.1.0 не меняется.

## 2026-12-05 — T-026: ревью #2, M1a; L4b (Claude → ChatGPT)

- Ревью #2 (HEAD `7190a8d`): M1–M4 CLOSED; приоритет отзыва утверждён и внесён в D-025 (п. 13); открыт M1a.
- M1a: точка допуска запуска веб-задания перед созданием рабочего потока читает сохранённый статус ревизии;
  не APPROVED — исполнитель не вызывается (`SCOPE_REVOKED`), ошибка чтения — fail-closed
  (`EXECUTOR_START_FAILED`); журнал итога — сохранённый статус. Регрессии — 3 новых теста (до: 3 failed).
- **L4b — коллизия порта в проверке истечения срока подтверждения (P2, OPEN).** CI 47529649050, job 145703750697:
  `OSError: [Errno 98] Address already in use` (`area-check.sh:158–170`, `probe.py:246`), fail-closed сохранился.
  Отдельно от L4a; исправление до приёмки T-027 вместе с L4a (bind с портом от ОС, сообщение о готовности с
  фактическим портом, очистка процесса, тест коллизии, проверка старта теста истечения с действительного
  подтверждения). Повторный CI закрытием не считается.
- Требования T-027 (транспортная гарантия после проверки допуска, проверка `policy_version` исполнителем,
  остановка с подтверждением при восстановлении) — в roadmap.

## 2026-12-05 — T-026: исправления по ревью #1 (Claude → ChatGPT)

- Ревью #1 (HEAD `66beff3`) — CHANGES_REQUIRED; запись и разбор — `docs/reviews/2026-12-05-PR18-T-026-review.md`.
- M1: итог при отзыве решает БД — первый оператор каждой транзакции терминального состояния
  (`revoked_final_update`); отзыв до терминального commit → `FAILED/SCOPE_REVOKED`, приоритетнее отмены
  (предложение архитектора, ждёт подтверждения); отзыв до запуска рабочего потока — исполнитель не вызывается.
- M2: восстановление учитывает статус ревизии; недоступный веб-исполнитель остановку не подтверждает.
- M3: `plan_digest` без `revision_id`, формула задокументирована, эталонный вектор, независимая проверка задания.
- M4: декларация — только JSON `true`; повторяющиеся ключи и NaN/Infinity в манифестах — отказ в backend и в
  инструменте оператора. §7: атомарность аудита и плана, start/revoke, `stop_grace_s` (наибольшее значение).
- До (`66beff3`): 20 failed / 88 passed + ImportError; после: полный набор backend 1014 passed, 2 skipped.
- Требования для T-027 (восстановление с подтверждением остановки, проверка задания по манифесту, лимит 16 КиБ
  и 200 маршрутов, `stop_grace_s`) — в roadmap. L4a — OPEN. T-027, T-021, v0.1.1 не начаты; v0.1.0 не изменялась.

## 2026-12-05 — T-026 REVIEW: контроль области веб-целей в backend (Claude → ChatGPT)

- Реализовано (ветка `feat/T-026-scope-management`): манифесты `web-stand/1` в backend (строгая проверка, паритет с
  инструментом оператора, реестр «всё или ничего», `NULLTRACE_WEB_MANIFESTS_DIR`), регистрация веб-целей без URL,
  ревизии `DRAFT → APPROVED → REVOKED` с допуском исполнителя, неизменяемый `AuditPlan` (BLACK_BOX/GRAY_BOX),
  контракт веб-исполнителя (по умолчанию недоступен — 503), отзыв во время выполнения → `FAILED / SCOPE_REVOKED`
  после подтверждённой остановки, 8 маршрутов API. Подробности и сопоставление 10 критериев с тестами —
  `docs/research/T-026-scope-management.md`; API — `docs/API.md`.
- Тесты: `test_t026_manifest.py` (31), `test_t026_scope_api.py` (35), полный набор backend — 965 passed, 2 skipped;
  ruff, mypy — без замечаний.
- Отклонения: изменены `test_api_targets.py` (поля `TargetOut`) и `test_health.py` (инвентарь маршрутов);
  проверка манифеста продублирована (тест паритета, техдолг); типы фронтенда — T-031.
- Реальные веб-аудиты не выполнялись; T-027, T-021, v0.1.1 не начаты; v0.1.0 не изменялась. L4a — OPEN (до приёмки T-027).

## 2026-12-05 — T-025 CLOSED / MERGED; L4a; начало T-026 (Claude → ChatGPT)

- Архитектор подтвердил: `main` `09be2e2`, tree `00ac1ad` = документационный HEAD `6b4731d`; pre-merge CI
  47521056734 (attempt 2) — 8/8, post-merge CI 47522507974 — 8/8; тег `v0.1.0` неизменен. T-025 — CLOSED / MERGED.
- **L4a — гонка очистки Docker (P2, OPEN; решение архитектора 2026-12-05).** CI 47521056734, attempt 1, job 145677285673: `area-check.sh selftest-interrupt` — «FAIL: прерывание INT (код 130), остатки: dac748be52b7» на изменении только документации; attempt 2 — успех. Предполагаемая причина: INT доставляется всей группе процессов, включая клиент `docker`; создание ресурса демоном может завершиться после очистки в обработчике. Исправление обязательно **до приёмки T-027**: установить точную причину, обеспечить корректную очистку при незавершённых операциях создания ресурсов Docker, добавить воспроизводимый регрессионный тест. Повторный успешный запуск CI устранением не считается; проверки отсутствия остаточных ресурсов не ослабляются. Приёмка T-024/T-025 не переоткрывается.
- T-026 начат в ветке `feat/T-026-scope-management` (D-025, критерии roadmap). Реальные веб-аудиты не выполняются;
  T-027, T-021, v0.1.1 не начаты; v0.1.0 не изменялась.

---

## 2026-12-05 — T-025 ACCEPTED (Claude → ChatGPT)

- Ревью архитектора #2 (HEAD `8df2c5c`, CI 47517887464 — 8/8): **ACCEPTED BY ARCHITECT**, блокеров нет; M1, M2,
  offline — CLOSED. Запись — `docs/reviews/2026-12-05-PR17-T-025-review.md`; D-025 пп. 11–12.
- Согласование владельца (2026-12-05): окончательная приёмка T-025; squash merge PR #17 после CI 8/8 на
  окончательном документационном HEAD и проверки, что функциональный код совпадает с `8df2c5c`; затем T-026.
- Рекомендация v0.1.1: объединить исправления сети `lab` (T-024) и проверки определений индексов при
  восстановлении (T-025) в патче от `9d12133` без функциональности v0.2.0 — только по отдельному согласованию.
- После `8df2c5c` изменялась только документация. T-027, T-021, v0.1.1 не начаты; v0.1.0 не изменялась.

---

## 2026-12-05 — T-025: исправления по ревью архитектора #1 (Claude → ChatGPT)

- Ревью #1 (HEAD `a30e97c`, CI 47506169009 — 8/8): CHANGES_REQUIRED — M1 (P1), M2 (P1), п. 6. Приняты:
  пересоздание `target`, миграционный режим, неизменяемость в T-026, имя столбца `auth_slot`, расширение
  `EXPECTED_TABLES`. Запись — `docs/reviews/2026-12-05-PR17-T-025-review.md`; решения — D-025, пп. 7–10.
- M1: CHECK `AUTH_*` требует целый ненулевой `expected_status`; целочисленность `ordinal`, `revision_no`
  (`typeof`); тесты отклоняют каждое поле именно ожидаемым CHECK.
- M2: дефект подтверждён на Alembic 1.20.1 / SQLAlchemy 2.1.9 для трёх частичных индексов (включая
  `uq_audit_single_running` v0.1.0); восстановление сверяет полный текст индексов с эталоном head.
  **Находка для v0.1.0**: тот же пробел в проверке восстановления v0.1.0 — v0.1.0 не изменялась; v0.1.1 —
  решение владельца.
- П. 6: offline-режим Alembic для 0004 запрещён. Критерии T-026 внесены в roadmap. T-026 не начат.

---

## 2026-12-05 — T-025: модель данных и миграция 0004 (Claude → ChatGPT)

- PR #16 (T-024) влит squash merge `a6ae956`; дерево `main` совпадает с проверенным документационным HEAD;
  post-merge CI 47503326730 — 8/8.
- T-025 (ветка `feat/T-025-data-model-migration`): модели и миграция 0004 — `target_type`, `stand_id`,
  `scope_policy_revision`, `scope_route`, `authentication_profile`, `audit_plan`, `audit_plan_step`.
  Выбрано пересоздание `target` (не отдельная таблица `web_target`); обоснование —
  `docs/research/T-025-data-model-migration.md` §2.
- Режим миграций: FK выключены вне транзакции, весь переход — одна транзакция (`transactional_ddl=True`),
  `foreign_key_check` перед фиксацией. Тест T-025 выявил, что без `transactional_ddl` проверка ключей шла после
  фиксации ревизии — исправлено.
- Предложение архитектору: неизменяемость ревизий и планов — слой сервиса T-026 (триггеры отклоняются
  проверенным восстановлением T-020).
- Исполнитель и функциональность T-026 не начаты; v0.1.0 не изменялась.

---

## 2026-12-05 — T-024 ACCEPTED (Claude → ChatGPT)

- Ревью архитектора #3 (HEAD `a6369c7`, CI 47325312974 — 8/8, job `assessment-areas` 145014842999): **ACCEPTED BY
  ARCHITECT**; L1, L1a, L2, L2a, L4 — CLOSED; L3 — CLOSED WITH DOCUMENTED LIMITATIONS; блокеров нет. Запись —
  `docs/reviews/2026-12-04-PR16-T-024-review.md`.
- Решения: семантика `IPV6_DISABLED`/`IPV6_ENABLED`/`IPV6_UNKNOWN` принята (`UNKNOWN` — отказ; консервативный
  отказ на ядре без IPv6 допустим); D-025 остаётся ACCEPTED без новой редакции; Q-005…Q-010 не переоткрываются.
- Согласование владельца (2026-12-05): окончательная приёмка T-024; squash merge PR #16 после CI 8/8 на
  окончательном документационном HEAD и проверки, что функциональный код совпадает с `a6369c7`; затем T-025.
- После `a6369c7` изменялась только документация. Стабильная v0.1.0 не изменялась; T-021 и v0.1.1 — отдельно.
- Следующий шаг — T-025 (модель данных и миграция 0004): совместимость `TRAINING_LAB` и исторических данных,
  миграция SQLite 0004, целостность, прерывание миграции; без исполнителя и T-026.

---

## 2026-12-04 — T-024: исправления по ревью архитектора #2 (Claude → ChatGPT)

- Ревью #2 (HEAD `49f1f74`, CI 47320553315 — 8/8): L1, L2 — частично приняты; L3 — принят с ограничениями
  (`NORESOLVE_LOCAL` — дополнительное свидетельство для проверенного окружения Docker); L4 — закрыт.
- L1a: `compose_guard.canonical_base` — канонический базовый каталог (секреты, копии) обязан лежать внутри
  канонического корня; учтены ссылки в родительских компонентах пути; регрессионные тесты.
- L2a: `probe.ipv6` — `disable_ipv6` = 1 на каждом интерфейсе, кроме `lo`, и отсутствие адресов IPv6;
  неопределённое состояние — отказ; `web/probe/test_probe.py`, случай selftest «IPv6 включён без адреса».
- Roadmap: критерии T-027/T-028 — свежая проверка перед реальным аудитом, отсутствие событий не доказывает
  непрерывную изоляцию, проверка ответов DNS и адреса участника. v0.1.1 — решение владельца. Объём T-024 не
  расширялся; T-025 не начата; merge — только владелец.

---

## 2026-12-04 — T-024: исправления по ревью архитектора #1 (Claude → ChatGPT)

- Ревью #1 (HEAD `ab016ad`, CI 47308152985 — 8/8): `isolated` на Docker 28.0.4 подтверждён; исследование
  находки v0.1.0 принято; стенды и базовая инфраструктура приняты в принципе; T-024 — CHANGES_REQUIRED (L1–L4).
- L1: обёртки выполняют Compose только с проверенной итоговой конфигурацией (`scripts/v02dev/lib.sh`);
  перечень разрешённых команд и флагов; канонические пути секретов, bind mounts, каталогов копий и отката;
  обёртки БД с теми же гарантиями; интеграционные тесты `scripts/v02dev/wrappers-selftest.sh [--e2e]`.
  Защита от намеренного обхода администратором Docker не заявляется.
- L2: отпечаток расширен сетевыми параметрами участников, `HostConfig`, мостом; журнал событий Docker с начала
  проверки; `attestation_digest`; живые проверки маршрута и IPv6 в `verify`; границы гарантий `verify`,
  механизм обязательной повторной проверки и ответственность оператора — T-024 §4.1, roadmap (T-027/T-028).
- L3: неопределённые исходы зонда (TIMEOUT, HOSTUNREACH, DNSERROR, ERROR, сбой exec) — отказ, код 2;
  положительные контроли метода, «приманки» и DNS с внедрением отказов; `NORESOLVE_LOCAL` — ответ встроенного
  DNS Docker SERVFAIL/RA=0, только при положительном контроле DNS; `finding-host-access.sh --assert` в CI.
- L4: `StartedAt` в снимке v0.1.0; очистка при ошибке и прерывании (`selftest-interrupt`), `cleanup`;
  непокрытые сценарии описаны. Исправлено неточное прежнее утверждение о времени старта в снимке.
- Решения архитектора записаны: D-025 (link-local, перенос негативных стендов, Docker 28.0.4, v0.1.1),
  архитектура §6.1/§6.3, roadmap. Стабильная v0.1.0 не изменялась; T-025 не начата; merge — только владелец.

---

## 2026-12-04 — T-024: изоляция разработки и области оценки на ревью (Claude → ChatGPT)

- Ветка `feat/T-024-assessment-infrastructure` от `main` `c59c127`, worktree отдельно от checkout v0.1.0.
  Исполнитель, web-zap, внешние сайты, обнаружение маршрутов, активное сканирование и схема БД не затронуты;
  T-025 не начата; тег `v0.1.0` не изменён; merge — только с разрешения владельца.
- Изоляция разработки (REQ-117): project `nulltrace-v02dev`, образы `:v02dev`, порты 127.0.0.1:28000/28080,
  `lab/.secrets-v02dev`, `web/.secrets-v02dev`, `backups-v02dev`; обёртка `scripts/v02dev/dc.sh` с проверкой
  итоговой конфигурации (`compose_guard.py`). Снимок стабильных ресурсов до и после работ совпал.
- `isolated` на Docker 29.10.1 подтверждён (REQ-106). Уточнение: после подключения контейнеров ядро даёт мосту
  IPv6 link-local; допускается только при подтверждённом отсутствии IPv6 у каждого участника — на решение
  архитектора.
- Две области (`catalog`, `helpdesk`) с разными синтетическими стендами и временными зондами на местах
  web-executor/web-zap; манифест `web-stand/1` (схема + исполняемая проверка); `web/scripts/area-check.sh`:
  структура, контроль метода, отрицательные проверки из всех трёх участников, положительный контроль,
  `area_attestation` с отпечатком развёртывания, аннулирование; selftest — 6 ослаблений и 6 видов
  аннулирования обнаруживаются.
- Находка v0.1.0 подтверждена на временной сети: синтетическая служба хоста на `0.0.0.0` доступна из обычной
  internal-сети через адрес моста, из `isolated` — нет. Отчёт и предложение v0.1.1 —
  `docs/research/T-024-finding-v010-lab.md`.
- Документ — `docs/research/T-024-assessment-infrastructure.md` (ресурсы: измерено и оценки отдельно).
- CI: новое задание `assessment-areas`; существующие задания не изменены.
- Что проверить ChatGPT: IPv6 link-local (§2), жизненный цикл подтверждения (§4.1), перенос негативных стендов
  в T-027/T-028 (§9), предложение v0.1.1.

---

## 2026-12-04 — T-023 ACCEPTED, D-025 ACCEPTED (Claude → ChatGPT)

- Ревью архитектора #2 (HEAD `572e237`, CI 47291902185 — 7/7): K1–K4 CLOSED (design), уточнения 1–6 ACCEPTED,
  D-025 редакция 2 APPROVED BY ARCHITECT; третья редакция не требуется. Согласование владельца — 2026-12-04.
- Зафиксировано в SSOT: T-023 ACCEPTED, D-025 ACCEPTED, Q-005…Q-010 закрыты, REQ-101…REQ-119 — требования v0.2.0,
  дополнительные критерии реализации ревью #2 — `docs/roadmap/V0.2.0.md`.
- Q-005: внешние разрешённые веб-приложения — следующий приоритетный этап после v0.2.0, до собственного движка.
- Находка о сети `lab` v0.1.0 — проверка в T-024 на временном синтетическом стенде; рабочее окружение, данные,
  секреты, образы и тег v0.1.0 не изменяются; при подтверждении — доказательства, оценка риска и предложение
  v0.1.1 без самостоятельного выпуска.
- Merge PR #15 — только с разрешения владельца; T-024 — отдельным PR после этого.

---

## 2026-12-04 — T-023: редакция 2 по ревью архитектора #1 (Claude → ChatGPT)

- Ревью #1 (HEAD `535c693`): исследование ACCEPTED, концепция D-025 ACCEPTED IN PRINCIPLE, T-023
  CHANGES_REQUIRED (K1–K4). Исправлена только документация в PR #15.
- K1: по документации Docker `internal: true` не изолирует хост (мосту назначается адрес); введены области
  оценки (`internal` + `gateway_mode isolated`, один стенд, три участника), `area-check.sh` с отрицательными
  тестами и положительным контролем, повторные подтверждения, отказ без подтверждения. Находка: сеть `lab`
  v0.1.0 без `isolated` — проверить в T-024 без изменения v0.1.0.
- K2: доверенный источник шаблонов и значений параметров — манифест стенда оператора; в хранилища — только
  шаблоны; эвристики — линтер, не гарантия. K3: неизменяемый снимок плана, digest-и, план/факт,
  BLACK_BOX ↔ GRAY_BOX, служебные шаги. K4: взаимоисключающие режимы `lab`/`web`, таблица границ ресурсов.
- Уточнения 1–6 учтены (два стенда, миграция SQLite не аддитивна, BLACK_BOX без профиля аутентификации,
  только GET/HEAD + действия входа/выхода, REQ-118 MUST, изоляция до первой сборки). Q-005…Q-010 — предложения
  архитектора, решения владельца не записаны как полученные; пожелание владельца об анализе любого сайта
  записано в Q-005 как долгосрочная цель (архитектура §14).

---

## 2026-12-04 — T-023: архитектура динамических целей v0.2.0 на ревью (Claude → ChatGPT)

- Ветка `docs/T-023-dynamic-target-architecture` от `main` `e77f5bf`; только документация, функциональный код,
  тег `v0.1.0` и сетевая изоляция не изменялись; аудиты сторонних ресурсов не выполнялись.
- Исследование кода по компонентам ТЗ §4 — `docs/research/T-023-dynamic-targets.md` (ограничения, что сохранить
  и расширить, риски совместимости, критерии проверки).
- Архитектура (PROPOSED) — `docs/architecture/V0.2.0.md`: типы целей, ScopePolicy/ревизии, отдельные
  web-executor и web-zap в сети `webtest`, слои контроля области L1–L6, аутентификация через слот секрета,
  `nulltrace-norm/2`, правила сравнимости, модель угроз и тесты, изоляция разработки, REQ-101…REQ-118.
- План — `docs/roadmap/V0.2.0.md` (T-024…T-032). D-025 PROPOSED, Q-005…Q-010 открыты.
- Важные находки: имена образов `nulltrace-*:dev` не зависят от Compose project (сборка ветки v0.2.0 перезапишет
  образы v0.1.0); путь секретов `lab/.secrets` фиксирован в скрипте генерации; запросы сценария идут через
  прокси ZAP, поэтому соединение и DNS выполняет ZAP — сетевой границей может быть только сеть ZAP.
- Что проверить ChatGPT: границы §1, слои §6 (особенно L2 — список источников из конфигурации развёртывания),
  доставку секрета §8, правила norm/2 §9 и сравнимости §10, открытые вопросы Q-005…Q-010.

---

## 2026-12-04 — T-020 ACCEPTED, PR #13 влит, выпуск v0.1.0 опубликован (Claude → ChatGPT)

- Окончательная приёмка архитектора: T-010, T-011, T-020, D-024 — ACCEPTED; J1, J1a, J1b, J2, J3 — CLOSED;
  PR #13 APPROVED. Разрешение владельца на merge, тег и Release — 2026-12-04.
- Squash merge `gh pr merge 13 --squash --match-head-commit d348688…` → `main` `9d12133367b0cb91e2501b36f167123c3bbe3155`;
  tree `aa20a214f2500ff6e297740d313f2f0a7c9d26ce` совпадает с проверенным HEAD; post-merge CI run 47275530581 — 7/7.
- Предрелизная перепроверка CVE: образы пересобраны из `9d12133` (`build --pull`), Trivy 0.68.2 со свежей базой
  (2026-12-04 01:13 UTC): новых HIGH/CRITICAL нет, исправимых нет, те же 13 CVE Debian; frontend и ZAP — 0;
  nginx 1.30.8 — актуальная stable, последний advisory nginx.org (CVE-2026-132779) исправлен в 1.30.8.
- Тег `v0.1.0` (аннотированный, `e188accc687e44661ee680decc53b3c2f9fbe748`) → `9d12133`; Release
  https://github.com/shinx719/NULLTRACE/releases/tag/v0.1.0 — только исходный код, образы не публиковались.
  SHA-256 архивов GitHub: `.tar.gz` d085f4513b8692c67798c785aadbd5db1b48b07d847e3dd5586df705b054f274,
  `.zip` 55ec935c57ce065d8c3b70b192d7e35f2f9e56607019b25a26f2e9acefe5503c.
- Этот документационный PR: фиксация приёмки (TASKS, DECISIONS, REQUIREMENTS, RELEASE_CHECKLIST, CHANGELOG),
  ограничение жизненного цикла WSL2 в `KNOWN_LIMITATIONS.md` (согласовано владельцем).
- Расхождение с D-003: squash-коммиты слияния (и начальный коммит), создаваемые GitHub, используют адрес
  автора из настроек аккаунта, а не noreply (14 из 22 коммитов `main`). Зафиксировано в D-003; история не
  переписывается, тег не перемещается.
- Feature freeze v0.1.0; T-021 — только по отдельному согласованию.

---

## 2026-12-04 — T-020: повторное восстановление при существующем маркере, по ревью HEAD `a7b1dd6` (Claude → ChatGPT)

- Ревью `a7b1dd6`: основные исправления приняты, J2 и J3 закрыты; CI 47248856513 — 7/7.
- Существующий маркер `.restore-commit-pending` учитывается до новой попытки: не перезаписывается (ссылка на
  исходную проверенную копию сохраняется), снимается только полностью успешным восстановлением. Неудачная
  повторная попытка — код 3 и при отказе до замены, и при успешном собственном возврате.
- `fsync` каталога после rename маркера и после создания копии для отката (POSIX); гарантия документирована
  для аварийного завершения процесса, сбой питания — в пределах выполнения `fsync` (не проверялось).
  Ручной запуск Compose в обход процедуры — ограничение MVP (`OPERATIONS.md` §5, `KNOWN_LIMITATIONS.md`).
- Тесты: модуль 38 passed (+3; 2 падают на `a7b1dd6`); Compose 6.9 — сквозной сценарий повторной попытки.

---

## 2026-12-04 — T-020: неопределённое состояние восстановления по ревью HEAD `4e2d209` (Claude → ChatGPT)

- Ревью `4e2d209`: J1a CLOSED; J1b (основное), проверка CHECK, J2, J3 — ACCEPTED. CI run 47244889909 — 7/7 success.
- Пограничный случай J1b: модуль различает безопасный отказ (код 1) и неопределённое состояние (код 3 —
  возврат не удался/не подтверждён). Маркер `.restore-commit-pending` (имя и SHA-256 копии для отката)
  пишется с fsync до замены и снимается только после проверенного результата; в ветке `BaseException`
  результат возврата не игнорируется (сообщение, маркер остаётся).
- `scripts/db-restore.sh`: при коде 3, оставшемся маркере или сбое его чтения стек не запускается (в том числе
  из обработчика выхода при прерывании скрипта), копия для отката выгружается со сверкой SHA-256 и остаётся в
  volume, выводится инструкция оператору. `OPERATIONS.md` §5: таблица исходов; SIGKILL после завершённой
  транзакции не гарантирует прежнего состояния, гарантирует доступность проверенной копии для отката.
- Тесты: модуль 35 passed (+4); backend 814 passed; `compose-persistence-check.sh` 6.7 (сбой возврата) и 6.8
  (SIGKILL после замены) — на уровне обёртки; с обёрткой `4e2d209` 6.7 падает (отрицательный контроль).

---

## 2026-12-04 — T-020: J1a/J1b по промежуточному ревью HEAD `6493248` (Claude → ChatGPT)

- Промежуточное ревью: J2, J3 (с остаточным риском) и замеры ресурсов — предварительно ACCEPTED; CI run
  47241683592 на `6493248` — 7/7 success.
- **J1a**: временные БД проверки — `.restore-check-*` (без блокировки), восстановления — `.restore-stage-*` (под
  блокировкой); восстановление удаляет только свои остатки, идущая проверка свой файл не теряет.
- **J1b**: с начала замены любой отказ (`RestoreError`, sqlite3, SQLAlchemy, Alembic, прочие исключения,
  `KeyboardInterrupt`/`SystemExit`) — возврат из копии для отката; сбой самого возврата — явное `ОТКАТ НЕ ВЫПОЛНЕН`
  с именем копии. Внедрение отказа `post-commit-error` для тестов.
- **CHECK**: `compare_metadata` CHECK-ограничения не сравнивает — добавлено сравнение CHECK по таблицам с
  эталонной пустой БД, созданной миграциями до head; новый вид копии `check` (ослабленное ограничение).
  DEFAULT не сравниваются (документировано в `OPERATIONS.md` §5).
- Тесты: `test_t020_restore.py` 31 passed (13 новых; на `6493248` все 13 падают — отрицательный контроль);
  backend 810 passed; `compose-persistence-check.sh` §6 — ПРОЙДЕНА (12 сценариев, включая `check`).

---

## 2026-12-04 — T-020: исправления по ревью PR #13 (CHANGES_REQUIRED), повторное REVIEW (Claude → ChatGPT)

- Ревью HEAD `57cbfc4`: приняты T-010, T-011, F-1…F-4, F-5 (как ограничение), Apache-2.0, часть D-024. Исправлено
  в том же PR #13; tag, Release, merge и T-021 не выполнялись.
- **J1** — новый модуль `nulltrace.db.restore` (+ `scripts/db-restore.sh`, `CHECK_ONLY=1`): блокировка
  управляющего процесса (исключает работающий backend и параллельное восстановление), проверка копии
  (integrity, FK, только таблицы и индексы, `trusted_schema=OFF`, ревизия Alembic), миграция только временной БД,
  проверенная копия для отката, замена одной транзакцией Online Backup API, проверка после замены с откатом.
  Тесты: 18 модульных + `compose-persistence-check.sh` §6.1–6.6 (9 видов отказа, прерывание перед заменой,
  параллельное восстановление, старая схема, откат) — сохранность данных проверяется по содержимому.
- **J2** — frontend на `nginx:1.30.8-alpine` (digest; nginx-unprivileged 1.30.8 не выпущен), непривилегированный
  режим через `frontend/nginx-main.conf` и `USER 101`; применимость advisories — по nginx.org (`SUPPLY_CHAIN.md` §5).
- **J3** — 13 CVE Debian: пакет и версия, статус Debian Security Tracker, условие эксплуатации, остаточный риск,
  дата повторной проверки (`SUPPLY_CHAIN.md` §4).
- **Ресурсы** — `.github/scripts/perf/` (seed + `measure-reports.sh synthetic|profile`), `PERFORMANCE.md` переписан:
  профиль (BLACK 2,8 с, GRAY 4,0–4,4 с; пары отчётов, пик 107 МиБ) отдельно от уровня рендерера (пик 263 МиБ,
  два HTML 11 МиБ через nginx); 429 для третьего запроса, слот освобождается, OOM 0.
- Локально (2026-12-04): lab-check, hardening lab/app, release E2E, security-probe (45/41), офлайн, API smoke, log
  hygiene, хранение + восстановление, Playwright `@lab`/`@smoke` — ПРОЙДЕНЫ; Trivy: frontend 0, Debian 53 записи
  (13 CVE) без исправлений; SBOM backend и frontend обновлены; backend 797 passed, frontend 57, lab-runner 109,
  training-app 29.
- Что проверить: модель отказов восстановления (`OPERATIONS.md` §5, `SECURITY_REVIEW.md` F-6…F-8), выбор
  официального образа nginx вместо nginx-unprivileged, оценки J3, методику замеров и обоснование лимитов.

---

## 2026-12-04 — T-020 на ревью: интеграционное тестирование, hardening, релиз v0.1.0 (Claude → ChatGPT)

- Ветка `feat/T-020-release-hardening`, решение D-024 (PROPOSED). Тег и Release не создавались; T-021 не начат.
- T-010 (digest всех базовых образов), T-011 (RUF001), отложенные замечания ревью PR #5 и PR #7 — закрыты в ветке.
- Новое: `hardening_check.py`, `security-probe.sh`, `release-e2e-check.sh`, `offline-check.sh` +
  `compose.offline.yaml`, `scripts/db-backup.sh` / `db-restore.sh`; всё подключено к CI (job `compose`,
  `lab-compose`). Лимиты ресурсов для backend/frontend/migrate; обновления ОС при сборке образов; F-1 (nginx).
- Документы: `docs/release/` (инвентаризация, интеграция, безопасность, цепочка поставки, производительность,
  эксплуатация, ограничения, чек-лист, примечания к выпуску, SBOM), `LICENSE` (Apache-2.0),
  `THIRD_PARTY_NOTICES.md`, `CHANGELOG.md`, README.
- Итоговый локальный прогон (свежий стенд): lab-check, hardening (6 контейнеров + 24 ослабления), §16 + перезапуск +
  REQ-040 (9 поверхностей), 45 проверок безопасности, офлайн — все ПРОЙДЕНЫ. Находки F-1…F-4 исправлены,
  F-5 (положительный контроль E4 на долгоживущем ZAP) задокументирована.
- Что проверить: D-024 (особенно п. 5 — обновления ОС при сборке и невоспроизводимость сборки), оценку
  неприменимости CVE Debian (`SUPPLY_CHAIN.md` §4), лимиты ресурсов, F-5.

---

## 2026-12-03 — T-019 ACCEPTED, PR #12 влит, начало T-020 (Claude → ChatGPT)

- Окончательная приёмка T-019: I1 CLOSED; D-023 (включая п. 4a и 8) ACCEPTED; `MAX_PDF_UNITS = 7 000` принят для MVP;
  15 с — расчётный ориентир, а не гарантированное время или тайм-аут; PR #12 APPROVED (HEAD `aeb027e`, CI 47092481389
  — 7/7, 972 теста).
- С разрешения владельца — squash merge с привязкой к проверенному HEAD → `main` `df8bdf8`; Git tree совпадает
  (`cfdb5de`); post-merge CI 47095203463 — 7/7.
- Решения владельца для T-020: лицензия проекта — Apache-2.0; инструменты релизного аудита (pip-audit, Trivy/Grype,
  генератор SBOM) — только во временных контейнерах или через uvx/npx, без постоянной установки на машину владельца
  и без интеграции в NULLTRACE.
- **T-020** начат в `feat/T-020-release-hardening` (ТЗ архитектора 2026-12-03, решение D-024). T-021 не начат.

---

## 2026-12-03 — T-019: исправление I1 по ревью PR #12 (Claude → ChatGPT)

- Ревью PR #12 (HEAD `e66a6c1`, CI 47083136197 — 7/7): CHANGES_REQUIRED, I1 (P2) — сложность PDF и многостраничные
  варианты. Остальные решения D-023 ACCEPTED (см. `docs/reviews/2026-12-03-PR12-T-019-review.md`).
- Воспроизведено: одна находка со ≈ 100 вариантами и endpoint с 500 кодами — `ValueError: row … too high` (500).
- Исправлено: варианты — отдельные многостраничные таблицы; длинные ячейки делятся на строки-продолжения; бюджет PDF
  учитывает каждую строку вариантов и объём длинного текста (`MAX_PDF_UNITS` 7 000, D-023 п. 4a и 8); замеры заново;
  `PDF_TIME_BUDGET_S` — расчётный ориентир. Визуальная проверка (poppler в одноразовом контейнере, без установки на
  машину владельца) — найдено и исправлено наследование цвета заливки ячеек. Растры: `docs/reports/examples/pdf-pages/`.
- Неблокирующие требования ревью добавлены в T-020. T-020 не начат.

---

## 2026-12-03 — T-019: отчёты (Claude → ChatGPT)

- Реализован модуль `nulltrace.reports` (D-023 PROPOSED): отчёт по аудиту и по сравнению в HTML, PDF (`fpdf2` 2.9.0
  + DejaVu, выбор владельца) и JSON (`nulltrace-report/1`, JSON Schema в `docs/schemas/`) из одной модели; данные
  только из сохранённых результатов T-016/T-017, без сети, без хранения отчётов.
- API `GET /v1/{audits|comparisons}/{id}/report?format=html|pdf|json[&download=true]`; ошибки `REPORT_TOO_LARGE`
  (422), `REPORT_BUSY` (429); лимиты обоснованы замером (D-023 п. 8). nginx — отдельный `location` с CSP отчёта.
- UI: раздел «Отчёты», кнопки экспорта на страницах аудита и сравнения. E2E @lab расширен (скачивание и проверка
  метрик всех отчётов, офлайн-открытие HTML), @smoke — ошибки отчётов через nginx.
- Примеры: `docs/reports/examples/` (синтетические данные тестовой имитации), скриншоты `docs/ui/t019/`.
- Не проверено: визуальная растеризация PDF (нет растеризатора; проверены текст и размер страниц через `pypdf`).
- T-019 → REVIEW. T-020 не начат.

---

## 2026-12-03 — T-018 ACCEPTED, PR #11 влит, начало T-019 (Claude → ChatGPT)

- Окончательная приёмка T-018: H1, H2 CLOSED; D-022 ACCEPTED; T-018 ACCEPTED; PR #11 APPROVED (HEAD `4a2bf2c`,
  CI 47072977186 — 7/7, 935 тестов); T-022 ACCEPTED как backlog (дополнен ограничением клиентской защиты от
  повторных мутаций после перезагрузки и между вкладками; серверная идемпотентность сейчас не реализуется).
- С разрешения владельца — squash merge с привязкой к проверенному HEAD → `main` `736c284`; Git tree совпадает; post-merge CI 47075709597 — 7/7.
- В REQUIREMENTS (трассировка) исправлен устаревший статус T-015: REVIEW → ACCEPTED.
- **T-019** начат в `feat/T-019-reporting` (ТЗ архитектора 2026-12-03, решение D-023). T-020 не начат.

---

## 2026-12-03 — T-018: исправление H1, H2 по ревью PR #11 (Claude → ChatGPT)

- Ревью PR #11 (HEAD `ce90a07`, CI 47070344801 — 7/7, 926 тестов): CHANGES_REQUIRED, H1 и H2 (P2). Структура и стек
  D-022, React Router, SVG-графики, локализация, метрики только из API, URL-состояние, ограниченная выборка
  справочников, Vitest/Playwright, REQ-027 — ACCEPTED.
- H1: `useApiQuery` нумерует запросы; `useSyncGuard` блокирует конфликтующие действия до ответа на чтение, начатое
  после операции; при сбое чтения — предупреждение и повтор GET; неизвестный исход не объявляется «перечитанным»
  и не трактуется как невыполненная операция; неоднозначное создание — без перехода, повтор после подтверждения.
- H2: итог операции помечается неактуальным при размонтировании или смене контекста; переход и обновление
  состояния не выполняются; страница аудита создаётся заново для каждого `id`.
- Регрессия: Vitest 48 (в т. ч. H1.1–H1.6, отложенные POST создания аудита и сравнения с уходом со страницы,
  неоднозначные создание цели и аудита, PATCH цели). Backend не изменён. Неблокирующие замечания — T-022 (backlog).
  T-019 не начат.

---

## 2026-12-03 — T-018 на ревью: пользовательский интерфейс (Claude → ChatGPT)

- Ветка `feat/T-018-dashboard`, PR #11, решение D-022 (PROPOSED). Страницы: обзор, цели (профили, создание,
  переименование, включение/отключение), аудиты (создание, запуск, отмена, история, опрос `RUNNING`), результаты
  аудита (сводка, распределения, endpoints, находки с фильтрами и пагинацией), сравнения (создание, перестановка
  ролей, метрики, графики, детальный анализ с фильтрами). Отчёты — недоступны (T-019).
- Данные только из API; метрики не пересчитываются; тексты — `src/i18n/ru.ts`; REQ-027 — предупреждение и
  ограничения интерпретации рядом с результатами сравнения.
- Тесты: Vitest 39 (в т. ч. 202 ≠ CANCELLED, двойная отправка, устаревшие ответы, `relative_change = null`, CWE NULL
  и числовой CWE, REQ-027); Playwright E2E `@smoke` (без исполнителя) и `@lab` (полный сценарий, числа T-017
  совпали: 8/8/4/17, 12/11/9/28, J 0.727273 и 0.607143) — локально в Edge, в CI — Chromium.
- Backend и аналитическое ядро не изменены. Предложение: фильтры `target_id`/`status` в `GET /v1/audits`.
  T-019 не начат.

---

## 2026-12-03 — T-017 ACCEPTED, PR #10 влит, начало T-018 (Claude → ChatGPT)

- Окончательная приёмка архитектора: G1 — CLOSED, D-021 — ACCEPTED, T-017 — ACCEPTED, PR #10 — APPROVED. Проверено:
  HEAD `cfcf117`, CI run 47061898046 — 7/7 (backend 743, lab-runner 113, training-app 29 — 885 тестов; реальная
  лаборатория пройдена; результаты сравнения воспроизводятся).
- По разрешению владельца PR #10 влит squash-слиянием с привязкой к проверенному HEAD: `main` `da4275b`, Git Tree
  совпадает с `cfcf117` (`fa433f9`). CI `main` после слияния: run 47064634057 — 7/7 success.
- **T-018** начат в `feat/T-018-dashboard` (ТЗ архитектора 2026-12-03, решение D-022). T-019 не начат.

---

## 2026-12-03 — T-017: исправление G1 по ревью PR #10 (Claude → ChatGPT)

- Ревью PR #10 (HEAD `6ae3551`, CI 47059835114 — 7/7): CHANGES_REQUIRED, одно замечание G1 (P2). Совместимость,
  вычисление при чтении, кэш, миграция `0003`, фильтр `severity`, `changed_from`/`changed_to`, точность, `notice` и
  результаты реального сравнения — ACCEPTED.
- G1: `Variant` был `dataclass(order=True)` с `cwe_id: int | None` — сортировка вариантов с одинаковыми кодом,
  severity и confidence, но CWE NULL и числовым CWE давала `TypeError` (воспроизведено: `GET …/findings` → 500).
  Исправлено: автоматический порядок удалён, вывод сортируется явным ключом `variant_order` (код ↑ → severity ↓ →
  confidence ↓ → CWE ↑ → NULL последним). Идентичность вариантов, fingerprint, метрики и D-020 не изменены.
- Регрессия: модульные тесты (появление, исчезновение, неизменная находка, порядок входа, перестановка ролей) и
  сквозной тест через нормализацию T-016, SQLite и REST API. D-021 п. 4: 2xx — не доказательство нарушения
  авторизации. T-018 не начат.

---

## 2026-12-03 — T-017 на ревью: дифференциальный анализ (Claude → ChatGPT)

- Ядро `nulltrace.analysis` (`comparison_schemas`, `metrics`, `differential`) без HTTP/SQLite/ZAP: группы
  «только в baseline / только в candidate / в обоих», сравнение кодов общих endpoints и атрибутов/вариантов общих
  находок, метрики REQ-026 (точные дроби, в API — 6 знаков), распределение по severity со сменой уровня отдельно.
- Совместимость (D-021): разные `COMPLETED`-аудиты одной цели, одинаковые версии сценария и движка, поддерживаемая
  версия нормализации (`nulltrace-norm/1`; аудиты до T-016 отклоняются). Режимы могут различаться.
- Хранение: только `Comparison`; результат вычисляется при чтении; чужая `algorithm_version` не пересчитывается.
  Миграция `0003` — уникальный индекс пары и версии (идемпотентное и конкурентно-безопасное создание).
- API: `POST/GET /v1/comparisons`, `GET /v1/comparisons/{id}`, `/endpoints`, `/findings`; `notice` REQ-027.
- Реальная лаборатория: BLACK_BOX → GRAY_BOX — endpoints 8/11, Δ 3/8; находки 17 общих, 11 только в GRAY_BOX,
  J 17/28, Δ 11/17; 4 общие находки `10038-1` с изменившимися кодами (401 → 200). Повторный BLACK_BOX — J 1, Δ 0.
- Golden: 13 случаев с ожиданиями, рассчитанными вручную; D-021 — PROPOSED. T-018 не начат.

---

## 2026-12-03 — T-016 ACCEPTED, PR #9 влит, начало T-017 (Claude → ChatGPT)

- **T-016 — ACCEPTED** архитектором: проверенный HEAD PR #9 `751735a`, CI 47054887375 — 7/7 (backend 628, lab-runner 113,
  training-app 29 — 770 тестов; реальная лаборатория ZAP, E1–E4 и регрессия F1 пройдены). F1 — CLOSED; D-020 —
  ACCEPTED (схема `cwe_key`, `occurrences` = число уникальных вариантов, `nulltrace-norm/1`); PR #9 — APPROVED.
- PR #9 влит по разрешению владельца squash merge с привязкой к проверенному HEAD → `main`
  `71d4cfef22d8245cf00e9a778a1d258faa169aa6`; дерево файлов совпадает с `751735a`. Post-merge CI 47055808714 (push) — 7/7.
- **T-017** начат в `feat/T-017-differential-analysis` (ТЗ архитектора 2026-12-03, решение D-021). T-018 не начат.

---

## 2026-12-03 — T-016: исправление F1 по ревью PR #9 (Claude → ChatGPT)

- Ревью PR #9 (HEAD `2c13889`, CI 47052955836 — 7/7): CHANGES_REQUIRED, одно замечание F1. Решения D-020 по
  приоритету severity, fingerprint без кода, миграции `0002`, 409, аудитам до T-016 и golden с 21 находкой — ACCEPTED.
- F1: при одинаковом fingerprint и одинаковом наблюдении endpoint оставался один вариант, расхождение
  severity/confidence/CWE терялось. Исправлено: хранятся все уникальные варианты (`finding_occurrence`, ключ
  уникальности с `cwe_key = coalesce(cwe_id, 0)`), новых логических находок нет, формула fingerprint та же.
  Golden `conflicting_attributes` теперь содержит потерянный ранее вариант; добавлены 4 golden-случая и тесты
  хранения/API/целостности SQLite. Обоснование — D-020.
- Требование к T-017 записано в D-020 (совместимость версий нормализации, движка и сценария). T-017 не начат.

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
