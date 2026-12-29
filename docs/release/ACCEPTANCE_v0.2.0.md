# NULLTRACE v0.2.0 — финальная приёмка (T-032)

Матрица MUST (§1), проверка безопасности (§2), обновление и откат (§3), регрессии (§4), вывод (§5).
Требования — `docs/architecture/V0.2.0.md` §13. Уже принятые испытания не повторялись: доказательство — тест в репозитории
и задание CI, которое его выполняет на каждом коммите.

Задания CI: **BE** `backend`, **FE** `frontend`, **CO** `compose`, **LAB** `lab`, **LC** `lab-compose`,
**AA** `assessment-areas`; группы `assessment-areas-docker`: **interrupt**, **arm-web**, **gate**, **seal**, **zap-negative**,
**gray**, **ui**.

## 1. Матрица MUST

| ID | Реализация | Проверка | CI | Статус |
|---|---|---|---|---|
| REQ-101 `TRAINING_LAB` без изменений | лабораторный исполнитель и протокол v1 не менялись; веб — отдельные модули за `ExecutorRouter` | все тесты v0.1.0 (§4), golden `t016`/`t017` без изменений, `lab-check.sh`, `release-e2e-check.sh`; `test_training_lab_api_unchanged_with_web_executor` | BE, CO, LC | ВЫПОЛНЕНО |
| REQ-102 `WEB_APPLICATION` по манифесту, ≥ 2 стенда | `web/stands/{catalog,helpdesk}/manifest.json`, `nulltrace.web.manifests` | сквозной сценарий обоих стендов (`gray-check.sh`, `web-ui-check.sh`); в `backend/src`, `web/core`, `web/executor`, `web/gate` нет имён стендов (поиск 2026-12-28) | gray, ui | ВЫПОЛНЕНО |
| REQ-103 регистрация ≠ допуск | ревизии DRAFT/APPROVED/REVOKED | `test_audit_requires_approved_revision` (409 `SCOPE_NOT_APPROVED`), `test_approve_requires_executor_admission` | BE, ui | ВЫПОЛНЕНО |
| REQ-104 декларация ≠ доказательство | поле декларации, формулировки API, UI, отчётов | `test_target_declaration_must_be_json_true`, `test_revision_declaration_must_be_json_true`, golden отчётов `t031` | BE, FE, ui | ВЫПОЛНЕНО |
| REQ-105 источники — только из манифеста оператора | каталог манифестов `ro`; API принимает `stand_id`, `route_ids` | `test_register_rejects_unknown_manifest_items`, `test_register_rejects_invalid_input`, `test_executor_recomputes_digest_from_job_and_manifest`, `web/executor/tests/test_stand.py` | BE, LAB | ВЫПОЛНЕНО |
| REQ-106 изолированная область | сети `internal` + `isolated`; `area-check.sh`, `area_inspect.py` | `selftest` (ослабления, аннулирование, положительные контроли), `web-mode` (посторонний участник) | AA, arm-web | ВЫПОЛНЕНО с утверждённым отклонением: участников **четыре** — добавлен gate (топология A, T-028 §28.7.1); у ZAP нет маршрута к стенду |
| REQ-107 отказ при неподтверждённых границах | билет `area-ticket/2`, подтверждение, печать `area-seal/1` | `selftest-arm`, `web-mode`, `area-seal-check.sh` S1–S9 | arm-web, seal | ВЫПОЛНЕНО |
| REQ-108 DNS до и после прогона | `runner.resolve_a`, `_dns` | `test_resolve_against_local_dns` (локальный UDP-сервер DNS), `test_dns_mismatch_before_run…`, `test_dns_changed_during_run`; неоднозначный DNS в Docker — `web-mode-check.sh` п. d | LAB, arm-web | ВЫПОЛНЕНО. Проверяется имя web-zap; стенд адресуется IP из билета, его MAC сверяет gate |
| REQ-109 редиректы не выполняются | исполнитель не следует `Location`; gate допускает только заявленные запросы | `test_runner.py` (302, один запрос), `web-mode-check.sh` п. a, `web-zap-negative-check.sh` п. 9 | LAB, arm-web, zap-negative | ВЫПОЛНЕНО |
| REQ-110 отзыв | `FAILED/SCOPE_REVOKED` после подтверждённой остановки | `test_revoke_during_running_fails_after_confirmed_stop`, `test_revoked_scope_wins_over_results`, `gray-check.sh` (отзыв после входа) | BE, gray | ВЫПОЛНЕНО |
| REQ-111 GET/HEAD + действия входа; только пассивный анализ | план, разрешения gate, проверка ZAP | `ascan/view/scanners` = [] обязателен для запуска (`test_zap.py`), точное сравнение событий стенда (`zap-negative`, `gray`), `gate-e2e` | LAB, gate, zap-negative, gray | ВЫПОЛНЕНО |
| REQ-112 секреты — только слоты | файлы секретов исполнителя и стенда | `gray-check.sh` и `web-ui-check.sh`: маркеры в SQLite, API, отчётах, журналах с положительным контролем; Gitleaks | gray, ui, secrets-scan | ВЫПОЛНЕНО |
| REQ-113 один вход | `AUTH_LOGIN` — один шаг, повторов нет | `test_session.py`; счётчик событий входа стенда = 1 в `gray-check.sh`, включая отказ входа | LAB, gray | ВЫПОЛНЕНО |
| REQ-114 `norm/2`, только шаблоны | `web_normalization.py` | golden `t029`, `test_parameter_values_are_not_stored`, `test_web_job_contains_only_templates` | BE | ВЫПОЛНЕНО |
| REQ-115 сравнимость, неизменяемый план | `nulltrace-diff/2`, `AuditPlan` | `test_incompatibility`, `test_notices`, `test_plan_is_immutable_snapshot`, `test_tampered_snapshot_is_refused…`; golden `diff/1` без изменений | BE, ui | ВЫПОЛНЕНО |
| REQ-116 границы ресурсов | лимиты `web/areas/*.yaml`, `B_gate`, `D_gate`, лимиты наблюдений | в каждом `check` и `verify` по `docker inspect`: CPU, память, PID, точный состав и размер tmpfs, `ZAP_HEAP` (`limit_problems`, `heap_problems`); ослабления `tmpfs-missing`, `tmpfs-size`, `zap-heap` в `selftest`; `zap-negative` п. 4–6 и 8; `test_findings_limit` | AA, zap-negative, BE | ВЫПОЛНЕНО. Сверка добавлена в T-032; размеры монтирования и `-Xmx1024m` на обеих областях — `docs/research/evidence/T-032-REQ-116-limits.txt` |
| REQ-117 изоляция разработки | проект и теги `v02dev`, `compose_guard.py` | снимки до и после: `docs/research/evidence/T-032-REQ-117-{before,after}.txt` — отличается только `started_at` (перезапуск WSL) | AA (обёртки) | ВЫПОЛНЕНО |
| REQ-118 `nulltrace-report/2` | `reports/` | golden `t031`, `test_json_schema_files_match_models`, `web-ui-check.sh` (3 формата, схема, маркеры) | BE, ui | ВЫПОЛНЕНО |
| REQ-119 lab/web взаимоисключающие, один RUNNING | `dc.sh`, `switch-executor.sh`, уникальный индекс — **в пределах одного стека и его базы** | `test-switch-executor.sh`, `test_t027_router_recovery.py`, `test_t025_constraints.py`, `test_api_audits.py` | AA, BE | ВЫПОЛНЕНО с уточнением (D-025 п. 18): между основным стеком и `nulltrace-v02dev` технической блокировки нет, взаимоисключаемость обеспечивает оператор — `OPERATIONS.md` §6a |

Итог: 19 из 19 MUST выполнены; отклонение одно (REQ-106, четвёртый участник), утверждено архитектором в T-028.

## 2. Безопасность: зависимости и образы (2026-12-28)

Метод — как в `SUPPLY_CHAIN.md` §1: pip-audit 2.9.0 (OSV), npm audit, Trivy 0.68.2 (база 2026-12-28; HIGH и CRITICAL),
образы собраны заново без кэша, для nginx — официальный список advisories. Подробности — `SUPPLY_CHAIN.md` §7.

| Класс | Находка | Решение и обоснование |
|---|---|---|
| **BLOCKER — устранён** | nginx 1.30.8: шесть новых advisories (исправлены в 1.30.9) | CVE-2026-137663 — use-after-free при отбрасывании тела запроса. Условие достижимо: `client_max_body_size 64k` отбрасывает большие тела. Образ заменён на `nginx:1.30.9-alpine`, закреплён по digest; Trivy — 0 |
| **ACCEPTED RISK** | pillow 13.0.0, CVE-2026-137940 (зависимость fpdf2) | исправленной версии на PyPI нет. Ошибка — аварийное завершение в `ImageMath`; NULLTRACE не вызывает `ImageMath` и не встраивает изображения в отчёты |
| **ACCEPTED RISK** | 16 CVE Debian 13 без исправления: 11 прежних и 5 новых | условия эксплуатации в контейнерах не возникают — оценка каждой в `SUPPLY_CHAIN.md` §4 и §7. Два прежних CVE OpenSSL закрыты пересборкой (3.5.10) |
| **DEFERRED** | обновить pillow (13.1.0 ожидается 2027-01-02, по данным архитектора) и пакеты Debian после выхода исправлений; повторная проверка — перед тегом, если он позже 2026-12-31, и далее ежемесячно | исправлений сейчас нет |

Остальное: Python (web-core, web-executor, web-gate, lab-runner, training-app) — 0; npm (286 пакетов) — 0; образы frontend
и ZAP — 0; исправимых HIGH и CRITICAL в образах нет. Массового обновления зависимостей не было: изменён один образ.

**Действующая v0.1.0** использует тот же nginx 1.30.8 и остаётся уязвимой, пока её не обновят. Порт доступен только с
этой машины (`127.0.0.1`). Стабильный стек в T-032 не менялся; решение — за владельцем.

Гарантии области, Gate, ZAP, аутентификации, секретов, остановки и публикации подтверждены строками REQ-105…REQ-113,
REQ-116 и REQ-119 §1. Их код в T-032 не менялся; `area-check` стал строже — сверяет лимиты, tmpfs и heap ZAP. Проверено на обеих
областях: штатно — код 0; после `docker update --pids-limit 65` стенда `verify` возвращает 1.

## 3. Обновление и откат на отдельной копии данных

`.github/scripts/upgrade-rollback-check.sh` — ПРОЙДЕН, вывод — `docs/research/evidence/T-032-upgrade-rollback.txt`.
Данные: копия стабильной БД (Online Backup, том подключён только для чтения) плюс настоящие BLACK_BOX, GRAY_BOX и
сравнение, выполненные образами v0.1.0 в отдельном проекте.

| Требование | Результат |
|---|---|
| резервная копия средствами v0.1.0 | создана; `integrity_check` и внешние ключи — в порядке; после всей проверки SHA-256 прежний |
| миграции до 0006 | 0003 → 0006, стек v0.2.0 запущен |
| исторические аудиты, `norm/1`, `diff/1`, `report/1` | 22 документа API (цели, 3 аудита, сравнение, отчёты JSON) совпали по всем полям v0.1.0; в API добавлены 7 новых полей. Время выпуска отчёта и версия программы из сравнения исключены. HTML и PDF формируются |
| v0.1.0 на схеме 0006 | не запускается: `Can't locate revision identified by '0006'` |
| откат восстановлением копии | v0.1.0 работает, 22 документа совпали без отличий |
| опасное понижение схемы | 0006 → 0005, 0004, 0003 отклонено на копии БД с 19 снимками и 19 итогами сессий; данные не изменились |

Не входит в CI: нужны образы v0.1.0. Обновление через паузу питания или сбой ВМ не проверялось.

## 4. Регрессии v0.1.0

- Из 419 тестовых функций backend и лаборатории v0.1.0 не удалена ни одна; сейчас их 594. Тесты frontend: 59 → 68.
- Golden `t016` и `t017` не изменены; из заданий CI v0.1.0 не убран ни один шаг, добавлены задания областей оценки.
- Полный CI: проверенный HEAD `7974681` — 52219524772, коммит слияния `af4ad21` — 52222085995; оба 18/18.

## 5. Остаточные риски

1. Веб-аудит работает в стеке с именем разработки `nulltrace-v02dev` и отдельной базой. Блокировка RUNNING на два стека не
   распространяется: не запускать аудиты в обоих сразу — обязанность оператора (`OPERATIONS.md` §6a).
2. Каждый веб-аудит требует действий оператора: `arm` и `seal`.
3. Полная проверка производных записей по digest снимка не реализована (`KNOWN_LIMITATIONS.md`).
4. CVE без исправлений — §2.
   Дополнение 2026-12-29: на post-merge CI 52234145576 (`f13d7ae`) для отзыва на helpdesk не получен положительный контроль
   REQ-112 — гонка в `gray-check.sh`, воспроизведена и устраняется отдельным PR (`docs/research/evidence/T-032-gray-race.txt`).
   Продуктовый код не менялся.
   Дополнение 2026-12-29 (2): на post-merge CI 52459204094 (`a5e8707`) упал `test_area_seal.py`. Наблюдатель `area-seal/1` из
   v0.2.0 мог отложить сигнал остановки или предельный срок до следующего события Docker. Ложная печать PASS не обнаружена:
   выпуск требует нового барьера, а он такого наблюдателя завершает. Исправляется отдельным PR
   (`docs/research/evidence/T-032-seal-watch-signal.txt`).
5. Стабильная v0.1.0 до обновления остаётся на nginx 1.30.8.
