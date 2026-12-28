# NULLTRACE v0.2.0 — руководство оператора веб-аудита: check, arm, seal

Пользователь работает в интерфейсе; **оператор** — тот, у кого есть доступ к Docker на хосте. Он поднимает область,
подтверждает её изоляцию и выдаёт одноразовые билеты. Приложение и исполнитель доступа к Docker не имеют, поэтому
сами допуск выпустить не могут. Контракт — `docs/architecture/T-028-web-zap.md` §28.7, `T-027-web-transport-v2.md` §7.

Все команды — из корня рабочего каталога v0.2.0 на хосте Docker (в WSL — от root). `AREA` — `catalog` или `helpdesk`.

## 1. Подготовка (один раз)

```bash
docker build -t nulltrace-zap:v02dev lab/zap
bash web/scripts/area-check.sh build
bash web/scripts/generate-stand-secrets.sh       # локальные секреты стендов, ключи ZAP и gate; значения не печатаются
```

## 2. Режим web

```bash
bash scripts/v02dev/switch-executor.sh web AREA  # область: up + check; затем приложение в режиме web
```

Интерфейс — http://127.0.0.1:28080, API — http://127.0.0.1:28000. Возврат к учебной лаборатории —
`switch-executor.sh lab` (секреты: `LAB_SECRETS_DIR=lab/.secrets-v02dev bash lab/scripts/generate-lab-secrets.sh`).
Режимы взаимоисключающие; при RUNNING-аудите переключение отказывает.

**Важно:** `switch-executor.sh` видит только стек `nulltrace-v02dev`. Лабораторию основного стека (порт 8080) перед
веб-режимом останавливает оператор — [`OPERATIONS.md`](OPERATIONS.md) §6a.

## 3. Команды области

| Команда | Что делает | Когда |
|---|---|---|
| `area-check.sh up AREA` / `down AREA` | поднять / удалить область | `switch-executor.sh` делает сам |
| `area-check.sh check AREA` | полная проверка изоляции четырёх участников; при успехе — подтверждение на 24 ч | после `up`, после любого изменения или отказа |
| `area-check.sh verify AREA` | действительно ли подтверждение сейчас; при несоответствии оно удаляется | по желанию (`arm` и `seal` выполняют сами) |
| `area-check.sh arm AREA admit REVISION_ID ROUTE_SET_DIGEST` | билет на утверждение ревизии | перед «Утвердить» |
| `area-check.sh arm AREA execute AUDIT_ID PLAN_DIGEST` | билет на один запуск аудита | перед «Запустить» |
| `area-check.sh seal AREA AUDIT_ID` | печать: область за время прогона не менялась | сразу после «Запустить» |

Билет живёт **120 с** и действует один раз. Печать ждут **120 с** после окончания прогона; `seal` можно запустить сразу
после старта — команда дождётся завершения. Без печати аудит завершится `FAILED/EXECUTOR_ERROR`, результатов не будет.

## 4. Порядок одного аудита

```bash
API=http://127.0.0.1:28000/v1; AREA=catalog

# 1. Утверждение ревизии REVISION_ID (её показывает страница «Область» цели). Digest маршрутов считается по манифесту:
python3 -I - "$AREA" ROUTE_ID [ROUTE_ID ...] <<'PY'
import sys
sys.path.insert(0, "web/core/src")
from nulltrace_webcore.manifest import load_file
from nulltrace_webcore.plan import resolve_routes, route_set_digest
print(route_set_digest(resolve_routes(load_file(f"web/stands/{sys.argv[1]}/manifest.json"), sys.argv[2:])))
PY
bash web/scripts/area-check.sh arm "$AREA" admit REVISION_ID ROUTE_SET_DIGEST      # затем «Утвердить» в интерфейсе

# 2. Запуск созданного аудита AUDIT_ID (виден в адресе его страницы):
curl -fsS "$API/audits/AUDIT_ID/plan" | python3 -c 'import json,sys; print(json.load(sys.stdin)["plan_digest"])'
bash web/scripts/area-check.sh arm "$AREA" execute AUDIT_ID PLAN_DIGEST            # затем «Запустить»

# 3. Печать:
bash web/scripts/area-check.sh seal "$AREA" AUDIT_ID
```

Перед выдачей билета сверьте, что утверждаете именно тот набор маршрутов и план, о котором договорились: digest
связывает билет с содержанием, но решение принимает оператор.

## 5. Коды и отказы

| Код | `check`, `arm` | `seal` | Действие |
|---|---|---|---|
| 0 | подтверждено / билет выдан | печать выпущена и принята | — |
| 1 | граница нарушена, подтверждение удалено | область изменилась во время прогона либо печать не принята | разобраться в причине из вывода; `down`, `up`, `check` |
| 2 | подтвердить невозможно | печатать нечего (аудит не ждёт печати) | причина в выводе; при остатках прерванной проверки — `cleanup` |

| Симптом | Причина и действие |
|---|---|
| `arm`: «прогон ждёт печати» | предыдущий аудит не запечатан: выполните `seal` |
| Утверждение — 409 `ADMISSION_REJECTED` | билета `admit` нет, он истёк или выдан на другой набор маршрутов: снова `arm … admit` |
| Аудит `FAILED/EXECUTOR_START_FAILED` | билета `execute` нет, он истёк или выдан на другой план: новый аудит, `arm`, «Запустить» |
| 503 `EXECUTOR_UNAVAILABLE` | область не поднята или не подтверждена, либо приложение не в режиме web: `check`, затем §2 |
| `FAILED/EXECUTOR_ERROR` через 120 с после прогона | нет печати вовремя или она не принята: `check`, новый аудит |
| `FAILED/ANALYSIS_FAILED` | полнота анализа не подтверждена, результаты не сохранены: `check`, новый аудит |
| `FAILED/AUTH_FAILED` | вход на стенд не удался; повтора нет. Проверьте, что стенд и исполнитель подняты с одними секретами (`down`, `up`, `check`) |
| `FAILED/SCOPE_REVOKED` | ревизия отозвана: нужна новая ревизия |
| Аудит RUNNING, исполнитель недоступен | остановка не доказана — это намеренно; `down AREA`, `up AREA`, `check AREA` завершает его как прерванный |
| Состояние сессии «завершение не подтверждено» | предупреждение, а не ошибка: результаты действительны, сессия на стенде могла остаться активной |

Не удаляйте файлы `web/.attest-v02dev` вручную и не подключайте к сетям области другие контейнеры: проверка это
обнаружит и аннулирует подтверждение.

## 6. Завершение

```bash
V02DEV_WEB=AREA bash scripts/v02dev/dc.sh down            # данные сохраняются
bash web/scripts/area-check.sh down AREA
bash web/scripts/generate-stand-secrets.sh --remove       # по желанию
```
