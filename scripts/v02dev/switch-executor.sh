#!/usr/bin/env bash
# Переключение режима исполнителя разработки v0.2.0 (T-027 §8): lab ↔ web — только после ПОДТВЕРЖДЁННОЙ остановки
# прежнего исполнителя. Из корня worktree v0.2.0 на хосте Docker:
#   bash scripts/v02dev/switch-executor.sh lab
#   bash scripts/v02dev/switch-executor.sh web catalog|helpdesk
# Порядок (любой неуспех — отказ, код 1; уже выполненные шаги не откатываются, состояние сообщается):
#   0. Текущий режим. Контейнера backend нет (none) — только если доказано отсутствие прежнего исполнителя: нет
#      ни одного контейнера проекта v02dev (в т. ч. lab-runner, zap, training-app) и ни одного участника областей.
#   1. RUNNING-аудитов нет (API 127.0.0.1:28000; API недоступен — состояние неизвестно, отказ). Аудит со
#      статусом RUNNING сначала останавливают (cancel) и дожидаются конечного статуса (D-017).
#   2. backend остановлен и shutdown подтверждён: контейнер завершился с кодом 0, в журнале нет
#      «audit stop not confirmed» (иначе RUNNING мог остаться — D-016 п. 4, отказ). Затем стек v02dev удаляется
#      (dc.sh down; volume data сохраняется).
#   3. Исполнитель прежнего режима остановлен и это подтверждено: lab — контейнеров lab-runner, zap, training-app
#      проекта нет; web — области прежнего режима удалены (area-check.sh down: исполнитель, подтверждение, билет).
#   4. Новый режим: web — область поднята и подтверждена (area-check.sh up, check); затем стек v02dev в новом режиме
#      (dc.sh up --wait; V02DEV_LAB=1 или V02DEV_WEB=<область>).
#   5. Recovery нового backend: журнал прочитан, в нём нет заблокированных (blocked) и неподтверждённых (unconfirmed)
#      аудитов (backend пишет строку recovery до готовности; --wait дожидается готовности).
# Fail-closed (V2-13): любое чтение состояния Docker (inspect, ps, logs) с ошибкой — отказ; ошибка чтения не считается
# отсутствием ресурса, отсутствием записи в журнале или отсутствием блокировки.
# Перезапуск backend в том же режиме переключением не является и этим скриптом не выполняется.
set -uo pipefail
cd "$(dirname "$0")/../.."
API="http://127.0.0.1:28000"
DC=(bash scripts/v02dev/dc.sh)
AC=(bash web/scripts/area-check.sh)
PROJECT=nulltrace-v02dev
BE="${PROJECT}-backend-1"
LAB_SERVICES=(lab-runner zap training-app)

die() { echo "ОТКАЗ: $*" >&2; exit 1; }
step() { echo "== $*"; }

target="${1:-}"; area="${2:-}"
case "${target}" in
  lab) [ -z "${area}" ] || die "режим lab без области" ;;
  web) case "${area}" in catalog | helpdesk) ;; *) die "режим web: область catalog или helpdesk" ;; esac ;;
  *) sed -n '2,5p' "$0" >&2; exit 2 ;;
esac

ids() {  # docker ps -aq с фильтрами; ошибка чтения — код 1 (не «пусто»)
  local out
  out="$(docker ps -aq "$@" 2>/dev/null)" || return 1
  printf '%s' "${out}"
}
be_logs() {  # журнал backend; ошибка чтения — код 1
  local out
  out="$(docker logs "${BE}" 2>&1)" || return 1
  printf '%s\n' "${out}"
}
current_mode() {  # режим backend: lab | web:<область> | unavailable | none; ошибка чтения — код 1
  local be env vol
  be="$(ids --filter "name=^${BE}\$")" || return 1
  if [ -z "${be}" ]; then echo none; return 0; fi
  env="$(docker inspect "${BE}" --format '{{range .Config.Env}}{{println .}}{{end}}' 2>/dev/null)" || return 1
  env="$(sed -n 's/^NULLTRACE_EXECUTOR=//p' <<<"${env}")"
  case "${env:-unavailable}" in
    web) vol="$(docker inspect "${BE}" --format '{{range .Mounts}}{{.Name}} {{end}}' 2>/dev/null)" || return 1
      vol="$(grep -o 'nulltrace-v02dev-area-[a-z]*_web-socket' <<<"${vol}" | head -n 1)"
      [ -n "${vol}" ] || return 1
      vol="${vol#nulltrace-v02dev-area-}"; echo "web:${vol%_web-socket}" ;;
    *) echo "${env:-unavailable}" ;;
  esac
}
running_audits() {  # число RUNNING-аудитов по всем страницам API; ошибка — код 1
  python3 -I - "${API}" <<'PY'
import json, sys, urllib.request
api, offset, running = sys.argv[1], 0, 0
while True:
    with urllib.request.urlopen(f"{api}/v1/audits?limit=100&offset={offset}", timeout=5) as r:
        page = json.load(r)
    running += sum(1 for a in page["items"] if a["status"] == "RUNNING")
    offset += len(page["items"])
    if not page["items"] or offset >= page["total"]:
        break
print(running)
PY
}
lab_left() { ids --filter "label=com.docker.compose.project=${PROJECT}" --filter "label=com.docker.compose.service=$1"; }

step "0. Текущий режим"
prev="$(current_mode)" || die "состояние Docker не прочитано — текущий режим неизвестен"
echo "Текущий режим: ${prev}; новый: ${target}${area:+:${area}}"
[ "${prev}" != "${target}${area:+:${area}}" ] || die "режим уже ${prev}: переключение не требуется"

if [ "${prev}" = none ]; then
  # backend нет — аудит не может выполняться только при отсутствии прежнего исполнителя и остатков стека.
  left="$(ids --filter "label=com.docker.compose.project=${PROJECT}")" || die "контейнеры проекта ${PROJECT} не прочитаны"
  [ -z "${left}" ] || die "backend нет, но остались контейнеры проекта ${PROJECT} — состояние не определено (dc.sh down)"
  left="$(ids --filter label=org.nulltrace.area)" || die "участники областей не прочитаны"
  [ -z "${left}" ] || die "backend нет, но остались участники областей (прежний исполнитель web) — area-check.sh down"
  echo "OK:   прежнего исполнителя и контейнеров стека нет"
else
  step "1. RUNNING-аудитов нет"
  n="$(running_audits)" || die "API ${API} недоступен — состояние аудитов неизвестно"
  [ "${n}" = 0 ] || die "RUNNING-аудитов: ${n}; остановите их (cancel) и дождитесь конечного статуса"

  step "2. Остановка backend с подтверждением shutdown"
  case "${prev}" in lab) mode_env=(V02DEV_LAB=1) ;; web:*) mode_env=(V02DEV_WEB="${prev#web:}") ;; *) mode_env=() ;; esac
  env "${mode_env[@]}" "${DC[@]}" stop backend >/dev/null || die "dc.sh stop backend"
  st="$(docker inspect "${BE}" --format '{{.State.Status}} {{.State.ExitCode}}' 2>/dev/null)" \
    || die "состояние backend после остановки не прочитано"
  [ "${st}" = "exited 0" ] || die "backend не завершился штатно: ${st}"
  logs="$(be_logs)" || die "журнал shutdown backend не прочитан — подтверждения остановки нет"
  ! grep -q 'audit stop not confirmed' <<<"${logs}" \
    || die "shutdown backend: остановка аудита не подтверждена (D-016) — переключение запрещено"
  [ "$(running_audits 2>/dev/null || echo stopped)" = stopped ] || die "API отвечает после остановки backend"
  env "${mode_env[@]}" "${DC[@]}" down --remove-orphans >/dev/null || die "dc.sh down"

  step "3. Остановка исполнителя прежнего режима с подтверждением"
  case "${prev}" in
    lab) for s in "${LAB_SERVICES[@]}"; do
        left="$(lab_left "${s}")" || die "контейнеры ${s} не прочитаны"
        [ -z "${left}" ] || die "контейнер ${s} не удалён"
      done
      echo "OK:   lab-runner, zap, training-app удалены" ;;
    web:*) "${AC[@]}" down "${prev#web:}" >/dev/null || die "area-check.sh down ${prev#web:}"
      left="$(ids --filter "label=org.nulltrace.area=${prev#web:}")" || die "участники области ${prev#web:} не прочитаны"
      [ -z "${left}" ] || die "участники области ${prev#web:} не удалены"
      echo "OK:   область ${prev#web:} удалена (исполнитель, подтверждение, билет)" ;;
    *) echo "OK:   исполнителя не было (${prev})" ;;
  esac
fi

step "4. Запуск в режиме ${target}${area:+ (область ${area})}"
if [ "${target}" = web ]; then
  "${AC[@]}" up "${area}" >/dev/null || die "area-check.sh up ${area}"
  "${AC[@]}" check "${area}" >/dev/null || die "area-check.sh check ${area}: границы области не подтверждены"
  V02DEV_WEB="${area}" "${DC[@]}" up --detach --wait --remove-orphans >/dev/null || die "dc.sh up (web)"
else
  V02DEV_LAB=1 "${DC[@]}" up --detach --wait --remove-orphans >/dev/null || die "dc.sh up (lab)"
fi

step "5. Recovery нового backend"
now="$(current_mode)" || die "состояние Docker не прочитано — режим нового backend неизвестен"
[ "${now}" = "${target}${area:+:${area}}" ] || die "backend в режиме ${now}"
logs="$(be_logs)" || die "журнал recovery backend не прочитан — отсутствие блокировок не доказано"
if grep -E 'recovery: .*(unconfirmed=[1-9]|blocked=[1-9])' <<<"${logs}"; then
  die "recovery: есть заблокированные или неподтверждённые аудиты (см. журнал backend)"
fi
echo "OK:   режим ${now}; recovery без блокировок"
