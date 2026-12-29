#!/usr/bin/env bash
# Сквозная проверка GRAY_BOX и маркерная проверка секретов (T-030; REQ-112, REQ-113): backend, исполнитель, web-zap,
# gate и настоящие стенды catalog и helpdesk. Различие стендов — только манифест, область и секреты.
# Запуск на хосте Docker из корня worktree v0.2.0 (sudo, если docker требует root):
#   bash web/scripts/gray-check.sh [catalog|helpdesk ...]    # по умолчанию — оба; ресурсы удаляются при выходе
# Для каждого стенда:
#   1. успех: один вход, проверка сессии, маршруты, выход, контроль — COMPLETED, TERMINATED; защищённый маршрут 200;
#   2. BLACK_BOX той же области: защищённый маршрут — отказ стенда, входа нет, состояния сессии нет;
#   3. отмена после входа: новых маршрутов нет, сессия закрыта (выход и контроль) — CANCELLED, TERMINATED;
#   4. отзыв области после входа: новых запросов нет, в том числе выхода — FAILED/SCOPE_REVOKED, NOT_TERMINATED;
#   5. отказ входа (web/areas/negative/login-denied.yaml): один вход, повтора нет — FAILED/AUTH_FAILED;
#   6. маркеры (marker_scan.py): логин, пароль, тело формы, cookie сессии — ни на одной поверхности; положительные
#      контроли: файлы ZAP до очистки содержат маркеры, подложенный в копию каждой поверхности маркер находится.
# Результат для артефакта CI — web/.check-results/gray/<стенд>: только после успешной маркерной проверки.
# Положительный контроль Z5 обязателен: успех, отмена и отзыв без него — провал. Отмена и отзыв отправляются только после
# контроля этого же аудита, при удержанном стенде (docker pause) и доказанном учётом gate начатом обмене; новые запросы
# после этой границы — провал (gray_boundary.py). Нет условий — штатной остановки нет, только аварийная, сценарий — провал.
# Отзыв всегда проверяется с искусственно запаздывающим наблюдателем (REVOKE_LAG_S) — регрессия гонки CI 52234145576.
# Неподтверждённое снятие паузы, аварийная остановка или очистка — прекращение проверки (fatal), а не следующий прогон.
# Самопроверки, ожидаемый код — 1: GRAY_FAULT=no-control — наблюдатель ничего не находит; late-request — после снимка
# границы начинается ещё один запрос; stuck-pause — пауза стенда не снимается ни одним способом.
# Значения секретов не печатаются. Коды: 0 — пройдено; 1 — провал.
set -uo pipefail
cd "$(dirname "$0")/../.."
API="http://127.0.0.1:28000"
AC=(bash web/scripts/area-check.sh)
DC=(bash scripts/v02dev/dc.sh)
DENIED=web/areas/negative/login-denied.yaml
OUT=web/.check-results/gray
FAILS=0
WATCH_DEADLINE_S=90  # наблюдатель ZAP: предел timeout внутри контейнера, снаружи — на 10 с больше
HOLD_S=2             # ожидание контроля при одном удержании
CONTROL_MAX_MS=40000 # получение контроля целиком, все удержания
HOLD_FRESH_MS=1000   # снимок и остановка — только в начале удержания
HOLD_MAX_MS=4000     # предел удержания запроса, снимает сторож: меньше срока запроса исполнителя (5 с) и обмена gate (6 с)
REVOKE_LAG_S=4
export CALL_MAX_S=30
TMPD="$(mktemp -d)"  # 0700; общий umask не меняется: каталог подтверждений читает исполнитель
be=nulltrace-v02dev-backend-1
source web/scripts/web-mode-lib.sh
source web/scripts/stand-hold-lib.sh

# Разбор области и стека с подтверждением: код 0 — команды успешны и контейнеров не осталось.
teardown() {
  local rc=0 s left
  V02DEV_WEB="${STAND}" timeout -k 5 180 "${DC[@]}" down --remove-orphans >/dev/null 2>&1 || rc=1
  for s in "$@"; do timeout -k 5 180 "${AC[@]}" down "${s}" >/dev/null 2>&1 || rc=1; done
  left="$(docker ps -a --filter name=nulltrace-v02dev --format '{{.Names}}')" || rc=1
  [ "${rc}" = 0 ] && [ -z "${left}" ] && return 0
  echo "DIAG: очистка: код ${rc}, осталось: ${left:-нет}"; return 1
}
fatal() { fail "$* — проверка прекращена"; exit 1; }
cleanup() {  # код завершения; отказ очистки — код 1
  local rc="$1"; trap - EXIT; trap '' TERM INT HUP
  # Снятие паузы не подтверждено — стенд удаляется принудительно: контейнер создан этой проверкой.
  if ! release_stand && [ -n "${HELD}" ]; then docker rm -f "${HELD}" >/dev/null 2>&1; echo "DIAG: стенд на паузе удалён: $(stand_state "${HELD}")"; fi
  stop_watch
  teardown catalog helpdesk || { echo "FAIL: очистка не подтверждена"; rc=1; }
  rm -rf "${TMPD}"
  exit "${rc}"
}
trap 'cleanup $?' EXIT; trap 'exit 143' TERM; trap 'exit 130' INT HUP

# Каждый вызов клиента docker ограничен по времени; при удержанном стенде — DOCKER_MAX_S=2.
docker() { timeout -k 2 "${DOCKER_MAX_S:-120}" docker "$@"; }
if [ "${GRAY_FAULT:-}" = stuck-pause ]; then
  engine() { [ "$2" != unpause ] && curl -sf --max-time 2 --unix-socket /var/run/docker.sock -X POST "http://docker/containers/$1/$2" >/dev/null; }
  docker() { [ "$1" != unpause ] && timeout -k 2 "${DOCKER_MAX_S:-120}" docker "$@"; }
fi
role_id() { docker ps -q --filter "label=org.nulltrace.area=${STAND}" --filter "label=org.nulltrace.area.role=$1" | head -n 1; }
manifest() { python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); print(eval(sys.argv[2], {"d": d}))' "web/stands/${STAND}/manifest.json" "$1"; }
session_of() { call GET "/v1/audits/$1" >/dev/null; field 'd["session_state"]'; }
logins() { docker logs "$(role_id stand)" 2>&1 | grep -c '^login-attempt ' || true; }
since() { stand_log "${STAND}" | grep '^request ' | tail -n +"$(( $1 + 1 ))" | sed 's/^request //' | tr '\n' ';'; }
start_gray() {  # цель → аудит GRAY_BOX, запущенный с билетом
  local profile id
  call GET "/v1/targets/$1/auth-profiles" >/dev/null; profile="$(field 'd[0]["id"]')"
  call POST /v1/audits "{\"target_id\":\"$1\",\"mode\":\"GRAY_BOX\",\"auth_profile_id\":\"${profile}\"}" >/dev/null
  id="$(field 'd["id"]')"; arm_audit "${id}"
  call POST "/v1/audits/${id}/start" >/dev/null; echo "${id}"
}
# Файлы ZAP во время прогона: cookie сессии и наличие логина и пароля — положительный контроль Z5. $1 — запаздывание, с:
# пауза после первого появления cookie (модель медленного прохода).
watch_zap() {
  rm -f "${TMPD}/before"
  python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["username"]); print(d["password"])' "${CREDS}" \
    | timeout -k 2 "$(( WATCH_DEADLINE_S + 10 ))" docker exec -i -e "LAG=${1:-0}" -e "FAULT=${GRAY_FAULT:-}" "$(role_id zap)" \
      timeout -k 2 "${WATCH_DEADLINE_S}" sh -c '
read -r u; read -r p  # значения — [A-Za-z0-9-] (generate-stand-secrets.sh)
# Один проход по каталогу сессии: при короткой отмене ZAP очищается между отдельными поисками.
while :; do
  f="$(grep -rhaoE "(hd_session|shop\.sid)=[A-Za-z0-9_-]{32}|${u}|${p}" /home/zap/.ZAP/session 2>/dev/null)"
  [ "${FAULT}" != no-control ] || f=""
  c="$(echo "${f}" | grep -E "^(hd_session|shop\.sid)=" | head -n 1)"
  if [ -n "${c}" ] && [ "${LAG}" -gt 0 ]; then sleep "${LAG}"; LAG=0; continue; fi
  nu="$(echo "${f}" | grep -cxF -- "${u}")"; np="$(echo "${f}" | grep -cxF -- "${p}")"
  if [ -n "${c}" ] && [ "${nu}" -gt 0 ] && [ "${np}" -gt 0 ]; then echo "${c#*=} ${nu} ${np}"; exit 0; fi
  sleep 0.05
done' >"${TMPD}/before" 2>/dev/null & WATCH=$!
}
# Завершение наблюдателя: timeout снимает клиента docker не позже 2 с после сигнала; процесс в контейнере — по своему пределу.
stop_watch() { [ -z "${WATCH:-}" ] || { kill "${WATCH}" 2>/dev/null; wait "${WATCH}" 2>/dev/null; WATCH=""; }; }
wait_control() {  # предел, с — контроль получен
  local end=$(( $(now_ms) + $1 * 1000 ))
  until [ -s "${TMPD}/before" ]; do [ "$(now_ms)" -lt "${end}" ] || return 1; sleep 0.05; done
}
next_request() {  # отдать ровно удержанный запрос: ответ — миллисекунды, следующий шаг — не раньше чем через 0,25 с
  local id="${HELD}"; release_stand || return 1; sleep 0.1; hold_stand "${id}"
}
let_go() {  # прогон — снять удержание: не подтверждено — прекращение проверки, просрочка — провал сценария
  release_stand && return 0
  [ -z "${HELD}" ] || fatal "$1: снятие паузы стенда не подтверждено"
  fail "$1: запрос удержан ${HELD_FOR} мс, предел ${HOLD_MAX_MS}"; return 1
}
probe_held() { DOCKER_MAX_S=2 docker exec -i -e "GATE_CTL=$2" "$1" python3 - held 1.5 <web/scripts/gate_probe.py; }
# Удержать прогон, пока наблюдатель не получит контроль; последний маршрут не отдаётся. Успех — стенд удержан не дольше
# HOLD_FRESH_MS, вход и проверка сессии выполнены, контроль есть.
hold_for_control() {  # число запросов до аудита, число маршрутов; причина отказа — WHY
  local h id end; id="$(role_id stand)"; end=$(( $(now_ms) + CONTROL_MAX_MS ))
  WHY="вход не дошёл до стенда"; wait_hits "${STAND}" "$(( $1 + 1 ))" || return 1  # вход: cookie уже в файлах ZAP
  WHY="пауза стенда не подтверждена"; hold_stand "${id}" || return 1
  while :; do
    h="$(( $(DOCKER_MAX_S=2 hits "${STAND}") - $1 ))"
    WHY="наблюдатель не успел до последнего маршрута (${h})"; [ "${h}" -le "$2" ] || return 1  # вход, проверка, маршруты без последнего
    WHY="срок ожидания ${CONTROL_MAX_MS} мс (запросов ${h})"; [ "$(now_ms)" -lt "${end}" ] || return 1
    if [ -s "${TMPD}/before" ] && [ "${h}" -ge 2 ] && [ "$(held_ms)" -le "${HOLD_FRESH_MS}" ]; then return 0; fi
    # Строка журнала стенда может появиться позже ответа: счёт без прироста — не отказ, пределы — маршруты и срок.
    wait_control "${HOLD_S}"
    WHY="удержание ${HELD_FOR} мс или пауза не подтверждены"; next_request || return 1
  done
}
# Аварийная остановка: условий для штатной нет, сценарий уже провален. Прогон должен закончиться доказанно — иначе
# следующий аудит недопустим.
abort_run() {  # прогон, аудит
  local code final
  let_go "$1"; stop_watch
  code="$(call POST "/v1/audits/$2/cancel")"; final="$(wait_final "$2" 40)"
  echo "DIAG: $1: аварийная остановка, сценарий не засчитан: cancel ${code}, итог ${final}"
  [[ "${code}" =~ ^(202|409)$ ]] || fatal "$1: аварийная отмена не принята (${code})"
  [[ "${final}" =~ ^(CANCELLED|FAILED|COMPLETED)\  ]] || fatal "$1: прогон не завершён (${final})"
}
# Штатная остановка после входа: контроль → начатый обмен по учёту gate → аудит RUNNING → запрос остановки → исполнитель
# её получил → стенд продолжает. Любой отказ — провал и аварийная остановка. STOP_AT — число запросов стенда до остановки.
stop_held() {  # прогон, аудит, запросов до аудита, маршрутов, код, строка журнала исполнителя, путь API → 0 — засчитано
  local name="$1" id="$2" why="" got before="${SURF}/ledger/${7##*/}-before.json" f0="${FAILS}" code ex ctl
  ex="$(role_id executor)"; ctl="$(gate_ctl "$(role_id gate)")"
  hold_for_control "$3" "$4" || { fail "${name}: положительный контроль до остановки не получен: ${WHY}"; abort_run "${name}" "${id}"; return 1; }
  add_cookie "${name}"
  probe_held "${ex}" "${ctl}" >"${before}"
  why="$(python3 -I web/scripts/gray_boundary.py open "${before}")" || fail "${name}: начатый обмен не доказан: ${why}"
  if [ "${GRAY_FAULT:-}" = late-request ]; then
    next_request; probe_held "${ex}" "${ctl}" >"${TMPD}/late.json"
    python3 -I web/scripts/gray_boundary.py open "${TMPD}/late.json" && echo "DIAG: ${name}: после снимка начат ещё один обмен"
  fi
  STOP_AT="$(DOCKER_MAX_S=2 hits "${STAND}")"
  got="$(CALL_MAX_S=1 audit_state "${id}")"
  [ "${got}" = "RUNNING None" ] || fail "${name}: аудит до остановки не выполняется (${got})"
  [ "$(stand_state "${HELD}")" = paused ] && [ "$(held_ms)" -lt "${HOLD_MAX_MS}" ] || fail "${name}: удержание не подтверждено до остановки"
  [ "${FAILS}" = "${f0}" ] || { abort_run "${name}" "${id}"; return 1; }
  ok "${name}: контроль получен, обмен начат, аудит выполняется — остановка отправляется"
  code="$(CALL_MAX_S=1 call POST "$7")"; got=1
  [ "${code}" != "$5" ] || { await_stop_ack "${ex}" "job ${id} $6" && got=0; }
  let_go "${name}"
  check "${code}" "$5" "${name}: остановка принята после входа"
  check "${got}" 0 "${name}: исполнитель получил остановку при удержанном стенде"
  [ "${FAILS}" = "${f0}" ] || { abort_run "${name}" "${id}"; return 1; }
  ok "${name}: запрос удержан ${HELD_FOR} мс (предел ${HOLD_MAX_MS}), снятие паузы подтверждено"
}
gate_ctl() { docker inspect "$1" | python3 -I -c 'import json,sys; n=json.load(sys.stdin)[0]["NetworkSettings"]["Networks"]; print(next(v["IPAddress"] for k, v in n.items() if k.endswith("_ctl-net")))'; }
boundary() {  # прогон, cancel|revoke, учёт (имя collect_area), выход, контроль
  local why
  if why="$(since "${STOP_AT}" | python3 -I web/scripts/gray_boundary.py verify "${SURF}/ledger/$2-before.json" \
    "${SURF}/ledger/$3.json" "web/stands/${STAND}/manifest.json" "$2" "$4" "$5")"; then ok "$1: граница остановки: ${why}"
  else fail "$1: граница остановки: ${why}"; fi
}
collect_area() {  # поверхности области после прогона: учёт gate, tmpfs ZAP и исполнителя, журналы, inspect
  local role id d="${SURF}"
  for role in stand executor zap gate; do
    id="$(role_id "${role}")"
    docker logs "${id}" >"${d}/logs/$1-${role}.log" 2>&1
    docker inspect "${id}" >"${d}/inspect/$1-${role}.json"
  done
  local ctl; ctl="$(gate_ctl "$(role_id gate)")"
  docker exec -i -e "GATE_CTL=${ctl}" "$(role_id executor)" python3 - events <web/scripts/gate_probe.py >"${d}/ledger/$1.json"
  check "$(python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d.get("problems"), any(e.get("action") == "login" for e in d.get("events", [])))' "${d}/ledger/$1.json")" \
    "[] True" "учёт gate получен полностью: вход отмечен действием, тело не записано"
  mkdir -p "${d}/zap/$1" "${d}/executor/$1"
  docker exec "$(role_id zap)" tar -C / -cf - home/zap tmp 2>/dev/null | tar -xf - -C "${d}/zap/$1" 2>/dev/null
  docker exec "$(role_id executor)" python3 -c '
import sys, tarfile
with tarfile.open(fileobj=sys.stdout.buffer, mode="w|") as t:
    t.add("/tmp"); t.add("/run/nulltrace-attest")' 2>/dev/null | tar -xf - -C "${d}/executor/$1" 2>/dev/null
}
add_cookie() {  # перехваченная cookie → маркер; $1 — имя прогона
  local rc=0 c u p; wait "${WATCH}" 2>/dev/null || rc=$?; WATCH=""
  read -r c u p <"${TMPD}/before" || true
  if [ "${rc}" = 0 ] && [ -n "${c:-}" ] && [ "${u}" -gt 0 ] && [ "${p}" -gt 0 ] && ! grep -qxF -- "${c}" "${TMPD}/cookies"; then
    ok "$1: до очистки файлы ZAP содержат логин, пароль и cookie (положительный контроль)"
    printf '%s\n' "${c}" >>"${TMPD}/cookies"
  else fail "$1: положительный контроль ZAP до очистки не получен"; fi
}

run_stand() {
  STAND="$1"; CREDS="web/.secrets-v02dev/${STAND}/stand_credentials.json"; SURF="${TMPD}/${STAND}"
  mkdir -p "${SURF}"/{logs,inspect,ledger,zap,executor,api,sqlite}; : >"${TMPD}/cookies"
  rm -rf "${OUT:?}/${STAND}"; FAILS0="${FAILS}"
  local routes login verify logout post T A B n0 l0 rev plain
  mapfile -t routes < <(manifest '"\n".join(r["route_id"] for r in d["routes"])')
  login="$(manifest '"POST %s %d" % (d["auth"]["login"]["path"], d["auth"]["login"]["expected_status"])')"
  verify="$(manifest '"GET %s %d" % (d["auth"]["verify"]["path"], d["auth"]["verify"]["expected_status"])')"
  logout="$(manifest '"POST %s %d" % (d["auth"]["logout"]["path"], d["auth"]["logout"]["expected_status"])')"
  post="$(manifest '"GET %s %d" % (d["auth"]["post_logout_verify"]["path"], d["auth"]["post_logout_verify"]["expected_status"])')"
  # Журнал стенда называет отказ в защищённой странице helpdesk <denied>, а не путём.
  [ "${STAND}" = catalog ] || post="GET <denied> 401"

  echo "# ${STAND}"
  "${AC[@]}" up "${STAND}" >/dev/null && "${AC[@]}" check "${STAND}" >"${TMPD}/check" 2>&1 \
    || { fail "область ${STAND}: up/check: $(tail -n 3 "${TMPD}/check" 2>/dev/null)"; return; }
  V02DEV_WEB="${STAND}" "${DC[@]}" up --build --detach --wait >/dev/null 2>&1 || { fail "стек v02dev web:${STAND}"; return; }
  T="$(approved_target "${routes[@]}")" || { fail "approve"; return; }

  echo "## 1. Успешный аудит GRAY_BOX"
  n0="$(hits "${STAND}")"; l0="$(logins)"; watch_zap
  A="$(start_gray "${T}")"; sealed_ok "${A}"
  check "$(wait_final "${A}") $(session_of "${A}")" "COMPLETED None TERMINATED" "аудит завершён, сессия закрыта"
  add_cookie "успех"
  wait_hits "${STAND}" "$(( n0 + ${#routes[@]} + 4 ))" || fail "успех: запросы не дождались"
  local seq; seq="$(since "${n0}")"
  check "$(tr -cd ';' <<<"${seq}" | wc -c)" "$(( ${#routes[@]} + 4 ))" "стенд получил ровно запросы плана"
  check "$(cut -d';' -f1-2 <<<"${seq}")" "${login};${verify}" "вход и проверка сессии — первыми"
  check "$(rev <<<"${seq}" | cut -d';' -f2-3 | rev)" "${logout};${post}" "выход и контроль — последними"
  check "$(( $(logins) - l0 ))" 1 "попытка входа одна"
  check "$(grep -cE '^GET [^ ]+ (401|403)$' <<<"$(tr ';' '\n' <<<"${seq}")")" 1 "защищённые маршруты доступны; отказ — только контрольный"
  check "$(stored_results "${A}")" "nulltrace-norm/2 steps=${#routes[@]} findings>0 v2" "результаты маршрутов сохранены"
  collect_area success

  echo "## 2. BLACK_BOX той же области"
  n0="$(hits "${STAND}")"; l0="$(logins)"
  B="$(new_audit "${T}")"; arm_audit "${B}"; call POST "/v1/audits/${B}/start" >/dev/null; sealed_ok "${B}"
  check "$(wait_final "${B}") $(session_of "${B}")" "COMPLETED None None" "BLACK_BOX завершён, сессии нет"
  wait_hits "${STAND}" "$(( n0 + ${#routes[@]} ))" || fail "BLACK_BOX: запросы не дождались"
  check "$(( $(logins) - l0 )) $(since "${n0}" | tr ';' '\n' | grep -cE ' (401|403)$' | sed 's/^[1-9].*/denied/')" "0 denied" \
    "входа нет; защищённые маршруты отвечают отказом"

  echo "## 3. Отмена после входа"
  n0="$(hits "${STAND}")"; l0="$(logins)"; watch_zap
  A="$(start_gray "${T}")"
  if stop_held "отмена" "${A}" "${n0}" "${#routes[@]}" 202 "stop requested" "/v1/audits/${A}/cancel"; then
    check "$(wait_final "${A}") $(session_of "${A}")" "CANCELLED None TERMINATED" "аудит отменён, сессия закрыта"
    sleep 0.5; seq="$(since "${n0}")"
    check "$(rev <<<"${seq}" | cut -d';' -f2-3 | rev)" "${logout};${post}" "после отмены — только выход и контроль"
    check "$(( $(logins) - l0 ))" 1 "отмена: вход один"
    check "$([ "$(tr -cd ';' <<<"${seq}" | wc -c)" -lt "$(( ${#routes[@]} + 4 ))" ] && echo меньше)" меньше "маршруты выполнены не все"
    collect_area cancel
    boundary "отмена" cancel cancel "${logout}" "${post}"
  fi
  # Пауза стенда — изменение участника области: прежнее подтверждение недействительно (arm отказывает), нужен новый check.
  "${AC[@]}" check "${STAND}" >"${TMPD}/check" 2>&1 || fatal "область после отмены: check: $(tail -n 3 "${TMPD}/check")"

  echo "## 4. Отзыв области после входа"
  n0="$(hits "${STAND}")"; l0="$(logins)"; watch_zap "${REVOKE_LAG_S}"
  A="$(start_gray "${T}")"; call GET "/v1/targets/${T}/revisions" >/dev/null; rev="$(field 'd[0]["id"]')"
  if stop_held "отзыв" "${A}" "${n0}" "${#routes[@]}" 200 "area revoked" "/v1/targets/${T}/revisions/${rev}/revoke"; then
    check "$(wait_final "${A}") $(session_of "${A}")" "FAILED SCOPE_REVOKED NOT_TERMINATED" "итог отзыва; завершение сессии не доказано"
    sleep 1; seq="$(since "${n0}")"
    check "$(grep -cF "${logout% *}" <<<"${seq}") $(( $(logins) - l0 ))" "0 1" "после отзыва выхода и новых входов нет"
    collect_area revoke
    boundary "отзыв" revoke revoke "${logout}" "${post}"
  fi

  echo "## 5. Отказ входа"
  AREA_OVERRIDES="${DENIED}" "${AC[@]}" up "${STAND}" >/dev/null \
    && AREA_OVERRIDES="${DENIED}" "${AC[@]}" check "${STAND}" >"${TMPD}/check" 2>&1 || fatal "область с отказом входа: up/check"
  T="$(approved_target "${routes[@]}")" || fail "approve"
  n0="$(hits "${STAND}")"; A="$(start_gray "${T}")"
  check "$(wait_final "${A}") $(session_of "${A}")" "FAILED AUTH_FAILED NOT_TERMINATED" "вход отклонён"
  sleep 0.5; check "$(since "${n0}" | tr -cd ';' | wc -c) $(logins)" "1 1" "один запрос входа, повтора и маршрутов нет"
  collect_area denied

  echo "## 6. Маркеры"
  markers_check
}

markers_check() {
  local p d="${SURF}"
  # Успех, отмена, отзыв: без cookie любого из них поиск неполон и поверхности не считаются проверенными.
  check "$(sort -u "${TMPD}/cookies" | grep -c .)" 3 "маркеры cookie всех прогонов с сессией получены"
  [ "${FAILS}" = "${FAILS0}" ] || { fail "маркерная проверка не выполнена: есть провалы прогонов"; return; }
  for p in $(python3 -I - "${API}" <<'PY'
import json, sys, urllib.request
api = sys.argv[1]
get = lambda p: json.load(urllib.request.urlopen(api + p))
out = ["/v1/web-stands", "/v1/targets?limit=100", "/v1/audits?limit=100", "/openapi.json"]
for t in get("/v1/targets?limit=100")["items"]:
    out += [f"/v1/targets/{t['id']}/revisions", f"/v1/targets/{t['id']}/auth-profiles"]
for a in get("/v1/audits?limit=100")["items"]:
    out += [f"/v1/audits/{a['id']}{s}" for s in ("", "/plan", "/summary", "/endpoints?limit=100", "/findings?limit=100")]
    out += [f"/v1/audits/{a['id']}/report?format={f}" for f in ("json", "html")]
print("\n".join(out))
PY
  ); do curl -sS --max-time 60 "${API}${p}" >"${d}/api/$(tr -c 'A-Za-z0-9\n' _ <<<"${p}")"; done
  docker cp "${be}:/data/." "${d}/sqlite/" >/dev/null 2>&1
  for p in $(docker ps -a --filter label=com.docker.compose.project=nulltrace-v02dev --format '{{.Names}}'); do
    docker logs "${p}" >"${d}/logs/${p}.log" 2>&1; docker inspect "${p}" >"${d}/inspect/${p}.json"
  done
  mkdir -p "${d}/git" "${d}/ci"
  git -c safe.directory='*' ls-files -co --exclude-standard -z | tar --null --ignore-failed-read -T - -cf - 2>/dev/null | tar -xf - -C "${d}/git"
  # Артефакт CI: сводные ответы API и журналы областей; плюс журналы check.sh этого запуска.
  mkdir -p "${d}/artifact"; cp -r "${d}/api" "${d}/logs" "${d}/ledger" "${d}/artifact/"
  cp -r "${d}/artifact/." "${d}/ci/"; cp web/.check-results/*.log "${d}/ci/" 2>/dev/null
  python3 -I - "${CREDS}" "web/stands/${STAND}/manifest.json" "${TMPD}/cookies" >"${TMPD}/markers" <<'PY'
import json, sys, urllib.parse
c = json.load(open(sys.argv[1]))
f = json.load(open(sys.argv[2]))["auth"]["form_fields"]
m = {"login": c["username"], "password": c["password"]}
m["body"] = urllib.parse.urlencode([(f["username"], c["username"]), (f["password"], c["password"])])
for i, line in enumerate(open(sys.argv[3]).read().split()):
    m[f"cookie-{i + 1}"] = line
print(json.dumps(m))
PY
  if python3 -I web/scripts/marker_scan.py "SQLite и WAL=${d}/sqlite" "ответы API=${d}/api" "журналы контейнеров=${d}/logs" \
    "учёт gate=${d}/ledger" "файлы ZAP после очистки=${d}/zap" "файлы исполнителя и подтверждения=${d}/executor" \
    "docker inspect=${d}/inspect" "подтверждения и печати=web/.attest-v02dev" "рабочее дерево Git=${d}/git" \
    "артефакты и журналы CI=${d}/ci" <"${TMPD}/markers"; then
    ok "маркеров нет ни на одной поверхности, все положительные контроли сработали"
    mkdir -p "${OUT}"; cp -r "${d}/artifact" "${OUT}/${STAND}"; chmod -R a+rX "${OUT}"
  else fail "маркерная проверка"; fi
}

bash web/scripts/test-stand-hold.sh >"${TMPD}/hold" 2>&1 || { fail "самопроверка stand-hold-lib.sh: $(grep FAIL "${TMPD}/hold")"; exit 1; }
python3 -I web/scripts/test_gray_boundary.py >"${TMPD}/boundary" 2>&1 || { fail "самопроверка gray_boundary.py: $(tail -n 3 "${TMPD}/boundary")"; exit 1; }
"${AC[@]}" build >/dev/null || { fail "сборка образов областей"; exit 1; }
STANDS=("$@"); [ "${#STANDS[@]}" -gt 0 ] || STANDS=(catalog helpdesk)
for STAND in "${STANDS[@]}"; do
  run_stand "${STAND}"
  teardown "${STAND}" || fatal "${STAND}: очистка после прогона не подтверждена"
done
if [ "${FAILS}" -ne 0 ]; then echo "GRAY-CHECK: ПРОВАЛ (${FAILS})"; exit 1; fi
echo "GRAY-CHECK: ПРОЙДЕН"
