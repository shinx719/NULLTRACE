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
# контроля этого же аудита: стенд приостановлен (docker pause), начатый запрос не завершается, следующий не начинается.
# Отзыв всегда проверяется с искусственно запаздывающим наблюдателем (REVOKE_LAG_S) — регрессия гонки CI 52234145576.
# GRAY_FAULT=no-control — самопроверка: наблюдатель ничего не находит, ожидаемый код — 1.
# Значения секретов не печатаются. Коды: 0 — пройдено; 1 — провал.
set -uo pipefail
cd "$(dirname "$0")/../.."
API="http://127.0.0.1:28000"
AC=(bash web/scripts/area-check.sh)
DC=(bash scripts/v02dev/dc.sh)
DENIED=web/areas/negative/login-denied.yaml
OUT=web/.check-results/gray
FAILS=0
WATCH_DEADLINE_S=90  # наблюдатель ZAP завершается сам: реальное время, а не число проходов
HOLD_S=3             # удержание одного запроса: меньше срока шага исполнителя (5 с) и обмена gate (6 с)
REVOKE_LAG_S=4
TMPD="$(mktemp -d)"  # 0700; общий umask не меняется: каталог подтверждений читает исполнитель
be=nulltrace-v02dev-backend-1
source web/scripts/web-mode-lib.sh

cleanup() {
  [ -z "${WATCH:-}" ] || kill "${WATCH}" 2>/dev/null
  release_stand
  V02DEV_WEB="${STAND}" "${DC[@]}" down --remove-orphans >/dev/null 2>&1
  "${AC[@]}" down catalog >/dev/null 2>&1; "${AC[@]}" down helpdesk >/dev/null 2>&1
  rm -rf "${TMPD}"
}
trap cleanup EXIT

role_id() { docker ps -q --filter "label=org.nulltrace.area=${STAND}" --filter "label=org.nulltrace.area.role=$1" | head -n 1; }
manifest() { python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); print(eval(sys.argv[2], {"d": d}))' "web/stands/${STAND}/manifest.json" "$1"; }
# Запрос, начатый до остановки: первый после отметки, если это маршрут, а не выход, — 1; иначе 0.
begun() { local f; f="$(since "$1" | cut -d';' -f1)"; [ -n "${f}" ] && [ "${f}" != "$2" ] && echo 1 || echo 0; }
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
    | docker exec -i -e "LAG=${1:-0}" -e "LIMIT=${WATCH_DEADLINE_S}" -e "FAULT=${GRAY_FAULT:-}" "$(role_id zap)" sh -c '
read -r u; read -r p  # значения — [A-Za-z0-9-] (generate-stand-secrets.sh)
end=$(( $(date +%s) + LIMIT ))
# Один проход по каталогу сессии: при короткой отмене ZAP очищается между отдельными поисками.
while [ "$(date +%s)" -lt "${end}" ]; do
  f="$(grep -rhaoE "(hd_session|shop\.sid)=[A-Za-z0-9_-]{32}|${u}|${p}" /home/zap/.ZAP/session 2>/dev/null)"
  [ "${FAULT}" != no-control ] || f=""
  c="$(echo "${f}" | grep -E "^(hd_session|shop\.sid)=" | head -n 1)"
  if [ -n "${c}" ] && [ "${LAG}" -gt 0 ]; then sleep "${LAG}"; LAG=0; continue; fi
  nu="$(echo "${f}" | grep -cxF -- "${u}")"; np="$(echo "${f}" | grep -cxF -- "${p}")"
  if [ -n "${c}" ] && [ "${nu}" -gt 0 ] && [ "${np}" -gt 0 ]; then echo "${c#*=} ${nu} ${np}"; exit 0; fi
  sleep 0.05
done
exit 1' >"${TMPD}/before" 2>/dev/null & WATCH=$!
}
# Пауза стенда — вызовом локального Docker API: запуск клиента docker занимает до секунды, и между «отпустить» и
# «остановить» успевали пройти несколько шагов.
engine() { curl -sf --max-time 5 --unix-socket /var/run/docker.sock -X POST "http://docker/containers/$1/$2" >/dev/null; }
hold_stand() { HELD="${1:-$(role_id stand)}"; engine "${HELD}" pause; }
release_stand() { local id="${HELD:-}"; HELD=""; [ -z "${id}" ] || engine "${id}" unpause || docker unpause "${id}" >/dev/null 2>&1; }
wait_control() {  # предел, с — контроль получен
  local end=$(( $(date +%s%N) + $1 * 1000000000 ))
  until [ -s "${TMPD}/before" ]; do [ "$(date +%s%N)" -lt "${end}" ] || return 1; sleep 0.05; done
}
# Удержать прогон, пока наблюдатель не получит контроль: каждый запрос — не дольше HOLD_S, последний маршрут не отдаётся.
# Успех — стенд приостановлен, вход и проверка сессии выполнены, контроль есть, начат не более чем один запрос.
hold_for_control() {  # число запросов до аудита, число маршрутов
  local h t id; id="$(role_id stand)"
  wait_hits "${STAND}" "$(( $1 + 1 ))" || return 1  # вход: cookie уже в файлах ZAP
  t="$(date +%s%N)"; hold_stand "${id}" || return 1
  while :; do
    h="$(hits "${STAND}")"; [ "$(( h - $1 ))" -le "$2" ] || return 1  # вход + проверка + маршруты без последнего
    if wait_control "${HOLD_S}" && [ "$(( h - $1 ))" -ge 2 ]; then
      # Пауза исполнителя между шагами — 0,25 с: за секунду удержания следующий запрос уже начат.
      while [ $(( $(date +%s%N) - t )) -lt 1000000000 ]; do sleep 0.05; done
      return 0
    fi
    # Отдать ровно удержанный запрос: ответ стенда — миллисекунды, следующий шаг — не раньше чем через 0,25 с.
    release_stand; sleep 0.1; t="$(date +%s%N)"; hold_stand "${id}" || return 1
    [ "$(hits "${STAND}")" -gt "${h}" ] || return 1
  done
}
# Остановка после входа: контроль → аудит ещё RUNNING → запрос остановки → исполнитель её получил → стенд продолжает.
# STOP_AT — число запросов стенда в момент принятия.
stop_held() {  # прогон, аудит, запросов до аудита, маршрутов, код, строка журнала исполнителя, метод и путь API
  local i got=1
  if hold_for_control "$3" "$4"; then ok "$1: контроль получен до остановки"
  else fail "$1: положительный контроль до остановки не получен"; fi
  check "$(audit_state "$2")" "RUNNING None" "$1: аудит ещё выполняется"
  STOP_AT="$(hits "${STAND}")"
  check "$(call POST "$7")" "$5" "$1: остановка принята после входа"
  for i in $(seq 1 30); do
    docker logs "$(role_id executor)" 2>&1 | grep -qF "job $2 $6" && { got=0; break; }; sleep 0.05
  done
  release_stand
  check "${got}" 0 "$1: исполнитель получил остановку при удержанном стенде"
}
collect_area() {  # поверхности области после прогона: учёт gate, tmpfs ZAP и исполнителя, журналы, inspect
  local role id d="${SURF}"
  for role in stand executor zap gate; do
    id="$(role_id "${role}")"
    docker logs "${id}" >"${d}/logs/$1-${role}.log" 2>&1
    docker inspect "${id}" >"${d}/inspect/$1-${role}.json"
  done
  local ctl; ctl="$(python3 -I -c 'import json,sys; n=json.load(open(sys.argv[1]))[0]["NetworkSettings"]["Networks"]; print(next(v["IPAddress"] for k, v in n.items() if k.endswith("_ctl-net")))' "${d}/inspect/$1-gate.json")"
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
  stop_held "отмена" "${A}" "${n0}" "${#routes[@]}" 202 "stop requested" "/v1/audits/${A}/cancel"
  check "$(wait_final "${A}") $(session_of "${A}")" "CANCELLED None TERMINATED" "аудит отменён, сессия закрыта"
  add_cookie "отмена"; sleep 0.5; seq="$(since "${n0}")"
  check "$(rev <<<"${seq}" | cut -d';' -f2-3 | rev)" "${logout};${post}" "после отмены — только выход и контроль"
  # Начатый до принятия запрос может завершиться; затем — ровно выход и контроль.
  check "$(since "${STOP_AT}" | tr ';' '\n' | grep -c .)" "$(( 2 + $(begun "${STOP_AT}" "${logout}") ))" \
    "после отмены новых маршрутов нет"
  check "$(( $(logins) - l0 ))" 1 "отмена: вход один"
  check "$([ "$(tr -cd ';' <<<"${seq}" | wc -c)" -lt "$(( ${#routes[@]} + 4 ))" ] && echo меньше)" меньше "маршруты выполнены не все"
  collect_area cancel
  # Пауза стенда — изменение участника области: прежнее подтверждение недействительно (arm отказывает), нужен новый check.
  "${AC[@]}" check "${STAND}" >"${TMPD}/check" 2>&1 || fail "область после отмены: check: $(tail -n 3 "${TMPD}/check")"

  echo "## 4. Отзыв области после входа"
  n0="$(hits "${STAND}")"; l0="$(logins)"; watch_zap "${REVOKE_LAG_S}"
  A="$(start_gray "${T}")"; call GET "/v1/targets/${T}/revisions" >/dev/null; rev="$(field 'd[0]["id"]')"
  stop_held "отзыв" "${A}" "${n0}" "${#routes[@]}" 200 "area revoked" "/v1/targets/${T}/revisions/${rev}/revoke"
  check "$(wait_final "${A}") $(session_of "${A}")" "FAILED SCOPE_REVOKED NOT_TERMINATED" "итог отзыва; завершение сессии не доказано"
  add_cookie "отзыв"; sleep 1; seq="$(since "${n0}")"
  check "$(grep -cF "${logout% *}" <<<"${seq}") $(( $(logins) - l0 ))" "0 1" "после отзыва выхода и новых входов нет"
  check "$(since "${STOP_AT}" | tr ';' '\n' | grep -c .)" "$(begun "${STOP_AT}" "${logout}")" "после отзыва новых запросов нет"
  collect_area revoke

  echo "## 5. Отказ входа"
  AREA_OVERRIDES="${DENIED}" "${AC[@]}" up "${STAND}" >/dev/null \
    && AREA_OVERRIDES="${DENIED}" "${AC[@]}" check "${STAND}" >"${TMPD}/check" 2>&1 || fail "область с отказом входа: up/check"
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
  ); do curl -sS "${API}${p}" >"${d}/api/$(tr -c 'A-Za-z0-9\n' _ <<<"${p}")"; done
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

"${AC[@]}" build >/dev/null || { fail "сборка образов областей"; exit 1; }
STANDS=("$@"); [ "${#STANDS[@]}" -gt 0 ] || STANDS=(catalog helpdesk)
for STAND in "${STANDS[@]}"; do
  run_stand "${STAND}"
  V02DEV_WEB="${STAND}" "${DC[@]}" down --remove-orphans >/dev/null 2>&1
  "${AC[@]}" down "${STAND}" >/dev/null 2>&1
done
if [ "${FAILS}" -ne 0 ]; then echo "GRAY-CHECK: ПРОВАЛ (${FAILS})"; exit 1; fi
echo "GRAY-CHECK: ПРОЙДЕН"
