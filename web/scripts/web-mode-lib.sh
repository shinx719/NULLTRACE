#!/usr/bin/env bash
# Общие функции сквозных проверок режима web (T-027, T-028): web-mode-check.sh, web-zap-negative-check.sh.
# Подключается через `source`; ожидает переменные API, AC, TMPD, FAILS вызывающего скрипта.
STAND="${STAND:-catalog}"  # стенд сценария: catalog (по умолчанию) | helpdesk

# --- итоги проверок --------------------------------------------------------------------------------------------------
ok() { echo "OK:   $*"; }
fail() { echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
check() { if [ "$1" = "$2" ]; then ok "$3 (${1})"; else fail "$3: ожидалось «$2», получено «$1»"; fi; }

# --- API --------------------------------------------------------------------------------------------------------------
call() {  # метод, путь, [тело JSON] → код HTTP; тело ответа — ${TMPD}/body
  local args=(-sS -o "${TMPD}/body" -w '%{http_code}' -X "$1" -H 'Content-Type: application/json')
  [ $# -lt 3 ] || args+=(-d "$3")
  [ -z "${CALL_MAX_S:-}" ] || args+=(--max-time "${CALL_MAX_S}")
  curl "${args[@]}" "${API}$2"
}
field() { python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); print(eval(sys.argv[2], {"d": d}))' "${TMPD}/body" "$1"; }
audit_state() { call GET "/v1/audits/$1" >/dev/null; echo "$(field 'd["status"]') $(field 'd["error_code"]')"; }
wait_final() {  # аудит, [предел, с; 60] → «СТАТУС КОД» после выхода из RUNNING
  local i s; for i in $(seq 1 $(( ${2:-60} * 2 ))); do s="$(audit_state "$1")"; [[ "${s}" == RUNNING* ]] || { echo "${s}"; return; }; sleep 0.5; done
  echo "TIMEOUT"
}
core_digest() {  # route_set|plan, route_id... — digest по ядру (web/core) для манифеста стенда ${STAND}
  python3 -I - "${STAND}" "$@" <<'PY'
import sys
sys.path.insert(0, "web/core/src")
from nulltrace_webcore.manifest import load_file
from nulltrace_webcore.plan import resolve_routes, route_set_digest
m = load_file(f"web/stands/{sys.argv[1]}/manifest.json")
print(route_set_digest(resolve_routes(m, sys.argv[3:])))
PY
}
approved_target() {  # маршруты... → id цели с утверждённой ревизией (через arm admit)
  local routes target rev code
  routes="$(printf '"%s",' "$@")"; routes="[${routes%,}]"
  code="$(call POST /v1/targets "{\"name\":\"web-mode-$(date +%s%N)\",\"target_type\":\"WEB_APPLICATION\",\"stand_id\":\"${STAND}\",\"route_ids\":${routes},\"declaration\":true}")"
  [ "${code}" = 201 ] || { echo "register ${code}" >&2; return 1; }
  target="$(field 'd["id"]')"
  call GET "/v1/targets/${target}/revisions" >/dev/null; rev="$(field 'd[0]["id"]')"
  "${AC[@]}" arm "${STAND}" admit "${rev}" "$(core_digest route_set "$@")" >/dev/null || { echo "arm admit" >&2; return 1; }
  code="$(call POST "/v1/targets/${target}/revisions/${rev}/approve")"
  [ "${code}" = 200 ] || { echo "approve ${code}" >&2; return 1; }
  echo "${target}"
}
new_audit() { call POST /v1/audits "{\"target_id\":\"$1\",\"mode\":\"BLACK_BOX\"}" >/dev/null; field 'd["id"]'; }
arm_audit() {  # аудит → билет execute по plan_digest плана аудита
  call GET "/v1/audits/$1/plan" >/dev/null
  "${AC[@]}" arm "${STAND}" execute "$1" "$(field 'd["plan_digest"]')" >/dev/null
}
# Печать области area-seal/1 (T-028 §28.7.14): ждёт конца прогона и выпускает её; без неё COMPLETED не бывает. Код —
# seal (2 — задание не ждёт печати: завершилось без COMPLETED); вывод — ${TMPD}/seal.
seal_audit() { "${AC[@]}" seal "${STAND}" "$1" >"${TMPD}/seal" 2>&1; }
sealed_ok() {  # аудит — печать выпущена и принята; иначе — провал с причиной
  seal_audit "$1" || fail "seal: $(tail -n 1 "${TMPD}/seal")"
}

# Сохранённые результаты веб-аудита через API (T-029): версия нормализации, наблюдения шагов, находки; `v2` — у всех
# находок fingerprint v2 и путь — из шаблонов сохранённого плана. Число находок зависит от правил ZAP — печатается отдельно.
stored_results() {  # аудит → «nulltrace-norm/2 steps=N findings>0 v2»
  local id="$1" norm n http total ok2
  call GET "/v1/audits/${id}/summary" >/dev/null || return 1
  norm="$(field 'd["normalization_version"]')"; http="$(field 'd["http_observations"]')"; total="$(field 'd["findings"]')"
  call GET "/v1/audits/${id}/plan" >/dev/null; n="$(field 'sorted({s["path_template"] for s in d["steps"]})')"
  call GET "/v1/audits/${id}/findings?limit=100" >/dev/null
  ok2="$(field "\"v2\" if all(f[\"fingerprint\"].startswith(\"zap:v2:\") and f[\"endpoint\"][\"path\"] in ${n} for f in d[\"items\"]) else \"mismatch\"")"
  echo "${norm} steps=${http} findings$([ "${total}" -gt 0 ] && echo '>0' || echo '=0') ${ok2}"
}

# --- журналы ---------------------------------------------------------------------------------------------------------
stand_id() { docker ps -q --filter "label=org.nulltrace.area=$1" --filter label=org.nulltrace.area.role=stand | head -n 1; }
# Штатный healthcheck образа стенда (HEALTHCHECK: GET /healthz с 127.0.0.1 внутри контейнера) — единственная строка
# `request`, исключаемая из независимого счёта; обращение к /healthz с иного адреса считается (GATE-I02).
STAND_HC='request GET /healthz 200 src=127.0.0.1'
# События стенда без штатного healthcheck; поле `src=` срезается — сравнения по методу, шаблону и коду.
stand_log() { docker logs "$(stand_id "$1")" 2>&1 \
  | grep -E '^(request|request-begin|closed-by-client|closed|aborted|reset|hang-end) ' | grep -vxF "${STAND_HC}" \
  | sed -E 's/ src=[^ ]+$//'; }
hits() { stand_log "$1" | grep -c '^request ' || true; }
# Стенд пишет событие `request` после отправки ответа: исполнитель может завершить шаг раньше, чем строка появится
# в `docker logs`. Ожидание события (шаблон, предел, с) — до чтения журнала, без ослабления последующей проверки.
wait_hits() {  # область, число запросов (≥) — ожидание до 5 с
  local i; for i in $(seq 1 50); do [ "$(hits "$1")" -ge "$2" ] && return 0; sleep 0.1; done; return 1
}
wait_stand() {
  local i; for i in $(seq 1 $(( $2 * 10 ))); do stand_log "${STAND}" | grep -q -- "$1" && return 0; sleep 0.1; done; return 1
}
diag() {  # область — хвосты журналов стенда, исполнителя и web-zap (синтетические данные) для разбора провала
  local role
  for role in stand executor zap; do
    echo "DIAG ${role}:"
    docker logs "$(docker ps -q --filter "label=org.nulltrace.area=$1" --filter "label=org.nulltrace.area.role=${role}" | head -n 1)" 2>&1 \
      | grep -vxF "${STAND_HC}" | tail -n 25 | sed 's/^/DIAG   /'
  done
}
backend_obs() { docker logs nulltrace-v02dev-backend-1 2>&1 | sed -n "s/.*audit $1: observations \(verified: steps [0-9]*\|rejected\).*/\1/p" | tr '\n' ';'; }
backend_result() { docker logs nulltrace-v02dev-backend-1 2>&1 | sed -n "s/.*audit $1: executor result \([^,]*\), steps \(.*\)$/\1 \2/p" | tail -n 1; }
