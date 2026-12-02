#!/usr/bin/env bash
# Smoke-тест API T-013 через указанный базовый адрес (по умолчанию — nginx фронтенда).
# Проверяет: создание цели и аудита, отказ стороннему Origin, отказ запуска без исполнителя (503),
# отмену QUEUED. Сетевых сканирований и запуска внешних процессов нет.
# Использование: bash .github/scripts/api-smoke.sh http://127.0.0.1:8080/api
set -euo pipefail

BASE="${1:-http://127.0.0.1:8080/api}"
ORIGIN="http://127.0.0.1:8080"

fail() { echo "FAIL: $*" >&2; exit 1; }
ok()   { echo "OK:   $*"; }

# request METHOD PATH [JSON] [ORIGIN] → печатает "<code> <body>"
request() {
  local method="$1" path="$2" body="${3:-}" origin="${4:-${ORIGIN}}"
  local args=(-sS -o /dev/stdout -w '\n%{http_code}' -X "${method}" -H "Origin: ${origin}")
  if [ -n "${body}" ]; then args+=(-H 'Content-Type: application/json' --data "${body}"); fi
  local out rc=0
  out="$(curl "${args[@]}" "${BASE}${path}")" || rc=$?
  [ "${rc}" -eq 0 ] || fail "curl ${method} ${path}: код ${rc}"
  local code="${out##*$'\n'}"
  printf '%s %s' "${code}" "${out%$'\n'*}"
}

json_field() {  # json_field FIELD — из stdin (простое извлечение строкового поля)
  local data field="$1"
  data="$(cat)"
  if [[ "${data}" =~ \"${field}\":\"([^\"]*)\" ]]; then printf '%s' "${BASH_REMATCH[1]}"; fi
}

name="smoke-$(date +%s)-${RANDOM}"

resp="$(request POST /v1/targets "{\"name\":\"${name}\",\"lab_profile_id\":\"training-lab-v1\"}")"
[ "${resp%% *}" = "201" ] || fail "создание цели: ${resp}"
target_id="$(json_field id <<<"${resp#* }")"
[ -n "${target_id}" ] || fail "нет id цели"
ok "POST /v1/targets → 201"

resp="$(request POST /v1/targets "{\"name\":\"evil\",\"lab_profile_id\":\"training-lab-v1\"}" "http://evil.example")"
[ "${resp%% *}" = "403" ] && [[ "${resp}" == *FORBIDDEN_ORIGIN* ]] || fail "сторонний Origin: ${resp}"
ok "сторонний Origin → 403 FORBIDDEN_ORIGIN"

resp="$(request POST /v1/targets "{\"name\":\"u\",\"lab_profile_id\":\"http://example.com\"}")"
[ "${resp%% *}" = "422" ] || fail "URL вместо профиля: ${resp}"
ok "URL вместо профиля → 422"

resp="$(request POST /v1/audits "{\"target_id\":\"${target_id}\",\"mode\":\"BLACK_BOX\"}")"
[ "${resp%% *}" = "201" ] && [[ "${resp}" == *'"status":"QUEUED"'* ]] || fail "создание аудита: ${resp}"
audit_id="$(json_field id <<<"${resp#* }")"
ok "POST /v1/audits → 201 QUEUED"

resp="$(request POST "/v1/audits/${audit_id}/start")"
[ "${resp%% *}" = "503" ] && [[ "${resp}" == *EXECUTOR_UNAVAILABLE* ]] || fail "запуск без исполнителя: ${resp}"
ok "start без исполнителя → 503 EXECUTOR_UNAVAILABLE"

resp="$(request POST "/v1/audits/${audit_id}/cancel")"
[ "${resp%% *}" = "200" ] && [[ "${resp}" == *'"status":"CANCELLED"'* ]] || fail "отмена QUEUED: ${resp}"
ok "cancel QUEUED → 200 CANCELLED"

resp="$(request GET "/v1/audits?limit=1")"
[ "${resp%% *}" = "200" ] || fail "список аудитов: ${resp}"
ok "GET /v1/audits → 200"

# Host проверяется для всех методов (DNS rebinding): через указанный адрес и напрямую к backend.
host_code() {  # host_code URL HOST
  local code rc=0
  code="$(curl -sS -o /dev/null -w '%{http_code}' -H "Host: $2" "$1")" || rc=$?
  [ "${rc}" -eq 0 ] || fail "curl $1 (Host: $2): код ${rc}"
  printf '%s' "${code}"
}
code="$(host_code "${BASE}/v1/targets" "rebind.attacker.example")"
[ "${code}" = "403" ] || fail "GET с чужим Host через ${BASE}: ${code}"
ok "GET с чужим Host через ${BASE} → 403"
if [ -n "${BACKEND_URL:-}" ]; then
  code="$(host_code "${BACKEND_URL}/health" "rebind.attacker.example")"
  [ "${code}" = "403" ] || fail "GET с чужим Host напрямую к backend: ${code}"
  ok "GET с чужим Host напрямую к backend → 403"
  code="$(host_code "${BACKEND_URL}/health" "127.0.0.1:8000")"
  [ "${code}" = "200" ] || fail "GET /health напрямую: ${code}"
  ok "GET /health напрямую с доверенным Host → 200"
fi

# Тело больше 64 КиБ → 413 (nginx или backend).
big="$(head -c 70000 /dev/zero | tr '\0' 'a')"
resp="$(request POST /v1/targets "{\"name\":\"${big}\",\"lab_profile_id\":\"training-lab-v1\"}")"
[ "${resp%% *}" = "413" ] || fail "тело > 64 КиБ: ${resp%% *}"
ok "тело > 64 КиБ → 413"

echo "API smoke: ПРОЙДЕН"
