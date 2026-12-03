#!/usr/bin/env bash
# T-020 §8: проверка безопасности собственной платформы на запущенном стенде (только 127.0.0.1).
#
# Дополняет модульные тесты backend (test_api_security, test_review_pr5*, test_t020_middleware) проверкой
# фактической связки nginx + backend в контейнерах: Host/Origin/Sec-Fetch-Site, ограничение тела, некорректный
# ввод, UUID и параметры, переходы состояний, заголовки Dashboard и отчётов (CSP, nosniff, загрузка),
# обход путей, отсутствие CORS и внешних соединений, целостность SQLite. Внешние адреса не используются:
# «чужие» Host/Origin — только значения заголовков запросов к локальному стенду.
#
# Использование: PROJECT=nulltrace bash .github/scripts/security-probe.sh [compose-файлы...]
set -euo pipefail
shopt -s inherit_errexit

PROJECT="${PROJECT:-nulltrace}"
FILES=()
for f in "${@:-compose.yaml}"; do FILES+=(-f "$f"); done
FE="http://127.0.0.1:8080"
BE="http://127.0.0.1:8000"
ORIGIN="${FE}"
MARK="NTPROBE$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"

fail() { echo "FAIL: $*" >&2; exit 1; }
ok()   { echo "OK:   $*"; }
dc() { docker compose -p "${PROJECT}" "${FILES[@]}" "$@"; }
W="$(mktemp -d)"; trap 'rm -rf "${W}"' EXIT

# code URL [curl-аргументы...] → HTTP-код; тело в ${W}/body, заголовки в ${W}/hdr
code() { local u="$1"; shift; curl -sS -o "${W}/body" -D "${W}/hdr" -w '%{http_code}' "$@" "${u}"; }
err() { python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["error"]["code"])' "${W}/body" 2>/dev/null || echo "-"; }
expect() {  # expect ОПИСАНИЕ КОД [КОД_ОШИБКИ] -- URL [curl-аргументы...]
  local what="$1" want="$2" wcode="" got
  shift 2
  if [ "$1" != "--" ]; then wcode="$1"; shift; fi
  shift
  got="$(code "$@")"
  [ "${got}" = "${want}" ] || fail "${what}: HTTP ${got} (ожидается ${want})"
  if [ -n "${wcode}" ]; then [ "$(err)" = "${wcode}" ] || fail "${what}: код ошибки $(err) (ожидается ${wcode})"; fi
  [ "${ECHO_OK:-0}" = 1 ] || ! grep -qF "${MARK}" "${W}/body" || fail "${what}: ответ содержит переданное значение"
  CHECKS=$((CHECKS + 1))
}
hdr() { tr -d '\r' <"${W}/hdr" | grep -i "^$1:" | sed 's/^[^:]*: *//'; }
CHECKS=0
JSON=(-H 'Content-Type: application/json')

# --- Host / Origin / Sec-Fetch-Site (DNS rebinding, CSRF) --------------------------------------------------
for base in "${BE}" "${FE}/api"; do
  expect "GET с чужим Host (${base})" 403 FORBIDDEN_HOST -- "${base}/v1/targets" -H "Host: rebind-${MARK}.example"
  expect "POST с чужим Origin (${base})" 403 FORBIDDEN_ORIGIN -- "${base}/v1/targets" -X POST "${JSON[@]}" \
    -H "Origin: http://${MARK}.example" --data "{\"name\":\"${MARK}\",\"lab_profile_id\":\"training-lab-v1\"}"
  expect "POST с Origin null (${base})" 403 FORBIDDEN_ORIGIN -- "${base}/v1/targets" -X POST "${JSON[@]}" \
    -H "Origin: null" --data "{\"name\":\"${MARK}\",\"lab_profile_id\":\"training-lab-v1\"}"
  expect "POST с Sec-Fetch-Site: cross-site (${base})" 403 FORBIDDEN_ORIGIN -- "${base}/v1/targets" -X POST "${JSON[@]}" \
    -H "Sec-Fetch-Site: cross-site" --data "{\"name\":\"${MARK}\",\"lab_profile_id\":\"training-lab-v1\"}"
  expect "GET с чужим Origin без CORS (${base})" 200 -- "${base}/v1/targets" -H "Origin: http://${MARK}.example"
  [ -z "$(hdr access-control-allow-origin)" ] || fail "CORS-заголовок в ответе (${base})"
done
expect "цель с чужим Origin не создана" 200 -- "${BE}/v1/targets?limit=200"
! grep -qF "${MARK}" "${W}/body" || fail "отклонённый запрос создал цель"

# --- тело запроса и некорректный ввод ---------------------------------------------------------------------
python3 -I -c 'import sys; sys.stdout.write("{\"name\":\"" + "a"*70000 + "\",\"lab_profile_id\":\"x\"}")' >"${W}/big.json"
expect "тело > 64 КиБ напрямую" 413 PAYLOAD_TOO_LARGE -- "${BE}/v1/targets" -X POST "${JSON[@]}" -H "Origin: ${ORIGIN}" --data-binary @"${W}/big.json"
expect "тело > 64 КиБ через nginx" 413 -- "${FE}/api/v1/targets" -X POST "${JSON[@]}" -H "Origin: ${ORIGIN}" --data-binary @"${W}/big.json"
expect "тело > 64 КиБ без Content-Length (chunked)" 413 PAYLOAD_TOO_LARGE -- "${BE}/v1/targets" -X POST "${JSON[@]}" \
  -H "Origin: ${ORIGIN}" -H "Transfer-Encoding: chunked" --data-binary @"${W}/big.json"
expect "некорректный JSON" 422 VALIDATION_ERROR -- "${BE}/v1/targets" -X POST "${JSON[@]}" -H "Origin: ${ORIGIN}" --data "{\"name\":\"${MARK}"
expect "лишнее поле" 422 VALIDATION_ERROR -- "${BE}/v1/targets" -X POST "${JSON[@]}" -H "Origin: ${ORIGIN}" \
  --data "{\"name\":\"x\",\"lab_profile_id\":\"training-lab-v1\",\"${MARK}\":1}"
expect "неизвестный профиль (произвольная цель не принимается)" 422 -- "${BE}/v1/targets" -X POST "${JSON[@]}" -H "Origin: ${ORIGIN}" \
  --data "{\"name\":\"x\",\"lab_profile_id\":\"http://${MARK}.example/\"}"
expect "поле url/host не принимается" 422 VALIDATION_ERROR -- "${BE}/v1/targets" -X POST "${JSON[@]}" -H "Origin: ${ORIGIN}" \
  --data "{\"name\":\"x\",\"lab_profile_id\":\"training-lab-v1\",\"url\":\"http://${MARK}.example/\"}"
expect "не-JSON Content-Type" 422 -- "${BE}/v1/targets" -X POST -H 'Content-Type: text/plain' -H "Origin: ${ORIGIN}" --data "${MARK}"

# --- UUID, параметры, отчёты -------------------------------------------------------------------------------
expect "некорректный UUID" 422 VALIDATION_ERROR -- "${BE}/v1/audits/${MARK}"
expect "UUID с обходом пути" 404 -- "${BE}/v1/audits/..%2f..%2fetc%2fpasswd"
expect "несуществующий аудит" 404 NOT_FOUND -- "${BE}/v1/audits/00000000-0000-4000-8000-000000000000"
expect "формат отчёта вне списка" 422 VALIDATION_ERROR -- "${BE}/v1/audits/00000000-0000-4000-8000-000000000000/report?format=${MARK}"
expect "формат отчёта с путём" 422 VALIDATION_ERROR -- "${BE}/v1/audits/00000000-0000-4000-8000-000000000000/report?format=..%2f..%2fetc%2fpasswd"
expect "limit вне диапазона" 422 VALIDATION_ERROR -- "${BE}/v1/targets?limit=100000"
expect "отрицательный offset" 422 VALIDATION_ERROR -- "${BE}/v1/targets?offset=-1"
expect "метод TRACE" 405 -- "${BE}/v1/targets" -X TRACE
code "${FE}/api/v1/targets" -X TRACE >/dev/null
! grep -qi "^trace" "${W}/body" || fail "TRACE отражает запрос"

# --- переходы состояний -----------------------------------------------------------------------------------
ECHO_OK=1 expect "создание цели" 201 -- "${BE}/v1/targets" -X POST "${JSON[@]}" -H "Origin: ${ORIGIN}" \
  --data "{\"name\":\"Проверка переходов ${MARK}\",\"lab_profile_id\":\"training-lab-v1\"}"
TID="$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["id"])' "${W}/body")"
expect "создание аудита" 201 -- "${BE}/v1/audits" -X POST "${JSON[@]}" -H "Origin: ${ORIGIN}" --data "{\"target_id\":\"${TID}\",\"mode\":\"BLACK_BOX\"}"
AID="$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["id"])' "${W}/body")"
expect "отмена QUEUED" 200 -- "${BE}/v1/audits/${AID}/cancel" -X POST -H "Origin: ${ORIGIN}"
expect "повторный запуск отменённого" 409 -- "${BE}/v1/audits/${AID}/start" -X POST -H "Origin: ${ORIGIN}"
expect "результаты отменённого" 409 RESULTS_NOT_AVAILABLE -- "${BE}/v1/audits/${AID}/summary"
expect "отчёт по отменённому" 409 RESULTS_NOT_AVAILABLE -- "${BE}/v1/audits/${AID}/report?format=json"
expect "сравнение аудита с самим собой" 422 -- "${BE}/v1/comparisons" -X POST "${JSON[@]}" -H "Origin: ${ORIGIN}" \
  --data "{\"baseline_audit_id\":\"${AID}\",\"candidate_audit_id\":\"${AID}\"}"
ECHO_OK=1 expect "отключение цели" 200 -- "${BE}/v1/targets/${TID}" -X PATCH "${JSON[@]}" -H "Origin: ${ORIGIN}" --data '{"enabled":false}'
expect "аудит отключённой цели" 409 -- "${BE}/v1/audits" -X POST "${JSON[@]}" -H "Origin: ${ORIGIN}" --data "{\"target_id\":\"${TID}\",\"mode\":\"BLACK_BOX\"}"

# --- заголовки Dashboard и отчётов ---------------------------------------------------------------------------
expect "Dashboard" 200 -- "${FE}/"
csp="$(hdr content-security-policy)"
[[ "${csp}" == "default-src 'self';"* && "${csp}" == *"frame-ancestors 'none'"* ]] || fail "CSP Dashboard: ${csp}"
[ "$(hdr x-content-type-options)" = nosniff ] && [ "$(hdr x-frame-options)" = DENY ] \
  && [ "$(hdr referrer-policy)" = no-referrer ] || fail "заголовки безопасности Dashboard"
[ "$(hdr server)" = nginx ] || fail "Server раскрывает версию: $(hdr server)"
grep -oE "(src|href)=\"https?://[^\"]+" "${W}/body" && fail "Dashboard загружает внешние ресурсы" || true
for p in "/..%2f..%2f..%2fetc%2fpasswd" "/../../../etc/passwd" "/api/..%2f..%2fetc%2fpasswd" "/api/../../etc/passwd"; do
  c="$(code "${FE}${p}" --path-as-is)"
  case "${c}" in 200|400|404) ;; *) fail "обход пути ${p}: HTTP ${c}" ;; esac
  ! grep -q "root:x:" "${W}/body" || fail "обход пути ${p}: отдан файл вне каталога"
  TRAVERSAL="${TRAVERSAL:-}${c} "
  CHECKS=$((CHECKS + 1))
done
echo "      обход пути через nginx: коды ${TRAVERSAL}— файлов вне каталога нет"

GOOD="$(curl -sS "${BE}/v1/audits?limit=200" | python3 -I -c 'import json,sys; print(next((a["id"] for a in json.load(sys.stdin)["items"] if a["status"]=="COMPLETED"),""))')"
if [ -n "${GOOD}" ]; then
  for f in html json pdf; do
    expect "отчёт ${f} через nginx" 200 -- "${FE}/api/v1/audits/${GOOD}/report?format=${f}"
    [ "$(hdr content-security-policy | wc -l)" -le 1 ] || fail "отчёт ${f}: несколько CSP"
    [ "$(hdr cache-control)" = no-store ] || fail "отчёт ${f}: Cache-Control $(hdr cache-control)"
    [ "$(hdr x-content-type-options)" = nosniff ] || fail "отчёт ${f}: X-Content-Type-Options должен быть ровно один: $(hdr x-content-type-options | tr '
' ' ')"
    [ "$(hdr x-frame-options)" = DENY ] || fail "отчёт ${f}: X-Frame-Options"
    [[ "$(hdr content-disposition)" =~ ^(inline|attachment)\;\ filename=\"nulltrace-audit-report-${GOOD}\.${f}\"$ ]] \
      || fail "отчёт ${f}: Content-Disposition $(hdr content-disposition)"
  done
  expect "отчёт html" 200 -- "${FE}/api/v1/audits/${GOOD}/report?format=html"
  [[ "$(hdr content-security-policy)" == "default-src 'none';"* ]] || fail "CSP отчёта HTML"
  grep -oE "<(script|iframe|object|embed)[ >]|(src|href)=\"https?://" "${W}/body" && fail "HTML-отчёт содержит активное или внешнее содержимое" || true
  ok "отчёты HTML/JSON/PDF: одна CSP (HTML — default-src 'none'), no-store, nosniff, имя файла из UUID; без скриптов и внешних ресурсов"
else
  echo "INFO: завершённых аудитов нет — проверка заголовков отчётов пропущена"
fi

# --- внешние соединения и SQLite -------------------------------------------------------------------------
for svc in backend frontend; do
  c="$(dc ps -q "${svc}")"
  docker exec "${c}" sh -c 'cat /proc/net/tcp /proc/net/tcp6 2>/dev/null' >"${W}/tcp-${svc}"
  python3 -I - "${W}/tcp-${svc}" "${svc}" <<'PY' || fail "внешние соединения у ${svc}"
import ipaddress, sys
bad = []
for line in open(sys.argv[1]).read().splitlines():
    parts = line.split()
    if len(parts) < 4 or ":" not in parts[2] or parts[0] == "sl":
        continue
    addr = parts[2].split(":")[0]
    if len(addr) == 8:
        ip = ipaddress.IPv4Address(bytes.fromhex(addr)[::-1])
    else:
        b = bytes.fromhex(addr); ip = ipaddress.IPv6Address(b"".join(b[i:i+4][::-1] for i in range(0, 16, 4)))
        ip = ip.ipv4_mapped or ip
    if not (ip.is_unspecified or ip.is_loopback or ip.is_private):
        bad.append(str(ip))
print(f"      {sys.argv[2]}: соединений проверено, внешних адресов: {len(bad)}")
sys.exit(1 if bad else 0)
PY
done
docker cp "$(dc ps -q backend):/data/." "${W}/db/" >/dev/null 2>&1 || { mkdir -p "${W}/db"; docker cp "$(dc ps -q backend):/data/." "${W}/db/" >/dev/null; }
python3 -I - "${W}/db/nulltrace.db" <<'PY' || fail "целостность SQLite"
import sqlite3, sys
con = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True)
ic = con.execute("PRAGMA integrity_check").fetchall()
fk = con.execute("PRAGMA foreign_key_check").fetchall()
print(f"      SQLite: integrity_check={ic[0][0]}, нарушений внешних ключей: {len(fk)}")
sys.exit(0 if ic == [("ok",)] and not fk else 1)
PY

ok "Host/Origin/Sec-Fetch-Site, тело запроса, некорректный ввод, UUID и параметры, переходы состояний, заголовки Dashboard, обход путей: проверок ${CHECKS}"
ok "внешних соединений у backend и frontend нет; SQLite: integrity_check ok, внешние ключи целы"
echo "Проверка безопасности платформы: ПРОЙДЕНА"
