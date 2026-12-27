#!/usr/bin/env bash
# Сквозная проверка веб-аудитов через интерфейс и API (T-031): catalog и helpdesk, настоящие backend, исполнитель,
# web-zap, gate и стенды. Стенды подключаются только конфигурацией (V02DEV_WEB, манифест, область).
# Запуск на хосте Docker из корня worktree v0.2.0 (sudo, если docker требует root):
#   bash web/scripts/web-ui-check.sh [catalog|helpdesk ...]    # по умолчанию — оба; ресурсы удаляются при выходе
# Для каждого стенда браузер (frontend/e2e/web.spec.ts) ведёт весь сценарий в интерфейсе: цель, утверждение области,
# BLACK_BOX, GRAY_BOX, сравнение, отчёты, отзыв, отказ несовместимой пары. Роль оператора (билеты admit и execute,
# печать) выполняет фоновый цикл. Затем через API: отчёты трёх форматов, схема nulltrace-report/2, пара разных
# режимов, маркерная проверка ответов и отчётов.
# E2E_CMD — команда браузерного теста (по умолчанию `npx playwright test --grep @web` в frontend/); BACKEND_PY —
# Python проекта backend (по умолчанию через uv).
# Результат (снимки экрана, отчёты) — web/.check-results/ui/<стенд>. Коды: 0 — пройдено; 1 — провал.
set -uo pipefail
cd "$(dirname "$0")/../.."
API="http://127.0.0.1:28000"
AC=(bash web/scripts/area-check.sh)
DC=(bash scripts/v02dev/dc.sh)
OUT=web/.check-results/ui  # относительный путь: его понимают и программы Windows (запуск из WSL)
read -ra PY <<<"${BACKEND_PY:-uv run --locked --project backend python}"
FAILS=0
TMPD="$(mktemp -d)"
source web/scripts/web-mode-lib.sh

cleanup() {
  [ -z "${OPERATOR:-}" ] || kill "${OPERATOR}" 2>/dev/null
  V02DEV_WEB="${STAND}" "${DC[@]}" down --remove-orphans >/dev/null 2>&1
  "${AC[@]}" down catalog >/dev/null 2>&1; "${AC[@]}" down helpdesk >/dev/null 2>&1
  rm -rf "${TMPD}"
}
trap cleanup EXIT

target_id() {  # цель этого прогона (новые — первыми)
  call GET "/v1/targets?limit=100" >/dev/null
  field '"".join(x["id"] for x in d["items"] if x["name"] == "'"${E2E_TARGET}"'")'
}
# Оператор: DRAFT-ревизия → билет admit; QUEUED-аудит → билет execute; RUNNING → печать. Каждое действие — один раз,
# строка журнала появляется после выпуска билета: её ждёт браузерный тест.
operator() {
  local TMPD="${TMPD}/operator" log="$1" t r id routes; mkdir -p "${TMPD}"
  while :; do
    for t in $(target_id 2>/dev/null); do
      call GET "/v1/targets/${t}/revisions" >/dev/null
      while read -r id routes; do
        [ -n "${id}" ] && ! grep -q "^admit ${id}" "${log}" || continue
        # shellcheck disable=SC2086 # список маршрутов
        "${AC[@]}" arm "${STAND}" admit "${id}" "$(core_digest route_set ${routes})" >/dev/null && echo "admit ${id}" >>"${log}"
      done < <(field '"\n".join(" ".join([r["id"], *(x["route_id"] for x in r["routes"])]) for r in d if r["status"] == "DRAFT")' 2>/dev/null)
    done
    t="$(target_id 2>/dev/null)"; call GET "/v1/audits?limit=100" >/dev/null
    while read -r id r; do
      case "${r}" in
        QUEUED) grep -q "^execute ${id}" "${log}" || { arm_audit "${id}" && echo "execute ${id}" >>"${log}"; } ;;
        RUNNING) grep -q "^seal ${id}" "${log}" || { echo "seal ${id}" >>"${log}"; seal_audit "${id}"; echo "sealed ${id} $?" >>"${log}"; } ;;
      esac
    done < <(field '"\n".join(a["id"] + " " + a["status"] for a in d["items"] if a["target_id"] == "'"${t:-none}"'")' 2>/dev/null)
    sleep 0.3
  done
}

browser() {
  export E2E_BASE_URL="http://127.0.0.1:28080" E2E_STAND="${STAND}" E2E_OPERATOR_LOG="${PWD}/$1" E2E_SCREENSHOT_DIR="${PWD}/$2"
  export WSLENV="E2E_BASE_URL:E2E_STAND:E2E_TARGET:PW_CHANNEL:E2E_OPERATOR_LOG/p:E2E_SCREENSHOT_DIR/p"  # браузер Windows (локально)
  if [ -n "${E2E_CMD:-}" ]; then bash -c "${E2E_CMD}"; else (cd frontend && npx playwright test --grep @web); fi
}

api_checks() {  # сохранённые результаты через API после сценария в интерфейсе
  local d="$1" cmp black gray f
  mkdir -p "${d}/reports"
  f="$(target_id)"; call GET "/v1/comparisons?limit=10&target_id=${f}" >/dev/null
  check "$(field 'd["total"]')" 1 "сравнение одно: несовместимая пара не сохранена"
  read -r cmp black gray < <(field '" ".join([d["items"][0]["id"], d["items"][0]["baseline"]["id"], d["items"][0]["candidate"]["id"]])')
  check "$(field '(d["items"][0]["algorithm_version"], d["items"][0]["baseline"]["mode"], d["items"][0]["candidate"]["mode"])')" \
    "('nulltrace-diff/2', 'BLACK_BOX', 'GRAY_BOX')" "алгоритм и режимы сравнения"
  check "$(call POST /v1/comparisons "{\"baseline_audit_id\":\"${black}\",\"candidate_audit_id\":\"${gray}\"}")" 200 "повтор пары — та же запись"
  for f in json html pdf; do
    check "$(call GET "/v1/audits/${gray}/report?format=${f}")" 200 "отчёт по аудиту: ${f}"; cp "${TMPD}/body" "${d}/reports/audit-gray.${f}"
    check "$(call GET "/v1/audits/${black}/report?format=${f}")" 200 "отчёт BLACK_BOX: ${f}"; cp "${TMPD}/body" "${d}/reports/audit-black.${f}"
    check "$(call GET "/v1/comparisons/${cmp}/report?format=${f}")" 200 "отчёт по сравнению: ${f}"; cp "${TMPD}/body" "${d}/reports/comparison.${f}"
  done
  check "$("${PY[@]}" - "${d}"/reports/*.json <<'PY' | tr -d '\r'  # Python Windows (локально) пишет CRLF
import sys
from pathlib import Path
from nulltrace.reports.json_export import parse_web_json
r = {Path(p).stem: parse_web_json(Path(p).read_bytes()) for p in sys.argv[1:]}
gray, black, cmp = r["audit-gray"], r["audit-black"], r["comparison"]
print(gray.audit.session_state, black.audit.session_state, len(gray.coverage) - len(black.coverage),
      gray.summary.unique_endpoints == black.summary.unique_endpoints, cmp.versions.comparison_algorithm,
      cmp.notices[0].code)
PY
  )" "TERMINATED None 4 True nulltrace-diff/2 ABSENCE_IS_NOT_REMEDIATION" "nulltrace-report/2 разбирается по схеме"
  for f in summary "endpoints?limit=100" "endpoints?limit=100&service=true" "findings?limit=100" "findings?limit=100&service=true" plan; do
    call GET "/v1/audits/${gray}/${f}" >/dev/null; cp "${TMPD}/body" "${TMPD}/surface/api-$(tr -c 'a-z0-9\n' _ <<<"${f}")"
  done
  for f in "" "/endpoints?limit=100&service=true" "/findings?limit=100" "/findings?limit=100&service=true"; do
    call GET "/v1/comparisons/${cmp}${f}" >/dev/null; cp "${TMPD}/body" "${TMPD}/surface/cmp-$(tr -c 'a-z0-9\n' _ <<<"${f}")"
  done
  # Потоки PDF сжаты: маркеры ищутся в извлечённом тексте.
  "${PY[@]}" .github/scripts/pdf_text.py "${d}/pdf-text" "${d}"/reports/*.pdf >/dev/null || fail "текст PDF"
  python3 -I -c 'import json,sys,urllib.parse as u; c=json.load(open(sys.argv[1])); f=json.load(open(sys.argv[2]))["auth"]["form_fields"]
print(json.dumps({"login": c["username"], "password": c["password"], "body": u.urlencode([(f["username"], c["username"]), (f["password"], c["password"])])}))' \
    "web/.secrets-v02dev/${STAND}/stand_credentials.json" "web/stands/${STAND}/manifest.json" \
    | python3 -I web/scripts/marker_scan.py "отчёты HTML и JSON=${d}/reports" "отчёты PDF (текст)=${d}/pdf-text" "ответы API=${TMPD}/surface" \
    && ok "секретов в отчётах и ответах API нет, контроли сработали" || fail "маркерная проверка"
}

run_stand() {
  STAND="$1"; local d="${OUT}/${STAND}" log
  echo "# ${STAND}"
  rm -rf "${d}"; mkdir -p "${d}/screenshots" "${TMPD}/surface"; log="${d}/operator.log"; : >"${log}"
  "${AC[@]}" up "${STAND}" >/dev/null && "${AC[@]}" check "${STAND}" >"${TMPD}/check" 2>&1 \
    || { fail "область ${STAND}: up/check: $(tail -n 3 "${TMPD}/check" 2>/dev/null)"; return; }
  # Том базы v02dev сохраняется: сценарий отличает свои записи по уникальному имени цели.
  export E2E_TARGET; E2E_TARGET="E2E ${STAND} $(date +%s)"
  V02DEV_WEB="${STAND}" "${DC[@]}" up --build --detach --wait >/dev/null 2>&1 || { fail "стек v02dev web:${STAND}"; return; }
  operator "${log}" & OPERATOR=$!
  local rc=0; browser "${log}" "${d}/screenshots" || rc=1
  kill "${OPERATOR}" 2>/dev/null; wait "${OPERATOR}" 2>/dev/null; OPERATOR=""
  if [ "${rc}" -ne 0 ]; then fail "сценарий в браузере; журнал оператора: $(tail -n 3 "${log}" | tr '\n' ';')"; return; fi
  ok "сценарий в браузере пройден"
  api_checks "${d}"
}

"${AC[@]}" build >/dev/null || { fail "сборка образов областей"; exit 1; }
STANDS=("$@"); [ "${#STANDS[@]}" -gt 0 ] || STANDS=(catalog helpdesk)
for STAND in "${STANDS[@]}"; do
  run_stand "${STAND}"
  V02DEV_WEB="${STAND}" "${DC[@]}" down --remove-orphans >/dev/null 2>&1
  "${AC[@]}" down "${STAND}" >/dev/null 2>&1
done
chmod -R a+rX "${OUT}" 2>/dev/null
if [ "${FAILS}" -ne 0 ]; then echo "WEB-UI-CHECK: ПРОВАЛ (${FAILS})"; exit 1; fi
echo "WEB-UI-CHECK: ПРОЙДЕН"
